//! Indexed multipart SSE-C container (`SSECMP01` + `SSECIDX1` trailer) encoding and decoding,
//! plus bounded-memory streaming SSE-C re-encryption helpers.

use core::{cell::RefCell, mem, str::from_utf8};

use anydb_obj_s3::{ObjectCurrentRecord, Placement};
use anydb_spi_kv::{CdcSource, KvStore};
use anydb_spi_obj::{
  ChecksumAlg, CodecKind, DEFAULT_CHUNK_BYTE, ObjErr, ObjKey, ObjStore, ObjStreamStore, PutCond,
  RangeSpec, StreamPutInit,
};
use crc32c_simd::{Crc32cHasher, crc32c};

use crate::{
  checksum::{
    SSEC_CHUNK_BYTE, SSEC_CHUNK_HDR_LEN, SSEC_CHUNK_MAGIC, SSEC_SEALED_OVERHEAD, SseCustomerKey,
    SsecChunkSliceReq, decode_ssec_chunk_header, encode_ssec_chunk_header, open_sse_c,
    open_sse_c_chunk, open_sse_c_chunked_slice, open_sse_c_stored, seal_sse_c_chunk,
    ssec_object_aad, ssec_part_aad,
  },
  error::{S3ErrCode, S3Error, S3Result},
  meta::{ObjectExtraMeta, S3Store},
  sha256_stream::Sha256Hasher,
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
};

pub(crate) const SSEC_MP_MAGIC: &[u8; 8] = b"SSECMP01";
pub(crate) const SSEC_IDX_MAGIC: &[u8; 8] = b"SSECIDX1";
pub(crate) const SSEC_MP_MIN_HDR_LEN: usize = 14;
pub(crate) const SSEC_MP_ENTRY_LEN: usize = 40;
pub(crate) const SSEC_MP_TRAILER_LEN: usize = 24;

/// Fixed-width (`40B`) directory entry in the `SSECMP01` trailing index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SsecMpPartSpan {
  pub part_num: u32,
  pub chunk_plain_len: u32,
  pub data_off: u64,
  pub stored_len: u64,
  pub plain_off: u64,
  pub plain_len: u64,
}

fn read_u32_be(slice: &[u8], off: usize) -> S3Result<u32> {
  let bytes: [u8; 4] = slice
    .get(off..off + 4)
    .and_then(|s| s.try_into().ok())
    .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "truncated SSECMP01 u32 field"))?;
  Ok(u32::from_be_bytes(bytes))
}

fn read_u64_be(slice: &[u8], off: usize) -> S3Result<u64> {
  let bytes: [u8; 8] = slice
    .get(off..off + 8)
    .and_then(|s| s.try_into().ok())
    .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "truncated SSECMP01 u64 field"))?;
  Ok(u64::from_be_bytes(bytes))
}

pub(crate) fn encode_ssec_mp_header(upload_id: &str, part_cnt: u32) -> S3Result<Vec<u8>> {
  let uid_bytes = upload_id.as_bytes();
  let uid_len = u16::try_from(uid_bytes.len())
    .map_err(|_| S3Error::new(S3ErrCode::InternalError, "upload_id exceeds u16 length"))?;
  let mut hdr = Vec::with_capacity(SSEC_MP_MIN_HDR_LEN + usize::from(uid_len));
  hdr.extend_from_slice(SSEC_MP_MAGIC);
  hdr.extend_from_slice(&uid_len.to_be_bytes());
  hdr.extend_from_slice(uid_bytes);
  hdr.extend_from_slice(&part_cnt.to_be_bytes());
  Ok(hdr)
}

pub(crate) fn encode_ssec_mp_index_and_trailer(
  entries: &[SsecMpPartSpan],
  index_off: u64,
) -> S3Result<Vec<u8>> {
  let part_cnt = u32::try_from(entries.len())
    .map_err(|_| S3Error::new(S3ErrCode::InternalError, "SSECMP01 part count overflow"))?;
  let idx_bytes_len = entries.len().saturating_mul(SSEC_MP_ENTRY_LEN);
  let mut out = Vec::with_capacity(idx_bytes_len + SSEC_MP_TRAILER_LEN);
  for e in entries {
    out.extend_from_slice(&e.part_num.to_be_bytes());
    out.extend_from_slice(&e.chunk_plain_len.to_be_bytes());
    out.extend_from_slice(&e.data_off.to_be_bytes());
    out.extend_from_slice(&e.stored_len.to_be_bytes());
    out.extend_from_slice(&e.plain_off.to_be_bytes());
    out.extend_from_slice(&e.plain_len.to_be_bytes());
  }
  let index_crc = crc32c(&out);
  out.extend_from_slice(&index_off.to_be_bytes());
  out.extend_from_slice(&part_cnt.to_be_bytes());
  out.extend_from_slice(&index_crc.to_be_bytes());
  out.extend_from_slice(SSEC_IDX_MAGIC);
  Ok(out)
}

pub(crate) fn parse_ssec_mp_header(raw: &[u8]) -> S3Result<(String, u32, usize)> {
  if raw.len() < SSEC_MP_MIN_HDR_LEN || raw.get(..8) != Some(SSEC_MP_MAGIC.as_slice()) {
    return Err(S3Error::new(
      S3ErrCode::InternalError,
      "corrupt SSECMP01 header",
    ));
  }
  let uid_len_bytes: [u8; 2] = raw
    .get(8..10)
    .and_then(|s| s.try_into().ok())
    .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "corrupt SSECMP01 uid_len"))?;
  let uid_len = usize::from(u16::from_be_bytes(uid_len_bytes));
  let uid_end = 10usize
    .checked_add(uid_len)
    .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "SSECMP01 uid_len overflow"))?;
  let hdr_len = uid_end
    .checked_add(4)
    .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "SSECMP01 hdr_len overflow"))?;
  let uid_slice = raw
    .get(10..uid_end)
    .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "truncated SSECMP01 upload_id"))?;
  let upload_id = from_utf8(uid_slice)
    .map_err(|_| S3Error::new(S3ErrCode::InternalError, "invalid UTF-8 SSECMP01 upload_id"))?
    .to_owned();
  let count = read_u32_be(raw, uid_end)?;
  Ok((upload_id, count, hdr_len))
}

pub(crate) fn decode_ssec_mp_trailer(
  trailer: &[u8],
  total_blob_len: u64,
  min_index_off: u64,
) -> S3Result<(u64, u32, u32)> {
  if trailer.len() != SSEC_MP_TRAILER_LEN || trailer.get(16..24) != Some(SSEC_IDX_MAGIC.as_slice())
  {
    return Err(S3Error::new(
      S3ErrCode::InternalError,
      "corrupt SSECIDX1 trailer",
    ));
  }
  let index_off = read_u64_be(trailer, 0)?;
  let part_cnt = read_u32_be(trailer, 8)?;
  let index_crc = read_u32_be(trailer, 12)?;
  let index_bytes_len = u64::from(part_cnt).saturating_mul(SSEC_MP_ENTRY_LEN as u64);
  let expect_total = index_off
    .checked_add(index_bytes_len)
    .and_then(|v| v.checked_add(SSEC_MP_TRAILER_LEN as u64))
    .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "SSECIDX1 offset overflow"))?;
  if index_off < min_index_off || expect_total != total_blob_len {
    return Err(S3Error::new(
      S3ErrCode::InternalError,
      "SSECIDX1 trailer bounds mismatch",
    ));
  }
  Ok((index_off, part_cnt, index_crc))
}

pub(crate) fn decode_ssec_mp_index(
  index_bytes: &[u8],
  part_cnt: u32,
  expected_crc: u32,
  hdr_end: u64,
  index_off: u64,
) -> S3Result<Vec<SsecMpPartSpan>> {
  let expect_len = (part_cnt as usize)
    .checked_mul(SSEC_MP_ENTRY_LEN)
    .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "SSECIDX1 index size overflow"))?;
  if index_bytes.len() != expect_len || crc32c(index_bytes) != expected_crc {
    return Err(S3Error::new(
      S3ErrCode::InternalError,
      "SSECIDX1 index length or CRC32C mismatch",
    ));
  }
  let mut entries = Vec::with_capacity(part_cnt as usize);
  let mut expected_plain_off = 0u64;
  for i in 0..part_cnt as usize {
    let base = i * SSEC_MP_ENTRY_LEN;
    let part_num = read_u32_be(index_bytes, base)?;
    let chunk_plain_len = read_u32_be(index_bytes, base + 4)?;
    let data_off = read_u64_be(index_bytes, base + 8)?;
    let stored_len = read_u64_be(index_bytes, base + 16)?;
    let plain_off = read_u64_be(index_bytes, base + 24)?;
    let plain_len = read_u64_be(index_bytes, base + 32)?;
    let data_end = data_off
      .checked_add(stored_len)
      .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "SSECIDX1 part end overflow"))?;
    if data_off < hdr_end || data_end > index_off || plain_off != expected_plain_off {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "SSECIDX1 part entry out of bounds",
      ));
    }
    expected_plain_off = plain_off
      .checked_add(plain_len)
      .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "SSECIDX1 plain_off overflow"))?;
    entries.push(SsecMpPartSpan {
      part_num,
      chunk_plain_len,
      data_off,
      stored_len,
      plain_off,
      plain_len,
    });
  }
  Ok(entries)
}

pub(crate) fn open_ssec_mp_inline(key: &[u8; 32], bucket_id: u64, raw: &[u8]) -> S3Result<Vec<u8>> {
  let (upload_id, hdr_cnt, hdr_len) = parse_ssec_mp_header(raw)?;
  let total_len = raw.len() as u64;
  let trailer_start = raw
    .len()
    .checked_sub(SSEC_MP_TRAILER_LEN)
    .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "truncated SSECMP01 trailer"))?;
  let trailer = raw
    .get(trailer_start..)
    .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "missing SSECMP01 trailer"))?;
  let (index_off, part_cnt, index_crc) =
    decode_ssec_mp_trailer(trailer, total_len, hdr_len as u64)?;
  if part_cnt != hdr_cnt {
    return Err(S3Error::new(
      S3ErrCode::InternalError,
      "SSECMP01 header and trailer part count mismatch",
    ));
  }
  let idx_start = usize::try_from(index_off)
    .map_err(|_| S3Error::new(S3ErrCode::InternalError, "SSECIDX1 index_off overflow"))?;
  let idx_bytes = raw
    .get(idx_start..trailer_start)
    .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "truncated SSECIDX1 index"))?;
  let entries = decode_ssec_mp_index(idx_bytes, part_cnt, index_crc, hdr_len as u64, index_off)?;
  let mut plain = Vec::new();
  for entry in entries {
    let start = usize::try_from(entry.data_off)
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "SSECMP01 part start overflow"))?;
    let end = usize::try_from(entry.data_off.saturating_add(entry.stored_len))
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "SSECMP01 part end overflow"))?;
    let part_slice = raw
      .get(start..end)
      .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "truncated SSECMP01 part slice"))?;
    let part_aad = ssec_part_aad(bucket_id, &upload_id, entry.part_num);
    if part_slice.starts_with(SSEC_CHUNK_MAGIC) {
      let (cpl, ppl) = decode_ssec_chunk_header(part_slice)?;
      if ppl > 0 {
        let sealed_body = part_slice
          .get(SSEC_CHUNK_HDR_LEN..)
          .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "truncated SSECCK01 body"))?;
        let dec = open_sse_c_chunked_slice(
          key,
          &part_aad,
          &SsecChunkSliceReq {
            chunk_plain_len: cpl,
            plain_len: ppl,
            first_chunk: 0,
            start: 0,
            end: ppl - 1,
          },
          sealed_body,
        )?;
        plain.extend_from_slice(&dec);
      }
    } else {
      let dec = open_sse_c(key, &part_aad, part_slice)?;
      plain.extend_from_slice(&dec);
    }
  }
  Ok(plain)
}

pub(crate) enum CopyPlainSource {
  Inline(Vec<u8>),
  PlainObj {
    obj_key: ObjKey,
    total_len: u64,
    off: u64,
  },
  SsecChunked {
    obj_key: ObjKey,
    ssec_key: [u8; 32],
    base_aad: Vec<u8>,
    chunk_plain_len: u32,
    plain_len: u64,
    next_idx: u64,
    total_chunks: u64,
  },
  SsecMultipart {
    obj_key: ObjKey,
    ssec_key: [u8; 32],
    bucket_id: u64,
    upload_id: String,
    spans: Vec<SsecMpPartSpan>,
    span_idx: usize,
    chunk_idx: u64,
  },
  SsecLegacyObj {
    obj_key: ObjKey,
    ssec_key: [u8; 32],
    base_aad: Vec<u8>,
    total_len: u64,
    done: bool,
  },
}

async fn read_range_vec<O: ObjStore>(
  obj: &O,
  obj_key: &ObjKey,
  off: u64,
  total_len: u64,
  err_msg: &'static str,
) -> S3Result<Vec<u8>> {
  let cap = usize::try_from(total_len)
    .map_err(|_| S3Error::new(S3ErrCode::InternalError, "copy read length overflow"))?;
  let mut out = Vec::with_capacity(cap);
  let mut cur = off;
  let end = off
    .checked_add(total_len)
    .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "copy read range overflow"))?;
  while cur < end {
    let step = (end - cur).min(DEFAULT_CHUNK_BYTE as u64);
    let len = u32::try_from(step)
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "copy read chunk overflow"))?;
    let chunk = obj.range_read(obj_key, RangeSpec { off: cur, len }).await?;
    if chunk.len() != len as usize {
      return Err(S3Error::new(S3ErrCode::InternalError, err_msg));
    }
    out.extend_from_slice(&chunk);
    cur = cur.saturating_add(len as u64);
  }
  Ok(out)
}

impl CopyPlainSource {
  pub(crate) async fn next_plain_chunk<O: ObjStore>(
    &mut self,
    obj: &O,
  ) -> S3Result<Option<Vec<u8>>> {
    match self {
      Self::Inline(buf) => {
        if buf.is_empty() {
          Ok(None)
        } else {
          Ok(Some(mem::take(buf)))
        }
      }
      Self::PlainObj {
        obj_key,
        total_len,
        off,
      } => {
        if *off >= *total_len {
          return Ok(None);
        }
        let step = (*total_len - *off).min(SSEC_CHUNK_BYTE as u64);
        let len = u32::try_from(step)
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "copy source chunk overflow"))?;
        let chunk = obj
          .range_read(obj_key, RangeSpec { off: *off, len })
          .await?;
        if chunk.len() != len as usize {
          return Err(S3Error::new(
            S3ErrCode::InternalError,
            "short read on plaintext copy source",
          ));
        }
        *off = off.saturating_add(len as u64);
        Ok(Some(chunk))
      }
      Self::SsecChunked {
        obj_key,
        ssec_key,
        base_aad,
        chunk_plain_len,
        plain_len,
        next_idx,
        total_chunks,
      } => {
        if *next_idx >= *total_chunks {
          return Ok(None);
        }
        let idx = *next_idx;
        *next_idx += 1;
        let c = u64::from(*chunk_plain_len);
        let stride = (SSEC_SEALED_OVERHEAD as u64).saturating_add(c);
        let chunk_off = (SSEC_CHUNK_HDR_LEN as u64).saturating_add(idx.saturating_mul(stride));
        let expect_plain = plain_len.saturating_sub(idx.saturating_mul(c)).min(c) as usize;
        let need = u32::try_from(SSEC_SEALED_OVERHEAD + expect_plain)
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "SSE-C chunk size overflow"))?;
        let sealed = obj
          .range_read(
            obj_key,
            RangeSpec {
              off: chunk_off,
              len: need,
            },
          )
          .await?;
        if sealed.len() != need as usize {
          return Err(S3Error::new(
            S3ErrCode::InternalError,
            "short read on SSE-C copy source chunk",
          ));
        }
        open_sse_c_chunk(ssec_key, base_aad, idx, &sealed).map(Some)
      }
      Self::SsecMultipart {
        obj_key,
        ssec_key,
        bucket_id,
        upload_id,
        spans,
        span_idx,
        chunk_idx,
      } => {
        while *span_idx < spans.len() {
          let span = spans[*span_idx];
          if span.plain_len == 0 {
            *span_idx += 1;
            *chunk_idx = 0;
            continue;
          }
          let part_aad = ssec_part_aad(*bucket_id, upload_id, span.part_num);
          if span.chunk_plain_len == 0 {
            let sealed = read_range_vec(
              obj,
              obj_key,
              span.data_off,
              span.stored_len,
              "short read on legacy SSE-C multipart part",
            )
            .await?;
            *span_idx += 1;
            *chunk_idx = 0;
            return open_sse_c(ssec_key, &part_aad, &sealed).map(Some);
          }
          let c = u64::from(span.chunk_plain_len);
          let total_chunks = span.plain_len.div_ceil(c);
          if *chunk_idx >= total_chunks {
            *span_idx += 1;
            *chunk_idx = 0;
            continue;
          }
          let idx = *chunk_idx;
          *chunk_idx += 1;
          let stride = (SSEC_SEALED_OVERHEAD as u64).saturating_add(c);
          let chunk_off = span
            .data_off
            .saturating_add(SSEC_CHUNK_HDR_LEN as u64)
            .saturating_add(idx.saturating_mul(stride));
          let expect_plain = span.plain_len.saturating_sub(idx.saturating_mul(c)).min(c) as usize;
          let need = u32::try_from(SSEC_SEALED_OVERHEAD + expect_plain).map_err(|_| {
            S3Error::new(
              S3ErrCode::InternalError,
              "SSE-C multipart chunk size overflow",
            )
          })?;
          let sealed = obj
            .range_read(
              obj_key,
              RangeSpec {
                off: chunk_off,
                len: need,
              },
            )
            .await?;
          if sealed.len() != need as usize {
            return Err(S3Error::new(
              S3ErrCode::InternalError,
              "short read on SSE-C multipart copy chunk",
            ));
          }
          return open_sse_c_chunk(ssec_key, &part_aad, idx, &sealed).map(Some);
        }
        Ok(None)
      }
      Self::SsecLegacyObj {
        obj_key,
        ssec_key,
        base_aad,
        total_len,
        done,
      } => {
        if *done {
          return Ok(None);
        }
        *done = true;
        let sealed = read_range_vec(
          obj,
          obj_key,
          0,
          *total_len,
          "short read on legacy SSE-C copy source",
        )
        .await?;
        open_sse_c(ssec_key, base_aad, &sealed).map(Some)
      }
    }
  }
}

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Store<B, O, S, L>
{
  pub(crate) async fn prepare_reencrypt_source(
    &self,
    src_bucket_id: u64,
    src_key: &str,
    src_cur: &ObjectCurrentRecord,
    src_ex: Option<&ObjectExtraMeta>,
    src_ssec: Option<&SseCustomerKey>,
  ) -> S3Result<CopyPlainSource> {
    if src_cur.placement == Placement::Inline {
      let plain = if let Some(sk) = src_ssec {
        let mp_parts = src_ex.map_or(0, |e| e.multipart_parts);
        open_sse_c_stored(
          &sk.key,
          src_bucket_id,
          src_key,
          mp_parts,
          &src_cur.inline_data,
        )?
      } else {
        src_cur.inline_data.clone()
      };
      return Ok(CopyPlainSource::Inline(plain));
    }
    let extra = src_ex.ok_or_else(|| {
      S3Error::new(
        S3ErrCode::InternalError,
        "missing source ObjectExtraMeta for out-of-line copy",
      )
    })?;
    let obj_key = ObjKey::parse(&extra.obj_key)?;
    let Some(sk) = src_ssec else {
      return Ok(CopyPlainSource::PlainObj {
        obj_key,
        total_len: src_cur.size_byte,
        off: 0,
      });
    };
    let obj_meta = self.obj.head(&obj_key).await?;
    let peek_len = u32::try_from(obj_meta.size_byte.min(SSEC_CHUNK_HDR_LEN as u64))
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "SSE-C copy peek overflow"))?;
    let hdr = if peek_len > 0 {
      self.read_range_checked(&obj_key, 0, peek_len).await?
    } else {
      Vec::new()
    };
    let base_aad = ssec_object_aad(src_bucket_id, src_key);
    if hdr.starts_with(SSEC_CHUNK_MAGIC) {
      let (chunk_plain_len, plain_len) = decode_ssec_chunk_header(&hdr)?;
      let total_chunks = if plain_len == 0 {
        0
      } else {
        plain_len.div_ceil(u64::from(chunk_plain_len))
      };
      return Ok(CopyPlainSource::SsecChunked {
        obj_key,
        ssec_key: sk.key,
        base_aad,
        chunk_plain_len,
        plain_len,
        next_idx: 0,
        total_chunks,
      });
    }
    if extra.multipart_parts > 0 && hdr.starts_with(SSEC_MP_MAGIC) {
      let total_blob_len = obj_meta.size_byte;
      let min_len = (SSEC_MP_MIN_HDR_LEN + SSEC_MP_TRAILER_LEN) as u64;
      if total_blob_len < min_len {
        return Err(S3Error::new(
          S3ErrCode::InternalError,
          "truncated SSECMP01 copy source",
        ));
      }
      let trailer_off = total_blob_len - SSEC_MP_TRAILER_LEN as u64;
      let trailer = self
        .read_range_checked(&obj_key, trailer_off, SSEC_MP_TRAILER_LEN as u32)
        .await?;
      let (index_off, part_cnt, index_crc) =
        decode_ssec_mp_trailer(&trailer, total_blob_len, SSEC_MP_MIN_HDR_LEN as u64)?;
      let peek_hdr_len = u32::try_from(index_off.min(512)).map_err(|_| {
        S3Error::new(
          S3ErrCode::InternalError,
          "SSECMP01 copy header peek overflow",
        )
      })?;
      let mut hdr_buf = self.read_range_checked(&obj_key, 0, peek_hdr_len).await?;
      if hdr_buf.len() < SSEC_MP_MIN_HDR_LEN {
        return Err(S3Error::new(
          S3ErrCode::InternalError,
          "truncated SSECMP01 header",
        ));
      }
      let uid_len = usize::from(u16::from_be_bytes([hdr_buf[8], hdr_buf[9]]));
      let hdr_len = 14usize
        .checked_add(uid_len)
        .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "SSECMP01 header overflow"))?;
      if hdr_len as u64 > index_off {
        return Err(S3Error::new(
          S3ErrCode::InternalError,
          "SSECMP01 header overlaps trailer index",
        ));
      }
      if hdr_buf.len() < hdr_len {
        let rem_len = u32::try_from(hdr_len - hdr_buf.len())
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "SSECMP01 header tail overflow"))?;
        let tail = self
          .read_range_checked(&obj_key, hdr_buf.len() as u64, rem_len)
          .await?;
        hdr_buf.extend_from_slice(&tail);
      }
      let (upload_id, hdr_cnt, parsed_hdr_len) = parse_ssec_mp_header(&hdr_buf)?;
      if hdr_cnt != part_cnt || parsed_hdr_len != hdr_len {
        return Err(S3Error::new(
          S3ErrCode::InternalError,
          "SSECMP01 header and trailer count mismatch",
        ));
      }
      let idx_total_len = trailer_off
        .checked_sub(index_off)
        .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "SSECIDX1 range underflow"))?;
      let idx_bytes = read_range_vec(
        &self.obj,
        &obj_key,
        index_off,
        idx_total_len,
        "short read on SSECIDX1 index",
      )
      .await?;
      let spans = decode_ssec_mp_index(&idx_bytes, part_cnt, index_crc, hdr_len as u64, index_off)?;
      return Ok(CopyPlainSource::SsecMultipart {
        obj_key,
        ssec_key: sk.key,
        bucket_id: src_bucket_id,
        upload_id,
        spans,
        span_idx: 0,
        chunk_idx: 0,
      });
    }
    Ok(CopyPlainSource::SsecLegacyObj {
      obj_key,
      ssec_key: sk.key,
      base_aad,
      total_len: obj_meta.size_byte,
      done: false,
    })
  }

  pub(crate) async fn stream_reencrypt_to_obj(
    &self,
    source: CopyPlainSource,
    dst_obj_key: &ObjKey,
    dst_ssec: Option<&SseCustomerKey>,
    dst_bucket_id: u64,
    dst_key: &str,
    expected_plain_len: u64,
  ) -> S3Result<((u64, u64), u32, u64)> {
    let cond = PutCond::if_absent().with_codec(CodecKind::Lz4Fast);
    let init = StreamPutInit::new(dst_obj_key.clone(), cond).with_checksum_alg(ChecksumAlg::Crc32c);
    let dst_aad = ssec_object_aad(dst_bucket_id, dst_key);
    let src_cell = RefCell::new(Some(source));
    let etag_hasher = RefCell::new(Sha256Hasher::new());
    let crc_hasher = RefCell::new(Crc32cHasher::new());
    let plain_stage = RefCell::new(Vec::<u8>::new());
    let plain_stage_off = RefCell::new(0usize);
    let out_pending = RefCell::new(Vec::<u8>::new());
    let out_pending_off = RefCell::new(0usize);
    let source_eof = RefCell::new(false);
    let hdr_sent = RefCell::new(false);
    let dst_chunk_idx = RefCell::new(0u64);
    let plain_total = RefCell::new(0u64);
    let stored_total = RefCell::new(0u64);

    let meta = self
      .obj
      .put_stream(init, || async {
        loop {
          {
            let buf = out_pending.borrow();
            let mut off = out_pending_off.borrow_mut();
            if *off < buf.len() {
              let end = (*off + DEFAULT_CHUNK_BYTE).min(buf.len());
              let slice = buf[*off..end].to_vec();
              *off = end;
              crc_hasher.borrow_mut().update(&slice);
              *stored_total.borrow_mut() += slice.len() as u64;
              return Ok(Some(slice));
            }
          }
          if dst_ssec.is_some() && !*hdr_sent.borrow() {
            *hdr_sent.borrow_mut() = true;
            *out_pending.borrow_mut() =
              encode_ssec_chunk_header(SSEC_CHUNK_BYTE as u32, expected_plain_len).to_vec();
            *out_pending_off.borrow_mut() = 0;
            continue;
          }
          while !*source_eof.borrow()
            && plain_stage
              .borrow()
              .len()
              .saturating_sub(*plain_stage_off.borrow())
              < SSEC_CHUNK_BYTE
          {
            let mut src = src_cell
              .borrow_mut()
              .take()
              .ok_or_else(|| ObjErr::Backend("copy source stream re-entered".into()))?;
            let next_res = src.next_plain_chunk(&self.obj).await;
            *src_cell.borrow_mut() = Some(src);
            let next_opt = next_res.map_err(|e| ObjErr::Backend(e.message().into()))?;
            match next_opt {
              Some(chunk) => {
                if !chunk.is_empty() {
                  etag_hasher.borrow_mut().update(&chunk);
                  *plain_total.borrow_mut() += chunk.len() as u64;
                  let off = *plain_stage_off.borrow();
                  let mut st = plain_stage.borrow_mut();
                  if off > 0 {
                    st.drain(..off);
                    *plain_stage_off.borrow_mut() = 0;
                  }
                  st.extend_from_slice(&chunk);
                }
              }
              None => {
                *source_eof.borrow_mut() = true;
              }
            }
          }
          let next_block = {
            let off = *plain_stage_off.borrow();
            let st = plain_stage.borrow();
            if off < st.len() {
              let take = (st.len() - off).min(SSEC_CHUNK_BYTE);
              let block = st[off..off + take].to_vec();
              *plain_stage_off.borrow_mut() = off + take;
              Some(block)
            } else {
              None
            }
          };
          let Some(block) = next_block else {
            return Ok(None);
          };
          if let Some(dk) = dst_ssec {
            let idx = *dst_chunk_idx.borrow();
            *dst_chunk_idx.borrow_mut() = idx + 1;
            let sealed = seal_sse_c_chunk(&dk.key, &dst_aad, idx, &block)
              .map_err(|e| ObjErr::Backend(e.message().into()))?;
            *out_pending.borrow_mut() = sealed;
            *out_pending_off.borrow_mut() = 0;
          } else {
            *out_pending.borrow_mut() = block;
            *out_pending_off.borrow_mut() = 0;
          }
        }
      })
      .await?;

    let actual_plain = plain_total.into_inner();
    if actual_plain != expected_plain_len {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "copy source plaintext length mismatch during re-encryption",
      ));
    }
    let stored_len = stored_total.into_inner();
    if meta.size_byte != stored_len {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "copy streamed object size mismatch after write",
      ));
    }
    let crc = crc_hasher.into_inner().finalize();
    if meta.checksum.alg == ChecksumAlg::Crc32c && meta.checksum.value != crc {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "copy streamed object CRC32C mismatch after write",
      ));
    }
    let digest = etag_hasher.into_inner().finalize();
    let mut hi_bytes = [0u8; 8];
    let mut lo_bytes = [0u8; 8];
    hi_bytes.copy_from_slice(&digest[0..8]);
    lo_bytes.copy_from_slice(&digest[8..16]);
    Ok((
      (u64::from_be_bytes(hi_bytes), u64::from_be_bytes(lo_bytes)),
      crc,
      stored_len,
    ))
  }
}
