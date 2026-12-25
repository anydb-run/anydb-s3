//! Indexed multipart SSE-C container (`SSECMP01` + `SSECIDX1` trailer) encoding and decoding.

use core::{mem, str::from_utf8};

use anydb_spi_kv::{CdcSource, KvStore};
use anydb_spi_obj::{
  DEFAULT_CHUNK_BYTE, MAX_SMALL_OBJ_BYTE, ObjKey, ObjStore, ObjStreamStore, RangeSpec,
};
use crc32c_simd::{Crc32cHasher, crc32c};
use hio::{buf::LocalBuf, srv::ChunkTx};

use crate::{
  checksum::{
    SSEC_CHUNK_BYTE, SSEC_CHUNK_HDR_LEN, SSEC_CHUNK_MAGIC, SSEC_SEALED_OVERHEAD, SsecChunkSliceReq,
    decode_ssec_chunk_header, encode_ssec_chunk_header, open_sse_c, open_sse_c_chunked_slice,
    seal_sse_c_chunk, ssec_chunk_range_span, ssec_chunked_total_len, ssec_part_aad,
  },
  error::{S3ErrCode, S3Error, S3Result},
  meta::S3Store,
  multipart::MAX_PART_NUMBER,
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
  if part_cnt > MAX_PART_NUMBER {
    return Err(S3Error::new(
      S3ErrCode::InternalError,
      "SSECIDX1 part count exceeds MAX_PART_NUMBER",
    ));
  }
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
      if ppl != entry.plain_len
        || entry.stored_len != ssec_chunked_total_len(entry.plain_len, cpl as usize)
      {
        return Err(S3Error::new(
          S3ErrCode::InternalError,
          "inline SSECMP01 part SSECCK01 header mismatch against SSECIDX1",
        ));
      }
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

pub(crate) async fn read_range_checked_with<O: ObjStore>(
  obj: &O,
  obj_key: &ObjKey,
  off: u64,
  len: u32,
  err_msg: &'static str,
) -> S3Result<Vec<u8>> {
  let bytes = obj.range_read(obj_key, RangeSpec { off, len }).await?;
  if bytes.len() != len as usize {
    return Err(S3Error::new(S3ErrCode::InternalError, err_msg));
  }
  Ok(bytes)
}

pub(crate) async fn read_range_vec<O: ObjStore>(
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
    let chunk = read_range_checked_with(obj, obj_key, cur, len, err_msg).await?;
    out.extend_from_slice(&chunk);
    cur = cur.saturating_add(len as u64);
  }
  Ok(out)
}

pub(crate) struct SsecChunkSpanReq<'a> {
  pub obj_key: &'a ObjKey,
  pub ssec_key: &'a [u8; 32],
  pub aad: &'a [u8],
  pub data_off: u64,
  pub chunk_plain_len: u32,
  pub plain_len: u64,
  pub p_start: u64,
  pub p_end: u64,
}

enum SsecChunkSink<'a> {
  Buf(&'a mut Vec<u8>),
  Stream(&'a ChunkTx),
}

async fn emit_ssec_chunk_span<O: ObjStore>(
  obj: &O,
  req: &SsecChunkSpanReq<'_>,
  mut sink: SsecChunkSink<'_>,
) -> S3Result<bool> {
  if req.plain_len == 0 || req.p_start > req.p_end {
    return Ok(true);
  }
  let c = u64::from(req.chunk_plain_len);
  if c == 0 {
    return Err(S3Error::new(
      S3ErrCode::InternalError,
      "invalid zero SSE-C chunk size",
    ));
  }
  if let SsecChunkSink::Buf(out_buf) = &mut sink
    && req.p_end - req.p_start < MAX_SMALL_OBJ_BYTE as u64
  {
    let (first_chunk, _last_chunk, hdr_rel_off, sealed_len) =
      ssec_chunk_range_span(req.plain_len, req.chunk_plain_len, req.p_start, req.p_end);
    if let Ok(need) = u32::try_from(sealed_len) {
      let sealed_slice = read_range_checked_with(
        obj,
        req.obj_key,
        req.data_off.saturating_add(hdr_rel_off),
        need,
        "short read for SSE-C chunk",
      )
      .await?;
      let plain = open_sse_c_chunked_slice(
        req.ssec_key,
        req.aad,
        &SsecChunkSliceReq {
          chunk_plain_len: req.chunk_plain_len,
          plain_len: req.plain_len,
          first_chunk,
          start: req.p_start,
          end: req.p_end,
        },
        &sealed_slice,
      )?;
      if out_buf.is_empty() {
        **out_buf = plain;
      } else {
        out_buf.extend_from_slice(&plain);
      }
      return Ok(true);
    }
  }

  let stride = (SSEC_SEALED_OVERHEAD as u64).saturating_add(c);
  let first_chunk = req.p_start / c;
  let last_chunk = req.p_end / c;
  for idx in first_chunk..=last_chunk {
    let chunk_off = req
      .data_off
      .saturating_add(SSEC_CHUNK_HDR_LEN as u64)
      .saturating_add(idx.saturating_mul(stride));
    let expect_plain = req.plain_len.saturating_sub(idx.saturating_mul(c)).min(c) as usize;
    let need = u32::try_from(SSEC_SEALED_OVERHEAD + expect_plain)
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "SSE-C chunk size overflow"))?;
    let sealed = read_range_checked_with(
      obj,
      req.obj_key,
      chunk_off,
      need,
      "short read for SSE-C chunk",
    )
    .await?;
    let chunk_base = idx.saturating_mul(c);
    let c_start = req.p_start.max(chunk_base);
    let c_end = req.p_end.min(
      chunk_base
        .saturating_add(expect_plain as u64)
        .saturating_sub(1),
    );
    if c_start > c_end {
      continue;
    }
    let slice = open_sse_c_chunked_slice(
      req.ssec_key,
      req.aad,
      &SsecChunkSliceReq {
        chunk_plain_len: req.chunk_plain_len,
        plain_len: req.plain_len,
        first_chunk: idx,
        start: c_start,
        end: c_end,
      },
      &sealed,
    )?;
    match &mut sink {
      SsecChunkSink::Stream(tx) => {
        if tx.send(LocalBuf::from_vec(slice)).await.is_err() {
          return Ok(false);
        }
      }
      SsecChunkSink::Buf(out_buf) => {
        if first_chunk == last_chunk && out_buf.is_empty() {
          **out_buf = slice;
        } else {
          out_buf.extend_from_slice(&slice);
        }
      }
    }
  }
  Ok(true)
}

pub(crate) async fn read_ssec_chunk_span<O: ObjStore>(
  obj: &O,
  req: &SsecChunkSpanReq<'_>,
  out_buf: &mut Vec<u8>,
) -> S3Result<()> {
  let _completed = emit_ssec_chunk_span(obj, req, SsecChunkSink::Buf(out_buf)).await?;
  Ok(())
}

pub(crate) async fn stream_ssec_chunk_span<O: ObjStore>(
  obj: &O,
  req: &SsecChunkSpanReq<'_>,
  out_tx: &ChunkTx,
) -> S3Result<bool> {
  emit_ssec_chunk_span(obj, req, SsecChunkSink::Stream(out_tx)).await
}

pub(crate) enum SsecObjLayout {
  Chunked {
    chunk_plain_len: u32,
    plain_len: u64,
  },
  Multipart {
    upload_id: String,
    spans: Vec<SsecMpPartSpan>,
  },
  Legacy {
    total_blob_len: u64,
  },
}

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Store<B, O, S, L>
{
  pub(crate) async fn load_ssec_mp_manifest(
    &self,
    obj_key: &ObjKey,
    total_blob_len: u64,
  ) -> S3Result<(String, Vec<SsecMpPartSpan>)> {
    let min_len = (SSEC_MP_MIN_HDR_LEN + SSEC_MP_TRAILER_LEN) as u64;
    if total_blob_len < min_len {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "truncated SSECMP01 object",
      ));
    }
    let trailer_off = total_blob_len - SSEC_MP_TRAILER_LEN as u64;
    let trailer = self
      .read_range_checked(obj_key, trailer_off, SSEC_MP_TRAILER_LEN as u32)
      .await?;
    let (index_off, part_cnt, index_crc) =
      decode_ssec_mp_trailer(&trailer, total_blob_len, SSEC_MP_MIN_HDR_LEN as u64)?;

    let peek_hdr_len = u32::try_from(index_off.min(512))
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "SSECMP01 header peek overflow"))?;
    let mut hdr_buf = self.read_range_checked(obj_key, 0, peek_hdr_len).await?;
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
        .read_range_checked(obj_key, hdr_buf.len() as u64, rem_len)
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
      obj_key,
      index_off,
      idx_total_len,
      "short read on SSECIDX1 index",
    )
    .await?;
    let spans = decode_ssec_mp_index(&idx_bytes, part_cnt, index_crc, hdr_len as u64, index_off)?;
    Ok((upload_id, spans))
  }

  pub(crate) async fn probe_ssec_layout(
    &self,
    obj_key: &ObjKey,
    multipart_parts: u32,
    expected_plain_len: u64,
  ) -> S3Result<SsecObjLayout> {
    let obj_meta = self.obj.head(obj_key).await?;
    let peek_len = u32::try_from(obj_meta.size_byte.min(SSEC_CHUNK_HDR_LEN as u64))
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "SSE-C peek length overflow"))?;
    let hdr = if peek_len > 0 {
      read_range_checked_with(
        &self.obj,
        obj_key,
        0,
        peek_len,
        "short read probing SSE-C container header",
      )
      .await?
    } else {
      Vec::new()
    };
    if hdr.starts_with(SSEC_CHUNK_MAGIC) {
      let (chunk_plain_len, plain_len) = decode_ssec_chunk_header(&hdr)?;
      if plain_len != expected_plain_len {
        return Err(S3Error::new(
          S3ErrCode::InternalError,
          "SSECCK01 header plain_len mismatch against ObjectCurrentRecord.size_byte",
        ));
      }
      return Ok(SsecObjLayout::Chunked {
        chunk_plain_len,
        plain_len,
      });
    }
    if multipart_parts > 0 && hdr.starts_with(SSEC_MP_MAGIC) {
      let (upload_id, spans) = self
        .load_ssec_mp_manifest(obj_key, obj_meta.size_byte)
        .await?;
      let total_plain = spans
        .last()
        .map_or(0, |s| s.plain_off.saturating_add(s.plain_len));
      if total_plain != expected_plain_len {
        return Err(S3Error::new(
          S3ErrCode::InternalError,
          "SSECMP01 manifest plain length mismatch against ObjectCurrentRecord.size_byte",
        ));
      }
      return Ok(SsecObjLayout::Multipart { upload_id, spans });
    }
    Ok(SsecObjLayout::Legacy {
      total_blob_len: obj_meta.size_byte,
    })
  }
}

const SSEC_COALESCER_OUT_CAP: usize = DEFAULT_CHUNK_BYTE + SSEC_CHUNK_BYTE + 64;

/// Synchronous 64 KiB SSE-C sealer and 256 KiB stream output coalescer.
pub struct SsecChunkCoalescer {
  ssec: Option<([u8; 32], Vec<u8>)>,
  plain_buf: Vec<u8>,
  out_buf: Vec<u8>,
  chunk_idx: u64,
  eof: bool,
  plain_total: u64,
  stored_total: u64,
  crc: Crc32cHasher,
}

impl SsecChunkCoalescer {
  /// Creates a new stream coalescer, prepending the `SSECCK01` header when `ssec` is `Some`.
  #[must_use]
  pub fn new(ssec: Option<([u8; 32], Vec<u8>)>, expected_plain_len: u64) -> Self {
    let mut out_buf = Vec::with_capacity(SSEC_COALESCER_OUT_CAP);
    let plain_buf = if ssec.is_some() {
      let hdr = encode_ssec_chunk_header(SSEC_CHUNK_BYTE as u32, expected_plain_len);
      out_buf.extend_from_slice(&hdr);
      Vec::with_capacity(SSEC_CHUNK_BYTE)
    } else {
      Vec::new()
    };
    Self {
      ssec,
      plain_buf,
      out_buf,
      chunk_idx: 0,
      eof: false,
      plain_total: 0,
      stored_total: 0,
      crc: Crc32cHasher::new(),
    }
  }

  /// Returns `true` once `finish()` has been called.
  #[must_use]
  pub const fn is_eof(&self) -> bool {
    self.eof
  }

  /// Returns total plaintext bytes consumed so far.
  #[must_use]
  pub const fn plain_total(&self) -> u64 {
    self.plain_total
  }

  /// Returns the current buffered byte length of the output staging buffer.
  #[must_use]
  pub const fn out_buf_len(&self) -> usize {
    self.out_buf.len()
  }

  /// Returns the current allocated capacity of the output staging buffer.
  #[must_use]
  pub const fn out_buf_cap(&self) -> usize {
    self.out_buf.capacity()
  }

  /// Returns the current buffered byte length of the plaintext staging buffer.
  #[must_use]
  pub const fn plain_buf_len(&self) -> usize {
    self.plain_buf.len()
  }

  /// Consumes a bounded prefix of `bytes` into the coalescer without exceeding the 256 KiB
  /// output window, returning how many input bytes were accepted.
  pub fn push_plain_step(&mut self, bytes: &[u8]) -> S3Result<usize> {
    if bytes.is_empty() || self.eof || self.out_buf.len() >= DEFAULT_CHUNK_BYTE {
      return Ok(0);
    }
    let Some((key, aad)) = &self.ssec else {
      let need = DEFAULT_CHUNK_BYTE - self.out_buf.len();
      let take = bytes.len().min(need);
      self.out_buf.extend_from_slice(&bytes[..take]);
      self.plain_total = self.plain_total.saturating_add(take as u64);
      return Ok(take);
    };
    let mut consumed = 0usize;
    while consumed < bytes.len() && self.out_buf.len() < DEFAULT_CHUNK_BYTE {
      let rem = &bytes[consumed..];
      if self.plain_buf.is_empty() && rem.len() >= SSEC_CHUNK_BYTE {
        let idx = self.chunk_idx;
        self.chunk_idx += 1;
        let sealed = seal_sse_c_chunk(key, aad, idx, &rem[..SSEC_CHUNK_BYTE])?;
        self.out_buf.extend_from_slice(&sealed);
        self.plain_total = self.plain_total.saturating_add(SSEC_CHUNK_BYTE as u64);
        consumed += SSEC_CHUNK_BYTE;
      } else {
        let need_plain = SSEC_CHUNK_BYTE - self.plain_buf.len();
        let take = rem.len().min(need_plain);
        self.plain_buf.extend_from_slice(&rem[..take]);
        self.plain_total = self.plain_total.saturating_add(take as u64);
        consumed += take;
        if self.plain_buf.len() == SSEC_CHUNK_BYTE {
          let idx = self.chunk_idx;
          self.chunk_idx += 1;
          let sealed = seal_sse_c_chunk(key, aad, idx, &self.plain_buf)?;
          self.out_buf.extend_from_slice(&sealed);
          self.plain_buf.clear();
        }
      }
    }
    Ok(consumed)
  }

  /// Marks end of input and seals any remaining trailing plaintext block (`< 64 KiB`).
  pub fn finish(&mut self) -> S3Result<()> {
    self.eof = true;
    if let Some((key, aad)) = &self.ssec
      && !self.plain_buf.is_empty()
    {
      let idx = self.chunk_idx;
      self.chunk_idx += 1;
      let sealed = seal_sse_c_chunk(key, aad, idx, &self.plain_buf)?;
      self.out_buf.extend_from_slice(&sealed);
      self.plain_buf.clear();
    }
    Ok(())
  }

  /// Pops the next ready `<= DEFAULT_CHUNK_BYTE` output chunk without reallocating/copying the
  /// emitted prefix when `out_buf` is moved out directly.
  pub fn pop_ready_chunk(&mut self) -> Option<Vec<u8>> {
    let avail = self.out_buf.len();
    if avail >= DEFAULT_CHUNK_BYTE || (avail > 0 && self.eof) {
      let take = avail.min(DEFAULT_CHUNK_BYTE);
      let chunk = if take == avail {
        let next = if self.eof {
          Vec::new()
        } else {
          Vec::with_capacity(SSEC_COALESCER_OUT_CAP)
        };
        mem::replace(&mut self.out_buf, next)
      } else {
        let mut next = Vec::with_capacity(SSEC_COALESCER_OUT_CAP);
        next.extend_from_slice(&self.out_buf[take..]);
        self.out_buf.truncate(take);
        mem::replace(&mut self.out_buf, next)
      };
      self.crc.update(&chunk);
      self.stored_total = self.stored_total.saturating_add(chunk.len() as u64);
      Some(chunk)
    } else {
      None
    }
  }

  /// Consumes the coalescer and returns `(crc32c, plain_total, stored_total)`.
  #[must_use]
  pub fn into_stats(self) -> (u32, u64, u64) {
    (self.crc.finalize(), self.plain_total, self.stored_total)
  }
}
