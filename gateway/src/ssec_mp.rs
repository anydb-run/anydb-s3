//! Chunked AEAD multipart container (`CHKMP001` + `CHKIDX01` trailer) encoding and range streaming.

use core::str::from_utf8;

use anydb_spi_kv::{CdcSource, KvStore};
use anydb_spi_obj::{DEFAULT_CHUNK_BYTE, ObjKey, ObjStore, ObjStreamStore, RangeSpec};
use chunk_aead::{
  CHUNK_HDR_LEN, CHUNK_MAGIC, ChunkHeader, MP_MAGIC, MP_MIN_HDR_LEN, MP_TRAILER_LEN, PartSpan,
  decode_mp_header, decode_mp_index, decode_mp_trailer, mp_header_len, open_chunked_all,
  open_chunked_slice,
};
use hio::{buf::LocalBuf, srv::ChunkTx};

use crate::{
  checksum::{map_chunk_err, sse_part_aad},
  error::{S3ErrCode, S3Error, S3Result},
  meta::{S3Store, SseAlg},
  multipart::MAX_PART_NUMBER,
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
};

pub(crate) fn decode_and_check_chunk_header(
  raw: &[u8],
  expected_plain_len: u64,
) -> S3Result<ChunkHeader> {
  if raw.len() < CHUNK_HDR_LEN || !raw.starts_with(CHUNK_MAGIC) {
    return Err(S3Error::new(
      S3ErrCode::InternalError,
      "corrupt CHKAEAD1 header",
    ));
  }
  let hdr = ChunkHeader::decode(raw).map_err(map_chunk_err)?;
  if hdr.plain_len != expected_plain_len {
    return Err(S3Error::new(
      S3ErrCode::InternalError,
      "CHKAEAD1 header plain_len mismatch against ObjectCurrentRecord.size_byte",
    ));
  }
  Ok(hdr)
}

pub(crate) struct ChunkedOpenReq<'a> {
  pub key: &'a [u8; 32],
  pub bucket_id: u64,
  pub obj_key: &'a str,
  pub sse_alg: SseAlg,
  pub kms_key_id: &'a str,
  pub aad: &'a [u8],
  pub multipart_parts: u32,
  pub expected_plain_len: Option<u64>,
}

pub(crate) fn open_chunked_stored_checked(
  req: &ChunkedOpenReq<'_>,
  raw: &[u8],
) -> S3Result<Vec<u8>> {
  let plain = if raw.starts_with(CHUNK_MAGIC) {
    let hdr = ChunkHeader::decode(raw).map_err(map_chunk_err)?;
    if let Some(exp) = req.expected_plain_len
      && hdr.plain_len != exp
    {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "inline CHKAEAD1 header plain_len mismatch against ObjectCurrentRecord.size_byte",
      ));
    }
    let mut out = Vec::new();
    open_chunked_all(req.key, req.aad, raw, &mut out).map_err(map_chunk_err)?;
    out
  } else if req.multipart_parts > 0 && raw.starts_with(MP_MAGIC) {
    open_ssec_mp_inline(req, raw)?
  } else {
    return Err(S3Error::new(
      S3ErrCode::InternalError,
      "corrupt or unrecognized encrypted container",
    ));
  };
  if let Some(exp) = req.expected_plain_len
    && plain.len() as u64 != exp
  {
    return Err(S3Error::new(
      S3ErrCode::InternalError,
      "decrypted plaintext length mismatch against ObjectCurrentRecord.size_byte",
    ));
  }
  Ok(plain)
}

pub(crate) fn open_ssec_mp_inline(req: &ChunkedOpenReq<'_>, raw: &[u8]) -> S3Result<Vec<u8>> {
  let (tag, hdr_cnt, hdr_len) = decode_mp_header(raw).map_err(map_chunk_err)?;
  let upload_id = from_utf8(tag)
    .map_err(|_| S3Error::new(S3ErrCode::InternalError, "invalid UTF-8 CHKMP001 upload_id"))?;
  let total_len = raw.len() as u64;
  let trailer_start = raw
    .len()
    .checked_sub(MP_TRAILER_LEN)
    .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "truncated CHKMP001 trailer"))?;
  let trailer_bytes = raw
    .get(trailer_start..)
    .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "missing CHKMP001 trailer"))?;
  let trailer = decode_mp_trailer(trailer_bytes, total_len, hdr_len as u64, MAX_PART_NUMBER)
    .map_err(map_chunk_err)?;
  if trailer.part_cnt != hdr_cnt {
    return Err(S3Error::new(
      S3ErrCode::InternalError,
      "CHKMP001 header and trailer part count mismatch",
    ));
  }
  let idx_start = usize::try_from(trailer.index_off)
    .map_err(|_| S3Error::new(S3ErrCode::InternalError, "CHKIDX01 index_off overflow"))?;
  let idx_bytes = raw
    .get(idx_start..trailer_start)
    .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "truncated CHKIDX01 index"))?;
  let hdr_bytes = raw
    .get(..hdr_len)
    .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "truncated CHKMP001 header"))?;
  let entries = decode_mp_index(hdr_bytes, idx_bytes, &trailer).map_err(map_chunk_err)?;
  let idx_plain_len = entries
    .last()
    .map_or(0, |s| s.plain_off.saturating_add(s.plain_len));
  if let Some(exp) = req.expected_plain_len
    && idx_plain_len != exp
  {
    return Err(S3Error::new(
      S3ErrCode::InternalError,
      "inline CHKMP01 index total plaintext length mismatch against ObjectCurrentRecord.size_byte",
    ));
  }
  let cap = usize::try_from(idx_plain_len)
    .map_err(|_| S3Error::new(S3ErrCode::InternalError, "CHKMP001 plain len overflow"))?;
  let mut plain = Vec::with_capacity(cap);
  for entry in entries {
    let start = usize::try_from(entry.data_off)
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "CHKMP001 part start overflow"))?;
    let end = usize::try_from(entry.data_off.saturating_add(entry.stored_len))
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "CHKMP001 part end overflow"))?;
    let part_slice = raw
      .get(start..end)
      .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "truncated CHKMP001 part slice"))?;
    let hdr = decode_and_check_chunk_header(part_slice, entry.plain_len)?;
    let exp_stored = hdr.total_sealed_len().map_err(map_chunk_err)?;
    if entry.stored_len != exp_stored {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "inline CHKMP001 part stored length mismatch against CHKIDX01",
      ));
    }
    let part_aad = sse_part_aad(
      req.bucket_id,
      req.obj_key,
      req.sse_alg,
      req.kms_key_id,
      upload_id,
      entry.part_num,
    );
    open_chunked_all(req.key, &part_aad, part_slice, &mut plain).map_err(map_chunk_err)?;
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
    cur = cur
      .checked_add(u64::from(len))
      .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "copy read offset overflow"))?;
  }
  Ok(out)
}

pub(crate) struct SsecChunkSpanReq<'a> {
  pub obj_key: &'a ObjKey,
  pub ssec_key: &'a [u8; 32],
  pub aad: &'a [u8],
  pub data_off: u64,
  pub hdr: ChunkHeader,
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
  if req.hdr.plain_len == 0 || req.p_start > req.p_end {
    return Ok(true);
  }
  if req.hdr.chunk_plain_len == 0 {
    return Err(S3Error::new(
      S3ErrCode::InternalError,
      "invalid zero chunk_plain_len in CHKAEAD1 header",
    ));
  }
  if req.p_end >= req.hdr.plain_len {
    return Err(S3Error::new(
      S3ErrCode::InvalidRange,
      "chunked AEAD range exceeds plaintext length",
    ));
  }

  let c = u64::from(req.hdr.chunk_plain_len);
  let first_chunk = req.p_start / c;
  let last_chunk = req.p_end / c;
  let win_chunks = (DEFAULT_CHUNK_BYTE as u64 / c).max(1);
  if let SsecChunkSink::Buf(out_buf) = &mut sink
    && let Some(span_len) = req
      .p_end
      .checked_sub(req.p_start)
      .and_then(|d| d.checked_add(1))
    && let Ok(cap) = usize::try_from(span_len)
  {
    out_buf.reserve(cap);
  }

  let mut chunk_idx = first_chunk;
  while chunk_idx <= last_chunk {
    let end_chunk = chunk_idx
      .checked_add(win_chunks - 1)
      .map_or(last_chunk, |v| v.min(last_chunk));
    let win_plain_start = chunk_idx
      .checked_mul(c)
      .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "chunked AEAD offset overflow"))?;
    let c_start = req.p_start.max(win_plain_start);
    let c_end = end_chunk
      .checked_add(1)
      .and_then(|next| next.checked_mul(c))
      .map_or(req.p_end, |limit| req.p_end.min(limit - 1));
    if c_start <= c_end {
      let (slice_req, span) = req.hdr.slice_req(c_start, c_end).map_err(map_chunk_err)?;
      let need = u32::try_from(span.sealed_len)
        .map_err(|_| S3Error::new(S3ErrCode::InternalError, "chunked AEAD span overflow"))?;
      let read_off = req.data_off.checked_add(span.sealed_off).ok_or_else(|| {
        S3Error::new(
          S3ErrCode::InternalError,
          "chunked AEAD read offset overflow",
        )
      })?;
      let sealed = read_range_checked_with(
        obj,
        req.obj_key,
        read_off,
        need,
        "short read for chunked AEAD window",
      )
      .await?;
      match &mut sink {
        SsecChunkSink::Stream(tx) => {
          let mut plain = Vec::new();
          open_chunked_slice(req.ssec_key, req.aad, slice_req, &sealed, &mut plain)
            .map_err(map_chunk_err)?;
          if tx.send(LocalBuf::from_vec(plain)).await.is_err() {
            return Ok(false);
          }
        }
        SsecChunkSink::Buf(out_buf) => {
          open_chunked_slice(req.ssec_key, req.aad, slice_req, &sealed, out_buf)
            .map_err(map_chunk_err)?;
        }
      }
    }
    match end_chunk.checked_add(1) {
      Some(next) if next <= last_chunk => chunk_idx = next,
      _ => break,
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
    hdr: ChunkHeader,
  },
  Multipart {
    upload_id: String,
    spans: Vec<PartSpan>,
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
    mut hdr_buf: Vec<u8>,
  ) -> S3Result<(String, Vec<PartSpan>)> {
    let min_len = (MP_MIN_HDR_LEN + MP_TRAILER_LEN) as u64;
    if total_blob_len < min_len {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "truncated CHKMP001 object",
      ));
    }
    let trailer_off = total_blob_len - MP_TRAILER_LEN as u64;
    let trailer_bytes = self
      .read_range_checked(obj_key, trailer_off, MP_TRAILER_LEN as u32)
      .await?;
    let trailer = decode_mp_trailer(
      &trailer_bytes,
      total_blob_len,
      MP_MIN_HDR_LEN as u64,
      MAX_PART_NUMBER,
    )
    .map_err(map_chunk_err)?;

    let hdr_len = mp_header_len(&hdr_buf).map_err(map_chunk_err)?;
    if hdr_len as u64 > trailer.index_off {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "CHKMP001 header overlaps trailer index",
      ));
    }
    if hdr_buf.len() < hdr_len {
      let rem_len = u32::try_from(hdr_len - hdr_buf.len())
        .map_err(|_| S3Error::new(S3ErrCode::InternalError, "CHKMP001 header tail overflow"))?;
      let tail = self
        .read_range_checked(obj_key, hdr_buf.len() as u64, rem_len)
        .await?;
      hdr_buf.extend_from_slice(&tail);
    }
    let hdr_exact = &hdr_buf[..hdr_len];
    let (tag, hdr_cnt, _) = decode_mp_header(hdr_exact).map_err(map_chunk_err)?;
    if hdr_cnt != trailer.part_cnt {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "CHKMP001 header and trailer count mismatch",
      ));
    }
    let upload_id = from_utf8(tag)
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "invalid UTF-8 CHKMP001 upload_id"))?
      .to_owned();

    let idx_total_len = trailer_off
      .checked_sub(trailer.index_off)
      .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "CHKIDX01 range underflow"))?;
    let idx_bytes = read_range_vec(
      &self.obj,
      obj_key,
      trailer.index_off,
      idx_total_len,
      "short read on CHKIDX01 index",
    )
    .await?;
    let spans = decode_mp_index(hdr_exact, &idx_bytes, &trailer).map_err(map_chunk_err)?;
    Ok((upload_id, spans))
  }

  pub(crate) async fn load_part_chunk_header(
    &self,
    obj_key: &ObjKey,
    span: &PartSpan,
  ) -> S3Result<ChunkHeader> {
    let hdr_raw = read_range_checked_with(
      &self.obj,
      obj_key,
      span.data_off,
      CHUNK_HDR_LEN as u32,
      "short read on multipart part CHKAEAD1 header",
    )
    .await?;
    let hdr = decode_and_check_chunk_header(&hdr_raw, span.plain_len)?;
    let exp_stored = hdr.total_sealed_len().map_err(map_chunk_err)?;
    if span.stored_len != exp_stored {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "CHKMP001 part stored length mismatch against CHKIDX01",
      ));
    }
    Ok(hdr)
  }

  pub(crate) async fn probe_ssec_layout(
    &self,
    obj_key: &ObjKey,
    multipart_parts: u32,
    expected_plain_len: u64,
  ) -> S3Result<SsecObjLayout> {
    let obj_meta = self.obj.head(obj_key).await?;
    let peek_cap = 512_u64.max(CHUNK_HDR_LEN as u64);
    let peek_len = u32::try_from(obj_meta.size_byte.min(peek_cap))
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "CHKAEAD1 peek length overflow"))?;
    let hdr_raw = if peek_len > 0 {
      read_range_checked_with(
        &self.obj,
        obj_key,
        0,
        peek_len,
        "short read probing encrypted container header",
      )
      .await?
    } else {
      Vec::new()
    };
    if hdr_raw.starts_with(CHUNK_MAGIC) {
      let hdr = decode_and_check_chunk_header(&hdr_raw, expected_plain_len)?;
      return Ok(SsecObjLayout::Chunked { hdr });
    }
    if multipart_parts > 0 && hdr_raw.starts_with(MP_MAGIC) {
      let (upload_id, spans) = self
        .load_ssec_mp_manifest(obj_key, obj_meta.size_byte, hdr_raw)
        .await?;
      let total_plain = spans
        .last()
        .map_or(0, |s| s.plain_off.saturating_add(s.plain_len));
      if total_plain != expected_plain_len {
        return Err(S3Error::new(
          S3ErrCode::InternalError,
          "CHKMP001 manifest plain length mismatch against ObjectCurrentRecord.size_byte",
        ));
      }
      return Ok(SsecObjLayout::Multipart { upload_id, spans });
    }
    Err(S3Error::new(
      S3ErrCode::InternalError,
      "corrupt or unrecognized encrypted object container",
    ))
  }
}
