//! S3 `GetObject` and `HeadObject` execution, byte ranges, and streaming SSE-C decryption.

use core::cell::RefCell;
use std::rc::Rc;

use anydb_obj_s3::Placement;
use anydb_spi_kv::{CdcSource, KvStore};
use anydb_spi_obj::{
  ChecksumAlg, DEFAULT_CHUNK_BYTE, MAX_INFLIGHT_CHUNKS, MAX_SMALL_OBJ_BYTE, ObjErr, ObjKey,
  ObjStore, ObjStreamStore, RangeSpec, StreamGetReq,
};
use anydb_spi_tenant::{AuthSession, CapMask};
use crc32c_simd::{Crc32cHasher, crc32c};
use hio::{
  buf::LocalBuf,
  spawn_local,
  srv::{ChunkTx, Ctx, Response, StatusCode, StreamBody},
};

use crate::{
  auth::{CAP_S3_READ, QueryParams, now_ms},
  checksum::{
    SSEC_CHUNK_HDR_LEN, SSEC_CHUNK_MAGIC, SSEC_SEALED_OVERHEAD, SsecChunkSliceReq,
    decode_ssec_chunk_header, open_sse_c, open_sse_c_chunk, open_sse_c_chunked_slice,
    open_sse_c_stored, parse_byte_range, parse_sse_c_headers, ssec_chunk_range_span,
    ssec_object_aad, ssec_part_aad,
  },
  error::{S3ErrCode, S3Error, S3Result},
  meta::{ObjectExtraMeta, S3Store},
  object::{apply_object_headers, check_read_preconditions, validate_object_key},
  ssec_mp::{
    SSEC_MP_MAGIC, SSEC_MP_MIN_HDR_LEN, SSEC_MP_TRAILER_LEN, SsecMpPartSpan, decode_ssec_mp_index,
    decode_ssec_mp_trailer, parse_ssec_mp_header,
  },
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
};

struct SsecMpRangeReq<'a> {
  obj_key: &'a ObjKey,
  ssec_key: &'a [u8; 32],
  part_aad: &'a [u8],
  span: &'a SsecMpPartSpan,
  p_start: u64,
  p_end: u64,
}

struct SsecMpServeSpec {
  obj_key: ObjKey,
  total_blob_len: u64,
  bucket_id: u64,
  ssec_key: [u8; 32],
  status: StatusCode,
  slice_len: u64,
  range_bounds: Option<(u64, u64)>,
  total_plain_len: u64,
}

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Store<B, O, S, L>
{
  pub(crate) async fn read_range_checked(
    &self,
    obj_key: &ObjKey,
    off: u64,
    len: u32,
  ) -> S3Result<Vec<u8>> {
    let bytes = self.obj.range_read(obj_key, RangeSpec { off, len }).await?;
    if bytes.len() != len as usize {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "short read from object store",
      ));
    }
    Ok(bytes)
  }

  async fn read_ssec_mp_part_chunk(
    obj: &O,
    req: &SsecMpRangeReq<'_>,
    out_tx: Option<&ChunkTx>,
    out_buf: &mut Vec<u8>,
  ) -> S3Result<()> {
    let span = req.span;
    if span.chunk_plain_len == 0 {
      let len = u32::try_from(span.stored_len).map_err(|_| {
        S3Error::new(
          S3ErrCode::InvalidRange,
          "legacy SSE-C part exceeds u32 range_read limit",
        )
      })?;
      let sealed = obj
        .range_read(
          req.obj_key,
          RangeSpec {
            off: span.data_off,
            len,
          },
        )
        .await?;
      if sealed.len() != len as usize {
        return Err(S3Error::new(
          S3ErrCode::InternalError,
          "short read for legacy SSE-C part",
        ));
      }
      let plain = open_sse_c(req.ssec_key, req.part_aad, &sealed)?;
      let p_start = usize::try_from(req.p_start)
        .map_err(|_| S3Error::new(S3ErrCode::InvalidRange, "SSE-C part slice start overflow"))?;
      let p_end = usize::try_from(req.p_end)
        .map_err(|_| S3Error::new(S3ErrCode::InvalidRange, "SSE-C part slice end overflow"))?;
      let slice = plain
        .get(p_start..=p_end)
        .ok_or_else(|| S3Error::new(S3ErrCode::InvalidRange, "SSE-C part slice out of bounds"))?;
      if let Some(tx) = out_tx {
        if tx.send(LocalBuf::from_vec(slice.to_vec())).await.is_err() {
          return Ok(());
        }
      } else {
        out_buf.extend_from_slice(slice);
      }
      return Ok(());
    }
    let c = u64::from(span.chunk_plain_len);
    let stride = (SSEC_SEALED_OVERHEAD as u64).saturating_add(c);
    let first_chunk = req.p_start / c;
    let last_chunk = req.p_end / c;
    for idx in first_chunk..=last_chunk {
      let chunk_off = span
        .data_off
        .saturating_add(SSEC_CHUNK_HDR_LEN as u64)
        .saturating_add(idx.saturating_mul(stride));
      let expect_plain = span.plain_len.saturating_sub(idx.saturating_mul(c)).min(c) as usize;
      let need = u32::try_from(SSEC_SEALED_OVERHEAD + expect_plain)
        .map_err(|_| S3Error::new(S3ErrCode::InternalError, "SSE-C chunk size overflow"))?;
      let sealed = obj
        .range_read(
          req.obj_key,
          RangeSpec {
            off: chunk_off,
            len: need,
          },
        )
        .await?;
      if sealed.len() != need as usize {
        return Err(S3Error::new(
          S3ErrCode::InternalError,
          "short read for SSE-C chunk",
        ));
      }
      let plain_chunk = open_sse_c_chunk(req.ssec_key, req.part_aad, idx, &sealed)?;
      let chunk_base = idx.saturating_mul(c);
      let lo = req.p_start.saturating_sub(chunk_base) as usize;
      let hi = (req.p_end + 1)
        .saturating_sub(chunk_base)
        .min(plain_chunk.len() as u64) as usize;
      if lo < hi {
        let slice = plain_chunk.get(lo..hi).ok_or_else(|| {
          S3Error::new(S3ErrCode::InternalError, "SSE-C chunk slice out of bounds")
        })?;
        if let Some(tx) = out_tx {
          if tx.send(LocalBuf::from_vec(slice.to_vec())).await.is_err() {
            return Ok(());
          }
        } else {
          out_buf.extend_from_slice(slice);
        }
      }
    }
    Ok(())
  }

  async fn serve_ssec_multipart_object(&self, spec: SsecMpServeSpec) -> S3Result<Response> {
    let SsecMpServeSpec {
      obj_key,
      total_blob_len,
      bucket_id,
      ssec_key,
      status,
      slice_len,
      range_bounds,
      total_plain_len,
    } = spec;
    let min_len = (SSEC_MP_MIN_HDR_LEN + SSEC_MP_TRAILER_LEN) as u64;
    if total_blob_len < min_len {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "truncated SSECMP01 object",
      ));
    }
    let trailer_off = total_blob_len - SSEC_MP_TRAILER_LEN as u64;
    let trailer = self
      .read_range_checked(&obj_key, trailer_off, SSEC_MP_TRAILER_LEN as u32)
      .await?;
    let (index_off, part_cnt, index_crc) =
      decode_ssec_mp_trailer(&trailer, total_blob_len, SSEC_MP_MIN_HDR_LEN as u64)?;

    let peek_hdr_len = u32::try_from(index_off.min(512))
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "SSECMP01 header peek overflow"))?;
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
    let mut idx_bytes = Vec::with_capacity(
      usize::try_from(idx_total_len)
        .map_err(|_| S3Error::new(S3ErrCode::InternalError, "SSECIDX1 index too large"))?,
    );
    let mut idx_cur = index_off;
    while idx_cur < trailer_off {
      let step = (trailer_off - idx_cur).min(DEFAULT_CHUNK_BYTE as u64);
      let step_u32 = u32::try_from(step)
        .map_err(|_| S3Error::new(S3ErrCode::InternalError, "SSECIDX1 step overflow"))?;
      let chunk = self.read_range_checked(&obj_key, idx_cur, step_u32).await?;
      idx_bytes.extend_from_slice(&chunk);
      idx_cur = idx_cur.saturating_add(chunk.len() as u64);
    }
    let spans = decode_ssec_mp_index(&idx_bytes, part_cnt, index_crc, hdr_len as u64, index_off)?;

    if total_plain_len == 0 {
      return Ok(Response::from_vec(status, Vec::new()));
    }
    let (start, end) = range_bounds.unwrap_or((0, total_plain_len.saturating_sub(1)));
    let first_idx = spans.partition_point(|s| s.plain_off.saturating_add(s.plain_len) <= start);
    let mut matching = Vec::new();
    for span in spans.iter().skip(first_idx) {
      if span.plain_off > end {
        break;
      }
      if span.plain_len > 0 {
        matching.push(*span);
      }
    }

    if slice_len <= MAX_SMALL_OBJ_BYTE as u64 {
      let mut out = Vec::with_capacity(slice_len as usize);
      for span in &matching {
        let p_start = start.saturating_sub(span.plain_off);
        let p_end = end.saturating_sub(span.plain_off).min(span.plain_len - 1);
        let part_aad = ssec_part_aad(bucket_id, &upload_id, span.part_num);
        Self::read_ssec_mp_part_chunk(
          &self.obj,
          &SsecMpRangeReq {
            obj_key: &obj_key,
            ssec_key: &ssec_key,
            part_aad: &part_aad,
            span,
            p_start,
            p_end,
          },
          None,
          &mut out,
        )
        .await?;
      }
      return Ok(Response::from_vec(status, out));
    }

    let (tx, stream_body) = StreamBody::channel(8);
    let obj = self.obj.clone();
    spawn_local(async move {
      let mut unused = Vec::new();
      for span in &matching {
        let p_start = start.saturating_sub(span.plain_off);
        let p_end = end.saturating_sub(span.plain_off).min(span.plain_len - 1);
        let part_aad = ssec_part_aad(bucket_id, &upload_id, span.part_num);
        if let Err(err) = Self::read_ssec_mp_part_chunk(
          &obj,
          &SsecMpRangeReq {
            obj_key: &obj_key,
            ssec_key: &ssec_key,
            part_aad: &part_aad,
            span,
            p_start,
            p_end,
          },
          Some(&tx),
          &mut unused,
        )
        .await
        {
          log::error!("s3 SSE-C multipart stream read failed: {}", err.message());
          tx.abort();
          break;
        }
      }
      drop(tx);
    })
    .detach();
    Ok(Response::stream_with(status, stream_body))
  }

  /// `GET` / `HEAD /{bucket}/{key}` with `versionId`, `Range`, conditionals, SSE-C, and streaming.
  pub async fn get_or_head_object<G>(
    &self,
    ctx: &Ctx<G>,
    session: &AuthSession,
    bucket: &str,
    key: &str,
    query: &QueryParams,
    is_head: bool,
  ) -> S3Result<Response> {
    validate_object_key(key)?;
    let res = self
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_READ))
      .await?;
    let req_vid = query.get("versionId");
    let Some((cur, ex, is_delete_marker)) = self
      .load_object_by_version(res.resource_id, key, req_vid)
      .await?
    else {
      if let Some(dm_vid) = self.latest_is_delete_marker(res.resource_id, key).await? {
        return Ok(
          S3Error::new(S3ErrCode::NoSuchKey, "object key does not exist")
            .into_response(ctx.method(), ctx.head().path(), "s3-dm")
            .header("x-amz-delete-marker", "true")
            .header("x-amz-version-id", dm_vid),
        );
      }
      return Err(S3Error::new(
        S3ErrCode::NoSuchKey,
        "object key does not exist",
      ));
    };
    if is_delete_marker {
      let dm_vid = ex.as_ref().map_or("", |e| e.version_id.as_str());
      return Ok(
        S3Error::new(
          S3ErrCode::MethodNotAllowed,
          "The specified method is not allowed against this resource.",
        )
        .into_response(ctx.method(), ctx.head().path(), "s3-dm")
        .header("x-amz-delete-marker", "true")
        .header("x-amz-version-id", dm_vid.to_owned()),
      );
    }

    let req_ssec = parse_sse_c_headers(ctx, false)?;
    if let Some(extra) = ex.as_ref().filter(|e| !e.sse_c_alg.is_empty()) {
      let Some(ssec) = &req_ssec else {
        return Err(S3Error::new(
          S3ErrCode::InvalidRequest,
          "object was encrypted with SSE-C; customer key headers required",
        ));
      };
      if ssec.key_md5_b64 != extra.sse_c_key_md5 {
        return Err(S3Error::new(
          S3ErrCode::AccessDenied,
          "SSE-C customer key MD5 mismatch",
        ));
      }
    } else if req_ssec.is_some() {
      return Err(S3Error::new(
        S3ErrCode::InvalidRequest,
        "object is not encrypted with SSE-C",
      ));
    }

    let etag = ex
      .as_ref()
      .map_or_else(|| format!("{:016x}", cur.etag), ObjectExtraMeta::etag_str);

    if let Some(cond_resp) = check_read_preconditions(ctx, &etag, cur.updated_ms, false)? {
      return Ok(cond_resp);
    }

    let range_bounds = if let Some(range_hdr) = ctx.header("range") {
      match parse_byte_range(range_hdr, cur.size_byte) {
        Ok(bounds) => Some(bounds),
        Err(err) => {
          return Ok(
            err
              .into_response(ctx.method(), ctx.head().path(), "s3-range")
              .header("content-range", format!("bytes */{}", cur.size_byte)),
          );
        }
      }
    } else {
      None
    };

    let (status, slice_len) = match range_bounds {
      Some((start, end)) => (StatusCode::from_u16(206), end - start + 1),
      None => (StatusCode::OK, cur.size_byte),
    };

    if is_head {
      let mut resp = Response::new(status).without_body_content_length(slice_len);
      if let Some((start, end)) = range_bounds {
        resp = resp.header(
          "content-range",
          format!("bytes {start}-{end}/{}", cur.size_byte),
        );
      }
      self.record_read_usage(session.tenant_id, &res, 0, now_ms());
      return Ok(apply_object_headers(
        resp,
        query,
        &etag,
        cur.updated_ms,
        ex.as_ref(),
      ));
    }

    if let Some(ssec) = &req_ssec {
      let mut resp = if cur.placement == Placement::Inline {
        let mp_parts = ex.as_ref().map_or(0, |e| e.multipart_parts);
        let plain = open_sse_c_stored(&ssec.key, res.resource_id, key, mp_parts, &cur.inline_data)?;
        let payload = match range_bounds {
          Some((start, end)) => plain
            .get(start as usize..=end as usize)
            .ok_or_else(|| S3Error::new(S3ErrCode::InvalidRange, "SSE-C slice out of bounds"))?
            .to_vec(),
          None => plain,
        };
        Response::from_vec(status, payload)
      } else {
        let extra = ex.as_ref().ok_or_else(|| {
          S3Error::new(
            S3ErrCode::InternalError,
            "missing ObjectExtraMeta for out-of-line object",
          )
        })?;
        let obj_key = ObjKey::parse(&extra.obj_key)?;
        let obj_meta = self.obj.head(&obj_key).await?;
        let peek_len = u32::try_from(obj_meta.size_byte.min(SSEC_CHUNK_HDR_LEN as u64))
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "SSE-C peek length overflow"))?;
        let hdr = if peek_len > 0 {
          self.read_range_checked(&obj_key, 0, peek_len).await?
        } else {
          Vec::new()
        };
        if hdr.starts_with(SSEC_CHUNK_MAGIC) {
          let (chunk_plain_len, plain_len) = decode_ssec_chunk_header(&hdr)?;
          let (start, end) = range_bounds.unwrap_or((0, plain_len.saturating_sub(1)));
          let base_aad = ssec_object_aad(res.resource_id, key);
          if plain_len == 0 {
            Response::from_vec(status, Vec::new())
          } else if slice_len <= MAX_SMALL_OBJ_BYTE as u64 {
            let (first_chunk, _last_chunk, sealed_off, sealed_len) =
              ssec_chunk_range_span(plain_len, chunk_plain_len, start, end);
            let need = u32::try_from(sealed_len)
              .map_err(|_| S3Error::new(S3ErrCode::InvalidRange, "SSE-C range too large"))?;
            let sealed_slice = self.read_range_checked(&obj_key, sealed_off, need).await?;
            let payload = open_sse_c_chunked_slice(
              &ssec.key,
              &base_aad,
              &SsecChunkSliceReq {
                chunk_plain_len,
                plain_len,
                first_chunk,
                start,
                end,
              },
              &sealed_slice,
            )?;
            Response::from_vec(status, payload)
          } else {
            let (first_chunk, last_chunk, _off, _len) =
              ssec_chunk_range_span(plain_len, chunk_plain_len, start, end);
            let (tx, stream_body) = StreamBody::channel(8);
            let obj = self.obj.clone();
            let ssec_key = ssec.key;
            spawn_local(async move {
              let c = u64::from(chunk_plain_len);
              let stride = (SSEC_SEALED_OVERHEAD as u64).saturating_add(c);
              for idx in first_chunk..=last_chunk {
                let chunk_off =
                  (SSEC_CHUNK_HDR_LEN as u64).saturating_add(idx.saturating_mul(stride));
                let expect_plain = plain_len.saturating_sub(idx.saturating_mul(c)).min(c) as usize;
                let Ok(need) = u32::try_from(SSEC_SEALED_OVERHEAD + expect_plain) else {
                  log::error!("s3 SSE-C stream chunk size overflow");
                  tx.abort();
                  break;
                };
                let sealed = match obj
                  .range_read(
                    &obj_key,
                    RangeSpec {
                      off: chunk_off,
                      len: need,
                    },
                  )
                  .await
                {
                  Ok(buf) if buf.len() == need as usize => buf,
                  Ok(_) => {
                    log::error!("s3 SSE-C stream short read");
                    tx.abort();
                    break;
                  }
                  Err(err) => {
                    log::error!("s3 SSE-C stream read failed: {err}");
                    tx.abort();
                    break;
                  }
                };
                let plain_chunk = match open_sse_c_chunk(&ssec_key, &base_aad, idx, &sealed) {
                  Ok(p) => p,
                  Err(err) => {
                    log::error!("s3 SSE-C stream decrypt failed: {}", err.message());
                    tx.abort();
                    break;
                  }
                };
                let chunk_base = idx.saturating_mul(c);
                let lo = start.saturating_sub(chunk_base) as usize;
                let hi = (end + 1)
                  .saturating_sub(chunk_base)
                  .min(plain_chunk.len() as u64) as usize;
                if lo < hi
                  && let Some(slice) = plain_chunk.get(lo..hi)
                  && tx.send(LocalBuf::from_vec(slice.to_vec())).await.is_err()
                {
                  break;
                }
              }
              drop(tx);
            })
            .detach();
            Response::stream_with(status, stream_body)
          }
        } else if extra.multipart_parts > 0 && hdr.starts_with(SSEC_MP_MAGIC) {
          self
            .serve_ssec_multipart_object(SsecMpServeSpec {
              obj_key,
              total_blob_len: obj_meta.size_byte,
              bucket_id: res.resource_id,
              ssec_key: ssec.key,
              status,
              slice_len,
              range_bounds,
              total_plain_len: cur.size_byte,
            })
            .await?
        } else {
          let sealed = self.obj.get(&obj_key).await?.data;
          let plain = open_sse_c_stored(
            &ssec.key,
            res.resource_id,
            key,
            extra.multipart_parts,
            &sealed,
          )?;
          let payload = match range_bounds {
            Some((start, end)) => plain
              .get(start as usize..=end as usize)
              .ok_or_else(|| S3Error::new(S3ErrCode::InvalidRange, "SSE-C slice out of bounds"))?
              .to_vec(),
            None => plain,
          };
          Response::from_vec(status, payload)
        }
      };
      if let Some((start, end)) = range_bounds {
        resp = resp.header(
          "content-range",
          format!("bytes {start}-{end}/{}", cur.size_byte),
        );
      }
      self.record_read_usage(session.tenant_id, &res, slice_len, now_ms());
      return Ok(apply_object_headers(
        resp,
        query,
        &etag,
        cur.updated_ms,
        ex.as_ref(),
      ));
    }

    if cur.placement == Placement::Inline {
      let payload = match range_bounds {
        Some((start, end)) => cur
          .inline_data
          .get(start as usize..=end as usize)
          .ok_or_else(|| S3Error::new(S3ErrCode::InvalidRange, "inline slice out of bounds"))?
          .to_vec(),
        None => cur.inline_data,
      };
      let mut resp = Response::from_vec(status, payload);
      if let Some((start, end)) = range_bounds {
        resp = resp.header(
          "content-range",
          format!("bytes {start}-{end}/{}", cur.size_byte),
        );
      }
      self.record_read_usage(session.tenant_id, &res, slice_len, now_ms());
      return Ok(apply_object_headers(
        resp,
        query,
        &etag,
        cur.updated_ms,
        ex.as_ref(),
      ));
    }

    let extra = ex.as_ref().ok_or_else(|| {
      S3Error::new(
        S3ErrCode::InternalError,
        "missing ObjectExtraMeta for out-of-line object",
      )
    })?;
    let obj_key = ObjKey::parse(&extra.obj_key)?;
    if slice_len <= MAX_SMALL_OBJ_BYTE as u64 {
      let payload = match range_bounds {
        Some((start, _end)) => {
          let len = u32::try_from(slice_len)
            .map_err(|_| S3Error::new(S3ErrCode::InvalidRange, "range exceeds u32"))?;
          self
            .obj
            .range_read(&obj_key, RangeSpec { off: start, len })
            .await?
        }
        None => {
          let obj_data = self.obj.get(&obj_key).await?;
          if extra.crc32c != 0 && crc32c(&obj_data.data) != extra.crc32c {
            return Err(S3Error::new(
              S3ErrCode::InternalError,
              "object payload failed CRC32C integrity check",
            ));
          }
          obj_data.data
        }
      };
      let mut resp = Response::from_vec(status, payload);
      if let Some((start, end)) = range_bounds {
        resp = resp.header(
          "content-range",
          format!("bytes {start}-{end}/{}", cur.size_byte),
        );
      }
      self.record_read_usage(session.tenant_id, &res, slice_len, now_ms());
      return Ok(apply_object_headers(
        resp,
        query,
        &etag,
        cur.updated_ms,
        Some(extra),
      ));
    }

    let expected_crc = if range_bounds.is_none() && extra.crc32c != 0 {
      let obj_meta = self.obj.head(&obj_key).await?;
      if obj_meta.size_byte != cur.size_byte
        || (obj_meta.checksum.alg == ChecksumAlg::Crc32c && obj_meta.checksum.value != extra.crc32c)
      {
        return Err(S3Error::new(
          S3ErrCode::InternalError,
          "object payload failed pre-stream integrity check",
        ));
      }
      Some(extra.crc32c)
    } else {
      None
    };
    let (tx, stream_body) = StreamBody::channel(8);
    let obj = self.obj.clone();
    let window_byte = self.stream_range_window_bytes.get();
    spawn_local(async move {
      let hasher = Rc::new(RefCell::new(Crc32cHasher::new()));
      let res = if let Some((start, end)) = range_bounds {
        stream_obj_range_windows(&obj, &obj_key, start, end, window_byte, &tx).await
      } else {
        let hasher_cb = Rc::clone(&hasher);
        let tx_chunk = tx.clone();
        let req = StreamGetReq {
          key: obj_key,
          range: None,
          chunk_byte: DEFAULT_CHUNK_BYTE,
          max_inflight: MAX_INFLIGHT_CHUNKS,
        };
        obj
          .get_stream(req, move |chunk| {
            let tx_inner = tx_chunk.clone();
            if expected_crc.is_some() {
              hasher_cb.borrow_mut().update(&chunk);
            }
            async move {
              tx_inner
                .send(LocalBuf::from_vec(chunk))
                .await
                .map_err(|_| ObjErr::Cancelled)
            }
          })
          .await
      };
      if let Err(err) = res {
        if !matches!(err, ObjErr::Cancelled) {
          log::error!("s3 get_stream failed: {err}");
          tx.abort();
        }
      } else if let Some(expected) = expected_crc
        && hasher.borrow().clone().finalize() != expected
      {
        log::error!("s3 streamed object CRC32C mismatch");
        tx.abort();
      }
      drop(tx);
    })
    .detach();

    let mut resp = Response::stream_with(status, stream_body);
    if let Some((start, end)) = range_bounds {
      resp = resp.header(
        "content-range",
        format!("bytes {start}-{end}/{}", cur.size_byte),
      );
    }
    self.record_read_usage(session.tenant_id, &res, slice_len, now_ms());
    Ok(apply_object_headers(
      resp,
      query,
      &etag,
      cur.updated_ms,
      Some(extra),
    ))
  }
}

async fn stream_obj_range_windows<O: ObjStore + ObjStreamStore + Clone + 'static>(
  obj: &O,
  obj_key: &ObjKey,
  start: u64,
  end: u64,
  window_byte: u64,
  tx: &ChunkTx,
) -> Result<u64, ObjErr> {
  let capped_win = window_byte.clamp(1, u64::from(u32::MAX));
  let mut pos = start;
  let mut sent_total = 0u64;
  while pos <= end {
    let win_len = (end - pos).min(capped_win - 1) + 1;
    let len =
      u32::try_from(win_len).map_err(|_| ObjErr::InvalidArg("range window overflow".into()))?;
    let tx_chunk = tx.clone();
    let req = StreamGetReq {
      key: obj_key.clone(),
      range: Some(RangeSpec { off: pos, len }),
      chunk_byte: DEFAULT_CHUNK_BYTE,
      max_inflight: MAX_INFLIGHT_CHUNKS,
    };
    let sent = obj
      .get_stream(req, move |chunk| {
        let tx_inner = tx_chunk.clone();
        async move {
          tx_inner
            .send(LocalBuf::from_vec(chunk))
            .await
            .map_err(|_| ObjErr::Cancelled)
        }
      })
      .await?;
    sent_total = sent_total.saturating_add(sent);
    match pos.checked_add(win_len) {
      Some(next) if next <= end => pos = next,
      _ => break,
    }
  }
  Ok(sent_total)
}
