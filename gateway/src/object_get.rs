//! S3 `GetObject` and `HeadObject` execution, byte ranges, and streaming SSE-C decryption.

use core::str::from_utf8;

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
  object::validate_object_key,
  object_version::{apply_object_headers, check_read_preconditions},
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
};

/// Shared zero-filled static slice for `HEAD` responses up to `MAX_SMALL_OBJ_BYTE` with zero heap allocation.
static HEAD_ZERO_PAGE: [u8; MAX_SMALL_OBJ_BYTE] = [0u8; MAX_SMALL_OBJ_BYTE];

struct SsecMpPartSpan {
  part_num: u32,
  data_off: u64,
  stored_len: u64,
  plain_off: u64,
  plain_len: u64,
  chunk_plain_len: u32,
  is_chunked: bool,
}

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
  async fn read_ssec_mp_part_chunk(
    obj: &O,
    req: &SsecMpRangeReq<'_>,
    out_tx: Option<&ChunkTx>,
    out_buf: &mut Vec<u8>,
  ) -> S3Result<()> {
    let span = req.span;
    if !span.is_chunked {
      let len = u32::try_from(span.stored_len)
        .map_err(|_| S3Error::new(S3ErrCode::InvalidRange, "legacy SSE-C part too large"))?;
      let sealed = obj
        .range_read(
          req.obj_key,
          RangeSpec {
            off: span.data_off,
            len,
          },
        )
        .await?;
      let plain = open_sse_c(req.ssec_key, req.part_aad, &sealed)?;
      let slice = &plain[req.p_start as usize..=req.p_end as usize];
      if let Some(tx) = out_tx {
        let _ = tx.send(LocalBuf::from_vec(slice.to_vec())).await;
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
      let need = SSEC_SEALED_OVERHEAD + expect_plain;
      let sealed = obj
        .range_read(
          req.obj_key,
          RangeSpec {
            off: chunk_off,
            len: need as u32,
          },
        )
        .await?;
      let plain_chunk = open_sse_c_chunk(req.ssec_key, req.part_aad, idx, &sealed)?;
      let chunk_base = idx.saturating_mul(c);
      let lo = req.p_start.saturating_sub(chunk_base) as usize;
      let hi = (req.p_end + 1)
        .saturating_sub(chunk_base)
        .min(plain_chunk.len() as u64) as usize;
      if lo < hi {
        if let Some(tx) = out_tx {
          if tx
            .send(LocalBuf::from_vec(plain_chunk[lo..hi].to_vec()))
            .await
            .is_err()
          {
            return Ok(());
          }
        } else {
          out_buf.extend_from_slice(&plain_chunk[lo..hi]);
        }
      }
    }
    Ok(())
  }

  async fn serve_ssec_multipart_object(&self, spec: SsecMpServeSpec) -> S3Result<Response> {
    let SsecMpServeSpec {
      obj_key,
      bucket_id,
      ssec_key,
      status,
      slice_len,
      range_bounds,
      total_plain_len,
    } = spec;
    let head14 = self
      .obj
      .range_read(&obj_key, RangeSpec { off: 0, len: 10 })
      .await?;
    let uid_len = usize::from(u16::from_be_bytes([head14[8], head14[9]]));
    let uid_and_cnt = self
      .obj
      .range_read(
        &obj_key,
        RangeSpec {
          off: 10,
          len: (uid_len + 4) as u32,
        },
      )
      .await?;
    let upload_id = from_utf8(&uid_and_cnt[..uid_len])
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "invalid UTF-8 upload id"))?
      .to_owned();
    let count = u32::from_be_bytes([
      uid_and_cnt[uid_len],
      uid_and_cnt[uid_len + 1],
      uid_and_cnt[uid_len + 2],
      uid_and_cnt[uid_len + 3],
    ]) as usize;

    let mut pos = 14 + uid_len as u64;
    let mut plain_off = 0u64;
    let mut spans = Vec::with_capacity(count);
    for _ in 0..count {
      let phdr = self
        .obj
        .range_read(&obj_key, RangeSpec { off: pos, len: 12 })
        .await?;
      let part_num = u32::from_be_bytes([phdr[0], phdr[1], phdr[2], phdr[3]]);
      let stored_len = u64::from_be_bytes([
        phdr[4], phdr[5], phdr[6], phdr[7], phdr[8], phdr[9], phdr[10], phdr[11],
      ]);
      let data_off = pos + 12;
      let peek_len = stored_len.min(SSEC_CHUNK_HDR_LEN as u64) as u32;
      let peek = self
        .obj
        .range_read(
          &obj_key,
          RangeSpec {
            off: data_off,
            len: peek_len,
          },
        )
        .await?;
      let (part_plain_len, chunk_plain_len, is_chunked) = if peek.starts_with(SSEC_CHUNK_MAGIC) {
        let (cpl, ppl) = decode_ssec_chunk_header(&peek)?;
        (ppl, cpl, true)
      } else {
        let sealed = self
          .obj
          .range_read(
            &obj_key,
            RangeSpec {
              off: data_off,
              len: u32::try_from(stored_len).unwrap_or(u32::MAX),
            },
          )
          .await?;
        let plain = open_sse_c(
          &ssec_key,
          &ssec_part_aad(bucket_id, &upload_id, part_num),
          &sealed,
        )?;
        (plain.len() as u64, 0, false)
      };
      spans.push(SsecMpPartSpan {
        part_num,
        data_off,
        stored_len,
        plain_off,
        plain_len: part_plain_len,
        chunk_plain_len,
        is_chunked,
      });
      plain_off = plain_off.saturating_add(part_plain_len);
      pos = data_off.saturating_add(stored_len);
    }

    let (start, end) = range_bounds.unwrap_or((0, total_plain_len.saturating_sub(1)));
    let matching: Vec<SsecMpPartSpan> = spans
      .into_iter()
      .filter(|s| {
        s.plain_len > 0 && {
          let s_end = s.plain_off + s.plain_len - 1;
          !(s_end < start || s.plain_off > end)
        }
      })
      .collect();

    if total_plain_len == 0 {
      return Ok(Response::from_vec(status, Vec::new()));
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
      let mut resp = Response::new(status);
      if slice_len <= MAX_SMALL_OBJ_BYTE as u64 {
        resp = resp.body(LocalBuf::from_static(&HEAD_ZERO_PAGE[..slice_len as usize]));
      } else {
        let (tx, stream) = StreamBody::channel(1);
        drop(tx);
        resp = resp.stream_body(stream);
      }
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
        let peek_len = obj_meta.size_byte.min(SSEC_CHUNK_HDR_LEN as u64) as u32;
        let hdr = if peek_len > 0 {
          self
            .obj
            .range_read(
              &obj_key,
              RangeSpec {
                off: 0,
                len: peek_len,
              },
            )
            .await?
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
            let sealed_slice = self
              .obj
              .range_read(
                &obj_key,
                RangeSpec {
                  off: sealed_off,
                  len: u32::try_from(sealed_len)
                    .map_err(|_| S3Error::new(S3ErrCode::InvalidRange, "SSE-C range too large"))?,
                },
              )
              .await?;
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
                let need = SSEC_SEALED_OVERHEAD + expect_plain;
                let sealed = match obj
                  .range_read(
                    &obj_key,
                    RangeSpec {
                      off: chunk_off,
                      len: need as u32,
                    },
                  )
                  .await
                {
                  Ok(buf) => buf,
                  Err(err) => {
                    log::error!("s3 SSE-C stream read failed: {err}");
                    break;
                  }
                };
                let plain_chunk = match open_sse_c_chunk(&ssec_key, &base_aad, idx, &sealed) {
                  Ok(p) => p,
                  Err(err) => {
                    log::error!("s3 SSE-C stream decrypt failed: {}", err.message());
                    break;
                  }
                };
                let chunk_base = idx.saturating_mul(c);
                let lo = start.saturating_sub(chunk_base) as usize;
                let hi = (end + 1)
                  .saturating_sub(chunk_base)
                  .min(plain_chunk.len() as u64) as usize;
                if lo < hi
                  && tx
                    .send(LocalBuf::from_vec(plain_chunk[lo..hi].to_vec()))
                    .await
                    .is_err()
                {
                  break;
                }
              }
              drop(tx);
            })
            .detach();
            Response::stream_with(status, stream_body)
          }
        } else if extra.multipart_parts > 0 && hdr.starts_with(b"SSECMP01") {
          self
            .serve_ssec_multipart_object(SsecMpServeSpec {
              obj_key,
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
        Some((start, end)) => {
          let len = u32::try_from(end - start + 1)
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

    let range_spec = match range_bounds {
      Some((start, end)) => {
        let len = u32::try_from(end - start + 1)
          .map_err(|_| S3Error::new(S3ErrCode::InvalidRange, "streaming range exceeds u32"))?;
        Some(RangeSpec { off: start, len })
      }
      None => None,
    };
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
    spawn_local(async move {
      let mut hasher = Crc32cHasher::new();
      let tx_chunk = tx.clone();
      let req = StreamGetReq {
        key: obj_key,
        range: range_spec,
        chunk_byte: DEFAULT_CHUNK_BYTE,
        max_inflight: MAX_INFLIGHT_CHUNKS,
      };
      let res = obj
        .get_stream(req, move |chunk| {
          let tx_inner = tx_chunk.clone();
          if expected_crc.is_some() {
            hasher.update(&chunk);
          }
          async move {
            tx_inner
              .send(LocalBuf::from_vec(chunk))
              .await
              .map_err(|_| ObjErr::Cancelled)
          }
        })
        .await;
      if let Err(err) = res {
        log::error!("s3 get_stream failed: {err}");
      } else if let Some(expected) = expected_crc
        && hasher.finalize() != expected
      {
        log::error!("s3 streamed object CRC32C mismatch");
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
