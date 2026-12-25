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
    SsecChunkSliceReq, open_sse_c, open_sse_c_chunked_slice, open_sse_c_stored, parse_byte_range,
    parse_sse_c_headers, ssec_chunk_range_span, ssec_object_aad, ssec_part_aad,
    verify_ssec_object_headers,
  },
  error::{S3ErrCode, S3Error, S3Result},
  meta::{ObjectExtraMeta, S3Store},
  object::{apply_object_headers, check_read_preconditions, validate_object_key},
  ssec_mp::{
    SsecChunkSpanReq, SsecMpPartSpan, SsecObjLayout, read_range_checked_with, read_ssec_chunk_span,
    stream_ssec_chunk_span,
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
  upload_id: String,
  spans: Vec<SsecMpPartSpan>,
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
    read_range_checked_with(&self.obj, obj_key, off, len, "short read from object store").await
  }

  async fn read_legacy_ssec_mp_part_slice(obj: &O, req: &SsecMpRangeReq<'_>) -> S3Result<Vec<u8>> {
    let span = req.span;
    let len = u32::try_from(span.stored_len).map_err(|_| {
      S3Error::new(
        S3ErrCode::InvalidRange,
        "legacy SSE-C part exceeds u32 range_read limit",
      )
    })?;
    let sealed = read_range_checked_with(
      obj,
      req.obj_key,
      span.data_off,
      len,
      "short read for legacy SSE-C part",
    )
    .await?;
    let plain = open_sse_c(req.ssec_key, req.part_aad, &sealed)?;
    let p_start = usize::try_from(req.p_start)
      .map_err(|_| S3Error::new(S3ErrCode::InvalidRange, "SSE-C part slice start overflow"))?;
    let p_end = usize::try_from(req.p_end)
      .map_err(|_| S3Error::new(S3ErrCode::InvalidRange, "SSE-C part slice end overflow"))?;
    plain
      .get(p_start..=p_end)
      .map(ToOwned::to_owned)
      .ok_or_else(|| S3Error::new(S3ErrCode::InvalidRange, "SSE-C part slice out of bounds"))
  }

  async fn read_ssec_mp_part_buf(
    obj: &O,
    req: &SsecMpRangeReq<'_>,
    out_buf: &mut Vec<u8>,
  ) -> S3Result<()> {
    let span = req.span;
    if span.chunk_plain_len == 0 {
      let slice = Self::read_legacy_ssec_mp_part_slice(obj, req).await?;
      out_buf.extend_from_slice(&slice);
      return Ok(());
    }
    read_ssec_chunk_span(
      obj,
      &SsecChunkSpanReq {
        obj_key: req.obj_key,
        ssec_key: req.ssec_key,
        aad: req.part_aad,
        data_off: span.data_off,
        chunk_plain_len: span.chunk_plain_len,
        plain_len: span.plain_len,
        p_start: req.p_start,
        p_end: req.p_end,
      },
      out_buf,
    )
    .await
  }

  async fn stream_ssec_mp_part(
    obj: &O,
    req: &SsecMpRangeReq<'_>,
    out_tx: &ChunkTx,
  ) -> S3Result<bool> {
    let span = req.span;
    if span.chunk_plain_len == 0 {
      let slice = Self::read_legacy_ssec_mp_part_slice(obj, req).await?;
      return Ok(out_tx.send(LocalBuf::from_vec(slice)).await.is_ok());
    }
    stream_ssec_chunk_span(
      obj,
      &SsecChunkSpanReq {
        obj_key: req.obj_key,
        ssec_key: req.ssec_key,
        aad: req.part_aad,
        data_off: span.data_off,
        chunk_plain_len: span.chunk_plain_len,
        plain_len: span.plain_len,
        p_start: req.p_start,
        p_end: req.p_end,
      },
      out_tx,
    )
    .await
  }

  async fn serve_ssec_multipart_object(&self, spec: SsecMpServeSpec) -> S3Result<Response> {
    let SsecMpServeSpec {
      obj_key,
      upload_id,
      spans,
      bucket_id,
      ssec_key,
      status,
      slice_len,
      range_bounds,
      total_plain_len,
    } = spec;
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
        Self::read_ssec_mp_part_buf(
          &self.obj,
          &SsecMpRangeReq {
            obj_key: &obj_key,
            ssec_key: &ssec_key,
            part_aad: &part_aad,
            span,
            p_start,
            p_end,
          },
          &mut out,
        )
        .await?;
      }
      return Ok(Response::from_vec(status, out));
    }

    let (tx, stream_body) = StreamBody::channel(8);
    let obj = self.obj.clone();
    spawn_local(async move {
      for span in &matching {
        let p_start = start.saturating_sub(span.plain_off);
        let p_end = end.saturating_sub(span.plain_off).min(span.plain_len - 1);
        let part_aad = ssec_part_aad(bucket_id, &upload_id, span.part_num);
        match Self::stream_ssec_mp_part(
          &obj,
          &SsecMpRangeReq {
            obj_key: &obj_key,
            ssec_key: &ssec_key,
            part_aad: &part_aad,
            span,
            p_start,
            p_end,
          },
          &tx,
        )
        .await
        {
          Ok(true) => {}
          Ok(false) => break,
          Err(err) => {
            log::error!("s3 SSE-C multipart stream read failed: {}", err.message());
            tx.abort();
            break;
          }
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
    verify_ssec_object_headers(
      req_ssec.as_ref(),
      ex.as_ref().map_or("", |e| e.sse_c_alg.as_str()),
      ex.as_ref().map_or("", |e| e.sse_c_key_md5.as_str()),
      false,
    )?;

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
        match self
          .probe_ssec_layout(&obj_key, extra.multipart_parts, cur.size_byte)
          .await?
        {
          SsecObjLayout::Chunked {
            chunk_plain_len,
            plain_len,
          } => {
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
              let (tx, stream_body) = StreamBody::channel(8);
              let obj = self.obj.clone();
              let ssec_key = ssec.key;
              spawn_local(async move {
                if let Err(err) = stream_ssec_chunk_span(
                  &obj,
                  &SsecChunkSpanReq {
                    obj_key: &obj_key,
                    ssec_key: &ssec_key,
                    aad: &base_aad,
                    data_off: 0,
                    chunk_plain_len,
                    plain_len,
                    p_start: start,
                    p_end: end,
                  },
                  &tx,
                )
                .await
                {
                  log::error!("s3 SSE-C stream read failed: {}", err.message());
                  tx.abort();
                }
                drop(tx);
              })
              .detach();
              Response::stream_with(status, stream_body)
            }
          }
          SsecObjLayout::Multipart { upload_id, spans } => {
            self
              .serve_ssec_multipart_object(SsecMpServeSpec {
                obj_key,
                upload_id,
                spans,
                bucket_id: res.resource_id,
                ssec_key: ssec.key,
                status,
                slice_len,
                range_bounds,
                total_plain_len: cur.size_byte,
              })
              .await?
          }
          SsecObjLayout::Legacy { .. } => {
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
          self.read_range_checked(&obj_key, start, len).await?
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
      let mut hasher_for_check: Option<Rc<RefCell<Crc32cHasher>>> = None;
      let res = if let Some((start, end)) = range_bounds {
        stream_obj_range_windows(&obj, &obj_key, start, end, window_byte, &tx).await
      } else {
        let hasher = expected_crc.map(|_| Rc::new(RefCell::new(Crc32cHasher::new())));
        hasher_for_check = hasher.clone();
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
            if let Some(h) = &hasher {
              h.borrow_mut().update(&chunk);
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
      } else if let (Some(expected), Some(h)) = (expected_crc, hasher_for_check)
        && h.borrow().clone().finalize() != expected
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
    if sent != u64::from(len) {
      return Err(ObjErr::Backend(
        "short read on streaming range window".into(),
      ));
    }
    sent_total = sent_total.saturating_add(sent);
    match pos.checked_add(win_len) {
      Some(next) if next <= end => pos = next,
      _ => break,
    }
  }
  Ok(sent_total)
}
