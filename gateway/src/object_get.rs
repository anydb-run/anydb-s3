//! S3 `GetObject` and `HeadObject` execution, byte ranges, and streaming SSE-C decryption.

use core::cell::RefCell;
use std::rc::Rc;

use anydb_obj_s3::Placement;
use anydb_spi_kv::{CdcSource, KvStore};
use anydb_spi_obj::{
  ChecksumAlg, DEFAULT_CHUNK_BYTE, DirectTransferProbe, MAX_INFLIGHT_CHUNKS, MAX_SMALL_OBJ_BYTE,
  ObjErr, ObjKey, ObjStore, ObjStreamStore, RangeSpec, StreamGetReq,
};
use anydb_spi_tenant::{AuthSession, CapMask};
use chunk_aead::{ChunkHeader, PartSpan};
use crc32c_simd::{Crc32cHasher, crc32c};
use hio::{
  buf::LocalBuf,
  spawn_local,
  srv::{ChunkTx, Ctx, Response, StatusCode, StreamBody},
};

use crate::{
  auth::{CAP_S3_READ, QueryParams, now_ms},
  checksum::{
    ChunkedOpenReq, open_chunked_stored_checked, parse_byte_range, parse_sse_c_headers,
    sse_part_aad, verify_ssec_object_headers,
  },
  error::{S3ErrCode, S3Error, S3Result},
  meta::{S3Store, SseAlg, SseCAlg, format_etag_bytes},
  object::{apply_object_headers, check_read_preconditions, validate_object_key},
  ssec_mp::{
    SsecChunkSpanReq, SsecObjLayout, read_range_checked_with, read_ssec_chunk_span,
    stream_ssec_chunk_span,
  },
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
};

struct SsecMpRangeReq<'a> {
  obj_key: &'a ObjKey,
  ssec_key: &'a [u8; 32],
  part_aad: &'a [u8],
  span: &'a PartSpan,
  hdr: ChunkHeader,
  p_start: u64,
  p_end: u64,
}

struct SsecMpServeSpec {
  obj_key: ObjKey,
  key: String,
  sse_alg: SseAlg,
  kms_key_id: String,
  upload_id: String,
  spans: Vec<PartSpan>,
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

  async fn try_direct_file_response(
    &self,
    obj_key: &ObjKey,
    range_bounds: Option<(u64, u64)>,
    status: StatusCode,
    slice_len: u64,
    expected_crc: u32,
  ) -> S3Result<Option<Response>> {
    let probe_range = match range_bounds {
      Some((start, _end)) => match u32::try_from(slice_len) {
        Ok(len) => Some(RangeSpec { off: start, len }),
        Err(_) => return Ok(None),
      },
      None => None,
    };
    let probe = match self.obj.probe_direct_transfer(obj_key, probe_range).await {
      Ok(probe) => probe,
      Err(err) => return Err(err.into()),
    };
    let DirectTransferProbe::Direct {
      file,
      file_offset,
      len,
      checksum,
      bitrot,
    } = probe
    else {
      return Ok(None);
    };
    if expected_crc != 0 {
      if checksum.alg == ChecksumAlg::Crc32c {
        if checksum.value != expected_crc {
          return Err(S3Error::new(
            S3ErrCode::InternalError,
            "direct transfer payload failed CRC32C integrity check",
          ));
        }
      } else if range_bounds.is_none() {
        return Ok(None);
      }
    }
    if bitrot.is_some() {
      return Ok(None);
    }
    if len != slice_len {
      return Ok(None);
    }
    let Some(Ok(std_file)) = file.try_clone_std_file() else {
      return Ok(None);
    };
    Ok(Some(Response::new(status).file_body(
      Rc::new(std_file),
      file_offset,
      len,
    )))
  }

  async fn read_ssec_mp_part_buf(
    obj: &O,
    req: &SsecMpRangeReq<'_>,
    out_buf: &mut Vec<u8>,
  ) -> S3Result<()> {
    read_ssec_chunk_span(
      obj,
      &SsecChunkSpanReq {
        obj_key: req.obj_key,
        ssec_key: req.ssec_key,
        aad: req.part_aad,
        data_off: req.span.data_off,
        hdr: req.hdr,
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
    stream_ssec_chunk_span(
      obj,
      &SsecChunkSpanReq {
        obj_key: req.obj_key,
        ssec_key: req.ssec_key,
        aad: req.part_aad,
        data_off: req.span.data_off,
        hdr: req.hdr,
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
      key,
      sse_alg,
      kms_key_id,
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
        let hdr = self.load_part_chunk_header(&obj_key, span).await?;
        let p_start = start.saturating_sub(span.plain_off);
        let p_end = end.saturating_sub(span.plain_off).min(span.plain_len - 1);
        let part_aad = sse_part_aad(
          bucket_id,
          &key,
          sse_alg,
          &kms_key_id,
          &upload_id,
          span.part_num,
        );
        Self::read_ssec_mp_part_buf(
          &self.obj,
          &SsecMpRangeReq {
            obj_key: &obj_key,
            ssec_key: &ssec_key,
            part_aad: &part_aad,
            span,
            hdr,
            p_start,
            p_end,
          },
          &mut out,
        )
        .await?;
      }
      return Ok(Response::from_vec(status, out));
    }

    let mut span_hdrs = Vec::with_capacity(matching.len());
    for span in &matching {
      let hdr = self.load_part_chunk_header(&obj_key, span).await?;
      span_hdrs.push((*span, hdr));
    }

    let (tx, stream_body) = StreamBody::channel(8);
    let obj = self.obj.clone();
    spawn_local(async move {
      for (span, hdr) in &span_hdrs {
        let p_start = start.saturating_sub(span.plain_off);
        let p_end = end.saturating_sub(span.plain_off).min(span.plain_len - 1);
        let part_aad = sse_part_aad(
          bucket_id,
          &key,
          sse_alg,
          &kms_key_id,
          &upload_id,
          span.part_num,
        );
        match Self::stream_ssec_mp_part(
          &obj,
          &SsecMpRangeReq {
            obj_key: &obj_key,
            ssec_key: &ssec_key,
            part_aad: &part_aad,
            span,
            hdr: *hdr,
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
    let req_vid = query.get("versionId");
    let action = if req_vid.is_some() {
      "s3:GetObjectVersion"
    } else {
      "s3:GetObject"
    };
    let res = self
      .authorize_object(session, bucket, key, action, CapMask::from_raw(CAP_S3_READ))
      .await?;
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
      let mut resp = S3Error::new(
        S3ErrCode::MethodNotAllowed,
        "The specified method is not allowed against this resource.",
      )
      .into_response(ctx.method(), ctx.head().path(), "s3-dm")
      .header("x-amz-delete-marker", "true");
      if let Some(dm_vid) = ex.as_ref().and_then(|e| {
        e.stored_version(cur.updated_ms, cur.version_seq)
          .format_http()
      }) {
        resp = resp.header("x-amz-version-id", dm_vid);
      }
      return Ok(resp);
    }

    let req_ssec = parse_sse_c_headers(ctx, false)?;
    verify_ssec_object_headers(
      req_ssec.as_ref(),
      ex.as_ref().map_or(SseCAlg::None, |e| e.sse.sse_c_alg()),
      ex.as_ref().and_then(|e| e.sse.sse_c_key_md5()),
      false,
    )?;
    let cipher =
      self.resolve_read_cipher(res.resource_id, key, &cur, ex.as_ref(), req_ssec.as_ref())?;

    let etag = format_etag_bytes(&cur.etag, cur.multipart_parts);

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
        cur.version_seq,
        ex.as_ref(),
      ));
    }

    if let Some((dec_key, base_aad)) = cipher {
      let sse_alg = ex.as_ref().map_or(SseAlg::None, |e| e.sse.sse_alg());
      let kms_key_id = ex.as_ref().map_or("", |e| e.sse.kms_key_id()).to_owned();
      let mut resp = if cur.placement == Placement::Inline {
        let plain = open_chunked_stored_checked(
          &ChunkedOpenReq {
            key: &dec_key,
            bucket_id: res.resource_id,
            obj_key: key,
            sse_alg,
            kms_key_id: &kms_key_id,
            aad: &base_aad,
            multipart_parts: cur.multipart_parts,
            expected_plain_len: Some(cur.size_byte),
          },
          &cur.inline_data,
        )?;
        let payload = match range_bounds {
          Some((start, end)) => plain
            .get(start as usize..=end as usize)
            .ok_or_else(|| S3Error::new(S3ErrCode::InvalidRange, "encrypted slice out of bounds"))?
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
        let coord = extra.blob_coord.ok_or_else(|| {
          S3Error::new(
            S3ErrCode::InternalError,
            "missing ScopedBlobCoord for out-of-line object",
          )
        })?;
        let obj_key = coord.to_obj_key()?;
        match self
          .probe_ssec_layout(&obj_key, cur.multipart_parts, cur.size_byte)
          .await?
        {
          SsecObjLayout::Chunked { hdr } => {
            let (start, end) = range_bounds.unwrap_or((0, hdr.plain_len.saturating_sub(1)));
            if hdr.plain_len == 0 {
              Response::from_vec(status, Vec::new())
            } else if slice_len <= MAX_SMALL_OBJ_BYTE as u64 {
              let mut payload = Vec::new();
              read_ssec_chunk_span(
                &self.obj,
                &SsecChunkSpanReq {
                  obj_key: &obj_key,
                  ssec_key: &dec_key,
                  aad: &base_aad,
                  data_off: 0,
                  hdr,
                  p_start: start,
                  p_end: end,
                },
                &mut payload,
              )
              .await?;
              Response::from_vec(status, payload)
            } else {
              let (tx, stream_body) = StreamBody::channel(8);
              let obj = self.obj.clone();
              spawn_local(async move {
                if let Err(err) = stream_ssec_chunk_span(
                  &obj,
                  &SsecChunkSpanReq {
                    obj_key: &obj_key,
                    ssec_key: &dec_key,
                    aad: &base_aad,
                    data_off: 0,
                    hdr,
                    p_start: start,
                    p_end: end,
                  },
                  &tx,
                )
                .await
                {
                  log::error!("s3 encrypted stream read failed: {}", err.message());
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
                key: key.to_owned(),
                sse_alg,
                kms_key_id,
                upload_id,
                spans,
                bucket_id: res.resource_id,
                ssec_key: dec_key,
                status,
                slice_len,
                range_bounds,
                total_plain_len: cur.size_byte,
              })
              .await?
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
        cur.version_seq,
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
        cur.version_seq,
        ex.as_ref(),
      ));
    }

    let extra = ex.as_ref().ok_or_else(|| {
      S3Error::new(
        S3ErrCode::InternalError,
        "missing ObjectExtraMeta for out-of-line object",
      )
    })?;
    let coord = extra.blob_coord.ok_or_else(|| {
      S3Error::new(
        S3ErrCode::InternalError,
        "missing ScopedBlobCoord for out-of-line object",
      )
    })?;
    let obj_key = coord.to_obj_key()?;
    if let Some(mut resp) = self
      .try_direct_file_response(&obj_key, range_bounds, status, slice_len, extra.crc32c)
      .await?
    {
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
        cur.version_seq,
        Some(extra),
      ));
    }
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
        cur.version_seq,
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
      cur.version_seq,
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
