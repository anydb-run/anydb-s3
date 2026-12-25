//! S3 object operations (`PutObject`, `GetObject`, `HeadObject`).

use core::cell::RefCell;
use std::borrow::Cow;

use anydb_obj_s3::{
  BlobRef, ObjectCurrentRecord, Placement, key::object_current_key, placement_for,
};
use anydb_spi_kv::{CdcSource, KeyVersion, KvErr, KvStore, KvTxn, WriteCond};
use anydb_spi_obj::{
  ChecksumAlg, CodecKind, DEFAULT_CHUNK_BYTE, MAX_INFLIGHT_CHUNKS, MAX_SMALL_OBJ_BYTE, ObjErr,
  ObjKey, ObjStore, ObjStreamStore, PutCond, RangeSpec, StreamGetReq, StreamPutInit,
};
use anydb_spi_tenant::{AuthSession, CapMask};
use crc32c_simd::{Crc32cHasher, crc32c};
use hio::{
  buf::LocalBuf,
  spawn_local,
  srv::{Ctx, Response, StatusCode, StreamBody},
};

use crate::{
  auth::{CAP_S3_READ, CAP_S3_WRITE, QueryParams, now_ms},
  checksum::{
    apply_checksum_header, open_sse_c_stored, parse_byte_range, parse_sse_c_headers, seal_sse_c,
    ssec_object_aad, verify_payload_checksums,
  },
  error::{S3ErrCode, S3Error, S3Result},
  meta::{
    BlobEntry, ObjectExtraMeta, S3Store, compute_etag_128, etag_header_matches, extra_meta_key,
    format_etag_str, scoped_obj_key,
  },
  object_version::{
    WriteObjectOutcome, WriteObjectSpec, apply_object_headers, check_read_preconditions,
    extract_put_headers,
  },
  usage_ops::{WriteQuotaReq, WriteUsageCommit},
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
};

pub(crate) fn validate_object_key(key: &str) -> S3Result<()> {
  if key.is_empty() || key.len() > 1024 || key.as_bytes().contains(&0) {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "invalid S3 object key",
    ));
  }
  Ok(())
}

fn push_json_escaped(out: &mut String, raw: &str) {
  use core::fmt::Write as _;
  for ch in raw.chars() {
    match ch {
      '"' => out.push_str("\\\""),
      '\\' => out.push_str("\\\\"),
      '\n' => out.push_str("\\n"),
      '\r' => out.push_str("\\r"),
      '\t' => out.push_str("\\t"),
      c if c.is_control() => {
        let _ = write!(out, "\\u{:04x}", c as u32);
      }
      c => out.push(c),
    }
  }
}

pub(crate) fn build_event_payload(
  bucket_id: u64,
  bucket: &str,
  key: &str,
  etag: &str,
  size_byte: u64,
) -> Vec<u8> {
  use core::fmt::Write as _;
  let mut out = String::with_capacity(64 + bucket.len() + key.len() + etag.len());
  let _ = write!(out, "{{\"bucket_id\":{bucket_id},\"bucket\":\"");
  push_json_escaped(&mut out, bucket);
  out.push_str("\",\"key\":\"");
  push_json_escaped(&mut out, key);
  out.push_str("\",\"etag\":\"");
  push_json_escaped(&mut out, etag);
  let _ = write!(out, "\",\"size\":{size_byte}}}");
  out.into_bytes()
}

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Store<B, O, S, L>
{
  pub(crate) async fn store_large_payload(&self, obj_key: &ObjKey, data: &[u8]) -> S3Result<u32> {
    let crc = crc32c(data);
    let cond = PutCond::if_absent().with_codec(CodecKind::Lz4Fast);
    let meta = if data.len() <= MAX_SMALL_OBJ_BYTE {
      self.obj.put(obj_key, data, cond).await?
    } else {
      let init = StreamPutInit::new(obj_key.clone(), cond).with_checksum_alg(ChecksumAlg::Crc32c);
      let offset = RefCell::new(0usize);
      self
        .obj
        .put_stream(init, || {
          let mut pos = offset.borrow_mut();
          let chunk = if *pos >= data.len() {
            None
          } else {
            let end = (*pos + DEFAULT_CHUNK_BYTE).min(data.len());
            let slice = data[*pos..end].to_vec();
            *pos = end;
            Some(slice)
          };
          async move { Ok(chunk) }
        })
        .await?
    };
    if meta.size_byte != data.len() as u64 {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "object store size mismatch after write",
      ));
    }
    if meta.checksum.alg == ChecksumAlg::Crc32c && meta.checksum.value != crc {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "object store CRC32C mismatch after write",
      ));
    }
    Ok(crc)
  }

  /// `PUT /{bucket}/{key}` — writes inline (`<= 16 KiB`) or via `ObjStore` (`> 16 KiB`).
  pub async fn put_object<G>(
    &self,
    ctx: &Ctx<G>,
    session: &AuthSession,
    bucket: &str,
    key: &str,
    data: &[u8],
  ) -> S3Result<Response> {
    validate_object_key(key)?;
    let res = self
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_WRITE))
      .await?;
    let bucket_id = res.resource_id;
    let if_match = ctx.header("if-match");
    let if_none_match = ctx.header("if-none-match");

    let existing = if if_match.is_some() || if_none_match.is_some() {
      let loaded = self.load_current_object(bucket_id, key).await?;
      check_write_preconditions(loaded.as_ref(), if_match, if_none_match)?;
      Some(loaded)
    } else {
      None
    };

    let (checksum_alg, checksum_b64) = verify_payload_checksums(ctx, data)?;
    let (versioning, lock_cfg, enc_cfg) = self.load_bucket_write_cfgs(bucket_id).await?;
    let now = now_ms();
    let hdrs = extract_put_headers(ctx, lock_cfg.as_ref(), enc_cfg.as_ref(), now)?;

    let size_byte = data.len() as u64;
    let known_prev = existing.as_ref().map(|opt| opt.as_ref().map(|(c, _)| c));
    let quota_guard = self
      .reserve_object_write_quota(WriteQuotaReq {
        session,
        res: &res,
        versioning,
        key,
        known_prev,
        new_size: size_byte,
      })
      .await?;
    let (etag_hi, etag_lo) = compute_etag_128(data);
    let etag_str = format_etag_str(etag_hi, etag_lo, 0);

    let (sse_c_alg, sse_c_key_md5, stored_cow): (String, String, Cow<'_, [u8]>) =
      if let Some(ssec) = &hdrs.sse_c {
        let sealed = seal_sse_c(&ssec.key, &ssec_object_aad(bucket_id, key), data)?;
        (
          String::from("AES256"),
          ssec.key_md5_b64.clone(),
          Cow::Owned(sealed),
        )
      } else {
        (String::new(), String::new(), Cow::Borrowed(data))
      };

    let stored_bytes = stored_cow.as_ref();
    let crc = crc32c(stored_bytes);
    let placement = placement_for(stored_bytes.len() as u64, false);

    let (inline_data, blob_entry, new_obj_key) = if placement == Placement::Inline {
      (stored_bytes.to_vec(), None, None)
    } else {
      let blob_id = self.plane.alloc_global(b"s3_blob").await?;
      let ok = scoped_obj_key(session.tenant_id, bucket_id, "o", key, blob_id)?;
      let verified_crc = self.store_large_payload(&ok, stored_bytes).await?;
      let entry = BlobEntry {
        blob_id,
        obj_key: ok.as_str().to_owned(),
        ref_cnt: 1,
        crc32c: verified_crc,
        size_byte: stored_bytes.len() as u64,
      };
      (Vec::new(), Some(entry), Some(ok))
    };

    let kv = self.plane.store();
    let cur_key = object_current_key(bucket_id, key);
    let ex_key = extra_meta_key(bucket_id, key);

    let commit_res: S3Result<(WriteObjectOutcome, KeyVersion)> = async {
      let mut txn = kv.begin(None).await?;
      let mut fence_li = Vec::new();
      let prev_cur = match txn.get(&cur_key, None).await? {
        Some(raw) => Some(
          icode::decode::<ObjectCurrentRecord>(&raw)
            .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectCurrentRecord"))?,
        ),
        None => None,
      };
      let prev_ex = match txn.get(&ex_key, None).await? {
        Some(raw) => Some(
          icode::decode::<ObjectExtraMeta>(&raw)
            .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectExtraMeta"))?,
        ),
        None => None,
      };
      let prev_pair = prev_cur.as_ref().map(|c| (c.clone(), prev_ex));
      check_write_preconditions(prev_pair.as_ref(), if_match, if_none_match)?;

      let extra_rec = ObjectExtraMeta {
        etag_hi,
        etag_lo,
        multipart_parts: 0,
        crc32c: crc,
        obj_key: blob_entry
          .as_ref()
          .map_or_else(String::new, |e| e.obj_key.clone()),
        content_type: hdrs.content_type,
        user_meta: hdrs.user_meta,
        cache_control: hdrs.cache_control,
        content_disposition: hdrs.content_disposition,
        content_encoding: hdrs.content_encoding,
        content_language: hdrs.content_language,
        expires: hdrs.expires,
        checksum_alg,
        checksum_b64: checksum_b64.clone(),
        sse_alg: hdrs.sse_alg.clone(),
        sse_kms_key_id: hdrs.sse_kms_key_id.clone(),
        sse_c_alg: sse_c_alg.clone(),
        sse_c_key_md5: sse_c_key_md5.clone(),
        retention_mode: hdrs.retention_mode,
        retain_until_ms: hdrs.retain_until_ms,
        legal_hold: hdrs.legal_hold,
        tags: hdrs.tags,
        version_id: String::new(),
      };

      let cond = if if_none_match.is_some_and(|v| v.trim() == "*") && prev_pair.is_none() {
        WriteCond::IfAbsent
      } else {
        WriteCond::None
      };

      let blob_ref = blob_entry.as_ref().map(|entry| BlobRef {
        blob_id: entry.blob_id,
        pack_id: 0,
        offset: 0,
        len: entry.size_byte,
        packed: placement == Placement::Pack,
      });

      let out = self
        .write_object_records_in_txn(
          &mut txn,
          &mut fence_li,
          WriteObjectSpec {
            versioning,
            bucket_id,
            bucket,
            key,
            now,
            size_byte,
            etag_hi,
            placement,
            inline_data,
            blob_ref,
            new_blob_entry: blob_entry,
            extra_rec,
            prev_cur: prev_cur.as_ref(),
            write_cur_cond: cond,
            session,
            event_kind: "put",
            etag_str: &etag_str,
          },
        )
        .await?;

      let commit = txn.commit(&fence_li, None).await.map_err(|err| {
        if matches!(err, KvErr::Conflict | KvErr::AlreadyExists)
          && (if_match.is_some() || if_none_match.is_some())
        {
          S3Error::new(
            S3ErrCode::PreconditionFailed,
            "concurrent conditional conflict",
          )
        } else {
          S3Error::from(err)
        }
      })?;
      Ok((out, KeyVersion::new(commit.commit_ts)))
    }
    .await;

    match commit_res {
      Ok((outcome, commit_ts)) => {
        let had_quota_guard = quota_guard.is_some();
        if let Some(guard) = quota_guard {
          guard.commit(
            outcome.delta.logical_bytes,
            outcome.delta.obj_cnt,
            self.quota.lease_spi().now_ms(),
          );
        }
        self.record_write_usage(WriteUsageCommit {
          tenant_id: session.tenant_id,
          res: &res,
          commit_ts,
          delta: outcome.delta,
          ingress_bytes: size_byte,
          now_ms: now,
          had_quota_guard,
        });
        if !outcome.orphan_blobs.is_empty() {
          self.delete_orphan_blobs(outcome.orphan_blobs).await;
        }
        let mut resp = Response::new(StatusCode::OK).header("etag", format!("\"{etag_str}\""));
        if !outcome.version_id.is_empty() {
          resp = resp.header("x-amz-version-id", outcome.version_id);
        }
        if !hdrs.sse_alg.is_empty() {
          resp = resp.header("x-amz-server-side-encryption", hdrs.sse_alg);
          if !hdrs.sse_kms_key_id.is_empty() {
            resp = resp.header(
              "x-amz-server-side-encryption-aws-kms-key-id",
              hdrs.sse_kms_key_id,
            );
          }
        }
        if !sse_c_alg.is_empty() {
          resp = resp
            .header("x-amz-server-side-encryption-customer-algorithm", sse_c_alg)
            .header(
              "x-amz-server-side-encryption-customer-key-md5",
              sse_c_key_md5,
            );
        }
        resp = apply_checksum_header(resp, checksum_alg, &checksum_b64);
        Ok(resp)
      }
      Err(err) => {
        if let Some(new_ok) = new_obj_key {
          self.delete_orphan_blobs(vec![new_ok]).await;
        }
        Err(err)
      }
    }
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
        resp = resp.body(vec![0u8; slice_len as usize]);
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
      let sealed = if cur.placement == Placement::Inline {
        cur.inline_data
      } else {
        let extra = ex.as_ref().ok_or_else(|| {
          S3Error::new(
            S3ErrCode::InternalError,
            "missing ObjectExtraMeta for out-of-line object",
          )
        })?;
        let obj_key = ObjKey::parse(&extra.obj_key)?;
        self.obj.get(&obj_key).await?.data
      };
      let mp_parts = ex.as_ref().map_or(0, |e| e.multipart_parts);
      let plain = open_sse_c_stored(&ssec.key, res.resource_id, key, mp_parts, &sealed)?;
      let payload = match range_bounds {
        Some((start, end)) => plain
          .get(start as usize..=end as usize)
          .ok_or_else(|| S3Error::new(S3ErrCode::InvalidRange, "SSE-C slice out of bounds"))?
          .to_vec(),
        None => plain,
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
        log::debug!("s3 get_stream failed: {err}");
      } else if let Some(expected) = expected_crc
        && hasher.finalize() != expected
      {
        log::warn!("s3 streamed object CRC32C mismatch");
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

pub(crate) fn check_write_preconditions(
  existing: Option<&(ObjectCurrentRecord, Option<ObjectExtraMeta>)>,
  if_match: Option<&str>,
  if_none_match: Option<&str>,
) -> S3Result<()> {
  if let Some(m) = if_match {
    let Some((cur, ex)) = existing else {
      return Err(S3Error::new(
        S3ErrCode::PreconditionFailed,
        "If-Match target object does not exist",
      ));
    };
    let etag = ex
      .as_ref()
      .map_or_else(|| format!("{:016x}", cur.etag), ObjectExtraMeta::etag_str);
    if !etag_header_matches(m, &etag) {
      return Err(S3Error::new(
        S3ErrCode::PreconditionFailed,
        "If-Match ETag mismatch",
      ));
    }
  }
  if let Some(nm) = if_none_match
    && let Some((cur, ex)) = existing
  {
    let etag = ex
      .as_ref()
      .map_or_else(|| format!("{:016x}", cur.etag), ObjectExtraMeta::etag_str);
    if etag_header_matches(nm, &etag) {
      return Err(S3Error::new(
        S3ErrCode::PreconditionFailed,
        "If-None-Match condition failed",
      ));
    }
  }
  Ok(())
}
