//! S3 object operations (`PutObject`, `GetObject`, `HeadObject`).

use core::cell::RefCell;

use anydb_obj_s3::{
  BlobRef, ObjectCurrentRecord, Placement, key::object_current_key, placement_for,
};
use anydb_spi_kv::{
  CdcSource, KeyVersion, KvErr, KvStore, KvTxn, LockMode, LockWaitPolicy, WriteCond,
};
use anydb_spi_obj::{
  ChecksumAlg, CodecKind, DEFAULT_CHUNK_BYTE, MAX_SMALL_OBJ_BYTE, ObjErr, ObjKey, ObjStore,
  ObjStreamStore, PutCond, StreamPutInit,
};
use anydb_spi_tenant::{AuthSession, CapMask};
use anydb_spi_type::EngineId;
use crc32c_simd::{Crc32cHasher, crc32c};
use hio::srv::{Ctx, Response, StatusCode};

use crate::{
  auth::{CAP_S3_WRITE, QueryParams, now_ms, refresh_tenant_state},
  checksum::{
    SSEC_CHUNK_BYTE, apply_checksum_header, encode_ssec_chunk_header, parse_http_or_iso_secs,
    seal_sse_c_chunk, ssec_chunked_total_len, ssec_object_aad,
  },
  error::{S3ErrCode, S3Error, S3Result},
  meta::{
    BlobEntry, DEFAULT_BUCKET_NS, ObjectExtraMeta, RETENTION_COMPLIANCE, RETENTION_NONE, S3Store,
    bucket_lifecycle_lock_key, etag_header_matches, extra_meta_key, format_etag_str,
  },
  object_stream::{IngestStreamReq, IngestedPayload, StreamBlobTarget, StreamQuotaCtx},
  object_version::{WriteObjectOutcome, WriteObjectSpec, extract_put_headers},
  sigv4_chunked::ReqPayloadStream,
  usage_ops::WriteUsageCommit,
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
  xml::{format_http_date_ms, format_iso8601_ms},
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

  /// Encrypts `plain` as chunked `SSECCK01` directly into `ObjStreamStore::put_stream` with O(chunk) memory.
  pub(crate) async fn store_sse_c_stream(
    &self,
    obj_key: &ObjKey,
    ssec_key: &[u8; 32],
    aad: &[u8],
    plain: &[u8],
  ) -> S3Result<(u32, u64)> {
    let total_len = ssec_chunked_total_len(plain.len() as u64, SSEC_CHUNK_BYTE);
    let cond = PutCond::if_absent().with_codec(CodecKind::Lz4Fast);
    let init = StreamPutInit::new(obj_key.clone(), cond).with_checksum_alg(ChecksumAlg::Crc32c);
    let hdr = encode_ssec_chunk_header(SSEC_CHUNK_BYTE as u32, plain.len() as u64);
    let hdr_sent = RefCell::new(false);
    let chunk_idx = RefCell::new(0u64);
    let plain_off = RefCell::new(0usize);
    let pending = RefCell::new(Vec::<u8>::new());
    let pending_off = RefCell::new(0usize);
    let hasher = RefCell::new(Crc32cHasher::new());

    let meta = self
      .obj
      .put_stream(init, || async {
        loop {
          {
            let buf = pending.borrow();
            let mut off = pending_off.borrow_mut();
            if *off < buf.len() {
              let end = (*off + DEFAULT_CHUNK_BYTE).min(buf.len());
              let slice = buf[*off..end].to_vec();
              *off = end;
              hasher.borrow_mut().update(&slice);
              return Ok(Some(slice));
            }
          }
          if !*hdr_sent.borrow() {
            *hdr_sent.borrow_mut() = true;
            *pending.borrow_mut() = hdr.to_vec();
            *pending_off.borrow_mut() = 0;
            continue;
          }
          let pos = *plain_off.borrow();
          if pos >= plain.len() {
            return Ok(None);
          }
          let end = (pos + SSEC_CHUNK_BYTE).min(plain.len());
          let idx = *chunk_idx.borrow();
          *chunk_idx.borrow_mut() = idx + 1;
          *plain_off.borrow_mut() = end;
          let sealed = seal_sse_c_chunk(ssec_key, aad, idx, &plain[pos..end])
            .map_err(|e| ObjErr::Backend(e.message().into()))?;
          *pending.borrow_mut() = sealed;
          *pending_off.borrow_mut() = 0;
        }
      })
      .await?;

    let crc = hasher.into_inner().finalize();
    if meta.size_byte != total_len {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "SSE-C streamed object size mismatch after write",
      ));
    }
    if meta.checksum.alg == ChecksumAlg::Crc32c && meta.checksum.value != crc {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "SSE-C streamed object CRC32C mismatch after write",
      ));
    }
    Ok((crc, total_len))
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
    self
      .put_object_stream(
        ctx,
        session,
        bucket,
        key,
        ReqPayloadStream::from_slice(data.to_vec()),
      )
      .await
  }

  /// `PUT /{bucket}/{key}` accepting a bounded streaming request payload.
  pub(crate) async fn put_object_stream<G>(
    &self,
    ctx: &Ctx<G>,
    session: &AuthSession,
    bucket: &str,
    key: &str,
    payload: ReqPayloadStream,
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

    let (versioning, lock_cfg, enc_cfg) = self.load_bucket_write_cfgs(bucket_id).await?;
    let now = now_ms();
    let hdrs = extract_put_headers(ctx, lock_cfg.as_ref(), enc_cfg.as_ref(), now)?;

    let (sse_c_alg, sse_c_key_md5) = match &hdrs.sse_c {
      Some(ssec) => (String::from("AES256"), ssec.key_md5_b64.clone()),
      None => (String::new(), String::new()),
    };
    let ssec_aad = hdrs.sse_c.as_ref().map(|_| ssec_object_aad(bucket_id, key));
    let ssec_arg = hdrs.sse_c.as_ref().zip(ssec_aad.as_deref());
    let known_prev = existing.as_ref().map(|opt| opt.as_ref().map(|(c, _)| c));
    let ingested = self
      .ingest_payload_stream(
        ctx,
        IngestStreamReq {
          session,
          bucket_id,
          target: StreamBlobTarget::Object { key },
          ssec: ssec_arg,
          quota: Some(StreamQuotaCtx {
            session,
            res: &res,
            versioning,
            key,
            known_prev,
          }),
        },
        payload,
      )
      .await?;

    let (
      placement,
      crc,
      size_byte,
      etag_hi,
      etag_lo,
      checksum_alg,
      checksum_b64,
      quota_guard,
      inline_data,
      blob_entry,
      new_obj_key,
    ) = match ingested {
      IngestedPayload::Inline {
        data,
        crc32c: vcrc,
        plain_size,
        etag_hi,
        etag_lo,
        checksum_alg,
        checksum_b64,
        quota_guard,
        ..
      } => (
        Placement::Inline,
        vcrc,
        plain_size,
        etag_hi,
        etag_lo,
        checksum_alg,
        checksum_b64,
        quota_guard,
        data,
        None,
        None,
      ),
      IngestedPayload::OutOfLine {
        blob_id,
        obj_key,
        crc32c: vcrc,
        plain_size,
        stored_size,
        etag_hi,
        etag_lo,
        checksum_alg,
        checksum_b64,
        quota_guard,
      } => {
        let entry = BlobEntry {
          blob_id,
          obj_key: obj_key.as_str().to_owned(),
          ref_cnt: 1,
          crc32c: vcrc,
          size_byte: stored_size,
        };
        (
          placement_for(stored_size, false),
          vcrc,
          plain_size,
          etag_hi,
          etag_lo,
          checksum_alg,
          checksum_b64,
          quota_guard,
          Vec::new(),
          Some(entry),
          Some(obj_key),
        )
      }
    };
    let etag_str = format_etag_str(etag_hi, etag_lo, 0);

    // Streaming >50ms payloads can outlive the 50ms CDC freshness window; refresh before event staging.
    if let Err(err) = refresh_tenant_state(&self.plane, session.tenant_id).await {
      if let Some(new_ok) = new_obj_key {
        self.delete_orphan_blobs(vec![new_ok]).await;
      }
      return Err(err);
    }

    let kv = self.plane.store();
    let cur_key = object_current_key(bucket_id, key);
    let ex_key = extra_meta_key(bucket_id, key);
    let lock_key = bucket_lifecycle_lock_key(bucket_id);

    let commit_res: S3Result<(WriteObjectOutcome, KeyVersion)> = async {
      for attempt in 0..16_usize {
        let mut txn = kv.begin(None).await?;
        txn
          .lock_keys(
            &[lock_key.as_slice()],
            LockMode::Shared,
            LockWaitPolicy::Block,
            None,
          )
          .await?;
        if self
          .plane
          .resource_by_name(
            session.tenant_id,
            DEFAULT_BUCKET_NS,
            EngineId::S3.get(),
            bucket,
          )
          .await?
          .is_none()
        {
          let _ = txn.rollback().await;
          return Err(S3Error::new(
            S3ErrCode::NoSuchBucket,
            "bucket does not exist",
          ));
        }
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
        if let Err(err) = check_write_preconditions(prev_pair.as_ref(), if_match, if_none_match) {
          let _ = txn.rollback().await;
          return Err(err);
        }

        let extra_rec = ObjectExtraMeta {
          etag_hi,
          etag_lo,
          multipart_parts: 0,
          crc32c: crc,
          obj_key: blob_entry
            .as_ref()
            .map_or_else(String::new, |e| e.obj_key.clone()),
          content_type: hdrs.content_type.clone(),
          user_meta: hdrs.user_meta.clone(),
          cache_control: hdrs.cache_control.clone(),
          content_disposition: hdrs.content_disposition.clone(),
          content_encoding: hdrs.content_encoding.clone(),
          content_language: hdrs.content_language.clone(),
          expires: hdrs.expires.clone(),
          checksum_alg,
          checksum_b64: checksum_b64.clone(),
          sse_alg: hdrs.sse_alg.clone(),
          sse_kms_key_id: hdrs.sse_kms_key_id.clone(),
          sse_c_alg: sse_c_alg.clone(),
          sse_c_key_md5: sse_c_key_md5.clone(),
          retention_mode: hdrs.retention_mode,
          retain_until_ms: hdrs.retain_until_ms,
          legal_hold: hdrs.legal_hold,
          tags: hdrs.tags.clone(),
          version_id: String::new(),
          size_byte,
          updated_ms: now,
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
          packed: false,
        });

        let out = match self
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
              inline_data: inline_data.clone(),
              blob_ref,
              new_blob_entry: blob_entry.clone(),
              extra_rec,
              prev_cur: prev_cur.as_ref(),
              write_cur_cond: cond,
              session,
              event_kind: "put",
              etag_str: &etag_str,
            },
          )
          .await
        {
          Ok(o) => o,
          Err(err) => {
            let _ = txn.rollback().await;
            return Err(err);
          }
        };

        match txn.commit(&fence_li, None).await {
          Ok(commit) => return Ok((out, KeyVersion::new(commit.commit_ts))),
          Err(KvErr::AlreadyExists) if if_none_match.is_some() => {
            return Err(S3Error::new(
              S3ErrCode::PreconditionFailed,
              "concurrent conditional conflict",
            ));
          }
          Err(KvErr::Conflict) if attempt + 1 < 16 => continue,
          Err(KvErr::Conflict) if if_match.is_some() || if_none_match.is_some() => {
            return Err(S3Error::new(
              S3ErrCode::PreconditionFailed,
              "concurrent conditional conflict",
            ));
          }
          Err(err) => return Err(S3Error::from(err)),
        }
      }
      Err(S3Error::new(
        S3ErrCode::ServiceUnavailable,
        "concurrent object write conflict",
      ))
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

pub(crate) fn apply_object_headers(
  mut resp: Response,
  query: &QueryParams,
  etag: &str,
  updated_ms: u64,
  extra: Option<&ObjectExtraMeta>,
) -> Response {
  resp = resp
    .header("etag", format!("\"{etag}\""))
    .header("last-modified", format_http_date_ms(updated_ms))
    .header("accept-ranges", "bytes");

  let mut content_type = extra
    .filter(|e| !e.content_type.is_empty())
    .map_or("application/octet-stream", |e| e.content_type.as_str());
  if let Some(ov) = query.get("response-content-type") {
    content_type = ov;
  }
  resp = resp.header("content-type", content_type.to_owned());

  if let Some(ex) = extra {
    for (k, v) in &ex.user_meta {
      resp = resp.header(format!("x-amz-meta-{k}"), v.clone());
    }
    if !ex.version_id.is_empty() {
      resp = resp.header("x-amz-version-id", ex.version_id.clone());
    }
    if !ex.tags.is_empty() {
      resp = resp.header("x-amz-tagging-count", ex.tags.len().to_string());
    }
    if !ex.sse_alg.is_empty() {
      resp = resp.header("x-amz-server-side-encryption", ex.sse_alg.clone());
      if !ex.sse_kms_key_id.is_empty() {
        resp = resp.header(
          "x-amz-server-side-encryption-aws-kms-key-id",
          ex.sse_kms_key_id.clone(),
        );
      }
    }
    if !ex.sse_c_alg.is_empty() {
      resp = resp
        .header(
          "x-amz-server-side-encryption-customer-algorithm",
          ex.sse_c_alg.clone(),
        )
        .header(
          "x-amz-server-side-encryption-customer-key-md5",
          ex.sse_c_key_md5.clone(),
        );
    }
    if ex.retention_mode != RETENTION_NONE {
      let m = if ex.retention_mode == RETENTION_COMPLIANCE {
        "COMPLIANCE"
      } else {
        "GOVERNANCE"
      };
      resp = resp.header("x-amz-object-lock-mode", m).header(
        "x-amz-object-lock-retain-until-date",
        format_iso8601_ms(ex.retain_until_ms),
      );
    }
    if ex.legal_hold {
      resp = resp.header("x-amz-object-lock-legal-hold", "ON");
    }
    resp = apply_checksum_header(resp, ex.checksum_alg, &ex.checksum_b64);
  }

  let opt_hdr = |q_name: &str, stored: Option<&str>| -> Option<String> {
    query
      .get(q_name)
      .or_else(|| stored.filter(|s| !s.is_empty()))
      .map(str::to_owned)
  };
  if let Some(v) = opt_hdr(
    "response-cache-control",
    extra.map(|e| e.cache_control.as_str()),
  ) {
    resp = resp.header("cache-control", v);
  }
  if let Some(v) = opt_hdr(
    "response-content-disposition",
    extra.map(|e| e.content_disposition.as_str()),
  ) {
    resp = resp.header("content-disposition", v);
  }
  if let Some(v) = opt_hdr(
    "response-content-encoding",
    extra.map(|e| e.content_encoding.as_str()),
  ) {
    resp = resp.header("content-encoding", v);
  }
  if let Some(v) = opt_hdr(
    "response-content-language",
    extra.map(|e| e.content_language.as_str()),
  ) {
    resp = resp.header("content-language", v);
  }
  if let Some(v) = opt_hdr("response-expires", extra.map(|e| e.expires.as_str())) {
    resp = resp.header("expires", v);
  }
  resp
}

pub(crate) fn check_read_preconditions<G>(
  ctx: &Ctx<G>,
  etag: &str,
  updated_ms: u64,
  copy_source: bool,
) -> S3Result<Option<Response>> {
  let (h_match, h_none, h_mod_since, h_unmod_since) = if copy_source {
    (
      "x-amz-copy-source-if-match",
      "x-amz-copy-source-if-none-match",
      "x-amz-copy-source-if-modified-since",
      "x-amz-copy-source-if-unmodified-since",
    )
  } else {
    (
      "if-match",
      "if-none-match",
      "if-modified-since",
      "if-unmodified-since",
    )
  };
  if let Some(m) = ctx.header(h_match)
    && !etag_header_matches(m, etag)
  {
    return Err(S3Error::new(
      S3ErrCode::PreconditionFailed,
      "If-Match failed",
    ));
  }
  if let Some(nm) = ctx.header(h_none)
    && etag_header_matches(nm, etag)
  {
    if copy_source {
      return Err(S3Error::new(
        S3ErrCode::PreconditionFailed,
        "copy source If-None-Match failed",
      ));
    }
    return Ok(Some(
      Response::new(StatusCode::NOT_MODIFIED).header("etag", format!("\"{etag}\"")),
    ));
  }
  let obj_secs = i64::try_from(updated_ms / 1_000).unwrap_or(0);
  if let Some(ims) = ctx.header(h_mod_since)
    && let Some(since_secs) = parse_http_or_iso_secs(ims)
    && obj_secs <= since_secs
  {
    if copy_source {
      return Err(S3Error::new(
        S3ErrCode::PreconditionFailed,
        "copy source If-Modified-Since failed",
      ));
    }
    return Ok(Some(
      Response::new(StatusCode::NOT_MODIFIED).header("etag", format!("\"{etag}\"")),
    ));
  }
  if let Some(ius) = ctx.header(h_unmod_since)
    && let Some(unmod_secs) = parse_http_or_iso_secs(ius)
    && obj_secs > unmod_secs
  {
    return Err(S3Error::new(
      S3ErrCode::PreconditionFailed,
      "If-Unmodified-Since failed",
    ));
  }
  Ok(None)
}
