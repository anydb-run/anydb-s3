//! Shared object header extraction, conditional checks, SSE-C, Object Lock, and versioning helpers.

use anydb_obj_s3::{
  BlobRef, BucketEventReq, ObjectCurrentRecord, ObjectVersionRecord, Placement,
  key::{ObjKey as S3ObjKey, decode_obj_key, object_current_key, object_version_key},
  stage_bucket_event,
};
use anydb_spi_kv::{CdcSource, KeyRange, KvStore, KvTxn, ShardFence};
use anydb_spi_obj::{ObjKey, ObjStore, ObjStreamStore};
use anydb_spi_tenant::AuthSession;
use hio::srv::{Ctx, Response, StatusCode};

use crate::{
  auth::QueryParams,
  bucket_cfg::{
    BucketEncryptionConfig, BucketVersioningState, CFG_ENCRYPTION, CFG_OBJECT_LOCK,
    ObjectLockConfig,
  },
  checksum::{
    SseCustomerKey, apply_checksum_header, etag_header_matches, parse_http_or_iso_secs,
    parse_sse_c_headers,
  },
  error::{S3ErrCode, S3Error, S3Result},
  meta::{
    BlobEntry, GatewayTxnSink, ObjectExtraMeta, ObjectVersionMeta, RETENTION_COMPLIANCE,
    RETENTION_GOVERNANCE, RETENTION_NONE, S3Store, VersionListEntry, blob_entry_key,
    extra_meta_key, object_version_range, push_unique_fence, version_list_key,
    version_list_object_range, version_meta_key,
  },
  object::build_event_payload,
  usage_ops::UsageDeltaSummary,
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
  xml::{format_http_date_ms, format_iso8601_ms},
  xml_config::parse_tagging_header,
};

const MAX_USER_META_BYTES: usize = 2048;

pub(crate) struct ExtractedHeaders {
  pub content_type: String,
  pub user_meta: Vec<(String, String)>,
  pub cache_control: String,
  pub content_disposition: String,
  pub content_encoding: String,
  pub content_language: String,
  pub expires: String,
  pub tags: Vec<(String, String)>,
  pub sse_alg: String,
  pub sse_kms_key_id: String,
  pub sse_c: Option<SseCustomerKey>,
  pub retention_mode: u8,
  pub retain_until_ms: u64,
  pub legal_hold: bool,
}

pub(crate) fn extract_put_headers<G>(
  ctx: &Ctx<G>,
  lock_cfg: Option<&ObjectLockConfig>,
  enc_cfg: Option<&BucketEncryptionConfig>,
  now: u64,
) -> S3Result<ExtractedHeaders> {
  let content_type = ctx
    .header("content-type")
    .filter(|s| !s.is_empty())
    .unwrap_or("application/octet-stream")
    .to_owned();
  let mut user_meta = Vec::new();
  let mut meta_bytes = 0usize;
  for (name, val) in ctx.head().field_li() {
    let lower = name.to_ascii_lowercase();
    if let Some(suffix) = lower.strip_prefix("x-amz-meta-")
      && !suffix.is_empty()
    {
      meta_bytes = meta_bytes.saturating_add(suffix.len() + val.len());
      if meta_bytes > MAX_USER_META_BYTES {
        return Err(S3Error::new(
          S3ErrCode::MetadataTooLarge,
          "user metadata exceeds 2 KiB limit",
        ));
      }
      user_meta.push((suffix.to_owned(), val.to_owned()));
    }
  }
  let cache_control = ctx.header("cache-control").unwrap_or("").to_owned();
  let content_disposition = ctx.header("content-disposition").unwrap_or("").to_owned();
  let content_encoding = ctx
    .header("content-encoding")
    .filter(|v| !v.eq_ignore_ascii_case("aws-chunked"))
    .unwrap_or("")
    .to_owned();
  let content_language = ctx.header("content-language").unwrap_or("").to_owned();
  let expires = ctx.header("expires").unwrap_or("").to_owned();
  let tags = match ctx.header("x-amz-tagging") {
    Some(raw) => parse_tagging_header(raw)?,
    None => Vec::new(),
  };

  let sse_c = parse_sse_c_headers(ctx, false)?;
  let req_sse = ctx.header("x-amz-server-side-encryption");
  let req_kms_key = ctx.header("x-amz-server-side-encryption-aws-kms-key-id");
  if sse_c.is_some() && (req_sse.is_some() || req_kms_key.is_some()) {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "conflicting SSE-C and SSE-S3/SSE-KMS headers",
    ));
  }
  let (sse_alg, sse_kms_key_id) = if sse_c.is_some() {
    (String::new(), String::new())
  } else if let Some(alg) = req_sse {
    if alg != "AES256" && alg != "aws:kms" {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "unsupported x-amz-server-side-encryption",
      ));
    }
    if alg == "AES256" && req_kms_key.is_some() {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "KMS key id is invalid with AES256",
      ));
    }
    (alg.to_owned(), req_kms_key.unwrap_or("").to_owned())
  } else if req_kms_key.is_some() {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "KMS key id requires x-amz-server-side-encryption: aws:kms",
    ));
  } else if let Some(def) = enc_cfg {
    (def.sse_algorithm.clone(), def.kms_key_id.clone())
  } else {
    (String::new(), String::new())
  };

  let hdr_mode = ctx.header("x-amz-object-lock-mode");
  let hdr_until = ctx.header("x-amz-object-lock-retain-until-date");
  let hdr_lh = ctx.header("x-amz-object-lock-legal-hold");
  let lock_enabled = lock_cfg.is_some_and(|c| c.enabled);
  if (hdr_mode.is_some() || hdr_until.is_some() || hdr_lh.is_some()) && !lock_enabled {
    return Err(S3Error::new(
      S3ErrCode::InvalidRequest,
      "Bucket is missing Object Lock configuration",
    ));
  }
  let (retention_mode, retain_until_ms) = match (hdr_mode, hdr_until) {
    (Some(m), Some(dt)) => {
      let mode = match m {
        "GOVERNANCE" => RETENTION_GOVERNANCE,
        "COMPLIANCE" => RETENTION_COMPLIANCE,
        _ => {
          return Err(S3Error::new(
            S3ErrCode::InvalidArgument,
            "invalid x-amz-object-lock-mode",
          ));
        }
      };
      let secs = parse_http_or_iso_secs(dt)
        .filter(|&s| s > 0)
        .ok_or_else(|| {
          S3Error::new(
            S3ErrCode::InvalidArgument,
            "invalid x-amz-object-lock-retain-until-date",
          )
        })?;
      let ms = (secs as u64) * 1_000;
      if ms <= now {
        return Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          "retain-until date must be in the future",
        ));
      }
      (mode, ms)
    }
    (None, None) => {
      if let Some(cfg) = lock_cfg.filter(|c| c.enabled && c.default_mode != RETENTION_NONE) {
        let days = cfg
          .default_days
          .map(u64::from)
          .or_else(|| cfg.default_years.map(|y| u64::from(y) * 365))
          .unwrap_or(0);
        (
          cfg.default_mode,
          now.saturating_add(days.saturating_mul(86_400_000)),
        )
      } else {
        (RETENTION_NONE, 0)
      }
    }
    _ => {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "x-amz-object-lock-mode and x-amz-object-lock-retain-until-date must both be provided",
      ));
    }
  };
  let legal_hold = match hdr_lh {
    Some("ON") => true,
    Some("OFF") | None => false,
    _ => {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "x-amz-object-lock-legal-hold must be ON or OFF",
      ));
    }
  };

  Ok(ExtractedHeaders {
    content_type,
    user_meta,
    cache_control,
    content_disposition,
    content_encoding,
    content_language,
    expires,
    tags,
    sse_alg,
    sse_kms_key_id,
    sse_c,
    retention_mode,
    retain_until_ms,
    legal_hold,
  })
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

pub(crate) fn enforce_delete_lock(
  bypass_governance: bool,
  extra: Option<&ObjectExtraMeta>,
  now: u64,
) -> S3Result<()> {
  let Some(ex) = extra else {
    return Ok(());
  };
  if ex.legal_hold {
    return Err(S3Error::new(
      S3ErrCode::AccessDenied,
      "object is protected by Legal Hold",
    ));
  }
  if ex.retention_mode == RETENTION_COMPLIANCE && ex.retain_until_ms > now {
    return Err(S3Error::new(
      S3ErrCode::AccessDenied,
      "object is protected by COMPLIANCE retention",
    ));
  }
  if ex.retention_mode == RETENTION_GOVERNANCE && ex.retain_until_ms > now && !bypass_governance {
    return Err(S3Error::new(
      S3ErrCode::AccessDenied,
      "object is protected by GOVERNANCE retention",
    ));
  }
  Ok(())
}

pub(crate) fn format_version_id(hlc_ms: u64, seq: u64) -> String {
  format!("v{hlc_ms:016x}{seq:08x}")
}

pub(crate) struct WriteObjectSpec<'a> {
  pub versioning: BucketVersioningState,
  pub bucket_id: u64,
  pub bucket: &'a str,
  pub key: &'a str,
  pub now: u64,
  pub size_byte: u64,
  pub etag_hi: u64,
  pub placement: Placement,
  pub inline_data: Vec<u8>,
  pub blob_ref: Option<BlobRef>,
  pub new_blob_entry: Option<BlobEntry>,
  pub extra_rec: ObjectExtraMeta,
  pub prev_cur: Option<&'a ObjectCurrentRecord>,
  pub write_cur_cond: anydb_spi_kv::WriteCond,
  pub session: &'a AuthSession,
  pub event_kind: &'a str,
  pub etag_str: &'a str,
}

pub(crate) struct WriteObjectOutcome {
  pub version_id: String,
  pub orphan_blobs: Vec<ObjKey>,
  pub delta: UsageDeltaSummary,
}

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Store<B, O, S, L>
{
  pub(crate) async fn load_bucket_write_cfgs(
    &self,
    bucket_id: u64,
  ) -> S3Result<(
    BucketVersioningState,
    Option<ObjectLockConfig>,
    Option<BucketEncryptionConfig>,
  )> {
    let ver = self.load_versioning_state(bucket_id).await?;
    let lock = self
      .load_bucket_cfg::<ObjectLockConfig>(bucket_id, CFG_OBJECT_LOCK)
      .await?;
    let enc = self
      .load_bucket_cfg::<BucketEncryptionConfig>(bucket_id, CFG_ENCRYPTION)
      .await?;
    Ok((ver, lock, enc))
  }

  /// Resolves either current object or an explicit `versionId`. Returns `(cur, extra, is_delete_marker)`.
  pub(crate) async fn load_object_by_version(
    &self,
    bucket_id: u64,
    key: &str,
    version_id: Option<&str>,
  ) -> S3Result<Option<(ObjectCurrentRecord, Option<ObjectExtraMeta>, bool)>> {
    let kv = self.plane.store();
    if let Some(vid) = version_id {
      let vm_key = version_meta_key(bucket_id, key, vid);
      let Some(vm_raw) = kv.get(&vm_key, None, None).await? else {
        return Err(S3Error::new(
          S3ErrCode::NoSuchVersion,
          "specified versionId does not exist",
        ));
      };
      let vm: ObjectVersionMeta = icode::decode(&vm_raw)
        .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectVersionMeta"))?;
      if vm.is_delete_marker {
        let cur = ObjectCurrentRecord {
          bucket_id,
          key: key.to_owned(),
          version_seq: vm.seq,
          size_byte: 0,
          etag: 0,
          placement: Placement::Inline,
          inline_data: Vec::new(),
          blob_ref: None,
          updated_ms: vm.updated_ms,
        };
        return Ok(Some((cur, Some(vm.extra), true)));
      }
      let vk = object_version_key(bucket_id, key, vm.hlc_ms, vm.hlc_logical, vm.seq);
      let Some(vraw) = kv.get(&vk, None, None).await? else {
        return Err(S3Error::new(
          S3ErrCode::NoSuchVersion,
          "version data row missing",
        ));
      };
      let ver: ObjectVersionRecord = icode::decode(&vraw)
        .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectVersionRecord"))?;
      let cur = ObjectCurrentRecord {
        bucket_id,
        key: ver.key,
        version_seq: ver.seq,
        size_byte: ver.size_byte,
        etag: ver.etag,
        placement: ver.placement,
        inline_data: ver.inline_data,
        blob_ref: ver.blob_ref,
        updated_ms: vm.updated_ms,
      };
      return Ok(Some((cur, Some(vm.extra), false)));
    }
    match self.load_current_object(bucket_id, key).await? {
      Some((cur, ex)) => Ok(Some((cur, ex, false))),
      None => Ok(None),
    }
  }

  /// Checks if the latest version of `(bucket_id, key)` is a delete marker (for `NoSuchKey` headers).
  pub(crate) async fn latest_is_delete_marker(
    &self,
    bucket_id: u64,
    key: &str,
  ) -> S3Result<Option<String>> {
    let kv = self.plane.store();
    let (vs, ve) = version_list_object_range(bucket_id, key);
    let pairs = kv.scan(&KeyRange::forward(vs, ve, 1), None, None).await?;
    let Some(first) = pairs.into_iter().next() else {
      return Ok(None);
    };
    let entry: VersionListEntry = icode::decode(&first.val)
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt VersionListEntry"))?;
    Ok(entry.is_delete_marker.then_some(entry.version_id))
  }

  /// Transaction-local delete-marker check reading from `txn` snapshot.
  pub(crate) async fn latest_is_delete_marker_in_txn(
    txn: &B::Txn,
    bucket_id: u64,
    key: &str,
  ) -> S3Result<Option<String>> {
    let (vs, ve) = version_list_object_range(bucket_id, key);
    let pairs = txn.scan(&KeyRange::forward(vs, ve, 1), None).await?;
    let Some(first) = pairs.into_iter().next() else {
      return Ok(None);
    };
    let entry: VersionListEntry = icode::decode(&first.val)
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt VersionListEntry"))?;
    Ok(entry.is_delete_marker.then_some(entry.version_id))
  }

  /// Writes `ObjectCurrent`, `ObjectExtraMeta`, `ObjectVersion`, `VersionListEntry`, and `ObjectVersionMeta` inside `txn`.
  pub(crate) async fn write_object_records_in_txn(
    &self,
    txn: &mut B::Txn,
    fence_li: &mut Vec<ShardFence>,
    spec: WriteObjectSpec<'_>,
  ) -> S3Result<WriteObjectOutcome> {
    let WriteObjectSpec {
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
      new_blob_entry,
      mut extra_rec,
      prev_cur,
      write_cur_cond,
      session,
      event_kind,
      etag_str,
    } = spec;
    let kv = self.plane.store();
    let mut orphan_blobs = Vec::new();
    let mut prev_seq = prev_cur.map_or(0, |c| c.version_seq);
    let mut prev_hlc = prev_cur.map_or(0, |c| c.updated_ms);
    let mut prev_logical = 0u32;

    // Inspect existing latest version inside `txn` so concurrent writes and delete markers never collide.
    let (vs, ve) = object_version_range(bucket_id, key);
    let latest_pairs = txn.scan(&KeyRange::forward(vs, ve, 1), None).await?;
    if let Some(first) = latest_pairs.first() {
      let S3ObjKey::ObjectVersion {
        hlc_physical_ms,
        hlc_logical,
        seq,
        ..
      } = decode_obj_key(&first.key)
        .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectVersion key"))?
      else {
        return Err(S3Error::new(
          S3ErrCode::InternalError,
          "unexpected key subdomain in object_version_range",
        ));
      };
      prev_seq = prev_seq.max(seq);
      if hlc_physical_ms > prev_hlc {
        prev_hlc = hlc_physical_ms;
        prev_logical = hlc_logical;
      } else if hlc_physical_ms == prev_hlc {
        prev_logical = prev_logical.max(hlc_logical);
      }
    }

    let (hlc_ms, hlc_logical) = if now > prev_hlc {
      (now, 0)
    } else {
      (prev_hlc, prev_logical.saturating_add(1))
    };
    let next_seq = prev_seq.saturating_add(1);
    let new_bytes = i64::try_from(size_byte).unwrap_or(i64::MAX);
    let meta_unit = i64::try_from(key.len()).unwrap_or(0).saturating_add(64);
    let mut delta_logical_bytes = new_bytes;
    let mut delta_obj_cnt = 1i64;

    let version_id = match versioning {
      BucketVersioningState::Unversioned | BucketVersioningState::Suspended => {
        // Replace any existing `"null"` version and release its blob if unreferenced.
        let null_vm_key = version_meta_key(bucket_id, key, "null");
        if let Some(raw_vm) = txn.get(&null_vm_key, None).await? {
          let old_vm: ObjectVersionMeta = icode::decode(&raw_vm)
            .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectVersionMeta"))?;
          if !old_vm.is_delete_marker {
            let old_b = i64::try_from(old_vm.size_byte).unwrap_or(i64::MAX);
            delta_logical_bytes = new_bytes.saturating_sub(old_b);
            delta_obj_cnt = 0;
          }
          let old_vk = object_version_key(
            bucket_id,
            key,
            old_vm.hlc_ms,
            old_vm.hlc_logical,
            old_vm.seq,
          );
          push_unique_fence(kv, fence_li, &old_vk)?;
          if let Some(old_vraw) = txn.get(&old_vk, None).await? {
            let old_ver: ObjectVersionRecord = icode::decode(&old_vraw)
              .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectVersionRecord"))?;
            if let Some(ok) = self
              .dec_blob_ref_in_txn(txn, fence_li, old_ver.blob_ref.as_ref())
              .await?
            {
              orphan_blobs.push(ok);
            }
          }
          txn.delete(old_vk)?;
          let old_vlk = version_list_key(
            bucket_id,
            key,
            old_vm.hlc_ms,
            old_vm.hlc_logical,
            old_vm.seq,
          );
          push_unique_fence(kv, fence_li, &old_vlk)?;
          txn.delete(old_vlk)?;
          push_unique_fence(kv, fence_li, &null_vm_key)?;
          txn.delete(null_vm_key)?;
        } else if versioning == BucketVersioningState::Unversioned
          && let Some(pc) = prev_cur
        {
          let old_b = i64::try_from(pc.size_byte).unwrap_or(i64::MAX);
          delta_logical_bytes = new_bytes.saturating_sub(old_b);
          delta_obj_cnt = 0;
          if let Some(ok) = self
            .dec_blob_ref_in_txn(txn, fence_li, pc.blob_ref.as_ref())
            .await?
          {
            orphan_blobs.push(ok);
          }
        }
        if versioning == BucketVersioningState::Suspended {
          String::from("null")
        } else {
          String::new()
        }
      }
      BucketVersioningState::Enabled => format_version_id(hlc_ms, next_seq),
    };

    extra_rec.version_id = version_id.clone();
    extra_rec.size_byte = size_byte;
    extra_rec.updated_ms = hlc_ms;
    let cur_rec = ObjectCurrentRecord {
      bucket_id,
      key: key.to_owned(),
      version_seq: next_seq,
      size_byte,
      etag: etag_hi,
      placement,
      inline_data: inline_data.clone(),
      blob_ref: blob_ref.clone(),
      updated_ms: hlc_ms,
    };
    let ver_rec = ObjectVersionRecord {
      bucket_id,
      key: key.to_owned(),
      hlc_physical_ms: hlc_ms,
      hlc_logical,
      seq: next_seq,
      size_byte,
      etag: etag_hi,
      is_current: true,
      placement,
      inline_data,
      blob_ref,
    };

    let cur_key = object_current_key(bucket_id, key);
    let ex_key = extra_meta_key(bucket_id, key);
    push_unique_fence(kv, fence_li, &cur_key)?;
    txn.put_cond(cur_key, icode::encode(&cur_rec), write_cur_cond)?;
    push_unique_fence(kv, fence_li, &ex_key)?;
    txn.put(ex_key, icode::encode(&extra_rec))?;

    let ver_key = object_version_key(bucket_id, key, hlc_ms, hlc_logical, next_seq);
    push_unique_fence(kv, fence_li, &ver_key)?;
    txn.put(ver_key, icode::encode(&ver_rec))?;

    let stored_vid = if version_id.is_empty() {
      String::from("null")
    } else {
      version_id.clone()
    };
    let vlist = VersionListEntry {
      version_id: stored_vid.clone(),
      hlc_ms,
      hlc_logical,
      seq: next_seq,
      is_delete_marker: false,
      updated_ms: hlc_ms,
      size_byte,
      etag_hi: extra_rec.etag_hi,
      etag_lo: extra_rec.etag_lo,
      multipart_parts: extra_rec.multipart_parts,
    };
    let vl_key = version_list_key(bucket_id, key, hlc_ms, hlc_logical, next_seq);
    push_unique_fence(kv, fence_li, &vl_key)?;
    txn.put(vl_key, icode::encode(&vlist))?;

    let vm_key = version_meta_key(bucket_id, key, &stored_vid);
    let vm = ObjectVersionMeta {
      version_id: stored_vid,
      hlc_ms,
      hlc_logical,
      seq: next_seq,
      is_delete_marker: false,
      updated_ms: hlc_ms,
      size_byte,
      extra: extra_rec,
    };
    push_unique_fence(kv, fence_li, &vm_key)?;
    txn.put(vm_key, icode::encode(&vm))?;

    if let Some(entry) = new_blob_entry {
      let bkey = blob_entry_key(entry.blob_id);
      push_unique_fence(kv, fence_li, &bkey)?;
      txn.put(bkey, icode::encode(&entry))?;
    }

    let mut sink = GatewayTxnSink::new(kv, txn, fence_li);
    let _ = stage_bucket_event(
      &self.plane,
      &mut sink,
      BucketEventReq {
        tenant_id: session.tenant_id,
        bucket,
        object_key: key,
        event_kind,
        payload: build_event_payload(bucket_id, bucket, key, etag_str, size_byte),
        ctx: &session.trigger_ctx,
        commit_ts: now,
      },
    )?;

    Ok(WriteObjectOutcome {
      version_id,
      orphan_blobs,
      delta: UsageDeltaSummary {
        logical_bytes: delta_logical_bytes,
        obj_cnt: delta_obj_cnt,
        meta_bytes: delta_obj_cnt.saturating_mul(meta_unit),
      },
    })
  }
}
