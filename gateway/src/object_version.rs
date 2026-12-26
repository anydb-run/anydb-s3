//! Shared object header extraction, conditional checks, SSE-C, Object Lock, and versioning helpers.

use anydb_obj_s3::{
  BlobRef, BucketEventReq, ObjectCurrentRecord, ObjectVersionRecord, Placement,
  key::{ObjKey as S3ObjKey, decode_obj_key, object_current_key, object_version_key},
  stage_bucket_event,
};
use anydb_spi_kv::{CdcSource, KeyRange, KvStore, KvTxn, ShardFence};
use anydb_spi_obj::{ObjKey, ObjStore, ObjStreamStore};
use anydb_spi_tenant::AuthSession;
use anydb_tenant::ResourceRecord;
use hio::srv::{Ctx, Response};

use crate::{
  bucket_cfg::{
    BucketEncryptionConfig, BucketVersioningState, CFG_ENCRYPTION, CFG_OBJECT_LOCK,
    ObjectLockConfig,
  },
  checksum::{
    SseCustomerKey, SseEnvScope, apply_checksum_header, parse_http_or_iso_secs, parse_sse_c_headers,
  },
  error::{S3ErrCode, S3Error, S3Result},
  meta::{
    BlobEntry, ChecksumDigest, GatewayTxnSink, ObjectExtraMeta, ObjectVersionMeta,
    RETENTION_COMPLIANCE, RETENTION_GOVERNANCE, RETENTION_NONE, S3Store, SseAlg, SseCAlg, SseMeta,
    StoredVersionId, VersionListEntry, blob_entry_key, decode_version_list_parts, extra_meta_key,
    object_version_range, push_unique_fence, version_list_key, version_list_object_range,
    version_meta_key,
  },
  multipart::apply_sse_headers,
  object::build_event_payload,
  usage_ops::UsageDeltaSummary,
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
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
  pub sse_alg: SseAlg,
  pub sse_kms_key_id: String,
  pub sse_c: Option<SseCustomerKey>,
  pub retention_mode: u8,
  pub retain_until_ms: u64,
  pub legal_hold: bool,
}

pub(crate) trait AttrSource {
  fn attr(&self, lower_name: &str) -> Option<&str>;
  fn collect_user_meta(&self, out: &mut Vec<(String, String)>) -> S3Result<()>;
}

pub(crate) fn push_user_meta(
  out: &mut Vec<(String, String)>,
  meta_bytes: &mut usize,
  suffix: &str,
  val: &str,
) -> S3Result<()> {
  if suffix.is_empty() {
    return Ok(());
  }
  *meta_bytes = meta_bytes.saturating_add(suffix.len() + val.len());
  if *meta_bytes > MAX_USER_META_BYTES {
    return Err(S3Error::new(
      S3ErrCode::MetadataTooLarge,
      "user metadata exceeds 2 KiB limit",
    ));
  }
  out.push((suffix.to_owned(), val.to_owned()));
  Ok(())
}

struct CtxAttrSource<'a, G>(&'a Ctx<G>);

impl<G> AttrSource for CtxAttrSource<'_, G> {
  fn attr(&self, lower_name: &str) -> Option<&str> {
    self.0.header(lower_name)
  }

  fn collect_user_meta(&self, out: &mut Vec<(String, String)>) -> S3Result<()> {
    let mut meta_bytes = 0usize;
    for (name, val) in self.0.head().field_li() {
      let lower = name.to_ascii_lowercase();
      if let Some(suffix) = lower.strip_prefix("x-amz-meta-") {
        push_user_meta(out, &mut meta_bytes, suffix, val)?;
      }
    }
    Ok(())
  }
}

pub(crate) fn extract_object_attrs<A: AttrSource>(
  src: &A,
  content_type_fallback: Option<&str>,
  filter_aws_chunked: bool,
  sse_c: Option<SseCustomerKey>,
  lock_cfg: Option<&ObjectLockConfig>,
  enc_cfg: Option<&BucketEncryptionConfig>,
  now: u64,
) -> S3Result<ExtractedHeaders> {
  let content_type = src
    .attr("content-type")
    .or(content_type_fallback)
    .filter(|s| !s.is_empty())
    .unwrap_or("application/octet-stream")
    .to_owned();
  let mut user_meta = Vec::new();
  src.collect_user_meta(&mut user_meta)?;
  let cache_control = src.attr("cache-control").unwrap_or("").to_owned();
  let content_disposition = src.attr("content-disposition").unwrap_or("").to_owned();
  let content_encoding = src
    .attr("content-encoding")
    .filter(|v| !filter_aws_chunked || !v.eq_ignore_ascii_case("aws-chunked"))
    .unwrap_or("")
    .to_owned();
  let content_language = src.attr("content-language").unwrap_or("").to_owned();
  let expires = src.attr("expires").unwrap_or("").to_owned();
  let tags = match src.attr("x-amz-tagging") {
    Some(raw) => parse_tagging_header(raw)?,
    None => Vec::new(),
  };

  let req_sse = src.attr("x-amz-server-side-encryption");
  let req_kms_key = src.attr("x-amz-server-side-encryption-aws-kms-key-id");
  if sse_c.is_some() && (req_sse.is_some() || req_kms_key.is_some()) {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "conflicting SSE-C and SSE-S3/SSE-KMS headers",
    ));
  }
  let (sse_alg, sse_kms_key_id) = if sse_c.is_some() {
    (SseAlg::None, String::new())
  } else if let Some(alg_raw) = req_sse {
    let Some(alg) = SseAlg::parse(alg_raw).filter(|a| !a.is_none()) else {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "unsupported x-amz-server-side-encryption",
      ));
    };
    if alg == SseAlg::Aes256 && req_kms_key.is_some() {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "KMS key id is invalid with AES256",
      ));
    }
    (alg, req_kms_key.unwrap_or("").to_owned())
  } else if req_kms_key.is_some() {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "KMS key id requires x-amz-server-side-encryption: aws:kms",
    ));
  } else if let Some(def) = enc_cfg {
    (def.alg(), def.kms_key_id.clone())
  } else {
    (SseAlg::None, String::new())
  };

  let hdr_mode = src.attr("x-amz-object-lock-mode");
  let hdr_until = src.attr("x-amz-object-lock-retain-until-date");
  let hdr_lh = src.attr("x-amz-object-lock-legal-hold");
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

pub(crate) fn extract_put_headers<G>(
  ctx: &Ctx<G>,
  lock_cfg: Option<&ObjectLockConfig>,
  enc_cfg: Option<&BucketEncryptionConfig>,
  now: u64,
) -> S3Result<ExtractedHeaders> {
  let sse_c = parse_sse_c_headers(ctx, false)?;
  extract_object_attrs(
    &CtxAttrSource(ctx),
    None,
    true,
    sse_c,
    lock_cfg,
    enc_cfg,
    now,
  )
}

pub(crate) fn enforce_delete_lock(
  bypass_governance: bool,
  extra: Option<&ObjectExtraMeta>,
  now: u64,
) -> S3Result<()> {
  let Some(ex) = extra else {
    return Ok(());
  };
  if ex.legal_hold() {
    return Err(S3Error::new(
      S3ErrCode::AccessDenied,
      "object is protected by Legal Hold",
    ));
  }
  if ex.retention_mode() == RETENTION_COMPLIANCE && ex.retain_until_ms() > now {
    return Err(S3Error::new(
      S3ErrCode::AccessDenied,
      "object is protected by COMPLIANCE retention",
    ));
  }
  if ex.retention_mode() == RETENTION_GOVERNANCE && ex.retain_until_ms() > now && !bypass_governance
  {
    return Err(S3Error::new(
      S3ErrCode::AccessDenied,
      "object is protected by GOVERNANCE retention",
    ));
  }
  Ok(())
}

pub(crate) struct WriteObjectSpec<'a> {
  pub versioning: BucketVersioningState,
  pub bucket_id: u64,
  pub bucket: &'a str,
  pub key: &'a str,
  pub now: u64,
  pub size_byte: u64,
  pub etag: [u8; 16],
  pub multipart_parts: u32,
  pub placement: Placement,
  pub inline_data: Vec<u8>,
  pub blob_ref: Option<BlobRef>,
  pub new_blob_entry: Option<BlobEntry>,
  pub extra_rec: ObjectExtraMeta,
  pub sse_dek: Option<[u8; 32]>,
  pub prev_cur: Option<&'a ObjectCurrentRecord>,
  pub write_cur_cond: anydb_spi_kv::WriteCond,
  pub session: &'a AuthSession,
  pub event_kind: &'a str,
  pub etag_str: &'a str,
}

pub(crate) struct WriteObjectOutcome {
  pub version_id: Option<String>,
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
      let mut vm: ObjectVersionMeta = icode::decode(&vm_raw)
        .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectVersionMeta"))?;
      if vm.stored_version().format_http().as_deref() != Some(vid) {
        return Err(S3Error::new(
          S3ErrCode::AccessDenied,
          "ObjectVersionMeta version identity mismatch",
        ));
      }
      if vm.is_delete_marker() {
        let mut extra = ObjectExtraMeta::default();
        extra.set_version_kind(vm.stored_version());
        let cur = ObjectCurrentRecord {
          version_seq: vm.seq,
          size_byte: 0,
          etag: [0u8; 16],
          multipart_parts: 0,
          placement: Placement::Inline,
          inline_data: Vec::new(),
          blob_ref: None,
          updated_ms: vm.hlc_ms,
          ext_flags: 0,
        };
        return Ok(Some((cur, Some(extra), true)));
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
        version_seq: vm.seq,
        size_byte: ver.size_byte,
        etag: ver.etag,
        multipart_parts: ver.multipart_parts,
        placement: ver.placement,
        inline_data: ver.inline_data,
        blob_ref: ver.blob_ref,
        updated_ms: vm.hlc_ms,
        ext_flags: ver.ext_flags,
      };
      return Ok(Some((cur, Some(vm.take_hydrated_extra()), false)));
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
    let Some((_, _, hlc_ms, _, seq)) = decode_version_list_parts(&first.key) else {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "corrupt VersionList key",
      ));
    };
    let entry: VersionListEntry = icode::decode(&first.val)
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt VersionListEntry"))?;
    Ok(
      entry
        .is_delete_marker()
        .then(|| entry.version_id_str(hlc_ms, seq)),
    )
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
    let Some((_, _, hlc_ms, _, seq)) = decode_version_list_parts(&first.key) else {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "corrupt VersionList key",
      ));
    };
    let entry: VersionListEntry = icode::decode(&first.val)
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt VersionListEntry"))?;
    Ok(
      entry
        .is_delete_marker()
        .then(|| entry.version_id_str(hlc_ms, seq)),
    )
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
      etag,
      multipart_parts,
      placement,
      inline_data,
      blob_ref,
      new_blob_entry,
      extra_rec,
      sse_dek,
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

    let stored_version = match versioning {
      BucketVersioningState::Unversioned | BucketVersioningState::Suspended => {
        // Replace any existing `"null"` version and release its blob if unreferenced.
        let null_vm_key = version_meta_key(bucket_id, key, "null");
        if let Some(raw_vm) = txn.get(&null_vm_key, None).await? {
          let old_vm: ObjectVersionMeta = icode::decode(&raw_vm)
            .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectVersionMeta"))?;
          if !old_vm.is_delete_marker() {
            enforce_delete_lock(false, old_vm.extra.as_ref(), now)?;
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
            if !old_vm.is_delete_marker() {
              let old_b = i64::try_from(old_ver.size_byte).unwrap_or(i64::MAX);
              delta_logical_bytes = new_bytes.saturating_sub(old_b);
              delta_obj_cnt = 0;
            }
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
          StoredVersionId::Null
        } else {
          StoredVersionId::Unversioned
        }
      }
      BucketVersioningState::Enabled => StoredVersionId::Assigned {
        hlc_ms,
        seq: next_seq,
      },
    };

    let mut extra_rec = extra_rec;
    extra_rec.set_version_kind(stored_version);
    if let Some(dek_bytes) = sse_dek {
      let sse_alg = extra_rec.sse.sse_alg();
      let kms_key_id = extra_rec.sse.kms_key_id().to_owned();
      let wrapped = self.sse_provider.borrow().wrap_dek(
        bucket_id,
        sse_alg,
        &kms_key_id,
        SseEnvScope::Object {
          key,
          hlc_ms,
          ver_seq: next_seq,
        },
        &dek_bytes,
      )?;
      extra_rec.sse = SseMeta::from_parts_with_env(
        sse_alg,
        kms_key_id,
        wrapped,
        extra_rec.sse.sse_c_alg(),
        extra_rec.sse.sse_c_key_md5(),
      );
    }
    let cur_rec = ObjectCurrentRecord {
      version_seq: next_seq,
      size_byte,
      etag,
      multipart_parts,
      placement,
      updated_ms: hlc_ms,
      inline_data: inline_data.clone(),
      blob_ref: blob_ref.clone(),
      ext_flags: 0,
    };
    let ver_rec = ObjectVersionRecord {
      size_byte,
      etag,
      multipart_parts,
      is_current: true,
      placement,
      inline_data,
      blob_ref,
      ext_flags: 0,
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

    let is_null_version = !matches!(stored_version, StoredVersionId::Assigned { .. });
    let vlist = VersionListEntry {
      flags: VersionListEntry::pack_flags(false, is_null_version),
      size_byte,
      etag,
      multipart_parts,
    };
    let vl_key = version_list_key(bucket_id, key, hlc_ms, hlc_logical, next_seq);
    push_unique_fence(kv, fence_li, &vl_key)?;
    txn.put(vl_key, icode::encode(&vlist))?;

    let vm_key = version_meta_key(bucket_id, key, &stored_version.storage_key_id());
    let mut vm = ObjectVersionMeta {
      hlc_ms,
      hlc_logical,
      seq: next_seq,
      flags: ObjectVersionMeta::pack_flags(false, is_null_version),
      extra: None,
    };
    vm.set_stripped_extra(extra_rec);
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
      version_id: stored_version.format_http(),
      orphan_blobs,
      delta: UsageDeltaSummary {
        logical_bytes: delta_logical_bytes,
        obj_cnt: delta_obj_cnt,
        meta_bytes: delta_obj_cnt.saturating_mul(meta_unit),
      },
    })
  }
}

pub(crate) struct PutWriteSpec<'a> {
  pub res: &'a ResourceRecord,
  pub bucket: &'a str,
  pub key: &'a str,
  pub versioning: BucketVersioningState,
  pub hdrs: ExtractedHeaders,
  pub existing: Option<Option<(ObjectCurrentRecord, Option<ObjectExtraMeta>)>>,
  pub if_match: Option<&'a str>,
  pub if_none_match: Option<&'a str>,
  pub now: u64,
}

pub(crate) struct PutWriteOutcome {
  pub etag_str: String,
  pub version_id: Option<String>,
  pub sse_alg: SseAlg,
  pub eff_kms_key_id: String,
  pub sse_c_alg: SseCAlg,
  pub sse_c_key_md5: Option<[u8; 16]>,
  pub checksum: Option<ChecksumDigest>,
}

pub(crate) fn apply_put_write_headers(mut resp: Response, out: &PutWriteOutcome) -> Response {
  if let Some(vid) = &out.version_id {
    resp = resp.header("x-amz-version-id", vid.clone());
  }
  resp = apply_sse_headers(
    resp,
    out.sse_alg,
    &out.eff_kms_key_id,
    out.sse_c_alg,
    out.sse_c_key_md5,
  );
  apply_checksum_header(resp, out.checksum)
}
