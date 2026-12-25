//! Shared S3 gateway store, `EngineAdapterSpi`, KV `b'o'` keys, and authorization helpers.

use core::{
  cell::{Cell, RefCell},
  fmt::Write as _,
};
use std::rc::Rc;

use anydb_base::crypto::sha256;
pub use anydb_obj_s3::is_valid_bucket_name;
use anydb_obj_s3::{
  BlobRef, BucketNotificationConfig, BucketRegisterCtx, ObjectCurrentRecord,
  key::object_current_key,
};
use anydb_rel_sys::ResourceRow;
use anydb_spi_kv::{CdcSource, KvStore, KvTxn, ShardFence};
use anydb_spi_obj::{ObjKey, ObjStore, ObjStreamStore};
use anydb_spi_proto::{EventTxnSink, ProtoErr, ProtoResult};
use anydb_spi_rel::{RelRow, RelTxn};
use anydb_spi_tenant::{
  AuthSession, CapMask, CredentialMode, CredentialPayload, EngineAdapterSpi, EngineEnd, EngineHub,
  EngineLink, Error as SpiTenantError, ProvisionReq, ProvisionRes, Result as SpiTenantResult,
  RetireReq, TenantAuthSpi,
};
use anydb_spi_type::{DatabaseId, EngineId, ResourceId, SchemaId};
use anydb_tenant::TenantPlane;
use icode::{Decode, Encode};

pub use crate::keys::*;
use crate::{
  auth::{CAP_S3_WRITE, now_ms, refresh_tenant_state},
  bucket_cfg::{BucketPolicyRecord, CFG_PAB, CFG_POLICY, PublicAccessBlockConfig},
  error::{S3ErrCode, S3Error, S3Result},
  policy_eval::{
    CompiledPolicy, PolicyDecision, PolicyEvalReq, compile_bucket_policy, evaluate_bucket_policy,
  },
  usage_quota::{
    NoopQuotaLease, NoopUsageSink, S3QuotaLeaseSpi, S3QuotaLedger, S3UsageAccumulator, S3UsageSink,
  },
};

/// Default bucket resource namespace inside a tenant.
pub const DEFAULT_BUCKET_NS: &str = "default";

/// Retention lock mode persisted on objects and defaults.
pub const RETENTION_NONE: u8 = 0;
/// Governance retention mode (bypassable with header + permission).
pub const RETENTION_GOVERNANCE: u8 = 1;
/// Compliance retention mode (immutable until expiry).
pub const RETENTION_COMPLIANCE: u8 = 2;

/// `EngineAdapterSpi` for `EngineId::S3` validating bucket names and provisioning bucket resources.
#[derive(Debug, Clone, Copy, Default)]
pub struct S3BucketAdapter;

impl EngineAdapterSpi for S3BucketAdapter {
  const ENGINE_ID: EngineId = EngineId::S3;
  const ENGINE_NAME: &'static str = "s3";

  fn credential_mode() -> CredentialMode {
    CredentialMode::Optional
  }

  fn validate_resource_name(name: &str) -> SpiTenantResult<()> {
    if !is_valid_bucket_name(name) {
      return Err(SpiTenantError::InvalidResourceName(Box::from(name)));
    }
    Ok(())
  }

  fn parse_config(bytes: &[u8]) -> SpiTenantResult<Vec<u8>> {
    Ok(bytes.to_vec())
  }

  fn encode_credential(kind: u8, bytes: &[u8]) -> SpiTenantResult<CredentialPayload> {
    Ok(CredentialPayload::new(kind, bytes.to_vec()))
  }

  async fn provision(&self, req: &ProvisionReq<'_>) -> SpiTenantResult<ProvisionRes> {
    Ok(ProvisionRes {
      resource_id: req.resource_id,
      incarnation: req.incarnation,
    })
  }

  async fn retire(&self, _req: &RetireReq) -> SpiTenantResult<()> {
    Ok(())
  }
}

/// Static engine hub containing [`S3BucketAdapter`].
pub type S3Hub = EngineHub<EngineLink<S3BucketAdapter, EngineEnd>>;

/// Constructs the static [`S3Hub`] used for bucket resource provisioning and retirement.
#[must_use]
pub fn s3_hub() -> S3Hub {
  EngineHub::new(S3BucketAdapter)
}

/// Extended per-object metadata stored alongside `ObjectCurrentRecord`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct ObjectExtraMeta {
  /// High 64 bits of deterministic 128-bit ETag.
  pub etag_hi: u64,
  /// Low 64 bits of deterministic 128-bit ETag.
  pub etag_lo: u64,
  /// Non-zero part count suffix for multipart upload ETags (`"{32hex}-{parts}"`).
  pub multipart_parts: u32,
  /// Castagnoli CRC32C checksum over the full payload.
  pub crc32c: u32,
  /// Relative `ObjStore` key when stored out-of-line.
  pub obj_key: String,
  /// MIME content type.
  pub content_type: String,
  /// Custom `x-amz-meta-*` user headers.
  pub user_meta: Vec<(String, String)>,
  /// Standard `Cache-Control` response header.
  pub cache_control: String,
  /// Standard `Content-Disposition` response header.
  pub content_disposition: String,
  /// Standard `Content-Encoding` response header.
  pub content_encoding: String,
  /// Standard `Content-Language` response header.
  pub content_language: String,
  /// Standard `Expires` response header.
  pub expires: String,
  /// Optional S3 checksum algorithm (`0` = none, `1..=4` = `S3ChecksumAlg`).
  pub checksum_alg: u8,
  /// Base64-encoded checksum digest when `checksum_alg != 0`.
  pub checksum_b64: String,
  /// Server-side encryption algorithm (`""`, `"AES256"`, `"aws:kms"`).
  pub sse_alg: String,
  /// KMS key identifier for `aws:kms`.
  pub sse_kms_key_id: String,
  /// SSE-C customer algorithm (`"AES256"` when encrypted with customer key).
  pub sse_c_alg: String,
  /// Canonical base64 MD5 of customer SSE-C key.
  pub sse_c_key_md5: String,
  /// Object lock retention mode (`0` = none, `1` = GOVERNANCE, `2` = COMPLIANCE).
  pub retention_mode: u8,
  /// Object lock retain-until timestamp in epoch ms.
  pub retain_until_ms: u64,
  /// Object lock legal hold (`true` = ON).
  pub legal_hold: bool,
  /// Per-object key/value tags.
  pub tags: Vec<(String, String)>,
  /// Assigned S3 version id (empty when unversioned).
  pub version_id: String,
  /// Plaintext logical size in bytes (co-located for zero-point-get listing).
  pub size_byte: u64,
  /// Last modification timestamp in epoch ms (co-located for zero-point-get listing).
  pub updated_ms: u64,
}

impl ObjectExtraMeta {
  /// Formats the unquoted S3 ETag string.
  #[must_use]
  pub fn etag_str(&self) -> String {
    format_etag_str(self.etag_hi, self.etag_lo, self.multipart_parts)
  }
}

/// Per-version metadata row enabling `versionId` reads, delete markers, and version promotion.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct ObjectVersionMeta {
  /// Version identifier (`"null"` when suspended, `"v..."` when enabled).
  pub version_id: String,
  /// HLC physical ms used in `object_version_key`.
  pub hlc_ms: u64,
  /// HLC logical counter used in `object_version_key`.
  pub hlc_logical: u32,
  /// Monotonic sequence used in `object_version_key`.
  pub seq: u64,
  /// Whether this version represents a delete marker.
  pub is_delete_marker: bool,
  /// Creation/modification timestamp in epoch ms.
  pub updated_ms: u64,
  /// Plaintext logical size in bytes (`0` for delete markers).
  pub size_byte: u64,
  /// Extended object metadata (unused for delete markers).
  pub extra: ObjectExtraMeta,
}

/// Compact latest-first version summary stored under `OBJ_VERSION_LIST` for zero-point-get listing.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct VersionListEntry {
  /// Version identifier (`"null"` or `"v..."`).
  pub version_id: String,
  /// HLC physical ms.
  pub hlc_ms: u64,
  /// HLC logical counter.
  pub hlc_logical: u32,
  /// Monotonic sequence.
  pub seq: u64,
  /// Whether this entry is a delete marker.
  pub is_delete_marker: bool,
  /// Creation/modification timestamp in epoch ms.
  pub updated_ms: u64,
  /// Plaintext logical size in bytes (`0` for delete markers).
  pub size_byte: u64,
  /// High 64 bits of ETag.
  pub etag_hi: u64,
  /// Low 64 bits of ETag.
  pub etag_lo: u64,
  /// Multipart part count (`0` for non-multipart).
  pub multipart_parts: u32,
}

impl VersionListEntry {
  /// Formats the unquoted S3 ETag string.
  #[must_use]
  pub fn etag_str(&self) -> String {
    format_etag_str(self.etag_hi, self.etag_lo, self.multipart_parts)
  }
}

/// Active multipart upload metadata row.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct MultipartUploadRecord {
  /// Owning bucket id.
  pub bucket_id: u64,
  /// Multipart upload identifier.
  pub upload_id: String,
  /// Target logical object key.
  pub key: String,
  /// Content-Type supplied at initiation.
  pub content_type: String,
  /// Custom `x-amz-meta-*` user headers supplied at initiation.
  pub user_meta: Vec<(String, String)>,
  /// Standard `Cache-Control` header supplied at initiation.
  pub cache_control: String,
  /// Standard `Content-Disposition` header supplied at initiation.
  pub content_disposition: String,
  /// Standard `Content-Encoding` header supplied at initiation.
  pub content_encoding: String,
  /// Standard `Content-Language` header supplied at initiation.
  pub content_language: String,
  /// Standard `Expires` header supplied at initiation.
  pub expires: String,
  /// Requested checksum algorithm (`0` = none).
  pub checksum_alg: u8,
  /// Server-side encryption algorithm.
  pub sse_alg: String,
  /// KMS key identifier.
  pub sse_kms_key_id: String,
  /// SSE-C customer algorithm.
  pub sse_c_alg: String,
  /// SSE-C customer key MD5 base64.
  pub sse_c_key_md5: String,
  /// Initial object lock retention mode.
  pub retention_mode: u8,
  /// Initial object lock retain-until epoch ms.
  pub retain_until_ms: u64,
  /// Initial legal hold state.
  pub legal_hold: bool,
  /// Tags supplied at initiation via `x-amz-tagging`.
  pub tags: Vec<(String, String)>,
  /// Creation timestamp in epoch ms.
  pub created_ms: u64,
}

/// Uploaded multipart part metadata row.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct MultipartPartRecord {
  /// 1-based part number.
  pub part_number: u32,
  /// Payload length in bytes.
  pub size_byte: u64,
  /// High 64 bits of part ETag.
  pub etag_hi: u64,
  /// Low 64 bits of part ETag.
  pub etag_lo: u64,
  /// Castagnoli CRC32C checksum of the part.
  pub crc32c: u32,
  /// Optional S3 checksum algorithm (`0` = none).
  pub checksum_alg: u8,
  /// Base64-encoded checksum digest when `checksum_alg != 0`.
  pub checksum_b64: String,
  /// `ObjStore` key for parts `> INLINE_MAX_BYTE`.
  pub obj_key: String,
  /// Inline payload for parts `<= INLINE_MAX_BYTE`.
  pub inline_data: Vec<u8>,
  /// Stored payload length in bytes (after optional SSE-C sealing).
  pub stored_byte: u64,
  /// Upload timestamp in epoch ms.
  pub updated_ms: u64,
}

impl MultipartPartRecord {
  /// Formats the unquoted part ETag.
  #[must_use]
  pub fn etag_str(&self) -> String {
    format_etag_str(self.etag_hi, self.etag_lo, 0)
  }
}

/// Shared blob reference count row enabling zero-copy `CopyObject` and safe reclamation.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct BlobEntry {
  /// Allocated blob identifier.
  pub blob_id: u64,
  /// Underlying `ObjStore` key.
  pub obj_key: String,
  /// Live reference count across `ObjectCurrentRecord`s.
  pub ref_cnt: u32,
  /// Castagnoli CRC32C checksum of the blob bytes.
  pub crc32c: u32,
  /// Payload byte length.
  pub size_byte: u64,
}

/// Formats an unquoted S3 ETag string from 128-bit digest halves and optional part count.
#[must_use]
pub fn format_etag_str(hi: u64, lo: u64, multipart_parts: u32) -> String {
  let mut out = String::with_capacity(44);
  let _ = write!(out, "{hi:016x}{lo:016x}");
  if multipart_parts > 0 {
    let _ = write!(out, "-{multipart_parts}");
  }
  out
}

/// Converts the leading 16 bytes of a SHA-256 digest into `(etag_hi, etag_lo)`.
#[must_use]
pub(crate) fn etag_128_from_digest(digest: &[u8; 32]) -> (u64, u64) {
  let (Some(hi), Some(lo)) = (digest[..8].try_into().ok(), digest[8..16].try_into().ok()) else {
    return (0, 0);
  };
  (u64::from_be_bytes(hi), u64::from_be_bytes(lo))
}

/// Computes deterministic `(etag_hi, etag_lo)` from payload bytes via SHA-256.
#[must_use]
pub fn compute_etag_128(data: &[u8]) -> (u64, u64) {
  etag_128_from_digest(&sha256(data))
}

/// Transactional outbox sink forwarding `EventEmitSpi` writes into `KvStore::Txn` with shard fencing.
pub struct GatewayTxnSink<'a, K: KvStore> {
  kv: &'a K,
  txn: &'a mut K::Txn,
  fence_li: &'a mut Vec<ShardFence>,
}

impl<'a, K: KvStore> GatewayTxnSink<'a, K> {
  /// Creates a new sink bound to `txn` and `fence_li`.
  pub fn new(kv: &'a K, txn: &'a mut K::Txn, fence_li: &'a mut Vec<ShardFence>) -> Self {
    Self { kv, txn, fence_li }
  }
}

impl<K: KvStore> EventTxnSink for GatewayTxnSink<'_, K> {
  fn put(&mut self, key: Vec<u8>, value: Vec<u8>) -> ProtoResult<()> {
    push_unique_fence(self.kv, self.fence_li, &key)
      .map_err(|err| ProtoErr::EmitFailed(err.to_string().into()))?;
    self
      .txn
      .put(key, value)
      .map_err(|err| ProtoErr::EmitFailed(err.to_string().into()))
  }

  fn delete(&mut self, key: Vec<u8>) -> ProtoResult<()> {
    push_unique_fence(self.kv, self.fence_li, &key)
      .map_err(|err| ProtoErr::EmitFailed(err.to_string().into()))?;
    self
      .txn
      .delete(key)
      .map_err(|err| ProtoErr::EmitFailed(err.to_string().into()))
  }
}

/// Default streaming byte-range window per `ObjStreamStore::get_stream` call (256 MiB).
pub(crate) const DEFAULT_STREAM_RANGE_WINDOW_BYTE: u64 = 256 * 1024 * 1024;

/// Combines a bucket policy evaluation outcome with bucket RBAC (`rbac_ok`) and caller capability.
#[must_use]
pub(crate) const fn eval_auth_decision(
  decision: PolicyDecision,
  rbac_ok: bool,
  session_has_cap: bool,
) -> bool {
  match decision {
    PolicyDecision::ExplicitDeny => false,
    PolicyDecision::ExplicitAllow => session_has_cap,
    PolicyDecision::Default => rbac_ok,
  }
}

pub(crate) type LoadedPolicyCtx = (
  Rc<CompiledPolicy>,
  Option<PublicAccessBlockConfig>,
  Option<String>,
);

pub(crate) struct PreparedBucketAuth {
  pub(crate) res: anydb_tenant::ResourceRecord,
  pub(crate) rbac_ok: bool,
  pub(crate) policy_ctx: Option<LoadedPolicyCtx>,
}

/// Core S3 metadata and object store coordinator.
pub struct S3Store<B, O, S = NoopUsageSink, L = NoopQuotaLease> {
  pub(crate) plane: TenantPlane<B>,
  pub(crate) obj: O,
  pub(crate) usage: Rc<S3UsageAccumulator<S>>,
  pub(crate) quota: Rc<S3QuotaLedger<L>>,
  pub(crate) stream_range_window_bytes: Cell<u64>,
  pub(crate) sweep_cursors: RefCell<[Option<Vec<u8>>; 2]>,
  pub(crate) policy_cache: RefCell<Vec<(u64, String, Rc<CompiledPolicy>)>>,
}

impl<B: KvStore + CdcSource + Clone + 'static, O: ObjStore + ObjStreamStore + Clone + 'static>
  S3Store<B, O, NoopUsageSink, NoopQuotaLease>
{
  /// Builds an `S3Store` backed by `kv` and `obj` with default no-op usage/lease hooks.
  pub fn new(kv: B, obj: O) -> S3Result<Self> {
    Self::new_with_hooks(
      kv,
      obj,
      Rc::new(S3UsageAccumulator::default()),
      Rc::new(S3QuotaLedger::default()),
    )
  }
}

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Store<B, O, S, L>
{
  /// Builds an `S3Store` with caller-supplied usage accumulator and quota ledger.
  pub fn new_with_hooks(
    kv: B,
    obj: O,
    usage: Rc<S3UsageAccumulator<S>>,
    quota: Rc<S3QuotaLedger<L>>,
  ) -> S3Result<Self> {
    let plane = TenantPlane::new(kv)?;
    Ok(Self {
      plane,
      obj,
      usage,
      quota,
      stream_range_window_bytes: Cell::new(DEFAULT_STREAM_RANGE_WINDOW_BYTE),
      sweep_cursors: RefCell::new([None, None]),
      policy_cache: RefCell::new(Vec::new()),
    })
  }

  pub(crate) fn set_stream_range_window_bytes(&self, window_bytes: u64) {
    self
      .stream_range_window_bytes
      .set(window_bytes.clamp(1, u64::from(u32::MAX)));
  }

  /// Borrows the per-core usage accumulator.
  #[must_use]
  pub fn usage(&self) -> &Rc<S3UsageAccumulator<S>> {
    &self.usage
  }

  /// Borrows the per-core hard quota ledger.
  #[must_use]
  pub fn quota(&self) -> &Rc<S3QuotaLedger<L>> {
    &self.quota
  }

  /// Borrows the underlying tenant control plane.
  #[must_use]
  pub(crate) const fn plane(&self) -> &TenantPlane<B> {
    &self.plane
  }

  pub(crate) fn evict_policy_cache(&self, bucket_id: u64) {
    self
      .policy_cache
      .borrow_mut()
      .retain(|(id, ..)| *id != bucket_id);
  }

  pub(crate) async fn load_policy_ctx(
    &self,
    session: &AuthSession,
    bucket_id: u64,
  ) -> S3Result<Option<LoadedPolicyCtx>> {
    let Some(rec) = self
      .load_bucket_cfg::<BucketPolicyRecord>(bucket_id, CFG_POLICY)
      .await?
    else {
      self.evict_policy_cache(bucket_id);
      return Ok(None);
    };

    let compiled = {
      let mut cache = self.policy_cache.borrow_mut();
      if let Some((_, cj, cc)) = cache.iter().find(|(id, ..)| *id == bucket_id)
        && *cj == rec.policy_json
      {
        Rc::clone(cc)
      } else {
        let next = Rc::new(compile_bucket_policy(&rec.policy_json)?);
        cache.retain(|(id, ..)| *id != bucket_id);
        if cache.len() >= 64 {
          cache.remove(0);
        }
        cache.push((bucket_id, rec.policy_json, Rc::clone(&next)));
        next
      }
    };

    let pab = if compiled.is_public {
      self
        .load_bucket_cfg::<PublicAccessBlockConfig>(bucket_id, CFG_PAB)
        .await?
    } else {
      None
    };
    let principal_name = if compiled.needs_principal_name {
      self
        .plane
        .get_principal(session.tenant_id, session.principal_id.get())
        .await?
        .map(|p| p.name)
    } else {
      None
    };
    Ok(Some((compiled, pab, principal_name)))
  }

  pub(crate) fn evaluate_loaded_policy(
    policy_ctx: Option<&LoadedPolicyCtx>,
    session: &AuthSession,
    bucket: &str,
    action: &str,
    key: Option<&str>,
    prefix: Option<&str>,
  ) -> PolicyDecision {
    let Some((compiled, pab, principal_name)) = policy_ctx else {
      return PolicyDecision::Default;
    };
    let req = PolicyEvalReq {
      tenant_id: session.tenant_id.get(),
      principal_id: session.principal_id.get(),
      principal_name: principal_name.as_deref(),
      action,
      bucket,
      key,
      prefix,
    };
    evaluate_bucket_policy(compiled, *pab, &req)
  }

  /// Resolves an active bucket, checks tenant gate/quota, and snapshots RBAC and bucket policy once.
  pub(crate) async fn prepare_bucket_auth(
    &self,
    session: &AuthSession,
    bucket: &str,
    cap: CapMask,
  ) -> S3Result<PreparedBucketAuth> {
    if !is_valid_bucket_name(bucket) {
      return Err(S3Error::new(
        S3ErrCode::InvalidBucketName,
        "invalid bucket name",
      ));
    }
    refresh_tenant_state(&self.plane, session.tenant_id).await?;
    let Some(res) = self
      .plane
      .resource_by_name(
        session.tenant_id,
        DEFAULT_BUCKET_NS,
        EngineId::S3.get(),
        bucket,
      )
      .await?
    else {
      return Err(S3Error::new(
        S3ErrCode::NoSuchBucket,
        "bucket does not exist",
      ));
    };
    let Some(rid) = ResourceId::new(res.resource_id) else {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "zero bucket resource id",
      ));
    };
    self.plane.sync_gate_cdc().await?;
    let gate = self.plane.check_gate_fresh(session.tenant_id)?;
    if gate.suspended || !gate.engine_mask.contains(EngineId::S3) {
      return Err(S3Error::new(
        S3ErrCode::AccessDenied,
        "S3 engine disabled or tenant suspended",
      ));
    }
    if (cap.raw() & CAP_S3_WRITE) != 0 && gate.quota_exceeded {
      return Err(S3Error::new(
        S3ErrCode::QuotaExceeded,
        "tenant storage quota exceeded",
      ));
    }
    let rbac_ok = self.plane.authorize(session, rid, cap).await?;
    let policy_ctx = self.load_policy_ctx(session, res.resource_id).await?;
    Ok(PreparedBucketAuth {
      res,
      rbac_ok,
      policy_ctx,
    })
  }

  async fn authorize_bucket_target_actions(
    &self,
    session: &AuthSession,
    bucket: &str,
    key: Option<&str>,
    prefix: Option<&str>,
    actions: &[&str],
    cap: CapMask,
  ) -> S3Result<anydb_tenant::ResourceRecord> {
    let auth = self.prepare_bucket_auth(session, bucket, cap).await?;
    let session_has_cap = session.cap_mask.contains(cap);
    for &action in actions {
      let decision = Self::evaluate_loaded_policy(
        auth.policy_ctx.as_ref(),
        session,
        bucket,
        action,
        key,
        prefix,
      );
      if !eval_auth_decision(decision, auth.rbac_ok, session_has_cap) {
        return Err(S3Error::new(
          S3ErrCode::AccessDenied,
          "principal denied by RBAC or bucket policy",
        ));
      }
    }
    Ok(auth.res)
  }

  /// Resolves an active bucket and authorizes a primary object `action` plus an optional secondary action.
  pub(crate) async fn authorize_object_actions(
    &self,
    session: &AuthSession,
    bucket: &str,
    key: &str,
    action: &str,
    extra_action: Option<&str>,
    cap: CapMask,
  ) -> S3Result<anydb_tenant::ResourceRecord> {
    let pair = [action, extra_action.unwrap_or(action)];
    let slice = if extra_action.is_some() {
      &pair[..]
    } else {
      &pair[..1]
    };
    self
      .authorize_bucket_target_actions(session, bucket, Some(key), None, slice, cap)
      .await
  }

  /// Resolves an active bucket and authorizes a bucket-level S3 `action`.
  pub(crate) async fn authorize_bucket_action(
    &self,
    session: &AuthSession,
    bucket: &str,
    action: &str,
    cap: CapMask,
  ) -> S3Result<anydb_tenant::ResourceRecord> {
    self
      .authorize_bucket_target_actions(session, bucket, None, None, &[action], cap)
      .await
  }

  /// Resolves an active bucket and authorizes a list operation carrying an optional `prefix`.
  pub(crate) async fn authorize_bucket_prefix(
    &self,
    session: &AuthSession,
    bucket: &str,
    action: &str,
    prefix: Option<&str>,
    cap: CapMask,
  ) -> S3Result<anydb_tenant::ResourceRecord> {
    self
      .authorize_bucket_target_actions(session, bucket, None, prefix, &[action], cap)
      .await
  }

  /// Resolves an active bucket and authorizes an object-level S3 `action` on `key`.
  pub(crate) async fn authorize_object(
    &self,
    session: &AuthSession,
    bucket: &str,
    key: &str,
    action: &str,
    cap: CapMask,
  ) -> S3Result<anydb_tenant::ResourceRecord> {
    self
      .authorize_bucket_target_actions(session, bucket, Some(key), None, &[action], cap)
      .await
  }

  /// Decrements a `BlobEntry` reference count inside `txn` and returns any `ObjKey` to delete after commit.
  pub(crate) async fn dec_blob_ref_in_txn(
    &self,
    txn: &mut B::Txn,
    fence_li: &mut Vec<ShardFence>,
    blob_ref: Option<&BlobRef>,
  ) -> S3Result<Option<ObjKey>> {
    let Some(bref) = blob_ref else {
      return Ok(None);
    };
    let bkey = blob_entry_key(bref.blob_id);
    let Some(raw) = txn.get(&bkey, None).await? else {
      return Ok(None);
    };
    let mut entry: BlobEntry = icode::decode(&raw)
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt blob entry"))?;
    push_unique_fence(self.plane.store(), fence_li, &bkey)?;
    if entry.ref_cnt <= 1 {
      txn.delete(bkey)?;
      if bref.packed {
        return Ok(None);
      }
      return ObjKey::parse(&entry.obj_key)
        .map(Some)
        .map_err(S3Error::from);
    }
    entry.ref_cnt = entry.ref_cnt.saturating_sub(1);
    txn.put(bkey, icode::encode(&entry))?;
    Ok(None)
  }

  /// Best-effort cleanup of unreferenced `ObjStore` keys after transaction commit/abort.
  pub(crate) async fn delete_orphan_blobs(&self, keys: Vec<ObjKey>) {
    for key in keys {
      let _ = self.obj.delete(&key).await;
    }
  }

  /// Loads `ObjectCurrentRecord` and optional `ObjectExtraMeta` for `(bucket_id, key)`.
  pub(crate) async fn load_current_object(
    &self,
    bucket_id: u64,
    key: &str,
  ) -> S3Result<Option<(ObjectCurrentRecord, Option<ObjectExtraMeta>)>> {
    let kv = self.plane.store();
    let cur_key = object_current_key(bucket_id, key);
    let Some(cur_raw) = kv.get(&cur_key, None, None).await? else {
      return Ok(None);
    };
    let cur: ObjectCurrentRecord = icode::decode(&cur_raw)
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectCurrentRecord"))?;
    let ex_key = extra_meta_key(bucket_id, key);
    let ex = match kv.get(&ex_key, None, None).await? {
      Some(raw) => Some(
        icode::decode::<ObjectExtraMeta>(&raw)
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectExtraMeta"))?,
      ),
      None => None,
    };
    Ok(Some((cur, ex)))
  }

  /// Registers bucket notification rules in `trigger_rule` via the tenant's shard-aware engine.
  pub(crate) async fn register_notifications(
    &self,
    session: &AuthSession,
    cfg: &BucketNotificationConfig,
  ) -> S3Result<()> {
    let mut txn = self
      .plane
      .rel()
      .begin(
        session.tenant_id,
        DatabaseId::new(0),
        SchemaId::new(0),
        ResourceRow::TABLE,
      )
      .await?;
    let ctx = BucketRegisterCtx {
      caller: session,
      owner: session.tenant_id,
      namespace: DEFAULT_BUCKET_NS,
      now_ms: now_ms(),
    };
    cfg.register(self.plane.rel(), &mut txn, &ctx).await?;
    txn.commit().await?;
    refresh_tenant_state(&self.plane, session.tenant_id).await?;
    Ok(())
  }
}

pub use crate::checksum::{etag_header_matches, parse_byte_range};
