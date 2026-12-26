//! Shared S3 gateway store, `EngineAdapterSpi`, KV `b'o'` keys, and authorization helpers.

use core::cell::{Cell, RefCell};
use std::rc::Rc;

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

use crate::{
  auth::{CAP_S3_WRITE, now_ms, refresh_tenant_state},
  bucket_cfg::PublicAccessBlockConfig,
  checksum::SseKeyProvider,
  error::{S3ErrCode, S3Error, S3Result},
  policy_cache::PolicyCache,
  policy_eval::{CompiledPolicy, PolicyDecision, PolicyEvalReq, evaluate_bucket_policy},
  usage_quota::{
    NoopQuotaLease, NoopUsageSink, S3QuotaLeaseSpi, S3QuotaLedger, S3UsageAccumulator, S3UsageSink,
  },
};
pub use crate::{keys::*, meta_bin::*};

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

/// Per-version metadata pointer row enabling `versionId` reads, delete markers, and version promotion.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct ObjectVersionMeta {
  /// HLC physical ms used in `object_version_key` (also serves as `updated_ms`).
  pub hlc_ms: u64,
  /// HLC logical counter used in `object_version_key`.
  pub hlc_logical: u32,
  /// Monotonic sequence used in `object_version_key`.
  pub seq: u64,
  /// Bitflags (`VM_FLAG_DELETE_MARKER`, `VM_FLAG_NULL_VERSION`) + forward-compatible flags.
  #[icode(default)]
  pub flags: u8,
  /// Extended object metadata (`None` for delete markers).
  #[icode(default)]
  pub extra: Option<ObjectExtraMeta>,
}

impl ObjectVersionMeta {
  /// Packs delete-marker and null-version booleans into `flags`.
  #[must_use]
  pub const fn pack_flags(is_delete_marker: bool, is_null_version: bool) -> u8 {
    (if is_delete_marker {
      VM_FLAG_DELETE_MARKER
    } else {
      0
    }) | (if is_null_version {
      VM_FLAG_NULL_VERSION
    } else {
      0
    })
  }

  /// Whether this version represents a delete marker.
  #[must_use]
  pub const fn is_delete_marker(&self) -> bool {
    (self.flags & VM_FLAG_DELETE_MARKER) != 0
  }

  /// Whether this version uses `"null"` version id instead of `"v{hlc_ms}{seq}"`.
  #[must_use]
  pub const fn is_null_version(&self) -> bool {
    (self.flags & VM_FLAG_NULL_VERSION) != 0
  }

  /// Canonical [`StoredVersionId`] derived from `flags`, `hlc_ms`, and `seq`.
  #[must_use]
  pub const fn stored_version(&self) -> StoredVersionId {
    if self.is_null_version() {
      StoredVersionId::Null
    } else {
      StoredVersionId::Assigned {
        hlc_ms: self.hlc_ms,
        seq: self.seq,
      }
    }
  }

  /// Takes `extra` and rehydrates version-kind flags from this row's version identity.
  #[must_use]
  pub fn take_hydrated_extra(&mut self) -> ObjectExtraMeta {
    let mut ex = self.extra.take().unwrap_or_default();
    ex.set_version_kind(self.stored_version());
    ex
  }

  /// Clears redundant version-kind bits before persistence since `hlc_ms`/`seq`/`flags` already encode it.
  pub fn set_stripped_extra(&mut self, mut ex: ObjectExtraMeta) {
    ex.ext_flags &= !EX_VER_MASK;
    self.extra = Some(ex);
  }
}

/// Compact latest-first version summary stored under `OBJ_VERSION_LIST` (`hlc_ms`/`seq`/`key` live in KV key).
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct VersionListEntry {
  /// Plaintext logical size in bytes (`0` for delete markers).
  pub size_byte: u64,
  /// Full 128-bit ETag digest bytes.
  pub etag: [u8; 16],
  /// Multipart part count (`0` for non-multipart).
  pub multipart_parts: u32,
  /// Bitflags (`VM_FLAG_DELETE_MARKER`, `VM_FLAG_NULL_VERSION`) + forward-compatible flags.
  #[icode(default)]
  pub flags: u8,
}

impl VersionListEntry {
  /// Packs delete-marker and null-version booleans into `flags`.
  #[must_use]
  pub const fn pack_flags(is_delete_marker: bool, is_null_version: bool) -> u8 {
    ObjectVersionMeta::pack_flags(is_delete_marker, is_null_version)
  }

  /// Whether this entry is a delete marker.
  #[must_use]
  pub const fn is_delete_marker(&self) -> bool {
    (self.flags & VM_FLAG_DELETE_MARKER) != 0
  }

  /// Whether this entry uses `"null"` instead of `format_version_id(hlc_ms, seq)`.
  #[must_use]
  pub const fn is_null_version(&self) -> bool {
    (self.flags & VM_FLAG_NULL_VERSION) != 0
  }

  /// Formats the unquoted S3 ETag string.
  #[must_use]
  pub fn etag_str(&self) -> String {
    format_etag_bytes(&self.etag, self.multipart_parts)
  }

  /// Formats the S3 version identifier using `(hlc_ms, seq)` decoded from the KV key.
  #[must_use]
  pub fn version_id_str(&self, hlc_ms: u64, seq: u64) -> String {
    format_version_id_for(self.is_null_version(), hlc_ms, seq)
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
  /// Server-side encryption algorithm discriminator.
  pub sse_alg: SseAlg,
  /// KMS key identifier.
  pub sse_kms_key_id: String,
  /// SSE-C customer algorithm discriminator.
  pub sse_c_alg: SseCAlg,
  /// Raw 128-bit MD5 of SSE-C customer key.
  pub sse_c_key_md5: Option<[u8; 16]>,
  /// Initial object lock retention mode.
  pub retention_mode: u8,
  /// Initial object lock retain-until epoch ms.
  pub retain_until_ms: u64,
  /// Initial legal hold state.
  pub legal_hold: bool,
  /// Tags supplied at initiation via `x-amz-tagging`.
  pub tags: Vec<(String, String)>,
  /// Creation timestamp in epoch ms.
  #[icode(default)]
  pub created_ms: u64,
  /// Serialized `chunk_aead::EnvelopeHeader` for multipart SSE-S3/SSE-KMS uploads.
  #[icode(default)]
  pub sse_env: Vec<u8>,
}

/// Uploaded multipart part metadata row.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct MultipartPartRecord {
  /// 1-based part number.
  pub part_number: u32,
  /// Payload length in bytes.
  pub size_byte: u64,
  /// Full 128-bit part ETag bytes.
  pub etag: [u8; 16],
  /// Castagnoli CRC32C checksum of the part.
  pub crc32c: u32,
  /// Optional binary S3 checksum digest (`None` when unset).
  pub checksum: Option<ChecksumDigest>,
  /// Compact `ObjStore` coordinate for parts `> INLINE_MAX_BYTE` (`None` when inline).
  pub blob_coord: Option<ScopedBlobCoord>,
  /// Stored payload length in bytes (after optional SSE-C sealing).
  pub stored_byte: u64,
  /// Upload timestamp in epoch ms.
  pub updated_ms: u64,
  /// Inline payload for parts `<= INLINE_MAX_BYTE`.
  #[icode(default)]
  pub inline_data: Vec<u8>,
}

impl MultipartPartRecord {
  /// Formats the unquoted part ETag.
  #[must_use]
  pub fn etag_str(&self) -> String {
    format_etag_bytes(&self.etag, 0)
  }
}

/// Shared blob reference count row enabling zero-copy `CopyObject` and safe reclamation.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct BlobEntry {
  /// Allocated blob identifier.
  pub blob_id: u64,
  /// Compact `ObjStore` blob coordinate.
  pub blob_coord: ScopedBlobCoord,
  /// Live reference count across `ObjectCurrentRecord`s.
  pub ref_cnt: u32,
  /// Castagnoli CRC32C checksum of the blob bytes.
  pub crc32c: u32,
  /// Payload byte length.
  #[icode(default)]
  pub size_byte: u64,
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
  pub(crate) policy_cache: PolicyCache,
  pub(crate) sse_provider: RefCell<SseKeyProvider>,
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
      policy_cache: PolicyCache::new(),
      sse_provider: RefCell::new(SseKeyProvider::default()),
    })
  }

  /// Replaces the SSE-S3 / SSE-KMS key wrapper configuration for this per-core store.
  pub fn set_sse_provider(&self, provider: SseKeyProvider) {
    *self.sse_provider.borrow_mut() = provider;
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
      return entry.blob_coord.to_obj_key().map(Some);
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
