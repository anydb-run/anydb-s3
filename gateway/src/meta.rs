//! Shared S3 gateway store, `EngineAdapterSpi`, KV `b'o'` keys, and authorization helpers.

use core::{fmt::Write as _, net::Ipv4Addr};
use std::rc::Rc;

use anydb_base::crypto::sha256;
use anydb_obj_s3::{
  BlobRef, BucketNotificationConfig, BucketRegisterCtx, ObjectCurrentRecord,
  key::{OBJ_OBJECT_VERSION, OBJ_PREFIX, OBJ_UPPER, object_current_key},
};
use anydb_rel_sys::ResourceRow;
use anydb_spi_kv::{CdcSource, KvStore, KvTxn, ShardFence};
use anydb_spi_obj::{ObjKey, ObjStore, ObjStreamStore};
use anydb_spi_proto::{EventTxnSink, ProtoErr, ProtoResult};
use anydb_spi_rel::{IdRange, RelAutoId, RelIndex, RelResult, RelRow, RelTable, RelTxn, ShardKey};
use anydb_spi_tenant::{
  AuthSession, CapMask, CredentialMode, CredentialPayload, EngineAdapterSpi, EngineEnd, EngineHub,
  EngineLink, Error as SpiTenantError, ProvisionReq, ProvisionRes, Result as SpiTenantResult,
  RetireReq, TenantAuthSpi,
};
use anydb_spi_type::{
  ColId, DatabaseId, Datum, EngineId, IndexId, ResourceId, SchemaId, TableId, TenantId,
};
use anydb_store::KvRelEngine;
use anydb_tenant::TenantPlane;
use icode::{Decode, Encode};
use ordkey::{KeyCursor, KeyEncoder, prefix_end};

use crate::{
  auth::{CAP_S3_WRITE, now_ms, refresh_tenant_state},
  error::{S3ErrCode, S3Error, S3Result},
  usage_quota::{
    NoopQuotaLease, NoopUsageSink, S3QuotaLeaseSpi, S3QuotaLedger, S3UsageAccumulator, S3UsageSink,
  },
};

/// Default bucket resource namespace inside a tenant.
pub const DEFAULT_BUCKET_NS: &str = "default";

/// Gateway KV `b'o'` subdomain for per-object extended metadata (`(bucket_id, key)`).
pub const OBJ_EXTRA_META: u8 = 0x30;
/// Gateway KV `b'o'` subdomain for active multipart uploads (`(bucket_id, upload_id)`).
pub const OBJ_MP_UPLOAD: u8 = 0x31;
/// Gateway KV `b'o'` subdomain for uploaded multipart parts (`(bucket_id, upload_id, part_num)`).
pub const OBJ_MP_PART: u8 = 0x32;
/// Gateway KV `b'o'` subdomain for shared blob reference counts (`blob_id`).
pub const OBJ_BLOB_ENTRY: u8 = 0x33;
/// Gateway KV `b'o'` subdomain for bucket-level protocol configurations (`(bucket_id, kind)`).
pub const OBJ_BUCKET_CFG: u8 = 0x34;
/// Gateway KV `b'o'` subdomain for per-version object metadata (`(bucket_id, key, version_id)`).
pub const OBJ_VERSION_META: u8 = 0x35;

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

/// Validates an S3 bucket name (`3..=63` lowercase alphanumeric, `-`, `.`, no `..`, not IPv4).
#[must_use]
pub fn is_valid_bucket_name(name: &str) -> bool {
  let bytes = name.as_bytes();
  if bytes.len() < 3 || bytes.len() > 63 {
    return false;
  }
  let valid_edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
  if !valid_edge(bytes[0]) || !valid_edge(bytes[bytes.len() - 1]) {
    return false;
  }
  if bytes
    .iter()
    .any(|&b| !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'))
  {
    return false;
  }
  if name.contains("..") || name.contains(".-") || name.contains("-.") {
    return false;
  }
  if name.parse::<Ipv4Addr>().is_ok() {
    return false;
  }
  true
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

/// Computes deterministic `(etag_hi, etag_lo)` from payload bytes via SHA-256.
#[must_use]
pub fn compute_etag_128(data: &[u8]) -> (u64, u64) {
  let digest = sha256(data);
  let mut hi_bytes = [0u8; 8];
  let mut lo_bytes = [0u8; 8];
  hi_bytes.copy_from_slice(&digest[0..8]);
  lo_bytes.copy_from_slice(&digest[8..16]);
  (u64::from_be_bytes(hi_bytes), u64::from_be_bytes(lo_bytes))
}

/// Encodes `ObjectExtraMeta` key.
#[must_use]
pub fn extra_meta_key(bucket_id: u64, key: &str) -> Vec<u8> {
  KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_EXTRA_META])
    .u64(bucket_id)
    .bytes(key.as_bytes())
    .finish()
}

/// Encodes `MultipartUploadRecord` key.
#[must_use]
pub fn mp_upload_key(bucket_id: u64, upload_id: &str) -> Vec<u8> {
  KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_MP_UPLOAD])
    .u64(bucket_id)
    .bytes(upload_id.as_bytes())
    .finish()
}

/// Half-open bounds covering all active multipart uploads of `bucket_id`.
#[must_use]
pub fn mp_upload_bucket_range(bucket_id: u64) -> (Vec<u8>, Vec<u8>) {
  let start = KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_MP_UPLOAD])
    .u64(bucket_id)
    .finish();
  let end = prefix_end(&start).unwrap_or_else(|| vec![OBJ_UPPER]);
  (start, end)
}

/// Encodes `MultipartPartRecord` key.
#[must_use]
pub fn mp_part_key(bucket_id: u64, upload_id: &str, part_number: u32) -> Vec<u8> {
  KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_MP_PART])
    .u64(bucket_id)
    .bytes(upload_id.as_bytes())
    .u32(part_number)
    .finish()
}

/// Half-open bounds covering all parts of `(bucket_id, upload_id)`.
#[must_use]
pub fn mp_part_range(bucket_id: u64, upload_id: &str) -> (Vec<u8>, Vec<u8>) {
  let start = KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_MP_PART])
    .u64(bucket_id)
    .bytes(upload_id.as_bytes())
    .finish();
  let end = prefix_end(&start).unwrap_or_else(|| vec![OBJ_UPPER]);
  (start, end)
}

/// Decodes part number from a `MultipartPartRecord` key.
#[must_use]
pub fn decode_mp_part_num(raw: &[u8]) -> Option<u32> {
  if raw.len() < 2 || raw[0] != OBJ_PREFIX || raw[1] != OBJ_MP_PART {
    return None;
  }
  let mut cur = KeyCursor::new(&raw[2..]);
  let _ = cur.u64().ok()?;
  let _ = cur.bytes().ok()?;
  let part_num = cur.u32().ok()?;
  cur.finish().ok()?;
  Some(part_num)
}

/// Encodes `BlobEntry` key.
#[must_use]
pub fn blob_entry_key(blob_id: u64) -> Vec<u8> {
  KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_BLOB_ENTRY])
    .u64(blob_id)
    .finish()
}

/// Encodes a bucket configuration key under `OBJ_BUCKET_CFG`.
#[must_use]
pub fn bucket_cfg_key(bucket_id: u64, kind: u8) -> Vec<u8> {
  KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_BUCKET_CFG])
    .u64(bucket_id)
    .u8(kind)
    .finish()
}

/// Half-open bounds covering all bucket configuration rows of `bucket_id`.
#[must_use]
pub fn bucket_cfg_range(bucket_id: u64) -> (Vec<u8>, Vec<u8>) {
  let start = KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_BUCKET_CFG])
    .u64(bucket_id)
    .finish();
  let end = prefix_end(&start).unwrap_or_else(|| vec![OBJ_UPPER]);
  (start, end)
}

/// Encodes an `ObjectVersionMeta` key.
#[must_use]
pub fn version_meta_key(bucket_id: u64, key: &str, version_id: &str) -> Vec<u8> {
  KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_VERSION_META])
    .u64(bucket_id)
    .bytes(key.as_bytes())
    .bytes(version_id.as_bytes())
    .finish()
}

/// Half-open bounds covering all `ObjectVersionMeta` rows of `bucket_id`.
#[must_use]
pub fn version_meta_bucket_range(bucket_id: u64) -> (Vec<u8>, Vec<u8>) {
  let start = KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_VERSION_META])
    .u64(bucket_id)
    .finish();
  let end = prefix_end(&start).unwrap_or_else(|| vec![OBJ_UPPER]);
  (start, end)
}

/// Half-open bounds covering all `ObjectVersionRecord` rows of `bucket_id`.
#[must_use]
pub fn bucket_version_range(bucket_id: u64) -> (Vec<u8>, Vec<u8>) {
  let start = KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_OBJECT_VERSION])
    .u64(bucket_id)
    .finish();
  let end = prefix_end(&start).unwrap_or_else(|| vec![OBJ_UPPER]);
  (start, end)
}

/// Half-open bounds covering all `ObjectVersionRecord` rows for `(bucket_id, key)`, latest first.
#[must_use]
pub fn object_version_range(bucket_id: u64, key: &str) -> (Vec<u8>, Vec<u8>) {
  let start = KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_OBJECT_VERSION])
    .u64(bucket_id)
    .bytes(key.as_bytes())
    .finish();
  let end = prefix_end(&start).unwrap_or_else(|| vec![OBJ_UPPER]);
  (start, end)
}

/// Half-open bounds covering all `ObjectVersionRecord` rows of `(bucket_id, prefix*)`.
#[must_use]
pub fn version_prefix_bounds(bucket_id: u64, prefix: &str) -> Option<(Vec<u8>, Vec<u8>)> {
  let head = KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_OBJECT_VERSION])
    .u64(bucket_id)
    .finish();
  ordkey::bytes_prefix_bounds(&head, prefix.as_bytes())
}

/// Builds a strictly tenant- and bucket-scoped `ObjKey`.
pub fn scoped_obj_key(
  tenant_id: TenantId,
  bucket_id: u64,
  kind: &str,
  logical_key: &str,
  ver: u64,
) -> S3Result<ObjKey> {
  let key_hash = ihash::hash128(logical_key.as_bytes());
  let raw = format!(
    "tenant/{}/bucket/{bucket_id}/{kind}/{key_hash:032x}/{ver}",
    tenant_id.get()
  );
  ObjKey::parse(&raw).map_err(S3Error::from)
}

/// Appends a unique `ShardFence` for `key` into `fence_li`.
pub fn push_unique_fence<K: KvStore>(
  kv: &K,
  fence_li: &mut Vec<ShardFence>,
  key: &[u8],
) -> S3Result<()> {
  let fence = kv.shard_fence(key)?;
  if !fence_li
    .iter()
    .any(|existing| existing.shard == fence.shard)
  {
    fence_li.push(fence);
  }
  Ok(())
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

/// Shard-aware `RelIndex + RelAutoId` adapter so `BucketNotificationConfig::register`
/// works across restarts without an in-memory shard cache warm-up.
pub struct TenantRel<'a, K> {
  rel: &'a KvRelEngine<K>,
  tenant_id: TenantId,
}

impl<'a, K: KvStore + Clone> TenantRel<'a, K> {
  /// Wraps `rel` scoped to `tenant_id`.
  #[must_use]
  pub const fn new(rel: &'a KvRelEngine<K>, tenant_id: TenantId) -> Self {
    Self { rel, tenant_id }
  }
}

impl<K: KvStore + Clone> RelIndex for TenantRel<'_, K> {
  async fn lookup<T: RelTxn>(
    &self,
    txn: &T,
    table: TableId,
    index: IndexId,
    key_li: &[Datum<'_>],
  ) -> RelResult<Vec<anydb_spi_rel::Handle>> {
    if table == ResourceRow::TABLE && index == IndexId::new(1) && key_li.len() == 4 {
      let tbl = self.rel.table_handle(ResourceRow::TABLE)?;
      let shard = ShardKey::from_u64(self.tenant_id.get());
      let ukey = tbl.index_key(&shard, index, key_li)?;
      if let Some(handle_raw) = self
        .rel
        .kv()
        .get(ukey.as_slice(), Some(txn.start_ts().get()), None)
        .await?
      {
        return Ok(vec![anydb_spi_rel::Handle::new(handle_raw)]);
      }
      return Ok(Vec::new());
    }
    self.rel.lookup(txn, table, index, key_li).await
  }

  async fn range<T: RelTxn>(
    &self,
    txn: &T,
    table: TableId,
    index: IndexId,
    range: &anydb_spi_rel::IndexRange,
  ) -> RelResult<Vec<anydb_spi_rel::Handle>> {
    self.rel.range(txn, table, index, range).await
  }
}

impl<K: KvStore + Clone> RelAutoId for TenantRel<'_, K> {
  async fn fetch_range<T: RelTxn>(
    &self,
    txn: &mut T,
    table: TableId,
    col: ColId,
    budget: u32,
  ) -> RelResult<IdRange> {
    self.rel.fetch_range(txn, table, col, budget).await
  }
}

/// Core S3 metadata and object store coordinator.
pub struct S3Store<B, O, S = NoopUsageSink, L = NoopQuotaLease> {
  pub(crate) plane: TenantPlane<B>,
  pub(crate) obj: O,
  pub(crate) usage: Rc<S3UsageAccumulator<S>>,
  pub(crate) quota: Rc<S3QuotaLedger<L>>,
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
    })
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

  /// Resolves an active bucket inside `session.tenant_id` and authorizes `cap` via `TenantPlane`.
  pub(crate) async fn authorize_bucket(
    &self,
    session: &AuthSession,
    bucket: &str,
    cap: CapMask,
  ) -> S3Result<anydb_tenant::ResourceRecord> {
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
    if (cap.raw() & CAP_S3_WRITE) != 0 && gate.quota_exceeded {
      return Err(S3Error::new(
        S3ErrCode::QuotaExceeded,
        "tenant storage quota exceeded",
      ));
    }
    if !self.plane.authorize(session, rid, cap).await? {
      return Err(S3Error::new(
        S3ErrCode::AccessDenied,
        "principal lacks required bucket capability",
      ));
    }
    Ok(res)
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

  /// Helper calling `BucketNotificationConfig::register` with shard-aware `TenantRel`.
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
    let rel = TenantRel::new(self.plane.rel(), session.tenant_id);
    let ctx = BucketRegisterCtx {
      caller: session,
      owner: session.tenant_id,
      namespace: DEFAULT_BUCKET_NS,
      now_ms: now_ms(),
    };
    cfg.register(&rel, &mut txn, &ctx).await?;
    txn.commit().await?;
    refresh_tenant_state(&self.plane, session.tenant_id).await?;
    Ok(())
  }
}

pub use crate::checksum::{etag_header_matches, parse_byte_range};
