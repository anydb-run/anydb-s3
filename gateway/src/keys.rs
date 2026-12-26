//! Gateway-owned KV `b'o'` key encoders, range bounds, and shard-fence helpers.

use anydb_obj_s3::key::{OBJ_OBJECT_VERSION, OBJ_PREFIX, OBJ_UPPER};
use anydb_spi_kv::{KvStore, ShardFence};
use anydb_spi_obj::ObjKey;
use anydb_spi_type::TenantId;
use ordkey::{KeyCursor, KeyEncoder, bytes_prefix_bounds, prefix_end};

use crate::error::{S3ErrCode, S3Error, S3Result};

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
/// Gateway KV `b'o'` subdomain for latest-first version listing summaries (`(bucket_id, key, hlc_desc, seq_desc)`).
pub const OBJ_VERSION_LIST: u8 = 0x36;
/// Gateway KV `b'o'` subdomain for key-ordered multipart upload listings (`(bucket_id, key, upload_id)`).
pub const OBJ_MP_UPLOAD_INDEX: u8 = 0x37;
/// Gateway KV `b'o'` subdomain for post-commit idempotent cleanup markers (`upload` or `bucket`).
pub const OBJ_CLEANUP_PENDING: u8 = 0x38;
/// Gateway KV `b'o'` subdomain for bucket-to-tenant CORS preflight routing (`(bucket, tenant_id)`).
pub const OBJ_CORS_ROUTE: u8 = 0x39;

const BUCKET_LIFECYCLE_LOCK_KIND: u8 = 0xFF;
const CLEANUP_KIND_UPLOAD: u8 = 0;
const CLEANUP_KIND_BUCKET: u8 = 1;

/// Encodes `ObjectExtraMeta` key.
#[must_use]
pub fn extra_meta_key(bucket_id: u64, key: &str) -> Vec<u8> {
  KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_EXTRA_META])
    .u64(bucket_id)
    .bytes(key.as_bytes())
    .finish()
}

/// Half-open bounds covering all `ObjectExtraMeta` rows of `bucket_id`.
#[must_use]
pub fn extra_meta_bucket_range(bucket_id: u64) -> (Vec<u8>, Vec<u8>) {
  let start = KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_EXTRA_META])
    .u64(bucket_id)
    .finish();
  let end = prefix_end(&start).unwrap_or_else(|| vec![OBJ_UPPER]);
  (start, end)
}

/// Computes `O(log N)` jump bounds for `ObjectExtraMeta` keys matching `(bucket_id, prefix*)`.
#[must_use]
pub fn extra_meta_prefix_bounds(bucket_id: u64, prefix: &str) -> Option<(Vec<u8>, Vec<u8>)> {
  let head = KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_EXTRA_META])
    .u64(bucket_id)
    .finish();
  bytes_prefix_bounds(&head, prefix.as_bytes())
}

/// Decodes `(bucket_id, key)` from an `ObjectExtraMeta` key.
pub fn decode_extra_meta_key(raw: &[u8]) -> Option<(u64, String)> {
  if raw.len() < 2 || raw[0] != OBJ_PREFIX || raw[1] != OBJ_EXTRA_META {
    return None;
  }
  let mut cur = KeyCursor::new(&raw[2..]);
  let bucket_id = cur.u64().ok()?;
  let key_bytes = cur.bytes().ok()?;
  cur.finish().ok()?;
  let key = String::from_utf8(key_bytes).ok()?;
  Some((bucket_id, key))
}

/// Formats a 64-bit internal `upload_id` into canonical 16-character lowercase hex for HTTP/XML boundaries.
#[must_use]
pub fn format_upload_id(upload_id: u64) -> String {
  format!("{upload_id:016x}")
}

/// Parses a 16-character hexadecimal S3 `uploadId` query parameter into `u64`.
pub fn parse_upload_id(raw: &str) -> S3Result<u64> {
  if raw.len() != 16 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "uploadId must be 16 hexadecimal characters",
    ));
  }
  u64::from_str_radix(raw, 16)
    .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "invalid uploadId"))
}

/// Encodes `MultipartUploadRecord` key.
#[must_use]
pub fn mp_upload_key(bucket_id: u64, upload_id: u64) -> Vec<u8> {
  KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_MP_UPLOAD])
    .u64(bucket_id)
    .u64(upload_id)
    .finish()
}

/// Decodes `(bucket_id, upload_id)` from an `OBJ_MP_UPLOAD` key.
#[must_use]
pub fn decode_mp_upload_key(raw: &[u8]) -> Option<(u64, u64)> {
  if raw.len() < 2 || raw[0] != OBJ_PREFIX || raw[1] != OBJ_MP_UPLOAD {
    return None;
  }
  let mut cur = KeyCursor::new(&raw[2..]);
  let bucket_id = cur.u64().ok()?;
  let upload_id = cur.u64().ok()?;
  cur.finish().ok()?;
  Some((bucket_id, upload_id))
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

/// Encodes key-ordered multipart upload index key (`(bucket_id, key, upload_id)`).
#[must_use]
pub fn mp_upload_index_key(bucket_id: u64, key: &str, upload_id: u64) -> Vec<u8> {
  KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_MP_UPLOAD_INDEX])
    .u64(bucket_id)
    .bytes(key.as_bytes())
    .u64(upload_id)
    .finish()
}

/// Half-open bounds covering all `OBJ_MP_UPLOAD_INDEX` rows of `bucket_id`.
#[must_use]
pub fn mp_upload_index_bucket_range(bucket_id: u64) -> (Vec<u8>, Vec<u8>) {
  let start = KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_MP_UPLOAD_INDEX])
    .u64(bucket_id)
    .finish();
  let end = prefix_end(&start).unwrap_or_else(|| vec![OBJ_UPPER]);
  (start, end)
}

/// Half-open bounds covering `OBJ_MP_UPLOAD_INDEX` rows for `(bucket_id, prefix*)`.
#[must_use]
pub fn mp_upload_index_prefix_bounds(bucket_id: u64, prefix: &str) -> Option<(Vec<u8>, Vec<u8>)> {
  let head = KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_MP_UPLOAD_INDEX])
    .u64(bucket_id)
    .finish();
  bytes_prefix_bounds(&head, prefix.as_bytes())
}

/// Encodes the lower scan bound for `(bucket_id, key)` inside `OBJ_MP_UPLOAD_INDEX`.
#[must_use]
pub fn mp_upload_index_key_start(bucket_id: u64, key: &str) -> Vec<u8> {
  KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_MP_UPLOAD_INDEX])
    .u64(bucket_id)
    .bytes(key.as_bytes())
    .finish()
}

/// Decodes `(bucket_id, key, upload_id)` from an `OBJ_MP_UPLOAD_INDEX` key.
pub fn decode_mp_upload_index_key(raw: &[u8]) -> Option<(u64, String, u64)> {
  if raw.len() < 2 || raw[0] != OBJ_PREFIX || raw[1] != OBJ_MP_UPLOAD_INDEX {
    return None;
  }
  let mut cur = KeyCursor::new(&raw[2..]);
  let bucket_id = cur.u64().ok()?;
  let key = String::from_utf8(cur.bytes().ok()?).ok()?;
  let upload_id = cur.u64().ok()?;
  cur.finish().ok()?;
  Some((bucket_id, key, upload_id))
}

/// Encodes `MultipartPartRecord` key.
#[must_use]
pub fn mp_part_key(bucket_id: u64, upload_id: u64, part_number: u32) -> Vec<u8> {
  KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_MP_PART])
    .u64(bucket_id)
    .u64(upload_id)
    .u32(part_number)
    .finish()
}

/// Half-open bounds covering all parts of `(bucket_id, upload_id)`.
#[must_use]
pub fn mp_part_range(bucket_id: u64, upload_id: u64) -> (Vec<u8>, Vec<u8>) {
  let start = KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_MP_PART])
    .u64(bucket_id)
    .u64(upload_id)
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
  let _ = cur.u64().ok()?;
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

/// Encodes the bucket lifecycle lock key serializing `DELETE /{bucket}` against concurrent writes.
#[must_use]
pub fn bucket_lifecycle_lock_key(bucket_id: u64) -> Vec<u8> {
  bucket_cfg_key(bucket_id, BUCKET_LIFECYCLE_LOCK_KIND)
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

/// Encodes a latest-first `VersionListEntry` key matching `object_version_key` ordering.
#[must_use]
pub fn version_list_key(
  bucket_id: u64,
  key: &str,
  hlc_physical_ms: u64,
  hlc_logical: u32,
  seq: u64,
) -> Vec<u8> {
  KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_VERSION_LIST])
    .u64(bucket_id)
    .bytes(key.as_bytes())
    .u64_desc(hlc_physical_ms)
    .u32_desc(hlc_logical)
    .u64_desc(seq)
    .finish()
}

/// Half-open bounds covering all `VersionListEntry` rows of `bucket_id`.
#[must_use]
pub fn version_list_bucket_range(bucket_id: u64) -> (Vec<u8>, Vec<u8>) {
  let start = KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_VERSION_LIST])
    .u64(bucket_id)
    .finish();
  let end = prefix_end(&start).unwrap_or_else(|| vec![OBJ_UPPER]);
  (start, end)
}

/// Half-open bounds covering all `VersionListEntry` rows for `(bucket_id, key)`, latest first.
#[must_use]
pub fn version_list_object_range(bucket_id: u64, key: &str) -> (Vec<u8>, Vec<u8>) {
  let start = KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_VERSION_LIST])
    .u64(bucket_id)
    .bytes(key.as_bytes())
    .finish();
  let end = prefix_end(&start).unwrap_or_else(|| vec![OBJ_UPPER]);
  (start, end)
}

/// Half-open bounds covering `VersionListEntry` rows of `(bucket_id, prefix*)`.
#[must_use]
pub fn version_list_prefix_bounds(bucket_id: u64, prefix: &str) -> Option<(Vec<u8>, Vec<u8>)> {
  let head = KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_VERSION_LIST])
    .u64(bucket_id)
    .finish();
  bytes_prefix_bounds(&head, prefix.as_bytes())
}

/// Decodes `(bucket_id, key)` from a `VersionListEntry` key.
pub fn decode_version_list_key(raw: &[u8]) -> Option<(u64, String)> {
  let (bucket_id, key, ..) = decode_version_list_parts(raw)?;
  Some((bucket_id, key))
}

/// Decodes `(bucket_id, key, hlc_ms, hlc_logical, seq)` from a `VersionListEntry` key.
pub fn decode_version_list_parts(raw: &[u8]) -> Option<(u64, String, u64, u32, u64)> {
  if raw.len() < 2 || raw[0] != OBJ_PREFIX || raw[1] != OBJ_VERSION_LIST {
    return None;
  }
  let mut cur = KeyCursor::new(&raw[2..]);
  let bucket_id = cur.u64().ok()?;
  let key = String::from_utf8(cur.bytes().ok()?).ok()?;
  let hlc_ms = cur.u64_desc().ok()?;
  let hlc_logical = cur.u32_desc().ok()?;
  let seq = cur.u64_desc().ok()?;
  cur.finish().ok()?;
  Some((bucket_id, key, hlc_ms, hlc_logical, seq))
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
  bytes_prefix_bounds(&head, prefix.as_bytes())
}

/// Encodes post-commit idempotent upload-parts cleanup marker `(bucket_id, upload_id)`.
#[must_use]
pub fn cleanup_upload_key(bucket_id: u64, upload_id: u64) -> Vec<u8> {
  KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_CLEANUP_PENDING, CLEANUP_KIND_UPLOAD])
    .u64(bucket_id)
    .u64(upload_id)
    .finish()
}

/// Encodes post-retire idempotent bucket cleanup marker `(bucket_id)`.
#[must_use]
pub fn cleanup_bucket_key(bucket_id: u64) -> Vec<u8> {
  KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_CLEANUP_PENDING, CLEANUP_KIND_BUCKET])
    .u64(bucket_id)
    .finish()
}

/// Half-open bounds covering pending post-commit upload cleanup markers of `bucket_id`.
#[must_use]
pub fn cleanup_upload_bucket_range(bucket_id: u64) -> (Vec<u8>, Vec<u8>) {
  let start = KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_CLEANUP_PENDING, CLEANUP_KIND_UPLOAD])
    .u64(bucket_id)
    .finish();
  let end = prefix_end(&start).unwrap_or_else(|| vec![OBJ_UPPER]);
  (start, end)
}

/// Half-open bounds covering all pending post-commit upload cleanup markers.
#[must_use]
pub fn cleanup_upload_all_range() -> (Vec<u8>, Vec<u8>) {
  let start = vec![OBJ_PREFIX, OBJ_CLEANUP_PENDING, CLEANUP_KIND_UPLOAD];
  let end = prefix_end(&start).unwrap_or_else(|| vec![OBJ_UPPER]);
  (start, end)
}

/// Half-open bounds covering all pending retired-bucket cleanup markers.
#[must_use]
pub fn cleanup_bucket_all_range() -> (Vec<u8>, Vec<u8>) {
  let start = vec![OBJ_PREFIX, OBJ_CLEANUP_PENDING, CLEANUP_KIND_BUCKET];
  let end = prefix_end(&start).unwrap_or_else(|| vec![OBJ_UPPER]);
  (start, end)
}

/// Decodes `(bucket_id, upload_id)` from a pending upload cleanup marker key.
#[must_use]
pub fn decode_cleanup_upload_key(raw: &[u8]) -> Option<(u64, u64)> {
  if raw.len() < 3
    || raw[0] != OBJ_PREFIX
    || raw[1] != OBJ_CLEANUP_PENDING
    || raw[2] != CLEANUP_KIND_UPLOAD
  {
    return None;
  }
  let mut cur = KeyCursor::new(&raw[3..]);
  let bucket_id = cur.u64().ok()?;
  let uid = cur.u64().ok()?;
  cur.finish().ok()?;
  Some((bucket_id, uid))
}

/// Decodes `bucket_id` from a pending retired-bucket cleanup marker key.
#[must_use]
pub fn decode_cleanup_bucket_key(raw: &[u8]) -> Option<u64> {
  if raw.len() < 3
    || raw[0] != OBJ_PREFIX
    || raw[1] != OBJ_CLEANUP_PENDING
    || raw[2] != CLEANUP_KIND_BUCKET
  {
    return None;
  }
  let mut cur = KeyCursor::new(&raw[3..]);
  let bucket_id = cur.u64().ok()?;
  cur.finish().ok()?;
  Some(bucket_id)
}

/// Encodes a CORS preflight bucket-to-tenant route key (`(bucket, tenant_id)`).
#[must_use]
pub fn cors_route_key(bucket: &str, tenant_id: u64) -> Vec<u8> {
  KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_CORS_ROUTE])
    .bytes(bucket.as_bytes())
    .u64(tenant_id)
    .finish()
}

/// Half-open bounds covering all `OBJ_CORS_ROUTE` entries for `bucket`.
#[must_use]
pub fn cors_route_bucket_range(bucket: &str) -> (Vec<u8>, Vec<u8>) {
  let start = KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_CORS_ROUTE])
    .bytes(bucket.as_bytes())
    .finish();
  let end = match prefix_end(&start) {
    Some(end) => end,
    None => vec![OBJ_UPPER],
  };
  (start, end)
}

/// Decodes `tenant_id` from an `OBJ_CORS_ROUTE` key.
#[must_use]
pub fn decode_cors_route_tenant(raw: &[u8]) -> Option<u64> {
  if raw.len() < 2 || raw[0] != OBJ_PREFIX || raw[1] != OBJ_CORS_ROUTE {
    return None;
  }
  let mut cur = KeyCursor::new(&raw[2..]);
  let _ = cur.bytes().ok()?;
  let tid = cur.u64().ok()?;
  cur.finish().ok()?;
  Some(tid)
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
