//! Compact binary S3 metadata types, ETag helpers, and on-demand path formatting (`DF1_12`).

use core::fmt::Write as _;

use anydb_base::crypto::sha256;
use anydb_spi_obj::ObjKey;
use anydb_spi_type::TenantId;
use icode::{Decode, Encode};

use crate::{
  checksum::base64_encode,
  error::{S3Error, S3Result},
};

/// `ScopedBlobCoord::kind` for single-object payloads (`"o"`).
pub const BLOB_KIND_OBJECT: u8 = 0;
/// `ScopedBlobCoord::kind` for multipart part payloads (`"mp"`).
pub const BLOB_KIND_PART: u8 = 1;

/// Fixed-layout binary coordinate for an out-of-line `ObjStore` blob (`ObjKey` assembled on demand).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Encode, Decode)]
pub struct ScopedBlobCoord {
  /// Owning tenant id.
  pub tenant_id: u64,
  /// Owning bucket id at allocation time.
  pub bucket_id: u64,
  /// Blob namespace kind (`0` = `"o"`, `1` = `"mp"`).
  pub kind: u8,
  /// 128-bit `ihash::hash128` of logical key or `{upload_id}/{part_number}`.
  pub key_hash: [u8; 16],
  /// Monotonic `s3_blob` sequence number.
  pub ver: u64,
}

impl ScopedBlobCoord {
  /// Builds a fixed-size coordinate from tenant, bucket, kind, logical key, and sequence `ver`.
  #[must_use]
  pub fn new(tenant_id: TenantId, bucket_id: u64, kind: u8, logical_key: &str, ver: u64) -> Self {
    Self {
      tenant_id: tenant_id.get(),
      bucket_id,
      kind,
      key_hash: ihash::hash128(logical_key.as_bytes()).to_be_bytes(),
      ver,
    }
  }

  /// Materializes the canonical `ObjStore` path only when calling `ObjStore`.
  pub fn to_obj_key(self) -> S3Result<ObjKey> {
    let kind_str = if self.kind == BLOB_KIND_PART {
      "mp"
    } else {
      "o"
    };
    let hash = u128::from_be_bytes(self.key_hash);
    let raw = format!(
      "tenant/{}/bucket/{}/{kind_str}/{hash:032x}/{}",
      self.tenant_id, self.bucket_id, self.ver
    );
    ObjKey::parse(&raw).map_err(S3Error::from)
  }
}

/// Server-side encryption algorithm stored as a 1-byte enum instead of ASCII strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Encode, Decode)]
#[repr(u8)]
pub enum SseAlg {
  /// No SSE-S3 or SSE-KMS encryption.
  #[default]
  None = 0,
  /// `AES256` (SSE-S3).
  Aes256 = 1,
  /// `aws:kms` (SSE-KMS).
  AwsKms = 2,
}

impl SseAlg {
  /// Formats the HTTP response header value (`""` when `None`).
  #[must_use]
  pub const fn as_header(self) -> &'static str {
    match self {
      Self::None => "",
      Self::Aes256 => "AES256",
      Self::AwsKms => "aws:kms",
    }
  }

  /// Parses an S3 `x-amz-server-side-encryption` header or XML value.
  #[must_use]
  pub fn parse(raw: &str) -> Option<Self> {
    match raw {
      "" => Some(Self::None),
      "AES256" => Some(Self::Aes256),
      "aws:kms" => Some(Self::AwsKms),
      _ => None,
    }
  }

  /// Whether encryption is absent.
  #[must_use]
  pub const fn is_none(self) -> bool {
    matches!(self, Self::None)
  }

  /// Numeric wire tag (`0`=None, `1`=AES256, `2`=aws:kms).
  #[must_use]
  pub const fn tag(self) -> u8 {
    self as u8
  }
}

/// Customer-provided encryption algorithm (`SSE-C`) stored as a 1-byte enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Encode, Decode)]
#[repr(u8)]
pub enum SseCAlg {
  /// No SSE-C encryption.
  #[default]
  None = 0,
  /// `AES256`.
  Aes256 = 1,
}

impl SseCAlg {
  /// Formats the HTTP response header value (`""` when `None`).
  #[must_use]
  pub const fn as_header(self) -> &'static str {
    match self {
      Self::None => "",
      Self::Aes256 => "AES256",
    }
  }

  /// Whether SSE-C is absent.
  #[must_use]
  pub const fn is_none(self) -> bool {
    matches!(self, Self::None)
  }
}

/// Compact binary checksum digest storing raw bytes without Base64 expansion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[repr(u8)]
pub enum ChecksumDigest {
  /// 32-bit IEEE CRC32 digest.
  Crc32([u8; 4]) = 1,
  /// 32-bit Castagnoli CRC32C digest.
  Crc32c([u8; 4]) = 2,
  /// 160-bit SHA-1 digest.
  Sha1([u8; 20]) = 3,
  /// 256-bit SHA-256 digest.
  Sha256([u8; 32]) = 4,
}

impl ChecksumDigest {
  /// Numeric algorithm tag (`1..=4`).
  #[must_use]
  pub const fn alg_u8(self) -> u8 {
    match self {
      Self::Crc32(_) => 1,
      Self::Crc32c(_) => 2,
      Self::Sha1(_) => 3,
      Self::Sha256(_) => 4,
    }
  }

  /// Lower-case S3 response header name.
  #[must_use]
  pub const fn header_name(self) -> &'static str {
    match self {
      Self::Crc32(_) => "x-amz-checksum-crc32",
      Self::Crc32c(_) => "x-amz-checksum-crc32c",
      Self::Sha1(_) => "x-amz-checksum-sha1",
      Self::Sha256(_) => "x-amz-checksum-sha256",
    }
  }

  /// `GetObjectAttributes` XML element tag.
  #[must_use]
  pub const fn xml_tag(self) -> &'static str {
    match self {
      Self::Crc32(_) => "ChecksumCRC32",
      Self::Crc32c(_) => "ChecksumCRC32C",
      Self::Sha1(_) => "ChecksumSHA1",
      Self::Sha256(_) => "ChecksumSHA256",
    }
  }

  /// Raw binary digest slice.
  #[must_use]
  pub const fn raw_bytes(&self) -> &[u8] {
    match self {
      Self::Crc32(b) | Self::Crc32c(b) => b.as_slice(),
      Self::Sha1(b) => b.as_slice(),
      Self::Sha256(b) => b.as_slice(),
    }
  }

  /// Encodes the raw binary digest as Base64 for HTTP/XML boundaries.
  #[must_use]
  pub fn to_base64(&self) -> String {
    base64_encode(self.raw_bytes())
  }

  /// Constructs a [`ChecksumDigest`] from numeric algorithm id `1..=4` and raw digest bytes.
  #[must_use]
  pub fn from_alg_raw(alg: u8, raw: &[u8]) -> Option<Self> {
    match alg {
      1 => <[u8; 4]>::try_from(raw).ok().map(Self::Crc32),
      2 => <[u8; 4]>::try_from(raw).ok().map(Self::Crc32c),
      3 => <[u8; 20]>::try_from(raw).ok().map(Self::Sha1),
      4 => <[u8; 32]>::try_from(raw).ok().map(Self::Sha256),
      _ => None,
    }
  }
}

/// Compact S3 version identifier persisted in binary without ASCII `"v..."` hex expansion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Encode, Decode)]
#[repr(u8)]
pub enum StoredVersionId {
  /// Bucket has never enabled versioning (omits `x-amz-version-id`).
  #[default]
  Unversioned = 0,
  /// Bucket versioning is suspended (`x-amz-version-id: null`).
  Null = 1,
  /// Bucket versioning is enabled (`x-amz-version-id: v{hlc_ms:016x}{seq:08x}`).
  Assigned {
    /// HLC physical millisecond timestamp.
    hlc_ms: u64,
    /// Per-object monotonic sequence.
    seq: u64,
  } = 2,
}

impl StoredVersionId {
  /// Formats `x-amz-version-id` for HTTP headers (`None` when unversioned).
  #[must_use]
  pub fn format_http(&self) -> Option<String> {
    match *self {
      Self::Unversioned => None,
      Self::Null => Some(String::from("null")),
      Self::Assigned { hlc_ms, seq } => Some(format_version_id(hlc_ms, seq)),
    }
  }

  /// Formats the storage version key segment (`"null"` or `"v{16hex}{8hex}"`).
  #[must_use]
  pub fn storage_key_id(&self) -> String {
    match *self {
      Self::Unversioned | Self::Null => String::from("null"),
      Self::Assigned { hlc_ms, seq } => format_version_id(hlc_ms, seq),
    }
  }

  /// Whether an `x-amz-version-id` header should be emitted.
  #[must_use]
  pub const fn is_present(&self) -> bool {
    !matches!(self, Self::Unversioned)
  }
}

/// Formats an assigned S3 version id string at the HTTP/XML boundary.
#[must_use]
pub(crate) fn format_version_id(hlc_ms: u64, seq: u64) -> String {
  format!("v{hlc_ms:016x}{seq:08x}")
}

/// Formats either `"null"` or `"v{hlc_ms:016x}{seq:08x}"` from `VersionListEntry` + KV key parts.
#[must_use]
pub(crate) fn format_version_id_for(is_null_version: bool, hlc_ms: u64, seq: u64) -> String {
  if is_null_version {
    String::from("null")
  } else {
    format_version_id(hlc_ms, seq)
  }
}

/// Packs `(etag_hi, etag_lo)` into canonical big-endian 128-bit ETag bytes.
#[must_use]
pub const fn etag_bytes_from_halves(hi: u64, lo: u64) -> [u8; 16] {
  let hb = hi.to_be_bytes();
  let lb = lo.to_be_bytes();
  [
    hb[0], hb[1], hb[2], hb[3], hb[4], hb[5], hb[6], hb[7], lb[0], lb[1], lb[2], lb[3], lb[4],
    lb[5], lb[6], lb[7],
  ]
}

/// Unpacks canonical big-endian 128-bit ETag bytes into `(etag_hi, etag_lo)`.
#[must_use]
pub const fn etag_halves_from_bytes(etag: &[u8; 16]) -> (u64, u64) {
  (
    u64::from_be_bytes([
      etag[0], etag[1], etag[2], etag[3], etag[4], etag[5], etag[6], etag[7],
    ]),
    u64::from_be_bytes([
      etag[8], etag[9], etag[10], etag[11], etag[12], etag[13], etag[14], etag[15],
    ]),
  )
}

/// Formats an unquoted S3 ETag string from 128-bit `[u8; 16]` bytes and optional part count.
#[must_use]
pub fn format_etag_bytes(etag: &[u8; 16], multipart_parts: u32) -> String {
  let (hi, lo) = etag_halves_from_bytes(etag);
  format_etag_str(hi, lo, multipart_parts)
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
  let [
    b0,
    b1,
    b2,
    b3,
    b4,
    b5,
    b6,
    b7,
    b8,
    b9,
    b10,
    b11,
    b12,
    b13,
    b14,
    b15,
    ..,
  ] = *digest;
  (
    u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
    u64::from_be_bytes([b8, b9, b10, b11, b12, b13, b14, b15]),
  )
}

/// Computes deterministic `(etag_hi, etag_lo)` from payload bytes via SHA-256.
#[must_use]
pub fn compute_etag_128(data: &[u8]) -> (u64, u64) {
  etag_128_from_digest(&sha256(data))
}

/// Computes deterministic 128-bit ETag bytes from payload bytes via SHA-256.
#[must_use]
pub fn compute_etag_bytes(data: &[u8]) -> [u8; 16] {
  let (hi, lo) = compute_etag_128(data);
  etag_bytes_from_halves(hi, lo)
}

/// Unified server-side encryption metadata replacing 4 redundant fields (`SSE-S3`, `SSE-KMS`, `SSE-C`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
#[repr(u8)]
pub enum SseMeta {
  /// No encryption.
  #[default]
  None = 0,
  /// `SSE-S3` (`AES256`) carrying serialized `chunk_aead::EnvelopeHeader`.
  Aes256 {
    /// Serialized `chunk_aead::EnvelopeHeader` containing `key_ver` and wrapped 32-byte DEK.
    env: Vec<u8>,
  } = 1,
  /// `SSE-KMS` (`aws:kms`) carrying KMS key id and serialized `chunk_aead::EnvelopeHeader`.
  AwsKms {
    /// KMS key identifier.
    key_id: String,
    /// Serialized `chunk_aead::EnvelopeHeader` containing `key_ver` and wrapped 32-byte DEK.
    env: Vec<u8>,
  } = 2,
  /// Customer-provided encryption key (`SSE-C`) storing algorithm + raw 16-byte key MD5.
  SseC {
    /// SSE-C algorithm discriminator.
    alg: SseCAlg,
    /// Raw 128-bit MD5 of customer key.
    key_md5: [u8; 16],
  } = 3,
}

impl SseMeta {
  /// Builds [`SseMeta`] from SSE-S3/KMS (`sse_env`) or SSE-C parts.
  #[must_use]
  pub fn from_parts_with_env(
    sse_alg: SseAlg,
    kms_key_id: String,
    sse_env: Vec<u8>,
    sse_c_alg: SseCAlg,
    sse_c_key_md5: Option<[u8; 16]>,
  ) -> Self {
    if !sse_c_alg.is_none()
      && let Some(key_md5) = sse_c_key_md5
    {
      return Self::SseC {
        alg: sse_c_alg,
        key_md5,
      };
    }
    match sse_alg {
      SseAlg::None => Self::None,
      SseAlg::Aes256 => Self::Aes256 { env: sse_env },
      SseAlg::AwsKms => Self::AwsKms {
        key_id: kms_key_id,
        env: sse_env,
      },
    }
  }

  /// Server-side encryption algorithm (`SseAlg`).
  #[must_use]
  pub const fn sse_alg(&self) -> SseAlg {
    match self {
      Self::Aes256 { .. } => SseAlg::Aes256,
      Self::AwsKms { .. } => SseAlg::AwsKms,
      Self::None | Self::SseC { .. } => SseAlg::None,
    }
  }

  /// KMS key identifier (`""` unless `AwsKms`).
  #[must_use]
  pub fn kms_key_id(&self) -> &str {
    match self {
      Self::AwsKms { key_id, .. } => key_id.as_str(),
      _ => "",
    }
  }

  /// Serialized `chunk_aead::EnvelopeHeader` bytes (`None` unless `Aes256` or `AwsKms`).
  #[must_use]
  pub fn envelope_bytes(&self) -> Option<&[u8]> {
    match self {
      Self::Aes256 { env } | Self::AwsKms { env, .. } => Some(env.as_slice()),
      Self::None | Self::SseC { .. } => None,
    }
  }

  /// Customer-provided encryption algorithm (`SseCAlg`).
  #[must_use]
  pub const fn sse_c_alg(&self) -> SseCAlg {
    match self {
      Self::SseC { alg, .. } => *alg,
      _ => SseCAlg::None,
    }
  }

  /// Raw 128-bit MD5 of customer SSE-C key, if present.
  #[must_use]
  pub const fn sse_c_key_md5(&self) -> Option<[u8; 16]> {
    match self {
      Self::SseC { key_md5, .. } => Some(*key_md5),
      _ => None,
    }
  }
}

/// Optional standard HTTP object headers omitted (`None`) when all five are empty.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct HttpStdHeaders {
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
}

impl HttpStdHeaders {
  /// Returns `None` when every field is empty to avoid encoding empty string columns.
  #[must_use]
  pub fn into_non_empty(self) -> Option<Self> {
    if self.cache_control.is_empty()
      && self.content_disposition.is_empty()
      && self.content_encoding.is_empty()
      && self.content_language.is_empty()
      && self.expires.is_empty()
    {
      None
    } else {
      Some(self)
    }
  }
}

/// Optional S3 Object Lock state omitted (`None`) when unconfigured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Encode, Decode)]
pub struct ObjectLockMeta {
  /// Retention mode (`0` = none, `1` = GOVERNANCE, `2` = COMPLIANCE).
  pub retention_mode: u8,
  /// Retain-until timestamp in epoch milliseconds.
  pub retain_until_ms: u64,
  /// Legal hold flag (`true` = ON).
  pub legal_hold: bool,
}

impl ObjectLockMeta {
  /// Returns `None` when retention mode is unset and legal hold is off.
  #[must_use]
  pub const fn into_non_empty(self) -> Option<Self> {
    if self.retention_mode == 0 && self.retain_until_ms == 0 && !self.legal_hold {
      None
    } else {
      Some(self)
    }
  }
}

/// Optional `x-amz-meta-*` and object tags omitted (`None`) when both vectors are empty.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct ObjectUserAttrs {
  /// Custom `x-amz-meta-*` user headers.
  pub user_meta: Vec<(String, String)>,
  /// Per-object key/value tags.
  pub tags: Vec<(String, String)>,
}

impl ObjectUserAttrs {
  /// Returns `None` when both `user_meta` and `tags` are empty.
  #[must_use]
  pub fn into_non_empty(self) -> Option<Self> {
    if self.user_meta.is_empty() && self.tags.is_empty() {
      None
    } else {
      Some(self)
    }
  }
}

/// Grouped optional headers, custom attributes, and Object Lock state omitted (`None`) when all unset.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct ObjectOptMeta {
  /// Custom `x-amz-meta-*` user headers and tags.
  pub attrs: Option<ObjectUserAttrs>,
  /// Standard HTTP response headers (`Cache-Control`, `Content-Disposition`, etc.).
  pub std_headers: Option<HttpStdHeaders>,
  /// Object Lock retention & legal hold.
  pub lock: Option<ObjectLockMeta>,
}

impl ObjectOptMeta {
  /// Returns `None` when all nested optional blocks are absent.
  #[must_use]
  pub fn into_non_empty(self) -> Option<Self> {
    if self.attrs.is_none() && self.std_headers.is_none() && self.lock.is_none() {
      None
    } else {
      Some(self)
    }
  }
}

/// Bitmask in [`ObjectExtraMeta::ext_flags`] encoding `StoredVersionId` kind (`0`=Unversioned, `1`=Null, `2`=Assigned).
pub const EX_VER_MASK: u8 = 0x03;
/// Version kind: unversioned object.
pub const EX_VER_UNVERSIONED: u8 = 0;
/// Version kind: suspended `"null"` version.
pub const EX_VER_NULL: u8 = 1;
/// Version kind: enabled assigned `"v{hlc_ms}{seq}"` version.
pub const EX_VER_ASSIGNED: u8 = 2;

/// Bitflag in [`crate::meta::ObjectVersionMeta::flags`] indicating a delete marker.
pub const VM_FLAG_DELETE_MARKER: u8 = 1 << 0;
/// Bitflag in [`crate::meta::ObjectVersionMeta::flags`] indicating `"null"` version id.
pub const VM_FLAG_NULL_VERSION: u8 = 1 << 1;

/// Extended per-object metadata stored alongside `ObjectCurrentRecord` without duplicating `etag`/`size_byte`/`updated_ms` or `version`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct ObjectExtraMeta {
  /// Castagnoli CRC32C checksum over the full payload.
  pub crc32c: u32,
  /// Compact binary coordinate when stored out-of-line (`None` when inline).
  pub blob_coord: Option<ScopedBlobCoord>,
  /// MIME content type.
  pub content_type: String,
  /// Grouped optional attributes, HTTP headers, and lock state (`None` when empty).
  pub opt: Option<ObjectOptMeta>,
  /// Optional binary S3 checksum digest (`None` when unset).
  pub checksum: Option<ChecksumDigest>,
  /// Unified server-side encryption metadata (`None` / `Aes256` / `AwsKms` / `SseC`).
  pub sse: SseMeta,
  /// Version kind (`EX_VER_MASK`) and forward-compatible trailing flags.
  #[icode(default)]
  pub ext_flags: u8,
}

impl ObjectExtraMeta {
  /// Builds grouped `opt` field from user attrs, standard HTTP headers, and lock state.
  #[must_use]
  pub fn build_opt(
    attrs: ObjectUserAttrs,
    std_headers: HttpStdHeaders,
    lock: ObjectLockMeta,
  ) -> Option<ObjectOptMeta> {
    ObjectOptMeta {
      attrs: attrs.into_non_empty(),
      std_headers: std_headers.into_non_empty(),
      lock: lock.into_non_empty(),
    }
    .into_non_empty()
  }

  /// Stores 2-bit version kind inside `ext_flags`.
  pub fn set_version_kind(&mut self, ver: StoredVersionId) {
    let bits = match ver {
      StoredVersionId::Unversioned => EX_VER_UNVERSIONED,
      StoredVersionId::Null => EX_VER_NULL,
      StoredVersionId::Assigned { .. } => EX_VER_ASSIGNED,
    };
    self.ext_flags = (self.ext_flags & !EX_VER_MASK) | bits;
  }

  /// Resolves [`StoredVersionId`] using `ext_flags` kind and `(hlc_ms, seq)` from `ObjectCurrentRecord`/`ObjectVersionMeta`.
  #[must_use]
  pub const fn stored_version(&self, hlc_ms: u64, seq: u64) -> StoredVersionId {
    match self.ext_flags & EX_VER_MASK {
      EX_VER_NULL => StoredVersionId::Null,
      EX_VER_ASSIGNED => StoredVersionId::Assigned { hlc_ms, seq },
      _ => StoredVersionId::Unversioned,
    }
  }

  fn opt_ref(&self) -> Option<&ObjectOptMeta> {
    self.opt.as_ref()
  }

  fn mutate_opt<F: FnOnce(&mut ObjectOptMeta)>(&mut self, f: F) {
    let mut opt = self.opt.take().unwrap_or_default();
    f(&mut opt);
    self.opt = opt.into_non_empty();
  }

  /// Custom `x-amz-meta-*` slice (`&[]` when absent).
  #[must_use]
  pub fn user_meta(&self) -> &[(String, String)] {
    self
      .opt_ref()
      .and_then(|o| o.attrs.as_ref())
      .map_or(&[], |a| a.user_meta.as_slice())
  }

  /// Object tags slice (`&[]` when absent).
  #[must_use]
  pub fn tags(&self) -> &[(String, String)] {
    self
      .opt_ref()
      .and_then(|o| o.attrs.as_ref())
      .map_or(&[], |a| a.tags.as_slice())
  }

  /// Replaces tags while collapsing empty `opt` back to `None`.
  pub fn set_tags(&mut self, tags: Vec<(String, String)>) {
    self.mutate_opt(|o| {
      let user_meta = o.attrs.take().map(|a| a.user_meta).unwrap_or_default();
      o.attrs = ObjectUserAttrs { user_meta, tags }.into_non_empty();
    });
  }

  /// Replaces user metadata and standard HTTP headers while collapsing empty `opt` back to `None`.
  pub fn set_headers_and_meta(&mut self, user_meta: Vec<(String, String)>, hdrs: HttpStdHeaders) {
    self.mutate_opt(|o| {
      let tags = o.attrs.take().map(|a| a.tags).unwrap_or_default();
      o.attrs = ObjectUserAttrs { user_meta, tags }.into_non_empty();
      o.std_headers = hdrs.into_non_empty();
    });
  }

  fn std_hdr(&self) -> Option<&HttpStdHeaders> {
    self.opt_ref().and_then(|o| o.std_headers.as_ref())
  }

  /// `Cache-Control` response header (`""` when unset).
  #[must_use]
  pub fn cache_control(&self) -> &str {
    self.std_hdr().map_or("", |h| h.cache_control.as_str())
  }

  /// `Content-Disposition` response header (`""` when unset).
  #[must_use]
  pub fn content_disposition(&self) -> &str {
    self
      .std_hdr()
      .map_or("", |h| h.content_disposition.as_str())
  }

  /// `Content-Encoding` response header (`""` when unset).
  #[must_use]
  pub fn content_encoding(&self) -> &str {
    self.std_hdr().map_or("", |h| h.content_encoding.as_str())
  }

  /// `Content-Language` response header (`""` when unset).
  #[must_use]
  pub fn content_language(&self) -> &str {
    self.std_hdr().map_or("", |h| h.content_language.as_str())
  }

  /// `Expires` response header (`""` when unset).
  #[must_use]
  pub fn expires(&self) -> &str {
    self.std_hdr().map_or("", |h| h.expires.as_str())
  }

  /// Object Lock retention mode (`0` = none, `1` = GOVERNANCE, `2` = COMPLIANCE).
  #[must_use]
  pub fn retention_mode(&self) -> u8 {
    self
      .opt_ref()
      .and_then(|o| o.lock)
      .map_or(0, |l| l.retention_mode)
  }

  /// Object Lock retain-until timestamp in ms (`0` when unset).
  #[must_use]
  pub fn retain_until_ms(&self) -> u64 {
    self
      .opt_ref()
      .and_then(|o| o.lock)
      .map_or(0, |l| l.retain_until_ms)
  }

  /// Object Lock legal hold flag.
  #[must_use]
  pub fn legal_hold(&self) -> bool {
    self
      .opt_ref()
      .and_then(|o| o.lock)
      .is_some_and(|l| l.legal_hold)
  }

  /// Updates retention mode and deadline, collapsing empty `opt` back to `None`.
  pub fn set_retention(&mut self, mode: u8, until_ms: u64) {
    self.mutate_opt(|o| {
      let mut lock = o.lock.unwrap_or_default();
      lock.retention_mode = mode;
      lock.retain_until_ms = until_ms;
      o.lock = lock.into_non_empty();
    });
  }

  /// Updates legal hold state, collapsing empty `opt` back to `None`.
  pub fn set_legal_hold(&mut self, hold: bool) {
    self.mutate_opt(|o| {
      let mut lock = o.lock.unwrap_or_default();
      lock.legal_hold = hold;
      o.lock = lock.into_non_empty();
    });
  }

  /// Replaces Object Lock state directly, collapsing empty `opt` back to `None`.
  pub fn set_lock(&mut self, lock: ObjectLockMeta) {
    self.mutate_opt(|o| {
      o.lock = lock.into_non_empty();
    });
  }
}
