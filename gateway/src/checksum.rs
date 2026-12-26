//! Base64, CRC32/CRC32C/MD5/SHA1/SHA256 checksums, SSE-C/SSE-S3/SSE-KMS envelopes, and chunked AEAD adapters.

use std::env;

use anydb_base::crypto::{ct_eq, md5, sha1, sha256};
use anydb_spi_obj::Checksum;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chunk_aead::{
  AeadAlg, ChunkHeader, DEFAULT_CHUNK_PLAIN_LEN, Dek, EnvelopeHeader, Error as ChunkAeadError,
  KeyWrapper, LocalKeyWrapper, seal_chunked_into,
};
use crc32c_simd::crc32c;
use hio::srv::{Ctx, Response};

pub(crate) use crate::ssec_mp::{decode_and_check_chunk_header, open_chunked_stored_checked};
pub use crate::xml::parse_http_or_iso_secs;
use crate::{
  error::{S3ErrCode, S3Error, S3Result},
  meta::{ChecksumDigest, SseAlg, SseCAlg},
};

/// Encodes `bytes` as standard padded RFC 4648 Base64.
#[must_use]
pub fn base64_encode(bytes: &[u8]) -> String {
  STANDARD.encode(bytes)
}

/// Decodes strict RFC 4648 Base64 text.
#[must_use]
pub fn base64_decode(raw: &str) -> Option<Vec<u8>> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return None;
  }
  STANDARD.decode(trimmed).ok()
}

/// Supported S3 trailing/object checksum algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum S3ChecksumAlg {
  /// IEEE CRC32 (4 bytes).
  Crc32 = 1,
  /// Castagnoli CRC32C (4 bytes).
  Crc32c = 2,
  /// SHA-1 (20 bytes).
  Sha1 = 3,
  /// SHA-256 (32 bytes).
  Sha256 = 4,
}

impl S3ChecksumAlg {
  /// Parses `x-amz-checksum-algorithm` header text.
  pub fn parse(raw: &str) -> S3Result<Self> {
    match raw.trim().to_ascii_uppercase().as_str() {
      "CRC32" => Ok(Self::Crc32),
      "CRC32C" => Ok(Self::Crc32c),
      "SHA1" => Ok(Self::Sha1),
      "SHA256" => Ok(Self::Sha256),
      _ => Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "unsupported x-amz-checksum-algorithm",
      )),
    }
  }

  /// Decodes from persisted `u8` tag.
  #[must_use]
  pub const fn from_u8(tag: u8) -> Option<Self> {
    match tag {
      1 => Some(Self::Crc32),
      2 => Some(Self::Crc32c),
      3 => Some(Self::Sha1),
      4 => Some(Self::Sha256),
      _ => None,
    }
  }

  /// Canonical response header name (`x-amz-checksum-*`).
  #[must_use]
  pub const fn header_name(self) -> &'static str {
    match self {
      Self::Crc32 => "x-amz-checksum-crc32",
      Self::Crc32c => "x-amz-checksum-crc32c",
      Self::Sha1 => "x-amz-checksum-sha1",
      Self::Sha256 => "x-amz-checksum-sha256",
    }
  }

  /// Expected raw digest width in bytes.
  #[must_use]
  pub const fn digest_len(self) -> usize {
    match self {
      Self::Crc32 | Self::Crc32c => 4,
      Self::Sha1 => 20,
      Self::Sha256 => 32,
    }
  }

  /// Computes base64-encoded checksum of `data`.
  #[must_use]
  pub fn compute_b64(self, data: &[u8]) -> String {
    self.compute_digest(data).to_base64()
  }

  /// Computes compact binary checksum digest of `data`.
  #[must_use]
  pub fn compute_digest(self, data: &[u8]) -> ChecksumDigest {
    match self {
      Self::Crc32 => ChecksumDigest::Crc32(Checksum::crc32(data).value.to_be_bytes()),
      Self::Crc32c => ChecksumDigest::Crc32c(crc32c(data).to_be_bytes()),
      Self::Sha1 => ChecksumDigest::Sha1(sha1(data)),
      Self::Sha256 => ChecksumDigest::Sha256(sha256(data)),
    }
  }
}

/// Verifies `Content-MD5` if present (`400 InvalidDigest` / `400 BadDigest`).
pub fn verify_content_md5(header_val: Option<&str>, body: &[u8]) -> S3Result<()> {
  let Some(raw) = header_val else {
    return Ok(());
  };
  let decoded = base64_decode(raw)
    .filter(|b| b.len() == 16)
    .ok_or_else(|| S3Error::new(S3ErrCode::InvalidDigest, "invalid Content-MD5 digest"))?;
  let actual = md5(body);
  if !ct_eq(&decoded, &actual) {
    return Err(S3Error::new(
      S3ErrCode::BadDigest,
      "Content-MD5 did not match payload digest",
    ));
  }
  Ok(())
}

/// Verifies `Content-MD5` and `x-amz-checksum-*` headers, returning the binary digest when active.
pub fn verify_payload_checksums<G>(ctx: &Ctx<G>, body: &[u8]) -> S3Result<Option<ChecksumDigest>> {
  verify_content_md5(ctx.header("content-md5"), body)?;

  let mut selected: Option<(S3ChecksumAlg, Option<&str>)> = None;
  if let Some(alg_hdr) = ctx.header("x-amz-checksum-algorithm") {
    let alg = S3ChecksumAlg::parse(alg_hdr)?;
    selected = Some((alg, ctx.header(alg.header_name())));
  }
  for alg in [
    S3ChecksumAlg::Crc32,
    S3ChecksumAlg::Crc32c,
    S3ChecksumAlg::Sha1,
    S3ChecksumAlg::Sha256,
  ] {
    if let Some(hdr_val) = ctx.header(alg.header_name()) {
      if let Some((prev_alg, _)) = selected
        && prev_alg != alg
      {
        return Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          "multiple conflicting x-amz-checksum headers",
        ));
      }
      selected = Some((alg, Some(hdr_val)));
    }
  }

  let Some((alg, maybe_hdr)) = selected else {
    return Ok(None);
  };
  let computed = alg.compute_digest(body);
  if let Some(expected_b64) = maybe_hdr {
    let expected_raw = base64_decode(expected_b64)
      .filter(|b| b.len() == alg.digest_len())
      .ok_or_else(|| {
        S3Error::new(
          S3ErrCode::InvalidArgument,
          format!("invalid base64 value for {}", alg.header_name()),
        )
      })?;
    if !ct_eq(&expected_raw, computed.raw_bytes()) {
      return Err(S3Error::new(
        S3ErrCode::BadDigest,
        format!("{} checksum mismatch", alg.header_name()),
      ));
    }
  }
  Ok(Some(computed))
}

/// Attaches `x-amz-checksum-*` header to an HTTP response when `digest` is `Some`.
#[must_use]
pub fn apply_checksum_header(resp: Response, digest: Option<ChecksumDigest>) -> Response {
  if let Some(d) = digest {
    resp.header(d.header_name(), d.to_base64())
  } else {
    resp
  }
}

/// Validated SSE-C customer key material (`AES256`, raw 32-byte key + MD5).
#[derive(Debug, Clone)]
pub struct SseCustomerKey {
  /// Raw 256-bit customer key.
  pub key: [u8; 32],
  /// Canonical base64 MD5 of `key`.
  pub key_md5_b64: String,
  /// Raw 128-bit MD5 of `key`.
  pub key_md5_raw: [u8; 16],
}

/// Parses and validates SSE-C request headers (supporting copy-source SSE-C prefix).
pub fn parse_sse_c_headers<G>(ctx: &Ctx<G>, copy_source: bool) -> S3Result<Option<SseCustomerKey>> {
  let (alg_hdr, key_hdr, md5_hdr) = if copy_source {
    (
      "x-amz-copy-source-server-side-encryption-customer-algorithm",
      "x-amz-copy-source-server-side-encryption-customer-key",
      "x-amz-copy-source-server-side-encryption-customer-key-md5",
    )
  } else {
    (
      "x-amz-server-side-encryption-customer-algorithm",
      "x-amz-server-side-encryption-customer-key",
      "x-amz-server-side-encryption-customer-key-md5",
    )
  };
  let alg = ctx.header(alg_hdr);
  let key_b64 = ctx.header(key_hdr);
  let md5_b64 = ctx.header(md5_hdr);
  if alg.is_none() && key_b64.is_none() && md5_b64.is_none() {
    return Ok(None);
  }
  let Some(alg_val) = alg else {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "missing SSE-C customer algorithm header",
    ));
  };
  if !alg_val.eq_ignore_ascii_case("AES256") {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "SSE-C customer algorithm must be AES256",
    ));
  }
  let Some(raw_key_b64) = key_b64 else {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "missing SSE-C customer key header",
    ));
  };
  let Some(raw_md5_b64) = md5_b64 else {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "missing SSE-C customer key MD5 header",
    ));
  };
  let key_bytes = base64_decode(raw_key_b64)
    .filter(|k| k.len() == 32)
    .ok_or_else(|| S3Error::new(S3ErrCode::InvalidArgument, "SSE-C key must be 256 bits"))?;
  let md5_bytes = base64_decode(raw_md5_b64)
    .filter(|m| m.len() == 16)
    .ok_or_else(|| S3Error::new(S3ErrCode::InvalidArgument, "invalid SSE-C key MD5"))?;
  let expected_md5 = md5(&key_bytes);
  if !ct_eq(&md5_bytes, &expected_md5) {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "SSE-C key MD5 does not match key",
    ));
  }
  let mut key = [0u8; 32];
  key.copy_from_slice(&key_bytes);
  Ok(Some(SseCustomerKey {
    key,
    key_md5_b64: base64_encode(&expected_md5),
    key_md5_raw: expected_md5,
  }))
}

/// Validates request SSE-C headers against stored binary object encryption metadata.
pub(crate) fn verify_ssec_object_headers(
  req_ssec: Option<&SseCustomerKey>,
  stored_alg: SseCAlg,
  stored_key_md5: Option<[u8; 16]>,
  copy_source: bool,
) -> S3Result<()> {
  if !stored_alg.is_none() || stored_key_md5.is_some() {
    let Some(ssec) = req_ssec else {
      let msg = if copy_source {
        "copy source is SSE-C encrypted; copy-source customer key required"
      } else {
        "object was encrypted with SSE-C; customer key headers required"
      };
      return Err(S3Error::new(S3ErrCode::InvalidRequest, msg));
    };
    let matches = stored_key_md5.is_some_and(|exp| ct_eq(&ssec.key_md5_raw, &exp));
    if !matches {
      let msg = if copy_source {
        "copy source SSE-C key MD5 mismatch"
      } else {
        "SSE-C customer key MD5 mismatch"
      };
      return Err(S3Error::new(S3ErrCode::AccessDenied, msg));
    }
  } else if req_ssec.is_some() {
    let msg = if copy_source {
      "copy source is not encrypted with SSE-C"
    } else {
      "object is not encrypted with SSE-C"
    };
    return Err(S3Error::new(S3ErrCode::InvalidRequest, msg));
  }
  Ok(())
}

/// Maps `chunk_aead::Error` into an S3 protocol error, failing closed on auth/integrity mismatches.
pub(crate) fn map_chunk_err(err: ChunkAeadError) -> S3Error {
  match err {
    ChunkAeadError::AuthFailed => S3Error::new(
      S3ErrCode::AccessDenied,
      "encrypted payload authentication or DEK unwrap failed",
    ),
    ChunkAeadError::UnknownKeyVersion(v) => S3Error::new(
      S3ErrCode::AccessDenied,
      format!("unknown encryption master key version: {v}"),
    ),
    other => S3Error::new(
      S3ErrCode::InternalError,
      format!("encrypted container failure: {other}"),
    ),
  }
}

/// Checks whether a comma-separated `If-Match` / `If-None-Match` header matches `etag`.
#[must_use]
pub fn etag_header_matches(header_val: &str, etag: &str) -> bool {
  let clean_target = etag.trim().trim_matches('"');
  for token in header_val.split(',') {
    let t = token.trim();
    if t == "*" {
      return true;
    }
    let clean = t.strip_prefix("W/").unwrap_or(t).trim_matches('"');
    if clean == clean_target {
      return true;
    }
  }
  false
}

/// Resolves an HTTP `Range: bytes=...` header into inclusive `(start, end)`.
pub fn parse_byte_range(header_val: &str, total: u64) -> S3Result<(u64, u64)> {
  let spec = header_val
    .trim()
    .strip_prefix("bytes=")
    .ok_or_else(|| S3Error::new(S3ErrCode::InvalidRange, "unsupported Range unit"))?;
  if spec.contains(',') {
    return Err(S3Error::new(
      S3ErrCode::InvalidRange,
      "multi-range requests unsupported",
    ));
  }
  let (start_s, end_s) = spec
    .split_once('-')
    .ok_or_else(|| S3Error::new(S3ErrCode::InvalidRange, "malformed Range header"))?;
  let start_s = start_s.trim();
  let end_s = end_s.trim();
  if total == 0 {
    return Err(S3Error::new(
      S3ErrCode::InvalidRange,
      "empty object cannot satisfy range",
    ));
  }
  if start_s.is_empty() {
    let suffix = end_s
      .parse::<u64>()
      .map_err(|_| S3Error::new(S3ErrCode::InvalidRange, "invalid suffix byte range"))?;
    if suffix == 0 {
      return Err(S3Error::new(
        S3ErrCode::InvalidRange,
        "zero-byte suffix range",
      ));
    }
    let start = total.saturating_sub(suffix);
    return Ok((start, total - 1));
  }
  let start = start_s
    .parse::<u64>()
    .map_err(|_| S3Error::new(S3ErrCode::InvalidRange, "invalid range start"))?;
  if start >= total {
    return Err(S3Error::new(
      S3ErrCode::InvalidRange,
      "range start exceeds object size",
    ));
  }
  let end = if end_s.is_empty() {
    total - 1
  } else {
    let parsed_end = end_s
      .parse::<u64>()
      .map_err(|_| S3Error::new(S3ErrCode::InvalidRange, "invalid range end"))?;
    if parsed_end < start {
      return Err(S3Error::new(
        S3ErrCode::InvalidRange,
        "range end precedes start",
      ));
    }
    parsed_end.min(total - 1)
  };
  Ok((start, end))
}

/// Builds the authenticated-encryption AAD for an object payload.
#[must_use]
pub fn ssec_object_aad(bucket_id: u64, key: &str) -> Vec<u8> {
  let mut aad = Vec::with_capacity(9 + key.len());
  aad.extend_from_slice(&bucket_id.to_be_bytes());
  aad.push(0);
  aad.extend_from_slice(key.as_bytes());
  aad
}

/// Builds the authenticated-encryption AAD for an SSE-C multipart part.
#[must_use]
pub fn ssec_part_aad(bucket_id: u64, upload_id: &str, part_number: u32) -> Vec<u8> {
  let mut aad = Vec::with_capacity(14 + upload_id.len());
  aad.extend_from_slice(&bucket_id.to_be_bytes());
  aad.push(1);
  aad.extend_from_slice(upload_id.as_bytes());
  aad.push(0);
  aad.extend_from_slice(&part_number.to_be_bytes());
  aad
}

/// Builds authenticated AAD for server-side (`SSE-S3` / `SSE-KMS`) DEK envelopes and single-object payloads.
#[must_use]
pub(crate) fn sse_object_aad(
  bucket_id: u64,
  key: &str,
  sse_alg: SseAlg,
  kms_key_id: &str,
) -> Vec<u8> {
  let mut aad = Vec::with_capacity(14 + key.len() + kms_key_id.len());
  aad.extend_from_slice(&bucket_id.to_be_bytes());
  aad.push(2);
  aad.push(sse_alg.tag());
  aad.extend_from_slice(&(key.len() as u32).to_be_bytes());
  aad.extend_from_slice(key.as_bytes());
  aad.extend_from_slice(kms_key_id.as_bytes());
  aad
}

/// Plaintext chunk granularity for chunked AEAD containers (`64 KiB`).
pub(crate) const SSEC_CHUNK_BYTE: usize = DEFAULT_CHUNK_PLAIN_LEN as usize;

/// Static-dispatched key-wrapping provider for `SSE-S3` (`AES256`) and `SSE-KMS` (`aws:kms`).
///
/// Unconfigured instances fail closed with `501 NotImplemented` on `AES256`/`aws:kms` writes.
#[derive(Debug, Clone, Default)]
pub struct SseKeyProvider {
  sse_s3: Option<LocalKeyWrapper>,
  kms_keys: Vec<(String, LocalKeyWrapper)>,
  default_kms_key_id: Option<String>,
}

fn parse_master_key_32(raw: &str) -> S3Result<[u8; 32]> {
  let trimmed = raw.trim();
  if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
    let mut out = [0u8; 32];
    for (idx, dst) in out.iter_mut().enumerate() {
      let byte_str = trimmed
        .get(idx * 2..idx * 2 + 2)
        .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "invalid hex master key length"))?;
      *dst = u8::from_str_radix(byte_str, 16)
        .map_err(|_| S3Error::new(S3ErrCode::InternalError, "invalid hex master key byte"))?;
    }
    return Ok(out);
  }
  let decoded = base64_decode(trimmed)
    .filter(|b| b.len() == 32)
    .ok_or_else(|| {
      S3Error::new(
        S3ErrCode::InternalError,
        "ANYDB_SSE_S3_MASTER_KEY must decode to 32 bytes (64 hex chars or base64)",
      )
    })?;
  let mut out = [0u8; 32];
  out.copy_from_slice(&decoded);
  Ok(out)
}

impl SseKeyProvider {
  /// Builds a key provider from `ANYDB_SSE_S3_MASTER_KEY` (and optional `ANYDB_SSE_KMS_KEY_ID` +
  /// `ANYDB_SSE_KMS_MASTER_KEY`), returning an empty fail-closed provider when unset.
  pub fn from_env() -> S3Result<Self> {
    let mut provider = Self::default();
    if let Ok(raw) = env::var("ANYDB_SSE_S3_MASTER_KEY")
      && !raw.trim().is_empty()
    {
      let key = parse_master_key_32(&raw)?;
      provider.register_sse_s3_key(1, key, true)?;
    }
    if let (Ok(id), Ok(raw)) = (
      env::var("ANYDB_SSE_KMS_KEY_ID"),
      env::var("ANYDB_SSE_KMS_MASTER_KEY"),
    ) && !id.trim().is_empty()
      && !raw.trim().is_empty()
    {
      let key = parse_master_key_32(&raw)?;
      provider.register_kms_key(id.trim(), 1, key, true)?;
    }
    Ok(provider)
  }

  /// Creates a provider initialized with an active `SSE-S3` master key version.
  pub fn with_local_master_key(key_ver: u32, key: [u8; 32]) -> S3Result<Self> {
    let mut p = Self::default();
    p.register_sse_s3_key(key_ver, key, true)?;
    Ok(p)
  }

  /// Registers an `SSE-S3` master key version (`make_active = true` switches writes to `key_ver`).
  pub fn register_sse_s3_key(
    &mut self,
    key_ver: u32,
    key: [u8; 32],
    make_active: bool,
  ) -> S3Result<()> {
    match &mut self.sse_s3 {
      None => {
        self.sse_s3 =
          Some(LocalKeyWrapper::new(AeadAlg::Aes256Gcm, key_ver, key).map_err(map_chunk_err)?);
      }
      Some(w) => {
        if make_active {
          w.set_active_key(key_ver, key).map_err(map_chunk_err)?;
        } else {
          w.add_legacy_key(key_ver, key).map_err(map_chunk_err)?;
        }
      }
    }
    Ok(())
  }

  /// Registers a KMS key wrapper bound to `kms_key_id`.
  pub fn register_kms_key(
    &mut self,
    kms_key_id: impl Into<String>,
    key_ver: u32,
    key: [u8; 32],
    set_default: bool,
  ) -> S3Result<()> {
    let id = kms_key_id.into();
    if id.is_empty() {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "KMS key id must not be empty",
      ));
    }
    if let Some((_, wrapper)) = self.kms_keys.iter_mut().find(|(k, _)| k == &id) {
      wrapper
        .set_active_key(key_ver, key)
        .map_err(map_chunk_err)?;
    } else {
      let wrapper =
        LocalKeyWrapper::new(AeadAlg::Aes256Gcm, key_ver, key).map_err(map_chunk_err)?;
      self.kms_keys.push((id.clone(), wrapper));
    }
    if set_default || self.default_kms_key_id.is_none() {
      self.default_kms_key_id = Some(id);
    }
    Ok(())
  }

  /// Whether an `SSE-S3` master key is configured.
  #[must_use]
  pub const fn has_sse_s3(&self) -> bool {
    self.sse_s3.is_some()
  }

  /// Whether at least one `SSE-KMS` key is configured.
  #[must_use]
  pub fn has_any_kms(&self) -> bool {
    !self.kms_keys.is_empty()
  }

  /// Fail-closed check invoked before accepting `AES256` / `aws:kms` configuration or uploads.
  pub fn ensure_supported(&self, alg: SseAlg, requested_kms_id: &str) -> S3Result<()> {
    match alg {
      SseAlg::None => Ok(()),
      SseAlg::Aes256 => {
        if self.sse_s3.is_some() {
          Ok(())
        } else {
          Err(S3Error::new(
            S3ErrCode::NotImplemented,
            "SSE-S3 AES256 rejected: no master key provider configured",
          ))
        }
      }
      SseAlg::AwsKms => {
        let _ = self.resolve_kms_entry(requested_kms_id)?;
        Ok(())
      }
    }
  }

  fn resolve_kms_entry<'a>(
    &'a self,
    requested_kms_id: &str,
  ) -> S3Result<(&'a str, &'a LocalKeyWrapper)> {
    if self.kms_keys.is_empty() {
      return Err(S3Error::new(
        S3ErrCode::NotImplemented,
        "SSE-KMS rejected: no KMS provider configured",
      ));
    }
    let target_id = if requested_kms_id.is_empty() {
      self.default_kms_key_id.as_deref().ok_or_else(|| {
        S3Error::new(
          S3ErrCode::InvalidArgument,
          "x-amz-server-side-encryption-aws-kms-key-id is required",
        )
      })?
    } else {
      requested_kms_id
    };
    self
      .kms_keys
      .iter()
      .find(|(id, _)| id == target_id)
      .map(|(id, w)| (id.as_str(), w))
      .ok_or_else(|| {
        S3Error::new(
          S3ErrCode::AccessDenied,
          format!("unknown KMS key id: {target_id}"),
        )
      })
  }

  /// Generates a fresh 256-bit DEK and envelope-wraps it bound to `(bucket_id, key, alg, kms_key_id)`.
  pub fn generate_and_wrap_dek(
    &self,
    bucket_id: u64,
    key: &str,
    alg: SseAlg,
    requested_kms_id: &str,
  ) -> S3Result<(Dek, String, Vec<u8>)> {
    let (eff_kms_id, wrapper) = match alg {
      SseAlg::None => {
        return Err(S3Error::new(
          S3ErrCode::InternalError,
          "cannot wrap DEK for unencrypted SSE mode",
        ));
      }
      SseAlg::Aes256 => {
        let w = self.sse_s3.as_ref().ok_or_else(|| {
          S3Error::new(
            S3ErrCode::NotImplemented,
            "SSE-S3 AES256 rejected: no master key provider configured",
          )
        })?;
        (String::new(), w)
      }
      SseAlg::AwsKms => {
        let (id, w) = self.resolve_kms_entry(requested_kms_id)?;
        (id.to_owned(), w)
      }
    };
    let dek = Dek::generate().map_err(map_chunk_err)?;
    let aad = sse_object_aad(bucket_id, key, alg, &eff_kms_id);
    let env = wrapper
      .wrap_dek(&aad, dek.as_bytes())
      .map_err(map_chunk_err)?;
    let encoded = env.encode().map_err(map_chunk_err)?;
    Ok((dek, eff_kms_id, encoded))
  }

  /// Unwraps a persisted `EnvelopeHeader` validating AAD `(bucket_id, key, alg, kms_key_id)`.
  pub fn unwrap_dek(
    &self,
    bucket_id: u64,
    key: &str,
    alg: SseAlg,
    kms_key_id: &str,
    env_bytes: &[u8],
  ) -> S3Result<Dek> {
    let env = EnvelopeHeader::decode(env_bytes).map_err(map_chunk_err)?;
    let wrapper = match alg {
      SseAlg::None => {
        return Err(S3Error::new(
          S3ErrCode::InternalError,
          "missing SSE algorithm for wrapped DEK",
        ));
      }
      SseAlg::Aes256 => self.sse_s3.as_ref().ok_or_else(|| {
        S3Error::new(
          S3ErrCode::NotImplemented,
          "SSE-S3 master key provider unavailable to decrypt object",
        )
      })?,
      SseAlg::AwsKms => self.resolve_kms_entry(kms_key_id)?.1,
    };
    let aad = sse_object_aad(bucket_id, key, alg, kms_key_id);
    wrapper.unwrap_dek(&aad, &env).map_err(map_chunk_err)
  }
}

/// Computes exact stored byte length for a `chunk_aead` chunked container of `plain_len` bytes.
pub(crate) fn chunked_sealed_total_len(plain_len: u64, chunk_plain_len: u32) -> S3Result<u64> {
  ChunkHeader::with_nonce_prefix(AeadAlg::Aes256Gcm, chunk_plain_len, plain_len, [0u8; 12])
    .and_then(|h| h.total_sealed_len())
    .map_err(map_chunk_err)
}

/// Encrypts `plain` as a `CHKAEAD1` chunked AEAD container enabling O(Range) chunk decryption.
pub fn seal_sse_c_chunked(key: &[u8; 32], aad: &[u8], plain: &[u8]) -> S3Result<Vec<u8>> {
  let mut out = Vec::new();
  seal_chunked_into(
    AeadAlg::Aes256Gcm,
    DEFAULT_CHUNK_PLAIN_LEN,
    key,
    aad,
    plain,
    &mut out,
  )
  .map_err(map_chunk_err)?;
  Ok(out)
}

/// Decrypts either a `CHKAEAD1` container or a packed `CHKMP001` multipart container.
pub fn open_sse_c_stored(
  key: &[u8; 32],
  bucket_id: u64,
  obj_key: &str,
  multipart_parts: u32,
  raw: &[u8],
) -> S3Result<Vec<u8>> {
  let aad = ssec_object_aad(bucket_id, obj_key);
  open_chunked_stored_checked(key, bucket_id, &aad, multipart_parts, None, raw)
}
