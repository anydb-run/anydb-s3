//! Base64, CRC32/CRC32C/MD5/SHA1/SHA256 checksums, SSE-C validation, and byte-range parsers.

use anydb_base::crypto::{ct_eq, md5, sha1, sha256};
use anydb_spi_obj::Checksum;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use crc32c_simd::crc32c;
use hio::srv::{Ctx, Response};

use crate::{
  error::{S3ErrCode, S3Error, S3Result},
  meta::{ChecksumDigest, SseCAlg},
};
pub(crate) use crate::{
  sse_crypto::{SSEC_CHUNK_BYTE, chunked_sealed_total_len, map_chunk_err, sse_object_aad},
  ssec_mp::{ChunkedOpenReq, decode_and_check_chunk_header, open_chunked_stored_checked},
};
pub use crate::{
  sse_crypto::{
    SseEnvScope, SseKeyProvider, open_sse_c_stored, seal_sse_c_chunked, sse_part_aad,
    ssec_object_aad,
  },
  xml::parse_http_or_iso_secs,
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
