//! Base64, CRC32/CRC32C/MD5/SHA1/SHA256 checksums, HTTP date parsing, and SSE-C cipher.

use core::str::from_utf8;

use anydb_base::crypto::{ct_eq, hmac_sha256, md5, random_fill, sha1, sha256};
use anydb_spi_obj::Checksum;
use crc32c_simd::crc32c;
use hio::srv::{Ctx, Response};

use crate::{
  error::{S3ErrCode, S3Error, S3Result},
  xml::unix_secs_from_utc,
};

const B64_ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes `bytes` as standard padded RFC 4648 Base64.
#[must_use]
pub fn base64_encode(bytes: &[u8]) -> String {
  let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
  let mut i = 0usize;
  while i < bytes.len() {
    let b0 = u32::from(bytes[i]);
    let b1 = if i + 1 < bytes.len() {
      u32::from(bytes[i + 1])
    } else {
      0
    };
    let b2 = if i + 2 < bytes.len() {
      u32::from(bytes[i + 2])
    } else {
      0
    };
    let triple = (b0 << 16) | (b1 << 8) | b2;
    out.push(B64_ALPHA[((triple >> 18) & 0x3f) as usize] as char);
    out.push(B64_ALPHA[((triple >> 12) & 0x3f) as usize] as char);
    if i + 1 < bytes.len() {
      out.push(B64_ALPHA[((triple >> 6) & 0x3f) as usize] as char);
    } else {
      out.push('=');
    }
    if i + 2 < bytes.len() {
      out.push(B64_ALPHA[(triple & 0x3f) as usize] as char);
    } else {
      out.push('=');
    }
    i += 3;
  }
  out
}

/// Decodes strict RFC 4648 Base64 text.
pub fn base64_decode(raw: &str) -> Option<Vec<u8>> {
  let trimmed = raw.trim().as_bytes();
  if trimmed.is_empty() || !trimmed.len().is_multiple_of(4) {
    return None;
  }
  let val = |b: u8| -> Option<u32> {
    match b {
      b'A'..=b'Z' => Some(u32::from(b - b'A')),
      b'a'..=b'z' => Some(u32::from(b - b'a' + 26)),
      b'0'..=b'9' => Some(u32::from(b - b'0' + 52)),
      b'+' => Some(62),
      b'/' => Some(63),
      _ => None,
    }
  };
  let mut out = Vec::with_capacity((trimmed.len() / 4) * 3);
  let (chunks, rem) = trimmed.as_chunks::<4>();
  if !rem.is_empty() {
    return None;
  }
  for (chunk_idx, chunk) in chunks.iter().enumerate() {
    let is_last = (chunk_idx + 1) * 4 == trimmed.len();
    let c0 = val(chunk[0])?;
    let c1 = val(chunk[1])?;
    if chunk[2] == b'=' {
      if !is_last || chunk[3] != b'=' || (c1 & 0x0f) != 0 {
        return None;
      }
      out.push(((c0 << 2) | (c1 >> 4)) as u8);
    } else if chunk[3] == b'=' {
      if !is_last {
        return None;
      }
      let c2 = val(chunk[2])?;
      if (c2 & 0x03) != 0 {
        return None;
      }
      let n = (c0 << 18) | (c1 << 12) | (c2 << 6);
      out.push((n >> 16) as u8);
      out.push((n >> 8) as u8);
    } else {
      let c2 = val(chunk[2])?;
      let c3 = val(chunk[3])?;
      let n = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
      out.push((n >> 16) as u8);
      out.push((n >> 8) as u8);
      out.push(n as u8);
    }
  }
  Some(out)
}

  /// Computes base64-encoded checksum of `data`.
  #[must_use]
  pub fn compute_b64(self, data: &[u8]) -> String {
    match self {
      Self::Crc32 => base64_encode(&Checksum::crc32(data).value.to_be_bytes()),
      Self::Crc32c => base64_encode(&crc32c(data).to_be_bytes()),
      Self::Sha1 => base64_encode(&sha1(data)),
      Self::Sha256 => base64_encode(&sha256(data)),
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

/// Verifies `Content-MD5` and `x-amz-checksum-*` headers, returning `(alg_u8, b64)` when active.
pub fn verify_payload_checksums<G>(ctx: &Ctx<G>, body: &[u8]) -> S3Result<(u8, String)> {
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
    return Ok((0, String::new()));
  };
  let computed_b64 = alg.compute_b64(body);
  if let Some(expected_b64) = maybe_hdr {
    let expected_raw = base64_decode(expected_b64)
      .filter(|b| b.len() == alg.digest_len())
      .ok_or_else(|| {
        S3Error::new(
          S3ErrCode::InvalidArgument,
          format!("invalid base64 value for {}", alg.header_name()),
        )
      })?;
    let actual_raw = base64_decode(&computed_b64).unwrap_or_default();
    if !ct_eq(&expected_raw, &actual_raw) {
      return Err(S3Error::new(
        S3ErrCode::BadDigest,
        format!("{} checksum mismatch", alg.header_name()),
      ));
    }
  }
  Ok((alg as u8, computed_b64))
}

/// Attaches `x-amz-checksum-*` header to an HTTP response when `alg != 0`.
#[must_use]
pub fn apply_checksum_header(resp: Response, alg: u8, b64: &str) -> Response {
  if let Some(kind) = S3ChecksumAlg::from_u8(alg)
    && !b64.is_empty()
  {
    resp.header(kind.header_name(), b64.to_owned())
  } else {
    resp
  }
}

/// Validated SSE-C customer key material (`AES256`, raw 32-byte key + base64 MD5).
#[derive(Debug, Clone)]
pub struct SseCustomerKey {
  /// Raw 256-bit customer key.
  pub key: [u8; 32],
  /// Canonical base64 MD5 of `key`.
  pub key_md5_b64: String,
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
  }))
}

/// Encrypts `plain` with customer key via HMAC-SHA256-CTR + MAC (`nonce(16) || tag(32) || ct`).
pub fn seal_sse_c(key: &[u8; 32], aad: &[u8], plain: &[u8]) -> S3Result<Vec<u8>> {
  let mut nonce = [0u8; 16];
  random_fill(&mut nonce).map_err(|_| S3Error::new(S3ErrCode::InternalError, "CSPRNG failure"))?;
  let mut out = Vec::with_capacity(48 + plain.len());
  out.extend_from_slice(&nonce);
  out.extend_from_slice(&[0u8; 32]);
  out.extend_from_slice(plain);
  xor_keystream(key, &nonce, 0, &mut out[48..]);
  let tag = compute_ssec_tag(key, &nonce, aad, &out[48..]);
  out[16..48].copy_from_slice(&tag);
  Ok(out)
}

/// Verifies MAC and decrypts an SSE-C sealed blob (`nonce(16) || tag(32) || ct`).
pub fn open_sse_c(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> S3Result<Vec<u8>> {
  if sealed.len() < 48 {
    return Err(S3Error::new(
      S3ErrCode::InternalError,
      "corrupt SSE-C sealed payload",
    ));
  }
  let nonce: [u8; 16] = sealed[..16]
    .try_into()
    .map_err(|_| S3Error::new(S3ErrCode::InternalError, "invalid SSE-C nonce"))?;
  let tag = &sealed[16..48];
  let ct = &sealed[48..];
  let expected = compute_ssec_tag(key, &nonce, aad, ct);
  if !ct_eq(tag, &expected) {
    return Err(S3Error::new(
      S3ErrCode::AccessDenied,
      "SSE-C key or payload integrity check failed",
    ));
  }
  let mut plain = ct.to_vec();
  xor_keystream(key, &nonce, 0, &mut plain);
  Ok(plain)
}

fn xor_keystream(key: &[u8; 32], nonce: &[u8; 16], start_off: usize, buf: &mut [u8]) {
  let mut block_idx = (start_off / 32) as u64;
  let mut skip = start_off % 32;
  let mut pos = 0usize;
  let mut input = [0u8; 24];
  input[..16].copy_from_slice(nonce);
  while pos < buf.len() {
    input[16..24].copy_from_slice(&block_idx.to_be_bytes());
    let ks = hmac_sha256(key, &input);
    let take = (32 - skip).min(buf.len() - pos);
    for i in 0..take {
      buf[pos + i] ^= ks[skip + i];
    }
    pos += take;
    skip = 0;
    block_idx = block_idx.wrapping_add(1);
  }
}

fn compute_ssec_tag(key: &[u8; 32], nonce: &[u8; 16], aad: &[u8], ct: &[u8]) -> [u8; 32] {
  let mut msg = Vec::with_capacity(8 + 16 + 4 + aad.len() + ct.len());
  msg.extend_from_slice(b"ssec-v1:");
  msg.extend_from_slice(nonce);
  msg.extend_from_slice(&(aad.len() as u32).to_be_bytes());
  msg.extend_from_slice(aad);
  msg.extend_from_slice(ct);
  hmac_sha256(key, &msg)
}

/// Parses an HTTP-date (`IMF-fixdate`, `RFC 850`, `asctime`) or ISO-8601 UTC timestamp into Unix seconds.
pub fn parse_http_or_iso_secs(raw: &str) -> Option<i64> {
  let s = raw.trim();
  if s.is_empty() {
    return None;
  }
  if let Some(iso) = parse_iso8601_utc_secs(s) {
    return Some(iso);
  }
  // IMF-fixdate: `Sun, 06 Nov 1994 08:49:37 GMT`
  if let Some((_, rest)) = s.split_once(',') {
    let parts: Vec<&str> = rest.split_whitespace().collect();
    if parts.len() == 5 && parts[4].eq_ignore_ascii_case("GMT") {
      let day = parts[0].parse::<u8>().ok()?;
      let month = parse_month_abbr(parts[1])?;
      let year = parts[2].parse::<i64>().ok()?;
      let (h, m, sec) = parse_hms(parts[3])?;
      return unix_secs_from_utc(year, month, day, h, m, sec);
    }
    // RFC 850: `Sunday, 06-Nov-94 08:49:37 GMT`
    if parts.len() == 3 && parts[2].eq_ignore_ascii_case("GMT") {
      let d_parts: Vec<&str> = parts[0].split('-').collect();
      if d_parts.len() == 3 {
        let day = d_parts[0].parse::<u8>().ok()?;
        let month = parse_month_abbr(d_parts[1])?;
        let y_short = d_parts[2].parse::<i64>().ok()?;
        let year = if y_short < 70 {
          2000 + y_short
        } else {
          1900 + y_short
        };
        let (h, m, sec) = parse_hms(parts[1])?;
        return unix_secs_from_utc(year, month, day, h, m, sec);
      }
    }
  }
  // ANSI C asctime: `Sun Nov  6 08:49:37 1994`
  let parts: Vec<&str> = s.split_whitespace().collect();
  if parts.len() == 5 {
    let month = parse_month_abbr(parts[1])?;
    let day = parts[2].parse::<u8>().ok()?;
    let (h, m, sec) = parse_hms(parts[3])?;
    let year = parts[4].parse::<i64>().ok()?;
    return unix_secs_from_utc(year, month, day, h, m, sec);
  }
  None
}

fn parse_iso8601_utc_secs(s: &str) -> Option<i64> {
  // Accept `YYYY-MM-DDTHH:MM:SSZ` or `YYYY-MM-DDTHH:MM:SS.fffZ`
  if s.len() < 20 || !s.ends_with('Z') || s.as_bytes()[10] != b'T' {
    return None;
  }
  let year = s[0..4].parse::<i64>().ok()?;
  if s.as_bytes()[4] != b'-' || s.as_bytes()[7] != b'-' {
    return None;
  }
  let month = s[5..7].parse::<u8>().ok()?;
  let day = s[8..10].parse::<u8>().ok()?;
  let time_part = &s[11..s.len() - 1];
  let hms_part = time_part.split('.').next()?;
  let (h, m, sec) = parse_hms(hms_part)?;
  unix_secs_from_utc(year, month, day, h, m, sec)
}

fn parse_hms(raw: &str) -> Option<(u8, u8, u8)> {
  let mut it = raw.split(':');
  let h = it.next()?.parse::<u8>().ok()?;
  let m = it.next()?.parse::<u8>().ok()?;
  let s = it.next()?.parse::<u8>().ok()?;
  if it.next().is_some() {
    return None;
  }
  Some((h, m, s))
}

fn parse_month_abbr(raw: &str) -> Option<u8> {
  match raw.to_ascii_lowercase().as_str() {
    "jan" => Some(1),
    "feb" => Some(2),
    "mar" => Some(3),
    "apr" => Some(4),
    "may" => Some(5),
    "jun" => Some(6),
    "jul" => Some(7),
    "aug" => Some(8),
    "sep" => Some(9),
    "oct" => Some(10),
    "nov" => Some(11),
    "dec" => Some(12),
    _ => None,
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

/// Packs SSE-C sealed parts into a self-describing container so `CompleteMultipartUpload`
/// need not possess the customer key.
#[must_use]
pub fn pack_sse_c_multipart(upload_id: &str, parts: &[(u32, Vec<u8>)]) -> Vec<u8> {
  let uid = upload_id.as_bytes();
  let uid_len = u16::try_from(uid.len()).unwrap_or(u16::MAX);
  let total_payload: usize = parts.iter().map(|(_, b)| 12 + b.len()).sum();
  let mut out = Vec::with_capacity(14 + uid.len() + total_payload);
  out.extend_from_slice(b"SSECMP01");
  out.extend_from_slice(&uid_len.to_be_bytes());
  out.extend_from_slice(&uid[..usize::from(uid_len)]);
  out.extend_from_slice(&(u32::try_from(parts.len()).unwrap_or(u32::MAX)).to_be_bytes());
  for (part_num, sealed) in parts {
    out.extend_from_slice(&part_num.to_be_bytes());
    out.extend_from_slice(&(sealed.len() as u64).to_be_bytes());
    out.extend_from_slice(sealed);
  }
  out
}

/// Plaintext chunk granularity for chunked SSE-C AEAD (`SSECCK01`).
pub(crate) const SSEC_CHUNK_BYTE: usize = 64 * 1024;
/// Fixed header size of `SSECCK01` (`magic(8) || chunk_plain_len(4) || plain_len(8)`).
pub(crate) const SSEC_CHUNK_HDR_LEN: usize = 20;
/// Per-chunk AEAD overhead (`nonce(16) || tag(32)`).
pub(crate) const SSEC_SEALED_OVERHEAD: usize = 48;
pub(crate) const SSEC_CHUNK_MAGIC: &[u8; 8] = b"SSECCK01";

#[must_use]
pub(crate) fn ssec_chunk_aad(base_aad: &[u8], chunk_idx: u64) -> Vec<u8> {
  let mut out = Vec::with_capacity(base_aad.len() + 8);
  out.extend_from_slice(base_aad);
  out.extend_from_slice(&chunk_idx.to_be_bytes());
  out
}

#[must_use]
pub(crate) fn encode_ssec_chunk_header(chunk_plain_len: u32, plain_len: u64) -> [u8; 20] {
  let mut hdr = [0u8; 20];
  hdr[0..8].copy_from_slice(SSEC_CHUNK_MAGIC);
  hdr[8..12].copy_from_slice(&chunk_plain_len.to_be_bytes());
  hdr[12..20].copy_from_slice(&plain_len.to_be_bytes());
  hdr
}

pub(crate) fn decode_ssec_chunk_header(raw: &[u8]) -> S3Result<(u32, u64)> {
  if raw.len() < SSEC_CHUNK_HDR_LEN || &raw[..8] != SSEC_CHUNK_MAGIC {
    return Err(S3Error::new(
      S3ErrCode::InternalError,
      "corrupt SSECCK01 header",
    ));
  }
  let chunk_plain_len = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
  let plain_len = u64::from_be_bytes([
    raw[12], raw[13], raw[14], raw[15], raw[16], raw[17], raw[18], raw[19],
  ]);
  if chunk_plain_len == 0 {
    return Err(S3Error::new(
      S3ErrCode::InternalError,
      "zero SSECCK01 chunk size",
    ));
  }
  Ok((chunk_plain_len, plain_len))
}

#[must_use]
pub(crate) fn ssec_chunked_total_len(plain_len: u64, chunk_plain_len: usize) -> u64 {
  let chunk_cnt = if plain_len == 0 {
    0
  } else {
    plain_len.div_ceil(chunk_plain_len as u64)
  };
  (SSEC_CHUNK_HDR_LEN as u64)
    .saturating_add(plain_len)
    .saturating_add(chunk_cnt.saturating_mul(SSEC_SEALED_OVERHEAD as u64))
}

#[must_use]
pub(crate) fn ssec_chunk_range_span(
  plain_len: u64,
  chunk_plain_len: u32,
  start: u64,
  end: u64,
) -> (u64, u64, u64, u64) {
  let c = u64::from(chunk_plain_len);
  let stride = (SSEC_SEALED_OVERHEAD as u64).saturating_add(c);
  let first_chunk = start / c;
  let last_chunk = end / c;
  let sealed_off = (SSEC_CHUNK_HDR_LEN as u64).saturating_add(first_chunk.saturating_mul(stride));
  let last_plain_len = plain_len.saturating_sub(last_chunk.saturating_mul(c)).min(c);
  let sealed_end = (SSEC_CHUNK_HDR_LEN as u64)
    .saturating_add(last_chunk.saturating_mul(stride))
    .saturating_add(SSEC_SEALED_OVERHEAD as u64)
    .saturating_add(last_plain_len);
  (
    first_chunk,
    last_chunk,
    sealed_off,
    sealed_end.saturating_sub(sealed_off),
  )
}

pub(crate) fn seal_sse_c_chunk(
  key: &[u8; 32],
  base_aad: &[u8],
  chunk_idx: u64,
  plain: &[u8],
) -> S3Result<Vec<u8>> {
  seal_sse_c(key, &ssec_chunk_aad(base_aad, chunk_idx), plain)
}

pub(crate) fn open_sse_c_chunk(
  key: &[u8; 32],
  base_aad: &[u8],
  chunk_idx: u64,
  sealed: &[u8],
) -> S3Result<Vec<u8>> {
  open_sse_c(key, &ssec_chunk_aad(base_aad, chunk_idx), sealed)
}

/// Encrypts `plain` as chunked SSE-C AEAD (`SSECCK01`) enabling O(Range) chunk decryption.
pub fn seal_sse_c_chunked(key: &[u8; 32], aad: &[u8], plain: &[u8]) -> S3Result<Vec<u8>> {
  let hdr = encode_ssec_chunk_header(SSEC_CHUNK_BYTE as u32, plain.len() as u64);
  let total = usize::try_from(ssec_chunked_total_len(plain.len() as u64, SSEC_CHUNK_BYTE))
    .unwrap_or(SSEC_CHUNK_HDR_LEN);
  let mut out = Vec::with_capacity(total);
  out.extend_from_slice(&hdr);
  for (idx, chunk) in plain.chunks(SSEC_CHUNK_BYTE).enumerate() {
    let sealed = seal_sse_c_chunk(key, aad, idx as u64, chunk)?;
    out.extend_from_slice(&sealed);
  }
  Ok(out)
}

pub(crate) fn open_sse_c_chunked_slice(
  key: &[u8; 32],
  base_aad: &[u8],
  chunk_plain_len: u32,
  plain_len: u64,
  first_chunk: u64,
  start: u64,
  end: u64,
  sealed_slice: &[u8],
) -> S3Result<Vec<u8>> {
  let c = u64::from(chunk_plain_len);
  let mut off = 0usize;
  let mut idx = first_chunk;
  let mut out = Vec::with_capacity((end - start + 1) as usize);
  let last_chunk = end / c;
  while idx <= last_chunk {
    let expect_plain = plain_len.saturating_sub(idx.saturating_mul(c)).min(c) as usize;
    let need = SSEC_SEALED_OVERHEAD + expect_plain;
    if sealed_slice.len() < off + need {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "truncated SSECCK01 chunk slice",
      ));
    }
    let plain_chunk = open_sse_c_chunk(key, base_aad, idx, &sealed_slice[off..off + need])?;
    let chunk_base = idx.saturating_mul(c);
    let lo = start.saturating_sub(chunk_base) as usize;
    let hi = (end + 1).saturating_sub(chunk_base).min(plain_chunk.len() as u64) as usize;
    if lo < hi {
      out.extend_from_slice(&plain_chunk[lo..hi]);
    }
    off += need;
    idx += 1;
  }
  Ok(out)
}

/// Decrypts either a chunked `SSECCK01` blob, a packed `SSECMP01` container, or a legacy SSE-C blob.
pub fn open_sse_c_stored(
  key: &[u8; 32],
  bucket_id: u64,
  obj_key: &str,
  multipart_parts: u32,
  raw: &[u8],
) -> S3Result<Vec<u8>> {
  if raw.starts_with(SSEC_CHUNK_MAGIC) {
    let (chunk_plain_len, plain_len) = decode_ssec_chunk_header(raw)?;
    if plain_len == 0 {
      return Ok(Vec::new());
    }
    let aad = ssec_object_aad(bucket_id, obj_key);
    return open_sse_c_chunked_slice(
      key,
      &aad,
      chunk_plain_len,
      plain_len,
      0,
      0,
      plain_len - 1,
      &raw[SSEC_CHUNK_HDR_LEN..],
    );
  }
  if multipart_parts > 0 && raw.starts_with(b"SSECMP01") {
    if raw.len() < 14 {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "corrupt multipart SSE-C header",
      ));
    }
    let uid_len = usize::from(u16::from_be_bytes([raw[8], raw[9]]));
    let mut off = 10 + uid_len;
    if raw.len() < off + 4 {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "corrupt multipart SSE-C upload id",
      ));
    }
    let upload_id = from_utf8(&raw[10..off])
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "invalid UTF-8 upload id"))?;
    let count = u32::from_be_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]) as usize;
    off += 4;
    let mut plain = Vec::new();
    for _ in 0..count {
      if raw.len() < off + 12 {
        return Err(S3Error::new(
          S3ErrCode::InternalError,
          "truncated multipart SSE-C part entry",
        ));
      }
      let part_num = u32::from_be_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
      let plen = u64::from_be_bytes([
        raw[off + 4],
        raw[off + 5],
        raw[off + 6],
        raw[off + 7],
        raw[off + 8],
        raw[off + 9],
        raw[off + 10],
        raw[off + 11],
      ]) as usize;
      off += 12;
      if raw.len() < off + plen {
        return Err(S3Error::new(
          S3ErrCode::InternalError,
          "truncated multipart SSE-C part body",
        ));
      }
      let part_slice = &raw[off..off + plen];
      let part_aad = ssec_part_aad(bucket_id, upload_id, part_num);
      let chunk = if part_slice.starts_with(SSEC_CHUNK_MAGIC) {
        let (cpl, ppl) = decode_ssec_chunk_header(part_slice)?;
        if ppl == 0 {
          Vec::new()
        } else {
          open_sse_c_chunked_slice(
            key,
            &part_aad,
            cpl,
            ppl,
            0,
            0,
            ppl - 1,
            &part_slice[SSEC_CHUNK_HDR_LEN..],
          )?
        }
      } else {
        open_sse_c(key, &part_aad, part_slice)?
      };
      plain.extend_from_slice(&chunk);
      off += plen;
    }
    return Ok(plain);
  }
  open_sse_c(key, &ssec_object_aad(bucket_id, obj_key), raw)
}
