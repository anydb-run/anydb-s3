//! AWS SigV4 client header and presigned query signing helpers.

use core::fmt::Write as _;
use std::collections::BTreeMap;

use anydb_base::crypto::{hmac_sha256, sha256};

use crate::{
  auth::{QueryParams, now_secs, percent_decode, uri_encode},
  error::{S3ErrCode, S3Error, S3Result},
  xml::utc_components_from_secs,
};

pub(crate) const MAX_PRESIGN_EXPIRES_SEC: u64 = 604_800;
pub(crate) const EMPTY_SHA256_HEX: &str =
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Computes the lower-case hex SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
  hex_lower(&sha256(bytes))
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
  const HEX: &[u8; 16] = b"0123456789abcdef";
  let mut out = String::with_capacity(bytes.len() * 2);
  for &b in bytes {
    out.push(HEX[(b >> 4) as usize] as char);
    out.push(HEX[(b & 0x0f) as usize] as char);
  }
  out
}

pub(crate) fn derive_signing_key(secret: &[u8], date: &str, region: &str) -> [u8; 32] {
  let mut k_secret = Vec::with_capacity(4 + secret.len());
  k_secret.extend_from_slice(b"AWS4");
  k_secret.extend_from_slice(secret);
  let k_date = hmac_sha256(&k_secret, date.as_bytes());
  let k_region = hmac_sha256(&k_date, region.as_bytes());
  let k_service = hmac_sha256(&k_region, b"s3");
  hmac_sha256(&k_service, b"aws4_request")
}

pub(crate) fn compute_sigv4_signature(
  secret: &[u8],
  date: &str,
  region: &str,
  amz_date: &str,
  canonical_req: &str,
) -> String {
  let scope = format!("{date}/{region}/s3/aws4_request");
  let req_hash = sha256_hex(canonical_req.as_bytes());
  let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");
  let k_signing = derive_signing_key(secret, date, region);
  let sig = hmac_sha256(&k_signing, string_to_sign.as_bytes());
  hex_lower(&sig)
}

pub(crate) fn canonical_query_string(
  raw_pairs: &[(String, String)],
  exclude_signature: bool,
) -> S3Result<String> {
  let mut encoded = Vec::with_capacity(raw_pairs.len());
  for (k_raw, v_raw) in raw_pairs {
    let k_dec = percent_decode(k_raw)?;
    if exclude_signature && k_dec == "X-Amz-Signature" {
      continue;
    }
    let v_dec = percent_decode(v_raw)?;
    encoded.push((uri_encode(&k_dec, true), uri_encode(&v_dec, true)));
  }
  encoded.sort();
  let mut out = String::new();
  for (idx, (k, v)) in encoded.iter().enumerate() {
    if idx > 0 {
      out.push('&');
    }
    out.push_str(k);
    out.push('=');
    out.push_str(v);
  }
  Ok(out)
}

pub(crate) fn collapse_ows(raw: &str) -> String {
  let trimmed = raw.trim();
  let mut out = String::with_capacity(trimmed.len());
  let mut prev_space = false;
  for ch in trimmed.chars() {
    if ch == ' ' || ch == '\t' {
      if !prev_space {
        out.push(' ');
        prev_space = true;
      }
    } else {
      out.push(ch);
      prev_space = false;
    }
  }
  out
}

pub(crate) fn canonical_uri_from_path(raw_path: &str) -> S3Result<String> {
  if raw_path.is_empty() || raw_path == "/" {
    return Ok(String::from("/"));
  }
  let normalized = match raw_path.strip_prefix('/') {
    Some(p) => p,
    None => raw_path,
  };
  let mut out = String::with_capacity(normalized.len() + 1);
  for seg in normalized.split('/') {
    out.push('/');
    let decoded = percent_decode(seg)?;
    out.push_str(&uri_encode(&decoded, true));
  }
  Ok(out)
}

/// Inputs for [`sign_sigv4_headers`].
#[derive(Debug, Clone, Copy)]
pub struct SigV4SignReq<'a> {
  /// HTTP method (`GET`, `PUT`, `POST`, `DELETE`, `HEAD`).
  pub method: &'a str,
  /// HTTP `Host` header value.
  pub host: &'a str,
  /// Raw request path (without query string).
  pub path: &'a str,
  /// Raw query string (without leading `?`).
  pub raw_query: &'a str,
  /// S3 access key identifier.
  pub access_key: &'a str,
  /// S3 secret access key bytes.
  pub secret: &'a [u8],
  /// Signing region (for example `"us-east-1"`).
  pub region: &'a str,
  /// Request body bytes.
  pub body: &'a [u8],
}

/// Signs an S3 HTTP request using AWS SigV4 headers (returns `(Authorization, x-amz-date, x-amz-content-sha256)`).
pub fn sign_sigv4_headers(req: &SigV4SignReq<'_>) -> S3Result<(String, String, String)> {
  let secs = now_secs();
  let (year, month, day, hour, minute, second, _) = utc_components_from_secs(secs);
  let date = format!("{year:04}{month:02}{day:02}");
  let amz_date = format!("{date}T{hour:02}{minute:02}{second:02}Z");
  let payload_hash = sha256_hex(req.body);
  let qp = QueryParams::parse(req.raw_query)?;
  let canonical_qs = canonical_query_string(qp.raw_pairs(), false)?;
  let canonical_uri = canonical_uri_from_path(req.path)?;
  let canonical_hdrs = format!(
    "host:{}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n",
    collapse_ows(req.host),
  );
  let signed_headers = "host;x-amz-content-sha256;x-amz-date";
  let canonical_req = format!(
    "{}\n{canonical_uri}\n{canonical_qs}\n{canonical_hdrs}\n{signed_headers}\n{payload_hash}",
    req.method
  );
  let sig = compute_sigv4_signature(req.secret, &date, req.region, &amz_date, &canonical_req);
  let auth = format!(
    "AWS4-HMAC-SHA256 Credential={}/{date}/{}/s3/aws4_request, SignedHeaders={signed_headers}, Signature={sig}",
    req.access_key, req.region
  );
  Ok((auth, amz_date, payload_hash))
}

/// Optional headers, payload digest, and temporary token for [`presign_sigv4_query_with`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SigV4PresignOpts<'a> {
  /// Optional payload digest override (defaults to `x-amz-content-sha256` header or `UNSIGNED-PAYLOAD`).
  pub payload_sha256: Option<&'a str>,
  /// Optional temporary security token (`X-Amz-Security-Token`).
  pub security_token: Option<&'a str>,
  /// Extra HTTP headers `(name, value)` signed alongside `host`.
  pub extra_headers: &'a [(&'a str, &'a str)],
}

fn is_reserved_presign_param(key: &str) -> bool {
  matches!(
    key,
    "X-Amz-Algorithm"
      | "X-Amz-Credential"
      | "X-Amz-Date"
      | "X-Amz-Expires"
      | "X-Amz-SignedHeaders"
      | "X-Amz-Signature"
      | "X-Amz-Security-Token"
  )
}

fn build_presign_headers(
  host: &str,
  extra_headers: &[(&str, &str)],
) -> S3Result<(String, String, Option<String>)> {
  let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
  map.insert(String::from("host"), vec![collapse_ows(host)]);
  for &(k, v) in extra_headers {
    let lower = k.trim().to_ascii_lowercase();
    if lower.is_empty() {
      return Err(S3Error::new(
        S3ErrCode::AuthorizationHeaderMalformed,
        "empty header name in presign extra_headers",
      ));
    }
    if lower == "host" {
      map.insert(lower, vec![collapse_ows(v)]);
    } else {
      map.entry(lower).or_default().push(collapse_ows(v));
    }
  }
  let hdr_sha = map
    .get("x-amz-content-sha256")
    .and_then(|vals| vals.first())
    .cloned();
  let mut canonical_hdrs = String::new();
  let mut names: Vec<&str> = Vec::with_capacity(map.len());
  for (k, vals) in &map {
    let _ = writeln!(canonical_hdrs, "{k}:{}", vals.join(","));
    names.push(k.as_str());
  }
  Ok((canonical_hdrs, names.join(";"), hdr_sha))
}

/// Builds a SigV4 presigned query string (without leading `?`) preserving query parameters and extra headers.
pub fn presign_sigv4_query_with(
  req: &SigV4SignReq<'_>,
  expires_sec: u64,
  opts: &SigV4PresignOpts<'_>,
) -> S3Result<String> {
  if expires_sec == 0 || expires_sec > MAX_PRESIGN_EXPIRES_SEC {
    return Err(S3Error::new(
      S3ErrCode::AuthorizationHeaderMalformed,
      "X-Amz-Expires out of range",
    ));
  }
  if req.access_key.is_empty() || req.region.is_empty() {
    return Err(S3Error::new(
      S3ErrCode::AuthorizationHeaderMalformed,
      "empty access_key or region in presign request",
    ));
  }
  if matches!(opts.security_token, Some("")) {
    return Err(S3Error::new(
      S3ErrCode::AuthorizationHeaderMalformed,
      "empty X-Amz-Security-Token",
    ));
  }
  let secs = now_secs();
  let (year, month, day, hour, minute, second, _) = utc_components_from_secs(secs);
  let date = format!("{year:04}{month:02}{day:02}");
  let amz_date = format!("{date}T{hour:02}{minute:02}{second:02}Z");
  let cred_raw = format!("{}/{date}/{}/s3/aws4_request", req.access_key, req.region);
  let (canonical_hdrs, signed_headers_str, hdr_content_sha) =
    build_presign_headers(req.host, opts.extra_headers)?;

  let qp = QueryParams::parse(req.raw_query)?;
  let mut encoded_pairs: Vec<(String, String)> = Vec::with_capacity(qp.decoded_pairs().len() + 6);
  for (k_dec, v_dec) in qp.decoded_pairs() {
    if is_reserved_presign_param(k_dec) {
      continue;
    }
    encoded_pairs.push((uri_encode(k_dec, true), uri_encode(v_dec, true)));
  }
  encoded_pairs.push((
    String::from("X-Amz-Algorithm"),
    String::from("AWS4-HMAC-SHA256"),
  ));
  encoded_pairs.push((
    String::from("X-Amz-Credential"),
    uri_encode(&cred_raw, true),
  ));
  encoded_pairs.push((String::from("X-Amz-Date"), uri_encode(&amz_date, true)));
  encoded_pairs.push((String::from("X-Amz-Expires"), expires_sec.to_string()));
  encoded_pairs.push((
    String::from("X-Amz-SignedHeaders"),
    uri_encode(&signed_headers_str, true),
  ));
  if let Some(tok) = opts.security_token {
    encoded_pairs.push((String::from("X-Amz-Security-Token"), uri_encode(tok, true)));
  }
  encoded_pairs.sort();

  let mut canonical_qs = String::new();
  for (idx, (k, v)) in encoded_pairs.iter().enumerate() {
    if idx > 0 {
      canonical_qs.push('&');
    }
    canonical_qs.push_str(k);
    canonical_qs.push('=');
    canonical_qs.push_str(v);
  }

  let payload_hash = match (opts.payload_sha256, hdr_content_sha.as_deref()) {
    (Some(p), _) => p,
    (None, Some(h)) => h,
    (None, None) => "UNSIGNED-PAYLOAD",
  };
  let canonical_uri = canonical_uri_from_path(req.path)?;
  let canonical_req = format!(
    "{}\n{canonical_uri}\n{canonical_qs}\n{canonical_hdrs}\n{signed_headers_str}\n{payload_hash}",
    req.method,
  );
  let sig = compute_sigv4_signature(req.secret, &date, req.region, &amz_date, &canonical_req);
  Ok(format!("{canonical_qs}&X-Amz-Signature={sig}"))
}

/// Builds a SigV4 presigned query string (without leading `?`) for `method` and `path`.
pub fn presign_sigv4_query(req: &SigV4SignReq<'_>, expires_sec: u64) -> S3Result<String> {
  presign_sigv4_query_with(req, expires_sec, &SigV4PresignOpts::default())
}
