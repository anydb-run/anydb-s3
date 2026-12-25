//! AWS SigV4 header and presigned query signing and verification.

use core::{fmt::Write as _, str::from_utf8};

use anydb_base::crypto::{ct_eq, hmac_sha256, sha256};
use anydb_spi_kv::{CdcSource, KvStore};
use anydb_spi_tenant::{AuthSession, CapMask, TenantAuthSpi, TriggerCtx};
use anydb_spi_type::{EngineId, PrincipalId};
use anydb_tenant::TenantPlane;
use hio::srv::{Ctx, Method};

use crate::{
  auth::{QueryParams, now_secs, percent_decode, resolve_s3_credential, uri_encode},
  error::{S3ErrCode, S3Error, S3Result},
  xml::{unix_secs_from_utc, utc_components_from_secs},
};

const MAX_PRESIGN_EXPIRES_SEC: u64 = 604_800;
const EMPTY_SHA256_HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const STREAMING_SIGNED: &str = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD";
const STREAMING_SIGNED_TRAILER: &str = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER";
const STREAMING_UNSIGNED_TRAILER: &str = "STREAMING-UNSIGNED-PAYLOAD-TRAILER";

/// Parses an AWS SigV4 timestamp `YYYYMMDDTHHMMSSZ` into Unix seconds.
pub fn parse_amz_date(raw: &str) -> S3Result<i64> {
  if raw.len() != 16 || !raw.ends_with('Z') || raw.as_bytes()[8] != b'T' {
    return Err(S3Error::new(
      S3ErrCode::AuthorizationHeaderMalformed,
      "invalid x-amz-date format",
    ));
  }
  let year = raw[0..4]
    .parse::<i64>()
    .map_err(|_| S3Error::new(S3ErrCode::AuthorizationHeaderMalformed, "invalid year"))?;
  let month = raw[4..6]
    .parse::<u8>()
    .map_err(|_| S3Error::new(S3ErrCode::AuthorizationHeaderMalformed, "invalid month"))?;
  let day = raw[6..8]
    .parse::<u8>()
    .map_err(|_| S3Error::new(S3ErrCode::AuthorizationHeaderMalformed, "invalid day"))?;
  let hour = raw[9..11]
    .parse::<u8>()
    .map_err(|_| S3Error::new(S3ErrCode::AuthorizationHeaderMalformed, "invalid hour"))?;
  let minute = raw[11..13]
    .parse::<u8>()
    .map_err(|_| S3Error::new(S3ErrCode::AuthorizationHeaderMalformed, "invalid minute"))?;
  let second = raw[13..15]
    .parse::<u8>()
    .map_err(|_| S3Error::new(S3ErrCode::AuthorizationHeaderMalformed, "invalid second"))?;
  unix_secs_from_utc(year, month, day, hour, minute, second).ok_or_else(|| {
    S3Error::new(
      S3ErrCode::AuthorizationHeaderMalformed,
      "invalid UTC calendar date",
    )
  })
}

struct SigV4Parts<'a> {
  access_key: &'a str,
  date: &'a str,
  region: &'a str,
  amz_date: &'a str,
  signed_headers: &'a str,
  signature: &'a str,
  presigned: bool,
  expires_sec: u64,
}

fn parse_auth_header(auth_header: &str) -> S3Result<(&str, &str, &str)> {
  let rest = auth_header
    .strip_prefix("AWS4-HMAC-SHA256")
    .ok_or_else(|| {
      S3Error::new(
        S3ErrCode::AuthorizationHeaderMalformed,
        "unsupported Authorization scheme",
      )
    })?
    .trim();
  let mut credential = None;
  let mut signed_headers = None;
  let mut signature = None;
  for part in rest.split(',') {
    let part = part.trim();
    if let Some(val) = part.strip_prefix("Credential=") {
      credential = Some(val.trim());
    } else if let Some(val) = part.strip_prefix("SignedHeaders=") {
      signed_headers = Some(val.trim());
    } else if let Some(val) = part.strip_prefix("Signature=") {
      signature = Some(val.trim());
    }
  }
  match (credential, signed_headers, signature) {
    (Some(c), Some(s), Some(sig)) => Ok((c, s, sig)),
    _ => Err(S3Error::new(
      S3ErrCode::AuthorizationHeaderMalformed,
      "missing Credential, SignedHeaders, or Signature",
    )),
  }
}

fn split_credential_scope(raw: &str) -> S3Result<(&str, &str, &str)> {
  let mut iter = raw.split('/');
  let (Some(access_key), Some(date), Some(region), Some("s3"), Some("aws4_request"), None) = (
    iter.next(),
    iter.next(),
    iter.next(),
    iter.next(),
    iter.next(),
    iter.next(),
  ) else {
    return Err(S3Error::new(
      S3ErrCode::AuthorizationHeaderMalformed,
      "invalid SigV4 Credential scope",
    ));
  };
  if access_key.is_empty()
    || date.len() != 8
    || !date.bytes().all(|b| b.is_ascii_digit())
    || region.is_empty()
  {
    return Err(S3Error::new(
      S3ErrCode::AuthorizationHeaderMalformed,
      "invalid SigV4 Credential scope",
    ));
  }
  Ok((access_key, date, region))
}

fn canonical_query_string(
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

fn collapse_ows(raw: &str) -> String {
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

fn canonical_uri_from_path(raw_path: &str) -> S3Result<String> {
  if raw_path.is_empty() || raw_path == "/" {
    return Ok(String::from("/"));
  }
  let decoded = percent_decode(raw_path)?;
  let encoded = uri_encode(&decoded, false);
  if encoded.starts_with('/') {
    Ok(encoded)
  } else {
    Ok(format!("/{encoded}"))
  }
}

fn canonical_headers_from_ctx<S>(ctx: &Ctx<S>, signed_headers: &str) -> S3Result<(String, String)> {
  if signed_headers.is_empty() {
    return Err(S3Error::new(
      S3ErrCode::AuthorizationHeaderMalformed,
      "empty SignedHeaders",
    ));
  }
  let mut canonical_hdrs = String::new();
  let mut normalized_names: Vec<String> = Vec::new();
  for name in signed_headers.split(';') {
    if name.is_empty() {
      return Err(S3Error::new(
        S3ErrCode::AuthorizationHeaderMalformed,
        "empty entry in SignedHeaders",
      ));
    }
    let lower = name.to_ascii_lowercase();
    if let Some(prev) = normalized_names.last()
      && lower <= *prev
    {
      return Err(S3Error::new(
        S3ErrCode::AuthorizationHeaderMalformed,
        "SignedHeaders must be strictly ascending without duplicates",
      ));
    }
    let vals: Vec<String> = ctx.head().header_all(&lower).map(collapse_ows).collect();
    if vals.is_empty() {
      return Err(S3Error::new(
        S3ErrCode::SignatureDoesNotMatch,
        format!("missing signed header `{lower}`"),
      ));
    }
    let _ = writeln!(canonical_hdrs, "{lower}:{}", vals.join(","));
    normalized_names.push(lower);
  }
  if !normalized_names.iter().any(|h| h == "host") {
    return Err(S3Error::new(
      S3ErrCode::AuthorizationHeaderMalformed,
      "host must be included in SignedHeaders",
    ));
  }
  Ok((canonical_hdrs, normalized_names.join(";")))
}

/// Computes the lower-case hex SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
  hex_lower(&sha256(bytes))
}

fn hex_lower(bytes: &[u8]) -> String {
  const HEX: &[u8; 16] = b"0123456789abcdef";
  let mut out = String::with_capacity(bytes.len() * 2);
  for &b in bytes {
    out.push(HEX[(b >> 4) as usize] as char);
    out.push(HEX[(b & 0x0f) as usize] as char);
  }
  out
}

fn derive_signing_key(secret: &[u8], date: &str, region: &str) -> [u8; 32] {
  let mut k_secret = Vec::with_capacity(4 + secret.len());
  k_secret.extend_from_slice(b"AWS4");
  k_secret.extend_from_slice(secret);
  let k_date = hmac_sha256(&k_secret, date.as_bytes());
  let k_region = hmac_sha256(&k_date, region.as_bytes());
  let k_service = hmac_sha256(&k_region, b"s3");
  hmac_sha256(&k_service, b"aws4_request")
}

fn compute_sigv4_signature(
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamingKind {
  Signed,
  SignedTrailer,
  UnsignedTrailer,
}

fn decode_aws_chunked(
  raw: &[u8],
  kind: StreamingKind,
  k_signing: &[u8; 32],
  amz_date: &str,
  scope: &str,
  seed_sig: &str,
) -> S3Result<Vec<u8>> {
  let mut out = Vec::new();
  let mut rest = raw;
  let mut prev_sig = seed_sig.to_ascii_lowercase();
  let mut saw_final_zero = false;

  while !rest.is_empty() {
    let Some(crlf) = rest.windows(2).position(|w| w == b"\r\n") else {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "malformed aws-chunked header line",
      ));
    };
    let line = from_utf8(&rest[..crlf])
      .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "non-UTF-8 aws-chunked header"))?;
    let (len_hex, chunk_sig) = match line.split_once(';') {
      Some((len_s, ext)) => {
        let sig = ext
          .split(';')
          .find_map(|p| p.trim().strip_prefix("chunk-signature="))
          .map(str::trim);
        (len_s.trim(), sig)
      }
      None => (line.trim(), None),
    };
    let chunk_len = usize::from_str_radix(len_hex, 16)
      .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "invalid aws-chunked chunk size"))?;
    rest = &rest[crlf + 2..];
    if rest.len() < chunk_len + 2 {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "truncated aws-chunked chunk payload",
      ));
    }
    let chunk_data = &rest[..chunk_len];
    if chunk_len > 0 && &rest[chunk_len..chunk_len + 2] != b"\r\n" {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "missing CRLF after aws-chunked chunk",
      ));
    }
    if matches!(kind, StreamingKind::Signed | StreamingKind::SignedTrailer) {
      let Some(provided_sig) = chunk_sig else {
        return Err(S3Error::new(
          S3ErrCode::SignatureDoesNotMatch,
          "missing aws-chunked chunk-signature",
        ));
      };
      let chunk_hash = sha256_hex(chunk_data);
      let sts = format!(
        "AWS4-HMAC-SHA256-PAYLOAD\n{amz_date}\n{scope}\n{prev_sig}\n{EMPTY_SHA256_HEX}\n{chunk_hash}"
      );
      let expected = hex_lower(&hmac_sha256(k_signing, sts.as_bytes()));
      if !ct_eq(
        expected.as_bytes(),
        provided_sig.to_ascii_lowercase().as_bytes(),
      ) {
        return Err(S3Error::new(
          S3ErrCode::SignatureDoesNotMatch,
          "aws-chunked chunk signature mismatch",
        ));
      }
      prev_sig = expected;
    }
    if chunk_len == 0 {
      saw_final_zero = true;
      if kind == StreamingKind::Signed && rest != b"\r\n" {
        return Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          "trailing bytes after final aws-chunked terminator",
        ));
      }
      break;
    }
    out.extend_from_slice(chunk_data);
    rest = &rest[chunk_len + 2..];
  }
  if !saw_final_zero {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "missing zero-length terminating aws-chunked chunk",
    ));
  }
  Ok(out)
}

/// Authenticates an incoming `hio::srv::Ctx` via AWS SigV4 headers or presigned query params.
pub async fn authenticate_sigv4<G, S: KvStore + CdcSource + Clone>(
  ctx: &Ctx<G>,
  query: &QueryParams,
  plane: &TenantPlane<S>,
  max_skew_secs: Option<u64>,
  trace_id: u64,
) -> S3Result<AuthSession> {
  let (session, _) = authenticate_sigv4_body(ctx, query, plane, max_skew_secs, trace_id).await?;
  Ok(session)
}

/// Authenticates `ctx` and decodes `aws-chunked` streaming payloads when present.
///
/// Replay protection for non-idempotent requests relies on the bounded
/// `max_skew_secs` timestamp window combined with S3 conditional headers
/// (`If-Match` / `If-None-Match`), keeping per-core auth state stateless.
pub(crate) async fn authenticate_sigv4_body<G, S: KvStore + CdcSource + Clone>(
  ctx: &Ctx<G>,
  query: &QueryParams,
  plane: &TenantPlane<S>,
  max_skew_secs: Option<u64>,
  trace_id: u64,
) -> S3Result<(AuthSession, Option<Vec<u8>>)> {
  let parts = if let Some(algo) = query.get("X-Amz-Algorithm") {
    if algo != "AWS4-HMAC-SHA256" {
      return Err(S3Error::new(
        S3ErrCode::AuthorizationHeaderMalformed,
        "unsupported X-Amz-Algorithm",
      ));
    }
    let cred = query.get("X-Amz-Credential").ok_or_else(|| {
      S3Error::new(
        S3ErrCode::AuthorizationHeaderMalformed,
        "missing X-Amz-Credential",
      )
    })?;
    let amz_date = query.get("X-Amz-Date").ok_or_else(|| {
      S3Error::new(
        S3ErrCode::AuthorizationHeaderMalformed,
        "missing X-Amz-Date",
      )
    })?;
    let expires_raw = query.get("X-Amz-Expires").ok_or_else(|| {
      S3Error::new(
        S3ErrCode::AuthorizationHeaderMalformed,
        "missing X-Amz-Expires",
      )
    })?;
    let expires_sec = expires_raw.parse::<u64>().map_err(|_| {
      S3Error::new(
        S3ErrCode::AuthorizationHeaderMalformed,
        "invalid X-Amz-Expires",
      )
    })?;
    if expires_sec == 0 || expires_sec > MAX_PRESIGN_EXPIRES_SEC {
      return Err(S3Error::new(
        S3ErrCode::AuthorizationHeaderMalformed,
        "X-Amz-Expires out of range",
      ));
    }
    let signed_headers = query.get("X-Amz-SignedHeaders").ok_or_else(|| {
      S3Error::new(
        S3ErrCode::AuthorizationHeaderMalformed,
        "missing X-Amz-SignedHeaders",
      )
    })?;
    let signature = query.get("X-Amz-Signature").ok_or_else(|| {
      S3Error::new(
        S3ErrCode::AuthorizationHeaderMalformed,
        "missing X-Amz-Signature",
      )
    })?;
    let (access_key, date, region) = split_credential_scope(cred)?;
    SigV4Parts {
      access_key,
      date,
      region,
      amz_date,
      signed_headers,
      signature,
      presigned: true,
      expires_sec,
    }
  } else if let Some(auth_hdr) = ctx.header("authorization") {
    let (cred, signed_headers, signature) = parse_auth_header(auth_hdr)?;
    let (access_key, date, region) = split_credential_scope(cred)?;
    let amz_date = ctx.header("x-amz-date").ok_or_else(|| {
      S3Error::new(
        S3ErrCode::MissingSecurityHeader,
        "missing x-amz-date header",
      )
    })?;
    SigV4Parts {
      access_key,
      date,
      region,
      amz_date,
      signed_headers,
      signature,
      presigned: false,
      expires_sec: 0,
    }
  } else {
    return Err(S3Error::new(
      S3ErrCode::AccessDenied,
      "anonymous S3 access is forbidden; SigV4 authentication required",
    ));
  };

  let req_sec = parse_amz_date(parts.amz_date)?;
  if &parts.amz_date[..8] != parts.date {
    return Err(S3Error::new(
      S3ErrCode::AuthorizationHeaderMalformed,
      "credential date does not match x-amz-date",
    ));
  }
  let now = now_secs();
  if parts.presigned {
    let exp_i64 = i64::try_from(parts.expires_sec).unwrap_or(i64::MAX);
    if now > req_sec.saturating_add(exp_i64) {
      return Err(S3Error::new(
        S3ErrCode::AccessDenied,
        "presigned request has expired",
      ));
    }
  } else if let Some(skew) = max_skew_secs {
    let diff = now.abs_diff(req_sec);
    if diff > skew {
      return Err(S3Error::new(
        S3ErrCode::RequestTimeTooSkewed,
        "request timestamp outside allowed clock skew",
      ));
    }
  }

  let mut streaming: Option<StreamingKind> = None;
  let payload_hash = if parts.presigned {
    String::from("UNSIGNED-PAYLOAD")
  } else if let Some(hdr_hash) = ctx.header("x-amz-content-sha256") {
    if hdr_hash == "UNSIGNED-PAYLOAD" {
      String::from("UNSIGNED-PAYLOAD")
    } else if hdr_hash == STREAMING_SIGNED {
      streaming = Some(StreamingKind::Signed);
      String::from(STREAMING_SIGNED)
    } else if hdr_hash == STREAMING_SIGNED_TRAILER {
      streaming = Some(StreamingKind::SignedTrailer);
      String::from(STREAMING_SIGNED_TRAILER)
    } else if hdr_hash == STREAMING_UNSIGNED_TRAILER {
      streaming = Some(StreamingKind::UnsignedTrailer);
      String::from(STREAMING_UNSIGNED_TRAILER)
    } else {
      let computed = sha256_hex(ctx.body());
      if !ct_eq(
        hdr_hash.to_ascii_lowercase().as_bytes(),
        computed.as_bytes(),
      ) {
        return Err(S3Error::new(
          S3ErrCode::ContentSha256Mismatch,
          "x-amz-content-sha256 does not match body digest",
        ));
      }
      computed
    }
  } else {
    sha256_hex(ctx.body())
  };

  let canonical_uri = canonical_uri_from_path(ctx.head().path())?;
  let canonical_qs = canonical_query_string(query.raw_pairs(), parts.presigned)?;
  let (canonical_hdrs, signed_hdr_list) = canonical_headers_from_ctx(ctx, parts.signed_headers)?;
  let method_str = match ctx.method() {
    Method::Other => ctx.method_str(),
    m => m.as_str(),
  };
  let canonical_req = format!(
    "{method_str}\n{canonical_uri}\n{canonical_qs}\n{canonical_hdrs}\n{signed_hdr_list}\n{payload_hash}"
  );

  let (tenant_id, principal, secret) = resolve_s3_credential(plane, parts.access_key).await?;
  let expected_sig = compute_sigv4_signature(
    &secret,
    parts.date,
    parts.region,
    parts.amz_date,
    &canonical_req,
  );
  if !ct_eq(
    expected_sig.as_bytes(),
    parts.signature.to_ascii_lowercase().as_bytes(),
  ) {
    return Err(S3Error::new(
      S3ErrCode::SignatureDoesNotMatch,
      "SigV4 signature mismatch",
    ));
  }

  let decoded_body = if let Some(kind) = streaming {
    let k_signing = derive_signing_key(&secret, parts.date, parts.region);
    let scope = format!("{}/{}/s3/aws4_request", parts.date, parts.region);
    Some(decode_aws_chunked(
      ctx.body(),
      kind,
      &k_signing,
      parts.amz_date,
      &scope,
      &expected_sig,
    )?)
  } else {
    None
  };

  let Some(principal_id) = PrincipalId::new(principal.principal_id) else {
    return Err(S3Error::new(
      S3ErrCode::AccessDenied,
      "zero principal id is invalid",
    ));
  };
  let gate = TenantAuthSpi::check_gate(plane, tenant_id);
  if gate.suspended || !gate.engine_mask.contains(EngineId::S3) {
    return Err(S3Error::new(
      S3ErrCode::AccessDenied,
      "S3 engine disabled or tenant suspended",
    ));
  }
  Ok((
    AuthSession {
      tenant_id,
      principal_id,
      engine_id: EngineId::S3,
      cap_mask: CapMask::from_raw(principal.cap_mask),
      trigger_ctx: TriggerCtx::new(trace_id),
      is_system: false,
    },
    decoded_body,
  ))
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

/// Builds a SigV4 presigned query string (without leading `?`) for `method` and `path`.
pub fn presign_sigv4_query(req: &SigV4SignReq<'_>, expires_sec: u64) -> S3Result<String> {
  let secs = now_secs();
  let (year, month, day, hour, minute, second, _) = utc_components_from_secs(secs);
  let date = format!("{year:04}{month:02}{day:02}");
  let amz_date = format!("{date}T{hour:02}{minute:02}{second:02}Z");
  let cred_raw = format!("{}/{date}/{}/s3/aws4_request", req.access_key, req.region);
  let raw_pairs = [
    (
      String::from("X-Amz-Algorithm"),
      String::from("AWS4-HMAC-SHA256"),
    ),
    (
      String::from("X-Amz-Credential"),
      uri_encode(&cred_raw, true),
    ),
    (String::from("X-Amz-Date"), amz_date.clone()),
    (String::from("X-Amz-Expires"), expires_sec.to_string()),
    (String::from("X-Amz-SignedHeaders"), String::from("host")),
  ];
  let canonical_qs = canonical_query_string(&raw_pairs, false)?;
  let canonical_uri = canonical_uri_from_path(req.path)?;
  let canonical_req = format!(
    "{}\n{canonical_uri}\n{canonical_qs}\nhost:{}\n\nhost\nUNSIGNED-PAYLOAD",
    req.method,
    collapse_ows(req.host),
  );
  let sig = compute_sigv4_signature(req.secret, &date, req.region, &amz_date, &canonical_req);
  Ok(format!("{canonical_qs}&X-Amz-Signature={sig}"))
}
