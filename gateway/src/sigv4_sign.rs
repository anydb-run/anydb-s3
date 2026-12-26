//! AWS SigV4 client header and presigned query signing adapters backed by `aws_sigv4`.

use aws_sigv4::{PresignReq, SignReq, presign_query, sign_headers};

use crate::{
  auth::now_secs,
  error::{S3ErrCode, S3Error, S3Result},
  sigv4::map_sigv4_err,
};

/// Computes the lower-case hex SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
  aws_sigv4::sha256_hex(bytes)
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
  let signed = sign_headers(
    &SignReq {
      method: req.method,
      host: req.host,
      path: req.path,
      raw_query: req.raw_query,
      access_key: req.access_key,
      secret: req.secret,
      region: req.region,
      service: "s3",
      body: req.body,
      payload_sha256: None,
      security_token: None,
      extra_headers: &[],
    },
    now_secs(),
  )
  .map_err(map_sigv4_err)?;
  Ok((signed.authorization, signed.amz_date, signed.content_sha256))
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

/// Builds a SigV4 presigned query string (without leading `?`) preserving query parameters and extra headers.
pub fn presign_sigv4_query_with(
  req: &SigV4SignReq<'_>,
  expires_sec: u64,
  opts: &SigV4PresignOpts<'_>,
) -> S3Result<String> {
  if matches!(opts.security_token, Some("")) {
    return Err(S3Error::new(
      S3ErrCode::AuthorizationHeaderMalformed,
      "empty X-Amz-Security-Token",
    ));
  }
  let has_host_override = opts
    .extra_headers
    .iter()
    .any(|(k, _)| k.trim().eq_ignore_ascii_case("host"));
  if has_host_override {
    let mut host = req.host;
    let mut filtered = Vec::with_capacity(opts.extra_headers.len());
    for &(k, v) in opts.extra_headers {
      if k.trim().eq_ignore_ascii_case("host") {
        host = v;
      } else {
        filtered.push((k, v));
      }
    }
    return presign_query(
      &PresignReq {
        method: req.method,
        host,
        path: req.path,
        raw_query: req.raw_query,
        access_key: req.access_key,
        secret: req.secret,
        region: req.region,
        service: "s3",
        payload_sha256: opts.payload_sha256,
        security_token: opts.security_token,
        extra_headers: &filtered,
      },
      now_secs(),
      expires_sec,
    )
    .map_err(map_sigv4_err);
  }
  presign_query(
    &PresignReq {
      method: req.method,
      host: req.host,
      path: req.path,
      raw_query: req.raw_query,
      access_key: req.access_key,
      secret: req.secret,
      region: req.region,
      service: "s3",
      payload_sha256: opts.payload_sha256,
      security_token: opts.security_token,
      extra_headers: opts.extra_headers,
    },
    now_secs(),
    expires_sec,
  )
  .map_err(map_sigv4_err)
}

/// Builds a SigV4 presigned query string (without leading `?`) for `method` and `path`.
pub fn presign_sigv4_query(req: &SigV4SignReq<'_>, expires_sec: u64) -> S3Result<String> {
  presign_sigv4_query_with(req, expires_sec, &SigV4PresignOpts::default())
}
