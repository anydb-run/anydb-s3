//! AWS SigV4 header and presigned query verification backed by `aws_sigv4`.

use anydb_spi_kv::{CdcSource, KvStore};
use anydb_spi_tenant::{AuthSession, CapMask, TriggerCtx};
use anydb_spi_type::{EngineId, PrincipalId};
use anydb_tenant::TenantPlane;
use aws_sigv4::{
  CanonicalInput, EMPTY_SHA256_HEX, HeaderLookup, STREAMING_SIGNED, STREAMING_SIGNED_TRAILER,
  STREAMING_UNSIGNED_TRAILER, UNSIGNED_PAYLOAD, ct_eq, derive_signing_key, parse_request,
  parse_sha256_hex, sha256_hex as sigv4_sha256_hex, verify_request,
};
use hio::srv::{Ctx, Method};

pub use crate::sigv4_sign::{
  SigV4PresignOpts, SigV4SignReq, presign_sigv4_query, presign_sigv4_query_with, sha256_hex,
  sign_sigv4_headers,
};
use crate::{
  auth::{QueryParams, now_secs, resolve_s3_credential},
  error::{S3ErrCode, S3Error, S3Result},
  sigv4_chunked::{AwsChunkedCfg, ReqPayloadStream, StreamingKind},
};

struct CtxHeaderLookup<'a, G>(&'a Ctx<G>);

impl<G> HeaderLookup for CtxHeaderLookup<'_, G> {
  fn header(&self, lower_name: &str) -> Option<&str> {
    self.0.header(lower_name)
  }

  fn collect_headers<'a>(&'a self, out: &mut Vec<(&'a str, &'a str)>) {
    out.extend(self.0.head().field_li());
  }
}

pub(crate) fn map_sigv4_err(err: aws_sigv4::Error) -> S3Error {
  let code = match err {
    aws_sigv4::Error::InvalidUri(_) => S3ErrCode::InvalidUri,
    aws_sigv4::Error::MalformedAuth(_) => S3ErrCode::AuthorizationHeaderMalformed,
    aws_sigv4::Error::MissingSecurityHeader(_) => S3ErrCode::MissingSecurityHeader,
    aws_sigv4::Error::Anonymous | aws_sigv4::Error::Expired => S3ErrCode::AccessDenied,
    aws_sigv4::Error::RequestTimeTooSkewed(_) => S3ErrCode::RequestTimeTooSkewed,
    aws_sigv4::Error::SignatureDoesNotMatch(_) => S3ErrCode::SignatureDoesNotMatch,
    aws_sigv4::Error::ContentSha256Mismatch => S3ErrCode::ContentSha256Mismatch,
    aws_sigv4::Error::InvalidChunked(_) => S3ErrCode::InvalidArgument,
    aws_sigv4::Error::TrailerDigestMismatch(_) => S3ErrCode::BadDigest,
  };
  S3Error::new(code, err.to_string())
}

/// Parses an AWS SigV4 timestamp `YYYYMMDDTHHMMSSZ` into Unix seconds.
pub fn parse_amz_date(raw: &str) -> S3Result<i64> {
  aws_sigv4::parse_amz_date(raw).map_err(map_sigv4_err)
}

/// Phase-1 fail-closed boundary for temporary session tokens (`X-Amz-Security-Token`).
///
/// Phase-2 will resolve and enforce scoped STS session constraints backed by
/// `anydb/tenant` and `anydb/rel/sys` credential session tables.
fn validate_security_token_phase1(token: Option<&str>) -> S3Result<()> {
  if token.is_some() {
    return Err(S3Error::new(
      S3ErrCode::AccessDenied,
      "invalid or unissued temporary security token",
    ));
  }
  Ok(())
}

async fn verify_hdr_payload_sha256<G>(
  ctx: &Ctx<G>,
  hdr_hash: &str,
  streaming: &mut Option<StreamingKind>,
  stream_sha256: &mut Option<[u8; 32]>,
  prebuffered_body: &mut Option<Vec<u8>>,
) -> S3Result<String> {
  let hdr_hash = hdr_hash.trim();
  if hdr_hash.eq_ignore_ascii_case(UNSIGNED_PAYLOAD) {
    return Ok(String::from(UNSIGNED_PAYLOAD));
  }
  if hdr_hash == STREAMING_SIGNED {
    *streaming = Some(StreamingKind::Signed);
    return Ok(String::from(STREAMING_SIGNED));
  }
  if hdr_hash == STREAMING_SIGNED_TRAILER {
    *streaming = Some(StreamingKind::SignedTrailer);
    return Ok(String::from(STREAMING_SIGNED_TRAILER));
  }
  if hdr_hash == STREAMING_UNSIGNED_TRAILER {
    *streaming = Some(StreamingKind::UnsignedTrailer);
    return Ok(String::from(STREAMING_UNSIGNED_TRAILER));
  }
  if ctx.has_stream_body() {
    let expect_continue = ctx.header("expect").is_some_and(|v| {
      v.split(',')
        .any(|p| p.trim().eq_ignore_ascii_case("100-continue"))
    });
    if !expect_continue && ctx.body_len_hint().is_some_and(|n| n <= 64 * 1024) {
      let buf = ctx.read_body(64 * 1024).await.map_err(|err| {
        S3Error::new(
          S3ErrCode::InvalidRequest,
          format!("failed reading request payload: {err}"),
        )
      })?;
      let computed = sigv4_sha256_hex(buf.as_slice());
      if !ct_eq(
        hdr_hash.to_ascii_lowercase().as_bytes(),
        computed.as_bytes(),
      ) {
        return Err(S3Error::new(
          S3ErrCode::ContentSha256Mismatch,
          "x-amz-content-sha256 does not match body digest",
        ));
      }
      *prebuffered_body = Some(buf.as_slice().to_vec());
      return Ok(computed);
    }
    let parsed = parse_sha256_hex(hdr_hash).ok_or_else(|| {
      S3Error::new(
        S3ErrCode::ContentSha256Mismatch,
        "x-amz-content-sha256 does not match body digest",
      )
    })?;
    *stream_sha256 = Some(parsed);
    return Ok(hdr_hash.to_ascii_lowercase());
  }
  let computed = sigv4_sha256_hex(ctx.body());
  if !ct_eq(
    hdr_hash.to_ascii_lowercase().as_bytes(),
    computed.as_bytes(),
  ) {
    return Err(S3Error::new(
      S3ErrCode::ContentSha256Mismatch,
      "x-amz-content-sha256 does not match body digest",
    ));
  }
  Ok(computed)
}

/// Authenticates `ctx` and yields a streaming [`ReqPayloadStream`] without full-body buffering.
///
/// Replay protection for non-idempotent requests relies on the bounded
/// `max_skew_secs` timestamp window combined with S3 conditional headers
/// (`If-Match` / `If-None-Match`), keeping per-core auth state stateless.
pub(crate) async fn authenticate_sigv4_stream<G, S: KvStore + CdcSource + Clone>(
  ctx: &Ctx<G>,
  query: &QueryParams,
  plane: &TenantPlane<S>,
  max_skew_secs: Option<u64>,
  trace_id: u64,
) -> S3Result<(AuthSession, ReqPayloadStream)> {
  let hdr_lookup = CtxHeaderLookup(ctx);
  let parsed = parse_request(query.raw_pairs(), &hdr_lookup).map_err(map_sigv4_err)?;
  if parsed.service() != "s3" {
    return Err(S3Error::new(
      S3ErrCode::AuthorizationHeaderMalformed,
      "credential scope service must be s3",
    ));
  }

  let mut streaming: Option<StreamingKind> = None;
  let mut stream_sha256: Option<[u8; 32]> = None;
  let mut prebuffered_body: Option<Vec<u8>> = None;
  let payload_hash = if parsed.presigned() {
    match ctx.header("x-amz-content-sha256") {
      None => String::from(UNSIGNED_PAYLOAD),
      Some(h) if h.trim().eq_ignore_ascii_case(UNSIGNED_PAYLOAD) => String::from(UNSIGNED_PAYLOAD),
      Some(hdr_hash) => {
        verify_hdr_payload_sha256(
          ctx,
          hdr_hash,
          &mut streaming,
          &mut stream_sha256,
          &mut prebuffered_body,
        )
        .await?
      }
    }
  } else if let Some(hdr_hash) = ctx.header("x-amz-content-sha256") {
    verify_hdr_payload_sha256(
      ctx,
      hdr_hash,
      &mut streaming,
      &mut stream_sha256,
      &mut prebuffered_body,
    )
    .await?
  } else if ctx.has_stream_body() {
    return Err(S3Error::new(
      S3ErrCode::MissingSecurityHeader,
      "x-amz-content-sha256 header is required for header-signed streaming requests",
    ));
  } else if ctx.body().is_empty() {
    String::from(EMPTY_SHA256_HEX)
  } else {
    sigv4_sha256_hex(ctx.body())
  };

  let method_str = match ctx.method() {
    Method::Other => ctx.method_str(),
    m => m.as_str(),
  };
  let canon_input = CanonicalInput {
    method: method_str,
    raw_path: ctx.head().path(),
    query_pairs: query.raw_pairs(),
    headers: &hdr_lookup,
    payload_sha256: &payload_hash,
  };

  let (tenant_id, principal, secret) = resolve_s3_credential(plane, parsed.access_key()).await?;
  let seed_sig = verify_request(&parsed, &canon_input, &secret, now_secs(), max_skew_secs)
    .map_err(map_sigv4_err)?;

  validate_security_token_phase1(parsed.security_token())?;

  let payload_stream = if let Some(buf) = prebuffered_body {
    ReqPayloadStream::with_prebuffered(buf)
  } else {
    let chunked_cfg = streaming.map(|kind| {
      let k_signing = if kind == StreamingKind::UnsignedTrailer {
        [0_u8; 32]
      } else {
        derive_signing_key(&secret, parsed.date(), parsed.region(), "s3")
      };
      AwsChunkedCfg {
        kind,
        trailer_hdr: ctx.header("x-amz-trailer").map(str::to_owned),
        k_signing,
        amz_date: parsed.amz_date().to_owned(),
        scope: parsed.credential_scope(),
        seed_sig,
      }
    });
    ReqPayloadStream::from_ctx(ctx, stream_sha256, chunked_cfg)?
  };

  let Some(principal_id) = PrincipalId::new(principal.principal_id) else {
    return Err(S3Error::new(
      S3ErrCode::AccessDenied,
      "zero principal id is invalid",
    ));
  };
  if plane.gate_is_stale() {
    plane.sync_gate_cdc().await?;
  }
  let gate = plane.check_gate_fresh(tenant_id)?;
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
    payload_stream,
  ))
}
