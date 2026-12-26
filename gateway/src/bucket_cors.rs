//! Bucket CORS configuration HTTP endpoints, preflight, and response header matching.

use anydb_spi_kv::{CdcSource, KeyRange, KvStore, KvTxn};
use anydb_spi_obj::{ObjStore, ObjStreamStore};
use anydb_spi_tenant::AuthSession;
use anydb_spi_type::{EngineId, TenantId};
use hio::srv::{Ctx, Method, Response, StatusCode};

use crate::{
  auth::{CAP_S3_ADMIN, CAP_S3_READ, decode_s3_access_key, parse_s3_route},
  bucket_cfg::{CFG_CORS, CFG_CORS_ROUTE, CorsConfig, CorsRule},
  error::{S3ErrCode, S3Error, S3Result},
  meta::{
    DEFAULT_BUCKET_NS, S3Store, bucket_cfg_key, cors_route_bucket_range, cors_route_key,
    decode_cors_route_tenant, push_unique_fence,
  },
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
  xml_config::{parse_cors_xml, render_cors_xml},
};

const CORS_ROUTE_SCAN_PAGE: usize = 64;

/// Hint passed from `S3Gateway::dispatch_inner` to `apply_cors_for_response`.
#[derive(Debug, Clone)]
pub(crate) enum CorsRespHint {
  Resolved(TenantId, String),
  TenantOnly(TenantId),
  Unauthenticated,
  Suppress,
}

fn parse_cors_origin_authority(raw: &str) -> Option<(&str, &str)> {
  let scheme_len = if raw
    .get(..7)
    .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
  {
    7
  } else if raw
    .get(..8)
    .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
  {
    8
  } else {
    return None;
  };
  let authority = &raw[scheme_len..];
  if authority.is_empty()
    || raw[..scheme_len].contains('*')
    || authority
      .bytes()
      .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\'))
  {
    return None;
  }
  let host_part = if let Some(rest) = authority.strip_prefix('[') {
    let (inner, tail) = rest.split_once(']')?;
    if inner.contains('*') {
      return None;
    }
    if !tail.is_empty() {
      let port = tail.strip_prefix(':')?;
      if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
      }
    }
    inner
  } else if let Some((host, port)) = authority.rsplit_once(':') {
    if host.contains(':') || port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
      return None;
    }
    host
  } else {
    authority
  };
  if host_part.is_empty() {
    return None;
  }
  Some((host_part, authority))
}

/// Validates an `<AllowedOrigin>` entry from `<CORSConfiguration>` XML.
pub(crate) fn is_valid_cors_origin_pattern(raw: &str) -> bool {
  if raw == "*" {
    return true;
  }
  let Some((host_part, authority)) = parse_cors_origin_authority(raw) else {
    return false;
  };
  if authority.bytes().filter(|&b| b == b'*').count() > 1 {
    return false;
  }
  if let Some((prefix, suffix)) = host_part.split_once('*') {
    !host_part.starts_with('[')
      && !suffix.is_empty()
      && suffix != "."
      && !suffix.ends_with('.')
      && suffix.contains('.')
      && !prefix.starts_with('.')
      && (!prefix.contains('.') || prefix.ends_with('.'))
  } else {
    !host_part.starts_with('.') && !host_part.ends_with('.')
  }
}

fn is_valid_origin(raw: &str) -> bool {
  let Some((host_part, authority)) = parse_cors_origin_authority(raw) else {
    return false;
  };
  !authority.contains('*') && !host_part.starts_with('.') && !host_part.ends_with('.')
}

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Store<B, O, S, L>
{
  /// `GET /{bucket}?cors`
  pub async fn get_bucket_cors(&self, session: &AuthSession, bucket: &str) -> S3Result<Response> {
    let res = self
      .authorize_bucket_action(
        session,
        bucket,
        "s3:GetBucketCORS",
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_READ),
      )
      .await?;
    let Some(cfg) = self
      .load_bucket_cfg::<CorsConfig>(res.resource_id, CFG_CORS)
      .await?
    else {
      return Err(S3Error::new(
        S3ErrCode::NoSuchCORSConfiguration,
        "CORS configuration does not exist",
      ));
    };
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/xml")
        .body(render_cors_xml(&cfg).into_bytes()),
    )
  }

  /// `PUT /{bucket}?cors`
  pub async fn put_bucket_cors(
    &self,
    session: &AuthSession,
    bucket: &str,
    body: &[u8],
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket_action(
        session,
        bucket,
        "s3:PutBucketCORS",
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_ADMIN),
      )
      .await?;
    let cfg = parse_cors_xml(body)?;
    let kv = self.plane.store();
    let cfg_key = bucket_cfg_key(res.resource_id, CFG_CORS);
    let rev_key = bucket_cfg_key(res.resource_id, CFG_CORS_ROUTE);
    let route_key = cors_route_key(bucket, res.tenant_id);
    let mut txn = kv.begin(None).await?;
    let mut fence_li = Vec::new();
    push_unique_fence(kv, &mut fence_li, &cfg_key)?;
    push_unique_fence(kv, &mut fence_li, &rev_key)?;
    push_unique_fence(kv, &mut fence_li, &route_key)?;
    txn.put(cfg_key, icode::encode(&cfg))?;
    txn.put(rev_key, icode::encode(&(res.tenant_id, bucket.to_owned())))?;
    txn.put(route_key, res.resource_id.to_be_bytes().to_vec())?;
    txn.commit(&fence_li, None).await?;
    Ok(Response::new(StatusCode::OK))
  }

  /// `DELETE /{bucket}?cors`
  pub async fn delete_bucket_cors(
    &self,
    session: &AuthSession,
    bucket: &str,
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket_action(
        session,
        bucket,
        "s3:PutBucketCORS",
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_ADMIN),
      )
      .await?;
    let kv = self.plane.store();
    let cfg_key = bucket_cfg_key(res.resource_id, CFG_CORS);
    let rev_key = bucket_cfg_key(res.resource_id, CFG_CORS_ROUTE);
    let route_key = cors_route_key(bucket, res.tenant_id);
    let mut txn = kv.begin(None).await?;
    let mut fence_li = Vec::new();
    push_unique_fence(kv, &mut fence_li, &cfg_key)?;
    push_unique_fence(kv, &mut fence_li, &rev_key)?;
    push_unique_fence(kv, &mut fence_li, &route_key)?;
    txn.delete(cfg_key)?;
    txn.delete(rev_key)?;
    txn.delete(route_key)?;
    txn.commit(&fence_li, None).await?;
    Ok(Response::new(StatusCode::NO_CONTENT))
  }

  /// Evaluates anonymous CORS `OPTIONS` preflight using unified target/tenant routing.
  pub async fn handle_cors_preflight<G>(
    &self,
    ctx: &Ctx<G>,
    base_domain: Option<&str>,
  ) -> S3Result<Response> {
    let origin = ctx
      .header("origin")
      .filter(|o| !o.is_empty())
      .ok_or_else(|| S3Error::new(S3ErrCode::InvalidRequest, "missing Origin header"))?;
    let req_method = ctx
      .header("access-control-request-method")
      .filter(|m| !m.is_empty())
      .ok_or_else(|| {
        S3Error::new(
          S3ErrCode::InvalidRequest,
          "missing Access-Control-Request-Method header",
        )
      })?;
    let route = parse_s3_route(ctx.header("host"), ctx.head().path(), base_domain)?;
    let Some(bucket) = route.target.bucket else {
      return Err(S3Error::new(
        S3ErrCode::NoSuchBucket,
        "missing bucket in preflight",
      ));
    };
    let explicit_tid = self
      .resolve_explicit_cors_tenant(ctx, route.tenant_slug.as_deref())
      .await?;
    let tenant_id = match explicit_tid {
      Some(tid) => tid,
      None => {
        let Some(tid) = self.resolve_cors_route_unique(&bucket).await? else {
          return Err(S3Error::new(
            S3ErrCode::AccessDenied,
            "CORS preflight requires resolvable bucket tenant",
          ));
        };
        tid
      }
    };
    let Some(cors) = self.load_bucket_cors_by_name(tenant_id, &bucket).await? else {
      return Err(S3Error::new(
        S3ErrCode::AccessDenied,
        "CORS not configured on bucket",
      ));
    };
    let req_headers: Vec<&str> = match ctx.header("access-control-request-headers") {
      Some(h) => h
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect(),
      None => Vec::new(),
    };
    let Some(rule) = match_cors_rule(&cors, origin, req_method, &req_headers) else {
      return Err(S3Error::new(
        S3ErrCode::AccessDenied,
        "CORS preflight rejected by bucket rules",
      ));
    };
    let (allow_origin, emit_creds) = cors_allow_origin_and_creds(ctx, rule, origin);
    let mut resp = Response::new(StatusCode::OK)
      .header("access-control-allow-origin", allow_origin)
      .header(
        "access-control-allow-methods",
        rule.allowed_methods.join(", "),
      )
      .header(
        "vary",
        "Origin, Access-Control-Request-Method, Access-Control-Request-Headers",
      );
    if emit_creds {
      resp = resp.header("access-control-allow-credentials", "true");
    }
    if !req_headers.is_empty() {
      resp = resp.header("access-control-allow-headers", req_headers.join(", "));
    } else if !rule.allowed_headers.is_empty() {
      let allow_hdrs = if rule.allowed_headers.iter().any(|h| h == "*") {
        String::from("*")
      } else {
        rule.allowed_headers.join(", ")
      };
      resp = resp.header("access-control-allow-headers", allow_hdrs);
    }
    if !rule.expose_headers.is_empty() {
      resp = resp.header(
        "access-control-expose-headers",
        rule.expose_headers.join(", "),
      );
    }
    if let Some(max_age) = rule.max_age_seconds {
      resp = resp.header("access-control-max-age", max_age.to_string());
    }
    Ok(resp)
  }

  /// Appends matching CORS response headers when `Origin` is present on a non-preflight response.
  pub(crate) async fn apply_cors_for_response<G>(
    &self,
    ctx: &Ctx<G>,
    base_domain: Option<&str>,
    hint: CorsRespHint,
    resp: Response,
  ) -> Response {
    let Some(origin) = ctx.header("origin").filter(|o| !o.is_empty()) else {
      return resp;
    };
    let (tenant_id, bucket) = match hint {
      CorsRespHint::Suppress => return resp,
      CorsRespHint::Resolved(tid, b) => (tid, b),
      CorsRespHint::TenantOnly(tid) => {
        let Ok(route) = parse_s3_route(ctx.header("host"), ctx.head().path(), base_domain) else {
          return resp;
        };
        let Some(b) = route.target.bucket else {
          return resp;
        };
        (tid, b)
      }
      CorsRespHint::Unauthenticated => {
        let Ok(route) = parse_s3_route(ctx.header("host"), ctx.head().path(), base_domain) else {
          return resp;
        };
        let Some(b) = route.target.bucket else {
          return resp;
        };
        let Ok(explicit) = self
          .resolve_explicit_cors_tenant(ctx, route.tenant_slug.as_deref())
          .await
        else {
          return resp;
        };
        let ak_tid = extract_sigv4_ak_tenant(ctx);
        let tid = match (explicit, ak_tid) {
          (Some(e), Some(a)) if e != a => return resp,
          (Some(e), _) => e,
          (None, Some(a)) => a,
          (None, None) => TenantId::ROOT,
        };
        (tid, b)
      }
    };
    let Ok(Some(cors)) = self.load_bucket_cors_by_name(tenant_id, &bucket).await else {
      return resp;
    };
    let method_str = match ctx.method() {
      Method::Other => ctx.method_str(),
      m => m.as_str(),
    };
    let Some(rule) = match_cors_rule(&cors, origin, method_str, &[]) else {
      return resp;
    };
    let (allow_origin, emit_creds) = cors_allow_origin_and_creds(ctx, rule, origin);
    let mut out = resp
      .header("access-control-allow-origin", allow_origin)
      .header("vary", "Origin");
    if emit_creds {
      out = out.header("access-control-allow-credentials", "true");
    }
    if !rule.expose_headers.is_empty() {
      out = out.header(
        "access-control-expose-headers",
        rule.expose_headers.join(", "),
      );
    }
    out
  }

  async fn load_bucket_cors_by_name(
    &self,
    tenant_id: TenantId,
    bucket: &str,
  ) -> S3Result<Option<CorsConfig>> {
    let Some(res) = self
      .plane
      .resource_by_name(tenant_id, DEFAULT_BUCKET_NS, EngineId::S3.get(), bucket)
      .await?
    else {
      return Ok(None);
    };
    self
      .load_bucket_cfg::<CorsConfig>(res.resource_id, CFG_CORS)
      .await
  }

  pub(crate) async fn resolve_explicit_cors_tenant<G>(
    &self,
    ctx: &Ctx<G>,
    route_slug: Option<&str>,
  ) -> S3Result<Option<TenantId>> {
    let hdr_slug = ctx.header("x-anydb-tenant").filter(|s| !s.is_empty());
    let slug = match (hdr_slug, route_slug) {
      (Some(h), Some(v)) if !h.eq_ignore_ascii_case(v) => {
        return Err(S3Error::new(
          S3ErrCode::AccessDenied,
          "x-anydb-tenant conflicts with virtual host tenant",
        ));
      }
      (Some(s), _) | (None, Some(s)) => s,
      (None, None) => return Ok(None),
    };
    let Some(tid) = self.plane.resolve_tenant_name(slug).await? else {
      return Err(S3Error::new(
        S3ErrCode::AccessDenied,
        "unknown tenant in CORS routing",
      ));
    };
    Ok(Some(tid))
  }

  async fn resolve_cors_route_unique(&self, bucket: &str) -> S3Result<Option<TenantId>> {
    let (mut start, end) = cors_route_bucket_range(bucket);
    let mut matched_tid: Option<TenantId> = None;
    while start < end {
      let pairs = self
        .plane
        .store()
        .scan(
          &KeyRange::forward(start, end.clone(), CORS_ROUTE_SCAN_PAGE),
          None,
          None,
        )
        .await?;
      if pairs.is_empty() {
        break;
      }
      let page_len = pairs.len();
      let mut last_key = Vec::new();
      for pair in pairs {
        last_key = pair.key;
        let Some(tid_raw) = decode_cors_route_tenant(&last_key) else {
          continue;
        };
        let Some(tid) = TenantId::new(tid_raw) else {
          continue;
        };
        let Ok(rid_arr) = <[u8; 8]>::try_from(pair.val.as_slice()) else {
          continue;
        };
        let expected_rid = u64::from_be_bytes(rid_arr);
        if let Some(res) = self
          .plane
          .resource_by_name(tid, DEFAULT_BUCKET_NS, EngineId::S3.get(), bucket)
          .await?
          && res.resource_id == expected_rid
          && self
            .load_bucket_cfg::<CorsConfig>(res.resource_id, CFG_CORS)
            .await?
            .is_some()
        {
          if matched_tid.is_some() {
            return Ok(None);
          }
          matched_tid = Some(tid);
        }
      }
      if page_len < CORS_ROUTE_SCAN_PAGE {
        break;
      }
      last_key.push(0);
      start = last_key;
    }
    if matched_tid.is_some() {
      return Ok(matched_tid);
    }
    if self
      .plane
      .resource_by_name(
        TenantId::ROOT,
        DEFAULT_BUCKET_NS,
        EngineId::S3.get(),
        bucket,
      )
      .await?
      .is_some()
    {
      return Ok(Some(TenantId::ROOT));
    }
    Ok(None)
  }
}

fn extract_sigv4_ak_tenant<G>(ctx: &Ctx<G>) -> Option<TenantId> {
  let auth = ctx.header("authorization")?;
  let cred_pos = auth.find("Credential=")?;
  let rest = &auth[cred_pos + "Credential=".len()..];
  let ak = rest.split('/').next()?.trim();
  decode_s3_access_key(ak)?.tenant_id()
}

fn is_credentialed_request<G>(ctx: &Ctx<G>) -> bool {
  ctx.header("authorization").is_some()
    || ctx.header("cookie").is_some()
    || ctx.header("x-amz-security-token").is_some()
}

fn match_cors_rule<'a>(
  cfg: &'a CorsConfig,
  origin: &str,
  method: &str,
  req_headers: &[&str],
) -> Option<&'a CorsRule> {
  cfg.rules.iter().find(|rule| {
    let origin_ok = rule
      .allowed_origins
      .iter()
      .any(|pat| pat == "*" || origin_pattern_match(pat, origin));
    let method_ok = rule
      .allowed_methods
      .iter()
      .any(|m| m.eq_ignore_ascii_case(method));
    let headers_ok = req_headers.iter().all(|req_h| {
      rule
        .allowed_headers
        .iter()
        .any(|pat| matches_allowed_header(pat, req_h))
    });
    origin_ok && method_ok && headers_ok
  })
}

fn match_single_star(
  pattern: &str,
  value: &str,
  ignore_ascii_case: bool,
  allow_empty_match: bool,
  forbidden_bytes: &[u8],
) -> bool {
  let Some((prefix, suffix)) = pattern.split_once('*') else {
    return if ignore_ascii_case {
      pattern.eq_ignore_ascii_case(value)
    } else {
      pattern == value
    };
  };
  if suffix.contains('*') || value.len() < prefix.len() + suffix.len() {
    return false;
  }
  let bytes = value.as_bytes();
  let prefix_ok = if ignore_ascii_case {
    bytes[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
  } else {
    bytes[..prefix.len()] == *prefix.as_bytes()
  };
  let suffix_ok = if ignore_ascii_case {
    bytes[bytes.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
  } else {
    bytes[bytes.len() - suffix.len()..] == *suffix.as_bytes()
  };
  if !prefix_ok || !suffix_ok {
    return false;
  }
  let mid = &bytes[prefix.len()..bytes.len() - suffix.len()];
  if !allow_empty_match && mid.is_empty() {
    return false;
  }
  if !forbidden_bytes.is_empty() && mid.iter().any(|b| forbidden_bytes.contains(b)) {
    return false;
  }
  true
}

fn matches_allowed_header(pattern: &str, name: &str) -> bool {
  match_single_star(pattern, name, true, true, b"")
}

fn origin_pattern_match(pattern: &str, origin: &str) -> bool {
  is_valid_origin(origin) && match_single_star(pattern, origin, true, false, b"/?#@\\:")
}

fn cors_allow_origin_and_creds<G>(ctx: &Ctx<G>, rule: &CorsRule, origin: &str) -> (String, bool) {
  let matched_explicit = rule
    .allowed_origins
    .iter()
    .any(|pat| pat != "*" && origin_pattern_match(pat, origin));
  if matched_explicit {
    (origin.to_owned(), is_credentialed_request(ctx))
  } else {
    (String::from("*"), false)
  }
}
