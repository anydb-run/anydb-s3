//! Bucket CORS configuration HTTP endpoints, preflight, and response header matching.

use anydb_spi_kv::{CdcSource, KvStore};
use anydb_spi_obj::{ObjStore, ObjStreamStore};
use anydb_spi_tenant::AuthSession;
use anydb_spi_type::{EngineId, TenantId};
use hio::srv::{Ctx, Method, Response, StatusCode};

use crate::{
  auth::{CAP_S3_ADMIN, CAP_S3_READ, parse_s3_target, strip_host_port},
  bucket_cfg::{CFG_CORS, CorsConfig, CorsRule},
  error::{S3ErrCode, S3Error, S3Result},
  meta::{DEFAULT_BUCKET_NS, S3Store},
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
  xml_config::{parse_cors_xml, render_cors_xml},
};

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
    self
      .save_bucket_cfg(res.resource_id, CFG_CORS, &cfg)
      .await?;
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
    self.delete_bucket_cfg(res.resource_id, CFG_CORS).await?;
    Ok(Response::new(StatusCode::NO_CONTENT))
  }

  /// Evaluates anonymous CORS `OPTIONS` preflight using explicit tenant routing (`x-anydb-tenant` or vhost slug).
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
    let (tenant_id, vhost_bucket) = self.resolve_preflight_tenant(ctx, base_domain).await?;
    let target = parse_s3_target(ctx.header("host"), ctx.head().path(), base_domain)?;
    let Some(bucket) = vhost_bucket.or(target.bucket) else {
      return Err(S3Error::new(
        S3ErrCode::NoSuchBucket,
        "missing bucket in preflight",
      ));
    };
    let Some(res) = self
      .plane
      .resource_by_name(tenant_id, DEFAULT_BUCKET_NS, EngineId::S3.get(), &bucket)
      .await?
    else {
      return Err(S3Error::new(
        S3ErrCode::NoSuchBucket,
        "bucket does not exist",
      ));
    };
    let Some(cors) = self
      .load_bucket_cfg::<CorsConfig>(res.resource_id, CFG_CORS)
      .await?
    else {
      return Err(S3Error::new(
        S3ErrCode::AccessDenied,
        "CORS not configured on bucket",
      ));
    };
    let req_headers: Vec<&str> = ctx
      .header("access-control-request-headers")
      .map(|h| {
        h.split(',')
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .collect()
      })
      .unwrap_or_default();
    let Some(rule) = match_cors_rule(&cors, origin, req_method, &req_headers) else {
      return Err(S3Error::new(
        S3ErrCode::AccessDenied,
        "CORS preflight rejected by bucket rules",
      ));
    };
    let mut resp = Response::new(StatusCode::OK)
      .header(
        "access-control-allow-origin",
        allow_origin_val(rule, origin),
      )
      .header(
        "access-control-allow-methods",
        rule.allowed_methods.join(", "),
      )
      .header(
        "vary",
        "Origin, Access-Control-Request-Method, Access-Control-Request-Headers",
      );
    if !rule.allowed_headers.is_empty() {
      let allow_hdrs = if rule.allowed_headers.iter().any(|h| h == "*") {
        ctx
          .header("access-control-request-headers")
          .map_or_else(|| String::from("*"), str::to_owned)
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

  /// Appends matching CORS response headers when `Origin` is present on an authenticated request.
  pub(crate) async fn apply_cors_for_bucket<G>(
    &self,
    ctx: &Ctx<G>,
    tenant_id: TenantId,
    bucket: &str,
    mut resp: Response,
  ) -> S3Result<Response> {
    let Some(origin) = ctx.header("origin").filter(|o| !o.is_empty()) else {
      return Ok(resp);
    };
    let Some(res) = self
      .plane
      .resource_by_name(tenant_id, DEFAULT_BUCKET_NS, EngineId::S3.get(), bucket)
      .await?
    else {
      return Ok(resp);
    };
    let Some(cors) = self
      .load_bucket_cfg::<CorsConfig>(res.resource_id, CFG_CORS)
      .await?
    else {
      return Ok(resp);
    };
    let method_str = match ctx.method() {
      Method::Other => ctx.method_str(),
      m => m.as_str(),
    };
    if let Some(rule) = match_cors_rule(&cors, origin, method_str, &[]) {
      resp = resp
        .header(
          "access-control-allow-origin",
          allow_origin_val(rule, origin),
        )
        .header("vary", "Origin");
      if !rule.expose_headers.is_empty() {
        resp = resp.header(
          "access-control-expose-headers",
          rule.expose_headers.join(", "),
        );
      }
    }
    Ok(resp)
  }

  async fn resolve_preflight_tenant<G>(
    &self,
    ctx: &Ctx<G>,
    base_domain: Option<&str>,
  ) -> S3Result<(TenantId, Option<String>)> {
    if let Some(slug) = ctx.header("x-anydb-tenant").filter(|s| !s.is_empty())
      && let Some(tid) = self.plane.resolve_tenant_name(slug).await?
    {
      return Ok((tid, None));
    }
    if let Some(host_raw) = ctx.header("host") {
      let host = strip_host_port(host_raw).to_ascii_lowercase();
      let base = base_domain
        .map(|b| b.trim_matches('.').to_ascii_lowercase())
        .unwrap_or_else(|| String::from("localhost"));
      let suffix = format!(".{base}");
      if let Some(prefix) = host.strip_suffix(&suffix)
        && let Some((bucket_part, slug)) = prefix.rsplit_once('.')
        && !bucket_part.is_empty()
        && !slug.is_empty()
        && let Some(tid) = self.plane.resolve_tenant_name(slug).await?
      {
        return Ok((tid, Some(bucket_part.to_owned())));
      }
    }
    Err(S3Error::new(
      S3ErrCode::AccessDenied,
      "CORS preflight requires explicit tenant slug routing",
    ))
  }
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
      .any(|pat| pat == "*" || cors_pattern_match(pat, origin));
    let method_ok = rule
      .allowed_methods
      .iter()
      .any(|m| m.eq_ignore_ascii_case(method));
    let headers_ok = req_headers.iter().all(|req_h| {
      rule
        .allowed_headers
        .iter()
        .any(|pat| pat == "*" || pat.eq_ignore_ascii_case(req_h))
    });
    origin_ok && method_ok && headers_ok
  })
}

fn cors_pattern_match(pat: &str, val: &str) -> bool {
  let Some((prefix, suffix)) = pat.split_once('*') else {
    return pat == val;
  };
  !suffix.contains('*')
    && val.len() >= prefix.len() + suffix.len()
    && val.starts_with(prefix)
    && val.ends_with(suffix)
}

fn allow_origin_val(rule: &CorsRule, origin: &str) -> String {
  if rule.allowed_origins.iter().any(|o| o == "*") {
    String::from("*")
  } else {
    origin.to_owned()
  }
}
