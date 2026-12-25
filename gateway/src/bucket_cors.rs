//! Bucket CORS configuration HTTP endpoints, preflight, and response header matching.

use anydb_obj_s3::key::{OBJ_PREFIX, OBJ_UPPER};
use anydb_rel_sys::{GlobalRouteRow, GlobalRouteRowKey};
use anydb_spi_kv::{CdcSource, KeyRange, KvStore, KvTxn};
use anydb_spi_obj::{ObjStore, ObjStreamStore};
use anydb_spi_rel::{RelRow, RelStaticTable, RelTxn};
use anydb_spi_tenant::AuthSession;
use anydb_spi_type::{DatabaseId, EngineId, SchemaId, TenantId};
use hio::srv::{Ctx, Method, Response, StatusCode};
use ordkey::{KeyCursor, KeyEncoder, prefix_end};

use crate::{
  auth::{CAP_S3_ADMIN, CAP_S3_READ, parse_s3_route},
  bucket_cfg::{CFG_CORS, CorsConfig, CorsRule},
  error::{S3ErrCode, S3Error, S3Result},
  meta::{DEFAULT_BUCKET_NS, S3Store, bucket_cfg_key, push_unique_fence},
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
  xml_config::{parse_cors_xml, render_cors_xml},
};

const OBJ_CORS_ROUTE: u8 = 0x39;

fn cors_route_key(bucket: &str, tenant_id: u64) -> Vec<u8> {
  KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_CORS_ROUTE])
    .bytes(bucket.as_bytes())
    .u64(tenant_id)
    .finish()
}

fn cors_route_bucket_range(bucket: &str) -> (Vec<u8>, Vec<u8>) {
  let start = KeyEncoder::from_sink(vec![OBJ_PREFIX, OBJ_CORS_ROUTE])
    .bytes(bucket.as_bytes())
    .finish();
  let end = prefix_end(&start).unwrap_or_else(|| vec![OBJ_UPPER]);
  (start, end)
}

fn decode_cors_route_tenant(raw: &[u8]) -> Option<u64> {
  if raw.len() < 2 || raw[0] != OBJ_PREFIX || raw[1] != OBJ_CORS_ROUTE {
    return None;
  }
  let mut cur = KeyCursor::new(&raw[2..]);
  let _ = cur.bytes().ok()?;
  let tid = cur.u64().ok()?;
  cur.finish().ok()?;
  Some(tid)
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
    let route_key = cors_route_key(bucket, res.tenant_id);
    let mut txn = kv.begin(None).await?;
    let mut fence_li = Vec::new();
    push_unique_fence(kv, &mut fence_li, &cfg_key)?;
    push_unique_fence(kv, &mut fence_li, &route_key)?;
    txn.put(cfg_key, icode::encode(&cfg))?;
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
    let route_key = cors_route_key(bucket, res.tenant_id);
    let mut txn = kv.begin(None).await?;
    let mut fence_li = Vec::new();
    push_unique_fence(kv, &mut fence_li, &cfg_key)?;
    push_unique_fence(kv, &mut fence_li, &route_key)?;
    txn.delete(cfg_key)?;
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
    let Some(tenant_id) = self
      .resolve_cors_tenant(ctx, route.tenant_slug.as_deref(), &bucket)
      .await?
    else {
      return Err(S3Error::new(
        S3ErrCode::AccessDenied,
        "CORS preflight requires resolvable bucket tenant",
      ));
    };
    let Some(cors) = self.load_bucket_cors_by_name(tenant_id, &bucket).await? else {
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
    let credentialed = is_credentialed_request(ctx);
    let mut resp = Response::new(StatusCode::OK)
      .header(
        "access-control-allow-origin",
        allow_origin_val(rule, origin, credentialed),
      )
      .header(
        "access-control-allow-methods",
        rule.allowed_methods.join(", "),
      )
      .header(
        "vary",
        "Origin, Access-Control-Request-Method, Access-Control-Request-Headers",
      );
    if credentialed {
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
    hint: Option<(TenantId, String)>,
    resp: Response,
  ) -> Response {
    let Some(origin) = ctx.header("origin").filter(|o| !o.is_empty()) else {
      return resp;
    };
    let (tenant_id, bucket) = if let Some(pair) = hint {
      pair
    } else {
      let Ok(route) = parse_s3_route(ctx.header("host"), ctx.head().path(), base_domain) else {
        return resp;
      };
      let Some(b) = route.target.bucket else {
        return resp;
      };
      let Ok(Some(tid)) = self
        .resolve_cors_tenant(ctx, route.tenant_slug.as_deref(), &b)
        .await
      else {
        return resp;
      };
      (tid, b)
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
    let credentialed = is_credentialed_request(ctx);
    let mut out = resp
      .header(
        "access-control-allow-origin",
        allow_origin_val(rule, origin, credentialed),
      )
      .header("vary", "Origin");
    if credentialed {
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

  async fn resolve_cors_tenant<G>(
    &self,
    ctx: &Ctx<G>,
    route_slug: Option<&str>,
    bucket: &str,
  ) -> S3Result<Option<TenantId>> {
    if let Some(slug) = ctx.header("x-anydb-tenant").filter(|s| !s.is_empty()) {
      return Ok(self.plane.resolve_tenant_name(slug).await?);
    }
    if let Some(slug) = route_slug {
      return Ok(self.plane.resolve_tenant_name(slug).await?);
    }
    let rtxn = self
      .plane
      .rel()
      .begin(
        TenantId::ROOT,
        DatabaseId::new(0),
        SchemaId::new(0),
        GlobalRouteRow::TABLE,
      )
      .await?;
    let route = GlobalRouteRow::get(
      &rtxn,
      &GlobalRouteRowKey {
        route_key: format!("s3bkt:{bucket}"),
      },
    )
    .await?;
    rtxn.rollback().await?;
    if let Some(tid) = route.and_then(|r| TenantId::new(r.tenant_id)) {
      return Ok(Some(tid));
    }
    let (start, end) = cors_route_bucket_range(bucket);
    let pairs = self
      .plane
      .store()
      .scan(&KeyRange::forward(start, end, 16), None, None)
      .await?;
    let mut matched_tid: Option<TenantId> = None;
    for pair in pairs {
      let Some(tid_raw) = decode_cors_route_tenant(&pair.key) else {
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
      {
        if matched_tid.is_some() {
          return Ok(None);
        }
        matched_tid = Some(tid);
      }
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

fn is_credentialed_request<G>(ctx: &Ctx<G>) -> bool {
  ctx.header("authorization").is_some()
    || ctx.header("cookie").is_some()
    || ctx.header("x-amz-security-token").is_some()
    || ctx
      .header("access-control-request-credentials")
      .is_some_and(|v| v.eq_ignore_ascii_case("true"))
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
        .any(|pat| matches_allowed_header(pat, req_h))
    });
    origin_ok && method_ok && headers_ok
  })
}

fn matches_allowed_header(pattern: &str, name: &str) -> bool {
  let Some((prefix, suffix)) = pattern.split_once('*') else {
    return pattern.eq_ignore_ascii_case(name);
  };
  !suffix.contains('*')
    && name.len() >= prefix.len() + suffix.len()
    && name.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
    && name.as_bytes()[name.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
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

fn allow_origin_val(rule: &CorsRule, origin: &str, credentialed: bool) -> String {
  if !credentialed && rule.allowed_origins.iter().any(|o| o == "*") {
    String::from("*")
  } else {
    origin.to_owned()
  }
}
