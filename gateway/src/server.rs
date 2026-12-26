//! Per-core `!Send` asynchronous S3 HTTP/1.1 gateway built on `hio::srv`.

use core::{cell::Cell, net::SocketAddr, time::Duration};
use std::rc::Rc;

use anydb_net::Shutdown;
use anydb_spi_kv::{CdcSource, KvStore};
use anydb_spi_obj::{ObjStore, ObjStreamStore};
use hio::{
  current_net_core,
  signal::ShutdownFlag,
  spawn_local,
  srv::{Ctx, Layer, Method, Response, Router, Server, Service, SrvCfg, StatusCode},
  tcp::TcpListener,
  time::sleep,
};
use hio_trait::IoResult;

pub use crate::checksum::SseKeyProvider;
use crate::{
  auth::{QueryParams, parse_s3_route},
  bucket_cors::CorsRespHint,
  error::{S3ErrCode, S3Error, S3Result},
  meta::{DEFAULT_STREAM_RANGE_WINDOW_BYTE, S3Store},
  multipart::PartTarget,
  post_object::{PostObjectReq, parse_single_multipart_content_type},
  sigv4::authenticate_sigv4_stream,
  usage_quota::{
    NoopQuotaLease, NoopUsageSink, S3QuotaLeaseSpi, S3QuotaLedger, S3UsageAccumulator, S3UsageSink,
  },
};

const DEFAULT_MAX_S3_BODY_LEN: usize = if usize::BITS >= 64 {
  5 * 1024 * 1024 * 1024
} else {
  usize::MAX
};
const MAX_CTRL_BODY_LEN: usize = 16 * 1024 * 1024;

const BUCKET_SUBRESOURCES: &str = "notification,uploads,delete,location,cors,tagging,policy,policyStatus,publicAccessBlock,versioning,versions,lifecycle,encryption,object-lock,quota,usage";
const BUCKET_LIST_PARAMS: &str = "list-type,prefix,delimiter,max-keys,continuation-token,start-after,marker,encoding-type,fetch-owner,key-marker,version-id-marker,max-uploads,upload-id-marker";
const OBJECT_PARAMS: &str = "versionId,uploadId,partNumber,uploads,tagging,retention,legal-hold,attributes,max-parts,part-number-marker,encoding-type,response-content-type,response-content-language,response-expires,response-cache-control,response-content-disposition,response-content-encoding";

fn is_passthrough_param(key: &str) -> bool {
  key == "x-id"
    || key
      .as_bytes()
      .get(..6)
      .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"x-amz-"))
}

fn validate_query_params(method: Method, has_key: bool, query: &QueryParams) -> S3Result<()> {
  for (k, _) in query.decoded_pairs() {
    if is_passthrough_param(k) {
      continue;
    }
    let allowed = if has_key {
      OBJECT_PARAMS.split(',').any(|p| p == k)
    } else {
      BUCKET_SUBRESOURCES.split(',').any(|p| p == k)
        || (method == Method::Get && BUCKET_LIST_PARAMS.split(',').any(|p| p == k))
    };
    if !allowed {
      return Err(S3Error::new(
        S3ErrCode::NotImplemented,
        format!("unsupported S3 subresource or parameter: {k}"),
      ));
    }
  }
  Ok(())
}

/// Tuning configuration for the per-core S3 HTTP/1.1 gateway.
#[derive(Debug, Clone)]
pub struct S3GatewayCfg {
  /// Optional base domain enabling virtual-hosted-style `<bucket>.<base_domain>` routing.
  pub base_domain: Option<String>,
  /// Maximum accepted HTTP request head size in bytes.
  pub max_head_len: usize,
  /// Maximum accepted single-request body size in bytes.
  pub max_body_len: usize,
  /// Total deadline for receiving one complete HTTP request head.
  pub head_timeout: Duration,
  /// Total deadline for receiving one HTTP request body.
  pub body_timeout: Duration,
  /// Per-read idle timeout protecting keep-alive connections from slow clients.
  pub read_timeout: Option<Duration>,
  /// Graceful drain window on shutdown.
  pub drain_timeout: Duration,
  /// Allowed SigV4 clock skew in seconds (`None` disables skew enforcement).
  pub max_skew_secs: Option<u64>,
  /// Window size in bytes for multi-window streaming `Range` reads.
  pub stream_range_window_bytes: u64,
  /// Logical worker core id partitioning `x-amz-request-id` across cores.
  pub core_id: u16,
  /// Interval for background `sweep_pending_cleanups` runs (`None` disables background sweeps).
  ///
  /// In multi-core deployments only the designated coordinator core should set `Some(interval)`;
  /// non-coordinator worker cores should set `None` to avoid redundant full-range scans.
  pub cleanup_sweep_interval: Option<Duration>,
  /// Optional key wrapper configuration enabling `SSE-S3` (`AES256`) and `SSE-KMS` (`aws:kms`).
  /// When `None`, `ANYDB_SSE_S3_MASTER_KEY` is inspected; if unset, `AES256`/`aws:kms` fail closed.
  pub sse_key_provider: Option<SseKeyProvider>,
}

impl Default for S3GatewayCfg {
  fn default() -> Self {
    Self {
      base_domain: None,
      max_head_len: 16 * 1024,
      max_body_len: DEFAULT_MAX_S3_BODY_LEN,
      head_timeout: Duration::from_secs(10),
      body_timeout: Duration::from_secs(60),
      read_timeout: Some(Duration::from_secs(30)),
      drain_timeout: Duration::from_secs(10),
      max_skew_secs: Some(900),
      stream_range_window_bytes: DEFAULT_STREAM_RANGE_WINDOW_BYTE,
      core_id: 0,
      cleanup_sweep_interval: Some(Duration::from_secs(30)),
      sse_key_provider: None,
    }
  }
}

/// Per-core `!Send` S3 protocol dispatcher.
pub struct S3Gateway<B, O, S = NoopUsageSink, L = NoopQuotaLease> {
  store: Rc<S3Store<B, O, S, L>>,
  cfg: S3GatewayCfg,
  req_seq: Cell<u64>,
}

/// Optional usage and quota lease hooks passed to [`bind_s3_gateway_with_hooks`].
pub struct S3GatewayHooks<S, L> {
  /// Per-core incremental usage accumulator.
  pub usage: Rc<S3UsageAccumulator<S>>,
  /// Per-core hard quota and credit lease ledger.
  pub quota: Rc<S3QuotaLedger<L>>,
}

impl<B: KvStore + CdcSource + Clone + 'static, O: ObjStore + ObjStreamStore + Clone + 'static>
  S3Gateway<B, O, NoopUsageSink, NoopQuotaLease>
{
  /// Creates an S3 gateway backed by `kv` and `obj`.
  pub fn new(kv: B, obj: O, cfg: S3GatewayCfg) -> S3Result<Self> {
    Self::new_with_hooks(
      kv,
      obj,
      cfg,
      S3GatewayHooks {
        usage: Rc::new(S3UsageAccumulator::default()),
        quota: Rc::new(S3QuotaLedger::default()),
      },
    )
  }
}

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Gateway<B, O, S, L>
{
  /// Creates an S3 gateway with custom static-dispatched usage and quota hooks.
  pub fn new_with_hooks(
    kv: B,
    obj: O,
    cfg: S3GatewayCfg,
    hooks: S3GatewayHooks<S, L>,
  ) -> S3Result<Self> {
    let provider = match &cfg.sse_key_provider {
      Some(p) => p.clone(),
      None => SseKeyProvider::from_env()?,
    };
    let store = Rc::new(S3Store::new_with_hooks(kv, obj, hooks.usage, hooks.quota)?);
    store.set_stream_range_window_bytes(cfg.stream_range_window_bytes);
    store.set_sse_provider(provider);
    Ok(Self {
      store,
      cfg,
      req_seq: Cell::new(0),
    })
  }

  /// Borrows the underlying [`S3Store`].
  #[must_use]
  pub fn store(&self) -> &S3Store<B, O, S, L> {
    &self.store
  }

  /// Dispatches one HTTP/1.1 request and returns an S3 response or XML error.
  pub async fn dispatch(&self, ctx: &Ctx<Self>) -> Response {
    let seq = self.req_seq.get().wrapping_add(1).max(1);
    self.req_seq.set(seq);
    let req_id = format!("req-{:04x}-{seq:016x}", self.cfg.core_id);
    let mut cors_hint = CorsRespHint::Unauthenticated;
    let resp = match self.dispatch_inner(ctx, seq, &mut cors_hint).await {
      Ok(resp) => resp.header("x-amz-request-id", req_id),
      Err(err) => err.into_response(ctx.method(), ctx.head().path(), &req_id),
    };
    if ctx.method() != Method::Options && ctx.header("origin").is_some_and(|o| !o.is_empty()) {
      return self
        .store
        .apply_cors_for_response(ctx, self.cfg.base_domain.as_deref(), cors_hint, resp)
        .await;
    }
    resp
  }

  async fn dispatch_inner(
    &self,
    ctx: &Ctx<Self>,
    trace_id: u64,
    cors_hint: &mut CorsRespHint,
  ) -> S3Result<Response> {
    if ctx.method() == Method::Options {
      return self
        .store
        .handle_cors_preflight(ctx, self.cfg.base_domain.as_deref())
        .await;
    }

    let query = QueryParams::parse(ctx.query())?;
    if ctx.method() == Method::Post
      && !query.has("delete")
      && ctx.header("authorization").is_none()
      && !query.has("x-amz-algorithm")
      && let Some(ct) = parse_single_multipart_content_type(ctx)?
    {
      let route = parse_s3_route(
        ctx.header("host"),
        ctx.head().path(),
        self.cfg.base_domain.as_deref(),
      )?;
      if let (Some(bucket), None) = (route.target.bucket.as_deref(), route.target.key.as_deref()) {
        validate_query_params(Method::Post, false, &query)?;
        let explicit_tid = match self
          .store
          .resolve_explicit_cors_tenant(ctx, route.tenant_slug.as_deref())
          .await
        {
          Ok(tid) => tid,
          Err(err) => {
            *cors_hint = CorsRespHint::Suppress;
            return Err(err);
          }
        };
        return self
          .store
          .post_object_form(
            ctx,
            PostObjectReq {
              content_type: &ct,
              bucket,
              explicit_tid,
              base_domain: self.cfg.base_domain.as_deref(),
              max_skew_secs: self.cfg.max_skew_secs,
              trace_id,
            },
            cors_hint,
          )
          .await;
      }
    }

    let (session, payload_stream) = authenticate_sigv4_stream(
      ctx,
      &query,
      self.store.plane(),
      self.cfg.max_skew_secs,
      trace_id,
    )
    .await?;
    let route = parse_s3_route(
      ctx.header("host"),
      ctx.head().path(),
      self.cfg.base_domain.as_deref(),
    )?;
    let explicit_tid = match self
      .store
      .resolve_explicit_cors_tenant(ctx, route.tenant_slug.as_deref())
      .await
    {
      Ok(tid) => tid,
      Err(err) => {
        *cors_hint = CorsRespHint::Suppress;
        return Err(err);
      }
    };
    if let Some(tid) = explicit_tid
      && tid != session.tenant_id
    {
      *cors_hint = CorsRespHint::Suppress;
      return Err(S3Error::new(
        S3ErrCode::AccessDenied,
        "virtual host tenant does not match credentials",
      ));
    }
    let target = route.target;

    if let Some(b) = target.bucket.as_deref() {
      *cors_hint = CorsRespHint::Resolved(session.tenant_id, b.to_owned());
      validate_query_params(ctx.method(), target.key.is_some(), &query)?;
    } else {
      *cors_hint = CorsRespHint::TenantOnly(session.tenant_id);
    }

    let is_streaming_upload = matches!(
      (
        ctx.method(),
        target.bucket.as_deref(),
        target.key.as_deref(),
      ),
      (Method::Put, Some(_), Some(_))
        if !query.has("tagging")
          && !query.has("retention")
          && !query.has("legal-hold")
          && ctx.header("x-amz-copy-source").is_none()
    );
    let (mut payload_opt, ctrl_body) = if is_streaming_upload {
      (Some(payload_stream), Vec::new())
    } else {
      (
        None,
        payload_stream.collect_bounded(MAX_CTRL_BODY_LEN).await?,
      )
    };
    let body_slice = ctrl_body.as_slice();

    match (
      ctx.method(),
      target.bucket.as_deref(),
      target.key.as_deref(),
    ) {
      (Method::Get, None, None) => self.store.list_buckets(&session).await,
      (Method::Head, None, None) => Ok(Response::new(StatusCode::OK)),
      (_, None, _) => Err(S3Error::new(
        S3ErrCode::MethodNotAllowed,
        "unsupported service-level method",
      )),
      // Bucket-level subresources
      (Method::Get, Some(b), None) if query.has("notification") => {
        self.store.get_notification(&session, b).await
      }
      (Method::Put, Some(b), None) if query.has("notification") => {
        self.store.put_notification(&session, b, body_slice).await
      }
      (Method::Get, Some(b), None) if query.has("location") => {
        self.store.get_bucket_location(&session, b).await
      }
      (Method::Get, Some(b), None) if query.has("cors") => {
        self.store.get_bucket_cors(&session, b).await
      }
      (Method::Put, Some(b), None) if query.has("cors") => {
        self.store.put_bucket_cors(&session, b, body_slice).await
      }
      (Method::Delete, Some(b), None) if query.has("cors") => {
        self.store.delete_bucket_cors(&session, b).await
      }
      (Method::Get, Some(b), None) if query.has("tagging") => {
        self.store.get_bucket_tagging(&session, b).await
      }
      (Method::Put, Some(b), None) if query.has("tagging") => {
        self.store.put_bucket_tagging(&session, b, body_slice).await
      }
      (Method::Delete, Some(b), None) if query.has("tagging") => {
        self.store.delete_bucket_tagging(&session, b).await
      }
      (Method::Get, Some(b), None) if query.has("policy") => {
        self.store.get_bucket_policy(&session, b).await
      }
      (Method::Put, Some(b), None) if query.has("policy") => {
        self.store.put_bucket_policy(&session, b, body_slice).await
      }
      (Method::Delete, Some(b), None) if query.has("policy") => {
        self.store.delete_bucket_policy(&session, b).await
      }
      (Method::Get, Some(b), None) if query.has("policyStatus") => {
        self.store.get_bucket_policy_status(&session, b).await
      }
      (Method::Get, Some(b), None) if query.has("publicAccessBlock") => {
        self.store.get_public_access_block(&session, b).await
      }
      (Method::Put, Some(b), None) if query.has("publicAccessBlock") => {
        self
          .store
          .put_public_access_block(&session, b, body_slice)
          .await
      }
      (Method::Delete, Some(b), None) if query.has("publicAccessBlock") => {
        self.store.delete_public_access_block(&session, b).await
      }
      (Method::Get, Some(b), None) if query.has("versioning") => {
        self.store.get_bucket_versioning(&session, b).await
      }
      (Method::Put, Some(b), None) if query.has("versioning") => {
        self
          .store
          .put_bucket_versioning(&session, b, body_slice)
          .await
      }
      (Method::Get, Some(b), None) if query.has("versions") => {
        self.store.list_object_versions(&session, b, &query).await
      }
      (Method::Get, Some(b), None) if query.has("lifecycle") => {
        self.store.get_bucket_lifecycle(&session, b).await
      }
      (Method::Put, Some(b), None) if query.has("lifecycle") => {
        self
          .store
          .put_bucket_lifecycle(&session, b, body_slice)
          .await
      }
      (Method::Delete, Some(b), None) if query.has("lifecycle") => {
        self.store.delete_bucket_lifecycle(&session, b).await
      }
      (Method::Get, Some(b), None) if query.has("encryption") => {
        self.store.get_bucket_encryption(&session, b).await
      }
      (Method::Put, Some(b), None) if query.has("encryption") => {
        self
          .store
          .put_bucket_encryption(&session, b, body_slice)
          .await
      }
      (Method::Delete, Some(b), None) if query.has("encryption") => {
        self.store.delete_bucket_encryption(&session, b).await
      }
      (Method::Get, Some(b), None) if query.has("object-lock") => {
        self.store.get_object_lock(&session, b).await
      }
      (Method::Put, Some(b), None) if query.has("object-lock") => {
        self.store.put_object_lock(&session, b, body_slice).await
      }
      (Method::Get, Some(b), None) if query.has("quota") => {
        self.store.get_bucket_quota(&session, b).await
      }
      (Method::Put, Some(b), None) if query.has("quota") => {
        self.store.put_bucket_quota(&session, b, body_slice).await
      }
      (Method::Delete, Some(b), None) if query.has("quota") => {
        self.store.delete_bucket_quota(&session, b).await
      }
      (Method::Get, Some(b), None) if query.has("usage") => {
        self.store.get_bucket_usage(&session, b).await
      }
      (Method::Get, Some(b), None) if query.has("uploads") => {
        self.store.list_multipart_uploads(&session, b, &query).await
      }
      (Method::Get, Some(b), None) => self.store.list_objects(&session, b, &query).await,
      (Method::Put, Some(b), None) => {
        let lock_enabled = ctx
          .header("x-amz-bucket-object-lock-enabled")
          .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        self.store.create_bucket(&session, b, lock_enabled).await
      }
      (Method::Head, Some(b), None) => self.store.head_bucket(&session, b).await,
      (Method::Delete, Some(b), None) => self.store.delete_bucket(&session, b).await,
      (Method::Post, Some(b), None) if query.has("delete") => {
        self
          .store
          .delete_objects(ctx, &session, b, body_slice)
          .await
      }
      // Object-level subresources & multipart
      (Method::Get, Some(b), Some(k)) if query.has("tagging") => {
        self.store.get_object_tagging(&session, b, k, &query).await
      }
      (Method::Put, Some(b), Some(k)) if query.has("tagging") => {
        self
          .store
          .put_object_tagging(ctx, &session, b, k, &query, body_slice)
          .await
      }
      (Method::Delete, Some(b), Some(k)) if query.has("tagging") => {
        self
          .store
          .delete_object_tagging(&session, b, k, &query)
          .await
      }
      (Method::Get, Some(b), Some(k)) if query.has("retention") => {
        self
          .store
          .get_object_retention(&session, b, k, &query)
          .await
      }
      (Method::Put, Some(b), Some(k)) if query.has("retention") => {
        self
          .store
          .put_object_retention(ctx, &session, b, k, &query, body_slice)
          .await
      }
      (Method::Get, Some(b), Some(k)) if query.has("legal-hold") => {
        self
          .store
          .get_object_legal_hold(&session, b, k, &query)
          .await
      }
      (Method::Put, Some(b), Some(k)) if query.has("legal-hold") => {
        self
          .store
          .put_object_legal_hold(&session, b, k, &query, body_slice)
          .await
      }
      (Method::Get, Some(b), Some(k)) if query.has("attributes") => {
        self
          .store
          .get_object_attributes(&session, b, k, &query)
          .await
      }
      (Method::Post, Some(b), Some(k)) if query.has("uploads") => {
        self
          .store
          .create_multipart_upload(ctx, &session, b, k)
          .await
      }
      (Method::Post, Some(b), Some(k)) if let Some(upload_id) = query.get("uploadId") => {
        self
          .store
          .complete_multipart_upload(&session, b, k, upload_id, body_slice)
          .await
      }
      (Method::Put, Some(b), Some(k)) if let Some(upload_id) = query.get("uploadId") => {
        let part_raw = query.get("partNumber").ok_or_else(|| {
          S3Error::new(
            S3ErrCode::InvalidArgument,
            "missing partNumber query parameter",
          )
        })?;
        let part_num = part_raw.parse::<u32>().map_err(|_| {
          S3Error::new(
            S3ErrCode::InvalidArgument,
            "invalid partNumber query parameter",
          )
        })?;
        let target_part = PartTarget {
          bucket: b,
          key: k,
          part_number: part_num,
          upload_id,
        };
        if let Some(copy_src) = ctx.header("x-amz-copy-source") {
          self
            .store
            .upload_part_copy(ctx, &session, target_part, copy_src)
            .await
        } else {
          let stream = payload_opt.take().ok_or_else(|| {
            S3Error::new(S3ErrCode::InternalError, "missing streaming upload body")
          })?;
          self
            .store
            .upload_part_stream(ctx, &session, target_part, stream)
            .await
        }
      }
      (Method::Get, Some(b), Some(k)) if let Some(upload_id) = query.get("uploadId") => {
        self
          .store
          .list_parts(&session, b, k, upload_id, &query)
          .await
      }
      (Method::Delete, Some(b), Some(k)) if let Some(upload_id) = query.get("uploadId") => {
        self
          .store
          .abort_multipart_upload(&session, b, k, upload_id)
          .await
      }
      (Method::Put, Some(b), Some(k)) if let Some(copy_src) = ctx.header("x-amz-copy-source") => {
        self.store.copy_object(ctx, &session, b, k, copy_src).await
      }
      (Method::Put, Some(b), Some(k)) => {
        let stream = payload_opt
          .take()
          .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "missing streaming upload body"))?;
        self
          .store
          .put_object_stream(ctx, &session, b, k, stream)
          .await
      }
      (Method::Get, Some(b), Some(k)) => {
        self
          .store
          .get_or_head_object(ctx, &session, b, k, &query, false)
          .await
      }
      (Method::Head, Some(b), Some(k)) => {
        self
          .store
          .get_or_head_object(ctx, &session, b, k, &query, true)
          .await
      }
      (Method::Delete, Some(b), Some(k)) => {
        self.store.delete_object(ctx, &session, b, k, &query).await
      }
      _ => Err(S3Error::new(
        S3ErrCode::MethodNotAllowed,
        "unsupported S3 request method or subresource",
      )),
    }
  }
}

struct S3Layer;

struct S3Service<C> {
  _inner: C,
}

impl<C> Layer<C> for S3Layer {
  type Service = S3Service<C>;

  fn wrap(&self, inner: C) -> Self::Service {
    S3Service { _inner: inner }
  }
}

impl<B, O, S, L, C> Service<S3Gateway<B, O, S, L>> for S3Service<C>
where
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
  C: Service<S3Gateway<B, O, S, L>>,
{
  async fn call(&self, ctx: Ctx<S3Gateway<B, O, S, L>>) -> Response {
    ctx.state().dispatch(&ctx).await
  }
}

/// Bound S3 HTTP/1.1 listener ready to drive its accept loop.
pub struct BoundS3Server<B, O, S = NoopUsageSink, L = NoopQuotaLease> {
  server: Server,
  gateway: S3Gateway<B, O, S, L>,
  flag: ShutdownFlag,
  stop: Shutdown,
}

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> BoundS3Server<B, O, S, L>
{
  /// Returns the bound socket address (useful when binding port `0`).
  pub fn local_addr(&self) -> IoResult<SocketAddr> {
    self.server.local_addr()
  }

  /// Borrows the underlying [`S3Store`] (for wiring usage/quota queries or explicit flush).
  #[must_use]
  pub fn store(&self) -> &S3Store<B, O, S, L> {
    self.gateway.store()
  }

  /// Returns a clone of the underlying HTTP server shutdown latch.
  #[must_use]
  pub fn shutdown_flag(&self) -> ShutdownFlag {
    self.flag.clone()
  }

  /// Serves incoming S3 HTTP/1.1 connections until `stop` or the server shutdown latch triggers.
  pub async fn serve(self) -> IoResult<()> {
    let flag_bridge = self.flag.clone();
    let flag_sweep = self.flag;
    let sweep_stop = Shutdown::new();
    let task_stop = sweep_stop.clone();
    let bridge_stop = sweep_stop.clone();
    let stop_sweep = self.stop.clone();
    let stop = self.stop;
    let bridge_task = spawn_local(async move {
      if matches!(
        hio::select(stop.wait(), bridge_stop.wait()).await,
        hio::Either::Left(())
      ) {
        flag_bridge.set();
        bridge_stop.trigger();
      }
    });
    let sweep_task = self.gateway.cfg.cleanup_sweep_interval.map(|interval| {
      let sweep_store = Rc::clone(&self.gateway.store);
      let step = interval.max(Duration::from_millis(1));
      spawn_local(async move {
        let should_stop = || task_stop.hit() || stop_sweep.hit() || flag_sweep.hit();
        loop {
          if should_stop()
            || matches!(
              hio::select(task_stop.wait(), sleep(step)).await,
              hio::Either::Left(())
            )
          {
            break;
          }
          if let Err(err) = sweep_store
            .sweep_pending_cleanups_with_stop(None, &should_stop)
            .await
          {
            log::warn!("s3 background cleanup sweep failed: {err}");
          }
        }
      })
    });
    let router = Router::with_state(self.gateway).layer(S3Layer);
    let res = self.server.serve(router).await;
    sweep_stop.trigger();
    if let Err(err) = bridge_task.await {
      log::warn!("s3 shutdown bridge task failed: {err}");
    }
    if let Some(task) = sweep_task
      && let Err(err) = task.await
    {
      log::warn!("s3 background cleanup sweep task failed: {err}");
    }
    res
  }
}

/// Synchronously binds the S3 HTTP/1.1 gateway on `addr` inside the active `hio` runtime.
pub fn bind_s3_gateway<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
>(
  addr: SocketAddr,
  kv: B,
  obj: O,
  cfg: S3GatewayCfg,
  stop: Shutdown,
) -> S3Result<BoundS3Server<B, O, NoopUsageSink, NoopQuotaLease>> {
  bind_s3_gateway_with_hooks(
    addr,
    kv,
    obj,
    cfg,
    stop,
    S3GatewayHooks {
      usage: Rc::new(S3UsageAccumulator::default()),
      quota: Rc::new(S3QuotaLedger::default()),
    },
  )
}

/// Synchronously binds the S3 HTTP/1.1 gateway with explicit static usage and quota hooks.
pub fn bind_s3_gateway_with_hooks<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
>(
  addr: SocketAddr,
  kv: B,
  obj: O,
  cfg: S3GatewayCfg,
  stop: Shutdown,
  hooks: S3GatewayHooks<S, L>,
) -> S3Result<BoundS3Server<B, O, S, L>> {
  let gateway = S3Gateway::new_with_hooks(kv, obj, cfg.clone(), hooks)?;
  let srv_cfg = SrvCfg::new()
    .with_max_head_len(cfg.max_head_len)
    .with_max_body_len(cfg.max_body_len)
    .with_stream_body(true)
    .with_head_timeout(cfg.head_timeout)
    .with_body_timeout(cfg.body_timeout)
    .with_read_timeout(cfg.read_timeout)
    .with_drain_timeout(cfg.drain_timeout);
  let flag = ShutdownFlag::new();
  let listener = TcpListener::bind_reused(current_net_core(), addr)
    .map_err(|err| S3Error::new(S3ErrCode::InternalError, err.to_string()))?;
  let server = Server::with_listener(listener)
    .cfg(srv_cfg)
    .with_shutdown_flag(flag.clone());
  Ok(BoundS3Server {
    server,
    gateway,
    flag,
    stop,
  })
}

/// Binds and serves the S3 HTTP/1.1 gateway on `addr` until `stop` triggers.
pub async fn serve_s3<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
>(
  addr: SocketAddr,
  kv: B,
  obj: O,
  cfg: S3GatewayCfg,
  stop: Shutdown,
) -> S3Result<()> {
  let bound = bind_s3_gateway(addr, kv, obj, cfg, stop)?;
  bound
    .serve()
    .await
    .map_err(|err| S3Error::new(S3ErrCode::InternalError, err.to_string()))
}
