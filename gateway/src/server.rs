//! Per-core `!Send` asynchronous S3 HTTP/1.1 gateway built on `hio::srv`.

use core::{
  cell::Cell,
  net::SocketAddr,
  time::Duration,
};
use std::rc::Rc;

use anydb_net::Shutdown;
use anydb_spi_kv::{CdcSource, KvStore};
use anydb_spi_obj::{ObjStore, ObjStreamStore};
use anydb_tenant::TenantPlane;
use hio::{
  signal::ShutdownFlag,
  spawn_local,
  srv::{Ctx, Layer, Method, Response, Router, Server, Service, SrvCfg, StatusCode},
};
use hio_trait::IoResult;

use crate::{
  auth::{QueryParams, parse_s3_target},
  error::{S3ErrCode, S3Error, S3Result},
  meta::S3Store,
  sigv4::authenticate_sigv4,
};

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
}

impl Default for S3GatewayCfg {
  fn default() -> Self {
    Self {
      base_domain: None,
      max_head_len: 16 * 1024,
      max_body_len: 64 * 1024 * 1024,
      head_timeout: Duration::from_secs(10),
      body_timeout: Duration::from_secs(60),
      read_timeout: Some(Duration::from_secs(30)),
      drain_timeout: Duration::from_secs(10),
      max_skew_secs: Some(900),
    }
  }
}

/// Per-core `!Send` S3 protocol dispatcher.
pub struct S3Gateway<B, O> {
  store: Rc<S3Store<B, O>>,
  cfg: S3GatewayCfg,
  req_seq: Cell<u64>,
}

impl<B: KvStore + CdcSource + Clone + 'static, O: ObjStore + ObjStreamStore + Clone + 'static>
  S3Gateway<B, O>
{
  /// Creates an S3 gateway backed by `kv` and `obj`.
  pub fn new(kv: B, obj: O, cfg: S3GatewayCfg) -> S3Result<Self> {
    let store = Rc::new(S3Store::new(kv, obj)?);
    Ok(Self {
      store,
      cfg,
      req_seq: Cell::new(0),
    })
  }

  /// Borrows the underlying [`S3Store`].
  #[must_use]
  pub fn store(&self) -> &S3Store<B, O> {
    &self.store
  }

  /// Borrows the underlying [`TenantPlane`].
  #[must_use]
  pub fn plane(&self) -> &TenantPlane<B> {
    self.store.plane()
  }

  /// Dispatches one HTTP/1.1 request and returns an S3 response or XML error.
  pub async fn dispatch(&self, ctx: &Ctx<Self>) -> Response {
    let seq = self.req_seq.get().wrapping_add(1).max(1);
    self.req_seq.set(seq);
    let req_id = format!("req-{seq:016x}");
    match self.dispatch_inner(ctx, seq).await {
      Ok(resp) => resp.header("x-amz-request-id", req_id),
      Err(err) => err.into_response(ctx.method(), ctx.head().path(), &req_id),
    }
  }

  async fn dispatch_inner(&self, ctx: &Ctx<Self>, trace_id: u64) -> S3Result<Response> {
    let query = QueryParams::parse(ctx.query())?;
    let session = authenticate_sigv4(
      ctx,
      &query,
      self.store.plane(),
      self.cfg.max_skew_secs,
      trace_id,
    )
    .await?;
    let target = parse_s3_target(
      ctx.header("host"),
      ctx.head().path(),
      self.cfg.base_domain.as_deref(),
    )?;

    match (ctx.method(), target.bucket.as_deref(), target.key.as_deref()) {
      (Method::Get, None, None) => self.store.list_buckets(&session).await,
      (Method::Head, None, None) => Ok(Response::new(StatusCode::OK)),
      (_, None, _) => Err(S3Error::new(
        S3ErrCode::MethodNotAllowed,
        "unsupported service-level method",
      )),
      (Method::Get, Some(b), None) if query.has("notification") => {
        self.store.get_notification(&session, b).await
      }
      (Method::Put, Some(b), None) if query.has("notification") => {
        self.store.put_notification(&session, b, ctx.body()).await
      }
      (Method::Get, Some(b), None) if query.has("uploads") => {
        self.store.list_multipart_uploads(&session, b, &query).await
      }
      (Method::Get, Some(b), None) => self.store.list_objects(&session, b, &query).await,
      (Method::Put, Some(b), None) => self.store.create_bucket(&session, b).await,
      (Method::Head, Some(b), None) => self.store.head_bucket(&session, b).await,
      (Method::Delete, Some(b), None) => self.store.delete_bucket(&session, b).await,
      (Method::Post, Some(b), None) if query.has("delete") => {
        self.store.delete_objects(&session, b, ctx.body()).await
      }
      (Method::Post, Some(b), Some(k)) if query.has("uploads") => {
        self.store.create_multipart_upload(ctx, &session, b, k).await
      }
      (Method::Post, Some(b), Some(k)) if query.get("uploadId").is_some() => {
        let upload_id = query.get("uploadId").unwrap_or_default();
        self
          .store
          .complete_multipart_upload(&session, b, k, upload_id, ctx.body())
          .await
      }
      (Method::Put, Some(b), Some(k)) if query.get("uploadId").is_some() => {
        let upload_id = query.get("uploadId").unwrap_or_default();
        let part_raw = query.get("partNumber").ok_or_else(|| {
          S3Error::new(S3ErrCode::InvalidArgument, "missing partNumber query parameter")
        })?;
        let part_num = part_raw.parse::<u32>().map_err(|_| {
          S3Error::new(S3ErrCode::InvalidArgument, "invalid partNumber query parameter")
        })?;
        self
          .store
          .upload_part(ctx, &session, b, k, part_num, upload_id)
          .await
      }
      (Method::Get, Some(b), Some(k)) if query.get("uploadId").is_some() => {
        let upload_id = query.get("uploadId").unwrap_or_default();
        self.store.list_parts(&session, b, k, upload_id, &query).await
      }
      (Method::Delete, Some(b), Some(k)) if query.get("uploadId").is_some() => {
        let upload_id = query.get("uploadId").unwrap_or_default();
        self
          .store
          .abort_multipart_upload(&session, b, k, upload_id)
          .await
      }
      (Method::Put, Some(b), Some(k)) if ctx.header("x-amz-copy-source").is_some() => {
        let copy_src = ctx.header("x-amz-copy-source").unwrap_or_default();
        self.store.copy_object(ctx, &session, b, k, copy_src).await
      }
      (Method::Put, Some(b), Some(k)) => self.store.put_object(ctx, &session, b, k).await,
      (Method::Get, Some(b), Some(k)) => {
        self.store.get_or_head_object(ctx, &session, b, k, false).await
      }
      (Method::Head, Some(b), Some(k)) => {
        self.store.get_or_head_object(ctx, &session, b, k, true).await
      }
      (Method::Delete, Some(b), Some(k)) => self.store.delete_object(&session, b, k).await,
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

impl<B, O, C> Service<S3Gateway<B, O>> for S3Service<C>
where
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  C: Service<S3Gateway<B, O>>,
{
  async fn call(&self, ctx: Ctx<S3Gateway<B, O>>) -> Response {
    ctx.state().dispatch(&ctx).await
  }
}

/// Bound S3 HTTP/1.1 listener ready to drive its accept loop.
pub struct BoundS3Server<B, O> {
  server: Server,
  gateway: S3Gateway<B, O>,
  flag: ShutdownFlag,
  stop: Shutdown,
}

impl<B: KvStore + CdcSource + Clone + 'static, O: ObjStore + ObjStreamStore + Clone + 'static>
  BoundS3Server<B, O>
{
  /// Returns the bound socket address (useful when binding port `0`).
  pub fn local_addr(&self) -> IoResult<SocketAddr> {
    self.server.local_addr()
  }

  /// Serves incoming S3 HTTP/1.1 connections until `stop` triggers.
  pub async fn serve(self) -> IoResult<()> {
    let flag_bridge = self.flag;
    let stop = self.stop;
    spawn_local(async move {
      stop.wait().await;
      flag_bridge.set();
    })
    .detach();
    let router = Router::with_state(self.gateway).layer(S3Layer);
    self.server.serve(router).await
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
) -> S3Result<BoundS3Server<B, O>> {
  let gateway = S3Gateway::new(kv, obj, cfg.clone())?;
  let srv_cfg = SrvCfg::new()
    .with_max_head_len(cfg.max_head_len)
    .with_max_body_len(cfg.max_body_len)
    .with_head_timeout(cfg.head_timeout)
    .with_body_timeout(cfg.body_timeout)
    .with_read_timeout(cfg.read_timeout)
    .with_drain_timeout(cfg.drain_timeout);
  let flag = ShutdownFlag::new();
  let server = Server::bind(addr)
    .map_err(|err| S3Error::new(S3ErrCode::InternalError, err.to_string()))?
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
