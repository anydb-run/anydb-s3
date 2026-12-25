//! E2E tests for S11 batch usage folding, cold-bucket zero-overhead, zero-oversell concurrent
//! hard quota, split-bucket lease crash recovery, and incarnation delete/recreate isolation.

use core::{
  cell::{Cell, RefCell},
  str::from_utf8,
  time::Duration,
};
use std::{net::SocketAddr, rc::Rc};

use anydb_base::{MetaUsageDelta, RawUsageDelta};
use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_rel_sys::USAGE_SUBJECT_DB;
use anydb_s3_gateway::{
  BoundS3Server, QuotaLeaseGrant, QuotaScopeKey, S3GatewayCfg, S3QuotaLeaseSpi,
  S3UsageAccumulator, S3UsageBucketKey, S3UsageCounters, S3UsageFlushEntry, S3UsageSink,
  SigV4SignReq, bind_s3_gateway, provision_s3_credential, sign_sigv4_headers,
};
use anydb_spi_tenant::{AuthSession, CapMask, TriggerCtx};
use anydb_spi_type::{EngineId, EngineMask, PrincipalId, TenantId};
use anydb_tenant::TenantPlane;
use hio::{buf::LocalBuf, current_net_core, spawn_local, tcp::TcpStream, time::sleep};
use hio_trait::{AsyncReadRent, AsyncWriteRent};

struct HttpResp {
  status: u16,
  body: Vec<u8>,
}

impl HttpResp {
  fn body_str(&self) -> &str {
    from_utf8(&self.body).expect("utf8")
  }
}

fn xml_tag(xml: &str, tag: &str) -> Option<String> {
  let open = format!("<{tag}>");
  let close = format!("</{tag}>");
  let s = xml.find(&open)? + open.len();
  let e = xml[s..].find(&close)? + s;
  Some(xml[s..e].to_owned())
}

async fn send_signed(
  addr: SocketAddr,
  host: &str,
  method: &str,
  target: &str,
  creds: (&str, &[u8]),
  body: &[u8],
) -> HttpResp {
  let (path, raw_query) = target.split_once('?').unwrap_or((target, ""));
  let (auth, amz_date, payload_hash) = sign_sigv4_headers(&SigV4SignReq {
    method,
    host,
    path,
    raw_query,
    access_key: creds.0,
    secret: creds.1,
    region: "us-east-1",
    body,
  })
  .expect("sign");
  let head = format!(
    "{method} {target} HTTP/1.1\r\nHost: {host}\r\nAuthorization: {auth}\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: {payload_hash}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
    body.len()
  );
  let mut wire = head.into_bytes();
  wire.extend_from_slice(body);

  let mut stream = TcpStream::connect(current_net_core(), addr)
    .await
    .expect("connect");
  let mut off = 0usize;
  while off < wire.len() {
    let chunk = LocalBuf::from_vec(wire[off..].to_vec());
    let (res, _) = stream.write(chunk).await;
    let n = res.expect("write");
    assert!(n > 0);
    off += n;
  }

  let mut raw = Vec::new();
  let resp = loop {
    let (res, buf) = stream.read(vec![0u8; 64 * 1024]).await;
    let n = res.expect("read");
    assert!(n > 0, "unexpected EOF");
    raw.extend_from_slice(&buf[..n]);
    if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
      let head_str = from_utf8(&raw[..hdr_end]).expect("utf8 head");
      let mut lines = head_str.split("\r\n");
      let status = lines
        .next()
        .expect("status")
        .split_whitespace()
        .nth(1)
        .expect("code")
        .parse::<u16>()
        .expect("u16");
      let mut content_len = None;
      for line in lines {
        if let Some((k, v)) = line.split_once(':')
          && k.trim().eq_ignore_ascii_case("content-length")
        {
          content_len = v.trim().parse::<usize>().ok();
        }
      }
      let body_start = hdr_end + 4;
      if method == "HEAD" || status == 204 || status == 304 {
        break HttpResp { status, body: Vec::new() };
      }
      let cl = content_len.unwrap_or(0);
      while raw.len() < body_start + cl {
        let (r, b) = stream.read(vec![0u8; 64 * 1024]).await;
        let m = r.expect("read body");
        assert!(m > 0);
        raw.extend_from_slice(&b[..m]);
      }
      break HttpResp {
        status,
        body: raw[body_start..body_start + cl].to_vec(),
      };
    }
  };
  let _ = stream.close().await;
  resp
}

struct RecordingUsageSink {
  batches: RefCell<Vec<Vec<S3UsageFlushEntry>>>,
}

impl RecordingUsageSink {
  fn new() -> Self {
    Self {
      batches: RefCell::new(Vec::new()),
    }
  }
}

impl S3UsageSink for RecordingUsageSink {
  fn flush_batch(&self, entries: &[S3UsageFlushEntry]) {
    self.batches.borrow_mut().push(entries.to_vec());
  }
}

struct ActiveGrant {
  grant_id: u64,
  granted_bytes: u64,
  expires_at_ms: u64,
}

struct SharedLeaseCoordinator {
  max_bytes: u64,
  chunk_bytes: u64,
  ttl_ms: u64,
  used_bytes: Cell<u64>,
  next_epoch: Cell<u64>,
  next_grant_id: Cell<u64>,
  active_leases: RefCell<Vec<ActiveGrant>>,
}

impl SharedLeaseCoordinator {
  fn new(max_bytes: u64, chunk_bytes: u64, ttl_ms: u64) -> Self {
    Self {
      max_bytes,
      chunk_bytes,
      ttl_ms,
      used_bytes: Cell::new(0),
      next_epoch: Cell::new(1),
      next_grant_id: Cell::new(1),
      active_leases: RefCell::new(Vec::new()),
    }
  }

  fn reclaim_expired(&self, now_ms: u64) {
    self.active_leases.borrow_mut().retain(|g| now_ms < g.expires_at_ms);
  }

  fn outstanding_leased(&self) -> u64 {
    self.active_leases.borrow().iter().map(|g| g.granted_bytes).sum()
  }
}

struct NodeLeaseClient {
  coord: Rc<SharedLeaseCoordinator>,
  clock_ms: Rc<Cell<u64>>,
  held_grants: RefCell<Vec<(u64, u64)>>,
}

impl S3QuotaLeaseSpi for NodeLeaseClient {
  fn acquire_lease(
    &self,
    _key: QuotaScopeKey,
    need_bytes: u64,
    _need_objs: u64,
    _now_ms: u64,
  ) -> anydb_s3_gateway::S3Result<Option<QuotaLeaseGrant>> {
    let now = self.clock_ms.get();
    self.coord.reclaim_expired(now);
    let in_flight_leased = self.coord.outstanding_leased();
    let avail = self
      .coord
      .max_bytes
      .saturating_sub(self.coord.used_bytes.get().saturating_add(in_flight_leased));
    if avail < need_bytes {
      return Ok(None);
    }
    let slice = need_bytes.max(self.coord.chunk_bytes).min(avail);
    let epoch = self.coord.next_epoch.get();
    self.coord.next_epoch.set(epoch + 1);
    let gid = self.coord.next_grant_id.get();
    self.coord.next_grant_id.set(gid + 1);
    let expires_at_ms = now.saturating_add(self.coord.ttl_ms);
    self.coord.active_leases.borrow_mut().push(ActiveGrant {
      grant_id: gid,
      granted_bytes: slice,
      expires_at_ms,
    });
    self.held_grants.borrow_mut().push((gid, slice));
    Ok(Some(QuotaLeaseGrant {
      granted_bytes: slice,
      granted_objs: 100,
      lease_epoch: epoch,
      expires_at_ms,
    }))
  }

  fn release_lease(&self, _key: QuotaScopeKey, unused_bytes: u64, _unused_objs: u64, _epoch: u64) {
    let mut rem = unused_bytes;
    let mut held = self.held_grants.borrow_mut();
    let mut active = self.coord.active_leases.borrow_mut();
    for (gid, gbytes) in held.iter_mut() {
      if rem == 0 {
        break;
      }
      let take = rem.min(*gbytes);
      *gbytes -= take;
      rem -= take;
      if let Some(a) = active.iter_mut().find(|x| x.grant_id == *gid) {
        a.granted_bytes = a.granted_bytes.saturating_sub(take);
      }
    }
    active.retain(|a| a.granted_bytes > 0);
  }
}

fn setup_plane() -> (
  MemKvStore,
  MemObjStore,
  TenantPlane<MemKvStore>,
) {
  let kv = MemKvStore::new();
  let obj = MemObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  (kv, obj, plane)
}

async fn init_tenant_and_creds(
  plane: &TenantPlane<MemKvStore>,
  name: &str,
) -> (TenantId, String, Vec<u8>) {
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let meta = plane
    .create_tenant(TenantId::ROOT, TenantId::ROOT, name, Some(name))
    .await
    .expect("tenant");
  let tid = TenantId::new(meta.tenant_id).expect("tid");
  let admin = AuthSession {
    tenant_id: tid,
    principal_id: PrincipalId::new(1).expect("p1"),
    engine_id: EngineId::S3,
    cap_mask: CapMask::ALL,
    trigger_ctx: TriggerCtx::new(0),
    is_system: false,
  };
  let p = plane
    .create_principal(&admin, "owner", CapMask::ALL)
    .await
    .expect("principal");
  let sk = b"test-secret-s11-usage-quota".to_vec();
  let (ak, _) = provision_s3_credential(plane, &admin, p.principal_id, &sk)
    .await
    .expect("cred");
  (tid, ak, sk)
}

fn spawn_gateway(
  kv: MemKvStore,
  obj: MemObjStore,
) -> (SocketAddr, Shutdown, BoundS3Server<MemKvStore, MemObjStore>) {
  let stop = Shutdown::new();
  let cfg = S3GatewayCfg {
    max_skew_secs: None,
    ..S3GatewayCfg::default()
  };
  let bound = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr"),
    kv,
    obj,
    cfg,
    stop.clone(),
  )
  .expect("bind");
  let addr = bound.local_addr().expect("local_addr");
  (addr, stop, bound)
}

#[hio::test]
async fn cold_buckets_zero_ram_and_hot_overwrite_batch_folding() {
  let (kv, obj, plane) = setup_plane();
  let (tid, ak, sk) = init_tenant_and_creds(&plane, "s11fold").await;
  let (addr, stop, bound) = spawn_gateway(kv, obj);
  let sink = Rc::new(RecordingUsageSink::new());
  bound.store().set_usage_sink(sink.clone());
  let usage_ref = Rc::clone(bound.store().usage());
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });

  let host = addr.to_string();
  let creds = (ak.as_str(), sk.as_slice());

  // Provision 40 cold buckets without writes: pending usage entries & flushed batches remain 0.
  for i in 0..40 {
    assert_eq!(
      send_signed(addr, &host, "PUT", &format!("/cold-{i:03}"), creds, b"").await.status,
      200
    );
  }
  assert_eq!(usage_ref.pending_len(), 0);
  assert_eq!(usage_ref.flushed_batches(), 0);

  // Overwrite 1 hot key 80 times over HTTP + 1 read + 1 copy, then flush as 1 folded row.
  assert_eq!(send_signed(addr, &host, "PUT", "/hot-bkt", creds, b"").await.status, 200);
  let mut total_ingress = 0u64;
  for i in 0..80usize {
    let body = format!("payload-iter-{i:04}-data");
    total_ingress += body.len() as u64;
    assert_eq!(
      send_signed(addr, &host, "PUT", "/hot-bkt/hot.txt", creds, body.as_bytes()).await.status,
      200
    );
  }
  let final_len = b"payload-iter-0079-data".len() as i64;
  assert_eq!(usage_ref.pending_len(), 1);
  assert_eq!(usage_ref.flushed_batches(), 0);

  let flushed = usage_ref.flush();
  assert_eq!(flushed, 1);
  assert_eq!(usage_ref.pending_len(), 0);
  {
    let batches = sink.batches.borrow();
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].len(), 1);
    let row = batches[0][0].to_usage_delta_row();
    assert_eq!(row.tenant_id, tid.get());
    assert_eq!(row.subject_kind, USAGE_SUBJECT_DB);
    assert_eq!(row.engine_id, EngineId::S3.get());
    assert_eq!(row.byte_cnt, final_len);
    assert_eq!(row.obj_cnt, 1);
    assert_eq!(row.req_cnt, 80);
    assert_eq!(row.in_byte, total_ingress);
  }

  // Verify 100,000 consecutive overwrites fold into 1 flush row via S3UsageAccumulator SPI.
  let sink2 = Rc::new(RecordingUsageSink::new());
  let acc = S3UsageAccumulator::new(sink2.clone());
  let key = S3UsageBucketKey {
    tenant_id: tid,
    bucket_id: 777,
    incarnation: 3,
    hour_ts: 1_700_000_000_000,
  };
  for i in 0..100_000u64 {
    let delta_bytes = if i == 0 { 128 } else { 0 };
    let delta_objs = if i == 0 { 1 } else { 0 };
    acc.record(
      key,
      S3UsageCounters {
        raw: RawUsageDelta::new(0, 1, delta_bytes).with_io_byte(0, 128),
        meta: MetaUsageDelta::new(0, 0, 0, delta_objs),
      },
    );
  }
  assert_eq!(acc.folded_ops(), 100_000);
  assert_eq!(acc.pending_len(), 1);
  assert_eq!(acc.flushed_batches(), 0);
  assert_eq!(acc.flush(), 1);
  assert_eq!(sink2.batches.borrow()[0][0].to_usage_delta_row().byte_cnt, 128);
  assert_eq!(sink2.batches.borrow()[0][0].to_usage_delta_row().obj_cnt, 1);
  assert_eq!(sink2.batches.borrow()[0][0].to_usage_delta_row().req_cnt, 100_000);

  stop.trigger();
  let _ = srv.await;
  sleep(Duration::from_millis(10)).await;
}

#[hio::test]
async fn hard_quota_concurrent_race_zero_oversell_and_tenant_gate() {
  let (kv, obj, plane) = setup_plane();
  let (tid, ak, sk) = init_tenant_and_creds(&plane, "s11race").await;
  let (addr, stop, bound) = spawn_gateway(kv, obj);
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });

  let host = addr.to_string();
  let creds = (ak.as_str(), sk.as_slice());
  assert_eq!(send_signed(addr, &host, "PUT", "/quota-bkt", creds, b"").await.status, 200);

  // Set hard quota: MaxLogicalBytes = 1000, MaxObjectCount = 4.
  let q_xml = b"<QuotaConfiguration><MaxLogicalBytes>1000</MaxLogicalBytes><MaxObjectCount>4</MaxObjectCount></QuotaConfiguration>";
  assert_eq!(send_signed(addr, &host, "PUT", "/quota-bkt?quota", creds, q_xml).await.status, 200);
  let q_get = send_signed(addr, &host, "GET", "/quota-bkt?quota", creds, b"").await;
  assert_eq!(q_get.status, 200);
  assert!(q_get.body_str().contains("<MaxLogicalBytes>1000</MaxLogicalBytes>"));

  // Seed 1 object of 250 bytes -> remaining capacity = 750 bytes / 3 objects.
  assert_eq!(send_signed(addr, &host, "PUT", "/quota-bkt/seed.bin", creds, &[0x11u8; 250]).await.status, 200);

  // Race 8 concurrent 250-byte PUTs: strictly 3 may succeed, remaining 5 MUST fail 507 QuotaExceeded.
  let mut tasks = Vec::new();
  for i in 0..8usize {
    let h = host.clone();
    let ak_c = ak.clone();
    let sk_c = sk.clone();
    tasks.push(spawn_local(async move {
      let body = vec![0x22u8; 250];
      send_signed(
        addr,
        &h,
        "PUT",
        &format!("/quota-bkt/race-{i}.bin"),
        (&ak_c, &sk_c),
        &body,
      )
      .await
    }));
  }
  let mut ok_cnt = 0usize;
  let mut quota_err_cnt = 0usize;
  for t in tasks {
    let r = t.await.expect("task");
    if r.status == 200 {
      ok_cnt += 1;
    } else if r.status == 507 {
      assert!(r.body_str().contains("<Code>QuotaExceeded</Code>"));
      quota_err_cnt += 1;
    } else {
      panic!("unexpected status {} body={}", r.status, r.body_str());
    }
  }
  assert_eq!(ok_cnt, 3);
  assert_eq!(quota_err_cnt, 5);

  let usage = send_signed(addr, &host, "GET", "/quota-bkt?usage", creds, b"").await;
  assert_eq!(usage.status, 200);
  assert_eq!(xml_tag(usage.body_str(), "LogicalBytes").as_deref(), Some("1000"));
  assert_eq!(xml_tag(usage.body_str(), "ObjectCount").as_deref(), Some("4"));

  // Shrinking overwrite at 1000/1000 capacity still succeeds (250 -> 100 frees 150 bytes).
  assert_eq!(send_signed(addr, &host, "PUT", "/quota-bkt/seed.bin", creds, &[0x33u8; 100]).await.status, 200);
  assert_eq!(
    xml_tag(send_signed(addr, &host, "GET", "/quota-bkt?usage", creds, b"").await.body_str(), "LogicalBytes").as_deref(),
    Some("850")
  );
  // Deleting one object frees count & bytes.
  assert_eq!(send_signed(addr, &host, "DELETE", "/quota-bkt/seed.bin", creds, b"").await.status, 204);
  assert_eq!(send_signed(addr, &host, "PUT", "/quota-bkt/after-del.bin", creds, &[0x44u8; 200]).await.status, 200);

  // TenantGate.quota_exceeded rejects PUT with 507 and TenantPlane blocks bucket access until cleared.
  plane
    .mutate_tenant(TenantId::ROOT, tid, |m| {
      m.quota_exceeded = true;
    })
    .await
    .expect("mutate");
  assert_eq!(send_signed(addr, &host, "PUT", "/quota-bkt/blocked.bin", creds, b"x").await.status, 507);
  assert_eq!(send_signed(addr, &host, "GET", "/quota-bkt/after-del.bin", creds, b"").await.status, 403);
  plane
    .mutate_tenant(TenantId::ROOT, tid, |m| {
      m.quota_exceeded = false;
    })
    .await
    .expect("unmutate");
  assert_eq!(send_signed(addr, &host, "GET", "/quota-bkt/after-del.bin", creds, b"").await.status, 200);
  assert_eq!(send_signed(addr, &host, "DELETE", "/quota-bkt/after-del.bin", creds, b"").await.status, 204);

  stop.trigger();
  let _ = srv.await;
  sleep(Duration::from_millis(10)).await;
}

#[hio::test]
async fn distributed_credit_lease_expiry_and_bucket_incarnation_isolation() {
  let (kv, obj, plane) = setup_plane();
  let (_tid, ak, sk) = init_tenant_and_creds(&plane, "s11lease").await;
  let creds = (ak.as_str(), sk.as_slice());

  let coord = Rc::new(SharedLeaseCoordinator::new(500, 200, 1_000));
  let clock = Rc::new(Cell::new(10_000u64));

  // Node A & Node B share KV/Obj + coordinator lease pool.
  let (addr_a, stop_a, bound_a) = spawn_gateway(kv.clone(), obj.clone());
  let client_a = Rc::new(NodeLeaseClient {
    coord: Rc::clone(&coord),
    clock_ms: Rc::clone(&clock),
    held_grants: RefCell::new(Vec::new()),
  });
  bound_a.store().set_quota_lease_spi(Some(client_a));
  let srv_a = spawn_local(async move {
    let _ = bound_a.serve().await;
  });

  let (addr_b, stop_b, bound_b) = spawn_gateway(kv, obj);
  let client_b = Rc::new(NodeLeaseClient {
    coord: Rc::clone(&coord),
    clock_ms: Rc::clone(&clock),
    held_grants: RefCell::new(Vec::new()),
  });
  bound_b.store().set_quota_lease_spi(Some(client_b));
  let srv_b = spawn_local(async move {
    let _ = bound_b.serve().await;
  });

  let host_a = addr_a.to_string();
  let host_b = addr_b.to_string();
  assert_eq!(send_signed(addr_a, &host_a, "PUT", "/split-bkt", creds, b"").await.status, 200);
  let q_xml = b"<QuotaConfiguration><MaxLogicalBytes>500</MaxLogicalBytes><MaxObjectCount>20</MaxObjectCount></QuotaConfiguration>";
  assert_eq!(send_signed(addr_a, &host_a, "PUT", "/split-bkt?quota", creds, q_xml).await.status, 200);

  // Node A leases 200 bytes and writes 120 bytes (80 bytes unused on Node A).
  assert_eq!(send_signed(addr_a, &host_a, "PUT", "/split-bkt/a1.bin", creds, &[0x55u8; 120]).await.status, 200);
  coord.used_bytes.set(coord.used_bytes.get() + 120);

  // Simulate Node A crash (stop A without graceful release) + clock advances past 1s lease TTL.
  stop_a.trigger();
  let _ = srv_a.await;
  clock.set(12_000);

  // Node B must reclaim Node A's expired 80-byte unused slice and write up to all remaining 380 bytes!
  assert_eq!(send_signed(addr_b, &host_b, "PUT", "/split-bkt/b1.bin", creds, &[0x66u8; 380]).await.status, 200);
  // Attempting +1 more byte exceeds global 500-byte cap (no oversell).
  assert_eq!(send_signed(addr_b, &host_b, "PUT", "/split-bkt/b2.bin", creds, b"z").await.status, 507);

  // Delete + recreate same bucket name: incarnation isolates quota and usage accounting!
  let inc1 = xml_tag(
    send_signed(addr_b, &host_b, "GET", "/split-bkt?usage", creds, b"").await.body_str(),
    "Incarnation",
  )
  .expect("inc1");
  assert_eq!(send_signed(addr_b, &host_b, "DELETE", "/split-bkt/a1.bin", creds, b"").await.status, 204);
  assert_eq!(send_signed(addr_b, &host_b, "DELETE", "/split-bkt/b1.bin", creds, b"").await.status, 204);
  assert_eq!(send_signed(addr_b, &host_b, "DELETE", "/split-bkt", creds, b"").await.status, 204);

  // Recreate bucket with same name `split-bkt`.
  assert_eq!(send_signed(addr_b, &host_b, "PUT", "/split-bkt", creds, b"").await.status, 200);
  let q_recreated = send_signed(addr_b, &host_b, "GET", "/split-bkt?quota", creds, b"").await;
  let u_recreated = send_signed(addr_b, &host_b, "GET", "/split-bkt?usage", creds, b"").await;
  let inc2 = xml_tag(u_recreated.body_str(), "Incarnation").expect("inc2");
  assert_ne!(inc1, inc2);
  assert_eq!(xml_tag(q_recreated.body_str(), "MaxLogicalBytes").as_deref(), Some("0"));
  assert_eq!(xml_tag(u_recreated.body_str(), "LogicalBytes").as_deref(), Some("0"));
  assert_eq!(xml_tag(u_recreated.body_str(), "ObjectCount").as_deref(), Some("0"));

  stop_b.trigger();
  let _ = srv_b.await;
  sleep(Duration::from_millis(10)).await;
}
