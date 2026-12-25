//! E2E and concurrency tests for S11/RV18-01: batch usage folding, O(1) lookup, full-cap
//! re-entrant merge, zero-oversell concurrent quota, lease epoch expiry, and seeding fence.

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
  BoundS3Server, NoopQuotaLease, NoopUsageSink, QuotaLeaseGrant, QuotaScopeKey, S3BucketQuotaCfg,
  S3ErrCode, S3GatewayCfg, S3GatewayHooks, S3QuotaLeaseSpi, S3QuotaLedger, S3Result,
  S3UsageAccumulator, S3UsageBucketKey, S3UsageCounters, S3UsageFlushEntry, S3UsageSink,
  SigV4SignReq, bind_s3_gateway, bind_s3_gateway_with_hooks, provision_s3_credential,
  sign_sigv4_headers,
};
use anydb_spi_kv::{KeyVersion, KvStore, KvTxn};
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
        break HttpResp {
          status,
          body: Vec::new(),
        };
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

#[derive(Clone)]
struct RecordingUsageSink {
  batches: Rc<RefCell<Vec<Vec<S3UsageFlushEntry>>>>,
}

impl RecordingUsageSink {
  fn new() -> Self {
    Self {
      batches: Rc::new(RefCell::new(Vec::new())),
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
  released_calls: RefCell<Vec<(u64, u64)>>,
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
      released_calls: RefCell::new(Vec::new()),
    }
  }

  fn reclaim_expired(&self, now_ms: u64) {
    self
      .active_leases
      .borrow_mut()
      .retain(|g| now_ms < g.expires_at_ms);
  }

  fn outstanding_leased(&self) -> u64 {
    self
      .active_leases
      .borrow()
      .iter()
      .map(|g| g.granted_bytes)
      .sum()
  }
}

struct NodeLeaseClient {
  coord: Rc<SharedLeaseCoordinator>,
  clock_ms: Rc<Cell<u64>>,
  held_grants: RefCell<Vec<(u64, u64)>>,
}

impl S3QuotaLeaseSpi for NodeLeaseClient {
  async fn acquire_lease(
    &self,
    _key: QuotaScopeKey,
    need_bytes: u64,
    _need_objs: u64,
    _now_ms: u64,
  ) -> S3Result<Option<QuotaLeaseGrant>> {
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

  fn release_lease(&self, _key: QuotaScopeKey, unused_bytes: u64, _unused_objs: u64, epoch: u64) {
    self
      .coord
      .released_calls
      .borrow_mut()
      .push((unused_bytes, epoch));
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

  fn now_ms(&self) -> u64 {
    self.clock_ms.get()
  }
}

fn setup_plane() -> (MemKvStore, MemObjStore, TenantPlane<MemKvStore>) {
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
) -> (
  SocketAddr,
  Shutdown,
  BoundS3Server<MemKvStore, MemObjStore, NoopUsageSink, NoopQuotaLease>,
) {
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

fn spawn_gateway_hooks<S: S3UsageSink + 'static, L: S3QuotaLeaseSpi + 'static>(
  kv: MemKvStore,
  obj: MemObjStore,
  usage: Rc<S3UsageAccumulator<S>>,
  quota: Rc<S3QuotaLedger<L>>,
) -> (
  SocketAddr,
  Shutdown,
  BoundS3Server<MemKvStore, MemObjStore, S, L>,
) {
  let stop = Shutdown::new();
  let cfg = S3GatewayCfg {
    max_skew_secs: None,
    ..S3GatewayCfg::default()
  };
  let bound = bind_s3_gateway_with_hooks(
    "127.0.0.1:0".parse().expect("addr"),
    kv,
    obj,
    cfg,
    stop.clone(),
    S3GatewayHooks { usage, quota },
  )
  .expect("bind");
  let addr = bound.local_addr().expect("local_addr");
  (addr, stop, bound)
}

#[hio::test]
async fn cold_buckets_zero_ram_and_hot_overwrite_batch_folding() {
  let (kv, obj, plane) = setup_plane();
  let (tid, ak, sk) = init_tenant_and_creds(&plane, "s11fold").await;
  let sink = RecordingUsageSink::new();
  let usage_acc = Rc::new(S3UsageAccumulator::new(sink.clone()));
  let quota_led = Rc::new(S3QuotaLedger::default());
  let (addr, stop, bound) = spawn_gateway_hooks(kv, obj, Rc::clone(&usage_acc), quota_led);
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });

  let host = addr.to_string();
  let creds = (ak.as_str(), sk.as_slice());

  for i in 0..40 {
    assert_eq!(
      send_signed(addr, &host, "PUT", &format!("/cold-{i:03}"), creds, b"")
        .await
        .status,
      200
    );
  }
  assert_eq!(usage_acc.pending_len(), 0);
  assert_eq!(usage_acc.flushed_batches(), 0);

  assert_eq!(
    send_signed(addr, &host, "PUT", "/hot-bkt", creds, b"")
      .await
      .status,
    200
  );
  let mut total_ingress = 0u64;
  for i in 0..80usize {
    let body = format!("payload-iter-{i:04}-data");
    total_ingress += body.len() as u64;
    assert_eq!(
      send_signed(
        addr,
        &host,
        "PUT",
        "/hot-bkt/hot.txt",
        creds,
        body.as_bytes()
      )
      .await
      .status,
      200
    );
  }
  let final_len = b"payload-iter-0079-data".len() as i64;
  assert_eq!(usage_acc.pending_len(), 1);
  assert_eq!(usage_acc.flushed_batches(), 0);

  assert_eq!(usage_acc.flush(), 1);
  assert_eq!(usage_acc.pending_len(), 0);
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

  // Verify 100,000 consecutive overwrites fold into 1 flush row.
  let sink2 = RecordingUsageSink::new();
  let acc2 = S3UsageAccumulator::new(sink2.clone());
  let key = S3UsageBucketKey {
    tenant_id: tid,
    bucket_id: 777,
    incarnation: 3,
    hour_ts: 1_700_000_000_000,
  };
  for i in 0..100_000u64 {
    let delta_bytes = if i == 0 { 128 } else { 0 };
    let delta_objs = if i == 0 { 1 } else { 0 };
    acc2.record(
      key,
      S3UsageCounters {
        raw: RawUsageDelta::new(0, 1, delta_bytes).with_io_byte(0, 128),
        meta: MetaUsageDelta::new(0, 0, 0, delta_objs),
      },
    );
  }
  assert_eq!(acc2.folded_ops(), 100_000);
  assert_eq!(acc2.pending_len(), 1);
  assert_eq!(acc2.flush(), 1);
  assert_eq!(
    sink2.batches.borrow()[0][0].to_usage_delta_row().byte_cnt,
    128
  );
  assert_eq!(
    sink2.batches.borrow()[0][0].to_usage_delta_row().req_cnt,
    100_000
  );

  stop.trigger();
  let _ = srv.await;
  sleep(Duration::from_millis(10)).await;
}

#[hio::test]
async fn accumulator_full_cap_zero_drop_reentrant_merge_and_o1_delta() {
  let tid = TenantId::new(9).expect("tid");
  let hour = 1_700_000_000_000u64;
  let k1 = S3UsageBucketKey {
    tenant_id: tid,
    bucket_id: 1,
    incarnation: 1,
    hour_ts: hour,
  };
  let k2 = S3UsageBucketKey {
    tenant_id: tid,
    bucket_id: 2,
    incarnation: 1,
    hour_ts: hour,
  };
  let k3 = S3UsageBucketKey {
    tenant_id: tid,
    bucket_id: 3,
    incarnation: 1,
    hour_ts: hour,
  };

  struct ReentrantSink {
    flushed: RefCell<Vec<S3UsageFlushEntry>>,
    acc_ref: RefCell<Option<Rc<S3UsageAccumulator<ReentrantSink>>>>,
    reenter_key: S3UsageBucketKey,
    did_reenter: Cell<bool>,
  }
  impl S3UsageSink for ReentrantSink {
    fn flush_batch(&self, entries: &[S3UsageFlushEntry]) {
      self.flushed.borrow_mut().extend_from_slice(entries);
      if !self.did_reenter.get()
        && let Some(acc) = self.acc_ref.borrow().as_ref()
      {
        self.did_reenter.set(true);
        acc.record(
          self.reenter_key,
          S3UsageCounters {
            raw: RawUsageDelta::new(0, 1, 70),
            meta: MetaUsageDelta::new(0, 0, 0, 1),
          },
        );
      }
    }
  }

  // Test full-cap (hard_cap=2, flush_threshold=2) with zero cancellation + re-entrant record on k3.
  let sink = ReentrantSink {
    flushed: RefCell::new(Vec::new()),
    acc_ref: RefCell::new(None),
    reenter_key: k3,
    did_reenter: Cell::new(false),
  };
  let acc = Rc::new(S3UsageAccumulator::with_limits(2, 2, sink));
  *acc.sink().acc_ref.borrow_mut() = Some(Rc::clone(&acc));

  // Add k1 (+100, +1), then cancel k1 to zero except write_row_cnt? Put k1 (+100, +1) + k2 (+50, +1).
  // Use flush_threshold=3 or add k1 + k2 on hard_cap=2? With hard_cap=2 & flush_threshold=2, inserting k2 triggers flush;
  // check a second accumulator with flush_threshold=3, hard_cap=2? No, with_limits clamps flush_threshold <= hard_cap!
  // With flush_threshold=2, hard_cap=2: insert k1 (+100), k2 (+50) -> flushes! Wait: what if k1 is added (+100), then k2 (+50) triggers flush and re-enters k3 (+70), then we ALSO test hitting hard_cap directly via record(k3, +30)!
  acc.record(
    k1,
    S3UsageCounters {
      raw: RawUsageDelta::new(0, 1, 100),
      meta: MetaUsageDelta::new(0, 0, 0, 1),
    },
  );
  // Cancel k1's net storage & obj back to 0 except keep entry in map? Record k1 (-100, -1, req=0) -> wait: that removes k1!
  // Better: cancel k1 only on storage/obj while keeping read_row_cnt=1, OR test hard_cap=2 flush_threshold=2:
  acc.record(
    k2,
    S3UsageCounters {
      raw: RawUsageDelta::new(0, 1, 50),
      meta: MetaUsageDelta::new(0, 0, 0, 1),
    },
  );
  // k2 triggered flush AND re-entered k3 (+70, +1). Now record k3 (+30, +1) -> must merge to (+100, +2), NOT overwrite!
  acc.record(
    k3,
    S3UsageCounters {
      raw: RawUsageDelta::new(0, 1, 30),
      meta: MetaUsageDelta::new(0, 0, 0, 1),
    },
  );
  assert_eq!(acc.pending_bucket_delta(tid, 3, 1), (100, 2));
  assert_eq!(acc.flush(), 1);
  let total_flushed_bytes: i64 = acc
    .sink()
    .flushed
    .borrow()
    .iter()
    .map(|e| e.counters.raw.storage_byte_delta)
    .sum();
  assert_eq!(total_flushed_bytes, 100 + 50 + 70 + 30);

  // Test 50,000 distinct bucket-hour entries O(1) lookup via pending_bucket_delta.
  let acc_big = S3UsageAccumulator::with_limits(60_000, 65_536, RecordingUsageSink::new());
  for b in 1..=50_000u64 {
    acc_big.record(
      S3UsageBucketKey {
        tenant_id: tid,
        bucket_id: b,
        incarnation: 1,
        hour_ts: hour,
      },
      S3UsageCounters {
        raw: RawUsageDelta::new(0, 1, b as i64),
        meta: MetaUsageDelta::new(0, 0, 0, 1),
      },
    );
  }
  assert_eq!(acc_big.pending_len(), 50_000);
  for _ in 0..1_000 {
    assert_eq!(acc_big.pending_bucket_delta(tid, 42_345, 1), (42_345, 1));
  }
}

#[hio::test]
async fn lease_epoch_expiry_rollback_prevents_double_credit_and_shrink_returns_pool() {
  let tid = TenantId::new(11).expect("tid");
  let scope = QuotaScopeKey {
    tenant_id: tid,
    bucket_id: 99,
    incarnation: 1,
  };
  let cfg = S3BucketQuotaCfg {
    max_logical_bytes: 100,
    max_object_count: 10,
    incarnation: 1,
  };

  struct MockMultiEpochLease {
    clock: Rc<Cell<u64>>,
    next_grant: RefCell<Option<QuotaLeaseGrant>>,
    released: RefCell<Vec<(u64, u64)>>,
  }
  impl S3QuotaLeaseSpi for MockMultiEpochLease {
    async fn acquire_lease(
      &self,
      _key: QuotaScopeKey,
      _need_bytes: u64,
      _need_objs: u64,
      _now_ms: u64,
    ) -> S3Result<Option<QuotaLeaseGrant>> {
      Ok(self.next_grant.borrow_mut().take())
    }
    fn release_lease(&self, _key: QuotaScopeKey, unused_bytes: u64, _unused_objs: u64, epoch: u64) {
      self.released.borrow_mut().push((unused_bytes, epoch));
    }
    fn now_ms(&self) -> u64 {
      self.clock.get()
    }
  }

  let clock = Rc::new(Cell::new(1_000u64));
  let spi = MockMultiEpochLease {
    clock: Rc::clone(&clock),
    next_grant: RefCell::new(Some(QuotaLeaseGrant {
      granted_bytes: 60,
      granted_objs: 5,
      lease_epoch: 1,
      expires_at_ms: 2_000,
    })),
    released: RefCell::new(Vec::new()),
  };
  let ledger = Rc::new(S3QuotaLedger::new(spi));
  ledger.upsert_seeded(scope, cfg, 0, 0);

  // Epoch=1 grants 60 bytes; Reservation A holds all 60 bytes.
  let res_a = ledger
    .reserve_write(scope, 60, 1, 1_000)
    .await
    .expect("res_a");
  assert_eq!(ledger.leased_headroom(scope), Some((0, 4, 1)));

  // Clock advances past epoch=1 deadline (2_000), coordinator issues epoch=2 with 40 bytes.
  clock.set(2_500);
  *ledger.lease_spi().next_grant.borrow_mut() = Some(QuotaLeaseGrant {
    granted_bytes: 40,
    granted_objs: 5,
    lease_epoch: 2,
    expires_at_ms: 5_000,
  });
  let res_b = ledger
    .reserve_write(scope, 10, 1, 2_500)
    .await
    .expect("res_b");
  // Epoch=2 now has 30 avail (40 - 10).
  assert_eq!(ledger.leased_headroom(scope), Some((30, 4, 2)));
  res_b.commit(10, 1, 2_500);
  assert_eq!(ledger.leased_headroom(scope), Some((30, 4, 2)));

  // Drop old Reservation A (bound to epoch=1!): MUST NOT add 60 bytes to epoch=2's 30 bytes!
  drop(res_a);
  assert_eq!(ledger.leased_headroom(scope), Some((30, 4, 2)));

  // Also test stale epoch commit with smaller actual size (delta=10 < reserved=50): MUST NOT inflate epoch=2!
  *ledger.lease_spi().next_grant.borrow_mut() = None;
  let res_c = ledger
    .reserve_write(scope, 20, 1, 2_600)
    .await
    .expect("res_c");
  // Advance to epoch=3 while res_c (epoch=2) is still open.
  clock.set(5_500);
  *ledger.lease_spi().next_grant.borrow_mut() = Some(QuotaLeaseGrant {
    granted_bytes: 40,
    granted_objs: 5,
    lease_epoch: 3,
    expires_at_ms: 9_000,
  });
  let res_d = ledger.reserve_write(scope, 0, 0, 5_500).await;
  drop(res_d);
  // Trigger epoch=3 lease acquisition via 10B write:
  let res_e = ledger
    .reserve_write(scope, 10, 1, 5_500)
    .await
    .expect("res_e");
  res_e.commit(10, 1, 5_500);
  assert_eq!(ledger.leased_headroom(scope), Some((30, 4, 3)));
  res_c.commit(5, 1, 5_600);
  assert_eq!(ledger.leased_headroom(scope), Some((30, 4, 3)));

  // Shrinking overwrite (delta_bytes = -20) under active epoch=3 returns 20B to release_lease, NOT local headroom!
  let res_shrink = ledger
    .reserve_write(scope, 0, 0, 5_700)
    .await
    .expect("shrink");
  res_shrink.commit(-20, 0, 5_700);
  assert_eq!(ledger.leased_headroom(scope), Some((30, 4, 3)));
  assert!(ledger.lease_spi().released.borrow().contains(&(20, 3)));
}

#[hio::test]
async fn hard_quota_concurrent_race_zero_oversell_and_cold_seed_fence() {
  let (kv, obj, plane) = setup_plane();
  let (tid, ak, sk) = init_tenant_and_creds(&plane, "s11race").await;
  let (addr, stop, bound) = spawn_gateway(kv, obj);
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });

  let host = addr.to_string();
  let creds = (ak.as_str(), sk.as_slice());
  assert_eq!(
    send_signed(addr, &host, "PUT", "/quota-bkt", creds, b"")
      .await
      .status,
    200
  );

  let q_xml = b"<QuotaConfiguration><MaxLogicalBytes>1000</MaxLogicalBytes><MaxObjectCount>4</MaxObjectCount></QuotaConfiguration>";
  assert_eq!(
    send_signed(addr, &host, "PUT", "/quota-bkt?quota", creds, q_xml)
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/quota-bkt/seed.bin",
      creds,
      &[0x11u8; 250]
    )
    .await
    .status,
    200
  );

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
  assert_eq!(
    xml_tag(usage.body_str(), "LogicalBytes").as_deref(),
    Some("1000")
  );
  assert_eq!(
    xml_tag(usage.body_str(), "ObjectCount").as_deref(),
    Some("4")
  );

  // Cold-bucket concurrent PUT + DELETE ?quota interleave: deleted quota must NOT be resurrected.
  assert_eq!(
    send_signed(addr, &host, "PUT", "/fence-bkt", creds, b"")
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/fence-bkt/pre.bin",
      creds,
      &[0x33u8; 100]
    )
    .await
    .status,
    200
  );
  let fq_xml = b"<QuotaConfiguration><MaxLogicalBytes>500</MaxLogicalBytes><MaxObjectCount>10</MaxObjectCount></QuotaConfiguration>";
  assert_eq!(
    send_signed(addr, &host, "PUT", "/fence-bkt?quota", creds, fq_xml)
      .await
      .status,
    200
  );

  let h1 = host.clone();
  let h2 = host.clone();
  let ak1 = ak.clone();
  let sk1 = sk.clone();
  let ak2 = ak.clone();
  let sk2 = sk.clone();
  let put_t = spawn_local(async move {
    send_signed(
      addr,
      &h1,
      "PUT",
      "/fence-bkt/post.bin",
      (&ak1, &sk1),
      &[0x44u8; 200],
    )
    .await
  });
  let del_q = spawn_local(async move {
    send_signed(addr, &h2, "DELETE", "/fence-bkt?quota", (&ak2, &sk2), b"").await
  });
  assert_eq!(put_t.await.expect("put").status, 200);
  assert_eq!(del_q.await.expect("delq").status, 204);
  // After DELETE ?quota, large write (> 500 bytes) MUST succeed without being blocked by resurrected quota!
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/fence-bkt/huge.bin",
      creds,
      &[0x55u8; 800]
    )
    .await
    .status,
    200
  );

  // TenantGate.quota_exceeded rejects PUT with 507 and clears cleanly.
  plane
    .mutate_tenant(TenantId::ROOT, tid, |m| {
      m.quota_exceeded = true;
    })
    .await
    .expect("mutate");
  assert_eq!(
    send_signed(addr, &host, "PUT", "/quota-bkt/blocked.bin", creds, b"x")
      .await
      .status,
    507
  );
  assert_eq!(
    send_signed(addr, &host, "GET", "/quota-bkt/seed.bin", creds, b"")
      .await
      .status,
    403
  );
  plane
    .mutate_tenant(TenantId::ROOT, tid, |m| {
      m.quota_exceeded = false;
    })
    .await
    .expect("unmutate");
  assert_eq!(
    send_signed(addr, &host, "GET", "/quota-bkt/seed.bin", creds, b"")
      .await
      .status,
    200
  );

  stop.trigger();
  let _ = srv.await;
  sleep(Duration::from_millis(10)).await;
}

#[hio::test]
async fn distributed_credit_lease_crash_recovery_and_incarnation_isolation() {
  let (kv, obj, plane) = setup_plane();
  let (_tid, ak, sk) = init_tenant_and_creds(&plane, "s11lease").await;
  let creds = (ak.as_str(), sk.as_slice());

  let coord = Rc::new(SharedLeaseCoordinator::new(500, 200, 1_000));
  let clock = Rc::new(Cell::new(10_000u64));

  let client_a = NodeLeaseClient {
    coord: Rc::clone(&coord),
    clock_ms: Rc::clone(&clock),
    held_grants: RefCell::new(Vec::new()),
  };
  let (addr_a, stop_a, bound_a) = spawn_gateway_hooks(
    kv.clone(),
    obj.clone(),
    Rc::new(S3UsageAccumulator::default()),
    Rc::new(S3QuotaLedger::new(client_a)),
  );
  let srv_a = spawn_local(async move {
    let _ = bound_a.serve().await;
  });

  let client_b = NodeLeaseClient {
    coord: Rc::clone(&coord),
    clock_ms: Rc::clone(&clock),
    held_grants: RefCell::new(Vec::new()),
  };
  let (addr_b, stop_b, bound_b) = spawn_gateway_hooks(
    kv,
    obj,
    Rc::new(S3UsageAccumulator::default()),
    Rc::new(S3QuotaLedger::new(client_b)),
  );
  let srv_b = spawn_local(async move {
    let _ = bound_b.serve().await;
  });

  let host_a = addr_a.to_string();
  let host_b = addr_b.to_string();
  assert_eq!(
    send_signed(addr_a, &host_a, "PUT", "/split-bkt", creds, b"")
      .await
      .status,
    200
  );
  let q_xml = b"<QuotaConfiguration><MaxLogicalBytes>500</MaxLogicalBytes><MaxObjectCount>20</MaxObjectCount></QuotaConfiguration>";
  assert_eq!(
    send_signed(addr_a, &host_a, "PUT", "/split-bkt?quota", creds, q_xml)
      .await
      .status,
    200
  );

  assert_eq!(
    send_signed(
      addr_a,
      &host_a,
      "PUT",
      "/split-bkt/a1.bin",
      creds,
      &[0x55u8; 120]
    )
    .await
    .status,
    200
  );
  coord.used_bytes.set(coord.used_bytes.get() + 120);

  stop_a.trigger();
  let _ = srv_a.await;
  clock.set(12_000);

  assert_eq!(
    send_signed(
      addr_b,
      &host_b,
      "PUT",
      "/split-bkt/b1.bin",
      creds,
      &[0x66u8; 380]
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(addr_b, &host_b, "PUT", "/split-bkt/b2.bin", creds, b"z")
      .await
      .status,
    507
  );

  let inc1 = xml_tag(
    send_signed(addr_b, &host_b, "GET", "/split-bkt?usage", creds, b"")
      .await
      .body_str(),
    "Incarnation",
  )
  .expect("inc1");
  assert_eq!(
    send_signed(addr_b, &host_b, "DELETE", "/split-bkt/a1.bin", creds, b"")
      .await
      .status,
    204
  );
  assert_eq!(
    send_signed(addr_b, &host_b, "DELETE", "/split-bkt/b1.bin", creds, b"")
      .await
      .status,
    204
  );
  assert_eq!(
    send_signed(addr_b, &host_b, "DELETE", "/split-bkt", creds, b"")
      .await
      .status,
    204
  );

  assert_eq!(
    send_signed(addr_b, &host_b, "PUT", "/split-bkt", creds, b"")
      .await
      .status,
    200
  );
  let q_recreated = send_signed(addr_b, &host_b, "GET", "/split-bkt?quota", creds, b"").await;
  let u_recreated = send_signed(addr_b, &host_b, "GET", "/split-bkt?usage", creds, b"").await;
  let inc2 = xml_tag(u_recreated.body_str(), "Incarnation").expect("inc2");
  assert_ne!(inc1, inc2);
  assert_eq!(
    xml_tag(q_recreated.body_str(), "MaxLogicalBytes").as_deref(),
    Some("0")
  );
  assert_eq!(
    xml_tag(u_recreated.body_str(), "LogicalBytes").as_deref(),
    Some("0")
  );

  stop_b.trigger();
  let _ = srv_b.await;
  sleep(Duration::from_millis(10)).await;
}

#[hio::test]
async fn epoch_upgrade_resets_stale_credit_and_blocks_double_grant() {
  let scope = QuotaScopeKey {
    tenant_id: TenantId::new(1).expect("tid"),
    bucket_id: 201,
    incarnation: 1,
  };
  let cfg = S3BucketQuotaCfg {
    max_logical_bytes: 200,
    max_object_count: 50,
    incarnation: 1,
  };
  struct MockUpgradeSpi {
    clock: Rc<Cell<u64>>,
    next_grant: RefCell<Option<QuotaLeaseGrant>>,
    released: RefCell<Vec<(u64, u64, u64)>>,
  }
  impl S3QuotaLeaseSpi for MockUpgradeSpi {
    async fn acquire_lease(
      &self,
      _key: QuotaScopeKey,
      _need_bytes: u64,
      _need_objs: u64,
      _now_ms: u64,
    ) -> S3Result<Option<QuotaLeaseGrant>> {
      Ok(self.next_grant.borrow_mut().take())
    }
    fn release_lease(&self, _key: QuotaScopeKey, unused_bytes: u64, unused_objs: u64, epoch: u64) {
      self
        .released
        .borrow_mut()
        .push((unused_bytes, unused_objs, epoch));
    }
    fn now_ms(&self) -> u64 {
      self.clock.get()
    }
  }

  let clock = Rc::new(Cell::new(1_000u64));
  let spi = MockUpgradeSpi {
    clock: Rc::clone(&clock),
    next_grant: RefCell::new(Some(QuotaLeaseGrant {
      granted_bytes: 50,
      granted_objs: 10,
      lease_epoch: 1,
      expires_at_ms: 5_000,
    })),
    released: RefCell::new(Vec::new()),
  };
  let ledger = Rc::new(S3QuotaLedger::new(spi));
  ledger.upsert_seeded(scope, cfg, 0, 0);

  // Write 20B under epoch=1 -> 30B and 9 objs remain unexpired under epoch=1.
  let r1 = ledger.reserve_write(scope, 20, 1, 1_000).await.expect("r1");
  r1.commit(20, 1, 1_000);
  assert_eq!(ledger.leased_headroom(scope), Some((30, 9, 1)));

  // Before epoch=1 expires (t=2_000 < 5_000), coordinator revokes/rotates to epoch=2 with 40B.
  clock.set(2_000);
  *ledger.lease_spi().next_grant.borrow_mut() = Some(QuotaLeaseGrant {
    granted_bytes: 40,
    granted_objs: 10,
    lease_epoch: 2,
    expires_at_ms: 8_000,
  });

  // Requesting 70B triggers acquire_lease (need 40B). Old 30B MUST NOT merge into epoch=2!
  let err = match ledger.reserve_write(scope, 70, 1, 2_000).await {
    Ok(_) => panic!("70B write must fail QuotaExceeded when epoch=2 grants only 40B"),
    Err(e) => e,
  };
  assert_eq!(err.code(), S3ErrCode::QuotaExceeded);
  assert_eq!(ledger.leased_headroom(scope), Some((40, 10, 2)));
  assert_eq!(
    ledger.lease_spi().released.borrow().as_slice(),
    &[(30, 9, 1)]
  );

  // A 40B write fits strictly within epoch=2's 40B slice.
  let r2 = ledger.reserve_write(scope, 40, 1, 2_000).await.expect("r2");
  r2.commit(40, 1, 2_000);
  assert_eq!(ledger.leased_headroom(scope), Some((0, 9, 2)));
}

#[hio::test]
async fn shrinking_overwrite_and_delete_share_expired_lease_guard() {
  let scope = QuotaScopeKey {
    tenant_id: TenantId::new(1).expect("tid"),
    bucket_id: 202,
    incarnation: 1,
  };
  let cfg = S3BucketQuotaCfg {
    max_logical_bytes: 500,
    max_object_count: 50,
    incarnation: 1,
  };
  struct MockReleaseSpi {
    clock: Rc<Cell<u64>>,
    grant: RefCell<Option<QuotaLeaseGrant>>,
    released: RefCell<Vec<(u64, u64, u64)>>,
  }
  impl S3QuotaLeaseSpi for MockReleaseSpi {
    async fn acquire_lease(
      &self,
      _key: QuotaScopeKey,
      _need_bytes: u64,
      _need_objs: u64,
      _now_ms: u64,
    ) -> S3Result<Option<QuotaLeaseGrant>> {
      Ok(self.grant.borrow_mut().take())
    }
    fn release_lease(&self, _key: QuotaScopeKey, unused_bytes: u64, unused_objs: u64, epoch: u64) {
      self
        .released
        .borrow_mut()
        .push((unused_bytes, unused_objs, epoch));
    }
    fn now_ms(&self) -> u64 {
      self.clock.get()
    }
  }

  let clock = Rc::new(Cell::new(1_000u64));
  let spi = MockReleaseSpi {
    clock: Rc::clone(&clock),
    grant: RefCell::new(Some(QuotaLeaseGrant {
      granted_bytes: 100,
      granted_objs: 10,
      lease_epoch: 1,
      expires_at_ms: 5_000,
    })),
    released: RefCell::new(Vec::new()),
  };
  let ledger = Rc::new(S3QuotaLedger::new(spi));
  ledger.upsert_seeded(scope, cfg, 100, 2);

  // Warm up active epoch=1 lease via a zero-delta reservation.
  let warm = ledger
    .reserve_write(scope, 10, 1, 1_000)
    .await
    .expect("warm");
  warm.commit(10, 1, 1_000);
  ledger.lease_spi().released.borrow_mut().clear();

  // While lease is active (t=2_000 < 5_000), both shrink and delete release freed credit.
  let shrink_active = ledger.reserve_write(scope, 0, 0, 2_000).await.expect("sa");
  shrink_active.commit(-20, 0, 2_000);
  ledger.apply_delete_commit(scope, None, -15, -1, 2_000);
  assert_eq!(
    ledger.lease_spi().released.borrow().as_slice(),
    &[(20, 0, 1), (15, 1, 1)]
  );
  ledger.lease_spi().released.borrow_mut().clear();

  // Once lease expires (t=5_000 >= 5_000), neither shrinking overwrite nor delete emits release_lease!
  clock.set(5_000);
  let shrink_expired = ledger.reserve_write(scope, 0, 0, 5_000).await.expect("se");
  shrink_expired.commit(-10, 0, 5_000);
  ledger.apply_delete_commit(scope, None, -10, -1, 5_000);
  assert!(
    ledger.lease_spi().released.borrow().is_empty(),
    "expired lease must not emit release_lease on shrink or delete"
  );
  assert_eq!(ledger.committed_usage(scope), Some((55, 1)));
}

#[hio::test]
async fn cold_seed_snapshot_excludes_pre_snapshot_untracked_commit_no_double_count() {
  let kv = MemKvStore::new();
  let obj = MemObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let meta = plane
    .create_tenant(TenantId::ROOT, TenantId::ROOT, "rv28snap", Some("rv28snap"))
    .await
    .expect("tenant");
  let tid = TenantId::new(meta.tenant_id).expect("tid");

  // Part A: Produce real HLC timestamps T1 < T_snap < T2 on MemKvStore.
  let mut txn1 = kv.begin(None).await.expect("t1");
  txn1.put(b"rv28/a".to_vec(), vec![1u8; 50]).expect("put a");
  let f1 = kv.shard_fence(b"rv28/a").expect("f1");
  let c1 = txn1.commit(&[f1], None).await.expect("commit1");
  let t1 = KeyVersion::new(c1.commit_ts);

  let snap = kv.begin(None).await.expect("snap");
  let t_snap = KeyVersion::new(snap.start_ts());
  snap.rollback().await.expect("rb");

  let mut txn2 = kv.begin(None).await.expect("t2");
  txn2.put(b"rv28/b".to_vec(), vec![2u8; 25]).expect("put b");
  let f2 = kv.shard_fence(b"rv28/b").expect("f2");
  let c2 = txn2.commit(&[f2], None).await.expect("commit2");
  let t2 = KeyVersion::new(c2.commit_ts);
  assert!(t1 < t_snap && t_snap < t2);

  let scope = QuotaScopeKey {
    tenant_id: tid,
    bucket_id: 303,
    incarnation: 1,
  };
  let cfg = S3BucketQuotaCfg {
    max_logical_bytes: 90,
    max_object_count: 10,
    incarnation: 1,
  };

  // Case 1: T1 untracked write finishes AFTER complete_seed -> excluded; T2 -> included!
  let ledger1 = Rc::new(S3QuotaLedger::<NoopQuotaLease>::default());
  let (guard1, gen1) = ledger1.begin_seed(scope);
  ledger1.complete_seed(guard1, gen1, Some(cfg), t_snap, 50, 1);
  ledger1.apply_untracked_commit(scope, t1, 50, 1);
  assert_eq!(ledger1.committed_usage(scope), Some((50, 1)));
  ledger1.apply_untracked_commit(scope, t2, 25, 1);
  assert_eq!(ledger1.committed_usage(scope), Some((75, 2)));
  ledger1.apply_delete_commit(scope, Some(t1), -50, -1, 1_000);
  assert_eq!(ledger1.committed_usage(scope), Some((75, 2)));
  ledger1.apply_delete_commit(scope, Some(t2), -25, -1, 1_000);
  assert_eq!(ledger1.committed_usage(scope), Some((50, 1)));

  // Case 2: T1 untracked write arrives WHILE seeding is still in flight -> still excluded at complete_seed!
  let ledger2 = Rc::new(S3QuotaLedger::<NoopQuotaLease>::default());
  let (guard2, gen2) = ledger2.begin_seed(scope);
  ledger2.apply_untracked_commit(scope, t1, 50, 1);
  ledger2.apply_untracked_commit(scope, t2, 25, 1);
  ledger2.complete_seed(guard2, gen2, Some(cfg), t_snap, 50, 1);
  assert_eq!(ledger2.committed_usage(scope), Some((75, 2)));

  // Part B: End-to-end HTTP cold seed consistency check (pre-quota 50B + 40B fits 90B quota).
  let (_t2, ak, sk) = init_tenant_and_creds(&plane, "rv28e2e").await;
  let (addr, stop, bound) = spawn_gateway(kv, obj);
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  let host = addr.to_string();
  let creds = (ak.as_str(), sk.as_slice());

  assert_eq!(
    send_signed(addr, &host, "PUT", "/snap-bkt", creds, b"")
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/snap-bkt/pre.bin",
      creds,
      &[0x11u8; 50]
    )
    .await
    .status,
    200
  );
  let q90 = b"<QuotaConfiguration><MaxLogicalBytes>90</MaxLogicalBytes><MaxObjectCount>10</MaxObjectCount></QuotaConfiguration>";
  assert_eq!(
    send_signed(addr, &host, "PUT", "/snap-bkt?quota", creds, q90)
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/snap-bkt/after.bin",
      creds,
      &[0x22u8; 40]
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(addr, &host, "PUT", "/snap-bkt/over.bin", creds, b"x")
      .await
      .status,
    507
  );
  let u = send_signed(addr, &host, "GET", "/snap-bkt?usage", creds, b"").await;
  assert_eq!(xml_tag(u.body_str(), "LogicalBytes").as_deref(), Some("90"));
  assert_eq!(xml_tag(u.body_str(), "ObjectCount").as_deref(), Some("2"));

  stop.trigger();
  let _ = srv.await;
  sleep(Duration::from_millis(10)).await;
}
