//! E2E tests for S3 quota leases: expiry rollback, concurrent zero-oversell race, and crash recovery.

mod common;

use core::{
  cell::{Cell, RefCell},
  time::Duration,
};
use std::{net::SocketAddr, rc::Rc};

use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_s3_gateway::{
  BoundS3Server, NoopQuotaLease, NoopUsageSink, QuotaLeaseGrant, QuotaScopeKey, S3BucketQuotaCfg,
  S3GatewayCfg, S3GatewayHooks, S3QuotaLeaseSpi, S3QuotaLedger, S3Result, S3UsageAccumulator,
  S3UsageSink, bind_s3_gateway, bind_s3_gateway_with_hooks,
};
use anydb_spi_type::{EngineMask, TenantId};
use anydb_tenant::TenantPlane;
use common::{send_signed, setup_tenant_owner};
use hio::{spawn_local, time::sleep};

fn xml_tag(xml: &str, tag: &str) -> Option<String> {
  let open = format!("<{tag}>");
  let close = format!("</{tag}>");
  let s = xml.find(&open)? + open.len();
  let e = xml[s..].find(&close)? + s;
  Some(xml[s..e].to_owned())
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
  let (tid, _owner_session, ak, sk) =
    setup_tenant_owner(plane, name, name, b"test-secret-s11-usage-quota").await;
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
    send_signed(addr, &host, "PUT", "/quota-bkt", creds, &[], b"")
      .await
      .status,
    200
  );

  let q_xml = b"<QuotaConfiguration><MaxLogicalBytes>1000</MaxLogicalBytes><MaxObjectCount>4</MaxObjectCount></QuotaConfiguration>";
  assert_eq!(
    send_signed(addr, &host, "PUT", "/quota-bkt?quota", creds, &[], q_xml)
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
      &[],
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
        &[],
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

  let usage = send_signed(addr, &host, "GET", "/quota-bkt?usage", creds, &[], b"").await;
  assert_eq!(usage.header("content-type"), Some("application/xml"));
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
    send_signed(addr, &host, "PUT", "/fence-bkt", creds, &[], b"")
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
      &[],
      &[0x33u8; 100]
    )
    .await
    .status,
    200
  );
  let fq_xml = b"<QuotaConfiguration><MaxLogicalBytes>500</MaxLogicalBytes><MaxObjectCount>10</MaxObjectCount></QuotaConfiguration>";
  assert_eq!(
    send_signed(addr, &host, "PUT", "/fence-bkt?quota", creds, &[], fq_xml)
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
      &[],
      &[0x44u8; 200],
    )
    .await
  });
  let del_q = spawn_local(async move {
    send_signed(
      addr,
      &h2,
      "DELETE",
      "/fence-bkt?quota",
      (&ak2, &sk2),
      &[],
      b"",
    )
    .await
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
      &[],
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
    send_signed(
      addr,
      &host,
      "PUT",
      "/quota-bkt/blocked.bin",
      creds,
      &[],
      b"x"
    )
    .await
    .status,
    507
  );
  assert_eq!(
    send_signed(addr, &host, "GET", "/quota-bkt/seed.bin", creds, &[], b"")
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
    send_signed(addr, &host, "GET", "/quota-bkt/seed.bin", creds, &[], b"")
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
    send_signed(addr_a, &host_a, "PUT", "/split-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  let q_xml = b"<QuotaConfiguration><MaxLogicalBytes>500</MaxLogicalBytes><MaxObjectCount>20</MaxObjectCount></QuotaConfiguration>";
  assert_eq!(
    send_signed(
      addr_a,
      &host_a,
      "PUT",
      "/split-bkt?quota",
      creds,
      &[],
      q_xml
    )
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
      &[],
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
      &[],
      &[0x66u8; 380]
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(
      addr_b,
      &host_b,
      "PUT",
      "/split-bkt/b2.bin",
      creds,
      &[],
      b"z"
    )
    .await
    .status,
    507
  );

  let inc1 = xml_tag(
    send_signed(addr_b, &host_b, "GET", "/split-bkt?usage", creds, &[], b"")
      .await
      .body_str(),
    "Incarnation",
  )
  .expect("inc1");
  assert_eq!(
    send_signed(
      addr_b,
      &host_b,
      "DELETE",
      "/split-bkt/a1.bin",
      creds,
      &[],
      b""
    )
    .await
    .status,
    204
  );
  assert_eq!(
    send_signed(
      addr_b,
      &host_b,
      "DELETE",
      "/split-bkt/b1.bin",
      creds,
      &[],
      b""
    )
    .await
    .status,
    204
  );
  assert_eq!(
    send_signed(addr_b, &host_b, "DELETE", "/split-bkt", creds, &[], b"")
      .await
      .status,
    204
  );

  assert_eq!(
    send_signed(addr_b, &host_b, "PUT", "/split-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  let q_recreated = send_signed(addr_b, &host_b, "GET", "/split-bkt?quota", creds, &[], b"").await;
  let u_recreated = send_signed(addr_b, &host_b, "GET", "/split-bkt?usage", creds, &[], b"").await;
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
