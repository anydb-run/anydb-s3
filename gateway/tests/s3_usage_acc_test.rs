//! E2E tests for S3 batch usage folding, O(1) lookup, epoch upgrade, shrink guards, and seeding fence.

mod common;

use core::{
  cell::{Cell, RefCell},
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
  bind_s3_gateway, bind_s3_gateway_with_hooks,
};
use anydb_spi_kv::{KeyVersion, KvStore, KvTxn};
use anydb_spi_type::{EngineId, EngineMask, TenantId};
use anydb_tenant::TenantPlane;
use common::{HttpResp, setup_tenant_owner};
use hio::{spawn_local, time::sleep};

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
  common::send_signed(addr, host, method, target, creds, &[], body).await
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
  assert_eq!(u.header("content-type"), Some("application/xml"));
  assert_eq!(xml_tag(u.body_str(), "LogicalBytes").as_deref(), Some("90"));
  assert_eq!(xml_tag(u.body_str(), "ObjectCount").as_deref(), Some("2"));

  stop.trigger();
  let _ = srv.await;
  sleep(Duration::from_millis(10)).await;
}
