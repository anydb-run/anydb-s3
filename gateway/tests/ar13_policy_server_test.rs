//! Regression tests for AR13_01 (20 KiB policy limit + O(1) duplicate-key set) and
//! AR13_03 (BoundS3Server early-exit sweep shutdown + paginated failure-isolated sweep).

mod common;

use core::{
  cell::{Cell, RefCell},
  future::Future,
  time::Duration,
};
use std::rc::Rc;

use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_s3_gateway::{
  BoundS3Server, S3GatewayCfg, S3QuotaLedger, S3Store, S3UsageAccumulator, bind_s3_gateway,
  error::S3ErrCode,
  meta::{
    MultipartPartRecord, MultipartUploadRecord, cleanup_bucket_all_range, cleanup_bucket_key,
    cleanup_upload_all_range, cleanup_upload_key, mp_part_key, mp_part_range,
    mp_upload_index_bucket_range, mp_upload_index_key, mp_upload_key, push_unique_fence,
  },
};
use anydb_spi_kv::{
  CdcCursor, CdcPage, CdcSource, KeyRange, KvBatch, KvErr, KvPair, KvResult, KvStore, KvTxn,
  ScanStatus, ShardFence, VersionedVal, WriteItem,
};
use anydb_spi_obj::{
  ListPage, ListPageReq, ObjData, ObjErr, ObjKey, ObjMeta, ObjResult, ObjStore, ObjStreamStore,
  PutCond, RangeSpec, StreamGetReq, StreamPutInit,
};
use anydb_spi_type::{DeadlineMs, EngineMask, Epoch, HlcTs};
use anydb_tenant::TenantPlane;
use common::{send_signed, setup_tenant_owner, xml_tag};
use hio::{
  spawn_local,
  time::{sleep, timeout},
};

macro_rules! sweep_ok {
  ($s:expr) => {
    $s.sweep_pending_cleanups(None).await.expect("sweep ok")
  };
}
macro_rules! sweep_err {
  ($s:expr) => {
    $s.sweep_pending_cleanups(None).await.expect_err("e").code()
  };
}
macro_rules! sweep_until_ok {
  ($s:expr, $max:expr) => {{
    let mut got = 0usize;
    for _ in 0..$max {
      if let Ok(n) = $s.sweep_pending_cleanups(None).await
        && n > 0
      {
        got = n;
        break;
      }
    }
    assert_eq!(got, 1);
  }};
}
macro_rules! mem_store {
  () => {{
    let (kv, obj) = (MemKvStore::new(), FailDeleteObjStore::new());
    (kv.clone(), obj.clone(), S3Store::new(kv, obj).expect("s"))
  }};
}

#[derive(Clone)]
struct FailDeleteObjStore {
  inner: MemObjStore,
  recorded_puts: Rc<RefCell<Vec<String>>>,
  fail_key_substr: Rc<RefCell<Option<String>>>,
  delete_calls: Rc<Cell<usize>>,
  pause_gate: Rc<RefCell<Option<(Shutdown, Shutdown)>>>,
}

impl FailDeleteObjStore {
  fn new() -> Self {
    Self {
      inner: MemObjStore::new(),
      recorded_puts: Rc::new(RefCell::new(Vec::new())),
      fail_key_substr: Rc::new(RefCell::new(None)),
      delete_calls: Rc::new(Cell::new(0)),
      pause_gate: Rc::new(RefCell::new(None)),
    }
  }
  fn should_fail(&self, key: &ObjKey) -> bool {
    self
      .fail_key_substr
      .borrow()
      .as_deref()
      .is_some_and(|s| key.as_str().contains(s))
  }
}

macro_rules! fwd_obj {
  ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
    $(async fn $name(&self, $($arg: $ty),*) -> $ret { self.inner.$name($($arg),*).await })*
  };
}

impl ObjStore for FailDeleteObjStore {
  async fn put(&self, key: &ObjKey, data: &[u8], cond: PutCond) -> ObjResult<ObjMeta> {
    self
      .recorded_puts
      .borrow_mut()
      .push(key.as_str().to_owned());
    self.inner.put(key, data, cond).await
  }
  fwd_obj! {
    get(key: &ObjKey) -> ObjResult<ObjData>;
    range_read(key: &ObjKey, range: RangeSpec) -> ObjResult<Vec<u8>>;
    head(key: &ObjKey) -> ObjResult<ObjMeta>;
    list_page(req: &ListPageReq) -> ObjResult<ListPage>;
    fence_epoch(scope: &str, epoch: Epoch) -> ObjResult<Epoch>;
  }
  async fn delete(&self, key: &ObjKey) -> ObjResult<bool> {
    self.delete_calls.set(self.delete_calls.get() + 1);
    let gate = self.pause_gate.borrow_mut().take();
    if let Some((started, resume)) = gate {
      started.trigger();
      resume.wait().await;
    }
    if self.should_fail(key) {
      Err(ObjErr::InvalidKey)
    } else {
      self.inner.delete(key).await
    }
  }
  async fn delete_if_version(&self, key: &ObjKey, expected_version: u64) -> ObjResult<bool> {
    if self.should_fail(key) {
      Err(ObjErr::InvalidKey)
    } else {
      self.inner.delete_if_version(key, expected_version).await
    }
  }
}

impl ObjStreamStore for FailDeleteObjStore {
  async fn put_stream<F, Fut>(&self, init: StreamPutInit, next_chunk: F) -> ObjResult<ObjMeta>
  where
    F: FnMut() -> Fut,
    Fut: Future<Output = ObjResult<Option<Vec<u8>>>>,
  {
    self
      .recorded_puts
      .borrow_mut()
      .push(init.key.as_str().to_owned());
    self.inner.put_stream(init, next_chunk).await
  }

  async fn get_stream<F, Fut>(&self, req: StreamGetReq, on_chunk: F) -> ObjResult<u64>
  where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = ObjResult<()>>,
  {
    self.inner.get_stream(req, on_chunk).await
  }
}

#[derive(Clone)]
struct FailScanKvStore {
  inner: MemKvStore,
  fail_on_nth_scan: Rc<Cell<usize>>,
  fail_prefix: Rc<RefCell<Vec<u8>>>,
  scan_starts: Rc<RefCell<Vec<Vec<u8>>>>,
}

impl FailScanKvStore {
  fn new() -> Self {
    Self {
      inner: MemKvStore::new(),
      fail_on_nth_scan: Rc::new(Cell::new(0)),
      fail_prefix: Rc::new(RefCell::new(Vec::new())),
      scan_starts: Rc::new(RefCell::new(Vec::new())),
    }
  }
}

macro_rules! fwd_kv {
  ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
    $(async fn $name(&self, $($arg: $ty),*) -> $ret { self.inner.$name($($arg),*).await })*
  };
}

impl KvStore for FailScanKvStore {
  type Txn = <MemKvStore as KvStore>::Txn;
  fn epoch(&self) -> Epoch {
    self.inner.epoch()
  }
  fn shard_fence(&self, key: &[u8]) -> KvResult<ShardFence> {
    self.inner.shard_fence(key)
  }
  fwd_kv! {
    get(k: &[u8], ts: Option<HlcTs>, dl: Option<DeadlineMs>) -> KvResult<Option<Vec<u8>>>;
    get_versioned(k: &[u8], ts: Option<HlcTs>, dl: Option<DeadlineMs>) -> KvResult<Option<VersionedVal>>;
    batch_get(ks: &[&[u8]], ts: Option<HlcTs>, dl: Option<DeadlineMs>) -> KvResult<Vec<Option<Vec<u8>>>>;
    scan_into(r: &KeyRange, ts: Option<HlcTs>, out: &mut KvBatch, dl: Option<DeadlineMs>) -> KvResult<ScanStatus>;
    write_batch(f: &[ShardFence], i: &[WriteItem], dl: Option<DeadlineMs>) -> KvResult<HlcTs>;
    delete_range(f: &[ShardFence], s: &[u8], e: &[u8], dl: Option<DeadlineMs>) -> KvResult<u64>;
    begin(dl: Option<DeadlineMs>) -> KvResult<Self::Txn>;
  }
  async fn scan(
    &self,
    range: &KeyRange,
    ts: Option<HlcTs>,
    dl: Option<DeadlineMs>,
  ) -> KvResult<Vec<KvPair>> {
    let n = if range.start.starts_with(&self.fail_prefix.borrow()) {
      self.fail_on_nth_scan.get()
    } else {
      0
    };
    if n > 0 {
      self.fail_on_nth_scan.set(n - 1);
      if n == 1 {
        return Err(KvErr::LockTimeout);
      }
    }
    self.scan_starts.borrow_mut().push(range.start.clone());
    self.inner.scan(range, ts, dl).await
  }
}

impl CdcSource for FailScanKvStore {
  async fn poll_cdc(&self, a: CdcCursor, l: usize, dl: Option<DeadlineMs>) -> KvResult<CdcPage> {
    self.inner.poll_cdc(a, l, dl).await
  }
}

#[hio::test]
async fn policy_enforces_20kib_limit_before_parsing_and_handles_many_keys_linearly() {
  let (kv, obj) = (MemKvStore::new(), MemObjStore::new());
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (_, _, ak, sk) =
    setup_tenant_owner(&plane, "ar13-pol", "ar13pol", b"secret-ar13-policy").await;

  let stop = Shutdown::new();
  let bound = bind_test(kv, obj, None, stop.clone());
  let (addr, srv) = (
    bound.local_addr().expect("addr"),
    spawn_local(async move { bound.serve().await }),
  );
  let (host, creds) = (addr.to_string(), (ak.as_str(), sk.as_slice()));
  assert_eq!(
    send_signed(addr, &host, "PUT", "/pol-bkt", creds, &[], b"")
      .await
      .status,
    200
  );

  macro_rules! put_pol {
    ($b:expr) => {
      send_signed(addr, &host, "PUT", "/pol-bkt?policy", creds, &[], $b).await
    };
  }
  let over = format!(
    r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::pol-bkt/*","Condition":{{"StringEquals":{{"aws:Referer":["{}"]}}}}}}],"Pad":"end"}}"#,
    "a".repeat(21 * 1024)
  );
  let r = put_pol!(over.as_bytes());
  assert!(r.status == 400 && r.body_str().contains("<Code>MalformedPolicy</Code>"));

  let r = put_pol!(&vec![0xffu8; 21 * 1024]);
  assert!(r.status == 400 && r.body_str().contains("exceeds 20 KiB limit"));

  let keys_json: Vec<String> = (0..1500).map(|i| format!(r#""k{i}":1"#)).collect();
  let many = format!(
    r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Deny","Principal":{{"AWS":"123456789012"}},"Action":"s3:GetObject","Resource":"arn:aws:s3:::pol-bkt/*","Condition":{{"StringEquals":{{"aws:PrincipalAccount":"1"}}}}}}],"Extra":{{{}}}}}"#,
    keys_json.join(",")
  );
  assert!(many.len() <= 20 * 1024);
  let r = put_pol!(many.as_bytes());
  assert!(r.status == 204 && r.header("x-amz-request-id").is_some());
  let r = put_pol!(many.replacen(r#""k10":1"#, r#""k0":1"#, 1).as_bytes());
  assert!(r.status == 400 && r.body_str().contains("duplicate key"));
  stop.trigger();
  let _ = srv.await;
  sleep(Duration::from_millis(10)).await;
}

#[hio::test]
async fn bound_server_early_exit_without_stop_trigger_wakes_sweep_task() {
  let bound = bind_test(
    MemKvStore::new(),
    MemObjStore::new(),
    Some(Duration::from_secs(60)),
    Shutdown::new(),
  );
  let (flag, srv) = (
    bound.shutdown_flag(),
    spawn_local(async move { bound.serve().await }),
  );
  sleep(Duration::from_millis(20)).await;
  flag.set();
  let res = timeout(Duration::from_millis(500), srv).await;
  res
    .expect("serve exit 500ms")
    .expect("no panic")
    .expect("no io err");
}

fn bind_test<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
>(
  kv: B,
  obj: O,
  interval: Option<Duration>,
  stop: Shutdown,
) -> BoundS3Server<B, O> {
  let mut cfg = S3GatewayCfg::default();
  (cfg.max_skew_secs, cfg.cleanup_sweep_interval) = (None, interval);
  bind_s3_gateway("127.0.0.1:0".parse().expect("addr"), kv, obj, cfg, stop).expect("bind")
}

async fn put_kv_batches<B: KvStore>(kv: &B, mut items: Vec<(Vec<u8>, Vec<u8>)>) {
  while !items.is_empty() {
    let chunk_len = items.len().min(128);
    let (mut txn, mut fences) = (kv.begin(None).await.expect("begin"), Vec::new());
    for (k, v) in items.drain(..chunk_len) {
      push_unique_fence(kv, &mut fences, &k).expect("fence");
      txn.put(k, v).expect("put");
    }
    txn.commit(&fences, None).await.expect("commit");
  }
}

fn part_rec_val(part_number: u32, obj_key: &str) -> Vec<u8> {
  let rec = MultipartPartRecord {
    part_number,
    obj_key: obj_key.to_owned(),
    ..Default::default()
  };
  icode::encode(&rec)
}

async fn kv_get<B: KvStore>(kv: &B, key: &[u8]) -> Option<Vec<u8>> {
  kv.get(key, None, None).await.expect("get")
}

async fn kv_scan<B: KvStore>(kv: &B, (s, e): (Vec<u8>, Vec<u8>)) -> Vec<KvPair> {
  kv.scan(&KeyRange::forward(s, e, 16), None, None)
    .await
    .expect("scan")
}

async fn put_obj(obj: &FailDeleteObjStore, key: &str, data: &[u8]) {
  obj
    .put(&ObjKey::parse(key).expect("ok"), data, PutCond::default())
    .await
    .expect("put");
}

async fn seed_failing_upload_prefix<B: KvStore>(kv: &B, count: usize, tail_key: &[u8]) {
  let (fail_val, mut items) = (
    part_rec_val(1, "mp/fail-part"),
    Vec::with_capacity(count * 2),
  );
  for i in 0..count {
    let uid = format!("fail-{i:05}");
    let mk = cleanup_upload_key(0, &uid);
    assert!(mk.as_slice() < tail_key);
    items.extend([(mk, vec![1]), (mp_part_key(0, &uid, 1), fail_val.clone())]);
  }
  put_kv_batches(kv, items).await;
}

async fn seed_tail_upload(
  kv: &MemKvStore,
  obj: &FailDeleteObjStore,
  cnt: usize,
  tail: &str,
) -> Vec<u8> {
  put_obj(obj, tail, b"tail").await;
  let mk = cleanup_upload_key(9, tail);
  seed_failing_upload_prefix(kv, cnt, &mk).await;
  let recs = vec![
    (mk.clone(), vec![1]),
    (mp_part_key(9, tail, 1), part_rec_val(1, tail)),
  ];
  put_kv_batches(kv, recs).await;
  *obj.fail_key_substr.borrow_mut() = Some(String::from("fail-part"));
  mk
}

macro_rules! up_rec {
  ($b:expr, $u:expr) => {{
    let mut rec = MultipartUploadRecord::default();
    (rec.bucket_id, rec.upload_id, rec.key) = ($b, $u.to_owned(), String::from("obj"));
    icode::encode(&rec)
  }};
}

async fn setup_sweep_env(
  name: &str,
  slug: &str,
  secret: &[u8],
) -> (MemKvStore, FailDeleteObjStore, String, Vec<u8>) {
  let (kv, obj) = (MemKvStore::new(), FailDeleteObjStore::new());
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (_, _, ak, sk) = setup_tenant_owner(&plane, name, slug, secret).await;
  (kv, obj, ak, sk)
}

async fn stage_bucket_aborted_uploads(
  kv: &MemKvStore,
  obj: &FailDeleteObjStore,
  creds: (&str, &[u8]),
  bkt: &str,
  pfx: &str,
  cnt: usize,
  parts: u32,
) {
  let stop = Shutdown::new();
  let bound = bind_test(kv.clone(), obj.clone(), None, stop.clone());
  let (addr, srv) = (
    bound.local_addr().expect("addr"),
    spawn_local(async move { bound.serve().await }),
  );
  let host = addr.to_string();

  macro_rules! req {
    ($m:expr, $p:expr, $b:expr) => {
      send_signed(addr, &host, $m, $p, creds, &[], $b).await
    };
  }
  assert_eq!(req!("PUT", &format!("/{bkt}"), b"").status, 200);
  *obj.fail_key_substr.borrow_mut() = Some(String::from("mp/"));
  let part_17k = vec![0x5au8; 17 * 1024];
  for i in 0..cnt {
    let path = if cnt == 1 {
      format!("/{bkt}/{pfx}")
    } else {
      format!("/{bkt}/{pfx}-{i:03}")
    };
    let init = req!("POST", &format!("{path}?uploads"), b"");
    assert_eq!(init.status, 200);
    let uid = xml_tag(init.body_str(), "UploadId").expect("uid");
    for pn in 1..=parts {
      let up = req!(
        "PUT",
        &format!("{path}?partNumber={pn}&uploadId={uid}"),
        &part_17k
      );
      assert!(up.status == 200 && up.header("etag").is_some());
    }
    assert_eq!(
      req!("DELETE", &format!("{path}?uploadId={uid}"), b"").status,
      204
    );
  }
  stop.trigger();
  srv.await.expect("stage join").expect("stage serve");
  *obj.fail_key_substr.borrow_mut() = None;
}

async fn run_paused_sweep_and_stop(kv: &MemKvStore, obj: &FailDeleteObjStore) -> u64 {
  obj.delete_calls.set(0);
  let (entered, resume) = (Shutdown::new(), Shutdown::new());
  *obj.pause_gate.borrow_mut() = Some((entered.clone(), resume.clone()));

  let stop = Shutdown::new();
  let interval = Some(Duration::from_millis(5));
  let bound = bind_test(kv.clone(), obj.clone(), interval, stop.clone());
  let srv = spawn_local(async move { bound.serve().await });

  entered.wait().await;
  let scans_at_pause = kv.scan_call_cnt();
  stop.trigger();
  resume.trigger();
  let res = timeout(Duration::from_millis(500), srv).await;
  res.expect("stop").expect("join").expect("serve");
  scans_at_pause
}

async fn blob_count(obj: &FailDeleteObjStore, limit: usize) -> usize {
  let req = ListPageReq::prefix("", limit);
  obj.list_page(&req).await.expect("list").item_li.len()
}

async fn assert_drained(
  kv: &MemKvStore,
  obj: &FailDeleteObjStore,
  mk: &[u8],
  range: Option<(Vec<u8>, Vec<u8>)>,
) {
  assert_eq!(kv_get(kv, mk).await, None);
  if let Some(r) = range {
    assert!(kv_scan(kv, r).await.is_empty());
  }
  assert_eq!(blob_count(obj, 16).await, 0);
}

#[hio::test]
async fn sweep_pending_cleanups_paginates_past_256_and_isolates_item_failure() {
  let (kv, obj, ak, sk) = setup_sweep_env("ar13-swp", "ar13swp", b"secret-ar13-sweep").await;
  stage_bucket_aborted_uploads(&kv, &obj, (&ak, &sk), "sweep-bkt", "u", 260, 1).await;
  assert_eq!(blob_count(&obj, 512).await, 260);
  sleep(Duration::from_millis(10)).await;

  let bad_blob_key = obj.recorded_puts.borrow()[0].clone();
  *obj.fail_key_substr.borrow_mut() = Some(bad_blob_key.clone());
  let bound2 = bind_test(kv, obj.clone(), None, Shutdown::new());

  let mut swept = 0usize;
  for r in 0..16 {
    let n = match bound2.store().sweep_pending_cleanups(None).await {
      Ok(n) => n,
      Err(err) => {
        assert_eq!(err.code(), S3ErrCode::InvalidArgument);
        break;
      }
    };
    if r == 0 {
      assert!(n > 0 && n <= 31, "round 0 swept {n}");
    }
    swept += n;
  }
  assert_eq!(swept, 259);
  let page = obj
    .list_page(&ListPageReq::prefix("", 512))
    .await
    .expect("list");
  assert!(page.item_li.len() == 1 && page.item_li[0].key.as_str() == bad_blob_key);

  *obj.fail_key_substr.borrow_mut() = None;
  assert_eq!(sweep_ok!(bound2.store()), 1);
  assert_eq!(blob_count(&obj, 512).await, 0);
}

#[hio::test]
async fn ar22_01_inflight_sweep_cancels_on_stop_without_next_page_or_item() {
  let (kv, obj, ak, sk) = setup_sweep_env("ar22-stop", "ar22stp", b"secret-ar22-stop").await;
  stage_bucket_aborted_uploads(&kv, &obj, (&ak, &sk), "cancel-bkt", "k", 260, 1).await;
  let scans_at_pause = run_paused_sweep_and_stop(&kv, &obj).await;
  assert!(obj.delete_calls.get() == 1 && kv.scan_call_cnt() == scans_at_pause);
  assert_eq!(blob_count(&obj, 512).await, 259);
}

#[hio::test]
async fn ar22_01_sweep_corrupt_markers_discarded_and_some_bucket_uses_point_lookup() {
  let (kv, obj, ak, sk) = setup_sweep_env("ar22-cor", "ar22cor", b"secret-ar22-corrupt").await;
  stage_bucket_aborted_uploads(&kv, &obj, (&ak, &sk), "cor-bkt", "u1", 1, 1).await;

  let (mut bad_up, mut bad_bkt, other_mk) = (
    cleanup_upload_all_range().0,
    cleanup_bucket_all_range().0,
    cleanup_bucket_key(777),
  );
  bad_up.extend_from_slice(&[0x00, 0x01]);
  bad_bkt.extend_from_slice(&[0x00, 0x01]);
  put_kv_batches(
    &kv,
    vec![
      (bad_up.clone(), vec![1]),
      (bad_bkt.clone(), vec![1]),
      (other_mk.clone(), vec![1]),
    ],
  )
  .await;

  let bound2 = bind_test(kv.clone(), obj.clone(), None, Shutdown::new());
  let (scans0, store2) = (kv.scan_call_cnt(), bound2.store());
  assert_eq!(
    store2.sweep_pending_cleanups(Some(888)).await.expect("pt"),
    0
  );
  assert!(kv.scan_call_cnt() == scans0 + 1 && kv_get(&kv, &other_mk).await == Some(vec![1]));

  assert_eq!(sweep_ok!(store2), 2);
  assert!(kv_get(&kv, &bad_up).await.is_none() && kv_get(&kv, &bad_bkt).await.is_none());
  assert_drained(&kv, &obj, &other_mk, None).await;
}

#[hio::test]
async fn ar32_01_single_upload_300_parts_cancels_after_first_delete_and_preserves_marker() {
  let (kv, obj, ak, sk) = setup_sweep_env("ar32-300", "ar32300", b"secret-ar32-300parts").await;
  stage_bucket_aborted_uploads(&kv, &obj, (&ak, &sk), "big-bkt", "obj300", 1, 300).await;

  let mk = kv_scan(&kv, cleanup_upload_all_range()).await[0]
    .key
    .clone();
  let _ = run_paused_sweep_and_stop(&kv, &obj).await;
  assert!(obj.delete_calls.get() == 1 && kv_get(&kv, &mk).await.is_some());
  assert_eq!(blob_count(&obj, 512).await, 299);

  let bound2 = bind_test(kv.clone(), obj.clone(), None, Shutdown::new());
  assert_eq!(sweep_ok!(bound2.store()), 1);
  assert_drained(&kv, &obj, &mk, None).await;
}

#[hio::test]
async fn ar32_01_rolling_cursor_advances_past_8192_failing_prefix_and_reclaims_tail() {
  let (kv, obj, ak, sk) = setup_sweep_env("ar32-cur", "ar32cur", b"secret-ar32-cursor").await;
  stage_bucket_aborted_uploads(&kv, &obj, (&ak, &sk), "tail-bkt", "valid-tail", 1, 1).await;

  let tail_mk = kv_scan(&kv, cleanup_upload_all_range()).await[0]
    .key
    .clone();
  seed_failing_upload_prefix(&kv, 8250, &tail_mk).await;
  *obj.fail_key_substr.borrow_mut() = Some(String::from("fail-part"));
  let bound = bind_test(kv.clone(), obj.clone(), None, Shutdown::new());
  assert_eq!(sweep_err!(bound.store()), S3ErrCode::InvalidArgument);
  assert_eq!(blob_count(&obj, 64).await, 1);

  sweep_until_ok!(bound.store(), 300);
  assert_drained(&kv, &obj, &tail_mk, None).await;
  assert_eq!(sweep_err!(bound.store()), S3ErrCode::InvalidArgument);
}

#[hio::test]
async fn ar42_01_shared_quota_cursors_isolated_and_scan_error_preserves_cursor() {
  let quota = Rc::new(S3QuotaLedger::default());
  let (kv_a, obj_a) = (FailScanKvStore::new(), FailDeleteObjStore::new());
  let (kv_b, obj_b) = (MemKvStore::new(), FailDeleteObjStore::new());
  let (u_a, u_b) = (
    Rc::new(S3UsageAccumulator::default()),
    Rc::new(S3UsageAccumulator::default()),
  );
  let s_a =
    S3Store::new_with_hooks(kv_a.clone(), obj_a.clone(), u_a, Rc::clone(&quota)).expect("a");
  let s_b = S3Store::new_with_hooks(kv_b.clone(), obj_b.clone(), u_b, quota).expect("b");

  let tail_a_mk = seed_tail_upload(&kv_a.inner, &obj_a, 8250, "mp/tail-a").await;
  let _ = seed_tail_upload(&kv_b, &obj_b, 8250, "mp/tail-b").await;
  assert!(
    sweep_err!(s_a) == S3ErrCode::InvalidArgument && sweep_err!(s_b) == S3ErrCode::InvalidArgument
  );
  sweep_until_ok!(s_b, 300);
  drop(s_b);

  kv_a.fail_on_nth_scan.set(1);
  assert!(sweep_err!(s_a) == S3ErrCode::ServiceUnavailable && kv_a.fail_on_nth_scan.get() == 0);
  sweep_until_ok!(s_a, 300);
  assert_drained(&kv_a.inner, &obj_a, &tail_a_mk, None).await;
}

#[hio::test]
async fn ar42_01_retired_bucket_budget_bounded_and_corrupt_upload_discarded() {
  let (kv, obj, store) = mem_store!();
  let bid = 42u64;
  put_obj(&obj, "mp/retired-good", b"blob").await;
  let (bkt_mk, mut items) = (cleanup_bucket_key(bid), Vec::with_capacity(35 * 256 + 4));
  items.extend([
    (bkt_mk.clone(), Vec::new()),
    (mp_upload_key(bid, "bad-up"), vec![0xff, 0x00, 0xfe]),
    (mp_upload_key(bid, "good-up"), up_rec!(bid, "good-up")),
    (
      mp_part_key(bid, "good-up", 1),
      part_rec_val(1, "mp/retired-good"),
    ),
  ]);
  items.extend((0..(35 * 256usize)).map(|i| {
    (
      mp_upload_index_key(bid, &format!("k-{i:05}"), "u1"),
      vec![1],
    )
  }));
  put_kv_batches(&kv, items).await;

  let b0 = kv.scan_call_cnt();
  assert!(sweep_ok!(store) == 0 && kv.scan_call_cnt() - b0 <= 64);
  assert!(kv_get(&kv, &bkt_mk).await.is_some());
  for u in ["bad-up", "good-up"] {
    assert_eq!(kv_get(&kv, &mp_upload_key(bid, u)).await, None);
  }
  assert_eq!(blob_count(&obj, 16).await, 0);
  assert_eq!(sweep_ok!(store), 1);
  assert_drained(&kv, &obj, &bkt_mk, Some(mp_upload_index_bucket_range(bid))).await;
}

#[hio::test]
async fn ar52_01_40_page_part_drain_bounded_and_resumes() {
  let (kv, obj, store) = mem_store!();
  let (bid, uid) = (55u64, "huge-40p");
  put_obj(&obj, "mp/huge-blob", b"p1").await;
  let (mk, inline, mut items) = (
    cleanup_upload_key(bid, uid),
    part_rec_val(2, ""),
    Vec::with_capacity(40 * 256 + 1),
  );
  items.extend([
    (mk.clone(), Vec::new()),
    (mp_part_key(bid, uid, 1), part_rec_val(1, "mp/huge-blob")),
  ]);
  items.extend((2..=(40 * 256u32)).map(|pn| (mp_part_key(bid, uid, pn), inline.clone())));
  put_kv_batches(&kv, items).await;

  let b0 = kv.scan_call_cnt();
  assert!(
    sweep_ok!(store) == 0 && kv.scan_call_cnt() - b0 <= 64 && kv_get(&kv, &mk).await.is_some()
  );
  assert_eq!(sweep_ok!(store), 1);
  assert_drained(&kv, &obj, &mk, Some(mp_part_range(bid, uid))).await;
}

#[hio::test]
async fn ar52_01_corrupt_part_and_invalid_obj_key_discarded_without_blocking() {
  let (kv, obj, store) = mem_store!();
  let (bid, uid) = (66u64, "bad-parts");
  put_obj(&obj, "mp/good-part-3", b"ok").await;
  let mk = cleanup_upload_key(bid, uid);
  let items = vec![
    (mk.clone(), Vec::new()),
    (mp_part_key(bid, uid, 1), vec![0xff, 0x00, 0xaa]),
    (mp_part_key(bid, uid, 2), part_rec_val(2, "/bad//obj")),
    (mp_part_key(bid, uid, 3), part_rec_val(3, "mp/good-part-3")),
  ];
  put_kv_batches(&kv, items).await;
  assert_eq!(sweep_ok!(store), 1);
  assert_drained(&kv, &obj, &mk, Some(mp_part_range(bid, uid))).await;
}

#[hio::test]
async fn ar52_01_page2_scan_error_resumes_from_page2_without_rescanning_page1() {
  let (kv, obj) = (FailScanKvStore::new(), FailDeleteObjStore::new());
  let store = S3Store::new(kv.clone(), obj.clone()).expect("store");
  let tail_mk = seed_tail_upload(&kv.inner, &obj, 280, "mp/page2-tail").await;
  for _ in 0..9 {
    assert_eq!(sweep_err!(store), S3ErrCode::InvalidArgument);
  }
  *kv.fail_prefix.borrow_mut() = cleanup_upload_all_range().0;
  kv.fail_on_nth_scan.set(1);
  assert_eq!(sweep_err!(store), S3ErrCode::ServiceUnavailable);
  assert_eq!(kv.fail_on_nth_scan.get(), 0);
  kv.scan_starts.borrow_mut().clear();
  assert_eq!(sweep_ok!(store), 1);
  assert!(kv.scan_starts.borrow()[0] > cleanup_upload_key(0, "fail-00255"));
  assert_drained(&kv.inner, &obj, &tail_mk, None).await;
}

async fn seed_ar62_10part(
  kv: &MemKvStore,
  obj: &FailDeleteObjStore,
  bid: u64,
  bkt: bool,
) -> Vec<u8> {
  let tail_mk = if bkt {
    cleanup_bucket_key(bid)
  } else {
    cleanup_upload_key(bid, "ar62-255")
  };
  let mut items = Vec::with_capacity(256 * 11 + 1);
  if bkt {
    items.push((tail_mk.clone(), Vec::new()));
  }
  for i in 0..256u32 {
    let uid = format!("ar62-{i:03}");
    items.push(if bkt {
      (mp_upload_key(bid, &uid), up_rec!(bid, &uid))
    } else {
      (cleanup_upload_key(bid, &uid), Vec::new())
    });
    for pn in 1..=10u32 {
      let ok = format!("mp/{bid}-{uid}-{pn}");
      put_obj(obj, &ok, b"p").await;
      items.push((mp_part_key(bid, &uid, pn), part_rec_val(pn, &ok)));
    }
  }
  put_kv_batches(kv, items).await;
  tail_mk
}

#[hio::test]
async fn ar62_01_nonfull_part_pages_respect_round_scan_budget() {
  let (kv, obj, store) = mem_store!();
  let (last_up, b0) = (
    seed_ar62_10part(&kv, &obj, 70, false).await,
    kv.scan_call_cnt(),
  );
  assert!(sweep_ok!(store) < 256 && kv.scan_call_cnt() - b0 <= 33);
  assert!(kv_get(&kv, &last_up).await.is_some());

  let (bkt_mk, b1) = (
    seed_ar62_10part(&kv, &obj, 71, true).await,
    kv.scan_call_cnt(),
  );
  assert!(sweep_ok!(store) < 256 && kv.scan_call_cnt() - b1 <= 64);
  assert!(kv_get(&kv, &bkt_mk).await.is_some());

  for _ in 0..32 {
    if sweep_ok!(store) == 0 && kv_get(&kv, &bkt_mk).await.is_none() {
      break;
    }
  }
  assert_drained(&kv, &obj, &bkt_mk, Some(cleanup_upload_all_range())).await;
}
