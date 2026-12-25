//! Regression tests for AR13_01 (20 KiB policy limit + O(1) duplicate-key set) and
//! AR13_03 (BoundS3Server early-exit sweep shutdown + paginated failure-isolated sweep).

mod common;

use core::{
  cell::{Cell, RefCell},
  future::Future,
  net::SocketAddr,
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
    cleanup_upload_all_range, cleanup_upload_key, mp_part_key, mp_upload_index_bucket_range,
    mp_upload_index_key, mp_upload_key, push_unique_fence,
  },
  xml::xml_tag,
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
use common::{send_signed, setup_tenant_owner};
use hio::{
  spawn_local,
  time::{sleep, timeout},
};

#[derive(Clone)]
struct FailDeleteObjStore {
  inner: MemObjStore,
  recorded_puts: Rc<RefCell<Vec<String>>>,
  fail_key_substr: Rc<RefCell<Option<String>>>,
  delete_calls: Rc<Cell<usize>>,
  delete_started: Rc<RefCell<Option<Shutdown>>>,
  delete_resume: Rc<RefCell<Option<Shutdown>>>,
}

impl FailDeleteObjStore {
  fn new() -> Self {
    Self {
      inner: MemObjStore::new(),
      recorded_puts: Rc::new(RefCell::new(Vec::new())),
      fail_key_substr: Rc::new(RefCell::new(None)),
      delete_calls: Rc::new(Cell::new(0)),
      delete_started: Rc::new(RefCell::new(None)),
      delete_resume: Rc::new(RefCell::new(None)),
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
    if let Some(started) = self.delete_started.borrow_mut().take() {
      started.trigger();
    }
    let resume = self.delete_resume.borrow_mut().take();
    if let Some(gate) = resume {
      gate.wait().await;
    }
    if self.should_fail(key) {
      return Err(ObjErr::InvalidKey);
    }
    self.inner.delete(key).await
  }
  async fn delete_if_version(&self, key: &ObjKey, expected_version: u64) -> ObjResult<bool> {
    if self.should_fail(key) {
      return Err(ObjErr::InvalidKey);
    }
    self.inner.delete_if_version(key, expected_version).await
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
  fail_next_scan: Rc<Cell<bool>>,
}

impl FailScanKvStore {
  fn new() -> Self {
    Self {
      inner: MemKvStore::new(),
      fail_next_scan: Rc::new(Cell::new(false)),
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
    if self.fail_next_scan.replace(false) {
      return Err(KvErr::LockTimeout);
    }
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
  let kv = MemKvStore::new();
  let obj = MemObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (_tid, _owner, ak, sk) =
    setup_tenant_owner(&plane, "ar13-pol", "ar13pol", b"secret-ar13-policy").await;

  let stop = Shutdown::new();
  let bound = bind_test(kv, obj, None, stop.clone());
  let addr = bound.local_addr().expect("local_addr");
  let srv = spawn_local(async move { bound.serve().await });

  let host = addr.to_string();
  let creds = (ak.as_str(), sk.as_slice());
  assert_eq!(
    send_signed(addr, &host, "PUT", "/pol-bkt", creds, &[], b"")
      .await
      .status,
    200
  );

  macro_rules! put_pol {
    ($body:expr) => {
      send_signed(addr, &host, "PUT", "/pol-bkt?policy", creds, &[], $body).await
    };
  }
  let mut over = String::from(
    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::pol-bkt/*","Condition":{"StringEquals":{"aws:Referer":[""#,
  );
  while over.len() < 21 * 1024 {
    over.push('a');
  }
  over.push_str(r#""]}}}],"Pad":"end"}"#);
  let r_over = put_pol!(over.as_bytes());
  assert_eq!(r_over.status, 400);
  assert!(r_over.body_str().contains("<Code>MalformedPolicy</Code>"));

  let r_raw = put_pol!(&vec![0xffu8; 21 * 1024]);
  assert_eq!(r_raw.status, 400);
  assert!(r_raw.body_str().contains("exceeds 20 KiB limit"));

  let mut many = String::from(
    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"AWS":"123456789012"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::pol-bkt/*","Condition":{"StringEquals":{"#,
  );
  let mut idx = 0usize;
  while many.len() < 18 * 1024 {
    if idx > 0 {
      many.push(',');
    }
    many.push_str(&format!(r#""k{idx}":1"#));
    idx += 1;
  }
  many.push_str(r#"}}}]}"#);
  assert!(many.len() <= 20 * 1024 && idx > 1400);
  let r_many = put_pol!(many.as_bytes());
  assert_eq!(
    r_many.status,
    204,
    "unexpected status: {}",
    r_many.body_str()
  );
  assert!(r_many.header("x-amz-request-id").is_some());

  let dup = many.replacen(r#""k10":1"#, r#""k0":1"#, 1);
  let r_dup = put_pol!(dup.as_bytes());
  assert_eq!(r_dup.status, 400);
  assert!(r_dup.body_str().contains("duplicate key"));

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
  let flag = bound.shutdown_flag();
  let srv = spawn_local(async move { bound.serve().await });

  sleep(Duration::from_millis(20)).await;
  // Trigger HTTP server exit directly without calling external stop.trigger().
  flag.set();

  timeout(Duration::from_millis(500), srv)
    .await
    .expect("serve() must exit within 500ms rather than hanging on sweep_task")
    .expect("serve task must not panic")
    .expect("unexpected serve IO error");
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
  bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr"),
    kv,
    obj,
    S3GatewayCfg {
      max_skew_secs: None,
      cleanup_sweep_interval: interval,
      ..S3GatewayCfg::default()
    },
    stop,
  )
  .expect("bind")
}

async fn put_kv_batches<B: KvStore>(kv: &B, mut items: Vec<(Vec<u8>, Vec<u8>)>) {
  while !items.is_empty() {
    let chunk_len = items.len().min(128);
    let mut txn = kv.begin(None).await.expect("begin");
    let mut fences = Vec::new();
    for (k, v) in items.drain(..chunk_len) {
      push_unique_fence(kv, &mut fences, &k).expect("fence");
      txn.put(k, v).expect("put");
    }
    txn.commit(&fences, None).await.expect("commit");
  }
}

async fn seed_failing_upload_prefix<B: KvStore>(kv: &B, count: usize, tail_key: &[u8]) {
  let fail_part_val = icode::encode(&MultipartPartRecord {
    part_number: 1,
    obj_key: String::from("mp/fail-part"),
    ..Default::default()
  });
  let mut items = Vec::with_capacity(count * 2);
  for i in 0..count {
    let uid = format!("fail-{i:05}");
    let mk = cleanup_upload_key(0, &uid);
    assert!(mk.as_slice() < tail_key);
    items.push((mk, vec![1]));
    items.push((mp_part_key(0, &uid, 1), fail_part_val.clone()));
  }
  put_kv_batches(kv, items).await;
}

async fn setup_sweep_env(
  tenant_name: &str,
  slug: &str,
  secret: &[u8],
) -> (MemKvStore, FailDeleteObjStore, String, Vec<u8>) {
  let kv = MemKvStore::new();
  let obj = FailDeleteObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (_tid, _owner, ak, sk) = setup_tenant_owner(&plane, tenant_name, slug, secret).await;
  (kv, obj, ak, sk)
}

async fn stage_aborted_upload(
  addr: SocketAddr,
  host: &str,
  creds: (&str, &[u8]),
  obj_path: &str,
  parts: u32,
  part_data: &[u8],
) {
  let init = send_signed(
    addr,
    host,
    "POST",
    &format!("{obj_path}?uploads"),
    creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(init.status, 200);
  let uid = xml_tag(init.body_str(), "UploadId").expect("uid");
  for part_num in 1..=parts {
    let p = format!("{obj_path}?partNumber={part_num}&uploadId={uid}");
    let up = send_signed(addr, host, "PUT", &p, creds, &[], part_data).await;
    assert_eq!(up.status, 200);
    assert!(up.header("etag").is_some());
  }
  let p = format!("{obj_path}?uploadId={uid}");
  assert_eq!(
    send_signed(addr, host, "DELETE", &p, creds, &[], b"")
      .await
      .status,
    204
  );
}

async fn stage_bucket_aborted_uploads(
  kv: &MemKvStore,
  obj: &FailDeleteObjStore,
  creds: (&str, &[u8]),
  bucket: &str,
  key_prefix: &str,
  upload_cnt: usize,
  parts: u32,
) {
  let stop = Shutdown::new();
  let bound = bind_test(kv.clone(), obj.clone(), None, stop.clone());
  let addr = bound.local_addr().expect("addr");
  let host = addr.to_string();
  let srv = spawn_local(async move { bound.serve().await });

  assert_eq!(
    send_signed(addr, &host, "PUT", &format!("/{bucket}"), creds, &[], b"")
      .await
      .status,
    200
  );
  *obj.fail_key_substr.borrow_mut() = Some(String::from("mp/"));
  let part_17k = vec![0x5au8; 17 * 1024];
  for i in 0..upload_cnt {
    let path = if upload_cnt == 1 {
      format!("/{bucket}/{key_prefix}")
    } else {
      format!("/{bucket}/{key_prefix}-{i:03}")
    };
    stage_aborted_upload(addr, &host, creds, &path, parts, &part_17k).await;
  }
  stop.trigger();
  srv.await.expect("stage join").expect("stage serve");
  *obj.fail_key_substr.borrow_mut() = None;
}

async fn run_paused_sweep_and_stop(kv: &MemKvStore, obj: &FailDeleteObjStore) -> u64 {
  obj.delete_calls.set(0);
  let entered = Shutdown::new();
  let resume = Shutdown::new();
  *obj.delete_started.borrow_mut() = Some(entered.clone());
  *obj.delete_resume.borrow_mut() = Some(resume.clone());

  let stop = Shutdown::new();
  let bound = bind_test(
    kv.clone(),
    obj.clone(),
    Some(Duration::from_millis(5)),
    stop.clone(),
  );
  let srv = spawn_local(async move { bound.serve().await });

  entered.wait().await;
  let scans_at_pause = kv.scan_call_cnt();
  stop.trigger();
  resume.trigger();

  timeout(Duration::from_millis(500), srv)
    .await
    .expect("serve stop timeout")
    .expect("serve join")
    .expect("serve error");
  scans_at_pause
}

async fn blob_count(obj: &FailDeleteObjStore, limit: usize) -> usize {
  obj
    .list_page(&ListPageReq::prefix("", limit))
    .await
    .expect("list")
    .item_li
    .len()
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

  assert_eq!(
    bound2
      .store()
      .sweep_pending_cleanups(None)
      .await
      .expect("sweep"),
    259
  );
  let mid_blobs = obj
    .list_page(&ListPageReq::prefix("", 512))
    .await
    .expect("list")
    .item_li;
  assert_eq!(mid_blobs.len(), 1);
  assert_eq!(mid_blobs[0].key.as_str(), bad_blob_key);

  *obj.fail_key_substr.borrow_mut() = None;
  assert_eq!(
    bound2
      .store()
      .sweep_pending_cleanups(None)
      .await
      .expect("second"),
    1
  );
  assert_eq!(blob_count(&obj, 512).await, 0);
}

#[hio::test]
async fn ar22_01_inflight_sweep_cancels_on_stop_without_next_page_or_item() {
  let (kv, obj, ak, sk) = setup_sweep_env("ar22-stop", "ar22stp", b"secret-ar22-stop").await;
  stage_bucket_aborted_uploads(&kv, &obj, (&ak, &sk), "cancel-bkt", "k", 260, 1).await;
  let scans_at_pause = run_paused_sweep_and_stop(&kv, &obj).await;
  assert_eq!(obj.delete_calls.get(), 1);
  assert_eq!(kv.scan_call_cnt(), scans_at_pause);
  assert_eq!(blob_count(&obj, 512).await, 259);
}

#[hio::test]
async fn ar22_01_sweep_corrupt_markers_discarded_and_some_bucket_uses_point_lookup() {
  let (kv, obj, ak, sk) = setup_sweep_env("ar22-cor", "ar22cor", b"secret-ar22-corrupt").await;
  stage_bucket_aborted_uploads(&kv, &obj, (&ak, &sk), "cor-bkt", "u1", 1, 1).await;

  let (mut bad_up, _) = cleanup_upload_all_range();
  bad_up.extend_from_slice(&[0x00, 0x01]);
  let (mut bad_bkt, _) = cleanup_bucket_all_range();
  bad_bkt.extend_from_slice(&[0x00, 0x01]);
  let other_bkt_marker = cleanup_bucket_key(777);
  put_kv_batches(
    &kv,
    vec![
      (bad_up.clone(), vec![1]),
      (bad_bkt.clone(), vec![1]),
      (other_bkt_marker.clone(), vec![1]),
    ],
  )
  .await;

  let bound2 = bind_test(kv.clone(), obj.clone(), None, Shutdown::new());
  let scans_before = kv.scan_call_cnt();
  assert_eq!(
    bound2
      .store()
      .sweep_pending_cleanups(Some(888))
      .await
      .expect("point"),
    0
  );
  assert_eq!(kv.scan_call_cnt(), scans_before + 1);
  assert_eq!(
    kv.get(&other_bkt_marker, None, None).await.expect("get"),
    Some(vec![1])
  );

  assert_eq!(
    bound2
      .store()
      .sweep_pending_cleanups(None)
      .await
      .expect("full"),
    2
  );
  assert_eq!(kv.get(&bad_up, None, None).await.expect("get"), None);
  assert_eq!(kv.get(&bad_bkt, None, None).await.expect("get"), None);
  assert_eq!(
    kv.get(&other_bkt_marker, None, None).await.expect("get"),
    None
  );
  assert_eq!(blob_count(&obj, 64).await, 0);
}

#[hio::test]
async fn ar32_01_single_upload_300_parts_cancels_after_first_delete_and_preserves_marker() {
  let (kv, obj, ak, sk) = setup_sweep_env("ar32-300", "ar32300", b"secret-ar32-300parts").await;
  stage_bucket_aborted_uploads(&kv, &obj, (&ak, &sk), "big-bkt", "obj300", 1, 300).await;

  let (us, ue) = cleanup_upload_all_range();
  let markers = kv
    .scan(&KeyRange::forward(us, ue, 16), None, None)
    .await
    .expect("scan");
  assert_eq!(markers.len(), 1);
  let marker_key = markers[0].key.clone();

  let _ = run_paused_sweep_and_stop(&kv, &obj).await;
  assert_eq!(obj.delete_calls.get(), 1);
  assert!(
    kv.get(&marker_key, None, None)
      .await
      .expect("get")
      .is_some()
  );
  assert_eq!(blob_count(&obj, 512).await, 299);

  let bound2 = bind_test(kv.clone(), obj.clone(), None, Shutdown::new());
  assert_eq!(
    bound2
      .store()
      .sweep_pending_cleanups(None)
      .await
      .expect("resume"),
    1
  );
  assert_eq!(kv.get(&marker_key, None, None).await.expect("get"), None);
  assert_eq!(blob_count(&obj, 512).await, 0);
}

#[hio::test]
async fn ar32_01_rolling_cursor_advances_past_8192_failing_prefix_and_reclaims_tail() {
  let (kv, obj, ak, sk) = setup_sweep_env("ar32-cur", "ar32cur", b"secret-ar32-cursor").await;
  stage_bucket_aborted_uploads(&kv, &obj, (&ak, &sk), "tail-bkt", "valid-tail", 1, 1).await;

  let (us, ue) = cleanup_upload_all_range();
  let tail_markers = kv
    .scan(&KeyRange::forward(us, ue, 16), None, None)
    .await
    .expect("scan");
  assert_eq!(tail_markers.len(), 1);
  let tail_mk = tail_markers[0].key.clone();
  seed_failing_upload_prefix(&kv, 8250, &tail_mk).await;

  *obj.fail_key_substr.borrow_mut() = Some(String::from("fail-part"));
  let bound = bind_test(kv.clone(), obj.clone(), None, Shutdown::new());
  assert_eq!(sweep_err(bound.store()).await, S3ErrCode::InvalidArgument);
  assert_eq!(blob_count(&obj, 64).await, 1);

  assert_eq!(sweep_ok(bound.store()).await, 1);
  assert_eq!(kv.get(&tail_mk, None, None).await.expect("get"), None);
  assert_eq!(blob_count(&obj, 64).await, 0);
  assert_eq!(sweep_err(bound.store()).await, S3ErrCode::InvalidArgument);
}

async fn sweep_ok<B, O>(store: &S3Store<B, O>) -> usize
where
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
{
  store.sweep_pending_cleanups(None).await.expect("sweep ok")
}

async fn sweep_err<B, O>(store: &S3Store<B, O>) -> S3ErrCode
where
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
{
  store
    .sweep_pending_cleanups(None)
    .await
    .expect_err("sweep err")
    .code()
}

#[hio::test]
async fn ar42_01_shared_quota_cursors_isolated_and_scan_error_preserves_cursor() {
  let shared_quota = Rc::new(S3QuotaLedger::default());
  let (kv_a, obj_a) = (FailScanKvStore::new(), FailDeleteObjStore::new());
  let (kv_b, obj_b) = (MemKvStore::new(), FailDeleteObjStore::new());
  let usage_a = Rc::new(S3UsageAccumulator::default());
  let usage_b = Rc::new(S3UsageAccumulator::default());
  let store_a = S3Store::new_with_hooks(
    kv_a.clone(),
    obj_a.clone(),
    usage_a,
    Rc::clone(&shared_quota),
  )
  .expect("a");
  let store_b =
    S3Store::new_with_hooks(kv_b.clone(), obj_b.clone(), usage_b, shared_quota).expect("b");

  for (kv_ref, obj_ref, tail) in [
    (&kv_a.inner, &obj_a, "mp/tail-a"),
    (&kv_b, &obj_b, "mp/tail-b"),
  ] {
    obj_ref
      .put(
        &ObjKey::parse(tail).expect("k"),
        b"tail",
        PutCond::default(),
      )
      .await
      .expect("put");
    let tail_mk = cleanup_upload_key(9, tail);
    seed_failing_upload_prefix(kv_ref, 8250, &tail_mk).await;
    let rec = MultipartPartRecord {
      part_number: 1,
      obj_key: tail.to_owned(),
      ..Default::default()
    };
    put_kv_batches(
      kv_ref,
      vec![
        (tail_mk, vec![1]),
        (mp_part_key(9, tail, 1), icode::encode(&rec)),
      ],
    )
    .await;
    *obj_ref.fail_key_substr.borrow_mut() = Some(String::from("fail-part"));
  }

  assert_eq!(sweep_err(&store_a).await, S3ErrCode::InvalidArgument);
  assert_eq!(sweep_err(&store_b).await, S3ErrCode::InvalidArgument);
  assert_eq!(sweep_ok(&store_b).await, 1);
  drop(store_b);

  // Inject transient kv.scan error on store_a; cursor must stay past failing prefix instead of resetting to start.
  kv_a.fail_next_scan.set(true);
  assert_eq!(sweep_err(&store_a).await, S3ErrCode::ServiceUnavailable);
  assert!(!kv_a.fail_next_scan.get());

  assert_eq!(sweep_ok(&store_a).await, 1);
  assert_eq!(
    kv_a
      .get(&cleanup_upload_key(9, "mp/tail-a"), None, None)
      .await
      .expect("get"),
    None
  );
  assert_eq!(blob_count(&obj_a, 16).await, 0);
}

#[hio::test]
async fn ar42_01_retired_bucket_budget_bounded_and_corrupt_upload_discarded() {
  let kv = MemKvStore::new();
  let obj = FailDeleteObjStore::new();
  let store = S3Store::new(kv.clone(), obj.clone()).expect("store");
  let bid = 42u64;
  let ok_key = ObjKey::parse("mp/retired-good").expect("ok");
  obj
    .put(&ok_key, b"blob", PutCond::default())
    .await
    .expect("put");

  let mut items = Vec::with_capacity(35 * 256 + 4);
  let up_rec = MultipartUploadRecord {
    bucket_id: bid,
    upload_id: String::from("good-up"),
    key: String::from("obj"),
    ..Default::default()
  };
  let part_rec = MultipartPartRecord {
    part_number: 1,
    obj_key: String::from("mp/retired-good"),
    ..Default::default()
  };
  items.push((cleanup_bucket_key(bid), Vec::new()));
  items.push((mp_upload_key(bid, "bad-up"), vec![0xff, 0x00, 0xfe]));
  items.push((mp_upload_key(bid, "good-up"), icode::encode(&up_rec)));
  items.push((mp_part_key(bid, "good-up", 1), icode::encode(&part_rec)));
  for i in 0..(35 * 256usize) {
    items.push((
      mp_upload_index_key(bid, &format!("k-{i:05}"), "u1"),
      vec![1],
    ));
  }
  put_kv_batches(&kv, items).await;

  let scans_before = kv.scan_call_cnt();
  assert_eq!(sweep_ok(&store).await, 0);
  let scans_round1 = kv.scan_call_cnt() - scans_before;
  assert!(
    scans_round1 <= 64,
    "single round must cap scans <= 64, got {scans_round1}"
  );
  assert!(
    kv.get(&cleanup_bucket_key(bid), None, None)
      .await
      .expect("get")
      .is_some()
  );
  assert_eq!(
    kv.get(&mp_upload_key(bid, "bad-up"), None, None)
      .await
      .expect("bad"),
    None
  );
  assert_eq!(
    kv.get(&mp_upload_key(bid, "good-up"), None, None)
      .await
      .expect("good"),
    None
  );
  assert_eq!(blob_count(&obj, 16).await, 0);

  // Round 2 finishes remaining 5 pages of mp_upload_index and retires bucket cleanly.
  assert_eq!(sweep_ok(&store).await, 1);
  assert_eq!(
    kv.get(&cleanup_bucket_key(bid), None, None)
      .await
      .expect("marker"),
    None
  );
  let (is, ie) = mp_upload_index_bucket_range(bid);
  assert!(
    kv.scan(&KeyRange::forward(is, ie, 16), None, None)
      .await
      .expect("idx")
      .is_empty()
  );
}
