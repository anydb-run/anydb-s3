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
  S3GatewayCfg, bind_s3_gateway,
  error::S3ErrCode,
  meta::{
    MultipartPartRecord, cleanup_bucket_all_range, cleanup_bucket_key, cleanup_upload_all_range,
    cleanup_upload_key, mp_part_key, push_unique_fence,
  },
};
use anydb_spi_kv::{KeyRange, KvStore, KvTxn};
use anydb_spi_obj::{
  ListPage, ListPageReq, ObjData, ObjErr, ObjKey, ObjMeta, ObjResult, ObjStore, ObjStreamStore,
  PutCond, RangeSpec, StreamGetReq, StreamPutInit,
};
use anydb_spi_type::{EngineMask, Epoch};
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
}

impl ObjStore for FailDeleteObjStore {
  async fn put(&self, key: &ObjKey, data: &[u8], cond: PutCond) -> ObjResult<ObjMeta> {
    self
      .recorded_puts
      .borrow_mut()
      .push(key.as_str().to_owned());
    self.inner.put(key, data, cond).await
  }

  async fn get(&self, key: &ObjKey) -> ObjResult<ObjData> {
    self.inner.get(key).await
  }

  async fn range_read(&self, key: &ObjKey, range: RangeSpec) -> ObjResult<Vec<u8>> {
    self.inner.range_read(key, range).await
  }

  async fn head(&self, key: &ObjKey) -> ObjResult<ObjMeta> {
    self.inner.head(key).await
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
    if let Some(sub) = self.fail_key_substr.borrow().as_deref()
      && key.as_str().contains(sub)
    {
      return Err(ObjErr::InvalidKey);
    }
    self.inner.delete(key).await
  }

  async fn delete_if_version(&self, key: &ObjKey, expected_version: u64) -> ObjResult<bool> {
    if let Some(sub) = self.fail_key_substr.borrow().as_deref()
      && key.as_str().contains(sub)
    {
      return Err(ObjErr::InvalidKey);
    }
    self.inner.delete_if_version(key, expected_version).await
  }

  async fn list_page(&self, req: &ListPageReq) -> ObjResult<ListPage> {
    self.inner.list_page(req).await
  }

  async fn fence_epoch(&self, scope: &str, epoch: Epoch) -> ObjResult<Epoch> {
    self.inner.fence_epoch(scope, epoch).await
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

fn xml_tag(xml: &str, tag: &str) -> Option<String> {
  let open = format!("<{tag}>");
  let close = format!("</{tag}>");
  let s = xml.find(&open)? + open.len();
  let e = xml[s..].find(&close)? + s;
  Some(xml[s..e].to_owned())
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
  let cfg = S3GatewayCfg {
    max_skew_secs: None,
    cleanup_sweep_interval: None,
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
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });

  let host = addr.to_string();
  let creds = (ak.as_str(), sk.as_slice());
  assert_eq!(
    send_signed(addr, &host, "PUT", "/pol-bkt", creds, &[], b"")
      .await
      .status,
    200
  );

  // 1. Valid JSON exceeding 20 KiB (21 KiB) -> 400 MalformedPolicy.
  let mut over_policy = String::from(
    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::pol-bkt/*","Condition":{"StringEquals":{"aws:Referer":[""#,
  );
  while over_policy.len() < 21 * 1024 {
    over_policy.push('a');
  }
  over_policy.push_str(r#""]}}}],"Pad":"end"}"#);
  assert!(over_policy.len() > 20 * 1024);
  let r_over = send_signed(
    addr,
    &host,
    "PUT",
    "/pol-bkt?policy",
    creds,
    &[],
    over_policy.as_bytes(),
  )
  .await;
  assert_eq!(r_over.status, 400);
  assert!(r_over.body_str().contains("<Code>MalformedPolicy</Code>"));

  // 2. Non-UTF8 / non-JSON > 20 KiB -> hits size check BEFORE UTF-8 decoding or JSON parsing.
  let raw_garbage = vec![0xffu8; 21 * 1024];
  let r_raw = send_signed(
    addr,
    &host,
    "PUT",
    "/pol-bkt?policy",
    creds,
    &[],
    &raw_garbage,
  )
  .await;
  assert_eq!(r_raw.status, 400);
  assert!(r_raw.body_str().contains("exceeds 20 KiB limit"));

  // 3. ~19 KiB policy with > 1,400 unique keys parses linearly (204), duplicate key rejected (400).
  let mut many_keys = String::from(
    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"AWS":"123456789012"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::pol-bkt/*","Condition":{"StringEquals":{"#,
  );
  let mut idx = 0usize;
  while many_keys.len() < 18 * 1024 {
    if idx > 0 {
      many_keys.push(',');
    }
    many_keys.push_str(&format!(r#""k{idx}":1"#));
    idx += 1;
  }
  many_keys.push_str(r#"}}}]}"#);
  assert!(many_keys.len() <= 20 * 1024);
  assert!(idx > 1400);
  let r_many = send_signed(
    addr,
    &host,
    "PUT",
    "/pol-bkt?policy",
    creds,
    &[],
    many_keys.as_bytes(),
  )
  .await;
  assert_eq!(
    r_many.status,
    204,
    "unexpected status: {}",
    r_many.body_str()
  );
  assert!(r_many.header("x-amz-request-id").is_some());

  let dup_policy = many_keys.replacen(r#""k10":1"#, r#""k0":1"#, 1);
  let r_dup = send_signed(
    addr,
    &host,
    "PUT",
    "/pol-bkt?policy",
    creds,
    &[],
    dup_policy.as_bytes(),
  )
  .await;
  assert_eq!(r_dup.status, 400);
  assert!(r_dup.body_str().contains("duplicate key"));

  stop.trigger();
  let _ = srv.await;
  sleep(Duration::from_millis(10)).await;
}

#[hio::test]
async fn bound_server_early_exit_without_stop_trigger_wakes_sweep_task() {
  let kv = MemKvStore::new();
  let obj = MemObjStore::new();
  let stop = Shutdown::new();
  let cfg = S3GatewayCfg {
    max_skew_secs: None,
    cleanup_sweep_interval: Some(Duration::from_secs(60)),
    ..S3GatewayCfg::default()
  };
  let bound =
    bind_s3_gateway("127.0.0.1:0".parse().expect("addr"), kv, obj, cfg, stop).expect("bind");
  let flag = bound.shutdown_flag();
  let srv = spawn_local(async move { bound.serve().await });

  sleep(Duration::from_millis(20)).await;
  // Trigger HTTP server exit directly without calling external stop.trigger().
  flag.set();

  let exit_res = timeout(Duration::from_millis(500), srv)
    .await
    .expect("serve() must exit within 500ms rather than hanging on sweep_task");
  let () = exit_res
    .expect("serve task must not panic")
    .expect("unexpected serve IO error");
}

fn sweep_cfg(interval: Option<Duration>) -> S3GatewayCfg {
  S3GatewayCfg {
    max_skew_secs: None,
    cleanup_sweep_interval: interval,
    ..S3GatewayCfg::default()
  }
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
    let up = send_signed(
      addr,
      host,
      "PUT",
      &format!("{obj_path}?partNumber={part_num}&uploadId={uid}"),
      creds,
      &[],
      part_data,
    )
    .await;
    assert_eq!(up.status, 200);
    assert!(up.header("etag").is_some());
  }
  let abort = send_signed(
    addr,
    host,
    "DELETE",
    &format!("{obj_path}?uploadId={uid}"),
    creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(abort.status, 204);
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
  let bound = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr"),
    kv.clone(),
    obj.clone(),
    sweep_cfg(None),
    stop.clone(),
  )
  .expect("bind");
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

  // Fail ONLY upload #0's exact part blob while uploads 1..259 across page boundary 256 succeed!
  let bad_blob_key = obj.recorded_puts.borrow()[0].clone();
  *obj.fail_key_substr.borrow_mut() = Some(bad_blob_key.clone());

  let bound2 = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr2"),
    kv,
    obj.clone(),
    sweep_cfg(None),
    Shutdown::new(),
  )
  .expect("bind2");

  assert_eq!(
    bound2
      .store()
      .sweep_pending_cleanups(None)
      .await
      .expect("sweep must isolate failing item #0 and sweep remaining 259"),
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
      .expect("second sweep"),
    1
  );
  assert_eq!(blob_count(&obj, 512).await, 0);
}

#[hio::test]
async fn ar22_01_inflight_sweep_cancels_on_stop_without_next_page_or_item() {
  let (kv, obj, ak, sk) = setup_sweep_env("ar22-stop", "ar22stp", b"secret-ar22-stop").await;
  stage_bucket_aborted_uploads(&kv, &obj, (&ak, &sk), "cancel-bkt", "k", 260, 1).await;
  obj.delete_calls.set(0);

  let entered = Shutdown::new();
  let resume = Shutdown::new();
  *obj.delete_started.borrow_mut() = Some(entered.clone());
  *obj.delete_resume.borrow_mut() = Some(resume.clone());

  let stop = Shutdown::new();
  let bound = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr2"),
    kv.clone(),
    obj.clone(),
    sweep_cfg(Some(Duration::from_millis(5))),
    stop.clone(),
  )
  .expect("bind2");
  let srv = spawn_local(async move { bound.serve().await });

  entered.wait().await;
  let scans_at_pause = kv.scan_call_cnt();
  stop.trigger();
  resume.trigger();

  let () = timeout(Duration::from_millis(500), srv)
    .await
    .expect("serve must stop promptly after active delete completes")
    .expect("serve task join")
    .expect("unexpected serve error during cancel");
  assert_eq!(
    obj.delete_calls.get(),
    1,
    "must not start deleting item #2..#260 after stop triggers"
  );
  assert_eq!(
    kv.scan_call_cnt(),
    scans_at_pause,
    "must not issue page #2 kv.scan after stop triggers"
  );
  assert_eq!(blob_count(&obj, 512).await, 259);
}

#[hio::test]
async fn ar22_01_sweep_corrupt_markers_discarded_and_some_bucket_uses_point_lookup() {
  let (kv, obj, ak, sk) = setup_sweep_env("ar22-cor", "ar22cor", b"secret-ar22-corrupt").await;
  stage_bucket_aborted_uploads(&kv, &obj, (&ak, &sk), "cor-bkt", "u1", 1, 1).await;

  // Insert corrupt upload & retired-bucket markers sorting before valid entries.
  let (mut bad_up, _) = cleanup_upload_all_range();
  bad_up.extend_from_slice(&[0x00, 0x01]);
  let (mut bad_bkt, _) = cleanup_bucket_all_range();
  bad_bkt.extend_from_slice(&[0x00, 0x01]);
  let other_bkt_marker = cleanup_bucket_key(777);

  let mut txn = kv.begin(None).await.expect("begin");
  let mut fences = Vec::new();
  for key in [&bad_up, &bad_bkt, &other_bkt_marker] {
    push_unique_fence(&kv, &mut fences, key).expect("fence");
    txn.put(key.clone(), vec![1]).expect("put");
  }
  txn.commit(&fences, None).await.expect("commit");

  let bound2 = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr2"),
    kv.clone(),
    obj.clone(),
    sweep_cfg(None),
    Shutdown::new(),
  )
  .expect("bind2");

  // Some(888) must use O(1) point lookup on cleanup_bucket_key(888), never scanning cleanup_bucket_all_range() containing 777.
  let scans_before = kv.scan_call_cnt();
  assert_eq!(
    bound2
      .store()
      .sweep_pending_cleanups(Some(888))
      .await
      .expect("some bucket point lookup"),
    0
  );
  assert_eq!(
    kv.scan_call_cnt(),
    scans_before + 1,
    "Some(bid) must only scan bucket upload cleanup markers and point-lookup retired bucket marker"
  );
  assert_eq!(
    kv.get(&other_bkt_marker, None, None).await.expect("get"),
    Some(vec![1])
  );

  // Full sweep discards both corrupt markers, cleans valid upload (u1), and cleans bucket 777.
  assert_eq!(
    bound2
      .store()
      .sweep_pending_cleanups(None)
      .await
      .expect("sweep discards corrupt and cleans valid"),
    2
  );
  assert_eq!(kv.get(&bad_up, None, None).await.expect("get bad_up"), None);
  assert_eq!(
    kv.get(&bad_bkt, None, None).await.expect("get bad_bkt"),
    None
  );
  assert_eq!(
    kv.get(&other_bkt_marker, None, None)
      .await
      .expect("get 777"),
    None
  );
  assert_eq!(blob_count(&obj, 64).await, 0);
}

#[hio::test]
async fn ar32_01_single_upload_300_parts_cancels_after_first_delete_and_preserves_marker() {
  let (kv, obj, ak, sk) = setup_sweep_env("ar32-300", "ar32300", b"secret-ar32-300parts").await;
  stage_bucket_aborted_uploads(&kv, &obj, (&ak, &sk), "big-bkt", "obj300", 1, 300).await;
  obj.delete_calls.set(0);

  let (us, ue) = cleanup_upload_all_range();
  let markers = kv
    .scan(&KeyRange::forward(us, ue, 16), None, None)
    .await
    .expect("scan marker");
  assert_eq!(markers.len(), 1);
  let marker_key = markers[0].key.clone();

  let entered = Shutdown::new();
  let resume = Shutdown::new();
  *obj.delete_started.borrow_mut() = Some(entered.clone());
  *obj.delete_resume.borrow_mut() = Some(resume.clone());

  let stop = Shutdown::new();
  let bound = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr2"),
    kv.clone(),
    obj.clone(),
    sweep_cfg(Some(Duration::from_millis(5))),
    stop.clone(),
  )
  .expect("bind2");
  let srv = spawn_local(async move { bound.serve().await });

  entered.wait().await;
  stop.trigger();
  resume.trigger();

  let () = timeout(Duration::from_millis(500), srv)
    .await
    .expect("serve must stop promptly inside single 300-part drain")
    .expect("serve task join")
    .expect("unexpected serve error during cancel");
  assert_eq!(
    obj.delete_calls.get(),
    1,
    "must invoke obj.delete only once for 300-part upload when cancelled"
  );
  assert!(
    kv.get(&marker_key, None, None)
      .await
      .expect("get marker")
      .is_some(),
    "cleanup marker must remain intact when part drain is cancelled"
  );
  assert_eq!(blob_count(&obj, 512).await, 299);

  // Subsequent uninterrupted sweep resumes idempotently and clears remaining 299 parts + marker.
  let bound2 = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr3"),
    kv.clone(),
    obj.clone(),
    sweep_cfg(None),
    Shutdown::new(),
  )
  .expect("bind3");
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
    .expect("scan tail");
  assert_eq!(tail_markers.len(), 1);
  let tail_marker_key = tail_markers[0].key.clone();

  // Seed 8,250 (> 32 * 256 = 8,192) persistently failing upload cleanup markers under bucket_id = 0.
  let fail_part_val = icode::encode(&MultipartPartRecord {
    part_number: 1,
    obj_key: String::from("mp/fail-part"),
    ..Default::default()
  });
  let mut idx = 0usize;
  while idx < 8250 {
    let end = (idx + 128).min(8250);
    let mut txn = kv.begin(None).await.expect("begin");
    let mut fences = Vec::new();
    for i in idx..end {
      let uid = format!("fail-{i:05}");
      let mk = cleanup_upload_key(0, &uid);
      let pk = mp_part_key(0, &uid, 1);
      assert!(mk < tail_marker_key);
      push_unique_fence(&kv, &mut fences, &mk).expect("fence mk");
      txn.put(mk, vec![1]).expect("put mk");
      push_unique_fence(&kv, &mut fences, &pk).expect("fence pk");
      txn.put(pk, fail_part_val.clone()).expect("put pk");
    }
    txn.commit(&fences, None).await.expect("commit prefix");
    idx = end;
  }

  *obj.fail_key_substr.borrow_mut() = Some(String::from("fail-part"));
  let bound = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr2"),
    kv.clone(),
    obj.clone(),
    sweep_cfg(None),
    Shutdown::new(),
  )
  .expect("bind2");

  // Round 1 hits 32-page budget inside the 8,250-item failing prefix without reaching tail.
  let err1 = bound
    .store()
    .sweep_pending_cleanups(None)
    .await
    .expect_err("round 1 budget exhausted in failing prefix");
  assert_eq!(err1.code(), S3ErrCode::InvalidArgument);
  assert_eq!(blob_count(&obj, 64).await, 1);

  // Round 2 resumes from rolling cursor past 8,192, isolates remaining 58 errors, and sweeps tail.
  assert_eq!(
    bound
      .store()
      .sweep_pending_cleanups(None)
      .await
      .expect("round 2 must advance cursor and reclaim tail marker"),
    1
  );
  assert_eq!(
    kv.get(&tail_marker_key, None, None).await.expect("get"),
    None
  );
  assert_eq!(blob_count(&obj, 64).await, 0);

  // Round 3 wraps rolling cursor back to start (scans failing prefix again instead of sticking at EOF).
  let err3 = bound
    .store()
    .sweep_pending_cleanups(None)
    .await
    .expect_err("round 3 must wrap cursor back to prefix");
  assert_eq!(err3.code(), S3ErrCode::InvalidArgument);
}
