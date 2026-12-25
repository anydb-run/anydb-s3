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
  S3GatewayCfg, bind_s3_gateway,
  meta::{
    cleanup_bucket_all_range, cleanup_bucket_key, cleanup_upload_all_range, push_unique_fence,
  },
};
use anydb_spi_kv::{KvStore, KvTxn};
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

#[hio::test]
async fn sweep_pending_cleanups_paginates_past_256_and_isolates_item_failure() {
  let kv = MemKvStore::new();
  let obj = FailDeleteObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (_tid, owner, ak, sk) =
    setup_tenant_owner(&plane, "ar13-swp", "ar13swp", b"secret-ar13-sweep").await;

  let stop = Shutdown::new();
  let cfg = S3GatewayCfg {
    max_skew_secs: None,
    cleanup_sweep_interval: None,
    ..S3GatewayCfg::default()
  };
  let bound = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr"),
    kv,
    obj.clone(),
    cfg,
    stop.clone(),
  )
  .expect("bind");
  let addr = bound.local_addr().expect("local_addr");
  let host = addr.to_string();
  let creds = (ak.as_str(), sk.as_slice());

  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });

  // Fail ObjStore deletes while staging 260 aborted multipart uploads (> DELETE_BATCH_LIMIT=256).
  assert_eq!(
    send_signed(addr, &host, "PUT", "/sweep-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  let _ = owner;
  *obj.fail_key_substr.borrow_mut() = Some(String::from("mp/"));
  let part_17k = vec![0x5au8; 17 * 1024];

  for i in 0..260usize {
    let key = format!("u-{i:03}");
    let init = send_signed(
      addr,
      &host,
      "POST",
      &format!("/sweep-bkt/{key}?uploads"),
      creds,
      &[],
      b"",
    )
    .await;
    assert_eq!(init.status, 200);
    let uid = xml_tag(init.body_str(), "UploadId").expect("uid");
    let up = send_signed(
      addr,
      &host,
      "PUT",
      &format!("/sweep-bkt/{key}?partNumber=1&uploadId={uid}"),
      creds,
      &[],
      &part_17k,
    )
    .await;
    assert_eq!(up.status, 200);
    assert!(up.header("etag").is_some());
    let abort = send_signed(
      addr,
      &host,
      "DELETE",
      &format!("/sweep-bkt/{key}?uploadId={uid}"),
      creds,
      &[],
      b"",
    )
    .await;
    assert_eq!(abort.status, 204);
  }

  let before_blobs = obj
    .list_page(&ListPageReq::prefix("", 512))
    .await
    .expect("list")
    .item_li
    .len();
  assert_eq!(before_blobs, 260);

  stop.trigger();
  let _ = srv.await;
  sleep(Duration::from_millis(10)).await;

  // Fail ONLY upload #0's exact part blob while uploads 1..259 across page boundary 256 succeed!
  let bad_blob_key = obj.recorded_puts.borrow()[0].clone();
  *obj.fail_key_substr.borrow_mut() = Some(bad_blob_key.clone());

  let kv2 = plane.store().clone();
  let cfg2 = S3GatewayCfg {
    max_skew_secs: None,
    cleanup_sweep_interval: None,
    ..S3GatewayCfg::default()
  };
  let bound2 = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr2"),
    kv2,
    obj.clone(),
    cfg2,
    Shutdown::new(),
  )
  .expect("bind2");

  let swept_first = bound2
    .store()
    .sweep_pending_cleanups(None)
    .await
    .expect("sweep must isolate failing item #0 and sweep remaining 259");
  assert_eq!(swept_first, 259);

  let mid_blobs = obj
    .list_page(&ListPageReq::prefix("", 512))
    .await
    .expect("list")
    .item_li;
  assert_eq!(mid_blobs.len(), 1);
  assert_eq!(mid_blobs[0].key.as_str(), bad_blob_key);

  // Clear injection and confirm final sweep clears the last remaining item cleanly.
  *obj.fail_key_substr.borrow_mut() = None;
  let swept_second = bound2
    .store()
    .sweep_pending_cleanups(None)
    .await
    .expect("second sweep");
  assert_eq!(swept_second, 1);

  let after_blobs = obj
    .list_page(&ListPageReq::prefix("", 512))
    .await
    .expect("list")
    .item_li
    .len();
  assert_eq!(after_blobs, 0);
}

#[hio::test]
async fn ar22_01_inflight_sweep_cancels_on_stop_without_next_page_or_item() {
  let kv = MemKvStore::new();
  let obj = FailDeleteObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (_tid, _owner, ak, sk) =
    setup_tenant_owner(&plane, "ar22-stop", "ar22stp", b"secret-ar22-stop").await;

  let stage_stop = Shutdown::new();
  let stage_bound = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr"),
    kv.clone(),
    obj.clone(),
    S3GatewayCfg {
      max_skew_secs: None,
      cleanup_sweep_interval: None,
      ..S3GatewayCfg::default()
    },
    stage_stop.clone(),
  )
  .expect("bind");
  let addr = stage_bound.local_addr().expect("addr");
  let host = addr.to_string();
  let creds = (ak.as_str(), sk.as_slice());
  let stage_srv = spawn_local(async move { stage_bound.serve().await });

  assert_eq!(
    send_signed(addr, &host, "PUT", "/cancel-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  *obj.fail_key_substr.borrow_mut() = Some(String::from("mp/"));
  let part_17k = vec![0x3cu8; 17 * 1024];
  for i in 0..260usize {
    let key = format!("k-{i:03}");
    let init = send_signed(
      addr,
      &host,
      "POST",
      &format!("/cancel-bkt/{key}?uploads"),
      creds,
      &[],
      b"",
    )
    .await;
    assert_eq!(init.status, 200);
    let uid = xml_tag(init.body_str(), "UploadId").expect("uid");
    assert_eq!(
      send_signed(
        addr,
        &host,
        "PUT",
        &format!("/cancel-bkt/{key}?partNumber=1&uploadId={uid}"),
        creds,
        &[],
        &part_17k,
      )
      .await
      .status,
      200
    );
    assert_eq!(
      send_signed(
        addr,
        &host,
        "DELETE",
        &format!("/cancel-bkt/{key}?uploadId={uid}"),
        creds,
        &[],
        b"",
      )
      .await
      .status,
      204
    );
  }
  stage_stop.trigger();
  let _ = stage_srv.await;
  *obj.fail_key_substr.borrow_mut() = None;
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
    S3GatewayCfg {
      max_skew_secs: None,
      cleanup_sweep_interval: Some(Duration::from_millis(5)),
      ..S3GatewayCfg::default()
    },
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
  let remaining = obj
    .list_page(&ListPageReq::prefix("", 512))
    .await
    .expect("list")
    .item_li;
  assert_eq!(remaining.len(), 259);
}

#[hio::test]
async fn ar22_01_sweep_corrupt_markers_discarded_and_some_bucket_uses_point_lookup() {
  let kv = MemKvStore::new();
  let obj = FailDeleteObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (_tid, _owner, ak, sk) =
    setup_tenant_owner(&plane, "ar22-cor", "ar22cor", b"secret-ar22-corrupt").await;

  let stop = Shutdown::new();
  let bound = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr"),
    kv.clone(),
    obj.clone(),
    S3GatewayCfg {
      max_skew_secs: None,
      cleanup_sweep_interval: None,
      ..S3GatewayCfg::default()
    },
    stop.clone(),
  )
  .expect("bind");
  let addr = bound.local_addr().expect("local_addr");
  let host = addr.to_string();
  let creds = (ak.as_str(), sk.as_slice());
  let srv = spawn_local(async move { bound.serve().await });

  assert_eq!(
    send_signed(addr, &host, "PUT", "/cor-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  *obj.fail_key_substr.borrow_mut() = Some(String::from("mp/"));
  let part_17k = vec![0x71u8; 17 * 1024];
  let init = send_signed(addr, &host, "POST", "/cor-bkt/u1?uploads", creds, &[], b"").await;
  assert_eq!(init.status, 200);
  let uid = xml_tag(init.body_str(), "UploadId").expect("uid");
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      &format!("/cor-bkt/u1?partNumber=1&uploadId={uid}"),
      creds,
      &[],
      &part_17k,
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "DELETE",
      &format!("/cor-bkt/u1?uploadId={uid}"),
      creds,
      &[],
      b"",
    )
    .await
    .status,
    204
  );
  stop.trigger();
  let _ = srv.await;
  *obj.fail_key_substr.borrow_mut() = None;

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
    S3GatewayCfg {
      max_skew_secs: None,
      cleanup_sweep_interval: None,
      ..S3GatewayCfg::default()
    },
    Shutdown::new(),
  )
  .expect("bind2");

  // Some(888) must use O(1) point lookup on cleanup_bucket_key(888), never scanning cleanup_bucket_all_range() containing 777.
  let scans_before = kv.scan_call_cnt();
  let miss_swept = bound2
    .store()
    .sweep_pending_cleanups(Some(888))
    .await
    .expect("some bucket point lookup");
  assert_eq!(miss_swept, 0);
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
  let swept = bound2
    .store()
    .sweep_pending_cleanups(None)
    .await
    .expect("sweep discards corrupt and cleans valid");
  assert_eq!(swept, 2);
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
  assert!(
    obj
      .list_page(&ListPageReq::prefix("", 64))
      .await
      .expect("list")
      .item_li
      .is_empty()
  );
}
