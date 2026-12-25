//! E2E regression tests for RV18-02: orphan-blob cleanup on CopyObject/CompleteMultipartUpload
//! failure paths and unversioned shrinking overwrites under tight bucket quota.

mod common;

use core::{cell::Cell, future::Future, time::Duration};
use std::rc::Rc;

use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_s3_gateway::{S3GatewayCfg, bind_s3_gateway};
use anydb_spi_obj::{
  ListPage, ListPageReq, ObjData, ObjKey, ObjMeta, ObjResult, ObjStore, ObjStreamStore, PutCond,
  RangeSpec, StreamGetReq, StreamPutInit,
};
use anydb_spi_type::{EngineMask, Epoch};
use anydb_tenant::TenantPlane;
use common::{send_signed, setup_tenant_owner};
use hio::{spawn_local, time::sleep};

#[derive(Clone)]
struct InspectObjStore {
  inner: MemObjStore,
  put_calls: Rc<Cell<usize>>,
  stream_put_calls: Rc<Cell<usize>>,
  corrupt_next_stream_size: Rc<Cell<bool>>,
}

impl InspectObjStore {
  fn new() -> Self {
    Self {
      inner: MemObjStore::new(),
      put_calls: Rc::new(Cell::new(0)),
      stream_put_calls: Rc::new(Cell::new(0)),
      corrupt_next_stream_size: Rc::new(Cell::new(false)),
    }
  }
}

impl ObjStore for InspectObjStore {
  async fn put(&self, key: &ObjKey, data: &[u8], cond: PutCond) -> ObjResult<ObjMeta> {
    self.put_calls.set(self.put_calls.get() + 1);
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
    self.inner.delete(key).await
  }
  async fn delete_if_version(&self, key: &ObjKey, expected_version: u64) -> ObjResult<bool> {
    self.inner.delete_if_version(key, expected_version).await
  }
  async fn list_page(&self, req: &ListPageReq) -> ObjResult<ListPage> {
    self.inner.list_page(req).await
  }
  async fn fence_epoch(&self, scope: &str, epoch: Epoch) -> ObjResult<Epoch> {
    self.inner.fence_epoch(scope, epoch).await
  }
}

impl ObjStreamStore for InspectObjStore {
  async fn put_stream<F, Fut>(&self, init: StreamPutInit, next_chunk: F) -> ObjResult<ObjMeta>
  where
    F: FnMut() -> Fut,
    Fut: Future<Output = ObjResult<Option<Vec<u8>>>>,
  {
    self.stream_put_calls.set(self.stream_put_calls.get() + 1);
    let mut meta = self.inner.put_stream(init, next_chunk).await?;
    if self.corrupt_next_stream_size.replace(false) {
      meta.size_byte = meta.size_byte.saturating_add(1);
    }
    Ok(meta)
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
async fn copy_ssec_and_multipart_failures_leave_zero_orphan_blobs_and_shrink_overwrite() {
  let kv = MemKvStore::new();
  let obj = InspectObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (_tid, _owner_session, ak, sk) =
    setup_tenant_owner(&plane, "rv18-02", "rv1802", b"test-secret-rv18-02").await;

  let stop = Shutdown::new();
  let cfg = S3GatewayCfg {
    max_skew_secs: None,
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
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });

  let host = addr.to_string();
  let creds = (ak.as_str(), sk.as_slice());

  // 1a. CopyObject SSE-C exceeding destination bucket hard quota -> 507 & ZERO ObjStore writes!
  assert_eq!(
    send_signed(addr, &host, "PUT", "/src-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(addr, &host, "PUT", "/dst-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  let large_20k = vec![0x61u8; 20 * 1024];
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/src-bkt/large.bin",
      creds,
      &[],
      &large_20k
    )
    .await
    .status,
    200
  );
  let obj_cnt_before_copy = obj
    .list_page(&ListPageReq::prefix("", 100))
    .await
    .unwrap()
    .item_li
    .len();
  assert_eq!(obj_cnt_before_copy, 1);

  let q_small = b"<QuotaConfiguration><MaxLogicalBytes>1024</MaxLogicalBytes><MaxObjectCount>10</MaxObjectCount></QuotaConfiguration>";
  assert_eq!(
    send_signed(addr, &host, "PUT", "/dst-bkt?quota", creds, &[], q_small)
      .await
      .status,
    200
  );

  let k1 = "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio=";
  let md1 = "SaaDheEjzuynJH8eW6AEpQ==";
  let puts_before_quota_cp = obj.put_calls.get();
  let cp_reject = send_signed(
    addr,
    &host,
    "PUT",
    "/dst-bkt/large-ssec.bin",
    creds,
    &[
      ("x-amz-copy-source", "/src-bkt/large.bin"),
      ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
      ("x-amz-server-side-encryption-customer-key", k1),
      ("x-amz-server-side-encryption-customer-key-MD5", md1),
    ],
    b"",
  )
  .await;
  assert_eq!(cp_reject.status, 507);
  assert!(cp_reject.body_str().contains("<Code>QuotaExceeded</Code>"));
  assert_eq!(obj.put_calls.get(), puts_before_quota_cp);
  assert_eq!(
    obj
      .list_page(&ListPageReq::prefix("", 100))
      .await
      .unwrap()
      .item_li
      .len(),
    obj_cnt_before_copy
  );

  // 1b. CopyObject SSE-C failing If-Match AFTER store_large_payload -> 412 & ZERO orphan blobs left!
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/dst-bkt/existing.bin",
      creds,
      &[],
      b"hi"
    )
    .await
    .status,
    200
  );
  let q_big = b"<QuotaConfiguration><MaxLogicalBytes>1048576</MaxLogicalBytes><MaxObjectCount>100</MaxObjectCount></QuotaConfiguration>";
  assert_eq!(
    send_signed(addr, &host, "PUT", "/dst-bkt?quota", creds, &[], q_big)
      .await
      .status,
    200
  );
  let stream_puts_before_precond_cp = obj.stream_put_calls.get();
  let cp_precond = send_signed(
    addr,
    &host,
    "PUT",
    "/dst-bkt/existing.bin",
    creds,
    &[
      ("x-amz-copy-source", "/src-bkt/large.bin"),
      ("If-Match", "\"deadbeef\""),
      ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
      ("x-amz-server-side-encryption-customer-key", k1),
      ("x-amz-server-side-encryption-customer-key-MD5", md1),
    ],
    b"",
  )
  .await;
  assert_eq!(cp_precond.status, 412);
  assert!(obj.stream_put_calls.get() > stream_puts_before_precond_cp);
  assert_eq!(
    obj
      .list_page(&ListPageReq::prefix("", 100))
      .await
      .unwrap()
      .item_li
      .len(),
    obj_cnt_before_copy
  );

  // 2. CompleteMultipartUpload failing right after ObjStore::put_stream cleans up assembled >16 KiB blob!
  assert_eq!(
    send_signed(addr, &host, "PUT", "/mp-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  let init = send_signed(
    addr,
    &host,
    "POST",
    "/mp-bkt/fail-mp.bin?uploads",
    creds,
    &[],
    b"",
  )
  .await;
  let uid = xml_tag(init.body_str(), "UploadId").expect("uid");
  let up1 = send_signed(
    addr,
    &host,
    "PUT",
    &format!("/mp-bkt/fail-mp.bin?partNumber=1&uploadId={uid}"),
    creds,
    &[],
    &vec![0x77u8; 20 * 1024],
  )
  .await;
  assert_eq!(up1.status, 200);
  let et1 = up1.header("etag").expect("et1").to_owned();
  let objs_before_fail = obj
    .list_page(&ListPageReq::prefix("", 100))
    .await
    .unwrap()
    .item_li
    .len();
  let sp_before = obj.stream_put_calls.get();

  obj.corrupt_next_stream_size.set(true);
  let comp_xml = format!(
    "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{et1}</ETag></Part></CompleteMultipartUpload>"
  );
  let comp_fail = send_signed(
    addr,
    &host,
    "POST",
    &format!("/mp-bkt/fail-mp.bin?uploadId={uid}"),
    creds,
    &[],
    comp_xml.as_bytes(),
  )
  .await;
  assert_eq!(obj.stream_put_calls.get(), sp_before + 1);
  assert_eq!(comp_fail.status, 500);
  assert_eq!(
    obj
      .list_page(&ListPageReq::prefix("", 100))
      .await
      .unwrap()
      .item_li
      .len(),
    objs_before_fail
  );

  // 3. Unversioned bucket (quota=100B, existing 80B object): shrinking overwrite to 50B via
  // PutObject, CopyObject, and CompleteMultipartUpload ALL succeed (200 OK)!
  assert_eq!(
    send_signed(addr, &host, "PUT", "/ow-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  let q_100 = b"<QuotaConfiguration><MaxLogicalBytes>100</MaxLogicalBytes><MaxObjectCount>5</MaxObjectCount></QuotaConfiguration>";
  assert_eq!(
    send_signed(addr, &host, "PUT", "/ow-bkt?quota", creds, &[], q_100)
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/ow-bkt/target.bin",
      creds,
      &[],
      &[0x11u8; 80]
    )
    .await
    .status,
    200
  );

  // Prepare a 50B source object in src-bkt for CopyObject overwrite test.
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/src-bkt/fifty.bin",
      creds,
      &[],
      &[0x22u8; 50]
    )
    .await
    .status,
    200
  );

  // (a) PutObject overwrite 80B -> 50B with If-Match.
  let et_target = send_signed(addr, &host, "HEAD", "/ow-bkt/target.bin", creds, &[], b"")
    .await
    .header("etag")
    .expect("etag")
    .to_owned();
  let put_ow = send_signed(
    addr,
    &host,
    "PUT",
    "/ow-bkt/target.bin",
    creds,
    &[("If-Match", &et_target)],
    &[0x33u8; 50],
  )
  .await;
  assert_eq!(put_ow.status, 200);

  // Grow back to 80B before CopyObject test.
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/ow-bkt/target.bin",
      creds,
      &[],
      &[0x44u8; 80]
    )
    .await
    .status,
    200
  );

  // (b) CopyObject overwrite 80B -> 50B succeeds (200 OK).
  let copy_ow = send_signed(
    addr,
    &host,
    "PUT",
    "/ow-bkt/target.bin",
    creds,
    &[("x-amz-copy-source", "/src-bkt/fifty.bin")],
    b"",
  )
  .await;
  assert_eq!(copy_ow.status, 200);

  // Grow back to 80B before CompleteMultipartUpload test.
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/ow-bkt/target.bin",
      creds,
      &[],
      &[0x55u8; 80]
    )
    .await
    .status,
    200
  );

  // (c) CompleteMultipartUpload overwrite 80B -> 50B succeeds (200 OK).
  let mp_init = send_signed(
    addr,
    &host,
    "POST",
    "/ow-bkt/target.bin?uploads",
    creds,
    &[],
    b"",
  )
  .await;
  let mp_uid = xml_tag(mp_init.body_str(), "UploadId").expect("mp_uid");
  let mp_p1 = send_signed(
    addr,
    &host,
    "PUT",
    &format!("/ow-bkt/target.bin?partNumber=1&uploadId={mp_uid}"),
    creds,
    &[],
    &[0x66u8; 50],
  )
  .await;
  let mp_et1 = mp_p1.header("etag").expect("mp_et1").to_owned();
  let mp_comp = format!(
    "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{mp_et1}</ETag></Part></CompleteMultipartUpload>"
  );
  let mp_done = send_signed(
    addr,
    &host,
    "POST",
    &format!("/ow-bkt/target.bin?uploadId={mp_uid}"),
    creds,
    &[],
    mp_comp.as_bytes(),
  )
  .await;
  assert_eq!(mp_done.status, 200);
  assert_eq!(
    send_signed(addr, &host, "GET", "/ow-bkt/target.bin", creds, &[], b"")
      .await
      .body,
    &[0x66u8; 50]
  );

  stop.trigger();
  let _ = srv.await;
  sleep(Duration::from_millis(10)).await;
}
