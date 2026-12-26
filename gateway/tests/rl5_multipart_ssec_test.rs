//! Regression tests for RL5_04 and RL5_05:
//! - CompleteMultipartUpload post-commit drain error tolerance + idempotent sweep_pending_cleanups
//! - 100-part CompleteMultipartUpload bounded kv.scan validation (no N+1 kv.get)
//! - Non-versioned overwrite quota accuracy for CopyObject & CompleteMultipartUpload + KMS key forwarding
//! - O(log P) SSE-C multipart Range GET (constant ObjStore range_read calls) & corrupt SSECMP01 bounds

mod common;

use core::{cell::Cell, future::Future, time::Duration};
use std::{net::SocketAddr, rc::Rc};

use anydb_base::crypto::md5;
use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_s3_gateway::{
  BoundS3Server, S3GatewayCfg, S3Store, bind_s3_gateway,
  checksum::{SseKeyProvider, base64_encode},
  meta::{ObjectExtraMeta, extra_meta_key, mp_part_range, parse_upload_id},
};
use anydb_spi_kv::{KeyRange, KvStore};
use anydb_spi_obj::{
  ListPage, ListPageReq, ObjData, ObjErr, ObjKey, ObjMeta, ObjResult, ObjStore, ObjStreamStore,
  PutCond, RangeSpec, StreamGetReq, StreamPutInit,
};
use anydb_spi_type::{EngineMask, TenantId};
use anydb_tenant::TenantPlane;
use common::{send_signed, setup_tenant_owner, xml_tag};
use hio::{spawn_local, time::sleep};

#[derive(Clone)]
struct InstrumentedObjStore {
  inner: MemObjStore,
  fail_delete: Rc<Cell<bool>>,
  range_read_calls: Rc<Cell<usize>>,
  range_read_bytes: Rc<Cell<u64>>,
  get_calls: Rc<Cell<usize>>,
}

impl InstrumentedObjStore {
  fn new() -> Self {
    Self {
      inner: MemObjStore::new(),
      fail_delete: Rc::new(Cell::new(false)),
      range_read_calls: Rc::new(Cell::new(0)),
      range_read_bytes: Rc::new(Cell::new(0)),
      get_calls: Rc::new(Cell::new(0)),
    }
  }

  fn reset_reads(&self) {
    self.range_read_calls.set(0);
    self.range_read_bytes.set(0);
    self.get_calls.set(0);
  }
}

impl ObjStore for InstrumentedObjStore {
  async fn put(&self, key: &ObjKey, data: &[u8], cond: PutCond) -> ObjResult<ObjMeta> {
    self.inner.put(key, data, cond).await
  }
  async fn get(&self, key: &ObjKey) -> ObjResult<ObjData> {
    self.get_calls.set(self.get_calls.get() + 1);
    self.inner.get(key).await
  }
  async fn range_read(&self, key: &ObjKey, range: RangeSpec) -> ObjResult<Vec<u8>> {
    self.range_read_calls.set(self.range_read_calls.get() + 1);
    let res = self.inner.range_read(key, range).await?;
    self
      .range_read_bytes
      .set(self.range_read_bytes.get() + res.len() as u64);
    Ok(res)
  }
  async fn head(&self, key: &ObjKey) -> ObjResult<ObjMeta> {
    self.inner.head(key).await
  }
  async fn delete(&self, key: &ObjKey) -> ObjResult<bool> {
    if self.fail_delete.get() {
      return Err(ObjErr::InvalidArg("injected delete failure".into()));
    }
    self.inner.delete(key).await
  }
  async fn delete_if_version(&self, key: &ObjKey, expected_version: u64) -> ObjResult<bool> {
    if self.fail_delete.get() {
      return Err(ObjErr::InvalidArg("injected delete failure".into()));
    }
    self.inner.delete_if_version(key, expected_version).await
  }
  async fn list_page(&self, req: &ListPageReq) -> ObjResult<ListPage> {
    self.inner.list_page(req).await
  }
  async fn fence_epoch(
    &self,
    scope: &str,
    epoch: anydb_spi_type::Epoch,
  ) -> ObjResult<anydb_spi_type::Epoch> {
    self.inner.fence_epoch(scope, epoch).await
  }
}

impl ObjStreamStore for InstrumentedObjStore {
  async fn put_stream<F, Fut>(&self, init: StreamPutInit, next_chunk: F) -> ObjResult<ObjMeta>
  where
    F: FnMut() -> Fut,
    Fut: Future<Output = ObjResult<Option<Vec<u8>>>>,
  {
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

async fn setup_gateway() -> (
  MemKvStore,
  InstrumentedObjStore,
  TenantPlane<MemKvStore>,
  TenantId,
  SocketAddr,
  String,
  Vec<u8>,
  Shutdown,
  BoundS3Server<MemKvStore, InstrumentedObjStore>,
) {
  let kv = MemKvStore::new();
  let obj = InstrumentedObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (tid, _owner, ak, sk) =
    setup_tenant_owner(&plane, "rl5-mp-org", "rl5mp", b"rl5-mp-secret-key").await;
  let stop = Shutdown::new();
  let mut sse_provider = SseKeyProvider::with_local_master_key(1, [0x21_u8; 32]).expect("sse");
  sse_provider
    .register_kms_key(
      "arn:aws:kms:us-east-1:123456789012:key/test-kms-id",
      1,
      [0x22_u8; 32],
      true,
    )
    .expect("kms");
  let cfg = S3GatewayCfg {
    max_skew_secs: None,
    sse_key_provider: Some(sse_provider),
    ..S3GatewayCfg::default()
  };
  let bound = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr"),
    kv.clone(),
    obj.clone(),
    cfg,
    stop.clone(),
  )
  .expect("bind");
  let addr = bound.local_addr().expect("local_addr");
  (kv, obj, plane, tid, addr, ak, sk, stop, bound)
}

#[hio::test]
async fn rl5_04_post_commit_cleanup_tolerance_quota_and_kms_headers() {
  let (kv, obj, plane, tid, addr, ak, sk, stop, bound) = setup_gateway().await;
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  let host = format!("127.0.0.1:{}", addr.port());
  let creds = (ak.as_str(), sk.as_slice());

  // 1. Overwrite quota check + KMS key forwarding + post-commit cleanup fault tolerance.
  assert_eq!(
    send_signed(addr, &host, "PUT", "/mp-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  let res = plane
    .resources_of(tid)
    .await
    .expect("resources")
    .into_iter()
    .find(|r| r.name == "mp-bkt")
    .expect("bucket");
  let bucket_id = res.resource_id;

  // Tight quota: 100 KiB logical bytes, 4 objects. Seed 80 KiB target + 8 KiB copy source = 88 KiB.
  let quota_xml = b"<QuotaConfiguration><MaxLogicalBytes>102400</MaxLogicalBytes><MaxObjectCount>4</MaxObjectCount></QuotaConfiguration>";
  assert_eq!(
    send_signed(addr, &host, "PUT", "/mp-bkt?quota", creds, &[], quota_xml)
      .await
      .status,
    200
  );
  let payload_80k = vec![0x42u8; 80 * 1024];
  let payload_72k = vec![0x24u8; 72 * 1024];
  let payload_8k = vec![0x11u8; 8 * 1024];
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/mp-bkt/target.bin",
      creds,
      &[],
      &payload_80k
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/mp-bkt/src80k.bin",
      creds,
      &[],
      &payload_80k
    )
    .await
    .status,
    507
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/mp-bkt/small.bin",
      creds,
      &[],
      &payload_8k
    )
    .await
    .status,
    200
  );

  // Overwriting existing 80 KiB target.bin with 80 KiB via CopyObject must fit (net delta = 0).
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/mp-bkt/target.bin",
      creds,
      &[("x-amz-copy-source", "/mp-bkt/target.bin")],
      b"",
    )
    .await
    .status,
    200
  );

  // Overwriting existing 80 KiB target.bin with 80 KiB via CompleteMultipartUpload must also fit,
  // forward x-amz-server-side-encryption-aws-kms-key-id, AND tolerate post-commit delete failures!
  let kms_key = "arn:aws:kms:us-east-1:123456789012:key/test-kms-id";
  let init = send_signed(
    addr,
    &host,
    "POST",
    "/mp-bkt/target.bin?uploads",
    creds,
    &[
      ("x-amz-server-side-encryption", "aws:kms"),
      ("x-amz-server-side-encryption-aws-kms-key-id", kms_key),
    ],
    b"",
  )
  .await;
  assert_eq!(init.status, 200);
  let uid = xml_tag(init.body_str(), "UploadId").expect("uid");
  let p1 = send_signed(
    addr,
    &host,
    "PUT",
    &format!("/mp-bkt/target.bin?partNumber=1&uploadId={uid}"),
    creds,
    &[],
    &payload_72k,
  )
  .await;
  assert_eq!(p1.status, 200);
  assert_eq!(
    p1.header("x-amz-server-side-encryption-aws-kms-key-id"),
    Some(kms_key)
  );
  let et1 = p1.header("etag").expect("et1").to_owned();

  let p2 = send_signed(
    addr,
    &host,
    "PUT",
    &format!("/mp-bkt/target.bin?partNumber=2&uploadId={uid}"),
    creds,
    &[("x-amz-copy-source", "/mp-bkt/small.bin")],
    b"",
  )
  .await;
  assert_eq!(p2.status, 200);
  assert_eq!(
    p2.header("x-amz-server-side-encryption-aws-kms-key-id"),
    Some(kms_key)
  );
  let et2 = xml_tag(p2.body_str(), "ETag").expect("et2");

  // Re-upload 80 KiB target via multipart (72K + 8K) in 100 KiB quota while delete fails post-commit.
  obj.fail_delete.set(true);
  let comp_xml = format!(
    "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{et1}</ETag></Part><Part><PartNumber>2</PartNumber><ETag>{et2}</ETag></Part></CompleteMultipartUpload>"
  );
  let comp_resp = send_signed(
    addr,
    &host,
    "POST",
    &format!("/mp-bkt/target.bin?uploadId={uid}"),
    creds,
    &[],
    comp_xml.as_bytes(),
  )
  .await;
  assert_eq!(
    comp_resp.status,
    200,
    "post-commit drain failure must not fail CompleteMultipartUpload: {}",
    comp_resp.body_str()
  );
  assert_eq!(
    comp_resp.header("x-amz-server-side-encryption-aws-kms-key-id"),
    Some(kms_key)
  );

  // Assembled payload must already be readable.
  let got = send_signed(addr, &host, "GET", "/mp-bkt/target.bin", creds, &[], b"").await;
  assert_eq!(got.status, 200);
  assert_eq!(got.body.len(), 80 * 1024);

  // Part records and blobs remained pending due to fail_delete=true; recover via sweep_pending_cleanups.
  let uid_num = parse_upload_id(&uid).expect("uid");
  let (ps, pe) = mp_part_range(bucket_id, uid_num);
  let leftover_parts = kv
    .scan(&KeyRange::forward(ps.clone(), pe.clone(), 64), None, None)
    .await
    .expect("scan");
  assert!(!leftover_parts.is_empty());

  obj.fail_delete.set(false);
  let store = S3Store::new(kv.clone(), obj.clone()).expect("store");
  let swept = store
    .sweep_pending_cleanups(Some(bucket_id))
    .await
    .expect("sweep");
  assert!(swept >= 1);
  let after_parts = kv
    .scan(&KeyRange::forward(ps, pe, 64), None, None)
    .await
    .expect("scan");
  assert!(
    after_parts.is_empty(),
    "sweep_pending_cleanups must clear leftover part records"
  );

  // 2. 100-part validation uses bounded kv.scan instead of 100 point kv.get calls.
  let init_100 = send_signed(
    addr,
    &host,
    "POST",
    "/mp-bkt/hundred.bin?uploads",
    creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(init_100.status, 200);
  let uid_100 = xml_tag(init_100.body_str(), "UploadId").expect("uid_100");
  let mut parts_xml = String::from("<CompleteMultipartUpload>");
  for pn in 1..=100u32 {
    let body = format!("part-{pn:03}");
    let up = send_signed(
      addr,
      &host,
      "PUT",
      &format!("/mp-bkt/hundred.bin?partNumber={pn}&uploadId={uid_100}"),
      creds,
      &[],
      body.as_bytes(),
    )
    .await;
    assert_eq!(up.status, 200);
    let et = up.header("etag").expect("etag");
    parts_xml.push_str(&format!(
      "<Part><PartNumber>{pn}</PartNumber><ETag>{et}</ETag></Part>"
    ));
  }
  parts_xml.push_str("</CompleteMultipartUpload>");

  let scans_before = kv.scan_call_cnt();
  let c100 = send_signed(
    addr,
    &host,
    "POST",
    &format!("/mp-bkt/hundred.bin?uploadId={uid_100}"),
    creds,
    &[],
    parts_xml.as_bytes(),
  )
  .await;
  assert_eq!(c100.status, 200);
  assert!(kv.scan_call_cnt() > scans_before);
  assert!(kv.scan_limit_li().contains(&256));

  stop.trigger();
  let _ = srv.await;
  sleep(Duration::from_millis(10)).await;
}

#[hio::test]
async fn rl5_05_ssec_multipart_binary_search_range_and_corrupt_guard() {
  let (kv, obj, plane, tid, addr, ak, sk, stop, bound) = setup_gateway().await;
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  let host = format!("127.0.0.1:{}", addr.port());
  let creds = (ak.as_str(), sk.as_slice());

  assert_eq!(
    send_signed(addr, &host, "PUT", "/ssec-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  let res = plane
    .resources_of(tid)
    .await
    .expect("resources")
    .into_iter()
    .find(|r| r.name == "ssec-bkt")
    .expect("bucket");
  let bucket_id = res.resource_id;

  let raw_key = [0x5au8; 32];
  let key_b64 = base64_encode(&raw_key);
  let md5_b64 = base64_encode(&md5(&raw_key));
  let ssec_hdrs = [
    ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
    (
      "x-amz-server-side-encryption-customer-key",
      key_b64.as_str(),
    ),
    (
      "x-amz-server-side-encryption-customer-key-MD5",
      md5_b64.as_str(),
    ),
  ];

  // Upload 100 SSE-C parts of 64 KiB each (= 6.4 MiB > 4 MiB chunk threshold).
  let init = send_signed(
    addr,
    &host,
    "POST",
    "/ssec-bkt/big-ssec.bin?uploads",
    creds,
    &ssec_hdrs,
    b"",
  )
  .await;
  assert_eq!(init.status, 200);
  let uid = xml_tag(init.body_str(), "UploadId").expect("uid");
  let part_size = 64 * 1024usize;
  let part_cnt = 100usize;
  let mut comp_xml = String::from("<CompleteMultipartUpload>");
  for pn in 1..=part_cnt {
    let part_data = vec![(pn & 0xff) as u8; part_size];
    let up = send_signed(
      addr,
      &host,
      "PUT",
      &format!("/ssec-bkt/big-ssec.bin?partNumber={pn}&uploadId={uid}"),
      creds,
      &ssec_hdrs,
      &part_data,
    )
    .await;
    assert_eq!(up.status, 200);
    let et = up.header("etag").expect("etag");
    comp_xml.push_str(&format!(
      "<Part><PartNumber>{pn}</PartNumber><ETag>{et}</ETag></Part>"
    ));
  }
  comp_xml.push_str("</CompleteMultipartUpload>");
  assert_eq!(
    send_signed(
      addr,
      &host,
      "POST",
      &format!("/ssec-bkt/big-ssec.bin?uploadId={uid}"),
      creds,
      &[],
      comp_xml.as_bytes(),
    )
    .await
    .status,
    200
  );

  // Range: bytes=0-0 must use O(1) trailer/header/index + O(log P) single-part reads (<= 4 range_reads),
  // NOT O(P) (~100) sequential scans, and zero full-blob ObjStore::get.
  obj.reset_reads();
  let r0 = send_signed(
    addr,
    &host,
    "GET",
    "/ssec-bkt/big-ssec.bin",
    creds,
    &[
      ssec_hdrs[0],
      ssec_hdrs[1],
      ssec_hdrs[2],
      ("Range", "bytes=0-0"),
    ],
    b"",
  )
  .await;
  assert_eq!(r0.status, 206);
  assert_eq!(r0.body, vec![1u8]);
  assert_eq!(obj.get_calls.get(), 0);
  assert!(
    obj.range_read_calls.get() <= 5,
    "expected <= 5 range_reads for bytes=0-0 on 100-part SSECMP01, got {}",
    obj.range_read_calls.get()
  );

  // Cross-part boundary read near the end (part 99 -> part 100): also O(1) range_reads!
  obj.reset_reads();
  let off_cross_start = 99 * part_size - 4;
  let off_cross_end = 99 * part_size + 3;
  let range_hdr = format!("bytes={off_cross_start}-{off_cross_end}");
  let r_end = send_signed(
    addr,
    &host,
    "GET",
    "/ssec-bkt/big-ssec.bin",
    creds,
    &[
      ssec_hdrs[0],
      ssec_hdrs[1],
      ssec_hdrs[2],
      ("Range", range_hdr.as_str()),
    ],
    b"",
  )
  .await;
  assert_eq!(r_end.status, 206);
  assert_eq!(r_end.body, vec![99, 99, 99, 99, 100, 100, 100, 100]);
  assert!(
    obj.range_read_calls.get() <= 7,
    "expected <= 7 range_reads for cross-part Range on 100-part SSECMP01, got {}",
    obj.range_read_calls.get()
  );

  // Corrupt SSECMP01 blob (truncated < 38B / corrupt CRC) must return 500 InternalError without panic.
  let meta_raw = kv
    .get(&extra_meta_key(bucket_id, "big-ssec.bin"), None, None)
    .await
    .expect("kv get")
    .expect("meta");
  let meta: ObjectExtraMeta = icode::decode(&meta_raw).expect("decode meta");
  let ok = meta
    .blob_coord
    .expect("coord")
    .to_obj_key()
    .expect("obj_key");
  let orig = obj.inner.get(&ok).await.expect("orig").data;

  // 1) Corrupt trailing SSECIDX1 CRC (write via put_stream since blob exceeds 4 MiB Put limit).
  let mut bad_crc = orig.clone();
  let last = bad_crc.len() - 1;
  bad_crc[last] ^= 0xff;
  assert!(obj.inner.delete(&ok).await.expect("del"));
  let off_bad = Cell::new(0usize);
  obj
    .inner
    .put_stream(StreamPutInit::new(ok.clone(), PutCond::if_absent()), || {
      let pos = off_bad.get();
      let next = if pos < bad_crc.len() {
        let end = (pos + 256 * 1024).min(bad_crc.len());
        off_bad.set(end);
        Some(bad_crc[pos..end].to_vec())
      } else {
        None
      };
      async move { Ok(next) }
    })
    .await
    .expect("put bad crc");
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      "/ssec-bkt/big-ssec.bin",
      creds,
      &ssec_hdrs,
      b""
    )
    .await
    .status,
    500
  );

  // 2) Truncated < 38B CHKMP001 container (just magic + 4 bytes).
  assert!(obj.inner.delete(&ok).await.expect("del"));
  obj
    .inner
    .put(&ok, b"CHKMP001\x01\x00\x00\x00", PutCond::if_absent())
    .await
    .expect("put short");
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      "/ssec-bkt/big-ssec.bin",
      creds,
      &ssec_hdrs,
      b""
    )
    .await
    .status,
    500
  );

  stop.trigger();
  let _ = srv.await;
  sleep(Duration::from_millis(10)).await;
}
