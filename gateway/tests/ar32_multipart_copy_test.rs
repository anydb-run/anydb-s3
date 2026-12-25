//! Regression tests for AR32_02:
//! - O(Range) chunked decryption in `UploadPartCopy` for `SSECCK01` and `SSECMP01` (zero `ObjStore::get`)
//! - Strict short-read rejection on plaintext `UploadPartCopy` without committing corrupt part records

mod common;

use core::{cell::Cell, future::Future};
use std::rc::Rc;

use anydb_base::crypto::{md5, sha256};
use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_s3_gateway::{S3GatewayCfg, bind_s3_gateway, checksum::base64_encode};
use anydb_spi_obj::{
  ListPage, ListPageReq, ObjData, ObjKey, ObjMeta, ObjResult, ObjStore, ObjStreamStore, PutCond,
  RangeSpec, StreamGetReq, StreamPutInit,
};
use anydb_spi_type::{EngineMask, Epoch};
use anydb_tenant::TenantPlane;
use common::{send_signed, setup_tenant_owner};
use hio::spawn_local;

#[derive(Clone)]
struct CopyRangeProbeStore {
  inner: MemObjStore,
  get_calls: Rc<Cell<usize>>,
  range_read_calls: Rc<Cell<usize>>,
  range_read_bytes: Rc<Cell<u64>>,
  short_read_by_one: Rc<Cell<bool>>,
}

impl CopyRangeProbeStore {
  fn new() -> Self {
    Self {
      inner: MemObjStore::new(),
      get_calls: Rc::new(Cell::new(0)),
      range_read_calls: Rc::new(Cell::new(0)),
      range_read_bytes: Rc::new(Cell::new(0)),
      short_read_by_one: Rc::new(Cell::new(false)),
    }
  }

  fn reset_counters(&self) {
    self.get_calls.set(0);
    self.range_read_calls.set(0);
    self.range_read_bytes.set(0);
  }
}

impl ObjStore for CopyRangeProbeStore {
  async fn put(&self, key: &ObjKey, data: &[u8], cond: PutCond) -> ObjResult<ObjMeta> {
    self.inner.put(key, data, cond).await
  }

  async fn get(&self, key: &ObjKey) -> ObjResult<ObjData> {
    self.get_calls.set(self.get_calls.get() + 1);
    self.inner.get(key).await
  }

  async fn range_read(&self, key: &ObjKey, range: RangeSpec) -> ObjResult<Vec<u8>> {
    self.range_read_calls.set(self.range_read_calls.get() + 1);
    let mut bytes = self.inner.range_read(key, range).await?;
    self
      .range_read_bytes
      .set(self.range_read_bytes.get() + bytes.len() as u64);
    if self.short_read_by_one.get() && !bytes.is_empty() {
      bytes.pop();
    }
    Ok(bytes)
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

impl ObjStreamStore for CopyRangeProbeStore {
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

fn xml_tag(xml: &str, tag: &str) -> Option<String> {
  let open = format!("<{tag}>");
  let close = format!("</{tag}>");
  let s = xml.find(&open)? + open.len();
  let e = xml[s..].find(&close)? + s;
  Some(xml[s..e].to_owned())
}

fn hex_lower(bytes: &[u8]) -> String {
  let mut out = String::with_capacity(bytes.len() * 2);
  for &b in bytes {
    out.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
    out.push(char::from_digit(u32::from(b & 0x0f), 16).unwrap_or('0'));
  }
  out
}

#[hio::test]
async fn ar32_02_upload_part_copy_ssec_chunked_and_mp_read_only_target_chunks() {
  let kv = MemKvStore::new();
  let obj = CopyRangeProbeStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (_tid, _owner, ak, sk) =
    setup_tenant_owner(&plane, "ar32-ssec", "ar32u", b"ar32-secret-key").await;
  let stop = Shutdown::new();
  let bound = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr"),
    kv,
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
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  let host = format!("127.0.0.1:{}", addr.port());
  let creds = (ak.as_str(), sk.as_slice());

  assert_eq!(
    send_signed(addr, &host, "PUT", "/ar32-bkt", creds, &[], b"")
      .await
      .status,
    200
  );

  let ssec_key = [0x42_u8; 32];
  let ssec_b64 = base64_encode(&ssec_key);
  let ssec_md5 = base64_encode(&md5(&ssec_key));
  let ssec_dst_hdrs = [
    ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
    (
      "x-amz-server-side-encryption-customer-key",
      ssec_b64.as_str(),
    ),
    (
      "x-amz-server-side-encryption-customer-key-md5",
      ssec_md5.as_str(),
    ),
  ];

  // 1. 1 MiB SSECCK01 source: copy bytes=65536-131071 (chunk index 1 only).
  let total_1m = 1024 * 1024_usize;
  let plain_1m: Vec<u8> = (0..total_1m)
    .map(|i| ((i.wrapping_mul(17) + 3) & 0xFF) as u8)
    .collect();
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/ar32-bkt/ssec-1m.bin",
      creds,
      &ssec_dst_hdrs,
      &plain_1m,
    )
    .await
    .status,
    200
  );

  let init_single = send_signed(
    addr,
    &host,
    "POST",
    "/ar32-bkt/dst-single.bin?uploads",
    creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(init_single.status, 200);
  let uid_single = xml_tag(init_single.body_str(), "UploadId").expect("uid_single");

  obj.reset_counters();
  let copy_single = send_signed(
    addr,
    &host,
    "PUT",
    &format!("/ar32-bkt/dst-single.bin?partNumber=1&uploadId={uid_single}"),
    creds,
    &[
      ("x-amz-copy-source", "/ar32-bkt/ssec-1m.bin"),
      ("x-amz-copy-source-range", "bytes=65536-131071"),
      (
        "x-amz-copy-source-server-side-encryption-customer-algorithm",
        "AES256",
      ),
      (
        "x-amz-copy-source-server-side-encryption-customer-key",
        &ssec_b64,
      ),
      (
        "x-amz-copy-source-server-side-encryption-customer-key-md5",
        &ssec_md5,
      ),
    ],
    b"",
  )
  .await;
  assert_eq!(copy_single.status, 200);
  assert_eq!(obj.get_calls.get(), 0, "SSECCK01 copy must not call get()");
  assert_eq!(
    obj.range_read_calls.get(),
    2,
    "SSECCK01 copy of 1 chunk must issue header peek + 1 chunk range_read"
  );
  assert!(
    obj.range_read_bytes.get() < (total_1m as u64) / 8,
    "expected O(Range) range_read bytes, got {}",
    obj.range_read_bytes.get()
  );
  let want_slice_1m = &plain_1m[65_536..=131_071];
  let want_etag_1m = format!("\"{}\"", hex_lower(&sha256(want_slice_1m)[..16]));
  assert_eq!(
    xml_tag(copy_single.body_str(), "ETag")
      .map(|s| s.replace("&quot;", "\""))
      .as_deref(),
    Some(want_etag_1m.as_str())
  );
  let comp_single = format!(
    "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{want_etag_1m}</ETag></Part></CompleteMultipartUpload>"
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "POST",
      &format!("/ar32-bkt/dst-single.bin?uploadId={uid_single}"),
      creds,
      &[],
      comp_single.as_bytes(),
    )
    .await
    .status,
    200
  );
  let got_single = send_signed(
    addr,
    &host,
    "GET",
    "/ar32-bkt/dst-single.bin",
    creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(got_single.status, 200);
  assert_eq!(got_single.body, want_slice_1m);

  // 2. Multi-part SSECMP01 source (8 x 128 KiB = 1 MiB): copy bytes=65536-131071.
  let init_mp_src = send_signed(
    addr,
    &host,
    "POST",
    "/ar32-bkt/ssec-mp.bin?uploads",
    creds,
    &ssec_dst_hdrs,
    b"",
  )
  .await;
  assert_eq!(init_mp_src.status, 200);
  let uid_mp_src = xml_tag(init_mp_src.body_str(), "UploadId").expect("uid_mp_src");
  let part_len = 128 * 1024_usize;
  let part_cnt = 8_usize;
  let mut src_full = Vec::with_capacity(part_len * part_cnt);
  let mut comp_mp_src = String::from("<CompleteMultipartUpload>");
  for pn in 1..=part_cnt {
    let part_data: Vec<u8> = (0..part_len)
      .map(|i| (((pn * 29 + i).wrapping_mul(11)) & 0xFF) as u8)
      .collect();
    src_full.extend_from_slice(&part_data);
    let up = send_signed(
      addr,
      &host,
      "PUT",
      &format!("/ar32-bkt/ssec-mp.bin?partNumber={pn}&uploadId={uid_mp_src}"),
      creds,
      &ssec_dst_hdrs,
      &part_data,
    )
    .await;
    assert_eq!(up.status, 200);
    let et = up.header("etag").expect("etag");
    comp_mp_src.push_str(&format!(
      "<Part><PartNumber>{pn}</PartNumber><ETag>{et}</ETag></Part>"
    ));
  }
  comp_mp_src.push_str("</CompleteMultipartUpload>");
  assert_eq!(
    send_signed(
      addr,
      &host,
      "POST",
      &format!("/ar32-bkt/ssec-mp.bin?uploadId={uid_mp_src}"),
      creds,
      &[],
      comp_mp_src.as_bytes(),
    )
    .await
    .status,
    200
  );

  let init_mp_dst = send_signed(
    addr,
    &host,
    "POST",
    "/ar32-bkt/dst-mp.bin?uploads",
    creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(init_mp_dst.status, 200);
  let uid_mp_dst = xml_tag(init_mp_dst.body_str(), "UploadId").expect("uid_mp_dst");

  obj.reset_counters();
  let copy_mp = send_signed(
    addr,
    &host,
    "PUT",
    &format!("/ar32-bkt/dst-mp.bin?partNumber=1&uploadId={uid_mp_dst}"),
    creds,
    &[
      ("x-amz-copy-source", "/ar32-bkt/ssec-mp.bin"),
      ("x-amz-copy-source-range", "bytes=65536-131071"),
      (
        "x-amz-copy-source-server-side-encryption-customer-algorithm",
        "AES256",
      ),
      (
        "x-amz-copy-source-server-side-encryption-customer-key",
        &ssec_b64,
      ),
      (
        "x-amz-copy-source-server-side-encryption-customer-key-md5",
        &ssec_md5,
      ),
    ],
    b"",
  )
  .await;
  assert_eq!(copy_mp.status, 200);
  assert_eq!(obj.get_calls.get(), 0, "SSECMP01 copy must not call get()");
  assert!(
    obj.range_read_calls.get() <= 5,
    "expected <= 5 range_read calls for SSECMP01 single-chunk copy, got {}",
    obj.range_read_calls.get()
  );
  assert!(
    obj.range_read_bytes.get() < (src_full.len() as u64) / 8,
    "expected O(Range) range_read bytes for SSECMP01, got {}",
    obj.range_read_bytes.get()
  );
  let want_slice_mp = &src_full[65_536..=131_071];
  let want_etag_mp = format!("\"{}\"", hex_lower(&sha256(want_slice_mp)[..16]));
  assert_eq!(
    xml_tag(copy_mp.body_str(), "ETag")
      .map(|s| s.replace("&quot;", "\""))
      .as_deref(),
    Some(want_etag_mp.as_str())
  );
  let comp_dst = format!(
    "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{want_etag_mp}</ETag></Part></CompleteMultipartUpload>"
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "POST",
      &format!("/ar32-bkt/dst-mp.bin?uploadId={uid_mp_dst}"),
      creds,
      &[],
      comp_dst.as_bytes(),
    )
    .await
    .status,
    200
  );
  let got_mp = send_signed(addr, &host, "GET", "/ar32-bkt/dst-mp.bin", creds, &[], b"").await;
  assert_eq!(got_mp.status, 200);
  assert_eq!(got_mp.body, want_slice_mp);

  stop.trigger();
  let _ = srv.await;
}

#[hio::test]
async fn ar32_02_plaintext_upload_part_copy_rejects_short_read_without_committing_part() {
  let kv = MemKvStore::new();
  let obj = CopyRangeProbeStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (_tid, _owner, ak, sk) =
    setup_tenant_owner(&plane, "ar32-plain", "ar32p", b"ar32-plain-secret").await;
  let stop = Shutdown::new();
  let bound = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr"),
    kv,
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
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  let host = format!("127.0.0.1:{}", addr.port());
  let creds = (ak.as_str(), sk.as_slice());

  assert_eq!(
    send_signed(addr, &host, "PUT", "/plain-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  let payload = vec![0x5c_u8; 128 * 1024];
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/plain-bkt/src.bin",
      creds,
      &[],
      &payload,
    )
    .await
    .status,
    200
  );

  let init = send_signed(
    addr,
    &host,
    "POST",
    "/plain-bkt/dst.bin?uploads",
    creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(init.status, 200);
  let uid = xml_tag(init.body_str(), "UploadId").expect("uid");

  obj.short_read_by_one.set(true);
  let failed_copy = send_signed(
    addr,
    &host,
    "PUT",
    &format!("/plain-bkt/dst.bin?partNumber=1&uploadId={uid}"),
    creds,
    &[
      ("x-amz-copy-source", "/plain-bkt/src.bin"),
      ("x-amz-copy-source-range", "bytes=0-65535"),
    ],
    b"",
  )
  .await;
  obj.short_read_by_one.set(false);
  assert_eq!(failed_copy.status, 500);
  assert!(
    failed_copy
      .body_str()
      .contains("<Code>InternalError</Code>"),
    "expected InternalError XML, got {}",
    failed_copy.body_str()
  );

  let list_parts = send_signed(
    addr,
    &host,
    "GET",
    &format!("/plain-bkt/dst.bin?uploadId={uid}"),
    creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(list_parts.status, 200);
  assert!(
    !list_parts.body_str().contains("<PartNumber>"),
    "short read must not commit any multipart part record: {}",
    list_parts.body_str()
  );

  stop.trigger();
  let _ = srv.await;
}
