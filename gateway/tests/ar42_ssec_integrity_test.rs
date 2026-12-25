//! Regression tests for AR42_02 and AR42_03:
//! - Strict `read_range_checked_with` across `multipart_complete` (`resolve_part_chunk_len` 4-byte
//!   short read and `assemble_multipart_stream` 1-byte short read return 500 InternalError)
//! - Tampered `SSECCK01` header `plain_len != size_byte` fails with 500 InternalError on GET and
//!   UploadPartCopy
//! - Plaintext copy source with unexpected `x-amz-copy-source-server-side-encryption-*` headers is
//!   rejected with 400 InvalidRequest, and key MD5 mismatch returns 403 AccessDenied

mod common;

use core::{cell::Cell, future::Future};
use std::rc::Rc;

use anydb_base::crypto::md5;
use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_s3_gateway::{
  S3GatewayCfg, bind_s3_gateway,
  checksum::{base64_encode, seal_sse_c, ssec_part_aad},
  meta::{DEFAULT_BUCKET_NS, MultipartPartRecord, mp_part_range, push_unique_fence},
  xml::xml_tag,
};
use anydb_spi_kv::{KeyRange, KvStore, KvTxn};
use anydb_spi_obj::{
  ListPage, ListPageReq, ObjData, ObjKey, ObjMeta, ObjResult, ObjStore, ObjStreamStore, PutCond,
  RangeSpec, StreamGetReq, StreamPutInit,
};
use anydb_spi_type::{EngineId, EngineMask, Epoch};
use anydb_tenant::TenantPlane;
use common::{send_signed, setup_tenant_owner};
use hio::spawn_local;
use icode::{decode as icode_decode, encode as icode_encode};

#[derive(Clone)]
struct IntegrityFaultObjStore {
  inner: MemObjStore,
  short_peek_4_bytes: Rc<Cell<bool>>,
  short_read_by_one: Rc<Cell<bool>>,
  tamper_ssec_plain_len: Rc<Cell<Option<u64>>>,
}

impl IntegrityFaultObjStore {
  fn new() -> Self {
    Self {
      inner: MemObjStore::new(),
      short_peek_4_bytes: Rc::new(Cell::new(false)),
      short_read_by_one: Rc::new(Cell::new(false)),
      tamper_ssec_plain_len: Rc::new(Cell::new(None)),
    }
  }
}

impl ObjStore for IntegrityFaultObjStore {
  async fn put(&self, key: &ObjKey, data: &[u8], cond: PutCond) -> ObjResult<ObjMeta> {
    self.inner.put(key, data, cond).await
  }

  async fn get(&self, key: &ObjKey) -> ObjResult<ObjData> {
    self.inner.get(key).await
  }

  async fn range_read(&self, key: &ObjKey, range: RangeSpec) -> ObjResult<Vec<u8>> {
    let mut bytes = self.inner.range_read(key, range).await?;
    if self.short_peek_4_bytes.get() && range.off == 0 && range.len == 20 {
      bytes.truncate(4);
      return Ok(bytes);
    }
    if self.short_read_by_one.get() && !bytes.is_empty() {
      bytes.pop();
      return Ok(bytes);
    }
    if let Some(fake_len) = self.tamper_ssec_plain_len.get()
      && range.off == 0
      && bytes.len() >= 20
      && bytes.starts_with(b"SSECCK01")
    {
      bytes[12..20].copy_from_slice(&fake_len.to_be_bytes());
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

impl ObjStreamStore for IntegrityFaultObjStore {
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

#[hio::test]
async fn ar42_02_multipart_complete_short_read_and_tampered_ssec_header_rejected() {
  let kv = MemKvStore::new();
  let obj = IntegrityFaultObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (tid, _owner, ak, sk) =
    setup_tenant_owner(&plane, "ar42-02", "ar4202", b"ar42-02-secret").await;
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
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  let host = format!("127.0.0.1:{}", addr.port());
  let creds = (ak.as_str(), sk.as_slice());

  assert_eq!(
    send_signed(addr, &host, "PUT", "/ar42-bkt", creds, &[], b"")
      .await
      .status,
    200
  );

  // (a) 4-byte short read in `resolve_part_chunk_len` returns 500 without committing corrupt SSECIDX1.
  let ssec_key = [0x37_u8; 32];
  let ssec_b64 = base64_encode(&ssec_key);
  let ssec_md5 = base64_encode(&md5(&ssec_key));
  let ssec_hdrs = [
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

  let init_ssec = send_signed(
    addr,
    &host,
    "POST",
    "/ar42-bkt/ssec-mp.bin?uploads",
    creds,
    &ssec_hdrs,
    b"",
  )
  .await;
  assert_eq!(init_ssec.status, 200);
  let uid_ssec = xml_tag(init_ssec.body_str(), "UploadId").expect("uid");
  let part_payload = vec![0x6a_u8; 256 * 1024];
  let up_ssec_part = send_signed(
    addr,
    &host,
    "PUT",
    &format!("/ar42-bkt/ssec-mp.bin?partNumber=1&uploadId={uid_ssec}"),
    creds,
    &ssec_hdrs,
    &part_payload,
  )
  .await;
  assert_eq!(up_ssec_part.status, 200);
  let etag_ssec = up_ssec_part.header("etag").expect("etag").to_owned();
  let bucket_id = plane
    .resource_by_name(tid, DEFAULT_BUCKET_NS, EngineId::S3.get(), "ar42-bkt")
    .await
    .expect("res")
    .expect("bucket")
    .resource_id;
  let (ps, pe) = mp_part_range(bucket_id, &uid_ssec);
  let part_pairs = kv
    .scan(&KeyRange::forward(ps, pe, 8), None, None)
    .await
    .expect("scan part");
  assert_eq!(part_pairs.len(), 1);
  let pair = &part_pairs[0];
  let mut part_rec: MultipartPartRecord = icode_decode(&pair.val).expect("decode part");
  let chunk_32k = 32 * 1024_usize;
  let mut repacked = Vec::with_capacity(part_payload.len() + 20 + 8 * 48);
  repacked.extend_from_slice(b"SSECCK01");
  repacked.extend_from_slice(&(chunk_32k as u32).to_be_bytes());
  repacked.extend_from_slice(&(part_payload.len() as u64).to_be_bytes());
  let part_aad = ssec_part_aad(bucket_id, &uid_ssec, 1);
  for (idx, chunk) in part_payload.chunks(chunk_32k).enumerate() {
    let mut chunk_aad = Vec::with_capacity(part_aad.len() + 8);
    chunk_aad.extend_from_slice(&part_aad);
    chunk_aad.extend_from_slice(&(idx as u64).to_be_bytes());
    repacked.extend_from_slice(&seal_sse_c(&ssec_key, &chunk_aad, chunk).expect("seal"));
  }
  let part_ok = ObjKey::parse(&part_rec.obj_key).expect("part ok");
  assert!(obj.delete(&part_ok).await.expect("del old part"));
  let _ = obj
    .put(&part_ok, &repacked, PutCond::if_absent())
    .await
    .expect("put 32k chunked part");
  part_rec.stored_byte = 0;
  let mut fence_li = Vec::new();
  push_unique_fence(&kv, &mut fence_li, &pair.key).expect("fence");
  let mut txn = kv.begin(None).await.expect("txn");
  txn
    .put(pair.key.clone(), icode_encode(&part_rec))
    .expect("put rec");
  txn.commit(&fence_li, None).await.expect("commit rec");

  let comp_ssec_xml = format!(
    "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag_ssec}</ETag></Part></CompleteMultipartUpload>"
  );

  obj.short_peek_4_bytes.set(true);
  let short_peek_resp = send_signed(
    addr,
    &host,
    "POST",
    &format!("/ar42-bkt/ssec-mp.bin?uploadId={uid_ssec}"),
    creds,
    &[],
    comp_ssec_xml.as_bytes(),
  )
  .await;
  obj.short_peek_4_bytes.set(false);
  assert_eq!(short_peek_resp.status, 500);
  assert!(
    short_peek_resp
      .body_str()
      .contains("<Code>InternalError</Code>")
  );

  let get_uncommitted = send_signed(
    addr,
    &host,
    "GET",
    "/ar42-bkt/ssec-mp.bin",
    creds,
    &ssec_hdrs,
    b"",
  )
  .await;
  assert_eq!(get_uncommitted.status, 404);

  let comp_ssec_ok = send_signed(
    addr,
    &host,
    "POST",
    &format!("/ar42-bkt/ssec-mp.bin?uploadId={uid_ssec}"),
    creds,
    &[],
    comp_ssec_xml.as_bytes(),
  )
  .await;
  assert_eq!(comp_ssec_ok.status, 200);
  let get_ssec_ok = send_signed(
    addr,
    &host,
    "GET",
    "/ar42-bkt/ssec-mp.bin",
    creds,
    &ssec_hdrs,
    b"",
  )
  .await;
  assert_eq!(get_ssec_ok.status, 200);
  assert_eq!(get_ssec_ok.body, part_payload);

  // (b) 1-byte short read in `assemble_multipart_stream` returns 500 InternalError.
  let init_plain = send_signed(
    addr,
    &host,
    "POST",
    "/ar42-bkt/plain-mp.bin?uploads",
    creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(init_plain.status, 200);
  let uid_plain = xml_tag(init_plain.body_str(), "UploadId").expect("uid");
  let plain_part = vec![0x4d_u8; 200 * 1024];
  let up_p1 = send_signed(
    addr,
    &host,
    "PUT",
    &format!("/ar42-bkt/plain-mp.bin?partNumber=1&uploadId={uid_plain}"),
    creds,
    &[],
    &plain_part,
  )
  .await;
  assert_eq!(up_p1.status, 200);
  let etag1 = up_p1.header("etag").expect("etag1").to_owned();
  let up_p2 = send_signed(
    addr,
    &host,
    "PUT",
    &format!("/ar42-bkt/plain-mp.bin?partNumber=2&uploadId={uid_plain}"),
    creds,
    &[],
    &plain_part,
  )
  .await;
  assert_eq!(up_p2.status, 200);
  let etag2 = up_p2.header("etag").expect("etag2").to_owned();
  let comp_plain_xml = format!(
    "<CompleteMultipartUpload>\
     <Part><PartNumber>1</PartNumber><ETag>{etag1}</ETag></Part>\
     <Part><PartNumber>2</PartNumber><ETag>{etag2}</ETag></Part>\
     </CompleteMultipartUpload>"
  );

  obj.short_read_by_one.set(true);
  let short_stream_resp = send_signed(
    addr,
    &host,
    "POST",
    &format!("/ar42-bkt/plain-mp.bin?uploadId={uid_plain}"),
    creds,
    &[],
    comp_plain_xml.as_bytes(),
  )
  .await;
  obj.short_read_by_one.set(false);
  assert_eq!(short_stream_resp.status, 500);
  assert!(
    short_stream_resp
      .body_str()
      .contains("<Code>InternalError</Code>")
  );

  // (c) Tampered `SSECCK01` header `plain_len != size_byte` fails with 500 on GET and UploadPartCopy.
  let ssec_single = vec![0x91_u8; 256 * 1024];
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/ar42-bkt/tampered.bin",
      creds,
      &ssec_hdrs,
      &ssec_single,
    )
    .await
    .status,
    200
  );
  let init_dst = send_signed(
    addr,
    &host,
    "POST",
    "/ar42-bkt/tampered-copy.bin?uploads",
    creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(init_dst.status, 200);
  let uid_dst = xml_tag(init_dst.body_str(), "UploadId").expect("uid");
  let copy_src_hdrs = [
    (
      "x-amz-copy-source-server-side-encryption-customer-algorithm",
      "AES256",
    ),
    (
      "x-amz-copy-source-server-side-encryption-customer-key",
      ssec_b64.as_str(),
    ),
    (
      "x-amz-copy-source-server-side-encryption-customer-key-md5",
      ssec_md5.as_str(),
    ),
    ("x-amz-copy-source", "/ar42-bkt/tampered.bin"),
  ];

  obj.tamper_ssec_plain_len.set(Some(64 * 1024));
  let get_tampered = send_signed(
    addr,
    &host,
    "GET",
    "/ar42-bkt/tampered.bin",
    creds,
    &ssec_hdrs,
    b"",
  )
  .await;
  assert_eq!(get_tampered.status, 500);
  let copy_tampered = send_signed(
    addr,
    &host,
    "PUT",
    &format!("/ar42-bkt/tampered-copy.bin?partNumber=1&uploadId={uid_dst}"),
    creds,
    &copy_src_hdrs,
    b"",
  )
  .await;
  obj.tamper_ssec_plain_len.set(None);
  assert_eq!(copy_tampered.status, 500);
  assert!(
    copy_tampered
      .body_str()
      .contains("<Code>InternalError</Code>")
  );

  stop.trigger();
  let _ = srv.await;
}

#[hio::test]
async fn ar42_03_copy_rejects_unexpected_source_ssec_and_mismatched_md5() {
  let kv = MemKvStore::new();
  let obj = IntegrityFaultObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (_tid, _owner, ak, sk) =
    setup_tenant_owner(&plane, "ar42-03", "ar4203", b"ar42-03-secret").await;
  let stop = Shutdown::new();
  let bound = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr"),
    kv,
    obj,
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
    send_signed(addr, &host, "PUT", "/ar42-hdr", creds, &[], b"")
      .await
      .status,
    200
  );

  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/ar42-hdr/plain.txt",
      creds,
      &[],
      b"hello"
    )
    .await
    .status,
    200
  );

  let k1 = [0x11_u8; 32];
  let k1_b64 = base64_encode(&k1);
  let k1_md5 = base64_encode(&md5(&k1));
  let ssec_dst = [
    ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
    ("x-amz-server-side-encryption-customer-key", k1_b64.as_str()),
    (
      "x-amz-server-side-encryption-customer-key-md5",
      k1_md5.as_str(),
    ),
  ];
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/ar42-hdr/enc.txt",
      creds,
      &ssec_dst,
      b"secret",
    )
    .await
    .status,
    200
  );

  let wrong_key = [0x22_u8; 32];
  let wrong_b64 = base64_encode(&wrong_key);
  let wrong_md5 = base64_encode(&md5(&wrong_key));

  // Plaintext CopyObject with unexpected copy-source SSE-C headers -> 400 InvalidRequest.
  let plain_copy_resp = send_signed(
    addr,
    &host,
    "PUT",
    "/ar42-hdr/plain-dst.txt",
    creds,
    &[
      ("x-amz-copy-source", "/ar42-hdr/plain.txt"),
      (
        "x-amz-copy-source-server-side-encryption-customer-algorithm",
        "AES256",
      ),
      (
        "x-amz-copy-source-server-side-encryption-customer-key",
        k1_b64.as_str(),
      ),
      (
        "x-amz-copy-source-server-side-encryption-customer-key-md5",
        k1_md5.as_str(),
      ),
    ],
    b"",
  )
  .await;
  assert_eq!(plain_copy_resp.status, 400);
  assert!(
    plain_copy_resp
      .body_str()
      .contains("<Code>InvalidRequest</Code>")
  );

  // Plaintext UploadPartCopy with unexpected copy-source SSE-C headers -> 400 InvalidRequest.
  let init_mp = send_signed(
    addr,
    &host,
    "POST",
    "/ar42-hdr/mp-dst.txt?uploads",
    creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(init_mp.status, 200);
  let uid = xml_tag(init_mp.body_str(), "UploadId").expect("uid");
  let plain_part_copy = send_signed(
    addr,
    &host,
    "PUT",
    &format!("/ar42-hdr/mp-dst.txt?partNumber=1&uploadId={uid}"),
    creds,
    &[
      ("x-amz-copy-source", "/ar42-hdr/plain.txt"),
      (
        "x-amz-copy-source-server-side-encryption-customer-algorithm",
        "AES256",
      ),
      (
        "x-amz-copy-source-server-side-encryption-customer-key",
        k1_b64.as_str(),
      ),
      (
        "x-amz-copy-source-server-side-encryption-customer-key-md5",
        k1_md5.as_str(),
      ),
    ],
    b"",
  )
  .await;
  assert_eq!(plain_part_copy.status, 400);
  assert!(
    plain_part_copy
      .body_str()
      .contains("<Code>InvalidRequest</Code>")
  );

  // Encrypted UploadPartCopy with mismatched customer key MD5 -> 403 AccessDenied.
  let wrong_md5_part_copy = send_signed(
    addr,
    &host,
    "PUT",
    &format!("/ar42-hdr/mp-dst.txt?partNumber=1&uploadId={uid}"),
    creds,
    &[
      ("x-amz-copy-source", "/ar42-hdr/enc.txt"),
      (
        "x-amz-copy-source-server-side-encryption-customer-algorithm",
        "AES256",
      ),
      (
        "x-amz-copy-source-server-side-encryption-customer-key",
        wrong_b64.as_str(),
      ),
      (
        "x-amz-copy-source-server-side-encryption-customer-key-md5",
        wrong_md5.as_str(),
      ),
    ],
    b"",
  )
  .await;
  assert_eq!(wrong_md5_part_copy.status, 403);
  assert!(
    wrong_md5_part_copy
      .body_str()
      .contains("<Code>AccessDenied</Code>")
  );

  stop.trigger();
  let _ = srv.await;
}
