//! Regression tests for AR42_02 and AR42_03:
//! - Strict `read_range_checked_with` across `multipart_complete` (`resolve_part_chunk_len` 4-byte
//!   short read and `assemble_multipart_stream` 1-byte short read return 500 InternalError)
//! - Tampered `SSECCK01` header `plain_len != size_byte` fails with 500 InternalError on GET and
//!   UploadPartCopy
//! - Plaintext copy source with unexpected `x-amz-copy-source-server-side-encryption-*` headers is
//!   rejected with 400 InvalidRequest, and key MD5 mismatch returns 403 AccessDenied

mod common;

use core::{
  cell::{Cell, RefCell},
  future::Future,
};
use std::rc::Rc;

use anydb_base::crypto::md5;
use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_s3_gateway::{
  BoundS3Server, S3GatewayCfg, bind_s3_gateway,
  checksum::{base64_encode, open_sse_c_stored, sse_part_aad, ssec_object_aad},
  meta::{
    DEFAULT_BUCKET_NS, MultipartPartRecord, SseAlg, mp_part_range, parse_upload_id,
    push_unique_fence,
  },
};
use anydb_spi_kv::{KeyRange, KvStore, KvTxn};
use anydb_spi_obj::{
  DEFAULT_CHUNK_BYTE, ListPage, ListPageReq, ObjData, ObjKey, ObjMeta, ObjResult, ObjStore,
  ObjStreamStore, PutCond, RangeSpec, StreamGetReq, StreamPutInit,
};
use anydb_spi_type::{EngineId, EngineMask, Epoch, TenantId};
use anydb_tenant::TenantPlane;
use chunk_aead::{
  AeadAlg, CHUNK_HDR_LEN, CHUNK_MAGIC, ChunkCfg, ChunkCoalescer, seal_chunked_into,
};
use common::{send_signed, setup_tenant_owner, xml_tag};
use hio::spawn_local;
use icode::{decode as icode_decode, encode as icode_encode};

#[derive(Clone)]
struct IntegrityFaultObjStore {
  inner: MemObjStore,
  short_peek_4_bytes: Rc<Cell<bool>>,
  short_read_by_one: Rc<Cell<bool>>,
  corrupt_plain_byte: Rc<Cell<bool>>,
  tamper_ssec_plain_len: Rc<Cell<Option<u64>>>,
  put_stream_chunk_lens: Rc<RefCell<Vec<usize>>>,
}

impl IntegrityFaultObjStore {
  fn new() -> Self {
    Self {
      inner: MemObjStore::new(),
      short_peek_4_bytes: Rc::new(Cell::new(false)),
      short_read_by_one: Rc::new(Cell::new(false)),
      corrupt_plain_byte: Rc::new(Cell::new(false)),
      tamper_ssec_plain_len: Rc::new(Cell::new(None)),
      put_stream_chunk_lens: Rc::new(RefCell::new(Vec::new())),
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
    if self.short_peek_4_bytes.get() && range.off == 0 && range.len == CHUNK_HDR_LEN as u32 {
      bytes.truncate(4);
      return Ok(bytes);
    }
    if self.short_read_by_one.get() && !bytes.is_empty() {
      bytes.pop();
      return Ok(bytes);
    }
    if self.corrupt_plain_byte.get() && !bytes.is_empty() {
      bytes[0] ^= 0xff;
    }
    if let Some(fake_len) = self.tamper_ssec_plain_len.get()
      && range.off == 0
      && bytes.len() >= CHUNK_HDR_LEN
      && bytes.starts_with(CHUNK_MAGIC)
    {
      bytes[16..24].copy_from_slice(&fake_len.to_be_bytes());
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
  async fn put_stream<F, Fut>(&self, init: StreamPutInit, mut next_chunk: F) -> ObjResult<ObjMeta>
  where
    F: FnMut() -> Fut,
    Fut: Future<Output = ObjResult<Option<Vec<u8>>>>,
  {
    self.put_stream_chunk_lens.borrow_mut().clear();
    let lens = self.put_stream_chunk_lens.clone();
    self
      .inner
      .put_stream(init, move || {
        let fut = next_chunk();
        let lens_inner = lens.clone();
        async move {
          let chunk = fut.await?;
          if let Some(buf) = &chunk {
            lens_inner.borrow_mut().push(buf.len());
          }
          Ok(chunk)
        }
      })
      .await
  }

  async fn get_stream<F, Fut>(&self, req: StreamGetReq, on_chunk: F) -> ObjResult<u64>
  where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = ObjResult<()>>,
  {
    self.inner.get_stream(req, on_chunk).await
  }
}

fn ssec_dst_hdrs<'a>(key_b64: &'a str, md5_b64: &'a str) -> [(&'static str, &'a str); 3] {
  [
    ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
    ("x-amz-server-side-encryption-customer-key", key_b64),
    ("x-amz-server-side-encryption-customer-key-md5", md5_b64),
  ]
}

fn ssec_copy_src_hdrs<'a>(
  src: &'a str,
  key_b64: &'a str,
  md5_b64: &'a str,
) -> [(&'static str, &'a str); 4] {
  [
    ("x-amz-copy-source", src),
    (
      "x-amz-copy-source-server-side-encryption-customer-algorithm",
      "AES256",
    ),
    (
      "x-amz-copy-source-server-side-encryption-customer-key",
      key_b64,
    ),
    (
      "x-amz-copy-source-server-side-encryption-customer-key-md5",
      md5_b64,
    ),
  ]
}

async fn setup_fault_gateway(
  name: &str,
  slug: &str,
  secret: &[u8],
) -> (
  MemKvStore,
  IntegrityFaultObjStore,
  TenantPlane<MemKvStore>,
  TenantId,
  BoundS3Server<MemKvStore, IntegrityFaultObjStore>,
  String,
  Vec<u8>,
  Shutdown,
) {
  let kv = MemKvStore::new();
  let obj = IntegrityFaultObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (tid, _owner, ak, sk) = setup_tenant_owner(&plane, name, slug, secret).await;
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
  (kv, obj, plane, tid, bound, ak, sk, stop)
}

#[hio::test]
async fn ar42_02_multipart_complete_short_read_and_tampered_ssec_header_rejected() {
  let (kv, obj, plane, tid, bound, ak, sk, stop) =
    setup_fault_gateway("ar42-02", "ar4202", b"ar42-02-secret").await;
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
  let ssec_hdrs = ssec_dst_hdrs(&ssec_b64, &ssec_md5);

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
  let (ps, pe) = mp_part_range(bucket_id, parse_upload_id(&uid_ssec).expect("uid"));
  let part_pairs = kv
    .scan(&KeyRange::forward(ps, pe, 8), None, None)
    .await
    .expect("scan part");
  assert_eq!(part_pairs.len(), 1);
  let mut part_rec: MultipartPartRecord = icode_decode(&part_pairs[0].val).expect("decode part");
  let chunk_32k = 32 * 1024_u32;
  let mut repacked = Vec::new();
  let part_aad = sse_part_aad(bucket_id, "ssec-mp.bin", SseAlg::None, "", &uid_ssec, 1);
  seal_chunked_into(
    AeadAlg::Aes256Gcm,
    chunk_32k,
    &ssec_key,
    &part_aad,
    &part_payload,
    &mut repacked,
  )
  .expect("seal");
  let part_ok = part_rec
    .blob_coord
    .expect("part coord")
    .to_obj_key()
    .expect("part ok");
  assert!(obj.delete(&part_ok).await.expect("del old part"));
  let _ = obj
    .put(&part_ok, &repacked, PutCond::if_absent())
    .await
    .expect("put 32k chunked part");
  part_rec.stored_byte = 0;
  let mut fence_li = Vec::new();
  push_unique_fence(&kv, &mut fence_li, &part_pairs[0].key).expect("fence");
  let mut txn = kv.begin(None).await.expect("txn");
  txn
    .put(part_pairs[0].key.clone(), icode_encode(&part_rec))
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

  // AR52_03: tampered SSECCK01 part header `plain_len != size_byte` fails with 500 without commit.
  obj.tamper_ssec_plain_len.set(Some(64 * 1024));
  let u_ssec = format!("/ar42-bkt/ssec-mp.bin?uploadId={uid_ssec}");
  macro_rules! req_a {
    ($m:expr, $p:expr, $h:expr, $b:expr) => {
      send_signed(addr, &host, $m, $p, creds, $h, $b).await
    };
  }
  let bad_hdr = req_a!("POST", &u_ssec, &[], comp_ssec_xml.as_bytes());
  obj.tamper_ssec_plain_len.set(None);
  assert_eq!(bad_hdr.status, 500);
  assert!(bad_hdr.body_str().contains("<Code>InternalError</Code>"));
  let r404 = req_a!("GET", "/ar42-bkt/ssec-mp.bin", &ssec_hdrs, b"");
  assert_eq!(r404.status, 404);

  let ok_comp = req_a!("POST", &u_ssec, &[], comp_ssec_xml.as_bytes());
  assert_eq!(ok_comp.status, 200);
  let ok_get = req_a!("GET", "/ar42-bkt/ssec-mp.bin", &ssec_hdrs, b"");
  assert_eq!(ok_get.status, 200);
  assert_eq!(ok_get.body, part_payload);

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
  let copy_src_hdrs = ssec_copy_src_hdrs("/ar42-bkt/tampered.bin", &ssec_b64, &ssec_md5);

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
  let (_kv, _obj, _plane, _tid, bound, ak, sk, stop) =
    setup_fault_gateway("ar42-03", "ar4203", b"ar42-03-secret").await;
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
  let ssec_dst = ssec_dst_hdrs(&k1_b64, &k1_md5);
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
    &ssec_copy_src_hdrs("/ar42-hdr/plain.txt", &k1_b64, &k1_md5),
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
    &ssec_copy_src_hdrs("/ar42-hdr/plain.txt", &k1_b64, &k1_md5),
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
    &ssec_copy_src_hdrs("/ar42-hdr/enc.txt", &wrong_b64, &wrong_md5),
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

#[hio::test]
async fn ar52_02_coalescer_bounded_4mib_and_stream_reencrypt_coalesced() {
  // 1. Feed a single 4 MiB slice into `ChunkCoalescer` and verify exact 256 KiB output capacities.
  let plain_4m: Vec<u8> = (0..(4 * 1024 * 1024_usize))
    .map(|i| ((i * 17 + 9) & 0xff) as u8)
    .collect();
  let key = [0x5a_u8; 32];
  let aad = ssec_object_aad(42, "bounded.bin");
  let mut coalescer = ChunkCoalescer::new(
    ChunkCfg::default(),
    Some((&key, &aad)),
    plain_4m.len() as u64,
  )
  .expect("coalescer");
  let mut sealed_all = Vec::new();
  let mut off = 0usize;
  while off < plain_4m.len() {
    let n = coalescer
      .push_plain_step(&plain_4m[off..])
      .expect("push_plain_step");
    assert!(n > 0);
    off += n;
    assert!(coalescer.queued_plain_total() <= plain_4m.len() as u64);
    while let Some(chunk) = coalescer.pop_ready_chunk() {
      assert_eq!(chunk.len(), DEFAULT_CHUNK_BYTE);
      assert_eq!(chunk.capacity(), DEFAULT_CHUNK_BYTE);
      sealed_all.extend_from_slice(&chunk);
    }
  }
  coalescer.finish().expect("finish");
  while let Some(chunk) = coalescer.pop_ready_chunk() {
    assert!(chunk.len() <= DEFAULT_CHUNK_BYTE);
    sealed_all.extend_from_slice(&chunk);
  }
  let stats = coalescer.into_stats();
  assert_eq!(stats.plain_total, plain_4m.len() as u64);
  assert_eq!(stats.stored_total, sealed_all.len() as u64);
  assert_eq!(
    open_sse_c_stored(&key, 42, "bounded.bin", 0, &sealed_all).expect("decrypt"),
    plain_4m
  );

  // 2. UploadPartCopy > INLINE_MAX_BYTE streams through `stream_reencrypt_to_obj` coalescing.
  let (_kv, obj, _plane, _tid, bound, ak, sk, stop) =
    setup_fault_gateway("ar52-02", "ar5202", b"ar52-02-secret").await;
  let addr = bound.local_addr().expect("local_addr");
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  let host = format!("127.0.0.1:{}", addr.port());
  let creds = (ak.as_str(), sk.as_slice());

  macro_rules! req {
    ($m:expr, $p:expr, $h:expr, $b:expr) => {
      send_signed(addr, &host, $m, $p, creds, $h, $b).await
    };
  }

  assert_eq!(req!("PUT", "/ar52-bkt", &[], b"").status, 200);
  let src_5m: Vec<u8> = (0..(5 * 1024 * 1024_usize))
    .map(|i| ((i * 31 + 3) & 0xff) as u8)
    .collect();
  let put_src = req!("PUT", "/ar52-bkt/src-5m.bin", &[], &src_5m);
  assert_eq!(put_src.status, 200);

  let ssec_b64 = base64_encode(&key);
  let ssec_md5 = base64_encode(&md5(&key));
  let ssec_hdrs = ssec_dst_hdrs(&ssec_b64, &ssec_md5);
  let init = req!("POST", "/ar52-bkt/dst-5m.bin?uploads", &ssec_hdrs, b"");
  assert_eq!(init.status, 200);
  let Some(uid) = xml_tag(init.body_str(), "UploadId") else {
    assert_eq!(init.body_str(), "missing UploadId");
    return;
  };
  let copy_hdrs = [
    ("x-amz-copy-source", "/ar52-bkt/src-5m.bin"),
    ssec_hdrs[0],
    ssec_hdrs[1],
    ssec_hdrs[2],
  ];
  let dst_p1 = format!("/ar52-bkt/dst-5m.bin?partNumber=1&uploadId={uid}");
  let copy_resp = req!("PUT", &dst_p1, &copy_hdrs, b"");
  assert_eq!(copy_resp.status, 200);
  let chunk_lens = obj.put_stream_chunk_lens.borrow().clone();
  assert!(chunk_lens.len() <= 22, "chunks <= 22: {chunk_lens:?}");
  assert_eq!(chunk_lens[0], DEFAULT_CHUNK_BYTE);
  let Some(etag) = xml_tag(copy_resp.body_str(), "ETag") else {
    assert_eq!(copy_resp.body_str(), "missing ETag");
    return;
  };
  let comp_xml = format!(
    "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>"
  );
  let comp_path = format!("/ar52-bkt/dst-5m.bin?uploadId={uid}");
  let comp_dst = req!("POST", &comp_path, &[], comp_xml.as_bytes());
  assert_eq!(comp_dst.status, 200);
  let got = req!("GET", "/ar52-bkt/dst-5m.bin", &ssec_hdrs, b"");
  assert_eq!(got.status, 200);
  assert_eq!(got.body, src_5m);

  // 3. UploadPartCopy range slice from 5 MiB CHKMP001 streams through `stream_reencrypt_to_obj`.
  let rng_init = req!("POST", "/ar52-bkt/rng.bin?uploads", &[], b"");
  assert_eq!(rng_init.status, 200);
  let Some(rng_uid) = xml_tag(rng_init.body_str(), "UploadId") else {
    assert_eq!(rng_init.body_str(), "missing range UploadId");
    return;
  };
  let rng_base = ssec_copy_src_hdrs("/ar52-bkt/dst-5m.bin", &ssec_b64, &ssec_md5);
  let rng_hdrs = [
    rng_base[0],
    rng_base[1],
    rng_base[2],
    rng_base[3],
    ("x-amz-copy-source-range", "bytes=131072-2752511"),
  ];
  let rng_p1 = format!("/ar52-bkt/rng.bin?partNumber=1&uploadId={rng_uid}");
  let rng_copy = req!("PUT", &rng_p1, &rng_hdrs, b"");
  assert_eq!(rng_copy.status, 200);
  let Some(rng_etag) = xml_tag(rng_copy.body_str(), "ETag") else {
    assert_eq!(rng_copy.body_str(), "missing range ETag");
    return;
  };
  let rng_comp = format!(
    "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{rng_etag}</ETag></Part></CompleteMultipartUpload>"
  );
  let rng_fin = format!("/ar52-bkt/rng.bin?uploadId={rng_uid}");
  let rng_done = req!("POST", &rng_fin, &[], rng_comp.as_bytes());
  assert_eq!(rng_done.status, 200);
  let rng_got = req!("GET", "/ar52-bkt/rng.bin", &[], b"");
  assert_eq!(rng_got.status, 200);
  assert_eq!(rng_got.body, src_5m[131072..=2752511]);

  // 4. Invalid CopyObject tagging header fails before any blob write; corrupt plain copy returns 500.
  let Ok(before) = obj.inner.list_page(&ListPageReq::prefix("", 1024)).await else {
    assert_eq!("list_page", "ok");
    return;
  };
  let bad_tag_hdrs = [
    ("x-amz-copy-source", "/ar52-bkt/src-5m.bin"),
    ("x-amz-tagging-directive", "REPLACE"),
    ("x-amz-tagging", "=bad"),
  ];
  let bad_tag = req!("PUT", "/ar52-bkt/bad-tag.bin", &bad_tag_hdrs, b"");
  assert_eq!(bad_tag.status, 400);
  assert!(bad_tag.body_str().contains("<Code>InvalidTag</Code>"));

  let rng_p2_init = req!("POST", "/ar52-bkt/rng2.bin?uploads", &[], b"");
  assert_eq!(rng_p2_init.status, 200);
  let Some(rng2_uid) = xml_tag(rng_p2_init.body_str(), "UploadId") else {
    assert_eq!(rng_p2_init.body_str(), "missing rng2 UploadId");
    return;
  };
  obj.corrupt_plain_byte.set(true);
  let rng_p2 = format!("/ar52-bkt/rng2.bin?partNumber=1&uploadId={rng2_uid}");
  let plain_src = [("x-amz-copy-source", "/ar52-bkt/src-5m.bin")];
  let bad_crc = req!("PUT", &rng_p2, &plain_src, b"");
  obj.corrupt_plain_byte.set(false);
  assert_eq!(bad_crc.status, 500);
  let Ok(after) = obj.inner.list_page(&ListPageReq::prefix("", 1024)).await else {
    assert_eq!("list_page", "ok");
    return;
  };
  assert_eq!(after.item_li.len(), before.item_li.len());

  stop.trigger();
  let _ = srv.await;
}
