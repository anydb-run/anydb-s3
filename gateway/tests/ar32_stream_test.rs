//! Regression tests for AR32_03 (streaming SSE-C chunk helper deduplication,
//! client disconnect cancellation for SSECMP01, and 256 KiB coalescing for SSE-C PUT).

mod common;

use core::{
  cell::{Cell, RefCell},
  future::Future,
  str::from_utf8,
  time::Duration,
};
use std::rc::Rc;

use anydb_base::crypto::md5;
use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_s3_gateway::{
  S3GatewayCfg, SigV4SignReq, bind_s3_gateway, checksum::base64_encode, sign_sigv4_headers,
};
use anydb_spi_obj::{
  ListPage, ListPageReq, ObjData, ObjKey, ObjMeta, ObjResult, ObjStore, ObjStreamStore, PutCond,
  RangeSpec, StreamGetReq, StreamPutInit,
};
use anydb_spi_type::{EngineMask, Epoch};
use anydb_tenant::TenantPlane;
use common::{send_signed, setup_tenant_owner, write_all, xml_tag};
use hio::{current_net_core, spawn_local, tcp::TcpStream, time::sleep};
use hio_trait::AsyncReadRent;

struct Ar32ProbeState {
  inner: MemObjStore,
  range_read_calls: Cell<usize>,
  chunk_read_offs: RefCell<Vec<u64>>,
  pace_chunk_reads: Cell<bool>,
  put_stream_chunk_lens: RefCell<Vec<usize>>,
}

#[derive(Clone)]
struct Ar32ProbeObjStore {
  state: Rc<Ar32ProbeState>,
}

impl Ar32ProbeObjStore {
  fn new() -> Self {
    Self {
      state: Rc::new(Ar32ProbeState {
        inner: MemObjStore::new(),
        range_read_calls: Cell::new(0),
        chunk_read_offs: RefCell::new(Vec::new()),
        pace_chunk_reads: Cell::new(false),
        put_stream_chunk_lens: RefCell::new(Vec::new()),
      }),
    }
  }
}

impl ObjStore for Ar32ProbeObjStore {
  async fn put(&self, key: &ObjKey, data: &[u8], cond: PutCond) -> ObjResult<ObjMeta> {
    self.state.inner.put(key, data, cond).await
  }

  async fn get(&self, key: &ObjKey) -> ObjResult<ObjData> {
    self.state.inner.get(key).await
  }

  async fn range_read(&self, key: &ObjKey, range: RangeSpec) -> ObjResult<Vec<u8>> {
    self
      .state
      .range_read_calls
      .set(self.state.range_read_calls.get() + 1);
    if self.state.pace_chunk_reads.get() && range.len >= 65_536 {
      self.state.chunk_read_offs.borrow_mut().push(range.off);
      sleep(Duration::from_millis(5)).await;
    }
    self.state.inner.range_read(key, range).await
  }

  async fn head(&self, key: &ObjKey) -> ObjResult<ObjMeta> {
    self.state.inner.head(key).await
  }

  async fn delete(&self, key: &ObjKey) -> ObjResult<bool> {
    self.state.inner.delete(key).await
  }

  async fn delete_if_version(&self, key: &ObjKey, expected_version: u64) -> ObjResult<bool> {
    self
      .state
      .inner
      .delete_if_version(key, expected_version)
      .await
  }

  async fn list_page(&self, req: &ListPageReq) -> ObjResult<ListPage> {
    self.state.inner.list_page(req).await
  }

  async fn fence_epoch(&self, scope: &str, epoch: Epoch) -> ObjResult<Epoch> {
    self.state.inner.fence_epoch(scope, epoch).await
  }
}

impl ObjStreamStore for Ar32ProbeObjStore {
  async fn put_stream<F, Fut>(&self, init: StreamPutInit, mut next_chunk: F) -> ObjResult<ObjMeta>
  where
    F: FnMut() -> Fut,
    Fut: Future<Output = ObjResult<Option<Vec<u8>>>>,
  {
    let state = Rc::clone(&self.state);
    self
      .state
      .inner
      .put_stream(init, move || {
        let state = Rc::clone(&state);
        let fut = next_chunk();
        async move {
          let opt = fut.await?;
          if let Some(ref chunk) = opt {
            state.put_stream_chunk_lens.borrow_mut().push(chunk.len());
          }
          Ok(opt)
        }
      })
      .await
  }

  async fn get_stream<F, Fut>(&self, req: StreamGetReq, on_chunk: F) -> ObjResult<u64>
  where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = ObjResult<()>>,
  {
    self.state.inner.get_stream(req, on_chunk).await
  }
}

#[hio::test]
async fn ar32_03_ssec_put_coalescing_stream_get_and_mp_disconnect_cancel() {
  let kv = MemKvStore::new();
  let obj = Ar32ProbeObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (_tid, _owner, ak, sk) =
    setup_tenant_owner(&plane, "ar32-stream", "ar32st", b"ar32-secret-key").await;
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

  let ssec_key = [0x32_u8; 32];
  let key_b64 = base64_encode(&ssec_key);
  let key_md5 = base64_encode(&md5(&ssec_key));
  let ssec_hdrs = [
    ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
    (
      "x-amz-server-side-encryption-customer-key",
      key_b64.as_str(),
    ),
    (
      "x-amz-server-side-encryption-customer-key-md5",
      key_md5.as_str(),
    ),
  ];

  // 1. 1 MiB SSE-C PUT coalesces the 20B header and 64 KiB sealed blocks into <= 6 put_stream chunks.
  let plain_1m: Vec<u8> = (0..1_048_576_usize)
    .map(|i| ((i.wrapping_mul(17) + 3) & 0xFF) as u8)
    .collect();
  obj.state.put_stream_chunk_lens.borrow_mut().clear();
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/ar32-bkt/ssec-1m.bin",
      creds,
      &ssec_hdrs,
      &plain_1m,
    )
    .await
    .status,
    200
  );
  let write_chunks = obj.state.put_stream_chunk_lens.borrow().clone();
  assert!(
    write_chunks.len() <= 6,
    "expected coalesced <= 6 put_stream chunks for 1 MiB SSE-C PUT, got {}: {:?}",
    write_chunks.len(),
    write_chunks
  );
  let got_1m = send_signed(
    addr,
    &host,
    "GET",
    "/ar32-bkt/ssec-1m.bin",
    creds,
    &ssec_hdrs,
    b"",
  )
  .await;
  assert_eq!(got_1m.status, 200);
  assert_eq!(got_1m.body, plain_1m);

  // 2. 5 MiB SSECCK01 GET streams through the shared batched stream_ssec_chunk_span helper (<= 24 reads).
  let plain_5m: Vec<u8> = (0..5_242_880_usize)
    .map(|i| ((i.wrapping_mul(29) ^ (i >> 6)) & 0xFF) as u8)
    .collect();
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/ar32-bkt/ssec-5m.bin",
      creds,
      &ssec_hdrs,
      &plain_5m,
    )
    .await
    .status,
    200
  );
  obj.state.range_read_calls.set(0);
  let got_5m = send_signed(
    addr,
    &host,
    "GET",
    "/ar32-bkt/ssec-5m.bin",
    creds,
    &ssec_hdrs,
    b"",
  )
  .await;
  assert_eq!(got_5m.status, 200);
  assert_eq!(got_5m.body, plain_5m);
  let calls_5m = obj.state.range_read_calls.get();
  assert!(
    (1..=24).contains(&calls_5m),
    "expected <= 24 batched range_read calls for 5 MiB SSECCK01 GET, got {calls_5m}"
  );

  // 3. 8-part SSECMP01 (> 4 MiB total, 12 chunks per part) stops range_read after dropping on chunk #1.
  let init = send_signed(
    addr,
    &host,
    "POST",
    "/ar32-bkt/mp8.bin?uploads",
    creds,
    &ssec_hdrs,
    b"",
  )
  .await;
  assert_eq!(init.status, 200);
  let uid = xml_tag(init.body_str(), "UploadId").expect("uid");
  let part_len = 768 * 1024_usize;
  let mut comp_xml = String::from("<CompleteMultipartUpload>");
  for part_num in 1_u32..=8 {
    let part_data: Vec<u8> = (0..part_len)
      .map(|i| ((i.wrapping_mul(part_num as usize + 5) + part_num as usize) & 0xFF) as u8)
      .collect();
    let up = send_signed(
      addr,
      &host,
      "PUT",
      &format!("/ar32-bkt/mp8.bin?partNumber={part_num}&uploadId={uid}"),
      creds,
      &ssec_hdrs,
      &part_data,
    )
    .await;
    assert_eq!(up.status, 200);
    let etag = up.header("etag").expect("etag");
    comp_xml.push_str(&format!(
      "<Part><PartNumber>{part_num}</PartNumber><ETag>{etag}</ETag></Part>"
    ));
  }
  comp_xml.push_str("</CompleteMultipartUpload>");
  assert_eq!(
    send_signed(
      addr,
      &host,
      "POST",
      &format!("/ar32-bkt/mp8.bin?uploadId={uid}"),
      creds,
      &[],
      comp_xml.as_bytes(),
    )
    .await
    .status,
    200
  );

  obj.state.range_read_calls.set(0);
  obj.state.chunk_read_offs.borrow_mut().clear();
  obj.state.pace_chunk_reads.set(true);

  let (auth, amz_date, payload_sha) = sign_sigv4_headers(&SigV4SignReq {
    method: "GET",
    host: &host,
    path: "/ar32-bkt/mp8.bin",
    raw_query: "",
    access_key: creds.0,
    secret: creds.1,
    region: "us-east-1",
    body: b"",
  })
  .expect("sign");
  let raw_req = format!(
    "GET /ar32-bkt/mp8.bin HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nAuthorization: {auth}\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: {payload_sha}\r\nx-amz-server-side-encryption-customer-algorithm: AES256\r\nx-amz-server-side-encryption-customer-key: {key_b64}\r\nx-amz-server-side-encryption-customer-key-md5: {key_md5}\r\n\r\n"
  );
  let mut stream = TcpStream::connect(current_net_core(), addr)
    .await
    .expect("connect");
  write_all(&mut stream, raw_req.as_bytes()).await;

  let mut raw = Vec::new();
  loop {
    let (res, buf) = stream.read(vec![0_u8; 64 * 1024]).await;
    let n = res.expect("read");
    assert!(
      n > 0,
      "unexpected EOF before receiving first streamed chunk"
    );
    raw.extend_from_slice(&buf[..n]);
    if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
      let head_str = from_utf8(&raw[..hdr_end]).expect("utf8 head");
      assert!(
        head_str.starts_with("HTTP/1.1 200 OK"),
        "expected 200 OK header, got: {head_str}"
      );
      let body_wire = &raw[hdr_end + 4..];
      if let Some(sz_end) = body_wire.windows(2).position(|w| w == b"\r\n") {
        let sz_str = from_utf8(&body_wire[..sz_end]).expect("chunk size hex");
        let chunk_len = usize::from_str_radix(sz_str.trim(), 16).expect("valid chunk hex");
        assert!(chunk_len > 0);
        if body_wire.len() >= sz_end + 2 + chunk_len + 2 {
          break;
        }
      }
    }
  }
  // Drop the client response stream immediately after receiving chunk #1.
  drop(stream);
  sleep(Duration::from_millis(120)).await;
  obj.state.pace_chunk_reads.set(false);

  let total_range_calls = obj.state.range_read_calls.get();
  let chunk_reads = obj.state.chunk_read_offs.borrow().len();
  assert!(
    (1..=12).contains(&chunk_reads) && total_range_calls <= 15,
    "disconnect after chunk #1 must stop within part 1 (<= 12 chunks / <= 15 range_reads), got {chunk_reads} chunk reads and {total_range_calls} total range_reads"
  );

  stop.trigger();
  let _ = srv.await;
}
