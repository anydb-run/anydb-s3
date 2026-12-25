//! Regression tests for AR13_02 (range short-read verification) and AR13_04
//! (streaming SSE-C re-encryption error propagation, unbuffered passthrough, and SSECMP01 parsing).

mod common;

use core::{cell::Cell, future::Future, net::SocketAddr, str};
use std::rc::Rc;

use anydb_base::crypto::md5;
use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_s3_gateway::{
  BoundS3Server, S3GatewayCfg, SigV4SignReq, bind_s3_gateway, checksum::base64_encode,
  sign_sigv4_headers,
};
use anydb_spi_obj::{
  ListPage, ListPageReq, ObjData, ObjErr, ObjKey, ObjMeta, ObjResult, ObjStore, ObjStreamStore,
  PutCond, RangeSpec, StreamGetReq, StreamPutInit,
};
use anydb_spi_type::{EngineMask, Epoch};
use anydb_tenant::TenantPlane;
use common::{send_signed, setup_tenant_owner, write_all};
use hio::{current_net_core, spawn_local, tcp::TcpStream};
use hio_trait::AsyncReadRent;

const SSEC_CHUNK_HDR_BYTES: u64 = 20;

struct ProbeState {
  inner: MemObjStore,
  get_calls: Cell<usize>,
  put_stream_calls: Cell<usize>,
  get_stream_calls: Cell<usize>,
  inject_short_stream_on_call: Cell<Option<usize>>,
  inject_short_range_read: Cell<bool>,
  inject_not_found_chunk_read: Cell<bool>,
  inject_corrupt_chunk_read: Cell<bool>,
}

#[derive(Clone)]
struct ProbeObjStore {
  state: Rc<ProbeState>,
}

impl ProbeObjStore {
  fn new() -> Self {
    Self {
      state: Rc::new(ProbeState {
        inner: MemObjStore::new(),
        get_calls: Cell::new(0),
        put_stream_calls: Cell::new(0),
        get_stream_calls: Cell::new(0),
        inject_short_stream_on_call: Cell::new(None),
        inject_short_range_read: Cell::new(false),
        inject_not_found_chunk_read: Cell::new(false),
        inject_corrupt_chunk_read: Cell::new(false),
      }),
    }
  }
}

impl ObjStore for ProbeObjStore {
  async fn put(&self, key: &ObjKey, data: &[u8], cond: PutCond) -> ObjResult<ObjMeta> {
    self.state.inner.put(key, data, cond).await
  }

  async fn get(&self, key: &ObjKey) -> ObjResult<ObjData> {
    self.state.get_calls.set(self.state.get_calls.get() + 1);
    self.state.inner.get(key).await
  }

  async fn range_read(&self, key: &ObjKey, range: RangeSpec) -> ObjResult<Vec<u8>> {
    if self.state.inject_not_found_chunk_read.get() && range.off >= SSEC_CHUNK_HDR_BYTES {
      return Err(ObjErr::NotFound);
    }
    let mut bytes = self.state.inner.range_read(key, range).await?;
    if self.state.inject_short_range_read.get() && bytes.len() > 1 {
      bytes.pop();
    }
    if self.state.inject_corrupt_chunk_read.get()
      && range.off >= SSEC_CHUNK_HDR_BYTES
      && let Some(first) = bytes.first_mut()
    {
      *first ^= 0xFF;
    }
    Ok(bytes)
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

impl ObjStreamStore for ProbeObjStore {
  async fn put_stream<F, Fut>(&self, init: StreamPutInit, next_chunk: F) -> ObjResult<ObjMeta>
  where
    F: FnMut() -> Fut,
    Fut: Future<Output = ObjResult<Option<Vec<u8>>>>,
  {
    self
      .state
      .put_stream_calls
      .set(self.state.put_stream_calls.get() + 1);
    self.state.inner.put_stream(init, next_chunk).await
  }

  async fn get_stream<F, Fut>(&self, req: StreamGetReq, mut on_chunk: F) -> ObjResult<u64>
  where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = ObjResult<()>>,
  {
    let call_idx = self.state.get_stream_calls.get() + 1;
    self.state.get_stream_calls.set(call_idx);
    if self.state.inject_short_stream_on_call.get() == Some(call_idx) && req.range.is_some() {
      let emitted = Cell::new(0_u64);
      let dropped_one = Cell::new(false);
      let _ = self
        .state
        .inner
        .get_stream(req, |mut chunk| {
          if !dropped_one.get() && !chunk.is_empty() {
            chunk.pop();
            dropped_one.set(true);
          }
          emitted.set(emitted.get() + chunk.len() as u64);
          on_chunk(chunk)
        })
        .await?;
      return Ok(emitted.get());
    }
    self.state.inner.get_stream(req, on_chunk).await
  }
}

fn xml_tag(xml: &str, tag: &str) -> Option<String> {
  let open = format!("<{tag}>");
  let close = format!("</{tag}>");
  let s = xml.find(&open)? + open.len();
  let e = xml[s..].find(&close)? + s;
  Some(xml[s..e].to_owned())
}

fn ssec_headers(key: &[u8; 32]) -> (String, String) {
  (base64_encode(key), base64_encode(&md5(key)))
}

async fn raw_signed_get_until_eof(
  addr: SocketAddr,
  host: &str,
  path: &str,
  creds: (&str, &[u8]),
  extra_headers: &[(&str, &str)],
) -> Vec<u8> {
  let (auth, amz_date, payload_sha) = sign_sigv4_headers(&SigV4SignReq {
    method: "GET",
    host,
    path,
    raw_query: "",
    access_key: creds.0,
    secret: creds.1,
    region: "us-east-1",
    body: b"",
  })
  .expect("sign");

  let mut req = format!(
    "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nAuthorization: {auth}\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: {payload_sha}\r\n"
  );
  for &(k, v) in extra_headers {
    req.push_str(&format!("{k}: {v}\r\n"));
  }
  req.push_str("\r\n");

  let mut stream = TcpStream::connect(current_net_core(), addr)
    .await
    .expect("connect");
  write_all(&mut stream, req.as_bytes()).await;

  let mut raw = Vec::new();
  loop {
    let (res, buf) = stream.read(vec![0u8; 64 * 1024]).await;
    let n = res.expect("read");
    if n == 0 {
      break;
    }
    raw.extend_from_slice(&buf[..n]);
  }
  raw
}

async fn setup_gateway(
  stream_range_window_bytes: u64,
) -> (
  MemKvStore,
  ProbeObjStore,
  SocketAddr,
  String,
  Vec<u8>,
  Shutdown,
  BoundS3Server<MemKvStore, ProbeObjStore>,
) {
  let kv = MemKvStore::new();
  let obj = ProbeObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (_tid, _owner, ak, sk) =
    setup_tenant_owner(&plane, "ar13-org", "ar13", b"ar13-secret-key").await;
  let stop = Shutdown::new();
  let cfg = S3GatewayCfg {
    max_skew_secs: None,
    stream_range_window_bytes,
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
  (kv, obj, addr, ak, sk, stop, bound)
}

#[hio::test]
async fn ar13_02_streaming_range_short_read_aborts_and_small_range_returns_500() {
  let (_kv, obj, addr, ak, sk, stop, bound) = setup_gateway(1_500_000).await;
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  let host = format!("127.0.0.1:{}", addr.port());
  let creds = (ak.as_str(), sk.as_slice());

  assert_eq!(
    send_signed(addr, &host, "PUT", "/rng-bkt", creds, &[], b"")
      .await
      .status,
    200
  );

  // 5.2 MiB object > 4 MiB chunk threshold so it takes out-of-line streaming path.
  let payload: Vec<u8> = (0..5_200_000_usize)
    .map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xFF) as u8)
    .collect();
  assert_eq!(
    send_signed(addr, &host, "PUT", "/rng-bkt/big.bin", creds, &[], &payload)
      .await
      .status,
    200
  );

  // 1. Range > MAX_SMALL_OBJ_BYTE (4 MiB) uses stream_obj_range_windows.
  // Inject a 1-byte short read on window #2 (get_stream call #2).
  obj.state.get_stream_calls.set(0);
  obj.state.inject_short_stream_on_call.set(Some(2));
  let raw = raw_signed_get_until_eof(
    addr,
    &host,
    "/rng-bkt/big.bin",
    creds,
    &[("range", "bytes=0-4900136")],
  )
  .await;
  let hdr_end = raw
    .windows(4)
    .position(|w| w == b"\r\n\r\n")
    .expect("http response header terminator");
  let hdr_lower = String::from_utf8_lossy(&raw[..hdr_end]).to_ascii_lowercase();
  assert!(
    hdr_lower.starts_with("http/1.1 206 partial content"),
    "expected 206 header, got: {hdr_lower}"
  );
  assert!(hdr_lower.contains("content-range: bytes 0-4900136/5200000"));
  let body_wire = &raw[hdr_end + 4..];
  assert!(
    !body_wire.ends_with(b"\r\n0\r\n\r\n"),
    "aborted streaming range must not emit terminal empty HTTP chunk"
  );
  // Decode any complete HTTP chunk frames already flushed before `tx.abort()` discarded
  // buffered items in `StreamBody::channel(8)`, and verify they match the payload prefix.
  let mut cursor = body_wire;
  let mut decoded_len = 0_usize;
  while let Some(sz_end) = cursor.windows(2).position(|w| w == b"\r\n") {
    let sz_str = str::from_utf8(&cursor[..sz_end]).expect("hex chunk size");
    let chunk_len = usize::from_str_radix(sz_str.trim(), 16).expect("valid chunk hex");
    assert!(
      chunk_len > 0,
      "aborted stream must not emit zero-length terminal chunk"
    );
    let data_start = sz_end + 2;
    if cursor.len() < data_start + chunk_len + 2 {
      let avail = cursor.len().saturating_sub(data_start).min(chunk_len);
      assert_eq!(
        &cursor[data_start..data_start + avail],
        &payload[decoded_len..decoded_len + avail]
      );
      decoded_len += avail;
      break;
    }
    assert_eq!(
      &cursor[data_start..data_start + chunk_len],
      &payload[decoded_len..decoded_len + chunk_len]
    );
    decoded_len += chunk_len;
    cursor = &cursor[data_start + chunk_len + 2..];
  }
  assert!(
    decoded_len < 3_500_000 && body_wire.len() < 3_500_000,
    "stream must abort after window #2 short read without emitting windows #3/#4, got {decoded_len} payload ({} wire) bytes",
    body_wire.len()
  );
  assert_eq!(
    obj.state.get_stream_calls.get(),
    2,
    "must stop calling get_stream after window #2 short read"
  );

  // 2. Small range (<= MAX_SMALL_OBJ_BYTE) validates read_range_checked length.
  obj.state.inject_short_stream_on_call.set(None);
  obj.state.inject_short_range_read.set(true);
  let small_resp = send_signed(
    addr,
    &host,
    "GET",
    "/rng-bkt/big.bin",
    creds,
    &[("range", "bytes=0-1023")],
    b"",
  )
  .await;
  assert_eq!(small_resp.status, 500);
  assert!(small_resp.body_str().contains("<Code>InternalError</Code>"));

  stop.trigger();
  let _ = srv.await;
}

#[hio::test]
async fn ar13_04_stream_reencrypt_preserves_error_codes_and_streams_multipart() {
  let (_kv, obj, addr, ak, sk, stop, bound) = setup_gateway(1_500_000).await;
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  let host = format!("127.0.0.1:{}", addr.port());
  let creds = (ak.as_str(), sk.as_slice());

  assert_eq!(
    send_signed(addr, &host, "PUT", "/cp-bkt", creds, &[], b"")
      .await
      .status,
    200
  );

  let k1 = [0x11_u8; 32];
  let k2 = [0x22_u8; 32];
  let (k1_b64, k1_md5) = ssec_headers(&k1);
  let (k2_b64, k2_md5) = ssec_headers(&k2);

  // 1. Put a 200 KiB SSE-C single object and check CopyObject error code preservation.
  let single_payload: Vec<u8> = (0..200_000_usize)
    .map(|i| ((i.wrapping_mul(17) + 5) & 0xFF) as u8)
    .collect();
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/cp-bkt/single.bin",
      creds,
      &[
        ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
        ("x-amz-server-side-encryption-customer-key", &k1_b64),
        ("x-amz-server-side-encryption-customer-key-md5", &k1_md5),
      ],
      &single_payload,
    )
    .await
    .status,
    200
  );

  let reenc_hdrs = [
    ("x-amz-copy-source", "/cp-bkt/single.bin"),
    (
      "x-amz-copy-source-server-side-encryption-customer-algorithm",
      "AES256",
    ),
    (
      "x-amz-copy-source-server-side-encryption-customer-key",
      &k1_b64,
    ),
    (
      "x-amz-copy-source-server-side-encryption-customer-key-md5",
      &k1_md5,
    ),
    ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
    ("x-amz-server-side-encryption-customer-key", &k2_b64),
    ("x-amz-server-side-encryption-customer-key-md5", &k2_md5),
  ];

  obj.state.inject_not_found_chunk_read.set(true);
  let not_found_copy = send_signed(
    addr,
    &host,
    "PUT",
    "/cp-bkt/fail-nf.bin",
    creds,
    &reenc_hdrs,
    b"",
  )
  .await;
  assert_eq!(not_found_copy.status, 404);
  assert!(
    not_found_copy.body_str().contains("<Code>NoSuchKey</Code>"),
    "expected 404 NoSuchKey, got: {}",
    not_found_copy.body_str()
  );
  obj.state.inject_not_found_chunk_read.set(false);

  obj.state.inject_corrupt_chunk_read.set(true);
  let corrupt_copy = send_signed(
    addr,
    &host,
    "PUT",
    "/cp-bkt/fail-corrupt.bin",
    creds,
    &reenc_hdrs,
    b"",
  )
  .await;
  assert_eq!(corrupt_copy.status, 403);
  assert!(
    corrupt_copy
      .body_str()
      .contains("<Code>AccessDenied</Code>"),
    "expected 403 AccessDenied, got: {}",
    corrupt_copy.body_str()
  );
  obj.state.inject_corrupt_chunk_read.set(false);

  // SSE-C single object -> plaintext passthrough round-trip.
  obj.state.get_calls.set(0);
  obj.state.put_stream_calls.set(0);
  let plain_single_copy = send_signed(
    addr,
    &host,
    "PUT",
    "/cp-bkt/single-plain.bin",
    creds,
    &[
      ("x-amz-copy-source", "/cp-bkt/single.bin"),
      (
        "x-amz-copy-source-server-side-encryption-customer-algorithm",
        "AES256",
      ),
      (
        "x-amz-copy-source-server-side-encryption-customer-key",
        &k1_b64,
      ),
      (
        "x-amz-copy-source-server-side-encryption-customer-key-md5",
        &k1_md5,
      ),
    ],
    b"",
  )
  .await;
  assert_eq!(plain_single_copy.status, 200);
  assert_eq!(obj.state.get_calls.get(), 0);
  assert_eq!(obj.state.put_stream_calls.get(), 1);
  let plain_single_get = send_signed(
    addr,
    &host,
    "GET",
    "/cp-bkt/single-plain.bin",
    creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(plain_single_get.status, 200);
  assert_eq!(plain_single_get.body, single_payload);

  // 2. Upload 2-part SSE-C multipart object (SSECMP01: 200 KiB + 150 KiB = 350 KiB).
  let ssec_put_hdrs = [
    ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
    ("x-amz-server-side-encryption-customer-key", &k1_b64),
    ("x-amz-server-side-encryption-customer-key-md5", &k1_md5),
  ];
  let init = send_signed(
    addr,
    &host,
    "POST",
    "/cp-bkt/multi.bin?uploads",
    creds,
    &ssec_put_hdrs,
    b"",
  )
  .await;
  assert_eq!(init.status, 200);
  let uid = xml_tag(init.body_str(), "UploadId").expect("uid");

  let part1: Vec<u8> = (0..200_000_usize)
    .map(|i| ((i.wrapping_mul(13) + 7) & 0xFF) as u8)
    .collect();
  let part2: Vec<u8> = (0..150_000_usize)
    .map(|i| ((i.wrapping_mul(29) + 3) & 0xFF) as u8)
    .collect();
  let mut full_mp = Vec::with_capacity(part1.len() + part2.len());
  full_mp.extend_from_slice(&part1);
  full_mp.extend_from_slice(&part2);

  let up1 = send_signed(
    addr,
    &host,
    "PUT",
    &format!("/cp-bkt/multi.bin?partNumber=1&uploadId={uid}"),
    creds,
    &ssec_put_hdrs,
    &part1,
  )
  .await;
  assert_eq!(up1.status, 200);
  let et1 = up1.header("etag").expect("et1").to_owned();

  let up2 = send_signed(
    addr,
    &host,
    "PUT",
    &format!("/cp-bkt/multi.bin?partNumber=2&uploadId={uid}"),
    creds,
    &ssec_put_hdrs,
    &part2,
  )
  .await;
  assert_eq!(up2.status, 200);
  let et2 = up2.header("etag").expect("et2").to_owned();

  let comp_xml = format!(
    "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{et1}</ETag></Part><Part><PartNumber>2</PartNumber><ETag>{et2}</ETag></Part></CompleteMultipartUpload>"
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "POST",
      &format!("/cp-bkt/multi.bin?uploadId={uid}"),
      creds,
      &[],
      comp_xml.as_bytes(),
    )
    .await
    .status,
    200
  );

  // Cross-part Range GET exercises shared load_ssec_mp_manifest in object_get.rs.
  let range_get = send_signed(
    addr,
    &host,
    "GET",
    "/cp-bkt/multi.bin",
    creds,
    &[
      ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
      ("x-amz-server-side-encryption-customer-key", &k1_b64),
      ("x-amz-server-side-encryption-customer-key-md5", &k1_md5),
      ("range", "bytes=199990-200019"),
    ],
    b"",
  )
  .await;
  assert_eq!(range_get.status, 206);
  assert_eq!(range_get.body, full_mp[199_990..200_020]);

  // Streaming CopyObject SSE-C multipart (k1 -> k2) exercises ssec_copy.rs + load_ssec_mp_manifest.
  obj.state.get_calls.set(0);
  obj.state.put_stream_calls.set(0);
  let mp_reenc = send_signed(
    addr,
    &host,
    "PUT",
    "/cp-bkt/multi-reenc.bin",
    creds,
    &[
      ("x-amz-copy-source", "/cp-bkt/multi.bin"),
      (
        "x-amz-copy-source-server-side-encryption-customer-algorithm",
        "AES256",
      ),
      (
        "x-amz-copy-source-server-side-encryption-customer-key",
        &k1_b64,
      ),
      (
        "x-amz-copy-source-server-side-encryption-customer-key-md5",
        &k1_md5,
      ),
      ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
      ("x-amz-server-side-encryption-customer-key", &k2_b64),
      ("x-amz-server-side-encryption-customer-key-md5", &k2_md5),
    ],
    b"",
  )
  .await;
  assert_eq!(mp_reenc.status, 200);
  assert_eq!(obj.state.get_calls.get(), 0);
  assert!(obj.state.put_stream_calls.get() >= 1);

  let mp_reenc_get = send_signed(
    addr,
    &host,
    "GET",
    "/cp-bkt/multi-reenc.bin",
    creds,
    &[
      ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
      ("x-amz-server-side-encryption-customer-key", &k2_b64),
      ("x-amz-server-side-encryption-customer-key-md5", &k2_md5),
    ],
    b"",
  )
  .await;
  assert_eq!(mp_reenc_get.status, 200);
  assert_eq!(mp_reenc_get.body, full_mp);

  // Streaming CopyObject SSE-C multipart (k1 -> plaintext) exercises direct passthrough without staging.
  obj.state.get_calls.set(0);
  obj.state.put_stream_calls.set(0);
  let mp_plain = send_signed(
    addr,
    &host,
    "PUT",
    "/cp-bkt/multi-plain.bin",
    creds,
    &[
      ("x-amz-copy-source", "/cp-bkt/multi.bin"),
      (
        "x-amz-copy-source-server-side-encryption-customer-algorithm",
        "AES256",
      ),
      (
        "x-amz-copy-source-server-side-encryption-customer-key",
        &k1_b64,
      ),
      (
        "x-amz-copy-source-server-side-encryption-customer-key-md5",
        &k1_md5,
      ),
    ],
    b"",
  )
  .await;
  assert_eq!(mp_plain.status, 200);
  assert_eq!(obj.state.get_calls.get(), 0);
  assert!(obj.state.put_stream_calls.get() >= 1);

  let mp_plain_get = send_signed(
    addr,
    &host,
    "GET",
    "/cp-bkt/multi-plain.bin",
    creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(mp_plain_get.status, 200);
  assert_eq!(mp_plain_get.body, full_mp);

  stop.trigger();
  let _ = srv.await;
}
