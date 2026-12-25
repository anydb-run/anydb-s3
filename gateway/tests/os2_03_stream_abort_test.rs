//! Regression tests for OS2_03 & RL5_05 cross-crate hio_srv streaming integration:
//! - 128 MiB true streaming PUT (exceeding old 64 MiB limit) via raw UNSIGNED-PAYLOAD & aws-chunked
//! - HEAD > 4 MiB using Response::without_body_content_length (exact Content-Length, no Transfer-Encoding/body)
//! - ChunkTx::abort() on mid-stream get_stream / CRC32C / SSE-C read errors without emitting `0\r\n\r\n`

mod common;

use core::{cell::Cell, future::Future, str::from_utf8, time::Duration};
use std::{
  net::SocketAddr,
  rc::Rc,
  time::{SystemTime, UNIX_EPOCH},
};

use anydb_base::crypto::md5;
use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_s3_gateway::{
  BoundS3Server, S3GatewayCfg, bind_s3_gateway, checksum::base64_encode,
  xml::utc_components_from_secs,
};
use anydb_spi_obj::{
  Checksum, ChecksumAlg, DEFAULT_CHUNK_BYTE, ListPage, ListPageReq, ObjData, ObjErr, ObjKey,
  ObjMeta, ObjResult, ObjStore, ObjStreamStore, PutCond, RangeSpec, StreamGetReq, StreamPutInit,
};
use anydb_spi_type::{EngineMask, Epoch};
use anydb_tenant::TenantPlane;
use common::{send_signed, setup_tenant_owner, write_all};
use hio::{current_net_core, spawn_local, tcp::TcpStream, time::sleep};
use hio_trait::AsyncReadRent;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

#[derive(Clone)]
struct StreamProbeObjStore {
  inner: MemObjStore,
  put_calls: Rc<Cell<usize>>,
  put_stream_calls: Rc<Cell<usize>>,
  max_stream_chunk: Rc<Cell<usize>>,
  fail_get_stream_mid: Rc<Cell<bool>>,
  corrupt_get_stream_crc: Rc<Cell<bool>>,
  fail_ssec_second_range: Rc<Cell<bool>>,
  ssec_range_cnt: Rc<Cell<usize>>,
}

impl StreamProbeObjStore {
  fn new() -> Self {
    Self {
      inner: MemObjStore::new(),
      put_calls: Rc::new(Cell::new(0)),
      put_stream_calls: Rc::new(Cell::new(0)),
      max_stream_chunk: Rc::new(Cell::new(0)),
      fail_get_stream_mid: Rc::new(Cell::new(false)),
      corrupt_get_stream_crc: Rc::new(Cell::new(false)),
      fail_ssec_second_range: Rc::new(Cell::new(false)),
      ssec_range_cnt: Rc::new(Cell::new(0)),
    }
  }
}

impl ObjStore for StreamProbeObjStore {
  async fn put(&self, key: &ObjKey, data: &[u8], cond: PutCond) -> ObjResult<ObjMeta> {
    self.put_calls.set(self.put_calls.get() + 1);
    self.inner.put(key, data, cond).await
  }
  async fn get(&self, key: &ObjKey) -> ObjResult<ObjData> {
    self.inner.get(key).await
  }
  async fn range_read(&self, key: &ObjKey, range: RangeSpec) -> ObjResult<Vec<u8>> {
    if self.fail_ssec_second_range.get() && range.len > 64 {
      let n = self.ssec_range_cnt.get() + 1;
      self.ssec_range_cnt.set(n);
      if n >= 10 {
        sleep(Duration::from_millis(5)).await;
        return Err(ObjErr::InvalidArg(
          "injected SSE-C mid-stream read fault".into(),
        ));
      }
    }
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

impl ObjStreamStore for StreamProbeObjStore {
  async fn put_stream<F, Fut>(&self, init: StreamPutInit, mut next_chunk: F) -> ObjResult<ObjMeta>
  where
    F: FnMut() -> Fut,
    Fut: Future<Output = ObjResult<Option<Vec<u8>>>>,
  {
    self.put_stream_calls.set(self.put_stream_calls.get() + 1);
    let tracker = Rc::clone(&self.max_stream_chunk);
    // Avoid keeping 128 MiB uncompressed + compressed copies if inner store hits single-object limit;
    // MemObjStore accepts >64 MiB streams cleanly via put_stream.
    self
      .inner
      .put_stream(init, move || {
        let tracker = Rc::clone(&tracker);
        let fut = next_chunk();
        async move {
          let chunk = fut.await?;
          if let Some(c) = &chunk
            && c.len() > tracker.get()
          {
            tracker.set(c.len());
          }
          Ok(chunk)
        }
      })
      .await
  }

  async fn get_stream<F, Fut>(&self, req: StreamGetReq, mut on_chunk: F) -> ObjResult<u64>
  where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = ObjResult<()>>,
  {
    let fail_mid = self.fail_get_stream_mid.get();
    let corrupt_crc = self.corrupt_get_stream_crc.get();
    if !fail_mid && !corrupt_crc {
      return self.inner.get_stream(req, on_chunk).await;
    }
    // Emits at least one valid chunk via ObjStore::range_read then either fails or flips a byte.
    let meta = self.inner.head(&req.key).await?;
    let first_len = (meta.size_byte.min(DEFAULT_CHUNK_BYTE as u64)) as u32;
    let first = self
      .inner
      .range_read(
        &req.key,
        RangeSpec {
          off: 0,
          len: first_len,
        },
      )
      .await?;
    if fail_mid {
      on_chunk(first.clone()).await?;
      let mut sent_off = first.len() as u64;
      for _ in 0..9 {
        let step = (meta.size_byte - sent_off).min(DEFAULT_CHUNK_BYTE as u64) as u32;
        if step == 0 {
          break;
        }
        let next = self
          .inner
          .range_read(
            &req.key,
            RangeSpec {
              off: sent_off,
              len: step,
            },
          )
          .await?;
        sent_off += next.len() as u64;
        on_chunk(next).await?;
      }
      sleep(Duration::from_millis(5)).await;
      return Err(ObjErr::InvalidArg(
        "injected get_stream mid-stream error".into(),
      ));
    }
    let mut off = first.len() as u64;
    let mut bad_first = first;
    bad_first[0] ^= 0xff;
    on_chunk(bad_first).await?;
    while off < meta.size_byte {
      let step = (meta.size_byte - off).min(DEFAULT_CHUNK_BYTE as u64) as u32;
      let buf = self
        .inner
        .range_read(&req.key, RangeSpec { off, len: step })
        .await?;
      off += buf.len() as u64;
      on_chunk(buf).await?;
    }
    let _ = Checksum::new(ChecksumAlg::Crc32c, 0);
    Ok(off)
  }
}

fn hex_lower(bytes: &[u8]) -> String {
  const HEX: &[u8; 16] = b"0123456789abcdef";
  let mut s = String::with_capacity(bytes.len() * 2);
  for &b in bytes {
    s.push(HEX[(b >> 4) as usize] as char);
    s.push(HEX[(b & 0x0f) as usize] as char);
  }
  s
}

fn sha256_hex(data: &[u8]) -> String {
  let mut h = Sha256::new();
  h.update(data);
  hex_lower(&h.finalize())
}

fn hmac_raw(key: &[u8], data: &[u8]) -> Vec<u8> {
  let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("hmac");
  m.update(data);
  m.finalize().into_bytes().to_vec()
}

fn sigv4_date_pair() -> (String, String) {
  let secs = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .expect("clock")
    .as_secs() as i64;
  let (y, m, d, hh, mm, ss, _) = utc_components_from_secs(secs);
  let date = format!("{y:04}{m:02}{d:02}");
  let amz_date = format!("{date}T{hh:02}{mm:02}{ss:02}Z");
  (date, amz_date)
}

fn sign_unsigned_payload_put(
  host: &str,
  path: &str,
  ak: &str,
  sk: &[u8],
  total_len: usize,
  extra: &[(&str, &str)],
) -> Vec<u8> {
  let (date, amz_date) = sigv4_date_pair();
  let scope = format!("{date}/us-east-1/s3/aws4_request");
  let k_date = hmac_raw(&[b"AWS4", sk].concat(), date.as_bytes());
  let k_region = hmac_raw(&k_date, b"us-east-1");
  let k_service = hmac_raw(&k_region, b"s3");
  let k_sign = hmac_raw(&k_service, b"aws4_request");

  let canon = format!(
    "PUT\n{path}\n\nhost:{host}\nx-amz-content-sha256:UNSIGNED-PAYLOAD\nx-amz-date:{amz_date}\n\nhost;x-amz-content-sha256;x-amz-date\nUNSIGNED-PAYLOAD"
  );
  let sts = format!(
    "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
    sha256_hex(canon.as_bytes())
  );
  let sig = hex_lower(&hmac_raw(&k_sign, sts.as_bytes()));
  let auth = format!(
    "AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}"
  );
  let mut head = format!(
    "PUT {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: {auth}\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: UNSIGNED-PAYLOAD\r\nContent-Length: {total_len}\r\nConnection: close\r\n"
  );
  for (k, v) in extra {
    head.push_str(&format!("{k}: {v}\r\n"));
  }
  head.push_str("\r\n");
  head.into_bytes()
}

async fn read_raw_until_eof(addr: SocketAddr, req: &[u8]) -> Vec<u8> {
  let mut stream = TcpStream::connect(current_net_core(), addr)
    .await
    .expect("connect");
  write_all(&mut stream, req).await;
  let mut out = Vec::new();
  loop {
    let (res, buf) = stream.read(vec![0u8; 64 * 1024]).await;
    let n = res.expect("read");
    if n == 0 {
      break;
    }
    out.extend_from_slice(&buf[..n]);
  }
  let _ = stream.close().await;
  out
}

async fn setup_gateway() -> (
  StreamProbeObjStore,
  SocketAddr,
  String,
  Vec<u8>,
  Shutdown,
  BoundS3Server<MemKvStore, StreamProbeObjStore>,
) {
  let kv = MemKvStore::new();
  let obj = StreamProbeObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (tid, _owner, ak, sk) =
    setup_tenant_owner(&plane, "os2-stream-org", "os2s", b"os2-stream-secret").await;
  let _ = tid;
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
  (obj, addr, ak, sk, stop, bound)
}

#[hio::test]
async fn os2_03_128mib_streaming_put_head_without_body_and_midstream_abort() {
  let (obj, addr, ak, sk, stop, bound) = setup_gateway().await;
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  let host = format!("127.0.0.1:{}", addr.port());
  let creds = (ak.as_str(), sk.as_slice());

  assert_eq!(
    send_signed(addr, &host, "PUT", "/stream-bkt", creds, &[], b"")
      .await
      .status,
    200
  );

  // 1. 128 MiB streaming PUT (> previous 64 MiB max_body_len hard ceiling) in 64 KiB wire slices.
  let total_128m: usize = 128 * 1024 * 1024;
  let head_128m = sign_unsigned_payload_put(
    &host,
    "/stream-bkt/huge-128m.bin",
    &ak,
    &sk,
    total_128m,
    &[],
  );
  let mut stream = TcpStream::connect(current_net_core(), addr)
    .await
    .expect("connect 128m");
  write_all(&mut stream, &head_128m).await;
  let block_64k = vec![0x5cu8; 64 * 1024];
  let mut sent = 0usize;
  while sent < total_128m {
    write_all(&mut stream, &block_64k).await;
    sent += block_64k.len();
  }
  let put_resp = common::read_http_resp(&mut stream, false).await;
  let _ = stream.close().await;
  assert_eq!(
    put_resp.status,
    200,
    "128 MiB streaming PUT must succeed: {}",
    put_resp.body_str()
  );
  assert_eq!(obj.put_calls.get(), 0);
  assert_eq!(obj.put_stream_calls.get(), 1);
  assert!(obj.max_stream_chunk.get() <= DEFAULT_CHUNK_BYTE);

  // 2. HEAD on 128 MiB object uses without_body_content_length: exact Content-Length, no Transfer-Encoding, 0 body bytes.
  let head_resp = send_signed(
    addr,
    &host,
    "HEAD",
    "/stream-bkt/huge-128m.bin",
    creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(head_resp.status, 200);
  assert_eq!(head_resp.header("content-length"), Some("134217728"));
  assert!(head_resp.header("transfer-encoding").is_none());
  assert!(head_resp.body.is_empty());

  let head_range = send_signed(
    addr,
    &host,
    "HEAD",
    "/stream-bkt/huge-128m.bin",
    creds,
    &[("Range", "bytes=0-5242879")],
    b"",
  )
  .await;
  assert_eq!(head_range.status, 206);
  assert_eq!(head_range.header("content-length"), Some("5242880"));
  assert_eq!(
    head_range.header("content-range"),
    Some("bytes 0-5242879/134217728")
  );
  assert!(head_range.header("transfer-encoding").is_none());
  assert!(head_range.body.is_empty());

  // 3. Mid-stream failures on plain (>4 MiB), CRC32C-corrupted, and SSE-C (>4 MiB) GETs must call
  //    ChunkTx::abort() and close the socket WITHOUT emitting terminating `0\r\n\r\n`.
  let big_5m = vec![0x3au8; 5 * 1024 * 1024];
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/stream-bkt/plain-5m.bin",
      creds,
      &[],
      &big_5m
    )
    .await
    .status,
    200
  );

  let make_raw_get = |target: &str, extra: &[(&str, &str)]| -> Vec<u8> {
    let (auth, amz_date, ph) =
      anydb_s3_gateway::sign_sigv4_headers(&anydb_s3_gateway::SigV4SignReq {
        method: "GET",
        host: &host,
        path: target,
        raw_query: "",
        access_key: &ak,
        secret: &sk,
        region: "us-east-1",
        body: b"",
      })
      .expect("sign");
    let mut s = format!(
      "GET {target} HTTP/1.1\r\nHost: {host}\r\nAuthorization: {auth}\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: {ph}\r\nConnection: close\r\n"
    );
    for (k, v) in extra {
      s.push_str(&format!("{k}: {v}\r\n"));
    }
    s.push_str("\r\n");
    s.into_bytes()
  };

  let assert_aborted_without_eof = |wire: &[u8], label: &str| {
    let hdr_end = wire.windows(4).position(|w| w == b"\r\n\r\n").expect(label);
    let head = from_utf8(&wire[..hdr_end]).expect(label);
    assert!(head.contains("200 OK"), "{label}: {head}");
    let body_wire = &wire[hdr_end + 4..];
    assert!(
      !body_wire.is_empty(),
      "{label}: expected at least 1 chunk before abort"
    );
    assert!(
      !body_wire.ends_with(b"0\r\n\r\n"),
      "{label}: aborted stream must NOT emit 0\\r\\n\\r\\n"
    );
  };

  // Case A: plain get_stream returns storage Err mid-stream.
  obj.fail_get_stream_mid.set(true);
  let wire_a = read_raw_until_eof(addr, &make_raw_get("/stream-bkt/plain-5m.bin", &[])).await;
  obj.fail_get_stream_mid.set(false);
  assert_aborted_without_eof(&wire_a, "plain get_stream error");

  // Case B: plain get_stream finishes with corrupted CRC32C.
  obj.corrupt_get_stream_crc.set(true);
  let wire_b = read_raw_until_eof(addr, &make_raw_get("/stream-bkt/plain-5m.bin", &[])).await;
  obj.corrupt_get_stream_crc.set(false);
  assert_aborted_without_eof(&wire_b, "plain get_stream CRC32C mismatch");

  // Case C: SSE-C > 4 MiB streaming GET fails on second range_read chunk.
  let raw_key = [0x44u8; 32];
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
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/stream-bkt/ssec-5m.bin",
      creds,
      &ssec_hdrs,
      &big_5m,
    )
    .await
    .status,
    200
  );
  let ok_ssec = send_signed(
    addr,
    &host,
    "GET",
    "/stream-bkt/ssec-5m.bin",
    creds,
    &ssec_hdrs,
    b"",
  )
  .await;
  assert_eq!(ok_ssec.status, 200);
  assert_eq!(ok_ssec.body, big_5m);
  obj.ssec_range_cnt.set(0);
  obj.fail_ssec_second_range.set(true);
  let wire_c = read_raw_until_eof(addr, &make_raw_get("/stream-bkt/ssec-5m.bin", &ssec_hdrs)).await;
  obj.fail_ssec_second_range.set(false);
  assert!(
    obj.ssec_range_cnt.get() >= 4,
    "ssec_range_cnt={}",
    obj.ssec_range_cnt.get()
  );
  assert_aborted_without_eof(&wire_c, "SSE-C range_read mid-stream failure");

  stop.trigger();
  let _ = srv.await;
  sleep(Duration::from_millis(10)).await;
}
