//! Integration tests for `OS5_15` and `OS5_02`/`SF04`:
//! - Explicit `CodecKind::Raw` + `high_entropy_hint` for SSE-C encrypted and incompressible MIME types
//! - `probe_direct_transfer` `Direct` -> `hio::srv::Body::File` zero-copy `GET`, `Range`, and `HEAD`
//! - Smooth fallback to `get_stream` / `ObjReadSession` on non-direct or encrypted reads
//! - `sigv4.rs` deferred `Expect: 100-continue` guard for small (`<= 64 KiB`) literal-SHA256 requests

mod common;

use core::{
  cell::{Cell, RefCell},
  fmt::Debug,
  future::Future,
  hint::{black_box, spin_loop},
  net::SocketAddr,
  str::from_utf8,
};
use std::{
  env::temp_dir,
  fs::{OpenOptions, remove_file},
  io::Write as _,
  path::PathBuf,
  process::id as process_id,
  rc::Rc,
  time::{SystemTime, UNIX_EPOCH},
};

use anydb_base::crypto::md5;
use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_s3_gateway::{
  S3GatewayCfg, bind_s3_gateway, checksum::base64_encode, error::S3Error, sigv4::sha256_hex,
};
use anydb_spi_obj::{
  Checksum, ChecksumAlg, CodecKind, DeleteCond, DirectBypassReason, DirectTransferProbe, ListPage,
  ListPageReq, ObjData, ObjErr, ObjKey, ObjMeta, ObjReadSession, ObjResult, ObjStore,
  ObjStreamStore, PinnedDirectFile, PutCond, RangeSpec, StreamGetReq, StreamPutInit,
};
use anydb_spi_type::{EngineMask, Epoch};
use anydb_tenant::TenantPlane;
use aws_sigv4::{SignReq, sign_headers};
use common::{HttpResp, send_signed, setup_tenant_owner, write_all, xml_tag};
use hio::{Runtime, current_net_core, spawn_local, tcp::TcpStream};
use hio_trait::AsyncReadRent;

const SMALL_EXPECT_LEN: usize = 1024;
const BIG_DIRECT_LEN: usize = 4_500_000;
const DIRECT_FILE_PREFIX_PAD: u64 = 128;

fn ok_or_fail<T, E: Debug>(res: Result<T, E>, msg: &str) -> T {
  match res {
    Ok(val) => val,
    Err(err) => {
      assert!(black_box(false), "{msg}: {err:?}");
      loop {
        spin_loop();
      }
    }
  }
}

async fn init_plane(kv: MemKvStore) -> TenantPlane<MemKvStore> {
  let plane = ok_or_fail(TenantPlane::new(kv), "tenant plane");
  ok_or_fail(
    plane.bootstrap_root(EngineMask::ALL).await,
    "bootstrap root",
  );
  plane
}

fn assert_s3_err(resp: &HttpResp, status: u16, code: &str, ctx: &str) {
  assert_eq!(
    resp.status,
    status,
    "{ctx}: expected {status} {code}, got {} body={}",
    resp.status,
    resp.body_str()
  );
  assert_eq!(
    xml_tag(resp.body_str(), "Code").as_deref(),
    Some(code),
    "{ctx}: unexpected error XML {}",
    resp.body_str()
  );
}

fn now_secs_test() -> i64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or_default())
}

#[derive(Clone)]
struct DirectEntry {
  key: ObjKey,
  path: PathBuf,
  base_off: u64,
  len: u64,
  use_cloner: bool,
}

struct OpaqueSegmentHandle(PathBuf);

#[derive(Clone)]
struct DirectTestObjStore {
  inner: MemObjStore,
  recorded_puts: Rc<RefCell<Vec<(ObjKey, PutCond)>>>,
  direct_entries: Rc<RefCell<Vec<DirectEntry>>>,
  probe_calls: Rc<Cell<usize>>,
  direct_hits: Rc<Cell<usize>>,
  get_stream_calls: Rc<Cell<usize>>,
  open_session_calls: Rc<Cell<usize>>,
  session_range_calls: Rc<Cell<usize>>,
}

impl DirectTestObjStore {
  fn new() -> Self {
    Self {
      inner: MemObjStore::new(),
      recorded_puts: Rc::new(RefCell::new(Vec::new())),
      direct_entries: Rc::new(RefCell::new(Vec::new())),
      probe_calls: Rc::new(Cell::new(0)),
      direct_hits: Rc::new(Cell::new(0)),
      get_stream_calls: Rc::new(Cell::new(0)),
      open_session_calls: Rc::new(Cell::new(0)),
      session_range_calls: Rc::new(Cell::new(0)),
    }
  }

  fn register_direct_file(
    &self,
    key: ObjKey,
    path: PathBuf,
    base_off: u64,
    len: u64,
    use_cloner: bool,
  ) {
    self.direct_entries.borrow_mut().push(DirectEntry {
      key,
      path,
      base_off,
      len,
      use_cloner,
    });
  }

  fn last_put_for_codec(&self, target_idx: usize) -> (ObjKey, PutCond) {
    self.recorded_puts.borrow()[target_idx].clone()
  }
}

impl ObjStore for DirectTestObjStore {
  async fn put(&self, key: &ObjKey, data: &[u8], cond: PutCond) -> ObjResult<ObjMeta> {
    self
      .recorded_puts
      .borrow_mut()
      .push((key.clone(), cond.clone()));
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

  async fn delete(&self, key: &ObjKey, cond: DeleteCond) -> ObjResult<bool> {
    self.inner.delete(key, cond).await
  }

  async fn open_read_session(&self, key: &ObjKey) -> ObjResult<ObjReadSession> {
    self
      .open_session_calls
      .set(self.open_session_calls.get() + 1);
    self.inner.open_read_session(key).await
  }

  async fn range_read_with_session(
    &self,
    session: &ObjReadSession,
    range: RangeSpec,
  ) -> ObjResult<Vec<u8>> {
    self
      .session_range_calls
      .set(self.session_range_calls.get() + 1);
    self.inner.range_read_with_session(session, range).await
  }

  async fn list_page(&self, req: &ListPageReq) -> ObjResult<ListPage> {
    self.inner.list_page(req).await
  }

  async fn fence_epoch(&self, scope: &str, epoch: Epoch) -> ObjResult<Epoch> {
    self.inner.fence_epoch(scope, epoch).await
  }
}

impl ObjStreamStore for DirectTestObjStore {
  async fn put_stream<F, Fut>(&self, init: StreamPutInit, next_chunk: F) -> ObjResult<ObjMeta>
  where
    F: FnMut() -> Fut,
    Fut: Future<Output = ObjResult<Option<Vec<u8>>>>,
  {
    let cond = init.cond.clone();
    let key = init.key.clone();
    let meta = self.inner.put_stream(init, next_chunk).await?;
    self.recorded_puts.borrow_mut().push((key, cond));
    Ok(meta)
  }

  async fn get_stream<F, Fut>(&self, req: StreamGetReq, on_chunk: F) -> ObjResult<u64>
  where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = ObjResult<()>>,
  {
    self.get_stream_calls.set(self.get_stream_calls.get() + 1);
    self.inner.get_stream(req, on_chunk).await
  }

  async fn probe_direct_transfer(
    &self,
    key: &ObjKey,
    range: Option<RangeSpec>,
  ) -> ObjResult<DirectTransferProbe> {
    self.probe_calls.set(self.probe_calls.get() + 1);
    let entry = self
      .direct_entries
      .borrow()
      .iter()
      .find(|e| e.key == *key)
      .cloned();
    let Some(entry) = entry else {
      return Ok(DirectTransferProbe::StreamTransform {
        reason: DirectBypassReason::CompressedCodec(CodecKind::Lz4Fast),
        len: 0,
        checksum: Checksum::new(ChecksumAlg::Crc32c, 0),
      });
    };
    let (file_offset, len) = match range {
      Some(spec) => {
        let (start, end) = spec.resolve(entry.len)?;
        (entry.base_off + start, end - start)
      }
      None => (entry.base_off, entry.len),
    };
    let pinned = if entry.use_cloner {
      PinnedDirectFile::with_std_cloner(Rc::new(OpaqueSegmentHandle(entry.path)), |opaque| {
        OpenOptions::new().read(true).open(&opaque.0)
      })
    } else {
      let file = OpenOptions::new()
        .read(true)
        .open(&entry.path)
        .map_err(|err| ObjErr::Backend(err.to_string().into()))?;
      PinnedDirectFile::new(Rc::new(file))
    };
    self.direct_hits.set(self.direct_hits.get() + 1);
    Ok(DirectTransferProbe::Direct {
      file: pinned,
      file_offset,
      len,
      checksum: Checksum::new(ChecksumAlg::Crc32c, 0),
      bitrot: None,
    })
  }
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
  headers
    .iter()
    .find(|(k, _)| k.eq_ignore_ascii_case(name))
    .map(|(_, v)| v.as_str())
}

async fn read_one_http_message(stream: &mut TcpStream, raw: &mut Vec<u8>) -> HttpResp {
  let hdr_end = loop {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
      break pos;
    }
    let (res, buf) = stream.read(vec![0u8; 64 * 1024]).await;
    let n = ok_or_fail(res, "tcp read head");
    assert!(n > 0, "unexpected EOF waiting for HTTP head");
    raw.extend_from_slice(&buf[..n]);
  };
  let head_str = ok_or_fail(from_utf8(&raw[..hdr_end]), "utf8 head").to_owned();
  raw.drain(..hdr_end + 4);

  let mut lines = head_str.split("\r\n");
  let status_line = lines.next().map_or("", |s| s);
  let status = status_line
    .split_whitespace()
    .nth(1)
    .and_then(|s| s.parse::<u16>().ok())
    .unwrap_or_default();
  let mut headers = Vec::new();
  let mut content_len: Option<usize> = None;
  for line in lines {
    if let Some((k, v)) = line.split_once(':') {
      let (kt, vt) = (k.trim().to_owned(), v.trim().to_owned());
      if kt.eq_ignore_ascii_case("content-length") {
        content_len = vt.parse::<usize>().ok();
      }
      headers.push((kt, vt));
    }
  }
  if status == 100 || status == 204 || status == 304 {
    return HttpResp {
      status,
      headers,
      body: Vec::new(),
    };
  }
  let body = match content_len {
    Some(cl) => {
      while raw.len() < cl {
        let (res, buf) = stream.read(vec![0u8; 64 * 1024]).await;
        let n = ok_or_fail(res, "tcp read body");
        assert!(n > 0, "unexpected EOF inside HTTP body");
        raw.extend_from_slice(&buf[..n]);
      }
      raw.drain(..cl).collect()
    }
    None => Vec::new(),
  };
  HttpResp {
    status,
    headers,
    body,
  }
}

fn build_expect_head(
  host: &str,
  target: &str,
  creds: (&str, &[u8]),
  content_len: usize,
  payload_sha256: &str,
) -> Vec<u8> {
  let signed = ok_or_fail(
    sign_headers(
      &SignReq {
        method: "PUT",
        host,
        path: target,
        raw_query: "",
        access_key: creds.0,
        secret: creds.1,
        region: "us-east-1",
        service: "s3",
        body: b"",
        payload_sha256: Some(payload_sha256),
        security_token: None,
        extra_headers: &[],
      },
      now_secs_test(),
    ),
    "sign_headers",
  );
  format!(
    "PUT {target} HTTP/1.1\r\nHost: {host}\r\nAuthorization: {}\r\nx-amz-date: {}\r\nx-amz-content-sha256: {}\r\nContent-Length: {content_len}\r\nExpect: 100-continue\r\n\r\n",
    signed.authorization, signed.amz_date, signed.content_sha256
  )
  .into_bytes()
}

async fn start_direct_gateway(
  kv: MemKvStore,
  obj: DirectTestObjStore,
) -> (SocketAddr, String, Shutdown, hio::JoinHandle<()>) {
  let stop = Shutdown::new();
  let cfg = S3GatewayCfg {
    max_skew_secs: None,
    ..S3GatewayCfg::default()
  };
  let addr: SocketAddr = ok_or_fail("127.0.0.1:0".parse(), "bind addr");
  let bound = ok_or_fail(
    bind_s3_gateway(addr, kv, obj, cfg, stop.clone()),
    "bind direct gateway",
  );
  let local = ok_or_fail(bound.local_addr(), "local addr");
  let host = local.to_string();
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  (local, host, stop, srv)
}

#[test]
fn os5_15_zero_copy_direct_and_raw_codec_and_small_expect_guard() {
  let rt = ok_or_fail(Runtime::new(), "os5_15 test runtime");
  ok_or_fail(
    rt.block_on(async {
      let kv = MemKvStore::new();
      let obj = DirectTestObjStore::new();
      let plane = init_plane(kv.clone()).await;
      let (_tid, _session, ak, sk) = setup_tenant_owner(
        &plane,
        "zc-tenant",
        "zctenant",
        b"os515-secret-key-0123456789abcdef",
      )
      .await;
      let creds = (ak.as_str(), sk.as_slice());

      let (addr, host, stop, srv) = start_direct_gateway(kv, obj.clone()).await;
      assert_eq!(
        send_signed(addr, &host, "PUT", "/zc-bkt", creds, &[], b"")
          .await
          .status,
        200
      );

      // 1. Verify CodecKind::Raw + high_entropy_hint for incompressible MIME types and SSE-C.
      let sample_40k: Vec<u8> = (0..40_960usize)
        .map(|i| ((i * 7 + 3) & 0xff) as u8)
        .collect();
      assert_eq!(
        send_signed(
          addr,
          &host,
          "PUT",
          "/zc-bkt/photo.png",
          creds,
          &[("content-type", "image/png")],
          &sample_40k,
        )
        .await
        .status,
        200
      );
      let (_, png_cond) = obj.last_put_for_codec(0);
      assert_eq!(png_cond.codec, CodecKind::Raw);
      assert!(png_cond.high_entropy_hint);

      assert_eq!(
        send_signed(
          addr,
          &host,
          "PUT",
          "/zc-bkt/clip.mp4",
          creds,
          &[("content-type", "video/mp4; codecs=avc1")],
          &sample_40k,
        )
        .await
        .status,
        200
      );
      let (clip_ok, clip_cond) = obj.last_put_for_codec(1);
      assert_eq!(clip_cond.codec, CodecKind::Raw);
      assert!(clip_cond.high_entropy_hint);

      assert_eq!(
        send_signed(
          addr,
          &host,
          "PUT",
          "/zc-bkt/archive.zip",
          creds,
          &[("content-type", "application/zip")],
          &sample_40k,
        )
        .await
        .status,
        200
      );
      let (_, zip_cond) = obj.last_put_for_codec(2);
      assert_eq!(zip_cond.codec, CodecKind::Raw);
      assert!(zip_cond.high_entropy_hint);

      assert_eq!(
        send_signed(
          addr,
          &host,
          "PUT",
          "/zc-bkt/notes.txt",
          creds,
          &[("content-type", "text/plain; charset=utf-8")],
          &sample_40k,
        )
        .await
        .status,
        200
      );
      let (_, txt_cond) = obj.last_put_for_codec(3);
      assert_eq!(txt_cond.codec, CodecKind::Lz4Fast);
      assert!(!txt_cond.high_entropy_hint);

      let ssec_key = [0x5au8; 32];
      let ssec_b64 = base64_encode(&ssec_key);
      let ssec_md5 = base64_encode(&md5(&ssec_key));
      let ssec_hdrs = [
        ("content-type", "text/plain"),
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
      let ssec_200k: Vec<u8> = (0..200_000usize).map(|i| ((i * 11) & 0xff) as u8).collect();
      assert_eq!(
        send_signed(
          addr,
          &host,
          "PUT",
          "/zc-bkt/secret-200k.bin",
          creds,
          &ssec_hdrs,
          &ssec_200k,
        )
        .await
        .status,
        200
      );
      let (_, ssec_cond) = obj.last_put_for_codec(4);
      assert_eq!(ssec_cond.codec, CodecKind::Raw);
      assert!(ssec_cond.high_entropy_hint);

      // 2. Upload 4.5 MiB incompressible object and pin a real backing file with a non-zero offset.
      let big_payload: Vec<u8> = (0..BIG_DIRECT_LEN)
        .map(|i| ((i * 31 + 17) & 0xff) as u8)
        .collect();
      assert_eq!(
        send_signed(
          addr,
          &host,
          "PUT",
          "/zc-bkt/big.mp4",
          creds,
          &[("content-type", "video/mp4")],
          &big_payload,
        )
        .await
        .status,
        200
      );
      let (big_ok, big_cond) = obj.last_put_for_codec(5);
      assert_eq!(big_cond.codec, CodecKind::Raw);
      assert!(big_cond.high_entropy_hint);

      let backing_path = temp_dir().join(format!(
        "os5_15_direct_{}_{}.seg",
        process_id(),
        now_secs_test()
      ));
      {
        let mut f = ok_or_fail(
          OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&backing_path),
          "create direct backing file",
        );
        ok_or_fail(
          f.write_all(&[0xeeu8; DIRECT_FILE_PREFIX_PAD as usize]),
          "write pad",
        );
        ok_or_fail(f.write_all(&big_payload), "write big payload");
        ok_or_fail(f.write_all(&sample_40k), "write clip payload");
        ok_or_fail(f.flush(), "flush backing file");
      }

      obj.register_direct_file(
        big_ok,
        backing_path.clone(),
        DIRECT_FILE_PREFIX_PAD,
        BIG_DIRECT_LEN as u64,
        true,
      );
      obj.register_direct_file(
        clip_ok,
        backing_path.clone(),
        DIRECT_FILE_PREFIX_PAD + BIG_DIRECT_LEN as u64,
        sample_40k.len() as u64,
        false,
      );

      // Full GET and Range GET on big.mp4 + clip.mp4 hit Direct -> Body::File (0 get_stream calls).
      let hits_before = obj.direct_hits.get();
      let stream_calls_before = obj.get_stream_calls.get();

      let full_clip = send_signed(addr, &host, "GET", "/zc-bkt/clip.mp4", creds, &[], b"").await;
      assert_eq!(full_clip.status, 200);
      assert_eq!(full_clip.body, sample_40k);

      let full_big = send_signed(addr, &host, "GET", "/zc-bkt/big.mp4", creds, &[], b"").await;
      assert_eq!(full_big.status, 200);
      assert_eq!(full_big.body.len(), BIG_DIRECT_LEN);
      assert_eq!(full_big.body, big_payload);

      let range_big = send_signed(
        addr,
        &host,
        "GET",
        "/zc-bkt/big.mp4",
        creds,
        &[("range", "bytes=1024-132095")],
        b"",
      )
      .await;
      assert_eq!(range_big.status, 206);
      assert_eq!(
        range_big.header("content-range"),
        Some("bytes 1024-132095/4500000")
      );
      assert_eq!(range_big.body.len(), 131_072);
      assert_eq!(range_big.body, big_payload[1024..132_096]);

      let head_big = send_signed(addr, &host, "HEAD", "/zc-bkt/big.mp4", creds, &[], b"").await;
      assert_eq!(head_big.status, 200);
      assert_eq!(head_big.header("content-length"), Some("4500000"));
      assert!(head_big.body.is_empty());

      assert_eq!(obj.direct_hits.get() - hits_before, 3);
      assert_eq!(obj.get_stream_calls.get(), stream_calls_before);

      // 3. Bypass falls back smoothly (notes.txt), and multi-chunk SSE-C uses ObjReadSession (SF04).
      let fallback_txt =
        send_signed(addr, &host, "GET", "/zc-bkt/notes.txt", creds, &[], b"").await;
      assert_eq!(fallback_txt.status, 200);
      assert_eq!(fallback_txt.body, sample_40k);

      let sessions_before = obj.open_session_calls.get();
      let session_ranges_before = obj.session_range_calls.get();
      let ssec_get = send_signed(
        addr,
        &host,
        "GET",
        "/zc-bkt/secret-200k.bin",
        creds,
        &[
          ("range", "bytes=0-199999"),
          ssec_hdrs[1],
          ssec_hdrs[2],
          ssec_hdrs[3],
        ],
        b"",
      )
      .await;
      assert_eq!(ssec_get.status, 206);
      assert_eq!(ssec_get.body, ssec_200k);
      assert!(obj.open_session_calls.get() > sessions_before);
      assert!(obj.session_range_calls.get() > session_ranges_before);

      // 4. Small (<= 64 KiB) literal-SHA256 PUT with Expect: 100-continue skips early read_body.
      let small_body = vec![0x33u8; SMALL_EXPECT_LEN];
      let real_sha = sha256_hex(&small_body);

      let mut bad_sock = ok_or_fail(
        TcpStream::connect(current_net_core(), addr).await,
        "connect bad expect",
      );
      let bad_head = build_expect_head(
        &host,
        "/zc-bkt/small-expect.bin",
        ("AKIA_BAD_KEY", b"wrong-secret"),
        SMALL_EXPECT_LEN,
        &real_sha,
      );
      write_all(&mut bad_sock, &bad_head).await;
      let mut bad_raw = Vec::new();
      let bad_resp = read_one_http_message(&mut bad_sock, &mut bad_raw).await;
      assert_s3_err(&bad_resp, 403, "InvalidAccessKeyId", "small expect guard");
      assert_eq!(find_header(&bad_resp.headers, "connection"), Some("close"));

      let mut ok_sock = ok_or_fail(
        TcpStream::connect(current_net_core(), addr).await,
        "connect ok expect",
      );
      let ok_head = build_expect_head(
        &host,
        "/zc-bkt/small-expect.bin",
        creds,
        SMALL_EXPECT_LEN,
        &real_sha,
      );
      write_all(&mut ok_sock, &ok_head).await;
      let mut ok_raw = Vec::new();
      let cont = read_one_http_message(&mut ok_sock, &mut ok_raw).await;
      assert_eq!(cont.status, 100);
      write_all(&mut ok_sock, &small_body).await;
      let ok_resp = read_one_http_message(&mut ok_sock, &mut ok_raw).await;
      assert_eq!(ok_resp.status, 200);

      let mut mismatch_sock = ok_or_fail(
        TcpStream::connect(current_net_core(), addr).await,
        "connect mismatch expect",
      );
      let mismatch_head = build_expect_head(
        &host,
        "/zc-bkt/small-mismatch.bin",
        creds,
        SMALL_EXPECT_LEN,
        &sha256_hex(&[0x44u8; SMALL_EXPECT_LEN]),
      );
      write_all(&mut mismatch_sock, &mismatch_head).await;
      let mut mm_raw = Vec::new();
      let mm_cont = read_one_http_message(&mut mismatch_sock, &mut mm_raw).await;
      assert_eq!(mm_cont.status, 100);
      write_all(&mut mismatch_sock, &small_body).await;
      let mm_resp = read_one_http_message(&mut mismatch_sock, &mut mm_raw).await;
      assert_s3_err(
        &mm_resp,
        400,
        "XAmzContentSHA256Mismatch",
        "small expect digest mismatch",
      );

      let _ = remove_file(&backing_path);
      stop.trigger();
      let _ = srv.await;
      Ok::<(), S3Error>(())
    }),
    "os5_15 test runtime",
  );
}
