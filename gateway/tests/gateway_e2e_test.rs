//! End-to-end integration tests for `anydb_s3_gateway` over `hio::srv`, `MemKvStore`, and `MemObjStore`.

use core::{
  pin::pin,
  str::from_utf8,
  task::{Context, Poll, Waker},
  time::Duration,
};
use std::{
  net::SocketAddr,
  time::{SystemTime, UNIX_EPOCH},
};

use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_obj_s3::{ObjectCurrentRecord, Placement, key::object_current_key};
use anydb_rel_sys::{OUTBOX_SCHEMA, OutboxEntry};
use anydb_s3_gateway::{
  CAP_S3_READ, S3GatewayCfg, SigV4SignReq, bind_s3_gateway,
  meta::{mp_part_range, mp_upload_key},
  presign_sigv4_query, provision_s3_credential, sign_sigv4_headers, uri_encode,
  xml::utc_components_from_secs,
};
use anydb_spi_kv::{KeyRange, KvStore};
use anydb_spi_obj::{ListPageReq, ObjStore};
use anydb_spi_rel::{RelRow, SpiRowCodec};
use anydb_spi_tenant::{AuthSession, CapMask, TriggerCtx, sys_table_id};
use anydb_spi_type::{EngineId, EngineMask, PrincipalId, RowCodec, RowScratch, TenantId};
use anydb_tenant::TenantPlane;
use hio::{buf::LocalBuf, current_net_core, spawn_local, tcp::TcpStream, time::sleep};
use hio_trait::{AsyncReadRent, AsyncWriteRent};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

struct HttpResp {
  status: u16,
  headers: Vec<(String, String)>,
  body: Vec<u8>,
}

impl HttpResp {
  fn header(&self, name: &str) -> Option<&str> {
    self
      .headers
      .iter()
      .find(|(k, _)| k.eq_ignore_ascii_case(name))
      .map(|(_, v)| v.as_str())
  }

  fn body_str(&self) -> &str {
    from_utf8(&self.body).expect("utf8 body")
  }
}

async fn write_all(stream: &mut TcpStream, data: &[u8]) {
  let mut off = 0usize;
  while off < data.len() {
    let end = (off + 64 * 1024).min(data.len());
    let chunk = LocalBuf::from_vec(data[off..end].to_vec());
    let (res, _) = stream.write(chunk).await;
    let n = res.expect("tcp write");
    assert!(n > 0);
    off += n;
  }
}

async fn read_http_resp(stream: &mut TcpStream, is_head: bool) -> HttpResp {
  let mut raw = Vec::new();
  loop {
    let (res, buf) = stream.read(vec![0u8; 64 * 1024]).await;
    let n = res.expect("tcp read");
    if n == 0 {
      break;
    }
    raw.extend_from_slice(&buf[..n]);
    if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
      let head_str = from_utf8(&raw[..hdr_end]).expect("utf8 head");
      let mut lines = head_str.split("\r\n");
      let status = lines
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse::<u16>()
        .expect("u16 status");
      let mut headers = Vec::new();
      let mut content_len: Option<usize> = None;
      let mut chunked = false;
      for line in lines {
        if let Some((k, v)) = line.split_once(':') {
          let (kt, vt) = (k.trim().to_owned(), v.trim().to_owned());
          if kt.eq_ignore_ascii_case("content-length") {
            content_len = vt.parse::<usize>().ok();
          } else if kt.eq_ignore_ascii_case("transfer-encoding")
            && vt.to_ascii_lowercase().contains("chunked")
          {
            chunked = true;
          }
          headers.push((kt, vt));
        }
      }
      let body_start = hdr_end + 4;
      if is_head || status == 204 || status == 304 {
        return HttpResp {
          status,
          headers,
          body: Vec::new(),
        };
      }
      if let Some(cl) = content_len {
        while raw.len() < body_start + cl {
          let (r, b) = stream.read(vec![0u8; 64 * 1024]).await;
          let m = r.expect("read body");
          assert!(m > 0);
          raw.extend_from_slice(&b[..m]);
        }
        return HttpResp {
          status,
          headers,
          body: raw[body_start..body_start + cl].to_vec(),
        };
      }
      if chunked {
        loop {
          if let Some(decoded) = try_decode_chunked(&raw[body_start..]) {
            return HttpResp {
              status,
              headers,
              body: decoded,
            };
          }
          let (r, b) = stream.read(vec![0u8; 64 * 1024]).await;
          let m = r.expect("read chunk");
          assert!(m > 0);
          raw.extend_from_slice(&b[..m]);
        }
      }
      loop {
        let (r, b) = stream.read(vec![0u8; 64 * 1024]).await;
        let m = r.expect("read rest");
        if m == 0 {
          break;
        }
        raw.extend_from_slice(&b[..m]);
      }
      return HttpResp {
        status,
        headers,
        body: raw[body_start..].to_vec(),
      };
    }
  }
  panic!("incomplete HTTP response");
}

fn try_decode_chunked(mut buf: &[u8]) -> Option<Vec<u8>> {
  let mut out = Vec::new();
  loop {
    let crlf = buf.windows(2).position(|w| w == b"\r\n")?;
    let size = usize::from_str_radix(from_utf8(&buf[..crlf]).ok()?.trim(), 16).ok()?;
    buf = &buf[crlf + 2..];
    if size == 0 {
      return (buf.len() >= 2).then_some(out);
    }
    if buf.len() < size + 2 {
      return None;
    }
    out.extend_from_slice(&buf[..size]);
    buf = &buf[size + 2..];
  }
}

async fn send_raw_http(addr: SocketAddr, req_bytes: &[u8], is_head: bool) -> HttpResp {
  let mut stream = TcpStream::connect(current_net_core(), addr)
    .await
    .expect("tcp connect");
  write_all(&mut stream, req_bytes).await;
  let resp = read_http_resp(&mut stream, is_head).await;
  let _ = stream.close().await;
  resp
}

struct SignedHttpReq<'a> {
  addr: SocketAddr,
  host: &'a str,
  method: &'a str,
  target: &'a str,
  ak: &'a str,
  sk: &'a [u8],
  extra_headers: &'a [(&'a str, &'a str)],
  body: &'a [u8],
}

async fn send_req(req_spec: SignedHttpReq<'_>) -> HttpResp {
  let (path, raw_query) = req_spec
    .target
    .split_once('?')
    .unwrap_or((req_spec.target, ""));
  let (auth, amz_date, payload_hash) = sign_sigv4_headers(&SigV4SignReq {
    method: req_spec.method,
    host: req_spec.host,
    path,
    raw_query,
    access_key: req_spec.ak,
    secret: req_spec.sk,
    region: "us-east-1",
    body: req_spec.body,
  })
  .expect("sign sigv4");
  let mut req = format!(
    "{} {} HTTP/1.1\r\nHost: {}\r\nAuthorization: {auth}\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: {payload_hash}\r\nContent-Length: {}\r\nConnection: close\r\n",
    req_spec.method,
    req_spec.target,
    req_spec.host,
    req_spec.body.len()
  );
  for (k, v) in req_spec.extra_headers {
    req.push_str(&format!("{k}: {v}\r\n"));
  }
  req.push_str("\r\n");
  let mut wire = req.into_bytes();
  wire.extend_from_slice(req_spec.body);
  send_raw_http(req_spec.addr, &wire, req_spec.method == "HEAD").await
}

async fn send_signed(
  addr: SocketAddr,
  host: &str,
  method: &str,
  target: &str,
  creds: (&str, &[u8]),
  body: &[u8],
) -> HttpResp {
  send_req(SignedHttpReq {
    addr,
    host,
    method,
    target,
    ak: creds.0,
    sk: creds.1,
    extra_headers: &[],
    body,
  })
  .await
}

async fn send_signed_hdrs(
  addr: SocketAddr,
  host: &str,
  method: &str,
  target: &str,
  creds: (&str, &[u8]),
  extra_headers: &[(&str, &str)],
) -> HttpResp {
  send_req(SignedHttpReq {
    addr,
    host,
    method,
    target,
    ak: creds.0,
    sk: creds.1,
    extra_headers,
    body: b"",
  })
  .await
}

struct TenantSetup {
  tenant_id: TenantId,
  admin_session: AuthSession,
  ak: String,
  sk: Vec<u8>,
}

impl TenantSetup {
  fn creds(&self) -> (&str, &[u8]) {
    (&self.ak, &self.sk)
  }
}

async fn setup_tenant(
  plane: &TenantPlane<MemKvStore>,
  name: &str,
  slug: &str,
  secret: &[u8],
) -> TenantSetup {
  let meta = plane
    .create_tenant(TenantId::ROOT, TenantId::ROOT, name, Some(slug))
    .await
    .expect("create tenant");
  let tid = TenantId::new(meta.tenant_id).expect("tid");
  let admin = AuthSession {
    tenant_id: tid,
    principal_id: PrincipalId::new(1).expect("p1"),
    engine_id: EngineId::S3,
    cap_mask: CapMask::ALL,
    trigger_ctx: TriggerCtx::new(0),
    is_system: false,
  };
  let p = plane
    .create_principal(&admin, &format!("{name}-owner"), CapMask::ALL)
    .await
    .expect("create principal");
  let (ak, _) = provision_s3_credential(plane, &admin, p.principal_id, secret)
    .await
    .expect("provision s3 cred");
  let owner_session = AuthSession {
    tenant_id: tid,
    principal_id: PrincipalId::new(p.principal_id).expect("owner pid"),
    engine_id: EngineId::S3,
    cap_mask: CapMask::ALL,
    trigger_ctx: TriggerCtx::new(0),
    is_system: false,
  };
  TenantSetup {
    tenant_id: tid,
    admin_session: owner_session,
    ak,
    sk: secret.to_vec(),
  }
}

fn decode_outbox_entries(kv: &MemKvStore, tid: TenantId) -> Vec<(String, String)> {
  let mut prefix = Vec::with_capacity(18);
  prefix.push(b's');
  prefix.push(8);
  prefix.extend_from_slice(&tid.get().to_be_bytes());
  prefix.extend_from_slice(&sys_table_id::OUTBOX.get().to_be_bytes());
  let end = ordkey::prefix_end(&prefix).expect("end");
  let range = KeyRange::forward(prefix, end, 100);
  let mut fut = pin!(kv.scan(&range, None, None));
  let mut cx = Context::from_waker(Waker::noop());
  let pairs = match fut.as_mut().poll(&mut cx) {
    Poll::Ready(Ok(v)) => v,
    _ => Vec::new(),
  };
  let mut scratch = RowScratch::new();
  let mut out = Vec::new();
  let _ = OUTBOX_SCHEMA.table_id;
  for pair in pairs {
    if let Ok(decoded) = SpiRowCodec.decode_row(&[], &pair.val, &[], &mut scratch)
      && let Ok(entry) = OutboxEntry::decode(&decoded)
      && let Ok(env) = entry.decode_envelope()
    {
      out.push((env.source_path, env.event_kind));
    }
  }
  out
}

#[hio::test]
async fn s3_gateway_auth_isolation_buckets_objects_multipart_notifications_and_restart() {
  let kv = MemKvStore::new();
  let obj = MemObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");

  let t1 = setup_tenant(&plane, "acme", "acme", b"secret-acme-1").await;
  let t2 = setup_tenant(&plane, "globex", "globex", b"secret-globex-2").await;

  let ro_p = plane
    .create_principal(&t1.admin_session, "ro-user", CapMask::from_raw(CAP_S3_READ))
    .await
    .expect("ro principal");
  let (ro_ak, _) = provision_s3_credential(&plane, &t1.admin_session, ro_p.principal_id, b"ro-sec")
    .await
    .expect("ro cred");
  let ro_creds = (ro_ak.as_str(), b"ro-sec".as_slice());

  let stop1 = Shutdown::new();
  let cfg = S3GatewayCfg {
    base_domain: Some(String::from("s3.example.test")),
    ..S3GatewayCfg::default()
  };
  let bound1 = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr"),
    kv.clone(),
    obj.clone(),
    cfg.clone(),
    stop1.clone(),
  )
  .expect("bind gateway 1");
  let addr1 = bound1.local_addr().expect("local addr 1");
  let srv1 = spawn_local(async move {
    let _ = bound1.serve().await;
  });
  let host1 = addr1.to_string();

  // 1. Auth rejections: anonymous, wrong secret, unknown AK, tampered x-amz-content-sha256.
  let anon = send_raw_http(
    addr1,
    format!("GET / HTTP/1.1\r\nHost: {host1}\r\nConnection: close\r\n\r\n").as_bytes(),
    false,
  )
  .await;
  assert_eq!(anon.status, 403);
  assert!(anon.body_str().contains("<Code>AccessDenied</Code>"));

  let bad_sig = send_signed(addr1, &host1, "GET", "/", (&t1.ak, b"wrong"), b"").await;
  assert_eq!(bad_sig.status, 403);
  assert!(
    bad_sig
      .body_str()
      .contains("<Code>SignatureDoesNotMatch</Code>")
  );

  let bad_ak = send_signed(
    addr1,
    &host1,
    "GET",
    "/",
    ("AK00000000000000000000000000000000", b"x"),
    b"",
  )
  .await;
  assert_eq!(bad_ak.status, 403);
  assert!(
    bad_ak
      .body_str()
      .contains("<Code>InvalidAccessKeyId</Code>")
  );

  let (auth_ok, date_ok, _) = sign_sigv4_headers(&SigV4SignReq {
    method: "PUT",
    host: &host1,
    path: "/shared/tamper",
    raw_query: "",
    access_key: &t1.ak,
    secret: &t1.sk,
    region: "us-east-1",
    body: b"abc",
  })
  .expect("sign");
  let tamper = send_raw_http(
    addr1,
    format!(
      "PUT /shared/tamper HTTP/1.1\r\nHost: {host1}\r\nAuthorization: {auth_ok}\r\nx-amz-date: {date_ok}\r\nx-amz-content-sha256: 0000000000000000000000000000000000000000000000000000000000000000\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc"
    )
    .as_bytes(),
    false,
  )
  .await;
  assert_eq!(tamper.status, 400);
  assert!(
    tamper
      .body_str()
      .contains("<Code>XAmzContentSHA256Mismatch</Code>")
  );

  // 2. Bucket CRUD & cross-tenant isolation for identical bucket names.
  assert_eq!(
    send_signed(addr1, &host1, "PUT", "/shared", t1.creds(), b"")
      .await
      .status,
    200
  );
  let dup = send_signed(addr1, &host1, "PUT", "/shared", t1.creds(), b"").await;
  assert_eq!(dup.status, 409);
  assert!(
    dup
      .body_str()
      .contains("<Code>BucketAlreadyOwnedByYou</Code>")
  );
  assert_eq!(
    send_signed(addr1, &host1, "PUT", "/shared", t2.creds(), b"")
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(addr1, &host1, "PUT", "/Bad_Bucket", t1.creds(), b"")
      .await
      .status,
    400
  );

  assert_eq!(
    send_signed(
      addr1,
      &host1,
      "PUT",
      "/shared/secret.txt",
      t1.creds(),
      b"tenant1-secret"
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(
      addr1,
      &host1,
      "PUT",
      "/shared/secret.txt",
      t2.creds(),
      b"tenant2-secret"
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(addr1, &host1, "GET", "/shared/secret.txt", t1.creds(), b"")
      .await
      .body,
    b"tenant1-secret"
  );
  assert_eq!(
    send_signed(addr1, &host1, "GET", "/shared/secret.txt", t2.creds(), b"")
      .await
      .body,
    b"tenant2-secret"
  );

  assert_eq!(
    send_signed(addr1, &host1, "PUT", "/t1-only", t1.creds(), b"")
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(
      addr1,
      &host1,
      "PUT",
      "/t1-only/doc.txt",
      t1.creds(),
      b"only-t1"
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(addr1, &host1, "HEAD", "/t1-only", t2.creds(), b"")
      .await
      .status,
    404
  );
  assert_eq!(
    send_signed_hdrs(
      addr1,
      &host1,
      "PUT",
      "/shared/stolen.txt",
      t2.creds(),
      &[("x-amz-copy-source", "/t1-only/doc.txt")]
    )
    .await
    .status,
    404
  );

  let lb2 = send_signed(addr1, &host1, "GET", "/", t2.creds(), b"").await;
  assert_eq!(lb2.status, 200);
  assert!(lb2.body_str().contains("<Name>shared</Name>"));
  assert!(!lb2.body_str().contains("t1-only"));

  // RBAC: ro-user denied before grant, read allowed after grant, write denied.
  assert_eq!(
    send_signed(addr1, &host1, "GET", "/t1-only/doc.txt", ro_creds, b"")
      .await
      .status,
    403
  );
  let t1_res = plane
    .resource_by_name(t1.tenant_id, "default", EngineId::S3.get(), "t1-only")
    .await
    .unwrap()
    .unwrap();
  plane
    .create_grant(
      &t1.admin_session,
      t1_res.resource_id,
      ro_p.principal_id,
      CapMask::from_raw(CAP_S3_READ),
    )
    .await
    .unwrap();
  assert_eq!(
    send_signed(addr1, &host1, "GET", "/t1-only/doc.txt", ro_creds, b"")
      .await
      .body,
    b"only-t1"
  );
  assert_eq!(
    send_signed(addr1, &host1, "PUT", "/t1-only/w.txt", ro_creds, b"no")
      .await
      .status,
    403
  );

  // 3. Virtual-hosted-style + percent-encoded key + Presigned URL.
  let vhost = format!("shared.s3.example.test:{}", addr1.port());
  assert_eq!(
    send_signed(
      addr1,
      &vhost,
      "PUT",
      "/folder/hello%20world%2B1.txt",
      t1.creds(),
      b"vhost-data"
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(
      addr1,
      &host1,
      "GET",
      "/shared/folder/hello%20world%2B1.txt",
      t1.creds(),
      b""
    )
    .await
    .body,
    b"vhost-data"
  );

  let presign_qs = presign_sigv4_query(
    &SigV4SignReq {
      method: "GET",
      host: &host1,
      path: "/shared/secret.txt",
      raw_query: "",
      access_key: &t1.ak,
      secret: &t1.sk,
      region: "us-east-1",
      body: b"",
    },
    300,
  )
  .expect("presign");
  let presign_resp = send_raw_http(
    addr1,
    format!(
      "GET /shared/secret.txt?{presign_qs} HTTP/1.1\r\nHost: {host1}\r\nConnection: close\r\n\r\n"
    )
    .as_bytes(),
    false,
  )
  .await;
  assert_eq!(presign_resp.status, 200);
  assert_eq!(presign_resp.body, b"tenant1-secret");

  // 4. Inline (<= 16 KiB) vs ObjStore (> 16 KiB & > 4 MiB streaming) + Range + Conditional + CopyObject.
  let exact_16k = vec![0x41u8; 16 * 1024];
  assert_eq!(
    send_signed(
      addr1,
      &host1,
      "PUT",
      "/shared/exact16k.bin",
      t1.creds(),
      &exact_16k
    )
    .await
    .status,
    200
  );
  let shared_res = plane
    .resource_by_name(t1.tenant_id, "default", EngineId::S3.get(), "shared")
    .await
    .unwrap()
    .unwrap();
  let inline_raw = kv
    .get(
      &object_current_key(shared_res.resource_id, "exact16k.bin"),
      None,
      None,
    )
    .await
    .unwrap()
    .unwrap();
  let inline_rec: ObjectCurrentRecord = icode::decode(&inline_raw).expect("decode");
  assert_eq!(inline_rec.placement, Placement::Inline);
  assert!(
    obj
      .list_page(&ListPageReq::prefix("", 100))
      .await
      .unwrap()
      .item_li
      .is_empty()
  );

  assert_eq!(
    send_req(SignedHttpReq {
      addr: addr1,
      host: &host1,
      method: "PUT",
      target: "/shared/exact16k.bin",
      ak: &t1.ak,
      sk: &t1.sk,
      extra_headers: &[("If-None-Match", "*")],
      body: b"x"
    })
    .await
    .status,
    412
  );
  let etag_16k = send_signed(
    addr1,
    &host1,
    "HEAD",
    "/shared/exact16k.bin",
    t1.creds(),
    b"",
  )
  .await
  .header("etag")
  .unwrap()
  .to_owned();
  assert_eq!(
    send_signed_hdrs(
      addr1,
      &host1,
      "GET",
      "/shared/exact16k.bin",
      t1.creds(),
      &[("If-None-Match", &etag_16k)]
    )
    .await
    .status,
    304
  );
  assert_eq!(
    send_req(SignedHttpReq {
      addr: addr1,
      host: &host1,
      method: "PUT",
      target: "/shared/exact16k.bin",
      ak: &t1.ak,
      sk: &t1.sk,
      extra_headers: &[("If-Match", "\"deadbeef\"")],
      body: b"x"
    })
    .await
    .status,
    412
  );

  let large_64k: Vec<u8> = (0..65_536).map(|i| (i % 251) as u8).collect();
  assert_eq!(
    send_signed(
      addr1,
      &host1,
      "PUT",
      "/shared/large.bin",
      t1.creds(),
      &large_64k
    )
    .await
    .status,
    200
  );
  let obj_page = obj
    .list_page(&ListPageReq::prefix(
      &format!(
        "tenant/{}/bucket/{}/",
        t1.tenant_id.get(),
        shared_res.resource_id
      ),
      10,
    ))
    .await
    .unwrap();
  assert_eq!(obj_page.item_li.len(), 1);

  let range_resp = send_signed_hdrs(
    addr1,
    &host1,
    "GET",
    "/shared/large.bin",
    t1.creds(),
    &[("Range", "bytes=100-199")],
  )
  .await;
  assert_eq!(range_resp.status, 206);
  assert_eq!(range_resp.body, &large_64k[100..200]);
  assert_eq!(
    range_resp.header("content-range"),
    Some("bytes 100-199/65536")
  );
  assert_eq!(
    send_signed_hdrs(
      addr1,
      &host1,
      "GET",
      "/shared/large.bin",
      t1.creds(),
      &[("Range", "bytes=999999-1000000")]
    )
    .await
    .status,
    416
  );

  // Streaming > 4 MiB object roundtrip.
  let big_5m: Vec<u8> = (0..(5 * 1024 * 1024 + 17))
    .map(|i| (i % 239) as u8)
    .collect();
  assert_eq!(
    send_signed(
      addr1,
      &host1,
      "PUT",
      "/shared/big5m.bin",
      t1.creds(),
      &big_5m
    )
    .await
    .status,
    200
  );
  let big_get = send_signed(addr1, &host1, "GET", "/shared/big5m.bin", t1.creds(), b"").await;
  assert_eq!(big_get.status, 200);
  assert_eq!(big_get.body, big_5m);
  assert_eq!(
    send_signed(
      addr1,
      &host1,
      "DELETE",
      "/shared/big5m.bin",
      t1.creds(),
      b""
    )
    .await
    .status,
    204
  );

  // Zero-copy CopyObject shares ObjStore blob; deleting original keeps copy readable!
  assert_eq!(
    send_signed_hdrs(
      addr1,
      &host1,
      "PUT",
      "/shared/large-copy.bin",
      t1.creds(),
      &[("x-amz-copy-source", "/shared/large.bin")]
    )
    .await
    .status,
    200
  );
  assert_eq!(
    obj
      .list_page(&ListPageReq::prefix("", 100))
      .await
      .unwrap()
      .item_li
      .len(),
    1
  );
  assert_eq!(
    send_signed(
      addr1,
      &host1,
      "DELETE",
      "/shared/large.bin",
      t1.creds(),
      b""
    )
    .await
    .status,
    204
  );
  assert_eq!(
    send_signed(
      addr1,
      &host1,
      "GET",
      "/shared/large-copy.bin",
      t1.creds(),
      b""
    )
    .await
    .body,
    large_64k
  );

  // 5. Bucket Notification Configuration & Transactional Event Staging.
  let notify_xml = br#"<NotificationConfiguration><CloudFunctionConfiguration><Id>n1</Id><Filter><S3Key><FilterRule><Name>prefix</Name><Value>events/</Value></FilterRule></S3Key></Filter><Event>s3:ObjectCreated:*</Event><Event>s3:ObjectRemoved:Delete</Event><CloudFunction>/ops/handle</CloudFunction></CloudFunctionConfiguration></NotificationConfiguration>"#;
  assert_eq!(
    send_signed(
      addr1,
      &host1,
      "PUT",
      "/shared?notification",
      t1.creds(),
      notify_xml
    )
    .await
    .status,
    200
  );
  let get_notif = send_signed(
    addr1,
    &host1,
    "GET",
    "/shared?notification",
    t1.creds(),
    b"",
  )
  .await;
  assert_eq!(get_notif.status, 200);
  assert!(get_notif.body_str().contains("/ops/handle"));

  assert_eq!(
    send_signed(
      addr1,
      &host1,
      "PUT",
      "/shared/events/item.json",
      t1.creds(),
      b"{}"
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(
      addr1,
      &host1,
      "DELETE",
      "/shared/events/item.json",
      t1.creds(),
      b""
    )
    .await
    .status,
    204
  );
  let outbox_ev = decode_outbox_entries(&kv, t1.tenant_id);
  assert!(
    outbox_ev
      .iter()
      .any(|(p, k)| p == "s3/shared/events/item.json" && k == "put")
  );
  assert!(
    outbox_ev
      .iter()
      .any(|(p, k)| p == "s3/shared/events/item.json" && k == "delete")
  );

  // 6. ListObjectsV2 with prefix, delimiter, CommonPrefixes, and continuation-token.
  for key in [
    "logs/2025/a.log",
    "logs/2025/b.log",
    "logs/2026/c.log",
    "logs/root.log",
  ] {
    assert_eq!(
      send_signed(
        addr1,
        &host1,
        "PUT",
        &format!("/shared/{key}"),
        t1.creds(),
        b"x"
      )
      .await
      .status,
      200
    );
  }
  let lv2_p1 = send_signed(
    addr1,
    &host1,
    "GET",
    "/shared?list-type=2&prefix=logs%2F&delimiter=%2F&max-keys=2",
    t1.creds(),
    b"",
  )
  .await;
  assert_eq!(lv2_p1.status, 200);
  assert!(lv2_p1.body_str().contains("<Prefix>logs/2025/</Prefix>"));
  assert!(lv2_p1.body_str().contains("<Prefix>logs/2026/</Prefix>"));
  assert!(
    lv2_p1
      .body_str()
      .contains("<IsTruncated>true</IsTruncated>")
  );
  let tok_s =
    lv2_p1.body_str().find("<NextContinuationToken>").unwrap() + "<NextContinuationToken>".len();
  let tok_e = lv2_p1.body_str()[tok_s..]
    .find("</NextContinuationToken>")
    .unwrap()
    + tok_s;
  let tok = &lv2_p1.body_str()[tok_s..tok_e];
  let lv2_p2 = send_signed(
    addr1,
    &host1,
    "GET",
    &format!(
      "/shared?list-type=2&prefix=logs%2F&delimiter=%2F&max-keys=2&continuation-token={}",
      uri_encode(tok, true)
    ),
    t1.creds(),
    b"",
  )
  .await;
  assert_eq!(lv2_p2.status, 200);
  assert!(lv2_p2.body_str().contains("<Key>logs/root.log</Key>"));
  assert!(
    lv2_p2
      .body_str()
      .contains("<IsTruncated>false</IsTruncated>")
  );

  // 7. Multipart Upload + Complete + Abort + DeleteObjects + DeleteBucket BucketNotEmpty.
  let init_mp = send_signed(
    addr1,
    &host1,
    "POST",
    "/shared/events/mp.bin?uploads",
    t1.creds(),
    b"",
  )
  .await;
  assert_eq!(init_mp.status, 200);
  let uid_s = init_mp.body_str().find("<UploadId>").unwrap() + "<UploadId>".len();
  let uid_e = init_mp.body_str()[uid_s..].find("</UploadId>").unwrap() + uid_s;
  let upload_id = &init_mp.body_str()[uid_s..uid_e];

  let p1_data = vec![0x55u8; 20 * 1024];
  let p2_data = vec![0x66u8; 10 * 1024];
  let up1 = send_signed(
    addr1,
    &host1,
    "PUT",
    &format!("/shared/events/mp.bin?partNumber=1&uploadId={upload_id}"),
    t1.creds(),
    &p1_data,
  )
  .await;
  assert_eq!(up1.status, 200);
  let et1 = up1.header("etag").unwrap().trim_matches('"').to_owned();
  let up2 = send_signed(
    addr1,
    &host1,
    "PUT",
    &format!("/shared/events/mp.bin?partNumber=2&uploadId={upload_id}"),
    t1.creds(),
    &p2_data,
  )
  .await;
  assert_eq!(up2.status, 200);
  let et2 = up2.header("etag").unwrap().trim_matches('"').to_owned();

  let list_parts = send_signed(
    addr1,
    &host1,
    "GET",
    &format!("/shared/events/mp.bin?uploadId={upload_id}"),
    t1.creds(),
    b"",
  )
  .await;
  assert_eq!(list_parts.status, 200);
  assert!(list_parts.body_str().contains("<PartNumber>1</PartNumber>"));
  assert!(list_parts.body_str().contains("<PartNumber>2</PartNumber>"));

  let comp_xml = format!(
    "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{et1}</ETag></Part><Part><PartNumber>2</PartNumber><ETag>{et2}</ETag></Part></CompleteMultipartUpload>"
  );
  assert_eq!(
    send_signed(
      addr1,
      &host1,
      "POST",
      &format!("/shared/events/mp.bin?uploadId={upload_id}"),
      t1.creds(),
      comp_xml.as_bytes()
    )
    .await
    .status,
    200
  );
  let mp_outbox = decode_outbox_entries(&kv, t1.tenant_id);
  assert!(
    mp_outbox
      .iter()
      .any(|(p, k)| p == "s3/shared/events/mp.bin" && k == "complete_multipart")
  );

  // AbortMultipartUpload cleans up upload and parts.
  let abort_init = send_signed(
    addr1,
    &host1,
    "POST",
    "/shared/aborted.bin?uploads",
    t1.creds(),
    b"",
  )
  .await;
  let ab_s = abort_init.body_str().find("<UploadId>").unwrap() + "<UploadId>".len();
  let ab_e = abort_init.body_str()[ab_s..].find("</UploadId>").unwrap() + ab_s;
  let abort_id = &abort_init.body_str()[ab_s..ab_e];
  assert_eq!(
    send_signed(
      addr1,
      &host1,
      "PUT",
      &format!("/shared/aborted.bin?partNumber=1&uploadId={abort_id}"),
      t1.creds(),
      &p1_data
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(
      addr1,
      &host1,
      "DELETE",
      &format!("/shared/aborted.bin?uploadId={abort_id}"),
      t1.creds(),
      b""
    )
    .await
    .status,
    204
  );
  assert_eq!(
    send_signed(
      addr1,
      &host1,
      "GET",
      &format!("/shared/aborted.bin?uploadId={abort_id}"),
      t1.creds(),
      b""
    )
    .await
    .status,
    404
  );

  let del_nonempty = send_signed(addr1, &host1, "DELETE", "/shared", t1.creds(), b"").await;
  assert_eq!(del_nonempty.status, 409);
  assert!(
    del_nonempty
      .body_str()
      .contains("<Code>BucketNotEmpty</Code>")
  );

  assert_eq!(
    send_signed(
      addr1,
      &host1,
      "POST",
      "/t1-only?delete",
      t1.creds(),
      b"<Delete><Object><Key>doc.txt</Key></Object></Delete>"
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(addr1, &host1, "DELETE", "/t1-only", t1.creds(), b"")
      .await
      .status,
    204
  );

  // 8. Restart gateway over preserved KV + ObjStore and verify durability!
  stop1.trigger();
  let _ = srv1.await;
  sleep(Duration::from_millis(20)).await;

  let stop2 = Shutdown::new();
  let bound2 = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr2"),
    kv.clone(),
    obj.clone(),
    cfg,
    stop2.clone(),
  )
  .expect("bind gateway 2");
  let addr2 = bound2.local_addr().expect("local addr 2");
  let srv2 = spawn_local(async move {
    let _ = bound2.serve().await;
  });
  let host2 = addr2.to_string();

  let mp_get = send_signed(
    addr2,
    &host2,
    "GET",
    "/shared/events/mp.bin",
    t1.creds(),
    b"",
  )
  .await;
  assert_eq!(mp_get.status, 200);
  assert_eq!(mp_get.body.len(), 30 * 1024);
  assert_eq!(&mp_get.body[..20 * 1024], p1_data.as_slice());
  assert_eq!(&mp_get.body[20 * 1024..], p2_data.as_slice());
  assert_eq!(
    send_signed(addr2, &host2, "GET", "/shared/secret.txt", t2.creds(), b"")
      .await
      .body,
    b"tenant2-secret"
  );

  // Disabling S3 engine on Tenant 2 immediately blocks requests.
  plane
    .mutate_tenant(TenantId::ROOT, t2.tenant_id, |m| {
      m.engine_mask &= !EngineMask::one(EngineId::S3).expect("s3").raw();
    })
    .await
    .unwrap();
  let t2_blocked = send_signed(addr2, &host2, "GET", "/shared/secret.txt", t2.creds(), b"").await;
  assert_eq!(t2_blocked.status, 403);
  assert!(t2_blocked.body_str().contains("<Code>AccessDenied</Code>"));

  stop2.trigger();
  let _ = srv2.await;
}

struct SignAtSpec<'a> {
  method: &'a str,
  host: &'a str,
  path: &'a str,
  raw_query: &'a str,
  ak: &'a str,
  sk: &'a [u8],
  body: &'a [u8],
  unix_sec: i64,
  presigned_expires: Option<u64>,
}

fn sign_at_unix_sec(spec: SignAtSpec<'_>) -> (String, String, String) {
  let SignAtSpec {
    method,
    host,
    path,
    raw_query,
    ak,
    sk,
    body,
    unix_sec,
    presigned_expires,
  } = spec;
  let (year, month, day, hour, minute, second, _) = utc_components_from_secs(unix_sec);
  let date = format!("{year:04}{month:02}{day:02}");
  let amz_date = format!("{date}T{hour:02}{minute:02}{second:02}Z");
  let hex_lower = |bytes: &[u8]| -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
      s.push(HEX[(b >> 4) as usize] as char);
      s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
  };
  let hmac_bytes = |key: &[u8], msg: &[u8]| -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("hmac");
    mac.update(msg);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
  };
  let scope = format!("{date}/us-east-1/s3/aws4_request");
  let (canon_qs, canon_hdrs, signed_hdrs, payload_hash) = if let Some(exp) = presigned_expires {
    let cred_enc = uri_encode(&format!("{ak}/{scope}"), true);
    let qs = format!(
      "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={cred_enc}&X-Amz-Date={amz_date}&X-Amz-Expires={exp}&X-Amz-SignedHeaders=host"
    );
    (
      qs,
      format!("host:{host}\n"),
      String::from("host"),
      String::from("UNSIGNED-PAYLOAD"),
    )
  } else {
    let ph = hex_lower(&Sha256::digest(body));
    let hdrs = format!("host:{host}\nx-amz-content-sha256:{ph}\nx-amz-date:{amz_date}\n");
    (
      raw_query.to_owned(),
      hdrs,
      String::from("host;x-amz-content-sha256;x-amz-date"),
      ph,
    )
  };
  let canon_req =
    format!("{method}\n{path}\n{canon_qs}\n{canon_hdrs}\n{signed_hdrs}\n{payload_hash}");
  let req_hash = hex_lower(&Sha256::digest(canon_req.as_bytes()));
  let sts = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");
  let mut k_sec = Vec::with_capacity(4 + sk.len());
  k_sec.extend_from_slice(b"AWS4");
  k_sec.extend_from_slice(sk);
  let k_date = hmac_bytes(&k_sec, date.as_bytes());
  let k_reg = hmac_bytes(&k_date, b"us-east-1");
  let k_svc = hmac_bytes(&k_reg, b"s3");
  let k_sig = hmac_bytes(&k_svc, b"aws4_request");
  let sig = hex_lower(&hmac_bytes(&k_sig, sts.as_bytes()));
  if presigned_expires.is_some() {
    (
      format!("{canon_qs}&X-Amz-Signature={sig}"),
      amz_date,
      payload_hash,
    )
  } else {
    let auth = format!(
      "AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed_hdrs}, Signature={sig}"
    );
    (auth, amz_date, payload_hash)
  }
}

#[hio::test]
async fn s3_gateway_adversarial_auth_keys_concurrency_range416_and_abort_release() {
  let kv = MemKvStore::new();
  let obj = MemObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");

  let t1 = setup_tenant(&plane, "alpha", "alpha", b"alpha-secret-key").await;
  let t2 = setup_tenant(&plane, "beta", "beta", b"beta-secret-key").await;

  let stop = Shutdown::new();
  let cfg = S3GatewayCfg {
    base_domain: Some(String::from("s3.example.test")),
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
  let addr = bound.local_addr().expect("local addr");
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  let host = addr.to_string();
  let now_sec = i64::try_from(
    SystemTime::now()
      .duration_since(UNIX_EPOCH)
      .expect("time")
      .as_secs(),
  )
  .expect("i64 sec");

  // 1. Illegal SigV4 / Empty Signature / Expired Presigned / Skewed / Cross-tenant rejection.
  let (auth_ok, date_ok, ph_ok) = sign_sigv4_headers(&SigV4SignReq {
    method: "GET",
    host: &host,
    path: "/",
    raw_query: "",
    access_key: &t1.ak,
    secret: &t1.sk,
    region: "us-east-1",
    body: b"",
  })
  .expect("sign");

  // Empty Signature= in Authorization header.
  let empty_sig_hdr = format!(
    "{}, Signature=",
    auth_ok.rsplit_once(", Signature=").expect("split sig").0
  );
  let empty_sig_resp = send_raw_http(
    addr,
    format!(
      "GET / HTTP/1.1\r\nHost: {host}\r\nAuthorization: {empty_sig_hdr}\r\nx-amz-date: {date_ok}\r\nx-amz-content-sha256: {ph_ok}\r\nConnection: close\r\n\r\n"
    )
    .as_bytes(),
    false,
  )
  .await;
  assert_eq!(empty_sig_resp.status, 403);
  assert!(
    empty_sig_resp
      .body_str()
      .contains("<Code>SignatureDoesNotMatch</Code>")
  );

  // Empty Authorization header value.
  let empty_auth_resp = send_raw_http(
    addr,
    format!("GET / HTTP/1.1\r\nHost: {host}\r\nAuthorization: \r\nConnection: close\r\n\r\n")
      .as_bytes(),
    false,
  )
  .await;
  assert_eq!(empty_auth_resp.status, 400);
  assert!(
    empty_auth_resp
      .body_str()
      .contains("<Code>AuthorizationHeaderMalformed</Code>")
  );

  // Illegal Authorization scheme.
  let bearer_resp = send_raw_http(
    addr,
    format!("GET / HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer badtoken\r\nConnection: close\r\n\r\n")
      .as_bytes(),
    false,
  )
  .await;
  assert_eq!(bearer_resp.status, 400);
  assert!(
    bearer_resp
      .body_str()
      .contains("<Code>AuthorizationHeaderMalformed</Code>")
  );

  // Wrong service scope (ec2 instead of s3) + missing x-amz-date.
  let bad_scope = send_raw_http(
    addr,
    format!(
      "GET / HTTP/1.1\r\nHost: {host}\r\nAuthorization: AWS4-HMAC-SHA256 Credential={}/{}/us-east-1/ec2/aws4_request, SignedHeaders=host, Signature=deadbeef\r\nx-amz-date: {date_ok}\r\nConnection: close\r\n\r\n",
      t1.ak, &date_ok[..8]
    )
    .as_bytes(),
    false,
  )
  .await;
  assert_eq!(bad_scope.status, 400);
  assert!(
    bad_scope
      .body_str()
      .contains("<Code>AuthorizationHeaderMalformed</Code>")
  );

  let missing_date = send_raw_http(
    addr,
    format!(
      "GET / HTTP/1.1\r\nHost: {host}\r\nAuthorization: {auth_ok}\r\nConnection: close\r\n\r\n"
    )
    .as_bytes(),
    false,
  )
  .await;
  assert_eq!(missing_date.status, 400);
  assert!(
    missing_date
      .body_str()
      .contains("<Code>MissingSecurityHeader</Code>")
  );

  // Clock skew > 900s (valid signature at now - 3600s).
  let (skew_auth, skew_date, skew_ph) = sign_at_unix_sec(SignAtSpec {
    method: "GET",
    host: &host,
    path: "/",
    raw_query: "",
    ak: &t1.ak,
    sk: &t1.sk,
    body: b"",
    unix_sec: now_sec - 3600,
    presigned_expires: None,
  });
  let skew_resp = send_raw_http(
    addr,
    format!(
      "GET / HTTP/1.1\r\nHost: {host}\r\nAuthorization: {skew_auth}\r\nx-amz-date: {skew_date}\r\nx-amz-content-sha256: {skew_ph}\r\nConnection: close\r\n\r\n"
    )
    .as_bytes(),
    false,
  )
  .await;
  assert_eq!(skew_resp.status, 403);
  assert!(
    skew_resp
      .body_str()
      .contains("<Code>RequestTimeTooSkewed</Code>")
  );

  // Expired presigned URL (signed 120s ago with X-Amz-Expires=60).
  assert_eq!(
    send_signed(addr, &host, "PUT", "/b-sec", t1.creds(), b"")
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/b-sec/secret.bin",
      t1.creds(),
      b"confidential"
    )
    .await
    .status,
    200
  );
  let (exp_qs, ..) = sign_at_unix_sec(SignAtSpec {
    method: "GET",
    host: &host,
    path: "/b-sec/secret.bin",
    raw_query: "",
    ak: &t1.ak,
    sk: &t1.sk,
    body: b"",
    unix_sec: now_sec - 120,
    presigned_expires: Some(60),
  });
  let exp_resp = send_raw_http(
    addr,
    format!("GET /b-sec/secret.bin?{exp_qs} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
      .as_bytes(),
    false,
  )
  .await;
  assert_eq!(exp_resp.status, 403);
  assert!(exp_resp.body_str().contains("<Code>AccessDenied</Code>"));

  // Empty X-Amz-Signature= in presigned URL.
  let valid_presign = presign_sigv4_query(
    &SigV4SignReq {
      method: "GET",
      host: &host,
      path: "/b-sec/secret.bin",
      raw_query: "",
      access_key: &t1.ak,
      secret: &t1.sk,
      region: "us-east-1",
      body: b"",
    },
    300,
  )
  .expect("presign");
  let empty_presign_sig = format!(
    "{}&X-Amz-Signature=",
    valid_presign
      .rsplit_once("&X-Amz-Signature=")
      .expect("split presign")
      .0
  );
  let empty_presign_resp = send_raw_http(
    addr,
    format!(
      "GET /b-sec/secret.bin?{empty_presign_sig} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .as_bytes(),
    false,
  )
  .await;
  assert_eq!(empty_presign_resp.status, 403);
  assert!(
    empty_presign_resp
      .body_str()
      .contains("<Code>SignatureDoesNotMatch</Code>")
  );

  // Cross-tenant rejection across PUT/GET/DELETE/List/Multipart/Notification on Tenant 1's bucket.
  assert_eq!(
    send_signed(addr, &host, "PUT", "/b-sec/hijack.txt", t2.creds(), b"x")
      .await
      .status,
    404
  );
  assert_eq!(
    send_signed(addr, &host, "GET", "/b-sec/secret.bin", t2.creds(), b"")
      .await
      .status,
    404
  );
  assert_eq!(
    send_signed(addr, &host, "DELETE", "/b-sec/secret.bin", t2.creds(), b"")
      .await
      .status,
    404
  );
  assert_eq!(
    send_signed(addr, &host, "DELETE", "/b-sec", t2.creds(), b"")
      .await
      .status,
    404
  );
  assert_eq!(
    send_signed(addr, &host, "GET", "/b-sec?list-type=2", t2.creds(), b"")
      .await
      .status,
    404
  );
  assert_eq!(
    send_signed(addr, &host, "POST", "/b-sec/mp?uploads", t2.creds(), b"")
      .await
      .status,
    404
  );
  assert_eq!(
    send_signed(addr, &host, "GET", "/b-sec?notification", t2.creds(), b"")
      .await
      .status,
    404
  );

  // Non-empty bucket deletion blocked with 409 BucketNotEmpty, allowed after object deleted.
  let del_nonempty = send_signed(addr, &host, "DELETE", "/b-sec", t1.creds(), b"").await;
  assert_eq!(del_nonempty.status, 409);
  assert!(
    del_nonempty
      .body_str()
      .contains("<Code>BucketNotEmpty</Code>")
  );
  assert_eq!(
    send_signed(addr, &host, "GET", "/b-sec/secret.bin", t1.creds(), b"")
      .await
      .body,
    b"confidential"
  );
  assert_eq!(
    send_signed(addr, &host, "DELETE", "/b-sec/secret.bin", t1.creds(), b"")
      .await
      .status,
    204
  );
  assert_eq!(
    send_signed(addr, &host, "DELETE", "/b-sec", t1.creds(), b"")
      .await
      .status,
    204
  );

  // 2. URL-escaped + consecutive-slash object keys in BOTH path-style and virtual-hosted-style.
  assert_eq!(
    send_signed(addr, &host, "PUT", "/keys-bkt", t1.creds(), b"")
      .await
      .status,
    200
  );
  let vhost = format!("keys-bkt.s3.example.test:{}", addr.port());

  // Path-style PUT with consecutive slashes + %20 + %2B + %252F + UTF-8 %E4%B8%AD%E6%96%87, read back via both styles.
  let path_escaped_target = "/keys-bkt/a//b/space%20plus%2Bpct%252F%E4%B8%AD%E6%96%87.txt";
  let vhost_escaped_target = "/a//b/space%20plus%2Bpct%252F%E4%B8%AD%E6%96%87.txt";
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      path_escaped_target,
      t1.creds(),
      b"path-double-slash"
    )
    .await
    .status,
    200
  );
  let got_p = send_signed(addr, &host, "GET", path_escaped_target, t1.creds(), b"").await;
  assert_eq!(got_p.status, 200);
  assert_eq!(got_p.body, b"path-double-slash");
  let got_vh = send_signed(addr, &vhost, "GET", vhost_escaped_target, t1.creds(), b"").await;
  assert_eq!(got_vh.status, 200);
  assert_eq!(got_vh.body, b"path-double-slash");

  // Leading double slash in object key (`//lead//double.txt` in vhost == `/keys-bkt//lead//double.txt` in path-style).
  assert_eq!(
    send_signed(
      addr,
      &vhost,
      "PUT",
      "//lead//double%20k.txt",
      t1.creds(),
      b"leading-slash-key"
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      "/keys-bkt//lead//double%20k.txt",
      t1.creds(),
      b""
    )
    .await
    .body,
    b"leading-slash-key"
  );
  assert_eq!(
    send_signed(
      addr,
      &vhost,
      "GET",
      "//lead//double%20k.txt",
      t1.creds(),
      b""
    )
    .await
    .body,
    b"leading-slash-key"
  );

  // Path-style leading double slash before bucket (`//keys-bkt/foo`) is rejected cleanly (400 InvalidBucketName).
  assert_eq!(
    send_signed(addr, &host, "GET", "//keys-bkt/foo", t1.creds(), b"")
      .await
      .status,
    400
  );

  let listed_keys = send_signed(addr, &host, "GET", "/keys-bkt?list-type=2", t1.creds(), b"").await;
  assert_eq!(listed_keys.status, 200);
  assert!(
    listed_keys
      .body_str()
      .contains("<Key>a//b/space plus+pct%2F中文.txt</Key>"),
    "{}",
    listed_keys.body_str()
  );
  assert!(
    listed_keys
      .body_str()
      .contains("<Key>/lead//double k.txt</Key>"),
    "{}",
    listed_keys.body_str()
  );

  // 3. Concurrent If-None-Match: * and If-Match race (inline <=16KiB AND out-of-line >16KiB).
  assert_eq!(
    send_signed(addr, &host, "PUT", "/race-bkt", t1.creds(), b"")
      .await
      .status,
    200
  );
  let race_res = plane
    .resource_by_name(t1.tenant_id, "default", EngineId::S3.get(), "race-bkt")
    .await
    .unwrap()
    .unwrap();
  let race_prefix = format!(
    "tenant/{}/bucket/{}/",
    t1.tenant_id.get(),
    race_res.resource_id
  );

  // 3a. Concurrent If-None-Match: * on inline key.
  {
    let (ak, sk, h) = (t1.ak.clone(), t1.sk.clone(), host.clone());
    let f1 = spawn_local(async move {
      send_req(SignedHttpReq {
        addr,
        host: &h,
        method: "PUT",
        target: "/race-bkt/inm-inline.bin",
        ak: &ak,
        sk: &sk,
        extra_headers: &[("If-None-Match", "*")],
        body: b"winner-1",
      })
      .await
      .status
    });
    let (ak2, sk2, h2) = (t1.ak.clone(), t1.sk.clone(), host.clone());
    let f2 = spawn_local(async move {
      send_req(SignedHttpReq {
        addr,
        host: &h2,
        method: "PUT",
        target: "/race-bkt/inm-inline.bin",
        ak: &ak2,
        sk: &sk2,
        extra_headers: &[("If-None-Match", "*")],
        body: b"winner-2",
      })
      .await
      .status
    });
    let mut statuses = [f1.await.unwrap(), f2.await.unwrap()];
    statuses.sort_unstable();
    assert_eq!(
      statuses,
      [200, 412],
      "concurrent If-None-Match inline race must have 1 winner & 1 412"
    );
  }

  // 3b. Concurrent If-None-Match: * on >16KiB object -> exactly 1 winner, 1 412, and zero leaked blobs!
  let big_a = vec![0xAAu8; 24 * 1024];
  let big_b = vec![0xBBu8; 24 * 1024];
  {
    let (ak, sk, h, ba) = (t1.ak.clone(), t1.sk.clone(), host.clone(), big_a.clone());
    let f1 = spawn_local(async move {
      send_req(SignedHttpReq {
        addr,
        host: &h,
        method: "PUT",
        target: "/race-bkt/inm-large.bin",
        ak: &ak,
        sk: &sk,
        extra_headers: &[("If-None-Match", "*")],
        body: &ba,
      })
      .await
      .status
    });
    let (ak2, sk2, h2, bb) = (t1.ak.clone(), t1.sk.clone(), host.clone(), big_b.clone());
    let f2 = spawn_local(async move {
      send_req(SignedHttpReq {
        addr,
        host: &h2,
        method: "PUT",
        target: "/race-bkt/inm-large.bin",
        ak: &ak2,
        sk: &sk2,
        extra_headers: &[("If-None-Match", "*")],
        body: &bb,
      })
      .await
      .status
    });
    let mut statuses = [f1.await.unwrap(), f2.await.unwrap()];
    statuses.sort_unstable();
    assert_eq!(
      statuses,
      [200, 412],
      "concurrent If-None-Match large race must have 1 winner & 1 412"
    );
  }
  assert_eq!(
    obj
      .list_page(&ListPageReq::prefix(&race_prefix, 100))
      .await
      .unwrap()
      .item_li
      .len(),
    1
  );

  // 3c. Concurrent If-Match: <etag> race on existing >16KiB object -> 1 winner, 1 412, 1 live blob!
  let etag_large = send_signed(
    addr,
    &host,
    "HEAD",
    "/race-bkt/inm-large.bin",
    t1.creds(),
    b"",
  )
  .await
  .header("etag")
  .unwrap()
  .to_owned();
  let big_c = vec![0xCCu8; 28 * 1024];
  let big_d = vec![0xDDu8; 28 * 1024];
  {
    let (ak, sk, h, et, bc) = (
      t1.ak.clone(),
      t1.sk.clone(),
      host.clone(),
      etag_large.clone(),
      big_c.clone(),
    );
    let f1 = spawn_local(async move {
      send_req(SignedHttpReq {
        addr,
        host: &h,
        method: "PUT",
        target: "/race-bkt/inm-large.bin",
        ak: &ak,
        sk: &sk,
        extra_headers: &[("If-Match", &et)],
        body: &bc,
      })
      .await
      .status
    });
    let (ak2, sk2, h2, et2, bd) = (
      t1.ak.clone(),
      t1.sk.clone(),
      host.clone(),
      etag_large.clone(),
      big_d.clone(),
    );
    let f2 = spawn_local(async move {
      send_req(SignedHttpReq {
        addr,
        host: &h2,
        method: "PUT",
        target: "/race-bkt/inm-large.bin",
        ak: &ak2,
        sk: &sk2,
        extra_headers: &[("If-Match", &et2)],
        body: &bd,
      })
      .await
      .status
    });
    let mut statuses = [f1.await.unwrap(), f2.await.unwrap()];
    statuses.sort_unstable();
    assert_eq!(
      statuses,
      [200, 412],
      "concurrent If-Match large race must have 1 winner & 1 412"
    );
  }
  assert_eq!(
    obj
      .list_page(&ListPageReq::prefix(&race_prefix, 100))
      .await
      .unwrap()
      .item_li
      .len(),
    1
  );
  let cur_large = send_signed(
    addr,
    &host,
    "GET",
    "/race-bkt/inm-large.bin",
    t1.creds(),
    b"",
  )
  .await;
  assert_eq!(cur_large.status, 200);
  assert!(cur_large.body == big_c || cur_large.body == big_d);

  // 4. Out-of-bounds Range 416 cases (0-byte object, start==len, start>end, -0, malformed).
  assert_eq!(
    send_signed(addr, &host, "PUT", "/race-bkt/empty.bin", t1.creds(), b"")
      .await
      .status,
    200
  );
  let r_empty = send_signed_hdrs(
    addr,
    &host,
    "GET",
    "/race-bkt/empty.bin",
    t1.creds(),
    &[("Range", "bytes=0-0")],
  )
  .await;
  assert_eq!(r_empty.status, 416);
  assert_eq!(r_empty.header("content-range"), Some("bytes */0"));

  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/race-bkt/small.bin",
      t1.creds(),
      b"0123456789"
    )
    .await
    .status,
    200
  );
  for bad_range in ["bytes=10-", "bytes=8-3", "bytes=-0", "bytes=abc-def"] {
    let r = send_signed_hdrs(
      addr,
      &host,
      "GET",
      "/race-bkt/small.bin",
      t1.creds(),
      &[("Range", bad_range)],
    )
    .await;
    assert_eq!(r.status, 416, "range {bad_range} must return 416");
    assert_eq!(r.header("content-range"), Some("bytes */10"));
  }
  let r_big_oob = send_signed_hdrs(
    addr,
    &host,
    "GET",
    "/race-bkt/inm-large.bin",
    t1.creds(),
    &[("Range", "bytes=28672-")],
  )
  .await;
  assert_eq!(r_big_oob.status, 416);
  assert_eq!(r_big_oob.header("content-range"), Some("bytes */28672"));

  // 5. Multipart Abort releases BOTH ObjStore part blobs and KV upload/part metadata!
  let blobs_before = obj
    .list_page(&ListPageReq::prefix(&race_prefix, 100))
    .await
    .unwrap()
    .item_li
    .len();
  let init_mp = send_signed(
    addr,
    &host,
    "POST",
    "/race-bkt/abort-release.bin?uploads",
    t1.creds(),
    b"",
  )
  .await;
  assert_eq!(init_mp.status, 200);
  let uid_s = init_mp.body_str().find("<UploadId>").unwrap() + "<UploadId>".len();
  let uid_e = init_mp.body_str()[uid_s..].find("</UploadId>").unwrap() + uid_s;
  let abort_uid = init_mp.body_str()[uid_s..uid_e].to_owned();

  let part_20k = vec![0x77u8; 20 * 1024];
  let up1 = send_signed(
    addr,
    &host,
    "PUT",
    &format!("/race-bkt/abort-release.bin?partNumber=1&uploadId={abort_uid}"),
    t1.creds(),
    &part_20k,
  )
  .await;
  assert_eq!(up1.status, 200);
  let up2 = send_signed(
    addr,
    &host,
    "PUT",
    &format!("/race-bkt/abort-release.bin?partNumber=2&uploadId={abort_uid}"),
    t1.creds(),
    &part_20k,
  )
  .await;
  assert_eq!(up2.status, 200);
  let blobs_during = obj
    .list_page(&ListPageReq::prefix(&race_prefix, 100))
    .await
    .unwrap()
    .item_li
    .len();
  assert_eq!(
    blobs_during,
    blobs_before + 2,
    "2 >16KiB parts must be stored in ObjStore before abort"
  );

  assert_eq!(
    send_signed(
      addr,
      &host,
      "DELETE",
      &format!("/race-bkt/abort-release.bin?uploadId={abort_uid}"),
      t1.creds(),
      b""
    )
    .await
    .status,
    204
  );
  let blobs_after = obj
    .list_page(&ListPageReq::prefix(&race_prefix, 100))
    .await
    .unwrap()
    .item_li
    .len();
  assert_eq!(
    blobs_after, blobs_before,
    "abort must delete all part blobs from ObjStore"
  );

  assert!(
    kv.get(&mp_upload_key(race_res.resource_id, &abort_uid), None, None)
      .await
      .unwrap()
      .is_none()
  );
  let (ps, pe) = mp_part_range(race_res.resource_id, &abort_uid);
  assert!(
    kv.scan(&KeyRange::forward(ps, pe, 16), None, None)
      .await
      .unwrap()
      .is_empty()
  );

  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      &format!("/race-bkt/abort-release.bin?uploadId={abort_uid}"),
      t1.creds(),
      b""
    )
    .await
    .status,
    404
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      &format!("/race-bkt/abort-release.bin?partNumber=3&uploadId={abort_uid}"),
      t1.creds(),
      b"late"
    )
    .await
    .status,
    404
  );

  stop.trigger();
  let _ = srv.await;
}
