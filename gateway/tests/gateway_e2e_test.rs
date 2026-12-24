//! End-to-end integration tests for `anydb_s3_gateway` over `hio::srv`, `MemKvStore`, and `MemObjStore`.

use core::{
  pin::pin,
  str::from_utf8,
  task::{Context, Poll, Waker},
  time::Duration,
};
use std::net::SocketAddr;

use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_obj_s3::{ObjectCurrentRecord, Placement, key::object_current_key};
use anydb_rel_sys::{OUTBOX_SCHEMA, OutboxEntry};
use anydb_s3_gateway::{
  CAP_S3_READ, S3GatewayCfg, SigV4SignReq, bind_s3_gateway, presign_sigv4_query,
  provision_s3_credential, sign_sigv4_headers, uri_encode,
};
use anydb_spi_kv::{KeyRange, KvStore};
use anydb_spi_obj::{ListPageReq, ObjStore};
use anydb_spi_rel::{RelRow, SpiRowCodec};
use anydb_spi_tenant::{AuthSession, CapMask, TriggerCtx, sys_table_id};
use anydb_spi_type::{EngineId, EngineMask, PrincipalId, RowCodec, RowScratch, TenantId};
use anydb_tenant::TenantPlane;
use hio::{buf::LocalBuf, current_net_core, spawn_local, tcp::TcpStream, time::sleep};
use hio_trait::{AsyncReadRent, AsyncWriteRent};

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
        return HttpResp { status, headers, body: Vec::new() };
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
            return HttpResp { status, headers, body: decoded };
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
      return HttpResp { status, headers, body: raw[body_start..].to_vec() };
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
  let (path, raw_query) = req_spec.target.split_once('?').unwrap_or((req_spec.target, ""));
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
  TenantSetup { tenant_id: tid, admin_session: owner_session, ak, sk: secret.to_vec() }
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
  let bound1 = bind_s3_gateway("127.0.0.1:0".parse().expect("addr"), kv.clone(), obj.clone(), cfg.clone(), stop1.clone())
    .expect("bind gateway 1");
  let addr1 = bound1.local_addr().expect("local addr 1");
  let srv1 = spawn_local(async move {
    let _ = bound1.serve().await;
  });
  let host1 = addr1.to_string();

  // 1. Auth rejections: anonymous, wrong secret, unknown AK, tampered x-amz-content-sha256.
  let anon = send_raw_http(addr1, format!("GET / HTTP/1.1\r\nHost: {host1}\r\nConnection: close\r\n\r\n").as_bytes(), false).await;
  assert_eq!(anon.status, 403);
  assert!(anon.body_str().contains("<Code>AccessDenied</Code>"));

  let bad_sig = send_signed(addr1, &host1, "GET", "/", (&t1.ak, b"wrong"), b"").await;
  assert_eq!(bad_sig.status, 403);
  assert!(bad_sig.body_str().contains("<Code>SignatureDoesNotMatch</Code>"));

  let bad_ak = send_signed(addr1, &host1, "GET", "/", ("AK00000000000000000000000000000000", b"x"), b"").await;
  assert_eq!(bad_ak.status, 403);
  assert!(bad_ak.body_str().contains("<Code>InvalidAccessKeyId</Code>"));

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
  assert!(tamper.body_str().contains("<Code>XAmzContentSHA256Mismatch</Code>"));

  // 2. Bucket CRUD & cross-tenant isolation for identical bucket names.
  assert_eq!(send_signed(addr1, &host1, "PUT", "/shared", t1.creds(), b"").await.status, 200);
  let dup = send_signed(addr1, &host1, "PUT", "/shared", t1.creds(), b"").await;
  assert_eq!(dup.status, 409);
  assert!(dup.body_str().contains("<Code>BucketAlreadyOwnedByYou</Code>"));
  assert_eq!(send_signed(addr1, &host1, "PUT", "/shared", t2.creds(), b"").await.status, 200);
  assert_eq!(send_signed(addr1, &host1, "PUT", "/Bad_Bucket", t1.creds(), b"").await.status, 400);

  assert_eq!(send_signed(addr1, &host1, "PUT", "/shared/secret.txt", t1.creds(), b"tenant1-secret").await.status, 200);
  assert_eq!(send_signed(addr1, &host1, "PUT", "/shared/secret.txt", t2.creds(), b"tenant2-secret").await.status, 200);
  assert_eq!(send_signed(addr1, &host1, "GET", "/shared/secret.txt", t1.creds(), b"").await.body, b"tenant1-secret");
  assert_eq!(send_signed(addr1, &host1, "GET", "/shared/secret.txt", t2.creds(), b"").await.body, b"tenant2-secret");

  assert_eq!(send_signed(addr1, &host1, "PUT", "/t1-only", t1.creds(), b"").await.status, 200);
  assert_eq!(send_signed(addr1, &host1, "PUT", "/t1-only/doc.txt", t1.creds(), b"only-t1").await.status, 200);
  assert_eq!(send_signed(addr1, &host1, "HEAD", "/t1-only", t2.creds(), b"").await.status, 404);
  assert_eq!(
    send_signed_hdrs(addr1, &host1, "PUT", "/shared/stolen.txt", t2.creds(), &[("x-amz-copy-source", "/t1-only/doc.txt")]).await.status,
    404
  );

  let lb2 = send_signed(addr1, &host1, "GET", "/", t2.creds(), b"").await;
  assert_eq!(lb2.status, 200);
  assert!(lb2.body_str().contains("<Name>shared</Name>"));
  assert!(!lb2.body_str().contains("t1-only"));

  // RBAC: ro-user denied before grant, read allowed after grant, write denied.
  assert_eq!(send_signed(addr1, &host1, "GET", "/t1-only/doc.txt", ro_creds, b"").await.status, 403);
  let t1_res = plane.resource_by_name(t1.tenant_id, "default", EngineId::S3.get(), "t1-only").await.unwrap().unwrap();
  plane.create_grant(&t1.admin_session, t1_res.resource_id, ro_p.principal_id, CapMask::from_raw(CAP_S3_READ)).await.unwrap();
  assert_eq!(send_signed(addr1, &host1, "GET", "/t1-only/doc.txt", ro_creds, b"").await.body, b"only-t1");
  assert_eq!(send_signed(addr1, &host1, "PUT", "/t1-only/w.txt", ro_creds, b"no").await.status, 403);

  // 3. Virtual-hosted-style + percent-encoded key + Presigned URL.
  let vhost = format!("shared.s3.example.test:{}", addr1.port());
  assert_eq!(send_signed(addr1, &vhost, "PUT", "/folder/hello%20world%2B1.txt", t1.creds(), b"vhost-data").await.status, 200);
  assert_eq!(send_signed(addr1, &host1, "GET", "/shared/folder/hello%20world%2B1.txt", t1.creds(), b"").await.body, b"vhost-data");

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
    format!("GET /shared/secret.txt?{presign_qs} HTTP/1.1\r\nHost: {host1}\r\nConnection: close\r\n\r\n").as_bytes(),
    false,
  )
  .await;
  assert_eq!(presign_resp.status, 200);
  assert_eq!(presign_resp.body, b"tenant1-secret");

  // 4. Inline (<= 16 KiB) vs ObjStore (> 16 KiB & > 4 MiB streaming) + Range + Conditional + CopyObject.
  let exact_16k = vec![0x41u8; 16 * 1024];
  assert_eq!(send_signed(addr1, &host1, "PUT", "/shared/exact16k.bin", t1.creds(), &exact_16k).await.status, 200);
  let shared_res = plane.resource_by_name(t1.tenant_id, "default", EngineId::S3.get(), "shared").await.unwrap().unwrap();
  let inline_raw = kv.get(&object_current_key(shared_res.resource_id, "exact16k.bin"), None, None).await.unwrap().unwrap();
  let inline_rec: ObjectCurrentRecord = icode::decode(&inline_raw).expect("decode");
  assert_eq!(inline_rec.placement, Placement::Inline);
  assert!(obj.list_page(&ListPageReq::prefix("", 100)).await.unwrap().item_li.is_empty());

  assert_eq!(send_req(SignedHttpReq { addr: addr1, host: &host1, method: "PUT", target: "/shared/exact16k.bin", ak: &t1.ak, sk: &t1.sk, extra_headers: &[("If-None-Match", "*")], body: b"x" }).await.status, 412);
  let etag_16k = send_signed(addr1, &host1, "HEAD", "/shared/exact16k.bin", t1.creds(), b"").await.header("etag").unwrap().to_owned();
  assert_eq!(send_signed_hdrs(addr1, &host1, "GET", "/shared/exact16k.bin", t1.creds(), &[("If-None-Match", &etag_16k)]).await.status, 304);
  assert_eq!(send_req(SignedHttpReq { addr: addr1, host: &host1, method: "PUT", target: "/shared/exact16k.bin", ak: &t1.ak, sk: &t1.sk, extra_headers: &[("If-Match", "\"deadbeef\"")], body: b"x" }).await.status, 412);

  let large_64k: Vec<u8> = (0..65_536).map(|i| (i % 251) as u8).collect();
  assert_eq!(send_signed(addr1, &host1, "PUT", "/shared/large.bin", t1.creds(), &large_64k).await.status, 200);
  let obj_page = obj.list_page(&ListPageReq::prefix(&format!("tenant/{}/bucket/{}/", t1.tenant_id.get(), shared_res.resource_id), 10)).await.unwrap();
  assert_eq!(obj_page.item_li.len(), 1);

  let range_resp = send_signed_hdrs(addr1, &host1, "GET", "/shared/large.bin", t1.creds(), &[("Range", "bytes=100-199")]).await;
  assert_eq!(range_resp.status, 206);
  assert_eq!(range_resp.body, &large_64k[100..200]);
  assert_eq!(range_resp.header("content-range"), Some("bytes 100-199/65536"));
  assert_eq!(send_signed_hdrs(addr1, &host1, "GET", "/shared/large.bin", t1.creds(), &[("Range", "bytes=999999-1000000")]).await.status, 416);

  // Streaming > 4 MiB object roundtrip.
  let big_5m: Vec<u8> = (0..(5 * 1024 * 1024 + 17)).map(|i| (i % 239) as u8).collect();
  assert_eq!(send_signed(addr1, &host1, "PUT", "/shared/big5m.bin", t1.creds(), &big_5m).await.status, 200);
  let big_get = send_signed(addr1, &host1, "GET", "/shared/big5m.bin", t1.creds(), b"").await;
  assert_eq!(big_get.status, 200);
  assert_eq!(big_get.body, big_5m);
  assert_eq!(send_signed(addr1, &host1, "DELETE", "/shared/big5m.bin", t1.creds(), b"").await.status, 204);

  // Zero-copy CopyObject shares ObjStore blob; deleting original keeps copy readable!
  assert_eq!(send_signed_hdrs(addr1, &host1, "PUT", "/shared/large-copy.bin", t1.creds(), &[("x-amz-copy-source", "/shared/large.bin")]).await.status, 200);
  assert_eq!(obj.list_page(&ListPageReq::prefix("", 100)).await.unwrap().item_li.len(), 1);
  assert_eq!(send_signed(addr1, &host1, "DELETE", "/shared/large.bin", t1.creds(), b"").await.status, 204);
  assert_eq!(send_signed(addr1, &host1, "GET", "/shared/large-copy.bin", t1.creds(), b"").await.body, large_64k);

  // 5. Bucket Notification Configuration & Transactional Event Staging.
  let notify_xml = br#"<NotificationConfiguration><CloudFunctionConfiguration><Id>n1</Id><Filter><S3Key><FilterRule><Name>prefix</Name><Value>events/</Value></FilterRule></S3Key></Filter><Event>s3:ObjectCreated:*</Event><Event>s3:ObjectRemoved:Delete</Event><CloudFunction>/ops/handle</CloudFunction></CloudFunctionConfiguration></NotificationConfiguration>"#;
  assert_eq!(send_signed(addr1, &host1, "PUT", "/shared?notification", t1.creds(), notify_xml).await.status, 200);
  let get_notif = send_signed(addr1, &host1, "GET", "/shared?notification", t1.creds(), b"").await;
  assert_eq!(get_notif.status, 200);
  assert!(get_notif.body_str().contains("/ops/handle"));

  assert_eq!(send_signed(addr1, &host1, "PUT", "/shared/events/item.json", t1.creds(), b"{}").await.status, 200);
  assert_eq!(send_signed(addr1, &host1, "DELETE", "/shared/events/item.json", t1.creds(), b"").await.status, 204);
  let outbox_ev = decode_outbox_entries(&kv, t1.tenant_id);
  assert!(outbox_ev.iter().any(|(p, k)| p == "s3/shared/events/item.json" && k == "put"));
  assert!(outbox_ev.iter().any(|(p, k)| p == "s3/shared/events/item.json" && k == "delete"));

  // 6. ListObjectsV2 with prefix, delimiter, CommonPrefixes, and continuation-token.
  for key in ["logs/2025/a.log", "logs/2025/b.log", "logs/2026/c.log", "logs/root.log"] {
    assert_eq!(send_signed(addr1, &host1, "PUT", &format!("/shared/{key}"), t1.creds(), b"x").await.status, 200);
  }
  let lv2_p1 = send_signed(addr1, &host1, "GET", "/shared?list-type=2&prefix=logs%2F&delimiter=%2F&max-keys=2", t1.creds(), b"").await;
  assert_eq!(lv2_p1.status, 200);
  assert!(lv2_p1.body_str().contains("<Prefix>logs/2025/</Prefix>"));
  assert!(lv2_p1.body_str().contains("<Prefix>logs/2026/</Prefix>"));
  assert!(lv2_p1.body_str().contains("<IsTruncated>true</IsTruncated>"));
  let tok_s = lv2_p1.body_str().find("<NextContinuationToken>").unwrap() + "<NextContinuationToken>".len();
  let tok_e = lv2_p1.body_str()[tok_s..].find("</NextContinuationToken>").unwrap() + tok_s;
  let tok = &lv2_p1.body_str()[tok_s..tok_e];
  let lv2_p2 = send_signed(
    addr1,
    &host1,
    "GET",
    &format!("/shared?list-type=2&prefix=logs%2F&delimiter=%2F&max-keys=2&continuation-token={}", uri_encode(tok, true)),
    t1.creds(),
    b"",
  )
  .await;
  assert_eq!(lv2_p2.status, 200);
  assert!(lv2_p2.body_str().contains("<Key>logs/root.log</Key>"));
  assert!(lv2_p2.body_str().contains("<IsTruncated>false</IsTruncated>"));

  // 7. Multipart Upload + Complete + Abort + DeleteObjects + DeleteBucket BucketNotEmpty.
  let init_mp = send_signed(addr1, &host1, "POST", "/shared/events/mp.bin?uploads", t1.creds(), b"").await;
  assert_eq!(init_mp.status, 200);
  let uid_s = init_mp.body_str().find("<UploadId>").unwrap() + "<UploadId>".len();
  let uid_e = init_mp.body_str()[uid_s..].find("</UploadId>").unwrap() + uid_s;
  let upload_id = &init_mp.body_str()[uid_s..uid_e];

  let p1_data = vec![0x55u8; 20 * 1024];
  let p2_data = vec![0x66u8; 10 * 1024];
  let up1 = send_signed(addr1, &host1, "PUT", &format!("/shared/events/mp.bin?partNumber=1&uploadId={upload_id}"), t1.creds(), &p1_data).await;
  assert_eq!(up1.status, 200);
  let et1 = up1.header("etag").unwrap().trim_matches('"').to_owned();
  let up2 = send_signed(addr1, &host1, "PUT", &format!("/shared/events/mp.bin?partNumber=2&uploadId={upload_id}"), t1.creds(), &p2_data).await;
  assert_eq!(up2.status, 200);
  let et2 = up2.header("etag").unwrap().trim_matches('"').to_owned();

  let list_parts = send_signed(addr1, &host1, "GET", &format!("/shared/events/mp.bin?uploadId={upload_id}"), t1.creds(), b"").await;
  assert_eq!(list_parts.status, 200);
  assert!(list_parts.body_str().contains("<PartNumber>1</PartNumber>"));
  assert!(list_parts.body_str().contains("<PartNumber>2</PartNumber>"));

  let comp_xml = format!("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{et1}</ETag></Part><Part><PartNumber>2</PartNumber><ETag>{et2}</ETag></Part></CompleteMultipartUpload>");
  assert_eq!(send_signed(addr1, &host1, "POST", &format!("/shared/events/mp.bin?uploadId={upload_id}"), t1.creds(), comp_xml.as_bytes()).await.status, 200);
  let mp_outbox = decode_outbox_entries(&kv, t1.tenant_id);
  assert!(mp_outbox.iter().any(|(p, k)| p == "s3/shared/events/mp.bin" && k == "complete_multipart"));

  // AbortMultipartUpload cleans up upload and parts.
  let abort_init = send_signed(addr1, &host1, "POST", "/shared/aborted.bin?uploads", t1.creds(), b"").await;
  let ab_s = abort_init.body_str().find("<UploadId>").unwrap() + "<UploadId>".len();
  let ab_e = abort_init.body_str()[ab_s..].find("</UploadId>").unwrap() + ab_s;
  let abort_id = &abort_init.body_str()[ab_s..ab_e];
  assert_eq!(send_signed(addr1, &host1, "PUT", &format!("/shared/aborted.bin?partNumber=1&uploadId={abort_id}"), t1.creds(), &p1_data).await.status, 200);
  assert_eq!(send_signed(addr1, &host1, "DELETE", &format!("/shared/aborted.bin?uploadId={abort_id}"), t1.creds(), b"").await.status, 204);
  assert_eq!(send_signed(addr1, &host1, "GET", &format!("/shared/aborted.bin?uploadId={abort_id}"), t1.creds(), b"").await.status, 404);

  let del_nonempty = send_signed(addr1, &host1, "DELETE", "/shared", t1.creds(), b"").await;
  assert_eq!(del_nonempty.status, 409);
  assert!(del_nonempty.body_str().contains("<Code>BucketNotEmpty</Code>"));

  assert_eq!(send_signed(addr1, &host1, "POST", "/t1-only?delete", t1.creds(), b"<Delete><Object><Key>doc.txt</Key></Object></Delete>").await.status, 200);
  assert_eq!(send_signed(addr1, &host1, "DELETE", "/t1-only", t1.creds(), b"").await.status, 204);

  // 8. Restart gateway over preserved KV + ObjStore and verify durability!
  stop1.trigger();
  let _ = srv1.await;
  sleep(Duration::from_millis(20)).await;

  let stop2 = Shutdown::new();
  let bound2 = bind_s3_gateway("127.0.0.1:0".parse().expect("addr2"), kv.clone(), obj.clone(), cfg, stop2.clone()).expect("bind gateway 2");
  let addr2 = bound2.local_addr().expect("local addr 2");
  let srv2 = spawn_local(async move {
    let _ = bound2.serve().await;
  });
  let host2 = addr2.to_string();

  let mp_get = send_signed(addr2, &host2, "GET", "/shared/events/mp.bin", t1.creds(), b"").await;
  assert_eq!(mp_get.status, 200);
  assert_eq!(mp_get.body.len(), 30 * 1024);
  assert_eq!(&mp_get.body[..20 * 1024], p1_data.as_slice());
  assert_eq!(&mp_get.body[20 * 1024..], p2_data.as_slice());
  assert_eq!(send_signed(addr2, &host2, "GET", "/shared/secret.txt", t2.creds(), b"").await.body, b"tenant2-secret");

  // Disabling S3 engine on Tenant 2 immediately blocks requests.
  plane.mutate_tenant(TenantId::ROOT, t2.tenant_id, |m| {
    m.engine_mask &= !EngineMask::one(EngineId::S3).expect("s3").raw();
  }).await.unwrap();
  let t2_blocked = send_signed(addr2, &host2, "GET", "/shared/secret.txt", t2.creds(), b"").await;
  assert_eq!(t2_blocked.status, 403);
  assert!(t2_blocked.body_str().contains("<Code>AccessDenied</Code>"));

  stop2.trigger();
  let _ = srv2.await;
}
