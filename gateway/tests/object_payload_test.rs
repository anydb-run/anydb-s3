//! End-to-end test verifying JSON escaping of S3 bucket notification outbox payloads.

use core::{
  pin::pin,
  str::from_utf8,
  task::{Context, Poll, Waker},
};
use std::net::SocketAddr;

use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_rel_sys::OutboxEntry;
use anydb_s3_gateway::{
  S3GatewayCfg, SigV4SignReq, bind_s3_gateway, provision_s3_credential, sign_sigv4_headers,
};
use anydb_spi_kv::{KeyRange, KvStore};
use anydb_spi_rel::{RelRow, SpiRowCodec};
use anydb_spi_tenant::{AuthSession, CapMask, TriggerCtx, sys_table_id};
use anydb_spi_type::{EngineId, EngineMask, PrincipalId, RowCodec, RowScratch, TenantId};
use anydb_tenant::TenantPlane;
use hio::{buf::LocalBuf, current_net_core, spawn_local, tcp::TcpStream};
use hio_trait::{AsyncReadRent, AsyncWriteRent};

async fn send_signed(
  addr: SocketAddr,
  host: &str,
  method: &str,
  target: &str,
  ak: &str,
  sk: &[u8],
  body: &[u8],
) -> (u16, Option<String>) {
  let (path, raw_query) = target.split_once('?').unwrap_or((target, ""));
  let (auth, amz_date, payload_hash) = sign_sigv4_headers(&SigV4SignReq {
    method,
    host,
    path,
    raw_query,
    access_key: ak,
    secret: sk,
    region: "us-east-1",
    body,
  })
  .expect("sign sigv4");
  let head = format!(
    "{method} {target} HTTP/1.1\r\nHost: {host}\r\nAuthorization: {auth}\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: {payload_hash}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
    body.len()
  );
  let mut wire = head.into_bytes();
  wire.extend_from_slice(body);

  let mut stream = TcpStream::connect(current_net_core(), addr)
    .await
    .expect("tcp connect");
  let mut off = 0usize;
  while off < wire.len() {
    let chunk = LocalBuf::from_vec(wire[off..].to_vec());
    let (res, _) = stream.write(chunk).await;
    let n = res.expect("tcp write");
    assert!(n > 0);
    off += n;
  }
  let mut raw = Vec::new();
  loop {
    let (res, buf) = stream.read(vec![0u8; 4096]).await;
    let n = res.expect("tcp read");
    if n == 0 {
      break;
    }
    raw.extend_from_slice(&buf[..n]);
  }
  let _ = stream.close().await;
  let head_end = raw
    .windows(4)
    .position(|w| w == b"\r\n\r\n")
    .expect("http head");
  let head_str = from_utf8(&raw[..head_end]).expect("utf8");
  let mut lines = head_str.split("\r\n");
  let status = lines
    .next()
    .expect("status")
    .split_whitespace()
    .nth(1)
    .expect("code")
    .parse::<u16>()
    .expect("u16");
  let etag = lines.find_map(|line| {
    let (k, v) = line.split_once(':')?;
    k.trim()
      .eq_ignore_ascii_case("etag")
      .then(|| v.trim().trim_matches('"').to_owned())
  });
  (status, etag)
}

#[hio::test]
async fn event_payload_escapes_json_special_chars_end_to_end() {
  let kv = MemKvStore::new();
  let obj = MemObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");

  let meta = plane
    .create_tenant(TenantId::ROOT, TenantId::ROOT, "acme", Some("acme"))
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
  let principal = plane
    .create_principal(&admin, "owner", CapMask::ALL)
    .await
    .expect("create principal");
  let secret = b"secret-key";
  let (ak, _) = provision_s3_credential(&plane, &admin, principal.principal_id, secret)
    .await
    .expect("provision cred");

  let stop = Shutdown::new();
  let bound = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr"),
    kv.clone(),
    obj,
    S3GatewayCfg::default(),
    stop.clone(),
  )
  .expect("bind");
  let addr = bound.local_addr().expect("local addr");
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  let host = addr.to_string();

  assert_eq!(
    send_signed(addr, &host, "PUT", "/bkt", &ak, secret, b"")
      .await
      .0,
    200
  );
  let notify_xml = br#"<NotificationConfiguration><CloudFunctionConfiguration><Id>n1</Id><Event>s3:ObjectCreated:*</Event><CloudFunction>/ops/handle</CloudFunction></CloudFunctionConfiguration></NotificationConfiguration>"#;
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/bkt?notification",
      &ak,
      secret,
      notify_xml
    )
    .await
    .0,
    200
  );
  let (put_status, put_etag) = send_signed(
    addr,
    &host,
    "PUT",
    "/bkt/dir%2Fa%22b%5Cc%0Ad.txt",
    &ak,
    secret,
    b"hello",
  )
  .await;
  assert_eq!(put_status, 200);
  let etag = put_etag.expect("put etag");

  let mut prefix = Vec::with_capacity(18);
  prefix.push(b's');
  prefix.push(8);
  prefix.extend_from_slice(&tid.get().to_be_bytes());
  prefix.extend_from_slice(&sys_table_id::OUTBOX.get().to_be_bytes());
  let end = ordkey::prefix_end(&prefix).expect("end");
  let range = KeyRange::forward(prefix, end, 16);
  let mut fut = pin!(kv.scan(&range, None, None));
  let mut cx = Context::from_waker(Waker::noop());
  let pairs = match fut.as_mut().poll(&mut cx) {
    Poll::Ready(Ok(v)) => v,
    _ => panic!("unexpected pending kv scan"),
  };
  let mut scratch = RowScratch::new();
  let mut found = None;
  for pair in pairs {
    let decoded = SpiRowCodec
      .decode_row(&[], &pair.val, &[], &mut scratch)
      .expect("decode row");
    let entry = OutboxEntry::decode(&decoded).expect("decode outbox");
    let env = entry.decode_envelope().expect("decode envelope");
    if env.event_kind == "put" {
      found = Some(env.inline_payload);
      break;
    }
  }
  let payload = found.expect("missing put outbox entry");
  let text = from_utf8(&payload).expect("utf8 json");
  let res = plane
    .resource_by_name(tid, "default", EngineId::S3.get(), "bkt")
    .await
    .expect("lookup")
    .expect("bucket");
  let expected = format!(
    r#"{{"bucket_id":{},"bucket":"bkt","key":"dir/a\"b\\c\nd.txt","etag":"{etag}","size":5}}"#,
    res.resource_id
  );
  assert_eq!(text, expected);

  stop.trigger();
  let _ = srv.await;
}
