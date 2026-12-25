//! E2E tests for S3 auth rejections, tenant isolation, bucket/object CRUD, range, and CopyObject.

mod common;

use std::net::SocketAddr;

use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_obj_s3::{ObjectCurrentRecord, Placement, key::object_current_key};
use anydb_s3_gateway::{
  CAP_S3_READ, S3GatewayCfg, SigV4SignReq, bind_s3_gateway, presign_sigv4_query,
  provision_s3_credential, sign_sigv4_headers,
};
use anydb_spi_kv::KvStore;
use anydb_spi_obj::{ListPageReq, ObjStore};
use anydb_spi_tenant::{AuthSession, CapMask};
use anydb_spi_type::{EngineId, EngineMask, TenantId};
use anydb_tenant::TenantPlane;
use common::{HttpResp, SignedHttpReq, send_raw_http, send_req, setup_tenant_owner};
use hio::spawn_local;

struct TenantSetup {
  tenant_id: TenantId,
  owner_session: AuthSession,
  ak: String,
  sk: Vec<u8>,
}

impl TenantSetup {
  fn creds(&self) -> (&str, &[u8]) {
    (&self.ak, &self.sk)
  }
}

async fn send_signed(
  addr: SocketAddr,
  host: &str,
  method: &str,
  target: &str,
  creds: (&str, &[u8]),
  body: &[u8],
) -> HttpResp {
  common::send_signed(addr, host, method, target, creds, &[], body).await
}

async fn send_signed_hdrs(
  addr: SocketAddr,
  host: &str,
  method: &str,
  target: &str,
  creds: (&str, &[u8]),
  extra_headers: &[(&str, &str)],
) -> HttpResp {
  common::send_signed(addr, host, method, target, creds, extra_headers, b"").await
}

async fn setup_tenant(
  plane: &TenantPlane<MemKvStore>,
  name: &str,
  slug: &str,
  secret: &[u8],
) -> TenantSetup {
  let (tenant_id, owner_session, ak, sk) = setup_tenant_owner(plane, name, slug, secret).await;
  TenantSetup {
    tenant_id,
    owner_session,
    ak,
    sk,
  }
}

#[hio::test]
async fn s3_gateway_auth_isolation_buckets_objects_range_and_copy() {
  let kv = MemKvStore::new();
  let obj = MemObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");

  let t1 = setup_tenant(&plane, "acme", "acme", b"secret-acme-1").await;
  let t2 = setup_tenant(&plane, "globex", "globex", b"secret-globex-2").await;

  let ro_p = plane
    .create_principal(&t1.owner_session, "ro-user", CapMask::from_raw(CAP_S3_READ))
    .await
    .expect("ro principal");
  let (ro_ak, _) = provision_s3_credential(&plane, &t1.owner_session, ro_p.principal_id, b"ro-sec")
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
      &t1.owner_session,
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

  stop1.trigger();
  let _ = srv1.await;
}
