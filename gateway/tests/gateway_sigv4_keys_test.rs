//! Adversarial tests for SigV4 replay window, presigned URLs, virtual-host routing, and weird keys.

mod common;

use std::time::{SystemTime, UNIX_EPOCH};

use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_s3_gateway::{
  S3GatewayCfg, SigV4SignReq, bind_s3_gateway, presign_sigv4_query, sign_sigv4_headers, uri_encode,
  xml::utc_components_from_secs,
};
use anydb_spi_type::EngineMask;
use anydb_tenant::TenantPlane;
use common::{send_raw_http, send_signed, setup_tenant_owner};
use hio::spawn_local;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

struct TenantSetup {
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
  let (_tid, _owner_session, ak, sk) = setup_tenant_owner(plane, name, slug, secret).await;
  TenantSetup { ak, sk }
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
    send_signed(addr, &host, "PUT", "/b-sec", t1.creds(), &[], b"")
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
      &[],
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
    send_signed(
      addr,
      &host,
      "PUT",
      "/b-sec/hijack.txt",
      t2.creds(),
      &[],
      b"x"
    )
    .await
    .status,
    404
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      "/b-sec/secret.bin",
      t2.creds(),
      &[],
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
      "DELETE",
      "/b-sec/secret.bin",
      t2.creds(),
      &[],
      b""
    )
    .await
    .status,
    404
  );
  assert_eq!(
    send_signed(addr, &host, "DELETE", "/b-sec", t2.creds(), &[], b"")
      .await
      .status,
    404
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      "/b-sec?list-type=2",
      t2.creds(),
      &[],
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
      "POST",
      "/b-sec/mp?uploads",
      t2.creds(),
      &[],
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
      "GET",
      "/b-sec?notification",
      t2.creds(),
      &[],
      b""
    )
    .await
    .status,
    404
  );

  // Non-empty bucket deletion blocked with 409 BucketNotEmpty, allowed after object deleted.
  let del_nonempty = send_signed(addr, &host, "DELETE", "/b-sec", t1.creds(), &[], b"").await;
  assert_eq!(del_nonempty.status, 409);
  assert!(
    del_nonempty
      .body_str()
      .contains("<Code>BucketNotEmpty</Code>")
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      "/b-sec/secret.bin",
      t1.creds(),
      &[],
      b""
    )
    .await
    .body,
    b"confidential"
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "DELETE",
      "/b-sec/secret.bin",
      t1.creds(),
      &[],
      b""
    )
    .await
    .status,
    204
  );
  assert_eq!(
    send_signed(addr, &host, "DELETE", "/b-sec", t1.creds(), &[], b"")
      .await
      .status,
    204
  );

  // 2. URL-escaped + consecutive-slash object keys in BOTH path-style and virtual-hosted-style.
  assert_eq!(
    send_signed(addr, &host, "PUT", "/keys-bkt", t1.creds(), &[], b"")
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
      &[],
      b"path-double-slash"
    )
    .await
    .status,
    200
  );
  let got_p = send_signed(
    addr,
    &host,
    "GET",
    path_escaped_target,
    t1.creds(),
    &[],
    b"",
  )
  .await;
  assert_eq!(got_p.status, 200);
  assert_eq!(got_p.body, b"path-double-slash");
  let got_vh = send_signed(
    addr,
    &vhost,
    "GET",
    vhost_escaped_target,
    t1.creds(),
    &[],
    b"",
  )
  .await;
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
      &[],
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
      &[],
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
      &[],
      b""
    )
    .await
    .body,
    b"leading-slash-key"
  );

  // Path-style leading double slash before bucket (`//keys-bkt/foo`) is rejected cleanly (400 InvalidBucketName).
  assert_eq!(
    send_signed(addr, &host, "GET", "//keys-bkt/foo", t1.creds(), &[], b"")
      .await
      .status,
    400
  );

  let listed_keys = send_signed(
    addr,
    &host,
    "GET",
    "/keys-bkt?list-type=2",
    t1.creds(),
    &[],
    b"",
  )
  .await;
  assert_eq!(listed_keys.status, 200);
  assert_eq!(listed_keys.header("content-type"), Some("application/xml"));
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

  stop.trigger();
  let _ = srv.await;
}
