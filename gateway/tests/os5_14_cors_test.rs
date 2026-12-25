//! Regression tests for OS5_14:
//! - Unified vhost/path CORS preflight without `x-anydb-tenant`
//! - `AllowedHeader` single-`*` wildcard (`x-amz-*`) and request-header echoing
//! - CORS headers (`Allow-Origin`, `Expose-Headers`, `Vary`, `Allow-Credentials`) on 404/403/412 errors
//! - Full browser multipart upload flow exposing `ETag`

mod common;

use core::net::SocketAddr;

use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_s3_gateway::{CAP_S3_READ, S3GatewayCfg, bind_s3_gateway, provision_s3_credential};
use anydb_spi_tenant::CapMask;
use anydb_spi_type::EngineMask;
use anydb_tenant::TenantPlane;
use common::{HttpResp, send_raw_http, send_signed, setup_tenant_owner, xml_tag};
use hio::spawn_local;

macro_rules! must_ok {
  ($expr:expr, $msg:expr) => {
    match $expr {
      Ok(val) => val,
      Err(err) => panic!("{}: {err:?}", $msg),
    }
  };
}

macro_rules! must_some {
  ($expr:expr, $msg:expr) => {
    match $expr {
      Some(val) => val,
      None => panic!("{}", $msg),
    }
  };
}

async fn start_gateway(
  base_domain: Option<&str>,
) -> (
  TenantPlane<MemKvStore>,
  SocketAddr,
  String,
  Shutdown,
  hio::JoinHandle<()>,
) {
  let kv = MemKvStore::new();
  let obj = MemObjStore::new();
  let plane = must_ok!(TenantPlane::new(kv.clone()), "tenant plane");
  must_ok!(
    plane.bootstrap_root(EngineMask::ALL).await,
    "bootstrap root"
  );
  let stop = Shutdown::new();
  let cfg = S3GatewayCfg {
    base_domain: base_domain.map(str::to_owned),
    max_skew_secs: None,
    ..S3GatewayCfg::default()
  };
  let addr: SocketAddr = must_ok!("127.0.0.1:0".parse(), "bind addr");
  let bound = must_ok!(
    bind_s3_gateway(addr, kv, obj, cfg, stop.clone()),
    "bind s3 gateway"
  );
  let local = must_ok!(bound.local_addr(), "local addr");
  let host = local.to_string();
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  (plane, local, host, stop, srv)
}

async fn send_preflight(
  addr: SocketAddr,
  host: &str,
  path: &str,
  origin: &str,
  req_method: &str,
  req_headers: Option<&str>,
) -> HttpResp {
  let mut req = format!(
    "OPTIONS {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nAccess-Control-Request-Method: {req_method}\r\n"
  );
  if let Some(hdrs) = req_headers {
    req.push_str(&format!("Access-Control-Request-Headers: {hdrs}\r\n"));
  }
  req.push_str("Connection: close\r\n\r\n");
  send_raw_http(addr, req.as_bytes(), false).await
}

fn assert_cors_actual_headers(resp: &HttpResp, expected_origin: &str, expected_expose: &str) {
  assert_eq!(
    resp.header("access-control-allow-origin"),
    Some(expected_origin),
    "missing/mismatched allow-origin in status {}",
    resp.status
  );
  assert_eq!(
    resp.header("access-control-expose-headers"),
    Some(expected_expose),
    "missing/mismatched expose-headers in status {}",
    resp.status
  );
  assert_eq!(resp.header("vary"), Some("Origin"));
  assert_eq!(
    resp.header("access-control-allow-credentials"),
    Some("true")
  );
}

#[hio::test]
async fn os5_14_browser_multipart_without_tenant_header_wildcard_headers_and_error_cors() {
  let (plane, addr, host, stop, srv) = start_gateway(None).await;
  let (_, owner_sess, ak, sk) =
    setup_tenant_owner(&plane, "os5-14a", "os514a", b"sec-os5-14a").await;
  let creds = (ak.as_str(), sk.as_slice());

  let reader = must_ok!(
    plane
      .create_principal(&owner_sess, "ro-user", CapMask::from_raw(CAP_S3_READ))
      .await,
    "create reader"
  );
  let (r_ak, _) = must_ok!(
    provision_s3_credential(&plane, &owner_sess, reader.principal_id, b"sec-ro").await,
    "reader cred"
  );
  let reader_creds = (r_ak.as_str(), b"sec-ro".as_slice());

  assert_eq!(
    send_signed(addr, &host, "PUT", "/web-bkt", creds, &[], b"")
      .await
      .status,
    200
  );

  let cors_xml = br#"<CORSConfiguration>
    <CORSRule>
      <AllowedOrigin>https://sdk.example</AllowedOrigin>
      <AllowedMethod>GET</AllowedMethod>
      <AllowedMethod>PUT</AllowedMethod>
      <AllowedMethod>POST</AllowedMethod>
      <AllowedHeader>x-amz-*</AllowedHeader>
      <AllowedHeader>Content-Type</AllowedHeader>
      <AllowedHeader>Authorization</AllowedHeader>
      <ExposeHeader>ETag</ExposeHeader>
      <ExposeHeader>x-amz-version-id</ExposeHeader>
      <MaxAgeSeconds>600</MaxAgeSeconds>
    </CORSRule>
  </CORSConfiguration>"#;
  assert_eq!(
    send_signed(addr, &host, "PUT", "/web-bkt?cors", creds, &[], cors_xml)
      .await
      .status,
    200
  );

  let origin = "https://sdk.example";
  let expose = "ETag, x-amz-version-id";
  let target_path = "/web-bkt/dir/parted.bin";

  // 1. Preflight with AllowedHeader x-amz-* without x-anydb-tenant, plus unauthorized header rejection.
  let req_hdrs = "x-amz-date, x-amz-content-sha256, X-Amz-Meta-Foo, authorization, content-type";
  let pre_init = send_preflight(
    addr,
    &host,
    &format!("{target_path}?uploads"),
    origin,
    "POST",
    Some(req_hdrs),
  )
  .await;
  assert_eq!(pre_init.status, 200);
  assert_eq!(pre_init.header("access-control-allow-origin"), Some(origin));
  assert_eq!(
    pre_init.header("access-control-allow-headers"),
    Some(req_hdrs)
  );
  assert_eq!(
    pre_init.header("access-control-expose-headers"),
    Some(expose)
  );

  let pre_evil = send_preflight(
    addr,
    &host,
    target_path,
    origin,
    "PUT",
    Some("x-amz-date, x-evil-header"),
  )
  .await;
  assert_eq!(pre_evil.status, 403);
  assert_eq!(
    xml_tag(pre_evil.body_str(), "Code").as_deref(),
    Some("AccessDenied")
  );
  assert!(pre_evil.header("access-control-allow-origin").is_none());

  // 2. Full browser multipart upload sequence on the exact same Host and path.
  let init_resp = send_signed(
    addr,
    &host,
    "POST",
    &format!("{target_path}?uploads"),
    creds,
    &[
      ("Origin", origin),
      ("Content-Type", "application/octet-stream"),
    ],
    b"",
  )
  .await;
  assert_eq!(init_resp.status, 200);
  assert_cors_actual_headers(&init_resp, origin, expose);
  let upload_id = must_some!(
    xml_tag(init_resp.body_str(), "UploadId"),
    "missing UploadId"
  );

  let part_target = format!("{target_path}?partNumber=1&uploadId={upload_id}");
  let pre_part = send_preflight(
    addr,
    &host,
    &part_target,
    origin,
    "PUT",
    Some("x-amz-date, x-amz-content-sha256, authorization"),
  )
  .await;
  assert_eq!(pre_part.status, 200);
  assert_eq!(pre_part.header("access-control-allow-origin"), Some(origin));

  let part_resp = send_signed(
    addr,
    &host,
    "PUT",
    &part_target,
    creds,
    &[("Origin", origin)],
    b"browser-multipart-payload",
  )
  .await;
  assert_eq!(part_resp.status, 200);
  assert_cors_actual_headers(&part_resp, origin, expose);
  let part_etag = must_some!(part_resp.header("etag"), "UploadPart missing ETag").to_owned();

  let complete_xml = format!(
    "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{part_etag}</ETag></Part></CompleteMultipartUpload>"
  );
  let complete_resp = send_signed(
    addr,
    &host,
    "POST",
    &format!("{target_path}?uploadId={upload_id}"),
    creds,
    &[("Origin", origin)],
    complete_xml.as_bytes(),
  )
  .await;
  assert_eq!(complete_resp.status, 200);
  assert_cors_actual_headers(&complete_resp, origin, expose);

  // 3. Error responses (404 NoSuchKey, 403 AccessDenied, 412 PreconditionFailed) carry CORS headers.
  let err_404 = send_signed(
    addr,
    &host,
    "GET",
    "/web-bkt/missing.txt",
    creds,
    &[("Origin", origin)],
    b"",
  )
  .await;
  assert_eq!(err_404.status, 404);
  assert_eq!(
    xml_tag(err_404.body_str(), "Code").as_deref(),
    Some("NoSuchKey")
  );
  assert_cors_actual_headers(&err_404, origin, expose);

  let err_403_rbac = send_signed(
    addr,
    &host,
    "GET",
    target_path,
    reader_creds,
    &[("Origin", origin)],
    b"",
  )
  .await;
  assert_eq!(err_403_rbac.status, 403);
  assert_eq!(
    xml_tag(err_403_rbac.body_str(), "Code").as_deref(),
    Some("AccessDenied")
  );
  assert_cors_actual_headers(&err_403_rbac, origin, expose);

  let err_403_sig = send_signed(
    addr,
    &host,
    "GET",
    target_path,
    (ak.as_str(), b"wrong-secret".as_slice()),
    &[("Origin", origin)],
    b"",
  )
  .await;
  assert_eq!(err_403_sig.status, 403);
  assert_eq!(
    xml_tag(err_403_sig.body_str(), "Code").as_deref(),
    Some("SignatureDoesNotMatch")
  );
  assert_cors_actual_headers(&err_403_sig, origin, expose);

  let err_412 = send_signed(
    addr,
    &host,
    "GET",
    target_path,
    creds,
    &[("Origin", origin), ("If-Match", "\"00000000\"")],
    b"",
  )
  .await;
  assert_eq!(err_412.status, 412);
  assert_eq!(
    xml_tag(err_412.body_str(), "Code").as_deref(),
    Some("PreconditionFailed")
  );
  assert_cors_actual_headers(&err_412, origin, expose);

  // 4. Wildcard AllowedOrigin '*' must never emit Allow-Origin: '*' alongside Allow-Credentials: true.
  let wild_cors = br#"<CORSConfiguration>
    <CORSRule>
      <AllowedOrigin>*</AllowedOrigin>
      <AllowedMethod>GET</AllowedMethod>
      <AllowedHeader>x-amz-*</AllowedHeader>
      <ExposeHeader>ETag</ExposeHeader>
    </CORSRule>
  </CORSConfiguration>"#;
  assert_eq!(
    send_signed(addr, &host, "PUT", "/web-bkt?cors", creds, &[], wild_cors)
      .await
      .status,
    200
  );
  let anon_pre = send_preflight(
    addr,
    &host,
    target_path,
    "https://anon.example",
    "GET",
    Some("x-amz-date"),
  )
  .await;
  assert_eq!(anon_pre.status, 200);
  assert_eq!(anon_pre.header("access-control-allow-origin"), Some("*"));
  assert!(
    anon_pre
      .header("access-control-allow-credentials")
      .is_none()
  );

  let cred_get = send_signed(
    addr,
    &host,
    "GET",
    target_path,
    creds,
    &[("Origin", "https://anon.example")],
    b"",
  )
  .await;
  assert_eq!(cred_get.status, 200);
  assert_cors_actual_headers(&cred_get, "https://anon.example", "ETag");

  stop.trigger();
  let _ = srv.await;
}

#[hio::test]
async fn os5_14_vhost_single_and_double_layer_consistent_for_preflight_and_requests() {
  let (plane, addr, host, stop, srv) = start_gateway(Some("s3.local")).await;
  let (_, _, ak, sk) = setup_tenant_owner(&plane, "acme-co", "acme", b"sec-os5-14b").await;
  let creds = (ak.as_str(), sk.as_slice());

  assert_eq!(
    send_signed(addr, &host, "PUT", "/vh-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  let cors_xml = br#"<CORSConfiguration>
    <CORSRule>
      <AllowedOrigin>https://app.example</AllowedOrigin>
      <AllowedMethod>GET</AllowedMethod>
      <AllowedMethod>PUT</AllowedMethod>
      <AllowedHeader>x-amz-*</AllowedHeader>
      <AllowedHeader>Authorization</AllowedHeader>
      <ExposeHeader>ETag</ExposeHeader>
    </CORSRule>
  </CORSConfiguration>"#;
  assert_eq!(
    send_signed(addr, &host, "PUT", "/vh-bkt?cors", creds, &[], cors_xml)
      .await
      .status,
    200
  );

  let origin = "https://app.example";
  let double_host = format!("vh-bkt.acme.s3.local:{}", addr.port());
  let single_host = format!("vh-bkt.s3.local:{}", addr.port());

  // Double-layer <bucket>.<tenant>.<base_domain>: preflight + PUT + GET all address vh-bkt/obj.txt.
  let pre_double = send_preflight(
    addr,
    &double_host,
    "/obj.txt",
    origin,
    "PUT",
    Some("x-amz-date, x-amz-content-sha256, authorization"),
  )
  .await;
  assert_eq!(pre_double.status, 200);
  assert_eq!(
    pre_double.header("access-control-allow-origin"),
    Some(origin)
  );

  let put_double = send_signed(
    addr,
    &double_host,
    "PUT",
    "/obj.txt",
    creds,
    &[("Origin", origin)],
    b"vhost-consistent-body",
  )
  .await;
  assert_eq!(put_double.status, 200);
  assert_cors_actual_headers(&put_double, origin, "ETag");

  let get_double = send_signed(
    addr,
    &double_host,
    "GET",
    "/obj.txt",
    creds,
    &[("Origin", origin)],
    b"",
  )
  .await;
  assert_eq!(get_double.status, 200);
  assert_eq!(get_double.body, b"vhost-consistent-body");
  assert_cors_actual_headers(&get_double, origin, "ETag");

  // Single-layer <bucket>.<base_domain>: preflight + GET resolve the exact same bucket/object.
  let pre_single = send_preflight(
    addr,
    &single_host,
    "/obj.txt",
    origin,
    "GET",
    Some("x-amz-date, authorization"),
  )
  .await;
  assert_eq!(pre_single.status, 200);
  assert_eq!(
    pre_single.header("access-control-allow-origin"),
    Some(origin)
  );

  let get_single = send_signed(
    addr,
    &single_host,
    "GET",
    "/obj.txt",
    creds,
    &[("Origin", origin)],
    b"",
  )
  .await;
  assert_eq!(get_single.status, 200);
  assert_eq!(get_single.body, b"vhost-consistent-body");
  assert_cors_actual_headers(&get_single, origin, "ETag");

  // Path-style GET reads the exact same object.
  let get_path = send_signed(addr, &host, "GET", "/vh-bkt/obj.txt", creds, &[], b"").await;
  assert_eq!(get_path.status, 200);
  assert_eq!(get_path.body, b"vhost-consistent-body");

  stop.trigger();
  let _ = srv.await;
}
