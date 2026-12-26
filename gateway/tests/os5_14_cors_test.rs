//! Regression tests for OS5_14, AR111_01, and AR111_02:
//! - Unified vhost/path CORS preflight without `x-anydb-tenant`
//! - Strict `*` origin policy (never reflects `Origin` or emits `Allow-Credentials: true`)
//! - Strict `AllowedOrigin` pattern boundaries & XML validation
//! - `OBJ_CORS_ROUTE` cleanup on bucket delete, >16 pagination, tenant conflict & no-unauth-scan

mod common;
#[path = "common/gw.rs"]
mod gw;

use core::{cell::Cell, net::SocketAddr};
use std::rc::Rc;

use anydb_mock_kv::MemKvStore;
use anydb_obj_s3::key::OBJ_PREFIX;
use anydb_s3_gateway::{
  CAP_S3_READ,
  meta::{OBJ_CORS_ROUTE, cors_route_bucket_range, cors_route_key, push_unique_fence},
  provision_s3_credential,
};
use anydb_spi_kv::{
  CdcCursor, CdcPage, CdcSource, KeyRange, KvBatch, KvPair, KvResult, KvStore, KvTxn, ScanStatus,
  ShardFence, VersionedVal, WriteItem,
};
use anydb_spi_tenant::CapMask;
use anydb_spi_type::{DeadlineMs, Epoch, HlcTs};
use common::{HttpResp, send_raw_http, send_signed, setup_tenant_owner, xml_tag};
use gw::{assert_s3_err, init_plane, ok_or_fail, start_gateway};

#[derive(Clone)]
struct CorsScanCountKvStore {
  inner: MemKvStore,
  cors_route_scans: Rc<Cell<usize>>,
}

impl CorsScanCountKvStore {
  fn new(inner: MemKvStore) -> Self {
    Self {
      inner,
      cors_route_scans: Rc::new(Cell::new(0)),
    }
  }
}

macro_rules! fwd_kv {
  ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
    $(async fn $name(&self, $($arg: $ty),*) -> $ret { self.inner.$name($($arg),*).await })*
  };
}

impl KvStore for CorsScanCountKvStore {
  type Txn = <MemKvStore as KvStore>::Txn;

  fn epoch(&self) -> Epoch {
    self.inner.epoch()
  }

  fn shard_fence(&self, key: &[u8]) -> KvResult<ShardFence> {
    self.inner.shard_fence(key)
  }

  async fn scan(
    &self,
    range: &KeyRange,
    ts: Option<HlcTs>,
    dl: Option<DeadlineMs>,
  ) -> KvResult<Vec<KvPair>> {
    if range.start.starts_with(&[OBJ_PREFIX, OBJ_CORS_ROUTE]) {
      self
        .cors_route_scans
        .set(self.cors_route_scans.get().saturating_add(1));
    }
    self.inner.scan(range, ts, dl).await
  }

  fwd_kv! {
    get(k: &[u8], ts: Option<HlcTs>, dl: Option<DeadlineMs>) -> KvResult<Option<Vec<u8>>>;
    get_versioned(k: &[u8], ts: Option<HlcTs>, dl: Option<DeadlineMs>) -> KvResult<Option<VersionedVal>>;
    batch_get(ks: &[&[u8]], ts: Option<HlcTs>, dl: Option<DeadlineMs>) -> KvResult<Vec<Option<Vec<u8>>>>;
    scan_into(r: &KeyRange, ts: Option<HlcTs>, out: &mut KvBatch, dl: Option<DeadlineMs>) -> KvResult<ScanStatus>;
    write_batch(f: &[ShardFence], i: &[WriteItem], dl: Option<DeadlineMs>) -> KvResult<HlcTs>;
    delete_range(f: &[ShardFence], s: &[u8], e: &[u8], dl: Option<DeadlineMs>) -> KvResult<u64>;
    begin(dl: Option<DeadlineMs>) -> KvResult<Self::Txn>;
  }
}

impl CdcSource for CorsScanCountKvStore {
  async fn poll_cdc(&self, a: CdcCursor, l: usize, dl: Option<DeadlineMs>) -> KvResult<CdcPage> {
    self.inner.poll_cdc(a, l, dl).await
  }
}

async fn send_preflight(
  addr: SocketAddr,
  host: &str,
  path: &str,
  origin: &str,
  req_method: &str,
  req_headers: Option<&str>,
  extra_headers: &[(&str, &str)],
) -> HttpResp {
  let mut req = format!(
    "OPTIONS {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nAccess-Control-Request-Method: {req_method}\r\n"
  );
  if let Some(hdrs) = req_headers {
    req.push_str(&format!("Access-Control-Request-Headers: {hdrs}\r\n"));
  }
  for (k, v) in extra_headers {
    req.push_str(&format!("{k}: {v}\r\n"));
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
async fn os5_14_and_ar111_01_browser_multipart_wildcard_headers_error_cors_and_star_policy() {
  let kv = MemKvStore::new();
  let plane = init_plane(kv.clone()).await;
  let (_, owner_sess, ak, sk) =
    setup_tenant_owner(&plane, "os5-14a", "os514a", b"sec-os5-14a").await;
  let creds = (ak.as_str(), sk.as_slice());

  let reader = ok_or_fail(
    plane
      .create_principal(&owner_sess, "ro-user", CapMask::from_raw(CAP_S3_READ))
      .await,
    "create reader",
  );
  let (r_ak, _) = ok_or_fail(
    provision_s3_credential(&plane, &owner_sess, reader.principal_id, b"sec-ro").await,
    "reader cred",
  );
  let reader_creds = (r_ak.as_str(), b"sec-ro".as_slice());
  let (addr, host, stop, srv) = start_gateway(kv, None).await;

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
    &[],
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
    &[],
  )
  .await;
  assert_s3_err(&pre_evil, 403, "AccessDenied", "evil header preflight");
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
  let upload_id = ok_or_fail(
    xml_tag(init_resp.body_str(), "UploadId").ok_or("missing UploadId"),
    "UploadId",
  );

  let part_target = format!("{target_path}?partNumber=1&uploadId={upload_id}");
  let pre_part = send_preflight(
    addr,
    &host,
    &part_target,
    origin,
    "PUT",
    Some("x-amz-date, x-amz-content-sha256, authorization"),
    &[],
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
  let part_etag = ok_or_fail(
    part_resp.header("etag").ok_or("UploadPart missing ETag"),
    "UploadPart ETag",
  )
  .to_owned();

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
  assert_s3_err(&err_404, 404, "NoSuchKey", "404 cors");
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
  assert_s3_err(&err_403_rbac, 403, "AccessDenied", "403 rbac cors");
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
  assert_s3_err(&err_403_sig, 403, "SignatureDoesNotMatch", "403 sig cors");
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
  assert_s3_err(&err_412, 412, "PreconditionFailed", "412 cors");
  assert_cors_actual_headers(&err_412, origin, expose);

  // 4. AR111_01: AllowedOrigin '*' NEVER reflects arbitrary Origin or emits Allow-Credentials: true.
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
    "https://evil.com",
    "GET",
    Some("x-amz-date"),
    &[],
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
    &[
      ("Origin", "https://evil.com"),
      ("Cookie", "sid=secret"),
      ("x-amz-security-token", "tok"),
    ],
    b"",
  )
  .await;
  assert_eq!(cred_get.status, 200);
  assert_eq!(cred_get.header("access-control-allow-origin"), Some("*"));
  assert_eq!(
    cred_get.header("access-control-expose-headers"),
    Some("ETag")
  );
  assert_eq!(cred_get.header("vary"), Some("Origin"));
  assert!(
    cred_get
      .header("access-control-allow-credentials")
      .is_none()
  );

  let star_err = send_signed(
    addr,
    &host,
    "GET",
    "/web-bkt/missing.txt",
    creds,
    &[("Origin", "https://evil.com"), ("Cookie", "sid=secret")],
    b"",
  )
  .await;
  assert_eq!(star_err.status, 404);
  assert_eq!(star_err.header("access-control-allow-origin"), Some("*"));
  assert!(
    star_err
      .header("access-control-allow-credentials")
      .is_none()
  );

  stop.trigger();
  let _ = srv.await;
}

#[hio::test]
async fn ar111_01_origin_pattern_boundaries_and_xml_validation() {
  let kv = MemKvStore::new();
  let plane = init_plane(kv.clone()).await;
  let (_, _, ak, sk) = setup_tenant_owner(&plane, "ar111-1b", "ar1111b", b"sec-ar111-1b").await;
  let creds = (ak.as_str(), sk.as_slice());
  let (addr, host, stop, srv) = start_gateway(kv, None).await;

  assert_eq!(
    send_signed(addr, &host, "PUT", "/pat-bkt", creds, &[], b"")
      .await
      .status,
    200
  );

  // Reject malformed AllowedOrigin patterns at PUT ?cors with 400 MalformedXML.
  for bad_origin in [
    "https://example.com*",
    "https://app.example.com/path",
    "https://user@app.example.com",
    "https://app.example.com?a=1",
    "https://app.example.com#frag",
    "https://example.com*.evil.com",
    "ftp://app.example.com",
  ] {
    let bad_xml = format!(
      "<CORSConfiguration><CORSRule><AllowedOrigin>{bad_origin}</AllowedOrigin><AllowedMethod>GET</AllowedMethod></CORSRule></CORSConfiguration>"
    );
    let r = send_signed(
      addr,
      &host,
      "PUT",
      "/pat-bkt?cors",
      creds,
      &[],
      bad_xml.as_bytes(),
    )
    .await;
    assert_s3_err(&r, 400, "MalformedXML", bad_origin);
  }

  let sub_cors = br#"<CORSConfiguration>
    <CORSRule>
      <AllowedOrigin>https://*.example.com</AllowedOrigin>
      <AllowedMethod>GET</AllowedMethod>
      <AllowedHeader>x-amz-*</AllowedHeader>
      <ExposeHeader>ETag</ExposeHeader>
    </CORSRule>
  </CORSConfiguration>"#;
  assert_eq!(
    send_signed(addr, &host, "PUT", "/pat-bkt?cors", creds, &[], sub_cors)
      .await
      .status,
    200
  );

  for bypass_origin in [
    "https://evil.com/?x=.example.com",
    "https://evil.com#@.example.com",
    "https://evil.com/.example.com",
    "https://evil.com:443@.example.com",
    "https://.example.com",
  ] {
    let pre = send_preflight(
      addr,
      &host,
      "/pat-bkt/k",
      bypass_origin,
      "GET",
      Some("x-amz-date"),
      &[],
    )
    .await;
    assert_s3_err(&pre, 403, "AccessDenied", bypass_origin);
    let actual = send_signed(
      addr,
      &host,
      "GET",
      "/pat-bkt/k",
      creds,
      &[("Origin", bypass_origin)],
      b"",
    )
    .await;
    assert!(actual.header("access-control-allow-origin").is_none());
  }

  let ok_pre = send_preflight(
    addr,
    &host,
    "/pat-bkt/k",
    "https://app.example.com",
    "GET",
    Some("x-amz-date"),
    &[],
  )
  .await;
  assert_eq!(ok_pre.status, 200);
  assert_eq!(
    ok_pre.header("access-control-allow-origin"),
    Some("https://app.example.com")
  );

  stop.trigger();
  let _ = srv.await;
}

#[hio::test]
async fn os5_14_and_ar111_02_vhost_consistency_conflict_and_route_lifecycle() {
  let raw_kv = MemKvStore::new();
  let kv = CorsScanCountKvStore::new(raw_kv.clone());
  let plane = init_plane(raw_kv.clone()).await;
  let (_, _, ak_a, sk_a) = setup_tenant_owner(&plane, "acme-co", "acme", b"sec-os5-14b").await;
  let creds_a = (ak_a.as_str(), sk_a.as_slice());
  let (_, _, ak_b, sk_b) = setup_tenant_owner(&plane, "beta-co", "beta", b"sec-beta").await;
  let creds_b = (ak_b.as_str(), sk_b.as_slice());
  let (addr, host, stop, srv) = start_gateway(kv.clone(), Some("s3.local")).await;

  assert_eq!(
    send_signed(addr, &host, "PUT", "/vh-bkt", creds_a, &[], b"")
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
    send_signed(addr, &host, "PUT", "/vh-bkt?cors", creds_a, &[], cors_xml)
      .await
      .status,
    200
  );

  let origin = "https://app.example";
  let double_host = format!("vh-bkt.acme.s3.local:{}", addr.port());
  let single_host = format!("vh-bkt.s3.local:{}", addr.port());

  // 1. Double-layer and single-layer vhost consistency.
  let pre_double = send_preflight(
    addr,
    &double_host,
    "/obj.txt",
    origin,
    "PUT",
    Some("x-amz-date, x-amz-content-sha256, authorization"),
    &[],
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
    creds_a,
    &[("Origin", origin)],
    b"vhost-consistent-body",
  )
  .await;
  assert_eq!(put_double.status, 200);
  assert_cors_actual_headers(&put_double, origin, "ETag");

  let pre_single = send_preflight(
    addr,
    &single_host,
    "/obj.txt",
    origin,
    "GET",
    Some("x-amz-date, authorization"),
    &[],
  )
  .await;
  assert_eq!(pre_single.status, 200);
  let get_single = send_signed(
    addr,
    &single_host,
    "GET",
    "/obj.txt",
    creds_a,
    &[("Origin", origin)],
    b"",
  )
  .await;
  assert_eq!(get_single.status, 200);
  assert_eq!(get_single.body, b"vhost-consistent-body");
  assert_cors_actual_headers(&get_single, origin, "ETag");

  // 2. AR111_02: conflicting Host vhost tenant and x-anydb-tenant returns 403 AccessDenied.
  let pre_conflict = send_preflight(
    addr,
    &double_host,
    "/obj.txt",
    origin,
    "GET",
    None,
    &[("x-anydb-tenant", "beta")],
  )
  .await;
  assert_s3_err(&pre_conflict, 403, "AccessDenied", "conflicting tenant");

  // 3. AR111_02: vhost mismatch (tenant B creds on tenant A vhost) must NOT leak tenant A CORS headers.
  let mismatch_resp = send_signed(
    addr,
    &double_host,
    "GET",
    "/obj.txt",
    creds_b,
    &[("Origin", origin)],
    b"",
  )
  .await;
  assert_s3_err(&mismatch_resp, 403, "AccessDenied", "vhost mismatch");
  assert!(
    mismatch_resp
      .header("access-control-allow-origin")
      .is_none()
  );

  // 4. AR111_02: tenant B (no CORS) receiving 404/403 on same-named bucket never gets tenant A CORS.
  assert_eq!(
    send_signed(addr, &host, "PUT", "/vh-bkt", creds_b, &[], b"")
      .await
      .status,
    200
  );
  let b_404 = send_signed(
    addr,
    &host,
    "GET",
    "/vh-bkt/missing",
    creds_b,
    &[("Origin", origin)],
    b"",
  )
  .await;
  assert_s3_err(&b_404, 404, "NoSuchKey", "tenant B missing object");
  assert!(b_404.header("access-control-allow-origin").is_none());

  // 5. AR111_02: forged bogus signature with Origin and no tenant routing triggers zero OBJ_CORS_ROUTE scans.
  let scans_before = kv.cors_route_scans.get();
  let forged_req = format!(
    "GET /vh-bkt/obj.txt HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nAuthorization: AWS4-HMAC-SHA256 Credential=BOGUSAK/20261225/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=00\r\nx-amz-date: 20261225T000000Z\r\nx-amz-content-sha256: UNSIGNED-PAYLOAD\r\nConnection: close\r\n\r\n"
  );
  let forged_resp = send_raw_http(addr, forged_req.as_bytes(), false).await;
  assert_eq!(forged_resp.status, 403);
  assert_eq!(
    kv.cors_route_scans.get(),
    scans_before,
    "unauthenticated forged request must not scan OBJ_CORS_ROUTE"
  );

  // 6. AR111_02: DELETE /{bucket} purges OBJ_CORS_ROUTE keys; 20 tenants with 19 deleted lets remaining bucket pass.
  let (rs, re) = cors_route_bucket_range("del-route-bkt");
  assert_eq!(
    send_signed(addr, &host, "PUT", "/del-route-bkt", creds_a, &[], b"")
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/del-route-bkt?cors",
      creds_a,
      &[],
      cors_xml
    )
    .await
    .status,
    200
  );
  let before_del = ok_or_fail(
    raw_kv
      .scan(&KeyRange::forward(rs.clone(), re.clone(), 16), None, None)
      .await,
    "scan cors route",
  );
  assert_eq!(before_del.len(), 1);
  assert_eq!(
    send_signed(addr, &host, "DELETE", "/del-route-bkt", creds_a, &[], b"")
      .await
      .status,
    204
  );
  let after_del = ok_or_fail(
    raw_kv
      .scan(&KeyRange::forward(rs, re, 16), None, None)
      .await,
    "scan cors route after delete",
  );
  assert!(
    after_del.is_empty(),
    "OBJ_CORS_ROUTE must be empty after DELETE bucket"
  );

  // Create 20 tenants with same bucket name, delete 19 and keep only #17 active.
  let mut tenants_creds = Vec::with_capacity(20);
  let mut tid_17 = 0u64;
  for idx in 0..20usize {
    let tname = format!("t20-{idx:02}");
    let tslug = format!("t20{idx:02}");
    let sec = format!("sec-t20-{idx:02}");
    let (tid, _sess, ak, sk) = setup_tenant_owner(&plane, &tname, &tslug, sec.as_bytes()).await;
    if idx == 16 {
      tid_17 = tid.get();
    }
    tenants_creds.push((ak, sk));
  }
  for (idx, (ak, sk)) in tenants_creds.iter().enumerate() {
    let c = (ak.as_str(), sk.as_slice());
    assert_eq!(
      send_signed(addr, &host, "PUT", "/shared-20", c, &[], b"")
        .await
        .status,
      200
    );
    assert_eq!(
      send_signed(addr, &host, "PUT", "/shared-20?cors", c, &[], cors_xml)
        .await
        .status,
      200
    );
    if idx != 16 {
      assert_eq!(
        send_signed(addr, &host, "DELETE", "/shared-20", c, &[], b"")
          .await
          .status,
        204
      );
    }
  }
  // Seed zombie OBJ_CORS_ROUTE entries strictly before #17's tid to verify >16 pagination.
  assert!(tid_17 > 18);
  let (mut z_txn, mut z_fence) = (ok_or_fail(raw_kv.begin(None).await, "txn"), Vec::new());
  for z in 2..tid_17 {
    let zk = cors_route_key("shared-20", z);
    ok_or_fail(push_unique_fence(&raw_kv, &mut z_fence, &zk), "fence");
    ok_or_fail(z_txn.put(zk, 999_999u64.to_be_bytes().to_vec()), "put");
  }
  ok_or_fail(z_txn.commit(&z_fence, None).await, "commit zombies");

  let pre_17 = send_preflight(
    addr,
    &host,
    "/shared-20/item",
    origin,
    "GET",
    Some("x-amz-date"),
    &[],
  )
  .await;
  assert_eq!(pre_17.status, 200);
  assert_eq!(pre_17.header("access-control-allow-origin"), Some(origin));

  stop.trigger();
  let _ = srv.await;
}
