//! Regression tests for OS5_16: bucket policy Deny/Allow enforcement and PublicAccessBlock.

mod common;

use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_s3_gateway::{CAP_S3_READ, S3GatewayCfg, bind_s3_gateway, provision_s3_credential};
use anydb_spi_tenant::CapMask;
use anydb_spi_type::EngineMask;
use anydb_tenant::TenantPlane;
use common::{send_signed, setup_tenant_owner, xml_tag};
use hio::spawn_local;

#[hio::test]
async fn os5_16_explicit_deny_overrides_admin_rbac_and_batch_delete() {
  let kv = MemKvStore::new();
  let obj = MemObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("tenant plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (_, _owner_sess, ak, sk) = setup_tenant_owner(&plane, "os5-p1", "os5p1", b"sec-os5-p1").await;
  let creds = (ak.as_str(), sk.as_slice());

  let stop = Shutdown::new();
  let bound = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr"),
    kv.clone(),
    obj.clone(),
    S3GatewayCfg::default(),
    stop.clone(),
  )
  .expect("bind");
  let addr = bound.local_addr().expect("local addr");
  let host = addr.to_string();
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });

  assert_eq!(
    send_signed(addr, &host, "PUT", "/prod", creds, &[], b"")
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/prod/protected/a.txt",
      creds,
      &[],
      b"keep-me"
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/prod/writable/b.txt",
      creds,
      &[],
      b"drop-me"
    )
    .await
    .status,
    200
  );

  let pol = br#"{
    "Version":"2012-10-17",
    "Statement":[
      {"Effect":"Deny","Principal":"*","Action":"s3:DeleteObject","Resource":"arn:aws:s3:::prod/protected/*"},
      {"Effect":"Deny","Principal":"*","Action":"s3:PutObject","Resource":"arn:aws:s3:::prod/readonly/*"}
    ]
  }"#;
  assert_eq!(
    send_signed(addr, &host, "PUT", "/prod?policy", creds, &[], pol)
      .await
      .status,
    204
  );

  // Even owner with CAP_S3_ALL cannot delete protected/a.txt.
  let del_denied = send_signed(
    addr,
    &host,
    "DELETE",
    "/prod/protected/a.txt",
    creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(del_denied.status, 403);
  assert_eq!(
    xml_tag(del_denied.body_str(), "Code").as_deref(),
    Some("AccessDenied")
  );
  let get_a = send_signed(addr, &host, "GET", "/prod/protected/a.txt", creds, &[], b"").await;
  assert_eq!(get_a.status, 200);
  assert_eq!(get_a.body, b"keep-me");
  assert!(get_a.header("etag").is_some());

  // Batch DeleteObjects must deny protected/a.txt while deleting writable/b.txt.
  let batch_xml =
    b"<Delete><Object><Key>protected/a.txt</Key></Object><Object><Key>writable/b.txt</Key></Object></Delete>";
  let batch_resp = send_signed(addr, &host, "POST", "/prod?delete", creds, &[], batch_xml).await;
  assert_eq!(batch_resp.status, 200);
  let body = batch_resp.body_str();
  assert!(body.contains("<Deleted><Key>writable/b.txt</Key>"));
  assert!(body.contains("<Error><Key>protected/a.txt</Key><Code>AccessDenied</Code>"));

  assert_eq!(
    send_signed(addr, &host, "GET", "/prod/protected/a.txt", creds, &[], b"")
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(addr, &host, "GET", "/prod/writable/b.txt", creds, &[], b"")
      .await
      .status,
    404
  );

  // Prefix Deny on PutObject blocks readonly/* while allowing writable/*.
  let put_ro = send_signed(
    addr,
    &host,
    "PUT",
    "/prod/readonly/c.txt",
    creds,
    &[],
    b"no",
  )
  .await;
  assert_eq!(put_ro.status, 403);
  assert_eq!(
    send_signed(addr, &host, "GET", "/prod/readonly/c.txt", creds, &[], b"")
      .await
      .status,
    404
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/prod/writable/d.txt",
      creds,
      &[],
      b"yes"
    )
    .await
    .status,
    200
  );

  // Removing Deny immediately allows deletion (zero stale policy cache).
  let allow_pol = br#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"s3:*","Resource":"arn:aws:s3:::prod/*"}]}"#;
  assert_eq!(
    send_signed(addr, &host, "PUT", "/prod?policy", creds, &[], allow_pol)
      .await
      .status,
    204
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "DELETE",
      "/prod/protected/a.txt",
      creds,
      &[],
      b""
    )
    .await
    .status,
    204
  );

  stop.trigger();
  let _ = srv.await;
}

#[hio::test]
async fn os5_16_pab_restrict_public_buckets_and_unsupported_condition_rejected() {
  let kv = MemKvStore::new();
  let obj = MemObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("tenant plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (_, owner_sess, ak, sk) = setup_tenant_owner(&plane, "os5-p2", "os5p2", b"sec-os5-p2").await;
  let creds = (ak.as_str(), sk.as_slice());

  let reader = plane
    .create_principal(
      &owner_sess,
      "reader-no-grant",
      CapMask::from_raw(CAP_S3_READ),
    )
    .await
    .expect("reader principal");
  let (r_ak, _) = provision_s3_credential(&plane, &owner_sess, reader.principal_id, b"sec-reader")
    .await
    .expect("reader cred");
  let reader_creds = (r_ak.as_str(), b"sec-reader".as_slice());

  let stop = Shutdown::new();
  let bound = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr"),
    kv.clone(),
    obj.clone(),
    S3GatewayCfg::default(),
    stop.clone(),
  )
  .expect("bind");
  let addr = bound.local_addr().expect("local addr");
  let host = addr.to_string();
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });

  assert_eq!(
    send_signed(addr, &host, "PUT", "/pub-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/pub-bkt/doc.txt",
      creds,
      &[],
      b"public-doc"
    )
    .await
    .status,
    200
  );

  // Unsupported Condition operators must fail at PUT ?policy with 400 MalformedPolicy.
  for bad_cond_pol in [
    br#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::pub-bkt/*","Condition":{"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}}}]}"#.as_slice(),
    br#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::pub-bkt/*","Condition":{"Bool":{"aws:SecureTransport":false}}}]}"#.as_slice(),
    br#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:ListBucket","Resource":"arn:aws:s3:::pub-bkt","Condition":{"NumericLessThan":{"s3:max-keys":10}}}]}"#.as_slice(),
  ] {
    let r = send_signed(
      addr,
      &host,
      "PUT",
      "/pub-bkt?policy",
      creds,
      &[],
      bad_cond_pol,
    )
    .await;
    assert_eq!(r.status, 400);
    assert_eq!(
      xml_tag(r.body_str(), "Code").as_deref(),
      Some("MalformedPolicy")
    );
  }

  // Public Allow grants same-tenant ungranted principal with CAP_S3_READ read access.
  let pub_pol = br#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::pub-bkt/*"}]}"#;
  assert_eq!(
    send_signed(addr, &host, "PUT", "/pub-bkt?policy", creds, &[], pub_pol)
      .await
      .status,
    204
  );
  let r_ok = send_signed(
    addr,
    &host,
    "GET",
    "/pub-bkt/doc.txt",
    reader_creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(r_ok.status, 200);
  assert_eq!(r_ok.body, b"public-doc");

  // Enabling RestrictPublicBuckets suppresses public Allow for ungranted reader while owner retains access.
  let pab_restrict = b"<PublicAccessBlockConfiguration><BlockPublicAcls>false</BlockPublicAcls><IgnorePublicAcls>false</IgnorePublicAcls><BlockPublicPolicy>false</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>";
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/pub-bkt?publicAccessBlock",
      creds,
      &[],
      pab_restrict
    )
    .await
    .status,
    200
  );
  let r_blocked = send_signed(
    addr,
    &host,
    "GET",
    "/pub-bkt/doc.txt",
    reader_creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(r_blocked.status, 403);
  assert_eq!(
    xml_tag(r_blocked.body_str(), "Code").as_deref(),
    Some("AccessDenied")
  );
  assert_eq!(
    send_signed(addr, &host, "GET", "/pub-bkt/doc.txt", creds, &[], b"")
      .await
      .status,
    200
  );

  // Removing PAB RestrictPublicBuckets and deleting policy immediately updates evaluation.
  assert_eq!(
    send_signed(
      addr,
      &host,
      "DELETE",
      "/pub-bkt?publicAccessBlock",
      creds,
      &[],
      b""
    )
    .await
    .status,
    204
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      "/pub-bkt/doc.txt",
      reader_creds,
      &[],
      b""
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(addr, &host, "DELETE", "/pub-bkt?policy", creds, &[], b"")
      .await
      .status,
    204
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      "/pub-bkt/doc.txt",
      reader_creds,
      &[],
      b""
    )
    .await
    .status,
    403
  );

  stop.trigger();
  let _ = srv.await;
}
