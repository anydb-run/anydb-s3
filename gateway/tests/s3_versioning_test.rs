//! E2E tests for S3 versioning, delete markers, ListObjectVersions, UploadPartCopy, and pagination.

mod common;

use core::time::Duration;
use std::net::SocketAddr;

use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_s3_gateway::{BoundS3Server, S3GatewayCfg, bind_s3_gateway};
use anydb_spi_type::{EngineMask, TenantId};
use anydb_tenant::TenantPlane;
use common::{send_signed, setup_tenant_owner};
use hio::{spawn_local, time::sleep};

fn xml_tag(xml: &str, tag: &str) -> Option<String> {
  let open = format!("<{tag}>");
  let close = format!("</{tag}>");
  let s = xml.find(&open)? + open.len();
  let e = xml[s..].find(&close)? + s;
  Some(xml[s..e].to_owned())
}

async fn setup_gateway() -> (
  MemKvStore,
  MemObjStore,
  TenantPlane<MemKvStore>,
  TenantId,
  SocketAddr,
  String,
  Vec<u8>,
  Shutdown,
  BoundS3Server<MemKvStore, MemObjStore>,
) {
  let kv = MemKvStore::new();
  let obj = MemObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (tid, _owner_session, ak, sk) =
    setup_tenant_owner(&plane, "ver-org", "verorg", b"test-secret-key-version-lock").await;
  let stop = Shutdown::new();
  let cfg = S3GatewayCfg {
    max_skew_secs: None,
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
  let addr = bound.local_addr().expect("local_addr");
  (kv, obj, plane, tid, addr, ak, sk, stop, bound)
}

#[hio::test]
async fn versioning_delete_markers_list_versions_and_multipart_copy() {
  let (_kv, _obj, _plane, _tid, addr, ak, sk, stop, bound) = setup_gateway().await;
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  let host = addr.to_string();
  let creds = (ak.as_str(), sk.as_slice());

  assert_eq!(
    send_signed(addr, &host, "PUT", "/ver-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  let v_init = send_signed(addr, &host, "GET", "/ver-bkt?versioning", creds, &[], b"").await;
  assert_eq!(v_init.status, 200);
  assert!(!v_init.body_str().contains("Enabled"));

  let enable_xml = b"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>";
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/ver-bkt?versioning",
      creds,
      &[],
      enable_xml
    )
    .await
    .status,
    200
  );
  assert!(
    send_signed(addr, &host, "GET", "/ver-bkt?versioning", creds, &[], b"")
      .await
      .body_str()
      .contains("<Status>Enabled</Status>")
  );

  // Two versions of same key + readable individually by versionId.
  let p1 = send_signed(
    addr,
    &host,
    "PUT",
    "/ver-bkt/doc.txt",
    creds,
    &[],
    b"version-one-bytes-0123456789",
  )
  .await;
  assert_eq!(p1.status, 200);
  let v1 = p1.header("x-amz-version-id").expect("v1").to_owned();

  let p2 = send_signed(
    addr,
    &host,
    "PUT",
    "/ver-bkt/doc.txt",
    creds,
    &[],
    b"version-two",
  )
  .await;
  assert_eq!(p2.status, 200);
  let v2 = p2.header("x-amz-version-id").expect("v2").to_owned();
  assert_ne!(v1, v2);

  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      &format!("/ver-bkt/doc.txt?versionId={v1}"),
      creds,
      &[],
      b""
    )
    .await
    .body,
    b"version-one-bytes-0123456789"
  );
  assert_eq!(
    send_signed(addr, &host, "GET", "/ver-bkt/doc.txt", creds, &[], b"")
      .await
      .body,
    b"version-two"
  );

  // Unversioned DELETE creates a delete marker; current GET returns 404 + x-amz-delete-marker: true;
  // direct GET on delete marker versionId returns 405 MethodNotAllowed.
  let dm = send_signed(addr, &host, "DELETE", "/ver-bkt/doc.txt", creds, &[], b"").await;
  assert_eq!(dm.status, 204);
  assert_eq!(dm.header("x-amz-delete-marker"), Some("true"));
  let dm_id = dm.header("x-amz-version-id").expect("dm_id").to_owned();

  let missing_cur = send_signed(addr, &host, "GET", "/ver-bkt/doc.txt", creds, &[], b"").await;
  assert_eq!(missing_cur.status, 404);
  assert_eq!(missing_cur.header("x-amz-delete-marker"), Some("true"));
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      &format!("/ver-bkt/doc.txt?versionId={dm_id}"),
      creds,
      &[],
      b""
    )
    .await
    .status,
    405
  );

  // ListObjectVersions shows DeleteMarker + both Versions; BucketNotEmpty still rejects DeleteBucket.
  let vers = send_signed(addr, &host, "GET", "/ver-bkt?versions", creds, &[], b"").await;
  assert_eq!(vers.status, 200);
  assert!(vers.body_str().contains("<DeleteMarker>"));
  assert!(
    vers
      .body_str()
      .contains(&format!("<VersionId>{v1}</VersionId>"))
  );
  assert!(
    vers
      .body_str()
      .contains(&format!("<VersionId>{v2}</VersionId>"))
  );
  assert_eq!(
    send_signed(addr, &host, "DELETE", "/ver-bkt", creds, &[], b"")
      .await
      .status,
    409
  );

  // Copy historical v1 + UploadPartCopy slice from v1 + UploadPartCopy OOB -> 400.
  let cp_v1 = send_signed(
    addr,
    &host,
    "PUT",
    "/ver-bkt/restored-v1.txt",
    creds,
    &[(
      "x-amz-copy-source",
      &format!("/ver-bkt/doc.txt?versionId={v1}"),
    )],
    b"",
  )
  .await;
  assert_eq!(cp_v1.status, 200);
  assert_eq!(
    cp_v1.header("x-amz-copy-source-version-id"),
    Some(v1.as_str())
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      "/ver-bkt/restored-v1.txt",
      creds,
      &[],
      b""
    )
    .await
    .body,
    b"version-one-bytes-0123456789"
  );

  // Deleting the delete marker permanently promotes v2 back to current!
  let del_dm = send_signed(
    addr,
    &host,
    "DELETE",
    &format!("/ver-bkt/doc.txt?versionId={dm_id}"),
    creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(del_dm.status, 204);
  assert_eq!(del_dm.header("x-amz-delete-marker"), Some("true"));
  assert_eq!(
    send_signed(addr, &host, "GET", "/ver-bkt/doc.txt", creds, &[], b"")
      .await
      .body,
    b"version-two"
  );

  // Multipart UploadPartCopy + ListMultipartUploads pagination + ListParts marker.
  let u1_resp = send_signed(
    addr,
    &host,
    "POST",
    "/ver-bkt/dir/u1.bin?uploads",
    creds,
    &[],
    b"",
  )
  .await;
  let u1 = xml_tag(u1_resp.body_str(), "UploadId").expect("u1");
  let u2_resp = send_signed(
    addr,
    &host,
    "POST",
    "/ver-bkt/dir/u2.bin?uploads",
    creds,
    &[],
    b"",
  )
  .await;
  let u2 = xml_tag(u2_resp.body_str(), "UploadId").expect("u2");

  let lmu1 = send_signed(
    addr,
    &host,
    "GET",
    "/ver-bkt?uploads&prefix=dir%2F&max-uploads=1",
    creds,
    &[],
    b"",
  )
  .await;
  assert!(lmu1.body_str().contains("<IsTruncated>true</IsTruncated>"));
  assert!(lmu1.body_str().contains("dir/u1.bin"));
  let lmu2 = send_signed(
    addr,
    &host,
    "GET",
    "/ver-bkt?uploads&prefix=dir%2F&max-uploads=1&key-marker=dir%2Fu1.bin",
    creds,
    &[],
    b"",
  )
  .await;
  assert!(lmu2.body_str().contains("dir/u2.bin"));
  assert_eq!(
    send_signed(
      addr,
      &host,
      "DELETE",
      &format!("/ver-bkt/dir/u2.bin?uploadId={u2}"),
      creds,
      &[],
      b""
    )
    .await
    .status,
    204
  );

  // OOB copy range -> 400 InvalidArgument.
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      &format!("/ver-bkt/dir/u1.bin?partNumber=1&uploadId={u1}"),
      creds,
      &[
        ("x-amz-copy-source", "/ver-bkt/restored-v1.txt"),
        ("x-amz-copy-source-range", "bytes=0-999"),
      ],
      b"",
    )
    .await
    .status,
    400
  );
  let p_copy1 = send_signed(
    addr,
    &host,
    "PUT",
    &format!("/ver-bkt/dir/u1.bin?partNumber=1&uploadId={u1}"),
    creds,
    &[
      (
        "x-amz-copy-source",
        &format!("/ver-bkt/doc.txt?versionId={v1}"),
      ),
      ("x-amz-copy-source-range", "bytes=0-10"),
    ],
    b"",
  )
  .await;
  assert_eq!(p_copy1.status, 200);
  let et1 = xml_tag(p_copy1.body_str(), "ETag")
    .expect("et1")
    .replace("&quot;", "\"");
  let p_up2 = send_signed(
    addr,
    &host,
    "PUT",
    &format!("/ver-bkt/dir/u1.bin?partNumber=2&uploadId={u1}"),
    creds,
    &[],
    b"-TAIL",
  )
  .await;
  let et2 = p_up2.header("etag").expect("et2").to_owned();

  let lp_page = send_signed(
    addr,
    &host,
    "GET",
    &format!("/ver-bkt/dir/u1.bin?uploadId={u1}&part-number-marker=1&max-parts=1"),
    creds,
    &[],
    b"",
  )
  .await;
  assert!(
    lp_page
      .body_str()
      .contains("<PartNumberMarker>1</PartNumberMarker>")
  );
  assert!(lp_page.body_str().contains("<PartNumber>2</PartNumber>"));
  assert!(!lp_page.body_str().contains("<PartNumber>1</PartNumber>"));

  let comp_xml = format!(
    "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{et1}</ETag></Part><Part><PartNumber>2</PartNumber><ETag>{et2}</ETag></Part></CompleteMultipartUpload>"
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "POST",
      &format!("/ver-bkt/dir/u1.bin?uploadId={u1}"),
      creds,
      &[],
      comp_xml.as_bytes()
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(addr, &host, "GET", "/ver-bkt/dir/u1.bin", creds, &[], b"")
      .await
      .body,
    b"version-one-TAIL"
  );

  // Delete all versions cleanly and delete bucket.
  let vers_all = send_signed(addr, &host, "GET", "/ver-bkt?versions", creds, &[], b"").await;
  let mut cursor = vers_all.body_str();
  while let Some(pos) = cursor.find("<Version>") {
    let block = &cursor[pos..];
    let k = xml_tag(block, "Key").expect("k");
    let vid = xml_tag(block, "VersionId").expect("vid");
    assert_eq!(
      send_signed(
        addr,
        &host,
        "DELETE",
        &format!("/ver-bkt/{k}?versionId={vid}"),
        creds,
        &[],
        b""
      )
      .await
      .status,
      204
    );
    cursor = &block["<Version>".len()..];
  }
  assert_eq!(
    send_signed(addr, &host, "DELETE", "/ver-bkt", creds, &[], b"")
      .await
      .status,
    204
  );

  stop.trigger();
  let _ = srv.await;
  sleep(Duration::from_millis(10)).await;
}
