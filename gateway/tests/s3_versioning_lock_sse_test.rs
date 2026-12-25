//! E2E tests for S3 versioning, UploadPartCopy, multipart listing pagination, lifecycle,
//! Object Lock (retention + legal hold), bucket encryption, and SSE-C (single & multipart).

use core::{str::from_utf8, time::Duration};
use std::net::SocketAddr;

use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_obj_s3::key::object_current_key;
use anydb_s3_gateway::{
  BoundS3Server, S3GatewayCfg, SigV4SignReq, bind_s3_gateway, provision_s3_credential,
  sign_sigv4_headers,
};
use anydb_spi_kv::KvStore;
use anydb_spi_obj::{ListPageReq, ObjStore};
use anydb_spi_tenant::{AuthSession, CapMask, TriggerCtx};
use anydb_spi_type::{EngineId, EngineMask, PrincipalId, TenantId};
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
    from_utf8(&self.body).expect("utf8")
  }
}

fn xml_tag(xml: &str, tag: &str) -> Option<String> {
  let open = format!("<{tag}>");
  let close = format!("</{tag}>");
  let s = xml.find(&open)? + open.len();
  let e = xml[s..].find(&close)? + s;
  Some(xml[s..e].to_owned())
}

async fn send_signed(
  addr: SocketAddr,
  host: &str,
  method: &str,
  target: &str,
  creds: (&str, &[u8]),
  extra: &[(&str, &str)],
  body: &[u8],
) -> HttpResp {
  let (path, raw_query) = target.split_once('?').unwrap_or((target, ""));
  let (auth, amz_date, payload_hash) = sign_sigv4_headers(&SigV4SignReq {
    method,
    host,
    path,
    raw_query,
    access_key: creds.0,
    secret: creds.1,
    region: "us-east-1",
    body,
  })
  .expect("sign");
  let mut head = format!(
    "{method} {target} HTTP/1.1\r\nHost: {host}\r\nAuthorization: {auth}\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: {payload_hash}\r\nContent-Length: {}\r\nConnection: close\r\n",
    body.len()
  );
  for (k, v) in extra {
    head.push_str(&format!("{k}: {v}\r\n"));
  }
  head.push_str("\r\n");
  let mut wire = head.into_bytes();
  wire.extend_from_slice(body);

  let mut stream = TcpStream::connect(current_net_core(), addr)
    .await
    .expect("connect");
  let mut off = 0usize;
  while off < wire.len() {
    let chunk = LocalBuf::from_vec(wire[off..].to_vec());
    let (res, _) = stream.write(chunk).await;
    let n = res.expect("write");
    assert!(n > 0);
    off += n;
  }

  let mut raw = Vec::new();
  let resp = loop {
    let (res, buf) = stream.read(vec![0u8; 64 * 1024]).await;
    let n = res.expect("read");
    assert!(n > 0, "unexpected EOF");
    raw.extend_from_slice(&buf[..n]);
    if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
      let head_str = from_utf8(&raw[..hdr_end]).expect("utf8 head");
      let mut lines = head_str.split("\r\n");
      let status = lines
        .next()
        .expect("status")
        .split_whitespace()
        .nth(1)
        .expect("code")
        .parse::<u16>()
        .expect("u16");
      let mut headers = Vec::new();
      let mut content_len = None;
      for line in lines {
        if let Some((k, v)) = line.split_once(':') {
          let kt = k.trim().to_owned();
          let vt = v.trim().to_owned();
          if kt.eq_ignore_ascii_case("content-length") {
            content_len = vt.parse::<usize>().ok();
          }
          headers.push((kt, vt));
        }
      }
      let body_start = hdr_end + 4;
      if method == "HEAD" || status == 204 || status == 304 {
        break HttpResp {
          status,
          headers,
          body: Vec::new(),
        };
      }
      let cl = content_len.unwrap_or(0);
      while raw.len() < body_start + cl {
        let (r, b) = stream.read(vec![0u8; 64 * 1024]).await;
        let m = r.expect("read body");
        assert!(m > 0);
        raw.extend_from_slice(&b[..m]);
      }
      break HttpResp {
        status,
        headers,
        body: raw[body_start..body_start + cl].to_vec(),
      };
    }
  };
  let _ = stream.close().await;
  resp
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
  let meta = plane
    .create_tenant(TenantId::ROOT, TenantId::ROOT, "ver-org", Some("verorg"))
    .await
    .expect("tenant");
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
    .create_principal(&admin, "owner", CapMask::ALL)
    .await
    .expect("principal");
  let sk = b"test-secret-key-version-lock".to_vec();
  let (ak, _) = provision_s3_credential(&plane, &admin, p.principal_id, &sk)
    .await
    .expect("cred");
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

#[hio::test]
async fn lifecycle_object_lock_encryption_and_ssec_at_rest() {
  let (kv, obj, plane, tid, addr, ak, sk, stop, bound) = setup_gateway().await;
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  let host = addr.to_string();
  let creds = (ak.as_str(), sk.as_slice());

  // Object-lock enabled bucket auto-enables versioning.
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/sec-bkt",
      creds,
      &[("x-amz-bucket-object-lock-enabled", "true")],
      b""
    )
    .await
    .status,
    200
  );
  assert!(
    send_signed(addr, &host, "GET", "/sec-bkt?object-lock", creds, &[], b"")
      .await
      .body_str()
      .contains("<ObjectLockEnabled>Enabled</ObjectLockEnabled>")
  );

  // Lifecycle validation (Days: 0 -> 400 InvalidArgument) + CRUD.
  let bad_lc = b"<LifecycleConfiguration><Rule><ID>r0</ID><Status>Enabled</Status><Expiration><Days>0</Days></Expiration></Rule></LifecycleConfiguration>";
  assert_eq!(
    send_signed(addr, &host, "PUT", "/sec-bkt?lifecycle", creds, &[], bad_lc)
      .await
      .status,
    400
  );
  let ok_lc = b"<LifecycleConfiguration><Rule><ID>expire-logs</ID><Filter><Prefix>logs/</Prefix></Filter><Status>Enabled</Status><Expiration><Days>30</Days></Expiration></Rule></LifecycleConfiguration>";
  assert_eq!(
    send_signed(addr, &host, "PUT", "/sec-bkt?lifecycle", creds, &[], ok_lc)
      .await
      .status,
    200
  );
  assert!(
    send_signed(addr, &host, "GET", "/sec-bkt?lifecycle", creds, &[], b"")
      .await
      .body_str()
      .contains("<Days>30</Days>")
  );
  assert_eq!(
    send_signed(addr, &host, "DELETE", "/sec-bkt?lifecycle", creds, &[], b"")
      .await
      .status,
    204
  );

  // Retention GOVERNANCE + Legal Hold delete protection + bypass + DeleteObjects partial error.
  let p_gov = send_signed(
    addr,
    &host,
    "PUT",
    "/sec-bkt/locked.txt",
    creds,
    &[
      ("x-amz-object-lock-mode", "GOVERNANCE"),
      (
        "x-amz-object-lock-retain-until-date",
        "2099-01-01T00:00:00Z",
      ),
      ("x-amz-object-lock-legal-hold", "ON"),
    ],
    b"locked-data",
  )
  .await;
  assert_eq!(p_gov.status, 200);
  let vid_gov = p_gov
    .header("x-amz-version-id")
    .expect("vid_gov")
    .to_owned();

  // Put unlocked object too.
  let p_free = send_signed(
    addr,
    &host,
    "PUT",
    "/sec-bkt/free.txt",
    creds,
    &[],
    b"free-data",
  )
  .await;
  let vid_free = p_free
    .header("x-amz-version-id")
    .expect("vid_free")
    .to_owned();

  // Direct version delete blocked by Legal Hold even with bypass; batch DeleteObjects returns partial Error + Deleted.
  assert_eq!(
    send_signed(
      addr,
      &host,
      "DELETE",
      &format!("/sec-bkt/locked.txt?versionId={vid_gov}"),
      creds,
      &[("x-amz-bypass-governance-retention", "true")],
      b""
    )
    .await
    .status,
    403
  );
  let batch_xml = format!(
    "<Delete><Object><Key>locked.txt</Key><VersionId>{vid_gov}</VersionId></Object><Object><Key>free.txt</Key><VersionId>{vid_free}</VersionId></Object></Delete>"
  );
  let batch_resp = send_signed(
    addr,
    &host,
    "POST",
    "/sec-bkt?delete",
    creds,
    &[],
    batch_xml.as_bytes(),
  )
  .await;
  assert_eq!(batch_resp.status, 200);
  assert!(
    batch_resp
      .body_str()
      .contains("<Deleted><Key>free.txt</Key>")
  );
  assert!(
    batch_resp
      .body_str()
      .contains("<Error><Key>locked.txt</Key><Code>AccessDenied</Code>")
  );

  // Turn Legal Hold OFF -> still blocked without bypass, allowed WITH bypass!
  let lh_off = b"<LegalHold><Status>OFF</Status></LegalHold>";
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      &format!("/sec-bkt/locked.txt?legal-hold&versionId={vid_gov}"),
      creds,
      &[],
      lh_off
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "DELETE",
      &format!("/sec-bkt/locked.txt?versionId={vid_gov}"),
      creds,
      &[],
      b""
    )
    .await
    .status,
    403
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "DELETE",
      &format!("/sec-bkt/locked.txt?versionId={vid_gov}"),
      creds,
      &[("x-amz-bypass-governance-retention", "true")],
      b""
    )
    .await
    .status,
    204
  );

  // Default bucket encryption + SSE-C single & multipart + at-rest ciphertext verification.
  let enc_xml = b"<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>";
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/sec-bkt?encryption",
      creds,
      &[],
      enc_xml
    )
    .await
    .status,
    200
  );
  let p_sse = send_signed(
    addr,
    &host,
    "PUT",
    "/sec-bkt/default-sse.txt",
    creds,
    &[],
    b"sse-s3",
  )
  .await;
  assert_eq!(p_sse.header("x-amz-server-side-encryption"), Some("AES256"));

  let k1 = "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio=";
  let md1 = "SaaDheEjzuynJH8eW6AEpQ==";
  let k2 = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=";
  let md2 = "UhbdzFjo2t5SVgded/ZC2g==";
  let secret_msg = b"TOP-SECRET-SSEC-PLAINTEXT-VALUE!";

  // Mismatched MD5 rejected on PUT (400); valid SSE-C PUT hides plaintext in KV/ObjStore!
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/sec-bkt/ssec.bin",
      creds,
      &[
        ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
        ("x-amz-server-side-encryption-customer-key", k1),
        ("x-amz-server-side-encryption-customer-key-MD5", md2),
      ],
      secret_msg,
    )
    .await
    .status,
    400
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/sec-bkt/ssec.bin",
      creds,
      &[
        ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
        ("x-amz-server-side-encryption-customer-key", k1),
        ("x-amz-server-side-encryption-customer-key-MD5", md1),
      ],
      secret_msg,
    )
    .await
    .status,
    200
  );

  // Verify raw KV row does NOT contain plaintext bytes!
  let sec_res = plane
    .resource_by_name(tid, "default", EngineId::S3.get(), "sec-bkt")
    .await
    .unwrap()
    .unwrap();
  let raw_kv = kv
    .get(
      &object_current_key(sec_res.resource_id, "ssec.bin"),
      None,
      None,
    )
    .await
    .unwrap()
    .unwrap();
  assert!(!raw_kv.windows(secret_msg.len()).any(|w| w == secret_msg));

  // Missing key on GET -> 400; wrong key -> 403; right key + Range -> 206; GetObjectAttributes -> ObjectSize.
  assert_eq!(
    send_signed(addr, &host, "GET", "/sec-bkt/ssec.bin", creds, &[], b"")
      .await
      .status,
    400
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      "/sec-bkt/ssec.bin",
      creds,
      &[
        ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
        ("x-amz-server-side-encryption-customer-key", k2),
        ("x-amz-server-side-encryption-customer-key-MD5", md2),
      ],
      b"",
    )
    .await
    .status,
    403
  );
  let r_ssec = send_signed(
    addr,
    &host,
    "GET",
    "/sec-bkt/ssec.bin",
    creds,
    &[
      ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
      ("x-amz-server-side-encryption-customer-key", k1),
      ("x-amz-server-side-encryption-customer-key-MD5", md1),
      ("Range", "bytes=4-9"),
    ],
    b"",
  )
  .await;
  assert_eq!(r_ssec.status, 206);
  assert_eq!(r_ssec.body, b"SECRET");

  let attrs = send_signed(
    addr,
    &host,
    "GET",
    "/sec-bkt/ssec.bin?attributes",
    creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(attrs.status, 200);
  assert!(
    attrs
      .body_str()
      .contains(&format!("<ObjectSize>{}</ObjectSize>", secret_msg.len()))
  );

  // Large SSE-C MultipartUpload (> 16KiB out-of-line in ObjStore) without resending key on Complete!
  let init_mp = send_signed(
    addr,
    &host,
    "POST",
    "/sec-bkt/mp-ssec.bin?uploads",
    creds,
    &[
      ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
      ("x-amz-server-side-encryption-customer-key", k1),
      ("x-amz-server-side-encryption-customer-key-MD5", md1),
    ],
    b"",
  )
  .await;
  assert_eq!(init_mp.status, 200);
  let uid = xml_tag(init_mp.body_str(), "UploadId").expect("uid");
  let part1 = vec![0x7au8; 20 * 1024];
  let up1 = send_signed(
    addr,
    &host,
    "PUT",
    &format!("/sec-bkt/mp-ssec.bin?partNumber=1&uploadId={uid}"),
    creds,
    &[
      ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
      ("x-amz-server-side-encryption-customer-key", k1),
      ("x-amz-server-side-encryption-customer-key-MD5", md1),
    ],
    &part1,
  )
  .await;
  assert_eq!(up1.status, 200);
  let et1 = up1.header("etag").expect("et1").to_owned();
  let comp = format!(
    "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{et1}</ETag></Part></CompleteMultipartUpload>"
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "POST",
      &format!("/sec-bkt/mp-ssec.bin?uploadId={uid}"),
      creds,
      &[],
      comp.as_bytes()
    )
    .await
    .status,
    200
  );

  // Confirm stored ObjStore blob is sealed (not 0x7a repeated plaintext).
  let page = obj.list_page(&ListPageReq::prefix("", 100)).await.unwrap();
  assert!(!page.item_li.is_empty());
  for item in &page.item_li {
    let data = obj.get(&item.key).await.unwrap().data;
    assert!(!data.windows(64).any(|w| w.iter().all(|&b| b == 0x7a)));
  }

  let get_mp_ssec = send_signed(
    addr,
    &host,
    "GET",
    "/sec-bkt/mp-ssec.bin",
    creds,
    &[
      ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
      ("x-amz-server-side-encryption-customer-key", k1),
      ("x-amz-server-side-encryption-customer-key-MD5", md1),
    ],
    b"",
  )
  .await;
  assert_eq!(get_mp_ssec.status, 200);
  assert_eq!(get_mp_ssec.body, part1);

  stop.trigger();
  let _ = srv.await;
  sleep(Duration::from_millis(10)).await;
}
