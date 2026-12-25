//! E2E tests for S3 lifecycle, Object Lock (retention + legal hold), bucket encryption, and SSE-C.

mod common;

use core::time::Duration;
use std::net::SocketAddr;

use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_obj_s3::key::object_current_key;
use anydb_s3_gateway::{BoundS3Server, S3GatewayCfg, bind_s3_gateway};
use anydb_spi_kv::KvStore;
use anydb_spi_obj::{ListPageReq, ObjStore};
use anydb_spi_type::{EngineId, EngineMask, TenantId};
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
