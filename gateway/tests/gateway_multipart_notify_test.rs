//! E2E tests for S3 bucket notifications, ListObjectsV2, multipart uploads, DeleteObjects, and restart.

mod common;

use core::{
  pin::pin,
  task::{Context, Poll, Waker},
  time::Duration,
};

use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_rel_sys::{OUTBOX_SCHEMA, OutboxEntry};
use anydb_s3_gateway::{S3GatewayCfg, bind_s3_gateway, uri_encode};
use anydb_spi_kv::{KeyRange, KvStore};
use anydb_spi_rel::{RelRow, SpiRowCodec};
use anydb_spi_tenant::sys_table_id;
use anydb_spi_type::{EngineId, EngineMask, RowCodec, RowScratch, TenantId};
use anydb_tenant::TenantPlane;
use common::{send_signed, setup_tenant_owner};
use hio::{spawn_local, time::sleep};

struct TenantSetup {
  tenant_id: TenantId,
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
  let (tenant_id, _owner_session, ak, sk) = setup_tenant_owner(plane, name, slug, secret).await;
  TenantSetup { tenant_id, ak, sk }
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
async fn s3_gateway_notifications_listing_multipart_and_restart_durability() {
  let kv = MemKvStore::new();
  let obj = MemObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let t1 = setup_tenant(&plane, "acme", "acme", b"secret-acme-1").await;
  let t2 = setup_tenant(&plane, "globex", "globex", b"secret-globex-2").await;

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

  assert_eq!(
    send_signed(addr1, &host1, "PUT", "/shared", t1.creds(), &[], b"")
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(addr1, &host1, "PUT", "/shared", t2.creds(), &[], b"")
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
      &[],
      b"tenant2-secret"
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(addr1, &host1, "PUT", "/t1-only", t1.creds(), &[], b"")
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
      &[],
      b"keep"
    )
    .await
    .status,
    200
  );

  // 5. Bucket Notification Configuration & Transactional Event Staging.
  let notify_xml = br#"<NotificationConfiguration><CloudFunctionConfiguration><Id>n1</Id><Filter><S3Key><FilterRule><Name>prefix</Name><Value>events/</Value></FilterRule></S3Key></Filter><Event>s3:ObjectCreated:*</Event><Event>s3:ObjectRemoved:Delete</Event><CloudFunction>/ops/handle</CloudFunction></CloudFunctionConfiguration></NotificationConfiguration>"#;
  assert_eq!(
    send_signed(
      addr1,
      &host1,
      "PUT",
      "/shared?notification",
      t1.creds(),
      &[],
      notify_xml
    )
    .await
    .status,
    200
  );
  let get_notif = send_signed(
    addr1,
    &host1,
    "GET",
    "/shared?notification",
    t1.creds(),
    &[],
    b"",
  )
  .await;
  assert_eq!(get_notif.status, 200);
  assert!(get_notif.body_str().contains("/ops/handle"));

  assert_eq!(
    send_signed(
      addr1,
      &host1,
      "PUT",
      "/shared/events/item.json",
      t1.creds(),
      &[],
      b"{}"
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(
      addr1,
      &host1,
      "DELETE",
      "/shared/events/item.json",
      t1.creds(),
      &[],
      b""
    )
    .await
    .status,
    204
  );
  let outbox_ev = decode_outbox_entries(&kv, t1.tenant_id);
  assert!(
    outbox_ev
      .iter()
      .any(|(p, k)| p == "s3/shared/events/item.json" && k == "put")
  );
  assert!(
    outbox_ev
      .iter()
      .any(|(p, k)| p == "s3/shared/events/item.json" && k == "delete")
  );

  // 6. ListObjectsV2 with prefix, delimiter, CommonPrefixes, and continuation-token.
  for key in [
    "logs/2025/a.log",
    "logs/2025/b.log",
    "logs/2026/c.log",
    "logs/root.log",
  ] {
    assert_eq!(
      send_signed(
        addr1,
        &host1,
        "PUT",
        &format!("/shared/{key}"),
        t1.creds(),
        &[],
        b"x"
      )
      .await
      .status,
      200
    );
  }
  let lv2_p1 = send_signed(
    addr1,
    &host1,
    "GET",
    "/shared?list-type=2&prefix=logs%2F&delimiter=%2F&max-keys=2",
    t1.creds(),
    &[],
    b"",
  )
  .await;
  assert_eq!(lv2_p1.status, 200);
  assert!(lv2_p1.body_str().contains("<Prefix>logs/2025/</Prefix>"));
  assert!(lv2_p1.body_str().contains("<Prefix>logs/2026/</Prefix>"));
  assert!(
    lv2_p1
      .body_str()
      .contains("<IsTruncated>true</IsTruncated>")
  );
  let tok_s =
    lv2_p1.body_str().find("<NextContinuationToken>").unwrap() + "<NextContinuationToken>".len();
  let tok_e = lv2_p1.body_str()[tok_s..]
    .find("</NextContinuationToken>")
    .unwrap()
    + tok_s;
  let tok = &lv2_p1.body_str()[tok_s..tok_e];
  let lv2_p2 = send_signed(
    addr1,
    &host1,
    "GET",
    &format!(
      "/shared?list-type=2&prefix=logs%2F&delimiter=%2F&max-keys=2&continuation-token={}",
      uri_encode(tok, true)
    ),
    t1.creds(),
    &[],
    b"",
  )
  .await;
  assert_eq!(lv2_p2.status, 200);
  assert!(lv2_p2.body_str().contains("<Key>logs/root.log</Key>"));
  assert!(
    lv2_p2
      .body_str()
      .contains("<IsTruncated>false</IsTruncated>")
  );

  // 7. Multipart Upload + Complete + Abort + DeleteObjects + DeleteBucket BucketNotEmpty.
  let init_mp = send_signed(
    addr1,
    &host1,
    "POST",
    "/shared/events/mp.bin?uploads",
    t1.creds(),
    &[],
    b"",
  )
  .await;
  assert_eq!(init_mp.status, 200);
  let uid_s = init_mp.body_str().find("<UploadId>").unwrap() + "<UploadId>".len();
  let uid_e = init_mp.body_str()[uid_s..].find("</UploadId>").unwrap() + uid_s;
  let upload_id = &init_mp.body_str()[uid_s..uid_e];

  let p1_data = vec![0x55u8; 20 * 1024];
  let p2_data = vec![0x66u8; 10 * 1024];
  let up1 = send_signed(
    addr1,
    &host1,
    "PUT",
    &format!("/shared/events/mp.bin?partNumber=1&uploadId={upload_id}"),
    t1.creds(),
    &[],
    &p1_data,
  )
  .await;
  assert_eq!(up1.status, 200);
  let et1 = up1.header("etag").unwrap().trim_matches('"').to_owned();
  let up2 = send_signed(
    addr1,
    &host1,
    "PUT",
    &format!("/shared/events/mp.bin?partNumber=2&uploadId={upload_id}"),
    t1.creds(),
    &[],
    &p2_data,
  )
  .await;
  assert_eq!(up2.status, 200);
  let et2 = up2.header("etag").unwrap().trim_matches('"').to_owned();

  let list_parts = send_signed(
    addr1,
    &host1,
    "GET",
    &format!("/shared/events/mp.bin?uploadId={upload_id}"),
    t1.creds(),
    &[],
    b"",
  )
  .await;
  assert_eq!(list_parts.status, 200);
  assert!(list_parts.body_str().contains("<PartNumber>1</PartNumber>"));
  assert!(list_parts.body_str().contains("<PartNumber>2</PartNumber>"));

  let comp_xml = format!(
    "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{et1}</ETag></Part><Part><PartNumber>2</PartNumber><ETag>{et2}</ETag></Part></CompleteMultipartUpload>"
  );
  assert_eq!(
    send_signed(
      addr1,
      &host1,
      "POST",
      &format!("/shared/events/mp.bin?uploadId={upload_id}"),
      t1.creds(),
      &[],
      comp_xml.as_bytes()
    )
    .await
    .status,
    200
  );
  let mp_outbox = decode_outbox_entries(&kv, t1.tenant_id);
  assert!(
    mp_outbox
      .iter()
      .any(|(p, k)| p == "s3/shared/events/mp.bin" && k == "complete_multipart")
  );

  // AbortMultipartUpload cleans up upload and parts.
  let abort_init = send_signed(
    addr1,
    &host1,
    "POST",
    "/shared/aborted.bin?uploads",
    t1.creds(),
    &[],
    b"",
  )
  .await;
  let ab_s = abort_init.body_str().find("<UploadId>").unwrap() + "<UploadId>".len();
  let ab_e = abort_init.body_str()[ab_s..].find("</UploadId>").unwrap() + ab_s;
  let abort_id = &abort_init.body_str()[ab_s..ab_e];
  assert_eq!(
    send_signed(
      addr1,
      &host1,
      "PUT",
      &format!("/shared/aborted.bin?partNumber=1&uploadId={abort_id}"),
      t1.creds(),
      &[],
      &p1_data
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(
      addr1,
      &host1,
      "DELETE",
      &format!("/shared/aborted.bin?uploadId={abort_id}"),
      t1.creds(),
      &[],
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
      &format!("/shared/aborted.bin?uploadId={abort_id}"),
      t1.creds(),
      &[],
      b""
    )
    .await
    .status,
    404
  );

  let del_nonempty = send_signed(addr1, &host1, "DELETE", "/shared", t1.creds(), &[], b"").await;
  assert_eq!(del_nonempty.status, 409);
  assert!(
    del_nonempty
      .body_str()
      .contains("<Code>BucketNotEmpty</Code>")
  );

  assert_eq!(
    send_signed(
      addr1,
      &host1,
      "POST",
      "/t1-only?delete",
      t1.creds(),
      &[],
      b"<Delete><Object><Key>doc.txt</Key></Object></Delete>"
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(addr1, &host1, "DELETE", "/t1-only", t1.creds(), &[], b"")
      .await
      .status,
    204
  );

  // 8. Restart gateway over preserved KV + ObjStore and verify durability!
  stop1.trigger();
  let _ = srv1.await;
  sleep(Duration::from_millis(20)).await;

  let stop2 = Shutdown::new();
  let bound2 = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr2"),
    kv.clone(),
    obj.clone(),
    cfg,
    stop2.clone(),
  )
  .expect("bind gateway 2");
  let addr2 = bound2.local_addr().expect("local addr 2");
  let srv2 = spawn_local(async move {
    let _ = bound2.serve().await;
  });
  let host2 = addr2.to_string();

  let mp_get = send_signed(
    addr2,
    &host2,
    "GET",
    "/shared/events/mp.bin",
    t1.creds(),
    &[],
    b"",
  )
  .await;
  assert_eq!(mp_get.status, 200);
  assert_eq!(mp_get.body.len(), 30 * 1024);
  assert_eq!(&mp_get.body[..20 * 1024], p1_data.as_slice());
  assert_eq!(&mp_get.body[20 * 1024..], p2_data.as_slice());
  assert_eq!(
    send_signed(
      addr2,
      &host2,
      "GET",
      "/shared/secret.txt",
      t2.creds(),
      &[],
      b""
    )
    .await
    .body,
    b"tenant2-secret"
  );

  // Disabling S3 engine on Tenant 2 immediately blocks requests.
  plane
    .mutate_tenant(TenantId::ROOT, t2.tenant_id, |m| {
      m.engine_mask &= !EngineMask::one(EngineId::S3).expect("s3").raw();
    })
    .await
    .unwrap();
  let t2_blocked = send_signed(
    addr2,
    &host2,
    "GET",
    "/shared/secret.txt",
    t2.creds(),
    &[],
    b"",
  )
  .await;
  assert_eq!(t2_blocked.status, 403);
  assert!(t2_blocked.body_str().contains("<Code>AccessDenied</Code>"));

  stop2.trigger();
  let _ = srv2.await;
}
