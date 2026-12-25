//! Concurrency tests for If-None-Match/If-Match races, Range 416 boundaries, and abort blob release.

mod common;

use std::net::SocketAddr;

use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_s3_gateway::{
  S3GatewayCfg, bind_s3_gateway,
  meta::{mp_part_range, mp_upload_key},
};
use anydb_spi_kv::{KeyRange, KvStore};
use anydb_spi_obj::{ListPageReq, ObjStore};
use anydb_spi_type::{EngineId, EngineMask};
use anydb_tenant::TenantPlane;
use common::{HttpResp, SignedHttpReq, send_req, setup_tenant_owner};
use hio::spawn_local;

struct TenantSetup {
  tenant_id: anydb_spi_type::TenantId,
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

#[hio::test]
async fn s3_gateway_concurrency_races_range416_and_abort_blob_release() {
  let kv = MemKvStore::new();
  let obj = MemObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (tid, _owner_session, ak, sk) =
    setup_tenant_owner(&plane, "adv-org", "adv", b"secret-adv-1").await;
  let t1 = TenantSetup {
    tenant_id: tid,
    ak,
    sk,
  };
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
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  let host = addr.to_string();

  // 3. Concurrent If-None-Match: * and If-Match race (inline <=16KiB AND out-of-line >16KiB).
  assert_eq!(
    send_signed(addr, &host, "PUT", "/race-bkt", t1.creds(), b"")
      .await
      .status,
    200
  );
  let race_res = plane
    .resource_by_name(t1.tenant_id, "default", EngineId::S3.get(), "race-bkt")
    .await
    .unwrap()
    .unwrap();
  let race_prefix = format!(
    "tenant/{}/bucket/{}/",
    t1.tenant_id.get(),
    race_res.resource_id
  );

  // 3a. Concurrent If-None-Match: * on inline key.
  {
    let (ak, sk, h) = (t1.ak.clone(), t1.sk.clone(), host.clone());
    let f1 = spawn_local(async move {
      send_req(SignedHttpReq {
        addr,
        host: &h,
        method: "PUT",
        target: "/race-bkt/inm-inline.bin",
        ak: &ak,
        sk: &sk,
        extra_headers: &[("If-None-Match", "*")],
        body: b"winner-1",
      })
      .await
      .status
    });
    let (ak2, sk2, h2) = (t1.ak.clone(), t1.sk.clone(), host.clone());
    let f2 = spawn_local(async move {
      send_req(SignedHttpReq {
        addr,
        host: &h2,
        method: "PUT",
        target: "/race-bkt/inm-inline.bin",
        ak: &ak2,
        sk: &sk2,
        extra_headers: &[("If-None-Match", "*")],
        body: b"winner-2",
      })
      .await
      .status
    });
    let mut statuses = [f1.await.unwrap(), f2.await.unwrap()];
    statuses.sort_unstable();
    assert_eq!(
      statuses,
      [200, 412],
      "concurrent If-None-Match inline race must have 1 winner & 1 412"
    );
  }

  // 3b. Concurrent If-None-Match: * on >16KiB object -> exactly 1 winner, 1 412, and zero leaked blobs!
  let big_a = vec![0xAAu8; 24 * 1024];
  let big_b = vec![0xBBu8; 24 * 1024];
  {
    let (ak, sk, h, ba) = (t1.ak.clone(), t1.sk.clone(), host.clone(), big_a.clone());
    let f1 = spawn_local(async move {
      send_req(SignedHttpReq {
        addr,
        host: &h,
        method: "PUT",
        target: "/race-bkt/inm-large.bin",
        ak: &ak,
        sk: &sk,
        extra_headers: &[("If-None-Match", "*")],
        body: &ba,
      })
      .await
      .status
    });
    let (ak2, sk2, h2, bb) = (t1.ak.clone(), t1.sk.clone(), host.clone(), big_b.clone());
    let f2 = spawn_local(async move {
      send_req(SignedHttpReq {
        addr,
        host: &h2,
        method: "PUT",
        target: "/race-bkt/inm-large.bin",
        ak: &ak2,
        sk: &sk2,
        extra_headers: &[("If-None-Match", "*")],
        body: &bb,
      })
      .await
      .status
    });
    let mut statuses = [f1.await.unwrap(), f2.await.unwrap()];
    statuses.sort_unstable();
    assert_eq!(
      statuses,
      [200, 412],
      "concurrent If-None-Match large race must have 1 winner & 1 412"
    );
  }
  assert_eq!(
    obj
      .list_page(&ListPageReq::prefix(&race_prefix, 100))
      .await
      .unwrap()
      .item_li
      .len(),
    1
  );

  // 3c. Concurrent If-Match: <etag> race on existing >16KiB object -> 1 winner, 1 412, 1 live blob!
  let etag_large = send_signed(
    addr,
    &host,
    "HEAD",
    "/race-bkt/inm-large.bin",
    t1.creds(),
    b"",
  )
  .await
  .header("etag")
  .unwrap()
  .to_owned();
  let big_c = vec![0xCCu8; 28 * 1024];
  let big_d = vec![0xDDu8; 28 * 1024];
  {
    let (ak, sk, h, et, bc) = (
      t1.ak.clone(),
      t1.sk.clone(),
      host.clone(),
      etag_large.clone(),
      big_c.clone(),
    );
    let f1 = spawn_local(async move {
      send_req(SignedHttpReq {
        addr,
        host: &h,
        method: "PUT",
        target: "/race-bkt/inm-large.bin",
        ak: &ak,
        sk: &sk,
        extra_headers: &[("If-Match", &et)],
        body: &bc,
      })
      .await
      .status
    });
    let (ak2, sk2, h2, et2, bd) = (
      t1.ak.clone(),
      t1.sk.clone(),
      host.clone(),
      etag_large.clone(),
      big_d.clone(),
    );
    let f2 = spawn_local(async move {
      send_req(SignedHttpReq {
        addr,
        host: &h2,
        method: "PUT",
        target: "/race-bkt/inm-large.bin",
        ak: &ak2,
        sk: &sk2,
        extra_headers: &[("If-Match", &et2)],
        body: &bd,
      })
      .await
      .status
    });
    let mut statuses = [f1.await.unwrap(), f2.await.unwrap()];
    statuses.sort_unstable();
    assert_eq!(
      statuses,
      [200, 412],
      "concurrent If-Match large race must have 1 winner & 1 412"
    );
  }
  assert_eq!(
    obj
      .list_page(&ListPageReq::prefix(&race_prefix, 100))
      .await
      .unwrap()
      .item_li
      .len(),
    1
  );
  let cur_large = send_signed(
    addr,
    &host,
    "GET",
    "/race-bkt/inm-large.bin",
    t1.creds(),
    b"",
  )
  .await;
  assert_eq!(cur_large.status, 200);
  assert!(cur_large.body == big_c || cur_large.body == big_d);

  // 4. Out-of-bounds Range 416 cases (0-byte object, start==len, start>end, -0, malformed).
  assert_eq!(
    send_signed(addr, &host, "PUT", "/race-bkt/empty.bin", t1.creds(), b"")
      .await
      .status,
    200
  );
  let r_empty = send_signed_hdrs(
    addr,
    &host,
    "GET",
    "/race-bkt/empty.bin",
    t1.creds(),
    &[("Range", "bytes=0-0")],
  )
  .await;
  assert_eq!(r_empty.status, 416);
  assert_eq!(r_empty.header("content-range"), Some("bytes */0"));

  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/race-bkt/small.bin",
      t1.creds(),
      b"0123456789"
    )
    .await
    .status,
    200
  );
  for bad_range in ["bytes=10-", "bytes=8-3", "bytes=-0", "bytes=abc-def"] {
    let r = send_signed_hdrs(
      addr,
      &host,
      "GET",
      "/race-bkt/small.bin",
      t1.creds(),
      &[("Range", bad_range)],
    )
    .await;
    assert_eq!(r.status, 416, "range {bad_range} must return 416");
    assert_eq!(r.header("content-range"), Some("bytes */10"));
  }
  let r_big_oob = send_signed_hdrs(
    addr,
    &host,
    "GET",
    "/race-bkt/inm-large.bin",
    t1.creds(),
    &[("Range", "bytes=28672-")],
  )
  .await;
  assert_eq!(r_big_oob.status, 416);
  assert_eq!(r_big_oob.header("content-range"), Some("bytes */28672"));

  // 5. Multipart Abort releases BOTH ObjStore part blobs and KV upload/part metadata!
  let blobs_before = obj
    .list_page(&ListPageReq::prefix(&race_prefix, 100))
    .await
    .unwrap()
    .item_li
    .len();
  let init_mp = send_signed(
    addr,
    &host,
    "POST",
    "/race-bkt/abort-release.bin?uploads",
    t1.creds(),
    b"",
  )
  .await;
  assert_eq!(init_mp.status, 200);
  let uid_s = init_mp.body_str().find("<UploadId>").unwrap() + "<UploadId>".len();
  let uid_e = init_mp.body_str()[uid_s..].find("</UploadId>").unwrap() + uid_s;
  let abort_uid = init_mp.body_str()[uid_s..uid_e].to_owned();

  let part_20k = vec![0x77u8; 20 * 1024];
  let up1 = send_signed(
    addr,
    &host,
    "PUT",
    &format!("/race-bkt/abort-release.bin?partNumber=1&uploadId={abort_uid}"),
    t1.creds(),
    &part_20k,
  )
  .await;
  assert_eq!(up1.status, 200);
  let up2 = send_signed(
    addr,
    &host,
    "PUT",
    &format!("/race-bkt/abort-release.bin?partNumber=2&uploadId={abort_uid}"),
    t1.creds(),
    &part_20k,
  )
  .await;
  assert_eq!(up2.status, 200);
  let blobs_during = obj
    .list_page(&ListPageReq::prefix(&race_prefix, 100))
    .await
    .unwrap()
    .item_li
    .len();
  assert_eq!(
    blobs_during,
    blobs_before + 2,
    "2 >16KiB parts must be stored in ObjStore before abort"
  );

  assert_eq!(
    send_signed(
      addr,
      &host,
      "DELETE",
      &format!("/race-bkt/abort-release.bin?uploadId={abort_uid}"),
      t1.creds(),
      b""
    )
    .await
    .status,
    204
  );
  let blobs_after = obj
    .list_page(&ListPageReq::prefix(&race_prefix, 100))
    .await
    .unwrap()
    .item_li
    .len();
  assert_eq!(
    blobs_after, blobs_before,
    "abort must delete all part blobs from ObjStore"
  );

  assert!(
    kv.get(&mp_upload_key(race_res.resource_id, &abort_uid), None, None)
      .await
      .unwrap()
      .is_none()
  );
  let (ps, pe) = mp_part_range(race_res.resource_id, &abort_uid);
  assert!(
    kv.scan(&KeyRange::forward(ps, pe, 16), None, None)
      .await
      .unwrap()
      .is_empty()
  );

  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      &format!("/race-bkt/abort-release.bin?uploadId={abort_uid}"),
      t1.creds(),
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
      "PUT",
      &format!("/race-bkt/abort-release.bin?partNumber=3&uploadId={abort_uid}"),
      t1.creds(),
      b"late"
    )
    .await
    .status,
    404
  );

  stop.trigger();
  let _ = srv.await;
}
