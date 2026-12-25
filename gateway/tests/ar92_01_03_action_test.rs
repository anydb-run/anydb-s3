//! Regression tests for AR92_01 (DeleteObjects per-key auth + single CFG_POLICY read) and
//! AR92_03 (exact S3 Action wiring for GetObjectVersion, tagging/attributes, CopyObject, bypass).

mod common;

use core::cell::{Cell, RefCell};
use std::rc::Rc;

use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_s3_gateway::{
  CAP_S3_DELETE, S3GatewayCfg, bind_s3_gateway, meta::bucket_cfg_key, provision_s3_credential,
};
use anydb_spi_kv::{
  CdcCursor, CdcPage, CdcSource, KeyRange, KvBatch, KvPair, KvResult, KvStore, ScanStatus,
  ShardFence, VersionedVal, WriteItem,
};
use anydb_spi_tenant::CapMask;
use anydb_spi_type::{DeadlineMs, EngineId, EngineMask, Epoch, HlcTs};
use anydb_tenant::TenantPlane;
use common::{send_signed, setup_tenant_owner, xml_tag};
use hio::spawn_local;

#[derive(Clone)]
struct PolicyCountKvStore {
  inner: MemKvStore,
  policy_key: Rc<RefCell<Option<Vec<u8>>>>,
  policy_get_cnt: Rc<Cell<usize>>,
}

impl PolicyCountKvStore {
  fn new() -> Self {
    Self {
      inner: MemKvStore::new(),
      policy_key: Rc::new(RefCell::new(None)),
      policy_get_cnt: Rc::new(Cell::new(0)),
    }
  }
}

macro_rules! fwd_kv {
  ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
    $(async fn $name(&self, $($arg: $ty),*) -> $ret { self.inner.$name($($arg),*).await })*
  };
}

impl KvStore for PolicyCountKvStore {
  type Txn = <MemKvStore as KvStore>::Txn;

  fn epoch(&self) -> Epoch {
    self.inner.epoch()
  }

  fn shard_fence(&self, key: &[u8]) -> KvResult<ShardFence> {
    self.inner.shard_fence(key)
  }

  async fn get(
    &self,
    key: &[u8],
    ts: Option<HlcTs>,
    dl: Option<DeadlineMs>,
  ) -> KvResult<Option<Vec<u8>>> {
    if self.policy_key.borrow().as_deref() == Some(key) {
      self.policy_get_cnt.set(self.policy_get_cnt.get() + 1);
    }
    self.inner.get(key, ts, dl).await
  }

  fwd_kv! {
    get_versioned(k: &[u8], ts: Option<HlcTs>, dl: Option<DeadlineMs>) -> KvResult<Option<VersionedVal>>;
    batch_get(ks: &[&[u8]], ts: Option<HlcTs>, dl: Option<DeadlineMs>) -> KvResult<Vec<Option<Vec<u8>>>>;
    scan(r: &KeyRange, ts: Option<HlcTs>, dl: Option<DeadlineMs>) -> KvResult<Vec<KvPair>>;
    scan_into(r: &KeyRange, ts: Option<HlcTs>, out: &mut KvBatch, dl: Option<DeadlineMs>) -> KvResult<ScanStatus>;
    write_batch(f: &[ShardFence], i: &[WriteItem], dl: Option<DeadlineMs>) -> KvResult<HlcTs>;
    delete_range(f: &[ShardFence], s: &[u8], e: &[u8], dl: Option<DeadlineMs>) -> KvResult<u64>;
    begin(dl: Option<DeadlineMs>) -> KvResult<Self::Txn>;
  }
}

impl CdcSource for PolicyCountKvStore {
  async fn poll_cdc(&self, a: CdcCursor, l: usize, dl: Option<DeadlineMs>) -> KvResult<CdcPage> {
    self.inner.poll_cdc(a, l, dl).await
  }
}

#[hio::test]
async fn ar92_01_delete_objects_enforces_per_key_policy_and_reads_policy_once() {
  let kv = PolicyCountKvStore::new();
  let obj = MemObjStore::new();
  let plane = TenantPlane::new(kv.inner.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (tid, owner_sess, ak, sk) =
    setup_tenant_owner(&plane, "ar92-del", "ar92del", b"sec-ar92-del").await;
  let owner = (ak.as_str(), sk.as_slice());

  let bob = plane
    .create_principal(&owner_sess, "bob-del", CapMask::from_raw(CAP_S3_DELETE))
    .await
    .expect("bob");
  let (bob_ak, _) = provision_s3_credential(&plane, &owner_sess, bob.principal_id, b"sec-bob-del")
    .await
    .expect("bob cred");
  let bob_creds = (bob_ak.as_str(), b"sec-bob-del".as_slice());

  let stop = Shutdown::new();
  let bound = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr"),
    kv.clone(),
    obj,
    S3GatewayCfg::default(),
    stop.clone(),
  )
  .expect("bind");
  let addr = bound.local_addr().expect("addr");
  let host = addr.to_string();
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });

  assert_eq!(
    send_signed(addr, &host, "PUT", "/prod", owner, &[], b"")
      .await
      .status,
    200
  );
  let ver_xml = b"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>";
  assert_eq!(
    send_signed(addr, &host, "PUT", "/prod?versioning", owner, &[], ver_xml)
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(addr, &host, "PUT", "/prod/tmp/ok.txt", owner, &[], b"ok1")
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(addr, &host, "PUT", "/prod/tmp/ok2.txt", owner, &[], b"ok2")
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/prod/secret/deny.txt",
      owner,
      &[],
      b"keep-secret"
    )
    .await
    .status,
    200
  );
  let put_ver = send_signed(addr, &host, "PUT", "/prod/tmp/ver.txt", owner, &[], b"v1").await;
  assert_eq!(put_ver.status, 200);
  let ver_id = put_ver.header("x-amz-version-id").expect("vid").to_owned();

  // Policy allows s3:DeleteObject only on bucket + tmp/* (neither secret/* nor s3:DeleteObjectVersion).
  let pol1 = br#"{
    "Version":"2012-10-17",
    "Statement":[
      {"Effect":"Allow","Principal":"*","Action":"s3:DeleteObject","Resource":["arn:aws:s3:::prod","arn:aws:s3:::prod/tmp/*"]}
    ]
  }"#;
  assert_eq!(
    send_signed(addr, &host, "PUT", "/prod?policy", owner, &[], pol1)
      .await
      .status,
    204
  );

  let bkt_res = plane
    .resource_by_name(tid, "default", EngineId::S3.get(), "prod")
    .await
    .expect("lookup")
    .expect("prod");
  *kv.policy_key.borrow_mut() = Some(bucket_cfg_key(bkt_res.resource_id, 3));
  kv.policy_get_cnt.set(0);

  let batch_xml = format!(
    "<Delete><Object><Key>tmp/ok.txt</Key></Object><Object><Key>secret/deny.txt</Key></Object><Object><Key>tmp/ver.txt</Key><VersionId>{ver_id}</VersionId></Object></Delete>"
  );
  let del_resp = send_signed(
    addr,
    &host,
    "POST",
    "/prod?delete",
    bob_creds,
    &[],
    batch_xml.as_bytes(),
  )
  .await;
  assert_eq!(del_resp.status, 200);
  assert_eq!(
    kv.policy_get_cnt.get(),
    1,
    "DeleteObjects must read CFG_POLICY exactly once"
  );
  let xml = del_resp.body_str();
  assert!(xml.contains("<Deleted><Key>tmp/ok.txt</Key>"));
  assert!(xml.contains("<Error><Key>secret/deny.txt</Key><Code>AccessDenied</Code>"));
  assert!(xml.contains("<Error><Key>tmp/ver.txt</Key><Code>AccessDenied</Code>"));

  assert_eq!(
    send_signed(addr, &host, "GET", "/prod/tmp/ok.txt", owner, &[], b"")
      .await
      .status,
    404
  );
  let get_sec = send_signed(addr, &host, "GET", "/prod/secret/deny.txt", owner, &[], b"").await;
  assert_eq!(get_sec.status, 200);
  assert_eq!(get_sec.body, b"keep-secret");
  let get_ver = send_signed(
    addr,
    &host,
    "GET",
    &format!("/prod/tmp/ver.txt?versionId={ver_id}"),
    owner,
    &[],
    b"",
  )
  .await;
  assert_eq!(get_ver.status, 200);
  assert_eq!(get_ver.body, b"v1");

  // Policy allowing only prod/* (without bucket ARN prod) must allow DeleteObjects on tmp/ok2.txt.
  let pol2 = br#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:DeleteObject","Resource":"arn:aws:s3:::prod/*"}]}"#;
  assert_eq!(
    send_signed(addr, &host, "PUT", "/prod?policy", owner, &[], pol2)
      .await
      .status,
    204
  );
  let ok2_xml = b"<Delete><Object><Key>tmp/ok2.txt</Key></Object></Delete>";
  let del_ok2 = send_signed(addr, &host, "POST", "/prod?delete", bob_creds, &[], ok2_xml).await;
  assert_eq!(del_ok2.status, 200);
  assert!(
    del_ok2
      .body_str()
      .contains("<Deleted><Key>tmp/ok2.txt</Key>")
  );
  assert_eq!(
    send_signed(addr, &host, "GET", "/prod/tmp/ok2.txt", owner, &[], b"")
      .await
      .status,
    404
  );

  stop.trigger();
  let _ = srv.await;
}

#[hio::test]
async fn ar92_03_exact_action_wiring_for_versions_attributes_tagging_and_bypass() {
  let kv = MemKvStore::new();
  let obj = MemObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (_tid, _owner_sess, ak, sk) =
    setup_tenant_owner(&plane, "ar92-act", "ar92act", b"sec-ar92-act").await;
  let creds = (ak.as_str(), sk.as_slice());

  let stop = Shutdown::new();
  let bound = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr"),
    kv,
    obj,
    S3GatewayCfg::default(),
    stop.clone(),
  )
  .expect("bind");
  let addr = bound.local_addr().expect("addr");
  let host = addr.to_string();
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });

  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/act-bkt",
      creds,
      &[("x-amz-bucket-object-lock-enabled", "true")],
      b""
    )
    .await
    .status,
    200
  );
  let p1 = send_signed(addr, &host, "PUT", "/act-bkt/k1", creds, &[], b"v1-data").await;
  let vid1 = p1.header("x-amz-version-id").expect("vid1").to_owned();
  let p2 = send_signed(addr, &host, "PUT", "/act-bkt/k1", creds, &[], b"v2-data").await;
  assert_eq!(p2.status, 200);

  let p_lock = send_signed(
    addr,
    &host,
    "PUT",
    "/act-bkt/locked.txt",
    creds,
    &[
      ("x-amz-object-lock-mode", "GOVERNANCE"),
      (
        "x-amz-object-lock-retain-until-date",
        "2099-01-01T00:00:00Z",
      ),
    ],
    b"gov-locked",
  )
  .await;
  let lock_vid = p_lock.header("x-amz-version-id").expect("lvid").to_owned();

  // 1. Deny s3:GetObjectVersion blocks versioned GET/HEAD/Copy/UploadPartCopy, allows current GET/Copy.
  let pol_ver = br#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObjectVersion","Resource":"arn:aws:s3:::act-bkt/*"}]}"#;
  assert_eq!(
    send_signed(addr, &host, "PUT", "/act-bkt?policy", creds, &[], pol_ver)
      .await
      .status,
    204
  );

  let r_get_v = send_signed(
    addr,
    &host,
    "GET",
    &format!("/act-bkt/k1?versionId={vid1}"),
    creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(r_get_v.status, 403);
  assert_eq!(
    xml_tag(r_get_v.body_str(), "Code").as_deref(),
    Some("AccessDenied")
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "HEAD",
      &format!("/act-bkt/k1?versionId={vid1}"),
      creds,
      &[],
      b""
    )
    .await
    .status,
    403
  );
  let copy_src_v = format!("/act-bkt/k1?versionId={vid1}");
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/act-bkt/dst-v",
      creds,
      &[("x-amz-copy-source", copy_src_v.as_str())],
      b""
    )
    .await
    .status,
    403
  );
  let init_mp = send_signed(addr, &host, "POST", "/act-bkt/mp?uploads", creds, &[], b"").await;
  let uid = xml_tag(init_mp.body_str(), "UploadId").expect("uid");
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      &format!("/act-bkt/mp?partNumber=1&uploadId={uid}"),
      creds,
      &[("x-amz-copy-source", copy_src_v.as_str())],
      b""
    )
    .await
    .status,
    403
  );

  let get_cur = send_signed(addr, &host, "GET", "/act-bkt/k1", creds, &[], b"").await;
  assert_eq!(get_cur.status, 200);
  assert_eq!(get_cur.body, b"v2-data");
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/act-bkt/dst-cur",
      creds,
      &[("x-amz-copy-source", "/act-bkt/k1")],
      b""
    )
    .await
    .status,
    200
  );

  // 2. Deny GetObjectAttributes / GetObjectVersionAttributes / *VersionTagging / BypassGovernanceRetention.
  let pol_exact = br#"{
    "Version":"2012-10-17",
    "Statement":[
      {
        "Effect":"Deny",
        "Principal":"*",
        "Action":[
          "s3:GetObjectAttributes",
          "s3:GetObjectVersionAttributes",
          "s3:GetObjectVersionTagging",
          "s3:PutObjectVersionTagging",
          "s3:DeleteObjectVersionTagging",
          "s3:BypassGovernanceRetention"
        ],
        "Resource":"arn:aws:s3:::act-bkt/*"
      }
    ]
  }"#;
  assert_eq!(
    send_signed(addr, &host, "PUT", "/act-bkt?policy", creds, &[], pol_exact)
      .await
      .status,
    204
  );

  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      "/act-bkt/k1?attributes",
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
      "GET",
      &format!("/act-bkt/k1?attributes&versionId={vid1}"),
      creds,
      &[],
      b""
    )
    .await
    .status,
    403
  );
  let tag_xml = b"<Tagging><TagSet><Tag><Key>k</Key><Value>v</Value></Tag></TagSet></Tagging>";
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      &format!("/act-bkt/k1?tagging&versionId={vid1}"),
      creds,
      &[],
      tag_xml
    )
    .await
    .status,
    403
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      &format!("/act-bkt/k1?tagging&versionId={vid1}"),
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
      &format!("/act-bkt/k1?tagging&versionId={vid1}"),
      creds,
      &[],
      b""
    )
    .await
    .status,
    403
  );
  // Non-versioned tagging remains allowed.
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/act-bkt/k1?tagging",
      creds,
      &[],
      tag_xml
    )
    .await
    .status,
    200
  );

  // Governance bypass blocked on DELETE, PUT ?retention, and POST ?delete.
  assert_eq!(
    send_signed(
      addr,
      &host,
      "DELETE",
      &format!("/act-bkt/locked.txt?versionId={lock_vid}"),
      creds,
      &[("x-amz-bypass-governance-retention", "true")],
      b""
    )
    .await
    .status,
    403
  );
  let short_ret =
    b"<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>2090-01-01T00:00:00Z</RetainUntilDate></Retention>";
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/act-bkt/locked.txt?retention",
      creds,
      &[("x-amz-bypass-governance-retention", "true")],
      short_ret
    )
    .await
    .status,
    403
  );
  let ret_get = send_signed(
    addr,
    &host,
    "GET",
    "/act-bkt/locked.txt?retention",
    creds,
    &[],
    b"",
  )
  .await;
  assert!(
    ret_get.status == 200
      && ret_get
        .body_str()
        .contains("<RetainUntilDate>2099-01-01T00:00:00")
  );
  let batch_bypass = format!(
    "<Delete><Object><Key>locked.txt</Key><VersionId>{lock_vid}</VersionId></Object></Delete>"
  );
  let batch_bypass_resp = send_signed(
    addr,
    &host,
    "POST",
    "/act-bkt?delete",
    creds,
    &[("x-amz-bypass-governance-retention", "true")],
    batch_bypass.as_bytes(),
  )
  .await;
  assert_eq!(batch_bypass_resp.status, 200);
  assert!(
    batch_bypass_resp
      .body_str()
      .contains("<Error><Key>locked.txt</Key><Code>AccessDenied</Code>")
  );

  // 3. copy_object validates src_key with 400 InvalidArgument.
  let long_src = format!("/act-bkt/{}", "a".repeat(1025));
  for bad_src in ["/act-bkt/", "/act-bkt/a%00b", long_src.as_str()] {
    let r = send_signed(
      addr,
      &host,
      "PUT",
      "/act-bkt/dst-bad",
      creds,
      &[("x-amz-copy-source", bad_src)],
      b"",
    )
    .await;
    assert_eq!(r.status, 400);
    assert_eq!(
      xml_tag(r.body_str(), "Code").as_deref(),
      Some("InvalidArgument")
    );
  }

  stop.trigger();
  let _ = srv.await;
}
