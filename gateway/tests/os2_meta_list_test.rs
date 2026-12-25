//! Regression tests for OS2_01, OS2_02, and OS2_04: subresource locking, strict decode,
//! monotonic HLC logical versioning, honest placement flags, O(1)/zero-get listings, and TOCTOU-free DeleteBucket.

mod common;

use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_obj_s3::{
  ObjectCurrentRecord, Placement,
  key::{OBJ_PREFIX, object_current_key},
};
use anydb_s3_gateway::{
  S3GatewayCfg, bind_s3_gateway,
  meta::{
    MultipartPartRecord, MultipartUploadRecord, OBJ_MP_PART, ObjectExtraMeta, bucket_version_range,
    extra_meta_key, mp_part_key, mp_upload_bucket_range, mp_upload_index_bucket_range,
    mp_upload_index_key, mp_upload_key, version_meta_key,
  },
};
use anydb_spi_kv::{KeyRange, KvStore, KvTxn};
use anydb_spi_obj::{ListPageReq, ObjStore};
use anydb_spi_type::{EngineId, EngineMask};
use anydb_tenant::TenantPlane;
use common::{send_signed, setup_tenant_owner};
use hio::spawn_local;

fn xml_tag(xml: &str, tag: &str) -> Option<String> {
  let open = format!("<{tag}>");
  let close = format!("</{tag}>");
  let s = xml.find(&open)? + open.len();
  let e = xml[s..].find(&close)? + s;
  Some(xml[s..e].to_owned())
}

#[hio::test]
async fn os2_01_02_subresource_merge_strict_decode_monotonic_hlc_and_honest_placement() {
  let kv = MemKvStore::new();
  let obj = MemObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (tid, _sess, ak, sk) = setup_tenant_owner(&plane, "os2-01", "os201", b"secret-os2-01").await;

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
  let creds = (ak.as_str(), sk.as_slice());

  // 1. OS2_01: Concurrent tagging + legal-hold + retention must merge without erasing each other.
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/lock-bkt",
      creds,
      &[("x-amz-bucket-object-lock-enabled", "true")],
      b""
    )
    .await
    .status,
    200
  );
  for i in 0..8_u32 {
    let k = format!("doc-{i}.txt");
    assert_eq!(
      send_signed(
        addr,
        &host,
        "PUT",
        &format!("/lock-bkt/{k}"),
        creds,
        &[],
        b"data"
      )
      .await
      .status,
      200
    );
    let (h1, k1, sk1, key1) = (host.clone(), ak.clone(), sk.clone(), k.clone());
    let f1 = spawn_local(async move {
      send_signed(
        addr,
        &h1,
        "PUT",
        &format!("/lock-bkt/{key1}?tagging"),
        (&k1, &sk1),
        &[],
        b"<Tagging><TagSet><Tag><Key>env</Key><Value>prod</Value></Tag></TagSet></Tagging>",
      )
      .await
    });
    let (h2, k2, sk2, key2) = (host.clone(), ak.clone(), sk.clone(), k.clone());
    let f2 = spawn_local(async move {
      send_signed(
        addr,
        &h2,
        "PUT",
        &format!("/lock-bkt/{key2}?legal-hold"),
        (&k2, &sk2),
        &[],
        b"<LegalHold><Status>ON</Status></LegalHold>",
      )
      .await
    });
    let (h3, k3, sk3, key3) = (host.clone(), ak.clone(), sk.clone(), k.clone());
    let f3 = spawn_local(async move {
      send_signed(
        addr,
        &h3,
        "PUT",
        &format!("/lock-bkt/{key3}?retention"),
        (&k3, &sk3),
        &[],
        b"<Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>2099-01-01T00:00:00Z</RetainUntilDate></Retention>",
      )
      .await
    });
    assert_eq!(f1.await.expect("join1").status, 200);
    assert_eq!(f2.await.expect("join2").status, 200);
    assert_eq!(f3.await.expect("join3").status, 200);

    let got_tag = send_signed(
      addr,
      &host,
      "GET",
      &format!("/lock-bkt/{k}?tagging"),
      creds,
      &[],
      b"",
    )
    .await;
    assert_eq!(got_tag.status, 200);
    assert!(
      got_tag
        .body_str()
        .contains("<Key>env</Key><Value>prod</Value>")
    );

    let got_lh = send_signed(
      addr,
      &host,
      "GET",
      &format!("/lock-bkt/{k}?legal-hold"),
      creds,
      &[],
      b"",
    )
    .await;
    assert_eq!(got_lh.status, 200);
    assert!(got_lh.body_str().contains("<Status>ON</Status>"));

    let got_ret = send_signed(
      addr,
      &host,
      "GET",
      &format!("/lock-bkt/{k}?retention"),
      creds,
      &[],
      b"",
    )
    .await;
    assert_eq!(got_ret.status, 200);
    assert!(got_ret.body_str().contains("<Mode>COMPLIANCE</Mode>"));

    let del = send_signed(
      addr,
      &host,
      "DELETE",
      &format!("/lock-bkt/{k}"),
      creds,
      &[],
      b"",
    )
    .await;
    let vid = del.header("x-amz-version-id").expect("dm vid").to_owned();
    let del_dm = send_signed(
      addr,
      &host,
      "DELETE",
      &format!("/lock-bkt/{k}?versionId={vid}"),
      creds,
      &[],
      b"",
    )
    .await;
    assert_eq!(del_dm.status, 204);
    let versions = send_signed(
      addr,
      &host,
      "GET",
      &format!("/lock-bkt?versions&prefix={k}"),
      creds,
      &[],
      b"",
    )
    .await;
    let v_obj = xml_tag(versions.body_str(), "VersionId").expect("v_obj");
    let del_v = send_signed(
      addr,
      &host,
      "DELETE",
      &format!("/lock-bkt/{k}?versionId={v_obj}"),
      creds,
      &[],
      b"",
    )
    .await;
    assert_eq!(del_v.status, 403);
    assert!(del_v.body_str().contains("<Code>AccessDenied</Code>"));
  }

  // 2. OS2_01: Corrupt ObjectVersionMeta propagates 500 InternalError without overwriting extra metadata.
  let p_bad = send_signed(addr, &host, "PUT", "/lock-bkt/bad.txt", creds, &[], b"ok").await;
  assert_eq!(p_bad.status, 200);
  let bad_vid = p_bad
    .header("x-amz-version-id")
    .expect("bad vid")
    .to_owned();
  let lock_res = plane
    .resource_by_name(tid, "default", EngineId::S3.get(), "lock-bkt")
    .await
    .expect("res")
    .expect("bkt");
  let vmk = version_meta_key(lock_res.resource_id, "bad.txt", &bad_vid);
  let fence = kv.shard_fence(&vmk).expect("fence");
  let mut txn = kv.begin(None).await.expect("txn");
  txn.put(vmk, b"corrupt-version-meta".to_vec()).expect("put");
  txn.commit(&[fence], None).await.expect("commit");
  let bad_tag = send_signed(
    addr,
    &host,
    "PUT",
    "/lock-bkt/bad.txt?tagging",
    creds,
    &[],
    b"<Tagging><TagSet><Tag><Key>k</Key><Value>v</Value></Tag></TagSet></Tagging>",
  )
  .await;
  assert_eq!(bad_tag.status, 500);
  assert!(bad_tag.body_str().contains("<Code>InternalError</Code>"));
  let read_bad_tag = send_signed(
    addr,
    &host,
    "GET",
    "/lock-bkt/bad.txt?tagging",
    creds,
    &[],
    b"",
  )
  .await;
  assert!(!read_bad_tag.body_str().contains("<Key>k</Key>"));

  // 3. OS2_01: Concurrent same-ms PUTs produce distinct monotonic versions and exactly 1 IsLatest=true.
  let mut tasks = Vec::new();
  for i in 0..16_u32 {
    let (h, k, s) = (host.clone(), ak.clone(), sk.clone());
    tasks.push(spawn_local(async move {
      let body = format!("payload-{i}");
      send_signed(
        addr,
        &h,
        "PUT",
        "/lock-bkt/mono.txt",
        (&k, &s),
        &[],
        body.as_bytes(),
      )
      .await
    }));
  }
  for t in tasks {
    assert_eq!(t.await.expect("join").status, 200);
  }
  let mono_vers = send_signed(
    addr,
    &host,
    "GET",
    "/lock-bkt?versions&prefix=mono.txt",
    creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(mono_vers.status, 200);
  let ver_cnt = mono_vers.body_str().matches("<Version>").count();
  assert_eq!(ver_cnt, 16);
  assert_eq!(
    mono_vers
      .body_str()
      .matches("<IsLatest>true</IsLatest>")
      .count(),
    1
  );

  // 4. OS2_02: Honest placement flags (`16 KiB` inline = 0 ObjStore writes, `>16 KiB` has `packed: false`).
  assert_eq!(
    send_signed(addr, &host, "PUT", "/tier-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  let tier_res = plane
    .resource_by_name(tid, "default", EngineId::S3.get(), "tier-bkt")
    .await
    .expect("res")
    .expect("tier");
  let tier_prefix = format!("tenant/{}/bucket/{}/", tid.get(), tier_res.resource_id);
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/tier-bkt/inline16k.bin",
      creds,
      &[],
      &[0x11u8; 16 * 1024]
    )
    .await
    .status,
    200
  );
  assert_eq!(
    obj
      .list_page(&ListPageReq::prefix(&tier_prefix, 16))
      .await
      .expect("list")
      .item_li
      .len(),
    0
  );
  for (name, sz) in [
    ("small64k.bin", 64 * 1024usize),
    ("big2m.bin", 2 * 1024 * 1024usize),
  ] {
    assert_eq!(
      send_signed(
        addr,
        &host,
        "PUT",
        &format!("/tier-bkt/{name}"),
        creds,
        &[],
        &vec![0x22u8; sz]
      )
      .await
      .status,
      200
    );
    let raw_cur = kv
      .get(&object_current_key(tier_res.resource_id, name), None, None)
      .await
      .expect("get")
      .expect("cur");
    let cur: ObjectCurrentRecord = icode::decode(&raw_cur).expect("decode cur");
    assert_ne!(cur.placement, Placement::Inline);
    let bref = cur.blob_ref.expect("blob_ref");
    assert!(!bref.packed, "{name} must not falsely set packed=true");
  }

  stop.trigger();
  let _ = srv.await;
}

#[hio::test]
async fn os2_04_zero_get_list_version_paging_part_pushdown_and_delete_bucket_toctou() {
  let kv = MemKvStore::new();
  let obj = MemObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (tid, _sess, ak, sk) = setup_tenant_owner(&plane, "os2-04", "os204", b"secret-os2-04").await;

  let stop = Shutdown::new();
  let cfg = S3GatewayCfg {
    max_skew_secs: None,
    ..S3GatewayCfg::default()
  };
  let bound = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr"),
    kv.clone(),
    obj,
    cfg,
    stop.clone(),
  )
  .expect("bind");
  let addr = bound.local_addr().expect("local_addr");
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  let host = addr.to_string();
  let creds = (ak.as_str(), sk.as_slice());

  // 1. ListObjectsV2 across 1000 objects executes 0 object_current_key reads (seed extra_meta ONLY for k0010..k0999).
  assert_eq!(
    send_signed(addr, &host, "PUT", "/list-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  let list_bid = plane
    .resource_by_name(tid, "default", EngineId::S3.get(), "list-bkt")
    .await
    .expect("res")
    .expect("bkt")
    .resource_id;
  for i in 0..10_u32 {
    assert_eq!(
      send_signed(
        addr,
        &host,
        "PUT",
        &format!("/list-bkt/k{i:04}"),
        creds,
        &[],
        b"hello"
      )
      .await
      .status,
      200
    );
  }
  for i in 10..1000_u32 {
    let key = format!("k{i:04}");
    let ex_k = extra_meta_key(list_bid, &key);
    let ex = ObjectExtraMeta {
      etag_hi: 1,
      etag_lo: i as u64,
      size_byte: 5,
      updated_ms: 1_700_000_000_000 + i as u64,
      ..ObjectExtraMeta::default()
    };
    let f = kv.shard_fence(&ex_k).expect("f");
    let mut txn = kv.begin(None).await.expect("txn");
    txn.put(ex_k, icode::encode(&ex)).expect("put ex");
    txn.commit(&[f], None).await.expect("commit");
  }
  let scans_before = kv.scan_call_cnt();
  let l2 = send_signed(
    addr,
    &host,
    "GET",
    "/list-bkt?list-type=2&max-keys=1000",
    creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(l2.status, 200);
  assert_eq!(l2.body_str().matches("<Contents>").count(), 1000);
  assert!(
    kv.scan_call_cnt() - scans_before <= 16,
    "ListObjectsV2 max-keys=1000 executed unexpected scan count: {}",
    kv.scan_call_cnt() - scans_before
  );

  // 2. ListObjectVersions IsLatest paging with object_version_key & version_meta_key absent (proves 0 N+1 gets).
  assert_eq!(
    send_signed(addr, &host, "PUT", "/vp-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  let vp_bid = plane
    .resource_by_name(tid, "default", EngineId::S3.get(), "vp-bkt")
    .await
    .expect("res")
    .expect("vp")
    .resource_id;
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/vp-bkt?versioning",
      creds,
      &[],
      b"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>"
    )
    .await
    .status,
    200
  );
  let mut vids = Vec::new();
  for payload in [b"v1".as_slice(), b"v2", b"v3"] {
    let p = send_signed(addr, &host, "PUT", "/vp-bkt/a.txt", creds, &[], payload).await;
    assert_eq!(p.status, 200);
    vids.push(p.header("x-amz-version-id").expect("vid").to_owned());
  }
  let pb = send_signed(addr, &host, "PUT", "/vp-bkt/b.txt", creds, &[], b"b1").await;
  assert_eq!(pb.status, 200);
  let b_vid = pb.header("x-amz-version-id").expect("bvid").to_owned();

  // Remove ObjectVersionRecord & ObjectVersionMeta rows; ListObjectVersions must succeed solely via VersionListEntry.
  let (vs, ve) = bucket_version_range(vp_bid);
  for pair in kv
    .scan(&KeyRange::forward(vs, ve, 100), None, None)
    .await
    .expect("s")
  {
    let f = kv.shard_fence(&pair.key).expect("f");
    let mut t = kv.begin(None).await.expect("t");
    t.delete(pair.key).expect("del");
    t.commit(&[f], None).await.expect("c");
  }
  for (k, vid) in [
    ("a.txt", vids[0].as_str()),
    ("a.txt", vids[1].as_str()),
    ("a.txt", vids[2].as_str()),
    ("b.txt", b_vid.as_str()),
  ] {
    let vmk = version_meta_key(vp_bid, k, vid);
    let f = kv.shard_fence(&vmk).expect("f");
    let mut t = kv.begin(None).await.expect("t");
    t.delete(vmk).expect("del");
    t.commit(&[f], None).await.expect("c");
  }

  let mut km = String::new();
  let mut vim = String::new();
  let mut pages = Vec::new();
  for _ in 0..4 {
    let target = if km.is_empty() {
      String::from("/vp-bkt?versions&max-keys=1")
    } else {
      format!("/vp-bkt?versions&max-keys=1&key-marker={km}&version-id-marker={vim}")
    };
    let r = send_signed(addr, &host, "GET", &target, creds, &[], b"").await;
    assert_eq!(r.status, 200);
    pages.push((
      xml_tag(r.body_str(), "Key").expect("k"),
      xml_tag(r.body_str(), "VersionId").expect("v"),
      xml_tag(r.body_str(), "IsLatest").expect("il"),
      xml_tag(r.body_str(), "IsTruncated").expect("it"),
    ));
    km = xml_tag(r.body_str(), "NextKeyMarker").unwrap_or_default();
    vim = xml_tag(r.body_str(), "NextVersionIdMarker").unwrap_or_default();
  }
  assert_eq!(
    pages[0],
    (
      "a.txt".into(),
      vids[2].clone(),
      "true".into(),
      "true".into()
    )
  );
  assert_eq!(
    pages[1],
    (
      "a.txt".into(),
      vids[1].clone(),
      "false".into(),
      "true".into()
    )
  );
  assert_eq!(
    pages[2],
    (
      "a.txt".into(),
      vids[0].clone(),
      "false".into(),
      "true".into()
    )
  );
  assert_eq!(
    pages[3],
    ("b.txt".into(), b_vid, "true".into(), "false".into())
  );

  // 3. ListParts pushdown (1200 parts -> max-parts=10&part-number-marker=500 passes limit=11 to KV scan).
  let init_mp = send_signed(
    addr,
    &host,
    "POST",
    "/list-bkt/big.bin?uploads",
    creds,
    &[],
    b"",
  )
  .await;
  let uid = xml_tag(init_mp.body_str(), "UploadId").expect("uid");
  for pn in 1..=1200_u32 {
    let pk = mp_part_key(list_bid, &uid, pn);
    let rec = MultipartPartRecord {
      part_number: pn,
      size_byte: 1024,
      etag_hi: 1,
      etag_lo: pn as u64,
      crc32c: 0,
      checksum_alg: 0,
      checksum_b64: String::new(),
      obj_key: String::new(),
      inline_data: vec![0x55u8; 16],
      stored_byte: 16,
      updated_ms: 1_700_000_000_000,
    };
    let f = kv.shard_fence(&pk).expect("f");
    let mut txn = kv.begin(None).await.expect("txn");
    txn.put(pk, icode::encode(&rec)).expect("put");
    txn.commit(&[f], None).await.expect("commit");
  }
  let scan_idx_before = kv.scan_limit_li().len();
  let lp = send_signed(
    addr,
    &host,
    "GET",
    &format!("/list-bkt/big.bin?uploadId={uid}&max-parts=10&part-number-marker=500"),
    creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(lp.status, 200);
  assert!(lp.body_str().contains("<PartNumber>501</PartNumber>"));
  assert!(lp.body_str().contains("<PartNumber>510</PartNumber>"));
  assert!(lp.body_str().contains("<IsTruncated>true</IsTruncated>"));
  let limits = kv.scan_limit_li();
  assert_eq!(limits[scan_idx_before..].last().copied(), Some(11));

  // 4. DeleteBucket drains > 1000 uploads cleanly and prevents concurrent PUT TOCTOU zombies.
  assert_eq!(
    send_signed(addr, &host, "PUT", "/drain-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  let drain_bid = plane
    .resource_by_name(tid, "default", EngineId::S3.get(), "drain-bkt")
    .await
    .expect("res")
    .expect("drain")
    .resource_id;
  for i in 0..1100_u64 {
    let uid_i = format!("{i:016x}");
    let key_i = format!("k{i:04}");
    let up = MultipartUploadRecord {
      bucket_id: drain_bid,
      upload_id: uid_i.clone(),
      key: key_i.clone(),
      created_ms: 1_700_000_000_000,
      ..MultipartUploadRecord::default()
    };
    let uk = mp_upload_key(drain_bid, &uid_i);
    let ik = mp_upload_index_key(drain_bid, &key_i, &uid_i);
    let pk = mp_part_key(drain_bid, &uid_i, 1);
    let rec = MultipartPartRecord {
      part_number: 1,
      size_byte: 8,
      inline_data: vec![1; 8],
      stored_byte: 8,
      ..MultipartPartRecord::default()
    };
    for (k, v) in [
      (uk, icode::encode(&up)),
      (ik, 1_700_000_000_000_u64.to_be_bytes().to_vec()),
      (pk, icode::encode(&rec)),
    ] {
      let f = kv.shard_fence(&k).expect("f");
      let mut t = kv.begin(None).await.expect("t");
      t.put(k, v).expect("put");
      t.commit(&[f], None).await.expect("commit");
    }
  }
  assert_eq!(
    send_signed(addr, &host, "DELETE", "/drain-bkt", creds, &[], b"")
      .await
      .status,
    204
  );
  let (us, ue) = mp_upload_bucket_range(drain_bid);
  assert!(
    kv.scan(&KeyRange::forward(us, ue, 10), None, None)
      .await
      .expect("s")
      .is_empty()
  );
  let (is, ie) = mp_upload_index_bucket_range(drain_bid);
  assert!(
    kv.scan(&KeyRange::forward(is, ie, 10), None, None)
      .await
      .expect("s")
      .is_empty()
  );
  let (ps, pe) = (
    vec![OBJ_PREFIX, OBJ_MP_PART],
    vec![OBJ_PREFIX, OBJ_MP_PART + 1],
  );
  let mut leftovers = 0usize;
  for pair in kv
    .scan(&KeyRange::forward(ps, pe, 5000), None, None)
    .await
    .expect("s")
  {
    let bid_bytes: [u8; 8] = pair.key[2..10].try_into().unwrap();
    if u64::from_be_bytes(bid_bytes) == drain_bid {
      leftovers += 1;
    }
  }
  assert_eq!(leftovers, 0);

  for round in 0..15_u32 {
    let bkt = format!("race-del-{round}");
    assert_eq!(
      send_signed(addr, &host, "PUT", &format!("/{bkt}"), creds, &[], b"")
        .await
        .status,
      200
    );
    let (h1, k1, s1, b1) = (host.clone(), ak.clone(), sk.clone(), bkt.clone());
    let (h2, k2, s2, b2) = (host.clone(), ak.clone(), sk.clone(), bkt.clone());
    let put_t = spawn_local(async move {
      send_signed(addr, &h1, "PUT", &format!("/{b1}/k"), (&k1, &s1), &[], b"z").await
    });
    let del_t = spawn_local(async move {
      send_signed(addr, &h2, "DELETE", &format!("/{b2}"), (&k2, &s2), &[], b"").await
    });
    let _put_r = put_t.await.expect("join put");
    let del_r = del_t.await.expect("join del");
    if del_r.status == 204 {
      let get_r = send_signed(addr, &host, "GET", &format!("/{bkt}/k"), creds, &[], b"").await;
      assert_eq!(get_r.status, 404);
      assert!(get_r.body_str().contains("<Code>NoSuchBucket</Code>"));
    }
  }

  stop.trigger();
  let _ = srv.await;
}
