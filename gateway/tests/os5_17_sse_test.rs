//! Regression tests for OS5_17 and EX2_14 (`chunk_aead` + `base64`):
//! - Fail-closed (`501 NotImplemented`) when no `SseKeyProvider` / KMS backend is configured
//! - Real envelope AEAD encryption (`CHKAEAD1` / `CHKMP001` + `EnvelopeHeader`) for inline,
//!   streaming, and multipart `SSE-S3` (`AES256`) and `SSE-KMS` (`aws:kms`)
//! - Strict tamper rejection on `wrapped_dek`, `kms_key_id`, inline ciphertext, and out-of-line blobs

mod common;
#[path = "common/gw.rs"]
mod gw;

use core::net::SocketAddr;

use anydb_base::crypto::sha256;
use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_obj_s3::{
  ObjectCurrentRecord, ObjectVersionRecord,
  key::{object_current_key, object_version_key},
};
use anydb_s3_gateway::{
  S3GatewayCfg, bind_s3_gateway,
  checksum::SseKeyProvider,
  meta::{
    DEFAULT_BUCKET_NS, ObjectExtraMeta, ObjectVersionMeta, SseMeta, extra_meta_key,
    push_unique_fence, version_meta_key,
  },
};
use anydb_spi_kv::{KvStore, KvTxn};
use anydb_spi_obj::{DeleteCond, ListPageReq, ObjStore, PutCond};
use anydb_spi_type::EngineId;
use chunk_aead::{CHUNK_MAGIC, MP_MAGIC};
use common::{send_signed, setup_tenant_owner, xml_tag};
use gw::{assert_s3_err, init_plane, ok_or_fail, start_gateway};
use hio::{Runtime, spawn_local};
use icode::{decode as icode_decode, encode as icode_encode};

struct SwapVerCheck<'a> {
  kv: &'a MemKvStore,
  addr: SocketAddr,
  host: &'a str,
  creds: (&'a str, &'a [u8]),
  bucket_id: u64,
  key: &'a str,
  vid1: &'a str,
  vid2: &'a str,
}

async fn swap_v1_into_v2_and_assert_rejected(req: &SwapVerCheck<'_>) {
  let SwapVerCheck {
    kv,
    addr,
    host,
    creds,
    bucket_id,
    key,
    vid1,
    vid2,
  } = *req;
  let vm1: ObjectVersionMeta = ok_or_fail(
    icode_decode(
      &ok_or_fail(
        kv.get(&version_meta_key(bucket_id, key, vid1), None, None)
          .await,
        "get vm1",
      )
      .unwrap_or_default(),
    ),
    "dec vm1",
  );
  let vm2_key = version_meta_key(bucket_id, key, vid2);
  let mut vm2: ObjectVersionMeta = ok_or_fail(
    icode_decode(&ok_or_fail(kv.get(&vm2_key, None, None).await, "get vm2").unwrap_or_default()),
    "dec vm2",
  );
  let vk1 = object_version_key(bucket_id, key, vm1.hlc_ms, vm1.hlc_logical, vm1.seq);
  let vk2 = object_version_key(bucket_id, key, vm2.hlc_ms, vm2.hlc_logical, vm2.seq);
  let ver1: ObjectVersionRecord = ok_or_fail(
    icode_decode(&ok_or_fail(kv.get(&vk1, None, None).await, "get ver1").unwrap_or_default()),
    "dec ver1",
  );
  let mut ver2: ObjectVersionRecord = ok_or_fail(
    icode_decode(&ok_or_fail(kv.get(&vk2, None, None).await, "get ver2").unwrap_or_default()),
    "dec ver2",
  );
  ver2.inline_data = ver1.inline_data;
  ver2.blob_ref = ver1.blob_ref;
  ver2.size_byte = ver1.size_byte;
  ver2.etag = ver1.etag;
  if let (Some(ex1), Some(ex2)) = (vm1.extra.as_ref(), vm2.extra.as_mut()) {
    ex2.blob_coord = ex1.blob_coord;
    ex2.crc32c = ex1.crc32c;
    ex2.sse = ex1.sse.clone();
  }
  let mut f = Vec::new();
  ok_or_fail(push_unique_fence(kv, &mut f, &vk2), "f vk2");
  ok_or_fail(push_unique_fence(kv, &mut f, &vm2_key), "f vm2");
  let mut t = ok_or_fail(kv.begin(None).await, "txn swap");
  ok_or_fail(t.put(vk2, icode_encode(&ver2)), "put ver2");
  ok_or_fail(t.put(vm2_key, icode_encode(&vm2)), "put vm2");
  ok_or_fail(t.commit(&f, None).await, "commit swap");

  for method in ["GET", "HEAD"] {
    let resp = send_signed(
      addr,
      host,
      method,
      &format!("/ver-bkt/{key}?versionId={vid2}"),
      creds,
      &[],
      b"",
    )
    .await;
    assert!(resp.status >= 400);
  }
}

async fn start_sse_gateway(
  kv: MemKvStore,
  obj: MemObjStore,
  provider: SseKeyProvider,
) -> (SocketAddr, String, Shutdown, hio::JoinHandle<()>) {
  let stop = Shutdown::new();
  let cfg = S3GatewayCfg {
    max_skew_secs: None,
    sse_key_provider: Some(provider),
    ..S3GatewayCfg::default()
  };
  let addr: SocketAddr = ok_or_fail("127.0.0.1:0".parse(), "parse bind addr");
  let bound = ok_or_fail(
    bind_s3_gateway(addr, kv, obj, cfg, stop.clone()),
    "bind sse gateway",
  );
  let local = ok_or_fail(bound.local_addr(), "local addr");
  let host = local.to_string();
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  (local, host, stop, srv)
}

#[test]
fn os5_17_fail_closed_when_unconfigured() {
  let rt = ok_or_fail(Runtime::new(), "rt unconfigured");
  rt.block_on(async {
    let kv = MemKvStore::new();
    let plane = init_plane(kv.clone()).await;
    let (tid, _sess, ak, sk) =
      setup_tenant_owner(&plane, "os5-17-fc", "os517fc", b"secret-os517-fc").await;
    let (addr, host, stop, srv) = start_gateway(kv.clone(), None).await;
    let creds = (ak.as_str(), sk.as_slice());

    assert_eq!(
      send_signed(addr, &host, "PUT", "/fc-bkt", creds, &[], b"")
        .await
        .status,
      200
    );

    let enc_aes_xml = b"<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>";
    let enc_kms_xml = b"<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>aws:kms</SSEAlgorithm><KMSMasterKeyID>k1</KMSMasterKeyID></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>";

    assert_s3_err(
      &send_signed(addr, &host, "PUT", "/fc-bkt?encryption", creds, &[], enc_aes_xml).await,
      501,
      "NotImplemented",
      "PUT ?encryption AES256 must fail closed",
    );
    assert_s3_err(
      &send_signed(addr, &host, "PUT", "/fc-bkt?encryption", creds, &[], enc_kms_xml).await,
      501,
      "NotImplemented",
      "PUT ?encryption aws:kms must fail closed",
    );

    assert_s3_err(
      &send_signed(
        addr,
        &host,
        "PUT",
        "/fc-bkt/payroll.csv",
        creds,
        &[("x-amz-server-side-encryption", "AES256")],
        b"SECRET-PAYROLL-ROW",
      )
      .await,
      501,
      "NotImplemented",
      "PUT AES256 without provider must fail closed",
    );
    assert_s3_err(
      &send_signed(
        addr,
        &host,
        "PUT",
        "/fc-bkt/payroll-kms.csv",
        creds,
        &[
          ("x-amz-server-side-encryption", "aws:kms"),
          ("x-amz-server-side-encryption-aws-kms-key-id", "k1"),
        ],
        b"SECRET-KMS-ROW",
      )
      .await,
      501,
      "NotImplemented",
      "PUT aws:kms without provider must fail closed",
    );
    assert_s3_err(
      &send_signed(
        addr,
        &host,
        "POST",
        "/fc-bkt/mp.csv?uploads",
        creds,
        &[("x-amz-server-side-encryption", "AES256")],
        b"",
      )
      .await,
      501,
      "NotImplemented",
      "CreateMultipartUpload AES256 without provider must fail closed",
    );

    let bucket_res = ok_or_fail(
      plane
        .resource_by_name(tid, DEFAULT_BUCKET_NS, EngineId::S3.get(), "fc-bkt")
        .await,
      "lookup fc-bkt",
    );
    let bucket_id = match bucket_res {
      Some(r) => r.resource_id,
      None => {
        assert_eq!(tid.get(), 0, "missing fc-bkt");
        0
      }
    };
    assert!(
      ok_or_fail(
        kv.get(&object_current_key(bucket_id, "payroll.csv"), None, None).await,
        "kv get payroll"
      )
      .is_none()
    );
    assert!(
      ok_or_fail(
        kv.get(&object_current_key(bucket_id, "payroll-kms.csv"), None, None).await,
        "kv get payroll-kms"
      )
      .is_none()
    );

    // Ordinary plaintext PUT remains unaffected when no SSE headers or bucket defaults exist.
    assert_eq!(
      send_signed(addr, &host, "PUT", "/fc-bkt/plain.txt", creds, &[], b"hello-plain")
        .await
        .status,
      200
    );
    let got_plain = send_signed(addr, &host, "GET", "/fc-bkt/plain.txt", creds, &[], b"").await;
    assert_eq!(got_plain.status, 200);
    assert_eq!(got_plain.body, b"hello-plain");

    stop.trigger();
    ok_or_fail(srv.await, "srv shutdown");
  });
}

#[test]
fn os5_17_sse_s3_and_kms_envelope_encryption_and_tamper_rejection() {
  let rt = ok_or_fail(Runtime::new(), "rt sse enc");
  rt.block_on(async {
    let kv = MemKvStore::new();
    let obj = MemObjStore::new();
    let plane = init_plane(kv.clone()).await;
    let (tid, _sess, ak, sk) =
      setup_tenant_owner(&plane, "os5-17-ok", "os517ok", b"secret-os517-ok").await;

    let kms_key = "arn:aws:kms:us-east-1:123456789012:key/os5-17-kms";
    let other_kms_key = "arn:aws:kms:us-east-1:123456789012:key/os5-17-other";
    let mut provider = ok_or_fail(
      SseKeyProvider::with_local_master_key(1, [0x71_u8; 32]),
      "sse-s3 provider",
    );
    ok_or_fail(
      provider.register_kms_key(kms_key, 1, [0x82_u8; 32], true),
      "kms key",
    );
    ok_or_fail(
      provider.register_kms_key(other_kms_key, 1, [0x93_u8; 32], false),
      "other kms key",
    );
    let (addr, host, stop, srv) = start_sse_gateway(kv.clone(), obj.clone(), provider).await;
    let creds = (ak.as_str(), sk.as_slice());

    assert_eq!(
      send_signed(addr, &host, "PUT", "/enc-bkt", creds, &[], b"")
        .await
        .status,
      200
    );
    let enc_aes_xml = b"<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>";
    assert_eq!(
      send_signed(addr, &host, "PUT", "/enc-bkt?encryption", creds, &[], enc_aes_xml)
        .await
        .status,
      200
    );

    // 1. 1 KiB inline object encrypted via bucket default SSE-S3 AES256.
    let mut inline_plain = vec![0u8; 1024];
    inline_plain[..32].copy_from_slice(b"PAYROLL-SSN-123-45-6789-CONFID!!");
    for (i, b) in inline_plain[32..].iter_mut().enumerate() {
      *b = ((i * 13 + 5) & 0xff) as u8;
    }
    let put_inline = send_signed(
      addr,
      &host,
      "PUT",
      "/enc-bkt/inline-1k.csv",
      creds,
      &[],
      &inline_plain,
    )
    .await;
    assert_eq!(put_inline.status, 200);
    assert_eq!(
      put_inline.header("x-amz-server-side-encryption"),
      Some("AES256")
    );

    let bucket_res = ok_or_fail(
      plane
        .resource_by_name(tid, DEFAULT_BUCKET_NS, EngineId::S3.get(), "enc-bkt")
        .await,
      "lookup enc-bkt",
    );
    let bucket_id = match bucket_res {
      Some(r) => r.resource_id,
      None => {
        assert_eq!(tid.get(), 0, "missing enc-bkt");
        0
      }
    };
    let cur_key = object_current_key(bucket_id, "inline-1k.csv");
    let cur_raw = ok_or_fail(kv.get(&cur_key, None, None).await, "get cur").unwrap_or_default();
    let cur: ObjectCurrentRecord = ok_or_fail(icode_decode(&cur_raw), "decode cur");
    assert!(cur.inline_data.starts_with(CHUNK_MAGIC));
    assert!(
      !cur
        .inline_data
        .windows(16)
        .any(|w| w == b"PAYROLL-SSN-123-")
    );

    let get_inline =
      send_signed(addr, &host, "GET", "/enc-bkt/inline-1k.csv", creds, &[], b"").await;
    assert_eq!(get_inline.status, 200);
    assert_eq!(
      get_inline.header("x-amz-server-side-encryption"),
      Some("AES256")
    );
    assert_eq!(sha256(&get_inline.body), sha256(&inline_plain));

    let get_inline_range = send_signed(
      addr,
      &host,
      "GET",
      "/enc-bkt/inline-1k.csv",
      creds,
      &[("Range", "bytes=10-99")],
      b"",
    )
    .await;
    assert_eq!(get_inline_range.status, 206);
    assert_eq!(get_inline_range.body, inline_plain[10..=99]);

    // 2. 512 KiB and 8 MiB streaming objects with SSE-KMS (`aws:kms`).
    let secret_marker = b"TOP-SECRET-KMS-MARKER-8MIB";
    for sz in [512 * 1024_usize, 8 * 1024 * 1024_usize] {
      let mut big = vec![0x4au8; sz];
      big[..secret_marker.len()].copy_from_slice(secret_marker);
      for (i, b) in big[secret_marker.len()..].iter_mut().enumerate() {
        *b = ((i * 29 + 7) & 0xff) as u8;
      }
      let path = format!("/enc-bkt/big-{sz}.bin");
      let put_big = send_signed(
        addr,
        &host,
        "PUT",
        &path,
        creds,
        &[
          ("x-amz-server-side-encryption", "aws:kms"),
          ("x-amz-server-side-encryption-aws-kms-key-id", kms_key),
        ],
        &big,
      )
      .await;
      assert_eq!(put_big.status, 200);
      assert_eq!(
        put_big.header("x-amz-server-side-encryption"),
        Some("aws:kms")
      );
      assert_eq!(
        put_big.header("x-amz-server-side-encryption-aws-kms-key-id"),
        Some(kms_key)
      );

      let ex_raw = ok_or_fail(
        kv.get(&extra_meta_key(bucket_id, &format!("big-{sz}.bin")), None, None)
          .await,
        "get big extra",
      )
      .unwrap_or_default();
      let ex: ObjectExtraMeta = ok_or_fail(icode_decode(&ex_raw), "decode big extra");
      let ok = ok_or_fail(
        ex.blob_coord.unwrap_or_default().to_obj_key(),
        "big obj key",
      );
      let stored_blob = ok_or_fail(obj.get(&ok).await, "get stored blob").data;
      assert!(stored_blob.starts_with(CHUNK_MAGIC));
      assert!(
        !stored_blob
          .windows(secret_marker.len())
          .any(|w| w == secret_marker)
      );

      let got_big = send_signed(addr, &host, "GET", &path, creds, &[], b"").await;
      assert_eq!(got_big.status, 200);
      assert_eq!(sha256(&got_big.body), sha256(&big));

      let got_range = send_signed(
        addr,
        &host,
        "GET",
        &path,
        creds,
        &[("Range", "bytes=65500-131100")],
        b"",
      )
      .await;
      assert_eq!(got_range.status, 206);
      assert_eq!(got_range.body, big[65500..=131100]);
    }

    // 3. Multipart upload encrypted via SSE-KMS (`CHKMP001`).
    let init = send_signed(
      addr,
      &host,
      "POST",
      "/enc-bkt/mp-kms.bin?uploads",
      creds,
      &[
        ("x-amz-server-side-encryption", "aws:kms"),
        ("x-amz-server-side-encryption-aws-kms-key-id", kms_key),
      ],
      b"",
    )
    .await;
    assert_eq!(init.status, 200);
    let uid = xml_tag(init.body_str(), "UploadId").unwrap_or_default();
    assert!(!uid.is_empty());

    let mut mp_p1 = vec![0u8; 128 * 1024];
    mp_p1[..20].copy_from_slice(b"MP-SECRET-PART-ONE!!");
    let mut mp_p2 = vec![0x55u8; 64 * 1024];
    mp_p2[..20].copy_from_slice(b"MP-SECRET-PART-TWO!!");

    let r1 = send_signed(
      addr,
      &host,
      "PUT",
      &format!("/enc-bkt/mp-kms.bin?partNumber=1&uploadId={uid}"),
      creds,
      &[],
      &mp_p1,
    )
    .await;
    assert_eq!(r1.status, 200);
    let et1 = r1.header("etag").unwrap_or_default().to_owned();
    let r2 = send_signed(
      addr,
      &host,
      "PUT",
      &format!("/enc-bkt/mp-kms.bin?partNumber=2&uploadId={uid}"),
      creds,
      &[],
      &mp_p2,
    )
    .await;
    assert_eq!(r2.status, 200);
    let et2 = r2.header("etag").unwrap_or_default().to_owned();

    let comp_xml = format!(
      "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{et1}</ETag></Part><Part><PartNumber>2</PartNumber><ETag>{et2}</ETag></Part></CompleteMultipartUpload>"
    );
    let comp = send_signed(
      addr,
      &host,
      "POST",
      &format!("/enc-bkt/mp-kms.bin?uploadId={uid}"),
      creds,
      &[],
      comp_xml.as_bytes(),
    )
    .await;
    assert_eq!(comp.status, 200);
    assert_eq!(comp.header("x-amz-server-side-encryption"), Some("aws:kms"));

    let mp_ex_raw = ok_or_fail(
      kv.get(&extra_meta_key(bucket_id, "mp-kms.bin"), None, None)
        .await,
      "get mp extra",
    )
    .unwrap_or_default();
    let mp_ex: ObjectExtraMeta = ok_or_fail(icode_decode(&mp_ex_raw), "decode mp extra");
    let mp_ok = ok_or_fail(
      mp_ex.blob_coord.unwrap_or_default().to_obj_key(),
      "mp obj key",
    );
    let mp_blob = ok_or_fail(obj.get(&mp_ok).await, "get mp blob").data;
    assert!(mp_blob.starts_with(MP_MAGIC));
    assert!(!mp_blob.windows(20).any(|w| w == b"MP-SECRET-PART-ONE!!"));
    assert!(!mp_blob.windows(20).any(|w| w == b"MP-SECRET-PART-TWO!!"));

    let mut mp_expected = mp_p1.clone();
    mp_expected.extend_from_slice(&mp_p2);
    let got_mp = send_signed(addr, &host, "GET", "/enc-bkt/mp-kms.bin", creds, &[], b"").await;
    assert_eq!(got_mp.status, 200);
    assert_eq!(sha256(&got_mp.body), sha256(&mp_expected));

    let got_mp_range = send_signed(
      addr,
      &host,
      "GET",
      "/enc-bkt/mp-kms.bin",
      creds,
      &[("Range", "bytes=130000-140000")],
      b"",
    )
    .await;
    assert_eq!(got_mp_range.status, 206);
    assert_eq!(got_mp_range.body, mp_expected[130000..=140000]);

    // 4. Tamper rejection: wrapped_dek, sse_kms_key_id, and ciphertext bytes must all fail read.
    // 4a) Tamper ciphertext byte inside inline ObjectCurrentRecord.
    let mut bad_ct_cur = cur.clone();
    let last_ct = bad_ct_cur.inline_data.len() - 1;
    bad_ct_cur.inline_data[last_ct] ^= 0xff;
    let mut f1 = Vec::new();
    ok_or_fail(push_unique_fence(&kv, &mut f1, &cur_key), "f1");
    let mut txn1 = ok_or_fail(kv.begin(None).await, "txn1");
    ok_or_fail(txn1.put(cur_key.clone(), icode_encode(&bad_ct_cur)), "put bad ct");
    ok_or_fail(txn1.commit(&f1, None).await, "commit bad ct");
    let fail_ct =
      send_signed(addr, &host, "GET", "/enc-bkt/inline-1k.csv", creds, &[], b"").await;
    assert!(fail_ct.status >= 400);

    // 4b) Tamper wrapped_dek byte in ObjectExtraMeta of 512 KiB KMS object.
    let big_512_ex_key = extra_meta_key(bucket_id, "big-524288.bin");
    let orig_512_raw = ok_or_fail(kv.get(&big_512_ex_key, None, None).await, "get 512 ex")
      .unwrap_or_default();
    let mut tampered_dek_ex: ObjectExtraMeta =
      ok_or_fail(icode_decode(&orig_512_raw), "dec 512 ex");
    if let SseMeta::AwsKms { ref mut env, .. } = tampered_dek_ex.sse {
      let last = env.len() - 1;
      env[last] ^= 0x55;
    }
    let mut f2 = Vec::new();
    ok_or_fail(push_unique_fence(&kv, &mut f2, &big_512_ex_key), "f2");
    let mut txn2 = ok_or_fail(kv.begin(None).await, "txn2");
    ok_or_fail(
      txn2.put(big_512_ex_key.clone(), icode_encode(&tampered_dek_ex)),
      "put bad dek",
    );
    ok_or_fail(txn2.commit(&f2, None).await, "commit bad dek");
    let fail_dek = send_signed(
      addr,
      &host,
      "GET",
      "/enc-bkt/big-524288.bin",
      creds,
      &[],
      b"",
    )
    .await;
    assert!(fail_dek.status >= 400);

    // 4c) Restore wrapped_dek, tamper kms_key_id to another registered KMS key -> AAD mismatch fails.
    let mut wrong_kms_ex: ObjectExtraMeta =
      ok_or_fail(icode_decode(&orig_512_raw), "dec 512 ex 2");
    if let SseMeta::AwsKms { ref mut key_id, .. } = wrong_kms_ex.sse {
      *key_id = String::from(other_kms_key);
    }
    let mut txn3 = ok_or_fail(kv.begin(None).await, "txn3");
    ok_or_fail(
      txn3.put(big_512_ex_key, icode_encode(&wrong_kms_ex)),
      "put bad kms id",
    );
    ok_or_fail(txn3.commit(&f2, None).await, "commit bad kms id");
    let fail_kms = send_signed(
      addr,
      &host,
      "GET",
      "/enc-bkt/big-524288.bin",
      creds,
      &[],
      b"",
    )
    .await;
    assert!(fail_kms.status >= 400);

    // 4d) Tamper out-of-line ciphertext byte in ObjStore for mp-kms.bin.
    let mut bad_mp = mp_blob;
    let mp_ct_off = bad_mp.len() / 2;
    bad_mp[mp_ct_off] ^= 0xff;
    assert!(ok_or_fail(obj.delete(&mp_ok, DeleteCond::any()).await, "del mp blob"));
    let _ = ok_or_fail(
      obj.put(&mp_ok, &bad_mp, PutCond::if_absent()).await,
      "put bad mp blob",
    );
    let fail_mp_ct = send_signed(addr, &host, "GET", "/enc-bkt/mp-kms.bin", creds, &[], b"").await;
    assert!(fail_mp_ct.status >= 400);

    let list_res = ok_or_fail(obj.list_page(&ListPageReq::prefix("", 64)).await, "list obj");
    assert!(!list_res.item_li.is_empty());

    // 5. UR2_12: Cross-version ciphertext + envelope swap must fail GET and HEAD (>= 400).
    assert_eq!(
      send_signed(addr, &host, "PUT", "/ver-bkt", creds, &[], b"")
        .await
        .status,
      200
    );
    assert_eq!(
      send_signed(
        addr,
        &host,
        "PUT",
        "/ver-bkt?versioning",
        creds,
        &[],
        b"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>"
      )
      .await
      .status,
      200
    );
    let ver_bkt_id = ok_or_fail(
      plane
        .resource_by_name(tid, DEFAULT_BUCKET_NS, EngineId::S3.get(), "ver-bkt")
        .await,
      "lookup ver-bkt",
    )
    .map_or(0, |r| r.resource_id);
    assert_ne!(ver_bkt_id, 0);

    // 5a) Versioned SSE-S3 (AES256) inline cross-version swap rejected on GET & HEAD.
    let sse_aes = [("x-amz-server-side-encryption", "AES256")];
    let v1_aes_plain = b"aes-v1-secret-payload";
    let mut aes_vids = Vec::new();
    for body in [v1_aes_plain.as_slice(), b"aes-v2-secret-payload".as_slice()] {
      let r = send_signed(addr, &host, "PUT", "/ver-bkt/aes.bin", creds, &sse_aes, body).await;
      assert_eq!(r.status, 200);
      aes_vids.push(r.header("x-amz-version-id").unwrap_or("").to_owned());
    }
    assert_ne!(aes_vids[0], aes_vids[1]);
    swap_v1_into_v2_and_assert_rejected(&SwapVerCheck {
      kv: &kv,
      addr,
      host: &host,
      creds,
      bucket_id: ver_bkt_id,
      key: "aes.bin",
      vid1: &aes_vids[0],
      vid2: &aes_vids[1],
    })
    .await;
    let get_aes_v1 = send_signed(addr, &host, "GET", &format!("/ver-bkt/aes.bin?versionId={}", aes_vids[0]), creds, &[], b"").await;
    assert_eq!(get_aes_v1.status, 200);
    assert_eq!(get_aes_v1.body, v1_aes_plain);

    // 5b) Versioned SSE-KMS (same kms_key) out-of-line blob + env swap rejected on GET & HEAD.
    let sse_kms = [
      ("x-amz-server-side-encryption", "aws:kms"),
      ("x-amz-server-side-encryption-aws-kms-key-id", kms_key),
    ];
    let mut kms_vids = Vec::new();
    for fill in [0x31_u8, 0x42_u8] {
      let r = send_signed(addr, &host, "PUT", "/ver-bkt/kms.bin", creds, &sse_kms, &vec![fill; 192 * 1024]).await;
      assert_eq!(r.status, 200);
      kms_vids.push(r.header("x-amz-version-id").unwrap_or("").to_owned());
    }
    swap_v1_into_v2_and_assert_rejected(&SwapVerCheck {
      kv: &kv,
      addr,
      host: &host,
      creds,
      bucket_id: ver_bkt_id,
      key: "kms.bin",
      vid1: &kms_vids[0],
      vid2: &kms_vids[1],
    })
    .await;

    // 5c) Versioned SSE-KMS multipart (`CHKMP001`) cross-version swap rejected on GET & HEAD.
    let mut mp_vids = Vec::new();
    for fill in [0x51_u8, 0x62_u8] {
      let mp_init = send_signed(addr, &host, "POST", "/ver-bkt/mp.bin?uploads", creds, &sse_kms, b"").await;
      assert_eq!(mp_init.status, 200);
      let mp_uid = xml_tag(mp_init.body_str(), "UploadId").unwrap_or_default();
      let part_resp = send_signed(addr, &host, "PUT", &format!("/ver-bkt/mp.bin?partNumber=1&uploadId={mp_uid}"), creds, &[], &vec![fill; 64 * 1024]).await;
      assert_eq!(part_resp.status, 200);
      let part_et = part_resp.header("etag").unwrap_or_default().to_owned();
      let comp_body = format!("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{part_et}</ETag></Part></CompleteMultipartUpload>");
      let mp_comp = send_signed(addr, &host, "POST", &format!("/ver-bkt/mp.bin?uploadId={mp_uid}"), creds, &[], comp_body.as_bytes()).await;
      assert_eq!(mp_comp.status, 200);
      mp_vids.push(mp_comp.header("x-amz-version-id").unwrap_or("").to_owned());
    }
    swap_v1_into_v2_and_assert_rejected(&SwapVerCheck {
      kv: &kv,
      addr,
      host: &host,
      creds,
      bucket_id: ver_bkt_id,
      key: "mp.bin",
      vid1: &mp_vids[0],
      vid2: &mp_vids[1],
    })
    .await;

    stop.trigger();
    ok_or_fail(srv.await, "srv shutdown");
  });
}
