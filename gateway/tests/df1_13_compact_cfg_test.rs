//! Integration tests for DF1_13:
//! - `u64` upload_id KV keys + 16-hex HTTP boundary validation
//! - Slim `MultipartUploadRecord` (`SseMeta` + `OptMeta`, zero key/SSE string duplication)
//! - Bitmask `CorsRule`, `u8` `BucketEncryptionConfig`, `Option<u64>` epoch-ms `LifecycleRule`
//! - `BucketPolicyRecord::policy_hash` + `O(1)` `PolicyCache` hit/invalidation

mod common;
#[path = "common/gw.rs"]
mod gw;

use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_s3_gateway::{
  CAP_S3_READ, S3Store,
  auth::{QueryParams, parse_s3_target},
  meta::{
    MultipartUploadRecord, SseAlg, SseMeta, cleanup_upload_key, decode_cleanup_upload_key,
    decode_mp_part_num, decode_mp_upload_index_key, decode_mp_upload_key, format_upload_id,
    mp_part_key, mp_upload_index_key, mp_upload_key, parse_upload_id,
  },
  xml_config::{parse_encryption_xml, render_encryption_xml},
};
use anydb_spi_kv::KvStore;
use anydb_spi_tenant::{AuthSession, CapMask, TriggerCtx};
use anydb_spi_type::{EngineId, PrincipalId};
use common::{send_signed, setup_tenant_owner, xml_tag};
use gw::{assert_s3_err, init_plane, ok_or_fail, start_gateway};

#[hio::test]
async fn df1_13_upload_id_u64_keys_hex_boundaries_and_slim_record() {
  // 1. Fixed compact binary widths for upload_id KV keys.
  let bid = 0x1122_3344_5566_7788_u64;
  let uid = 0x00ab_cdef_1234_5678_u64;
  let uk = mp_upload_key(bid, uid);
  assert_eq!(uk.len(), 2 + 8 + 8);
  assert_eq!(decode_mp_upload_key(&uk), Some((bid, uid)));

  let ik = mp_upload_index_key(bid, "dir/obj.bin", uid);
  assert_eq!(
    decode_mp_upload_index_key(&ik),
    Some((bid, String::from("dir/obj.bin"), uid))
  );

  let pk = mp_part_key(bid, uid, 7);
  assert_eq!(pk.len(), 2 + 8 + 8 + 4);
  assert_eq!(decode_mp_part_num(&pk), Some(7));

  let ck = cleanup_upload_key(bid, uid);
  assert_eq!(ck.len(), 3 + 8 + 8);
  assert_eq!(decode_cleanup_upload_key(&ck), Some((bid, uid)));

  // 2. 16-hex roundtrip and boundary rejections.
  for val in [0_u64, 1, 0x0123_4567_89ab_cdef, u64::MAX] {
    let hex = format_upload_id(val);
    assert_eq!(hex.len(), 16);
    assert_eq!(parse_upload_id(&hex), Ok(val));
    assert_eq!(parse_upload_id(&hex.to_ascii_uppercase()), Ok(val));
  }
  for bad in [
    "",
    "123",
    "0123456789abcdef0",
    "0123456789abcdeg",
    "not-hex-id-12345",
  ] {
    assert!(parse_upload_id(bad).is_err(), "expected Err for {bad}");
  }

  // 3. Compact MultipartUploadRecord fixed encoding (18B default vs >50B legacy).
  let default_enc = icode::encode(&MultipartUploadRecord::default());
  assert!(
    default_enc.len() <= 20,
    "slim MultipartUploadRecord default should be <= 20B, got {}",
    default_enc.len()
  );
  let sample = MultipartUploadRecord {
    key: String::from("k"),
    content_type: String::from("text/plain"),
    checksum_alg: 0,
    sse: SseMeta::None,
    opt: None,
    created_ms: 1_700_000_000_000,
  };
  let decoded: MultipartUploadRecord = ok_or_fail(icode::decode(&icode::encode(&sample)), "dec mp");
  assert_eq!(decoded, sample);

  // 4. HTTP uploadId validation and end-to-end multipart upload with slim record.
  let kv = MemKvStore::new();
  let plane = init_plane(kv.clone()).await;
  let (tid, _, ak, sk) = setup_tenant_owner(&plane, "df1-13-u", "df113u", b"sec-df1-13").await;
  let creds = (ak.as_str(), sk.as_slice());
  let (addr, host, stop, srv) = start_gateway(kv.clone(), None).await;

  assert_eq!(
    send_signed(addr, &host, "PUT", "/mp-compact", creds, &[], b"")
      .await
      .status,
    200
  );

  let bad_put = send_signed(
    addr,
    &host,
    "PUT",
    "/mp-compact/a.bin?partNumber=1&uploadId=bad-uid",
    creds,
    &[],
    b"abc",
  )
  .await;
  assert_s3_err(
    &bad_put,
    400,
    "InvalidArgument",
    "PUT part invalid uploadId",
  );

  let bad_list = send_signed(
    addr,
    &host,
    "GET",
    "/mp-compact/a.bin?uploadId=0000",
    creds,
    &[],
    b"",
  )
  .await;
  assert_s3_err(
    &bad_list,
    400,
    "InvalidArgument",
    "GET parts invalid uploadId",
  );

  let bad_marker = send_signed(
    addr,
    &host,
    "GET",
    "/mp-compact?uploads&key-marker=a&upload-id-marker=bad",
    creds,
    &[],
    b"",
  )
  .await;
  assert_s3_err(
    &bad_marker,
    400,
    "InvalidArgument",
    "ListMultipartUploads invalid upload-id-marker",
  );

  let missing = send_signed(
    addr,
    &host,
    "GET",
    "/mp-compact/a.bin?uploadId=0123456789abcdef",
    creds,
    &[],
    b"",
  )
  .await;
  assert_s3_err(
    &missing,
    404,
    "NoSuchUpload",
    "missing valid 16-hex uploadId",
  );

  // Full multipart roundtrip verifying KV row uses u64 key + slim record.
  let init = send_signed(
    addr,
    &host,
    "POST",
    "/mp-compact/item.bin?uploads",
    creds,
    &[
      ("x-amz-meta-tag", "compact"),
      ("content-type", "text/plain"),
    ],
    b"",
  )
  .await;
  assert_eq!(init.status, 200);
  let uid_hex = ok_or_fail(
    xml_tag(init.body_str(), "UploadId").ok_or("uid"),
    "UploadId",
  );
  let uid_num = ok_or_fail(parse_upload_id(&uid_hex), "parse uid");
  let bid = ok_or_fail(
    ok_or_fail(
      plane
        .resource_by_name(tid, "default", EngineId::S3.get(), "mp-compact")
        .await,
      "res",
    )
    .ok_or("missing bucket"),
    "bucket",
  )
  .resource_id;
  let kv_raw = ok_or_fail(
    ok_or_fail(
      kv.get(&mp_upload_key(bid, uid_num), None, None).await,
      "kv get",
    )
    .ok_or("missing upload row"),
    "upload row",
  );
  let up_rec: MultipartUploadRecord = ok_or_fail(icode::decode(&kv_raw), "decode mp upload");
  assert_eq!(up_rec.key, "item.bin");
  assert_eq!(up_rec.content_type, "text/plain");
  assert!(up_rec.opt.is_some());

  let p1 = send_signed(
    addr,
    &host,
    "PUT",
    &format!("/mp-compact/item.bin?partNumber=1&uploadId={uid_hex}"),
    creds,
    &[],
    b"hello-df1-13",
  )
  .await;
  assert_eq!(p1.status, 200);
  let etag1 = ok_or_fail(p1.header("etag").ok_or("etag"), "etag1");
  let comp_body = format!(
    "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag1}</ETag></Part></CompleteMultipartUpload>"
  );
  let comp = send_signed(
    addr,
    &host,
    "POST",
    &format!("/mp-compact/item.bin?uploadId={uid_hex}"),
    creds,
    &[],
    comp_body.as_bytes(),
  )
  .await;
  assert_eq!(comp.status, 200);
  let got = send_signed(addr, &host, "GET", "/mp-compact/item.bin", creds, &[], b"").await;
  assert_eq!(got.status, 200);
  assert_eq!(got.body, b"hello-df1-13");
  assert_eq!(got.header("x-amz-meta-tag"), Some("compact"));
  assert!(parse_s3_target(None, "/mp-compact/item.bin", None).is_ok());

  stop.trigger();
  ok_or_fail(srv.await, "srv");
}

#[hio::test]
async fn df1_13_compact_bucket_cfgs_and_policy_hash_cache_o1() {
  let kv = MemKvStore::new();
  let obj = MemObjStore::new();
  let plane = init_plane(kv.clone()).await;
  let (tid, owner_sess, ak, sk) =
    setup_tenant_owner(&plane, "df1-13-c", "df113c", b"sec-df1-13-c").await;
  let reader = ok_or_fail(
    plane
      .create_principal(&owner_sess, "reader-df1-13", CapMask::from_raw(CAP_S3_READ))
      .await,
    "reader",
  );
  let reader_sess = AuthSession {
    tenant_id: tid,
    principal_id: ok_or_fail(PrincipalId::new(reader.principal_id).ok_or("pid"), "pid"),
    engine_id: EngineId::S3,
    cap_mask: CapMask::from_raw(CAP_S3_READ),
    trigger_ctx: TriggerCtx::new(0),
    is_system: false,
  };
  let store = ok_or_fail(S3Store::new(kv.clone(), obj), "store");
  let (addr, host, stop, srv) = start_gateway(kv.clone(), None).await;
  let creds = (ak.as_str(), sk.as_slice());
  assert_eq!(
    send_signed(addr, &host, "PUT", "/cfg-bkt", creds, &[], b"")
      .await
      .status,
    200
  );

  // 1. CORS bitmask roundtrip across all 5 HTTP methods.
  let cors_xml = br#"<CORSConfiguration><CORSRule>
    <ID>r1</ID>
    <AllowedOrigin>https://app.example.com</AllowedOrigin>
    <AllowedMethod>HEAD</AllowedMethod>
    <AllowedMethod>GET</AllowedMethod>
    <AllowedMethod>POST</AllowedMethod>
    <AllowedMethod>PUT</AllowedMethod>
    <AllowedMethod>DELETE</AllowedMethod>
    <AllowedHeader>x-amz-*</AllowedHeader>
    <ExposeHeader>ETag</ExposeHeader>
    <MaxAgeSeconds>600</MaxAgeSeconds>
  </CORSRule></CORSConfiguration>"#;
  assert_eq!(
    send_signed(addr, &host, "PUT", "/cfg-bkt?cors", creds, &[], cors_xml)
      .await
      .status,
    200
  );
  let got_cors = send_signed(addr, &host, "GET", "/cfg-bkt?cors", creds, &[], b"").await;
  assert_eq!(got_cors.status, 200);
  let cors_body = got_cors.body_str();
  for m in ["GET", "PUT", "POST", "DELETE", "HEAD"] {
    assert!(cors_body.contains(&format!("<AllowedMethod>{m}</AllowedMethod>")));
  }

  // 2. Lifecycle Option<u64> epoch-ms date roundtrip.
  let lc_xml = br#"<LifecycleConfiguration><Rule>
    <ID>date-rule</ID>
    <Filter><Prefix>tmp/</Prefix></Filter>
    <Status>Enabled</Status>
    <Expiration><Date>2030-01-15T00:00:00Z</Date></Expiration>
  </Rule></LifecycleConfiguration>"#;
  assert_eq!(
    send_signed(addr, &host, "PUT", "/cfg-bkt?lifecycle", creds, &[], lc_xml)
      .await
      .status,
    200
  );
  let got_lc = send_signed(addr, &host, "GET", "/cfg-bkt?lifecycle", creds, &[], b"").await;
  assert_eq!(got_lc.status, 200);
  let lc_body = got_lc.body_str();
  assert!(
    lc_body.contains("<Date>2030-01-15T00:00:00.000Z</Date>"),
    "unexpected lifecycle XML: {lc_body}"
  );

  // 3. BucketEncryptionConfig u8 tag roundtrip.
  let enc_xml = br#"<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>"#;
  let enc_cfg = ok_or_fail(parse_encryption_xml(enc_xml), "parse enc");
  assert_eq!(enc_cfg.sse_algorithm, SseAlg::Aes256.tag());
  assert_eq!(enc_cfg.alg(), SseAlg::Aes256);
  assert!(render_encryption_xml(&enc_cfg).contains("<SSEAlgorithm>AES256</SSEAlgorithm>"));

  // 4. BucketPolicyRecord::policy_hash + O(1) policy_cache hit & invalidation.
  assert_eq!(
    send_signed(addr, &host, "PUT", "/pol-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  let allow_pol = format!(
    r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{{"AWS":"arn:aws:iam::{}:user/{}"}},"Action":"s3:ListBucket","Resource":"arn:aws:s3:::pol-bkt"}}]}}"#,
    tid.get(),
    reader_sess.principal_id.get()
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/pol-bkt?policy",
      creds,
      &[],
      allow_pol.as_bytes()
    )
    .await
    .status,
    204
  );
  // Multiple hits resolve O(1) via policy_hash + len without recompile.
  let empty_q = QueryParams::default();
  let _ = ok_or_fail(
    store.list_objects(&reader_sess, "pol-bkt", &empty_q).await,
    "read1",
  );
  let _ = ok_or_fail(
    store.list_objects(&reader_sess, "pol-bkt", &empty_q).await,
    "read2",
  );

  // Update policy to Deny -> cache must invalidate immediately via new policy_hash.
  let deny_pol = format!(
    r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Deny","Principal":{{"AWS":"arn:aws:iam::{}:user/{}"}},"Action":"s3:ListBucket","Resource":"arn:aws:s3:::pol-bkt"}}]}}"#,
    tid.get(),
    reader_sess.principal_id.get()
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/pol-bkt?policy",
      creds,
      &[],
      deny_pol.as_bytes()
    )
    .await
    .status,
    204
  );
  let denied = store.list_objects(&reader_sess, "pol-bkt", &empty_q).await;
  assert!(denied.is_err(), "updated policy_hash must invalidate cache");

  stop.trigger();
  ok_or_fail(srv.await, "srv");
}
