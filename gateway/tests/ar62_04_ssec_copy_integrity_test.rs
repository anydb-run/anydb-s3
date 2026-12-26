//! Regression tests for AR62_04:
//! - CopyObject (`prepare_reencrypt_source`) and UploadPartCopy enforce `ObjectCurrentRecord.size_byte`
//!   on inline `SSECCK01` and `SSECMP01` payloads
//! - `CompleteMultipartUpload` (`resolve_part_chunk_len`) decodes and verifies `SSECCK01` part
//!   headers even when `stored_len == ssec_chunked_total_len(p.size_byte, SSEC_CHUNK_BYTE)`

mod common;
#[path = "common/gw.rs"]
mod gw;

use core::net::SocketAddr;

use anydb_base::crypto::md5;
use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_obj_s3::{ObjectCurrentRecord, key::object_current_key};
use anydb_s3_gateway::{
  S3GatewayCfg, bind_s3_gateway,
  checksum::base64_encode,
  meta::{
    DEFAULT_BUCKET_NS, MultipartPartRecord, ScopedBlobCoord, mp_part_range, parse_upload_id,
    push_unique_fence,
  },
};
use anydb_spi_kv::{KeyRange, KvStore, KvTxn};
use anydb_spi_obj::{DeleteCond, ObjStore, PutCond};
use anydb_spi_type::EngineId;
use chunk_aead::{CHUNK_MAGIC, MP_MAGIC};
use common::{send_signed, setup_tenant_owner, xml_tag};
use gw::{assert_s3_err, init_plane, ok_or_fail, start_gateway};
use hio::{Runtime, spawn_local};
use icode::{decode as icode_decode, encode as icode_encode};

fn ssec_dst_hdrs<'a>(b64: &'a str, md5_b64: &'a str) -> [(&'a str, &'a str); 3] {
  [
    ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
    ("x-amz-server-side-encryption-customer-key", b64),
    ("x-amz-server-side-encryption-customer-key-md5", md5_b64),
  ]
}

fn ssec_copy_hdrs<'a>(src: &'a str, b64: &'a str, md5_b64: &'a str) -> [(&'a str, &'a str); 4] {
  [
    ("x-amz-copy-source", src),
    (
      "x-amz-copy-source-server-side-encryption-customer-algorithm",
      "AES256",
    ),
    ("x-amz-copy-source-server-side-encryption-customer-key", b64),
    (
      "x-amz-copy-source-server-side-encryption-customer-key-md5",
      md5_b64,
    ),
  ]
}

fn decode_current_rec(bytes: &[u8]) -> ObjectCurrentRecord {
  ok_or_fail(icode_decode(bytes), "decode ObjectCurrentRecord")
}

async fn commit_kv_record(kv: &MemKvStore, key: Vec<u8>, val: Vec<u8>) {
  let mut fence_li = Vec::new();
  ok_or_fail(push_unique_fence(kv, &mut fence_li, &key), "fence");
  let mut txn = ok_or_fail(kv.begin(None).await, "begin txn");
  ok_or_fail(txn.put(key, val), "put kv");
  ok_or_fail(txn.commit(&fence_li, None).await, "commit kv");
}

fn extract_header_tag(resp: &common::HttpResp, name: &str) -> String {
  match resp.header(name) {
    Some(v) => v.to_owned(),
    None => {
      assert_eq!(resp.status, 0, "missing header {name}");
      String::new()
    }
  }
}

fn extract_xml_tag(xml: &str, tag: &str) -> String {
  match xml_tag(xml, tag) {
    Some(v) => v,
    None => {
      assert_eq!(xml, tag, "missing XML tag <{tag}> in {xml}");
      String::new()
    }
  }
}

#[test]
fn ar62_04_copy_paths_verify_inline_ssec_plain_len() {
  let rt = ok_or_fail(Runtime::new(), "runtime ar62 copy");
  rt.block_on(async {
    let kv = MemKvStore::new();
    let plane = init_plane(kv.clone()).await;
    let (tid, _session, ak, sk) =
      setup_tenant_owner(&plane, "ar62-copy", "ar62-copy", b"secret-ar62-copy").await;
    let (addr, host, stop, srv) = start_gateway(kv.clone(), None).await;
    let creds = (ak.as_str(), sk.as_slice());

    assert_eq!(
      send_signed(addr, &host, "PUT", "/ar62-copy-bkt", creds, &[], b"")
        .await
        .status,
      200
    );

    let key_bytes = [0x42_u8; 32];
    let key_b64 = base64_encode(&key_bytes);
    let key_md5 = base64_encode(&md5(&key_bytes));
    let ssec_hdrs = ssec_dst_hdrs(&key_b64, &key_md5);

    let payload = vec![0x33_u8; 512];
    assert_eq!(
      send_signed(
        addr,
        &host,
        "PUT",
        "/ar62-copy-bkt/inline.bin",
        creds,
        &ssec_hdrs,
        &payload,
      )
      .await
      .status,
      200
    );

    let bucket_res = ok_or_fail(
      plane
        .resource_by_name(tid, DEFAULT_BUCKET_NS, EngineId::S3.get(), "ar62-copy-bkt")
        .await,
      "lookup bucket",
    );
    let bucket_id = match bucket_res {
      Some(r) => r.resource_id,
      None => {
        assert_eq!(tid.get(), 0, "bucket missing");
        0
      }
    };

    let init_dst = send_signed(
      addr,
      &host,
      "POST",
      "/ar62-copy-bkt/dst-mp.bin?uploads",
      creds,
      &ssec_hdrs,
      b"",
    )
    .await;
    assert_eq!(init_dst.status, 200);
    let dst_uid = extract_xml_tag(init_dst.body_str(), "UploadId");

    let cur_key = object_current_key(bucket_id, "inline.bin");
    let orig_bytes = match ok_or_fail(kv.get(&cur_key, None, None).await, "get cur") {
      Some(v) => v,
      None => {
        assert_eq!(bucket_id, 0, "missing ObjectCurrentRecord");
        Vec::new()
      }
    };
    let orig_cur = decode_current_rec(&orig_bytes);
    assert_eq!(orig_cur.size_byte, 512);

    // 1. Valid inline SSECCK01 payload, but ObjectCurrentRecord.size_byte disagrees (256 != 512).
    let mut mismatch_size_cur = orig_cur.clone();
    mismatch_size_cur.size_byte = 256;
    commit_kv_record(&kv, cur_key.clone(), icode_encode(&mismatch_size_cur)).await;

    let copy_hdrs = ssec_copy_hdrs("/ar62-copy-bkt/inline.bin", &key_b64, &key_md5);
    let copy_plain_dst = send_signed(
      addr,
      &host,
      "PUT",
      "/ar62-copy-bkt/reenc-plain.bin",
      creds,
      &copy_hdrs,
      b"",
    )
    .await;
    assert_s3_err(
      &copy_plain_dst,
      500,
      "InternalError",
      "CopyObject must reject inline SSECCK01 size_byte mismatch",
    );

    let mut copy_ssec_dst_hdrs = Vec::from(copy_hdrs);
    copy_ssec_dst_hdrs.extend_from_slice(&ssec_hdrs);
    let part_copy_mismatch = send_signed(
      addr,
      &host,
      "PUT",
      &format!("/ar62-copy-bkt/dst-mp.bin?partNumber=1&uploadId={dst_uid}"),
      creds,
      &copy_ssec_dst_hdrs,
      b"",
    )
    .await;
    assert_s3_err(
      &part_copy_mismatch,
      500,
      "InternalError",
      "UploadPartCopy must reject inline SSECCK01 size_byte mismatch",
    );

    // 2. Restore size_byte=512, tamper CHKAEAD1 header plain_len field inside inline_data.
    let mut bad_hdr_cur = orig_cur.clone();
    assert!(bad_hdr_cur.inline_data.starts_with(CHUNK_MAGIC));
    bad_hdr_cur.inline_data[16..24].copy_from_slice(&256_u64.to_be_bytes());
    commit_kv_record(&kv, cur_key, icode_encode(&bad_hdr_cur)).await;

    let copy_bad_hdr = send_signed(
      addr,
      &host,
      "PUT",
      "/ar62-copy-bkt/reenc-plain-2.bin",
      creds,
      &copy_hdrs,
      b"",
    )
    .await;
    assert_s3_err(
      &copy_bad_hdr,
      500,
      "InternalError",
      "CopyObject must reject tampered inline SSECCK01 header plain_len",
    );

    let part_copy_bad_hdr = send_signed(
      addr,
      &host,
      "PUT",
      &format!("/ar62-copy-bkt/dst-mp.bin?partNumber=1&uploadId={dst_uid}"),
      creds,
      &copy_ssec_dst_hdrs,
      b"",
    )
    .await;
    assert_s3_err(
      &part_copy_bad_hdr,
      500,
      "InternalError",
      "UploadPartCopy must reject tampered inline SSECCK01 header plain_len",
    );

    // 3. Inline SSECMP01 multipart object with ObjectCurrentRecord.size_byte mutated (512 -> 256).
    let init_src_mp = send_signed(
      addr,
      &host,
      "POST",
      "/ar62-copy-bkt/inline-mp.bin?uploads",
      creds,
      &ssec_hdrs,
      b"",
    )
    .await;
    assert_eq!(init_src_mp.status, 200);
    let src_uid = extract_xml_tag(init_src_mp.body_str(), "UploadId");
    let p_half = vec![0x77_u8; 256];
    let p1 = send_signed(
      addr,
      &host,
      "PUT",
      &format!("/ar62-copy-bkt/inline-mp.bin?partNumber=1&uploadId={src_uid}"),
      creds,
      &ssec_hdrs,
      &p_half,
    )
    .await;
    assert_eq!(p1.status, 200);
    let etag1 = extract_header_tag(&p1, "etag");
    let p2 = send_signed(
      addr,
      &host,
      "PUT",
      &format!("/ar62-copy-bkt/inline-mp.bin?partNumber=2&uploadId={src_uid}"),
      creds,
      &ssec_hdrs,
      &p_half,
    )
    .await;
    assert_eq!(p2.status, 200);
    let etag2 = extract_header_tag(&p2, "etag");
    let comp_xml = format!(
      "<CompleteMultipartUpload>\
       <Part><PartNumber>1</PartNumber><ETag>{etag1}</ETag></Part>\
       <Part><PartNumber>2</PartNumber><ETag>{etag2}</ETag></Part>\
       </CompleteMultipartUpload>"
    );
    assert_eq!(
      send_signed(
        addr,
        &host,
        "POST",
        &format!("/ar62-copy-bkt/inline-mp.bin?uploadId={src_uid}"),
        creds,
        &[],
        comp_xml.as_bytes(),
      )
      .await
      .status,
      200
    );

    let mp_cur_key = object_current_key(bucket_id, "inline-mp.bin");
    let mp_cur_bytes = match ok_or_fail(kv.get(&mp_cur_key, None, None).await, "get mp cur") {
      Some(v) => v,
      None => {
        assert_eq!(bucket_id, 0, "missing SSECMP01 ObjectCurrentRecord");
        Vec::new()
      }
    };
    let mut mp_cur = decode_current_rec(&mp_cur_bytes);
    assert_eq!(mp_cur.size_byte, 512);
    assert!(mp_cur.inline_data.starts_with(MP_MAGIC));
    mp_cur.size_byte = 256;
    commit_kv_record(&kv, mp_cur_key, icode_encode(&mp_cur)).await;

    let mp_copy_hdrs = ssec_copy_hdrs("/ar62-copy-bkt/inline-mp.bin", &key_b64, &key_md5);
    let mp_copy_resp = send_signed(
      addr,
      &host,
      "PUT",
      "/ar62-copy-bkt/reenc-mp.bin",
      creds,
      &mp_copy_hdrs,
      b"",
    )
    .await;
    assert_s3_err(
      &mp_copy_resp,
      500,
      "InternalError",
      "CopyObject must reject inline SSECMP01 total_plain != size_byte",
    );

    let mut mp_part_copy_hdrs = Vec::from(mp_copy_hdrs);
    mp_part_copy_hdrs.extend_from_slice(&ssec_hdrs);
    let mp_part_copy_resp = send_signed(
      addr,
      &host,
      "PUT",
      &format!("/ar62-copy-bkt/dst-mp.bin?partNumber=2&uploadId={dst_uid}"),
      creds,
      &mp_part_copy_hdrs,
      b"",
    )
    .await;
    assert_s3_err(
      &mp_part_copy_resp,
      500,
      "InternalError",
      "UploadPartCopy must reject inline SSECMP01 total_plain != size_byte",
    );

    stop.trigger();
    ok_or_fail(srv.await, "srv shutdown");
  });
}

#[test]
fn ar62_04_complete_multipart_rejects_same_len_tampered_ssec_part_header() {
  let rt = ok_or_fail(Runtime::new(), "runtime ar62 complete");
  rt.block_on(async {
    let kv = MemKvStore::new();
    let obj = MemObjStore::new();
    let plane = init_plane(kv.clone()).await;
    let (tid, _session, ak, sk) =
      setup_tenant_owner(&plane, "ar62-comp", "ar62-comp", b"secret-ar62-comp").await;
    let stop = Shutdown::new();
    let cfg = S3GatewayCfg {
      max_skew_secs: None,
      ..S3GatewayCfg::default()
    };
    let bind_addr: SocketAddr = ok_or_fail("127.0.0.1:0".parse(), "bind addr");
    let bound = ok_or_fail(
      bind_s3_gateway(bind_addr, kv.clone(), obj.clone(), cfg, stop.clone()),
      "bind gateway",
    );
    let addr = ok_or_fail(bound.local_addr(), "local addr");
    let host = addr.to_string();
    let srv = spawn_local(async move {
      let _ = bound.serve().await;
    });
    let creds = (ak.as_str(), sk.as_slice());

    assert_eq!(
      send_signed(addr, &host, "PUT", "/ar62-comp-bkt", creds, &[], b"")
        .await
        .status,
      200
    );
    let key_bytes = [0x61_u8; 32];
    let key_b64 = base64_encode(&key_bytes);
    let key_md5 = base64_encode(&md5(&key_bytes));
    let ssec_hdrs = ssec_dst_hdrs(&key_b64, &key_md5);

    let bucket_res = ok_or_fail(
      plane
        .resource_by_name(tid, DEFAULT_BUCKET_NS, EngineId::S3.get(), "ar62-comp-bkt")
        .await,
      "lookup bucket",
    );
    let bucket_id = match bucket_res {
      Some(r) => r.resource_id,
      None => {
        assert_eq!(tid.get(), 0, "bucket missing");
        0
      }
    };

    // Case 1: Inline SSECCK01 part with exact default chunked stored_len, header plain_len tampered.
    let init1 = send_signed(
      addr,
      &host,
      "POST",
      "/ar62-comp-bkt/inline-corrupt.bin?uploads",
      creds,
      &ssec_hdrs,
      b"",
    )
    .await;
    assert_eq!(init1.status, 200);
    let uid1 = extract_xml_tag(init1.body_str(), "UploadId");
    let up1 = send_signed(
      addr,
      &host,
      "PUT",
      &format!("/ar62-comp-bkt/inline-corrupt.bin?partNumber=1&uploadId={uid1}"),
      creds,
      &ssec_hdrs,
      &vec![0x11_u8; 512],
    )
    .await;
    assert_eq!(up1.status, 200);
    let etag1 = extract_header_tag(&up1, "etag");

    let uid1_num = ok_or_fail(parse_upload_id(&uid1), "uid1");
    let (ps1, pe1) = mp_part_range(bucket_id, uid1_num);
    let pairs1 = ok_or_fail(
      kv.scan(&KeyRange::forward(ps1, pe1, 4), None, None).await,
      "scan inline part",
    );
    assert_eq!(pairs1.len(), 1);
    let mut rec1: MultipartPartRecord = ok_or_fail(icode_decode(&pairs1[0].val), "decode part1");
    assert!(rec1.blob_coord.is_none());
    assert!(rec1.inline_data.starts_with(CHUNK_MAGIC));
    rec1.inline_data[16..24].copy_from_slice(&256_u64.to_be_bytes());
    commit_kv_record(&kv, pairs1[0].key.clone(), icode_encode(&rec1)).await;

    let comp1 = format!(
      "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag1}</ETag></Part></CompleteMultipartUpload>"
    );
    let comp_resp1 = send_signed(
      addr,
      &host,
      "POST",
      &format!("/ar62-comp-bkt/inline-corrupt.bin?uploadId={uid1}"),
      creds,
      &[],
      comp1.as_bytes(),
    )
    .await;
    assert_s3_err(
      &comp_resp1,
      500,
      "InternalError",
      "CompleteMultipartUpload must decode inline SSECCK01 header even when stored_len matches default stride",
    );
    let check_not_committed1 = send_signed(
      addr,
      &host,
      "GET",
      "/ar62-comp-bkt/inline-corrupt.bin",
      creds,
      &ssec_hdrs,
      b"",
    )
    .await;
    assert_s3_err(
      &check_not_committed1,
      404,
      "NoSuchKey",
      "corrupt inline multipart object must not be committed",
    );

    // Case 2: Out-of-line SSECCK01 part with exact default chunked stored_len, header plain_len tampered.
    let init2 = send_signed(
      addr,
      &host,
      "POST",
      "/ar62-comp-bkt/ool-corrupt.bin?uploads",
      creds,
      &ssec_hdrs,
      b"",
    )
    .await;
    assert_eq!(init2.status, 200);
    let uid2 = extract_xml_tag(init2.body_str(), "UploadId");
    let up2 = send_signed(
      addr,
      &host,
      "PUT",
      &format!("/ar62-comp-bkt/ool-corrupt.bin?partNumber=1&uploadId={uid2}"),
      creds,
      &ssec_hdrs,
      &vec![0x22_u8; 96 * 1024],
    )
    .await;
    assert_eq!(up2.status, 200);
    let etag2 = extract_header_tag(&up2, "etag");

    let uid2_num = ok_or_fail(parse_upload_id(&uid2), "uid2");
    let (ps2, pe2) = mp_part_range(bucket_id, uid2_num);
    let pairs2 = ok_or_fail(
      kv.scan(&KeyRange::forward(ps2, pe2, 4), None, None).await,
      "scan ool part",
    );
    assert_eq!(pairs2.len(), 1);
    let rec2: MultipartPartRecord = ok_or_fail(icode_decode(&pairs2[0].val), "decode part2");
    let part_coord = match rec2.blob_coord {
      Some(c) => c,
      None => {
        assert_eq!(rec2.part_number, 0, "missing blob_coord on ool part");
        ScopedBlobCoord::default()
      }
    };
    let part_ok = ok_or_fail(part_coord.to_obj_key(), "parse part ok");
    let mut stored_blob = ok_or_fail(obj.get(&part_ok).await, "get ool part").data;
    assert!(stored_blob.starts_with(CHUNK_MAGIC));
    stored_blob[16..24].copy_from_slice(&(64 * 1024_u64).to_be_bytes());
    assert!(ok_or_fail(obj.delete(&part_ok, DeleteCond::any()).await, "delete old ool part"));
    let _ = ok_or_fail(
      obj.put(&part_ok, &stored_blob, PutCond::if_absent()).await,
      "rewrite tampered ool part",
    );

    let comp2 = format!(
      "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag2}</ETag></Part></CompleteMultipartUpload>"
    );
    let comp_resp2 = send_signed(
      addr,
      &host,
      "POST",
      &format!("/ar62-comp-bkt/ool-corrupt.bin?uploadId={uid2}"),
      creds,
      &[],
      comp2.as_bytes(),
    )
    .await;
    assert_s3_err(
      &comp_resp2,
      500,
      "InternalError",
      "CompleteMultipartUpload must decode out-of-line SSECCK01 header even when stored_len matches default stride",
    );
    let check_not_committed2 = send_signed(
      addr,
      &host,
      "GET",
      "/ar62-comp-bkt/ool-corrupt.bin",
      creds,
      &ssec_hdrs,
      b"",
    )
    .await;
    assert_s3_err(
      &check_not_committed2,
      404,
      "NoSuchKey",
      "corrupt out-of-line multipart object must not be committed",
    );

    stop.trigger();
    ok_or_fail(srv.await, "srv shutdown");
  });
}
