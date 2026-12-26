//! Regression tests for DF1_12:
//! - Eliminating cross-row redundant key/size/etag/updated_ms mirroring across 5 KV rows
//! - Binarized SSE-S3/SSE-C/ChecksumDigest/StoredVersionId/ScopedBlobCoord (>= 45% byte reduction)
//! - Full 128-bit ETag + `multipart_parts` on `ObjectCurrentRecord` & `ObjectVersionRecord` (no zero-low-64 fallback)
//! - `#[icode(default)]` forward-compatible decoding across all S3 metadata records

mod common;
#[path = "common/gw.rs"]
mod gw;

use anydb_base::crypto::{md5, sha256};
use anydb_mock_kv::MemKvStore;
use anydb_obj_s3::{
  BlobRef, ObjectCurrentRecord, ObjectVersionRecord, Placement,
  key::{object_current_key, object_version_key},
};
use anydb_s3_gateway::{
  checksum::{S3ChecksumAlg, base64_encode},
  meta::{
    BLOB_KIND_OBJECT, ChecksumDigest, DEFAULT_BUCKET_NS, ObjectExtraMeta, ObjectVersionMeta,
    ScopedBlobCoord, SseAlg, SseCAlg, StoredVersionId, VersionListEntry, compute_etag_128,
    etag_bytes_from_halves, extra_meta_key, format_etag_bytes, push_unique_fence, version_list_key,
    version_meta_key,
  },
};
use anydb_spi_kv::{KvStore, KvTxn};
use anydb_spi_type::EngineId;
use common::{send_signed, setup_tenant_owner, xml_tag};
use gw::{assert_s3_err, init_plane, ok_or_fail, start_gateway};
use hio::Runtime;
use icode::{Decode, Encode};

#[derive(Encode, Decode)]
struct LegacyObjectCurrent {
  bucket_id: u64,
  key: String,
  version_seq: u64,
  size_byte: u64,
  etag: u64,
  placement: Placement,
  inline_data: Vec<u8>,
  blob_ref: Option<BlobRef>,
  updated_ms: u64,
}

#[derive(Encode, Decode)]
struct LegacyObjectVersion {
  bucket_id: u64,
  key: String,
  hlc_physical_ms: u64,
  hlc_logical: u32,
  seq: u64,
  size_byte: u64,
  etag: u64,
  is_current: bool,
  placement: Placement,
  inline_data: Vec<u8>,
  blob_ref: Option<BlobRef>,
}

#[derive(Encode, Decode)]
struct LegacyObjectExtraMeta {
  etag_hi: u64,
  etag_lo: u64,
  multipart_parts: u32,
  crc32c: u32,
  obj_key: String,
  content_type: String,
  user_meta: Vec<(String, String)>,
  cache_control: String,
  content_disposition: String,
  content_encoding: String,
  content_language: String,
  expires: String,
  checksum_alg: u8,
  checksum_b64: String,
  sse_alg: String,
  sse_kms_key_id: String,
  sse_c_alg: String,
  sse_c_key_md5: String,
  retention_mode: u8,
  retain_until_ms: u64,
  legal_hold: bool,
  tags: Vec<(String, String)>,
  version_id: String,
  size_byte: u64,
  updated_ms: u64,
}

#[derive(Encode, Decode)]
struct LegacyObjectVersionMeta {
  version_id: String,
  hlc_ms: u64,
  hlc_logical: u32,
  seq: u64,
  is_delete_marker: bool,
  updated_ms: u64,
  size_byte: u64,
  extra: LegacyObjectExtraMeta,
}

#[derive(Encode, Decode)]
struct LegacyVersionListEntry {
  version_id: String,
  hlc_ms: u64,
  hlc_logical: u32,
  seq: u64,
  is_delete_marker: bool,
  updated_ms: u64,
  size_byte: u64,
  etag_hi: u64,
  etag_lo: u64,
  multipart_parts: u32,
}

#[derive(Encode)]
struct CoreCurrentPrefix {
  version_seq: u64,
  size_byte: u64,
  etag: [u8; 16],
  multipart_parts: u32,
  placement: Placement,
  updated_ms: u64,
}

#[test]
fn df1_12_sse_c_checksum_version_meta_bytes_reduced_over_45_percent() {
  let rt = ok_or_fail(Runtime::new(), "runtime df1_12 size");
  rt.block_on(async {
    let kv = MemKvStore::new();
    let plane = init_plane(kv.clone()).await;
    let (tid, _sess, ak, sk) =
      setup_tenant_owner(&plane, "df1-12-sz", "df112sz", b"secret-df1-12").await;
    let (addr, host, stop, srv) = start_gateway(kv.clone(), None).await;
    let creds = (ak.as_str(), sk.as_slice());

    assert_eq!(
      send_signed(addr, &host, "PUT", "/df1-bkt", creds, &[], b"")
        .await
        .status,
      200
    );
    assert_eq!(
      send_signed(
        addr,
        &host,
        "PUT",
        "/df1-bkt?versioning",
        creds,
        &[],
        b"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>",
      )
      .await
      .status,
      200
    );

    let key_name = "photos/2026/holiday.jpg";
    let payload = vec![0x6b_u8; 32 * 1024];
    let ssec_key = [0x3c_u8; 32];
    let ssec_b64 = base64_encode(&ssec_key);
    let ssec_md5_raw = md5(&ssec_key);
    let ssec_md5_b64 = base64_encode(&ssec_md5_raw);
    let csum_b64 = S3ChecksumAlg::Sha256.compute_b64(&payload);

    let put_resp = send_signed(
      addr,
      &host,
      "PUT",
      &format!("/df1-bkt/{key_name}"),
      creds,
      &[
        ("content-type", "image/jpeg"),
        ("x-amz-checksum-sha256", &csum_b64),
        ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
        ("x-amz-server-side-encryption-customer-key", &ssec_b64),
        (
          "x-amz-server-side-encryption-customer-key-md5",
          &ssec_md5_b64,
        ),
      ],
      &payload,
    )
    .await;
    assert_eq!(put_resp.status, 200);
    let vid = match put_resp.header("x-amz-version-id") {
      Some(v) => v.to_owned(),
      None => {
        assert_eq!(put_resp.status, 0, "missing x-amz-version-id");
        String::new()
      }
    };
    assert!(vid.starts_with('v'));

    let (exp_hi, exp_lo) = compute_etag_128(&payload);
    let expected_etag = etag_bytes_from_halves(exp_hi, exp_lo);
    let expected_etag_str = format_etag_bytes(&expected_etag, 0);
    assert_eq!(
      put_resp.header("etag"),
      Some(format!("\"{expected_etag_str}\"").as_str())
    );

    let bucket_res = ok_or_fail(
      plane
        .resource_by_name(tid, DEFAULT_BUCKET_NS, EngineId::S3.get(), "df1-bkt")
        .await,
      "lookup df1-bkt",
    );
    let bucket_id = match bucket_res {
      Some(r) => r.resource_id,
      None => {
        assert_eq!(tid.get(), 0, "missing df1-bkt");
        0
      }
    };

    let cur_raw = match ok_or_fail(
      kv.get(&object_current_key(bucket_id, key_name), None, None)
        .await,
      "get cur",
    ) {
      Some(v) => v,
      None => {
        assert_eq!(bucket_id, 0, "missing ObjectCurrentRecord");
        Vec::new()
      }
    };
    let ex_raw = match ok_or_fail(
      kv.get(&extra_meta_key(bucket_id, key_name), None, None)
        .await,
      "get extra",
    ) {
      Some(v) => v,
      None => {
        assert_eq!(bucket_id, 0, "missing ObjectExtraMeta");
        Vec::new()
      }
    };
    let vm_raw = match ok_or_fail(
      kv.get(&version_meta_key(bucket_id, key_name, &vid), None, None)
        .await,
      "get vm",
    ) {
      Some(v) => v,
      None => {
        assert_eq!(bucket_id, 0, "missing ObjectVersionMeta");
        Vec::new()
      }
    };

    let cur: ObjectCurrentRecord = ok_or_fail(icode::decode(&cur_raw), "decode cur");
    let ex: ObjectExtraMeta = ok_or_fail(icode::decode(&ex_raw), "decode extra");
    let vm: ObjectVersionMeta = ok_or_fail(icode::decode(&vm_raw), "decode vm");
    let ver_raw = match ok_or_fail(
      kv.get(
        &object_version_key(bucket_id, key_name, vm.hlc_ms, vm.hlc_logical, vm.seq),
        None,
        None,
      )
      .await,
      "get ver",
    ) {
      Some(v) => v,
      None => {
        assert_eq!(bucket_id, 0, "missing ObjectVersionRecord");
        Vec::new()
      }
    };
    let vl_raw = match ok_or_fail(
      kv.get(
        &version_list_key(bucket_id, key_name, vm.hlc_ms, vm.hlc_logical, vm.seq),
        None,
        None,
      )
      .await,
      "get vlist",
    ) {
      Some(v) => v,
      None => {
        assert_eq!(bucket_id, 0, "missing VersionListEntry");
        Vec::new()
      }
    };
    let ver: ObjectVersionRecord = ok_or_fail(icode::decode(&ver_raw), "decode ver");
    let vl: VersionListEntry = ok_or_fail(icode::decode(&vl_raw), "decode vlist");

    assert_eq!(cur.etag, expected_etag);
    assert_eq!(ver.etag, expected_etag);
    assert_eq!(vl.etag, expected_etag);
    assert_eq!(ex.sse.sse_alg(), SseAlg::None);
    assert_eq!(ex.sse.sse_c_alg(), SseCAlg::Aes256);
    assert_eq!(ex.sse.sse_c_key_md5(), Some(ssec_md5_raw));
    assert_eq!(
      ex.checksum,
      Some(ChecksumDigest::Sha256(sha256(&payload)))
    );
    assert_eq!(
      ex.stored_version(cur.updated_ms, cur.version_seq),
      StoredVersionId::Assigned {
        hlc_ms: vm.hlc_ms,
        seq: vm.seq,
      }
    );
    assert_eq!(
      ex.blob_coord,
      Some(ScopedBlobCoord::new(
        tid,
        bucket_id,
        BLOB_KIND_OBJECT,
        key_name,
        cur.blob_ref.as_ref().map_or(0, |b| b.blob_id),
      ))
    );

    let legacy_cur = icode::encode(&LegacyObjectCurrent {
      bucket_id,
      key: key_name.to_owned(),
      version_seq: cur.version_seq,
      size_byte: cur.size_byte,
      etag: exp_hi,
      placement: cur.placement,
      inline_data: Vec::new(),
      blob_ref: cur.blob_ref.clone(),
      updated_ms: cur.updated_ms,
    });
    let legacy_ver = icode::encode(&LegacyObjectVersion {
      bucket_id,
      key: key_name.to_owned(),
      hlc_physical_ms: vm.hlc_ms,
      hlc_logical: vm.hlc_logical,
      seq: vm.seq,
      size_byte: ver.size_byte,
      etag: exp_hi,
      is_current: true,
      placement: ver.placement,
      inline_data: Vec::new(),
      blob_ref: ver.blob_ref.clone(),
    });
    let legacy_obj_key = match ex.blob_coord {
      Some(c) => ok_or_fail(c.to_obj_key(), "coord to obj key").as_str().to_owned(),
      None => String::new(),
    };
    let legacy_ex_struct = LegacyObjectExtraMeta {
      etag_hi: exp_hi,
      etag_lo: exp_lo,
      multipart_parts: 0,
      crc32c: ex.crc32c,
      obj_key: legacy_obj_key,
      content_type: String::from("image/jpeg"),
      user_meta: Vec::new(),
      cache_control: String::new(),
      content_disposition: String::new(),
      content_encoding: String::new(),
      content_language: String::new(),
      expires: String::new(),
      checksum_alg: 4,
      checksum_b64: csum_b64.clone(),
      sse_alg: String::new(),
      sse_kms_key_id: String::new(),
      sse_c_alg: String::from("AES256"),
      sse_c_key_md5: ssec_md5_b64.clone(),
      retention_mode: 0,
      retain_until_ms: 0,
      legal_hold: false,
      tags: Vec::new(),
      version_id: vid.clone(),
      size_byte: cur.size_byte,
      updated_ms: cur.updated_ms,
    };
    let legacy_ex = icode::encode(&legacy_ex_struct);
    let legacy_vm = icode::encode(&LegacyObjectVersionMeta {
      version_id: vid.clone(),
      hlc_ms: vm.hlc_ms,
      hlc_logical: vm.hlc_logical,
      seq: vm.seq,
      is_delete_marker: false,
      updated_ms: cur.updated_ms,
      size_byte: cur.size_byte,
      extra: legacy_ex_struct,
    });
    let legacy_vl = icode::encode(&LegacyVersionListEntry {
      version_id: vid.clone(),
      hlc_ms: vm.hlc_ms,
      hlc_logical: vm.hlc_logical,
      seq: vm.seq,
      is_delete_marker: false,
      updated_ms: cur.updated_ms,
      size_byte: cur.size_byte,
      etag_hi: exp_hi,
      etag_lo: exp_lo,
      multipart_parts: 0,
    });

    let old_meta_pair = legacy_ex.len() + legacy_vm.len();
    let new_meta_pair = ex_raw.len() + vm_raw.len();
    assert!(
      new_meta_pair * 100 <= old_meta_pair * 55,
      "ObjectExtraMeta + ObjectVersionMeta must shrink >= 45%: old={old_meta_pair} new={new_meta_pair}"
    );
    let old_total =
      legacy_cur.len() + legacy_ex.len() + legacy_ver.len() + legacy_vm.len() + legacy_vl.len();
    let new_total = cur_raw.len() + ex_raw.len() + ver_raw.len() + vm_raw.len() + vl_raw.len();
    assert!(
      new_total * 100 <= old_total * 55,
      "total persisted 5-row KV metadata must shrink >= 45%: old={old_total} new={new_total}"
    );

    stop.trigger();
    ok_or_fail(srv.await, "srv shutdown");
  });
}

#[test]
fn df1_12_full_128bit_etag_without_extra_meta_and_icode_default_compat() {
  let rt = ok_or_fail(Runtime::new(), "runtime df1_12 etag");
  rt.block_on(async {
    let kv = MemKvStore::new();
    let plane = init_plane(kv.clone()).await;
    let (tid, _sess, ak, sk) =
      setup_tenant_owner(&plane, "df1-12-et", "df112et", b"secret-df1-12-et").await;
    let (addr, host, stop, srv) = start_gateway(kv.clone(), None).await;
    let creds = (ak.as_str(), sk.as_slice());

    assert_eq!(
      send_signed(addr, &host, "PUT", "/etag-bkt", creds, &[], b"")
        .await
        .status,
      200
    );

    let init = send_signed(
      addr,
      &host,
      "POST",
      "/etag-bkt/mp.bin?uploads",
      creds,
      &[],
      b"",
    )
    .await;
    assert_eq!(init.status, 200);
    let uid = match xml_tag(init.body_str(), "UploadId") {
      Some(u) => u,
      None => {
        assert_eq!(init.status, 0, "missing UploadId");
        String::new()
      }
    };
    let p1 = send_signed(
      addr,
      &host,
      "PUT",
      &format!("/etag-bkt/mp.bin?partNumber=1&uploadId={uid}"),
      creds,
      &[],
      b"part-one-data",
    )
    .await;
    assert_eq!(p1.status, 200);
    let etag1 = match p1.header("etag") {
      Some(v) => v.to_owned(),
      None => String::new(),
    };
    let comp_xml = format!(
      "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag1}</ETag></Part></CompleteMultipartUpload>"
    );
    let comp = send_signed(
      addr,
      &host,
      "POST",
      &format!("/etag-bkt/mp.bin?uploadId={uid}"),
      creds,
      &[],
      comp_xml.as_bytes(),
    )
    .await;
    assert_eq!(comp.status, 200);
    let expected_mp_etag = match comp.header("etag") {
      Some(v) => v.trim_matches('"').to_owned(),
      None => {
        assert_eq!(comp.status, 0, "missing complete etag");
        String::new()
      }
    };
    assert!(expected_mp_etag.ends_with("-1"));
    assert_eq!(expected_mp_etag.len(), 34);

    // Delete `extra_meta_key` explicitly; ObjectCurrentRecord must retain the full 128-bit ETag + part count.
    let bucket_res = ok_or_fail(
      plane
        .resource_by_name(tid, DEFAULT_BUCKET_NS, EngineId::S3.get(), "etag-bkt")
        .await,
      "lookup etag-bkt",
    );
    let bucket_id = match bucket_res {
      Some(r) => r.resource_id,
      None => {
        assert_eq!(tid.get(), 0, "missing etag-bkt");
        0
      }
    };
    let ex_key = extra_meta_key(bucket_id, "mp.bin");
    let mut fences = Vec::new();
    ok_or_fail(push_unique_fence(&kv, &mut fences, &ex_key), "fence ex");
    let mut txn = ok_or_fail(kv.begin(None).await, "begin del ex");
    ok_or_fail(txn.delete(ex_key), "delete ex");
    ok_or_fail(txn.commit(&fences, None).await, "commit del ex");

    let head = send_signed(addr, &host, "HEAD", "/etag-bkt/mp.bin", creds, &[], b"").await;
    assert_eq!(head.status, 200);
    assert_eq!(
      head.header("etag"),
      Some(format!("\"{expected_mp_etag}\"").as_str())
    );

    let attrs = send_signed(
      addr,
      &host,
      "GET",
      "/etag-bkt/mp.bin?attributes",
      creds,
      &[],
      b"",
    )
    .await;
    assert_eq!(attrs.status, 200);
    assert_eq!(
      xml_tag(attrs.body_str(), "ETag").as_deref(),
      Some(expected_mp_etag.as_str())
    );

    let bad_attr = send_signed(
      addr,
      &host,
      "GET",
      "/etag-bkt/missing.bin?attributes",
      creds,
      &[],
      b"",
    )
    .await;
    assert_s3_err(&bad_attr, 404, "NoSuchKey", "missing attributes");

    // Verify `#[icode(default)]` decodes prefix payload cleanly.
    let short_cur_bytes = icode::encode(&CoreCurrentPrefix {
      version_seq: 9,
      size_byte: 42,
      etag: [0x5a_u8; 16],
      multipart_parts: 3,
      placement: Placement::Pack,
      updated_ms: 1_700_000_000_000,
    });
    let decoded_cur: ObjectCurrentRecord =
      ok_or_fail(icode::decode(&short_cur_bytes), "decode prefix cur");
    assert_eq!(decoded_cur.version_seq, 9);
    assert_eq!(decoded_cur.etag, [0x5a_u8; 16]);
    assert_eq!(decoded_cur.multipart_parts, 3);
    assert!(decoded_cur.inline_data.is_empty());
    assert!(decoded_cur.blob_ref.is_none());
    assert_eq!(decoded_cur.ext_flags, 0);

    stop.trigger();
    ok_or_fail(srv.await, "srv shutdown");
  });
}
