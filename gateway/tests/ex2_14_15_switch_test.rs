//! Regression tests for EX2_14 (`aws_sigv4` + `iam_policy`) and EX2_15 (`sha2`, `civil_date`, `pg_bytea`).

mod common;
#[path = "common/gw.rs"]
mod gw;

use std::time::{SystemTime, UNIX_EPOCH};

use anydb_mock_kv::MemKvStore;
use anydb_s3_gateway::{
  CAP_S3_READ, decode_s3_access_key, encode_s3_access_key, percent_decode, provision_s3_credential,
  sigv4::{parse_amz_date, sha256_hex},
  xml::{unix_secs_from_utc, utc_components_from_secs},
};
use anydb_spi_tenant::CapMask;
use anydb_spi_type::TenantId;
use anydb_tenant::AccessKeyId;
use common::{send_raw_http, send_signed, setup_tenant_owner};
use gw::{assert_s3_err, init_plane, ok_or_fail, start_gateway};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

fn hmac_sha256_bytes(key: &[u8], msg: &[u8]) -> [u8; 32] {
  let mut mac = ok_or_fail(Hmac::<Sha256>::new_from_slice(key), "hmac key");
  mac.update(msg);
  let out = mac.finalize().into_bytes();
  let mut arr = [0_u8; 32];
  arr.copy_from_slice(&out);
  arr
}

fn hex_lower_32(bytes: &[u8]) -> String {
  let mut s = String::with_capacity(bytes.len() * 2);
  for b in bytes {
    use core::fmt::Write as _;
    let _ = write!(s, "{b:02x}");
  }
  s
}

#[test]
fn ex2_15_civil_date_sha256_and_pg_bytea_parity() {
  // Known NIST SHA-256 vectors.
  assert_eq!(
    sha256_hex(b""),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  );
  assert_eq!(
    sha256_hex(b"abc"),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  );

  // Civil calendar roundtrips across leap years, century rules, and pre-epoch timestamps.
  let leap_secs = ok_or_fail(
    unix_secs_from_utc(2024, 2, 29, 23, 59, 59).ok_or("2024-02-29"),
    "leap day",
  );
  assert_eq!(
    utc_components_from_secs(leap_secs),
    (2024, 2, 29, 23, 59, 59, 4)
  );
  let y2k_secs = ok_or_fail(
    unix_secs_from_utc(2000, 2, 29, 0, 0, 0).ok_or("2000-02-29"),
    "2000 leap day",
  );
  assert_eq!(
    utc_components_from_secs(y2k_secs),
    (2000, 2, 29, 0, 0, 0, 2)
  );
  let pre_epoch = ok_or_fail(
    unix_secs_from_utc(1969, 12, 31, 23, 59, 59).ok_or("1969-12-31"),
    "pre epoch",
  );
  assert_eq!(pre_epoch, -1);
  assert_eq!(utc_components_from_secs(-1), (1969, 12, 31, 23, 59, 59, 3));

  // Invalid calendar dates must be rejected cleanly.
  assert!(unix_secs_from_utc(2025, 2, 29, 0, 0, 0).is_none());
  assert!(unix_secs_from_utc(1900, 2, 29, 0, 0, 0).is_none());
  assert!(unix_secs_from_utc(2024, 4, 31, 0, 0, 0).is_none());
  assert!(unix_secs_from_utc(2024, 0, 1, 0, 0, 0).is_none());
  assert!(unix_secs_from_utc(2024, 1, 1, 24, 0, 0).is_none());

  // SigV4 date validation delegates cleanly to aws_sigv4.
  assert_eq!(parse_amz_date("20240229T235959Z"), Ok(leap_secs));
  assert!(parse_amz_date("20250229T000000Z").is_err());
  assert!(parse_amz_date("2024-02-29T00:00:00Z").is_err());

  // pg_bytea-backed hex decoding in auth.
  let tid = ok_or_fail(TenantId::new(42).ok_or("tid"), "tenant id");
  let expected_id = AccessKeyId::encode(tid, 7);
  let encoded = encode_s3_access_key(tid, 7);
  assert_eq!(decode_s3_access_key(&encoded), Some(expected_id));
  assert_eq!(
    decode_s3_access_key(&encoded.to_ascii_lowercase()),
    Some(expected_id)
  );
  assert!(decode_s3_access_key("AKzzzz").is_none());
  assert!(decode_s3_access_key("AK0011GG").is_none());

  assert_eq!(
    percent_decode("/dir%2Fsub%20%E4%B8%AD.txt"),
    Ok(String::from("/dir/sub 中.txt"))
  );
  assert!(percent_decode("/bad%ZZ.txt").is_err());
  assert!(percent_decode("/trunc%2").is_err());
}

#[hio::test]
async fn ex2_14_aws_sigv4_chunked_and_iam_policy_limits() {
  let kv = MemKvStore::new();
  let plane = init_plane(kv.clone()).await;
  let (tid, owner_sess, ak, sk) =
    setup_tenant_owner(&plane, "ex2-14", "ex214", b"sec-ex2-14").await;
  let creds = (ak.as_str(), sk.as_slice());

  let reader = ok_or_fail(
    plane
      .create_principal(&owner_sess, "reader-wild", CapMask::from_raw(CAP_S3_READ))
      .await,
    "create reader",
  );
  let (r_ak, _) = ok_or_fail(
    provision_s3_credential(&plane, &owner_sess, reader.principal_id, b"sec-reader-14").await,
    "provision reader",
  );
  let reader_creds = (r_ak.as_str(), b"sec-reader-14".as_slice());

  let (addr, host, stop, srv) = start_gateway(kv, None).await;
  assert_eq!(
    send_signed(addr, &host, "PUT", "/sw-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/sw-bkt/logs/2026-a.txt",
      creds,
      &[],
      b"log-a"
    )
    .await
    .status,
    200
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/sw-bkt/logs/2026-b.txt",
      creds,
      &[],
      b"log-b"
    )
    .await
    .status,
    200
  );

  // Reject duplicate JSON keys, deep nesting (>32), and oversized (>20 KiB) documents.
  let dup_key_pol = br#"{"Version":"2012-10-17","Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::sw-bkt/*"}]}"#;
  let dup_resp = send_signed(
    addr,
    &host,
    "PUT",
    "/sw-bkt?policy",
    creds,
    &[],
    dup_key_pol,
  )
  .await;
  assert_s3_err(&dup_resp, 400, "MalformedPolicy", "duplicate JSON key");

  let nested_open = "[".repeat(40);
  let nested_close = "]".repeat(40);
  let deep_pol = format!(
    r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":"*","Action":{nested_open}"s3:GetObject"{nested_close},"Resource":"arn:aws:s3:::sw-bkt/*"}}]}}"#
  );
  let deep_resp = send_signed(
    addr,
    &host,
    "PUT",
    "/sw-bkt?policy",
    creds,
    &[],
    deep_pol.as_bytes(),
  )
  .await;
  assert_s3_err(&deep_resp, 400, "MalformedPolicy", "deep JSON nesting");

  let pad = "x".repeat(21 * 1024);
  let big_pol = format!(
    r#"{{"Id":"{pad}","Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::sw-bkt/*"}}]}}"#
  );
  let big_resp = send_signed(
    addr,
    &host,
    "PUT",
    "/sw-bkt?policy",
    creds,
    &[],
    big_pol.as_bytes(),
  )
  .await;
  assert_s3_err(&big_resp, 400, "MalformedPolicy", "oversized policy");

  // StringLike wildcard + Deny precedence over Allow with iam_policy.
  let acct = tid.get();
  let wild_pol = format!(
    r#"{{
      "Version":"2012-10-17",
      "Statement":[
        {{"Effect":"Allow","Principal":{{"AWS":"arn:aws:iam::{acct}:user/reader-wild"}},"Action":"s3:GetObject","Resource":"arn:aws:s3:::sw-bkt/logs/2026-?.txt","Condition":{{"StringLike":{{"aws:username":"reader-*"}}}}}},
        {{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::sw-bkt/logs/*-b.txt"}}
      ]
    }}"#
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/sw-bkt?policy",
      creds,
      &[],
      wild_pol.as_bytes()
    )
    .await
    .status,
    204
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      "/sw-bkt/logs/2026-a.txt",
      reader_creds,
      &[],
      b""
    )
    .await
    .status,
    200
  );
  assert_s3_err(
    &send_signed(
      addr,
      &host,
      "GET",
      "/sw-bkt/logs/2026-b.txt",
      reader_creds,
      &[],
      b"",
    )
    .await,
    403,
    "AccessDenied",
    "explicit deny on logs/*-b.txt",
  );

  // Verify aws-chunked STREAMING-AWS4-HMAC-SHA256-PAYLOAD rejects tampered chunk signature.
  let now_sec = ok_or_fail(SystemTime::now().duration_since(UNIX_EPOCH), "clock").as_secs() as i64;
  let (year, month, day, hour, minute, second, _) = utc_components_from_secs(now_sec);
  let date = format!("{year:04}{month:02}{day:02}");
  let amz_date = format!("{date}T{hour:02}{minute:02}{second:02}Z");
  let scope = format!("{date}/us-east-1/s3/aws4_request");
  let canon_hdrs = format!(
    "host:{host}\nx-amz-content-sha256:STREAMING-AWS4-HMAC-SHA256-PAYLOAD\nx-amz-date:{amz_date}\nx-amz-decoded-content-length:5\n"
  );
  let signed_hdrs = "host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length";
  let canon_req = format!(
    "PUT\n/sw-bkt/chunked.txt\n\n{canon_hdrs}\n{signed_hdrs}\nSTREAMING-AWS4-HMAC-SHA256-PAYLOAD"
  );
  let req_hash = hex_lower_32(&Sha256::digest(canon_req.as_bytes()));
  let sts = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");
  let mut k_sec = Vec::with_capacity(4 + sk.len());
  k_sec.extend_from_slice(b"AWS4");
  k_sec.extend_from_slice(&sk);
  let k_date = hmac_sha256_bytes(&k_sec, date.as_bytes());
  let k_reg = hmac_sha256_bytes(&k_date, b"us-east-1");
  let k_svc = hmac_sha256_bytes(&k_reg, b"s3");
  let k_sign = hmac_sha256_bytes(&k_svc, b"aws4_request");
  let seed_sig = hex_lower_32(&hmac_sha256_bytes(&k_sign, sts.as_bytes()));
  let bad_chunk_body = "5;chunk-signature=0000000000000000000000000000000000000000000000000000000000000000\r\nhello\r\n0;chunk-signature=0000000000000000000000000000000000000000000000000000000000000000\r\n\r\n";
  let bad_chunk_wire = format!(
    "PUT /sw-bkt/chunked.txt HTTP/1.1\r\nHost: {host}\r\nAuthorization: AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed_hdrs}, Signature={seed_sig}\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: STREAMING-AWS4-HMAC-SHA256-PAYLOAD\r\nx-amz-decoded-content-length: 5\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_chunk_body}",
    bad_chunk_body.len()
  );
  let chunk_resp = send_raw_http(addr, bad_chunk_wire.as_bytes(), false).await;
  assert_s3_err(
    &chunk_resp,
    403,
    "SignatureDoesNotMatch",
    "bad aws-chunked chunk-signature",
  );

  // Verify STREAMING-UNSIGNED-PAYLOAD-TRAILER rejects corrupted trailer digest with BadDigest.
  let bad_trailer_body = "5\r\nhello\r\n0\r\nx-amz-checksum-crc32: AAAAAA==\r\n\r\n";
  let bad_trailer_hdrs = format!(
    "host:{host}\nx-amz-content-sha256:STREAMING-UNSIGNED-PAYLOAD-TRAILER\nx-amz-date:{amz_date}\nx-amz-decoded-content-length:5\nx-amz-trailer:x-amz-checksum-crc32\n"
  );
  let bad_trailer_sh =
    "host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-trailer";
  let tr_canon = format!(
    "PUT\n/sw-bkt/tr.txt\n\n{bad_trailer_hdrs}\n{bad_trailer_sh}\nSTREAMING-UNSIGNED-PAYLOAD-TRAILER"
  );
  let tr_hash = hex_lower_32(&Sha256::digest(tr_canon.as_bytes()));
  let tr_sts = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{tr_hash}");
  let tr_sig = hex_lower_32(&hmac_sha256_bytes(&k_sign, tr_sts.as_bytes()));
  let tr_wire = format!(
    "PUT /sw-bkt/tr.txt HTTP/1.1\r\nHost: {host}\r\nAuthorization: AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={bad_trailer_sh}, Signature={tr_sig}\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: STREAMING-UNSIGNED-PAYLOAD-TRAILER\r\nx-amz-decoded-content-length: 5\r\nx-amz-trailer: x-amz-checksum-crc32\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_trailer_body}",
    bad_trailer_body.len()
  );
  let tr_resp = send_raw_http(addr, tr_wire.as_bytes(), false).await;
  assert_s3_err(
    &tr_resp,
    400,
    "BadDigest",
    "bad aws-chunked trailer checksum",
  );

  stop.trigger();
  let _ = srv.await;
}
