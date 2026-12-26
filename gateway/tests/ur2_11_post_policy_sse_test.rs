//! Integration tests for `UR2_11`: streaming browser `POST Policy` uploads above 16 KiB
//! with `SSE-S3` (`AES256`) and `SSE-KMS` (`aws:kms`) packed as slim `CHKMP001` containers.

mod common;
#[path = "common/gw.rs"]
mod gw;

use core::net::SocketAddr;

use anydb_base::crypto::{md5, sha256};
use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_s3_gateway::{
  S3GatewayCfg, bind_s3_gateway,
  checksum::{SseKeyProvider, base64_encode},
};
use anydb_spi_obj::{ListPageReq, ObjStore};
use aws_sigv4::sign_post_policy;
use chunk_aead::{IDX_MAGIC, MP_MAGIC};
use common::{HttpResp, read_http_resp, send_signed, setup_tenant_owner};
use gw::{assert_s3_err, init_plane, ok_or_fail, start_gateway};
use hio::{buf::LocalBuf, current_net_core, spawn_local, tcp::TcpStream};
use hio_trait::AsyncWriteRent;
use sha2::{Digest, Sha256};

const BOUNDARY: &str = "----AnyDbUr211SsePostBoundary";
const KMS_KEY_ID: &str = "arn:aws:kms:us-east-1:123456789012:key/ur2-11-kms";

fn sse_test_provider() -> SseKeyProvider {
  let mut provider = ok_or_fail(
    SseKeyProvider::with_local_master_key(1, [0x71_u8; 32]),
    "sse-s3 provider",
  );
  ok_or_fail(
    provider.register_kms_key(KMS_KEY_ID, 1, [0x82_u8; 32], true),
    "register kms key",
  );
  provider
}

async fn start_gateway_with_sse(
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
  let addr: SocketAddr = ok_or_fail("127.0.0.1:0".parse(), "bind addr");
  let bound = ok_or_fail(
    bind_s3_gateway(addr, kv, obj, cfg, stop.clone()),
    "bind s3 gateway",
  );
  let local = ok_or_fail(bound.local_addr(), "local addr");
  let host = local.to_string();
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  (local, host, stop, srv)
}

fn pattern_byte(idx: usize, salt: u8) -> u8 {
  ((idx
    .wrapping_mul(37)
    .wrapping_add(idx >> 7)
    .wrapping_add(usize::from(salt)))
    % 251) as u8
}

fn make_pattern_vec(len: usize, salt: u8) -> Vec<u8> {
  let mut out = Vec::with_capacity(len);
  for i in 0..len {
    out.push(pattern_byte(i, salt));
  }
  out
}

async fn try_write_all(stream: &mut TcpStream, data: &[u8]) -> bool {
  let mut off = 0usize;
  while off < data.len() {
    let end = (off + 64 * 1024).min(data.len());
    let chunk = LocalBuf::from_vec(data[off..end].to_vec());
    let (res, _) = stream.write(chunk).await;
    match res {
      Ok(n) if n > 0 => off += n,
      _ => return false,
    }
  }
  true
}

async fn send_streaming_post(
  addr: SocketAddr,
  host: &str,
  target: &str,
  fields: &[(&str, &str)],
  total_bytes: usize,
  salt: u8,
) -> (HttpResp, [u8; 32]) {
  let mut prefix = Vec::new();
  for &(name, val) in fields {
    prefix.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
    prefix.extend_from_slice(
      format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n{val}\r\n").as_bytes(),
    );
  }
  prefix.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
  prefix.extend_from_slice(
    b"Content-Disposition: form-data; name=\"file\"; filename=\"upload.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n",
  );
  let suffix = format!("\r\n--{BOUNDARY}--\r\n").into_bytes();
  let content_len = prefix.len() + total_bytes + suffix.len();
  let head = format!(
    "POST {target} HTTP/1.1\r\nHost: {host}\r\nContent-Type: multipart/form-data; boundary={BOUNDARY}\r\nContent-Length: {content_len}\r\nConnection: close\r\n\r\n"
  );

  let mut stream = ok_or_fail(
    TcpStream::connect(current_net_core(), addr).await,
    "tcp connect post",
  );
  let mut open =
    try_write_all(&mut stream, head.as_bytes()).await && try_write_all(&mut stream, &prefix).await;

  let mut hasher = Sha256::new();
  let mut sent = 0usize;
  let mut chunk_buf = vec![0u8; 64 * 1024];
  while sent < total_bytes {
    let take = (total_bytes - sent).min(chunk_buf.len());
    for (idx, b) in chunk_buf[..take].iter_mut().enumerate() {
      *b = pattern_byte(sent + idx, salt);
    }
    hasher.update(&chunk_buf[..take]);
    if open && !try_write_all(&mut stream, &chunk_buf[..take]).await {
      open = false;
    }
    sent += take;
  }
  if open {
    let _ = try_write_all(&mut stream, &suffix).await;
  }

  let resp = read_http_resp(&mut stream, false).await;
  let _ = stream.close().await;
  let digest = hasher.finalize();
  let mut expected = [0u8; 32];
  expected.copy_from_slice(&digest);
  (resp, expected)
}

fn sign_policy(
  ak: &str,
  sk: &[u8],
  bucket: &str,
  max_len: usize,
  extra_conds: &str,
) -> (String, String, String, String) {
  let date = "20261226";
  let amz_date = "20261226T000000Z";
  let cred_scope = format!("{ak}/{date}/us-east-1/s3/aws4_request");
  let sep = if extra_conds.is_empty() { "" } else { "," };
  let policy_json = format!(
    "{{\"expiration\":\"2099-12-31T23:59:59.000Z\",\"conditions\":[\
      {{\"bucket\":\"{bucket}\"}},\
      [\"starts-with\",\"$key\",\"\"],\
      [\"eq\",\"$Content-Type\",\"application/octet-stream\"],\
      [\"content-length-range\",1,{max_len}],\
      [\"eq\",\"$x-amz-algorithm\",\"AWS4-HMAC-SHA256\"],\
      [\"eq\",\"$x-amz-credential\",\"{cred_scope}\"],\
      [\"eq\",\"$x-amz-date\",\"{amz_date}\"]{sep}{extra_conds}\
    ]}}"
  );
  let b64 = base64_encode(policy_json.as_bytes());
  let sig = sign_post_policy(sk, date, "us-east-1", "s3", &b64);
  (cred_scope, String::from(amz_date), b64, sig)
}

#[hio::test]
async fn ur2_11_post_policy_aes256_and_kms_over_16kib_roundtrip_and_range() {
  let kv = MemKvStore::new();
  let obj = MemObjStore::new();
  let plane = init_plane(kv.clone()).await;
  let (_tid, _sess, ak, sk) =
    setup_tenant_owner(&plane, "ur2-11-a", "ur211a", b"sec-ur211-a").await;
  let creds = (ak.as_str(), sk.as_slice());

  let (addr, host, stop, srv) = start_gateway_with_sse(kv, obj.clone(), sse_test_provider()).await;
  assert_eq!(
    send_signed(addr, &host, "PUT", "/sse-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  let enc_aes_xml = b"<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>";
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/sse-bkt?encryption",
      creds,
      &[],
      enc_aes_xml
    )
    .await
    .status,
    200
  );

  let (cred_scope, amz_date, pol_aes, sig_aes) = sign_policy(
    &ak,
    &sk,
    "sse-bkt",
    16 * 1024 * 1024,
    "[\"eq\",\"$success_action_status\",\"200\"]",
  );

  // 1. Upload 16 KiB + 1, 1 MiB (crosses 64 KiB AEAD chunks), and 10 MiB (3 x 4 MiB CHKMP001 parts).
  let cases = [
    (
      "aes-16k1.bin",
      16 * 1024 + 1,
      0x11_u8,
      4096_usize,
      12_287_usize,
    ),
    (
      "aes-1m.bin",
      1024 * 1024,
      0x22_u8,
      65_000_usize,
      197_000_usize,
    ),
    (
      "aes-10m.bin",
      10 * 1024 * 1024,
      0x33_u8,
      4 * 1024 * 1024 - 128,
      4 * 1024 * 1024 + 255,
    ),
  ];

  for (key, size, salt, r_start, r_end) in cases {
    let fields = [
      ("key", key),
      ("Content-Type", "application/octet-stream"),
      ("success_action_status", "200"),
      ("x-amz-algorithm", "AWS4-HMAC-SHA256"),
      ("x-amz-credential", cred_scope.as_str()),
      ("x-amz-date", amz_date.as_str()),
      ("Policy", pol_aes.as_str()),
      ("X-Amz-Signature", sig_aes.as_str()),
    ];
    let (resp, want_sha) = send_streaming_post(addr, &host, "/sse-bkt", &fields, size, salt).await;
    assert_eq!(resp.status, 200, "{key}: {}", resp.body_str());
    assert_eq!(resp.header("x-amz-server-side-encryption"), Some("AES256"));
    let etag = resp.header("etag").unwrap_or("");
    assert!(
      !etag.contains('-'),
      "single PUT ETag must keep parts=0: {etag}"
    );

    let get_path = format!("/sse-bkt/{key}");
    let full = send_signed(addr, &host, "GET", &get_path, creds, &[], b"").await;
    assert_eq!(full.status, 200);
    assert_eq!(full.body.len(), size);
    assert_eq!(
      sha256(&full.body),
      want_sha,
      "GET SHA-256 mismatch for {key}"
    );

    let range_hdr = format!("bytes={r_start}-{r_end}");
    let partial = send_signed(
      addr,
      &host,
      "GET",
      &get_path,
      creds,
      &[("Range", range_hdr.as_str())],
      b"",
    )
    .await;
    assert_eq!(partial.status, 206);
    assert_eq!(partial.body, &full.body[r_start..=r_end]);
  }

  // Verify the second CHKMP001 part boundary inside the 10 MiB object (8 MiB boundary).
  let part2_range = format!("bytes={}-{}", 8 * 1024 * 1024 - 96, 8 * 1024 * 1024 + 95);
  let p2_resp = send_signed(
    addr,
    &host,
    "GET",
    "/sse-bkt/aes-10m.bin",
    creds,
    &[("Range", part2_range.as_str())],
    b"",
  )
  .await;
  assert_eq!(p2_resp.status, 206);
  let p2_expect: Vec<u8> = (0..192_usize)
    .map(|off| pattern_byte(8 * 1024 * 1024 - 96 + off, 0x33))
    .collect();
  assert_eq!(p2_resp.body, p2_expect);

  // Confirm MemObjStore persisted slim CHKMP001 + CHKIDX01 ciphertext with zero leaked plaintext.
  let probe_plain = make_pattern_vec(4096, 0x11);
  let page = ok_or_fail(
    obj.list_page(&ListPageReq::prefix("", 64)).await,
    "list obj",
  );
  assert_eq!(page.item_li.len(), 3);
  for meta in &page.item_li {
    let raw = ok_or_fail(obj.get(&meta.key).await, "get raw blob").data;
    assert!(raw.starts_with(MP_MAGIC), "expected CHKMP001 magic");
    assert!(raw.ends_with(IDX_MAGIC), "expected CHKIDX01 trailer magic");
    assert!(
      !raw
        .windows(probe_plain.len())
        .any(|w| w == probe_plain.as_slice()),
      "encrypted blob must never leak plaintext"
    );
  }

  // 2. Explicit form-field SSE-KMS (`aws:kms`) > 16 KiB and > 4 MiB.
  let kms_cond = format!(
    "[\"eq\",\"$x-amz-server-side-encryption\",\"aws:kms\"],\
     [\"eq\",\"$x-amz-server-side-encryption-aws-kms-key-id\",\"{KMS_KEY_ID}\"]"
  );
  let (kms_scope, kms_date, pol_kms, sig_kms) =
    sign_policy(&ak, &sk, "sse-bkt", 8 * 1024 * 1024, &kms_cond);
  let kms_fields = [
    ("key", "kms-5m.bin"),
    ("Content-Type", "application/octet-stream"),
    ("x-amz-server-side-encryption", "aws:kms"),
    ("x-amz-server-side-encryption-aws-kms-key-id", KMS_KEY_ID),
    ("x-amz-algorithm", "AWS4-HMAC-SHA256"),
    ("x-amz-credential", kms_scope.as_str()),
    ("x-amz-date", kms_date.as_str()),
    ("Policy", pol_kms.as_str()),
    ("X-Amz-Signature", sig_kms.as_str()),
  ];
  let kms_size = 5 * 1024 * 1024 + 321;
  let (kms_put, kms_sha) =
    send_streaming_post(addr, &host, "/sse-bkt", &kms_fields, kms_size, 0x44).await;
  assert_eq!(kms_put.status, 204, "kms put: {}", kms_put.body_str());
  assert_eq!(
    kms_put.header("x-amz-server-side-encryption"),
    Some("aws:kms")
  );
  let kms_get = send_signed(addr, &host, "GET", "/sse-bkt/kms-5m.bin", creds, &[], b"").await;
  assert_eq!(kms_get.status, 200);
  assert_eq!(sha256(&kms_get.body), kms_sha);

  // 3. CopyObject from CHKMP001 POST object (multipart_parts == 0) into an SSE-C destination.
  let ssec_key_b64 = base64_encode(&[0x5A_u8; 32]);
  let ssec_md5_b64 = base64_encode(&md5(&[0x5A_u8; 32]));
  let copy_res = send_signed(
    addr,
    &host,
    "PUT",
    "/sse-bkt/copy-ssec.bin",
    creds,
    &[
      ("x-amz-copy-source", "/sse-bkt/aes-1m.bin"),
      ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
      ("x-amz-server-side-encryption-customer-key", &ssec_key_b64),
      (
        "x-amz-server-side-encryption-customer-key-md5",
        &ssec_md5_b64,
      ),
    ],
    b"",
  )
  .await;
  assert_eq!(copy_res.status, 200, "copy: {}", copy_res.body_str());
  let ssec_get = send_signed(
    addr,
    &host,
    "GET",
    "/sse-bkt/copy-ssec.bin",
    creds,
    &[
      ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
      ("x-amz-server-side-encryption-customer-key", &ssec_key_b64),
      (
        "x-amz-server-side-encryption-customer-key-md5",
        &ssec_md5_b64,
      ),
    ],
    b"",
  )
  .await;
  assert_eq!(ssec_get.status, 200);
  assert_eq!(ssec_get.body, make_pattern_vec(1024 * 1024, 0x22));

  stop.trigger();
  ok_or_fail(srv.await, "srv shutdown");
}

#[hio::test]
async fn ur2_11_post_policy_sse_abort_cleanup_and_fail_closed() {
  // 1. Over content-length-range abort leaves zero orphan blobs in MemObjStore.
  let kv = MemKvStore::new();
  let obj = MemObjStore::new();
  let plane = init_plane(kv.clone()).await;
  let (_tid, _sess, ak, sk) =
    setup_tenant_owner(&plane, "ur2-11-b", "ur211b", b"sec-ur211-b").await;
  let creds = (ak.as_str(), sk.as_slice());

  let (addr, host, stop, srv) = start_gateway_with_sse(kv, obj.clone(), sse_test_provider()).await;
  assert_eq!(
    send_signed(addr, &host, "PUT", "/abort-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  let enc_aes_xml = b"<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>";
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/abort-bkt?encryption",
      creds,
      &[],
      enc_aes_xml
    )
    .await
    .status,
    200
  );

  let (cred_scope, amz_date, pol, sig) = sign_policy(&ak, &sk, "abort-bkt", 2 * 1024 * 1024, "");
  let fields = [
    ("key", "too-big.bin"),
    ("Content-Type", "application/octet-stream"),
    ("x-amz-algorithm", "AWS4-HMAC-SHA256"),
    ("x-amz-credential", cred_scope.as_str()),
    ("x-amz-date", amz_date.as_str()),
    ("Policy", pol.as_str()),
    ("X-Amz-Signature", sig.as_str()),
  ];
  let (over_resp, _) =
    send_streaming_post(addr, &host, "/abort-bkt", &fields, 3 * 1024 * 1024, 0x55).await;
  assert_s3_err(
    &over_resp,
    400,
    "EntityTooLarge",
    "over content-length-range",
  );

  let page = ok_or_fail(
    obj.list_page(&ListPageReq::prefix("", 64)).await,
    "list obj",
  );
  assert!(
    page.item_li.is_empty(),
    "expected zero orphan blobs after failed SSE POST, found {}",
    page.item_li.len()
  );
  stop.trigger();
  ok_or_fail(srv.await, "srv shutdown");

  // 2. Without configured SseKeyProvider, SSE POST > 16 KiB fails closed (`501 NotImplemented`).
  let kv2 = MemKvStore::new();
  let plane2 = init_plane(kv2.clone()).await;
  let (_tid2, _sess2, ak2, sk2) =
    setup_tenant_owner(&plane2, "ur2-11-c", "ur211c", b"sec-ur211-c").await;
  let creds2 = (ak2.as_str(), sk2.as_slice());
  let (addr2, host2, stop2, srv2) = start_gateway(kv2, None).await;
  assert_eq!(
    send_signed(addr2, &host2, "PUT", "/fc-post", creds2, &[], b"")
      .await
      .status,
    200
  );
  let (sc2, dt2, pol2, sig2) = sign_policy(
    &ak2,
    &sk2,
    "fc-post",
    1024 * 1024,
    "[\"eq\",\"$x-amz-server-side-encryption\",\"AES256\"]",
  );
  let fields2 = [
    ("key", "fc.bin"),
    ("Content-Type", "application/octet-stream"),
    ("x-amz-server-side-encryption", "AES256"),
    ("x-amz-algorithm", "AWS4-HMAC-SHA256"),
    ("x-amz-credential", sc2.as_str()),
    ("x-amz-date", dt2.as_str()),
    ("Policy", pol2.as_str()),
    ("X-Amz-Signature", sig2.as_str()),
  ];
  let (fc_resp, _) =
    send_streaming_post(addr2, &host2, "/fc-post", &fields2, 32 * 1024, 0x66).await;
  assert_s3_err(&fc_resp, 501, "NotImplemented", "missing sse provider");
  stop2.trigger();
  ok_or_fail(srv2.await, "srv2 shutdown");
}
