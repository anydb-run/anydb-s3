//! Integration tests for `OS5_13` (`Expect: 100-continue` deferred confirmation,
//! zero-byte connection-pool protection, and pre-pull validation ordering).

mod common;
#[path = "common/gw.rs"]
mod gw;

use core::{mem::take, net::SocketAddr, str::from_utf8};
use std::time::{SystemTime, UNIX_EPOCH};

use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_s3_gateway::{
  S3GatewayCfg, SigV4SignReq,
  auth::provision_s3_credential,
  bind_s3_gateway,
  sigv4::{sha256_hex, sign_sigv4_headers},
};
use anydb_spi_tenant::CapMask;
use anydb_tenant::TenantPlane;
use aws_sigv4::{SignReq, UNSIGNED_PAYLOAD, sign_headers};
use common::{HttpResp, send_signed, setup_tenant_owner, write_all, xml_tag};
use gw::{assert_s3_err, init_plane, ok_or_fail, start_gateway};
use hio::{Runtime, current_net_core, spawn_local, tcp::TcpStream};
use hio_trait::AsyncReadRent;

const BIG_CONTENT_LEN: u64 = 104_857_600;
const STREAM_PUT_LEN: usize = 70_000;

fn now_secs_test() -> i64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or_default())
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
  headers
    .iter()
    .find(|(k, _)| k.eq_ignore_ascii_case(name))
    .map(|(_, v)| v.as_str())
}

fn build_expect_head(
  host: &str,
  method: &str,
  target: &str,
  creds: (&str, &[u8]),
  content_len: u64,
  payload_sha256: &str,
  extra: &[(&str, &str)],
) -> Vec<u8> {
  let (path, raw_query) = match target.split_once('?') {
    Some(pair) => pair,
    None => (target, ""),
  };
  let signed = ok_or_fail(
    sign_headers(
      &SignReq {
        method,
        host,
        path,
        raw_query,
        access_key: creds.0,
        secret: creds.1,
        region: "us-east-1",
        service: "s3",
        body: b"",
        payload_sha256: Some(payload_sha256),
        security_token: None,
        extra_headers: &[],
      },
      now_secs_test(),
    ),
    "sign_headers",
  );
  let mut head = format!(
    "{method} {target} HTTP/1.1\r\nHost: {host}\r\nAuthorization: {}\r\nx-amz-date: {}\r\nx-amz-content-sha256: {}\r\nContent-Length: {content_len}\r\nExpect: 100-continue\r\n",
    signed.authorization, signed.amz_date, signed.content_sha256
  );
  for (k, v) in extra {
    head.push_str(&format!("{k}: {v}\r\n"));
  }
  head.push_str("\r\n");
  head.into_bytes()
}

async fn read_one_http_message(stream: &mut TcpStream, raw: &mut Vec<u8>) -> HttpResp {
  let hdr_end = loop {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
      break pos;
    }
    let (res, buf) = stream.read(vec![0u8; 64 * 1024]).await;
    let n = ok_or_fail(res, "tcp read head");
    assert!(n > 0, "unexpected EOF waiting for HTTP head");
    raw.extend_from_slice(&buf[..n]);
  };
  let head_str = ok_or_fail(from_utf8(&raw[..hdr_end]), "utf8 head").to_owned();
  raw.drain(..hdr_end + 4);

  let mut lines = head_str.split("\r\n");
  let status_line = lines.next().map_or("", |s| s);
  let status = status_line
    .split_whitespace()
    .nth(1)
    .and_then(|s| s.parse::<u16>().ok());
  let Some(code) = status else {
    assert_ne!(status_line, "", "missing HTTP status line");
    return HttpResp {
      status: 0,
      headers: Vec::new(),
      body: Vec::new(),
    };
  };
  let mut headers = Vec::new();
  let mut content_len: Option<usize> = None;
  for line in lines {
    if let Some((k, v)) = line.split_once(':') {
      let (kt, vt) = (k.trim().to_owned(), v.trim().to_owned());
      if kt.eq_ignore_ascii_case("content-length") {
        content_len = vt.parse::<usize>().ok();
      }
      headers.push((kt, vt));
    }
  }
  if code == 100 || code == 204 || code == 304 {
    return HttpResp {
      status: code,
      headers,
      body: Vec::new(),
    };
  }
  let body = match content_len {
    Some(cl) => {
      while raw.len() < cl {
        let (res, buf) = stream.read(vec![0u8; 64 * 1024]).await;
        let n = ok_or_fail(res, "tcp read body");
        assert!(n > 0, "unexpected EOF inside HTTP body");
        raw.extend_from_slice(&buf[..n]);
      }
      raw.drain(..cl).collect()
    }
    None => {
      loop {
        let (res, buf) = stream.read(vec![0u8; 64 * 1024]).await;
        let n = ok_or_fail(res, "tcp read eof body");
        if n == 0 {
          break;
        }
        raw.extend_from_slice(&buf[..n]);
      }
      take(raw)
    }
  };
  HttpResp {
    status: code,
    headers,
    body,
  }
}

async fn assert_stream_eof(stream: &mut TcpStream, raw: &[u8]) {
  assert!(raw.is_empty(), "unexpected buffered trailing bytes");
  let (res, _) = stream.read(vec![0u8; 64]).await;
  if let Ok(n) = res {
    assert_eq!(n, 0, "expected connection close EOF, read {n} bytes");
  }
}

async fn send_expect_head_and_assert_rejected(
  addr: SocketAddr,
  head_bytes: &[u8],
  expected_status: u16,
  expected_code: &str,
  ctx_label: &str,
) {
  let mut stream = ok_or_fail(
    TcpStream::connect(current_net_core(), addr).await,
    "tcp connect rejected",
  );
  // Send only the request head with 0 body bytes; server must reject without 100 Continue.
  write_all(&mut stream, head_bytes).await;
  let mut raw = Vec::new();
  let resp = read_one_http_message(&mut stream, &mut raw).await;
  assert_ne!(
    resp.status, 100,
    "{ctx_label}: server must not emit 100 Continue before pre-checks pass"
  );
  assert_s3_err(&resp, expected_status, expected_code, ctx_label);
  assert_eq!(
    find_header(&resp.headers, "connection"),
    Some("close"),
    "{ctx_label}: unaccepted Expect: 100-continue must force Connection: close"
  );
  assert_stream_eof(&mut stream, &raw).await;
  let _ = stream.close().await;
}

async fn start_gateway_with_max_body(
  kv: MemKvStore,
  max_body_len: usize,
) -> (SocketAddr, String, Shutdown, hio::JoinHandle<()>) {
  let obj = MemObjStore::new();
  let stop = Shutdown::new();
  let cfg = S3GatewayCfg {
    max_body_len,
    max_skew_secs: None,
    ..S3GatewayCfg::default()
  };
  let addr: SocketAddr = ok_or_fail("127.0.0.1:0".parse(), "bind addr");
  let bound = ok_or_fail(
    bind_s3_gateway(addr, kv, obj, cfg, stop.clone()),
    "bind gateway",
  );
  let local = ok_or_fail(bound.local_addr(), "local addr");
  let host = local.to_string();
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  (local, host, stop, srv)
}

#[test]
fn os5_13_expect_100_rejected_without_continue_or_body_read() {
  let rt = ok_or_fail(Runtime::new(), "runtime rejected test");
  rt.block_on(async {
    let kv = MemKvStore::new();
    let plane: TenantPlane<MemKvStore> = init_plane(kv.clone()).await;
    let (_tid, owner_session, owner_ak, owner_sk) =
      setup_tenant_owner(&plane, "os513-rej", "os513-rej", b"owner-secret-13").await;
    // Provision a read-only principal for AccessDenied testing.
    let reader_p = ok_or_fail(
      plane
        .create_principal(&owner_session, "os513-reader", CapMask::from_raw(1))
        .await,
      "create reader principal",
    );
    let (reader_ak, _) = ok_or_fail(
      provision_s3_credential(&plane, &owner_session, reader_p.principal_id, b"reader-secret")
        .await,
      "provision reader cred",
    );

    let (addr, host, stop, srv) = start_gateway(kv.clone(), None).await;
    let mk_bkt = send_signed(
      addr,
      &host,
      "PUT",
      "/bkt13",
      (&owner_ak, &owner_sk),
      &[],
      b"",
    )
    .await;
    assert_eq!(mk_bkt.status, 200);

    // Seed an existing object to test If-None-Match: * precondition conflict (412).
    let put_seed = send_signed(
      addr,
      &host,
      "PUT",
      "/bkt13/existing.bin",
      (&owner_ak, &owner_sk),
      &[],
      b"seeded",
    )
    .await;
    assert_eq!(put_seed.status, 200);

    // 1. Wrong SigV4 signature -> 403 SignatureDoesNotMatch, no 100 Continue, Connection: close.
    let bad_sig_head = build_expect_head(
      &host,
      "PUT",
      "/bkt13/big.bin",
      (&owner_ak, b"wrong-secret-key"),
      BIG_CONTENT_LEN,
      UNSIGNED_PAYLOAD,
      &[],
    );
    send_expect_head_and_assert_rejected(
      addr,
      &bad_sig_head,
      403,
      "SignatureDoesNotMatch",
      "bad sig",
    )
    .await;

    // 2. Non-existent bucket -> 404 NoSuchBucket, no 100 Continue, Connection: close.
    let no_bucket_head = build_expect_head(
      &host,
      "PUT",
      "/no-such-bkt/big.bin",
      (&owner_ak, &owner_sk),
      BIG_CONTENT_LEN,
      UNSIGNED_PAYLOAD,
      &[],
    );
    send_expect_head_and_assert_rejected(
      addr,
      &no_bucket_head,
      404,
      "NoSuchBucket",
      "missing bucket",
    )
    .await;

    // 3. Read-only user without write permission -> 403 AccessDenied, no 100 Continue.
    let no_perm_head = build_expect_head(
      &host,
      "PUT",
      "/bkt13/big.bin",
      (&reader_ak, b"reader-secret"),
      BIG_CONTENT_LEN,
      UNSIGNED_PAYLOAD,
      &[],
    );
    send_expect_head_and_assert_rejected(addr, &no_perm_head, 403, "AccessDenied", "no write perm")
      .await;

    // 4. If-None-Match: * against existing object -> 412 PreconditionFailed, no 100 Continue.
    let cond_head = build_expect_head(
      &host,
      "PUT",
      "/bkt13/existing.bin",
      (&owner_ak, &owner_sk),
      BIG_CONTENT_LEN,
      UNSIGNED_PAYLOAD,
      &[("If-None-Match", "*")],
    );
    send_expect_head_and_assert_rejected(
      addr,
      &cond_head,
      412,
      "PreconditionFailed",
      "if-none-match conflict",
    )
    .await;

    // 5. Configure tight 1024-byte bucket quota; 100 MiB PUT must fail 507 QuotaExceeded with 0 body read.
    let quota_xml = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
      <QuotaConfiguration><MaxLogicalBytes>1024</MaxLogicalBytes><MaxObjectCount>10</MaxObjectCount></QuotaConfiguration>";
    let put_quota = send_signed(
      addr,
      &host,
      "PUT",
      "/bkt13?quota",
      (&owner_ak, &owner_sk),
      &[],
      quota_xml,
    )
    .await;
    assert_eq!(put_quota.status, 200);
    let over_quota_head = build_expect_head(
      &host,
      "PUT",
      "/bkt13/big.bin",
      (&owner_ak, &owner_sk),
      BIG_CONTENT_LEN,
      UNSIGNED_PAYLOAD,
      &[],
    );
    send_expect_head_and_assert_rejected(
      addr,
      &over_quota_head,
      507,
      "QuotaExceeded",
      "quota exceeded",
    )
    .await;

    stop.trigger();
    let _ = srv.await;

    // 6. Content-Length exceeding max_body_len -> 413 without 100 Continue and Connection: close.
    let (addr2, host2, stop2, srv2) = start_gateway_with_max_body(kv, 1024 * 1024).await;
    let too_large_head = build_expect_head(
      &host2,
      "PUT",
      "/bkt13/big.bin",
      (&owner_ak, &owner_sk),
      BIG_CONTENT_LEN,
      UNSIGNED_PAYLOAD,
      &[],
    );
    let mut stream = ok_or_fail(
      TcpStream::connect(current_net_core(), addr2).await,
      "tcp connect max_body",
    );
    write_all(&mut stream, &too_large_head).await;
    let mut raw = Vec::new();
    let resp = read_one_http_message(&mut stream, &mut raw).await;
    assert_eq!(resp.status, 413);
    assert_eq!(find_header(&resp.headers, "connection"), Some("close"));
    assert_stream_eof(&mut stream, &raw).await;
    let _ = stream.close().await;

    stop2.trigger();
    let _ = srv2.await;
  });
}

#[test]
fn os5_13_expect_100_put_and_upload_part_keepalive_reuse() {
  let rt = ok_or_fail(Runtime::new(), "runtime keepalive test");
  rt.block_on(async {
    let kv = MemKvStore::new();
    let plane = init_plane(kv.clone()).await;
    let (_tid, _session, ak, sk) =
      setup_tenant_owner(&plane, "os513-ok", "os513-ok", b"secret-ok-13").await;
    let (addr, host, stop, srv) = start_gateway(kv, None).await;

    let mk_bkt = send_signed(addr, &host, "PUT", "/okbkt", (&ak, &sk), &[], b"").await;
    assert_eq!(mk_bkt.status, 200);

    let init_mp = send_signed(
      addr,
      &host,
      "POST",
      "/okbkt/mp.bin?uploads",
      (&ak, &sk),
      &[],
      b"",
    )
    .await;
    assert_eq!(init_mp.status, 200);
    let Some(upload_id) = xml_tag(init_mp.body_str(), "UploadId") else {
      assert_ne!(init_mp.body_str(), "", "missing UploadId");
      return;
    };

    let put_payload: Vec<u8> = (0..STREAM_PUT_LEN)
      .map(|i| ((i.wrapping_mul(17).wrapping_add(5)) & 0xff) as u8)
      .collect();
    let put_sha = sha256_hex(&put_payload);
    let part_payload: Vec<u8> = (0..STREAM_PUT_LEN)
      .map(|i| ((i.wrapping_mul(23).wrapping_add(9)) & 0xff) as u8)
      .collect();

    let mut stream = ok_or_fail(
      TcpStream::connect(current_net_core(), addr).await,
      "tcp connect persistent",
    );
    let mut raw = Vec::new();

    // 1. Valid PutObject (>64 KiB + literal SHA-256) with Expect: 100-continue.
    let put_head = build_expect_head(
      &host,
      "PUT",
      "/okbkt/stream-put.bin",
      (&ak, &sk),
      put_payload.len() as u64,
      &put_sha,
      &[],
    );
    write_all(&mut stream, &put_head).await;
    let interim1 = read_one_http_message(&mut stream, &mut raw).await;
    assert_eq!(interim1.status, 100);
    write_all(&mut stream, &put_payload).await;
    let done1 = read_one_http_message(&mut stream, &mut raw).await;
    assert_eq!(done1.status, 200);
    assert_eq!(find_header(&done1.headers, "connection"), Some("keep-alive"));

    // 2. Reuse the SAME connection for UploadPart with Expect: 100-continue.
    let part_target = format!("/okbkt/mp.bin?partNumber=1&uploadId={upload_id}");
    let part_head = build_expect_head(
      &host,
      "PUT",
      &part_target,
      (&ak, &sk),
      part_payload.len() as u64,
      UNSIGNED_PAYLOAD,
      &[],
    );
    write_all(&mut stream, &part_head).await;
    let interim2 = read_one_http_message(&mut stream, &mut raw).await;
    assert_eq!(interim2.status, 100);
    write_all(&mut stream, &part_payload).await;
    let done2 = read_one_http_message(&mut stream, &mut raw).await;
    assert_eq!(done2.status, 200);
    assert_eq!(find_header(&done2.headers, "connection"), Some("keep-alive"));

    // 3. Reuse the SAME connection a third time for GET verification.
    let (get_auth, get_date, get_hash) = ok_or_fail(
      sign_sigv4_headers(&SigV4SignReq {
        method: "GET",
        host: &host,
        path: "/okbkt/stream-put.bin",
        raw_query: "",
        access_key: &ak,
        secret: &sk,
        region: "us-east-1",
        body: b"",
      }),
      "sign get",
    );
    let get_wire = format!(
      "GET /okbkt/stream-put.bin HTTP/1.1\r\nHost: {host}\r\nAuthorization: {get_auth}\r\nx-amz-date: {get_date}\r\nx-amz-content-sha256: {get_hash}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    write_all(&mut stream, get_wire.as_bytes()).await;
    let got = read_one_http_message(&mut stream, &mut raw).await;
    assert_eq!(got.status, 200);
    assert_eq!(got.body, put_payload);

    let _ = stream.close().await;
    stop.trigger();
    let _ = srv.await;
  });
}

#[test]
fn os5_13_expect_100_zero_byte_put_skips_continue_and_closes() {
  let rt = ok_or_fail(Runtime::new(), "runtime zero-byte test");
  rt.block_on(async {
    let kv = MemKvStore::new();
    let plane = init_plane(kv.clone()).await;
    let (_tid, _session, ak, sk) =
      setup_tenant_owner(&plane, "os513-z", "os513-z", b"secret-zero-13").await;
    let (addr, host, stop, srv) = start_gateway(kv, None).await;

    let mk_bkt = send_signed(addr, &host, "PUT", "/zbkt", (&ak, &sk), &[], b"").await;
    assert_eq!(mk_bkt.status, 200);

    let empty_sha = sha256_hex(b"");
    let zero_head = build_expect_head(
      &host,
      "PUT",
      "/zbkt/empty.bin",
      (&ak, &sk),
      0,
      &empty_sha,
      &[],
    );
    let mut stream = ok_or_fail(
      TcpStream::connect(current_net_core(), addr).await,
      "tcp connect zero-byte",
    );
    write_all(&mut stream, &zero_head).await;
    let mut raw = Vec::new();
    let resp = read_one_http_message(&mut stream, &mut raw).await;
    assert_eq!(resp.status, 200);
    assert_eq!(find_header(&resp.headers, "connection"), Some("close"));
    assert_stream_eof(&mut stream, &raw).await;
    let _ = stream.close().await;

    stop.trigger();
    let _ = srv.await;
  });
}
