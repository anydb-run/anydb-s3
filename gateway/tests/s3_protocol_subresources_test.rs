//! E2E tests for S3 protocol completeness (`100-continue`, `501`, checksums, `aws-chunked`, CORS,
//! Bucket Tagging/Policy/PAB, conditional headers, object metadata/tags, URL encoding).

use core::{str::from_utf8, time::Duration};
use std::net::SocketAddr;

use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_s3_gateway::{
  BoundS3Server, S3GatewayCfg, SigV4SignReq, bind_s3_gateway, provision_s3_credential,
  sign_sigv4_headers,
};
use anydb_spi_tenant::{AuthSession, CapMask, TriggerCtx};
use anydb_spi_type::{EngineId, EngineMask, PrincipalId, TenantId};
use anydb_tenant::TenantPlane;
use hio::{buf::LocalBuf, current_net_core, spawn_local, tcp::TcpStream, time::sleep};
use hio_trait::{AsyncReadRent, AsyncWriteRent};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

struct HttpResp {
  status: u16,
  headers: Vec<(String, String)>,
  body: Vec<u8>,
}

impl HttpResp {
  fn header(&self, name: &str) -> Option<&str> {
    self
      .headers
      .iter()
      .find(|(k, _)| k.eq_ignore_ascii_case(name))
      .map(|(_, v)| v.as_str())
  }

  fn body_str(&self) -> &str {
    from_utf8(&self.body).expect("utf8")
  }
}

async fn write_all(stream: &mut TcpStream, data: &[u8]) {
  let mut off = 0usize;
  while off < data.len() {
    let chunk = LocalBuf::from_vec(data[off..].to_vec());
    let (res, _) = stream.write(chunk).await;
    let n = res.expect("tcp write");
    assert!(n > 0);
    off += n;
  }
}

async fn read_http_resp(stream: &mut TcpStream, is_head: bool) -> HttpResp {
  let mut raw = Vec::new();
  loop {
    let (res, buf) = stream.read(vec![0u8; 64 * 1024]).await;
    let n = res.expect("tcp read");
    assert!(n > 0, "unexpected EOF reading HTTP response");
    raw.extend_from_slice(&buf[..n]);
    if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
      let head_str = from_utf8(&raw[..hdr_end]).expect("utf8 head");
      let mut lines = head_str.split("\r\n");
      let status = lines
        .next()
        .expect("status")
        .split_whitespace()
        .nth(1)
        .expect("code")
        .parse::<u16>()
        .expect("u16");
      let mut headers = Vec::new();
      let mut content_len = None;
      for line in lines {
        if let Some((k, v)) = line.split_once(':') {
          let kt = k.trim().to_owned();
          let vt = v.trim().to_owned();
          if kt.eq_ignore_ascii_case("content-length") {
            content_len = vt.parse::<usize>().ok();
          }
          headers.push((kt, vt));
        }
      }
      let body_start = hdr_end + 4;
      if is_head || status == 204 || status == 304 {
        return HttpResp {
          status,
          headers,
          body: Vec::new(),
        };
      }
      let cl = content_len.unwrap_or(0);
      while raw.len() < body_start + cl {
        let (r, b) = stream.read(vec![0u8; 64 * 1024]).await;
        let m = r.expect("read body");
        assert!(m > 0);
        raw.extend_from_slice(&b[..m]);
      }
      return HttpResp {
        status,
        headers,
        body: raw[body_start..body_start + cl].to_vec(),
      };
    }
  }
}

async fn send_raw(addr: SocketAddr, wire: &[u8], is_head: bool) -> HttpResp {
  let mut stream = TcpStream::connect(current_net_core(), addr)
    .await
    .expect("connect");
  write_all(&mut stream, wire).await;
  let resp = read_http_resp(&mut stream, is_head).await;
  let _ = stream.close().await;
  resp
}

async fn send_signed(
  addr: SocketAddr,
  host: &str,
  method: &str,
  target: &str,
  creds: (&str, &[u8]),
  extra: &[(&str, &str)],
  body: &[u8],
) -> HttpResp {
  let (path, raw_query) = target.split_once('?').unwrap_or((target, ""));
  let (auth, amz_date, payload_hash) = sign_sigv4_headers(&SigV4SignReq {
    method,
    host,
    path,
    raw_query,
    access_key: creds.0,
    secret: creds.1,
    region: "us-east-1",
    body,
  })
  .expect("sign");
  let mut head = format!(
    "{method} {target} HTTP/1.1\r\nHost: {host}\r\nAuthorization: {auth}\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: {payload_hash}\r\nContent-Length: {}\r\nConnection: close\r\n",
    body.len()
  );
  for (k, v) in extra {
    head.push_str(&format!("{k}: {v}\r\n"));
  }
  head.push_str("\r\n");
  let mut wire = head.into_bytes();
  wire.extend_from_slice(body);
  send_raw(addr, &wire, method == "HEAD").await
}

fn hex_lower(bytes: &[u8]) -> String {
  let mut out = String::with_capacity(bytes.len() * 2);
  for b in bytes {
    use core::fmt::Write as _;
    let _ = write!(out, "{b:02x}");
  }
  out
}

fn hmac_raw(key: &[u8], msg: &[u8]) -> [u8; 32] {
  let mut mac = HmacSha256::new_from_slice(key).expect("hmac");
  mac.update(msg);
  mac.finalize().into_bytes().into()
}

fn sha256_hex(bytes: &[u8]) -> String {
  hex_lower(&Sha256::digest(bytes))
}

async fn setup_gateway(
  base_domain: Option<&str>,
) -> (
  MemKvStore,
  TenantPlane<MemKvStore>,
  SocketAddr,
  String,
  Vec<u8>,
  Shutdown,
  BoundS3Server<MemKvStore, MemObjStore>,
) {
  let kv = MemKvStore::new();
  let obj = MemObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let meta = plane
    .create_tenant(TenantId::ROOT, TenantId::ROOT, "acme-org", Some("acme"))
    .await
    .expect("tenant");
  let tid = TenantId::new(meta.tenant_id).expect("tid");
  let admin = AuthSession {
    tenant_id: tid,
    principal_id: PrincipalId::new(1).expect("p1"),
    engine_id: EngineId::S3,
    cap_mask: CapMask::ALL,
    trigger_ctx: TriggerCtx::new(0),
    is_system: false,
  };
  let p = plane
    .create_principal(&admin, "owner", CapMask::ALL)
    .await
    .expect("principal");
  let sk = b"test-secret-key-s3-proto".to_vec();
  let (ak, _) = provision_s3_credential(&plane, &admin, p.principal_id, &sk)
    .await
    .expect("cred");

  let stop = Shutdown::new();
  let cfg = S3GatewayCfg {
    base_domain: base_domain.map(str::to_owned),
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
  (kv, plane, addr, ak, sk, stop, bound)
}

#[hio::test]
async fn expect_100_continue_and_501_unmapped_subresources() {
  let (_kv, _plane, addr, ak, sk, stop, bound) = setup_gateway(None).await;
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  let host = addr.to_string();
  let creds = (ak.as_str(), sk.as_slice());

  assert_eq!(
    send_signed(addr, &host, "PUT", "/proto-bkt", creds, &[], b"")
      .await
      .status,
    200
  );

  // Unmapped subresources must return 501 NotImplemented and must NOT execute fallback CRUD.
  for (method, target) in [
    ("PUT", "/ghost-bkt?acl"),
    ("GET", "/proto-bkt?acl"),
    ("DELETE", "/proto-bkt?acl"),
    ("PUT", "/proto-bkt?website"),
    ("GET", "/proto-bkt/obj?acl"),
    ("POST", "/proto-bkt/obj?restore"),
  ] {
    let r = send_signed(addr, &host, method, target, creds, &[], b"").await;
    assert_eq!(r.status, 501, "expected 501 for {method} {target}");
    assert!(r.body_str().contains("<Code>NotImplemented</Code>"));
  }
  assert_eq!(
    send_signed(addr, &host, "HEAD", "/ghost-bkt", creds, &[], b"")
      .await
      .status,
    404
  );
  assert_eq!(
    send_signed(addr, &host, "HEAD", "/proto-bkt", creds, &[], b"")
      .await
      .status,
    200
  );

  // AWS SDK v2 `x-id=PutObject` passthrough must still succeed.
  let pass = send_signed(
    addr,
    &host,
    "PUT",
    "/proto-bkt/sdk.txt?x-id=PutObject",
    creds,
    &[],
    b"sdk",
  )
  .await;
  assert_eq!(pass.status, 200);

  // Expect: 100-continue handshake over raw TCP: read `100 Continue` BEFORE writing body.
  let body = b"expect-100-payload";
  let (auth, amz_date, payload_hash) = sign_sigv4_headers(&SigV4SignReq {
    method: "PUT",
    host: &host,
    path: "/proto-bkt/continue.txt",
    raw_query: "",
    access_key: creds.0,
    secret: creds.1,
    region: "us-east-1",
    body,
  })
  .expect("sign");
  let req_head = format!(
    "PUT /proto-bkt/continue.txt HTTP/1.1\r\nHost: {host}\r\nAuthorization: {auth}\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: {payload_hash}\r\nExpect: 100-continue\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
    body.len()
  );
  let mut stream = TcpStream::connect(current_net_core(), addr)
    .await
    .expect("connect");
  write_all(&mut stream, req_head.as_bytes()).await;

  let mut interim = Vec::new();
  loop {
    let (res, buf) = stream.read(vec![0u8; 1024]).await;
    let n = res.expect("read 100");
    assert!(n > 0);
    interim.extend_from_slice(&buf[..n]);
    if interim.windows(4).any(|w| w == b"\r\n\r\n") {
      break;
    }
  }
  let interim_str = from_utf8(&interim).expect("100 utf8");
  assert!(
    interim_str.starts_with("HTTP/1.1 100 Continue\r\n"),
    "got: {interim_str}"
  );

  write_all(&mut stream, body).await;
  let final_resp = read_http_resp(&mut stream, false).await;
  let _ = stream.close().await;
  assert_eq!(final_resp.status, 200);
  let got = send_signed(
    addr,
    &host,
    "GET",
    "/proto-bkt/continue.txt",
    creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(got.body, body);

  stop.trigger();
  let _ = srv.await;
  sleep(Duration::from_millis(10)).await;
}

#[hio::test]
async fn checksums_md5_and_aws_chunked_streaming() {
  let (_kv, _plane, addr, ak, sk, stop, bound) = setup_gateway(None).await;
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  let host = addr.to_string();
  let creds = (ak.as_str(), sk.as_slice());

  assert_eq!(
    send_signed(addr, &host, "PUT", "/csum-bkt", creds, &[], b"")
      .await
      .status,
    200
  );

  // Content-MD5 verification against known RFC1321 digest of "hello": `XUFAKrxLKna5cZ2REBfFkg==`.
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/csum-bkt/bad-b64",
      creds,
      &[("Content-MD5", "not!base64")],
      b"hello"
    )
    .await
    .status,
    400
  );
  let bad_md5 = send_signed(
    addr,
    &host,
    "PUT",
    "/csum-bkt/bad-digest",
    creds,
    &[("Content-MD5", "AAAAAAAAAAAAAAAAAAAAAA==")],
    b"hello",
  )
  .await;
  assert_eq!(bad_md5.status, 400);
  assert!(bad_md5.body_str().contains("<Code>BadDigest</Code>"));
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/csum-bkt/ok-md5",
      creds,
      &[("Content-MD5", "XUFAKrxLKna5cZ2REBfFkg==")],
      b"hello"
    )
    .await
    .status,
    200
  );

  // Independent x-amz-checksum-{crc32,crc32c,sha1,sha256} ground-truth vectors for b"hello".
  for (hdr, valid_b64, bad_b64, key) in [
    ("x-amz-checksum-crc32", "NhCmhg==", "AAAAAA==", "k-crc32"),
    ("x-amz-checksum-crc32c", "mnG7TA==", "AAAAAA==", "k-crc32c"),
    (
      "x-amz-checksum-sha1",
      "qvTGHdzF6KLavt4PO0gs2a6pQ00=",
      "AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      "k-sha1",
    ),
    (
      "x-amz-checksum-sha256",
      "LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=",
      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      "k-sha256",
    ),
  ] {
    let bad = send_signed(
      addr,
      &host,
      "PUT",
      &format!("/csum-bkt/{key}"),
      creds,
      &[(hdr, bad_b64)],
      b"hello",
    )
    .await;
    assert_eq!(bad.status, 400);
    let ok = send_signed(
      addr,
      &host,
      "PUT",
      &format!("/csum-bkt/{key}"),
      creds,
      &[(hdr, valid_b64)],
      b"hello",
    )
    .await;
    assert_eq!(ok.status, 200);
    assert_eq!(ok.header(hdr), Some(valid_b64));
    let got = send_signed(
      addr,
      &host,
      "GET",
      &format!("/csum-bkt/{key}"),
      creds,
      &[],
      b"",
    )
    .await;
    assert_eq!(got.header(hdr), Some(valid_b64));
  }

  // Signed aws-chunked (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`) multi-chunk upload & tamper rejection.
  let amz_date = "20261224T000000Z";
  let date_stamp = "20261224";
  let region = "us-east-1";
  let scope = format!("{date_stamp}/{region}/s3/aws4_request");
  let k_date = hmac_raw(&[b"AWS4", sk.as_slice()].concat(), date_stamp.as_bytes());
  let k_region = hmac_raw(&k_date, region.as_bytes());
  let k_service = hmac_raw(&k_region, b"s3");
  let k_sign = hmac_raw(&k_service, b"aws4_request");

  let canon_req = format!(
    "PUT\n/csum-bkt/chunked.bin\n\nhost:{host}\nx-amz-content-sha256:STREAMING-AWS4-HMAC-SHA256-PAYLOAD\nx-amz-date:{amz_date}\nx-amz-decoded-content-length:11\n\nhost;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length\nSTREAMING-AWS4-HMAC-SHA256-PAYLOAD"
  );
  let sts = format!(
    "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
    sha256_hex(canon_req.as_bytes())
  );
  let seed_sig = hex_lower(&hmac_raw(&k_sign, sts.as_bytes()));

  let empty_sha = sha256_hex(b"");
  let c1 = b"hello ";
  let c1_sts = format!(
    "AWS4-HMAC-SHA256-PAYLOAD\n{amz_date}\n{scope}\n{seed_sig}\n{empty_sha}\n{}",
    sha256_hex(c1)
  );
  let c1_sig = hex_lower(&hmac_raw(&k_sign, c1_sts.as_bytes()));
  let c2 = b"world";
  let c2_sts = format!(
    "AWS4-HMAC-SHA256-PAYLOAD\n{amz_date}\n{scope}\n{c1_sig}\n{empty_sha}\n{}",
    sha256_hex(c2)
  );
  let c2_sig = hex_lower(&hmac_raw(&k_sign, c2_sts.as_bytes()));
  let c3_sts =
    format!("AWS4-HMAC-SHA256-PAYLOAD\n{amz_date}\n{scope}\n{c2_sig}\n{empty_sha}\n{empty_sha}");
  let c3_sig = hex_lower(&hmac_raw(&k_sign, c3_sts.as_bytes()));

  let mut chunk_body = Vec::new();
  chunk_body.extend_from_slice(format!("6;chunk-signature={c1_sig}\r\nhello \r\n").as_bytes());
  chunk_body.extend_from_slice(format!("5;chunk-signature={c2_sig}\r\nworld\r\n").as_bytes());
  chunk_body.extend_from_slice(format!("0;chunk-signature={c3_sig}\r\n\r\n").as_bytes());

  let auth_hdr = format!(
    "AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length, Signature={seed_sig}"
  );
  let wire = [
    format!(
      "PUT /csum-bkt/chunked.bin HTTP/1.1\r\nHost: {host}\r\nAuthorization: {auth_hdr}\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: STREAMING-AWS4-HMAC-SHA256-PAYLOAD\r\nx-amz-decoded-content-length: 11\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
      chunk_body.len()
    )
    .into_bytes(),
    chunk_body.clone(),
  ]
  .concat();
  let chunk_resp = send_raw(addr, &wire, false).await;
  assert_eq!(chunk_resp.status, 200);
  let got_chunk = send_signed(addr, &host, "GET", "/csum-bkt/chunked.bin", creds, &[], b"").await;
  assert_eq!(got_chunk.body, b"hello world");

  // Tamper one chunk byte -> must fail signature verification (403).
  let mut bad_chunk = chunk_body;
  let pos = bad_chunk
    .windows(5)
    .position(|w| w == b"world")
    .expect("world");
  bad_chunk[pos] = b'X';
  let bad_wire = [
    format!(
      "PUT /csum-bkt/chunked.bin HTTP/1.1\r\nHost: {host}\r\nAuthorization: {auth_hdr}\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: STREAMING-AWS4-HMAC-SHA256-PAYLOAD\r\nx-amz-decoded-content-length: 11\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
      bad_chunk.len()
    )
    .into_bytes(),
    bad_chunk,
  ]
  .concat();
  assert_eq!(send_raw(addr, &bad_wire, false).await.status, 403);

  // Unsigned trailer chunked (`STREAMING-UNSIGNED-PAYLOAD-TRAILER`) decodes payload & checks trailer.
  let unsigned_body = b"5\r\nhello\r\n0\r\nx-amz-checksum-crc32:NhCmhg==\r\n\r\n";
  let u_canon = format!(
    "PUT\n/csum-bkt/uchunk.bin\n\nhost:{host}\nx-amz-content-sha256:STREAMING-UNSIGNED-PAYLOAD-TRAILER\nx-amz-date:{amz_date}\nx-amz-decoded-content-length:5\nx-amz-trailer:x-amz-checksum-crc32\n\nhost;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-trailer\nSTREAMING-UNSIGNED-PAYLOAD-TRAILER"
  );
  let u_sts = format!(
    "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
    sha256_hex(u_canon.as_bytes())
  );
  let u_sig = hex_lower(&hmac_raw(&k_sign, u_sts.as_bytes()));
  let u_auth = format!(
    "AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-trailer, Signature={u_sig}"
  );
  let u_wire = [
    format!(
      "PUT /csum-bkt/uchunk.bin HTTP/1.1\r\nHost: {host}\r\nAuthorization: {u_auth}\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: STREAMING-UNSIGNED-PAYLOAD-TRAILER\r\nx-amz-decoded-content-length: 5\r\nx-amz-trailer: x-amz-checksum-crc32\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
      unsigned_body.len()
    )
    .into_bytes(),
    unsigned_body.to_vec(),
  ]
  .concat();
  let u_resp = send_raw(addr, &u_wire, false).await;
  assert_eq!(u_resp.status, 200);
  let got_u = send_signed(addr, &host, "GET", "/csum-bkt/uchunk.bin", creds, &[], b"").await;
  assert_eq!(got_u.body, b"hello");

  stop.trigger();
  let _ = srv.await;
  sleep(Duration::from_millis(10)).await;
}

#[hio::test]
async fn bucket_cors_policy_tagging_and_object_metadata_conditions() {
  let (_kv, _plane, addr, ak, sk, stop, bound) = setup_gateway(Some("s3.local")).await;
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  let host = addr.to_string();
  let creds = (ak.as_str(), sk.as_slice());

  assert_eq!(
    send_signed(addr, &host, "PUT", "/cfg-bkt", creds, &[], b"")
      .await
      .status,
    200
  );

  // Location & Bucket Tagging.
  let loc = send_signed(addr, &host, "GET", "/cfg-bkt?location", creds, &[], b"").await;
  assert_eq!(loc.status, 200);
  assert!(loc.body_str().contains("<LocationConstraint"));

  let btag_xml =
    b"<Tagging><TagSet><Tag><Key>team</Key><Value>storage</Value></Tag></TagSet></Tagging>";
  assert_eq!(
    send_signed(addr, &host, "PUT", "/cfg-bkt?tagging", creds, &[], btag_xml)
      .await
      .status,
    204
  );
  let got_btag = send_signed(addr, &host, "GET", "/cfg-bkt?tagging", creds, &[], b"").await;
  assert!(
    got_btag
      .body_str()
      .contains("<Key>team</Key><Value>storage</Value>")
  );
  assert_eq!(
    send_signed(addr, &host, "DELETE", "/cfg-bkt?tagging", creds, &[], b"")
      .await
      .status,
    204
  );
  assert_eq!(
    send_signed(addr, &host, "GET", "/cfg-bkt?tagging", creds, &[], b"")
      .await
      .status,
    404
  );

  // Policy + PolicyStatus + PublicAccessBlock enforcement.
  let pab_xml = b"<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls><IgnorePublicAcls>true</IgnorePublicAcls><BlockPublicPolicy>true</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>";
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/cfg-bkt?publicAccessBlock",
      creds,
      &[],
      pab_xml
    )
    .await
    .status,
    200
  );
  let public_policy = br#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::cfg-bkt/*"}]}"#;
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/cfg-bkt?policy",
      creds,
      &[],
      public_policy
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
      "/cfg-bkt?publicAccessBlock",
      creds,
      &[],
      b""
    )
    .await
    .status,
    204
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/cfg-bkt?policy",
      creds,
      &[],
      public_policy
    )
    .await
    .status,
    204
  );
  let pstatus = send_signed(addr, &host, "GET", "/cfg-bkt?policyStatus", creds, &[], b"").await;
  assert!(pstatus.body_str().contains("<IsPublic>true</IsPublic>"));
  assert_eq!(
    send_signed(addr, &host, "DELETE", "/cfg-bkt?policy", creds, &[], b"")
      .await
      .status,
    204
  );

  // CORS XML + OPTIONS preflight (x-anydb-tenant & vhost) + Origin response headers.
  let cors_xml = b"<CORSConfiguration><CORSRule><AllowedOrigin>https://app.example</AllowedOrigin><AllowedMethod>GET</AllowedMethod><AllowedMethod>PUT</AllowedMethod><AllowedHeader>Authorization</AllowedHeader><ExposeHeader>ETag</ExposeHeader><MaxAgeSeconds>600</MaxAgeSeconds></CORSRule></CORSConfiguration>";
  assert_eq!(
    send_signed(addr, &host, "PUT", "/cfg-bkt?cors", creds, &[], cors_xml)
      .await
      .status,
    200
  );
  let opt_ok = send_raw(
    addr,
    format!(
      "OPTIONS /cfg-bkt/obj HTTP/1.1\r\nHost: {host}\r\nx-anydb-tenant: acme\r\nOrigin: https://app.example\r\nAccess-Control-Request-Method: GET\r\nAccess-Control-Request-Headers: Authorization\r\nConnection: close\r\n\r\n"
    ).as_bytes(),
    false,
  ).await;
  assert_eq!(opt_ok.status, 200);
  assert_eq!(
    opt_ok.header("access-control-allow-origin"),
    Some("https://app.example")
  );
  let opt_vhost = send_raw(
    addr,
    b"OPTIONS /obj HTTP/1.1\r\nHost: cfg-bkt.acme.s3.local\r\nOrigin: https://app.example\r\nAccess-Control-Request-Method: PUT\r\nConnection: close\r\n\r\n",
    false,
  ).await;
  assert_eq!(opt_vhost.status, 200);
  let opt_bad = send_raw(
    addr,
    format!(
      "OPTIONS /cfg-bkt/obj HTTP/1.1\r\nHost: {host}\r\nx-anydb-tenant: acme\r\nOrigin: https://evil.example\r\nAccess-Control-Request-Method: GET\r\nConnection: close\r\n\r\n"
    ).as_bytes(),
    false,
  ).await;
  assert_eq!(opt_bad.status, 403);

  // Standard object headers, x-amz-meta 2KiB limit, object tagging, conditionals, response-* overrides.
  let huge_meta = "x".repeat(2100);
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/cfg-bkt/too-big",
      creds,
      &[("x-amz-meta-big", &huge_meta)],
      b"v"
    )
    .await
    .status,
    400
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/cfg-bkt/a%20b%2Bc.txt",
      creds,
      &[
        ("Content-Type", "text/plain"),
        ("Cache-Control", "max-age=60"),
        ("Content-Disposition", "inline"),
        ("x-amz-tagging", "env=dev&role=web"),
      ],
      b"hello-meta",
    )
    .await
    .status,
    200
  );
  let got_obj = send_signed(
    addr,
    &host,
    "GET",
    "/cfg-bkt/a%20b%2Bc.txt?response-content-type=application/json&response-cache-control=no-store",
    creds,
    &[("Origin", "https://app.example")],
    b"",
  )
  .await;
  assert_eq!(got_obj.status, 200);
  assert_eq!(got_obj.header("content-type"), Some("application/json"));
  assert_eq!(got_obj.header("cache-control"), Some("no-store"));
  assert_eq!(got_obj.header("content-disposition"), Some("inline"));
  assert_eq!(got_obj.header("x-amz-tagging-count"), Some("2"));
  assert_eq!(
    got_obj.header("access-control-allow-origin"),
    Some("https://app.example")
  );

  // Time conditionals: If-Modified-Since future -> 304; If-Unmodified-Since past -> 412.
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      "/cfg-bkt/a%20b%2Bc.txt",
      creds,
      &[("If-Modified-Since", "Wed, 01 Jan 2098 00:00:00 GMT")],
      b""
    )
    .await
    .status,
    304
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "GET",
      "/cfg-bkt/a%20b%2Bc.txt",
      creds,
      &[("If-Unmodified-Since", "Thu, 01 Jan 1970 00:00:05 GMT")],
      b""
    )
    .await
    .status,
    412
  );

  // CopyObject with x-amz-tagging-directive=REPLACE & ListObjectsV2 encoding-type=url + fetch-owner.
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/cfg-bkt/copied.txt",
      creds,
      &[
        ("x-amz-copy-source", "/cfg-bkt/a%20b%2Bc.txt"),
        ("x-amz-tagging-directive", "REPLACE"),
        ("x-amz-tagging", "k=v"),
      ],
      b"",
    )
    .await
    .status,
    200
  );
  let copy_tags = send_signed(
    addr,
    &host,
    "GET",
    "/cfg-bkt/copied.txt?tagging",
    creds,
    &[],
    b"",
  )
  .await;
  assert!(
    copy_tags
      .body_str()
      .contains("<Key>k</Key><Value>v</Value>")
  );
  assert!(!copy_tags.body_str().contains("env"));

  let lv2 = send_signed(
    addr,
    &host,
    "GET",
    "/cfg-bkt?list-type=2&encoding-type=url&fetch-owner=true",
    creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(lv2.status, 200);
  assert!(lv2.body_str().contains("<EncodingType>url</EncodingType>"));
  assert!(lv2.body_str().contains("<Key>a%20b%2Bc.txt</Key>"));
  assert!(lv2.body_str().contains("<Owner><ID>tenant-"));

  stop.trigger();
  let _ = srv.await;
  sleep(Duration::from_millis(10)).await;
}
