//! Integration tests for OS5_11: browser `POST Policy` streaming multipart uploads.

mod common;
#[path = "common/gw.rs"]
mod gw;

use core::net::SocketAddr;

use anydb_base::crypto::sha256;
use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_s3_gateway::{S3GatewayCfg, bind_s3_gateway, checksum::base64_encode, uri_encode};
use anydb_spi_obj::{ListPageReq, ObjStore};
use aws_sigv4::{parse_amz_date, sign_post_policy};
use common::{HttpResp, read_http_resp, send_signed, setup_tenant_owner, write_all, xml_tag};
use gw::{assert_s3_err, init_plane, ok_or_fail, start_gateway};
use hio::{buf::LocalBuf, current_net_core, spawn_local, tcp::TcpStream};
use hio_trait::AsyncWriteRent;
use sha2::{Digest, Sha256};

const BOUNDARY: &str = "----AnyDbPostFormBoundary9xA";

async fn start_gateway_with_obj(
  kv: MemKvStore,
  obj: MemObjStore,
  base_domain: Option<&str>,
) -> (SocketAddr, String, Shutdown, hio::JoinHandle<()>) {
  let stop = Shutdown::new();
  let cfg = S3GatewayCfg {
    base_domain: base_domain.map(str::to_owned),
    max_skew_secs: None,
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

fn amz_date_now() -> (String, String) {
  let amz = String::from("20261226T000000Z");
  let date = String::from("20261226");
  let _ = ok_or_fail(parse_amz_date(&amz), "parse amz date");
  (date, amz)
}

struct PostFormParts<'a> {
  fields: &'a [(&'a str, &'a str)],
  file_field_name: &'a str,
  filename: &'a str,
  file_ct: Option<&'a str>,
  file_body: &'a [u8],
  trailing_fields: &'a [(&'a str, &'a str)],
}

fn build_multipart_body(parts: &PostFormParts<'_>) -> Vec<u8> {
  let mut out = Vec::new();
  for &(name, val) in parts.fields {
    out.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
    out.extend_from_slice(
      format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n{val}\r\n").as_bytes(),
    );
  }
  out.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
  out.extend_from_slice(
    format!(
      "Content-Disposition: form-data; name=\"{}\"; filename=\"{}\"\r\n",
      parts.file_field_name, parts.filename
    )
    .as_bytes(),
  );
  if let Some(ct) = parts.file_ct {
    out.extend_from_slice(format!("Content-Type: {ct}\r\n").as_bytes());
  }
  out.extend_from_slice(b"\r\n");
  out.extend_from_slice(parts.file_body);
  out.extend_from_slice(b"\r\n");
  for &(name, val) in parts.trailing_fields {
    out.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
    out.extend_from_slice(
      format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n{val}\r\n").as_bytes(),
    );
  }
  out.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
  out
}

async fn send_post_form(
  addr: SocketAddr,
  host: &str,
  target: &str,
  extra_headers: &[(&str, &str)],
  parts: &PostFormParts<'_>,
) -> HttpResp {
  let body = build_multipart_body(parts);
  let mut req = format!(
    "POST {target} HTTP/1.1\r\nHost: {host}\r\nContent-Type: multipart/form-data; boundary={BOUNDARY}\r\nContent-Length: {}\r\nConnection: close\r\n",
    body.len()
  );
  for &(k, v) in extra_headers {
    req.push_str(&format!("{k}: {v}\r\n"));
  }
  req.push_str("\r\n");
  let mut wire = req.into_bytes();
  wire.extend_from_slice(&body);
  let mut stream = ok_or_fail(
    TcpStream::connect(current_net_core(), addr).await,
    "tcp connect post",
  );
  let mut off = 0usize;
  while off < wire.len() {
    let end = (off + 64 * 1024).min(wire.len());
    let chunk = LocalBuf::from_vec(wire[off..end].to_vec());
    let (res, _) = stream.write(chunk).await;
    match res {
      Ok(n) if n > 0 => off += n,
      _ => break,
    }
  }
  let resp = read_http_resp(&mut stream, false).await;
  let _ = stream.close().await;
  resp
}

async fn send_streaming_32mib_post(
  addr: SocketAddr,
  host: &str,
  target: &str,
  fields: &[(&str, &str)],
  filename: &str,
  file_ct: &str,
  total_bytes: usize,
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
    format!(
      "Content-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: {file_ct}\r\n\r\n"
    )
    .as_bytes(),
  );
  let suffix = format!("\r\n--{BOUNDARY}--\r\n").into_bytes();
  let content_len = prefix.len() + total_bytes + suffix.len();
  let head = format!(
    "POST {target} HTTP/1.1\r\nHost: {host}\r\nContent-Type: multipart/form-data; boundary={BOUNDARY}\r\nContent-Length: {content_len}\r\nConnection: close\r\n\r\n"
  );

  let mut stream = ok_or_fail(
    TcpStream::connect(current_net_core(), addr).await,
    "tcp connect 32mib",
  );
  write_all(&mut stream, head.as_bytes()).await;
  write_all(&mut stream, &prefix).await;

  let mut hasher = Sha256::new();
  let mut sent = 0usize;
  let mut chunk_buf = vec![0u8; 64 * 1024];
  while sent < total_bytes {
    let take = (total_bytes - sent).min(chunk_buf.len());
    for (idx, b) in chunk_buf[..take].iter_mut().enumerate() {
      *b = ((sent + idx) % 251) as u8;
    }
    hasher.update(&chunk_buf[..take]);
    write_all(&mut stream, &chunk_buf[..take]).await;
    sent += take;
  }
  write_all(&mut stream, &suffix).await;

  let resp = read_http_resp(&mut stream, false).await;
  let _ = stream.close().await;
  let digest = hasher.finalize();
  let mut expected = [0u8; 32];
  expected.copy_from_slice(&digest);
  (resp, expected)
}

#[hio::test]
async fn os5_11_post_policy_32mib_streaming_and_vhost_location() {
  let kv = MemKvStore::new();
  let obj = MemObjStore::new();
  let plane = init_plane(kv.clone()).await;
  let (_tid, _sess, ak, sk) = setup_tenant_owner(&plane, "os5-11", "os511", b"sec-os5-11").await;
  let creds = (ak.as_str(), sk.as_slice());

  let (addr, host, stop, srv) = start_gateway_with_obj(kv, obj.clone(), Some("s3.local")).await;

  let mk = send_signed(addr, &host, "PUT", "/post-bkt", creds, &[], b"").await;
  assert_eq!(mk.status, 200);

  let (date, amz_date) = amz_date_now();
  let cred_scope = format!("{ak}/{date}/us-east-1/s3/aws4_request");
  let policy_json = format!(
    "{{\"expiration\":\"2099-12-31T23:59:59.000Z\",\"conditions\":[\
      {{\"bucket\":\"post-bkt\"}},\
      [\"starts-with\",\"$key\",\"uploads/\"],\
      [\"starts-with\",\"$Content-Type\",\"application/\"],\
      [\"eq\",\"$x-amz-algorithm\",\"AWS4-HMAC-SHA256\"],\
      [\"eq\",\"$x-amz-credential\",\"{cred_scope}\"],\
      [\"eq\",\"$x-amz-date\",\"{amz_date}\"],\
      [\"eq\",\"$success_action_status\",\"201\"],\
      [\"eq\",\"$x-amz-meta-owner\",\"browser\"],\
      [\"content-length-range\",1024,34000000]\
    ]}}"
  );
  let policy_b64 = base64_encode(policy_json.as_bytes());
  let sig = sign_post_policy(&sk, &date, "us-east-1", "s3", &policy_b64);

  let fields = [
    ("key", "uploads/${filename}"),
    ("x-amz-algorithm", "AWS4-HMAC-SHA256"),
    ("x-amz-credential", cred_scope.as_str()),
    ("x-amz-date", amz_date.as_str()),
    ("x-amz-meta-owner", "browser"),
    ("success_action_status", "201"),
    ("Policy", policy_b64.as_str()),
    ("X-Amz-Signature", sig.as_str()),
  ];
  let total_32m = 32 * 1024 * 1024;
  let (resp, expected_sha) = send_streaming_32mib_post(
    addr,
    &host,
    "/post-bkt",
    &fields,
    "big file.bin",
    "application/octet-stream",
    total_32m,
  )
  .await;
  assert_eq!(resp.status, 201, "32MiB POST body={}", resp.body_str());
  let want_loc = format!("http://{host}/post-bkt/uploads/big%20file.bin");
  assert_eq!(resp.header("location"), Some(want_loc.as_str()));
  assert_eq!(
    xml_tag(resp.body_str(), "Location").as_deref(),
    Some(want_loc.as_str())
  );
  assert_eq!(
    xml_tag(resp.body_str(), "Bucket").as_deref(),
    Some("post-bkt")
  );
  assert_eq!(
    xml_tag(resp.body_str(), "Key").as_deref(),
    Some("uploads/big file.bin")
  );
  let etag_hdr = resp.header("etag").unwrap_or("");
  assert!(etag_hdr.starts_with('"') && etag_hdr.ends_with('"'));

  // Verify 32 MiB GET roundtrip SHA-256 and metadata match.
  let get_32m = send_signed(
    addr,
    &host,
    "GET",
    "/post-bkt/uploads/big%20file.bin",
    creds,
    &[],
    b"",
  )
  .await;
  assert_eq!(get_32m.status, 200);
  assert_eq!(get_32m.body.len(), total_32m);
  assert_eq!(sha256(&get_32m.body), expected_sha);
  assert_eq!(get_32m.header("x-amz-meta-owner"), Some("browser"));
  assert_eq!(
    get_32m.header("content-type"),
    Some("application/octet-stream")
  );

  // Virtual-hosted POST `/` produces `http://<bucket>.<base_domain>/<encoded-key>`.
  let vhost = "post-bkt.s3.local";
  let resp_vh = send_post_form(
    addr,
    vhost,
    "/",
    &[],
    &PostFormParts {
      fields: &[
        ("key", "uploads/${filename}"),
        ("x-amz-algorithm", "AWS4-HMAC-SHA256"),
        ("x-amz-credential", cred_scope.as_str()),
        ("x-amz-date", amz_date.as_str()),
        ("x-amz-meta-owner", "browser"),
        ("success_action_status", "201"),
        ("Policy", policy_b64.as_str()),
        ("X-Amz-Signature", sig.as_str()),
      ],
      file_field_name: "file",
      filename: "vh file.txt",
      file_ct: Some("application/text"),
      file_body: &vec![b'v'; 2048],
      trailing_fields: &[],
    },
  )
  .await;
  assert_eq!(resp_vh.status, 201, "vhost POST={}", resp_vh.body_str());
  assert_eq!(
    xml_tag(resp_vh.body_str(), "Location").as_deref(),
    Some("http://post-bkt.s3.local/uploads/vh%20file.txt")
  );

  stop.trigger();
  ok_or_fail(srv.await, "srv shutdown");
}

#[hio::test]
async fn os5_11_post_policy_rejects_expired_tampered_bounds_extra_duplicates_and_trailing_zero_orphans()
 {
  let kv = MemKvStore::new();
  let obj = MemObjStore::new();
  let plane = init_plane(kv.clone()).await;
  let (_tid, _sess, ak, sk) = setup_tenant_owner(&plane, "os5-11-r", "os511r", b"sec-r").await;
  let creds = (ak.as_str(), sk.as_slice());

  let (addr, host, stop, srv) = start_gateway_with_obj(kv, obj.clone(), None).await;
  assert_eq!(
    send_signed(addr, &host, "PUT", "/rej-bkt", creds, &[], b"")
      .await
      .status,
    200
  );

  let (date, amz_date) = amz_date_now();
  let cred_scope = format!("{ak}/{date}/us-east-1/s3/aws4_request");

  let mk_signed = |exp: &str, min_len: u64, max_len: u64| -> (String, String) {
    let pol = format!(
      "{{\"expiration\":\"{exp}\",\"conditions\":[\
        {{\"bucket\":\"rej-bkt\"}},\
        [\"starts-with\",\"$key\",\"safe/\"],\
        [\"eq\",\"$x-amz-algorithm\",\"AWS4-HMAC-SHA256\"],\
        [\"eq\",\"$x-amz-credential\",\"{cred_scope}\"],\
        [\"eq\",\"$x-amz-date\",\"{amz_date}\"],\
        [\"content-length-range\",{min_len},{max_len}]\
      ]}}"
    );
    let b64 = base64_encode(pol.as_bytes());
    let sig = sign_post_policy(&sk, &date, "us-east-1", "s3", &b64);
    (b64, sig)
  };

  // 1. Expired policy -> 403 AccessDenied.
  let (exp_b64, exp_sig) = mk_signed("2000-01-01T00:00:00Z", 0, 1024);
  let r_exp = send_post_form(
    addr,
    &host,
    "/rej-bkt",
    &[],
    &PostFormParts {
      fields: &[
        ("key", "safe/a.txt"),
        ("x-amz-algorithm", "AWS4-HMAC-SHA256"),
        ("x-amz-credential", cred_scope.as_str()),
        ("x-amz-date", amz_date.as_str()),
        ("Policy", exp_b64.as_str()),
        ("X-Amz-Signature", exp_sig.as_str()),
      ],
      file_field_name: "file",
      filename: "a.txt",
      file_ct: None,
      file_body: b"hi",
      trailing_fields: &[],
    },
  )
  .await;
  assert_s3_err(&r_exp, 403, "AccessDenied", "expired policy");

  // 2. Tampered signature -> 403 SignatureDoesNotMatch.
  let (ok_b64, ok_sig) = mk_signed("2099-01-01T00:00:00Z", 1024, 32768);
  let bad_sig = format!("{}0000", &ok_sig[..60]);
  let r_sig = send_post_form(
    addr,
    &host,
    "/rej-bkt",
    &[],
    &PostFormParts {
      fields: &[
        ("key", "safe/a.txt"),
        ("x-amz-algorithm", "AWS4-HMAC-SHA256"),
        ("x-amz-credential", cred_scope.as_str()),
        ("x-amz-date", amz_date.as_str()),
        ("Policy", ok_b64.as_str()),
        ("X-Amz-Signature", bad_sig.as_str()),
      ],
      file_field_name: "file",
      filename: "a.txt",
      file_ct: None,
      file_body: &vec![b'a'; 2048],
      trailing_fields: &[],
    },
  )
  .await;
  assert_s3_err(&r_sig, 403, "SignatureDoesNotMatch", "tampered sig");

  // 3. Key outside starts-with -> 403 AccessDenied.
  let r_key = send_post_form(
    addr,
    &host,
    "/rej-bkt",
    &[],
    &PostFormParts {
      fields: &[
        ("key", "evil/a.txt"),
        ("x-amz-algorithm", "AWS4-HMAC-SHA256"),
        ("x-amz-credential", cred_scope.as_str()),
        ("x-amz-date", amz_date.as_str()),
        ("Policy", ok_b64.as_str()),
        ("X-Amz-Signature", ok_sig.as_str()),
      ],
      file_field_name: "file",
      filename: "a.txt",
      file_ct: None,
      file_body: &vec![b'a'; 2048],
      trailing_fields: &[],
    },
  )
  .await;
  assert_s3_err(&r_key, 403, "AccessDenied", "starts-with violation");

  // 4. Exceeding content-length-range during streaming (>16 KiB triggers ObjStreamStore) -> 400 EntityTooLarge + 0 orphans.
  let r_big = send_post_form(
    addr,
    &host,
    "/rej-bkt",
    &[],
    &PostFormParts {
      fields: &[
        ("key", "safe/big.bin"),
        ("x-amz-algorithm", "AWS4-HMAC-SHA256"),
        ("x-amz-credential", cred_scope.as_str()),
        ("x-amz-date", amz_date.as_str()),
        ("Policy", ok_b64.as_str()),
        ("X-Amz-Signature", ok_sig.as_str()),
      ],
      file_field_name: "file",
      filename: "big.bin",
      file_ct: None,
      file_body: &vec![b'x'; 128 * 1024],
      trailing_fields: &[],
    },
  )
  .await;
  assert_s3_err(&r_big, 400, "EntityTooLarge", "exceeds max range");

  // 5. Below content-length-range min -> 400 EntityTooSmall.
  let r_small = send_post_form(
    addr,
    &host,
    "/rej-bkt",
    &[],
    &PostFormParts {
      fields: &[
        ("key", "safe/small.bin"),
        ("x-amz-algorithm", "AWS4-HMAC-SHA256"),
        ("x-amz-credential", cred_scope.as_str()),
        ("x-amz-date", amz_date.as_str()),
        ("Policy", ok_b64.as_str()),
        ("X-Amz-Signature", ok_sig.as_str()),
      ],
      file_field_name: "file",
      filename: "small.bin",
      file_ct: None,
      file_body: b"tiny",
      trailing_fields: &[],
    },
  )
  .await;
  assert_s3_err(&r_small, 400, "EntityTooSmall", "below min range");

  // 6. Extra unauthorized form field -> 403 AccessDenied.
  let r_extra = send_post_form(
    addr,
    &host,
    "/rej-bkt",
    &[],
    &PostFormParts {
      fields: &[
        ("key", "safe/a.txt"),
        ("x-amz-algorithm", "AWS4-HMAC-SHA256"),
        ("x-amz-credential", cred_scope.as_str()),
        ("x-amz-date", amz_date.as_str()),
        ("undeclared-field", "sneaky"),
        ("Policy", ok_b64.as_str()),
        ("X-Amz-Signature", ok_sig.as_str()),
      ],
      file_field_name: "file",
      filename: "a.txt",
      file_ct: None,
      file_body: &vec![b'a'; 2048],
      trailing_fields: &[],
    },
  )
  .await;
  assert_s3_err(&r_extra, 403, "AccessDenied", "extra field");

  // 7. Duplicate key or policy field -> 400 InvalidArgument.
  let r_dup_key = send_post_form(
    addr,
    &host,
    "/rej-bkt",
    &[],
    &PostFormParts {
      fields: &[
        ("key", "safe/a.txt"),
        ("key", "safe/b.txt"),
        ("x-amz-algorithm", "AWS4-HMAC-SHA256"),
        ("x-amz-credential", cred_scope.as_str()),
        ("x-amz-date", amz_date.as_str()),
        ("Policy", ok_b64.as_str()),
        ("X-Amz-Signature", ok_sig.as_str()),
      ],
      file_field_name: "file",
      filename: "a.txt",
      file_ct: None,
      file_body: &vec![b'a'; 2048],
      trailing_fields: &[],
    },
  )
  .await;
  assert_s3_err(&r_dup_key, 400, "InvalidArgument", "duplicate key");

  let r_dup_pol = send_post_form(
    addr,
    &host,
    "/rej-bkt",
    &[],
    &PostFormParts {
      fields: &[
        ("key", "safe/a.txt"),
        ("x-amz-algorithm", "AWS4-HMAC-SHA256"),
        ("x-amz-credential", cred_scope.as_str()),
        ("x-amz-date", amz_date.as_str()),
        ("Policy", ok_b64.as_str()),
        ("policy", ok_b64.as_str()),
        ("X-Amz-Signature", ok_sig.as_str()),
      ],
      file_field_name: "file",
      filename: "a.txt",
      file_ct: None,
      file_body: &vec![b'a'; 2048],
      trailing_fields: &[],
    },
  )
  .await;
  assert_s3_err(&r_dup_pol, 400, "InvalidArgument", "duplicate policy");

  // 8. Field placed AFTER file part during out-of-line streaming -> 400 InvalidArgument + 0 orphans.
  let r_trail = send_post_form(
    addr,
    &host,
    "/rej-bkt",
    &[],
    &PostFormParts {
      fields: &[
        ("key", "safe/trail.bin"),
        ("x-amz-algorithm", "AWS4-HMAC-SHA256"),
        ("x-amz-credential", cred_scope.as_str()),
        ("x-amz-date", amz_date.as_str()),
        ("Policy", ok_b64.as_str()),
        ("X-Amz-Signature", ok_sig.as_str()),
      ],
      file_field_name: "file",
      filename: "trail.bin",
      file_ct: None,
      file_body: &vec![b't'; 24 * 1024],
      trailing_fields: &[("after_file", "illegal")],
    },
  )
  .await;
  assert_s3_err(&r_trail, 400, "InvalidArgument", "field after file");

  // Confirm zero orphan blobs exist in ObjStore across all failed uploads!
  let page = ok_or_fail(
    obj.list_page(&ListPageReq::prefix("", 1024)).await,
    "list obj",
  );
  assert!(
    page.item_li.is_empty(),
    "expected zero orphan blobs, found {}",
    page.item_li.len()
  );

  stop.trigger();
  ok_or_fail(srv.await, "srv shutdown");
}

#[hio::test]
async fn os5_11_post_policy_status_codes_redirect_cors_and_no_regression() {
  let kv = MemKvStore::new();
  let plane = init_plane(kv.clone()).await;
  let (_tid, _sess, ak, sk) = setup_tenant_owner(&plane, "os5-11-c", "os511c", b"sec-c").await;
  let creds = (ak.as_str(), sk.as_slice());

  let (addr, host, stop, srv) = start_gateway(kv, None).await;
  assert_eq!(
    send_signed(addr, &host, "PUT", "/mode-bkt", creds, &[], b"")
      .await
      .status,
    200
  );

  let cors_xml = br#"<CORSConfiguration><CORSRule>
    <AllowedOrigin>https://web.example.com</AllowedOrigin>
    <AllowedMethod>POST</AllowedMethod>
    <AllowedHeader>*</AllowedHeader>
    <ExposeHeader>ETag</ExposeHeader>
    <ExposeHeader>Location</ExposeHeader>
  </CORSRule></CORSConfiguration>"#;
  assert_eq!(
    send_signed(addr, &host, "PUT", "/mode-bkt?cors", creds, &[], cors_xml)
      .await
      .status,
    200
  );

  let (date, amz_date) = amz_date_now();
  let cred_scope = format!("{ak}/{date}/us-east-1/s3/aws4_request");
  let mk_mode_pol = |extra_cond: &str| -> (String, String) {
    let sep = if extra_cond.is_empty() { "" } else { "," };
    let policy_json = format!(
      "{{\"expiration\":\"2099-01-01T00:00:00Z\",\"conditions\":[\
        {{\"bucket\":\"mode-bkt\"}},\
        [\"starts-with\",\"$key\",\"\"],\
        [\"eq\",\"$x-amz-algorithm\",\"AWS4-HMAC-SHA256\"],\
        [\"eq\",\"$x-amz-credential\",\"{cred_scope}\"],\
        [\"eq\",\"$x-amz-date\",\"{amz_date}\"]{sep}{extra_cond}\
      ]}}"
    );
    let b64 = base64_encode(policy_json.as_bytes());
    let sig = sign_post_policy(&sk, &date, "us-east-1", "s3", &b64);
    (b64, sig)
  };
  let (b64_200, sig_200) = mk_mode_pol("[\"eq\",\"$success_action_status\",\"200\"]");
  let (b64_204, sig_204) = mk_mode_pol("");
  let (b64_303, sig_303) = mk_mode_pol("[\"starts-with\",\"$success_action_redirect\",\"\"]");

  // 1. success_action_status=200
  let r200 = send_post_form(
    addr,
    &host,
    "/mode-bkt",
    &[("Origin", "https://web.example.com")],
    &PostFormParts {
      fields: &[
        ("key", "st200.txt"),
        ("success_action_status", "200"),
        ("x-amz-algorithm", "AWS4-HMAC-SHA256"),
        ("x-amz-credential", cred_scope.as_str()),
        ("x-amz-date", amz_date.as_str()),
        ("Policy", b64_200.as_str()),
        ("X-Amz-Signature", sig_200.as_str()),
      ],
      file_field_name: "file",
      filename: "st200.txt",
      file_ct: None,
      file_body: b"body-200",
      trailing_fields: &[],
    },
  )
  .await;
  assert_eq!(r200.status, 200, "r200 body={}", r200.body_str());
  assert!(r200.body.is_empty());
  assert_eq!(
    r200.header("access-control-allow-origin"),
    Some("https://web.example.com")
  );
  assert_eq!(
    r200.header("location"),
    Some(format!("http://{host}/mode-bkt/st200.txt").as_str())
  );

  // 2. Default (no success_action_status) -> 204 No Content
  let r204 = send_post_form(
    addr,
    &host,
    "/mode-bkt",
    &[],
    &PostFormParts {
      fields: &[
        ("key", "st204.txt"),
        ("x-amz-algorithm", "AWS4-HMAC-SHA256"),
        ("x-amz-credential", cred_scope.as_str()),
        ("x-amz-date", amz_date.as_str()),
        ("Policy", b64_204.as_str()),
        ("X-Amz-Signature", sig_204.as_str()),
      ],
      file_field_name: "file",
      filename: "st204.txt",
      file_ct: None,
      file_body: b"body-204",
      trailing_fields: &[],
    },
  )
  .await;
  assert_eq!(r204.status, 204);
  assert!(r204.header("etag").is_some());

  // 3. success_action_redirect -> 303 See Other
  let r303 = send_post_form(
    addr,
    &host,
    "/mode-bkt",
    &[],
    &PostFormParts {
      fields: &[
        ("key", "dir/done.txt"),
        (
          "success_action_redirect",
          "https://app.example.com/done?ok=1",
        ),
        ("x-amz-algorithm", "AWS4-HMAC-SHA256"),
        ("x-amz-credential", cred_scope.as_str()),
        ("x-amz-date", amz_date.as_str()),
        ("Policy", b64_303.as_str()),
        ("X-Amz-Signature", sig_303.as_str()),
      ],
      file_field_name: "file",
      filename: "done.txt",
      file_ct: None,
      file_body: b"body-303",
      trailing_fields: &[],
    },
  )
  .await;
  assert_eq!(r303.status, 303);
  let loc303 = r303.header("location").unwrap_or("");
  let want_prefix = format!(
    "https://app.example.com/done?ok=1&bucket=mode-bkt&key={}&etag=",
    uri_encode("dir/done.txt", true)
  );
  assert!(
    loc303.starts_with(&want_prefix),
    "unexpected 303 location={loc303}"
  );

  // 4. Verify PUT and POST ?delete have zero regressions.
  let put_ok = send_signed(
    addr,
    &host,
    "PUT",
    "/mode-bkt/put-keep.txt",
    creds,
    &[],
    b"put-payload",
  )
  .await;
  assert_eq!(put_ok.status, 200);
  let del_xml =
    b"<Delete><Object><Key>st200.txt</Key></Object><Object><Key>st204.txt</Key></Object></Delete>";
  let del_ok = send_signed(addr, &host, "POST", "/mode-bkt?delete", creds, &[], del_xml).await;
  assert_eq!(del_ok.status, 200);
  assert!(xml_tag(del_ok.body_str(), "Deleted").is_some());

  stop.trigger();
  ok_or_fail(srv.await, "srv shutdown");
}
