//! Integration tests for `UR2_14`:
//! - Undeclared HTTP `If-Match` / `If-None-Match` headers must not bypass `POST Policy`.
//! - Policy-authorized `if-none-match` form fields enforce object preconditions.
//! - Multipart `POST` form rejects > 128 fields with `400 InvalidArgument`.
//! - Browser `POST` form explicitly rejects SSE-C fields.
//! - Strict ISO-8601 UTC parsing rejects non-digit fractional seconds and supports `+00:00`.

mod common;
#[path = "common/gw.rs"]
mod gw;

use core::net::SocketAddr;

use anydb_mock_kv::MemKvStore;
use anydb_s3_gateway::{
  checksum::base64_encode,
  xml::{escape_xml, parse_http_or_iso_secs},
};
use aws_sigv4::{parse_amz_date, sign_post_policy};
use common::{HttpResp, read_http_resp, send_signed, setup_tenant_owner, write_all};
use gw::{assert_s3_err, init_plane, ok_or_fail, start_gateway};
use hio::{current_net_core, tcp::TcpStream};

const BOUNDARY: &str = "----AnyDbUr214PostGuardBoundary";

async fn send_post_form(
  addr: SocketAddr,
  host: &str,
  target: &str,
  extra_headers: &[(&str, &str)],
  fields: &[(&str, &str)],
  file_body: &[u8],
) -> HttpResp {
  let mut body = Vec::new();
  for &(name, val) in fields {
    body.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
    body.extend_from_slice(
      format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n{val}\r\n").as_bytes(),
    );
  }
  body.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
  body.extend_from_slice(
    b"Content-Disposition: form-data; name=\"file\"; filename=\"guard.txt\"\r\nContent-Type: text/plain\r\n\r\n",
  );
  body.extend_from_slice(file_body);
  body.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());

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
  write_all(&mut stream, &wire).await;
  let resp = read_http_resp(&mut stream, false).await;
  let _ = stream.close().await;
  resp
}

#[hio::test]
async fn ur2_14_post_policy_guards_and_strict_iso8601() {
  // 1. Strict ISO-8601 parser rejects invalid fractional suffixes and accepts +00:00.
  assert!(parse_http_or_iso_secs("2026-12-26T00:00:00.abcZ").is_none());
  assert!(parse_http_or_iso_secs("2026-12-26T00:00:00.Z").is_none());
  let z_ts = parse_http_or_iso_secs("2026-12-26T00:00:00.123Z");
  let plus_ts = parse_http_or_iso_secs("2026-12-26T00:00:00.123+00:00");
  assert!(z_ts.is_some() && z_ts == plus_ts);
  assert_eq!(escape_xml("a&b<c>\"'"), "a&amp;b&lt;c&gt;&quot;&apos;");

  let kv = MemKvStore::new();
  let plane = init_plane(kv.clone()).await;
  let (_tid, _sess, ak, sk) = setup_tenant_owner(&plane, "ur2-14", "ur214", b"sec-ur2-14").await;
  let creds = (ak.as_str(), sk.as_slice());
  let (addr, host, stop, srv) = start_gateway(kv, None).await;

  assert_eq!(
    send_signed(addr, &host, "PUT", "/guard-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(addr, &host, "PUT", "/guard-bkt/item.txt", creds, &[], b"v1")
      .await
      .status,
    200
  );

  let amz_date = "20261226T000000Z";
  let date = "20261226";
  let _ = ok_or_fail(parse_amz_date(amz_date), "parse amz date");
  let cred_scope = format!("{ak}/{date}/us-east-1/s3/aws4_request");

  // 2. Undeclared HTTP If-Match / If-None-Match headers must NOT bypass POST Policy.
  let policy_no_cond = format!(
    "{{\"expiration\":\"2099-12-31T23:59:59+00:00\",\"conditions\":[\
      {{\"bucket\":\"guard-bkt\"}},\
      [\"eq\",\"$key\",\"item.txt\"],\
      [\"eq\",\"$Content-Type\",\"text/plain\"],\
      [\"eq\",\"$x-amz-algorithm\",\"AWS4-HMAC-SHA256\"],\
      [\"eq\",\"$x-amz-credential\",\"{cred_scope}\"],\
      [\"eq\",\"$x-amz-date\",\"{amz_date}\"]\
    ]}}"
  );
  let pol_no_cond_b64 = base64_encode(policy_no_cond.as_bytes());
  let sig_no_cond = sign_post_policy(&sk, date, "us-east-1", "s3", &pol_no_cond_b64);
  let fields_no_cond = [
    ("key", "item.txt"),
    ("x-amz-algorithm", "AWS4-HMAC-SHA256"),
    ("x-amz-credential", cred_scope.as_str()),
    ("x-amz-date", amz_date),
    ("Policy", pol_no_cond_b64.as_str()),
    ("X-Amz-Signature", sig_no_cond.as_str()),
  ];
  let bypass_resp = send_post_form(
    addr,
    &host,
    "/guard-bkt",
    &[("If-Match", "\"nonexistent\""), ("If-None-Match", "*")],
    &fields_no_cond,
    b"v2-from-post",
  )
  .await;
  assert_eq!(
    bypass_resp.status,
    204,
    "undeclared HTTP If-Match/If-None-Match must be ignored: {}",
    bypass_resp.body_str()
  );

  // 3. Policy-authorized `if-none-match` form field must still enforce PreconditionFailed.
  let policy_with_inm = format!(
    "{{\"expiration\":\"2099-12-31T23:59:59Z\",\"conditions\":[\
      {{\"bucket\":\"guard-bkt\"}},\
      [\"eq\",\"$key\",\"item.txt\"],\
      [\"eq\",\"$Content-Type\",\"text/plain\"],\
      [\"eq\",\"$if-none-match\",\"*\"],\
      [\"eq\",\"$x-amz-algorithm\",\"AWS4-HMAC-SHA256\"],\
      [\"eq\",\"$x-amz-credential\",\"{cred_scope}\"],\
      [\"eq\",\"$x-amz-date\",\"{amz_date}\"]\
    ]}}"
  );
  let pol_inm_b64 = base64_encode(policy_with_inm.as_bytes());
  let sig_inm = sign_post_policy(&sk, date, "us-east-1", "s3", &pol_inm_b64);
  let fields_inm = [
    ("key", "item.txt"),
    ("if-none-match", "*"),
    ("x-amz-algorithm", "AWS4-HMAC-SHA256"),
    ("x-amz-credential", cred_scope.as_str()),
    ("x-amz-date", amz_date),
    ("Policy", pol_inm_b64.as_str()),
    ("X-Amz-Signature", sig_inm.as_str()),
  ];
  let inm_resp = send_post_form(addr, &host, "/guard-bkt", &[], &fields_inm, b"v3").await;
  assert_s3_err(&inm_resp, 412, "PreconditionFailed", "form if-none-match");

  // 4. Browser POST form explicitly rejects SSE-C customer-key fields.
  let policy_ssec = format!(
    "{{\"expiration\":\"2099-12-31T23:59:59Z\",\"conditions\":[\
      {{\"bucket\":\"guard-bkt\"}},\
      [\"eq\",\"$key\",\"ssec.txt\"],\
      [\"eq\",\"$Content-Type\",\"text/plain\"],\
      [\"eq\",\"$x-amz-server-side-encryption-customer-algorithm\",\"AES256\"],\
      [\"eq\",\"$x-amz-algorithm\",\"AWS4-HMAC-SHA256\"],\
      [\"eq\",\"$x-amz-credential\",\"{cred_scope}\"],\
      [\"eq\",\"$x-amz-date\",\"{amz_date}\"]\
    ]}}"
  );
  let pol_ssec_b64 = base64_encode(policy_ssec.as_bytes());
  let sig_ssec = sign_post_policy(&sk, date, "us-east-1", "s3", &pol_ssec_b64);
  let fields_ssec = [
    ("key", "ssec.txt"),
    ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
    ("x-amz-algorithm", "AWS4-HMAC-SHA256"),
    ("x-amz-credential", cred_scope.as_str()),
    ("x-amz-date", amz_date),
    ("Policy", pol_ssec_b64.as_str()),
    ("X-Amz-Signature", sig_ssec.as_str()),
  ];
  let ssec_resp = send_post_form(addr, &host, "/guard-bkt", &[], &fields_ssec, b"v").await;
  assert_s3_err(&ssec_resp, 400, "InvalidArgument", "post sse-c rejected");

  // 5. Submitting > 128 form fields must fail with 400 InvalidArgument.
  let owned_names: Vec<String> = (0..130_usize)
    .map(|idx| format!("x-ignore-{idx}"))
    .collect();
  let mut too_many_fields: Vec<(&str, &str)> = Vec::with_capacity(owned_names.len());
  for name in &owned_names {
    too_many_fields.push((name.as_str(), ""));
  }
  let cap_resp = send_post_form(addr, &host, "/guard-bkt", &[], &too_many_fields, b"v").await;
  assert_s3_err(&cap_resp, 400, "InvalidArgument", "post field count limit");

  // 6. Strict `iam_policy::parse_json` delegation rejects duplicate keys, deep nesting, control chars, and unpaired surrogates.
  let deep_arr = format!("{}{}", "[".repeat(16), "]".repeat(16));
  for (label, bad_json) in [
    (
      "dup key",
      r#"{"expiration":"2099-12-31T23:59:59Z","expiration":"2099-12-31T23:59:59Z","conditions":[]}"#.to_owned(),
    ),
    (
      "deep nest",
      format!(r#"{{"expiration":"2099-12-31T23:59:59Z","conditions":{deep_arr}}}"#),
    ),
    (
      "control char",
      "{\"expiration\":\"2099-12-31T23:59:59Z\",\"conditions\":[{\"key\":\"a\nb\"}]}".to_owned(),
    ),
    (
      "unpaired surrogate",
      r#"{"expiration":"2099-12-31T23:59:59Z","conditions":[{"key":"\uD800"}]}"#.to_owned(),
    ),
  ] {
    let bad_b64 = base64_encode(bad_json.as_bytes());
    let bad_sig = sign_post_policy(&sk, date, "us-east-1", "s3", &bad_b64);
    let bad_fields = [
      ("key", "item.txt"),
      ("x-amz-algorithm", "AWS4-HMAC-SHA256"),
      ("x-amz-credential", cred_scope.as_str()),
      ("x-amz-date", amz_date),
      ("Policy", bad_b64.as_str()),
      ("X-Amz-Signature", bad_sig.as_str()),
    ];
    let bad_resp = send_post_form(addr, &host, "/guard-bkt", &[], &bad_fields, b"v").await;
    assert_s3_err(&bad_resp, 400, "InvalidArgument", label);
  }

  stop.trigger();
  ok_or_fail(srv.await, "srv");
}
