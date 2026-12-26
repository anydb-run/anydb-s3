//! Regression tests for OS5_12 (Phase 1):
//! - Presigned URL expires bounds (`1..=604800`) and full query parameter canonical signing
//! - `GET`/`HEAD` signed `response-*` overrides and unsigned override rejection
//! - `uploadId`/`partNumber` and `extra_headers` (`content-type`, `if-none-match`, `x-amz-content-sha256`) binding
//! - Inline (`<= 64 KiB`) and streaming (`> 64 KiB`) `x-amz-content-sha256` tampering rejection
//! - Segment-by-segment URI canonicalization (`%252F`, `%20`, `+`, UTF-8)
//! - `X-Amz-Security-Token` canonical validation and Phase-1 unissued/expired token rejection

mod common;
#[path = "common/gw.rs"]
mod gw;

use std::net::SocketAddr;

use anydb_mock_kv::MemKvStore;
use anydb_s3_gateway::{
  S3ErrCode, SigV4PresignOpts, SigV4SignReq, presign_sigv4_query, presign_sigv4_query_with,
  sigv4::sha256_hex, uri_encode,
};
use common::{HttpResp, send_raw_http, send_signed, setup_tenant_owner, xml_tag};
use gw::{assert_s3_err, init_plane, ok_or_fail, start_gateway};
use hio::Runtime;

async fn send_presigned(
  addr: SocketAddr,
  host: &str,
  method: &str,
  path: &str,
  query: &str,
  extra_headers: &[(&str, &str)],
  body: &[u8],
) -> HttpResp {
  let target = if query.is_empty() {
    path.to_owned()
  } else {
    format!("{path}?{query}")
  };
  let mut head = format!(
    "{method} {target} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\nConnection: close\r\n",
    body.len()
  );
  for (k, v) in extra_headers {
    head.push_str(&format!("{k}: {v}\r\n"));
  }
  head.push_str("\r\n");
  let mut wire = head.into_bytes();
  wire.extend_from_slice(body);
  send_raw_http(addr, &wire, method == "HEAD").await
}

#[test]
fn presign_expires_bounds_and_response_header_overrides() {
  let rt = ok_or_fail(Runtime::new(), "runtime presign overrides");
  rt.block_on(async {
    let kv = MemKvStore::new();
    let plane = init_plane(kv.clone()).await;
    let (_tid, _session, ak, sk) =
      setup_tenant_owner(&plane, "presign-ov", "presign-ov", b"secret-ov").await;
    let (addr, host, stop, srv) = start_gateway(kv, None).await;

    let zero_err = match presign_sigv4_query(
      &SigV4SignReq {
        method: "GET",
        host: &host,
        path: "/ov-bkt/report.bin",
        raw_query: "",
        access_key: &ak,
        secret: &sk,
        region: "us-east-1",
        body: b"",
      },
      0,
    ) {
      Ok(_) => String::from("unexpected ok for expires=0"),
      Err(e) => format!("{:?}", e.code()),
    };
    assert_eq!(zero_err, format!("{:?}", S3ErrCode::AuthorizationHeaderMalformed));

    let too_long_err = match presign_sigv4_query(
      &SigV4SignReq {
        method: "GET",
        host: &host,
        path: "/ov-bkt/report.bin",
        raw_query: "",
        access_key: &ak,
        secret: &sk,
        region: "us-east-1",
        body: b"",
      },
      604_801,
    ) {
      Ok(_) => String::from("unexpected ok for expires=604801"),
      Err(e) => format!("{:?}", e.code()),
    };
    assert_eq!(
      too_long_err,
      format!("{:?}", S3ErrCode::AuthorizationHeaderMalformed)
    );

    let mk_bkt = send_signed(addr, &host, "PUT", "/ov-bkt", (&ak, &sk), &[], b"").await;
    assert_eq!(mk_bkt.status, 200);
    let put_obj = send_signed(
      addr,
      &host,
      "PUT",
      "/ov-bkt/report.bin",
      (&ak, &sk),
      &[("content-type", "text/plain")],
      b"hello-presign",
    )
    .await;
    assert_eq!(put_obj.status, 200);

    let anon_ov = send_presigned(
      addr,
      &host,
      "GET",
      "/ov-bkt/report.bin",
      "response-content-type=text/html",
      &[],
      b"",
    )
    .await;
    assert_s3_err(&anon_ov, 403, "AccessDenied", "unsigned response override");

    let override_qs = "response-content-disposition=attachment%3B%20filename%3D%22a.bin%22&response-content-type=application/pdf&response-cache-control=no-store&response-expires=Wed,%2021%20Oct%202026%2007:28:00%20GMT&response-content-encoding=gzip&response-content-language=zh-CN";
    let presigned_get = ok_or_fail(
      presign_sigv4_query(
        &SigV4SignReq {
          method: "GET",
          host: &host,
          path: "/ov-bkt/report.bin",
          raw_query: override_qs,
          access_key: &ak,
          secret: &sk,
          region: "us-east-1",
          body: b"",
        },
        300,
      ),
      "presign GET overrides",
    );
    let get_resp = send_presigned(addr, &host, "GET", "/ov-bkt/report.bin", &presigned_get, &[], b"").await;
    assert_eq!(get_resp.status, 200);
    assert_eq!(get_resp.body, b"hello-presign");
    assert_eq!(get_resp.header("content-type"), Some("application/pdf"));
    assert_eq!(
      get_resp.header("content-disposition"),
      Some("attachment; filename=\"a.bin\"")
    );
    assert_eq!(get_resp.header("cache-control"), Some("no-store"));
    assert_eq!(
      get_resp.header("expires"),
      Some("Wed, 21 Oct 2026 07:28:00 GMT")
    );
    assert_eq!(get_resp.header("content-encoding"), Some("gzip"));
    assert_eq!(get_resp.header("content-language"), Some("zh-CN"));

    let presigned_head = ok_or_fail(
      presign_sigv4_query(
        &SigV4SignReq {
          method: "HEAD",
          host: &host,
          path: "/ov-bkt/report.bin",
          raw_query: "response-content-type=application/octet-stream&response-content-disposition=inline",
          access_key: &ak,
          secret: &sk,
          region: "us-east-1",
          body: b"",
        },
        300,
      ),
      "presign HEAD overrides",
    );
    let head_resp =
      send_presigned(addr, &host, "HEAD", "/ov-bkt/report.bin", &presigned_head, &[], b"").await;
    assert_eq!(head_resp.status, 200);
    assert_eq!(
      head_resp.header("content-type"),
      Some("application/octet-stream")
    );
    assert_eq!(head_resp.header("content-disposition"), Some("inline"));

    let tampered_qs = presigned_get.replacen("application%2Fpdf", "text%2Fhtml", 1);
    let tampered_resp =
      send_presigned(addr, &host, "GET", "/ov-bkt/report.bin", &tampered_qs, &[], b"").await;
    assert_s3_err(
      &tampered_resp,
      403,
      "SignatureDoesNotMatch",
      "tampered response-content-type",
    );

    stop.trigger();
    ok_or_fail(srv.await, "srv shutdown");
  });
}

#[test]
fn presign_binds_multipart_subresources_and_extra_headers() {
  let rt = ok_or_fail(Runtime::new(), "runtime presign extra headers");
  rt.block_on(async {
    let kv = MemKvStore::new();
    let plane = init_plane(kv.clone()).await;
    let (_tid, _session, ak, sk) =
      setup_tenant_owner(&plane, "presign-mp", "presign-mp", b"secret-mp").await;
    let (addr, host, stop, srv) = start_gateway(kv, None).await;

    let mk = send_signed(addr, &host, "PUT", "/mp-bkt", (&ak, &sk), &[], b"").await;
    assert_eq!(mk.status, 200);

    let init = send_signed(
      addr,
      &host,
      "POST",
      "/mp-bkt/parted.bin?uploads",
      (&ak, &sk),
      &[],
      b"",
    )
    .await;
    assert_eq!(init.status, 200);
    let upload_id = match xml_tag(init.body_str(), "UploadId") {
      Some(uid) => uid,
      None => {
        assert_eq!(init.status, 0, "missing UploadId in {}", init.body_str());
        String::new()
      }
    };

    let part_qs = ok_or_fail(
      presign_sigv4_query_with(
        &SigV4SignReq {
          method: "PUT",
          host: &host,
          path: "/mp-bkt/parted.bin",
          raw_query: &format!("uploadId={upload_id}&partNumber=1"),
          access_key: &ak,
          secret: &sk,
          region: "us-east-1",
          body: b"",
        },
        120,
        &SigV4PresignOpts {
          payload_sha256: Some("UNSIGNED-PAYLOAD"),
          security_token: None,
          extra_headers: &[
            ("content-type", "application/octet-stream"),
            ("if-none-match", "*"),
          ],
        },
      ),
      "presign upload part",
    );

    let missing_hdr = send_presigned(
      addr,
      &host,
      "PUT",
      "/mp-bkt/parted.bin",
      &part_qs,
      &[("if-none-match", "*")],
      b"part-one",
    )
    .await;
    assert_s3_err(
      &missing_hdr,
      403,
      "SignatureDoesNotMatch",
      "missing signed content-type header",
    );

    let bad_part = part_qs.replacen("partNumber=1", "partNumber=2", 1);
    let tampered_part = send_presigned(
      addr,
      &host,
      "PUT",
      "/mp-bkt/parted.bin",
      &bad_part,
      &[
        ("content-type", "application/octet-stream"),
        ("if-none-match", "*"),
      ],
      b"part-one",
    )
    .await;
    assert_s3_err(
      &tampered_part,
      403,
      "SignatureDoesNotMatch",
      "tampered partNumber",
    );

    let ok_part = send_presigned(
      addr,
      &host,
      "PUT",
      "/mp-bkt/parted.bin",
      &part_qs,
      &[
        ("content-type", "application/octet-stream"),
        ("if-none-match", "*"),
      ],
      b"part-one",
    )
    .await;
    assert_eq!(ok_part.status, 200);
    assert!(ok_part.header("etag").is_some());

    let put_existing = send_signed(
      addr,
      &host,
      "PUT",
      "/mp-bkt/cond.txt",
      (&ak, &sk),
      &[],
      b"already-there",
    )
    .await;
    assert_eq!(put_existing.status, 200);

    let cond_qs = ok_or_fail(
      presign_sigv4_query_with(
        &SigV4SignReq {
          method: "PUT",
          host: &host,
          path: "/mp-bkt/cond.txt",
          raw_query: "",
          access_key: &ak,
          secret: &sk,
          region: "us-east-1",
          body: b"",
        },
        120,
        &SigV4PresignOpts {
          payload_sha256: None,
          security_token: None,
          extra_headers: &[("if-none-match", "*")],
        },
      ),
      "presign cond put",
    );
    let cond_fail = send_presigned(
      addr,
      &host,
      "PUT",
      "/mp-bkt/cond.txt",
      &cond_qs,
      &[("if-none-match", "*")],
      b"overwrite",
    )
    .await;
    assert_s3_err(
      &cond_fail,
      412,
      "PreconditionFailed",
      "if-none-match bound in presigned PUT",
    );

    stop.trigger();
    ok_or_fail(srv.await, "srv shutdown");
  });
}

#[test]
fn presign_content_sha256_inline_and_streaming_digest_verification() {
  let rt = ok_or_fail(Runtime::new(), "runtime presign sha256");
  rt.block_on(async {
    let kv = MemKvStore::new();
    let plane = init_plane(kv.clone()).await;
    let (_tid, _session, ak, sk) =
      setup_tenant_owner(&plane, "presign-sha", "presign-sha", b"secret-sha").await;
    let (addr, host, stop, srv) = start_gateway(kv, None).await;

    let mk = send_signed(addr, &host, "PUT", "/sha-bkt", (&ak, &sk), &[], b"").await;
    assert_eq!(mk.status, 200);

    let small_body = vec![b'A'; 1024];
    let small_hex = sha256_hex(&small_body);
    let small_qs = ok_or_fail(
      presign_sigv4_query_with(
        &SigV4SignReq {
          method: "PUT",
          host: &host,
          path: "/sha-bkt/small.bin",
          raw_query: "",
          access_key: &ak,
          secret: &sk,
          region: "us-east-1",
          body: b"",
        },
        120,
        &SigV4PresignOpts {
          payload_sha256: Some(&small_hex),
          security_token: None,
          extra_headers: &[("x-amz-content-sha256", &small_hex)],
        },
      ),
      "presign small sha256",
    );
    let mut small_tampered = small_body.clone();
    small_tampered[512] ^= 0xff;
    let bad_small = send_presigned(
      addr,
      &host,
      "PUT",
      "/sha-bkt/small.bin",
      &small_qs,
      &[("x-amz-content-sha256", &small_hex)],
      &small_tampered,
    )
    .await;
    assert_s3_err(
      &bad_small,
      400,
      "XAmzContentSHA256Mismatch",
      "small inline presigned PUT digest mismatch",
    );

    let ok_small = send_presigned(
      addr,
      &host,
      "PUT",
      "/sha-bkt/small.bin",
      &small_qs,
      &[("x-amz-content-sha256", &small_hex)],
      &small_body,
    )
    .await;
    assert_eq!(ok_small.status, 200);

    let stream_body = vec![b'Z'; 80 * 1024];
    let stream_hex = sha256_hex(&stream_body);
    let stream_qs = ok_or_fail(
      presign_sigv4_query_with(
        &SigV4SignReq {
          method: "PUT",
          host: &host,
          path: "/sha-bkt/stream.bin",
          raw_query: "",
          access_key: &ak,
          secret: &sk,
          region: "us-east-1",
          body: b"",
        },
        120,
        &SigV4PresignOpts {
          payload_sha256: Some(&stream_hex),
          security_token: None,
          extra_headers: &[("x-amz-content-sha256", &stream_hex)],
        },
      ),
      "presign stream sha256",
    );
    let mut stream_tampered = stream_body.clone();
    stream_tampered[70 * 1024] ^= 0x55;
    let bad_stream = send_presigned(
      addr,
      &host,
      "PUT",
      "/sha-bkt/stream.bin",
      &stream_qs,
      &[("x-amz-content-sha256", &stream_hex)],
      &stream_tampered,
    )
    .await;
    assert_s3_err(
      &bad_stream,
      400,
      "XAmzContentSHA256Mismatch",
      "streaming presigned PUT >64KiB digest mismatch",
    );

    let ok_stream = send_presigned(
      addr,
      &host,
      "PUT",
      "/sha-bkt/stream.bin",
      &stream_qs,
      &[("x-amz-content-sha256", &stream_hex)],
      &stream_body,
    )
    .await;
    assert_eq!(ok_stream.status, 200);

    let unsigned_sha_url = ok_or_fail(
      presign_sigv4_query(
        &SigV4SignReq {
          method: "PUT",
          host: &host,
          path: "/sha-bkt/unsigned.bin",
          raw_query: "",
          access_key: &ak,
          secret: &sk,
          region: "us-east-1",
          body: b"",
        },
        120,
      ),
      "presign without content-sha256 header",
    );
    let rejected_hdr = send_presigned(
      addr,
      &host,
      "PUT",
      "/sha-bkt/unsigned.bin",
      &unsigned_sha_url,
      &[("x-amz-content-sha256", &small_hex)],
      &small_body,
    )
    .await;
    assert_s3_err(
      &rejected_hdr,
      400,
      "AuthorizationHeaderMalformed",
      "unsigned x-amz-content-sha256 header must be rejected",
    );

    stop.trigger();
    ok_or_fail(srv.await, "srv shutdown");
  });
}

#[test]
fn presign_special_keys_and_security_token_canonical_rules() {
  let rt = ok_or_fail(Runtime::new(), "runtime presign special keys");
  rt.block_on(async {
    let kv = MemKvStore::new();
    let plane = init_plane(kv.clone()).await;
    let (_tid, _session, ak, sk) =
      setup_tenant_owner(&plane, "presign-tok", "presign-tok", b"secret-tok").await;
    let (addr, host, stop, srv) = start_gateway(kv, None).await;

    let mk = send_signed(addr, &host, "PUT", "/tok-bkt", (&ak, &sk), &[], b"").await;
    assert_eq!(mk.status, 200);

    let encoded_key = format!(
      "/tok-bkt/a/{}/{}.txt",
      uri_encode("sub/dir+1 space", true),
      uri_encode("中文测试", true)
    );
    let put_special = send_signed(
      addr,
      &host,
      "PUT",
      &encoded_key,
      (&ak, &sk),
      &[],
      b"utf8-percent-2f-payload",
    )
    .await;
    assert_eq!(put_special.status, 200);

    let get_special_qs = ok_or_fail(
      presign_sigv4_query(
        &SigV4SignReq {
          method: "GET",
          host: &host,
          path: &encoded_key,
          raw_query: "",
          access_key: &ak,
          secret: &sk,
          region: "us-east-1",
          body: b"",
        },
        120,
      ),
      "presign special encoded key",
    );
    let get_special =
      send_presigned(addr, &host, "GET", &encoded_key, &get_special_qs, &[], b"").await;
    assert_eq!(get_special.status, 200);
    assert_eq!(get_special.body, b"utf8-percent-2f-payload");

    let enable_ver = send_signed(
      addr,
      &host,
      "PUT",
      "/tok-bkt?versioning",
      (&ak, &sk),
      &[],
      b"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>",
    )
    .await;
    assert_eq!(enable_ver.status, 200);

    let double_pct2f_path = format!("/tok-bkt/{}", uri_encode("x%2Fy", true));
    let put_pct2f = send_signed(
      addr,
      &host,
      "PUT",
      &double_pct2f_path,
      (&ak, &sk),
      &[],
      b"literal-pct2f",
    )
    .await;
    assert_eq!(put_pct2f.status, 200);
    let pct2f_qs = ok_or_fail(
      presign_sigv4_query(
        &SigV4SignReq {
          method: "GET",
          host: &host,
          path: &double_pct2f_path,
          raw_query: "",
          access_key: &ak,
          secret: &sk,
          region: "us-east-1",
          body: b"",
        },
        120,
      ),
      "presign double-encoded %252F key",
    );
    let get_pct2f =
      send_presigned(addr, &host, "GET", &double_pct2f_path, &pct2f_qs, &[], b"").await;
    assert_eq!(get_pct2f.status, 200);
    assert_eq!(get_pct2f.body, b"literal-pct2f");

    let ver_id = ok_or_fail(
      put_pct2f
        .header("x-amz-version-id")
        .ok_or("missing x-amz-version-id"),
      "put_pct2f version id",
    )
    .to_owned();
    let ver_qs = ok_or_fail(
      presign_sigv4_query(
        &SigV4SignReq {
          method: "GET",
          host: &host,
          path: &double_pct2f_path,
          raw_query: &format!("versionId={ver_id}"),
          access_key: &ak,
          secret: &sk,
          region: "us-east-1",
          body: b"",
        },
        120,
      ),
      "presign versionId query",
    );
    let get_ver =
      send_presigned(addr, &host, "GET", &double_pct2f_path, &ver_qs, &[], b"").await;
    assert_eq!(get_ver.status, 200);
    assert_eq!(get_ver.body, b"literal-pct2f");
    let bad_ver_qs = ver_qs.replacen(&format!("versionId={ver_id}"), "versionId=tampered", 1);
    let bad_ver =
      send_presigned(addr, &host, "GET", &double_pct2f_path, &bad_ver_qs, &[], b"").await;
    assert_s3_err(
      &bad_ver,
      403,
      "SignatureDoesNotMatch",
      "tampered versionId query",
    );

    let unsigned_hdr_tok = send_signed(
      addr,
      &host,
      "GET",
      &encoded_key,
      (&ak, &sk),
      &[("x-amz-security-token", "unsigned-tok")],
      b"",
    )
    .await;
    assert_s3_err(
      &unsigned_hdr_tok,
      400,
      "AuthorizationHeaderMalformed",
      "unsigned x-amz-security-token header",
    );

    let tok_qs = ok_or_fail(
      presign_sigv4_query_with(
        &SigV4SignReq {
          method: "GET",
          host: &host,
          path: &encoded_key,
          raw_query: "",
          access_key: &ak,
          secret: &sk,
          region: "us-east-1",
          body: b"",
        },
        120,
        &SigV4PresignOpts {
          payload_sha256: None,
          security_token: Some("sts-token-1"),
          extra_headers: &[],
        },
      ),
      "presign with security token",
    );

    let tampered_tok_qs = tok_qs.replacen("sts-token-1", "sts-token-2", 1);
    let bad_tok_sig = send_presigned(
      addr,
      &host,
      "GET",
      &encoded_key,
      &tampered_tok_qs,
      &[],
      b"",
    )
    .await;
    assert_s3_err(
      &bad_tok_sig,
      403,
      "SignatureDoesNotMatch",
      "tampered X-Amz-Security-Token",
    );

    let conflict_tok = send_presigned(
      addr,
      &host,
      "GET",
      &encoded_key,
      &tok_qs,
      &[("x-amz-security-token", "other-token")],
      b"",
    )
    .await;
    assert_s3_err(
      &conflict_tok,
      400,
      "AuthorizationHeaderMalformed",
      "conflicting query and header security token",
    );

    let unissued_tok =
      send_presigned(addr, &host, "GET", &encoded_key, &tok_qs, &[], b"").await;
    assert_s3_err(
      &unissued_tok,
      403,
      "AccessDenied",
      "Phase-1 rejects unissued temporary security token",
    );

    let expired_qs = format!(
      "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={}%2F20000101%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20000101T000000Z&X-Amz-Expires=60&X-Amz-Security-Token=sts-old&X-Amz-SignedHeaders=host&X-Amz-Signature=0000000000000000000000000000000000000000000000000000000000000000",
      ak
    );
    let expired_resp =
      send_presigned(addr, &host, "GET", &encoded_key, &expired_qs, &[], b"").await;
    assert_s3_err(&expired_resp, 403, "AccessDenied", "expired presigned URL");

    stop.trigger();
    ok_or_fail(srv.await, "srv shutdown");
  });
}
