//! Regression tests for OS2_03 and OS2_05: HEAD zero-alloc, O(Range) chunked SSE-C GET,
//! streaming CompleteMultipartUpload, upload_part vs abort race, pre-stream integrity, and SigV4/XML hardening.

mod common;

use core::{cell::Cell, future::Future};
use std::{
  rc::Rc,
  time::{SystemTime, UNIX_EPOCH},
};

use anydb_base::crypto::md5;
use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_s3_gateway::{
  S3GatewayCfg, bind_s3_gateway,
  checksum::base64_encode,
  meta::{ObjectExtraMeta, extra_meta_key, mp_part_range, mp_upload_key},
  xml::utc_components_from_secs,
};
use anydb_spi_kv::{KeyRange, KvStore};
use anydb_spi_obj::{
  ListPage, ListPageReq, ObjData, ObjKey, ObjMeta, ObjResult, ObjStore, ObjStreamStore, PutCond,
  RangeSpec, StreamGetReq, StreamPutInit,
};
use anydb_spi_type::{EngineId, EngineMask, Epoch};
use anydb_tenant::TenantPlane;
use common::{send_raw_http, send_signed, setup_tenant_owner};
use hio::spawn_local;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

#[derive(Clone)]
struct CountingObjStore {
  inner: MemObjStore,
  range_read_bytes: Rc<Cell<u64>>,
  get_calls: Rc<Cell<usize>>,
}

impl CountingObjStore {
  fn new() -> Self {
    Self {
      inner: MemObjStore::new(),
      range_read_bytes: Rc::new(Cell::new(0)),
      get_calls: Rc::new(Cell::new(0)),
    }
  }

  fn reset(&self) {
    self.range_read_bytes.set(0);
    self.get_calls.set(0);
  }
}

impl ObjStore for CountingObjStore {
  async fn put(&self, key: &ObjKey, data: &[u8], cond: PutCond) -> ObjResult<ObjMeta> {
    self.inner.put(key, data, cond).await
  }
  async fn get(&self, key: &ObjKey) -> ObjResult<ObjData> {
    self.get_calls.set(self.get_calls.get() + 1);
    self.inner.get(key).await
  }
  async fn range_read(&self, key: &ObjKey, range: RangeSpec) -> ObjResult<Vec<u8>> {
    let res = self.inner.range_read(key, range).await?;
    self
      .range_read_bytes
      .set(self.range_read_bytes.get() + res.len() as u64);
    Ok(res)
  }
  async fn head(&self, key: &ObjKey) -> ObjResult<ObjMeta> {
    self.inner.head(key).await
  }
  async fn delete(&self, key: &ObjKey) -> ObjResult<bool> {
    self.inner.delete(key).await
  }
  async fn delete_if_version(&self, key: &ObjKey, expected_version: u64) -> ObjResult<bool> {
    self.inner.delete_if_version(key, expected_version).await
  }
  async fn list_page(&self, req: &ListPageReq) -> ObjResult<ListPage> {
    self.inner.list_page(req).await
  }
  async fn fence_epoch(&self, scope: &str, epoch: Epoch) -> ObjResult<Epoch> {
    self.inner.fence_epoch(scope, epoch).await
  }
}

impl ObjStreamStore for CountingObjStore {
  async fn put_stream<F, Fut>(&self, init: StreamPutInit, next_chunk: F) -> ObjResult<ObjMeta>
  where
    F: FnMut() -> Fut,
    Fut: Future<Output = ObjResult<Option<Vec<u8>>>>,
  {
    self.inner.put_stream(init, next_chunk).await
  }
  async fn get_stream<F, Fut>(&self, req: StreamGetReq, on_chunk: F) -> ObjResult<u64>
  where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = ObjResult<()>>,
  {
    self.inner.get_stream(req, on_chunk).await
  }
}

fn xml_tag(xml: &str, tag: &str) -> Option<String> {
  let open = format!("<{tag}>");
  let close = format!("</{tag}>");
  let s = xml.find(&open)? + open.len();
  let e = xml[s..].find(&close)? + s;
  Some(xml[s..e].to_owned())
}

struct CustomSignReq<'a> {
  method: &'a str,
  host: &'a str,
  path: &'a str,
  ak: &'a str,
  sk: &'a [u8],
  signed_headers: &'a str,
  canon_headers: &'a str,
  amz_date: &'a str,
}

fn raw_sign_custom_headers(req: &CustomSignReq<'_>) -> String {
  let CustomSignReq {
    method,
    host,
    path,
    ak,
    sk,
    signed_headers,
    canon_headers,
    amz_date,
  } = *req;
  let hex_lower = |bytes: &[u8]| -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
      s.push(HEX[(b >> 4) as usize] as char);
      s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
  };
  let hmac_bytes = |key: &[u8], msg: &[u8]| -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("hmac");
    mac.update(msg);
    mac.finalize().into_bytes().into()
  };
  let date = &amz_date[..8];
  let scope = format!("{date}/us-east-1/s3/aws4_request");
  let ph = hex_lower(&Sha256::digest(b""));
  let canon_req = format!("{method}\n{path}\n\n{canon_headers}\n{signed_headers}\n{ph}");
  let req_hash = hex_lower(&Sha256::digest(canon_req.as_bytes()));
  let sts = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");
  let mut k_sec = Vec::with_capacity(4 + sk.len());
  k_sec.extend_from_slice(b"AWS4");
  k_sec.extend_from_slice(sk);
  let k_date = hmac_bytes(&k_sec, date.as_bytes());
  let k_reg = hmac_bytes(&k_date, b"us-east-1");
  let k_svc = hmac_bytes(&k_reg, b"s3");
  let k_sig = hmac_bytes(&k_svc, b"aws4_request");
  let sig = hex_lower(&hmac_bytes(&k_sig, sts.as_bytes()));
  let auth = format!(
    "AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed_headers}, Signature={sig}"
  );
  format!(
    "{method} {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: {auth}\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: {ph}\r\nConnection: close\r\n\r\n"
  )
}

#[hio::test]
async fn os2_03_head_ssec_range_streaming_multipart_abort_race_and_integrity() {
  let kv = MemKvStore::new();
  let obj = CountingObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (tid, _sess, ak, sk) = setup_tenant_owner(&plane, "os2-03", "os203", b"secret-os2-03").await;

  let stop = Shutdown::new();
  let cfg = S3GatewayCfg {
    max_skew_secs: None,
    ..S3GatewayCfg::default()
  };
  let bound = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr"),
    kv.clone(),
    obj.clone(),
    cfg,
    stop.clone(),
  )
  .expect("bind");
  let addr = bound.local_addr().expect("local_addr");
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  let host = addr.to_string();
  let creds = (ak.as_str(), sk.as_slice());

  assert_eq!(
    send_signed(addr, &host, "PUT", "/s-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  let res = plane
    .resource_by_name(tid, "default", EngineId::S3.get(), "s-bkt")
    .await
    .expect("res")
    .expect("bkt");
  let bkt_prefix = format!("tenant/{}/bucket/{}/", tid.get(), res.resource_id);

  // 1. HEAD exact Content-Length up to 4 MiB + Range.
  let data_4m: Vec<u8> = (0..(4 * 1024 * 1024)).map(|i| (i % 251) as u8).collect();
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/s-bkt/four_m.bin",
      creds,
      &[],
      &data_4m
    )
    .await
    .status,
    200
  );
  let h_4m = send_signed(addr, &host, "HEAD", "/s-bkt/four_m.bin", creds, &[], b"").await;
  assert_eq!(h_4m.status, 200);
  assert_eq!(h_4m.header("content-length"), Some("4194304"));
  assert!(h_4m.body.is_empty());

  let h_rng = send_signed(
    addr,
    &host,
    "HEAD",
    "/s-bkt/four_m.bin",
    creds,
    &[("Range", "bytes=10-109")],
    b"",
  )
  .await;
  assert_eq!(h_rng.status, 206);
  assert_eq!(h_rng.header("content-length"), Some("100"));
  assert_eq!(h_rng.header("content-range"), Some("bytes 10-109/4194304"));

  // 2. O(Range) chunked SSE-C GET over >4 MiB object (`range_read_bytes << size`).
  let ssec_key = [0x42u8; 32];
  let key_b64 = base64_encode(&ssec_key);
  let md5_raw = md5(&ssec_key);
  let md5_b64 = base64_encode(&md5_raw);
  let ssec_hdrs = [
    ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
    (
      "x-amz-server-side-encryption-customer-key",
      key_b64.as_str(),
    ),
    (
      "x-amz-server-side-encryption-customer-key-md5",
      md5_b64.as_str(),
    ),
  ];
  let plain_big: Vec<u8> = (0..(4 * 1024 * 1024 + 128 * 1024))
    .map(|i| (i % 199) as u8)
    .collect();
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/s-bkt/big-ssec.bin",
      creds,
      &ssec_hdrs,
      &plain_big
    )
    .await
    .status,
    200
  );
  obj.reset();
  let mut rng_hdrs = ssec_hdrs.to_vec();
  rng_hdrs.push(("Range", "bytes=1048576-1114111"));
  let got_slice = send_signed(
    addr,
    &host,
    "GET",
    "/s-bkt/big-ssec.bin",
    creds,
    &rng_hdrs,
    b"",
  )
  .await;
  assert_eq!(got_slice.status, 206);
  assert_eq!(got_slice.body, &plain_big[1_048_576..=1_114_111]);
  assert_eq!(
    obj.get_calls.get(),
    0,
    "chunked SSE-C range must not call obj.get"
  );
  assert!(
    obj.range_read_bytes.get() < 256 * 1024,
    "O(Range) SSE-C read too many bytes: {}",
    obj.range_read_bytes.get()
  );
  let got_full = send_signed(
    addr,
    &host,
    "GET",
    "/s-bkt/big-ssec.bin",
    creds,
    &ssec_hdrs,
    b"",
  )
  .await;
  assert_eq!(got_full.status, 200);
  assert_eq!(got_full.body, plain_big);

  // 3. Streaming CompleteMultipartUpload (>4 MiB) for BOTH plain and SSE-C with 0 obj.get calls.
  for (key_name, use_ssec) in [("/s-bkt/mp-plain.bin", false), ("/s-bkt/mp-ssec.bin", true)] {
    let hdrs: &[(&str, &str)] = if use_ssec { &ssec_hdrs } else { &[] };
    let init = send_signed(
      addr,
      &host,
      "POST",
      &format!("{key_name}?uploads"),
      creds,
      hdrs,
      b"",
    )
    .await;
    assert_eq!(init.status, 200);
    let uid = xml_tag(init.body_str(), "UploadId").expect("uid");
    let p1 = vec![0x61u8; 3 * 1024 * 1024];
    let p2 = vec![0x62u8; 3 * 1024 * 1024];
    let r1 = send_signed(
      addr,
      &host,
      "PUT",
      &format!("{key_name}?partNumber=1&uploadId={uid}"),
      creds,
      hdrs,
      &p1,
    )
    .await;
    assert_eq!(r1.status, 200);
    let r2 = send_signed(
      addr,
      &host,
      "PUT",
      &format!("{key_name}?partNumber=2&uploadId={uid}"),
      creds,
      hdrs,
      &p2,
    )
    .await;
    assert_eq!(r2.status, 200);
    let e1 = r1.header("etag").expect("e1").trim_matches('"');
    let e2 = r2.header("etag").expect("e2").trim_matches('"');
    let comp_xml = format!(
      "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{e1}</ETag></Part><Part><PartNumber>2</PartNumber><ETag>{e2}</ETag></Part></CompleteMultipartUpload>"
    );
    obj.reset();
    let comp = send_signed(
      addr,
      &host,
      "POST",
      &format!("{key_name}?uploadId={uid}"),
      creds,
      &[],
      comp_xml.as_bytes(),
    )
    .await;
    assert_eq!(comp.status, 200);
    assert_eq!(
      obj.get_calls.get(),
      0,
      "CompleteMultipartUpload must stream via range_read"
    );
    let got_mp = send_signed(addr, &host, "GET", key_name, creds, hdrs, b"").await;
    assert_eq!(got_mp.status, 200);
    assert_eq!(got_mp.body.len(), 6 * 1024 * 1024);
    assert!(got_mp.body[..3 * 1024 * 1024].iter().all(|&b| b == 0x61));
    assert!(got_mp.body[3 * 1024 * 1024..].iter().all(|&b| b == 0x62));
    if use_ssec {
      let mut mp_rng = hdrs.to_vec();
      mp_rng.push(("Range", "bytes=3145720-3145740"));
      let slice = send_signed(addr, &host, "GET", key_name, creds, &mp_rng, b"").await;
      assert_eq!(slice.status, 206);
      assert_eq!(&slice.body[..8], &[0x61u8; 8]);
      assert_eq!(&slice.body[8..], &[0x62u8; 13]);
    }
  }

  // 4. Pre-stream obj.head integrity check surfaces 500 InternalError before sending 200 OK.
  let big_5m: Vec<u8> = (0..(5 * 1024 * 1024)).map(|i| (i % 131) as u8).collect();
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/s-bkt/corrupt5m.bin",
      creds,
      &[],
      &big_5m
    )
    .await
    .status,
    200
  );
  let ex_raw = kv
    .get(
      &extra_meta_key(res.resource_id, "corrupt5m.bin"),
      None,
      None,
    )
    .await
    .expect("get")
    .expect("ex");
  let ex: ObjectExtraMeta = icode::decode(&ex_raw).expect("decode");
  let ok = ObjKey::parse(&ex.obj_key).expect("ok");
  assert!(obj.delete(&ok).await.expect("del"));
  obj
    .put(&ok, b"truncated", PutCond::if_absent())
    .await
    .expect("put short");
  let bad_get = send_signed(addr, &host, "GET", "/s-bkt/corrupt5m.bin", creds, &[], b"").await;
  assert_eq!(bad_get.status, 500);
  assert!(bad_get.body_str().contains("<Code>InternalError</Code>"));

  // 5. Concurrent upload_part vs abort_multipart_upload leaves zero orphan parts or blobs.
  assert_eq!(
    send_signed(addr, &host, "PUT", "/abort-bkt", creds, &[], b"")
      .await
      .status,
    200
  );
  let abort_res = plane
    .resource_by_name(tid, "default", EngineId::S3.get(), "abort-bkt")
    .await
    .expect("res")
    .expect("abort bkt");
  let abort_prefix = format!("tenant/{}/bucket/{}/", tid.get(), abort_res.resource_id);
  let part_20k = vec![0x77u8; 20 * 1024];
  for _ in 0..30_u32 {
    let init = send_signed(
      addr,
      &host,
      "POST",
      "/abort-bkt/k.bin?uploads",
      creds,
      &[],
      b"",
    )
    .await;
    let uid = xml_tag(init.body_str(), "UploadId").expect("uid");
    let (h1, k1, s1, u1, body1) = (
      host.clone(),
      ak.clone(),
      sk.clone(),
      uid.clone(),
      part_20k.clone(),
    );
    let (h2, k2, s2, u2) = (host.clone(), ak.clone(), sk.clone(), uid.clone());
    let up_t = spawn_local(async move {
      send_signed(
        addr,
        &h1,
        "PUT",
        &format!("/abort-bkt/k.bin?partNumber=1&uploadId={u1}"),
        (&k1, &s1),
        &[],
        &body1,
      )
      .await
    });
    let ab_t = spawn_local(async move {
      send_signed(
        addr,
        &h2,
        "DELETE",
        &format!("/abort-bkt/k.bin?uploadId={u2}"),
        (&k2, &s2),
        &[],
        b"",
      )
      .await
    });
    let _ = up_t.await.expect("join up");
    assert_eq!(ab_t.await.expect("join abort").status, 204);
    assert!(
      kv.get(&mp_upload_key(abort_res.resource_id, &uid), None, None)
        .await
        .expect("g")
        .is_none()
    );
    let (ps, pe) = mp_part_range(abort_res.resource_id, &uid);
    assert!(
      kv.scan(&KeyRange::forward(ps, pe, 16), None, None)
        .await
        .expect("s")
        .is_empty()
    );
  }
  assert_eq!(
    obj
      .list_page(&ListPageReq::prefix(&abort_prefix, 16))
      .await
      .expect("list")
      .item_li
      .len(),
    0,
    "upload_part vs abort race leaked ObjStore blobs"
  );
  let _ = bkt_prefix;

  stop.trigger();
  let _ = srv.await;
}

#[hio::test]
async fn os2_05_sigv4_signed_headers_and_xml_security_hardening() {
  let kv = MemKvStore::new();
  let obj = MemObjStore::new();
  let plane = TenantPlane::new(kv).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (_tid, _sess, ak, sk) = setup_tenant_owner(&plane, "os2-05", "os205", b"secret-os2-05").await;

  let stop = Shutdown::new();
  let cfg = S3GatewayCfg::default();
  let bound = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr"),
    plane.store().clone(),
    obj,
    cfg,
    stop.clone(),
  )
  .expect("bind");
  let addr = bound.local_addr().expect("local_addr");
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  let host = addr.to_string();
  let creds = (ak.as_str(), sk.as_slice());

  assert_eq!(
    send_signed(addr, &host, "PUT", "/xml-bkt", creds, &[], b"")
      .await
      .status,
    200
  );

  let now_secs = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .expect("time")
    .as_secs() as i64;
  let (y, m, d, h, min, s, _) = utc_components_from_secs(now_secs);
  let amz_date = format!("{y:04}{m:02}{d:02}T{h:02}{min:02}{s:02}Z");
  let ph = {
    let digest = Sha256::digest(b"");
    let mut out = String::with_capacity(64);
    for b in digest {
      use core::fmt::Write as _;
      let _ = write!(out, "{b:02x}");
    }
    out
  };

  // 1. Unsorted and duplicate SignedHeaders rejected with 400 AuthorizationHeaderMalformed.
  let unsorted_wire = raw_sign_custom_headers(&CustomSignReq {
    method: "GET",
    host: &host,
    path: "/xml-bkt?list-type=2",
    ak: &ak,
    sk: &sk,
    signed_headers: "x-amz-date;host",
    canon_headers: &format!("x-amz-date:{amz_date}\nhost:{host}\n"),
    amz_date: &amz_date,
  });
  let r_unsorted = send_raw_http(addr, unsorted_wire.as_bytes(), false).await;
  assert_eq!(r_unsorted.status, 400);
  assert!(
    r_unsorted
      .body_str()
      .contains("<Code>AuthorizationHeaderMalformed</Code>")
  );

  let dup_wire = raw_sign_custom_headers(&CustomSignReq {
    method: "GET",
    host: &host,
    path: "/xml-bkt?list-type=2",
    ak: &ak,
    sk: &sk,
    signed_headers: "host;host;x-amz-content-sha256;x-amz-date",
    canon_headers: &format!(
      "host:{host}\nhost:{host}\nx-amz-content-sha256:{ph}\nx-amz-date:{amz_date}\n"
    ),
    amz_date: &amz_date,
  });
  let r_dup = send_raw_http(addr, dup_wire.as_bytes(), false).await;
  assert_eq!(r_dup.status, 400);
  assert!(
    r_dup
      .body_str()
      .contains("<Code>AuthorizationHeaderMalformed</Code>")
  );

  // 2. XML <!DOCTYPE> / <!ENTITY> rejected as 400 MalformedXML; comments/CDATA/nested tags succeed.
  for bad_xml in [
    b"<?xml version=\"1.0\"?><!DOCTYPE foo><Delete><Object><Key>a</Key></Object></Delete>"
      .as_slice(),
    b"<?xml version=\"1.0\"?><!ENTITY xxe \"v\"><Delete><Object><Key>a</Key></Object></Delete>"
      .as_slice(),
  ] {
    let r = send_signed(addr, &host, "POST", "/xml-bkt?delete", creds, &[], bad_xml).await;
    assert_eq!(r.status, 400);
    assert!(r.body_str().contains("<Code>MalformedXML</Code>"));
  }

  assert_eq!(
    send_signed(addr, &host, "PUT", "/xml-bkt/keep.txt", creds, &[], b"k")
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(addr, &host, "PUT", "/xml-bkt/real.txt", creds, &[], b"r")
      .await
      .status,
    200
  );
  let comment_del = b"<Delete><!-- <Object><Key>keep.txt</Key></Object> --><Object><Key>real.txt</Key></Object></Delete>";
  let del_ok = send_signed(
    addr,
    &host,
    "POST",
    "/xml-bkt?delete",
    creds,
    &[],
    comment_del,
  )
  .await;
  assert_eq!(del_ok.status, 200);
  assert!(del_ok.body_str().contains("<Key>real.txt</Key>"));
  assert!(!del_ok.body_str().contains("<Key>keep.txt</Key>"));
  assert_eq!(
    send_signed(addr, &host, "GET", "/xml-bkt/keep.txt", creds, &[], b"")
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(addr, &host, "GET", "/xml-bkt/real.txt", creds, &[], b"")
      .await
      .status,
    404
  );

  stop.trigger();
  let _ = srv.await;
}
