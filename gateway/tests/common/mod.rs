//! Shared HTTP/1.1 client, SigV4 signing, and tenant setup helpers for S3 gateway integration tests.

use core::str::from_utf8;
use std::net::SocketAddr;

use anydb_base::crypto::sha256;
use anydb_mock_kv::MemKvStore;
use anydb_s3_gateway::{SigV4SignReq, provision_s3_credential, sign_sigv4_headers};
use anydb_spi_tenant::{AuthSession, CapMask, TriggerCtx};
use anydb_spi_type::{EngineId, PrincipalId, TenantId};
use anydb_tenant::TenantPlane;
use hio::{buf::LocalBuf, current_net_core, tcp::TcpStream};
use hio_trait::{AsyncReadRent, AsyncWriteRent};

pub struct HttpResp {
  pub status: u16,
  pub headers: Vec<(String, String)>,
  pub body: Vec<u8>,
}

impl HttpResp {
  pub fn header(&self, name: &str) -> Option<&str> {
    self
      .headers
      .iter()
      .find(|(k, _)| k.eq_ignore_ascii_case(name))
      .map(|(_, v)| v.as_str())
  }

  pub fn body_str(&self) -> &str {
    from_utf8(&self.body).expect("utf8")
  }
}

pub async fn write_all(stream: &mut TcpStream, data: &[u8]) {
  let mut off = 0usize;
  while off < data.len() {
    let end = (off + 64 * 1024).min(data.len());
    let chunk = LocalBuf::from_vec(data[off..end].to_vec());
    let (res, _) = stream.write(chunk).await;
    let n = res.expect("tcp write");
    assert!(n > 0);
    off += n;
  }
}

fn try_decode_chunked(mut buf: &[u8]) -> Option<Vec<u8>> {
  let mut out = Vec::new();
  loop {
    let crlf = buf.windows(2).position(|w| w == b"\r\n")?;
    let size = usize::from_str_radix(from_utf8(&buf[..crlf]).ok()?.trim(), 16).ok()?;
    buf = &buf[crlf + 2..];
    if size == 0 {
      return (buf.len() >= 2).then_some(out);
    }
    if buf.len() < size + 2 {
      return None;
    }
    out.extend_from_slice(&buf[..size]);
    buf = &buf[size + 2..];
  }
}

pub async fn read_http_resp(stream: &mut TcpStream, is_head: bool) -> HttpResp {
  let mut raw = Vec::new();
  loop {
    let (res, buf) = stream.read(vec![0u8; 64 * 1024]).await;
    let n = res.expect("tcp read");
    if n == 0 {
      break;
    }
    raw.extend_from_slice(&buf[..n]);
    if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
      let head_str = from_utf8(&raw[..hdr_end]).expect("utf8 head");
      let mut lines = head_str.split("\r\n");
      let status = lines
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse::<u16>()
        .expect("u16 status");
      let mut headers = Vec::new();
      let mut content_len: Option<usize> = None;
      let mut chunked = false;
      for line in lines {
        if let Some((k, v)) = line.split_once(':') {
          let (kt, vt) = (k.trim().to_owned(), v.trim().to_owned());
          if kt.eq_ignore_ascii_case("content-length") {
            content_len = vt.parse::<usize>().ok();
          } else if kt.eq_ignore_ascii_case("transfer-encoding")
            && vt.to_ascii_lowercase().contains("chunked")
          {
            chunked = true;
          }
          headers.push((kt, vt));
        }
      }
      let body_start = hdr_end + 4;
      if is_head || status == 204 || status == 304 {
        return finish_http_resp(status, true, headers, Vec::new());
      }
      if let Some(cl) = content_len {
        while raw.len() < body_start + cl {
          let (r, b) = stream.read(vec![0u8; 64 * 1024]).await;
          let m = r.expect("read body");
          assert!(m > 0);
          raw.extend_from_slice(&b[..m]);
        }
        return finish_http_resp(
          status,
          false,
          headers,
          raw[body_start..body_start + cl].to_vec(),
        );
      }
      if chunked {
        loop {
          if let Some(decoded) = try_decode_chunked(&raw[body_start..]) {
            return finish_http_resp(status, false, headers, decoded);
          }
          let (r, b) = stream.read(vec![0u8; 64 * 1024]).await;
          let m = r.expect("read chunk");
          assert!(m > 0);
          raw.extend_from_slice(&b[..m]);
        }
      }
      loop {
        let (r, b) = stream.read(vec![0u8; 64 * 1024]).await;
        let m = r.expect("read rest");
        if m == 0 {
          break;
        }
        raw.extend_from_slice(&b[..m]);
      }
      return finish_http_resp(status, false, headers, raw[body_start..].to_vec());
    }
  }
  panic!("incomplete HTTP response");
}

pub async fn send_raw_http(addr: SocketAddr, req_bytes: &[u8], is_head: bool) -> HttpResp {
  let mut stream = TcpStream::connect(current_net_core(), addr)
    .await
    .expect("tcp connect");
  write_all(&mut stream, req_bytes).await;
  let resp = read_http_resp(&mut stream, is_head).await;
  let _ = stream.close().await;
  resp
}

pub struct SignedHttpReq<'a> {
  pub addr: SocketAddr,
  pub host: &'a str,
  pub method: &'a str,
  pub target: &'a str,
  pub ak: &'a str,
  pub sk: &'a [u8],
  pub extra_headers: &'a [(&'a str, &'a str)],
  pub body: &'a [u8],
}

pub async fn send_req(req: SignedHttpReq<'_>) -> HttpResp {
  let (path, raw_query) = req.target.split_once('?').unwrap_or((req.target, ""));
  let (auth, amz_date, payload_hash) = sign_sigv4_headers(&SigV4SignReq {
    method: req.method,
    host: req.host,
    path,
    raw_query,
    access_key: req.ak,
    secret: req.sk,
    region: "us-east-1",
    body: req.body,
  })
  .expect("sign sigv4");
  assert_eq!(payload_hash, hex_lower(&sha256(req.body)));
  let mut head = format!(
    "{} {} HTTP/1.1\r\nHost: {}\r\nAuthorization: {auth}\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: {payload_hash}\r\nContent-Length: {}\r\nConnection: close\r\n",
    req.method,
    req.target,
    req.host,
    req.body.len(),
  );
  for (k, v) in req.extra_headers {
    head.push_str(&format!("{k}: {v}\r\n"));
  }
  head.push_str("\r\n");
  let mut wire = head.into_bytes();
  wire.extend_from_slice(req.body);
  send_raw_http(req.addr, &wire, req.method == "HEAD").await
}

pub async fn send_signed(
  addr: SocketAddr,
  host: &str,
  method: &str,
  target: &str,
  creds: (&str, &[u8]),
  extra: &[(&str, &str)],
  body: &[u8],
) -> HttpResp {
  send_req(SignedHttpReq {
    addr,
    host,
    method,
    target,
    ak: creds.0,
    sk: creds.1,
    extra_headers: extra,
    body,
  })
  .await
}

pub async fn setup_tenant_owner(
  plane: &TenantPlane<MemKvStore>,
  name: &str,
  slug: &str,
  secret: &[u8],
) -> (TenantId, AuthSession, String, Vec<u8>) {
  let meta = plane
    .create_tenant(TenantId::ROOT, TenantId::ROOT, name, Some(slug))
    .await
    .expect("create tenant");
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
    .create_principal(&admin, &format!("{name}-owner"), CapMask::ALL)
    .await
    .expect("create principal");
  let (ak, _) = provision_s3_credential(plane, &admin, p.principal_id, secret)
    .await
    .expect("provision s3 cred");
  let owner_session = AuthSession {
    tenant_id: tid,
    principal_id: PrincipalId::new(p.principal_id).expect("owner pid"),
    engine_id: EngineId::S3,
    cap_mask: CapMask::ALL,
    trigger_ctx: TriggerCtx::new(0),
    is_system: false,
  };
  (tid, owner_session, ak, secret.to_vec())
}

fn finish_http_resp(
  status: u16,
  is_head: bool,
  headers: Vec<(String, String)>,
  body: Vec<u8>,
) -> HttpResp {
  if !is_head
    && status >= 400
    && headers
      .iter()
      .any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v == "application/xml")
    && let Ok(text) = from_utf8(&body)
  {
    assert!(
      xml_tag(text, "Code").is_some(),
      "S3 XML error status {status} missing <Code>: {text}"
    );
  }
  HttpResp {
    status,
    headers,
    body,
  }
}

pub fn xml_tag(xml: &str, tag: &str) -> Option<String> {
  let open = format!("<{tag}>");
  let close = format!("</{tag}>");
  let s = xml.find(&open)? + open.len();
  let e = xml[s..].find(&close)? + s;
  Some(xml[s..e].to_owned())
}

pub fn hex_lower(bytes: &[u8]) -> String {
  const HEX: &[u8; 16] = b"0123456789abcdef";
  let mut out = String::with_capacity(bytes.len() * 2);
  for &b in bytes {
    out.push(HEX[(b >> 4) as usize] as char);
    out.push(HEX[(b & 0x0f) as usize] as char);
  }
  out
}
