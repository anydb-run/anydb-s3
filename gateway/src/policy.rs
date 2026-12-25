//! Minimal strict JSON parser, public-access detector, and handlers for S3 bucket policies and PAB.

use core::str::from_utf8;

use anydb_spi_kv::{CdcSource, KvStore};
use anydb_spi_obj::{ObjStore, ObjStreamStore};
use anydb_spi_tenant::{AuthSession, CapMask};
use hio::srv::{Response, StatusCode};
use ihash::{HashSet, HashSetExt};

use crate::{
  auth::{CAP_S3_ADMIN, CAP_S3_READ},
  bucket_cfg::{BucketPolicyRecord, CFG_PAB, CFG_POLICY, PublicAccessBlockConfig},
  error::{S3ErrCode, S3Error, S3Result},
  meta::S3Store,
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
  xml_config::{
    parse_public_access_block_xml, render_policy_status_xml, render_public_access_block_xml,
  },
};

const MAX_JSON_DEPTH: usize = 32;
const MAX_BUCKET_POLICY_BYTES: usize = 20 * 1024;

enum JsonVal {
  Null,
  Bool,
  Num,
  Str(String),
  Arr(Vec<JsonVal>),
  Obj(Vec<(String, JsonVal)>),
}

struct JsonParser<'a> {
  bytes: &'a [u8],
  pos: usize,
}

impl<'a> JsonParser<'a> {
  fn new(raw: &'a str) -> Self {
    Self {
      bytes: raw.as_bytes(),
      pos: 0,
    }
  }

  fn skip_ws(&mut self) {
    while let Some(&b) = self.bytes.get(self.pos) {
      if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
        self.pos += 1;
      } else {
        break;
      }
    }
  }

  fn err(&self, msg: &'static str) -> S3Error {
    S3Error::new(S3ErrCode::MalformedPolicy, msg)
  }

  fn expect_byte(&mut self, expected: u8) -> S3Result<()> {
    self.skip_ws();
    match self.bytes.get(self.pos).copied() {
      Some(b) if b == expected => {
        self.pos += 1;
        Ok(())
      }
      _ => Err(self.err("malformed bucket policy JSON syntax")),
    }
  }

  fn parse_string(&mut self) -> S3Result<String> {
    self.expect_byte(b'"')?;
    let mut out = String::new();
    while let Some(&b) = self.bytes.get(self.pos) {
      if b == b'"' {
        self.pos += 1;
        return Ok(out);
      }
      if b < 0x20 {
        return Err(self.err("unescaped control character in policy JSON string"));
      }
      if b == b'\\' {
        self.pos += 1;
        let esc = self
          .bytes
          .get(self.pos)
          .copied()
          .ok_or_else(|| self.err("unterminated JSON string escape"))?;
        self.pos += 1;
        match esc {
          b'"' => out.push('"'),
          b'\\' => out.push('\\'),
          b'/' => out.push('/'),
          b'b' => out.push('\u{0008}'),
          b'f' => out.push('\u{000c}'),
          b'n' => out.push('\n'),
          b'r' => out.push('\r'),
          b't' => out.push('\t'),
          b'u' => {
            let end = self
              .pos
              .checked_add(4)
              .ok_or_else(|| self.err("invalid \\u escape in policy JSON"))?;
            let hex = self
              .bytes
              .get(self.pos..end)
              .and_then(|s| from_utf8(s).ok())
              .ok_or_else(|| self.err("truncated \\u escape in policy JSON"))?;
            let code = u32::from_str_radix(hex, 16)
              .map_err(|_| self.err("invalid \\u escape in policy JSON"))?;
            self.pos += 4;
            let ch = char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER);
            out.push(ch);
          }
          _ => return Err(self.err("invalid JSON escape sequence")),
        }
        continue;
      }
      let rest =
        from_utf8(&self.bytes[self.pos..]).map_err(|_| self.err("invalid UTF-8 in policy JSON"))?;
      let ch = rest
        .chars()
        .next()
        .ok_or_else(|| self.err("unexpected EOF in policy JSON"))?;
      out.push(ch);
      self.pos += ch.len_utf8();
    }
    Err(self.err("unterminated JSON string in bucket policy"))
  }

  fn parse_value(&mut self, depth: usize) -> S3Result<JsonVal> {
    if depth > MAX_JSON_DEPTH {
      return Err(self.err("bucket policy JSON exceeds nesting limit"));
    }
    self.skip_ws();
    let b = self
      .bytes
      .get(self.pos)
      .copied()
      .ok_or_else(|| self.err("unexpected end of bucket policy JSON"))?;
    match b {
      b'{' => self.parse_object(depth + 1),
      b'[' => self.parse_array(depth + 1),
      b'"' => Ok(JsonVal::Str(self.parse_string()?)),
      b't' if self.bytes[self.pos..].starts_with(b"true") => {
        self.pos += 4;
        Ok(JsonVal::Bool)
      }
      b'f' if self.bytes[self.pos..].starts_with(b"false") => {
        self.pos += 5;
        Ok(JsonVal::Bool)
      }
      b'n' if self.bytes[self.pos..].starts_with(b"null") => {
        self.pos += 4;
        Ok(JsonVal::Null)
      }
      b'-' | b'0'..=b'9' => self.parse_number(),
      _ => Err(self.err("unexpected token in bucket policy JSON")),
    }
  }

  fn parse_number(&mut self) -> S3Result<JsonVal> {
    if self.bytes.get(self.pos) == Some(&b'-') {
      self.pos += 1;
    }
    match self.bytes.get(self.pos).copied() {
      Some(b'0') => self.pos += 1,
      Some(b'1'..=b'9') => {
        self.pos += 1;
        while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
          self.pos += 1;
        }
      }
      _ => return Err(self.err("invalid JSON number in bucket policy")),
    }
    if self.bytes.get(self.pos) == Some(&b'.') {
      self.pos += 1;
      if !self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
        return Err(self.err("invalid fractional JSON number in bucket policy"));
      }
      while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
        self.pos += 1;
      }
    }
    if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
      self.pos += 1;
      if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
        self.pos += 1;
      }
      if !self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
        return Err(self.err("invalid exponent JSON number in bucket policy"));
      }
      while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
        self.pos += 1;
      }
    }
    Ok(JsonVal::Num)
  }

  fn parse_array(&mut self, depth: usize) -> S3Result<JsonVal> {
    self.expect_byte(b'[')?;
    let mut items = Vec::new();
    self.skip_ws();
    if self.bytes.get(self.pos) == Some(&b']') {
      self.pos += 1;
      return Ok(JsonVal::Arr(items));
    }
    loop {
      items.push(self.parse_value(depth)?);
      self.skip_ws();
      match self.bytes.get(self.pos).copied() {
        Some(b',') => self.pos += 1,
        Some(b']') => {
          self.pos += 1;
          return Ok(JsonVal::Arr(items));
        }
        _ => return Err(self.err("expected ',' or ']' in bucket policy array")),
      }
    }
  }

  fn parse_object(&mut self, depth: usize) -> S3Result<JsonVal> {
    self.expect_byte(b'{')?;
    let mut fields = Vec::new();
    let mut seen = HashSet::new();
    self.skip_ws();
    if self.bytes.get(self.pos) == Some(&b'}') {
      self.pos += 1;
      return Ok(JsonVal::Obj(fields));
    }
    loop {
      let key = self.parse_string()?;
      if !seen.insert(key.clone()) {
        return Err(self.err("duplicate key in bucket policy object"));
      }
      self.expect_byte(b':')?;
      let val = self.parse_value(depth)?;
      fields.push((key, val));
      self.skip_ws();
      match self.bytes.get(self.pos).copied() {
        Some(b',') => self.pos += 1,
        Some(b'}') => {
          self.pos += 1;
          return Ok(JsonVal::Obj(fields));
        }
        _ => return Err(self.err("expected ',' or '}' in bucket policy object")),
      }
    }
  }
}

fn principal_is_wildcard(val: &JsonVal) -> bool {
  match val {
    JsonVal::Str(s) => s.trim() == "*",
    JsonVal::Arr(items) => items.iter().any(principal_is_wildcard),
    JsonVal::Obj(fields) => fields
      .iter()
      .any(|(k, v)| (k == "AWS" || k == "*") && principal_is_wildcard(v)),
    JsonVal::Null | JsonVal::Bool | JsonVal::Num => false,
  }
}

fn statement_is_public(stmt: &JsonVal) -> S3Result<bool> {
  let JsonVal::Obj(fields) = stmt else {
    return Err(S3Error::new(
      S3ErrCode::MalformedPolicy,
      "policy Statement entry must be a JSON object",
    ));
  };
  let is_allow = fields
    .iter()
    .any(|(k, v)| k == "Effect" && matches!(v, JsonVal::Str(eff) if eff == "Allow"));
  if !is_allow {
    return Ok(false);
  }
  if fields.iter().any(|(k, _)| k == "NotPrincipal") {
    return Ok(true);
  }
  Ok(
    fields
      .iter()
      .any(|(k, v)| k == "Principal" && principal_is_wildcard(v)),
  )
}

/// Validates S3 bucket policy JSON structure and reports whether any `Allow` statement grants `*`.
pub(crate) fn is_public_bucket_policy(text: &str) -> S3Result<bool> {
  if text.len() > MAX_BUCKET_POLICY_BYTES {
    return Err(S3Error::new(
      S3ErrCode::MalformedPolicy,
      "bucket policy document exceeds 20 KiB limit",
    ));
  }
  let mut parser = JsonParser::new(text);
  let root = parser.parse_value(0)?;
  parser.skip_ws();
  if parser.pos != parser.bytes.len() {
    return Err(S3Error::new(
      S3ErrCode::MalformedPolicy,
      "trailing data after bucket policy JSON",
    ));
  }
  let JsonVal::Obj(fields) = root else {
    return Err(S3Error::new(
      S3ErrCode::MalformedPolicy,
      "bucket policy root must be a JSON object",
    ));
  };
  let Some((_, stmt_val)) = fields.iter().find(|(k, _)| k == "Statement") else {
    return Err(S3Error::new(
      S3ErrCode::MalformedPolicy,
      "bucket policy missing Statement field",
    ));
  };
  match stmt_val {
    JsonVal::Obj(_) => statement_is_public(stmt_val),
    JsonVal::Arr(stmts) => {
      for stmt in stmts {
        if statement_is_public(stmt)? {
          return Ok(true);
        }
      }
      Ok(false)
    }
    _ => Err(S3Error::new(
      S3ErrCode::MalformedPolicy,
      "bucket policy Statement must be an object or array",
    )),
  }
}

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Store<B, O, S, L>
{
  /// `GET /{bucket}?policy`
  pub async fn get_bucket_policy(&self, session: &AuthSession, bucket: &str) -> S3Result<Response> {
    let res = self
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_READ))
      .await?;
    let Some(rec) = self
      .load_bucket_cfg::<BucketPolicyRecord>(res.resource_id, CFG_POLICY)
      .await?
    else {
      return Err(S3Error::new(
        S3ErrCode::NoSuchBucketPolicy,
        "The bucket policy does not exist",
      ));
    };
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/json")
        .body(rec.policy_json.into_bytes()),
    )
  }

  /// `PUT /{bucket}?policy`
  pub async fn put_bucket_policy(
    &self,
    session: &AuthSession,
    bucket: &str,
    body: &[u8],
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_ADMIN))
      .await?;
    if body.len() > MAX_BUCKET_POLICY_BYTES {
      return Err(S3Error::new(
        S3ErrCode::MalformedPolicy,
        "bucket policy document exceeds 20 KiB limit",
      ));
    }
    let text = from_utf8(body)
      .map_err(|_| S3Error::new(S3ErrCode::MalformedPolicy, "policy must be UTF-8"))?
      .trim();
    let is_public = is_public_bucket_policy(text)?;
    let rec = BucketPolicyRecord {
      policy_json: text.to_owned(),
      is_public,
    };
    let encoded = icode::encode(&rec);
    self
      .mutate_bucket_cfg_pair(res.resource_id, CFG_POLICY, CFG_PAB, |_, pab_raw| {
        if is_public && let Some(raw) = pab_raw {
          let pab: PublicAccessBlockConfig = icode::decode(raw)
            .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt bucket configuration"))?;
          if pab.block_public_policy {
            return Err(S3Error::new(
              S3ErrCode::AccessDenied,
              "public bucket policy blocked by PublicAccessBlock",
            ));
          }
        }
        Ok(Some(encoded.clone()))
      })
      .await?;
    Ok(Response::new(StatusCode::NO_CONTENT))
  }

  /// `DELETE /{bucket}?policy`
  pub async fn delete_bucket_policy(
    &self,
    session: &AuthSession,
    bucket: &str,
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_ADMIN))
      .await?;
    self
      .mutate_bucket_cfg_pair(res.resource_id, CFG_POLICY, CFG_PAB, |_, _| Ok(None))
      .await?;
    Ok(Response::new(StatusCode::NO_CONTENT))
  }

  /// `GET /{bucket}?policyStatus`
  pub async fn get_bucket_policy_status(
    &self,
    session: &AuthSession,
    bucket: &str,
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_READ))
      .await?;
    let Some(rec) = self
      .load_bucket_cfg::<BucketPolicyRecord>(res.resource_id, CFG_POLICY)
      .await?
    else {
      return Err(S3Error::new(
        S3ErrCode::NoSuchBucketPolicy,
        "The bucket policy does not exist",
      ));
    };
    let pab = self
      .load_bucket_cfg::<PublicAccessBlockConfig>(res.resource_id, CFG_PAB)
      .await?;
    let effective_public = rec.is_public && !pab.is_some_and(|p| p.restrict_public_buckets);
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/xml")
        .body(render_policy_status_xml(effective_public).into_bytes()),
    )
  }

  /// `GET /{bucket}?publicAccessBlock`
  pub async fn get_public_access_block(
    &self,
    session: &AuthSession,
    bucket: &str,
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_READ))
      .await?;
    let Some(cfg) = self
      .load_bucket_cfg::<PublicAccessBlockConfig>(res.resource_id, CFG_PAB)
      .await?
    else {
      return Err(S3Error::new(
        S3ErrCode::NoSuchPublicAccessBlockConfiguration,
        "The public access block configuration was not found",
      ));
    };
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/xml")
        .body(render_public_access_block_xml(&cfg).into_bytes()),
    )
  }

  /// `PUT /{bucket}?publicAccessBlock`
  pub async fn put_public_access_block(
    &self,
    session: &AuthSession,
    bucket: &str,
    body: &[u8],
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_ADMIN))
      .await?;
    let cfg = parse_public_access_block_xml(body)?;
    let encoded = icode::encode(&cfg);
    self
      .mutate_bucket_cfg_pair(res.resource_id, CFG_PAB, CFG_POLICY, |_, _| {
        Ok(Some(encoded.clone()))
      })
      .await?;
    Ok(Response::new(StatusCode::OK))
  }

  /// `DELETE /{bucket}?publicAccessBlock`
  pub async fn delete_public_access_block(
    &self,
    session: &AuthSession,
    bucket: &str,
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_ADMIN))
      .await?;
    self
      .mutate_bucket_cfg_pair(res.resource_id, CFG_PAB, CFG_POLICY, |_, _| Ok(None))
      .await?;
    Ok(Response::new(StatusCode::NO_CONTENT))
  }
}
