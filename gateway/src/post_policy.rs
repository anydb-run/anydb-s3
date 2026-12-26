//! Strict JSON parser and evaluator for AWS S3 SigV4 browser `POST Policy` documents.

use core::str::from_utf8;

use aws_sigv4::unix_secs_from_utc;
use ihash::{HashSet, HashSetExt};

use crate::error::{S3ErrCode, S3Error, S3Result};

pub(crate) const MAX_POST_POLICY_BYTES: usize = 64 * 1024;
const MAX_JSON_DEPTH: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonVal {
  Null,
  Bool(bool),
  Num(String),
  Str(String),
  Arr(Vec<JsonVal>),
  Obj(Vec<(String, JsonVal)>),
}

struct JsonParser<'a> {
  raw: &'a str,
  bytes: &'a [u8],
  pos: usize,
  max_depth: usize,
}

impl<'a> JsonParser<'a> {
  fn new(raw: &'a str, max_depth: usize) -> Self {
    Self {
      raw,
      bytes: raw.as_bytes(),
      pos: 0,
      max_depth,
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

  fn expect_byte(&mut self, expected: u8) -> S3Result<()> {
    self.skip_ws();
    match self.bytes.get(self.pos).copied() {
      Some(b) if b == expected => {
        self.pos += 1;
        Ok(())
      }
      _ => Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "malformed POST policy JSON syntax",
      )),
    }
  }

  fn read_u16_hex(&mut self) -> S3Result<u16> {
    let end = self
      .pos
      .checked_add(4)
      .ok_or_else(|| S3Error::new(S3ErrCode::InvalidArgument, "invalid \\u escape in policy"))?;
    let slice = self
      .bytes
      .get(self.pos..end)
      .ok_or_else(|| S3Error::new(S3ErrCode::InvalidArgument, "truncated \\u escape"))?;
    let s = from_utf8(slice)
      .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "invalid UTF-8 in \\u escape"))?;
    let v = u16::from_str_radix(s, 16)
      .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "invalid hex in \\u escape"))?;
    self.pos = end;
    Ok(v)
  }

  fn parse_string(&mut self) -> S3Result<String> {
    self.expect_byte(b'"')?;
    let mut out = String::new();
    while self.pos < self.bytes.len() {
      let b = self.bytes[self.pos];
      if b == b'"' {
        self.pos += 1;
        return Ok(out);
      }
      if b < 0x20 {
        return Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          "unescaped control character in policy JSON string",
        ));
      }
      if b == b'\\' {
        self.pos += 1;
        let esc = self
          .bytes
          .get(self.pos)
          .copied()
          .ok_or_else(|| S3Error::new(S3ErrCode::InvalidArgument, "unterminated JSON escape"))?;
        self.pos += 1;
        match esc {
          b'"' => out.push('"'),
          b'\\' => out.push('\\'),
          b'/' => out.push('/'),
          b'b' => out.push('\u{0008}'),
          b'f' => out.push('\u{000C}'),
          b'n' => out.push('\n'),
          b'r' => out.push('\r'),
          b't' => out.push('\t'),
          b'u' => {
            let first = self.read_u16_hex()?;
            let ch = if (0xD800..=0xDBFF).contains(&first) {
              if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                return Err(S3Error::new(
                  S3ErrCode::InvalidArgument,
                  "unpaired high surrogate in policy JSON",
                ));
              }
              self.pos += 2;
              let second = self.read_u16_hex()?;
              if !(0xDC00..=0xDFFF).contains(&second) {
                return Err(S3Error::new(
                  S3ErrCode::InvalidArgument,
                  "invalid low surrogate in policy JSON",
                ));
              }
              let cp =
                0x1_0000 + (((u32::from(first) - 0xD800) << 10) | (u32::from(second) - 0xDC00));
              char::from_u32(cp).ok_or_else(|| {
                S3Error::new(S3ErrCode::InvalidArgument, "invalid Unicode scalar value")
              })?
            } else if (0xDC00..=0xDFFF).contains(&first) {
              return Err(S3Error::new(
                S3ErrCode::InvalidArgument,
                "unpaired low surrogate in policy JSON",
              ));
            } else {
              char::from_u32(u32::from(first)).ok_or_else(|| {
                S3Error::new(S3ErrCode::InvalidArgument, "invalid Unicode scalar value")
              })?
            };
            out.push(ch);
          }
          _ => {
            return Err(S3Error::new(
              S3ErrCode::InvalidArgument,
              "invalid escape in policy JSON",
            ));
          }
        }
      } else {
        let rest = &self.raw[self.pos..];
        let ch = rest
          .chars()
          .next()
          .ok_or_else(|| S3Error::new(S3ErrCode::InvalidArgument, "unexpected EOF in string"))?;
        out.push(ch);
        self.pos += ch.len_utf8();
      }
    }
    Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "unterminated policy JSON string",
    ))
  }

  fn parse_value(&mut self, depth: usize) -> S3Result<JsonVal> {
    if depth > self.max_depth {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "policy JSON nesting depth exceeded",
      ));
    }
    self.skip_ws();
    let next = self
      .bytes
      .get(self.pos)
      .copied()
      .ok_or_else(|| S3Error::new(S3ErrCode::InvalidArgument, "unexpected EOF in policy JSON"))?;
    match next {
      b'{' => self.parse_object(depth + 1),
      b'[' => self.parse_array(depth + 1),
      b'"' => Ok(JsonVal::Str(self.parse_string()?)),
      b't' if self.bytes.get(self.pos..self.pos + 4) == Some(b"true") => {
        self.pos += 4;
        Ok(JsonVal::Bool(true))
      }
      b'f' if self.bytes.get(self.pos..self.pos + 5) == Some(b"false") => {
        self.pos += 5;
        Ok(JsonVal::Bool(false))
      }
      b'n' if self.bytes.get(self.pos..self.pos + 4) == Some(b"null") => {
        self.pos += 4;
        Ok(JsonVal::Null)
      }
      b'-' | b'0'..=b'9' => self.parse_number(),
      _ => Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "unexpected token in policy JSON",
      )),
    }
  }

  fn parse_number(&mut self) -> S3Result<JsonVal> {
    let start = self.pos;
    if self.bytes.get(self.pos) == Some(&b'-') {
      self.pos += 1;
    }
    match self.bytes.get(self.pos).copied() {
      Some(b'0') => self.pos += 1,
      Some(b'1'..=b'9') => {
        while matches!(self.bytes.get(self.pos).copied(), Some(b'0'..=b'9')) {
          self.pos += 1;
        }
      }
      _ => {
        return Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          "invalid number in policy JSON",
        ));
      }
    }
    if self.bytes.get(self.pos) == Some(&b'.') {
      self.pos += 1;
      if !matches!(self.bytes.get(self.pos).copied(), Some(b'0'..=b'9')) {
        return Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          "invalid fraction in policy JSON",
        ));
      }
      while matches!(self.bytes.get(self.pos).copied(), Some(b'0'..=b'9')) {
        self.pos += 1;
      }
    }
    if matches!(self.bytes.get(self.pos).copied(), Some(b'e' | b'E')) {
      self.pos += 1;
      if matches!(self.bytes.get(self.pos).copied(), Some(b'+' | b'-')) {
        self.pos += 1;
      }
      if !matches!(self.bytes.get(self.pos).copied(), Some(b'0'..=b'9')) {
        return Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          "invalid exponent in policy JSON",
        ));
      }
      while matches!(self.bytes.get(self.pos).copied(), Some(b'0'..=b'9')) {
        self.pos += 1;
      }
    }
    Ok(JsonVal::Num(self.raw[start..self.pos].to_owned()))
  }

  fn parse_array(&mut self, depth: usize) -> S3Result<JsonVal> {
    if depth > self.max_depth {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "policy JSON nesting depth exceeded",
      ));
    }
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
        _ => {
          return Err(S3Error::new(
            S3ErrCode::InvalidArgument,
            "expected ',' or ']' in policy JSON array",
          ));
        }
      }
    }
  }

  fn parse_object(&mut self, depth: usize) -> S3Result<JsonVal> {
    if depth > self.max_depth {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "policy JSON nesting depth exceeded",
      ));
    }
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
        return Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          "duplicate key in POST policy JSON",
        ));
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
        _ => {
          return Err(S3Error::new(
            S3ErrCode::InvalidArgument,
            "expected ',' or '}' in policy JSON object",
          ));
        }
      }
    }
  }
}

fn parse_strict_json(text: &str) -> S3Result<JsonVal> {
  if text.len() > MAX_POST_POLICY_BYTES {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "POST policy JSON exceeds size limit",
    ));
  }
  let mut parser = JsonParser::new(text, MAX_JSON_DEPTH);
  let root = parser.parse_value(0)?;
  parser.skip_ws();
  if parser.pos != parser.bytes.len() {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "trailing data after POST policy JSON",
    ));
  }
  Ok(root)
}

fn parse_digits_u8(bytes: &[u8]) -> S3Result<u8> {
  if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "invalid expiration timestamp",
    ));
  }
  from_utf8(bytes)
    .ok()
    .and_then(|s| s.parse::<u8>().ok())
    .ok_or_else(|| S3Error::new(S3ErrCode::InvalidArgument, "invalid expiration timestamp"))
}

fn parse_year_i64(bytes: &[u8]) -> S3Result<i64> {
  if bytes.len() != 4 || !bytes.iter().all(u8::is_ascii_digit) {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "invalid expiration year",
    ));
  }
  from_utf8(bytes)
    .ok()
    .and_then(|s| s.parse::<i64>().ok())
    .ok_or_else(|| S3Error::new(S3ErrCode::InvalidArgument, "invalid expiration year"))
}

/// Parses ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SS(.frac)?(Z|+00:00)`) into Unix seconds.
pub(crate) fn parse_iso8601_utc_secs(raw: &str) -> S3Result<i64> {
  let base_tz = raw
    .strip_suffix('Z')
    .or_else(|| raw.strip_suffix("+00:00"))
    .ok_or_else(|| {
      S3Error::new(
        S3ErrCode::InvalidArgument,
        "POST policy expiration must end in Z or +00:00",
      )
    })?;
  let main = if let Some((head, frac)) = base_tz.split_once('.') {
    if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "invalid fractional seconds in POST policy expiration",
      ));
    }
    head
  } else {
    base_tz
  };
  let b = main.as_bytes();
  if b.len() != 19
    || b[4] != b'-'
    || b[7] != b'-'
    || b[10] != b'T'
    || b[13] != b':'
    || b[16] != b':'
  {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "invalid ISO-8601 POST policy expiration format",
    ));
  }
  let year = parse_year_i64(&b[0..4])?;
  let month = parse_digits_u8(&b[5..7])?;
  let day = parse_digits_u8(&b[8..10])?;
  let hour = parse_digits_u8(&b[11..13])?;
  let minute = parse_digits_u8(&b[14..16])?;
  let second = parse_digits_u8(&b[17..19])?;
  unix_secs_from_utc(year, month, day, hour, minute, second).ok_or_else(|| {
    S3Error::new(
      S3ErrCode::InvalidArgument,
      "out-of-range POST policy expiration date",
    )
  })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PostCondition {
  Eq { field: String, value: String },
  StartsWith { field: String, prefix: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PostPolicyDoc {
  pub expiration_secs: i64,
  pub conditions: Vec<PostCondition>,
  pub len_range: Option<(u64, u64)>,
}

fn parse_u64_json_num(val: &JsonVal) -> S3Result<u64> {
  let JsonVal::Num(s) = val else {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "content-length-range bound must be a non-negative integer",
    ));
  };
  if !s.bytes().all(|b| b.is_ascii_digit()) {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "content-length-range bound must be a non-negative integer",
    ));
  }
  s.parse::<u64>().map_err(|_| {
    S3Error::new(
      S3ErrCode::InvalidArgument,
      "content-length-range bound out of range",
    )
  })
}

fn parse_cond_field_ref(val: &JsonVal) -> S3Result<String> {
  let JsonVal::Str(raw) = val else {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "POST policy condition field must be a string",
    ));
  };
  let name = raw.strip_prefix('$').unwrap_or("");
  if name.is_empty() {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "POST policy condition field must use non-empty $name syntax",
    ));
  }
  Ok(name.to_ascii_lowercase())
}

/// Parses and validates a decoded UTF-8 S3 POST Policy JSON document.
pub(crate) fn parse_post_policy(policy_json: &str) -> S3Result<PostPolicyDoc> {
  let root = parse_strict_json(policy_json)?;
  let JsonVal::Obj(top_fields) = root else {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "POST policy root must be a JSON object",
    ));
  };

  let mut expiration_secs: Option<i64> = None;
  let mut cond_items: Option<Vec<JsonVal>> = None;
  for (k, v) in top_fields {
    match k.as_str() {
      "expiration" => {
        let JsonVal::Str(s) = v else {
          return Err(S3Error::new(
            S3ErrCode::InvalidArgument,
            "POST policy expiration must be a string",
          ));
        };
        expiration_secs = Some(parse_iso8601_utc_secs(&s)?);
      }
      "conditions" => {
        let JsonVal::Arr(arr) = v else {
          return Err(S3Error::new(
            S3ErrCode::InvalidArgument,
            "POST policy conditions must be an array",
          ));
        };
        cond_items = Some(arr);
      }
      _ => {
        return Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          format!("unsupported top-level POST policy key: {k}"),
        ));
      }
    }
  }

  let expiration_secs = expiration_secs.ok_or_else(|| {
    S3Error::new(
      S3ErrCode::InvalidArgument,
      "POST policy missing required expiration field",
    )
  })?;
  let cond_items = cond_items.ok_or_else(|| {
    S3Error::new(
      S3ErrCode::InvalidArgument,
      "POST policy missing required conditions array",
    )
  })?;

  let mut conditions = Vec::with_capacity(cond_items.len());
  let mut len_range: Option<(u64, u64)> = None;

  for item in cond_items {
    match item {
      JsonVal::Obj(pairs) => {
        if pairs.len() != 1 {
          return Err(S3Error::new(
            S3ErrCode::InvalidArgument,
            "object condition in POST policy must have exactly one field",
          ));
        }
        let Some((k, v)) = pairs.into_iter().next() else {
          return Err(S3Error::new(
            S3ErrCode::InvalidArgument,
            "empty object condition in POST policy",
          ));
        };
        let JsonVal::Str(expected) = v else {
          return Err(S3Error::new(
            S3ErrCode::InvalidArgument,
            "object condition value in POST policy must be a string",
          ));
        };
        let field = k.to_ascii_lowercase();
        if field.is_empty() {
          return Err(S3Error::new(
            S3ErrCode::InvalidArgument,
            "empty condition field name in POST policy",
          ));
        }
        conditions.push(PostCondition::Eq {
          field,
          value: expected,
        });
      }
      JsonVal::Arr(arr) => {
        if arr.len() != 3 {
          return Err(S3Error::new(
            S3ErrCode::InvalidArgument,
            "array condition in POST policy must have 3 elements",
          ));
        }
        let JsonVal::Str(op) = &arr[0] else {
          return Err(S3Error::new(
            S3ErrCode::InvalidArgument,
            "array condition operator in POST policy must be a string",
          ));
        };
        if op.eq_ignore_ascii_case("eq") {
          let field = parse_cond_field_ref(&arr[1])?;
          let JsonVal::Str(expected) = &arr[2] else {
            return Err(S3Error::new(
              S3ErrCode::InvalidArgument,
              "eq condition value in POST policy must be a string",
            ));
          };
          conditions.push(PostCondition::Eq {
            field,
            value: expected.clone(),
          });
        } else if op.eq_ignore_ascii_case("starts-with") {
          let field = parse_cond_field_ref(&arr[1])?;
          let JsonVal::Str(prefix) = &arr[2] else {
            return Err(S3Error::new(
              S3ErrCode::InvalidArgument,
              "starts-with prefix in POST policy must be a string",
            ));
          };
          conditions.push(PostCondition::StartsWith {
            field,
            prefix: prefix.clone(),
          });
        } else if op.eq_ignore_ascii_case("content-length-range") {
          let min = parse_u64_json_num(&arr[1])?;
          let max = parse_u64_json_num(&arr[2])?;
          if min > max {
            return Err(S3Error::new(
              S3ErrCode::InvalidArgument,
              "content-length-range min exceeds max",
            ));
          }
          len_range = Some(match len_range {
            Some((cur_min, cur_max)) => {
              let next_min = cur_min.max(min);
              let next_max = cur_max.min(max);
              if next_min > next_max {
                return Err(S3Error::new(
                  S3ErrCode::AccessDenied,
                  "conflicting content-length-range bounds in POST policy",
                ));
              }
              (next_min, next_max)
            }
            None => (min, max),
          });
        } else {
          return Err(S3Error::new(
            S3ErrCode::InvalidArgument,
            format!("unsupported POST policy condition operator: {op}"),
          ));
        }
      }
      _ => {
        return Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          "each POST policy condition must be a JSON object or array",
        ));
      }
    }
  }

  Ok(PostPolicyDoc {
    expiration_secs,
    conditions,
    len_range,
  })
}

fn is_policy_exempt_form_field(lower_name: &str) -> bool {
  matches!(lower_name, "policy" | "x-amz-signature" | "submit")
    || lower_name.starts_with("x-ignore-")
}

/// Evaluates all `expiration`, `conditions`, and extra-field restrictions on the parsed POST form.
pub(crate) fn evaluate_post_policy(
  bucket: &str,
  final_key: &str,
  form_fields: &[(String, String)],
  file_content_type: Option<&str>,
  policy: &PostPolicyDoc,
  now_sec: i64,
) -> S3Result<Option<(u64, u64)>> {
  if now_sec > policy.expiration_secs {
    return Err(S3Error::new(
      S3ErrCode::AccessDenied,
      "Invalid according to Policy: Policy expired",
    ));
  }

  if let Some((_, form_bkt)) = form_fields.iter().find(|(k, _)| k == "bucket")
    && form_bkt != bucket
  {
    return Err(S3Error::new(
      S3ErrCode::AccessDenied,
      "Invalid according to Policy: bucket does not match request target",
    ));
  }

  let mut effective: Vec<(&str, &str)> = Vec::with_capacity(form_fields.len() + 2);
  let mut has_bucket = false;
  let mut has_content_type = false;
  for (k, v) in form_fields {
    if k == "bucket" {
      has_bucket = true;
    }
    if k == "content-type" {
      has_content_type = true;
    }
    if k == "key" {
      effective.push(("key", final_key));
    } else {
      effective.push((k.as_str(), v.as_str()));
    }
  }
  if !has_bucket {
    effective.push(("bucket", bucket));
  }
  if !has_content_type && let Some(ct) = file_content_type {
    effective.push(("content-type", ct));
  }

  let mut allowed_fields: Vec<&str> = Vec::with_capacity(policy.conditions.len());
  for cond in &policy.conditions {
    match cond {
      PostCondition::Eq { field, value } => {
        let matched = effective
          .iter()
          .find(|(k, _)| *k == field.as_str())
          .is_some_and(|(_, actual)| *actual == value.as_str());
        if !matched {
          return Err(S3Error::new(
            S3ErrCode::AccessDenied,
            format!(
              "Invalid according to Policy: Policy Condition failed: [\"eq\", \"${field}\", \"{value}\"]"
            ),
          ));
        }
        if !allowed_fields.contains(&field.as_str()) {
          allowed_fields.push(field.as_str());
        }
      }
      PostCondition::StartsWith { field, prefix } => {
        let matched = effective
          .iter()
          .find(|(k, _)| *k == field.as_str())
          .is_some_and(|(_, actual)| actual.starts_with(prefix.as_str()));
        if !matched {
          return Err(S3Error::new(
            S3ErrCode::AccessDenied,
            format!(
              "Invalid according to Policy: Policy Condition failed: [\"starts-with\", \"${field}\", \"{prefix}\"]"
            ),
          ));
        }
        if !allowed_fields.contains(&field.as_str()) {
          allowed_fields.push(field.as_str());
        }
      }
    }
  }

  for (k, _) in form_fields {
    if is_policy_exempt_form_field(k) {
      continue;
    }
    if !allowed_fields.contains(&k.as_str()) {
      return Err(S3Error::new(
        S3ErrCode::AccessDenied,
        format!("Invalid according to Policy: Extra input fields specified: {k}"),
      ));
    }
  }

  Ok(policy.len_range)
}
