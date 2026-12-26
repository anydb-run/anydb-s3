//! Strict JSON parser and evaluator for AWS S3 SigV4 browser `POST Policy` documents.

use core::str::from_utf8;

use aws_sigv4::unix_secs_from_utc;
use iam_policy::{JsonVal, PolicyErr, PolicyLimits, parse_json};

use crate::error::{S3ErrCode, S3Error, S3Result};

pub(crate) const MAX_POST_POLICY_BYTES: usize = 64 * 1024;
const MAX_JSON_DEPTH: usize = 16;

fn map_policy_json_err(err: PolicyErr) -> S3Error {
  match err {
    PolicyErr::TooLarge { .. } => S3Error::new(
      S3ErrCode::InvalidArgument,
      "POST policy JSON exceeds size limit",
    ),
    PolicyErr::DepthExceeded { .. } => S3Error::new(
      S3ErrCode::InvalidArgument,
      "policy JSON nesting depth exceeded",
    ),
    PolicyErr::DuplicateKey(_) => S3Error::new(
      S3ErrCode::InvalidArgument,
      "duplicate key in POST policy JSON",
    ),
    PolicyErr::JsonSyntax(msg) => S3Error::new(S3ErrCode::InvalidArgument, msg),
    other => S3Error::new(S3ErrCode::InvalidArgument, other.to_string()),
  }
}

fn parse_strict_json(text: &str) -> S3Result<JsonVal> {
  let limits = PolicyLimits {
    max_bytes: MAX_POST_POLICY_BYTES,
    max_depth: MAX_JSON_DEPTH,
  };
  parse_json(text, limits).map_err(map_policy_json_err)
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
