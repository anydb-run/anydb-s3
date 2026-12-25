//! Bucket policy compiler and AWS-compatible policy evaluator.

use crate::{
  bucket_cfg::PublicAccessBlockConfig,
  error::{S3ErrCode, S3Error, S3Result},
  policy::{JsonVal, parse_policy_json},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PolicyDecision {
  ExplicitDeny,
  ExplicitAllow,
  Default,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PolicyEvalReq<'a> {
  pub(crate) tenant_id: u64,
  pub(crate) principal_id: u64,
  pub(crate) principal_name: Option<&'a str>,
  pub(crate) action: &'a str,
  pub(crate) bucket: &'a str,
  pub(crate) key: Option<&'a str>,
  pub(crate) prefix: Option<&'a str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Effect {
  Allow,
  Deny,
}

#[derive(Debug, Clone)]
enum PrincipalRule {
  Wildcard,
  Match(Vec<String>),
  NotMatch(Vec<String>),
}

#[derive(Debug, Clone)]
enum PatternRule {
  Include(Vec<String>),
  Exclude(Vec<String>),
  None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CondOp {
  StringEquals,
  StringNotEquals,
  StringEqualsIgnoreCase,
  StringNotEqualsIgnoreCase,
  StringLike,
  StringNotLike,
}

#[derive(Debug, Clone)]
struct CondEntry {
  op: CondOp,
  key: String,
  values: Vec<String>,
}

#[derive(Debug, Clone)]
struct CompiledStatement {
  effect: Effect,
  is_public_principal: bool,
  principal: PrincipalRule,
  action: PatternRule,
  resource: PatternRule,
  conditions: Vec<CondEntry>,
}

#[derive(Debug, Clone)]
pub(crate) struct CompiledPolicy {
  pub(crate) is_public: bool,
  pub(crate) needs_principal_name: bool,
  statements: Vec<CompiledStatement>,
}

fn parse_str_list(val: &JsonVal, field: &'static str) -> S3Result<Vec<String>> {
  match val {
    JsonVal::Str(s) => Ok(vec![s.clone()]),
    JsonVal::Arr(items) => {
      let mut out = Vec::with_capacity(items.len());
      for item in items {
        let JsonVal::Str(s) = item else {
          return Err(S3Error::new(
            S3ErrCode::MalformedPolicy,
            format!("{field} array must contain only strings"),
          ));
        };
        out.push(s.clone());
      }
      Ok(out)
    }
    _ => Err(S3Error::new(
      S3ErrCode::MalformedPolicy,
      format!("{field} must be a string or string array"),
    )),
  }
}

fn parse_cond_scalars(val: &JsonVal) -> S3Result<Vec<String>> {
  let scalar_str = |v: &JsonVal| -> S3Result<String> {
    match v {
      JsonVal::Str(s) | JsonVal::Num(s) => Ok(s.clone()),
      JsonVal::Bool(b) => Ok(String::from(if *b { "true" } else { "false" })),
      _ => Err(S3Error::new(
        S3ErrCode::MalformedPolicy,
        "bucket policy Condition value must be scalar",
      )),
    }
  };
  match val {
    JsonVal::Arr(items) if !items.is_empty() => items.iter().map(scalar_str).collect(),
    JsonVal::Arr(_) => Err(S3Error::new(
      S3ErrCode::MalformedPolicy,
      "bucket policy Condition value array cannot be empty",
    )),
    other => Ok(vec![scalar_str(other)?]),
  }
}

fn parse_principal_rule(val: &JsonVal, negated: bool) -> S3Result<(PrincipalRule, bool, bool)> {
  let mut aws_patterns = Vec::new();
  let mut has_wildcard = false;
  let mut needs_name = false;

  match val {
    JsonVal::Str(s) => {
      let trimmed = s.trim();
      if trimmed == "*" {
        has_wildcard = true;
      } else {
        needs_name = true;
      }
      aws_patterns.push(trimmed.to_owned());
    }
    JsonVal::Arr(items) => {
      for item in items {
        let JsonVal::Str(s) = item else {
          return Err(S3Error::new(
            S3ErrCode::MalformedPolicy,
            "bucket policy Principal array must contain strings",
          ));
        };
        let trimmed = s.trim();
        if trimmed == "*" {
          has_wildcard = true;
        } else {
          needs_name = true;
        }
        aws_patterns.push(trimmed.to_owned());
      }
    }
    JsonVal::Obj(fields) => {
      for (k, v) in fields {
        let list = parse_str_list(v, "Principal")?;
        if k == "AWS" || k == "*" {
          for pat in list {
            let trimmed = pat.trim();
            if trimmed == "*" {
              has_wildcard = true;
            } else {
              needs_name = true;
            }
            aws_patterns.push(trimmed.to_owned());
          }
        }
      }
    }
    _ => {
      return Err(S3Error::new(
        S3ErrCode::MalformedPolicy,
        "bucket policy Principal must be a string, array, or object",
      ));
    }
  }

  if negated {
    Ok((PrincipalRule::NotMatch(aws_patterns), true, true))
  } else if has_wildcard {
    Ok((PrincipalRule::Wildcard, true, false))
  } else {
    Ok((PrincipalRule::Match(aws_patterns), false, needs_name))
  }
}

fn parse_conditions(val: &JsonVal) -> S3Result<Vec<CondEntry>> {
  let JsonVal::Obj(ops) = val else {
    return Err(S3Error::new(
      S3ErrCode::MalformedPolicy,
      "bucket policy Condition must be a JSON object",
    ));
  };
  let mut out = Vec::new();
  for (op_name, op_val) in ops {
    let op = match op_name.as_str() {
      "StringEquals" => CondOp::StringEquals,
      "StringNotEquals" => CondOp::StringNotEquals,
      "StringEqualsIgnoreCase" => CondOp::StringEqualsIgnoreCase,
      "StringNotEqualsIgnoreCase" => CondOp::StringNotEqualsIgnoreCase,
      "StringLike" => CondOp::StringLike,
      "StringNotLike" => CondOp::StringNotLike,
      _ => {
        return Err(S3Error::new(
          S3ErrCode::MalformedPolicy,
          "unsupported bucket policy Condition operator",
        ));
      }
    };
    let JsonVal::Obj(kvs) = op_val else {
      return Err(S3Error::new(
        S3ErrCode::MalformedPolicy,
        "bucket policy Condition operator body must be a JSON object",
      ));
    };
    for (cond_key, cond_val) in kvs {
      let values = parse_cond_scalars(cond_val)?;
      out.push(CondEntry {
        op,
        key: cond_key.clone(),
        values,
      });
    }
  }
  Ok(out)
}

fn compile_statement(stmt: &JsonVal) -> S3Result<(CompiledStatement, bool)> {
  let JsonVal::Obj(fields) = stmt else {
    return Err(S3Error::new(
      S3ErrCode::MalformedPolicy,
      "policy Statement entry must be a JSON object",
    ));
  };

  let mut effect = None;
  let mut principal = None;
  let mut action = None;
  let mut resource = None;
  let mut conditions = Vec::new();

  for (k, v) in fields {
    match k.as_str() {
      "Effect" => match v {
        JsonVal::Str(eff) if eff == "Allow" => effect = Some(Effect::Allow),
        JsonVal::Str(eff) if eff == "Deny" => effect = Some(Effect::Deny),
        _ => {
          return Err(S3Error::new(
            S3ErrCode::MalformedPolicy,
            "bucket policy Effect must be Allow or Deny",
          ));
        }
      },
      "Principal" => {
        if principal.is_some() {
          return Err(S3Error::new(
            S3ErrCode::MalformedPolicy,
            "statement cannot specify both Principal and NotPrincipal",
          ));
        }
        principal = Some(parse_principal_rule(v, false)?);
      }
      "NotPrincipal" => {
        if principal.is_some() {
          return Err(S3Error::new(
            S3ErrCode::MalformedPolicy,
            "statement cannot specify both Principal and NotPrincipal",
          ));
        }
        principal = Some(parse_principal_rule(v, true)?);
      }
      "Action" => {
        if action.is_some() {
          return Err(S3Error::new(
            S3ErrCode::MalformedPolicy,
            "statement cannot specify both Action and NotAction",
          ));
        }
        action = Some(PatternRule::Include(parse_str_list(v, "Action")?));
      }
      "NotAction" => {
        if action.is_some() {
          return Err(S3Error::new(
            S3ErrCode::MalformedPolicy,
            "statement cannot specify both Action and NotAction",
          ));
        }
        action = Some(PatternRule::Exclude(parse_str_list(v, "NotAction")?));
      }
      "Resource" => {
        if resource.is_some() {
          return Err(S3Error::new(
            S3ErrCode::MalformedPolicy,
            "statement cannot specify both Resource and NotResource",
          ));
        }
        resource = Some(PatternRule::Include(parse_str_list(v, "Resource")?));
      }
      "NotResource" => {
        if resource.is_some() {
          return Err(S3Error::new(
            S3ErrCode::MalformedPolicy,
            "statement cannot specify both Resource and NotResource",
          ));
        }
        resource = Some(PatternRule::Exclude(parse_str_list(v, "NotResource")?));
      }
      "Condition" => conditions = parse_conditions(v)?,
      _ => {}
    }
  }

  let Some(effect) = effect else {
    return Err(S3Error::new(
      S3ErrCode::MalformedPolicy,
      "bucket policy Statement missing Effect",
    ));
  };
  let Some((principal, is_public_principal, needs_name)) = principal else {
    return Err(S3Error::new(
      S3ErrCode::MalformedPolicy,
      "bucket policy Statement missing Principal",
    ));
  };
  let Some(action) = action else {
    return Err(S3Error::new(
      S3ErrCode::MalformedPolicy,
      "bucket policy Statement missing Action",
    ));
  };

  Ok((
    CompiledStatement {
      effect,
      is_public_principal,
      principal,
      action,
      resource: resource.unwrap_or(PatternRule::None),
      conditions,
    },
    needs_name,
  ))
}

/// Parses, strictly validates, and compiles a bucket policy JSON document.
pub(crate) fn compile_bucket_policy(text: &str) -> S3Result<CompiledPolicy> {
  let root = parse_policy_json(text)?;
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

  let mut statements = Vec::new();
  let mut is_public = false;
  let mut needs_principal_name = false;
  match stmt_val {
    JsonVal::Obj(_) => {
      let (compiled, needs_name) = compile_statement(stmt_val)?;
      is_public |= compiled.effect == Effect::Allow && compiled.is_public_principal;
      needs_principal_name |= needs_name;
      statements.push(compiled);
    }
    JsonVal::Arr(stmts) => {
      statements.reserve(stmts.len());
      for stmt in stmts {
        let (compiled, needs_name) = compile_statement(stmt)?;
        is_public |= compiled.effect == Effect::Allow && compiled.is_public_principal;
        needs_principal_name |= needs_name;
        statements.push(compiled);
      }
    }
    _ => {
      return Err(S3Error::new(
        S3ErrCode::MalformedPolicy,
        "bucket policy Statement must be an object or array",
      ));
    }
  }

  Ok(CompiledPolicy {
    is_public,
    needs_principal_name,
    statements,
  })
}

/// Matches `text` against an S3 glob `pattern` (`*` matches 0+ chars, `?` matches 1 byte/ASCII char).
pub(crate) fn wildcard_match(pattern: &str, text: &str, ignore_ascii_case: bool) -> bool {
  let p = pattern.as_bytes();
  let t = text.as_bytes();
  let mut pi = 0usize;
  let mut ti = 0usize;
  let mut star_p: Option<usize> = None;
  let mut star_t = 0usize;

  while ti < t.len() {
    if pi < p.len()
      && (p[pi] == b'?'
        || if ignore_ascii_case {
          p[pi].eq_ignore_ascii_case(&t[ti])
        } else {
          p[pi] == t[ti]
        })
    {
      pi += 1;
      ti += 1;
    } else if pi < p.len() && p[pi] == b'*' {
      star_p = Some(pi);
      pi += 1;
      star_t = ti;
    } else if let Some(sp) = star_p {
      pi = sp + 1;
      star_t += 1;
      ti = star_t;
    } else {
      return false;
    }
  }
  while pi < p.len() && p[pi] == b'*' {
    pi += 1;
  }
  pi == p.len()
}

fn eval_principal(rule: &PrincipalRule, req: &PolicyEvalReq<'_>) -> bool {
  let patterns = match rule {
    PrincipalRule::Wildcard => return true,
    PrincipalRule::Match(pats) | PrincipalRule::NotMatch(pats) => pats,
  };
  let tid = req.tenant_id;
  let pid = req.principal_id;
  let tid_s = tid.to_string();
  let pid_s = pid.to_string();
  let tenant_slug = format!("tenant-{tid}");
  let root_arn = format!("arn:aws:iam::{tid}:root");
  let id_arn = format!("arn:aws:iam::{tid}:user/{pid}");
  let name_arn = req
    .principal_name
    .map(|name| format!("arn:aws:iam::{tid}:user/{name}"));

  let mut any_match = false;
  for pat in patterns {
    let matched = wildcard_match(pat, &tid_s, false)
      || wildcard_match(pat, &pid_s, false)
      || wildcard_match(pat, &tenant_slug, false)
      || wildcard_match(pat, &root_arn, false)
      || wildcard_match(pat, &id_arn, false)
      || req
        .principal_name
        .is_some_and(|name| wildcard_match(pat, name, false))
      || name_arn
        .as_deref()
        .is_some_and(|arn| wildcard_match(pat, arn, false));
    if matched {
      any_match = true;
      break;
    }
  }
  match rule {
    PrincipalRule::Wildcard => true,
    PrincipalRule::Match(_) => any_match,
    PrincipalRule::NotMatch(_) => !any_match,
  }
}

fn eval_pattern_rule(rule: &PatternRule, value: &str, ignore_ascii_case: bool) -> bool {
  match rule {
    PatternRule::None => false,
    PatternRule::Include(pats) => pats
      .iter()
      .any(|pat| wildcard_match(pat, value, ignore_ascii_case)),
    PatternRule::Exclude(pats) => !pats
      .iter()
      .any(|pat| wildcard_match(pat, value, ignore_ascii_case)),
  }
}

fn eval_conditions(entries: &[CondEntry], req: &PolicyEvalReq<'_>) -> bool {
  for entry in entries {
    let ctx_owned;
    let ctx_val: Option<&str> = match entry.key.as_str() {
      "aws:PrincipalAccount" => {
        ctx_owned = req.tenant_id.to_string();
        Some(ctx_owned.as_str())
      }
      "aws:userid" => {
        ctx_owned = req.principal_id.to_string();
        Some(ctx_owned.as_str())
      }
      "aws:username" => req.principal_name,
      "s3:prefix" => req.prefix,
      _ => None,
    };
    let Some(actual) = ctx_val else {
      return false;
    };
    let ok = match entry.op {
      CondOp::StringEquals => entry.values.iter().any(|v| actual == v),
      CondOp::StringNotEquals => entry.values.iter().all(|v| actual != v),
      CondOp::StringEqualsIgnoreCase => entry.values.iter().any(|v| actual.eq_ignore_ascii_case(v)),
      CondOp::StringNotEqualsIgnoreCase => {
        entry.values.iter().all(|v| !actual.eq_ignore_ascii_case(v))
      }
      CondOp::StringLike => entry
        .values
        .iter()
        .any(|v| wildcard_match(v, actual, false)),
      CondOp::StringNotLike => entry
        .values
        .iter()
        .all(|v| !wildcard_match(v, actual, false)),
    };
    if !ok {
      return false;
    }
  }
  true
}

fn statement_matches(stmt: &CompiledStatement, req: &PolicyEvalReq<'_>, target_arn: &str) -> bool {
  eval_principal(&stmt.principal, req)
    && eval_pattern_rule(&stmt.action, req.action, true)
    && eval_pattern_rule(&stmt.resource, target_arn, false)
    && eval_conditions(&stmt.conditions, req)
}

/// Evaluates compiled bucket policy statements with explicit-Deny priority and `PublicAccessBlock`.
pub(crate) fn evaluate_bucket_policy(
  policy: &CompiledPolicy,
  pab: Option<PublicAccessBlockConfig>,
  req: &PolicyEvalReq<'_>,
) -> PolicyDecision {
  let target_arn = match req.key {
    Some(key) => format!("arn:aws:s3:::{}/{key}", req.bucket),
    None => format!("arn:aws:s3:::{}", req.bucket),
  };

  for stmt in &policy.statements {
    if stmt.effect == Effect::Deny && statement_matches(stmt, req, &target_arn) {
      return PolicyDecision::ExplicitDeny;
    }
  }

  let restrict_public = pab.is_some_and(|cfg| cfg.restrict_public_buckets);
  for stmt in &policy.statements {
    if stmt.effect == Effect::Allow {
      if restrict_public && stmt.is_public_principal {
        continue;
      }
      if statement_matches(stmt, req, &target_arn) {
        return PolicyDecision::ExplicitAllow;
      }
    }
  }

  PolicyDecision::Default
}
