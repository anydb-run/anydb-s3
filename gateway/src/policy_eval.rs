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

#[derive(Debug, Clone, PartialEq, Eq)]
enum PrincipalTarget {
  Wildcard,
  Root(u64),
  TenantAccount(u64),
  UserIdArn { tenant_id: u64, principal_id: u64 },
  UserNameArn { tenant_id: u64, user_name: String },
}

impl PrincipalTarget {
  const fn needs_name(&self) -> bool {
    matches!(self, Self::UserNameArn { .. })
  }

  fn matches(&self, req: &PolicyEvalReq<'_>) -> bool {
    match self {
      Self::Wildcard => true,
      Self::Root(tid) | Self::TenantAccount(tid) => req.tenant_id == *tid,
      Self::UserIdArn {
        tenant_id,
        principal_id,
      } => req.tenant_id == *tenant_id && req.principal_id == *principal_id,
      Self::UserNameArn {
        tenant_id,
        user_name,
      } => req.tenant_id == *tenant_id && req.principal_name == Some(user_name.as_str()),
    }
  }
}

#[derive(Debug, Clone)]
enum PrincipalRule {
  Wildcard,
  Match(Vec<PrincipalTarget>),
  NotMatch(Vec<PrincipalTarget>),
}

#[derive(Debug, Clone)]
enum PatternRule {
  Include(Vec<String>),
  Exclude(Vec<String>),
  None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CondOp {
  Equals,
  NotEquals,
  EqualsIgnoreCase,
  NotEqualsIgnoreCase,
  Like,
  NotLike,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CondKey {
  AwsPrincipalAccount,
  AwsUserId,
  AwsUserName,
  S3Prefix,
}

#[derive(Debug, Clone)]
struct CondEntry {
  op: CondOp,
  key: CondKey,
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
      if items.is_empty() {
        return Err(S3Error::new(
          S3ErrCode::MalformedPolicy,
          format!("{field} array cannot be empty"),
        ));
      }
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

fn parse_principal_target(raw: &str) -> S3Result<PrincipalTarget> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return Err(S3Error::new(
      S3ErrCode::MalformedPolicy,
      "bucket policy Principal entry cannot be empty",
    ));
  }
  if trimmed == "*" {
    return Ok(PrincipalTarget::Wildcard);
  }
  if trimmed.contains(['*', '?']) {
    return Err(S3Error::new(
      S3ErrCode::MalformedPolicy,
      "bucket policy Principal cannot contain wildcards other than '*'",
    ));
  }
  if let Some(rest) = trimmed.strip_prefix("arn:") {
    let Some(iam_rest) = rest.strip_prefix("aws:iam::") else {
      return Err(S3Error::new(
        S3ErrCode::MalformedPolicy,
        "unsupported Principal ARN in bucket policy",
      ));
    };
    let Some((acct, res)) = iam_rest.split_once(':') else {
      return Err(S3Error::new(
        S3ErrCode::MalformedPolicy,
        "malformed IAM Principal ARN in bucket policy",
      ));
    };
    if acct.is_empty() || !acct.bytes().all(|b| b.is_ascii_digit()) {
      return Err(S3Error::new(
        S3ErrCode::MalformedPolicy,
        "invalid account id in Principal ARN",
      ));
    }
    let tenant_id = acct.parse::<u64>().map_err(|_| {
      S3Error::new(
        S3ErrCode::MalformedPolicy,
        "invalid account id in Principal ARN",
      )
    })?;
    if res == "root" {
      return Ok(PrincipalTarget::Root(tenant_id));
    }
    if let Some(user) = res.strip_prefix("user/")
      && !user.is_empty()
    {
      if !user.starts_with('0') && user.bytes().all(|b| b.is_ascii_digit()) {
        let principal_id = user.parse::<u64>().map_err(|_| {
          S3Error::new(
            S3ErrCode::MalformedPolicy,
            "invalid principal id in Principal ARN",
          )
        })?;
        return Ok(PrincipalTarget::UserIdArn {
          tenant_id,
          principal_id,
        });
      }
      return Ok(PrincipalTarget::UserNameArn {
        tenant_id,
        user_name: user.to_owned(),
      });
    }
    return Err(S3Error::new(
      S3ErrCode::MalformedPolicy,
      "unsupported IAM Principal ARN resource",
    ));
  }
  if trimmed.bytes().all(|b| b.is_ascii_digit()) {
    let tid = trimmed.parse::<u64>().map_err(|_| {
      S3Error::new(
        S3ErrCode::MalformedPolicy,
        "invalid account id in bucket policy Principal",
      )
    })?;
    return Ok(PrincipalTarget::TenantAccount(tid));
  }
  if let Some(tid_str) = trimmed.strip_prefix("tenant-")
    && !tid_str.is_empty()
    && tid_str.bytes().all(|b| b.is_ascii_digit())
  {
    let tid = tid_str.parse::<u64>().map_err(|_| {
      S3Error::new(
        S3ErrCode::MalformedPolicy,
        "invalid tenant account id in bucket policy Principal",
      )
    })?;
    return Ok(PrincipalTarget::TenantAccount(tid));
  }
  Err(S3Error::new(
    S3ErrCode::MalformedPolicy,
    "invalid AWS Principal identifier",
  ))
}

fn parse_principal_rule(val: &JsonVal, negated: bool) -> S3Result<(PrincipalRule, bool, bool)> {
  let mut targets = Vec::new();

  match val {
    JsonVal::Str(s) => targets.push(parse_principal_target(s)?),
    JsonVal::Arr(items) => {
      if items.is_empty() {
        return Err(S3Error::new(
          S3ErrCode::MalformedPolicy,
          "bucket policy Principal array cannot be empty",
        ));
      }
      targets.reserve(items.len());
      for item in items {
        let JsonVal::Str(s) = item else {
          return Err(S3Error::new(
            S3ErrCode::MalformedPolicy,
            "bucket policy Principal array must contain strings",
          ));
        };
        targets.push(parse_principal_target(s)?);
      }
    }
    JsonVal::Obj(fields) => {
      if fields.is_empty() {
        return Err(S3Error::new(
          S3ErrCode::MalformedPolicy,
          "bucket policy Principal object cannot be empty",
        ));
      }
      for (k, v) in fields {
        if k != "AWS" {
          return Err(S3Error::new(
            S3ErrCode::MalformedPolicy,
            "unsupported Principal type in bucket policy",
          ));
        }
        let list = parse_str_list(v, "Principal")?;
        for pat in list {
          targets.push(parse_principal_target(&pat)?);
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

  if targets.is_empty() {
    return Err(S3Error::new(
      S3ErrCode::MalformedPolicy,
      "bucket policy Principal cannot be empty",
    ));
  }

  let has_wildcard = targets
    .iter()
    .any(|t| matches!(t, PrincipalTarget::Wildcard));
  let needs_name = targets.iter().any(PrincipalTarget::needs_name);

  if negated {
    Ok((PrincipalRule::NotMatch(targets), true, needs_name))
  } else if has_wildcard {
    Ok((PrincipalRule::Wildcard, true, false))
  } else {
    Ok((PrincipalRule::Match(targets), false, needs_name))
  }
}

fn parse_cond_key(raw: &str) -> S3Result<CondKey> {
  if raw.eq_ignore_ascii_case("aws:principalaccount") {
    Ok(CondKey::AwsPrincipalAccount)
  } else if raw.eq_ignore_ascii_case("aws:userid") {
    Ok(CondKey::AwsUserId)
  } else if raw.eq_ignore_ascii_case("aws:username") {
    Ok(CondKey::AwsUserName)
  } else if raw.eq_ignore_ascii_case("s3:prefix") {
    Ok(CondKey::S3Prefix)
  } else {
    Err(S3Error::new(
      S3ErrCode::MalformedPolicy,
      "unsupported bucket policy Condition key",
    ))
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
      "StringEquals" => CondOp::Equals,
      "StringNotEquals" => CondOp::NotEquals,
      "StringEqualsIgnoreCase" => CondOp::EqualsIgnoreCase,
      "StringNotEqualsIgnoreCase" => CondOp::NotEqualsIgnoreCase,
      "StringLike" => CondOp::Like,
      "StringNotLike" => CondOp::NotLike,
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
      let key = parse_cond_key(cond_key)?;
      let values = parse_cond_scalars(cond_val)?;
      out.push(CondEntry { op, key, values });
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

  let needs_cond_name = conditions.iter().any(|c| c.key == CondKey::AwsUserName);
  Ok((
    CompiledStatement {
      effect,
      is_public_principal,
      principal,
      action,
      resource: match resource {
        Some(r) => r,
        None => PatternRule::None,
      },
      conditions,
    },
    needs_name || needs_cond_name,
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

fn wildcard_match_ascii(p: &[u8], t: &[u8], ignore_ascii_case: bool) -> bool {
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

/// Matches `text` against an S3 glob `pattern` (`*` matches 0+ chars, `?` matches 1 Unicode char).
pub(crate) fn wildcard_match(pattern: &str, text: &str, ignore_ascii_case: bool) -> bool {
  if pattern.is_ascii() && text.is_ascii() {
    return wildcard_match_ascii(pattern.as_bytes(), text.as_bytes(), ignore_ascii_case);
  }
  let mut pi = 0usize;
  let mut ti = 0usize;
  let mut star_p: Option<usize> = None;
  let mut star_t = 0usize;

  while ti < text.len() {
    if let Some(pc) = pattern[pi..].chars().next() {
      if pc == '*' {
        star_p = Some(pi);
        pi += 1;
        star_t = ti;
        continue;
      }
      if let Some(tc) = text[ti..].chars().next() {
        let matched = pc == '?'
          || if ignore_ascii_case {
            pc.eq_ignore_ascii_case(&tc)
          } else {
            pc == tc
          };
        if matched {
          pi += pc.len_utf8();
          ti += tc.len_utf8();
          continue;
        }
      }
    }
    if let Some(sp) = star_p {
      pi = sp + 1;
      let Some(sc) = text[star_t..].chars().next() else {
        return false;
      };
      star_t += sc.len_utf8();
      ti = star_t;
    } else {
      return false;
    }
  }
  while pattern[pi..].starts_with('*') {
    pi += 1;
  }
  pi == pattern.len()
}

fn eval_principal(rule: &PrincipalRule, req: &PolicyEvalReq<'_>) -> bool {
  match rule {
    PrincipalRule::Wildcard => true,
    PrincipalRule::Match(targets) => targets.iter().any(|target| target.matches(req)),
    PrincipalRule::NotMatch(targets) => !targets.iter().any(|target| target.matches(req)),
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
    let ctx_val: Option<&str> = match entry.key {
      CondKey::AwsPrincipalAccount => {
        ctx_owned = req.tenant_id.to_string();
        Some(ctx_owned.as_str())
      }
      CondKey::AwsUserId => {
        ctx_owned = req.principal_id.to_string();
        Some(ctx_owned.as_str())
      }
      CondKey::AwsUserName => req.principal_name,
      CondKey::S3Prefix => req.prefix,
    };
    let Some(actual) = ctx_val else {
      return false;
    };
    let ok = match entry.op {
      CondOp::Equals => entry.values.iter().any(|v| actual == v),
      CondOp::NotEquals => entry.values.iter().all(|v| actual != v),
      CondOp::EqualsIgnoreCase => entry.values.iter().any(|v| actual.eq_ignore_ascii_case(v)),
      CondOp::NotEqualsIgnoreCase => entry.values.iter().all(|v| !actual.eq_ignore_ascii_case(v)),
      CondOp::Like => entry
        .values
        .iter()
        .any(|v| wildcard_match(v, actual, false)),
      CondOp::NotLike => entry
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
