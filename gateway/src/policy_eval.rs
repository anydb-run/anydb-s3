//! S3 bucket policy adapter backed by `iam_policy`.

use iam_policy::{Decision, EvalContext, PolicyErr, PolicyLimits, compile, evaluate};

use crate::{
  bucket_cfg::PublicAccessBlockConfig,
  error::{S3ErrCode, S3Error, S3Result},
};

/// Evaluation inputs for a single S3 authorization check.
pub(crate) struct PolicyEvalReq<'a> {
  pub(crate) tenant_id: u64,
  pub(crate) principal_id: u64,
  pub(crate) principal_name: Option<&'a str>,
  pub(crate) action: &'a str,
  pub(crate) bucket: &'a str,
  pub(crate) key: Option<&'a str>,
  pub(crate) prefix: Option<&'a str>,
}

/// Outcome of evaluating a bucket policy against a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PolicyDecision {
  ExplicitDeny,
  ExplicitAllow,
  Default,
}

/// Compiled bucket policy document backed by `iam_policy::CompiledPolicy`.
pub(crate) struct CompiledPolicy {
  inner: iam_policy::CompiledPolicy,
  pub(crate) is_public: bool,
  pub(crate) needs_principal_name: bool,
}

struct S3EvalCtx<'a> {
  candidates: &'a [&'a str],
  acct: &'a str,
  uid: &'a str,
  uname: Option<&'a str>,
  prefix: Option<&'a str>,
}

impl EvalContext for S3EvalCtx<'_> {
  fn principal_candidates(&self) -> &[&str] {
    self.candidates
  }

  fn condition_value(&self, key: &str) -> Option<&str> {
    match key {
      "aws:principalaccount" => Some(self.acct),
      "aws:userid" => Some(self.uid),
      "aws:username" => self.uname,
      "s3:prefix" => self.prefix,
      _ => None,
    }
  }
}

fn map_policy_err(err: PolicyErr) -> S3Error {
  S3Error::new(S3ErrCode::MalformedPolicy, err.to_string())
}

fn is_canonical_u64(raw: &str) -> bool {
  let bytes = raw.as_bytes();
  if bytes.is_empty() || bytes[0] == b'0' {
    return false;
  }
  raw.parse::<u64>().is_ok()
}

/// Compiles and validates a bucket policy JSON document via `iam_policy`.
pub(crate) fn compile_bucket_policy(text: &str) -> S3Result<CompiledPolicy> {
  let inner = compile(text, PolicyLimits::default()).map_err(map_policy_err)?;
  let mut uses_username = false;
  inner
    .validate_condition_keys(|key| {
      if key == "aws:username" {
        uses_username = true;
      }
      matches!(
        key,
        "aws:principalaccount" | "aws:userid" | "aws:username" | "s3:prefix"
      )
    })
    .map_err(map_policy_err)?;
  let is_public = inner.is_public();
  let needs_principal_name = inner.needs_principal_detail() || uses_username;
  Ok(CompiledPolicy {
    inner,
    is_public,
    needs_principal_name,
  })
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

  let root_arn = format!("arn:aws:iam::{}:root", req.tenant_id);
  let tid_bare = req.tenant_id.to_string();
  let tid_prefixed = format!("tenant-{}", req.tenant_id);
  let uid_arn = format!("arn:aws:iam::{}:user/{}", req.tenant_id, req.principal_id);
  let uid_str = req.principal_id.to_string();
  // Keep canonical numeric user IDs separate from principal names (AR111_03).
  let uname_arn = req
    .principal_name
    .filter(|name| !is_canonical_u64(name))
    .map(|name| format!("arn:aws:iam::{}:user/{name}", req.tenant_id));

  let mut candidate_buf = [
    root_arn.as_str(),
    tid_bare.as_str(),
    tid_prefixed.as_str(),
    uid_arn.as_str(),
    "",
  ];
  let candidate_len = if let Some(ref ua) = uname_arn {
    candidate_buf[4] = ua.as_str();
    5
  } else {
    4
  };

  let ctx = S3EvalCtx {
    candidates: &candidate_buf[..candidate_len],
    acct: tid_bare.as_str(),
    uid: uid_str.as_str(),
    uname: req.principal_name,
    prefix: req.prefix,
  };

  let restrict_public = pab.is_some_and(|cfg| cfg.restrict_public_buckets);
  match evaluate(
    &policy.inner,
    req.action,
    &target_arn,
    restrict_public,
    &ctx,
  ) {
    Decision::ExplicitDeny => PolicyDecision::ExplicitDeny,
    Decision::ExplicitAllow => PolicyDecision::ExplicitAllow,
    Decision::Default => PolicyDecision::Default,
  }
}
