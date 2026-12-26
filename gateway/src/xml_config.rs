//! XML serialization and parsing for bucket configs, object lock, tagging, and versions.

use core::{fmt::Write as _, str::from_utf8};

use itoa::Buffer;

use crate::{
  auth::percent_decode,
  bucket_cfg::{
    BucketEncryptionConfig, BucketVersioningState, CorsConfig, CorsRule, LifecycleConfig,
    LifecycleRule, ObjectLockConfig, PublicAccessBlockConfig, cors_method_bit, cors_methods_slice,
  },
  bucket_cors::is_valid_cors_origin_pattern,
  checksum::parse_http_or_iso_secs,
  error::{S3ErrCode, S3Error, S3Result},
  meta::{RETENTION_COMPLIANCE, RETENTION_GOVERNANCE, RETENTION_NONE, SseAlg},
  xml::{S3_XMLNS, escape_xml, first_tag_text, format_iso8601_ms, iter_tag_blocks, unescape_xml},
};

/// Parses `<CORSConfiguration>` XML.
pub fn parse_cors_xml(raw: &[u8]) -> S3Result<CorsConfig> {
  let text =
    from_utf8(raw).map_err(|_| S3Error::new(S3ErrCode::MalformedXml, "CORS XML must be UTF-8"))?;
  if !text.contains("<CORSConfiguration") {
    return Err(S3Error::new(
      S3ErrCode::MalformedXml,
      "missing <CORSConfiguration>",
    ));
  }
  let blocks = iter_tag_blocks(text, "CORSRule")?;
  if blocks.is_empty() || blocks.len() > 100 {
    return Err(S3Error::new(
      S3ErrCode::MalformedXml,
      "CORS requires 1..=100 CORSRule entries",
    ));
  }
  let mut rules = Vec::with_capacity(blocks.len());
  for block in blocks {
    let id = first_tag_text(block, "ID")?.unwrap_or_default();
    let allowed_origins: Vec<String> = iter_tag_blocks(block, "AllowedOrigin")?
      .into_iter()
      .map(|s| unescape_xml(s.trim()))
      .filter(|s| !s.is_empty())
      .collect();
    let raw_methods = iter_tag_blocks(block, "AllowedMethod")?;
    if allowed_origins.is_empty() || raw_methods.is_empty() {
      return Err(S3Error::new(
        S3ErrCode::MalformedXml,
        "CORSRule requires AllowedOrigin and AllowedMethod",
      ));
    }
    for o in &allowed_origins {
      if !is_valid_cors_origin_pattern(o) {
        return Err(S3Error::new(
          S3ErrCode::MalformedXml,
          "invalid CORS AllowedOrigin pattern",
        ));
      }
    }
    let mut allowed_methods = 0u8;
    for m in raw_methods {
      let method_name = unescape_xml(m.trim());
      let Some(bit) = cors_method_bit(method_name.as_str()) else {
        return Err(S3Error::new(
          S3ErrCode::InvalidRequest,
          "unsupported CORS AllowedMethod",
        ));
      };
      allowed_methods |= bit;
    }
    let allowed_headers: Vec<String> = iter_tag_blocks(block, "AllowedHeader")?
      .into_iter()
      .map(|s| unescape_xml(s.trim()))
      .filter(|s| !s.is_empty())
      .collect();
    for h in &allowed_headers {
      if h.bytes().filter(|&b| b == b'*').count() > 1 {
        return Err(S3Error::new(
          S3ErrCode::MalformedXml,
          "CORS AllowedHeader supports at most one '*' wildcard",
        ));
      }
    }
    let expose_headers = iter_tag_blocks(block, "ExposeHeader")?
      .into_iter()
      .map(|s| unescape_xml(s.trim()))
      .filter(|s| !s.is_empty())
      .collect();
    let max_age_seconds = match first_tag_text(block, "MaxAgeSeconds")? {
      Some(s) if !s.is_empty() => Some(
        s.parse::<u32>()
          .map_err(|_| S3Error::new(S3ErrCode::MalformedXml, "invalid MaxAgeSeconds"))?,
      ),
      _ => None,
    };
    rules.push(CorsRule {
      id,
      allowed_origins,
      allowed_methods,
      allowed_headers,
      expose_headers,
      max_age_seconds,
    });
  }
  Ok(CorsConfig { rules })
}

/// Renders `<CORSConfiguration>` XML.
#[must_use]
pub fn render_cors_xml(cfg: &CorsConfig) -> String {
  let mut out = String::with_capacity(256);
  let mut ibuf = Buffer::new();
  let _ = write!(
    out,
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<CORSConfiguration xmlns=\"{S3_XMLNS}\">"
  );
  for r in &cfg.rules {
    out.push_str("<CORSRule>");
    if !r.id.is_empty() {
      let _ = write!(out, "<ID>{}</ID>", escape_xml(&r.id));
    }
    for o in &r.allowed_origins {
      let _ = write!(out, "<AllowedOrigin>{}</AllowedOrigin>", escape_xml(o));
    }
    for m in cors_methods_slice(r.allowed_methods) {
      let _ = write!(out, "<AllowedMethod>{m}</AllowedMethod>");
    }
    for h in &r.allowed_headers {
      let _ = write!(out, "<AllowedHeader>{}</AllowedHeader>", escape_xml(h));
    }
    for e in &r.expose_headers {
      let _ = write!(out, "<ExposeHeader>{}</ExposeHeader>", escape_xml(e));
    }
    if let Some(age) = r.max_age_seconds {
      let _ = write!(out, "<MaxAgeSeconds>{}</MaxAgeSeconds>", ibuf.format(age));
    }
    out.push_str("</CORSRule>");
  }
  out.push_str("</CORSConfiguration>");
  out
}

/// Validates and parses `<Tagging>` XML (used for both bucket and object tags).
pub fn parse_tagging_xml(raw: &[u8]) -> S3Result<Vec<(String, String)>> {
  let text = from_utf8(raw)
    .map_err(|_| S3Error::new(S3ErrCode::MalformedXml, "Tagging XML must be UTF-8"))?;
  if !text.contains("<Tagging") {
    return Err(S3Error::new(
      S3ErrCode::MalformedXml,
      "missing <Tagging> root",
    ));
  }
  let blocks = iter_tag_blocks(text, "Tag")?;
  if blocks.len() > 50 {
    return Err(S3Error::new(
      S3ErrCode::InvalidTag,
      "too many tags (max 50)",
    ));
  }
  let mut tags = Vec::with_capacity(blocks.len());
  for block in blocks {
    let Some(k) = first_tag_text(block, "Key")? else {
      return Err(S3Error::new(
        S3ErrCode::MalformedXml,
        "missing <Key> inside <Tag>",
      ));
    };
    let v = first_tag_text(block, "Value")?.unwrap_or_default();
    validate_tag_kv(&k, &v, &tags)?;
    tags.push((k, v));
  }
  Ok(tags)
}

/// Parses `x-amz-tagging` query-encoded header (`k1=v1&k2=v2`).
pub fn parse_tagging_header(raw: &str) -> S3Result<Vec<(String, String)>> {
  if raw.trim().is_empty() {
    return Ok(Vec::new());
  }
  let mut tags = Vec::new();
  for pair in raw.split('&') {
    if pair.is_empty() {
      continue;
    }
    let (k_raw, v_raw) = pair.split_once('=').unwrap_or((pair, ""));
    let k = percent_decode(k_raw)?;
    let v = percent_decode(v_raw)?;
    validate_tag_kv(&k, &v, &tags)?;
    tags.push((k, v));
  }
  if tags.len() > 10 {
    return Err(S3Error::new(
      S3ErrCode::InvalidTag,
      "object supports at most 10 tags",
    ));
  }
  Ok(tags)
}

fn validate_tag_kv(k: &str, v: &str, existing: &[(String, String)]) -> S3Result<()> {
  if k.is_empty() || k.len() > 128 || v.len() > 256 {
    return Err(S3Error::new(
      S3ErrCode::InvalidTag,
      "tag key must be 1..=128 chars and value <= 256 chars",
    ));
  }
  if existing.iter().any(|(ek, _)| ek == k) {
    return Err(S3Error::new(S3ErrCode::InvalidTag, "duplicate tag key"));
  }
  Ok(())
}

/// Renders `<Tagging>` XML.
#[must_use]
pub fn render_tagging_xml(tags: &[(String, String)]) -> String {
  let mut out = String::with_capacity(128 + tags.len() * 48);
  let _ = write!(
    out,
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Tagging xmlns=\"{S3_XMLNS}\"><TagSet>"
  );
  for (k, v) in tags {
    let _ = write!(
      out,
      "<Tag><Key>{}</Key><Value>{}</Value></Tag>",
      escape_xml(k),
      escape_xml(v),
    );
  }
  out.push_str("</TagSet></Tagging>");
  out
}

/// Parses `<PublicAccessBlockConfiguration>` XML.
pub fn parse_public_access_block_xml(raw: &[u8]) -> S3Result<PublicAccessBlockConfig> {
  let text = from_utf8(raw).map_err(|_| {
    S3Error::new(
      S3ErrCode::MalformedXml,
      "PublicAccessBlock XML must be UTF-8",
    )
  })?;
  if !text.contains("<PublicAccessBlockConfiguration") {
    return Err(S3Error::new(
      S3ErrCode::MalformedXml,
      "missing <PublicAccessBlockConfiguration>",
    ));
  }
  let parse_bool = |tag: &str| -> S3Result<bool> {
    match first_tag_text(text, tag)? {
      Some(v) if v.eq_ignore_ascii_case("true") => Ok(true),
      Some(v) if v.eq_ignore_ascii_case("false") => Ok(false),
      None => Ok(false),
      _ => Err(S3Error::new(
        S3ErrCode::MalformedXml,
        "invalid boolean in PublicAccessBlock",
      )),
    }
  };
  Ok(PublicAccessBlockConfig {
    block_public_acls: parse_bool("BlockPublicAcls")?,
    ignore_public_acls: parse_bool("IgnorePublicAcls")?,
    block_public_policy: parse_bool("BlockPublicPolicy")?,
    restrict_public_buckets: parse_bool("RestrictPublicBuckets")?,
  })
}

/// Renders `<PublicAccessBlockConfiguration>` XML.
#[must_use]
pub fn render_public_access_block_xml(cfg: &PublicAccessBlockConfig) -> String {
  format!(
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
     <PublicAccessBlockConfiguration xmlns=\"{S3_XMLNS}\"><BlockPublicAcls>{}</BlockPublicAcls><IgnorePublicAcls>{}</IgnorePublicAcls><BlockPublicPolicy>{}</BlockPublicPolicy><RestrictPublicBuckets>{}</RestrictPublicBuckets></PublicAccessBlockConfiguration>",
    cfg.block_public_acls,
    cfg.ignore_public_acls,
    cfg.block_public_policy,
    cfg.restrict_public_buckets,
  )
}

/// Renders `<PolicyStatus>` XML.
#[must_use]
pub fn render_policy_status_xml(is_public: bool) -> String {
  format!(
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
     <PolicyStatus xmlns=\"{S3_XMLNS}\"><IsPublic>{is_public}</IsPublic></PolicyStatus>"
  )
}

/// Parses `<VersioningConfiguration>` XML.
pub fn parse_versioning_xml(raw: &[u8]) -> S3Result<BucketVersioningState> {
  let text = from_utf8(raw)
    .map_err(|_| S3Error::new(S3ErrCode::MalformedXml, "Versioning XML must be UTF-8"))?;
  if !text.contains("<VersioningConfiguration") {
    return Err(S3Error::new(
      S3ErrCode::MalformedXml,
      "missing <VersioningConfiguration>",
    ));
  }
  match first_tag_text(text, "Status")?.as_deref() {
    Some("Enabled") => Ok(BucketVersioningState::Enabled),
    Some("Suspended") => Ok(BucketVersioningState::Suspended),
    _ => Err(S3Error::new(
      S3ErrCode::MalformedXml,
      "Versioning Status must be Enabled or Suspended",
    )),
  }
}

/// Renders `<VersioningConfiguration>` XML.
#[must_use]
pub fn render_versioning_xml(state: BucketVersioningState) -> String {
  let status_xml = match state {
    BucketVersioningState::Unversioned => "",
    BucketVersioningState::Enabled => "<Status>Enabled</Status>",
    BucketVersioningState::Suspended => "<Status>Suspended</Status>",
  };
  format!(
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
     <VersioningConfiguration xmlns=\"{S3_XMLNS}\">{status_xml}</VersioningConfiguration>"
  )
}

/// Parses and validates `<LifecycleConfiguration>` XML.
pub fn parse_lifecycle_xml(raw: &[u8]) -> S3Result<LifecycleConfig> {
  let text = from_utf8(raw)
    .map_err(|_| S3Error::new(S3ErrCode::MalformedXml, "Lifecycle XML must be UTF-8"))?;
  if !text.contains("<LifecycleConfiguration") {
    return Err(S3Error::new(
      S3ErrCode::MalformedXml,
      "missing <LifecycleConfiguration>",
    ));
  }
  let blocks = iter_tag_blocks(text, "Rule")?;
  if blocks.is_empty() || blocks.len() > 1_000 {
    return Err(S3Error::new(
      S3ErrCode::MalformedXml,
      "Lifecycle requires 1..=1000 Rules",
    ));
  }
  let mut rules = Vec::with_capacity(blocks.len());
  for (idx, block) in blocks.into_iter().enumerate() {
    let id = first_tag_text(block, "ID")?.unwrap_or_else(|| format!("rule-{}", idx + 1));
    if id.len() > 255 {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "Lifecycle rule ID > 255 chars",
      ));
    }
    if rules.iter().any(|r: &LifecycleRule| r.id == id) {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "duplicate Lifecycle rule ID",
      ));
    }
    let enabled = match first_tag_text(block, "Status")?.as_deref() {
      Some("Enabled") => true,
      Some("Disabled") => false,
      _ => {
        return Err(S3Error::new(
          S3ErrCode::MalformedXml,
          "Lifecycle Status must be Enabled or Disabled",
        ));
      }
    };
    let prefix = if let Some(filter) = iter_tag_blocks(block, "Filter")?.first() {
      first_tag_text(filter, "Prefix")?.unwrap_or_default()
    } else {
      first_tag_text(block, "Prefix")?.unwrap_or_default()
    };
    let mut expiration_days = None;
    let mut expiration_date: Option<u64> = None;
    let mut expired_object_delete_marker = false;
    if let Some(exp) = iter_tag_blocks(block, "Expiration")?.first() {
      if let Some(d_str) = first_tag_text(exp, "Days")? {
        let d = d_str
          .parse::<u32>()
          .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "invalid Expiration Days"))?;
        if d == 0 {
          return Err(S3Error::new(
            S3ErrCode::InvalidArgument,
            "Expiration Days must be >= 1",
          ));
        }
        expiration_days = Some(d);
      }
      if let Some(date_str) = first_tag_text(exp, "Date")? {
        let secs = parse_http_or_iso_secs(&date_str)
          .filter(|&s| s >= 0)
          .ok_or_else(|| {
            S3Error::new(
              S3ErrCode::InvalidArgument,
              "invalid Expiration ISO-8601 Date",
            )
          })?;
        expiration_date = Some((secs as u64).saturating_mul(1_000));
      }
      if let Some(dm_str) = first_tag_text(exp, "ExpiredObjectDeleteMarker")? {
        expired_object_delete_marker = dm_str.eq_ignore_ascii_case("true");
      }
    }
    let noncurrent_days =
      if let Some(nc) = iter_tag_blocks(block, "NoncurrentVersionExpiration")?.first() {
        let d_str = first_tag_text(nc, "NoncurrentDays")?
          .ok_or_else(|| S3Error::new(S3ErrCode::MalformedXml, "missing NoncurrentDays"))?;
        let d = d_str
          .parse::<u32>()
          .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "invalid NoncurrentDays"))?;
        if d == 0 {
          return Err(S3Error::new(
            S3ErrCode::InvalidArgument,
            "NoncurrentDays must be >= 1",
          ));
        }
        Some(d)
      } else {
        None
      };
    let abort_multipart_days =
      if let Some(ab) = iter_tag_blocks(block, "AbortIncompleteMultipartUpload")?.first() {
        let d_str = first_tag_text(ab, "DaysAfterInitiation")?
          .ok_or_else(|| S3Error::new(S3ErrCode::MalformedXml, "missing DaysAfterInitiation"))?;
        let d = d_str
          .parse::<u32>()
          .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "invalid DaysAfterInitiation"))?;
        if d == 0 {
          return Err(S3Error::new(
            S3ErrCode::InvalidArgument,
            "DaysAfterInitiation must be >= 1",
          ));
        }
        Some(d)
      } else {
        None
      };
    rules.push(LifecycleRule {
      id,
      prefix,
      enabled,
      expiration_days,
      expiration_date,
      expired_object_delete_marker,
      noncurrent_days,
      abort_multipart_days,
    });
  }
  Ok(LifecycleConfig { rules })
}

/// Renders `<LifecycleConfiguration>` XML.
#[must_use]
pub fn render_lifecycle_xml(cfg: &LifecycleConfig) -> String {
  let mut out = String::with_capacity(256);
  let mut ibuf = Buffer::new();
  let _ = write!(
    out,
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<LifecycleConfiguration xmlns=\"{S3_XMLNS}\">"
  );
  for r in &cfg.rules {
    let _ = write!(
      out,
      "<Rule><ID>{}</ID><Filter><Prefix>{}</Prefix></Filter><Status>{}</Status>",
      escape_xml(&r.id),
      escape_xml(&r.prefix),
      if r.enabled { "Enabled" } else { "Disabled" },
    );
    if r.expiration_days.is_some() || r.expiration_date.is_some() || r.expired_object_delete_marker
    {
      out.push_str("<Expiration>");
      if let Some(d) = r.expiration_days {
        let _ = write!(out, "<Days>{}</Days>", ibuf.format(d));
      }
      if let Some(ms) = r.expiration_date {
        let _ = write!(out, "<Date>{}</Date>", format_iso8601_ms(ms));
      }
      if r.expired_object_delete_marker {
        out.push_str("<ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker>");
      }
      out.push_str("</Expiration>");
    }
    if let Some(nc) = r.noncurrent_days {
      let _ = write!(
        out,
        "<NoncurrentVersionExpiration><NoncurrentDays>{}</NoncurrentDays></NoncurrentVersionExpiration>",
        ibuf.format(nc),
      );
    }
    if let Some(ab) = r.abort_multipart_days {
      let _ = write!(
        out,
        "<AbortIncompleteMultipartUpload><DaysAfterInitiation>{}</DaysAfterInitiation></AbortIncompleteMultipartUpload>",
        ibuf.format(ab),
      );
    }
    out.push_str("</Rule>");
  }
  out.push_str("</LifecycleConfiguration>");
  out
}

/// Parses `<ServerSideEncryptionConfiguration>` XML.
pub fn parse_encryption_xml(raw: &[u8]) -> S3Result<BucketEncryptionConfig> {
  let text = from_utf8(raw)
    .map_err(|_| S3Error::new(S3ErrCode::MalformedXml, "Encryption XML must be UTF-8"))?;
  if !text.contains("<ServerSideEncryptionConfiguration") {
    return Err(S3Error::new(
      S3ErrCode::MalformedXml,
      "missing <ServerSideEncryptionConfiguration>",
    ));
  }
  let raw_alg = first_tag_text(text, "SSEAlgorithm")?
    .ok_or_else(|| S3Error::new(S3ErrCode::MalformedXml, "missing <SSEAlgorithm>"))?;
  let Some(sse_algorithm) = SseAlg::parse(&raw_alg).filter(|a| !a.is_none()) else {
    return Err(S3Error::new(
      S3ErrCode::MalformedXml,
      "unsupported SSEAlgorithm",
    ));
  };
  let kms_key_id = first_tag_text(text, "KMSMasterKeyID")?.unwrap_or_default();
  if sse_algorithm == SseAlg::Aes256 && !kms_key_id.is_empty() {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "KMSMasterKeyID is invalid with AES256",
    ));
  }
  let bucket_key_enabled =
    first_tag_text(text, "BucketKeyEnabled")?.is_some_and(|v| v.eq_ignore_ascii_case("true"));
  Ok(BucketEncryptionConfig {
    sse_algorithm: sse_algorithm.tag(),
    kms_key_id,
    bucket_key_enabled,
  })
}

/// Renders `<ServerSideEncryptionConfiguration>` XML.
#[must_use]
pub fn render_encryption_xml(cfg: &BucketEncryptionConfig) -> String {
  let mut out = String::with_capacity(256);
  let _ = write!(
    out,
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ServerSideEncryptionConfiguration xmlns=\"{S3_XMLNS}\"><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>{}</SSEAlgorithm>",
    escape_xml(cfg.alg().as_header()),
  );
  if !cfg.kms_key_id.is_empty() {
    let _ = write!(
      out,
      "<KMSMasterKeyID>{}</KMSMasterKeyID>",
      escape_xml(&cfg.kms_key_id)
    );
  }
  let _ = write!(
    out,
    "</ApplyServerSideEncryptionByDefault><BucketKeyEnabled>{}</BucketKeyEnabled></Rule></ServerSideEncryptionConfiguration>",
    cfg.bucket_key_enabled,
  );
  out
}

/// Parses `<ObjectLockConfiguration>` XML.
pub fn parse_object_lock_xml(raw: &[u8]) -> S3Result<ObjectLockConfig> {
  let text = from_utf8(raw)
    .map_err(|_| S3Error::new(S3ErrCode::MalformedXml, "ObjectLock XML must be UTF-8"))?;
  if !text.contains("<ObjectLockConfiguration") {
    return Err(S3Error::new(
      S3ErrCode::MalformedXml,
      "missing <ObjectLockConfiguration>",
    ));
  }
  if first_tag_text(text, "ObjectLockEnabled")?.as_deref() != Some("Enabled") {
    return Err(S3Error::new(
      S3ErrCode::MalformedXml,
      "ObjectLockEnabled must be Enabled",
    ));
  }
  let mut default_mode = RETENTION_NONE;
  let mut default_days = None;
  let mut default_years = None;
  if let Some(def) = iter_tag_blocks(text, "DefaultRetention")?.first() {
    default_mode = match first_tag_text(def, "Mode")?.as_deref() {
      Some("GOVERNANCE") => RETENTION_GOVERNANCE,
      Some("COMPLIANCE") => RETENTION_COMPLIANCE,
      _ => {
        return Err(S3Error::new(
          S3ErrCode::MalformedXml,
          "invalid DefaultRetention Mode",
        ));
      }
    };
    if let Some(d_str) = first_tag_text(def, "Days")? {
      let d = d_str
        .parse::<u32>()
        .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "invalid retention Days"))?;
      if d == 0 {
        return Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          "retention Days must be > 0",
        ));
      }
      default_days = Some(d);
    }
    if let Some(y_str) = first_tag_text(def, "Years")? {
      let y = y_str
        .parse::<u32>()
        .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "invalid retention Years"))?;
      if y == 0 {
        return Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          "retention Years must be > 0",
        ));
      }
      default_years = Some(y);
    }
    if default_days.is_some() == default_years.is_some() {
      return Err(S3Error::new(
        S3ErrCode::MalformedXml,
        "DefaultRetention requires exactly one of Days or Years",
      ));
    }
  }
  Ok(ObjectLockConfig {
    enabled: true,
    default_mode,
    default_days,
    default_years,
  })
}

/// Renders `<ObjectLockConfiguration>` XML.
#[must_use]
pub fn render_object_lock_xml(cfg: &ObjectLockConfig) -> String {
  let mut out = String::with_capacity(256);
  let mut ibuf = Buffer::new();
  let _ = write!(
    out,
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ObjectLockConfiguration xmlns=\"{S3_XMLNS}\"><ObjectLockEnabled>Enabled</ObjectLockEnabled>"
  );
  if cfg.default_mode != RETENTION_NONE {
    let mode = if cfg.default_mode == RETENTION_COMPLIANCE {
      "COMPLIANCE"
    } else {
      "GOVERNANCE"
    };
    let _ = write!(out, "<Rule><DefaultRetention><Mode>{mode}</Mode>");
    if let Some(d) = cfg.default_days {
      let _ = write!(out, "<Days>{}</Days>", ibuf.format(d));
    }
    if let Some(y) = cfg.default_years {
      let _ = write!(out, "<Years>{}</Years>", ibuf.format(y));
    }
    out.push_str("</DefaultRetention></Rule>");
  }
  out.push_str("</ObjectLockConfiguration>");
  out
}

/// Parses `<Retention>` XML into `(mode, retain_until_ms)`.
pub fn parse_retention_xml(raw: &[u8]) -> S3Result<(u8, u64)> {
  let text = from_utf8(raw)
    .map_err(|_| S3Error::new(S3ErrCode::MalformedXml, "Retention XML must be UTF-8"))?;
  if !text.contains("<Retention") {
    return Err(S3Error::new(S3ErrCode::MalformedXml, "missing <Retention>"));
  }
  let mode = match first_tag_text(text, "Mode")?.as_deref() {
    Some("GOVERNANCE") => RETENTION_GOVERNANCE,
    Some("COMPLIANCE") => RETENTION_COMPLIANCE,
    _ => {
      return Err(S3Error::new(
        S3ErrCode::MalformedXml,
        "invalid Retention Mode",
      ));
    }
  };
  let date_str = first_tag_text(text, "RetainUntilDate")?
    .ok_or_else(|| S3Error::new(S3ErrCode::MalformedXml, "missing RetainUntilDate"))?;
  let secs = parse_http_or_iso_secs(&date_str)
    .filter(|&s| s > 0)
    .ok_or_else(|| S3Error::new(S3ErrCode::InvalidArgument, "invalid RetainUntilDate"))?;
  Ok((mode, (secs as u64) * 1_000))
}

/// Renders `<Retention>` XML.
#[must_use]
pub fn render_retention_xml(mode: u8, retain_until_ms: u64) -> String {
  let mode_str = if mode == RETENTION_COMPLIANCE {
    "COMPLIANCE"
  } else {
    "GOVERNANCE"
  };
  format!(
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
     <Retention xmlns=\"{S3_XMLNS}\"><Mode>{mode_str}</Mode><RetainUntilDate>{}</RetainUntilDate></Retention>",
    format_iso8601_ms(retain_until_ms),
  )
}

/// Parses `<LegalHold>` XML.
pub fn parse_legal_hold_xml(raw: &[u8]) -> S3Result<bool> {
  let text = from_utf8(raw)
    .map_err(|_| S3Error::new(S3ErrCode::MalformedXml, "LegalHold XML must be UTF-8"))?;
  if !text.contains("<LegalHold") {
    return Err(S3Error::new(S3ErrCode::MalformedXml, "missing <LegalHold>"));
  }
  match first_tag_text(text, "Status")?.as_deref() {
    Some("ON") => Ok(true),
    Some("OFF") => Ok(false),
    _ => Err(S3Error::new(
      S3ErrCode::MalformedXml,
      "LegalHold Status must be ON or OFF",
    )),
  }
}

/// Renders `<LegalHold>` XML.
#[must_use]
pub fn render_legal_hold_xml(on: bool) -> String {
  format!(
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
     <LegalHold xmlns=\"{S3_XMLNS}\"><Status>{}</Status></LegalHold>",
    if on { "ON" } else { "OFF" },
  )
}

/// Parses `<QuotaConfiguration>` XML into `(max_logical_bytes, max_object_count)`.
pub fn parse_quota_xml(raw: &[u8]) -> S3Result<(u64, u64)> {
  let text =
    from_utf8(raw).map_err(|_| S3Error::new(S3ErrCode::MalformedXml, "Quota XML must be UTF-8"))?;
  if !text.contains("<QuotaConfiguration") {
    return Err(S3Error::new(
      S3ErrCode::MalformedXml,
      "missing <QuotaConfiguration>",
    ));
  }
  let max_bytes = match first_tag_text(text, "MaxLogicalBytes")? {
    Some(s) if !s.is_empty() => s
      .parse::<u64>()
      .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "invalid MaxLogicalBytes"))?,
    _ => 0,
  };
  let max_objs = match first_tag_text(text, "MaxObjectCount")? {
    Some(s) if !s.is_empty() => s
      .parse::<u64>()
      .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "invalid MaxObjectCount"))?,
    _ => 0,
  };
  Ok((max_bytes, max_objs))
}

/// Renders `<QuotaConfiguration>` XML.
#[must_use]
pub fn render_quota_xml(max_logical_bytes: u64, max_object_count: u64, incarnation: u64) -> String {
  let mut b1 = Buffer::new();
  let mut b2 = Buffer::new();
  let mut b3 = Buffer::new();
  format!(
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
     <QuotaConfiguration xmlns=\"{S3_XMLNS}\"><MaxLogicalBytes>{}</MaxLogicalBytes><MaxObjectCount>{}</MaxObjectCount><Incarnation>{}</Incarnation></QuotaConfiguration>",
    b1.format(max_logical_bytes),
    b2.format(max_object_count),
    b3.format(incarnation),
  )
}
