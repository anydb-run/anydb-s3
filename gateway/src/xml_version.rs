//! XML serialization and parsing for object versions, attributes, copy-part, and notifications.

use core::{fmt::Write as _, str::from_utf8};

use anydb_obj_s3::{BucketNotificationConfig, BucketNotificationRule};
use itoa::Buffer;

use crate::{
  auth::uri_encode,
  error::{S3ErrCode, S3Error, S3Result},
  xml::{S3_XMLNS, escape_xml, first_tag_text, format_iso8601_ms, iter_tag_blocks, unescape_xml},
};

fn opt_url_esc(raw: &str, url_encode: bool) -> String {
  if url_encode {
    escape_xml(&uri_encode(raw, false))
  } else {
    escape_xml(raw)
  }
}

/// Renders `<LocationConstraint/>` XML (`GET /{bucket}?location`).
#[must_use]
pub fn render_location_constraint() -> String {
  format!(
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
     <LocationConstraint xmlns=\"{S3_XMLNS}\"/>"
  )
}

/// Renders `<CopyPartResult>` XML (`UploadPartCopy`).
#[must_use]
pub fn render_copy_part_result(updated_ms: u64, etag: &str) -> String {
  format!(
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
     <CopyPartResult xmlns=\"{S3_XMLNS}\"><LastModified>{}</LastModified><ETag>&quot;{}&quot;</ETag></CopyPartResult>",
    format_iso8601_ms(updated_ms),
    escape_xml(etag),
  )
}

/// Entry inside `<ListVersionsResult>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionXmlEntry {
  /// Object key.
  pub key: String,
  /// Version id (`"null"` or `"v..."`).
  pub version_id: String,
  /// Whether this is the latest version for `key`.
  pub is_latest: bool,
  /// Last modified timestamp in epoch ms.
  pub updated_ms: u64,
  /// ETag without surrounding quotes (empty for delete marker).
  pub etag: String,
  /// Size in bytes (`0` for delete marker).
  pub size_byte: u64,
  /// Whether this entry is a delete marker.
  pub is_delete_marker: bool,
}

/// Inputs for rendering `ListObjectVersions` XML.
pub struct ListVersionsXml<'a> {
  /// Bucket name.
  pub bucket: &'a str,
  /// Prefix filter.
  pub prefix: &'a str,
  /// Optional delimiter.
  pub delimiter: Option<&'a str>,
  /// Key marker.
  pub key_marker: Option<&'a str>,
  /// Version id marker.
  pub version_id_marker: Option<&'a str>,
  /// Next key marker when truncated.
  pub next_key_marker: Option<&'a str>,
  /// Next version id marker when truncated.
  pub next_version_id_marker: Option<&'a str>,
  /// Max keys.
  pub max_keys: usize,
  /// Whether truncated.
  pub is_truncated: bool,
  /// URL-encode keys/prefixes.
  pub url_encode: bool,
  /// Version and delete-marker entries.
  pub item_li: &'a [VersionXmlEntry],
  /// Folded common prefixes.
  pub common_prefix_li: &'a [String],
}

/// Renders `<ListVersionsResult>` XML (`GET /{bucket}?versions`).
#[must_use]
pub fn render_list_object_versions(spec: &ListVersionsXml<'_>) -> String {
  let mut out = String::with_capacity(512 + spec.item_li.len() * 192);
  let mut ibuf = Buffer::new();
  let _ = write!(
    out,
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListVersionsResult xmlns=\"{S3_XMLNS}\"><Name>{}</Name><Prefix>{}</Prefix><KeyMarker>{}</KeyMarker><VersionIdMarker>{}</VersionIdMarker><MaxKeys>{}</MaxKeys>",
    escape_xml(spec.bucket),
    opt_url_esc(spec.prefix, spec.url_encode),
    opt_url_esc(spec.key_marker.unwrap_or(""), spec.url_encode),
    escape_xml(spec.version_id_marker.unwrap_or("")),
    ibuf.format(spec.max_keys),
  );
  if spec.url_encode {
    out.push_str("<EncodingType>url</EncodingType>");
  }
  if let Some(delim) = spec.delimiter {
    let _ = write!(
      out,
      "<Delimiter>{}</Delimiter>",
      opt_url_esc(delim, spec.url_encode)
    );
  }
  let _ = write!(
    out,
    "<IsTruncated>{}</IsTruncated>",
    if spec.is_truncated { "true" } else { "false" },
  );
  if spec.is_truncated {
    if let Some(nkm) = spec.next_key_marker {
      let _ = write!(
        out,
        "<NextKeyMarker>{}</NextKeyMarker>",
        opt_url_esc(nkm, spec.url_encode)
      );
    }
    if let Some(nvm) = spec.next_version_id_marker {
      let _ = write!(
        out,
        "<NextVersionIdMarker>{}</NextVersionIdMarker>",
        escape_xml(nvm)
      );
    }
  }
  for item in spec.item_li {
    if item.is_delete_marker {
      let _ = write!(
        out,
        "<DeleteMarker><Key>{}</Key><VersionId>{}</VersionId><IsLatest>{}</IsLatest><LastModified>{}</LastModified></DeleteMarker>",
        opt_url_esc(&item.key, spec.url_encode),
        escape_xml(&item.version_id),
        item.is_latest,
        format_iso8601_ms(item.updated_ms),
      );
    } else {
      let _ = write!(
        out,
        "<Version><Key>{}</Key><VersionId>{}</VersionId><IsLatest>{}</IsLatest><LastModified>{}</LastModified><ETag>&quot;{}&quot;</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass></Version>",
        opt_url_esc(&item.key, spec.url_encode),
        escape_xml(&item.version_id),
        item.is_latest,
        format_iso8601_ms(item.updated_ms),
        escape_xml(&item.etag),
        ibuf.format(item.size_byte),
      );
    }
  }
  for cp in spec.common_prefix_li {
    let _ = write!(
      out,
      "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
      opt_url_esc(cp, spec.url_encode)
    );
  }
  out.push_str("</ListVersionsResult>");
  out
}

/// Renders `<GetObjectAttributesOutput>` XML (`GET /{bucket}/{key}?attributes`).
#[must_use]
pub fn render_object_attributes(
  etag: &str,
  size_byte: u64,
  checksum_tag_val: Option<(&str, &str)>,
  parts_count: u32,
) -> String {
  let mut ibuf = Buffer::new();
  let mut out = String::with_capacity(256);
  let _ = write!(
    out,
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<GetObjectAttributesOutput xmlns=\"{S3_XMLNS}\"><ETag>{}</ETag><StorageClass>STANDARD</StorageClass><ObjectSize>{}</ObjectSize>",
    escape_xml(etag),
    ibuf.format(size_byte),
  );
  if let Some((tag_name, val)) = checksum_tag_val {
    let _ = write!(
      out,
      "<Checksum><{tag_name}>{}</{tag_name}></Checksum>",
      escape_xml(val)
    );
  }
  if parts_count > 0 {
    let _ = write!(
      out,
      "<ObjectParts><TotalPartsCount>{}</TotalPartsCount></ObjectParts>",
      ibuf.format(parts_count)
    );
  }
  out.push_str("</GetObjectAttributesOutput>");
  out
}

/// Renders `NotificationConfiguration` XML (`GET /{bucket}?notification`).
#[must_use]
pub fn render_notification_config(rule_li: &[BucketNotificationRule]) -> String {
  let mut out = String::with_capacity(128 + rule_li.len() * 192);
  out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
  let _ = write!(out, "<NotificationConfiguration xmlns=\"{S3_XMLNS}\">");
  for rule in rule_li {
    let _ = write!(
      out,
      "<CloudFunctionConfiguration><Id>{}</Id><CloudFunction>{}</CloudFunction>",
      escape_xml(&rule.id),
      escape_xml(&rule.target_fn_path),
    );
    if !rule.prefix.is_empty() {
      let _ = write!(
        out,
        "<Filter><S3Key><FilterRule><Name>prefix</Name><Value>{}</Value></FilterRule></S3Key></Filter>",
        escape_xml(&rule.prefix),
      );
    }
    for ev in &rule.event_li {
      let _ = write!(out, "<Event>{}</Event>", escape_xml(ev));
    }
    out.push_str("</CloudFunctionConfiguration>");
  }
  out.push_str("</NotificationConfiguration>");
  out
}

/// Parses `<NotificationConfiguration>` XML into [`BucketNotificationConfig`].
pub fn parse_notification_xml(bucket: &str, raw: &[u8]) -> S3Result<BucketNotificationConfig> {
  let text = from_utf8(raw)
    .map_err(|_| S3Error::new(S3ErrCode::MalformedXml, "XML payload must be UTF-8"))?;
  if !text.contains("<NotificationConfiguration") {
    return Err(S3Error::new(
      S3ErrCode::MalformedXml,
      "missing <NotificationConfiguration> root",
    ));
  }
  let mut rule_li = Vec::new();
  for (cfg_tag, target_tag) in [
    ("CloudFunctionConfiguration", "CloudFunction"),
    ("QueueConfiguration", "Queue"),
    ("TopicConfiguration", "Topic"),
  ] {
    for block in iter_tag_blocks(text, cfg_tag)? {
      let id =
        first_tag_text(block, "Id")?.unwrap_or_else(|| format!("rule-{}", rule_li.len() + 1));
      let Some(raw_target) = first_tag_text(block, target_tag)? else {
        return Err(S3Error::new(
          S3ErrCode::MalformedXml,
          "missing notification target element",
        ));
      };
      let target_fn_path = raw_target
        .strip_prefix("arn:anydb:worker:")
        .unwrap_or(&raw_target)
        .to_owned();
      let mut prefix = String::new();
      for rule_block in iter_tag_blocks(block, "FilterRule")? {
        if let Some(name) = first_tag_text(rule_block, "Name")?
          && name.eq_ignore_ascii_case("prefix")
        {
          prefix = first_tag_text(rule_block, "Value")?.unwrap_or_default();
        }
      }
      let event_li: Vec<String> = iter_tag_blocks(block, "Event")?
        .into_iter()
        .map(|s| unescape_xml(s.trim()))
        .collect();
      if event_li.is_empty() {
        return Err(S3Error::new(
          S3ErrCode::MalformedXml,
          "notification rule requires at least one <Event>",
        ));
      }
      rule_li.push(BucketNotificationRule {
        id,
        prefix,
        event_li,
        target_fn_path,
        max_attempts: 3,
        base_backoff_ms: 100,
        max_depth: 4,
      });
    }
  }
  let cfg = BucketNotificationConfig {
    bucket: bucket.to_owned(),
    rule_li,
  };
  cfg.validate()?;
  Ok(cfg)
}

/// Renders `<BucketUsageResult>` XML (`GET /{bucket}?usage`).
#[must_use]
pub fn render_bucket_usage_xml(
  bucket: &str,
  incarnation: u64,
  logical_bytes: u64,
  object_count: u64,
  pending_delta_bytes: i64,
  pending_delta_objects: i64,
) -> String {
  let mut b1 = Buffer::new();
  let mut b2 = Buffer::new();
  let mut b3 = Buffer::new();
  let mut b4 = Buffer::new();
  let mut b5 = Buffer::new();
  format!(
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
     <BucketUsageResult xmlns=\"{S3_XMLNS}\"><Bucket>{}</Bucket><Incarnation>{}</Incarnation><LogicalBytes>{}</LogicalBytes><ObjectCount>{}</ObjectCount><PendingDeltaBytes>{}</PendingDeltaBytes><PendingDeltaObjects>{}</PendingDeltaObjects></BucketUsageResult>",
    escape_xml(bucket),
    b1.format(incarnation),
    b2.format(logical_bytes),
    b3.format(object_count),
    b4.format(pending_delta_bytes),
    b5.format(pending_delta_objects),
  )
}
