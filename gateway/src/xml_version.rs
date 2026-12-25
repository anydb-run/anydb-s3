//! XML serialization and parsing for object versions, attributes, copy-part, and notifications.

use core::{fmt::Write as _, str::from_utf8};

use anydb_obj_s3::{BucketNotificationConfig, BucketNotificationRule};
use itoa::Buffer;

use crate::{
  error::{S3ErrCode, S3Error, S3Result},
  xml::{
    S3_XMLNS, escape_xml, first_tag_text, fmt_xml_val, format_iso8601_ms, iter_tag_blocks,
    unescape_xml,
  },
};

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
    fmt_xml_val(spec.prefix, spec.url_encode),
    fmt_xml_val(spec.key_marker.unwrap_or(""), spec.url_encode),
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
      fmt_xml_val(delim, spec.url_encode)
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
        fmt_xml_val(nkm, spec.url_encode)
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
        fmt_xml_val(&item.key, spec.url_encode),
        escape_xml(&item.version_id),
        item.is_latest,
        format_iso8601_ms(item.updated_ms),
      );
    } else {
      let _ = write!(
        out,
        "<Version><Key>{}</Key><VersionId>{}</VersionId><IsLatest>{}</IsLatest><LastModified>{}</LastModified><ETag>&quot;{}&quot;</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass></Version>",
        fmt_xml_val(&item.key, spec.url_encode),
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
      fmt_xml_val(cp, spec.url_encode)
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

/// Renders `InitiateMultipartUploadResult` XML.
#[must_use]
pub fn render_create_multipart(bucket: &str, key: &str, upload_id: &str) -> String {
  format!(
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
     <InitiateMultipartUploadResult xmlns=\"{S3_XMLNS}\"><Bucket>{}</Bucket><Key>{}</Key><UploadId>{}</UploadId></InitiateMultipartUploadResult>",
    escape_xml(bucket),
    escape_xml(key),
    escape_xml(upload_id),
  )
}

/// Renders `CompleteMultipartUploadResult` XML.
#[must_use]
pub fn render_complete_multipart(bucket: &str, key: &str, etag: &str) -> String {
  format!(
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
     <CompleteMultipartUploadResult xmlns=\"{S3_XMLNS}\"><Location>/{}/{}</Location><Bucket>{}</Bucket><Key>{}</Key><ETag>&quot;{}&quot;</ETag></CompleteMultipartUploadResult>",
    escape_xml(bucket),
    escape_xml(key),
    escape_xml(bucket),
    escape_xml(key),
    escape_xml(etag),
  )
}

/// Listed part entry for `ListPartsResult`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartXmlEntry {
  /// 1-based part number.
  pub part_number: u32,
  /// Last modified timestamp in epoch ms.
  pub updated_ms: u64,
  /// Formatted ETag without surrounding quotes.
  pub etag: String,
  /// Part payload size in bytes.
  pub size_byte: u64,
}

/// Inputs for rendering `ListPartsResult` XML.
pub struct ListPartsXml<'a> {
  /// Bucket name.
  pub bucket: &'a str,
  /// Object key.
  pub key: &'a str,
  /// Multipart upload id.
  pub upload_id: &'a str,
  /// Requested part number marker.
  pub part_number_marker: u32,
  /// Maximum parts requested.
  pub max_parts: usize,
  /// Whether more parts remain.
  pub is_truncated: bool,
  /// Next part number marker when truncated.
  pub next_marker: Option<u32>,
  /// Uploaded part entries.
  pub part_li: &'a [PartXmlEntry],
}

/// Renders `ListPartsResult` XML.
#[must_use]
pub fn render_list_parts(spec: &ListPartsXml<'_>) -> String {
  let mut out = String::with_capacity(256 + spec.part_li.len() * 128);
  let mut ibuf1 = Buffer::new();
  let mut ibuf2 = Buffer::new();
  let mut ibuf3 = Buffer::new();
  out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
  let _ = write!(
    out,
    "<ListPartsResult xmlns=\"{S3_XMLNS}\"><Bucket>{}</Bucket><Key>{}</Key><UploadId>{}</UploadId><StorageClass>STANDARD</StorageClass><PartNumberMarker>{}</PartNumberMarker><NextPartNumberMarker>{}</NextPartNumberMarker><MaxParts>{}</MaxParts><IsTruncated>{}</IsTruncated>",
    escape_xml(spec.bucket),
    escape_xml(spec.key),
    escape_xml(spec.upload_id),
    ibuf1.format(spec.part_number_marker),
    ibuf2.format(spec.next_marker.unwrap_or(0)),
    ibuf3.format(spec.max_parts),
    if spec.is_truncated { "true" } else { "false" },
  );
  for p in spec.part_li {
    let _ = write!(
      out,
      "<Part><PartNumber>{}</PartNumber><LastModified>{}</LastModified><ETag>&quot;{}&quot;</ETag><Size>{}</Size></Part>",
      ibuf1.format(p.part_number),
      format_iso8601_ms(p.updated_ms),
      escape_xml(&p.etag),
      ibuf2.format(p.size_byte),
    );
  }
  out.push_str("</ListPartsResult>");
  out
}

/// Listed multipart upload entry for `ListMultipartUploadsResult`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadXmlEntry {
  /// Object key.
  pub key: String,
  /// Multipart upload identifier.
  pub upload_id: String,
  /// Creation timestamp in epoch ms.
  pub created_ms: u64,
}

/// Inputs for rendering `ListMultipartUploadsResult` XML.
pub struct ListUploadsXml<'a> {
  /// Bucket name.
  pub bucket: &'a str,
  /// Prefix filter.
  pub prefix: &'a str,
  /// Optional delimiter.
  pub delimiter: Option<&'a str>,
  /// Key marker.
  pub key_marker: Option<&'a str>,
  /// UploadId marker.
  pub upload_id_marker: Option<&'a str>,
  /// Next key marker when truncated.
  pub next_key_marker: Option<&'a str>,
  /// Next uploadId marker when truncated.
  pub next_upload_id_marker: Option<&'a str>,
  /// Maximum uploads requested.
  pub max_uploads: usize,
  /// Whether results are truncated.
  pub is_truncated: bool,
  /// Whether `encoding-type=url` was requested.
  pub url_encode: bool,
  /// Upload entries.
  pub upload_li: &'a [UploadXmlEntry],
  /// Folded common prefixes.
  pub common_prefix_li: &'a [String],
}

/// Renders `ListMultipartUploadsResult` XML.
#[must_use]
pub fn render_list_uploads(spec: &ListUploadsXml<'_>) -> String {
  let mut out = String::with_capacity(256 + spec.upload_li.len() * 128);
  let mut ibuf = Buffer::new();
  out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
  let _ = write!(
    out,
    "<ListMultipartUploadsResult xmlns=\"{S3_XMLNS}\"><Bucket>{}</Bucket><KeyMarker>{}</KeyMarker><UploadIdMarker>{}</UploadIdMarker><Prefix>{}</Prefix>",
    escape_xml(spec.bucket),
    fmt_xml_val(spec.key_marker.unwrap_or(""), spec.url_encode),
    escape_xml(spec.upload_id_marker.unwrap_or("")),
    fmt_xml_val(spec.prefix, spec.url_encode),
  );
  if spec.url_encode {
    out.push_str("<EncodingType>url</EncodingType>");
  }
  if let Some(delim) = spec.delimiter {
    let _ = write!(
      out,
      "<Delimiter>{}</Delimiter>",
      fmt_xml_val(delim, spec.url_encode)
    );
  }
  if spec.is_truncated {
    if let Some(nkm) = spec.next_key_marker {
      let _ = write!(
        out,
        "<NextKeyMarker>{}</NextKeyMarker>",
        fmt_xml_val(nkm, spec.url_encode)
      );
    }
    if let Some(num) = spec.next_upload_id_marker {
      let _ = write!(
        out,
        "<NextUploadIdMarker>{}</NextUploadIdMarker>",
        escape_xml(num)
      );
    }
  }
  let _ = write!(
    out,
    "<MaxUploads>{}</MaxUploads><IsTruncated>{}</IsTruncated>",
    ibuf.format(spec.max_uploads),
    if spec.is_truncated { "true" } else { "false" },
  );
  for u in spec.upload_li {
    let _ = write!(
      out,
      "<Upload><Key>{}</Key><UploadId>{}</UploadId><StorageClass>STANDARD</StorageClass><Initiated>{}</Initiated></Upload>",
      fmt_xml_val(&u.key, spec.url_encode),
      escape_xml(&u.upload_id),
      format_iso8601_ms(u.created_ms),
    );
  }
  for cp in spec.common_prefix_li {
    let _ = write!(
      out,
      "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
      fmt_xml_val(cp, spec.url_encode)
    );
  }
  out.push_str("</ListMultipartUploadsResult>");
  out
}

/// One part reference inside `CompleteMultipartUpload` XML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletePartReq {
  /// 1-based part number.
  pub part_number: u32,
  /// Quoted or unquoted ETag returned by `UploadPart`.
  pub etag: String,
}

/// Parses `<CompleteMultipartUpload>` XML payload.
pub fn parse_complete_multipart_xml(raw: &[u8]) -> S3Result<Vec<CompletePartReq>> {
  let text = from_utf8(raw)
    .map_err(|_| S3Error::new(S3ErrCode::MalformedXml, "XML payload must be UTF-8"))?;
  if !text.contains("<CompleteMultipartUpload") {
    return Err(S3Error::new(
      S3ErrCode::MalformedXml,
      "missing <CompleteMultipartUpload> root",
    ));
  }
  let part_blocks = iter_tag_blocks(text, "Part")?;
  if part_blocks.is_empty() {
    return Err(S3Error::new(
      S3ErrCode::MalformedXml,
      "CompleteMultipartUpload requires at least one <Part>",
    ));
  }
  let mut out = Vec::with_capacity(part_blocks.len());
  for block in part_blocks {
    let Some(num_str) = first_tag_text(block, "PartNumber")? else {
      return Err(S3Error::new(
        S3ErrCode::MalformedXml,
        "missing <PartNumber>",
      ));
    };
    let part_number = num_str
      .parse::<u32>()
      .map_err(|_| S3Error::new(S3ErrCode::MalformedXml, "invalid <PartNumber>"))?;
    let Some(etag) = first_tag_text(block, "ETag")? else {
      return Err(S3Error::new(S3ErrCode::MalformedXml, "missing <ETag>"));
    };
    out.push(CompletePartReq {
      part_number,
      etag: etag.trim_matches('"').to_owned(),
    });
  }
  Ok(out)
}
