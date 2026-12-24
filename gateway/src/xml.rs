//! S3 XML serialization, lightweight request parsing, and ISO-8601 / IMF-fixdate formatting.

use core::{fmt::Write as _, str::from_utf8};

use anydb_obj_s3::{BucketNotificationConfig, BucketNotificationRule};
use itoa::Buffer;

use crate::error::{S3ErrCode, S3Error, S3Result};

const S3_XMLNS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

/// Escapes special XML characters inside element text or attribute values.
#[must_use]
pub fn escape_xml(raw: &str) -> String {
  let mut out = String::with_capacity(raw.len() + 8);
  for ch in raw.chars() {
    match ch {
      '&' => out.push_str("&amp;"),
      '<' => out.push_str("&lt;"),
      '>' => out.push_str("&gt;"),
      '"' => out.push_str("&quot;"),
      '\'' => out.push_str("&apos;"),
      c => out.push(c),
    }
  }
  out
}

/// Unescapes standard XML entities inside element text.
#[must_use]
pub fn unescape_xml(raw: &str) -> String {
  if !raw.contains('&') {
    return raw.to_owned();
  }
  let mut out = String::with_capacity(raw.len());
  let mut rest = raw;
  while let Some(amp) = rest.find('&') {
    out.push_str(&rest[..amp]);
    let after = &rest[amp..];
    if let Some(semi) = after.find(';') {
      let entity = &after[1..semi];
      match entity {
        "amp" => out.push('&'),
        "lt" => out.push('<'),
        "gt" => out.push('>'),
        "quot" => out.push('"'),
        "apos" => out.push('\''),
        _ if entity.starts_with("#x") || entity.starts_with("#X") => {
          if let Ok(code) = u32::from_str_radix(&entity[2..], 16)
            && let Some(ch) = char::from_u32(code)
          {
            out.push(ch);
          } else {
            out.push_str(&after[..=semi]);
          }
        }
        _ if entity.starts_with('#') => {
          if let Ok(code) = entity[1..].parse::<u32>()
            && let Some(ch) = char::from_u32(code)
          {
            out.push(ch);
          } else {
            out.push_str(&after[..=semi]);
          }
        }
        _ => out.push_str(&after[..=semi]),
      }
      rest = &after[semi + 1..];
    } else {
      out.push_str(after);
      rest = "";
    }
  }
  out.push_str(rest);
  out
}

/// Converts Unix seconds to UTC `(year, month, day, hour, minute, second, weekday)`.
///
/// Uses Howard Hinnant's civil-from-days algorithm (`weekday`: `0` = Sunday .. `6` = Saturday).
#[must_use]
pub fn utc_components_from_secs(secs: i64) -> (i64, u8, u8, u8, u8, u8, u8) {
  let days = secs.div_euclid(86_400);
  let rem = secs.rem_euclid(86_400) as u32;
  let hour = (rem / 3_600) as u8;
  let minute = ((rem % 3_600) / 60) as u8;
  let second = (rem % 60) as u8;
  let weekday = (days + 4).rem_euclid(7) as u8;

  let z = days + 719_468;
  let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
  let doe = (z - era * 146_097) as u64;
  let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
  let y = (yoe as i64) + era * 400;
  let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  let mp = (5 * doy + 2) / 153;
  let d = doy - (153 * mp + 2) / 5 + 1;
  let m = if mp < 10 { mp + 3 } else { mp - 9 };
  let year = y + i64::from(m <= 2);
  (year, m as u8, d as u8, hour, minute, second, weekday)
}

/// Converts UTC `(year, month, day, hour, minute, second)` to Unix seconds.
#[must_use]
pub fn unix_secs_from_utc(
  year: i64,
  month: u8,
  day: u8,
  hour: u8,
  minute: u8,
  second: u8,
) -> Option<i64> {
  if !(1..=12).contains(&month)
    || !(1..=31).contains(&day)
    || hour > 23
    || minute > 59
    || second > 59
  {
    return None;
  }
  let max_day = match month {
    4 | 6 | 9 | 11 => 30,
    2 => {
      let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
      if leap { 29 } else { 28 }
    }
    _ => 31,
  };
  if day > max_day {
    return None;
  }
  let y = year - i64::from(month <= 2);
  let era = if y >= 0 { y } else { y - 399 } / 400;
  let yoe = (y - era * 400) as u64;
  let m = u64::from(month);
  let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(day) - 1;
  let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  let days = era * 146_097 + (doe as i64) - 719_468;
  Some(days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))
}

/// Formats epoch milliseconds as ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SS.000Z`).
#[must_use]
pub fn format_iso8601_ms(ms: u64) -> String {
  let secs = i64::try_from(ms / 1_000).unwrap_or(0);
  let millis = ms % 1_000;
  let (year, month, day, hour, minute, second, _) = utc_components_from_secs(secs);
  let mut out = String::with_capacity(28);
  let _ = write!(
    out,
    "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z"
  );
  out
}

/// Formats epoch milliseconds as an HTTP IMF-fixdate header (`Thu, 01 Jan 1970 00:00:00 GMT`).
#[must_use]
pub fn format_http_date_ms(ms: u64) -> String {
  const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
  const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
  ];
  let secs = i64::try_from(ms / 1_000).unwrap_or(0);
  let (year, month, day, hour, minute, second, weekday) = utc_components_from_secs(secs);
  let dow = DAYS.get(usize::from(weekday)).copied().unwrap_or("Thu");
  let mon = MONTHS
    .get(usize::from(month.saturating_sub(1)))
    .copied()
    .unwrap_or("Jan");
  format!("{dow}, {day:02} {mon} {year:04} {hour:02}:{minute:02}:{second:02} GMT")
}

/// Listed bucket summary for `ListAllMyBucketsResult`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketXmlEntry {
  /// Bucket name.
  pub name: String,
  /// Creation timestamp in epoch ms.
  pub created_ms: u64,
}

/// Renders `ListAllMyBucketsResult` XML (`GET /`).
#[must_use]
pub fn render_list_buckets(owner_id: &str, bucket_li: &[BucketXmlEntry]) -> String {
  let mut out = String::with_capacity(256 + bucket_li.len() * 96);
  out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
  let _ = write!(
    out,
    "<ListAllMyBucketsResult xmlns=\"{S3_XMLNS}\"><Owner><ID>{}</ID><DisplayName>{}</DisplayName></Owner><Buckets>",
    escape_xml(owner_id),
    escape_xml(owner_id),
  );
  for b in bucket_li {
    let _ = write!(
      out,
      "<Bucket><Name>{}</Name><CreationDate>{}</CreationDate></Bucket>",
      escape_xml(&b.name),
      format_iso8601_ms(b.created_ms),
    );
  }
  out.push_str("</Buckets></ListAllMyBucketsResult>");
  out
}

/// Listed object summary for `ListBucketResult`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectXmlEntry {
  /// Object key.
  pub key: String,
  /// Last modified timestamp in epoch ms.
  pub updated_ms: u64,
  /// Formatted ETag without surrounding quotes.
  pub etag: String,
  /// Object byte size.
  pub size_byte: u64,
}

/// Inputs for rendering `ListObjects` (v1) and `ListObjectsV2` (v2) XML.
pub struct ListObjectsXml<'a> {
  /// Bucket name.
  pub bucket: &'a str,
  /// Prefix filter.
  pub prefix: &'a str,
  /// Optional delimiter.
  pub delimiter: Option<&'a str>,
  /// Maximum keys requested.
  pub max_keys: usize,
  /// Whether `list-type=2` was requested.
  pub is_v2: bool,
  /// Whether more items exist beyond this page.
  pub is_truncated: bool,
  /// V1 `Marker` or V2 `StartAfter`.
  pub marker_or_start_after: Option<&'a str>,
  /// V2 `ContinuationToken`.
  pub continuation_token: Option<&'a str>,
  /// Next pagination cursor (`NextContinuationToken` for V2, `NextMarker` for V1).
  pub next_token: Option<&'a str>,
  /// Object entries.
  pub item_li: &'a [ObjectXmlEntry],
  /// Folded common prefix strings.
  pub common_prefix_li: &'a [String],
}

/// Renders `ListBucketResult` XML for `ListObjects` and `ListObjectsV2`.
#[must_use]
pub fn render_list_objects(spec: &ListObjectsXml<'_>) -> String {
  let mut out = String::with_capacity(512 + spec.item_li.len() * 192);
  let mut ibuf = Buffer::new();
  out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
  let _ = write!(
    out,
    "<ListBucketResult xmlns=\"{S3_XMLNS}\"><Name>{}</Name><Prefix>{}</Prefix>",
    escape_xml(spec.bucket),
    escape_xml(spec.prefix),
  );
  if spec.is_v2 {
    if let Some(tok) = spec.continuation_token {
      let _ = write!(out, "<ContinuationToken>{}</ContinuationToken>", escape_xml(tok));
    }
    if let Some(sa) = spec.marker_or_start_after {
      let _ = write!(out, "<StartAfter>{}</StartAfter>", escape_xml(sa));
    }
    let key_cnt = spec.item_li.len() + spec.common_prefix_li.len();
    let _ = write!(out, "<KeyCount>{}</KeyCount>", ibuf.format(key_cnt));
  } else {
    let marker = spec.marker_or_start_after.unwrap_or("");
    let _ = write!(out, "<Marker>{}</Marker>", escape_xml(marker));
  }
  let _ = write!(out, "<MaxKeys>{}</MaxKeys>", ibuf.format(spec.max_keys));
  if let Some(delim) = spec.delimiter {
    let _ = write!(out, "<Delimiter>{}</Delimiter>", escape_xml(delim));
  }
  let _ = write!(
    out,
    "<IsTruncated>{}</IsTruncated>",
    if spec.is_truncated { "true" } else { "false" }
  );
  if spec.is_truncated
    && let Some(next) = spec.next_token
  {
    if spec.is_v2 {
      let _ = write!(
        out,
        "<NextContinuationToken>{}</NextContinuationToken>",
        escape_xml(next)
      );
    } else {
      let _ = write!(out, "<NextMarker>{}</NextMarker>", escape_xml(next));
    }
  }
  for item in spec.item_li {
    let _ = write!(
      out,
      "<Contents><Key>{}</Key><LastModified>{}</LastModified><ETag>&quot;{}&quot;</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass></Contents>",
      escape_xml(&item.key),
      format_iso8601_ms(item.updated_ms),
      escape_xml(&item.etag),
      ibuf.format(item.size_byte),
    );
  }
  for cp in spec.common_prefix_li {
    let _ = write!(out, "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>", escape_xml(cp));
  }
  out.push_str("</ListBucketResult>");
  out
}

/// Renders `CopyObjectResult` XML (`PUT /{bucket}/{key}` with `x-amz-copy-source`).
#[must_use]
pub fn render_copy_object(updated_ms: u64, etag: &str) -> String {
  format!(
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
     <CopyObjectResult xmlns=\"{S3_XMLNS}\"><LastModified>{}</LastModified><ETag>&quot;{}&quot;</ETag></CopyObjectResult>",
    format_iso8601_ms(updated_ms),
    escape_xml(etag),
  )
}

/// Renders `DeleteResult` XML (`POST /{bucket}?delete`).
#[must_use]
pub fn render_delete_objects(quiet: bool, deleted_li: &[String], err_li: &[(String, S3ErrCode, String)]) -> String {
  let mut out = String::with_capacity(128 + deleted_li.len() * 48);
  out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
  let _ = write!(out, "<DeleteResult xmlns=\"{S3_XMLNS}\">");
  if !quiet {
    for key in deleted_li {
      let _ = write!(out, "<Deleted><Key>{}</Key></Deleted>", escape_xml(key));
    }
  }
  for (key, code, msg) in err_li {
    let _ = write!(
      out,
      "<Error><Key>{}</Key><Code>{}</Code><Message>{}</Message></Error>",
      escape_xml(key),
      code.as_str(),
      escape_xml(msg),
    );
  }
  out.push_str("</DeleteResult>");
  out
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

/// Renders `ListPartsResult` XML.
#[must_use]
pub fn render_list_parts(
  bucket: &str,
  key: &str,
  upload_id: &str,
  max_parts: usize,
  is_truncated: bool,
  next_marker: Option<u32>,
  part_li: &[PartXmlEntry],
) -> String {
  let mut out = String::with_capacity(256 + part_li.len() * 128);
  let mut ibuf1 = Buffer::new();
  let mut ibuf2 = Buffer::new();
  out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
  let _ = write!(
    out,
    "<ListPartsResult xmlns=\"{S3_XMLNS}\"><Bucket>{}</Bucket><Key>{}</Key><UploadId>{}</UploadId><StorageClass>STANDARD</StorageClass><PartNumberMarker>0</PartNumberMarker><NextPartNumberMarker>{}</NextPartNumberMarker><MaxParts>{}</MaxParts><IsTruncated>{}</IsTruncated>",
    escape_xml(bucket),
    escape_xml(key),
    escape_xml(upload_id),
    ibuf1.format(next_marker.unwrap_or(0)),
    ibuf2.format(max_parts),
    if is_truncated { "true" } else { "false" },
  );
  for p in part_li {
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

/// Renders `ListMultipartUploadsResult` XML.
#[must_use]
pub fn render_list_uploads(
  bucket: &str,
  prefix: &str,
  max_uploads: usize,
  upload_li: &[UploadXmlEntry],
) -> String {
  let mut out = String::with_capacity(256 + upload_li.len() * 128);
  let mut ibuf = Buffer::new();
  out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
  let _ = write!(
    out,
    "<ListMultipartUploadsResult xmlns=\"{S3_XMLNS}\"><Bucket>{}</Bucket><Prefix>{}</Prefix><MaxUploads>{}</MaxUploads><IsTruncated>false</IsTruncated>",
    escape_xml(bucket),
    escape_xml(prefix),
    ibuf.format(max_uploads),
  );
  for u in upload_li {
    let _ = write!(
      out,
      "<Upload><Key>{}</Key><UploadId>{}</UploadId><StorageClass>STANDARD</StorageClass><Initiated>{}</Initiated></Upload>",
      escape_xml(&u.key),
      escape_xml(&u.upload_id),
      format_iso8601_ms(u.created_ms),
    );
  }
  out.push_str("</ListMultipartUploadsResult>");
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

/// Parsed `POST /{bucket}?delete` request body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteObjectsReq {
  /// Whether to suppress `<Deleted>` items in the response.
  pub quiet: bool,
  /// Object keys requested for deletion.
  pub key_li: Vec<String>,
}

/// Extracts every non-overlapping `<tag>...</tag>` inner slice in source order.
fn iter_tag_blocks<'a>(xml: &'a str, tag: &str) -> S3Result<Vec<&'a str>> {
  let open = format!("<{tag}");
  let close = format!("</{tag}>");
  let mut out = Vec::new();
  let mut rest = xml;
  while let Some(pos) = rest.find(&open) {
    let after_open = &rest[pos + open.len()..];
    let Some(gt) = after_open.find('>') else {
      return Err(S3Error::new(S3ErrCode::MalformedXml, "unclosed XML tag"));
    };
    let next_byte = after_open.as_bytes().first().copied();
    if !matches!(next_byte, Some(b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/')) {
      rest = &after_open[1..];
      continue;
    }
    let body_start = &after_open[gt + 1..];
    let Some(end_pos) = body_start.find(&close) else {
      return Err(S3Error::new(S3ErrCode::MalformedXml, "missing closing XML tag"));
    };
    out.push(&body_start[..end_pos]);
    rest = &body_start[end_pos + close.len()..];
  }
  Ok(out)
}

fn first_tag_text(xml: &str, tag: &str) -> S3Result<Option<String>> {
  let blocks = iter_tag_blocks(xml, tag)?;
  Ok(blocks.first().map(|raw| unescape_xml(raw.trim())))
}

/// Parses `<Delete>` XML payload for `DeleteObjects`.
pub fn parse_delete_xml(raw: &[u8]) -> S3Result<DeleteObjectsReq> {
  let text = from_utf8(raw)
    .map_err(|_| S3Error::new(S3ErrCode::MalformedXml, "XML payload must be UTF-8"))?;
  if !text.contains("<Delete") {
    return Err(S3Error::new(S3ErrCode::MalformedXml, "missing <Delete> root"));
  }
  let quiet = first_tag_text(text, "Quiet")?.is_some_and(|v| v.eq_ignore_ascii_case("true"));
  let obj_blocks = iter_tag_blocks(text, "Object")?;
  if obj_blocks.is_empty() || obj_blocks.len() > 1_000 {
    return Err(S3Error::new(
      S3ErrCode::MalformedXml,
      "DeleteObjects requires 1..=1000 <Object> entries",
    ));
  }
  let mut key_li = Vec::with_capacity(obj_blocks.len());
  for block in obj_blocks {
    let Some(key) = first_tag_text(block, "Key")? else {
      return Err(S3Error::new(S3ErrCode::MalformedXml, "missing <Key> inside <Object>"));
    };
    if key.is_empty() {
      return Err(S3Error::new(S3ErrCode::MalformedXml, "empty <Key> inside <Object>"));
    }
    key_li.push(key);
  }
  Ok(DeleteObjectsReq { quiet, key_li })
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
      return Err(S3Error::new(S3ErrCode::MalformedXml, "missing <PartNumber>"));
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
      let id = first_tag_text(block, "Id")?.unwrap_or_else(|| format!("rule-{}", rule_li.len() + 1));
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
