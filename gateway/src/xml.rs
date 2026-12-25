//! S3 XML serialization, lightweight request parsing, and ISO-8601 / IMF-fixdate formatting.

use core::{fmt::Write as _, str::from_utf8};

use itoa::Buffer;

use crate::{
  auth::uri_encode,
  error::{S3ErrCode, S3Error, S3Result},
};

pub(crate) const S3_XMLNS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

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
  /// Whether `encoding-type=url` was requested.
  pub url_encode: bool,
  /// Optional owner id included when `fetch-owner=true`.
  pub owner_id: Option<&'a str>,
  /// Object entries.
  pub item_li: &'a [ObjectXmlEntry],
  /// Folded common prefix strings.
  pub common_prefix_li: &'a [String],
}

pub(crate) fn fmt_xml_val(raw: &str, url_encode: bool) -> String {
  if url_encode {
    escape_xml(&uri_encode(raw, false))
  } else {
    escape_xml(raw)
  }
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
    fmt_xml_val(spec.prefix, spec.url_encode),
  );
  if spec.url_encode {
    out.push_str("<EncodingType>url</EncodingType>");
  }
  if spec.is_v2 {
    if let Some(tok) = spec.continuation_token {
      let _ = write!(
        out,
        "<ContinuationToken>{}</ContinuationToken>",
        fmt_xml_val(tok, spec.url_encode)
      );
    }
    if let Some(sa) = spec.marker_or_start_after {
      let _ = write!(
        out,
        "<StartAfter>{}</StartAfter>",
        fmt_xml_val(sa, spec.url_encode)
      );
    }
    let key_cnt = spec.item_li.len() + spec.common_prefix_li.len();
    let _ = write!(out, "<KeyCount>{}</KeyCount>", ibuf.format(key_cnt));
  } else {
    let marker = spec.marker_or_start_after.unwrap_or("");
    let _ = write!(
      out,
      "<Marker>{}</Marker>",
      fmt_xml_val(marker, spec.url_encode)
    );
  }
  let _ = write!(out, "<MaxKeys>{}</MaxKeys>", ibuf.format(spec.max_keys));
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
    if spec.is_truncated { "true" } else { "false" }
  );
  if spec.is_truncated
    && let Some(next) = spec.next_token
  {
    if spec.is_v2 {
      let _ = write!(
        out,
        "<NextContinuationToken>{}</NextContinuationToken>",
        fmt_xml_val(next, spec.url_encode)
      );
    } else {
      let _ = write!(
        out,
        "<NextMarker>{}</NextMarker>",
        fmt_xml_val(next, spec.url_encode)
      );
    }
  }
  for item in spec.item_li {
    let _ = write!(
      out,
      "<Contents><Key>{}</Key><LastModified>{}</LastModified><ETag>&quot;{}&quot;</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass>",
      fmt_xml_val(&item.key, spec.url_encode),
      format_iso8601_ms(item.updated_ms),
      escape_xml(&item.etag),
      ibuf.format(item.size_byte),
    );
    if let Some(owner) = spec.owner_id {
      let esc = escape_xml(owner);
      let _ = write!(
        out,
        "<Owner><ID>{esc}</ID><DisplayName>{esc}</DisplayName></Owner>"
      );
    }
    out.push_str("</Contents>");
  }
  for cp in spec.common_prefix_li {
    let _ = write!(
      out,
      "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
      fmt_xml_val(cp, spec.url_encode)
    );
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

/// Deleted object receipt entry rendered inside `DeleteResult`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletedXmlEntry {
  /// Deleted object key.
  pub key: String,
  /// Deleted version id (when versioned).
  pub version_id: Option<String>,
  /// Whether a delete marker was created or deleted.
  pub delete_marker: bool,
  /// Delete marker version id.
  pub delete_marker_version_id: Option<String>,
}

/// Renders `DeleteResult` XML (`POST /{bucket}?delete`).
#[must_use]
pub fn render_delete_objects(
  quiet: bool,
  deleted_li: &[DeletedXmlEntry],
  err_li: &[(String, S3ErrCode, String)],
) -> String {
  let mut out = String::with_capacity(128 + deleted_li.len() * 64);
  out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
  let _ = write!(out, "<DeleteResult xmlns=\"{S3_XMLNS}\">");
  if !quiet {
    for item in deleted_li {
      let _ = write!(out, "<Deleted><Key>{}</Key>", escape_xml(&item.key));
      if let Some(vid) = &item.version_id {
        let _ = write!(out, "<VersionId>{}</VersionId>", escape_xml(vid));
      }
      if item.delete_marker {
        out.push_str("<DeleteMarker>true</DeleteMarker>");
      }
      if let Some(dmv) = &item.delete_marker_version_id {
        let _ = write!(
          out,
          "<DeleteMarkerVersionId>{}</DeleteMarkerVersionId>",
          escape_xml(dmv)
        );
      }
      out.push_str("</Deleted>");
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

pub use crate::xml_version::{
  CompletePartReq, ListPartsXml, ListUploadsXml, PartXmlEntry, UploadXmlEntry,
  parse_complete_multipart_xml, render_complete_multipart, render_create_multipart,
  render_list_parts, render_list_uploads,
};

/// One target object inside `DeleteObjects`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteTarget {
  /// Object key.
  pub key: String,
  /// Optional target version id.
  pub version_id: Option<String>,
}

/// Parsed `POST /{bucket}?delete` request body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteObjectsReq {
  /// Whether to suppress `<Deleted>` items in the response.
  pub quiet: bool,
  /// Object targets requested for deletion.
  pub target_li: Vec<DeleteTarget>,
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
  haystack
    .windows(needle.len())
    .any(|w| w.eq_ignore_ascii_case(needle))
}

fn reject_unsafe_xml_decls(xml: &str) -> S3Result<()> {
  let bytes = xml.as_bytes();
  if contains_ascii_ci(bytes, b"<!doctype") || contains_ascii_ci(bytes, b"<!entity") {
    return Err(S3Error::new(
      S3ErrCode::MalformedXml,
      "DOCTYPE and ENTITY declarations are forbidden",
    ));
  }
  Ok(())
}

fn skip_comment_or_cdata(xml: &str, pos: usize) -> S3Result<Option<usize>> {
  let rest = &xml[pos..];
  if let Some(after) = rest.strip_prefix("<!--") {
    let Some(end) = after.find("-->") else {
      return Err(S3Error::new(
        S3ErrCode::MalformedXml,
        "unclosed XML comment",
      ));
    };
    return Ok(Some(pos + 4 + end + 3));
  }
  if let Some(after) = rest.strip_prefix("<![CDATA[") {
    let Some(end) = after.find("]]>") else {
      return Err(S3Error::new(
        S3ErrCode::MalformedXml,
        "unclosed XML CDATA section",
      ));
    };
    return Ok(Some(pos + 9 + end + 3));
  }
  Ok(None)
}

fn find_tag_end(xml: &str, start: usize) -> S3Result<usize> {
  let bytes = xml.as_bytes();
  let mut quote: Option<u8> = None;
  let mut i = start;
  while i < bytes.len() {
    let b = bytes[i];
    match quote {
      Some(q) if b == q => quote = None,
      Some(_) => {}
      None if b == b'"' || b == b'\'' => quote = Some(b),
      None if b == b'>' => return Ok(i),
      None => {}
    }
    i += 1;
  }
  Err(S3Error::new(S3ErrCode::MalformedXml, "unclosed XML tag"))
}

fn is_tag_boundary(b: Option<u8>) -> bool {
  matches!(b, Some(b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/'))
}

/// Extracts every top-level `<tag>...</tag>` (or self-closing `<tag/>`) inner slice in source order.
///
/// Rejects `<!DOCTYPE`/`<!ENTITY`, skips comments and CDATA, and tracks nested same-name tags.
pub(crate) fn iter_tag_blocks<'a>(xml: &'a str, tag: &str) -> S3Result<Vec<&'a str>> {
  reject_unsafe_xml_decls(xml)?;
  let bytes = xml.as_bytes();
  let tag_bytes = tag.as_bytes();
  let mut out = Vec::new();
  let mut i = 0usize;

  while i < bytes.len() {
    let Some(rel) = xml[i..].find('<') else {
      break;
    };
    let lt = i + rel;
    if let Some(next_i) = skip_comment_or_cdata(xml, lt)? {
      i = next_i;
      continue;
    }
    let after_lt = &bytes[lt + 1..];
    if after_lt.starts_with(tag_bytes) && is_tag_boundary(after_lt.get(tag_bytes.len()).copied()) {
      let gt = find_tag_end(xml, lt + 1 + tag_bytes.len())?;
      if gt > lt && bytes[gt - 1] == b'/' {
        out.push("");
        i = gt + 1;
        continue;
      }
      let body_start = gt + 1;
      let mut j = body_start;
      let mut depth = 1usize;
      while j < bytes.len() && depth > 0 {
        let Some(inner_rel) = xml[j..].find('<') else {
          break;
        };
        let inner_lt = j + inner_rel;
        if let Some(next_j) = skip_comment_or_cdata(xml, inner_lt)? {
          j = next_j;
          continue;
        }
        let after_inner = &bytes[inner_lt + 1..];
        if after_inner.first().copied() == Some(b'/') && after_inner[1..].starts_with(tag_bytes) {
          let after_name = &xml[inner_lt + 2 + tag_bytes.len()..];
          let trimmed = after_name.trim_start_matches([' ', '\t', '\r', '\n']);
          if trimmed.starts_with('>') {
            let close_gt = inner_lt + 2 + tag_bytes.len() + (after_name.len() - trimmed.len());
            depth -= 1;
            if depth == 0 {
              out.push(&xml[body_start..inner_lt]);
              i = close_gt + 1;
              break;
            }
            j = close_gt + 1;
            continue;
          }
        } else if after_inner.starts_with(tag_bytes)
          && is_tag_boundary(after_inner.get(tag_bytes.len()).copied())
        {
          let inner_gt = find_tag_end(xml, inner_lt + 1 + tag_bytes.len())?;
          if inner_gt > inner_lt && bytes[inner_gt - 1] != b'/' {
            depth += 1;
          }
          j = inner_gt + 1;
          continue;
        }
        j = inner_lt + 1;
      }
      if depth > 0 {
        return Err(S3Error::new(
          S3ErrCode::MalformedXml,
          "missing closing XML tag",
        ));
      }
    } else {
      i = lt + 1;
    }
  }
  Ok(out)
}

pub(crate) fn first_tag_text(xml: &str, tag: &str) -> S3Result<Option<String>> {
  let blocks = iter_tag_blocks(xml, tag)?;
  Ok(blocks.first().map(|raw| unescape_xml(raw.trim())))
}

/// Parses `<Delete>` XML payload for `DeleteObjects`.
pub fn parse_delete_xml(raw: &[u8]) -> S3Result<DeleteObjectsReq> {
  let text = from_utf8(raw)
    .map_err(|_| S3Error::new(S3ErrCode::MalformedXml, "XML payload must be UTF-8"))?;
  if !text.contains("<Delete") {
    return Err(S3Error::new(
      S3ErrCode::MalformedXml,
      "missing <Delete> root",
    ));
  }
  let quiet = first_tag_text(text, "Quiet")?.is_some_and(|v| v.eq_ignore_ascii_case("true"));
  let obj_blocks = iter_tag_blocks(text, "Object")?;
  if obj_blocks.is_empty() || obj_blocks.len() > 1_000 {
    return Err(S3Error::new(
      S3ErrCode::MalformedXml,
      "DeleteObjects requires 1..=1000 <Object> entries",
    ));
  }
  let mut target_li = Vec::with_capacity(obj_blocks.len());
  for block in obj_blocks {
    let Some(key) = first_tag_text(block, "Key")? else {
      return Err(S3Error::new(
        S3ErrCode::MalformedXml,
        "missing <Key> inside <Object>",
      ));
    };
    if key.is_empty() {
      return Err(S3Error::new(
        S3ErrCode::MalformedXml,
        "empty <Key> inside <Object>",
      ));
    }
    let version_id = first_tag_text(block, "VersionId")?.filter(|v| !v.is_empty());
    target_li.push(DeleteTarget { key, version_id });
  }
  Ok(DeleteObjectsReq { quiet, target_li })
}

/// Parses an HTTP-date (`IMF-fixdate`, `RFC 850`, `asctime`) or ISO-8601 UTC timestamp into Unix seconds.
pub fn parse_http_or_iso_secs(raw: &str) -> Option<i64> {
  let s = raw.trim();
  if s.is_empty() {
    return None;
  }
  if let Some(iso) = parse_iso8601_utc_secs(s) {
    return Some(iso);
  }
  if let Some((_, rest)) = s.split_once(',') {
    let parts: Vec<&str> = rest.split_whitespace().collect();
    if parts.len() == 5 && parts[4].eq_ignore_ascii_case("GMT") {
      let day = parts[0].parse::<u8>().ok()?;
      let month = parse_month_abbr(parts[1])?;
      let year = parts[2].parse::<i64>().ok()?;
      let (h, m, sec) = parse_hms(parts[3])?;
      return unix_secs_from_utc(year, month, day, h, m, sec);
    }
    if parts.len() == 3 && parts[2].eq_ignore_ascii_case("GMT") {
      let d_parts: Vec<&str> = parts[0].split('-').collect();
      if d_parts.len() == 3 {
        let day = d_parts[0].parse::<u8>().ok()?;
        let month = parse_month_abbr(d_parts[1])?;
        let y_short = d_parts[2].parse::<i64>().ok()?;
        let year = if y_short < 70 {
          2000 + y_short
        } else {
          1900 + y_short
        };
        let (h, m, sec) = parse_hms(parts[1])?;
        return unix_secs_from_utc(year, month, day, h, m, sec);
      }
    }
  }
  let parts: Vec<&str> = s.split_whitespace().collect();
  if parts.len() == 5 {
    let month = parse_month_abbr(parts[1])?;
    let day = parts[2].parse::<u8>().ok()?;
    let (h, m, sec) = parse_hms(parts[3])?;
    let year = parts[4].parse::<i64>().ok()?;
    return unix_secs_from_utc(year, month, day, h, m, sec);
  }
  None
}

fn parse_ascii_u8_pair(b: &[u8]) -> Option<u8> {
  if b.len() != 2 || !b[0].is_ascii_digit() || !b[1].is_ascii_digit() {
    return None;
  }
  Some((b[0] - b'0') * 10 + (b[1] - b'0'))
}

fn parse_iso8601_utc_secs(s: &str) -> Option<i64> {
  let b = s.as_bytes();
  if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[b.len() - 1] != b'Z' {
    return None;
  }
  if !b[0..4].iter().all(u8::is_ascii_digit) {
    return None;
  }
  let mut year = 0_i64;
  for &ch in &b[0..4] {
    year = year * 10 + i64::from(ch - b'0');
  }
  let month = parse_ascii_u8_pair(&b[5..7])?;
  let day = parse_ascii_u8_pair(&b[8..10])?;
  let time_bytes = &b[11..b.len() - 1];
  let hms_bytes = time_bytes.split(|&ch| ch == b'.').next()?;
  if hms_bytes.len() != 8 || hms_bytes[2] != b':' || hms_bytes[5] != b':' {
    return None;
  }
  let h = parse_ascii_u8_pair(&hms_bytes[0..2])?;
  let m = parse_ascii_u8_pair(&hms_bytes[3..5])?;
  let sec = parse_ascii_u8_pair(&hms_bytes[6..8])?;
  unix_secs_from_utc(year, month, day, h, m, sec)
}

fn parse_hms(raw: &str) -> Option<(u8, u8, u8)> {
  let mut it = raw.split(':');
  let h = it.next()?.parse::<u8>().ok()?;
  let m = it.next()?.parse::<u8>().ok()?;
  let s = it.next()?.parse::<u8>().ok()?;
  if it.next().is_some() {
    return None;
  }
  Some((h, m, s))
}

fn parse_month_abbr(raw: &str) -> Option<u8> {
  match raw.to_ascii_lowercase().as_str() {
    "jan" => Some(1),
    "feb" => Some(2),
    "mar" => Some(3),
    "apr" => Some(4),
    "may" => Some(5),
    "jun" => Some(6),
    "jul" => Some(7),
    "aug" => Some(8),
    "sep" => Some(9),
    "oct" => Some(10),
    "nov" => Some(11),
    "dec" => Some(12),
    _ => None,
  }
}

/// Extracts the text content of the first `<tag>...</tag>` element in `xml`.
#[must_use]
pub fn xml_tag(xml: &str, tag: &str) -> Option<String> {
  let open = format!("<{tag}>");
  let close = format!("</{tag}>");
  let s = xml.find(&open)? + open.len();
  let e = xml[s..].find(&close)? + s;
  Some(xml[s..e].to_owned())
}
