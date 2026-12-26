//! S3 object listing (`ListObjects`, `ListObjectsV2`, `ListObjectVersions`) with `O(K log N)` delimiter skip-scan.

use anydb_obj_s3::{
  ObjectCurrentRecord,
  key::{
    ObjKey as S3ObjKey, bucket_object_range, decode_obj_key, object_current_key,
    object_prefix_bounds,
  },
};
use anydb_spi_kv::{CdcSource, KeyRange, KvStore};
use anydb_spi_obj::{ObjStore, ObjStreamStore};
use anydb_spi_tenant::{AuthSession, CapMask};
use hio::srv::{Response, StatusCode};
use ihash::{HashSet, HashSetExt};

use crate::{
  auth::{CAP_S3_READ, QueryParams, percent_decode},
  error::{S3ErrCode, S3Error, S3Result},
  meta::{
    S3Store, VersionListEntry, decode_version_list_key, decode_version_list_parts,
    format_etag_bytes, version_list_bucket_range, version_list_object_range,
    version_list_prefix_bounds,
  },
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
  xml::{ListObjectsXml, ObjectXmlEntry, render_list_objects},
  xml_version::{ListVersionsXml, VersionXmlEntry, render_list_object_versions},
};

const MAX_LIST_KEYS: usize = 1_000;
const SCAN_BATCH_CAP: usize = 128;

fn parse_list_common(query: &QueryParams) -> S3Result<(Option<&str>, usize, bool)> {
  let delimiter = query.get("delimiter");
  if let Some(delim) = delimiter
    && (delim.is_empty() || delim.as_bytes().contains(&0))
  {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "invalid delimiter parameter",
    ));
  }
  let max_keys = match query.get("max-keys") {
    Some(raw) => raw
      .parse::<usize>()
      .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "invalid max-keys"))?
      .min(MAX_LIST_KEYS),
    None => MAX_LIST_KEYS,
  };
  let url_encode = match query.get("encoding-type") {
    None => false,
    Some("url") => true,
    Some(_) => {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "unsupported encoding-type",
      ));
    }
  };
  Ok((delimiter, max_keys, url_encode))
}

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Store<B, O, S, L>
{
  /// `GET /{bucket}` — `ListObjects` (v1) and `ListObjectsV2` (v2) with `O(K log N)` delimiter skip-scan.
  pub async fn list_objects(
    &self,
    session: &AuthSession,
    bucket: &str,
    query: &QueryParams,
  ) -> S3Result<Response> {
    let prefix = query.get("prefix").unwrap_or("");
    let res = self
      .authorize_bucket_prefix(
        session,
        bucket,
        "s3:ListBucket",
        Some(prefix),
        CapMask::from_raw(CAP_S3_READ),
      )
      .await?;
    let bucket_id = res.resource_id;
    let is_v2 = query.get("list-type") == Some("2");
    let (delimiter, max_keys, url_encode) = parse_list_common(query)?;

    let cont_token = query.get("continuation-token");
    let start_after = query.get("start-after");
    let marker = query.get("marker");
    let cursor_decoded = if is_v2 {
      if let Some(tok) = cont_token {
        Some(percent_decode(tok)?)
      } else {
        start_after.map(str::to_owned)
      }
    } else {
      marker.map(str::to_owned)
    };

    let mut item_li: Vec<ObjectXmlEntry> = Vec::new();
    let mut common_li: Vec<String> = Vec::new();
    let mut common_seen: HashSet<String> = HashSet::new();
    let mut last_cursor: Option<String> = None;
    let mut is_truncated = false;

    if max_keys > 0 {
      let kv = self.plane.store();
      let (bucket_start, bucket_end) = bucket_object_range(bucket_id);
      let mut lower = match cursor_decoded.as_deref() {
        Some(cur) => {
          if let Some(delim) = delimiter
            && cur.ends_with(delim)
            && let Some((_, end)) = object_prefix_bounds(bucket_id, cur)
          {
            end
          } else {
            let mut next = object_current_key(bucket_id, cur);
            next.push(0);
            next
          }
        }
        None if !prefix.is_empty() => object_prefix_bounds(bucket_id, prefix)
          .map_or_else(|| object_current_key(bucket_id, prefix), |(s, _)| s),
        None => bucket_start.clone(),
      };
      if lower < bucket_start {
        lower = bucket_start;
      }

      'outer: loop {
        if lower >= bucket_end {
          break;
        }
        let need = max_keys
          .saturating_sub(item_li.len() + common_li.len())
          .saturating_add(1)
          .clamp(16, SCAN_BATCH_CAP);
        let batch = kv
          .scan(
            &KeyRange::forward(lower.clone(), bucket_end.clone(), need),
            None,
            None,
          )
          .await?;
        if batch.is_empty() {
          break;
        }
        let batch_len = batch.len();
        let mut advanced_by_skip = false;
        let mut last_raw_key = Vec::new();
        for pair in batch {
          last_raw_key = pair.key.clone();
          let Ok(S3ObjKey::ObjectCurrent {
            bucket_id: row_bid,
            key,
          }) = decode_obj_key(&pair.key)
          else {
            return Err(S3Error::new(
              S3ErrCode::InternalError,
              "corrupt ObjectCurrent key",
            ));
          };
          if row_bid != bucket_id || !key.starts_with(prefix) {
            break 'outer;
          }
          if let Some(delim) = delimiter {
            let rest = &key[prefix.len()..];
            if let Some(pos) = rest.find(delim) {
              let mut common = String::with_capacity(prefix.len() + pos + delim.len());
              common.push_str(prefix);
              common.push_str(&rest[..pos]);
              common.push_str(delim);
              let fresh = common_seen.insert(common.clone());
              if fresh {
                if item_li.len() + common_li.len() >= max_keys {
                  is_truncated = true;
                  break 'outer;
                }
                common_li.push(common.clone());
                last_cursor = Some(common.clone());
              }
              let skip =
                object_prefix_bounds(bucket_id, &common).map_or_else(Vec::new, |(_, end)| end);
              if skip.is_empty() || skip >= bucket_end {
                break 'outer;
              }
              if item_li.len() + common_li.len() >= max_keys {
                let probe = kv
                  .scan(&KeyRange::forward(skip, bucket_end.clone(), 1), None, None)
                  .await?;
                is_truncated = probe.into_iter().any(|p| {
                  matches!(
                    decode_obj_key(&p.key),
                    Ok(S3ObjKey::ObjectCurrent { bucket_id: b, key: k }) if b == bucket_id && k.starts_with(prefix)
                  )
                });
                break 'outer;
              }
              lower = skip;
              advanced_by_skip = true;
              break;
            }
          }
          if item_li.len() + common_li.len() >= max_keys {
            is_truncated = true;
            break 'outer;
          }
          let cur: ObjectCurrentRecord = icode::decode(&pair.val)
            .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectCurrentRecord"))?;
          let etag = format_etag_bytes(&cur.etag, cur.multipart_parts);
          last_cursor = Some(key.clone());
          item_li.push(ObjectXmlEntry {
            key,
            updated_ms: cur.updated_ms,
            etag,
            size_byte: cur.size_byte,
          });
        }
        if !advanced_by_skip {
          if batch_len < need {
            break;
          }
          last_raw_key.push(0);
          lower = last_raw_key;
        }
      }
    }

    let next_tok = if is_truncated { last_cursor } else { None };
    let owner_str = (is_v2 && query.get("fetch-owner") == Some("true"))
      .then(|| format!("tenant-{}", session.tenant_id.get()));
    let xml = render_list_objects(&ListObjectsXml {
      bucket,
      prefix,
      delimiter,
      max_keys,
      is_v2,
      is_truncated,
      marker_or_start_after: if is_v2 { start_after } else { marker },
      continuation_token: cont_token,
      next_token: next_tok.as_deref(),
      url_encode,
      owner_id: owner_str.as_deref(),
      item_li: &item_li,
      common_prefix_li: &common_li,
    });
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/xml")
        .body(xml.into_bytes()),
    )
  }

  /// `GET /{bucket}?versions` — lists all object versions and delete markers.
  pub async fn list_object_versions(
    &self,
    session: &AuthSession,
    bucket: &str,
    query: &QueryParams,
  ) -> S3Result<Response> {
    let prefix = query.get("prefix").unwrap_or("");
    let res = self
      .authorize_bucket_prefix(
        session,
        bucket,
        "s3:ListBucketVersions",
        Some(prefix),
        CapMask::from_raw(CAP_S3_READ),
      )
      .await?;
    let bucket_id = res.resource_id;
    let (delimiter, max_keys, url_encode) = parse_list_common(query)?;
    let key_marker = query.get("key-marker");
    let version_id_marker = query.get("version-id-marker");

    let mut item_li: Vec<VersionXmlEntry> = Vec::new();
    let mut common_li: Vec<String> = Vec::new();
    let mut common_seen: HashSet<String> = HashSet::new();
    let mut next_key_marker: Option<String> = None;
    let mut next_vid_marker: Option<String> = None;
    let mut is_truncated = false;

    if max_keys > 0 {
      let kv = self.plane.store();
      let (bucket_start, bucket_end) = version_list_bucket_range(bucket_id);
      let mut lower = match key_marker.filter(|s| !s.is_empty()) {
        Some(km) => {
          if let Some(delim) = delimiter
            && km.ends_with(delim)
            && let Some((_, end)) = version_list_prefix_bounds(bucket_id, km)
          {
            end
          } else {
            version_list_object_range(bucket_id, km).0
          }
        }
        None if !prefix.is_empty() => version_list_prefix_bounds(bucket_id, prefix).map_or_else(
          || version_list_object_range(bucket_id, prefix).0,
          |(s, _)| s,
        ),
        None => bucket_start.clone(),
      };
      if lower < bucket_start {
        lower = bucket_start;
      }

      let mut cur_key: Option<String> = None;
      let mut passed_vim = version_id_marker.is_none_or(str::is_empty);

      'outer: loop {
        if lower >= bucket_end {
          break;
        }
        let need = max_keys
          .saturating_sub(item_li.len() + common_li.len())
          .saturating_add(1)
          .clamp(16, SCAN_BATCH_CAP);
        let batch = kv
          .scan(
            &KeyRange::forward(lower.clone(), bucket_end.clone(), need),
            None,
            None,
          )
          .await?;
        if batch.is_empty() {
          break;
        }
        let batch_len = batch.len();
        let mut advanced_by_skip = false;
        let mut last_raw_key = Vec::new();
        for pair in batch {
          last_raw_key = pair.key.clone();
          let Some((row_bid, key, hlc_ms, _hlc_logical, seq)) =
            decode_version_list_parts(&pair.key)
          else {
            return Err(S3Error::new(
              S3ErrCode::InternalError,
              "corrupt VersionList key",
            ));
          };
          if row_bid != bucket_id || !key.starts_with(prefix) {
            break 'outer;
          }
          if let Some(km) = key_marker.filter(|s| !s.is_empty()) {
            if key.as_str() < km
              || (version_id_marker.is_none_or(str::is_empty) && key.as_str() == km)
            {
              continue;
            }
            if key.as_str() > km {
              passed_vim = true;
            }
          }

          let is_latest = if cur_key.as_deref() != Some(key.as_str()) {
            cur_key = Some(key.clone());
            true
          } else {
            false
          };

          let entry: VersionListEntry = icode::decode(&pair.val)
            .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt VersionListEntry"))?;
          let vid_str = entry.version_id_str(hlc_ms, seq);

          if !passed_vim
            && let Some(km) = key_marker
            && key.as_str() == km
          {
            if version_id_marker == Some(vid_str.as_str()) {
              passed_vim = true;
            }
            continue;
          }

          if let Some(delim) = delimiter {
            let rest = &key[prefix.len()..];
            if let Some(pos) = rest.find(delim) {
              let mut common = String::with_capacity(prefix.len() + pos + delim.len());
              common.push_str(prefix);
              common.push_str(&rest[..pos]);
              common.push_str(delim);
              let fresh = common_seen.insert(common.clone());
              if fresh {
                if item_li.len() + common_li.len() >= max_keys {
                  is_truncated = true;
                  break 'outer;
                }
                common_li.push(common.clone());
                next_key_marker = Some(common.clone());
                next_vid_marker = None;
              }
              let skip = version_list_prefix_bounds(bucket_id, &common)
                .map_or_else(Vec::new, |(_, end)| end);
              if skip.is_empty() || skip >= bucket_end {
                break 'outer;
              }
              if item_li.len() + common_li.len() >= max_keys {
                let probe = kv
                  .scan(&KeyRange::forward(skip, bucket_end.clone(), 1), None, None)
                  .await?;
                is_truncated = probe.into_iter().any(|p| {
                  matches!(
                    decode_version_list_key(&p.key),
                    Some((b, k)) if b == bucket_id && k.starts_with(prefix)
                  )
                });
                break 'outer;
              }
              lower = skip;
              advanced_by_skip = true;
              break;
            }
          }

          if item_li.len() + common_li.len() >= max_keys {
            is_truncated = true;
            break 'outer;
          }
          let etag = if entry.is_delete_marker() {
            String::new()
          } else {
            entry.etag_str()
          };
          next_key_marker = Some(key.clone());
          next_vid_marker = Some(vid_str.clone());
          item_li.push(VersionXmlEntry {
            key,
            version_id: vid_str,
            is_latest,
            updated_ms: hlc_ms,
            etag,
            size_byte: entry.size_byte,
            is_delete_marker: entry.is_delete_marker(),
          });
        }
        if !advanced_by_skip {
          if batch_len < need {
            break;
          }
          last_raw_key.push(0);
          lower = last_raw_key;
        }
      }
    }

    let xml = render_list_object_versions(&ListVersionsXml {
      bucket,
      prefix,
      delimiter,
      key_marker,
      version_id_marker,
      next_key_marker: if is_truncated {
        next_key_marker.as_deref()
      } else {
        None
      },
      next_version_id_marker: if is_truncated {
        next_vid_marker.as_deref()
      } else {
        None
      },
      max_keys,
      is_truncated,
      url_encode,
      item_li: &item_li,
      common_prefix_li: &common_li,
    });
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/xml")
        .body(xml.into_bytes()),
    )
  }
}
