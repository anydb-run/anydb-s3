//! S3 multipart listing (`ListParts` and `ListMultipartUploads`) with `O(K log N)` prefix skip-scan.

use core::cmp::Ordering;

use anydb_spi_kv::{CdcSource, KeyRange, KvStore};
use anydb_spi_obj::{ObjStore, ObjStreamStore};
use anydb_spi_tenant::{AuthSession, CapMask};
use hio::srv::{Response, StatusCode};
use ihash::{HashSet, HashSetExt};

use crate::{
  auth::{CAP_S3_READ, QueryParams},
  error::{S3ErrCode, S3Error, S3Result},
  meta::{
    MultipartPartRecord, S3Store, decode_mp_part_num, decode_mp_upload_index_key, format_upload_id,
    mp_part_key, mp_part_range, mp_upload_index_bucket_range, mp_upload_index_key_start,
    mp_upload_index_prefix_bounds, parse_upload_id,
  },
  object::validate_object_key,
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
  xml::{
    ListPartsXml, ListUploadsXml, PartXmlEntry, UploadXmlEntry, render_list_parts,
    render_list_uploads,
  },
};

const SCAN_BATCH_CAP: usize = 128;

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Store<B, O, S, L>
{
  /// `GET /{bucket}/{key}?uploadId={id}` — lists uploaded parts for an active multipart upload.
  pub async fn list_parts(
    &self,
    session: &AuthSession,
    bucket: &str,
    key: &str,
    upload_id_raw: &str,
    query: &QueryParams,
  ) -> S3Result<Response> {
    validate_object_key(key)?;
    let upload_id = parse_upload_id(upload_id_raw)?;
    let res = self
      .authorize_object(
        session,
        bucket,
        key,
        "s3:ListMultipartUploadParts",
        CapMask::from_raw(CAP_S3_READ),
      )
      .await?;
    let bucket_id = res.resource_id;
    let _up = self.load_upload(bucket_id, upload_id, key).await?;

    let marker = match query.get("part-number-marker") {
      Some(v) => v
        .parse::<u32>()
        .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "invalid part-number-marker"))?,
      None => 0,
    };
    let max_parts = match query.get("max-parts") {
      Some(v) => v
        .parse::<usize>()
        .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "invalid max-parts"))?
        .min(1_000),
      None => 1_000,
    };

    let mut part_li = Vec::new();
    let mut is_truncated = false;
    let mut next_marker = None;
    if max_parts > 0
      && let Some(start_part) = marker.checked_add(1)
    {
      let start = mp_part_key(bucket_id, upload_id, start_part);
      let (_, end) = mp_part_range(bucket_id, upload_id);
      let pairs = self
        .plane
        .store()
        .scan(&KeyRange::forward(start, end, max_parts + 1), None, None)
        .await?;
      for pair in pairs {
        let Some(part_num) = decode_mp_part_num(&pair.key) else {
          return Err(S3Error::new(
            S3ErrCode::InternalError,
            "corrupt MultipartPart key",
          ));
        };
        if part_num <= marker {
          continue;
        }
        if part_li.len() >= max_parts {
          is_truncated = true;
          next_marker = part_li.last().map(|p: &PartXmlEntry| p.part_number);
          break;
        }
        let rec: MultipartPartRecord = icode::decode(&pair.val)
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt MultipartPartRecord"))?;
        part_li.push(PartXmlEntry {
          part_number: rec.part_number,
          updated_ms: rec.updated_ms,
          etag: rec.etag_str(),
          size_byte: rec.size_byte,
        });
      }
    }

    let upload_id_str = format_upload_id(upload_id);
    let xml = render_list_parts(&ListPartsXml {
      bucket,
      key,
      upload_id: &upload_id_str,
      part_number_marker: marker,
      max_parts,
      is_truncated,
      next_marker,
      part_li: &part_li,
    });
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/xml")
        .body(xml.into_bytes()),
    )
  }

  /// `GET /{bucket}?uploads` — lists in-flight multipart uploads with `O(K log N)` prefix skip-scan.
  pub async fn list_multipart_uploads(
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
        "s3:ListBucketMultipartUploads",
        Some(prefix),
        CapMask::from_raw(CAP_S3_READ),
      )
      .await?;
    let bucket_id = res.resource_id;
    let delimiter = query.get("delimiter");
    if let Some(delim) = delimiter
      && (delim.is_empty() || delim.as_bytes().contains(&0))
    {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "invalid delimiter parameter",
      ));
    }
    let key_marker = query.get("key-marker");
    let upload_id_marker = query.get("upload-id-marker");
    let uid_marker = match key_marker
      .filter(|s| !s.is_empty())
      .and(upload_id_marker.filter(|s| !s.is_empty()))
    {
      Some(m) => Some(parse_upload_id(m)?),
      None => None,
    };
    let max_uploads = match query.get("max-uploads") {
      Some(v) => v
        .parse::<usize>()
        .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "invalid max-uploads"))?
        .min(1_000),
      None => 1_000,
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

    let mut upload_li = Vec::new();
    let mut common_li = Vec::new();
    let mut common_seen = HashSet::new();
    let mut is_truncated = false;
    let mut next_km: Option<String> = None;
    let mut next_uidm: Option<String> = None;

    if max_uploads > 0 {
      let kv = self.plane.store();
      let (bucket_start, bucket_end) = mp_upload_index_bucket_range(bucket_id);
      let mut lower = match key_marker.filter(|s| !s.is_empty()) {
        Some(km) => {
          if let Some(delim) = delimiter
            && km.ends_with(delim)
            && let Some((_, end)) = mp_upload_index_prefix_bounds(bucket_id, km)
          {
            end
          } else {
            mp_upload_index_key_start(bucket_id, km)
          }
        }
        None if !prefix.is_empty() => mp_upload_index_prefix_bounds(bucket_id, prefix)
          .map_or_else(|| mp_upload_index_key_start(bucket_id, prefix), |(s, _)| s),
        None => bucket_start.clone(),
      };
      if lower < bucket_start {
        lower = bucket_start;
      }

      'outer: loop {
        if lower >= bucket_end {
          break;
        }
        let need = max_uploads
          .saturating_sub(upload_li.len() + common_li.len())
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
          let Some((row_bid, key, upload_id)) = decode_mp_upload_index_key(&pair.key) else {
            return Err(S3Error::new(
              S3ErrCode::InternalError,
              "corrupt MultipartUploadIndex key",
            ));
          };
          if row_bid != bucket_id || !key.starts_with(prefix) {
            break 'outer;
          }
          if let Some(km) = key_marker.filter(|s| !s.is_empty()) {
            match key.as_str().cmp(km) {
              Ordering::Less => continue,
              Ordering::Equal => match uid_marker {
                Some(um) if upload_id <= um => continue,
                Some(_) => {}
                None => continue,
              },
              Ordering::Greater => {}
            }
          }
          if let Some(delim) = delimiter {
            let rest = &key[prefix.len()..];
            if let Some(pos) = rest.find(delim) {
              let mut common = String::with_capacity(prefix.len() + pos + delim.len());
              common.push_str(prefix);
              common.push_str(&rest[..pos]);
              common.push_str(delim);
              if common_seen.insert(common.clone()) {
                if upload_li.len() + common_li.len() >= max_uploads {
                  is_truncated = true;
                  break 'outer;
                }
                next_km = Some(common.clone());
                next_uidm = None;
                common_li.push(common.clone());
              }
              let skip = mp_upload_index_prefix_bounds(bucket_id, &common)
                .map_or_else(Vec::new, |(_, end)| end);
              if skip.is_empty() || skip >= bucket_end {
                break 'outer;
              }
              if upload_li.len() + common_li.len() >= max_uploads {
                let probe = kv
                  .scan(&KeyRange::forward(skip, bucket_end.clone(), 1), None, None)
                  .await?;
                is_truncated = probe.into_iter().any(|p| {
                  matches!(
                    decode_mp_upload_index_key(&p.key),
                    Some((b, k, _)) if b == bucket_id && k.starts_with(prefix)
                  )
                });
                break 'outer;
              }
              lower = skip;
              advanced_by_skip = true;
              break;
            }
          }
          if upload_li.len() + common_li.len() >= max_uploads {
            is_truncated = true;
            break 'outer;
          }
          let created_bytes: [u8; 8] = pair.val.as_slice().try_into().map_err(|_| {
            S3Error::new(
              S3ErrCode::InternalError,
              "corrupt MultipartUploadIndex value",
            )
          })?;
          let created_ms = u64::from_be_bytes(created_bytes);
          let upload_id_str = format_upload_id(upload_id);
          next_km = Some(key.clone());
          next_uidm = Some(upload_id_str.clone());
          upload_li.push(UploadXmlEntry {
            key,
            upload_id: upload_id_str,
            created_ms,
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

    let xml = render_list_uploads(&ListUploadsXml {
      bucket,
      prefix,
      delimiter,
      key_marker,
      upload_id_marker,
      next_key_marker: if is_truncated {
        next_km.as_deref()
      } else {
        None
      },
      next_upload_id_marker: if is_truncated {
        next_uidm.as_deref()
      } else {
        None
      },
      max_uploads,
      is_truncated,
      url_encode,
      upload_li: &upload_li,
      common_prefix_li: &common_li,
    });
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/xml")
        .body(xml.into_bytes()),
    )
  }
}
