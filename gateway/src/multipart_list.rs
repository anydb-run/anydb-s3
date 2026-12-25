//! S3 multipart listing (`ListParts` and `ListMultipartUploads`) with pagination and delimiters.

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
    MultipartPartRecord, MultipartUploadRecord, S3Store, decode_mp_part_num, mp_part_range,
    mp_upload_bucket_range,
  },
  object::validate_object_key,
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
  xml::{
    ListPartsXml, ListUploadsXml, PartXmlEntry, UploadXmlEntry, render_list_parts,
    render_list_uploads,
  },
};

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
    upload_id: &str,
    query: &QueryParams,
  ) -> S3Result<Response> {
    validate_object_key(key)?;
    let res = self
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_READ))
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

    let (start, end) = mp_part_range(bucket_id, upload_id);
    let kv = self.plane.store();
    let pairs = kv
      .scan(&KeyRange::forward(start, end, 10_001), None, None)
      .await?;
    let mut part_li = Vec::new();
    let mut is_truncated = false;
    let mut next_marker = None;
    for pair in pairs {
      let Some(part_num) = decode_mp_part_num(&pair.key) else {
        continue;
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
    let xml = render_list_parts(&ListPartsXml {
      bucket,
      key,
      upload_id,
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

  /// `GET /{bucket}?uploads` — lists in-flight multipart uploads inside `bucket`.
  pub async fn list_multipart_uploads(
    &self,
    session: &AuthSession,
    bucket: &str,
    query: &QueryParams,
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_READ))
      .await?;
    let prefix = query.get("prefix").unwrap_or("");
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

    let (start, end) = mp_upload_bucket_range(res.resource_id);
    let pairs = self
      .plane
      .store()
      .scan(&KeyRange::forward(start, end, 10_001), None, None)
      .await?;
    let mut rows: Vec<MultipartUploadRecord> = Vec::new();
    for pair in pairs {
      let rec: MultipartUploadRecord = icode::decode(&pair.val)
        .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt MultipartUploadRecord"))?;
      if rec.key.starts_with(prefix) {
        rows.push(rec);
      }
    }
    rows.sort_by(|a, b| {
      a.key
        .cmp(&b.key)
        .then_with(|| a.upload_id.cmp(&b.upload_id))
    });

    let mut upload_li = Vec::new();
    let mut common_li = Vec::new();
    let mut common_seen = HashSet::new();
    let mut is_truncated = false;
    let mut next_km: Option<String> = None;
    let mut next_uidm: Option<String> = None;

    for rec in rows {
      if let Some(km) = key_marker.filter(|s| !s.is_empty()) {
        match rec.key.as_str().cmp(km) {
          Ordering::Less => continue,
          Ordering::Equal => match upload_id_marker.filter(|s| !s.is_empty()) {
            Some(um) if rec.upload_id.as_str() <= um => continue,
            Some(_) => {}
            None => continue,
          },
          Ordering::Greater => {}
        }
      }
      if let Some(delim) = delimiter {
        let rest = &rec.key[prefix.len()..];
        if let Some(pos) = rest.find(delim) {
          let mut common = String::with_capacity(prefix.len() + pos + delim.len());
          common.push_str(prefix);
          common.push_str(&rest[..pos]);
          common.push_str(delim);
          if common_seen.insert(common.clone()) {
            if upload_li.len() + common_li.len() >= max_uploads {
              is_truncated = true;
              break;
            }
            next_km = Some(common.clone());
            next_uidm = None;
            common_li.push(common);
          }
          continue;
        }
      }
      if upload_li.len() + common_li.len() >= max_uploads {
        is_truncated = true;
        break;
      }
      next_km = Some(rec.key.clone());
      next_uidm = Some(rec.upload_id.clone());
      upload_li.push(UploadXmlEntry {
        key: rec.key,
        upload_id: rec.upload_id,
        created_ms: rec.created_ms,
      });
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
