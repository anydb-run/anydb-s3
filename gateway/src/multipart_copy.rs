//! S3 `UploadPartCopy` (`PUT /{bucket}/{key}?partNumber={n}&uploadId={id}` with `x-amz-copy-source`).

use anydb_obj_s3::{INLINE_MAX_BYTE, Placement};
use anydb_spi_kv::{CdcSource, KvStore, KvTxn};
use anydb_spi_obj::{ObjKey, ObjStore, ObjStreamStore, RangeSpec};
use anydb_spi_tenant::{AuthSession, CapMask};
use crc32c_simd::crc32c;
use hio::srv::{Ctx, Response, StatusCode};

use crate::{
  auth::{CAP_S3_READ, CAP_S3_WRITE, QueryParams, now_ms, percent_decode},
  checksum::{open_sse_c_stored, parse_sse_c_headers, seal_sse_c, ssec_part_aad},
  error::{S3ErrCode, S3Error, S3Result},
  meta::{
    MultipartPartRecord, ObjectExtraMeta, S3Store, compute_etag_128, format_etag_str, mp_part_key,
    mp_upload_key, push_unique_fence, scoped_obj_key,
  },
  multipart::{MAX_PART_NUMBER, PartTarget},
  object::validate_object_key,
  object_version::check_read_preconditions,
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
  xml_version::render_copy_part_result,
};

fn parse_copy_source_hdr(raw: &str) -> S3Result<(String, String, Option<String>)> {
  let trimmed = raw.trim().strip_prefix('/').unwrap_or(raw.trim());
  let (path_part, qs_part) = match trimmed.split_once('?') {
    Some((p, q)) => (p, Some(q)),
    None => (trimmed, None),
  };
  let (sb, sk) = path_part
    .split_once('/')
    .ok_or_else(|| S3Error::new(S3ErrCode::InvalidArgument, "malformed x-amz-copy-source"))?;
  let src_bucket = percent_decode(sb)?;
  let src_key = percent_decode(sk)?;
  validate_object_key(&src_key)?;
  let src_vid = match qs_part {
    Some(q) => QueryParams::parse(q)?.get("versionId").map(str::to_owned),
    None => None,
  };
  Ok((src_bucket, src_key, src_vid))
}

fn parse_copy_source_range(raw: &str, total: u64) -> S3Result<(u64, u64)> {
  let spec = raw.trim().strip_prefix("bytes=").ok_or_else(|| {
    S3Error::new(
      S3ErrCode::InvalidArgument,
      "invalid x-amz-copy-source-range",
    )
  })?;
  let (s_str, e_str) = spec.split_once('-').ok_or_else(|| {
    S3Error::new(
      S3ErrCode::InvalidArgument,
      "invalid x-amz-copy-source-range",
    )
  })?;
  let start = s_str.trim().parse::<u64>().map_err(|_| {
    S3Error::new(
      S3ErrCode::InvalidArgument,
      "invalid copy source range start",
    )
  })?;
  let end = e_str
    .trim()
    .parse::<u64>()
    .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "invalid copy source range end"))?;
  if start > end || end >= total {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "x-amz-copy-source-range out of object bounds",
    ));
  }
  Ok((start, end))
}

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Store<B, O, S, L>
{
  /// `PUT /{bucket}/{key}?partNumber={n}&uploadId={id}` with `x-amz-copy-source`.
  pub async fn upload_part_copy<G>(
    &self,
    ctx: &Ctx<G>,
    session: &AuthSession,
    target: PartTarget<'_>,
    copy_source: &str,
  ) -> S3Result<Response> {
    let PartTarget {
      bucket: dst_bucket,
      key: dst_key,
      part_number,
      upload_id,
    } = target;
    validate_object_key(dst_key)?;
    if !(1..=MAX_PART_NUMBER).contains(&part_number) {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "partNumber must be between 1 and 10000",
      ));
    }
    let (src_bucket, src_key, src_vid) = parse_copy_source_hdr(copy_source)?;
    let src_res = self
      .authorize_bucket(session, &src_bucket, CapMask::from_raw(CAP_S3_READ))
      .await?;
    let dst_res = self
      .authorize_bucket(session, dst_bucket, CapMask::from_raw(CAP_S3_WRITE))
      .await?;
    let dst_bucket_id = dst_res.resource_id;
    let up = self.load_upload(dst_bucket_id, upload_id, dst_key).await?;

    let Some((src_cur, src_ex_opt, is_dm)) = self
      .load_object_by_version(src_res.resource_id, &src_key, src_vid.as_deref())
      .await?
    else {
      return Err(S3Error::new(
        S3ErrCode::NoSuchKey,
        "copy source does not exist",
      ));
    };
    if is_dm {
      return Err(S3Error::new(
        S3ErrCode::NoSuchKey,
        "copy source resolves to a delete marker",
      ));
    }

    let src_etag = src_ex_opt.as_ref().map_or_else(
      || format!("{:016x}", src_cur.etag),
      ObjectExtraMeta::etag_str,
    );
    if let Some(cond_resp) = check_read_preconditions(ctx, &src_etag, src_cur.updated_ms, true)? {
      return Ok(cond_resp);
    }

    let src_ssec = parse_sse_c_headers(ctx, true)?;
    let src_ssec_md5 = src_ex_opt.as_ref().map_or("", |e| e.sse_c_key_md5.as_str());
    if !src_ssec_md5.is_empty() {
      match &src_ssec {
        Some(sk) if sk.key_md5_b64 == src_ssec_md5 => {}
        _ => {
          return Err(S3Error::new(
            S3ErrCode::InvalidRequest,
            "missing or mismatched SSE-C headers for copy source",
          ));
        }
      }
    }

    let dst_ssec = parse_sse_c_headers(ctx, false)?;
    if !up.sse_c_alg.is_empty() {
      match &dst_ssec {
        Some(dk) if dk.key_md5_b64 == up.sse_c_key_md5 => {}
        _ => {
          return Err(S3Error::new(
            S3ErrCode::InvalidRequest,
            "missing or mismatched SSE-C headers for multipart upload",
          ));
        }
      }
    } else if dst_ssec.is_some() {
      return Err(S3Error::new(
        S3ErrCode::InvalidRequest,
        "SSE-C headers cannot be added to an unencrypted multipart upload",
      ));
    }

    let range_bounds = match ctx.header("x-amz-copy-source-range") {
      Some(hdr) => Some(parse_copy_source_range(hdr, src_cur.size_byte)?),
      None => None,
    };

    let part_plain = if src_ssec.is_some() || src_cur.placement == Placement::Inline {
      let raw_stored = if src_cur.placement == Placement::Inline {
        src_cur.inline_data.clone()
      } else {
        let ex = src_ex_opt.as_ref().ok_or_else(|| {
          S3Error::new(S3ErrCode::InternalError, "missing source ObjectExtraMeta")
        })?;
        let ok = ObjKey::parse(&ex.obj_key)?;
        self.obj.get(&ok).await?.data
      };
      let plain = if let Some(sk) = &src_ssec {
        let mp_parts = src_ex_opt.as_ref().map_or(0, |e| e.multipart_parts);
        open_sse_c_stored(
          &sk.key,
          src_res.resource_id,
          &src_key,
          mp_parts,
          &raw_stored,
        )?
      } else {
        raw_stored
      };
      match range_bounds {
        Some((start, end)) => plain
          .get(start as usize..=end as usize)
          .ok_or_else(|| S3Error::new(S3ErrCode::InvalidArgument, "copy source range invalid"))?
          .to_vec(),
        None => plain,
      }
    } else {
      let ex = src_ex_opt
        .as_ref()
        .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "missing source ObjectExtraMeta"))?;
      let ok = ObjKey::parse(&ex.obj_key)?;
      match range_bounds {
        Some((start, end)) => {
          let len = u32::try_from(end - start + 1)
            .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "copy source range too large"))?;
          self
            .obj
            .range_read(&ok, RangeSpec { off: start, len })
            .await?
        }
        None => self.obj.get(&ok).await?.data,
      }
    };

    let size_byte = part_plain.len() as u64;
    let (etag_hi, etag_lo) = compute_etag_128(&part_plain);
    let etag_str = format_etag_str(etag_hi, etag_lo, 0);

    let sealed_buf;
    let stored_bytes: &[u8] = if let Some(dk) = &dst_ssec {
      sealed_buf = seal_sse_c(
        &dk.key,
        &ssec_part_aad(dst_bucket_id, upload_id, part_number),
        &part_plain,
      )?;
      &sealed_buf
    } else {
      &part_plain
    };

    let crc = crc32c(stored_bytes);
    let now = now_ms();
    let (inline_data, obj_key_str, new_ok) = if stored_bytes.len() as u64 <= INLINE_MAX_BYTE {
      (stored_bytes.to_vec(), String::new(), None)
    } else {
      let part_seq = self.plane.alloc_global(b"s3_blob").await?;
      let ok = scoped_obj_key(
        session.tenant_id,
        dst_bucket_id,
        "mp",
        &format!("{upload_id}/{part_number}"),
        part_seq,
      )?;
      let verified = self.store_large_payload(&ok, stored_bytes).await?;
      if verified != crc {
        return Err(S3Error::new(
          S3ErrCode::InternalError,
          "copied part CRC32C verification mismatch",
        ));
      }
      (Vec::new(), ok.as_str().to_owned(), Some(ok))
    };

    let part_rec = MultipartPartRecord {
      part_number,
      size_byte,
      etag_hi,
      etag_lo,
      crc32c: crc,
      checksum_alg: 0,
      checksum_b64: String::new(),
      obj_key: obj_key_str,
      inline_data,
      updated_ms: now,
    };

    let kv = self.plane.store();
    let pkey = mp_part_key(dst_bucket_id, upload_id, part_number);
    let commit_res: S3Result<Option<ObjKey>> = async {
      let mut txn = kv.begin(None).await?;
      let mut fence_li = Vec::new();
      let prev_ok = match txn.get(&pkey, None).await? {
        Some(raw) => {
          let prev: MultipartPartRecord = icode::decode(&raw)
            .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt MultipartPartRecord"))?;
          if prev.obj_key.is_empty() {
            None
          } else {
            Some(ObjKey::parse(&prev.obj_key)?)
          }
        }
        None => None,
      };
      let _up_still = txn
        .get(&mp_upload_key(dst_bucket_id, upload_id), None)
        .await?
        .ok_or_else(|| {
          S3Error::new(
            S3ErrCode::NoSuchUpload,
            "multipart upload aborted or completed",
          )
        })?;
      push_unique_fence(kv, &mut fence_li, &pkey)?;
      txn.put(pkey, icode::encode(&part_rec))?;
      txn.commit(&fence_li, None).await?;
      Ok(prev_ok)
    }
    .await;

    match commit_res {
      Ok(old_ok) => {
        if let Some(ok) = old_ok {
          self.delete_orphan_blobs(vec![ok]).await;
        }
        let xml = render_copy_part_result(now, &etag_str);
        let mut resp = Response::new(StatusCode::OK)
          .header("content-type", "application/xml")
          .body(xml.into_bytes());
        if let Some(sv) = src_ex_opt.as_ref().filter(|e| !e.version_id.is_empty()) {
          resp = resp.header("x-amz-copy-source-version-id", sv.version_id.clone());
        }
        if !up.sse_alg.is_empty() {
          resp = resp.header("x-amz-server-side-encryption", up.sse_alg);
        }
        if !up.sse_c_alg.is_empty() {
          resp = resp
            .header(
              "x-amz-server-side-encryption-customer-algorithm",
              up.sse_c_alg,
            )
            .header(
              "x-amz-server-side-encryption-customer-key-md5",
              up.sse_c_key_md5,
            );
        }
        Ok(resp)
      }
      Err(err) => {
        if let Some(ok) = new_ok {
          self.delete_orphan_blobs(vec![ok]).await;
        }
        Err(err)
      }
    }
  }
}
