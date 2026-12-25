//! S3 `UploadPartCopy` (`PUT /{bucket}/{key}?partNumber={n}&uploadId={id}` with `x-amz-copy-source`).

use anydb_obj_s3::Placement;
use anydb_spi_kv::{CdcSource, KvStore};
use anydb_spi_obj::{ObjKey, ObjStore, ObjStreamStore};
use anydb_spi_tenant::{AuthSession, CapMask};
use hio::srv::{Ctx, Response, StatusCode};

use crate::{
  auth::{CAP_S3_READ, CAP_S3_WRITE, now_ms},
  checksum::{
    open_sse_c, open_sse_c_stored, parse_sse_c_headers, ssec_object_aad, ssec_part_aad,
    verify_ssec_object_headers,
  },
  error::{S3ErrCode, S3Error, S3Result},
  meta::{MultipartPartRecord, ObjectExtraMeta, S3Store, compute_etag_128, format_etag_str},
  multipart::{MAX_PART_NUMBER, PartTarget, apply_sse_headers},
  object::{check_read_preconditions, validate_object_key},
  object_copy::parse_copy_source,
  ssec_mp::{SsecChunkSpanReq, SsecObjLayout, read_range_vec, read_ssec_chunk_span},
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
  xml_version::render_copy_part_result,
};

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
  async fn read_ssec_copy_plain(
    &self,
    src_bucket_id: u64,
    src_key: &str,
    src_ex: &ObjectExtraMeta,
    ssec_key: &[u8; 32],
    expected_plain_len: u64,
    range_bounds: Option<(u64, u64)>,
  ) -> S3Result<Vec<u8>> {
    let obj_key = ObjKey::parse(&src_ex.obj_key)?;
    match self
      .probe_ssec_layout(&obj_key, src_ex.multipart_parts, expected_plain_len)
      .await?
    {
      SsecObjLayout::Chunked {
        chunk_plain_len,
        plain_len,
      } => {
        if plain_len == 0 {
          return Ok(Vec::new());
        }
        let (start, end) = range_bounds.unwrap_or((0, plain_len - 1));
        if start > end || end >= plain_len {
          return Err(S3Error::new(
            S3ErrCode::InvalidArgument,
            "copy source range out of SSECCK01 bounds",
          ));
        }
        let cap = usize::try_from(end - start + 1)
          .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "copy source range too large"))?;
        let mut out = Vec::with_capacity(cap);
        let base_aad = ssec_object_aad(src_bucket_id, src_key);
        read_ssec_chunk_span(
          &self.obj,
          &SsecChunkSpanReq {
            obj_key: &obj_key,
            ssec_key,
            aad: &base_aad,
            data_off: 0,
            chunk_plain_len,
            plain_len,
            p_start: start,
            p_end: end,
          },
          &mut out,
        )
        .await?;
        Ok(out)
      }
      SsecObjLayout::Multipart { upload_id, spans } => {
        let total_plain = spans
          .last()
          .map_or(0, |s| s.plain_off.saturating_add(s.plain_len));
        if total_plain == 0 {
          return Ok(Vec::new());
        }
        let (start, end) = range_bounds.unwrap_or((0, total_plain - 1));
        if start > end || end >= total_plain {
          return Err(S3Error::new(
            S3ErrCode::InvalidArgument,
            "copy source range out of SSECMP01 bounds",
          ));
        }
        let cap = usize::try_from(end - start + 1)
          .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "copy source range too large"))?;
        let mut out = Vec::with_capacity(cap);
        let first_idx = spans.partition_point(|s| s.plain_off.saturating_add(s.plain_len) <= start);
        for span in spans.iter().skip(first_idx) {
          if span.plain_off > end {
            break;
          }
          if span.plain_len == 0 {
            continue;
          }
          let p_start = start.saturating_sub(span.plain_off);
          let p_end = end.saturating_sub(span.plain_off).min(span.plain_len - 1);
          let part_aad = ssec_part_aad(src_bucket_id, &upload_id, span.part_num);
          if span.chunk_plain_len == 0 {
            let sealed = read_range_vec(
              &self.obj,
              &obj_key,
              span.data_off,
              span.stored_len,
              "short read on legacy SSE-C part",
            )
            .await?;
            let plain = open_sse_c(ssec_key, &part_aad, &sealed)?;
            let slice = plain
              .get(p_start as usize..=p_end as usize)
              .ok_or_else(|| {
                S3Error::new(
                  S3ErrCode::InvalidArgument,
                  "copy source part slice out of bounds",
                )
              })?;
            out.extend_from_slice(slice);
          } else {
            read_ssec_chunk_span(
              &self.obj,
              &SsecChunkSpanReq {
                obj_key: &obj_key,
                ssec_key,
                aad: &part_aad,
                data_off: span.data_off,
                chunk_plain_len: span.chunk_plain_len,
                plain_len: span.plain_len,
                p_start,
                p_end,
              },
              &mut out,
            )
            .await?;
          }
        }
        Ok(out)
      }
      SsecObjLayout::Legacy { .. } => {
        let raw_stored = self.obj.get(&obj_key).await?.data;
        let plain = open_sse_c_stored(
          ssec_key,
          src_bucket_id,
          src_key,
          src_ex.multipart_parts,
          &raw_stored,
        )?;
        match range_bounds {
          Some((start, end)) => plain
            .get(start as usize..=end as usize)
            .ok_or_else(|| S3Error::new(S3ErrCode::InvalidArgument, "copy source range invalid"))
            .map(ToOwned::to_owned),
          None => Ok(plain),
        }
      }
    }
  }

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
    let (src_bucket, src_key, src_vid) = parse_copy_source(copy_source)?;
    validate_object_key(&src_key)?;
    let src_action = if src_vid.is_some() {
      "s3:GetObjectVersion"
    } else {
      "s3:GetObject"
    };
    let src_res = self
      .authorize_object(
        session,
        &src_bucket,
        &src_key,
        src_action,
        CapMask::from_raw(CAP_S3_READ),
      )
      .await?;
    let dst_res = self
      .authorize_object(
        session,
        dst_bucket,
        dst_key,
        "s3:PutObject",
        CapMask::from_raw(CAP_S3_WRITE),
      )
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
    verify_ssec_object_headers(
      src_ssec.as_ref(),
      src_ex_opt.as_ref().map_or("", |e| e.sse_c_alg.as_str()),
      src_ex_opt.as_ref().map_or("", |e| e.sse_c_key_md5.as_str()),
      true,
    )?;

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

    let part_plain = if src_cur.placement == Placement::Inline {
      let plain = if let Some(sk) = &src_ssec {
        let mp_parts = src_ex_opt.as_ref().map_or(0, |e| e.multipart_parts);
        open_sse_c_stored(
          &sk.key,
          src_res.resource_id,
          &src_key,
          mp_parts,
          &src_cur.inline_data,
        )?
      } else {
        src_cur.inline_data.clone()
      };
      match range_bounds {
        Some((start, end)) => plain
          .get(start as usize..=end as usize)
          .ok_or_else(|| S3Error::new(S3ErrCode::InvalidArgument, "copy source range invalid"))?
          .to_vec(),
        None => plain,
      }
    } else if let Some(sk) = &src_ssec {
      let ex = src_ex_opt
        .as_ref()
        .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "missing source ObjectExtraMeta"))?;
      self
        .read_ssec_copy_plain(
          src_res.resource_id,
          &src_key,
          ex,
          &sk.key,
          src_cur.size_byte,
          range_bounds,
        )
        .await?
    } else {
      let ex = src_ex_opt
        .as_ref()
        .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "missing source ObjectExtraMeta"))?;
      let ok = ObjKey::parse(&ex.obj_key)?;
      match range_bounds {
        Some((start, end)) => {
          read_range_vec(
            &self.obj,
            &ok,
            start,
            end - start + 1,
            "short read on copy source range",
          )
          .await?
        }
        None => {
          read_range_vec(
            &self.obj,
            &ok,
            0,
            src_cur.size_byte,
            "short read on copy source",
          )
          .await?
        }
      }
    };

    let size_byte = part_plain.len() as u64;
    let (etag_hi, etag_lo) = compute_etag_128(&part_plain);
    let etag_str = format_etag_str(etag_hi, etag_lo, 0);
    let (inline_data, obj_key_str, new_ok, crc, stored_byte) = self
      .store_part_payload(
        session.tenant_id,
        dst_bucket_id,
        upload_id,
        part_number,
        dst_ssec.as_ref(),
        &part_plain,
      )
      .await?;

    let now = now_ms();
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
      stored_byte,
      updated_ms: now,
    };

    match self
      .commit_part_record(dst_bucket_id, upload_id, part_number, &part_rec)
      .await
    {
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
        Ok(apply_sse_headers(
          resp,
          &up.sse_alg,
          &up.sse_kms_key_id,
          &up.sse_c_alg,
          &up.sse_c_key_md5,
        ))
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
