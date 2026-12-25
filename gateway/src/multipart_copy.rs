//! S3 `UploadPartCopy` (`PUT /{bucket}/{key}?partNumber={n}&uploadId={id}` with `x-amz-copy-source`).

use anydb_obj_s3::Placement;
use anydb_spi_kv::{CdcSource, KvStore};
use anydb_spi_obj::{ObjKey, ObjStore, ObjStreamStore};
use anydb_spi_tenant::{AuthSession, CapMask};
use hio::srv::{Ctx, Response, StatusCode};

use crate::{
  auth::{CAP_S3_READ, CAP_S3_WRITE, now_ms},
  checksum::{
    SSEC_CHUNK_HDR_LEN, SSEC_CHUNK_MAGIC, SSEC_SEALED_OVERHEAD, decode_ssec_chunk_header,
    open_sse_c, open_sse_c_chunk, open_sse_c_stored, parse_sse_c_headers, ssec_object_aad,
    ssec_part_aad,
  },
  error::{S3ErrCode, S3Error, S3Result},
  meta::{MultipartPartRecord, ObjectExtraMeta, S3Store, compute_etag_128, format_etag_str},
  multipart::{MAX_PART_NUMBER, PartTarget, apply_sse_headers},
  object::{check_read_preconditions, validate_object_key},
  object_copy::parse_copy_source,
  ssec_mp::{SSEC_MP_MAGIC, read_range_checked_with, read_range_vec},
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
  xml_version::render_copy_part_result,
};

struct SsecChunkCopyReq<'a> {
  obj_key: &'a ObjKey,
  ssec_key: &'a [u8; 32],
  base_aad: &'a [u8],
  data_off: u64,
  chunk_plain_len: u32,
  plain_len: u64,
  start: u64,
  end: u64,
}

async fn read_ssec_chunk_span<O: ObjStore>(
  obj: &O,
  req: &SsecChunkCopyReq<'_>,
  out: &mut Vec<u8>,
) -> S3Result<()> {
  if req.plain_len == 0 || req.start > req.end {
    return Ok(());
  }
  let c = u64::from(req.chunk_plain_len);
  if c == 0 {
    return Err(S3Error::new(
      S3ErrCode::InternalError,
      "zero SSECCK01 chunk size",
    ));
  }
  let stride = (SSEC_SEALED_OVERHEAD as u64).saturating_add(c);
  let first_chunk = req.start / c;
  let last_chunk = req.end / c;
  for idx in first_chunk..=last_chunk {
    let chunk_off = req
      .data_off
      .saturating_add(SSEC_CHUNK_HDR_LEN as u64)
      .saturating_add(idx.saturating_mul(stride));
    let expect_plain = req.plain_len.saturating_sub(idx.saturating_mul(c)).min(c) as usize;
    let need = u32::try_from(SSEC_SEALED_OVERHEAD + expect_plain)
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "SSE-C chunk size overflow"))?;
    let sealed = read_range_checked_with(
      obj,
      req.obj_key,
      chunk_off,
      need,
      "short read on SSE-C copy source chunk",
    )
    .await?;
    let plain_chunk = open_sse_c_chunk(req.ssec_key, req.base_aad, idx, &sealed)?;
    let chunk_base = idx.saturating_mul(c);
    let lo = req.start.saturating_sub(chunk_base) as usize;
    let hi = (req.end + 1)
      .saturating_sub(chunk_base)
      .min(plain_chunk.len() as u64) as usize;
    if lo < hi {
      let slice = plain_chunk
        .get(lo..hi)
        .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "SSE-C chunk slice out of bounds"))?;
      out.extend_from_slice(slice);
    }
  }
  Ok(())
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
  async fn read_ssec_copy_plain(
    &self,
    src_bucket_id: u64,
    src_key: &str,
    src_ex: &ObjectExtraMeta,
    ssec_key: &[u8; 32],
    range_bounds: Option<(u64, u64)>,
  ) -> S3Result<Vec<u8>> {
    let obj_key = ObjKey::parse(&src_ex.obj_key)?;
    let obj_meta = self.obj.head(&obj_key).await?;
    let peek_len = u32::try_from(obj_meta.size_byte.min(SSEC_CHUNK_HDR_LEN as u64))
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "SSE-C peek length overflow"))?;
    let hdr = if peek_len > 0 {
      read_range_checked_with(
        &self.obj,
        &obj_key,
        0,
        peek_len,
        "short read on SSE-C header",
      )
      .await?
    } else {
      Vec::new()
    };

    if hdr.starts_with(SSEC_CHUNK_MAGIC) {
      let (chunk_plain_len, plain_len) = decode_ssec_chunk_header(&hdr)?;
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
        &SsecChunkCopyReq {
          obj_key: &obj_key,
          ssec_key,
          base_aad: &base_aad,
          data_off: 0,
          chunk_plain_len,
          plain_len,
          start,
          end,
        },
        &mut out,
      )
      .await?;
      return Ok(out);
    }

    if src_ex.multipart_parts > 0 && hdr.starts_with(SSEC_MP_MAGIC) {
      let (upload_id, spans) = self
        .load_ssec_mp_manifest(&obj_key, obj_meta.size_byte)
        .await?;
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
            &SsecChunkCopyReq {
              obj_key: &obj_key,
              ssec_key,
              base_aad: &part_aad,
              data_off: span.data_off,
              chunk_plain_len: span.chunk_plain_len,
              plain_len: span.plain_len,
              start: p_start,
              end: p_end,
            },
            &mut out,
          )
          .await?;
        }
      }
      return Ok(out);
    }

    // Legacy non-chunked out-of-line SSE-C fallback.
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
        .read_ssec_copy_plain(src_res.resource_id, &src_key, ex, &sk.key, range_bounds)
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
