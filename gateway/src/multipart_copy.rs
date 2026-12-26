//! S3 `UploadPartCopy` (`PUT /{bucket}/{key}?partNumber={n}&uploadId={id}` with `x-amz-copy-source`).

use anydb_base::crypto::ct_eq;
use anydb_obj_s3::INLINE_MAX_BYTE;
use anydb_spi_kv::{CdcSource, KvStore};
use anydb_spi_obj::{ObjStore, ObjStreamStore};
use anydb_spi_tenant::{AuthSession, CapMask};
use crc32c_simd::crc32c;
use hio::srv::{Ctx, Response, StatusCode};

use crate::{
  auth::{CAP_S3_READ, CAP_S3_WRITE, now_ms},
  checksum::{
    SSEC_CHUNK_BYTE, SseEnvScope, chunked_sealed_total_len, parse_sse_c_headers,
    seal_sse_c_chunked, sse_part_aad, verify_ssec_object_headers,
  },
  error::{S3ErrCode, S3Error, S3Result},
  meta::{
    BLOB_KIND_PART, MultipartPartRecord, S3Store, ScopedBlobCoord, SseCAlg, compute_etag_bytes,
    etag_bytes_from_halves, format_etag_bytes, format_upload_id, parse_upload_id,
  },
  multipart::{MAX_PART_NUMBER, PartTarget, apply_sse_headers},
  object::{check_read_preconditions, validate_object_key},
  object_copy::parse_copy_source,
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
      upload_id: upload_id_raw,
    } = target;
    validate_object_key(dst_key)?;
    if !(1..=MAX_PART_NUMBER).contains(&part_number) {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "partNumber must be between 1 and 10000",
      ));
    }
    let upload_id = parse_upload_id(upload_id_raw)?;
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

    let src_etag = format_etag_bytes(&src_cur.etag, src_cur.multipart_parts);
    if let Some(cond_resp) = check_read_preconditions(ctx, &src_etag, src_cur.updated_ms, true)? {
      return Ok(cond_resp);
    }

    let src_ssec = parse_sse_c_headers(ctx, true)?;
    verify_ssec_object_headers(
      src_ssec.as_ref(),
      src_ex_opt
        .as_ref()
        .map_or(SseCAlg::None, |e| e.sse.sse_c_alg()),
      src_ex_opt.as_ref().and_then(|e| e.sse.sse_c_key_md5()),
      true,
    )?;

    let dst_ssec = parse_sse_c_headers(ctx, false)?;
    let dst_enc_key: Option<[u8; 32]> = if !up.sse.sse_c_alg().is_none() {
      let valid = dst_ssec.as_ref().is_some_and(|dk| {
        up.sse
          .sse_c_key_md5()
          .is_some_and(|exp| ct_eq(&dk.key_md5_raw, &exp))
      });
      if !valid {
        return Err(S3Error::new(
          S3ErrCode::InvalidRequest,
          "missing or mismatched SSE-C headers for multipart upload",
        ));
      }
      dst_ssec.as_ref().map(|dk| dk.key)
    } else if dst_ssec.is_some() {
      return Err(S3Error::new(
        S3ErrCode::InvalidRequest,
        "SSE-C headers cannot be added to an unencrypted multipart upload",
      ));
    } else if !up.sse.sse_alg().is_none() {
      let dek = self.sse_provider.borrow().unwrap_dek(
        dst_bucket_id,
        up.sse.sse_alg(),
        up.sse.kms_key_id(),
        SseEnvScope::MultipartUpload {
          key: dst_key,
          upload_id,
        },
        up.sse.envelope_bytes().unwrap_or(&[]),
      )?;
      Some(*dek.as_bytes())
    } else {
      None
    };

    let src_cipher = self.resolve_read_cipher(
      src_res.resource_id,
      &src_key,
      &src_cur,
      src_ex_opt.as_ref(),
      src_ssec.as_ref(),
    )?;

    let range_bounds = match ctx.header("x-amz-copy-source-range") {
      Some(hdr) => Some(parse_copy_source_range(hdr, src_cur.size_byte)?),
      None => None,
    };
    let size_byte = match range_bounds {
      Some((start, end)) => end - start + 1,
      None => src_cur.size_byte,
    };
    let uid_str = format_upload_id(upload_id);
    let dst_aad = dst_enc_key.as_ref().map(|_| {
      sse_part_aad(
        dst_bucket_id,
        dst_key,
        up.sse.sse_alg(),
        up.sse.kms_key_id(),
        &uid_str,
        part_number,
      )
    });
    let dst_cipher_ref = dst_enc_key.as_ref().zip(dst_aad.as_deref());
    let dst_stored_len = if dst_enc_key.is_some() {
      chunked_sealed_total_len(size_byte, SSEC_CHUNK_BYTE as u32)?
    } else {
      size_byte
    };

    let mut source = self
      .prepare_reencrypt_source_range(
        src_res.resource_id,
        &src_key,
        &src_cur,
        src_ex_opt.as_ref(),
        src_cipher,
        range_bounds,
      )
      .await?;

    let (inline_data, blob_coord, new_ok, crc, stored_byte, etag) =
      if dst_stored_len <= INLINE_MAX_BYTE {
        let cap = usize::try_from(size_byte)
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "inline part length overflow"))?;
        let mut plain = Vec::with_capacity(cap);
        while let Some(chunk) = source.next_plain_chunk(self).await? {
          plain.extend_from_slice(&chunk);
        }
        if plain.len() as u64 != size_byte {
          return Err(S3Error::new(
            S3ErrCode::InternalError,
            "copy source inline plaintext length mismatch",
          ));
        }
        let etag = compute_etag_bytes(&plain);
        let stored = if let Some((enc_key, aad)) = dst_cipher_ref {
          seal_sse_c_chunked(enc_key, aad, &plain)?
        } else {
          plain
        };
        let crc = crc32c(&stored);
        let stored_len = stored.len() as u64;
        (stored, None, None, crc, stored_len, etag)
      } else {
        let part_seq = self.plane.alloc_global(b"s3_blob").await?;
        let coord = ScopedBlobCoord::new(
          session.tenant_id,
          dst_bucket_id,
          BLOB_KIND_PART,
          &format!("{uid_str}/{part_number}"),
          part_seq,
        );
        let ok = coord.to_obj_key()?;
        let stream_res = self
          .stream_reencrypt_to_obj(source, &ok, dst_cipher_ref, size_byte)
          .await;
        let ((ehi, elo), crc, stored_len) = match stream_res {
          Ok(res) => res,
          Err(err) => {
            self.delete_orphan_blobs(vec![ok]).await;
            return Err(err);
          }
        };
        let etag = etag_bytes_from_halves(ehi, elo);
        (Vec::new(), Some(coord), Some(ok), crc, stored_len, etag)
      };

    let etag_str = format_etag_bytes(&etag, 0);

    let now = now_ms();
    let part_rec = MultipartPartRecord {
      part_number,
      size_byte,
      etag,
      crc32c: crc,
      checksum: None,
      blob_coord,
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
        if let Some(sv) = src_ex_opt.as_ref().and_then(|e| {
          e.stored_version(src_cur.updated_ms, src_cur.version_seq)
            .format_http()
        }) {
          resp = resp.header("x-amz-copy-source-version-id", sv);
        }
        Ok(apply_sse_headers(
          resp,
          up.sse.sse_alg(),
          up.sse.kms_key_id(),
          up.sse.sse_c_alg(),
          up.sse.sse_c_key_md5(),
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
