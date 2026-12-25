//! S3 multipart upload lifecycle (`?uploads`, `?partNumber=&uploadId=`, abort).

use anydb_obj_s3::INLINE_MAX_BYTE;
use anydb_spi_kv::{CdcSource, KvErr, KvStore, KvTxn, LockMode, LockWaitPolicy, WriteCond};
use anydb_spi_obj::{MAX_SMALL_OBJ_BYTE, ObjKey, ObjStore, ObjStreamStore};
use anydb_spi_tenant::{AuthSession, CapMask};
use anydb_spi_type::{EngineId, TenantId};
use crc32c_simd::crc32c;
use hio::srv::{Ctx, Response, StatusCode};

use crate::{
  auth::{CAP_S3_WRITE, now_ms},
  checksum::{
    S3ChecksumAlg, SSEC_CHUNK_BYTE, SseCustomerKey, apply_checksum_header, parse_sse_c_headers,
    seal_sse_c_chunked, ssec_chunked_total_len, ssec_part_aad,
  },
  error::{S3ErrCode, S3Error, S3Result},
  meta::{
    DEFAULT_BUCKET_NS, MultipartPartRecord, MultipartUploadRecord, S3Store,
    bucket_lifecycle_lock_key, cleanup_upload_key, format_etag_str, mp_part_key,
    mp_upload_index_key, mp_upload_key, push_unique_fence, scoped_obj_key,
  },
  object::validate_object_key,
  object_stream::{IngestStreamReq, IngestedPayload, StreamBlobTarget},
  object_version::extract_put_headers,
  sigv4_chunked::ReqPayloadStream,
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
  xml::render_create_multipart,
};

pub(crate) const MAX_PART_NUMBER: u32 = 10_000;

/// Target coordinates for uploading or copying a single multipart part.
pub struct PartTarget<'a> {
  pub bucket: &'a str,
  pub key: &'a str,
  pub part_number: u32,
  pub upload_id: &'a str,
}

pub(crate) fn apply_sse_headers(
  mut resp: Response,
  sse_alg: &str,
  sse_kms_key_id: &str,
  sse_c_alg: &str,
  sse_c_key_md5: &str,
) -> Response {
  if !sse_alg.is_empty() {
    resp = resp.header("x-amz-server-side-encryption", sse_alg.to_owned());
    if !sse_kms_key_id.is_empty() {
      resp = resp.header(
        "x-amz-server-side-encryption-aws-kms-key-id",
        sse_kms_key_id.to_owned(),
      );
    }
  }
  if !sse_c_alg.is_empty() {
    resp = resp
      .header(
        "x-amz-server-side-encryption-customer-algorithm",
        sse_c_alg.to_owned(),
      )
      .header(
        "x-amz-server-side-encryption-customer-key-md5",
        sse_c_key_md5.to_owned(),
      );
  }
  resp
}

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Store<B, O, S, L>
{
  pub(crate) async fn load_upload(
    &self,
    bucket_id: u64,
    upload_id: &str,
    expected_key: &str,
  ) -> S3Result<MultipartUploadRecord> {
    let ukey = mp_upload_key(bucket_id, upload_id);
    let Some(raw) = self.plane.store().get(&ukey, None, None).await? else {
      return Err(S3Error::new(
        S3ErrCode::NoSuchUpload,
        "multipart upload does not exist",
      ));
    };
    let rec: MultipartUploadRecord = icode::decode(&raw)
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt MultipartUploadRecord"))?;
    if rec.key != expected_key {
      return Err(S3Error::new(
        S3ErrCode::NoSuchUpload,
        "uploadId does not match object key",
      ));
    }
    Ok(rec)
  }

  /// Stores a single multipart part payload inline or into `ObjStore`, applying chunked SSE-C when requested.
  pub(crate) async fn store_part_payload(
    &self,
    tenant_id: TenantId,
    bucket_id: u64,
    upload_id: &str,
    part_number: u32,
    ssec: Option<&SseCustomerKey>,
    data: &[u8],
  ) -> S3Result<(Vec<u8>, String, Option<ObjKey>, u32, u64)> {
    if let Some(sk) = ssec {
      let aad = ssec_part_aad(bucket_id, upload_id, part_number);
      let est_len = ssec_chunked_total_len(data.len() as u64, SSEC_CHUNK_BYTE);
      if est_len <= INLINE_MAX_BYTE {
        let sealed = seal_sse_c_chunked(&sk.key, &aad, data)?;
        let crc = crc32c(&sealed);
        let stored_len = sealed.len() as u64;
        return Ok((sealed, String::new(), None, crc, stored_len));
      }
      let part_seq = self.plane.alloc_global(b"s3_blob").await?;
      let ok = scoped_obj_key(
        tenant_id,
        bucket_id,
        "mp",
        &format!("{upload_id}/{part_number}"),
        part_seq,
      )?;
      let res = if est_len <= MAX_SMALL_OBJ_BYTE as u64 {
        let sealed = seal_sse_c_chunked(&sk.key, &aad, data)?;
        let vcrc = self.store_large_payload(&ok, &sealed).await?;
        Ok((vcrc, sealed.len() as u64))
      } else {
        self.store_sse_c_stream(&ok, &sk.key, &aad, data).await
      };
      return match res {
        Ok((crc, stored_len)) => Ok((
          Vec::new(),
          ok.as_str().to_owned(),
          Some(ok),
          crc,
          stored_len,
        )),
        Err(err) => {
          self.delete_orphan_blobs(vec![ok]).await;
          Err(err)
        }
      };
    }

    let crc = crc32c(data);
    let stored_len = data.len() as u64;
    if stored_len <= INLINE_MAX_BYTE {
      return Ok((data.to_vec(), String::new(), None, crc, stored_len));
    }
    let part_seq = self.plane.alloc_global(b"s3_blob").await?;
    let ok = scoped_obj_key(
      tenant_id,
      bucket_id,
      "mp",
      &format!("{upload_id}/{part_number}"),
      part_seq,
    )?;
    match self.store_large_payload(&ok, data).await {
      Ok(verified) if verified == crc => Ok((
        Vec::new(),
        ok.as_str().to_owned(),
        Some(ok),
        crc,
        stored_len,
      )),
      Ok(_) => {
        self.delete_orphan_blobs(vec![ok]).await;
        Err(S3Error::new(
          S3ErrCode::InternalError,
          "part CRC32C verification mismatch",
        ))
      }
      Err(err) => {
        self.delete_orphan_blobs(vec![ok]).await;
        Err(err)
      }
    }
  }

  /// Commits a `MultipartPartRecord` under a shared upload lock so abort/complete never races part writes.
  pub(crate) async fn commit_part_record(
    &self,
    bucket_id: u64,
    upload_id: &str,
    part_number: u32,
    part_rec: &MultipartPartRecord,
  ) -> S3Result<Option<ObjKey>> {
    let kv = self.plane.store();
    let ukey = mp_upload_key(bucket_id, upload_id);
    let pkey = mp_part_key(bucket_id, upload_id, part_number);
    for attempt in 0..32_usize {
      let mut txn = kv.begin(None).await?;
      if let Err(err) = txn
        .lock_keys(
          &[ukey.as_slice()],
          LockMode::Shared,
          LockWaitPolicy::Block,
          None,
        )
        .await
      {
        let _ = txn.rollback().await;
        return Err(err.into());
      }
      let latest_up = match txn.get(&ukey, None).await {
        Ok(val) => val,
        Err(err) => {
          let _ = txn.rollback().await;
          return Err(err.into());
        }
      };
      let Some(raw_up) = latest_up else {
        let _ = txn.rollback().await;
        return Err(S3Error::new(
          S3ErrCode::NoSuchUpload,
          "multipart upload aborted or completed",
        ));
      };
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
      push_unique_fence(kv, &mut fence_li, &ukey)?;
      push_unique_fence(kv, &mut fence_li, &pkey)?;
      txn.put_cond(ukey.clone(), raw_up, WriteCond::IfPresent)?;
      txn.put(pkey.clone(), icode::encode(part_rec))?;
      match txn.commit(&fence_li, None).await {
        Ok(_) => return Ok(prev_ok),
        Err(KvErr::Conflict) if attempt < 31 => continue,
        Err(err) => return Err(err.into()),
      }
    }
    Err(S3Error::new(
      S3ErrCode::InternalError,
      "commit_part_record exceeded conflict retries",
    ))
  }

  /// `POST /{bucket}/{key}?uploads` — initiates a multipart upload.
  pub async fn create_multipart_upload<G>(
    &self,
    ctx: &Ctx<G>,
    session: &AuthSession,
    bucket: &str,
    key: &str,
  ) -> S3Result<Response> {
    validate_object_key(key)?;
    let res = self
      .authorize_object(
        session,
        bucket,
        key,
        "s3:PutObject",
        CapMask::from_raw(CAP_S3_WRITE),
      )
      .await?;
    let (_, lock_cfg, enc_cfg) = self.load_bucket_write_cfgs(res.resource_id).await?;
    let now = now_ms();
    let hdrs = extract_put_headers(ctx, lock_cfg.as_ref(), enc_cfg.as_ref(), now)?;
    let checksum_alg = match ctx.header("x-amz-checksum-algorithm") {
      Some(v) => S3ChecksumAlg::parse(v)? as u8,
      None => 0,
    };
    let (sse_c_alg, sse_c_key_md5) = match &hdrs.sse_c {
      Some(ssec) => (String::from("AES256"), ssec.key_md5_b64.clone()),
      None => (String::new(), String::new()),
    };

    let id = self.plane.alloc_global(b"s3_upload").await?;
    let upload_id = format!("{id:016x}");
    let rec = MultipartUploadRecord {
      bucket_id: res.resource_id,
      upload_id: upload_id.clone(),
      key: key.to_owned(),
      content_type: hdrs.content_type,
      user_meta: hdrs.user_meta,
      cache_control: hdrs.cache_control,
      content_disposition: hdrs.content_disposition,
      content_encoding: hdrs.content_encoding,
      content_language: hdrs.content_language,
      expires: hdrs.expires,
      checksum_alg,
      sse_alg: hdrs.sse_alg.clone(),
      sse_kms_key_id: hdrs.sse_kms_key_id.clone(),
      sse_c_alg: sse_c_alg.clone(),
      sse_c_key_md5: sse_c_key_md5.clone(),
      retention_mode: hdrs.retention_mode,
      retain_until_ms: hdrs.retain_until_ms,
      legal_hold: hdrs.legal_hold,
      tags: hdrs.tags,
      created_ms: now,
    };
    let kv = self.plane.store();
    let ukey = mp_upload_key(res.resource_id, &upload_id);
    let idx_key = mp_upload_index_key(res.resource_id, key, &upload_id);
    let lock_key = bucket_lifecycle_lock_key(res.resource_id);
    let raw_rec = icode::encode(&rec);
    let idx_val = now.to_be_bytes().to_vec();
    for attempt in 0..16_usize {
      let mut txn = kv.begin(None).await?;
      if let Err(err) = txn
        .lock_keys(
          &[lock_key.as_slice()],
          LockMode::Shared,
          LockWaitPolicy::Block,
          None,
        )
        .await
      {
        let _ = txn.rollback().await;
        return Err(err.into());
      }
      if self
        .plane
        .resource_by_name(
          session.tenant_id,
          DEFAULT_BUCKET_NS,
          EngineId::S3.get(),
          bucket,
        )
        .await?
        .is_none()
      {
        let _ = txn.rollback().await;
        return Err(S3Error::new(
          S3ErrCode::NoSuchBucket,
          "bucket does not exist",
        ));
      }
      let mut fence_li = Vec::new();
      push_unique_fence(kv, &mut fence_li, &ukey)?;
      push_unique_fence(kv, &mut fence_li, &idx_key)?;
      txn.put(ukey.clone(), raw_rec.clone())?;
      txn.put(idx_key.clone(), idx_val.clone())?;
      match txn.commit(&fence_li, None).await {
        Ok(_) => break,
        Err(KvErr::Conflict) if attempt < 15 => continue,
        Err(err) => return Err(err.into()),
      }
    }

    let xml = render_create_multipart(bucket, key, &upload_id);
    let resp = Response::new(StatusCode::OK)
      .header("content-type", "application/xml")
      .body(xml.into_bytes());
    Ok(apply_sse_headers(
      resp,
      &hdrs.sse_alg,
      &hdrs.sse_kms_key_id,
      &sse_c_alg,
      &sse_c_key_md5,
    ))
  }

  /// `PUT /{bucket}/{key}?partNumber={n}&uploadId={id}` — uploads one multipart part.
  pub async fn upload_part<G>(
    &self,
    ctx: &Ctx<G>,
    session: &AuthSession,
    target: PartTarget<'_>,
    data: &[u8],
  ) -> S3Result<Response> {
    self
      .upload_part_stream(
        ctx,
        session,
        target,
        ReqPayloadStream::from_slice(data.to_vec()),
      )
      .await
  }

  /// `PUT /{bucket}/{key}?partNumber={n}&uploadId={id}` accepting a bounded streaming payload.
  pub(crate) async fn upload_part_stream<G>(
    &self,
    ctx: &Ctx<G>,
    session: &AuthSession,
    target: PartTarget<'_>,
    payload: ReqPayloadStream,
  ) -> S3Result<Response> {
    let PartTarget {
      bucket,
      key,
      part_number,
      upload_id,
    } = target;
    validate_object_key(key)?;
    if !(1..=MAX_PART_NUMBER).contains(&part_number) {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "partNumber must be between 1 and 10000",
      ));
    }
    let res = self
      .authorize_object(
        session,
        bucket,
        key,
        "s3:PutObject",
        CapMask::from_raw(CAP_S3_WRITE),
      )
      .await?;
    let bucket_id = res.resource_id;
    let up = self.load_upload(bucket_id, upload_id, key).await?;

    let req_ssec = parse_sse_c_headers(ctx, false)?;
    let ssec_key = if !up.sse_c_alg.is_empty() {
      let ssec = req_ssec.as_ref().ok_or_else(|| {
        S3Error::new(
          S3ErrCode::InvalidRequest,
          "SSE-C headers required for encrypted multipart upload",
        )
      })?;
      if ssec.key_md5_b64 != up.sse_c_key_md5 {
        return Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          "SSE-C key does not match CreateMultipartUpload",
        ));
      }
      Some(ssec)
    } else {
      if req_ssec.is_some() {
        return Err(S3Error::new(
          S3ErrCode::InvalidRequest,
          "SSE-C headers cannot be added to an unencrypted multipart upload",
        ));
      }
      None
    };

    let part_aad = ssec_key.map(|_| ssec_part_aad(bucket_id, upload_id, part_number));
    let ssec_arg = ssec_key.zip(part_aad.as_deref());
    let ingested = self
      .ingest_payload_stream(
        ctx,
        IngestStreamReq {
          session,
          bucket_id,
          target: StreamBlobTarget::Part {
            upload_id,
            part_number,
          },
          ssec: ssec_arg,
          quota: None,
        },
        payload,
      )
      .await?;

    let (
      inline_data,
      obj_key_str,
      new_ok,
      crc,
      size_byte,
      stored_byte,
      etag_hi,
      etag_lo,
      csum_alg,
      csum_b64,
    ) = match ingested {
      IngestedPayload::Inline {
        data,
        crc32c,
        plain_size,
        stored_size,
        etag_hi,
        etag_lo,
        checksum_alg,
        checksum_b64,
        ..
      } => (
        data,
        String::new(),
        None,
        crc32c,
        plain_size,
        stored_size,
        etag_hi,
        etag_lo,
        checksum_alg,
        checksum_b64,
      ),
      IngestedPayload::OutOfLine {
        obj_key,
        crc32c,
        plain_size,
        stored_size,
        etag_hi,
        etag_lo,
        checksum_alg,
        checksum_b64,
        ..
      } => (
        Vec::new(),
        obj_key.as_str().to_owned(),
        Some(obj_key),
        crc32c,
        plain_size,
        stored_size,
        etag_hi,
        etag_lo,
        checksum_alg,
        checksum_b64,
      ),
    };
    let etag_str = format_etag_str(etag_hi, etag_lo, 0);

    let now = now_ms();
    let part_rec = MultipartPartRecord {
      part_number,
      size_byte,
      etag_hi,
      etag_lo,
      crc32c: crc,
      checksum_alg: csum_alg,
      checksum_b64: csum_b64.clone(),
      obj_key: obj_key_str,
      inline_data,
      stored_byte,
      updated_ms: now,
    };

    match self
      .commit_part_record(bucket_id, upload_id, part_number, &part_rec)
      .await
    {
      Ok(old_ok) => {
        if let Some(ok) = old_ok {
          self.delete_orphan_blobs(vec![ok]).await;
        }
        let mut resp = Response::new(StatusCode::OK).header("etag", format!("\"{etag_str}\""));
        resp = apply_checksum_header(resp, csum_alg, &csum_b64);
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

  /// `DELETE /{bucket}/{key}?uploadId={id}` — aborts an active multipart upload and deletes part blobs.
  pub async fn abort_multipart_upload(
    &self,
    session: &AuthSession,
    bucket: &str,
    key: &str,
    upload_id: &str,
  ) -> S3Result<Response> {
    validate_object_key(key)?;
    let res = self
      .authorize_object(
        session,
        bucket,
        key,
        "s3:AbortMultipartUpload",
        CapMask::from_raw(CAP_S3_WRITE),
      )
      .await?;
    let bucket_id = res.resource_id;
    let kv = self.plane.store();
    let ukey = mp_upload_key(bucket_id, upload_id);
    let idx_key = mp_upload_index_key(bucket_id, key, upload_id);

    let cleanup_key = cleanup_upload_key(bucket_id, upload_id);
    for attempt in 0..16_usize {
      let mut txn = kv.begin(None).await?;
      if let Err(err) = txn
        .lock_keys(
          &[ukey.as_slice()],
          LockMode::Exclusive,
          LockWaitPolicy::Block,
          None,
        )
        .await
      {
        let _ = txn.rollback().await;
        return Err(err.into());
      }
      let latest = match txn.get(&ukey, None).await {
        Ok(val) => val,
        Err(err) => {
          let _ = txn.rollback().await;
          return Err(err.into());
        }
      };
      let Some(raw) = latest else {
        let _ = txn.rollback().await;
        return Err(S3Error::new(
          S3ErrCode::NoSuchUpload,
          "multipart upload does not exist",
        ));
      };
      let rec: MultipartUploadRecord = icode::decode(&raw)
        .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt MultipartUploadRecord"))?;
      if rec.key != key {
        let _ = txn.rollback().await;
        return Err(S3Error::new(
          S3ErrCode::NoSuchUpload,
          "uploadId does not match object key",
        ));
      }
      let mut fence_li = Vec::new();
      push_unique_fence(kv, &mut fence_li, &ukey)?;
      push_unique_fence(kv, &mut fence_li, &idx_key)?;
      push_unique_fence(kv, &mut fence_li, &cleanup_key)?;
      txn.delete(ukey.clone())?;
      txn.delete(idx_key.clone())?;
      txn.put(cleanup_key.clone(), Vec::new())?;
      match txn.commit(&fence_li, None).await {
        Ok(_) => break,
        Err(KvErr::Conflict) if attempt < 15 => continue,
        Err(err) => return Err(err.into()),
      }
    }

    match self
      .drain_multipart_parts_in_batches(bucket_id, upload_id)
      .await
    {
      Ok(()) => {
        if let Err(err) = self.delete_cleanup_marker(&cleanup_key).await {
          log::warn!(
            "deferred cleanup marker deletion for aborted upload {upload_id}: {}",
            err.message()
          );
        }
      }
      Err(err) => {
        log::warn!(
          "post-abort part drain failed for upload {upload_id}, marker retained: {}",
          err.message()
        );
      }
    }
    Ok(Response::new(StatusCode::NO_CONTENT))
  }
}
