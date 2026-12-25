//! S3 multipart upload lifecycle (`?uploads`, `?partNumber=&uploadId=`, `?uploadId=`).

use core::cell::RefCell;

use anydb_base::crypto::sha256;
use anydb_obj_s3::{
  BlobRef, INLINE_MAX_BYTE, ObjectCurrentRecord, Placement, key::object_current_key, placement_for,
};
use anydb_spi_kv::{CdcSource, KeyRange, KeyVersion, KvStore, KvTxn, WriteCond};
use anydb_spi_obj::{
  ChecksumAlg, CodecKind, DEFAULT_CHUNK_BYTE, ObjErr, ObjKey, ObjStore, ObjStreamStore, PutCond,
  StreamPutInit,
};
use anydb_spi_tenant::{AuthSession, CapMask};
use crc32c_simd::{Crc32cHasher, crc32c};
use hio::srv::{Ctx, Response, StatusCode};

use crate::{
  auth::{CAP_S3_WRITE, now_ms},
  checksum::{
    S3ChecksumAlg, apply_checksum_header, pack_sse_c_multipart, parse_sse_c_headers, seal_sse_c,
    ssec_part_aad, verify_payload_checksums,
  },
  error::{S3ErrCode, S3Error, S3Result},
  meta::{
    BlobEntry, MultipartPartRecord, MultipartUploadRecord, ObjectExtraMeta, S3Store,
    compute_etag_128, format_etag_str, mp_part_key, mp_part_range, mp_upload_key,
    push_unique_fence, scoped_obj_key,
  },
  object::validate_object_key,
  object_version::{WriteObjectOutcome, WriteObjectSpec, extract_put_headers},
  usage_ops::{WriteQuotaReq, WriteUsageCommit},
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
  xml::{parse_complete_multipart_xml, render_complete_multipart, render_create_multipart},
};

pub(crate) const MAX_PART_NUMBER: u32 = 10_000;

/// Target coordinates for uploading or copying a single multipart part.
pub struct PartTarget<'a> {
  pub bucket: &'a str,
  pub key: &'a str,
  pub part_number: u32,
  pub upload_id: &'a str,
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
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_WRITE))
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
    let fence = kv.shard_fence(&ukey)?;
    let mut txn = kv.begin(None).await?;
    txn.put(ukey, icode::encode(&rec))?;
    txn.commit(&[fence], None).await?;

    let xml = render_create_multipart(bucket, key, &upload_id);
    let mut resp = Response::new(StatusCode::OK)
      .header("content-type", "application/xml")
      .body(xml.into_bytes());
    if !hdrs.sse_alg.is_empty() {
      resp = resp.header("x-amz-server-side-encryption", hdrs.sse_alg);
      if !hdrs.sse_kms_key_id.is_empty() {
        resp = resp.header(
          "x-amz-server-side-encryption-aws-kms-key-id",
          hdrs.sse_kms_key_id,
        );
      }
    }
    if !sse_c_alg.is_empty() {
      resp = resp
        .header("x-amz-server-side-encryption-customer-algorithm", sse_c_alg)
        .header(
          "x-amz-server-side-encryption-customer-key-md5",
          sse_c_key_md5,
        );
    }
    Ok(resp)
  }

  /// `PUT /{bucket}/{key}?partNumber={n}&uploadId={id}` — uploads one multipart part.
  pub async fn upload_part<G>(
    &self,
    ctx: &Ctx<G>,
    session: &AuthSession,
    target: PartTarget<'_>,
    data: &[u8],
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
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_WRITE))
      .await?;
    let bucket_id = res.resource_id;
    let up = self.load_upload(bucket_id, upload_id, key).await?;

    let (csum_alg, csum_b64) = verify_payload_checksums(ctx, data)?;
    let req_ssec = parse_sse_c_headers(ctx, false)?;
    let sealed_buf;
    let stored_bytes: &[u8] = if !up.sse_c_alg.is_empty() {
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
      sealed_buf = seal_sse_c(
        &ssec.key,
        &ssec_part_aad(bucket_id, upload_id, part_number),
        data,
      )?;
      &sealed_buf
    } else {
      if req_ssec.is_some() {
        return Err(S3Error::new(
          S3ErrCode::InvalidRequest,
          "SSE-C headers cannot be added to an unencrypted multipart upload",
        ));
      }
      data
    };

    let size_byte = data.len() as u64;
    let (etag_hi, etag_lo) = compute_etag_128(data);
    let etag_str = format_etag_str(etag_hi, etag_lo, 0);
    let crc = crc32c(stored_bytes);
    let now = now_ms();

    let (inline_data, obj_key_str, new_ok) = if stored_bytes.len() as u64 <= INLINE_MAX_BYTE {
      (stored_bytes.to_vec(), String::new(), None)
    } else {
      let part_seq = self.plane.alloc_global(b"s3_blob").await?;
      let ok = scoped_obj_key(
        session.tenant_id,
        bucket_id,
        "mp",
        &format!("{upload_id}/{part_number}"),
        part_seq,
      )?;
      let verified = self.store_large_payload(&ok, stored_bytes).await?;
      if verified != crc {
        return Err(S3Error::new(
          S3ErrCode::InternalError,
          "part CRC32C verification mismatch",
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
      checksum_alg: csum_alg,
      checksum_b64: csum_b64.clone(),
      obj_key: obj_key_str,
      inline_data,
      updated_ms: now,
    };

    let kv = self.plane.store();
    let pkey = mp_part_key(bucket_id, upload_id, part_number);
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
        .get(&mp_upload_key(bucket_id, upload_id), None)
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
        let mut resp = Response::new(StatusCode::OK).header("etag", format!("\"{etag_str}\""));
        resp = apply_checksum_header(resp, csum_alg, &csum_b64);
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
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_WRITE))
      .await?;
    let bucket_id = res.resource_id;
    let _up = self.load_upload(bucket_id, upload_id, key).await?;

    let kv = self.plane.store();
    let (ps, pe) = mp_part_range(bucket_id, upload_id);
    let parts = kv
      .scan(&KeyRange::forward(ps, pe, 10_001), None, None)
      .await?;
    let mut orphan_li = Vec::new();
    let mut txn = kv.begin(None).await?;
    let mut fence_li = Vec::new();
    let ukey = mp_upload_key(bucket_id, upload_id);
    push_unique_fence(kv, &mut fence_li, &ukey)?;
    txn.delete(ukey)?;
    for p in parts {
      push_unique_fence(kv, &mut fence_li, &p.key)?;
      txn.delete(p.key)?;
      if let Ok(rec) = icode::decode::<MultipartPartRecord>(&p.val)
        && !rec.obj_key.is_empty()
        && let Ok(ok) = ObjKey::parse(&rec.obj_key)
      {
        orphan_li.push(ok);
      }
    }
    txn.commit(&fence_li, None).await?;
    self.delete_orphan_blobs(orphan_li).await;
    Ok(Response::new(StatusCode::NO_CONTENT))
  }

  /// `POST /{bucket}/{key}?uploadId={id}` — verifies parts, assembles final object, and stages event.
  pub async fn complete_multipart_upload(
    &self,
    session: &AuthSession,
    bucket: &str,
    key: &str,
    upload_id: &str,
    body: &[u8],
  ) -> S3Result<Response> {
    validate_object_key(key)?;
    let res = self
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_WRITE))
      .await?;
    let bucket_id = res.resource_id;
    let upload = self.load_upload(bucket_id, upload_id, key).await?;
    let req_parts = parse_complete_multipart_xml(body)?;

    let kv = self.plane.store();
    let mut prev_num = 0u32;
    let mut selected_parts = Vec::with_capacity(req_parts.len());
    let mut total_size = 0u64;
    let mut etag_input = Vec::with_capacity(req_parts.len() * 16);

    for req_p in &req_parts {
      if req_p.part_number == 0 || req_p.part_number > MAX_PART_NUMBER {
        return Err(S3Error::new(S3ErrCode::InvalidPart, "invalid part number"));
      }
      if req_p.part_number <= prev_num {
        return Err(S3Error::new(
          S3ErrCode::InvalidPartOrder,
          "parts must be ordered in strictly ascending partNumber",
        ));
      }
      prev_num = req_p.part_number;
      let pkey = mp_part_key(bucket_id, upload_id, req_p.part_number);
      let Some(raw) = kv.get(&pkey, None, None).await? else {
        return Err(S3Error::new(
          S3ErrCode::InvalidPart,
          format!("part {} does not exist", req_p.part_number),
        ));
      };
      let rec: MultipartPartRecord = icode::decode(&raw)
        .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt MultipartPartRecord"))?;
      if rec.etag_str() != req_p.etag.trim_matches('"') {
        return Err(S3Error::new(
          S3ErrCode::InvalidPart,
          format!("part {} ETag mismatch", req_p.part_number),
        ));
      }
      etag_input.extend_from_slice(&rec.etag_hi.to_be_bytes());
      etag_input.extend_from_slice(&rec.etag_lo.to_be_bytes());
      total_size = total_size.saturating_add(rec.size_byte);
      selected_parts.push(rec);
    }

    let final_hash = sha256(&etag_input);
    let mut hi_bytes = [0u8; 8];
    let mut lo_bytes = [0u8; 8];
    hi_bytes.copy_from_slice(&final_hash[0..8]);
    lo_bytes.copy_from_slice(&final_hash[8..16]);
    let etag_hi = u64::from_be_bytes(hi_bytes);
    let etag_lo = u64::from_be_bytes(lo_bytes);
    let part_cnt = u32::try_from(selected_parts.len()).unwrap_or(u32::MAX);
    let etag_str = format_etag_str(etag_hi, etag_lo, part_cnt);

    let now = now_ms();
    let versioning = self.load_versioning_state(bucket_id).await?;
    let quota_guard = self
      .reserve_object_write_quota(WriteQuotaReq {
        session,
        res: &res,
        versioning,
        key,
        known_prev: None,
        new_size: total_size,
      })
      .await?;

    let mut new_obj_key: Option<ObjKey> = None;
    let cur_key = object_current_key(bucket_id, key);

    let commit_res: S3Result<(WriteObjectOutcome, Vec<ObjKey>, KeyVersion)> = async {
      let (placement, inline_data, blob_entry, crc) = if !upload.sse_c_alg.is_empty() {
        let mut sealed_parts = Vec::with_capacity(selected_parts.len());
        for p in &selected_parts {
          let raw = if p.obj_key.is_empty() {
            p.inline_data.clone()
          } else {
            let ok = ObjKey::parse(&p.obj_key)?;
            self.obj.get(&ok).await?.data
          };
          sealed_parts.push((p.part_number, raw));
        }
        let packed = pack_sse_c_multipart(upload_id, &sealed_parts);
        let c = crc32c(&packed);
        if packed.len() as u64 <= INLINE_MAX_BYTE {
          (Placement::Inline, packed, None, c)
        } else {
          let blob_id = self.plane.alloc_global(b"s3_blob").await?;
          let final_ok = scoped_obj_key(session.tenant_id, bucket_id, "o", key, blob_id)?;
          new_obj_key = Some(final_ok.clone());
          let vcrc = self.store_large_payload(&final_ok, &packed).await?;
          let entry = BlobEntry {
            blob_id,
            obj_key: final_ok.as_str().to_owned(),
            ref_cnt: 1,
            crc32c: vcrc,
            size_byte: packed.len() as u64,
          };
          (
            placement_for(packed.len() as u64, true),
            Vec::new(),
            Some(entry),
            vcrc,
          )
        }
      } else if total_size <= INLINE_MAX_BYTE {
        let mut assembled = Vec::with_capacity(total_size as usize);
        for p in &selected_parts {
          if p.obj_key.is_empty() {
            assembled.extend_from_slice(&p.inline_data);
          } else {
            let ok = ObjKey::parse(&p.obj_key)?;
            let data = self.obj.get(&ok).await?;
            assembled.extend_from_slice(&data.data);
          }
        }
        let c = crc32c(&assembled);
        (Placement::Inline, assembled, None, c)
      } else {
        let blob_id = self.plane.alloc_global(b"s3_blob").await?;
        let final_ok = scoped_obj_key(session.tenant_id, bucket_id, "o", key, blob_id)?;
        new_obj_key = Some(final_ok.clone());
        let cond = PutCond::if_absent().with_codec(CodecKind::Lz4Fast);
        let init =
          StreamPutInit::new(final_ok.clone(), cond).with_checksum_alg(ChecksumAlg::Crc32c);
        let part_idx = RefCell::new(0usize);
        let pending = RefCell::new(Vec::<u8>::new());
        let pending_off = RefCell::new(0usize);
        let hasher = RefCell::new(Crc32cHasher::new());

        let meta = self
          .obj
          .put_stream(init, || async {
            loop {
              {
                let buf = pending.borrow();
                let mut off = pending_off.borrow_mut();
                if *off < buf.len() {
                  let end = (*off + DEFAULT_CHUNK_BYTE).min(buf.len());
                  let chunk = buf[*off..end].to_vec();
                  *off = end;
                  hasher.borrow_mut().update(&chunk);
                  return Ok(Some(chunk));
                }
              }
              let idx = *part_idx.borrow();
              if idx >= selected_parts.len() {
                return Ok(None);
              }
              *part_idx.borrow_mut() = idx + 1;
              let p = &selected_parts[idx];
              let bytes = if p.obj_key.is_empty() {
                p.inline_data.clone()
              } else {
                let ok = ObjKey::parse(&p.obj_key).map_err(|_| ObjErr::InvalidKey)?;
                self.obj.get(&ok).await?.data
              };
              *pending.borrow_mut() = bytes;
              *pending_off.borrow_mut() = 0;
            }
          })
          .await?;

        let crc = hasher.into_inner().finalize();
        if meta.size_byte != total_size {
          return Err(S3Error::new(
            S3ErrCode::InternalError,
            "assembled multipart object size mismatch",
          ));
        }
        if meta.checksum.alg == ChecksumAlg::Crc32c && meta.checksum.value != crc {
          return Err(S3Error::new(
            S3ErrCode::InternalError,
            "assembled multipart object CRC32C mismatch",
          ));
        }
        let entry = BlobEntry {
          blob_id,
          obj_key: final_ok.as_str().to_owned(),
          ref_cnt: 1,
          crc32c: crc,
          size_byte: total_size,
        };
        (
          placement_for(total_size, true),
          Vec::new(),
          Some(entry),
          crc,
        )
      };

      let (all_ps, all_pe) = mp_part_range(bucket_id, upload_id);
      let all_part_pairs = kv
        .scan(&KeyRange::forward(all_ps, all_pe, 10_001), None, None)
        .await?;

      let mut txn = kv.begin(None).await?;
      let mut fence_li = Vec::new();
      let prev_cur = match txn.get(&cur_key, None).await? {
        Some(raw) => Some(
          icode::decode::<ObjectCurrentRecord>(&raw)
            .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectCurrentRecord"))?,
        ),
        None => None,
      };

      let blob_ref = blob_entry.as_ref().map(|entry| BlobRef {
        blob_id: entry.blob_id,
        pack_id: 0,
        offset: 0,
        len: entry.size_byte,
        packed: false,
      });
      let extra_rec = ObjectExtraMeta {
        etag_hi,
        etag_lo,
        multipart_parts: part_cnt,
        crc32c: crc,
        obj_key: blob_entry
          .as_ref()
          .map_or_else(String::new, |e| e.obj_key.clone()),
        content_type: upload.content_type,
        user_meta: upload.user_meta,
        cache_control: upload.cache_control,
        content_disposition: upload.content_disposition,
        content_encoding: upload.content_encoding,
        content_language: upload.content_language,
        expires: upload.expires,
        checksum_alg: upload.checksum_alg,
        checksum_b64: String::new(),
        sse_alg: upload.sse_alg.clone(),
        sse_kms_key_id: upload.sse_kms_key_id.clone(),
        sse_c_alg: upload.sse_c_alg.clone(),
        sse_c_key_md5: upload.sse_c_key_md5.clone(),
        retention_mode: upload.retention_mode,
        retain_until_ms: upload.retain_until_ms,
        legal_hold: upload.legal_hold,
        tags: upload.tags,
        version_id: String::new(),
      };

      let outcome = self
        .write_object_records_in_txn(
          &mut txn,
          &mut fence_li,
          WriteObjectSpec {
            versioning,
            bucket_id,
            bucket,
            key,
            now,
            size_byte: total_size,
            etag_hi,
            placement,
            inline_data,
            blob_ref,
            new_blob_entry: blob_entry,
            extra_rec,
            prev_cur: prev_cur.as_ref(),
            write_cur_cond: WriteCond::None,
            session,
            event_kind: "complete_multipart",
            etag_str: &etag_str,
          },
        )
        .await?;

      let ukey = mp_upload_key(bucket_id, upload_id);
      push_unique_fence(kv, &mut fence_li, &ukey)?;
      txn.delete(ukey)?;
      let mut part_blobs = Vec::new();
      for pair in all_part_pairs {
        push_unique_fence(kv, &mut fence_li, &pair.key)?;
        txn.delete(pair.key)?;
        if let Ok(rec) = icode::decode::<MultipartPartRecord>(&pair.val)
          && !rec.obj_key.is_empty()
          && let Ok(ok) = ObjKey::parse(&rec.obj_key)
        {
          part_blobs.push(ok);
        }
      }

      let commit = txn.commit(&fence_li, None).await?;
      Ok((outcome, part_blobs, KeyVersion::new(commit.commit_ts)))
    }
    .await;

    match commit_res {
      Ok((mut outcome, mut part_blobs, commit_ts)) => {
        let had_quota_guard = quota_guard.is_some();
        if let Some(guard) = quota_guard {
          guard.commit(
            outcome.delta.logical_bytes,
            outcome.delta.obj_cnt,
            self.quota.lease_spi().now_ms(),
          );
        }
        self.record_write_usage(WriteUsageCommit {
          tenant_id: session.tenant_id,
          res: &res,
          commit_ts,
          delta: outcome.delta,
          ingress_bytes: 0,
          now_ms: now,
          had_quota_guard,
        });
        part_blobs.append(&mut outcome.orphan_blobs);
        self.delete_orphan_blobs(part_blobs).await;
        let xml = render_complete_multipart(bucket, key, &etag_str);
        let mut resp = Response::new(StatusCode::OK)
          .header("content-type", "application/xml")
          .header("etag", format!("\"{etag_str}\""))
          .body(xml.into_bytes());
        if !outcome.version_id.is_empty() {
          resp = resp.header("x-amz-version-id", outcome.version_id);
        }
        if !upload.sse_alg.is_empty() {
          resp = resp.header("x-amz-server-side-encryption", upload.sse_alg);
        }
        if !upload.sse_c_alg.is_empty() {
          resp = resp
            .header(
              "x-amz-server-side-encryption-customer-algorithm",
              upload.sse_c_alg,
            )
            .header(
              "x-amz-server-side-encryption-customer-key-md5",
              upload.sse_c_key_md5,
            );
        }
        Ok(resp)
      }
      Err(err) => {
        if let Some(ok) = new_obj_key {
          self.delete_orphan_blobs(vec![ok]).await;
        }
        Err(err)
      }
    }
  }
}
