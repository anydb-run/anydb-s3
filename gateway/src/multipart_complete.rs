//! S3 multipart completion (`CompleteMultipartUpload`) and streaming part assembly.

use core::cell::RefCell;

use anydb_base::crypto::sha256;
use anydb_obj_s3::{
  BlobRef, INLINE_MAX_BYTE, ObjectCurrentRecord, Placement, key::object_current_key, placement_for,
};
use anydb_spi_kv::{
  CdcSource, KeyVersion, KvErr, KvStore, KvTxn, LockMode, LockWaitPolicy, WriteCond,
};
use anydb_spi_obj::{
  ChecksumAlg, CodecKind, DEFAULT_CHUNK_BYTE, ObjErr, ObjKey, ObjStore, ObjStreamStore, PutCond,
  RangeSpec, StreamPutInit,
};
use anydb_spi_tenant::{AuthSession, CapMask};
use anydb_spi_type::EngineId;
use crc32c_simd::{Crc32cHasher, crc32c};
use hio::srv::{Response, StatusCode};

use crate::{
  auth::{CAP_S3_WRITE, now_ms},
  error::{S3ErrCode, S3Error, S3Result},
  meta::{
    BlobEntry, DEFAULT_BUCKET_NS, MultipartPartRecord, ObjectExtraMeta, S3Store,
    bucket_lifecycle_lock_key, format_etag_str, mp_part_key, mp_upload_index_key, mp_upload_key,
    push_unique_fence, scoped_obj_key,
  },
  multipart::{MAX_PART_NUMBER, apply_sse_headers},
  object::validate_object_key,
  object_version::{WriteObjectOutcome, WriteObjectSpec},
  usage_ops::{WriteQuotaReq, WriteUsageCommit},
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
  xml::{parse_complete_multipart_xml, render_complete_multipart},
};

const SSEC_MP_MAGIC: &[u8; 8] = b"SSECMP01";

struct PartStreamState {
  global_hdr: Vec<u8>,
  global_sent: bool,
  part_idx: usize,
  part_hdr_sent: bool,
  part_off: u64,
  inline_off: usize,
}

fn build_ssec_mp_header(upload_id: &str, part_cnt: u32) -> Vec<u8> {
  let uid_bytes = upload_id.as_bytes();
  let uid_len = u16::try_from(uid_bytes.len()).unwrap_or(u16::MAX);
  let mut hdr = Vec::with_capacity(14 + uid_len as usize);
  hdr.extend_from_slice(SSEC_MP_MAGIC);
  hdr.extend_from_slice(&uid_len.to_be_bytes());
  hdr.extend_from_slice(&uid_bytes[..uid_len as usize]);
  hdr.extend_from_slice(&part_cnt.to_be_bytes());
  hdr
}

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Store<B, O, S, L>
{
  async fn resolve_part_stored_len(&self, p: &MultipartPartRecord) -> S3Result<u64> {
    if p.stored_byte > 0 {
      return Ok(p.stored_byte);
    }
    if p.obj_key.is_empty() {
      return Ok(p.inline_data.len() as u64);
    }
    let ok = ObjKey::parse(&p.obj_key)?;
    Ok(self.obj.head(&ok).await?.size_byte)
  }

  async fn assemble_multipart_stream(
    &self,
    final_ok: &ObjKey,
    global_hdr: Vec<u8>,
    is_ssec: bool,
    parts: &[(MultipartPartRecord, u64)],
    expected_len: u64,
  ) -> S3Result<u32> {
    let cond = PutCond::if_absent().with_codec(CodecKind::Lz4Fast);
    let init = StreamPutInit::new(final_ok.clone(), cond).with_checksum_alg(ChecksumAlg::Crc32c);
    let state = RefCell::new(PartStreamState {
      global_hdr,
      global_sent: false,
      part_idx: 0,
      part_hdr_sent: false,
      part_off: 0,
      inline_off: 0,
    });
    let hasher = RefCell::new(Crc32cHasher::new());

    let meta = self
      .obj
      .put_stream(init, || async {
        loop {
          let action = {
            let mut st = state.borrow_mut();
            if !st.global_sent {
              st.global_sent = true;
              if !st.global_hdr.is_empty() {
                hasher.borrow_mut().update(&st.global_hdr);
                return Ok(Some(st.global_hdr.clone()));
              }
            }
            if st.part_idx >= parts.len() {
              return Ok(None);
            }
            let (p, stored_len) = &parts[st.part_idx];
            if is_ssec && !st.part_hdr_sent {
              st.part_hdr_sent = true;
              let mut phdr = Vec::with_capacity(12);
              phdr.extend_from_slice(&p.part_number.to_be_bytes());
              phdr.extend_from_slice(&stored_len.to_be_bytes());
              hasher.borrow_mut().update(&phdr);
              return Ok(Some(phdr));
            }
            if p.obj_key.is_empty() {
              if st.inline_off < p.inline_data.len() {
                let end = (st.inline_off + DEFAULT_CHUNK_BYTE).min(p.inline_data.len());
                let slice = p.inline_data[st.inline_off..end].to_vec();
                st.inline_off = end;
                hasher.borrow_mut().update(&slice);
                return Ok(Some(slice));
              }
              None
            } else if st.part_off < *stored_len {
              let rem = (*stored_len - st.part_off).min(DEFAULT_CHUNK_BYTE as u64);
              let len = u32::try_from(rem).unwrap_or(DEFAULT_CHUNK_BYTE as u32);
              Some((p.obj_key.clone(), st.part_off, len))
            } else {
              None
            }
          };

          if let Some((obj_key, off, len)) = action {
            let ok = ObjKey::parse(&obj_key).map_err(|_| ObjErr::InvalidKey)?;
            let chunk = self.obj.range_read(&ok, RangeSpec { off, len }).await?;
            if chunk.is_empty() {
              return Err(ObjErr::Backend(
                "unexpected empty multipart part range".into(),
              ));
            }
            state.borrow_mut().part_off += chunk.len() as u64;
            hasher.borrow_mut().update(&chunk);
            return Ok(Some(chunk));
          }

          let mut st = state.borrow_mut();
          st.part_idx += 1;
          st.part_hdr_sent = false;
          st.part_off = 0;
          st.inline_off = 0;
        }
      })
      .await?;

    let crc = hasher.into_inner().finalize();
    if meta.size_byte != expected_len {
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
    Ok(crc)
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
      let stored_len = self.resolve_part_stored_len(&rec).await?;
      selected_parts.push((rec, stored_len));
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

    let is_ssec = !upload.sse_c_alg.is_empty();
    let global_hdr = if is_ssec {
      build_ssec_mp_header(upload_id, part_cnt)
    } else {
      Vec::new()
    };
    let expected_stored_len = if is_ssec {
      selected_parts
        .iter()
        .fold(global_hdr.len() as u64, |acc, (_, sl)| {
          acc.saturating_add(12).saturating_add(*sl)
        })
    } else {
      total_size
    };

    let mut new_obj_key: Option<ObjKey> = None;
    let cur_key = object_current_key(bucket_id, key);
    let ukey = mp_upload_key(bucket_id, upload_id);
    let idx_key = mp_upload_index_key(bucket_id, key, upload_id);
    let lock_key = bucket_lifecycle_lock_key(bucket_id);

    let commit_res: S3Result<(WriteObjectOutcome, KeyVersion)> = async {
      let (placement, inline_data, blob_entry, crc) = if expected_stored_len <= INLINE_MAX_BYTE {
        let mut assembled = Vec::with_capacity(expected_stored_len as usize);
        assembled.extend_from_slice(&global_hdr);
        for (p, stored_len) in &selected_parts {
          if is_ssec {
            assembled.extend_from_slice(&p.part_number.to_be_bytes());
            assembled.extend_from_slice(&stored_len.to_be_bytes());
          }
          if p.obj_key.is_empty() {
            assembled.extend_from_slice(&p.inline_data);
          } else {
            let ok = ObjKey::parse(&p.obj_key)?;
            let len = u32::try_from(*stored_len).unwrap_or(u32::MAX);
            let bytes = self.obj.range_read(&ok, RangeSpec { off: 0, len }).await?;
            assembled.extend_from_slice(&bytes);
          }
        }
        let c = crc32c(&assembled);
        (Placement::Inline, assembled, None, c)
      } else {
        let blob_id = self.plane.alloc_global(b"s3_blob").await?;
        let final_ok = scoped_obj_key(session.tenant_id, bucket_id, "o", key, blob_id)?;
        new_obj_key = Some(final_ok.clone());
        let vcrc = self
          .assemble_multipart_stream(
            &final_ok,
            global_hdr,
            is_ssec,
            &selected_parts,
            expected_stored_len,
          )
          .await?;
        let entry = BlobEntry {
          blob_id,
          obj_key: final_ok.as_str().to_owned(),
          ref_cnt: 1,
          crc32c: vcrc,
          size_byte: expected_stored_len,
        };
        (
          placement_for(expected_stored_len, true),
          Vec::new(),
          Some(entry),
          vcrc,
        )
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
        content_type: upload.content_type.clone(),
        user_meta: upload.user_meta.clone(),
        cache_control: upload.cache_control.clone(),
        content_disposition: upload.content_disposition.clone(),
        content_encoding: upload.content_encoding.clone(),
        content_language: upload.content_language.clone(),
        expires: upload.expires.clone(),
        checksum_alg: upload.checksum_alg,
        checksum_b64: String::new(),
        sse_alg: upload.sse_alg.clone(),
        sse_kms_key_id: upload.sse_kms_key_id.clone(),
        sse_c_alg: upload.sse_c_alg.clone(),
        sse_c_key_md5: upload.sse_c_key_md5.clone(),
        retention_mode: upload.retention_mode,
        retain_until_ms: upload.retain_until_ms,
        legal_hold: upload.legal_hold,
        tags: upload.tags.clone(),
        version_id: String::new(),
        size_byte: total_size,
        updated_ms: now,
      };

      for attempt in 0..16_usize {
        let mut txn = kv.begin(None).await?;
        if let Err(err) = txn
          .lock_keys(
            &[lock_key.as_slice(), ukey.as_slice()],
            LockMode::Exclusive,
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
        let latest_up = match kv.get(&ukey, None, None).await {
          Ok(val) => val,
          Err(err) => {
            let _ = txn.rollback().await;
            return Err(err.into());
          }
        };
        if latest_up.is_none() {
          let _ = txn.rollback().await;
          return Err(S3Error::new(
            S3ErrCode::NoSuchUpload,
            "multipart upload does not exist",
          ));
        }

        let mut fence_li = Vec::new();
        let prev_cur = match txn.get(&cur_key, None).await? {
          Some(raw) => Some(
            icode::decode::<ObjectCurrentRecord>(&raw)
              .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectCurrentRecord"))?,
          ),
          None => None,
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
              inline_data: inline_data.clone(),
              blob_ref: blob_ref.clone(),
              new_blob_entry: blob_entry.clone(),
              extra_rec: extra_rec.clone(),
              prev_cur: prev_cur.as_ref(),
              write_cur_cond: WriteCond::None,
              session,
              event_kind: "complete_multipart",
              etag_str: &etag_str,
            },
          )
          .await?;

        push_unique_fence(kv, &mut fence_li, &ukey)?;
        push_unique_fence(kv, &mut fence_li, &idx_key)?;
        txn.delete(ukey.clone())?;
        txn.delete(idx_key.clone())?;

        match txn.commit(&fence_li, None).await {
          Ok(commit) => return Ok((outcome, KeyVersion::new(commit.commit_ts))),
          Err(KvErr::Conflict) if attempt < 15 => continue,
          Err(err) => return Err(err.into()),
        }
      }
      Err(S3Error::new(
        S3ErrCode::InternalError,
        "complete_multipart_upload exceeded conflict retries",
      ))
    }
    .await;

    match commit_res {
      Ok((mut outcome, commit_ts)) => {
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
        let mut part_blobs = Vec::new();
        if let Err(err) = self
          .drain_multipart_parts_in_batches(bucket_id, upload_id, &mut part_blobs)
          .await
        {
          part_blobs.append(&mut outcome.orphan_blobs);
          self.delete_orphan_blobs(part_blobs).await;
          return Err(err);
        }
        part_blobs.append(&mut outcome.orphan_blobs);
        if !part_blobs.is_empty() {
          self.delete_orphan_blobs(part_blobs).await;
        }
        let xml = render_complete_multipart(bucket, key, &etag_str);
        let mut resp = Response::new(StatusCode::OK)
          .header("content-type", "application/xml")
          .header("etag", format!("\"{etag_str}\""))
          .body(xml.into_bytes());
        if !outcome.version_id.is_empty() {
          resp = resp.header("x-amz-version-id", outcome.version_id);
        }
        Ok(apply_sse_headers(
          resp,
          &upload.sse_alg,
          "",
          &upload.sse_c_alg,
          &upload.sse_c_key_md5,
        ))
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
