//! S3 multipart completion (`CompleteMultipartUpload`) and streaming part assembly.

use core::cell::RefCell;

use anydb_base::crypto::sha256;
use anydb_obj_s3::{
  BlobRef, INLINE_MAX_BYTE, ObjectCurrentRecord, Placement, key::object_current_key, placement_for,
};
use anydb_spi_kv::{
  CdcSource, KeyRange, KeyVersion, KvErr, KvStore, KvTxn, LockMode, LockWaitPolicy, WriteCond,
};
use anydb_spi_obj::{
  ChecksumAlg, DEFAULT_CHUNK_BYTE, ObjErr, ObjKey, ObjStore, ObjStreamStore, StreamPutInit,
};
use anydb_spi_tenant::{AuthSession, CapMask};
use anydb_spi_type::EngineId;
use chunk_aead::{CHUNK_HDR_LEN, CHUNK_MAGIC, PartSpan, encode_mp_header, encode_mp_index_trailer};
use crc32c_simd::{Crc32cHasher, crc32c};
use hio::srv::{Response, StatusCode};

use crate::{
  auth::{CAP_S3_WRITE, now_ms},
  bucket_cfg::BucketVersioningState,
  checksum::{SseEnvScope, decode_and_check_chunk_header, map_chunk_err},
  error::{S3ErrCode, S3Error, S3Result},
  meta::{
    BLOB_KIND_OBJECT, BlobEntry, DEFAULT_BUCKET_NS, MultipartPartRecord, ObjectExtraMeta, S3Store,
    ScopedBlobCoord, bucket_lifecycle_lock_key, cleanup_upload_key, etag_128_from_digest,
    etag_bytes_from_halves, format_etag_bytes, format_upload_id, mp_part_key, mp_part_range,
    mp_upload_index_key, mp_upload_key, parse_upload_id, push_unique_fence,
  },
  multipart::{MAX_PART_NUMBER, apply_sse_headers},
  object::validate_object_key,
  object_stream::put_cond_for_payload,
  object_version::{WriteObjectOutcome, WriteObjectSpec},
  ssec_mp::read_range_checked_with,
  usage_ops::{WriteQuotaReq, WriteUsageCommit},
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
  xml::{CompletePartReq, parse_complete_multipart_xml, render_complete_multipart},
};

const PART_SCAN_BATCH: usize = 256;

struct MultipartStreamSpec<'a> {
  final_ok: &'a ObjKey,
  is_encrypted: bool,
  content_type: &'a str,
  global_hdr: Vec<u8>,
  parts: &'a [(MultipartPartRecord, u64)],
  trailer_bytes: Vec<u8>,
  expected_len: u64,
}

struct PartStreamState {
  global_hdr: Vec<u8>,
  global_sent: bool,
  part_idx: usize,
  part_off: u64,
  inline_off: usize,
  trailer_bytes: Vec<u8>,
  trailer_off: usize,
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
    let Some(coord) = p.blob_coord else {
      return Ok(p.inline_data.len() as u64);
    };
    let ok = coord.to_obj_key()?;
    Ok(self.obj.head(&ok).await?.size_byte)
  }

  async fn verify_encrypted_part_header(
    &self,
    p: &MultipartPartRecord,
    stored_len: u64,
  ) -> S3Result<()> {
    let hdr_raw = if let Some(coord) = p.blob_coord {
      let peek_len = u32::try_from(stored_len.min(CHUNK_HDR_LEN as u64))
        .map_err(|_| S3Error::new(S3ErrCode::InternalError, "peek len overflow"))?;
      let ok = coord.to_obj_key()?;
      read_range_checked_with(
        &self.obj,
        &ok,
        0,
        peek_len,
        "short read probing multipart part CHKAEAD1 header",
      )
      .await?
    } else {
      if !p.inline_data.starts_with(CHUNK_MAGIC) {
        return Err(S3Error::new(
          S3ErrCode::InternalError,
          "inline encrypted multipart part missing CHKAEAD1 header",
        ));
      }
      p.inline_data.clone()
    };
    let hdr = decode_and_check_chunk_header(&hdr_raw, p.size_byte)?;
    let exp_stored = hdr.total_sealed_len().map_err(map_chunk_err)?;
    if stored_len != exp_stored {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "multipart part CHKAEAD1 stored length mismatch against MultipartPartRecord",
      ));
    }
    Ok(())
  }

  async fn scan_and_verify_parts(
    &self,
    bucket_id: u64,
    upload_id: u64,
    req_parts: &[CompletePartReq],
  ) -> S3Result<Vec<(MultipartPartRecord, u64)>> {
    let mut prev_num = 0u32;
    for req_p in req_parts {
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
    }

    let kv = self.plane.store();
    let (_, pe) = mp_part_range(bucket_id, upload_id);
    let mut lower = mp_part_key(bucket_id, upload_id, req_parts[0].part_number);
    let mut req_idx = 0usize;
    let mut selected = Vec::with_capacity(req_parts.len());

    while req_idx < req_parts.len() {
      let pairs = kv
        .scan(
          &KeyRange::forward(lower.clone(), pe.clone(), PART_SCAN_BATCH),
          None,
          None,
        )
        .await?;
      if pairs.is_empty() {
        return Err(S3Error::new(
          S3ErrCode::InvalidPart,
          format!("part {} does not exist", req_parts[req_idx].part_number),
        ));
      }
      let batch_len = pairs.len();
      let mut last_key = Vec::new();
      for pair in pairs {
        last_key = pair.key;
        if req_idx >= req_parts.len() {
          break;
        }
        let rec: MultipartPartRecord = icode::decode(&pair.val)
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt MultipartPartRecord"))?;
        let target = &req_parts[req_idx];
        if rec.part_number < target.part_number {
          continue;
        }
        if rec.part_number > target.part_number {
          return Err(S3Error::new(
            S3ErrCode::InvalidPart,
            format!("part {} does not exist", target.part_number),
          ));
        }
        if rec.etag_str() != target.etag.trim_matches('"') {
          return Err(S3Error::new(
            S3ErrCode::InvalidPart,
            format!("part {} ETag mismatch", target.part_number),
          ));
        }
        let stored_len = self.resolve_part_stored_len(&rec).await?;
        selected.push((rec, stored_len));
        req_idx += 1;
      }
      if req_idx >= req_parts.len() {
        break;
      }
      if batch_len < PART_SCAN_BATCH {
        return Err(S3Error::new(
          S3ErrCode::InvalidPart,
          format!("part {} does not exist", req_parts[req_idx].part_number),
        ));
      }
      last_key.push(0);
      lower = last_key;
    }
    Ok(selected)
  }

  async fn read_inline_assembled_part(
    &self,
    p: &MultipartPartRecord,
    stored_len: u64,
    out: &mut Vec<u8>,
  ) -> S3Result<()> {
    let Some(coord) = p.blob_coord else {
      out.extend_from_slice(&p.inline_data);
      return Ok(());
    };
    let ok = coord.to_obj_key()?;
    let mut off = 0u64;
    while off < stored_len {
      let rem = (stored_len - off).min(DEFAULT_CHUNK_BYTE as u64);
      let len = u32::try_from(rem)
        .map_err(|_| S3Error::new(S3ErrCode::InternalError, "chunk read length overflow"))?;
      let chunk = read_range_checked_with(
        &self.obj,
        &ok,
        off,
        len,
        "short read assembling inline multipart object",
      )
      .await?;
      off = off.saturating_add(chunk.len() as u64);
      out.extend_from_slice(&chunk);
    }
    Ok(())
  }

  async fn assemble_multipart_stream(&self, spec: MultipartStreamSpec<'_>) -> S3Result<u32> {
    let MultipartStreamSpec {
      final_ok,
      is_encrypted,
      content_type,
      global_hdr,
      parts,
      trailer_bytes,
      expected_len,
    } = spec;
    let cond = put_cond_for_payload(is_encrypted, content_type);
    let init = StreamPutInit::new(final_ok.clone(), cond).with_checksum_alg(ChecksumAlg::Crc32c);
    let state = RefCell::new(PartStreamState {
      global_hdr,
      global_sent: false,
      part_idx: 0,
      part_off: 0,
      inline_off: 0,
      trailer_bytes,
      trailer_off: 0,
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
              if st.trailer_off < st.trailer_bytes.len() {
                let end = (st.trailer_off + DEFAULT_CHUNK_BYTE).min(st.trailer_bytes.len());
                let slice = st.trailer_bytes[st.trailer_off..end].to_vec();
                st.trailer_off = end;
                hasher.borrow_mut().update(&slice);
                return Ok(Some(slice));
              }
              return Ok(None);
            }
            let (p, stored_len) = &parts[st.part_idx];
            if let Some(coord) = p.blob_coord {
              if st.part_off < *stored_len {
                let rem = (*stored_len - st.part_off).min(DEFAULT_CHUNK_BYTE as u64);
                let len = u32::try_from(rem)
                  .map_err(|_| ObjErr::InvalidArg("multipart chunk len overflow".into()))?;
                Some((coord, st.part_off, len))
              } else {
                None
              }
            } else if st.inline_off < p.inline_data.len() {
              let end = (st.inline_off + DEFAULT_CHUNK_BYTE).min(p.inline_data.len());
              let slice = p.inline_data[st.inline_off..end].to_vec();
              st.inline_off = end;
              hasher.borrow_mut().update(&slice);
              return Ok(Some(slice));
            } else {
              None
            }
          };

          if let Some((coord, off, len)) = action {
            let ok = coord.to_obj_key().map_err(|_| ObjErr::InvalidKey)?;
            let chunk = read_range_checked_with(
              &self.obj,
              &ok,
              off,
              len,
              "short read assembling multipart stream",
            )
            .await
            .map_err(|e| ObjErr::Backend(e.message().into()))?;
            state.borrow_mut().part_off += chunk.len() as u64;
            hasher.borrow_mut().update(&chunk);
            return Ok(Some(chunk));
          }

          let mut st = state.borrow_mut();
          st.part_idx += 1;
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
    upload_id_raw: &str,
    body: &[u8],
  ) -> S3Result<Response> {
    validate_object_key(key)?;
    let upload_id = parse_upload_id(upload_id_raw)?;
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
    let upload = self.load_upload(bucket_id, upload_id, key).await?;
    let req_parts = parse_complete_multipart_xml(body)?;

    let selected_parts = self
      .scan_and_verify_parts(bucket_id, upload_id, &req_parts)
      .await?;

    let mut total_size = 0u64;
    let mut etag_input = Vec::with_capacity(selected_parts.len() * 16);
    for (rec, _) in &selected_parts {
      etag_input.extend_from_slice(&rec.etag);
      total_size = total_size.saturating_add(rec.size_byte);
    }

    let final_hash = sha256(&etag_input);
    let (etag_hi, etag_lo) = etag_128_from_digest(&final_hash);
    let etag = etag_bytes_from_halves(etag_hi, etag_lo);
    let part_cnt = u32::try_from(selected_parts.len()).map_err(|_| {
      S3Error::new(
        S3ErrCode::InvalidRequest,
        "multipart part count exceeds u32",
      )
    })?;
    let etag_str = format_etag_bytes(&etag, part_cnt);

    let now = now_ms();
    let versioning = self.load_versioning_state(bucket_id).await?;
    let known_prev_cur = if versioning != BucketVersioningState::Enabled {
      self.load_current_object(bucket_id, key).await?
    } else {
      None
    };
    let quota_guard = self
      .reserve_object_write_quota(WriteQuotaReq {
        session,
        res: &res,
        versioning,
        key,
        known_prev: Some(known_prev_cur.as_ref().map(|(c, _)| c)),
        new_size: total_size,
      })
      .await?;

    let is_encrypted = !upload.sse.sse_c_alg().is_none() || !upload.sse.sse_alg().is_none();
    let (global_hdr, trailer_bytes, expected_stored_len) = if is_encrypted {
      let uid_str = format_upload_id(upload_id);
      let hdr = encode_mp_header(uid_str.as_bytes()).map_err(map_chunk_err)?;
      let mut data_off = hdr.len() as u64;
      let mut plain_off = 0u64;
      let mut entries = Vec::with_capacity(selected_parts.len());
      for (p, stored_len) in &selected_parts {
        self.verify_encrypted_part_header(p, *stored_len).await?;
        entries.push(PartSpan {
          part_num: p.part_number,
          data_off,
          stored_len: *stored_len,
          plain_off,
          plain_len: p.size_byte,
        });
        data_off = data_off.saturating_add(*stored_len);
        plain_off = plain_off.saturating_add(p.size_byte);
      }
      let trailer = encode_mp_index_trailer(&hdr, &entries, data_off).map_err(map_chunk_err)?;
      let total_stored = data_off.saturating_add(trailer.len() as u64);
      (hdr, trailer, total_stored)
    } else {
      (Vec::new(), Vec::new(), total_size)
    };

    let sse_dek = if !upload.sse.sse_alg().is_none() {
      let dek = self.sse_provider.borrow().unwrap_dek(
        bucket_id,
        upload.sse.sse_alg(),
        upload.sse.kms_key_id(),
        SseEnvScope::MultipartUpload { key, upload_id },
        upload.sse.envelope_bytes().unwrap_or(&[]),
      )?;
      Some(*dek.as_bytes())
    } else {
      None
    };

    let mut new_obj_key: Option<ObjKey> = None;
    let kv = self.plane.store();
    let cur_key = object_current_key(bucket_id, key);
    let ukey = mp_upload_key(bucket_id, upload_id);
    let idx_key = mp_upload_index_key(bucket_id, key, upload_id);
    let cleanup_key = cleanup_upload_key(bucket_id, upload_id);
    let lock_key = bucket_lifecycle_lock_key(bucket_id);

    let commit_res: S3Result<(WriteObjectOutcome, KeyVersion)> = async {
      let (placement, inline_data, blob_entry, crc) = if expected_stored_len <= INLINE_MAX_BYTE {
        let cap = usize::try_from(expected_stored_len).unwrap_or(0);
        let mut assembled = Vec::with_capacity(cap);
        assembled.extend_from_slice(&global_hdr);
        for (p, stored_len) in &selected_parts {
          self
            .read_inline_assembled_part(p, *stored_len, &mut assembled)
            .await?;
        }
        assembled.extend_from_slice(&trailer_bytes);
        let c = crc32c(&assembled);
        (Placement::Inline, assembled, None, c)
      } else {
        let blob_id = self.plane.alloc_global(b"s3_blob").await?;
        let coord =
          ScopedBlobCoord::new(session.tenant_id, bucket_id, BLOB_KIND_OBJECT, key, blob_id);
        let final_ok = coord.to_obj_key()?;
        new_obj_key = Some(final_ok.clone());
        let vcrc = self
          .assemble_multipart_stream(MultipartStreamSpec {
            final_ok: &final_ok,
            is_encrypted,
            content_type: &upload.content_type,
            global_hdr,
            parts: &selected_parts,
            trailer_bytes,
            expected_len: expected_stored_len,
          })
          .await?;
        let entry = BlobEntry {
          blob_id,
          blob_coord: coord,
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
        crc32c: crc,
        blob_coord: blob_entry.as_ref().map(|e| e.blob_coord),
        content_type: upload.content_type.clone(),
        opt: upload.opt.clone(),
        checksum: None,
        sse: upload.sse.clone(),
        ext_flags: 0,
      };

      for attempt in 0..32_usize {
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
        let latest_up = match txn.get(&ukey, None).await {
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
              etag,
              multipart_parts: part_cnt,
              placement,
              inline_data: inline_data.clone(),
              blob_ref: blob_ref.clone(),
              new_blob_entry: blob_entry.clone(),
              extra_rec: extra_rec.clone(),
              sse_dek,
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
        push_unique_fence(kv, &mut fence_li, &cleanup_key)?;
        txn.delete(ukey.clone())?;
        txn.delete(idx_key.clone())?;
        txn.put(cleanup_key.clone(), Vec::new())?;

        match txn.commit(&fence_li, None).await {
          Ok(commit) => return Ok((outcome, KeyVersion::new(commit.commit_ts))),
          Err(KvErr::Conflict) if attempt < 31 => continue,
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
      Ok((outcome, commit_ts)) => {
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

        match self
          .drain_multipart_parts_in_batches(bucket_id, upload_id)
          .await
        {
          Ok(()) => {
            if let Err(err) = self.delete_cleanup_marker(&cleanup_key).await {
              log::warn!(
                "deferred cleanup marker deletion for upload {upload_id}: {}",
                err.message()
              );
            }
          }
          Err(err) => {
            log::warn!(
              "post-commit part drain failed for upload {upload_id}, marker retained: {}",
              err.message()
            );
          }
        }
        if !outcome.orphan_blobs.is_empty() {
          self.delete_orphan_blobs(outcome.orphan_blobs).await;
        }
        let xml = render_complete_multipart(bucket, key, &etag_str);
        let mut resp = Response::new(StatusCode::OK)
          .header("content-type", "application/xml")
          .header("etag", format!("\"{etag_str}\""))
          .body(xml.into_bytes());
        if let Some(vid) = outcome.version_id {
          resp = resp.header("x-amz-version-id", vid);
        }
        Ok(apply_sse_headers(
          resp,
          upload.sse.sse_alg(),
          upload.sse.kms_key_id(),
          upload.sse.sse_c_alg(),
          upload.sse.sse_c_key_md5(),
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
