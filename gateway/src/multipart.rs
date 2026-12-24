//! S3 multipart upload lifecycle (`?uploads`, `?partNumber=&uploadId=`, `?uploadId=`).

use core::cell::RefCell;

use anydb_base::crypto::sha256;
use anydb_obj_s3::{
  BlobRef, BucketEventReq, INLINE_MAX_BYTE, ObjectCurrentRecord, ObjectVersionRecord, Placement,
  key::{object_current_key, object_version_key},
  placement_for, stage_bucket_event,
};
use anydb_spi_kv::{CdcSource, KeyRange, KvStore, KvTxn};
use anydb_spi_obj::{
  ChecksumAlg, CodecKind, DEFAULT_CHUNK_BYTE, ObjErr, ObjKey, ObjStore, ObjStreamStore, PutCond,
  StreamPutInit,
};
use anydb_spi_tenant::{AuthSession, CapMask};
use crc32c_simd::{Crc32cHasher, crc32c};
use hio::srv::{Ctx, Response, StatusCode};

use crate::{
  auth::{CAP_S3_READ, CAP_S3_WRITE, QueryParams, now_ms},
  error::{S3ErrCode, S3Error, S3Result},
  meta::{
    BlobEntry, GatewayTxnSink, MultipartPartRecord, MultipartUploadRecord, ObjectExtraMeta,
    S3Store, blob_entry_key, compute_etag_128, decode_mp_part_num, extra_meta_key,
    format_etag_str, mp_part_key, mp_part_range, mp_upload_bucket_range, mp_upload_key,
    push_unique_fence, scoped_obj_key,
  },
  object::{build_event_payload, extract_user_meta, validate_object_key},
  xml::{
    PartXmlEntry, UploadXmlEntry, parse_complete_multipart_xml, render_complete_multipart,
    render_create_multipart, render_list_parts, render_list_uploads,
  },
};

const MAX_PART_NUMBER: u32 = 10_000;

impl<B: KvStore + CdcSource + Clone + 'static, O: ObjStore + ObjStreamStore + Clone + 'static>
  S3Store<B, O>
{
  async fn load_upload(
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
    let id = self.plane.alloc_global(b"s3_upload").await?;
    let upload_id = format!("{id:016x}");
    let (content_type, user_meta) = extract_user_meta(ctx);
    let rec = MultipartUploadRecord {
      bucket_id: res.resource_id,
      upload_id: upload_id.clone(),
      key: key.to_owned(),
      content_type,
      user_meta,
      created_ms: now_ms(),
    };
    let kv = self.plane.store();
    let ukey = mp_upload_key(res.resource_id, &upload_id);
    let fence = kv.shard_fence(&ukey)?;
    let mut txn = kv.begin(None).await?;
    txn.put(ukey, icode::encode(&rec))?;
    txn.commit(&[fence], None).await?;

    let xml = render_create_multipart(bucket, key, &upload_id);
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/xml")
        .body(xml.into_bytes()),
    )
  }

  /// `PUT /{bucket}/{key}?partNumber={n}&uploadId={id}` — uploads one multipart part.
  pub async fn upload_part<G>(
    &self,
    ctx: &Ctx<G>,
    session: &AuthSession,
    bucket: &str,
    key: &str,
    part_number: u32,
    upload_id: &str,
  ) -> S3Result<Response> {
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
    let _up = self.load_upload(bucket_id, upload_id, key).await?;

    let data = ctx.body();
    let size_byte = data.len() as u64;
    let (etag_hi, etag_lo) = compute_etag_128(data);
    let etag_str = format_etag_str(etag_hi, etag_lo, 0);
    let crc = crc32c(data);
    let now = now_ms();

    let (inline_data, obj_key_str, new_ok) = if size_byte <= INLINE_MAX_BYTE {
      (data.to_vec(), String::new(), None)
    } else {
      let part_seq = self.plane.alloc_global(b"s3_blob").await?;
      let ok = scoped_obj_key(
        session.tenant_id,
        bucket_id,
        "mp",
        &format!("{upload_id}/{part_number}"),
        part_seq,
      )?;
      let verified = self.store_large_payload(&ok, data).await?;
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
      let _up_still = txn.get(&mp_upload_key(bucket_id, upload_id), None).await?.ok_or_else(
        || S3Error::new(S3ErrCode::NoSuchUpload, "multipart upload aborted or completed"),
      )?;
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
        Ok(Response::new(StatusCode::OK).header("etag", format!("\"{etag_str}\"")))
      }
      Err(err) => {
        if let Some(ok) = new_ok {
          self.delete_orphan_blobs(vec![ok]).await;
        }
        Err(err)
      }
    }
  }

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
    let xml = render_list_parts(
      bucket,
      key,
      upload_id,
      max_parts,
      is_truncated,
      next_marker,
      &part_li,
    );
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
    let max_uploads = match query.get("max-uploads") {
      Some(v) => v
        .parse::<usize>()
        .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "invalid max-uploads"))?
        .min(1_000),
      None => 1_000,
    };
    let (start, end) = mp_upload_bucket_range(res.resource_id);
    let pairs = self
      .plane
      .store()
      .scan(&KeyRange::forward(start, end, max_uploads), None, None)
      .await?;
    let mut upload_li = Vec::new();
    for pair in pairs {
      let rec: MultipartUploadRecord = icode::decode(&pair.val)
        .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt MultipartUploadRecord"))?;
      if rec.key.starts_with(prefix) {
        upload_li.push(UploadXmlEntry {
          key: rec.key,
          upload_id: rec.upload_id,
          created_ms: rec.created_ms,
        });
      }
    }
    let xml = render_list_uploads(bucket, prefix, max_uploads, &upload_li);
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/xml")
        .body(xml.into_bytes()),
    )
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

    let (placement, inline_data, blob_entry, new_obj_key, crc) = if total_size <= INLINE_MAX_BYTE {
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
      (Placement::Inline, assembled, None, None, c)
    } else {
      let blob_id = self.plane.alloc_global(b"s3_blob").await?;
      let final_ok = scoped_obj_key(session.tenant_id, bucket_id, "o", key, blob_id)?;
      let cond = PutCond::if_absent().with_codec(CodecKind::Lz4Fast);
      let init = StreamPutInit::new(final_ok.clone(), cond).with_checksum_alg(ChecksumAlg::Crc32c);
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
        Some(final_ok),
        crc,
      )
    };

    let (all_ps, all_pe) = mp_part_range(bucket_id, upload_id);
    let all_part_pairs = kv
      .scan(&KeyRange::forward(all_ps, all_pe, 10_001), None, None)
      .await?;

    let cur_key = object_current_key(bucket_id, key);
    let ex_key = extra_meta_key(bucket_id, key);
    let now = now_ms();

    let commit_res: S3Result<(Option<ObjKey>, Vec<ObjKey>)> = async {
      let mut txn = kv.begin(None).await?;
      let mut fence_li = Vec::new();
      let prev_cur = match txn.get(&cur_key, None).await? {
        Some(raw) => Some(
          icode::decode::<ObjectCurrentRecord>(&raw)
            .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectCurrentRecord"))?,
        ),
        None => None,
      };
      let next_seq = prev_cur.as_ref().map_or(1, |c| c.version_seq.saturating_add(1));
      let old_blob = self
        .dec_blob_ref_in_txn(
          &mut txn,
          &mut fence_li,
          prev_cur.as_ref().and_then(|c| c.blob_ref.as_ref()),
        )
        .await?;

      let blob_ref = blob_entry.as_ref().map(|entry| BlobRef {
        blob_id: entry.blob_id,
        pack_id: 0,
        offset: 0,
        len: entry.size_byte,
        packed: false,
      });

      let cur_rec = ObjectCurrentRecord {
        bucket_id,
        key: key.to_owned(),
        version_seq: next_seq,
        size_byte: total_size,
        etag: etag_hi,
        placement,
        inline_data: inline_data.clone(),
        blob_ref: blob_ref.clone(),
        updated_ms: now,
      };
      let ver_rec = ObjectVersionRecord {
        bucket_id,
        key: key.to_owned(),
        hlc_physical_ms: now,
        hlc_logical: 0,
        seq: next_seq,
        size_byte: total_size,
        etag: etag_hi,
        is_current: true,
        placement,
        inline_data,
        blob_ref,
      };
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
      };

      push_unique_fence(kv, &mut fence_li, &cur_key)?;
      txn.put(cur_key, icode::encode(&cur_rec))?;
      let ver_key = object_version_key(bucket_id, key, now, 0, next_seq);
      push_unique_fence(kv, &mut fence_li, &ver_key)?;
      txn.put(ver_key, icode::encode(&ver_rec))?;
      push_unique_fence(kv, &mut fence_li, &ex_key)?;
      txn.put(ex_key, icode::encode(&extra_rec))?;
      if let Some(entry) = blob_entry {
        let bkey = blob_entry_key(entry.blob_id);
        push_unique_fence(kv, &mut fence_li, &bkey)?;
        txn.put(bkey, icode::encode(&entry))?;
      }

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

      let mut sink = GatewayTxnSink::new(kv, &mut txn, &mut fence_li);
      let _ = stage_bucket_event(
        &self.plane,
        &mut sink,
        BucketEventReq {
          tenant_id: session.tenant_id,
          bucket,
          object_key: key,
          event_kind: "complete_multipart",
          payload: build_event_payload(bucket_id, bucket, key, &etag_str, total_size),
          ctx: &session.trigger_ctx,
          commit_ts: now,
        },
      )?;

      txn.commit(&fence_li, None).await?;
      Ok((old_blob, part_blobs))
    }
    .await;

    match commit_res {
      Ok((old_blob, mut part_blobs)) => {
        if let Some(ok) = old_blob {
          part_blobs.push(ok);
        }
        self.delete_orphan_blobs(part_blobs).await;
        let xml = render_complete_multipart(bucket, key, &etag_str);
        Ok(
          Response::new(StatusCode::OK)
            .header("content-type", "application/xml")
            .header("etag", format!("\"{etag_str}\""))
            .body(xml.into_bytes()),
        )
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
