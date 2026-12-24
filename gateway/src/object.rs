//! S3 object operations (`PutObject`, `CopyObject`, `GetObject`, `HeadObject`,
//! `DeleteObject`, `DeleteObjects`, `ListObjects`, `ListObjectsV2`).

use core::cell::RefCell;

use anydb_obj_s3::{
  BucketEventReq, ObjectCurrentRecord, ObjectVersionRecord, Placement,
  key::{object_current_key, object_version_key},
  placement_for, stage_bucket_event,
};
use anydb_spi_kv::{CdcSource, KvErr, KvStore, KvTxn, WriteCond};
use anydb_spi_obj::{
  ChecksumAlg, CodecKind, DEFAULT_CHUNK_BYTE, MAX_INFLIGHT_CHUNKS, MAX_SMALL_OBJ_BYTE, ObjErr,
  ObjKey, ObjStore, ObjStreamStore, PutCond, RangeSpec, StreamGetReq, StreamPutInit,
};
use anydb_spi_tenant::{AuthSession, CapMask};
use crc32c_simd::{Crc32cHasher, crc32c};
use hio::{
  buf::LocalBuf,
  spawn_local,
  srv::{Ctx, Response, StatusCode, StreamBody},
};

use crate::{
  auth::{CAP_S3_READ, CAP_S3_WRITE, now_ms, percent_decode},
  error::{S3ErrCode, S3Error, S3Result},
  meta::{
    BlobEntry, GatewayTxnSink, ObjectExtraMeta, S3Store, blob_entry_key, compute_etag_128,
    etag_header_matches, extra_meta_key, format_etag_str, parse_byte_range, push_unique_fence,
    scoped_obj_key,
  },
  xml::{format_http_date_ms, render_copy_object},
};

pub(crate) fn extract_user_meta<G>(ctx: &Ctx<G>) -> (String, Vec<(String, String)>) {
  let content_type = ctx
    .header("content-type")
    .filter(|s| !s.is_empty())
    .unwrap_or("application/octet-stream")
    .to_owned();
  let mut user_meta = Vec::new();
  for (name, val) in ctx.head().field_li() {
    let lower = name.to_ascii_lowercase();
    if let Some(suffix) = lower.strip_prefix("x-amz-meta-")
      && !suffix.is_empty()
    {
      user_meta.push((suffix.to_owned(), val.to_owned()));
    }
  }
  (content_type, user_meta)
}

pub(crate) fn validate_object_key(key: &str) -> S3Result<()> {
  if key.is_empty() || key.len() > 1024 || key.as_bytes().contains(&0) {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "invalid S3 object key",
    ));
  }
  Ok(())
}

fn push_json_escaped(out: &mut String, raw: &str) {
  use core::fmt::Write as _;
  for ch in raw.chars() {
    match ch {
      '"' => out.push_str("\\\""),
      '\\' => out.push_str("\\\\"),
      '\n' => out.push_str("\\n"),
      '\r' => out.push_str("\\r"),
      '\t' => out.push_str("\\t"),
      c if c.is_control() => {
        let _ = write!(out, "\\u{:04x}", c as u32);
      }
      c => out.push(c),
    }
  }
}

pub(crate) fn build_event_payload(
  bucket_id: u64,
  bucket: &str,
  key: &str,
  etag: &str,
  size_byte: u64,
) -> Vec<u8> {
  use core::fmt::Write as _;
  let mut out = String::with_capacity(64 + bucket.len() + key.len() + etag.len());
  let _ = write!(out, "{{\"bucket_id\":{bucket_id},\"bucket\":\"");
  push_json_escaped(&mut out, bucket);
  out.push_str("\",\"key\":\"");
  push_json_escaped(&mut out, key);
  out.push_str("\",\"etag\":\"");
  push_json_escaped(&mut out, etag);
  let _ = write!(out, "\",\"size\":{size_byte}}}");
  out.into_bytes()
}

fn apply_object_headers(
  mut resp: Response,
  etag: &str,
  updated_ms: u64,
  extra: Option<&ObjectExtraMeta>,
) -> Response {
  resp = resp
    .header("etag", format!("\"{etag}\""))
    .header("last-modified", format_http_date_ms(updated_ms))
    .header("accept-ranges", "bytes");
  if let Some(ex) = extra {
    if !ex.content_type.is_empty() {
      resp = resp.header("content-type", ex.content_type.clone());
    }
    for (k, v) in &ex.user_meta {
      resp = resp.header(format!("x-amz-meta-{k}"), v.clone());
    }
  } else {
    resp = resp.header("content-type", "application/octet-stream");
  }
  resp
}

impl<B: KvStore + CdcSource + Clone + 'static, O: ObjStore + ObjStreamStore + Clone + 'static>
  S3Store<B, O>
{
  pub(crate) async fn store_large_payload(
    &self,
    obj_key: &ObjKey,
    data: &[u8],
  ) -> S3Result<u32> {
    let crc = crc32c(data);
    let cond = PutCond::if_absent().with_codec(CodecKind::Lz4Fast);
    let meta = if data.len() <= MAX_SMALL_OBJ_BYTE {
      self.obj.put(obj_key, data, cond).await?
    } else {
      let init = StreamPutInit::new(obj_key.clone(), cond).with_checksum_alg(ChecksumAlg::Crc32c);
      let offset = RefCell::new(0usize);
      self
        .obj
        .put_stream(init, || {
          let mut pos = offset.borrow_mut();
          let chunk = if *pos >= data.len() {
            None
          } else {
            let end = (*pos + DEFAULT_CHUNK_BYTE).min(data.len());
            let slice = data[*pos..end].to_vec();
            *pos = end;
            Some(slice)
          };
          async move { Ok(chunk) }
        })
        .await?
    };
    if meta.size_byte != data.len() as u64 {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "object store size mismatch after write",
      ));
    }
    if meta.checksum.alg == ChecksumAlg::Crc32c && meta.checksum.value != crc {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "object store CRC32C mismatch after write",
      ));
    }
    Ok(crc)
  }

  /// `PUT /{bucket}/{key}` — writes inline (`<= 16 KiB`) or via `ObjStore` (`> 16 KiB`).
  pub async fn put_object<G>(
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
    let bucket_id = res.resource_id;
    let if_match = ctx.header("if-match");
    let if_none_match = ctx.header("if-none-match");

    if if_match.is_some() || if_none_match.is_some() {
      let existing = self.load_current_object(bucket_id, key).await?;
      check_write_preconditions(existing.as_ref(), if_match, if_none_match)?;
    }

    let data = ctx.body();
    let size_byte = data.len() as u64;
    let (etag_hi, etag_lo) = compute_etag_128(data);
    let etag_str = format_etag_str(etag_hi, etag_lo, 0);
    let crc = crc32c(data);
    let (content_type, user_meta) = extract_user_meta(ctx);
    let placement = placement_for(size_byte, false);

    let (inline_data, blob_entry, new_obj_key) = if placement == Placement::Inline {
      (data.to_vec(), None, None)
    } else {
      let blob_id = self.plane.alloc_global(b"s3_blob").await?;
      let ok = scoped_obj_key(session.tenant_id, bucket_id, "o", key, blob_id)?;
      let verified_crc = self.store_large_payload(&ok, data).await?;
      let entry = BlobEntry {
        blob_id,
        obj_key: ok.as_str().to_owned(),
        ref_cnt: 1,
        crc32c: verified_crc,
        size_byte,
      };
      (Vec::new(), Some(entry), Some(ok))
    };

    let kv = self.plane.store();
    let cur_key = object_current_key(bucket_id, key);
    let ex_key = extra_meta_key(bucket_id, key);
    let now = now_ms();

    let commit_res: S3Result<Option<ObjKey>> = async {
      let mut txn = kv.begin(None).await?;
      let mut fence_li = Vec::new();
      let prev_cur = match txn.get(&cur_key, None).await? {
        Some(raw) => Some(
          icode::decode::<ObjectCurrentRecord>(&raw)
            .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectCurrentRecord"))?,
        ),
        None => None,
      };
      let prev_ex = match txn.get(&ex_key, None).await? {
        Some(raw) => Some(
          icode::decode::<ObjectExtraMeta>(&raw)
            .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectExtraMeta"))?,
        ),
        None => None,
      };
      let prev_pair = prev_cur.map(|c| (c, prev_ex));
      check_write_preconditions(prev_pair.as_ref(), if_match, if_none_match)?;

      let next_seq = prev_pair
        .as_ref()
        .map_or(1, |(c, _)| c.version_seq.saturating_add(1));
      let old_blob = self
        .dec_blob_ref_in_txn(
          &mut txn,
          &mut fence_li,
          prev_pair.as_ref().and_then(|(c, _)| c.blob_ref.as_ref()),
        )
        .await?;

      let blob_ref = blob_entry.as_ref().map(|entry| anydb_obj_s3::BlobRef {
        blob_id: entry.blob_id,
        pack_id: 0,
        offset: 0,
        len: entry.size_byte,
        packed: placement == Placement::Pack,
      });

      let cur_rec = ObjectCurrentRecord {
        bucket_id,
        key: key.to_owned(),
        version_seq: next_seq,
        size_byte,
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
        size_byte,
        etag: etag_hi,
        is_current: true,
        placement,
        inline_data,
        blob_ref,
      };
      let extra_rec = ObjectExtraMeta {
        etag_hi,
        etag_lo,
        multipart_parts: 0,
        crc32c: crc,
        obj_key: blob_entry
          .as_ref()
          .map_or_else(String::new, |e| e.obj_key.clone()),
        content_type,
        user_meta,
      };

      push_unique_fence(kv, &mut fence_li, &cur_key)?;
      let cond = if if_none_match.is_some_and(|v| v.trim() == "*") && prev_pair.is_none() {
        WriteCond::IfAbsent
      } else {
        WriteCond::None
      };
      txn.put_cond(cur_key, icode::encode(&cur_rec), cond)?;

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

      let mut sink = GatewayTxnSink::new(kv, &mut txn, &mut fence_li);
      let _ = stage_bucket_event(
        &self.plane,
        &mut sink,
        BucketEventReq {
          tenant_id: session.tenant_id,
          bucket,
          object_key: key,
          event_kind: "put",
          payload: build_event_payload(bucket_id, bucket, key, &etag_str, size_byte),
          ctx: &session.trigger_ctx,
          commit_ts: now,
        },
      )?;

      txn.commit(&fence_li, None).await.map_err(|err| {
        if matches!(err, KvErr::Conflict | KvErr::AlreadyExists)
          && (if_match.is_some() || if_none_match.is_some())
        {
          S3Error::new(S3ErrCode::PreconditionFailed, "concurrent conditional conflict")
        } else {
          S3Error::from(err)
        }
      })?;
      Ok(old_blob)
    }
    .await;

    match commit_res {
      Ok(old_blob) => {
        if let Some(old_ok) = old_blob {
          self.delete_orphan_blobs(vec![old_ok]).await;
        }
        Ok(Response::new(StatusCode::OK).header("etag", format!("\"{etag_str}\"")))
      }
      Err(err) => {
        if let Some(new_ok) = new_obj_key {
          self.delete_orphan_blobs(vec![new_ok]).await;
        }
        Err(err)
      }
    }
  }

  /// `PUT /{bucket}/{key}` with `x-amz-copy-source` — zero-copy same-pool object copy.
  pub async fn copy_object<G>(
    &self,
    ctx: &Ctx<G>,
    session: &AuthSession,
    dst_bucket: &str,
    dst_key: &str,
    copy_source: &str,
  ) -> S3Result<Response> {
    validate_object_key(dst_key)?;
    let (src_bucket, src_key) = parse_copy_source(copy_source)?;
    let src_res = self
      .authorize_bucket(session, &src_bucket, CapMask::from_raw(CAP_S3_READ))
      .await?;
    let dst_res = self
      .authorize_bucket(session, dst_bucket, CapMask::from_raw(CAP_S3_WRITE))
      .await?;

    let src_if_match = ctx.header("x-amz-copy-source-if-match");
    let src_if_none = ctx.header("x-amz-copy-source-if-none-match");
    let dst_if_match = ctx.header("if-match");
    let dst_if_none = ctx.header("if-none-match");
    let replace_meta = ctx
      .header("x-amz-metadata-directive")
      .is_some_and(|v| v.eq_ignore_ascii_case("REPLACE"));

    let kv = self.plane.store();
    let src_cur_key = object_current_key(src_res.resource_id, &src_key);
    let dst_cur_key = object_current_key(dst_res.resource_id, dst_key);
    let dst_ex_key = extra_meta_key(dst_res.resource_id, dst_key);
    let now = now_ms();

    let mut txn = kv.begin(None).await?;
    let mut fence_li = Vec::new();

    let Some(src_raw) = txn.get(&src_cur_key, None).await? else {
      return Err(S3Error::new(
        S3ErrCode::NoSuchKey,
        "copy source object does not exist",
      ));
    };
    let src_cur: ObjectCurrentRecord = icode::decode(&src_raw)
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt source ObjectCurrentRecord"))?;
    let src_ex = match txn.get(&extra_meta_key(src_res.resource_id, &src_key), None).await? {
      Some(raw) => Some(
        icode::decode::<ObjectExtraMeta>(&raw)
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt source ObjectExtraMeta"))?,
      ),
      None => None,
    };
    let src_etag = src_ex
      .as_ref()
      .map_or_else(|| format!("{:016x}", src_cur.etag), ObjectExtraMeta::etag_str);
    if let Some(m) = src_if_match
      && !etag_header_matches(m, &src_etag)
    {
      return Err(S3Error::new(
        S3ErrCode::PreconditionFailed,
        "copy source If-Match failed",
      ));
    }
    if let Some(nm) = src_if_none
      && etag_header_matches(nm, &src_etag)
    {
      return Err(S3Error::new(
        S3ErrCode::PreconditionFailed,
        "copy source If-None-Match failed",
      ));
    }

    let prev_dst = match txn.get(&dst_cur_key, None).await? {
      Some(raw) => Some(
        icode::decode::<ObjectCurrentRecord>(&raw)
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt dest ObjectCurrentRecord"))?,
      ),
      None => None,
    };
    let prev_dst_ex = match txn.get(&dst_ex_key, None).await? {
      Some(raw) => Some(
        icode::decode::<ObjectExtraMeta>(&raw)
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt dest ObjectExtraMeta"))?,
      ),
      None => None,
    };
    let prev_pair = prev_dst.map(|c| (c, prev_dst_ex));
    check_write_preconditions(prev_pair.as_ref(), dst_if_match, dst_if_none)?;

    let same_blob = prev_pair
      .as_ref()
      .and_then(|(c, _)| c.blob_ref.as_ref().map(|b| b.blob_id))
      .zip(src_cur.blob_ref.as_ref().map(|b| b.blob_id))
      .is_some_and(|(a, b)| a == b);

    let old_blob = if same_blob {
      None
    } else {
      let old = self
        .dec_blob_ref_in_txn(
          &mut txn,
          &mut fence_li,
          prev_pair.as_ref().and_then(|(c, _)| c.blob_ref.as_ref()),
        )
        .await?;
      if let Some(bref) = &src_cur.blob_ref {
        let bkey = blob_entry_key(bref.blob_id);
        let raw_entry = txn.get(&bkey, None).await?.ok_or_else(|| {
          S3Error::new(S3ErrCode::NoSuchKey, "source blob reference missing")
        })?;
        let mut entry: BlobEntry = icode::decode(&raw_entry)
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt BlobEntry"))?;
        entry.ref_cnt = entry.ref_cnt.saturating_add(1);
        push_unique_fence(kv, &mut fence_li, &bkey)?;
        txn.put(bkey, icode::encode(&entry))?;
      }
      old
    };

    let next_seq = prev_pair
      .as_ref()
      .map_or(1, |(c, _)| c.version_seq.saturating_add(1));
    let dst_cur = ObjectCurrentRecord {
      bucket_id: dst_res.resource_id,
      key: dst_key.to_owned(),
      version_seq: next_seq,
      size_byte: src_cur.size_byte,
      etag: src_cur.etag,
      placement: src_cur.placement,
      inline_data: src_cur.inline_data.clone(),
      blob_ref: src_cur.blob_ref.clone(),
      updated_ms: now,
    };
    let dst_ver = ObjectVersionRecord {
      bucket_id: dst_res.resource_id,
      key: dst_key.to_owned(),
      hlc_physical_ms: now,
      hlc_logical: 0,
      seq: next_seq,
      size_byte: src_cur.size_byte,
      etag: src_cur.etag,
      is_current: true,
      placement: src_cur.placement,
      inline_data: src_cur.inline_data,
      blob_ref: src_cur.blob_ref,
    };
    let (new_ct, new_um) = if replace_meta {
      extract_user_meta(ctx)
    } else if let Some(ex) = &src_ex {
      (ex.content_type.clone(), ex.user_meta.clone())
    } else {
      (String::from("application/octet-stream"), Vec::new())
    };
    let dst_ex = ObjectExtraMeta {
      etag_hi: src_ex.as_ref().map_or(src_cur.etag, |e| e.etag_hi),
      etag_lo: src_ex.as_ref().map_or(0, |e| e.etag_lo),
      multipart_parts: src_ex.as_ref().map_or(0, |e| e.multipart_parts),
      crc32c: src_ex.as_ref().map_or(0, |e| e.crc32c),
      obj_key: src_ex.as_ref().map_or_else(String::new, |e| e.obj_key.clone()),
      content_type: new_ct,
      user_meta: new_um,
    };

    push_unique_fence(kv, &mut fence_li, &dst_cur_key)?;
    txn.put(dst_cur_key, icode::encode(&dst_cur))?;
    let ver_key = object_version_key(dst_res.resource_id, dst_key, now, 0, next_seq);
    push_unique_fence(kv, &mut fence_li, &ver_key)?;
    txn.put(ver_key, icode::encode(&dst_ver))?;
    push_unique_fence(kv, &mut fence_li, &dst_ex_key)?;
    txn.put(dst_ex_key, icode::encode(&dst_ex))?;

    let mut sink = GatewayTxnSink::new(kv, &mut txn, &mut fence_li);
    let _ = stage_bucket_event(
      &self.plane,
      &mut sink,
      BucketEventReq {
        tenant_id: session.tenant_id,
        bucket: dst_bucket,
        object_key: dst_key,
        event_kind: "put",
        payload: build_event_payload(
          dst_res.resource_id,
          dst_bucket,
          dst_key,
          &src_etag,
          src_cur.size_byte,
        ),
        ctx: &session.trigger_ctx,
        commit_ts: now,
      },
    )?;

    txn.commit(&fence_li, None).await?;
    if let Some(old_ok) = old_blob {
      self.delete_orphan_blobs(vec![old_ok]).await;
    }
    let xml = render_copy_object(now, &src_etag);
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/xml")
        .header("etag", format!("\"{src_etag}\""))
        .body(xml.into_bytes()),
    )
  }

  /// `GET` / `HEAD /{bucket}/{key}` with `Range`, `If-Match`, `If-None-Match`, and streaming support.
  pub async fn get_or_head_object<G>(
    &self,
    ctx: &Ctx<G>,
    session: &AuthSession,
    bucket: &str,
    key: &str,
    is_head: bool,
  ) -> S3Result<Response> {
    validate_object_key(key)?;
    let res = self
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_READ))
      .await?;
    let Some((cur, ex)) = self.load_current_object(res.resource_id, key).await? else {
      return Err(S3Error::new(S3ErrCode::NoSuchKey, "object key does not exist"));
    };
    let etag = ex
      .as_ref()
      .map_or_else(|| format!("{:016x}", cur.etag), ObjectExtraMeta::etag_str);

    if let Some(m) = ctx.header("if-match")
      && !etag_header_matches(m, &etag)
    {
      return Err(S3Error::new(S3ErrCode::PreconditionFailed, "If-Match failed"));
    }
    if let Some(nm) = ctx.header("if-none-match")
      && etag_header_matches(nm, &etag)
    {
      return Ok(
        Response::new(StatusCode::NOT_MODIFIED).header("etag", format!("\"{etag}\"")),
      );
    }

    let range_bounds = if let Some(range_hdr) = ctx.header("range") {
      match parse_byte_range(range_hdr, cur.size_byte) {
        Ok(bounds) => Some(bounds),
        Err(err) => {
          return Ok(
            err
              .into_response(ctx.method(), ctx.head().path(), "s3-range")
              .header("content-range", format!("bytes */{}", cur.size_byte)),
          );
        }
      }
    } else {
      None
    };

    let (status, slice_len) = match range_bounds {
      Some((start, end)) => (StatusCode::from_u16(206), end - start + 1),
      None => (StatusCode::OK, cur.size_byte),
    };

    if is_head {
      let mut resp = Response::new(status);
      if slice_len <= MAX_SMALL_OBJ_BYTE as u64 {
        resp = resp.body(vec![0u8; slice_len as usize]);
      } else {
        let (tx, stream) = StreamBody::channel(1);
        drop(tx);
        resp = resp.stream_body(stream);
      }
      if let Some((start, end)) = range_bounds {
        resp = resp.header("content-range", format!("bytes {start}-{end}/{}", cur.size_byte));
      }
      return Ok(apply_object_headers(resp, &etag, cur.updated_ms, ex.as_ref()));
    }

    if cur.placement == Placement::Inline {
      let payload = match range_bounds {
        Some((start, end)) => cur
          .inline_data
          .get(start as usize..=end as usize)
          .ok_or_else(|| S3Error::new(S3ErrCode::InvalidRange, "inline slice out of bounds"))?
          .to_vec(),
        None => cur.inline_data,
      };
      let mut resp = Response::from_vec(status, payload);
      if let Some((start, end)) = range_bounds {
        resp = resp.header("content-range", format!("bytes {start}-{end}/{}", cur.size_byte));
      }
      return Ok(apply_object_headers(resp, &etag, cur.updated_ms, ex.as_ref()));
    }

    let extra = ex.as_ref().ok_or_else(|| {
      S3Error::new(S3ErrCode::InternalError, "missing ObjectExtraMeta for out-of-line object")
    })?;
    let obj_key = ObjKey::parse(&extra.obj_key)?;
    if slice_len <= MAX_SMALL_OBJ_BYTE as u64 {
      let payload = match range_bounds {
        Some((start, end)) => {
          let len = u32::try_from(end - start + 1)
            .map_err(|_| S3Error::new(S3ErrCode::InvalidRange, "range exceeds u32"))?;
          self
            .obj
            .range_read(&obj_key, RangeSpec { off: start, len })
            .await?
        }
        None => {
          let obj_data = self.obj.get(&obj_key).await?;
          if extra.crc32c != 0 && crc32c(&obj_data.data) != extra.crc32c {
            return Err(S3Error::new(
              S3ErrCode::InternalError,
              "object payload failed CRC32C integrity check",
            ));
          }
          obj_data.data
        }
      };
      let mut resp = Response::from_vec(status, payload);
      if let Some((start, end)) = range_bounds {
        resp = resp.header("content-range", format!("bytes {start}-{end}/{}", cur.size_byte));
      }
      return Ok(apply_object_headers(resp, &etag, cur.updated_ms, Some(extra)));
    }

    let range_spec = match range_bounds {
      Some((start, end)) => {
        let len = u32::try_from(end - start + 1)
          .map_err(|_| S3Error::new(S3ErrCode::InvalidRange, "streaming range exceeds u32"))?;
        Some(RangeSpec { off: start, len })
      }
      None => None,
    };
    let expected_crc = if range_bounds.is_none() && extra.crc32c != 0 {
      Some(extra.crc32c)
    } else {
      None
    };
    let (tx, stream_body) = StreamBody::channel(8);
    let obj = self.obj.clone();
    spawn_local(async move {
      let mut hasher = Crc32cHasher::new();
      let tx_chunk = tx.clone();
      let req = StreamGetReq {
        key: obj_key,
        range: range_spec,
        chunk_byte: DEFAULT_CHUNK_BYTE,
        max_inflight: MAX_INFLIGHT_CHUNKS,
      };
      let res = obj
        .get_stream(req, move |chunk| {
          let tx_inner = tx_chunk.clone();
          if expected_crc.is_some() {
            hasher.update(&chunk);
          }
          async move {
            tx_inner
              .send(LocalBuf::from_vec(chunk))
              .await
              .map_err(|_| ObjErr::Cancelled)
          }
        })
        .await;
      if let Err(err) = res {
        log::debug!("s3 get_stream failed: {err}");
      } else if let Some(expected) = expected_crc
        && hasher.finalize() != expected
      {
        log::warn!("s3 streamed object CRC32C mismatch");
      }
      drop(tx);
    })
    .detach();

    let mut resp = Response::stream_with(status, stream_body);
    if let Some((start, end)) = range_bounds {
      resp = resp.header("content-range", format!("bytes {start}-{end}/{}", cur.size_byte));
    }
    Ok(apply_object_headers(resp, &etag, cur.updated_ms, Some(extra)))
  }
}

fn check_write_preconditions(
  existing: Option<&(ObjectCurrentRecord, Option<ObjectExtraMeta>)>,
  if_match: Option<&str>,
  if_none_match: Option<&str>,
) -> S3Result<()> {
  if let Some(m) = if_match {
    let Some((cur, ex)) = existing else {
      return Err(S3Error::new(
        S3ErrCode::PreconditionFailed,
        "If-Match target object does not exist",
      ));
    };
    let etag = ex
      .as_ref()
      .map_or_else(|| format!("{:016x}", cur.etag), ObjectExtraMeta::etag_str);
    if !etag_header_matches(m, &etag) {
      return Err(S3Error::new(
        S3ErrCode::PreconditionFailed,
        "If-Match ETag mismatch",
      ));
    }
  }
  if let Some(nm) = if_none_match
    && let Some((cur, ex)) = existing
  {
    let etag = ex
      .as_ref()
      .map_or_else(|| format!("{:016x}", cur.etag), ObjectExtraMeta::etag_str);
    if etag_header_matches(nm, &etag) {
      return Err(S3Error::new(
        S3ErrCode::PreconditionFailed,
        "If-None-Match condition failed",
      ));
    }
  }
  Ok(())
}

fn parse_copy_source(raw: &str) -> S3Result<(String, String)> {
  let no_query = raw.split('?').next().unwrap_or(raw);
  let trimmed = no_query.strip_prefix('/').unwrap_or(no_query);
  let Some((b_raw, k_raw)) = trimmed.split_once('/') else {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "x-amz-copy-source must be /{bucket}/{key}",
    ));
  };
  if b_raw.is_empty() || k_raw.is_empty() {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "invalid x-amz-copy-source",
    ));
  }
  Ok((percent_decode(b_raw)?, percent_decode(k_raw)?))
}

#[cfg(test)]
mod tests {
  use core::str::from_utf8;

  use super::build_event_payload;

  #[test]
  fn build_event_payload_escapes_json_special_chars() {
    let raw = build_event_payload(7, "bkt", "dir/a\"b\\c\nd.txt", "etag1", 42);
    let text = from_utf8(&raw).expect("utf8");
    assert_eq!(
      text,
      r#"{"bucket_id":7,"bucket":"bkt","key":"dir/a\"b\\c\nd.txt","etag":"etag1","size":42}"#
    );
  }
}
