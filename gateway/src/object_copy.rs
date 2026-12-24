//! S3 server-side `CopyObject` operation and source-header parsing.

use anydb_obj_s3::{
  BucketEventReq, ObjectCurrentRecord, ObjectVersionRecord,
  key::{object_current_key, object_version_key},
  stage_bucket_event,
};
use anydb_spi_kv::{CdcSource, KvStore, KvTxn};
use anydb_spi_obj::{ObjStore, ObjStreamStore};
use anydb_spi_tenant::{AuthSession, CapMask};
use hio::srv::{Ctx, Response, StatusCode};

use crate::{
  auth::{CAP_S3_READ, CAP_S3_WRITE, now_ms, percent_decode},
  error::{S3ErrCode, S3Error, S3Result},
  meta::{
    BlobEntry, GatewayTxnSink, ObjectExtraMeta, S3Store, blob_entry_key, etag_header_matches,
    extra_meta_key, push_unique_fence,
  },
  object::{
    build_event_payload, check_write_preconditions, extract_user_meta, validate_object_key,
  },
  xml::render_copy_object,
};

impl<B: KvStore + CdcSource + Clone + 'static, O: ObjStore + ObjStreamStore + Clone + 'static>
  S3Store<B, O>
{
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
