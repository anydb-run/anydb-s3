//! S3 object deletion and listing (`DeleteObject`, `DeleteObjects`, `ListObjects`, `ListObjectsV2`).

use anydb_obj_s3::{
  BucketEventReq, ObjectCurrentRecord,
  key::{
    ObjKey as S3MetaKey, bucket_object_range, decode_obj_key, object_current_key,
    object_prefix_bounds,
  },
  stage_bucket_event,
};
use anydb_spi_kv::{CdcSource, KeyRange, KvStore, KvTxn};
use anydb_spi_obj::{ObjStore, ObjStreamStore};
use anydb_spi_tenant::{AuthSession, CapMask};
use hio::srv::{Response, StatusCode};
use ihash::{HashSet, HashSetExt};

use crate::{
  auth::{CAP_S3_DELETE, CAP_S3_READ, QueryParams, now_ms, percent_decode, refresh_tenant_state},
  error::{S3ErrCode, S3Error, S3Result},
  meta::{GatewayTxnSink, ObjectExtraMeta, S3Store, extra_meta_key, push_unique_fence},
  object::{build_event_payload, validate_object_key},
  xml::{
    ListObjectsXml, ObjectXmlEntry, parse_delete_xml, render_delete_objects, render_list_objects,
  },
};

const MAX_LIST_KEYS: usize = 1_000;
const SCAN_BATCH_CAP: usize = 128;

impl<B: KvStore + CdcSource + Clone + 'static, O: ObjStore + ObjStreamStore + Clone + 'static>
  S3Store<B, O>
{
  /// `DELETE /{bucket}/{key}` — removes object metadata, decrements `BlobEntry`, and stages delete event.
  pub async fn delete_object(
    &self,
    session: &AuthSession,
    bucket: &str,
    key: &str,
  ) -> S3Result<Response> {
    validate_object_key(key)?;
    let res = self
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_DELETE))
      .await?;
    let kv = self.plane.store();
    let cur_key = object_current_key(res.resource_id, key);
    let ex_key = extra_meta_key(res.resource_id, key);
    let now = now_ms();

    let mut txn = kv.begin(None).await?;
    let mut fence_li = Vec::new();
    let mut orphan = None;
    if let Some(raw) = txn.get(&cur_key, None).await? {
      let cur: ObjectCurrentRecord = icode::decode(&raw)
        .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectCurrentRecord"))?;
      orphan = self
        .dec_blob_ref_in_txn(&mut txn, &mut fence_li, cur.blob_ref.as_ref())
        .await?;
      push_unique_fence(kv, &mut fence_li, &cur_key)?;
      txn.delete(cur_key)?;
      push_unique_fence(kv, &mut fence_li, &ex_key)?;
      txn.delete(ex_key)?;

      let mut sink = GatewayTxnSink::new(kv, &mut txn, &mut fence_li);
      let _ = stage_bucket_event(
        &self.plane,
        &mut sink,
        BucketEventReq {
          tenant_id: session.tenant_id,
          bucket,
          object_key: key,
          event_kind: "delete",
          payload: build_event_payload(res.resource_id, bucket, key, "", cur.size_byte),
          ctx: &session.trigger_ctx,
          commit_ts: now,
        },
      )?;
      txn.commit(&fence_li, None).await?;
    } else {
      txn.rollback().await?;
    }
    if let Some(ok) = orphan {
      self.delete_orphan_blobs(vec![ok]).await;
    }
    Ok(Response::new(StatusCode::NO_CONTENT))
  }

  /// `POST /{bucket}?delete` — batch deletes up to 1000 keys with transactional event staging.
  pub async fn delete_objects(
    &self,
    session: &AuthSession,
    bucket: &str,
    body: &[u8],
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_DELETE))
      .await?;
    let req = parse_delete_xml(body)?;
    let kv = self.plane.store();
    let now = now_ms();

    let mut txn = kv.begin(None).await?;
    let mut fence_li = Vec::new();
    let mut deleted_li = Vec::with_capacity(req.key_li.len());
    let mut orphan_li = Vec::new();

    for key in &req.key_li {
      validate_object_key(key)?;
      let cur_key = object_current_key(res.resource_id, key);
      let ex_key = extra_meta_key(res.resource_id, key);
      if let Some(raw) = txn.get(&cur_key, None).await? {
        let cur: ObjectCurrentRecord = icode::decode(&raw)
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectCurrentRecord"))?;
        if let Some(ok) = self
          .dec_blob_ref_in_txn(&mut txn, &mut fence_li, cur.blob_ref.as_ref())
          .await?
        {
          orphan_li.push(ok);
        }
        push_unique_fence(kv, &mut fence_li, &cur_key)?;
        txn.delete(cur_key)?;
        push_unique_fence(kv, &mut fence_li, &ex_key)?;
        txn.delete(ex_key)?;
        let mut sink = GatewayTxnSink::new(kv, &mut txn, &mut fence_li);
        let _ = stage_bucket_event(
          &self.plane,
          &mut sink,
          BucketEventReq {
            tenant_id: session.tenant_id,
            bucket,
            object_key: key,
            event_kind: "delete",
            payload: build_event_payload(res.resource_id, bucket, key, "", cur.size_byte),
            ctx: &session.trigger_ctx,
            commit_ts: now,
          },
        )?;
      }
      deleted_li.push(key.clone());
    }
    if !fence_li.is_empty() {
      txn.commit(&fence_li, None).await?;
    } else {
      txn.rollback().await?;
    }
    self.delete_orphan_blobs(orphan_li).await;
    let xml = render_delete_objects(req.quiet, &deleted_li, &[]);
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/xml")
        .body(xml.into_bytes()),
    )
  }

  /// `GET /{bucket}` — `ListObjects` (v1) and `ListObjectsV2` (v2) with `O(K log N)` delimiter skip-scan.
  pub async fn list_objects(
    &self,
    session: &AuthSession,
    bucket: &str,
    query: &QueryParams,
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_READ))
      .await?;
    let bucket_id = res.resource_id;
    let is_v2 = query.get("list-type") == Some("2");
    let prefix = query.get("prefix").unwrap_or("");
    let delimiter = query.get("delimiter");
    if let Some(delim) = delimiter
      && (delim.is_empty() || delim.as_bytes().contains(&0))
    {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "invalid delimiter parameter",
      ));
    }
    let max_keys = match query.get("max-keys") {
      Some(raw) => raw
        .parse::<usize>()
        .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "invalid max-keys"))?
        .min(MAX_LIST_KEYS),
      None => MAX_LIST_KEYS,
    };

    let cont_token = query.get("continuation-token");
    let start_after = query.get("start-after");
    let marker = query.get("marker");
    let cursor_decoded = if is_v2 {
      if let Some(tok) = cont_token {
        Some(percent_decode(tok)?)
      } else {
        start_after.map(str::to_owned)
      }
    } else {
      marker.map(str::to_owned)
    };

    let mut item_li: Vec<ObjectXmlEntry> = Vec::new();
    let mut common_li: Vec<String> = Vec::new();
    let mut common_seen: HashSet<String> = HashSet::new();
    let mut last_cursor: Option<String> = None;
    let mut is_truncated = false;

    if max_keys > 0 {
      let kv = self.plane.store();
      let (bucket_start, bucket_end) = bucket_object_range(bucket_id);
      let mut lower = match cursor_decoded.as_deref() {
        Some(cur) => {
          if let Some(delim) = delimiter
            && cur.ends_with(delim)
            && let Some((_, end)) = object_prefix_bounds(bucket_id, cur)
          {
            end
          } else {
            let mut next = object_current_key(bucket_id, cur);
            next.push(0);
            next
          }
        }
        None if !prefix.is_empty() => object_prefix_bounds(bucket_id, prefix)
          .map_or_else(|| object_current_key(bucket_id, prefix), |(s, _)| s),
        None => bucket_start.clone(),
      };
      if lower < bucket_start {
        lower = bucket_start;
      }

      'outer: loop {
        if lower >= bucket_end {
          break;
        }
        let need = max_keys
          .saturating_sub(item_li.len() + common_li.len())
          .saturating_add(1)
          .clamp(16, SCAN_BATCH_CAP);
        let batch = kv
          .scan(&KeyRange::forward(lower.clone(), bucket_end.clone(), need), None, None)
          .await?;
        if batch.is_empty() {
          break;
        }
        let batch_len = batch.len();
        let mut advanced_by_skip = false;
        let mut last_raw_key = Vec::new();
        for pair in batch {
          last_raw_key = pair.key.clone();
          let Ok(S3MetaKey::ObjectCurrent {
            bucket_id: row_bid,
            key,
          }) = decode_obj_key(&pair.key)
          else {
            continue;
          };
          if row_bid != bucket_id || !key.starts_with(prefix) {
            break 'outer;
          }
          if let Some(delim) = delimiter {
            let rest = &key[prefix.len()..];
            if let Some(pos) = rest.find(delim) {
              let mut common = String::with_capacity(prefix.len() + pos + delim.len());
              common.push_str(prefix);
              common.push_str(&rest[..pos]);
              common.push_str(delim);
              let fresh = common_seen.insert(common.clone());
              if fresh {
                if item_li.len() + common_li.len() >= max_keys {
                  is_truncated = true;
                  break 'outer;
                }
                common_li.push(common.clone());
                last_cursor = Some(common.clone());
              }
              let skip = object_prefix_bounds(bucket_id, &common)
                .map_or_else(Vec::new, |(_, end)| end);
              if skip.is_empty() || skip >= bucket_end {
                break 'outer;
              }
              if item_li.len() + common_li.len() >= max_keys {
                let probe = kv
                  .scan(&KeyRange::forward(skip, bucket_end.clone(), 1), None, None)
                  .await?;
                is_truncated = probe.into_iter().any(|p| {
                  matches!(
                    decode_obj_key(&p.key),
                    Ok(S3MetaKey::ObjectCurrent { bucket_id: b, key: k })
                      if b == bucket_id && k.starts_with(prefix)
                  )
                });
                break 'outer;
              }
              lower = skip;
              advanced_by_skip = true;
              break;
            }
          }
          if item_li.len() + common_li.len() >= max_keys {
            is_truncated = true;
            break 'outer;
          }
          let cur: ObjectCurrentRecord = icode::decode(&pair.val)
            .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectCurrentRecord"))?;
          let etag = match kv.get(&extra_meta_key(bucket_id, &key), None, None).await? {
            Some(ex_raw) => icode::decode::<ObjectExtraMeta>(&ex_raw)
              .map(|ex| ex.etag_str())
              .unwrap_or_else(|_| format!("{:016x}", cur.etag)),
            None => format!("{:016x}", cur.etag),
          };
          last_cursor = Some(key.clone());
          item_li.push(ObjectXmlEntry {
            key,
            updated_ms: cur.updated_ms,
            etag,
            size_byte: cur.size_byte,
          });
        }
        if !advanced_by_skip {
          if batch_len < need {
            break;
          }
          last_raw_key.push(0);
          lower = last_raw_key;
        }
      }
    }

    let next_tok = if is_truncated { last_cursor } else { None };
    let xml = render_list_objects(&ListObjectsXml {
      bucket,
      prefix,
      delimiter,
      max_keys,
      is_v2,
      is_truncated,
      marker_or_start_after: if is_v2 { start_after } else { marker },
      continuation_token: cont_token,
      next_token: next_tok.as_deref(),
      item_li: &item_li,
      common_prefix_li: &common_li,
    });
    let _ = refresh_tenant_state(&self.plane, session.tenant_id).await;
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/xml")
        .body(xml.into_bytes()),
    )
  }
}
