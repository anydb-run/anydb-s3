//! Tenant-scoped S3 bucket lifecycle (`ListBuckets`, `CreateBucket`, `HeadBucket`, `DeleteBucket`)
//! and bucket notification configuration (`?notification`).

use anydb_obj_s3::{
  BucketNotificationRule, EVENT_OBJECT_CREATED_COMPLETE_MULTIPART, EVENT_OBJECT_CREATED_PUT,
  EVENT_OBJECT_REMOVED_DELETE, key::bucket_object_range,
};
use anydb_spi_kv::{CdcSource, KeyRange, KvStore, KvTxn, LockMode, LockWaitPolicy};
use anydb_spi_obj::{ObjErr, ObjKey, ObjStore, ObjStreamStore};
use anydb_spi_tenant::{AuthSession, CapMask, TenantAuthSpi};
use anydb_spi_type::{EngineId, EngineMask, ResourceId};
use anydb_tenant::{CAP_TENANT_ADMIN, RESOURCE_ACTIVE, ResourceArgs};
use hio::srv::{Response, StatusCode};

use crate::{
  auth::{
    CAP_S3_ADMIN, CAP_S3_ALL, CAP_S3_DELETE, CAP_S3_READ, CAP_S3_WRITE, refresh_tenant_state,
  },
  error::{S3ErrCode, S3Error, S3Result},
  meta::{
    DEFAULT_BUCKET_NS, MultipartPartRecord, MultipartUploadRecord, S3Store, bucket_cfg_range,
    bucket_lifecycle_lock_key, cleanup_bucket_all_range, cleanup_bucket_key,
    cleanup_upload_all_range, cleanup_upload_bucket_range, decode_cleanup_bucket_key,
    decode_cleanup_upload_key, extra_meta_bucket_range, is_valid_bucket_name, mp_part_range,
    mp_upload_bucket_range, mp_upload_index_bucket_range, mp_upload_index_key, push_unique_fence,
    s3_hub, version_list_bucket_range, version_meta_bucket_range,
  },
  usage_quota::{QuotaScopeKey, S3QuotaLeaseSpi, S3UsageSink},
  xml::{BucketXmlEntry, render_list_buckets},
  xml_version::{parse_notification_xml, render_notification_config},
};

const DELETE_BATCH_LIMIT: usize = 256;

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Store<B, O, S, L>
{
  /// `GET /` — lists all active S3 buckets owned by `session.tenant_id`.
  pub async fn list_buckets(&self, session: &AuthSession) -> S3Result<Response> {
    if !session.cap_mask.contains(CapMask::from_raw(CAP_S3_READ)) {
      return Err(S3Error::new(
        S3ErrCode::AccessDenied,
        "principal lacks S3 read capability",
      ));
    }
    refresh_tenant_state(&self.plane, session.tenant_id).await?;
    let gate = self.plane.check_gate_fresh(session.tenant_id)?;
    if gate.blocks_engine(EngineId::S3) {
      return Err(S3Error::new(
        S3ErrCode::AccessDenied,
        "S3 engine disabled or tenant suspended",
      ));
    }
    let is_admin = session.cap_mask.raw() & CAP_TENANT_ADMIN != 0;
    let all_resources = self.plane.resources_of(session.tenant_id).await?;
    let mut bucket_li = Vec::new();
    for res in all_resources {
      if res.engine_id != EngineId::S3.get()
        || res.namespace != DEFAULT_BUCKET_NS
        || res.state != RESOURCE_ACTIVE
      {
        continue;
      }
      if !is_admin {
        let Some(rid) = ResourceId::new(res.resource_id) else {
          continue;
        };
        if self.plane.gate_is_stale() {
          self.plane.sync_gate_cdc().await?;
        }
        if !self
          .plane
          .authorize(session, rid, CapMask::from_raw(CAP_S3_READ))
          .await?
        {
          continue;
        }
      }
      bucket_li.push(BucketXmlEntry {
        name: res.name,
        created_ms: res.created_ms,
      });
    }
    bucket_li.sort_by(|a, b| a.name.cmp(&b.name));
    let owner_id = format!("tenant-{}", session.tenant_id.get());
    let body = render_list_buckets(&owner_id, &bucket_li);
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/xml")
        .body(body.into_bytes()),
    )
  }

  /// `PUT /{bucket}` — provisions a new S3 bucket inside `session.tenant_id`.
  pub async fn create_bucket(
    &self,
    session: &AuthSession,
    bucket: &str,
    object_lock_enabled: bool,
  ) -> S3Result<Response> {
    if !session.cap_mask.contains(CapMask::from_raw(CAP_S3_WRITE)) {
      return Err(S3Error::new(
        S3ErrCode::AccessDenied,
        "principal lacks S3 write capability",
      ));
    }
    if !is_valid_bucket_name(bucket) {
      return Err(S3Error::new(
        S3ErrCode::InvalidBucketName,
        "invalid S3 bucket name",
      ));
    }
    refresh_tenant_state(&self.plane, session.tenant_id).await?;
    let gate = self.plane.check_gate_fresh(session.tenant_id)?;
    if gate.blocks_engine(EngineId::S3) {
      return Err(S3Error::new(
        S3ErrCode::AccessDenied,
        "S3 engine disabled or tenant suspended",
      ));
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
      .is_some()
    {
      return Err(S3Error::new(
        S3ErrCode::BucketAlreadyOwnedByYou,
        "bucket already exists in tenant",
      ));
    }
    let hub = s3_hub();
    let rec = self
      .plane
      .provision_resource(
        &hub,
        &ResourceArgs {
          caller: session,
          namespace: DEFAULT_BUCKET_NS,
          engine_id: EngineId::S3,
          name: bucket,
          config: b"s3v1",
          password: None,
        },
      )
      .await?;

    let (grant_caller, grant_cap) = if session.cap_mask.raw() & CAP_TENANT_ADMIN != 0 {
      (
        session.clone(),
        CapMask::from_raw(CAP_S3_ALL | CAP_TENANT_ADMIN),
      )
    } else {
      let mut proxy = session.clone();
      proxy.cap_mask = session.cap_mask.union(CapMask::from_raw(CAP_TENANT_ADMIN));
      (proxy, session.cap_mask)
    };
    self
      .plane
      .create_grant(
        &grant_caller,
        rec.resource_id,
        session.principal_id.get(),
        grant_cap,
      )
      .await?;

    if object_lock_enabled {
      self.init_object_lock_bucket_cfgs(rec.resource_id).await?;
    }

    Ok(Response::new(StatusCode::OK).header("location", format!("/{bucket}")))
  }

  /// `HEAD /{bucket}` — checks bucket existence and read authorization.
  pub async fn head_bucket(&self, session: &AuthSession, bucket: &str) -> S3Result<Response> {
    let _res = self
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_READ))
      .await?;
    Ok(Response::new(StatusCode::OK))
  }

  /// `DELETE /{bucket}` — atomically fences concurrent writers, retires bucket, and drains all uploads/parts.
  pub async fn delete_bucket(&self, session: &AuthSession, bucket: &str) -> S3Result<Response> {
    let initial_res = self
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_DELETE))
      .await?;
    let kv = self.plane.store();
    let lock_key = bucket_lifecycle_lock_key(initial_res.resource_id);
    let mut lock_txn = kv.begin(None).await?;
    lock_txn
      .lock_keys(
        &[lock_key.as_slice()],
        LockMode::Exclusive,
        LockWaitPolicy::Block,
        None,
      )
      .await?;

    let retire_res: S3Result<anydb_tenant::ResourceRecord> = async {
      let res = self
        .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_DELETE))
        .await?;
      let (obj_start, obj_end) = bucket_object_range(res.resource_id);
      if !kv
        .scan(&KeyRange::forward(obj_start, obj_end, 1), None, None)
        .await?
        .is_empty()
      {
        return Err(S3Error::new(
          S3ErrCode::BucketNotEmpty,
          "the bucket you tried to delete is not empty",
        ));
      }
      let (ex_start, ex_end) = extra_meta_bucket_range(res.resource_id);
      if !kv
        .scan(&KeyRange::forward(ex_start, ex_end, 1), None, None)
        .await?
        .is_empty()
      {
        return Err(S3Error::new(
          S3ErrCode::BucketNotEmpty,
          "the bucket you tried to delete is not empty",
        ));
      }
      let (vm_start, vm_end) = version_meta_bucket_range(res.resource_id);
      if !kv
        .scan(&KeyRange::forward(vm_start, vm_end, 1), None, None)
        .await?
        .is_empty()
      {
        return Err(S3Error::new(
          S3ErrCode::BucketNotEmpty,
          "the bucket you tried to delete is not empty",
        ));
      }
      let (vl_start, vl_end) = version_list_bucket_range(res.resource_id);
      if !kv
        .scan(&KeyRange::forward(vl_start, vl_end, 1), None, None)
        .await?
        .is_empty()
      {
        return Err(S3Error::new(
          S3ErrCode::BucketNotEmpty,
          "the bucket you tried to delete is not empty",
        ));
      }
      let ckey = cleanup_bucket_key(res.resource_id);
      let mut mark_txn = kv.begin(None).await?;
      let mut mfence = Vec::new();
      push_unique_fence(kv, &mut mfence, &ckey)?;
      mark_txn.put(ckey.clone(), Vec::new())?;
      mark_txn.commit(&mfence, None).await?;

      let hub = s3_hub();
      if let Err(err) = self
        .plane
        .retire_resource(&hub, session, res.resource_id, false)
        .await
      {
        let _ = self.delete_cleanup_marker(&ckey).await;
        return Err(err.into());
      }
      Ok(res)
    }
    .await;

    let res = match retire_res {
      Ok(res) => {
        lock_txn.rollback().await?;
        res
      }
      Err(err) => {
        let _ = lock_txn.rollback().await;
        return Err(err);
      }
    };

    if let Err(err) = self.cleanup_retired_bucket(res.resource_id).await {
      log::warn!(
        "post-retire cleanup deferred for bucket {}: {}",
        res.resource_id,
        err.message()
      );
    }

    self.quota.evict_bucket(QuotaScopeKey {
      tenant_id: session.tenant_id,
      bucket_id: res.resource_id,
      incarnation: res.incarnation,
    });
    Ok(Response::new(StatusCode::NO_CONTENT))
  }

  pub(crate) async fn delete_cleanup_marker(&self, key: &[u8]) -> S3Result<()> {
    let kv = self.plane.store();
    let mut txn = kv.begin(None).await?;
    let mut fence_li = Vec::new();
    push_unique_fence(kv, &mut fence_li, key)?;
    txn.delete(key.to_vec())?;
    txn.commit(&fence_li, None).await?;
    Ok(())
  }

  async fn cleanup_retired_bucket(&self, bucket_id: u64) -> S3Result<()> {
    let kv = self.plane.store();
    loop {
      let (up_start, up_end) = mp_upload_bucket_range(bucket_id);
      let uploads = kv
        .scan(
          &KeyRange::forward(up_start, up_end, DELETE_BATCH_LIMIT),
          None,
          None,
        )
        .await?;
      if uploads.is_empty() {
        break;
      }
      for pair in uploads {
        let up: MultipartUploadRecord = icode::decode(&pair.val)
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt MultipartUploadRecord"))?;
        self
          .drain_multipart_parts_in_batches(bucket_id, &up.upload_id)
          .await?;
        let idx_key = mp_upload_index_key(bucket_id, &up.key, &up.upload_id);
        let mut txn = kv.begin(None).await?;
        let mut fence_li = Vec::new();
        push_unique_fence(kv, &mut fence_li, &pair.key)?;
        txn.delete(pair.key)?;
        push_unique_fence(kv, &mut fence_li, &idx_key)?;
        txn.delete(idx_key)?;
        txn.commit(&fence_li, None).await?;
      }
    }
    self
      .delete_range_in_batches(mp_upload_index_bucket_range(bucket_id))
      .await?;
    self
      .delete_range_in_batches(bucket_cfg_range(bucket_id))
      .await?;
    let (mut cu_s, cu_e) = cleanup_upload_bucket_range(bucket_id);
    loop {
      if cu_s >= cu_e {
        break;
      }
      let pending_ups = kv
        .scan(
          &KeyRange::forward(cu_s, cu_e.clone(), DELETE_BATCH_LIMIT),
          None,
          None,
        )
        .await?;
      if pending_ups.is_empty() {
        break;
      }
      let batch_len = pending_ups.len();
      let mut last_key = Vec::new();
      for pair in pending_ups {
        last_key = pair.key.clone();
        if let Some((_, uid)) = decode_cleanup_upload_key(&pair.key) {
          self
            .drain_multipart_parts_in_batches(bucket_id, &uid)
            .await?;
          self.delete_cleanup_marker(&pair.key).await?;
        }
      }
      if batch_len < DELETE_BATCH_LIMIT {
        break;
      }
      last_key.push(0);
      cu_s = last_key;
    }
    self
      .delete_cleanup_marker(&cleanup_bucket_key(bucket_id))
      .await?;
    Ok(())
  }

  /// Re-runs idempotent post-commit part and retired-bucket cleanups recorded in KV markers.
  ///
  /// Paginates through all pending markers and isolates per-item failures so one corrupt or
  /// transiently failing entry does not starve subsequent uploads or retired buckets.
  pub async fn sweep_pending_cleanups(&self, bucket_id: Option<u64>) -> S3Result<usize> {
    let kv = self.plane.store();
    let mut swept = 0usize;
    let mut first_err: Option<S3Error> = None;

    let (mut us, ue) = match bucket_id {
      Some(bid) => cleanup_upload_bucket_range(bid),
      None => cleanup_upload_all_range(),
    };
    loop {
      if us >= ue {
        break;
      }
      let pending_uploads = kv
        .scan(
          &KeyRange::forward(us, ue.clone(), DELETE_BATCH_LIMIT),
          None,
          None,
        )
        .await?;
      if pending_uploads.is_empty() {
        break;
      }
      let batch_len = pending_uploads.len();
      let mut last_key = Vec::new();
      for pair in pending_uploads {
        last_key = pair.key.clone();
        if let Some((bid, uid)) = decode_cleanup_upload_key(&pair.key) {
          let item_res: S3Result<()> = async {
            self.drain_multipart_parts_in_batches(bid, &uid).await?;
            self.delete_cleanup_marker(&pair.key).await
          }
          .await;
          match item_res {
            Ok(()) => swept += 1,
            Err(err) => {
              log::warn!(
                "s3 sweep upload cleanup failed for bucket={} upload={}: {}",
                bid,
                uid,
                err.message()
              );
              if first_err.is_none() {
                first_err = Some(err);
              }
            }
          }
        }
      }
      if batch_len < DELETE_BATCH_LIMIT {
        break;
      }
      last_key.push(0);
      us = last_key;
    }

    let (mut bs, be) = cleanup_bucket_all_range();
    loop {
      if bs >= be {
        break;
      }
      let pending_buckets = kv
        .scan(
          &KeyRange::forward(bs, be.clone(), DELETE_BATCH_LIMIT),
          None,
          None,
        )
        .await?;
      if pending_buckets.is_empty() {
        break;
      }
      let batch_len = pending_buckets.len();
      let mut last_key = Vec::new();
      for pair in pending_buckets {
        last_key = pair.key.clone();
        if let Some(bid) = decode_cleanup_bucket_key(&pair.key)
          && bucket_id.is_none_or(|target| target == bid)
        {
          match self.cleanup_retired_bucket(bid).await {
            Ok(()) => swept += 1,
            Err(err) => {
              log::warn!(
                "s3 sweep retired bucket cleanup failed for bucket={}: {}",
                bid,
                err.message()
              );
              if first_err.is_none() {
                first_err = Some(err);
              }
            }
          }
        }
      }
      if batch_len < DELETE_BATCH_LIMIT {
        break;
      }
      last_key.push(0);
      bs = last_key;
    }

    if swept == 0
      && let Some(err) = first_err
    {
      return Err(err);
    }
    Ok(swept)
  }

  pub(crate) async fn drain_multipart_parts_in_batches(
    &self,
    bucket_id: u64,
    upload_id: &str,
  ) -> S3Result<()> {
    let kv = self.plane.store();
    let (ps, pe) = mp_part_range(bucket_id, upload_id);
    loop {
      let parts = kv
        .scan(
          &KeyRange::forward(ps.clone(), pe.clone(), DELETE_BATCH_LIMIT),
          None,
          None,
        )
        .await?;
      if parts.is_empty() {
        return Ok(());
      }
      // Delete part blobs before removing KV tracking rows so transient ObjStore errors keep cleanup recoverable.
      let mut del_keys = Vec::with_capacity(parts.len());
      for p in parts {
        let part: MultipartPartRecord = icode::decode(&p.val)
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt MultipartPartRecord"))?;
        if !part.obj_key.is_empty() {
          let ok = ObjKey::parse(&part.obj_key)?;
          if let Err(err) = self.obj.delete(&ok).await
            && !matches!(err, ObjErr::NotFound)
          {
            return Err(err.into());
          }
        }
        del_keys.push(p.key);
      }
      let mut txn = kv.begin(None).await?;
      let mut fence_li = Vec::new();
      for key in del_keys {
        push_unique_fence(kv, &mut fence_li, &key)?;
        txn.delete(key)?;
      }
      txn.commit(&fence_li, None).await?;
    }
  }

  async fn delete_range_in_batches(&self, (start, end): (Vec<u8>, Vec<u8>)) -> S3Result<()> {
    let kv = self.plane.store();
    loop {
      let pairs = kv
        .scan(
          &KeyRange::forward(start.clone(), end.clone(), DELETE_BATCH_LIMIT),
          None,
          None,
        )
        .await?;
      if pairs.is_empty() {
        return Ok(());
      }
      let mut txn = kv.begin(None).await?;
      let mut fence_li = Vec::new();
      for pair in pairs {
        push_unique_fence(kv, &mut fence_li, &pair.key)?;
        txn.delete(pair.key)?;
      }
      txn.commit(&fence_li, None).await?;
    }
  }

  /// `GET /{bucket}?notification` — returns configured bucket notification rules as XML.
  pub async fn get_notification(&self, session: &AuthSession, bucket: &str) -> S3Result<Response> {
    let _res = self
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_READ))
      .await?;
    let s3_mask = EngineMask::one(EngineId::S3).map_or(0, EngineMask::raw);
    let bucket_prefix = format!("s3/{bucket}/");
    let rules = self.plane.load_rules(session.tenant_id).await?;
    let mut out = Vec::new();
    for r in rules {
      if !r.enabled || r.engine_mask != s3_mask {
        continue;
      }
      let Some(rest) = r.source_prefix.strip_prefix(&bucket_prefix) else {
        continue;
      };
      let (prefix_pat, kind) = rest.split_once('#').unwrap_or((rest, ""));
      let prefix = prefix_pat
        .strip_suffix('*')
        .unwrap_or(prefix_pat)
        .to_owned();
      let event = match kind {
        "put" => EVENT_OBJECT_CREATED_PUT,
        "complete_multipart" => EVENT_OBJECT_CREATED_COMPLETE_MULTIPART,
        "delete" => EVENT_OBJECT_REMOVED_DELETE,
        _ => continue,
      };
      out.push(BucketNotificationRule {
        id: format!("rule-{}", r.rule_id),
        prefix,
        event_li: vec![event.to_owned()],
        target_fn_path: format!("/{}", r.target_path),
        max_attempts: r.max_attempts,
        base_backoff_ms: r.base_backoff_ms,
        max_depth: r.max_depth,
      });
    }
    let xml = render_notification_config(&out);
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/xml")
        .body(xml.into_bytes()),
    )
  }

  /// `PUT /{bucket}?notification` — projects XML notification rules into `trigger_rule` (table 7).
  pub async fn put_notification(
    &self,
    session: &AuthSession,
    bucket: &str,
    body: &[u8],
  ) -> S3Result<Response> {
    let _res = self
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_ADMIN))
      .await?;
    let cfg = parse_notification_xml(bucket, body)?;
    self.register_notifications(session, &cfg).await?;
    Ok(Response::new(StatusCode::OK))
  }
}
