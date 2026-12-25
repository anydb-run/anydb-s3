//! Tenant-scoped S3 bucket lifecycle (`ListBuckets`, `CreateBucket`, `HeadBucket`, `DeleteBucket`)
//! and bucket notification configuration (`?notification`).

use core::{
  cell::{Cell, RefCell},
  fmt::Arguments,
  future::Future,
};
use std::rc::Rc;

use anydb_obj_s3::{
  BucketNotificationRule, EVENT_OBJECT_CREATED_COMPLETE_MULTIPART, EVENT_OBJECT_CREATED_PUT,
  EVENT_OBJECT_REMOVED_DELETE, key::bucket_object_range,
};
use anydb_spi_kv::{CdcSource, KeyRange, KvPair, KvStore, KvTxn, LockMode, LockWaitPolicy};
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
const SWEEP_MAX_PAGES_PER_ROUND: usize = 32;

type CursorEntryList = Vec<(usize, [Option<Vec<u8>>; 2])>;

thread_local! {
  static SWEEP_CURSORS: RefCell<CursorEntryList> = const { RefCell::new(Vec::new()) };
}

impl<B, O, S, L> Drop for S3Store<B, O, S, L> {
  fn drop(&mut self) {
    let key = Rc::as_ptr(&self.quota) as usize;
    let _ = SWEEP_CURSORS.try_with(|map| {
      if let Ok(mut list) = map.try_borrow_mut() {
        list.retain(|(id, _)| *id != key);
      }
    });
  }
}

fn access_sweep_cursor(id: usize, idx: usize, set: Option<Option<Vec<u8>>>) -> Option<Vec<u8>> {
  SWEEP_CURSORS.with_borrow_mut(|list| {
    if let Some((_, slots)) = list.iter_mut().find(|(k, _)| *k == id) {
      return match set {
        Some(val) => {
          slots[idx] = val;
          None
        }
        None => slots[idx].take(),
      };
    }
    if let Some(Some(val)) = set {
      if list.len() >= 64 {
        list.remove(0);
      }
      let mut slots = [None, None];
      slots[idx] = Some(val);
      list.push((id, slots));
    }
    None
  })
}

async fn commit_delete_keys<B: KvStore>(kv: &B, keys: Vec<Vec<u8>>) -> S3Result<()> {
  let mut txn = kv.begin(None).await?;
  let mut fence_li = Vec::new();
  for key in keys {
    push_unique_fence(kv, &mut fence_li, &key)?;
    txn.delete(key)?;
  }
  txn.commit(&fence_li, None).await?;
  Ok(())
}

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Store<B, O, S, L>
{
  async fn ensure_s3_gate(&self, tenant_id: anydb_spi_type::TenantId) -> S3Result<()> {
    refresh_tenant_state(&self.plane, tenant_id).await?;
    if self
      .plane
      .check_gate_fresh(tenant_id)?
      .blocks_engine(EngineId::S3)
    {
      return Err(S3Error::new(
        S3ErrCode::AccessDenied,
        "S3 engine disabled or tenant suspended",
      ));
    }
    Ok(())
  }

  /// `GET /` — lists all active S3 buckets owned by `session.tenant_id`.
  pub async fn list_buckets(&self, session: &AuthSession) -> S3Result<Response> {
    if !session.cap_mask.contains(CapMask::from_raw(CAP_S3_READ)) {
      return Err(S3Error::new(
        S3ErrCode::AccessDenied,
        "principal lacks S3 read capability",
      ));
    }
    self.ensure_s3_gate(session.tenant_id).await?;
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
    self.ensure_s3_gate(session.tenant_id).await?;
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
      for (rs, re) in [
        bucket_object_range(res.resource_id),
        extra_meta_bucket_range(res.resource_id),
        version_meta_bucket_range(res.resource_id),
        version_list_bucket_range(res.resource_id),
      ] {
        if !kv
          .scan(&KeyRange::forward(rs, re, 1), None, None)
          .await?
          .is_empty()
        {
          return Err(S3Error::new(
            S3ErrCode::BucketNotEmpty,
            "the bucket you tried to delete is not empty",
          ));
        }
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

    if let Err(err) = self
      .cleanup_retired_bucket_with_stop(res.resource_id, &|| false, None)
      .await
    {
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
    commit_delete_keys(self.plane.store(), vec![key.to_vec()]).await
  }

  fn cursor_start(&self, idx: usize, base: Vec<u8>, end: &[u8]) -> Vec<u8> {
    let id = Rc::as_ptr(&self.quota) as usize;
    match access_sweep_cursor(id, idx, None) {
      Some(saved) if saved > base && saved.as_slice() < end => saved,
      _ => base,
    }
  }

  fn save_cursor(&self, idx: usize, next: Option<Vec<u8>>) {
    access_sweep_cursor(Rc::as_ptr(&self.quota) as usize, idx, Some(next));
  }

  async fn paginate_cleanup_pages<F, Fut, SFn>(
    &self,
    (mut start, end): (Vec<u8>, Vec<u8>),
    should_stop: &SFn,
    max_pages: Option<usize>,
    mut on_pair: F,
  ) -> S3Result<(Option<Vec<u8>>, bool)>
  where
    F: FnMut(KvPair) -> Fut,
    Fut: Future<Output = S3Result<bool>>,
    SFn: Fn() -> bool,
  {
    let kv = self.plane.store();
    let mut page_cnt = 0usize;
    while start < end {
      if should_stop() {
        return Ok((Some(start), true));
      }
      if max_pages.is_some_and(|lim| page_cnt >= lim) {
        return Ok((Some(start), false));
      }
      let pairs = kv
        .scan(
          &KeyRange::forward(start, end.clone(), DELETE_BATCH_LIMIT),
          None,
          None,
        )
        .await?;
      page_cnt += 1;
      if pairs.is_empty() {
        break;
      }
      let batch_len = pairs.len();
      let mut last_key = Vec::new();
      for pair in pairs {
        if should_stop() {
          return Ok((Some(pair.key), true));
        }
        last_key = pair.key.clone();
        if !on_pair(pair).await? {
          return Ok((Some(last_key), true));
        }
      }
      if batch_len < DELETE_BATCH_LIMIT {
        break;
      }
      last_key.push(0);
      start = last_key;
    }
    Ok((None, false))
  }

  async fn finish_upload_cleanup<SFn: Fn() -> bool>(
    &self,
    key: &[u8],
    bid: u64,
    uid: &str,
    should_stop: &SFn,
  ) -> S3Result<bool> {
    if !self
      .drain_multipart_parts_in_batches_with_stop(bid, uid, should_stop)
      .await?
    {
      return Ok(false);
    }
    self.delete_cleanup_marker(key).await?;
    Ok(true)
  }

  async fn cleanup_retired_bucket_with_stop<SFn: Fn() -> bool>(
    &self,
    bucket_id: u64,
    should_stop: &SFn,
    max_pages: Option<usize>,
  ) -> S3Result<bool> {
    let kv = self.plane.store();
    let mut rem_pages = max_pages;
    loop {
      if should_stop() || rem_pages.is_some_and(|lim| lim == 0) {
        return Ok(false);
      }
      let (up_start, up_end) = mp_upload_bucket_range(bucket_id);
      let uploads = kv
        .scan(
          &KeyRange::forward(up_start, up_end, DELETE_BATCH_LIMIT),
          None,
          None,
        )
        .await?;
      if let Some(ref mut lim) = rem_pages {
        *lim = lim.saturating_sub(1);
      }
      if uploads.is_empty() {
        break;
      }
      let batch_len = uploads.len();
      for pair in uploads {
        if should_stop() {
          return Ok(false);
        }
        let up: MultipartUploadRecord = icode::decode(&pair.val)
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt MultipartUploadRecord"))?;
        if !self
          .drain_multipart_parts_in_batches_with_stop(bucket_id, &up.upload_id, should_stop)
          .await?
        {
          return Ok(false);
        }
        let idx_key = mp_upload_index_key(bucket_id, &up.key, &up.upload_id);
        commit_delete_keys(kv, vec![pair.key, idx_key]).await?;
      }
      if batch_len < DELETE_BATCH_LIMIT {
        break;
      }
    }
    if !self
      .delete_range_in_batches_with_stop(mp_upload_index_bucket_range(bucket_id), should_stop)
      .await?
      || !self
        .delete_range_in_batches_with_stop(bucket_cfg_range(bucket_id), should_stop)
        .await?
    {
      return Ok(false);
    }
    let (resume, stopped) = self
      .paginate_cleanup_pages(
        cleanup_upload_bucket_range(bucket_id),
        should_stop,
        rem_pages,
        |pair| async move {
          let Some((_, uid)) = decode_cleanup_upload_key(&pair.key) else {
            log::warn!(
              "s3 discarding corrupt upload cleanup marker during bucket retire: bucket={} key_len={}",
              bucket_id,
              pair.key.len()
            );
            self.delete_cleanup_marker(&pair.key).await?;
            return Ok(true);
          };
          self
            .finish_upload_cleanup(&pair.key, bucket_id, &uid, should_stop)
            .await
        },
      )
      .await?;
    if stopped || resume.is_some() || should_stop() {
      return Ok(false);
    }
    self
      .delete_cleanup_marker(&cleanup_bucket_key(bucket_id))
      .await?;
    Ok(true)
  }

  /// Re-runs idempotent post-commit part and retired-bucket cleanups recorded in KV markers.
  pub async fn sweep_pending_cleanups(&self, bucket_id: Option<u64>) -> S3Result<usize> {
    self
      .sweep_pending_cleanups_with_stop(bucket_id, &|| false)
      .await
  }

  /// Runs bounded, cooperatively cancellable post-commit part and retired-bucket cleanups.
  pub(crate) async fn sweep_pending_cleanups_with_stop<SFn: Fn() -> bool>(
    &self,
    bucket_id: Option<u64>,
    should_stop: &SFn,
  ) -> S3Result<usize> {
    let kv = self.plane.store();
    let swept = Cell::new(0usize);
    let first_err: RefCell<Option<S3Error>> = RefCell::new(None);
    let record_err = |ctx: Arguments<'_>, err: S3Error| {
      log::warn!("s3 {ctx}: {}", err.message());
      let mut slot = first_err.borrow_mut();
      if slot.is_none() {
        *slot = Some(err);
      }
    };
    let discard_corrupt = |kind: &'static str, key: Vec<u8>| {
      log::warn!(
        "s3 discarding corrupt {kind} cleanup marker: key_len={}",
        key.len()
      );
      let record_err = &record_err;
      async move {
        if let Err(err) = self.delete_cleanup_marker(&key).await {
          record_err(
            format_args!("failed to discard corrupt {kind} cleanup marker"),
            err,
          );
        }
      }
    };
    let budget = Some(SWEEP_MAX_PAGES_PER_ROUND);

    let (up_start, up_end) = match bucket_id {
      Some(bid) => cleanup_upload_bucket_range(bid),
      None => cleanup_upload_all_range(),
    };
    let eff_up_start = if bucket_id.is_none() {
      self.cursor_start(0, up_start, &up_end)
    } else {
      up_start
    };
    let (up_resume, _) = self
      .paginate_cleanup_pages((eff_up_start, up_end), should_stop, budget, |pair| {
        let swept = &swept;
        let record_err = &record_err;
        let discard_corrupt = &discard_corrupt;
        async move {
          match decode_cleanup_upload_key(&pair.key) {
            Some((bid, uid)) => {
              match self
                .finish_upload_cleanup(&pair.key, bid, &uid, should_stop)
                .await
              {
                Ok(false) => return Ok(false),
                Ok(true) => swept.set(swept.get() + 1),
                Err(err) => record_err(
                  format_args!("sweep upload cleanup failed for bucket={bid} upload={uid}"),
                  err,
                ),
              }
            }
            None => discard_corrupt("upload", pair.key).await,
          }
          Ok(true)
        }
      })
      .await?;
    if bucket_id.is_none() {
      self.save_cursor(0, up_resume);
    }

    if !should_stop() {
      match bucket_id {
        Some(bid) => {
          if kv
            .get(&cleanup_bucket_key(bid), None, None)
            .await?
            .is_some()
          {
            match self
              .cleanup_retired_bucket_with_stop(bid, should_stop, budget)
              .await
            {
              Ok(true) => swept.set(swept.get() + 1),
              Ok(false) => {}
              Err(err) => record_err(
                format_args!("sweep retired bucket cleanup failed for bucket={bid}"),
                err,
              ),
            }
          }
        }
        None => {
          let (bkt_start, bkt_end) = cleanup_bucket_all_range();
          let eff_bkt_start = self.cursor_start(1, bkt_start, &bkt_end);
          let (bkt_resume, _) = self
            .paginate_cleanup_pages((eff_bkt_start, bkt_end), should_stop, budget, |pair| {
              let swept = &swept;
              let record_err = &record_err;
              let discard_corrupt = &discard_corrupt;
              async move {
                match decode_cleanup_bucket_key(&pair.key) {
                  Some(bid) => match self
                    .cleanup_retired_bucket_with_stop(bid, should_stop, budget)
                    .await
                  {
                    Ok(true) => swept.set(swept.get() + 1),
                    Ok(false) => return Ok(!should_stop()),
                    Err(err) => record_err(
                      format_args!("sweep retired bucket cleanup failed for bucket={bid}"),
                      err,
                    ),
                  },
                  None => discard_corrupt("bucket", pair.key).await,
                }
                Ok(true)
              }
            })
            .await?;
          self.save_cursor(1, bkt_resume);
        }
      }
    }

    let done = swept.get();
    if done == 0
      && !should_stop()
      && let Some(err) = first_err.into_inner()
    {
      return Err(err);
    }
    Ok(done)
  }

  pub(crate) async fn drain_multipart_parts_in_batches(
    &self,
    bucket_id: u64,
    upload_id: &str,
  ) -> S3Result<()> {
    let _ = self
      .drain_multipart_parts_in_batches_with_stop(bucket_id, upload_id, &|| false)
      .await?;
    Ok(())
  }

  pub(crate) async fn drain_multipart_parts_in_batches_with_stop<SFn: Fn() -> bool>(
    &self,
    bucket_id: u64,
    upload_id: &str,
    should_stop: &SFn,
  ) -> S3Result<bool> {
    let kv = self.plane.store();
    let (ps, pe) = mp_part_range(bucket_id, upload_id);
    loop {
      if should_stop() {
        return Ok(false);
      }
      let parts = kv
        .scan(
          &KeyRange::forward(ps.clone(), pe.clone(), DELETE_BATCH_LIMIT),
          None,
          None,
        )
        .await?;
      if parts.is_empty() {
        return Ok(true);
      }
      let batch_len = parts.len();
      // Delete part blobs before removing KV tracking rows so transient ObjStore errors keep cleanup recoverable.
      let mut del_keys = Vec::with_capacity(batch_len);
      for p in parts {
        if should_stop() {
          return Ok(false);
        }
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
      commit_delete_keys(kv, del_keys).await?;
      if batch_len < DELETE_BATCH_LIMIT {
        return Ok(true);
      }
    }
  }

  async fn delete_range_in_batches_with_stop<SFn: Fn() -> bool>(
    &self,
    (start, end): (Vec<u8>, Vec<u8>),
    should_stop: &SFn,
  ) -> S3Result<bool> {
    let kv = self.plane.store();
    loop {
      if should_stop() {
        return Ok(false);
      }
      let pairs = kv
        .scan(
          &KeyRange::forward(start.clone(), end.clone(), DELETE_BATCH_LIMIT),
          None,
          None,
        )
        .await?;
      if pairs.is_empty() {
        return Ok(true);
      }
      let batch_len = pairs.len();
      let keys = pairs.into_iter().map(|pair| pair.key).collect();
      commit_delete_keys(kv, keys).await?;
      if batch_len < DELETE_BATCH_LIMIT {
        return Ok(true);
      }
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
