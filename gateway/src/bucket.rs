//! Tenant-scoped S3 bucket lifecycle (`ListBuckets`, `CreateBucket`, `HeadBucket`, `DeleteBucket`)
//! and bucket notification configuration (`?notification`).

use core::cell::Cell;

use anydb_obj_s3::{
  BucketNotificationRule, EVENT_OBJECT_CREATED_COMPLETE_MULTIPART, EVENT_OBJECT_CREATED_PUT,
  EVENT_OBJECT_REMOVED_DELETE, key::bucket_object_range,
};
use anydb_spi_kv::{CdcSource, KeyRange, KvStore, KvTxn, LockMode, LockWaitPolicy};
use anydb_spi_obj::{ObjStore, ObjStreamStore};
use anydb_spi_tenant::{AuthSession, CapMask};
use anydb_spi_type::{EngineId, EngineMask, ResourceId};
use anydb_tenant::{CAP_TENANT_ADMIN, RESOURCE_ACTIVE, ResourceArgs};
use hio::srv::{Response, StatusCode};

use crate::{
  auth::{
    CAP_S3_ADMIN, CAP_S3_ALL, CAP_S3_DELETE, CAP_S3_READ, CAP_S3_WRITE, refresh_tenant_state,
  },
  bucket_cleanup::commit_delete_keys,
  error::{S3ErrCode, S3Error, S3Result},
  meta::{
    DEFAULT_BUCKET_NS, S3Store, bucket_lifecycle_lock_key, cleanup_bucket_key, cors_route_key,
    extra_meta_bucket_range, is_valid_bucket_name, push_unique_fence, s3_hub,
    version_list_bucket_range, version_meta_bucket_range,
  },
  usage_quota::{QuotaScopeKey, S3QuotaLeaseSpi, S3UsageSink},
  xml::{BucketXmlEntry, render_list_buckets},
  xml_version::{parse_notification_xml, render_notification_config},
};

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
        if !session.is_system
          && !self
            .plane
            .get_grant(session.tenant_id, rid.get(), session.principal_id.get())
            .await?
            .is_some_and(|grant| {
              CapMask::from_raw(grant.cap_mask).contains(CapMask::from_raw(CAP_S3_READ))
            })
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
      .authorize_bucket_action(
        session,
        bucket,
        "s3:ListBucket",
        CapMask::from_raw(CAP_S3_READ),
      )
      .await?;
    Ok(Response::new(StatusCode::OK))
  }

  /// `DELETE /{bucket}` — atomically fences concurrent writers, retires bucket, and drains all uploads/parts.
  pub async fn delete_bucket(&self, session: &AuthSession, bucket: &str) -> S3Result<Response> {
    let initial_res = self
      .authorize_bucket_action(
        session,
        bucket,
        "s3:DeleteBucket",
        CapMask::from_raw(CAP_S3_DELETE),
      )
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
        .authorize_bucket_action(
          session,
          bucket,
          "s3:DeleteBucket",
          CapMask::from_raw(CAP_S3_DELETE),
        )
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

    if let Err(err) =
      commit_delete_keys(kv, vec![cors_route_key(bucket, session.tenant_id.get())]).await
    {
      log::warn!(
        "immediate CORS route cleanup deferred for bucket {}: {}",
        res.resource_id,
        err.message()
      );
    }

    if let Err(err) = self
      .cleanup_retired_bucket_with_stop(res.resource_id, &|| false, &Cell::new(None))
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
    self.evict_policy_cache(initial_res.resource_id);
    Ok(Response::new(StatusCode::NO_CONTENT))
  }

  /// `GET /{bucket}?notification` — returns configured bucket notification rules as XML.
  pub async fn get_notification(&self, session: &AuthSession, bucket: &str) -> S3Result<Response> {
    let _res = self
      .authorize_bucket_action(
        session,
        bucket,
        "s3:GetBucketNotification",
        CapMask::from_raw(CAP_S3_READ),
      )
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
      .authorize_bucket_action(
        session,
        bucket,
        "s3:PutBucketNotification",
        CapMask::from_raw(CAP_S3_ADMIN),
      )
      .await?;
    let cfg = parse_notification_xml(bucket, body)?;
    self.register_notifications(session, &cfg).await?;
    Ok(Response::new(StatusCode::OK))
  }
}
