//! `S3Store` quota enforcement, lazy seeding, usage delta recording, and `?quota`/`?usage` endpoints.

use anydb_obj_s3::{
  ObjectCurrentRecord,
  key::{ObjKey as S3MetaKey, bucket_object_range, decode_obj_key},
};
use anydb_base::{MetaUsageDelta, RawUsageDelta};
use anydb_spi_kv::{CdcSource, KeyRange, KvStore};
use anydb_spi_obj::{ObjStore, ObjStreamStore};
use anydb_spi_tenant::{AuthSession, CapMask};
use anydb_spi_type::TenantId;
use anydb_tenant::ResourceRecord;
use hio::srv::{Response, StatusCode};

use crate::{
  auth::{CAP_S3_ADMIN, CAP_S3_READ},
  bucket_cfg::{BucketVersioningState, CFG_QUOTA},
  error::{S3ErrCode, S3Error, S3Result},
  meta::{ObjectVersionMeta, S3Store, version_meta_bucket_range},
  usage_quota::{
    QuotaReservation, QuotaScopeKey, S3BucketQuotaCfg, S3UsageAccumulator, S3UsageBucketKey,
    S3UsageCounters,
  },
  xml_config::{parse_quota_xml, render_quota_xml},
  xml_version::render_bucket_usage_xml,
};

/// Exact signed deltas returned by transactional write/delete paths.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct UsageDeltaSummary {
  pub logical_bytes: i64,
  pub obj_cnt: i64,
  pub meta_bytes: i64,
}

impl<B: KvStore + CdcSource + Clone + 'static, O: ObjStore + ObjStreamStore + Clone + 'static>
  S3Store<B, O>
{
  /// Lazily scans live logical usage for `bucket_id` only on first quota seed or `?usage` read.
  pub(crate) async fn scan_bucket_logical_usage(&self, bucket_id: u64) -> S3Result<(u64, u64)> {
    let kv = self.plane.store();
    let versioning = self.load_versioning_state(bucket_id).await?;
    let mut bytes = 0u64;
    let mut objs = 0u64;
    if versioning == BucketVersioningState::Unversioned {
      let (mut lower, upper) = bucket_object_range(bucket_id);
      loop {
        if lower >= upper {
          break;
        }
        let batch = kv
          .scan(&KeyRange::forward(lower, upper.clone(), 256), None, None)
          .await?;
        if batch.is_empty() {
          break;
        }
        let n = batch.len();
        let mut last = Vec::new();
        for pair in batch {
          last = pair.key.clone();
          if let Ok(S3MetaKey::ObjectCurrent { bucket_id: bid, .. }) = decode_obj_key(&pair.key)
            && bid == bucket_id
            && let Ok(cur) = icode::decode::<ObjectCurrentRecord>(&pair.val)
          {
            bytes = bytes.saturating_add(cur.size_byte);
            objs = objs.saturating_add(1);
          }
        }
        if n < 256 {
          break;
        }
        last.push(0);
        lower = last;
      }
    } else {
      let (mut lower, upper) = version_meta_bucket_range(bucket_id);
      loop {
        if lower >= upper {
          break;
        }
        let batch = kv
          .scan(&KeyRange::forward(lower, upper.clone(), 256), None, None)
          .await?;
        if batch.is_empty() {
          break;
        }
        let n = batch.len();
        let mut last = Vec::new();
        for pair in batch {
          last = pair.key.clone();
          if let Ok(vm) = icode::decode::<ObjectVersionMeta>(&pair.val)
            && !vm.is_delete_marker
          {
            bytes = bytes.saturating_add(vm.size_byte);
            objs = objs.saturating_add(1);
          }
        }
        if n < 256 {
          break;
        }
        last.push(0);
        lower = last;
      }
    }
    Ok((bytes, objs))
  }

  /// Checks tenant quota gate and reserves `(add_bytes, add_objs)` if bucket quota is active.
  pub(crate) async fn reserve_write_quota(
    &self,
    session: &AuthSession,
    res: &ResourceRecord,
    add_bytes: u64,
    add_objs: u64,
    now_ms: u64,
  ) -> S3Result<Option<QuotaReservation>> {
    let gate = self.plane.check_gate_fresh(session.tenant_id)?;
    if gate.quota_exceeded {
      return Err(S3Error::new(
        S3ErrCode::QuotaExceeded,
        "tenant storage quota exceeded",
      ));
    }
    let Some(cfg) = self
      .load_bucket_cfg::<S3BucketQuotaCfg>(res.resource_id, CFG_QUOTA)
      .await?
    else {
      return Ok(None);
    };
    if cfg.incarnation != res.incarnation {
      return Ok(None);
    }
    let scope_key = QuotaScopeKey {
      tenant_id: session.tenant_id,
      bucket_id: res.resource_id,
      incarnation: res.incarnation,
    };
    if !self.quota.is_seeded(scope_key) {
      let (used_bytes, used_objs) = self.scan_bucket_logical_usage(res.resource_id).await?;
      self.quota.upsert_seeded(scope_key, cfg, used_bytes, used_objs);
    }
    self
      .quota
      .reserve_write(scope_key, add_bytes, add_objs, now_ms)
      .map(Some)
  }

  /// Records committed write deltas into the usage accumulator (after KV commit).
  pub(crate) fn record_write_usage(
    &self,
    tenant_id: TenantId,
    res: &ResourceRecord,
    delta: UsageDeltaSummary,
    ingress_bytes: u64,
    now_ms: u64,
  ) {
    let key = S3UsageBucketKey {
      tenant_id,
      bucket_id: res.resource_id,
      incarnation: res.incarnation,
      hour_ts: S3UsageAccumulator::hour_bucket(now_ms),
    };
    self.usage.record(
      key,
      S3UsageCounters {
        raw: RawUsageDelta::new(0, 1, delta.logical_bytes).with_io_byte(0, ingress_bytes),
        meta: MetaUsageDelta::new(delta.meta_bytes, 0, 0, delta.obj_cnt),
      },
    );
  }

  /// Records committed read/egress metrics into the usage accumulator.
  pub(crate) fn record_read_usage(
    &self,
    tenant_id: TenantId,
    res: &ResourceRecord,
    egress_bytes: u64,
    now_ms: u64,
  ) {
    let key = S3UsageBucketKey {
      tenant_id,
      bucket_id: res.resource_id,
      incarnation: res.incarnation,
      hour_ts: S3UsageAccumulator::hour_bucket(now_ms),
    };
    self.usage.record(
      key,
      S3UsageCounters {
        raw: RawUsageDelta::new(1, 0, 0).with_io_byte(egress_bytes, 0),
        meta: MetaUsageDelta::default(),
      },
    );
  }

  /// Updates quota ledger and usage accumulator after committed deletion(s).
  pub(crate) fn record_delete_usage(
    &self,
    tenant_id: TenantId,
    res: &ResourceRecord,
    delta: UsageDeltaSummary,
    now_ms: u64,
  ) {
    let scope_key = QuotaScopeKey {
      tenant_id,
      bucket_id: res.resource_id,
      incarnation: res.incarnation,
    };
    self
      .quota
      .apply_delete_commit(scope_key, delta.logical_bytes, delta.obj_cnt, now_ms);
    let usage_key = S3UsageBucketKey {
      tenant_id,
      bucket_id: res.resource_id,
      incarnation: res.incarnation,
      hour_ts: S3UsageAccumulator::hour_bucket(now_ms),
    };
    self.usage.record(
      usage_key,
      S3UsageCounters {
        raw: RawUsageDelta::new(0, 1, delta.logical_bytes),
        meta: MetaUsageDelta::new(delta.meta_bytes, 0, 0, delta.obj_cnt),
      },
    );
  }

  /// `GET /{bucket}?quota`
  pub async fn get_bucket_quota(&self, session: &AuthSession, bucket: &str) -> S3Result<Response> {
    let res = self
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_READ))
      .await?;
    let cfg = self
      .load_bucket_cfg::<S3BucketQuotaCfg>(res.resource_id, CFG_QUOTA)
      .await?
      .filter(|c| c.incarnation == res.incarnation)
      .unwrap_or(S3BucketQuotaCfg {
        max_logical_bytes: 0,
        max_object_count: 0,
        incarnation: res.incarnation,
      });
    let xml = render_quota_xml(cfg.max_logical_bytes, cfg.max_object_count, res.incarnation);
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/xml")
        .body(xml.into_bytes()),
    )
  }

  /// `PUT /{bucket}?quota`
  pub async fn put_bucket_quota(
    &self,
    session: &AuthSession,
    bucket: &str,
    body: &[u8],
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_ADMIN))
      .await?;
    let (max_logical_bytes, max_object_count) = parse_quota_xml(body)?;
    let cfg = S3BucketQuotaCfg {
      max_logical_bytes,
      max_object_count,
      incarnation: res.incarnation,
    };
    self.save_bucket_cfg(res.resource_id, CFG_QUOTA, &cfg).await?;
    let scope_key = QuotaScopeKey {
      tenant_id: session.tenant_id,
      bucket_id: res.resource_id,
      incarnation: res.incarnation,
    };
    if self.quota.is_seeded(scope_key) {
      self.quota.upsert_seeded(scope_key, cfg, 0, 0);
    }
    Ok(Response::new(StatusCode::OK))
  }

  /// `DELETE /{bucket}?quota`
  pub async fn delete_bucket_quota(
    &self,
    session: &AuthSession,
    bucket: &str,
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_ADMIN))
      .await?;
    self.delete_bucket_cfg(res.resource_id, CFG_QUOTA).await?;
    self.quota.evict_bucket(QuotaScopeKey {
      tenant_id: session.tenant_id,
      bucket_id: res.resource_id,
      incarnation: res.incarnation,
    });
    Ok(Response::new(StatusCode::NO_CONTENT))
  }

  /// `GET /{bucket}?usage`
  pub async fn get_bucket_usage(&self, session: &AuthSession, bucket: &str) -> S3Result<Response> {
    let res = self
      .authorize_bucket(session, bucket, CapMask::from_raw(CAP_S3_READ))
      .await?;
    let scope_key = QuotaScopeKey {
      tenant_id: session.tenant_id,
      bucket_id: res.resource_id,
      incarnation: res.incarnation,
    };
    let (logical_bytes, object_count) = match self.quota.committed_usage(scope_key) {
      Some(pair) => pair,
      None => self.scan_bucket_logical_usage(res.resource_id).await?,
    };
    let (pending_bytes, pending_objs) = self.usage.pending_bucket_delta(
      session.tenant_id,
      res.resource_id,
      res.incarnation,
    );
    let xml = render_bucket_usage_xml(
      bucket,
      res.incarnation,
      logical_bytes,
      object_count,
      pending_bytes,
      pending_objs,
    );
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/xml")
        .body(xml.into_bytes()),
    )
  }
}
