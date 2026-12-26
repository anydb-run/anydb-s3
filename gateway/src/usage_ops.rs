//! `S3Store` quota enforcement, snapshot-consistent seeding fence, and `?quota`/`?usage` endpoints.

use anydb_base::{MetaUsageDelta, RawUsageDelta};
use anydb_obj_s3::{
  ObjectCurrentRecord,
  key::{ObjKey as S3MetaKey, bucket_object_range, decode_obj_key},
};
use anydb_spi_kv::{CdcSource, KeyRange, KeyVersion, KvStore, KvTxn};
use anydb_spi_obj::{ObjStore, ObjStreamStore};
use anydb_spi_tenant::{AuthSession, CapMask};
use anydb_spi_type::TenantId;
use anydb_tenant::ResourceRecord;
use hio::srv::{Response, StatusCode};

use crate::{
  auth::{CAP_S3_ADMIN, CAP_S3_READ},
  bucket_cfg::{BucketVersioningState, CFG_QUOTA, CFG_VERSIONING},
  error::{S3ErrCode, S3Error, S3Result},
  meta::{S3Store, VersionListEntry, bucket_cfg_key, version_list_bucket_range},
  usage_quota::{
    QuotaReservation, QuotaScopeKey, S3BucketQuotaCfg, S3QuotaLeaseSpi, S3UsageAccumulator,
    S3UsageBucketKey, S3UsageCounters, S3UsageSink,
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

/// Unified quota reservation request shared across `PutObject`, `CopyObject`, and `CompleteMultipartUpload`.
pub(crate) struct WriteQuotaReq<'a> {
  pub session: &'a AuthSession,
  pub res: &'a ResourceRecord,
  pub versioning: BucketVersioningState,
  pub key: &'a str,
  pub known_prev: Option<Option<&'a ObjectCurrentRecord>>,
  pub new_size: u64,
}

/// Committed object write metadata recorded into quota ledger and usage accumulator.
pub(crate) struct WriteUsageCommit<'a> {
  pub tenant_id: TenantId,
  pub res: &'a ResourceRecord,
  pub commit_ts: KeyVersion,
  pub delta: UsageDeltaSummary,
  pub ingress_bytes: u64,
  pub now_ms: u64,
  pub had_quota_guard: bool,
}

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Store<B, O, S, L>
{
  /// Scans live logical usage for `bucket_id` under a single active MVCC read transaction snapshot.
  pub(crate) async fn scan_bucket_logical_usage_at(
    &self,
    bucket_id: u64,
  ) -> S3Result<(u64, u64, KeyVersion)> {
    let kv = self.plane.store();
    let snap = kv.begin(None).await?;
    let snapshot_ts = KeyVersion::new(snap.start_ts());
    let scan_res: S3Result<(u64, u64)> = async {
      let versioning = match snap
        .get(&bucket_cfg_key(bucket_id, CFG_VERSIONING), None)
        .await?
      {
        Some(raw) => icode::decode::<BucketVersioningState>(&raw)
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt BucketVersioningState"))?,
        None => BucketVersioningState::Unversioned,
      };
      let mut bytes = 0u64;
      let mut objs = 0u64;
      if versioning == BucketVersioningState::Unversioned {
        let (mut lower, upper) = bucket_object_range(bucket_id);
        loop {
          if lower >= upper {
            break;
          }
          let batch = snap
            .scan(&KeyRange::forward(lower, upper.clone(), 256), None)
            .await?;
          if batch.is_empty() {
            break;
          }
          let n = batch.len();
          let mut last = Vec::new();
          for pair in batch {
            last = pair.key.clone();
            let S3MetaKey::ObjectCurrent { bucket_id: bid, .. } = decode_obj_key(&pair.key)
              .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectCurrent key"))?
            else {
              continue;
            };
            if bid == bucket_id {
              let cur: ObjectCurrentRecord = icode::decode(&pair.val).map_err(|_| {
                S3Error::new(S3ErrCode::InternalError, "corrupt ObjectCurrentRecord")
              })?;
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
        let (mut lower, upper) = version_list_bucket_range(bucket_id);
        loop {
          if lower >= upper {
            break;
          }
          let batch = snap
            .scan(&KeyRange::forward(lower, upper.clone(), 256), None)
            .await?;
          if batch.is_empty() {
            break;
          }
          let n = batch.len();
          let mut last = Vec::new();
          for pair in batch {
            last = pair.key.clone();
            let entry: VersionListEntry = icode::decode(&pair.val)
              .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt VersionListEntry"))?;
            if !entry.is_delete_marker() {
              bytes = bytes.saturating_add(entry.size_byte);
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
    .await;

    let rb = snap.rollback().await;
    let (bytes, objs) = scan_res?;
    rb?;
    Ok((bytes, objs, snapshot_ts))
  }

  async fn ensure_quota_seeded(
    &self,
    scope_key: QuotaScopeKey,
    mut cfg: S3BucketQuotaCfg,
  ) -> S3Result<Option<S3BucketQuotaCfg>> {
    loop {
      if self.quota.is_seeded(scope_key) {
        return Ok(Some(cfg));
      }
      if self.quota.is_seeding(scope_key) {
        self.quota.wait_seeding(scope_key).await;
        let Some(fresh) = self
          .load_bucket_cfg::<S3BucketQuotaCfg>(scope_key.bucket_id, CFG_QUOTA)
          .await?
          .filter(|c| c.incarnation == scope_key.incarnation)
        else {
          return Ok(None);
        };
        cfg = fresh;
        continue;
      }

      let (guard, seed_gen) = self.quota.begin_seed(scope_key);
      let (used_bytes, used_objs, snapshot_ts) = self
        .scan_bucket_logical_usage_at(scope_key.bucket_id)
        .await?;
      let fresh_cfg = self
        .load_bucket_cfg::<S3BucketQuotaCfg>(scope_key.bucket_id, CFG_QUOTA)
        .await?
        .filter(|c| c.incarnation == scope_key.incarnation);
      self.quota.complete_seed(
        guard,
        seed_gen,
        fresh_cfg,
        snapshot_ts,
        used_bytes,
        used_objs,
      );

      if self.quota.is_seeded(scope_key) {
        return Ok(fresh_cfg);
      }
      let Some(reloaded) = self
        .load_bucket_cfg::<S3BucketQuotaCfg>(scope_key.bucket_id, CFG_QUOTA)
        .await?
        .filter(|c| c.incarnation == scope_key.incarnation)
      else {
        return Ok(None);
      };
      cfg = reloaded;
    }
  }

  /// Checks tenant gate, loads `CFG_QUOTA` at most once, seeds safely, and reserves net delta.
  pub(crate) async fn reserve_object_write_quota(
    &self,
    req: WriteQuotaReq<'_>,
  ) -> S3Result<Option<QuotaReservation<L>>> {
    if self.plane.gate_is_stale() {
      self.plane.sync_gate_cdc().await?;
    }
    let gate = self.plane.check_gate_fresh(req.session.tenant_id)?;
    if gate.quota_exceeded {
      return Err(S3Error::new(
        S3ErrCode::QuotaExceeded,
        "tenant storage quota exceeded",
      ));
    }
    let Some(cfg) = self
      .load_bucket_cfg::<S3BucketQuotaCfg>(req.res.resource_id, CFG_QUOTA)
      .await?
      .filter(|c| c.incarnation == req.res.incarnation)
    else {
      return Ok(None);
    };

    let scope_key = QuotaScopeKey {
      tenant_id: req.session.tenant_id,
      bucket_id: req.res.resource_id,
      incarnation: req.res.incarnation,
    };
    let Some(_active_cfg) = self.ensure_quota_seeded(scope_key, cfg).await? else {
      return Ok(None);
    };

    let (need_bytes, need_objs) = if req.versioning == BucketVersioningState::Unversioned {
      let prev_size = match req.known_prev {
        Some(Some(cur)) => Some(cur.size_byte),
        Some(None) => None,
        None => self
          .load_current_object(req.res.resource_id, req.key)
          .await?
          .map(|(cur, _)| cur.size_byte),
      };
      match prev_size {
        Some(old) => (req.new_size.saturating_sub(old), 0),
        None => (req.new_size, 1),
      }
    } else {
      (req.new_size, 1)
    };

    self
      .quota
      .reserve_write(
        scope_key,
        need_bytes,
        need_objs,
        self.quota.lease_spi().now_ms(),
      )
      .await
      .map(Some)
  }

  /// Records committed write deltas into the usage accumulator (after KV commit).
  pub(crate) fn record_write_usage(&self, commit: WriteUsageCommit<'_>) {
    if !commit.had_quota_guard {
      self.quota.apply_untracked_commit(
        QuotaScopeKey {
          tenant_id: commit.tenant_id,
          bucket_id: commit.res.resource_id,
          incarnation: commit.res.incarnation,
        },
        commit.commit_ts,
        commit.delta.logical_bytes,
        commit.delta.obj_cnt,
      );
    }
    let key = S3UsageBucketKey {
      tenant_id: commit.tenant_id,
      bucket_id: commit.res.resource_id,
      incarnation: commit.res.incarnation,
      hour_ts: S3UsageAccumulator::<S>::hour_bucket(commit.now_ms),
    };
    self.usage.record(
      key,
      S3UsageCounters {
        raw: RawUsageDelta::new(0, 1, commit.delta.logical_bytes)
          .with_io_byte(0, commit.ingress_bytes),
        meta: MetaUsageDelta::new(commit.delta.meta_bytes, 0, 0, commit.delta.obj_cnt),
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
      hour_ts: S3UsageAccumulator::<S>::hour_bucket(now_ms),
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
    commit_ts: KeyVersion,
    delta: UsageDeltaSummary,
    now_ms: u64,
  ) {
    let scope_key = QuotaScopeKey {
      tenant_id,
      bucket_id: res.resource_id,
      incarnation: res.incarnation,
    };
    self.quota.apply_delete_commit(
      scope_key,
      Some(commit_ts),
      delta.logical_bytes,
      delta.obj_cnt,
      self.quota.lease_spi().now_ms(),
    );
    let usage_key = S3UsageBucketKey {
      tenant_id,
      bucket_id: res.resource_id,
      incarnation: res.incarnation,
      hour_ts: S3UsageAccumulator::<S>::hour_bucket(now_ms),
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
      .authorize_bucket_action(
        session,
        bucket,
        "s3:GetBucketQuota",
        CapMask::from_raw(CAP_S3_READ),
      )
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
      .authorize_bucket_action(
        session,
        bucket,
        "s3:PutBucketQuota",
        CapMask::from_raw(CAP_S3_ADMIN),
      )
      .await?;
    let (max_logical_bytes, max_object_count) = parse_quota_xml(body)?;
    let cfg = S3BucketQuotaCfg {
      max_logical_bytes,
      max_object_count,
      incarnation: res.incarnation,
    };
    self
      .save_bucket_cfg(res.resource_id, CFG_QUOTA, &cfg)
      .await?;
    let scope_key = QuotaScopeKey {
      tenant_id: session.tenant_id,
      bucket_id: res.resource_id,
      incarnation: res.incarnation,
    };
    self.quota.notify_quota_updated(scope_key, cfg);
    Ok(Response::new(StatusCode::OK))
  }

  /// `DELETE /{bucket}?quota`
  pub async fn delete_bucket_quota(
    &self,
    session: &AuthSession,
    bucket: &str,
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket_action(
        session,
        bucket,
        "s3:PutBucketQuota",
        CapMask::from_raw(CAP_S3_ADMIN),
      )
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
      .authorize_bucket_action(
        session,
        bucket,
        "s3:GetBucketUsage",
        CapMask::from_raw(CAP_S3_READ),
      )
      .await?;
    let scope_key = QuotaScopeKey {
      tenant_id: session.tenant_id,
      bucket_id: res.resource_id,
      incarnation: res.incarnation,
    };
    let (logical_bytes, object_count) = match self.quota.committed_usage(scope_key) {
      Some(pair) => pair,
      None => {
        let (bytes, objs, _) = self.scan_bucket_logical_usage_at(res.resource_id).await?;
        (bytes, objs)
      }
    };
    let (pending_bytes, pending_objs) =
      self
        .usage
        .pending_bucket_delta(session.tenant_id, res.resource_id, res.incarnation);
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
