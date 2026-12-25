//! Per-core incremental S3 usage folding accumulator, hard quota reservation, and credit leases.

use core::{
  cell::{Cell, RefCell},
  mem::take,
};
use std::rc::Rc;

use anydb_base::{MetaUsageDelta, RawUsageDelta};
use anydb_rel_sys::{USAGE_SUBJECT_DB, UsageDeltaRow, UsageMetaDeltaRow};
use anydb_spi_type::{EngineId, TenantId};
use icode::{Decode, Encode};
use ihash::HashMap;

use crate::error::{S3ErrCode, S3Error, S3Result};

/// Milliseconds in one hourly billing bucket (`3_600_000`).
pub const USAGE_HOUR_MS: u64 = 3_600_000;
/// Default distinct bucket-hour entries triggering an automatic batch flush.
pub const DEFAULT_USAGE_FLUSH_THRESHOLD: usize = 4_096;
/// Hard ceiling on distinct buffered entries before forced flush.
pub const DEFAULT_USAGE_HARD_CAP: usize = 65_536;

/// Persisted bucket quota configuration under `OBJ_BUCKET_CFG` (`CFG_QUOTA`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Encode, Decode)]
pub struct S3BucketQuotaCfg {
  /// Maximum logical object payload bytes (`0` = unlimited).
  pub max_logical_bytes: u64,
  /// Maximum live object version count (`0` = unlimited).
  pub max_object_count: u64,
  /// Bucket resource incarnation bound to this quota row.
  pub incarnation: u64,
}

/// Bucket- and incarnation-scoped key for incremental usage aggregation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct S3UsageBucketKey {
  /// Owning tenant identifier.
  pub tenant_id: TenantId,
  /// Bucket resource identifier.
  pub bucket_id: u64,
  /// Monotonic bucket incarnation isolating delete/recreate reuse.
  pub incarnation: u64,
  /// Hour-aligned UTC bucket timestamp in epoch ms.
  pub hour_ts: u64,
}

/// Combined raw storage and metadata usage counters emitted at transaction commit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct S3UsageCounters {
  /// Signed storage byte and IO counters (`RawUsageDelta`).
  pub raw: RawUsageDelta,
  /// Signed object and metadata footprint counters (`MetaUsageDelta`).
  pub meta: MetaUsageDelta,
}

impl S3UsageCounters {
  /// Folds `other` into `self` with saturating arithmetic.
  pub fn add(&mut self, other: Self) {
    self.raw.add(other.raw);
    self.meta.add(other.meta);
  }

  /// Returns `true` when both raw and metadata counters are zero.
  #[must_use]
  pub const fn is_zero(self) -> bool {
    self.raw.is_zero() && self.meta.is_zero()
  }
}

/// Flushed bucket-hour usage entry handed to an external [`S3UsageSink`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3UsageFlushEntry {
  /// Target tenant, bucket, incarnation, and hour bucket.
  pub key: S3UsageBucketKey,
  /// Accumulated signed raw and metadata counters.
  pub counters: S3UsageCounters,
}

impl S3UsageFlushEntry {
  /// Converts this entry into an R03 `usage_delta` static table row (`subject_kind = DB`).
  #[must_use]
  pub fn to_usage_delta_row(&self) -> UsageDeltaRow {
    UsageDeltaRow {
      tenant_id: self.key.tenant_id.get(),
      subject_kind: USAGE_SUBJECT_DB,
      subject_id: self.key.bucket_id,
      engine_id: EngineId::S3.get(),
      hour_ts: self.key.hour_ts,
      obj_cnt: self.counters.meta.obj_cnt_delta,
      byte_cnt: self.counters.raw.storage_byte_delta,
      req_cnt: self
        .counters
        .raw
        .read_row_cnt
        .saturating_add(self.counters.raw.write_row_cnt),
      in_byte: self.counters.raw.write_byte,
      out_byte: self.counters.raw.read_byte,
      sealed: false,
    }
  }

  /// Converts this entry into an R03 `usage_meta_delta` static table row.
  #[must_use]
  pub fn to_usage_meta_delta_row(&self, node_id: u64, boot_epoch: u64) -> UsageMetaDeltaRow {
    UsageMetaDeltaRow {
      tenant_id: self.key.tenant_id.get(),
      resource_id: self.key.bucket_id,
      node_id,
      boot_epoch,
      hour_ts: self.key.hour_ts,
      byte_cnt: self.counters.meta.meta_byte_delta,
      obj_cnt: self.counters.meta.obj_cnt_delta,
      sealed: false,
    }
  }
}

/// Sink receiving folded usage batches from [`S3UsageAccumulator`].
pub trait S3UsageSink {
  /// Persists or forwards one drained batch of folded bucket-hour counters.
  fn flush_batch(&self, entries: &[S3UsageFlushEntry]);
}

/// Default no-op sink used when no external usage collector is attached.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopUsageSink;

impl S3UsageSink for NoopUsageSink {
  fn flush_batch(&self, _entries: &[S3UsageFlushEntry]) {}
}

/// Per-core `!Send` usage delta accumulator keeping cold buckets at zero RAM.
pub struct S3UsageAccumulator {
  pending: RefCell<HashMap<S3UsageBucketKey, S3UsageCounters>>,
  sink: RefCell<Rc<dyn S3UsageSink>>,
  flush_threshold: usize,
  hard_cap: usize,
  folded_ops: Cell<u64>,
  flushed_batches: Cell<u64>,
  flushed_entries: Cell<u64>,
}

impl Default for S3UsageAccumulator {
  fn default() -> Self {
    Self::new(Rc::new(NoopUsageSink))
  }
}

impl S3UsageAccumulator {
  /// Creates an accumulator with default thresholds forwarding flushed batches to `sink`.
  #[must_use]
  pub fn new(sink: Rc<dyn S3UsageSink>) -> Self {
    Self::with_limits(DEFAULT_USAGE_FLUSH_THRESHOLD, DEFAULT_USAGE_HARD_CAP, sink)
  }

  /// Creates an accumulator with explicit flush and capacity thresholds.
  #[must_use]
  pub fn with_limits(flush_threshold: usize, hard_cap: usize, sink: Rc<dyn S3UsageSink>) -> Self {
    let cap = hard_cap.max(1);
    let thresh = flush_threshold.max(1).min(cap);
    Self {
      pending: RefCell::new(HashMap::default()),
      sink: RefCell::new(sink),
      flush_threshold: thresh,
      hard_cap: cap,
      folded_ops: Cell::new(0),
      flushed_batches: Cell::new(0),
      flushed_entries: Cell::new(0),
    }
  }

  /// Replaces the flush sink cleanly (e.g., when wiring `engine/usage` in `app/srv`).
  pub fn set_sink(&self, sink: Rc<dyn S3UsageSink>) {
    *self.sink.borrow_mut() = sink;
  }

  /// Aligns `now_ms` to its UTC hour bucket timestamp.
  #[must_use]
  pub const fn hour_bucket(now_ms: u64) -> u64 {
    (now_ms / USAGE_HOUR_MS) * USAGE_HOUR_MS
  }

  /// Records one committed operation's usage counters, folding same-key entries in `O(1)`.
  pub fn record(&self, key: S3UsageBucketKey, counters: S3UsageCounters) {
    if counters.is_zero() {
      return;
    }
    self.folded_ops.set(self.folded_ops.get().saturating_add(1));

    let need_flush = {
      let mut map = self.pending.borrow_mut();
      if !map.contains_key(&key) && map.len() >= self.hard_cap {
        true
      } else {
        if let Some(existing) = map.get_mut(&key) {
          existing.add(counters);
          if existing.is_zero() {
            map.remove(&key);
          }
        } else {
          map.insert(key, counters);
        }
        map.len() >= self.flush_threshold
      }
    };

    if need_flush {
      let drained = self.flush();
      if drained >= self.hard_cap {
        let mut map = self.pending.borrow_mut();
        map.insert(key, counters);
      }
    }
  }

  /// Drains all currently pending entries and invokes the registered [`S3UsageSink`].
  pub fn flush(&self) -> usize {
    let drained = {
      let mut map = self.pending.borrow_mut();
      if map.is_empty() {
        return 0;
      }
      take(&mut *map)
    };
    let mut entries: Vec<S3UsageFlushEntry> = drained
      .into_iter()
      .filter(|(_, counters)| !counters.is_zero())
      .map(|(key, counters)| S3UsageFlushEntry { key, counters })
      .collect();
    if entries.is_empty() {
      return 0;
    }
    entries.sort_by_key(|e| {
      (
        e.key.tenant_id.get(),
        e.key.bucket_id,
        e.key.incarnation,
        e.key.hour_ts,
      )
    });
    let len = entries.len();
    self.sink.borrow().flush_batch(&entries);
    self
      .flushed_batches
      .set(self.flushed_batches.get().saturating_add(1));
    self
      .flushed_entries
      .set(self.flushed_entries.get().saturating_add(len as u64));
    len
  }

  /// Number of distinct bucket-hour entries currently buffered in memory.
  #[must_use]
  pub fn pending_len(&self) -> usize {
    self.pending.borrow().len()
  }

  /// Sums uncommitted pending `(logical_bytes, object_count)` deltas for one `(tenant, bucket, incarnation)`.
  #[must_use]
  pub fn pending_bucket_delta(&self, tenant_id: TenantId, bucket_id: u64, incarnation: u64) -> (i64, i64) {
    let map = self.pending.borrow();
    let mut bytes = 0i64;
    let mut objs = 0i64;
    for (k, v) in &*map {
      if k.tenant_id == tenant_id && k.bucket_id == bucket_id && k.incarnation == incarnation {
        bytes = bytes.saturating_add(v.raw.storage_byte_delta);
        objs = objs.saturating_add(v.meta.obj_cnt_delta);
      }
    }
    (bytes, objs)
  }

  /// Total individual write/read events folded into this accumulator.
  #[must_use]
  pub const fn folded_ops(&self) -> u64 {
    self.folded_ops.get()
  }

  /// Total batch flushes dispatched to the sink.
  #[must_use]
  pub const fn flushed_batches(&self) -> u64 {
    self.flushed_batches.get()
  }

  /// Total distinct bucket-hour rows emitted across all flushes.
  #[must_use]
  pub const fn flushed_entries(&self) -> u64 {
    self.flushed_entries.get()
  }
}

/// Bucket- and incarnation-scoped key isolating quota accounting across delete/recreate cycles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct QuotaScopeKey {
  /// Owning tenant identifier.
  pub tenant_id: TenantId,
  /// Bucket resource identifier.
  pub bucket_id: u64,
  /// Monotonic bucket incarnation.
  pub incarnation: u64,
}

/// Bounded credit lease granted to one node/shard for a split/hot bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaLeaseGrant {
  /// Leased logical byte credit slice.
  pub granted_bytes: u64,
  /// Leased object count credit slice.
  pub granted_objs: u64,
  /// Monotonic epoch of this lease grant.
  pub lease_epoch: u64,
  /// Expiration deadline in epoch milliseconds (`now_ms >= expires_at_ms` invalidates lease).
  pub expires_at_ms: u64,
}

/// Distributed credit lease coordinator trait for hot/split buckets (`app/srv` + `tenant/core` SPI).
pub trait S3QuotaLeaseSpi {
  /// Requests additional bounded credit (`need_bytes`, `need_objs`) for `key`.
  fn acquire_lease(
    &self,
    key: QuotaScopeKey,
    need_bytes: u64,
    need_objs: u64,
    now_ms: u64,
  ) -> S3Result<Option<QuotaLeaseGrant>>;

  /// Returns unused or newly freed credit (`unused_bytes`, `unused_objs`) back to the lease pool.
  fn release_lease(&self, key: QuotaScopeKey, unused_bytes: u64, unused_objs: u64, lease_epoch: u64);
}

#[derive(Debug, Clone, Copy)]
struct QuotaEntry {
  cfg: S3BucketQuotaCfg,
  committed_bytes: u64,
  committed_objs: u64,
  reserved_bytes: u64,
  reserved_objs: u64,
  leased_bytes_avail: u64,
  leased_objs_avail: u64,
  lease_epoch: u64,
  lease_expires_at_ms: u64,
}

/// Single-shard zero-IO quota ledger with optional distributed lease delegation.
pub struct S3QuotaLedger {
  entries: RefCell<HashMap<QuotaScopeKey, QuotaEntry>>,
  lease_spi: RefCell<Option<Rc<dyn S3QuotaLeaseSpi>>>,
}

impl Default for S3QuotaLedger {
  fn default() -> Self {
    Self::new(None)
  }
}

impl S3QuotaLedger {
  /// Builds an empty ledger (zero RAM for cold or unconfigured buckets).
  #[must_use]
  pub fn new(lease_spi: Option<Rc<dyn S3QuotaLeaseSpi>>) -> Self {
    Self {
      entries: RefCell::new(HashMap::default()),
      lease_spi: RefCell::new(lease_spi),
    }
  }

  /// Attaches or replaces the distributed quota lease coordinator.
  pub fn set_lease_spi(&self, spi: Option<Rc<dyn S3QuotaLeaseSpi>>) {
    *self.lease_spi.borrow_mut() = spi;
  }

  /// Returns `true` if `key` is already seeded in memory.
  #[must_use]
  pub fn is_seeded(&self, key: QuotaScopeKey) -> bool {
    self.entries.borrow().contains_key(&key)
  }

  /// Inserts or updates a seeded bucket quota entry.
  pub fn upsert_seeded(
    &self,
    key: QuotaScopeKey,
    cfg: S3BucketQuotaCfg,
    committed_bytes: u64,
    committed_objs: u64,
  ) {
    let mut map = self.entries.borrow_mut();
    if let Some(existing) = map.get_mut(&key) {
      existing.cfg = cfg;
    } else {
      map.insert(
        key,
        QuotaEntry {
          cfg,
          committed_bytes,
          committed_objs,
          reserved_bytes: 0,
          reserved_objs: 0,
          leased_bytes_avail: 0,
          leased_objs_avail: 0,
          lease_epoch: 0,
          lease_expires_at_ms: 0,
        },
      );
    }
  }

  /// Returns live in-memory `(committed_bytes, committed_objs)` if tracked.
  #[must_use]
  pub fn committed_usage(&self, key: QuotaScopeKey) -> Option<(u64, u64)> {
    self
      .entries
      .borrow()
      .get(&key)
      .map(|e| (e.committed_bytes, e.committed_objs))
  }

  /// Removes a deleted or quota-cleared bucket entry and releases any unused lease credit.
  pub fn evict_bucket(&self, key: QuotaScopeKey) {
    let removed = self.entries.borrow_mut().remove(&key);
    if let Some(entry) = removed
      && (entry.leased_bytes_avail > 0 || entry.leased_objs_avail > 0)
      && let Some(spi) = self.lease_spi.borrow().as_ref()
    {
      spi.release_lease(
        key,
        entry.leased_bytes_avail,
        entry.leased_objs_avail,
        entry.lease_epoch,
      );
    }
  }

  /// Synchronously reserves `(add_bytes, add_objs)` before starting I/O or KV commit.
  pub fn reserve_write(
    self: &Rc<Self>,
    key: QuotaScopeKey,
    add_bytes: u64,
    add_objs: u64,
    now_ms: u64,
  ) -> S3Result<QuotaReservation> {
    let spi_opt = self.lease_spi.borrow().clone();

    if let Some(spi) = spi_opt {
      let (need_b, need_o, need_acquire) = {
        let mut map = self.entries.borrow_mut();
        let entry = map.get_mut(&key).ok_or_else(|| {
          S3Error::new(S3ErrCode::InternalError, "quota entry must be seeded before reserve")
        })?;
        if entry.lease_expires_at_ms > 0 && now_ms >= entry.lease_expires_at_ms {
          entry.leased_bytes_avail = 0;
          entry.leased_objs_avail = 0;
        }
        let nb = if entry.cfg.max_logical_bytes > 0 {
          add_bytes.saturating_sub(entry.leased_bytes_avail)
        } else {
          0
        };
        let no = if entry.cfg.max_object_count > 0 {
          add_objs.saturating_sub(entry.leased_objs_avail)
        } else {
          0
        };
        (nb, no, nb > 0 || no > 0)
      };

      if need_acquire {
        let grant = spi
          .acquire_lease(key, need_b, need_o, now_ms)?
          .ok_or_else(|| {
            S3Error::new(
              S3ErrCode::QuotaExceeded,
              "bucket distributed quota lease exhausted",
            )
          })?;
        let mut map = self.entries.borrow_mut();
        let entry = map.get_mut(&key).ok_or_else(|| {
          S3Error::new(S3ErrCode::InternalError, "quota entry evicted during lease")
        })?;
        if entry.lease_expires_at_ms > 0 && now_ms >= entry.lease_expires_at_ms {
          entry.leased_bytes_avail = 0;
          entry.leased_objs_avail = 0;
        }
        if grant.lease_epoch >= entry.lease_epoch {
          entry.leased_bytes_avail = entry.leased_bytes_avail.saturating_add(grant.granted_bytes);
          entry.leased_objs_avail = entry.leased_objs_avail.saturating_add(grant.granted_objs);
          entry.lease_epoch = grant.lease_epoch;
          entry.lease_expires_at_ms = grant.expires_at_ms;
        }
      }

      let mut map = self.entries.borrow_mut();
      let entry = map.get_mut(&key).ok_or_else(|| {
        S3Error::new(S3ErrCode::InternalError, "quota entry missing after lease")
      })?;
      if entry.cfg.max_logical_bytes > 0 {
        if entry.leased_bytes_avail < add_bytes
          || entry.committed_bytes.saturating_add(entry.reserved_bytes).saturating_add(add_bytes)
            > entry.cfg.max_logical_bytes
        {
          return Err(S3Error::new(
            S3ErrCode::QuotaExceeded,
            "bucket logical byte quota exceeded",
          ));
        }
        entry.leased_bytes_avail -= add_bytes;
      }
      if entry.cfg.max_object_count > 0 {
        if entry.leased_objs_avail < add_objs
          || entry.committed_objs.saturating_add(entry.reserved_objs).saturating_add(add_objs)
            > entry.cfg.max_object_count
        {
          if entry.cfg.max_logical_bytes > 0 {
            entry.leased_bytes_avail = entry.leased_bytes_avail.saturating_add(add_bytes);
          }
          return Err(S3Error::new(
            S3ErrCode::QuotaExceeded,
            "bucket object count quota exceeded",
          ));
        }
        entry.leased_objs_avail -= add_objs;
      }
      entry.reserved_bytes = entry.reserved_bytes.saturating_add(add_bytes);
      entry.reserved_objs = entry.reserved_objs.saturating_add(add_objs);
      return Ok(QuotaReservation {
        ledger: Rc::clone(self),
        key,
        reserved_bytes: add_bytes,
        reserved_objs: add_objs,
        committed: false,
      });
    }

    let mut map = self.entries.borrow_mut();
    let entry = map.get_mut(&key).ok_or_else(|| {
      S3Error::new(S3ErrCode::InternalError, "quota entry must be seeded before reserve")
    })?;
    if entry.cfg.max_logical_bytes > 0
      && entry
        .committed_bytes
        .saturating_add(entry.reserved_bytes)
        .saturating_add(add_bytes)
        > entry.cfg.max_logical_bytes
    {
      return Err(S3Error::new(
        S3ErrCode::QuotaExceeded,
        "bucket logical byte quota exceeded",
      ));
    }
    if entry.cfg.max_object_count > 0
      && entry
        .committed_objs
        .saturating_add(entry.reserved_objs)
        .saturating_add(add_objs)
        > entry.cfg.max_object_count
    {
      return Err(S3Error::new(
        S3ErrCode::QuotaExceeded,
        "bucket object count quota exceeded",
      ));
    }
    entry.reserved_bytes = entry.reserved_bytes.saturating_add(add_bytes);
    entry.reserved_objs = entry.reserved_objs.saturating_add(add_objs);
    Ok(QuotaReservation {
      ledger: Rc::clone(self),
      key,
      reserved_bytes: add_bytes,
      reserved_objs: add_objs,
      committed: false,
    })
  }

  fn finish_reservation(
    &self,
    key: QuotaScopeKey,
    reserved_bytes: u64,
    reserved_objs: u64,
    actual: Option<(i64, i64, u64)>,
  ) {
    let mut map = self.entries.borrow_mut();
    let Some(entry) = map.get_mut(&key) else {
      return;
    };
    entry.reserved_bytes = entry.reserved_bytes.saturating_sub(reserved_bytes);
    entry.reserved_objs = entry.reserved_objs.saturating_sub(reserved_objs);

    match actual {
      Some((delta_bytes, delta_objs, now_ms)) => {
        entry.committed_bytes = apply_signed(entry.committed_bytes, delta_bytes);
        entry.committed_objs = apply_signed(entry.committed_objs, delta_objs);
        if entry.lease_expires_at_ms == 0 || now_ms < entry.lease_expires_at_ms {
          let unused_b = if delta_bytes <= 0 {
            reserved_bytes.saturating_add(delta_bytes.unsigned_abs())
          } else {
            reserved_bytes.saturating_sub(delta_bytes as u64)
          };
          let unused_o = if delta_objs <= 0 {
            reserved_objs.saturating_add(delta_objs.unsigned_abs())
          } else {
            reserved_objs.saturating_sub(delta_objs as u64)
          };
          if entry.lease_epoch > 0 {
            entry.leased_bytes_avail = entry.leased_bytes_avail.saturating_add(unused_b);
            entry.leased_objs_avail = entry.leased_objs_avail.saturating_add(unused_o);
          }
        }
      }
      None => {
        // Aborted or failed write returns unused credit back to local lease headroom.
        if entry.lease_epoch > 0 {
          entry.leased_bytes_avail = entry.leased_bytes_avail.saturating_add(reserved_bytes);
          entry.leased_objs_avail = entry.leased_objs_avail.saturating_add(reserved_objs);
        }
      }
    }
  }

  /// Applies committed delete deltas (`delta_bytes <= 0`, `delta_objs <= 0`) to a tracked bucket.
  pub fn apply_delete_commit(
    &self,
    key: QuotaScopeKey,
    delta_bytes: i64,
    delta_objs: i64,
    now_ms: u64,
  ) {
    let mut release_info = None;
    {
      let mut map = self.entries.borrow_mut();
      let Some(entry) = map.get_mut(&key) else {
        return;
      };
      entry.committed_bytes = apply_signed(entry.committed_bytes, delta_bytes);
      entry.committed_objs = apply_signed(entry.committed_objs, delta_objs);
      let freed_b = if delta_bytes < 0 { delta_bytes.unsigned_abs() } else { 0 };
      let freed_o = if delta_objs < 0 { delta_objs.unsigned_abs() } else { 0 };
      if entry.lease_epoch > 0 && (entry.lease_expires_at_ms == 0 || now_ms < entry.lease_expires_at_ms) {
        release_info = Some((freed_b, freed_o, entry.lease_epoch));
      }
    }
    if let Some((fb, fo, epoch)) = release_info
      && (fb > 0 || fo > 0)
      && let Some(spi) = self.lease_spi.borrow().as_ref()
    {
      spi.release_lease(key, fb, fo, epoch);
    }
  }
}

/// RAII reservation guard ensuring aborted or conflicted writes leak zero quota credit.
pub struct QuotaReservation {
  ledger: Rc<S3QuotaLedger>,
  key: QuotaScopeKey,
  reserved_bytes: u64,
  reserved_objs: u64,
  committed: bool,
}

impl QuotaReservation {
  /// Finalizes this reservation after KV transaction commit succeeds.
  pub fn commit(mut self, actual_delta_bytes: i64, actual_delta_objs: i64, now_ms: u64) {
    self.committed = true;
    self.ledger.finish_reservation(
      self.key,
      self.reserved_bytes,
      self.reserved_objs,
      Some((actual_delta_bytes, actual_delta_objs, now_ms)),
    );
  }
}

impl Drop for QuotaReservation {
  fn drop(&mut self) {
    if !self.committed {
      self.ledger.finish_reservation(
        self.key,
        self.reserved_bytes,
        self.reserved_objs,
        None,
      );
    }
  }
}

#[inline]
fn apply_signed(cur: u64, delta: i64) -> u64 {
  if delta >= 0 {
    cur.saturating_add(delta as u64)
  } else {
    cur.saturating_sub(delta.unsigned_abs())
  }
}
