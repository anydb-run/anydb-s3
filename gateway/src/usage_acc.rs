//! Per-core incremental S3 usage folding accumulator, shared quota types, and async lease SPI.

use core::{
  cell::{Cell, RefCell},
  future::Future,
  mem::take,
};

use anydb_base::{MetaUsageDelta, RawUsageDelta};
use anydb_rel_sys::{USAGE_SUBJECT_DB, UsageDeltaRow, UsageMetaDeltaRow};
use anydb_spi_type::{EngineId, TenantId};
use icode::{Decode, Encode};
use ihash::HashMap;

use crate::{auth::now_ms as wall_now_ms, error::S3Result};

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
  #[icode(default)]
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

#[derive(Default)]
struct AccState {
  pending: HashMap<S3UsageBucketKey, S3UsageCounters>,
  bucket_totals: HashMap<(TenantId, u64, u64), (i64, i64)>,
}

fn add_to_acc_state(state: &mut AccState, key: S3UsageBucketKey, counters: S3UsageCounters) {
  let bkey = (key.tenant_id, key.bucket_id, key.incarnation);
  let db = counters.raw.storage_byte_delta;
  let dobj = counters.meta.obj_cnt_delta;
  if db != 0 || dobj != 0 {
    let entry = state.bucket_totals.entry(bkey).or_insert((0, 0));
    entry.0 = entry.0.saturating_add(db);
    entry.1 = entry.1.saturating_add(dobj);
    if *entry == (0, 0) {
      state.bucket_totals.remove(&bkey);
    }
  }
  if let Some(existing) = state.pending.get_mut(&key) {
    existing.add(counters);
    if existing.is_zero() {
      state.pending.remove(&key);
    }
  } else {
    state.pending.insert(key, counters);
  }
}

/// Per-core `!Send` usage delta accumulator keeping cold buckets at zero RAM and `O(1)` lookup.
pub struct S3UsageAccumulator<S = NoopUsageSink> {
  state: RefCell<AccState>,
  sink: S,
  flush_threshold: usize,
  hard_cap: usize,
  folded_ops: Cell<u64>,
  flushed_batches: Cell<u64>,
  flushed_entries: Cell<u64>,
}

impl Default for S3UsageAccumulator<NoopUsageSink> {
  fn default() -> Self {
    Self::new(NoopUsageSink)
  }
}

impl<S: S3UsageSink> S3UsageAccumulator<S> {
  /// Creates an accumulator with default thresholds forwarding flushed batches to `sink`.
  #[must_use]
  pub fn new(sink: S) -> Self {
    Self::with_limits(DEFAULT_USAGE_FLUSH_THRESHOLD, DEFAULT_USAGE_HARD_CAP, sink)
  }

  /// Creates an accumulator with explicit flush and capacity thresholds.
  #[must_use]
  pub fn with_limits(flush_threshold: usize, hard_cap: usize, sink: S) -> Self {
    let cap = hard_cap.max(1);
    let thresh = flush_threshold.max(1).min(cap);
    Self {
      state: RefCell::new(AccState::default()),
      sink,
      flush_threshold: thresh,
      hard_cap: cap,
      folded_ops: Cell::new(0),
      flushed_batches: Cell::new(0),
      flushed_entries: Cell::new(0),
    }
  }

  /// Borrows the underlying static sink.
  #[must_use]
  pub const fn sink(&self) -> &S {
    &self.sink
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

    let at_hard_cap = {
      let mut st = self.state.borrow_mut();
      if !st.pending.contains_key(&key) && st.pending.len() >= self.hard_cap {
        true
      } else {
        add_to_acc_state(&mut st, key, counters);
        if st.pending.len() >= self.flush_threshold {
          drop(st);
          let _ = self.flush();
        }
        false
      }
    };

    if at_hard_cap {
      let _ = self.flush();
      let mut st = self.state.borrow_mut();
      add_to_acc_state(&mut st, key, counters);
      if st.pending.len() >= self.flush_threshold {
        drop(st);
        let _ = self.flush();
      }
    }
  }

  /// Drains all currently pending entries and invokes the registered [`S3UsageSink`].
  pub fn flush(&self) -> usize {
    let drained = {
      let mut st = self.state.borrow_mut();
      if st.pending.is_empty() {
        return 0;
      }
      st.bucket_totals.clear();
      take(&mut st.pending)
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
    self.sink.flush_batch(&entries);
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
    self.state.borrow().pending.len()
  }

  /// Returns uncommitted pending `(logical_bytes, object_count)` deltas in `O(1)`.
  #[must_use]
  pub fn pending_bucket_delta(
    &self,
    tenant_id: TenantId,
    bucket_id: u64,
    incarnation: u64,
  ) -> (i64, i64) {
    self
      .state
      .borrow()
      .bucket_totals
      .get(&(tenant_id, bucket_id, incarnation))
      .copied()
      .unwrap_or((0, 0))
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

/// Asynchronous static-dispatch credit lease coordinator trait for split/hot buckets.
pub trait S3QuotaLeaseSpi {
  /// Whether this coordinator manages distributed leases (`false` = single-shard mode).
  const USE_LEASES: bool = true;

  /// Requests additional bounded credit (`need_bytes`, `need_objs`) asynchronously.
  fn acquire_lease(
    &self,
    key: QuotaScopeKey,
    need_bytes: u64,
    need_objs: u64,
    now_ms: u64,
  ) -> impl Future<Output = S3Result<Option<QuotaLeaseGrant>>>;

  /// Returns unused or newly freed credit (`unused_bytes`, `unused_objs`) back to the lease pool.
  fn release_lease(
    &self,
    key: QuotaScopeKey,
    unused_bytes: u64,
    unused_objs: u64,
    lease_epoch: u64,
  );

  /// Current clock in epoch milliseconds used to validate lease expiration on drop/commit.
  fn now_ms(&self) -> u64 {
    wall_now_ms()
  }
}

/// Default single-shard no-op lease coordinator (`USE_LEASES = false`).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopQuotaLease;

impl S3QuotaLeaseSpi for NoopQuotaLease {
  const USE_LEASES: bool = false;

  async fn acquire_lease(
    &self,
    _key: QuotaScopeKey,
    _need_bytes: u64,
    _need_objs: u64,
    _now_ms: u64,
  ) -> S3Result<Option<QuotaLeaseGrant>> {
    Ok(None)
  }

  fn release_lease(
    &self,
    _key: QuotaScopeKey,
    _unused_bytes: u64,
    _unused_objs: u64,
    _lease_epoch: u64,
  ) {
  }
}
