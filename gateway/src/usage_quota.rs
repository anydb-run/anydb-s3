//! Per-core hard quota reservation ledger, epoch-bound leases, and cold-bucket seeding fence.

use core::{
  cell::RefCell,
  future::poll_fn,
  task::{Poll, Waker},
};
use std::rc::Rc;

use anydb_spi_kv::KeyVersion;
use ihash::HashMap;

use crate::error::{S3ErrCode, S3Error, S3Result};
pub use crate::usage_acc::{
  DEFAULT_USAGE_FLUSH_THRESHOLD, DEFAULT_USAGE_HARD_CAP, NoopQuotaLease, NoopUsageSink,
  QuotaLeaseGrant, QuotaScopeKey, S3BucketQuotaCfg, S3QuotaLeaseSpi, S3UsageAccumulator,
  S3UsageBucketKey, S3UsageCounters, S3UsageFlushEntry, S3UsageSink, USAGE_HOUR_MS,
};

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
  seed_snapshot_ts: Option<KeyVersion>,
}

impl QuotaEntry {
  #[inline]
  const fn active_lease_epoch(&self, now_ms: u64) -> Option<u64> {
    if self.lease_epoch > 0 && (self.lease_expires_at_ms == 0 || now_ms < self.lease_expires_at_ms)
    {
      Some(self.lease_epoch)
    } else {
      None
    }
  }
}

#[derive(Default)]
struct SeedInflight {
  seed_gen: u64,
  commits: Vec<(KeyVersion, i64, i64)>,
  waiters: Vec<Waker>,
}

#[derive(Default)]
struct LedgerState {
  entries: HashMap<QuotaScopeKey, QuotaEntry>,
  seeding: HashMap<QuotaScopeKey, SeedInflight>,
  scope_gen: HashMap<QuotaScopeKey, u64>,
}

/// Single-shard zero-IO quota ledger with static-dispatched async credit lease delegation.
pub struct S3QuotaLedger<L = NoopQuotaLease> {
  state: RefCell<LedgerState>,
  lease_spi: L,
}

impl Default for S3QuotaLedger<NoopQuotaLease> {
  fn default() -> Self {
    Self::new(NoopQuotaLease)
  }
}

impl<L: S3QuotaLeaseSpi + 'static> S3QuotaLedger<L> {
  /// Builds an empty ledger (zero RAM for cold or unconfigured buckets).
  #[must_use]
  pub fn new(lease_spi: L) -> Self {
    Self {
      state: RefCell::new(LedgerState::default()),
      lease_spi,
    }
  }

  /// Borrows the underlying static lease coordinator.
  #[must_use]
  pub const fn lease_spi(&self) -> &L {
    &self.lease_spi
  }

  /// Returns `true` if `key` is already seeded in memory.
  #[must_use]
  pub fn is_seeded(&self, key: QuotaScopeKey) -> bool {
    self.state.borrow().entries.contains_key(&key)
  }

  /// Returns `true` if a cold-bucket seed scan is currently in flight for `key`.
  #[must_use]
  pub fn is_seeding(&self, key: QuotaScopeKey) -> bool {
    self.state.borrow().seeding.contains_key(&key)
  }

  /// Waits asynchronously until the active seed scan for `key` finishes.
  pub async fn wait_seeding(&self, key: QuotaScopeKey) {
    poll_fn(|cx| {
      let mut st = self.state.borrow_mut();
      if let Some(inflight) = st.seeding.get_mut(&key) {
        inflight.waiters.push(cx.waker().clone());
        Poll::Pending
      } else {
        Poll::Ready(())
      }
    })
    .await;
  }

  /// Registers an in-flight seed scan guard for `key` and returns `(guard, seed_gen)`.
  pub fn begin_seed(self: &Rc<Self>, key: QuotaScopeKey) -> (SeedGuard<L>, u64) {
    let mut st = self.state.borrow_mut();
    let seed_gen = st.scope_gen.get(&key).copied().unwrap_or(0);
    st.seeding.insert(
      key,
      SeedInflight {
        seed_gen,
        commits: Vec::new(),
        waiters: Vec::new(),
      },
    );
    (
      SeedGuard {
        ledger: Rc::clone(self),
        key,
        done: false,
      },
      seed_gen,
    )
  }

  /// Completes seeding only if `scope_gen` matches and `cfg` was not deleted concurrently.
  pub fn complete_seed(
    &self,
    mut guard: SeedGuard<L>,
    seed_gen: u64,
    cfg: Option<S3BucketQuotaCfg>,
    snapshot_ts: KeyVersion,
    scanned_bytes: u64,
    scanned_objs: u64,
  ) {
    guard.done = true;
    let waiters = {
      let mut st = self.state.borrow_mut();
      let inflight = st.seeding.remove(&guard.key);
      let cur_gen = st.scope_gen.get(&guard.key).copied().unwrap_or(0);
      if cur_gen == seed_gen
        && inflight.as_ref().is_some_and(|i| i.seed_gen == seed_gen)
        && let Some(c) = cfg.filter(|q| q.incarnation == guard.key.incarnation)
      {
        let (db, dobj) = inflight.as_ref().map_or((0, 0), |i| {
          i.commits
            .iter()
            .filter(|(ts, ..)| *ts > snapshot_ts)
            .fold((0i64, 0i64), |(acc_b, acc_o), &(_, b, o)| {
              (acc_b.saturating_add(b), acc_o.saturating_add(o))
            })
        });
        let final_b = apply_signed(scanned_bytes, db);
        let final_o = apply_signed(scanned_objs, dobj);
        st.entries.insert(
          guard.key,
          QuotaEntry {
            cfg: c,
            committed_bytes: final_b,
            committed_objs: final_o,
            reserved_bytes: 0,
            reserved_objs: 0,
            leased_bytes_avail: 0,
            leased_objs_avail: 0,
            lease_epoch: 0,
            lease_expires_at_ms: 0,
            seed_snapshot_ts: Some(snapshot_ts),
          },
        );
      }
      if st.entries.get(&guard.key).is_none() && st.seeding.get(&guard.key).is_none() {
        st.scope_gen.remove(&guard.key);
      }
      inflight.map_or_else(Vec::new, |i| i.waiters)
    };
    for w in waiters {
      w.wake();
    }
  }

  fn abort_seed(&self, key: QuotaScopeKey) {
    let waiters = {
      let mut st = self.state.borrow_mut();
      let waiters = st.seeding.remove(&key).map_or_else(Vec::new, |i| i.waiters);
      if !st.entries.contains_key(&key) {
        st.scope_gen.remove(&key);
      }
      waiters
    };
    for w in waiters {
      w.wake();
    }
  }

  /// Inserts or updates a seeded bucket quota entry.
  pub fn upsert_seeded(
    &self,
    key: QuotaScopeKey,
    cfg: S3BucketQuotaCfg,
    committed_bytes: u64,
    committed_objs: u64,
  ) {
    let mut st = self.state.borrow_mut();
    let next_gen = st
      .scope_gen
      .get(&key)
      .copied()
      .unwrap_or(0)
      .saturating_add(1);
    st.scope_gen.insert(key, next_gen);
    if let Some(existing) = st.entries.get_mut(&key) {
      existing.cfg = cfg;
    } else {
      st.entries.insert(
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
          seed_snapshot_ts: None,
        },
      );
    }
  }

  /// Updates config only if already seeded; otherwise invalidates any in-flight seed scan.
  pub fn notify_quota_updated(&self, key: QuotaScopeKey, cfg: S3BucketQuotaCfg) {
    let mut st = self.state.borrow_mut();
    if st.entries.contains_key(&key) || st.seeding.contains_key(&key) {
      let next_gen = st
        .scope_gen
        .get(&key)
        .copied()
        .unwrap_or(0)
        .saturating_add(1);
      st.scope_gen.insert(key, next_gen);
    }
    if let Some(existing) = st.entries.get_mut(&key) {
      existing.cfg = cfg;
    }
  }

  /// Returns live in-memory `(committed_bytes, committed_objs)` if tracked.
  #[must_use]
  pub fn committed_usage(&self, key: QuotaScopeKey) -> Option<(u64, u64)> {
    self
      .state
      .borrow()
      .entries
      .get(&key)
      .map(|e| (e.committed_bytes, e.committed_objs))
  }

  /// Returns active lease `(leased_bytes_avail, leased_objs_avail, lease_epoch)` if tracked.
  #[must_use]
  pub fn leased_headroom(&self, key: QuotaScopeKey) -> Option<(u64, u64, u64)> {
    self
      .state
      .borrow()
      .entries
      .get(&key)
      .map(|e| (e.leased_bytes_avail, e.leased_objs_avail, e.lease_epoch))
  }

  /// Removes a deleted or quota-cleared bucket entry, invalidates active seeds, and releases credit.
  pub fn evict_bucket(&self, key: QuotaScopeKey) {
    let removed = {
      let mut st = self.state.borrow_mut();
      if st.seeding.contains_key(&key) {
        let next_gen = st
          .scope_gen
          .get(&key)
          .copied()
          .unwrap_or(0)
          .saturating_add(1);
        st.scope_gen.insert(key, next_gen);
      } else {
        st.scope_gen.remove(&key);
      }
      st.entries.remove(&key)
    };
    if let Some(entry) = removed
      && (entry.leased_bytes_avail > 0 || entry.leased_objs_avail > 0)
    {
      self.lease_spi.release_lease(
        key,
        entry.leased_bytes_avail,
        entry.leased_objs_avail,
        entry.lease_epoch,
      );
    }
  }

  /// Applies an uncommitted-path committed delta (e.g. a pre-quota write finishing during/after seed).
  pub fn apply_untracked_commit(
    &self,
    key: QuotaScopeKey,
    commit_ts: KeyVersion,
    delta_bytes: i64,
    delta_objs: i64,
  ) {
    let mut st = self.state.borrow_mut();
    if let Some(inflight) = st.seeding.get_mut(&key) {
      inflight.commits.push((commit_ts, delta_bytes, delta_objs));
    } else if let Some(entry) = st.entries.get_mut(&key)
      && entry.seed_snapshot_ts.is_none_or(|snap| commit_ts > snap)
    {
      entry.committed_bytes = apply_signed(entry.committed_bytes, delta_bytes);
      entry.committed_objs = apply_signed(entry.committed_objs, delta_objs);
    }
  }

  /// Atomically reserves `(add_bytes, add_objs)` asynchronously before starting I/O or KV commit.
  pub async fn reserve_write(
    self: &Rc<Self>,
    key: QuotaScopeKey,
    add_bytes: u64,
    add_objs: u64,
    now_ms: u64,
  ) -> S3Result<QuotaReservation<L>> {
    if L::USE_LEASES {
      let (need_b, need_o, need_acquire) = {
        let mut st = self.state.borrow_mut();
        let entry = st.entries.get_mut(&key).ok_or_else(|| {
          S3Error::new(
            S3ErrCode::InternalError,
            "quota entry must be seeded before reserve",
          )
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
        let grant = self
          .lease_spi
          .acquire_lease(key, need_b, need_o, now_ms)
          .await?
          .ok_or_else(|| {
            S3Error::new(
              S3ErrCode::QuotaExceeded,
              "bucket distributed quota lease exhausted",
            )
          })?;
        let mut release_credit = None;
        let mut stale_reject = false;
        {
          let mut st = self.state.borrow_mut();
          if let Some(entry) = st.entries.get_mut(&key) {
            if entry.lease_expires_at_ms > 0 && now_ms >= entry.lease_expires_at_ms {
              entry.leased_bytes_avail = 0;
              entry.leased_objs_avail = 0;
            }
            if grant.lease_epoch > entry.lease_epoch {
              if let Some(old_epoch) = entry.active_lease_epoch(now_ms)
                && (entry.leased_bytes_avail > 0 || entry.leased_objs_avail > 0)
              {
                release_credit =
                  Some((entry.leased_bytes_avail, entry.leased_objs_avail, old_epoch));
              }
              entry.leased_bytes_avail = grant.granted_bytes;
              entry.leased_objs_avail = grant.granted_objs;
              entry.lease_epoch = grant.lease_epoch;
              entry.lease_expires_at_ms = grant.expires_at_ms;
            } else if grant.lease_epoch == entry.lease_epoch {
              entry.leased_bytes_avail =
                entry.leased_bytes_avail.saturating_add(grant.granted_bytes);
              entry.leased_objs_avail = entry.leased_objs_avail.saturating_add(grant.granted_objs);
              entry.lease_expires_at_ms = entry.lease_expires_at_ms.max(grant.expires_at_ms);
            } else {
              release_credit = Some((grant.granted_bytes, grant.granted_objs, grant.lease_epoch));
              stale_reject = true;
            }
          } else {
            release_credit = Some((grant.granted_bytes, grant.granted_objs, grant.lease_epoch));
            stale_reject = true;
          }
        }
        if let Some((gb, go, ep)) = release_credit {
          self.lease_spi.release_lease(key, gb, go, ep);
        }
        if stale_reject {
          return Err(S3Error::new(
            S3ErrCode::QuotaExceeded,
            "quota entry evicted or superseded during lease acquire",
          ));
        }
      }

      let mut st = self.state.borrow_mut();
      let entry = st
        .entries
        .get_mut(&key)
        .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "quota entry missing after lease"))?;
      if entry.lease_expires_at_ms > 0 && now_ms >= entry.lease_expires_at_ms {
        entry.leased_bytes_avail = 0;
        entry.leased_objs_avail = 0;
      }
      if entry.cfg.max_logical_bytes > 0 {
        if entry.leased_bytes_avail < add_bytes
          || entry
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
        entry.leased_bytes_avail -= add_bytes;
      }
      if entry.cfg.max_object_count > 0 {
        if entry.leased_objs_avail < add_objs
          || entry
            .committed_objs
            .saturating_add(entry.reserved_objs)
            .saturating_add(add_objs)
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
        lease_epoch: entry.lease_epoch,
        lease_expires_at_ms: entry.lease_expires_at_ms,
        committed: false,
      });
    }

    let mut st = self.state.borrow_mut();
    let entry = st.entries.get_mut(&key).ok_or_else(|| {
      S3Error::new(
        S3ErrCode::InternalError,
        "quota entry must be seeded before reserve",
      )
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
      lease_epoch: 0,
      lease_expires_at_ms: 0,
      committed: false,
    })
  }

  fn finish_reservation(&self, spec: FinishSpec) {
    let mut release_pool = None;
    {
      let mut st = self.state.borrow_mut();
      let Some(entry) = st.entries.get_mut(&spec.key) else {
        return;
      };
      entry.reserved_bytes = entry.reserved_bytes.saturating_sub(spec.reserved_bytes);
      entry.reserved_objs = entry.reserved_objs.saturating_sub(spec.reserved_objs);

      let now = spec
        .actual
        .map_or_else(|| self.lease_spi.now_ms(), |(_, _, ts)| ts);

      if entry.lease_expires_at_ms > 0 && now >= entry.lease_expires_at_ms {
        entry.leased_bytes_avail = 0;
        entry.leased_objs_avail = 0;
      }

      let active_epoch = entry.active_lease_epoch(now);
      let same_valid_lease = L::USE_LEASES
        && spec.lease_epoch > 0
        && active_epoch == Some(spec.lease_epoch)
        && (spec.lease_expires_at_ms == 0 || now < spec.lease_expires_at_ms);

      match spec.actual {
        Some((delta_bytes, delta_objs, _)) => {
          entry.committed_bytes = apply_signed(entry.committed_bytes, delta_bytes);
          entry.committed_objs = apply_signed(entry.committed_objs, delta_objs);

          let unused_b = if delta_bytes < 0 {
            spec.reserved_bytes
          } else {
            spec.reserved_bytes.saturating_sub(delta_bytes as u64)
          };
          let unused_o = if delta_objs < 0 {
            spec.reserved_objs
          } else {
            spec.reserved_objs.saturating_sub(delta_objs as u64)
          };
          if same_valid_lease {
            entry.leased_bytes_avail = entry.leased_bytes_avail.saturating_add(unused_b);
            entry.leased_objs_avail = entry.leased_objs_avail.saturating_add(unused_o);
          }

          let freed_b = if delta_bytes < 0 {
            delta_bytes.unsigned_abs()
          } else {
            0
          };
          let freed_o = if delta_objs < 0 {
            delta_objs.unsigned_abs()
          } else {
            0
          };
          if L::USE_LEASES
            && (freed_b > 0 || freed_o > 0)
            && let Some(ep) = active_epoch
          {
            release_pool = Some((freed_b, freed_o, ep));
          }
        }
        None => {
          // Only refund aborted reserved credit when bound lease epoch matches and has not expired.
          if same_valid_lease {
            entry.leased_bytes_avail = entry.leased_bytes_avail.saturating_add(spec.reserved_bytes);
            entry.leased_objs_avail = entry.leased_objs_avail.saturating_add(spec.reserved_objs);
          }
        }
      }
    }
    if let Some((fb, fo, ep)) = release_pool {
      self.lease_spi.release_lease(spec.key, fb, fo, ep);
    }
  }

  /// Applies committed delete deltas (`delta_bytes <= 0`, `delta_objs <= 0`) to a tracked bucket.
  pub fn apply_delete_commit(
    &self,
    key: QuotaScopeKey,
    commit_ts: Option<KeyVersion>,
    delta_bytes: i64,
    delta_objs: i64,
    now_ms: u64,
  ) {
    let mut release_info = None;
    {
      let mut st = self.state.borrow_mut();
      if let Some(inflight) = st.seeding.get_mut(&key) {
        if let Some(ts) = commit_ts {
          inflight.commits.push((ts, delta_bytes, delta_objs));
        }
        return;
      }
      let Some(entry) = st.entries.get_mut(&key) else {
        return;
      };
      if !commit_ts.is_none_or(|ts| entry.seed_snapshot_ts.is_none_or(|snap| ts > snap)) {
        return;
      }
      entry.committed_bytes = apply_signed(entry.committed_bytes, delta_bytes);
      entry.committed_objs = apply_signed(entry.committed_objs, delta_objs);
      let freed_b = if delta_bytes < 0 {
        delta_bytes.unsigned_abs()
      } else {
        0
      };
      let freed_o = if delta_objs < 0 {
        delta_objs.unsigned_abs()
      } else {
        0
      };
      if L::USE_LEASES
        && (freed_b > 0 || freed_o > 0)
        && let Some(epoch) = entry.active_lease_epoch(now_ms)
      {
        release_info = Some((freed_b, freed_o, epoch));
      }
    }
    if let Some((fb, fo, epoch)) = release_info {
      self.lease_spi.release_lease(key, fb, fo, epoch);
    }
  }
}

struct FinishSpec {
  key: QuotaScopeKey,
  reserved_bytes: u64,
  reserved_objs: u64,
  lease_epoch: u64,
  lease_expires_at_ms: u64,
  actual: Option<(i64, i64, u64)>,
}

/// RAII guard waking waiting tasks if a cold-bucket seed scan aborts or drops.
pub struct SeedGuard<L: S3QuotaLeaseSpi + 'static> {
  ledger: Rc<S3QuotaLedger<L>>,
  key: QuotaScopeKey,
  done: bool,
}

impl<L: S3QuotaLeaseSpi + 'static> Drop for SeedGuard<L> {
  fn drop(&mut self) {
    if !self.done {
      self.ledger.abort_seed(self.key);
    }
  }
}

/// RAII reservation guard bound to its originating lease epoch and deadline.
pub struct QuotaReservation<L: S3QuotaLeaseSpi + 'static = NoopQuotaLease> {
  ledger: Rc<S3QuotaLedger<L>>,
  key: QuotaScopeKey,
  reserved_bytes: u64,
  reserved_objs: u64,
  lease_epoch: u64,
  lease_expires_at_ms: u64,
  committed: bool,
}

impl<L: S3QuotaLeaseSpi + 'static> QuotaReservation<L> {
  /// Finalizes this reservation after KV transaction commit succeeds.
  pub fn commit(mut self, actual_delta_bytes: i64, actual_delta_objs: i64, now_ms: u64) {
    self.committed = true;
    self.ledger.finish_reservation(FinishSpec {
      key: self.key,
      reserved_bytes: self.reserved_bytes,
      reserved_objs: self.reserved_objs,
      lease_epoch: self.lease_epoch,
      lease_expires_at_ms: self.lease_expires_at_ms,
      actual: Some((actual_delta_bytes, actual_delta_objs, now_ms)),
    });
  }
}

impl<L: S3QuotaLeaseSpi + 'static> Drop for QuotaReservation<L> {
  fn drop(&mut self) {
    if !self.committed {
      self.ledger.finish_reservation(FinishSpec {
        key: self.key,
        reserved_bytes: self.reserved_bytes,
        reserved_objs: self.reserved_objs,
        lease_epoch: self.lease_epoch,
        lease_expires_at_ms: self.lease_expires_at_ms,
        actual: None,
      });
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
