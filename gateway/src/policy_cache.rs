//! Bounded O(1) LRU bucket policy compilation cache keyed by `bucket_id` with `SHA-256` + length fingerprints.

use std::rc::Rc;

use anydb_base::BoundedLru;
use anydb_spi_kv::{CdcSource, KvStore};
use anydb_spi_obj::{ObjStore, ObjStreamStore};
use anydb_spi_tenant::AuthSession;
use sha2::{Digest, Sha256};

use crate::{
  bucket_cfg::{BucketPolicyRecord, CFG_PAB, CFG_POLICY, PublicAccessBlockConfig},
  error::S3Result,
  meta::{LoadedPolicyCtx, S3Store},
  policy_eval::{CompiledPolicy, compile_bucket_policy},
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
};

/// Default capacity of the per-store compiled bucket policy LRU cache.
const POLICY_CACHE_CAP: usize = 256;

#[derive(Clone)]
struct CachedPolicy {
  digest: [u8; 32],
  len: usize,
  compiled: Rc<CompiledPolicy>,
}

/// Bounded O(1) LRU cache mapping `bucket_id` to `(sha256, len, Rc<CompiledPolicy>)`.
///
/// Raw `policy_json` strings (up to 20 KiB each) are never retained in memory;
/// hits validate `(len, sha256)` in O(1) and promote the entry to MRU.
pub(crate) struct PolicyCache {
  entries: BoundedLru<u64, CachedPolicy>,
}

impl PolicyCache {
  pub(crate) fn new() -> Self {
    Self {
      entries: BoundedLru::with_const_cap::<POLICY_CACHE_CAP>(),
    }
  }

  pub(crate) fn evict(&self, bucket_id: u64) {
    let _ = self.entries.remove(&bucket_id);
  }

  pub(crate) fn get_or_compile(
    &self,
    bucket_id: u64,
    policy_json: &str,
  ) -> S3Result<Rc<CompiledPolicy>> {
    let len = policy_json.len();
    let digest_out = Sha256::digest(policy_json.as_bytes());
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&digest_out);
    if let Some(compiled) = self
      .entries
      .with_mut(&bucket_id, |entry| {
        (entry.len == len && entry.digest == digest).then(|| Rc::clone(&entry.compiled))
      })
      .flatten()
    {
      return Ok(compiled);
    }
    match compile_bucket_policy(policy_json) {
      Ok(compiled) => {
        let next = Rc::new(compiled);
        let _ = self.entries.insert(
          bucket_id,
          CachedPolicy {
            digest,
            len,
            compiled: Rc::clone(&next),
          },
        );
        Ok(next)
      }
      Err(err) => {
        let _ = self.entries.remove(&bucket_id);
        Err(err)
      }
    }
  }
}

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Store<B, O, S, L>
{
  /// Evicts any cached compiled bucket policy for `bucket_id`.
  pub(crate) fn evict_policy_cache(&self, bucket_id: u64) {
    self.policy_cache.evict(bucket_id);
  }

  /// Loads and compiles the bucket policy context (`policy`, optional `PAB`, optional principal name).
  pub(crate) async fn load_policy_ctx(
    &self,
    session: &AuthSession,
    bucket_id: u64,
  ) -> S3Result<Option<LoadedPolicyCtx>> {
    let Some(rec) = self
      .load_bucket_cfg::<BucketPolicyRecord>(bucket_id, CFG_POLICY)
      .await?
    else {
      self.evict_policy_cache(bucket_id);
      return Ok(None);
    };

    let compiled = self
      .policy_cache
      .get_or_compile(bucket_id, &rec.policy_json)?;
    let pab = if compiled.is_public {
      self
        .load_bucket_cfg::<PublicAccessBlockConfig>(bucket_id, CFG_PAB)
        .await?
    } else {
      None
    };
    let principal_name = if compiled.needs_principal_name {
      self
        .plane
        .get_principal(session.tenant_id, session.principal_id.get())
        .await?
        .map(|p| p.name)
    } else {
      None
    };
    Ok(Some((compiled, pab, principal_name)))
  }
}
