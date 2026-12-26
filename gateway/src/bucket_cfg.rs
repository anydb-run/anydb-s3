//! Bucket configuration models (`CORS`, `Tagging`, `Policy`, `PublicAccessBlock`,
//! `Versioning`, `Lifecycle`, `Encryption`, `ObjectLock`) and handlers.

use anydb_base::crypto::sha256;
use anydb_spi_kv::{CdcSource, KvErr, KvStore, KvTxn, LockMode, LockWaitPolicy};
use anydb_spi_obj::{ObjStore, ObjStreamStore};
use anydb_spi_tenant::AuthSession;
use hio::srv::{Response, StatusCode};
use icode::{Decode, Encode};

use crate::{
  auth::{CAP_S3_ADMIN, CAP_S3_READ},
  error::{S3ErrCode, S3Error, S3Result},
  meta::{RETENTION_NONE, S3Store, SseAlg, bucket_cfg_key, push_unique_fence},
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
  xml_config::{
    parse_encryption_xml, parse_lifecycle_xml, parse_object_lock_xml, parse_tagging_xml,
    parse_versioning_xml, render_encryption_xml, render_lifecycle_xml, render_object_lock_xml,
    render_tagging_xml, render_versioning_xml,
  },
  xml_version::render_location_constraint,
};

pub(crate) const CFG_CORS: u8 = 1;
pub(crate) const CFG_TAGGING: u8 = 2;
pub(crate) const CFG_POLICY: u8 = 3;
pub(crate) const CFG_PAB: u8 = 4;
pub(crate) const CFG_VERSIONING: u8 = 5;
pub(crate) const CFG_LIFECYCLE: u8 = 6;
pub(crate) const CFG_ENCRYPTION: u8 = 7;
pub(crate) const CFG_OBJECT_LOCK: u8 = 8;
pub(crate) const CFG_QUOTA: u8 = 9;
pub(crate) const CFG_CORS_ROUTE: u8 = 10;

/// Bucket versioning state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Encode, Decode)]
#[repr(u8)]
pub enum BucketVersioningState {
  /// Versioning has never been enabled (`""`).
  #[default]
  Unversioned = 0,
  /// Versioning is actively assigning unique version ids (`"Enabled"`).
  Enabled = 1,
  /// Versioning is suspended (`"Suspended"`, assigns `"null"`).
  Suspended = 2,
}

/// `CorsRule::allowed_methods` bitmask flag for HTTP `GET`.
pub const CORS_METHOD_GET: u8 = 1 << 0;
/// `CorsRule::allowed_methods` bitmask flag for HTTP `PUT`.
pub const CORS_METHOD_PUT: u8 = 1 << 1;
/// `CorsRule::allowed_methods` bitmask flag for HTTP `POST`.
pub const CORS_METHOD_POST: u8 = 1 << 2;
/// `CorsRule::allowed_methods` bitmask flag for HTTP `DELETE`.
pub const CORS_METHOD_DELETE: u8 = 1 << 3;
/// `CorsRule::allowed_methods` bitmask flag for HTTP `HEAD`.
pub const CORS_METHOD_HEAD: u8 = 1 << 4;

const CORS_METHOD_BITS: [(u8, &str); 5] = [
  (CORS_METHOD_GET, "GET"),
  (CORS_METHOD_PUT, "PUT"),
  (CORS_METHOD_POST, "POST"),
  (CORS_METHOD_DELETE, "DELETE"),
  (CORS_METHOD_HEAD, "HEAD"),
];

/// Maps an HTTP method string (case-insensitive) to its `CorsRule::allowed_methods` bit.
#[must_use]
pub fn cors_method_bit(method: &str) -> Option<u8> {
  CORS_METHOD_BITS
    .iter()
    .find(|(_, name)| name.eq_ignore_ascii_case(method))
    .map(|(bit, _)| *bit)
}

/// Lists the allowed HTTP method strings encoded in a `CorsRule::allowed_methods` bitmask.
#[must_use]
pub fn cors_methods_slice(mask: u8) -> Vec<&'static str> {
  CORS_METHOD_BITS
    .iter()
    .filter(|(bit, _)| (mask & *bit) != 0)
    .map(|(_, name)| *name)
    .collect()
}

/// Formats `Access-Control-Allow-Methods` from a `CorsRule::allowed_methods` bitmask.
#[must_use]
pub fn cors_methods_header(mask: u8) -> String {
  cors_methods_slice(mask).join(", ")
}

/// One CORS rule inside `CORSConfiguration`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct CorsRule {
  /// Optional rule identifier.
  pub id: String,
  /// Allowed origin patterns (exact or `*`).
  pub allowed_origins: Vec<String>,
  /// Allowed HTTP methods bitmask (`CORS_METHOD_GET..CORS_METHOD_HEAD`).
  pub allowed_methods: u8,
  /// Allowed request headers (exact or `*`).
  pub allowed_headers: Vec<String>,
  /// Headers exposed to browser clients.
  pub expose_headers: Vec<String>,
  /// Preflight cache max-age in seconds.
  #[icode(default)]
  pub max_age_seconds: Option<u32>,
}

impl CorsRule {
  /// Returns `true` when `method` (case-insensitive) is enabled in `allowed_methods`.
  #[must_use]
  pub fn has_method(&self, method: &str) -> bool {
    cors_method_bit(method).is_some_and(|bit| (self.allowed_methods & bit) != 0)
  }
}

/// Persisted bucket CORS configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct CorsConfig {
  /// Ordered CORS rules.
  #[icode(default)]
  pub rules: Vec<CorsRule>,
}

/// Persisted bucket public access block flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Encode, Decode)]
pub struct PublicAccessBlockConfig {
  /// Reject PUT ACLs granting public access.
  pub block_public_acls: bool,
  /// Ignore public ACLs on reads.
  pub ignore_public_acls: bool,
  /// Reject bucket policies granting public access.
  pub block_public_policy: bool,
  /// Restrict public bucket access via bucket policy.
  #[icode(default)]
  pub restrict_public_buckets: bool,
}

/// Persisted bucket policy document and public-status flag.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct BucketPolicyRecord {
  /// Raw JSON policy text.
  pub policy_json: String,
  /// Whether the policy allows public (`"*"`) principal access.
  #[icode(default)]
  pub is_public: bool,
  /// Compact 128-bit fingerprint of `policy_json` for O(1) cache verification.
  #[icode(default)]
  pub policy_hash: u128,
}

impl BucketPolicyRecord {
  /// Computes a deterministic 128-bit SHA-256 prefix fingerprint for `policy_json`.
  #[must_use]
  pub fn compute_policy_hash(policy_json: &str) -> u128 {
    let digest = sha256(policy_json.as_bytes());
    u128::from_be_bytes([
      digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
      digest[8], digest[9], digest[10], digest[11], digest[12], digest[13], digest[14], digest[15],
    ])
  }
}

/// One lifecycle rule inside `LifecycleConfiguration`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct LifecycleRule {
  /// Rule identifier.
  pub id: String,
  /// Key prefix filter.
  pub prefix: String,
  /// `true` = Enabled, `false` = Disabled.
  pub enabled: bool,
  /// Current-version expiration days.
  pub expiration_days: Option<u32>,
  /// Current-version expiration timestamp in epoch milliseconds.
  pub expiration_date: Option<u64>,
  /// Expired object delete marker cleanup flag.
  pub expired_object_delete_marker: bool,
  /// Noncurrent-version expiration days.
  pub noncurrent_days: Option<u32>,
  /// Abort incomplete multipart upload days after initiation.
  #[icode(default)]
  pub abort_multipart_days: Option<u32>,
}

/// Persisted bucket lifecycle configuration.
///
/// Rules are validated and persisted under `CFG_LIFECYCLE`; background object/version
/// expiration execution is scheduled separately from gateway cleanup sweeps.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct LifecycleConfig {
  /// Ordered lifecycle rules.
  #[icode(default)]
  pub rules: Vec<LifecycleRule>,
}

/// Persisted bucket default server-side encryption configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct BucketEncryptionConfig {
  /// Encoded [`SseAlg`] wire tag (`1` = `AES256`, `2` = `aws:kms`).
  pub sse_algorithm: u8,
  /// Optional KMS key identifier.
  pub kms_key_id: String,
  /// Whether bucket key optimization is enabled.
  #[icode(default)]
  pub bucket_key_enabled: bool,
}

impl BucketEncryptionConfig {
  /// Decodes the compact `u8` tag into [`SseAlg`].
  #[must_use]
  pub const fn alg(&self) -> SseAlg {
    match self.sse_algorithm {
      1 => SseAlg::Aes256,
      2 => SseAlg::AwsKms,
      _ => SseAlg::None,
    }
  }
}

/// Persisted bucket object lock configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct ObjectLockConfig {
  /// Whether Object Lock is enabled for the bucket.
  pub enabled: bool,
  /// Optional default retention mode (`0`=none, `1`=GOVERNANCE, `2`=COMPLIANCE).
  pub default_mode: u8,
  /// Optional default retention days.
  pub default_days: Option<u32>,
  /// Optional default retention years.
  #[icode(default)]
  pub default_years: Option<u32>,
}

/// Persisted bucket tag set.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct TagSetRecord {
  /// Ordered `(key, value)` pairs.
  #[icode(default)]
  pub tags: Vec<(String, String)>,
}

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Store<B, O, S, L>
{
  pub(crate) async fn load_bucket_cfg<T: for<'a> Decode<'a>>(
    &self,
    bucket_id: u64,
    kind: u8,
  ) -> S3Result<Option<T>> {
    let key = bucket_cfg_key(bucket_id, kind);
    let Some(raw) = self.plane.store().get(&key, None, None).await? else {
      return Ok(None);
    };
    let val = icode::decode::<T>(&raw)
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt bucket configuration"))?;
    Ok(Some(val))
  }

  pub(crate) async fn save_bucket_cfg<T: Encode>(
    &self,
    bucket_id: u64,
    kind: u8,
    val: &T,
  ) -> S3Result<()> {
    let kv = self.plane.store();
    let key = bucket_cfg_key(bucket_id, kind);
    let mut txn = kv.begin(None).await?;
    let mut fence_li = Vec::new();
    push_unique_fence(kv, &mut fence_li, &key)?;
    txn.put(key, icode::encode(val))?;
    txn.commit(&fence_li, None).await?;
    Ok(())
  }

  pub(crate) async fn delete_bucket_cfg(&self, bucket_id: u64, kind: u8) -> S3Result<()> {
    let kv = self.plane.store();
    let key = bucket_cfg_key(bucket_id, kind);
    let mut txn = kv.begin(None).await?;
    let mut fence_li = Vec::new();
    push_unique_fence(kv, &mut fence_li, &key)?;
    txn.delete(key)?;
    txn.commit(&fence_li, None).await?;
    Ok(())
  }

  /// Atomically initializes `Versioning = Enabled` and `ObjectLock = Enabled` in one transaction.
  pub(crate) async fn init_object_lock_bucket_cfgs(&self, bucket_id: u64) -> S3Result<()> {
    let kv = self.plane.store();
    let k_ver = bucket_cfg_key(bucket_id, CFG_VERSIONING);
    let k_lock = bucket_cfg_key(bucket_id, CFG_OBJECT_LOCK);
    let lock_pair = [k_ver.as_slice(), k_lock.as_slice()];
    let lock_cfg = ObjectLockConfig {
      enabled: true,
      default_mode: RETENTION_NONE,
      default_days: None,
      default_years: None,
    };
    let mut txn = kv.begin(None).await?;
    if let Err(err) = txn
      .lock_keys(&lock_pair, LockMode::Exclusive, LockWaitPolicy::Block, None)
      .await
    {
      let _ = txn.rollback().await;
      return Err(err.into());
    }
    let mut fence_li = Vec::new();
    push_unique_fence(kv, &mut fence_li, &k_ver)?;
    push_unique_fence(kv, &mut fence_li, &k_lock)?;
    txn.put(k_ver, icode::encode(&BucketVersioningState::Enabled))?;
    txn.put(k_lock, icode::encode(&lock_cfg))?;
    txn.commit(&fence_li, None).await?;
    Ok(())
  }

  pub(crate) async fn mutate_bucket_cfg_pair<F>(
    &self,
    bucket_id: u64,
    primary_kind: u8,
    guard_kind: u8,
    mut op: F,
  ) -> S3Result<()>
  where
    F: FnMut(Option<&[u8]>, Option<&[u8]>) -> S3Result<Option<Vec<u8>>>,
  {
    let kv = self.plane.store();
    let k_primary = bucket_cfg_key(bucket_id, primary_kind);
    let k_guard = bucket_cfg_key(bucket_id, guard_kind);
    let lock_pair = if k_primary <= k_guard {
      [k_primary.as_slice(), k_guard.as_slice()]
    } else {
      [k_guard.as_slice(), k_primary.as_slice()]
    };
    for attempt in 0..32_usize {
      let mut txn = kv.begin(None).await?;
      if let Err(err) = txn
        .lock_keys(&lock_pair, LockMode::Exclusive, LockWaitPolicy::Block, None)
        .await
      {
        let _ = txn.rollback().await;
        return Err(err.into());
      }
      let primary_raw = match txn.get(&k_primary, None).await {
        Ok(v) => v,
        Err(err) => {
          let _ = txn.rollback().await;
          return Err(err.into());
        }
      };
      let guard_raw = match txn.get(&k_guard, None).await {
        Ok(v) => v,
        Err(err) => {
          let _ = txn.rollback().await;
          return Err(err.into());
        }
      };
      let next_val = match op(primary_raw.as_deref(), guard_raw.as_deref()) {
        Ok(v) => v,
        Err(err) => {
          let _ = txn.rollback().await;
          return Err(err);
        }
      };
      let mut fence_li = Vec::new();
      push_unique_fence(kv, &mut fence_li, &k_primary)?;
      push_unique_fence(kv, &mut fence_li, &k_guard)?;
      match next_val {
        Some(bytes) => txn.put(k_primary.clone(), bytes)?,
        None => txn.delete(k_primary.clone())?,
      }
      // Include guard key in write_map so concurrent writers trigger OCC conflict and re-read.
      match guard_raw {
        Some(bytes) => txn.put(k_guard.clone(), bytes)?,
        None => txn.delete(k_guard.clone())?,
      }
      match txn.commit(&fence_li, None).await {
        Ok(_) => return Ok(()),
        Err(KvErr::Conflict) if attempt < 31 => continue,
        Err(err) => return Err(err.into()),
      }
    }
    Err(S3Error::new(
      S3ErrCode::InternalError,
      "bucket config mutation exceeded conflict retries",
    ))
  }

  pub(crate) async fn load_versioning_state(
    &self,
    bucket_id: u64,
  ) -> S3Result<BucketVersioningState> {
    Ok(
      self
        .load_bucket_cfg::<BucketVersioningState>(bucket_id, CFG_VERSIONING)
        .await?
        .unwrap_or(BucketVersioningState::Unversioned),
    )
  }

  /// `GET /{bucket}?location` — returns the bucket location constraint XML.
  pub async fn get_bucket_location(
    &self,
    session: &AuthSession,
    bucket: &str,
  ) -> S3Result<Response> {
    let _res = self
      .authorize_bucket_action(
        session,
        bucket,
        "s3:GetBucketLocation",
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_READ),
      )
      .await?;
    let xml = render_location_constraint();
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/xml")
        .body(xml.into_bytes()),
    )
  }

  /// `GET /{bucket}?tagging`
  pub async fn get_bucket_tagging(
    &self,
    session: &AuthSession,
    bucket: &str,
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket_action(
        session,
        bucket,
        "s3:GetBucketTagging",
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_READ),
      )
      .await?;
    let Some(rec) = self
      .load_bucket_cfg::<TagSetRecord>(res.resource_id, CFG_TAGGING)
      .await?
    else {
      return Err(S3Error::new(
        S3ErrCode::NoSuchTagSet,
        "The TagSet does not exist",
      ));
    };
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/xml")
        .body(render_tagging_xml(&rec.tags).into_bytes()),
    )
  }

  /// `PUT /{bucket}?tagging`
  pub async fn put_bucket_tagging(
    &self,
    session: &AuthSession,
    bucket: &str,
    body: &[u8],
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket_action(
        session,
        bucket,
        "s3:PutBucketTagging",
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_ADMIN),
      )
      .await?;
    let tags = parse_tagging_xml(body)?;
    self
      .save_bucket_cfg(res.resource_id, CFG_TAGGING, &TagSetRecord { tags })
      .await?;
    Ok(Response::new(StatusCode::NO_CONTENT))
  }

  /// `DELETE /{bucket}?tagging`
  pub async fn delete_bucket_tagging(
    &self,
    session: &AuthSession,
    bucket: &str,
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket_action(
        session,
        bucket,
        "s3:DeleteBucketTagging",
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_ADMIN),
      )
      .await?;
    self.delete_bucket_cfg(res.resource_id, CFG_TAGGING).await?;
    Ok(Response::new(StatusCode::NO_CONTENT))
  }

  /// `GET /{bucket}?versioning`
  pub async fn get_bucket_versioning(
    &self,
    session: &AuthSession,
    bucket: &str,
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket_action(
        session,
        bucket,
        "s3:GetBucketVersioning",
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_READ),
      )
      .await?;
    let state = self.load_versioning_state(res.resource_id).await?;
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/xml")
        .body(render_versioning_xml(state).into_bytes()),
    )
  }

  /// `PUT /{bucket}?versioning`
  pub async fn put_bucket_versioning(
    &self,
    session: &AuthSession,
    bucket: &str,
    body: &[u8],
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket_action(
        session,
        bucket,
        "s3:PutBucketVersioning",
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_ADMIN),
      )
      .await?;
    let next = parse_versioning_xml(body)?;
    let encoded = icode::encode(&next);
    self
      .mutate_bucket_cfg_pair(
        res.resource_id,
        CFG_VERSIONING,
        CFG_OBJECT_LOCK,
        |_, lock_raw| {
          if next == BucketVersioningState::Suspended
            && let Some(raw) = lock_raw
          {
            let lock: ObjectLockConfig = icode::decode(raw).map_err(|_| {
              S3Error::new(S3ErrCode::InternalError, "corrupt bucket configuration")
            })?;
            if lock.enabled {
              return Err(S3Error::new(
                S3ErrCode::InvalidRequest,
                "cannot suspend versioning on an Object Lock enabled bucket",
              ));
            }
          }
          Ok(Some(encoded.clone()))
        },
      )
      .await?;
    Ok(Response::new(StatusCode::OK))
  }

  /// `GET /{bucket}?lifecycle`
  pub async fn get_bucket_lifecycle(
    &self,
    session: &AuthSession,
    bucket: &str,
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket_action(
        session,
        bucket,
        "s3:GetLifecycleConfiguration",
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_READ),
      )
      .await?;
    let Some(cfg) = self
      .load_bucket_cfg::<LifecycleConfig>(res.resource_id, CFG_LIFECYCLE)
      .await?
    else {
      return Err(S3Error::new(
        S3ErrCode::NoSuchLifecycleConfiguration,
        "The lifecycle configuration does not exist",
      ));
    };
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/xml")
        .body(render_lifecycle_xml(&cfg).into_bytes()),
    )
  }

  /// `PUT /{bucket}?lifecycle`
  pub async fn put_bucket_lifecycle(
    &self,
    session: &AuthSession,
    bucket: &str,
    body: &[u8],
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket_action(
        session,
        bucket,
        "s3:PutLifecycleConfiguration",
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_ADMIN),
      )
      .await?;
    let cfg = parse_lifecycle_xml(body)?;
    self
      .save_bucket_cfg(res.resource_id, CFG_LIFECYCLE, &cfg)
      .await?;
    Ok(Response::new(StatusCode::OK))
  }

  /// `DELETE /{bucket}?lifecycle`
  pub async fn delete_bucket_lifecycle(
    &self,
    session: &AuthSession,
    bucket: &str,
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket_action(
        session,
        bucket,
        "s3:PutLifecycleConfiguration",
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_ADMIN),
      )
      .await?;
    self
      .delete_bucket_cfg(res.resource_id, CFG_LIFECYCLE)
      .await?;
    Ok(Response::new(StatusCode::NO_CONTENT))
  }

  /// `GET /{bucket}?encryption`
  pub async fn get_bucket_encryption(
    &self,
    session: &AuthSession,
    bucket: &str,
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket_action(
        session,
        bucket,
        "s3:GetEncryptionConfiguration",
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_READ),
      )
      .await?;
    let Some(cfg) = self
      .load_bucket_cfg::<BucketEncryptionConfig>(res.resource_id, CFG_ENCRYPTION)
      .await?
    else {
      return Err(S3Error::new(
        S3ErrCode::ServerSideEncryptionConfigurationNotFoundError,
        "The server side encryption configuration was not found",
      ));
    };
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/xml")
        .body(render_encryption_xml(&cfg).into_bytes()),
    )
  }

  /// `PUT /{bucket}?encryption`
  pub async fn put_bucket_encryption(
    &self,
    session: &AuthSession,
    bucket: &str,
    body: &[u8],
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket_action(
        session,
        bucket,
        "s3:PutEncryptionConfiguration",
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_ADMIN),
      )
      .await?;
    let cfg = parse_encryption_xml(body)?;
    self
      .sse_provider
      .borrow()
      .ensure_supported(cfg.alg(), &cfg.kms_key_id)?;
    self
      .save_bucket_cfg(res.resource_id, CFG_ENCRYPTION, &cfg)
      .await?;
    Ok(Response::new(StatusCode::OK))
  }

  /// `DELETE /{bucket}?encryption`
  pub async fn delete_bucket_encryption(
    &self,
    session: &AuthSession,
    bucket: &str,
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket_action(
        session,
        bucket,
        "s3:PutEncryptionConfiguration",
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_ADMIN),
      )
      .await?;
    self
      .delete_bucket_cfg(res.resource_id, CFG_ENCRYPTION)
      .await?;
    Ok(Response::new(StatusCode::NO_CONTENT))
  }

  /// `GET /{bucket}?object-lock`
  pub async fn get_object_lock(&self, session: &AuthSession, bucket: &str) -> S3Result<Response> {
    let res = self
      .authorize_bucket_action(
        session,
        bucket,
        "s3:GetBucketObjectLockConfiguration",
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_READ),
      )
      .await?;
    let Some(cfg) = self
      .load_bucket_cfg::<ObjectLockConfig>(res.resource_id, CFG_OBJECT_LOCK)
      .await?
      .filter(|c| c.enabled)
    else {
      return Err(S3Error::new(
        S3ErrCode::ObjectLockConfigurationNotFoundError,
        "Object Lock configuration does not exist for this bucket",
      ));
    };
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/xml")
        .body(render_object_lock_xml(&cfg).into_bytes()),
    )
  }

  /// `PUT /{bucket}?object-lock`
  pub async fn put_object_lock(
    &self,
    session: &AuthSession,
    bucket: &str,
    body: &[u8],
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket_action(
        session,
        bucket,
        "s3:PutBucketObjectLockConfiguration",
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_ADMIN),
      )
      .await?;
    let cfg = parse_object_lock_xml(body)?;
    let encoded = icode::encode(&cfg);
    self
      .mutate_bucket_cfg_pair(
        res.resource_id,
        CFG_OBJECT_LOCK,
        CFG_VERSIONING,
        |_, ver_raw| {
          let ver = match ver_raw {
            Some(raw) => icode::decode::<BucketVersioningState>(raw).map_err(|_| {
              S3Error::new(S3ErrCode::InternalError, "corrupt bucket configuration")
            })?,
            None => BucketVersioningState::Unversioned,
          };
          if ver != BucketVersioningState::Enabled {
            return Err(S3Error::new(
              S3ErrCode::InvalidRequest,
              "Object Lock requires bucket versioning to be Enabled",
            ));
          }
          Ok(Some(encoded.clone()))
        },
      )
      .await?;
    Ok(Response::new(StatusCode::OK))
  }
}
