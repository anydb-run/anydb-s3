//! Bucket configuration models (`CORS`, `Tagging`, `Policy`, `PublicAccessBlock`,
//! `Versioning`, `Lifecycle`, `Encryption`, `ObjectLock`) and handlers.

use core::str::from_utf8;

use anydb_spi_kv::{CdcSource, KvStore, KvTxn};
use anydb_spi_obj::{ObjStore, ObjStreamStore};
use anydb_spi_tenant::AuthSession;
use hio::srv::{Response, StatusCode};
use icode::{Decode, Encode};

use crate::{
  auth::{CAP_S3_ADMIN, CAP_S3_READ},
  error::{S3ErrCode, S3Error, S3Result},
  meta::{S3Store, bucket_cfg_key, push_unique_fence},
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
  xml_config::{
    parse_encryption_xml, parse_lifecycle_xml, parse_object_lock_xml,
    parse_public_access_block_xml, parse_tagging_xml, parse_versioning_xml, render_encryption_xml,
    render_lifecycle_xml, render_object_lock_xml, render_policy_status_xml,
    render_public_access_block_xml, render_tagging_xml, render_versioning_xml,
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

/// One CORS rule inside `CORSConfiguration`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct CorsRule {
  /// Optional rule identifier.
  pub id: String,
  /// Allowed origin patterns (exact or `*`).
  pub allowed_origins: Vec<String>,
  /// Allowed HTTP methods (`GET`, `PUT`, `POST`, `DELETE`, `HEAD`).
  pub allowed_methods: Vec<String>,
  /// Allowed request headers (exact or `*`).
  pub allowed_headers: Vec<String>,
  /// Headers exposed to browser clients.
  pub expose_headers: Vec<String>,
  /// Preflight cache max-age in seconds.
  pub max_age_seconds: Option<u32>,
}

/// Persisted bucket CORS configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct CorsConfig {
  /// Ordered CORS rules.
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
  pub restrict_public_buckets: bool,
}

/// Persisted bucket policy document and public-status flag.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct BucketPolicyRecord {
  /// Raw JSON policy text.
  pub policy_json: String,
  /// Whether the policy allows public (`"*"`) principal access.
  pub is_public: bool,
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
  /// Current-version expiration ISO date.
  pub expiration_date: String,
  /// Expired object delete marker cleanup flag.
  pub expired_object_delete_marker: bool,
  /// Noncurrent-version expiration days.
  pub noncurrent_days: Option<u32>,
  /// Abort incomplete multipart upload days after initiation.
  pub abort_multipart_days: Option<u32>,
}

/// Persisted bucket lifecycle configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct LifecycleConfig {
  /// Ordered lifecycle rules.
  pub rules: Vec<LifecycleRule>,
}

/// Persisted bucket default server-side encryption configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct BucketEncryptionConfig {
  /// `"AES256"` or `"aws:kms"`.
  pub sse_algorithm: String,
  /// Optional KMS key identifier.
  pub kms_key_id: String,
  /// Whether bucket key optimization is enabled.
  pub bucket_key_enabled: bool,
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
  pub default_years: Option<u32>,
}

/// Persisted bucket tag set.
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct TagSetRecord {
  /// Ordered `(key, value)` pairs.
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
      .authorize_bucket(
        session,
        bucket,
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
      .authorize_bucket(
        session,
        bucket,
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
      .authorize_bucket(
        session,
        bucket,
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
      .authorize_bucket(
        session,
        bucket,
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_ADMIN),
      )
      .await?;
    self.delete_bucket_cfg(res.resource_id, CFG_TAGGING).await?;
    Ok(Response::new(StatusCode::NO_CONTENT))
  }

  /// `GET /{bucket}?policy`
  pub async fn get_bucket_policy(&self, session: &AuthSession, bucket: &str) -> S3Result<Response> {
    let res = self
      .authorize_bucket(
        session,
        bucket,
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_READ),
      )
      .await?;
    let Some(rec) = self
      .load_bucket_cfg::<BucketPolicyRecord>(res.resource_id, CFG_POLICY)
      .await?
    else {
      return Err(S3Error::new(
        S3ErrCode::NoSuchBucketPolicy,
        "The bucket policy does not exist",
      ));
    };
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/json")
        .body(rec.policy_json.into_bytes()),
    )
  }

  /// `PUT /{bucket}?policy`
  pub async fn put_bucket_policy(
    &self,
    session: &AuthSession,
    bucket: &str,
    body: &[u8],
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket(
        session,
        bucket,
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_ADMIN),
      )
      .await?;
    let text = from_utf8(body)
      .map_err(|_| S3Error::new(S3ErrCode::MalformedPolicy, "policy must be UTF-8"))?
      .trim();
    if !text.starts_with('{') || !text.ends_with('}') || !text.contains("Statement") {
      return Err(S3Error::new(
        S3ErrCode::MalformedPolicy,
        "invalid bucket policy JSON",
      ));
    }
    let is_public = policy_looks_public(text);
    if is_public
      && let Some(pab) = self
        .load_bucket_cfg::<PublicAccessBlockConfig>(res.resource_id, CFG_PAB)
        .await?
      && pab.block_public_policy
    {
      return Err(S3Error::new(
        S3ErrCode::AccessDenied,
        "public bucket policy blocked by PublicAccessBlock",
      ));
    }
    let rec = BucketPolicyRecord {
      policy_json: text.to_owned(),
      is_public,
    };
    self
      .save_bucket_cfg(res.resource_id, CFG_POLICY, &rec)
      .await?;
    Ok(Response::new(StatusCode::NO_CONTENT))
  }

  /// `DELETE /{bucket}?policy`
  pub async fn delete_bucket_policy(
    &self,
    session: &AuthSession,
    bucket: &str,
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket(
        session,
        bucket,
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_ADMIN),
      )
      .await?;
    self.delete_bucket_cfg(res.resource_id, CFG_POLICY).await?;
    Ok(Response::new(StatusCode::NO_CONTENT))
  }

  /// `GET /{bucket}?policyStatus`
  pub async fn get_bucket_policy_status(
    &self,
    session: &AuthSession,
    bucket: &str,
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket(
        session,
        bucket,
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_READ),
      )
      .await?;
    let Some(rec) = self
      .load_bucket_cfg::<BucketPolicyRecord>(res.resource_id, CFG_POLICY)
      .await?
    else {
      return Err(S3Error::new(
        S3ErrCode::NoSuchBucketPolicy,
        "The bucket policy does not exist",
      ));
    };
    let pab = self
      .load_bucket_cfg::<PublicAccessBlockConfig>(res.resource_id, CFG_PAB)
      .await?;
    let effective_public = rec.is_public && !pab.is_some_and(|p| p.restrict_public_buckets);
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/xml")
        .body(render_policy_status_xml(effective_public).into_bytes()),
    )
  }

  /// `GET /{bucket}?publicAccessBlock`
  pub async fn get_public_access_block(
    &self,
    session: &AuthSession,
    bucket: &str,
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket(
        session,
        bucket,
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_READ),
      )
      .await?;
    let Some(cfg) = self
      .load_bucket_cfg::<PublicAccessBlockConfig>(res.resource_id, CFG_PAB)
      .await?
    else {
      return Err(S3Error::new(
        S3ErrCode::NoSuchPublicAccessBlockConfiguration,
        "The public access block configuration was not found",
      ));
    };
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/xml")
        .body(render_public_access_block_xml(&cfg).into_bytes()),
    )
  }

  /// `PUT /{bucket}?publicAccessBlock`
  pub async fn put_public_access_block(
    &self,
    session: &AuthSession,
    bucket: &str,
    body: &[u8],
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket(
        session,
        bucket,
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_ADMIN),
      )
      .await?;
    let cfg = parse_public_access_block_xml(body)?;
    self.save_bucket_cfg(res.resource_id, CFG_PAB, &cfg).await?;
    Ok(Response::new(StatusCode::OK))
  }

  /// `DELETE /{bucket}?publicAccessBlock`
  pub async fn delete_public_access_block(
    &self,
    session: &AuthSession,
    bucket: &str,
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket(
        session,
        bucket,
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_ADMIN),
      )
      .await?;
    self.delete_bucket_cfg(res.resource_id, CFG_PAB).await?;
    Ok(Response::new(StatusCode::NO_CONTENT))
  }

  /// `GET /{bucket}?versioning`
  pub async fn get_bucket_versioning(
    &self,
    session: &AuthSession,
    bucket: &str,
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket(
        session,
        bucket,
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
      .authorize_bucket(
        session,
        bucket,
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_ADMIN),
      )
      .await?;
    let next = parse_versioning_xml(body)?;
    if next == BucketVersioningState::Suspended
      && let Some(lock) = self
        .load_bucket_cfg::<ObjectLockConfig>(res.resource_id, CFG_OBJECT_LOCK)
        .await?
      && lock.enabled
    {
      return Err(S3Error::new(
        S3ErrCode::InvalidRequest,
        "cannot suspend versioning on an Object Lock enabled bucket",
      ));
    }
    self
      .save_bucket_cfg(res.resource_id, CFG_VERSIONING, &next)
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
      .authorize_bucket(
        session,
        bucket,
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
      .authorize_bucket(
        session,
        bucket,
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
      .authorize_bucket(
        session,
        bucket,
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
      .authorize_bucket(
        session,
        bucket,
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
      .authorize_bucket(
        session,
        bucket,
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_ADMIN),
      )
      .await?;
    let cfg = parse_encryption_xml(body)?;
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
      .authorize_bucket(
        session,
        bucket,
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
      .authorize_bucket(
        session,
        bucket,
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
      .authorize_bucket(
        session,
        bucket,
        anydb_spi_tenant::CapMask::from_raw(CAP_S3_ADMIN),
      )
      .await?;
    if self.load_versioning_state(res.resource_id).await? != BucketVersioningState::Enabled {
      return Err(S3Error::new(
        S3ErrCode::InvalidRequest,
        "Object Lock requires bucket versioning to be Enabled",
      ));
    }
    let cfg = parse_object_lock_xml(body)?;
    self
      .save_bucket_cfg(res.resource_id, CFG_OBJECT_LOCK, &cfg)
      .await?;
    Ok(Response::new(StatusCode::OK))
  }
}

fn policy_looks_public(text: &str) -> bool {
  (text.contains("\"Principal\":\"*\"")
    || text.contains("\"Principal\": \"*\"")
    || text.contains("\"AWS\":\"*\"")
    || text.contains("\"AWS\": \"*\""))
    && (text.contains("\"Effect\":\"Allow\"") || text.contains("\"Effect\": \"Allow\""))
}
