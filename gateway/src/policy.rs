//! HTTP handlers for S3 bucket policy and PublicAccessBlock configuration.

use core::str::from_utf8;

use anydb_spi_kv::{CdcSource, KvStore};
use anydb_spi_obj::{ObjStore, ObjStreamStore};
use anydb_spi_tenant::{AuthSession, CapMask};
use hio::srv::{Response, StatusCode};

use crate::{
  auth::{CAP_S3_ADMIN, CAP_S3_READ},
  bucket_cfg::{BucketPolicyRecord, CFG_PAB, CFG_POLICY, PublicAccessBlockConfig},
  error::{S3ErrCode, S3Error, S3Result},
  meta::S3Store,
  policy_eval::compile_bucket_policy,
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
  xml_config::{
    parse_public_access_block_xml, render_policy_status_xml, render_public_access_block_xml,
  },
};

pub(crate) const MAX_BUCKET_POLICY_BYTES: usize = 20 * 1024;

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Store<B, O, S, L>
{
  /// `GET /{bucket}?policy`
  pub async fn get_bucket_policy(&self, session: &AuthSession, bucket: &str) -> S3Result<Response> {
    let res = self
      .authorize_bucket_action(
        session,
        bucket,
        "s3:GetBucketPolicy",
        CapMask::from_raw(CAP_S3_READ),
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
      .authorize_bucket_action(
        session,
        bucket,
        "s3:PutBucketPolicy",
        CapMask::from_raw(CAP_S3_ADMIN),
      )
      .await?;
    if body.len() > MAX_BUCKET_POLICY_BYTES {
      return Err(S3Error::new(
        S3ErrCode::MalformedPolicy,
        "bucket policy document exceeds 20 KiB limit",
      ));
    }
    let text = from_utf8(body)
      .map_err(|_| S3Error::new(S3ErrCode::MalformedPolicy, "policy must be UTF-8"))?
      .trim();
    let compiled = compile_bucket_policy(text)?;
    let is_public = compiled.is_public;
    let rec = BucketPolicyRecord {
      policy_hash: BucketPolicyRecord::compute_policy_hash(text),
      policy_json: text.to_owned(),
      is_public,
    };
    let encoded = icode::encode(&rec);
    self
      .mutate_bucket_cfg_pair(res.resource_id, CFG_POLICY, CFG_PAB, |_, pab_raw| {
        if is_public && let Some(raw) = pab_raw {
          let pab: PublicAccessBlockConfig = icode::decode(raw)
            .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt bucket configuration"))?;
          if pab.block_public_policy {
            return Err(S3Error::new(
              S3ErrCode::AccessDenied,
              "public bucket policy blocked by PublicAccessBlock",
            ));
          }
        }
        Ok(Some(encoded.clone()))
      })
      .await?;
    self.evict_policy_cache(res.resource_id);
    Ok(Response::new(StatusCode::NO_CONTENT))
  }

  /// `DELETE /{bucket}?policy`
  pub async fn delete_bucket_policy(
    &self,
    session: &AuthSession,
    bucket: &str,
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket_action(
        session,
        bucket,
        "s3:DeleteBucketPolicy",
        CapMask::from_raw(CAP_S3_ADMIN),
      )
      .await?;
    self
      .mutate_bucket_cfg_pair(res.resource_id, CFG_POLICY, CFG_PAB, |_, _| Ok(None))
      .await?;
    self.evict_policy_cache(res.resource_id);
    Ok(Response::new(StatusCode::NO_CONTENT))
  }

  /// `GET /{bucket}?policyStatus`
  pub async fn get_bucket_policy_status(
    &self,
    session: &AuthSession,
    bucket: &str,
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket_action(
        session,
        bucket,
        "s3:GetBucketPolicyStatus",
        CapMask::from_raw(CAP_S3_READ),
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
      .authorize_bucket_action(
        session,
        bucket,
        "s3:GetBucketPublicAccessBlock",
        CapMask::from_raw(CAP_S3_READ),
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
      .authorize_bucket_action(
        session,
        bucket,
        "s3:PutBucketPublicAccessBlock",
        CapMask::from_raw(CAP_S3_ADMIN),
      )
      .await?;
    let cfg = parse_public_access_block_xml(body)?;
    let encoded = icode::encode(&cfg);
    self
      .mutate_bucket_cfg_pair(res.resource_id, CFG_PAB, CFG_POLICY, |_, _| {
        Ok(Some(encoded.clone()))
      })
      .await?;
    Ok(Response::new(StatusCode::OK))
  }

  /// `DELETE /{bucket}?publicAccessBlock`
  pub async fn delete_public_access_block(
    &self,
    session: &AuthSession,
    bucket: &str,
  ) -> S3Result<Response> {
    let res = self
      .authorize_bucket_action(
        session,
        bucket,
        "s3:PutBucketPublicAccessBlock",
        CapMask::from_raw(CAP_S3_ADMIN),
      )
      .await?;
    self
      .mutate_bucket_cfg_pair(res.resource_id, CFG_PAB, CFG_POLICY, |_, _| Ok(None))
      .await?;
    Ok(Response::new(StatusCode::NO_CONTENT))
  }
}
