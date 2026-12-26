//! Tenant- and bucket-scoped per-core asynchronous S3 HTTP/1.1 gateway.

#![forbid(unsafe_code)]

pub mod auth;
mod bucket;
mod bucket_cfg;
mod bucket_cleanup;
mod bucket_cors;
pub mod checksum;
pub mod error;
mod keys;
pub mod meta;
mod meta_bin;
mod multipart;
mod multipart_complete;
mod multipart_copy;
mod multipart_list;
mod object;
mod object_copy;
mod object_delete;
mod object_get;
mod object_list;
mod object_meta_ops;
mod object_stream;
mod object_version;
mod policy;
mod policy_cache;
mod policy_eval;
mod post_object;
mod post_policy;
pub mod server;
mod sha256_stream;
pub mod sigv4;
mod sigv4_chunked;
mod sigv4_sign;
mod sse_crypto;
mod ssec_copy;
mod ssec_mp;
mod usage_acc;
mod usage_ops;
pub mod usage_quota;
pub mod xml;
pub mod xml_config;
pub mod xml_version;

pub use auth::{
  CAP_S3_ADMIN, CAP_S3_ALL, CAP_S3_DELETE, CAP_S3_READ, CAP_S3_WRITE, decode_s3_access_key,
  encode_s3_access_key, parse_s3_target, percent_decode, provision_s3_credential,
};
pub use aws_sigv4::uri_encode;
pub use error::{S3ErrCode, S3Error, S3Result};
pub use meta::{S3BucketAdapter, S3Hub, S3Store, is_valid_bucket_name, s3_hub};
pub use server::{
  BoundS3Server, S3Gateway, S3GatewayCfg, S3GatewayHooks, bind_s3_gateway,
  bind_s3_gateway_with_hooks, serve_s3,
};
pub use sigv4::{
  SigV4PresignOpts, SigV4SignReq, presign_sigv4_query, presign_sigv4_query_with, sign_sigv4_headers,
};
pub use usage_quota::{
  DEFAULT_USAGE_FLUSH_THRESHOLD, DEFAULT_USAGE_HARD_CAP, NoopQuotaLease, NoopUsageSink,
  QuotaLeaseGrant, QuotaScopeKey, S3BucketQuotaCfg, S3QuotaLeaseSpi, S3QuotaLedger,
  S3UsageAccumulator, S3UsageBucketKey, S3UsageCounters, S3UsageFlushEntry, S3UsageSink,
  USAGE_HOUR_MS,
};
