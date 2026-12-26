//! S3 protocol error codes, HTTP status mappings, and compact `<= 24`-byte error type.

use core::{
  fmt::{Display, Formatter, Result as FmtResult},
  mem::size_of,
  result::Result as CoreResult,
};

use anydb_obj_s3::Error as ObjS3Error;
use anydb_spi_kv::KvErr;
use anydb_spi_obj::ObjErr;
use anydb_spi_rel::RelErr;
use anydb_spi_tenant::TenantErr as SpiTenantError;
use anydb_tenant::Error as TenantError;
use hio::srv::{Method, Response, StatusCode};
use thiserror::Error;

use crate::xml::escape_xml;

/// Result alias used throughout `anydb_s3_gateway`.
pub type S3Result<T> = CoreResult<T, S3Error>;

/// Canonical S3 error code tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum S3ErrCode {
  /// Target bucket does not exist (`404`).
  NoSuchBucket,
  /// Target object key does not exist (`404`).
  NoSuchKey,
  /// Target object version does not exist (`404`).
  NoSuchVersion,
  /// Multipart upload identifier does not exist (`404`).
  NoSuchUpload,
  /// Bucket or object tag set does not exist (`404`).
  NoSuchTagSet,
  /// Bucket policy does not exist (`404`).
  NoSuchBucketPolicy,
  /// Bucket public access block configuration does not exist (`404`).
  NoSuchPublicAccessBlockConfiguration,
  /// Bucket CORS configuration does not exist (`404`).
  NoSuchCORSConfiguration,
  /// Bucket lifecycle configuration does not exist (`404`).
  NoSuchLifecycleConfiguration,
  /// Bucket server-side encryption configuration does not exist (`404`).
  ServerSideEncryptionConfigurationNotFoundError,
  /// Bucket object lock configuration does not exist (`404`).
  ObjectLockConfigurationNotFoundError,
  /// Bucket already exists in the owning tenant (`409`).
  BucketAlreadyOwnedByYou,
  /// Bucket already exists (`409`).
  BucketAlreadyExists,
  /// Bucket still holds objects or active state (`409`).
  BucketNotEmpty,
  /// Caller lacks permission or tenant gate blocked access (`403`).
  AccessDenied,
  /// SigV4 signature verification failed (`403`).
  SignatureDoesNotMatch,
  /// Access key identifier is malformed or unknown (`403`).
  InvalidAccessKeyId,
  /// Request timestamp outside allowed skew (`403`).
  RequestTimeTooSkewed,
  /// Conditional request header failed (`412`).
  PreconditionFailed,
  /// Conditional read matched existing representation (`304`).
  NotModified,
  /// Requested byte range is invalid or unsatisfiable (`416`).
  InvalidRange,
  /// Bucket name failed S3 naming validation (`400`).
  InvalidBucketName,
  /// Request URI or path encoding is invalid (`400`).
  InvalidUri,
  /// Request argument or header value is invalid (`400`).
  InvalidArgument,
  /// Request parameters or headers conflict (`400`).
  InvalidRequest,
  /// User metadata exceeds 2 KiB limit (`400`).
  MetadataTooLarge,
  /// Tag key or value is invalid (`400`).
  InvalidTag,
  /// Bucket policy JSON is malformed (`400`).
  MalformedPolicy,
  /// Multipart part is smaller than allowed minimum (`400`).
  EntityTooSmall,
  /// Uploaded entity exceeds allowed maximum (`400`).
  EntityTooLarge,
  /// Content digest header invalid (`400`).
  InvalidDigest,
  /// Computed payload MD5 did not match `Content-MD5` (`400`).
  BadDigest,
  /// Computed payload SHA-256 did not match `x-amz-content-sha256` (`400`).
  ContentSha256Mismatch,
  /// Multipart upload part is missing or ETag mismatched (`400`).
  InvalidPart,
  /// Multipart upload parts were not in ascending order (`400`).
  InvalidPartOrder,
  /// XML request payload could not be parsed (`400`).
  MalformedXml,
  /// Authorization header format invalid (`400`).
  AuthorizationHeaderMalformed,
  /// Required security header missing (`400`).
  MissingSecurityHeader,
  /// HTTP method not supported for resource (`405`).
  MethodNotAllowed,
  /// Operation not implemented (`501`).
  NotImplemented,
  /// Bucket or tenant storage quota exceeded (`507`).
  QuotaExceeded,
  /// Backend temporarily unavailable or conflicted (`503`).
  ServiceUnavailable,
  /// Internal gateway or storage failure (`500`).
  InternalError,
}

impl S3ErrCode {
  /// Returns the canonical AWS S3 XML `<Code>` string.
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::NoSuchBucket => "NoSuchBucket",
      Self::NoSuchKey => "NoSuchKey",
      Self::NoSuchVersion => "NoSuchVersion",
      Self::NoSuchUpload => "NoSuchUpload",
      Self::NoSuchTagSet => "NoSuchTagSet",
      Self::NoSuchBucketPolicy => "NoSuchBucketPolicy",
      Self::NoSuchPublicAccessBlockConfiguration => "NoSuchPublicAccessBlockConfiguration",
      Self::NoSuchCORSConfiguration => "NoSuchCORSConfiguration",
      Self::NoSuchLifecycleConfiguration => "NoSuchLifecycleConfiguration",
      Self::ServerSideEncryptionConfigurationNotFoundError => {
        "ServerSideEncryptionConfigurationNotFoundError"
      }
      Self::ObjectLockConfigurationNotFoundError => "ObjectLockConfigurationNotFoundError",
      Self::BucketAlreadyOwnedByYou => "BucketAlreadyOwnedByYou",
      Self::BucketAlreadyExists => "BucketAlreadyExists",
      Self::BucketNotEmpty => "BucketNotEmpty",
      Self::AccessDenied => "AccessDenied",
      Self::SignatureDoesNotMatch => "SignatureDoesNotMatch",
      Self::InvalidAccessKeyId => "InvalidAccessKeyId",
      Self::RequestTimeTooSkewed => "RequestTimeTooSkewed",
      Self::PreconditionFailed => "PreconditionFailed",
      Self::NotModified => "NotModified",
      Self::InvalidRange => "InvalidRange",
      Self::InvalidBucketName => "InvalidBucketName",
      Self::InvalidUri => "InvalidURI",
      Self::InvalidArgument => "InvalidArgument",
      Self::InvalidRequest => "InvalidRequest",
      Self::MetadataTooLarge => "MetadataTooLarge",
      Self::InvalidTag => "InvalidTag",
      Self::MalformedPolicy => "MalformedPolicy",
      Self::EntityTooSmall => "EntityTooSmall",
      Self::EntityTooLarge => "EntityTooLarge",
      Self::InvalidDigest => "InvalidDigest",
      Self::BadDigest => "BadDigest",
      Self::ContentSha256Mismatch => "XAmzContentSHA256Mismatch",
      Self::InvalidPart => "InvalidPart",
      Self::InvalidPartOrder => "InvalidPartOrder",
      Self::MalformedXml => "MalformedXML",
      Self::AuthorizationHeaderMalformed => "AuthorizationHeaderMalformed",
      Self::MissingSecurityHeader => "MissingSecurityHeader",
      Self::MethodNotAllowed => "MethodNotAllowed",
      Self::NotImplemented => "NotImplemented",
      Self::QuotaExceeded => "QuotaExceeded",
      Self::ServiceUnavailable => "ServiceUnavailable",
      Self::InternalError => "InternalError",
    }
  }

  /// Returns the HTTP status code mapped to this S3 error.
  #[must_use]
  pub const fn status(self) -> StatusCode {
    match self {
      Self::NoSuchBucket
      | Self::NoSuchKey
      | Self::NoSuchVersion
      | Self::NoSuchUpload
      | Self::NoSuchTagSet
      | Self::NoSuchBucketPolicy
      | Self::NoSuchPublicAccessBlockConfiguration
      | Self::NoSuchCORSConfiguration
      | Self::NoSuchLifecycleConfiguration
      | Self::ServerSideEncryptionConfigurationNotFoundError
      | Self::ObjectLockConfigurationNotFoundError => StatusCode::NOT_FOUND,
      Self::BucketAlreadyOwnedByYou | Self::BucketAlreadyExists | Self::BucketNotEmpty => {
        StatusCode::CONFLICT
      }
      Self::AccessDenied
      | Self::SignatureDoesNotMatch
      | Self::InvalidAccessKeyId
      | Self::RequestTimeTooSkewed => StatusCode::FORBIDDEN,
      Self::PreconditionFailed => StatusCode::from_u16(412),
      Self::NotModified => StatusCode::NOT_MODIFIED,
      Self::InvalidRange => StatusCode::from_u16(416),
      Self::InvalidBucketName
      | Self::InvalidUri
      | Self::InvalidArgument
      | Self::InvalidRequest
      | Self::MetadataTooLarge
      | Self::InvalidTag
      | Self::MalformedPolicy
      | Self::EntityTooSmall
      | Self::EntityTooLarge
      | Self::InvalidDigest
      | Self::BadDigest
      | Self::ContentSha256Mismatch
      | Self::InvalidPart
      | Self::InvalidPartOrder
      | Self::MalformedXml
      | Self::AuthorizationHeaderMalformed
      | Self::MissingSecurityHeader => StatusCode::BAD_REQUEST,
      Self::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
      Self::NotImplemented => StatusCode::NOT_IMPLEMENTED,
      Self::QuotaExceeded => StatusCode::from_u16(507),
      Self::ServiceUnavailable => StatusCode::SERVICE_UNAVAILABLE,
      Self::InternalError => StatusCode::INTERNAL_SERVER_ERROR,
    }
  }
}

impl Display for S3ErrCode {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    f.write_str(self.as_str())
  }
}

/// Compact S3 error (`<= 24` bytes) rendered as standard AWS S3 XML.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{code}: {msg}")]
pub struct S3Error {
  code: S3ErrCode,
  msg: Box<str>,
}

const _: () = assert!(size_of::<S3Error>() <= 24);

impl S3Error {
  /// Constructs a typed S3 error with a static or owned diagnostic message.
  #[must_use]
  pub fn new(code: S3ErrCode, msg: impl Into<Box<str>>) -> Self {
    Self {
      code,
      msg: msg.into(),
    }
  }

  /// Returns the canonical S3 error code.
  #[must_use]
  pub const fn code(&self) -> S3ErrCode {
    self.code
  }

  /// Returns the human-readable error message.
  #[must_use]
  pub fn message(&self) -> &str {
    &self.msg
  }

  /// Renders this error as an HTTP `hio::srv::Response`.
  #[must_use]
  pub fn into_response(self, method: Method, resource: &str, request_id: &str) -> Response {
    let status = self.code.status();
    if status == StatusCode::NOT_MODIFIED || method == Method::Head {
      return Response::new(status)
        .header("x-amz-request-id", request_id.to_owned())
        .header("x-amz-err-code", self.code.as_str());
    }
    let body = format!(
      "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
       <Error><Code>{}</Code><Message>{}</Message><Resource>{}</Resource><RequestId>{}</RequestId></Error>",
      self.code.as_str(),
      escape_xml(&self.msg),
      escape_xml(resource),
      escape_xml(request_id),
    );
    Response::new(status)
      .header("content-type", "application/xml")
      .header("x-amz-request-id", request_id.to_owned())
      .body(body.into_bytes())
  }
}

impl From<KvErr> for S3Error {
  fn from(err: KvErr) -> Self {
    match err {
      KvErr::Conflict | KvErr::KeyLocked | KvErr::LockTimeout => {
        Self::new(S3ErrCode::ServiceUnavailable, err.to_string())
      }
      KvErr::StaleEpoch { .. } | KvErr::NotOwner { .. } | KvErr::Unavailable(_) => {
        Self::new(S3ErrCode::ServiceUnavailable, err.to_string())
      }
      KvErr::AlreadyExists => Self::new(S3ErrCode::PreconditionFailed, "precondition conflict"),
      KvErr::KeyNotFound | KvErr::VersionMismatch => {
        Self::new(S3ErrCode::PreconditionFailed, err.to_string())
      }
      KvErr::InvalidRange | KvErr::KeyTooLarge => {
        Self::new(S3ErrCode::InvalidArgument, err.to_string())
      }
      _ => Self::new(S3ErrCode::InternalError, err.to_string()),
    }
  }
}

impl From<ObjErr> for S3Error {
  fn from(err: ObjErr) -> Self {
    match err {
      ObjErr::NotFound => Self::new(S3ErrCode::NoSuchKey, "object payload not found"),
      ObjErr::AlreadyExists | ObjErr::VersionConflict { .. } => {
        Self::new(S3ErrCode::PreconditionFailed, err.to_string())
      }
      ObjErr::InvalidRange => Self::new(
        S3ErrCode::InvalidRange,
        "requested range is not satisfiable",
      ),
      ObjErr::InvalidKey | ObjErr::InvalidArg(_) | ObjErr::PayloadTooLarge { .. } => {
        Self::new(S3ErrCode::InvalidArgument, err.to_string())
      }
      _ => Self::new(S3ErrCode::InternalError, err.to_string()),
    }
  }
}

impl From<TenantError> for S3Error {
  fn from(err: TenantError) -> Self {
    match err {
      TenantError::NotFound => Self::new(S3ErrCode::NoSuchBucket, "tenant or resource not found"),
      TenantError::GateBlocked | TenantError::PermissionDenied => {
        Self::new(S3ErrCode::AccessDenied, err.to_string())
      }
      TenantError::Conflict => {
        Self::new(S3ErrCode::BucketAlreadyOwnedByYou, "bucket already exists")
      }
      TenantError::Spi(spi) => Self::from(spi),
      _ => Self::new(S3ErrCode::InternalError, err.to_string()),
    }
  }
}

impl From<SpiTenantError> for S3Error {
  fn from(err: SpiTenantError) -> Self {
    match err {
      SpiTenantError::GateBlocked | SpiTenantError::PermissionDenied => {
        Self::new(S3ErrCode::AccessDenied, err.to_string())
      }
      SpiTenantError::InvalidResourceName(_) => {
        Self::new(S3ErrCode::InvalidBucketName, err.to_string())
      }
      SpiTenantError::QuotaExceeded => Self::new(S3ErrCode::AccessDenied, "tenant quota exceeded"),
      SpiTenantError::NotFound => Self::new(S3ErrCode::NoSuchBucket, "resource not found"),
      SpiTenantError::Conflict => {
        Self::new(S3ErrCode::BucketAlreadyOwnedByYou, "bucket already exists")
      }
      SpiTenantError::InvalidCredential
      | SpiTenantError::InvalidConfig(_)
      | SpiTenantError::InvalidArgument(_) => {
        Self::new(S3ErrCode::InvalidArgument, err.to_string())
      }
      _ => Self::new(S3ErrCode::InternalError, err.to_string()),
    }
  }
}

impl From<RelErr> for S3Error {
  fn from(err: RelErr) -> Self {
    match err {
      RelErr::Kv(kv) => Self::from(*kv),
      RelErr::UniqueViolation { .. } => {
        Self::new(S3ErrCode::BucketAlreadyOwnedByYou, "bucket already exists")
      }
      RelErr::NotFound(_) => Self::new(S3ErrCode::NoSuchBucket, err.to_string()),
      _ => Self::new(S3ErrCode::InternalError, err.to_string()),
    }
  }
}

impl From<ObjS3Error> for S3Error {
  fn from(err: ObjS3Error) -> Self {
    match err {
      ObjS3Error::InvalidArg(msg) => Self::new(S3ErrCode::InvalidArgument, msg),
      ObjS3Error::InvalidKey => Self::new(S3ErrCode::InvalidArgument, "invalid object key"),
      ObjS3Error::NotFound => Self::new(S3ErrCode::NoSuchBucket, "bucket resource not found"),
      ObjS3Error::Rel(rel) => Self::from(rel),
      _ => Self::new(S3ErrCode::InternalError, err.to_string()),
    }
  }
}
