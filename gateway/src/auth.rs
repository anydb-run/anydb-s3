//! S3 request target routing, percent encoding, and tenant credential lookup.

use core::{fmt::Write as _, net::IpAddr};

pub(crate) use anydb_base::now_ms;
use anydb_base::now_us;
use anydb_rel_sys::{CredentialRow, CredentialRowKey, GlobalRouteRow, GlobalRouteRowKey};
use anydb_spi_kv::{CdcEvent, CdcOp, CdcSource, KvStore};
use anydb_spi_rel::{IndexRange, RelIndex, RelKey, RelRow, RelStaticTable, RelTxn};
use anydb_spi_tenant::{AuthSession, sys_table_id};
use anydb_spi_type::{Datum, EngineId, IndexId, TenantId, Tso};
use anydb_store::try_encode_spi_key_col;
use anydb_tenant::{AccessKeyId, CAP_TENANT_ADMIN, CredentialRecord, PrincipalRecord, TenantPlane};

use crate::error::{S3ErrCode, S3Error, S3Result};

/// Read capability bit on S3 bucket resources (`GetObject`, `HeadObject`, `ListObjects`, `HeadBucket`).
pub const CAP_S3_READ: u64 = 1 << 0;
/// Write capability bit on S3 bucket resources (`PutObject`, `CopyObject`, `CreateMultipartUpload`, `UploadPart`).
pub const CAP_S3_WRITE: u64 = 1 << 1;
/// Delete capability bit on S3 bucket resources (`DeleteObject`, `DeleteObjects`, `DeleteBucket`).
pub const CAP_S3_DELETE: u64 = 1 << 2;
/// Admin capability bit on S3 bucket resources (`PutBucketNotificationConfiguration`).
pub const CAP_S3_ADMIN: u64 = 1 << 3;
/// Combined S3 capability bits.
pub const CAP_S3_ALL: u64 = CAP_S3_READ | CAP_S3_WRITE | CAP_S3_DELETE | CAP_S3_ADMIN;

const IDX_CRED_ENGINE_KEY: IndexId = IndexId::new(2);
const ACCESS_KEY_PREFIX: &str = "AK";

/// Parsed S3 request target (`bucket`, optional `key`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Target {
  /// Target bucket name, or `None` for service-level `GET /` (`ListBuckets`).
  pub bucket: Option<String>,
  /// Target object key inside `bucket`, or `None` for bucket-level operations.
  pub key: Option<String>,
}

/// Decoded URL query parameter list preserving wire order.
#[derive(Debug, Clone, Default)]
pub struct QueryParams {
  decoded: Vec<(String, String)>,
  raw: Vec<(String, String)>,
}

impl QueryParams {
  /// Parses a raw HTTP query string (without leading `?`).
  pub fn parse(raw_query: &str) -> S3Result<Self> {
    if raw_query.is_empty() {
      return Ok(Self::default());
    }
    let mut decoded = Vec::new();
    let mut raw = Vec::new();
    for pair in raw_query.split('&') {
      if pair.is_empty() {
        continue;
      }
      let (k_raw, v_raw) = pair.split_once('=').unwrap_or((pair, ""));
      let k = percent_decode(k_raw)?;
      let v = percent_decode(v_raw)?;
      decoded.push((k, v));
      raw.push((k_raw.to_owned(), v_raw.to_owned()));
    }
    Ok(Self { decoded, raw })
  }

  /// Returns `true` if a query parameter named `key` is present (even with empty value).
  #[must_use]
  pub fn has(&self, key: &str) -> bool {
    self.decoded.iter().any(|(k, _)| k == key)
  }

  /// Returns the first decoded value for `key`.
  #[must_use]
  pub fn get(&self, key: &str) -> Option<&str> {
    self
      .decoded
      .iter()
      .find(|(k, _)| k == key)
      .map(|(_, v)| v.as_str())
  }

  /// Returns raw `(key, value)` pairs as received on the wire.
  #[must_use]
  pub fn raw_pairs(&self) -> &[(String, String)] {
    &self.raw
  }

  /// Returns decoded `(key, value)` pairs in wire order.
  #[must_use]
  pub fn decoded_pairs(&self) -> &[(String, String)] {
    &self.decoded
  }
}

/// Decodes `%XX` sequences into UTF-8 text, leaving `+` literal as required by S3 URIs.
pub fn percent_decode(raw: &str) -> S3Result<String> {
  if !raw.as_bytes().contains(&b'%') {
    return Ok(raw.to_owned());
  }
  let bytes = raw.as_bytes();
  let mut out = Vec::with_capacity(bytes.len());
  let mut idx = 0usize;
  while idx < bytes.len() {
    if bytes[idx] == b'%' {
      let Some(&hi) = bytes.get(idx + 1) else {
        return Err(S3Error::new(
          S3ErrCode::InvalidUri,
          "truncated percent escape",
        ));
      };
      let Some(&lo) = bytes.get(idx + 2) else {
        return Err(S3Error::new(
          S3ErrCode::InvalidUri,
          "truncated percent escape",
        ));
      };
      let hi_val = hex_nibble(hi)
        .ok_or_else(|| S3Error::new(S3ErrCode::InvalidUri, "invalid hex in percent escape"))?;
      let lo_val = hex_nibble(lo)
        .ok_or_else(|| S3Error::new(S3ErrCode::InvalidUri, "invalid hex in percent escape"))?;
      out.push((hi_val << 4) | lo_val);
      idx += 3;
    } else {
      out.push(bytes[idx]);
      idx += 1;
    }
  }
  String::from_utf8(out)
    .map_err(|_| S3Error::new(S3ErrCode::InvalidUri, "non-UTF-8 percent-decoded path"))
}

/// Encodes `raw` following AWS SigV4 URI rules (`A-Z a-z 0-9 - _ . ~`).
#[must_use]
pub fn uri_encode(raw: &str, encode_slash: bool) -> String {
  const HEX: &[u8; 16] = b"0123456789ABCDEF";
  let mut out = String::with_capacity(raw.len());
  for &b in raw.as_bytes() {
    let keep = b.is_ascii_alphanumeric()
      || matches!(b, b'-' | b'_' | b'.' | b'~')
      || (!encode_slash && b == b'/');
    if keep {
      out.push(b as char);
    } else {
      out.push('%');
      out.push(HEX[(b >> 4) as usize] as char);
      out.push(HEX[(b & 0x0f) as usize] as char);
    }
  }
  out
}

#[inline]
const fn hex_nibble(b: u8) -> Option<u8> {
  match b {
    b'0'..=b'9' => Some(b - b'0'),
    b'a'..=b'f' => Some(b - b'a' + 10),
    b'A'..=b'F' => Some(b - b'A' + 10),
    _ => None,
  }
}

/// Strips `:port` from an HTTP `Host` header, preserving IPv6 bracketed addresses.
#[must_use]
pub fn strip_host_port(host: &str) -> &str {
  let trimmed = host.trim();
  if let Some(rest) = trimmed.strip_prefix('[')
    && let Some(end) = rest.find(']')
  {
    return &trimmed[..=end + 1];
  }
  match trimmed.rsplit_once(':') {
    Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => name,
    _ => trimmed,
  }
}

/// Parsed S3 request route including optional vhost tenant slug and target `(bucket, key)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct S3Route {
  pub tenant_slug: Option<String>,
  pub target: S3Target,
}

fn decode_vhost_key(raw_path: &str) -> S3Result<Option<String>> {
  let rest = raw_path.strip_prefix('/').unwrap_or(raw_path);
  if rest.is_empty() {
    Ok(None)
  } else {
    Ok(Some(percent_decode(rest)?))
  }
}

/// Extracts optional vhost tenant slug and `(bucket, key)` using `<bucket>.<base_domain>` or
/// `<bucket>.<tenant>.<base_domain>` (or `.localhost`), falling back to path-style `/{bucket}/{key}`.
pub(crate) fn parse_s3_route(
  host_header: Option<&str>,
  raw_path: &str,
  base_domain: Option<&str>,
) -> S3Result<S3Route> {
  if let Some(host_raw) = host_header {
    let host = strip_host_port(host_raw);
    let host_clean = host.trim_matches(['[', ']']);
    if host_clean.parse::<IpAddr>().is_err() {
      let host_lower = host.to_ascii_lowercase();
      let base_lower = base_domain
        .map(|b| b.trim_matches('.').to_ascii_lowercase())
        .filter(|b| !b.is_empty());
      let suffix = match base_lower {
        Some(base) => format!(".{base}"),
        None => String::from(".localhost"),
      };
      if let Some(prefix) = host_lower.strip_suffix(&suffix)
        && !prefix.is_empty()
      {
        if !prefix.contains('.') {
          return Ok(S3Route {
            tenant_slug: None,
            target: S3Target {
              bucket: Some(percent_decode(prefix)?),
              key: decode_vhost_key(raw_path)?,
            },
          });
        }
        if let Some((bucket_raw, slug_raw)) = prefix.rsplit_once('.')
          && !bucket_raw.is_empty()
          && !bucket_raw.contains('.')
          && !slug_raw.is_empty()
        {
          return Ok(S3Route {
            tenant_slug: Some(percent_decode(slug_raw)?),
            target: S3Target {
              bucket: Some(percent_decode(bucket_raw)?),
              key: decode_vhost_key(raw_path)?,
            },
          });
        }
      }
    }
  }

  let trimmed = raw_path.strip_prefix('/').unwrap_or(raw_path);
  if trimmed.is_empty() {
    return Ok(S3Route {
      tenant_slug: None,
      target: S3Target {
        bucket: None,
        key: None,
      },
    });
  }
  let target = match trimmed.split_once('/') {
    Some((b_raw, k_raw)) => {
      if b_raw.is_empty() {
        return Err(S3Error::new(
          S3ErrCode::InvalidBucketName,
          "empty bucket name",
        ));
      }
      let bucket = percent_decode(b_raw)?;
      let key = if k_raw.is_empty() {
        None
      } else {
        Some(percent_decode(k_raw)?)
      };
      S3Target {
        bucket: Some(bucket),
        key,
      }
    }
    None => S3Target {
      bucket: Some(percent_decode(trimmed)?),
      key: None,
    },
  };
  Ok(S3Route {
    tenant_slug: None,
    target,
  })
}

/// Extracts `(bucket, key)` using virtual-hosted-style when `Host` matches `<bucket>.<base_domain>`
/// or `<bucket>.<tenant>.<base_domain>`, falling back to path-style `/{bucket}/{key}`.
pub fn parse_s3_target(
  host_header: Option<&str>,
  raw_path: &str,
  base_domain: Option<&str>,
) -> S3Result<S3Target> {
  Ok(parse_s3_route(host_header, raw_path, base_domain)?.target)
}

/// Encodes a self-routing S3 Access Key ID embedding `tenant_id` and checksum.
#[must_use]
pub fn encode_s3_access_key(tenant_id: TenantId, seq: u32) -> String {
  let ak = AccessKeyId::encode(tenant_id, seq);
  let mut out = String::with_capacity(ACCESS_KEY_PREFIX.len() + ak.as_bytes().len() * 2);
  out.push_str(ACCESS_KEY_PREFIX);
  for &b in ak.as_bytes() {
    let _ = write!(out, "{b:02X}");
  }
  out
}

/// Decodes a self-routing S3 Access Key ID (`AK<32hex>` or `<32hex>`) and validates its checksum.
#[must_use]
pub fn decode_s3_access_key(raw: &str) -> Option<AccessKeyId> {
  let hex_part = raw
    .strip_prefix("AK")
    .or_else(|| raw.strip_prefix("ak"))
    .unwrap_or(raw);
  if hex_part.len() != anydb_tenant::ACCESS_KEY_LEN * 2 {
    return None;
  }
  let mut bytes = [0u8; anydb_tenant::ACCESS_KEY_LEN];
  let raw_bytes = hex_part.as_bytes();
  for (idx, dst) in bytes.iter_mut().enumerate() {
    let hi = hex_nibble(raw_bytes[idx * 2])?;
    let lo = hex_nibble(raw_bytes[idx * 2 + 1])?;
    *dst = (hi << 4) | lo;
  }
  AccessKeyId::from_raw(&bytes)
}

/// Issues a self-routing S3 Access Key ID and persists its `CredentialRow` for `principal_id`.
pub async fn provision_s3_credential<S: KvStore + Clone>(
  plane: &TenantPlane<S>,
  caller: &AuthSession,
  principal_id: u64,
  secret: &[u8],
) -> S3Result<(String, CredentialRecord)> {
  if caller.cap_mask.raw() & CAP_TENANT_ADMIN == 0 {
    return Err(S3Error::new(
      S3ErrCode::AccessDenied,
      "tenant admin capability required to provision S3 credentials",
    ));
  }
  if secret.is_empty() {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "S3 secret key must not be empty",
    ));
  }
  let Some(principal) = plane.get_principal(caller.tenant_id, principal_id).await? else {
    return Err(S3Error::new(
      S3ErrCode::InvalidAccessKeyId,
      "principal does not exist in caller tenant",
    ));
  };
  if !principal.enabled {
    return Err(S3Error::new(
      S3ErrCode::AccessDenied,
      "target principal is disabled",
    ));
  }
  let cred_id = plane.alloc_global(b"credential_id").await?;
  // Lower 32 bits form the access-key sequence suffix.
  let seq = cred_id as u32;
  let access_key = encode_s3_access_key(caller.tenant_id, seq);
  let now = now_ms();
  let row = CredentialRow {
    credential_id: cred_id,
    tenant_id: caller.tenant_id.get(),
    principal_id,
    engine_id: EngineId::S3.get(),
    kind: 1,
    cred_key: access_key.clone(),
    verifier: secret.to_vec(),
    created_ms: now,
    expires_ms: None,
    last_used_ms: None,
    disabled: false,
  };
  let mut txn = plane
    .rel()
    .begin(
      caller.tenant_id,
      anydb_spi_type::DatabaseId::new(0),
      anydb_spi_type::SchemaId::new(0),
      CredentialRow::TABLE,
    )
    .await?;
  CredentialRow::put(&mut txn, &row).await?;
  txn.commit().await?;
  Ok((
    access_key,
    CredentialRecord {
      credential_id: cred_id,
      tenant_id: caller.tenant_id.get(),
      principal_id,
      engine_id: EngineId::S3.get(),
      kind: 1,
      secret: secret.to_vec(),
      enabled: true,
      created_ms: now,
    },
  ))
}

#[inline]
pub(crate) fn now_secs() -> i64 {
  now_us() / 1_000_000
}

/// Ensures `plane`'s per-core gate and rule caches reflect the latest KV state for `tenant_id`.
pub(crate) async fn refresh_tenant_state<S: KvStore + CdcSource + Clone>(
  plane: &TenantPlane<S>,
  tenant_id: TenantId,
) -> S3Result<()> {
  plane.sync_gate_cdc().await?;
  plane.prepare_tenant(tenant_id).await?;
  if let Some(meta) = plane.cached_tenant(tenant_id) {
    let gate = plane.cached_gate(tenant_id);
    if gate.epoch.get() < meta.epoch
      || gate.has_local_rule_mask.raw() != meta.has_local_rule_mask
      || gate.suspended != meta.suspended
      || gate.quota_exceeded != meta.quota_exceeded
      || gate.engine_mask.raw() != meta.engine_mask
    {
      let mut ev_key = Vec::with_capacity(19);
      ev_key.push(b's');
      ev_key.push(8);
      ev_key.extend_from_slice(&tenant_id.get().to_be_bytes());
      ev_key.extend_from_slice(&sys_table_id::TENANT.get().to_be_bytes());
      ev_key.push(b'r');
      let ev = CdcEvent {
        commit_ts: Tso::from_part(now_ms(), 0).get(),
        seq: 1,
        txn_source: 0,
        op: CdcOp::Put,
        key: ev_key,
        val: None,
      };
      plane.apply_cdc(&[ev]).await?;
    }
  }
  Ok(())
}

pub(crate) async fn resolve_s3_credential<S: KvStore + CdcSource + Clone>(
  plane: &TenantPlane<S>,
  access_key: &str,
) -> S3Result<(TenantId, PrincipalRecord, Vec<u8>)> {
  plane.sync_gate_cdc().await?;
  let (tenant_id, lookup_key) = if let Some(ak) = decode_s3_access_key(access_key) {
    let tid = ak.tenant_id().ok_or_else(|| {
      S3Error::new(
        S3ErrCode::InvalidAccessKeyId,
        "invalid tenant id in access key",
      )
    })?;
    (tid, access_key)
  } else if let Some((principal, tenant_route)) = access_key.rsplit_once('@') {
    if principal.is_empty() || tenant_route.is_empty() {
      return Err(S3Error::new(
        S3ErrCode::InvalidAccessKeyId,
        "malformed compound access key",
      ));
    }
    let tid = plane
      .resolve_tenant_name(tenant_route)
      .await?
      .ok_or_else(|| {
        S3Error::new(
          S3ErrCode::InvalidAccessKeyId,
          "unknown tenant in access key",
        )
      })?;
    (tid, principal)
  } else {
    let rtxn = plane
      .rel()
      .begin(
        TenantId::ROOT,
        anydb_spi_type::DatabaseId::new(0),
        anydb_spi_type::SchemaId::new(0),
        GlobalRouteRow::TABLE,
      )
      .await?;
    let route = GlobalRouteRow::get(
      &rtxn,
      &GlobalRouteRowKey {
        route_key: format!("s3ak:{access_key}"),
      },
    )
    .await?;
    rtxn.rollback().await?;
    let tid = route
      .and_then(|r| TenantId::new(r.tenant_id))
      .unwrap_or(TenantId::ROOT);
    (tid, access_key)
  };

  if plane.load_tenant(tenant_id).await?.is_none() {
    return Err(S3Error::new(
      S3ErrCode::InvalidAccessKeyId,
      "access key tenant does not exist",
    ));
  }
  refresh_tenant_state(plane, tenant_id).await?;
  let gate = plane.check_gate_fresh(tenant_id)?;
  if gate.suspended || !gate.engine_mask.contains(EngineId::S3) {
    return Err(S3Error::new(
      S3ErrCode::AccessDenied,
      "S3 engine disabled or tenant suspended",
    ));
  }

  let txn = plane
    .rel()
    .begin(
      tenant_id,
      anydb_spi_type::DatabaseId::new(0),
      anydb_spi_type::SchemaId::new(0),
      CredentialRow::TABLE,
    )
    .await?;
  let shard = anydb_spi_rel::ShardKey::from_u64(tenant_id.get());
  let mut start = Vec::new();
  if let Err(err) = try_encode_spi_key_col(
    &[
      Datum::Uint8(tenant_id.get()),
      Datum::Uint2(EngineId::S3.get()),
      Datum::Text(lookup_key),
    ],
    &mut start,
  ) {
    let _ = txn.rollback().await;
    return Err(err.into());
  }
  let end = ordkey::prefix_end(&start)
    .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "unbounded credential index range"))?;
  let handle_li = RelIndex::range(
    plane.rel(),
    &txn,
    CredentialRow::TABLE,
    IDX_CRED_ENGINE_KEY,
    &IndexRange {
      shard,
      start,
      end,
      reverse: false,
      limit: 16,
    },
  )
  .await?;
  let now = now_ms();
  let mut matched: Option<(u64, Vec<u8>)> = None;
  for handle in handle_li {
    let mut pk = CredentialRowKey::decode(handle.as_slice())?;
    pk.tenant_id = tenant_id.get();
    if let Some(row) = CredentialRow::get(&txn, &pk).await?
      && row.engine_id == EngineId::S3.get()
      && !row.disabled
      && row.cred_key == lookup_key
      && row.expires_ms.is_none_or(|exp| now < exp)
    {
      matched = Some((row.principal_id, row.verifier));
      break;
    }
  }
  txn.rollback().await?;

  let Some((principal_id, verifier)) = matched else {
    return Err(S3Error::new(
      S3ErrCode::InvalidAccessKeyId,
      "unknown or disabled S3 access key",
    ));
  };
  let Some(principal) = plane.get_principal(tenant_id, principal_id).await? else {
    return Err(S3Error::new(
      S3ErrCode::InvalidAccessKeyId,
      "credential owner principal missing",
    ));
  };
  if !principal.enabled {
    return Err(S3Error::new(
      S3ErrCode::AccessDenied,
      "S3 principal is disabled",
    ));
  }
  Ok((tenant_id, principal, verifier))
}
