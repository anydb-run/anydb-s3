//! SSE-C, SSE-S3, and SSE-KMS envelope wrapping, version/key-bound AAD, and chunked AEAD helpers.

use std::env;

use chunk_aead::{
  AeadAlg, ChunkHeader, DEFAULT_CHUNK_PLAIN_LEN, Dek, EnvelopeHeader, Error as ChunkAeadError,
  KeyWrapper, LocalKeyWrapper, seal_chunked_into,
};

use crate::{
  checksum::base64_decode,
  error::{S3ErrCode, S3Error, S3Result},
  meta::SseAlg,
  ssec_mp::{ChunkedOpenReq, open_chunked_stored_checked},
};

/// Plaintext chunk granularity for chunked AEAD containers (`64 KiB`).
pub(crate) const SSEC_CHUNK_BYTE: usize = DEFAULT_CHUNK_PLAIN_LEN as usize;

/// Maps `chunk_aead::Error` into an S3 protocol error, failing closed on auth/integrity mismatches.
pub(crate) fn map_chunk_err(err: ChunkAeadError) -> S3Error {
  match err {
    ChunkAeadError::AuthFailed => S3Error::new(
      S3ErrCode::AccessDenied,
      "encrypted payload authentication or DEK unwrap failed",
    ),
    ChunkAeadError::UnknownKeyVersion(v) => S3Error::new(
      S3ErrCode::AccessDenied,
      format!("unknown encryption master key version: {v}"),
    ),
    other => S3Error::new(
      S3ErrCode::InternalError,
      format!("encrypted container failure: {other}"),
    ),
  }
}

/// Builds authenticated AAD for an SSE-C single-object payload.
#[must_use]
pub fn ssec_object_aad(bucket_id: u64, key: &str) -> Vec<u8> {
  let mut aad = Vec::with_capacity(9 + key.len());
  aad.extend_from_slice(&bucket_id.to_be_bytes());
  aad.push(0);
  aad.extend_from_slice(key.as_bytes());
  aad
}

/// Builds authenticated AAD for a multipart part (`SSE-C`, `SSE-S3`, or `SSE-KMS`).
#[must_use]
pub fn sse_part_aad(
  bucket_id: u64,
  key: &str,
  sse_alg: SseAlg,
  kms_key_id: &str,
  upload_id: &str,
  part_number: u32,
) -> Vec<u8> {
  let mut aad = Vec::with_capacity(23 + key.len() + kms_key_id.len() + upload_id.len());
  aad.extend_from_slice(&bucket_id.to_be_bytes());
  aad.push(1);
  aad.push(sse_alg.tag());
  aad.extend_from_slice(&(key.len() as u32).to_be_bytes());
  aad.extend_from_slice(key.as_bytes());
  aad.extend_from_slice(&(kms_key_id.len() as u32).to_be_bytes());
  aad.extend_from_slice(kms_key_id.as_bytes());
  aad.extend_from_slice(upload_id.as_bytes());
  aad.push(0);
  aad.extend_from_slice(&part_number.to_be_bytes());
  aad
}

/// Version- and context-scoped binding for `SSE-S3` / `SSE-KMS` DEK envelopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SseEnvScope<'a> {
  /// Committed object version bound to `(key, hlc_ms, ver_seq)`.
  Object {
    /// Logical object key.
    key: &'a str,
    /// Version HLC timestamp in milliseconds.
    hlc_ms: u64,
    /// Monotonic object version sequence.
    ver_seq: u64,
  },
  /// Active multipart upload bound to `(key, upload_id)`.
  MultipartUpload {
    /// Logical object key.
    key: &'a str,
    /// Monotonic multipart upload identifier.
    upload_id: u64,
  },
}

/// Builds authenticated AAD for single-part `SSE-S3` / `SSE-KMS` chunked payloads.
#[must_use]
pub(crate) fn sse_object_aad(
  bucket_id: u64,
  key: &str,
  sse_alg: SseAlg,
  kms_key_id: &str,
) -> Vec<u8> {
  let mut aad = Vec::with_capacity(14 + key.len() + kms_key_id.len());
  aad.extend_from_slice(&bucket_id.to_be_bytes());
  aad.push(2);
  aad.push(sse_alg.tag());
  aad.extend_from_slice(&(key.len() as u32).to_be_bytes());
  aad.extend_from_slice(key.as_bytes());
  aad.extend_from_slice(kms_key_id.as_bytes());
  aad
}

fn sse_envelope_aad(
  bucket_id: u64,
  alg: SseAlg,
  kms_key_id: &str,
  scope: SseEnvScope<'_>,
) -> Vec<u8> {
  let (domain, v0, v1, key) = match scope {
    SseEnvScope::Object {
      key,
      hlc_ms,
      ver_seq,
    } => (2_u8, hlc_ms, ver_seq, key),
    SseEnvScope::MultipartUpload { key, upload_id } => (3_u8, upload_id, 0_u64, key),
  };
  let mut aad = Vec::with_capacity(30 + key.len() + kms_key_id.len());
  aad.extend_from_slice(&bucket_id.to_be_bytes());
  aad.push(domain);
  aad.push(alg.tag());
  aad.extend_from_slice(&v0.to_be_bytes());
  aad.extend_from_slice(&v1.to_be_bytes());
  aad.extend_from_slice(&(key.len() as u32).to_be_bytes());
  aad.extend_from_slice(key.as_bytes());
  aad.extend_from_slice(kms_key_id.as_bytes());
  aad
}

/// Static-dispatched key-wrapping provider for `SSE-S3` (`AES256`) and `SSE-KMS` (`aws:kms`).
///
/// Unconfigured instances fail closed with `501 NotImplemented` on `AES256`/`aws:kms` writes.
#[derive(Debug, Clone, Default)]
pub struct SseKeyProvider {
  sse_s3: Option<LocalKeyWrapper>,
  kms_keys: Vec<(String, LocalKeyWrapper)>,
  default_kms_key_id: Option<String>,
}

fn parse_master_key_32(raw: &str) -> S3Result<[u8; 32]> {
  let trimmed = raw.trim();
  if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
    let mut out = [0u8; 32];
    for (idx, dst) in out.iter_mut().enumerate() {
      let byte_str = trimmed
        .get(idx * 2..idx * 2 + 2)
        .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "invalid hex master key length"))?;
      *dst = u8::from_str_radix(byte_str, 16)
        .map_err(|_| S3Error::new(S3ErrCode::InternalError, "invalid hex master key byte"))?;
    }
    return Ok(out);
  }
  let decoded = base64_decode(trimmed)
    .filter(|b| b.len() == 32)
    .ok_or_else(|| {
      S3Error::new(
        S3ErrCode::InternalError,
        "ANYDB_SSE_S3_MASTER_KEY must decode to 32 bytes (64 hex chars or base64)",
      )
    })?;
  let mut out = [0u8; 32];
  out.copy_from_slice(&decoded);
  Ok(out)
}

impl SseKeyProvider {
  /// Builds a key provider from `ANYDB_SSE_S3_MASTER_KEY` (and optional `ANYDB_SSE_KMS_KEY_ID` +
  /// `ANYDB_SSE_KMS_MASTER_KEY`), returning an empty fail-closed provider when unset.
  pub fn from_env() -> S3Result<Self> {
    let mut provider = Self::default();
    if let Ok(raw) = env::var("ANYDB_SSE_S3_MASTER_KEY")
      && !raw.trim().is_empty()
    {
      let key = parse_master_key_32(&raw)?;
      provider.register_sse_s3_key(1, key, true)?;
    }
    if let (Ok(id), Ok(raw)) = (
      env::var("ANYDB_SSE_KMS_KEY_ID"),
      env::var("ANYDB_SSE_KMS_MASTER_KEY"),
    ) && !id.trim().is_empty()
      && !raw.trim().is_empty()
    {
      let key = parse_master_key_32(&raw)?;
      provider.register_kms_key(id.trim(), 1, key, true)?;
    }
    Ok(provider)
  }

  /// Creates a provider initialized with an active `SSE-S3` master key version.
  pub fn with_local_master_key(key_ver: u32, key: [u8; 32]) -> S3Result<Self> {
    let mut p = Self::default();
    p.register_sse_s3_key(key_ver, key, true)?;
    Ok(p)
  }

  /// Registers an `SSE-S3` master key version (`make_active = true` switches writes to `key_ver`).
  pub fn register_sse_s3_key(
    &mut self,
    key_ver: u32,
    key: [u8; 32],
    make_active: bool,
  ) -> S3Result<()> {
    match &mut self.sse_s3 {
      None => {
        self.sse_s3 =
          Some(LocalKeyWrapper::new(AeadAlg::Aes256Gcm, key_ver, key).map_err(map_chunk_err)?);
      }
      Some(w) => {
        if make_active {
          w.set_active_key(key_ver, key).map_err(map_chunk_err)?;
        } else {
          w.add_legacy_key(key_ver, key).map_err(map_chunk_err)?;
        }
      }
    }
    Ok(())
  }

  /// Registers a KMS key wrapper bound to `kms_key_id`.
  pub fn register_kms_key(
    &mut self,
    kms_key_id: impl Into<String>,
    key_ver: u32,
    key: [u8; 32],
    set_default: bool,
  ) -> S3Result<()> {
    let id = kms_key_id.into();
    if id.is_empty() {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "KMS key id must not be empty",
      ));
    }
    if let Some((_, wrapper)) = self.kms_keys.iter_mut().find(|(k, _)| k == &id) {
      wrapper
        .set_active_key(key_ver, key)
        .map_err(map_chunk_err)?;
    } else {
      let wrapper =
        LocalKeyWrapper::new(AeadAlg::Aes256Gcm, key_ver, key).map_err(map_chunk_err)?;
      self.kms_keys.push((id.clone(), wrapper));
    }
    if set_default || self.default_kms_key_id.is_none() {
      self.default_kms_key_id = Some(id);
    }
    Ok(())
  }

  /// Whether an `SSE-S3` master key is configured.
  #[must_use]
  pub const fn has_sse_s3(&self) -> bool {
    self.sse_s3.is_some()
  }

  /// Whether at least one `SSE-KMS` key is configured.
  #[must_use]
  pub fn has_any_kms(&self) -> bool {
    !self.kms_keys.is_empty()
  }

  /// Fail-closed check invoked before accepting `AES256` / `aws:kms` configuration or uploads.
  pub fn ensure_supported(&self, alg: SseAlg, requested_kms_id: &str) -> S3Result<()> {
    match alg {
      SseAlg::None => Ok(()),
      SseAlg::Aes256 => {
        if self.sse_s3.is_some() {
          Ok(())
        } else {
          Err(S3Error::new(
            S3ErrCode::NotImplemented,
            "SSE-S3 AES256 rejected: no master key provider configured",
          ))
        }
      }
      SseAlg::AwsKms => {
        let _ = self.resolve_kms_entry(requested_kms_id)?;
        Ok(())
      }
    }
  }

  fn resolve_kms_entry<'a>(
    &'a self,
    requested_kms_id: &str,
  ) -> S3Result<(&'a str, &'a LocalKeyWrapper)> {
    if self.kms_keys.is_empty() {
      return Err(S3Error::new(
        S3ErrCode::NotImplemented,
        "SSE-KMS rejected: no KMS provider configured",
      ));
    }
    let target_id = if requested_kms_id.is_empty() {
      self.default_kms_key_id.as_deref().ok_or_else(|| {
        S3Error::new(
          S3ErrCode::InvalidArgument,
          "x-amz-server-side-encryption-aws-kms-key-id is required",
        )
      })?
    } else {
      requested_kms_id
    };
    self
      .kms_keys
      .iter()
      .find(|(id, _)| id == target_id)
      .map(|(id, w)| (id.as_str(), w))
      .ok_or_else(|| {
        S3Error::new(
          S3ErrCode::AccessDenied,
          format!("unknown KMS key id: {target_id}"),
        )
      })
  }

  fn resolve_wrapper(
    &self,
    alg: SseAlg,
    requested_kms_id: &str,
  ) -> S3Result<(String, &LocalKeyWrapper)> {
    match alg {
      SseAlg::None => Err(S3Error::new(
        S3ErrCode::InternalError,
        "cannot wrap DEK for unencrypted SSE mode",
      )),
      SseAlg::Aes256 => {
        let w = self.sse_s3.as_ref().ok_or_else(|| {
          S3Error::new(
            S3ErrCode::NotImplemented,
            "SSE-S3 AES256 rejected: no master key provider configured",
          )
        })?;
        Ok((String::new(), w))
      }
      SseAlg::AwsKms => {
        let (id, w) = self.resolve_kms_entry(requested_kms_id)?;
        Ok((id.to_owned(), w))
      }
    }
  }

  /// Generates a fresh 256-bit DEK and resolves the effective KMS key id.
  pub fn generate_dek(&self, alg: SseAlg, requested_kms_id: &str) -> S3Result<(Dek, String)> {
    let (eff_kms_id, _) = self.resolve_wrapper(alg, requested_kms_id)?;
    let dek = Dek::generate().map_err(map_chunk_err)?;
    Ok((dek, eff_kms_id))
  }

  /// Wraps `dek` with version/upload-scoped AAD into a serialized `EnvelopeHeader`.
  pub fn wrap_dek(
    &self,
    bucket_id: u64,
    alg: SseAlg,
    kms_key_id: &str,
    scope: SseEnvScope<'_>,
    dek: &[u8; 32],
  ) -> S3Result<Vec<u8>> {
    let (eff_kms_id, wrapper) = self.resolve_wrapper(alg, kms_key_id)?;
    let aad = sse_envelope_aad(bucket_id, alg, &eff_kms_id, scope);
    let env = wrapper.wrap_dek(&aad, dek).map_err(map_chunk_err)?;
    env.encode().map_err(map_chunk_err)
  }

  /// Generates a fresh 256-bit DEK and wraps it bound to `(bucket_id, alg, kms_key_id, scope)`.
  pub fn generate_and_wrap_dek(
    &self,
    bucket_id: u64,
    alg: SseAlg,
    requested_kms_id: &str,
    scope: SseEnvScope<'_>,
  ) -> S3Result<(Dek, String, Vec<u8>)> {
    let (dek, eff_kms_id) = self.generate_dek(alg, requested_kms_id)?;
    let encoded = self.wrap_dek(bucket_id, alg, &eff_kms_id, scope, dek.as_bytes())?;
    Ok((dek, eff_kms_id, encoded))
  }

  /// Unwraps a persisted `EnvelopeHeader` validating version/upload-scoped AAD.
  pub fn unwrap_dek(
    &self,
    bucket_id: u64,
    alg: SseAlg,
    kms_key_id: &str,
    scope: SseEnvScope<'_>,
    env_bytes: &[u8],
  ) -> S3Result<Dek> {
    let env = EnvelopeHeader::decode(env_bytes).map_err(map_chunk_err)?;
    let wrapper = match alg {
      SseAlg::None => {
        return Err(S3Error::new(
          S3ErrCode::InternalError,
          "missing SSE algorithm for wrapped DEK",
        ));
      }
      SseAlg::Aes256 => self.sse_s3.as_ref().ok_or_else(|| {
        S3Error::new(
          S3ErrCode::NotImplemented,
          "SSE-S3 master key provider unavailable to decrypt object",
        )
      })?,
      SseAlg::AwsKms => self.resolve_kms_entry(kms_key_id)?.1,
    };
    let aad = sse_envelope_aad(bucket_id, alg, kms_key_id, scope);
    wrapper.unwrap_dek(&aad, &env).map_err(map_chunk_err)
  }
}

/// Computes exact stored byte length for a `chunk_aead` chunked container of `plain_len` bytes.
pub(crate) fn chunked_sealed_total_len(plain_len: u64, chunk_plain_len: u32) -> S3Result<u64> {
  ChunkHeader::with_nonce_prefix(AeadAlg::Aes256Gcm, chunk_plain_len, plain_len, [0u8; 12])
    .and_then(|h| h.total_sealed_len())
    .map_err(map_chunk_err)
}

/// Encrypts `plain` as a `CHKAEAD1` chunked AEAD container enabling O(Range) chunk decryption.
pub fn seal_sse_c_chunked(key: &[u8; 32], aad: &[u8], plain: &[u8]) -> S3Result<Vec<u8>> {
  let mut out = Vec::new();
  seal_chunked_into(
    AeadAlg::Aes256Gcm,
    DEFAULT_CHUNK_PLAIN_LEN,
    key,
    aad,
    plain,
    &mut out,
  )
  .map_err(map_chunk_err)?;
  Ok(out)
}

/// Decrypts either a `CHKAEAD1` container or a packed `CHKMP001` multipart container.
pub fn open_sse_c_stored(
  key: &[u8; 32],
  bucket_id: u64,
  obj_key: &str,
  multipart_parts: u32,
  raw: &[u8],
) -> S3Result<Vec<u8>> {
  let aad = ssec_object_aad(bucket_id, obj_key);
  open_chunked_stored_checked(
    &ChunkedOpenReq {
      key,
      bucket_id,
      obj_key,
      sse_alg: SseAlg::None,
      kms_key_id: "",
      aad: &aad,
      multipart_parts,
      expected_plain_len: None,
    },
    raw,
  )
}
