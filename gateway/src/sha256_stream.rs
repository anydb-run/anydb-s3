//! Incremental SHA-256, checksum, MD5, and ETag payload accumulators for streaming PUTs.

use anydb_base::crypto::{Md5, Sha1, ct_eq};
use anydb_spi_obj::{ChecksumAlg, ChecksumHasher};
use hio::srv::Ctx;
use sha2::{Digest, Sha256};

use crate::{
  checksum::{S3ChecksumAlg, base64_decode},
  error::{S3ErrCode, S3Error, S3Result},
  meta::{ChecksumDigest, etag_128_from_digest, etag_bytes_from_halves},
};

/// Incremental FIPS 180-4 SHA-256 hasher with O(1) state.
#[derive(Clone)]
pub(crate) struct Sha256Hasher {
  inner: Sha256,
}

impl Sha256Hasher {
  pub(crate) fn new() -> Self {
    Self {
      inner: Sha256::new(),
    }
  }

  pub(crate) fn update(&mut self, data: &[u8]) {
    self.inner.update(data);
  }

  pub(crate) fn finalize(self) -> [u8; 32] {
    let digest = self.inner.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
  }
}

/// Incremental S3 checksum accumulator (`CRC32`, `CRC32C`, `SHA1`, `SHA256`).
pub(crate) enum StreamChecksumHasher {
  Crc32(ChecksumHasher),
  Crc32c(ChecksumHasher),
  Sha1(Sha1),
  Sha256(Sha256Hasher),
}

impl StreamChecksumHasher {
  pub(crate) fn new(alg: S3ChecksumAlg) -> Self {
    match alg {
      S3ChecksumAlg::Crc32 => Self::Crc32(ChecksumAlg::Crc32.hasher()),
      S3ChecksumAlg::Crc32c => Self::Crc32c(ChecksumAlg::Crc32c.hasher()),
      S3ChecksumAlg::Sha1 => Self::Sha1(Sha1::new()),
      S3ChecksumAlg::Sha256 => Self::Sha256(Sha256Hasher::new()),
    }
  }

  pub(crate) fn update(&mut self, data: &[u8]) {
    match self {
      Self::Crc32(h) | Self::Crc32c(h) => h.update(data),
      Self::Sha1(h) => h.update(data),
      Self::Sha256(h) => h.update(data),
    }
  }

  pub(crate) fn finalize_raw(self) -> Vec<u8> {
    match self {
      Self::Crc32(h) | Self::Crc32c(h) => h.finalize().value.to_be_bytes().to_vec(),
      Self::Sha1(h) => h.finalize().to_vec(),
      Self::Sha256(h) => h.finalize().to_vec(),
    }
  }
}

/// Incremental payload digest verifier computing ETag, `Content-MD5`, and `x-amz-checksum-*` in one pass.
pub(crate) struct PayloadDigestAcc {
  etag_hasher: Sha256Hasher,
  md5_acc: Option<(Md5, Vec<u8>)>,
  csum_acc: Option<(S3ChecksumAlg, StreamChecksumHasher, Option<Vec<u8>>)>,
}

impl PayloadDigestAcc {
  /// Validates request digest headers eagerly before streaming begins.
  pub(crate) fn from_ctx<G>(ctx: &Ctx<G>) -> S3Result<Self> {
    let md5_acc = if let Some(raw) = ctx.header("content-md5") {
      let decoded = base64_decode(raw)
        .filter(|b| b.len() == 16)
        .ok_or_else(|| S3Error::new(S3ErrCode::InvalidDigest, "invalid Content-MD5 digest"))?;
      Some((Md5::new(), decoded))
    } else {
      None
    };

    let mut selected: Option<(S3ChecksumAlg, Option<&str>)> = None;
    if let Some(alg_hdr) = ctx.header("x-amz-checksum-algorithm") {
      let alg = S3ChecksumAlg::parse(alg_hdr)?;
      selected = Some((alg, ctx.header(alg.header_name())));
    }
    for alg in [
      S3ChecksumAlg::Crc32,
      S3ChecksumAlg::Crc32c,
      S3ChecksumAlg::Sha1,
      S3ChecksumAlg::Sha256,
    ] {
      if let Some(hdr_val) = ctx.header(alg.header_name()) {
        if let Some((prev_alg, _)) = selected
          && prev_alg != alg
        {
          return Err(S3Error::new(
            S3ErrCode::InvalidArgument,
            "multiple conflicting x-amz-checksum headers",
          ));
        }
        selected = Some((alg, Some(hdr_val)));
      }
    }

    let csum_acc = if let Some((alg, maybe_hdr)) = selected {
      let expected = if let Some(expected_b64) = maybe_hdr {
        Some(
          base64_decode(expected_b64)
            .filter(|b| b.len() == alg.digest_len())
            .ok_or_else(|| {
              S3Error::new(
                S3ErrCode::InvalidArgument,
                format!("invalid base64 value for {}", alg.header_name()),
              )
            })?,
        )
      } else {
        None
      };
      Some((alg, StreamChecksumHasher::new(alg), expected))
    } else {
      None
    };

    Ok(Self {
      etag_hasher: Sha256Hasher::new(),
      md5_acc,
      csum_acc,
    })
  }

  pub(crate) fn update(&mut self, data: &[u8]) {
    if data.is_empty() {
      return;
    }
    self.etag_hasher.update(data);
    if let Some((h, _)) = &mut self.md5_acc {
      h.update(data);
    }
    if let Some((_, h, _)) = &mut self.csum_acc {
      h.update(data);
    }
  }

  /// Finalizes digests and returns `(etag_128, checksum_digest)`.
  pub(crate) fn finish(self) -> S3Result<([u8; 16], Option<ChecksumDigest>)> {
    if let Some((h, expected)) = self.md5_acc {
      let actual = h.finalize();
      if !ct_eq(&expected, &actual) {
        return Err(S3Error::new(
          S3ErrCode::BadDigest,
          "Content-MD5 did not match payload digest",
        ));
      }
    }
    let checksum = if let Some((alg, h, expected_opt)) = self.csum_acc {
      let actual_raw = h.finalize_raw();
      if let Some(expected_raw) = expected_opt
        && !ct_eq(&expected_raw, &actual_raw)
      {
        return Err(S3Error::new(
          S3ErrCode::BadDigest,
          format!("{} checksum mismatch", alg.header_name()),
        ));
      }
      ChecksumDigest::from_alg_raw(alg as u8, &actual_raw)
    } else {
      None
    };
    let digest = self.etag_hasher.finalize();
    let (hi, lo) = etag_128_from_digest(&digest);
    Ok((etag_bytes_from_halves(hi, lo), checksum))
  }
}
