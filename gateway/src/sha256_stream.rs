//! Incremental SHA-256, checksum, MD5, and ETag payload accumulators for streaming PUTs.

use anydb_base::crypto::{Md5, Sha1, ct_eq};
use anydb_spi_obj::{ChecksumAlg, ChecksumHasher};
use hio::srv::Ctx;

use crate::{
  checksum::{S3ChecksumAlg, base64_decode, base64_encode},
  error::{S3ErrCode, S3Error, S3Result},
  sigv4::hex_lower,
};

const BLOCK_LEN: usize = 64;

const K: [u32; 64] = [
  0x428a_2f98,
  0x7137_4491,
  0xb5c0_fbcf,
  0xe9b5_dba5,
  0x3956_c25b,
  0x59f1_11f1,
  0x923f_82a4,
  0xab1c_5ed5,
  0xd807_aa98,
  0x1283_5b01,
  0x2431_85be,
  0x550c_7dc3,
  0x72be_5d74,
  0x80de_b1fe,
  0x9bdc_06a7,
  0xc19b_f174,
  0xe49b_69c1,
  0xefbe_4786,
  0x0fc1_9dc6,
  0x240c_a1cc,
  0x2de9_2c6f,
  0x4a74_84aa,
  0x5cb0_a9dc,
  0x76f9_88da,
  0x983e_5152,
  0xa831_c66d,
  0xb003_27c8,
  0xbf59_7fc7,
  0xc6e0_0bf3,
  0xd5a7_9147,
  0x06ca_6351,
  0x1429_2967,
  0x27b7_0a85,
  0x2e1b_2138,
  0x4d2c_6dfc,
  0x5338_0d13,
  0x650a_7354,
  0x766a_0abb,
  0x81c2_c92e,
  0x9272_2c85,
  0xa2bf_e8a1,
  0xa81a_664b,
  0xc24b_8b70,
  0xc76c_51a3,
  0xd192_e819,
  0xd699_0624,
  0xf40e_3585,
  0x106a_a070,
  0x19a4_c116,
  0x1e37_6c08,
  0x2748_774c,
  0x34b0_bcb5,
  0x391c_0cb3,
  0x4ed8_aa4a,
  0x5b9c_ca4f,
  0x682e_6ff3,
  0x748f_82ee,
  0x78a5_636f,
  0x84c8_7814,
  0x8cc7_0208,
  0x90be_fffa,
  0xa450_6ceb,
  0xbef9_a3f7,
  0xc671_78f2,
];

/// Incremental FIPS 180-4 SHA-256 hasher with O(1) state.
#[derive(Clone)]
pub(crate) struct Sha256Hasher {
  state: [u32; 8],
  block: [u8; BLOCK_LEN],
  block_len: usize,
  byte_len: u64,
}

impl Sha256Hasher {
  pub(crate) const fn new() -> Self {
    Self {
      state: [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
      ],
      block: [0u8; BLOCK_LEN],
      block_len: 0,
      byte_len: 0,
    }
  }

  pub(crate) fn update(&mut self, data: &[u8]) {
    self.byte_len = self.byte_len.wrapping_add(data.len() as u64);
    let mut rest = data;
    if self.block_len > 0 {
      let take = (BLOCK_LEN - self.block_len).min(rest.len());
      self.block[self.block_len..self.block_len + take].copy_from_slice(&rest[..take]);
      self.block_len += take;
      rest = &rest[take..];
      if self.block_len == BLOCK_LEN {
        let block = self.block;
        compress(&mut self.state, &block);
        self.block_len = 0;
      }
    }
    let (blocks, tail) = rest.as_chunks::<BLOCK_LEN>();
    for block in blocks {
      compress(&mut self.state, block);
    }
    if !tail.is_empty() {
      self.block[..tail.len()].copy_from_slice(tail);
      self.block_len = tail.len();
    }
  }

  pub(crate) fn finalize(mut self) -> [u8; 32] {
    let bit_len = self.byte_len.wrapping_mul(8);
    self.block[self.block_len] = 0x80;
    self.block_len += 1;
    if self.block_len > 56 {
      self.block[self.block_len..].fill(0);
      let block = self.block;
      compress(&mut self.state, &block);
      self.block.fill(0);
    } else {
      self.block[self.block_len..56].fill(0);
    }
    self.block[56..64].copy_from_slice(&bit_len.to_be_bytes());
    let block = self.block;
    compress(&mut self.state, &block);

    let mut out = [0u8; 32];
    for (dst, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state) {
      dst.copy_from_slice(&word.to_be_bytes());
    }
    out
  }

  pub(crate) fn finalize_hex(self) -> String {
    hex_lower(&self.finalize())
  }
}

fn compress(state: &mut [u32; 8], block: &[u8; BLOCK_LEN]) {
  let mut w = [0u32; 64];
  for (dst, chunk) in w.iter_mut().take(16).zip(block.as_chunks::<4>().0) {
    *dst = u32::from_be_bytes(*chunk);
  }
  for i in 16..64 {
    let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
    let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16]
      .wrapping_add(s0)
      .wrapping_add(w[i - 7])
      .wrapping_add(s1);
  }

  let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
  for i in 0..64 {
    let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
    let ch = (e & f) ^ ((!e) & g);
    let temp1 = h
      .wrapping_add(s1)
      .wrapping_add(ch)
      .wrapping_add(K[i])
      .wrapping_add(w[i]);
    let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
    let maj = (a & b) ^ (a & c) ^ (b & c);
    let temp2 = s0.wrapping_add(maj);

    h = g;
    g = f;
    f = e;
    e = d.wrapping_add(temp1);
    d = c;
    c = b;
    b = a;
    a = temp1.wrapping_add(temp2);
  }
  state[0] = state[0].wrapping_add(a);
  state[1] = state[1].wrapping_add(b);
  state[2] = state[2].wrapping_add(c);
  state[3] = state[3].wrapping_add(d);
  state[4] = state[4].wrapping_add(e);
  state[5] = state[5].wrapping_add(f);
  state[6] = state[6].wrapping_add(g);
  state[7] = state[7].wrapping_add(h);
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

  /// Finalizes digests and returns `((etag_hi, etag_lo), (checksum_alg, checksum_b64))`.
  pub(crate) fn finish(self) -> S3Result<((u64, u64), (u8, String))> {
    if let Some((h, expected)) = self.md5_acc {
      let actual = h.finalize();
      if !ct_eq(&expected, &actual) {
        return Err(S3Error::new(
          S3ErrCode::BadDigest,
          "Content-MD5 did not match payload digest",
        ));
      }
    }
    let (csum_alg, csum_b64) = if let Some((alg, h, expected_opt)) = self.csum_acc {
      let actual_raw = h.finalize_raw();
      if let Some(expected_raw) = expected_opt
        && !ct_eq(&expected_raw, &actual_raw)
      {
        return Err(S3Error::new(
          S3ErrCode::BadDigest,
          format!("{} checksum mismatch", alg.header_name()),
        ));
      }
      (alg as u8, base64_encode(&actual_raw))
    } else {
      (0, String::new())
    };
    let digest = self.etag_hasher.finalize();
    let mut hi_bytes = [0u8; 8];
    let mut lo_bytes = [0u8; 8];
    hi_bytes.copy_from_slice(&digest[0..8]);
    lo_bytes.copy_from_slice(&digest[8..16]);
    Ok((
      (u64::from_be_bytes(hi_bytes), u64::from_be_bytes(lo_bytes)),
      (csum_alg, csum_b64),
    ))
  }
}
