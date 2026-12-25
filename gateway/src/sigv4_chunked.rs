//! Streaming AWS SigV4 payload verification and `aws-chunked` incremental decoder.

use core::{fmt::Write as _, mem::replace, str::from_utf8};

use anydb_base::crypto::{ct_eq, hmac_sha256};
use hio::srv::{Ctx, ReqBody};

use crate::{
  checksum::{S3ChecksumAlg, base64_decode},
  error::{S3ErrCode, S3Error, S3Result},
  sha256_stream::{Sha256Hasher, StreamChecksumHasher},
  sigv4::{EMPTY_SHA256_HEX, hex_lower, sha256_hex},
};

const STREAM_SLICE_MAX: usize = 64 * 1024;
const CHUNK_HDR_MAX_BYTES: usize = 16 * 1024;
const TRAILER_MAX_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum StreamingKind {
  Signed,
  SignedTrailer,
  UnsignedTrailer,
}

fn trailer_alg_by_header(lower_name: &str) -> Option<S3ChecksumAlg> {
  match lower_name {
    "x-amz-checksum-crc32" => Some(S3ChecksumAlg::Crc32),
    "x-amz-checksum-crc32c" => Some(S3ChecksumAlg::Crc32c),
    "x-amz-checksum-sha1" => Some(S3ChecksumAlg::Sha1),
    "x-amz-checksum-sha256" => Some(S3ChecksumAlg::Sha256),
    _ => None,
  }
}

pub(crate) struct AwsChunkedCfg {
  pub kind: StreamingKind,
  pub trailer_hdr: Option<String>,
  pub k_signing: [u8; 32],
  pub amz_date: String,
  pub scope: String,
  pub seed_sig: String,
}

enum PayloadSource {
  Buf { data: Vec<u8>, off: usize },
  Stream(ReqBody),
}

impl PayloadSource {
  async fn pull_chunk(&mut self) -> S3Result<Option<Vec<u8>>> {
    match self {
      Self::Buf { data, off } => {
        if *off >= data.len() {
          return Ok(None);
        }
        let end = (*off + STREAM_SLICE_MAX).min(data.len());
        let out = data[*off..end].to_vec();
        *off = end;
        if *off >= data.len() {
          data.clear();
          *off = 0;
        }
        Ok(Some(out))
      }
      Self::Stream(body) => match body.next_chunk().await {
        Ok(Some(buf)) => Ok(Some(buf.as_slice().to_vec())),
        Ok(None) => Ok(None),
        Err(err) => Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          format!("request body read failed: {err}"),
        )),
      },
    }
  }
}

enum ChunkPhase {
  NeedHeader,
  InData {
    rem: usize,
    chunk_hasher: Sha256Hasher,
    chunk_sig: Option<String>,
  },
  Done,
}

struct AwsChunkedState {
  kind: StreamingKind,
  k_signing: [u8; 32],
  amz_date: String,
  scope: String,
  prev_sig: String,
  trailer_hashers: Vec<(String, S3ChecksumAlg, StreamChecksumHasher)>,
  buf: Vec<u8>,
  off: usize,
  eof: bool,
  phase: ChunkPhase,
}

impl AwsChunkedState {
  fn new(cfg: AwsChunkedCfg) -> S3Result<Self> {
    let mut trailer_hashers: Vec<(String, S3ChecksumAlg, StreamChecksumHasher)> = Vec::new();
    if matches!(
      cfg.kind,
      StreamingKind::SignedTrailer | StreamingKind::UnsignedTrailer
    ) {
      let Some(raw_decl) = cfg
        .trailer_hdr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
      else {
        return Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          "missing x-amz-trailer header for streaming trailer upload",
        ));
      };
      for item in raw_decl.split(',') {
        let lower = item.trim().to_ascii_lowercase();
        let Some(alg) = trailer_alg_by_header(&lower) else {
          return Err(S3Error::new(
            S3ErrCode::InvalidArgument,
            "unsupported or duplicate x-amz-trailer checksum header",
          ));
        };
        if trailer_hashers.iter().any(|(name, ..)| name == &lower) {
          return Err(S3Error::new(
            S3ErrCode::InvalidArgument,
            "unsupported or duplicate x-amz-trailer checksum header",
          ));
        }
        trailer_hashers.push((lower, alg, StreamChecksumHasher::new(alg)));
      }
    }
    Ok(Self {
      kind: cfg.kind,
      k_signing: cfg.k_signing,
      amz_date: cfg.amz_date,
      scope: cfg.scope,
      prev_sig: cfg.seed_sig.to_ascii_lowercase(),
      trailer_hashers,
      buf: Vec::new(),
      off: 0,
      eof: false,
      phase: ChunkPhase::NeedHeader,
    })
  }

  fn avail(&self) -> usize {
    self.buf.len().saturating_sub(self.off)
  }

  fn compact_if_needed(&mut self) {
    if self.off >= self.buf.len() {
      self.buf.clear();
      self.off = 0;
    } else if self.off >= 4096 && self.off * 2 >= self.buf.len() {
      self.buf.drain(..self.off);
      self.off = 0;
    }
  }

  async fn fill(&mut self, src: &mut PayloadSource) -> S3Result<bool> {
    if self.eof {
      return Ok(false);
    }
    match src.pull_chunk().await? {
      Some(chunk) => {
        self.compact_if_needed();
        self.buf.extend_from_slice(&chunk);
        Ok(true)
      }
      None => {
        self.eof = true;
        Ok(false)
      }
    }
  }

  fn verify_chunk_sig(&mut self, digest_hex: &str, provided: Option<&str>) -> S3Result<()> {
    if !matches!(
      self.kind,
      StreamingKind::Signed | StreamingKind::SignedTrailer
    ) {
      return Ok(());
    }
    let Some(provided_sig) = provided else {
      return Err(S3Error::new(
        S3ErrCode::SignatureDoesNotMatch,
        "missing aws-chunked chunk-signature",
      ));
    };
    let sts = format!(
      "AWS4-HMAC-SHA256-PAYLOAD\n{}\n{}\n{}\n{EMPTY_SHA256_HEX}\n{digest_hex}",
      self.amz_date, self.scope, self.prev_sig
    );
    let expected = hex_lower(&hmac_sha256(&self.k_signing, sts.as_bytes()));
    if !ct_eq(
      expected.as_bytes(),
      provided_sig.to_ascii_lowercase().as_bytes(),
    ) {
      return Err(S3Error::new(
        S3ErrCode::SignatureDoesNotMatch,
        "aws-chunked chunk signature mismatch",
      ));
    }
    self.prev_sig = expected;
    Ok(())
  }

  fn verify_trailers(self) -> S3Result<()> {
    let mut cur = &self.buf[self.off..];
    if self.kind == StreamingKind::Signed {
      if cur != b"\r\n" {
        return Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          "trailing bytes after final aws-chunked terminator",
        ));
      }
      return Ok(());
    }

    let mut parsed: Vec<(String, String)> = Vec::new();
    let mut trailer_sig: Option<String> = None;
    let mut saw_end = false;
    while let Some(crlf) = cur.windows(2).position(|w| w == b"\r\n") {
      let line_bytes = &cur[..crlf];
      cur = &cur[crlf + 2..];
      if line_bytes.is_empty() {
        saw_end = true;
        break;
      }
      let line = from_utf8(line_bytes)
        .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "non-UTF-8 aws-chunked trailer"))?;
      let Some((raw_k, raw_v)) = line.split_once(':') else {
        return Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          "malformed aws-chunked trailer header line",
        ));
      };
      let name = raw_k.trim().to_ascii_lowercase();
      let val = raw_v.trim().to_owned();
      if name == "x-amz-trailer-signature" {
        if self.kind != StreamingKind::SignedTrailer || trailer_sig.is_some() {
          return Err(S3Error::new(
            S3ErrCode::InvalidArgument,
            "unexpected or duplicate x-amz-trailer-signature",
          ));
        }
        trailer_sig = Some(val);
      } else if self.trailer_hashers.iter().any(|(decl, ..)| decl == &name)
        && !parsed.iter().any(|(k, _)| k == &name)
      {
        parsed.push((name, val));
      } else {
        return Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          "undeclared or duplicate aws-chunked trailer header",
        ));
      }
    }
    if !saw_end || !cur.is_empty() {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "malformed or trailing bytes after aws-chunked trailers",
      ));
    }
    if parsed.len() != self.trailer_hashers.len() {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "missing declared checksum in aws-chunked trailers",
      ));
    }

    for (name, alg, hasher) in self.trailer_hashers {
      let val = parsed
        .iter()
        .find(|(k, _)| k == &name)
        .map(|(_, v)| v.as_str())
        .unwrap_or_default();
      let provided_raw = base64_decode(val)
        .filter(|b| b.len() == alg.digest_len())
        .ok_or_else(|| S3Error::new(S3ErrCode::InvalidArgument, "invalid base64 trailer digest"))?;
      let expected_raw = hasher.finalize_raw();
      if !ct_eq(&expected_raw, &provided_raw) {
        return Err(S3Error::new(
          S3ErrCode::BadDigest,
          "aws-chunked trailer checksum mismatch",
        ));
      }
    }

    if self.kind == StreamingKind::SignedTrailer {
      let Some(sig) = trailer_sig else {
        return Err(S3Error::new(
          S3ErrCode::SignatureDoesNotMatch,
          "missing x-amz-trailer-signature",
        ));
      };
      parsed.sort_by(|a, b| a.0.cmp(&b.0));
      let mut canon = String::new();
      for (k, v) in &parsed {
        let _ = writeln!(canon, "{k}:{v}");
      }
      let trailer_hash = sha256_hex(canon.as_bytes());
      let sts = format!(
        "AWS4-HMAC-SHA256-TRAILER\n{}\n{}\n{}\n{trailer_hash}",
        self.amz_date, self.scope, self.prev_sig
      );
      let expected = hex_lower(&hmac_sha256(&self.k_signing, sts.as_bytes()));
      if !ct_eq(expected.as_bytes(), sig.to_ascii_lowercase().as_bytes()) {
        return Err(S3Error::new(
          S3ErrCode::SignatureDoesNotMatch,
          "aws-chunked trailer signature mismatch",
        ));
      }
    }
    Ok(())
  }
}

/// Streaming request payload decoder verifying SHA-256 or `aws-chunked` signatures on the fly.
pub(crate) struct ReqPayloadStream {
  src: PayloadSource,
  declared_len: Option<u64>,
  expected_sha256: Option<[u8; 32]>,
  plain_sha256: Option<Sha256Hasher>,
  chunked: Option<AwsChunkedState>,
  done: bool,
}

impl ReqPayloadStream {
  pub(crate) fn from_slice(data: Vec<u8>) -> Self {
    let len = data.len() as u64;
    Self {
      src: PayloadSource::Buf { data, off: 0 },
      declared_len: Some(len),
      expected_sha256: None,
      plain_sha256: None,
      chunked: None,
      done: false,
    }
  }

  pub(crate) fn from_ctx<G>(
    ctx: &Ctx<G>,
    expected_sha256: Option<[u8; 32]>,
    chunked_cfg: Option<AwsChunkedCfg>,
  ) -> S3Result<Self> {
    let declared_len = if chunked_cfg.is_some() {
      match ctx.header("x-amz-decoded-content-length") {
        Some(raw) => Some(raw.trim().parse::<u64>().map_err(|_| {
          S3Error::new(
            S3ErrCode::InvalidArgument,
            "invalid x-amz-decoded-content-length header",
          )
        })?),
        None => None,
      }
    } else {
      ctx.body_len_hint()
    };

    let src = match ctx.take_stream_body() {
      Some(body) => PayloadSource::Stream(body),
      None => PayloadSource::Buf {
        data: ctx.body().to_vec(),
        off: 0,
      },
    };
    let chunked = chunked_cfg.map(AwsChunkedState::new).transpose()?;
    let plain_sha256 = expected_sha256.map(|_| Sha256Hasher::new());
    Ok(Self {
      src,
      declared_len,
      expected_sha256,
      plain_sha256,
      chunked,
      done: false,
    })
  }

  pub(crate) fn with_prebuffered(data: Vec<u8>) -> Self {
    Self::from_slice(data)
  }

  pub(crate) const fn declared_plain_len(&self) -> Option<u64> {
    self.declared_len
  }

  /// Pulls the next plaintext slice (`<= 64 KiB`), verifying signatures/trailers incrementally.
  pub(crate) async fn next_plain_chunk(&mut self) -> S3Result<Option<Vec<u8>>> {
    if self.done {
      return Ok(None);
    }
    if self.chunked.is_none() {
      return match self.src.pull_chunk().await? {
        Some(chunk) => {
          if let Some(h) = &mut self.plain_sha256 {
            h.update(&chunk);
          }
          Ok(Some(chunk))
        }
        None => {
          self.done = true;
          if let (Some(h), Some(expected)) = (self.plain_sha256.take(), self.expected_sha256)
            && !ct_eq(&h.finalize(), &expected)
          {
            return Err(S3Error::new(
              S3ErrCode::ContentSha256Mismatch,
              "x-amz-content-sha256 does not match body digest",
            ));
          }
          Ok(None)
        }
      };
    }

    let mut st = self.chunked.take().ok_or_else(|| {
      S3Error::new(
        S3ErrCode::InternalError,
        "missing aws-chunked state machine",
      )
    })?;
    let res = self.step_aws_chunked(&mut st).await;
    match res {
      Ok(Some(slice)) => {
        self.chunked = Some(st);
        Ok(Some(slice))
      }
      Ok(None) => {
        self.done = true;
        st.verify_trailers()?;
        Ok(None)
      }
      Err(err) => {
        self.done = true;
        Err(err)
      }
    }
  }

  async fn step_aws_chunked(&mut self, st: &mut AwsChunkedState) -> S3Result<Option<Vec<u8>>> {
    loop {
      match replace(&mut st.phase, ChunkPhase::Done) {
        ChunkPhase::Done => return Ok(None),
        ChunkPhase::NeedHeader => loop {
          if let Some(crlf) = st.buf[st.off..].windows(2).position(|w| w == b"\r\n") {
            let line = from_utf8(&st.buf[st.off..st.off + crlf]).map_err(|_| {
              S3Error::new(S3ErrCode::InvalidArgument, "non-UTF-8 aws-chunked header")
            })?;
            let (len_hex, chunk_sig) = match line.split_once(';') {
              Some((len_s, ext)) => {
                let sig = ext
                  .split(';')
                  .find_map(|p| p.trim().strip_prefix("chunk-signature="))
                  .map(str::trim);
                (len_s.trim(), sig)
              }
              None => (line.trim(), None),
            };
            let chunk_len = usize::from_str_radix(len_hex, 16).map_err(|_| {
              S3Error::new(S3ErrCode::InvalidArgument, "invalid aws-chunked chunk size")
            })?;
            let chunk_sig_owned = chunk_sig.map(str::to_owned);
            st.off += crlf + 2;
            st.compact_if_needed();

            if chunk_len == 0 {
              st.verify_chunk_sig(EMPTY_SHA256_HEX, chunk_sig_owned.as_deref())?;
              while st.avail() <= TRAILER_MAX_BYTES && st.fill(&mut self.src).await? {}
              if st.avail() > TRAILER_MAX_BYTES {
                return Err(S3Error::new(
                  S3ErrCode::InvalidArgument,
                  "aws-chunked trailers exceed maximum size",
                ));
              }
              st.phase = ChunkPhase::Done;
              return Ok(None);
            }

            if chunk_len.checked_add(2).is_none() {
              return Err(S3Error::new(
                S3ErrCode::InvalidArgument,
                "aws-chunked chunk size overflow",
              ));
            }
            if matches!(
              st.kind,
              StreamingKind::Signed | StreamingKind::SignedTrailer
            ) && chunk_sig_owned.is_none()
            {
              return Err(S3Error::new(
                S3ErrCode::SignatureDoesNotMatch,
                "missing aws-chunked chunk-signature",
              ));
            }
            st.phase = ChunkPhase::InData {
              rem: chunk_len,
              chunk_hasher: Sha256Hasher::new(),
              chunk_sig: chunk_sig_owned,
            };
            break;
          }
          if st.avail() > CHUNK_HDR_MAX_BYTES {
            return Err(S3Error::new(
              S3ErrCode::InvalidArgument,
              "oversized aws-chunked header line",
            ));
          }
          if !st.fill(&mut self.src).await? {
            return Err(S3Error::new(
              S3ErrCode::InvalidArgument,
              if st.avail() == 0 {
                "missing zero-length terminating aws-chunked chunk"
              } else {
                "malformed aws-chunked header line"
              },
            ));
          }
        },
        ChunkPhase::InData {
          mut rem,
          mut chunk_hasher,
          chunk_sig,
        } => {
          while st.avail() == 0 {
            if !st.fill(&mut self.src).await? {
              return Err(S3Error::new(
                S3ErrCode::InvalidArgument,
                "truncated aws-chunked chunk payload",
              ));
            }
          }
          let take = rem.min(st.avail()).min(STREAM_SLICE_MAX);
          let slice = st.buf[st.off..st.off + take].to_vec();
          st.off += take;
          st.compact_if_needed();
          chunk_hasher.update(&slice);
          for (_, _, h) in &mut st.trailer_hashers {
            h.update(&slice);
          }
          rem -= take;
          if rem == 0 {
            while st.avail() < 2 {
              if !st.fill(&mut self.src).await? {
                return Err(S3Error::new(
                  S3ErrCode::InvalidArgument,
                  "truncated aws-chunked chunk payload",
                ));
              }
            }
            if &st.buf[st.off..st.off + 2] != b"\r\n" {
              return Err(S3Error::new(
                S3ErrCode::InvalidArgument,
                "missing CRLF after aws-chunked chunk",
              ));
            }
            st.off += 2;
            st.compact_if_needed();
            let digest_hex = chunk_hasher.finalize_hex();
            st.verify_chunk_sig(&digest_hex, chunk_sig.as_deref())?;
            st.phase = ChunkPhase::NeedHeader;
          } else {
            st.phase = ChunkPhase::InData {
              rem,
              chunk_hasher,
              chunk_sig,
            };
          }
          return Ok(Some(slice));
        }
      }
    }
  }

  /// Collects small control/XML/JSON bodies up to `max_len` into a contiguous buffer.
  pub(crate) async fn collect_bounded(mut self, max_len: usize) -> S3Result<Vec<u8>> {
    let cap = self
      .declared_len
      .and_then(|n| usize::try_from(n).ok())
      .map_or(0, |n| n.min(max_len));
    let mut out = Vec::with_capacity(cap);
    while let Some(chunk) = self.next_plain_chunk().await? {
      if chunk.len() > max_len.saturating_sub(out.len()) {
        return Err(S3Error::new(
          S3ErrCode::InvalidRequest,
          "request control payload exceeds maximum allowed size",
        ));
      }
      out.extend_from_slice(&chunk);
    }
    Ok(out)
  }
}
