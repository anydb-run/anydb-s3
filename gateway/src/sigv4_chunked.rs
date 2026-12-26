//! Streaming AWS SigV4 payload verification and `aws-chunked` incremental decoder.

use anydb_base::crypto::ct_eq;
use aws_sigv4::{ChunkedConfig, ChunkedDecoder};
use hio::{
  buf::LocalBuf,
  srv::{Ctx, ReqBody},
};
use mime_stream::{FormEvent, MultipartFormParser};

use crate::{
  error::{S3ErrCode, S3Error, S3Result},
  sha256_stream::Sha256Hasher,
  sigv4::map_sigv4_err,
};

const STREAM_SLICE_MAX: usize = 64 * 1024;

pub(crate) use aws_sigv4::StreamingKind;

pub(crate) struct AwsChunkedCfg {
  pub kind: StreamingKind,
  pub trailer_hdr: Option<String>,
  pub k_signing: [u8; 32],
  pub amz_date: String,
  pub scope: String,
  pub seed_sig: [u8; 32],
}

impl AwsChunkedCfg {
  fn into_config(self) -> S3Result<ChunkedConfig> {
    match self.kind {
      StreamingKind::Signed => Ok(ChunkedConfig::signed(
        self.k_signing,
        self.amz_date,
        self.scope,
        self.seed_sig,
      )),
      StreamingKind::SignedTrailer => {
        let hdr = self.trailer_hdr.ok_or_else(|| {
          S3Error::new(
            S3ErrCode::InvalidArgument,
            "missing x-amz-trailer header for streaming trailer upload",
          )
        })?;
        Ok(ChunkedConfig::signed_trailer(
          hdr,
          self.k_signing,
          self.amz_date,
          self.scope,
          self.seed_sig,
        ))
      }
      StreamingKind::UnsignedTrailer => {
        let hdr = self.trailer_hdr.ok_or_else(|| {
          S3Error::new(
            S3ErrCode::InvalidArgument,
            "missing x-amz-trailer header for streaming trailer upload",
          )
        })?;
        Ok(ChunkedConfig::unsigned_trailer(hdr))
      }
    }
  }
}

pub(crate) enum PayloadChunk {
  Local(LocalBuf),
  Owned(Vec<u8>),
}

impl PayloadChunk {
  #[inline]
  pub(crate) fn as_slice(&self) -> &[u8] {
    match self {
      Self::Local(buf) => buf.as_slice(),
      Self::Owned(buf) => buf.as_slice(),
    }
  }

  #[inline]
  pub(crate) fn len(&self) -> usize {
    self.as_slice().len()
  }

  #[inline]
  pub(crate) fn is_empty(&self) -> bool {
    self.len() == 0
  }

  #[inline]
  pub(crate) fn into_vec(self) -> Vec<u8> {
    match self {
      Self::Local(buf) => buf.as_slice().to_vec(),
      Self::Owned(buf) => buf,
    }
  }
}

pub(crate) enum RawBodySrc {
  Buf(LocalBuf),
  Stream(ReqBody),
}

impl RawBodySrc {
  pub(crate) fn from_ctx<G>(ctx: &Ctx<G>) -> Self {
    match ctx.take_stream_body() {
      Some(body) => Self::Stream(body),
      None => Self::Buf(LocalBuf::copy_from_slice(ctx.body())),
    }
  }

  pub(crate) async fn pull_local(&mut self) -> S3Result<Option<LocalBuf>> {
    match self {
      Self::Buf(buf) => {
        if buf.is_empty() {
          return Ok(None);
        }
        let take = buf.len().min(STREAM_SLICE_MAX);
        Ok(Some(buf.split_to(take)))
      }
      Self::Stream(body) => match body.next_chunk().await {
        Ok(Some(buf)) => Ok(Some(buf)),
        Ok(None) => Ok(None),
        Err(err) => Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          format!("request body read failed: {err}"),
        )),
      },
    }
  }

  pub(crate) async fn pull_chunk(&mut self) -> S3Result<Option<Vec<u8>>> {
    Ok(self.pull_local().await?.map(|buf| buf.as_slice().to_vec()))
  }
}

pub(crate) struct MultipartFileReader {
  pub(crate) parser: MultipartFormParser,
  pub(crate) raw: RawBodySrc,
  pub(crate) cur_buf: Vec<u8>,
  pub(crate) pos: usize,
  pub(crate) file_bytes: u64,
  pub(crate) len_range: Option<(u64, u64)>,
  pub(crate) seen_file_end: bool,
  pub(crate) eof_reached: bool,
}

impl MultipartFileReader {
  async fn pull_chunk(&mut self) -> S3Result<Option<Vec<u8>>> {
    if self.eof_reached {
      return Ok(None);
    }
    loop {
      if self.pos < self.cur_buf.len() {
        let ev = self
          .parser
          .next_event(&self.cur_buf, &mut self.pos)
          .map_err(|err| S3Error::new(S3ErrCode::InvalidArgument, err.to_string()))?;
        match ev {
          FormEvent::FileData(slice) => {
            if self.seen_file_end {
              return Err(S3Error::new(
                S3ErrCode::InvalidArgument,
                "unexpected file data after closing boundary",
              ));
            }
            if slice.is_empty() {
              continue;
            }
            let new_total = self
              .file_bytes
              .checked_add(slice.len() as u64)
              .ok_or_else(|| {
                S3Error::new(
                  S3ErrCode::EntityTooLarge,
                  "Your proposed upload exceeds the maximum allowed size",
                )
              })?;
            if let Some((_, max_len)) = self.len_range
              && new_total > max_len
            {
              return Err(S3Error::new(
                S3ErrCode::EntityTooLarge,
                "Your proposed upload exceeds the maximum allowed size",
              ));
            }
            self.file_bytes = new_total;
            return Ok(Some(slice.to_vec()));
          }
          FormEvent::FileEnd => {
            self.seen_file_end = true;
            if let Some((min_len, _)) = self.len_range
              && self.file_bytes < min_len
            {
              return Err(S3Error::new(
                S3ErrCode::EntityTooSmall,
                "Your proposed upload is smaller than the minimum allowed size",
              ));
            }
          }
          FormEvent::TextField { .. } | FormEvent::FileStart(_) => {
            return Err(S3Error::new(
              S3ErrCode::InvalidArgument,
              "form fields after file part are not allowed",
            ));
          }
          FormEvent::Finished => {
            self.eof_reached = true;
            if !self.seen_file_end {
              return Err(S3Error::new(
                S3ErrCode::InvalidArgument,
                "unclosed multipart file part",
              ));
            }
            if let Some((min_len, _)) = self.len_range
              && self.file_bytes < min_len
            {
              return Err(S3Error::new(
                S3ErrCode::EntityTooSmall,
                "Your proposed upload is smaller than the minimum allowed size",
              ));
            }
            return Ok(None);
          }
          FormEvent::NeedMore => {}
        }
      }

      match self.raw.pull_chunk().await? {
        Some(next) => {
          self.cur_buf = next;
          self.pos = 0;
        }
        None => {
          self.eof_reached = true;
          loop {
            let ev = self
              .parser
              .finish_events()
              .map_err(|err| S3Error::new(S3ErrCode::InvalidArgument, err.to_string()))?;
            match ev {
              FormEvent::FileEnd => {
                self.seen_file_end = true;
                if let Some((min_len, _)) = self.len_range
                  && self.file_bytes < min_len
                {
                  return Err(S3Error::new(
                    S3ErrCode::EntityTooSmall,
                    "Your proposed upload is smaller than the minimum allowed size",
                  ));
                }
              }
              FormEvent::Finished => {
                if !self.seen_file_end {
                  return Err(S3Error::new(
                    S3ErrCode::InvalidArgument,
                    "unclosed multipart file part",
                  ));
                }
                if let Some((min_len, _)) = self.len_range
                  && self.file_bytes < min_len
                {
                  return Err(S3Error::new(
                    S3ErrCode::EntityTooSmall,
                    "Your proposed upload is smaller than the minimum allowed size",
                  ));
                }
                return Ok(None);
              }
              _ => {
                return Err(S3Error::new(
                  S3ErrCode::InvalidArgument,
                  "unexpected multipart trailing event after file part",
                ));
              }
            }
          }
        }
      }
    }
  }
}

enum PayloadSource {
  Raw(RawBodySrc),
  MultipartFile(Box<MultipartFileReader>),
}

impl PayloadSource {
  async fn pull_chunk(&mut self) -> S3Result<Option<PayloadChunk>> {
    match self {
      Self::Raw(raw) => Ok(raw.pull_local().await?.map(PayloadChunk::Local)),
      Self::MultipartFile(mp) => Ok(mp.pull_chunk().await?.map(PayloadChunk::Owned)),
    }
  }
}

/// Streaming request payload decoder verifying SHA-256 or `aws-chunked` signatures on the fly.
pub(crate) struct ReqPayloadStream {
  src: PayloadSource,
  declared_len: Option<u64>,
  expected_sha256: Option<[u8; 32]>,
  plain_sha256: Option<Sha256Hasher>,
  decoder: Option<ChunkedDecoder>,
  done: bool,
}

impl ReqPayloadStream {
  pub(crate) fn from_slice(data: Vec<u8>) -> Self {
    let len = data.len() as u64;
    Self {
      src: PayloadSource::Raw(RawBodySrc::Buf(LocalBuf::from_vec(data))),
      declared_len: Some(len),
      expected_sha256: None,
      plain_sha256: None,
      decoder: None,
      done: false,
    }
  }

  pub(crate) fn from_multipart_file(reader: MultipartFileReader) -> Self {
    Self {
      src: PayloadSource::MultipartFile(Box::new(reader)),
      declared_len: None,
      expected_sha256: None,
      plain_sha256: None,
      decoder: None,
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

    let src = PayloadSource::Raw(RawBodySrc::from_ctx(ctx));
    let decoder = match chunked_cfg {
      Some(cfg) => Some(ChunkedDecoder::new(cfg.into_config()?).map_err(map_sigv4_err)?),
      None => None,
    };
    let plain_sha256 = expected_sha256.map(|_| Sha256Hasher::new());
    Ok(Self {
      src,
      declared_len,
      expected_sha256,
      plain_sha256,
      decoder,
      done: false,
    })
  }

  pub(crate) fn with_prebuffered(data: Vec<u8>) -> Self {
    Self::from_slice(data)
  }

  pub(crate) const fn declared_plain_len(&self) -> Option<u64> {
    self.declared_len
  }

  /// Pulls the next plaintext slice, verifying signatures and trailers incrementally.
  pub(crate) async fn next_plain_chunk(&mut self) -> S3Result<Option<PayloadChunk>> {
    if self.done {
      return Ok(None);
    }
    if self.decoder.is_none() {
      return match self.src.pull_chunk().await? {
        Some(chunk) => {
          if let Some(h) = &mut self.plain_sha256 {
            h.update(chunk.as_slice());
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

    let mut dec = self.decoder.take().ok_or_else(|| {
      S3Error::new(
        S3ErrCode::InternalError,
        "missing aws-chunked decoder state",
      )
    })?;

    loop {
      match self.src.pull_chunk().await {
        Ok(Some(wire)) => match dec.push(wire.as_slice()) {
          Ok(step) => {
            if step.done {
              self.done = true;
              dec.finish().map_err(map_sigv4_err)?;
              if step.plain.is_empty() {
                return Ok(None);
              }
              return Ok(Some(PayloadChunk::Owned(step.plain)));
            }
            if !step.plain.is_empty() {
              self.decoder = Some(dec);
              return Ok(Some(PayloadChunk::Owned(step.plain)));
            }
          }
          Err(err) => {
            self.done = true;
            return Err(map_sigv4_err(err));
          }
        },
        Ok(None) => {
          self.done = true;
          dec.finish().map_err(map_sigv4_err)?;
          return Ok(None);
        }
        Err(err) => {
          self.done = true;
          return Err(err);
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
      out.extend_from_slice(chunk.as_slice());
    }
    Ok(out)
  }
}
