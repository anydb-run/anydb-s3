//! AWS SigV4 `aws-chunked` streaming payload decoding and checksum/signature trailer verification.

use core::{fmt::Write as _, str::from_utf8};

use anydb_base::crypto::{ct_eq, hmac_sha256};

use crate::{
  checksum::{S3ChecksumAlg, base64_decode},
  error::{S3ErrCode, S3Error, S3Result},
  sigv4::{EMPTY_SHA256_HEX, hex_lower, sha256_hex},
};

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

struct ChunkTrailerCtx<'a> {
  kind: StreamingKind,
  trailer_hdr: Option<&'a str>,
  k_signing: &'a [u8; 32],
  amz_date: &'a str,
  scope: &'a str,
  prev_sig: &'a str,
}

fn verify_chunked_trailers(
  mut cur: &[u8],
  payload: &[u8],
  ctx: &ChunkTrailerCtx<'_>,
) -> S3Result<()> {
  let Some(raw_decl) = ctx.trailer_hdr.map(str::trim).filter(|s| !s.is_empty()) else {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "missing x-amz-trailer header for streaming trailer upload",
    ));
  };
  let mut declared = Vec::new();
  for item in raw_decl.split(',') {
    let lower = item.trim().to_ascii_lowercase();
    if trailer_alg_by_header(&lower).is_none() || declared.contains(&lower) {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "unsupported or duplicate x-amz-trailer checksum header",
      ));
    }
    declared.push(lower);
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
      if ctx.kind != StreamingKind::SignedTrailer || trailer_sig.is_some() {
        return Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          "unexpected or duplicate x-amz-trailer-signature",
        ));
      }
      trailer_sig = Some(val);
    } else if declared.contains(&name) && !parsed.iter().any(|(k, _)| k == &name) {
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
  if parsed.len() != declared.len() {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "missing declared checksum in aws-chunked trailers",
    ));
  }

  for (name, val) in &parsed {
    let alg = trailer_alg_by_header(name)
      .ok_or_else(|| S3Error::new(S3ErrCode::InvalidArgument, "unknown checksum trailer"))?;
    let provided_raw = base64_decode(val)
      .filter(|b| b.len() == alg.digest_len())
      .ok_or_else(|| S3Error::new(S3ErrCode::InvalidArgument, "invalid base64 trailer digest"))?;
    let expected_raw = base64_decode(&alg.compute_b64(payload)).unwrap_or_default();
    if !ct_eq(&expected_raw, &provided_raw) {
      return Err(S3Error::new(
        S3ErrCode::BadDigest,
        "aws-chunked trailer checksum mismatch",
      ));
    }
  }

  if ctx.kind == StreamingKind::SignedTrailer {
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
      ctx.amz_date, ctx.scope, ctx.prev_sig
    );
    let expected = hex_lower(&hmac_sha256(ctx.k_signing, sts.as_bytes()));
    if !ct_eq(expected.as_bytes(), sig.to_ascii_lowercase().as_bytes()) {
      return Err(S3Error::new(
        S3ErrCode::SignatureDoesNotMatch,
        "aws-chunked trailer signature mismatch",
      ));
    }
  }
  Ok(())
}

pub(crate) fn decode_aws_chunked(
  raw: &[u8],
  kind: StreamingKind,
  trailer_hdr: Option<&str>,
  k_signing: &[u8; 32],
  amz_date: &str,
  scope: &str,
  seed_sig: &str,
) -> S3Result<Vec<u8>> {
  let mut out = Vec::new();
  let mut rest = raw;
  let mut prev_sig = seed_sig.to_ascii_lowercase();
  let mut saw_final_zero = false;

  while !rest.is_empty() {
    let Some(crlf) = rest.windows(2).position(|w| w == b"\r\n") else {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "malformed aws-chunked header line",
      ));
    };
    let line = from_utf8(&rest[..crlf])
      .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "non-UTF-8 aws-chunked header"))?;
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
    let chunk_len = usize::from_str_radix(len_hex, 16)
      .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "invalid aws-chunked chunk size"))?;
    rest = &rest[crlf + 2..];

    let chunk_data = if chunk_len == 0 {
      &[][..]
    } else {
      let need = chunk_len.checked_add(2).ok_or_else(|| {
        S3Error::new(
          S3ErrCode::InvalidArgument,
          "aws-chunked chunk size overflow",
        )
      })?;
      let Some(window) = rest.get(..need) else {
        return Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          "truncated aws-chunked chunk payload",
        ));
      };
      if &window[chunk_len..need] != b"\r\n" {
        return Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          "missing CRLF after aws-chunked chunk",
        ));
      }
      &window[..chunk_len]
    };

    if matches!(kind, StreamingKind::Signed | StreamingKind::SignedTrailer) {
      let Some(provided_sig) = chunk_sig else {
        return Err(S3Error::new(
          S3ErrCode::SignatureDoesNotMatch,
          "missing aws-chunked chunk-signature",
        ));
      };
      let chunk_hash = sha256_hex(chunk_data);
      let sts = format!(
        "AWS4-HMAC-SHA256-PAYLOAD\n{amz_date}\n{scope}\n{prev_sig}\n{EMPTY_SHA256_HEX}\n{chunk_hash}"
      );
      let expected = hex_lower(&hmac_sha256(k_signing, sts.as_bytes()));
      if !ct_eq(
        expected.as_bytes(),
        provided_sig.to_ascii_lowercase().as_bytes(),
      ) {
        return Err(S3Error::new(
          S3ErrCode::SignatureDoesNotMatch,
          "aws-chunked chunk signature mismatch",
        ));
      }
      prev_sig = expected;
    }
    if chunk_len == 0 {
      saw_final_zero = true;
      match kind {
        StreamingKind::Signed => {
          if rest != b"\r\n" {
            return Err(S3Error::new(
              S3ErrCode::InvalidArgument,
              "trailing bytes after final aws-chunked terminator",
            ));
          }
        }
        StreamingKind::SignedTrailer | StreamingKind::UnsignedTrailer => {
          verify_chunked_trailers(
            rest,
            &out,
            &ChunkTrailerCtx {
              kind,
              trailer_hdr,
              k_signing,
              amz_date,
              scope,
              prev_sig: &prev_sig,
            },
          )?;
        }
      }
      break;
    }
    out.extend_from_slice(chunk_data);
    rest = &rest[chunk_len + 2..];
  }
  if !saw_final_zero {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "missing zero-length terminating aws-chunked chunk",
    ));
  }
  Ok(out)
}
