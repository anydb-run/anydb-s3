//! Streaming SSE-C copy source reader and bounded-memory re-encryption writer.

use core::{cell::RefCell, mem};

use anydb_obj_s3::{ObjectCurrentRecord, Placement};
use anydb_spi_kv::{CdcSource, KvStore};
use anydb_spi_obj::{
  ChecksumAlg, CodecKind, DEFAULT_CHUNK_BYTE, ObjErr, ObjKey, ObjStore, ObjStreamStore, PutCond,
  RangeSpec, StreamPutInit,
};
use crc32c_simd::Crc32cHasher;

use crate::{
  checksum::{
    SSEC_CHUNK_BYTE, SSEC_CHUNK_HDR_LEN, SSEC_CHUNK_MAGIC, SSEC_SEALED_OVERHEAD, SseCustomerKey,
    decode_ssec_chunk_header, encode_ssec_chunk_header, open_sse_c, open_sse_c_chunk,
    open_sse_c_stored, seal_sse_c_chunk, ssec_object_aad, ssec_part_aad,
  },
  error::{S3ErrCode, S3Error, S3Result},
  meta::{ObjectExtraMeta, S3Store},
  sha256_stream::Sha256Hasher,
  ssec_mp::{SSEC_MP_MAGIC, SsecMpPartSpan, read_range_vec},
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
};

pub(crate) enum CopyPlainSource {
  Inline(Vec<u8>),
  PlainObj {
    obj_key: ObjKey,
    total_len: u64,
    off: u64,
  },
  SsecChunked {
    obj_key: ObjKey,
    ssec_key: [u8; 32],
    base_aad: Vec<u8>,
    chunk_plain_len: u32,
    plain_len: u64,
    next_idx: u64,
    total_chunks: u64,
  },
  SsecMultipart {
    obj_key: ObjKey,
    ssec_key: [u8; 32],
    bucket_id: u64,
    upload_id: String,
    spans: Vec<SsecMpPartSpan>,
    span_idx: usize,
    chunk_idx: u64,
  },
  SsecLegacyObj {
    obj_key: ObjKey,
    ssec_key: [u8; 32],
    base_aad: Vec<u8>,
    total_len: u64,
    done: bool,
  },
}

impl CopyPlainSource {
  pub(crate) async fn next_plain_chunk<O: ObjStore>(
    &mut self,
    obj: &O,
  ) -> S3Result<Option<Vec<u8>>> {
    match self {
      Self::Inline(buf) => {
        if buf.is_empty() {
          Ok(None)
        } else {
          Ok(Some(mem::take(buf)))
        }
      }
      Self::PlainObj {
        obj_key,
        total_len,
        off,
      } => {
        if *off >= *total_len {
          return Ok(None);
        }
        let step = (*total_len - *off).min(SSEC_CHUNK_BYTE as u64);
        let len = u32::try_from(step)
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "copy source chunk overflow"))?;
        let chunk = obj
          .range_read(obj_key, RangeSpec { off: *off, len })
          .await?;
        if chunk.len() != len as usize {
          return Err(S3Error::new(
            S3ErrCode::InternalError,
            "short read on plaintext copy source",
          ));
        }
        *off = off.saturating_add(len as u64);
        Ok(Some(chunk))
      }
      Self::SsecChunked {
        obj_key,
        ssec_key,
        base_aad,
        chunk_plain_len,
        plain_len,
        next_idx,
        total_chunks,
      } => {
        if *next_idx >= *total_chunks {
          return Ok(None);
        }
        let idx = *next_idx;
        *next_idx += 1;
        let c = u64::from(*chunk_plain_len);
        let stride = (SSEC_SEALED_OVERHEAD as u64).saturating_add(c);
        let chunk_off = (SSEC_CHUNK_HDR_LEN as u64).saturating_add(idx.saturating_mul(stride));
        let expect_plain = plain_len.saturating_sub(idx.saturating_mul(c)).min(c) as usize;
        let need = u32::try_from(SSEC_SEALED_OVERHEAD + expect_plain)
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "SSE-C chunk size overflow"))?;
        let sealed = obj
          .range_read(
            obj_key,
            RangeSpec {
              off: chunk_off,
              len: need,
            },
          )
          .await?;
        if sealed.len() != need as usize {
          return Err(S3Error::new(
            S3ErrCode::InternalError,
            "short read on SSE-C copy source chunk",
          ));
        }
        open_sse_c_chunk(ssec_key, base_aad, idx, &sealed).map(Some)
      }
      Self::SsecMultipart {
        obj_key,
        ssec_key,
        bucket_id,
        upload_id,
        spans,
        span_idx,
        chunk_idx,
      } => {
        while *span_idx < spans.len() {
          let span = spans[*span_idx];
          if span.plain_len == 0 {
            *span_idx += 1;
            *chunk_idx = 0;
            continue;
          }
          let part_aad = ssec_part_aad(*bucket_id, upload_id, span.part_num);
          if span.chunk_plain_len == 0 {
            let sealed = read_range_vec(
              obj,
              obj_key,
              span.data_off,
              span.stored_len,
              "short read on legacy SSE-C multipart part",
            )
            .await?;
            *span_idx += 1;
            *chunk_idx = 0;
            return open_sse_c(ssec_key, &part_aad, &sealed).map(Some);
          }
          let c = u64::from(span.chunk_plain_len);
          let total_chunks = span.plain_len.div_ceil(c);
          if *chunk_idx >= total_chunks {
            *span_idx += 1;
            *chunk_idx = 0;
            continue;
          }
          let idx = *chunk_idx;
          *chunk_idx += 1;
          let stride = (SSEC_SEALED_OVERHEAD as u64).saturating_add(c);
          let chunk_off = span
            .data_off
            .saturating_add(SSEC_CHUNK_HDR_LEN as u64)
            .saturating_add(idx.saturating_mul(stride));
          let expect_plain = span.plain_len.saturating_sub(idx.saturating_mul(c)).min(c) as usize;
          let need = u32::try_from(SSEC_SEALED_OVERHEAD + expect_plain).map_err(|_| {
            S3Error::new(
              S3ErrCode::InternalError,
              "SSE-C multipart chunk size overflow",
            )
          })?;
          let sealed = obj
            .range_read(
              obj_key,
              RangeSpec {
                off: chunk_off,
                len: need,
              },
            )
            .await?;
          if sealed.len() != need as usize {
            return Err(S3Error::new(
              S3ErrCode::InternalError,
              "short read on SSE-C multipart copy chunk",
            ));
          }
          return open_sse_c_chunk(ssec_key, &part_aad, idx, &sealed).map(Some);
        }
        Ok(None)
      }
      Self::SsecLegacyObj {
        obj_key,
        ssec_key,
        base_aad,
        total_len,
        done,
      } => {
        if *done {
          return Ok(None);
        }
        *done = true;
        let sealed = read_range_vec(
          obj,
          obj_key,
          0,
          *total_len,
          "short read on legacy SSE-C copy source",
        )
        .await?;
        open_sse_c(ssec_key, base_aad, &sealed).map(Some)
      }
    }
  }
}

fn etag_128_from_digest(digest: &[u8; 32]) -> (u64, u64) {
  let [
    b0,
    b1,
    b2,
    b3,
    b4,
    b5,
    b6,
    b7,
    b8,
    b9,
    b10,
    b11,
    b12,
    b13,
    b14,
    b15,
    ..,
  ] = *digest;
  (
    u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
    u64::from_be_bytes([b8, b9, b10, b11, b12, b13, b14, b15]),
  )
}

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Store<B, O, S, L>
{
  pub(crate) async fn prepare_reencrypt_source(
    &self,
    src_bucket_id: u64,
    src_key: &str,
    src_cur: &ObjectCurrentRecord,
    src_ex: Option<&ObjectExtraMeta>,
    src_ssec: Option<&SseCustomerKey>,
  ) -> S3Result<CopyPlainSource> {
    if src_cur.placement == Placement::Inline {
      let plain = if let Some(sk) = src_ssec {
        let mp_parts = src_ex.map_or(0, |e| e.multipart_parts);
        open_sse_c_stored(
          &sk.key,
          src_bucket_id,
          src_key,
          mp_parts,
          &src_cur.inline_data,
        )?
      } else {
        src_cur.inline_data.clone()
      };
      return Ok(CopyPlainSource::Inline(plain));
    }
    let extra = src_ex.ok_or_else(|| {
      S3Error::new(
        S3ErrCode::InternalError,
        "missing source ObjectExtraMeta for out-of-line copy",
      )
    })?;
    let obj_key = ObjKey::parse(&extra.obj_key)?;
    let Some(sk) = src_ssec else {
      return Ok(CopyPlainSource::PlainObj {
        obj_key,
        total_len: src_cur.size_byte,
        off: 0,
      });
    };
    let obj_meta = self.obj.head(&obj_key).await?;
    let peek_len = u32::try_from(obj_meta.size_byte.min(SSEC_CHUNK_HDR_LEN as u64))
      .map_err(|_| S3Error::new(S3ErrCode::InternalError, "SSE-C copy peek overflow"))?;
    let hdr = if peek_len > 0 {
      self.read_range_checked(&obj_key, 0, peek_len).await?
    } else {
      Vec::new()
    };
    let base_aad = ssec_object_aad(src_bucket_id, src_key);
    if hdr.starts_with(SSEC_CHUNK_MAGIC) {
      let (chunk_plain_len, plain_len) = decode_ssec_chunk_header(&hdr)?;
      let total_chunks = if plain_len == 0 {
        0
      } else {
        plain_len.div_ceil(u64::from(chunk_plain_len))
      };
      return Ok(CopyPlainSource::SsecChunked {
        obj_key,
        ssec_key: sk.key,
        base_aad,
        chunk_plain_len,
        plain_len,
        next_idx: 0,
        total_chunks,
      });
    }
    if extra.multipart_parts > 0 && hdr.starts_with(SSEC_MP_MAGIC) {
      let (upload_id, spans) = self
        .load_ssec_mp_manifest(&obj_key, obj_meta.size_byte)
        .await?;
      return Ok(CopyPlainSource::SsecMultipart {
        obj_key,
        ssec_key: sk.key,
        bucket_id: src_bucket_id,
        upload_id,
        spans,
        span_idx: 0,
        chunk_idx: 0,
      });
    }
    Ok(CopyPlainSource::SsecLegacyObj {
      obj_key,
      ssec_key: sk.key,
      base_aad,
      total_len: obj_meta.size_byte,
      done: false,
    })
  }

  pub(crate) async fn stream_reencrypt_to_obj(
    &self,
    source: CopyPlainSource,
    dst_obj_key: &ObjKey,
    dst_ssec: Option<&SseCustomerKey>,
    dst_bucket_id: u64,
    dst_key: &str,
    expected_plain_len: u64,
  ) -> S3Result<((u64, u64), u32, u64)> {
    let cond = PutCond::if_absent().with_codec(CodecKind::Lz4Fast);
    let init = StreamPutInit::new(dst_obj_key.clone(), cond).with_checksum_alg(ChecksumAlg::Crc32c);
    let dst_aad = ssec_object_aad(dst_bucket_id, dst_key);
    let src_cell = RefCell::new(Some(source));
    let src_err: RefCell<Option<S3Error>> = RefCell::new(None);
    let etag_hasher = RefCell::new(Sha256Hasher::new());
    let crc_hasher = RefCell::new(Crc32cHasher::new());
    let plain_stage = RefCell::new(Vec::<u8>::new());
    let plain_stage_off = RefCell::new(0usize);
    let out_pending = RefCell::new(Vec::<u8>::new());
    let out_pending_off = RefCell::new(0usize);
    let source_eof = RefCell::new(false);
    let hdr_sent = RefCell::new(false);
    let dst_chunk_idx = RefCell::new(0u64);
    let plain_total = RefCell::new(0u64);
    let stored_total = RefCell::new(0u64);

    let put_res = self
      .obj
      .put_stream(init, || async {
        loop {
          {
            let mut buf = out_pending.borrow_mut();
            let mut off = out_pending_off.borrow_mut();
            if *off < buf.len() {
              let out = if *off == 0 && buf.len() <= DEFAULT_CHUNK_BYTE {
                mem::take(&mut *buf)
              } else {
                let end = (*off + DEFAULT_CHUNK_BYTE).min(buf.len());
                let slice = buf[*off..end].to_vec();
                *off = end;
                if end == buf.len() {
                  *buf = Vec::new();
                  *off = 0;
                }
                slice
              };
              crc_hasher.borrow_mut().update(&out);
              *stored_total.borrow_mut() += out.len() as u64;
              return Ok(Some(out));
            }
          }
          if dst_ssec.is_some() && !*hdr_sent.borrow() {
            *hdr_sent.borrow_mut() = true;
            *out_pending.borrow_mut() =
              encode_ssec_chunk_header(SSEC_CHUNK_BYTE as u32, expected_plain_len).to_vec();
            *out_pending_off.borrow_mut() = 0;
            continue;
          }
          if dst_ssec.is_none() {
            if *source_eof.borrow() {
              return Ok(None);
            }
            loop {
              let mut src = src_cell
                .borrow_mut()
                .take()
                .ok_or_else(|| ObjErr::Backend("copy source stream re-entered".into()))?;
              let next_res = src.next_plain_chunk(&self.obj).await;
              *src_cell.borrow_mut() = Some(src);
              let next_opt = match next_res {
                Ok(opt) => opt,
                Err(err) => {
                  let msg = err.message().to_owned();
                  *src_err.borrow_mut() = Some(err);
                  return Err(ObjErr::Backend(msg.into()));
                }
              };
              match next_opt {
                Some(chunk) => {
                  if chunk.is_empty() {
                    continue;
                  }
                  etag_hasher.borrow_mut().update(&chunk);
                  *plain_total.borrow_mut() += chunk.len() as u64;
                  *out_pending.borrow_mut() = chunk;
                  *out_pending_off.borrow_mut() = 0;
                  break;
                }
                None => {
                  *source_eof.borrow_mut() = true;
                  return Ok(None);
                }
              }
            }
            continue;
          }
          while !*source_eof.borrow()
            && plain_stage
              .borrow()
              .len()
              .saturating_sub(*plain_stage_off.borrow())
              < SSEC_CHUNK_BYTE
          {
            let mut src = src_cell
              .borrow_mut()
              .take()
              .ok_or_else(|| ObjErr::Backend("copy source stream re-entered".into()))?;
            let next_res = src.next_plain_chunk(&self.obj).await;
            *src_cell.borrow_mut() = Some(src);
            let next_opt = match next_res {
              Ok(opt) => opt,
              Err(err) => {
                let msg = err.message().to_owned();
                *src_err.borrow_mut() = Some(err);
                return Err(ObjErr::Backend(msg.into()));
              }
            };
            match next_opt {
              Some(chunk) => {
                if !chunk.is_empty() {
                  etag_hasher.borrow_mut().update(&chunk);
                  *plain_total.borrow_mut() += chunk.len() as u64;
                  let off = *plain_stage_off.borrow();
                  let mut st = plain_stage.borrow_mut();
                  if off == st.len() {
                    *st = chunk;
                    *plain_stage_off.borrow_mut() = 0;
                  } else {
                    if off > 0 {
                      st.drain(..off);
                      *plain_stage_off.borrow_mut() = 0;
                    }
                    st.extend_from_slice(&chunk);
                  }
                }
              }
              None => {
                *source_eof.borrow_mut() = true;
              }
            }
          }
          let next_block = {
            let mut off = plain_stage_off.borrow_mut();
            let mut st = plain_stage.borrow_mut();
            if *off < st.len() {
              if *off == 0
                && (st.len() == SSEC_CHUNK_BYTE
                  || (st.len() < SSEC_CHUNK_BYTE && *source_eof.borrow()))
              {
                Some(mem::take(&mut *st))
              } else {
                let take = (st.len() - *off).min(SSEC_CHUNK_BYTE);
                let block = st[*off..*off + take].to_vec();
                *off += take;
                if *off == st.len() {
                  *st = Vec::new();
                  *off = 0;
                }
                Some(block)
              }
            } else {
              None
            }
          };
          let Some(block) = next_block else {
            return Ok(None);
          };
          if let Some(dk) = dst_ssec {
            let idx = *dst_chunk_idx.borrow();
            *dst_chunk_idx.borrow_mut() = idx + 1;
            let sealed = match seal_sse_c_chunk(&dk.key, &dst_aad, idx, &block) {
              Ok(buf) => buf,
              Err(err) => {
                let msg = err.message().to_owned();
                *src_err.borrow_mut() = Some(err);
                return Err(ObjErr::Backend(msg.into()));
              }
            };
            *out_pending.borrow_mut() = sealed;
            *out_pending_off.borrow_mut() = 0;
          }
        }
      })
      .await;

    let meta = match put_res {
      Ok(meta) => meta,
      Err(err) => {
        if let Some(saved) = src_err.into_inner() {
          return Err(saved);
        }
        return Err(err.into());
      }
    };

    let actual_plain = plain_total.into_inner();
    if actual_plain != expected_plain_len {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "copy source plaintext length mismatch during re-encryption",
      ));
    }
    let stored_len = stored_total.into_inner();
    if meta.size_byte != stored_len {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "copy streamed object size mismatch after write",
      ));
    }
    let crc = crc_hasher.into_inner().finalize();
    if meta.checksum.alg == ChecksumAlg::Crc32c && meta.checksum.value != crc {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "copy streamed object CRC32C mismatch after write",
      ));
    }
    let digest = etag_hasher.into_inner().finalize();
    Ok((etag_128_from_digest(&digest), crc, stored_len))
  }
}
