//! Streaming SSE-C copy source reader and bounded-memory re-encryption writer.

use core::{cell::RefCell, mem};

use anydb_obj_s3::{ObjectCurrentRecord, Placement};
use anydb_spi_kv::{CdcSource, KvStore};
use anydb_spi_obj::{
  ChecksumAlg, CodecKind, DEFAULT_CHUNK_BYTE, ObjErr, ObjKey, ObjResult, ObjStore, ObjStreamStore,
  PutCond, StreamPutInit,
};

use crate::{
  checksum::{SseCustomerKey, open_sse_c, open_sse_c_stored, ssec_object_aad, ssec_part_aad},
  error::{S3ErrCode, S3Error, S3Result},
  meta::{ObjectExtraMeta, S3Store, etag_128_from_digest},
  sha256_stream::Sha256Hasher,
  ssec_mp::{
    SsecChunkCoalescer, SsecChunkSpanReq, SsecMpPartSpan, SsecObjLayout, read_range_checked_with,
    read_range_vec, read_ssec_chunk_span,
  },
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
        let step = (*total_len - *off).min(DEFAULT_CHUNK_BYTE as u64);
        let len = u32::try_from(step)
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "copy source chunk overflow"))?;
        let chunk = read_range_checked_with(
          obj,
          obj_key,
          *off,
          len,
          "short read on plaintext copy source",
        )
        .await?;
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
        let p_start = idx.saturating_mul(c);
        let p_end = p_start.saturating_add(c).min(*plain_len).saturating_sub(1);
        let mut plain_chunk = Vec::new();
        read_ssec_chunk_span(
          obj,
          &SsecChunkSpanReq {
            obj_key,
            ssec_key,
            aad: base_aad,
            data_off: 0,
            chunk_plain_len: *chunk_plain_len,
            plain_len: *plain_len,
            p_start,
            p_end,
          },
          &mut plain_chunk,
        )
        .await?;
        Ok(Some(plain_chunk))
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
          let p_start = idx.saturating_mul(c);
          let p_end = p_start
            .saturating_add(c)
            .min(span.plain_len)
            .saturating_sub(1);
          let mut plain_chunk = Vec::new();
          read_ssec_chunk_span(
            obj,
            &SsecChunkSpanReq {
              obj_key,
              ssec_key,
              aad: &part_aad,
              data_off: span.data_off,
              chunk_plain_len: span.chunk_plain_len,
              plain_len: span.plain_len,
              p_start,
              p_end,
            },
            &mut plain_chunk,
          )
          .await?;
          return Ok(Some(plain_chunk));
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

async fn poll_copy_chunk<O: ObjStore>(
  obj: &O,
  src_cell: &RefCell<Option<CopyPlainSource>>,
  src_err: &RefCell<Option<S3Error>>,
) -> ObjResult<Option<Vec<u8>>> {
  let mut src = src_cell
    .borrow_mut()
    .take()
    .ok_or_else(|| ObjErr::Backend("copy source stream re-entered".into()))?;
  let next_res = src.next_plain_chunk(obj).await;
  *src_cell.borrow_mut() = Some(src);
  match next_res {
    Ok(opt) => Ok(opt),
    Err(err) => {
      let msg = err.message().to_owned();
      *src_err.borrow_mut() = Some(err);
      Err(ObjErr::Backend(msg.into()))
    }
  }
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
    let base_aad = ssec_object_aad(src_bucket_id, src_key);
    match self
      .probe_ssec_layout(&obj_key, extra.multipart_parts, src_cur.size_byte)
      .await?
    {
      SsecObjLayout::Chunked {
        chunk_plain_len,
        plain_len,
      } => {
        let total_chunks = if plain_len == 0 {
          0
        } else {
          plain_len.div_ceil(u64::from(chunk_plain_len))
        };
        Ok(CopyPlainSource::SsecChunked {
          obj_key,
          ssec_key: sk.key,
          base_aad,
          chunk_plain_len,
          plain_len,
          next_idx: 0,
          total_chunks,
        })
      }
      SsecObjLayout::Multipart { upload_id, spans } => Ok(CopyPlainSource::SsecMultipart {
        obj_key,
        ssec_key: sk.key,
        bucket_id: src_bucket_id,
        upload_id,
        spans,
        span_idx: 0,
        chunk_idx: 0,
      }),
      SsecObjLayout::Legacy { total_blob_len } => Ok(CopyPlainSource::SsecLegacyObj {
        obj_key,
        ssec_key: sk.key,
        base_aad,
        total_len: total_blob_len,
        done: false,
      }),
    }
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
    let dst_ssec_cfg = dst_ssec.map(|dk| (dk.key, ssec_object_aad(dst_bucket_id, dst_key)));
    let coalescer = RefCell::new(SsecChunkCoalescer::new(dst_ssec_cfg, expected_plain_len));
    let pending_src = RefCell::new((Vec::<u8>::new(), 0usize));
    let src_cell = RefCell::new(Some(source));
    let src_err: RefCell<Option<S3Error>> = RefCell::new(None);
    let etag_hasher = RefCell::new(Sha256Hasher::new());

    let put_res = self
      .obj
      .put_stream(init, || async {
        loop {
          if let Some(out) = coalescer.borrow_mut().pop_ready_chunk() {
            return Ok(Some(out));
          }
          if coalescer.borrow().is_eof() {
            return Ok(None);
          }
          let step_res = {
            let mut pending = pending_src.borrow_mut();
            if pending.1 < pending.0.len() {
              let res = coalescer
                .borrow_mut()
                .push_plain_step(&pending.0[pending.1..]);
              if let Ok(n) = res {
                pending.1 += n;
                if pending.1 >= pending.0.len() {
                  pending.0 = Vec::new();
                  pending.1 = 0;
                }
              }
              Some(res.map(|_| ()))
            } else {
              None
            }
          };
          let step_res = match step_res {
            Some(res) => res,
            None => match poll_copy_chunk(&self.obj, &src_cell, &src_err).await? {
              Some(chunk) => {
                if !chunk.is_empty() {
                  etag_hasher.borrow_mut().update(&chunk);
                }
                let res = coalescer.borrow_mut().push_plain_step(&chunk);
                if let Ok(n) = res
                  && n < chunk.len()
                {
                  *pending_src.borrow_mut() = (chunk, n);
                }
                res.map(|_| ())
              }
              None => coalescer.borrow_mut().finish(),
            },
          };
          if let Err(err) = step_res {
            let msg = err.message().to_owned();
            *src_err.borrow_mut() = Some(err);
            return Err(ObjErr::Backend(msg.into()));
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

    let (crc, actual_plain, stored_len) = coalescer.into_inner().into_stats();
    if actual_plain != expected_plain_len {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "copy source plaintext length mismatch during re-encryption",
      ));
    }
    if meta.size_byte != stored_len {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "copy streamed object size mismatch after write",
      ));
    }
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
