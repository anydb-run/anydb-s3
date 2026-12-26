//! Streaming chunked-AEAD copy source reader and bounded-memory re-encryption writer.

use core::{cell::RefCell, mem};

use anydb_obj_s3::{ObjectCurrentRecord, Placement};
use anydb_spi_kv::{CdcSource, KvStore};
use anydb_spi_obj::{
  ChecksumAlg, CodecKind, DEFAULT_CHUNK_BYTE, ObjErr, ObjKey, ObjResult, ObjStore, ObjStreamStore,
  PutCond, StreamPutInit,
};
use chunk_aead::{ChunkCfg, ChunkCoalescer, ChunkHeader, PartSpan};
use crc32c_simd::{Crc32cHasher, crc32c};

use crate::{
  checksum::{ChunkedOpenReq, map_chunk_err, open_chunked_stored_checked, sse_part_aad},
  error::{S3ErrCode, S3Error, S3Result},
  meta::{ObjectExtraMeta, S3Store, SseAlg, etag_128_from_digest},
  sha256_stream::Sha256Hasher,
  ssec_mp::{SsecChunkSpanReq, SsecObjLayout, read_range_checked_with, read_ssec_chunk_span},
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
};

pub(crate) enum CopyPlainSource {
  Inline(Vec<u8>),
  PlainObj {
    obj_key: ObjKey,
    end_excl: u64,
    off: u64,
    expected_crc: Option<u32>,
    crc_acc: Crc32cHasher,
  },
  EncryptedChunked {
    obj_key: ObjKey,
    enc_key: [u8; 32],
    base_aad: Vec<u8>,
    hdr: ChunkHeader,
    range_start: u64,
    range_end: u64,
    next_idx: u64,
    end_idx_excl: u64,
  },
  EncryptedMultipart {
    obj_key: ObjKey,
    enc_key: [u8; 32],
    bucket_id: u64,
    key: String,
    sse_alg: SseAlg,
    kms_key_id: String,
    upload_id: String,
    spans: Vec<PartSpan>,
    range_start: u64,
    range_end: u64,
    span_idx: usize,
    part_hdr: Option<ChunkHeader>,
    chunk_idx: u64,
  },
}

impl CopyPlainSource {
  pub(crate) async fn next_plain_chunk<B, O, S, L>(
    &mut self,
    store: &S3Store<B, O, S, L>,
  ) -> S3Result<Option<Vec<u8>>>
  where
    B: KvStore + CdcSource + Clone + 'static,
    O: ObjStore + ObjStreamStore + Clone + 'static,
    S: S3UsageSink + 'static,
    L: S3QuotaLeaseSpi + 'static,
  {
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
        end_excl,
        off,
        expected_crc,
        crc_acc,
      } => {
        if *off >= *end_excl {
          return Ok(None);
        }
        let step = (*end_excl - *off).min(DEFAULT_CHUNK_BYTE as u64);
        let len = u32::try_from(step)
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "copy source chunk overflow"))?;
        let chunk = read_range_checked_with(
          &store.obj,
          obj_key,
          *off,
          len,
          "short read on plaintext copy source",
        )
        .await?;
        *off = off.saturating_add(len as u64);
        if let Some(exp) = expected_crc {
          crc_acc.update(&chunk);
          if *off >= *end_excl && mem::replace(crc_acc, Crc32cHasher::new()).finalize() != *exp {
            return Err(S3Error::new(
              S3ErrCode::InternalError,
              "copy source payload failed CRC32C integrity check",
            ));
          }
        }
        Ok(Some(chunk))
      }
      Self::EncryptedChunked {
        obj_key,
        enc_key,
        base_aad,
        hdr,
        range_start,
        range_end,
        next_idx,
        end_idx_excl,
      } => {
        if *next_idx >= *end_idx_excl {
          return Ok(None);
        }
        let idx = *next_idx;
        *next_idx += 1;
        let c = u64::from(hdr.chunk_plain_len);
        let chunk_start = idx.saturating_mul(c);
        let chunk_end = chunk_start
          .saturating_add(c)
          .min(hdr.plain_len)
          .saturating_sub(1);
        let p_start = chunk_start.max(*range_start);
        let p_end = chunk_end.min(*range_end);
        let mut plain_chunk = Vec::new();
        read_ssec_chunk_span(
          &store.obj,
          &SsecChunkSpanReq {
            obj_key,
            ssec_key: enc_key,
            aad: base_aad,
            data_off: 0,
            hdr: *hdr,
            p_start,
            p_end,
          },
          &mut plain_chunk,
        )
        .await?;
        Ok(Some(plain_chunk))
      }
      Self::EncryptedMultipart {
        obj_key,
        enc_key,
        bucket_id,
        key,
        sse_alg,
        kms_key_id,
        upload_id,
        spans,
        range_start,
        range_end,
        span_idx,
        part_hdr,
        chunk_idx,
      } => {
        while *span_idx < spans.len() {
          let span = spans[*span_idx];
          if span.plain_off > *range_end {
            *span_idx = spans.len();
            break;
          }
          if span.plain_len == 0 {
            *span_idx += 1;
            *part_hdr = None;
            *chunk_idx = 0;
            continue;
          }
          let span_rel_start = range_start.saturating_sub(span.plain_off);
          let span_rel_end = range_end
            .saturating_sub(span.plain_off)
            .min(span.plain_len - 1);
          let hdr = match *part_hdr {
            Some(h) => h,
            None => {
              let h = store.load_part_chunk_header(obj_key, &span).await?;
              let c = u64::from(h.chunk_plain_len);
              *chunk_idx = span_rel_start / c;
              *part_hdr = Some(h);
              h
            }
          };
          let c = u64::from(hdr.chunk_plain_len);
          let end_chunk_excl = (span_rel_end / c).saturating_add(1);
          if *chunk_idx >= end_chunk_excl {
            *span_idx += 1;
            *part_hdr = None;
            *chunk_idx = 0;
            continue;
          }
          let idx = *chunk_idx;
          *chunk_idx += 1;
          let chunk_start = idx.saturating_mul(c);
          let chunk_end = chunk_start
            .saturating_add(c)
            .min(span.plain_len)
            .saturating_sub(1);
          let p_start = chunk_start.max(span_rel_start);
          let p_end = chunk_end.min(span_rel_end);
          let part_aad = sse_part_aad(
            *bucket_id,
            key,
            *sse_alg,
            kms_key_id,
            upload_id,
            span.part_num,
          );
          let mut plain_chunk = Vec::new();
          read_ssec_chunk_span(
            &store.obj,
            &SsecChunkSpanReq {
              obj_key,
              ssec_key: enc_key,
              aad: &part_aad,
              data_off: span.data_off,
              hdr,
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
    }
  }
}

async fn poll_copy_chunk<B, O, S, L>(
  store: &S3Store<B, O, S, L>,
  src_cell: &RefCell<Option<CopyPlainSource>>,
  src_err: &RefCell<Option<S3Error>>,
) -> ObjResult<Option<Vec<u8>>>
where
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
{
  let mut src = src_cell
    .borrow_mut()
    .take()
    .ok_or_else(|| ObjErr::Backend("copy source stream re-entered".into()))?;
  let next_res = src.next_plain_chunk(store).await;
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
    src_cipher: Option<([u8; 32], Vec<u8>)>,
  ) -> S3Result<CopyPlainSource> {
    self
      .prepare_reencrypt_source_range(src_bucket_id, src_key, src_cur, src_ex, src_cipher, None)
      .await
  }

  pub(crate) async fn prepare_reencrypt_source_range(
    &self,
    src_bucket_id: u64,
    src_key: &str,
    src_cur: &ObjectCurrentRecord,
    src_ex: Option<&ObjectExtraMeta>,
    src_cipher: Option<([u8; 32], Vec<u8>)>,
    range_bounds: Option<(u64, u64)>,
  ) -> S3Result<CopyPlainSource> {
    let sse_alg = src_ex.map_or(SseAlg::None, |e| e.sse.sse_alg());
    let kms_key_id = src_ex.map_or("", |e| e.sse.kms_key_id()).to_owned();
    if src_cur.placement == Placement::Inline {
      let plain = if let Some((dec_key, base_aad)) = src_cipher {
        open_chunked_stored_checked(
          &ChunkedOpenReq {
            key: &dec_key,
            bucket_id: src_bucket_id,
            obj_key: src_key,
            sse_alg,
            kms_key_id: &kms_key_id,
            aad: &base_aad,
            multipart_parts: src_cur.multipart_parts,
            expected_plain_len: Some(src_cur.size_byte),
          },
          &src_cur.inline_data,
        )?
      } else {
        if let Some(exp) = src_ex.map(|e| e.crc32c).filter(|&c| c != 0)
          && crc32c(&src_cur.inline_data) != exp
        {
          return Err(S3Error::new(
            S3ErrCode::InternalError,
            "copy source payload failed CRC32C integrity check",
          ));
        }
        src_cur.inline_data.clone()
      };
      let sliced = match range_bounds {
        Some((start, end)) => {
          let s = usize::try_from(start)
            .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "copy source range invalid"))?;
          let e = usize::try_from(end)
            .map_err(|_| S3Error::new(S3ErrCode::InvalidArgument, "copy source range invalid"))?;
          plain
            .get(s..=e)
            .ok_or_else(|| S3Error::new(S3ErrCode::InvalidArgument, "copy source range invalid"))?
            .to_vec()
        }
        None => plain,
      };
      return Ok(CopyPlainSource::Inline(sliced));
    }
    let extra = src_ex.ok_or_else(|| {
      S3Error::new(
        S3ErrCode::InternalError,
        "missing source ObjectExtraMeta for out-of-line copy",
      )
    })?;
    let coord = extra.blob_coord.ok_or_else(|| {
      S3Error::new(
        S3ErrCode::InternalError,
        "missing source ScopedBlobCoord for out-of-line copy",
      )
    })?;
    let obj_key = coord.to_obj_key()?;
    let Some((enc_key, base_aad)) = src_cipher else {
      let (off, end_excl, expected_crc) = match range_bounds {
        Some((start, end)) => {
          if start > end || end >= src_cur.size_byte {
            return Err(S3Error::new(
              S3ErrCode::InvalidArgument,
              "copy source range out of object bounds",
            ));
          }
          (start, end + 1, None)
        }
        None => {
          let exp = if extra.crc32c != 0 {
            let obj_meta = self.obj.head(&obj_key).await?;
            if obj_meta.size_byte != src_cur.size_byte
              || (obj_meta.checksum.alg == ChecksumAlg::Crc32c
                && obj_meta.checksum.value != extra.crc32c)
            {
              return Err(S3Error::new(
                S3ErrCode::InternalError,
                "copy source failed pre-stream integrity check",
              ));
            }
            if src_cur.size_byte == 0 {
              return Err(S3Error::new(
                S3ErrCode::InternalError,
                "copy source payload failed CRC32C integrity check",
              ));
            }
            Some(extra.crc32c)
          } else {
            None
          };
          (0, src_cur.size_byte, exp)
        }
      };
      return Ok(CopyPlainSource::PlainObj {
        obj_key,
        end_excl,
        off,
        expected_crc,
        crc_acc: Crc32cHasher::new(),
      });
    };
    match self
      .probe_ssec_layout(&obj_key, src_cur.multipart_parts, src_cur.size_byte)
      .await?
    {
      SsecObjLayout::Chunked { hdr } => {
        let (range_start, range_end, next_idx, end_idx_excl) = match range_bounds {
          Some((start, end)) => {
            if hdr.plain_len == 0 || start > end || end >= hdr.plain_len {
              return Err(S3Error::new(
                S3ErrCode::InvalidArgument,
                "copy source range out of CHKAEAD1 bounds",
              ));
            }
            let c = u64::from(hdr.chunk_plain_len);
            (start, end, start / c, (end / c).saturating_add(1))
          }
          None if hdr.plain_len == 0 => (0, 0, 0, 0),
          None => (
            0,
            hdr.plain_len - 1,
            0,
            hdr.plain_len.div_ceil(u64::from(hdr.chunk_plain_len)),
          ),
        };
        Ok(CopyPlainSource::EncryptedChunked {
          obj_key,
          enc_key,
          base_aad,
          hdr,
          range_start,
          range_end,
          next_idx,
          end_idx_excl,
        })
      }
      SsecObjLayout::Multipart { upload_id, spans } => {
        let total_plain = spans
          .last()
          .map_or(0, |s| s.plain_off.saturating_add(s.plain_len));
        let (range_start, range_end, span_idx) = match range_bounds {
          Some((start, end)) => {
            if total_plain == 0 || start > end || end >= total_plain {
              return Err(S3Error::new(
                S3ErrCode::InvalidArgument,
                "copy source range out of CHKMP001 bounds",
              ));
            }
            let idx = spans.partition_point(|s| s.plain_off.saturating_add(s.plain_len) <= start);
            (start, end, idx)
          }
          None if total_plain == 0 => (0, 0, spans.len()),
          None => (0, total_plain - 1, 0),
        };
        Ok(CopyPlainSource::EncryptedMultipart {
          obj_key,
          enc_key,
          bucket_id: src_bucket_id,
          key: src_key.to_owned(),
          sse_alg,
          kms_key_id,
          upload_id,
          spans,
          range_start,
          range_end,
          span_idx,
          part_hdr: None,
          chunk_idx: 0,
        })
      }
    }
  }

  pub(crate) async fn stream_reencrypt_to_obj(
    &self,
    source: CopyPlainSource,
    dst_obj_key: &ObjKey,
    dst_cipher: Option<(&[u8; 32], &[u8])>,
    expected_plain_len: u64,
  ) -> S3Result<((u64, u64), u32, u64)> {
    let cond = if dst_cipher.is_some() {
      PutCond::if_absent()
        .with_codec(CodecKind::Raw)
        .with_high_entropy_hint(true)
    } else {
      PutCond::if_absent().with_codec(CodecKind::Lz4Fast)
    };
    let init = StreamPutInit::new(dst_obj_key.clone(), cond).with_checksum_alg(ChecksumAlg::Crc32c);
    let coalescer = RefCell::new(
      ChunkCoalescer::new(ChunkCfg::default(), dst_cipher, expected_plain_len)
        .map_err(map_chunk_err)?,
    );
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
          match coalescer.borrow_mut().pump_pending() {
            Ok(true) => continue,
            Ok(false) => {}
            Err(err) => {
              let s3_err = map_chunk_err(err);
              let msg = s3_err.message().to_owned();
              *src_err.borrow_mut() = Some(s3_err);
              return Err(ObjErr::Backend(msg.into()));
            }
          }
          let step_res = match poll_copy_chunk(self, &src_cell, &src_err).await? {
            Some(chunk) => {
              if !chunk.is_empty() {
                etag_hasher.borrow_mut().update(&chunk);
              }
              coalescer
                .borrow_mut()
                .push_owned_chunk(chunk)
                .map_err(map_chunk_err)
            }
            None => coalescer.borrow_mut().finish().map_err(map_chunk_err),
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

    let stats = coalescer.into_inner().into_stats();
    if stats.plain_total != expected_plain_len {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "copy source plaintext length mismatch during re-encryption",
      ));
    }
    if meta.size_byte != stats.stored_total {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "copy streamed object size mismatch after write",
      ));
    }
    if meta.checksum.alg == ChecksumAlg::Crc32c && meta.checksum.value != stats.crc32c {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "copy streamed object CRC32C mismatch after write",
      ));
    }
    let digest = etag_hasher.into_inner().finalize();
    Ok((
      etag_128_from_digest(&digest),
      stats.crc32c,
      stats.stored_total,
    ))
  }
}
