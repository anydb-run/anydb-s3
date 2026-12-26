//! Streaming chunked-AEAD copy source reader and bounded-memory re-encryption writer.

use core::{cell::RefCell, mem};

use anydb_obj_s3::{ObjectCurrentRecord, Placement};
use anydb_spi_kv::{CdcSource, KvStore};
use anydb_spi_obj::{
  ChecksumAlg, CodecKind, DEFAULT_CHUNK_BYTE, ObjErr, ObjKey, ObjResult, ObjStore, ObjStreamStore,
  PutCond, StreamPutInit,
};
use chunk_aead::{ChunkCfg, ChunkCoalescer, ChunkHeader, PartSpan};

use crate::{
  checksum::{map_chunk_err, open_chunked_stored_checked, ssec_part_aad},
  error::{S3ErrCode, S3Error, S3Result},
  meta::{ObjectExtraMeta, S3Store, etag_128_from_digest},
  sha256_stream::Sha256Hasher,
  ssec_mp::{SsecChunkSpanReq, SsecObjLayout, read_range_checked_with, read_ssec_chunk_span},
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
};

pub(crate) enum CopyPlainSource {
  Inline(Vec<u8>),
  PlainObj {
    obj_key: ObjKey,
    total_len: u64,
    off: u64,
  },
  EncryptedChunked {
    obj_key: ObjKey,
    enc_key: [u8; 32],
    base_aad: Vec<u8>,
    hdr: ChunkHeader,
    next_idx: u64,
    total_chunks: u64,
  },
  EncryptedMultipart {
    obj_key: ObjKey,
    enc_key: [u8; 32],
    bucket_id: u64,
    upload_id: String,
    spans: Vec<PartSpan>,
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
          &store.obj,
          obj_key,
          *off,
          len,
          "short read on plaintext copy source",
        )
        .await?;
        *off = off.saturating_add(len as u64);
        Ok(Some(chunk))
      }
      Self::EncryptedChunked {
        obj_key,
        enc_key,
        base_aad,
        hdr,
        next_idx,
        total_chunks,
      } => {
        if *next_idx >= *total_chunks {
          return Ok(None);
        }
        let idx = *next_idx;
        *next_idx += 1;
        let c = u64::from(hdr.chunk_plain_len);
        let p_start = idx.saturating_mul(c);
        let p_end = p_start
          .saturating_add(c)
          .min(hdr.plain_len)
          .saturating_sub(1);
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
        upload_id,
        spans,
        span_idx,
        part_hdr,
        chunk_idx,
      } => {
        while *span_idx < spans.len() {
          let span = spans[*span_idx];
          if span.plain_len == 0 {
            *span_idx += 1;
            *part_hdr = None;
            *chunk_idx = 0;
            continue;
          }
          let hdr = match *part_hdr {
            Some(h) => h,
            None => {
              let h = store.load_part_chunk_header(obj_key, &span).await?;
              *part_hdr = Some(h);
              h
            }
          };
          let c = u64::from(hdr.chunk_plain_len);
          let total_chunks = span.plain_len.div_ceil(c);
          if *chunk_idx >= total_chunks {
            *span_idx += 1;
            *part_hdr = None;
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
          let part_aad = ssec_part_aad(*bucket_id, upload_id, span.part_num);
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
    src_cur: &ObjectCurrentRecord,
    src_ex: Option<&ObjectExtraMeta>,
    src_cipher: Option<([u8; 32], Vec<u8>)>,
  ) -> S3Result<CopyPlainSource> {
    if src_cur.placement == Placement::Inline {
      let plain = if let Some((dec_key, base_aad)) = src_cipher {
        open_chunked_stored_checked(
          &dec_key,
          src_bucket_id,
          &base_aad,
          src_cur.multipart_parts,
          Some(src_cur.size_byte),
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
    let coord = extra.blob_coord.ok_or_else(|| {
      S3Error::new(
        S3ErrCode::InternalError,
        "missing source ScopedBlobCoord for out-of-line copy",
      )
    })?;
    let obj_key = coord.to_obj_key()?;
    let Some((enc_key, base_aad)) = src_cipher else {
      return Ok(CopyPlainSource::PlainObj {
        obj_key,
        total_len: src_cur.size_byte,
        off: 0,
      });
    };
    match self
      .probe_ssec_layout(&obj_key, src_cur.multipart_parts, src_cur.size_byte)
      .await?
    {
      SsecObjLayout::Chunked { hdr } => {
        let total_chunks = if hdr.plain_len == 0 {
          0
        } else {
          hdr.plain_len.div_ceil(u64::from(hdr.chunk_plain_len))
        };
        Ok(CopyPlainSource::EncryptedChunked {
          obj_key,
          enc_key,
          base_aad,
          hdr,
          next_idx: 0,
          total_chunks,
        })
      }
      SsecObjLayout::Multipart { upload_id, spans } => Ok(CopyPlainSource::EncryptedMultipart {
        obj_key,
        enc_key,
        bucket_id: src_bucket_id,
        upload_id,
        spans,
        span_idx: 0,
        part_hdr: None,
        chunk_idx: 0,
      }),
    }
  }

  pub(crate) async fn stream_reencrypt_to_obj(
    &self,
    source: CopyPlainSource,
    dst_obj_key: &ObjKey,
    dst_cipher: Option<(&[u8; 32], &[u8])>,
    expected_plain_len: u64,
  ) -> S3Result<((u64, u64), u32, u64)> {
    let cond = PutCond::if_absent().with_codec(CodecKind::Lz4Fast);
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
