//! Bounded O(1)-memory streaming ingestion for `PutObject` and `UploadPart`.

use core::{cell::RefCell, mem::take};

use anydb_obj_s3::{INLINE_MAX_BYTE, ObjectCurrentRecord};
use anydb_spi_kv::{CdcSource, KvStore};
use anydb_spi_obj::{
  ChecksumAlg, CodecKind, DEFAULT_CHUNK_BYTE, ObjErr, ObjKey, ObjStore, ObjStreamStore, PutCond,
  StreamPutInit,
};
use anydb_spi_tenant::AuthSession;
use anydb_tenant::ResourceRecord;
use crc32c_simd::{Crc32cHasher, crc32c};
use hio::srv::Ctx;

use crate::{
  auth::refresh_tenant_state,
  bucket_cfg::BucketVersioningState,
  checksum::{
    SSEC_CHUNK_BYTE, SseCustomerKey, encode_ssec_chunk_header, seal_sse_c_chunk,
    seal_sse_c_chunked, ssec_chunked_total_len,
  },
  error::{S3ErrCode, S3Error, S3Result},
  meta::{S3Store, scoped_obj_key},
  sha256_stream::PayloadDigestAcc,
  sigv4_chunked::ReqPayloadStream,
  usage_ops::WriteQuotaReq,
  usage_quota::{QuotaReservation, S3QuotaLeaseSpi, S3UsageSink},
};

pub(crate) enum StreamBlobTarget<'a> {
  Object {
    key: &'a str,
  },
  Part {
    upload_id: &'a str,
    part_number: u32,
  },
}

pub(crate) struct StreamQuotaCtx<'a> {
  pub session: &'a AuthSession,
  pub res: &'a ResourceRecord,
  pub versioning: BucketVersioningState,
  pub key: &'a str,
  pub known_prev: Option<Option<&'a ObjectCurrentRecord>>,
}

pub(crate) struct IngestStreamReq<'a> {
  pub session: &'a AuthSession,
  pub bucket_id: u64,
  pub target: StreamBlobTarget<'a>,
  pub ssec: Option<(&'a SseCustomerKey, &'a [u8])>,
  pub quota: Option<StreamQuotaCtx<'a>>,
}

struct SsecStreamWriteReq<'a> {
  ok: &'a ObjKey,
  sk: &'a SseCustomerKey,
  aad: &'a [u8],
  plain_len: u64,
  head_buf: Vec<u8>,
}

pub(crate) enum IngestedPayload<L: S3QuotaLeaseSpi + 'static> {
  Inline {
    data: Vec<u8>,
    crc32c: u32,
    plain_size: u64,
    stored_size: u64,
    etag_hi: u64,
    etag_lo: u64,
    checksum_alg: u8,
    checksum_b64: String,
    quota_guard: Option<QuotaReservation<L>>,
  },
  OutOfLine {
    blob_id: u64,
    obj_key: ObjKey,
    crc32c: u32,
    plain_size: u64,
    stored_size: u64,
    etag_hi: u64,
    etag_lo: u64,
    checksum_alg: u8,
    checksum_b64: String,
    quota_guard: Option<QuotaReservation<L>>,
  },
}

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Store<B, O, S, L>
{
  async fn alloc_stream_obj_key(
    &self,
    session: &AuthSession,
    bucket_id: u64,
    target: &StreamBlobTarget<'_>,
  ) -> S3Result<(u64, ObjKey)> {
    let blob_id = self.plane.alloc_global(b"s3_blob").await?;
    let ok = match target {
      StreamBlobTarget::Object { key } => {
        scoped_obj_key(session.tenant_id, bucket_id, "o", key, blob_id)?
      }
      StreamBlobTarget::Part {
        upload_id,
        part_number,
      } => scoped_obj_key(
        session.tenant_id,
        bucket_id,
        "mp",
        &format!("{upload_id}/{part_number}"),
        blob_id,
      )?,
    };
    Ok((blob_id, ok))
  }

  async fn reserve_stream_quota(
    &self,
    qctx: &StreamQuotaCtx<'_>,
    new_size: u64,
  ) -> S3Result<Option<QuotaReservation<L>>> {
    self
      .reserve_object_write_quota(WriteQuotaReq {
        session: qctx.session,
        res: qctx.res,
        versioning: qctx.versioning,
        key: qctx.key,
        known_prev: qctx.known_prev,
        new_size,
      })
      .await
  }

  /// Streams a request payload into inline storage or `ObjStreamStore::put_stream` in O(chunk) memory.
  pub(crate) async fn ingest_payload_stream<G>(
    &self,
    ctx: &Ctx<G>,
    req: IngestStreamReq<'_>,
    mut payload: ReqPayloadStream,
  ) -> S3Result<IngestedPayload<L>> {
    let IngestStreamReq {
      session,
      bucket_id,
      target,
      ssec,
      quota: quota_ctx,
    } = req;
    let mut digest_acc = PayloadDigestAcc::from_ctx(ctx)?;
    let declared_len = payload.declared_plain_len();
    let inline_cap = usize::try_from(INLINE_MAX_BYTE).unwrap_or(16 * 1024);

    let mut head_buf = Vec::new();
    let mut reached_eof = false;
    while head_buf.len() <= inline_cap {
      match payload.next_plain_chunk().await? {
        Some(chunk) => head_buf.extend_from_slice(&chunk),
        None => {
          reached_eof = true;
          break;
        }
      }
    }

    if reached_eof {
      let plain_size = head_buf.len() as u64;
      if let Some(d) = declared_len
        && d != plain_size
      {
        return Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          "payload size does not match declared Content-Length",
        ));
      }
      digest_acc.update(&head_buf);
      let ((etag_hi, etag_lo), (checksum_alg, checksum_b64)) = digest_acc.finish()?;
      let quota_guard = if let Some(qctx) = &quota_ctx {
        self.reserve_stream_quota(qctx, plain_size).await?
      } else {
        None
      };

      if let Some((sk, aad)) = ssec {
        let sealed = seal_sse_c_chunked(&sk.key, aad, &head_buf)?;
        let crc = crc32c(&sealed);
        let stored_size = sealed.len() as u64;
        if stored_size <= INLINE_MAX_BYTE {
          return Ok(IngestedPayload::Inline {
            data: sealed,
            crc32c: crc,
            plain_size,
            stored_size,
            etag_hi,
            etag_lo,
            checksum_alg,
            checksum_b64,
            quota_guard,
          });
        }
        let (blob_id, ok) = self
          .alloc_stream_obj_key(session, bucket_id, &target)
          .await?;
        let vcrc = match self.store_large_payload(&ok, &sealed).await {
          Ok(c) => c,
          Err(err) => {
            self.delete_orphan_blobs(vec![ok]).await;
            return Err(err);
          }
        };
        return Ok(IngestedPayload::OutOfLine {
          blob_id,
          obj_key: ok,
          crc32c: vcrc,
          plain_size,
          stored_size,
          etag_hi,
          etag_lo,
          checksum_alg,
          checksum_b64,
          quota_guard,
        });
      }

      let crc = crc32c(&head_buf);
      return Ok(IngestedPayload::Inline {
        data: head_buf,
        crc32c: crc,
        plain_size,
        stored_size: plain_size,
        etag_hi,
        etag_lo,
        checksum_alg,
        checksum_b64,
        quota_guard,
      });
    }

    if ssec.is_some() && declared_len.is_none() {
      return Err(S3Error::new(
        S3ErrCode::InvalidRequest,
        "Content-Length or x-amz-decoded-content-length is required for streaming SSE-C uploads",
      ));
    }
    if let Some(d) = declared_len
      && (head_buf.len() as u64) > d
    {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "payload exceeds declared Content-Length",
      ));
    }

    let pre_quota_guard = match (&quota_ctx, declared_len) {
      (Some(qctx), Some(d)) => self.reserve_stream_quota(qctx, d).await?,
      _ => None,
    };

    let (blob_id, ok) = self
      .alloc_stream_obj_key(session, bucket_id, &target)
      .await?;

    let stream_res = if let Some((sk, aad)) = ssec {
      let plain_len = declared_len.unwrap_or(0);
      self
        .stream_ssec_into_obj(
          SsecStreamWriteReq {
            ok: &ok,
            sk,
            aad,
            plain_len,
            head_buf,
          },
          payload,
          digest_acc,
        )
        .await
    } else {
      self
        .stream_plain_into_obj(&ok, declared_len, head_buf, payload, digest_acc)
        .await
    };

    let (crc32c, plain_size, stored_size, (etag_hi, etag_lo), (checksum_alg, checksum_b64)) =
      match stream_res {
        Ok(vals) => vals,
        Err(err) => {
          self.delete_orphan_blobs(vec![ok]).await;
          return Err(err);
        }
      };

    let quota_guard = if pre_quota_guard.is_some() {
      pre_quota_guard
    } else if let Some(qctx) = &quota_ctx {
      if let Err(err) = refresh_tenant_state(&self.plane, session.tenant_id).await {
        self.delete_orphan_blobs(vec![ok]).await;
        return Err(err);
      }
      match self.reserve_stream_quota(qctx, plain_size).await {
        Ok(guard) => guard,
        Err(err) => {
          self.delete_orphan_blobs(vec![ok]).await;
          return Err(err);
        }
      }
    } else {
      None
    };

    Ok(IngestedPayload::OutOfLine {
      blob_id,
      obj_key: ok,
      crc32c,
      plain_size,
      stored_size,
      etag_hi,
      etag_lo,
      checksum_alg,
      checksum_b64,
      quota_guard,
    })
  }

  async fn stream_plain_into_obj(
    &self,
    ok: &ObjKey,
    declared_len: Option<u64>,
    head_buf: Vec<u8>,
    payload: ReqPayloadStream,
    digest_acc: PayloadDigestAcc,
  ) -> S3Result<(u32, u64, u64, (u64, u64), (u8, String))> {
    let cond = PutCond::if_absent().with_codec(CodecKind::Lz4Fast);
    let init = StreamPutInit::new(ok.clone(), cond).with_checksum_alg(ChecksumAlg::Crc32c);
    let payload_cell = RefCell::new(Some(payload));
    let head_cell = RefCell::new((head_buf, 0usize));
    let digest_cell = RefCell::new(Some(digest_acc));
    let crc_cell = RefCell::new(Crc32cHasher::new());
    let len_cell = RefCell::new(0u64);
    let err_cell: RefCell<Option<S3Error>> = RefCell::new(None);

    let put_res = self
      .obj
      .put_stream(init, || async {
        {
          let mut h = head_cell.borrow_mut();
          if h.1 < h.0.len() {
            let end = (h.1 + DEFAULT_CHUNK_BYTE).min(h.0.len());
            let slice = h.0[h.1..end].to_vec();
            h.1 = end;
            if h.1 >= h.0.len() {
              h.0.clear();
              h.1 = 0;
            }
            *len_cell.borrow_mut() += slice.len() as u64;
            if let Some(acc) = digest_cell.borrow_mut().as_mut() {
              acc.update(&slice);
            }
            crc_cell.borrow_mut().update(&slice);
            return Ok(Some(slice));
          }
        }
        let Some(mut src) = payload_cell.borrow_mut().take() else {
          return Err(ObjErr::Cancelled);
        };
        let next = src.next_plain_chunk().await;
        *payload_cell.borrow_mut() = Some(src);
        match next {
          Ok(Some(chunk)) => {
            let new_len = *len_cell.borrow() + chunk.len() as u64;
            if let Some(d) = declared_len
              && new_len > d
            {
              *err_cell.borrow_mut() = Some(S3Error::new(
                S3ErrCode::InvalidArgument,
                "payload exceeds declared Content-Length",
              ));
              return Err(ObjErr::Cancelled);
            }
            *len_cell.borrow_mut() = new_len;
            if let Some(acc) = digest_cell.borrow_mut().as_mut() {
              acc.update(&chunk);
            }
            crc_cell.borrow_mut().update(&chunk);
            Ok(Some(chunk))
          }
          Ok(None) => Ok(None),
          Err(err) => {
            *err_cell.borrow_mut() = Some(err);
            Err(ObjErr::Cancelled)
          }
        }
      })
      .await;

    if let Some(err) = err_cell.into_inner() {
      return Err(err);
    }
    let meta = put_res?;
    let plain_size = len_cell.into_inner();
    if let Some(d) = declared_len
      && d != plain_size
    {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "payload size does not match declared Content-Length",
      ));
    }
    let crc = crc_cell.into_inner().finalize();
    if meta.size_byte != plain_size {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "object store size mismatch after streaming write",
      ));
    }
    if meta.checksum.alg == ChecksumAlg::Crc32c && meta.checksum.value != crc {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "object store CRC32C mismatch after streaming write",
      ));
    }
    let acc = digest_cell
      .into_inner()
      .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "missing digest accumulator"))?;
    let (etag, csum) = acc.finish()?;
    Ok((crc, plain_size, plain_size, etag, csum))
  }

  async fn stream_ssec_into_obj(
    &self,
    req: SsecStreamWriteReq<'_>,
    payload: ReqPayloadStream,
    digest_acc: PayloadDigestAcc,
  ) -> S3Result<(u32, u64, u64, (u64, u64), (u8, String))> {
    let SsecStreamWriteReq {
      ok,
      sk,
      aad,
      plain_len,
      head_buf,
    } = req;
    let expected_stored = ssec_chunked_total_len(plain_len, SSEC_CHUNK_BYTE);
    let hdr = encode_ssec_chunk_header(SSEC_CHUNK_BYTE as u32, plain_len);
    let cond = PutCond::if_absent().with_codec(CodecKind::Lz4Fast);
    let init = StreamPutInit::new(ok.clone(), cond).with_checksum_alg(ChecksumAlg::Crc32c);

    let payload_cell = RefCell::new(Some(payload));
    let head_cell = RefCell::new((head_buf, 0usize));
    let digest_cell = RefCell::new(Some(digest_acc));
    let crc_cell = RefCell::new(Crc32cHasher::new());
    let plain_acc = RefCell::new(Vec::<u8>::with_capacity(SSEC_CHUNK_BYTE));
    let plain_off = RefCell::new(0usize);
    let mut out_init = Vec::with_capacity(DEFAULT_CHUNK_BYTE + SSEC_CHUNK_BYTE + 64);
    out_init.extend_from_slice(&hdr);
    let out_pending = RefCell::new(out_init);
    let out_pending_off = RefCell::new(0usize);
    let chunk_idx = RefCell::new(0u64);
    let total_plain_cell = RefCell::new(0u64);
    let source_eof = RefCell::new(false);
    let err_cell: RefCell<Option<S3Error>> = RefCell::new(None);

    let put_res = self
      .obj
      .put_stream(init, || async {
        loop {
          let stage_drained =
            *source_eof.borrow() && *plain_off.borrow() >= plain_acc.borrow().len();
          {
            let mut out = out_pending.borrow_mut();
            let mut off = out_pending_off.borrow_mut();
            let avail = out.len().saturating_sub(*off);
            let flush_ready = avail >= DEFAULT_CHUNK_BYTE || (avail > 0 && stage_drained);
            if flush_ready {
              let slice = if *off == 0 && out.len() <= DEFAULT_CHUNK_BYTE {
                take(&mut *out)
              } else {
                let end = (*off + DEFAULT_CHUNK_BYTE).min(out.len());
                let part = out[*off..end].to_vec();
                *off = end;
                if end == out.len() {
                  out.clear();
                  *off = 0;
                }
                part
              };
              crc_cell.borrow_mut().update(&slice);
              return Ok(Some(slice));
            }
          }

          while !*source_eof.borrow()
            && plain_acc.borrow().len().saturating_sub(*plain_off.borrow()) < SSEC_CHUNK_BYTE
          {
            let head_slice = {
              let mut h = head_cell.borrow_mut();
              if h.1 < h.0.len() {
                let end = (h.1 + SSEC_CHUNK_BYTE).min(h.0.len());
                let slice = h.0[h.1..end].to_vec();
                h.1 = end;
                if h.1 >= h.0.len() {
                  h.0.clear();
                  h.1 = 0;
                }
                Some(slice)
              } else {
                None
              }
            };

            let next_chunk = match head_slice {
              Some(s) => Some(s),
              None => {
                let Some(mut src) = payload_cell.borrow_mut().take() else {
                  return Err(ObjErr::Cancelled);
                };
                let res = src.next_plain_chunk().await;
                *payload_cell.borrow_mut() = Some(src);
                match res {
                  Ok(chunk) => chunk,
                  Err(err) => {
                    *err_cell.borrow_mut() = Some(err);
                    return Err(ObjErr::Cancelled);
                  }
                }
              }
            };

            match next_chunk {
              Some(chunk) => {
                if chunk.is_empty() {
                  continue;
                }
                let new_plain = *total_plain_cell.borrow() + chunk.len() as u64;
                if new_plain > plain_len {
                  *err_cell.borrow_mut() = Some(S3Error::new(
                    S3ErrCode::InvalidArgument,
                    "SSE-C payload exceeds declared Content-Length",
                  ));
                  return Err(ObjErr::Cancelled);
                }
                *total_plain_cell.borrow_mut() = new_plain;
                if let Some(acc) = digest_cell.borrow_mut().as_mut() {
                  acc.update(&chunk);
                }
                let mut acc = plain_acc.borrow_mut();
                let mut off = plain_off.borrow_mut();
                if *off > 0 {
                  if *off == acc.len() {
                    acc.clear();
                  } else {
                    acc.drain(..*off);
                  }
                  *off = 0;
                }
                acc.extend_from_slice(&chunk);
              }
              None => {
                *source_eof.borrow_mut() = true;
              }
            }
          }

          let sealed_opt = {
            let mut acc = plain_acc.borrow_mut();
            let mut off = plain_off.borrow_mut();
            let avail = acc.len().saturating_sub(*off);
            let block_ready = avail >= SSEC_CHUNK_BYTE || (avail > 0 && *source_eof.borrow());
            if block_ready {
              let take_n = avail.min(SSEC_CHUNK_BYTE);
              let idx = *chunk_idx.borrow();
              *chunk_idx.borrow_mut() = idx + 1;
              let sealed = seal_sse_c_chunk(&sk.key, aad, idx, &acc[*off..*off + take_n]);
              *off += take_n;
              if *off == acc.len() {
                acc.clear();
                *off = 0;
              }
              Some(sealed)
            } else {
              None
            }
          };

          let Some(sealed_res) = sealed_opt else {
            if *out_pending_off.borrow() < out_pending.borrow().len() {
              continue;
            }
            return Ok(None);
          };
          let sealed = match sealed_res {
            Ok(s) => s,
            Err(err) => {
              *err_cell.borrow_mut() = Some(err);
              return Err(ObjErr::Cancelled);
            }
          };
          let mut out = out_pending.borrow_mut();
          let mut off = out_pending_off.borrow_mut();
          if *off > 0 {
            if *off == out.len() {
              out.clear();
            } else {
              out.drain(..*off);
            }
            *off = 0;
          }
          out.extend_from_slice(&sealed);
        }
      })
      .await;

    if let Some(err) = err_cell.into_inner() {
      return Err(err);
    }
    let meta = put_res?;
    let total_plain = total_plain_cell.into_inner();
    if total_plain != plain_len {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "SSE-C payload size does not match declared Content-Length",
      ));
    }
    let crc = crc_cell.into_inner().finalize();
    if meta.size_byte != expected_stored {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "SSE-C streamed object size mismatch after write",
      ));
    }
    if meta.checksum.alg == ChecksumAlg::Crc32c && meta.checksum.value != crc {
      return Err(S3Error::new(
        S3ErrCode::InternalError,
        "SSE-C streamed object CRC32C mismatch after write",
      ));
    }
    let acc = digest_cell
      .into_inner()
      .ok_or_else(|| S3Error::new(S3ErrCode::InternalError, "missing digest accumulator"))?;
    let (etag, csum) = acc.finish()?;
    Ok((crc, plain_len, expected_stored, etag, csum))
  }
}
