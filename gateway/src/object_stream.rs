//! Bounded O(1)-memory streaming ingestion for `PutObject` and `UploadPart`.

use core::cell::RefCell;

use anydb_obj_s3::{INLINE_MAX_BYTE, ObjectCurrentRecord};
use anydb_spi_kv::{CdcSource, KvStore};
use anydb_spi_obj::{
  ChecksumAlg, CodecKind, DEFAULT_CHUNK_BYTE, ObjErr, ObjKey, ObjMeta, ObjStore, ObjStreamStore,
  PutCond, StreamPutInit,
};
use anydb_spi_tenant::AuthSession;
use anydb_tenant::ResourceRecord;
use chunk_aead::{ChunkCfg, ChunkCoalescer};
use crc32c_simd::{Crc32cHasher, crc32c};
use hio::srv::Ctx;

use crate::{
  auth::refresh_tenant_state,
  bucket_cfg::BucketVersioningState,
  checksum::{
    SSEC_CHUNK_BYTE, SseCustomerKey, SseEnvScope, chunked_sealed_total_len, map_chunk_err,
    seal_sse_c_chunked, sse_object_aad, ssec_object_aad,
  },
  error::{S3ErrCode, S3Error, S3Result},
  meta::{
    BLOB_KIND_OBJECT, BLOB_KIND_PART, ChecksumDigest, ObjectExtraMeta, S3Store, ScopedBlobCoord,
    SseAlg, SseMeta, format_upload_id,
  },
  sha256_stream::PayloadDigestAcc,
  sigv4_chunked::{PayloadChunk, ReqPayloadStream},
  ssec_mp::StreamMpWriteReq,
  usage_ops::WriteQuotaReq,
  usage_quota::{QuotaReservation, S3QuotaLeaseSpi, S3UsageSink},
};

pub(crate) fn is_incompressible_content_type(content_type: &str) -> bool {
  let media = content_type
    .split(';')
    .next()
    .map_or("", str::trim)
    .to_ascii_lowercase();
  media.starts_with("image/")
    || media.starts_with("video/")
    || media.starts_with("audio/")
    || matches!(
      media.as_str(),
      "application/zip"
        | "application/x-zip-compressed"
        | "application/gzip"
        | "application/x-gzip"
        | "application/zstd"
        | "application/x-zstd"
        | "application/x-xz"
        | "application/x-bzip2"
        | "application/x-lz4"
        | "application/x-compressed"
    )
}

pub(crate) fn put_cond_for_payload(is_encrypted: bool, content_type: &str) -> PutCond {
  if is_encrypted || is_incompressible_content_type(content_type) {
    PutCond::if_absent()
      .with_codec(CodecKind::Raw)
      .with_high_entropy_hint(true)
  } else {
    PutCond::if_absent().with_codec(CodecKind::Lz4Fast)
  }
}

pub(crate) type PreparedSseWrite = (Option<([u8; 32], Vec<u8>)>, String);

pub(crate) enum StreamBlobTarget<'a> {
  Object { key: &'a str },
  Part { upload_id: u64, part_number: u32 },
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
  pub cipher: Option<(&'a [u8; 32], &'a [u8])>,
  pub sse_alg: SseAlg,
  pub kms_key_id: &'a str,
  pub content_type: &'a str,
  pub max_body_len: Option<u64>,
  pub quota: Option<StreamQuotaCtx<'a>>,
}

struct SsecStreamWriteReq<'a> {
  ok: &'a ObjKey,
  key: &'a [u8; 32],
  aad: &'a [u8],
  plain_len: u64,
  head_buf: Vec<u8>,
}

pub(crate) type StreamWriteParts = (u32, u64, u64, [u8; 16], Option<ChecksumDigest>);

pub(crate) enum IngestedPayload<L: S3QuotaLeaseSpi + 'static> {
  Inline {
    data: Vec<u8>,
    crc32c: u32,
    plain_size: u64,
    stored_size: u64,
    etag: [u8; 16],
    checksum: Option<ChecksumDigest>,
    quota_guard: Option<QuotaReservation<L>>,
  },
  OutOfLine {
    blob_id: u64,
    coord: ScopedBlobCoord,
    obj_key: ObjKey,
    crc32c: u32,
    plain_size: u64,
    stored_size: u64,
    etag: [u8; 16],
    checksum: Option<ChecksumDigest>,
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
  pub(crate) fn prepare_write_sse(
    &self,
    bucket_id: u64,
    key: &str,
    ssec: Option<&SseCustomerKey>,
    sse_alg: SseAlg,
    requested_kms_id: &str,
  ) -> S3Result<PreparedSseWrite> {
    if let Some(sk) = ssec {
      return Ok((
        Some((sk.key, ssec_object_aad(bucket_id, key))),
        String::new(),
      ));
    }
    if !sse_alg.is_none() {
      let (dek, eff_kms_id) = self
        .sse_provider
        .borrow()
        .generate_dek(sse_alg, requested_kms_id)?;
      let aad = sse_object_aad(bucket_id, key, sse_alg, &eff_kms_id);
      return Ok((Some((*dek.as_bytes(), aad)), eff_kms_id));
    }
    Ok((None, String::new()))
  }

  pub(crate) fn resolve_read_cipher(
    &self,
    bucket_id: u64,
    key: &str,
    cur: &ObjectCurrentRecord,
    ex: Option<&ObjectExtraMeta>,
    req_ssec: Option<&SseCustomerKey>,
  ) -> S3Result<Option<([u8; 32], Vec<u8>)>> {
    if let Some(sk) = req_ssec {
      return Ok(Some((sk.key, ssec_object_aad(bucket_id, key))));
    }
    let scope = SseEnvScope::Object {
      key,
      hlc_ms: cur.updated_ms,
      ver_seq: cur.version_seq,
    };
    match ex.map(|e| &e.sse) {
      Some(SseMeta::Aes256 { env }) => {
        let dek =
          self
            .sse_provider
            .borrow()
            .unwrap_dek(bucket_id, SseAlg::Aes256, "", scope, env)?;
        let aad = sse_object_aad(bucket_id, key, SseAlg::Aes256, "");
        Ok(Some((*dek.as_bytes(), aad)))
      }
      Some(SseMeta::AwsKms { key_id, env }) => {
        let dek =
          self
            .sse_provider
            .borrow()
            .unwrap_dek(bucket_id, SseAlg::AwsKms, key_id, scope, env)?;
        let aad = sse_object_aad(bucket_id, key, SseAlg::AwsKms, key_id);
        Ok(Some((*dek.as_bytes(), aad)))
      }
      None | Some(SseMeta::None | SseMeta::SseC { .. }) => Ok(None),
    }
  }

  async fn alloc_stream_obj_key(
    &self,
    session: &AuthSession,
    bucket_id: u64,
    target: &StreamBlobTarget<'_>,
  ) -> S3Result<(u64, ScopedBlobCoord, ObjKey)> {
    let blob_id = self.plane.alloc_global(b"s3_blob").await?;
    let coord = match target {
      StreamBlobTarget::Object { key } => {
        ScopedBlobCoord::new(session.tenant_id, bucket_id, BLOB_KIND_OBJECT, key, blob_id)
      }
      StreamBlobTarget::Part {
        upload_id,
        part_number,
      } => {
        let uid_str = format_upload_id(*upload_id);
        ScopedBlobCoord::new(
          session.tenant_id,
          bucket_id,
          BLOB_KIND_PART,
          &format!("{uid_str}/{part_number}"),
          blob_id,
        )
      }
    };
    let ok = coord.to_obj_key()?;
    Ok((blob_id, coord, ok))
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
      cipher,
      sse_alg,
      kms_key_id,
      content_type,
      max_body_len,
      quota: quota_ctx,
    } = req;
    let mut digest_acc = PayloadDigestAcc::from_ctx(ctx)?;
    let declared_len = payload.declared_plain_len();
    if let (Some(limit), Some(d)) = (max_body_len, declared_len)
      && d > limit
    {
      return Err(S3Error::new(
        S3ErrCode::EntityTooLarge,
        "Your proposed upload exceeds the maximum allowed size",
      ));
    }
    // Reserve declared-length quota before confirming `100 Continue` or reading body bytes.
    let mut pre_quota_guard = match (&quota_ctx, declared_len) {
      (Some(qctx), Some(d)) => self.reserve_stream_quota(qctx, d).await?,
      _ => None,
    };
    ctx.send_continue().await.map_err(|err| {
      S3Error::new(
        S3ErrCode::InvalidRequest,
        format!("failed sending 100-continue response: {err}"),
      )
    })?;

    let inline_cap = usize::try_from(INLINE_MAX_BYTE).unwrap_or(16 * 1024);

    let mut head_buf = Vec::new();
    let mut reached_eof = false;
    while head_buf.len() <= inline_cap {
      match payload.next_plain_chunk().await? {
        Some(chunk) => head_buf.extend_from_slice(chunk.as_slice()),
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
      let (etag, checksum) = digest_acc.finish()?;
      let quota_guard = if pre_quota_guard.is_some() {
        pre_quota_guard.take()
      } else if let Some(qctx) = &quota_ctx {
        self.reserve_stream_quota(qctx, plain_size).await?
      } else {
        None
      };

      if let Some((enc_key, aad)) = cipher {
        let sealed = seal_sse_c_chunked(enc_key, aad, &head_buf)?;
        let crc = crc32c(&sealed);
        let stored_size = sealed.len() as u64;
        if stored_size <= INLINE_MAX_BYTE {
          return Ok(IngestedPayload::Inline {
            data: sealed,
            crc32c: crc,
            plain_size,
            stored_size,
            etag,
            checksum,
            quota_guard,
          });
        }
        let (blob_id, coord, ok) = self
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
          coord,
          obj_key: ok,
          crc32c: vcrc,
          plain_size,
          stored_size,
          etag,
          checksum,
          quota_guard,
        });
      }

      let crc = crc32c(&head_buf);
      return Ok(IngestedPayload::Inline {
        data: head_buf,
        crc32c: crc,
        plain_size,
        stored_size: plain_size,
        etag,
        checksum,
        quota_guard,
      });
    }

    if cipher.is_some() && declared_len.is_none() && matches!(target, StreamBlobTarget::Part { .. })
    {
      return Err(S3Error::new(
        S3ErrCode::InvalidRequest,
        "Content-Length or x-amz-decoded-content-length is required for streaming encrypted multipart parts",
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

    let (blob_id, coord, ok) = self
      .alloc_stream_obj_key(session, bucket_id, &target)
      .await?;

    let stream_res = if let Some((enc_key, aad)) = cipher {
      if let Some(plain_len) = declared_len {
        self
          .stream_ssec_into_obj(
            SsecStreamWriteReq {
              ok: &ok,
              key: enc_key,
              aad,
              plain_len,
              head_buf,
            },
            payload,
            digest_acc,
          )
          .await
      } else {
        let obj_key = match target {
          StreamBlobTarget::Object { key } => key,
          StreamBlobTarget::Part { .. } => "",
        };
        let stream_tag = format!("stream-{blob_id:016x}");
        self
          .stream_ssec_unknown_len_into_obj(
            StreamMpWriteReq {
              ok: &ok,
              bucket_id,
              obj_key,
              key: enc_key,
              sse_alg,
              kms_key_id,
              stream_tag: &stream_tag,
              head_buf,
            },
            payload,
            digest_acc,
          )
          .await
      }
    } else {
      self
        .stream_plain_into_obj(
          &ok,
          declared_len,
          content_type,
          head_buf,
          payload,
          digest_acc,
        )
        .await
    };

    let (crc32c, plain_size, stored_size, etag, checksum) = match stream_res {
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
      coord,
      obj_key: ok,
      crc32c,
      plain_size,
      stored_size,
      etag,
      checksum,
      quota_guard,
    })
  }

  async fn stream_plain_into_obj(
    &self,
    ok: &ObjKey,
    declared_len: Option<u64>,
    content_type: &str,
    head_buf: Vec<u8>,
    payload: ReqPayloadStream,
    digest_acc: PayloadDigestAcc,
  ) -> S3Result<StreamWriteParts> {
    let cond = put_cond_for_payload(false, content_type);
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
            let slice = chunk.as_slice();
            let new_len = *len_cell.borrow() + slice.len() as u64;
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
              acc.update(slice);
            }
            crc_cell.borrow_mut().update(slice);
            Ok(Some(chunk.into_vec()))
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
    verify_stream_meta_and_digest(&meta, crc, plain_size, plain_size, digest_cell)
  }

  async fn stream_ssec_into_obj(
    &self,
    req: SsecStreamWriteReq<'_>,
    payload: ReqPayloadStream,
    mut digest_acc: PayloadDigestAcc,
  ) -> S3Result<StreamWriteParts> {
    let SsecStreamWriteReq {
      ok,
      key,
      aad,
      plain_len,
      head_buf,
    } = req;
    let expected_stored = chunked_sealed_total_len(plain_len, SSEC_CHUNK_BYTE as u32)?;
    let cond = put_cond_for_payload(true, "");
    let init = StreamPutInit::new(ok.clone(), cond).with_checksum_alg(ChecksumAlg::Crc32c);

    let mut coalescer_init = ChunkCoalescer::new(ChunkCfg::default(), Some((key, aad)), plain_len)
      .map_err(map_chunk_err)?;
    if !head_buf.is_empty() {
      digest_acc.update(&head_buf);
      coalescer_init
        .push_owned_chunk(head_buf)
        .map_err(map_chunk_err)?;
    }
    let payload_cell = RefCell::new(Some(payload));
    let digest_cell = RefCell::new(Some(digest_acc));
    let coalescer = RefCell::new(coalescer_init);
    let err_cell: RefCell<Option<S3Error>> = RefCell::new(None);

    let put_res = self
      .obj
      .put_stream(init, || async {
        loop {
          if let Some(chunk) = coalescer.borrow_mut().pop_ready_chunk() {
            return Ok(Some(chunk));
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
              *err_cell.borrow_mut() = Some(s3_err);
              return Err(ObjErr::Backend(msg.into()));
            }
          }
          let Some(mut src) = payload_cell.borrow_mut().take() else {
            return Err(ObjErr::Cancelled);
          };
          let res = src.next_plain_chunk().await;
          *payload_cell.borrow_mut() = Some(src);
          if let Err(err) = push_ssec_chunk_step(res, plain_len, &coalescer, &digest_cell) {
            *err_cell.borrow_mut() = Some(err);
            return Err(ObjErr::Cancelled);
          }
        }
      })
      .await;

    if let Some(err) = err_cell.into_inner() {
      return Err(err);
    }
    let meta = put_res?;
    let stats = coalescer.into_inner().into_stats();
    if stats.plain_total != plain_len {
      return Err(S3Error::new(
        S3ErrCode::InvalidArgument,
        "encrypted payload size does not match declared Content-Length",
      ));
    }
    verify_stream_meta_and_digest(&meta, stats.crc32c, plain_len, expected_stored, digest_cell)
  }
}

fn push_ssec_chunk_step(
  res: S3Result<Option<PayloadChunk>>,
  plain_len: u64,
  coalescer: &RefCell<ChunkCoalescer>,
  digest_cell: &RefCell<Option<PayloadDigestAcc>>,
) -> S3Result<()> {
  match res? {
    Some(chunk) => {
      let mut co = coalescer.borrow_mut();
      if co.queued_plain_total().saturating_add(chunk.len() as u64) > plain_len {
        return Err(S3Error::new(
          S3ErrCode::InvalidArgument,
          "encrypted payload exceeds declared Content-Length",
        ));
      }
      if let Some(acc) = digest_cell.borrow_mut().as_mut() {
        acc.update(chunk.as_slice());
      }
      match chunk {
        PayloadChunk::Owned(v) => co.push_owned_chunk(v).map_err(map_chunk_err),
        PayloadChunk::Local(mut buf) => {
          let consumed = co.push_plain_step(buf.as_slice()).map_err(map_chunk_err)?;
          if consumed < buf.len() {
            let tail = buf.split_off(consumed);
            co.push_owned_chunk(tail.as_slice().to_vec())
              .map_err(map_chunk_err)?;
          }
          Ok(())
        }
      }
    }
    None => coalescer.borrow_mut().finish().map_err(map_chunk_err),
  }
}

pub(crate) fn verify_stream_meta_and_digest(
  meta: &ObjMeta,
  crc: u32,
  plain_size: u64,
  expected_stored: u64,
  digest_cell: RefCell<Option<PayloadDigestAcc>>,
) -> S3Result<StreamWriteParts> {
  if meta.size_byte != expected_stored {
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
  Ok((crc, plain_size, expected_stored, etag, csum))
}
