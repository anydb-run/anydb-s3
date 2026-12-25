//! S3 server-side `CopyObject` operation with versionId, SSE-C, tagging directive, and conditionals.

use anydb_obj_s3::{ObjectCurrentRecord, Placement, key::object_current_key, placement_for};
use anydb_spi_kv::{
  CdcSource, KeyVersion, KvErr, KvStore, KvTxn, LockMode, LockWaitPolicy, WriteCond,
};
use anydb_spi_obj::{ObjKey, ObjStore, ObjStreamStore};
use anydb_spi_tenant::{AuthSession, CapMask};
use anydb_spi_type::EngineId;
use crc32c_simd::crc32c;
use hio::srv::{Ctx, Response, StatusCode};

use crate::{
  auth::{CAP_S3_READ, CAP_S3_WRITE, QueryParams, now_ms, percent_decode},
  bucket_cfg::BucketVersioningState,
  checksum::{
    SSEC_CHUNK_BYTE, parse_sse_c_headers, seal_sse_c_chunked, ssec_chunked_total_len,
    ssec_object_aad, verify_ssec_object_headers,
  },
  error::{S3ErrCode, S3Error, S3Result},
  meta::{
    BlobEntry, DEFAULT_BUCKET_NS, ObjectExtraMeta, S3Store, blob_entry_key,
    bucket_lifecycle_lock_key, compute_etag_128, extra_meta_key, format_etag_str,
    push_unique_fence, scoped_obj_key,
  },
  object::{check_read_preconditions, check_write_preconditions, validate_object_key},
  object_version::{WriteObjectOutcome, WriteObjectSpec, extract_put_headers},
  usage_ops::{WriteQuotaReq, WriteUsageCommit},
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
  xml::render_copy_object,
  xml_config::parse_tagging_header,
};

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Store<B, O, S, L>
{
  /// `PUT /{bucket}/{key}` with `x-amz-copy-source` — zero-copy or re-encrypted object copy.
  pub async fn copy_object<G>(
    &self,
    ctx: &Ctx<G>,
    session: &AuthSession,
    dst_bucket: &str,
    dst_key: &str,
    copy_source: &str,
  ) -> S3Result<Response> {
    validate_object_key(dst_key)?;
    let (src_bucket, src_key, src_ver) = parse_copy_source(copy_source)?;
    validate_object_key(&src_key)?;
    let src_action = if src_ver.is_some() {
      "s3:GetObjectVersion"
    } else {
      "s3:GetObject"
    };
    let src_res = self
      .authorize_object(
        session,
        &src_bucket,
        &src_key,
        src_action,
        CapMask::from_raw(CAP_S3_READ),
      )
      .await?;
    let dst_res = self
      .authorize_object(
        session,
        dst_bucket,
        dst_key,
        "s3:PutObject",
        CapMask::from_raw(CAP_S3_WRITE),
      )
      .await?;

    let Some((src_cur, src_ex_opt, src_is_dm)) = self
      .load_object_by_version(src_res.resource_id, &src_key, src_ver.as_deref())
      .await?
    else {
      return Err(S3Error::new(
        S3ErrCode::NoSuchKey,
        "copy source object does not exist",
      ));
    };
    if src_is_dm {
      return Err(S3Error::new(
        S3ErrCode::InvalidRequest,
        "cannot copy from a delete marker",
      ));
    }

    let src_ssec = parse_sse_c_headers(ctx, true)?;
    verify_ssec_object_headers(
      src_ssec.as_ref(),
      src_ex_opt.as_ref().map_or("", |e| e.sse_c_alg.as_str()),
      src_ex_opt.as_ref().map_or("", |e| e.sse_c_key_md5.as_str()),
      true,
    )?;

    let src_etag = src_ex_opt.as_ref().map_or_else(
      || format!("{:016x}", src_cur.etag),
      ObjectExtraMeta::etag_str,
    );
    if let Some(resp) = check_read_preconditions(ctx, &src_etag, src_cur.updated_ms, true)? {
      return Ok(resp);
    }

    let dst_if_match = ctx.header("if-match");
    let dst_if_none = ctx.header("if-none-match");
    let replace_meta = ctx
      .header("x-amz-metadata-directive")
      .is_some_and(|v| v.eq_ignore_ascii_case("REPLACE"));
    let replace_tags = ctx
      .header("x-amz-tagging-directive")
      .is_some_and(|v| v.eq_ignore_ascii_case("REPLACE"));

    let (dst_ver_state, dst_lock_cfg, dst_enc_cfg) =
      self.load_bucket_write_cfgs(dst_res.resource_id).await?;
    let now = now_ms();
    let dst_hdrs = extract_put_headers(ctx, dst_lock_cfg.as_ref(), dst_enc_cfg.as_ref(), now)?;

    let dst_existing = if dst_ver_state != BucketVersioningState::Enabled
      || dst_if_match.is_some()
      || dst_if_none.is_some()
    {
      self
        .load_current_object(dst_res.resource_id, dst_key)
        .await?
    } else {
      None
    };

    let quota_guard = self
      .reserve_object_write_quota(WriteQuotaReq {
        session,
        res: &dst_res,
        versioning: dst_ver_state,
        key: dst_key,
        known_prev: Some(dst_existing.as_ref().map(|(c, _)| c)),
        new_size: src_cur.size_byte,
      })
      .await?;

    let needs_reencrypt = src_ssec.is_some() || dst_hdrs.sse_c.is_some();
    let mut new_ok_cleanup: Option<ObjKey> = None;
    let mut final_etag_hi = src_ex_opt.as_ref().map_or(src_cur.etag, |e| e.etag_hi);
    let mut final_etag_lo = src_ex_opt.as_ref().map_or(0, |e| e.etag_lo);

    let kv = self.plane.store();
    let dst_cur_key = object_current_key(dst_res.resource_id, dst_key);
    let commit_res: S3Result<(WriteObjectOutcome, KeyVersion)> = async {
      let (
        new_inline,
        new_blob_entry,
        final_size,
        final_crc,
        final_placement,
        sse_c_alg,
        sse_c_key_md5,
      ) = if needs_reencrypt {
        let mut source = self
          .prepare_reencrypt_source(
            src_res.resource_id,
            &src_key,
            &src_cur,
            src_ex_opt.as_ref(),
            src_ssec.as_ref(),
          )
          .await?;
        let p_size = src_cur.size_byte;
        let dst_stored_len = if dst_hdrs.sse_c.is_some() {
          ssec_chunked_total_len(p_size, SSEC_CHUNK_BYTE)
        } else {
          p_size
        };
        let plc = placement_for(dst_stored_len, false);
        let (alg, md5) = if let Some(dk) = &dst_hdrs.sse_c {
          (String::from("AES256"), dk.key_md5_b64.clone())
        } else {
          (String::new(), String::new())
        };
        if plc == Placement::Inline {
          let mut plain = Vec::with_capacity(usize::try_from(p_size).unwrap_or(0));
          while let Some(chunk) = source.next_plain_chunk(&self.obj).await? {
            plain.extend_from_slice(&chunk);
          }
          let (ehi, elo) = compute_etag_128(&plain);
          final_etag_hi = ehi;
          final_etag_lo = elo;
          let stored = if let Some(dk) = &dst_hdrs.sse_c {
            seal_sse_c_chunked(
              &dk.key,
              &ssec_object_aad(dst_res.resource_id, dst_key),
              &plain,
            )?
          } else {
            plain
          };
          let scrc = crc32c(&stored);
          (stored, None, p_size, scrc, plc, alg, md5)
        } else {
          let bid = self.plane.alloc_global(b"s3_blob").await?;
          let ok = scoped_obj_key(session.tenant_id, dst_res.resource_id, "o", dst_key, bid)?;
          new_ok_cleanup = Some(ok.clone());
          let ((ehi, elo), vcrc, stored_len) = self
            .stream_reencrypt_to_obj(
              source,
              &ok,
              dst_hdrs.sse_c.as_ref(),
              dst_res.resource_id,
              dst_key,
              p_size,
            )
            .await?;
          final_etag_hi = ehi;
          final_etag_lo = elo;
          let entry = BlobEntry {
            blob_id: bid,
            obj_key: ok.as_str().to_owned(),
            ref_cnt: 1,
            crc32c: vcrc,
            size_byte: stored_len,
          };
          (Vec::new(), Some(entry), p_size, vcrc, plc, alg, md5)
        }
      } else {
        (
          src_cur.inline_data.clone(),
          None,
          src_cur.size_byte,
          src_ex_opt.as_ref().map_or(0, |e| e.crc32c),
          src_cur.placement,
          String::new(),
          String::new(),
        )
      };

      let lock_key = bucket_lifecycle_lock_key(dst_res.resource_id);
      let mut out_commit = None;
      for attempt in 0..16_usize {
        let mut txn = kv.begin(None).await?;
        txn
          .lock_keys(
            &[lock_key.as_slice()],
            LockMode::Shared,
            LockWaitPolicy::Block,
            None,
          )
          .await?;
        if self
          .plane
          .resource_by_name(
            session.tenant_id,
            DEFAULT_BUCKET_NS,
            EngineId::S3.get(),
            dst_bucket,
          )
          .await?
          .is_none()
        {
          let _ = txn.rollback().await;
          return Err(S3Error::new(
            S3ErrCode::NoSuchBucket,
            "destination bucket does not exist",
          ));
        }
        let mut fence_li = Vec::new();
        let prev_dst = match txn.get(&dst_cur_key, None).await? {
          Some(raw) => Some(icode::decode::<ObjectCurrentRecord>(&raw).map_err(|_| {
            S3Error::new(S3ErrCode::InternalError, "corrupt dest ObjectCurrentRecord")
          })?),
          None => None,
        };
        let prev_dst_ex =
          match txn
            .get(&extra_meta_key(dst_res.resource_id, dst_key), None)
            .await?
          {
            Some(raw) => Some(icode::decode::<ObjectExtraMeta>(&raw).map_err(|_| {
              S3Error::new(S3ErrCode::InternalError, "corrupt dest ObjectExtraMeta")
            })?),
            None => None,
          };
        let prev_pair = prev_dst.as_ref().map(|c| (c.clone(), prev_dst_ex));
        if let Err(err) = check_write_preconditions(prev_pair.as_ref(), dst_if_match, dst_if_none) {
          let _ = txn.rollback().await;
          return Err(err);
        }

        if !needs_reencrypt && let Some(bref) = &src_cur.blob_ref {
          let bkey = blob_entry_key(bref.blob_id);
          let raw_entry = txn
            .get(&bkey, None)
            .await?
            .ok_or_else(|| S3Error::new(S3ErrCode::NoSuchKey, "source blob reference missing"))?;
          let mut entry: BlobEntry = icode::decode(&raw_entry)
            .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt BlobEntry"))?;
          entry.ref_cnt = entry.ref_cnt.saturating_add(1);
          push_unique_fence(kv, &mut fence_li, &bkey)?;
          txn.put(bkey, icode::encode(&entry))?;
        }

        let mut dst_extra = if replace_meta {
          ObjectExtraMeta {
            content_type: dst_hdrs.content_type.clone(),
            user_meta: dst_hdrs.user_meta.clone(),
            cache_control: dst_hdrs.cache_control.clone(),
            content_disposition: dst_hdrs.content_disposition.clone(),
            content_encoding: dst_hdrs.content_encoding.clone(),
            content_language: dst_hdrs.content_language.clone(),
            expires: dst_hdrs.expires.clone(),
            ..ObjectExtraMeta::default()
          }
        } else if let Some(ex) = &src_ex_opt {
          ex.clone()
        } else {
          ObjectExtraMeta {
            content_type: String::from("application/octet-stream"),
            ..ObjectExtraMeta::default()
          }
        };
        dst_extra.etag_hi = final_etag_hi;
        dst_extra.etag_lo = final_etag_lo;
        dst_extra.multipart_parts = if needs_reencrypt {
          0
        } else {
          src_ex_opt.as_ref().map_or(0, |e| e.multipart_parts)
        };
        dst_extra.crc32c = final_crc;
        dst_extra.obj_key = if needs_reencrypt {
          new_blob_entry
            .as_ref()
            .map_or_else(String::new, |e| e.obj_key.clone())
        } else {
          src_ex_opt
            .as_ref()
            .map_or_else(String::new, |e| e.obj_key.clone())
        };
        dst_extra.sse_alg = dst_hdrs.sse_alg.clone();
        dst_extra.sse_kms_key_id = dst_hdrs.sse_kms_key_id.clone();
        dst_extra.sse_c_alg = sse_c_alg.clone();
        dst_extra.sse_c_key_md5 = sse_c_key_md5.clone();
        dst_extra.retention_mode = dst_hdrs.retention_mode;
        dst_extra.retain_until_ms = dst_hdrs.retain_until_ms;
        dst_extra.legal_hold = dst_hdrs.legal_hold;
        dst_extra.size_byte = final_size;
        dst_extra.updated_ms = now;
        if replace_tags {
          dst_extra.tags = match ctx.header("x-amz-tagging") {
            Some(raw) => parse_tagging_header(raw)?,
            None => Vec::new(),
          };
        }

        let final_etag_str = format_etag_str(
          dst_extra.etag_hi,
          dst_extra.etag_lo,
          dst_extra.multipart_parts,
        );
        let (blob_ref, new_blob_for_write) = if needs_reencrypt {
          let br = new_blob_entry.as_ref().map(|entry| anydb_obj_s3::BlobRef {
            blob_id: entry.blob_id,
            pack_id: 0,
            offset: 0,
            len: entry.size_byte,
            packed: false,
          });
          (br, new_blob_entry.clone())
        } else {
          (src_cur.blob_ref.clone(), None)
        };
        let out = self
          .write_object_records_in_txn(
            &mut txn,
            &mut fence_li,
            WriteObjectSpec {
              versioning: dst_ver_state,
              bucket_id: dst_res.resource_id,
              bucket: dst_bucket,
              key: dst_key,
              now,
              size_byte: final_size,
              etag_hi: final_etag_hi,
              placement: final_placement,
              inline_data: new_inline.clone(),
              blob_ref,
              new_blob_entry: new_blob_for_write,
              extra_rec: dst_extra,
              prev_cur: prev_dst.as_ref(),
              write_cur_cond: WriteCond::None,
              session,
              event_kind: "put",
              etag_str: &final_etag_str,
            },
          )
          .await?;
        match txn.commit(&fence_li, None).await {
          Ok(commit) => {
            out_commit = Some((out, KeyVersion::new(commit.commit_ts)));
            break;
          }
          Err(KvErr::Conflict) if attempt + 1 < 16 => continue,
          Err(err) => return Err(S3Error::from(err)),
        }
      }
      out_commit.ok_or_else(|| {
        S3Error::new(
          S3ErrCode::ServiceUnavailable,
          "concurrent copy destination conflict",
        )
      })
    }
    .await;

    match commit_res {
      Ok((outcome, commit_ts)) => {
        let had_quota_guard = quota_guard.is_some();
        if let Some(guard) = quota_guard {
          guard.commit(
            outcome.delta.logical_bytes,
            outcome.delta.obj_cnt,
            self.quota.lease_spi().now_ms(),
          );
        }
        self.record_write_usage(WriteUsageCommit {
          tenant_id: session.tenant_id,
          res: &dst_res,
          commit_ts,
          delta: outcome.delta,
          ingress_bytes: 0,
          now_ms: now,
          had_quota_guard,
        });
        if !outcome.orphan_blobs.is_empty() {
          self.delete_orphan_blobs(outcome.orphan_blobs).await;
        }
        let etag_out = format_etag_str(
          final_etag_hi,
          final_etag_lo,
          if needs_reencrypt {
            0
          } else {
            src_ex_opt.as_ref().map_or(0, |e| e.multipart_parts)
          },
        );
        let xml = render_copy_object(now, &etag_out);
        let mut resp = Response::new(StatusCode::OK)
          .header("content-type", "application/xml")
          .header("etag", format!("\"{etag_out}\""))
          .body(xml.into_bytes());
        if !outcome.version_id.is_empty() {
          resp = resp.header("x-amz-version-id", outcome.version_id);
        }
        if let Some(sv) = src_ex_opt.as_ref().filter(|e| !e.version_id.is_empty()) {
          resp = resp.header("x-amz-copy-source-version-id", sv.version_id.clone());
        }
        Ok(resp)
      }
      Err(err) => {
        if let Some(ok) = new_ok_cleanup {
          self.delete_orphan_blobs(vec![ok]).await;
        }
        Err(err)
      }
    }
  }
}

pub(crate) fn parse_copy_source(raw: &str) -> S3Result<(String, String, Option<String>)> {
  let (no_query, query_part) = match raw.split_once('?') {
    Some((p, q)) => (p, Some(q)),
    None => (raw, None),
  };
  let version_id = if let Some(q) = query_part {
    QueryParams::parse(q)?.get("versionId").map(str::to_owned)
  } else {
    None
  };
  let trimmed = no_query.strip_prefix('/').unwrap_or(no_query);
  let Some((b_raw, k_raw)) = trimmed.split_once('/') else {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "x-amz-copy-source must be /{bucket}/{key}",
    ));
  };
  if b_raw.is_empty() || k_raw.is_empty() {
    return Err(S3Error::new(
      S3ErrCode::InvalidArgument,
      "invalid x-amz-copy-source",
    ));
  }
  Ok((percent_decode(b_raw)?, percent_decode(k_raw)?, version_id))
}
