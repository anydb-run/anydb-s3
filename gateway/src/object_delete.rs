//! S3 single and batch object deletion (`DeleteObject`, `DeleteObjects`) with versioning & Object Lock.

use anydb_obj_s3::{
  BucketEventReq, ObjectCurrentRecord, ObjectVersionRecord, Placement,
  key::{ObjKey as S3MetaKey, decode_obj_key, object_current_key, object_version_key},
  stage_bucket_event,
};
use anydb_spi_kv::{CdcSource, KeyRange, KeyVersion, KvErr, KvStore, KvTxn, ShardFence};
use anydb_spi_obj::{ObjKey, ObjStore, ObjStreamStore};
use anydb_spi_tenant::{AuthSession, CapMask};
use hio::srv::{Ctx, Response, StatusCode};
use ihash::{HashSet, HashSetExt};

use crate::{
  auth::{CAP_S3_DELETE, QueryParams, now_ms},
  bucket_cfg::BucketVersioningState,
  checksum::verify_content_md5,
  error::{S3ErrCode, S3Error, S3Result},
  meta::{
    GatewayTxnSink, ObjectExtraMeta, ObjectVersionMeta, S3Store, VersionListEntry,
    eval_auth_decision, extra_meta_key, format_version_id, format_version_id_for,
    object_version_range, push_unique_fence, version_list_key, version_meta_key,
  },
  object::{build_event_payload, validate_object_key},
  object_version::enforce_delete_lock,
  usage_ops::UsageDeltaSummary,
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
  xml::{DeletedXmlEntry, parse_delete_xml, render_delete_objects},
};

#[derive(Default)]
struct DeleteOutcome {
  deleted_version_id: Option<String>,
  delete_marker: bool,
  delete_marker_version_id: Option<String>,
  delta: UsageDeltaSummary,
}

struct DeleteCtx<'a> {
  versioning: BucketVersioningState,
  bucket_id: u64,
  bucket: &'a str,
  key: &'a str,
  version_id: Option<&'a str>,
  bypass_governance: bool,
  now: u64,
  session: &'a AuthSession,
}

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Store<B, O, S, L>
{
  async fn next_live_version_row(
    &self,
    txn: &B::Txn,
    bucket_id: u64,
    key: &str,
    deleted_vks: &HashSet<Vec<u8>>,
  ) -> S3Result<Option<(Vec<u8>, ObjectVersionRecord, ObjectVersionMeta)>> {
    let (mut lower, ve) = object_version_range(bucket_id, key);
    loop {
      if lower >= ve {
        return Ok(None);
      }
      let batch = txn
        .scan(&KeyRange::forward(lower, ve.clone(), 16), None)
        .await?;
      if batch.is_empty() {
        return Ok(None);
      }
      let batch_len = batch.len();
      let mut last_key = Vec::new();
      for pair in batch {
        last_key = pair.key.clone();
        if deleted_vks.contains(&pair.key) {
          continue;
        }
        let S3MetaKey::ObjectVersion {
          hlc_physical_ms,
          hlc_logical,
          seq,
          ..
        } = decode_obj_key(&pair.key)
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectVersion key"))?
        else {
          return Err(S3Error::new(
            S3ErrCode::InternalError,
            "unexpected key subdomain in object_version_range",
          ));
        };
        let ver: ObjectVersionRecord = icode::decode(&pair.val)
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectVersionRecord"))?;
        let cand_vid = format_version_id(hlc_physical_ms, seq);
        for vid in [cand_vid.as_str(), "null"] {
          if let Some(vm_raw) = txn
            .get(&version_meta_key(bucket_id, key, vid), None)
            .await?
          {
            let vm: ObjectVersionMeta = icode::decode(&vm_raw)
              .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectVersionMeta"))?;
            if vm.hlc_ms == hlc_physical_ms && vm.hlc_logical == hlc_logical && vm.seq == seq {
              return Ok(Some((pair.key, ver, vm)));
            }
          }
        }
      }
      if batch_len < 16 {
        return Ok(None);
      }
      last_key.push(0);
      lower = last_key;
    }
  }

  async fn delete_single_in_txn(
    &self,
    txn: &mut B::Txn,
    fence_li: &mut Vec<ShardFence>,
    deleted_vks: &mut HashSet<Vec<u8>>,
    orphan_li: &mut Vec<ObjKey>,
    spec: DeleteCtx<'_>,
  ) -> S3Result<DeleteOutcome> {
    let kv = self.plane.store();
    let cur_key = object_current_key(spec.bucket_id, spec.key);
    let ex_key = extra_meta_key(spec.bucket_id, spec.key);

    if let Some(vid) = spec.version_id {
      let vm_key = version_meta_key(spec.bucket_id, spec.key, vid);
      let Some(vm_raw) = txn.get(&vm_key, None).await? else {
        return Ok(DeleteOutcome::default());
      };
      let vm: ObjectVersionMeta = icode::decode(&vm_raw)
        .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectVersionMeta"))?;
      if !vm.is_delete_marker() {
        enforce_delete_lock(spec.bypass_governance, vm.extra.as_ref(), spec.now)?;
      }
      let vk = object_version_key(spec.bucket_id, spec.key, vm.hlc_ms, vm.hlc_logical, vm.seq);
      let vlk = version_list_key(spec.bucket_id, spec.key, vm.hlc_ms, vm.hlc_logical, vm.seq);
      let latest_before = self
        .next_live_version_row(txn, spec.bucket_id, spec.key, deleted_vks)
        .await?;
      let was_latest = latest_before.as_ref().is_some_and(|(k, ..)| k == &vk);

      push_unique_fence(kv, fence_li, &vk)?;
      let mut deleted_size = 0u64;
      if let Some(vraw) = txn.get(&vk, None).await? {
        let ver: ObjectVersionRecord = icode::decode(&vraw)
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectVersionRecord"))?;
        if !vm.is_delete_marker() {
          deleted_size = ver.size_byte;
        }
        if let Some(ok) = self
          .dec_blob_ref_in_txn(txn, fence_li, ver.blob_ref.as_ref())
          .await?
        {
          orphan_li.push(ok);
        }
        txn.delete(vk.clone())?;
      }
      push_unique_fence(kv, fence_li, &vlk)?;
      txn.delete(vlk)?;
      deleted_vks.insert(vk);
      push_unique_fence(kv, fence_li, &vm_key)?;
      txn.delete(vm_key)?;

      if was_latest {
        let next_live = self
          .next_live_version_row(txn, spec.bucket_id, spec.key, deleted_vks)
          .await?;
        push_unique_fence(kv, fence_li, &cur_key)?;
        push_unique_fence(kv, fence_li, &ex_key)?;
        match next_live {
          Some((_, next_ver, mut next_vm)) if !next_vm.is_delete_marker() => {
            let next_extra = next_vm.take_hydrated_extra();
            let promoted = ObjectCurrentRecord {
              version_seq: next_vm.seq,
              size_byte: next_ver.size_byte,
              etag: next_ver.etag,
              multipart_parts: next_ver.multipart_parts,
              placement: next_ver.placement,
              inline_data: next_ver.inline_data,
              blob_ref: next_ver.blob_ref,
              updated_ms: next_vm.hlc_ms,
              ext_flags: next_ver.ext_flags,
            };
            txn.put(cur_key, icode::encode(&promoted))?;
            txn.put(ex_key, icode::encode(&next_extra))?;
          }
          _ => {
            if txn.get(&cur_key, None).await?.is_some() {
              txn.delete(cur_key)?;
            }
            if txn.get(&ex_key, None).await?.is_some() {
              txn.delete(ex_key)?;
            }
          }
        }
      }

      let mut sink = GatewayTxnSink::new(kv, txn, fence_li);
      let _ = stage_bucket_event(
        &self.plane,
        &mut sink,
        BucketEventReq {
          tenant_id: spec.session.tenant_id,
          bucket: spec.bucket,
          object_key: spec.key,
          event_kind: "delete",
          payload: build_event_payload(spec.bucket_id, spec.bucket, spec.key, "", deleted_size),
          ctx: &spec.session.trigger_ctx,
          commit_ts: spec.now,
        },
      )?;

      let delta = if vm.is_delete_marker() {
        UsageDeltaSummary::default()
      } else {
        let meta_unit = i64::try_from(spec.key.len())
          .unwrap_or(0)
          .saturating_add(64);
        UsageDeltaSummary {
          logical_bytes: -(i64::try_from(deleted_size).unwrap_or(i64::MAX)),
          obj_cnt: -1,
          meta_bytes: -meta_unit,
        }
      };

      let deleted_vid = format_version_id_for(vm.is_null_version(), vm.hlc_ms, vm.seq);
      return Ok(DeleteOutcome {
        deleted_version_id: Some(deleted_vid.clone()),
        delete_marker: vm.is_delete_marker(),
        delete_marker_version_id: vm.is_delete_marker().then_some(deleted_vid),
        delta,
      });
    }

    if spec.versioning == BucketVersioningState::Unversioned {
      let mut delta = UsageDeltaSummary::default();
      if let Some(raw) = txn.get(&cur_key, None).await? {
        let cur: ObjectCurrentRecord = icode::decode(&raw)
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectCurrentRecord"))?;
        let ex = match txn.get(&ex_key, None).await? {
          Some(eraw) => Some(
            icode::decode::<ObjectExtraMeta>(&eraw)
              .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectExtraMeta"))?,
          ),
          None => None,
        };
        enforce_delete_lock(spec.bypass_governance, ex.as_ref(), spec.now)?;
        let meta_unit = i64::try_from(spec.key.len())
          .unwrap_or(0)
          .saturating_add(64);
        delta = UsageDeltaSummary {
          logical_bytes: -(i64::try_from(cur.size_byte).unwrap_or(i64::MAX)),
          obj_cnt: -1,
          meta_bytes: -meta_unit,
        };
        if let Some(ok) = self
          .dec_blob_ref_in_txn(txn, fence_li, cur.blob_ref.as_ref())
          .await?
        {
          orphan_li.push(ok);
        }
        push_unique_fence(kv, fence_li, &cur_key)?;
        txn.delete(cur_key)?;
        push_unique_fence(kv, fence_li, &ex_key)?;
        txn.delete(ex_key)?;

        let null_vm_key = version_meta_key(spec.bucket_id, spec.key, "null");
        if let Some(vm_raw) = txn.get(&null_vm_key, None).await? {
          let vm: ObjectVersionMeta = icode::decode(&vm_raw)
            .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectVersionMeta"))?;
          let vk = object_version_key(spec.bucket_id, spec.key, vm.hlc_ms, vm.hlc_logical, vm.seq);
          push_unique_fence(kv, fence_li, &vk)?;
          if txn.get(&vk, None).await?.is_some() {
            txn.delete(vk.clone())?;
          }
          let vlk = version_list_key(spec.bucket_id, spec.key, vm.hlc_ms, vm.hlc_logical, vm.seq);
          push_unique_fence(kv, fence_li, &vlk)?;
          txn.delete(vlk)?;
          deleted_vks.insert(vk);
          push_unique_fence(kv, fence_li, &null_vm_key)?;
          txn.delete(null_vm_key)?;
        }

        let mut sink = GatewayTxnSink::new(kv, txn, fence_li);
        let _ = stage_bucket_event(
          &self.plane,
          &mut sink,
          BucketEventReq {
            tenant_id: spec.session.tenant_id,
            bucket: spec.bucket,
            object_key: spec.key,
            event_kind: "delete",
            payload: build_event_payload(spec.bucket_id, spec.bucket, spec.key, "", cur.size_byte),
            ctx: &spec.session.trigger_ctx,
            commit_ts: spec.now,
          },
        )?;
      }
      return Ok(DeleteOutcome {
        delta,
        ..DeleteOutcome::default()
      });
    }

    // Enabled or Suspended versioning: insert a delete marker and clear `ObjectCurrent`.
    let mut delta = UsageDeltaSummary::default();
    let mut prev_seq = 0u64;
    let mut prev_hlc = 0u64;
    let mut prev_logical = 0u32;
    if let Some((_, _, next_vm)) = self
      .next_live_version_row(txn, spec.bucket_id, spec.key, deleted_vks)
      .await?
    {
      prev_seq = next_vm.seq;
      prev_hlc = next_vm.hlc_ms;
      prev_logical = next_vm.hlc_logical;
    }
    if let Some(raw) = txn.get(&cur_key, None).await? {
      let cur: ObjectCurrentRecord = icode::decode(&raw)
        .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectCurrentRecord"))?;
      prev_seq = prev_seq.max(cur.version_seq);
      if cur.updated_ms > prev_hlc {
        prev_hlc = cur.updated_ms;
        prev_logical = 0;
      }
      push_unique_fence(kv, fence_li, &cur_key)?;
      txn.delete(cur_key)?;
    }
    if txn.get(&ex_key, None).await?.is_some() {
      push_unique_fence(kv, fence_li, &ex_key)?;
      txn.delete(ex_key)?;
    }

    if spec.versioning == BucketVersioningState::Suspended {
      let null_vm_key = version_meta_key(spec.bucket_id, spec.key, "null");
      if let Some(vm_raw) = txn.get(&null_vm_key, None).await? {
        let old_vm: ObjectVersionMeta = icode::decode(&vm_raw)
          .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectVersionMeta"))?;
        if !old_vm.is_delete_marker() {
          enforce_delete_lock(spec.bypass_governance, old_vm.extra.as_ref(), spec.now)?;
        }
        let old_vk = object_version_key(
          spec.bucket_id,
          spec.key,
          old_vm.hlc_ms,
          old_vm.hlc_logical,
          old_vm.seq,
        );
        push_unique_fence(kv, fence_li, &old_vk)?;
        if let Some(vraw) = txn.get(&old_vk, None).await? {
          let old_ver: ObjectVersionRecord = icode::decode(&vraw)
            .map_err(|_| S3Error::new(S3ErrCode::InternalError, "corrupt ObjectVersionRecord"))?;
          if !old_vm.is_delete_marker() {
            let meta_unit = i64::try_from(spec.key.len())
              .unwrap_or(0)
              .saturating_add(64);
            delta = UsageDeltaSummary {
              logical_bytes: -(i64::try_from(old_ver.size_byte).unwrap_or(i64::MAX)),
              obj_cnt: -1,
              meta_bytes: -meta_unit,
            };
          }
          if let Some(ok) = self
            .dec_blob_ref_in_txn(txn, fence_li, old_ver.blob_ref.as_ref())
            .await?
          {
            orphan_li.push(ok);
          }
        }
        txn.delete(old_vk.clone())?;
        let old_vlk = version_list_key(
          spec.bucket_id,
          spec.key,
          old_vm.hlc_ms,
          old_vm.hlc_logical,
          old_vm.seq,
        );
        push_unique_fence(kv, fence_li, &old_vlk)?;
        txn.delete(old_vlk)?;
        deleted_vks.insert(old_vk);
        push_unique_fence(kv, fence_li, &null_vm_key)?;
        txn.delete(null_vm_key)?;
      }
    }

    let (hlc_ms, hlc_logical) = if spec.now > prev_hlc {
      (spec.now, 0)
    } else {
      (prev_hlc, prev_logical.saturating_add(1))
    };
    let next_seq = prev_seq.saturating_add(1);
    let is_null_version = spec.versioning != BucketVersioningState::Enabled;
    let dm_vid = if is_null_version {
      String::from("null")
    } else {
      format_version_id(hlc_ms, next_seq)
    };
    let dm_ver = ObjectVersionRecord {
      size_byte: 0,
      etag: [0u8; 16],
      multipart_parts: 0,
      is_current: true,
      placement: Placement::Inline,
      inline_data: Vec::new(),
      blob_ref: None,
      ext_flags: 0,
    };
    let dm_vk = object_version_key(spec.bucket_id, spec.key, hlc_ms, hlc_logical, next_seq);
    push_unique_fence(kv, fence_li, &dm_vk)?;
    txn.put(dm_vk, icode::encode(&dm_ver))?;
    let dm_vlist = VersionListEntry {
      flags: VersionListEntry::pack_flags(true, is_null_version),
      size_byte: 0,
      etag: [0u8; 16],
      multipart_parts: 0,
    };
    let dm_vlk = version_list_key(spec.bucket_id, spec.key, hlc_ms, hlc_logical, next_seq);
    push_unique_fence(kv, fence_li, &dm_vlk)?;
    txn.put(dm_vlk, icode::encode(&dm_vlist))?;
    let dm_vm = ObjectVersionMeta {
      hlc_ms,
      hlc_logical,
      seq: next_seq,
      flags: ObjectVersionMeta::pack_flags(true, is_null_version),
      extra: None,
    };
    let dm_vm_key = version_meta_key(spec.bucket_id, spec.key, &dm_vid);
    push_unique_fence(kv, fence_li, &dm_vm_key)?;
    txn.put(dm_vm_key, icode::encode(&dm_vm))?;

    let mut sink = GatewayTxnSink::new(kv, txn, fence_li);
    let _ = stage_bucket_event(
      &self.plane,
      &mut sink,
      BucketEventReq {
        tenant_id: spec.session.tenant_id,
        bucket: spec.bucket,
        object_key: spec.key,
        event_kind: "delete",
        payload: build_event_payload(spec.bucket_id, spec.bucket, spec.key, "", 0),
        ctx: &spec.session.trigger_ctx,
        commit_ts: spec.now,
      },
    )?;

    Ok(DeleteOutcome {
      deleted_version_id: None,
      delete_marker: true,
      delete_marker_version_id: Some(dm_vid),
      delta,
    })
  }

  /// `DELETE /{bucket}/{key}[?versionId=...]`.
  pub async fn delete_object<G>(
    &self,
    ctx: &Ctx<G>,
    session: &AuthSession,
    bucket: &str,
    key: &str,
    query: &QueryParams,
  ) -> S3Result<Response> {
    validate_object_key(key)?;
    let version_id = query.get("versionId");
    let action = if version_id.is_some() {
      "s3:DeleteObjectVersion"
    } else {
      "s3:DeleteObject"
    };
    let bypass_governance = ctx
      .header("x-amz-bypass-governance-retention")
      .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let res = self
      .authorize_object_actions(
        session,
        bucket,
        key,
        action,
        bypass_governance.then_some("s3:BypassGovernanceRetention"),
        CapMask::from_raw(CAP_S3_DELETE),
      )
      .await?;
    let versioning = self.load_versioning_state(res.resource_id).await?;
    let now = now_ms();
    let kv = self.plane.store();

    let mut outcome = DeleteOutcome::default();
    let mut orphan_li = Vec::new();
    for attempt in 0..16_usize {
      let mut txn = kv.begin(None).await?;
      let mut fence_li = Vec::new();
      let mut deleted_vks = HashSet::new();
      orphan_li.clear();
      outcome = match self
        .delete_single_in_txn(
          &mut txn,
          &mut fence_li,
          &mut deleted_vks,
          &mut orphan_li,
          DeleteCtx {
            versioning,
            bucket_id: res.resource_id,
            bucket,
            key,
            version_id,
            bypass_governance,
            now,
            session,
          },
        )
        .await
      {
        Ok(o) => o,
        Err(err) => {
          let _ = txn.rollback().await;
          return Err(err);
        }
      };
      if !fence_li.is_empty() {
        match txn.commit(&fence_li, None).await {
          Ok(commit) => {
            self.record_delete_usage(
              session.tenant_id,
              &res,
              KeyVersion::new(commit.commit_ts),
              outcome.delta,
              now,
            );
            break;
          }
          Err(KvErr::Conflict) if attempt + 1 < 16 => continue,
          Err(err) => return Err(err.into()),
        }
      } else {
        txn.rollback().await?;
        break;
      }
    }
    if !orphan_li.is_empty() {
      self.delete_orphan_blobs(orphan_li).await;
    }

    let mut resp = Response::new(StatusCode::NO_CONTENT);
    if outcome.delete_marker {
      resp = resp.header("x-amz-delete-marker", "true");
    }
    if let Some(vid) = outcome
      .delete_marker_version_id
      .or(outcome.deleted_version_id)
    {
      resp = resp.header("x-amz-version-id", vid);
    }
    Ok(resp)
  }

  /// `POST /{bucket}?delete` — batch deletes up to 1000 keys/versions.
  pub async fn delete_objects<G>(
    &self,
    ctx: &Ctx<G>,
    session: &AuthSession,
    bucket: &str,
    body: &[u8],
  ) -> S3Result<Response> {
    verify_content_md5(ctx.header("content-md5"), body)?;
    let del_cap = CapMask::from_raw(CAP_S3_DELETE);
    let auth = self.prepare_bucket_auth(session, bucket, del_cap).await?;
    let res = auth.res;
    let req = parse_delete_xml(body)?;
    let versioning = self.load_versioning_state(res.resource_id).await?;
    let bypass_governance = ctx
      .header("x-amz-bypass-governance-retention")
      .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let session_has_cap = session.cap_mask.contains(del_cap);

    let mut allowed_targets = Vec::with_capacity(req.target_li.len());
    let mut pre_err_li = Vec::new();
    for target in &req.target_li {
      validate_object_key(&target.key)?;
      let action = if target.version_id.is_some() {
        "s3:DeleteObjectVersion"
      } else {
        "s3:DeleteObject"
      };
      let decision = Self::evaluate_loaded_policy(
        auth.policy_ctx.as_ref(),
        session,
        bucket,
        action,
        Some(&target.key),
        None,
      );
      let mut permitted = eval_auth_decision(decision, auth.rbac_ok, session_has_cap);
      if permitted && bypass_governance {
        let bypass_decision = Self::evaluate_loaded_policy(
          auth.policy_ctx.as_ref(),
          session,
          bucket,
          "s3:BypassGovernanceRetention",
          Some(&target.key),
          None,
        );
        permitted = eval_auth_decision(bypass_decision, auth.rbac_ok, session_has_cap);
      }
      if permitted {
        allowed_targets.push(target);
      } else {
        pre_err_li.push((
          target.key.clone(),
          S3ErrCode::AccessDenied,
          String::from("Access Denied"),
        ));
      }
    }

    let kv = self.plane.store();
    let now = now_ms();

    let mut orphan_li = Vec::new();
    let mut deleted_li = Vec::with_capacity(allowed_targets.len());
    let mut err_li = pre_err_li.clone();
    if !allowed_targets.is_empty() {
      for attempt in 0..16_usize {
        let mut txn = kv.begin(None).await?;
        let mut fence_li = Vec::new();
        let mut deleted_vks = HashSet::new();
        orphan_li.clear();
        deleted_li.clear();
        err_li.clone_from(&pre_err_li);
        let mut total_delta = UsageDeltaSummary::default();

        for target in &allowed_targets {
          match self
            .delete_single_in_txn(
              &mut txn,
              &mut fence_li,
              &mut deleted_vks,
              &mut orphan_li,
              DeleteCtx {
                versioning,
                bucket_id: res.resource_id,
                bucket,
                key: &target.key,
                version_id: target.version_id.as_deref(),
                bypass_governance,
                now,
                session,
              },
            )
            .await
          {
            Ok(outcome) => {
              total_delta.logical_bytes = total_delta
                .logical_bytes
                .saturating_add(outcome.delta.logical_bytes);
              total_delta.obj_cnt = total_delta.obj_cnt.saturating_add(outcome.delta.obj_cnt);
              total_delta.meta_bytes = total_delta
                .meta_bytes
                .saturating_add(outcome.delta.meta_bytes);
              deleted_li.push(DeletedXmlEntry {
                key: target.key.clone(),
                version_id: outcome.deleted_version_id,
                delete_marker: outcome.delete_marker,
                delete_marker_version_id: outcome.delete_marker_version_id,
              });
            }
            Err(err) => err_li.push((target.key.clone(), err.code(), err.message().to_owned())),
          }
        }
        if !fence_li.is_empty() {
          match txn.commit(&fence_li, None).await {
            Ok(commit) => {
              self.record_delete_usage(
                session.tenant_id,
                &res,
                KeyVersion::new(commit.commit_ts),
                total_delta,
                now,
              );
              break;
            }
            Err(KvErr::Conflict) if attempt + 1 < 16 => continue,
            Err(err) => return Err(err.into()),
          }
        } else {
          txn.rollback().await?;
          break;
        }
      }
    }
    self.delete_orphan_blobs(orphan_li).await;
    let xml = render_delete_objects(req.quiet, &deleted_li, &err_li);
    Ok(
      Response::new(StatusCode::OK)
        .header("content-type", "application/xml")
        .body(xml.into_bytes()),
    )
  }
}
