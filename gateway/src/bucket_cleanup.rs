//! Bounded, cooperatively cancellable post-commit cleanup and retired-bucket sweeping for `S3Store`.

use core::{
  cell::{Cell, RefCell},
  fmt::Arguments,
  future::Future,
};

use anydb_spi_kv::{CdcSource, KeyRange, KvPair, KvStore, KvTxn};
use anydb_spi_obj::{DeleteCond, ObjErr, ObjStore, ObjStreamStore};

use crate::{
  bucket_cfg::CFG_CORS_ROUTE,
  error::{S3Error, S3Result},
  meta::{
    MultipartPartRecord, MultipartUploadRecord, S3Store, bucket_cfg_key, bucket_cfg_range,
    cleanup_bucket_all_range, cleanup_bucket_key, cleanup_upload_all_range,
    cleanup_upload_bucket_range, cors_route_key, decode_cleanup_bucket_key,
    decode_cleanup_upload_key, decode_mp_upload_key, mp_part_range, mp_upload_bucket_range,
    mp_upload_index_bucket_range, mp_upload_index_key, push_unique_fence,
  },
  usage_quota::{S3QuotaLeaseSpi, S3UsageSink},
};

const DELETE_BATCH_LIMIT: usize = 256;
const SWEEP_MAX_PAGES_PER_ROUND: usize = 32;

const fn has_page_budget(rem_pages: &Cell<Option<usize>>) -> bool {
  match rem_pages.get() {
    Some(lim) => lim > 0,
    None => true,
  }
}

fn consume_page_budget(rem_pages: &Cell<Option<usize>>) {
  if let Some(lim) = rem_pages.get() {
    rem_pages.set(Some(lim.saturating_sub(1)));
  }
}

pub(crate) async fn commit_delete_keys<B: KvStore>(kv: &B, keys: Vec<Vec<u8>>) -> S3Result<()> {
  let mut txn = kv.begin(None).await?;
  let mut fence_li = Vec::new();
  for key in keys {
    push_unique_fence(kv, &mut fence_li, &key)?;
    txn.delete(key)?;
  }
  txn.commit(&fence_li, None).await?;
  Ok(())
}

impl<
  B: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
  S: S3UsageSink + 'static,
  L: S3QuotaLeaseSpi + 'static,
> S3Store<B, O, S, L>
{
  pub(crate) async fn delete_cleanup_marker(&self, key: &[u8]) -> S3Result<()> {
    commit_delete_keys(self.plane.store(), vec![key.to_vec()]).await
  }

  fn cursor_start(&self, idx: usize, base: Vec<u8>, end: &[u8]) -> Vec<u8> {
    match &self.sweep_cursors.borrow()[idx] {
      Some(saved) if saved > &base && saved.as_slice() < end => saved.clone(),
      _ => base,
    }
  }

  fn save_cursor(&self, idx: usize, next: Option<Vec<u8>>) {
    self.sweep_cursors.borrow_mut()[idx] = next;
  }

  async fn paginate_cleanup_pages<F, Fut, SFn>(
    &self,
    (mut start, end): (Vec<u8>, Vec<u8>),
    should_stop: &SFn,
    rem_pages: &Cell<Option<usize>>,
    cursor_idx: Option<usize>,
    mut on_pair: F,
  ) -> S3Result<(Option<Vec<u8>>, bool)>
  where
    F: FnMut(KvPair) -> Fut,
    Fut: Future<Output = S3Result<bool>>,
    SFn: Fn() -> bool,
  {
    let kv = self.plane.store();
    let set_cur = |next: Option<Vec<u8>>| {
      if let Some(idx) = cursor_idx {
        self.save_cursor(idx, next);
      }
    };
    while start < end {
      if should_stop() {
        set_cur(Some(start.clone()));
        return Ok((Some(start), true));
      }
      if !has_page_budget(rem_pages) {
        set_cur(Some(start.clone()));
        return Ok((Some(start), false));
      }
      set_cur(Some(start.clone()));
      let pairs = kv
        .scan(
          &KeyRange::forward(start, end.clone(), DELETE_BATCH_LIMIT),
          None,
          None,
        )
        .await?;
      consume_page_budget(rem_pages);
      if pairs.is_empty() {
        break;
      }
      let batch_len = pairs.len();
      let mut last_key = Vec::new();
      for pair in pairs {
        if should_stop() {
          set_cur(Some(pair.key.clone()));
          return Ok((Some(pair.key), true));
        }
        if !has_page_budget(rem_pages) {
          set_cur(Some(pair.key.clone()));
          return Ok((Some(pair.key), false));
        }
        last_key = pair.key.clone();
        if !on_pair(pair).await? {
          set_cur(Some(last_key.clone()));
          return Ok((Some(last_key), should_stop()));
        }
      }
      if batch_len < DELETE_BATCH_LIMIT {
        break;
      }
      last_key.push(0);
      start = last_key;
    }
    set_cur(None);
    Ok((None, false))
  }

  async fn finish_upload_cleanup<SFn: Fn() -> bool>(
    &self,
    key: &[u8],
    bid: u64,
    uid: u64,
    should_stop: &SFn,
    rem_pages: &Cell<Option<usize>>,
  ) -> S3Result<bool> {
    if !self
      .drain_multipart_parts_in_batches_with_stop(bid, uid, should_stop, rem_pages)
      .await?
    {
      return Ok(false);
    }
    self.delete_cleanup_marker(key).await?;
    Ok(true)
  }

  pub(crate) async fn cleanup_retired_bucket_with_stop<SFn: Fn() -> bool>(
    &self,
    bucket_id: u64,
    should_stop: &SFn,
    rem_pages: &Cell<Option<usize>>,
  ) -> S3Result<bool> {
    let kv = self.plane.store();
    loop {
      if should_stop() || !has_page_budget(rem_pages) {
        return Ok(false);
      }
      let (up_start, up_end) = mp_upload_bucket_range(bucket_id);
      let uploads = kv
        .scan(
          &KeyRange::forward(up_start, up_end, DELETE_BATCH_LIMIT),
          None,
          None,
        )
        .await?;
      consume_page_budget(rem_pages);
      if uploads.is_empty() {
        break;
      }
      let batch_len = uploads.len();
      for pair in uploads {
        if should_stop() {
          return Ok(false);
        }
        let (Ok(up), Some((_, uid))) = (
          icode::decode::<MultipartUploadRecord>(&pair.val),
          decode_mp_upload_key(&pair.key),
        ) else {
          log::warn!(
            "s3 discarding corrupt upload record during bucket retire: bucket={} key_len={}",
            bucket_id,
            pair.key.len()
          );
          commit_delete_keys(kv, vec![pair.key]).await?;
          continue;
        };
        if !self
          .drain_multipart_parts_in_batches_with_stop(bucket_id, uid, should_stop, rem_pages)
          .await?
        {
          return Ok(false);
        }
        let idx_key = mp_upload_index_key(bucket_id, &up.key, uid);
        commit_delete_keys(kv, vec![pair.key, idx_key]).await?;
      }
      if batch_len < DELETE_BATCH_LIMIT {
        break;
      }
    }
    self.cleanup_cors_route_for_bucket(bucket_id).await?;
    if !self
      .delete_range_in_batches_with_stop(
        mp_upload_index_bucket_range(bucket_id),
        should_stop,
        rem_pages,
      )
      .await?
      || !self
        .delete_range_in_batches_with_stop(bucket_cfg_range(bucket_id), should_stop, rem_pages)
        .await?
    {
      return Ok(false);
    }
    let (resume, stopped) = self
      .paginate_cleanup_pages(
        cleanup_upload_bucket_range(bucket_id),
        should_stop,
        rem_pages,
        None,
        |pair| async move {
          let Some((_, uid)) = decode_cleanup_upload_key(&pair.key) else {
            log::warn!(
              "s3 discarding corrupt upload cleanup marker during bucket retire: bucket={} key_len={}",
              bucket_id,
              pair.key.len()
            );
            self.delete_cleanup_marker(&pair.key).await?;
            return Ok(true);
          };
          self
            .finish_upload_cleanup(&pair.key, bucket_id, uid, should_stop, rem_pages)
            .await
        },
      )
      .await?;
    if stopped || resume.is_some() || should_stop() {
      return Ok(false);
    }
    self
      .delete_cleanup_marker(&cleanup_bucket_key(bucket_id))
      .await?;
    Ok(true)
  }

  /// Re-runs idempotent post-commit part and retired-bucket cleanups recorded in KV markers.
  pub async fn sweep_pending_cleanups(&self, bucket_id: Option<u64>) -> S3Result<usize> {
    self
      .sweep_pending_cleanups_with_stop(bucket_id, &|| false)
      .await
  }

  /// Runs bounded, cooperatively cancellable post-commit part and retired-bucket cleanups.
  pub(crate) async fn sweep_pending_cleanups_with_stop<SFn: Fn() -> bool>(
    &self,
    bucket_id: Option<u64>,
    should_stop: &SFn,
  ) -> S3Result<usize> {
    let kv = self.plane.store();
    let swept = Cell::new(0usize);
    let first_err: RefCell<Option<S3Error>> = RefCell::new(None);
    let record_err = |ctx: Arguments<'_>, err: S3Error| {
      log::warn!("s3 {ctx}: {}", err.message());
      let mut slot = first_err.borrow_mut();
      if slot.is_none() {
        *slot = Some(err);
      }
    };
    let discard_corrupt = |kind: &'static str, key: Vec<u8>| {
      log::warn!(
        "s3 discarding corrupt {kind} cleanup marker: key_len={}",
        key.len()
      );
      let record_err = &record_err;
      async move {
        if let Err(err) = self.delete_cleanup_marker(&key).await {
          record_err(
            format_args!("failed to discard corrupt {kind} cleanup marker"),
            err,
          );
        }
      }
    };

    let up_rem = Cell::new(Some(SWEEP_MAX_PAGES_PER_ROUND));
    let (up_start, up_end) = match bucket_id {
      Some(bid) => cleanup_upload_bucket_range(bid),
      None => cleanup_upload_all_range(),
    };
    let eff_up_start = if bucket_id.is_none() {
      self.cursor_start(0, up_start, &up_end)
    } else {
      up_start
    };
    let up_cursor = bucket_id.is_none().then_some(0);
    let _ = self
      .paginate_cleanup_pages(
        (eff_up_start, up_end),
        should_stop,
        &up_rem,
        up_cursor,
        |pair| {
          let swept = &swept;
          let record_err = &record_err;
          let discard_corrupt = &discard_corrupt;
          let up_rem = &up_rem;
          async move {
            match decode_cleanup_upload_key(&pair.key) {
              Some((bid, uid)) => {
                match self
                  .finish_upload_cleanup(&pair.key, bid, uid, should_stop, up_rem)
                  .await
                {
                  Ok(false) => return Ok(false),
                  Ok(true) => swept.set(swept.get() + 1),
                  Err(err) => record_err(
                    format_args!("sweep upload cleanup failed for bucket={bid} upload={uid}"),
                    err,
                  ),
                }
              }
              None => discard_corrupt("upload", pair.key).await,
            }
            Ok(true)
          }
        },
      )
      .await?;

    if !should_stop() {
      let bkt_rem = Cell::new(Some(SWEEP_MAX_PAGES_PER_ROUND));
      match bucket_id {
        Some(bid) => {
          if kv
            .get(&cleanup_bucket_key(bid), None, None)
            .await?
            .is_some()
          {
            match self
              .cleanup_retired_bucket_with_stop(bid, should_stop, &bkt_rem)
              .await
            {
              Ok(true) => swept.set(swept.get() + 1),
              Ok(false) => {}
              Err(err) => record_err(
                format_args!("sweep retired bucket cleanup failed for bucket={bid}"),
                err,
              ),
            }
          }
        }
        None => {
          let (bkt_start, bkt_end) = cleanup_bucket_all_range();
          let eff_bkt_start = self.cursor_start(1, bkt_start, &bkt_end);
          let _ = self
            .paginate_cleanup_pages(
              (eff_bkt_start, bkt_end),
              should_stop,
              &bkt_rem,
              Some(1),
              |pair| {
                let swept = &swept;
                let record_err = &record_err;
                let discard_corrupt = &discard_corrupt;
                let bkt_rem = &bkt_rem;
                async move {
                  match decode_cleanup_bucket_key(&pair.key) {
                    Some(bid) => match self
                      .cleanup_retired_bucket_with_stop(bid, should_stop, bkt_rem)
                      .await
                    {
                      Ok(true) => swept.set(swept.get() + 1),
                      Ok(false) => return Ok(!should_stop()),
                      Err(err) => record_err(
                        format_args!("sweep retired bucket cleanup failed for bucket={bid}"),
                        err,
                      ),
                    },
                    None => discard_corrupt("bucket", pair.key).await,
                  }
                  Ok(true)
                }
              },
            )
            .await?;
        }
      }
    }

    let done = swept.get();
    if done == 0
      && !should_stop()
      && let Some(err) = first_err.into_inner()
    {
      return Err(err);
    }
    Ok(done)
  }

  pub(crate) async fn drain_multipart_parts_in_batches(
    &self,
    bucket_id: u64,
    upload_id: u64,
  ) -> S3Result<()> {
    let _ = self
      .drain_multipart_parts_in_batches_with_stop(bucket_id, upload_id, &|| false, &Cell::new(None))
      .await?;
    Ok(())
  }

  pub(crate) async fn drain_multipart_parts_in_batches_with_stop<SFn: Fn() -> bool>(
    &self,
    bucket_id: u64,
    upload_id: u64,
    should_stop: &SFn,
    rem_pages: &Cell<Option<usize>>,
  ) -> S3Result<bool> {
    let kv = self.plane.store();
    let (ps, pe) = mp_part_range(bucket_id, upload_id);
    loop {
      if should_stop() || !has_page_budget(rem_pages) {
        return Ok(false);
      }
      let parts = kv
        .scan(
          &KeyRange::forward(ps.clone(), pe.clone(), DELETE_BATCH_LIMIT),
          None,
          None,
        )
        .await?;
      consume_page_budget(rem_pages);
      if parts.is_empty() {
        return Ok(true);
      }
      let batch_len = parts.len();
      // Delete part blobs before removing KV tracking rows so transient ObjStore errors keep cleanup recoverable.
      let mut del_keys = Vec::with_capacity(batch_len);
      for p in parts {
        if should_stop() {
          return Ok(false);
        }
        let Ok(part) = icode::decode::<MultipartPartRecord>(&p.val) else {
          log::warn!(
            "s3 discarding corrupt multipart part record: bucket={} upload={} key_len={}",
            bucket_id,
            upload_id,
            p.key.len()
          );
          del_keys.push(p.key);
          continue;
        };
        if let Some(coord) = part.blob_coord {
          let Ok(ok) = coord.to_obj_key() else {
            log::warn!(
              "s3 discarding multipart part with invalid blob_coord: bucket={} upload={} part={} ver={}",
              bucket_id,
              upload_id,
              part.part_number,
              coord.ver
            );
            del_keys.push(p.key);
            continue;
          };
          if let Err(err) = self.obj.delete(&ok, DeleteCond::any()).await
            && !matches!(err, ObjErr::NotFound)
          {
            return Err(err.into());
          }
        }
        del_keys.push(p.key);
      }
      commit_delete_keys(kv, del_keys).await?;
      if batch_len < DELETE_BATCH_LIMIT {
        return Ok(true);
      }
    }
  }

  async fn cleanup_cors_route_for_bucket(&self, bucket_id: u64) -> S3Result<()> {
    let kv = self.plane.store();
    let cfg_key = bucket_cfg_key(bucket_id, CFG_CORS_ROUTE);
    if let Some(raw) = kv.get(&cfg_key, None, None).await?
      && let Ok((tid, bucket_name)) = icode::decode::<(u64, String)>(&raw)
    {
      commit_delete_keys(kv, vec![cors_route_key(&bucket_name, tid)]).await?;
    }
    Ok(())
  }

  async fn delete_range_in_batches_with_stop<SFn: Fn() -> bool>(
    &self,
    (start, end): (Vec<u8>, Vec<u8>),
    should_stop: &SFn,
    rem_pages: &Cell<Option<usize>>,
  ) -> S3Result<bool> {
    let kv = self.plane.store();
    loop {
      if should_stop() || !has_page_budget(rem_pages) {
        return Ok(false);
      }
      let pairs = kv
        .scan(
          &KeyRange::forward(start.clone(), end.clone(), DELETE_BATCH_LIMIT),
          None,
          None,
        )
        .await?;
      consume_page_budget(rem_pages);
      if pairs.is_empty() {
        return Ok(true);
      }
      let batch_len = pairs.len();
      let keys = pairs.into_iter().map(|pair| pair.key).collect();
      commit_delete_keys(kv, keys).await?;
      if batch_len < DELETE_BATCH_LIMIT {
        return Ok(true);
      }
    }
  }
}
