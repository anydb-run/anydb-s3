//! Regression tests for AR92_05: bounded O(1) LRU policy cache with SHA-256 + length checks.

mod common;
#[path = "common/gw.rs"]
mod gw;

use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_s3_gateway::{CAP_S3_READ, S3ErrCode, S3Error, S3Store};
use anydb_spi_tenant::{AuthSession, CapMask, TriggerCtx};
use anydb_spi_type::{EngineId, PrincipalId, TenantId};
use anydb_tenant::TenantPlane;
use common::{send_signed, setup_tenant_owner};
use gw::{assert_s3_err, init_plane, ok_or_fail, start_gateway};

async fn init_store() -> (
  TenantPlane<MemKvStore>,
  S3Store<MemKvStore, MemObjStore>,
  TenantId,
  AuthSession,
  AuthSession,
) {
  let kv = MemKvStore::new();
  let obj = MemObjStore::new();
  let plane = init_plane(kv.clone()).await;
  let (tid, owner_sess, ..) =
    setup_tenant_owner(&plane, "ar92-05-mem", "ar9205mem", b"sec-ar92-05-mem").await;
  let reader = ok_or_fail(
    plane
      .create_principal(&owner_sess, "reader-mem", CapMask::from_raw(CAP_S3_READ))
      .await,
    "create reader principal",
  );
  let pid = ok_or_fail(
    PrincipalId::new(reader.principal_id).ok_or("zero reader pid"),
    "reader pid",
  );
  let reader_sess = AuthSession {
    tenant_id: tid,
    principal_id: pid,
    engine_id: EngineId::S3,
    cap_mask: CapMask::from_raw(CAP_S3_READ),
    trigger_ctx: TriggerCtx::new(0),
    is_system: false,
  };
  let store = ok_or_fail(S3Store::new(kv, obj), "create s3 store");
  (plane, store, tid, owner_sess, reader_sess)
}

fn build_padded_policy(
  pad_len: usize,
  id_suffix: &str,
  effect: &str,
  tid: u64,
  principal_id: u64,
  action: &str,
  resource: &str,
) -> String {
  let pad = "a".repeat(pad_len);
  format!(
    r#"{{"Id":"{pad}{id_suffix}","Version":"2012-10-17","Statement":[{{"Effect":"{effect}","Principal":{{"AWS":"arn:aws:iam::{tid}:user/{principal_id}"}},"Action":"{action}","Resource":"{resource}"}}]}}"#
  )
}

fn assert_head_outcome<T>(res: Result<T, S3Error>, expect_allow: bool, ctx: &str) {
  match (expect_allow, res) {
    (true, Ok(_)) => {}
    (true, Err(err)) => ok_or_fail(Err::<(), _>(err), ctx),
    (false, Ok(_)) => ok_or_fail(Err::<(), _>("unexpected Ok"), ctx),
    (false, Err(err)) => assert_eq!(err.code(), S3ErrCode::AccessDenied, "{ctx}: {err:?}"),
  }
}

#[hio::test]
async fn ar92_05_128_active_buckets_round_robin_enforced_without_thrashing() {
  let (_plane, store, tid, owner_sess, reader_sess) = init_store().await;
  let reader_pid = reader_sess.principal_id.get();

  for idx in 0..128usize {
    let bucket = format!("p128-{idx:03}");
    let effect = if idx.is_multiple_of(2) {
      "Allow"
    } else {
      "Deny"
    };
    let pad_len = if idx < 4 { 18_600 } else { 512 };
    let pol = build_padded_policy(
      pad_len,
      "",
      effect,
      tid.get(),
      reader_pid,
      "s3:ListBucket",
      &format!("arn:aws:s3:::{bucket}"),
    );

    ok_or_fail(
      store.create_bucket(&owner_sess, &bucket, false).await,
      "create bucket",
    );
    ok_or_fail(
      store
        .put_bucket_policy(&owner_sess, &bucket, pol.as_bytes())
        .await,
      "put bucket policy",
    );
  }

  for round in 0..8usize {
    for idx in 0..128usize {
      let bucket = format!("p128-{idx:03}");
      let res = store.head_bucket(&reader_sess, &bucket).await;
      assert_head_outcome(
        res,
        idx.is_multiple_of(2),
        &format!("round {round} bucket {idx}"),
      );
    }
  }
}

#[hio::test]
async fn ar92_05_lru_hotset_survives_cold_bucket_scan_above_capacity() {
  let (_plane, store, tid, owner_sess, reader_sess) = init_store().await;
  let reader_pid = reader_sess.principal_id.get();

  let hot_cnt = 16usize;
  let cold_cnt = 264usize;

  for idx in 0..hot_cnt {
    let bucket = format!("hot-{idx:02}");
    let effect = if idx.is_multiple_of(2) {
      "Allow"
    } else {
      "Deny"
    };
    let pol = build_padded_policy(
      1_024,
      "",
      effect,
      tid.get(),
      reader_pid,
      "s3:ListBucket",
      &format!("arn:aws:s3:::{bucket}"),
    );
    ok_or_fail(
      store.create_bucket(&owner_sess, &bucket, false).await,
      "create hot bucket",
    );
    ok_or_fail(
      store
        .put_bucket_policy(&owner_sess, &bucket, pol.as_bytes())
        .await,
      "put hot bucket policy",
    );
  }

  for idx in 0..cold_cnt {
    let bucket = format!("cold-{idx:03}");
    let effect = if idx.is_multiple_of(2) {
      "Allow"
    } else {
      "Deny"
    };
    let pol = build_padded_policy(
      64,
      "",
      effect,
      tid.get(),
      reader_pid,
      "s3:ListBucket",
      &format!("arn:aws:s3:::{bucket}"),
    );
    ok_or_fail(
      store.create_bucket(&owner_sess, &bucket, false).await,
      "create cold bucket",
    );
    ok_or_fail(
      store
        .put_bucket_policy(&owner_sess, &bucket, pol.as_bytes())
        .await,
      "put cold bucket policy",
    );
  }

  for batch in 0..4usize {
    for idx in 0..hot_cnt {
      let bucket = format!("hot-{idx:02}");
      let res = store.head_bucket(&reader_sess, &bucket).await;
      assert_head_outcome(
        res,
        idx.is_multiple_of(2),
        &format!("hot pre batch {batch} idx {idx}"),
      );
    }

    let start = batch * 66;
    for idx in start..(start + 66) {
      let bucket = format!("cold-{idx:03}");
      let res = store.head_bucket(&reader_sess, &bucket).await;
      assert_head_outcome(
        res,
        idx.is_multiple_of(2),
        &format!("cold batch {batch} idx {idx}"),
      );
    }
  }

  for idx in 0..hot_cnt {
    let bucket = format!("hot-{idx:02}");
    let res = store.head_bucket(&reader_sess, &bucket).await;
    assert_head_outcome(res, idx.is_multiple_of(2), &format!("hot post idx {idx}"));
  }
}

#[hio::test]
async fn ar92_05_policy_update_and_delete_zero_stale_window_and_equal_len_19kib_diff() {
  let kv = MemKvStore::new();
  let plane = init_plane(kv.clone()).await;
  let (tid, owner_sess, owner_ak, owner_sk) =
    setup_tenant_owner(&plane, "ar92-05c", "ar9205c", b"sec-ar92-05c").await;
  let owner_creds = (owner_ak.as_str(), owner_sk.as_slice());
  let owner_pid = owner_sess.principal_id.get();
  let (addr, host, stop, srv) = start_gateway(kv, None).await;

  assert_eq!(
    send_signed(addr, &host, "PUT", "/mut-bkt", owner_creds, &[], b"")
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/mut-bkt/obj",
      owner_creds,
      &[],
      b"payload"
    )
    .await
    .status,
    200
  );

  // `id_suffix` ("0" + "Deny" = 5B vs "" + "Allow" = 5B) keeps exact byte length identical
  // so only the SHA-256 fingerprint distinguishes the 19 KiB policy mutation at the tail.
  let p_deny = build_padded_policy(
    18_600,
    "0",
    "Deny",
    tid.get(),
    owner_pid,
    "s3:GetObject",
    "arn:aws:s3:::mut-bkt/*",
  );
  let p_allow = build_padded_policy(
    18_600,
    "",
    "Allow",
    tid.get(),
    owner_pid,
    "s3:GetObject",
    "arn:aws:s3:::mut-bkt/*",
  );
  assert!(
    p_deny.len() > 18 * 1024 && p_deny.len() <= 20 * 1024,
    "expected ~19 KiB policy, got {} bytes",
    p_deny.len()
  );
  assert_eq!(p_deny.len(), p_allow.len());

  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/mut-bkt?policy",
      owner_creds,
      &[],
      p_deny.as_bytes()
    )
    .await
    .status,
    204
  );
  assert_s3_err(
    &send_signed(addr, &host, "GET", "/mut-bkt/obj", owner_creds, &[], b"").await,
    403,
    "AccessDenied",
    "initial equal-len deny",
  );

  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/mut-bkt?policy",
      owner_creds,
      &[],
      p_allow.as_bytes()
    )
    .await
    .status,
    204
  );
  let allow_resp = send_signed(addr, &host, "GET", "/mut-bkt/obj", owner_creds, &[], b"").await;
  assert_eq!(allow_resp.status, 200);
  assert_eq!(allow_resp.body, b"payload");

  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/mut-bkt?policy",
      owner_creds,
      &[],
      p_deny.as_bytes()
    )
    .await
    .status,
    204
  );
  assert_s3_err(
    &send_signed(addr, &host, "GET", "/mut-bkt/obj", owner_creds, &[], b"").await,
    403,
    "AccessDenied",
    "re-applied equal-len deny",
  );

  assert_eq!(
    send_signed(
      addr,
      &host,
      "DELETE",
      "/mut-bkt?policy",
      owner_creds,
      &[],
      b""
    )
    .await
    .status,
    204
  );
  let after_delete_pol =
    send_signed(addr, &host, "GET", "/mut-bkt/obj", owner_creds, &[], b"").await;
  assert_eq!(after_delete_pol.status, 200);
  assert_eq!(after_delete_pol.body, b"payload");

  // Re-deny, delete object + bucket, recreate bucket, and verify policy never resurrects.
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/mut-bkt?policy",
      owner_creds,
      &[],
      p_deny.as_bytes()
    )
    .await
    .status,
    204
  );
  assert_s3_err(
    &send_signed(addr, &host, "GET", "/mut-bkt/obj", owner_creds, &[], b"").await,
    403,
    "AccessDenied",
    "deny before bucket delete",
  );
  assert_eq!(
    send_signed(addr, &host, "DELETE", "/mut-bkt/obj", owner_creds, &[], b"")
      .await
      .status,
    204
  );
  assert_eq!(
    send_signed(addr, &host, "DELETE", "/mut-bkt", owner_creds, &[], b"")
      .await
      .status,
    204
  );
  assert_eq!(
    send_signed(addr, &host, "PUT", "/mut-bkt", owner_creds, &[], b"")
      .await
      .status,
    200
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/mut-bkt/obj",
      owner_creds,
      &[],
      b"recreated"
    )
    .await
    .status,
    200
  );
  let after_recreate = send_signed(addr, &host, "GET", "/mut-bkt/obj", owner_creds, &[], b"").await;
  assert_eq!(after_recreate.status, 200);
  assert_eq!(after_recreate.body, b"recreated");

  stop.trigger();
  let _ = srv.await;
}
