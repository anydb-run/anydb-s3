//! Regression tests for OS5_18 multi-core SO_REUSEPORT S3 gateway binding,
//! collision-free per-core `x-amz-request-id` formatting, and coordinated shutdown drain.

mod common;
#[path = "common/gw.rs"]
mod gw;

use core::{
  net::SocketAddr,
  sync::atomic::{AtomicBool, Ordering},
  time::Duration,
};
use std::{
  collections::BTreeSet,
  sync::{Arc, mpsc},
  thread,
};

use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_s3_gateway::{S3GatewayCfg, bind_s3_gateway};
use common::{send_raw_http, send_signed, setup_tenant_owner};
use gw::{assert_s3_err, init_plane, ok_or_fail, start_gateway};
use hio::{Runtime, spawn_local, time::sleep};

#[test]
fn multicore_reuseport_binds_same_port_unique_request_ids_and_drains() {
  let core_count: u16 = 4;
  let stop_flag = Arc::new(AtomicBool::new(false));
  let (addr_tx, addr_rx) = mpsc::channel::<SocketAddr>();
  let (ready_tx, ready_rx) = mpsc::channel::<u16>();

  let flag0 = Arc::clone(&stop_flag);
  let rdy0 = ready_tx.clone();
  let h0 = thread::spawn(move || {
    let rt = ok_or_fail(Runtime::new(), "runtime core 0");
    rt.block_on(async move {
      let kv = MemKvStore::new();
      let obj = MemObjStore::new();
      let stop = Shutdown::new();
      let cfg = S3GatewayCfg {
        core_id: 0,
        cleanup_sweep_interval: Some(Duration::from_millis(25)),
        drain_timeout: Duration::from_secs(2),
        max_skew_secs: None,
        ..S3GatewayCfg::default()
      };
      let bind_addr: SocketAddr = ok_or_fail("127.0.0.1:0".parse(), "parse loopback addr");
      let bound = ok_or_fail(
        bind_s3_gateway(bind_addr, kv, obj, cfg, stop.clone()),
        "bind core 0",
      );
      let shared_addr = ok_or_fail(bound.local_addr(), "core 0 local addr");
      ok_or_fail(addr_tx.send(shared_addr), "send shared addr");
      let stop_watcher = spawn_local(async move {
        while !flag0.load(Ordering::Acquire) {
          sleep(Duration::from_millis(2)).await;
        }
        stop.trigger();
      });
      ok_or_fail(rdy0.send(0), "ready core 0");
      ok_or_fail(bound.serve().await, "serve core 0");
      ok_or_fail(stop_watcher.await, "watcher core 0");
    });
  });

  let shared_addr = ok_or_fail(addr_rx.recv(), "recv shared addr");
  let mut workers = Vec::with_capacity(usize::from(core_count));
  workers.push(h0);

  for cid in 1..core_count {
    let flag_i = Arc::clone(&stop_flag);
    let rdy_i = ready_tx.clone();
    let h = thread::spawn(move || {
      let rt = ok_or_fail(Runtime::new(), "runtime worker");
      rt.block_on(async move {
        let kv = MemKvStore::new();
        let obj = MemObjStore::new();
        let stop = Shutdown::new();
        let cfg = S3GatewayCfg {
          core_id: cid,
          cleanup_sweep_interval: None,
          drain_timeout: Duration::from_secs(2),
          max_skew_secs: None,
          ..S3GatewayCfg::default()
        };
        let bound = ok_or_fail(
          bind_s3_gateway(shared_addr, kv, obj, cfg, stop.clone()),
          "reuseport bind worker",
        );
        let stop_watcher = spawn_local(async move {
          while !flag_i.load(Ordering::Acquire) {
            sleep(Duration::from_millis(2)).await;
          }
          stop.trigger();
        });
        ok_or_fail(rdy_i.send(cid), "ready worker");
        ok_or_fail(bound.serve().await, "serve worker");
        ok_or_fail(stop_watcher.await, "watcher worker");
      });
    });
    workers.push(h);
  }
  drop(ready_tx);

  let mut ready_cores = BTreeSet::new();
  for _ in 0..core_count {
    let cid = ok_or_fail(ready_rx.recv(), "wait worker ready");
    ready_cores.insert(cid);
  }
  assert_eq!(ready_cores.len(), usize::from(core_count));

  let req_count = 240usize;
  let client_rt = ok_or_fail(Runtime::new(), "client runtime");
  let (req_ids, core_prefixes) = client_rt.block_on(async move {
    let host = shared_addr.to_string();
    let raw_req = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    let mut ids = BTreeSet::new();
    let mut prefixes = BTreeSet::new();
    for _ in 0..req_count {
      let resp = send_raw_http(shared_addr, raw_req.as_bytes(), false).await;
      assert_eq!(resp.status, 403);
      let req_id = ok_or_fail(
        resp
          .header("x-amz-request-id")
          .ok_or("missing x-amz-request-id"),
        "missing req id",
      )
      .to_owned();
      assert!(
        req_id.starts_with("req-"),
        "expected req-<core>-<seq> format, got {req_id}"
      );
      if let Some(rest) = req_id.strip_prefix("req-")
        && let Some((core_hex, _seq_hex)) = rest.split_once('-')
      {
        let parsed = ok_or_fail(u16::from_str_radix(core_hex, 16), "parse core id hex");
        assert!(parsed < core_count, "unexpected core prefix {core_hex}");
        prefixes.insert(parsed);
      } else {
        assert!(req_id.contains('-'), "malformed x-amz-request-id: {req_id}");
      }
      assert!(
        ids.insert(req_id),
        "duplicate x-amz-request-id across cores"
      );
    }
    (ids, prefixes)
  });

  assert_eq!(req_ids.len(), req_count);
  assert!(
    core_prefixes.len() >= 2,
    "expected SO_REUSEPORT traffic across >= 2 cores, saw {core_prefixes:?}"
  );

  stop_flag.store(true, Ordering::Release);
  for h in workers {
    ok_or_fail(h.join(), "join multicore worker");
  }
}

fn resp_req_id(resp: &common::HttpResp) -> &str {
  ok_or_fail(
    resp
      .header("x-amz-request-id")
      .ok_or("missing x-amz-request-id"),
    "req id header",
  )
}

#[test]
fn non_coordinator_core_id_prefixes_request_ids_without_collision() {
  let rt = ok_or_fail(Runtime::new(), "runtime single");
  rt.block_on(async {
    let kv0 = MemKvStore::new();
    let plane0 = init_plane(kv0.clone()).await;
    let (_tid, _session, ak0, sk0) = setup_tenant_owner(&plane0, "t0", "t0", b"sec0").await;
    let (addr0, host0, stop0, srv0) = start_gateway(kv0, None).await;

    let kv5 = MemKvStore::new();
    let plane5 = init_plane(kv5.clone()).await;
    let (_tid5, _s5, ak5, sk5) = setup_tenant_owner(&plane5, "t5", "t5", b"sec5").await;
    let stop5 = Shutdown::new();
    let cfg5 = S3GatewayCfg {
      core_id: 5,
      cleanup_sweep_interval: None,
      max_skew_secs: None,
      ..S3GatewayCfg::default()
    };
    let bind5: SocketAddr = ok_or_fail("127.0.0.1:0".parse(), "parse addr5");
    let bound5 = ok_or_fail(
      bind_s3_gateway(bind5, kv5, MemObjStore::new(), cfg5, stop5.clone()),
      "bind core 5",
    );
    let addr5 = ok_or_fail(bound5.local_addr(), "addr5");
    let host5 = addr5.to_string();
    let srv5 = spawn_local(async move {
      let _ = bound5.serve().await;
    });

    let r0 = send_signed(addr0, &host0, "GET", "/missing-bkt", (&ak0, &sk0), &[], b"").await;
    assert_s3_err(&r0, 404, "NoSuchBucket", "core 0 missing bucket");
    let id0 = resp_req_id(&r0);
    assert!(id0.starts_with("req-0000-"), "unexpected core 0 id: {id0}");

    let r5 = send_signed(addr5, &host5, "GET", "/missing-bkt", (&ak5, &sk5), &[], b"").await;
    assert_s3_err(&r5, 404, "NoSuchBucket", "core 5 missing bucket");
    let id5 = resp_req_id(&r5);
    assert!(id5.starts_with("req-0005-"), "unexpected core 5 id: {id5}");
    assert_ne!(id0, id5);

    stop0.trigger();
    stop5.trigger();
    ok_or_fail(srv0.await, "srv0 join");
    ok_or_fail(srv5.await, "srv5 join");
  });
}
