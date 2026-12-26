//! Core gateway test assertions, tenant plane bootstrap, and generic object-store server startup.

use core::{
  fmt::Debug,
  hint::{black_box, spin_loop},
  net::SocketAddr,
};

use anydb_mock_kv::MemKvStore;
use anydb_net::Shutdown;
use anydb_s3_gateway::{S3GatewayCfg, bind_s3_gateway};
use anydb_spi_kv::{CdcSource, KvStore};
use anydb_spi_obj::{ObjStore, ObjStreamStore};
use anydb_spi_type::EngineMask;
use anydb_tenant::TenantPlane;
use hio::spawn_local;

use crate::common::{HttpResp, xml_tag};

pub fn ok_or_fail<T, E: Debug>(res: Result<T, E>, msg: &str) -> T {
  match res {
    Ok(val) => val,
    Err(err) => {
      assert!(black_box(false), "{msg}: {err:?}");
      loop {
        spin_loop();
      }
    }
  }
}

pub async fn init_plane(kv: MemKvStore) -> TenantPlane<MemKvStore> {
  let plane = ok_or_fail(TenantPlane::new(kv), "tenant plane");
  ok_or_fail(
    plane.bootstrap_root(EngineMask::ALL).await,
    "bootstrap root",
  );
  plane
}

pub async fn start_gateway_with_obj<
  K: KvStore + CdcSource + Clone + 'static,
  O: ObjStore + ObjStreamStore + Clone + 'static,
>(
  kv: K,
  obj: O,
  base_domain: Option<&str>,
) -> (SocketAddr, String, Shutdown, hio::JoinHandle<()>) {
  let stop = Shutdown::new();
  let cfg = S3GatewayCfg {
    base_domain: base_domain.map(str::to_owned),
    max_skew_secs: None,
    ..S3GatewayCfg::default()
  };
  let addr: SocketAddr = ok_or_fail("127.0.0.1:0".parse(), "bind addr");
  let bound = ok_or_fail(
    bind_s3_gateway(addr, kv, obj, cfg, stop.clone()),
    "bind s3 gateway",
  );
  let local = ok_or_fail(bound.local_addr(), "local addr");
  let host = local.to_string();
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  (local, host, stop, srv)
}

pub fn assert_s3_err(resp: &HttpResp, status: u16, code: &str, ctx: &str) {
  assert_eq!(
    resp.status,
    status,
    "{ctx}: expected {status} {code}, got {} body={}",
    resp.status,
    resp.body_str()
  );
  assert_eq!(
    xml_tag(resp.body_str(), "Code").as_deref(),
    Some(code),
    "{ctx}: unexpected error XML {}",
    resp.body_str()
  );
}
