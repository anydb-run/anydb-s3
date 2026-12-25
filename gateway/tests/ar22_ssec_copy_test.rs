//! Regression tests for AR22_02 (256 KiB PlainObj copy step, clustered SSE-C stream
//! writes, and MAX_PART_NUMBER enforcement in SSECIDX1 trailer decoding).

mod common;

use core::{
  cell::{Cell, RefCell},
  future::Future,
};
use std::rc::Rc;

use anydb_base::crypto::md5;
use anydb_mock_kv::MemKvStore;
use anydb_mock_obj::MemObjStore;
use anydb_net::Shutdown;
use anydb_s3_gateway::{S3GatewayCfg, bind_s3_gateway, checksum::base64_encode};
use anydb_spi_obj::{
  ListPage, ListPageReq, ObjData, ObjKey, ObjMeta, ObjResult, ObjStore, ObjStreamStore, PutCond,
  RangeSpec, StreamGetReq, StreamPutInit,
};
use anydb_spi_type::{EngineMask, Epoch};
use anydb_tenant::TenantPlane;
use common::{send_signed, setup_tenant_owner};
use hio::spawn_local;

struct CopyProbeState {
  inner: MemObjStore,
  range_read_calls: Cell<usize>,
  put_stream_chunk_lens: RefCell<Vec<usize>>,
  inject_oversized_ssecidx_part_cnt: Cell<bool>,
}

#[derive(Clone)]
struct CopyProbeObjStore {
  state: Rc<CopyProbeState>,
}

impl CopyProbeObjStore {
  fn new() -> Self {
    Self {
      state: Rc::new(CopyProbeState {
        inner: MemObjStore::new(),
        range_read_calls: Cell::new(0),
        put_stream_chunk_lens: RefCell::new(Vec::new()),
        inject_oversized_ssecidx_part_cnt: Cell::new(false),
      }),
    }
  }
}

impl ObjStore for CopyProbeObjStore {
  async fn put(&self, key: &ObjKey, data: &[u8], cond: PutCond) -> ObjResult<ObjMeta> {
    self.state.inner.put(key, data, cond).await
  }

  async fn get(&self, key: &ObjKey) -> ObjResult<ObjData> {
    self.state.inner.get(key).await
  }

  async fn range_read(&self, key: &ObjKey, range: RangeSpec) -> ObjResult<Vec<u8>> {
    self
      .state
      .range_read_calls
      .set(self.state.range_read_calls.get() + 1);
    if self.state.inject_oversized_ssecidx_part_cnt.get() && range.len == 24 && range.off > 0 {
      let real_meta = self.state.inner.head(key).await?;
      let mut trailer = self
        .state
        .inner
        .range_read(
          key,
          RangeSpec {
            off: real_meta.size_byte - 24,
            len: 24,
          },
        )
        .await?;
      trailer[8..12].copy_from_slice(&10_001_u32.to_be_bytes());
      return Ok(trailer);
    }
    self.state.inner.range_read(key, range).await
  }

  async fn head(&self, key: &ObjKey) -> ObjResult<ObjMeta> {
    let mut meta = self.state.inner.head(key).await?;
    if self.state.inject_oversized_ssecidx_part_cnt.get() && meta.size_byte >= 24 {
      let trailer = self
        .state
        .inner
        .range_read(
          key,
          RangeSpec {
            off: meta.size_byte - 24,
            len: 24,
          },
        )
        .await?;
      let index_off = u64::from_be_bytes(trailer[..8].try_into().expect("index_off"));
      meta.size_byte = index_off + 10_001 * 40 + 24;
    }
    Ok(meta)
  }

  async fn delete(&self, key: &ObjKey) -> ObjResult<bool> {
    self.state.inner.delete(key).await
  }

  async fn delete_if_version(&self, key: &ObjKey, expected_version: u64) -> ObjResult<bool> {
    self
      .state
      .inner
      .delete_if_version(key, expected_version)
      .await
  }

  async fn list_page(&self, req: &ListPageReq) -> ObjResult<ListPage> {
    self.state.inner.list_page(req).await
  }

  async fn fence_epoch(&self, scope: &str, epoch: Epoch) -> ObjResult<Epoch> {
    self.state.inner.fence_epoch(scope, epoch).await
  }
}

impl ObjStreamStore for CopyProbeObjStore {
  async fn put_stream<F, Fut>(&self, init: StreamPutInit, mut next_chunk: F) -> ObjResult<ObjMeta>
  where
    F: FnMut() -> Fut,
    Fut: Future<Output = ObjResult<Option<Vec<u8>>>>,
  {
    let state = Rc::clone(&self.state);
    self
      .state
      .inner
      .put_stream(init, move || {
        let state = Rc::clone(&state);
        let fut = next_chunk();
        async move {
          let opt = fut.await?;
          if let Some(ref chunk) = opt {
            state.put_stream_chunk_lens.borrow_mut().push(chunk.len());
          }
          Ok(opt)
        }
      })
      .await
  }

  async fn get_stream<F, Fut>(&self, req: StreamGetReq, on_chunk: F) -> ObjResult<u64>
  where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = ObjResult<()>>,
  {
    self.state.inner.get_stream(req, on_chunk).await
  }
}

fn xml_tag(xml: &str, tag: &str) -> Option<String> {
  let open = format!("<{tag}>");
  let close = format!("</{tag}>");
  let s = xml.find(&open)? + open.len();
  let e = xml[s..].find(&close)? + s;
  Some(xml[s..e].to_owned())
}

#[hio::test]
async fn ar22_02_plain_to_ssec_copy_uses_256kib_step_and_rejects_oversized_ssecidx1() {
  let kv = MemKvStore::new();
  let obj = CopyProbeObjStore::new();
  let plane = TenantPlane::new(kv.clone()).expect("plane");
  plane.bootstrap_root(EngineMask::ALL).await.expect("root");
  let (_tid, _owner, ak, sk) =
    setup_tenant_owner(&plane, "ar22-copy", "ar22cp", b"ar22-secret-key").await;
  let stop = Shutdown::new();
  let bound = bind_s3_gateway(
    "127.0.0.1:0".parse().expect("addr"),
    kv,
    obj.clone(),
    S3GatewayCfg {
      max_skew_secs: None,
      cleanup_sweep_interval: None,
      ..S3GatewayCfg::default()
    },
    stop.clone(),
  )
  .expect("bind");
  let addr = bound.local_addr().expect("local_addr");
  let srv = spawn_local(async move {
    let _ = bound.serve().await;
  });
  let host = format!("127.0.0.1:{}", addr.port());
  let creds = (ak.as_str(), sk.as_slice());

  assert_eq!(
    send_signed(addr, &host, "PUT", "/cp-bkt", creds, &[], b"")
      .await
      .status,
    200
  );

  let k1 = [0x11_u8; 32];
  let k1_b64 = base64_encode(&k1);
  let k1_md5 = base64_encode(&md5(&k1));
  let ssec_hdrs = [
    ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
    ("x-amz-server-side-encryption-customer-key", k1_b64.as_str()),
    (
      "x-amz-server-side-encryption-customer-key-md5",
      k1_md5.as_str(),
    ),
  ];

  // 1. 1 MiB plain -> SSE-C CopyObject must read in 256 KiB steps (<= 4 range_read calls)
  //    and coalesce encrypted output near DEFAULT_CHUNK_BYTE (<= 6 put_stream chunks).
  let plain_1m: Vec<u8> = (0..1_048_576_usize)
    .map(|i| ((i.wrapping_mul(7) + 11) & 0xFF) as u8)
    .collect();
  assert_eq!(
    send_signed(
      addr,
      &host,
      "PUT",
      "/cp-bkt/plain-1m.bin",
      creds,
      &[],
      &plain_1m,
    )
    .await
    .status,
    200
  );
  obj.state.range_read_calls.set(0);
  obj.state.put_stream_chunk_lens.borrow_mut().clear();
  let plain_to_ssec = send_signed(
    addr,
    &host,
    "PUT",
    "/cp-bkt/ssec-1m.bin",
    creds,
    &[
      ("x-amz-copy-source", "/cp-bkt/plain-1m.bin"),
      ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
      ("x-amz-server-side-encryption-customer-key", &k1_b64),
      ("x-amz-server-side-encryption-customer-key-md5", &k1_md5),
    ],
    b"",
  )
  .await;
  assert_eq!(plain_to_ssec.status, 200);
  assert!(
    obj.state.range_read_calls.get() <= 4,
    "expected <= 4 (256 KiB) range_read calls for 1 MiB copy, got {}",
    obj.state.range_read_calls.get()
  );
  let write_chunks = obj.state.put_stream_chunk_lens.borrow().clone();
  assert!(
    write_chunks.len() <= 6,
    "expected clustered <= 6 put_stream chunks for 1 MiB SSE-C copy, got {}: {:?}",
    write_chunks.len(),
    write_chunks
  );
  let ssec_1m_get = send_signed(
    addr,
    &host,
    "GET",
    "/cp-bkt/ssec-1m.bin",
    creds,
    &ssec_hdrs,
    b"",
  )
  .await;
  assert_eq!(ssec_1m_get.status, 200);
  assert_eq!(ssec_1m_get.body, plain_1m);

  // 2. Upload SSE-C multipart object (SSECMP01) and verify part_cnt == MAX_PART_NUMBER + 1
  //    is rejected right after trailer decode before reading any index bytes.
  let init = send_signed(
    addr,
    &host,
    "POST",
    "/cp-bkt/mp.bin?uploads",
    creds,
    &ssec_hdrs,
    b"",
  )
  .await;
  assert_eq!(init.status, 200);
  let uid = xml_tag(init.body_str(), "UploadId").expect("uid");
  let part: Vec<u8> = (0..180_000_usize)
    .map(|i| ((i.wrapping_mul(13) + 5) & 0xFF) as u8)
    .collect();
  let up = send_signed(
    addr,
    &host,
    "PUT",
    &format!("/cp-bkt/mp.bin?partNumber=1&uploadId={uid}"),
    creds,
    &ssec_hdrs,
    &part,
  )
  .await;
  assert_eq!(up.status, 200);
  let etag = up.header("etag").expect("etag").to_owned();
  let comp_xml = format!(
    "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>"
  );
  assert_eq!(
    send_signed(
      addr,
      &host,
      "POST",
      &format!("/cp-bkt/mp.bin?uploadId={uid}"),
      creds,
      &[],
      comp_xml.as_bytes(),
    )
    .await
    .status,
    200
  );

  obj.state.range_read_calls.set(0);
  obj.state.inject_oversized_ssecidx_part_cnt.set(true);
  let oversized_idx =
    send_signed(addr, &host, "GET", "/cp-bkt/mp.bin", creds, &ssec_hdrs, b"").await;
  obj.state.inject_oversized_ssecidx_part_cnt.set(false);
  assert_eq!(oversized_idx.status, 500);
  assert!(
    oversized_idx
      .body_str()
      .contains("<Code>InternalError</Code>")
  );
  assert_eq!(
    obj.state.range_read_calls.get(),
    2,
    "must reject SSECIDX1 part_cnt == MAX_PART_NUMBER + 1 before reading index"
  );

  stop.trigger();
  let _ = srv.await;
}
