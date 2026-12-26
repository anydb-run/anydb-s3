//! Integration tests for `OS5_15`, `OS5_02`/`SF04`, and `UR6_21`:
//! - Explicit `CodecKind::Raw` + `high_entropy_hint` for SSE-C encrypted and incompressible MIME types
//! - `probe_direct_transfer` `Direct` -> `hio::srv::Body::File` zero-copy `GET`, `Range`, and `HEAD`
//! - `UR6_21`: `bitrot: Some(_)` fallback + bit-flip rejection and `Direct.checksum` mismatch 500
//! - Smooth fallback to `get_stream` / `ObjReadSession` on non-direct or encrypted reads
//! - `sigv4.rs` deferred `Expect: 100-continue` guard for small (`<= 64 KiB`) literal-SHA256 requests

mod common;
#[path = "common/gw_base.rs"]
mod gw_base;
#[path = "os5_15_zero_copy/support.rs"]
mod support;

use std::{
  env::temp_dir,
  fs::{OpenOptions, remove_file},
  io::{Read as _, Seek as _, SeekFrom, Write as _},
  process::id as process_id,
};

use anydb_base::crypto::md5;
use anydb_mock_kv::MemKvStore;
use anydb_s3_gateway::{checksum::base64_encode, error::S3Error, sigv4::sha256_hex};
use anydb_spi_obj::{BitrotSpanMeta, Checksum, ChecksumAlg, CodecKind};
use common::{send_signed, setup_tenant_owner, write_all};
use crc32c_simd::crc32c;
use gw_base::{assert_s3_err, init_plane, ok_or_fail, start_gateway_with_obj};
use hio::{Runtime, current_net_core, tcp::TcpStream};
use support::{
  DirectEntry, DirectTestObjStore, assert_get_rejected_or_aborted, build_expect_head, find_header,
  now_secs_test, read_one_http_message,
};

const SMALL_EXPECT_LEN: usize = 1024;
const BIG_DIRECT_LEN: usize = 4_500_000;
const DIRECT_FILE_PREFIX_PAD: u64 = 128;

#[test]
fn os5_15_zero_copy_direct_and_raw_codec_and_small_expect_guard() {
  let rt = ok_or_fail(Runtime::new(), "os5_15 test runtime");
  ok_or_fail(
    rt.block_on(async {
      let kv = MemKvStore::new();
      let obj = DirectTestObjStore::new();
      let plane = init_plane(kv.clone()).await;
      let (_tid, _session, ak, sk) = setup_tenant_owner(
        &plane,
        "zc-tenant",
        "zctenant",
        b"os515-secret-key-0123456789abcdef",
      )
      .await;
      let creds = (ak.as_str(), sk.as_slice());

      let (addr, host, stop, srv) = start_gateway_with_obj(kv, obj.clone(), None).await;
      assert_eq!(
        send_signed(addr, &host, "PUT", "/zc-bkt", creds, &[], b"")
          .await
          .status,
        200
      );

      // 1. Verify CodecKind::Raw + high_entropy_hint for incompressible MIME types and SSE-C.
      let sample_40k: Vec<u8> = (0..40_960usize)
        .map(|i| ((i * 7 + 3) & 0xff) as u8)
        .collect();
      assert_eq!(
        send_signed(
          addr,
          &host,
          "PUT",
          "/zc-bkt/photo.png",
          creds,
          &[("content-type", "image/png")],
          &sample_40k,
        )
        .await
        .status,
        200
      );
      let (_, png_cond) = obj.last_put_for_codec(0);
      assert_eq!(png_cond.codec, CodecKind::Raw);
      assert!(png_cond.high_entropy_hint);

      assert_eq!(
        send_signed(
          addr,
          &host,
          "PUT",
          "/zc-bkt/clip.mp4",
          creds,
          &[("content-type", "video/mp4; codecs=avc1")],
          &sample_40k,
        )
        .await
        .status,
        200
      );
      let (clip_ok, clip_cond) = obj.last_put_for_codec(1);
      assert_eq!(clip_cond.codec, CodecKind::Raw);
      assert!(clip_cond.high_entropy_hint);

      assert_eq!(
        send_signed(
          addr,
          &host,
          "PUT",
          "/zc-bkt/archive.zip",
          creds,
          &[("content-type", "application/zip")],
          &sample_40k,
        )
        .await
        .status,
        200
      );
      let (_, zip_cond) = obj.last_put_for_codec(2);
      assert_eq!(zip_cond.codec, CodecKind::Raw);
      assert!(zip_cond.high_entropy_hint);

      assert_eq!(
        send_signed(
          addr,
          &host,
          "PUT",
          "/zc-bkt/notes.txt",
          creds,
          &[("content-type", "text/plain; charset=utf-8")],
          &sample_40k,
        )
        .await
        .status,
        200
      );
      let (_, txt_cond) = obj.last_put_for_codec(3);
      assert_eq!(txt_cond.codec, CodecKind::Lz4Fast);
      assert!(!txt_cond.high_entropy_hint);

      let ssec_key = [0x5au8; 32];
      let ssec_b64 = base64_encode(&ssec_key);
      let ssec_md5 = base64_encode(&md5(&ssec_key));
      let ssec_hdrs = [
        ("content-type", "text/plain"),
        ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
        (
          "x-amz-server-side-encryption-customer-key",
          ssec_b64.as_str(),
        ),
        (
          "x-amz-server-side-encryption-customer-key-md5",
          ssec_md5.as_str(),
        ),
      ];
      let ssec_200k: Vec<u8> = (0..200_000usize).map(|i| ((i * 11) & 0xff) as u8).collect();
      assert_eq!(
        send_signed(
          addr,
          &host,
          "PUT",
          "/zc-bkt/secret-200k.bin",
          creds,
          &ssec_hdrs,
          &ssec_200k,
        )
        .await
        .status,
        200
      );
      let (_, ssec_cond) = obj.last_put_for_codec(4);
      assert_eq!(ssec_cond.codec, CodecKind::Raw);
      assert!(ssec_cond.high_entropy_hint);

      // 2. Upload 4.5 MiB incompressible object and pin a real backing file with a non-zero offset.
      let big_payload: Vec<u8> = (0..BIG_DIRECT_LEN)
        .map(|i| ((i * 31 + 17) & 0xff) as u8)
        .collect();
      assert_eq!(
        send_signed(
          addr,
          &host,
          "PUT",
          "/zc-bkt/big.mp4",
          creds,
          &[("content-type", "video/mp4")],
          &big_payload,
        )
        .await
        .status,
        200
      );
      let (big_ok, big_cond) = obj.last_put_for_codec(5);
      assert_eq!(big_cond.codec, CodecKind::Raw);
      assert!(big_cond.high_entropy_hint);

      let bitrot_off = DIRECT_FILE_PREFIX_PAD + BIG_DIRECT_LEN as u64 + sample_40k.len() as u64;
      let backing_path = temp_dir().join(format!(
        "os5_15_direct_{}_{}.seg",
        process_id(),
        now_secs_test()
      ));
      {
        let mut f = ok_or_fail(
          OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&backing_path),
          "create direct backing file",
        );
        ok_or_fail(
          f.write_all(&[0xeeu8; DIRECT_FILE_PREFIX_PAD as usize]),
          "write pad",
        );
        ok_or_fail(f.write_all(&big_payload), "write big payload");
        ok_or_fail(f.write_all(&sample_40k), "write clip payload");
        ok_or_fail(f.write_all(&big_payload), "write bitrot payload");
        ok_or_fail(f.flush(), "flush backing file");
      }

      obj.register_entry(DirectEntry {
        key: big_ok,
        path: backing_path.clone(),
        base_off: DIRECT_FILE_PREFIX_PAD,
        len: BIG_DIRECT_LEN as u64,
        use_cloner: true,
        checksum_override: None,
        bitrot: None,
        expected_disk_crc: None,
      });
      obj.register_entry(DirectEntry {
        key: clip_ok,
        path: backing_path.clone(),
        base_off: DIRECT_FILE_PREFIX_PAD + BIG_DIRECT_LEN as u64,
        len: sample_40k.len() as u64,
        use_cloner: false,
        checksum_override: None,
        bitrot: None,
        expected_disk_crc: None,
      });

      // Full GET and Range GET on big.mp4 + clip.mp4 hit Direct -> Body::File (0 get_stream calls).
      let hits_before = obj.direct_hits.get();
      let stream_calls_before = obj.get_stream_calls.get();

      let full_clip = send_signed(addr, &host, "GET", "/zc-bkt/clip.mp4", creds, &[], b"").await;
      assert_eq!(full_clip.status, 200);
      assert_eq!(full_clip.body, sample_40k);

      let full_big = send_signed(addr, &host, "GET", "/zc-bkt/big.mp4", creds, &[], b"").await;
      assert_eq!(full_big.status, 200);
      assert_eq!(full_big.body.len(), BIG_DIRECT_LEN);
      assert_eq!(full_big.body, big_payload);

      let range_big = send_signed(
        addr,
        &host,
        "GET",
        "/zc-bkt/big.mp4",
        creds,
        &[("range", "bytes=1024-132095")],
        b"",
      )
      .await;
      assert_eq!(range_big.status, 206);
      assert_eq!(
        range_big.header("content-range"),
        Some("bytes 1024-132095/4500000")
      );
      assert_eq!(range_big.body.len(), 131_072);
      assert_eq!(range_big.body, big_payload[1024..132_096]);

      let head_big = send_signed(addr, &host, "HEAD", "/zc-bkt/big.mp4", creds, &[], b"").await;
      assert_eq!(head_big.status, 200);
      assert_eq!(head_big.header("content-length"), Some("4500000"));
      assert!(head_big.body.is_empty());

      assert_eq!(obj.direct_hits.get() - hits_before, 3);
      assert_eq!(obj.get_stream_calls.get(), stream_calls_before);

      // 2b. UR6_21: Direct { bitrot: Some(_) } must bypass direct send_file and reject bit flips.
      assert_eq!(
        send_signed(
          addr,
          &host,
          "PUT",
          "/zc-bkt/bitrot.mp4",
          creds,
          &[("content-type", "video/mp4")],
          &big_payload,
        )
        .await
        .status,
        200
      );
      let (bitrot_ok, _) = obj.last_put_for_codec(6);
      let big_crc = crc32c(&big_payload);
      obj.register_entry(DirectEntry {
        key: bitrot_ok,
        path: backing_path.clone(),
        base_off: bitrot_off,
        len: BIG_DIRECT_LEN as u64,
        use_cloner: true,
        checksum_override: None,
        bitrot: Some(BitrotSpanMeta {
          trailer_file_off: bitrot_off + BIG_DIRECT_LEN as u64,
          payload_file_off: bitrot_off,
          obj_size_byte: BIG_DIRECT_LEN as u64,
          block_bytes: 65_536,
          first_blk: 0,
          last_blk: 68,
        }),
        expected_disk_crc: Some(big_crc),
      });
      let gs_before_bitrot = obj.get_stream_calls.get();
      let bitrot_full_ok =
        send_signed(addr, &host, "GET", "/zc-bkt/bitrot.mp4", creds, &[], b"").await;
      assert_eq!(bitrot_full_ok.status, 200);
      assert_eq!(bitrot_full_ok.body, big_payload);
      assert_eq!(obj.get_stream_calls.get() - gs_before_bitrot, 1);

      let bitrot_range_ok = send_signed(
        addr,
        &host,
        "GET",
        "/zc-bkt/bitrot.mp4",
        creds,
        &[("range", "bytes=0-4399999")],
        b"",
      )
      .await;
      assert_eq!(bitrot_range_ok.status, 206);
      assert_eq!(bitrot_range_ok.body, big_payload[..4_400_000]);
      assert_eq!(obj.get_stream_calls.get() - gs_before_bitrot, 2);

      // Flip 1 bit inside the bitrot payload span on disk; both full GET and Range GET must fail.
      {
        let mut f = ok_or_fail(
          OpenOptions::new()
            .read(true)
            .write(true)
            .open(&backing_path),
          "open backing file for bit flip",
        );
        let mut one = [0u8; 1];
        ok_or_fail(f.seek(SeekFrom::Start(bitrot_off + 2048)), "seek bit flip");
        ok_or_fail(f.read_exact(&mut one), "read byte for bit flip");
        one[0] ^= 0x01;
        ok_or_fail(
          f.seek(SeekFrom::Start(bitrot_off + 2048)),
          "seek back bit flip",
        );
        ok_or_fail(f.write_all(&one), "write flipped bit");
        ok_or_fail(f.flush(), "flush flipped bit");
      }
      let bad_small_range = send_signed(
        addr,
        &host,
        "GET",
        "/zc-bkt/bitrot.mp4",
        creds,
        &[("range", "bytes=0-131071")],
        b"",
      )
      .await;
      assert_s3_err(
        &bad_small_range,
        500,
        "InternalError",
        "bitrot corrupt small range",
      );
      assert_get_rejected_or_aborted(addr, &host, "/zc-bkt/bitrot.mp4", creds, None).await;
      assert_get_rejected_or_aborted(
        addr,
        &host,
        "/zc-bkt/bitrot.mp4",
        creds,
        Some("bytes=0-4399999"),
      )
      .await;

      // 2c. UR6_21: Direct.checksum mismatch vs extra.crc32c must return 500 InternalError.
      assert_eq!(
        send_signed(
          addr,
          &host,
          "PUT",
          "/zc-bkt/badcrc.mp4",
          creds,
          &[("content-type", "video/mp4")],
          &big_payload,
        )
        .await
        .status,
        200
      );
      let (badcrc_ok, _) = obj.last_put_for_codec(7);
      obj.register_entry(DirectEntry {
        key: badcrc_ok,
        path: backing_path.clone(),
        base_off: DIRECT_FILE_PREFIX_PAD,
        len: BIG_DIRECT_LEN as u64,
        use_cloner: true,
        checksum_override: Some(Checksum::new(ChecksumAlg::Crc32c, big_crc ^ 0x55aa)),
        bitrot: None,
        expected_disk_crc: None,
      });
      let gs_before_badcrc = obj.get_stream_calls.get();
      let badcrc_full =
        send_signed(addr, &host, "GET", "/zc-bkt/badcrc.mp4", creds, &[], b"").await;
      assert_s3_err(&badcrc_full, 500, "InternalError", "direct crc mismatch");
      let badcrc_range = send_signed(
        addr,
        &host,
        "GET",
        "/zc-bkt/badcrc.mp4",
        creds,
        &[("range", "bytes=0-4095")],
        b"",
      )
      .await;
      assert_s3_err(
        &badcrc_range,
        500,
        "InternalError",
        "direct crc mismatch range",
      );
      assert_eq!(obj.get_stream_calls.get(), gs_before_badcrc);

      // 3. Bypass falls back smoothly (notes.txt), and multi-chunk SSE-C uses ObjReadSession (SF04).
      let fallback_txt =
        send_signed(addr, &host, "GET", "/zc-bkt/notes.txt", creds, &[], b"").await;
      assert_eq!(fallback_txt.status, 200);
      assert_eq!(fallback_txt.body, sample_40k);

      let sessions_before = obj.open_session_calls.get();
      let session_ranges_before = obj.session_range_calls.get();
      let ssec_get = send_signed(
        addr,
        &host,
        "GET",
        "/zc-bkt/secret-200k.bin",
        creds,
        &[
          ("range", "bytes=0-199999"),
          ssec_hdrs[1],
          ssec_hdrs[2],
          ssec_hdrs[3],
        ],
        b"",
      )
      .await;
      assert_eq!(ssec_get.status, 206);
      assert_eq!(ssec_get.body, ssec_200k);
      assert!(obj.open_session_calls.get() > sessions_before);
      assert!(obj.session_range_calls.get() > session_ranges_before);

      // 4. Small (<= 64 KiB) literal-SHA256 PUT with Expect: 100-continue skips early read_body.
      let small_body = vec![0x33u8; SMALL_EXPECT_LEN];
      let real_sha = sha256_hex(&small_body);

      let mut bad_sock = ok_or_fail(
        TcpStream::connect(current_net_core(), addr).await,
        "connect bad expect",
      );
      let bad_head = build_expect_head(
        &host,
        "/zc-bkt/small-expect.bin",
        ("AKIA_BAD_KEY", b"wrong-secret"),
        SMALL_EXPECT_LEN,
        &real_sha,
      );
      write_all(&mut bad_sock, &bad_head).await;
      let mut bad_raw = Vec::new();
      let bad_resp = read_one_http_message(&mut bad_sock, &mut bad_raw).await;
      assert_s3_err(&bad_resp, 403, "InvalidAccessKeyId", "small expect guard");
      assert_eq!(find_header(&bad_resp.headers, "connection"), Some("close"));

      let mut ok_sock = ok_or_fail(
        TcpStream::connect(current_net_core(), addr).await,
        "connect ok expect",
      );
      let ok_head = build_expect_head(
        &host,
        "/zc-bkt/small-expect.bin",
        creds,
        SMALL_EXPECT_LEN,
        &real_sha,
      );
      write_all(&mut ok_sock, &ok_head).await;
      let mut ok_raw = Vec::new();
      let cont = read_one_http_message(&mut ok_sock, &mut ok_raw).await;
      assert_eq!(cont.status, 100);
      write_all(&mut ok_sock, &small_body).await;
      let ok_resp = read_one_http_message(&mut ok_sock, &mut ok_raw).await;
      assert_eq!(ok_resp.status, 200);

      let mut mismatch_sock = ok_or_fail(
        TcpStream::connect(current_net_core(), addr).await,
        "connect mismatch expect",
      );
      let mismatch_head = build_expect_head(
        &host,
        "/zc-bkt/small-mismatch.bin",
        creds,
        SMALL_EXPECT_LEN,
        &sha256_hex(&[0x44u8; SMALL_EXPECT_LEN]),
      );
      write_all(&mut mismatch_sock, &mismatch_head).await;
      let mut mm_raw = Vec::new();
      let mm_cont = read_one_http_message(&mut mismatch_sock, &mut mm_raw).await;
      assert_eq!(mm_cont.status, 100);
      write_all(&mut mismatch_sock, &small_body).await;
      let mm_resp = read_one_http_message(&mut mismatch_sock, &mut mm_raw).await;
      assert_s3_err(
        &mm_resp,
        400,
        "XAmzContentSHA256Mismatch",
        "small expect digest mismatch",
      );

      let _ = remove_file(&backing_path);
      stop.trigger();
      let _ = srv.await;
      Ok::<(), S3Error>(())
    }),
    "os5_15 test runtime",
  );
}
