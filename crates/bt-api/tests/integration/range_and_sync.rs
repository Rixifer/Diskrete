//! Mandatory RFC 9110 HTTP `Range` 16-stream concurrent seek stress test +
//! monotonic `rid` WebSocket delta-sync & 10,000-torrent pagination suite (`bt-api`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;

use bt_api::{
    AuthStore, ControlClient, ControlPlaneServer, ControlServerConfig, DeltaSyncPacket,
    PaginatedTorrentsResponse, RateLimitConfig, RbacScope, SecurityConfig, SharedSnapshotStore,
    TorrentFilter, TorrentListQuery, TorrentSortField, TorrentUiState, TorrentView,
};
use bt_bencode::BencodeValue;
use bt_core::{DiskEngine as _, SessionConfig, SessionOptions, SessionSupervisor, SwarmDisk};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_metainfo::{TorrentId, TorrentMetainfo, parse_torrent};
use bt_net::{CompartmentPolicy, DnsPolicy, SimNetHarness, StrictTlsConfig};
use bt_sim::{
    Clock, DeterministicRng as _, SimClock, SimDisk, SimDiskConfig, SimRng, VirtualStorage,
};
use bt_state::{CompactBitfield, EphemeralStateStore, TorrentResumeRecord};
use bt_sys::LocalIpcEndpoint;
use sha1::{Digest as _, Sha1};

struct TempIpcDir(PathBuf);

impl TempIpcDir {
    fn new(tag: &str) -> Self {
        let mut raw = [0_u8; 4];
        let _ = getrandom::fill(&mut raw);
        let id = u32::from_le_bytes(raw);
        let dir = std::env::temp_dir().join(format!("bt_api_rs_{tag}_{id:08x}"));
        let _ = std::fs::create_dir_all(&dir);
        Self(dir)
    }

    fn ipc_endpoint(&self, tag: &str) -> LocalIpcEndpoint {
        #[cfg(unix)]
        {
            let _ = tag;
            LocalIpcEndpoint::from_data_dir(&self.0)
        }
        #[cfg(windows)]
        {
            let mut raw = [0_u8; 4];
            let _ = getrandom::fill(&mut raw);
            let id = u32::from_le_bytes(raw);
            let name = format!(r"\\.\pipe\bt-rs-{tag}-{id:08x}");
            LocalIpcEndpoint::from_raw(&name)
                .unwrap_or_else(|e| panic!("pipe endpoint failed: {e}"))
        }
    }
}

impl Drop for TempIpcDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn empty_tls() -> StrictTlsConfig {
    StrictTlsConfig::with_custom_roots(std::iter::empty())
        .unwrap_or_else(|e| panic!("empty TLS init failed: {e}"))
}

fn build_v1_single_file(name: &str, piece_len: u32, payload: &[u8]) -> TorrentMetainfo {
    let mut pieces = Vec::new();
    let pl_usize = usize::try_from(piece_len).unwrap_or(16_384);
    for chunk in payload.chunks(pl_usize) {
        pieces.extend_from_slice(&Sha1::digest(chunk));
    }
    let info = BencodeValue::Dict(BTreeMap::from([
        (
            b"length".to_vec(),
            BencodeValue::Int(i64::try_from(payload.len()).unwrap_or(0)),
        ),
        (
            b"name".to_vec(),
            BencodeValue::Bytes(name.as_bytes().to_vec()),
        ),
        (
            b"piece length".to_vec(),
            BencodeValue::Int(i64::from(piece_len)),
        ),
        (b"pieces".to_vec(), BencodeValue::Bytes(pieces)),
    ]));
    let root = BencodeValue::Dict(BTreeMap::from([(b"info".to_vec(), info)]));
    let raw = bt_bencode::encode_value(&root);
    parse_torrent(&raw).unwrap_or_else(|e| panic!("parse torrent failed: {e}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rfc9110_range_16_concurrent_seeks_and_cancellation_stress() {
    let total_len: usize = 1024 * 1024; // 1 MiB (32 x 32 KiB pieces)
    let piece_len: u32 = 32 * 1024;
    let mut master_bytes = vec![0_u8; total_len];
    SimRng::fill_pattern_at(0xBEEF_9110, 0, &mut master_bytes);
    let meta = build_v1_single_file("video_stream.mkv", piece_len, &master_bytes);

    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x9110_0001);
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 60));
    harness.add_interface("lan0", vec![lan_ip]);
    let transport = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    ));

    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0xD15C_9110);
    sim_disk.set_mounted("/media", true);
    assert!(
        sim_disk
            .write_at("/media", "video_stream.mkv", 0, &master_bytes)
            .is_ok()
    );
    assert!(sim_disk.fsync_all("/media").is_ok());

    let backend = Arc::new(SimStorageBackend::new(sim_disk));
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 4,
            hash_threads: 2,
            ..DiskConfig::default()
        },
        backend,
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let state = Arc::new(EphemeralStateStore::new_locked());

    let mut opts = SessionOptions::new(SessionConfig::default(), empty_tls());
    opts.enable_tcp_listener = false;
    opts.enable_utp = false;
    opts.enable_dht = false;

    let session = SessionSupervisor::start(
        opts,
        Arc::clone(&clock) as Arc<dyn Clock>,
        transport,
        Arc::clone(&disk) as Arc<dyn SwarmDisk>,
        state,
    )
    .await
    .unwrap_or_else(|e| panic!("session start failed: {e}"));

    // Torrent 1: fully acquired seedable media file for 16-stream concurrent seek verification.
    let tid = TorrentId(1);
    let num_pieces = u32::try_from(meta.piece_count()).unwrap_or(0);
    let mut have_bf = CompactBitfield::new(num_pieces);
    for p in 0..num_pieces {
        have_bf.set(p, true);
    }
    let resume = TorrentResumeRecord {
        have_bitfield: have_bf.into_bytes(),
        left: 0,
        ..TorrentResumeRecord::new(tid, meta.info_hashes, "/media", num_pieces)
    };
    let mut partial_bytes = vec![0_u8; total_len];
    SimRng::fill_pattern_at(0xBEEF_9111, 0, &mut partial_bytes);
    let meta_partial = build_v1_single_file("partial_stream.mkv", piece_len, &partial_bytes);
    session
        .add_torrent_with_resume(tid, "/media", meta, Some(resume), Vec::new(), None)
        .await
        .unwrap_or_else(|e| panic!("add seeded torrent failed: {e}"));

    // Torrent 2: empty / partial torrent to verify instant seek cancellation without deadlock.
    let tid_partial = TorrentId(2);
    session
        .add_torrent(
            tid_partial,
            "/media_partial",
            meta_partial,
            Vec::new(),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("add partial torrent failed: {e}"));

    let tmp = TempIpcDir::new("range");
    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let stream_tok = auth
        .mint_credential(RbacScope::StreamOnly, false, None)
        .unwrap_or_else(|e| panic!("mint StreamOnly token failed: {e}"));

    let server = ControlPlaneServer::start(
        session.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
        auth,
        ControlServerConfig {
            local_ipc: tmp.ipc_endpoint("range"),
            security: SecurityConfig::default(),
            lan_https: None,
            lan_listener_override: None,
            snapshot_tick_ms: 100,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("control server start failed: {e}"));

    let client = ControlClient::for_local_ipc(server.local_ipc_endpoint().clone())
        .with_bearer_token(&stream_tok.raw_token);

    // 1. Verify `/files` metadata & container header pieces via StreamOnly scope.
    let files_meta = client
        .torrent_files(1)
        .await
        .unwrap_or_else(|e| panic!("files meta failed: {e}"));
    assert_eq!(files_meta.total_size, u64::try_from(total_len).unwrap_or(0));
    assert!(files_meta.header_pieces.contains(&0));
    assert!(
        files_meta
            .header_pieces
            .contains(&(num_pieces.saturating_sub(1)))
    );

    // 2. Verify full 200 OK (`Accept-Ranges: bytes`), suffix range `-4096`, open-ended,
    //    clamped EOF range, and 416 edge cases.
    let full = client
        .raw_request("GET", "/api/v1/torrents/1/stream", &[], None)
        .await
        .unwrap_or_else(|e| panic!("200 stream failed: {e}"));
    assert_eq!(full.status, 200);
    assert_eq!(
        full.headers.get("accept-ranges").map(String::as_str),
        Some("bytes")
    );
    assert_eq!(
        full.headers
            .get("x-content-type-options")
            .map(String::as_str),
        Some("nosniff")
    );
    assert_eq!(
        full.headers.get("content-type").map(String::as_str),
        Some("video/x-matroska")
    );
    assert_eq!(full.body.len(), total_len);
    assert_eq!(
        SimRng::fnv1a_64(&full.body),
        SimRng::fnv1a_64(&master_bytes)
    );

    let suffix = client
        .raw_request(
            "GET",
            "/api/v1/torrents/1/stream",
            &[("Range", "bytes=-4096")],
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("suffix range failed: {e}"));
    assert_eq!(suffix.status, 206);
    assert_eq!(
        suffix
            .headers
            .get("x-content-type-options")
            .map(String::as_str),
        Some("nosniff")
    );
    assert_eq!(
        suffix.headers.get("content-range").map(String::as_str),
        Some("bytes 1044480-1048575/1048576")
    );
    let tail_start = total_len.saturating_sub(4096);
    assert_eq!(
        SimRng::fnv1a_64(&suffix.body),
        SimRng::fnv1a_64(master_bytes.get(tail_start..).unwrap_or(&[]))
    );

    let clamped = client
        .raw_request(
            "GET",
            "/api/v1/torrents/1/stream",
            &[("Range", "bytes=1040000-99999999")],
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("clamped EOF range failed: {e}"));
    assert_eq!(clamped.status, 206);
    assert_eq!(
        clamped.headers.get("content-range").map(String::as_str),
        Some("bytes 1040000-1048575/1048576")
    );
    assert_eq!(
        SimRng::fnv1a_64(&clamped.body),
        SimRng::fnv1a_64(master_bytes.get(1_040_000..).unwrap_or(&[]))
    );

    for bad_range in [
        "bytes=1048576-",
        "bytes=-0",
        "bytes=5000-1000",
        "bytes=0-10,20-30",
        "items=0-10",
    ] {
        let r416 = client
            .raw_request(
                "GET",
                "/api/v1/torrents/1/stream",
                &[("Range", bad_range)],
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("416 req failed: {e}"));
        assert_eq!(r416.status, 416, "expected 416 for {bad_range}");
        assert_eq!(
            r416.headers
                .get("x-content-type-options")
                .map(String::as_str),
            Some("nosniff")
        );
        assert_eq!(
            r416.headers.get("content-range").map(String::as_str),
            Some("bytes */1048576")
        );
    }

    // 3. 16-stream concurrent HTTP `Range` seek stress test!
    let master_arc = Arc::new(master_bytes);
    let mut joins = Vec::with_capacity(16);
    for worker in 0..16_u64 {
        let cli = client.clone();
        let data = Arc::clone(&master_arc);
        joins.push(tokio::spawn(async move {
            let mut rng = SimRng::from_seed(0x16_0000 ^ worker.wrapping_mul(0x9E37_79B9));
            let total_u64 = u64::try_from(data.len()).unwrap_or(0);
            for iter in 0..8_u32 {
                let sid = format!("player-{worker}");
                let (hdr, expected_start, expected_end_excl) =
                    match worker.saturating_add(u64::from(iter)) & 3 {
                        0 => {
                            let start = rng.next_u64().checked_rem(total_u64).unwrap_or(0);
                            let span = rng
                                .next_u64()
                                .checked_rem(96 * 1024)
                                .unwrap_or(0)
                                .saturating_add(1);
                            let end_incl =
                                start.saturating_add(span).min(total_u64.saturating_sub(1));
                            (
                                format!("bytes={start}-{end_incl}"),
                                start,
                                end_incl.saturating_add(1),
                            )
                        }
                        1 => {
                            let suffix_len = rng
                                .next_u64()
                                .checked_rem(32 * 1024)
                                .unwrap_or(0)
                                .saturating_add(1);
                            let start = total_u64.saturating_sub(suffix_len);
                            (format!("bytes=-{suffix_len}"), start, total_u64)
                        }
                        2 => {
                            let tail = rng
                                .next_u64()
                                .checked_rem(64 * 1024)
                                .unwrap_or(0)
                                .saturating_add(1);
                            let start = total_u64.saturating_sub(tail);
                            (format!("bytes={start}-"), start, total_u64)
                        }
                        _ => {
                            // Overshoot EOF to stress boundary clamping concurrently
                            let start = total_u64.saturating_sub(12_345);
                            (format!("bytes={start}-99999999"), start, total_u64)
                        }
                    };
                let resp = cli
                    .raw_request(
                        "GET",
                        "/api/v1/torrents/1/stream",
                        &[("Range", &hdr), ("X-Stream-Id", &sid)],
                        None,
                    )
                    .await
                    .unwrap_or_else(|e| panic!("worker {worker} iter {iter} error: {e}"));
                assert_eq!(resp.status, 206, "worker {worker} range {hdr}");
                let s_usize = usize::try_from(expected_start).unwrap_or(0);
                let e_usize = usize::try_from(expected_end_excl).unwrap_or(0);
                let exp_slice = data.get(s_usize..e_usize).unwrap_or(&[]);
                assert_eq!(resp.body.len(), exp_slice.len(), "len mismatch for {hdr}");
                assert_eq!(
                    SimRng::fnv1a_64(&resp.body),
                    SimRng::fnv1a_64(exp_slice),
                    "PRNG FNV-1a corruption for {hdr}"
                );
            }
        }));
    }
    for jh in joins {
        jh.await
            .unwrap_or_else(|e| panic!("concurrent stream worker panicked: {e}"));
    }

    // 4. Instant seek cancellation test on partial torrent (piece not present -> cancels on new seek).
    let cli_a = client.clone();
    let blocked_stream = tokio::spawn(async move {
        cli_a
            .raw_request(
                "GET",
                "/api/v1/torrents/2/stream",
                &[
                    ("Range", "bytes=655360-671743"),
                    ("X-Stream-Id", "seek-slot"),
                ],
                None,
            )
            .await
    });
    // Yield briefly so stream A enters `stream_next_range_chunk` wait state.
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    assert_eq!(server.runtime().streams.active_count(), 1);

    // Launch superseding seek B on the same `X-Stream-Id`, then drop/cancel both by pausing torrent 2.
    let cli_b = client.clone();
    let second_stream = tokio::spawn(async move {
        cli_b
            .raw_request(
                "GET",
                "/api/v1/torrents/2/stream",
                &[("Range", "bytes=0-16383"), ("X-Stream-Id", "seek-slot")],
                None,
            )
            .await
    });
    // Wait briefly for B to supersede A cleanly — A MUST finish immediately!
    let a_res = tokio::time::timeout(std::time::Duration::from_secs(2), blocked_stream)
        .await
        .unwrap_or_else(|_| panic!("superseded stream A failed to cancel immediately"));
    assert!(a_res.is_ok());

    session
        .remove_torrent(tid_partial, false)
        .await
        .unwrap_or_else(|e| panic!("remove partial failed: {e}"));
    let b_res = tokio::time::timeout(std::time::Duration::from_secs(2), second_stream)
        .await
        .unwrap_or_else(|_| panic!("stream B did not cancel on torrent removal"));
    assert!(b_res.is_ok());
    assert_eq!(server.runtime().streams.active_count(), 0);

    // Zero disk write-pool deadlock / leaked dirty buffers!
    let stats = disk.stats();
    assert_eq!(stats.dirty_blocks, 0);
    assert!(stats.reads_completed >= 128);

    server.shutdown().await;
    session.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_monotonic_rid_delta_sync_and_10k_pagination() {
    // Part A: Live WebSocket RFC 6455 monotonic `rid` delta-sync over Local IPC!
    let tmp = TempIpcDir::new("ws");
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x0D15_5A7C);
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 61));
    harness.add_interface("lan0", vec![lan_ip]);
    let transport = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    ));
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0x5A7C);
    sim_disk.set_mounted("/dl", true);
    let backend = Arc::new(SimStorageBackend::new(sim_disk));
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        backend,
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let state = Arc::new(EphemeralStateStore::new_locked());
    let mut opts = SessionOptions::new(SessionConfig::default(), empty_tls());
    opts.enable_tcp_listener = false;
    opts.enable_utp = false;
    opts.enable_dht = false;

    let session = SessionSupervisor::start(
        opts,
        Arc::clone(&clock) as Arc<dyn Clock>,
        transport,
        disk,
        state,
    )
    .await
    .unwrap_or_else(|e| panic!("session failed: {e}"));

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let server = ControlPlaneServer::start(
        session.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
        auth,
        ControlServerConfig {
            local_ipc: tmp.ipc_endpoint("ws"),
            security: SecurityConfig::default(),
            lan_https: None,
            lan_listener_override: None,
            snapshot_tick_ms: 50,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("server failed: {e}"));

    let client = ControlClient::for_local_ipc(server.local_ipc_endpoint().clone());
    let mut ws = client
        .connect_ws(Some(0))
        .await
        .unwrap_or_else(|e| panic!("WS connect failed: {e}"));

    // 1. Initial full_update frame (`since_rid=0`).
    let pkt1 = ws
        .next_delta_packet()
        .await
        .unwrap_or_else(|e| panic!("WS frame 1 failed: {e}"))
        .unwrap_or_else(|| panic!("WS closed unexpectedly"));
    assert!(pkt1.frame.full_update);
    assert!(pkt1.frame.rid >= 1);
    let rid1 = pkt1.frame.rid;

    // 2. Add torrent #10 -> next frame MUST have `rid > rid1` and `full_update = false`!
    let mut payload = vec![0_u8; 32 * 1024];
    SimRng::fill_pattern_at(0x7001, 0, &mut payload);
    let meta = build_v1_single_file("ws_item.bin", 16 * 1024, &payload);
    session
        .add_torrent(TorrentId(10), "/dl/ws", meta, Vec::new(), None)
        .await
        .unwrap_or_else(|e| panic!("add failed: {e}"));

    let pkt2: DeltaSyncPacket =
        tokio::time::timeout(std::time::Duration::from_secs(2), ws.next_delta_packet())
            .await
            .unwrap_or_else(|_| panic!("WS delta add timeout"))
            .unwrap_or_else(|e| panic!("WS frame 2 failed: {e}"))
            .unwrap_or_else(|| panic!("WS closed cleanly before frame 2"));
    assert!(!pkt2.frame.full_update);
    assert!(pkt2.frame.rid > rid1);
    assert_eq!(pkt2.torrents.len(), 1);
    assert_eq!(pkt2.torrents.first().map(|t| t.id), Some(10));

    // 3. Pause torrent #10 -> emits minimal `TorrentPatch` with ONLY changed fields!
    client
        .pause_torrent(10)
        .await
        .unwrap_or_else(|e| panic!("pause failed: {e}"));
    let pkt3 = tokio::time::timeout(std::time::Duration::from_secs(2), ws.next_delta_packet())
        .await
        .unwrap_or_else(|_| panic!("WS delta patch timeout"))
        .unwrap_or_else(|e| panic!("WS frame 3 failed: {e}"))
        .unwrap_or_else(|| panic!("WS closed cleanly before frame 3"));
    assert!(!pkt3.frame.full_update);
    assert!(pkt3.frame.rid > pkt2.frame.rid);
    assert_eq!(pkt3.patches.len(), 1);
    assert_eq!(pkt3.patches.first().and_then(|p| p.paused), Some(true));
    assert_eq!(pkt3.patches.first().and_then(|p| p.name.as_ref()), None);

    // 4. Remove torrent #10 -> emits `removed = [TorrentId(10)]`!
    client
        .remove_torrent(10, false)
        .await
        .unwrap_or_else(|e| panic!("remove failed: {e}"));
    let pkt4 = tokio::time::timeout(std::time::Duration::from_secs(2), ws.next_delta_packet())
        .await
        .unwrap_or_else(|_| panic!("WS delta remove timeout"))
        .unwrap_or_else(|e| panic!("WS frame 4 failed: {e}"))
        .unwrap_or_else(|| panic!("WS closed cleanly before frame 4"));
    assert!(!pkt4.frame.full_update);
    assert!(pkt4.frame.rid > pkt3.frame.rid);
    assert_eq!(pkt4.frame.removed, vec![TorrentId(10)]);

    // Part B: 10,000-torrent shared snapshot filtering, searching, sorting & pagination!
    let store = SharedSnapshotStore::new(64);
    let mut bulk = Vec::with_capacity(10_000);
    for i in 0..10_000_u64 {
        let id = i.saturating_add(1);
        let paused = id.is_multiple_of(5);
        let is_seeding = !paused && id.is_multiple_of(3);
        let is_finished = is_seeding;
        let left_bytes = if is_seeding {
            0
        } else {
            id.saturating_mul(1024)
        };
        let total_size = 20_000_u64.saturating_mul(1024);
        let ui_state = if paused {
            TorrentUiState::Paused
        } else if is_seeding {
            TorrentUiState::Seeding
        } else {
            TorrentUiState::Downloading
        };
        let tag = if id == 7_777 {
            "rare_target_iso"
        } else {
            "distro_pack"
        };
        bulk.push(TorrentView {
            id,
            generation: 1,
            name: format!("{tag}_{id:05}"),
            info_hash_v1: format!("{id:040x}"),
            info_hash_v2: None,
            save_path: "/dl".to_owned(),
            ui_state,
            is_private: false,
            paused,
            metadata_known: true,
            is_finished,
            is_seeding,
            progress_ppm: if is_seeding {
                1_000_000
            } else {
                u32::try_from(i.checked_rem(900_000).unwrap_or(0)).unwrap_or(0)
            },
            num_pieces: 100,
            num_have: if is_seeding { 100 } else { 10 },
            num_flushed: if is_seeding { 100 } else { 10 },
            total_size,
            left_bytes,
            download_rate_bps: 0,
            upload_rate_bps: 0,
            eta_secs: None,
            uploaded_delta: id,
            downloaded_delta: id.saturating_mul(2),
            connected_peers: usize::try_from(id.checked_rem(17).unwrap_or(0)).unwrap_or(0),
            known_peers: 50,
            banned_peers: 0,
            encrypted_peers: 0,
            mse_fallback_peers: 0,
            blocked_internal_peers: 0,
            awaiting_file_selection: false,
            quarantine_reason: None,
            paused_for_exit_change: false,
            has_unregistered_tracker: false,
            primary_tracker_domain: None,
        });
    }
    let bulk_rid = store.apply_snapshot(bulk);
    assert!(bulk_rid > 1);

    let search_hit: PaginatedTorrentsResponse = store.query_paginated(&TorrentListQuery {
        filter: TorrentFilter::Downloading,
        search: Some("RARE_TARGET".to_owned()),
        tracker_domain: None,
        sort: TorrentSortField::Id,
        descending: false,
        offset: 0,
        limit: 50,
    });
    assert_eq!(search_hit.total_torrents, 10_000);
    assert_eq!(search_hit.total_matching, 1);
    assert_eq!(search_hit.items.first().map(|t| t.id), Some(7_777));

    let paged_seeding = store.query_paginated(&TorrentListQuery {
        filter: TorrentFilter::Seeding,
        search: None,
        tracker_domain: None,
        sort: TorrentSortField::Uploaded,
        descending: true,
        offset: 10,
        limit: 25,
    });
    assert_eq!(paged_seeding.items.len(), 25);
    assert!(
        paged_seeding
            .items
            .windows(2)
            .all(|w| { w.first().map(|a| a.uploaded_delta) >= w.get(1).map(|b| b.uploaded_delta) })
    );

    server.shutdown().await;
    session.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_never_serves_unverified_piece_bytes_even_when_present_on_disk() {
    let total_len: usize = 64 * 1024;
    let piece_len: u32 = 32 * 1024;
    let mut master_bytes = vec![0_u8; total_len];
    SimRng::fill_pattern_at(0xDEAD_BEEF, 0, &mut master_bytes);
    let meta = build_v1_single_file("unverified_on_disk.mp4", piece_len, &master_bytes);

    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x9110_DEAD);
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 62));
    harness.add_interface("lan0", vec![lan_ip]);
    let transport = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    ));

    // Pre-populate the file bytes on disk BEFORE adding the torrent without any verified pieces.
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0xD15C_DEAD);
    sim_disk.set_mounted("/unverified", true);
    assert!(
        sim_disk
            .write_at("/unverified", "unverified_on_disk.mp4", 0, &master_bytes)
            .is_ok()
    );
    assert!(sim_disk.fsync_all("/unverified").is_ok());

    let backend = Arc::new(SimStorageBackend::new(sim_disk));
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        backend,
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let state = Arc::new(EphemeralStateStore::new_locked());

    let mut opts = SessionOptions::new(SessionConfig::default(), empty_tls());
    opts.enable_tcp_listener = false;
    opts.enable_utp = false;
    opts.enable_dht = false;

    let session = SessionSupervisor::start(
        opts,
        Arc::clone(&clock) as Arc<dyn Clock>,
        transport,
        Arc::clone(&disk) as Arc<dyn SwarmDisk>,
        state,
    )
    .await
    .unwrap_or_else(|e| panic!("session start failed: {e}"));

    let tid = TorrentId(99);
    session
        .add_torrent(tid, "/unverified", meta, Vec::new(), None)
        .await
        .unwrap_or_else(|e| panic!("add unverified torrent failed: {e}"));

    let tmp = TempIpcDir::new("unverified");
    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let stream_tok = auth
        .mint_credential(RbacScope::StreamOnly, false, None)
        .unwrap_or_else(|e| panic!("mint StreamOnly token failed: {e}"));

    let server = ControlPlaneServer::start(
        session.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
        auth,
        ControlServerConfig {
            local_ipc: tmp.ipc_endpoint("unverified"),
            security: SecurityConfig::default(),
            lan_https: None,
            lan_listener_override: None,
            snapshot_tick_ms: 50,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("control server start failed: {e}"));

    let client = ControlClient::for_local_ipc(server.local_ipc_endpoint().clone())
        .with_bearer_token(&stream_tok.raw_token);

    let cli = client.clone();
    let blocked_req = tokio::spawn(async move {
        cli.raw_request(
            "GET",
            "/api/v1/torrents/99/stream/0",
            &[("Range", "bytes=0-16383"), ("X-Stream-Id", "neg-ctrl")],
            None,
        )
        .await
    });

    // Even after waiting 150 ms with matching bytes sitting on disk, piece 0 is not verified so
    // the stream MUST remain blocked and serve 0 payload bytes.
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert!(
        !blocked_req.is_finished(),
        "stream must NOT complete when disk bytes have not passed PiecePassed verification"
    );
    assert_eq!(server.runtime().streams.active_count(), 1);

    session
        .remove_torrent(tid, false)
        .await
        .unwrap_or_else(|e| panic!("remove unverified torrent failed: {e}"));
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), blocked_req)
        .await
        .unwrap_or_else(|_| panic!("blocked stream did not cancel cleanly on removal"));
    assert_eq!(server.runtime().streams.active_count(), 0);

    server.shutdown().await;
    session.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn incremental_dirty_sync_loop_and_dirty_views_match_full_snapshot() {
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0xD177_1001);
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 63));
    harness.add_interface("lan0", vec![lan_ip]);
    let transport = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    ));
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0xD177_1002);
    sim_disk.set_mounted("/dl", true);
    let backend = Arc::new(SimStorageBackend::new(sim_disk));
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        backend,
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let state = Arc::new(EphemeralStateStore::new_locked());
    let mut opts = SessionOptions::new(SessionConfig::default(), empty_tls());
    opts.enable_tcp_listener = false;
    opts.enable_utp = false;
    opts.enable_dht = false;

    let session = SessionSupervisor::start(
        opts,
        Arc::clone(&clock) as Arc<dyn Clock>,
        transport,
        disk,
        state,
    )
    .await
    .unwrap_or_else(|e| panic!("session start failed: {e}"));

    let store = Arc::new(SharedSnapshotStore::new(64));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    // Use a long tick so the 250 ms SwarmEvent debounce drives incremental updates well
    // before any periodic reconcile fallback.
    let loop_jh = store.spawn_session_sync_loop(session.clone(), shutdown_rx, 250);
    let mut rid_rx = store.subscribe_rid();

    // 1. Add two torrents directly on SessionHandle (triggers SwarmEvent::TorrentAdded).
    let mut payload = vec![0_u8; 32 * 1024];
    SimRng::fill_pattern_at(0xD177_2001, 0, &mut payload);
    let meta1 = build_v1_single_file("dirty_one.bin", 16 * 1024, &payload);
    let meta2 = build_v1_single_file("dirty_two.bin", 16 * 1024, &payload);
    session
        .add_torrent(TorrentId(101), "/dl/101", meta1, Vec::new(), None)
        .await
        .unwrap_or_else(|e| panic!("add 101 failed: {e}"));
    session
        .add_torrent(TorrentId(102), "/dl/102", meta2, Vec::new(), None)
        .await
        .unwrap_or_else(|e| panic!("add 102 failed: {e}"));

    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            if store.get_torrent(TorrentId(101)).is_some()
                && store.get_torrent(TorrentId(102)).is_some()
            {
                break;
            }
            if rid_rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("incremental sync loop did not ingest TorrentAdded events"));

    let full_check = SharedSnapshotStore::new(64);
    let _ = full_check.refresh_from_session(&session).await;
    assert_eq!(store.all_views(), full_check.all_views());
    let mut expected_stats = full_check.server_stats();
    expected_stats.rid = store.current_rid();
    assert_eq!(store.server_stats(), expected_stats);

    // 2. Remove torrent 101 (triggers SwarmEvent::TorrentRemoved) -> incremental removal matches full snapshot.
    session
        .remove_torrent(TorrentId(101), false)
        .await
        .unwrap_or_else(|e| panic!("remove 101 failed: {e}"));
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            if store.get_torrent(TorrentId(101)).is_none() {
                break;
            }
            if rid_rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("incremental sync loop did not ingest TorrentRemoved event"));

    let full_check_after = SharedSnapshotStore::new(64);
    let _ = full_check_after.refresh_from_session(&session).await;
    assert_eq!(store.all_views(), full_check_after.all_views());
    let mut expected_stats_after = full_check_after.server_stats();
    expected_stats_after.rid = store.current_rid();
    assert_eq!(store.server_stats(), expected_stats_after);

    let _ = shutdown_tx.send(true);
    let _ = loop_jh.await;
    session.shutdown().await;
}
