//! Reproducible `--release` 10,000-torrent `bt-api` HTTP pagination, `SharedSnapshotStore`
//! `rid` delta-sync, RSS, and idle CPU benchmark.
//!
//! Run on Linux/WSL2:
//! `cargo run --release -p bt-api --example scale_10k_bench`

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bt_api::{
    AuthStore, ControlClient, ControlPlaneServer, ControlServerConfig, PaginatedTorrentsResponse,
    RateLimitConfig, SecurityConfig, SharedSnapshotStore, TorrentUiState, TorrentView,
};
use bt_bencode::BencodeValue;
use bt_core::{SessionConfig, SessionOptions, SessionSupervisor, SwarmDisk};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_metainfo::{TorrentId, TorrentMetainfo, parse_torrent};
use bt_net::{CompartmentPolicy, DnsPolicy, SimNetHarness, StrictTlsConfig};
use bt_sim::{Clock, SimDisk, SimDiskConfig, SystemClock, VirtualStorage};
use bt_state::{CompactBitfield, EphemeralStateStore, TorrentResumeRecord};
use bt_sys::LocalIpcEndpoint;

struct TempIpcDir(PathBuf);

impl TempIpcDir {
    fn new(tag: &str) -> Self {
        let mut raw = [0_u8; 4];
        let _ = getrandom::fill(&mut raw);
        let id = u32::from_le_bytes(raw);
        let dir = std::env::temp_dir().join(format!("bt_api_scale_{tag}_{id:08x}"));
        let _ = std::fs::create_dir_all(&dir);
        Self(dir)
    }

    fn endpoint(&self, tag: &str) -> LocalIpcEndpoint {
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
            let name = format!(r"\\.\pipe\bt-api-scale-{tag}-{id:08x}");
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
    let Ok(tls) = StrictTlsConfig::with_custom_roots(std::iter::empty()) else {
        panic!("empty RootCertStore must initialize");
    };
    tls
}

fn make_seed_metainfo(id: u64) -> TorrentMetainfo {
    let piece_length = 262_144_u32;
    let num_pieces = 64_u32;
    let file_len = u64::from(piece_length).saturating_mul(u64::from(num_pieces));
    let mut pieces = vec![0_u8; (num_pieces as usize).saturating_mul(20)];
    let tag = id.to_le_bytes();
    for (idx, chunk) in pieces.as_chunks_mut::<20>().0.iter_mut().enumerate() {
        let p_le = u32::try_from(idx).unwrap_or(0).to_le_bytes();
        if let Some(dst) = chunk.get_mut(..8) {
            dst.copy_from_slice(&tag);
        }
        if let Some(dst) = chunk.get_mut(8..12) {
            dst.copy_from_slice(&p_le);
        }
    }
    let name = if id == 7_777 {
        format!("rare_target_release_{id:05}.mkv")
    } else {
        format!("distro_pack_archive_{id:05}.iso")
    };
    let mut info_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    info_map.insert(
        b"length".to_vec(),
        BencodeValue::Int(i64::try_from(file_len).unwrap_or(0)),
    );
    info_map.insert(b"name".to_vec(), BencodeValue::Bytes(name.into_bytes()));
    info_map.insert(
        b"piece length".to_vec(),
        BencodeValue::Int(i64::from(piece_length)),
    );
    info_map.insert(b"pieces".to_vec(), BencodeValue::Bytes(pieces));
    let mut root_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    root_map.insert(b"info".to_vec(), BencodeValue::Dict(info_map));
    let raw = bt_bencode::encode_value(&BencodeValue::Dict(root_map));
    parse_torrent(&raw).unwrap_or_else(|e| panic!("parse_torrent failed: {e}"))
}

fn make_full_resume(meta: &TorrentMetainfo, id: TorrentId, save_path: &str) -> TorrentResumeRecord {
    let num_pieces = u32::try_from(meta.piece_count()).unwrap_or(0);
    let mut bf = CompactBitfield::new(num_pieces);
    for p in 0..num_pieces {
        bf.set(p, true);
    }
    let mut rec = TorrentResumeRecord::new(id, meta.info_hashes, save_path, num_pieces);
    rec.have_bitfield = bf.into_bytes();
    rec.left = 0;
    rec
}

#[cfg(target_os = "linux")]
fn read_vm_rss_bytes() -> u64 {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: u64 = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            return kb.saturating_mul(1024);
        }
    }
    0
}

#[cfg(not(target_os = "linux"))]
fn read_vm_rss_bytes() -> u64 {
    0
}

#[cfg(target_os = "linux")]
fn read_process_cpu_ns() -> u64 {
    if let Ok(sched) = std::fs::read_to_string("/proc/self/schedstat")
        && let Some(first) = sched.split_whitespace().next()
        && let Ok(ns) = first.parse::<u64>()
    {
        return ns;
    }
    let Ok(stat) = std::fs::read_to_string("/proc/self/stat") else {
        return 0;
    };
    let Some(after_comm) = stat.rsplit_once(')').map(|(_, tail)| tail) else {
        return 0;
    };
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    let utime: u64 = fields.get(11).and_then(|s| s.parse().ok()).unwrap_or(0);
    let stime: u64 = fields.get(12).and_then(|s| s.parse().ok()).unwrap_or(0);
    utime.saturating_add(stime).saturating_mul(10_000_000)
}

#[cfg(not(target_os = "linux"))]
fn read_process_cpu_ns() -> u64 {
    0
}

fn format_mib(bytes: u64) -> f64 {
    let mib_div = 1024_u64.saturating_mul(1024);
    let whole = bytes.checked_div(mib_div).unwrap_or(0);
    let rem = bytes.checked_rem(mib_div).unwrap_or(0);
    (whole as f64) + ((rem as f64) / (mib_div as f64))
}

fn percentile_ms(samples: &mut [Duration], pct: usize) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    samples.sort_unstable();
    let idx = samples
        .len()
        .saturating_sub(1)
        .saturating_mul(pct)
        .checked_div(100)
        .unwrap_or(0);
    samples.get(idx).map_or(0.0, |d| (d.as_secs_f64()) * 1000.0)
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
    let harness = SimNetHarness::new(0xA91_10000);
    harness.add_interface("lan0", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 80))]);
    let transport = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    ));

    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0xA91_10000);
    sim_disk.set_mounted("/dl", true);
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 2,
            hash_threads: 2,
            ..DiskConfig::default()
        },
        Arc::new(SimStorageBackend::new(sim_disk)),
        Arc::clone(&clock),
    ));
    let state = Arc::new(EphemeralStateStore::new_locked());

    let mut opts = SessionOptions::new(SessionConfig::default(), empty_tls());
    opts.enable_tcp_listener = false;
    opts.enable_utp = false;
    opts.enable_dht = false;

    let session = SessionSupervisor::start(
        opts,
        Arc::clone(&clock),
        transport,
        Arc::clone(&disk) as Arc<dyn SwarmDisk>,
        state,
    )
    .await
    .unwrap_or_else(|e| panic!("session start failed: {e}"));

    for idx in 1_u64..=10_000 {
        let meta = make_seed_metainfo(idx);
        let tid = TorrentId(idx);
        let resume = make_full_resume(&meta, tid, "/dl");
        session
            .add_torrent_with_resume(tid, "/dl", meta, Some(resume), Vec::new(), None)
            .await
            .unwrap_or_else(|e| panic!("add torrent {idx} failed: {e}"));
    }

    let tmp = TempIpcDir::new("bench");
    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock),
        RateLimitConfig::default(),
    ));
    let server = ControlPlaneServer::start(
        session.clone(),
        Arc::clone(&clock),
        auth,
        ControlServerConfig {
            local_ipc: tmp.endpoint("bench"),
            security: SecurityConfig::default(),
            lan_https: None,
            lan_listener_override: None,
            snapshot_tick_ms: 250,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("ControlPlaneServer start failed: {e}"));

    // Ensure initial snapshot sync is settled.
    let _ = server
        .runtime()
        .snapshots
        .refresh_from_session(&session)
        .await;

    let rss_10k_api = read_vm_rss_bytes();
    let cpu0 = read_process_cpu_ns();
    let soak_t0 = Instant::now();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let soak_wall_ns = u64::try_from(soak_t0.elapsed().as_nanos())
        .unwrap_or(1)
        .max(1);
    let idle_cpu_pct =
        ((read_process_cpu_ns().saturating_sub(cpu0) as f64) / (soak_wall_ns as f64)) * 100.0;

    println!(
        "[10k + bt-api idle] rss={:.2} MiB idle_cpu={idle_cpu_pct:.4}%",
        format_mib(rss_10k_api)
    );
    #[cfg(target_os = "linux")]
    {
        assert!(
            rss_10k_api < 1_200 * 1024 * 1024,
            "10k + bt-api RSS {:.2} MiB exceeded 1.2 GiB SLA",
            format_mib(rss_10k_api)
        );
        assert!(
            idle_cpu_pct < 1.0,
            "10k + bt-api idle CPU {idle_cpu_pct:.4}% exceeded 1.0% SLA"
        );
    }

    // 1. Live HTTP `GET /api/v1/torrents` filter/sort/search/pagination p50/p99 over LocalIPC.
    let client = ControlClient::for_local_ipc(server.local_ipc_endpoint().clone());
    let queries = [
        "/api/v1/torrents?filter=all&sort=id&offset=100&limit=50",
        "/api/v1/torrents?filter=active&sort=name&desc=true&offset=500&limit=100",
        "/api/v1/torrents?filter=seeding&sort=uploaded&desc=true&offset=250&limit=100",
        "/api/v1/torrents?filter=seeding&search=rare_target&sort=name&offset=0&limit=50",
    ];
    let mut http_latencies = Vec::with_capacity(200);
    for iter in 0..200_usize {
        let q = queries
            .get(iter.checked_rem(queries.len()).unwrap_or(0))
            .unwrap_or(&queries[0]);
        let t0 = Instant::now();
        let resp = client
            .raw_request("GET", q, &[], None)
            .await
            .unwrap_or_else(|e| panic!("HTTP request failed: {e}"));
        let dt = t0.elapsed();
        assert_eq!(resp.status, 200);
        let page: PaginatedTorrentsResponse = serde_json::from_slice(&resp.body)
            .unwrap_or_else(|e| panic!("decode PaginatedTorrentsResponse failed: {e}"));
        assert_eq!(page.total_torrents, 10_000);
        http_latencies.push(dt);
    }
    let http_p50 = percentile_ms(&mut http_latencies, 50);
    let http_p99 = percentile_ms(&mut http_latencies, 99);

    // 2. 10,000-torrent `SharedSnapshotStore` incremental `rid` delta-sync p50/p99.
    let delta_store = SharedSnapshotStore::new(512);
    let mut model: Vec<TorrentView> = (1_u64..=10_000)
        .map(|id| TorrentView {
            id,
            generation: 1,
            name: format!("torrent_seed_{id:05}"),
            info_hash_v1: format!("{id:040x}"),
            info_hash_v2: None,
            save_path: "/dl".to_owned(),
            ui_state: TorrentUiState::Seeding,
            is_private: false,
            paused: false,
            metadata_known: true,
            is_finished: true,
            is_seeding: true,
            progress_ppm: 1_000_000,
            num_pieces: 64,
            num_have: 64,
            num_flushed: 64,
            total_size: 16 * 1024 * 1024,
            left_bytes: 0,
            download_rate_bps: 0,
            upload_rate_bps: 0,
            eta_secs: None,
            uploaded_delta: id,
            downloaded_delta: 0,
            connected_peers: usize::try_from(id.checked_rem(8).unwrap_or(0)).unwrap_or(0),
            known_peers: 32,
            banned_peers: 0,
            encrypted_peers: 0,
            mse_fallback_peers: 0,
            blocked_internal_peers: 0,
            awaiting_file_selection: false,
            quarantine_reason: None,
            paused_for_exit_change: false,
            has_unregistered_tracker: false,
            primary_tracker_domain: None,
        })
        .collect();
    let mut prev_rid = delta_store.apply_snapshot(model.clone());
    let mut delta_latencies = Vec::with_capacity(200);
    for round in 1_u64..=200 {
        for offset in 0..10_usize {
            let idx = (usize::try_from(round)
                .unwrap_or(0)
                .saturating_mul(17)
                .saturating_add(offset))
            .checked_rem(model.len())
            .unwrap_or(0);
            if let Some(entry) = model.get_mut(idx) {
                entry.uploaded_delta = entry.uploaded_delta.saturating_add(262_144);
            }
        }
        let next_rid = delta_store.apply_snapshot(model.clone());
        let t0 = Instant::now();
        let pkt = delta_store.build_sync_packet(prev_rid);
        let dt = t0.elapsed();
        assert!(!pkt.frame.full_update);
        assert_eq!(pkt.patches.len(), 10);
        prev_rid = next_rid;
        delta_latencies.push(dt);
    }
    let delta_p50 = percentile_ms(&mut delta_latencies, 50);
    let delta_p99 = percentile_ms(&mut delta_latencies, 99);

    println!(
        "[bt-api 10k SLA] http_get_p50={http_p50:.3}ms http_get_p99={http_p99:.3}ms delta_sync_p50={delta_p50:.3}ms delta_sync_p99={delta_p99:.3}ms"
    );

    // 3. 1,000-token `AuthStore::authenticate_secret` lookup latency (5,000 lookups of tail token).
    let auth_bench = AuthStore::new(Arc::clone(&clock), RateLimitConfig::default());
    let mut last_raw_tok = String::new();
    for _ in 0..1_000_usize {
        let cred = auth_bench
            .mint_credential(bt_api::RbacScope::ReadOnly, false, Some(3_600_000))
            .unwrap_or_else(|e| panic!("mint_credential failed: {e}"));
        last_raw_tok = cred.raw_token;
    }
    let auth_t0 = Instant::now();
    for _ in 0..5_000_usize {
        let ctx = auth_bench
            .authenticate_secret(Some(&last_raw_tok), None)
            .unwrap_or_else(|e| panic!("authenticate_secret failed: {e}"));
        assert_eq!(ctx.scope, bt_api::RbacScope::ReadOnly);
    }
    let auth_elapsed = auth_t0.elapsed();
    let auth_total_ms = auth_elapsed.as_secs_f64() * 1000.0;
    let auth_per_lookup_us = (auth_elapsed.as_secs_f64() * 1_000_000.0) / 5_000.0;
    println!(
        "[bt-api auth 1k tokens] lookups=5000 total_ms={auth_total_ms:.3}ms per_lookup_us={auth_per_lookup_us:.3}us"
    );

    // 4. 50 SwarmEvents/sec storm over 10k torrents (measures snapshot rebuild coalescing).
    let rid_before = server.runtime().snapshots.current_rid();
    let storm_cpu0 = read_process_cpu_ns();
    let storm_t0 = Instant::now();
    for step in 0..50_u64 {
        let tid = TorrentId(20_000_u64.saturating_add(step));
        let meta = make_seed_metainfo(tid.0);
        let resume = make_full_resume(&meta, tid, "/dl");
        session
            .add_torrent_with_resume(tid, "/dl", meta, Some(resume), Vec::new(), None)
            .await
            .unwrap_or_else(|e| panic!("storm add failed: {e}"));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(350)).await;
    let storm_wall_ms = storm_t0.elapsed().as_secs_f64() * 1000.0;
    let storm_cpu_ms = (read_process_cpu_ns().saturating_sub(storm_cpu0) as f64) / 1_000_000.0;
    let rid_after = server.runtime().snapshots.current_rid();
    let storm_rebuilds = rid_after.saturating_sub(rid_before);
    println!(
        "[bt-api 50 events/s storm @10k] events=50 rebuilds={storm_rebuilds} wall_ms={storm_wall_ms:.1}ms cpu_ms={storm_cpu_ms:.2}ms"
    );

    assert!(
        http_p99 < 16.6,
        "GET /api/v1/torrents p99 {http_p99:.3}ms exceeded 16.6ms SLA"
    );
    assert!(
        delta_p99 < 16.6,
        "delta-sync p99 {delta_p99:.3}ms exceeded 16.6ms SLA"
    );

    server.shutdown().await;
    session.shutdown().await;
}
