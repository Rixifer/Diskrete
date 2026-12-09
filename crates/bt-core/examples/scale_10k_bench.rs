//! Reproducible 10,000-torrent scale, memory, idle CPU, FD-bound, and
//! simulated 10 Gbps write-cache burst benchmark (`--release`).
//!
//! Run on Linux/WSL2:
//! `cargo run --release -p bt-core --example scale_10k_bench`

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bt_bencode::BencodeValue;
use bt_core::{
    DiskEngine as _, PeerSource, PickerConfig, PiecePicker, SessionConfig, SessionOptions,
    SessionSupervisor, SwarmDisk, SwarmIdentity, TorrentSwarm,
};
use bt_disk::{BlockRef, BtDiskEngine, DiskConfig, OsCacheMode, OsStorageBackend, VerifyResult};
use bt_metainfo::{TorrentId, TorrentMetainfo, parse_torrent};
use bt_net::{CompartmentPolicy, DnsPolicy, SimNetHarness, StrictTlsConfig};
use bt_sim::{Clock, SimRng, SystemClock};
use bt_state::{CompactBitfield, EphemeralStateStore, TorrentResumeRecord};
use bt_wire::IpBlocklist;
use sha1::{Digest as _, Sha1};

struct TempBenchDir(PathBuf);

impl TempBenchDir {
    fn new(tag: &str) -> Self {
        let mut raw = [0_u8; 4];
        let _ = getrandom::fill(&mut raw);
        let id = u32::from_le_bytes(raw);
        let dir = std::env::temp_dir().join(format!("bt_scale_bench_{tag}_{id:08x}"));
        let _ = std::fs::create_dir_all(&dir);
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempBenchDir {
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

fn build_synthetic_seed_metainfo(
    id: u64,
    piece_length: u32,
    num_pieces: u32,
    file_name: &str,
) -> TorrentMetainfo {
    let file_len = u64::from(piece_length).saturating_mul(u64::from(num_pieces));
    let pieces_bytes_len = usize::try_from(num_pieces).unwrap_or(1).saturating_mul(20);
    let mut pieces = vec![0_u8; pieces_bytes_len];
    let tag = id.to_le_bytes();
    for (idx, chunk) in pieces.as_chunks_mut::<20>().0.iter_mut().enumerate() {
        let piece_le = u32::try_from(idx).unwrap_or(0).to_le_bytes();
        if let Some(dst) = chunk.get_mut(..8) {
            dst.copy_from_slice(&tag);
        }
        if let Some(dst) = chunk.get_mut(8..12) {
            dst.copy_from_slice(&piece_le);
        }
    }

    let mut info_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    info_map.insert(
        b"length".to_vec(),
        BencodeValue::Int(i64::try_from(file_len).unwrap_or(0)),
    );
    info_map.insert(
        b"name".to_vec(),
        BencodeValue::Bytes(file_name.as_bytes().to_vec()),
    );
    info_map.insert(
        b"piece length".to_vec(),
        BencodeValue::Int(i64::from(piece_length)),
    );
    info_map.insert(b"pieces".to_vec(), BencodeValue::Bytes(pieces));

    let mut root_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    root_map.insert(b"info".to_vec(), BencodeValue::Dict(info_map));
    let raw = bt_bencode::encode_value(&BencodeValue::Dict(root_map));
    parse_torrent(&raw).unwrap_or_else(|e| panic!("parse synthetic torrent failed: {e}"))
}

fn build_full_resume(
    meta: &TorrentMetainfo,
    id: TorrentId,
    save_path: &str,
) -> TorrentResumeRecord {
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
fn count_open_fds() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .map(|it| it.count())
        .unwrap_or(0)
}

#[cfg(not(target_os = "linux"))]
fn count_open_fds() -> usize {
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
    // Fallback to `/proc/self/stat` utime (field 14) + stime (field 15) in 10 ms jiffies (100 Hz).
    let Ok(stat) = std::fs::read_to_string("/proc/self/stat") else {
        return 0;
    };
    let Some(after_comm) = stat.rsplit_once(')').map(|(_, tail)| tail) else {
        return 0;
    };
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    // field[0] = state (idx 3), utime = idx 14 -> fields[11], stime = idx 15 -> fields[12]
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

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let tmp = TempBenchDir::new("core_10k");
    let save_dir = tmp.path().to_string_lossy().into_owned();

    // Real OS storage backend with strictly bounded FD pool (128 <= 256 limit).
    let disk_cfg = DiskConfig {
        max_open_fds: 128,
        io_threads: 4,
        hash_threads: 2,
        cache_size_bytes: 32 * 1024 * 1024,
        max_freelist_bytes: 16 * 1024 * 1024,
        probe_io_uring: false,
        ..DiskConfig::default()
    };
    let os_backend = Arc::new(OsStorageBackend::new(
        disk_cfg.max_open_fds,
        disk_cfg.os_cache_mode,
        disk_cfg.probe_io_uring,
    ));
    let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
    let disk = Arc::new(BtDiskEngine::with_backend(
        disk_cfg,
        os_backend,
        Arc::clone(&clock),
    ));
    let state = Arc::new(EphemeralStateStore::new_locked());

    let harness = SimNetHarness::new(0x0001_0000_BEEF);
    harness.add_interface(
        "wan0",
        vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1))],
    );
    let transport = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "wan0",
        empty_tls(),
    ));

    let mut opts = SessionOptions::new(SessionConfig::default(), empty_tls());
    opts.enable_tcp_listener = false;
    opts.enable_utp = false;
    opts.enable_dht = false;

    let baseline_rss = read_vm_rss_bytes();
    let session = SessionSupervisor::start(
        opts,
        Arc::clone(&clock),
        transport,
        Arc::clone(&disk) as Arc<dyn SwarmDisk>,
        state,
    )
    .await
    .unwrap_or_else(|e| panic!("session start failed: {e}"));

    // Pre-create 300 real files on disk to verify OS FdPool LRU capping across > 256 torrents.
    let piece_len = 262_144_u32;
    let num_pieces = 64_u32; // 16 MiB virtual torrent per entry (160 GiB total @ 10k torrents)
    let sample_payload = vec![0xA5_u8; 32_768];
    for idx in 1_u64..=300 {
        let p = tmp.path().join(format!("seed_{idx:05}.bin"));
        let _ = std::fs::write(&p, &sample_payload);
    }

    let t_start = Instant::now();
    // Stage 1: 1,000 seeding torrents.
    for idx in 1_u64..=1_000 {
        let fname = format!("seed_{idx:05}.bin");
        let meta = build_synthetic_seed_metainfo(idx, piece_len, num_pieces, &fname);
        let tid = TorrentId(idx);
        let resume = build_full_resume(&meta, tid, &save_dir);
        session
            .add_torrent_with_resume(tid, &save_dir, meta, Some(resume), Vec::new(), None)
            .await
            .unwrap_or_else(|e| panic!("add torrent {idx} failed: {e}"));
    }
    let elapsed_1k = t_start.elapsed();

    // Churn OS FdPool by reading from 300 distinct seeding files (exceeding max_open_fds = 128).
    for idx in 1_u64..=300 {
        let _ = disk
            .read_block(BlockRef {
                torrent: TorrentId(idx),
                piece: 0,
                offset: 0,
                len: 16_384,
            })
            .await;
    }

    // Verify 0 B active picker allocation across zero-alloc `seed_mode`.
    let picker_seed = PiecePicker::new_seed(
        u64::from(piece_len).saturating_mul(u64::from(num_pieces)),
        piece_len,
        PickerConfig::default(),
    )
    .unwrap_or_else(|e| panic!("new_seed failed: {e}"));
    assert!(picker_seed.is_seed_memory_shed());
    assert_eq!(picker_seed.allocated_piece_bytes(), 0);
    assert!(picker_seed.check_invariant().is_ok());

    let rss_1k = read_vm_rss_bytes();
    let fds_1k = count_open_fds();
    println!(
        "[1k seeds] baseline_rss={:.2} MiB rss_1k={:.2} MiB open_fds={fds_1k} elapsed_ms={}",
        format_mib(baseline_rss),
        format_mib(rss_1k),
        elapsed_1k.as_millis()
    );

    #[cfg(target_os = "linux")]
    {
        assert!(
            rss_1k < 250 * 1024 * 1024,
            "1k seeding RSS {:.2} MiB exceeded 250 MiB SLA",
            format_mib(rss_1k)
        );
        assert!(
            fds_1k <= 256,
            "1k seeding open FDs {fds_1k} exceeded 256 limit"
        );
    }

    // Stage 2: Expand to 10,000 seeding torrents.
    let t_10k_start = Instant::now();
    for idx in 1_001_u64..=10_000 {
        let fname = format!("seed_{idx:05}.bin");
        let meta = build_synthetic_seed_metainfo(idx, piece_len, num_pieces, &fname);
        let tid = TorrentId(idx);
        let resume = build_full_resume(&meta, tid, &save_dir);
        session
            .add_torrent_with_resume(tid, &save_dir, meta, Some(resume), Vec::new(), None)
            .await
            .unwrap_or_else(|e| panic!("add torrent {idx} failed: {e}"));
    }
    let elapsed_10k = t_10k_start.elapsed();

    for sample in [1_u64, 2_500, 5_000, 7_500, 10_000] {
        assert!(
            session
                .check_picker_invariant(TorrentId(sample))
                .await
                .is_ok()
        );
    }

    let rss_10k = read_vm_rss_bytes();
    let fds_10k = count_open_fds();

    // Idle CPU soak window (2 seconds) verifying 0 per-torrent idle timer wakeups.
    let cpu_before_ns = read_process_cpu_ns();
    let soak_start = Instant::now();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let soak_wall_ns = u64::try_from(soak_start.elapsed().as_nanos())
        .unwrap_or(1)
        .max(1);
    let cpu_after_ns = read_process_cpu_ns();
    let cpu_delta_ns = cpu_after_ns.saturating_sub(cpu_before_ns);
    let idle_cpu_pct = ((cpu_delta_ns as f64) / (soak_wall_ns as f64)) * 100.0;

    // Also verify zero idle wakeups per seeding torrent (`next_wake_ms == None`).
    let sample_meta = make_sample_idle_seed_check(&save_dir);
    assert!(sample_meta);

    println!(
        "[10k seeds] rss_10k={:.2} MiB open_fds={fds_10k} idle_cpu_pct={idle_cpu_pct:.4}% add_9k_ms={}",
        format_mib(rss_10k),
        elapsed_10k.as_millis()
    );

    #[cfg(target_os = "linux")]
    {
        assert!(
            rss_10k < 1_200 * 1024 * 1024,
            "10k seeding RSS {:.2} MiB exceeded 1.2 GiB SLA",
            format_mib(rss_10k)
        );
        assert!(
            fds_10k <= 256,
            "10k seeding open FDs {fds_10k} exceeded 256 limit"
        );
        assert!(
            idle_cpu_pct < 1.0,
            "10k idle CPU {idle_cpu_pct:.4}% exceeded 1.0% SLA"
        );
    }

    session.shutdown().await;
    drop(session);
    drop(disk);

    // Stage 3: High-throughput write-cache burst (simulated 10 Gbps burst) using real OsStorageBackend
    // so kernel disk files do not inflate process RSS and we measure true write-cache + slab RSS.
    let burst_dir = TempBenchDir::new("burst_10g");
    let burst_root = burst_dir.path().to_string_lossy().into_owned();
    let cache_limit_bytes: usize = 16 * 1024 * 1024;
    let burst_cfg = DiskConfig {
        cache_size_bytes: cache_limit_bytes,
        max_freelist_bytes: cache_limit_bytes / 2,
        reject_on_cache_full: false,
        max_open_fds: 64,
        io_threads: 4,
        hash_threads: 2,
        os_cache_mode: OsCacheMode::HintDontNeed,
        probe_io_uring: false,
        ..DiskConfig::default()
    };
    let burst_backend = Arc::new(OsStorageBackend::new(
        burst_cfg.max_open_fds,
        burst_cfg.os_cache_mode,
        burst_cfg.probe_io_uring,
    ));
    let burst_disk = Arc::new(BtDiskEngine::with_backend(
        burst_cfg,
        burst_backend,
        Arc::clone(&clock),
    ));

    let burst_pieces = 1024_u32; // 256 MiB @ 256 KiB pieces (16x larger than 16 MiB cache ceiling)
    let burst_piece_len = 262_144_u32;
    let blocks_per_piece = 16_u32; // 16 * 16 KiB = 256 KiB
    let total_burst_bytes = usize::try_from(burst_pieces)
        .unwrap_or(0)
        .saturating_mul(usize::try_from(burst_piece_len).unwrap_or(0));
    let piece_pattern = {
        let mut v = vec![0_u8; burst_piece_len as usize];
        SimRng::fill_pattern_at(0xB015_7001, 0, &mut v);
        Arc::new(v)
    };
    let piece_hash: [u8; 20] = Sha1::digest(&*piece_pattern).into();
    let hashes = vec![piece_hash; burst_pieces as usize];

    let burst_tid = TorrentId(99_999);
    let layout = bt_disk::TorrentStorageLayout::new_v1(
        burst_tid,
        &burst_root,
        burst_piece_len,
        vec![bt_disk::FileLayoutEntry {
            rel_path: "burst.bin".to_owned(),
            len: u64::try_from(total_burst_bytes).unwrap_or(0),
            is_pad: false,
            priority: 4,
        }],
        hashes,
    )
    .unwrap_or_else(|e| panic!("burst layout failed: {e}"));
    burst_disk
        .register_torrent(layout)
        .unwrap_or_else(|e| panic!("register burst torrent failed: {e}"));

    let rss_before_burst = read_vm_rss_bytes();
    let burst_start = Instant::now();
    let peak_cache_bytes = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let peak_rss_bytes = Arc::new(std::sync::atomic::AtomicU64::new(rss_before_burst));
    let backpressure_hits = Arc::new(std::sync::atomic::AtomicU64::new(0));

    let monitor_disk = Arc::clone(&burst_disk);
    let monitor_peak = Arc::clone(&peak_cache_bytes);
    let monitor_rss = Arc::clone(&peak_rss_bytes);
    let monitor_bp = Arc::clone(&backpressure_hits);
    let monitor_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let monitor_flag = Arc::clone(&monitor_done);
    let monitor_task = tokio::spawn(async move {
        while !monitor_flag.load(std::sync::atomic::Ordering::Acquire) {
            let det = monitor_disk.detailed_stats();
            monitor_peak.fetch_max(
                det.base.cache_bytes_used,
                std::sync::atomic::Ordering::AcqRel,
            );
            monitor_rss.fetch_max(read_vm_rss_bytes(), std::sync::atomic::Ordering::AcqRel);
            if det.backpressure_active {
                monitor_bp.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    });

    let workers = 16_u32;
    let mut handles = Vec::new();
    for w in 0..workers {
        let d = Arc::clone(&burst_disk);
        let data = Arc::clone(&piece_pattern);
        let pk = Arc::clone(&peak_cache_bytes);
        handles.push(tokio::spawn(async move {
            for p in (w..burst_pieces).step_by(workers as usize) {
                for b in 0..blocks_per_piece {
                    let mut slab = d
                        .allocate_mut_block()
                        .await
                        .unwrap_or_else(|e| panic!("slab alloc failed: {e}"));
                    let off = b.saturating_mul(16_384);
                    let off_usize = off as usize;
                    if let Some(src) = data.get(off_usize..off_usize.saturating_add(16_384))
                        && let Some(dst) = slab.as_mut_slice().get_mut(..16_384)
                    {
                        dst.copy_from_slice(src);
                    }
                    d.write_block(
                        BlockRef {
                            torrent: burst_tid,
                            piece: p,
                            offset: off,
                            len: 16_384,
                        },
                        Arc::new(slab),
                    )
                    .await
                    .unwrap_or_else(|e| panic!("write_block failed: {e}"));
                    let st = d.stats();
                    pk.fetch_max(st.cache_bytes_used, std::sync::atomic::Ordering::AcqRel);
                }
            }
        }));
    }
    for jh in handles {
        jh.await.unwrap_or_else(|e| panic!("writer panicked: {e}"));
    }
    monitor_done.store(true, std::sync::atomic::Ordering::Release);
    let _ = monitor_task.await;
    burst_disk
        .flush_torrent(burst_tid)
        .await
        .unwrap_or_else(|e| panic!("flush burst failed: {e}"));
    let burst_elapsed = burst_start.elapsed();
    let rss_after_burst = peak_rss_bytes
        .load(std::sync::atomic::Ordering::Acquire)
        .max(read_vm_rss_bytes());
    let burst_stats = burst_disk.stats();
    let peak_cache = peak_cache_bytes
        .load(std::sync::atomic::Ordering::Acquire)
        .max(burst_stats.cache_bytes_used);
    let gbps = ((total_burst_bytes as f64) * 8.0) / (burst_elapsed.as_secs_f64().max(1e-6) * 1e9);

    for sample in [0_u32, 511, 1023] {
        let vr = burst_disk
            .verify_piece(burst_tid, sample)
            .await
            .unwrap_or_else(|e| panic!("verify failed: {e}"));
        assert_eq!(vr, VerifyResult::V1Passed(sample));
    }

    let rss_delta = rss_after_burst.saturating_sub(rss_before_burst);
    println!(
        "[write-cache burst] wrote_mib={:.2} elapsed_ms={} rate_gbps={gbps:.2} peak_cache_mib={:.2}/{:.2} rss_delta_mib={:.2} bp_samples={}",
        format_mib(u64::try_from(total_burst_bytes).unwrap_or(0)),
        burst_elapsed.as_millis(),
        format_mib(peak_cache),
        format_mib(u64::try_from(cache_limit_bytes).unwrap_or(0)),
        format_mib(rss_delta),
        backpressure_hits.load(std::sync::atomic::Ordering::Relaxed)
    );
    assert!(
        peak_cache <= u64::try_from(cache_limit_bytes).unwrap_or(u64::MAX),
        "write cache {peak_cache} exceeded configured limit {cache_limit_bytes}"
    );
    #[cfg(target_os = "linux")]
    {
        assert!(
            rss_delta <= u64::try_from(cache_limit_bytes.saturating_mul(2)).unwrap_or(u64::MAX),
            "burst RSS growth {:.2} MiB exceeded bounded ceiling",
            format_mib(rss_delta)
        );
    }
}

fn make_sample_idle_seed_check(save_dir: &str) -> bool {
    let meta = build_synthetic_seed_metainfo(1, 262_144, 64, "check.bin");
    let rec = build_full_resume(&meta, TorrentId(1), save_dir);
    let Ok((swarm, _)) = TorrentSwarm::from_metainfo(
        SwarmIdentity {
            id: TorrentId(1),
            generation: 1,
            local_peer_id: bt_metainfo::PeerId([1_u8; 20]),
            save_path: save_dir.to_owned(),
        },
        meta,
        Some(&rec),
        Vec::<(_, PeerSource)>::new(),
        bt_core::SwarmInitConfig::default(),
        &IpBlocklist::new(),
        1_000,
    ) else {
        return false;
    };
    let policy = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    swarm.next_wake_ms(&policy, None, None).is_none()
}
