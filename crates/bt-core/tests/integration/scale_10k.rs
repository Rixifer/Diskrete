//! Deterministic 1,000 & 10,000 seeding torrent scale tests and bounded write-cache
//! backpressure ceiling tests (`bt-core`).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::time::Duration;

use bt_bencode::BencodeValue;
use bt_core::{
    DiskEngine as _, PeerSource, PickerConfig, PiecePicker, SessionConfig, SessionOptions,
    SessionSupervisor, SwarmDisk, SwarmIdentity, SwarmInitConfig, TorrentSwarm,
};
use bt_disk::{
    BlockRef, BtDiskEngine, DiskConfig, OsStorageBackend, SimStorageBackend, VerifyResult,
};
use bt_metainfo::{PeerId, TorrentId, TorrentMetainfo, parse_torrent};
use bt_net::{CompartmentPolicy, DnsPolicy, SimNetHarness, StrictTlsConfig};
use bt_sim::{Clock, SimClock, SimDisk, SimDiskConfig, SimRng, SystemClock, VirtualStorage};
use bt_state::{CompactBitfield, EphemeralStateStore, TorrentResumeRecord};
use bt_wire::IpBlocklist;
use sha1::{Digest as _, Sha1};

struct TempScaleDir(PathBuf);

impl TempScaleDir {
    fn new(tag: &str) -> Self {
        let mut raw = [0_u8; 4];
        let _ = getrandom::fill(&mut raw);
        let id = u32::from_le_bytes(raw);
        let dir = std::env::temp_dir().join(format!("bt_core_scale_{tag}_{id:08x}"));
        let _ = std::fs::create_dir_all(&dir);
        Self(dir)
    }
}

impl Drop for TempScaleDir {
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

fn make_seed_metainfo(id: u64, piece_length: u32, num_pieces: u32) -> TorrentMetainfo {
    let file_len = u64::from(piece_length).saturating_mul(u64::from(num_pieces));
    let pieces_len = usize::try_from(num_pieces).unwrap_or(1).saturating_mul(20);
    let mut pieces = vec![0_u8; pieces_len];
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
    let name = format!("seed_{id:05}.bin");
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
fn linux_vm_rss_bytes() -> u64 {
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

#[cfg(target_os = "linux")]
fn linux_open_fds() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .map(|it| it.count())
        .unwrap_or(0)
}

#[cfg(target_os = "linux")]
fn linux_cpu_ns() -> u64 {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scale_1k_and_10k_seeding_rss_fds_idle_cpu_and_seed_shedding() {
    let tmp = TempScaleDir::new("10k");
    let save_dir = tmp.0.to_string_lossy().into_owned();

    let disk_cfg = DiskConfig {
        max_open_fds: 128,
        io_threads: 2,
        hash_threads: 2,
        cache_size_bytes: 16 * 1024 * 1024,
        max_freelist_bytes: 8 * 1024 * 1024,
        probe_io_uring: false,
        ..DiskConfig::default()
    };
    let backend = Arc::new(OsStorageBackend::new(
        disk_cfg.max_open_fds,
        disk_cfg.os_cache_mode,
        disk_cfg.probe_io_uring,
    ));
    let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
    let disk = Arc::new(BtDiskEngine::with_backend(
        disk_cfg,
        backend,
        Arc::clone(&clock),
    ));
    let state = Arc::new(EphemeralStateStore::new_locked());

    let harness = SimNetHarness::new(0x5CA1_E001);
    harness.add_interface(
        "wan0",
        vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 1, 0, 2))],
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

    let session = SessionSupervisor::start(
        opts,
        Arc::clone(&clock),
        transport,
        Arc::clone(&disk) as Arc<dyn SwarmDisk>,
        state,
    )
    .await
    .unwrap_or_else(|e| panic!("session start failed: {e}"));

    // 1. Seed picker 0-byte memory shedding invariant check (single and odd piece counts).
    for count in [1_u32, 7, 64, 513] {
        let plen = 262_144_u32;
        let total = u64::from(plen).saturating_mul(u64::from(count));
        let seed_picker = PiecePicker::new_seed(total, plen, PickerConfig::default())
            .unwrap_or_else(|e| panic!("new_seed failed: {e}"));
        assert!(seed_picker.is_seed_memory_shed());
        assert_eq!(seed_picker.allocated_piece_bytes(), 0);
        assert_eq!(seed_picker.num_pieces(), count);
        assert_eq!(seed_picker.num_have(), count);
        assert!(seed_picker.check_invariant().is_ok());

        let mut via_bitfield = PiecePicker::new(total, plen, PickerConfig::default())
            .unwrap_or_else(|e| panic!("Picker::new failed: {e}"));
        let mut bf = CompactBitfield::new(count);
        for p in 0..count {
            bf.set(p, true);
        }
        via_bitfield.apply_have_bitfield(&bf.into_bytes());
        assert!(via_bitfield.is_seed_memory_shed());
        assert_eq!(via_bitfield.allocated_piece_bytes(), 0);
        assert!(via_bitfield.check_invariant().is_ok());
    }

    // Create 260 real files so OS FdPool eviction is exercised above `max_open_fds = 128`.
    let sample_bytes = vec![0x5A_u8; 32_768];
    for idx in 1_u64..=260 {
        let p = tmp.0.join(format!("seed_{idx:05}.bin"));
        let _ = std::fs::write(p, &sample_bytes);
    }

    let piece_len = 262_144_u32;
    let num_pieces = 64_u32;

    // Milestone 1: 1,000 seeding torrents.
    for idx in 1_u64..=1_000 {
        let meta = make_seed_metainfo(idx, piece_len, num_pieces);
        let tid = TorrentId(idx);
        let rec = make_full_resume(&meta, tid, &save_dir);
        session
            .add_torrent_with_resume(tid, &save_dir, meta, Some(rec), Vec::new(), None)
            .await
            .unwrap_or_else(|e| panic!("add torrent {idx} failed: {e}"));
    }
    for idx in 1_u64..=260 {
        let _ = disk
            .read_block(BlockRef {
                torrent: TorrentId(idx),
                piece: 0,
                offset: 0,
                len: 16_384,
            })
            .await;
    }

    #[cfg(target_os = "linux")]
    {
        let rss_1k = linux_vm_rss_bytes();
        let fds_1k = linux_open_fds();
        assert!(
            rss_1k < 250 * 1024 * 1024,
            "1k seeding VmRSS {} exceeded 250 MiB SLA",
            rss_1k
        );
        assert!(fds_1k <= 256, "1k open FDs {} exceeded 256 limit", fds_1k);
    }

    // Milestone 2: 10,000 seeding torrents.
    for idx in 1_001_u64..=10_000 {
        let meta = make_seed_metainfo(idx, piece_len, num_pieces);
        let tid = TorrentId(idx);
        let rec = make_full_resume(&meta, tid, &save_dir);
        session
            .add_torrent_with_resume(tid, &save_dir, meta, Some(rec), Vec::new(), None)
            .await
            .unwrap_or_else(|e| panic!("add torrent {idx} failed: {e}"));
    }

    let all_snaps = session.list_torrents().await;
    assert_eq!(all_snaps.len(), 10_000);
    assert!(all_snaps.iter().all(|s| s.is_seeding && s.left_bytes == 0));

    for sample in [1_u64, 3_333, 6_666, 10_000] {
        assert!(
            session
                .check_picker_invariant(TorrentId(sample))
                .await
                .is_ok()
        );
    }
    // Verify zero per-torrent idle timer wakeup predicate (`next_wake_ms == None` on seed).
    {
        let sample_meta = make_seed_metainfo(999_001, piece_len, num_pieces);
        let sample_rec = make_full_resume(&sample_meta, TorrentId(999_001), &save_dir);
        let (swarm, _) = TorrentSwarm::from_metainfo(
            SwarmIdentity {
                id: TorrentId(999_001),
                generation: 1,
                local_peer_id: PeerId([9_u8; 20]),
                save_path: save_dir.clone(),
            },
            sample_meta,
            Some(&sample_rec),
            Vec::<(_, PeerSource)>::new(),
            SwarmInitConfig::default(),
            &IpBlocklist::new(),
            1_000,
        )
        .unwrap_or_else(|e| panic!("from_metainfo failed: {e}"));
        let policy = CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        };
        assert!(swarm.next_wake_ms(&policy, None, None).is_none());
    }

    #[cfg(target_os = "linux")]
    {
        let rss_10k = linux_vm_rss_bytes();
        let fds_10k = linux_open_fds();
        assert!(
            rss_10k < 1_200 * 1024 * 1024,
            "10k seeding VmRSS {} exceeded 1.2 GiB SLA",
            rss_10k
        );
        assert!(
            fds_10k <= 256,
            "10k open FDs {} exceeded 256 limit",
            fds_10k
        );

        let cpu0 = linux_cpu_ns();
        let t0 = std::time::Instant::now();
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        let wall_ns = u64::try_from(t0.elapsed().as_nanos()).unwrap_or(1).max(1);
        let cpu_delta = linux_cpu_ns().saturating_sub(cpu0);
        let pct = ((cpu_delta as f64) / (wall_ns as f64)) * 100.0;
        assert!(pct < 1.0, "10k idle CPU {pct:.4}% exceeded 1.0% SLA");
    }

    session.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn write_cache_burst_stays_within_configured_ceiling_without_deadlock() {
    let cache_limit = 4 * 1024 * 1024_usize;
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0xCA5E_7710);
    sim_disk.set_mounted("/burst", true);
    let backend = Arc::new(SimStorageBackend::new(sim_disk));
    let clock = Arc::new(SimClock::new());
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            cache_size_bytes: cache_limit,
            max_freelist_bytes: cache_limit / 2,
            reject_on_cache_full: false,
            io_threads: 4,
            hash_threads: 2,
            probe_io_uring: false,
            ..DiskConfig::default()
        },
        backend,
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));

    let pieces = 128_u32; // 32 MiB @ 256 KiB pieces (8x cache ceiling)
    let piece_len = 262_144_u32;
    let blocks_per_piece = 16_u32;
    let total_bytes = usize::try_from(pieces)
        .unwrap_or(0)
        .saturating_mul(piece_len as usize);
    let mut master = vec![0_u8; total_bytes];
    SimRng::fill_pattern_at(0xCA5E_9999, 0, &mut master);
    let master = Arc::new(master);

    let mut hashes = Vec::with_capacity(pieces as usize);
    for ch in master.chunks(piece_len as usize) {
        hashes.push(Sha1::digest(ch).into());
    }

    let tid = TorrentId(77_001);
    let layout = bt_disk::TorrentStorageLayout::new_v1(
        tid,
        "/burst",
        piece_len,
        vec![bt_disk::FileLayoutEntry {
            rel_path: "stream.bin".to_owned(),
            len: u64::try_from(total_bytes).unwrap_or(0),
            is_pad: false,
            priority: 4,
        }],
        hashes,
    )
    .unwrap_or_else(|e| panic!("layout failed: {e}"));
    disk.register_torrent(layout)
        .unwrap_or_else(|e| panic!("register failed: {e}"));

    let peak_cache = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let mut handles = Vec::new();
    for worker in 0..8_u32 {
        let d = Arc::clone(&disk);
        let data = Arc::clone(&master);
        let pk = Arc::clone(&peak_cache);
        handles.push(tokio::spawn(async move {
            for p in (worker..pieces).step_by(8) {
                for b in 0..blocks_per_piece {
                    let mut blk = d
                        .allocate_mut_block()
                        .await
                        .unwrap_or_else(|e| panic!("allocate_mut_block failed: {e}"));
                    let off = b.saturating_mul(16_384);
                    let glob = usize::try_from(p)
                        .unwrap_or(0)
                        .saturating_mul(piece_len as usize)
                        .saturating_add(off as usize);
                    if let Some(src) = data.get(glob..glob.saturating_add(16_384))
                        && let Some(dst) = blk.as_mut_slice().get_mut(..16_384)
                    {
                        dst.copy_from_slice(src);
                    }
                    d.write_block(
                        BlockRef {
                            torrent: tid,
                            piece: p,
                            offset: off,
                            len: 16_384,
                        },
                        Arc::new(blk),
                    )
                    .await
                    .unwrap_or_else(|e| panic!("write_block failed: {e}"));
                    let st = d.stats();
                    pk.fetch_max(st.cache_bytes_used, std::sync::atomic::Ordering::AcqRel);
                }
            }
        }));
    }

    for h in handles {
        h.await.unwrap_or_else(|e| panic!("worker failed: {e}"));
    }

    disk.flush_torrent(tid)
        .await
        .unwrap_or_else(|e| panic!("flush failed: {e}"));

    let observed_peak = peak_cache.load(std::sync::atomic::Ordering::Acquire);
    assert!(
        observed_peak <= u64::try_from(cache_limit).unwrap_or(u64::MAX),
        "cache peak {observed_peak} exceeded limit {cache_limit}"
    );
    for sample in [0_u32, 63, 127] {
        let vr = disk
            .verify_piece(tid, sample)
            .await
            .unwrap_or_else(|e| panic!("verify_piece failed: {e}"));
        assert_eq!(vr, VerifyResult::V1Passed(sample));
    }
}
