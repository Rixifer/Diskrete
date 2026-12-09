//! Adversarial regression suite for magnet file selection and quarantine (`bt-core`):
//! - Magnet preview file selection must reach the *disk engine*, not only the piece picker: a
//!   deselected executable that shares a boundary piece with a selected media file must never be
//!   created on disk (its boundary bytes belong in the per-torrent `.parts` store).
//! - Zero payload bytes may be written, and no selection may be bypassed, before the user selects.
//! - Out-of-range `selected_indices` are rejected instead of silently deselecting everything.
//! - A failed staging -> library promotion must keep the pending destination (retryable) and must
//!   surface a quarantine reason instead of silently reporting a clean, promoted torrent.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use bt_bencode::BencodeValue;
use bt_core::{
    OutboundTransportPreference, PeerSource, SessionConfig, SessionHandle, SessionOptions,
    SessionSupervisor,
};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_metainfo::{
    TorrentId, TorrentMetainfo, make_magnet_from_metainfo, parse_magnet_uri, parse_torrent,
};
use bt_net::{CompartmentPolicy, DnsPolicy, SimNetHarness, StrictTlsConfig};
use bt_sim::{Clock, SimClock, SimDisk, SimDiskConfig, SimDiskFault, SimRng, VirtualStorage};
use bt_state::{CompactBitfield, EphemeralStateStore, TorrentResumeRecord};
use bt_wire::MsePolicy;
use sha1::{Digest as _, Sha1};

const PIECE_LEN: u32 = 32 * 1024;
const VIDEO_REL: &str = "vid.mkv";
const EXE_REL: &str = "run.exe";
const VIDEO_LEN: usize = 40_000;
const EXE_LEN: usize = 2_000;

fn empty_tls() -> StrictTlsConfig {
    let Ok(tls) = StrictTlsConfig::with_custom_roots(std::iter::empty()) else {
        panic!("empty RootCertStore must initialize");
    };
    tls
}

fn prng_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut buf = vec![0_u8; len];
    SimRng::fill_pattern_at(seed, 0, &mut buf);
    buf
}

/// Builds a two-file v1 torrent where the small trailing executable lives entirely inside the
/// final piece of the (selected) video file.
fn build_boundary_torrent() -> (TorrentMetainfo, Vec<u8>, Vec<u8>) {
    let video = prng_bytes(0x5EED_0001, VIDEO_LEN);
    let exe = prng_bytes(0x5EED_0002, EXE_LEN);
    let mut stream = video.clone();
    stream.extend_from_slice(&exe);

    let mut file_dicts = Vec::new();
    for (name, len) in [(VIDEO_REL, VIDEO_LEN), (EXE_REL, EXE_LEN)] {
        let mut f_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
        f_map.insert(
            b"length".to_vec(),
            BencodeValue::Int(i64::try_from(len).unwrap_or(0)),
        );
        f_map.insert(
            b"path".to_vec(),
            BencodeValue::List(vec![BencodeValue::Bytes(name.as_bytes().to_vec())]),
        );
        file_dicts.push(BencodeValue::Dict(f_map));
    }

    let mut pieces = Vec::new();
    for chunk in stream.chunks(usize::try_from(PIECE_LEN).unwrap_or(32_768)) {
        let digest: [u8; 20] = Sha1::digest(chunk).into();
        pieces.extend_from_slice(&digest);
    }

    let mut info: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    info.insert(b"files".to_vec(), BencodeValue::List(file_dicts));
    info.insert(b"name".to_vec(), BencodeValue::Bytes(b"pkg".to_vec()));
    info.insert(
        b"piece length".to_vec(),
        BencodeValue::Int(i64::from(PIECE_LEN)),
    );
    info.insert(b"pieces".to_vec(), BencodeValue::Bytes(pieces));
    let mut root: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    root.insert(b"info".to_vec(), BencodeValue::Dict(info));

    let raw = bt_bencode::encode_value(&BencodeValue::Dict(root));
    let meta = parse_torrent(&raw).unwrap_or_else(|e| panic!("parse boundary torrent: {e}"));
    (meta, video, exe)
}

fn all_have_resume(id: TorrentId, meta: &TorrentMetainfo, save_path: &str) -> TorrentResumeRecord {
    let num_pieces = u32::try_from(meta.piece_count()).unwrap_or(0);
    let mut bf = CompactBitfield::new(num_pieces);
    for p in 0..num_pieces {
        bf.set(p, true);
    }
    TorrentResumeRecord {
        have_bitfield: bf.into_bytes(),
        is_private: meta.is_private,
        left: 0,
        ..TorrentResumeRecord::new(id, meta.info_hashes, save_path, num_pieces)
    }
}

async fn spawn_node(
    harness: &SimNetHarness,
    clock: &SimClock,
    endpoint: (&str, IpAddr, &str),
    initial_files: &[(&str, &[u8])],
    seed: u64,
) -> (SessionHandle, Arc<BtDiskEngine>, Arc<SimStorageBackend>) {
    let (if_name, bind_ip, save_root) = endpoint;
    harness.add_interface(if_name, vec![bind_ip]);
    let transport = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        if_name,
        empty_tls(),
    ));
    let clock_dyn: Arc<dyn Clock> = Arc::new(clock.clone());

    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), seed);
    sim_disk.set_mounted(save_root, true);
    for &(rel_path, content) in initial_files {
        let _ = sim_disk.write_at(save_root, rel_path, 0, content);
    }
    let _ = sim_disk.fsync_all(save_root);
    let backend = Arc::new(SimStorageBackend::new(sim_disk));
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 2,
            hash_threads: 2,
            ..DiskConfig::default()
        },
        Arc::clone(&backend) as Arc<dyn bt_disk::StorageBackend>,
        Arc::clone(&clock_dyn),
    ));

    let mut opts = SessionOptions::new(
        SessionConfig {
            swarm_shards: 4,
            max_connections: 64,
            max_half_open: 16,
            mse_policy: MsePolicy::Disabled,
            stealth_mode: false,
        },
        empty_tls(),
    );
    opts.listen_port = 51413;
    opts.outbound_transport = OutboundTransportPreference::Tcp;
    opts.enable_dht = false;
    opts.rng_seed = Some(seed ^ 0xA5A5);

    let state = Arc::new(EphemeralStateStore::new_locked());
    let handle = SessionSupervisor::start(opts, clock_dyn, transport, disk.clone(), state)
        .await
        .unwrap_or_else(|e| panic!("supervisor start failed: {e}"));
    (handle, disk, backend)
}

fn file_len(backend: &SimStorageBackend, root: &str, rel: &str) -> Option<u64> {
    backend.with_disk(|d| d.file_len(root, rel).ok())
}

fn read_file(backend: &SimStorageBackend, root: &str, rel: &str, len: usize) -> Option<Vec<u8>> {
    backend.with_disk(|d| {
        let mut buf = vec![0_u8; len];
        match d.read_at(root, rel, 0, &mut buf) {
            Ok(n) if n == len => Some(buf),
            _ => None,
        }
    })
}

async fn pump(harness: &SimNetHarness, clock: &SimClock) {
    clock.advance_ms(10);
    harness.deliver_due_now();
    tokio::time::sleep(Duration::from_millis(2)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deselected_boundary_executable_is_never_written_and_staged_torrent_is_promoted() {
    let harness = SimNetHarness::new(0x00A0_D170);
    let clock = harness.clock();
    let (meta, video, exe) = build_boundary_torrent();

    let seed_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 11));
    let leech_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 12));
    let seed_files: Vec<(&str, &[u8])> =
        vec![(VIDEO_REL, video.as_slice()), (EXE_REL, exe.as_slice())];
    let (seeder, _seed_disk, _seed_be) = spawn_node(
        &harness,
        &clock,
        ("seed0", seed_ip, "/seed"),
        &seed_files,
        0x51,
    )
    .await;
    let (leecher, leech_disk, leech_be) = spawn_node(
        &harness,
        &clock,
        ("leech0", leech_ip, "/staging"),
        &[],
        0x52,
    )
    .await;

    let tid = TorrentId(7);
    seeder
        .add_torrent_with_resume(
            tid,
            "/seed",
            meta.clone(),
            Some(all_have_resume(tid, &meta, "/seed")),
            Vec::new(),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("seeder add failed: {e}"));
    let seed_addr = seeder
        .tcp_listen_addr()
        .unwrap_or_else(|| panic!("missing seeder listener"));

    let magnet = parse_magnet_uri(&make_magnet_from_metainfo(&meta))
        .unwrap_or_else(|e| panic!("magnet parse failed: {e}"));
    let mut cfg = leecher.default_swarm_config();
    cfg.session.mse_policy = MsePolicy::Disabled;
    cfg.pause_on_metadata = true;
    cfg.initial_final_save_path = Some("/library".to_owned());
    leecher
        .add_magnet(tid, "/staging", magnet, Some(cfg))
        .await
        .unwrap_or_else(|e| panic!("add_magnet: {e}"));
    leecher
        .add_peers(tid, vec![seed_addr], PeerSource::MagnetHint)
        .await
        .unwrap_or_else(|e| panic!("add_peers: {e}"));

    // 1. Metadata arrives -> torrent parks awaiting selection with zero payload on disk.
    let mut awaiting = false;
    for _ in 0..1500 {
        pump(&harness, &clock).await;
        if let Some(snap) = leecher.torrent_status(tid).await
            && snap.awaiting_file_selection
        {
            awaiting = true;
            break;
        }
    }
    assert!(awaiting, "magnet must park awaiting file selection");
    // Keep the swarm running for a while: the connected seeder must not be able to push payload.
    for _ in 0..150 {
        pump(&harness, &clock).await;
    }
    let parked = leecher
        .torrent_status(tid)
        .await
        .unwrap_or_else(|| panic!("status missing while parked"));
    assert!(parked.paused && parked.awaiting_file_selection);
    assert_eq!(parked.num_have, 0, "no piece may complete before selection");
    assert_eq!(
        parked.downloaded_delta, 0,
        "no payload may be accepted before selection"
    );
    assert!(leech_disk.flush_torrent(tid).await.is_ok());
    for root in ["/staging", "/library"] {
        assert_eq!(file_len(&leech_be, root, VIDEO_REL), None);
        assert_eq!(file_len(&leech_be, root, EXE_REL), None);
    }

    // 2. Out-of-range / bogus selections are rejected and leave the torrent parked.
    assert!(
        leecher
            .set_selected_files(tid, vec![0, 99], true)
            .await
            .is_err(),
        "out-of-range file index must be rejected"
    );
    let still_parked = leecher
        .torrent_status(tid)
        .await
        .unwrap_or_else(|| panic!("status missing after rejected selection"));
    assert!(still_parked.paused && still_parked.awaiting_file_selection);

    // 3. Select only the video (duplicates are harmless) and resume.
    leecher
        .set_selected_files(tid, vec![0, 0], true)
        .await
        .unwrap_or_else(|e| panic!("select video only: {e}"));

    // 4. Download finishes, static verification passes, staging -> library promotion completes.
    let mut promoted = false;
    for _ in 0..3000 {
        pump(&harness, &clock).await;
        if let Some(snap) = leecher.torrent_status(tid).await
            && snap.left_bytes == 0
            && snap.num_pieces > 0
            && snap.save_path == "/library"
        {
            promoted = true;
            break;
        }
    }
    let final_snap = leecher.torrent_status(tid).await;
    assert!(
        promoted,
        "selected-only torrent must finish and promote: {final_snap:?}"
    );
    assert!(leech_disk.flush_torrent(tid).await.is_ok());

    let got_video = read_file(&leech_be, "/library", VIDEO_REL, VIDEO_LEN)
        .unwrap_or_else(|| panic!("promoted video must be readable from the library root"));
    assert_eq!(SimRng::fnv1a_64(&got_video), SimRng::fnv1a_64(&video));
    let video_sha: [u8; 20] = Sha1::digest(&got_video).into();
    let want_sha: [u8; 20] = Sha1::digest(&video).into();
    assert_eq!(video_sha, want_sha);

    // The deselected executable shares piece 1 with the video: it must not exist anywhere.
    for root in ["/staging", "/library"] {
        assert_eq!(
            file_len(&leech_be, root, EXE_REL),
            None,
            "deselected executable must never be created under {root}"
        );
    }
    assert_eq!(file_len(&leech_be, "/staging", VIDEO_REL), None);
    assert!(
        final_snap.is_some_and(|s| s.quarantine_reason.is_none()),
        "clean media-only selection must not be quarantined"
    );

    leecher.shutdown().await;
    seeder.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_promotion_keeps_pending_destination_and_is_retryable() {
    let harness = SimNetHarness::new(0x00B0_D171);
    let clock = harness.clock();
    let (meta, video, exe) = build_boundary_torrent();

    let node_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 21));
    let staged: Vec<(&str, &[u8])> = vec![(VIDEO_REL, video.as_slice()), (EXE_REL, exe.as_slice())];
    let (node, _disk, backend) = spawn_node(
        &harness,
        &clock,
        ("node0", node_ip, "/staging"),
        &staged,
        0x61,
    )
    .await;

    let tid = TorrentId(8);
    let mut cfg = node.default_swarm_config();
    cfg.initial_final_save_path = Some("/library".to_owned());
    node.add_torrent_with_resume(
        tid,
        "/staging",
        meta.clone(),
        Some(all_have_resume(tid, &meta, "/staging")),
        Vec::new(),
        Some(cfg),
    )
    .await
    .unwrap_or_else(|e| panic!("add staged torrent: {e}"));
    for _ in 0..20 {
        pump(&harness, &clock).await;
    }

    // First promotion attempt hits a destination I/O error.
    backend.with_disk(|d| d.queue_write_fault(SimDiskFault::IoError("library offline".to_owned())));
    assert!(
        node.release_quarantine(tid).await.is_err(),
        "promotion must report the destination failure"
    );
    let after_fail = node
        .torrent_status(tid)
        .await
        .unwrap_or_else(|| panic!("status missing after failed promotion"));
    assert_eq!(
        after_fail.save_path, "/staging",
        "failed promotion must leave the torrent in staging"
    );
    assert!(
        after_fail
            .quarantine_reason
            .as_deref()
            .is_some_and(|r| r.contains("promotion")),
        "failed promotion must be surfaced, got {:?}",
        after_fail.quarantine_reason
    );
    assert!(read_file(&backend, "/staging", VIDEO_REL, VIDEO_LEN).is_some());

    // Retry succeeds once the destination works again: the pending destination was not lost.
    node.release_quarantine(tid)
        .await
        .unwrap_or_else(|e| panic!("retry promotion: {e}"));
    let after_retry = node
        .torrent_status(tid)
        .await
        .unwrap_or_else(|| panic!("status missing after retry"));
    assert_eq!(after_retry.save_path, "/library");
    assert!(after_retry.quarantine_reason.is_none());
    let got_video = read_file(&backend, "/library", VIDEO_REL, VIDEO_LEN)
        .unwrap_or_else(|| panic!("video must be promoted on retry"));
    assert_eq!(SimRng::fnv1a_64(&got_video), SimRng::fnv1a_64(&video));
    let got_exe = read_file(&backend, "/library", EXE_REL, EXE_LEN)
        .unwrap_or_else(|| panic!("second file must be promoted on retry"));
    assert_eq!(SimRng::fnv1a_64(&got_exe), SimRng::fnv1a_64(&exe));
    assert_eq!(file_len(&backend, "/staging", VIDEO_REL), None);

    node.shutdown().await;
}
