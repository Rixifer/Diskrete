//! Regression tests ensuring removing a torrent deletes its SQLite resume row so a
//! subsequent torrent reusing the same numeric ID never inherits a stale piece bitfield.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bt_bencode::BencodeValue;
use bt_core::{SessionConfig, SessionOptions, SessionSupervisor, SwarmDisk};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend, StorageBackend};
use bt_metainfo::{TorrentId, parse_torrent};
use bt_net::{CompartmentPolicy, DnsPolicy, SimNetHarness, StrictTlsConfig};
use bt_sim::{Clock, SimClock, SimDisk, SimDiskConfig, VirtualStorage as _};
use bt_state::{SqliteStateStore, StateStore, StateStoreConfig, TorrentResumeRecord};
use sha1::{Digest as _, Sha1};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let mut raw = [0_u8; 4];
        let _ = getrandom::fill(&mut raw);
        let dir = std::env::temp_dir().join(format!("bt_core_rr_{:08x}", u32::from_le_bytes(raw)));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir failed: {e}"));
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn empty_tls() -> StrictTlsConfig {
    StrictTlsConfig::with_custom_roots(Vec::new())
        .unwrap_or_else(|e| panic!("empty tls init failed: {e}"))
}

fn build_torrent(name: &str, seed: u8) -> Vec<u8> {
    let data = vec![seed; 32 * 1024];
    let mut pieces = Vec::new();
    for ch in data.chunks(16 * 1024) {
        pieces.extend_from_slice(&Sha1::digest(ch));
    }
    let info = BencodeValue::Dict(BTreeMap::from([
        (b"length".to_vec(), BencodeValue::Int(32_768)),
        (
            b"name".to_vec(),
            BencodeValue::Bytes(name.as_bytes().to_vec()),
        ),
        (b"piece length".to_vec(), BencodeValue::Int(16_384)),
        (b"pieces".to_vec(), BencodeValue::Bytes(pieces)),
    ]));
    let root = BencodeValue::Dict(BTreeMap::from([(b"info".to_vec(), info)]));
    bt_bencode::encode_value(&root)
}

async fn wait_for_torrent_rows<F>(
    state: &SqliteStateStore,
    timeout: Duration,
    predicate: F,
) -> Vec<TorrentResumeRecord>
where
    F: Fn(&[TorrentResumeRecord]) -> bool,
{
    let start = tokio::time::Instant::now();
    loop {
        let rows = state
            .load_all_torrents()
            .await
            .unwrap_or_else(|e| panic!("load_all_torrents failed: {e}"));
        if predicate(&rows) || start.elapsed() >= timeout {
            return rows;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn remove_torrent_deletes_sqlite_resume_row_and_prevents_id_reuse_leak() {
    let tmp = TempDir::new();
    let save_root = "/rr-downloads";
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0xC0AE_0001);
    harness.add_interface("lan0", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 40, 2))]);
    let transport = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    ));
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0xC0AE_0002);
    sim_disk.set_mounted(save_root, true);
    let backend = Arc::new(SimStorageBackend::new(sim_disk));
    let clock_dyn: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        backend as Arc<dyn StorageBackend>,
        Arc::clone(&clock_dyn),
    ));
    let state = Arc::new(
        SqliteStateStore::open(StateStoreConfig::new(tmp.0.join("state.db")))
            .unwrap_or_else(|e| panic!("sqlite open failed: {e}")),
    );
    let mut opts = SessionOptions::new(
        SessionConfig {
            swarm_shards: 1,
            ..SessionConfig::default()
        },
        empty_tls(),
    );
    opts.listen_port = 0;
    opts.enable_dht = false;
    let session = SessionSupervisor::start(
        opts,
        clock_dyn,
        transport,
        disk as Arc<dyn SwarmDisk>,
        Arc::clone(&state) as Arc<dyn StateStore>,
    )
    .await
    .unwrap_or_else(|e| panic!("SessionSupervisor::start failed: {e}"));

    let tid = TorrentId(7);
    let meta_a = parse_torrent(&build_torrent("alpha.bin", 0xAA))
        .unwrap_or_else(|e| panic!("parse torrent A failed: {e}"));
    let mut resume_a = TorrentResumeRecord::new(tid, meta_a.info_hashes, save_root, 2);
    resume_a.have_bitfield = vec![0b1100_0000];
    session
        .add_torrent_with_resume_paused(
            tid,
            save_root.to_owned(),
            meta_a,
            Some(resume_a),
            Vec::new(),
            None,
            true,
        )
        .await
        .unwrap_or_else(|e| panic!("add torrent A failed: {e}"));

    // Pause forces a resume flush into SQLite `torrents` table.
    session
        .pause_torrent(tid)
        .await
        .unwrap_or_else(|e| panic!("pause failed: {e}"));
    let rows_before =
        wait_for_torrent_rows(&state, Duration::from_secs(5), |rows| rows.len() == 1).await;
    assert_eq!(rows_before.len(), 1);
    assert_eq!(rows_before.first().map(|r| r.id), Some(tid));

    // Removing the torrent must delete its SQLite resume row as well as sidecar metadata.
    session
        .remove_torrent(tid, false)
        .await
        .unwrap_or_else(|e| panic!("remove_torrent failed: {e}"));
    let rows_after = wait_for_torrent_rows(&state, Duration::from_secs(5), |rows| {
        rows.iter().all(|r| r.id != tid)
    })
    .await;
    assert!(
        rows_after.iter().all(|r| r.id != tid),
        "removed torrent row must not linger in SQLite torrents table: {rows_after:?}"
    );

    // Reusing the exact same numeric ID for torrent B must start cleanly with 0 pieces.
    let meta_b = parse_torrent(&build_torrent("beta.bin", 0xBB))
        .unwrap_or_else(|e| panic!("parse torrent B failed: {e}"));
    session
        .add_torrent_with_resume_paused(
            tid,
            save_root.to_owned(),
            meta_b,
            None,
            Vec::new(),
            None,
            true,
        )
        .await
        .unwrap_or_else(|e| panic!("add torrent B failed: {e}"));
    let snap_b = session
        .torrent_status(tid)
        .await
        .unwrap_or_else(|| panic!("torrent B snapshot missing"));
    assert_eq!(snap_b.num_have, 0);

    let _ = session.shutdown().await;
}
