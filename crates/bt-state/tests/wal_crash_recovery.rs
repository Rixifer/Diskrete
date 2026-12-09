#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use bt_metainfo::{InfoHashSet, InfoHashV1, InfoHashV2, TorrentId};
use bt_sim::{DeterministicRng, SimRng};
use bt_state::{
    CompactBitfield, SparseMerkleState, SqliteStateStore, StateStore, StateStoreConfig,
    TorrentResumeRecord,
};

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("bt_state_crash_{prefix}_{pid}_{id}"));
        if path.exists() {
            let _ = std::fs::remove_dir_all(&path);
        }
        std::fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn prng_bytes(seed: u64, offset: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0_u8; len];
    SimRng::fill_pattern_at(seed, offset, &mut out);
    out
}

fn prng_v1(seed: u64) -> InfoHashV1 {
    let bytes = prng_bytes(seed, 0, 20);
    let mut arr = [0_u8; 20];
    arr.copy_from_slice(&bytes);
    InfoHashV1(arr)
}

fn prng_v2(seed: u64) -> InfoHashV2 {
    let bytes = prng_bytes(seed, 200, 32);
    let mut arr = [0_u8; 32];
    arr.copy_from_slice(&bytes);
    InfoHashV2(arr)
}

fn prng_record(
    seed: u64,
    id: TorrentId,
    hashes: InfoHashSet,
    save_path: String,
    piece_count: u32,
    merkle_state: SparseMerkleState,
) -> TorrentResumeRecord {
    let mut rng = SimRng::from_seed(seed);
    let mut bf = CompactBitfield::new(piece_count);
    for p in 0..piece_count {
        if rng.gen_bool(0.57) {
            bf.set(p, true);
        }
    }
    let merkle_blob = match merkle_state {
        SparseMerkleState::Empty => Vec::new(),
        SparseMerkleState::PieceLayer => prng_bytes(seed.wrapping_add(10), 0, 32 * 8),
        SparseMerkleState::FullTree => prng_bytes(seed.wrapping_add(20), 0, 32 * 16),
        SparseMerkleState::CompactBlockLayer => prng_bytes(seed.wrapping_add(30), 0, 129),
        SparseMerkleState::VerifiedAll => prng_bytes(seed.wrapping_add(40), 0, 32),
    };
    let mut rec = TorrentResumeRecord::new(id, hashes, save_path, piece_count);
    rec.have_bitfield = bf.into_bytes();
    rec.merkle_state = merkle_state;
    rec.merkle_blob = merkle_blob;
    rec.verified_checkpoint_piece = Some(piece_count / 3);
    rec.paused = (seed & 1) == 1;
    rec.is_private = (seed & 2) == 2;
    rec.category = Some(format!("crash_cat_{seed}"));
    rec.tags = vec![format!("wal_{seed}"), "durable".to_owned()];
    rec.uploaded_delta = seed.wrapping_mul(65_536).saturating_add(42);
    rec.downloaded_delta = seed.wrapping_mul(131_072).saturating_add(19);
    rec.left = seed.wrapping_mul(8_192).saturating_add(7);
    let mut remaps = BTreeMap::new();
    remaps.insert(0, format!("media/item_{seed}.bin"));
    rec.file_remaps = remaps;
    rec
}

fn expected_crash_dataset(
    save_root: &Path,
) -> (Vec<TorrentResumeRecord>, Vec<(&'static str, Vec<u8>)>) {
    let save_str = save_root.to_string_lossy().into_owned();
    let r1 = prng_record(
        9001,
        TorrentId(1),
        InfoHashSet::V1(prng_v1(9001)),
        save_str.clone(),
        1025,
        SparseMerkleState::PieceLayer,
    );
    let r2 = prng_record(
        9002,
        TorrentId(2),
        InfoHashSet::V2(prng_v2(9002)),
        save_str.clone(),
        2049,
        SparseMerkleState::FullTree,
    );
    let r3 = prng_record(
        9003,
        TorrentId(3),
        InfoHashSet::Hybrid {
            v1: prng_v1(9003),
            v2: prng_v2(9004),
        },
        save_str,
        513,
        SparseMerkleState::CompactBlockLayer,
    );
    let secrets = vec![
        ("tracker:crash:passkey", prng_bytes(9100, 0, 48)),
        ("proxy:crash:password", prng_bytes(9200, 0, 32)),
    ];
    (vec![r1, r2, r3], secrets)
}

/// Subprocess entrypoint invoked by the killed-process crash-recovery tests.
/// During normal `cargo test` runs without `BT_STATE_CRASH_CHILD`, exits immediately.
#[test]
fn wal_crash_child_entrypoint() {
    if std::env::var_os("BT_STATE_CRASH_CHILD").is_none() {
        return;
    }
    let Some(dir_os) = std::env::var_os("BT_STATE_CRASH_DIR") else {
        std::process::exit(2);
    };
    let mode = std::env::var("BT_STATE_CRASH_MODE").unwrap_or_else(|_| "kill".to_owned());
    let base_dir = PathBuf::from(dir_os);
    let db_path = base_dir.join("state.db");
    let save_dir = base_dir.join("downloads");
    if std::fs::create_dir_all(&save_dir).is_err() {
        std::process::exit(3);
    }

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(_) => std::process::exit(4),
    };

    rt.block_on(async move {
        let store = match SqliteStateStore::open(StateStoreConfig::new(&db_path)) {
            Ok(s) => s,
            Err(_) => std::process::exit(5),
        };

        let (records, secrets) = expected_crash_dataset(&save_dir);

        // Stage 1: write initial state and run an explicit checkpoint flush.
        let Some(first) = records.first() else {
            std::process::exit(6);
        };
        let mut initial_first = first.clone();
        initial_first.downloaded_delta = 100;
        if store.save_torrent(&initial_first).await.is_err() {
            std::process::exit(7);
        }
        if store.checkpoint_flush().await.is_err() {
            std::process::exit(8);
        }

        // Stage 2: write uncheckpointed WAL commits (updating stage 1 + adding stage 2 rows & secrets).
        // Do NOT call `checkpoint_flush()` afterwards so these commits reside in `-wal`.
        for rec in &records {
            if store.save_torrent(rec).await.is_err() {
                std::process::exit(9);
            }
        }
        if let Some(last) = records.last()
            && store.pause_torrent(last.id, last.paused).await.is_err()
        {
            std::process::exit(10);
        }
        for (k, v) in &secrets {
            if store.store_secret(k, v).await.is_err() {
                std::process::exit(11);
            }
        }

        if mode == "abort" {
            // Leak handle and terminate abruptly without destructors or clean shutdown.
            std::mem::forget(store);
            std::process::abort();
        }

        // Signal parent that uncheckpointed WAL frames are live on disk, then block until killed.
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "READY");
        let _ = out.flush();
        drop(out);

        let mut buf = [0_u8; 1];
        let _ = std::io::stdin().read(&mut buf);
        std::mem::forget(store);
    });
}

#[tokio::test]
async fn killed_process_wal_crash_recovery_preserves_bitfields_merkle_and_stats() {
    let Ok(dir) = TempTestDir::new("sigkill") else {
        panic!("temp dir");
    };
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => panic!("current_exe failed: {e}"),
    };

    let mut child = match Command::new(&exe)
        .arg("--exact")
        .arg("wal_crash_child_entrypoint")
        .arg("--nocapture")
        .env("BT_STATE_CRASH_CHILD", "1")
        .env("BT_STATE_CRASH_DIR", dir.path())
        .env("BT_STATE_CRASH_MODE", "kill")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => panic!("failed to spawn crash child: {e}"),
    };

    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        panic!("missing child stdout");
    };
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut ready_seen = false;
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                if line.trim() == "READY" {
                    ready_seen = true;
                    break;
                }
            }
            Err(e) => {
                let _ = child.kill();
                panic!("failed reading child stdout: {e}");
            }
        }
    }
    assert!(ready_seen, "child exited before READY");

    // Verify uncheckpointed WAL frames are actively sitting in `state.db-wal` before kill.
    let wal_path = dir.path().join("state.db-wal");
    let wal_len = match std::fs::metadata(&wal_path) {
        Ok(m) => m.len(),
        Err(e) => {
            let _ = child.kill();
            panic!("expected state.db-wal before kill: {e}");
        }
    };
    assert!(wal_len > 0, "WAL file must be non-empty before abrupt kill");

    // Abrupt OS termination (SIGKILL on Unix / TerminateProcess on Windows).
    assert!(child.kill().is_ok());
    let _status = child.wait();

    // Reopen SqliteStateStore from dirty WAL and verify zero bitfield/Merkle/tracker-stat/secret loss.
    let db_path = dir.path().join("state.db");
    let save_dir = dir.path().join("downloads");
    let (expected_records, expected_secrets) = expected_crash_dataset(&save_dir);

    let reopened = match SqliteStateStore::open(StateStoreConfig::new(&db_path)) {
        Ok(s) => s,
        Err(e) => panic!("reopen after kill failed: {e}"),
    };
    let loaded = match reopened.load_all_torrents().await {
        Ok(v) => v,
        Err(e) => panic!("load_all_torrents after kill failed: {e}"),
    };
    assert_eq!(loaded, expected_records);

    for (k, expected_val) in expected_secrets {
        assert_eq!(reopened.load_secret(k).await, Ok(Some(expected_val)));
    }
}

#[tokio::test]
async fn aborted_process_wal_crash_recovery_preserves_all_state() {
    let Ok(dir) = TempTestDir::new("abort") else {
        panic!("temp dir");
    };
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => panic!("current_exe failed: {e}"),
    };

    let status = match Command::new(&exe)
        .arg("--exact")
        .arg("wal_crash_child_entrypoint")
        .arg("--nocapture")
        .env("BT_STATE_CRASH_CHILD", "1")
        .env("BT_STATE_CRASH_DIR", dir.path())
        .env("BT_STATE_CRASH_MODE", "abort")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(s) => s,
        Err(e) => panic!("failed to run abort child: {e}"),
    };
    assert!(!status.success(), "aborted child should not exit cleanly");

    let db_path = dir.path().join("state.db");
    let save_dir = dir.path().join("downloads");
    let (expected_records, expected_secrets) = expected_crash_dataset(&save_dir);

    let reopened = match SqliteStateStore::open(StateStoreConfig::new(&db_path)) {
        Ok(s) => s,
        Err(e) => panic!("reopen after abort failed: {e}"),
    };
    let loaded = match reopened.load_all_torrents().await {
        Ok(v) => v,
        Err(e) => panic!("load_all_torrents after abort failed: {e}"),
    };
    assert_eq!(loaded, expected_records);

    for (k, expected_val) in expected_secrets {
        assert_eq!(reopened.load_secret(k).await, Ok(Some(expected_val)));
    }
}
