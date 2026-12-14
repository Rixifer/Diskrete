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
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::Connection;

use bt_metainfo::{InfoHashSet, InfoHashV1, InfoHashV2, TorrentId};
use bt_sim::{DeterministicRng, SimClock, SimRng};
use bt_state::vault::{decrypt_secret, encrypt_secret};
use bt_state::{
    CURRENT_SCHEMA_VERSION, CompactBitfield, EphemeralStateStore, RedactedSecret, SecretVault,
    SparseMerkleBlob, SparseMerkleState, SqliteStateStore, StateError, StateStore,
    StateStoreConfig, TorrentResumeRecord, VaultKey, redact_sensitive, redact_url,
    sanitize_resume_remap_path, sanitize_resume_save_path, verify_storage_mount,
    verify_torrent_mount_guard,
};

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("bt_state_test_{prefix}_{pid}_{id}"));
        if path.exists() {
            let _ = std::fs::remove_dir_all(&path);
        }
        std::fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn str_path(&self) -> String {
        self.path.to_string_lossy().into_owned()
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
    let bytes = prng_bytes(seed, 100, 32);
    let mut arr = [0_u8; 32];
    arr.copy_from_slice(&bytes);
    InfoHashV2(arr)
}

fn prng_bitfield(seed: u64, piece_count: u32) -> CompactBitfield {
    let mut rng = SimRng::from_seed(seed);
    let mut bf = CompactBitfield::new(piece_count);
    for piece in 0..piece_count {
        if rng.gen_bool(0.61) {
            bf.set(piece, true);
        }
    }
    bf
}

fn make_prng_record(
    seed: u64,
    id: TorrentId,
    info_hashes: InfoHashSet,
    save_path: String,
    piece_count: u32,
    merkle_state: SparseMerkleState,
) -> TorrentResumeRecord {
    let bf = prng_bitfield(seed, piece_count);
    let merkle_blob = match merkle_state {
        SparseMerkleState::Empty => Vec::new(),
        SparseMerkleState::PieceLayer => prng_bytes(seed.wrapping_add(1), 0, 32 * 5),
        SparseMerkleState::FullTree => prng_bytes(seed.wrapping_add(2), 0, 32 * 15),
        SparseMerkleState::CompactBlockLayer => prng_bytes(seed.wrapping_add(3), 0, 77),
        SparseMerkleState::VerifiedAll => prng_bytes(seed.wrapping_add(4), 0, 32),
    };
    let mut rec = TorrentResumeRecord::new(id, info_hashes, save_path, piece_count);
    rec.have_bitfield = bf.into_bytes();
    rec.merkle_state = merkle_state;
    rec.merkle_blob = merkle_blob;
    rec.verified_checkpoint_piece = if piece_count > 0 {
        Some(piece_count / 2)
    } else {
        None
    };
    rec.paused = (seed & 1) == 1;
    rec.is_private = (seed & 2) == 2;
    rec.category = Some(format!("cat_{seed}"));
    rec.tags = vec![format!("tag_a_{seed}"), format!("tag_b_{seed}")];
    rec.uploaded_delta = seed.wrapping_mul(1_048_576).saturating_add(17);
    rec.downloaded_delta = seed.wrapping_mul(524_288).saturating_add(99);
    rec.left = seed.wrapping_mul(16_384).saturating_add(3);
    let mut remaps = BTreeMap::new();
    remaps.insert(0, format!("renamed/file_{seed}.bin"));
    remaps.insert(2, "nested/sub/track.mkv".to_owned());
    rec.file_remaps = remaps;
    rec
}

#[tokio::test]
async fn sqlite_wal_schema_bitfield_merkle_tags_and_tracker_stats_roundtrip() {
    let Ok(dir) = TempTestDir::new("wal_roundtrip") else {
        panic!("temp dir");
    };
    let db_path = dir.path().join("state.db");
    let save_dir = dir.path().join("downloads");
    assert!(std::fs::create_dir_all(&save_dir).is_ok());

    let store = match SqliteStateStore::open(StateStoreConfig::new(&db_path)) {
        Ok(s) => s,
        Err(e) => panic!("open store failed: {e}"),
    };
    assert!(!store.is_ephemeral());
    assert_eq!(store.schema_version(), Ok(CURRENT_SCHEMA_VERSION));
    assert_eq!(
        store.journal_mode().map(|m| m.to_ascii_lowercase()),
        Ok("wal".to_owned())
    );

    let r1 = make_prng_record(
        101,
        TorrentId(1),
        InfoHashSet::V1(prng_v1(101)),
        save_dir.to_string_lossy().into_owned(),
        13,
        SparseMerkleState::Empty,
    );
    let r2 = make_prng_record(
        202,
        TorrentId(u64::MAX - 5),
        InfoHashSet::V2(prng_v2(202)),
        save_dir.to_string_lossy().into_owned(),
        257,
        SparseMerkleState::PieceLayer,
    );
    let r3 = make_prng_record(
        303,
        TorrentId(9_001),
        InfoHashSet::Hybrid {
            v1: prng_v1(303),
            v2: prng_v2(304),
        },
        save_dir.to_string_lossy().into_owned(),
        4_099,
        SparseMerkleState::FullTree,
    );
    let r4 = make_prng_record(
        404,
        TorrentId(42),
        InfoHashSet::V2(prng_v2(404)),
        save_dir.to_string_lossy().into_owned(),
        7,
        SparseMerkleState::CompactBlockLayer,
    );
    let r5 = make_prng_record(
        505,
        TorrentId(77),
        InfoHashSet::Hybrid {
            v1: prng_v1(505),
            v2: prng_v2(506),
        },
        save_dir.to_string_lossy().into_owned(),
        0,
        SparseMerkleState::VerifiedAll,
    );

    for rec in [&r1, &r2, &r3, &r4, &r5] {
        assert_eq!(store.save_torrent(rec).await, Ok(()));
    }

    // Compact 1-bit bitfield check (4099 pieces => 513 bytes, NOT 4099 bytes!).
    assert_eq!(r3.have_bitfield.len(), 513);

    assert_eq!(store.checkpoint_flush().await, Ok(()));
    assert!(store.stats().checkpoints_completed >= 1);
    drop(store);

    // Reopen fresh store and verify lossless round-trip of all fields.
    let reopened = match SqliteStateStore::open(StateStoreConfig::new(&db_path)) {
        Ok(s) => s,
        Err(e) => panic!("reopen store failed: {e}"),
    };
    let loaded = match reopened.load_all_torrents().await {
        Ok(v) => v,
        Err(e) => panic!("load failed: {e}"),
    };
    assert_eq!(loaded.len(), 5);
    for expected in [&r1, &r2, &r3, &r4, &r5] {
        let found = loaded.iter().find(|item| item.id == expected.id);
        assert_eq!(found, Some(expected));
    }

    // Verify foreign-key cascade delete cleans `torrent_tags` and `torrent_file_remaps`.
    assert_eq!(reopened.remove_torrent(r3.id).await, Ok(()));
    assert_eq!(reopened.checkpoint_flush().await, Ok(()));
    let after_del = match reopened.load_all_torrents().await {
        Ok(v) => v,
        Err(e) => panic!("load after del failed: {e}"),
    };
    assert_eq!(after_del.len(), 4);
    drop(reopened);

    let raw_conn = match Connection::open(&db_path) {
        Ok(c) => c,
        Err(e) => panic!("raw sqlite open failed: {e}"),
    };
    let raw_id = i64::from_le_bytes(r3.id.0.to_le_bytes());
    let orphan_tags: i64 = match raw_conn.query_row(
        "SELECT COUNT(*) FROM torrent_tags WHERE torrent_id = ?1;",
        [raw_id],
        |row| row.get(0),
    ) {
        Ok(n) => n,
        Err(e) => panic!("query orphan tags failed: {e}"),
    };
    let orphan_remaps: i64 = match raw_conn.query_row(
        "SELECT COUNT(*) FROM torrent_file_remaps WHERE torrent_id = ?1;",
        [raw_id],
        |row| row.get(0),
    ) {
        Ok(n) => n,
        Err(e) => panic!("query orphan remaps failed: {e}"),
    };
    assert_eq!(orphan_tags, 0);
    assert_eq!(orphan_remaps, 0);

    // Verify SparseMerkleBlob validation invariants + bitfield trailing-bit / range guards.
    assert!(SparseMerkleBlob::new(SparseMerkleState::Empty, vec![1]).is_err());
    assert!(SparseMerkleBlob::new(SparseMerkleState::PieceLayer, vec![0; 31]).is_err());
    assert!(SparseMerkleBlob::new(SparseMerkleState::CompactBlockLayer, Vec::new()).is_err());
    assert!(CompactBitfield::from_bytes(9, vec![0xFF, 0x81]).is_err());
    assert!(CompactBitfield::from_bytes(9, vec![0xFF]).is_err());
    let valid_bf = match CompactBitfield::from_bytes(9, vec![0xAA, 0x80]) {
        Ok(b) => b,
        Err(e) => panic!("valid bitfield failed: {e}"),
    };
    assert!(valid_bf.get(0));
    assert!(!valid_bf.get(1));
    assert!(valid_bf.get(8));
    assert_eq!(valid_bf.count_ones(), 5);
}

async fn wait_for_sim_timer_or_done<T>(clock: &SimClock, handle: &tokio::task::JoinHandle<T>) {
    for _ in 0..500 {
        if handle.is_finished() || clock.pending_timers() > 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn batched_queue_save_clock_flush_and_immediate_pause_add_remove() {
    let Ok(dir) = TempTestDir::new("batched_clock") else {
        panic!("temp dir");
    };
    let db_path = dir.path().join("state.db");
    let clock = Arc::new(SimClock::new());
    let mut cfg = StateStoreConfig::new(&db_path);
    cfg.batch_interval_ms = 10_000;
    cfg.batch_threshold = 4;

    let store = match SqliteStateStore::open_with_clock(cfg, clock.clone()) {
        Ok(s) => Arc::new(s),
        Err(e) => panic!("open failed: {e}"),
    };
    let loop_handle = store.spawn_flush_loop();
    for _ in 0..100 {
        if clock.pending_timers() > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }

    let rec_a = make_prng_record(
        11,
        TorrentId(11),
        InfoHashSet::V1(prng_v1(11)),
        dir.str_path(),
        128,
        SparseMerkleState::PieceLayer,
    );
    let mut rec_a_updated = rec_a.clone();
    rec_a_updated.have_bitfield = prng_bitfield(12, 128).into_bytes();
    rec_a_updated.downloaded_delta = 777_777;
    rec_a_updated.paused = false;

    // Coalesce two queued saves in RAM; before 10s elapsed, DB stays empty.
    assert_eq!(store.queue_save(&rec_a), Ok(()));
    assert_eq!(store.queue_save(&rec_a_updated), Ok(()));
    assert_eq!(store.pending_count(), 1);
    assert_eq!(store.load_all_torrents().await, Ok(Vec::new()));

    // Advance SimClock by 5s -> still buffered.
    clock.advance_ms(5_000);
    tokio::task::yield_now().await;
    assert_eq!(store.pending_count(), 1);
    assert_eq!(store.load_all_torrents().await, Ok(Vec::new()));

    // Advance SimClock past 10s -> background flush loop commits coalesced record.
    clock.advance_ms(5_000);
    for _ in 0..200 {
        if store.pending_count() == 0 && store.stats().batched_flushes >= 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(store.pending_count(), 0);
    assert!(store.stats().batched_flushes >= 1);
    assert_eq!(
        store.load_all_torrents().await,
        Ok(vec![rec_a_updated.clone()])
    );

    // Immediate durable flush on `pause_torrent`: queue bitfield progress then pause immediately.
    let mut rec_a_progress = rec_a_updated.clone();
    rec_a_progress.have_bitfield = prng_bitfield(99, 128).into_bytes();
    assert_eq!(store.queue_save(&rec_a_progress), Ok(()));
    assert_eq!(store.pending_count(), 1);
    assert_eq!(store.pause_torrent(rec_a.id, true).await, Ok(()));
    assert_eq!(store.pending_count(), 0);

    let mut expected_paused = rec_a_progress;
    expected_paused.paused = true;
    assert_eq!(store.load_all_torrents().await, Ok(vec![expected_paused]));

    // Threshold flush (`batch_threshold == 4`) triggers without waiting 10s.
    for idx in 100_u64..103 {
        let r = make_prng_record(
            idx,
            TorrentId(idx),
            InfoHashSet::V1(prng_v1(idx)),
            dir.str_path(),
            32,
            SparseMerkleState::Empty,
        );
        assert_eq!(store.queue_save_batched(&r).await, Ok(false));
    }
    assert_eq!(store.pending_count(), 3);
    let r_trigger = make_prng_record(
        103,
        TorrentId(103),
        InfoHashSet::V1(prng_v1(103)),
        dir.str_path(),
        32,
        SparseMerkleState::Empty,
    );
    assert_eq!(store.queue_save_batched(&r_trigger).await, Ok(true));
    assert_eq!(store.pending_count(), 0);

    // Immediate flush on `add_torrent` and `remove_torrent`.
    let r_add = make_prng_record(
        200,
        TorrentId(200),
        InfoHashSet::V2(prng_v2(200)),
        dir.str_path(),
        16,
        SparseMerkleState::VerifiedAll,
    );
    assert_eq!(store.add_torrent(&r_add).await, Ok(()));
    assert_eq!(store.load_all_torrents().await.map(|v| v.len()), Ok(6));
    assert_eq!(store.remove_torrent(TorrentId(200)).await, Ok(()));
    assert_eq!(store.load_all_torrents().await.map(|v| v.len()), Ok(5));

    loop_handle.stop().await;
}

#[tokio::test]
async fn checked_commit_retry_recovery_and_commit_failed_propagation() {
    let Ok(dir) = TempTestDir::new("commit_retry") else {
        panic!("temp dir");
    };
    let db_path = dir.path().join("state.db");
    let clock = Arc::new(SimClock::new());
    let mut cfg = StateStoreConfig::new(&db_path);
    cfg.max_commit_retries = 3;
    cfg.retry_base_backoff_ms = 25;

    let store = match SqliteStateStore::open_with_clock(cfg, clock.clone()) {
        Ok(s) => Arc::new(s),
        Err(e) => panic!("open failed: {e}"),
    };

    // Contend with a second SQLite connection holding `BEGIN EXCLUSIVE`.
    let lock_conn = match Connection::open(&db_path) {
        Ok(c) => c,
        Err(e) => panic!("open lock_conn failed: {e}"),
    };
    assert!(lock_conn.execute_batch("BEGIN EXCLUSIVE;").is_ok());

    let rec = make_prng_record(
        33,
        TorrentId(33),
        InfoHashSet::V1(prng_v1(33)),
        dir.str_path(),
        64,
        SparseMerkleState::PieceLayer,
    );

    // 1. Exhaust all bounded retries while `lock_conn` holds exclusive lock -> `StateError::CommitFailed`.
    let store_fail = Arc::clone(&store);
    let rec_fail = rec.clone();
    let task_fail = tokio::spawn(async move { store_fail.save_torrent(&rec_fail).await });
    for step_ms in [25_u64, 50, 100, 1] {
        wait_for_sim_timer_or_done(&clock, &task_fail).await;
        if task_fail.is_finished() {
            break;
        }
        clock.advance_ms(step_ms);
    }
    let fail_res = match task_fail.await {
        Ok(r) => r,
        Err(e) => panic!("task join failed: {e}"),
    };
    assert!(matches!(fail_res, Err(StateError::CommitFailed(_))));
    let st = store.stats();
    assert_eq!(st.failed_commits, 1);
    assert_eq!(st.retried_commits, 3);
    assert!(st.last_commit_error.is_some());
    // Pending record MUST NOT be silently discarded on commit failure.
    assert_eq!(store.pending_count(), 1);

    // 2. Release lock on retry #2 while another commit runs -> bounded retry recovers cleanly!
    let store_recover = Arc::clone(&store);
    let task_recover = tokio::spawn(async move { store_recover.flush_pending().await });
    wait_for_sim_timer_or_done(&clock, &task_recover).await;
    clock.advance_ms(25);
    wait_for_sim_timer_or_done(&clock, &task_recover).await;
    assert!(lock_conn.execute_batch("COMMIT;").is_ok());
    clock.advance_ms(50);
    let recover_res = match task_recover.await {
        Ok(r) => r,
        Err(e) => panic!("recover join failed: {e}"),
    };
    assert_eq!(recover_res, Ok(1));
    assert_eq!(store.pending_count(), 0);
    assert!(store.stats().last_commit_error.is_none());
    assert_eq!(store.load_all_torrents().await, Ok(vec![rec]));

    // 3. Verify non-retryable SQLite abort/constraint failure returns `CommitFailed` immediately.
    assert!(
        lock_conn
            .execute_batch(
                "CREATE TRIGGER fail_torrents BEFORE INSERT ON torrents BEGIN SELECT RAISE(ABORT, 'injected disk commit failure'); END;"
            )
            .is_ok()
    );
    let rec2 = make_prng_record(
        34,
        TorrentId(34),
        InfoHashSet::V1(prng_v1(34)),
        dir.str_path(),
        16,
        SparseMerkleState::Empty,
    );
    let err2 = store.save_torrent(&rec2).await;
    assert!(matches!(err2, Err(StateError::CommitFailed(_))));
}

#[tokio::test]
async fn resume_path_resanitization_and_quarantine_rejects_hostile_paths() {
    assert!(sanitize_resume_save_path("").is_err());
    assert!(sanitize_resume_save_path("/mnt/nas/../escape").is_err());
    assert!(sanitize_resume_save_path("C:\\Users\\alice\\..\\evil").is_err());
    assert!(sanitize_resume_save_path("/tmp/bad\0dir").is_err());
    assert!(sanitize_resume_save_path("/tmp/ctrl\x07dir").is_err());
    assert!(sanitize_resume_save_path("/tmp/spoof\u{202E}exe").is_err());
    assert!(sanitize_resume_save_path("/tmp/CON/files").is_err());
    assert!(sanitize_resume_save_path("\\\\?\\C:\\raw").is_err());

    assert!(sanitize_resume_remap_path("../etc/passwd").is_err());
    assert!(sanitize_resume_remap_path("/abs/path.bin").is_err());
    assert!(sanitize_resume_remap_path("C:\\win\\path.bin").is_err());
    assert!(sanitize_resume_remap_path("dir/NUL.txt").is_err());
    assert!(sanitize_resume_remap_path("dir/evil\u{2066}name.bin").is_err());
    assert_eq!(
        sanitize_resume_remap_path("sub/clean_file.mkv"),
        Ok("sub/clean_file.mkv".to_owned())
    );

    let Ok(dir) = TempTestDir::new("quarantine") else {
        panic!("temp dir");
    };
    let db_path = dir.path().join("state.db");
    let store = match SqliteStateStore::open(StateStoreConfig::new(&db_path)) {
        Ok(s) => s,
        Err(e) => panic!("open failed: {e}"),
    };

    let healthy = make_prng_record(
        55,
        TorrentId(55),
        InfoHashSet::V1(prng_v1(55)),
        dir.str_path(),
        32,
        SparseMerkleState::PieceLayer,
    );
    assert_eq!(store.save_torrent(&healthy).await, Ok(()));

    // Attempt to save an unsafe record directly through API -> rejected.
    let mut hostile = healthy.clone();
    hostile.id = TorrentId(56);
    hostile.save_path = format!("{}/../escape", dir.str_path());
    assert!(matches!(
        store.save_torrent(&hostile).await,
        Err(StateError::CorruptResume(_))
    ));

    // Simulate tampered/corrupt SQLite DB rows bypassing write validation.
    let raw_conn = match Connection::open(&db_path) {
        Ok(c) => c,
        Err(e) => panic!("open raw failed: {e}"),
    };
    let v1_blob = prng_v1(99).0.to_vec();
    assert!(
        raw_conn
            .execute(
                "INSERT INTO torrents (torrent_id, hash_kind, info_hash_v1, save_path, piece_count, have_bitfield, merkle_state, merkle_blob, paused, is_private)\n\
                 VALUES (777, 1, ?1, '/safe/../../escape\u{202E}bin', 8, X'AA', 0, X'', 0, 0);",
                rusqlite::params![v1_blob],
            )
            .is_ok()
    );
    assert!(
        raw_conn
            .execute(
                "INSERT INTO torrents (torrent_id, hash_kind, info_hash_v1, save_path, piece_count, have_bitfield, merkle_state, merkle_blob, paused, is_private)\n\
                 VALUES (778, 1, ?1, ?2, 8, X'55', 0, X'', 0, 0);",
                rusqlite::params![prng_v1(100).0.to_vec(), dir.str_path()],
            )
            .is_ok()
    );
    assert!(
        raw_conn
            .execute(
                "INSERT INTO torrent_file_remaps (torrent_id, file_index, rel_path) VALUES (778, 0, '../../evil.exe');",
                [],
            )
            .is_ok()
    );
    drop(raw_conn);

    // `load_all_torrents()` must strictly fail with `CorruptResume`.
    assert!(matches!(
        store.load_all_torrents().await,
        Err(StateError::CorruptResume(_))
    ));

    // `quarantine_corrupt_records()` isolates corrupt rows and recovers the healthy row.
    let (clean, quarantined) = match store.quarantine_corrupt_records().await {
        Ok(res) => res,
        Err(e) => panic!("quarantine failed: {e}"),
    };
    assert_eq!(clean, vec![healthy.clone()]);
    assert_eq!(quarantined.len(), 2);
    assert_eq!(store.load_all_torrents().await, Ok(vec![healthy.clone()]));

    // Verify the `StateStore::load_healthy_torrents()` trait method delegates to corrupt quarantine.
    let trait_conn = match Connection::open(&db_path) {
        Ok(c) => c,
        Err(e) => panic!("reopen raw failed: {e}"),
    };
    assert!(
        trait_conn
            .execute(
                "INSERT INTO torrents (torrent_id, hash_kind, info_hash_v1, save_path, piece_count, have_bitfield, merkle_state, merkle_blob, paused, is_private)\n\
                 VALUES (779, 1, ?1, '/safe/NUL/bad.bin', 8, X'AA', 0, X'', 0, 0);",
                rusqlite::params![prng_v1(101).0.to_vec()],
            )
            .is_ok()
    );
    drop(trait_conn);
    let dyn_store: &dyn StateStore = &store;
    let (trait_clean, trait_quarantined) = match dyn_store.load_healthy_torrents().await {
        Ok(res) => res,
        Err(e) => panic!("load_healthy_torrents failed: {e}"),
    };
    assert_eq!(trait_clean, vec![healthy.clone()]);
    assert_eq!(trait_quarantined.len(), 1);
    assert_eq!(store.load_all_torrents().await, Ok(vec![healthy]));
}

#[tokio::test]
async fn missing_mount_startup_guard_prevents_redownload() {
    let Ok(dir) = TempTestDir::new("missing_mount") else {
        panic!("temp dir");
    };
    let missing_path = dir.path().join("unmounted_nas_volume").join("torrents");
    let missing_str = missing_path.to_string_lossy().into_owned();
    assert!(matches!(
        verify_storage_mount(&missing_str),
        Err(StateError::MissingMount(_))
    ));

    // Regular file at save_path must also be rejected (not a directory).
    let file_path = dir.path().join("not_a_dir");
    assert!(std::fs::write(&file_path, b"abc").is_ok());
    assert!(matches!(
        verify_storage_mount(&file_path.to_string_lossy()),
        Err(StateError::CorruptResume(_))
    ));

    // Empty mountpoint dir while fastresume claims verified pieces -> MissingMount!
    let empty_mount = dir.path().join("empty_mountpoint");
    assert!(std::fs::create_dir_all(&empty_mount).is_ok());
    assert_eq!(verify_storage_mount(&empty_mount.to_string_lossy()), Ok(()));

    let rec_with_progress = make_prng_record(
        88,
        TorrentId(88),
        InfoHashSet::V1(prng_v1(88)),
        empty_mount.to_string_lossy().into_owned(),
        64,
        SparseMerkleState::PieceLayer,
    );
    assert!(matches!(
        verify_torrent_mount_guard(&rec_with_progress),
        Err(StateError::MissingMount(_))
    ));

    // Populating a payload file in the mountpoint makes the guard pass.
    assert!(std::fs::write(empty_mount.join("payload.bin"), prng_bytes(88, 0, 128)).is_ok());
    assert_eq!(verify_torrent_mount_guard(&rec_with_progress), Ok(()));

    // Store-wide `load_all_torrents_verified` rejects when mount disappears after save.
    let db_path = dir.path().join("state.db");
    let store = match SqliteStateStore::open(StateStoreConfig::new(&db_path)) {
        Ok(s) => s,
        Err(e) => panic!("open failed: {e}"),
    };
    let transient_dir = dir.path().join("usb_drive");
    assert!(std::fs::create_dir_all(&transient_dir).is_ok());
    assert!(std::fs::write(transient_dir.join("movie.mkv"), b"data").is_ok());
    let rec = make_prng_record(
        89,
        TorrentId(89),
        InfoHashSet::V1(prng_v1(89)),
        transient_dir.to_string_lossy().into_owned(),
        32,
        SparseMerkleState::Empty,
    );
    assert_eq!(store.save_torrent(&rec).await, Ok(()));
    assert_eq!(store.load_all_torrents_verified().await, Ok(vec![rec]));

    // Unmount (remove directory) -> `load_all_torrents_verified` guards with `MissingMount`.
    assert!(std::fs::remove_dir_all(&transient_dir).is_ok());
    assert!(matches!(
        store.load_all_torrents_verified().await,
        Err(StateError::MissingMount(_))
    ));
}

#[tokio::test]
async fn encrypted_vault_roundtrip_tamper_lock_and_0600_permissions() {
    let Ok(dir) = TempTestDir::new("vault_crypto") else {
        panic!("temp dir");
    };
    let db_path = dir.path().join("state.db");
    let keyfile_path = dir.path().join("state.db.vault.key");

    let passkey = prng_bytes(1001, 0, 48);
    let proxy_pass = b"proxy-pw-Xy9!#zQ2".to_vec();
    let api_token = prng_bytes(1002, 0, 64);

    let store = match SqliteStateStore::open(StateStoreConfig::new(&db_path)) {
        Ok(s) => s,
        Err(e) => panic!("open failed: {e}"),
    };
    assert_eq!(
        store.store_secret("tracker:alpha:passkey", &passkey).await,
        Ok(())
    );
    assert_eq!(
        store
            .store_secret("proxy:socks5:password", &proxy_pass)
            .await,
        Ok(())
    );
    assert_eq!(
        store.store_secret("api:admin:token", &api_token).await,
        Ok(())
    );

    assert_eq!(
        store.load_secret("tracker:alpha:passkey").await,
        Ok(Some(passkey.clone()))
    );
    assert_eq!(
        store.load_secret("proxy:socks5:password").await,
        Ok(Some(proxy_pass.clone()))
    );
    assert_eq!(
        store.load_secret("api:admin:token").await,
        Ok(Some(api_token.clone()))
    );
    assert_eq!(store.load_secret("missing:key").await, Ok(None));

    // Locked-state guard.
    store.lock_vault();
    assert!(store.is_vault_locked());
    assert_eq!(
        store.load_secret("tracker:alpha:passkey").await,
        Err(StateError::VaultLocked)
    );
    assert_eq!(
        store.store_secret("new:key", b"value").await,
        Err(StateError::VaultLocked)
    );

    // Wrong key -> VaultCryptoError.
    let Ok(wrong_key) = VaultKey::generate() else {
        panic!("keygen failed");
    };
    let wrong_debug = format!("{wrong_key:?}");
    assert_eq!(wrong_debug, "VaultKey([REDACTED])");
    store.unlock_vault(wrong_key);
    assert_eq!(
        store.load_secret("tracker:alpha:passkey").await,
        Err(StateError::VaultCryptoError)
    );

    // Correct key from keyfile -> decrypts cleanly.
    let Ok(real_key) = VaultKey::load_or_create_keyfile(&keyfile_path) else {
        panic!("load keyfile failed");
    };
    store.unlock_vault(real_key.clone());
    assert_eq!(
        store.load_secret("proxy:socks5:password").await,
        Ok(Some(proxy_pass.clone()))
    );
    assert_eq!(store.checkpoint_flush().await, Ok(()));
    drop(store);

    // Assert zero plaintext occurrences of proxy_pass or passkey in `.db` or `-wal`.
    let db_bytes = match std::fs::read(&db_path) {
        Ok(b) => b,
        Err(e) => panic!("read db failed: {e}"),
    };
    assert!(
        !db_bytes
            .windows(proxy_pass.len())
            .any(|w| w == proxy_pass.as_slice())
    );
    assert!(
        !db_bytes
            .windows(passkey.len())
            .any(|w| w == passkey.as_slice())
    );

    // Direct AEAD tamper + cross-key-name AAD binding verification.
    let Ok((nonce, mut ct)) = encrypt_secret(&real_key, "smtp:password", &passkey) else {
        panic!("encrypt failed");
    };
    assert_eq!(
        decrypt_secret(&real_key, "smtp:password", &nonce, &ct),
        Ok(passkey.clone())
    );
    // Swapping AAD secret name fails authentication.
    assert_eq!(
        decrypt_secret(&real_key, "other:password", &nonce, &ct),
        Err(StateError::VaultCryptoError)
    );
    // Flipping a bit in ciphertext fails authentication.
    if let Some(first) = ct.first_mut() {
        *first ^= 0x01;
    }
    assert_eq!(
        decrypt_secret(&real_key, "smtp:password", &nonce, &ct),
        Err(StateError::VaultCryptoError)
    );

    // Standalone `SecretVault` persistence + tamper + `VaultLocked` + `0600` POSIX check.
    let vault_path = dir.path().join("secrets.vault");
    let vault = match SecretVault::open_with_key(&vault_path, real_key.clone()) {
        Ok(v) => v,
        Err(e) => panic!("open standalone vault failed: {e}"),
    };
    assert_eq!(vault.store_secret("bt:passkey", &passkey), Ok(()));
    assert_eq!(vault.load_secret("bt:passkey"), Ok(Some(passkey.clone())));
    assert_eq!(vault.list_keys(), vec!["bt:passkey".to_owned()]);
    vault.lock();
    assert_eq!(
        vault.load_secret("bt:passkey"),
        Err(StateError::VaultLocked)
    );
    drop(vault);

    // Reopen standalone vault from disk and verify round-trip + zero plaintext on disk.
    let raw_vault = match std::fs::read(&vault_path) {
        Ok(b) => b,
        Err(e) => panic!("read vault failed: {e}"),
    };
    assert!(
        !raw_vault
            .windows(passkey.len())
            .any(|w| w == passkey.as_slice())
    );
    let reopened_vault = match SecretVault::open_with_key(&vault_path, real_key.clone()) {
        Ok(v) => v,
        Err(e) => panic!("reopen vault failed: {e}"),
    };
    assert_eq!(reopened_vault.load_secret("bt:passkey"), Ok(Some(passkey)));
    drop(reopened_vault);

    // Tamper last byte of `secrets.vault` -> `VaultCryptoError` on reload/decrypt.
    let mut tampered_vault = raw_vault;
    if let Some(last) = tampered_vault.last_mut() {
        *last ^= 0x40;
    }
    assert!(std::fs::write(&vault_path, &tampered_vault).is_ok());
    let reopened_tampered = match SecretVault::open_with_key(&vault_path, real_key) {
        Ok(v) => v,
        Err(e) => panic!("reopen tampered vault container failed: {e}"),
    };
    assert_eq!(
        reopened_tampered.load_secret("bt:passkey"),
        Err(StateError::VaultCryptoError)
    );
    drop(reopened_tampered);

    let locked_store = match SqliteStateStore::open(StateStoreConfig::locked(&db_path)) {
        Ok(s) => s,
        Err(e) => panic!("open locked store failed: {e}"),
    };
    assert_eq!(
        locked_store.load_secret("api:admin:token").await,
        Err(StateError::VaultLocked)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for secured in [&keyfile_path, &vault_path, &db_path] {
            let meta = match std::fs::metadata(secured) {
                Ok(m) => m,
                Err(e) => panic!("metadata failed for {}: {e}", secured.display()),
            };
            assert_eq!(
                meta.permissions().mode() & 0o777,
                0o600,
                "expected 0600 permissions on {}",
                secured.display()
            );
        }
    }
}

#[tokio::test]
async fn ephemeral_mode_writes_zero_files_to_disk() {
    let Ok(dir) = TempTestDir::new("ephemeral") else {
        panic!("temp dir");
    };
    let store = match EphemeralStateStore::new() {
        Ok(s) => s,
        Err(e) => panic!("ephemeral new failed: {e}"),
    };
    assert!(store.is_ephemeral());

    let rec = make_prng_record(
        707,
        TorrentId(707),
        InfoHashSet::Hybrid {
            v1: prng_v1(707),
            v2: prng_v2(708),
        },
        dir.str_path(),
        96,
        SparseMerkleState::FullTree,
    );
    assert_eq!(store.save_torrent(&rec).await, Ok(()));
    assert_eq!(store.load_all_torrents().await, Ok(vec![rec.clone()]));

    let secret = prng_bytes(709, 0, 32);
    assert_eq!(store.store_secret("ephemeral:pass", &secret).await, Ok(()));
    assert_eq!(store.load_secret("ephemeral:pass").await, Ok(Some(secret)));

    // Hostile path still rejected in ephemeral mode.
    let mut bad = rec;
    bad.save_path = format!("{}/../bad", dir.str_path());
    assert!(matches!(
        store.save_torrent(&bad).await,
        Err(StateError::CorruptResume(_))
    ));

    store.lock_vault();
    assert_eq!(
        store.load_secret("ephemeral:pass").await,
        Err(StateError::VaultLocked)
    );
    assert_eq!(store.checkpoint_flush().await, Ok(()));
    assert_eq!(store.remove_torrent(TorrentId(707)).await, Ok(()));
    drop(store);

    // Zero files created in `dir` at any point.
    let entries: Vec<_> = match std::fs::read_dir(dir.path()) {
        Ok(rd) => rd.collect(),
        Err(e) => panic!("read_dir failed: {e}"),
    };
    assert!(entries.is_empty());
}

#[test]
fn structured_log_and_url_redactor_scrubs_all_secret_surfaces() {
    let raw_secret = RedactedSecret::from_str_secret("TopSecretPasskey_998877");
    assert_eq!(format!("{raw_secret:?}"), "[REDACTED]");
    assert_eq!(format!("{raw_secret}"), "[REDACTED]");
    assert_eq!(raw_secret.expose_str(), Some("TopSecretPasskey_998877"));

    // Tracker URL query params + userinfo + path passkeys.
    let tracker_url = "https://alice:ProxyPw123@tracker.private.org:8443/announce?passkey=PK_ALPHA_9988&info_hash=%12%34&secret=SEC_BETA_77&auth=AUTH_GAMMA_55&uploaded=4096";
    let clean_url = redact_url(tracker_url);
    assert!(!clean_url.contains("ProxyPw123"));
    assert!(!clean_url.contains("PK_ALPHA_9988"));
    assert!(!clean_url.contains("SEC_BETA_77"));
    assert!(!clean_url.contains("AUTH_GAMMA_55"));
    assert!(clean_url.contains("info_hash=[REDACTED]"));
    assert!(clean_url.contains("uploaded=4096"));
    assert!(clean_url.contains("alice:[REDACTED]@tracker.private.org:8443"));

    let path_passkey_url =
        "https://tracker.private.org/announce/0123456789abcdef0123456789abcdef?compact=1";
    let clean_path_url = redact_url(path_passkey_url);
    assert!(!clean_path_url.contains("0123456789abcdef0123456789abcdef"));
    assert_eq!(
        clean_path_url,
        "https://tracker.private.org/announce/[REDACTED]?compact=1"
    );

    let prefix_passkey_url =
        "https://tracker.private.org/deadbeefdeadbeefdeadbeefdeadbeef/announce";
    assert_eq!(
        redact_url(prefix_passkey_url),
        "https://tracker.private.org/[REDACTED]/announce"
    );

    // Ensure `@` inside query param is not misread as authority userinfo.
    let email_query = "https://example.com/hook?email=user@domain.org&token=SECRET_TOK";
    let clean_email = redact_url(email_query);
    assert!(clean_email.contains("email=user@domain.org"));
    assert!(!clean_email.contains("SECRET_TOK"));

    // Multi-line structured log, HTTP headers, JSON, and env dump scrubbing.
    let log_blob = concat!(
        "2026-12-02T12:00:00Z INFO announce target=https://bot:P4ssw0rd@trk.example/announce?passkey=PK999&secret=SEC888&auth=AU777\n",
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig\n",
        "Proxy-Authorization: Basic YWxpY2U6c2VjcmV0\n",
        "Cookie: session_id=SESS_12345; tracker_pref=dark\n",
        "Set-Cookie: bt_sid=NEW_SESS_6789; HttpOnly; Secure\n",
        "env PROXY_PASS=my_socks_pw BT_API_TOKEN=\"tok_live_abc123\" SMTP_PASSWORD='smtp_pw_xyz' PORT=51413\n",
        "json {\"api_token\": \"json_tok_456\", \"proxy_password\": \"json_pw_789\", \"Authorization\": \"Bearer json_bearer_321\", \"Set-Cookie\": \"sid=json_cookie_654\", \"port\": 9091}\n"
    );

    let scrubbed = redact_sensitive(log_blob);
    for forbidden in [
        "P4ssw0rd",
        "PK999",
        "SEC888",
        "AU777",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig",
        "YWxpY2U6c2VjcmV0",
        "SESS_12345",
        "NEW_SESS_6789",
        "my_socks_pw",
        "tok_live_abc123",
        "smtp_pw_xyz",
        "json_tok_456",
        "json_pw_789",
        "json_bearer_321",
        "json_cookie_654",
    ] {
        assert!(
            !scrubbed.contains(forbidden),
            "secret '{forbidden}' leaked in scrubbed log:\n{scrubbed}"
        );
    }
    assert!(scrubbed.contains("PORT=51413"));
    assert!(scrubbed.contains("\"port\": 9091"));
    assert!(scrubbed.contains("Authorization: Bearer [REDACTED]"));
    assert!(scrubbed.contains("Cookie: [REDACTED]"));
    assert!(scrubbed.contains("Set-Cookie: [REDACTED]"));
}

#[tokio::test]
async fn app_meta_kv_persists_across_reopen_and_deletes_cleanly() {
    let Ok(dir) = TempTestDir::new("app-meta") else {
        panic!("temp dir");
    };
    let db_path = dir.path().join("state.sqlite");
    let cfg = StateStoreConfig::new(db_path);
    let store = match SqliteStateStore::open(cfg.clone()) {
        Ok(s) => s,
        Err(e) => panic!("open failed: {e}"),
    };
    assert_eq!(
        store
            .save_meta("network_settings", br#"{"vpn":true}"#)
            .await,
        Ok(())
    );
    assert_eq!(
        store.save_meta("torrent_extras:1", b"payload_v1").await,
        Ok(())
    );
    drop(store);

    let reopened = match SqliteStateStore::open(cfg) {
        Ok(s) => s,
        Err(e) => panic!("reopen failed: {e}"),
    };
    assert_eq!(
        reopened.load_meta("network_settings").await,
        Ok(Some(br#"{"vpn":true}"#.to_vec()))
    );
    assert_eq!(
        reopened.load_meta("torrent_extras:1").await,
        Ok(Some(b"payload_v1".to_vec()))
    );
    assert_eq!(reopened.delete_meta("torrent_extras:1").await, Ok(()));
    assert_eq!(reopened.load_meta("torrent_extras:1").await, Ok(None));
}

#[tokio::test]
async fn sqlite_cancel_safety_and_vault_failed_persist_do_not_diverge() {
    let Ok(dir) = TempTestDir::new("cancel-vault-atomic") else {
        panic!("temp dir");
    };
    let db_path = dir.path().join("state.sqlite");
    let store = match SqliteStateStore::open(StateStoreConfig::new(&db_path)) {
        Ok(s) => s,
        Err(e) => panic!("open failed: {e}"),
    };

    let rec1 = make_prng_record(
        81,
        TorrentId(81),
        InfoHashSet::V1(prng_v1(81)),
        dir.str_path(),
        8,
        SparseMerkleState::Empty,
    );
    let rec2 = make_prng_record(
        82,
        TorrentId(82),
        InfoHashSet::V1(prng_v1(82)),
        dir.str_path(),
        8,
        SparseMerkleState::Empty,
    );
    assert_eq!(store.add_torrent(&rec1).await, Ok(()));
    assert_eq!(store.add_torrent(&rec2).await, Ok(()));

    // Buffer an update for rec2, then start and immediately drop (cancel) `remove_torrent(81)`.
    // The RAII `PendingOpsGuard` must clear `active_removals` for 81 AND preserve rec2's update.
    let mut rec2_updated = rec2.clone();
    rec2_updated.have_bitfield = vec![0xFF];
    assert_eq!(store.queue_save(&rec2_updated), Ok(()));
    {
        let mut fut = store.remove_torrent(TorrentId(81));
        let _ = tokio::time::timeout(std::time::Duration::from_nanos(1), &mut fut).await;
    }
    // Subsequent flush & save on TorrentId(81) must NOT stay blocked by a stuck `active_removals` entry.
    assert!(store.flush_pending().await.is_ok());
    assert_eq!(store.save_torrent(&rec1).await, Ok(()));
    let loaded = store
        .load_all_torrents()
        .await
        .unwrap_or_else(|e| panic!("load_all_torrents: {e}"));
    assert!(
        loaded
            .iter()
            .any(|r| r.id == TorrentId(82) && r.have_bitfield == vec![0xFF]),
        "buffered update to sibling torrent must survive cancelled remove_torrent"
    );
    assert!(
        loaded.iter().any(|r| r.id == TorrentId(81)),
        "re-saved torrent 81 must not be stuck in active_removals"
    );

    // Vault persist failure must NOT leave failed mutations in memory or orphan `.vault.tmp`.
    let vault_path = dir.path().join("secrets.vault");
    let vault = SecretVault::open_with_key(&vault_path, VaultKey::from_bytes([0x42_u8; 32]))
        .unwrap_or_else(|e| panic!("open_with_key: {e}"));
    assert_eq!(vault.store_secret("user:keep", b"v1"), Ok(()));

    // Block rename by replacing the target vault path with a directory so `persist_vault_file` fails.
    std::fs::remove_file(&vault_path).unwrap_or_else(|e| panic!("rm vault: {e}"));
    std::fs::create_dir(&vault_path).unwrap_or_else(|e| panic!("mkdir blocking vault: {e}"));

    assert!(vault.store_secret("user:phantom", b"v2").is_err());
    assert_eq!(
        vault.load_secret("user:phantom"),
        Ok(None),
        "failed store_secret must not mutate in-memory vault state"
    );
    assert!(vault.remove_secret("user:keep").is_err());
    assert_eq!(
        vault.load_secret("user:keep"),
        Ok(Some(b"v1".to_vec())),
        "failed remove_secret must not drop entry from in-memory vault state"
    );
    assert!(
        !vault_path.with_extension("vault.tmp").exists(),
        "failed vault persist must unlink its .vault.tmp file"
    );
}

#[test]
fn unc_save_paths_validated_and_device_namespaces_rejected() {
    assert_eq!(
        sanitize_resume_save_path(r"\\nas-01\media\downloads"),
        Ok(r"\\nas-01\media\downloads".to_owned())
    );
    assert_eq!(
        sanitize_resume_save_path(r"\\nas-01\media\downloads\"),
        Ok(r"\\nas-01\media\downloads".to_owned())
    );
    assert_eq!(
        sanitize_resume_save_path(r"\\nas-01\media"),
        Ok(r"\\nas-01\media\".to_owned())
    );
    assert_eq!(
        sanitize_resume_save_path(r"\\nas-01\media\"),
        Ok(r"\\nas-01\media\".to_owned())
    );

    for bad_unc in [
        r"\\?\C:\foo",
        r"\\.\pipe\diskrete",
        r"\\nas-01",
        r"\\nas-01\",
        r"\\\share\downloads",
        r"\\nas-01\\downloads",
        r"\\.\share\downloads",
        r"\\?\share\downloads",
        r"\\..\share\downloads",
        r"\\nas-01\..\downloads",
        r"\\nas-01\CON\downloads",
        r"\\nas-01\media\..\escape",
        r"\\nas-01\media\sub\\nested",
    ] {
        assert!(
            matches!(
                sanitize_resume_save_path(bad_unc),
                Err(StateError::CorruptResume(_))
            ),
            "unsafe UNC/device path {bad_unc:?} should be rejected"
        );
    }
}
