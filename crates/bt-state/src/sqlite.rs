//! Crash-safe SQLite WAL persistence (`SqliteStateStore`) with versioned
//! migrations, coalesced batched writes driven by `Clock`, immediate durable
//! flushes on add/pause/remove/checkpoint, and checked commits with bounded retries.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use parking_lot::{Mutex, RwLock};
use rusqlite::{Connection, ErrorCode, OpenFlags, TransactionBehavior};
use tokio::sync::{Mutex as AsyncMutex, watch};

use bt_metainfo::TorrentId;
use bt_sim::{BoxFuture, Clock, SystemClock};

use crate::codec::{
    decode_info_hashes, encode_info_hashes, torrent_id_from_sql, torrent_id_to_sql,
    validate_and_normalize_record,
};
use crate::safety::{ensure_private_dir, restrict_existing_file_0600, verify_torrent_mount_guard};
use crate::schema::{apply_wal_pragmas, run_migrations};
use crate::vault::{VaultKey, decrypt_secret, encrypt_secret, validate_secret_key};
use crate::{SparseMerkleState, StateError, StateStore, TorrentResumeRecord};

/// Default periodic batched commit interval (10 seconds via `Clock`).
pub const DEFAULT_BATCH_INTERVAL_MS: u64 = 10_000;
/// Default dirty-record count threshold triggering an immediate batch flush.
pub const DEFAULT_BATCH_THRESHOLD: usize = 64;
/// Default bounded retry count on transient SQLite lock/busy commit errors.
pub const DEFAULT_MAX_COMMIT_RETRIES: u32 = 3;
/// Default initial backoff delay in milliseconds before retrying a busy commit.
const DEFAULT_RETRY_BASE_BACKOFF_MS: u64 = 20;

/// Configures how the state store unlocks and persists its secret vault key.
#[derive(Clone, Debug)]
pub enum VaultMode {
    /// Load or atomically create a `0600` 256-bit keyfile at the given path.
    KeyFile(PathBuf),
    /// Use an explicit in-memory 256-bit master key.
    Key(VaultKey),
    /// Open locked (`VaultLocked` on secret operations until `unlock_vault` is called).
    Locked,
}

/// Configuration for [`SqliteStateStore`].
#[derive(Clone, Debug)]
pub struct StateStoreConfig {
    pub db_path: PathBuf,
    pub vault_mode: VaultMode,
    pub batch_interval_ms: u64,
    pub batch_threshold: usize,
    pub max_commit_retries: u32,
    pub retry_base_backoff_ms: u64,
}

impl StateStoreConfig {
    /// Creates a configuration targeting `db_path` with a companion `0600` vault keyfile.
    #[must_use]
    pub fn new(db_path: impl Into<PathBuf>) -> Self {
        let db_path = db_path.into();
        let key_path = companion_path(&db_path, ".vault.key");
        Self {
            db_path,
            vault_mode: VaultMode::KeyFile(key_path),
            batch_interval_ms: DEFAULT_BATCH_INTERVAL_MS,
            batch_threshold: DEFAULT_BATCH_THRESHOLD,
            max_commit_retries: DEFAULT_MAX_COMMIT_RETRIES,
            retry_base_backoff_ms: DEFAULT_RETRY_BASE_BACKOFF_MS,
        }
    }

    /// Creates a configuration with an explicit master [`VaultKey`].
    #[must_use]
    pub fn with_key(db_path: impl Into<PathBuf>, key: VaultKey) -> Self {
        let mut cfg = Self::new(db_path);
        cfg.vault_mode = VaultMode::Key(key);
        cfg
    }

    /// Creates a configuration starting with the secret vault locked.
    #[must_use]
    pub fn locked(db_path: impl Into<PathBuf>) -> Self {
        let mut cfg = Self::new(db_path);
        cfg.vault_mode = VaultMode::Locked;
        cfg
    }
}

/// Telemetry counters and latest commit error alert for [`SqliteStateStore`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommitStats {
    pub total_commits: u64,
    pub batched_flushes: u64,
    pub retried_commits: u64,
    pub failed_commits: u64,
    pub checkpoints_completed: u64,
    pub last_commit_error: Option<String>,
}

/// Metadata describing a corrupt or unsafe resume row quarantined during recovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuarantinedRecord {
    pub id: TorrentId,
    pub reason: String,
    pub raw_save_path: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SyncDurability {
    Normal,
    Full,
}

#[derive(Clone, Debug)]
enum PendingOp {
    Upsert(Box<TorrentResumeRecord>),
    Remove,
}

#[derive(Debug, Default)]
struct PendingQueue {
    ops: BTreeMap<TorrentId, PendingOp>,
    active_removals: BTreeMap<TorrentId, usize>,
    in_flight_saves: usize,
    op_seq: u64,
    recent_removals: BTreeMap<TorrentId, u64>,
}

impl PendingQueue {
    fn increment_active_removal(&mut self, id: TorrentId) {
        let count = self.active_removals.entry(id).or_insert(0);
        *count = count.saturating_add(1);
    }

    fn decrement_active_removal(&mut self, id: TorrentId) {
        if let Some(count) = self.active_removals.get_mut(&id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.active_removals.remove(&id);
            }
        }
    }

    fn is_removal_blocked(&self, id: TorrentId, start_seq: Option<u64>) -> bool {
        if self.active_removals.contains_key(&id) {
            return true;
        }
        if matches!(self.ops.get(&id), Some(PendingOp::Remove)) {
            return true;
        }
        if let Some(seq) = start_seq
            && self
                .recent_removals
                .get(&id)
                .is_some_and(|&rseq| rseq > seq)
        {
            return true;
        }
        false
    }

    fn take_ops_filtered(&mut self, start_seq: Option<u64>) -> BTreeMap<TorrentId, PendingOp> {
        let ops = std::mem::take(&mut self.ops);
        ops.into_iter()
            .filter(|(id, op)| {
                if matches!(op, PendingOp::Upsert(_)) {
                    if self.active_removals.contains_key(id) {
                        return false;
                    }
                    if let Some(seq) = start_seq
                        && self.recent_removals.get(id).is_some_and(|&rseq| rseq > seq)
                    {
                        return false;
                    }
                }
                true
            })
            .collect()
    }
}

#[derive(Debug, Default)]
struct StatsInner {
    total_commits: u64,
    batched_flushes: u64,
    retried_commits: u64,
    failed_commits: u64,
    checkpoints_completed: u64,
    last_commit_error: Option<String>,
}

/// Handle controlling a background periodic flush loop spawned via
/// [`SqliteStateStore::spawn_flush_loop`]. Stops cleanly on `stop()` or `Drop`.
pub struct FlushLoopHandle {
    shutdown_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl FlushLoopHandle {
    /// Signals the background flush loop to stop and awaits its termination.
    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for FlushLoopHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Crash-safe SQLite WAL state store implementing [`StateStore`].
pub struct SqliteStateStore {
    config: StateStoreConfig,
    clock: Arc<dyn Clock>,
    conn: Arc<Mutex<Connection>>,
    flush_lock: AsyncMutex<()>,
    pending: Mutex<PendingQueue>,
    vault_key: RwLock<Option<VaultKey>>,
    last_flush_ms: AtomicU64,
    stats: Mutex<StatsInner>,
    closed: AtomicBool,
}

impl SqliteStateStore {
    /// Opens or initializes a WAL-mode SQLite state store using [`SystemClock`].
    pub fn open(config: StateStoreConfig) -> Result<Self, StateError> {
        Self::open_with_clock(config, Arc::new(SystemClock::new()))
    }

    /// Opens or initializes a WAL-mode SQLite state store driven by a custom [`Clock`]
    /// (allowing deterministic `SimClock` testing of 10-second batched flushes and retries).
    pub fn open_with_clock(
        config: StateStoreConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, StateError> {
        let mut resolved_db_path = config.db_path.clone();
        if let Some(parent) = config.db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_private_dir(parent)?;
            if let Some(file_name) = config.db_path.file_name() {
                let canon_parent = std::fs::canonicalize(parent).map_err(|err| {
                    StateError::DbError(format!(
                        "failed to canonicalize state directory {}: {err}",
                        parent.display()
                    ))
                })?;
                resolved_db_path = canon_parent.join(file_name);
            }
        }

        if let Ok(meta) = std::fs::symlink_metadata(&resolved_db_path)
            && (meta.file_type().is_symlink() || !meta.is_file())
        {
            return Err(StateError::DbError(format!(
                "refusing symlink or non-regular database path: {}",
                resolved_db_path.display()
            )));
        }

        let initial_key = match &config.vault_mode {
            VaultMode::KeyFile(path) => Some(VaultKey::load_or_create_keyfile(path)?),
            VaultMode::Key(key) => Some(key.clone()),
            VaultMode::Locked => None,
        };

        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW;

        let mut conn = Connection::open_with_flags(&resolved_db_path, flags).map_err(|err| {
            StateError::DbError(format!(
                "failed to open SQLite state DB {}: {err}",
                resolved_db_path.display()
            ))
        })?;

        let _mode = apply_wal_pragmas(&conn)?;
        let _schema_ver = run_migrations(&mut conn, clock.now_ms())?;

        restrict_db_files(&resolved_db_path)?;

        let mut config = config;
        config.db_path = resolved_db_path;

        let now_ms = clock.now_ms();
        Ok(Self {
            config,
            clock,
            conn: Arc::new(Mutex::new(conn)),
            flush_lock: AsyncMutex::new(()),
            pending: Mutex::new(PendingQueue::default()),
            vault_key: RwLock::new(initial_key),
            last_flush_ms: AtomicU64::new(now_ms),
            stats: Mutex::new(StatsInner::default()),
            closed: AtomicBool::new(false),
        })
    }

    /// Returns the applied schema version recorded in `schema_migrations`.
    pub fn schema_version(&self) -> Result<u32, StateError> {
        let conn = self.conn.lock();
        let ver: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations;",
                [],
                |row| row.get(0),
            )
            .map_err(|err| StateError::DbError(format!("failed to read schema_version: {err}")))?;
        u32::try_from(ver)
            .map_err(|_| StateError::DbError(format!("invalid schema_version value: {ver}")))
    }

    /// Queries the live SQLite `PRAGMA journal_mode` value.
    pub fn journal_mode(&self) -> Result<String, StateError> {
        let conn = self.conn.lock();
        conn.query_row("PRAGMA journal_mode;", [], |row| row.get(0))
            .map_err(|err| StateError::DbError(format!("failed to query journal_mode: {err}")))
    }

    /// Returns a snapshot of commit, retry, failure, and checkpoint counters.
    #[must_use]
    pub fn stats(&self) -> CommitStats {
        let guard = self.stats.lock();
        CommitStats {
            total_commits: guard.total_commits,
            batched_flushes: guard.batched_flushes,
            retried_commits: guard.retried_commits,
            failed_commits: guard.failed_commits,
            checkpoints_completed: guard.checkpoints_completed,
            last_commit_error: guard.last_commit_error.clone(),
        }
    }

    /// Returns the number of dirty torrent operations currently buffered in the batch queue.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending.lock().ops.len()
    }

    /// Locks the secret vault and zeroizes the in-memory master key.
    pub fn lock_vault(&self) {
        *self.vault_key.write() = None;
    }

    /// Unlocks the secret vault using `key`.
    pub fn unlock_vault(&self, key: VaultKey) {
        *self.vault_key.write() = Some(key);
    }

    /// Returns `true` if the secret vault is currently locked.
    #[must_use]
    pub fn is_vault_locked(&self) -> bool {
        self.vault_key.read().is_none()
    }

    /// Spawns a background periodic flush loop sleeping `batch_interval_ms` via `Clock`.
    #[must_use]
    pub fn spawn_flush_loop(self: &Arc<Self>) -> FlushLoopHandle {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let store = Arc::clone(self);
        let interval_ms = store.config.batch_interval_ms.max(1);
        let handle = tokio::spawn(async move {
            loop {
                let wait_ms = if store.pending_count() == 0 {
                    interval_ms
                } else {
                    let elapsed = store
                        .clock
                        .now_ms()
                        .saturating_sub(store.last_flush_ms.load(Ordering::Acquire));
                    interval_ms.saturating_sub(elapsed).max(1)
                };
                tokio::select! {
                    () = store.clock.sleep_ms(wait_ms) => {
                        if store.closed.load(Ordering::Acquire) {
                            break;
                        }
                        // Commit errors are recorded in `stats.last_commit_error` and dirty
                        // operations remain queued for retry; loop keeps running.
                        let _ = store.flush_if_due().await;
                    }
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });
        FlushLoopHandle {
            shutdown_tx,
            task: Some(handle),
        }
    }

    /// Validates and coalesces a torrent save into the dirty batch queue without
    /// immediately hitting SQLite. Flushes automatically once the 10s `Clock` interval
    /// elapses, `batch_threshold` is reached, or an immediate durable operation runs.
    pub fn queue_save(&self, record: &TorrentResumeRecord) -> Result<(), StateError> {
        let clean = validate_and_normalize_record(record)?;
        let mut pending = self.pending.lock();
        if pending.is_removal_blocked(clean.id, None) {
            // Concurrent remove_torrent or tombstone is deleting this torrent; drop zombie save.
            return Ok(());
        }
        pending
            .ops
            .insert(clean.id, PendingOp::Upsert(Box::new(clean)));
        Ok(())
    }

    /// Queues a torrent save and immediately flushes the batch if either
    /// `pending_count >= batch_threshold` or `batch_interval_ms` has elapsed on `Clock`.
    pub async fn queue_save_batched(
        &self,
        record: &TorrentResumeRecord,
    ) -> Result<bool, StateError> {
        self.queue_save(record)?;
        let count = self.flush_if_due().await?;
        Ok(count > 0)
    }

    /// Flushes buffered batch writes if the queue reached `batch_threshold` or the
    /// `Clock` interval (`batch_interval_ms`) has elapsed since the last flush.
    pub async fn flush_if_due(&self) -> Result<usize, StateError> {
        let pending_len = self.pending_count();
        if pending_len == 0 {
            return Ok(0);
        }
        let elapsed = self
            .clock
            .now_ms()
            .saturating_sub(self.last_flush_ms.load(Ordering::Acquire));
        let threshold_hit =
            self.config.batch_threshold > 0 && pending_len >= self.config.batch_threshold;
        let interval_hit = elapsed >= self.config.batch_interval_ms;
        if threshold_hit || interval_hit {
            let flushed = self.flush_pending_with_mode(SyncDurability::Normal).await?;
            if flushed > 0 {
                let mut st = self.stats.lock();
                st.batched_flushes = st.batched_flushes.saturating_add(1);
            }
            return Ok(flushed);
        }
        Ok(0)
    }

    /// Immediately flushes all queued mutations to SQLite WAL (`synchronous = NORMAL`).
    pub async fn flush_pending(&self) -> Result<usize, StateError> {
        self.flush_pending_with_mode(SyncDurability::Normal).await
    }

    /// Adds (or replaces) a torrent and flushes immediately to SQLite WAL.
    pub async fn add_torrent(&self, record: &TorrentResumeRecord) -> Result<(), StateError> {
        let clean = validate_and_normalize_record(record)?;
        let _flush_guard = self.flush_lock.lock().await;
        let mut taken = {
            let mut pending = self.pending.lock();
            pending.recent_removals.remove(&clean.id);
            pending.take_ops_filtered(None)
        };
        if !matches!(taken.get(&clean.id), Some(PendingOp::Remove)) {
            taken.insert(clean.id, PendingOp::Upsert(Box::new(clean)));
        }
        let now_ms = self.clock.now_ms();
        let taken_cl = taken.clone();
        let ops_guard = PendingOpsGuard::new(self, taken, None, None);
        self.execute_retryable_tx(SyncDurability::Normal, move |tx| {
            apply_pending_ops_in_tx(tx, &taken_cl, now_ms)
        })
        .await?;
        ops_guard.commit();
        self.last_flush_ms
            .store(self.clock.now_ms(), Ordering::Release);
        Ok(())
    }

    /// Updates a torrent's `paused` state and immediately performs a durable `FULL` commit
    /// of both the paused flag and any buffered piece-bitfield updates for that torrent.
    pub async fn pause_torrent(&self, id: TorrentId, paused: bool) -> Result<(), StateError> {
        let _flush_guard = self.flush_lock.lock().await;
        let (mut taken, removal_active) = {
            let mut pending = self.pending.lock();
            let active = pending.active_removals.contains_key(&id);
            let ops = pending.take_ops_filtered(None);
            (ops, active)
        };

        if removal_active {
            self.restore_pending_ops(taken, None);
            return Err(StateError::CorruptResume(format!(
                "cannot pause/resume torrent {id:?} pending removal"
            )));
        }

        // Update buffered entry in-place if present so bitfield progress + pause commit together.
        let update_db_row = match taken.get_mut(&id) {
            Some(PendingOp::Upsert(rec)) => {
                rec.paused = paused;
                false
            }
            Some(PendingOp::Remove) => {
                self.restore_pending_ops(taken, None);
                return Err(StateError::CorruptResume(format!(
                    "cannot pause/resume torrent {id:?} pending removal"
                )));
            }
            None => true,
        };

        let now_ms = self.clock.now_ms();
        let taken_cl = taken.clone();
        let ops_guard = PendingOpsGuard::new(self, taken, None, None);
        let res = self
            .execute_retryable_tx(SyncDurability::Full, move |tx| {
                apply_pending_ops_in_tx(tx, &taken_cl, now_ms)?;
                if update_db_row {
                    let paused_i64 = i64::from(paused);
                    let now_i64 = i64::try_from(now_ms).unwrap_or(i64::MAX);
                    let updated = tx.execute(
                        "UPDATE torrents SET paused = ?1, updated_at_ms = ?2 WHERE torrent_id = ?3;",
                        rusqlite::params![paused_i64, now_i64, torrent_id_to_sql(id)],
                    )?;
                    if updated == 0 {
                        return Err(rusqlite::Error::QueryReturnedNoRows);
                    }
                }
                Ok(())
            })
            .await;

        match res {
            Ok(()) => {
                ops_guard.commit();
                self.last_flush_ms
                    .store(self.clock.now_ms(), Ordering::Release);
                Ok(())
            }
            Err(StateError::DbError(msg)) if msg.contains("QueryReturnedNoRows") => {
                drop(ops_guard);
                Err(StateError::CorruptResume(format!(
                    "torrent {id:?} not found for pause/resume"
                )))
            }
            Err(err) => {
                drop(ops_guard);
                Err(err)
            }
        }
    }

    /// Loads all torrents and enforces [`verify_torrent_mount_guard`] on every record
    /// so absent or unmounted save directories return [`StateError::MissingMount`].
    pub async fn load_all_torrents_verified(&self) -> Result<Vec<TorrentResumeRecord>, StateError> {
        let records = self.load_all_torrents().await?;
        for rec in &records {
            verify_torrent_mount_guard(rec)?;
        }
        Ok(records)
    }

    /// Scans `torrents` for corrupt/unsafe records (e.g. path traversal, NUL, control
    /// chars, BiDi spoofs, invalid bitfields), quarantines bad rows into `quarantined_torrents`,
    /// and returns `(healthy_records, quarantined_records)`.
    pub async fn quarantine_corrupt_records(
        &self,
    ) -> Result<(Vec<TorrentResumeRecord>, Vec<QuarantinedRecord>), StateError> {
        let _flush_guard = self.flush_lock.lock().await;
        let now_ms = self.clock.now_ms();
        let now_i64 = i64::try_from(now_ms).unwrap_or(i64::MAX);
        let conn_arc = Arc::clone(&self.conn);

        tokio::task::spawn_blocking(move || {
            let mut healthy = Vec::new();
            let mut quarantined = Vec::new();

            let mut conn = conn_arc.lock();
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|err| StateError::DbError(format!("quarantine tx begin failed: {err}")))?;

            let bulk_rows = read_all_torrent_records_bulk(&tx)?;
            for (raw, tags, remaps_res) in bulk_rows {
                let id = torrent_id_from_sql(raw.raw_id);
                let res = remaps_res.and_then(|remaps| build_and_validate_record(&raw, tags, remaps));
                match res {
                    Ok(clean) => healthy.push(clean),
                    Err(err) => {
                        let reason = err.to_string();
                        tx.execute(
                            "INSERT OR REPLACE INTO quarantined_torrents (torrent_id, reason, raw_save_path, quarantined_at_ms) VALUES (?1, ?2, ?3, ?4);",
                            rusqlite::params![raw.raw_id, &reason, &raw.save_path, now_i64],
                        )
                        .map_err(|e| {
                            StateError::DbError(format!("failed to insert quarantine row: {e}"))
                        })?;
                        tx.execute(
                            "DELETE FROM torrents WHERE torrent_id = ?1;",
                            rusqlite::params![raw.raw_id],
                        )
                        .map_err(|e| {
                            StateError::DbError(format!("failed to delete quarantined torrent: {e}"))
                        })?;
                        quarantined.push(QuarantinedRecord {
                            id,
                            reason,
                            raw_save_path: raw.save_path,
                        });
                    }
                }
            }

            tx.commit().map_err(|err| {
                StateError::CommitFailed(format!("quarantine commit failed: {err}"))
            })?;

            Ok((healthy, quarantined))
        })
        .await
        .map_err(|err| StateError::DbError(format!("quarantine blocking task failed: {err}")))?
    }

    async fn flush_pending_with_mode(
        &self,
        sync_mode: SyncDurability,
    ) -> Result<usize, StateError> {
        let _flush_guard = self.flush_lock.lock().await;
        let taken = self.take_pending_ops_filtered(None);
        if taken.is_empty() {
            return Ok(0);
        }
        let count = taken.len();
        let now_ms = self.clock.now_ms();
        let taken_cl = taken.clone();
        let ops_guard = PendingOpsGuard::new(self, taken, None, None);
        self.execute_retryable_tx(sync_mode, move |tx| {
            apply_pending_ops_in_tx(tx, &taken_cl, now_ms)
        })
        .await?;
        ops_guard.commit();
        self.last_flush_ms
            .store(self.clock.now_ms(), Ordering::Release);
        Ok(count)
    }

    fn take_pending_ops_filtered(&self, start_seq: Option<u64>) -> BTreeMap<TorrentId, PendingOp> {
        let mut guard = self.pending.lock();
        guard.take_ops_filtered(start_seq)
    }

    fn restore_pending_ops(&self, earlier: BTreeMap<TorrentId, PendingOp>, start_seq: Option<u64>) {
        let mut guard = self.pending.lock();
        // Keep newer updates, tombstones, or active/recent removals rather than resurrecting deleted torrents.
        for (id, op) in earlier {
            if guard.active_removals.contains_key(&id) {
                continue;
            }
            if let Some(seq) = start_seq
                && matches!(op, PendingOp::Upsert(_))
                && guard
                    .recent_removals
                    .get(&id)
                    .is_some_and(|&rseq| rseq > seq)
            {
                continue;
            }
            match guard.ops.get(&id) {
                Some(PendingOp::Remove) => {
                    // Preserve PendingOp::Remove tombstone against stale Upsert.
                }
                Some(PendingOp::Upsert(_)) => {
                    if matches!(op, PendingOp::Remove) {
                        guard.ops.insert(id, op);
                    }
                }
                None => {
                    guard.ops.insert(id, op);
                }
            }
        }
    }
}

struct ActiveRemovalGuard<'a> {
    store: &'a SqliteStateStore,
    id: Option<TorrentId>,
}

impl<'a> ActiveRemovalGuard<'a> {
    fn enter(store: &'a SqliteStateStore, id: TorrentId) -> Self {
        let mut pending = store.pending.lock();
        pending.increment_active_removal(id);
        Self {
            store,
            id: Some(id),
        }
    }

    fn disarm(&mut self) -> Option<TorrentId> {
        self.id.take()
    }
}

impl Drop for ActiveRemovalGuard<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            let mut pending = self.store.pending.lock();
            pending.decrement_active_removal(id);
        }
    }
}

struct InFlightSaveGuard<'a> {
    store: &'a SqliteStateStore,
    start_seq: u64,
}

impl<'a> InFlightSaveGuard<'a> {
    fn enter(store: &'a SqliteStateStore) -> Self {
        let mut pending = store.pending.lock();
        pending.in_flight_saves = pending.in_flight_saves.saturating_add(1);
        pending.op_seq = pending.op_seq.saturating_add(1);
        let start_seq = pending.op_seq;
        Self { store, start_seq }
    }
}

impl Drop for InFlightSaveGuard<'_> {
    fn drop(&mut self) {
        let mut pending = self.store.pending.lock();
        pending.in_flight_saves = pending.in_flight_saves.saturating_sub(1);
        if pending.in_flight_saves == 0 {
            pending.recent_removals.clear();
        }
    }
}

/// RAII cancellation guard ensuring drained `pending.ops` and `active_removals` are restored
/// if an async SQLite flush/remove future fails or is dropped mid-`.await`.
struct PendingOpsGuard<'a> {
    store: &'a SqliteStateStore,
    ops: Option<BTreeMap<TorrentId, PendingOp>>,
    active_removal: Option<TorrentId>,
    start_seq: Option<u64>,
}

impl<'a> PendingOpsGuard<'a> {
    fn new(
        store: &'a SqliteStateStore,
        ops: BTreeMap<TorrentId, PendingOp>,
        active_removal: Option<TorrentId>,
        start_seq: Option<u64>,
    ) -> Self {
        Self {
            store,
            ops: Some(ops),
            active_removal,
            start_seq,
        }
    }

    fn commit(mut self) {
        self.ops = None;
        if let Some(id) = self.active_removal.take() {
            let mut pending = self.store.pending.lock();
            pending.ops.remove(&id);
            pending.decrement_active_removal(id);
            pending.op_seq = pending.op_seq.saturating_add(1);
            let rem_seq = pending.op_seq;
            if pending.in_flight_saves > 0 {
                pending.recent_removals.insert(id, rem_seq);
            }
        }
    }
}

impl Drop for PendingOpsGuard<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.active_removal.take() {
            let mut pending = self.store.pending.lock();
            pending.decrement_active_removal(id);
        }
        if let Some(ops) = self.ops.take() {
            self.store.restore_pending_ops(ops, self.start_seq);
        }
    }
}

impl SqliteStateStore {
    async fn execute_retryable_tx<F>(
        &self,
        sync_mode: SyncDurability,
        work: F,
    ) -> Result<(), StateError>
    where
        F: Fn(&rusqlite::Transaction<'_>) -> rusqlite::Result<()> + Send + Sync + 'static,
    {
        let max_retries = self.config.max_commit_retries;
        let mut attempt: u32 = 0;
        let work = Arc::new(work);

        loop {
            let conn_arc = Arc::clone(&self.conn);
            let work_cl = Arc::clone(&work);
            let db_path = self.config.db_path.clone();
            let attempt_res = tokio::task::spawn_blocking(move || {
                let mut conn = conn_arc.lock();
                if sync_mode == SyncDurability::Full {
                    conn.execute_batch("PRAGMA synchronous = FULL;")?;
                }

                let tx_res = (|| -> rusqlite::Result<()> {
                    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    work_cl(&tx)?;
                    tx.commit()?;
                    Ok(())
                })();

                if sync_mode == SyncDurability::Full {
                    let _ = conn.execute_batch("PRAGMA synchronous = NORMAL;");
                }
                drop(conn);
                if tx_res.is_ok() {
                    let _ = restrict_db_files(&db_path);
                }
                tx_res
            })
            .await
            .map_err(|err| StateError::DbError(format!("sqlite tx task panicked: {err}")))?;

            match attempt_res {
                Ok(()) => {
                    let mut st = self.stats.lock();
                    st.total_commits = st.total_commits.saturating_add(1);
                    st.last_commit_error = None;
                    return Ok(());
                }
                Err(err) => {
                    let is_busy = is_retryable_sqlite_error(&err);
                    if is_busy && attempt < max_retries {
                        attempt = attempt.saturating_add(1);
                        {
                            let mut st = self.stats.lock();
                            st.retried_commits = st.retried_commits.saturating_add(1);
                        }
                        let shift = attempt.saturating_sub(1).min(10);
                        let multiplier = 1_u64 << shift;
                        let delay_ms = self.config.retry_base_backoff_ms.saturating_mul(multiplier);
                        self.clock.sleep_ms(delay_ms).await;
                        continue;
                    }

                    // Surface exact error loudly via CommitFailed (or DbError for special sentinel).
                    if matches!(err, rusqlite::Error::QueryReturnedNoRows) {
                        return Err(StateError::DbError("QueryReturnedNoRows".to_owned()));
                    }
                    let msg = format!(
                        "SQLite transaction failed after {} attempt(s): {err}",
                        attempt.saturating_add(1)
                    );
                    {
                        let mut st = self.stats.lock();
                        st.failed_commits = st.failed_commits.saturating_add(1);
                        st.last_commit_error = Some(msg.clone());
                    }
                    return Err(StateError::CommitFailed(msg));
                }
            }
        }
    }

    async fn run_wal_checkpoint_truncate(&self) -> Result<(), StateError> {
        let max_retries = self.config.max_commit_retries;
        let mut attempt: u32 = 0;

        loop {
            let conn_arc = Arc::clone(&self.conn);
            let db_path = self.config.db_path.clone();
            let ckpt_res: Result<(i64, i64, i64), rusqlite::Error> =
                tokio::task::spawn_blocking(move || {
                    let res = {
                        let conn = conn_arc.lock();
                        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |row| {
                            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                        })
                    };
                    if matches!(res, Ok((0, _, _))) {
                        let _ = restrict_db_files(&db_path);
                    }
                    res
                })
                .await
                .map_err(|err| {
                    StateError::DbError(format!("sqlite checkpoint task panicked: {err}"))
                })?;

            match ckpt_res {
                Ok((0, _log, _ckpt)) => {
                    let mut st = self.stats.lock();
                    st.checkpoints_completed = st.checkpoints_completed.saturating_add(1);
                    return Ok(());
                }
                Ok((busy, log, ckpt)) => {
                    if attempt < max_retries {
                        attempt = attempt.saturating_add(1);
                        {
                            let mut st = self.stats.lock();
                            st.retried_commits = st.retried_commits.saturating_add(1);
                        }
                        let shift = attempt.saturating_sub(1).min(10);
                        let delay_ms = self
                            .config
                            .retry_base_backoff_ms
                            .saturating_mul(1_u64 << shift);
                        self.clock.sleep_ms(delay_ms).await;
                        continue;
                    }
                    let msg = format!(
                        "wal_checkpoint(TRUNCATE) remained busy after retries (busy={busy}, log={log}, checkpointed={ckpt})"
                    );
                    {
                        let mut st = self.stats.lock();
                        st.failed_commits = st.failed_commits.saturating_add(1);
                        st.last_commit_error = Some(msg.clone());
                    }
                    return Err(StateError::CommitFailed(msg));
                }
                Err(err) => {
                    if is_retryable_sqlite_error(&err) && attempt < max_retries {
                        attempt = attempt.saturating_add(1);
                        {
                            let mut st = self.stats.lock();
                            st.retried_commits = st.retried_commits.saturating_add(1);
                        }
                        let shift = attempt.saturating_sub(1).min(10);
                        let delay_ms = self
                            .config
                            .retry_base_backoff_ms
                            .saturating_mul(1_u64 << shift);
                        self.clock.sleep_ms(delay_ms).await;
                        continue;
                    }
                    let msg = format!("wal_checkpoint(TRUNCATE) failed: {err}");
                    {
                        let mut st = self.stats.lock();
                        st.failed_commits = st.failed_commits.saturating_add(1);
                        st.last_commit_error = Some(msg.clone());
                    }
                    return Err(StateError::CommitFailed(msg));
                }
            }
        }
    }
}

impl Drop for SqliteStateStore {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        *self.vault_key.get_mut() = None;
    }
}

impl StateStore for SqliteStateStore {
    fn is_ephemeral(&self) -> bool {
        false
    }

    fn save_torrent(&self, record: &TorrentResumeRecord) -> BoxFuture<'_, Result<(), StateError>> {
        let record = record.clone();
        let save_guard = InFlightSaveGuard::enter(self);
        Box::pin(async move {
            let _save_guard = save_guard;
            let durable = if record.paused {
                SyncDurability::Full
            } else {
                SyncDurability::Normal
            };
            let clean = validate_and_normalize_record(&record)?;
            if self
                .pending
                .lock()
                .is_removal_blocked(clean.id, Some(_save_guard.start_seq))
            {
                return Ok(());
            }

            let _flush_guard = self.flush_lock.lock().await;
            let taken = {
                let mut pending = self.pending.lock();
                if pending.is_removal_blocked(clean.id, Some(_save_guard.start_seq)) {
                    return Ok(());
                }
                let mut map = pending.take_ops_filtered(Some(_save_guard.start_seq));
                if !matches!(map.get(&clean.id), Some(PendingOp::Remove)) {
                    map.insert(clean.id, PendingOp::Upsert(Box::new(clean)));
                }
                map
            };

            let now_ms = self.clock.now_ms();
            let taken_cl = taken.clone();
            let ops_guard = PendingOpsGuard::new(self, taken, None, Some(_save_guard.start_seq));
            self.execute_retryable_tx(durable, move |tx| {
                apply_pending_ops_in_tx(tx, &taken_cl, now_ms)
            })
            .await?;

            ops_guard.commit();
            self.last_flush_ms
                .store(self.clock.now_ms(), Ordering::Release);
            Ok(())
        })
    }

    fn save_torrents_batch(
        &self,
        records: &[TorrentResumeRecord],
    ) -> BoxFuture<'_, Result<(), StateError>> {
        if records.is_empty() {
            return Box::pin(async { Ok(()) });
        }
        let records = records.to_vec();
        let save_guard = InFlightSaveGuard::enter(self);
        Box::pin(async move {
            let _save_guard = save_guard;
            let mut cleaned = Vec::with_capacity(records.len());
            let mut any_paused = false;
            for rec in &records {
                let clean = validate_and_normalize_record(rec)?;
                if clean.paused {
                    any_paused = true;
                }
                cleaned.push(clean);
            }
            let durable = if any_paused {
                SyncDurability::Full
            } else {
                SyncDurability::Normal
            };

            {
                let pending = self.pending.lock();
                cleaned
                    .retain(|rec| !pending.is_removal_blocked(rec.id, Some(_save_guard.start_seq)));
            }
            if cleaned.is_empty() {
                return Ok(());
            }

            let _flush_guard = self.flush_lock.lock().await;
            let taken = {
                let mut pending = self.pending.lock();
                cleaned
                    .retain(|rec| !pending.is_removal_blocked(rec.id, Some(_save_guard.start_seq)));
                if cleaned.is_empty() {
                    return Ok(());
                }
                let mut map = pending.take_ops_filtered(Some(_save_guard.start_seq));
                for clean in cleaned {
                    if !matches!(map.get(&clean.id), Some(PendingOp::Remove)) {
                        map.insert(clean.id, PendingOp::Upsert(Box::new(clean)));
                    }
                }
                map
            };

            let now_ms = self.clock.now_ms();
            let taken_cl = taken.clone();
            let ops_guard = PendingOpsGuard::new(self, taken, None, Some(_save_guard.start_seq));
            self.execute_retryable_tx(durable, move |tx| {
                apply_pending_ops_in_tx(tx, &taken_cl, now_ms)
            })
            .await?;

            ops_guard.commit();
            self.last_flush_ms
                .store(self.clock.now_ms(), Ordering::Release);
            Ok(())
        })
    }

    fn load_all_torrents(&self) -> BoxFuture<'_, Result<Vec<TorrentResumeRecord>, StateError>> {
        Box::pin(async move {
            let conn_arc = Arc::clone(&self.conn);
            tokio::task::spawn_blocking(move || {
                let conn = conn_arc.lock();
                let bulk_rows = read_all_torrent_records_bulk(&conn)?;
                let mut out = Vec::with_capacity(bulk_rows.len());
                for (raw, tags, remaps_res) in bulk_rows {
                    let remaps = remaps_res?;
                    let clean = build_and_validate_record(&raw, tags, remaps)?;
                    out.push(clean);
                }
                Ok(out)
            })
            .await
            .map_err(|err| StateError::DbError(format!("load_all_torrents task panicked: {err}")))?
        })
    }

    fn load_healthy_torrents(
        &self,
    ) -> BoxFuture<'_, Result<crate::HealthyTorrentsLoad, StateError>> {
        Box::pin(async move { self.quarantine_corrupt_records().await })
    }

    fn remove_torrent(&self, id: TorrentId) -> BoxFuture<'_, Result<(), StateError>> {
        let mut removal_guard = ActiveRemovalGuard::enter(self, id);
        Box::pin(async move {
            let _flush_guard = self.flush_lock.lock().await;
            let mut taken_for_tx = {
                let mut pending = self.pending.lock();
                let mut map = pending.take_ops_filtered(None);
                map.insert(id, PendingOp::Remove);
                map
            };
            let mut rollback_ops = taken_for_tx.clone();
            rollback_ops.remove(&id);
            let ops_guard = PendingOpsGuard::new(self, rollback_ops, removal_guard.disarm(), None);
            let _ = &mut taken_for_tx;

            let now_ms = self.clock.now_ms();
            self.execute_retryable_tx(SyncDurability::Normal, move |tx| {
                apply_pending_ops_in_tx(tx, &taken_for_tx, now_ms)
            })
            .await?;

            ops_guard.commit();
            self.last_flush_ms
                .store(self.clock.now_ms(), Ordering::Release);
            Ok(())
        })
    }

    fn checkpoint_flush(&self) -> BoxFuture<'_, Result<(), StateError>> {
        Box::pin(async move {
            let _flush_guard = self.flush_lock.lock().await;
            let taken = self.take_pending_ops_filtered(None);
            let now_ms = self.clock.now_ms();
            let taken_cl = taken.clone();
            let ops_guard = PendingOpsGuard::new(self, taken, None, None);
            self.execute_retryable_tx(SyncDurability::Full, move |tx| {
                apply_pending_ops_in_tx(tx, &taken_cl, now_ms)
            })
            .await?;
            ops_guard.commit();
            self.run_wal_checkpoint_truncate().await?;
            self.last_flush_ms
                .store(self.clock.now_ms(), Ordering::Release);
            Ok(())
        })
    }

    fn store_secret<'a>(
        &'a self,
        key: &'a str,
        secret: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StateError>> {
        Box::pin(async move {
            validate_secret_key(key)?;
            let (nonce, ciphertext) = {
                let guard = self.vault_key.read();
                let Some(master_key) = guard.as_ref() else {
                    return Err(StateError::VaultLocked);
                };
                encrypt_secret(master_key, key, secret)?
            };

            let _flush_guard = self.flush_lock.lock().await;
            let now_i64 = i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX);
            let key_owned = key.to_owned();
            self.execute_retryable_tx(SyncDurability::Full, move |tx| {
                tx.execute(
                    "INSERT INTO vault_secrets (secret_key, key_version, nonce, ciphertext, updated_at_ms)\n\
                     VALUES (?1, 1, ?2, ?3, ?4)\n\
                     ON CONFLICT(secret_key) DO UPDATE SET\n\
                       key_version = excluded.key_version,\n\
                       nonce = excluded.nonce,\n\
                       ciphertext = excluded.ciphertext,\n\
                       updated_at_ms = excluded.updated_at_ms;",
                    rusqlite::params![&key_owned, &nonce, &ciphertext, now_i64],
                )?;
                Ok(())
            })
            .await?;
            Ok(())
        })
    }

    fn load_secret<'a>(
        &'a self,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, StateError>> {
        Box::pin(async move {
            validate_secret_key(key)?;
            let master_key = {
                let guard = self.vault_key.read();
                let Some(master) = guard.as_ref() else {
                    return Err(StateError::VaultLocked);
                };
                master.clone()
            };

            let conn_arc = Arc::clone(&self.conn);
            let key_owned = key.to_owned();
            let row_opt: Option<(i64, Vec<u8>, Vec<u8>)> =
                tokio::task::spawn_blocking(move || -> Result<_, StateError> {
                    let conn = conn_arc.lock();
                    let mut stmt = conn
                        .prepare(
                            "SELECT key_version, nonce, ciphertext FROM vault_secrets WHERE secret_key = ?1;",
                        )
                        .map_err(|err| {
                            StateError::DbError(format!("prepare load_secret failed: {err}"))
                        })?;
                    let mut rows = stmt.query(rusqlite::params![&key_owned]).map_err(|err| {
                        StateError::DbError(format!("query load_secret failed: {err}"))
                    })?;
                    match rows.next().map_err(|err| {
                        StateError::DbError(format!("read load_secret row failed: {err}"))
                    })? {
                        Some(r) => Ok(Some((
                            r.get(0).map_err(|e| StateError::DbError(e.to_string()))?,
                            r.get(1).map_err(|e| StateError::DbError(e.to_string()))?,
                            r.get(2).map_err(|e| StateError::DbError(e.to_string()))?,
                        ))),
                        None => Ok(None),
                    }
                })
                .await
                .map_err(|err| StateError::DbError(format!("load_secret task panicked: {err}")))??;

            let Some((version, nonce, ciphertext)) = row_opt else {
                return Ok(None);
            };
            if version != 1 {
                return Err(StateError::VaultCryptoError);
            }
            let plaintext = decrypt_secret(&master_key, key, &nonce, &ciphertext)?;
            Ok(Some(plaintext))
        })
    }

    fn delete_secret<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), StateError>> {
        Box::pin(async move {
            validate_secret_key(key)?;
            if self.vault_key.read().is_none() {
                return Err(StateError::VaultLocked);
            }
            let _flush_guard = self.flush_lock.lock().await;
            let key_owned = key.to_owned();
            self.execute_retryable_tx(SyncDurability::Full, move |tx| {
                tx.execute(
                    "DELETE FROM vault_secrets WHERE secret_key = ?1;",
                    rusqlite::params![&key_owned],
                )?;
                Ok(())
            })
            .await?;
            Ok(())
        })
    }

    fn list_secret_keys(&self) -> BoxFuture<'_, Result<Vec<String>, StateError>> {
        Box::pin(async move {
            let conn_arc = Arc::clone(&self.conn);
            tokio::task::spawn_blocking(move || -> Result<Vec<String>, StateError> {
                let conn = conn_arc.lock();
                let mut stmt = conn
                    .prepare("SELECT secret_key FROM vault_secrets ORDER BY secret_key;")
                    .map_err(|err| {
                        StateError::DbError(format!("prepare list_secret_keys failed: {err}"))
                    })?;
                let rows = stmt
                    .query_map([], |row| row.get::<_, String>(0))
                    .map_err(|err| {
                        StateError::DbError(format!("query list_secret_keys failed: {err}"))
                    })?;
                let mut out = Vec::new();
                for row in rows {
                    out.push(row.map_err(|err| {
                        StateError::DbError(format!("read list_secret_keys row failed: {err}"))
                    })?);
                }
                Ok(out)
            })
            .await
            .map_err(|err| StateError::DbError(format!("list_secret_keys task panicked: {err}")))?
        })
    }

    fn save_meta<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StateError>> {
        Box::pin(async move {
            validate_secret_key(key)?;
            let _flush_guard = self.flush_lock.lock().await;
            let now_i64 = i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX);
            let key_owned = key.to_owned();
            let val_owned = value.to_vec();
            self.execute_retryable_tx(SyncDurability::Full, move |tx| {
                tx.execute(
                    "INSERT INTO app_meta (meta_key, value, updated_at_ms)\n\
                     VALUES (?1, ?2, ?3)\n\
                     ON CONFLICT(meta_key) DO UPDATE SET\n\
                       value = excluded.value,\n\
                       updated_at_ms = excluded.updated_at_ms;",
                    rusqlite::params![&key_owned, &val_owned, now_i64],
                )?;
                Ok(())
            })
            .await?;
            Ok(())
        })
    }

    fn load_meta<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, StateError>> {
        Box::pin(async move {
            validate_secret_key(key)?;
            let conn_arc = Arc::clone(&self.conn);
            let key_owned = key.to_owned();
            tokio::task::spawn_blocking(move || {
                let conn = conn_arc.lock();
                let mut stmt = conn
                    .prepare("SELECT value FROM app_meta WHERE meta_key = ?1;")
                    .map_err(|err| {
                        StateError::DbError(format!("prepare load_meta failed: {err}"))
                    })?;
                let mut rows = stmt
                    .query(rusqlite::params![&key_owned])
                    .map_err(|err| StateError::DbError(format!("query load_meta failed: {err}")))?;
                match rows.next().map_err(|err| {
                    StateError::DbError(format!("read load_meta row failed: {err}"))
                })? {
                    Some(row) => {
                        let bytes: Vec<u8> =
                            row.get(0).map_err(|e| StateError::DbError(e.to_string()))?;
                        Ok(Some(bytes))
                    }
                    None => Ok(None),
                }
            })
            .await
            .map_err(|err| StateError::DbError(format!("load_meta task panicked: {err}")))?
        })
    }

    fn delete_meta<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), StateError>> {
        Box::pin(async move {
            validate_secret_key(key)?;
            let _flush_guard = self.flush_lock.lock().await;
            let key_owned = key.to_owned();
            self.execute_retryable_tx(SyncDurability::Normal, move |tx| {
                tx.execute(
                    "DELETE FROM app_meta WHERE meta_key = ?1;",
                    rusqlite::params![&key_owned],
                )?;
                Ok(())
            })
            .await?;
            Ok(())
        })
    }
}

fn apply_pending_ops_in_tx(
    tx: &rusqlite::Transaction<'_>,
    ops: &BTreeMap<TorrentId, PendingOp>,
    now_ms: u64,
) -> rusqlite::Result<()> {
    let now_i64 = i64::try_from(now_ms).unwrap_or(i64::MAX);

    for (&id, op) in ops {
        let raw_id = torrent_id_to_sql(id);
        match op {
            PendingOp::Remove => {
                tx.execute(
                    "DELETE FROM torrents WHERE torrent_id = ?1;",
                    rusqlite::params![raw_id],
                )?;
            }
            PendingOp::Upsert(rec) => {
                let (hash_kind, v1_blob, v2_blob) = encode_info_hashes(&rec.info_hashes);
                let piece_count_i64 = i64::from(rec.piece_count);
                let merkle_state_i64 = i64::from(rec.merkle_state.as_u8());
                let checkpoint_i64 = rec.verified_checkpoint_piece.map(i64::from);
                let paused_i64 = i64::from(rec.paused);
                let private_i64 = i64::from(rec.is_private);
                let uploaded_i64 = i64::try_from(rec.uploaded_delta).unwrap_or(i64::MAX);
                let downloaded_i64 = i64::try_from(rec.downloaded_delta).unwrap_or(i64::MAX);
                let left_i64 = i64::try_from(rec.left).unwrap_or(i64::MAX);

                tx.execute(
                    "INSERT INTO torrents (\n\
                        torrent_id, hash_kind, info_hash_v1, info_hash_v2, save_path,\n\
                        piece_count, have_bitfield, merkle_state, merkle_blob,\n\
                        verified_checkpoint_piece, paused, is_private, category,\n\
                        uploaded_delta, downloaded_delta, left_bytes, updated_at_ms\n\
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)\n\
                     ON CONFLICT(torrent_id) DO UPDATE SET\n\
                        hash_kind = excluded.hash_kind,\n\
                        info_hash_v1 = excluded.info_hash_v1,\n\
                        info_hash_v2 = excluded.info_hash_v2,\n\
                        save_path = excluded.save_path,\n\
                        piece_count = excluded.piece_count,\n\
                        have_bitfield = excluded.have_bitfield,\n\
                        merkle_state = excluded.merkle_state,\n\
                        merkle_blob = excluded.merkle_blob,\n\
                        verified_checkpoint_piece = excluded.verified_checkpoint_piece,\n\
                        paused = excluded.paused,\n\
                        is_private = excluded.is_private,\n\
                        category = excluded.category,\n\
                        uploaded_delta = excluded.uploaded_delta,\n\
                        downloaded_delta = excluded.downloaded_delta,\n\
                        left_bytes = excluded.left_bytes,\n\
                        updated_at_ms = excluded.updated_at_ms;",
                    rusqlite::params![
                        raw_id,
                        hash_kind,
                        v1_blob,
                        v2_blob,
                        &rec.save_path,
                        piece_count_i64,
                        &rec.have_bitfield,
                        merkle_state_i64,
                        &rec.merkle_blob,
                        checkpoint_i64,
                        paused_i64,
                        private_i64,
                        &rec.category,
                        uploaded_i64,
                        downloaded_i64,
                        left_i64,
                        now_i64,
                    ],
                )?;

                tx.execute(
                    "DELETE FROM torrent_tags WHERE torrent_id = ?1;",
                    rusqlite::params![raw_id],
                )?;
                for (ord, tag) in rec.tags.iter().enumerate() {
                    let ord_i64 = i64::try_from(ord).unwrap_or(i64::MAX);
                    tx.execute(
                        "INSERT INTO torrent_tags (torrent_id, ord, tag) VALUES (?1, ?2, ?3);",
                        rusqlite::params![raw_id, ord_i64, tag],
                    )?;
                }

                tx.execute(
                    "DELETE FROM torrent_file_remaps WHERE torrent_id = ?1;",
                    rusqlite::params![raw_id],
                )?;
                for (&file_idx, rel_path) in &rec.file_remaps {
                    tx.execute(
                        "INSERT INTO torrent_file_remaps (torrent_id, file_index, rel_path) VALUES (?1, ?2, ?3);",
                        rusqlite::params![raw_id, i64::from(file_idx), rel_path],
                    )?;
                }
            }
        }
    }
    Ok(())
}

struct RawTorrentRow {
    raw_id: i64,
    hash_kind: i64,
    info_hash_v1: Option<Vec<u8>>,
    info_hash_v2: Option<Vec<u8>>,
    save_path: String,
    piece_count: i64,
    have_bitfield: Vec<u8>,
    merkle_state: i64,
    merkle_blob: Vec<u8>,
    verified_checkpoint_piece: Option<i64>,
    paused: i64,
    is_private: i64,
    category: Option<String>,
    uploaded_delta: i64,
    downloaded_delta: i64,
    left_bytes: i64,
}

fn read_raw_torrent_rows(conn: &Connection) -> Result<Vec<RawTorrentRow>, StateError> {
    let mut stmt = conn
        .prepare(
            "SELECT torrent_id, hash_kind, info_hash_v1, info_hash_v2, save_path,\n\
                    piece_count, have_bitfield, merkle_state, merkle_blob,\n\
                    verified_checkpoint_piece, paused, is_private, category,\n\
                    uploaded_delta, downloaded_delta, left_bytes\n\
             FROM torrents\n\
             ORDER BY torrent_id ASC;",
        )
        .map_err(|err| StateError::DbError(format!("prepare load_all_torrents failed: {err}")))?;

    let iter = stmt
        .query_map([], |row| {
            Ok(RawTorrentRow {
                raw_id: row.get(0)?,
                hash_kind: row.get(1)?,
                info_hash_v1: row.get(2)?,
                info_hash_v2: row.get(3)?,
                save_path: row.get(4)?,
                piece_count: row.get(5)?,
                have_bitfield: row.get(6)?,
                merkle_state: row.get(7)?,
                merkle_blob: row.get(8)?,
                verified_checkpoint_piece: row.get(9)?,
                paused: row.get(10)?,
                is_private: row.get(11)?,
                category: row.get(12)?,
                uploaded_delta: row.get(13)?,
                downloaded_delta: row.get(14)?,
                left_bytes: row.get(15)?,
            })
        })
        .map_err(|err| StateError::DbError(format!("query torrents failed: {err}")))?;

    let mut out = Vec::new();
    for item in iter {
        out.push(item.map_err(|err| StateError::DbError(format!("decode row failed: {err}")))?);
    }
    Ok(out)
}

type BulkTorrentRow = (
    RawTorrentRow,
    Vec<String>,
    Result<BTreeMap<u32, String>, StateError>,
);

/// Executes 3 bulk `SELECT` queries (`torrents`, `torrent_tags`, `torrent_file_remaps`)
/// instead of `1 + 2N` N+1 queries per torrent.
fn read_all_torrent_records_bulk(conn: &Connection) -> Result<Vec<BulkTorrentRow>, StateError> {
    let raw_rows = read_raw_torrent_rows(conn)?;
    if raw_rows.is_empty() {
        return Ok(Vec::new());
    }

    let mut tags_map: HashMap<i64, Vec<String>> = HashMap::with_capacity(raw_rows.len());
    {
        let mut stmt = conn
            .prepare("SELECT torrent_id, tag FROM torrent_tags ORDER BY torrent_id ASC, ord ASC;")
            .map_err(|err| StateError::DbError(format!("prepare bulk load tags failed: {err}")))?;
        let iter = stmt
            .query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|err| StateError::DbError(format!("query bulk tags failed: {err}")))?;
        for item in iter {
            let (tid, tag) =
                item.map_err(|err| StateError::DbError(format!("decode bulk tag failed: {err}")))?;
            tags_map.entry(tid).or_default().push(tag);
        }
    }

    let mut remaps_map: HashMap<i64, Result<BTreeMap<u32, String>, StateError>> =
        HashMap::with_capacity(raw_rows.len());
    {
        let mut stmt = conn
            .prepare(
                "SELECT torrent_id, file_index, rel_path FROM torrent_file_remaps ORDER BY torrent_id ASC, file_index ASC;",
            )
            .map_err(|err| StateError::DbError(format!("prepare bulk load remaps failed: {err}")))?;
        let iter = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(|err| StateError::DbError(format!("query bulk remaps failed: {err}")))?;
        for item in iter {
            let (tid, idx_i64, rel) = item
                .map_err(|err| StateError::DbError(format!("decode bulk remap failed: {err}")))?;
            let entry = remaps_map.entry(tid).or_insert_with(|| Ok(BTreeMap::new()));
            if let Ok(map) = entry {
                match u32::try_from(idx_i64) {
                    Ok(idx) => {
                        map.insert(idx, rel);
                    }
                    Err(_) => {
                        *entry = Err(StateError::CorruptResume(format!(
                            "invalid negative/overflow file_index: {idx_i64}"
                        )));
                    }
                }
            }
        }
    }

    let mut out = Vec::with_capacity(raw_rows.len());
    for raw in raw_rows {
        let tags = tags_map.remove(&raw.raw_id).unwrap_or_default();
        let remaps_res = remaps_map
            .remove(&raw.raw_id)
            .unwrap_or_else(|| Ok(BTreeMap::new()));
        out.push((raw, tags, remaps_res));
    }
    Ok(out)
}

#[cfg(test)]
fn read_tags_for_torrent(conn: &Connection, raw_id: i64) -> Result<Vec<String>, StateError> {
    let mut stmt = conn
        .prepare("SELECT tag FROM torrent_tags WHERE torrent_id = ?1 ORDER BY ord ASC;")
        .map_err(|err| StateError::DbError(format!("prepare load tags failed: {err}")))?;
    let iter = stmt
        .query_map(rusqlite::params![raw_id], |row| row.get(0))
        .map_err(|err| StateError::DbError(format!("query tags failed: {err}")))?;
    let mut tags = Vec::new();
    for item in iter {
        tags.push(item.map_err(|err| StateError::DbError(format!("decode tag failed: {err}")))?);
    }
    Ok(tags)
}

#[cfg(test)]
fn read_remaps_for_torrent(
    conn: &Connection,
    raw_id: i64,
) -> Result<BTreeMap<u32, String>, StateError> {
    let mut stmt = conn
        .prepare(
            "SELECT file_index, rel_path FROM torrent_file_remaps WHERE torrent_id = ?1 ORDER BY file_index ASC;",
        )
        .map_err(|err| StateError::DbError(format!("prepare load remaps failed: {err}")))?;
    let iter = stmt
        .query_map(rusqlite::params![raw_id], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(|err| StateError::DbError(format!("query remaps failed: {err}")))?;
    let mut remaps = BTreeMap::new();
    for item in iter {
        let (idx_i64, rel) =
            item.map_err(|err| StateError::DbError(format!("decode remap failed: {err}")))?;
        let idx = u32::try_from(idx_i64).map_err(|_| {
            StateError::CorruptResume(format!("invalid negative/overflow file_index: {idx_i64}"))
        })?;
        remaps.insert(idx, rel);
    }
    Ok(remaps)
}

fn build_and_validate_record(
    raw: &RawTorrentRow,
    tags: Vec<String>,
    file_remaps: BTreeMap<u32, String>,
) -> Result<TorrentResumeRecord, StateError> {
    let id = torrent_id_from_sql(raw.raw_id);
    let info_hashes = decode_info_hashes(
        raw.hash_kind,
        raw.info_hash_v1.as_deref(),
        raw.info_hash_v2.as_deref(),
    )?;
    let piece_count = u32::try_from(raw.piece_count).map_err(|_| {
        StateError::CorruptResume(format!("invalid piece_count: {}", raw.piece_count))
    })?;
    let merkle_u8 = u8::try_from(raw.merkle_state).map_err(|_| {
        StateError::CorruptResume(format!("invalid merkle_state: {}", raw.merkle_state))
    })?;
    let merkle_state = SparseMerkleState::from_u8(merkle_u8)?;
    let verified_checkpoint_piece = match raw.verified_checkpoint_piece {
        Some(v) => Some(u32::try_from(v).map_err(|_| {
            StateError::CorruptResume(format!("invalid verified_checkpoint_piece: {v}"))
        })?),
        None => None,
    };
    let paused = match raw.paused {
        0 => false,
        1 => true,
        other => {
            return Err(StateError::CorruptResume(format!(
                "invalid paused boolean integer: {other}"
            )));
        }
    };
    let is_private = match raw.is_private {
        0 => false,
        1 => true,
        other => {
            return Err(StateError::CorruptResume(format!(
                "invalid is_private boolean integer: {other}"
            )));
        }
    };
    let uploaded_delta = u64::try_from(raw.uploaded_delta).map_err(|_| {
        StateError::CorruptResume(format!("negative uploaded_delta: {}", raw.uploaded_delta))
    })?;
    let downloaded_delta = u64::try_from(raw.downloaded_delta).map_err(|_| {
        StateError::CorruptResume(format!(
            "negative downloaded_delta: {}",
            raw.downloaded_delta
        ))
    })?;
    let left = u64::try_from(raw.left_bytes).map_err(|_| {
        StateError::CorruptResume(format!("negative left_bytes: {}", raw.left_bytes))
    })?;

    let candidate = TorrentResumeRecord {
        id,
        info_hashes,
        save_path: raw.save_path.clone(),
        piece_count,
        have_bitfield: raw.have_bitfield.clone(),
        merkle_state,
        merkle_blob: raw.merkle_blob.clone(),
        verified_checkpoint_piece,
        paused,
        is_private,
        category: raw.category.clone(),
        tags,
        uploaded_delta,
        downloaded_delta,
        left,
        file_remaps,
    };

    validate_and_normalize_record(&candidate)
}

fn is_retryable_sqlite_error(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(ffi_err, _)
            if matches!(
                ffi_err.code,
                ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked
            )
    )
}

fn companion_path(base: &Path, suffix: &str) -> PathBuf {
    let mut os = OsString::from(base.as_os_str());
    os.push(suffix);
    PathBuf::from(os)
}

fn restrict_db_files(db_path: &Path) -> Result<(), StateError> {
    if db_path.exists() {
        restrict_existing_file_0600(db_path)?;
    }
    let wal_path = companion_path(db_path, "-wal");
    if wal_path.exists() {
        restrict_existing_file_0600(&wal_path)?;
    }
    let shm_path = companion_path(db_path, "-shm");
    if shm_path.exists() {
        restrict_existing_file_0600(&shm_path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::verify_private_path_permissions;
    use bt_metainfo::{InfoHashSet, InfoHashV1};

    fn make_rec(id: u64, save_dir: &Path) -> TorrentResumeRecord {
        let mut h = [0_u8; 20];
        if let Some(head) = h.get_mut(..8) {
            head.copy_from_slice(&id.to_be_bytes());
        }
        TorrentResumeRecord {
            id: TorrentId(id),
            info_hashes: InfoHashSet::V1(InfoHashV1(h)),
            save_path: save_dir.display().to_string(),
            piece_count: 8,
            have_bitfield: vec![0xFF_u8],
            merkle_state: SparseMerkleState::Empty,
            merkle_blob: Vec::new(),
            verified_checkpoint_piece: None,
            paused: false,
            is_private: false,
            category: Some("linux".to_owned()),
            tags: vec!["iso".to_owned(), "seed".to_owned()],
            uploaded_delta: 0,
            downloaded_delta: 0,
            left: 0,
            file_remaps: BTreeMap::from([(0, "distro.iso".to_owned())]),
        }
    }

    #[tokio::test]
    async fn bulk_load_10k_torrents_beats_n_plus_1_and_secures_acls() {
        let dir = std::env::temp_dir().join(format!(
            "bt-state-perf03-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let db_path = dir.join("state.db");
        let save_dir = dir.join("downloads");
        let _ = std::fs::create_dir_all(&save_dir);

        let store = SqliteStateStore::open(StateStoreConfig::new(&db_path))
            .unwrap_or_else(|e| panic!("open store: {e}"));

        // Verify owner-only ACLs on state dir and DB files.
        assert!(verify_private_path_permissions(&dir).is_ok());
        assert!(verify_private_path_permissions(&db_path).is_ok());

        for id in 1..=10_000_u64 {
            assert!(store.queue_save(&make_rec(id, &save_dir)).is_ok());
        }
        let flushed = store
            .flush_pending()
            .await
            .unwrap_or_else(|e| panic!("flush 10k: {e}"));
        assert_eq!(flushed, 10_000);

        // Measure legacy N+1 (`1 + 2*10_000 = 20,001` queries) vs new 3-query bulk `load_all_torrents`.
        let n1_start = std::time::Instant::now();
        {
            let conn = store.conn.lock();
            let raw_rows = read_raw_torrent_rows(&conn).unwrap_or_else(|e| panic!("raw: {e}"));
            let mut n1_out = Vec::with_capacity(raw_rows.len());
            for raw in raw_rows {
                let tags = read_tags_for_torrent(&conn, raw.raw_id)
                    .unwrap_or_else(|e| panic!("tags: {e}"));
                let remaps = read_remaps_for_torrent(&conn, raw.raw_id)
                    .unwrap_or_else(|e| panic!("remaps: {e}"));
                n1_out.push(
                    build_and_validate_record(&raw, tags, remaps)
                        .unwrap_or_else(|e| panic!("validate: {e}")),
                );
            }
            assert_eq!(n1_out.len(), 10_000);
        }
        let n_plus_1_ms = n1_start.elapsed().as_secs_f64().mul_add(1_000.0, 0.0);

        let bulk_start = std::time::Instant::now();
        let loaded = store
            .load_all_torrents()
            .await
            .unwrap_or_else(|e| panic!("bulk load: {e}"));
        let bulk_ms = bulk_start.elapsed().as_secs_f64().mul_add(1_000.0, 0.0);
        assert_eq!(loaded.len(), 10_000);
        assert_eq!(loaded.first().map(|r| r.tags.len()), Some(2));
        assert_eq!(loaded.first().map(|r| r.file_remaps.len()), Some(1));

        eprintln!(
            "[PERF-03 bt-state 10k load_all_torrents] n_plus_1_ms={n_plus_1_ms:.2} bulk_3_query_ms={bulk_ms:.2}"
        );
        assert!(bulk_ms < n_plus_1_ms);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn remove_torrent_serialized_against_queue_save_prevents_resurrection() {
        let dir = std::env::temp_dir().join(format!(
            "bt-state-remove-race-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let db_path = dir.join("state.db");
        let save_dir = dir.join("downloads");
        let _ = std::fs::create_dir_all(&save_dir);

        let store = Arc::new(
            SqliteStateStore::open(StateStoreConfig::new(&db_path))
                .unwrap_or_else(|e| panic!("open store: {e}")),
        );
        let rec = make_rec(55, &save_dir);
        assert!(store.add_torrent(&rec).await.is_ok());

        // Queue an update, then remove immediately: no queued save may resurrect torrent 55.
        assert!(store.queue_save(&rec).is_ok());
        assert!(store.remove_torrent(TorrentId(55)).await.is_ok());
        assert_eq!(store.flush_pending().await, Ok(0));
        let remaining = store
            .load_all_torrents()
            .await
            .unwrap_or_else(|e| panic!("load_all: {e}"));
        assert!(remaining.is_empty());

        // Verify atomic vault keyfile creation + owner-only ACL.
        let key_path = dir.join("vault.key");
        let key1 =
            VaultKey::load_or_create_keyfile(&key_path).unwrap_or_else(|e| panic!("key1: {e}"));
        let key2 =
            VaultKey::load_or_create_keyfile(&key_path).unwrap_or_else(|e| panic!("key2: {e}"));
        assert_eq!(key1, key2);
        assert!(verify_private_path_permissions(&key_path).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn sqlite_open_allows_symlinked_ancestor_while_rejecting_symlinked_db_leaf() {
        let dir = std::env::temp_dir().join(format!(
            "bt-state-anc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let real_root = dir.join("real");
        let link_root = dir.join("link");
        let _ = std::fs::create_dir_all(&real_root);
        std::os::unix::fs::symlink(&real_root, &link_root)
            .unwrap_or_else(|e| panic!("symlink ancestor: {e}"));

        // Ancestor symlink (like macOS `/var -> /private/var`) must open cleanly.
        let nested_state = link_root.join("state");
        let db_via_ancestor_link = nested_state.join("state.db");
        let store = SqliteStateStore::open(StateStoreConfig::new(&db_via_ancestor_link))
            .unwrap_or_else(|e| panic!("open via ancestor symlink failed: {e}"));
        drop(store);

        // Symlinked DB leaf itself must still be rejected.
        let leaf_target = real_root.join("real.db");
        let _ = std::fs::write(&leaf_target, b"");
        let leaf_symlink = real_root.join("leaf_symlink.db");
        std::os::unix::fs::symlink(&leaf_target, &leaf_symlink)
            .unwrap_or_else(|e| panic!("symlink leaf: {e}"));
        let res = SqliteStateStore::open(StateStoreConfig::new(&leaf_symlink));
        assert!(res.is_err(), "symlinked DB leaf must still fail closed");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn pending_op_remove_tombstone_not_overwritten_by_save_or_queue() {
        let dir = std::env::temp_dir().join(format!(
            "bt-state-tombstone-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let db_path = dir.join("state.db");
        let save_dir = dir.join("downloads");
        let _ = std::fs::create_dir_all(&save_dir);

        let store = SqliteStateStore::open(StateStoreConfig::new(&db_path))
            .unwrap_or_else(|e| panic!("open store: {e}"));
        let rec77 = make_rec(77, &save_dir);
        let rec78 = make_rec(78, &save_dir);
        assert!(store.add_torrent(&rec77).await.is_ok());

        // Plant a PendingOp::Remove tombstone in pending.ops for torrent 77.
        {
            let mut pending = store.pending.lock();
            pending.ops.insert(TorrentId(77), PendingOp::Remove);
        }

        // queue_save, save_torrent, save_torrents_batch, and restore_pending_ops must all
        // preserve the PendingOp::Remove tombstone and never resurrect torrent 77.
        assert!(store.queue_save(&rec77).is_ok());
        assert!(matches!(
            store.pending.lock().ops.get(&TorrentId(77)),
            Some(PendingOp::Remove)
        ));

        assert!(store.save_torrent(&rec77).await.is_ok());
        assert!(matches!(
            store.pending.lock().ops.get(&TorrentId(77)),
            Some(PendingOp::Remove)
        ));

        assert!(
            store
                .save_torrents_batch(&[rec77.clone(), rec78.clone()])
                .await
                .is_ok()
        );

        let mut stale = BTreeMap::new();
        stale.insert(TorrentId(77), PendingOp::Upsert(Box::new(rec77)));
        store
            .pending
            .lock()
            .ops
            .insert(TorrentId(77), PendingOp::Remove);
        store.restore_pending_ops(stale, None);
        assert!(matches!(
            store.pending.lock().ops.get(&TorrentId(77)),
            Some(PendingOp::Remove)
        ));

        assert!(store.flush_pending().await.is_ok());
        let loaded = store
            .load_all_torrents()
            .await
            .unwrap_or_else(|e| panic!("load_all: {e}"));
        assert!(
            loaded.iter().all(|r| r.id != TorrentId(77)),
            "deleted torrent 77 must never be resurrected"
        );
        assert!(
            loaded.iter().any(|r| r.id == TorrentId(78)),
            "sibling torrent 78 in batch must still persist"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cancelled_save_torrent_preserves_pending_ops_via_guard() {
        let dir = std::env::temp_dir().join(format!(
            "bt-state-save-cancel-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let db_path = dir.join("state.db");
        let save_dir = dir.join("downloads");
        let _ = std::fs::create_dir_all(&save_dir);

        let store = SqliteStateStore::open(StateStoreConfig::new(&db_path))
            .unwrap_or_else(|e| panic!("open store: {e}"));
        let rec88 = make_rec(88, &save_dir);
        let rec89 = make_rec(89, &save_dir);
        assert!(store.add_torrent(&rec88).await.is_ok());

        let mut rec88_updated = rec88.clone();
        rec88_updated.downloaded_delta = 123_456;
        assert!(store.queue_save(&rec88_updated).is_ok());

        // Start save_torrent(89) and cancel it mid-flight before completion.
        {
            let mut fut = store.save_torrent(&rec89);
            let _ = tokio::time::timeout(std::time::Duration::from_nanos(1), &mut fut).await;
        }

        assert!(store.flush_pending().await.is_ok());
        let loaded = store
            .load_all_torrents()
            .await
            .unwrap_or_else(|e| panic!("load_all: {e}"));
        assert!(
            loaded
                .iter()
                .any(|r| r.id == TorrentId(88) && r.downloaded_delta == 123_456),
            "buffered update to sibling torrent 88 must survive cancelled save_torrent"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
