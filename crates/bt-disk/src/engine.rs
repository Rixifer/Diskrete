//! Async positional disk engine (`BtDiskEngine`) with dedicated I/O and low-priority
//! hash worker pools, per-torrent fences, and bounded concurrent `move_storage`.

use std::collections::{HashMap, VecDeque};
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use parking_lot::{Condvar, Mutex, RwLock};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use tokio::sync::{RwLock as AsyncRwLock, Semaphore, oneshot};

use bt_metainfo::TorrentId;
use bt_sim::{BoxFuture, Clock, SystemClock};

use crate::backend::{IoBackendKind, OsStorageBackend, StorageBackend};
use crate::cache::{FlushPieceTask, PieceCacheSpec, PieceKey, WriteHashCache};
use crate::layout::{
    AllocationMode, OsCacheMode, TorrentHashMode, TorrentStorageLayout,
    compute_v2_piece_merkle_root,
};
use crate::parts::PartStore;
use crate::slab::{PooledBlock, ReserveOutcome, SlabPool, SlabStats};
use crate::{BLOCK_SIZE, BlockRef, DiskEngine, DiskError, DiskStats, MAX_IOV, VerifyResult};

/// Default write/hash cache budget (64 MiB).
pub const DEFAULT_CACHE_SIZE_BYTES: usize = 64 * 1024 * 1024;
/// Default maximum pooled idle freelist retention (16 MiB).
pub const DEFAULT_MAX_FREELIST_BYTES: usize = 16 * 1024 * 1024;
/// Default bounded LRU open-FD pool size.
pub const DEFAULT_MAX_OPEN_FDS: usize = 256;
/// Default concurrent `move_storage` queue capacity.
pub const DEFAULT_MOVE_CONCURRENCY: usize = 2;
/// Default verification checkpoint byte interval (256 MiB).
pub const DEFAULT_VERIFY_CHECKPOINT_BYTES: u64 = 256 * 1024 * 1024;
/// Default verification checkpoint time interval (5 seconds).
pub const DEFAULT_VERIFY_CHECKPOINT_INTERVAL_MS: u64 = 5_000;

/// Configuration for `BtDiskEngine`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskConfig {
    pub cache_size_bytes: usize,
    pub max_freelist_bytes: usize,
    pub io_threads: usize,
    pub hash_threads: usize,
    pub max_open_fds: usize,
    pub move_concurrency: usize,
    pub allocation_mode: AllocationMode,
    pub os_cache_mode: OsCacheMode,
    pub verify_checkpoint_bytes: u64,
    pub verify_checkpoint_interval_ms: u64,
    pub reject_on_cache_full: bool,
    pub probe_io_uring: bool,
}

impl Default for DiskConfig {
    fn default() -> Self {
        Self {
            cache_size_bytes: DEFAULT_CACHE_SIZE_BYTES,
            max_freelist_bytes: DEFAULT_MAX_FREELIST_BYTES,
            io_threads: 4,
            hash_threads: 2,
            max_open_fds: DEFAULT_MAX_OPEN_FDS,
            move_concurrency: DEFAULT_MOVE_CONCURRENCY,
            allocation_mode: AllocationMode::Sparse,
            os_cache_mode: OsCacheMode::Auto,
            verify_checkpoint_bytes: DEFAULT_VERIFY_CHECKPOINT_BYTES,
            verify_checkpoint_interval_ms: DEFAULT_VERIFY_CHECKPOINT_INTERVAL_MS,
            reject_on_cache_full: false,
            probe_io_uring: true,
        }
    }
}

/// Progress checkpoint emitted during multi-piece verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyCheckpoint {
    pub torrent: TorrentId,
    pub last_verified_piece: u32,
    pub pieces_verified: u32,
    pub bytes_verified: u64,
    pub passed_pieces: Vec<u32>,
}

/// Extended telemetry snapshot extending `DiskStats`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskDetailedStats {
    pub base: DiskStats,
    pub slab: SlabStats,
    pub io_backend: IoBackendKind,
    pub backpressure_active: bool,
    pub buffered_blocks: u64,
    pub high_watermark_blocks: u64,
    pub low_watermark_blocks: u64,
    pub hard_limit_blocks: u64,
    pub active_moves: usize,
    pub hash_jobs_completed: u64,
}

type V2BlockHashMap = HashMap<u32, (u64, Vec<(u64, Option<[u8; 32]>)>)>;

#[derive(Debug, Default)]
struct PrecomputedHashes {
    piece_epochs: HashMap<u32, u64>,
    v1_pieces: HashMap<u32, (u64, [u8; 20])>,
    v2_blocks: V2BlockHashMap,
}

impl PrecomputedHashes {
    fn epoch_for(&self, piece: u32) -> u64 {
        self.piece_epochs.get(&piece).copied().unwrap_or(0)
    }

    fn invalidate_block(
        &mut self,
        piece: u32,
        block_idx: usize,
        combined_epoch: u64,
        blocks_in_piece: usize,
        needs_v2: bool,
    ) -> u64 {
        self.v1_pieces.remove(&piece);
        if !needs_v2 {
            self.v2_blocks.remove(&piece);
            return 0;
        }
        let entry = self
            .v2_blocks
            .entry(piece)
            .or_insert_with(|| (combined_epoch, vec![(0_u64, None); blocks_in_piece]));
        if entry.0 != combined_epoch || entry.1.len() < blocks_in_piece {
            *entry = (combined_epoch, vec![(0_u64, None); blocks_in_piece]);
        }
        if let Some(slot) = entry.1.get_mut(block_idx) {
            slot.0 = slot.0.saturating_add(1);
            slot.1 = None;
            slot.0
        } else {
            0
        }
    }

    fn bump_piece_epoch(&mut self, piece: u32) {
        let next = self.epoch_for(piece).saturating_add(1);
        self.piece_epochs.insert(piece, next);
        self.v1_pieces.remove(&piece);
        self.v2_blocks.remove(&piece);
    }

    fn reset_all(&mut self) {
        for val in self.piece_epochs.values_mut() {
            *val = val.saturating_add(1);
        }
        self.v1_pieces.clear();
        self.v2_blocks.clear();
    }
}

#[derive(Debug)]
struct TorrentEntry {
    layout: RwLock<Arc<TorrentStorageLayout>>,
    part_store: PartStore,
    fence: AsyncRwLock<()>,
    precomputed: Mutex<PrecomputedHashes>,
    torrent_epoch: AtomicU64,
}

impl TorrentEntry {
    fn new(layout: TorrentStorageLayout) -> Self {
        let part_store = PartStore::new(layout.id, layout.piece_length);
        Self {
            layout: RwLock::new(Arc::new(layout)),
            part_store,
            fence: AsyncRwLock::new(()),
            precomputed: Mutex::new(PrecomputedHashes::default()),
            torrent_epoch: AtomicU64::new(1),
        }
    }

    fn combined_epoch(&self, piece_epoch: u64) -> u64 {
        let te = self.torrent_epoch.load(Ordering::Acquire);
        te.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ piece_epoch
    }
}

type IoTask = Box<dyn FnOnce(&mut Vec<u8>) + Send>;
type HashTask = Box<dyn FnOnce(&mut Vec<u8>) + Send>;

struct IoQueue {
    jobs: VecDeque<IoTask>,
    flush_requested: bool,
    flush_target: u64,
    shutdown: bool,
}

struct HashQueue {
    jobs: VecDeque<HashTask>,
    shutdown: bool,
}

struct WorkerState {
    config: DiskConfig,
    backend: Arc<dyn StorageBackend>,
    clock: Arc<dyn Clock>,
    write_slabs: SlabPool,
    read_slabs: SlabPool,
    cache: WriteHashCache,
    torrents: RwLock<HashMap<TorrentId, Arc<TorrentEntry>>>,
    move_semaphore: Semaphore,
    active_moves: std::sync::atomic::AtomicUsize,
    reads_completed: AtomicU64,
    writes_completed: AtomicU64,
    hash_jobs_completed: AtomicU64,
    shutdown: AtomicBool,
    io_queue: Mutex<IoQueue>,
    io_cv: Condvar,
    hash_queue: Mutex<HashQueue>,
    hash_cv: Condvar,
}

/// Asynchronous bounded-cache disk engine implementing `DiskEngine`.
#[derive(Clone)]
pub struct BtDiskEngine {
    inner: Arc<BtDiskEngineHandle>,
}

struct BtDiskEngineHandle {
    state: Arc<WorkerState>,
    io_threads: Mutex<Vec<std::thread::JoinHandle<()>>>,
    hash_threads: Mutex<Vec<std::thread::JoinHandle<()>>>,
}

impl Drop for BtDiskEngineHandle {
    fn drop(&mut self) {
        self.state.shutdown.store(true, Ordering::Release);
        self.state.cache.backpressure().wake_all();
        {
            let mut q = self.state.io_queue.lock();
            q.shutdown = true;
            self.state.io_cv.notify_all();
        }
        {
            let mut hq = self.state.hash_queue.lock();
            hq.shutdown = true;
            self.state.hash_cv.notify_all();
        }
        for handle in self.io_threads.lock().drain(..) {
            let _ = handle.join();
        }
        for handle in self.hash_threads.lock().drain(..) {
            let _ = handle.join();
        }
        self.state.backend.shutdown();
    }
}

impl std::fmt::Debug for BtDiskEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BtDiskEngine")
            .field("stats", &self.stats())
            .finish()
    }
}

impl BtDiskEngine {
    /// Creates a new `BtDiskEngine` backed by the native OS positional/vectored I/O backend.
    #[must_use]
    pub fn new(config: DiskConfig) -> Self {
        let backend: Arc<dyn StorageBackend> = Arc::new(OsStorageBackend::new(
            config.max_open_fds,
            config.os_cache_mode,
            config.probe_io_uring,
        ));
        Self::with_backend(config, backend, Arc::new(SystemClock::new()))
    }

    /// Creates a new `BtDiskEngine` using a custom `StorageBackend` (e.g. `SimStorageBackend`)
    /// and `Clock` (e.g. `SimClock`).
    #[must_use]
    pub fn with_backend(
        config: DiskConfig,
        backend: Arc<dyn StorageBackend>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let max_cache_blocks = (config.cache_size_bytes / BLOCK_SIZE).max(1);
        let max_freelist_blocks = (config.max_freelist_bytes / BLOCK_SIZE).min(max_cache_blocks);
        let write_slabs = SlabPool::new(max_cache_blocks, max_freelist_blocks);
        let read_slabs = SlabPool::new(MAX_IOV.saturating_mul(4), MAX_IOV);

        let state = Arc::new(WorkerState {
            cache: WriteHashCache::new(config.cache_size_bytes),
            config: config.clone(),
            backend,
            clock,
            write_slabs,
            read_slabs,
            torrents: RwLock::new(HashMap::new()),
            move_semaphore: Semaphore::new(config.move_concurrency.max(1)),
            active_moves: std::sync::atomic::AtomicUsize::new(0),
            reads_completed: AtomicU64::new(0),
            writes_completed: AtomicU64::new(0),
            hash_jobs_completed: AtomicU64::new(0),
            shutdown: AtomicBool::new(false),
            io_queue: Mutex::new(IoQueue {
                jobs: VecDeque::new(),
                flush_requested: false,
                flush_target: 0,
                shutdown: false,
            }),
            io_cv: Condvar::new(),
            hash_queue: Mutex::new(HashQueue {
                jobs: VecDeque::new(),
                shutdown: false,
            }),
            hash_cv: Condvar::new(),
        });

        let io_count = config.io_threads.max(1);
        let mut io_threads = Vec::with_capacity(io_count);
        for idx in 0..io_count {
            let st = Arc::clone(&state);
            if let Ok(h) = std::thread::Builder::new()
                .name(format!("bt-disk-io-{idx}"))
                .spawn(move || io_worker_loop(&st))
            {
                io_threads.push(h);
            }
        }

        let hash_count = config.hash_threads.max(1);
        let mut hash_threads = Vec::with_capacity(hash_count);
        for idx in 0..hash_count {
            let st = Arc::clone(&state);
            if let Ok(h) = std::thread::Builder::new()
                .name(format!("bt-disk-hash-{idx}"))
                .spawn(move || hash_worker_loop(&st))
            {
                hash_threads.push(h);
            }
        }

        Self {
            inner: Arc::new(BtDiskEngineHandle {
                state,
                io_threads: Mutex::new(io_threads),
                hash_threads: Mutex::new(hash_threads),
            }),
        }
    }

    /// Registers a torrent layout with `BtDiskEngine`.
    pub fn register_torrent(&self, layout: TorrentStorageLayout) -> Result<(), DiskError> {
        let id = layout.id;
        let entry = Arc::new(TorrentEntry::new(layout));
        self.inner.state.torrents.write().insert(id, entry);
        Ok(())
    }

    /// Populates verified BEP 52 v2 piece roots into an already-registered torrent layout.
    pub fn set_v2_piece_roots(
        &self,
        torrent: TorrentId,
        roots: &[(u32, [u8; 32])],
    ) -> Result<(), DiskError> {
        let entry = self
            .inner
            .state
            .torrents
            .read()
            .get(&torrent)
            .cloned()
            .ok_or(DiskError::TorrentNotRegistered(torrent))?;
        let mut layout_guard = entry.layout.write();
        let layout = Arc::make_mut(&mut *layout_guard);
        for &(piece, root) in roots {
            if let Ok(idx) = usize::try_from(piece)
                && let Some(exp) = layout.piece_expectations.get_mut(idx)
            {
                exp.v2_piece_root = Some(root);
            }
        }
        Ok(())
    }

    /// Unregisters a torrent, discarding any staged cache entries and closing pooled FDs.
    pub async fn unregister_torrent(&self, torrent: TorrentId) -> Result<(), DiskError> {
        let entry = self
            .inner
            .state
            .torrents
            .read()
            .get(&torrent)
            .cloned()
            .ok_or(DiskError::TorrentNotRegistered(torrent))?;
        let _fence = entry.fence.write().await;
        entry.torrent_epoch.fetch_add(1, Ordering::AcqRel);
        entry.precomputed.lock().reset_all();
        let _ = self.inner.state.cache.discard_torrent(torrent);
        self.inner.state.backend.close_torrent_fds(torrent);
        self.inner.state.torrents.write().remove(&torrent);
        Ok(())
    }

    /// Allocates a zero-initialized mutable `PooledBlock` from the bounded sharded write slab pool,
    /// awaiting backpressure if the cache budget is saturated.
    pub async fn allocate_mut_block(&self) -> Result<PooledBlock, DiskError> {
        let st = &self.inner.state;
        loop {
            if st.shutdown.load(Ordering::Acquire) {
                return Err(DiskError::CacheFull);
            }
            let bp_notified = st.cache.backpressure().notified();
            let slab_notified = st.write_slabs.freed_notified();
            tokio::pin!(bp_notified);
            tokio::pin!(slab_notified);
            bp_notified.as_mut().enable();
            slab_notified.as_mut().enable();

            if !st.cache.backpressure().has_back_pressure()
                && let Some(blk) = st.write_slabs.try_alloc_zeroed()
            {
                return Ok(blk);
            }
            if st.config.reject_on_cache_full {
                return Err(DiskError::CacheFull);
            }
            request_background_flush(st, st.cache.backpressure().low_watermark_blocks());
            tokio::select! {
                () = bp_notified => {}
                () = slab_notified => {}
            }
        }
    }

    /// Allocates a zero-initialized `Arc<PooledBlock>` from the bounded sharded write slab pool,
    /// awaiting backpressure if the cache budget is saturated.
    pub async fn allocate_write_block(&self) -> Result<Arc<PooledBlock>, DiskError> {
        self.allocate_mut_block().await.map(Arc::new)
    }

    /// Allocates a zero-initialized mutable `PooledBlock` from the write slab pool synchronously
    /// without waiting, returning `None` if backpressure is active or the slab pool is exhausted.
    #[must_use]
    pub fn try_allocate_mut_block(&self) -> Option<PooledBlock> {
        let st = &self.inner.state;
        if st.shutdown.load(Ordering::Acquire) || st.cache.backpressure().has_back_pressure() {
            return None;
        }
        st.write_slabs.try_alloc_zeroed()
    }

    /// Allocates a `PooledBlock` from the write slab pool synchronously without waiting.
    #[must_use]
    pub fn try_allocate_write_block(&self) -> Option<Arc<PooledBlock>> {
        self.try_allocate_mut_block().map(Arc::new)
    }

    /// Updates a file's priority (`0` = deselected / `.parts`, `>0` = wanted).
    pub async fn set_file_priority(
        &self,
        torrent: TorrentId,
        file_idx: usize,
        priority: u8,
    ) -> Result<(), DiskError> {
        let entry = self.get_torrent(torrent)?;
        let _fence = entry.fence.write().await;
        let mut layout_guard = entry.layout.write();
        Arc::make_mut(&mut *layout_guard).set_file_priority(file_idx, priority)
    }

    /// Atomically replaces every file priority in `torrent` (`priorities[i]` applies to file `i`).
    ///
    /// Taken under the torrent's exclusive I/O fence so no in-flight flush can observe a mix of
    /// old and new priorities; `priorities.len()` must equal the layout's file count.
    pub async fn set_file_priorities(
        &self,
        torrent: TorrentId,
        priorities: &[u8],
    ) -> Result<(), DiskError> {
        let entry = self.get_torrent(torrent)?;
        let _fence = entry.fence.write().await;
        let mut layout_guard = entry.layout.write();
        if layout_guard.files.len() != priorities.len() {
            return Err(DiskError::InvalidOffset);
        }
        let layout = Arc::make_mut(&mut *layout_guard);
        for (file_idx, &priority) in priorities.iter().enumerate() {
            layout.set_file_priority(file_idx, priority)?;
        }
        Ok(())
    }

    /// Creates any zero-length wanted files in `torrent` strictly within `save_path`.
    pub async fn ensure_empty_files(&self, torrent: TorrentId) -> Result<(), DiskError> {
        let entry = self.get_torrent(torrent)?;
        let _fence = entry.fence.write().await;
        let layout = Arc::clone(&*entry.layout.read());
        let backend = Arc::clone(&self.inner.state.backend);
        self.dispatch_io(move |_| backend.ensure_empty_files(&layout))
            .await
    }

    /// Creates a confined relative symlink inside `torrent`'s `save_path`.
    pub async fn create_symlink(
        &self,
        torrent: TorrentId,
        link_rel: &str,
        target: &str,
    ) -> Result<(), DiskError> {
        let entry = self.get_torrent(torrent)?;
        let _fence = entry.fence.write().await;
        let layout = Arc::clone(&*entry.layout.read());
        let backend = Arc::clone(&self.inner.state.backend);
        let link = link_rel.to_owned();
        let tgt = target.to_owned();
        self.dispatch_io(move |_| backend.create_symlink(&layout, &link, &tgt))
            .await
    }

    /// Clears a single piece from cache and resets its precomputed hashes.
    pub async fn clear_piece(&self, torrent: TorrentId, piece: u32) -> Result<(), DiskError> {
        let entry = self.get_torrent(torrent)?;
        let _fence = entry.fence.read().await;
        entry.precomputed.lock().bump_piece_epoch(piece);
        self.inner
            .state
            .cache
            .clear_piece(PieceKey { torrent, piece });
        Ok(())
    }

    /// Verifies a contiguous range of pieces on the low-priority `hash_threads` pool,
    /// invoking `on_checkpoint` every `checkpoint_bytes` (default 256 MiB) or
    /// `checkpoint_interval_ms` (default 5s via `Clock`).
    pub async fn verify_range_checkpointed(
        &self,
        torrent: TorrentId,
        pieces: Range<u32>,
        checkpoint_bytes: Option<u64>,
        checkpoint_interval_ms: Option<u64>,
        on_checkpoint: Arc<dyn Fn(VerifyCheckpoint) + Send + Sync>,
    ) -> Result<Vec<VerifyResult>, DiskError> {
        let entry = self.get_torrent(torrent)?;
        let _fence = entry.fence.read().await;
        let state = Arc::clone(&self.inner.state);
        let entry_cl = Arc::clone(&entry);
        let ckpt_bytes = checkpoint_bytes.unwrap_or(state.config.verify_checkpoint_bytes);
        let ckpt_ms = checkpoint_interval_ms.unwrap_or(state.config.verify_checkpoint_interval_ms);

        self.dispatch_hash(move |scratch| {
            let mut results = Vec::new();
            let mut pieces_verified = 0_u32;
            let mut bytes_verified = 0_u64;
            let mut bytes_since_ckpt = 0_u64;
            let mut last_ckpt_ms = state.clock.now_ms();
            let mut passed_since_ckpt = Vec::new();

            for piece in pieces {
                let res = verify_piece_sync(&state, &entry_cl, piece, scratch)?;
                let piece_bytes = {
                    let layout = entry_cl.layout.read();
                    u64::from(
                        layout
                            .piece_geometry(piece)
                            .map(|g| g.piece_len)
                            .unwrap_or(0),
                    )
                };
                pieces_verified = pieces_verified.saturating_add(1);
                bytes_verified = bytes_verified.saturating_add(piece_bytes);
                bytes_since_ckpt = bytes_since_ckpt.saturating_add(piece_bytes);

                if matches!(res, VerifyResult::V1Passed(_) | VerifyResult::V2Passed(_)) {
                    passed_since_ckpt.push(piece);
                }
                results.push(res);

                let now_ms = state.clock.now_ms();
                let time_elapsed = now_ms.saturating_sub(last_ckpt_ms);
                if (ckpt_bytes > 0 && bytes_since_ckpt >= ckpt_bytes)
                    || (ckpt_ms > 0 && time_elapsed >= ckpt_ms)
                {
                    on_checkpoint(VerifyCheckpoint {
                        torrent,
                        last_verified_piece: piece,
                        pieces_verified,
                        bytes_verified,
                        passed_pieces: std::mem::take(&mut passed_since_ckpt),
                    });
                    bytes_since_ckpt = 0;
                    last_ckpt_ms = now_ms;
                }
            }
            Ok(results)
        })
        .await
    }

    /// Triggers an explicit background cache flush down to `low_watermark` and waits for
    /// all currently buffered dirty blocks of `torrent` to flush to disk.
    pub async fn flush_torrent(&self, torrent: TorrentId) -> Result<(), DiskError> {
        let entry = self.get_torrent(torrent)?;
        let _fence = entry.fence.read().await;
        self.flush_torrent_fenced(&entry, torrent).await
    }

    async fn flush_torrent_fenced(
        &self,
        entry: &Arc<TorrentEntry>,
        torrent: TorrentId,
    ) -> Result<(), DiskError> {
        loop {
            let (tasks, inflight_notify) =
                self.inner.state.cache.collect_torrent_flush_batch(torrent);
            if !tasks.is_empty() {
                let state = Arc::clone(&self.inner.state);
                let entry_cl = Arc::clone(entry);
                self.dispatch_io(move |scratch| {
                    let mut batch = FlushTaskBatchGuard::new(&state.cache, tasks);
                    while let Some(guard) = batch.pop_next() {
                        let Some(task) = guard.task() else {
                            continue;
                        };
                        let res = flush_task_to_backend(&state, &entry_cl, task, scratch);
                        guard.finish(res.clone());
                        res?;
                    }
                    Ok(())
                })
                .await?;
                continue;
            }
            if let Some(notify) = inflight_notify {
                let notified = notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                // Re-check after arming so we cannot miss a wakeup before `.await`.
                let (retry_tasks, retry_notify) =
                    self.inner.state.cache.collect_torrent_flush_batch(torrent);
                if !retry_tasks.is_empty() {
                    let batch = FlushTaskBatchGuard::new(&self.inner.state.cache, retry_tasks);
                    drop(batch);
                    continue;
                }
                if retry_notify
                    .as_ref()
                    .is_some_and(|n| !Arc::ptr_eq(&notify, n))
                {
                    continue;
                }
                if retry_notify.is_none() {
                    if let Some(err) = self.inner.state.cache.take_torrent_flush_error(torrent) {
                        return Err(err);
                    }
                    return Ok(());
                }
                notified.await;
                continue;
            }
            if let Some(err) = self.inner.state.cache.take_torrent_flush_error(torrent) {
                return Err(err);
            }
            return Ok(());
        }
    }

    /// Returns detailed disk, slab, and backpressure statistics.
    #[must_use]
    pub fn detailed_stats(&self) -> DiskDetailedStats {
        let st = &self.inner.state;
        DiskDetailedStats {
            base: self.stats(),
            slab: st.write_slabs.stats(),
            io_backend: st.backend.io_backend_kind(),
            backpressure_active: st.cache.backpressure().has_back_pressure(),
            buffered_blocks: st.cache.buffered_blocks(),
            high_watermark_blocks: st.cache.backpressure().high_watermark_blocks(),
            low_watermark_blocks: st.cache.backpressure().low_watermark_blocks(),
            hard_limit_blocks: st.cache.backpressure().hard_limit_blocks(),
            active_moves: st.active_moves.load(Ordering::Acquire),
            hash_jobs_completed: st.hash_jobs_completed.load(Ordering::Relaxed),
        }
    }

    /// Returns the storage backend's non-fatal Mark-of-the-Web stamping outcomes.
    ///
    /// MOTW stamping never fails a disk operation, so this is where its failures surface: a
    /// non-zero [`crate::backend::MotwStats::failed`] (with the latest cause in `last_failure`) means newly
    /// created files are landing without their MOTW marker.
    #[must_use]
    pub fn motw_stats(&self) -> crate::backend::MotwStats {
        self.inner.state.backend.motw_stats()
    }

    /// Triggers an asynchronous flush cycle if needed.
    pub fn trigger_flush(&self) {
        let target = self.inner.state.cache.backpressure().low_watermark_blocks();
        request_background_flush(&self.inner.state, target);
    }

    fn get_torrent(&self, torrent: TorrentId) -> Result<Arc<TorrentEntry>, DiskError> {
        self.inner
            .state
            .torrents
            .read()
            .get(&torrent)
            .cloned()
            .ok_or(DiskError::TorrentNotRegistered(torrent))
    }

    async fn reserve_cache_slot_async(&self) -> Result<bool, DiskError> {
        let st = &self.inner.state;
        loop {
            if st.shutdown.load(Ordering::Acquire) {
                return Err(DiskError::CacheFull);
            }
            let notified = st.cache.backpressure().notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match st.cache.try_reserve_slot() {
                ReserveOutcome::Reserved { should_flush } => return Ok(should_flush),
                ReserveOutcome::Backpressure => {
                    if st.config.reject_on_cache_full {
                        return Err(DiskError::CacheFull);
                    }
                    request_background_flush(st, st.cache.backpressure().low_watermark_blocks());
                    notified.await;
                }
            }
        }
    }

    async fn dispatch_io<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Vec<u8>) -> Result<R, DiskError> + Send + 'static,
    ) -> Result<R, DiskError> {
        let (tx, rx) = oneshot::channel();
        {
            let mut q = self.inner.state.io_queue.lock();
            if q.shutdown {
                return Err(DiskError::Io {
                    kind: std::io::ErrorKind::BrokenPipe,
                    message: "disk I/O pool shut down".to_owned(),
                });
            }
            q.jobs.push_back(Box::new(move |scratch| {
                let _ = tx.send(f(scratch));
            }));
            self.inner.state.io_cv.notify_one();
        }
        rx.await.map_err(|_| DiskError::Io {
            kind: std::io::ErrorKind::BrokenPipe,
            message: "disk I/O worker dropped reply".to_owned(),
        })?
    }

    async fn dispatch_hash<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Vec<u8>) -> Result<R, DiskError> + Send + 'static,
    ) -> Result<R, DiskError> {
        let (tx, rx) = oneshot::channel();
        {
            let mut q = self.inner.state.hash_queue.lock();
            if q.shutdown {
                return Err(DiskError::Io {
                    kind: std::io::ErrorKind::BrokenPipe,
                    message: "disk hash pool shut down".to_owned(),
                });
            }
            q.jobs.push_back(Box::new(move |scratch| {
                let _ = tx.send(f(scratch));
            }));
            self.inner.state.hash_cv.notify_one();
        }
        rx.await.map_err(|_| DiskError::Io {
            kind: std::io::ErrorKind::BrokenPipe,
            message: "disk hash worker dropped reply".to_owned(),
        })?
    }
}

impl DiskEngine for BtDiskEngine {
    fn read_block(&self, block: BlockRef) -> BoxFuture<'_, Result<Arc<PooledBlock>, DiskError>> {
        Box::pin(async move {
            let entry = self.get_torrent(block.torrent)?;
            let _fence = entry.fence.read().await;

            let geom = {
                let layout = entry.layout.read();
                layout.piece_geometry(block.piece)?
            };
            let block_u32 = u32::try_from(BLOCK_SIZE).unwrap_or(16_384);
            if block.len == 0 || block.len > block_u32 {
                return Err(DiskError::InvalidOffset);
            }
            let end_in_piece = u64::from(block.offset)
                .checked_add(u64::from(block.len))
                .ok_or(DiskError::InvalidOffset)?;
            if end_in_piece > u64::from(geom.piece_len) {
                return Err(DiskError::InvalidOffset);
            }

            let key = PieceKey {
                torrent: block.torrent,
                piece: block.piece,
            };
            let state = &self.inner.state;

            // Aligned fast path: zero-copy `Arc<PooledBlock>` hit directly from 64-shard cache.
            if block.offset.is_multiple_of(block_u32) {
                let b_idx = block.offset.checked_div(block_u32).unwrap_or(0);
                if let Some((cached_blk, valid_len)) = state.cache.get_block(key, b_idx)
                    && valid_len >= block.len
                {
                    state.reads_completed.fetch_add(1, Ordering::Relaxed);
                    return Ok(cached_blk);
                }
            } else {
                // Unaligned / block-spanning read coherence: assemble if covered in cache.
                let b0 = block.offset.checked_div(block_u32).unwrap_or(0);
                let intra0 =
                    usize::try_from(block.offset.checked_rem(block_u32).unwrap_or(0)).unwrap_or(0);
                let len_usize = usize::try_from(block.len).map_err(|_| DiskError::InvalidOffset)?;
                let first_part = BLOCK_SIZE.saturating_sub(intra0).min(len_usize);
                let second_part = len_usize.saturating_sub(first_part);

                if let Some((blk0, v0)) = state.cache.get_block(key, b0)
                    && usize::try_from(v0).unwrap_or(0) >= intra0.saturating_add(first_part)
                {
                    if second_part == 0 {
                        let mut out = state.read_slabs.alloc_zeroed();
                        if let (Some(dst), Some(src)) = (
                            out.as_mut_slice().get_mut(..first_part),
                            blk0.as_slice()
                                .get(intra0..intra0.saturating_add(first_part)),
                        ) {
                            dst.copy_from_slice(src);
                        }
                        state.reads_completed.fetch_add(1, Ordering::Relaxed);
                        return Ok(Arc::new(out));
                    } else if let Some((blk1, v1)) =
                        state.cache.get_block(key, b0.saturating_add(1))
                        && usize::try_from(v1).unwrap_or(0) >= second_part
                    {
                        let mut out = state.read_slabs.alloc_zeroed();
                        if let (Some(dst0), Some(src0)) = (
                            out.as_mut_slice().get_mut(..first_part),
                            blk0.as_slice()
                                .get(intra0..intra0.saturating_add(first_part)),
                        ) {
                            dst0.copy_from_slice(src0);
                        }
                        if let (Some(dst1), Some(src1)) = (
                            out.as_mut_slice().get_mut(first_part..len_usize),
                            blk1.as_slice().get(..second_part),
                        ) {
                            dst1.copy_from_slice(src1);
                        }
                        state.reads_completed.fetch_add(1, Ordering::Relaxed);
                        return Ok(Arc::new(out));
                    }
                }
            }

            // Cache miss (or partial unaligned miss) -> dispatch to dedicated I/O worker pool.
            let state_cl = Arc::clone(&self.inner.state);
            let entry_cl = Arc::clone(&entry);
            self.dispatch_io(move |_| {
                let mut out = state_cl.read_slabs.alloc_zeroed();
                let len_usize = usize::try_from(block.len).map_err(|_| DiskError::InvalidOffset)?;
                let dst = out
                    .as_mut_slice()
                    .get_mut(..len_usize)
                    .ok_or(DiskError::InvalidOffset)?;
                read_piece_range_coherent(&state_cl, &entry_cl, block.piece, block.offset, dst)?;
                state_cl.reads_completed.fetch_add(1, Ordering::Relaxed);
                Ok(Arc::new(out))
            })
            .await
        })
    }

    fn write_block(
        &self,
        block: BlockRef,
        data: Arc<PooledBlock>,
    ) -> BoxFuture<'_, Result<(), DiskError>> {
        Box::pin(async move {
            let entry_pre = self.get_torrent(block.torrent)?;
            let block_u32 = u32::try_from(BLOCK_SIZE).unwrap_or(16_384);
            if block.len == 0
                || block.len > block_u32
                || !block.offset.is_multiple_of(block_u32)
                || data.as_slice().len() < usize::try_from(block.len).unwrap_or(usize::MAX)
            {
                return Err(DiskError::InvalidOffset);
            }

            {
                let layout = entry_pre.layout.read();
                let geom = layout.piece_geometry(block.piece)?;
                let expected_len = geom.piece_len.saturating_sub(block.offset).min(block_u32);
                if block.offset >= geom.piece_len || expected_len == 0 || block.len != expected_len
                {
                    return Err(DiskError::InvalidOffset);
                }
            }

            // Wait for cache slot headroom BEFORE acquiring the per-torrent fence so a
            // concurrent `move_storage` or `delete_files` never deadlocks behind backpressure.
            let should_flush_hint = self.reserve_cache_slot_async().await?;
            let mut slot_guard = ReservedSlotGuard::new(&self.inner.state.cache);

            let entry = self.get_torrent(block.torrent)?;
            let _fence = entry.fence.read().await;

            let (geom, hash_mode) = {
                let layout = entry.layout.read();
                let geom = layout.piece_geometry(block.piece)?;
                let expected_len = geom.piece_len.saturating_sub(block.offset).min(block_u32);
                if block.offset >= geom.piece_len || expected_len == 0 || block.len != expected_len
                {
                    return Err(DiskError::InvalidOffset);
                }
                (geom, layout.hash_mode)
            };
            let block_idx = block.offset.checked_div(block_u32).unwrap_or(0);
            let block_usize = usize::try_from(block_idx).map_err(|_| DiskError::InvalidOffset)?;

            let needs_v1 = matches!(hash_mode, TorrentHashMode::V1 | TorrentHashMode::Hybrid);
            let needs_v2 = matches!(hash_mode, TorrentHashMode::V2 | TorrentHashMode::Hybrid);
            let needs_v2_blocks = needs_v2 && geom.v2_data_len > 0;

            let (combined_epoch, block_gen) = {
                let mut pre = entry.precomputed.lock();
                let combined_epoch = entry.combined_epoch(pre.epoch_for(block.piece));
                let block_gen = pre.invalidate_block(
                    block.piece,
                    block_usize,
                    combined_epoch,
                    usize::try_from(geom.blocks_in_piece).unwrap_or(0),
                    needs_v2_blocks,
                );
                (combined_epoch, block_gen)
            };

            let spec = PieceCacheSpec {
                epoch: combined_epoch,
                blocks_in_piece: geom.blocks_in_piece,
                needs_v1,
                needs_v2,
                v2_data_len: geom.v2_data_len,
            };

            let key = PieceKey {
                torrent: block.torrent,
                piece: block.piece,
            };

            // Insert block into cache and propagate seq to `insert_reserved_block`.
            let report = self.inner.state.cache.insert_reserved_block(
                key,
                block_idx,
                block.len,
                Arc::clone(&data),
                spec,
                should_flush_hint,
            )?;
            slot_guard.disarm();

            // Schedule opportunistic in-RAM v1 and v2 hashing on low-priority hash pool.
            if report.kick_v1 {
                enqueue_v1_kick(
                    &self.inner.state,
                    Arc::clone(&entry),
                    block.piece,
                    combined_epoch,
                );
            }
            if let Some(v2_len) = report.v2_len {
                enqueue_v2_block_hash(
                    &self.inner.state,
                    Arc::clone(&entry),
                    block.piece,
                    block_idx,
                    combined_epoch,
                    block_gen,
                    report.block_seq,
                    v2_len,
                    geom.v2_data_len,
                    data,
                );
            }
            if report.should_flush {
                request_background_flush(
                    &self.inner.state,
                    self.inner.state.cache.backpressure().low_watermark_blocks(),
                );
            }
            Ok(())
        })
    }

    fn verify_piece(
        &self,
        torrent: TorrentId,
        piece: u32,
    ) -> BoxFuture<'_, Result<VerifyResult, DiskError>> {
        Box::pin(async move {
            let entry = self.get_torrent(torrent)?;
            let _fence = entry.fence.read().await;
            let state = Arc::clone(&self.inner.state);
            let entry_cl = Arc::clone(&entry);
            self.dispatch_hash(move |scratch| verify_piece_sync(&state, &entry_cl, piece, scratch))
                .await
        })
    }

    fn flush_piece(&self, torrent: TorrentId, piece: u32) -> BoxFuture<'_, Result<(), DiskError>> {
        Box::pin(async move {
            let entry = self.get_torrent(torrent)?;
            let _fence = entry.fence.read().await;
            {
                let layout = entry.layout.read();
                let _ = layout.piece_geometry(piece)?;
            }

            let key = PieceKey { torrent, piece };
            let mut pending_task: Option<FlushPieceTask> = None;
            loop {
                let outcome = match pending_task.take() {
                    Some(task) => Ok(Some(task)),
                    None => self.inner.state.cache.prepare_explicit_flush(key),
                };
                match outcome {
                    Ok(Some(task)) => {
                        let state = Arc::clone(&self.inner.state);
                        let entry_cl = Arc::clone(&entry);
                        self.dispatch_io(move |scratch| {
                            let guard = FlushTaskGuard::new(&state.cache, task);
                            let Some(t) = guard.task() else {
                                return Ok(());
                            };
                            let res = flush_task_to_backend(&state, &entry_cl, t, scratch);
                            guard.finish(res.clone());
                            res
                        })
                        .await?;
                    }
                    Ok(None) => {
                        if let Some(err) = self.inner.state.cache.take_flush_error(key) {
                            return Err(err);
                        }
                        return Ok(());
                    }
                    Err(notify) => {
                        let notified = notify.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        // Re-check ALL arms so an `Ok(Some(task))` race never leaks `flushing = true`.
                        match self.inner.state.cache.prepare_explicit_flush(key) {
                            Ok(Some(task)) => {
                                pending_task = Some(task);
                                continue;
                            }
                            Ok(None) => {
                                if let Some(err) = self.inner.state.cache.take_flush_error(key) {
                                    return Err(err);
                                }
                                return Ok(());
                            }
                            Err(next_notify) if !Arc::ptr_eq(&notify, &next_notify) => {
                                continue;
                            }
                            Err(_) => {}
                        }
                        notified.await;
                    }
                }
            }
        })
    }

    fn check_missing_files(&self, torrent: TorrentId) -> BoxFuture<'_, Result<bool, DiskError>> {
        Box::pin(async move {
            let entry = self.get_torrent(torrent)?;
            let _fence = entry.fence.read().await;
            let layout = Arc::clone(&*entry.layout.read());
            let backend = Arc::clone(&self.inner.state.backend);
            self.dispatch_io(move |_| backend.check_missing_files(&layout))
                .await
        })
    }

    fn move_storage(
        &self,
        torrent: TorrentId,
        new_root: String,
    ) -> BoxFuture<'_, Result<(), DiskError>> {
        Box::pin(async move {
            if new_root.is_empty() {
                return Err(DiskError::PathConfinementViolation(
                    "empty new_root".to_owned(),
                ));
            }
            let entry = self.get_torrent(torrent)?;
            let _permit = self
                .inner
                .state
                .move_semaphore
                .acquire()
                .await
                .map_err(|_| DiskError::Io {
                    kind: std::io::ErrorKind::BrokenPipe,
                    message: "move queue closed".to_owned(),
                })?;

            struct MoveCounterGuard<'a>(&'a std::sync::atomic::AtomicUsize);
            impl Drop for MoveCounterGuard<'_> {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::AcqRel);
                }
            }
            self.inner.state.active_moves.fetch_add(1, Ordering::AcqRel);
            let _active_guard = MoveCounterGuard(&self.inner.state.active_moves);

            let _fence = entry.fence.write().await;
            // Drain all dirty and in-flight flushing pieces BEFORE dispatching `move_torrent_files`
            // on the I/O pool (awaiting `inflight_notify` outside `io_worker_loop` so `io_threads == 1`
            // cannot deadlock).
            self.flush_torrent_fenced(&entry, torrent).await?;

            let state = Arc::clone(&self.inner.state);
            let entry_cl = Arc::clone(&entry);
            let new_root_cl = new_root.clone();

            self.dispatch_io(move |_scratch| {
                let layout_snapshot = Arc::clone(&*entry_cl.layout.read());
                state.backend.move_torrent_files(
                    &layout_snapshot,
                    &new_root_cl,
                    entry_cl.part_store.file_name(),
                )?;
                let mut layout_guard = entry_cl.layout.write();
                Arc::make_mut(&mut *layout_guard).save_path = new_root_cl;
                Ok(())
            })
            .await
        })
    }

    fn delete_files(&self, torrent: TorrentId) -> BoxFuture<'_, Result<(), DiskError>> {
        Box::pin(async move {
            let entry = self.get_torrent(torrent)?;
            let _fence = entry.fence.write().await;

            // Invalidate epochs and discard ALL dirty/clean staged blocks WITHOUT writing to disk.
            entry.torrent_epoch.fetch_add(1, Ordering::AcqRel);
            entry.precomputed.lock().reset_all();
            let _ = self.inner.state.cache.discard_torrent(torrent);

            let state = Arc::clone(&self.inner.state);
            let entry_cl = Arc::clone(&entry);
            self.dispatch_io(move |_| {
                let layout = Arc::clone(&*entry_cl.layout.read());
                entry_cl.part_store.reset();
                state
                    .backend
                    .delete_torrent_files(&layout, entry_cl.part_store.file_name())
            })
            .await
        })
    }

    fn read_part(
        &self,
        torrent: TorrentId,
        piece: u32,
        offset: u32,
        len: u32,
    ) -> BoxFuture<'_, Result<Vec<u8>, DiskError>> {
        Box::pin(async move {
            let entry = self.get_torrent(torrent)?;
            let _fence = entry.fence.read().await;
            let save_path = entry.layout.read().save_path.clone();
            let state = Arc::clone(&self.inner.state);
            let entry_cl = Arc::clone(&entry);
            self.dispatch_io(move |_| {
                entry_cl
                    .part_store
                    .read_part(&*state.backend, &save_path, piece, offset, len)
            })
            .await
        })
    }

    fn write_part<'a>(
        &'a self,
        torrent: TorrentId,
        piece: u32,
        offset: u32,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<(), DiskError>> {
        Box::pin(async move {
            let entry = self.get_torrent(torrent)?;
            let _fence = entry.fence.read().await;
            let save_path = entry.layout.read().save_path.clone();
            let owned = data.to_vec();
            let state = Arc::clone(&self.inner.state);
            let entry_cl = Arc::clone(&entry);
            self.dispatch_io(move |_| {
                entry_cl
                    .part_store
                    .write_part(&*state.backend, &save_path, piece, offset, &owned)
            })
            .await
        })
    }

    fn stats(&self) -> DiskStats {
        let st = &self.inner.state;
        let buffered = st.cache.buffered_blocks();
        DiskStats {
            cache_bytes_used: buffered.saturating_mul(u64::try_from(BLOCK_SIZE).unwrap_or(16_384)),
            cache_bytes_limit: u64::try_from(st.config.cache_size_bytes).unwrap_or(u64::MAX),
            dirty_blocks: st.cache.dirty_blocks_count(),
            open_fds: st.backend.open_fds(),
            reads_completed: st.reads_completed.load(Ordering::Relaxed),
            writes_completed: st.writes_completed.load(Ordering::Relaxed),
        }
    }
}

fn request_background_flush(state: &WorkerState, target_blocks: u64) {
    let mut q = state.io_queue.lock();
    q.flush_requested = true;
    q.flush_target = target_blocks;
    state.io_cv.notify_one();
}

fn enqueue_v1_kick(
    state: &Arc<WorkerState>,
    entry: Arc<TorrentEntry>,
    piece: u32,
    combined_epoch: u64,
) {
    let st = Arc::clone(state);
    let mut q = state.hash_queue.lock();
    if q.shutdown {
        return;
    }
    q.jobs.push_back(Box::new(move |_| {
        let torrent_id = entry.layout.read().id;
        let key = PieceKey {
            torrent: torrent_id,
            piece,
        };
        if let Some(digest) = st.cache.advance_v1_hasher(key, combined_epoch) {
            let mut pre = entry.precomputed.lock();
            let cur_ep = entry.combined_epoch(pre.epoch_for(piece));
            if cur_ep == combined_epoch {
                pre.v1_pieces.insert(piece, (cur_ep, digest));
            }
            request_background_flush(&st, st.cache.backpressure().low_watermark_blocks());
        }
    }));
    state.hash_cv.notify_one();
}

#[allow(clippy::too_many_arguments)]
fn enqueue_v2_block_hash(
    state: &Arc<WorkerState>,
    entry: Arc<TorrentEntry>,
    piece: u32,
    block_idx: u32,
    combined_epoch: u64,
    expected_block_gen: u64,
    expected_seq: u64,
    v2_len: u32,
    v2_data_len: u32,
    data: Arc<PooledBlock>,
) {
    let st = Arc::clone(state);
    let mut q = state.hash_queue.lock();
    if q.shutdown {
        return;
    }
    q.jobs.push_back(Box::new(move |_| {
        let torrent_id = entry.layout.read().id;
        let key = PieceKey {
            torrent: torrent_id,
            piece,
        };
        if let Some(digest) =
            st.cache
                .compute_v2_block(key, block_idx, combined_epoch, expected_seq, v2_len, data)
        {
            let mut pre = entry.precomputed.lock();
            let cur_ep = entry.combined_epoch(pre.epoch_for(piece));
            if cur_ep == combined_epoch {
                let block_u32 = u32::try_from(BLOCK_SIZE).unwrap_or(16_384);
                let blocks_needed = usize::try_from(v2_data_len.div_ceil(block_u32)).unwrap_or(0);
                let idx_usize = usize::try_from(block_idx).unwrap_or(usize::MAX);
                if let Some((ep, slots)) = pre.v2_blocks.get_mut(&piece)
                    && *ep == cur_ep
                    && slots.len() >= blocks_needed
                    && let Some(slot) = slots.get_mut(idx_usize)
                    && slot.0 == expected_block_gen
                {
                    slot.1 = Some(digest);
                }
            }
        }
    }));
    state.hash_cv.notify_one();
}

fn io_worker_loop(state: &Arc<WorkerState>) {
    let mut scratch = Vec::with_capacity(MAX_IOV.saturating_mul(BLOCK_SIZE));
    loop {
        enum Work {
            Job(IoTask),
            Flush(u64),
            Exit,
        }

        let work = {
            let mut q = state.io_queue.lock();
            loop {
                if q.shutdown {
                    break Work::Exit;
                }
                if let Some(job) = q.jobs.pop_front() {
                    break Work::Job(job);
                }
                if q.flush_requested {
                    q.flush_requested = false;
                    let target = q.flush_target;
                    break Work::Flush(target);
                }
                state.io_cv.wait(&mut q);
            }
        };

        match work {
            Work::Exit => break,
            Work::Job(job) => job(&mut scratch),
            Work::Flush(target) => run_background_flush(state, target, &mut scratch),
        }
    }
}

fn hash_worker_loop(state: &Arc<WorkerState>) {
    let mut scratch = Vec::with_capacity(MAX_IOV.saturating_mul(BLOCK_SIZE));
    loop {
        let job = {
            let mut q = state.hash_queue.lock();
            loop {
                if q.shutdown {
                    return;
                }
                if let Some(job) = q.jobs.pop_front() {
                    break job;
                }
                state.hash_cv.wait(&mut q);
            }
        };
        job(&mut scratch);
        state.hash_jobs_completed.fetch_add(1, Ordering::Relaxed);
    }
}

fn run_background_flush(state: &Arc<WorkerState>, target: u64, scratch: &mut Vec<u8>) {
    // Run Pass 1..4 until buffered blocks <= target (or no more flushable tasks remain).
    while !state.shutdown.load(Ordering::Acquire) {
        let optimistic = state.cache.backpressure().should_flush().is_none();
        let tasks = state.cache.collect_flush_tasks(target, optimistic, 32);
        if tasks.is_empty() {
            break;
        }
        let mut made_progress = false;
        let mut batch = FlushTaskBatchGuard::new(&state.cache, tasks);
        while let Some(guard) = batch.pop_next() {
            let Some(task_ref) = guard.task() else {
                continue;
            };
            let entry_opt = state.torrents.read().get(&task_ref.key.torrent).cloned();
            let Some(entry) = entry_opt else {
                guard.finish(Ok(()));
                continue;
            };
            let Ok(_fence_guard) = entry.fence.try_read() else {
                // Torrent is fenced for `move_storage` or `delete_files`; drop guard to abort cleanly.
                drop(guard);
                continue;
            };
            let res = flush_task_to_backend(state, &entry, task_ref, scratch);
            guard.finish(res);
            made_progress = true;
        }
        if !made_progress
            || (state.cache.buffered_blocks() <= target
                && state.cache.backpressure().should_flush().is_none())
        {
            break;
        }
    }
}

fn flush_task_to_backend(
    state: &WorkerState,
    entry: &TorrentEntry,
    task: &FlushPieceTask,
    _scratch: &mut Vec<u8>,
) -> Result<(), DiskError> {
    let layout = Arc::clone(&*entry.layout.read());
    let geom = layout.piece_geometry(task.key.piece)?;
    let block_u64 = u64::try_from(BLOCK_SIZE).unwrap_or(16_384);

    // Group contiguous runs of blocks and cap each file vectored write at `MAX_IOV = 64` (1 MiB).
    let mut run_start = 0_usize;
    while run_start < task.blocks.len() {
        let mut run_end = run_start.saturating_add(1);
        while run_end < task.blocks.len() {
            let prev = task.blocks.get(run_end.saturating_sub(1));
            let cur = task.blocks.get(run_end);
            let block_u32 = u32::try_from(BLOCK_SIZE).unwrap_or(16_384);
            if let (Some(p), Some(c)) = (prev, cur)
                && c.block_idx == p.block_idx.saturating_add(1)
                && p.valid_len == block_u32
                && run_end.saturating_sub(run_start) < MAX_IOV
            {
                run_end = run_end.saturating_add(1);
            } else {
                break;
            }
        }

        let Some(run) = task.blocks.get(run_start..run_end) else {
            break;
        };
        let Some(first) = run.first() else {
            break;
        };

        let run_torrent_start = geom
            .start_offset
            .checked_add(u64::from(first.block_idx).saturating_mul(block_u64))
            .ok_or(DiskError::InvalidOffset)?;
        let run_total_len: u64 = run
            .iter()
            .try_fold(0_u64, |acc, b| acc.checked_add(u64::from(b.valid_len)))
            .ok_or(DiskError::InvalidOffset)?;

        let mapped = layout.map_range(run_torrent_start, run_total_len)?;
        let mut cursor_in_run = 0_u64;

        for slice_map in mapped {
            let slice_start_in_run = cursor_in_run;
            let slice_end_in_run = cursor_in_run
                .checked_add(slice_map.len)
                .ok_or(DiskError::InvalidOffset)?;
            cursor_in_run = slice_end_in_run;

            if slice_map.is_pad || slice_map.len == 0 {
                continue;
            }

            let mut sub_slices: Vec<&[u8]> = Vec::with_capacity(run.len());
            let mut blk_run_off = 0_u64;
            for blk in run {
                let blk_len = u64::from(blk.valid_len);
                let blk_end = blk_run_off.saturating_add(blk_len);
                let ov_start = slice_start_in_run.max(blk_run_off);
                let ov_end = slice_end_in_run.min(blk_end);
                if ov_end > ov_start {
                    let local_s = usize::try_from(ov_start.saturating_sub(blk_run_off))
                        .map_err(|_| DiskError::InvalidOffset)?;
                    let local_e = usize::try_from(ov_end.saturating_sub(blk_run_off))
                        .map_err(|_| DiskError::InvalidOffset)?;
                    if let Some(sub) = blk.data.as_slice().get(local_s..local_e) {
                        sub_slices.push(sub);
                    }
                }
                blk_run_off = blk_end;
            }

            if slice_map.priority == 0
                && !state
                    .backend
                    .file_exists_confined(&layout, slice_map.file_idx)?
            {
                // Route boundary bytes of deselected file into per-torrent `.parts` store.
                let torrent_slice_off = run_torrent_start
                    .checked_add(slice_start_in_run)
                    .ok_or(DiskError::InvalidOffset)?;
                let in_piece_off =
                    u32::try_from(torrent_slice_off.saturating_sub(geom.start_offset))
                        .map_err(|_| DiskError::InvalidOffset)?;
                let mut joined =
                    Vec::with_capacity(usize::try_from(slice_map.len).unwrap_or(BLOCK_SIZE));
                for s in sub_slices {
                    joined.extend_from_slice(s);
                }
                entry.part_store.write_part(
                    &*state.backend,
                    &layout.save_path,
                    task.key.piece,
                    in_piece_off,
                    &joined,
                )?;
            } else {
                let mut batch_off = slice_map.file_offset;
                for batch in sub_slices.chunks(MAX_IOV) {
                    state
                        .backend
                        .write_slices(&layout, slice_map.file_idx, batch_off, batch)?;
                    let batch_bytes: u64 = batch
                        .iter()
                        .try_fold(0_u64, |acc, s| {
                            u64::try_from(s.len()).ok().and_then(|l| acc.checked_add(l))
                        })
                        .ok_or(DiskError::InvalidOffset)?;
                    batch_off = batch_off
                        .checked_add(batch_bytes)
                        .ok_or(DiskError::InvalidOffset)?;
                }
                state.writes_completed.fetch_add(1, Ordering::Relaxed);
            }
        }

        run_start = run_end;
    }

    Ok(())
}

fn read_piece_range_coherent(
    state: &WorkerState,
    entry: &TorrentEntry,
    piece: u32,
    offset_in_piece: u32,
    dst: &mut [u8],
) -> Result<(), DiskError> {
    let layout = Arc::clone(&*entry.layout.read());
    let geom = layout.piece_geometry(piece)?;
    let block_u32 = u32::try_from(BLOCK_SIZE).unwrap_or(16_384);
    let key = PieceKey {
        torrent: layout.id,
        piece,
    };

    let mut pos_in_dst = 0_usize;
    let mut cur_piece_off = offset_in_piece;
    while pos_in_dst < dst.len() {
        let block_idx = cur_piece_off.checked_div(block_u32).unwrap_or(0);
        let intra = usize::try_from(cur_piece_off.checked_rem(block_u32).unwrap_or(0)).unwrap_or(0);
        let remain = dst.len().saturating_sub(pos_in_dst);
        let max_in_blk = BLOCK_SIZE.saturating_sub(intra).min(remain);

        if let Some((cached_blk, valid_len)) = state.cache.get_block(key, block_idx)
            && usize::try_from(valid_len).unwrap_or(0) >= intra.saturating_add(max_in_blk)
        {
            if let (Some(d), Some(s)) = (
                dst.get_mut(pos_in_dst..pos_in_dst.saturating_add(max_in_blk)),
                cached_blk
                    .as_slice()
                    .get(intra..intra.saturating_add(max_in_blk)),
            ) {
                d.copy_from_slice(s);
            }
            pos_in_dst = pos_in_dst.saturating_add(max_in_blk);
            cur_piece_off = cur_piece_off.saturating_add(u32::try_from(max_in_blk).unwrap_or(0));
            continue;
        }

        // Batch consecutive uncached bytes up to remaining dst.
        let miss_start = pos_in_dst;
        let miss_piece_off = cur_piece_off;
        let mut miss_len = max_in_blk;
        while miss_start.saturating_add(miss_len) < dst.len() {
            let next_piece_off =
                miss_piece_off.saturating_add(u32::try_from(miss_len).unwrap_or(0));
            let next_blk = next_piece_off.checked_div(block_u32).unwrap_or(0);
            if state.cache.get_block(key, next_blk).is_some() {
                break;
            }
            let next_intra =
                usize::try_from(next_piece_off.checked_rem(block_u32).unwrap_or(0)).unwrap_or(0);
            let step = BLOCK_SIZE.saturating_sub(next_intra).min(
                dst.len()
                    .saturating_sub(miss_start.saturating_add(miss_len)),
            );
            miss_len = miss_len.saturating_add(step);
        }

        let torrent_off = geom
            .start_offset
            .checked_add(u64::from(miss_piece_off))
            .ok_or(DiskError::InvalidOffset)?;
        if let Some(miss_dst) = dst.get_mut(miss_start..miss_start.saturating_add(miss_len)) {
            read_torrent_range_from_disk(
                state,
                entry,
                &layout,
                piece,
                miss_piece_off,
                torrent_off,
                miss_dst,
            )?;
        }
        pos_in_dst = pos_in_dst.saturating_add(miss_len);
        cur_piece_off = cur_piece_off.saturating_add(u32::try_from(miss_len).unwrap_or(0));
    }

    Ok(())
}

fn read_torrent_range_from_disk(
    state: &WorkerState,
    entry: &TorrentEntry,
    layout: &TorrentStorageLayout,
    piece: u32,
    mut piece_offset: u32,
    torrent_offset: u64,
    dst: &mut [u8],
) -> Result<(), DiskError> {
    let mapped = layout.map_range(
        torrent_offset,
        u64::try_from(dst.len()).map_err(|_| DiskError::InvalidOffset)?,
    )?;

    let mut dst_pos = 0_usize;
    for slice in mapped {
        let len_usize = usize::try_from(slice.len).map_err(|_| DiskError::InvalidOffset)?;
        let Some(target) = dst.get_mut(dst_pos..dst_pos.saturating_add(len_usize)) else {
            return Err(DiskError::InvalidOffset);
        };

        if slice.is_pad {
            target.fill(0);
        } else if slice.priority == 0
            && !state.backend.file_exists_confined(layout, slice.file_idx)?
        {
            let found = entry.part_store.try_read_if_present(
                &*state.backend,
                &layout.save_path,
                piece,
                piece_offset,
                target,
            )?;
            if !found {
                return Err(DiskError::MissingFiles(format!(
                    "missing boundary part for piece {piece}"
                )));
            }
        } else {
            state
                .backend
                .read_exact(layout, slice.file_idx, slice.file_offset, target)?;
        }

        dst_pos = dst_pos.saturating_add(len_usize);
        piece_offset = piece_offset.saturating_add(u32::try_from(len_usize).unwrap_or(0));
    }
    Ok(())
}

fn verify_piece_sync(
    state: &WorkerState,
    entry: &TorrentEntry,
    piece: u32,
    scratch: &mut Vec<u8>,
) -> Result<VerifyResult, DiskError> {
    let layout = Arc::clone(&*entry.layout.read());
    state.backend.ensure_save_root(&layout.save_path, false)?;

    let geom = layout.piece_geometry(piece)?;
    let piece_idx_usize = usize::try_from(piece).map_err(|_| DiskError::InvalidOffset)?;
    let exp = layout
        .piece_expectations
        .get(piece_idx_usize)
        .ok_or(DiskError::InvalidOffset)?
        .clone();

    let needs_v1 = matches!(
        layout.hash_mode,
        TorrentHashMode::V1 | TorrentHashMode::Hybrid
    );
    let needs_v2 = matches!(
        layout.hash_mode,
        TorrentHashMode::V2 | TorrentHashMode::Hybrid
    );
    if (needs_v2 && exp.v2_piece_root.is_none()) || (needs_v1 && exp.v1_sha1.is_none()) {
        return Ok(VerifyResult::MissingExpectedHash(piece));
    }
    let key = PieceKey {
        torrent: layout.id,
        piece,
    };

    let block_u32 = u32::try_from(BLOCK_SIZE).unwrap_or(16_384);
    let piece_blocks_usize =
        usize::try_from(geom.blocks_in_piece).map_err(|_| DiskError::InvalidOffset)?;
    let v2_blocks_count = if needs_v2 && geom.v2_data_len > 0 {
        usize::try_from(geom.v2_data_len.div_ceil(block_u32)).unwrap_or(0)
    } else {
        0
    };

    let cur_epoch = {
        let pre = entry.precomputed.lock();
        entry.combined_epoch(pre.epoch_for(piece))
    };

    // Check if precomputed/cached digests already satisfy verification with zero disk reads.
    let mut cached_v1 = if needs_v1 {
        state.cache.get_cached_v1(key, cur_epoch).or_else(|| {
            let pre = entry.precomputed.lock();
            pre.v1_pieces
                .get(&piece)
                .and_then(|&(ep, d)| if ep == cur_epoch { Some(d) } else { None })
        })
    } else {
        None
    };

    let mut v2_leaves: Vec<Option<[u8; 32]>> = if needs_v2 {
        let mut leaves = vec![None; v2_blocks_count];
        if let Some(cached) = state.cache.get_cached_v2_blocks(key, cur_epoch) {
            for (dst, src) in leaves.iter_mut().zip(cached) {
                *dst = src;
            }
        }
        let pre = entry.precomputed.lock();
        if let Some((ep, stored)) = pre.v2_blocks.get(&piece)
            && *ep == cur_epoch
        {
            for (dst, &(_, src)) in leaves.iter_mut().zip(stored.iter()) {
                if dst.is_none() {
                    *dst = src;
                }
            }
        }
        leaves
    } else {
        Vec::new()
    };

    let all_v1_ready = !needs_v1 || cached_v1.is_some();
    let all_v2_ready = !needs_v2 || v2_leaves.iter().all(Option::is_some);
    let mut v2_bad_blocks: Option<Vec<u32>> = None;

    if !(all_v1_ready && all_v2_ready) {
        // Chunked 1 MiB (MAX_IOV = 64) single-read pass combining RAM cache + disk fallback.
        let mut v1_hasher = if needs_v1 && cached_v1.is_none() {
            Some(Sha1::new())
        } else {
            None
        };
        let mut bad_missing_blocks: Vec<u32> = Vec::new();
        let mut any_missing_for_v1 = false;

        let mut chunk_start = 0_usize;
        while chunk_start < piece_blocks_usize {
            let chunk_end = chunk_start.saturating_add(MAX_IOV).min(piece_blocks_usize);

            // Identify cached blocks vs missing runs in [chunk_start .. chunk_end).
            let mut b = chunk_start;
            while b < chunk_end {
                let b_u32 = u32::try_from(b).map_err(|_| DiskError::InvalidOffset)?;
                let blk_off = b_u32.saturating_mul(block_u32);
                let blk_len = geom.piece_len.saturating_sub(blk_off).min(block_u32);
                let blk_len_usize = usize::try_from(blk_len).unwrap_or(BLOCK_SIZE);

                if let Some((cached_blk, valid_len)) = state.cache.get_block(key, b_u32)
                    && valid_len >= blk_len
                {
                    if let Some(slice) = cached_blk.as_slice().get(..blk_len_usize) {
                        if let Some(h) = v1_hasher.as_mut() {
                            h.update(slice);
                        }
                        if needs_v2 && b < v2_blocks_count {
                            let v2_rem = geom.v2_data_len.saturating_sub(blk_off);
                            let v2_slice_len = usize::try_from(v2_rem.min(blk_len)).unwrap_or(0);
                            if v2_leaves.get(b).is_some_and(Option::is_none)
                                && let (Some(slot), Some(v2_sub)) =
                                    (v2_leaves.get_mut(b), slice.get(..v2_slice_len))
                            {
                                *slot = Some(Sha256::digest(v2_sub).into());
                            }
                        }
                    }
                    b = b.saturating_add(1);
                    continue;
                }

                // Contiguous run of uncached blocks up to `chunk_end`, read ONCE from disk into `scratch`.
                let mut run_end = b.saturating_add(1);
                let mut run_bytes = blk_len_usize;
                while run_end < chunk_end {
                    let nb_u32 = u32::try_from(run_end).map_err(|_| DiskError::InvalidOffset)?;
                    if state.cache.get_block(key, nb_u32).is_some() {
                        break;
                    }
                    let nb_off = nb_u32.saturating_mul(block_u32);
                    let nb_len = geom.piece_len.saturating_sub(nb_off).min(block_u32);
                    run_bytes = run_bytes.saturating_add(usize::try_from(nb_len).unwrap_or(0));
                    run_end = run_end.saturating_add(1);
                }

                scratch.resize(run_bytes, 0);
                let run_torrent_off = geom
                    .start_offset
                    .checked_add(u64::from(blk_off))
                    .ok_or(DiskError::InvalidOffset)?;

                match read_torrent_range_from_disk(
                    state,
                    entry,
                    &layout,
                    piece,
                    blk_off,
                    run_torrent_off,
                    scratch,
                ) {
                    Ok(()) => {
                        state.reads_completed.fetch_add(1, Ordering::Relaxed);
                        let mut off_in_scratch = 0_usize;
                        for rb in b..run_end {
                            let rb_u32 = u32::try_from(rb).unwrap_or(0);
                            let rb_off = rb_u32.saturating_mul(block_u32);
                            let rb_len = geom.piece_len.saturating_sub(rb_off).min(block_u32);
                            let rb_len_usize = usize::try_from(rb_len).unwrap_or(0);
                            if let Some(slice) = scratch
                                .get(off_in_scratch..off_in_scratch.saturating_add(rb_len_usize))
                            {
                                if let Some(h) = v1_hasher.as_mut() {
                                    h.update(slice);
                                }
                                if needs_v2 && rb < v2_blocks_count {
                                    let v2_rem = geom.v2_data_len.saturating_sub(rb_off);
                                    let v2_slice_len =
                                        usize::try_from(v2_rem.min(rb_len)).unwrap_or(0);
                                    if v2_leaves.get(rb).is_some_and(Option::is_none)
                                        && let (Some(slot), Some(v2_sub)) =
                                            (v2_leaves.get_mut(rb), slice.get(..v2_slice_len))
                                    {
                                        *slot = Some(Sha256::digest(v2_sub).into());
                                    }
                                }
                            }
                            off_in_scratch = off_in_scratch.saturating_add(rb_len_usize);
                        }
                    }
                    Err(DiskError::PathConfinementViolation(msg)) => {
                        return Err(DiskError::PathConfinementViolation(msg));
                    }
                    Err(DiskError::MissingFiles(_))
                    | Err(DiskError::Io {
                        kind: std::io::ErrorKind::UnexpectedEof,
                        ..
                    }) => {
                        // Missing/short data on disk: try block-by-block so partial v2 pieces isolate bad blocks!
                        for rb in b..run_end {
                            let rb_u32 = u32::try_from(rb).unwrap_or(0);
                            let rb_off = rb_u32.saturating_mul(block_u32);
                            let rb_len = geom.piece_len.saturating_sub(rb_off).min(block_u32);
                            let rb_len_usize = usize::try_from(rb_len).unwrap_or(0);
                            scratch.resize(rb_len_usize, 0);
                            let rb_torrent_off = geom
                                .start_offset
                                .checked_add(u64::from(rb_off))
                                .ok_or(DiskError::InvalidOffset)?;
                            match read_torrent_range_from_disk(
                                state,
                                entry,
                                &layout,
                                piece,
                                rb_off,
                                rb_torrent_off,
                                scratch,
                            ) {
                                Ok(()) => {
                                    if let Some(h) = v1_hasher.as_mut() {
                                        h.update(scratch.as_slice());
                                    }
                                    if needs_v2 && rb < v2_blocks_count {
                                        let v2_rem = geom.v2_data_len.saturating_sub(rb_off);
                                        let v2_slice_len =
                                            usize::try_from(v2_rem.min(rb_len)).unwrap_or(0);
                                        if v2_leaves.get(rb).is_some_and(Option::is_none)
                                            && let (Some(slot), Some(v2_sub)) =
                                                (v2_leaves.get_mut(rb), scratch.get(..v2_slice_len))
                                        {
                                            *slot = Some(Sha256::digest(v2_sub).into());
                                        }
                                    }
                                }
                                Err(DiskError::PathConfinementViolation(msg)) => {
                                    return Err(DiskError::PathConfinementViolation(msg));
                                }
                                Err(_) => {
                                    any_missing_for_v1 = true;
                                    if needs_v2 && rb < v2_blocks_count {
                                        bad_missing_blocks.push(rb_u32);
                                    }
                                }
                            }
                        }
                    }
                    Err(err) => return Err(err),
                }

                b = run_end;
            }

            chunk_start = chunk_end;
        }

        if let Some(h) = v1_hasher
            && !any_missing_for_v1
        {
            cached_v1 = Some(h.finalize().into());
        }

        if !bad_missing_blocks.is_empty() && needs_v2 {
            // Also check any blocks that WERE read against expected block hashes.
            if let Some(expected_blocks) = &exp.v2_block_hashes {
                for (idx, exp_h) in expected_blocks.iter().enumerate() {
                    if let Some(Some(actual_h)) = v2_leaves.get(idx)
                        && actual_h != exp_h
                        && let Ok(idx_u32) = u32::try_from(idx)
                    {
                        bad_missing_blocks.push(idx_u32);
                    }
                }
            }
            bad_missing_blocks.sort_unstable();
            bad_missing_blocks.dedup();
            if !needs_v1 {
                return Ok(VerifyResult::V2BlockFailed {
                    piece,
                    bad_blocks: bad_missing_blocks,
                });
            }
            v2_bad_blocks = Some(bad_missing_blocks);
        }
        if any_missing_for_v1 && needs_v1 && !needs_v2 {
            return Ok(VerifyResult::V1Failed(piece));
        }
    }

    // Evaluate BEP 52 v2 SHA-256 verification first for block-level failure isolation.
    if needs_v2 && v2_bad_blocks.is_none() {
        let mut bad_blocks = Vec::new();
        let mut concrete_leaves = Vec::with_capacity(v2_leaves.len());
        for (idx, opt_h) in v2_leaves.iter().enumerate() {
            match opt_h {
                Some(h) => concrete_leaves.push(*h),
                None => {
                    if let Ok(idx_u32) = u32::try_from(idx) {
                        bad_blocks.push(idx_u32);
                    }
                    concrete_leaves.push([0_u8; 32]);
                }
            }
        }

        if let Some(expected_blocks) = &exp.v2_block_hashes {
            for (idx, exp_h) in expected_blocks.iter().enumerate() {
                if let Some(actual_h) = concrete_leaves.get(idx)
                    && actual_h != exp_h
                    && let Ok(idx_u32) = u32::try_from(idx)
                {
                    bad_blocks.push(idx_u32);
                }
            }
        }

        let piece_blocks_per_piece =
            usize::try_from(layout.piece_length.checked_div(block_u32).unwrap_or(1)).unwrap_or(1);
        let pad_to = if exp.v2_single_piece_file {
            v2_blocks_count.max(1).next_power_of_two()
        } else {
            piece_blocks_per_piece
        };
        let computed_root = compute_v2_piece_merkle_root(&concrete_leaves, pad_to);
        let root_mismatch = exp
            .v2_piece_root
            .is_none_or(|expected_root| computed_root != expected_root);

        if !bad_blocks.is_empty() || root_mismatch {
            bad_blocks.sort_unstable();
            bad_blocks.dedup();
            v2_bad_blocks = Some(bad_blocks);
        }
    }

    let v1_passed = if needs_v1 {
        cached_v1.is_some_and(|actual_v1| {
            exp.v1_sha1
                .is_some_and(|expected_v1| actual_v1 == expected_v1)
        })
    } else {
        true
    };

    if needs_v1 && needs_v2 {
        let v2_passed = v2_bad_blocks.is_none();
        if v2_passed != v1_passed {
            return Ok(VerifyResult::HybridHashConflict(piece));
        }
        if let Some(bad_blocks) = v2_bad_blocks {
            return Ok(VerifyResult::V2BlockFailed { piece, bad_blocks });
        }
    } else if let Some(bad_blocks) = v2_bad_blocks {
        return Ok(VerifyResult::V2BlockFailed { piece, bad_blocks });
    } else if needs_v1 && !v1_passed {
        return Ok(VerifyResult::V1Failed(piece));
    }

    state.cache.mark_verified_and_evict_clean(key);
    {
        let mut pre = entry.precomputed.lock();
        pre.v1_pieces.remove(&piece);
        pre.v2_blocks.remove(&piece);
    }
    request_background_flush(state, state.cache.backpressure().low_watermark_blocks());

    if needs_v2 {
        Ok(VerifyResult::V2Passed(piece))
    } else {
        Ok(VerifyResult::V1Passed(piece))
    }
}

struct ReservedSlotGuard<'a> {
    cache: &'a WriteHashCache,
    armed: bool,
}

impl<'a> ReservedSlotGuard<'a> {
    const fn new(cache: &'a WriteHashCache) -> Self {
        Self { cache, armed: true }
    }

    const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ReservedSlotGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.cache.release_reserved_slot(1);
        }
    }
}

struct FlushTaskGuard<'a> {
    cache: &'a WriteHashCache,
    task: Option<FlushPieceTask>,
}

impl<'a> FlushTaskGuard<'a> {
    const fn new(cache: &'a WriteHashCache, task: FlushPieceTask) -> Self {
        Self {
            cache,
            task: Some(task),
        }
    }

    const fn task(&self) -> Option<&FlushPieceTask> {
        self.task.as_ref()
    }

    fn finish(mut self, outcome: Result<(), DiskError>) {
        if let Some(task) = self.task.take() {
            self.cache.finish_flush_task(&task, outcome);
        }
    }
}

impl Drop for FlushTaskGuard<'_> {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            self.cache.abort_flush_task(&task);
        }
    }
}

struct FlushTaskBatchGuard<'a> {
    cache: &'a WriteHashCache,
    tasks: VecDeque<FlushPieceTask>,
}

impl<'a> FlushTaskBatchGuard<'a> {
    fn new(cache: &'a WriteHashCache, tasks: Vec<FlushPieceTask>) -> Self {
        Self {
            cache,
            tasks: VecDeque::from(tasks),
        }
    }

    fn pop_next(&mut self) -> Option<FlushTaskGuard<'a>> {
        self.tasks
            .pop_front()
            .map(|task| FlushTaskGuard::new(self.cache, task))
    }
}

impl Drop for FlushTaskBatchGuard<'_> {
    fn drop(&mut self) {
        while let Some(task) = self.tasks.pop_front() {
            self.cache.abort_flush_task(&task);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::{FileLayoutEntry, PieceHashExpectation};

    fn test_temp_dir(tag: &str) -> std::path::PathBuf {
        let mut dir = std::env::temp_dir();
        let pid = std::process::id();
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        dir.push(format!("diskrete_engine_test_{tag}_{pid}_{nonce}"));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        dir
    }

    fn one_piece_engine(tag: &str, torrent: TorrentId) -> (BtDiskEngine, std::path::PathBuf) {
        let dir = test_temp_dir(tag);
        let save_path = dir.to_string_lossy().into_owned();
        let cfg = DiskConfig {
            cache_size_bytes: 16 * BLOCK_SIZE,
            max_freelist_bytes: 8 * BLOCK_SIZE,
            io_threads: 2,
            hash_threads: 1,
            probe_io_uring: false,
            ..DiskConfig::default()
        };
        let engine = BtDiskEngine::new(cfg);
        let layout = TorrentStorageLayout::try_new(
            torrent,
            save_path,
            32_768,
            TorrentHashMode::V1,
            vec![FileLayoutEntry {
                rel_path: "data.bin".to_owned(),
                len: 65_536,
                is_pad: false,
                priority: 4,
            }],
            vec![
                PieceHashExpectation {
                    v1_sha1: None,
                    v2_piece_root: None,
                    v2_block_hashes: None,
                    v2_data_len: None,
                    v2_single_piece_file: false,
                };
                2
            ],
        )
        .unwrap_or_else(|e| panic!("layout: {e}"));
        engine
            .register_torrent(layout)
            .unwrap_or_else(|e| panic!("register: {e}"));
        (engine, dir)
    }

    #[tokio::test]
    async fn concurrent_dirty_flush_piece_and_flush_torrent_never_deadlock() {
        let torrent = TorrentId(42);
        let (engine, dir) = one_piece_engine("concurrent_flush", torrent);

        let mut blk_arc = engine
            .try_allocate_write_block()
            .unwrap_or_else(|| panic!("alloc block"));
        if let Some(inner) = Arc::get_mut(&mut blk_arc) {
            inner.as_mut_slice().fill(0xAA);
        }
        let blk_u32 = u32::try_from(BLOCK_SIZE).unwrap_or(16_384);

        engine
            .write_block(
                BlockRef {
                    torrent,
                    piece: 0,
                    offset: 0,
                    len: blk_u32,
                },
                Arc::clone(&blk_arc),
            )
            .await
            .unwrap_or_else(|e| panic!("write p0b0: {e}"));

        // Hammer concurrent flush_piece + dirty overwrite + flush_torrent across 32 rounds.
        for round in 0..32_u8 {
            let mut b2 = engine
                .try_allocate_write_block()
                .unwrap_or_else(|| panic!("alloc b2"));
            if let Some(inner) = Arc::get_mut(&mut b2) {
                inner.as_mut_slice().fill(round);
            }
            let f1 = engine.flush_piece(torrent, 0);
            let f2 = engine.flush_piece(torrent, 0);
            let f3 = engine.flush_torrent(torrent);
            let w = engine.write_block(
                BlockRef {
                    torrent,
                    piece: 0,
                    offset: blk_u32,
                    len: blk_u32,
                },
                b2,
            );
            let (r1, r2, r3, rw) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(f1, f2, f3, w)
            })
            .await
            .unwrap_or_else(|_| panic!("concurrent flush deadlocked on round {round}"));
            assert!(r1.is_ok() && r2.is_ok() && r3.is_ok() && rw.is_ok());
        }

        // Verify short middle block is rejected deterministically.
        let Err(short_err) = engine
            .write_block(
                BlockRef {
                    torrent,
                    piece: 1,
                    offset: 0,
                    len: 100,
                },
                blk_arc,
            )
            .await
        else {
            panic!("undersized non-tail block must fail closed");
        };
        assert_eq!(short_err, DiskError::InvalidOffset);

        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cancelled_write_block_on_fence_releases_reserved_slot() {
        let torrent = TorrentId(43);
        let (engine, dir) = one_piece_engine("cancelled_fence", torrent);
        let entry = engine
            .get_torrent(torrent)
            .unwrap_or_else(|e| panic!("entry: {e}"));

        // Hold exclusive write fence so `write_block` suspends AFTER reserving a cache slot.
        let write_fence = entry.fence.write().await;
        let blk = engine
            .try_allocate_write_block()
            .unwrap_or_else(|| panic!("alloc block"));
        let blk_u32 = u32::try_from(BLOCK_SIZE).unwrap_or(16_384);

        let mut fut = engine.write_block(
            BlockRef {
                torrent,
                piece: 0,
                offset: 0,
                len: blk_u32,
            },
            blk,
        );
        // Poll once until `entry.fence.read().await` yields Pending; slot is now reserved.
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        assert_eq!(engine.detailed_stats().buffered_blocks, 1);

        // Drop the future while cancelled on the fence -> ReservedSlotGuard must release slot.
        drop(fut);
        drop(write_fence);
        assert_eq!(engine.detailed_stats().buffered_blocks, 0);

        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn arc_cow_layout_eliminates_10k_file_snapshot_clone_and_preserves_cow_isolation() {
        use crate::layout::{FileLayoutEntry, PieceHashExpectation};

        let files: Vec<FileLayoutEntry> = (0..10_000_u32)
            .map(|i| FileLayoutEntry {
                rel_path: format!("dir_{}/file_{i:05}.bin", i % 100),
                len: 81_920,
                is_pad: false,
                priority: 1,
            })
            .collect();
        let expectations: Vec<PieceHashExpectation> = (0..50_000_u32)
            .map(|i| PieceHashExpectation {
                v1_sha1: Some([u8::try_from(i % 251).unwrap_or(0); 20]),
                ..PieceHashExpectation::default()
            })
            .collect();
        let big_layout = TorrentStorageLayout::try_new(
            TorrentId(9001),
            "unused".to_owned(),
            16_384,
            TorrentHashMode::V1,
            files,
            expectations,
        )
        .unwrap_or_else(|e| panic!("try_new: {e}"));

        let entry = TorrentEntry::new(big_layout);

        // Micro-measurement: compare full TorrentStorageLayout::clone() vs Arc::clone(&*read()) x1000.
        let baseline_start = std::time::Instant::now();
        let baseline_guard = entry.layout.read();
        let mut sink_len = 0_usize;
        for _ in 0..1_000 {
            let cloned = (**baseline_guard).clone();
            sink_len = sink_len.wrapping_add(cloned.files.len());
        }
        let full_clone_ms = baseline_start.elapsed().as_secs_f64().mul_add(1_000.0, 0.0);
        drop(baseline_guard);

        let cow_start = std::time::Instant::now();
        for _ in 0..1_000 {
            let snap = Arc::clone(&*entry.layout.read());
            sink_len = sink_len.wrapping_add(snap.files.len());
        }
        let arc_cow_ms = cow_start.elapsed().as_secs_f64().mul_add(1_000.0, 0.0);
        assert!(sink_len > 0);
        eprintln!(
            "[PERF-05 bt-disk 10k-file/50k-piece layout x1000] full_clone_ms={full_clone_ms:.2} arc_cow_ms={arc_cow_ms:.4}"
        );

        // Snapshot taken before mutation stays isolated when Arc::make_mut modifies a copy.
        let snap_before = Arc::clone(&*entry.layout.read());
        assert_eq!(snap_before.files.first().map(|f| f.priority), Some(1));
        {
            let mut write_guard = entry.layout.write();
            let mut_layout = Arc::make_mut(&mut *write_guard);
            assert!(mut_layout.set_file_priority(0, 0).is_ok());
        }
        let snap_after = Arc::clone(&*entry.layout.read());
        assert!(!Arc::ptr_eq(&snap_before, &snap_after));
        assert_eq!(snap_before.files.first().map(|f| f.priority), Some(1));
        assert_eq!(snap_after.files.first().map(|f| f.priority), Some(0));
    }

    #[test]
    fn try_allocate_mut_block_returns_none_when_exhausted_without_blocking() {
        let dir = test_temp_dir("try_alloc_mut");
        let cfg = DiskConfig {
            cache_size_bytes: 2 * BLOCK_SIZE,
            max_freelist_bytes: 2 * BLOCK_SIZE,
            io_threads: 1,
            hash_threads: 1,
            probe_io_uring: false,
            ..DiskConfig::default()
        };
        let engine = BtDiskEngine::new(cfg);

        let mut b1 = engine
            .try_allocate_mut_block()
            .unwrap_or_else(|| panic!("first slab"));
        if let Some(first) = b1.as_mut_slice().first_mut() {
            *first = 0xAB;
        }
        let b2 = engine
            .try_allocate_mut_block()
            .unwrap_or_else(|| panic!("second slab"));
        assert!(
            engine.try_allocate_mut_block().is_none(),
            "exhausted slab pool must return None without blocking"
        );

        drop(b2);
        let b3 = engine
            .try_allocate_mut_block()
            .unwrap_or_else(|| panic!("recycled slab after drop"));
        drop((b1, b3));
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn precomputed_v2_blocks_skipped_for_v1_and_pruned_on_verify() {
        use sha1::{Digest as _, Sha1};
        use sha2::Sha256;

        let dir = test_temp_dir("c2_prune");
        let save_path = dir.to_string_lossy().into_owned();
        let engine = BtDiskEngine::new(DiskConfig {
            cache_size_bytes: 16 * BLOCK_SIZE,
            max_freelist_bytes: 8 * BLOCK_SIZE,
            io_threads: 1,
            hash_threads: 1,
            probe_io_uring: false,
            ..DiskConfig::default()
        });

        let piece_len_usize = BLOCK_SIZE.saturating_mul(2);
        let piece_len_u32 = u32::try_from(piece_len_usize).unwrap_or(32_768);
        let blk_u32 = u32::try_from(BLOCK_SIZE).unwrap_or(16_384);
        let data = vec![0x5A_u8; piece_len_usize];
        let v1_sha1: [u8; 20] = Sha1::digest(&data).into();

        // 1. Pure V1 torrent must NEVER allocate `v2_blocks`, and `v1_pieces` drops to 0 on pass.
        let tid_v1 = TorrentId(801);
        let layout_v1 = TorrentStorageLayout::new_v1(
            tid_v1,
            save_path.clone(),
            piece_len_u32,
            vec![FileLayoutEntry {
                rel_path: "v1_only.bin".to_owned(),
                len: u64::from(piece_len_u32),
                is_pad: false,
                priority: 1,
            }],
            vec![v1_sha1],
        )
        .unwrap_or_else(|e| panic!("v1 layout: {e}"));
        engine
            .register_torrent(layout_v1)
            .unwrap_or_else(|e| panic!("register v1: {e}"));

        for b in 0..2_u32 {
            let mut blk = engine
                .try_allocate_mut_block()
                .unwrap_or_else(|| panic!("alloc"));
            blk.as_mut_slice().fill(0x5A);
            engine
                .write_block(
                    BlockRef {
                        torrent: tid_v1,
                        piece: 0,
                        offset: b.saturating_mul(blk_u32),
                        len: blk_u32,
                    },
                    Arc::new(blk),
                )
                .await
                .unwrap_or_else(|e| panic!("write v1: {e}"));
        }

        let entry_v1 = engine
            .get_torrent(tid_v1)
            .unwrap_or_else(|e| panic!("entry v1: {e}"));
        assert!(
            entry_v1.precomputed.lock().v2_blocks.is_empty(),
            "v1 torrent must never allocate PrecomputedHashes::v2_blocks"
        );

        assert_eq!(
            engine
                .verify_piece(tid_v1, 0)
                .await
                .unwrap_or_else(|e| panic!("verify v1: {e}")),
            VerifyResult::V1Passed(0)
        );
        {
            let pre = entry_v1.precomputed.lock();
            assert_eq!(pre.v1_pieces.len(), 0);
            assert_eq!(pre.v2_blocks.len(), 0);
        }

        // 2. V2 torrent allocates `v2_blocks` during write, then prunes to 0 on verification pass.
        let tid_v2 = TorrentId(802);
        let b_hashes: Vec<[u8; 32]> = data
            .chunks(BLOCK_SIZE)
            .map(|c| Sha256::digest(c).into())
            .collect();
        let v2_root = compute_v2_piece_merkle_root(&b_hashes, 2);
        let layout_v2 = TorrentStorageLayout::new_v2(
            tid_v2,
            save_path,
            piece_len_u32,
            vec![FileLayoutEntry {
                rel_path: "v2_only.bin".to_owned(),
                len: u64::from(piece_len_u32),
                is_pad: false,
                priority: 1,
            }],
            vec![PieceHashExpectation {
                v1_sha1: None,
                v2_piece_root: Some(v2_root),
                v2_block_hashes: Some(b_hashes),
                v2_data_len: Some(piece_len_u32),
                v2_single_piece_file: true,
            }],
        )
        .unwrap_or_else(|e| panic!("v2 layout: {e}"));
        engine
            .register_torrent(layout_v2)
            .unwrap_or_else(|e| panic!("register v2: {e}"));

        for b in 0..2_u32 {
            let mut blk = engine
                .try_allocate_mut_block()
                .unwrap_or_else(|| panic!("alloc v2"));
            blk.as_mut_slice().fill(0x5A);
            engine
                .write_block(
                    BlockRef {
                        torrent: tid_v2,
                        piece: 0,
                        offset: b.saturating_mul(blk_u32),
                        len: blk_u32,
                    },
                    Arc::new(blk),
                )
                .await
                .unwrap_or_else(|e| panic!("write v2: {e}"));
        }

        let entry_v2 = engine
            .get_torrent(tid_v2)
            .unwrap_or_else(|e| panic!("entry v2: {e}"));
        assert_eq!(entry_v2.precomputed.lock().v2_blocks.len(), 1);

        assert_eq!(
            engine
                .verify_piece(tid_v2, 0)
                .await
                .unwrap_or_else(|e| panic!("verify v2: {e}")),
            VerifyResult::V2Passed(0)
        );
        {
            let pre = entry_v2.precomputed.lock();
            assert_eq!(pre.v1_pieces.len(), 0);
            assert_eq!(pre.v2_blocks.len(), 0);
        }

        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
