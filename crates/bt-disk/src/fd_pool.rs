//! Bounded LRU open-FD pool with `in_flight_opens` deduplication,
//! RO->RW close-before-reopen upgrade, and off-lock background closing worker.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};

use parking_lot::{Condvar, Mutex};

use bt_metainfo::TorrentId;

use crate::DiskError;

/// Key identifying an open file handle inside `FdPool`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FdKey {
    pub torrent: TorrentId,
    /// File index inside torrent layout (`u32::MAX` reserved for `.parts`).
    pub file_idx: u32,
}

impl FdKey {
    /// Reserved key slot for per-torrent virtual `.parts` storage.
    pub const PART_FILE_IDX: u32 = u32::MAX;
}

/// Access mode for pooled file handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenMode {
    ReadOnly,
    ReadWrite,
}

#[derive(Debug)]
struct PoolEntry {
    file: Arc<File>,
    mode: OpenMode,
    stamp: u64,
}

type OpenOutcome = Result<(Arc<File>, OpenMode), DiskError>;

#[derive(Debug)]
struct InFlightWaiter {
    state: Mutex<Option<OpenOutcome>>,
    cv: Condvar,
}

impl InFlightWaiter {
    fn new() -> Self {
        Self {
            state: Mutex::new(None),
            cv: Condvar::new(),
        }
    }

    fn finish(&self, outcome: Result<(Arc<File>, OpenMode), DiskError>) {
        let mut guard = self.state.lock();
        *guard = Some(outcome);
        self.cv.notify_all();
    }

    fn wait(&self) -> Result<(Arc<File>, OpenMode), DiskError> {
        let mut guard = self.state.lock();
        loop {
            if let Some(res) = guard.as_ref() {
                return res.clone();
            }
            self.cv.wait(&mut guard);
        }
    }
}

#[derive(Debug)]
struct InFlightEntry {
    open_epoch: u64,
    waiter: Arc<InFlightWaiter>,
}

#[derive(Debug)]
struct FdPoolInner {
    max_open_fds: usize,
    next_stamp: u64,
    entries: HashMap<FdKey, PoolEntry>,
    lru: VecDeque<(FdKey, u64)>,
    in_flight: HashMap<FdKey, InFlightEntry>,
    close_epochs: HashMap<TorrentId, u64>,
}

struct LeaderGuard<'a> {
    pool: &'a FdPool,
    key: FdKey,
    waiter: Arc<InFlightWaiter>,
    completed: bool,
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            {
                let mut inner = self.pool.inner.lock();
                if inner
                    .in_flight
                    .get(&self.key)
                    .is_some_and(|e| Arc::ptr_eq(&e.waiter, &self.waiter))
                {
                    inner.in_flight.remove(&self.key);
                }
                self.pool.in_flight_drain_cv.notify_all();
            }
            self.waiter.finish(Err(DiskError::Io {
                kind: std::io::ErrorKind::Other,
                message: "file open aborted due to panic".to_owned(),
            }));
        }
    }
}

enum CloserCommand {
    CloseFile(Arc<File>),
    Barrier(SyncSender<()>),
    Shutdown,
}

/// Telemetry counters for `FdPool`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FdPoolStats {
    pub open_fds: usize,
    pub max_open_fds: usize,
    pub evictions: u64,
    pub ro_to_rw_upgrades: u64,
    pub in_flight_dedups: u64,
}

/// Bounded LRU open file-descriptor pool with off-lock handle closing.
#[derive(Debug)]
pub struct FdPool {
    inner: Mutex<FdPoolInner>,
    in_flight_drain_cv: Condvar,
    closer_tx: mpsc::Sender<CloserCommand>,
    closer_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    shutdown: AtomicBool,
    evictions: AtomicU64,
    ro_to_rw_upgrades: AtomicU64,
    in_flight_dedups: AtomicU64,
}

impl FdPool {
    /// Creates a new LRU FD pool with capacity `max_open_fds` (default `256`).
    #[must_use]
    pub fn new(max_open_fds: usize) -> Self {
        let cap = max_open_fds.max(1);
        let (closer_tx, closer_rx) = mpsc::channel::<CloserCommand>();
        let join = std::thread::Builder::new()
            .name("bt-disk-fd-closer".to_owned())
            .spawn(move || {
                while let Ok(cmd) = closer_rx.recv() {
                    match cmd {
                        CloserCommand::CloseFile(file) => {
                            drop(file);
                        }
                        CloserCommand::Barrier(ack) => {
                            let _ = ack.send(());
                        }
                        CloserCommand::Shutdown => break,
                    }
                }
            })
            .ok();

        Self {
            inner: Mutex::new(FdPoolInner {
                max_open_fds: cap,
                next_stamp: 1,
                entries: HashMap::new(),
                lru: VecDeque::new(),
                in_flight: HashMap::new(),
                close_epochs: HashMap::new(),
            }),
            in_flight_drain_cv: Condvar::new(),
            closer_tx,
            closer_thread: Mutex::new(join),
            shutdown: AtomicBool::new(false),
            evictions: AtomicU64::new(0),
            ro_to_rw_upgrades: AtomicU64::new(0),
            in_flight_dedups: AtomicU64::new(0),
        }
    }

    /// Returns a snapshot of `FdPool` metrics.
    #[must_use]
    pub fn stats(&self) -> FdPoolStats {
        let inner = self.inner.lock();
        FdPoolStats {
            open_fds: inner.entries.len(),
            max_open_fds: inner.max_open_fds,
            evictions: self.evictions.load(Ordering::Relaxed),
            ro_to_rw_upgrades: self.ro_to_rw_upgrades.load(Ordering::Relaxed),
            in_flight_dedups: self.in_flight_dedups.load(Ordering::Relaxed),
        }
    }

    /// Returns the number of currently cached open handles.
    #[must_use]
    pub fn open_count(&self) -> usize {
        self.inner.lock().entries.len()
    }

    /// Returns the current close epoch for `torrent` (used by conformance tests).
    #[doc(hidden)]
    #[must_use]
    pub fn close_epoch(&self, torrent: TorrentId) -> u64 {
        self.inner
            .lock()
            .close_epochs
            .get(&torrent)
            .copied()
            .unwrap_or(0)
    }

    /// Acquires a pooled handle for `key` at `requested_mode`, deduplicating concurrent opens
    /// and closing RO handles before reopening RW.
    pub fn get_or_open<F>(
        &self,
        key: FdKey,
        requested_mode: OpenMode,
        opener: F,
    ) -> Result<Arc<File>, DiskError>
    where
        F: FnMut(OpenMode) -> Result<File, DiskError>,
    {
        let mut opener = opener;
        loop {
            let mut deferred_close: Option<Arc<File>> = None;
            let (waiter, leader_epoch) = {
                let mut inner = self.inner.lock();
                if let Some(existing) = inner.entries.get(&key) {
                    if existing.mode == OpenMode::ReadWrite || requested_mode == OpenMode::ReadOnly
                    {
                        let file = Arc::clone(&existing.file);
                        let stamp = inner.next_stamp;
                        inner.next_stamp = inner.next_stamp.saturating_add(1);
                        if let Some(entry_mut) = inner.entries.get_mut(&key) {
                            entry_mut.stamp = stamp;
                        }
                        inner.lru.push_back((key, stamp));
                        Self::compact_lru_if_needed(&mut inner);
                        return Ok(file);
                    }
                    // Upgrade RO -> RW: remove RO handle from pool first so it closes BEFORE RW open.
                    if let Some(removed) = inner.entries.remove(&key) {
                        self.ro_to_rw_upgrades.fetch_add(1, Ordering::Relaxed);
                        deferred_close = Some(removed.file);
                    }
                }

                if let Some(in_flight) = inner.in_flight.get(&key) {
                    self.in_flight_dedups.fetch_add(1, Ordering::Relaxed);
                    (Arc::clone(&in_flight.waiter), None)
                } else {
                    let open_epoch = inner.close_epochs.get(&key.torrent).copied().unwrap_or(0);
                    let w = Arc::new(InFlightWaiter::new());
                    inner.in_flight.insert(
                        key,
                        InFlightEntry {
                            open_epoch,
                            waiter: Arc::clone(&w),
                        },
                    );
                    (w, Some(open_epoch))
                }
            };

            let Some(open_epoch) = leader_epoch else {
                let (file, opened_mode) = waiter.wait()?;
                if opened_mode == OpenMode::ReadWrite || requested_mode == OpenMode::ReadOnly {
                    return Ok(file);
                }
                // Waiter got RO while we need RW -> loop and perform clean RO->RW upgrade.
                continue;
            };

            let mut leader_guard = LeaderGuard {
                pool: self,
                key,
                waiter: Arc::clone(&waiter),
                completed: false,
            };

            // Drop/close the previous RO handle outside the mutex BEFORE calling `opener`.
            if let Some(ro_file) = deferred_close {
                // Wait briefly if another thread holds a transient `Arc` clone from an active syscall.
                let mut spins = 0_u32;
                while Arc::strong_count(&ro_file) > 1 && spins < 1_000 {
                    std::thread::yield_now();
                    spins = spins.saturating_add(1);
                }
                drop(ro_file);
            }

            // Leader performs the actual open off-lock.
            let open_res = opener(requested_mode).map(Arc::new);
            let mut to_close_async: Vec<Arc<File>> = Vec::new();
            let final_res = {
                let mut inner = self.inner.lock();
                let cur_epoch = inner.close_epochs.get(&key.torrent).copied().unwrap_or(0);
                let res = match open_res {
                    Ok(file_arc) if cur_epoch != open_epoch => {
                        // A `close_torrent_fds_sync` occurred while `opener` ran off-lock.
                        // Enqueue the close before removing `in_flight` and waking drain waiters
                        // so `flush_closer_queue()` is strictly ordered after this close.
                        if let Err(mpsc::SendError(CloserCommand::CloseFile(f))) =
                            self.closer_tx.send(CloserCommand::CloseFile(file_arc))
                        {
                            drop(f);
                        }
                        Err(DiskError::Io {
                            kind: std::io::ErrorKind::Interrupted,
                            message: "torrent file handles closed during open".to_owned(),
                        })
                    }
                    Ok(file_arc) => {
                        let stamp = inner.next_stamp;
                        inner.next_stamp = inner.next_stamp.saturating_add(1);
                        while inner.entries.len() >= inner.max_open_fds {
                            if let Some(evicted) = Self::evict_oldest_locked(&mut inner) {
                                self.evictions.fetch_add(1, Ordering::Relaxed);
                                to_close_async.push(evicted);
                            } else {
                                break;
                            }
                        }
                        if let Some(prev) = inner.entries.insert(
                            key,
                            PoolEntry {
                                file: Arc::clone(&file_arc),
                                mode: requested_mode,
                                stamp,
                            },
                        ) {
                            to_close_async.push(prev.file);
                        }
                        inner.lru.push_back((key, stamp));
                        Self::compact_lru_if_needed(&mut inner);
                        Ok((file_arc, requested_mode))
                    }
                    Err(err) => Err(err),
                };
                if inner
                    .in_flight
                    .get(&key)
                    .is_some_and(|e| Arc::ptr_eq(&e.waiter, &waiter))
                {
                    inner.in_flight.remove(&key);
                }
                self.in_flight_drain_cv.notify_all();
                res
            };

            // Close any evicted FDs via the dedicated off-lock closer worker.
            for evicted in to_close_async {
                self.enqueue_close(evicted);
            }

            waiter.finish(final_res.clone());
            leader_guard.completed = true;
            return final_res.map(|(f, _)| f);
        }
    }

    /// Evicts a single key if cached and closes it via the closer worker.
    pub fn invalidate_file(&self, key: FdKey) {
        let removed = self.inner.lock().entries.remove(&key);
        if let Some(entry) = removed {
            self.enqueue_close(entry.file);
        }
    }

    /// Evicts and synchronously closes all open FDs for `torrent` (required before delete/move on Windows).
    pub fn close_torrent_fds_sync(&self, torrent: TorrentId) {
        let removed: Vec<Arc<File>> = {
            let mut inner = self.inner.lock();
            let target_epoch = {
                let epoch = inner.close_epochs.entry(torrent).or_insert(0);
                *epoch = epoch.saturating_add(1);
                *epoch
            };
            let keys: Vec<FdKey> = inner
                .entries
                .keys()
                .filter(|k| k.torrent == torrent)
                .copied()
                .collect();
            let mut files = Vec::with_capacity(keys.len());
            for k in keys {
                if let Some(entry) = inner.entries.remove(&k) {
                    files.push(entry.file);
                }
            }
            while inner
                .in_flight
                .iter()
                .any(|(k, e)| k.torrent == torrent && e.open_epoch < target_epoch)
            {
                self.in_flight_drain_cv.wait(&mut inner);
            }
            files
        };

        for file in removed {
            self.enqueue_close(file);
        }
        self.flush_closer_queue();
    }

    /// Waits for all previously enqueued closes on the off-lock closer worker to finish.
    pub fn flush_closer_queue(&self) {
        if self.shutdown.load(Ordering::Acquire) {
            return;
        }
        let (tx, rx) = mpsc::sync_channel(1);
        if self.closer_tx.send(CloserCommand::Barrier(tx)).is_ok() {
            let _ = rx.recv();
        }
    }

    fn enqueue_close(&self, file: Arc<File>) {
        if self.closer_tx.send(CloserCommand::CloseFile(file)).is_err() {
            // Fallback drop off-lock if closer already stopped.
        }
    }

    fn evict_oldest_locked(inner: &mut FdPoolInner) -> Option<Arc<File>> {
        while let Some((candidate_key, stamp)) = inner.lru.pop_front() {
            if let Some(entry) = inner.entries.get(&candidate_key)
                && entry.stamp == stamp
                && let Some(removed) = inner.entries.remove(&candidate_key)
            {
                return Some(removed.file);
            }
        }
        if let Some(any_key) = inner.entries.keys().next().copied() {
            return inner.entries.remove(&any_key).map(|e| e.file);
        }
        None
    }

    fn compact_lru_if_needed(inner: &mut FdPoolInner) {
        let cap = inner.max_open_fds.saturating_mul(4).max(64);
        if inner.lru.len() <= cap {
            return;
        }
        let mut active: Vec<(FdKey, u64)> =
            inner.entries.iter().map(|(&k, e)| (k, e.stamp)).collect();
        active.sort_by_key(|&(_, stamp)| stamp);
        inner.lru.clear();
        inner.lru.extend(active);
    }

    /// Drains all open FDs and shuts down the background closer worker.
    pub fn shutdown(&self) {
        if self.shutdown.swap(true, Ordering::AcqRel) {
            return;
        }
        let remaining: Vec<Arc<File>> = {
            let mut inner = self.inner.lock();
            inner.lru.clear();
            inner.entries.drain().map(|(_, e)| e.file).collect()
        };
        for f in remaining {
            drop(f);
        }
        let _ = self.closer_tx.send(CloserCommand::Shutdown);
        if let Some(handle) = self.closer_thread.lock().take() {
            let _ = handle.join();
        }
    }
}

impl Drop for FdPool {
    fn drop(&mut self) {
        self.shutdown();
    }
}
