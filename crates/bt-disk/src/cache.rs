//! 64-shard write-staging and in-RAM incremental SHA-1 / BEP 52 SHA-256 cache.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::Mutex;
use sha1::{Digest, Sha1};
use sha2::Sha256;
use tokio::sync::Notify;

use bt_metainfo::TorrentId;

use crate::slab::{BackpressureState, PooledBlock, ReserveOutcome};
use crate::{BLOCK_SIZE, DiskError};

/// Number of cache shards partitioned by hashing `(TorrentId, PieceIndex)`.
pub const CACHE_SHARDS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct PieceKey {
    pub torrent: TorrentId,
    pub piece: u32,
}

#[derive(Clone, Debug)]
struct CachedBlock {
    data: Arc<PooledBlock>,
    valid_len: u32,
    dirty: bool,
    seq: u64,
}

#[derive(Debug)]
struct CachedPiece {
    epoch: u64,
    blocks_in_piece: u32,
    needs_v1: bool,
    needs_v2: bool,
    v2_data_len: u32,
    v2_blocks_expected: u32,
    blocks: Vec<Option<CachedBlock>>,
    flushed: Vec<bool>,
    present_count: u32,
    dirty_count: u32,
    force_flush: bool,
    flushing: bool,
    hashing_v1: bool,
    hasher_cursor: u32,
    flushed_cursor: u32,
    v1_gen: u64,
    v1_hasher: Option<Sha1>,
    v1_computed: Option<[u8; 20]>,
    v2_block_hashes: Vec<Option<[u8; 32]>>,
    v2_hashed_count: u32,
    next_seq: u64,
    flush_notify: Arc<Notify>,
    last_flush_error: Option<DiskError>,
}

#[derive(Debug, Default)]
struct CacheShard {
    pieces: HashMap<PieceKey, CachedPiece>,
}

impl CacheShard {
    fn total_dirty_blocks(&self) -> usize {
        self.pieces
            .values()
            .map(|p| usize::try_from(p.dirty_count).unwrap_or(0))
            .sum()
    }
}

/// Snapshot of a block ready for coalesced vectored disk flush.
#[derive(Clone, Debug)]
pub(crate) struct FlushBlockSnapshot {
    pub block_idx: u32,
    pub data: Arc<PooledBlock>,
    pub valid_len: u32,
    pub seq: u64,
}

/// Batch of blocks belonging to one piece selected for flushing.
#[derive(Clone, Debug)]
pub(crate) struct FlushPieceTask {
    pub key: PieceKey,
    pub epoch: u64,
    pub evict_unhashed: bool,
    pub blocks: Vec<FlushBlockSnapshot>,
}

/// Summary outcome after inserting a block into the 64-shard cache.
#[derive(Clone, Copy, Debug)]
pub(crate) struct InsertReport {
    pub should_flush: bool,
    pub kick_v1: bool,
    pub v2_len: Option<u32>,
    pub block_seq: u64,
}

/// Metadata required when inserting a block into a piece cache entry.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PieceCacheSpec {
    pub epoch: u64,
    pub blocks_in_piece: u32,
    pub needs_v1: bool,
    pub needs_v2: bool,
    pub v2_data_len: u32,
}

/// Lock-sharded write-staging & incremental in-RAM hash cache.
#[derive(Debug)]
pub(crate) struct WriteHashCache {
    shards: Vec<Mutex<CacheShard>>,
    occupied_shard_mask: AtomicU64,
    backpressure: BackpressureState,
}

impl WriteHashCache {
    pub(crate) fn new(cache_size_bytes: usize) -> Self {
        let mut shards = Vec::with_capacity(CACHE_SHARDS);
        for _ in 0..CACHE_SHARDS {
            shards.push(Mutex::new(CacheShard::default()));
        }
        Self {
            shards,
            occupied_shard_mask: AtomicU64::new(0),
            backpressure: BackpressureState::new(cache_size_bytes),
        }
    }

    pub(crate) fn shard_index(torrent: TorrentId, piece: u32) -> usize {
        let mut h = torrent.0 ^ (u64::from(piece).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        h = (h ^ (h >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        h = (h ^ (h >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        usize::try_from((h ^ (h >> 31)) & 63).unwrap_or(0)
    }

    fn shard(&self, torrent: TorrentId, piece: u32) -> Option<(usize, &Mutex<CacheShard>)> {
        let idx = Self::shard_index(torrent, piece);
        self.shards
            .get(idx)
            .or_else(|| self.shards.first())
            .map(|s| (idx, s))
    }

    fn update_shard_bit(&self, idx: usize, has_entries: bool) {
        let bit = 1_u64
            .checked_shl(u32::try_from(idx).unwrap_or(0))
            .unwrap_or(0);
        if has_entries {
            self.occupied_shard_mask.fetch_or(bit, Ordering::Release);
        } else {
            self.occupied_shard_mask.fetch_and(!bit, Ordering::Release);
        }
    }

    pub(crate) const fn backpressure(&self) -> &BackpressureState {
        &self.backpressure
    }

    pub(crate) fn buffered_blocks(&self) -> u64 {
        self.backpressure.buffered_blocks()
    }

    pub(crate) fn dirty_blocks_count(&self) -> usize {
        let mut mask = self.occupied_shard_mask.load(Ordering::Acquire);
        let mut total = 0_usize;
        while mask != 0 {
            let idx = usize::try_from(mask.trailing_zeros()).unwrap_or(0);
            mask &= mask.saturating_sub(1);
            if let Some(shard) = self.shards.get(idx) {
                total = total.saturating_add(shard.lock().total_dirty_blocks());
            }
        }
        total
    }

    pub(crate) fn try_reserve_slot(&self) -> ReserveOutcome {
        self.backpressure.try_reserve()
    }

    pub(crate) fn release_reserved_slot(&self, count: u64) {
        self.backpressure.release(count);
    }

    /// Inserts a block whose slot was already reserved via `BackpressureState`.
    pub(crate) fn insert_reserved_block(
        &self,
        key: PieceKey,
        block_idx: u32,
        valid_len: u32,
        data: Arc<PooledBlock>,
        spec: PieceCacheSpec,
        should_flush_hint: bool,
    ) -> Result<InsertReport, DiskError> {
        let block_usize = usize::try_from(block_idx).map_err(|_| DiskError::InvalidOffset)?;
        let total_blocks_usize =
            usize::try_from(spec.blocks_in_piece).map_err(|_| DiskError::InvalidOffset)?;
        if block_usize >= total_blocks_usize {
            return Err(DiskError::InvalidOffset);
        }

        let block_u32 = u32::try_from(BLOCK_SIZE).unwrap_or(16_384);
        let v2_blocks_expected = if spec.needs_v2 && spec.v2_data_len > 0 {
            spec.v2_data_len.div_ceil(block_u32)
        } else {
            0
        };

        let Some((shard_idx, shard_mtx)) = self.shard(key.torrent, key.piece) else {
            return Err(DiskError::InvalidOffset);
        };
        let mut duplicate_release = 0_u64;
        let kick_v1;
        let v2_len;
        let block_seq;

        {
            let mut shard = shard_mtx.lock();
            if let Some(existing_entry) = shard.pieces.get(&key)
                && existing_entry.epoch != spec.epoch
            {
                duplicate_release =
                    duplicate_release.saturating_add(u64::from(existing_entry.present_count));
                shard.pieces.remove(&key);
            }

            let piece_entry = shard.pieces.entry(key).or_insert_with(|| CachedPiece {
                epoch: spec.epoch,
                blocks_in_piece: spec.blocks_in_piece,
                needs_v1: spec.needs_v1,
                needs_v2: spec.needs_v2,
                v2_data_len: spec.v2_data_len,
                v2_blocks_expected,
                blocks: vec![None; total_blocks_usize],
                flushed: vec![false; total_blocks_usize],
                present_count: 0,
                dirty_count: 0,
                force_flush: false,
                flushing: false,
                hashing_v1: false,
                hasher_cursor: 0,
                flushed_cursor: 0,
                v1_gen: 1,
                v1_hasher: if spec.needs_v1 {
                    Some(Sha1::new())
                } else {
                    None
                },
                v1_computed: None,
                v2_block_hashes: if spec.needs_v2 {
                    vec![None; usize::try_from(v2_blocks_expected).unwrap_or(0)]
                } else {
                    Vec::new()
                },
                v2_hashed_count: 0,
                next_seq: 1,
                flush_notify: Arc::new(Notify::new()),
                last_flush_error: None,
            });

            let seq = piece_entry.next_seq;
            block_seq = seq;
            piece_entry.next_seq = piece_entry.next_seq.saturating_add(1);

            let mut overwrote_existing = false;
            if let Some(slot) = piece_entry.blocks.get_mut(block_usize) {
                match slot.take() {
                    Some(prev) => {
                        overwrote_existing = true;
                        duplicate_release = duplicate_release.saturating_add(1);
                        if !prev.dirty {
                            piece_entry.dirty_count = piece_entry.dirty_count.saturating_add(1);
                        }
                    }
                    None => {
                        piece_entry.present_count = piece_entry.present_count.saturating_add(1);
                        piece_entry.dirty_count = piece_entry.dirty_count.saturating_add(1);
                    }
                }
                *slot = Some(CachedBlock {
                    data,
                    valid_len,
                    dirty: true,
                    seq,
                });
            }
            if block_idx < piece_entry.hasher_cursor
                || (overwrote_existing && piece_entry.hashing_v1)
            {
                piece_entry.hasher_cursor = 0;
                piece_entry.v1_gen = piece_entry.v1_gen.saturating_add(1);
                piece_entry.v1_hasher = if piece_entry.needs_v1 {
                    Some(Sha1::new())
                } else {
                    None
                };
                piece_entry.v1_computed = None;
            }
            if piece_entry.needs_v2
                && let Some(v2_slot) = piece_entry.v2_block_hashes.get_mut(block_usize)
                && v2_slot.take().is_some()
            {
                piece_entry.v2_hashed_count = piece_entry.v2_hashed_count.saturating_sub(1);
            }
            if let Some(f_slot) = piece_entry.flushed.get_mut(block_usize) {
                *f_slot = false;
            }

            if block_idx < piece_entry.flushed_cursor {
                piece_entry.flushed_cursor = block_idx;
            }

            kick_v1 = piece_entry.needs_v1
                && block_idx == piece_entry.hasher_cursor
                && !piece_entry.hashing_v1
                && piece_entry.v1_computed.is_none();

            v2_len = if piece_entry.needs_v2 {
                let block_start = block_idx.saturating_mul(block_u32);
                if block_start < piece_entry.v2_data_len {
                    Some(
                        piece_entry
                            .v2_data_len
                            .saturating_sub(block_start)
                            .min(valid_len),
                    )
                } else {
                    None
                }
            } else {
                None
            };

            self.update_shard_bit(shard_idx, !shard.pieces.is_empty());
        }

        if duplicate_release > 0 {
            self.backpressure.release(duplicate_release);
        }

        Ok(InsertReport {
            should_flush: should_flush_hint || self.backpressure.should_flush().is_some(),
            kick_v1,
            v2_len,
            block_seq,
        })
    }

    /// Reads a cached block lock-free via `Arc::clone`.
    pub(crate) fn get_block(
        &self,
        key: PieceKey,
        block_idx: u32,
    ) -> Option<(Arc<PooledBlock>, u32)> {
        let block_usize = usize::try_from(block_idx).ok()?;
        let (_, shard_mtx) = self.shard(key.torrent, key.piece)?;
        let shard = shard_mtx.lock();
        let piece = shard.pieces.get(&key)?;
        let blk = piece.blocks.get(block_usize)?.as_ref()?;
        Some((Arc::clone(&blk.data), blk.valid_len))
    }

    /// Checks whether a cached precomputed v1 digest exists for `(key, epoch)`.
    pub(crate) fn get_cached_v1(&self, key: PieceKey, epoch: u64) -> Option<[u8; 20]> {
        let (_, shard_mtx) = self.shard(key.torrent, key.piece)?;
        let shard = shard_mtx.lock();
        let piece = shard.pieces.get(&key)?;
        if piece.epoch != epoch {
            return None;
        }
        piece.v1_computed
    }

    /// Snapshots cached v2 block hashes (if any) for `(key, epoch)`.
    pub(crate) fn get_cached_v2_blocks(
        &self,
        key: PieceKey,
        epoch: u64,
    ) -> Option<Vec<Option<[u8; 32]>>> {
        let (_, shard_mtx) = self.shard(key.torrent, key.piece)?;
        let shard = shard_mtx.lock();
        let piece = shard.pieces.get(&key)?;
        if piece.epoch != epoch || !piece.needs_v2 {
            return None;
        }
        Some(piece.v2_block_hashes.clone())
    }

    /// Opportunistically advances the incremental in-RAM SHA-1 hasher for `(key, epoch)`.
    pub(crate) fn advance_v1_hasher(&self, key: PieceKey, expected_epoch: u64) -> Option<[u8; 20]> {
        let (shard_idx, shard_mtx) = self.shard(key.torrent, key.piece)?;

        let (mut hasher, mut start_cursor, start_v1_gen, mut snapshots) = {
            let mut shard = shard_mtx.lock();
            let piece = shard.pieces.get_mut(&key)?;
            if piece.epoch != expected_epoch || !piece.needs_v1 {
                return None;
            }
            if let Some(done) = piece.v1_computed {
                return Some(done);
            }
            if piece.hashing_v1 {
                return None;
            }
            let cursor = piece.hasher_cursor;
            let cursor_usize = usize::try_from(cursor).ok()?;
            piece.blocks.get(cursor_usize).and_then(Option::as_ref)?;
            piece.hashing_v1 = true;
            let v1_gen = piece.v1_gen;
            let h = piece.v1_hasher.take().unwrap_or_else(Sha1::new);
            let snaps = snapshot_contiguous_blocks(piece, cursor_usize);
            (h, cursor, v1_gen, snaps)
        };

        loop {
            for (blk, valid_len) in &snapshots {
                let len_usize = usize::try_from(*valid_len)
                    .unwrap_or(BLOCK_SIZE)
                    .min(BLOCK_SIZE);
                if let Some(slice) = blk.as_slice().get(..len_usize) {
                    hasher.update(slice);
                }
            }
            let advanced = u32::try_from(snapshots.len()).unwrap_or(0);
            let next_cursor = start_cursor.saturating_add(advanced);

            let mut shard = shard_mtx.lock();
            let Some(piece) = shard.pieces.get_mut(&key) else {
                self.update_shard_bit(shard_idx, !shard.pieces.is_empty());
                return None;
            };
            if piece.epoch != expected_epoch
                || piece.v1_gen != start_v1_gen
                || piece.hasher_cursor != start_cursor
            {
                // Piece was rewritten/reset while hashing unlocked; discard stale progress.
                piece.hashing_v1 = false;
                return None;
            }

            piece.hasher_cursor = next_cursor;
            if piece.hasher_cursor == piece.blocks_in_piece {
                let digest: [u8; 20] = hasher.finalize().into();
                piece.v1_computed = Some(digest);
                piece.force_flush = true;
                piece.hashing_v1 = false;
                return Some(digest);
            }

            let next_usize = usize::try_from(next_cursor).unwrap_or(usize::MAX);
            if piece
                .blocks
                .get(next_usize)
                .and_then(Option::as_ref)
                .is_some()
            {
                start_cursor = next_cursor;
                snapshots = snapshot_contiguous_blocks(piece, next_usize);
                continue;
            }

            piece.v1_hasher = Some(hasher);
            piece.hashing_v1 = false;
            return None;
        }
    }

    /// Computes a single 16 KiB BEP 52 SHA-256 block digest off-lock and stores it under `(key, epoch)`.
    pub(crate) fn compute_v2_block(
        &self,
        key: PieceKey,
        block_idx: u32,
        expected_epoch: u64,
        expected_seq: u64,
        v2_len: u32,
        data: Arc<PooledBlock>,
    ) -> Option<[u8; 32]> {
        let len_usize = usize::try_from(v2_len).ok()?.min(BLOCK_SIZE);
        let slice = data.as_slice().get(..len_usize)?;
        let digest: [u8; 32] = Sha256::digest(slice).into();

        let block_usize = usize::try_from(block_idx).ok()?;
        let (_, shard_mtx) = self.shard(key.torrent, key.piece)?;
        let mut shard = shard_mtx.lock();
        let piece = shard.pieces.get_mut(&key)?;
        if piece.epoch != expected_epoch || !piece.needs_v2 {
            return None;
        }
        if let Some(Some(cur)) = piece.blocks.get(block_usize)
            && cur.seq != expected_seq
        {
            return None;
        }
        if let Some(slot) = piece.v2_block_hashes.get_mut(block_usize) {
            if slot.is_none() {
                piece.v2_hashed_count = piece.v2_hashed_count.saturating_add(1);
            }
            *slot = Some(digest);
        }
        if !piece.needs_v1 && piece.v2_hashed_count >= piece.v2_blocks_expected {
            piece.force_flush = true;
        }
        Some(digest)
    }

    /// Marks `key` as force-flush (`Critical`) and returns a snapshot of dirty blocks if not already flushing.
    /// If another thread is currently flushing `key`, returns `Err(Some(notify))`.
    pub(crate) fn prepare_explicit_flush(
        &self,
        key: PieceKey,
    ) -> Result<Option<FlushPieceTask>, Arc<Notify>> {
        let Some((_, shard_mtx)) = self.shard(key.torrent, key.piece) else {
            return Ok(None);
        };
        let mut shard = shard_mtx.lock();
        let Some(piece) = shard.pieces.get_mut(&key) else {
            return Ok(None);
        };
        piece.force_flush = true;
        if piece.flushing {
            return Err(Arc::clone(&piece.flush_notify));
        }
        if piece.dirty_count == 0 {
            return Ok(None);
        }

        let blocks = snapshot_dirty_range(piece, 0, piece.blocks_in_piece);
        if blocks.is_empty() {
            return Ok(None);
        }
        piece.flushing = true;
        Ok(Some(FlushPieceTask {
            key,
            epoch: piece.epoch,
            evict_unhashed: false,
            blocks,
        }))
    }

    /// Returns any stored flush error recorded on `(key)`.
    pub(crate) fn take_flush_error(&self, key: PieceKey) -> Option<DiskError> {
        let (_, shard_mtx) = self.shard(key.torrent, key.piece)?;
        let mut shard = shard_mtx.lock();
        shard
            .pieces
            .get_mut(&key)
            .and_then(|p| p.last_flush_error.take())
    }

    /// Marks piece `force_flush = true` and immediately evicts any already-flushed clean blocks
    /// (called after `verify_piece` passes so verified clean buffers never linger in RAM).
    pub(crate) fn mark_verified_and_evict_clean(&self, key: PieceKey) {
        let Some((shard_idx, shard_mtx)) = self.shard(key.torrent, key.piece) else {
            return;
        };
        let released = {
            let mut shard = shard_mtx.lock();
            let mut rel = 0_u64;
            if let Some(piece) = shard.pieces.get_mut(&key) {
                piece.force_flush = true;
                if !piece.flushing && !piece.hashing_v1 {
                    for slot in &mut piece.blocks {
                        if let Some(blk) = slot.as_ref()
                            && !blk.dirty
                        {
                            *slot = None;
                            piece.present_count = piece.present_count.saturating_sub(1);
                            rel = rel.saturating_add(1);
                        }
                    }
                    if piece.present_count == 0 && piece.last_flush_error.is_none() {
                        shard.pieces.remove(&key);
                    }
                }
            }
            self.update_shard_bit(shard_idx, !shard.pieces.is_empty());
            rel
        };
        if released > 0 {
            self.backpressure.release(released);
        }
    }

    /// Collects flush tasks following the 4-tier `FlushPriority` policy:
    /// 1. `Critical` (force_flush / completed pieces)
    /// 2. `Cheap` (`cheap_to_flush = hasher_cursor - flushed_cursor` descending)
    /// 3. `Normal` (zero-I/O reclamation of clean retained buffers)
    /// 4. `High` (emergency unhashed dirty flush to guarantee forward progress)
    pub(crate) fn collect_flush_tasks(
        &self,
        target_blocks: u64,
        optimistic: bool,
        max_tasks: usize,
    ) -> Vec<FlushPieceTask> {
        let mask = self.occupied_shard_mask.load(Ordering::Acquire);
        if mask == 0 {
            return Vec::new();
        }

        let mut tasks = Vec::new();
        let mut cheap_candidates: Vec<(PieceKey, u32)> = Vec::new();
        let mut clean_reclaim_candidates: Vec<PieceKey> = Vec::new();
        let mut high_candidates: Vec<PieceKey> = Vec::new();

        // Pass 1 (`Critical` — force-flush pieces, always collected even if optimistic).
        let mut scan_mask = mask;
        while scan_mask != 0 {
            let shard_idx = usize::try_from(scan_mask.trailing_zeros()).unwrap_or(0);
            scan_mask &= scan_mask.saturating_sub(1);
            let Some(shard_mtx) = self.shards.get(shard_idx) else {
                continue;
            };
            let mut shard = shard_mtx.lock();
            let keys: Vec<PieceKey> = shard.pieces.keys().copied().collect();
            for key in keys {
                let Some(piece) = shard.pieces.get_mut(&key) else {
                    continue;
                };
                if piece.flushing {
                    continue;
                }
                if piece.force_flush && piece.dirty_count > 0 {
                    let blocks = snapshot_dirty_range(piece, 0, piece.blocks_in_piece);
                    if !blocks.is_empty() {
                        piece.flushing = true;
                        tasks.push(FlushPieceTask {
                            key,
                            epoch: piece.epoch,
                            evict_unhashed: false,
                            blocks,
                        });
                        if tasks.len() >= max_tasks {
                            return tasks;
                        }
                        continue;
                    }
                }
                if !optimistic {
                    let cheap_dirty = if piece.hasher_cursor > piece.flushed_cursor {
                        count_dirty_in_range(piece, piece.flushed_cursor, piece.hasher_cursor)
                    } else {
                        0
                    };
                    if cheap_dirty > 0 {
                        cheap_candidates.push((key, cheap_dirty));
                    }
                    if piece.present_count > piece.dirty_count && !piece.hashing_v1 {
                        clean_reclaim_candidates.push(key);
                    }
                    if piece.dirty_count > cheap_dirty {
                        high_candidates.push(key);
                    }
                }
            }
        }

        if optimistic || self.buffered_blocks() <= target_blocks {
            return tasks;
        }

        // Pass 2 (`Cheap` — descending `cheap_to_flush`).
        cheap_candidates.sort_by_key(|a| std::cmp::Reverse(a.1));
        for (key, _) in cheap_candidates {
            if self.buffered_blocks() <= target_blocks || tasks.len() >= max_tasks {
                break;
            }
            let Some((_, shard_mtx)) = self.shard(key.torrent, key.piece) else {
                continue;
            };
            let mut shard = shard_mtx.lock();
            if let Some(piece) = shard.pieces.get_mut(&key)
                && !piece.flushing
                && piece.dirty_count > 0
            {
                let start = piece.flushed_cursor;
                let end = piece.hasher_cursor;
                let blocks = snapshot_dirty_range(piece, start, end);
                if !blocks.is_empty() {
                    piece.flushing = true;
                    tasks.push(FlushPieceTask {
                        key,
                        epoch: piece.epoch,
                        evict_unhashed: false,
                        blocks,
                    });
                }
            }
        }

        if !tasks.is_empty() || self.buffered_blocks() <= target_blocks {
            return tasks;
        }

        // Pass 3 (`Normal` — Zero-I/O reclamation of clean retained buffers).
        for key in clean_reclaim_candidates {
            if self.buffered_blocks() <= target_blocks {
                return tasks;
            }
            let Some((shard_idx, shard_mtx)) = self.shard(key.torrent, key.piece) else {
                continue;
            };
            let released = {
                let mut shard = shard_mtx.lock();
                let mut rel = 0_u64;
                if let Some(piece) = shard.pieces.get_mut(&key)
                    && !piece.flushing
                    && !piece.hashing_v1
                {
                    for slot in &mut piece.blocks {
                        if let Some(blk) = slot.as_ref()
                            && !blk.dirty
                        {
                            *slot = None;
                            piece.present_count = piece.present_count.saturating_sub(1);
                            rel = rel.saturating_add(1);
                        }
                    }
                    if piece.present_count == 0 {
                        shard.pieces.remove(&key);
                    }
                }
                self.update_shard_bit(shard_idx, !shard.pieces.is_empty());
                rel
            };
            self.backpressure.release(released);
        }

        if self.buffered_blocks() <= target_blocks {
            return tasks;
        }

        // Pass 4 (`High` — Unhashed dirty blocks flushed and evicted immediately to free RAM).
        for key in high_candidates {
            if tasks.len() >= max_tasks {
                break;
            }
            let Some((_, shard_mtx)) = self.shard(key.torrent, key.piece) else {
                continue;
            };
            let mut shard = shard_mtx.lock();
            if let Some(piece) = shard.pieces.get_mut(&key)
                && !piece.flushing
                && piece.dirty_count > 0
            {
                let blocks = snapshot_dirty_range(piece, 0, piece.blocks_in_piece);
                if !blocks.is_empty() {
                    piece.flushing = true;
                    tasks.push(FlushPieceTask {
                        key,
                        epoch: piece.epoch,
                        evict_unhashed: true,
                        blocks,
                    });
                }
            }
        }

        tasks
    }

    /// Collects all dirty blocks belonging to `torrent` (used before `move_storage`).
    pub(crate) fn collect_torrent_flush_tasks(&self, torrent: TorrentId) -> Vec<FlushPieceTask> {
        self.collect_torrent_flush_batch(torrent).0
    }

    /// Collects non-flushing dirty piece tasks for `torrent` plus a `Notify` handle if any piece
    /// of `torrent` is already mid-flush so `flush_torrent` can await in-flight flushes cleanly.
    pub(crate) fn collect_torrent_flush_batch(
        &self,
        torrent: TorrentId,
    ) -> (Vec<FlushPieceTask>, Option<Arc<Notify>>) {
        let mut mask = self.occupied_shard_mask.load(Ordering::Acquire);
        let mut tasks = Vec::new();
        let mut inflight_notify = None;
        while mask != 0 {
            let shard_idx = usize::try_from(mask.trailing_zeros()).unwrap_or(0);
            mask &= mask.saturating_sub(1);
            let Some(shard_mtx) = self.shards.get(shard_idx) else {
                continue;
            };
            let mut shard = shard_mtx.lock();
            let keys: Vec<PieceKey> = shard
                .pieces
                .keys()
                .filter(|k| k.torrent == torrent)
                .copied()
                .collect();
            for key in keys {
                let Some(piece) = shard.pieces.get_mut(&key) else {
                    continue;
                };
                if piece.flushing {
                    if inflight_notify.is_none() {
                        inflight_notify = Some(Arc::clone(&piece.flush_notify));
                    }
                    continue;
                }
                if piece.dirty_count > 0 {
                    let blocks = snapshot_dirty_range(piece, 0, piece.blocks_in_piece);
                    if !blocks.is_empty() {
                        piece.flushing = true;
                        tasks.push(FlushPieceTask {
                            key,
                            epoch: piece.epoch,
                            evict_unhashed: true,
                            blocks,
                        });
                    }
                }
            }
        }
        (tasks, inflight_notify)
    }

    /// Consumes and returns the first stored flush error across any piece of `torrent`.
    pub(crate) fn take_torrent_flush_error(&self, torrent: TorrentId) -> Option<DiskError> {
        let mut mask = self.occupied_shard_mask.load(Ordering::Acquire);
        while mask != 0 {
            let shard_idx = usize::try_from(mask.trailing_zeros()).unwrap_or(0);
            mask &= mask.saturating_sub(1);
            let Some(shard_mtx) = self.shards.get(shard_idx) else {
                continue;
            };
            let mut shard = shard_mtx.lock();
            let keys: Vec<PieceKey> = shard
                .pieces
                .keys()
                .filter(|k| k.torrent == torrent)
                .copied()
                .collect();
            for key in keys {
                let mut found = None;
                let mut remove_empty = false;
                if let Some(piece) = shard.pieces.get_mut(&key)
                    && let Some(err) = piece.last_flush_error.take()
                {
                    found = Some(err);
                    remove_empty = piece.present_count == 0 && !piece.flushing && !piece.hashing_v1;
                }
                if remove_empty {
                    shard.pieces.remove(&key);
                    self.update_shard_bit(shard_idx, !shard.pieces.is_empty());
                }
                if found.is_some() {
                    return found;
                }
            }
        }
        None
    }

    /// Reconciles cache state after a `FlushPieceTask` finishes disk I/O.
    pub(crate) fn finish_flush_task(&self, task: &FlushPieceTask, outcome: Result<(), DiskError>) {
        let Some((shard_idx, shard_mtx)) = self.shard(task.key.torrent, task.key.piece) else {
            return;
        };
        let mut released = 0_u64;
        let notify = {
            let mut shard = shard_mtx.lock();
            let mut notify_opt = None;
            if let Some(piece) = shard.pieces.get_mut(&task.key) {
                piece.flushing = false;
                notify_opt = Some(Arc::clone(&piece.flush_notify));

                if piece.epoch == task.epoch {
                    match &outcome {
                        Ok(()) => {
                            for snap in &task.blocks {
                                let idx_usize =
                                    usize::try_from(snap.block_idx).unwrap_or(usize::MAX);
                                if let Some(slot) = piece.blocks.get_mut(idx_usize)
                                    && let Some(cur) = slot.as_mut()
                                    && cur.seq == snap.seq
                                {
                                    if cur.dirty {
                                        cur.dirty = false;
                                        piece.dirty_count = piece.dirty_count.saturating_sub(1);
                                    }
                                    if let Some(f_slot) = piece.flushed.get_mut(idx_usize) {
                                        *f_slot = true;
                                    }
                                    let v1_done = !piece.needs_v1
                                        || snap.block_idx < piece.hasher_cursor
                                        || piece.v1_computed.is_some();
                                    let v2_done = !piece.needs_v2
                                        || piece
                                            .v2_block_hashes
                                            .get(idx_usize)
                                            .is_none_or(Option::is_some);
                                    if (v1_done && v2_done) || task.evict_unhashed {
                                        *slot = None;
                                        piece.present_count = piece.present_count.saturating_sub(1);
                                        released = released.saturating_add(1);
                                    }
                                }
                            }
                            piece.flushed_cursor = recompute_flushed_cursor(piece);
                        }
                        Err(err) => {
                            piece.last_flush_error = Some(err.clone());
                            // Drop failed dirty blocks so backpressure never deadlocks on ENOSPC/EIO.
                            for snap in &task.blocks {
                                let idx_usize =
                                    usize::try_from(snap.block_idx).unwrap_or(usize::MAX);
                                if let Some(slot) = piece.blocks.get_mut(idx_usize)
                                    && let Some(cur) = slot.as_ref()
                                    && cur.seq == snap.seq
                                {
                                    if cur.dirty {
                                        piece.dirty_count = piece.dirty_count.saturating_sub(1);
                                    }
                                    *slot = None;
                                    piece.present_count = piece.present_count.saturating_sub(1);
                                    released = released.saturating_add(1);
                                }
                            }
                        }
                    }

                    if piece.present_count == 0
                        && !piece.flushing
                        && !piece.hashing_v1
                        && piece.last_flush_error.is_none()
                    {
                        shard.pieces.remove(&task.key);
                    }
                }
            }
            self.update_shard_bit(shard_idx, !shard.pieces.is_empty());
            notify_opt
        };

        if released > 0 {
            self.backpressure.release(released);
        }
        if let Some(n) = notify {
            n.notify_waiters();
        }
    }

    /// Aborts an unstarted flush task (e.g. skipped due to active torrent fence) without marking blocks clean.
    pub(crate) fn abort_flush_task(&self, task: &FlushPieceTask) {
        let Some((_, shard_mtx)) = self.shard(task.key.torrent, task.key.piece) else {
            return;
        };
        let notify = {
            let mut shard = shard_mtx.lock();
            if let Some(piece) = shard.pieces.get_mut(&task.key) {
                piece.flushing = false;
                Some(Arc::clone(&piece.flush_notify))
            } else {
                None
            }
        };
        if let Some(n) = notify {
            n.notify_waiters();
        }
    }

    /// Discards all staged dirty & clean blocks for `torrent` without writing to disk (`delete_files`).
    pub(crate) fn discard_torrent(&self, torrent: TorrentId) -> u64 {
        let mut mask = self.occupied_shard_mask.load(Ordering::Acquire);
        let mut total_released = 0_u64;
        let mut notifies = Vec::new();
        while mask != 0 {
            let shard_idx = usize::try_from(mask.trailing_zeros()).unwrap_or(0);
            mask &= mask.saturating_sub(1);
            let Some(shard_mtx) = self.shards.get(shard_idx) else {
                continue;
            };
            let mut shard = shard_mtx.lock();
            let keys: Vec<PieceKey> = shard
                .pieces
                .keys()
                .filter(|k| k.torrent == torrent)
                .copied()
                .collect();
            for key in keys {
                if let Some(piece) = shard.pieces.remove(&key) {
                    total_released = total_released.saturating_add(u64::from(piece.present_count));
                    notifies.push(piece.flush_notify);
                }
            }
            self.update_shard_bit(shard_idx, !shard.pieces.is_empty());
        }
        if total_released > 0 {
            self.backpressure.release(total_released);
        }
        for n in notifies {
            n.notify_waiters();
        }
        total_released
    }

    /// Drops a single piece from cache (e.g. after hash failure or cancellation).
    pub(crate) fn clear_piece(&self, key: PieceKey) {
        let Some((shard_idx, shard_mtx)) = self.shard(key.torrent, key.piece) else {
            return;
        };
        let (released, notify) = {
            let mut shard = shard_mtx.lock();
            let removed = shard.pieces.remove(&key);
            self.update_shard_bit(shard_idx, !shard.pieces.is_empty());
            match removed {
                Some(piece) => (u64::from(piece.present_count), Some(piece.flush_notify)),
                None => (0, None),
            }
        };
        if released > 0 {
            self.backpressure.release(released);
        }
        if let Some(n) = notify {
            n.notify_waiters();
        }
    }
}

fn snapshot_contiguous_blocks(
    piece: &CachedPiece,
    start_idx: usize,
) -> Vec<(Arc<PooledBlock>, u32)> {
    let mut out = Vec::new();
    let mut idx = start_idx;
    while let Some(Some(blk)) = piece.blocks.get(idx) {
        out.push((Arc::clone(&blk.data), blk.valid_len));
        idx = idx.saturating_add(1);
    }
    out
}

fn snapshot_dirty_range(
    piece: &CachedPiece,
    start_block: u32,
    end_block: u32,
) -> Vec<FlushBlockSnapshot> {
    let start = usize::try_from(start_block).unwrap_or(0);
    let end = usize::try_from(end_block)
        .unwrap_or(piece.blocks.len())
        .min(piece.blocks.len());
    let mut out = Vec::new();
    for idx in start..end {
        if let Some(Some(blk)) = piece.blocks.get(idx)
            && blk.dirty
            && let Ok(block_idx) = u32::try_from(idx)
        {
            out.push(FlushBlockSnapshot {
                block_idx,
                data: Arc::clone(&blk.data),
                valid_len: blk.valid_len,
                seq: blk.seq,
            });
        }
    }
    out
}

fn count_dirty_in_range(piece: &CachedPiece, start_block: u32, end_block: u32) -> u32 {
    let start = usize::try_from(start_block).unwrap_or(0);
    let end = usize::try_from(end_block)
        .unwrap_or(piece.blocks.len())
        .min(piece.blocks.len());
    let mut count = 0_u32;
    for idx in start..end {
        if let Some(Some(blk)) = piece.blocks.get(idx)
            && blk.dirty
        {
            count = count.saturating_add(1);
        }
    }
    count
}

fn recompute_flushed_cursor(piece: &CachedPiece) -> u32 {
    let mut cursor = piece.flushed_cursor;
    while cursor < piece.blocks_in_piece {
        let idx = usize::try_from(cursor).unwrap_or(usize::MAX);
        if piece.flushed.get(idx).copied().unwrap_or(false) {
            cursor = cursor.saturating_add(1);
        } else {
            break;
        }
    }
    cursor
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slab::SlabPool;

    fn test_block(fill: u8) -> Arc<PooledBlock> {
        let pool = SlabPool::new(8, 8);
        let mut blk = pool.try_alloc_zeroed().unwrap_or_else(|| panic!("alloc"));
        blk.as_mut_slice().fill(fill);
        Arc::new(blk)
    }

    #[test]
    fn overwrite_while_hashing_v1_invalidates_hasher_and_preserves_flush_error() {
        let cache = WriteHashCache::new(16 * BLOCK_SIZE);
        let key = PieceKey {
            torrent: TorrentId(1),
            piece: 0,
        };
        let spec = PieceCacheSpec {
            epoch: 1,
            blocks_in_piece: 2,
            needs_v1: true,
            needs_v2: false,
            v2_data_len: 0,
        };

        assert!(cache.try_reserve_slot() != ReserveOutcome::Backpressure);
        let _ = cache
            .insert_reserved_block(key, 0, 16_384, test_block(0x11), spec, false)
            .unwrap_or_else(|e| panic!("insert b0: {e}"));
        assert!(cache.try_reserve_slot() != ReserveOutcome::Backpressure);
        let _ = cache
            .insert_reserved_block(key, 1, 16_384, test_block(0x22), spec, false)
            .unwrap_or_else(|e| panic!("insert b1: {e}"));

        // Simulate an active unlocked `advance_v1_hasher` snapshot (`hashing_v1 = true`).
        let (_, shard_mtx) = cache
            .shard(key.torrent, key.piece)
            .unwrap_or_else(|| panic!("shard"));
        {
            let mut shard = shard_mtx.lock();
            let piece = shard
                .pieces
                .get_mut(&key)
                .unwrap_or_else(|| panic!("piece"));
            piece.hashing_v1 = true;
            piece.hasher_cursor = 1;
            piece.v1_hasher = None;
        }
        let gen_before = shard_mtx
            .lock()
            .pieces
            .get(&key)
            .map(|p| p.v1_gen)
            .unwrap_or(0);

        // Overwrite block 1 (>= hasher_cursor) while hashing_v1 is true; must invalidate v1_gen/hasher.
        assert!(cache.try_reserve_slot() != ReserveOutcome::Backpressure);
        let _ = cache
            .insert_reserved_block(key, 1, 16_384, test_block(0x33), spec, false)
            .unwrap_or_else(|e| panic!("overwrite b1: {e}"));

        {
            let mut shard = shard_mtx.lock();
            let piece = shard
                .pieces
                .get_mut(&key)
                .unwrap_or_else(|| panic!("piece"));
            assert!(piece.v1_gen > gen_before);
            assert_eq!(piece.hasher_cursor, 0);
            assert!(piece.v1_hasher.is_some());
            assert!(piece.v1_computed.is_none());
            piece.hashing_v1 = false;
        }

        // Flush error recorded on failed dirty block eviction must NOT be wiped by subsequent write.
        let task = cache
            .prepare_explicit_flush(key)
            .ok()
            .flatten()
            .unwrap_or_else(|| panic!("prepare flush"));
        cache.finish_flush_task(
            &task,
            Err(DiskError::Io {
                kind: std::io::ErrorKind::StorageFull,
                message: "disk full".to_owned(),
            }),
        );
        assert!(cache.try_reserve_slot() != ReserveOutcome::Backpressure);
        let _ = cache
            .insert_reserved_block(key, 0, 16_384, test_block(0x44), spec, false)
            .unwrap_or_else(|e| panic!("retry b0: {e}"));
        assert!(matches!(
            cache.take_flush_error(key),
            Some(DiskError::Io {
                kind: std::io::ErrorKind::StorageFull,
                ..
            })
        ));
    }
}
