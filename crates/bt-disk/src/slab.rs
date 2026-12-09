//! Sharded 16 KiB `Arc<PooledBlock>` slab allocator and atomic hysteresis backpressure.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use parking_lot::Mutex;
use tokio::sync::Notify;

use crate::BLOCK_SIZE;

/// Number of independent freelist shards in `SlabPool`.
pub const SLAB_SHARDS: usize = 64;

const LATCH_BIT: u64 = 1_u64 << 63;
const COUNT_MASK: u64 = LATCH_BIT - 1;

/// Snapshot of slab allocator counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlabStats {
    pub live_slabs: usize,
    pub freelist_slabs: usize,
    pub total_slabs_held: usize,
    pub max_pool_slabs: usize,
    pub allocations: u64,
    pub recycles: u64,
    pub drops_over_cap: u64,
}

#[derive(Debug)]
struct SlabPoolShared {
    max_total_slabs: u32,
    max_freelist_slabs: u32,
    // Pack `(live_slabs, freelist_slabs)` into one `AtomicU64` so capacity checks,
    // recycle decisions, and `stats()` snapshots observe a consistent tear-free pair.
    counts: AtomicU64,
    occupied_mask: AtomicU64,
    allocations: AtomicU64,
    recycles: AtomicU64,
    drops_over_cap: AtomicU64,
    freed_notify: Notify,
}

const fn pack_counts(live: u32, free: u32) -> u64 {
    (live as u64) | ((free as u64) << 32)
}

fn unpack_counts(packed: u64) -> (u32, u32) {
    let live = u32::try_from(packed & u64::from(u32::MAX)).unwrap_or(u32::MAX);
    let free = u32::try_from(packed >> 32).unwrap_or(u32::MAX);
    (live, free)
}

#[derive(Debug)]
pub(crate) struct SlabShard {
    idx: usize,
    freelist: Mutex<Vec<Box<[u8]>>>,
    shared: Arc<SlabPoolShared>,
}

impl SlabShard {
    fn set_occupied(&self, non_empty: bool) {
        let bit = 1_u64
            .checked_shl(u32::try_from(self.idx).unwrap_or(0))
            .unwrap_or(0);
        if non_empty {
            self.shared.occupied_mask.fetch_or(bit, Ordering::Release);
        } else {
            self.shared.occupied_mask.fetch_and(!bit, Ordering::Release);
        }
    }

    fn push_buf(&self, buf: Box<[u8]>) {
        let mut fl = self.freelist.lock();
        fl.push(buf);
        self.set_occupied(true);
    }

    fn pop_buf(&self) -> Option<Box<[u8]>> {
        let mut fl = self.freelist.lock();
        let buf = fl.pop();
        if fl.is_empty() {
            self.set_occupied(false);
        }
        buf
    }

    fn recycle(&self, buf: Box<[u8]>) {
        let valid_size = buf.len() == BLOCK_SIZE;
        let mut cur = self.shared.counts.load(Ordering::Acquire);
        loop {
            let (live, free) = unpack_counts(cur);
            let next_live = live.saturating_sub(1);
            let retain = valid_size
                && free < self.shared.max_freelist_slabs
                && next_live.saturating_add(free).saturating_add(1) <= self.shared.max_total_slabs;
            let next_free = if retain { free.saturating_add(1) } else { free };
            let next = pack_counts(next_live, next_free);
            match self.shared.counts.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if retain {
                        self.push_buf(buf);
                        self.shared.recycles.fetch_add(1, Ordering::Relaxed);
                    } else if valid_size {
                        self.shared.drops_over_cap.fetch_add(1, Ordering::Relaxed);
                    }
                    self.shared.freed_notify.notify_waiters();
                    return;
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

/// 16 KiB pooled block slab shared lock-free across cache, hashers, and I/O workers.
pub struct PooledBlock {
    data: Box<[u8]>,
    return_shard: Option<Arc<SlabShard>>,
}

impl PooledBlock {
    /// Allocates a zero-initialized `BLOCK_SIZE` block slab.
    #[must_use]
    pub fn new_zeroed() -> Self {
        Self {
            data: vec![0_u8; BLOCK_SIZE].into_boxed_slice(),
            return_shard: None,
        }
    }

    pub(crate) fn from_pool(data: Box<[u8]>, shard: Arc<SlabShard>) -> Self {
        Self {
            data,
            return_shard: Some(shard),
        }
    }

    /// Returns an immutable view of the slab bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// Returns a mutable view of the slab bytes.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data
    }
}

impl Clone for PooledBlock {
    fn clone(&self) -> Self {
        Self {
            data: self.data.clone(),
            return_shard: None,
        }
    }
}

impl PartialEq for PooledBlock {
    fn eq(&self, other: &Self) -> bool {
        self.data == other.data
    }
}

impl Eq for PooledBlock {}

impl fmt::Debug for PooledBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PooledBlock")
            .field("len", &self.data.len())
            .field("pooled", &self.return_shard.is_some())
            .finish()
    }
}

impl Drop for PooledBlock {
    fn drop(&mut self) {
        if let Some(shard) = self.return_shard.take() {
            let buf = std::mem::take(&mut self.data);
            shard.recycle(buf);
        }
    }
}

/// Sharded 16 KiB slab pool returning dropped `PooledBlock` slabs to freelist shards.
#[derive(Clone, Debug)]
pub struct SlabPool {
    shards: Vec<Arc<SlabShard>>,
    shared: Arc<SlabPoolShared>,
    next_shard: Arc<AtomicUsize>,
}

impl SlabPool {
    /// Creates a sharded slab pool bounded by `max_total_slabs` and `max_freelist_slabs`.
    #[must_use]
    pub fn new(max_total_slabs: usize, max_freelist_slabs: usize) -> Self {
        let total_cap = u32::try_from(max_total_slabs).unwrap_or(u32::MAX).max(1);
        let free_cap = u32::try_from(max_freelist_slabs)
            .unwrap_or(u32::MAX)
            .min(total_cap);
        let shared = Arc::new(SlabPoolShared {
            max_total_slabs: total_cap,
            max_freelist_slabs: free_cap,
            counts: AtomicU64::new(0),
            occupied_mask: AtomicU64::new(0),
            allocations: AtomicU64::new(0),
            recycles: AtomicU64::new(0),
            drops_over_cap: AtomicU64::new(0),
            freed_notify: Notify::new(),
        });
        let mut shards = Vec::with_capacity(SLAB_SHARDS);
        for idx in 0..SLAB_SHARDS {
            shards.push(Arc::new(SlabShard {
                idx,
                freelist: Mutex::new(Vec::new()),
                shared: Arc::clone(&shared),
            }));
        }
        Self {
            shards,
            shared,
            next_shard: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn pop_any_freelist_buf(&self, start_shard: usize) -> Option<(Box<[u8]>, Arc<SlabShard>)> {
        if let Some(home_shard) = self.shards.get(start_shard)
            && let Some(buf) = home_shard.pop_buf()
        {
            return Some((buf, Arc::clone(home_shard)));
        }

        // O(1) bitmask scan across all 64 shards to reuse any idle freelist slab before allocating.
        let mut mask = self.shared.occupied_mask.load(Ordering::Acquire);
        while mask != 0 {
            let idx = usize::try_from(mask.trailing_zeros()).unwrap_or(0);
            let bit = 1_u64
                .checked_shl(u32::try_from(idx).unwrap_or(0))
                .unwrap_or(0);
            mask &= !bit;
            if let Some(shard) = self.shards.get(idx)
                && let Some(buf) = shard.pop_buf()
            {
                return Some((buf, Arc::clone(shard)));
            }
        }
        None
    }

    /// Allocates a zero-initialized `PooledBlock` strictly within `max_total_slabs`,
    /// returning `None` if all `max_total_slabs` are currently live.
    #[must_use]
    pub fn try_alloc_zeroed(&self) -> Option<PooledBlock> {
        let start = self.next_shard.fetch_add(1, Ordering::Relaxed) % SLAB_SHARDS;
        let mut spins = 0_u32;
        loop {
            let cur = self.shared.counts.load(Ordering::Acquire);
            let (live, free) = unpack_counts(cur);
            if live >= self.shared.max_total_slabs {
                return None;
            }

            if free > 0 {
                if let Some((mut buf, shard)) = self.pop_any_freelist_buf(start) {
                    let mut cnt = self.shared.counts.load(Ordering::Acquire);
                    loop {
                        let (c_live, c_free) = unpack_counts(cnt);
                        if c_live >= self.shared.max_total_slabs || c_free == 0 {
                            shard.push_buf(buf);
                            return None;
                        }
                        let next = pack_counts(c_live.saturating_add(1), c_free.saturating_sub(1));
                        match self.shared.counts.compare_exchange_weak(
                            cnt,
                            next,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        ) {
                            Ok(_) => {
                                self.shared.allocations.fetch_add(1, Ordering::Relaxed);
                                buf.fill(0);
                                return Some(PooledBlock::from_pool(buf, shard));
                            }
                            Err(actual) => cnt = actual,
                        }
                    }
                }
                if live.saturating_add(free) >= self.shared.max_total_slabs {
                    // A concurrent `recycle` reserved `free` and is finishing `push_buf`.
                    spins = spins.saturating_add(1);
                    if spins.is_multiple_of(64) {
                        std::thread::yield_now();
                    } else {
                        std::hint::spin_loop();
                    }
                    continue;
                }
            }

            if live.saturating_add(free) < self.shared.max_total_slabs {
                let next = pack_counts(live.saturating_add(1), free);
                if self
                    .shared
                    .counts
                    .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    let Some(home_shard) = self
                        .shards
                        .get(start)
                        .or_else(|| self.shards.first())
                        .cloned()
                    else {
                        let _ = self.shared.counts.try_update(
                            Ordering::AcqRel,
                            Ordering::Acquire,
                            |p| {
                                let (l, f) = unpack_counts(p);
                                Some(pack_counts(l.saturating_sub(1), f))
                            },
                        );
                        return Some(PooledBlock::new_zeroed());
                    };
                    self.shared.allocations.fetch_add(1, Ordering::Relaxed);
                    let buf = vec![0_u8; BLOCK_SIZE].into_boxed_slice();
                    return Some(PooledBlock::from_pool(buf, home_shard));
                }
            }
        }
    }

    /// Allocates a zero-initialized `PooledBlock` from the sharded freelist or heap.
    #[must_use]
    pub fn alloc_zeroed(&self) -> PooledBlock {
        let mut blk = self.alloc_uninitialized_reused(true);
        if blk.as_slice().len() != BLOCK_SIZE {
            blk = PooledBlock::new_zeroed();
        }
        blk
    }

    /// Allocates a `PooledBlock` without clearing bytes if caller will immediately fill all `BLOCK_SIZE` bytes.
    #[must_use]
    pub fn alloc_for_overwrite(&self) -> PooledBlock {
        self.alloc_uninitialized_reused(false)
    }

    fn alloc_uninitialized_reused(&self, zero_on_reuse: bool) -> PooledBlock {
        let start = self.next_shard.fetch_add(1, Ordering::Relaxed) % SLAB_SHARDS;
        loop {
            let cur = self.shared.counts.load(Ordering::Acquire);
            let (live, free) = unpack_counts(cur);
            if free > 0
                && let Some((mut buf, shard)) = self.pop_any_freelist_buf(start)
            {
                let mut cnt = self.shared.counts.load(Ordering::Acquire);
                loop {
                    let (c_live, c_free) = unpack_counts(cnt);
                    if c_free == 0 {
                        shard.push_buf(buf);
                        break;
                    }
                    let next = pack_counts(c_live.saturating_add(1), c_free.saturating_sub(1));
                    match self.shared.counts.compare_exchange_weak(
                        cnt,
                        next,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => {
                            self.shared.allocations.fetch_add(1, Ordering::Relaxed);
                            if zero_on_reuse {
                                buf.fill(0);
                            }
                            return PooledBlock::from_pool(buf, shard);
                        }
                        Err(actual) => cnt = actual,
                    }
                }
                continue;
            }

            let next = pack_counts(live.saturating_add(1), free);
            if self
                .shared
                .counts
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let Some(home_shard) = self
                    .shards
                    .get(start)
                    .or_else(|| self.shards.first())
                    .cloned()
                else {
                    let _ =
                        self.shared
                            .counts
                            .try_update(Ordering::AcqRel, Ordering::Acquire, |p| {
                                let (l, f) = unpack_counts(p);
                                Some(pack_counts(l.saturating_sub(1), f))
                            });
                    return PooledBlock::new_zeroed();
                };
                self.shared.allocations.fetch_add(1, Ordering::Relaxed);
                let buf = vec![0_u8; BLOCK_SIZE].into_boxed_slice();
                return PooledBlock::from_pool(buf, home_shard);
            }
        }
    }

    /// Returns a snapshot of slab usage counters.
    #[must_use]
    pub fn stats(&self) -> SlabStats {
        let (live_u32, free_u32) = unpack_counts(self.shared.counts.load(Ordering::Acquire));
        let live_slabs = usize::try_from(live_u32).unwrap_or(usize::MAX);
        let freelist_slabs = usize::try_from(free_u32).unwrap_or(usize::MAX);
        SlabStats {
            live_slabs,
            freelist_slabs,
            total_slabs_held: live_slabs.saturating_add(freelist_slabs),
            max_pool_slabs: usize::try_from(self.shared.max_total_slabs).unwrap_or(usize::MAX),
            allocations: self.shared.allocations.load(Ordering::Relaxed),
            recycles: self.shared.recycles.load(Ordering::Relaxed),
            drops_over_cap: self.shared.drops_over_cap.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn freed_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.shared.freed_notify.notified()
    }
}

/// Result of attempting to reserve 1 write-cache block slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReserveOutcome {
    /// Slot reserved; `should_flush` is true when level crossed high watermark (`87.5%`).
    Reserved { should_flush: bool },
    /// Cache is at hard limit (`100%`) or latched waiting to drain to low watermark (`75%`).
    Backpressure,
}

/// Lock-free 75% / 87.5% / 100% hysteresis backpressure tracker over block count.
#[derive(Debug)]
pub(crate) struct BackpressureState {
    state: AtomicU64,
    hard_limit: u64,
    high_watermark: u64,
    low_watermark: u64,
    wait_notify: Notify,
}

impl BackpressureState {
    pub(crate) fn new(cache_size_bytes: usize) -> Self {
        let blocks = u64::try_from(cache_size_bytes / BLOCK_SIZE)
            .unwrap_or(u64::MAX)
            .max(1);
        let hard_limit = blocks.min(COUNT_MASK);
        let high_watermark = hard_limit.saturating_mul(7) / 8;
        let low_watermark = hard_limit.saturating_mul(3) / 4;
        Self {
            state: AtomicU64::new(0),
            hard_limit,
            high_watermark,
            low_watermark,
            wait_notify: Notify::new(),
        }
    }

    pub(crate) const fn hard_limit_blocks(&self) -> u64 {
        self.hard_limit
    }

    pub(crate) const fn high_watermark_blocks(&self) -> u64 {
        self.high_watermark
    }

    pub(crate) const fn low_watermark_blocks(&self) -> u64 {
        self.low_watermark
    }

    pub(crate) fn buffered_blocks(&self) -> u64 {
        self.state.load(Ordering::Acquire) & COUNT_MASK
    }

    pub(crate) fn has_back_pressure(&self) -> bool {
        let cur = self.state.load(Ordering::Acquire);
        (cur & LATCH_BIT) != 0 || (cur & COUNT_MASK) >= self.hard_limit
    }

    pub(crate) fn should_flush(&self) -> Option<u64> {
        let cur = self.state.load(Ordering::Acquire);
        let count = cur & COUNT_MASK;
        let latched = (cur & LATCH_BIT) != 0;
        if latched || count >= self.high_watermark {
            Some(self.low_watermark)
        } else {
            None
        }
    }

    pub(crate) fn try_reserve(&self) -> ReserveOutcome {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let count = cur & COUNT_MASK;
            let latched = (cur & LATCH_BIT) != 0;
            if latched || count >= self.hard_limit {
                if !latched {
                    match self.state.compare_exchange_weak(
                        cur,
                        cur | LATCH_BIT,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => return ReserveOutcome::Backpressure,
                        Err(actual) => {
                            cur = actual;
                            continue;
                        }
                    }
                }
                return ReserveOutcome::Backpressure;
            }

            let next_count = count.saturating_add(1);
            let next_latch = next_count >= self.hard_limit;
            let next = next_count | if next_latch { LATCH_BIT } else { 0 };
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    let should_flush = next_latch || next_count >= self.high_watermark;
                    return ReserveOutcome::Reserved { should_flush };
                }
                Err(actual) => cur = actual,
            }
        }
    }

    pub(crate) fn release(&self, count_released: u64) {
        if count_released == 0 {
            return;
        }
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let count = cur & COUNT_MASK;
            let latched = (cur & LATCH_BIT) != 0;
            let next_count = count.saturating_sub(count_released);
            let next_latch = if next_count <= self.low_watermark {
                false
            } else {
                latched
            };
            let next = next_count | if next_latch { LATCH_BIT } else { 0 };
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    if (latched && !next_latch)
                        || (count >= self.hard_limit && next_count < self.hard_limit)
                    {
                        self.wait_notify.notify_waiters();
                    }
                    return;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    pub(crate) fn wake_all(&self) {
        self.wait_notify.notify_waiters();
    }

    pub(crate) fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.wait_notify.notified()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn concurrent_try_alloc_recycle_and_stats_never_exceeds_pool_cap() {
        let pool = SlabPool::new(16, 16);
        let stop = Arc::new(AtomicBool::new(false));
        let mut workers = Vec::new();
        for _ in 0..8 {
            let p = pool.clone();
            workers.push(std::thread::spawn(move || {
                let mut held = Vec::new();
                for iter in 0..2_000_usize {
                    if let Some(blk) = p.try_alloc_zeroed() {
                        held.push(blk);
                    }
                    if iter.is_multiple_of(3) || held.len() >= 4 {
                        let _ = held.pop();
                    }
                }
            }));
        }

        let mon_pool = pool.clone();
        let mon_stop = Arc::clone(&stop);
        let monitor = std::thread::spawn(move || {
            while !mon_stop.load(Ordering::Acquire) {
                let st = mon_pool.stats();
                assert!(
                    st.live_slabs <= st.max_pool_slabs,
                    "live_slabs={} > max={}",
                    st.live_slabs,
                    st.max_pool_slabs
                );
                assert!(
                    st.total_slabs_held <= st.max_pool_slabs,
                    "total_slabs_held={} (live={}, free={}) > max={}",
                    st.total_slabs_held,
                    st.live_slabs,
                    st.freelist_slabs,
                    st.max_pool_slabs
                );
            }
        });

        for w in workers {
            assert!(w.join().is_ok());
        }
        stop.store(true, Ordering::Release);
        assert!(monitor.join().is_ok());

        let final_st = pool.stats();
        assert_eq!(final_st.live_slabs, 0);
        assert!(final_st.freelist_slabs <= final_st.max_pool_slabs);
        assert_eq!(final_st.total_slabs_held, final_st.freelist_slabs);
    }
}
