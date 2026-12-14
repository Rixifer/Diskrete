//! Lock-free monotonic-clock 3-tier token-bucket rate limiter (Global -> Torrent -> Peer) (`bt-core`).

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bt_metainfo::TorrentId;
use bt_sim::Clock;
use parking_lot::RwLock;

use crate::automation::BandwidthLimits;
use crate::peer_table::PeerKey;

/// Minimum token-bucket burst floor (16 KiB, matching one BitTorrent protocol block).
pub const MIN_BUCKET_BURST_BYTES: u64 = 16_384;
/// Maximum token-bucket burst ceiling (32 MiB, fitting 36-bit millibytes cleanly).
pub const MAX_BUCKET_BURST_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum idle refill delta applied at once (`60 s`) when monotonic ticks jump or wrap.
const MAX_REFILL_ELAPSED_MS: u64 = 60_000;
const MS_SHIFT: u32 = 36;
const MS_MASK: u64 = (1_u64 << 28).saturating_sub(1);
const TOKENS_MB_MASK: u64 = (1_u64 << MS_SHIFT).saturating_sub(1);

const fn burst_bytes_for_rate(rate_bps: u64) -> u64 {
    if rate_bps == 0 {
        return 0;
    }
    let half = rate_bps / 2;
    if half < MIN_BUCKET_BURST_BYTES {
        MIN_BUCKET_BURST_BYTES
    } else if half > MAX_BUCKET_BURST_BYTES {
        MAX_BUCKET_BURST_BYTES
    } else {
        half
    }
}

const fn initial_tokens_mb_for_rate(rate_bps: u64) -> u64 {
    if rate_bps == 0 {
        return 0;
    }
    let cap_bytes = burst_bytes_for_rate(rate_bps);
    // Start with a modest burst (10% of rate or 16 KiB floor) so rate-limited flows settle rapidly.
    let tenth = rate_bps / 10;
    let init_bytes = if tenth < MIN_BUCKET_BURST_BYTES {
        MIN_BUCKET_BURST_BYTES
    } else if tenth > cap_bytes {
        cap_bytes
    } else {
        tenth
    };
    init_bytes.saturating_mul(1_000)
}

#[inline]
const fn pack_state(ms28: u64, tokens_mb: u64) -> u64 {
    ((ms28 & MS_MASK) << MS_SHIFT) | (tokens_mb & TOKENS_MB_MASK)
}

#[inline]
const fn unpack_state(state: u64) -> (u64, u64) {
    let ms28 = (state >> MS_SHIFT) & MS_MASK;
    let tokens_mb = state & TOKENS_MB_MASK;
    (ms28, tokens_mb)
}

/// Lock-free single-word CAS monotonic token bucket (`rate_bps == 0` means unlimited).
///
/// # Monotonic clock races
///
/// Many peer tasks share one bucket and each samples the clock *before* touching it, so a caller
/// can arrive with a `now_ms` that is older than the timestamp another task already stored. The
/// packed 28-bit stamp alone cannot tell "one millisecond behind" from "almost a full wrap ahead":
/// the wrapping subtraction turned that into ~74 hours of elapsed time, i.e. a free full burst.
/// `high_water_ms` therefore records the newest full-width timestamp any writer has presented
/// (it is raised *before* that writer's CAS). A caller whose `now_ms` is below the high-water mark
/// read *after* loading the state word is by construction not newer than the stored stamp: it gets
/// zero elapsed time and leaves the stored stamp untouched, so no refill is ever granted or lost
/// twice. A caller at or above the mark is genuinely newer, which keeps real 28-bit wraparound
/// (the stamp wraps every ~74.5 hours) working through the ordinary wrapping subtraction.
#[derive(Debug)]
pub struct AtomicTokenBucket {
    rate_bps: AtomicU64,
    state: AtomicU64,
    /// Newest full-width `now_ms` presented by any writer (monotonic, never decreases).
    high_water_ms: AtomicU64,
}

impl AtomicTokenBucket {
    /// Creates a new token bucket initialized at `now_ms` (`0` = unlimited).
    #[must_use]
    pub fn new(rate_bps: u64, now_ms: u64) -> Self {
        let init_mb = initial_tokens_mb_for_rate(rate_bps);
        Self {
            rate_bps: AtomicU64::new(rate_bps),
            state: AtomicU64::new(pack_state(now_ms, init_mb)),
            high_water_ms: AtomicU64::new(now_ms),
        }
    }

    /// Returns the configured byte-per-second limit (`0` = unlimited).
    #[must_use]
    pub fn rate_bps(&self) -> u64 {
        self.rate_bps.load(Ordering::Acquire)
    }

    /// Raises the high-water timestamp to `now_ms`; must run before a writer's first CAS attempt.
    #[inline]
    fn observe_now(&self, now_ms: u64) {
        self.high_water_ms.fetch_max(now_ms, Ordering::AcqRel);
    }

    /// Returns `true` when `now_ms` is older than a timestamp some writer already presented.
    ///
    /// Must be evaluated *after* loading the state word it will be applied to: every stored stamp
    /// was preceded by its writer's [`Self::observe_now`], so a non-stale caller is never behind
    /// the stamp it is about to subtract from.
    #[inline]
    fn is_stale(&self, now_ms: u64) -> bool {
        now_ms < self.high_water_ms.load(Ordering::Acquire)
    }

    /// Updates the configured byte-per-second limit (`0` = unlimited) at `now_ms`.
    pub fn set_rate_bps(&self, rate_bps: u64, now_ms: u64) {
        let prev = self.rate_bps.swap(rate_bps, Ordering::AcqRel);
        // Re-applying the current limit (the schedule task does so every minute) must not touch
        // the bucket: restamping it would forfeit the refill accrued since the last consume.
        if rate_bps == 0 || prev == rate_bps {
            return;
        }
        let cap_mb = burst_bytes_for_rate(rate_bps).saturating_mul(1_000);
        let init_mb = initial_tokens_mb_for_rate(rate_bps);
        let now28 = now_ms & MS_MASK;
        self.observe_now(now_ms);
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (last_ms28, cur_mb) = unpack_state(cur);
            let next_mb = if prev == 0 {
                init_mb
            } else {
                cur_mb.min(cap_mb)
            };
            // When the bucket was unlimited its stamp is meaningless (it is never advanced while
            // unlimited), so restart the refill window at the newest known time. Otherwise never
            // move the stored stamp backwards for a stale caller.
            let next_stamp = if prev != 0 && self.is_stale(now_ms) {
                last_ms28
            } else {
                now28
            };
            let next = pack_state(next_stamp, next_mb);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Computes refilled `(tokens_mb, cap_mb, next_stamp28)` at `now_ms` without mutating state.
    ///
    /// A stale `now_ms` (see [`Self::is_stale`]) contributes zero elapsed time and keeps the stored
    /// stamp, so a later, newer caller still receives the whole interval exactly once.
    fn refilled_mb(&self, last_ms28: u64, cur_mb: u64, rate: u64, now_ms: u64) -> (u64, u64, u64) {
        let cap_mb = burst_bytes_for_rate(rate).saturating_mul(1_000);
        if self.is_stale(now_ms) {
            return (cur_mb.min(cap_mb), cap_mb, last_ms28);
        }
        let now28 = now_ms & MS_MASK;
        let elapsed_ms = now28.wrapping_sub(last_ms28) & MS_MASK;
        let clamped_ms = elapsed_ms.min(MAX_REFILL_ELAPSED_MS);
        let added_mb = u64::try_from(u128::from(clamped_ms).saturating_mul(u128::from(rate)))
            .unwrap_or(u64::MAX);
        let updated_mb = cur_mb.saturating_add(added_mb).min(cap_mb);
        (updated_mb, cap_mb, now28)
    }

    /// Peeks available bytes at `now_ms`, or returns the wait time in ms until `1` byte is available.
    pub fn peek_available(&self, now_ms: u64) -> Result<usize, u64> {
        let rate = self.rate_bps.load(Ordering::Acquire);
        if rate == 0 {
            return Ok(usize::MAX);
        }
        let cur = self.state.load(Ordering::Acquire);
        let (last_ms28, cur_mb) = unpack_state(cur);
        let (tokens_mb, _, _) = self.refilled_mb(last_ms28, cur_mb, rate, now_ms);
        let avail_bytes = tokens_mb.checked_div(1_000).unwrap_or(0);
        if avail_bytes > 0 {
            Ok(usize::try_from(avail_bytes).unwrap_or(usize::MAX))
        } else {
            let need_mb = 1_000_u64.saturating_sub(tokens_mb).max(1);
            let wait_ms = need_mb
                .saturating_add(rate.saturating_sub(1))
                .checked_div(rate)
                .unwrap_or(1)
                .clamp(1, 500);
            Err(wait_ms)
        }
    }

    /// Atomically refills and consumes up to `want` whole bytes at `now_ms`.
    /// Returns `Ok(granted_bytes)` (`granted_bytes >= 1`) or `Err(wait_ms)` when empty.
    pub fn try_consume_up_to(&self, want: usize, now_ms: u64) -> Result<usize, u64> {
        if want == 0 {
            return Ok(0);
        }
        let rate = self.rate_bps.load(Ordering::Acquire);
        if rate == 0 {
            return Ok(want);
        }
        self.observe_now(now_ms);
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (last_ms28, cur_mb) = unpack_state(cur);
            let (tokens_mb, _, next_stamp) = self.refilled_mb(last_ms28, cur_mb, rate, now_ms);
            let avail_bytes = tokens_mb.checked_div(1_000).unwrap_or(0);
            if avail_bytes == 0 {
                let need_mb = 1_000_u64.saturating_sub(tokens_mb).max(1);
                let wait_ms = need_mb
                    .saturating_add(rate.saturating_sub(1))
                    .checked_div(rate)
                    .unwrap_or(1)
                    .clamp(1, 500);
                // Persist the partial refill together with the stamp it was computed against. For
                // a stale caller `next_stamp` is the stored stamp, so this never rewinds time.
                let next = pack_state(next_stamp, tokens_mb);
                if cur != next {
                    let _ = self.state.compare_exchange_weak(
                        cur,
                        next,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    );
                }
                return Err(wait_ms);
            }
            let avail_usize = usize::try_from(avail_bytes).unwrap_or(usize::MAX);
            let grant = want.min(avail_usize).max(1);
            let take_mb = u64::try_from(grant)
                .unwrap_or(u64::MAX)
                .saturating_mul(1_000);
            let remaining_mb = tokens_mb.saturating_sub(take_mb);
            let next = pack_state(next_stamp, remaining_mb);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(grant),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Returns unused consumed bytes back to this bucket, capped at burst capacity.
    pub fn refund(&self, bytes: usize, now_ms: u64) {
        if bytes == 0 {
            return;
        }
        let rate = self.rate_bps.load(Ordering::Acquire);
        if rate == 0 {
            return;
        }
        let add_mb = u64::try_from(bytes)
            .unwrap_or(u64::MAX)
            .saturating_mul(1_000);
        self.observe_now(now_ms);
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (last_ms28, cur_mb) = unpack_state(cur);
            let (tokens_mb, cap_mb, next_stamp) = self.refilled_mb(last_ms28, cur_mb, rate, now_ms);
            let next_mb = tokens_mb.saturating_add(add_mb).min(cap_mb);
            let next = pack_state(next_stamp, next_mb);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Per-peer token buckets (`download` and `upload`).
#[derive(Debug)]
pub struct PeerRateBuckets {
    pub dl: AtomicTokenBucket,
    pub ul: AtomicTokenBucket,
}

impl PeerRateBuckets {
    fn new(dl_bps: u64, ul_bps: u64, now_ms: u64) -> Self {
        Self {
            dl: AtomicTokenBucket::new(dl_bps, now_ms),
            ul: AtomicTokenBucket::new(ul_bps, now_ms),
        }
    }
}

/// Per-torrent rate-limit state (`torrent` bucket + `per-peer` bucket registry).
#[derive(Debug)]
pub struct TorrentRateLimiters {
    pub dl: AtomicTokenBucket,
    pub ul: AtomicTokenBucket,
    peers: RwLock<HashMap<PeerKey, Arc<PeerRateBuckets>>>,
}

impl TorrentRateLimiters {
    fn new(dl_bps: u64, ul_bps: u64, now_ms: u64) -> Self {
        Self {
            dl: AtomicTokenBucket::new(dl_bps, now_ms),
            ul: AtomicTokenBucket::new(ul_bps, now_ms),
            peers: RwLock::new(HashMap::new()),
        }
    }

    /// Returns or inserts the [`PeerRateBuckets`] handle for `peer_key`.
    #[must_use]
    pub fn peer_buckets(&self, peer_key: PeerKey, now_ms: u64) -> Arc<PeerRateBuckets> {
        if let Some(existing) = self.peers.read().get(&peer_key) {
            return Arc::clone(existing);
        }
        let mut guard = self.peers.write();
        Arc::clone(
            guard
                .entry(peer_key)
                .or_insert_with(|| Arc::new(PeerRateBuckets::new(0, 0, now_ms))),
        )
    }

    /// Updates per-peer `dl`/`ul` limits in bytes/s (`0` = unlimited).
    pub fn set_peer_limits_bps(&self, peer_key: PeerKey, dl_bps: u64, ul_bps: u64, now_ms: u64) {
        let b = self.peer_buckets(peer_key, now_ms);
        b.dl.set_rate_bps(dl_bps, now_ms);
        b.ul.set_rate_bps(ul_bps, now_ms);
    }

    /// Removes `peer_key` once its connection closes.
    pub fn remove_peer(&self, peer_key: PeerKey) {
        self.peers.write().remove(&peer_key);
    }
}

/// Session-wide 3-tier bandwidth limiter (`Global -> Torrent -> Peer`).
pub struct SessionRateLimiter {
    clock: Arc<dyn Clock>,
    global_dl: AtomicTokenBucket,
    global_ul: AtomicTokenBucket,
    torrents: RwLock<HashMap<TorrentId, Arc<TorrentRateLimiters>>>,
}

impl std::fmt::Debug for SessionRateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionRateLimiter")
            .field("global_dl_bps", &self.global_dl.rate_bps())
            .field("global_ul_bps", &self.global_ul.rate_bps())
            .field("torrents", &self.torrents.read().len())
            .finish()
    }
}

impl SessionRateLimiter {
    /// Creates a new unlimited [`SessionRateLimiter`] bound to `clock`.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Arc<Self> {
        let now_ms = clock.now_ms();
        Arc::new(Self {
            clock,
            global_dl: AtomicTokenBucket::new(0, now_ms),
            global_ul: AtomicTokenBucket::new(0, now_ms),
            torrents: RwLock::new(HashMap::new()),
        })
    }

    /// Updates global download and upload ceilings in bytes/sec (`0` = unlimited).
    pub fn set_global_limits_bps(&self, dl_bps: u64, ul_bps: u64) {
        let now_ms = self.clock.now_ms();
        self.global_dl.set_rate_bps(dl_bps, now_ms);
        self.global_ul.set_rate_bps(ul_bps, now_ms);
    }

    /// Applies KiB/s [`BandwidthLimits`] (converting `KiB/s * 1024`, `0` = unlimited).
    pub fn apply_bandwidth_limits(&self, limits: BandwidthLimits) {
        self.set_global_limits_bps(
            limits.download_kib_s.saturating_mul(1024),
            limits.upload_kib_s.saturating_mul(1024),
        );
    }

    /// Returns current global `(download_bps, upload_bps)` limits.
    #[must_use]
    pub fn global_limits_bps(&self) -> (u64, u64) {
        (self.global_dl.rate_bps(), self.global_ul.rate_bps())
    }

    /// Returns or initializes the [`TorrentRateLimiters`] handle for `id`.
    #[must_use]
    pub fn torrent_limits(&self, id: TorrentId) -> Arc<TorrentRateLimiters> {
        if let Some(existing) = self.torrents.read().get(&id) {
            return Arc::clone(existing);
        }
        let now_ms = self.clock.now_ms();
        let mut guard = self.torrents.write();
        Arc::clone(
            guard
                .entry(id)
                .or_insert_with(|| Arc::new(TorrentRateLimiters::new(0, 0, now_ms))),
        )
    }

    /// Updates per-torrent download and upload ceilings in bytes/sec (`0` = unlimited).
    pub fn set_torrent_limits_bps(&self, id: TorrentId, dl_bps: u64, ul_bps: u64) {
        let now_ms = self.clock.now_ms();
        let t = self.torrent_limits(id);
        t.dl.set_rate_bps(dl_bps, now_ms);
        t.ul.set_rate_bps(ul_bps, now_ms);
    }

    /// Updates per-peer download and upload ceilings in bytes/sec (`0` = unlimited).
    pub fn set_peer_limits_bps(&self, id: TorrentId, peer_key: PeerKey, dl_bps: u64, ul_bps: u64) {
        let now_ms = self.clock.now_ms();
        let t = self.torrent_limits(id);
        t.set_peer_limits_bps(peer_key, dl_bps, ul_bps, now_ms);
    }

    /// Removes `peer_key`'s rate state on disconnect.
    pub fn remove_peer(&self, id: TorrentId, peer_key: PeerKey) {
        if let Some(t) = self.torrents.read().get(&id) {
            t.remove_peer(peer_key);
        }
    }

    /// Removes a torrent's rate state on teardown.
    pub fn remove_torrent(&self, id: TorrentId) {
        self.torrents.write().remove(&id);
    }

    /// Builds a direct lock-free [`PeerRateLimiter`] handle for one peer connection task.
    #[must_use]
    pub fn for_peer(self: &Arc<Self>, id: TorrentId, peer_key: PeerKey) -> PeerRateLimiter {
        let now_ms = self.clock.now_ms();
        let torrent = self.torrent_limits(id);
        let peer = torrent.peer_buckets(peer_key, now_ms);
        PeerRateLimiter {
            global: Arc::clone(self),
            torrent,
            peer,
        }
    }

    /// Builds a `Global -> Torrent` handle for transfers that have no peer connection
    /// (BEP 19 web-seed fetches), so they draw from the same download buckets as peer traffic.
    #[must_use]
    pub fn for_torrent(self: &Arc<Self>, id: TorrentId) -> TorrentRateLimiter {
        let torrent = self.torrent_limits(id);
        TorrentRateLimiter {
            global: Arc::clone(self),
            torrent,
        }
    }
}

/// Lock-free 2-tier (`Global -> Torrent`) download handle for peer-less transfers (web seeds).
#[derive(Clone, Debug)]
pub struct TorrentRateLimiter {
    global: Arc<SessionRateLimiter>,
    torrent: Arc<TorrentRateLimiters>,
}

impl TorrentRateLimiter {
    /// Reserves up to `want` download bytes across the Global and Torrent buckets.
    pub fn try_acquire_dl(&self, want: usize) -> Result<usize, u64> {
        let now_ms = self.global.clock.now_ms();
        // Web seeds have no per-peer tier: an always-unlimited bucket stands in for it.
        let no_peer_tier = AtomicTokenBucket::new(0, now_ms);
        consume_three_tiers(
            &self.global.global_dl,
            &self.torrent.dl,
            &no_peer_tier,
            want,
            now_ms,
        )
    }

    /// Refunds unused reserved download bytes back to the Global and Torrent buckets.
    pub fn refund_dl(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let now_ms = self.global.clock.now_ms();
        self.global.global_dl.refund(bytes, now_ms);
        self.torrent.dl.refund(bytes, now_ms);
    }

    /// Waits (on the session clock) until `bytes` download bytes have been reserved in full.
    ///
    /// Returns immediately when both tiers are unlimited. The reservation is handed back to the
    /// buckets when the returned guard is dropped (including when this future is cancelled
    /// part-way) unless [`DownloadReservation::commit`] marks the bytes as transferred.
    pub async fn reserve_dl(&self, bytes: usize) -> DownloadReservation {
        let mut reservation = DownloadReservation {
            limiter: self.clone(),
            held: 0,
        };
        while reservation.held < bytes {
            match self.try_acquire_dl(bytes.saturating_sub(reservation.held)) {
                Ok(0) => self.global.clock.sleep_ms(1).await,
                Ok(granted) => reservation.held = reservation.held.saturating_add(granted),
                Err(wait_ms) => self.global.clock.sleep_ms(wait_ms.max(1)).await,
            }
        }
        reservation
    }
}

/// Download bytes reserved from the `Global -> Torrent` buckets for a transfer that has not
/// happened yet. Dropping it refunds the bytes; [`Self::commit`] keeps them spent.
#[derive(Debug)]
pub struct DownloadReservation {
    limiter: TorrentRateLimiter,
    held: usize,
}

impl DownloadReservation {
    /// Number of reserved bytes still held (refunded on drop).
    #[must_use]
    pub const fn held(&self) -> usize {
        self.held
    }

    /// Marks `transferred` of the reserved bytes as actually moved over the network; only the
    /// remainder (if any) is refunded.
    pub fn commit(mut self, transferred: usize) {
        self.held = self.held.saturating_sub(transferred);
    }
}

impl Drop for DownloadReservation {
    fn drop(&mut self) {
        self.limiter.refund_dl(self.held);
    }
}

/// Direct lock-free 3-tier rate handle held by each active peer connection loop.
#[derive(Clone, Debug)]
pub struct PeerRateLimiter {
    global: Arc<SessionRateLimiter>,
    torrent: Arc<TorrentRateLimiters>,
    peer: Arc<PeerRateBuckets>,
}

impl PeerRateLimiter {
    /// Reserves up to `want` download bytes across Global, Torrent, and Peer buckets.
    pub fn try_acquire_dl(&self, want: usize) -> Result<usize, u64> {
        if want == 0 {
            return Ok(0);
        }
        if self.global.global_dl.rate_bps() == 0
            && self.torrent.dl.rate_bps() == 0
            && self.peer.dl.rate_bps() == 0
        {
            return Ok(want);
        }
        let now_ms = self.global.clock.now_ms();
        consume_three_tiers(
            &self.global.global_dl,
            &self.torrent.dl,
            &self.peer.dl,
            want,
            now_ms,
        )
    }

    /// Reserves up to `want` upload bytes across Global, Torrent, and Peer buckets.
    pub fn try_acquire_ul(&self, want: usize) -> Result<usize, u64> {
        if want == 0 {
            return Ok(0);
        }
        if self.global.global_ul.rate_bps() == 0
            && self.torrent.ul.rate_bps() == 0
            && self.peer.ul.rate_bps() == 0
        {
            return Ok(want);
        }
        let now_ms = self.global.clock.now_ms();
        consume_three_tiers(
            &self.global.global_ul,
            &self.torrent.ul,
            &self.peer.ul,
            want,
            now_ms,
        )
    }

    /// Refunds unused reserved download bytes back to all active tiers.
    pub fn refund_dl(&self, bytes: usize) {
        if bytes == 0
            || (self.global.global_dl.rate_bps() == 0
                && self.torrent.dl.rate_bps() == 0
                && self.peer.dl.rate_bps() == 0)
        {
            return;
        }
        let now_ms = self.global.clock.now_ms();
        self.global.global_dl.refund(bytes, now_ms);
        self.torrent.dl.refund(bytes, now_ms);
        self.peer.dl.refund(bytes, now_ms);
    }

    /// Refunds unused reserved upload bytes back to all active tiers.
    pub fn refund_ul(&self, bytes: usize) {
        if bytes == 0
            || (self.global.global_ul.rate_bps() == 0
                && self.torrent.ul.rate_bps() == 0
                && self.peer.ul.rate_bps() == 0)
        {
            return;
        }
        let now_ms = self.global.clock.now_ms();
        self.global.global_ul.refund(bytes, now_ms);
        self.torrent.ul.refund(bytes, now_ms);
        self.peer.ul.refund(bytes, now_ms);
    }
}

fn consume_three_tiers(
    global: &AtomicTokenBucket,
    torrent: &AtomicTokenBucket,
    peer: &AtomicTokenBucket,
    want: usize,
    now_ms: u64,
) -> Result<usize, u64> {
    if want == 0 {
        return Ok(0);
    }
    let g_rate = global.rate_bps();
    let t_rate = torrent.rate_bps();
    let p_rate = peer.rate_bps();
    if g_rate == 0 && t_rate == 0 && p_rate == 0 {
        return Ok(want);
    }

    let mut max_wait = 0_u64;
    let g_avail = match global.peek_available(now_ms) {
        Ok(n) => n,
        Err(w) => {
            max_wait = max_wait.max(w);
            0
        }
    };
    let t_avail = match torrent.peek_available(now_ms) {
        Ok(n) => n,
        Err(w) => {
            max_wait = max_wait.max(w);
            0
        }
    };
    let p_avail = match peer.peek_available(now_ms) {
        Ok(n) => n,
        Err(w) => {
            max_wait = max_wait.max(w);
            0
        }
    };
    let pre_grant = want.min(g_avail).min(t_avail).min(p_avail);
    if pre_grant == 0 {
        return Err(max_wait.max(1));
    }

    let g_got = global.try_consume_up_to(pre_grant, now_ms)?;
    let t_got = match torrent.try_consume_up_to(g_got, now_ms) {
        Ok(n) => n,
        Err(w) => {
            global.refund(g_got, now_ms);
            return Err(w);
        }
    };
    let p_got = match peer.try_consume_up_to(t_got, now_ms) {
        Ok(n) => n,
        Err(w) => {
            global.refund(g_got, now_ms);
            torrent.refund(t_got, now_ms);
            return Err(w);
        }
    };

    let actual = g_got.min(t_got).min(p_got);
    global.refund(g_got.saturating_sub(actual), now_ms);
    torrent.refund(t_got.saturating_sub(actual), now_ms);
    peer.refund(p_got.saturating_sub(actual), now_ms);
    Ok(actual)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_sim::SimClock;

    #[test]
    fn token_bucket_refill_and_millibyte_precision() {
        let bucket = AtomicTokenBucket::new(500, 0);
        // Drain initial 16 KiB burst completely.
        let mut drained = 0_usize;
        while let Ok(n) = bucket.try_consume_up_to(64 * 1024, 0) {
            drained = drained.saturating_add(n);
            if drained > 100_000 {
                break;
            }
        }
        assert_eq!(drained, 16_384);
        assert!(bucket.try_consume_up_to(1, 0).is_err());

        // Advancing 1 ms at 500 B/s yields 0.5 bytes -> still waiting cleanly.
        assert!(bucket.try_consume_up_to(1, 1).is_err());
        // Advancing to 2 ms at 500 B/s yields 1.0 whole byte -> no sub-ms truncation loss!
        assert_eq!(bucket.try_consume_up_to(10, 2), Ok(1));
        assert!(bucket.try_consume_up_to(1, 2).is_err());

        // Advancing 2 seconds yields 1000 bytes cleanly.
        assert_eq!(bucket.try_consume_up_to(4096, 2_002), Ok(1_000));
    }

    fn drain(bucket: &AtomicTokenBucket, now_ms: u64) -> usize {
        let mut drained = 0_usize;
        while let Ok(n) = bucket.try_consume_up_to(64 * 1024, now_ms) {
            drained = drained.saturating_add(n);
            if drained > 100_000_000 {
                break;
            }
        }
        drained
    }

    #[test]
    fn older_now_never_refills_and_never_rewinds_the_stamp() {
        let bucket = AtomicTokenBucket::new(1_000, 10_000);
        assert_eq!(drain(&bucket, 10_000), 16_384);

        // A racing task that sampled the clock 1 s earlier must see zero elapsed time. Before the
        // fix the wrapping 28-bit subtraction read this as ~74 h and handed out a full burst.
        assert!(bucket.try_consume_up_to(64 * 1024, 9_000).is_err());
        assert!(bucket.peek_available(9_000).is_err());
        // The empty-bucket path must not have rewound the stored stamp to 9_000 either: asking
        // again at the original time still finds nothing (a rewound stamp would refill 1_000 B).
        assert!(bucket.try_consume_up_to(64 * 1024, 10_000).is_err());
        // A stale refund keeps the stamp too, and a stale rate update does not rewind it.
        bucket.refund(100, 9_500);
        bucket.set_rate_bps(1_000, 9_000);
        assert_eq!(bucket.try_consume_up_to(64 * 1024, 10_000), Ok(100));
        assert!(bucket.try_consume_up_to(1, 10_000).is_err());

        // Time genuinely moving forward refills exactly rate * elapsed, measured from 10_000.
        assert_eq!(bucket.try_consume_up_to(64 * 1024, 10_500), Ok(500));
        // And a second stale caller right after is still refused.
        assert!(bucket.try_consume_up_to(64 * 1024, 10_499).is_err());
        assert_eq!(bucket.try_consume_up_to(64 * 1024, 11_500), Ok(1_000));
    }

    #[test]
    fn genuine_28_bit_wraparound_still_refills() {
        let wrap = 1_u64 << 28;
        let start = wrap.saturating_sub(10);
        let bucket = AtomicTokenBucket::new(1_000, start);
        assert_eq!(drain(&bucket, start), 16_384);
        // 1_000 ms later the 28-bit stamp has wrapped past zero; the refill must still be exact.
        let later = wrap.saturating_add(990);
        assert_eq!(bucket.try_consume_up_to(64 * 1024, later), Ok(1_000));
        // A caller from before the wrap is stale, not "74 hours ahead".
        assert!(bucket.try_consume_up_to(64 * 1024, start).is_err());
        assert_eq!(
            bucket.try_consume_up_to(64 * 1024, later.saturating_add(250)),
            Ok(250)
        );
    }

    #[test]
    fn racing_tasks_with_skewed_clock_samples_cannot_exceed_burst_plus_rate() {
        // Eight tasks hammer one bucket, each presenting timestamps that jitter backwards by up
        // to 7 ms relative to the others. Total grants are bounded by the initial burst plus
        // rate * (newest timestamp - start); the old wrapping maths granted a burst per rewind.
        let rate = 100_000_u64;
        let bucket = Arc::new(AtomicTokenBucket::new(rate, 1_000));
        let mut handles = Vec::new();
        for task in 0_u64..8 {
            let bucket = Arc::clone(&bucket);
            handles.push(std::thread::spawn(move || {
                let mut got = 0_u64;
                for step in 0_u64..2_000 {
                    let now = 1_000_u64
                        .saturating_add(step)
                        .saturating_sub(task.min(step));
                    if let Ok(n) = bucket.try_consume_up_to(4_096, now) {
                        got = got.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
                    }
                }
                got
            }));
        }
        let mut total = 0_u64;
        for handle in handles {
            total = total.saturating_add(handle.join().unwrap_or(u64::MAX));
        }
        // Initial tokens are 10% of the rate (>= 16 KiB floor); 1_999 ms elapse at most.
        let bound = (rate / 10)
            .max(MIN_BUCKET_BURST_BYTES)
            .saturating_add(rate.saturating_mul(1_999) / 1_000);
        assert!(total <= bound, "granted {total} bytes, bound {bound}");
    }

    #[test]
    fn torrent_handle_draws_from_global_and_torrent_download_buckets() {
        let clock = Arc::new(SimClock::new());
        clock.advance_ms(1_000);
        let limiter = SessionRateLimiter::new(clock.clone());
        let t1 = TorrentId(7);
        limiter.set_global_limits_bps(100_000, 0);
        limiter.set_torrent_limits_bps(t1, 40_000, 0);
        let web = limiter.for_torrent(t1);
        let peer = limiter.for_peer(t1, PeerKey(1));

        // The torrent tier (16 KiB initial burst) is the binding one, and the peer handle sees
        // the web-seed draw because both share the torrent and global buckets.
        assert_eq!(web.try_acquire_dl(64 * 1024), Ok(16_384));
        assert!(web.try_acquire_dl(1).is_err());
        assert!(peer.try_acquire_dl(1).is_err());

        clock.advance_ms(250);
        assert_eq!(peer.try_acquire_dl(4_000), Ok(4_000));
        assert_eq!(web.try_acquire_dl(64 * 1024), Ok(6_000));
        web.refund_dl(1_000);
        assert_eq!(peer.try_acquire_dl(64 * 1024), Ok(1_000));
    }

    #[test]
    fn three_tier_limiter_enforces_strictest_ceiling_without_leaking_tokens() {
        let clock = Arc::new(SimClock::new());
        clock.advance_ms(1_000);
        let limiter = SessionRateLimiter::new(clock.clone());
        let t1 = TorrentId(1);
        let p1 = PeerKey(1);
        let p2 = PeerKey(2);

        limiter.set_global_limits_bps(100_000, 50_000);
        limiter.set_torrent_limits_bps(t1, 40_000, 30_000);
        limiter.set_peer_limits_bps(t1, p1, 20_000, 0);

        let h1 = limiter.for_peer(t1, p1);
        let h2 = limiter.for_peer(t1, p2);

        // Consume all of p1's initial burst (16 KiB floor), draining torrent's 16 KiB initial floor too.
        let got_p1 = h1.try_acquire_dl(64 * 1024).unwrap_or(0);
        assert_eq!(got_p1, 16_384);
        assert!(h1.try_acquire_dl(1).is_err());
        assert!(h2.try_acquire_dl(1).is_err());

        // Advance 500 ms: p1 earns 10_000 bytes (peer cap 20_000 B/s),
        // torrent earns 20_000 bytes (torrent cap 40_000 B/s), global earns 50_000 bytes.
        clock.advance_ms(500);
        assert_eq!(h1.try_acquire_dl(64 * 1024), Ok(10_000));
        assert_eq!(h2.try_acquire_dl(64 * 1024), Ok(10_000));
        assert!(h2.try_acquire_dl(1).is_err());
    }

    #[test]
    fn unlimited_fast_path_skips_clock_calls() {
        use core::sync::atomic::AtomicUsize;

        struct CountingClock(AtomicUsize);
        impl Clock for CountingClock {
            fn now_ms(&self) -> u64 {
                self.0.fetch_add(1, Ordering::Relaxed);
                1_000
            }
            fn now_us(&self) -> u64 {
                1_000_000
            }
            fn sleep_ms(&self, _ms: u64) -> bt_sim::BoxFuture<'static, ()> {
                Box::pin(async {})
            }
            fn sleep_until_ms(&self, _ts_ms: u64) -> bt_sim::BoxFuture<'static, ()> {
                Box::pin(async {})
            }
        }

        let clock = Arc::new(CountingClock(AtomicUsize::new(0)));
        let limiter = SessionRateLimiter::new(clock.clone());
        let h = limiter.for_peer(TorrentId(1), PeerKey(1));
        let before = clock.0.load(Ordering::Relaxed);

        assert_eq!(h.try_acquire_dl(16_384), Ok(16_384));
        assert_eq!(h.try_acquire_ul(16_384), Ok(16_384));
        h.refund_dl(1_024);
        h.refund_ul(1_024);
        assert_eq!(
            clock.0.load(Ordering::Relaxed),
            before,
            "unlimited fast path must not invoke clock.now_ms()"
        );

        limiter.set_global_limits_bps(100_000, 0);
        assert_eq!(h.try_acquire_dl(16_384), Ok(16_384));
        let after_dl = clock.0.load(Ordering::Relaxed);
        assert!(after_dl > before);
        // Upload stays unlimited and skips clock even when download is limited.
        assert_eq!(h.try_acquire_ul(16_384), Ok(16_384));
        h.refund_ul(512);
        assert_eq!(clock.0.load(Ordering::Relaxed), after_dl);
    }
}
