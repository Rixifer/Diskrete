//! Sliding-window throughput and smoothed ETA estimator for peers and swarms (`bt-core`).

/// Default sliding window duration for peer and torrent speed estimates (`5 s`).
pub const PEER_RATE_WINDOW_SECS: usize = 5;
/// Default sliding window duration for torrent display speeds (`5 s`).
pub const TORRENT_RATE_WINDOW_SECS: usize = 5;
/// Longer sliding window duration used for ETA estimates (`15 s`).
pub const TORRENT_ETA_WINDOW_SECS: usize = 15;
/// Upper bound on displayable ETA values (`100 days`); values above this report `None`.
pub const MAX_DISPLAY_ETA_SECS: u64 = 8_640_000;

/// Fixed-size 1-second ring buffer computing a continuous sliding average over `SLOTS - 1`
/// seconds without sawtooth drops at bucket boundaries.
#[derive(Clone, Debug)]
pub struct SlidingRateWindow<const SLOTS: usize> {
    buckets: [u64; SLOTS],
    current_sec: u64,
    started_ms: u64,
    has_any: bool,
}

impl<const SLOTS: usize> SlidingRateWindow<SLOTS> {
    const fn window_secs() -> usize {
        if SLOTS > 1 {
            SLOTS.saturating_sub(1)
        } else {
            1
        }
    }

    /// Creates an empty rate window anchored at `now_ms`.
    #[must_use]
    pub fn new(now_ms: u64) -> Self {
        Self {
            buckets: [0_u64; SLOTS],
            current_sec: now_ms.checked_div(1_000).unwrap_or(0),
            started_ms: now_ms,
            has_any: false,
        }
    }

    fn slot_index(sec: u64) -> usize {
        let slots = u64::try_from(SLOTS).unwrap_or(1).max(1);
        sec.checked_rem(slots)
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(0)
    }

    /// Advances the ring buffer to `now_ms`, zeroing expired 1-second buckets.
    pub fn advance(&mut self, now_ms: u64) {
        let sec = now_ms.checked_div(1_000).unwrap_or(0);
        if !self.has_any {
            self.current_sec = sec;
            self.started_ms = now_ms;
            return;
        }
        if sec <= self.current_sec {
            return;
        }
        let delta = sec.saturating_sub(self.current_sec);
        let slots_u64 = u64::try_from(SLOTS).unwrap_or(1).max(1);
        if delta >= slots_u64 {
            self.buckets = [0_u64; SLOTS];
            self.has_any = false;
            self.current_sec = sec;
            self.started_ms = now_ms;
            return;
        }
        for step in 1..=delta {
            let target = self.current_sec.saturating_add(step);
            let idx = Self::slot_index(target);
            if let Some(slot) = self.buckets.get_mut(idx) {
                *slot = 0;
            }
        }
        self.current_sec = sec;
        if self.buckets.iter().all(|&b| b == 0) {
            self.has_any = false;
        }
    }

    /// Records `bytes` transferred at `now_ms`.
    pub fn record(&mut self, bytes: u64, now_ms: u64) {
        self.advance(now_ms);
        if bytes == 0 {
            return;
        }
        if !self.has_any {
            self.has_any = true;
            self.started_ms = now_ms;
            self.current_sec = now_ms.checked_div(1_000).unwrap_or(0);
        }
        let idx = Self::slot_index(self.current_sec);
        if let Some(slot) = self.buckets.get_mut(idx) {
            *slot = slot.saturating_add(bytes);
        }
    }

    fn bucket_at(&self, target_sec: u64) -> u64 {
        let slots_u64 = u64::try_from(SLOTS).unwrap_or(1).max(1);
        if target_sec > self.current_sec || self.current_sec.saturating_sub(target_sec) >= slots_u64
        {
            return 0;
        }
        let idx = Self::slot_index(target_sec);
        self.buckets.get(idx).copied().unwrap_or(0)
    }

    /// Computes the continuous smoothed bytes/sec over `[now_ms - window, now_ms]`.
    #[must_use]
    pub fn rate_bps(&self, now_ms: u64) -> u64 {
        if !self.has_any {
            return 0;
        }
        let n = u64::try_from(Self::window_secs()).unwrap_or(1).max(1);
        let now_sec = now_ms.checked_div(1_000).unwrap_or(0);
        let sec = now_sec.max(self.current_sec);
        let frac_ms = if now_sec < self.current_sec {
            0
        } else {
            now_ms.checked_rem(1_000).unwrap_or(0)
        };
        let delta = sec.saturating_sub(self.current_sec);
        if delta > n {
            return 0;
        }

        let mut total = u128::from(self.bucket_at(sec));
        for k in 1..n {
            if let Some(s) = sec.checked_sub(k) {
                total = total.saturating_add(u128::from(self.bucket_at(s)));
            }
        }
        if let Some(oldest_s) = sec.checked_sub(n) {
            let weight = u128::from(1_000_u64.saturating_sub(frac_ms));
            let partial_oldest = u128::from(self.bucket_at(oldest_s))
                .saturating_mul(weight)
                .checked_div(1_000)
                .unwrap_or(0);
            total = total.saturating_add(partial_oldest);
        }

        let max_win_ms = n.saturating_mul(1_000);
        let window_ms = now_ms
            .saturating_sub(self.started_ms)
            .clamp(1_000, max_win_ms);
        let scaled = total
            .saturating_mul(1_000)
            .checked_div(u128::from(window_ms))
            .unwrap_or(0);
        u64::try_from(scaled).unwrap_or(u64::MAX)
    }

    /// Returns `true` when the window contains no non-zero rate at `now_ms`.
    #[must_use]
    pub fn is_zero(&self, now_ms: u64) -> bool {
        !self.has_any || self.rate_bps(now_ms) == 0
    }
}

/// Per-torrent sliding rate windows and 1 Hz published speed/ETA values.
#[derive(Clone, Debug)]
pub struct TorrentRateTrackers {
    dl_window: SlidingRateWindow<6>,
    ul_window: SlidingRateWindow<6>,
    eta_dl_window: SlidingRateWindow<16>,
    published_dl_bps: u64,
    published_ul_bps: u64,
    published_eta_secs: Option<u64>,
    last_publish_ms: u64,
    has_published: bool,
}

impl TorrentRateTrackers {
    /// Creates a new tracker set anchored at `now_ms`.
    #[must_use]
    pub fn new(now_ms: u64) -> Self {
        Self {
            dl_window: SlidingRateWindow::new(now_ms),
            ul_window: SlidingRateWindow::new(now_ms),
            eta_dl_window: SlidingRateWindow::new(now_ms),
            published_dl_bps: 0,
            published_ul_bps: 0,
            published_eta_secs: None,
            last_publish_ms: now_ms,
            has_published: false,
        }
    }

    /// Returns the currently published download rate (`bytes/sec`).
    #[must_use]
    pub const fn published_dl_bps(&self) -> u64 {
        self.published_dl_bps
    }

    /// Returns the currently published upload rate (`bytes/sec`).
    #[must_use]
    pub const fn published_ul_bps(&self) -> u64 {
        self.published_ul_bps
    }

    /// Returns the currently published ETA in seconds, if meaningful.
    #[must_use]
    pub const fn published_eta_secs(&self) -> Option<u64> {
        self.published_eta_secs
    }

    /// Records downloaded bytes and republishes if at least 1 second has elapsed since last publish.
    pub fn record_download(
        &mut self,
        bytes: u64,
        now_ms: u64,
        left_bytes: u64,
        metadata_known: bool,
        is_finished: bool,
    ) {
        self.dl_window.record(bytes, now_ms);
        self.eta_dl_window.record(bytes, now_ms);
        if !self.has_published || now_ms.saturating_sub(self.last_publish_ms) >= 1_000 {
            self.refresh_published(now_ms, left_bytes, metadata_known, is_finished);
        }
    }

    /// Records uploaded bytes and republishes if at least 1 second has elapsed since last publish.
    pub fn record_upload(
        &mut self,
        bytes: u64,
        now_ms: u64,
        left_bytes: u64,
        metadata_known: bool,
        is_finished: bool,
    ) {
        self.ul_window.record(bytes, now_ms);
        if !self.has_published || now_ms.saturating_sub(self.last_publish_ms) >= 1_000 {
            self.refresh_published(now_ms, left_bytes, metadata_known, is_finished);
        }
    }

    /// Advances all windows and republishes on a 1 Hz cadence. Returns `true` if any published
    /// speed or ETA value changed.
    pub fn on_tick(
        &mut self,
        now_ms: u64,
        left_bytes: u64,
        metadata_known: bool,
        is_finished: bool,
    ) -> bool {
        self.dl_window.advance(now_ms);
        self.ul_window.advance(now_ms);
        self.eta_dl_window.advance(now_ms);
        if !self.has_published || now_ms.saturating_sub(self.last_publish_ms) >= 1_000 {
            let prev = (
                self.published_dl_bps,
                self.published_ul_bps,
                self.published_eta_secs,
            );
            self.refresh_published(now_ms, left_bytes, metadata_known, is_finished);
            let next = (
                self.published_dl_bps,
                self.published_ul_bps,
                self.published_eta_secs,
            );
            return prev != next;
        }
        false
    }

    /// Recomputes published download/upload speeds and smoothed ETA from current windows.
    pub fn refresh_published(
        &mut self,
        now_ms: u64,
        left_bytes: u64,
        metadata_known: bool,
        is_finished: bool,
    ) {
        self.published_dl_bps = if is_finished {
            0
        } else {
            self.dl_window.rate_bps(now_ms)
        };
        self.published_ul_bps = self.ul_window.rate_bps(now_ms);
        self.published_eta_secs = if is_finished || !metadata_known || left_bytes == 0 {
            None
        } else {
            let eta_bps = self.eta_dl_window.rate_bps(now_ms);
            let eff = if eta_bps > 0 {
                eta_bps
            } else {
                self.published_dl_bps
            };
            if eff == 0 {
                None
            } else {
                let secs = left_bytes
                    .saturating_add(eff.saturating_sub(1))
                    .checked_div(eff)
                    .unwrap_or(u64::MAX);
                (secs <= MAX_DISPLAY_ETA_SECS).then_some(secs)
            }
        };
        self.last_publish_ms = now_ms;
        self.has_published = true;
    }

    /// Clears published download speed and ETA immediately upon torrent completion.
    pub fn clear_download_on_finish(&mut self) {
        self.published_dl_bps = 0;
        self.published_eta_secs = None;
    }

    /// Returns `true` when all windows and published values have decayed completely to zero.
    #[must_use]
    pub fn is_idle(&self, now_ms: u64) -> bool {
        self.dl_window.is_zero(now_ms)
            && self.ul_window.is_zero(now_ms)
            && self.eta_dl_window.is_zero(now_ms)
            && self.published_dl_bps == 0
            && self.published_ul_bps == 0
            && self.published_eta_secs.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_stream_stays_smooth_across_bucket_rollovers() {
        let mut win: SlidingRateWindow<6> = SlidingRateWindow::new(0);
        // Feed steady 250_000 B every 250 ms (= 1_000_000 B/s) for 15 seconds.
        let mut samples = Vec::new();
        for step in 0..60_u64 {
            let t = step.saturating_mul(250);
            win.record(250_000, t);
            if t >= 5_000 {
                samples.push(win.rate_bps(t));
            }
        }
        for rate in samples {
            let diff = rate.abs_diff(1_000_000);
            assert!(
                diff <= 50_000,
                "expected ~1_000_000 B/s without sawtooth dip, got {rate}"
            );
        }
    }

    #[test]
    fn first_second_traffic_reports_positive_rate_and_decays_to_idle() {
        let mut rt = TorrentRateTrackers::new(10_000);
        rt.record_download(16_384, 10_000, 1_048_576, true, false);
        assert_eq!(rt.published_dl_bps(), 16_384);
        assert!(rt.published_eta_secs().is_some());
        assert!(!rt.is_idle(10_000));

        // After > 5s without download, 5s speed hits 0 and after 15s ETA window empties too.
        let _ = rt.on_tick(16_500, 1_048_576, true, false);
        assert_eq!(rt.published_dl_bps(), 0);
        let _ = rt.on_tick(27_000, 1_048_576, true, false);
        assert_eq!(rt.published_eta_secs(), None);
        assert!(rt.is_idle(27_000));
    }

    #[test]
    fn eta_smooths_brief_dip_respects_cap_and_clears_on_finish() {
        let mut rt = TorrentRateTrackers::new(0);
        // Steady 1 MiB/s for 12 seconds.
        for sec in 0..12_u64 {
            let t = sec.saturating_mul(1_000);
            rt.record_download(1_000_000, t, 100_000_000, true, false);
        }
        let steady_eta = rt.published_eta_secs().unwrap_or(0);
        assert!((90..=110).contains(&steady_eta), "eta={steady_eta}");

        // Brief 1-second stall (0 bytes at sec 12): 15s ETA window avoids jumping wildly.
        let changed = rt.on_tick(13_000, 100_000_000, true, false);
        assert!(changed);
        let dipped_eta = rt.published_eta_secs().unwrap_or(0);
        assert!(
            dipped_eta <= 125,
            "15s ETA window should absorb brief dip cleanly, got {dipped_eta}"
        );

        // Huge remaining bytes yields ETA > MAX_DISPLAY_ETA_SECS -> None.
        let mut huge = TorrentRateTrackers::new(0);
        huge.record_download(1, 0, u64::MAX, true, false);
        assert_eq!(huge.published_eta_secs(), None);

        // Finishing clears download rate and ETA immediately.
        rt.clear_download_on_finish();
        assert_eq!(rt.published_dl_bps(), 0);
        assert_eq!(rt.published_eta_secs(), None);
    }
}
