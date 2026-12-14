//! Native BEP 29 / RFC 6817 LEDBAT delay-based congestion control, RFC 6298 RTT/RTO
//! estimation, 2-minute sliding base-delay history resilient to clock drift,
//! and optional RFC 8312 CUBIC seedbox mode.

use crate::seq::{ts_diff_signed, ts_min};

/// BEP 29 / RFC 6817 LEDBAT target queuing delay (`100 ms`).
pub const LEDBAT_TARGET_DELAY_US: u32 = 100_000;
/// Rolling base-delay window length (`120 s` = 2 minutes).
pub const BASE_DELAY_WINDOW_US: u64 = 120_000_000;
/// Number of 10-second sliding buckets in the 2-minute base-delay filter.
pub const BASE_DELAY_BUCKETS: usize = 12;
/// Duration of each base-delay bucket (`10 s`).
pub const BASE_DELAY_BUCKET_US: u64 = 10_000_000;
/// Minimum RTO (`200 ms`).
pub const MIN_RTO_US: u64 = 200_000;
/// Initial RTO before the first RTT sample (`500 ms`).
pub const INITIAL_RTO_US: u64 = 500_000;
/// Maximum RTO backoff ceiling (`60 s`).
pub const MAX_RTO_US: u64 = 60_000_000;
/// Maximum legitimate negative one-way delay drift before rejecting a bogus timestamp outlier (`10 s`).
const MAX_NEGATIVE_DRIFT_GUARD_US: i32 = -10_000_000;
/// RFC 6817 current-delay filter length.
const CURRENT_FILTER_LEN: usize = 2;

/// Selectable congestion control algorithm.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CongestionAlgorithm {
    /// Default BEP 29 / RFC 6817 delay-based scavenger LEDBAT (100 ms target).
    #[default]
    Ledbat,
    /// Optional RFC 8312 loss-based CUBIC mode for datacenter seedboxes.
    Cubic,
}

/// RFC 6298 smoothed RTT and retransmission timeout estimator.
#[derive(Clone, Debug)]
pub struct RttEstimator {
    srtt_us: Option<u64>,
    rttvar_us: u64,
    rto_us: u64,
}

impl Default for RttEstimator {
    fn default() -> Self {
        Self::new()
    }
}

impl RttEstimator {
    /// Creates an RTT estimator initialized to `INITIAL_RTO_US` (`500 ms`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            srtt_us: None,
            rttvar_us: 0,
            rto_us: INITIAL_RTO_US,
        }
    }

    /// Incorporates a Karn-clean (non-retransmitted) RTT sample in microseconds.
    pub fn on_sample(&mut self, rtt_us: u64) {
        let clamped = rtt_us.max(100);
        match self.srtt_us {
            None => {
                self.srtt_us = Some(clamped);
                self.rttvar_us = clamped / 2;
            }
            Some(prev_srtt) => {
                let abs_err = prev_srtt.abs_diff(clamped);
                self.rttvar_us = (self.rttvar_us.saturating_mul(3).saturating_add(abs_err)) / 4;
                self.srtt_us = Some((prev_srtt.saturating_mul(7).saturating_add(clamped)) / 8);
            }
        }
        let srtt = self.srtt_us.unwrap_or(clamped);
        let k_var = self.rttvar_us.saturating_mul(4).max(10_000);
        self.rto_us = srtt.saturating_add(k_var).clamp(MIN_RTO_US, MAX_RTO_US);
    }

    /// Applies RFC 6298 exponential backoff on RTO expiry.
    pub fn on_timeout(&mut self) {
        self.rto_us = self.rto_us.saturating_mul(2).min(MAX_RTO_US);
    }

    /// Returns smoothed RTT in microseconds (defaulting to `200 ms` before first sample).
    #[must_use]
    pub fn srtt_us(&self) -> u64 {
        self.srtt_us.unwrap_or(MIN_RTO_US)
    }

    /// Returns smoothed RTT in milliseconds.
    #[must_use]
    pub fn srtt_ms(&self) -> u32 {
        let ms = self.srtt_us.unwrap_or(0) / 1_000;
        u32::try_from(ms).unwrap_or(u32::MAX)
    }

    /// Returns current retransmission timeout in microseconds.
    #[must_use]
    pub const fn rto_us(&self) -> u64 {
        self.rto_us
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct DelayBucket {
    epoch: u64,
    min_delay_us: u32,
    populated: bool,
}

/// 2-minute sliding window base-delay history (`12 * 10s` buckets) using modular
/// 32-bit comparisons so wraparound and `±50 ppm` clock drift never collapse throughput.
#[derive(Clone, Debug)]
pub struct BaseDelayHistory {
    buckets: [DelayBucket; BASE_DELAY_BUCKETS],
    last_base_us: Option<u32>,
}

impl Default for BaseDelayHistory {
    fn default() -> Self {
        Self::new()
    }
}

impl BaseDelayHistory {
    /// Creates an empty 2-minute base-delay history.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buckets: [DelayBucket {
                epoch: 0,
                min_delay_us: 0,
                populated: false,
            }; BASE_DELAY_BUCKETS],
            last_base_us: None,
        }
    }

    /// Records a one-way delay measurement (`timestamp_diff_us`) at `now_us`,
    /// returning `(base_delay_us, queuing_delay_us)`.
    pub fn record(&mut self, now_us: u64, sample_us: u32) -> (u32, u32) {
        let cur_epoch = now_us / BASE_DELAY_BUCKET_US;
        let oldest_valid_epoch = cur_epoch
            .saturating_sub(u64::try_from(BASE_DELAY_BUCKETS.saturating_sub(1)).unwrap_or(11));

        // Expire any buckets older than the 2-minute sliding window.
        for bucket in &mut self.buckets {
            if bucket.populated && bucket.epoch < oldest_valid_epoch {
                bucket.populated = false;
            }
        }

        // Compute existing minimum across active buckets before checking outlier guard.
        let existing_min = self.active_min();
        if let Some(prev_base) = existing_min {
            let signed = ts_diff_signed(sample_us, prev_base);
            if signed < MAX_NEGATIVE_DRIFT_GUARD_US {
                // Reject extreme negative jump (e.g., hostile `0xFFFF_FFFF` or uninitialized sample).
                let q = 0;
                return (prev_base, q);
            }
        }

        let bucket_count = u64::try_from(BASE_DELAY_BUCKETS).unwrap_or(12);
        let slot_idx =
            usize::try_from(cur_epoch.checked_rem(bucket_count).unwrap_or(0)).unwrap_or(0);
        if let Some(slot) = self.buckets.get_mut(slot_idx) {
            if !slot.populated || slot.epoch != cur_epoch {
                *slot = DelayBucket {
                    epoch: cur_epoch,
                    min_delay_us: sample_us,
                    populated: true,
                };
            } else {
                slot.min_delay_us = ts_min(slot.min_delay_us, sample_us);
            }
        }

        let base = self.active_min().unwrap_or(sample_us);
        self.last_base_us = Some(base);
        let diff = ts_diff_signed(sample_us, base);
        let queuing_delay = if diff <= 0 {
            0
        } else {
            u32::try_from(diff).unwrap_or(u32::MAX)
        };
        (base, queuing_delay)
    }

    /// Returns the active modular minimum base delay across non-expired buckets.
    #[must_use]
    pub fn current_base_us(&self) -> Option<u32> {
        self.active_min().or(self.last_base_us)
    }

    fn active_min(&self) -> Option<u32> {
        let mut best: Option<u32> = None;
        for bucket in &self.buckets {
            if bucket.populated {
                best = Some(match best {
                    None => bucket.min_delay_us,
                    Some(prev) => ts_min(prev, bucket.min_delay_us),
                });
            }
        }
        best
    }
}

/// Congestion controller supporting BEP 29 LEDBAT (default) and RFC 8312 CUBIC.
#[derive(Clone, Debug)]
pub struct CongestionController {
    algorithm: CongestionAlgorithm,
    mss: u32,
    cwnd_bytes: f64,
    ssthresh_bytes: f64,
    max_cwnd_bytes: u32,
    base_history: BaseDelayHistory,
    recent_queuing_delays: [u32; CURRENT_FILTER_LEN],
    recent_delay_count: usize,
    recent_delay_cursor: usize,
    last_base_delay_us: u32,
    last_queuing_delay_us: u32,
    last_loss_us: Option<u64>,
    // CUBIC state
    cubic_epoch_start_us: Option<u64>,
    cubic_w_max_bytes: f64,
    cubic_w_last_max_bytes: f64,
    cubic_k: f64,
    // Telemetry
    pub samples_above_target: u64,
    pub samples_below_target: u64,
    pub congestion_losses: u64,
    pub rto_timeouts: u64,
}

impl CongestionController {
    /// Creates a new congestion controller starting at `2 * mss` with RFC 6817 `1 * mss` floor.
    #[must_use]
    pub fn new(algorithm: CongestionAlgorithm, mss: u32, max_cwnd_bytes: u32) -> Self {
        let safe_mss = mss.max(64);
        let init_cwnd = safe_mss.saturating_mul(2).min(max_cwnd_bytes.max(safe_mss));
        Self {
            algorithm,
            mss: safe_mss,
            cwnd_bytes: f64::from(init_cwnd),
            ssthresh_bytes: f64::from(max_cwnd_bytes.max(safe_mss)),
            max_cwnd_bytes: max_cwnd_bytes.max(safe_mss),
            base_history: BaseDelayHistory::new(),
            recent_queuing_delays: [0; CURRENT_FILTER_LEN],
            recent_delay_count: 0,
            recent_delay_cursor: 0,
            last_base_delay_us: 0,
            last_queuing_delay_us: 0,
            last_loss_us: None,
            cubic_epoch_start_us: None,
            cubic_w_max_bytes: 0.0,
            cubic_w_last_max_bytes: 0.0,
            cubic_k: 0.0,
            samples_above_target: 0,
            samples_below_target: 0,
            congestion_losses: 0,
            rto_timeouts: 0,
        }
    }

    /// Updates MSS after PLPMTUD discovers a larger path MTU without collapsing or corrupting `cwnd`.
    pub fn set_mss(&mut self, new_mss: u32) {
        let ceiling = self.max_cwnd_bytes.max(64);
        let safe_mss = new_mss.max(64).min(ceiling);
        self.mss = safe_mss;
        self.cwnd_bytes = self
            .cwnd_bytes
            .clamp(f64::from(safe_mss), f64::from(ceiling));
    }

    /// Returns the active congestion window in bytes (always `>= 1 * MSS`).
    #[must_use]
    pub fn cwnd_bytes(&self) -> u32 {
        let floor = self.mss;
        let raw = self.cwnd_bytes.round();
        if !raw.is_finite() || raw <= f64::from(floor) {
            floor
        } else if raw >= f64::from(self.max_cwnd_bytes) {
            self.max_cwnd_bytes
        } else {
            #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let val = raw as u32;
            val.clamp(floor, self.max_cwnd_bytes)
        }
    }

    /// Returns the latest observed base delay in microseconds.
    #[must_use]
    pub const fn base_delay_us(&self) -> u32 {
        self.last_base_delay_us
    }

    /// Returns the latest filtered queuing delay above base delay in microseconds.
    #[must_use]
    pub const fn current_delay_us(&self) -> u32 {
        self.last_queuing_delay_us
    }

    /// Returns CUBIC `W_max` in bytes.
    #[must_use]
    pub const fn cubic_w_max_bytes(&self) -> f64 {
        self.cubic_w_max_bytes
    }

    /// Returns CUBIC `W_last_max` in bytes.
    #[must_use]
    pub const fn cubic_w_last_max_bytes(&self) -> f64 {
        self.cubic_w_last_max_bytes
    }

    /// Returns CUBIC `K` inflection time in seconds.
    #[must_use]
    pub const fn cubic_k(&self) -> f64 {
        self.cubic_k
    }

    /// Records an incoming delay sample (`timestamp_diff_us`) and updates `cwnd` on ACK.
    pub fn on_ack(
        &mut self,
        now_us: u64,
        acked_bytes: u32,
        in_flight_before_ack: u32,
        delay_sample_us: Option<u32>,
        srtt_us: u64,
    ) {
        if let Some(sample) = delay_sample_us {
            let (base, raw_q) = self.base_history.record(now_us, sample);
            self.last_base_delay_us = base;
            let filtered_q = self.push_recent_delay(raw_q);
            self.last_queuing_delay_us = filtered_q;
            if filtered_q > LEDBAT_TARGET_DELAY_US {
                self.samples_above_target = self.samples_above_target.saturating_add(1);
            } else {
                self.samples_below_target = self.samples_below_target.saturating_add(1);
            }
        }

        if acked_bytes == 0 {
            return;
        }

        match self.algorithm {
            CongestionAlgorithm::Ledbat => {
                self.on_ack_ledbat(acked_bytes, in_flight_before_ack, delay_sample_us.is_some());
            }
            CongestionAlgorithm::Cubic => {
                self.on_ack_cubic(now_us, acked_bytes, in_flight_before_ack, srtt_us);
            }
        }
    }

    fn push_recent_delay(&mut self, queuing_delay_us: u32) -> u32 {
        if let Some(slot) = self.recent_queuing_delays.get_mut(self.recent_delay_cursor) {
            *slot = queuing_delay_us;
        }
        self.recent_delay_cursor = self.recent_delay_cursor.saturating_add(1) % CURRENT_FILTER_LEN;
        if self.recent_delay_count < CURRENT_FILTER_LEN {
            self.recent_delay_count = self.recent_delay_count.saturating_add(1);
        }
        let mut min_val = u32::MAX;
        for &val in self
            .recent_queuing_delays
            .iter()
            .take(self.recent_delay_count)
        {
            min_val = min_val.min(val);
        }
        if min_val == u32::MAX { 0 } else { min_val }
    }

    fn on_ack_ledbat(
        &mut self,
        acked_bytes: u32,
        in_flight_before_ack: u32,
        had_delay_sample: bool,
    ) {
        let target_f = f64::from(LEDBAT_TARGET_DELAY_US);
        let q_delay_f = if had_delay_sample {
            f64::from(self.last_queuing_delay_us)
        } else {
            0.0
        };
        let off_target = ((target_f - q_delay_f) / target_f).clamp(-1.0, 1.0);

        // RFC 6817: do not inflate cwnd when application-limited (`flight < cwnd / 2`).
        let cwnd_u32 = self.cwnd_bytes();
        if off_target > 0.0 && in_flight_before_ack.saturating_mul(2) < cwnd_u32 {
            return;
        }

        let mss_f = f64::from(self.mss);
        let acked_f = f64::from(acked_bytes);
        let current_cwnd_f = self.cwnd_bytes.max(mss_f);
        let max_inc = acked_f;
        let delta = (off_target * acked_f * mss_f / current_cwnd_f).min(max_inc);
        let next = self.cwnd_bytes + delta;
        self.cwnd_bytes = next.clamp(mss_f, f64::from(self.max_cwnd_bytes));
    }

    fn on_ack_cubic(
        &mut self,
        now_us: u64,
        acked_bytes: u32,
        in_flight_before_ack: u32,
        srtt_us: u64,
    ) {
        let mss_f = f64::from(self.mss);
        let acked_f = f64::from(acked_bytes);
        if in_flight_before_ack.saturating_mul(2) < self.cwnd_bytes() {
            return;
        }

        if self.cwnd_bytes < self.ssthresh_bytes {
            self.cwnd_bytes =
                (self.cwnd_bytes + acked_f).clamp(mss_f, f64::from(self.max_cwnd_bytes));
            return;
        }

        let epoch_start = *self.cubic_epoch_start_us.get_or_insert(now_us);
        let t_secs = (now_us.saturating_sub(epoch_start) as f64) / 1_000_000.0;
        let rtt_secs = ((srtt_us as f64) / 1_000_000.0).max(0.000_1);

        let c_cubic = 0.4_f64;
        // Convert W_max in MSS units for RFC 8312 K calculation, then scale back to bytes.
        let w_max_segs = (self.cubic_w_max_bytes / mss_f).max(2.0);
        let dt = (t_secs + rtt_secs) - self.cubic_k;
        let w_cubic_segs = (c_cubic * dt * dt * dt + w_max_segs).max(self.cwnd_bytes / mss_f);
        let target_bytes = w_cubic_segs * mss_f;

        let cwnd_segs = (self.cwnd_bytes / mss_f).max(1.0);
        let segs_acked = acked_f / mss_f;
        if target_bytes > self.cwnd_bytes {
            let inc_segs = ((target_bytes - self.cwnd_bytes) / mss_f) / cwnd_segs * segs_acked;
            self.cwnd_bytes =
                (self.cwnd_bytes + inc_segs * mss_f).clamp(mss_f, f64::from(self.max_cwnd_bytes));
        } else {
            // Convex/Reno lower bound ensuring forward growth without shrinking.
            let inc_bytes = (0.5 * acked_f * mss_f) / self.cwnd_bytes.max(mss_f);
            self.cwnd_bytes =
                (self.cwnd_bytes + inc_bytes).clamp(mss_f, f64::from(self.max_cwnd_bytes));
        }
    }

    /// Handles fast-retransmit / SACK-detected congestion loss (once per RTT episode).
    pub fn on_loss(&mut self, now_us: u64, srtt_us: u64) {
        let min_gap = srtt_us.max(50_000);
        if let Some(prev) = self.last_loss_us
            && now_us.saturating_sub(prev) < min_gap
        {
            return;
        }
        self.last_loss_us = Some(now_us);
        self.congestion_losses = self.congestion_losses.saturating_add(1);

        let mss_f = f64::from(self.mss);
        match self.algorithm {
            CongestionAlgorithm::Ledbat => {
                self.ssthresh_bytes = (self.cwnd_bytes * 0.5).max(mss_f);
                self.cwnd_bytes = self.ssthresh_bytes;
            }
            CongestionAlgorithm::Cubic => {
                let mut w_max = self.cwnd_bytes;
                if w_max < self.cubic_w_last_max_bytes {
                    self.cubic_w_last_max_bytes = w_max;
                    w_max *= 0.85;
                } else {
                    self.cubic_w_last_max_bytes = w_max;
                }
                self.cubic_w_max_bytes = w_max.max(2.0 * mss_f);
                let c_cubic = 0.4_f64;
                let w_max_segs = self.cubic_w_max_bytes / mss_f;
                self.cubic_k = (w_max_segs * 0.3 / c_cubic).cbrt();
                self.cubic_epoch_start_us = Some(now_us);
                self.ssthresh_bytes = (self.cwnd_bytes * 0.7).max(2.0 * mss_f);
                self.cwnd_bytes = self.ssthresh_bytes;
            }
        }
    }

    /// Handles RTO expiration: resets `cwnd` to the RFC 6817 `1 * MSS` floor.
    pub fn on_timeout(&mut self, now_us: u64) {
        self.rto_timeouts = self.rto_timeouts.saturating_add(1);
        self.last_loss_us = Some(now_us);
        let mss_f = f64::from(self.mss);
        let ssthresh = (self.cwnd_bytes * 0.5).max(2.0 * mss_f);
        if self.algorithm == CongestionAlgorithm::Cubic {
            let mut w_max = self.cwnd_bytes;
            if w_max < self.cubic_w_last_max_bytes {
                self.cubic_w_last_max_bytes = w_max;
                w_max *= 0.85;
            } else {
                self.cubic_w_last_max_bytes = w_max;
            }
            self.cubic_w_max_bytes = w_max.max(2.0 * mss_f);
            let c_cubic = 0.4_f64;
            let w_max_segs = self.cubic_w_max_bytes / mss_f;
            let ssthresh_segs = ssthresh / mss_f;
            self.cubic_k = ((w_max_segs - ssthresh_segs).max(0.0) / c_cubic).cbrt();
        }
        self.ssthresh_bytes = ssthresh;
        self.cwnd_bytes = mss_f;
        self.cubic_epoch_start_us = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_mss_above_max_cwnd_bytes_does_not_panic_and_respects_ceiling() {
        let mut cc = CongestionController::new(CongestionAlgorithm::Ledbat, 500, 1_024);
        cc.set_mss(1_500);
        assert_eq!(cc.cwnd_bytes(), 1_024);
        assert!(cc.cwnd_bytes() <= 1_024);

        let mut cc_tiny = CongestionController::new(CongestionAlgorithm::Cubic, 64, 64);
        cc_tiny.set_mss(1_400);
        assert_eq!(cc_tiny.cwnd_bytes(), 64);
    }
}
