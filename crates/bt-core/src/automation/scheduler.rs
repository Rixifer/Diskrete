use std::sync::Arc;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{AutomationError, MINUTES_PER_WEEK, WEEKLY_BITSET_WORDS};

// ============================================================================
// 5. `bitset<10080>` Weekly Alt-Speed Scheduler (`AltSpeedScheduler`)
// ============================================================================

/// Normal or Alt-Speed download/upload bandwidth ceilings (`0` = unlimited).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BandwidthLimits {
    pub download_kib_s: u64,
    pub upload_kib_s: u64,
}

mod serde_weekly_bitset {
    use super::*;

    pub fn serialize<S: Serializer>(
        bits: &[u64; WEEKLY_BITSET_WORDS],
        ser: S,
    ) -> Result<S::Ok, S::Error> {
        bits.as_slice().serialize(ser)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        de: D,
    ) -> Result<[u64; WEEKLY_BITSET_WORDS], D::Error> {
        let vec = Vec::<u64>::deserialize(de)?;
        if vec.len() != WEEKLY_BITSET_WORDS {
            return Err(serde::de::Error::invalid_length(
                vec.len(),
                &"158 u64 words covering 10080 weekly minutes",
            ));
        }
        let mut out = [0_u64; WEEKLY_BITSET_WORDS];
        for (dst, src) in out.iter_mut().zip(vec) {
            *dst = src;
        }
        // Mask unused high bits beyond minute 10_079 (`10_080 % 64 = 32`).
        if let Some(last) = out.last_mut() {
            let valid_bits = MINUTES_PER_WEEK & 63;
            if valid_bits > 0 {
                *last &= (1_u64 << valid_bits).saturating_sub(1);
            }
        }
        Ok(out)
    }
}

/// Fixed-size zero-heap-allocation `bitset<10080>` weekly bandwidth scheduler (`[u64; 158]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AltSpeedScheduler {
    #[serde(default)]
    pub enabled: bool,
    /// Optional manual tray override (`Some(true)` forces alt limits, `Some(false)` forces normal limits).
    #[serde(default)]
    pub manual_override: Option<bool>,
    #[serde(default)]
    pub normal_limits: BandwidthLimits,
    #[serde(default)]
    pub alt_limits: BandwidthLimits,
    #[serde(with = "serde_weekly_bitset")]
    bits: [u64; WEEKLY_BITSET_WORDS],
}

impl Default for AltSpeedScheduler {
    fn default() -> Self {
        Self::new(
            false,
            BandwidthLimits::default(),
            BandwidthLimits {
                download_kib_s: 512,
                upload_kib_s: 128,
            },
        )
    }
}

impl AltSpeedScheduler {
    /// Creates a new zero-initialized `bitset<10080>` scheduler.
    #[must_use]
    pub const fn new(
        enabled: bool,
        normal_limits: BandwidthLimits,
        alt_limits: BandwidthLimits,
    ) -> Self {
        Self {
            enabled,
            manual_override: None,
            normal_limits,
            alt_limits,
            bits: [0_u64; WEEKLY_BITSET_WORDS],
        }
    }

    /// Converts `(day: 0..7, hour: 0..24, minute: 0..60)` into a week-minute index `0..10_080`.
    pub fn week_minute(day: u8, hour: u8, minute: u8) -> Result<u16, AutomationError> {
        if day >= 7 || hour >= 24 || minute >= 60 {
            return Err(AutomationError::InvalidSchedule(format!(
                "out-of-range time day={day} hour={hour} minute={minute}"
            )));
        }
        let d = u16::from(day).saturating_mul(24 * 60);
        let h = u16::from(hour).saturating_mul(60);
        let m = u16::from(minute);
        Ok(d.saturating_add(h).saturating_add(m))
    }

    /// Sets or clears alt-speed state at `(day, hour, minute)`.
    pub fn set_minute(
        &mut self,
        day: u8,
        hour: u8,
        minute: u8,
        alt: bool,
    ) -> Result<(), AutomationError> {
        let idx = Self::week_minute(day, hour, minute)?;
        self.set_minute_index(idx, alt)
    }

    /// Sets or clears alt-speed state at raw `week_minute` in `0..10_080`.
    pub fn set_minute_index(&mut self, week_minute: u16, alt: bool) -> Result<(), AutomationError> {
        if usize::from(week_minute) >= MINUTES_PER_WEEK {
            return Err(AutomationError::InvalidSchedule(format!(
                "week_minute {week_minute} >= {MINUTES_PER_WEEK}"
            )));
        }
        let word_idx = usize::from(week_minute >> 6);
        let bit_idx = week_minute & 63;
        if let Some(word) = self.bits.get_mut(word_idx) {
            let mask = 1_u64 << bit_idx;
            if alt {
                *word |= mask;
            } else {
                *word &= !mask;
            }
        }
        Ok(())
    }

    /// Sets or clears the half-open window `[start, end)` across the 10,080-minute week,
    /// supporting wraparound when `start > end` (e.g., Friday night across Sunday midnight into Monday).
    #[allow(clippy::too_many_arguments)]
    pub fn set_range(
        &mut self,
        start_day: u8,
        start_hour: u8,
        start_minute: u8,
        end_day: u8,
        end_hour: u8,
        end_minute: u8,
        alt: bool,
    ) -> Result<(), AutomationError> {
        let start = Self::week_minute(start_day, start_hour, start_minute)?;
        let end = Self::week_minute(end_day, end_hour, end_minute)?;
        if start == end {
            return Ok(());
        }
        if start < end {
            for m in start..end {
                self.set_minute_index(m, alt)?;
            }
        } else {
            let max_u16 = u16::try_from(MINUTES_PER_WEEK).unwrap_or(10_080);
            for m in start..max_u16 {
                self.set_minute_index(m, alt)?;
            }
            for m in 0..end {
                self.set_minute_index(m, alt)?;
            }
        }
        Ok(())
    }

    /// Clears all scheduled alt-speed bits without heap allocation.
    pub fn clear_all(&mut self) {
        self.bits = [0_u64; WEEKLY_BITSET_WORDS];
    }

    /// Returns the bitset value at `week_minute` (`false` if `>= 10_080`).
    #[must_use]
    pub fn is_alt_active(&self, week_minute: u16) -> bool {
        if usize::from(week_minute) >= MINUTES_PER_WEEK {
            return false;
        }
        let word_idx = usize::from(week_minute >> 6);
        let bit_idx = week_minute & 63;
        self.bits
            .get(word_idx)
            .is_some_and(|w| (*w & (1_u64 << bit_idx)) != 0)
    }

    /// Evaluates whether alt-speed limits are effective at `week_minute` (accounting for
    /// `manual_override` and `enabled`).
    #[must_use]
    pub fn is_alt_effective(&self, week_minute: u16) -> bool {
        if let Some(forced) = self.manual_override {
            return forced;
        }
        self.enabled && self.is_alt_active(week_minute)
    }

    /// Returns the active normal or alt [`BandwidthLimits`] at `week_minute`.
    #[must_use]
    pub fn effective_limits(&self, week_minute: u16) -> BandwidthLimits {
        if self.is_alt_effective(week_minute) {
            self.alt_limits
        } else {
            self.normal_limits
        }
    }

    /// Toggles manual alt-speed override (used by `TrayMenuAction::ToggleAltSpeed`).
    pub fn toggle_manual_override(&mut self, current_week_minute: u16) -> bool {
        let next = !self.is_alt_effective(current_week_minute);
        self.manual_override = Some(next);
        next
    }

    /// Counts how many minutes of the week have alt-speed enabled in the raw bitset.
    #[must_use]
    pub fn active_minute_count(&self) -> usize {
        self.bits.iter().fold(0_usize, |acc, &w| {
            acc.saturating_add(w.count_ones() as usize)
        })
    }

    /// Converts the 10,080-minute weekly bitset into a compact 168-entry UTC hour grid
    /// (`day * 24 + hour`, Sunday 00:00 UTC .. Saturday 23:00 UTC), marking an hour active
    /// when any minute within that hour is active.
    #[must_use]
    pub fn to_hour_grid_utc(&self) -> Vec<bool> {
        let mut grid = Vec::with_capacity(7 * 24);
        for day in 0..7_u8 {
            for hour in 0..24_u8 {
                let base = u16::from(day)
                    .saturating_mul(24 * 60)
                    .saturating_add(u16::from(hour).saturating_mul(60));
                let active = (0..60_u16).any(|m| self.is_alt_active(base.saturating_add(m)));
                grid.push(active);
            }
        }
        grid
    }

    /// Replaces the 10,080-minute weekly bitset from a 168-entry UTC hour grid
    /// (`day * 24 + hour`, Sunday 00:00 UTC .. Saturday 23:00 UTC).
    pub fn set_hour_grid_utc(&mut self, grid: &[bool]) -> Result<(), AutomationError> {
        if grid.len() != 7 * 24 {
            return Err(AutomationError::InvalidSchedule(format!(
                "hour_grid_utc must contain exactly 168 entries, got {}",
                grid.len()
            )));
        }
        self.clear_all();
        for (slot, &active) in grid.iter().enumerate() {
            if !active {
                continue;
            }
            let base = u16::try_from(slot).unwrap_or(0).saturating_mul(60);
            for m in 0..60_u16 {
                self.set_minute_index(base.saturating_add(m), true)?;
            }
        }
        Ok(())
    }

    /// Converts a wall-clock instant (whole seconds since the Unix epoch) into the week-minute
    /// index at which the schedule is evaluated.
    ///
    /// The weekly grid is interpreted in **UTC**: minute `0` is Sunday 00:00 UTC and minute
    /// `10_079` is Saturday 23:59 UTC, i.e. day `0` of [`Self::week_minute`] is Sunday (so
    /// `set_range(6, 22, 0, 0, 6, 0, ..)` covers Saturday 22:00 through Sunday 06:00). Local time
    /// zones and daylight saving are deliberately not applied: the engine carries no time-zone
    /// database, so a front end that presents the grid in local time must shift it by the local
    /// UTC offset before storing it.
    #[must_use]
    pub fn week_minute_at_unix_secs(unix_secs: u64) -> u16 {
        // 1970-01-01 was a Thursday: four whole days into a Sunday-based week.
        const EPOCH_OFFSET_MINUTES: u64 = 4 * 24 * 60;
        let minutes = (unix_secs / 60).saturating_add(EPOCH_OFFSET_MINUTES);
        u16::try_from(minutes % 10_080).unwrap_or(0)
    }
}

/// Wall-clock source (whole seconds since the Unix epoch, UTC) used to evaluate the weekly
/// bandwidth schedule. Injected so tests can drive the schedule deterministically.
pub type UnixSecondsSource = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Returns the production [`UnixSecondsSource`], backed by the operating system's wall clock.
///
/// A clock set before the Unix epoch reads as `0` rather than failing.
#[must_use]
pub fn system_unix_seconds_source() -> UnixSecondsSource {
    Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    })
}
