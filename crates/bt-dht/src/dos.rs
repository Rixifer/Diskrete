//! DHT Global Token-Bucket Upload Rate Limiter & Ban-Extending Per-IP DoS Blocker.

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;

use bt_wire::normalize_ip;

/// Integer milli-byte token bucket holding average outbound DHT byte rate within ±5%
/// of `rate_bytes_per_sec` (with 1-second burst capacity).
#[derive(Clone, Debug)]
pub struct GlobalUploadLimiter {
    rate_bytes_per_sec: u64,
    capacity_milli_bytes: u64,
    available_milli_bytes: u64,
    last_refill_ms: u64,
}

impl GlobalUploadLimiter {
    /// Creates a token bucket starting full with 1 second of burst (`rate_bytes_per_sec`).
    #[must_use]
    pub fn new(rate_bytes_per_sec: u64, now_ms: u64) -> Self {
        let cap = rate_bytes_per_sec.saturating_mul(1_000);
        Self {
            rate_bytes_per_sec,
            capacity_milli_bytes: cap,
            available_milli_bytes: cap,
            last_refill_ms: now_ms,
        }
    }

    /// Refills tokens up to `now_ms` and attempts to consume `bytes` outbound quota.
    pub fn try_consume(&mut self, bytes: usize, now_ms: u64) -> bool {
        self.refill(now_ms);
        let cost = u64::try_from(bytes)
            .unwrap_or(u64::MAX)
            .saturating_mul(1_000);
        if self.available_milli_bytes >= cost {
            self.available_milli_bytes = self.available_milli_bytes.saturating_sub(cost);
            true
        } else {
            false
        }
    }

    /// Returns currently available whole bytes in the bucket.
    #[must_use]
    pub const fn available_bytes(&self) -> u64 {
        self.available_milli_bytes / 1_000
    }

    fn refill(&mut self, now_ms: u64) {
        if now_ms <= self.last_refill_ms {
            return;
        }
        let elapsed_ms = now_ms.saturating_sub(self.last_refill_ms);
        self.last_refill_ms = now_ms;
        let added = elapsed_ms.saturating_mul(self.rate_bytes_per_sec);
        self.available_milli_bytes = self
            .available_milli_bytes
            .saturating_add(added)
            .min(self.capacity_milli_bytes);
    }
}

#[derive(Clone, Copy, Debug)]
struct DosPeerEntry {
    window_start_ms: u64,
    count: u32,
    blocked_until_ms: u64,
}

/// Fixed-window per-IP DHT DoS blocker with bounded memory and **ban extension**
/// on continued flooding.
#[derive(Clone, Debug)]
pub struct PerIpDosBlocker {
    window_ms: u64,
    max_packets_per_window: u32,
    ban_duration_ms: u64,
    max_entries: usize,
    order: VecDeque<IpAddr>,
    entries: BTreeMap<IpAddr, DosPeerEntry>,
}

impl Default for PerIpDosBlocker {
    fn default() -> Self {
        Self::new(5_000, 20, 60_000, 1_024)
    }
}

impl PerIpDosBlocker {
    /// Creates a bounded DoS blocker tracking up to `max_entries` normalized source IPs.
    #[must_use]
    pub fn new(
        window_ms: u64,
        max_packets_per_window: u32,
        ban_duration_ms: u64,
        max_entries: usize,
    ) -> Self {
        Self {
            window_ms: window_ms.max(1),
            max_packets_per_window: max_packets_per_window.max(1),
            ban_duration_ms: ban_duration_ms.max(1),
            max_entries: max_entries.max(1),
            order: VecDeque::new(),
            entries: BTreeMap::new(),
        }
    }

    /// Evaluates an inbound packet from `ip` at `now_ms`.
    /// Returns `true` if allowed, `false` if blocked (extending an active ban!).
    pub fn check_and_record(&mut self, ip: IpAddr, now_ms: u64) -> bool {
        let norm = normalize_ip(ip);

        if let Some(entry) = self.entries.get_mut(&norm) {
            if now_ms < entry.blocked_until_ms {
                // Continued flood extends the ban rather than letting timer lapse!
                entry.blocked_until_ms = now_ms.saturating_add(self.ban_duration_ms);
                return false;
            }
            if now_ms.saturating_sub(entry.window_start_ms) >= self.window_ms {
                entry.window_start_ms = now_ms;
                entry.count = 1;
                return true;
            }
            entry.count = entry.count.saturating_add(1);
            if entry.count > self.max_packets_per_window {
                entry.blocked_until_ms = now_ms.saturating_add(self.ban_duration_ms);
                return false;
            }
            return true;
        }

        self.evict_if_full(now_ms);
        self.order.push_back(norm);
        self.entries.insert(
            norm,
            DosPeerEntry {
                window_start_ms: now_ms,
                count: 1,
                blocked_until_ms: 0,
            },
        );
        true
    }

    /// Returns whether `ip` is currently banned at `now_ms` without mutating counters.
    #[must_use]
    pub fn is_banned(&self, ip: IpAddr, now_ms: u64) -> bool {
        let norm = normalize_ip(ip);
        self.entries
            .get(&norm)
            .is_some_and(|e| now_ms < e.blocked_until_ms)
    }

    /// Returns current active tracked IP table size (strictly `<= max_entries`).
    #[must_use]
    pub fn tracked_len(&self) -> usize {
        self.entries.len()
    }

    fn evict_if_full(&mut self, now_ms: u64) {
        if self.entries.len() < self.max_entries {
            return;
        }
        // First purge expired entries while keeping active bans if possible.
        let mut retained = VecDeque::with_capacity(self.order.len());
        while let Some(ip) = self.order.pop_front() {
            let expired = self.entries.get(&ip).is_some_and(|e| {
                now_ms >= e.blocked_until_ms
                    && now_ms.saturating_sub(e.window_start_ms) >= self.window_ms
            });
            if expired {
                self.entries.remove(&ip);
            } else {
                retained.push_back(ip);
            }
        }
        self.order = retained;

        // If still at capacity (e.g., spoofed-source flood), evict FIFO oldest to bound memory strictly.
        while self.entries.len() >= self.max_entries {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
    }
}
