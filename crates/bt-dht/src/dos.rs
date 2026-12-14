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
struct DosWindowEntry {
    window_start_ms: u64,
    count: u32,
    entry_gen: u64,
}

/// Fixed-window per-IP DHT DoS blocker with bounded memory, isolated active-ban storage
/// (immune to eviction by spoofed-IP floods), and **ban extension** on continued flooding.
#[derive(Clone, Debug)]
pub struct PerIpDosBlocker {
    window_ms: u64,
    max_packets_per_window: u32,
    ban_duration_ms: u64,
    max_entries: usize,
    next_gen: u64,
    window_order: VecDeque<(IpAddr, u64)>,
    window_entries: BTreeMap<IpAddr, DosWindowEntry>,
    ban_order: VecDeque<(IpAddr, u64)>,
    banned: BTreeMap<IpAddr, (u64, u64)>,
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
            next_gen: 0,
            window_order: VecDeque::new(),
            window_entries: BTreeMap::new(),
            ban_order: VecDeque::new(),
            banned: BTreeMap::new(),
        }
    }

    fn alloc_gen(&mut self) -> u64 {
        self.next_gen = self.next_gen.wrapping_add(1);
        self.next_gen
    }

    /// Evaluates an inbound packet from `ip` at `now_ms`.
    /// Returns `true` if allowed, `false` if blocked (extending an active ban!).
    pub fn check_and_record(&mut self, ip: IpAddr, now_ms: u64) -> bool {
        let norm = normalize_ip(ip);

        if let Some(&(blocked_until_ms, _)) = self.banned.get(&norm) {
            if now_ms < blocked_until_ms {
                // Continued flood extends the ban rather than letting timer lapse!
                let new_until = now_ms.saturating_add(self.ban_duration_ms);
                let new_gen = self.alloc_gen();
                self.banned.insert(norm, (new_until, new_gen));
                self.ban_order.push_back((norm, new_gen));
                self.maybe_compact_queues();
                return false;
            }
            self.banned.remove(&norm);
        }

        if let Some(entry) = self.window_entries.get_mut(&norm) {
            if now_ms.saturating_sub(entry.window_start_ms) >= self.window_ms {
                entry.window_start_ms = now_ms;
                entry.count = 1;
                let new_gen = self.next_gen.wrapping_add(1);
                self.next_gen = new_gen;
                entry.entry_gen = new_gen;
                self.window_order.push_back((norm, new_gen));
                self.maybe_compact_queues();
                return true;
            }
            entry.count = entry.count.saturating_add(1);
            if entry.count > self.max_packets_per_window {
                self.window_entries.remove(&norm);
                let blocked_until = now_ms.saturating_add(self.ban_duration_ms);
                let new_gen = self.alloc_gen();
                self.banned.insert(norm, (blocked_until, new_gen));
                self.ban_order.push_back((norm, new_gen));
                self.maybe_compact_queues();
                return false;
            }
            return true;
        }

        if !self.make_room_for_window_entry(now_ms) {
            // All `max_entries` slots are actively banned; preserve active bans without exceeding capacity.
            return true;
        }
        let entry_gen = self.alloc_gen();
        self.window_order.push_back((norm, entry_gen));
        self.window_entries.insert(
            norm,
            DosWindowEntry {
                window_start_ms: now_ms,
                count: 1,
                entry_gen,
            },
        );
        self.maybe_compact_queues();
        true
    }

    /// Returns whether `ip` is currently banned at `now_ms` without mutating counters.
    #[must_use]
    pub fn is_banned(&self, ip: IpAddr, now_ms: u64) -> bool {
        let norm = normalize_ip(ip);
        self.banned
            .get(&norm)
            .is_some_and(|&(blocked_until_ms, _)| now_ms < blocked_until_ms)
    }

    /// Returns current active tracked IP table size (strictly `<= max_entries`).
    #[must_use]
    pub fn tracked_len(&self) -> usize {
        self.window_entries.len().saturating_add(self.banned.len())
    }

    fn make_room_for_window_entry(&mut self, now_ms: u64) -> bool {
        if self.tracked_len() < self.max_entries {
            return true;
        }

        // Reclaim expired bans in O(1) bounded probes from the front of `ban_order`.
        let mut ban_probes = 0_usize;
        while self.tracked_len() >= self.max_entries && ban_probes < 4 {
            let Some((cand_ip, cand_gen)) = self.ban_order.pop_front() else {
                break;
            };
            let Some(&(blocked_until_ms, live_gen)) = self.banned.get(&cand_ip) else {
                continue;
            };
            if live_gen != cand_gen {
                continue;
            }
            ban_probes = ban_probes.saturating_add(1);
            if now_ms >= blocked_until_ms {
                self.banned.remove(&cand_ip);
            } else {
                self.ban_order.push_front((cand_ip, cand_gen));
                break;
            }
        }

        // Evict oldest unbanned rate-window entries in O(1) amortized steps; never evict active bans.
        while self.tracked_len() >= self.max_entries {
            let Some((cand_ip, cand_gen)) = self.window_order.pop_front() else {
                break;
            };
            if self
                .window_entries
                .get(&cand_ip)
                .is_some_and(|e| e.entry_gen == cand_gen)
            {
                self.window_entries.remove(&cand_ip);
            }
        }

        self.tracked_len() < self.max_entries
    }

    fn maybe_compact_queues(&mut self) {
        let cap = self.max_entries.saturating_mul(2).max(8);
        if self.window_order.len() > cap {
            let entries = &self.window_entries;
            self.window_order.retain(|(ip, entry_gen)| {
                entries.get(ip).is_some_and(|e| e.entry_gen == *entry_gen)
            });
        }
        if self.ban_order.len() > cap {
            let banned = &self.banned;
            self.ban_order
                .retain(|(ip, entry_gen)| banned.get(ip).is_some_and(|&(_, g)| g == *entry_gen));
        }
    }
}
