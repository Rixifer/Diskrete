//! Bounded $O(1)$ peer table with blocklist filtering, eviction, PEX delta
//! generation, and BEP 27 `private=1` non-tracker peer purging.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};

use bt_wire::{IpBlocklist, PexFlags, PexPeer, UtPexMsg, is_valid_public_peer_addr, normalize_ip};

/// Default per-torrent peer table cap when active (`2,000`).
pub const DEFAULT_MAX_PEERS_ACTIVE: usize = 2_000;
/// Default per-torrent peer table cap when paused (`200`).
pub const DEFAULT_MAX_PEERS_PAUSED: usize = 200;
/// Maximum normalized IPs retained in the per-torrent SmartBan set.
pub const DEFAULT_MAX_BANNED_IPS: usize = 8_192;

/// Unique opaque identifier for a peer entry inside a torrent swarm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerKey(pub u64);

/// Discovery origin of a peer entry (used for BEP 27 `private=1` enforcement).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerSource {
    Tracker,
    SessionPublicTracker,
    Dht,
    Pex,
    Lsd,
    Holepunch,
    Incoming,
    MagnetHint,
}

/// Lifecycle state of a peer entry in [`PeerTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerConnState {
    Candidate,
    Connecting,
    Connected,
    Banned,
}

/// Tracked metadata and traffic telemetry for one peer in a torrent swarm.
#[derive(Clone, Debug)]
pub struct PeerEntry {
    pub key: PeerKey,
    pub addr: SocketAddr,
    pub source: PeerSource,
    pub state: PeerConnState,
    pub fail_count: u32,
    pub last_attempt_ms: Option<u64>,
    pub connected_at_ms: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub download_rate_bps: u64,
    pub upload_rate_bps: u64,
    pub last_block_received_ms: Option<u64>,
    pub has_pending_request_since_ms: Option<u64>,
    pub supports_utp: bool,
    pub supports_holepunch: bool,
    pub supports_encryption: bool,
    pub is_seed: bool,
    pub pex_seed_hint: bool,
    pub upload_only: bool,
    pub peer_progress: f64,
    pub pex_announced: bool,
    pub mse_failed: bool,
    pub mse_failed_at_ms: Option<u64>,
    pub mse_ever_succeeded: bool,
    pub mse_advertised: bool,
}

impl PeerEntry {
    /// Returns `true` if this peer has previously completed MSE or advertised MSE capability
    /// (via BEP 10 `e=1` or PEX `0x01`), preventing silent plaintext downgrade on RST.
    #[must_use]
    pub const fn is_mse_capable(&self) -> bool {
        self.mse_ever_succeeded || self.mse_advertised
    }
}

/// Bounded $O(1)$ per-torrent peer registry.
#[derive(Clone, Debug)]
pub struct PeerTable {
    max_entries: usize,
    next_key: u64,
    by_key: HashMap<PeerKey, PeerEntry>,
    by_addr: HashMap<SocketAddr, PeerKey>,
    evict_fifo: VecDeque<PeerKey>,
    dropped_for_pex: Vec<SocketAddr>,
    allow_internal_external_peers: bool,
    blocked_internal_peers: u64,
    banned_ips: HashSet<IpAddr>,
    banned_ips_fifo: VecDeque<IpAddr>,
    max_banned_ips: usize,
}

impl PeerTable {
    /// Creates a new bounded peer table capped at `max_entries`.
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(8),
            next_key: 1,
            by_key: HashMap::new(),
            by_addr: HashMap::new(),
            evict_fifo: VecDeque::new(),
            dropped_for_pex: Vec::new(),
            allow_internal_external_peers: false,
            blocked_internal_peers: 0,
            banned_ips: HashSet::new(),
            banned_ips_fifo: VecDeque::new(),
            max_banned_ips: DEFAULT_MAX_BANNED_IPS,
        }
    }

    /// Permanently bans a normalized IP (regardless of port) within the bounded SmartBan IP set,
    /// and purges any non-connected candidate entries sharing that normalized IP so sibling ports
    /// cannot still be dialed.
    pub fn ban_ip(&mut self, ip: IpAddr) {
        let norm = normalize_ip(ip);
        let drop_keys: Vec<PeerKey> = self
            .by_key
            .iter()
            .filter_map(|(&k, e)| {
                (normalize_ip(e.addr.ip()) == norm
                    && !matches!(
                        e.state,
                        PeerConnState::Connected | PeerConnState::Connecting
                    ))
                .then_some(k)
            })
            .collect();
        for k in drop_keys {
            if let Some(rem) = self.by_key.remove(&k) {
                self.by_addr.remove(&rem.addr);
            }
        }
        if !self.banned_ips.insert(norm) {
            return;
        }
        while self.banned_ips.len() > self.max_banned_ips {
            let Some(oldest) = self.banned_ips_fifo.pop_front() else {
                break;
            };
            self.banned_ips.remove(&oldest);
        }
        self.banned_ips_fifo.push_back(norm);
    }

    /// Returns `true` if `ip` (after IPv4-mapped normalization) is currently in the ban set.
    #[must_use]
    pub fn is_ip_banned(&self, ip: IpAddr) -> bool {
        self.banned_ips.contains(&normalize_ip(ip))
    }

    /// Returns the number of normalized IPs in the separate SmartBan IP set.
    #[must_use]
    pub fn banned_ip_count(&self) -> usize {
        self.banned_ips.len()
    }

    /// Configures whether internal/LAN/loopback IPs may be accepted from external discovery sources.
    pub fn set_allow_internal_external_peers(&mut self, allow: bool) {
        self.allow_internal_external_peers = allow;
    }

    /// Returns the total count of internal/bogon peers dropped from external discovery sources.
    #[must_use]
    pub fn blocked_internal_peers(&self) -> u64 {
        self.blocked_internal_peers
    }

    /// Updates maximum table capacity and immediately trims excess disconnected entries.
    pub fn set_max_entries(&mut self, max_entries: usize) {
        self.max_entries = max_entries.max(8);
        self.trim_to_cap();
    }

    /// Returns current total tracked peers (candidates + active + banned).
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_key.len()
    }

    /// Returns `true` if no peers are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }

    /// Returns count of currently `Connected` peers.
    #[must_use]
    pub fn connected_count(&self) -> usize {
        self.by_key
            .values()
            .filter(|e| e.state == PeerConnState::Connected)
            .count()
    }

    /// Normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d` -> `a.b.c.d`) for deduplication.
    #[must_use]
    pub fn normalize_addr(addr: SocketAddr) -> SocketAddr {
        SocketAddr::new(normalize_ip(addr.ip()), addr.port())
    }

    /// Inserts or retrieves a peer entry, honoring `blocklist` and `max_entries` bounds.
    ///
    /// Returns `None` if `addr` has port `0`, is blocked by `blocklist`, or the table is full
    /// of active `Connected` peers that cannot be evicted.
    pub fn insert_or_get(
        &mut self,
        addr: SocketAddr,
        source: PeerSource,
        blocklist: &IpBlocklist,
    ) -> Option<PeerKey> {
        if addr.port() == 0 {
            return None;
        }
        let norm = Self::normalize_addr(addr);
        if is_unroutable_peer_ip(norm.ip()) {
            return None;
        }
        if !self.allow_internal_external_peers
            && matches!(
                source,
                PeerSource::Dht
                    | PeerSource::Pex
                    | PeerSource::SessionPublicTracker
                    | PeerSource::Holepunch
                    | PeerSource::MagnetHint
            )
            && is_internal_or_bogon_peer_ip(norm.ip())
        {
            self.blocked_internal_peers = self.blocked_internal_peers.saturating_add(1);
            return None;
        }
        if blocklist.is_blocked(norm.ip()) || self.banned_ips.contains(&norm.ip()) {
            return None;
        }
        if let Some(&existing_key) = self.by_addr.get(&norm) {
            if let Some(entry) = self.by_key.get(&existing_key)
                && entry.state == PeerConnState::Banned
            {
                return None;
            }
            return Some(existing_key);
        }

        if self.by_key.len() >= self.max_entries && !self.evict_one_non_connected() {
            return None;
        }

        let key = PeerKey(self.next_key);
        self.next_key = self.next_key.saturating_add(1);
        let entry = PeerEntry {
            key,
            addr: norm,
            source,
            state: PeerConnState::Candidate,
            fail_count: 0,
            last_attempt_ms: None,
            connected_at_ms: None,
            rx_bytes: 0,
            tx_bytes: 0,
            download_rate_bps: 0,
            upload_rate_bps: 0,
            last_block_received_ms: None,
            has_pending_request_since_ms: None,
            supports_utp: false,
            supports_holepunch: false,
            supports_encryption: false,
            is_seed: false,
            pex_seed_hint: false,
            upload_only: false,
            peer_progress: 0.0,
            pex_announced: false,
            mse_failed: false,
            mse_failed_at_ms: None,
            mse_ever_succeeded: false,
            mse_advertised: false,
        };
        self.by_key.insert(key, entry);
        self.by_addr.insert(norm, key);
        self.evict_fifo.push_back(key);
        self.prune_evict_fifo();
        Some(key)
    }

    /// Looks up a peer entry in $O(1)$ by `PeerKey`.
    #[must_use]
    pub fn get(&self, key: PeerKey) -> Option<&PeerEntry> {
        self.by_key.get(&key)
    }

    /// Mutably looks up a peer entry in $O(1)$ by `PeerKey`.
    pub fn get_mut(&mut self, key: PeerKey) -> Option<&mut PeerEntry> {
        self.by_key.get_mut(&key)
    }

    /// Looks up a peer entry in $O(1)$ by normalized `SocketAddr`.
    #[must_use]
    pub fn get_by_addr(&self, addr: SocketAddr) -> Option<&PeerEntry> {
        let norm = Self::normalize_addr(addr);
        let key = self.by_addr.get(&norm)?;
        self.by_key.get(key)
    }

    /// Marks `key`'s normalized IP as banned inside the bounded SmartBan IP set (independent of
    /// port and exempt from `PeerTable` candidate eviction) and removes the peer from active slots.
    pub fn ban_peer(&mut self, key: PeerKey) {
        let removed = if let Some(r) = self.by_key.remove(&key) {
            self.by_addr.remove(&r.addr);
            Some(r)
        } else {
            None
        };
        if let Some(r) = removed {
            self.ban_ip(r.addr.ip());
            if r.state == PeerConnState::Connected {
                self.record_pex_drop(r.addr);
            }
        }
    }

    /// Restores a deferred outbound `Connecting` peer to `Candidate` without incrementing
    /// `fail_count` or leaving a backoff timestamp when local dial limits were saturated.
    pub fn on_dial_deferred(&mut self, key: PeerKey) {
        if let Some(entry) = self.by_key.get_mut(&key)
            && entry.state == PeerConnState::Connecting
        {
            entry.state = PeerConnState::Candidate;
            entry.last_attempt_ms = None;
        }
    }

    /// Marks a peer disconnected and returns it to `Candidate` (or evicts if dead/failed).
    pub fn on_disconnected(&mut self, key: PeerKey, failed: bool) {
        let drop_addr = if let Some(entry) = self.by_key.get_mut(&key) {
            let addr = (entry.state == PeerConnState::Connected).then_some(entry.addr);
            if entry.state != PeerConnState::Banned {
                entry.state = PeerConnState::Candidate;
                if failed {
                    entry.fail_count = entry.fail_count.saturating_add(1);
                }
            }
            entry.pex_announced = false;
            entry.has_pending_request_since_ms = None;
            addr
        } else {
            None
        };
        if let Some(addr) = drop_addr {
            self.record_pex_drop(addr);
        }
    }

    /// Removes `key` completely from `PeerTable`.
    pub fn remove(&mut self, key: PeerKey) -> Option<PeerEntry> {
        let removed = self.by_key.remove(&key)?;
        self.by_addr.remove(&removed.addr);
        if removed.state == PeerConnState::Connected {
            self.record_pex_drop(removed.addr);
        }
        Some(removed)
    }

    /// Selects up to `limit` eligible outbound `Candidate` peers not currently on cooldown.
    #[must_use]
    pub fn select_connect_candidates(
        &self,
        now_ms: u64,
        retry_backoff_ms: u64,
        limit: usize,
    ) -> Vec<(PeerKey, SocketAddr)> {
        self.select_connect_candidates_filtered(now_ms, retry_backoff_ms, limit, false)
    }

    /// Selects up to `limit` eligible outbound `Candidate` peers not currently on cooldown,
    /// optionally skipping peers already known to be seeds or upload-only.
    #[must_use]
    pub fn select_connect_candidates_filtered(
        &self,
        now_ms: u64,
        retry_backoff_ms: u64,
        limit: usize,
        skip_known_seeds: bool,
    ) -> Vec<(PeerKey, SocketAddr)> {
        let mut candidates: Vec<(u32, u8, u64, PeerKey, SocketAddr)> = Vec::new();
        for entry in self.by_key.values() {
            if entry.state != PeerConnState::Candidate {
                continue;
            }
            if self.banned_ips.contains(&normalize_ip(entry.addr.ip())) {
                continue;
            }
            if skip_known_seeds && (entry.is_seed || entry.upload_only) {
                continue;
            }
            let backoff = retry_backoff_ms.saturating_mul(1_u64 << entry.fail_count.min(4));
            if let Some(last) = entry.last_attempt_ms
                && now_ms.saturating_sub(last) < backoff
            {
                continue;
            }
            candidates.push((
                entry.fail_count,
                u8::from(skip_known_seeds && entry.pex_seed_hint),
                entry.last_attempt_ms.unwrap_or(0),
                entry.key,
                entry.addr,
            ));
        }
        candidates.sort_by_key(|&(fails, seed_hint, last, k, _)| (fails, seed_hint, last, k.0));
        candidates
            .into_iter()
            .take(limit)
            .map(|(_, _, _, k, a)| (k, a))
            .collect()
    }

    /// When magnet metadata marks a torrent private (BEP 27), immediately drop non-tracker peers:
    /// removes all non-tracker candidates and returns `PeerKey`s of non-tracker connected peers
    /// that must be disconnected immediately.
    pub fn enforce_private_lockdown(&mut self) -> Vec<PeerKey> {
        self.dropped_for_pex.clear();
        let mut disconnect_keys = Vec::new();
        let mut remove_keys = Vec::new();

        for (&key, entry) in &self.by_key {
            let allowed = entry.source == PeerSource::Tracker;
            if !allowed {
                if matches!(
                    entry.state,
                    PeerConnState::Connected | PeerConnState::Connecting
                ) {
                    disconnect_keys.push(key);
                } else {
                    remove_keys.push(key);
                }
            }
        }
        for key in remove_keys {
            if let Some(rem) = self.by_key.remove(&key) {
                self.by_addr.remove(&rem.addr);
            }
        }
        disconnect_keys
    }

    /// Collects a bounded BEP 11 `ut_pex` delta message for public torrents, stripping
    /// bogon/LAN/loopback/port-0 addresses and returning `None` if `is_private == true`.
    pub fn collect_pex_delta(
        &mut self,
        is_private: bool,
        max_per_category: usize,
    ) -> Option<UtPexMsg> {
        if is_private {
            self.dropped_for_pex.clear();
            return None;
        }
        let mut msg = UtPexMsg::default();
        for entry in self.by_key.values_mut() {
            if entry.state != PeerConnState::Connected || entry.pex_announced {
                continue;
            }
            if !is_valid_public_peer_addr(entry.addr) {
                continue;
            }
            let mut flags = 0_u8;
            if entry.supports_encryption {
                flags |= PexFlags::ENCRYPTION;
            }
            if entry.is_seed || entry.upload_only {
                flags |= PexFlags::SEED;
            }
            if entry.supports_utp {
                flags |= PexFlags::UTP;
            }
            if entry.supports_holepunch {
                flags |= PexFlags::HOLEPUNCH;
            }
            let pex_peer = PexPeer {
                addr: entry.addr,
                flags: PexFlags(flags),
            };
            match entry.addr {
                SocketAddr::V4(_) if msg.added.len() < max_per_category => {
                    msg.added.push(pex_peer);
                    entry.pex_announced = true;
                }
                SocketAddr::V6(_) if msg.added6.len() < max_per_category => {
                    msg.added6.push(pex_peer);
                    entry.pex_announced = true;
                }
                _ => {}
            }
        }

        let mut remaining_drops = Vec::new();
        for addr in std::mem::take(&mut self.dropped_for_pex) {
            if !is_valid_public_peer_addr(addr) {
                continue;
            }
            let norm = Self::normalize_addr(addr);
            if self
                .by_addr
                .get(&norm)
                .and_then(|k| self.by_key.get(k))
                .is_some_and(|e| e.state == PeerConnState::Connected)
            {
                // Peer reconnected before this delta flushed: omit stale drop so we never emit
                // the same address in both `added` and `dropped`.
                continue;
            }
            match addr {
                SocketAddr::V4(_) if msg.dropped.len() < max_per_category => msg.dropped.push(addr),
                SocketAddr::V6(_) if msg.dropped6.len() < max_per_category => {
                    msg.dropped6.push(addr)
                }
                _ => remaining_drops.push(addr),
            }
        }
        self.dropped_for_pex = remaining_drops;

        if msg.added.is_empty()
            && msg.dropped.is_empty()
            && msg.added6.is_empty()
            && msg.dropped6.is_empty()
        {
            None
        } else {
            Some(msg)
        }
    }

    /// Removes all peer entries and pending PEX drops while preserving banned IP addresses.
    pub fn clear_peers_preserve_bans(&mut self) {
        self.by_key.clear();
        self.by_addr.clear();
        self.evict_fifo.clear();
        self.dropped_for_pex.clear();
    }

    /// Iterates over all entries.
    pub fn iter(&self) -> impl Iterator<Item = &PeerEntry> {
        self.by_key.values()
    }

    fn record_pex_drop(&mut self, addr: SocketAddr) {
        if is_valid_public_peer_addr(addr)
            && self.dropped_for_pex.len() < 256
            && !self.dropped_for_pex.contains(&addr)
        {
            self.dropped_for_pex.push(addr);
        }
    }

    fn prune_evict_fifo(&mut self) {
        let cap = self.max_entries.saturating_mul(2);
        if self.evict_fifo.len() > cap {
            self.evict_fifo.retain(|k| self.by_key.contains_key(k));
        }
    }

    fn trim_to_cap(&mut self) {
        while self.by_key.len() > self.max_entries {
            if !self.evict_one_non_connected() {
                break;
            }
        }
    }

    fn evict_one_non_connected(&mut self) -> bool {
        let scans = self.evict_fifo.len();
        for _ in 0..scans {
            let Some(k) = self.evict_fifo.pop_front() else {
                break;
            };
            let Some(entry) = self.by_key.get(&k) else {
                continue;
            };
            if matches!(
                entry.state,
                PeerConnState::Connected | PeerConnState::Connecting
            ) {
                self.evict_fifo.push_back(k);
                continue;
            }
            if let Some(removed) = self.by_key.remove(&k) {
                self.by_addr.remove(&removed.addr);
                return true;
            }
        }
        false
    }
}

fn is_unroutable_peer_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [first, ..] = v4.octets();
            first == 0 || v4.is_multicast() || first >= 240
        }
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_multicast(),
    }
}

/// Returns `true` for unroutable, loopback, RFC 1918 private, CGNAT, link-local, or IPv6 ULA/link-local IPs.
#[must_use]
pub fn is_internal_or_bogon_peer_ip(ip: IpAddr) -> bool {
    let norm = normalize_ip(ip);
    if is_unroutable_peer_ip(norm) {
        return true;
    }
    match norm {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            let is_cgnat = a == 100 && (b & 0b1100_0000) == 64;
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || is_cgnat
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unicast_link_local() || v6.is_unique_local(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn filters_unroutable_bogon_and_multicast_ips_while_keeping_loopback_and_lan() {
        let mut table = PeerTable::new(32);
        let bl = IpBlocklist::new();

        for bad in [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 6881),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 28)), 47470),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(237, 133, 107, 137)), 23598),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(251, 48, 217, 162)), 56423),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), 6881),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 6881),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)), 6881),
        ] {
            assert!(
                table.insert_or_get(bad, PeerSource::Tracker, &bl).is_none(),
                "expected unroutable addr {bad} to be rejected"
            );
        }

        for good in [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6881),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)), 51413),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11)), 51413),
        ] {
            assert!(
                table
                    .insert_or_get(good, PeerSource::Tracker, &bl)
                    .is_some(),
                "expected valid addr {good} to be accepted"
            );
        }
    }

    #[test]
    fn banning_one_port_blocks_sibling_ports_and_prunes_tombstones_and_pex_duplicates() {
        let mut table = PeerTable::new(16);
        let bl = IpBlocklist::new();
        let ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let k1 = table
            .insert_or_get(SocketAddr::new(ip, 51413), PeerSource::Tracker, &bl)
            .unwrap_or_else(|| panic!("k1"));
        let _k2 = table
            .insert_or_get(SocketAddr::new(ip, 51414), PeerSource::Tracker, &bl)
            .unwrap_or_else(|| panic!("k2"));
        // Even if k2 was already a candidate before k1 is banned, banning k1 bans the whole IP.
        table.ban_peer(k1);
        assert!(table.is_ip_banned(ip));
        assert!(
            table.select_connect_candidates(1_000, 1_000, 10).is_empty(),
            "sibling port on banned IP must not be selectable as a dial candidate"
        );
        assert!(
            table
                .insert_or_get(SocketAddr::new(ip, 51415), PeerSource::Tracker, &bl)
                .is_none(),
            "future inserts on banned IP with different port must be rejected"
        );

        // Tombstone bounding in `evict_fifo` under repeated insert+remove churn.
        for i in 0_u16..200_u16 {
            let addr = SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(
                    151,
                    101,
                    u8::try_from(i / 250).unwrap_or(1),
                    u8::try_from((i % 250) + 1).unwrap_or(1),
                )),
                4000,
            );
            if let Some(k) = table.insert_or_get(addr, PeerSource::Tracker, &bl) {
                let _ = table.remove(k);
            }
        }
        assert!(
            table.evict_fifo.len() <= 32,
            "evict_fifo tombstones must stay bounded (len={})",
            table.evict_fifo.len()
        );

        // PEX reconnect duplicate suppression: disconnect + reconnect before `collect_pex_delta`.
        let pub_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(151, 101, 1, 77)), 51413);
        let pk = table
            .insert_or_get(pub_addr, PeerSource::Tracker, &bl)
            .unwrap_or_else(|| panic!("pub peer"));
        if let Some(e) = table.get_mut(pk) {
            e.state = PeerConnState::Connected;
        }
        table.on_disconnected(pk, false);
        table.on_disconnected(pk, false);
        // Reconnect before delta flushes.
        if let Some(e) = table.get_mut(pk) {
            e.state = PeerConnState::Connected;
        }
        let delta = table
            .collect_pex_delta(false, 50)
            .unwrap_or_else(|| panic!("expected pex delta"));
        assert_eq!(delta.added.len(), 1);
        assert!(
            delta.dropped.is_empty(),
            "reconnected peer must not also appear in PEX dropped"
        );
    }

    #[test]
    fn pex_seed_hint_deprioritizes_dial_order_without_filtering_like_verified_seed() {
        let mut table = PeerTable::new(16);
        let bl = IpBlocklist::new();
        let hinted_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 40)), 51413);
        let unhinted_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 41)), 51413);
        let verified_seed_addr =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 42)), 51413);

        let k_hinted = table
            .insert_or_get(hinted_addr, PeerSource::Pex, &bl)
            .unwrap_or_else(|| panic!("hinted"));
        let k_unhinted = table
            .insert_or_get(unhinted_addr, PeerSource::Pex, &bl)
            .unwrap_or_else(|| panic!("unhinted"));
        let k_verified = table
            .insert_or_get(verified_seed_addr, PeerSource::Tracker, &bl)
            .unwrap_or_else(|| panic!("verified"));

        if let Some(e) = table.get_mut(k_hinted) {
            e.pex_seed_hint = true;
        }
        if let Some(e) = table.get_mut(k_verified) {
            e.is_seed = true;
        }

        let ordered = table.select_connect_candidates_filtered(1_000, 1_000, 10, true);
        assert_eq!(
            ordered,
            vec![(k_unhinted, unhinted_addr), (k_hinted, hinted_addr)]
        );
        assert!(
            !ordered.iter().any(|&(k, _)| k == k_verified),
            "verified seed must still be skipped when skip_known_seeds=true"
        );
    }
}
