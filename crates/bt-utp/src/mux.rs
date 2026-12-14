//! Single-actor `StandardUtpMux` implementing [`UtpMux`] with hashed timer
//! wheel, pooled buffers, adaptive stateless SHA-256 SYN-cookies (zero 5x
//! amplification), and local UDP backpressure isolation.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};

use sha2::{Digest, Sha256};

use crate::congestion::CongestionAlgorithm;
use crate::conn::{
    ConnParams, ConnState, ConnStats, DEFAULT_CONNECT_TIMEOUT_US, DEFAULT_KEEPALIVE_US,
    DEFAULT_MAX_RETRANSMITS, UtpConnection,
};
use crate::mtu::DEFAULT_MAX_LINK_MTU;
use crate::packet::{PacketType, UTP_VERSION, UtpHeader, UtpPacket, encode_packet_into};
use crate::pool::BufferPool;
use crate::seq::ts_from_u64;
use crate::timer_wheel::HashedTimerWheel;
use crate::{OutboundDatagram, UtpConnId, UtpError, UtpMetrics, UtpMux, UtpPollEvent};

/// Default maximum total connections (outbound + confirmed inbound).
pub const DEFAULT_MAX_CONNECTIONS: usize = 2_048;
/// Default separate quota reserved so inbound SYN floods never block outbound `connect()`.
pub const DEFAULT_MAX_OUTBOUND_CONNECTIONS: usize = 1_024;
/// Default cap on unconfirmed half-open inbound connections before stateless SYN-cookies engage.
pub const DEFAULT_MAX_UNCONFIRMED_INBOUND: usize = 32;
/// Default per-stream TX buffer cap (`1 MiB`).
pub const DEFAULT_SEND_BUFFER_BYTES: usize = 1024 * 1024;
/// Default per-stream RX buffer cap (`1 MiB`).
pub const DEFAULT_RECV_BUFFER_BYTES: usize = 1024 * 1024;
/// Time bucket duration for stateless SYN-cookie validation (`30 s`).
const SYN_COOKIE_BUCKET_US: u64 = 30_000_000;
/// Age after which an unconfirmed inbound SYN entry can be evicted under flood (`2 s`).
const UNCONFIRMED_EVICT_AGE_US: u64 = 2_000_000;
/// Delay before retrying outbound datagrams after local `EWOULDBLOCK`/`ENOBUFS` (`2 ms`).
const BACKPRESSURE_RETRY_US: u64 = 2_000;
/// Maximum size of deferred outbound queue during local `EWOULDBLOCK` backpressure.
const MAX_BACKPRESSURE_QUEUE: usize = 256;
/// Maximum tracked per-IP SYN rate-limit entries.
const MAX_SYN_RATE_TRACKED_IPS: usize = 4_096;
/// Maximum tracked SYN-cookie replay entries `(remote, conn_id, seq_nr)`.
const MAX_SYN_REPLAY_ENTRIES: usize = 4_096;
/// SYN-cookie dual-key rotation interval (`30 s`, matching `SYN_COOKIE_BUCKET_US`).
const SYN_SECRET_ROTATE_US: u64 = 30_000_000;
/// Per-IP minimum SYN reply cooldown (`10 ms`, preventing single-IP amplification floods).
const PER_IP_SYN_COOLDOWN_US: u64 = 10_000;

/// Configuration for [`StandardUtpMux`].
#[derive(Clone, Debug)]
pub struct UtpConfig {
    pub congestion: CongestionAlgorithm,
    pub send_buffer_bytes: usize,
    pub recv_buffer_bytes: usize,
    pub max_link_mtu: u16,
    pub socks5_headroom_bytes: u16,
    pub mtu_overhead_override: Option<u16>,
    pub enable_plpmtud: bool,
    pub nagle: bool,
    pub max_retransmissions: u32,
    pub connect_timeout_us: u64,
    pub keepalive_us: u64,
    pub max_connections: usize,
    pub max_outbound_connections: usize,
    pub max_unconfirmed_inbound: usize,
    /// Optional deterministic initial `seq_nr` override (for wraparound tests).
    pub initial_seq_nr: Option<u16>,
    /// Optional deterministic initial 32-bit `timestamp_us` override (for wraparound tests).
    pub initial_timestamp_us: Option<u32>,
    /// Optional deterministic PRNG seed (uses OS `getrandom` when `None`).
    pub rng_seed: Option<u64>,
    /// Optional explicit SYN-cookie HMAC secret (uses OS `getrandom` when `None`).
    pub syn_cookie_secret: Option<[u8; 32]>,
    /// Enforce per-IP SYN cooldown rate limiting (`10 ms` default; disable in fast unit tests if needed).
    pub enforce_per_ip_syn_ratelimit: bool,
}

impl Default for UtpConfig {
    fn default() -> Self {
        Self {
            congestion: CongestionAlgorithm::Ledbat,
            send_buffer_bytes: DEFAULT_SEND_BUFFER_BYTES,
            recv_buffer_bytes: DEFAULT_RECV_BUFFER_BYTES,
            max_link_mtu: DEFAULT_MAX_LINK_MTU,
            socks5_headroom_bytes: 0,
            mtu_overhead_override: None,
            enable_plpmtud: true,
            nagle: false,
            max_retransmissions: DEFAULT_MAX_RETRANSMITS,
            connect_timeout_us: DEFAULT_CONNECT_TIMEOUT_US,
            keepalive_us: DEFAULT_KEEPALIVE_US,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_outbound_connections: DEFAULT_MAX_OUTBOUND_CONNECTIONS,
            max_unconfirmed_inbound: DEFAULT_MAX_UNCONFIRMED_INBOUND,
            initial_seq_nr: None,
            initial_timestamp_us: None,
            rng_seed: None,
            syn_cookie_secret: None,
            enforce_per_ip_syn_ratelimit: true,
        }
    }
}

impl UtpConfig {
    fn conn_params(&self) -> ConnParams {
        ConnParams {
            congestion: self.congestion,
            send_buffer_bytes: self.send_buffer_bytes,
            recv_buffer_bytes: self.recv_buffer_bytes,
            max_link_mtu: self.max_link_mtu,
            socks5_headroom_bytes: self.socks5_headroom_bytes,
            mtu_overhead_override: self.mtu_overhead_override,
            enable_plpmtud: self.enable_plpmtud,
            nagle: self.nagle,
            max_retransmissions: self.max_retransmissions,
            connect_timeout_us: self.connect_timeout_us,
            keepalive_us: self.keepalive_us,
        }
    }
}

/// Aggregate mux-level telemetry and SYN-flood / backpressure counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MuxStats {
    pub active_connections: usize,
    pub unconfirmed_inbound: usize,
    pub syn_cookies_issued: u64,
    pub syn_cookies_validated: u64,
    pub syn_rate_limited: u64,
    pub spoofed_resets_dropped: u64,
    pub backpressure_resends: u64,
    pub invalid_packets: u64,
}

/// Single-actor sans-I/O BEP 29 uTP multiplexer.
pub struct StandardUtpMux {
    config: UtpConfig,
    next_handle_id: u32,
    rng_state: u64,
    syn_secret_cur: [u8; 32],
    syn_secret_prev: Option<[u8; 32]>,
    syn_secret_rotated_us: Option<u64>,
    syn_secret_fixed: bool,
    connections: BTreeMap<u32, UtpConnection>,
    /// O(1) count of active unconfirmed inbound connections (`!is_outbound && !inbound_confirmed && state != Closed`).
    unconfirmed_inbound_count: usize,
    /// O(1) count of active outbound connections (`is_outbound`).
    outbound_conn_count: usize,
    /// Demux key `(canonical_remote, conn_id_recv)` -> `UtpConnId`.
    demux: HashMap<(SocketAddr, u16), u32>,
    /// Tracks FIFO order of unconfirmed inbound connections for flood eviction.
    unconfirmed_inbound_queue: VecDeque<(u32, u64)>,
    /// Lightweight bounded per-IP SYN timestamp table for anti-flood rate limiting.
    syn_last_seen_ip: HashMap<IpAddr, u64>,
    syn_ip_fifo: VecDeque<IpAddr>,
    /// Bounded per-IP cooldown for stateless SYN-cookie completions.
    syn_cookie_last_accept_ip: HashMap<IpAddr, u64>,
    syn_cookie_ip_fifo: VecDeque<IpAddr>,
    /// Bounded replay cache of consumed stateless SYN-cookies `(canonical_remote, syn_conn_id, syn_seq_nr) -> expires_us`.
    syn_cookie_replay: HashMap<(SocketAddr, u16, u16), u64>,
    syn_cookie_replay_fifo: VecDeque<(SocketAddr, u16, u16)>,
    timer_wheel: HashedTimerWheel,
    pool: BufferPool,
    outbound: VecDeque<OutboundDatagram>,
    backpressure_deferred: VecDeque<OutboundDatagram>,
    backpressure_until_us: Option<u64>,
    due_scratch: Vec<u32>,
    last_now_us: u64,
    // Counters
    syn_cookies_issued: u64,
    syn_cookies_validated: u64,
    syn_rate_limited: u64,
    spoofed_resets_dropped: u64,
    backpressure_resends: u64,
    invalid_packets: u64,
}

impl Default for StandardUtpMux {
    fn default() -> Self {
        Self::new(UtpConfig::default())
    }
}

impl StandardUtpMux {
    /// Creates a new `StandardUtpMux` using `config`, failing closed if OS CSPRNG entropy fails.
    pub fn try_new(config: UtpConfig) -> Result<Self, UtpError> {
        let rng_state = match config.rng_seed {
            Some(seed) => seed,
            None => try_random_u64()?,
        };
        let (syn_secret_cur, syn_secret_fixed) = match config.syn_cookie_secret {
            Some(secret) => (secret, true),
            None => (try_random_secret_32()?, false),
        };
        Ok(Self {
            config,
            next_handle_id: 1,
            rng_state,
            syn_secret_cur,
            syn_secret_prev: None,
            syn_secret_rotated_us: None,
            syn_secret_fixed,
            connections: BTreeMap::new(),
            unconfirmed_inbound_count: 0,
            outbound_conn_count: 0,
            demux: HashMap::new(),
            unconfirmed_inbound_queue: VecDeque::new(),
            syn_last_seen_ip: HashMap::new(),
            syn_ip_fifo: VecDeque::new(),
            syn_cookie_last_accept_ip: HashMap::new(),
            syn_cookie_ip_fifo: VecDeque::new(),
            syn_cookie_replay: HashMap::new(),
            syn_cookie_replay_fifo: VecDeque::new(),
            timer_wheel: HashedTimerWheel::new(0),
            pool: BufferPool::default(),
            outbound: VecDeque::new(),
            backpressure_deferred: VecDeque::new(),
            backpressure_until_us: None,
            due_scratch: Vec::new(),
            last_now_us: 0,
            syn_cookies_issued: 0,
            syn_cookies_validated: 0,
            syn_rate_limited: 0,
            spoofed_resets_dropped: 0,
            backpressure_resends: 0,
            invalid_packets: 0,
        })
    }

    /// Creates a new `StandardUtpMux` using `config` (panics if OS CSPRNG fails).
    #[must_use]
    pub fn new(config: UtpConfig) -> Self {
        Self::try_new(config).unwrap_or_else(|e| panic!("uTP CSPRNG init failed closed: {e}"))
    }

    /// Creates the mux for a socket that replaces the one this mux was driving.
    ///
    /// No connection, SYN-cookie or sequence state carries over, so nothing negotiated over the
    /// old socket resumes on the new one. Handle ids continue where this mux stopped, so a
    /// [`UtpConnId`] issued before the replacement can never alias a connection made after it.
    pub fn try_successor(&self) -> Result<Self, UtpError> {
        let mut next = Self::try_new(self.config.clone())?;
        next.next_handle_id = self.next_handle_id;
        Ok(next)
    }

    /// Aborts and removes a rejected inbound connection immediately (e.g., when accept queue is full).
    pub fn abort_rejected_inbound(&mut self, id: UtpConnId, now_us: u64) {
        if let Some(conn) = self.connections.get_mut(&id.0) {
            conn.emit_reset(None, now_us, &mut self.pool, &mut self.outbound);
        }
        self.remove_connection(id.0);
    }

    /// Drops `id` and all queued outbound datagrams locally without emitting `ST_FIN` or `ST_RESET`.
    pub fn forget_connection(&mut self, id: UtpConnId) -> bool {
        let Some(conn) = self.connections.get(&id.0) else {
            return false;
        };
        let canon = canonical_addr(conn.remote);
        let send_be = conn.conn_id_send.to_be_bytes();
        let recv_be = conn.conn_id_recv.to_be_bytes();
        let matches_conn = |d: &OutboundDatagram| -> bool {
            canonical_addr(d.to) == canon
                && matches!(d.payload.get(2..4), Some(bytes) if bytes == send_be || bytes == recv_be)
        };
        self.outbound.retain(|d| !matches_conn(d));
        self.backpressure_deferred.retain(|d| !matches_conn(d));
        self.remove_connection(id.0);
        true
    }

    #[inline]
    fn is_counted_unconfirmed(conn: &UtpConnection) -> bool {
        !conn.is_outbound && !conn.inbound_confirmed && conn.state() != ConnState::Closed
    }

    fn insert_connection(&mut self, id_num: u32, conn: UtpConnection) {
        if Self::is_counted_unconfirmed(&conn) {
            self.unconfirmed_inbound_count = self.unconfirmed_inbound_count.saturating_add(1);
        }
        if conn.is_outbound {
            self.outbound_conn_count = self.outbound_conn_count.saturating_add(1);
        }
        if let Some(prev) = self.connections.insert(id_num, conn) {
            if Self::is_counted_unconfirmed(&prev) {
                self.unconfirmed_inbound_count = self.unconfirmed_inbound_count.saturating_sub(1);
            }
            if prev.is_outbound {
                self.outbound_conn_count = self.outbound_conn_count.saturating_sub(1);
            }
        }
    }

    fn sync_conn_unconfirmed(&mut self, was_unconfirmed: bool, id_num: u32) {
        let now_unconfirmed = self
            .connections
            .get(&id_num)
            .is_some_and(Self::is_counted_unconfirmed);
        match (was_unconfirmed, now_unconfirmed) {
            (false, true) => {
                self.unconfirmed_inbound_count = self.unconfirmed_inbound_count.saturating_add(1);
            }
            (true, false) => {
                self.unconfirmed_inbound_count = self.unconfirmed_inbound_count.saturating_sub(1);
            }
            _ => {}
        }
    }

    /// Returns mux-level statistics and counters.
    #[must_use]
    pub fn mux_stats(&self) -> MuxStats {
        MuxStats {
            active_connections: self.connections.len(),
            unconfirmed_inbound: self.unconfirmed_inbound_count,
            syn_cookies_issued: self.syn_cookies_issued,
            syn_cookies_validated: self.syn_cookies_validated,
            syn_rate_limited: self.syn_rate_limited,
            spoofed_resets_dropped: self.spoofed_resets_dropped,
            backpressure_resends: self.backpressure_resends,
            invalid_packets: self.invalid_packets,
        }
    }

    /// Returns per-connection diagnostic statistics.
    #[must_use]
    pub fn conn_stats(&self, id: UtpConnId) -> Option<ConnStats> {
        self.connections.get(&id.0).map(UtpConnection::stats)
    }

    /// Returns the lifecycle state of `id`, if still tracked.
    #[must_use]
    pub fn conn_state(&self, id: UtpConnId) -> Option<ConnState> {
        self.connections.get(&id.0).map(UtpConnection::state)
    }

    /// Returns `true` if `id` has received contiguous `ST_FIN` (`eof_pkt`) and all prior data.
    #[must_use]
    pub fn is_remote_eof(&self, id: UtpConnId) -> bool {
        self.connections
            .get(&id.0)
            .is_some_and(UtpConnection::is_remote_eof)
    }

    /// Returns the remote `SocketAddr` for `id`, if known.
    #[must_use]
    pub fn remote_addr(&self, id: UtpConnId) -> Option<SocketAddr> {
        self.connections.get(&id.0).map(|c| c.remote)
    }

    /// Returns the earliest wakeup deadline across the hashed timer wheel and backpressure timer.
    #[must_use]
    pub fn next_deadline_us(&self) -> Option<u64> {
        match (
            self.timer_wheel.next_deadline_us(),
            self.backpressure_until_us,
        ) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        }
    }

    /// Notifies the mux that the underlying UDP socket returned `EWOULDBLOCK` / `ENOBUFS`
    /// while sending `dgram`: defers redelivery without collapsing `cwnd`.
    pub fn on_outbound_would_block(&mut self, dgram: OutboundDatagram, now_us: u64) {
        let canon = canonical_addr(dgram.to);
        self.backpressure_resends = self.backpressure_resends.saturating_add(1);
        if self.backpressure_deferred.len() < MAX_BACKPRESSURE_QUEUE {
            self.backpressure_deferred.push_back(dgram);
        }
        let target = now_us.saturating_add(BACKPRESSURE_RETRY_US);
        self.backpressure_until_us = Some(
            self.backpressure_until_us
                .map_or(target, |prev| prev.min(target)),
        );
        for conn in self.connections.values_mut() {
            if canonical_addr(conn.remote) == canon {
                conn.on_local_backpressure(now_us);
            }
        }
    }

    /// Notifies the mux that sending `datagram_len` bytes to `to` hit OS `EMSGSIZE`/`WSAEMSGSIZE`.
    pub fn on_outbound_emsgsize(&mut self, to: SocketAddr, datagram_len: usize, now_us: u64) {
        let canon = canonical_addr(to);
        let mut updated_ids = Vec::new();
        for (&id_num, conn) in &mut self.connections {
            if canonical_addr(conn.remote) == canon {
                conn.on_emsgsize(datagram_len, now_us, &mut self.pool, &mut self.outbound);
                updated_ids.push(id_num);
            }
        }
        for id_num in updated_ids {
            self.reschedule_conn_timer(id_num);
        }
    }

    /// Returns a pooled buffer back into the internal pool (optional optimization for actors).
    pub fn recycle_outbound_payload(&mut self, buf: Vec<u8>) {
        self.pool.release(buf);
    }

    fn next_rand_u16(&mut self) -> u16 {
        // SplitMix64 step used strictly when deterministic `rng_seed` is configured for tests.
        self.rng_state = self.rng_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.rng_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        u16::try_from(z & 0xFFFF).unwrap_or(1)
    }

    fn next_secure_u16(&mut self) -> Result<u16, UtpError> {
        if self.config.rng_seed.is_some() {
            Ok(self.next_rand_u16())
        } else {
            Ok(u16::try_from(try_random_u32()? & 0xFFFF).unwrap_or(1))
        }
    }

    fn resolve_timestamp_offset(&self, now_us: u64) -> Result<u32, UtpError> {
        match self.config.initial_timestamp_us {
            Some(init) => Ok(init.wrapping_sub(ts_from_u64(now_us))),
            None => try_random_u32(),
        }
    }

    fn alloc_conn_id(&mut self) -> UtpConnId {
        for _ in 0..u32::MAX {
            let candidate = self.next_handle_id;
            self.next_handle_id = self.next_handle_id.wrapping_add(1).max(1);
            if !self.connections.contains_key(&candidate) {
                return UtpConnId(candidate);
            }
        }
        UtpConnId(self.next_handle_id)
    }

    fn maybe_rotate_syn_secret(&mut self, now_us: u64) -> Result<(), UtpError> {
        if self.syn_secret_fixed {
            return Ok(());
        }
        let Some(last) = self.syn_secret_rotated_us else {
            self.syn_secret_rotated_us = Some(now_us);
            return Ok(());
        };
        if now_us >= last.saturating_add(SYN_SECRET_ROTATE_US) {
            let next = try_random_secret_32()?;
            if let Some(mut old_prev) = self.syn_secret_prev.take() {
                old_prev.fill(0);
                std::hint::black_box(&old_prev);
            }
            self.syn_secret_prev = Some(self.syn_secret_cur);
            self.syn_secret_cur = next;
            self.syn_secret_rotated_us = Some(now_us);
        }
        Ok(())
    }

    fn compute_syn_cookie(
        &self,
        secret: &[u8; 32],
        remote: SocketAddr,
        syn_conn_id: u16,
        syn_seq_nr: u16,
        bucket: u64,
    ) -> u16 {
        let canon = canonical_addr(remote);
        let mut hasher = Sha256::new();
        hasher.update(secret);
        match canon.ip() {
            IpAddr::V4(v4) => {
                hasher.update([4]);
                hasher.update(v4.octets());
            }
            IpAddr::V6(v6) => {
                hasher.update([6]);
                hasher.update(v6.octets());
            }
        }
        hasher.update(canon.port().to_be_bytes());
        hasher.update(syn_conn_id.to_be_bytes());
        hasher.update(syn_seq_nr.to_be_bytes());
        hasher.update(bucket.to_be_bytes());
        let digest = hasher.finalize();
        let b0 = *digest.first().unwrap_or(&0);
        let b1 = *digest.get(1).unwrap_or(&0);
        u16::from_be_bytes([b0, b1])
    }

    fn verify_syn_cookie(
        &self,
        remote: SocketAddr,
        syn_conn_id: u16,
        syn_seq_nr: u16,
        ack_nr: u16,
        now_us: u64,
    ) -> Option<(u16, [u8; 32])> {
        let cur_bucket = now_us / SYN_COOKIE_BUCKET_US;
        for delta in 0_u64..=1 {
            let bucket = cur_bucket.saturating_sub(delta);
            let cookie_cur = self.compute_syn_cookie(
                &self.syn_secret_cur,
                remote,
                syn_conn_id,
                syn_seq_nr,
                bucket,
            );
            if ack_nr == cookie_cur.wrapping_sub(1) || ack_nr == cookie_cur {
                return Some((cookie_cur, self.syn_secret_cur));
            }
            if let Some(prev) = &self.syn_secret_prev {
                let cookie_prev =
                    self.compute_syn_cookie(prev, remote, syn_conn_id, syn_seq_nr, bucket);
                if ack_nr == cookie_prev.wrapping_sub(1) || ack_nr == cookie_prev {
                    return Some((cookie_prev, *prev));
                }
            }
        }
        None
    }

    fn check_cookie_accept_rate_limit(&mut self, remote_ip: IpAddr, now_us: u64) -> bool {
        if !self.config.enforce_per_ip_syn_ratelimit {
            return true;
        }
        if let Some(&prev) = self.syn_cookie_last_accept_ip.get(&remote_ip)
            && now_us < prev.saturating_add(PER_IP_SYN_COOLDOWN_US)
        {
            self.syn_rate_limited = self.syn_rate_limited.saturating_add(1);
            return false;
        }
        if self.syn_cookie_last_accept_ip.len() >= MAX_SYN_RATE_TRACKED_IPS
            && !self.syn_cookie_last_accept_ip.contains_key(&remote_ip)
            && let Some(oldest) = self.syn_cookie_ip_fifo.pop_front()
        {
            self.syn_cookie_last_accept_ip.remove(&oldest);
        }
        if !self.syn_cookie_last_accept_ip.contains_key(&remote_ip) {
            self.syn_cookie_ip_fifo.push_back(remote_ip);
        }
        self.syn_cookie_last_accept_ip.insert(remote_ip, now_us);
        true
    }

    fn record_syn_cookie_use(
        &mut self,
        canon: SocketAddr,
        syn_conn_id: u16,
        syn_seq_nr: u16,
        now_us: u64,
    ) -> bool {
        let key = (canon, syn_conn_id, syn_seq_nr);
        if let Some(&expires_us) = self.syn_cookie_replay.get(&key)
            && expires_us > now_us
        {
            return false;
        }
        while self.syn_cookie_replay.len() >= MAX_SYN_REPLAY_ENTRIES {
            if let Some(oldest) = self.syn_cookie_replay_fifo.pop_front() {
                self.syn_cookie_replay.remove(&oldest);
            } else {
                break;
            }
        }
        let expires_us = now_us.saturating_add(SYN_COOKIE_BUCKET_US.saturating_mul(2));
        if !self.syn_cookie_replay.contains_key(&key) {
            self.syn_cookie_replay_fifo.push_back(key);
        }
        self.syn_cookie_replay.insert(key, expires_us);
        true
    }

    fn check_syn_rate_limit(&mut self, remote_ip: IpAddr, now_us: u64) -> bool {
        if !self.config.enforce_per_ip_syn_ratelimit {
            return true;
        }
        if let Some(&prev) = self.syn_last_seen_ip.get(&remote_ip)
            && now_us < prev.saturating_add(PER_IP_SYN_COOLDOWN_US)
        {
            self.syn_rate_limited = self.syn_rate_limited.saturating_add(1);
            return false;
        }
        if self.syn_last_seen_ip.len() >= MAX_SYN_RATE_TRACKED_IPS
            && !self.syn_last_seen_ip.contains_key(&remote_ip)
            && let Some(oldest) = self.syn_ip_fifo.pop_front()
        {
            self.syn_last_seen_ip.remove(&oldest);
        }
        if !self.syn_last_seen_ip.contains_key(&remote_ip) {
            self.syn_ip_fifo.push_back(remote_ip);
        }
        self.syn_last_seen_ip.insert(remote_ip, now_us);
        true
    }

    fn count_unconfirmed_inbound(&self) -> usize {
        self.unconfirmed_inbound_count
    }

    fn evict_stale_unconfirmed_if_needed(&mut self, now_us: u64) -> bool {
        while let Some(&(id_num, created_us)) = self.unconfirmed_inbound_queue.front() {
            let Some(conn) = self.connections.get(&id_num) else {
                self.unconfirmed_inbound_queue.pop_front();
                continue;
            };
            if conn.inbound_confirmed || conn.state() == ConnState::Closed {
                self.unconfirmed_inbound_queue.pop_front();
                continue;
            }
            if now_us >= created_us.saturating_add(UNCONFIRMED_EVICT_AGE_US) {
                self.unconfirmed_inbound_queue.pop_front();
                self.remove_connection(id_num);
                return true;
            }
            break;
        }
        false
    }

    fn remove_connection(&mut self, id_num: u32) {
        self.timer_wheel.cancel(id_num);
        if let Some(conn) = self.connections.remove(&id_num) {
            if Self::is_counted_unconfirmed(&conn) {
                self.unconfirmed_inbound_count = self.unconfirmed_inbound_count.saturating_sub(1);
            }
            if conn.is_outbound {
                self.outbound_conn_count = self.outbound_conn_count.saturating_sub(1);
            }
            self.demux
                .remove(&(canonical_addr(conn.remote), conn.conn_id_recv));
        }
    }

    fn reschedule_conn_timer(&mut self, id_num: u32) {
        let Some(conn) = self.connections.get(&id_num) else {
            self.timer_wheel.cancel(id_num);
            return;
        };
        if let Some(dl) = conn.next_deadline_us() {
            self.timer_wheel.schedule(id_num, dl);
        } else {
            self.timer_wheel.cancel(id_num);
        }
    }

    fn handle_incoming_syn(
        &mut self,
        from: SocketAddr,
        pkt: &UtpPacket<'_>,
        now_us: u64,
        events: &mut Vec<UtpPollEvent>,
    ) {
        let canon = canonical_addr(from);
        if !self.check_syn_rate_limit(canon.ip(), now_us) {
            return;
        }
        let recv_id = pkt.header.connection_id.wrapping_add(1);

        // If connection already exists (duplicate ST_SYN retransmission), re-emit 1x 20B SYN-ACK.
        if let Some(&existing_id) = self.demux.get(&(canon, recv_id)) {
            if let Some(conn) = self.connections.get_mut(&existing_id) {
                let was_unconfirmed = Self::is_counted_unconfirmed(conn);
                conn.on_packet(pkt, now_us, &mut self.pool, &mut self.outbound, events);
                self.sync_conn_unconfirmed(was_unconfirmed, existing_id);
            }
            self.reschedule_conn_timer(existing_id);
            return;
        }

        let bucket = now_us / SYN_COOKIE_BUCKET_US;
        let cookie_seq = self.config.initial_seq_nr.unwrap_or_else(|| {
            self.compute_syn_cookie(
                &self.syn_secret_cur,
                from,
                pkt.header.connection_id,
                pkt.header.seq_nr,
                bucket,
            )
        });

        // Emit AT MOST 1x 20-byte SYN-ACK (`ST_STATE`) per incoming `ST_SYN` (zero amplification).
        let unconfirmed_now = self.count_unconfirmed_inbound();
        let total_at_cap = self.connections.len() >= self.config.max_connections;
        let unconfirmed_at_cap = unconfirmed_now >= self.config.max_unconfirmed_inbound;

        if unconfirmed_at_cap {
            let _ = self.evict_stale_unconfirmed_if_needed(now_us);
        }

        if self.count_unconfirmed_inbound() >= self.config.max_unconfirmed_inbound || total_at_cap {
            // Stateless SYN-cookie mode engaged: send 1x SYN-ACK cookie without allocating state!
            self.syn_cookies_issued = self.syn_cookies_issued.saturating_add(1);
            self.emit_stateless_syn_ack(from, pkt, cookie_seq, now_us);
            return;
        }

        let Ok(ts_offset) = self.resolve_timestamp_offset(now_us) else {
            return;
        };
        let conn_id = self.alloc_conn_id();
        let mut conn = UtpConnection::new_inbound(
            conn_id,
            from,
            pkt.header.connection_id,
            pkt.header.seq_nr,
            pkt.header.timestamp_us,
            pkt.header.wnd_size,
            cookie_seq,
            ts_offset,
            now_us,
            self.config.conn_params(),
            false,
        );
        conn.emit_syn_ack(now_us, &mut self.pool, &mut self.outbound);
        let id_num = conn_id.0;
        self.demux.insert((canon, conn.conn_id_recv), id_num);
        self.insert_connection(id_num, conn);
        self.unconfirmed_inbound_queue.push_back((id_num, now_us));
        self.reschedule_conn_timer(id_num);
        events.push(UtpPollEvent::IncomingAccepted(conn_id, from));
    }

    fn emit_stateless_syn_ack(
        &mut self,
        to: SocketAddr,
        syn: &UtpPacket<'_>,
        cookie_seq: u16,
        now_us: u64,
    ) {
        let ts_offset = match self.config.initial_timestamp_us {
            Some(init) => init.wrapping_sub(ts_from_u64(now_us)),
            None => derive_syn_cookie_ts_offset(
                &self.syn_secret_cur,
                to,
                syn.header.connection_id,
                syn.header.seq_nr,
            ),
        };
        let local_ts = ts_from_u64(now_us).wrapping_add(ts_offset);
        let reply_micro = local_ts.wrapping_sub(syn.header.timestamp_us);
        let wnd = u32::try_from(self.config.recv_buffer_bytes).unwrap_or(u32::MAX);
        let hdr = UtpHeader {
            packet_type: PacketType::State,
            version: UTP_VERSION,
            extension: 0,
            connection_id: syn.header.connection_id,
            timestamp_us: local_ts,
            timestamp_diff_us: reply_micro,
            wnd_size: wnd,
            seq_nr: cookie_seq,
            ack_nr: syn.header.seq_nr,
        };
        let mut buf = self.pool.acquire();
        if encode_packet_into(&hdr, None, None, 0, &[], &mut buf).is_ok() {
            self.outbound
                .push_back(OutboundDatagram { to, payload: buf });
        } else {
            self.pool.release(buf);
        }
    }

    fn try_accept_via_syn_cookie(
        &mut self,
        from: SocketAddr,
        pkt: &UtpPacket<'_>,
        now_us: u64,
        events: &mut Vec<UtpPollEvent>,
    ) -> bool {
        if pkt.header.packet_type == PacketType::Data && pkt.payload.is_empty() {
            return false;
        }
        if pkt.header.packet_type != PacketType::Data && pkt.header.packet_type != PacketType::Fin {
            return false;
        }
        let canon = canonical_addr(from);
        let syn_conn_id = pkt.header.connection_id.wrapping_sub(1);
        let syn_seq_nr = pkt.header.seq_nr.wrapping_sub(1);
        let Some((cookie_seq, matched_secret)) =
            self.verify_syn_cookie(from, syn_conn_id, syn_seq_nr, pkt.header.ack_nr, now_us)
        else {
            return false;
        };
        if !self.check_cookie_accept_rate_limit(canon.ip(), now_us) {
            return false;
        }
        if !self.record_syn_cookie_use(canon, syn_conn_id, syn_seq_nr, now_us) {
            return false;
        }

        // Reclaim an unconfirmed slot if near global cap so verified peers always succeed!
        if self.connections.len() >= self.config.max_connections
            && !self.evict_stale_unconfirmed_if_needed(now_us)
        {
            // Force evict oldest unconfirmed entry if any exist.
            while let Some((old_id, _)) = self.unconfirmed_inbound_queue.pop_front() {
                if let Some(c) = self.connections.get(&old_id)
                    && !c.inbound_confirmed
                {
                    self.remove_connection(old_id);
                    break;
                }
            }
        }
        if self.connections.len() >= self.config.max_connections {
            return false;
        }

        self.syn_cookies_validated = self.syn_cookies_validated.saturating_add(1);
        let ts_offset = match self.config.initial_timestamp_us {
            Some(init) => init.wrapping_sub(ts_from_u64(now_us)),
            None => derive_syn_cookie_ts_offset(&matched_secret, from, syn_conn_id, syn_seq_nr),
        };
        let conn_id = self.alloc_conn_id();
        let mut conn = UtpConnection::new_inbound(
            conn_id,
            from,
            syn_conn_id,
            syn_seq_nr,
            pkt.header.timestamp_us,
            pkt.header.wnd_size,
            cookie_seq,
            ts_offset,
            now_us,
            self.config.conn_params(),
            true,
        );
        let id_num = conn_id.0;
        self.demux
            .insert((canonical_addr(from), conn.conn_id_recv), id_num);
        events.push(UtpPollEvent::IncomingAccepted(conn_id, from));
        conn.on_packet(pkt, now_us, &mut self.pool, &mut self.outbound, events);
        self.insert_connection(id_num, conn);
        self.reschedule_conn_timer(id_num);
        true
    }

    fn wipe_syn_secrets(&mut self) {
        self.syn_secret_cur.fill(0);
        std::hint::black_box(&self.syn_secret_cur);
        if let Some(prev) = &mut self.syn_secret_prev {
            prev.fill(0);
            std::hint::black_box(prev);
        }
    }
}

impl Drop for StandardUtpMux {
    fn drop(&mut self) {
        self.wipe_syn_secrets();
    }
}

impl UtpMux for StandardUtpMux {
    fn connect(&mut self, remote: SocketAddr, now_us: u64) -> Result<UtpConnId, UtpError> {
        self.last_now_us = self.last_now_us.max(now_us);
        if self.outbound_conn_count >= self.config.max_outbound_connections {
            return Err(UtpError::BufferFull);
        }
        if self.connections.len() >= self.config.max_connections {
            let _ = self.evict_stale_unconfirmed_if_needed(now_us);
            if self.connections.len() >= self.config.max_connections {
                return Err(UtpError::BufferFull);
            }
        }

        let canon = canonical_addr(remote);
        // Pick an unused `(canon, conn_id_recv)` pair.
        let mut conn_id_recv = self.next_secure_u16()?;
        let mut attempts = 0_u32;
        while self.demux.contains_key(&(canon, conn_id_recv)) && attempts < 1_024 {
            conn_id_recv = conn_id_recv.wrapping_add(2);
            attempts = attempts.saturating_add(1);
        }
        if self.demux.contains_key(&(canon, conn_id_recv)) {
            return Err(UtpError::BufferFull);
        }

        let init_seq = match self.config.initial_seq_nr {
            Some(seq) => seq,
            None => self.next_secure_u16()?.max(1),
        };
        let ts_offset = self.resolve_timestamp_offset(now_us)?;
        let id = self.alloc_conn_id();
        let conn = UtpConnection::new_outbound(
            id,
            remote,
            conn_id_recv,
            init_seq,
            ts_offset,
            now_us,
            self.config.conn_params(),
            &mut self.pool,
            &mut self.outbound,
        );

        let id_num = id.0;
        self.demux.insert((canon, conn_id_recv), id_num);
        self.insert_connection(id_num, conn);
        self.reschedule_conn_timer(id_num);
        Ok(id)
    }

    fn on_udp_packet(
        &mut self,
        from: SocketAddr,
        packet: &[u8],
        now_us: u64,
    ) -> Result<Vec<UtpPollEvent>, UtpError> {
        self.last_now_us = self.last_now_us.max(now_us);
        let pkt = match UtpPacket::decode(packet) {
            Ok(p) => p,
            Err(e) => {
                self.invalid_packets = self.invalid_packets.saturating_add(1);
                return Err(e);
            }
        };

        let mut events = Vec::new();
        self.maybe_rotate_syn_secret(now_us)?;
        let canon = canonical_addr(from);

        if pkt.header.packet_type == PacketType::Syn {
            self.handle_incoming_syn(from, &pkt, now_us, &mut events);
            return Ok(events);
        }

        let hdr_id = pkt.header.connection_id;
        let matched_id = if pkt.header.packet_type == PacketType::Reset {
            [hdr_id, hdr_id.wrapping_sub(1), hdr_id.wrapping_add(1)]
                .into_iter()
                .find_map(|probe_id| {
                    let id_num = *self.demux.get(&(canon, probe_id))?;
                    let conn = self.connections.get(&id_num)?;
                    conn.is_valid_reset_conn_id(hdr_id).then_some(id_num)
                })
        } else {
            self.demux.get(&(canon, hdr_id)).copied()
        };

        if let Some(id_num) = matched_id {
            if let Some(conn) = self.connections.get_mut(&id_num) {
                let was_unconfirmed = Self::is_counted_unconfirmed(conn);
                conn.on_packet(
                    &pkt,
                    now_us,
                    &mut self.pool,
                    &mut self.outbound,
                    &mut events,
                );
                self.sync_conn_unconfirmed(was_unconfirmed, id_num);
            }
            self.reschedule_conn_timer(id_num);
            if self
                .connections
                .get(&id_num)
                .is_some_and(UtpConnection::is_reapable)
            {
                self.remove_connection(id_num);
            }
            return Ok(events);
        }

        // Unmatched `ST_RESET` with wrong/unknown `conn_id` MUST be dropped silently.
        if pkt.header.packet_type == PacketType::Reset {
            self.spoofed_resets_dropped = self.spoofed_resets_dropped.saturating_add(1);
            return Ok(events);
        }

        // Check if this packet completes a stateless SYN-cookie handshake under SYN flood!
        let _accepted = self.try_accept_via_syn_cookie(from, &pkt, now_us, &mut events);
        Ok(events)
    }

    fn on_tick(&mut self, now_us: u64) -> Vec<UtpPollEvent> {
        self.last_now_us = self.last_now_us.max(now_us);
        let mut events = Vec::new();

        // Flush deferred local-backpressure datagrams to the FRONT of outbound
        // to preserve strict packet ordering without spurious out-of-order SACK loss.
        if let Some(bp_dl) = self.backpressure_until_us
            && now_us >= bp_dl
        {
            self.backpressure_until_us = None;
            while let Some(dgram) = self.backpressure_deferred.pop_back() {
                self.outbound.push_front(dgram);
            }
        }

        self.timer_wheel.advance(now_us, &mut self.due_scratch);
        let mut due_ids = std::mem::take(&mut self.due_scratch);

        for &id_num in &due_ids {
            if let Some(conn) = self.connections.get_mut(&id_num) {
                let was_unconfirmed = Self::is_counted_unconfirmed(conn);
                conn.on_tick(now_us, &mut self.pool, &mut self.outbound, &mut events);
                self.sync_conn_unconfirmed(was_unconfirmed, id_num);
            }
            if self
                .connections
                .get(&id_num)
                .is_some_and(UtpConnection::is_reapable)
            {
                self.remove_connection(id_num);
            } else {
                self.reschedule_conn_timer(id_num);
            }
        }
        due_ids.clear();
        self.due_scratch = due_ids;

        events
    }

    fn poll_outbound(&mut self) -> Option<OutboundDatagram> {
        if self.backpressure_until_us.is_some() {
            return None;
        }
        self.outbound.pop_front()
    }

    fn send(&mut self, id: UtpConnId, data: &[u8], now_us: u64) -> Result<usize, UtpError> {
        self.last_now_us = self.last_now_us.max(now_us);
        let Some(conn) = self.connections.get_mut(&id.0) else {
            return Err(UtpError::InvalidState);
        };
        let written = conn.send(data, now_us, &mut self.pool, &mut self.outbound)?;
        self.reschedule_conn_timer(id.0);
        Ok(written)
    }

    fn recv(&mut self, id: UtpConnId, out: &mut [u8]) -> Result<usize, UtpError> {
        let now_us = self.last_now_us;
        let Some(conn) = self.connections.get_mut(&id.0) else {
            return Err(UtpError::InvalidState);
        };
        let n = conn.recv(out, now_us, &mut self.pool, &mut self.outbound)?;
        if conn.is_reapable() {
            self.remove_connection(id.0);
        } else {
            self.reschedule_conn_timer(id.0);
        }
        Ok(n)
    }

    fn close(&mut self, id: UtpConnId, now_us: u64) -> Result<(), UtpError> {
        self.last_now_us = self.last_now_us.max(now_us);
        let Some(conn) = self.connections.get_mut(&id.0) else {
            return Err(UtpError::InvalidState);
        };
        let was_unconfirmed = Self::is_counted_unconfirmed(conn);
        conn.close(now_us, &mut self.pool, &mut self.outbound)?;
        let reapable = conn.is_reapable();
        self.sync_conn_unconfirmed(was_unconfirmed, id.0);
        if reapable {
            self.remove_connection(id.0);
        } else {
            self.reschedule_conn_timer(id.0);
        }
        Ok(())
    }

    fn metrics(&self, id: UtpConnId) -> Option<UtpMetrics> {
        self.connections.get(&id.0).map(UtpConnection::metrics)
    }
}

/// Normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to canonical IPv4.
#[must_use]
pub fn canonical_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

fn try_random_u32() -> Result<u32, UtpError> {
    let mut bytes = [0_u8; 4];
    getrandom::fill(&mut bytes).map_err(|_| UtpError::InvalidState)?;
    Ok(u32::from_le_bytes(bytes))
}

fn hmac_sha256(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut ipad = [0x36_u8; 64];
    let mut opad = [0x5C_u8; 64];
    for (slot, &k) in ipad.iter_mut().zip(key.iter()) {
        *slot ^= k;
    }
    for (slot, &k) in opad.iter_mut().zip(key.iter()) {
        *slot ^= k;
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    for &part in parts {
        inner.update(part);
    }
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

fn derive_syn_cookie_ts_offset(
    secret: &[u8; 32],
    remote: SocketAddr,
    syn_conn_id: u16,
    syn_seq_nr: u16,
) -> u32 {
    let canon = canonical_addr(remote);
    let port_be = canon.port().to_be_bytes();
    let conn_be = syn_conn_id.to_be_bytes();
    let seq_be = syn_seq_nr.to_be_bytes();
    let digest = match canon.ip() {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            hmac_sha256(
                secret,
                &[b"utp-ts-offset-v1", &[4], &oct, &port_be, &conn_be, &seq_be],
            )
        }
        IpAddr::V6(v6) => {
            let oct = v6.octets();
            hmac_sha256(
                secret,
                &[b"utp-ts-offset-v1", &[6], &oct, &port_be, &conn_be, &seq_be],
            )
        }
    };
    let [b0, b1, b2, b3, ..] = digest;
    u32::from_be_bytes([b0, b1, b2, b3])
}

fn try_random_u64() -> Result<u64, UtpError> {
    let mut bytes = [0_u8; 8];
    getrandom::fill(&mut bytes).map_err(|_| UtpError::InvalidState)?;
    Ok(u64::from_le_bytes(bytes))
}

fn try_random_secret_32() -> Result<[u8; 32], UtpError> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| UtpError::InvalidState)?;
    Ok(bytes)
}

#[cfg(test)]
mod sec_tests {
    use super::*;
    use crate::conn::DEFAULT_IDLE_TIMEOUT_US;
    use std::net::Ipv4Addr;

    fn test_addr(last_octet: u8, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, last_octet)), port)
    }

    #[test]
    fn syn_reply_is_at_most_20_bytes_and_rate_limits_duplicates() {
        let mut mux = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(1),
            syn_cookie_secret: Some([0x11_u8; 32]),
            ..UtpConfig::default()
        });
        let peer = test_addr(10, 50000);
        let syn_hdr = UtpHeader {
            packet_type: PacketType::Syn,
            version: UTP_VERSION,
            extension: 0,
            connection_id: 4242,
            timestamp_us: 1000,
            timestamp_diff_us: 0,
            wnd_size: 65536,
            seq_nr: 7,
            ack_nr: 0,
        };
        let mut syn_bytes = Vec::new();
        encode_packet_into(&syn_hdr, None, None, 0, &[], &mut syn_bytes)
            .unwrap_or_else(|e| panic!("encode syn: {e}"));
        assert_eq!(syn_bytes.len(), 20);

        let _ = mux
            .on_udp_packet(peer, &syn_bytes, 1_000_000)
            .unwrap_or_else(|e| panic!("syn 1: {e}"));
        let reply1 = mux.poll_outbound().unwrap_or_else(|| panic!("synack 1"));
        assert!(
            reply1.payload.len() <= syn_bytes.len(),
            "20B SYN reply must never amplify (got {} bytes)",
            reply1.payload.len()
        );
        assert!(mux.poll_outbound().is_none());

        // Immediate duplicate ST_SYN within 10ms cooldown must be rate-limited even for existing conn.
        let _ = mux
            .on_udp_packet(peer, &syn_bytes, 1_001_000)
            .unwrap_or_else(|e| panic!("dup syn: {e}"));
        assert!(
            mux.poll_outbound().is_none(),
            "duplicate ST_SYN inside cooldown must not echo extra ACKs"
        );
        assert!(mux.mux_stats().syn_rate_limited >= 1);
    }

    #[test]
    fn syn_cookie_rejects_empty_data_and_replays_and_rotates_dual_keys() {
        let mut mux = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(2),
            max_unconfirmed_inbound: 0, // always stateless SYN cookies
            enforce_per_ip_syn_ratelimit: false,
            ..UtpConfig::default()
        });
        let peer = test_addr(20, 51000);
        let syn_conn_id = 900_u16;
        let syn_seq = 123_u16;
        let syn_hdr = UtpHeader {
            packet_type: PacketType::Syn,
            version: UTP_VERSION,
            extension: 0,
            connection_id: syn_conn_id,
            timestamp_us: 1000,
            timestamp_diff_us: 0,
            wnd_size: 65536,
            seq_nr: syn_seq,
            ack_nr: 0,
        };
        let mut syn_bytes = Vec::new();
        let _ = encode_packet_into(&syn_hdr, None, None, 0, &[], &mut syn_bytes);

        let _ = mux.on_udp_packet(peer, &syn_bytes, 1_000_000);
        let synack = mux.poll_outbound().unwrap_or_else(|| panic!("synack"));
        let decoded_ack =
            UtpPacket::decode(&synack.payload).unwrap_or_else(|e| panic!("decode synack: {e}"));
        let cookie_seq = decoded_ack.header.seq_nr;

        // Advance > 60s to trigger dual-key rotation: old cookie must still verify via `syn_secret_prev`.
        let t_rot = 1_000_000_u64
            .saturating_add(SYN_SECRET_ROTATE_US)
            .saturating_add(1_000);

        // Empty ST_DATA with valid cookie must be rejected.
        let empty_data_hdr = UtpHeader {
            packet_type: PacketType::Data,
            version: UTP_VERSION,
            extension: 0,
            connection_id: syn_conn_id.wrapping_add(1),
            timestamp_us: 2000,
            timestamp_diff_us: 0,
            wnd_size: 65536,
            seq_nr: syn_seq.wrapping_add(1),
            ack_nr: cookie_seq.wrapping_sub(1),
        };
        let mut empty_bytes = Vec::new();
        let _ = encode_packet_into(&empty_data_hdr, None, None, 0, &[], &mut empty_bytes);
        let ev_empty = mux
            .on_udp_packet(peer, &empty_bytes, t_rot)
            .unwrap_or_else(|e| panic!("empty data: {e}"));
        assert!(ev_empty.is_empty());

        // Non-empty ST_DATA must succeed via `syn_secret_prev`.
        let mut data_bytes = Vec::new();
        let _ = encode_packet_into(&empty_data_hdr, None, None, 0, b"hi", &mut data_bytes);
        let ev_ok = mux
            .on_udp_packet(peer, &data_bytes, t_rot)
            .unwrap_or_else(|e| panic!("valid data: {e}"));
        let Some(&UtpPollEvent::IncomingAccepted(accepted_id, _)) = ev_ok.first() else {
            panic!("expected IncomingAccepted");
        };

        // Close connection so demux entry clears, then replay exact same cookie -> must fail closed!
        let _ = mux.close(accepted_id, t_rot.saturating_add(1));
        mux.abort_rejected_inbound(accepted_id, t_rot.saturating_add(2));
        let ev_replay = mux
            .on_udp_packet(peer, &data_bytes, t_rot.saturating_add(3))
            .unwrap_or_else(|e| panic!("replay: {e}"));
        assert!(
            ev_replay.is_empty(),
            "replayed SYN cookie must be rejected by replay cache"
        );
    }

    #[test]
    fn idle_connection_reaped_on_tick_after_idle_timeout() {
        let mut mux = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(3),
            syn_cookie_secret: Some([0x22_u8; 32]),
            ..UtpConfig::default()
        });
        let peer = test_addr(30, 52000);
        let id = mux
            .connect(peer, 1_000_000)
            .unwrap_or_else(|e| panic!("connect: {e}"));
        let syn = mux.poll_outbound().unwrap_or_else(|| panic!("syn"));
        let decoded_syn = UtpPacket::decode(&syn.payload).unwrap_or_else(|e| panic!("dec: {e}"));

        // Complete outbound handshake at t = 1_100_000.
        let synack_hdr = UtpHeader {
            packet_type: PacketType::State,
            version: UTP_VERSION,
            extension: 0,
            connection_id: decoded_syn.header.connection_id,
            timestamp_us: 5000,
            timestamp_diff_us: 100,
            wnd_size: 65536,
            seq_nr: 10,
            ack_nr: decoded_syn.header.seq_nr,
        };
        let mut synack_bytes = Vec::new();
        let _ = encode_packet_into(&synack_hdr, None, None, 0, &[], &mut synack_bytes);
        let _ = mux.on_udp_packet(peer, &synack_bytes, 1_100_000);
        assert_eq!(mux.conn_state(id), Some(ConnState::Established));

        // Advance past DEFAULT_IDLE_TIMEOUT_US -> on_tick must close and reap connection.
        let deadline = 1_100_000_u64
            .saturating_add(DEFAULT_IDLE_TIMEOUT_US)
            .saturating_add(1);
        let evs = mux.on_tick(deadline);
        assert!(
            evs.contains(&UtpPollEvent::Error(id, UtpError::TimedOut)),
            "expected idle timeout event, got {evs:?}"
        );
        assert!(mux.conn_state(id).is_none());
    }

    #[test]
    fn mux_o1_unconfirmed_and_outbound_counters_stay_exact_across_lifecycle() {
        let mut mux = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(9),
            syn_cookie_secret: Some([0x33_u8; 32]),
            enforce_per_ip_syn_ratelimit: false,
            ..UtpConfig::default()
        });
        let p1 = test_addr(41, 53001);
        let syn_hdr = UtpHeader {
            packet_type: PacketType::Syn,
            version: UTP_VERSION,
            extension: 0,
            connection_id: 700,
            timestamp_us: 100,
            timestamp_diff_us: 0,
            wnd_size: 65536,
            seq_nr: 1,
            ack_nr: 0,
        };
        let mut syn_bytes = Vec::new();
        let _ = encode_packet_into(&syn_hdr, None, None, 0, &[], &mut syn_bytes);
        let _ = mux.on_udp_packet(p1, &syn_bytes, 1_000);
        assert_eq!(mux.mux_stats().unconfirmed_inbound, 1);

        let synack = mux.poll_outbound().unwrap_or_else(|| panic!("synack"));
        let decoded = UtpPacket::decode(&synack.payload).unwrap_or_else(|e| panic!("dec: {e}"));
        let ack_hdr = UtpHeader {
            packet_type: PacketType::State,
            version: UTP_VERSION,
            extension: 0,
            connection_id: 701,
            timestamp_us: 200,
            timestamp_diff_us: 100,
            wnd_size: 65536,
            seq_nr: 2,
            ack_nr: decoded.header.seq_nr.wrapping_sub(1),
        };
        let mut ack_bytes = Vec::new();
        let _ = encode_packet_into(&ack_hdr, None, None, 0, &[], &mut ack_bytes);
        let _ = mux.on_udp_packet(p1, &ack_bytes, 2_000);
        assert_eq!(mux.mux_stats().unconfirmed_inbound, 0);

        let out_id = mux
            .connect(test_addr(42, 53002), 3_000)
            .unwrap_or_else(|e| panic!("connect: {e}"));
        assert_eq!(mux.outbound_conn_count, 1);
        assert_eq!(mux.mux_stats().unconfirmed_inbound, 0);
        mux.remove_connection(out_id.0);
        assert_eq!(mux.outbound_conn_count, 0);
    }

    #[test]
    fn production_mux_randomizes_timestamps_and_preserves_stateless_syn_cookie_offset_across_rotation()
     {
        let mut prod_mux = StandardUtpMux::default();
        let now_us = 1_000_000_000_u64;
        let id1 = prod_mux
            .connect(test_addr(51, 54001), now_us)
            .unwrap_or_else(|e| panic!("connect 1: {e}"));
        let out1 = prod_mux.poll_outbound().unwrap_or_else(|| panic!("syn 1"));
        let pkt1 = UtpPacket::decode(&out1.payload).unwrap_or_else(|e| panic!("dec syn 1: {e}"));

        let id2 = prod_mux
            .connect(test_addr(52, 54002), now_us)
            .unwrap_or_else(|e| panic!("connect 2: {e}"));
        let out2 = prod_mux.poll_outbound().unwrap_or_else(|| panic!("syn 2"));
        let pkt2 = UtpPacket::decode(&out2.payload).unwrap_or_else(|e| panic!("dec syn 2: {e}"));

        assert_ne!(pkt1.header.timestamp_us, ts_from_u64(now_us));
        assert_ne!(pkt2.header.timestamp_us, ts_from_u64(now_us));
        assert_ne!(pkt1.header.timestamp_us, pkt2.header.timestamp_us);
        assert_ne!(id1, id2);

        // Stateless SYN-cookie with matched-secret HMAC timestamp offset across dual-key rotation.
        let mut srv = StandardUtpMux::new(UtpConfig {
            max_unconfirmed_inbound: 0,
            enforce_per_ip_syn_ratelimit: false,
            ..UtpConfig::default()
        });
        let peer = test_addr(53, 54003);
        let syn_conn_id = 1234_u16;
        let syn_seq = 55_u16;
        let t_syn = 1_000_000_u64;
        let syn_hdr = UtpHeader {
            packet_type: PacketType::Syn,
            version: UTP_VERSION,
            extension: 0,
            connection_id: syn_conn_id,
            timestamp_us: 7_777,
            timestamp_diff_us: 0,
            wnd_size: 65536,
            seq_nr: syn_seq,
            ack_nr: 0,
        };
        let mut syn_bytes = Vec::new();
        let _ = encode_packet_into(&syn_hdr, None, None, 0, &[], &mut syn_bytes);
        let _ = srv.on_udp_packet(peer, &syn_bytes, t_syn);
        let synack = srv.poll_outbound().unwrap_or_else(|| panic!("synack"));
        let decoded_ack =
            UtpPacket::decode(&synack.payload).unwrap_or_else(|e| panic!("dec synack: {e}"));
        assert_ne!(decoded_ack.header.timestamp_us, ts_from_u64(t_syn));

        // Rotate SYN-cookie secret and accept via `syn_secret_prev` 250_000 us later.
        let t_rot = t_syn
            .saturating_add(SYN_SECRET_ROTATE_US)
            .saturating_add(250_000);
        let data_hdr = UtpHeader {
            packet_type: PacketType::Data,
            version: UTP_VERSION,
            extension: 0,
            connection_id: syn_conn_id.wrapping_add(1),
            timestamp_us: 8_888,
            timestamp_diff_us: 0,
            wnd_size: 65536,
            seq_nr: syn_seq.wrapping_add(1),
            ack_nr: decoded_ack.header.seq_nr.wrapping_sub(1),
        };
        let mut data_bytes = Vec::new();
        let _ = encode_packet_into(&data_hdr, None, None, 0, b"payload", &mut data_bytes);
        let evs = srv
            .on_udp_packet(peer, &data_bytes, t_rot)
            .unwrap_or_else(|e| panic!("data accept: {e}"));
        let Some(&UtpPollEvent::IncomingAccepted(accepted_id, _)) = evs.first() else {
            panic!("expected stateless IncomingAccepted");
        };
        let _ = srv.send(accepted_id, b"reply", t_rot);
        let ack_out = srv.poll_outbound().unwrap_or_else(|| panic!("data reply"));
        let decoded_data_ack =
            UtpPacket::decode(&ack_out.payload).unwrap_or_else(|e| panic!("dec data ack: {e}"));
        assert_eq!(
            decoded_data_ack
                .header
                .timestamp_us
                .wrapping_sub(decoded_ack.header.timestamp_us),
            ts_from_u64(t_rot.saturating_sub(t_syn)),
            "accepted connection must preserve exact matched-secret HMAC timestamp_offset_us"
        );
        assert!(srv.conn_state(accepted_id).is_some());
    }

    #[test]
    fn forget_connection_drops_state_and_unsent_packets_without_fin_or_reset() {
        let mut mux = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(7),
            enforce_per_ip_syn_ratelimit: false,
            ..UtpConfig::default()
        });
        let mut srv = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(9),
            enforce_per_ip_syn_ratelimit: false,
            ..UtpConfig::default()
        });
        let self_addr = test_addr(10, 50000);
        let peer1 = test_addr(61, 55001);
        let peer2 = test_addr(62, 55002);

        let c1 = mux
            .connect(peer1, 1_000)
            .unwrap_or_else(|e| panic!("connect c1: {e}"));
        let syn1 = mux.poll_outbound().unwrap_or_else(|| panic!("syn1"));
        let _ = srv.on_udp_packet(self_addr, &syn1.payload, 1_100);
        let synack1 = srv.poll_outbound().unwrap_or_else(|| panic!("synack1"));
        let _ = mux.on_udp_packet(peer1, &synack1.payload, 1_200);

        let c2 = mux
            .connect(peer2, 1_000)
            .unwrap_or_else(|e| panic!("connect c2: {e}"));
        let syn2 = mux.poll_outbound().unwrap_or_else(|| panic!("syn2"));
        let _ = srv.on_udp_packet(self_addr, &syn2.payload, 1_100);
        let synack2 = srv.poll_outbound().unwrap_or_else(|| panic!("synack2"));
        let _ = mux.on_udp_packet(peer2, &synack2.payload, 1_200);
        while mux.poll_outbound().is_some() {}

        // Control: normal close on an established connection emits `ST_FIN`.
        assert!(mux.close(c1, 2_000).is_ok());
        assert!(
            mux.poll_outbound().is_some(),
            "normal close must emit close/FIN datagram"
        );

        // Enqueue outbound data for connected `c2`, then forget locally.
        let _ = mux.send(c2, b"pending-data", 2_000);
        assert!(mux.forget_connection(c2));
        assert!(!mux.forget_connection(c2));
        assert!(mux.conn_state(c2).is_none());
        while let Some(dgram) = mux.poll_outbound() {
            assert_ne!(
                canonical_addr(dgram.to),
                canonical_addr(peer2),
                "forgotten connection must emit zero packets (no ST_FIN / ST_RESET)"
            );
        }
    }

    #[test]
    fn mux_wipes_syn_secrets_on_wipe_and_rotation() {
        let mut mux = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(15),
            ..UtpConfig::default()
        });
        mux.syn_secret_cur = [0xA5_u8; 32];
        mux.syn_secret_prev = Some([0x5A_u8; 32]);
        mux.wipe_syn_secrets();
        assert_eq!(mux.syn_secret_cur, [0_u8; 32]);
        assert_eq!(mux.syn_secret_prev, Some([0_u8; 32]));
    }
}
