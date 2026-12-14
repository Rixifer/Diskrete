//! Private-tracker-compliant BEP 12/27 announce state machine.
//!
//! Enforces:
//! - Exact skip-predicate parity between dispatcher and timer wheel.
//! - Independent per-tier, per-endpoint (IPv4/IPv6), and per-hash (v1/v2) state.
//! - Clean per-request construction with zero cross-tier `.i2p` / clearnet flag bleed.
//! - Single-fire `started`, `completed`, and `stopped` lifecycle events.
//! - Session-delta `uploaded`/`downloaded` accounting and `pause()` in-flight cancellation.
//! - Strict BEP 27 `private=1` isolation.

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, SocketAddr};

use bt_metainfo::{InfoHashSet, InfoHashV1, PeerId};
use bt_net::{CompartmentPolicy, NetError};
use bt_sim::DeterministicRng;
use sha2::{Digest as _, Sha256};

use crate::client::{AnnounceRuntimeContext, CompartmentTrackerClient};
use crate::url::parse_tracker_url_basic;
use crate::{AnnounceRequest, AnnounceResponse, TrackerBackend, TrackerError, TrackerEvent};

const BASE_RETRY_BACKOFF_MS: u64 = 5_000;
const MAX_RETRY_BACKOFF_MS: u64 = 1_800_000;

/// Configured local listen endpoint (or proxied virtual endpoint) for tracker announces.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ListenEndpoint {
    pub id: u64,
    pub addr: Option<SocketAddr>,
    pub is_v6: bool,
    pub is_proxied: bool,
}

impl ListenEndpoint {
    /// Creates a direct/VPN local listen endpoint (`addr` used for family matching & BEP 27 overrides).
    #[must_use]
    pub const fn local(id: u64, addr: SocketAddr) -> Self {
        Self {
            id,
            addr: Some(addr),
            is_v6: addr.is_ipv6(),
            is_proxied: false,
        }
    }

    /// Creates a single proxied virtual endpoint (reports `&port=1`, no local IP family bias).
    #[must_use]
    pub const fn proxied(id: u64) -> Self {
        Self {
            id,
            addr: None,
            is_v6: false,
            is_proxied: true,
        }
    }
}

/// Which info-hash slot a tracker job announces (independent v1 and truncated-v2 timers for hybrid).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashSlot {
    V1,
    V2Truncated,
}

/// Tracker entry inside a BEP 12 tier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackerEntry {
    pub url: String,
    pub is_session_public_tracker: bool,
}

/// Unique key identifying a single `(tier_index, tracker_index, hash_slot, endpoint_id)` slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TrackerSlotKey {
    pub tier_idx: usize,
    pub tracker_idx: usize,
    pub hash_slot: HashSlot,
    pub endpoint_id: u64,
}

/// Aggregated UI/API status for a single configured tracker URL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrackerEndpointStatus {
    Disabled,
    NotContacted,
    Working,
    Updating,
    NotWorking,
}

/// Coarse classification of a tracker failure message for triage/filtering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrackerErrorClass {
    None,
    Unregistered,
    AuthOrPasskey,
    RateLimited,
    Timeout,
    TlsOrNetwork,
    Other,
}

impl TrackerErrorClass {
    /// Stable lowercase identifier for serialization and filtering.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Unregistered => "unregistered",
            Self::AuthOrPasskey => "auth_or_passkey",
            Self::RateLimited => "rate_limited",
            Self::Timeout => "timeout",
            Self::TlsOrNetwork => "tls_or_network",
            Self::Other => "other",
        }
    }
}

/// Extracts the normalized lowercase host/domain from a tracker URL (`None` if invalid).
#[must_use]
pub fn tracker_domain_from_url(url: &str) -> Option<String> {
    parse_tracker_url_basic(url)
        .ok()
        .map(|parsed| parsed.host.to_ascii_lowercase())
}

/// Classifies a tracker failure message into a coarse diagnostic category.
#[must_use]
pub fn classify_tracker_error_message(message: &str) -> TrackerErrorClass {
    let lower = message.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return TrackerErrorClass::None;
    }
    const UNREGISTERED_PATTERNS: &[&str] = &[
        "unregistered",
        "not registered",
        "unknown infohash",
        "unknown info_hash",
        "info_hash not found",
        "torrent deleted",
        "torrent not found",
        "banned torrent",
        "nuked",
    ];
    if UNREGISTERED_PATTERNS.iter().any(|pat| lower.contains(pat)) {
        return TrackerErrorClass::Unregistered;
    }
    const AUTH_PATTERNS: &[&str] = &[
        "passkey",
        "invalid auth",
        "unauthorized",
        "invalid key",
        "account disabled",
        "bad token",
        "http 401",
        "http 403",
    ];
    if AUTH_PATTERNS.iter().any(|pat| lower.contains(pat)) {
        return TrackerErrorClass::AuthOrPasskey;
    }
    const RATE_LIMIT_PATTERNS: &[&str] = &[
        "rate limit",
        "too many",
        "min interval",
        "slow down",
        "http 429",
    ];
    if RATE_LIMIT_PATTERNS.iter().any(|pat| lower.contains(pat)) {
        return TrackerErrorClass::RateLimited;
    }
    if lower.contains("timed out") || lower.contains("timeout") {
        return TrackerErrorClass::Timeout;
    }
    const NETWORK_PATTERNS: &[&str] = &[
        "tls",
        "certificate",
        "dns",
        "connection refused",
        "connection reset",
        "network",
        "unreachable",
        "eof",
        "broken pipe",
        "i2p",
        "socks",
        "proxy",
    ];
    if NETWORK_PATTERNS.iter().any(|pat| lower.contains(pat)) {
        return TrackerErrorClass::TlsOrNetwork;
    }
    TrackerErrorClass::Other
}

/// Aggregated per-tracker status snapshot across all hash-slot / endpoint combinations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackerStatusSnapshot {
    pub url: String,
    pub domain: String,
    pub tier: usize,
    pub status: TrackerEndpointStatus,
    pub error_class: TrackerErrorClass,
    pub fails: u32,
    pub message: String,
    pub is_session_public_tracker: bool,
}

/// Snapshot state for one `(tracker, hash_slot, endpoint)` announce slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackerSlotState {
    pub slot_gen: u64,
    pub updating: bool,
    pub started_succeeded: bool,
    pub completed_pending: bool,
    pub completed_sent: bool,
    pub permanently_disabled: bool,
    pub fails: u32,
    pub last_error: Option<TrackerError>,
    pub warning_message: Option<String>,
    pub tracker_id: Option<String>,
    pub interval_secs: u32,
    pub min_interval_secs: Option<u32>,
    pub next_announce_ms: u64,
    pub last_success_ms: Option<u64>,
}

impl TrackerSlotState {
    fn new(now_ms: u64, slot_gen: u64) -> Self {
        Self {
            slot_gen,
            updating: false,
            started_succeeded: false,
            completed_pending: false,
            completed_sent: false,
            permanently_disabled: false,
            fails: 0,
            last_error: None,
            warning_message: None,
            tracker_id: None,
            interval_secs: 1800,
            min_interval_secs: None,
            next_announce_ms: now_ms,
            last_success_ms: None,
        }
    }
}

/// Concrete announce work item produced by [`TrackerSwarmState::collect_due_announces`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduledAnnounceJob {
    pub key: TrackerSlotKey,
    pub slot_gen: u64,
    pub url: String,
    pub is_session_public_tracker: bool,
    pub endpoint: ListenEndpoint,
    pub req: AnnounceRequest,
    pub tracker_id: Option<String>,
    pub session_key: u32,
}

/// Initial configuration for creating a [`TrackerSwarmState`].
#[derive(Clone, Debug)]
pub struct TrackerSwarmConfig {
    pub info_hashes: InfoHashSet,
    pub peer_id: PeerId,
    pub is_private: bool,
    pub left: u64,
    pub raw_tiers: Vec<Vec<String>>,
    pub listen_endpoints: Vec<ListenEndpoint>,
}

/// Per-torrent BEP 12 / BEP 27 tracker announce state machine.
#[derive(Clone, Debug)]
pub struct TrackerSwarmState {
    info_hashes: InfoHashSet,
    peer_id: PeerId,
    is_private: bool,
    is_i2p_torrent: bool,
    started_as_seed: bool,
    completion_recorded: bool,
    paused: bool,
    tiers: Vec<Vec<TrackerEntry>>,
    listen_endpoints: Vec<ListenEndpoint>,
    slots: BTreeMap<TrackerSlotKey, TrackerSlotState>,
    next_slot_gen: u64,
    completed_trackers: HashSet<(String, HashSlot)>,
    session_uploaded_delta: u64,
    session_downloaded_delta: u64,
    left: u64,
    announce_to_all_tiers: bool,
    announce_to_all_trackers: bool,
    fail_limit: u32,
    numwant: u16,
    compact: bool,
    key_secret: [u8; 32],
    compartment_tag: String,
}

/// Computes RFC 2104 HMAC-SHA256 over `msg` using `key`.
#[must_use]
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut key_block = [0_u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let hashed: [u8; 32] = Sha256::digest(key).into();
        for (dst, &src) in key_block.iter_mut().zip(hashed.iter()) {
            *dst = src;
        }
    } else {
        for (dst, &src) in key_block.iter_mut().zip(key.iter()) {
            *dst = src;
        }
    }

    let mut ipad = [0x36_u8; BLOCK_LEN];
    let mut opad = [0x5C_u8; BLOCK_LEN];
    for ((ip, op), &k) in ipad.iter_mut().zip(opad.iter_mut()).zip(key_block.iter()) {
        *ip ^= k;
        *op ^= k;
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash: [u8; 32] = inner.finalize().into();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Canonicalizes a tracker URL to its origin (`scheme://lowercase_host:port`) so IPv4/IPv6
/// announces to the same tracker origin share one scoped `key` while distinct origins stay
/// cryptographically uncorrelated.
#[must_use]
pub fn canonical_tracker_origin(url: &str) -> String {
    if let Ok(parsed) = parse_tracker_url_basic(url) {
        let (scheme, host, port) = parsed.origin();
        let scheme_str = match scheme {
            crate::url::TrackerScheme::Http => "http",
            crate::url::TrackerScheme::Https => "https",
            crate::url::TrackerScheme::Udp => "udp",
        };
        if host.contains(':') {
            format!("{scheme_str}://[{host}]:{port}")
        } else {
            format!("{scheme_str}://{host}:{port}")
        }
    } else {
        url.trim().to_ascii_lowercase()
    }
}

/// Derives a scoped 32-bit tracker `key` (rendered as 8 uppercase hex chars) via HMAC-SHA256
/// from a per-session CSPRNG `secret`, keyed by `(compartment_tag, tracker_origin, info_hashes)`.
#[must_use]
pub fn derive_tracker_key(
    secret: &[u8; 32],
    compartment_tag: &str,
    tracker_url: &str,
    info_hashes: InfoHashSet,
) -> u32 {
    let origin = canonical_tracker_origin(tracker_url);
    let mut msg = Vec::with_capacity(
        24_usize
            .saturating_add(compartment_tag.len())
            .saturating_add(origin.len())
            .saturating_add(64),
    );
    msg.extend_from_slice(b"diskrete-tracker-key-v1\0");
    msg.extend_from_slice(compartment_tag.as_bytes());
    msg.push(0);
    msg.extend_from_slice(origin.as_bytes());
    msg.push(0);
    match info_hashes {
        InfoHashSet::V1(v1) => {
            msg.extend_from_slice(b"v1");
            msg.extend_from_slice(&v1.0);
        }
        InfoHashSet::V2(v2) => {
            msg.extend_from_slice(b"v2");
            msg.extend_from_slice(&v2.0);
        }
        InfoHashSet::Hybrid { v1, v2 } => {
            msg.extend_from_slice(b"hy");
            msg.extend_from_slice(&v1.0);
            msg.extend_from_slice(&v2.0);
        }
    }
    let [b0, b1, b2, b3, ..] = hmac_sha256(secret, &msg);
    u32::from_be_bytes([b0, b1, b2, b3])
}

fn try_random_key_secret() -> Result<[u8; 32], TrackerError> {
    let mut secret = [0_u8; 32];
    getrandom::fill(&mut secret).map_err(|_| {
        TrackerError::Transport(NetError::PolicyRejected(
            "OS CSPRNG unavailable for tracker key secret".to_owned(),
        ))
    })?;
    Ok(secret)
}

impl TrackerSwarmState {
    /// Creates a new announce state machine using a caller-supplied CSPRNG `key_secret`
    /// and compartment scope tag.
    #[must_use]
    pub fn new_with_scope(
        cfg: TrackerSwarmConfig,
        rng: &mut dyn DeterministicRng,
        now_ms: u64,
        key_secret: [u8; 32],
        compartment_tag: impl Into<String>,
    ) -> Self {
        let mut state = Self {
            info_hashes: cfg.info_hashes,
            peer_id: cfg.peer_id,
            is_private: cfg.is_private,
            is_i2p_torrent: false,
            started_as_seed: cfg.left == 0,
            completion_recorded: cfg.left == 0,
            paused: false,
            tiers: Vec::new(),
            listen_endpoints: cfg.listen_endpoints,
            slots: BTreeMap::new(),
            next_slot_gen: 1,
            completed_trackers: HashSet::new(),
            session_uploaded_delta: 0,
            session_downloaded_delta: 0,
            left: cfg.left,
            announce_to_all_tiers: !cfg.is_private,
            announce_to_all_trackers: false,
            fail_limit: 0,
            numwant: 50,
            compact: true,
            key_secret,
            compartment_tag: compartment_tag.into(),
        };
        state.replace_trackers(cfg.raw_tiers, rng, now_ms);
        state
    }

    /// Fallible constructor drawing the tracker `key` HMAC secret directly from OS `getrandom`
    /// (fails closed if OS CSPRNG is unavailable).
    pub fn try_new(
        cfg: TrackerSwarmConfig,
        rng: &mut dyn DeterministicRng,
        now_ms: u64,
    ) -> Result<Self, TrackerError> {
        let key_secret = try_random_key_secret()?;
        Ok(Self::new_with_scope(
            cfg, rng, now_ms, key_secret, "clearnet",
        ))
    }

    /// Creates a new announce state machine for a torrent, drawing its HMAC `key` secret
    /// from OS CSPRNG (`try_new`).
    #[must_use]
    pub fn new(cfg: TrackerSwarmConfig, rng: &mut dyn DeterministicRng, now_ms: u64) -> Self {
        Self::try_new(cfg, rng, now_ms)
            .unwrap_or_else(|e| panic!("tracker key CSPRNG init failed closed: {e}"))
    }

    /// Updates the HMAC `key` secret and compartment scope tag for this torrent.
    pub fn set_key_scope(&mut self, key_secret: [u8; 32], compartment_tag: impl Into<String>) {
        self.key_secret = key_secret;
        self.compartment_tag = compartment_tag.into();
    }

    /// Rotates public peer/tracker identity, clears stale `tracker_id`s and session deltas,
    /// and schedules the next announce for `first_announce_at_ms`. No-op for `private=1` torrents.
    pub fn rotate_public_identity(
        &mut self,
        new_peer_id: PeerId,
        new_key_secret: [u8; 32],
        new_compartment_tag: impl Into<String>,
        first_announce_at_ms: u64,
    ) {
        if self.is_private {
            return;
        }
        self.peer_id = new_peer_id;
        self.key_secret = new_key_secret;
        self.compartment_tag = new_compartment_tag.into();
        self.session_uploaded_delta = 0;
        self.session_downloaded_delta = 0;
        for slot in self.slots.values_mut() {
            slot.tracker_id = None;
            slot.started_succeeded = false;
            slot.updating = false;
            slot.fails = 0;
            slot.last_error = None;
            if !slot.permanently_disabled {
                slot.next_announce_ms = first_announce_at_ms;
            }
        }
    }

    /// Pauses tracker announces and cancels in-flight jobs without emitting `event=stopped`.
    pub fn pause_without_stopped(&mut self, client: &CompartmentTrackerClient) {
        self.paused = true;
        for slot in self.hash_slots() {
            if let Some(ih) = hash_for_slot(self.info_hashes, slot) {
                client.pause_torrent(ih);
            }
        }
        for slot in self.slots.values_mut() {
            slot.updating = false;
            slot.started_succeeded = false;
        }
    }

    /// Sets local tracker pause state without contacting a tracker client.
    pub fn set_paused_without_client(&mut self, paused: bool) {
        self.paused = paused;
        if paused {
            for slot in self.slots.values_mut() {
                slot.updating = false;
                slot.started_succeeded = false;
            }
        }
    }

    /// Returns the scoped HMAC-SHA256 `&key=` for `tracker_url`.
    ///
    /// Shared across IPv4/IPv6 announces to the same tracker origin and uncorrelated across
    /// distinct tracker origins, compartments, or torrents.
    #[must_use]
    pub fn tracker_key_for_url(&self, tracker_url: &str) -> u32 {
        derive_tracker_key(
            &self.key_secret,
            &self.compartment_tag,
            tracker_url,
            self.info_hashes,
        )
    }

    /// Marks this torrent as an I2P torrent (suppressing clearnet trackers unless `allow_i2p_mixed`).
    pub fn set_i2p_torrent(&mut self, is_i2p: bool) {
        self.is_i2p_torrent = is_i2p;
    }

    /// Configures BEP 12 `announce_to_all_tiers` and `announce_to_all_trackers` flags.
    pub fn set_announce_policy(
        &mut self,
        announce_to_all_tiers: bool,
        announce_to_all_trackers: bool,
    ) {
        self.announce_to_all_tiers = announce_to_all_tiers;
        self.announce_to_all_trackers = announce_to_all_trackers;
    }

    /// Configures consecutive failure limit (`0` = unlimited) before disabling a slot.
    pub fn set_fail_limit(&mut self, fail_limit: u32) {
        self.fail_limit = fail_limit;
    }

    /// Configures compact mode and `numwant`.
    pub fn set_compact_and_numwant(&mut self, compact: bool, numwant: u16) {
        self.compact = compact;
        self.numwant = numwant;
    }

    /// Returns `true` if the torrent carries BEP 27 `private=1`.
    #[must_use]
    pub const fn is_private(&self) -> bool {
        self.is_private
    }

    /// Returns `true` if `pause()` is active.
    #[must_use]
    pub const fn is_paused(&self) -> bool {
        self.paused
    }

    /// Returns the scoped HMAC `&key=` for the primary configured tracker origin.
    #[must_use]
    pub fn session_key(&self) -> u32 {
        let first_url = self
            .tiers
            .iter()
            .flat_map(|tier| tier.iter())
            .next()
            .map_or("", |e| e.url.as_str());
        self.tracker_key_for_url(first_url)
    }

    /// Returns a snapshot of an individual slot state.
    #[must_use]
    pub fn slot(&self, key: &TrackerSlotKey) -> Option<&TrackerSlotState> {
        self.slots.get(key)
    }

    /// Returns all currently tracked slot keys & states.
    #[must_use]
    pub fn all_slots(&self) -> &BTreeMap<TrackerSlotKey, TrackerSlotState> {
        &self.slots
    }

    /// Aggregates per-tracker announce state across hash slots and listening endpoints.
    #[must_use]
    pub fn tracker_snapshots(&self) -> Vec<TrackerStatusSnapshot> {
        let mut out = Vec::new();
        for (tier_idx, tier) in self.tiers.iter().enumerate() {
            for (tracker_idx, entry) in tier.iter().enumerate() {
                let mut any_slots = false;
                let mut any_updating = false;
                let mut any_working = false;
                let mut all_disabled = true;
                let mut any_failed = false;
                let mut max_fails = 0_u32;
                let mut message = String::new();
                let mut error_message = String::new();

                for (key, st) in &self.slots {
                    if key.tier_idx != tier_idx || key.tracker_idx != tracker_idx {
                        continue;
                    }
                    any_slots = true;
                    if !st.permanently_disabled {
                        all_disabled = false;
                    }
                    if st.updating {
                        any_updating = true;
                    }
                    if st.last_success_ms.is_some() && st.fails == 0 && !st.permanently_disabled {
                        any_working = true;
                    }
                    if st.fails > 0 || st.last_error.is_some() {
                        any_failed = true;
                    }
                    max_fails = max_fails.max(st.fails);
                    if error_message.is_empty()
                        && let Some(ref err) = st.last_error
                    {
                        error_message = err.to_string();
                    }
                    if message.is_empty() {
                        if let Some(ref warn) = st.warning_message {
                            message.clone_from(warn);
                        } else if let Some(ref err) = st.last_error {
                            message = err.to_string();
                        }
                    }
                }

                let status = if !any_slots {
                    TrackerEndpointStatus::NotContacted
                } else if all_disabled {
                    TrackerEndpointStatus::Disabled
                } else if any_updating {
                    TrackerEndpointStatus::Updating
                } else if any_working {
                    TrackerEndpointStatus::Working
                } else if any_failed {
                    TrackerEndpointStatus::NotWorking
                } else {
                    TrackerEndpointStatus::NotContacted
                };

                let error_class = if matches!(
                    status,
                    TrackerEndpointStatus::NotWorking
                        | TrackerEndpointStatus::Disabled
                        | TrackerEndpointStatus::Updating
                ) && !any_working
                {
                    if !error_message.is_empty() {
                        classify_tracker_error_message(&error_message)
                    } else if any_failed {
                        TrackerErrorClass::Other
                    } else {
                        TrackerErrorClass::None
                    }
                } else {
                    TrackerErrorClass::None
                };

                out.push(TrackerStatusSnapshot {
                    domain: tracker_domain_from_url(&entry.url).unwrap_or_default(),
                    url: entry.url.clone(),
                    tier: tier_idx,
                    status,
                    error_class,
                    fails: max_fails,
                    message,
                    is_session_public_tracker: entry.is_session_public_tracker,
                });
            }
        }
        out
    }

    /// Updates session-delta traffic counters and `left` bytes (never on-disk cumulative bytes!).
    pub fn record_session_traffic(
        &mut self,
        uploaded_delta: u64,
        downloaded_delta: u64,
        left: u64,
    ) {
        self.session_uploaded_delta = self.session_uploaded_delta.saturating_add(uploaded_delta);
        self.session_downloaded_delta = self
            .session_downloaded_delta
            .saturating_add(downloaded_delta);
        self.left = left;
    }

    /// Transitions torrent to finished (`left = 0`), arming single-fire `event=completed`
    /// ONLY if the torrent did NOT initially start as a seed.
    pub fn on_download_completed(&mut self, now_ms: u64) {
        self.left = 0;
        if self.started_as_seed || self.completion_recorded {
            return;
        }
        self.completion_recorded = true;
        for slot in self.slots.values_mut() {
            if !slot.permanently_disabled && !slot.completed_sent {
                slot.completed_pending = true;
                slot.next_announce_ms = now_ms;
            }
        }
    }

    /// Returns configured tracker URL tiers (excluding session-injected public trackers).
    #[must_use]
    pub fn raw_tiers(&self) -> Vec<Vec<String>> {
        self.tiers
            .iter()
            .filter_map(|tier| {
                let urls: Vec<String> = tier
                    .iter()
                    .filter(|entry| !entry.is_session_public_tracker)
                    .map(|entry| entry.url.clone())
                    .collect();
                (!urls.is_empty()).then_some(urls)
            })
            .collect()
    }

    /// Returns the primary tracker domain (preferring non-session-public trackers).
    #[must_use]
    pub fn primary_tracker_domain(&self) -> Option<String> {
        self.tiers
            .iter()
            .flat_map(|tier| tier.iter())
            .filter(|entry| !entry.is_session_public_tracker)
            .find_map(|entry| tracker_domain_from_url(&entry.url))
            .or_else(|| {
                self.tiers
                    .iter()
                    .flat_map(|tier| tier.iter())
                    .find_map(|entry| tracker_domain_from_url(&entry.url))
            })
    }

    /// Returns `true` when at least one non-public tracker reports `Unregistered` and no
    /// non-public tracker on this swarm is currently `Working`.
    #[must_use]
    pub fn has_unregistered_tracker(&self) -> bool {
        let snaps = self.tracker_snapshots();
        let mut saw_unregistered = false;
        for snap in &snaps {
            if snap.is_session_public_tracker {
                continue;
            }
            if snap.status == TrackerEndpointStatus::Working {
                return false;
            }
            if snap.error_class == TrackerErrorClass::Unregistered {
                saw_unregistered = true;
            }
        }
        saw_unregistered
    }

    fn set_tiers_inner(
        &mut self,
        raw_tiers: Vec<Vec<String>>,
        mut rng: Option<&mut dyn DeterministicRng>,
        now_ms: u64,
    ) {
        let mut seen = HashSet::new();
        let mut tiers = Vec::new();
        for mut tier in raw_tiers {
            if let Some(ref mut r) = rng {
                shuffle_vec(&mut tier, *r);
            }
            let mut entries = Vec::new();
            for url in tier {
                let trimmed = url.trim().to_owned();
                if trimmed.is_empty() || !seen.insert(trimmed.clone()) {
                    continue;
                }
                entries.push(TrackerEntry {
                    url: trimmed,
                    is_session_public_tracker: false,
                });
            }
            if !entries.is_empty() {
                tiers.push(entries);
            }
        }
        let mut preserved: BTreeMap<(String, HashSlot, u64), (TrackerSlotKey, TrackerSlotState)> =
            BTreeMap::new();
        for (&old_key, old_slot) in &self.slots {
            if let Some(entry) = self
                .tiers
                .get(old_key.tier_idx)
                .and_then(|t| t.get(old_key.tracker_idx))
            {
                preserved.insert(
                    (entry.url.clone(), old_key.hash_slot, old_key.endpoint_id),
                    (old_key, old_slot.clone()),
                );
            }
        }
        self.tiers = tiers;
        self.rebuild_slots(now_ms, &mut preserved);
    }

    /// Replaces tracker tiers dynamically while preserving tier/entry order.
    pub fn replace_tiers(&mut self, raw_tiers: Vec<Vec<String>>, now_ms: u64) {
        self.set_tiers_inner(raw_tiers, None, now_ms);
    }

    /// Replaces tracker tiers dynamically (shuffling each tier via `rng` per BEP 12).
    pub fn replace_trackers(
        &mut self,
        raw_tiers: Vec<Vec<String>>,
        rng: &mut dyn DeterministicRng,
        now_ms: u64,
    ) {
        self.set_tiers_inner(raw_tiers, Some(rng), now_ms);
    }

    /// Attempts to merge session-global public trackers; strictly rejected under `private=1`.
    pub fn add_global_public_trackers(
        &mut self,
        urls: Vec<String>,
        now_ms: u64,
    ) -> Result<(), TrackerError> {
        if self.is_private {
            return Err(TrackerError::PrivatePolicyViolation);
        }
        let mut existing: HashSet<String> = self
            .tiers
            .iter()
            .flat_map(|t| t.iter().map(|e| e.url.clone()))
            .collect();
        let mut new_tier = Vec::new();
        for url in urls {
            let trimmed = url.trim().to_owned();
            if !trimmed.is_empty() && existing.insert(trimmed.clone()) {
                new_tier.push(TrackerEntry {
                    url: trimmed,
                    is_session_public_tracker: true,
                });
            }
        }
        if !new_tier.is_empty() {
            let tier_idx = self.tiers.len();
            let slots_to_add = new_tier.len();
            self.tiers.push(new_tier);
            for tracker_idx in 0..slots_to_add {
                self.insert_slots_for_tracker(tier_idx, tracker_idx, now_ms);
            }
        }
        Ok(())
    }

    /// BEP 27 guard: fails with [`TrackerError::PrivatePolicyViolation`] for `private=1`.
    pub const fn assert_dht_allowed(&self) -> Result<(), TrackerError> {
        if self.is_private {
            Err(TrackerError::PrivatePolicyViolation)
        } else {
            Ok(())
        }
    }

    /// BEP 27 guard: fails with [`TrackerError::PrivatePolicyViolation`] for `private=1`.
    pub const fn assert_pex_allowed(&self) -> Result<(), TrackerError> {
        if self.is_private {
            Err(TrackerError::PrivatePolicyViolation)
        } else {
            Ok(())
        }
    }

    /// BEP 27 guard: fails with [`TrackerError::PrivatePolicyViolation`] for `private=1`.
    pub const fn assert_lsd_allowed(&self) -> Result<(), TrackerError> {
        if self.is_private {
            Err(TrackerError::PrivatePolicyViolation)
        } else {
            Ok(())
        }
    }

    /// Updates active listen endpoints (interface swaps and stale endpoint pruning).
    pub fn update_listen_endpoints(&mut self, endpoints: Vec<ListenEndpoint>, now_ms: u64) {
        let valid_ids: HashSet<u64> = endpoints.iter().map(|e| e.id).collect();
        self.slots.retain(|k, _| valid_ids.contains(&k.endpoint_id));
        let existing_ids: HashSet<u64> = self.listen_endpoints.iter().map(|e| e.id).collect();
        self.listen_endpoints = endpoints;

        let hash_slots = self.hash_slots();
        let tiers_len = self.tiers.len();
        for tier_idx in 0..tiers_len {
            let entries_len = self.tiers.get(tier_idx).map_or(0, Vec::len);
            for tracker_idx in 0..entries_len {
                let Some(entry_url) = self
                    .tiers
                    .get(tier_idx)
                    .and_then(|t| t.get(tracker_idx))
                    .map(|e| e.url.clone())
                else {
                    continue;
                };
                for &hash_slot in &hash_slots {
                    let already_completed = self
                        .completed_trackers
                        .contains(&(entry_url.clone(), hash_slot));
                    let ep_ids: Vec<u64> = self
                        .listen_endpoints
                        .iter()
                        .filter(|ep| !existing_ids.contains(&ep.id))
                        .map(|ep| ep.id)
                        .collect();
                    for ep_id in ep_ids {
                        let key = TrackerSlotKey {
                            tier_idx,
                            tracker_idx,
                            hash_slot,
                            endpoint_id: ep_id,
                        };
                        if !self.slots.contains_key(&key) {
                            let slot_gen = self.alloc_slot_gen();
                            let mut s = TrackerSlotState::new(now_ms, slot_gen);
                            if self.completion_recorded
                                && !self.started_as_seed
                                && !already_completed
                            {
                                s.completed_pending = true;
                            }
                            self.slots.insert(key, s);
                        }
                    }
                }
            }
        }
    }

    /// Pauses torrent announces, clears `updating` on all in-flight slots, cancels non-stopped
    /// in-flight announces ONLY for this torrent (preserving sibling torrents and allowing
    /// `TrackerEvent::Stopped` to deliver), and returns `event=stopped` jobs for started slots.
    pub fn pause(&mut self, client: &CompartmentTrackerClient) -> Vec<ScheduledAnnounceJob> {
        self.paused = true;
        for slot in self.hash_slots() {
            if let Some(ih) = hash_for_slot(self.info_hashes, slot) {
                client.pause_torrent(ih);
            }
        }
        let mut stop_jobs = Vec::new();

        let info_hashes = self.info_hashes;
        for (&key, slot) in &mut self.slots {
            slot.updating = false;
            if !slot.started_succeeded || slot.permanently_disabled {
                continue;
            }
            if let Some(entry) = self
                .tiers
                .get(key.tier_idx)
                .and_then(|t| t.get(key.tracker_idx))
                && let Some(ep) = self
                    .listen_endpoints
                    .iter()
                    .find(|e| e.id == key.endpoint_id)
                && let Some(ih) = hash_for_slot(info_hashes, key.hash_slot)
            {
                stop_jobs.push(ScheduledAnnounceJob {
                    key,
                    slot_gen: slot.slot_gen,
                    url: entry.url.clone(),
                    is_session_public_tracker: entry.is_session_public_tracker,
                    endpoint: *ep,
                    req: AnnounceRequest {
                        info_hash: ih,
                        peer_id: self.peer_id,
                        port: ep.addr.map_or(1, |a| a.port()),
                        uploaded: self.session_uploaded_delta,
                        downloaded: self.session_downloaded_delta,
                        left: self.left,
                        event: TrackerEvent::Stopped,
                        compact: self.compact,
                        numwant: 0,
                        is_private: self.is_private,
                    },
                    tracker_id: slot.tracker_id.clone(),
                    session_key: derive_tracker_key(
                        &self.key_secret,
                        &self.compartment_tag,
                        &entry.url,
                        info_hashes,
                    ),
                });
            }
            slot.started_succeeded = false;
        }
        stop_jobs
    }

    /// Resumes torrent announces after `pause()`, resetting stale `updating` flags and
    /// scheduling immediate announces.
    pub fn resume(&mut self, client: &CompartmentTrackerClient, now_ms: u64) {
        self.paused = false;
        for slot in self.hash_slots() {
            if let Some(ih) = hash_for_slot(self.info_hashes, slot) {
                client.resume_torrent(ih);
            }
        }
        for slot in self.slots.values_mut() {
            slot.updating = false;
            if !slot.permanently_disabled {
                slot.next_announce_ms = now_ms;
            }
        }
    }

    /// Computes the next virtual timestamp (ms) when at least one eligible slot should wake.
    ///
    /// Shares the **exact same** eligibility/skip predicate as [`Self::collect_due_announces`]
    /// so skipped, stale, or disabled trackers NEVER cause timer spins.
    #[must_use]
    pub fn next_announce_at_ms(
        &self,
        policy: &CompartmentPolicy,
        backend: &dyn TrackerBackend,
        client_opt: Option<&CompartmentTrackerClient>,
    ) -> Option<u64> {
        if self.paused || self.listen_endpoints.is_empty() {
            return None;
        }
        let mut earliest: Option<u64> = None;
        let active_set = self.compute_active_slot_set(policy, backend, client_opt);
        for key in active_set {
            if let Some(slot) = self.slots.get(&key)
                && !slot.updating
            {
                earliest = Some(match earliest {
                    Some(cur) => cur.min(slot.next_announce_ms),
                    None => slot.next_announce_ms,
                });
            }
        }
        earliest
    }

    /// Collects all eligible due announce jobs at `now_ms`, marking them `updating = true`.
    ///
    /// Uses the exact same active-slot predicate as [`Self::next_announce_at_ms`].
    pub fn collect_due_announces(
        &mut self,
        now_ms: u64,
        policy: &CompartmentPolicy,
        backend: &dyn TrackerBackend,
        client_opt: Option<&CompartmentTrackerClient>,
    ) -> Vec<ScheduledAnnounceJob> {
        if self.paused || self.listen_endpoints.is_empty() {
            return Vec::new();
        }
        let active_set = self.compute_active_slot_set(policy, backend, client_opt);
        let mut jobs = Vec::new();

        let info_hashes = self.info_hashes;
        for key in active_set {
            let Some(ih) = hash_for_slot(info_hashes, key.hash_slot) else {
                continue;
            };
            let Some(slot) = self.slots.get_mut(&key) else {
                continue;
            };
            if slot.updating || now_ms < slot.next_announce_ms {
                continue;
            }
            let Some(entry) = self
                .tiers
                .get(key.tier_idx)
                .and_then(|t| t.get(key.tracker_idx))
            else {
                continue;
            };
            let Some(ep) = self
                .listen_endpoints
                .iter()
                .find(|e| e.id == key.endpoint_id)
                .copied()
            else {
                continue;
            };

            let event = if !slot.started_succeeded {
                TrackerEvent::Started
            } else if slot.completed_pending && !slot.completed_sent {
                TrackerEvent::Completed
            } else {
                TrackerEvent::None
            };

            slot.updating = true;
            jobs.push(ScheduledAnnounceJob {
                key,
                slot_gen: slot.slot_gen,
                url: entry.url.clone(),
                is_session_public_tracker: entry.is_session_public_tracker,
                endpoint: ep,
                req: AnnounceRequest {
                    info_hash: ih,
                    peer_id: self.peer_id,
                    port: ep.addr.map_or(1, |a| a.port()),
                    uploaded: self.session_uploaded_delta,
                    downloaded: self.session_downloaded_delta,
                    left: self.left,
                    event,
                    compact: self.compact,
                    numwant: self.numwant,
                    is_private: self.is_private,
                },
                tracker_id: slot.tracker_id.clone(),
                session_key: derive_tracker_key(
                    &self.key_secret,
                    &self.compartment_tag,
                    &entry.url,
                    info_hashes,
                ),
            });
        }

        jobs
    }

    /// Executes a single [`ScheduledAnnounceJob`] against `client` using fresh per-tracker
    /// runtime context (zero cross-iteration flag bleed) and updates slot state.
    pub async fn execute_job(
        &mut self,
        client: &CompartmentTrackerClient,
        job: &ScheduledAnnounceJob,
        now_ms: u64,
    ) -> Result<AnnounceResponse, TrackerError> {
        let iface_has_v6 = self.listen_endpoints.iter().any(|e| e.is_v6);
        let (ipv4_override, ipv6_override) = match job.endpoint.addr {
            Some(SocketAddr::V4(v4)) => (Some(*v4.ip()), None),
            Some(SocketAddr::V6(v6)) => (None, Some(*v6.ip())),
            None => (None, None),
        };
        let ctx = AnnounceRuntimeContext {
            real_listen_port: job.endpoint.addr.map_or(1, |a| a.port()),
            iface_has_v6,
            ipv4_override,
            ipv6_override,
            tracker_id: job.tracker_id.as_deref(),
            key: Some(job.session_key),
            is_i2p_torrent: self.is_i2p_torrent,
            is_session_public_tracker: job.is_session_public_tracker,
        };
        let res = client
            .announce_with_context(&job.url, job.req.clone(), ctx)
            .await;
        match &res {
            Ok(resp) => self.on_announce_success(job, resp, now_ms),
            Err(err) => self.on_announce_failure(job, err.clone(), now_ms),
        }
        res
    }

    /// Records a successful announce reply, clearing prior errors/fail counts.
    pub fn on_announce_success(
        &mut self,
        job: &ScheduledAnnounceJob,
        resp: &AnnounceResponse,
        now_ms: u64,
    ) {
        let url_matches = self
            .tiers
            .get(job.key.tier_idx)
            .and_then(|t| t.get(job.key.tracker_idx))
            .is_some_and(|e| e.url == job.url);
        if !url_matches {
            return;
        }
        let mut completed_now = false;
        if let Some(slot) = self.slots.get_mut(&job.key) {
            if slot.slot_gen != job.slot_gen {
                return;
            }
            slot.updating = false;
            slot.fails = 0;
            slot.last_error = None;
            slot.warning_message = resp.warning_message.clone();
            if let Some(ref tid) = resp.tracker_id {
                slot.tracker_id = Some(tid.clone());
            }
            if !self.paused && job.req.event == TrackerEvent::Started {
                slot.started_succeeded = true;
            }
            if job.req.event == TrackerEvent::Completed {
                slot.completed_sent = true;
                slot.completed_pending = false;
                completed_now = true;
            }
            slot.interval_secs = resp.interval_secs.max(30);
            slot.min_interval_secs = resp.min_interval_secs;
            slot.last_success_ms = Some(now_ms);
            if !self.paused && slot.completed_pending && !slot.completed_sent {
                slot.next_announce_ms = now_ms;
            } else {
                slot.next_announce_ms =
                    now_ms.saturating_add(u64::from(slot.interval_secs).saturating_mul(1_000));
            }
        }
        if completed_now {
            self.completed_trackers
                .insert((job.url.clone(), job.key.hash_slot));
        }
    }

    /// Records an announce error, applying exponential backoff or permanent disablement.
    pub fn on_announce_failure(
        &mut self,
        job: &ScheduledAnnounceJob,
        err: TrackerError,
        now_ms: u64,
    ) {
        let url_matches = self
            .tiers
            .get(job.key.tier_idx)
            .and_then(|t| t.get(job.key.tracker_idx))
            .is_some_and(|e| e.url == job.url);
        if !url_matches {
            return;
        }

        let is_permanent_policy = matches!(
            err,
            TrackerError::UnsupportedScheme(_)
                | TrackerError::SsrfBlocked(_)
                | TrackerError::IdnaBlocked(_)
                | TrackerError::PrivatePolicyViolation
        ) || matches!(
            &err,
            TrackerError::TrackerFailureReason(msg) if msg.starts_with("HTTP 410")
        );

        let mut wake_fallback = false;
        if let Some(slot) = self.slots.get_mut(&job.key) {
            if slot.slot_gen != job.slot_gen {
                return;
            }
            slot.updating = false;
            slot.fails = slot.fails.saturating_add(1);
            slot.last_error = Some(err);

            if is_permanent_policy || (self.fail_limit > 0 && slot.fails >= self.fail_limit) {
                slot.permanently_disabled = true;
                wake_fallback = true;
            } else {
                let shift = slot.fails.saturating_sub(1).min(10);
                let factor = 1_u64.checked_shl(shift).unwrap_or(1024);
                let backoff_ms = BASE_RETRY_BACKOFF_MS
                    .saturating_mul(factor)
                    .min(MAX_RETRY_BACKOFF_MS);
                slot.next_announce_ms = now_ms.saturating_add(backoff_ms);
                wake_fallback = true;
            }
        }

        if wake_fallback {
            // Allow next tracker in tier or fallback tier to evaluate immediately without spin.
            for (&other_key, other_slot) in &mut self.slots {
                if other_key.hash_slot == job.key.hash_slot
                    && other_key.endpoint_id == job.key.endpoint_id
                    && (other_key.tier_idx > job.key.tier_idx
                        || (other_key.tier_idx == job.key.tier_idx
                            && other_key.tracker_idx > job.key.tracker_idx))
                    && !other_slot.permanently_disabled
                    && other_slot.fails == 0
                    && other_slot.last_success_ms.is_none()
                    && !other_slot.updating
                {
                    other_slot.next_announce_ms = other_slot.next_announce_ms.min(now_ms);
                }
            }
        }
    }

    fn alloc_slot_gen(&mut self) -> u64 {
        let slot_gen = self.next_slot_gen;
        self.next_slot_gen = self.next_slot_gen.saturating_add(1);
        slot_gen
    }

    fn hash_slots(&self) -> Vec<HashSlot> {
        match self.info_hashes {
            InfoHashSet::V1(_) => vec![HashSlot::V1],
            InfoHashSet::V2(_) => vec![HashSlot::V2Truncated],
            InfoHashSet::Hybrid { .. } => vec![HashSlot::V1, HashSlot::V2Truncated],
        }
    }

    fn rebuild_slots(
        &mut self,
        now_ms: u64,
        preserved: &mut BTreeMap<(String, HashSlot, u64), (TrackerSlotKey, TrackerSlotState)>,
    ) {
        self.slots.clear();
        let hash_slots = self.hash_slots();
        let ep_ids: Vec<u64> = self.listen_endpoints.iter().map(|ep| ep.id).collect();
        let tiers_len = self.tiers.len();
        for tier_idx in 0..tiers_len {
            let len = self.tiers.get(tier_idx).map_or(0, Vec::len);
            for tracker_idx in 0..len {
                let Some(url) = self
                    .tiers
                    .get(tier_idx)
                    .and_then(|t| t.get(tracker_idx))
                    .map(|e| e.url.clone())
                else {
                    continue;
                };
                for &hash_slot in &hash_slots {
                    let already_completed =
                        self.completed_trackers.contains(&(url.clone(), hash_slot));
                    for &ep_id in &ep_ids {
                        let new_key = TrackerSlotKey {
                            tier_idx,
                            tracker_idx,
                            hash_slot,
                            endpoint_id: ep_id,
                        };
                        if let Some((old_key, mut prev_slot)) =
                            preserved.remove(&(url.clone(), hash_slot, ep_id))
                        {
                            if old_key != new_key {
                                prev_slot.updating = false;
                                prev_slot.slot_gen = self.alloc_slot_gen();
                            }
                            self.slots.insert(new_key, prev_slot);
                        } else {
                            let slot_gen = self.alloc_slot_gen();
                            let mut slot = TrackerSlotState::new(now_ms, slot_gen);
                            if self.completion_recorded
                                && !self.started_as_seed
                                && !already_completed
                            {
                                slot.completed_pending = true;
                            }
                            self.slots.insert(new_key, slot);
                        }
                    }
                }
            }
        }
    }

    fn insert_slots_for_tracker(&mut self, tier_idx: usize, tracker_idx: usize, now_ms: u64) {
        let Some(url) = self
            .tiers
            .get(tier_idx)
            .and_then(|t| t.get(tracker_idx))
            .map(|e| e.url.clone())
        else {
            return;
        };
        let hash_slots = self.hash_slots();
        let ep_ids: Vec<u64> = self.listen_endpoints.iter().map(|ep| ep.id).collect();
        for hash_slot in hash_slots {
            let already_completed = self.completed_trackers.contains(&(url.clone(), hash_slot));
            for &ep_id in &ep_ids {
                let key = TrackerSlotKey {
                    tier_idx,
                    tracker_idx,
                    hash_slot,
                    endpoint_id: ep_id,
                };
                let slot_gen = self.alloc_slot_gen();
                let mut slot = TrackerSlotState::new(now_ms, slot_gen);
                if self.completion_recorded && !self.started_as_seed && !already_completed {
                    slot.completed_pending = true;
                }
                self.slots.insert(key, slot);
            }
        }
    }

    fn is_slot_eligible(
        &self,
        entry: &TrackerEntry,
        ep: &ListenEndpoint,
        slot: &TrackerSlotState,
        policy: &CompartmentPolicy,
        backend: &dyn TrackerBackend,
        client_opt: Option<&CompartmentTrackerClient>,
    ) -> bool {
        if slot.permanently_disabled {
            return false;
        }
        let skipped_by_backend = if let Some(client) = client_opt {
            client.should_skip_for_torrent(
                &entry.url,
                self.is_private,
                self.is_i2p_torrent,
                entry.is_session_public_tracker,
                policy,
            )
        } else {
            backend.should_skip(&entry.url, self.is_private, policy)
        };
        if skipped_by_backend {
            return false;
        }
        if !ep.is_proxied
            && let Ok(parsed) = parse_tracker_url_basic(&entry.url)
            && let Ok(ip) = parsed.host.parse::<IpAddr>()
            && ip.is_ipv6() != ep.is_v6
        {
            return false;
        }
        true
    }

    /// INVARIANT: Evaluates BEP 12 tier & tracker selection identically for BOTH `next_announce_at_ms`
    /// and `collect_due_announces` so the timer and dispatcher never disagree.
    fn compute_active_slot_set(
        &self,
        policy: &CompartmentPolicy,
        backend: &dyn TrackerBackend,
        client_opt: Option<&CompartmentTrackerClient>,
    ) -> Vec<TrackerSlotKey> {
        let mut active = Vec::new();
        let hash_slots = self.hash_slots();

        for hash_slot in hash_slots {
            for ep in &self.listen_endpoints {
                let mut prior_tier_working = false;

                for (tier_idx, tier) in self.tiers.iter().enumerate() {
                    if prior_tier_working && !self.announce_to_all_tiers {
                        break;
                    }

                    let mut tier_selected: Vec<TrackerSlotKey> = Vec::new();
                    let mut tier_working: Option<TrackerSlotKey> = None;
                    let mut tier_untried: Option<TrackerSlotKey> = None;
                    let mut tier_backing_off: Vec<TrackerSlotKey> = Vec::new();

                    for (tracker_idx, entry) in tier.iter().enumerate() {
                        let key = TrackerSlotKey {
                            tier_idx,
                            tracker_idx,
                            hash_slot,
                            endpoint_id: ep.id,
                        };
                        let Some(slot) = self.slots.get(&key) else {
                            continue;
                        };
                        if !self.is_slot_eligible(entry, ep, slot, policy, backend, client_opt) {
                            continue;
                        }

                        if self.announce_to_all_trackers {
                            if slot.last_success_ms.is_some() && slot.fails == 0 {
                                tier_working = tier_working.or(Some(key));
                            } else if slot.fails == 0 {
                                tier_untried = tier_untried.or(Some(key));
                            }
                            tier_selected.push(key);
                        } else if slot.last_success_ms.is_some() && slot.fails == 0 {
                            tier_working = tier_working.or(Some(key));
                        } else if slot.fails == 0 {
                            tier_untried = tier_untried.or(Some(key));
                        } else {
                            tier_backing_off.push(key);
                        }
                    }

                    if !self.announce_to_all_trackers {
                        if let Some(work_key) = tier_working {
                            tier_selected.push(work_key);
                        } else if let Some(untried_key) = tier_untried {
                            tier_selected.push(untried_key);
                        } else {
                            tier_selected.extend(tier_backing_off);
                        }
                    }

                    let tier_has_working = tier_working.is_some();
                    let tier_has_healthy = tier_has_working || tier_untried.is_some();
                    if tier_has_healthy {
                        prior_tier_working = true;
                    }

                    active.extend(tier_selected);
                }
            }
        }

        active
    }
}

fn hash_for_slot(info_hashes: InfoHashSet, slot: HashSlot) -> Option<InfoHashV1> {
    match (info_hashes, slot) {
        (InfoHashSet::V1(v1) | InfoHashSet::Hybrid { v1, .. }, HashSlot::V1) => Some(v1),
        (InfoHashSet::V2(v2) | InfoHashSet::Hybrid { v2, .. }, HashSlot::V2Truncated) => {
            Some(v2.truncated_v1())
        }
        _ => None,
    }
}

fn shuffle_vec<T>(items: &mut [T], rng: &mut dyn DeterministicRng) {
    let mut i = items.len();
    while i > 1 {
        i = i.saturating_sub(1);
        let upper = u64::try_from(i.saturating_add(1)).unwrap_or(1);
        let j = usize::try_from(rng.gen_range_u64(upper)).unwrap_or(0);
        if i < items.len() && j < items.len() {
            items.swap(i, j);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_sim::SimRng;

    #[test]
    fn rotate_public_identity_resets_public_only_and_pause_without_stopped_emits_no_jobs() {
        let mut rng = SimRng::from_seed(11);
        let v1 = InfoHashV1([0x11; 20]);
        let old_id = PeerId([0x22; 20]);
        let new_id = PeerId([0x33; 20]);
        let ep = ListenEndpoint::local(1, SocketAddr::from(([10, 8, 0, 2], 51413)));

        let mut public_st = TrackerSwarmState::new_with_scope(
            TrackerSwarmConfig {
                info_hashes: InfoHashSet::V1(v1),
                peer_id: old_id,
                is_private: false,
                left: 1_000,
                raw_tiers: vec![vec!["https://tracker.example/announce".to_owned()]],
                listen_endpoints: vec![ep],
            },
            &mut rng,
            1_000,
            [0xAA; 32],
            "vpn:tun0",
        );
        public_st.session_uploaded_delta = 500;
        public_st.session_downloaded_delta = 250;
        let key_slot = TrackerSlotKey {
            tier_idx: 0,
            tracker_idx: 0,
            hash_slot: HashSlot::V1,
            endpoint_id: ep.id,
        };
        if let Some(slot) = public_st.slots.get_mut(&key_slot) {
            slot.tracker_id = Some("tid-1".to_owned());
            slot.started_succeeded = true;
        }
        let old_key = public_st.tracker_key_for_url("https://tracker.example/announce");

        public_st.rotate_public_identity(new_id, [0xBB; 32], "vpn:tun0", 5_500);
        assert_eq!(public_st.peer_id, new_id);
        assert_eq!(public_st.session_uploaded_delta, 0);
        assert_eq!(public_st.session_downloaded_delta, 0);
        assert_ne!(
            public_st.tracker_key_for_url("https://tracker.example/announce"),
            old_key
        );
        let slot = public_st
            .slots
            .get(&key_slot)
            .unwrap_or_else(|| panic!("slot"));
        assert_eq!(slot.tracker_id, None);
        assert!(!slot.started_succeeded);
        assert_eq!(slot.next_announce_ms, 5_500);

        public_st.set_paused_without_client(true);
        assert!(public_st.paused);

        // Private torrent must remain byte-for-byte untouched by rotate_public_identity.
        let mut priv_st = TrackerSwarmState::new_with_scope(
            TrackerSwarmConfig {
                info_hashes: InfoHashSet::V1(InfoHashV1([0x44; 20])),
                peer_id: old_id,
                is_private: true,
                left: 500,
                raw_tiers: vec![vec!["https://priv.example/announce".to_owned()]],
                listen_endpoints: vec![ep],
            },
            &mut rng,
            1_000,
            [0xCC; 32],
            "vpn:tun0",
        );
        priv_st.session_uploaded_delta = 999;
        priv_st.session_downloaded_delta = 111;
        let priv_old_key = priv_st.tracker_key_for_url("https://priv.example/announce");
        priv_st.rotate_public_identity(new_id, [0xDD; 32], "vpn:tun1", 9_999);
        assert_eq!(priv_st.peer_id, old_id);
        assert_eq!(priv_st.session_uploaded_delta, 999);
        assert_eq!(priv_st.session_downloaded_delta, 111);
        assert_eq!(
            priv_st.tracker_key_for_url("https://priv.example/announce"),
            priv_old_key
        );
    }

    #[test]
    fn error_classification_and_unregistered_multi_tracker_policy() {
        assert_eq!(
            classify_tracker_error_message("Unregistered torrent"),
            TrackerErrorClass::Unregistered
        );
        assert_eq!(
            classify_tracker_error_message("Invalid passkey supplied"),
            TrackerErrorClass::AuthOrPasskey
        );
        assert_eq!(
            classify_tracker_error_message("HTTP 429 Too Many Requests"),
            TrackerErrorClass::RateLimited
        );
        assert_eq!(
            classify_tracker_error_message("request timed out after 15s"),
            TrackerErrorClass::Timeout
        );
        assert_eq!(
            classify_tracker_error_message("TLS certificate mismatch"),
            TrackerErrorClass::TlsOrNetwork
        );
        assert_eq!(
            classify_tracker_error_message("tracker returned unknown failure"),
            TrackerErrorClass::Other
        );
        assert_eq!(
            tracker_domain_from_url("https://Tracker.Example.org:443/announce?passkey=abc"),
            Some("tracker.example.org".to_owned())
        );

        let mut rng = SimRng::from_seed(7);
        let ep = ListenEndpoint::local(
            1,
            "127.0.0.1:51413".parse().unwrap_or_else(|_| unreachable!()),
        );
        let mut st = TrackerSwarmState::new_with_scope(
            TrackerSwarmConfig {
                info_hashes: InfoHashSet::V1(InfoHashV1([0x55; 20])),
                peer_id: PeerId(*b"-DE0100-555555555555"),
                is_private: false,
                left: 0,
                raw_tiers: vec![
                    vec!["https://primary.example/announce".to_owned()],
                    vec!["https://backup.example/announce".to_owned()],
                ],
                listen_endpoints: vec![ep],
            },
            &mut rng,
            1_000,
            [0x11; 32],
            "clearnet",
        );

        assert_eq!(
            st.primary_tracker_domain().as_deref(),
            Some("primary.example")
        );

        let key_primary = TrackerSlotKey {
            tier_idx: 0,
            tracker_idx: 0,
            hash_slot: HashSlot::V1,
            endpoint_id: 1,
        };
        let key_backup = TrackerSlotKey {
            tier_idx: 1,
            tracker_idx: 0,
            hash_slot: HashSlot::V1,
            endpoint_id: 1,
        };

        if let Some(slot) = st.slots.get_mut(&key_primary) {
            slot.fails = 1;
            slot.last_error = Some(TrackerError::TrackerFailureReason(
                "Unregistered torrent".to_owned(),
            ));
        }
        assert!(st.has_unregistered_tracker());

        // If backup tracker is healthy, torrent must NOT be flagged unregistered.
        if let Some(slot) = st.slots.get_mut(&key_backup) {
            slot.last_success_ms = Some(1_100);
            slot.fails = 0;
        }
        assert!(!st.has_unregistered_tracker());

        // Order-preserving replacement updates tiers cleanly.
        st.replace_tiers(vec![vec!["https://new.example/announce".to_owned()]], 2_000);
        assert_eq!(
            st.raw_tiers(),
            vec![vec!["https://new.example/announce".to_owned()]]
        );
    }
}
