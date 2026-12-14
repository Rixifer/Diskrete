//! Sans-I/O multi-instance per-compartment Kademlia DHT engine.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bt_metainfo::InfoHashV1;
use bt_net::{AddressFamilyPolicy, CompartmentPolicy, ProxyKind, ProxyUdpMode};
use bt_sim::{DeterministicRng, SimRng};
use bt_wire::{is_bogon_or_local_ip, normalize_ip};
use sha1::{Digest as _, Sha1};

use crate::bep42::{generate_bep42_node_id, verify_bep42_node_id};
use crate::bep44::{Bep44Store, StoredBep44Item};
use crate::dos::{GlobalUploadLimiter, PerIpDosBlocker};
use crate::krpc::{
    CompactNode, KrpcBody, KrpcMessage, KrpcQuery, KrpcResponse, KrpcWant, decode_krpc_packet,
    encode_krpc_error, encode_krpc_query, encode_krpc_response,
};
use crate::routing::{InsertOutcome, KBUCKET_SIZE, RoutingTable, xor_distance};
use crate::{DhtAction, DhtEngine, DhtError, DhtNodeId};

/// Canonical 4-byte Diskrete DHT KRPC version (`"DK04"`).
pub const DEFAULT_CLIENT_VERSION: [u8; 4] = *b"DK04";
const ALPHA_CONCURRENCY: usize = 6;
const MAX_PENDING_QUERIES: usize = 1024;
const MAX_PRUNE_FINISH_DEPTH: u8 = 4;
const MAX_ACTIVE_LOOKUPS: usize = 128;
const MAX_LOOKUP_CANDIDATES: usize = 128;
const MAX_LOOKUP_QUERIES: usize = 64;
const MAX_SAMPLE_INFOHASHES: usize = 20;
const MAX_SAMPLE_COOLDOWNS: usize = 4_096;
const DEFAULT_PEER_TTL_MS: u64 = 1_800_000;
const BEP42_CONSENSUS_QUORUM: usize = 3;
const MAX_CONSENSUS_VOTES_PER_FAMILY: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ReporterPrefix {
    V4([u8; 2]),
    V6([u8; 4]),
}

impl ReporterPrefix {
    fn from_ip(ip: IpAddr) -> Self {
        match normalize_ip(ip) {
            IpAddr::V4(v4) => {
                let [a, b, ..] = v4.octets();
                Self::V4([a, b])
            }
            IpAddr::V6(v6) => {
                let [a, b, c, d, ..] = v6.octets();
                Self::V6([a, b, c, d])
            }
        }
    }
}

/// Independent dual-stack BEP 42 external-IP voter requiring quorum across distinct `/16`
/// (IPv4) or `/32` (IPv6) reporter prefixes, eliminating alternating v4/v6 node-ID thrashing.
#[derive(Clone, Debug, Default)]
struct DualStackConsensusVoter {
    v4_votes: BTreeMap<ReporterPrefix, Ipv4Addr>,
    v4_order: VecDeque<ReporterPrefix>,
    v6_votes: BTreeMap<ReporterPrefix, Ipv6Addr>,
    v6_order: VecDeque<ReporterPrefix>,
}

impl DualStackConsensusVoter {
    fn clear(&mut self) {
        self.v4_votes.clear();
        self.v4_order.clear();
        self.v6_votes.clear();
        self.v6_order.clear();
    }

    fn record_vote(&mut self, reporter: IpAddr, claimed: IpAddr) {
        let reporter = normalize_ip(reporter);
        let claimed = normalize_ip(claimed);
        if reporter.is_ipv4() != claimed.is_ipv4()
            || claimed.is_unspecified()
            || claimed.is_multicast()
            || bt_wire::is_bogon_or_local_ip(claimed)
        {
            return;
        }
        let prefix = ReporterPrefix::from_ip(reporter);
        match claimed {
            IpAddr::V4(v4) => {
                if !self.v4_votes.contains_key(&prefix) {
                    if self.v4_votes.len() >= MAX_CONSENSUS_VOTES_PER_FAMILY
                        && let Some(old) = self.v4_order.pop_front()
                    {
                        self.v4_votes.remove(&old);
                    }
                    self.v4_order.push_back(prefix);
                }
                self.v4_votes.insert(prefix, v4);
            }
            IpAddr::V6(v6) => {
                if !self.v6_votes.contains_key(&prefix) {
                    if self.v6_votes.len() >= MAX_CONSENSUS_VOTES_PER_FAMILY
                        && let Some(old) = self.v6_order.pop_front()
                    {
                        self.v6_votes.remove(&old);
                    }
                    self.v6_order.push_back(prefix);
                }
                self.v6_votes.insert(prefix, v6);
            }
        }
    }

    fn consensus_v4(&self, preferred: Option<Ipv4Addr>) -> Option<Ipv4Addr> {
        tally_consensus(self.v4_votes.values().copied(), preferred)
    }

    fn consensus_v6(&self, preferred: Option<Ipv6Addr>) -> Option<Ipv6Addr> {
        tally_consensus(self.v6_votes.values().copied(), preferred)
    }

    fn select_active_ip(&self, active: Option<IpAddr>) -> Option<IpAddr> {
        let pref_v4 = match active {
            Some(IpAddr::V4(v4)) => Some(v4),
            _ => None,
        };
        let pref_v6 = match active {
            Some(IpAddr::V6(v6)) => Some(v6),
            _ => None,
        };
        let v4 = self.consensus_v4(pref_v4).map(IpAddr::V4);
        let v6 = self.consensus_v6(pref_v6).map(IpAddr::V6);
        match active {
            Some(IpAddr::V4(_)) => v4.or(active).or(v6),
            Some(IpAddr::V6(_)) => v4.or(v6).or(active),
            None => v4.or(v6),
        }
    }
}

fn tally_consensus<T: Ord + Copy>(
    votes: impl Iterator<Item = T>,
    preferred: Option<T>,
) -> Option<T> {
    let mut counts: BTreeMap<T, usize> = BTreeMap::new();
    for addr in votes {
        let entry = counts.entry(addr).or_insert(0);
        *entry = entry.saturating_add(1);
    }
    let mut best: Option<(T, usize)> = None;
    for (addr, count) in counts {
        if count < BEP42_CONSENSUS_QUORUM {
            continue;
        }
        let replace = match best {
            None => true,
            Some((best_addr, best_count)) => {
                count > best_count
                    || (count == best_count
                        && preferred == Some(addr)
                        && preferred != Some(best_addr))
            }
        };
        if replace {
            best = Some((addr, count));
        }
    }
    best.map(|(addr, _)| addr)
}

/// Parameters for sending a BEP 5 `announce_peer` query via [`StandardDhtEngine::send_announce_peer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnouncePeerParams {
    pub info_hash: InfoHashV1,
    pub port: u16,
    pub implied_port: bool,
    pub token: Vec<u8>,
    pub is_seed: bool,
    pub is_private: bool,
}

/// Port and seed metadata used to automatically follow a `get_peers` lookup with BEP 5 `announce_peer`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnnounceTargetSpec {
    pub port: u16,
    pub implied_port: bool,
    pub is_seed: bool,
}

/// Parameters for sending a BEP 44 `put` query via [`StandardDhtEngine::send_put_item`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bep44PutParams {
    pub token: Vec<u8>,
    pub raw_v: Vec<u8>,
    pub public_key: Option<[u8; 32]>,
    pub salt: Vec<u8>,
    pub seq: Option<i64>,
    pub cas: Option<i64>,
    pub signature: Option<[u8; 64]>,
}

/// Configuration for [`StandardDhtEngine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhtConfig {
    pub compartment_policy: CompartmentPolicy,
    pub compartment_ready: bool,
    pub enforce_bep42: bool,
    pub strict_bep42_responses: bool,
    pub allow_bogon_contacts: bool,
    pub read_only: bool,
    pub stealth_mode: bool,
    pub upload_rate_limit_bytes_per_sec: Option<u64>,
    pub dos_blocker_enabled: bool,
    pub dos_window_ms: u64,
    pub dos_max_packets_per_window: u32,
    pub dos_ban_duration_ms: u64,
    pub dos_max_tracked_ips: usize,
    pub query_timeout_ms: u64,
    pub token_rotate_interval_ms: u64,
    pub sample_interval_secs: u32,
    pub max_storage_items: usize,
    pub max_peer_torrents: usize,
    pub max_peers_per_torrent: usize,
}

impl Default for DhtConfig {
    fn default() -> Self {
        Self {
            compartment_policy: CompartmentPolicy::Clearnet {
                dns_policy: bt_net::DnsPolicy::InterfaceDnsOnly,
            },
            compartment_ready: true,
            enforce_bep42: true,
            strict_bep42_responses: false,
            allow_bogon_contacts: false,
            read_only: false,
            stealth_mode: false,
            upload_rate_limit_bytes_per_sec: Some(10_000),
            dos_blocker_enabled: true,
            dos_window_ms: 5_000,
            dos_max_packets_per_window: 20,
            dos_ban_duration_ms: 60_000,
            dos_max_tracked_ips: 1_024,
            query_timeout_ms: 2_000,
            token_rotate_interval_ms: 300_000,
            sample_interval_secs: 300,
            max_storage_items: 1_024,
            max_peer_torrents: 1_024,
            max_peers_per_torrent: 200,
        }
    }
}

/// Observable packet, rate-limiter, DoS, and storage telemetry for [`StandardDhtEngine`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DhtStats {
    pub messages_in_accepted: u64,
    pub messages_in_dropped: u64,
    pub ping_in: u64,
    pub find_node_in: u64,
    pub get_peers_in: u64,
    pub announce_peer_in: u64,
    pub announce_peer_out: u64,
    pub get_item_in: u64,
    pub put_item_in: u64,
    pub sample_infohashes_in: u64,
    pub dos_blocked: u64,
    pub rate_limited_out: u64,
    pub invalid_packets_in: u64,
    pub unsolicited_responses_dropped: u64,
    pub invalid_announce_tokens: u64,
    pub rejected_port_zero: u64,
    pub bogon_contacts_rejected: u64,
    pub bep42_rejections: u64,
    pub bytes_sent: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PendingQueryKey {
    tid: [u8; 2],
    remote_ip: IpAddr,
    remote_port: u16,
}

#[derive(Clone, Copy, Debug)]
enum PendingQueryKind {
    Ping,
    Bootstrap,
    FindNode,
    GetPeers { info_hash: InfoHashV1 },
    AnnouncePeer { info_hash: InfoHashV1 },
    GetItem,
    PutItem,
    SampleInfoHashes { target: [u8; 20] },
}

#[derive(Clone, Debug)]
struct PendingQuery {
    remote_id: Option<DhtNodeId>,
    remote_addr: SocketAddr,
    socket_id: Option<u64>,
    deadline_ms: u64,
    kind: PendingQueryKind,
}

#[derive(Clone, Debug)]
struct AnnounceTokenEntry {
    node_id: DhtNodeId,
    addr: SocketAddr,
    token: Vec<u8>,
}

#[derive(Clone, Debug)]
struct ActiveLookup {
    queried_addrs: VecDeque<SocketAddr>,
    candidates: Vec<CompactNode>,
    announce_spec: Option<AnnounceTargetSpec>,
    announce_tokens: Vec<AnnounceTokenEntry>,
    announced: bool,
    in_flight: usize,
    total_queries: usize,
    started_ms: u64,
}

#[derive(Clone, Debug)]
struct StoredPeerEntry {
    addr: SocketAddr,
    is_seed: bool,
    updated_ms: u64,
}

/// Sans-I/O per-compartment Kademlia DHT state machine (`BEP 5/32/42/43/44/51`).
pub struct StandardDhtEngine {
    config: DhtConfig,
    node_id: DhtNodeId,
    rng: SimRng,
    routing: RoutingTable,
    external_ip_voter: DualStackConsensusVoter,
    active_bep42_ip: Option<IpAddr>,
    last_observed_external_ip: Option<(IpAddr, IpAddr)>,
    upload_limiter: Option<GlobalUploadLimiter>,
    dos_blocker: PerIpDosBlocker,
    bep44_store: Bep44Store,
    peer_store: BTreeMap<InfoHashV1, VecDeque<StoredPeerEntry>>,
    peer_order: VecDeque<InfoHashV1>,
    token_secret_cur: [u8; 20],
    token_secret_prev: [u8; 20],
    last_token_rotate_ms: u64,
    last_now_ms: u64,
    pending_queries: BTreeMap<PendingQueryKey, PendingQuery>,
    prune_depth: u8,
    active_lookups: BTreeMap<InfoHashV1, ActiveLookup>,
    private_info_hashes: BTreeSet<InfoHashV1>,
    sockets: BTreeMap<u64, SocketAddr>,
    sample_cooldowns: BTreeMap<(IpAddr, [u8; 20]), u64>,
    sample_cooldown_order: VecDeque<(IpAddr, [u8; 20])>,
    stats: DhtStats,
}

impl StandardDhtEngine {
    /// Creates a new isolated per-compartment DHT engine with node ID, TID RNG, and token secrets
    /// drawn directly from the OS CSPRNG (`getrandom`), failing closed if entropy fails.
    pub fn new(config: DhtConfig) -> Result<Self, DhtError> {
        Self::new_at(config, None, 0)
    }

    /// Creates a new isolated per-compartment DHT engine at virtual/wall clock `now_ms`,
    /// drawing its node ID, TID RNG seed, and token secrets directly from OS `getrandom`
    /// (never from a peer-ID seed).
    pub fn new_at(
        config: DhtConfig,
        initial_external_ip: Option<IpAddr>,
        now_ms: u64,
    ) -> Result<Self, DhtError> {
        let mut seed_bytes = [0_u8; 8];
        getrandom::fill(&mut seed_bytes).map_err(|_| DhtError::InvalidPacket)?;
        let rng = SimRng::from_seed(u64::from_le_bytes(seed_bytes));

        let node_id = match initial_external_ip {
            Some(ip) if config.enforce_bep42 => {
                let mut bep42_seed = [0_u8; 8];
                getrandom::fill(&mut bep42_seed).map_err(|_| DhtError::InvalidPacket)?;
                let mut id_rng = SimRng::from_seed(u64::from_le_bytes(bep42_seed));
                generate_bep42_node_id(ip, &mut id_rng)
            }
            _ => {
                let mut raw = [0_u8; 20];
                getrandom::fill(&mut raw).map_err(|_| DhtError::InvalidPacket)?;
                DhtNodeId(raw)
            }
        };

        let token_secret_cur = try_random_token_secret()?;
        let token_secret_prev = try_random_token_secret()?;
        let initial_bep42_ip = initial_external_ip.filter(|_| config.enforce_bep42);
        Ok(Self::build_with_parts(
            config,
            node_id,
            rng,
            token_secret_cur,
            token_secret_prev,
            initial_bep42_ip,
            now_ms,
        ))
    }

    /// Creates a deterministic-ID per-compartment DHT engine while initializing token secrets strictly
    /// via OS CSPRNG (fails closed if OS CSPRNG is unavailable).
    #[must_use]
    pub fn with_seed(
        config: DhtConfig,
        seed: u64,
        initial_external_ip: Option<IpAddr>,
        now_ms: u64,
    ) -> Self {
        Self::try_with_seed(config, seed, initial_external_ip, now_ms)
            .unwrap_or_else(|e| panic!("OS CSPRNG unavailable for DHT token secret: {e}"))
    }

    /// Fallible constructor using `seed` for peer/transaction IDs and OS `getrandom` for HMAC-style
    /// announce token secrets.
    pub fn try_with_seed(
        config: DhtConfig,
        seed: u64,
        initial_external_ip: Option<IpAddr>,
        now_ms: u64,
    ) -> Result<Self, DhtError> {
        let mut rng = SimRng::from_seed(seed);
        let node_id = match initial_external_ip {
            Some(ip) if config.enforce_bep42 => generate_bep42_node_id(ip, &mut rng),
            _ => {
                let mut raw = [0_u8; 20];
                rng.fill_bytes(&mut raw);
                DhtNodeId(raw)
            }
        };

        let token_secret_cur = try_random_token_secret()?;
        let token_secret_prev = try_random_token_secret()?;
        let initial_bep42_ip = initial_external_ip.filter(|_| config.enforce_bep42);
        Ok(Self::build_with_parts(
            config,
            node_id,
            rng,
            token_secret_cur,
            token_secret_prev,
            initial_bep42_ip,
            now_ms,
        ))
    }

    fn build_with_parts(
        config: DhtConfig,
        node_id: DhtNodeId,
        rng: SimRng,
        token_secret_cur: [u8; 20],
        token_secret_prev: [u8; 20],
        initial_bep42_ip: Option<IpAddr>,
        now_ms: u64,
    ) -> Self {
        let routing = RoutingTable::new(node_id, config.enforce_bep42, config.allow_bogon_contacts);
        let upload_limiter = config
            .upload_rate_limit_bytes_per_sec
            .map(|rate| GlobalUploadLimiter::new(rate, now_ms));
        let dos_blocker = PerIpDosBlocker::new(
            config.dos_window_ms,
            config.dos_max_packets_per_window,
            config.dos_ban_duration_ms,
            config.dos_max_tracked_ips,
        );
        let mut bep44_store = Bep44Store::new(config.max_storage_items);
        let _ = bep44_store.evict_expired(now_ms);

        Self {
            config,
            node_id,
            rng,
            routing,
            external_ip_voter: DualStackConsensusVoter::default(),
            active_bep42_ip: initial_bep42_ip,
            last_observed_external_ip: None,
            upload_limiter,
            dos_blocker,
            bep44_store,
            peer_store: BTreeMap::new(),
            peer_order: VecDeque::new(),
            token_secret_cur,
            token_secret_prev,
            last_token_rotate_ms: now_ms,
            last_now_ms: now_ms,
            pending_queries: BTreeMap::new(),
            prune_depth: 0,
            active_lookups: BTreeMap::new(),
            private_info_hashes: BTreeSet::new(),
            sockets: BTreeMap::new(),
            sample_cooldowns: BTreeMap::new(),
            sample_cooldown_order: VecDeque::new(),
            stats: DhtStats::default(),
        }
    }

    /// Takes the most recent external IP report observed in the last processed packet.
    pub fn take_last_observed_external_ip(&mut self) -> Option<(IpAddr, IpAddr)> {
        self.last_observed_external_ip.take()
    }

    /// Returns a reference to runtime telemetry counters.
    #[must_use]
    pub const fn stats(&self) -> &DhtStats {
        &self.stats
    }

    /// Returns the number of live routing table contacts.
    #[must_use]
    pub fn routing_table_len(&self) -> usize {
        self.routing.len()
    }

    /// Returns a reference to the underlying routing table.
    #[must_use]
    pub const fn routing_table(&self) -> &RoutingTable {
        &self.routing
    }

    /// Returns current bounded DoS blocker tracked IP count.
    #[must_use]
    pub fn dos_tracked_ips(&self) -> usize {
        self.dos_blocker.tracked_len()
    }

    /// Returns consensus external IPv4 address from `DualStackConsensusVoter`.
    #[must_use]
    pub fn external_ip_v4(&self) -> Option<Ipv4Addr> {
        let preferred = match self.active_bep42_ip {
            Some(IpAddr::V4(v4)) => Some(v4),
            _ => None,
        };
        self.external_ip_voter.consensus_v4(preferred)
    }

    /// Returns consensus external IPv6 address from `DualStackConsensusVoter`.
    #[must_use]
    pub fn external_ip_v6(&self) -> Option<Ipv6Addr> {
        let preferred = match self.active_bep42_ip {
            Some(IpAddr::V6(v6)) => Some(v6),
            _ => None,
        };
        self.external_ip_voter.consensus_v6(preferred)
    }

    /// Returns number of active bound socket descriptors.
    #[must_use]
    pub fn socket_count(&self) -> usize {
        self.sockets.len()
    }

    /// Returns number of active in-flight outbound KRPC queries.
    #[must_use]
    pub fn active_query_count(&self) -> usize {
        self.pending_queries.len()
    }

    /// Returns `true` when the active `NetworkCompartment` prohibits clearnet DHT.
    #[must_use]
    pub fn is_compartment_disabled(&self) -> bool {
        if !self.config.compartment_ready {
            return true;
        }
        match &self.config.compartment_policy {
            CompartmentPolicy::I2pSam { .. } | CompartmentPolicy::Unconfigured => true,
            CompartmentPolicy::Proxy {
                kind: ProxyKind::HttpConnect,
                ..
            }
            | CompartmentPolicy::Proxy {
                udp_mode: ProxyUdpMode::Disabled,
                ..
            } => true,
            CompartmentPolicy::Proxy {
                kind: ProxyKind::Socks5,
                udp_mode: ProxyUdpMode::Socks5UdpAssociate,
                ..
            }
            | CompartmentPolicy::VpnInterface { .. }
            | CompartmentPolicy::Clearnet { .. } => false,
        }
    }

    /// Updates compartment readiness (e.g., VPN kill-switch interface down/up).
    pub fn set_compartment_ready(&mut self, ready: bool) {
        self.config.compartment_ready = ready;
        if !ready {
            self.pending_queries.clear();
            self.active_lookups.clear();
        }
    }

    /// Updates compartment policy dynamically.
    pub fn set_compartment_policy(&mut self, policy: CompartmentPolicy) {
        self.config.compartment_policy = policy;
        self.external_ip_voter.clear();
        self.active_bep42_ip = None;
        self.last_observed_external_ip = None;
        if self.is_compartment_disabled() {
            self.pending_queries.clear();
            self.active_lookups.clear();
        }
    }

    /// Registers a listen socket slot for multi-homing / safe teardown.
    pub fn add_socket(&mut self, socket_id: u64, local_addr: SocketAddr) {
        self.sockets.insert(socket_id, local_addr);
    }

    /// Unregisters a listen socket slot and cancels all pending queries tied to it.
    pub fn remove_socket(&mut self, socket_id: u64) {
        self.sockets.remove(&socket_id);
        let removed_lookups: Vec<InfoHashV1> = self
            .pending_queries
            .values()
            .filter_map(|pq| {
                if pq.socket_id == Some(socket_id)
                    && let PendingQueryKind::GetPeers { info_hash } = pq.kind
                {
                    Some(info_hash)
                } else {
                    None
                }
            })
            .collect();
        self.pending_queries
            .retain(|_, pq| pq.socket_id != Some(socket_id));
        for info_hash in removed_lookups {
            if let Some(lookup) = self.active_lookups.get_mut(&info_hash) {
                lookup.in_flight = lookup.in_flight.saturating_sub(1);
            }
        }
    }

    /// Cleanly tears down all sockets, pending queries, and active lookups.
    pub fn shutdown(&mut self) {
        self.sockets.clear();
        self.pending_queries.clear();
        self.active_lookups.clear();
        self.last_observed_external_ip = None;
    }

    /// Rotates DHT identity, TID RNG, announce token secrets, and routing/voter state cleanly
    /// on an exit-IP or compartment change (regardless of `read_only` or `enforce_bep42`).
    pub fn rotate_identity_for_exit_change(&mut self, now_ms: u64) -> Result<DhtNodeId, DhtError> {
        let mut raw_id = [0_u8; 20];
        getrandom::fill(&mut raw_id).map_err(|_| DhtError::InvalidPacket)?;
        let new_id = DhtNodeId(raw_id);

        let mut seed_bytes = [0_u8; 8];
        getrandom::fill(&mut seed_bytes).map_err(|_| DhtError::InvalidPacket)?;
        let new_rng = SimRng::from_seed(u64::from_le_bytes(seed_bytes));

        let next_secret_cur = try_random_token_secret()?;
        let next_secret_prev = try_random_token_secret()?;

        self.node_id = new_id;
        self.rng = new_rng;
        self.token_secret_cur = next_secret_cur;
        self.token_secret_prev = next_secret_prev;
        self.last_token_rotate_ms = now_ms;
        self.last_now_ms = self.last_now_ms.max(now_ms);
        let _ = self.bep44_store.evict_expired(self.last_now_ms);
        self.routing.reset(new_id);
        self.external_ip_voter.clear();
        self.active_bep42_ip = None;
        self.last_observed_external_ip = None;
        self.pending_queries.clear();
        self.active_lookups.clear();
        self.peer_store.clear();
        self.peer_order.clear();
        self.sample_cooldowns.clear();
        self.sample_cooldown_order.clear();

        Ok(new_id)
    }

    /// Sends initial BEP 5 bootstrap `find_node` queries (with `"bs": 1` in `"a"`) to `bootstrap_addrs`.
    pub fn bootstrap(
        &mut self,
        bootstrap_addrs: &[SocketAddr],
        now_ms: u64,
    ) -> Result<Vec<DhtAction>, DhtError> {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        self.ensure_compartment_allows_send()?;
        let mut actions = Vec::new();
        for &addr in bootstrap_addrs {
            if !self.address_family_allowed(addr.ip()) {
                continue;
            }
            if !self.config.allow_bogon_contacts && is_bogon_or_local_ip(addr.ip()) {
                self.stats.bogon_contacts_rejected =
                    self.stats.bogon_contacts_rejected.saturating_add(1);
                continue;
            }
            let want = self.default_want_for_addr(addr.ip());
            let q = KrpcQuery::FindNode {
                sender_id: self.node_id,
                target: self.node_id.0,
                want,
                bootstrap: true,
            };
            if let Some(act) = self.emit_query(
                addr,
                None,
                q,
                PendingQueryKind::Bootstrap,
                now_ms,
                &mut actions,
            )? {
                actions.push(act);
            }
        }
        Ok(actions)
    }

    /// Directly seeds a verified/known routing contact (e.g., for deterministic tests).
    pub fn insert_node(
        &mut self,
        id: DhtNodeId,
        addr: SocketAddr,
        now_ms: u64,
    ) -> Result<InsertOutcome, DhtError> {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        let res = self.routing.insert_contact(id, addr, now_ms, true);
        if matches!(res, Err(DhtError::InvalidBep42Id)) {
            self.stats.bep42_rejections = self.stats.bep42_rejections.saturating_add(1);
        }
        res
    }

    /// Sends a BEP 51 `sample_infohashes` query while honoring per-peer `interval` cooldown.
    pub fn sample_infohashes(
        &mut self,
        to: SocketAddr,
        target: DhtNodeId,
        now_ms: u64,
    ) -> Result<Vec<DhtAction>, DhtError> {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        self.ensure_compartment_allows_send()?;
        if !self.address_family_allowed(to.ip()) {
            return Err(DhtError::DisabledByCompartment);
        }
        let norm_ip = normalize_ip(to.ip());
        if let Some(&allowed_at) = self.sample_cooldowns.get(&(norm_ip, target.0))
            && now_ms < allowed_at
        {
            return Err(DhtError::RateLimited);
        }
        let q = KrpcQuery::SampleInfoHashes {
            sender_id: self.node_id,
            target: target.0,
        };
        let mut actions = Vec::new();
        if let Some(act) = self.emit_query(
            to,
            None,
            q,
            PendingQueryKind::SampleInfoHashes { target: target.0 },
            now_ms,
            &mut actions,
        )? {
            actions.push(act);
        }
        Ok(actions)
    }

    /// Stores a BEP 44 immutable item locally at the engine's current clock (`last_now_ms`).
    pub fn store_local_immutable(&mut self, raw_bencoded_v: Vec<u8>) -> Result<[u8; 20], DhtError> {
        self.bep44_store
            .put_immutable_at(raw_bencoded_v, self.last_now_ms)
    }

    /// Stores a BEP 44 immutable item locally at an explicit timestamp `now_ms`.
    pub fn store_local_immutable_at(
        &mut self,
        raw_bencoded_v: Vec<u8>,
        now_ms: u64,
    ) -> Result<[u8; 20], DhtError> {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        self.bep44_store
            .put_immutable_at(raw_bencoded_v, self.last_now_ms)
    }

    /// Stores a BEP 44 mutable item locally (verifying Ed25519 signature, monotonic `seq`, and `cas`)
    /// at the engine's current clock (`last_now_ms`).
    pub fn store_local_mutable(
        &mut self,
        public_key: [u8; 32],
        salt: Vec<u8>,
        seq: i64,
        cas: Option<i64>,
        signature: [u8; 64],
        raw_bencoded_v: Vec<u8>,
    ) -> Result<[u8; 20], DhtError> {
        self.bep44_store.put_mutable_at(
            public_key,
            salt,
            seq,
            cas,
            signature,
            raw_bencoded_v,
            self.last_now_ms,
        )
    }

    /// Stores a BEP 44 mutable item locally at an explicit timestamp `now_ms`.
    #[allow(clippy::too_many_arguments)]
    pub fn store_local_mutable_at(
        &mut self,
        public_key: [u8; 32],
        salt: Vec<u8>,
        seq: i64,
        cas: Option<i64>,
        signature: [u8; 64],
        raw_bencoded_v: Vec<u8>,
        now_ms: u64,
    ) -> Result<[u8; 20], DhtError> {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        self.bep44_store.put_mutable_at(
            public_key,
            salt,
            seq,
            cas,
            signature,
            raw_bencoded_v,
            self.last_now_ms,
        )
    }

    /// Retrieves a locally stored BEP 44 item.
    #[must_use]
    pub fn get_local_item(&self, target: &[u8; 20]) -> Option<&StoredBep44Item> {
        self.bep44_store.get(target)
    }

    /// Computes a valid IP-bound `announce_peer` / `put` token for `ip`.
    #[must_use]
    pub fn issue_token_for_ip(&self, ip: IpAddr) -> Vec<u8> {
        compute_ip_token(&self.token_secret_cur, ip)
    }

    /// Sends a BEP 5 / 32 `find_node` query to `to`.
    pub fn send_find_node(
        &mut self,
        to: SocketAddr,
        target: [u8; 20],
        now_ms: u64,
    ) -> Result<Vec<DhtAction>, DhtError> {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        self.ensure_compartment_allows_send()?;
        let want = self.default_want_for_addr(to.ip());
        let q = KrpcQuery::FindNode {
            sender_id: self.node_id,
            target,
            want,
            bootstrap: false,
        };
        let mut actions = Vec::new();
        if let Some(act) = self.emit_query(
            to,
            None,
            q,
            PendingQueryKind::FindNode,
            now_ms,
            &mut actions,
        )? {
            actions.push(act);
        }
        Ok(actions)
    }

    /// Sends a BEP 5 `announce_peer` query to `to` using a previously obtained `token`.
    pub fn send_announce_peer(
        &mut self,
        to: SocketAddr,
        params: AnnouncePeerParams,
        now_ms: u64,
    ) -> Result<Vec<DhtAction>, DhtError> {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        if params.is_private || self.private_info_hashes.contains(&params.info_hash) {
            return Err(DhtError::DisabledByPrivateFlag);
        }
        self.ensure_compartment_allows_send()?;
        let info_hash = params.info_hash;
        let q = KrpcQuery::AnnouncePeer {
            sender_id: self.node_id,
            info_hash,
            port: params.port,
            implied_port: params.implied_port,
            token: params.token,
            is_seed: params.is_seed,
        };
        let mut actions = Vec::new();
        if let Some(act) = self.emit_query(
            to,
            None,
            q,
            PendingQueryKind::AnnouncePeer { info_hash },
            now_ms,
            &mut actions,
        )? {
            self.stats.announce_peer_out = self.stats.announce_peer_out.saturating_add(1);
            actions.push(act);
        }
        Ok(actions)
    }

    /// Marks `info_hash` as BEP 27 `private=1` and cancels any active lookup or pending queries.
    pub fn mark_private(&mut self, info_hash: InfoHashV1) {
        self.private_info_hashes.insert(info_hash);
        self.cancel_lookup(info_hash);
    }

    /// Starts a BEP 5 `get_peers` lookup and optionally follows up with `announce_peer` to
    /// the closest responders returning write tokens once iteration finishes.
    pub fn get_peers_with_announce(
        &mut self,
        info_hash: InfoHashV1,
        is_private: bool,
        announce_spec: Option<AnnounceTargetSpec>,
        now_ms: u64,
    ) -> Result<Vec<DhtAction>, DhtError> {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        if is_private || self.private_info_hashes.contains(&info_hash) {
            self.private_info_hashes.insert(info_hash);
            self.cancel_lookup(info_hash);
            return Err(DhtError::DisabledByPrivateFlag);
        }
        if self.is_compartment_disabled() {
            return Err(DhtError::DisabledByCompartment);
        }

        if self.active_lookups.len() >= MAX_ACTIVE_LOOKUPS
            && !self.active_lookups.contains_key(&info_hash)
            && let Some(oldest) = self.active_lookups.keys().next().copied()
        {
            self.active_lookups.remove(&oldest);
        }
        let allow_v4 = self.address_family_allowed(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let allow_v6 = self.address_family_allowed(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        let mut candidates: Vec<CompactNode> = self
            .routing
            .closest_nodes(&info_hash.0, 32, allow_v4, allow_v6)
            .into_iter()
            .map(|c| CompactNode {
                id: c.id,
                addr: c.addr,
            })
            .collect();
        candidates.sort_by_key(|c| xor_distance(&c.id.0, &info_hash.0));
        candidates.truncate(MAX_LOOKUP_CANDIDATES);

        self.active_lookups.insert(
            info_hash,
            ActiveLookup {
                queried_addrs: VecDeque::new(),
                candidates,
                announce_spec,
                announce_tokens: Vec::new(),
                announced: false,
                in_flight: 0,
                total_queries: 0,
                started_ms: now_ms,
            },
        );
        Ok(self.step_lookup(info_hash, now_ms))
    }

    /// Sends a BEP 44 `get` query to `to`.
    pub fn send_get_item(
        &mut self,
        to: SocketAddr,
        target: [u8; 20],
        seq: Option<i64>,
        now_ms: u64,
    ) -> Result<Vec<DhtAction>, DhtError> {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        self.ensure_compartment_allows_send()?;
        let q = KrpcQuery::GetItem {
            sender_id: self.node_id,
            target,
            seq,
        };
        let mut actions = Vec::new();
        if let Some(act) =
            self.emit_query(to, None, q, PendingQueryKind::GetItem, now_ms, &mut actions)?
        {
            actions.push(act);
        }
        Ok(actions)
    }

    /// Sends a BEP 44 `put` query to `to`.
    pub fn send_put_item(
        &mut self,
        to: SocketAddr,
        params: Bep44PutParams,
        now_ms: u64,
    ) -> Result<Vec<DhtAction>, DhtError> {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        self.ensure_compartment_allows_send()?;
        let q = KrpcQuery::PutItem {
            sender_id: self.node_id,
            token: params.token,
            raw_v: params.raw_v,
            public_key: params.public_key,
            salt: params.salt,
            seq: params.seq,
            cas: params.cas,
            signature: params.signature,
        };
        let mut actions = Vec::new();
        if let Some(act) =
            self.emit_query(to, None, q, PendingQueryKind::PutItem, now_ms, &mut actions)?
        {
            actions.push(act);
        }
        Ok(actions)
    }

    fn client_version(&self) -> Option<&[u8]> {
        if self.config.stealth_mode {
            None
        } else {
            Some(&DEFAULT_CLIENT_VERSION)
        }
    }

    fn ensure_compartment_allows_send(&self) -> Result<(), DhtError> {
        if self.is_compartment_disabled() {
            Err(DhtError::DisabledByCompartment)
        } else {
            Ok(())
        }
    }

    fn address_family_allowed(&self, ip: IpAddr) -> bool {
        let norm = normalize_ip(ip);
        match &self.config.compartment_policy {
            CompartmentPolicy::VpnInterface {
                address_family: AddressFamilyPolicy::Ipv4Only,
                ..
            } => norm.is_ipv4(),
            CompartmentPolicy::VpnInterface {
                address_family: AddressFamilyPolicy::Ipv6Only,
                ..
            } => norm.is_ipv6(),
            _ => true,
        }
    }

    fn default_want_for_addr(&self, ip: IpAddr) -> KrpcWant {
        let allow_v4 = self.address_family_allowed(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let allow_v6 = self.address_family_allowed(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        match normalize_ip(ip) {
            IpAddr::V4(_) => KrpcWant {
                n4: allow_v4,
                n6: false,
            },
            IpAddr::V6(_) => KrpcWant {
                n4: false,
                n6: allow_v6,
            },
        }
    }

    fn next_socket_id(&self) -> Option<u64> {
        self.sockets.keys().next().copied()
    }

    fn next_tid(&mut self) -> [u8; 2] {
        let raw = self.rng.next_u32();
        let bytes = raw.to_be_bytes();
        [bytes[0], bytes[1]]
    }

    fn try_consume_upload(&mut self, payload_len: usize, now_ms: u64) -> bool {
        if let Some(ref mut limiter) = self.upload_limiter {
            limiter.try_consume(payload_len, now_ms)
        } else {
            true
        }
    }

    fn emit_query(
        &mut self,
        to: SocketAddr,
        remote_id: Option<DhtNodeId>,
        query: KrpcQuery,
        kind: PendingQueryKind,
        now_ms: u64,
        extra_actions: &mut Vec<DhtAction>,
    ) -> Result<Option<DhtAction>, DhtError> {
        let tid = self.next_tid();
        let payload = encode_krpc_query(&tid, &query, self.config.read_only, self.client_version());
        if !self.try_consume_upload(payload.len(), now_ms) {
            self.stats.rate_limited_out = self.stats.rate_limited_out.saturating_add(1);
            return Err(DhtError::RateLimited);
        }
        while self.pending_queries.len() >= MAX_PENDING_QUERIES {
            if !self.prune_oldest_pending_query(now_ms, extra_actions) {
                break;
            }
        }
        let key = PendingQueryKey {
            tid,
            remote_ip: normalize_ip(to.ip()),
            remote_port: to.port(),
        };
        let deadline_ms = now_ms.saturating_add(self.config.query_timeout_ms);
        self.pending_queries.insert(
            key,
            PendingQuery {
                remote_id,
                remote_addr: to,
                socket_id: self.next_socket_id(),
                deadline_ms,
                kind,
            },
        );
        self.stats.bytes_sent = self
            .stats
            .bytes_sent
            .saturating_add(u64::try_from(payload.len()).unwrap_or(0));
        Ok(Some(DhtAction::SendPacket { to, payload }))
    }

    fn finish_lookup_query(
        &mut self,
        pending_kind: PendingQueryKind,
        now_ms: u64,
        actions: &mut Vec<DhtAction>,
    ) {
        if let PendingQueryKind::GetPeers { info_hash } = pending_kind {
            if self.private_info_hashes.contains(&info_hash) {
                self.cancel_lookup(info_hash);
                return;
            }
            if let Some(lookup) = self.active_lookups.get_mut(&info_hash) {
                lookup.in_flight = lookup.in_flight.saturating_sub(1);
            }
            let more = self.step_lookup(info_hash, now_ms);
            actions.extend(more);
            actions.extend(self.maybe_flush_lookup_announces(info_hash, now_ms));
        }
    }

    fn prune_oldest_pending_query(&mut self, now_ms: u64, actions: &mut Vec<DhtAction>) -> bool {
        let Some(oldest_key) = self
            .pending_queries
            .iter()
            .min_by_key(|(k, pq)| (pq.deadline_ms, *k))
            .map(|(k, _)| *k)
        else {
            return false;
        };
        let Some(pq) = self.pending_queries.remove(&oldest_key) else {
            return false;
        };
        if let Some(rid) = pq.remote_id {
            self.routing.mark_query_failed(rid, pq.remote_addr, now_ms);
        }
        if self.prune_depth < MAX_PRUNE_FINISH_DEPTH {
            self.prune_depth = self.prune_depth.saturating_add(1);
            self.finish_lookup_query(pq.kind, now_ms, actions);
            self.prune_depth = self.prune_depth.saturating_sub(1);
        } else if let PendingQueryKind::GetPeers { info_hash } = pq.kind
            && let Some(lookup) = self.active_lookups.get_mut(&info_hash)
        {
            lookup.in_flight = lookup.in_flight.saturating_sub(1);
        }
        true
    }

    fn maybe_rotate_token_secret(&mut self, now_ms: u64) -> Result<(), DhtError> {
        if now_ms.saturating_sub(self.last_token_rotate_ms) >= self.config.token_rotate_interval_ms
        {
            let next_secret = try_random_token_secret()?;
            self.token_secret_prev = self.token_secret_cur;
            self.token_secret_cur = next_secret;
            self.last_token_rotate_ms = now_ms;
            self.last_now_ms = self.last_now_ms.max(now_ms);
            let _ = self.bep44_store.evict_expired(self.last_now_ms);
        }
        Ok(())
    }

    fn verify_token_for_ip(&self, token: &[u8], ip: IpAddr) -> bool {
        let cur = compute_ip_token(&self.token_secret_cur, ip);
        let prev = compute_ip_token(&self.token_secret_prev, ip);
        constant_time_eq(token, &cur) || constant_time_eq(token, &prev)
    }

    fn handle_inbound_query(
        &mut self,
        from: SocketAddr,
        msg: KrpcMessage,
        query: KrpcQuery,
        now_ms: u64,
    ) -> Result<Vec<DhtAction>, DhtError> {
        let sender_id = query.sender_id();

        if !msg.read_only
            && let Err(DhtError::InvalidBep42Id) =
                self.routing.insert_contact(sender_id, from, now_ms, false)
        {
            self.stats.bep42_rejections = self.stats.bep42_rejections.saturating_add(1);
            if self.config.strict_bep42_responses {
                self.stats.messages_in_dropped = self.stats.messages_in_dropped.saturating_add(1);
                return Err(DhtError::InvalidBep42Id);
            }
        }

        #[derive(Clone, Copy)]
        enum QueryKindStat {
            Ping,
            FindNode,
            GetPeers,
            AnnouncePeer,
            GetItem,
            PutItem,
            SampleInfoHashes,
        }

        let (stat_kind, reply_bytes) = match query {
            KrpcQuery::Ping { .. } => {
                let resp = KrpcResponse::with_sender(self.node_id);
                (
                    QueryKindStat::Ping,
                    self.encode_reply(&msg.tid, &resp, from),
                )
            }
            KrpcQuery::FindNode { target, want, .. } => {
                let (want_v4, want_v6) = resolve_want_families(want, from.ip());
                let mut resp = KrpcResponse::with_sender(self.node_id);
                if want_v4 {
                    resp.nodes = self
                        .routing
                        .closest_nodes(&target, KBUCKET_SIZE, true, false)
                        .into_iter()
                        .map(|c| CompactNode {
                            id: c.id,
                            addr: c.addr,
                        })
                        .collect();
                }
                if want_v6 {
                    resp.nodes6 = self
                        .routing
                        .closest_nodes(&target, KBUCKET_SIZE, false, true)
                        .into_iter()
                        .map(|c| CompactNode {
                            id: c.id,
                            addr: c.addr,
                        })
                        .collect();
                }
                (
                    QueryKindStat::FindNode,
                    self.encode_reply(&msg.tid, &resp, from),
                )
            }
            KrpcQuery::GetPeers {
                info_hash, want, ..
            } => {
                let (want_v4, want_v6) = resolve_want_families(want, from.ip());
                let mut resp = KrpcResponse::with_sender(self.node_id);
                resp.token = Some(self.issue_token_for_ip(from.ip()));
                if let Some(peers) = self.peer_store.get(&info_hash) {
                    resp.values = peers
                        .iter()
                        .map(|p| p.addr)
                        .filter(|a| (a.is_ipv4() && want_v4) || (a.is_ipv6() && want_v6))
                        .take(50)
                        .collect();
                }
                if resp.values.is_empty() {
                    if want_v4 {
                        resp.nodes = self
                            .routing
                            .closest_nodes(&info_hash.0, KBUCKET_SIZE, true, false)
                            .into_iter()
                            .map(|c| CompactNode {
                                id: c.id,
                                addr: c.addr,
                            })
                            .collect();
                    }
                    if want_v6 {
                        resp.nodes6 = self
                            .routing
                            .closest_nodes(&info_hash.0, KBUCKET_SIZE, false, true)
                            .into_iter()
                            .map(|c| CompactNode {
                                id: c.id,
                                addr: c.addr,
                            })
                            .collect();
                    }
                }
                (
                    QueryKindStat::GetPeers,
                    self.encode_reply(&msg.tid, &resp, from),
                )
            }
            KrpcQuery::AnnouncePeer {
                info_hash,
                port,
                implied_port,
                token,
                is_seed,
                ..
            } => {
                let norm_ip = normalize_ip(from.ip());
                let effective_port = if implied_port { from.port() } else { port };
                let bytes = if !self.verify_token_for_ip(&token, norm_ip) {
                    self.stats.invalid_announce_tokens =
                        self.stats.invalid_announce_tokens.saturating_add(1);
                    encode_krpc_error(&msg.tid, 203, "invalid token", self.client_version())
                } else if effective_port == 0 {
                    self.stats.rejected_port_zero = self.stats.rejected_port_zero.saturating_add(1);
                    encode_krpc_error(&msg.tid, 203, "invalid port 0", self.client_version())
                } else if !self.config.allow_bogon_contacts && is_bogon_or_local_ip(norm_ip) {
                    self.stats.bogon_contacts_rejected =
                        self.stats.bogon_contacts_rejected.saturating_add(1);
                    encode_krpc_error(&msg.tid, 203, "bogon peer rejected", self.client_version())
                } else {
                    self.store_announced_peer(
                        info_hash,
                        SocketAddr::new(norm_ip, effective_port),
                        is_seed,
                        now_ms,
                    );
                    let resp = KrpcResponse::with_sender(self.node_id);
                    self.encode_reply(&msg.tid, &resp, from)
                };
                (QueryKindStat::AnnouncePeer, bytes)
            }
            KrpcQuery::GetItem { target, seq, .. } => {
                let mut resp = KrpcResponse::with_sender(self.node_id);
                resp.token = Some(self.issue_token_for_ip(from.ip()));
                if let Some(item) = self.bep44_store.get(&target) {
                    match item {
                        StoredBep44Item::Immutable { raw_v } => {
                            resp.raw_v = Some(raw_v.clone());
                        }
                        StoredBep44Item::Mutable {
                            public_key,
                            seq: item_seq,
                            signature,
                            raw_v,
                            ..
                        } => {
                            resp.public_key = Some(*public_key);
                            resp.seq = Some(*item_seq);
                            resp.signature = Some(*signature);
                            if seq.is_none_or(|req_seq| *item_seq > req_seq) {
                                resp.raw_v = Some(raw_v.clone());
                            }
                        }
                    }
                }
                (
                    QueryKindStat::GetItem,
                    self.encode_reply(&msg.tid, &resp, from),
                )
            }
            KrpcQuery::PutItem {
                token,
                raw_v,
                public_key,
                salt,
                seq,
                cas,
                signature,
                ..
            } => {
                let bytes = if !self.verify_token_for_ip(&token, from.ip()) {
                    self.stats.invalid_announce_tokens =
                        self.stats.invalid_announce_tokens.saturating_add(1);
                    encode_krpc_error(&msg.tid, 203, "invalid put token", self.client_version())
                } else if let Some(pk) = public_key {
                    let (Some(seq_val), Some(sig_val)) = (seq, signature) else {
                        self.stats.invalid_packets_in =
                            self.stats.invalid_packets_in.saturating_add(1);
                        return Err(DhtError::SignatureInvalid);
                    };
                    match self
                        .bep44_store
                        .put_mutable_at(pk, salt, seq_val, cas, sig_val, raw_v, now_ms)
                    {
                        Ok(_) => {
                            let resp = KrpcResponse::with_sender(self.node_id);
                            self.encode_reply(&msg.tid, &resp, from)
                        }
                        Err(DhtError::SignatureInvalid) => {
                            self.stats.invalid_packets_in =
                                self.stats.invalid_packets_in.saturating_add(1);
                            return Err(DhtError::SignatureInvalid);
                        }
                        Err(_) => encode_krpc_error(
                            &msg.tid,
                            302,
                            "mutable put rejected",
                            self.client_version(),
                        ),
                    }
                } else {
                    match self.bep44_store.put_immutable_at(raw_v, now_ms) {
                        Ok(_) => {
                            let resp = KrpcResponse::with_sender(self.node_id);
                            self.encode_reply(&msg.tid, &resp, from)
                        }
                        Err(e) => return Err(e),
                    }
                };
                (QueryKindStat::PutItem, bytes)
            }
            KrpcQuery::SampleInfoHashes { target, .. } => {
                let mut resp = KrpcResponse::with_sender(self.node_id);
                resp.sample_interval = Some(self.config.sample_interval_secs);
                resp.sample_num = Some(u32::try_from(self.peer_store.len()).unwrap_or(u32::MAX));
                resp.samples = self
                    .peer_store
                    .keys()
                    .copied()
                    .take(MAX_SAMPLE_INFOHASHES)
                    .collect();
                resp.nodes = self
                    .routing
                    .closest_nodes(&target, KBUCKET_SIZE, true, false)
                    .into_iter()
                    .map(|c| CompactNode {
                        id: c.id,
                        addr: c.addr,
                    })
                    .collect();
                (
                    QueryKindStat::SampleInfoHashes,
                    self.encode_reply(&msg.tid, &resp, from),
                )
            }
        };

        if !self.try_consume_upload(reply_bytes.len(), now_ms) {
            self.stats.rate_limited_out = self.stats.rate_limited_out.saturating_add(1);
            self.stats.messages_in_dropped = self.stats.messages_in_dropped.saturating_add(1);
            return Err(DhtError::RateLimited);
        }

        match stat_kind {
            QueryKindStat::Ping => self.stats.ping_in = self.stats.ping_in.saturating_add(1),
            QueryKindStat::FindNode => {
                self.stats.find_node_in = self.stats.find_node_in.saturating_add(1);
            }
            QueryKindStat::GetPeers => {
                self.stats.get_peers_in = self.stats.get_peers_in.saturating_add(1);
            }
            QueryKindStat::AnnouncePeer => {
                self.stats.announce_peer_in = self.stats.announce_peer_in.saturating_add(1);
            }
            QueryKindStat::GetItem => {
                self.stats.get_item_in = self.stats.get_item_in.saturating_add(1);
            }
            QueryKindStat::PutItem => {
                self.stats.put_item_in = self.stats.put_item_in.saturating_add(1);
            }
            QueryKindStat::SampleInfoHashes => {
                self.stats.sample_infohashes_in = self.stats.sample_infohashes_in.saturating_add(1);
            }
        }
        self.stats.messages_in_accepted = self.stats.messages_in_accepted.saturating_add(1);
        self.stats.bytes_sent = self
            .stats
            .bytes_sent
            .saturating_add(u64::try_from(reply_bytes.len()).unwrap_or(0));

        Ok(vec![DhtAction::SendPacket {
            to: from,
            payload: reply_bytes,
        }])
    }

    fn encode_reply(&self, tid: &[u8], resp: &KrpcResponse, requester: SocketAddr) -> Vec<u8> {
        let ext_ip = if self.config.stealth_mode {
            None
        } else {
            Some(requester)
        };
        encode_krpc_response(
            tid,
            resp,
            ext_ip,
            self.config.read_only,
            self.client_version(),
        )
    }

    fn handle_inbound_response(
        &mut self,
        from: SocketAddr,
        msg: KrpcMessage,
        now_ms: u64,
    ) -> Result<Vec<DhtAction>, DhtError> {
        let Ok(tid_arr) = <[u8; 2]>::try_from(msg.tid.as_slice()) else {
            self.stats.unsolicited_responses_dropped =
                self.stats.unsolicited_responses_dropped.saturating_add(1);
            return Ok(Vec::new());
        };
        let key = PendingQueryKey {
            tid: tid_arr,
            remote_ip: normalize_ip(from.ip()),
            remote_port: from.port(),
        };
        let Some(pending) = self.pending_queries.remove(&key) else {
            // Unsolicited or spoofed response: drop silently.
            self.stats.unsolicited_responses_dropped =
                self.stats.unsolicited_responses_dropped.saturating_add(1);
            return Ok(Vec::new());
        };

        let mut actions = Vec::new();
        match msg.body {
            KrpcBody::Error(_) => {
                if let Some(rid) = pending.remote_id {
                    self.routing.mark_query_failed(rid, from, now_ms);
                }
                self.finish_lookup_query(pending.kind, now_ms, &mut actions);
                Ok(actions)
            }
            KrpcBody::Query(_) => {
                self.finish_lookup_query(pending.kind, now_ms, &mut actions);
                Ok(actions)
            }
            KrpcBody::Response(resp) => {
                if self.config.enforce_bep42
                    && self.config.strict_bep42_responses
                    && verify_bep42_node_id(resp.sender_id, from.ip()).is_err()
                {
                    self.stats.bep42_rejections = self.stats.bep42_rejections.saturating_add(1);
                    self.stats.messages_in_dropped =
                        self.stats.messages_in_dropped.saturating_add(1);
                    if let Some(rid) = pending.remote_id {
                        self.routing.mark_query_failed(rid, from, now_ms);
                    }
                    self.finish_lookup_query(pending.kind, now_ms, &mut actions);
                    return Ok(actions);
                }

                // Dual-stack external IP majority voting (BEP 42).
                if let Some(claimed) = msg.external_ip {
                    self.last_observed_external_ip = Some((from.ip(), claimed.ip()));
                    self.external_ip_voter.record_vote(from.ip(), claimed.ip());
                    if self.config.enforce_bep42
                        && !self.config.read_only
                        && let Some(target_ip) = self
                            .external_ip_voter
                            .select_active_ip(self.active_bep42_ip)
                        && self.active_bep42_ip != Some(target_ip)
                    {
                        self.active_bep42_ip = Some(target_ip);
                        if verify_bep42_node_id(self.node_id, target_ip).is_err() {
                            let new_id = generate_bep42_node_id(target_ip, &mut self.rng);
                            self.node_id = new_id;
                            self.routing.set_local_id(new_id);
                        }
                    }
                }

                if !msg.read_only {
                    match self
                        .routing
                        .insert_contact(resp.sender_id, from, now_ms, true)
                    {
                        Ok(InsertOutcome::CachedReplacement {
                            ping_candidate: Some((_, stale_addr)),
                        }) => {
                            let ping_q = KrpcQuery::Ping {
                                sender_id: self.node_id,
                            };
                            if let Ok(Some(act)) = self.emit_query(
                                stale_addr,
                                None,
                                ping_q,
                                PendingQueryKind::Ping,
                                now_ms,
                                &mut actions,
                            ) {
                                actions.push(act);
                            }
                        }
                        Err(DhtError::InvalidBep42Id) => {
                            self.stats.bep42_rejections =
                                self.stats.bep42_rejections.saturating_add(1);
                        }
                        _ => {}
                    }
                }

                // SECURITY: Validate returned `nodes` / `nodes6` into lookup candidate queue only;
                // never insert unverified referrals into live K-buckets before they answer us.
                let mut valid_nodes = Vec::new();
                for node in resp.nodes.iter().chain(resp.nodes6.iter()) {
                    if !self.address_family_allowed(node.addr.ip()) {
                        continue;
                    }
                    if node.addr.port() == 0
                        || (!self.config.allow_bogon_contacts
                            && is_bogon_or_local_ip(node.addr.ip()))
                    {
                        self.stats.bogon_contacts_rejected =
                            self.stats.bogon_contacts_rejected.saturating_add(1);
                        continue;
                    }
                    if self.config.enforce_bep42
                        && self.config.strict_bep42_responses
                        && verify_bep42_node_id(node.id, node.addr.ip()).is_err()
                    {
                        self.stats.bep42_rejections = self.stats.bep42_rejections.saturating_add(1);
                        continue;
                    }
                    valid_nodes.push(*node);
                }

                if let PendingQueryKind::GetPeers { info_hash } = pending.kind {
                    let is_private_hash = self.private_info_hashes.contains(&info_hash);
                    let filtered_peers: Vec<SocketAddr> = resp
                        .values
                        .into_iter()
                        .filter(|sa| {
                            sa.port() != 0
                                && (self.config.allow_bogon_contacts
                                    || !is_bogon_or_local_ip(sa.ip()))
                        })
                        .collect();
                    if !filtered_peers.is_empty() && !is_private_hash {
                        actions.push(DhtAction::DiscoveredPeers {
                            info_hash,
                            peers: filtered_peers,
                        });
                    }
                    if !is_private_hash
                        && let Some(lookup) = self.active_lookups.get_mut(&info_hash)
                    {
                        merge_lookup_candidates(lookup, info_hash, &valid_nodes);
                        if let Some(ref token) = resp.token
                            && !token.is_empty()
                            && token.len() <= 256
                        {
                            record_announce_token(
                                &mut lookup.announce_tokens,
                                info_hash,
                                AnnounceTokenEntry {
                                    node_id: resp.sender_id,
                                    addr: from,
                                    token: token.clone(),
                                },
                            );
                        }
                    }
                    self.finish_lookup_query(pending.kind, now_ms, &mut actions);
                }

                if let PendingQueryKind::SampleInfoHashes { target } = pending.kind {
                    if let Some(interval_s) = resp.sample_interval {
                        let cooldown_until =
                            now_ms.saturating_add(u64::from(interval_s).saturating_mul(1_000));
                        self.record_sample_cooldown(
                            (normalize_ip(from.ip()), target),
                            cooldown_until,
                            now_ms,
                        );
                    }
                    if !resp.samples.is_empty() {
                        actions.push(DhtAction::SampledInfoHashes(resp.samples));
                    }
                }

                self.stats.messages_in_accepted = self.stats.messages_in_accepted.saturating_add(1);
                Ok(actions)
            }
        }
    }

    fn store_announced_peer(
        &mut self,
        info_hash: InfoHashV1,
        addr: SocketAddr,
        is_seed: bool,
        now_ms: u64,
    ) {
        if self.config.max_peers_per_torrent == 0 {
            return;
        }
        if !self.peer_store.contains_key(&info_hash) {
            while self.peer_store.len() >= self.config.max_peer_torrents {
                let Some(oldest) = self.peer_order.pop_front() else {
                    break;
                };
                self.peer_store.remove(&oldest);
            }
            self.peer_order.push_back(info_hash);
        }

        let list = self.peer_store.entry(info_hash).or_default();
        if let Some(existing) = list.iter_mut().find(|p| p.addr == addr) {
            existing.is_seed = is_seed;
            existing.updated_ms = now_ms;
            return;
        }
        while list.len() >= self.config.max_peers_per_torrent {
            let _ = list.pop_front();
        }
        list.push_back(StoredPeerEntry {
            addr,
            is_seed,
            updated_ms: now_ms,
        });
    }

    fn prune_expired_peers(&mut self, now_ms: u64) {
        self.peer_store.retain(|_, list| {
            list.retain(|entry| now_ms.saturating_sub(entry.updated_ms) < DEFAULT_PEER_TTL_MS);
            !list.is_empty()
        });
        if self.peer_store.len() < self.peer_order.len() {
            let store = &self.peer_store;
            self.peer_order.retain(|ih| store.contains_key(ih));
        }
    }

    fn step_lookup(&mut self, info_hash: InfoHashV1, now_ms: u64) -> Vec<DhtAction> {
        let Some(lookup) = self.active_lookups.get(&info_hash).cloned() else {
            return Vec::new();
        };
        if lookup.in_flight >= ALPHA_CONCURRENCY || lookup.total_queries >= MAX_LOOKUP_QUERIES {
            return Vec::new();
        }
        let allow_v4 = self.address_family_allowed(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let allow_v6 = self.address_family_allowed(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        let routing_nodes: Vec<CompactNode> = self
            .routing
            .closest_nodes(&info_hash.0, 16, allow_v4, allow_v6)
            .into_iter()
            .map(|c| CompactNode {
                id: c.id,
                addr: c.addr,
            })
            .collect();
        if let Some(lookup_mut) = self.active_lookups.get_mut(&info_hash) {
            merge_lookup_candidates(lookup_mut, info_hash, &routing_nodes);
        }

        let mut candidates = self
            .active_lookups
            .get(&info_hash)
            .map_or_else(Vec::new, |l| l.candidates.clone());
        if self.config.stealth_mode && candidates.len() > 1 {
            // Obfuscate lookup traversal order slightly among closest peers in stealth mode.
            let prefix_len = candidates.len().min(KBUCKET_SIZE);
            let mut i = prefix_len;
            while i > 1 {
                i = i.saturating_sub(1);
                let j = usize::try_from(
                    self.rng
                        .gen_range_u64(u64::try_from(i.saturating_add(1)).unwrap_or(1)),
                )
                .unwrap_or(0);
                if i < candidates.len() && j < candidates.len() {
                    candidates.swap(i, j);
                }
            }
        }

        let mut actions = Vec::new();
        let remaining_budget = MAX_LOOKUP_QUERIES.saturating_sub(lookup.total_queries);
        let mut slots = ALPHA_CONCURRENCY
            .saturating_sub(lookup.in_flight)
            .min(remaining_budget);
        for contact in candidates {
            if slots == 0 {
                break;
            }
            let already_queried = self
                .active_lookups
                .get(&info_hash)
                .is_some_and(|l| l.queried_addrs.contains(&contact.addr));
            if already_queried {
                continue;
            }
            let want = self.default_want_for_addr(contact.addr.ip());
            let q = KrpcQuery::GetPeers {
                sender_id: self.node_id,
                info_hash,
                want,
            };
            match self.emit_query(
                contact.addr,
                Some(contact.id),
                q,
                PendingQueryKind::GetPeers { info_hash },
                now_ms,
                &mut actions,
            ) {
                Ok(Some(act)) => {
                    if let Some(l) = self.active_lookups.get_mut(&info_hash) {
                        l.queried_addrs.push_back(contact.addr);
                        l.candidates.retain(|c| c.addr != contact.addr);
                        l.in_flight = l.in_flight.saturating_add(1);
                        l.total_queries = l.total_queries.saturating_add(1);
                    }
                    actions.push(act);
                    slots = slots.saturating_sub(1);
                }
                _ => break,
            }
        }
        actions
    }

    fn maybe_flush_lookup_announces(
        &mut self,
        info_hash: InfoHashV1,
        now_ms: u64,
    ) -> Vec<DhtAction> {
        if self.config.read_only
            || self.is_compartment_disabled()
            || self.private_info_hashes.contains(&info_hash)
        {
            return Vec::new();
        }
        let targets: Option<(AnnounceTargetSpec, Vec<AnnounceTokenEntry>)> = {
            let Some(lookup) = self.active_lookups.get_mut(&info_hash) else {
                return Vec::new();
            };
            let Some(spec) = lookup.announce_spec else {
                return Vec::new();
            };
            if lookup.in_flight != 0 || lookup.announced || lookup.announce_tokens.is_empty() {
                return Vec::new();
            }
            if !spec.implied_port && spec.port == 0 {
                return Vec::new();
            }
            lookup.announced = true;
            Some((spec, lookup.announce_tokens.clone()))
        };
        let Some((spec, entries)) = targets else {
            return Vec::new();
        };
        let mut actions = Vec::new();
        for entry in entries.into_iter().take(KBUCKET_SIZE) {
            match self.send_announce_peer(
                entry.addr,
                AnnouncePeerParams {
                    info_hash,
                    port: spec.port,
                    implied_port: spec.implied_port,
                    token: entry.token,
                    is_seed: spec.is_seed,
                    is_private: false,
                },
                now_ms,
            ) {
                Ok(acts) => actions.extend(acts),
                Err(DhtError::RateLimited) => break,
                Err(_) => continue,
            }
        }
        actions
    }

    fn prune_sample_cooldowns(&mut self, now_ms: u64) {
        let before = self.sample_cooldowns.len();
        self.sample_cooldowns.retain(|_, &mut until| until > now_ms);
        if self.sample_cooldowns.len() < before
            || self.sample_cooldown_order.len() > MAX_SAMPLE_COOLDOWNS
        {
            let map = &self.sample_cooldowns;
            self.sample_cooldown_order.retain(|k| map.contains_key(k));
        }
    }

    fn record_sample_cooldown(
        &mut self,
        key: (IpAddr, [u8; 20]),
        cooldown_until: u64,
        now_ms: u64,
    ) {
        if let std::collections::btree_map::Entry::Occupied(mut entry) =
            self.sample_cooldowns.entry(key)
        {
            entry.insert(cooldown_until);
            return;
        }
        if self.sample_cooldowns.len() >= MAX_SAMPLE_COOLDOWNS {
            self.prune_sample_cooldowns(now_ms);
        }
        while self.sample_cooldowns.len() >= MAX_SAMPLE_COOLDOWNS {
            if let Some(oldest) = self.sample_cooldown_order.pop_front() {
                self.sample_cooldowns.remove(&oldest);
            } else if let Some(first_key) = self.sample_cooldowns.keys().next().copied() {
                self.sample_cooldowns.remove(&first_key);
            } else {
                break;
            }
        }
        self.sample_cooldowns.insert(key, cooldown_until);
        self.sample_cooldown_order.push_back(key);
    }
}

impl DhtEngine for StandardDhtEngine {
    fn node_id(&self) -> DhtNodeId {
        self.node_id
    }

    fn set_stealth_mode(&mut self, enabled: bool) {
        self.config.stealth_mode = enabled;
    }

    fn on_packet(
        &mut self,
        from: SocketAddr,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<Vec<DhtAction>, DhtError> {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        self.last_observed_external_ip = None;
        if self.is_compartment_disabled() || !self.address_family_allowed(from.ip()) {
            return Err(DhtError::DisabledByCompartment);
        }
        self.maybe_rotate_token_secret(now_ms)?;

        if self.config.dos_blocker_enabled && !self.dos_blocker.check_and_record(from.ip(), now_ms)
        {
            self.stats.dos_blocked = self.stats.dos_blocked.saturating_add(1);
            self.stats.messages_in_dropped = self.stats.messages_in_dropped.saturating_add(1);
            return Err(DhtError::RateLimited);
        }

        let msg = match decode_krpc_packet(payload) {
            Ok(m) => m,
            Err(e) => {
                self.stats.invalid_packets_in = self.stats.invalid_packets_in.saturating_add(1);
                return Err(e);
            }
        };

        match msg.body.clone() {
            KrpcBody::Query(query) => self.handle_inbound_query(from, msg, query, now_ms),
            KrpcBody::Response(_) | KrpcBody::Error(_) => {
                self.handle_inbound_response(from, msg, now_ms)
            }
        }
    }

    fn on_tick(&mut self, now_ms: u64) -> Vec<DhtAction> {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        if self.is_compartment_disabled() {
            return Vec::new();
        }
        if self.maybe_rotate_token_secret(now_ms).is_err() {
            // Fail closed if OS CSPRNG fails during rotation.
            return Vec::new();
        }

        let expired_keys: Vec<PendingQueryKey> = self
            .pending_queries
            .iter()
            .filter(|(_, q)| now_ms >= q.deadline_ms)
            .map(|(k, _)| *k)
            .collect();

        let mut affected_lookups = BTreeSet::new();
        for key in expired_keys {
            if let Some(pq) = self.pending_queries.remove(&key) {
                if let Some(rid) = pq.remote_id {
                    self.routing.mark_query_failed(rid, pq.remote_addr, now_ms);
                }
                if let PendingQueryKind::GetPeers { info_hash } = pq.kind {
                    if let Some(l) = self.active_lookups.get_mut(&info_hash) {
                        l.in_flight = l.in_flight.saturating_sub(1);
                    }
                    affected_lookups.insert(info_hash);
                }
            }
        }

        let mut actions = Vec::new();
        for ih in affected_lookups {
            actions.extend(self.step_lookup(ih, now_ms));
            actions.extend(self.maybe_flush_lookup_announces(ih, now_ms));
        }

        // Expire old lookups, sample cooldowns, peer entries, and stale BEP 44 items cleanly.
        self.active_lookups
            .retain(|_, l| now_ms.saturating_sub(l.started_ms) < 60_000);
        self.prune_sample_cooldowns(now_ms);
        self.prune_expired_peers(now_ms);
        let _ = self.bep44_store.evict_expired(now_ms);

        actions
    }

    fn get_peers(
        &mut self,
        info_hash: InfoHashV1,
        is_private: bool,
        now_ms: u64,
    ) -> Result<Vec<DhtAction>, DhtError> {
        self.get_peers_with_announce(info_hash, is_private, None, now_ms)
    }

    fn cancel_lookup(&mut self, info_hash: InfoHashV1) {
        self.active_lookups.remove(&info_hash);
        self.pending_queries.retain(|_, pq| {
            !matches!(
                pq.kind,
                PendingQueryKind::GetPeers { info_hash: ih }
                    | PendingQueryKind::AnnouncePeer { info_hash: ih }
                    if ih == info_hash
            )
        });
    }
}

fn record_announce_token(
    tokens: &mut Vec<AnnounceTokenEntry>,
    info_hash: InfoHashV1,
    entry: AnnounceTokenEntry,
) {
    if let Some(existing) = tokens.iter_mut().find(|e| e.addr == entry.addr) {
        existing.node_id = entry.node_id;
        existing.token = entry.token;
    } else {
        tokens.push(entry);
    }
    tokens.sort_by_key(|e| xor_distance(&e.node_id.0, &info_hash.0));
    tokens.truncate(KBUCKET_SIZE);
}

fn merge_lookup_candidates(
    lookup: &mut ActiveLookup,
    info_hash: InfoHashV1,
    new_nodes: &[CompactNode],
) {
    let mut changed = false;
    for node in new_nodes {
        if lookup.queried_addrs.contains(&node.addr)
            || lookup.candidates.iter().any(|c| c.addr == node.addr)
        {
            continue;
        }
        lookup.candidates.push(*node);
        changed = true;
    }
    if changed {
        lookup
            .candidates
            .sort_by_key(|c| xor_distance(&c.id.0, &info_hash.0));
        lookup.candidates.truncate(MAX_LOOKUP_CANDIDATES);
    }
}

fn resolve_want_families(want: KrpcWant, from_ip: IpAddr) -> (bool, bool) {
    if want.n4 || want.n6 {
        (want.n4, want.n6)
    } else {
        match normalize_ip(from_ip) {
            IpAddr::V4(_) => (true, false),
            IpAddr::V6(_) => (false, true),
        }
    }
}

fn compute_ip_token(secret: &[u8; 20], ip: IpAddr) -> Vec<u8> {
    let mut hasher = Sha1::new();
    hasher.update(secret);
    match normalize_ip(ip) {
        IpAddr::V4(v4) => hasher.update(v4.octets()),
        IpAddr::V6(v6) => hasher.update(v6.octets()),
    }
    let digest: [u8; 20] = hasher.finalize().into();
    digest.get(..8).unwrap_or(&digest).to_vec()
}

fn try_random_token_secret() -> Result<[u8; 20], DhtError> {
    let mut secret = [0_u8; 20];
    getrandom::fill(&mut secret).map_err(|_| DhtError::InvalidPacket)?;
    Ok(secret)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod sec_tests {
    use super::*;
    use crate::DhtEngine;
    use std::net::Ipv4Addr;

    #[test]
    fn resp_nodes_are_not_inserted_into_live_kbuckets_and_token_secret_is_independent_of_seed() {
        let cfg = DhtConfig {
            enforce_bep42: false,
            ..DhtConfig::default()
        };
        let eng_a = StandardDhtEngine::with_seed(cfg.clone(), 12345, None, 100);
        let eng_b = StandardDhtEngine::with_seed(cfg.clone(), 12345, None, 100);
        let probe_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        // Token secret must come from OS CSPRNG, not `SimRng` seed shared with node_id/TIDs.
        assert_ne!(
            eng_a.issue_token_for_ip(probe_ip),
            eng_b.issue_token_for_ip(probe_ip),
            "token_secret must not be derived deterministically from SimRng seed"
        );

        let mut eng = StandardDhtEngine::with_seed(cfg, 99, None, 100);
        let target_ih = InfoHashV1([0xAA_u8; 20]);
        let responder_id = DhtNodeId([0x11_u8; 20]);
        let responder_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 1, 1)), 6881);
        let _ = eng.insert_node(responder_id, responder_addr, 100);
        assert_eq!(eng.routing_table_len(), 1);

        let actions = eng
            .get_peers(target_ih, false, 110)
            .unwrap_or_else(|e| panic!("get_peers: {e}"));
        let Some(DhtAction::SendPacket { payload, .. }) = actions.first() else {
            panic!("expected query packet");
        };
        let decoded = decode_krpc_packet(payload).unwrap_or_else(|e| panic!("decode: {e}"));

        // Response returns 3 unverified referral `nodes`; routing table must NOT insert them unverified!
        let referrals = vec![
            CompactNode {
                id: DhtNodeId([0x22_u8; 20]),
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 10, 2)), 6881),
            },
            CompactNode {
                id: DhtNodeId([0x33_u8; 20]),
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 20, 3)), 6881),
            },
            CompactNode {
                id: DhtNodeId([0x44_u8; 20]),
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 30, 4)), 6881),
            },
        ];
        let resp_bytes = encode_krpc_response(
            &decoded.tid,
            &KrpcResponse {
                sender_id: responder_id,
                token: Some(b"t1".to_vec()),
                nodes: referrals,
                nodes6: Vec::new(),
                values: Vec::new(),
                raw_v: None,
                public_key: None,
                seq: None,
                signature: None,
                samples: Vec::new(),
                sample_interval: None,
                sample_num: None,
            },
            None,
            false,
            None,
        );
        let _ = eng
            .on_packet(responder_addr, &resp_bytes, 120)
            .unwrap_or_else(|e| panic!("on_packet: {e}"));

        // Routing table must still have ONLY `responder_id` (size 1), not the unverified referrals!
        assert_eq!(
            eng.routing_table_len(),
            1,
            "unverified resp.nodes must never enter live K-buckets"
        );
    }

    #[test]
    fn dht_version_is_dk01_and_new_at_uses_independent_os_csprng_node_ids() {
        let cfg = DhtConfig {
            enforce_bep42: false,
            stealth_mode: false,
            ..DhtConfig::default()
        };
        let mut eng1 = StandardDhtEngine::new_at(cfg.clone(), None, 100)
            .unwrap_or_else(|e| panic!("new_at 1: {e}"));
        let eng2 = StandardDhtEngine::new_at(cfg.clone(), None, 100)
            .unwrap_or_else(|e| panic!("new_at 2: {e}"));
        assert_ne!(eng1.node_id(), eng2.node_id());

        let responder_id = DhtNodeId([0x11_u8; 20]);
        let responder_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 1, 1)), 6881);
        let _ = eng1.insert_node(responder_id, responder_addr, 100);
        let actions = eng1
            .get_peers(InfoHashV1([0xAA_u8; 20]), false, 110)
            .unwrap_or_else(|e| panic!("get_peers: {e}"));
        let Some(DhtAction::SendPacket { payload, .. }) = actions.first() else {
            panic!("expected query packet");
        };
        let decoded = decode_krpc_packet(payload).unwrap_or_else(|e| panic!("decode: {e}"));
        assert_eq!(decoded.version.as_deref(), Some(b"DK04".as_slice()));

        eng1.set_stealth_mode(true);
        let stealth_actions = eng1
            .get_peers(InfoHashV1([0xBB_u8; 20]), false, 120)
            .unwrap_or_else(|e| panic!("stealth get_peers: {e}"));
        let Some(DhtAction::SendPacket {
            payload: s_payload, ..
        }) = stealth_actions.first()
        else {
            panic!("expected stealth query packet");
        };
        let s_decoded = decode_krpc_packet(s_payload).unwrap_or_else(|e| panic!("decode: {e}"));
        assert_eq!(s_decoded.version, None);
    }

    #[test]
    fn dual_stack_external_ip_votes_stay_stable_and_resist_same_slash16_sybils() {
        let cfg = DhtConfig {
            enforce_bep42: true,
            strict_bep42_responses: false,
            stealth_mode: true,
            ..DhtConfig::default()
        };
        let mut eng = StandardDhtEngine::try_with_seed(cfg, 42, None, 100)
            .unwrap_or_else(|e| panic!("try_with_seed: {e}"));
        let initial_id = eng.node_id();

        let claimed_v4 = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let claimed_v6 = IpAddr::V6(
            "2606:2800:220:1::1"
                .parse()
                .unwrap_or_else(|e| panic!("parse ipv6: {e}")),
        );

        // Bogon, documentation, loopback, and cross-family votes must be rejected.
        for octet in 1_u8..=4 {
            let v4_reporter = IpAddr::V4(Ipv4Addr::new(45, octet.saturating_add(10), 1, 1));
            let v6_reporter: IpAddr = format!("2606:280{octet}::1")
                .parse()
                .unwrap_or_else(|e| panic!("parse ipv6 reporter: {e}"));
            eng.external_ip_voter
                .record_vote(v4_reporter, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)));
            eng.external_ip_voter
                .record_vote(v4_reporter, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)));
            eng.external_ip_voter.record_vote(v4_reporter, claimed_v6);
            eng.external_ip_voter.record_vote(v6_reporter, claimed_v4);
            eng.external_ip_voter.record_vote(
                v6_reporter,
                "2001:db8:1::1"
                    .parse()
                    .unwrap_or_else(|e| panic!("parse doc v6: {e}")),
            );
        }
        assert_eq!(eng.external_ip_v4(), None);
        assert_eq!(eng.external_ip_v6(), None);
        assert_eq!(eng.node_id(), initial_id);

        // 5 reporters from the same /16 must NOT achieve BEP 42 consensus.
        for octet in 1_u8..=5 {
            let voter = IpAddr::V4(Ipv4Addr::new(45, 33, 1, octet));
            eng.external_ip_voter.record_vote(voter, claimed_v4);
        }
        assert_eq!(eng.external_ip_v4(), None);
        assert_eq!(eng.node_id(), initial_id);

        // Helper to deliver a ping response with `msg.external_ip`.
        fn send_ping_reply(
            eng: &mut StandardDhtEngine,
            from: SocketAddr,
            ext_ip: IpAddr,
            sender: DhtNodeId,
            t_ms: u64,
        ) {
            let ping = KrpcQuery::Ping {
                sender_id: eng.node_id(),
            };
            let mut ignored_actions = Vec::new();
            let act = eng
                .emit_query(
                    from,
                    Some(sender),
                    ping,
                    PendingQueryKind::Ping,
                    t_ms,
                    &mut ignored_actions,
                )
                .unwrap_or_else(|e| panic!("emit_query: {e}"))
                .unwrap_or_else(|| panic!("expected send action"));
            let DhtAction::SendPacket { payload, .. } = act else {
                panic!("expected query packet");
            };
            let decoded =
                decode_krpc_packet(&payload).unwrap_or_else(|e| panic!("decode_krpc_packet: {e}"));
            let resp_bytes = encode_krpc_response(
                &decoded.tid,
                &KrpcResponse::with_sender(sender),
                Some(SocketAddr::new(ext_ip, 51413)),
                false,
                None,
            );
            let _ = eng
                .on_packet(from, &resp_bytes, t_ms.saturating_add(5))
                .unwrap_or_else(|e| panic!("on_packet: {e}"));
        }

        // Establish IPv6 consensus from 3 distinct /32 prefixes first.
        for (i, prefix) in ["2606:2800::1", "2606:2801::1", "2606:2802::1"]
            .into_iter()
            .enumerate()
        {
            let v6: Ipv6Addr = prefix
                .parse()
                .unwrap_or_else(|e| panic!("parse ipv6 {prefix}: {e}"));
            let from = SocketAddr::new(IpAddr::V6(v6), 6881);
            let idx = u8::try_from(i).unwrap_or(0);
            send_ping_reply(
                &mut eng,
                from,
                claimed_v6,
                DhtNodeId([0x20_u8.saturating_add(idx); 20]),
                200_u64.saturating_add(u64::from(idx).saturating_mul(10)),
            );
        }
        assert_eq!(eng.external_ip_v6(), "2606:2800:220:1::1".parse().ok());
        let id_after_v6 = eng.node_id();
        assert!(verify_bep42_node_id(id_after_v6, claimed_v6).is_ok());

        // Establish IPv4 consensus from 3 distinct /16 prefixes -> switches once to preferred v4.
        for i in 1_u8..=3 {
            let from = SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(45, 50_u8.saturating_add(i), 1, 1)),
                6881,
            );
            send_ping_reply(
                &mut eng,
                from,
                claimed_v4,
                DhtNodeId([0x30_u8.saturating_add(i); 20]),
                300_u64.saturating_add(u64::from(i).saturating_mul(10)),
            );
        }
        assert_eq!(eng.external_ip_v4(), Some(Ipv4Addr::new(93, 184, 216, 34)));
        let id_after_v4 = eng.node_id();
        assert!(verify_bep42_node_id(id_after_v4, claimed_v4).is_ok());

        // Alternating v6 and v4 replies must NEVER re-key node_id again.
        for round in 0_u64..6 {
            let v6_addr: Ipv6Addr = format!("2606:280{:x}::2", round % 3)
                .parse()
                .unwrap_or_else(|e| panic!("parse v6: {e}"));
            let v6_from = SocketAddr::new(IpAddr::V6(v6_addr), 6881);
            let round_u8 = u8::try_from(round).unwrap_or(0);
            send_ping_reply(
                &mut eng,
                v6_from,
                claimed_v6,
                DhtNodeId([0x40_u8.saturating_add(round_u8); 20]),
                500_u64.saturating_add(round.saturating_mul(20)),
            );
            assert_eq!(
                eng.node_id(),
                id_after_v4,
                "v6 reply must not re-key v4 node_id"
            );

            let v4_from = SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(45, 51_u8.saturating_add(round_u8 % 3), 2, 1)),
                6881,
            );
            send_ping_reply(
                &mut eng,
                v4_from,
                claimed_v4,
                DhtNodeId([0x50_u8.saturating_add(round_u8); 20]),
                510_u64.saturating_add(round.saturating_mul(20)),
            );
            assert_eq!(
                eng.node_id(),
                id_after_v4,
                "v4 reply must keep locked v4 node_id"
            );
        }
    }

    #[test]
    fn sample_infohashes_enforces_target_cooldown_and_bounds_cooldown_map() {
        let cfg = DhtConfig {
            enforce_bep42: false,
            strict_bep42_responses: false,
            ..DhtConfig::default()
        };
        let mut eng = StandardDhtEngine::try_with_seed(cfg, 77, None, 1_000)
            .unwrap_or_else(|e| panic!("try_with_seed: {e}"));
        let peer_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)), 6881);
        let peer_id = DhtNodeId([0x11_u8; 20]);
        let target_a = DhtNodeId([0xAA_u8; 20]);
        let target_b = DhtNodeId([0xBB_u8; 20]);

        let actions = eng
            .sample_infohashes(peer_addr, target_a, 1_000)
            .unwrap_or_else(|e| panic!("sample_infohashes: {e}"));
        let Some(DhtAction::SendPacket { payload, .. }) = actions.first() else {
            panic!("expected sample_infohashes query");
        };
        let decoded =
            decode_krpc_packet(payload).unwrap_or_else(|e| panic!("decode_krpc_packet: {e}"));
        let resp_bytes = encode_krpc_response(
            &decoded.tid,
            &KrpcResponse {
                sender_id: peer_id,
                token: None,
                nodes: Vec::new(),
                nodes6: Vec::new(),
                values: Vec::new(),
                raw_v: None,
                public_key: None,
                seq: None,
                signature: None,
                samples: vec![InfoHashV1([0xCC_u8; 20])],
                sample_interval: Some(60),
                sample_num: Some(1),
            },
            None,
            false,
            None,
        );
        let resp_actions = eng
            .on_packet(peer_addr, &resp_bytes, 1_100)
            .unwrap_or_else(|e| panic!("on_packet: {e}"));
        assert!(resp_actions.iter().any(|a| {
            matches!(
                a,
                DhtAction::SampledInfoHashes(s) if s == &vec![InfoHashV1([0xCC_u8; 20])]
            )
        }));

        // Cooldown is keyed by (peer_ip, query target) rather than sender_id.
        assert_eq!(
            eng.sample_infohashes(peer_addr, target_a, 2_000),
            Err(DhtError::RateLimited)
        );
        // Different target against the same peer is unaffected.
        assert!(eng.sample_infohashes(peer_addr, target_b, 2_000).is_ok());
        // After cooldown expires and tick prunes, target_a succeeds again.
        let _ = eng.on_tick(62_000);
        assert!(eng.sample_infohashes(peer_addr, target_a, 62_000).is_ok());

        // Inserting beyond MAX_SAMPLE_COOLDOWNS remains strictly bounded.
        for idx in 0..MAX_SAMPLE_COOLDOWNS.saturating_add(64) {
            let mut key_target = [0_u8; 20];
            if let Some(head) = key_target.get_mut(..8) {
                head.copy_from_slice(&(idx as u64).to_be_bytes());
            }
            eng.record_sample_cooldown((peer_addr.ip(), key_target), 100_000, 62_000);
        }
        assert!(eng.sample_cooldowns.len() <= MAX_SAMPLE_COOLDOWNS);
    }

    #[test]
    fn peer_store_uses_vecdeque_fifo_eviction_and_prunes_expired_peers_on_tick() {
        let cfg = DhtConfig {
            enforce_bep42: false,
            max_peers_per_torrent: 3,
            ..DhtConfig::default()
        };
        let mut eng = StandardDhtEngine::try_with_seed(cfg, 88, None, 1_000)
            .unwrap_or_else(|e| panic!("try_with_seed: {e}"));
        let ih = InfoHashV1([0x55_u8; 20]);
        let p = |port: u16| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), port);

        eng.store_announced_peer(ih, p(6001), false, 1_000);
        eng.store_announced_peer(ih, p(6002), false, 2_000);
        eng.store_announced_peer(ih, p(6003), false, 3_000);
        eng.store_announced_peer(ih, p(6004), false, 4_000);

        let addrs: Vec<u16> = eng
            .peer_store
            .get(&ih)
            .map(|d| d.iter().map(|e| e.addr.port()).collect())
            .unwrap_or_default();
        assert_eq!(addrs, vec![6002, 6003, 6004]);

        // Tick at `2_000 + DEFAULT_PEER_TTL_MS` evicts `6002` while keeping `6003` and `6004`.
        let _ = eng.on_tick(2_000_u64.saturating_add(DEFAULT_PEER_TTL_MS));
        let addrs_after_first: Vec<u16> = eng
            .peer_store
            .get(&ih)
            .map(|d| d.iter().map(|e| e.addr.port()).collect())
            .unwrap_or_default();
        assert_eq!(addrs_after_first, vec![6003, 6004]);

        // Tick past `4_000 + DEFAULT_PEER_TTL_MS` prunes all expired entries and removes empty bucket.
        let _ = eng.on_tick(4_000_u64.saturating_add(DEFAULT_PEER_TTL_MS));
        assert!(!eng.peer_store.contains_key(&ih));
        assert!(!eng.peer_order.contains(&ih));
    }
}
