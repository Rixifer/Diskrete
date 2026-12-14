//! 16-shard [`SessionSupervisor`] & [`SessionHandle`] orchestrating TCP+MSE,
//! uTP, `BtDiskEngine`, `StateStore`, `CompartmentTrackerClient`, `DhtEngine`,
//! `WebSeedClient`, `QueueManager`, and Clearnet-only NAT/LSD.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU64, Ordering};

use bt_dht::{DhtAction, DhtConfig, DhtEngine, DhtNodeId, DhtStats, StandardDhtEngine};
use bt_metainfo::{InfoHashV1, InfoHashV2, MagnetUri, PeerId, TorrentId, TorrentMetainfo};
use bt_net::{
    CompartmentPolicy, NetError, NetTransport, PrivacyPolicy, ProxyKind, ProxyUdpMode,
    StrictTlsConfig, TargetEndpoint, TransportDatagram, TransportListener,
    compartment_identity_tag, try_generate_peer_id_os,
};
use bt_sim::{BoxFuture, Clock, SimRng};
use bt_state::StateStore;
use bt_tracker::{
    AnnounceRuntimeContext, CompartmentTrackerClient, ListenEndpoint, TrackerClientConfig,
};
use bt_utp::{UtpActorHandle, UtpConfig, UtpSocketActor};
use bt_wire::mse::MseReq2Resolver;
use bt_wire::{DEFAULT_MAX_METADATA_SIZE, IpBlocklist, normalize_ip};
use parking_lot::{Mutex, RwLock};
use tokio::sync::{broadcast, mpsc, oneshot, watch};

use crate::automation::{AltSpeedScheduler, AutomationManager, DiskSpaceProbe, UnixSecondsSource};
use crate::choker::ChokeConfig;
use crate::index::{TorrentIndex, TorrentIndexEntry};
use crate::layout::DEFAULT_CONTAINER_HEADER_BYTES;
use crate::lifecycle::{
    FileOwnershipIndex, LifecycleEngine, LifecycleTickReport, TorrentFileOwnershipRecord,
};
use crate::nat_lsd::{LSD_MULTICAST_V4, LsdService, MappedPort, NatMapper};
use crate::parser_worker::{InProcessParser, ParserBackend};
use crate::peer_conn::{
    ConnectionLimiter, PeerStream, PeerTransportKind, handshake_inbound_stream_with_resolver,
};
use crate::peer_table::{DEFAULT_MAX_PEERS_ACTIVE, DEFAULT_MAX_PEERS_PAUSED, PeerKey, PeerSource};
use crate::picker::PickerConfig;
use crate::queue::{
    QueueConfig, QueueManager, QueueScheduleResult, ShareLimitAction, ShareLimitPolicy,
};
use crate::rate_limit::SessionRateLimiter;
use crate::shard::{
    DhtCmd, LsdCmd, MetadataCompletedNotice, OutboundTransportPreference, ShardCmd, ShardEnv,
    SwarmDisk, SwarmShard, read_torrent_slice as read_disk_torrent_slice,
};
use crate::swarm::{SwarmEvent, SwarmInitConfig, TorrentStatusSnapshot, TorrentStreamInfo};
use crate::tracker_ops::{TrackerBatchChangePreview, TrackerBatchOperation, TrackerDomainPolicy};
use crate::webseed::{WebSeedClient, WebSeedConfig};
use crate::{CoreError, SessionConfig};

/// Synchronous callback invoked outside shard locks when magnet metadata completes.
pub type MetadataCallback = Arc<dyn Fn(&SessionHandle, TorrentId, &TorrentMetainfo) + Send + Sync>;

/// Optional redacted-sink debug logging hook invoked at runtime milestones/failures.
pub type DebugLogHook = Arc<dyn Fn(&str) + Send + Sync>;

pub(crate) fn emit_debug_gated(
    hook: Option<&DebugLogHook>,
    enabled: &AtomicBool,
    f: impl FnOnce() -> String,
) {
    if enabled.load(Ordering::Relaxed)
        && let Some(cb) = hook
    {
        let msg = f();
        cb(&msg);
    }
}

/// Upper bound for one PCP / NAT-PMP request/reply exchange with the gateway. A silent gateway
/// must cost a bounded wait, not park the lease-renewal loop (and the mapped-port status) forever.
const NAT_GATEWAY_REPLY_TIMEOUT_MS: u64 = 3_000;

/// First wait before trying to re-open a socket the kill switch tore down; doubles per attempt.
const REBIND_INITIAL_DELAY_MS: u64 = 100;
/// Longest wait between readiness checks while the compartment is down.
const REBIND_POLL_MAX_DELAY_MS: u64 = 1_000;
/// Longest wait between bind attempts that fail although the compartment is ready.
const REBIND_RETRY_MAX_DELAY_MS: u64 = 5_000;
/// Per-failure step and ceiling of the pause after a socket error that is not a teardown, so a
/// persistently failing socket costs a bounded number of calls instead of a spinning task.
const SOCKET_ERROR_DELAY_STEP_MS: u64 = 10;
const SOCKET_ERROR_MAX_DELAY_MS: u64 = 500;

const SOCKET_DISABLED: u8 = 0;
const SOCKET_BOUND: u8 = 1;
const SOCKET_DOWN: u8 = 2;

/// Bind state of one socket the session listens on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionSocketState {
    /// The session runs without this socket.
    Disabled,
    /// Bound inside the current compartment.
    Bound,
    /// Torn down by the kill switch or a compartment shutdown and not re-opened yet.
    Down,
}

impl SessionSocketState {
    const fn from_raw(raw: u8) -> Self {
        match raw {
            SOCKET_BOUND => Self::Bound,
            SOCKET_DOWN => Self::Down,
            _ => Self::Disabled,
        }
    }
}

/// Bind state of the session's listening sockets (see [`SessionHandle::socket_status`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionSocketStatus {
    pub tcp_listener: SessionSocketState,
    pub utp: SessionSocketState,
    pub dht: SessionSocketState,
}

impl SessionSocketStatus {
    /// Returns `true` when no socket is waiting to be re-opened.
    #[must_use]
    pub fn none_down(&self) -> bool {
        ![self.tcp_listener, self.utp, self.dht].contains(&SessionSocketState::Down)
    }
}

const DEFAULT_DHT_BOOTSTRAP_ROUTERS: [(&str, u16); 3] = [
    ("router.bittorrent.com", 6881),
    ("dht.transmissionbt.com", 6881),
    ("router.utorrent.com", 6881),
];

/// Extended supervisor configuration wrapping [`SessionConfig`].
#[derive(Clone)]
pub struct SessionOptions {
    pub session: SessionConfig,
    pub listen_port: u16,
    pub enable_tcp_listener: bool,
    pub enable_utp: bool,
    pub enable_dht: bool,
    pub enable_dht_socket: bool,
    pub outbound_transport: OutboundTransportPreference,
    pub utp_config: UtpConfig,
    pub privacy: PrivacyPolicy,
    pub tls: StrictTlsConfig,
    pub picker_config: PickerConfig,
    pub choke_config: ChokeConfig,
    pub queue_config: QueueConfig,
    pub default_share_limit: Option<ShareLimitPolicy>,
    pub webseed_config: WebSeedConfig,
    pub tracker_config: TrackerClientConfig,
    pub dht_config: Option<DhtConfig>,
    pub holepunch_enabled: bool,
    pub lsd_enabled: bool,
    pub nat_enabled: bool,
    pub vpn_nat_pmp_enabled: bool,
    pub gateway_ip: Option<IpAddr>,
    pub local_client_ip: IpAddr,
    pub max_peers_per_torrent: usize,
    pub max_peers_paused: usize,
    pub max_metadata_size: u32,
    pub global_public_trackers: Vec<String>,
    pub rng_seed: Option<u64>,
    pub debug_log: Option<DebugLogHook>,
    /// Allows BEP 19 web seeds for torrents whose metadata did not come from a `.torrent` file
    /// the user supplied (magnet links, and torrents restored from saved state, whose origin is
    /// not persisted). Off by default: such web-seed URLs are attacker-suppliable.
    pub allow_magnet_webseeds: bool,
    /// Optional out-of-process or custom parser backend (defaults to [`InProcessParser`]).
    pub parser_backend: Option<Arc<dyn ParserBackend>>,
    /// Opt-in setting pausing partial public torrents (`PausedForExitChange`) across exit swaps.
    pub pause_public_partial_on_exit_change: bool,
    /// Inclusive uniform stagger window `(min_ms, max_ms)` for public re-announces after exit swaps.
    pub exit_rotation_jitter_range_ms: (u64, u64),
}

impl std::fmt::Debug for SessionOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionOptions")
            .field("listen_port", &self.listen_port)
            .field("enable_tcp_listener", &self.enable_tcp_listener)
            .field("enable_utp", &self.enable_utp)
            .field("enable_dht", &self.enable_dht)
            .field("enable_dht_socket", &self.enable_dht_socket)
            .field("debug_log", &self.debug_log.as_ref().map(|_| "<hook>"))
            .finish_non_exhaustive()
    }
}

impl SessionOptions {
    /// Creates `SessionOptions` wrapping [`SessionConfig`] with explicit TLS configuration.
    #[must_use]
    pub fn new(session: SessionConfig, tls: StrictTlsConfig) -> Self {
        let privacy = PrivacyPolicy {
            stealth_mode: session.stealth_mode,
            ..Default::default()
        };
        Self {
            session,
            listen_port: 0,
            enable_tcp_listener: true,
            enable_utp: true,
            enable_dht: true,
            enable_dht_socket: false,
            outbound_transport: OutboundTransportPreference::Mixed,
            utp_config: UtpConfig {
                connect_timeout_us: 4_000_000,
                ..UtpConfig::default()
            },
            privacy,
            tls,
            picker_config: PickerConfig::default(),
            choke_config: ChokeConfig::default(),
            queue_config: QueueConfig::default(),
            default_share_limit: None,
            webseed_config: WebSeedConfig::default(),
            tracker_config: TrackerClientConfig::default(),
            dht_config: None,
            holepunch_enabled: true,
            lsd_enabled: false,
            nat_enabled: false,
            vpn_nat_pmp_enabled: false,
            gateway_ip: None,
            local_client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            max_peers_per_torrent: DEFAULT_MAX_PEERS_ACTIVE,
            max_peers_paused: DEFAULT_MAX_PEERS_PAUSED,
            max_metadata_size: DEFAULT_MAX_METADATA_SIZE,
            global_public_trackers: Vec::new(),
            rng_seed: None,
            debug_log: None,
            allow_magnet_webseeds: false,
            parser_backend: None,
            pause_public_partial_on_exit_change: false,
            exit_rotation_jitter_range_ms: (1_000, 10_000),
        }
    }

    /// Creates `SessionOptions` wrapping a [`SessionConfig`] using OS system roots
    /// (falling back to an empty custom root store if OS roots cannot be enumerated).
    pub fn try_from_session_config(session: SessionConfig) -> Result<Self, CoreError> {
        let tls = StrictTlsConfig::system_roots()
            .or_else(|_| StrictTlsConfig::with_custom_roots(std::iter::empty()))?;
        Ok(Self::new(session, tls))
    }

    /// Creates `SessionOptions` wrapping a [`SessionConfig`] with safe defaults.
    #[must_use]
    pub fn from_session_config(session: SessionConfig) -> Self {
        let Ok(tls) = StrictTlsConfig::with_custom_roots(std::iter::empty()) else {
            panic!("empty RootCertStore must initialize");
        };
        Self::new(session, tls)
    }
}

const MAX_OBSERVABILITY_LOG_LEN: usize = 4_096;

type LsdPacketsLog = Arc<Mutex<VecDeque<(InfoHashV1, Vec<u8>)>>>;

fn push_bounded_log<T>(log: &Mutex<VecDeque<T>>, item: T) {
    let mut guard = log.lock();
    while guard.len() >= MAX_OBSERVABILITY_LOG_LEN {
        let _ = guard.pop_front();
    }
    guard.push_back(item);
}

struct SupervisorInner {
    options: SessionOptions,
    local_peer_id: PeerId,
    clock: Arc<dyn Clock>,
    transport: Arc<dyn NetTransport>,
    disk: Arc<dyn SwarmDisk>,
    state: Arc<dyn StateStore>,
    index: Arc<RwLock<TorrentIndex>>,
    shards: Vec<mpsc::Sender<ShardCmd>>,
    shard_joins: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    supervisor_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    default_swarm_cfg: SwarmInitConfig,
    limiter: Arc<ConnectionLimiter>,
    rate_limiter: Arc<SessionRateLimiter>,
    blocklist: Arc<RwLock<IpBlocklist>>,
    /// Address of the live TCP listener; `None` while it is disabled or torn down.
    tcp_listen_addr: Mutex<Option<SocketAddr>>,
    tcp_listener_state: AtomicU8,
    dht_socket_state: AtomicU8,
    utp_handle: Option<UtpActorHandle>,
    utp_join: Mutex<Option<tokio::task::JoinHandle<()>>>,
    tracker_client: Option<Arc<CompartmentTrackerClient>>,
    webseed_client: WebSeedClient,
    dht_cmd_tx: mpsc::Sender<DhtCmd>,
    dht_engine: Option<Arc<Mutex<StandardDhtEngine>>>,
    private_info_hashes: Arc<RwLock<std::collections::HashSet<InfoHashV1>>>,
    nat_mapper: NatMapper,
    nat_mappings: Mutex<Vec<MappedPort>>,
    mapped_external_port: Arc<AtomicU16>,
    lsd_service: Arc<Mutex<LsdService>>,
    lsd_packets_log: LsdPacketsLog,
    dht_queries_log: Arc<Mutex<VecDeque<(TorrentId, InfoHashV1)>>>,
    queue_manager: Mutex<QueueManager>,
    event_tx: broadcast::Sender<SwarmEvent>,
    metadata_cb: Mutex<Option<MetadataCallback>>,
    debug_log: Option<DebugLogHook>,
    debug_log_enabled: Arc<AtomicBool>,
    change_seq: Arc<AtomicU64>,
    parser_backend: Arc<dyn ParserBackend>,
    active_public_epoch: Arc<AtomicU64>,
    active_public_epoch_tx: watch::Sender<u64>,
    completed_public_epoch: Arc<AtomicU64>,
    completed_public_epoch_tx: watch::Sender<u64>,
    passive_external_ip: Arc<Mutex<bt_net::PassiveExternalIpVoter>>,
    shutdown_flag: AtomicBool,
    shutdown_tx: watch::Sender<bool>,
}

/// Thread-safe handle to a running sharded [`SessionSupervisor`].
#[derive(Clone)]
pub struct SessionHandle {
    inner: Arc<SupervisorInner>,
}

/// Top-level sharded BitTorrent session supervisor.
pub struct SessionSupervisor;

impl SessionSupervisor {
    /// Starts a new sharded session supervisor using [`SessionConfig`].
    pub async fn start_with_defaults(
        session: SessionConfig,
        clock: Arc<dyn Clock>,
        transport: Arc<dyn NetTransport>,
        disk: Arc<dyn SwarmDisk>,
        state: Arc<dyn StateStore>,
    ) -> Result<SessionHandle, CoreError> {
        Self::start(
            SessionOptions::from_session_config(session),
            clock,
            transport,
            disk,
            state,
        )
        .await
    }

    /// Starts a new sharded session supervisor with full [`SessionOptions`].
    pub async fn start(
        mut options: SessionOptions,
        clock: Arc<dyn Clock>,
        transport: Arc<dyn NetTransport>,
        disk: Arc<dyn SwarmDisk>,
        state: Arc<dyn StateStore>,
    ) -> Result<SessionHandle, CoreError> {
        options.privacy.stealth_mode = options.session.stealth_mode;
        let shard_count = options.session.swarm_shards.max(1);
        let seed = match options.rng_seed {
            Some(s) => s,
            None => {
                let mut raw = [0_u8; 8];
                getrandom::fill(&mut raw).map_err(|_| {
                    CoreError::Net(NetError::PolicyRejected(
                        "OS CSPRNG unavailable for session seed".to_owned(),
                    ))
                })?;
                u64::from_le_bytes(raw)
            }
        };
        let mut private_tracker_key_secret = [0_u8; 32];
        getrandom::fill(&mut private_tracker_key_secret).map_err(|_| {
            CoreError::Net(NetError::PolicyRejected(
                "OS CSPRNG unavailable for tracker key secret".to_owned(),
            ))
        })?;
        let mut initial_public_tracker_key_secret = [0_u8; 32];
        getrandom::fill(&mut initial_public_tracker_key_secret).map_err(|_| {
            CoreError::Net(NetError::PolicyRejected(
                "OS CSPRNG unavailable for public tracker key secret".to_owned(),
            ))
        })?;
        let mut rng = SimRng::from_seed(seed);
        let local_peer_id = PeerId(try_generate_peer_id_os(&options.privacy, false)?);

        let limiter = ConnectionLimiter::new(
            options.session.max_connections,
            options.session.max_half_open,
        );
        let blocklist = Arc::new(RwLock::new(IpBlocklist::new()));
        let index = Arc::new(RwLock::new(TorrentIndex::new()));

        let policy = transport.policy().clone();
        let is_proxy_or_i2p = matches!(
            policy,
            CompartmentPolicy::Proxy { .. }
                | CompartmentPolicy::I2pSam { .. }
                | CompartmentPolicy::Unconfigured
        );

        let tcp_listener: Option<Box<dyn TransportListener>> =
            if options.enable_tcp_listener && !is_proxy_or_i2p {
                match transport.listen_tcp(options.listen_port).await {
                    Ok(l) => Some(l),
                    Err(err) => return Err(CoreError::Net(err)),
                }
            } else {
                None
            };
        let tcp_listen_addr = tcp_listener.as_ref().and_then(|l| l.local_addr().ok());

        let udp_allowed = matches!(
            &policy,
            CompartmentPolicy::Clearnet { .. }
                | CompartmentPolicy::VpnInterface { .. }
                | CompartmentPolicy::Proxy {
                    kind: ProxyKind::Socks5,
                    udp_mode: ProxyUdpMode::Socks5UdpAssociate,
                    ..
                }
        );

        let (utp_handle, utp_join) = if options.enable_utp && udp_allowed && !is_proxy_or_i2p {
            let utp_port = if tcp_listen_addr.is_some() && options.listen_port == 0 {
                0
            } else {
                options.listen_port
            };
            let udp_sock = match transport.bind_udp(utp_port).await {
                Ok(s) => s,
                Err(NetError::InvalidEndpoint(_)) if utp_port != 0 && tcp_listen_addr.is_some() => {
                    transport.bind_udp(0).await?
                }
                Err(err) => return Err(CoreError::Net(err)),
            };
            let (h, j) = UtpSocketActor::spawn_recoverable(
                udp_sock,
                Arc::clone(&clock),
                options.utp_config.clone(),
            )
            .map_err(CoreError::Net)?;
            (Some(h), Some(j))
        } else {
            (None, None)
        };

        let mut listen_endpoints = Vec::new();
        if let Some(addr) = tcp_listen_addr {
            listen_endpoints.push(ListenEndpoint::local(1, addr));
        } else if let Some(ref utp) = utp_handle {
            listen_endpoints.push(ListenEndpoint::local(1, utp.local_addr()));
        } else if matches!(policy, CompartmentPolicy::Proxy { .. }) {
            listen_endpoints.push(ListenEndpoint::proxied(1));
        }

        let eff_port = tcp_listen_addr
            .map(|a| a.port())
            .or_else(|| utp_handle.as_ref().map(|u| u.local_addr().port()))
            .unwrap_or(options.listen_port);

        let tracker_client = Some(Arc::new(
            CompartmentTrackerClient::new(
                Arc::clone(&transport),
                options.tls.clone(),
                options.privacy.clone(),
                Arc::clone(&clock),
            )
            .with_config(options.tracker_config.clone()),
        ));

        let dht_allowed = options.enable_dht && udp_allowed;
        let dht_engine = if dht_allowed {
            let mut dcfg = options.dht_config.clone().unwrap_or_else(|| DhtConfig {
                compartment_policy: policy.clone(),
                compartment_ready: transport.is_compartment_ready(),
                stealth_mode: options.session.stealth_mode,
                ..DhtConfig::default()
            });
            dcfg.compartment_policy = policy.clone();
            dcfg.stealth_mode = options.session.stealth_mode;
            Some(Arc::new(Mutex::new(StandardDhtEngine::new_at(
                dcfg,
                None,
                clock.now_ms(),
            )?)))
        } else {
            None
        };

        let webseed_client = WebSeedClient::new(
            Arc::clone(&transport),
            options.tls.clone(),
            options.privacy.clone(),
            options.webseed_config.clone(),
        )
        .with_allow_magnet_webseeds(options.allow_magnet_webseeds);
        let vpn_nat_active =
            options.vpn_nat_pmp_enabled && matches!(policy, CompartmentPolicy::VpnInterface { .. });
        let nat_active = options.nat_enabled || vpn_nat_active;
        let initial_local_client_ip = if nat_active
            && (options.local_client_ip.is_loopback() || options.local_client_ip.is_unspecified())
        {
            crate::nat_lsd::resolve_local_client_ip_for_transport(
                &transport,
                options.local_client_ip,
            )
            .await
        } else {
            options.local_client_ip
        };
        let nat_mapper = NatMapper::new(
            Arc::clone(&transport),
            nat_active,
            options.session.stealth_mode,
            options.gateway_ip,
            initial_local_client_ip,
        )
        .with_vpn_nat_pmp(options.vpn_nat_pmp_enabled)
        .with_reply_timeout(Arc::clone(&clock), NAT_GATEWAY_REPLY_TIMEOUT_MS);
        let lsd_service = Arc::new(Mutex::new(LsdService::new(options.lsd_enabled, &mut rng)));
        let lsd_packets_log = Arc::new(Mutex::new(VecDeque::new()));
        let dht_queries_log = Arc::new(Mutex::new(VecDeque::new()));
        let rate_limiter = SessionRateLimiter::new(Arc::clone(&clock));

        let (event_tx, _) = broadcast::channel(1024);
        let (dht_cmd_tx, dht_cmd_rx) = mpsc::channel(512);
        let (lsd_cmd_tx, lsd_cmd_rx) = mpsc::channel(256);
        let (meta_notice_tx, mut meta_notice_rx) = mpsc::channel::<MetadataCompletedNotice>(256);

        let default_swarm_cfg = SwarmInitConfig {
            session: options.session.clone(),
            privacy: options.privacy.clone(),
            max_peers_per_torrent: options.max_peers_per_torrent,
            max_peers_paused: options.max_peers_paused,
            max_metadata_size: options.max_metadata_size,
            picker_config: options.picker_config.clone(),
            choke_config: options.choke_config.clone(),
            listen_endpoints,
            listen_port: eff_port,
            holepunch_enabled: options.holepunch_enabled,
            lsd_enabled: options.lsd_enabled,
            super_seeding: false,
            sequential: false,
            queue_position: 0,
            force_start: false,
            share_limit: options.default_share_limit,
            global_public_trackers: options.global_public_trackers.clone(),
            prioritize_container_headers: true,
            container_header_bytes: DEFAULT_CONTAINER_HEADER_BYTES,
            pause_on_metadata: false,
            initial_paused: false,
            initial_final_save_path: None,
            initial_quarantine_reason: None,
            initial_web_seeds_from_magnet: None,
            initial_awaiting_file_selection: false,
            initial_file_priorities: None,
            tracker_key_secret: Some(private_tracker_key_secret),
            compartment_tag: compartment_identity_tag(&policy),
            initial_unverified_upload_bits: None,
            defer_bep9_parse: false,
        };

        let parser_backend: Arc<dyn ParserBackend> = options
            .parser_backend
            .clone()
            .unwrap_or_else(|| Arc::new(InProcessParser));

        let change_seq = Arc::new(AtomicU64::new(1));
        let private_info_hashes = Arc::new(RwLock::new(std::collections::HashSet::new()));
        let active_public_epoch = Arc::new(AtomicU64::new(0));
        let (active_public_epoch_tx, active_public_epoch_rx) = watch::channel(0_u64);
        let completed_public_epoch = Arc::new(AtomicU64::new(0));
        let (completed_public_epoch_tx, _) = watch::channel(0_u64);
        let passive_external_ip = Arc::new(Mutex::new(bt_net::PassiveExternalIpVoter::default()));
        let debug_log_enabled = Arc::new(AtomicBool::new(options.debug_log.is_some()));
        let mut shards = Vec::with_capacity(shard_count);
        let mut shard_joins = Vec::with_capacity(shard_count);
        for shard_idx in 0..shard_count {
            let env = ShardEnv {
                shard_idx,
                local_peer_id,
                default_config: default_swarm_cfg.clone(),
                outbound_transport: options.outbound_transport,
                clock: Arc::clone(&clock),
                transport: Arc::clone(&transport),
                utp_handle: utp_handle.clone(),
                disk: Arc::clone(&disk),
                state: Arc::clone(&state),
                tracker_client: tracker_client.clone(),
                dht_cmd_tx: Some(dht_cmd_tx.clone()),
                dht_engine: dht_engine.clone(),
                private_info_hashes: Arc::clone(&private_info_hashes),
                lsd_cmd_tx: Some(lsd_cmd_tx.clone()),
                webseed_client: webseed_client.clone(),
                event_tx: event_tx.clone(),
                metadata_notice_tx: meta_notice_tx.clone(),
                limiter: Arc::clone(&limiter),
                rate_limiter: Arc::clone(&rate_limiter),
                blocklist: Arc::clone(&blocklist),
                debug_log: options.debug_log.clone(),
                debug_log_enabled: Arc::clone(&debug_log_enabled),
                change_seq: Arc::clone(&change_seq),
                parser_backend: Arc::clone(&parser_backend),
                index: Arc::clone(&index),
                active_public_epoch: Arc::clone(&active_public_epoch),
                active_public_epoch_rx: active_public_epoch_rx.clone(),
                initial_public_tracker_key_secret,
                passive_external_ip: Arc::clone(&passive_external_ip),
            };
            let (tx, join) = SwarmShard::spawn(env);
            shards.push(tx);
            shard_joins.push(join);
        }

        let queue_manager =
            QueueManager::new(options.queue_config.clone(), options.default_share_limit);

        let (shutdown_tx, _) = watch::channel(false);
        let debug_log = options.debug_log.clone();
        let inner = Arc::new(SupervisorInner {
            options: options.clone(),
            local_peer_id,
            clock: Arc::clone(&clock),
            transport: Arc::clone(&transport),
            disk: Arc::clone(&disk),
            state,
            index,
            shards,
            shard_joins: Mutex::new(shard_joins),
            supervisor_tasks: Mutex::new(Vec::new()),
            default_swarm_cfg,
            limiter,
            rate_limiter,
            blocklist,
            tcp_listen_addr: Mutex::new(tcp_listen_addr),
            tcp_listener_state: AtomicU8::new(if tcp_listener.is_some() {
                SOCKET_BOUND
            } else {
                SOCKET_DISABLED
            }),
            dht_socket_state: AtomicU8::new(SOCKET_DISABLED),
            utp_handle,
            utp_join: Mutex::new(utp_join),
            tracker_client,
            webseed_client,
            dht_cmd_tx: dht_cmd_tx.clone(),
            dht_engine: dht_engine.clone(),
            private_info_hashes,
            nat_mapper,
            nat_mappings: Mutex::new(Vec::new()),
            mapped_external_port: Arc::new(AtomicU16::new(0)),
            lsd_service,
            lsd_packets_log,
            dht_queries_log,
            queue_manager: Mutex::new(queue_manager),
            event_tx,
            metadata_cb: Mutex::new(None),
            debug_log: debug_log.clone(),
            debug_log_enabled,
            change_seq,
            parser_backend,
            active_public_epoch,
            active_public_epoch_tx,
            completed_public_epoch,
            completed_public_epoch_tx,
            passive_external_ip,
            shutdown_flag: AtomicBool::new(false),
            shutdown_tx,
        });

        let handle = SessionHandle {
            inner: Arc::clone(&inner),
        };

        // Spawn metadata callback dispatcher (outside all shard locks so callbacks can call back into the session safely).
        {
            let h_cb = handle.clone();
            let mut shutdown_rx = h_cb.inner.shutdown_tx.subscribe();
            let jh = tokio::spawn(async move {
                loop {
                    let notice = tokio::select! {
                        biased;
                        () = wait_shutdown(&mut shutdown_rx) => break,
                        n = meta_notice_rx.recv() => match n {
                            Some(n) => n,
                            None => break,
                        },
                    };
                    let cb_opt = h_cb.inner.metadata_cb.lock().clone();
                    if let Some(cb) = cb_opt {
                        cb(&h_cb, notice.id, &notice.metainfo);
                    }
                }
            });
            inner.supervisor_tasks.lock().push(jh);
        }

        // Spawn DHT actor task (compartment-isolated + `private=1` fail-closed).
        let dht_sock: Option<Box<dyn TransportDatagram>> =
            if options.enable_dht_socket && dht_engine.is_some() {
                match transport.bind_udp(0).await {
                    Ok(s) => Some(s),
                    Err(err) => {
                        emit_debug_gated(debug_log.as_ref(), &inner.debug_log_enabled, || {
                            format!("session dht bind_udp failed: {err}")
                        });
                        None
                    }
                }
            } else {
                None
            };
        let dht_sock_bound = dht_sock.is_some();
        if dht_sock_bound {
            inner
                .dht_socket_state
                .store(SOCKET_BOUND, Ordering::Release);
        }
        {
            let jh = tokio::spawn(run_dht_loop(handle.clone(), dht_cmd_rx, dht_sock));
            inner.supervisor_tasks.lock().push(jh);
        }

        emit_debug_gated(debug_log.as_ref(), &inner.debug_log_enabled, || {
            format!(
                "session started policy={} tcp_listen={:?} utp_listen={:?} enable_dht={} dht_sock={} mse={:?}",
                policy_summary(&policy),
                tcp_listen_addr,
                inner.utp_handle.as_ref().map(UtpActorHandle::local_addr),
                dht_engine.is_some(),
                dht_sock_bound,
                options.session.mse_policy,
            )
        });

        // Spawn Clearnet-only opt-in LSD actor task.
        {
            let h_lsd = handle.clone();
            let jh = tokio::spawn(run_lsd_loop(h_lsd, lsd_cmd_rx, eff_port));
            inner.supervisor_tasks.lock().push(jh);
        }

        // Spawn inbound TCP accept loop.
        if let Some(listener) = tcp_listener {
            let h_tcp = handle.clone();
            let jh = tokio::spawn(run_tcp_accept_loop(h_tcp, listener));
            inner.supervisor_tasks.lock().push(jh);
        }

        // Spawn inbound uTP accept loop and the task that re-opens the uTP socket after a teardown.
        if let Some(ref utp) = inner.utp_handle {
            let jh = tokio::spawn(run_utp_accept_loop(handle.clone(), utp.clone()));
            inner.supervisor_tasks.lock().push(jh);
            let jh = tokio::spawn(run_utp_socket_recovery(handle.clone(), utp.clone()));
            inner.supervisor_tasks.lock().push(jh);
        }

        // Spawn compartment epoch watcher rotating public torrent and DHT identities on exit changes.
        if let Some(epoch_rx) = inner.transport.subscribe_compartment_epoch() {
            let jh = tokio::spawn(run_compartment_epoch_watcher(handle.clone(), epoch_rx));
            inner.supervisor_tasks.lock().push(jh);
        }

        // Spawn opt-in VPN tunnel NAT-PMP/PCP lease-renewal loop (`VpnInterface` only).
        if vpn_nat_active && eff_port > 0 {
            let h_nat = handle.clone();
            let jh = tokio::spawn(async move {
                let mut shutdown_rx = h_nat.inner.shutdown_tx.subscribe();
                let mut rng = SimRng::from_seed(seed ^ 0x5650_4E50);
                let mut last_announced_port: u16 = eff_port;
                loop {
                    if *shutdown_rx.borrow() || h_nat.inner.shutdown_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let mut mapper = h_nat.inner.nat_mapper.clone();
                    let resolved_ip = crate::nat_lsd::resolve_local_client_ip_for_transport(
                        &h_nat.inner.transport,
                        mapper.local_client_ip(),
                    )
                    .await;
                    mapper.set_local_client_ip(resolved_ip);
                    let ext_port = match mapper
                        .map_vpn_tunnel_tcp_and_udp(eff_port, 60, &mut rng)
                        .await
                    {
                        Ok(mapped) => {
                            let port = mapped.first().map_or(0, |m| m.external_port);
                            h_nat
                                .inner
                                .mapped_external_port
                                .store(port, Ordering::Release);
                            *h_nat.inner.nat_mappings.lock() = mapped;
                            port
                        }
                        Err(_) => {
                            h_nat.inner.mapped_external_port.store(0, Ordering::Release);
                            0
                        }
                    };
                    let target_port = if ext_port > 0 { ext_port } else { eff_port };
                    if target_port != last_announced_port {
                        last_announced_port = target_port;
                        for shard in &h_nat.inner.shards {
                            let _ = shard
                                .send(ShardCmd::UpdateExternalPort { port: target_port })
                                .await;
                        }
                    }
                    tokio::select! {
                        biased;
                        () = wait_shutdown(&mut shutdown_rx) => break,
                        () = h_nat.inner.clock.sleep_ms(45_000) => {}
                        () = tokio::time::sleep(std::time::Duration::from_secs(45)) => {}
                    }
                }
            });
            inner.supervisor_tasks.lock().push(jh);
        }

        Ok(handle)
    }
}

impl SessionHandle {
    /// Registers a synchronous callback invoked when BEP 9 metadata completes.
    pub fn set_metadata_callback(&self, cb: MetadataCallback) {
        *self.inner.metadata_cb.lock() = Some(cb);
    }

    /// Returns the local 20-byte `PeerId` used by this session.
    #[must_use]
    pub fn local_peer_id(&self) -> PeerId {
        self.inner.local_peer_id
    }

    /// Returns the DHT engine's 20-byte node ID if DHT is enabled for this session.
    #[must_use]
    pub fn dht_node_id(&self) -> Option<DhtNodeId> {
        self.inner.dht_engine.as_ref().map(|d| d.lock().node_id())
    }

    /// Returns the bound TCP listener socket address, if active. `None` while the listener is
    /// torn down and waiting to be re-opened.
    #[must_use]
    pub fn tcp_listen_addr(&self) -> Option<SocketAddr> {
        *self.inner.tcp_listen_addr.lock()
    }

    /// Returns the bound uTP UDP socket address, if active. `None` while the socket is torn down
    /// and waiting to be re-opened.
    #[must_use]
    pub fn utp_listen_addr(&self) -> Option<SocketAddr> {
        self.inner
            .utp_handle
            .as_ref()
            .filter(|utp| utp.is_socket_up())
            .map(UtpActorHandle::local_addr)
    }

    /// Returns the bind state of the TCP listener, the uTP socket and the DHT socket.
    #[must_use]
    pub fn socket_status(&self) -> SessionSocketStatus {
        let utp = match self.inner.utp_handle {
            None => SessionSocketState::Disabled,
            Some(ref utp) if utp.is_socket_up() => SessionSocketState::Bound,
            Some(_) => SessionSocketState::Down,
        };
        SessionSocketStatus {
            tcp_listener: SessionSocketState::from_raw(
                self.inner.tcp_listener_state.load(Ordering::Acquire),
            ),
            utp,
            dht: SessionSocketState::from_raw(self.inner.dht_socket_state.load(Ordering::Acquire)),
        }
    }

    /// Returns the monotonic session state mutation sequence number.
    #[must_use]
    pub fn change_seq(&self) -> u64 {
        self.inner.change_seq.load(Ordering::Acquire)
    }

    /// Enables or disables runtime debug log emission across all swarm shards.
    pub fn set_debug_log_enabled(&self, enabled: bool) {
        self.inner
            .debug_log_enabled
            .store(enabled, Ordering::Release);
    }

    /// Returns whether runtime debug log emission is currently enabled.
    #[must_use]
    pub fn is_debug_log_enabled(&self) -> bool {
        self.inner.debug_log.is_some() && self.inner.debug_log_enabled.load(Ordering::Acquire)
    }

    /// Subscribes to [`SwarmEvent`] notifications.
    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<SwarmEvent> {
        self.inner.event_tx.subscribe()
    }

    /// Returns `(active_connections, half_open)` symmetric global counts.
    #[must_use]
    pub fn connection_counts(&self) -> (usize, usize) {
        (
            self.inner.limiter.active_connections(),
            self.inner.limiter.half_open(),
        )
    }

    /// Blocks a single IP address across inbound/outbound connections and PEX.
    pub fn block_ip(&self, ip: IpAddr) {
        self.inner.blocklist.write().add_ip(ip);
    }

    /// Blocks a CIDR prefix across inbound/outbound connections.
    pub fn block_cidr(&self, addr: IpAddr, prefix: u8) -> Result<(), CoreError> {
        Ok(self.inner.blocklist.write().add_cidr(addr, prefix)?)
    }

    /// Adds a `.torrent` metainfo swarm synchronously into the index and asynchronously into its shard.
    pub async fn add_torrent(
        &self,
        id: TorrentId,
        save_path: impl Into<String>,
        metainfo: TorrentMetainfo,
        initial_peers: Vec<(SocketAddr, PeerSource)>,
        config_override: Option<SwarmInitConfig>,
    ) -> Result<(), CoreError> {
        self.add_torrent_with_resume(
            id,
            save_path,
            metainfo,
            None,
            initial_peers,
            config_override,
        )
        .await
    }

    /// Adds a `.torrent` metainfo swarm with an optional initial fastresume record.
    pub async fn add_torrent_with_resume(
        &self,
        id: TorrentId,
        save_path: impl Into<String>,
        metainfo: TorrentMetainfo,
        resume: Option<bt_state::TorrentResumeRecord>,
        initial_peers: Vec<(SocketAddr, PeerSource)>,
        config_override: Option<SwarmInitConfig>,
    ) -> Result<(), CoreError> {
        self.add_torrent_with_resume_paused(
            id,
            save_path,
            metainfo,
            resume,
            initial_peers,
            config_override,
            false,
        )
        .await
    }

    /// Adds a `.torrent` metainfo swarm with an atomic `initial_paused` flag enforced before any tracker/peer I/O.
    #[allow(clippy::too_many_arguments)]
    pub async fn add_torrent_with_resume_paused(
        &self,
        id: TorrentId,
        save_path: impl Into<String>,
        metainfo: TorrentMetainfo,
        resume: Option<bt_state::TorrentResumeRecord>,
        initial_peers: Vec<(SocketAddr, PeerSource)>,
        config_override: Option<SwarmInitConfig>,
        initial_paused: bool,
    ) -> Result<(), CoreError> {
        if metainfo.is_private {
            let keys = crate::shard::info_hashes_v1_keys(&metainfo.info_hashes);
            {
                let mut set = self.inner.private_info_hashes.write();
                for &ih in &keys {
                    set.insert(ih);
                }
            }
            if let Some(ref dht) = self.inner.dht_engine {
                let mut guard = dht.lock();
                for &ih in &keys {
                    guard.mark_private(ih);
                }
            }
        }
        let start_paused = initial_paused
            || resume.as_ref().is_some_and(|r| r.paused)
            || config_override
                .as_ref()
                .is_some_and(|c| c.initial_awaiting_file_selection);
        let entry = {
            let mut idx = self.inner.index.write();
            idx.insert_with_inbound(
                id,
                metainfo.info_hashes,
                self.inner.shards.len(),
                !start_paused,
            )?
        };
        let (tx, rx) = oneshot::channel();
        let shard = self
            .inner
            .shards
            .get(entry.shard_idx)
            .ok_or(CoreError::UnknownTorrent(id))?;
        if shard
            .send(ShardCmd::AddMetainfo {
                id,
                generation: entry.generation,
                save_path: save_path.into(),
                metainfo: Box::new(metainfo),
                resume: resume.map(Box::new),
                initial_peers,
                config_override: config_override.map(Box::new),
                initial_paused,
                reply: Some(tx),
            })
            .await
            .is_err()
        {
            self.inner.index.write().remove(id);
            return Err(CoreError::UnknownTorrent(id));
        }
        match rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                self.inner.index.write().remove(id);
                Err(e)
            }
            Err(_) => {
                self.inner.index.write().remove(id);
                Err(CoreError::UnknownTorrent(id))
            }
        }
    }

    /// Adds a BEP 9/52 magnet URI swarm and awaits shard registration.
    pub async fn add_magnet(
        &self,
        id: TorrentId,
        save_path: impl Into<String>,
        magnet: MagnetUri,
        config_override: Option<SwarmInitConfig>,
    ) -> Result<(), CoreError> {
        self.add_magnet_paused(id, save_path, magnet, config_override, false)
            .await
    }

    /// Adds a BEP 9/52 magnet URI swarm with atomic `initial_paused` enforcement before any tracker/peer I/O.
    pub async fn add_magnet_paused(
        &self,
        id: TorrentId,
        save_path: impl Into<String>,
        magnet: MagnetUri,
        config_override: Option<SwarmInitConfig>,
        initial_paused: bool,
    ) -> Result<(), CoreError> {
        let start_paused = initial_paused
            || config_override
                .as_ref()
                .is_some_and(|c| c.initial_awaiting_file_selection);
        let entry = {
            let mut idx = self.inner.index.write();
            idx.insert_with_inbound(
                id,
                magnet.info_hashes,
                self.inner.shards.len(),
                !start_paused,
            )?
        };
        let (tx, rx) = oneshot::channel();
        let shard = self
            .inner
            .shards
            .get(entry.shard_idx)
            .ok_or(CoreError::UnknownTorrent(id))?;
        if shard
            .send(ShardCmd::AddMagnet {
                id,
                generation: entry.generation,
                save_path: save_path.into(),
                magnet: Box::new(magnet),
                config_override: config_override.map(Box::new),
                initial_paused,
                reply: Some(tx),
            })
            .await
            .is_err()
        {
            self.inner.index.write().remove(id);
            return Err(CoreError::UnknownTorrent(id));
        }
        match rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                self.inner.index.write().remove(id);
                Err(e)
            }
            Err(_) => {
                self.inner.index.write().remove(id);
                Err(CoreError::UnknownTorrent(id))
            }
        }
    }

    /// Synchronously (non-blocking) queues a magnet add via bounded `try_send` so metadata callbacks can enqueue safely.
    pub fn add_magnet_now(
        &self,
        id: TorrentId,
        save_path: impl Into<String>,
        magnet: MagnetUri,
        config_override: Option<SwarmInitConfig>,
    ) -> Result<(), CoreError> {
        let start_paused = config_override
            .as_ref()
            .is_some_and(|c| c.initial_awaiting_file_selection);
        let entry = {
            let mut idx = self.inner.index.write();
            idx.insert_with_inbound(
                id,
                magnet.info_hashes,
                self.inner.shards.len(),
                !start_paused,
            )?
        };
        let Some(shard) = self.inner.shards.get(entry.shard_idx) else {
            self.inner.index.write().remove(id);
            return Err(CoreError::UnknownTorrent(id));
        };
        if shard
            .try_send(ShardCmd::AddMagnet {
                id,
                generation: entry.generation,
                save_path: save_path.into(),
                magnet: Box::new(magnet),
                config_override: config_override.map(Box::new),
                initial_paused: false,
                reply: None,
            })
            .is_err()
        {
            self.inner.index.write().remove(id);
            return Err(CoreError::UnknownTorrent(id));
        }
        Ok(())
    }

    /// Synchronously (non-blocking) removes a torrent from `TorrentIndex` and queues FIFO
    /// shard removal (safe for re-entrant removal inside a metadata callback).
    pub fn remove_torrent_now(&self, id: TorrentId, delete_files: bool) -> Result<(), CoreError> {
        let entry = self
            .inner
            .index
            .write()
            .remove(id)
            .ok_or(CoreError::UnknownTorrent(id))?;
        self.inner.rate_limiter.remove_torrent(id);
        let shard = self
            .inner
            .shards
            .get(entry.shard_idx)
            .ok_or(CoreError::UnknownTorrent(id))?;
        let cmd = ShardCmd::RemoveTorrent {
            id,
            expected_generation: Some(entry.generation),
            delete_files,
            reply: None,
        };
        match shard.try_send(cmd) {
            Ok(()) => Ok(()),
            Err(tokio::sync::mpsc::error::TrySendError::Full(cmd)) => {
                let shard_cl = shard.clone();
                tokio::spawn(async move {
                    let _ = shard_cl.send(cmd).await;
                });
                Ok(())
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                Err(CoreError::UnknownTorrent(id))
            }
        }
    }

    /// Returns the session's three-tier [`SessionRateLimiter`].
    #[must_use]
    pub fn rate_limiter(&self) -> &Arc<SessionRateLimiter> {
        &self.inner.rate_limiter
    }

    /// Wires the automation layer's bandwidth limits and weekly alt-speed schedule to this
    /// session's data-plane rate limiter. This is the single production path by which global
    /// limits reach peers, uTP and web seeds; hosts call it once at start-up.
    ///
    /// The limiter is attached immediately with the current week-minute, so every later
    /// `set_scheduler` / `toggle_alt_speed` on `automation` takes effect at once. A supervisor
    /// task then re-evaluates the schedule at each minute boundary, so crossing a schedule
    /// boundary switches the limits without any API call. The task stops on session shutdown.
    ///
    /// `unix_now` supplies wall-clock seconds since the Unix epoch (production:
    /// [`crate::automation::system_unix_seconds_source`]). The schedule is evaluated in UTC; see
    /// [`AltSpeedScheduler::week_minute_at_unix_secs`]. The wait between evaluations runs on the
    /// session clock.
    pub fn attach_bandwidth_automation(
        &self,
        automation: Arc<AutomationManager>,
        unix_now: UnixSecondsSource,
    ) {
        let now_secs = unix_now();
        automation.attach_rate_limiter(
            Arc::clone(&self.inner.rate_limiter),
            AltSpeedScheduler::week_minute_at_unix_secs(now_secs),
        );
        let clock = Arc::clone(&self.inner.clock);
        let mut shutdown_rx = self.inner.shutdown_tx.subscribe();
        let jh = tokio::spawn(async move {
            loop {
                // Sleep to the next minute boundary (never less than a second, so a wall clock
                // that is stepped backwards cannot spin this loop).
                let secs_into_minute = unix_now() % 60;
                let wait_ms = 60_u64
                    .saturating_sub(secs_into_minute)
                    .max(1)
                    .saturating_mul(1_000);
                tokio::select! {
                    biased;
                    () = wait_shutdown(&mut shutdown_rx) => break,
                    () = clock.sleep_ms(wait_ms) => {}
                }
                automation
                    .sync_rate_limiter(AltSpeedScheduler::week_minute_at_unix_secs(unix_now()));
            }
        });
        self.inner.supervisor_tasks.lock().push(jh);
    }

    /// Configures per-torrent download/upload ceilings in bytes/sec (`0` = unlimited).
    pub fn set_torrent_rate_limits_bps(&self, id: TorrentId, dl_bps: u64, ul_bps: u64) {
        self.inner
            .rate_limiter
            .set_torrent_limits_bps(id, dl_bps, ul_bps);
    }

    /// Configures per-peer download/upload ceilings in bytes/sec (`0` = unlimited).
    pub fn set_peer_rate_limits_bps(
        &self,
        id: TorrentId,
        peer_key: PeerKey,
        dl_bps: u64,
        ul_bps: u64,
    ) {
        self.inner
            .rate_limiter
            .set_peer_limits_bps(id, peer_key, dl_bps, ul_bps);
    }

    /// Asynchronously removes a torrent from both `TorrentIndex` and its owning shard.
    pub async fn remove_torrent(&self, id: TorrentId, delete_files: bool) -> Result<(), CoreError> {
        let entry = self
            .inner
            .index
            .write()
            .remove(id)
            .ok_or(CoreError::UnknownTorrent(id))?;
        let shard = self
            .inner
            .shards
            .get(entry.shard_idx)
            .ok_or(CoreError::UnknownTorrent(id))?;
        let (tx, rx) = oneshot::channel();
        shard
            .send(ShardCmd::RemoveTorrent {
                id,
                expected_generation: Some(entry.generation),
                delete_files,
                reply: Some(tx),
            })
            .await
            .map_err(|_| CoreError::UnknownTorrent(id))?;
        rx.await.map_err(|_| CoreError::UnknownTorrent(id))?
    }

    /// Pauses a torrent by `TorrentId`.
    pub async fn pause_torrent(&self, id: TorrentId) -> Result<(), CoreError> {
        let entry = self.lookup_by_id(id).ok_or(CoreError::UnknownTorrent(id))?;
        let shard = self
            .inner
            .shards
            .get(entry.shard_idx)
            .ok_or(CoreError::UnknownTorrent(id))?;
        let (tx, rx) = oneshot::channel();
        shard
            .send(ShardCmd::PauseTorrent {
                id,
                reply: Some(tx),
            })
            .await
            .map_err(|_| CoreError::UnknownTorrent(id))?;
        rx.await.map_err(|_| CoreError::UnknownTorrent(id))?
    }

    /// Returns the shared disk engine used by this session (for permit-free reads).
    #[must_use]
    pub fn disk(&self) -> Arc<dyn SwarmDisk> {
        Arc::clone(&self.inner.disk)
    }

    /// Reads an arbitrary byte slice directly via permit-free [`bt_disk::DiskEngine::read_block`].
    pub async fn read_torrent_slice(
        &self,
        id: TorrentId,
        piece: u32,
        begin: u32,
        length: u32,
    ) -> Result<Vec<u8>, CoreError> {
        Ok(read_disk_torrent_slice(&*self.inner.disk, id, piece, begin, length).await?)
    }

    /// Resumes a paused torrent by `TorrentId`.
    pub async fn resume_torrent(&self, id: TorrentId) -> Result<(), CoreError> {
        let entry = self.lookup_by_id(id).ok_or(CoreError::UnknownTorrent(id))?;
        let shard = self
            .inner
            .shards
            .get(entry.shard_idx)
            .ok_or(CoreError::UnknownTorrent(id))?;
        let (tx, rx) = oneshot::channel();
        shard
            .send(ShardCmd::ResumeTorrent {
                id,
                reply: Some(tx),
            })
            .await
            .map_err(|_| CoreError::UnknownTorrent(id))?;
        rx.await.map_err(|_| CoreError::UnknownTorrent(id))?
    }

    /// Triggers full on-disk verification (`recheck`) for torrent `id`.
    pub async fn recheck_torrent(&self, id: TorrentId) -> Result<(), CoreError> {
        let entry = self.lookup_by_id(id).ok_or(CoreError::UnknownTorrent(id))?;
        let shard = self
            .inner
            .shards
            .get(entry.shard_idx)
            .ok_or(CoreError::UnknownTorrent(id))?;
        let (tx, rx) = oneshot::channel();
        shard
            .send(ShardCmd::RecheckTorrent { id, reply: tx })
            .await
            .map_err(|_| CoreError::UnknownTorrent(id))?;
        rx.await.map_err(|_| CoreError::UnknownTorrent(id))?
    }

    /// Enables or disables explicit sequential piece picking for torrent `id`.
    pub async fn set_sequential(&self, id: TorrentId, sequential: bool) -> Result<(), CoreError> {
        let entry = self.lookup_by_id(id).ok_or(CoreError::UnknownTorrent(id))?;
        let shard = self
            .inner
            .shards
            .get(entry.shard_idx)
            .ok_or(CoreError::UnknownTorrent(id))?;
        let (tx, rx) = oneshot::channel();
        shard
            .send(ShardCmd::SetSequential {
                id,
                sequential,
                reply: tx,
            })
            .await
            .map_err(|_| CoreError::UnknownTorrent(id))?;
        rx.await.map_err(|_| CoreError::UnknownTorrent(id))?
    }

    /// Returns the default [`SwarmInitConfig`] used by this session's shards.
    #[must_use]
    pub fn default_swarm_config(&self) -> SwarmInitConfig {
        self.inner.default_swarm_cfg.clone()
    }

    /// Returns the externally mapped tunnel port if VPN NAT-PMP/PCP forwarding is active.
    #[must_use]
    pub fn mapped_external_port(&self) -> Option<u16> {
        let port = self.inner.mapped_external_port.load(Ordering::Acquire);
        (port > 0).then_some(port)
    }

    /// Returns `true` when VPN NAT-PMP/PCP forwarding is enabled for this session's VPN compartment.
    #[must_use]
    pub fn is_vpn_nat_pmp_enabled(&self) -> bool {
        self.inner.options.vpn_nat_pmp_enabled
            && matches!(
                self.inner.transport.policy(),
                CompartmentPolicy::VpnInterface { .. }
            )
    }

    /// Returns a handle to the session's persistent [`StateStore`].
    #[must_use]
    pub fn state(&self) -> Arc<dyn StateStore> {
        Arc::clone(&self.inner.state)
    }

    /// Returns the configured [`ParserBackend`] used by shards and API intake.
    #[must_use]
    pub fn parser_backend(&self) -> Arc<dyn ParserBackend> {
        Arc::clone(&self.inner.parser_backend)
    }

    /// Updates selected files for `id` (e.g. after magnet metadata preview) and optionally resumes.
    pub async fn set_selected_files(
        &self,
        id: TorrentId,
        selected_indices: Vec<usize>,
        resume: bool,
    ) -> Result<(), CoreError> {
        let entry = self.lookup_by_id(id).ok_or(CoreError::UnknownTorrent(id))?;
        let shard = self
            .inner
            .shards
            .get(entry.shard_idx)
            .ok_or(CoreError::UnknownTorrent(id))?;
        let (tx, rx) = oneshot::channel();
        shard
            .send(ShardCmd::SetSelectedFiles {
                id,
                selected_indices,
                resume,
                reply: tx,
            })
            .await
            .map_err(|_| CoreError::UnknownTorrent(id))?;
        rx.await.map_err(|_| CoreError::UnknownTorrent(id))?
    }

    /// Clears a quarantine flag on `id` and promotes staged files to their final destination if pending.
    pub async fn release_quarantine(&self, id: TorrentId) -> Result<(), CoreError> {
        let entry = self.lookup_by_id(id).ok_or(CoreError::UnknownTorrent(id))?;
        let shard = self
            .inner
            .shards
            .get(entry.shard_idx)
            .ok_or(CoreError::UnknownTorrent(id))?;
        let (tx, rx) = oneshot::channel();
        shard
            .send(ShardCmd::ReleaseQuarantine { id, reply: tx })
            .await
            .map_err(|_| CoreError::UnknownTorrent(id))?;
        rx.await.map_err(|_| CoreError::UnknownTorrent(id))?
    }

    /// Atomically relocates storage for `id` to `new_save_path` via `DiskEngine::move_storage`
    /// and updates the swarm's canonical `save_path` on success.
    pub async fn move_storage(
        &self,
        id: TorrentId,
        new_save_path: impl Into<String>,
    ) -> Result<(), CoreError> {
        let entry = self.lookup_by_id(id).ok_or(CoreError::UnknownTorrent(id))?;
        let shard = self
            .inner
            .shards
            .get(entry.shard_idx)
            .ok_or(CoreError::UnknownTorrent(id))?;
        let (tx, rx) = oneshot::channel();
        shard
            .send(ShardCmd::MoveStorage {
                id,
                new_save_path: new_save_path.into(),
                reply: tx,
            })
            .await
            .map_err(|_| CoreError::UnknownTorrent(id))?;
        rx.await.map_err(|_| CoreError::UnknownTorrent(id))?
    }

    /// Rebinds `id`'s `save_path` and disk storage layout after an out-of-band cluster relocation.
    pub async fn rebind_torrent_save_path(
        &self,
        id: TorrentId,
        new_save_path: impl Into<String>,
    ) -> Result<(), CoreError> {
        let entry = self.lookup_by_id(id).ok_or(CoreError::UnknownTorrent(id))?;
        let shard = self
            .inner
            .shards
            .get(entry.shard_idx)
            .ok_or(CoreError::UnknownTorrent(id))?;
        let (tx, rx) = oneshot::channel();
        shard
            .send(ShardCmd::RebindSavePath {
                id,
                new_save_path: new_save_path.into(),
                reply: tx,
            })
            .await
            .map_err(|_| CoreError::UnknownTorrent(id))?;
        rx.await.map_err(|_| CoreError::UnknownTorrent(id))?
    }

    /// Returns geometry and container-header pieces for streaming/API inspection.
    pub async fn torrent_stream_info(&self, id: TorrentId) -> Option<TorrentStreamInfo> {
        let entry = self.lookup_by_id(id)?;
        let shard = self.inner.shards.get(entry.shard_idx)?;
        let (tx, rx) = oneshot::channel();
        shard
            .send(ShardCmd::GetStreamInfo { id, reply: tx })
            .await
            .ok()?;
        rx.await.ok().flatten()
    }

    /// Returns aggregated tracker endpoint snapshots for torrent `id`.
    pub async fn torrent_trackers(
        &self,
        id: TorrentId,
    ) -> Option<Vec<bt_tracker::TrackerStatusSnapshot>> {
        let entry = self.lookup_by_id(id)?;
        let shard = self.inner.shards.get(entry.shard_idx)?;
        let (tx, rx) = oneshot::channel();
        shard
            .send(ShardCmd::GetTrackers { id, reply: tx })
            .await
            .ok()?;
        rx.await.ok().flatten()
    }

    /// Collects aggregated tracker endpoint snapshots across all torrents concurrently
    /// across all shards (`L8` bulk RPC helper avoiding N+1 per-torrent shard calls).
    pub async fn list_all_torrent_trackers(
        &self,
    ) -> HashMap<TorrentId, Vec<bt_tracker::TrackerStatusSnapshot>> {
        let mut rxs = Vec::with_capacity(self.inner.shards.len());
        for shard in &self.inner.shards {
            let (tx, rx) = oneshot::channel();
            if shard
                .send(ShardCmd::CollectAllTrackers { reply: tx })
                .await
                .is_ok()
            {
                rxs.push(rx);
            }
        }
        let mut all = HashMap::new();
        for rx in rxs {
            if let Ok(entries) = rx.await {
                for (id, snaps) in entries {
                    all.insert(id, snaps);
                }
            }
        }
        all
    }

    /// Applies a tracker batch operation (or dry-run preview) to torrent `id` inside its shard,
    /// returning a passkey-masked before/after preview.
    pub async fn apply_tracker_batch_op(
        &self,
        id: TorrentId,
        op: TrackerBatchOperation,
        dry_run: bool,
    ) -> Result<TrackerBatchChangePreview, CoreError> {
        let entry = self.lookup_by_id(id).ok_or(CoreError::UnknownTorrent(id))?;
        let shard = self
            .inner
            .shards
            .get(entry.shard_idx)
            .ok_or(CoreError::UnknownTorrent(id))?;
        let (tx, rx) = oneshot::channel();
        shard
            .send(ShardCmd::ApplyTrackerBatchOp {
                id,
                op,
                dry_run,
                reply: tx,
            })
            .await
            .map_err(|_| CoreError::UnknownTorrent(id))?;
        rx.await.map_err(|_| CoreError::UnknownTorrent(id))?
    }

    /// Applies a matching per-tracker-domain policy (share limit and/or bandwidth caps) to `id`.
    pub async fn apply_tracker_domain_policy(
        &self,
        id: TorrentId,
        policy: &TrackerDomainPolicy,
    ) -> Result<(), CoreError> {
        if let Some(share_limit) = policy.share_limit {
            self.set_share_limit(id, Some(share_limit)).await?;
        }
        if policy.download_limit_bps.is_some() || policy.upload_limit_bps.is_some() {
            let current = self.rate_limiter().torrent_limits(id);
            let dl_bps = policy
                .download_limit_bps
                .unwrap_or_else(|| current.dl.rate_bps());
            let ul_bps = policy
                .upload_limit_bps
                .unwrap_or_else(|| current.ul.rate_bps());
            self.rate_limiter()
                .set_torrent_limits_bps(id, dl_bps, ul_bps);
        }
        Ok(())
    }

    /// Updates the per-torrent seeding share-limit policy for torrent `id`.
    pub async fn set_share_limit(
        &self,
        id: TorrentId,
        policy: Option<ShareLimitPolicy>,
    ) -> Result<(), CoreError> {
        let entry = self.lookup_by_id(id).ok_or(CoreError::UnknownTorrent(id))?;
        let shard = self
            .inner
            .shards
            .get(entry.shard_idx)
            .ok_or(CoreError::UnknownTorrent(id))?;
        let (tx, rx) = oneshot::channel();
        shard
            .send(ShardCmd::SetShareLimit {
                id,
                policy,
                reply: tx,
            })
            .await
            .map_err(|_| CoreError::UnknownTorrent(id))?;
        rx.await.map_err(|_| CoreError::UnknownTorrent(id))?
    }

    /// Returns `true` if `piece` has passed verification in `id`.
    pub async fn has_piece(&self, id: TorrentId, piece: u32) -> Result<bool, CoreError> {
        let entry = self.lookup_by_id(id).ok_or(CoreError::UnknownTorrent(id))?;
        let shard = self
            .inner
            .shards
            .get(entry.shard_idx)
            .ok_or(CoreError::UnknownTorrent(id))?;
        let (tx, rx) = oneshot::channel();
        shard
            .send(ShardCmd::HasPiece {
                id,
                piece,
                reply: tx,
            })
            .await
            .map_err(|_| CoreError::UnknownTorrent(id))?;
        rx.await.map_err(|_| CoreError::UnknownTorrent(id))?
    }

    /// Injects discovered peer endpoints into `id`'s swarm.
    pub async fn add_peers(
        &self,
        id: TorrentId,
        addrs: Vec<SocketAddr>,
        source: PeerSource,
    ) -> Result<(), CoreError> {
        let entry = self.lookup_by_id(id).ok_or(CoreError::UnknownTorrent(id))?;
        let shard = self
            .inner
            .shards
            .get(entry.shard_idx)
            .ok_or(CoreError::UnknownTorrent(id))?;
        shard
            .send(ShardCmd::AddDiscoveredPeers {
                id,
                expected_generation: Some(entry.generation),
                addrs,
                source,
            })
            .await
            .map_err(|_| CoreError::UnknownTorrent(id))
    }

    /// Sets a streaming deadline on `piece`.
    pub async fn set_piece_deadline(
        &self,
        id: TorrentId,
        piece: u32,
        deadline_ms: u64,
    ) -> Result<(), CoreError> {
        let entry = self.lookup_by_id(id).ok_or(CoreError::UnknownTorrent(id))?;
        let shard = self
            .inner
            .shards
            .get(entry.shard_idx)
            .ok_or(CoreError::UnknownTorrent(id))?;
        let (tx, rx) = oneshot::channel();
        shard
            .send(ShardCmd::SetPieceDeadline {
                id,
                piece,
                deadline_ms,
                reply: tx,
            })
            .await
            .map_err(|_| CoreError::UnknownTorrent(id))?;
        rx.await.map_err(|_| CoreError::UnknownTorrent(id))?
    }

    /// Cancels streaming deadlines outside `[keep_start, keep_end_excl)` and applies new deadlines.
    pub async fn seek_stream_window(
        &self,
        id: TorrentId,
        keep_start: u32,
        keep_end_excl: u32,
        new_deadlines: Vec<(u32, u64)>,
    ) -> Result<(), CoreError> {
        let entry = self.lookup_by_id(id).ok_or(CoreError::UnknownTorrent(id))?;
        let shard = self
            .inner
            .shards
            .get(entry.shard_idx)
            .ok_or(CoreError::UnknownTorrent(id))?;
        let (tx, rx) = oneshot::channel();
        shard
            .send(ShardCmd::SeekStreamWindow {
                id,
                keep_start,
                keep_end_excl,
                new_deadlines,
                reply: tx,
            })
            .await
            .map_err(|_| CoreError::UnknownTorrent(id))?;
        rx.await.map_err(|_| CoreError::UnknownTorrent(id))?
    }

    /// Fetches and verifies one piece from a BEP 19 HTTP(S) Web Seed through `NetTransport`.
    pub async fn fetch_webseed_piece(
        &self,
        id: TorrentId,
        url: impl Into<String>,
        piece: u32,
    ) -> Result<(), CoreError> {
        let entry = self.lookup_by_id(id).ok_or(CoreError::UnknownTorrent(id))?;
        let shard = self
            .inner
            .shards
            .get(entry.shard_idx)
            .ok_or(CoreError::UnknownTorrent(id))?;
        let (tx, rx) = oneshot::channel();
        shard
            .send(ShardCmd::FetchWebSeedPiece {
                id,
                url: url.into(),
                piece,
                reply: tx,
            })
            .await
            .map_err(|_| CoreError::UnknownTorrent(id))?;
        rx.await.map_err(|_| CoreError::UnknownTorrent(id))?
    }

    /// Attempts Clearnet-only PCP -> NAT-PMP -> UPnP IGD port mapping for TCP & UDP
    /// and records successful leases for bounded `<= 1s` unmap on shutdown.
    pub async fn map_clearnet_ports(
        &self,
        internal_port: u16,
        lifetime_secs: u32,
    ) -> Result<Vec<MappedPort>, CoreError> {
        let mut rng = SimRng::from_seed(self.inner.clock.now_ms() ^ 0xA470_1234);
        let mut mapper = self.inner.nat_mapper.clone();
        if mapper.local_client_ip().is_loopback() || mapper.local_client_ip().is_unspecified() {
            let resolved_ip = crate::nat_lsd::resolve_local_client_ip_for_transport(
                &self.inner.transport,
                mapper.local_client_ip(),
            )
            .await;
            mapper.set_local_client_ip(resolved_ip);
        }
        let mapped = mapper
            .map_tcp_and_udp(internal_port, lifetime_secs, &mut rng)
            .await?;
        self.track_nat_mappings(mapped.clone());
        Ok(mapped)
    }

    /// Registers external Clearnet NAT port mappings to be unmapped during graceful shutdown.
    pub fn track_nat_mappings(&self, mappings: Vec<MappedPort>) {
        self.inner.nat_mappings.lock().extend(mappings);
    }

    /// Triggers an opt-in Clearnet-only BEP 14 LSD multicast broadcast for `id`.
    pub async fn announce_lsd(&self, id: TorrentId) -> Result<bool, CoreError> {
        let snap = self
            .torrent_status(id)
            .await
            .ok_or(CoreError::UnknownTorrent(id))?;
        let port = self
            .tcp_listen_addr()
            .or_else(|| self.utp_listen_addr())
            .map_or(self.inner.options.listen_port, |a| a.port());
        let info_hash = snap.info_hashes.primary_v1_or_truncated();
        let pkt_opt = {
            let mut lsd = self.inner.lsd_service.lock();
            lsd.build_announce_packet(
                self.inner.transport.policy(),
                snap.is_private,
                port,
                info_hash,
                self.inner.clock.now_ms(),
            )?
        };
        let Some(pkt) = pkt_opt else {
            return Ok(false);
        };
        let sock = self.inner.transport.bind_udp(0).await?;
        let _ = sock
            .send_to(&pkt, &TargetEndpoint::SocketAddr(LSD_MULTICAST_V4))
            .await?;
        Ok(true)
    }

    /// $O(1)$ lookup by [`TorrentId`].
    #[must_use]
    pub fn lookup_by_id(&self, id: TorrentId) -> Option<TorrentIndexEntry> {
        self.inner.index.read().get_by_id(id).cloned()
    }

    /// $O(1)$ lookup by v1 [`InfoHashV1`].
    #[must_use]
    pub fn lookup_by_v1(&self, hash: &InfoHashV1) -> Option<TorrentIndexEntry> {
        self.inner.index.read().get_by_v1(hash).cloned()
    }

    /// $O(1)$ lookup by BEP 52 v2 [`InfoHashV2`].
    #[must_use]
    pub fn lookup_by_v2(&self, hash: &InfoHashV2) -> Option<TorrentIndexEntry> {
        self.inner.index.read().get_by_v2(hash).cloned()
    }

    /// $O(1)$ lookup by 20-byte truncated v2 info-hash.
    #[must_use]
    pub fn lookup_by_v2_truncated(&self, trunc: &InfoHashV1) -> Option<TorrentIndexEntry> {
        self.inner.index.read().get_by_v2_truncated(trunc).cloned()
    }

    /// $O(1)$ lookup by [`bt_metainfo::InfoHashSet`] (`v1`, `v2`, or truncated `v2`).
    #[must_use]
    pub fn lookup_by_info_hashes(
        &self,
        hashes: &bt_metainfo::InfoHashSet,
    ) -> Option<TorrentIndexEntry> {
        let guard = self.inner.index.read();
        if let Some(v1) = hashes.v1()
            && let Some(e) = guard
                .get_by_v1(&v1)
                .or_else(|| guard.get_by_v2_truncated(&v1))
        {
            return Some(e.clone());
        }
        if let Some(v2) = hashes.v2() {
            if let Some(e) = guard.get_by_v2(&v2) {
                return Some(e.clone());
            }
            let trunc = v2.truncated_v1();
            if let Some(e) = guard
                .get_by_v1(&trunc)
                .or_else(|| guard.get_by_v2_truncated(&trunc))
            {
                return Some(e.clone());
            }
        }
        None
    }

    /// $O(1)$ lookup by MSE `SHA1("req2" || SKEY)` hash.
    #[must_use]
    pub fn lookup_by_mse_req2(&self, req2: &[u8; 20]) -> Option<TorrentIndexEntry> {
        self.inner.index.read().get_by_mse_req2(req2).cloned()
    }

    /// Fetches point-in-time status snapshot for `id`.
    pub async fn torrent_status(&self, id: TorrentId) -> Option<TorrentStatusSnapshot> {
        let entry = self.lookup_by_id(id)?;
        let shard = self.inner.shards.get(entry.shard_idx)?;
        let (tx, rx) = oneshot::channel();
        shard
            .send(ShardCmd::GetSnapshot { id, reply: tx })
            .await
            .ok()?;
        rx.await.ok().flatten()
    }

    /// Lists snapshots across all 16 shards.
    pub async fn list_torrents(&self) -> Vec<TorrentStatusSnapshot> {
        let mut all = Vec::new();
        for shard in &self.inner.shards {
            let (tx, rx) = oneshot::channel();
            if shard
                .send(ShardCmd::ListSnapshots { reply: tx })
                .await
                .is_ok()
                && let Ok(mut list) = rx.await
            {
                all.append(&mut list);
            }
        }
        all
    }

    /// Runs `PiecePicker::check_invariant()` inside `id`'s owning shard.
    pub async fn check_picker_invariant(&self, id: TorrentId) -> Result<(), String> {
        let Some(entry) = self.lookup_by_id(id) else {
            return Err(format!("unknown torrent {id:?}"));
        };
        let Some(shard) = self.inner.shards.get(entry.shard_idx) else {
            return Err("invalid shard index".to_owned());
        };
        let (tx, rx) = oneshot::channel();
        shard
            .send(ShardCmd::CheckPickerInvariant { id, reply: tx })
            .await
            .map_err(|_| "shard channel closed".to_owned())?;
        rx.await.map_err(|_| "shard reply dropped".to_owned())?
    }

    /// Evaluates queueing, slow-torrent hysteresis, and share-limit rules across all shards,
    /// enforcing `active_downloads`, `active_seeds`, `active_checking`, and `slow_inactive` (`M26`).
    pub async fn evaluate_queue_and_share_limits(&self) -> QueueScheduleResult {
        let mut collect_rxs = Vec::with_capacity(self.inner.shards.len());
        for shard in &self.inner.shards {
            let (tx, rx) = oneshot::channel();
            if shard
                .send(ShardCmd::CollectQueueSnapshots { reply: tx })
                .await
                .is_ok()
            {
                collect_rxs.push(rx);
            }
        }
        let mut snapshots = Vec::new();
        for rx in collect_rxs {
            if let Ok(mut part) = rx.await {
                snapshots.append(&mut part);
            }
        }
        let now_ms = self.inner.clock.now_ms();
        let sched = self.inner.queue_manager.lock().evaluate(&snapshots, now_ms);
        for &(id, action) in &sched.share_limit_triggered {
            match action {
                ShareLimitAction::Pause => {
                    let _ = self.pause_torrent(id).await;
                }
                ShareLimitAction::Remove => {
                    let _ = self.remove_torrent(id, false).await;
                }
            }
        }
        let active_downloads = Arc::new(sched.active_downloads.clone());
        let active_seeds = Arc::new(sched.active_seeds.clone());
        let active_checking = Arc::new(sched.active_checking.clone());
        let slow_inactive = Arc::new(sched.slow_inactive.clone());
        let mut apply_rxs = Vec::with_capacity(self.inner.shards.len());
        for shard in &self.inner.shards {
            let (tx, rx) = oneshot::channel();
            if shard
                .send(ShardCmd::ApplyQueueSchedule {
                    active_downloads: Arc::clone(&active_downloads),
                    active_seeds: Arc::clone(&active_seeds),
                    active_checking: Arc::clone(&active_checking),
                    slow_inactive: Arc::clone(&slow_inactive),
                    reply: tx,
                })
                .await
                .is_ok()
            {
                apply_rxs.push(rx);
            }
        }
        for rx in apply_rxs {
            let _ = rx.await;
        }
        sched
    }

    /// Collects canonical file-ownership records across all shards.
    pub async fn collect_file_ownership(&self) -> Vec<TorrentFileOwnershipRecord> {
        let mut records = Vec::new();
        for shard in &self.inner.shards {
            let (tx, rx) = oneshot::channel();
            if shard
                .send(ShardCmd::CollectFileOwnership { reply: tx })
                .await
                .is_ok()
                && let Ok(mut part) = rx.await
            {
                records.append(&mut part);
            }
        }
        records
    }

    /// Builds a [`FileOwnershipIndex`] across all active torrents in this session.
    pub async fn build_file_ownership_index(&self) -> FileOwnershipIndex {
        FileOwnershipIndex::from_records(&self.collect_file_ownership().await)
    }

    /// Evaluates one lifecycle tick against active session torrents using `clock` and `probe`.
    pub async fn evaluate_lifecycle(
        &self,
        engine: &mut LifecycleEngine,
        automation: &AutomationManager,
        probe: &dyn DiskSpaceProbe,
    ) -> LifecycleTickReport {
        let now_ms = self.inner.clock.now_ms();
        engine
            .evaluate_session(self, automation, probe, now_ms)
            .await
    }

    /// Returns recorded DHT `get_peers` dispatches (used to assert zero DHT on `private=1`).
    #[must_use]
    pub fn recorded_dht_queries(&self) -> Vec<(TorrentId, InfoHashV1)> {
        self.inner.dht_queries_log.lock().iter().copied().collect()
    }

    /// Returns recorded LSD broadcast payloads (used to assert zero LSD on `private=1`/non-Clearnet).
    #[must_use]
    pub fn recorded_lsd_packets(&self) -> Vec<(InfoHashV1, Vec<u8>)> {
        self.inner.lsd_packets_log.lock().iter().cloned().collect()
    }

    /// Returns current DHT engine telemetry snapshot, if DHT is enabled for this compartment.
    #[must_use]
    pub fn dht_stats(&self) -> Option<DhtStats> {
        self.inner.dht_engine.as_ref().map(|d| *d.lock().stats())
    }

    /// Returns the daemon's active runtime network [`CompartmentPolicy`].
    #[must_use]
    pub fn compartment_policy(&self) -> &CompartmentPolicy {
        self.inner.transport.policy()
    }

    /// Returns the latest completed public exit-change rotation epoch (`0` initially).
    #[must_use]
    pub fn public_epoch(&self) -> u64 {
        self.inner.completed_public_epoch.load(Ordering::Acquire)
    }

    /// Subscribes to monotonic public exit-change rotation epoch updates.
    #[must_use]
    pub fn subscribe_public_epoch(&self) -> watch::Receiver<u64> {
        self.inner.completed_public_epoch_tx.subscribe()
    }

    /// Returns whether the session can use its network compartment right now: the compartment is
    /// ready and every socket the session listens on is bound inside it.
    ///
    /// Fails closed. It is `false` while the interface is down, and stays `false` after the
    /// interface returns until each socket the kill switch tore down has been re-opened, so
    /// status never reports a working compartment over dead listeners.
    #[must_use]
    pub fn is_compartment_ready(&self) -> bool {
        self.socket_status().none_down() && self.inner.transport.is_compartment_ready()
    }

    /// Evaluates passive peer, tracker, and DHT external-IP consensus against `local_snapshot`.
    #[must_use]
    pub fn evaluate_passive_external_ip(
        &self,
        local_snapshot: &[bt_sys::OsInterfaceInfo],
    ) -> bt_net::PassiveExternalIpAssessment {
        let now_ms = self.inner.clock.now_ms();
        self.inner.passive_external_ip.lock().evaluate(
            self.inner.transport.policy(),
            local_snapshot,
            now_ms,
        )
    }

    /// Records a passive external-IP observation attributed to `reporter_ip`.
    pub fn record_passive_external_ip_vote(&self, reporter_ip: IpAddr, claimed_ip: IpAddr) {
        let now_ms = self.inner.clock.now_ms();
        self.inner
            .passive_external_ip
            .lock()
            .record_peer_vote(reporter_ip, claimed_ip, now_ms);
    }

    /// Waits until all background per-torrent state persistence tasks already queued on every
    /// shard (`torrent_trackers:*`, `torrent_info:*`, `torrent_extras:*`) have finished.
    pub async fn flush_pending_state_ops(&self) {
        for shard in &self.inner.shards {
            let (tx, rx) = oneshot::channel();
            if shard
                .send(ShardCmd::FlushPendingStateOps { reply: tx })
                .await
                .is_ok()
            {
                let _ = rx.await;
            }
        }
    }

    /// Executes staged graceful shutdown (`<= 3s` total budget: <= 1.2s concurrent stopped
    /// announces, <= 500 ms uTP `ST_FIN` drain, SQLite WAL checkpoint, <= 1s NAT unmap,
    /// and shard teardown).
    pub async fn shutdown(&self) {
        if self.inner.shutdown_flag.swap(true, Ordering::AcqRel) {
            return;
        }
        let _ = self.inner.shutdown_tx.send(true);
        let started_ms = self.inner.clock.now_ms();
        let total_budget_ms = 3_000_u64;
        let remaining_budget = |clock: &dyn Clock, wall_start: std::time::Instant| -> u64 {
            let virt_elapsed = clock.now_ms().saturating_sub(started_ms);
            let wall_elapsed = u64::try_from(wall_start.elapsed().as_millis()).unwrap_or(u64::MAX);
            total_budget_ms.saturating_sub(virt_elapsed.max(wall_elapsed))
        };
        let wall_start = std::time::Instant::now();

        let mut all_stops = Vec::new();
        for shard in &self.inner.shards {
            let (tx, rx) = oneshot::channel();
            if shard
                .send(ShardCmd::FlushAndPauseAllForShutdown { reply: tx })
                .await
                .is_ok()
                && let Ok(mut jobs) = rx.await
            {
                all_stops.append(&mut jobs);
            }
        }

        // Stage 1: concurrent `event=stopped` tracker announces capped at 1.2s.
        if !all_stops.is_empty()
            && let Some(ref client) = self.inner.tracker_client
        {
            let is_i2p_torrent = matches!(
                self.inner.transport.policy(),
                CompartmentPolicy::I2pSam { .. } | CompartmentPolicy::Unconfigured
            );
            let mut set = tokio::task::JoinSet::new();
            for job in all_stops {
                let c = Arc::clone(client);
                set.spawn(async move {
                    let (ipv4_override, ipv6_override) = match job.endpoint.addr {
                        Some(SocketAddr::V4(v4)) => (Some(*v4.ip()), None),
                        Some(SocketAddr::V6(v6)) => (None, Some(*v6.ip())),
                        None => (None, None),
                    };
                    let ctx = AnnounceRuntimeContext {
                        real_listen_port: job.endpoint.addr.map_or(1, |a| a.port()),
                        iface_has_v6: job.endpoint.is_v6,
                        ipv4_override,
                        ipv6_override,
                        tracker_id: job.tracker_id.as_deref(),
                        key: Some(job.session_key),
                        is_i2p_torrent,
                        is_session_public_tracker: job.is_session_public_tracker,
                    };
                    let _ = c.announce_with_context(&job.url, job.req, ctx).await;
                });
            }
            let cap_ms = 1_200_u64.min(remaining_budget(&*self.inner.clock, wall_start));
            if cap_ms > 0 {
                tokio::select! {
                    () = async { while set.join_next().await.is_some() {} } => {}
                    () = self.inner.clock.sleep_ms(cap_ms) => {
                        set.abort_all();
                    }
                    () = tokio::time::sleep(std::time::Duration::from_millis(cap_ms)) => {
                        set.abort_all();
                    }
                }
            } else {
                set.abort_all();
            }
        }

        // Stage 2: uTP ST_FIN drain capped at 500 ms (and total 3s remaining budget).
        if let Some(ref utp) = self.inner.utp_handle {
            let drain_cap = 500_u64.min(remaining_budget(&*self.inner.clock, wall_start));
            if drain_cap > 0
                && utp
                    .mux_stats()
                    .await
                    .is_some_and(|s| s.active_connections > 0)
            {
                let mut waited = 0_u64;
                while waited < drain_cap {
                    let step = 50_u64.min(drain_cap.saturating_sub(waited));
                    tokio::select! {
                        () = self.inner.clock.sleep_ms(step) => {}
                        () = tokio::time::sleep(std::time::Duration::from_millis(step)) => {}
                    }
                    waited = waited.saturating_add(step);
                    if utp
                        .mux_stats()
                        .await
                        .is_none_or(|s| s.active_connections == 0)
                    {
                        break;
                    }
                }
            }
            utp.shutdown().await;
        }
        let utp_join = self.inner.utp_join.lock().take();
        if let Some(jh) = utp_join {
            let _ = jh.await;
        }

        // Stage 3: SQLite WAL checkpoint flush after all shard pauses + disk flushes complete.
        let _ = self.inner.state.checkpoint_flush().await;

        // Stage 4: Clearnet or VPN-tunnel NAT port unmap capped at min(1s, remaining 3s budget).
        let mapped: Vec<MappedPort> = self.inner.nat_mappings.lock().drain(..).collect();
        self.inner.mapped_external_port.store(0, Ordering::Release);
        if !mapped.is_empty() && self.inner.nat_mapper.is_enabled() {
            let unmap_cap = 1_000_u64.min(remaining_budget(&*self.inner.clock, wall_start));
            if unmap_cap > 0 {
                let mut rng = SimRng::from_seed(started_ms ^ 0x4E41_5455);
                let is_vpn = matches!(
                    self.inner.transport.policy(),
                    CompartmentPolicy::VpnInterface { .. }
                );
                let mut mapper = self.inner.nat_mapper.clone();
                tokio::select! {
                    _ = async {
                        if is_vpn || mapper.local_client_ip().is_loopback() || mapper.local_client_ip().is_unspecified() {
                            let resolved_ip = crate::nat_lsd::resolve_local_client_ip_for_transport(
                                &self.inner.transport,
                                mapper.local_client_ip(),
                            )
                            .await;
                            mapper.set_local_client_ip(resolved_ip);
                        }
                        if is_vpn {
                            let _ = mapper.unmap_vpn_tunnel_ports(&mapped, &mut rng).await;
                        } else {
                            let _ = mapper.unmap_ports(&mapped, &mut rng).await;
                        }
                    } => {}
                    () = self.inner.clock.sleep_ms(unmap_cap) => {}
                    () = tokio::time::sleep(std::time::Duration::from_millis(unmap_cap)) => {}
                }
            }
        }

        for shard in &self.inner.shards {
            let (tx, rx) = oneshot::channel();
            if shard.send(ShardCmd::Shutdown { reply: tx }).await.is_ok() {
                let _ = rx.await;
            }
        }

        let joins: Vec<tokio::task::JoinHandle<()>> =
            self.inner.shard_joins.lock().drain(..).collect();
        for jh in joins {
            let _ = jh.await;
        }
        let mut sup_handles: Vec<tokio::task::JoinHandle<()>> =
            self.inner.supervisor_tasks.lock().drain(..).collect();
        let started = tokio::time::Instant::now();
        let budget = std::time::Duration::from_millis(100);
        for jh in &mut sup_handles {
            let rem = budget.saturating_sub(started.elapsed());
            if rem.is_zero() {
                jh.abort();
                continue;
            }
            if tokio::time::timeout(rem, &mut *jh).await.is_err() {
                jh.abort();
            }
        }
    }
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|v| *v).await;
}

/// `true` when `err` means the socket is gone for good: the kill switch or a compartment shutdown
/// invalidated it, and only a fresh bind through the compartment can take its place.
fn socket_torn_down(err: &NetError) -> bool {
    matches!(
        err,
        NetError::KillSwitchEngaged { .. } | NetError::CompartmentClosed { .. }
    )
}

fn socket_error_delay_ms(consecutive_errors: u32) -> u64 {
    SOCKET_ERROR_DELAY_STEP_MS
        .saturating_mul(u64::from(consecutive_errors))
        .min(SOCKET_ERROR_MAX_DELAY_MS)
}

/// Sleeps for `delay_ms`. Returns `false` if the session began shutting down instead.
async fn pause_or_shutdown(
    handle: &SessionHandle,
    shutdown_rx: &mut watch::Receiver<bool>,
    delay_ms: u64,
) -> bool {
    tokio::select! {
        biased;
        () = wait_shutdown(shutdown_rx) => return false,
        () = handle.inner.clock.sleep_ms(delay_ms) => {}
        () = tokio::time::sleep(std::time::Duration::from_millis(delay_ms)) => {}
    }
    !handle.inner.shutdown_flag.load(Ordering::Acquire)
}

/// Re-opens a session socket once the compartment is ready again, retrying with backoff.
/// Returns `None` if the session shuts down first.
///
/// SECURITY: `bind` must go through the session's `NetTransport`. The compartment re-checks the
/// interface on every bind and registers the new socket under the current kill-switch epoch, so
/// nothing can be bound while the interface is down or outside the compartment, and the socket
/// that was torn down is never revived. The readiness check here only avoids pointless attempts.
async fn rebind_when_ready<T>(
    handle: SessionHandle,
    what: &'static str,
    bind: impl Fn(Arc<dyn NetTransport>) -> BoxFuture<'static, Result<T, NetError>>,
) -> Option<T> {
    let mut shutdown_rx = handle.inner.shutdown_tx.subscribe();
    let mut delay_ms = REBIND_INITIAL_DELAY_MS;
    loop {
        if !pause_or_shutdown(&handle, &mut shutdown_rx, delay_ms).await {
            return None;
        }
        delay_ms = delay_ms.saturating_mul(2);
        if !handle.inner.transport.is_compartment_ready() {
            delay_ms = delay_ms.min(REBIND_POLL_MAX_DELAY_MS);
            continue;
        }
        match bind(Arc::clone(&handle.inner.transport)).await {
            Ok(socket) => return Some(socket),
            Err(err) => {
                emit_debug_gated(
                    handle.inner.debug_log.as_ref(),
                    &handle.inner.debug_log_enabled,
                    || format!("session {what} re-open failed: {err}"),
                );
                delay_ms = delay_ms.min(REBIND_RETRY_MAX_DELAY_MS);
            }
        }
    }
}

async fn run_tcp_accept_loop(handle: SessionHandle, listener: Box<dyn TransportListener>) {
    let mut shutdown_rx = handle.inner.shutdown_tx.subscribe();
    let mut inbound_handshakes = tokio::task::JoinSet::new();
    // Re-open on the port trackers and peers were already told about.
    let listen_port = listener
        .local_addr()
        .map_or(handle.inner.options.listen_port, |addr| addr.port());
    let mut listener = Some(listener);
    let mut accept_errors: u32 = 0;
    loop {
        while inbound_handshakes.try_join_next().is_some() {}
        let Some(active) = listener.as_mut() else {
            let Some(reopened) = rebind_when_ready(handle.clone(), "tcp listener", move |net| {
                Box::pin(async move { net.listen_tcp(listen_port).await })
            })
            .await
            else {
                break;
            };
            let addr = reopened.local_addr().ok();
            emit_debug_gated(
                handle.inner.debug_log.as_ref(),
                &handle.inner.debug_log_enabled,
                || format!("session tcp listener re-opened tcp_listen={addr:?}"),
            );
            *handle.inner.tcp_listen_addr.lock() = addr;
            handle
                .inner
                .tcp_listener_state
                .store(SOCKET_BOUND, Ordering::Release);
            listener = Some(reopened);
            continue;
        };
        let accepted = tokio::select! {
            biased;
            () = wait_shutdown(&mut shutdown_rx) => break,
            res = active.accept() => res,
        };
        let (stream, remote_addr) = match accepted {
            Ok(accepted) => {
                accept_errors = 0;
                accepted
            }
            Err(err) => {
                if handle.inner.shutdown_flag.load(Ordering::Acquire) {
                    break;
                }
                if socket_torn_down(&err) {
                    // A torn-down listener fails every accept immediately and never recovers:
                    // drop it and wait for the compartment instead of polling it.
                    listener = None;
                    handle
                        .inner
                        .tcp_listener_state
                        .store(SOCKET_DOWN, Ordering::Release);
                    *handle.inner.tcp_listen_addr.lock() = None;
                    emit_debug_gated(
                        handle.inner.debug_log.as_ref(),
                        &handle.inner.debug_log_enabled,
                        || format!("session tcp listener torn down: {err}"),
                    );
                } else {
                    accept_errors = accept_errors.saturating_add(1);
                    let delay_ms = socket_error_delay_ms(accept_errors);
                    if !pause_or_shutdown(&handle, &mut shutdown_rx, delay_ms).await {
                        break;
                    }
                }
                continue;
            }
        };
        let norm_ip = normalize_ip(remote_addr.ip());
        if handle.inner.blocklist.read().is_blocked(norm_ip) {
            continue;
        }
        let Some(half_open) = handle.inner.limiter.try_acquire_half_open() else {
            continue;
        };
        let Some(conn_permit) = handle.inner.limiter.try_acquire_connection() else {
            continue;
        };
        let h_cl = handle.clone();
        inbound_handshakes.spawn(async move {
            let _ho = half_open;
            let inbound_public_epoch = h_cl.inner.active_public_epoch.load(Ordering::Acquire);
            let idx_ref = Arc::clone(&h_cl.inner.index);
            let resolver: MseReq2Resolver =
                Arc::new(move |req2| idx_ref.read().lookup_mse_req2_info_hash(req2));
            let Ok((remote_hs, trailing, driver, peer_stream)) =
                handshake_inbound_stream_with_resolver(
                    PeerStream::Tcp(stream),
                    remote_addr.ip(),
                    h_cl.inner.local_peer_id,
                    resolver,
                    h_cl.inner.options.session.mse_policy,
                    bt_wire::DEFAULT_HANDSHAKE_TIMEOUT_MS,
                    &h_cl.inner.clock,
                )
                .await
            else {
                return;
            };
            drop(_ho);
            let Some(entry) = h_cl
                .inner
                .index
                .read()
                .get_by_handshake_hash(&remote_hs.info_hash)
                .cloned()
            else {
                return;
            };
            if let Some(shard) = h_cl.inner.shards.get(entry.shard_idx) {
                let encrypted = driver.is_encrypted();
                emit_debug_gated(
                    h_cl.inner.debug_log.as_ref(),
                    &h_cl.inner.debug_log_enabled,
                    || {
                        format!(
                            "peer inbound attached id={} addr={remote_addr} transport=tcp encrypted={encrypted}",
                            entry.id.0
                        )
                    },
                );
                let _ = shard
                    .send(ShardCmd::AttachInboundPeer {
                        id: entry.id,
                        generation: entry.generation,
                        inbound_public_epoch,
                        addr: remote_addr,
                        transport: PeerTransportKind::Tcp,
                        encrypted,
                        stream: peer_stream,
                        driver: Box::new(driver),
                        trailing_events: trailing,
                        initial_bitfield: None,
                        permit: conn_permit,
                    })
                    .await;
            }
        });
    }
    inbound_handshakes.abort_all();
    while inbound_handshakes.join_next().await.is_some() {}
}

/// Re-opens the uTP socket after each kill-switch teardown and hands it to the parked actor.
async fn run_utp_socket_recovery(handle: SessionHandle, utp: UtpActorHandle) {
    let mut shutdown_rx = handle.inner.shutdown_tx.subscribe();
    // Re-open on the port trackers and peers were already told about.
    let utp_port = utp.local_addr().port();
    loop {
        let parked = tokio::select! {
            biased;
            () = wait_shutdown(&mut shutdown_rx) => break,
            parked = utp.socket_lost() => parked,
        };
        if !parked {
            break;
        }
        emit_debug_gated(
            handle.inner.debug_log.as_ref(),
            &handle.inner.debug_log_enabled,
            || "session utp socket torn down".to_owned(),
        );
        let Some(socket) = rebind_when_ready(handle.clone(), "utp socket", move |net| {
            Box::pin(async move { net.bind_udp(utp_port).await })
        })
        .await
        else {
            break;
        };
        match utp.replace_socket(socket).await {
            Ok(addr) => emit_debug_gated(
                handle.inner.debug_log.as_ref(),
                &handle.inner.debug_log_enabled,
                || format!("session utp socket re-opened utp_listen={addr}"),
            ),
            Err(err) => emit_debug_gated(
                handle.inner.debug_log.as_ref(),
                &handle.inner.debug_log_enabled,
                || format!("session utp socket re-open failed: {err}"),
            ),
        }
    }
}

async fn run_utp_accept_loop(handle: SessionHandle, utp: UtpActorHandle) {
    let mut shutdown_rx = handle.inner.shutdown_tx.subscribe();
    let mut inbound_handshakes = tokio::task::JoinSet::new();
    loop {
        while inbound_handshakes.try_join_next().is_some() {}
        let accepted = tokio::select! {
            biased;
            () = wait_shutdown(&mut shutdown_rx) => break,
            res = utp.accept() => res,
        };
        let Some((conn_id, remote_addr)) = accepted else {
            break;
        };
        let norm_ip = normalize_ip(remote_addr.ip());
        if handle.inner.blocklist.read().is_blocked(norm_ip) {
            let _ = utp.close(conn_id).await;
            continue;
        }
        let Some(half_open) = handle.inner.limiter.try_acquire_half_open() else {
            let _ = utp.close(conn_id).await;
            continue;
        };
        let Some(conn_permit) = handle.inner.limiter.try_acquire_connection() else {
            let _ = utp.close(conn_id).await;
            continue;
        };
        let h_cl = handle.clone();
        let utp_cl = utp.clone();
        inbound_handshakes.spawn(async move {
            let _ho = half_open;
            let inbound_public_epoch = h_cl.inner.active_public_epoch.load(Ordering::Acquire);
            let idx_ref = Arc::clone(&h_cl.inner.index);
            let resolver: MseReq2Resolver =
                Arc::new(move |req2| idx_ref.read().lookup_mse_req2_info_hash(req2));
            let stream = PeerStream::from_utp(utp_cl, conn_id);
            let Ok((remote_hs, trailing, driver, peer_stream)) =
                handshake_inbound_stream_with_resolver(
                    stream,
                    remote_addr.ip(),
                    h_cl.inner.local_peer_id,
                    resolver,
                    h_cl.inner.options.session.mse_policy,
                    bt_wire::DEFAULT_HANDSHAKE_TIMEOUT_MS,
                    &h_cl.inner.clock,
                )
                .await
            else {
                return;
            };
            drop(_ho);
            let Some(entry) = h_cl
                .inner
                .index
                .read()
                .get_by_handshake_hash(&remote_hs.info_hash)
                .cloned()
            else {
                return;
            };
            if let Some(shard) = h_cl.inner.shards.get(entry.shard_idx) {
                let encrypted = driver.is_encrypted();
                emit_debug_gated(
                    h_cl.inner.debug_log.as_ref(),
                    &h_cl.inner.debug_log_enabled,
                    || {
                        format!(
                            "peer inbound attached id={} addr={remote_addr} transport=utp encrypted={encrypted}",
                            entry.id.0
                        )
                    },
                );
                let _ = shard
                    .send(ShardCmd::AttachInboundPeer {
                        id: entry.id,
                        generation: entry.generation,
                        inbound_public_epoch,
                        addr: remote_addr,
                        transport: PeerTransportKind::Utp,
                        encrypted,
                        stream: peer_stream,
                        driver: Box::new(driver),
                        trailing_events: trailing,
                        initial_bitfield: None,
                        permit: conn_permit,
                    })
                    .await;
            }
        });
    }
    inbound_handshakes.abort_all();
    while inbound_handshakes.join_next().await.is_some() {}
}

fn policy_summary(policy: &CompartmentPolicy) -> String {
    match policy {
        CompartmentPolicy::Clearnet { dns_policy } => format!("Clearnet({dns_policy:?})"),
        CompartmentPolicy::VpnInterface {
            if_name,
            dns_policy,
            ..
        } => format!("VpnInterface(if={if_name}, dns={dns_policy:?})"),
        CompartmentPolicy::Proxy {
            kind, host, port, ..
        } => format!("Proxy({kind:?} {host}:{port})"),
        CompartmentPolicy::I2pSam { sam_endpoint } => format!("I2pSam({sam_endpoint})"),
        CompartmentPolicy::Unconfigured => "Unconfigured".to_owned(),
    }
}

const DHT_REANNOUNCE_INTERVAL_MS: u64 = 15 * 60 * 1_000;
const DHT_REANNOUNCE_BATCH_CAP: usize = 4;

#[derive(Clone, Copy, Debug)]
struct ActiveDhtTorrent {
    info_hash: InfoHashV1,
    is_seed: bool,
    last_announce_ms: u64,
}

fn resolve_dht_announce_spec(
    handle: &SessionHandle,
    is_seed: bool,
) -> Option<bt_dht::AnnounceTargetSpec> {
    let port = handle
        .mapped_external_port()
        .or_else(|| handle.tcp_listen_addr().map(|a| a.port()))
        .or_else(|| handle.utp_listen_addr().map(|a| a.port()))
        .filter(|&p| p > 0)?;
    Some(bt_dht::AnnounceTargetSpec {
        port,
        // Diskrete binds its DHT UDP socket independently of its peer TCP/uTP listeners.
        implied_port: false,
        is_seed,
    })
}

const DHT_TICK_INTERVAL_MS: u64 = 1_000;

async fn run_dht_loop(
    handle: SessionHandle,
    mut cmd_rx: mpsc::Receiver<DhtCmd>,
    mut udp_sock: Option<Box<dyn TransportDatagram>>,
) {
    let mut shutdown_rx = handle.inner.shutdown_tx.subscribe();
    let mut active_lookups = std::collections::HashMap::<TorrentId, ActiveDhtTorrent>::new();
    let mut rx_buf = vec![0_u8; 4096];
    let mut last_bootstrap_ms: Option<u64> = None;
    let mut recv_errors: u32 = 0;
    // Whether the engine was enabled before a teardown switched it off, so a re-open only
    // restores what was there.
    let mut dht_enabled_before_teardown = false;
    // Pending re-open of a DHT socket the kill switch tore down.
    let mut reopening: Option<BoxFuture<'static, Option<Box<dyn TransportDatagram>>>> = None;
    // Pending async bootstrap DNS lookup triggered after socket re-open.
    let mut pending_bootstrap: Option<BoxFuture<'static, Vec<SocketAddr>>> = None;
    // Persistent 1s tick deadline across packet/command iterations so high packet traffic or
    // idle periods never starve DHT maintenance (`H15`).
    let mut next_tick_at_ms = handle
        .inner
        .clock
        .now_ms()
        .saturating_add(DHT_TICK_INTERVAL_MS);

    loop {
        if let Some(ref sock) = udp_sock {
            let now_ms = handle.inner.clock.now_ms();
            if now_ms >= next_tick_at_ms {
                next_tick_at_ms = now_ms.saturating_add(DHT_TICK_INTERVAL_MS);
                run_dht_periodic_tick(&handle, &mut active_lookups, &**sock, now_ms).await;
            }
            let mut torn_down = None;
            tokio::select! {
                biased;
                () = wait_shutdown(&mut shutdown_rx) => break,
                () = handle.inner.clock.sleep_until_ms(next_tick_at_ms) => {
                    let tick_now = handle.inner.clock.now_ms();
                    next_tick_at_ms = tick_now.saturating_add(DHT_TICK_INTERVAL_MS);
                    run_dht_periodic_tick(&handle, &mut active_lookups, &**sock, tick_now).await;
                }
                cmd_opt = cmd_rx.recv() => {
                    let Some(cmd) = cmd_opt else { break; };
                    handle_dht_cmd(
                        &handle,
                        cmd,
                        &mut active_lookups,
                        &mut last_bootstrap_ms,
                        Some(&**sock),
                    )
                    .await;
                }
                addrs = wait_bootstrap_addrs(&mut pending_bootstrap), if pending_bootstrap.is_some() => {
                    pending_bootstrap = None;
                    apply_dht_bootstrap_addrs(&handle, addrs, &active_lookups, &**sock).await;
                }
                pkt_res = sock.recv_from(&mut rx_buf) => {
                    match pkt_res {
                        Ok((n, from)) => {
                            recv_errors = 0;
                            if let Some(pkt) = rx_buf.get(..n)
                                && let Some(ref dht) = handle.inner.dht_engine
                            {
                                let now_ms = handle.inner.clock.now_ms();
                                let (prev_nodes, actions, observed_ext, new_nodes) = {
                                    let mut dht_guard = dht.lock();
                                    let prev = dht_guard.routing_table_len();
                                    let acts = dht_guard.on_packet(from, pkt, now_ms);
                                    let ext = dht_guard.take_last_observed_external_ip();
                                    let next = dht_guard.routing_table_len();
                                    (prev, acts, ext, next)
                                };
                                if let Some((reporter_ip, claimed_ip)) = observed_ext {
                                    handle
                                        .inner
                                        .passive_external_ip
                                        .lock()
                                        .record_peer_vote(reporter_ip, claimed_ip, now_ms);
                                }
                                if let Ok(acts) = actions {
                                    dispatch_dht_actions(&handle, acts, &active_lookups, Some(&**sock)).await;
                                    if prev_nodes == 0 && new_nodes > 0 && !active_lookups.is_empty() {
                                        kick_pending_dht_lookups(&handle, &mut active_lookups, sock.as_ref(), now_ms).await;
                                    }
                                }
                            }
                        }
                        Err(err) if socket_torn_down(&err) => torn_down = Some(err),
                        Err(_) => {
                            recv_errors = recv_errors.saturating_add(1);
                            let delay_ms = socket_error_delay_ms(recv_errors);
                            if !pause_or_shutdown(&handle, &mut shutdown_rx, delay_ms).await {
                                break;
                            }
                        }
                    }
                }
            }
            if let Some(err) = torn_down {
                // A torn-down socket fails every call immediately and never recovers: drop it,
                // stop the engine from issuing queries, and wait for the compartment.
                udp_sock = None;
                pending_bootstrap = None;
                handle
                    .inner
                    .dht_socket_state
                    .store(SOCKET_DOWN, Ordering::Release);
                if let Some(ref dht) = handle.inner.dht_engine {
                    let mut engine = dht.lock();
                    dht_enabled_before_teardown = !engine.is_compartment_disabled();
                    engine.set_compartment_ready(false);
                }
                emit_debug_gated(
                    handle.inner.debug_log.as_ref(),
                    &handle.inner.debug_log_enabled,
                    || format!("session dht socket torn down: {err}"),
                );
                reopening = Some(Box::pin(rebind_when_ready(
                    handle.clone(),
                    "dht socket",
                    |net| Box::pin(async move { net.bind_udp(0).await }),
                )));
            }
        } else {
            tokio::select! {
                biased;
                () = wait_shutdown(&mut shutdown_rx) => break,
                cmd_opt = cmd_rx.recv() => {
                    let Some(cmd) = cmd_opt else { break; };
                    handle_dht_cmd(
                        &handle,
                        cmd,
                        &mut active_lookups,
                        &mut last_bootstrap_ms,
                        None,
                    )
                    .await;
                }
                reopened = wait_reopened(&mut reopening) => {
                    reopening = None;
                    let Some(sock) = reopened else { break; };
                    emit_debug_gated(
                        handle.inner.debug_log.as_ref(),
                        &handle.inner.debug_log_enabled,
                        || "session dht socket re-opened".to_owned(),
                    );
                    if dht_enabled_before_teardown
                        && let Some(ref dht) = handle.inner.dht_engine
                    {
                        dht.lock().set_compartment_ready(true);
                    }
                    handle
                        .inner
                        .dht_socket_state
                        .store(SOCKET_BOUND, Ordering::Release);
                    // The engine dropped its lookups when the socket went down; restart them and
                    // re-bootstrap if the routing table is empty (`H15`).
                    last_bootstrap_ms = None;
                    recv_errors = 0;
                    let now_ms = handle.inner.clock.now_ms();
                    next_tick_at_ms = now_ms.saturating_add(DHT_TICK_INTERVAL_MS);
                    kick_pending_dht_lookups(&handle, &mut active_lookups, sock.as_ref(), now_ms).await;
                    let needs_bootstrap = handle
                        .inner
                        .dht_engine
                        .as_ref()
                        .is_some_and(|dht| dht.lock().routing_table_len() == 0);
                    if needs_bootstrap && pending_bootstrap.is_none() {
                        last_bootstrap_ms = Some(now_ms);
                        pending_bootstrap = Some(Box::pin(resolve_dht_bootstrap_addrs(
                            handle.clone(),
                        )));
                    }
                    udp_sock = Some(sock);
                }
            }
        }
    }
}

async fn run_dht_periodic_tick(
    handle: &SessionHandle,
    active_lookups: &mut std::collections::HashMap<TorrentId, ActiveDhtTorrent>,
    sock: &dyn TransportDatagram,
    now_ms: u64,
) {
    let Some(ref dht) = handle.inner.dht_engine else {
        return;
    };
    let mut acts = dht.lock().on_tick(now_ms);
    let due_ids: Vec<TorrentId> = active_lookups
        .iter()
        .filter(|(_, entry)| {
            now_ms.saturating_sub(entry.last_announce_ms) >= DHT_REANNOUNCE_INTERVAL_MS
        })
        .map(|(&id, _)| id)
        .take(DHT_REANNOUNCE_BATCH_CAP)
        .collect();
    for tid in due_ids {
        if let Some(entry) = active_lookups.get_mut(&tid) {
            if handle
                .inner
                .private_info_hashes
                .read()
                .contains(&entry.info_hash)
            {
                dht.lock().mark_private(entry.info_hash);
                continue;
            }
            let spec = resolve_dht_announce_spec(handle, entry.is_seed);
            let res = {
                let mut guard = dht.lock();
                if guard.active_query_count() < 32 {
                    guard
                        .get_peers_with_announce(entry.info_hash, false, spec, now_ms)
                        .ok()
                } else {
                    None
                }
            };
            if let Some(more) = res {
                entry.last_announce_ms = now_ms;
                acts.extend(more);
            }
        }
    }
    if !acts.is_empty() {
        dispatch_dht_actions(handle, acts, active_lookups, Some(sock)).await;
    }
}

async fn wait_bootstrap_addrs(
    pending: &mut Option<BoxFuture<'static, Vec<SocketAddr>>>,
) -> Vec<SocketAddr> {
    match pending.as_mut() {
        Some(fut) => fut.await,
        None => std::future::pending().await,
    }
}

async fn resolve_dht_bootstrap_addrs(handle: SessionHandle) -> Vec<SocketAddr> {
    let mut shutdown_rx = handle.inner.shutdown_tx.subscribe();
    let mut addrs = Vec::new();
    for &(host, port) in &DEFAULT_DHT_BOOTSTRAP_ROUTERS {
        if handle.inner.shutdown_flag.load(Ordering::Acquire) {
            return Vec::new();
        }
        let res = tokio::select! {
            biased;
            () = wait_shutdown(&mut shutdown_rx) => return Vec::new(),
            r = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                handle
                    .inner
                    .transport
                    .dns()
                    .resolve(host, bt_net::AddressFamilyPolicy::AutoFromInterface),
            ) => r,
        };
        match res {
            Ok(Ok(ips)) => {
                for ip in ips {
                    addrs.push(SocketAddr::new(ip, port));
                }
            }
            Ok(Err(err)) => {
                emit_debug_gated(
                    handle.inner.debug_log.as_ref(),
                    &handle.inner.debug_log_enabled,
                    || format!("dht bootstrap dns resolve failed host={host}: {err}"),
                );
            }
            Err(_) => {
                emit_debug_gated(
                    handle.inner.debug_log.as_ref(),
                    &handle.inner.debug_log_enabled,
                    || format!("dht bootstrap dns resolve timeout host={host}"),
                );
            }
        }
    }
    addrs
}

async fn apply_dht_bootstrap_addrs(
    handle: &SessionHandle,
    addrs: Vec<SocketAddr>,
    active_lookups: &std::collections::HashMap<TorrentId, ActiveDhtTorrent>,
    sock: &dyn TransportDatagram,
) {
    if addrs.is_empty() {
        return;
    }
    let Some(ref dht) = handle.inner.dht_engine else {
        return;
    };
    let bootstrap_actions = {
        let mut guard = dht.lock();
        if guard.routing_table_len() > 0 {
            return;
        }
        guard.bootstrap(&addrs, handle.inner.clock.now_ms())
    };
    match bootstrap_actions {
        Ok(acts) => {
            emit_debug_gated(
                handle.inner.debug_log.as_ref(),
                &handle.inner.debug_log_enabled,
                || {
                    format!(
                        "dht bootstrap sent packets={} endpoints={}",
                        acts.len(),
                        addrs.len()
                    )
                },
            );
            dispatch_dht_actions(handle, acts, active_lookups, Some(sock)).await;
        }
        Err(err) => {
            emit_debug_gated(
                handle.inner.debug_log.as_ref(),
                &handle.inner.debug_log_enabled,
                || format!("dht bootstrap failed: {err}"),
            );
        }
    }
}

/// Resolves with the re-opened socket, or never while no re-open is in progress.
async fn wait_reopened(
    reopening: &mut Option<BoxFuture<'static, Option<Box<dyn TransportDatagram>>>>,
) -> Option<Box<dyn TransportDatagram>> {
    match reopening.as_mut() {
        Some(pending) => pending.await,
        None => std::future::pending().await,
    }
}

async fn maybe_lazy_dht_bootstrap(
    handle: &SessionHandle,
    last_bootstrap_ms: &mut Option<u64>,
    sock: &dyn TransportDatagram,
    active_lookups: &std::collections::HashMap<TorrentId, ActiveDhtTorrent>,
) {
    let Some(ref dht) = handle.inner.dht_engine else {
        return;
    };
    if dht.lock().routing_table_len() > 0 {
        return;
    }
    let now_ms = handle.inner.clock.now_ms();
    if let Some(prev) = *last_bootstrap_ms
        && now_ms.saturating_sub(prev) < 60_000
    {
        return;
    }
    *last_bootstrap_ms = Some(now_ms);

    let mut shutdown_rx = handle.inner.shutdown_tx.subscribe();
    let mut addrs = Vec::new();
    for &(host, port) in &DEFAULT_DHT_BOOTSTRAP_ROUTERS {
        if handle.inner.shutdown_flag.load(Ordering::Acquire) {
            return;
        }
        let res = tokio::select! {
            biased;
            () = wait_shutdown(&mut shutdown_rx) => return,
            r = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                handle
                    .inner
                    .transport
                    .dns()
                    .resolve(host, bt_net::AddressFamilyPolicy::AutoFromInterface),
            ) => r,
        };
        match res {
            Ok(Ok(ips)) => {
                for ip in ips {
                    addrs.push(SocketAddr::new(ip, port));
                }
            }
            Ok(Err(err)) => {
                emit_debug_gated(
                    handle.inner.debug_log.as_ref(),
                    &handle.inner.debug_log_enabled,
                    || format!("dht bootstrap dns resolve failed host={host}: {err}"),
                );
            }
            Err(_) => {
                emit_debug_gated(
                    handle.inner.debug_log.as_ref(),
                    &handle.inner.debug_log_enabled,
                    || format!("dht bootstrap dns resolve timeout host={host}"),
                );
            }
        }
    }

    if addrs.is_empty() {
        return;
    }

    let bootstrap_actions = {
        let mut guard = dht.lock();
        guard.bootstrap(&addrs, handle.inner.clock.now_ms())
    };
    match bootstrap_actions {
        Ok(acts) => {
            emit_debug_gated(
                handle.inner.debug_log.as_ref(),
                &handle.inner.debug_log_enabled,
                || {
                    format!(
                        "dht bootstrap sent packets={} endpoints={}",
                        acts.len(),
                        addrs.len()
                    )
                },
            );
            dispatch_dht_actions(handle, acts, active_lookups, Some(sock)).await;
        }
        Err(err) => {
            emit_debug_gated(
                handle.inner.debug_log.as_ref(),
                &handle.inner.debug_log_enabled,
                || format!("dht bootstrap failed: {err}"),
            );
        }
    }
}

async fn kick_pending_dht_lookups(
    handle: &SessionHandle,
    active_lookups: &mut std::collections::HashMap<TorrentId, ActiveDhtTorrent>,
    sock: &dyn TransportDatagram,
    now_ms: u64,
) {
    let Some(ref dht) = handle.inner.dht_engine else {
        return;
    };
    let mut to_dispatch = Vec::new();
    for entry in active_lookups.values_mut() {
        let ih = entry.info_hash;
        if handle.inner.private_info_hashes.read().contains(&ih) {
            continue;
        }
        let spec = resolve_dht_announce_spec(handle, entry.is_seed);
        let res = {
            let mut guard = dht.lock();
            if guard.active_query_count() < 32 {
                guard.get_peers_with_announce(ih, false, spec, now_ms).ok()
            } else {
                None
            }
        };
        if let Some(acts) = res {
            entry.last_announce_ms = now_ms;
            to_dispatch.extend(acts);
        }
    }
    if !to_dispatch.is_empty() {
        dispatch_dht_actions(handle, to_dispatch, active_lookups, Some(sock)).await;
    }
}

async fn run_compartment_epoch_watcher(handle: SessionHandle, mut epoch_rx: watch::Receiver<u64>) {
    let mut shutdown_rx = handle.inner.shutdown_tx.subscribe();
    let _ = epoch_rx.borrow_and_update();
    loop {
        tokio::select! {
            biased;
            () = wait_shutdown(&mut shutdown_rx) => break,
            changed = epoch_rx.changed() => {
                if changed.is_err() || handle.inner.shutdown_flag.load(Ordering::Acquire) {
                    break;
                }
                let next_epoch = handle
                    .inner
                    .active_public_epoch
                    .fetch_add(1, Ordering::AcqRel)
                    .saturating_add(1);
                let _ = handle.inner.active_public_epoch_tx.send(next_epoch);

                handle.inner.transport.clear_dns_pool();
                if let Some(ref client) = handle.inner.tracker_client {
                    client.clear_udp_connection_cache();
                }
                handle.inner.webseed_client.clear_pool();
                handle.inner.passive_external_ip.lock().clear();

                if let Some(ref dht) = handle.inner.dht_engine {
                    let _ = dht
                        .lock()
                        .rotate_identity_for_exit_change(handle.inner.clock.now_ms());
                }
                let _ = handle
                    .inner
                    .dht_cmd_tx
                    .send(DhtCmd::ResetForExitChange)
                    .await;

                let mut new_public_secret = [0_u8; 32];
                if getrandom::fill(&mut new_public_secret).is_err() {
                    emit_debug_gated(
                        handle.inner.debug_log.as_ref(),
                        &handle.inner.debug_log_enabled,
                        || "exit rotation csprng failed for public tracker key secret".to_owned(),
                    );
                    continue;
                }

                let mut replies = Vec::with_capacity(handle.inner.shards.len());
                for shard in &handle.inner.shards {
                    let (tx, rx) = oneshot::channel();
                    if shard
                        .send(ShardCmd::RotatePublicIdentityForExitChange {
                            public_epoch: next_epoch,
                            new_public_tracker_key_secret: new_public_secret,
                            pause_partial_on_exit_change: handle
                                .inner
                                .options
                                .pause_public_partial_on_exit_change,
                            jitter_range_ms: handle.inner.options.exit_rotation_jitter_range_ms,
                            reply: tx,
                        })
                        .await
                        .is_ok()
                    {
                        replies.push(rx);
                    }
                }
                for rx in replies {
                    let _ = rx.await;
                }

                handle
                    .inner
                    .completed_public_epoch
                    .store(next_epoch, Ordering::Release);
                let _ = handle.inner.completed_public_epoch_tx.send(next_epoch);
            }
        }
    }
}

async fn handle_dht_cmd(
    handle: &SessionHandle,
    cmd: DhtCmd,
    active_lookups: &mut std::collections::HashMap<TorrentId, ActiveDhtTorrent>,
    last_bootstrap_ms: &mut Option<u64>,
    sock: Option<&dyn TransportDatagram>,
) {
    match cmd {
        DhtCmd::ResetForExitChange => {
            if let Some(ref dht) = handle.inner.dht_engine {
                let mut guard = dht.lock();
                for entry in active_lookups.values() {
                    guard.cancel_lookup(entry.info_hash);
                }
            }
            active_lookups.clear();
            *last_bootstrap_ms = None;
        }
        DhtCmd::CancelTorrent(id) => {
            if let Some(removed) = active_lookups.remove(&id)
                && !active_lookups
                    .values()
                    .any(|e| e.info_hash == removed.info_hash)
                && let Some(ref dht) = handle.inner.dht_engine
            {
                dht.lock().cancel_lookup(removed.info_hash);
            }
        }
        DhtCmd::GetPeers {
            id,
            info_hash,
            is_private,
            is_seed,
        } => {
            if is_private || handle.inner.private_info_hashes.read().contains(&info_hash) {
                active_lookups.remove(&id);
                if let Some(ref dht) = handle.inner.dht_engine {
                    dht.lock().mark_private(info_hash);
                }
                return;
            }
            let Some(ref dht) = handle.inner.dht_engine else {
                return;
            };
            let now_ms = handle.inner.clock.now_ms();
            active_lookups.insert(
                id,
                ActiveDhtTorrent {
                    info_hash,
                    is_seed,
                    last_announce_ms: now_ms,
                },
            );
            if let Some(s) = sock {
                maybe_lazy_dht_bootstrap(handle, last_bootstrap_ms, s, active_lookups).await;
            }
            let spec = resolve_dht_announce_spec(handle, is_seed);
            let actions_res = {
                let mut guard = dht.lock();
                guard.get_peers_with_announce(info_hash, is_private, spec, now_ms)
            };
            if let Ok(actions) = actions_res {
                push_bounded_log(&handle.inner.dht_queries_log, (id, info_hash));
                dispatch_dht_actions(handle, actions, active_lookups, sock).await;
            }
        }
    }
}

async fn dispatch_dht_actions(
    handle: &SessionHandle,
    actions: Vec<DhtAction>,
    active_lookups: &std::collections::HashMap<TorrentId, ActiveDhtTorrent>,
    sock: Option<&dyn TransportDatagram>,
) {
    for act in actions {
        match act {
            DhtAction::SendPacket { to, payload } => {
                if let Some(ih) = bt_dht::krpc_query_info_hash(&payload)
                    && handle.inner.private_info_hashes.read().contains(&ih)
                {
                    if let Some(ref dht) = handle.inner.dht_engine {
                        dht.lock().mark_private(ih);
                    }
                    continue;
                }
                if let Some(s) = sock {
                    let _ = s.send_to(&payload, &TargetEndpoint::SocketAddr(to)).await;
                }
            }
            DhtAction::DiscoveredPeers { info_hash, peers } => {
                if handle.inner.private_info_hashes.read().contains(&info_hash) {
                    continue;
                }
                if let Some(entry) = handle.lookup_by_handshake_hash_internal(&info_hash)
                    && active_lookups.contains_key(&entry.id)
                    && let Some(shard) = handle.inner.shards.get(entry.shard_idx)
                {
                    emit_debug_gated(
                        handle.inner.debug_log.as_ref(),
                        &handle.inner.debug_log_enabled,
                        || {
                            format!(
                                "dht discovered peers id={} count={}",
                                entry.id.0,
                                peers.len()
                            )
                        },
                    );
                    let _ = shard
                        .send(ShardCmd::AddDiscoveredPeers {
                            id: entry.id,
                            expected_generation: Some(entry.generation),
                            addrs: peers,
                            source: PeerSource::Dht,
                        })
                        .await;
                }
            }
            DhtAction::SampledInfoHashes(_) => {}
        }
    }
}

impl SessionHandle {
    fn lookup_by_handshake_hash_internal(&self, ih: &InfoHashV1) -> Option<TorrentIndexEntry> {
        self.inner.index.read().get_by_handshake_hash(ih).cloned()
    }
}

async fn run_lsd_loop(handle: SessionHandle, mut cmd_rx: mpsc::Receiver<LsdCmd>, listen_port: u16) {
    let mut shutdown_rx = handle.inner.shutdown_tx.subscribe();
    loop {
        let cmd_opt = tokio::select! {
            biased;
            () = wait_shutdown(&mut shutdown_rx) => break,
            c = cmd_rx.recv() => c,
        };
        let Some(cmd) = cmd_opt else {
            break;
        };
        match cmd {
            LsdCmd::Announce {
                info_hash,
                is_private,
                ..
            } => {
                if is_private || handle.inner.private_info_hashes.read().contains(&info_hash) {
                    continue;
                }
                let policy = handle.inner.transport.policy();
                let now_ms = handle.inner.clock.now_ms();
                let pkt_opt = {
                    let mut lsd = handle.inner.lsd_service.lock();
                    lsd.build_announce_packet(policy, is_private, listen_port, info_hash, now_ms)
                };
                if let Ok(Some(pkt)) = pkt_opt {
                    push_bounded_log(&handle.inner.lsd_packets_log, (info_hash, pkt.clone()));
                    if let Ok(sock) = handle.inner.transport.bind_udp(0).await {
                        let _ = sock
                            .send_to(
                                &pkt,
                                &TargetEndpoint::SocketAddr(crate::nat_lsd::LSD_MULTICAST_V4),
                            )
                            .await;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod sec19_tests {
    use super::*;
    use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend, StorageBackend};
    use bt_net::{CompartmentPolicy, DnsPolicy, SimNetHarness, StrictTlsConfig};
    use bt_sim::{SimClock, SimDisk, SimDiskConfig};
    use bt_state::EphemeralStateStore;
    use bt_wire::MsePolicy;
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn sec19_run_lsd_loop_drops_queued_announce_when_marked_private() {
        let harness = SimNetHarness::new(0x5EC19);
        harness.add_interface("eth0", vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))]);
        let tls = StrictTlsConfig::with_custom_roots(std::iter::empty())
            .unwrap_or_else(|e| panic!("tls init failed: {e}"));
        let transport = Arc::new(harness.transport(
            CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "eth0",
            tls.clone(),
        ));
        let clock_dyn: Arc<dyn Clock> = Arc::new(SimClock::new());
        let backend = Arc::new(SimStorageBackend::new(SimDisk::new(
            SimDiskConfig::default(),
            19,
        )));
        let disk = Arc::new(BtDiskEngine::with_backend(
            DiskConfig::default(),
            backend as Arc<dyn StorageBackend>,
            Arc::clone(&clock_dyn),
        ));
        let state: Arc<dyn StateStore> = Arc::new(EphemeralStateStore::new_locked());
        let mut opts = SessionOptions::new(
            SessionConfig {
                swarm_shards: 1,
                mse_policy: MsePolicy::Disabled,
                ..SessionConfig::default()
            },
            tls,
        );
        opts.enable_dht = false;
        opts.enable_dht_socket = false;
        let handle = SessionSupervisor::start(opts, clock_dyn, transport, disk, state)
            .await
            .unwrap_or_else(|e| panic!("start failed: {e}"));

        let ih = InfoHashV1([0x99_u8; 20]);
        handle.inner.private_info_hashes.write().insert(ih);
        let (lsd_tx, lsd_rx) = mpsc::channel(8);
        lsd_tx
            .send(LsdCmd::Announce {
                id: TorrentId(19),
                info_hash: ih,
                is_private: false,
            })
            .await
            .unwrap_or_else(|e| panic!("send lsd cmd failed: {e}"));
        drop(lsd_tx);

        run_lsd_loop(handle.clone(), lsd_rx, 6881).await;
        assert!(
            handle.recorded_lsd_packets().is_empty(),
            "queued LSD announce for now-private info_hash must be dropped"
        );
        handle.shutdown().await;
    }
}

#[cfg(test)]
mod h15_tests {
    use super::*;
    use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend, StorageBackend};
    use bt_net::{CompartmentPolicy, DnsPolicy, SimNetHarness, StrictTlsConfig};
    use bt_sim::{SimClock, SimDisk, SimDiskConfig};
    use bt_state::EphemeralStateStore;
    use bt_wire::MsePolicy;
    use std::net::Ipv4Addr;

    struct CaptureUdpTransport {
        inner: Arc<dyn NetTransport>,
        bound_udp: Arc<parking_lot::Mutex<Option<SocketAddr>>>,
    }

    impl NetTransport for CaptureUdpTransport {
        fn policy(&self) -> &CompartmentPolicy {
            self.inner.policy()
        }

        fn is_compartment_ready(&self) -> bool {
            self.inner.is_compartment_ready()
        }

        fn connect_tcp(
            &self,
            target: TargetEndpoint,
        ) -> BoxFuture<'_, Result<Box<dyn bt_net::TransportStream>, NetError>> {
            self.inner.connect_tcp(target)
        }

        fn listen_tcp(
            &self,
            bind_port: u16,
        ) -> BoxFuture<'_, Result<Box<dyn TransportListener>, NetError>> {
            self.inner.listen_tcp(bind_port)
        }

        fn bind_udp(
            &self,
            bind_port: u16,
        ) -> BoxFuture<'_, Result<Box<dyn TransportDatagram>, NetError>> {
            let bound_udp = Arc::clone(&self.bound_udp);
            Box::pin(async move {
                let sock = self.inner.bind_udp(bind_port).await?;
                if let Ok(addr) = sock.local_addr() {
                    *bound_udp.lock() = Some(addr);
                }
                Ok(sock)
            })
        }

        fn dns(&self) -> &dyn bt_net::DnsResolver {
            self.inner.dns()
        }

        fn clear_dns_pool(&self) {
            self.inner.clear_dns_pool();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dht_loop_runs_on_tick_while_idle_and_under_packet_flood() {
        let harness = SimNetHarness::new(0x4150);
        harness.add_interface("eth0", vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))]);
        harness.add_interface("peer0", vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20))]);
        let tls = StrictTlsConfig::with_custom_roots(std::iter::empty())
            .unwrap_or_else(|e| panic!("tls init failed: {e}"));
        let bound_udp = Arc::new(parking_lot::Mutex::new(None));
        let base_transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
            CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "eth0",
            tls.clone(),
        ));
        let transport: Arc<dyn NetTransport> = Arc::new(CaptureUdpTransport {
            inner: base_transport,
            bound_udp: Arc::clone(&bound_udp),
        });
        let peer_transport = harness.transport(
            CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "peer0",
            tls.clone(),
        );
        let sim_clock = SimClock::new();
        let clock_dyn: Arc<dyn Clock> = Arc::new(sim_clock.clone());
        let backend = Arc::new(SimStorageBackend::new(SimDisk::new(
            SimDiskConfig::default(),
            15,
        )));
        let disk = Arc::new(BtDiskEngine::with_backend(
            DiskConfig::default(),
            backend as Arc<dyn StorageBackend>,
            Arc::clone(&clock_dyn),
        ));
        let state: Arc<dyn StateStore> = Arc::new(EphemeralStateStore::new_locked());
        let mut opts = SessionOptions::new(
            SessionConfig {
                swarm_shards: 1,
                mse_policy: MsePolicy::Disabled,
                ..SessionConfig::default()
            },
            tls,
        );
        opts.enable_dht = true;
        opts.enable_dht_socket = true;
        opts.enable_tcp_listener = false;
        opts.enable_utp = false;
        let handle = SessionSupervisor::start(opts, clock_dyn, transport, disk, state)
            .await
            .unwrap_or_else(|e| panic!("start failed: {e}"));

        // Wait until the DHT socket has bound.
        let mut bound_addr = None;
        for _ in 0..100 {
            if let Some(a) = *bound_udp.lock() {
                bound_addr = Some(a);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let dht_addr = bound_addr.unwrap_or_else(|| panic!("dht socket did not bind"));
        let dht = handle
            .inner
            .dht_engine
            .as_ref()
            .unwrap_or_else(|| panic!("dht engine missing"))
            .clone();

        // 1) Idle tick check (`active_lookups` is empty): seeding a bootstrap query must expire
        // via `on_tick` as virtual time advances in 1s increments.
        let now = sim_clock.now_ms();
        let _ = dht
            .lock()
            .bootstrap(&[SocketAddr::from(([93, 184, 216, 1], 6881))], now);
        assert!(dht.lock().active_query_count() > 0);
        for _ in 0..20 {
            sim_clock.advance_ms(1_000);
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            if dht.lock().active_query_count() == 0 {
                break;
            }
        }
        assert_eq!(
            dht.lock().active_query_count(),
            0,
            "DHT on_tick must fire while active_lookups is empty (idle)"
        );

        // 2) Packet flood (> 1 pkt/s) check: send packets continuously to the DHT socket every
        // 100ms of virtual time and verify `next_tick_at_ms` still fires `on_tick`.
        let flood_sock = peer_transport
            .bind_udp(0)
            .await
            .unwrap_or_else(|e| panic!("flood bind failed: {e}"));
        let flood_now = sim_clock.now_ms();
        let _ = dht
            .lock()
            .bootstrap(&[SocketAddr::from(([93, 184, 216, 2], 6881))], flood_now);
        assert!(dht.lock().active_query_count() > 0);

        let target = TargetEndpoint::SocketAddr(dht_addr);
        for _ in 0..150 {
            let _ = flood_sock.send_to(b"d1:y1:q1:qd", &target).await;
            harness.deliver_due_now();
            sim_clock.advance_ms(100);
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            if dht.lock().active_query_count() == 0 {
                break;
            }
        }
        assert_eq!(
            dht.lock().active_query_count(),
            0,
            "DHT on_tick must not starve under >1 pkt/s traffic"
        );

        handle.shutdown().await;
    }
}
