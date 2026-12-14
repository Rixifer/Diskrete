//! Compartment-bound HTTP(S) & UDP (BEP 15/41) tracker client implementing [`TrackerBackend`].

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bt_metainfo::InfoHashV1;
use bt_net::http::{MAX_HTTP_HEADER_BYTES, read_http_response_incremental};
use bt_net::{
    AddressFamilyPolicy, CompartmentPolicy, NetError, NetTransport, PrivacyPolicy, ProxyKind,
    ProxyUdpMode, ProxyUdpSessionKey, RustlsTransportStream, StrictTlsConfig, TargetEndpoint,
    TransportDatagram, TransportStream, apply_privacy_http_headers,
    build_tracker_announce_privacy_with_iface,
};
use bt_sim::{BoxFuture, Clock};
use bt_wire::normalize_ip;
use tokio::sync::Notify;

use crate::bencode_wire::{
    MAX_TRACKER_BODY_BYTES, ScrapeResponse, decode_http_announce_payload, decode_http_scrape_body,
    resolve_reply_non_compact_peers,
};
use crate::udp::{
    BEP15_ACTION_ERROR, BEP15_ANNOUNCE_RESP_MIN_LEN, BEP15_BASE_RETRY_SECS, BEP15_CONN_ID_TTL_MS,
    BEP15_CONNECT_LEN, BEP15_ERROR_HEADER_LEN, UdpScrapeEntry, decode_udp_announce_response,
    decode_udp_connect_response, decode_udp_scrape_response, encode_udp_announce_request,
    encode_udp_connect_request, encode_udp_scrape_request, extract_udp_reply_tx_id,
};
use crate::url::{
    HttpAnnounceExtras, ParsedTrackerUrl, TrackerScheme, TrackerUrlPolicy,
    build_http_announce_path_and_query, build_http_scrape_path_and_query, derive_scrape_url,
    parse_tracker_url_basic, validate_redirect_url, validate_ssrf_ip, validate_tracker_url,
};
use crate::{AnnounceRequest, AnnounceResponse, TrackerBackend, TrackerError, TrackerEvent};

/// Default maximum HTTP 30x redirect hops (`5`).
pub const DEFAULT_TRACKER_MAX_REDIRECTS: usize = 5;
/// Default HTTP tracker request timeout (`15_000 ms`).
pub const DEFAULT_TRACKER_HTTP_TIMEOUT_MS: u64 = 15_000;
/// Default maximum UDP retransmit attempts (`4` -> timeouts `15s, 30s, 60s, 120s, 240s`).
pub const DEFAULT_UDP_MAX_RETRANSMITS: u32 = 4;
/// Maximum cached BEP 15 UDP `connection_id` entries retained in memory.
const MAX_UDP_CONN_CACHE_ENTRIES: usize = 1_024;
/// Maximum idle HTTP/HTTPS keep-alive streams retained per pool key.
const MAX_HTTP_POOL_IDLE_PER_KEY: usize = 2;
/// Maximum total idle HTTP/HTTPS keep-alive streams retained across all keys.
const MAX_HTTP_POOL_TOTAL_IDLE: usize = 32;
/// Idle TTL for pooled HTTP/HTTPS keep-alive streams (`30_000 ms`).
const HTTP_POOL_IDLE_TTL_MS: u64 = 30_000;

/// Configuration for [`CompartmentTrackerClient`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackerClientConfig {
    pub url_policy: TrackerUrlPolicy,
    pub max_redirects: usize,
    pub max_body_bytes: usize,
    pub http_timeout_ms: u64,
    pub udp_retransmit_base_secs: u64,
    pub udp_max_retransmits: u32,
    pub udp_conn_id_ttl_ms: u64,
    pub encode_bep41_url_data: bool,
    pub announce_ip: Option<String>,
    pub announce_port: Option<u16>,
    pub public_only_trackers: HashSet<String>,
}

impl Default for TrackerClientConfig {
    fn default() -> Self {
        Self {
            url_policy: TrackerUrlPolicy::default(),
            max_redirects: DEFAULT_TRACKER_MAX_REDIRECTS,
            max_body_bytes: MAX_TRACKER_BODY_BYTES,
            http_timeout_ms: DEFAULT_TRACKER_HTTP_TIMEOUT_MS,
            udp_retransmit_base_secs: BEP15_BASE_RETRY_SECS,
            udp_max_retransmits: DEFAULT_UDP_MAX_RETRANSMITS,
            udp_conn_id_ttl_ms: BEP15_CONN_ID_TTL_MS,
            encode_bep41_url_data: true,
            announce_ip: None,
            announce_port: None,
            public_only_trackers: HashSet::new(),
        }
    }
}

/// Optional per-request runtime overrides for tiered swarm managers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnnounceRuntimeContext<'a> {
    pub real_listen_port: u16,
    pub iface_has_v6: bool,
    pub ipv4_override: Option<Ipv4Addr>,
    pub ipv6_override: Option<Ipv6Addr>,
    pub tracker_id: Option<&'a str>,
    pub key: Option<u32>,
    pub is_i2p_torrent: bool,
    pub is_session_public_tracker: bool,
}

struct UdpExchangeSpec {
    expected_tx_id: u32,
    min_valid_len: usize,
    max_retransmits: u32,
}

#[derive(Clone)]
struct CachedUdpConn {
    sock: Arc<dyn TransportDatagram>,
    connection_id: u64,
    obtained_at_ms: u64,
    target: TargetEndpoint,
    target_is_v6: bool,
    compartment_epoch: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum TrackerProxyPolicyKey {
    Clearnet,
    VpnInterface {
        if_name: String,
        address_family: u8,
    },
    Proxy {
        kind: u8,
        host: String,
        port: u16,
        username: Option<String>,
        proxy_hostnames: bool,
        bind_interface: Option<String>,
    },
    I2pSam {
        sam_endpoint: SocketAddr,
    },
    Unconfigured,
}

impl TrackerProxyPolicyKey {
    fn from_policy(policy: &CompartmentPolicy) -> Self {
        match policy {
            CompartmentPolicy::Clearnet { .. } => Self::Clearnet,
            CompartmentPolicy::VpnInterface {
                if_name,
                address_family,
                ..
            } => Self::VpnInterface {
                if_name: if_name.clone(),
                address_family: match address_family {
                    AddressFamilyPolicy::AutoFromInterface => 0,
                    AddressFamilyPolicy::Ipv4Only => 1,
                    AddressFamilyPolicy::Ipv6Only => 2,
                },
            },
            CompartmentPolicy::Proxy {
                kind,
                host,
                port,
                auth,
                proxy_hostnames,
                bind_interface,
                ..
            } => Self::Proxy {
                kind: match kind {
                    ProxyKind::Socks5 => 0,
                    ProxyKind::HttpConnect => 1,
                },
                host: host.to_ascii_lowercase(),
                port: *port,
                username: auth.as_ref().map(|a| a.username.clone()),
                proxy_hostnames: *proxy_hostnames,
                bind_interface: bind_interface.clone(),
            },
            CompartmentPolicy::I2pSam { sam_endpoint } => Self::I2pSam {
                sam_endpoint: *sam_endpoint,
            },
            CompartmentPolicy::Unconfigured => Self::Unconfigured,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct TrackerHttpPoolKey {
    origin: (TrackerScheme, String, u16),
    proxy_policy: TrackerProxyPolicyKey,
    compartment_epoch: u64,
    pinned_ip: Option<IpAddr>,
}

struct PooledHttpStream {
    stream: Box<dyn TransportStream>,
    inserted_at_ms: u64,
}

struct TrackerHttpPool {
    idle: BTreeMap<TrackerHttpPoolKey, VecDeque<PooledHttpStream>>,
    total_idle: usize,
    generation: u64,
}

impl TrackerHttpPool {
    const fn new() -> Self {
        Self {
            idle: BTreeMap::new(),
            total_idle: 0,
            generation: 0,
        }
    }

    fn evict_expired(&mut self, now_ms: u64, current_epoch: u64) {
        let mut removed = 0_usize;
        self.idle.retain(|k, q| {
            if k.compartment_epoch != current_epoch {
                removed = removed.saturating_add(q.len());
                return false;
            }
            q.retain(|entry| {
                let keep = now_ms.saturating_sub(entry.inserted_at_ms) < HTTP_POOL_IDLE_TTL_MS;
                if !keep {
                    removed = removed.saturating_add(1);
                }
                keep
            });
            !q.is_empty()
        });
        self.total_idle = self.total_idle.saturating_sub(removed);
    }
}

#[derive(Debug)]
struct TorrentCancelEntry {
    paused: AtomicBool,
    epoch: AtomicU64,
    notify: Arc<Notify>,
}

impl TorrentCancelEntry {
    fn new() -> Self {
        Self {
            paused: AtomicBool::new(false),
            epoch: AtomicU64::new(0),
            notify: Arc::new(Notify::new()),
        }
    }
}

#[derive(Clone)]
struct AnnounceCancelToken {
    global_epoch: u64,
    torrent_entry: Option<(Arc<TorrentCancelEntry>, u64)>,
}

/// HTTP(S) and BEP 15/41 UDP tracker backend bound strictly to [`NetTransport`]
/// and [`Clock`].
pub struct CompartmentTrackerClient {
    transport: Arc<dyn NetTransport>,
    tls: StrictTlsConfig,
    privacy: PrivacyPolicy,
    clock: Arc<dyn Clock>,
    config: TrackerClientConfig,
    paused: Arc<AtomicBool>,
    cancel_epoch: Arc<AtomicU64>,
    cancel_notify: Arc<Notify>,
    torrent_cancels: Mutex<BTreeMap<InfoHashV1, Arc<TorrentCancelEntry>>>,
    udp_conn_cache: Mutex<BTreeMap<(ProxyUdpSessionKey, Option<InfoHashV1>), CachedUdpConn>>,
    udp_cache_gen: AtomicU64,
    http_pool: Mutex<TrackerHttpPool>,
    compartment_epoch_rx: Option<tokio::sync::watch::Receiver<u64>>,
}

impl CompartmentTrackerClient {
    /// Creates a new tracker client routing 100% of HTTP(S)/UDP/DNS traffic through `transport`.
    #[must_use]
    pub fn new(
        transport: Arc<dyn NetTransport>,
        tls: StrictTlsConfig,
        privacy: PrivacyPolicy,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let compartment_epoch_rx = transport.subscribe_compartment_epoch();
        Self {
            transport,
            tls,
            privacy,
            clock,
            config: TrackerClientConfig::default(),
            paused: Arc::new(AtomicBool::new(false)),
            cancel_epoch: Arc::new(AtomicU64::new(0)),
            cancel_notify: Arc::new(Notify::new()),
            torrent_cancels: Mutex::new(BTreeMap::new()),
            udp_conn_cache: Mutex::new(BTreeMap::new()),
            udp_cache_gen: AtomicU64::new(0),
            http_pool: Mutex::new(TrackerHttpPool::new()),
            compartment_epoch_rx,
        }
    }

    /// Replaces client configuration.
    #[must_use]
    pub fn with_config(mut self, config: TrackerClientConfig) -> Self {
        self.config = config;
        self
    }

    /// Returns a reference to the client configuration.
    #[must_use]
    pub const fn config(&self) -> &TrackerClientConfig {
        &self.config
    }

    /// Returns a reference to the underlying [`NetTransport`].
    #[must_use]
    pub fn transport(&self) -> &Arc<dyn NetTransport> {
        &self.transport
    }

    /// Aborts any in-flight HTTP/UDP announces immediately and puts the client into paused state.
    pub fn pause(&self) {
        self.paused.store(true, Ordering::Release);
        self.cancel_epoch.fetch_add(1, Ordering::AcqRel);
        self.cancel_notify.notify_waiters();
    }

    /// Resumes announce execution after [`Self::pause`].
    pub fn resume(&self) {
        self.paused.store(false, Ordering::Release);
    }

    /// Returns `true` if [`Self::pause`] is currently active.
    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    fn torrent_cancel_entry(&self, info_hash: InfoHashV1) -> Arc<TorrentCancelEntry> {
        let mut guard = self
            .torrent_cancels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(
            guard
                .entry(info_hash)
                .or_insert_with(|| Arc::new(TorrentCancelEntry::new())),
        )
    }

    /// Cancels non-stopped announces ONLY for `info_hash` without interrupting sibling torrents
    /// and while still permitting `TrackerEvent::Stopped` to deliver cleanly.
    pub fn pause_torrent(&self, info_hash: InfoHashV1) {
        let entry = self.torrent_cancel_entry(info_hash);
        entry.paused.store(true, Ordering::Release);
        entry.epoch.fetch_add(1, Ordering::AcqRel);
        entry.notify.notify_waiters();
    }

    /// Cancels in-flight announces for `info_hash` without pausing future announces.
    pub fn cancel_torrent_inflight(&self, info_hash: InfoHashV1) {
        let entry = self.torrent_cancel_entry(info_hash);
        entry.epoch.fetch_add(1, Ordering::AcqRel);
        entry.notify.notify_waiters();
    }

    /// Resumes announces for `info_hash` after [`Self::pause_torrent`].
    pub fn resume_torrent(&self, info_hash: InfoHashV1) {
        let entry = self.torrent_cancel_entry(info_hash);
        entry.paused.store(false, Ordering::Release);
    }

    /// Returns `true` if `info_hash` is currently paused via [`Self::pause_torrent`].
    #[must_use]
    pub fn is_torrent_paused(&self, info_hash: InfoHashV1) -> bool {
        self.torrent_cancels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&info_hash)
            .is_some_and(|e| e.paused.load(Ordering::Acquire))
    }

    fn current_compartment_epoch(&self) -> u64 {
        self.compartment_epoch_rx
            .as_ref()
            .map_or(0, |rx| *rx.borrow())
    }

    /// Clears cached BEP 15 UDP `connection_id` entries and pooled HTTP/HTTPS streams
    /// (e.g., on compartment/interface swap).
    pub fn clear_udp_connection_cache(&self) {
        self.udp_cache_gen.fetch_add(1, Ordering::AcqRel);
        let mut guard = self
            .udp_conn_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clear();
        drop(guard);
        self.clear_http_connection_pool();
    }

    /// Clears all idle pooled HTTP/HTTPS keep-alive connections.
    pub fn clear_http_connection_pool(&self) {
        let mut guard = self
            .http_pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.generation = guard.generation.saturating_add(1);
        guard.idle.clear();
        guard.total_idle = 0;
    }

    /// Returns the number of idle pooled HTTP/HTTPS keep-alive connections currently cached.
    #[must_use]
    pub fn http_pool_idle_count(&self) -> usize {
        let now_ms = self.clock.now_ms();
        let epoch = self.current_compartment_epoch();
        let mut guard = self
            .http_pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.evict_expired(now_ms, epoch);
        guard.total_idle
    }

    /// Returns the number of cached UDP `connection_id` sessions (useful for cache-keying tests).
    #[must_use]
    pub fn udp_cache_len(&self) -> usize {
        let guard = self
            .udp_conn_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.len()
    }

    /// Shared skip predicate mirrored identically across dispatcher and timer scheduler.
    #[must_use]
    pub fn should_skip_for_torrent(
        &self,
        url: &str,
        is_private: bool,
        is_i2p_torrent: bool,
        is_session_public_tracker: bool,
        policy: &CompartmentPolicy,
    ) -> bool {
        should_skip_tracker_url(
            url,
            is_private,
            is_i2p_torrent,
            is_session_public_tracker,
            policy,
            &self.config,
        )
    }

    /// Performs an announce with explicit swarm privacy/endpoint context and cancellation support.
    pub async fn announce_with_context(
        &self,
        url: &str,
        req: AnnounceRequest,
        ctx: AnnounceRuntimeContext<'_>,
    ) -> Result<AnnounceResponse, TrackerError> {
        if self.is_paused() {
            return Err(TrackerError::Transport(NetError::ConnectionReset));
        }
        let torrent_entry = if req.event == TrackerEvent::Stopped {
            None
        } else {
            let entry = self.torrent_cancel_entry(req.info_hash);
            if entry.paused.load(Ordering::Acquire) {
                return Err(TrackerError::Transport(NetError::ConnectionReset));
            }
            let epoch = entry.epoch.load(Ordering::Acquire);
            Some((entry, epoch))
        };
        if req.is_private
            && (ctx.is_session_public_tracker || is_public_only_tracker(&self.config, url))
        {
            return Err(TrackerError::PrivatePolicyViolation);
        }

        let parsed = validate_tracker_url(url, &self.config.url_policy)?;
        if req.is_private && is_public_only_tracker_parsed(&self.config, &parsed) {
            return Err(TrackerError::PrivatePolicyViolation);
        }
        self.check_compartment_allows_url(&parsed, ctx.is_i2p_torrent)?;

        let token = AnnounceCancelToken {
            global_epoch: self.cancel_epoch.load(Ordering::Acquire),
            torrent_entry,
        };
        let res = match parsed.scheme {
            TrackerScheme::Http | TrackerScheme::Https => {
                self.announce_http(parsed, &req, &ctx, &token).await
            }
            TrackerScheme::Udp => self.announce_udp(parsed, &req, &ctx, &token).await,
        };

        self.check_not_cancelled(&token)?;
        res
    }

    /// Executes a BEP 48 HTTP `/scrape` or BEP 15 UDP `action=2` scrape.
    pub async fn scrape(
        &self,
        announce_url: &str,
        hashes: &[InfoHashV1],
        is_private: bool,
    ) -> Result<ScrapeResponse, TrackerError> {
        if self.is_paused() {
            return Err(TrackerError::Transport(NetError::ConnectionReset));
        }
        if is_private && is_public_only_tracker(&self.config, announce_url) {
            return Err(TrackerError::PrivatePolicyViolation);
        }
        let parsed = validate_tracker_url(announce_url, &self.config.url_policy)?;
        if is_private && is_public_only_tracker_parsed(&self.config, &parsed) {
            return Err(TrackerError::PrivatePolicyViolation);
        }
        self.check_compartment_allows_url(&parsed, false)?;
        let token = AnnounceCancelToken {
            global_epoch: self.cancel_epoch.load(Ordering::Acquire),
            torrent_entry: None,
        };

        match parsed.scheme {
            TrackerScheme::Http | TrackerScheme::Https => {
                let scrape_url = derive_scrape_url(announce_url).ok_or_else(|| {
                    TrackerError::InvalidResponse(
                        "announce URL does not support BEP 48 /scrape derivation".to_owned(),
                    )
                })?;
                let mut parsed_scrape = validate_tracker_url(&scrape_url, &self.config.url_policy)?;
                parsed_scrape.path_and_query =
                    build_http_scrape_path_and_query(&parsed_scrape.path_and_query, hashes);
                let (_status, body) = self
                    .execute_http_get_with_redirects(parsed_scrape, None, is_private, &token)
                    .await?;
                decode_http_scrape_body(&body)
            }
            TrackerScheme::Udp => self.scrape_udp(parsed, hashes, is_private, &token).await,
        }
    }

    fn check_compartment_allows_url(
        &self,
        parsed: &ParsedTrackerUrl,
        is_i2p_torrent: bool,
    ) -> Result<(), TrackerError> {
        let policy = self.transport.policy();
        if matches!(policy, CompartmentPolicy::Unconfigured) {
            return Err(TrackerError::Transport(NetError::PolicyRejected(
                "network compartment is not configured; complete initial setup".to_owned(),
            )));
        }
        if parsed.scheme == TrackerScheme::Udp
            && matches!(
                policy,
                CompartmentPolicy::I2pSam { .. }
                    | CompartmentPolicy::Proxy {
                        kind: ProxyKind::HttpConnect,
                        ..
                    }
                    | CompartmentPolicy::Proxy {
                        udp_mode: ProxyUdpMode::Disabled,
                        ..
                    }
            )
        {
            return Err(TrackerError::UnsupportedScheme(format!(
                "udp:// disabled under active compartment policy for '{}'",
                parsed.host
            )));
        }

        if !self.config.url_policy.allow_i2p_mixed {
            let is_i2p_compartment = matches!(policy, CompartmentPolicy::I2pSam { .. });
            if parsed.is_i2p && !is_i2p_compartment {
                return Err(TrackerError::Transport(NetError::PolicyRejected(
                    ".i2p tracker blocked outside I2P compartment (allow_i2p_mixed=false)"
                        .to_owned(),
                )));
            }
            if is_i2p_torrent && !parsed.is_i2p {
                return Err(TrackerError::Transport(NetError::PolicyRejected(
                    "clearnet tracker blocked on I2P torrent (allow_i2p_mixed=false)".to_owned(),
                )));
            }
            if is_i2p_compartment && !parsed.is_i2p {
                return Err(TrackerError::Transport(NetError::PolicyRejected(
                    "non-.i2p tracker blocked inside I2P compartment".to_owned(),
                )));
            }
        }

        if let Ok(ip) = parsed.host.parse::<IpAddr>() {
            match (policy, ip) {
                (
                    CompartmentPolicy::VpnInterface {
                        address_family: AddressFamilyPolicy::Ipv4Only,
                        ..
                    },
                    IpAddr::V6(_),
                ) => {
                    return Err(TrackerError::Transport(NetError::AddressFamilySuppressed {
                        family: "ipv6",
                    }));
                }
                (
                    CompartmentPolicy::VpnInterface {
                        address_family: AddressFamilyPolicy::Ipv6Only,
                        ..
                    },
                    IpAddr::V4(_),
                ) => {
                    return Err(TrackerError::Transport(NetError::AddressFamilySuppressed {
                        family: "ipv4",
                    }));
                }
                _ => {}
            }
        }

        Ok(())
    }

    async fn resolve_targets_for_connect(
        &self,
        parsed: &ParsedTrackerUrl,
        is_redirect: bool,
    ) -> Result<Vec<(TargetEndpoint, bool)>, TrackerError> {
        let policy = self.transport.policy();
        if matches!(
            policy,
            CompartmentPolicy::Proxy {
                proxy_hostnames: true,
                ..
            }
        ) {
            crate::url::validate_proxy_remote_dns_host(
                &parsed.host,
                self.config.url_policy.ssrf_policy,
            )?;
            return Ok(vec![(
                parsed.target_endpoint(),
                parsed.host.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()),
            )]);
        }
        if matches!(policy, CompartmentPolicy::I2pSam { .. }) {
            return Ok(vec![(
                parsed.target_endpoint(),
                parsed.host.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()),
            )]);
        }

        let clean_host = parsed
            .host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if let Ok(ip) = clean_host.parse::<IpAddr>() {
            validate_ssrf_ip(
                ip,
                &parsed.path,
                self.config.url_policy.ssrf_policy,
                is_redirect,
            )?;
            return Ok(vec![(
                TargetEndpoint::SocketAddr(SocketAddr::new(ip, parsed.port)),
                ip.is_ipv6(),
            )]);
        }

        let family = match policy {
            CompartmentPolicy::VpnInterface { address_family, .. } => *address_family,
            _ => AddressFamilyPolicy::AutoFromInterface,
        };
        let ips = self
            .transport
            .dns()
            .resolve(clean_host, family)
            .await
            .map_err(NetError::Dns)?;

        if ips.is_empty() {
            return Err(TrackerError::Transport(NetError::Dns(
                bt_net::DnsError::NoRecords,
            )));
        }

        let mut seen = HashSet::with_capacity(ips.len());
        let mut out = Vec::with_capacity(ips.len());
        for ip in ips {
            validate_ssrf_ip(
                ip,
                &parsed.path,
                self.config.url_policy.ssrf_policy,
                is_redirect,
            )?;
            if seen.insert(ip) {
                out.push((
                    TargetEndpoint::SocketAddr(SocketAddr::new(ip, parsed.port)),
                    ip.is_ipv6(),
                ));
            }
        }
        if out.is_empty() {
            return Err(TrackerError::Transport(NetError::Dns(
                bt_net::DnsError::NoRecords,
            )));
        }
        Ok(out)
    }

    /// Builds the privacy-scrubbed optional HTTP announce fields (`port`, `&ip=`, `&ipv4=`,
    /// `&ipv6=`) for `req` under this client's compartment and [`PrivacyPolicy`].
    pub(crate) fn http_announce_extras<'a>(
        &'a self,
        req: &AnnounceRequest,
        ctx: &AnnounceRuntimeContext<'a>,
        listen_port: u16,
    ) -> HttpAnnounceExtras<'a> {
        let priv_params = build_tracker_announce_privacy_with_iface(
            &self.privacy,
            self.transport.policy(),
            listen_port,
            req.is_private,
            req.event == TrackerEvent::Stopped,
            ctx.iface_has_v6,
        );

        HttpAnnounceExtras {
            reported_port: priv_params.reported_port,
            key: ctx.key,
            tracker_id: ctx.tracker_id,
            // SECURITY: Gated like `ipv4` / `ipv6` so a Proxy or I2P compartment never
            // volunteers the configured (real) address, with or without stealth mode.
            announce_ip: if priv_params.send_announce_ip {
                self.config.announce_ip.as_deref()
            } else {
                None
            },
            ipv4: if priv_params.send_ipv4 {
                ctx.ipv4_override
            } else {
                None
            },
            ipv6: if priv_params.send_ipv6 {
                ctx.ipv6_override
            } else {
                None
            },
        }
    }

    async fn announce_http(
        &self,
        parsed: ParsedTrackerUrl,
        req: &AnnounceRequest,
        ctx: &AnnounceRuntimeContext<'_>,
        token: &AnnounceCancelToken,
    ) -> Result<AnnounceResponse, TrackerError> {
        let listen_port = self
            .config
            .announce_port
            .unwrap_or(if ctx.real_listen_port == 0 {
                req.port
            } else {
                ctx.real_listen_port
            });
        let extras = self.http_announce_extras(req, ctx, listen_port);

        let (status, body) = self
            .execute_http_get_with_redirects(parsed, Some((req, &extras)), req.is_private, token)
            .await?;

        if status == 410 {
            if let Err(TrackerError::TrackerFailureReason(msg)) =
                decode_http_announce_payload(&body)
            {
                return Err(TrackerError::TrackerFailureReason(format!(
                    "HTTP 410 Gone: {msg}"
                )));
            }
            return Err(TrackerError::TrackerFailureReason(
                "HTTP 410 Gone".to_owned(),
            ));
        }
        if status >= 400 {
            if let Err(TrackerError::TrackerFailureReason(msg)) =
                decode_http_announce_payload(&body)
            {
                return Err(TrackerError::TrackerFailureReason(msg));
            }
            return Err(TrackerError::InvalidResponse(format!(
                "HTTP tracker returned status {status}"
            )));
        }

        let reply = decode_http_announce_payload(&body)?;
        let resolve_deadline_ms = self
            .clock
            .now_ms()
            .saturating_add(self.config.http_timeout_ms.min(5_000));
        let resolved = self
            .race_cancel_and_deadline(token, resolve_deadline_ms, async {
                Ok::<_, TrackerError>(
                    resolve_reply_non_compact_peers(
                        reply,
                        self.transport.policy(),
                        self.transport.dns(),
                    )
                    .await,
                )
            })
            .await?;
        Ok(resolved)
    }

    async fn execute_http_get_with_redirects(
        &self,
        initial_base: ParsedTrackerUrl,
        announce_params: Option<(&AnnounceRequest, &HttpAnnounceExtras<'_>)>,
        is_private: bool,
        token: &AnnounceCancelToken,
    ) -> Result<(u16, Vec<u8>), TrackerError> {
        let mut current_base = initial_base;
        let initial_origin = current_base.origin();
        let mut extra_headers: Vec<(String, String)> = Vec::new();
        apply_privacy_http_headers(&mut extra_headers, &self.privacy, is_private);

        for hop in 0..=self.config.max_redirects {
            self.check_not_cancelled(token)?;
            let is_redirect = hop > 0;
            let targets = self
                .resolve_targets_for_connect(&current_base, is_redirect)
                .await?;

            let user_agent = extra_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
                .map(|(_, v)| v.as_str())
                .filter(|v| !v.is_empty());
            let same_origin_auth = if current_base.origin() == initial_origin {
                current_base
                    .userinfo
                    .as_ref()
                    .map(|ui| format!("Basic {}", encode_base64(ui.as_bytes())))
            } else {
                None
            };

            let mut req_url = current_base.clone();
            if let Some((req, extras)) = announce_params {
                req_url.path_and_query =
                    build_http_announce_path_and_query(&current_base.path_and_query, req, extras);
            }

            let deadline_ms = self
                .clock
                .now_ms()
                .saturating_add(self.config.http_timeout_ms);
            let resp = self
                .send_single_http_get(
                    &req_url,
                    &targets,
                    user_agent,
                    same_origin_auth.as_deref(),
                    deadline_ms,
                    token,
                )
                .await?;

            if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
                if hop >= self.config.max_redirects {
                    return Err(TrackerError::InvalidResponse(format!(
                        "exceeded max HTTP redirects ({})",
                        self.config.max_redirects
                    )));
                }
                let Some(location) = resp
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                    .map(|(_, v)| v.as_str())
                else {
                    return Ok((resp.status, resp.body));
                };

                // Validate redirect base URL BEFORE appending `?info_hash=...&event=...`.
                let next_base =
                    validate_redirect_url(&current_base, location, &self.config.url_policy)?;
                if is_private && is_public_only_tracker_parsed(&self.config, &next_base) {
                    return Err(TrackerError::PrivatePolicyViolation);
                }
                self.check_compartment_allows_url(&next_base, false)?;
                if next_base.origin() != current_base.origin() {
                    strip_sensitive_cross_origin_headers(&mut extra_headers);
                }
                current_base = next_base;
                continue;
            }

            return Ok((resp.status, resp.body));
        }

        Err(TrackerError::InvalidResponse(
            "HTTP redirect loop limit reached".to_owned(),
        ))
    }

    fn checkout_http_stream(
        &self,
        key: &TrackerHttpPoolKey,
        current_epoch: u64,
    ) -> Option<Box<dyn TransportStream>> {
        loop {
            let entry = {
                let now_ms = self.clock.now_ms();
                let mut guard = self
                    .http_pool
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.evict_expired(now_ms, current_epoch);
                let (entry, is_empty) = {
                    let queue = guard.idle.get_mut(key)?;
                    let entry = queue.pop_front()?;
                    (entry, queue.is_empty())
                };
                guard.total_idle = guard.total_idle.saturating_sub(1);
                if is_empty {
                    guard.idle.remove(key);
                }
                entry
            };
            if entry.stream.verify_binding().is_ok() {
                return Some(entry.stream);
            }
        }
    }

    fn checkin_http_stream(
        &self,
        key: TrackerHttpPoolKey,
        stream: Box<dyn TransportStream>,
        expected_epoch: u64,
        expected_gen: u64,
    ) {
        if self.current_compartment_epoch() != expected_epoch {
            return;
        }
        let now_ms = self.clock.now_ms();
        let mut guard = self
            .http_pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.generation != expected_gen {
            return;
        }
        guard.evict_expired(now_ms, expected_epoch);
        if guard.total_idle >= MAX_HTTP_POOL_TOTAL_IDLE {
            return;
        }
        let queue_len = guard.idle.get(&key).map_or(0, VecDeque::len);
        if queue_len >= MAX_HTTP_POOL_IDLE_PER_KEY {
            return;
        }
        guard
            .idle
            .entry(key)
            .or_default()
            .push_back(PooledHttpStream {
                stream,
                inserted_at_ms: now_ms,
            });
        guard.total_idle = guard.total_idle.saturating_add(1);
    }

    async fn dial_http_targets(
        &self,
        url: &ParsedTrackerUrl,
        targets: &[(TargetEndpoint, bool)],
        deadline_ms: u64,
        token: &AnnounceCancelToken,
    ) -> Result<(Option<IpAddr>, Box<dyn TransportStream>), TrackerError> {
        let mut last_err: Option<TrackerError> = None;
        for (idx, (target, _)) in targets.iter().enumerate() {
            self.check_not_cancelled(token)?;
            let now = self.clock.now_ms();
            if now >= deadline_ms {
                return Err(last_err.unwrap_or(TrackerError::TimedOut));
            }
            let rem_ms = deadline_ms.saturating_sub(now).max(1);
            let remaining_targets = u64::try_from(targets.len().saturating_sub(idx))
                .unwrap_or(1)
                .max(1);
            let sub_timeout_ms = rem_ms
                .checked_div(remaining_targets)
                .unwrap_or(rem_ms)
                .max(1);
            let sub_deadline_ms = now.saturating_add(sub_timeout_ms);

            let dial_res = self
                .race_cancel_and_deadline(token, sub_deadline_ms, async {
                    let tcp = self.transport.connect_tcp(target.clone()).await?;
                    let stream: Box<dyn TransportStream> = if url.scheme == TrackerScheme::Https {
                        Box::new(RustlsTransportStream::connect(tcp, &self.tls, &url.host).await?)
                    } else {
                        tcp
                    };
                    Ok::<_, TrackerError>(stream)
                })
                .await;

            match dial_res {
                Ok(stream) => {
                    let pinned_ip = match target {
                        TargetEndpoint::SocketAddr(sa) => Some(sa.ip()),
                        TargetEndpoint::HostPort { .. } => None,
                    };
                    return Ok((pinned_ip, stream));
                }
                Err(err) => {
                    self.check_not_cancelled(token)?;
                    last_err = Some(err);
                }
            }
        }
        Err(last_err.unwrap_or(TrackerError::Transport(NetError::ConnectionReset)))
    }

    async fn send_single_http_get(
        &self,
        url: &ParsedTrackerUrl,
        targets: &[(TargetEndpoint, bool)],
        user_agent: Option<&str>,
        authorization: Option<&str>,
        deadline_ms: u64,
        token: &AnnounceCancelToken,
    ) -> Result<RawHttpResp, TrackerError> {
        let wire = format_canonical_tracker_http_get_with_keep_alive(
            url,
            user_agent,
            authorization,
            true,
        )?;
        let origin = (url.scheme, url.host.to_ascii_lowercase(), url.port);
        let proxy_policy = TrackerProxyPolicyKey::from_policy(self.transport.policy());
        let epoch = self.current_compartment_epoch();
        let pool_gen = {
            let guard = self
                .http_pool
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.generation
        };

        let mut pooled: Option<(TrackerHttpPoolKey, Box<dyn TransportStream>)> = None;
        for (target, _) in targets {
            let pinned_ip = match target {
                TargetEndpoint::SocketAddr(sa) => Some(sa.ip()),
                TargetEndpoint::HostPort { .. } => None,
            };
            let key = TrackerHttpPoolKey {
                origin: origin.clone(),
                proxy_policy: proxy_policy.clone(),
                compartment_epoch: epoch,
                pinned_ip,
            };
            if let Some(stream) = self.checkout_http_stream(&key, epoch) {
                pooled = Some((key, stream));
                break;
            }
        }

        let max_attempts = if pooled.is_some() { 2_u8 } else { 1_u8 };
        for attempt in 0..max_attempts {
            self.check_not_cancelled(token)?;
            let from_pool = pooled.is_some();
            let (pool_key, mut stream) = if let Some(existing) = pooled.take() {
                existing
            } else {
                let (pinned_ip, stream) = self
                    .dial_http_targets(url, targets, deadline_ms, token)
                    .await?;
                let key = TrackerHttpPoolKey {
                    origin: origin.clone(),
                    proxy_policy: proxy_policy.clone(),
                    compartment_epoch: epoch,
                    pinned_ip,
                };
                (key, stream)
            };

            let exchange_res = self
                .race_cancel_and_deadline(token, deadline_ms, async {
                    write_all(&mut *stream, wire.as_bytes()).await?;
                    stream.flush().await?;
                    read_http_response_incremental(
                        &mut *stream,
                        MAX_HTTP_HEADER_BYTES,
                        self.config.max_body_bytes,
                        false,
                    )
                    .await
                    .map_err(|e| match e {
                        NetError::PolicyRejected(msg) | NetError::InvalidEndpoint(msg) => {
                            TrackerError::InvalidResponse(msg)
                        }
                        other => TrackerError::Transport(other),
                    })
                })
                .await;

            match exchange_res {
                Ok(resp) => {
                    if resp.keep_alive && self.check_not_cancelled(token).is_ok() {
                        self.checkin_http_stream(pool_key, stream, epoch, pool_gen);
                    } else {
                        let _ = stream.shutdown().await;
                    }
                    return Ok(RawHttpResp {
                        status: resp.status,
                        headers: resp.headers,
                        body: resp.body,
                    });
                }
                Err(err) => {
                    let _ = stream.shutdown().await;
                    if from_pool
                        && attempt == 0
                        && self.check_not_cancelled(token).is_ok()
                        && is_retryable_pooled_http_error(&err)
                    {
                        continue;
                    }
                    return Err(err);
                }
            }
        }

        Err(TrackerError::Transport(NetError::ConnectionReset))
    }

    fn checkout_udp_conn(
        &self,
        cache_key: &(ProxyUdpSessionKey, Option<InfoHashV1>),
        targets: &[(TargetEndpoint, bool)],
        current_epoch: u64,
    ) -> Option<CachedUdpConn> {
        let now_ms = self.clock.now_ms();
        let mut guard = self
            .udp_conn_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard.remove(cache_key)?;
        if entry.compartment_epoch != current_epoch {
            return None;
        }
        if now_ms.saturating_sub(entry.obtained_at_ms) >= self.config.udp_conn_id_ttl_ms {
            return None;
        }
        if !targets.iter().any(|(t, _)| t == &entry.target) {
            return None;
        }
        Some(entry)
    }

    fn checkin_udp_conn(
        &self,
        cache_key: (ProxyUdpSessionKey, Option<InfoHashV1>),
        entry: CachedUdpConn,
        expected_epoch: u64,
        expected_gen: u64,
    ) {
        if self.current_compartment_epoch() != expected_epoch {
            return;
        }
        if self.udp_cache_gen.load(Ordering::Acquire) != expected_gen {
            return;
        }
        let now_ms = self.clock.now_ms();
        let ttl_ms = self.config.udp_conn_id_ttl_ms;
        if now_ms.saturating_sub(entry.obtained_at_ms) >= ttl_ms {
            return;
        }
        let mut guard = self
            .udp_conn_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.udp_cache_gen.load(Ordering::Acquire) != expected_gen {
            return;
        }
        if guard.len() >= MAX_UDP_CONN_CACHE_ENTRIES && !guard.contains_key(&cache_key) {
            guard.retain(|_, v| {
                v.compartment_epoch == expected_epoch
                    && now_ms.saturating_sub(v.obtained_at_ms) < ttl_ms
            });
            if guard.len() >= MAX_UDP_CONN_CACHE_ENTRIES
                && let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, v)| v.obtained_at_ms)
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(cache_key, entry);
    }

    async fn announce_udp(
        &self,
        parsed: ParsedTrackerUrl,
        req: &AnnounceRequest,
        ctx: &AnnounceRuntimeContext<'_>,
        token: &AnnounceCancelToken,
    ) -> Result<AnnounceResponse, TrackerError> {
        let base_key = ProxyUdpSessionKey::from_policy(
            self.transport.policy(),
            parsed.normalized_target_endpoint(),
        );
        let cache_key = (base_key, (!req.is_private).then_some(req.info_hash));
        let targets = self.resolve_targets_for_connect(&parsed, false).await?;

        let listen_port = self
            .config
            .announce_port
            .unwrap_or(if ctx.real_listen_port == 0 {
                req.port
            } else {
                ctx.real_listen_port
            });
        let priv_params = build_tracker_announce_privacy_with_iface(
            &self.privacy,
            self.transport.policy(),
            listen_port,
            req.is_private,
            req.event == TrackerEvent::Stopped,
            ctx.iface_has_v6,
        );
        let url_data = if self.config.encode_bep41_url_data && !parsed.path_and_query.is_empty() {
            Some(parsed.path_and_query.as_bytes())
        } else {
            None
        };
        let ipv4_override = if priv_params.send_ipv4 {
            ctx.ipv4_override
        } else {
            None
        };

        let epoch = self.current_compartment_epoch();
        let cache_gen = self.udp_cache_gen.load(Ordering::Acquire);

        if let Some(cached) = self.checkout_udp_conn(&cache_key, &targets, epoch) {
            let tx_id = random_u32()?;
            let pkt = encode_udp_announce_request(
                cached.connection_id,
                tx_id,
                req,
                priv_params.reported_port,
                ipv4_override,
                ctx.key.unwrap_or(0),
                url_data,
            );
            let exchange_res = self
                .udp_exchange_with_retry(
                    &*cached.sock,
                    &cached.target,
                    &pkt,
                    UdpExchangeSpec {
                        expected_tx_id: tx_id,
                        min_valid_len: BEP15_ANNOUNCE_RESP_MIN_LEN,
                        max_retransmits: 0,
                    },
                    token,
                )
                .await;
            match exchange_res {
                Ok((reply, src)) => {
                    let is_v6 = cached.target_is_v6 || src.is_ipv6();
                    match decode_udp_announce_response(&reply, tx_id, is_v6) {
                        Ok(resp) => {
                            self.checkin_udp_conn(cache_key, cached, epoch, cache_gen);
                            return Ok(resp);
                        }
                        Err(TrackerError::TrackerFailureReason(_)) => {
                            // Evict stale connection_id and retry connect once.
                            self.check_not_cancelled(token)?;
                        }
                        Err(err) => return Err(err),
                    }
                }
                Err(TrackerError::TimedOut) | Err(TrackerError::Transport(_)) => {
                    // Evict stale cached UDP socket/connection_id and retry connect once.
                    self.check_not_cancelled(token)?;
                }
                Err(err) => return Err(err),
            }
        }

        let mut last_err: Option<TrackerError> = None;
        for (idx, (send_target, target_is_v6)) in targets.iter().enumerate() {
            self.check_not_cancelled(token)?;
            let sock: Arc<dyn TransportDatagram> = match self.transport.bind_udp(0).await {
                Ok(s) => Arc::from(s),
                Err(err) => {
                    last_err = Some(TrackerError::Transport(err));
                    continue;
                }
            };
            let is_last = idx.saturating_add(1) >= targets.len();
            let retransmits = if is_last {
                self.config.udp_max_retransmits
            } else {
                0
            };
            let conn_id = match self
                .connect_udp_uncached(&*sock, send_target, retransmits, token)
                .await
            {
                Ok(cid) => cid,
                Err(err) => {
                    self.check_not_cancelled(token)?;
                    last_err = Some(err);
                    continue;
                }
            };
            let obtained_at_ms = self.clock.now_ms();
            let tx_id = random_u32()?;
            let pkt = encode_udp_announce_request(
                conn_id,
                tx_id,
                req,
                priv_params.reported_port,
                ipv4_override,
                ctx.key.unwrap_or(0),
                url_data,
            );

            let (reply, src) = match self
                .udp_exchange_with_retry(
                    &*sock,
                    send_target,
                    &pkt,
                    UdpExchangeSpec {
                        expected_tx_id: tx_id,
                        min_valid_len: BEP15_ANNOUNCE_RESP_MIN_LEN,
                        max_retransmits: retransmits,
                    },
                    token,
                )
                .await
            {
                Ok(v) => v,
                Err(err) => {
                    self.check_not_cancelled(token)?;
                    last_err = Some(err);
                    continue;
                }
            };

            let is_v6 = *target_is_v6 || src.is_ipv6();
            let resp = decode_udp_announce_response(&reply, tx_id, is_v6)?;
            self.checkin_udp_conn(
                cache_key,
                CachedUdpConn {
                    sock,
                    connection_id: conn_id,
                    obtained_at_ms,
                    target: send_target.clone(),
                    target_is_v6: *target_is_v6,
                    compartment_epoch: epoch,
                },
                epoch,
                cache_gen,
            );
            return Ok(resp);
        }

        Err(last_err.unwrap_or(TrackerError::Transport(NetError::ConnectionReset)))
    }

    async fn scrape_udp(
        &self,
        parsed: ParsedTrackerUrl,
        hashes: &[InfoHashV1],
        is_private: bool,
        token: &AnnounceCancelToken,
    ) -> Result<ScrapeResponse, TrackerError> {
        let targets = self.resolve_targets_for_connect(&parsed, false).await?;
        if !is_private {
            if hashes.is_empty() {
                return Ok(ScrapeResponse {
                    files: BTreeMap::new(),
                });
            }
            let mut files = BTreeMap::new();
            for &ih in hashes {
                let mut last_err: Option<TrackerError> = None;
                let mut scraped_entry: Option<UdpScrapeEntry> = None;
                for (idx, (send_target, _)) in targets.iter().enumerate() {
                    self.check_not_cancelled(token)?;
                    let sock = match self.transport.bind_udp(0).await {
                        Ok(s) => s,
                        Err(err) => {
                            last_err = Some(TrackerError::Transport(err));
                            continue;
                        }
                    };
                    let is_last = idx.saturating_add(1) >= targets.len();
                    let retransmits = if is_last {
                        self.config.udp_max_retransmits
                    } else {
                        0
                    };
                    let conn_id = match self
                        .connect_udp_uncached(&*sock, send_target, retransmits, token)
                        .await
                    {
                        Ok(cid) => cid,
                        Err(err) => {
                            self.check_not_cancelled(token)?;
                            last_err = Some(err);
                            continue;
                        }
                    };
                    let tx_id = random_u32()?;
                    let pkt = encode_udp_scrape_request(conn_id, tx_id, &[ih])?;
                    let (reply, _) = match self
                        .udp_exchange_with_retry(
                            &*sock,
                            send_target,
                            &pkt,
                            UdpExchangeSpec {
                                expected_tx_id: tx_id,
                                min_valid_len: BEP15_ERROR_HEADER_LEN.saturating_add(12),
                                max_retransmits: retransmits,
                            },
                            token,
                        )
                        .await
                    {
                        Ok(v) => v,
                        Err(err) => {
                            self.check_not_cancelled(token)?;
                            last_err = Some(err);
                            continue;
                        }
                    };
                    let entries: Vec<UdpScrapeEntry> =
                        decode_udp_scrape_response(&reply, tx_id, 1)?;
                    scraped_entry = entries.into_iter().next();
                    last_err = None;
                    break;
                }
                if let Some(err) = last_err {
                    return Err(err);
                }
                if let Some(entry) = scraped_entry {
                    files.insert(
                        ih,
                        crate::bencode_wire::ScrapeFileStats {
                            complete: entry.seeders,
                            downloaded: entry.completed,
                            incomplete: entry.leechers,
                            name: None,
                        },
                    );
                }
            }
            return Ok(ScrapeResponse { files });
        }

        let base_key = ProxyUdpSessionKey::from_policy(
            self.transport.policy(),
            parsed.normalized_target_endpoint(),
        );
        let cache_key = (base_key, None);
        let epoch = self.current_compartment_epoch();
        let cache_gen = self.udp_cache_gen.load(Ordering::Acquire);

        if let Some(cached) = self.checkout_udp_conn(&cache_key, &targets, epoch) {
            let tx_id = random_u32()?;
            let pkt = encode_udp_scrape_request(cached.connection_id, tx_id, hashes)?;
            let exchange_res = self
                .udp_exchange_with_retry(
                    &*cached.sock,
                    &cached.target,
                    &pkt,
                    UdpExchangeSpec {
                        expected_tx_id: tx_id,
                        min_valid_len: BEP15_ERROR_HEADER_LEN
                            .saturating_add(hashes.len().saturating_mul(12)),
                        max_retransmits: 0,
                    },
                    token,
                )
                .await;
            match exchange_res {
                Ok((reply, _)) => match decode_udp_scrape_response(&reply, tx_id, hashes.len()) {
                    Ok(entries) => {
                        self.checkin_udp_conn(cache_key, cached, epoch, cache_gen);
                        return Ok(build_scrape_response(hashes, entries));
                    }
                    Err(TrackerError::TrackerFailureReason(_)) => {
                        self.check_not_cancelled(token)?;
                    }
                    Err(err) => return Err(err),
                },
                Err(TrackerError::TimedOut) | Err(TrackerError::Transport(_)) => {
                    self.check_not_cancelled(token)?;
                }
                Err(err) => return Err(err),
            }
        }

        let mut last_err: Option<TrackerError> = None;
        for (idx, (send_target, target_is_v6)) in targets.iter().enumerate() {
            self.check_not_cancelled(token)?;
            let sock: Arc<dyn TransportDatagram> = match self.transport.bind_udp(0).await {
                Ok(s) => Arc::from(s),
                Err(err) => {
                    last_err = Some(TrackerError::Transport(err));
                    continue;
                }
            };
            let is_last = idx.saturating_add(1) >= targets.len();
            let retransmits = if is_last {
                self.config.udp_max_retransmits
            } else {
                0
            };
            let conn_id = match self
                .connect_udp_uncached(&*sock, send_target, retransmits, token)
                .await
            {
                Ok(cid) => cid,
                Err(err) => {
                    self.check_not_cancelled(token)?;
                    last_err = Some(err);
                    continue;
                }
            };
            let obtained_at_ms = self.clock.now_ms();
            let tx_id = random_u32()?;
            let pkt = encode_udp_scrape_request(conn_id, tx_id, hashes)?;
            let (reply, _) = match self
                .udp_exchange_with_retry(
                    &*sock,
                    send_target,
                    &pkt,
                    UdpExchangeSpec {
                        expected_tx_id: tx_id,
                        min_valid_len: BEP15_ERROR_HEADER_LEN
                            .saturating_add(hashes.len().saturating_mul(12)),
                        max_retransmits: retransmits,
                    },
                    token,
                )
                .await
            {
                Ok(v) => v,
                Err(err) => {
                    self.check_not_cancelled(token)?;
                    last_err = Some(err);
                    continue;
                }
            };

            let entries: Vec<UdpScrapeEntry> =
                decode_udp_scrape_response(&reply, tx_id, hashes.len())?;
            self.checkin_udp_conn(
                cache_key,
                CachedUdpConn {
                    sock,
                    connection_id: conn_id,
                    obtained_at_ms,
                    target: send_target.clone(),
                    target_is_v6: *target_is_v6,
                    compartment_epoch: epoch,
                },
                epoch,
                cache_gen,
            );
            return Ok(build_scrape_response(hashes, entries));
        }

        Err(last_err.unwrap_or(TrackerError::Transport(NetError::ConnectionReset)))
    }

    async fn connect_udp_uncached(
        &self,
        sock: &dyn TransportDatagram,
        send_target: &TargetEndpoint,
        max_retransmits: u32,
        token: &AnnounceCancelToken,
    ) -> Result<u64, TrackerError> {
        let tx_id = random_u32()?;
        let req = encode_udp_connect_request(tx_id);
        let (reply, _) = self
            .udp_exchange_with_retry(
                sock,
                send_target,
                &req,
                UdpExchangeSpec {
                    expected_tx_id: tx_id,
                    min_valid_len: BEP15_CONNECT_LEN,
                    max_retransmits,
                },
                token,
            )
            .await?;
        decode_udp_connect_response(&reply, tx_id)
    }

    async fn udp_exchange_with_retry(
        &self,
        sock: &dyn TransportDatagram,
        send_target: &TargetEndpoint,
        payload: &[u8],
        spec: UdpExchangeSpec,
        token: &AnnounceCancelToken,
    ) -> Result<(Vec<u8>, SocketAddr), TrackerError> {
        let mut buf = vec![0_u8; 64 * 1024];

        for attempt in 0..=spec.max_retransmits {
            self.check_not_cancelled(token)?;
            sock.send_to(payload, send_target).await?;

            let shift = attempt.min(6);
            let factor = 1_u64.checked_shl(shift).unwrap_or(64);
            let timeout_ms = self
                .config
                .udp_retransmit_base_secs
                .saturating_mul(1_000)
                .saturating_mul(factor);
            let deadline_ms = self.clock.now_ms().saturating_add(timeout_ms);

            loop {
                if self.clock.now_ms() >= deadline_ms {
                    self.check_not_cancelled(token)?;
                    break;
                }

                let recv_res = match self
                    .race_cancel_and_deadline(token, deadline_ms, sock.recv_from(&mut buf))
                    .await
                {
                    Ok(v) => v,
                    Err(TrackerError::TimedOut) => break,
                    Err(e) => return Err(e),
                };

                let (n, src) = recv_res;
                if !udp_source_matches_target(src, send_target) {
                    continue;
                }
                let Some(pkt) = buf.get(..n) else {
                    continue;
                };
                let Some((action, tx_id)) = extract_udp_reply_tx_id(pkt) else {
                    // < 8 bytes: drop safely and keep waiting.
                    continue;
                };
                if tx_id != spec.expected_tx_id {
                    // Spoofed/mismatched transaction_id ignored.
                    continue;
                }
                if action != BEP15_ACTION_ERROR && pkt.len() < spec.min_valid_len {
                    return Err(TrackerError::InvalidResponse(format!(
                        "truncated UDP tracker reply ({} < {} bytes)",
                        pkt.len(),
                        spec.min_valid_len
                    )));
                }
                return Ok((pkt.to_vec(), src));
            }
        }

        Err(TrackerError::TimedOut)
    }

    fn check_not_cancelled(&self, token: &AnnounceCancelToken) -> Result<(), TrackerError> {
        if self.is_paused() || self.cancel_epoch.load(Ordering::Acquire) != token.global_epoch {
            return Err(TrackerError::Transport(NetError::ConnectionReset));
        }
        if let Some((ref entry, start_epoch)) = token.torrent_entry
            && (entry.paused.load(Ordering::Acquire)
                || entry.epoch.load(Ordering::Acquire) != start_epoch)
        {
            return Err(TrackerError::Transport(NetError::ConnectionReset));
        }
        Ok(())
    }

    async fn race_cancel_and_deadline<F, T, E>(
        &self,
        token: &AnnounceCancelToken,
        deadline_ms: u64,
        fut: F,
    ) -> Result<T, TrackerError>
    where
        F: std::future::Future<Output = Result<T, E>>,
        E: Into<TrackerError>,
    {
        // Arm notifications BEFORE checking cancellation state so zero wakeups can be lost.
        let global_notified = self.cancel_notify.notified();
        tokio::pin!(global_notified);
        global_notified.as_mut().enable();

        let torrent_notify_opt = token
            .torrent_entry
            .as_ref()
            .map(|(entry, _)| Arc::clone(&entry.notify));
        let torrent_notified = torrent_notify_opt.as_ref().map(|n| n.notified());
        tokio::pin!(torrent_notified);
        if let Some(tn) = torrent_notified.as_mut().as_pin_mut() {
            tn.enable();
        }

        self.check_not_cancelled(token)?;
        tokio::select! {
            biased;
            _ = &mut global_notified => {
                Err(TrackerError::Transport(NetError::ConnectionReset))
            }
            _ = async {
                if let Some(tn) = torrent_notified.as_mut().as_pin_mut() {
                    tn.await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                Err(TrackerError::Transport(NetError::ConnectionReset))
            }
            _ = self.clock.sleep_until_ms(deadline_ms) => {
                Err(TrackerError::TimedOut)
            }
            res = fut => res.map_err(Into::into),
        }
    }
}

impl TrackerBackend for CompartmentTrackerClient {
    fn should_skip(&self, url: &str, is_private: bool, policy: &CompartmentPolicy) -> bool {
        should_skip_tracker_url(url, is_private, false, false, policy, &self.config)
    }

    fn announce<'a>(
        &'a self,
        url: &'a str,
        req: AnnounceRequest,
    ) -> BoxFuture<'a, Result<AnnounceResponse, TrackerError>> {
        Box::pin(async move {
            let ctx = AnnounceRuntimeContext {
                real_listen_port: req.port,
                ..AnnounceRuntimeContext::default()
            };
            self.announce_with_context(url, req, ctx).await
        })
    }
}

/// Canonicalizes a tracker URL (`lowercase` scheme/host, strip trailing `.` and default `:80`/`:443`).
#[must_use]
pub fn canonicalize_tracker_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let Ok(parsed) = parse_tracker_url_basic(trimmed) else {
        return trimmed.to_owned();
    };
    canonicalize_parsed_tracker_url(&parsed)
}

fn canonicalize_parsed_tracker_url(parsed: &ParsedTrackerUrl) -> String {
    let scheme = match parsed.scheme {
        TrackerScheme::Http => "http",
        TrackerScheme::Https => "https",
        TrackerScheme::Udp => "udp",
    };
    let host_lc = parsed.host.trim_end_matches('.').to_ascii_lowercase();
    let host_fmt = if host_lc.contains(':') && !host_lc.starts_with('[') {
        format!("[{host_lc}]")
    } else {
        host_lc
    };
    let omit_port = (parsed.scheme == TrackerScheme::Http && parsed.port == 80)
        || (parsed.scheme == TrackerScheme::Https && parsed.port == 443);
    if omit_port {
        format!("{scheme}://{host_fmt}{}", parsed.path_and_query)
    } else {
        format!(
            "{scheme}://{host_fmt}:{}{}",
            parsed.port, parsed.path_and_query
        )
    }
}

fn is_public_only_tracker(config: &TrackerClientConfig, url: &str) -> bool {
    if config.public_only_trackers.is_empty() {
        return false;
    }
    let trimmed = url.trim();
    if config.public_only_trackers.contains(trimmed) {
        return true;
    }
    let canon = canonicalize_tracker_url(trimmed);
    config
        .public_only_trackers
        .iter()
        .any(|entry| canonicalize_tracker_url(entry) == canon)
}

fn is_public_only_tracker_parsed(config: &TrackerClientConfig, parsed: &ParsedTrackerUrl) -> bool {
    if config.public_only_trackers.is_empty() {
        return false;
    }
    let canon = canonicalize_parsed_tracker_url(parsed);
    config
        .public_only_trackers
        .iter()
        .any(|entry| canonicalize_tracker_url(entry) == canon)
}

/// Shared skip predicate used identically by [`TrackerBackend::should_skip`],
/// dispatcher, and timer scheduler.
#[must_use]
pub fn should_skip_tracker_url(
    url: &str,
    is_private: bool,
    is_i2p_torrent: bool,
    is_session_public_tracker: bool,
    policy: &CompartmentPolicy,
    config: &TrackerClientConfig,
) -> bool {
    if is_private && (is_session_public_tracker || is_public_only_tracker(config, url)) {
        return true;
    }

    if matches!(policy, CompartmentPolicy::Unconfigured) {
        return true;
    }

    let Ok(parsed) = parse_tracker_url_basic(url) else {
        return true;
    };

    if parsed.scheme == TrackerScheme::Udp
        && matches!(
            policy,
            CompartmentPolicy::I2pSam { .. }
                | CompartmentPolicy::Proxy {
                    kind: ProxyKind::HttpConnect,
                    ..
                }
                | CompartmentPolicy::Proxy {
                    udp_mode: ProxyUdpMode::Disabled,
                    ..
                }
        )
    {
        return true;
    }

    if !config.url_policy.allow_i2p_mixed {
        let is_i2p_compartment = matches!(policy, CompartmentPolicy::I2pSam { .. });
        if parsed.is_i2p && !is_i2p_compartment {
            return true;
        }
        if is_i2p_torrent && !parsed.is_i2p {
            return true;
        }
        if is_i2p_compartment && !parsed.is_i2p {
            return true;
        }
    }

    if let Ok(ip) = parsed.host.parse::<IpAddr>() {
        match (policy, ip) {
            (
                CompartmentPolicy::VpnInterface {
                    address_family: AddressFamilyPolicy::Ipv4Only,
                    ..
                },
                IpAddr::V6(_),
            )
            | (
                CompartmentPolicy::VpnInterface {
                    address_family: AddressFamilyPolicy::Ipv6Only,
                    ..
                },
                IpAddr::V4(_),
            ) => return true,
            _ => {}
        }
    }

    false
}

/// Formats the canonical HTTP/1.1 tracker `GET` request with a deterministic header set and order:
/// `Host`, optional `User-Agent`, `Accept: */*`, `Accept-Encoding: identity`, `Connection: close`,
/// and optional same-origin `Authorization`.
pub fn format_canonical_tracker_http_get(
    url: &ParsedTrackerUrl,
    user_agent: Option<&str>,
    authorization: Option<&str>,
) -> Result<String, TrackerError> {
    format_canonical_tracker_http_get_with_keep_alive(url, user_agent, authorization, false)
}

fn format_canonical_tracker_http_get_with_keep_alive(
    url: &ParsedTrackerUrl,
    user_agent: Option<&str>,
    authorization: Option<&str>,
    keep_alive: bool,
) -> Result<String, TrackerError> {
    let host = url.host_header();
    let has_ctl_or_space = |s: &str| s.bytes().any(|b| b <= 0x20 || b == 0x7F);
    let has_crlf_or_nul = |s: &str| s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0);
    if has_ctl_or_space(&url.path_and_query) || has_ctl_or_space(&host) {
        return Err(TrackerError::InvalidResponse(
            "HTTP request line or Host contains whitespace or control characters".to_owned(),
        ));
    }
    let mut wire = format!("GET {} HTTP/1.1\r\nHost: {host}\r\n", url.path_and_query);
    if let Some(ua) = user_agent
        && !ua.is_empty()
    {
        if has_crlf_or_nul(ua) {
            return Err(TrackerError::InvalidResponse(
                "HTTP User-Agent contains CRLF or NUL injection characters".to_owned(),
            ));
        }
        wire.push_str(&format!("User-Agent: {ua}\r\n"));
    }
    let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
    wire.push_str(&format!(
        "Accept: */*\r\nAccept-Encoding: identity\r\nConnection: {conn_hdr}\r\n"
    ));
    if let Some(auth) = authorization
        && !auth.is_empty()
    {
        if has_crlf_or_nul(auth) {
            return Err(TrackerError::InvalidResponse(
                "HTTP Authorization contains CRLF or NUL injection characters".to_owned(),
            ));
        }
        wire.push_str(&format!("Authorization: {auth}\r\n"));
    }
    wire.push_str("\r\n");
    Ok(wire)
}

fn build_scrape_response(hashes: &[InfoHashV1], entries: Vec<UdpScrapeEntry>) -> ScrapeResponse {
    let mut files = BTreeMap::new();
    for (ih, entry) in hashes.iter().zip(entries) {
        files.insert(
            *ih,
            crate::bencode_wire::ScrapeFileStats {
                complete: entry.seeders,
                downloaded: entry.completed,
                incomplete: entry.leechers,
                name: None,
            },
        );
    }
    ScrapeResponse { files }
}

const fn is_retryable_pooled_http_error(err: &TrackerError) -> bool {
    match err {
        TrackerError::Transport(NetError::ConnectionReset | NetError::BrokenPipe) => true,
        TrackerError::Transport(NetError::Io { kind, .. }) => matches!(
            kind,
            ErrorKind::UnexpectedEof
                | ErrorKind::ConnectionReset
                | ErrorKind::ConnectionAborted
                | ErrorKind::BrokenPipe
        ),
        _ => false,
    }
}

fn udp_source_matches_target(src: SocketAddr, target: &TargetEndpoint) -> bool {
    match target {
        TargetEndpoint::SocketAddr(expected) => {
            normalize_ip(src.ip()) == normalize_ip(expected.ip()) && src.port() == expected.port()
        }
        TargetEndpoint::HostPort { port, .. } => src.port() == *port,
    }
}

fn random_u32() -> Result<u32, TrackerError> {
    let mut bytes = [0_u8; 4];
    getrandom::fill(&mut bytes).map_err(|_| {
        TrackerError::Transport(NetError::PolicyRejected(
            "OS CSPRNG unavailable for UDP transaction_id".to_owned(),
        ))
    })?;
    Ok(u32::from_be_bytes(bytes))
}

struct RawHttpResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

async fn write_all(stream: &mut dyn TransportStream, buf: &[u8]) -> Result<(), TrackerError> {
    let mut offset = 0_usize;
    while offset < buf.len() {
        let Some(slice) = buf.get(offset..) else {
            break;
        };
        let n = stream.write(slice).await?;
        if n == 0 {
            return Err(TrackerError::Transport(NetError::BrokenPipe));
        }
        offset = offset.saturating_add(n);
    }
    Ok(())
}

fn strip_sensitive_cross_origin_headers(headers: &mut Vec<(String, String)>) {
    headers.retain(|(k, _)| {
        !k.eq_ignore_ascii_case("authorization")
            && !k.eq_ignore_ascii_case("proxy-authorization")
            && !k.eq_ignore_ascii_case("cookie")
    });
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3).saturating_mul(4));
    let mut i = 0_usize;
    while i < input.len() {
        let b0 = *input.get(i).unwrap_or(&0);
        let b1 = input.get(i.saturating_add(1)).copied();
        let b2 = input.get(i.saturating_add(2)).copied();

        let triple =
            (u32::from(b0) << 16) | (u32::from(b1.unwrap_or(0)) << 8) | u32::from(b2.unwrap_or(0));

        let idx0 = usize::try_from((triple >> 18) & 0x3F).unwrap_or(0);
        let idx1 = usize::try_from((triple >> 12) & 0x3F).unwrap_or(0);
        let idx2 = usize::try_from((triple >> 6) & 0x3F).unwrap_or(0);
        let idx3 = usize::try_from(triple & 0x3F).unwrap_or(0);

        out.push(char::from(*TABLE.get(idx0).unwrap_or(&b'A')));
        out.push(char::from(*TABLE.get(idx1).unwrap_or(&b'A')));
        out.push(if b1.is_some() {
            char::from(*TABLE.get(idx2).unwrap_or(&b'A'))
        } else {
            '='
        });
        out.push(if b2.is_some() {
            char::from(*TABLE.get(idx3).unwrap_or(&b'A'))
        } else {
            '='
        });

        i = i.saturating_add(3);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manager::{ListenEndpoint, TrackerSwarmConfig, TrackerSwarmState};
    use bt_metainfo::{InfoHashSet, PeerId};
    use bt_net::{DnsPolicy, RustlsServerStream, SimNetHarness, build_tls_server_config};
    use bt_sim::{SimClock, SimRng};
    use rcgen::{CertificateParams, KeyPair};
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    fn dummy_ok_bencode() -> Vec<u8> {
        let body = b"d8:intervali120e5:peers0:e";
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        resp.extend_from_slice(body);
        resp
    }

    async fn read_req_head(stream: &mut dyn TransportStream) -> Option<String> {
        let mut raw = Vec::new();
        let mut buf = [0_u8; 2048];
        loop {
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                return core::str::from_utf8(raw.get(..pos)?)
                    .ok()
                    .map(str::to_owned);
            }
            let n = stream.read(&mut buf).await.ok()?;
            if n == 0 {
                return None;
            }
            if let Some(s) = buf.get(..n) {
                raw.extend_from_slice(s);
            }
        }
    }

    async fn write_stream_all(stream: &mut dyn TransportStream, data: &[u8]) {
        let mut off = 0_usize;
        while off < data.len() {
            let Some(slice) = data.get(off..) else {
                break;
            };
            let Ok(n) = stream.write(slice).await else {
                break;
            };
            if n == 0 {
                break;
            }
            off = off.saturating_add(n);
        }
        let _ = stream.flush().await;
    }

    #[tokio::test]
    async fn pause_one_torrent_delivers_stopped_while_sibling_continues() {
        let clock = SimClock::new();
        let harness = SimNetHarness::with_clock(clock.clone(), 0x1150);
        let srv_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let cli_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11));
        harness.add_interface("cli", vec![cli_ip]);
        harness.add_interface("srv", vec![srv_ip]);

        let Ok(tls) = StrictTlsConfig::with_custom_roots(std::iter::empty()) else {
            panic!("tls");
        };
        let policy = CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        };
        let tr_cli = harness.transport(policy.clone(), "cli", tls.clone());
        let tr_srv = harness.transport(policy.clone(), "srv", tls.clone());

        let mut listener = tr_srv
            .listen_tcp(8080)
            .await
            .unwrap_or_else(|e| panic!("listen: {e}"));

        let stall_first_hash = [0xAA_u8; 20];
        let requests = Arc::new(Mutex::new(Vec::<String>::new()));
        let reqs_srv = Arc::clone(&requests);
        let stall_a = Arc::new(AtomicBool::new(false));
        let stall_a_srv = Arc::clone(&stall_a);

        let srv_task = tokio::spawn(async move {
            let mut stalled: Vec<Box<dyn TransportStream>> = Vec::new();
            while let Ok((mut s, _)) = listener.accept().await {
                let Some(head) = read_req_head(&mut *s).await else {
                    continue;
                };
                reqs_srv
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(head.clone());
                let lower = head.to_ascii_lowercase();
                if stall_a_srv.load(Ordering::Acquire)
                    && head.contains("GET ")
                    && !lower.contains("event=stopped")
                    && lower.contains("%aa%aa%aa")
                {
                    stalled.push(s);
                    continue;
                }
                let ok = dummy_ok_bencode();
                write_stream_all(&mut *s, &ok).await;
                let _ = s.shutdown().await;
            }
        });

        let client = Arc::new(CompartmentTrackerClient::new(
            Arc::new(tr_cli),
            tls,
            PrivacyPolicy::default(),
            Arc::new(clock),
        ));
        let ep = ListenEndpoint::local(1, SocketAddr::new(cli_ip, 51413));
        let url = "http://203.0.113.10:8080/announce".to_owned();
        let mut rng_a = SimRng::from_seed(1);
        let mut rng_b = SimRng::from_seed(2);

        let mut swarm_a = TrackerSwarmState::new(
            TrackerSwarmConfig {
                info_hashes: InfoHashSet::V1(InfoHashV1(stall_first_hash)),
                peer_id: PeerId(*b"-AA0100-123456789012"),
                is_private: false,
                left: 1000,
                raw_tiers: vec![vec![url.clone()]],
                listen_endpoints: vec![ep],
            },
            &mut rng_a,
            100,
        );
        let mut swarm_b = TrackerSwarmState::new(
            TrackerSwarmConfig {
                info_hashes: InfoHashSet::V1(InfoHashV1([0xBB_u8; 20])),
                peer_id: PeerId(*b"-BB0100-123456789012"),
                is_private: false,
                left: 1000,
                raw_tiers: vec![vec![url.clone()]],
                listen_endpoints: vec![ep],
            },
            &mut rng_b,
            100,
        );

        for job in swarm_a.collect_due_announces(100, &policy, client.as_ref(), Some(&client)) {
            assert!(swarm_a.execute_job(&client, &job, 100).await.is_ok());
        }
        for job in swarm_b.collect_due_announces(100, &policy, client.as_ref(), Some(&client)) {
            assert!(swarm_b.execute_job(&client, &job, 100).await.is_ok());
        }

        // Start a regular announce for Torrent A that stalls mid-flight, then pause ONLY Torrent A.
        stall_a.store(true, Ordering::Release);
        let c_a = Arc::clone(&client);
        let inflight_a = tokio::spawn(async move {
            c_a.announce_with_context(
                &url,
                AnnounceRequest {
                    info_hash: InfoHashV1(stall_first_hash),
                    peer_id: PeerId(*b"-AA0100-123456789012"),
                    port: 51413,
                    uploaded: 0,
                    downloaded: 0,
                    left: 500,
                    event: TrackerEvent::None,
                    compact: true,
                    numwant: 50,
                    is_private: false,
                },
                AnnounceRuntimeContext::default(),
            )
            .await
        });
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }

        let stop_jobs = swarm_a.pause(&client);
        assert_eq!(stop_jobs.len(), 1);
        assert!(matches!(
            inflight_a.await,
            Ok(Err(TrackerError::Transport(_)))
        ));

        // Executing Torrent A's returned `event=stopped` job MUST succeed while Torrent A is paused.
        let stop_job = stop_jobs
            .first()
            .cloned()
            .unwrap_or_else(|| panic!("stop_job"));
        assert_eq!(stop_job.req.event, TrackerEvent::Stopped);
        assert!(swarm_a.execute_job(&client, &stop_job, 200).await.is_ok());

        // Sibling Torrent B sharing the exact same `CompartmentTrackerClient` continues announcing cleanly.
        let sibling_res = client
            .announce_with_context(
                &stop_job.url,
                AnnounceRequest {
                    info_hash: InfoHashV1([0xBB_u8; 20]),
                    peer_id: PeerId(*b"-BB0100-123456789012"),
                    port: 51413,
                    uploaded: 0,
                    downloaded: 0,
                    left: 500,
                    event: TrackerEvent::None,
                    compact: true,
                    numwant: 50,
                    is_private: false,
                },
                AnnounceRuntimeContext::default(),
            )
            .await;
        assert!(sibling_res.is_ok());

        let captured = requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(captured.iter().any(|r| r.contains("event=stopped")));

        srv_task.abort();
    }

    #[tokio::test]
    async fn http_to_https_redirect_validates_base_before_appending_query() {
        let Ok(mut params) = CertificateParams::new(vec!["tracker-https.example".to_owned()])
        else {
            panic!("cert params");
        };
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2035, 1, 1);
        let Ok(kp) = KeyPair::generate() else {
            panic!("keypair");
        };
        let Ok(cert) = params.self_signed(&kp) else {
            panic!("cert");
        };
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der()));
        let Ok(srv_tls_cfg) = build_tls_server_config(vec![cert_der.clone()], key_der) else {
            panic!("srv tls");
        };
        let Ok(cli_tls) = StrictTlsConfig::with_custom_roots([cert_der]) else {
            panic!("cli tls");
        };

        let clock = SimClock::new();
        let harness = SimNetHarness::with_clock(clock.clone(), 0x1151);
        let http_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 30));
        let https_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 31));
        let cli_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 32));
        harness.add_interface("cli", vec![cli_ip]);
        harness.add_interface("http", vec![http_ip]);
        harness.add_interface("https", vec![https_ip]);
        harness.add_dns_record("tracker-http.example", vec![http_ip]);
        harness.add_dns_record("tracker-https.example", vec![https_ip]);

        let policy = CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        };
        let tr_cli = harness.transport(policy.clone(), "cli", cli_tls.clone());
        let tr_http = harness.transport(policy.clone(), "http", cli_tls.clone());
        let tr_https = harness.transport(policy, "https", cli_tls.clone());

        let mut l_http = tr_http
            .listen_tcp(80)
            .await
            .unwrap_or_else(|e| panic!("listen http: {e}"));
        let mut l_https = tr_https
            .listen_tcp(443)
            .await
            .unwrap_or_else(|e| panic!("listen https: {e}"));

        let https_reqs = Arc::new(Mutex::new(Vec::<String>::new()));
        let https_reqs_srv = Arc::clone(&https_reqs);

        let h_http = tokio::spawn(async move {
            if let Ok((mut s, _)) = l_http.accept().await {
                let _ = read_req_head(&mut *s).await;
                let redir = b"HTTP/1.1 302 Found\r\nLocation: https://tracker-https.example/v2announce?tag=ok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                write_stream_all(&mut *s, redir).await;
                let _ = s.shutdown().await;
            }
        });
        let h_https = tokio::spawn(async move {
            if let Ok((raw, _)) = l_https.accept().await
                && let Ok(mut tls_s) = RustlsServerStream::accept(raw, srv_tls_cfg).await
            {
                if let Some(head) = read_req_head(&mut tls_s).await {
                    https_reqs_srv
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(head);
                }
                let ok = dummy_ok_bencode();
                write_stream_all(&mut tls_s, &ok).await;
                let _ = tls_s.shutdown().await;
            }
        });

        let client = CompartmentTrackerClient::new(
            Arc::new(tr_cli),
            cli_tls,
            PrivacyPolicy::default(),
            Arc::new(clock),
        );
        let res = client
            .announce_with_context(
                "http://tracker-http.example/announce",
                AnnounceRequest {
                    info_hash: InfoHashV1([0x77_u8; 20]),
                    peer_id: PeerId(*b"-TR0100-123456789012"),
                    port: 51413,
                    uploaded: 0,
                    downloaded: 0,
                    left: 0,
                    event: TrackerEvent::Started,
                    compact: true,
                    numwant: 50,
                    is_private: false,
                },
                AnnounceRuntimeContext::default(),
            )
            .await;
        assert!(res.is_ok(), "HTTP->HTTPS redirect announce failed: {res:?}");

        {
            let seen = https_reqs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let first_req = seen.first().unwrap_or_else(|| panic!("expected HTTPS hit"));
            assert!(
                first_req.contains("/v2announce?tag=ok&info_hash=")
                    && first_req.contains("&event=started"),
                "redirected HTTPS target must receive appended announce params, got: {first_req}"
            );
        }

        let _ = h_http.await;
        let _ = h_https.await;
    }
}
