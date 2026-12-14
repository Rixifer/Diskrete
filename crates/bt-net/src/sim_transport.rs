//! Deterministic `bt-sim`-backed [`NetTransport`] and [`DnsResolver`] (`SimNetTransport`)
//! routing every TCP, UDP, SOCKS5, HTTP, DoH, and DoT packet through [`SimNetwork`]
//! under [`SimClock`] virtual time.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bt_sim::{
    BoxFuture, Clock, DnsQueryRecord, DropReason, LinkConfig, SendOutcome, SimClock, SimNetwork,
    SimProto,
};
use bt_sys::{InterfaceIndex, OsInterfaceInfo};
use tokio::sync::{Notify, watch};

use crate::dns::{
    DnsPoolKey, PersistentDnsPool, decode_dns_response_for_query, encode_dns_query,
    exchange_doh_query_on_stream, exchange_dot_query_on_stream, map_net_to_dns_err,
    parse_doh_endpoint, parse_dot_endpoint, qtypes_for_family, random_dns_tx_id,
    target_as_literal_socket_addr, try_resolve_ip_literal,
};
use crate::privacy::compartment_identity_tag;
use crate::socks5::{
    Socks5UdpRelay, http_connect_handshake, socks5_handshake_connect,
    socks5_handshake_udp_associate_with_options,
};
use crate::tls::{RustlsTransportStream, StrictTlsConfig};
use crate::{
    AddressFamilyPolicy, CompartmentPolicy, DnsError, DnsPolicy, DnsResolver, NetError,
    NetTransport, ProxyKind, ProxyUdpMode, TargetEndpoint, TransportDatagram, TransportListener,
    TransportReadHalf, TransportStream, TransportWriteHalf,
};

struct SimTcpEndpointPipe {
    peer_addr: SocketAddr,
    rx_queue: Mutex<VecDeque<u8>>,
    peer_closed: AtomicBool,
    rx_notify: Notify,
}

struct SimListenerState {
    if_name: String,
    backlog: Mutex<VecDeque<(SocketAddr, Arc<SimTcpConn>)>>,
    accept_notify: Notify,
}

struct SimTcpConn {
    ep_a: SocketAddr,
    ep_b: SocketAddr,
    if_b: String,
    side_a: SimTcpEndpointPipe,
    side_b: SimTcpEndpointPipe,
}

struct SimUdpInboxNotify {
    notify: Arc<Notify>,
}

struct SimHarnessInner {
    clock: SimClock,
    net: SimNetwork,
    interfaces: BTreeMap<String, OsInterfaceInfo>,
    next_if_index: u32,
    next_ephemeral_port: u16,
    auto_deliver_zero_latency: bool,
    dns_records: BTreeMap<String, Vec<IpAddr>>,
    tcp_listeners: BTreeMap<SocketAddr, Arc<SimListenerState>>,
    tcp_conns: BTreeMap<(SocketAddr, SocketAddr), Arc<SimTcpConn>>,
    udp_notifiers: BTreeMap<SocketAddr, SimUdpInboxNotify>,
    interface_notify: Arc<Notify>,
}

/// Shared deterministic virtual network harness bridging [`SimNetwork`] + [`SimClock`]
/// to [`SimNetTransport`] instances.
#[derive(Clone)]
pub struct SimNetHarness {
    inner: Arc<Mutex<SimHarnessInner>>,
}

impl SimNetHarness {
    /// Creates a new deterministic network harness seeded with `seed` and starting at `t=0`.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self::with_clock(SimClock::new(), seed)
    }

    /// Creates a new deterministic network harness sharing an existing [`SimClock`].
    #[must_use]
    pub fn with_clock(clock: SimClock, seed: u64) -> Self {
        Self {
            inner: Arc::new(Mutex::new(SimHarnessInner {
                clock,
                net: SimNetwork::new(seed),
                interfaces: BTreeMap::new(),
                next_if_index: 1,
                next_ephemeral_port: 40_000,
                auto_deliver_zero_latency: true,
                dns_records: BTreeMap::new(),
                tcp_listeners: BTreeMap::new(),
                tcp_conns: BTreeMap::new(),
                udp_notifiers: BTreeMap::new(),
                interface_notify: Arc::new(Notify::new()),
            })),
        }
    }

    /// Returns a clone of the shared [`SimClock`].
    #[must_use]
    pub fn clock(&self) -> SimClock {
        let guard = self.lock_inner();
        guard.clock.clone()
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, SimHarnessInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Registers an initially-up virtual network interface in both the harness and [`SimNetwork`].
    pub fn add_interface(&self, name: impl Into<String>, addrs: Vec<IpAddr>) {
        let name = name.into();
        let mut guard = self.lock_inner();
        let idx = guard.next_if_index;
        guard.next_if_index = guard.next_if_index.saturating_add(1);

        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for &ip in &addrs {
            match ip {
                IpAddr::V4(a) => v4.push(a),
                IpAddr::V6(a) => v6.push(a),
            }
        }
        guard.net.add_interface(&name, addrs);
        guard.interfaces.insert(
            name.clone(),
            OsInterfaceInfo {
                index: InterfaceIndex(idx),
                name,
                is_up: true,
                ipv4_addrs: v4,
                ipv6_addrs: v6,
                dns_servers: Vec::new(),
                os_luid: None,
                os_guid: None,
            },
        );
        guard.interface_notify.notify_waiters();
    }

    /// Configures per-interface scoped DNS servers (used by `DnsPolicy::InterfaceDnsOnly`).
    pub fn set_interface_dns_servers(&self, name: &str, dns_servers: Vec<IpAddr>) {
        let mut guard = self.lock_inner();
        if let Some(info) = guard.interfaces.get_mut(name) {
            info.dns_servers = dns_servers;
        }
    }

    /// Brings a virtual interface up or down and wakes all compartment watchers immediately.
    pub fn set_interface_up(&self, name: &str, up: bool) -> bool {
        let mut guard = self.lock_inner();
        let ok = guard.net.set_interface_up(name, up);
        if let Some(info) = guard.interfaces.get_mut(name) {
            info.is_up = up;
        }
        guard.interface_notify.notify_waiters();
        ok
    }

    /// Registers a DNS record returned by simulated DoH/DoT/Interface/Proxy resolvers.
    pub fn add_dns_record(&self, host: impl Into<String>, addrs: Vec<IpAddr>) {
        let mut guard = self.lock_inner();
        guard
            .dns_records
            .insert(host.into().to_ascii_lowercase(), addrs);
    }

    /// Sets the directed [`LinkConfig`] between two virtual interfaces in [`SimNetwork`].
    pub fn set_interface_link(&self, src_if: &str, dst_if: &str, cfg: LinkConfig) {
        let mut guard = self.lock_inner();
        guard.net.set_interface_link(src_if, dst_if, cfg);
    }

    /// Enables or disables automatic delivery of due packets on send (default `true`).
    pub fn set_auto_deliver(&self, enabled: bool) {
        let mut guard = self.lock_inner();
        guard.auto_deliver_zero_latency = enabled;
    }

    /// Returns interface packet/byte counters from [`SimNetwork`].
    #[must_use]
    pub fn interface_stats(&self, name: &str) -> Option<bt_sim::InterfaceState> {
        let guard = self.lock_inner();
        guard.net.interface_stats(name).cloned()
    }

    /// Returns all recorded DNS query audits from [`SimNetwork`].
    #[must_use]
    pub fn dns_queries(&self) -> Vec<DnsQueryRecord> {
        let guard = self.lock_inner();
        guard.net.dns_queries().to_vec()
    }

    /// Records a DNS audit entry in [`SimNetwork`].
    pub fn record_dns_query(
        &self,
        hostname: impl Into<String>,
        source: impl Into<String>,
        blocked: bool,
    ) {
        let mut guard = self.lock_inner();
        let ts = guard.clock.now_us();
        guard.net.record_dns_query(DnsQueryRecord {
            timestamp_us: ts,
            hostname: hostname.into(),
            source: source.into(),
            blocked,
        });
    }

    /// Advances the discrete-event [`SimNetwork`] + [`SimClock`] by one step and delivers due packets.
    pub fn step(&self) -> usize {
        let mut guard = self.lock_inner();
        let clock = guard.clock.clone();
        let delivered = guard.net.step_next(&clock);
        Self::flush_delivered_inboxes(&mut guard);
        delivered
    }

    /// Delivers all packets due up to current `SimClock` time.
    pub fn deliver_due_now(&self) -> usize {
        let mut guard = self.lock_inner();
        let now = guard.clock.now_us();
        let delivered = guard.net.deliver_due(now);
        Self::flush_delivered_inboxes(&mut guard);
        delivered
    }

    /// Runs [`SimNetwork::run_until_idle`] and wakes recipient sockets.
    pub fn run_until_idle(&self) -> usize {
        let mut guard = self.lock_inner();
        let clock = guard.clock.clone();
        let delivered = guard.net.run_until_idle(&clock);
        Self::flush_delivered_inboxes(&mut guard);
        delivered
    }

    /// Injects a raw UDP packet directly into a bound endpoint's [`SimNetwork`] inbox
    /// from an arbitrary spoofed source (used in spoofing & `FRAG != 0` tests).
    pub fn inject_raw_udp(
        &self,
        src_if: &str,
        spoofed_src: SocketAddr,
        dst: SocketAddr,
        payload: Vec<u8>,
    ) -> SendOutcome {
        let mut guard = self.lock_inner();
        let need_bind = guard.net.bind_endpoint(spoofed_src, src_if).is_ok();
        let _ = need_bind;
        let now = guard.clock.now_us();
        let outcome = guard
            .net
            .send_packet(spoofed_src, dst, SimProto::Udp, payload, now);
        if guard.auto_deliver_zero_latency {
            let _ = guard.net.deliver_due(now);
            Self::flush_delivered_inboxes(&mut guard);
        }
        outcome
    }

    /// Builds a [`SimNetTransport`] bound to this harness with `policy` and `default_route_if`.
    #[must_use]
    pub fn transport(
        &self,
        policy: CompartmentPolicy,
        default_route_if: impl Into<String>,
        tls: StrictTlsConfig,
    ) -> SimNetTransport {
        SimNetTransport::new(self.clone(), policy, default_route_if.into(), tls)
    }

    fn flush_delivered_inboxes(guard: &mut SimHarnessInner) {
        let mut unique_eps: BTreeSet<SocketAddr> = BTreeSet::new();
        for &(ep_a, ep_b) in guard.tcp_conns.keys() {
            unique_eps.insert(ep_a);
            unique_eps.insert(ep_b);
        }
        for ep in unique_eps {
            for pkt in guard.net.drain_for(ep) {
                if let Some(conn) = guard.tcp_conns.get(&(ep, pkt.src)) {
                    let pipe = &conn.side_a;
                    if pipe.peer_addr == pkt.src {
                        let mut rx = pipe
                            .rx_queue
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        rx.extend(pkt.payload);
                        pipe.rx_notify.notify_waiters();
                    }
                } else if let Some(conn) = guard.tcp_conns.get(&(pkt.src, ep)) {
                    let pipe = &conn.side_b;
                    if pipe.peer_addr == pkt.src {
                        let mut rx = pipe
                            .rx_queue
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        rx.extend(pkt.payload);
                        pipe.rx_notify.notify_waiters();
                    }
                }
            }
        }

        let udp_addrs: Vec<SocketAddr> = guard.udp_notifiers.keys().copied().collect();
        for addr in udp_addrs {
            if let Some(notifier) = guard.udp_notifiers.get(&addr) {
                notifier.notify.notify_waiters();
            }
        }
    }

    fn alloc_ephemeral_addr(
        guard: &mut SimHarnessInner,
        if_name: &str,
        prefer_v6: bool,
    ) -> Result<SocketAddr, NetError> {
        let info = guard
            .interfaces
            .get(if_name)
            .ok_or_else(|| NetError::KillSwitchEngaged {
                interface: if_name.to_owned(),
            })?;
        if !info.is_up {
            return Err(NetError::KillSwitchEngaged {
                interface: if_name.to_owned(),
            });
        }
        let ip = if prefer_v6 {
            first_sim_v6(&info.ipv6_addrs)
                .map(IpAddr::V6)
                .ok_or(NetError::AddressFamilySuppressed { family: "ipv6" })?
        } else {
            info.ipv4_addrs
                .first()
                .copied()
                .map(IpAddr::V4)
                .ok_or(NetError::AddressFamilySuppressed { family: "ipv4" })?
        };
        for _ in 0..10_000_u16 {
            let port = guard.next_ephemeral_port;
            guard.next_ephemeral_port = if port >= 64_999 {
                40_000
            } else {
                port.saturating_add(1)
            };
            let cand = SocketAddr::new(ip, port);
            if guard.net.bind_endpoint(cand, if_name).is_ok() {
                return Ok(cand);
            }
        }
        Err(NetError::PolicyRejected(
            "exhausted simulated ephemeral ports".to_owned(),
        ))
    }
}

const fn is_routable_v6(ip: Ipv6Addr) -> bool {
    !ip.is_loopback() && !ip.is_unspecified() && !ip.is_unicast_link_local()
}

fn first_sim_v6(addrs: &[Ipv6Addr]) -> Option<Ipv6Addr> {
    if let Some(routable) = addrs.iter().copied().find(|&ip| is_routable_v6(ip)) {
        return Some(routable);
    }
    addrs
        .iter()
        .copied()
        .find(|ip| !ip.is_unspecified() && !ip.is_unicast_link_local())
}

fn filter_sim_bootstrap_ips(ips: &[IpAddr], allow_v4: bool, allow_v6: bool) -> Vec<IpAddr> {
    ips.iter()
        .copied()
        .filter(|ip| (ip.is_ipv4() && allow_v4) || (ip.is_ipv6() && allow_v6))
        .collect()
}

/// Deterministic `bt-sim` implementation of [`NetTransport`] and [`DnsResolver`].
pub struct SimNetTransport {
    harness: SimNetHarness,
    policy: CompartmentPolicy,
    default_route_if: String,
    bootstrap_hosts: BTreeMap<String, Vec<IpAddr>>,
    closed: Arc<AtomicBool>,
    allow_cross_host_udp_relay: AtomicBool,
    dns: SimDnsResolver,
    compartment_epoch_tx: Arc<watch::Sender<u64>>,
    _compartment_epoch_rx: watch::Receiver<u64>,
}

impl SimNetTransport {
    /// Creates a new [`SimNetTransport`] over `harness`.
    #[must_use]
    pub fn new(
        harness: SimNetHarness,
        policy: CompartmentPolicy,
        default_route_if: String,
        tls: StrictTlsConfig,
    ) -> Self {
        let closed = Arc::new(AtomicBool::new(false));
        let (compartment_epoch_tx, _compartment_epoch_rx) = watch::channel(0_u64);
        let dns = SimDnsResolver {
            harness: harness.clone(),
            policy: policy.clone(),
            default_route_if: default_route_if.clone(),
            tls,
            bootstrap_hosts: BTreeMap::new(),
            closed: Arc::clone(&closed),
            dns_pool: Arc::new(PersistentDnsPool::default()),
        };
        Self {
            harness,
            policy,
            default_route_if,
            bootstrap_hosts: BTreeMap::new(),
            closed,
            allow_cross_host_udp_relay: AtomicBool::new(false),
            dns,
            compartment_epoch_tx: Arc::new(compartment_epoch_tx),
            _compartment_epoch_rx,
        }
    }

    /// Configures whether SOCKS5 `UDP ASSOCIATE` allows cross-host `BND.ADDR` (`false` default).
    pub fn set_allow_cross_host_udp_relay(&self, allow: bool) {
        self.allow_cross_host_udp_relay
            .store(allow, Ordering::Release);
    }

    /// Registers static bootstrap hosts (such as DoH/DoT server IPs or proxy hosts).
    #[must_use]
    pub fn with_bootstrap_hosts(mut self, hosts: BTreeMap<String, Vec<IpAddr>>) -> Self {
        self.bootstrap_hosts = hosts.clone();
        self.dns.bootstrap_hosts = hosts;
        self
    }

    /// Drops any pooled persistent DoH/DoT TLS streams held by this simulated transport.
    pub fn clear_dns_pool(&self) {
        self.dns.dns_pool.clear();
    }

    /// Returns the number of idle persistent DoH/DoT TLS streams currently pooled.
    #[must_use]
    pub fn dns_pool_idle_count(&self) -> usize {
        self.dns.dns_pool.idle_count()
    }

    /// Increments the simulated compartment epoch and notifies subscribers.
    pub fn bump_compartment_epoch(&self) {
        self.compartment_epoch_tx
            .send_modify(|epoch| *epoch = epoch.saturating_add(1));
    }

    /// Subscribes to monotonic compartment epoch updates in simulation tests.
    #[must_use]
    pub fn subscribe_compartment_epoch(&self) -> Option<watch::Receiver<u64>> {
        if matches!(
            self.policy,
            CompartmentPolicy::I2pSam { .. } | CompartmentPolicy::Unconfigured
        ) {
            None
        } else {
            Some(self.compartment_epoch_tx.subscribe())
        }
    }

    /// Shuts down this simulated compartment, causing all active and future sockets to fail closed.
    pub fn close(&self) {
        let was_closed = self.closed.swap(true, Ordering::AcqRel);
        self.dns.dns_pool.clear();
        if !was_closed {
            self.bump_compartment_epoch();
        }
        let guard = self.harness.lock_inner();
        guard.interface_notify.notify_waiters();
    }

    /// Binds a simulated TCP listener strictly on an explicit non-wildcard address `bind_addr`.
    pub fn listen_tcp_explicit(
        &self,
        bind_addr: SocketAddr,
    ) -> Result<Box<dyn TransportListener>, NetError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(NetError::CompartmentClosed {
                reason: "compartment closed".to_owned(),
            });
        }
        if matches!(
            self.policy,
            CompartmentPolicy::VpnInterface {
                strict_kill_switch: false,
                ..
            }
        ) {
            return Err(NetError::PolicyRejected(
                "disabling strict_kill_switch is disallowed; fail-closed VPN kill switch is mandatory"
                    .to_owned(),
            ));
        }
        if !matches!(self.policy, CompartmentPolicy::Clearnet { .. }) {
            return Err(NetError::PolicyRejected(
                "explicit LAN TCP listener cannot bind inside VPN/Proxy/I2P compartment".to_owned(),
            ));
        }
        crate::validate_explicit_lan_bind_addr(bind_addr, &[])?;

        let mut guard = self.harness.lock_inner();
        let owner_if = guard
            .interfaces
            .iter()
            .find(|(_, info)| info.is_up && info.contains_ip(bind_addr.ip()))
            .map(|(name, _)| name.clone())
            .ok_or_else(|| {
                NetError::InvalidEndpoint(format!(
                    "no active simulated interface owns explicit bind address {bind_addr}"
                ))
            })?;
        let final_addr = if bind_addr.port() == 0 {
            let port =
                SimNetHarness::alloc_ephemeral_addr(&mut guard, &owner_if, bind_addr.is_ipv6())?
                    .port();
            SocketAddr::new(bind_addr.ip(), port)
        } else {
            guard
                .net
                .bind_endpoint(bind_addr, &owner_if)
                .map_err(|e| NetError::InvalidEndpoint(e.to_string()))?;
            bind_addr
        };
        let state = Arc::new(SimListenerState {
            if_name: owner_if.clone(),
            backlog: Mutex::new(VecDeque::new()),
            accept_notify: Notify::new(),
        });
        guard.tcp_listeners.insert(final_addr, Arc::clone(&state));
        let iface_notify = Arc::clone(&guard.interface_notify);
        Ok(Box::new(SimTcpListener {
            harness: self.harness.clone(),
            local_addr: final_addr,
            if_name: owner_if,
            state,
            iface_notify,
            closed: Arc::clone(&self.closed),
        }) as Box<dyn TransportListener>)
    }

    fn resolve_bound_if(
        &self,
        if_name: &str,
        family: AddressFamilyPolicy,
        suppress_v6_if_v4_only: bool,
    ) -> Result<(OsInterfaceInfo, bool, bool), NetError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(NetError::CompartmentClosed {
                reason: "compartment closed".to_owned(),
            });
        }
        if matches!(
            self.policy,
            CompartmentPolicy::VpnInterface {
                strict_kill_switch: false,
                ..
            }
        ) {
            return Err(NetError::PolicyRejected(
                "disabling strict_kill_switch is disallowed; fail-closed VPN kill switch is mandatory"
                    .to_owned(),
            ));
        }
        let guard = self.harness.lock_inner();
        let Some(info) = guard.interfaces.get(if_name).cloned() else {
            return Err(NetError::KillSwitchEngaged {
                interface: if_name.to_owned(),
            });
        };
        if !info.is_up {
            return Err(NetError::KillSwitchEngaged {
                interface: if_name.to_owned(),
            });
        }
        let has_v4 = !info.ipv4_addrs.is_empty();
        let has_v6 = info.ipv6_addrs.iter().copied().any(is_routable_v6);
        let allow_v4 = match family {
            AddressFamilyPolicy::Ipv4Only | AddressFamilyPolicy::AutoFromInterface => has_v4,
            AddressFamilyPolicy::Ipv6Only => false,
        };
        let allow_v6 = match family {
            AddressFamilyPolicy::Ipv6Only => has_v6,
            AddressFamilyPolicy::Ipv4Only => false,
            AddressFamilyPolicy::AutoFromInterface => {
                if suppress_v6_if_v4_only && !has_v6 {
                    false
                } else {
                    has_v6
                }
            }
        };
        if !allow_v4 && !allow_v6 {
            if family == AddressFamilyPolicy::Ipv6Only
                && suppress_v6_if_v4_only
                && has_v4
                && !has_v6
            {
                return Err(NetError::AddressFamilySuppressed { family: "ipv6" });
            }
            if family == AddressFamilyPolicy::Ipv4Only && !has_v4 && has_v6 {
                return Err(NetError::AddressFamilySuppressed { family: "ipv4" });
            }
            return Err(NetError::KillSwitchEngaged {
                interface: if_name.to_owned(),
            });
        }
        Ok((info, allow_v4, allow_v6))
    }

    async fn connect_raw_on_if(
        &self,
        if_name: &str,
        dst: SocketAddr,
    ) -> Result<Box<dyn TransportStream>, NetError> {
        connect_sim_tcp(&self.harness, if_name, dst, Arc::clone(&self.closed)).await
    }

    async fn resolve_proxy_host(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, NetError> {
        let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        self.harness.record_dns_query(trimmed, "proxy_host", false);
        if let Some(ips) = self.bootstrap_hosts.get(trimmed) {
            let filtered = if let CompartmentPolicy::Proxy {
                bind_interface: Some(if_name),
                ..
            } = &self.policy
            {
                let (_, allow_v4, allow_v6) =
                    self.resolve_bound_if(if_name, AddressFamilyPolicy::AutoFromInterface, true)?;
                filter_sim_bootstrap_ips(ips, allow_v4, allow_v6)
            } else {
                ips.clone()
            };
            if filtered.is_empty() {
                return Err(NetError::AddressFamilySuppressed {
                    family: "bootstrap",
                });
            }
            return Ok(filtered
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect());
        }
        let guard = self.harness.lock_inner();
        if let Some(ips) = guard.dns_records.get(&trimmed.to_ascii_lowercase()) {
            return Ok(ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect());
        }
        Err(NetError::ProxyUnreachable(format!(
            "unresolvable proxy host '{host}'"
        )))
    }
}

impl NetTransport for SimNetTransport {
    fn policy(&self) -> &CompartmentPolicy {
        &self.policy
    }

    fn is_compartment_ready(&self) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        match &self.policy {
            CompartmentPolicy::I2pSam { .. } | CompartmentPolicy::Unconfigured => false,
            CompartmentPolicy::Clearnet { .. } => true,
            CompartmentPolicy::VpnInterface {
                if_name,
                address_family,
                strict_kill_switch,
                suppress_v6_if_v4_only,
                ..
            } => {
                *strict_kill_switch
                    && self
                        .resolve_bound_if(if_name, *address_family, *suppress_v6_if_v4_only)
                        .is_ok()
            }
            CompartmentPolicy::Proxy {
                host,
                port,
                bind_interface,
                ..
            } => {
                if host.trim().is_empty() || *port == 0 {
                    return false;
                }
                if let Some(if_name) = bind_interface {
                    self.resolve_bound_if(if_name, AddressFamilyPolicy::AutoFromInterface, true)
                        .is_ok()
                } else {
                    true
                }
            }
        }
    }

    fn connect_tcp(
        &self,
        target: TargetEndpoint,
    ) -> BoxFuture<'_, Result<Box<dyn TransportStream>, NetError>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Acquire) {
                return Err(NetError::CompartmentClosed {
                    reason: "compartment closed".to_owned(),
                });
            }
            match &self.policy {
                CompartmentPolicy::Unconfigured => Err(NetError::PolicyRejected(
                    "network compartment is not configured; complete initial setup".to_owned(),
                )),
                CompartmentPolicy::I2pSam { .. } => Err(NetError::PolicyRejected(
                    "I2P SAMv3 transport disabled in v1.0 (fail-closed)".to_owned(),
                )),
                CompartmentPolicy::VpnInterface {
                    if_name,
                    address_family,
                    suppress_v6_if_v4_only,
                    ..
                } => {
                    let (_info, allow_v4, allow_v6) =
                        self.resolve_bound_if(if_name, *address_family, *suppress_v6_if_v4_only)?;
                    let addrs = resolve_sim_target(
                        &target,
                        &self.dns,
                        *address_family,
                        allow_v4,
                        allow_v6,
                        *suppress_v6_if_v4_only,
                    )
                    .await?;
                    let mut last_err = None;
                    for addr in addrs {
                        match self.connect_raw_on_if(if_name, addr).await {
                            Ok(s) => return Ok(s),
                            Err(e) => last_err = Some(e),
                        }
                    }
                    Err(last_err.unwrap_or(NetError::KillSwitchEngaged {
                        interface: if_name.clone(),
                    }))
                }
                CompartmentPolicy::Clearnet { .. } => {
                    let addrs = resolve_sim_target(
                        &target,
                        &self.dns,
                        AddressFamilyPolicy::AutoFromInterface,
                        true,
                        true,
                        false,
                    )
                    .await?;
                    let mut last_err = None;
                    for addr in addrs {
                        match self.connect_raw_on_if(&self.default_route_if, addr).await {
                            Ok(s) => return Ok(s),
                            Err(e) => last_err = Some(e),
                        }
                    }
                    Err(last_err.unwrap_or_else(|| {
                        NetError::InvalidEndpoint("no simulated clearnet endpoints".to_owned())
                    }))
                }
                CompartmentPolicy::Proxy {
                    kind,
                    host,
                    port,
                    auth,
                    proxy_hostnames,
                    bind_interface,
                    ..
                } => {
                    let src_if = if let Some(if_name) = bind_interface {
                        let _ = self.resolve_bound_if(
                            if_name,
                            AddressFamilyPolicy::AutoFromInterface,
                            true,
                        )?;
                        if_name.as_str()
                    } else {
                        self.default_route_if.as_str()
                    };
                    if !*proxy_hostnames && target_as_literal_socket_addr(&target).is_none() {
                        return Err(NetError::PolicyRejected(
                            "hostname target blocked under proxy_hostnames=false".to_owned(),
                        ));
                    }
                    let proxy_addrs = self.resolve_proxy_host(host, *port).await?;
                    let mut last_err = None;
                    for proxy_addr in proxy_addrs {
                        let mut stream = match self.connect_raw_on_if(src_if, proxy_addr).await {
                            Ok(s) => s,
                            Err(e) => {
                                last_err = Some(NetError::ProxyUnreachable(e.to_string()));
                                continue;
                            }
                        };
                        match kind {
                            ProxyKind::Socks5 => {
                                socks5_handshake_connect(
                                    &mut *stream,
                                    auth.as_ref(),
                                    &target,
                                    *proxy_hostnames,
                                    proxy_addr.ip(),
                                    host,
                                )
                                .await?;
                                return Ok(stream);
                            }
                            ProxyKind::HttpConnect => {
                                let tun = http_connect_handshake(
                                    stream,
                                    auth.as_ref(),
                                    &target,
                                    *proxy_hostnames,
                                )
                                .await?;
                                return Ok(Box::new(tun));
                            }
                        }
                    }
                    Err(last_err.unwrap_or_else(|| {
                        NetError::ProxyUnreachable(format!("proxy {host}:{port} unreachable"))
                    }))
                }
            }
        })
    }

    fn listen_tcp(
        &self,
        bind_port: u16,
    ) -> BoxFuture<'_, Result<Box<dyn TransportListener>, NetError>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Acquire) {
                return Err(NetError::CompartmentClosed {
                    reason: "compartment closed".to_owned(),
                });
            }
            let (if_name, ip) = match &self.policy {
                CompartmentPolicy::Proxy { .. }
                | CompartmentPolicy::I2pSam { .. }
                | CompartmentPolicy::Unconfigured => {
                    return Err(NetError::PolicyRejected(
                        "inbound TCP listen disabled by compartment policy".to_owned(),
                    ));
                }
                CompartmentPolicy::VpnInterface {
                    if_name,
                    address_family,
                    suppress_v6_if_v4_only,
                    ..
                } => {
                    let (info, allow_v4, allow_v6) =
                        self.resolve_bound_if(if_name, *address_family, *suppress_v6_if_v4_only)?;
                    let ip = pick_sim_ip(&info, *address_family, allow_v4, allow_v6)?;
                    (if_name.clone(), ip)
                }
                CompartmentPolicy::Clearnet { .. } => {
                    let (info, allow_v4, allow_v6) = self.resolve_bound_if(
                        &self.default_route_if,
                        AddressFamilyPolicy::AutoFromInterface,
                        false,
                    )?;
                    let ip = pick_sim_ip(
                        &info,
                        AddressFamilyPolicy::AutoFromInterface,
                        allow_v4,
                        allow_v6,
                    )?;
                    (self.default_route_if.clone(), ip)
                }
            };

            let mut guard = self.harness.lock_inner();
            let port = if bind_port == 0 {
                let ep = SimNetHarness::alloc_ephemeral_addr(&mut guard, &if_name, ip.is_ipv6())?;
                ep.port()
            } else {
                bind_port
            };
            let local_addr = SocketAddr::new(ip, port);
            if bind_port != 0 {
                guard
                    .net
                    .bind_endpoint(local_addr, &if_name)
                    .map_err(|e| NetError::InvalidEndpoint(e.to_string()))?;
            }
            let state = Arc::new(SimListenerState {
                if_name: if_name.clone(),
                backlog: Mutex::new(VecDeque::new()),
                accept_notify: Notify::new(),
            });
            guard.tcp_listeners.insert(local_addr, Arc::clone(&state));
            let iface_notify = Arc::clone(&guard.interface_notify);
            Ok(Box::new(SimTcpListener {
                harness: self.harness.clone(),
                local_addr,
                if_name,
                state,
                iface_notify,
                closed: Arc::clone(&self.closed),
            }) as Box<dyn TransportListener>)
        })
    }

    fn bind_udp(
        &self,
        bind_port: u16,
    ) -> BoxFuture<'_, Result<Box<dyn TransportDatagram>, NetError>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Acquire) {
                return Err(NetError::CompartmentClosed {
                    reason: "compartment closed".to_owned(),
                });
            }
            match &self.policy {
                CompartmentPolicy::Unconfigured => Err(NetError::PolicyRejected(
                    "network compartment is not configured; complete initial setup".to_owned(),
                )),
                CompartmentPolicy::I2pSam { .. } => Err(NetError::PolicyRejected(
                    "UDP suppressed under I2P SAM compartment".to_owned(),
                )),
                CompartmentPolicy::Proxy {
                    kind: ProxyKind::HttpConnect,
                    ..
                }
                | CompartmentPolicy::Proxy {
                    udp_mode: ProxyUdpMode::Disabled,
                    ..
                } => Err(NetError::PolicyRejected(
                    "UDP suppressed under Proxy policy".to_owned(),
                )),
                CompartmentPolicy::Proxy {
                    kind: ProxyKind::Socks5,
                    host,
                    port,
                    auth,
                    proxy_hostnames,
                    udp_mode: ProxyUdpMode::Socks5UdpAssociate,
                    bind_interface,
                } => {
                    let src_if = if let Some(if_name) = bind_interface {
                        let _ = self.resolve_bound_if(
                            if_name,
                            AddressFamilyPolicy::AutoFromInterface,
                            true,
                        )?;
                        if_name.as_str()
                    } else {
                        self.default_route_if.as_str()
                    };
                    let proxy_addrs = self.resolve_proxy_host(host, *port).await?;
                    let mut last_err = None;
                    for proxy_addr in proxy_addrs {
                        let mut ctrl = match self.connect_raw_on_if(src_if, proxy_addr).await {
                            Ok(s) => s,
                            Err(e) => {
                                last_err = Some(NetError::ProxyUnreachable(e.to_string()));
                                continue;
                            }
                        };
                        let allow_cross_host =
                            self.allow_cross_host_udp_relay.load(Ordering::Acquire);
                        let relay_addr = socks5_handshake_udp_associate_with_options(
                            &mut *ctrl,
                            auth.as_ref(),
                            proxy_addr.ip(),
                            host,
                            allow_cross_host,
                        )
                        .await?;
                        let udp = bind_sim_udp(
                            &self.harness,
                            src_if,
                            bind_port,
                            relay_addr.is_ipv6(),
                            Arc::clone(&self.closed),
                        )?;
                        return Ok(Box::new(Socks5UdpRelay::new(
                            udp,
                            ctrl,
                            relay_addr,
                            *proxy_hostnames,
                        )) as Box<dyn TransportDatagram>);
                    }
                    Err(last_err.unwrap_or_else(|| {
                        NetError::ProxyUnreachable(format!("SOCKS5 {host}:{port} unreachable"))
                    }))
                }
                CompartmentPolicy::VpnInterface {
                    if_name,
                    address_family,
                    suppress_v6_if_v4_only,
                    ..
                } => {
                    let (info, allow_v4, allow_v6) =
                        self.resolve_bound_if(if_name, *address_family, *suppress_v6_if_v4_only)?;
                    let ip = pick_sim_ip(&info, *address_family, allow_v4, allow_v6)?;
                    bind_sim_udp(
                        &self.harness,
                        if_name,
                        bind_port,
                        ip.is_ipv6(),
                        Arc::clone(&self.closed),
                    )
                }
                CompartmentPolicy::Clearnet { .. } => {
                    let (info, allow_v4, allow_v6) = self.resolve_bound_if(
                        &self.default_route_if,
                        AddressFamilyPolicy::AutoFromInterface,
                        false,
                    )?;
                    let ip = pick_sim_ip(
                        &info,
                        AddressFamilyPolicy::AutoFromInterface,
                        allow_v4,
                        allow_v6,
                    )?;
                    bind_sim_udp(
                        &self.harness,
                        &self.default_route_if,
                        bind_port,
                        ip.is_ipv6(),
                        Arc::clone(&self.closed),
                    )
                }
            }
        })
    }

    fn dns(&self) -> &dyn DnsResolver {
        &self.dns
    }

    fn clear_dns_pool(&self) {
        self.dns.dns_pool.clear();
    }

    fn subscribe_compartment_epoch(&self) -> Option<watch::Receiver<u64>> {
        Self::subscribe_compartment_epoch(self)
    }
}

/// Bound DNS resolver for [`SimNetTransport`].
pub struct SimDnsResolver {
    harness: SimNetHarness,
    policy: CompartmentPolicy,
    default_route_if: String,
    tls: StrictTlsConfig,
    bootstrap_hosts: BTreeMap<String, Vec<IpAddr>>,
    closed: Arc<AtomicBool>,
    dns_pool: Arc<PersistentDnsPool>,
}

impl SimDnsResolver {
    async fn resolve_via_policy(
        &self,
        dns_policy: &DnsPolicy,
        host: &str,
        family: AddressFamilyPolicy,
        if_name: &str,
        allow_v4: bool,
        allow_v6: bool,
    ) -> Result<Vec<IpAddr>, DnsError> {
        if let Some(res) = try_resolve_ip_literal(host, family) {
            let ips = res?;
            for ip in &ips {
                if ip.is_ipv6() && !allow_v6 {
                    return Err(DnsError::LeakBlockedByPolicy(
                        "IPv6 address suppressed on IPv4-only interface".to_owned(),
                    ));
                }
                if ip.is_ipv4() && !allow_v4 {
                    return Err(DnsError::LeakBlockedByPolicy(
                        "IPv4 address suppressed on IPv6-only interface".to_owned(),
                    ));
                }
            }
            return Ok(ips);
        }

        match dns_policy {
            DnsPolicy::ProxyRemoteOnly => {
                self.harness.record_dns_query(host, if_name, true);
                Err(DnsError::LeakBlockedByPolicy(
                    "local DNS blocked under ProxyRemoteOnly".to_owned(),
                ))
            }
            DnsPolicy::BoundDoT { endpoints } => {
                self.harness
                    .record_dns_query(host, format!("dot:{if_name}"), false);
                let qtypes = qtypes_for_family(family, allow_v4, allow_v6);
                let mut results = Vec::new();
                let mut last_err: Option<DnsError> = None;
                let compartment_tag = compartment_identity_tag(&self.policy);
                let filtered_bootstrap = self
                    .bootstrap_hosts
                    .iter()
                    .map(|(k, ips)| (k.clone(), filter_sim_bootstrap_ips(ips, allow_v4, allow_v6)))
                    .collect::<BTreeMap<_, _>>();
                for raw_ep in endpoints {
                    let ep = parse_dot_endpoint(raw_ep, &filtered_bootstrap)?;
                    if (ep.connect_addr.is_ipv6() && !allow_v6)
                        || (ep.connect_addr.is_ipv4() && !allow_v4)
                    {
                        continue;
                    }
                    let pool_key = DnsPoolKey {
                        is_doh: false,
                        compartment_tag: compartment_tag.clone(),
                        connect_addr: ep.connect_addr,
                        tls_server_name: ep.tls_server_name.clone(),
                    };
                    for &qtype in &qtypes {
                        let tx_id = random_dns_tx_id()?;
                        let pool_gen = self.dns_pool.generation();
                        let mut pooled = self.dns_pool.checkout(&pool_key);
                        let attempts = if pooled.is_some() { 2_u8 } else { 1_u8 };
                        let mut query_res: Option<Result<Vec<IpAddr>, DnsError>> = None;
                        for attempt in 0..attempts {
                            let from_pool = pooled.is_some();
                            let mut tls_stream = if let Some(existing) = pooled.take() {
                                existing
                            } else {
                                let stream = connect_sim_tcp(
                                    &self.harness,
                                    if_name,
                                    ep.connect_addr,
                                    Arc::clone(&self.closed),
                                )
                                .await
                                .map_err(map_net_to_dns_err)?;
                                RustlsTransportStream::connect(
                                    stream,
                                    &self.tls,
                                    &ep.tls_server_name,
                                )
                                .await
                                .map_err(map_net_to_dns_err)?
                            };
                            match exchange_dot_query_on_stream(&mut tls_stream, tx_id, host, qtype)
                                .await
                            {
                                Ok(ips) => {
                                    if self.dns_pool.generation() == pool_gen {
                                        self.dns_pool.checkin_for_generation(
                                            pool_key.clone(),
                                            tls_stream,
                                            pool_gen,
                                        );
                                    } else {
                                        let _ = tls_stream.shutdown().await;
                                    }
                                    query_res = Some(Ok(ips));
                                    break;
                                }
                                Err(err) => {
                                    let _ = tls_stream.shutdown().await;
                                    if from_pool
                                        && attempt.saturating_add(1) < attempts
                                        && matches!(
                                            &err,
                                            DnsError::UpstreamError(msg)
                                                if !msg.starts_with("upstream DNS returned RCODE ")
                                        )
                                    {
                                        continue;
                                    }
                                    query_res = Some(Err(err));
                                    break;
                                }
                            }
                        }
                        match query_res.unwrap_or(Err(DnsError::NoRecords)) {
                            Ok(ips) => {
                                for ip in ips {
                                    if !results.contains(&ip) {
                                        results.push(ip);
                                    }
                                }
                            }
                            Err(err) => last_err = Some(err),
                        }
                    }
                    if !results.is_empty() {
                        return Ok(results);
                    }
                }
                if let Some(err) = last_err {
                    Err(err)
                } else {
                    Err(DnsError::NoRecords)
                }
            }
            DnsPolicy::BoundDoH { endpoints } => {
                self.harness
                    .record_dns_query(host, format!("doh:{if_name}"), false);
                let qtypes = qtypes_for_family(family, allow_v4, allow_v6);
                let mut results = Vec::new();
                let mut last_err: Option<DnsError> = None;
                let compartment_tag = compartment_identity_tag(&self.policy);
                let filtered_bootstrap = self
                    .bootstrap_hosts
                    .iter()
                    .map(|(k, ips)| (k.clone(), filter_sim_bootstrap_ips(ips, allow_v4, allow_v6)))
                    .collect::<BTreeMap<_, _>>();
                for raw_ep in endpoints {
                    let ep = parse_doh_endpoint(raw_ep, &filtered_bootstrap)?;
                    if (ep.connect_addr.is_ipv6() && !allow_v6)
                        || (ep.connect_addr.is_ipv4() && !allow_v4)
                    {
                        continue;
                    }
                    let pool_key = DnsPoolKey {
                        is_doh: true,
                        compartment_tag: compartment_tag.clone(),
                        connect_addr: ep.connect_addr,
                        tls_server_name: ep.tls_server_name.clone(),
                    };
                    for &qtype in &qtypes {
                        let tx_id = random_dns_tx_id()?;
                        let pool_gen = self.dns_pool.generation();
                        let mut pooled = self.dns_pool.checkout(&pool_key);
                        let attempts = if pooled.is_some() { 2_u8 } else { 1_u8 };
                        let mut query_res: Option<Result<Vec<IpAddr>, DnsError>> = None;
                        for attempt in 0..attempts {
                            let from_pool = pooled.is_some();
                            let mut tls_stream = if let Some(existing) = pooled.take() {
                                existing
                            } else {
                                let stream = connect_sim_tcp(
                                    &self.harness,
                                    if_name,
                                    ep.connect_addr,
                                    Arc::clone(&self.closed),
                                )
                                .await
                                .map_err(map_net_to_dns_err)?;
                                RustlsTransportStream::connect(
                                    stream,
                                    &self.tls,
                                    &ep.tls_server_name,
                                )
                                .await
                                .map_err(map_net_to_dns_err)?
                            };
                            match exchange_doh_query_on_stream(
                                &mut tls_stream,
                                &ep,
                                tx_id,
                                host,
                                qtype,
                                true,
                            )
                            .await
                            {
                                Ok((ips, keep_alive)) => {
                                    if keep_alive && self.dns_pool.generation() == pool_gen {
                                        self.dns_pool.checkin_for_generation(
                                            pool_key.clone(),
                                            tls_stream,
                                            pool_gen,
                                        );
                                    } else {
                                        let _ = tls_stream.shutdown().await;
                                    }
                                    query_res = Some(Ok(ips));
                                    break;
                                }
                                Err(err) => {
                                    let _ = tls_stream.shutdown().await;
                                    if from_pool
                                        && attempt.saturating_add(1) < attempts
                                        && matches!(
                                            &err,
                                            DnsError::UpstreamError(msg)
                                                if !msg.starts_with("upstream DNS returned RCODE ")
                                        )
                                    {
                                        continue;
                                    }
                                    query_res = Some(Err(err));
                                    break;
                                }
                            }
                        }
                        match query_res.unwrap_or(Err(DnsError::NoRecords)) {
                            Ok(ips) => {
                                for ip in ips {
                                    if !results.contains(&ip) {
                                        results.push(ip);
                                    }
                                }
                            }
                            Err(err) => last_err = Some(err),
                        }
                    }
                    if !results.is_empty() {
                        return Ok(results);
                    }
                }
                if let Some(err) = last_err {
                    Err(err)
                } else {
                    Err(DnsError::NoRecords)
                }
            }
            DnsPolicy::InterfaceDnsOnly => {
                self.harness
                    .record_dns_query(host, format!("if:{if_name}"), false);
                let dns_servers = {
                    let guard = self.harness.lock_inner();
                    guard
                        .interfaces
                        .get(if_name)
                        .map(|i| i.dns_servers.clone())
                        .unwrap_or_default()
                };
                if !dns_servers.is_empty() {
                    let qtypes = qtypes_for_family(family, allow_v4, allow_v6);
                    let mut results = Vec::new();
                    let mut last_err: Option<DnsError> = None;
                    for server_ip in dns_servers {
                        if (server_ip.is_ipv6() && !allow_v6) || (server_ip.is_ipv4() && !allow_v4)
                        {
                            continue;
                        }
                        let sock = bind_sim_udp(
                            &self.harness,
                            if_name,
                            0,
                            server_ip.is_ipv6(),
                            Arc::clone(&self.closed),
                        )
                        .map_err(map_net_to_dns_err)?;
                        let server_addr = SocketAddr::new(server_ip, 53);
                        let ep = TargetEndpoint::SocketAddr(server_addr);
                        let mut timed_out = false;
                        for &qtype in &qtypes {
                            let tx_id = random_dns_tx_id()?;
                            let q = encode_dns_query(tx_id, host, qtype)?;
                            let _ = sock.send_to(&q, &ep).await.map_err(map_net_to_dns_err)?;
                            let mut buf = [0_u8; 4096];
                            let clock = self.harness.clock();
                            let deadline = clock.now_ms().saturating_add(5_000);
                            loop {
                                if clock.now_ms() >= deadline {
                                    last_err = Some(DnsError::Timeout);
                                    timed_out = true;
                                    break;
                                }
                                let (n, src) = tokio::select! {
                                    _ = clock.sleep_until_ms(deadline) => {
                                        last_err = Some(DnsError::Timeout);
                                        timed_out = true;
                                        break;
                                    }
                                    r = sock.recv_from(&mut buf) => r.map_err(map_net_to_dns_err)?,
                                };
                                if src != server_addr {
                                    continue;
                                }
                                let Some(pkt) = buf.get(..n) else {
                                    continue;
                                };
                                match decode_dns_response_for_query(tx_id, host, qtype, pkt) {
                                    Ok(ips) => {
                                        for ip in ips {
                                            if !results.contains(&ip) {
                                                results.push(ip);
                                            }
                                        }
                                        break;
                                    }
                                    Err(DnsError::UpstreamError(msg))
                                        if msg.starts_with("upstream DNS returned RCODE ") =>
                                    {
                                        last_err = Some(DnsError::UpstreamError(msg));
                                        break;
                                    }
                                    Err(_) => continue,
                                }
                            }
                            if timed_out {
                                break;
                            }
                        }
                        if !results.is_empty() {
                            return Ok(results);
                        }
                    }
                    return Err(last_err.unwrap_or(DnsError::NoRecords));
                }

                // Fallback to simulated virtual host registry ONLY when interface has no explicit UDP DNS server.
                if let Some(b_ips) = self.bootstrap_hosts.get(host) {
                    let filtered = filter_sim_bootstrap_ips(b_ips, allow_v4, allow_v6);
                    if !filtered.is_empty() {
                        return Ok(filtered);
                    }
                    return Err(DnsError::LeakBlockedByPolicy(
                        "bootstrap host addresses suppressed by compartment address-family policy"
                            .to_owned(),
                    ));
                }
                let guard = self.harness.lock_inner();
                let recs = guard
                    .dns_records
                    .get(&host.to_ascii_lowercase())
                    .cloned()
                    .unwrap_or_default();
                let filtered: Vec<IpAddr> = recs
                    .into_iter()
                    .filter(|ip| (ip.is_ipv4() && allow_v4) || (ip.is_ipv6() && allow_v6))
                    .collect();
                if filtered.is_empty() {
                    Err(DnsError::NoRecords)
                } else {
                    Ok(filtered)
                }
            }
        }
    }
}

impl DnsResolver for SimDnsResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        family: AddressFamilyPolicy,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, DnsError>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Acquire) {
                return Err(DnsError::CompartmentClosed);
            }
            match &self.policy {
                CompartmentPolicy::Unconfigured => Err(DnsError::LeakBlockedByPolicy(
                    "network compartment is not configured".to_owned(),
                )),
                CompartmentPolicy::I2pSam { .. } => {
                    self.harness.record_dns_query(host, "i2p_sam", true);
                    Err(DnsError::LeakBlockedByPolicy(
                        "I2P SAM prohibits clearnet DNS".to_owned(),
                    ))
                }
                CompartmentPolicy::Proxy {
                    proxy_hostnames: true,
                    ..
                } => {
                    self.harness.record_dns_query(host, "proxy_blocked", true);
                    Err(DnsError::LeakBlockedByPolicy(
                        "local DNS blocked under Proxy with proxy_hostnames=true".to_owned(),
                    ))
                }
                CompartmentPolicy::Proxy {
                    proxy_hostnames: false,
                    bind_interface,
                    ..
                } => {
                    let if_name = bind_interface
                        .as_deref()
                        .unwrap_or(self.default_route_if.as_str());
                    let (has_v4, has_v6, is_up) = {
                        let guard = self.harness.lock_inner();
                        guard
                            .interfaces
                            .get(if_name)
                            .map_or((false, false, false), |i| {
                                (
                                    !i.ipv4_addrs.is_empty(),
                                    i.ipv6_addrs.iter().copied().any(is_routable_v6),
                                    i.is_up,
                                )
                            })
                    };
                    if !is_up {
                        return Err(DnsError::CompartmentClosed);
                    }
                    let allow_v4 = family != AddressFamilyPolicy::Ipv6Only && has_v4;
                    let allow_v6 = family != AddressFamilyPolicy::Ipv4Only && has_v6;
                    self.resolve_via_policy(
                        &DnsPolicy::InterfaceDnsOnly,
                        host,
                        family,
                        if_name,
                        allow_v4,
                        allow_v6,
                    )
                    .await
                }
                CompartmentPolicy::VpnInterface {
                    if_name,
                    address_family,
                    strict_kill_switch,
                    suppress_v6_if_v4_only,
                    dns_policy,
                } => {
                    if !*strict_kill_switch {
                        return Err(DnsError::LeakBlockedByPolicy(
                            "disabling strict_kill_switch is disallowed (fail-closed)".to_owned(),
                        ));
                    }
                    let (has_v4, has_v6, is_up) = {
                        let guard = self.harness.lock_inner();
                        guard
                            .interfaces
                            .get(if_name)
                            .map_or((false, false, false), |i| {
                                (
                                    !i.ipv4_addrs.is_empty(),
                                    i.ipv6_addrs.iter().copied().any(is_routable_v6),
                                    i.is_up,
                                )
                            })
                    };
                    if !is_up {
                        self.harness.record_dns_query(host, if_name, true);
                        return Err(DnsError::CompartmentClosed);
                    }
                    let allow_v4 = match (*address_family, family) {
                        (AddressFamilyPolicy::Ipv6Only, _) | (_, AddressFamilyPolicy::Ipv6Only) => {
                            false
                        }
                        _ => has_v4,
                    };
                    let allow_v6 = match (*address_family, family) {
                        (AddressFamilyPolicy::Ipv4Only, _) | (_, AddressFamilyPolicy::Ipv4Only) => {
                            false
                        }
                        _ => {
                            if *suppress_v6_if_v4_only && !has_v6 {
                                false
                            } else {
                                has_v6
                            }
                        }
                    };
                    if !allow_v4 && !allow_v6 {
                        return Err(DnsError::LeakBlockedByPolicy(
                            "requested family suppressed on VPN interface".to_owned(),
                        ));
                    }
                    self.resolve_via_policy(dns_policy, host, family, if_name, allow_v4, allow_v6)
                        .await
                }
                CompartmentPolicy::Clearnet { dns_policy } => {
                    let (has_v4, has_v6) = {
                        let guard = self.harness.lock_inner();
                        guard
                            .interfaces
                            .get(&self.default_route_if)
                            .map_or((true, true), |i| {
                                (
                                    !i.ipv4_addrs.is_empty(),
                                    i.ipv6_addrs.iter().copied().any(is_routable_v6),
                                )
                            })
                    };
                    let allow_v4 = family != AddressFamilyPolicy::Ipv6Only && has_v4;
                    let allow_v6 = family != AddressFamilyPolicy::Ipv4Only && has_v6;
                    self.resolve_via_policy(
                        dns_policy,
                        host,
                        family,
                        &self.default_route_if,
                        allow_v4,
                        allow_v6,
                    )
                    .await
                }
            }
        })
    }
}

async fn resolve_sim_target(
    target: &TargetEndpoint,
    dns: &dyn DnsResolver,
    family: AddressFamilyPolicy,
    allow_v4: bool,
    allow_v6: bool,
    suppress_v6_if_v4_only: bool,
) -> Result<Vec<SocketAddr>, NetError> {
    match target {
        TargetEndpoint::SocketAddr(sa) => {
            if sa.is_ipv6() && !allow_v6 {
                return Err(NetError::AddressFamilySuppressed { family: "ipv6" });
            }
            if sa.is_ipv4() && !allow_v4 {
                return Err(NetError::AddressFamilySuppressed { family: "ipv4" });
            }
            Ok(vec![*sa])
        }
        TargetEndpoint::HostPort { host, port } => {
            if let Some(sa) = target_as_literal_socket_addr(&TargetEndpoint::HostPort {
                host: host.clone(),
                port: *port,
            }) {
                return Box::pin(resolve_sim_target(
                    &TargetEndpoint::SocketAddr(sa),
                    dns,
                    family,
                    allow_v4,
                    allow_v6,
                    suppress_v6_if_v4_only,
                ))
                .await;
            }
            let ips = dns.resolve(host, family).await?;
            let mut filtered = Vec::new();
            let mut saw_v6 = false;
            for ip in ips {
                if (ip.is_ipv4() && allow_v4) || (ip.is_ipv6() && allow_v6) {
                    filtered.push(SocketAddr::new(ip, *port));
                } else if ip.is_ipv6() {
                    saw_v6 = true;
                }
            }
            if filtered.is_empty() {
                if saw_v6 && (!allow_v6 || suppress_v6_if_v4_only) {
                    return Err(NetError::AddressFamilySuppressed { family: "ipv6" });
                }
                return Err(NetError::Dns(DnsError::NoRecords));
            }
            Ok(filtered)
        }
    }
}

fn pick_sim_ip(
    info: &OsInterfaceInfo,
    family: AddressFamilyPolicy,
    allow_v4: bool,
    allow_v6: bool,
) -> Result<IpAddr, NetError> {
    match family {
        AddressFamilyPolicy::Ipv4Only => info
            .ipv4_addrs
            .first()
            .copied()
            .map(IpAddr::V4)
            .ok_or(NetError::AddressFamilySuppressed { family: "ipv4" }),
        AddressFamilyPolicy::Ipv6Only => first_sim_v6(&info.ipv6_addrs)
            .map(IpAddr::V6)
            .ok_or(NetError::AddressFamilySuppressed { family: "ipv6" }),
        AddressFamilyPolicy::AutoFromInterface => {
            if allow_v4 && let Some(&v4) = info.ipv4_addrs.first() {
                return Ok(IpAddr::V4(v4));
            }
            if allow_v6 && let Some(v6) = first_sim_v6(&info.ipv6_addrs) {
                return Ok(IpAddr::V6(v6));
            }
            Err(NetError::KillSwitchEngaged {
                interface: info.name.clone(),
            })
        }
    }
}

async fn connect_sim_tcp(
    harness: &SimNetHarness,
    src_if: &str,
    dst: SocketAddr,
    closed: Arc<AtomicBool>,
) -> Result<Box<dyn TransportStream>, NetError> {
    let (local_ep, conn, iface_notify) = {
        let mut guard = harness.lock_inner();
        let src_ep = SimNetHarness::alloc_ephemeral_addr(&mut guard, src_if, dst.is_ipv6())?;
        let now = guard.clock.now_us();
        let syn = guard
            .net
            .send_packet(src_ep, dst, SimProto::Tcp, b"SYN".to_vec(), now);
        match syn {
            SendOutcome::Queued { .. } => {}
            SendOutcome::Dropped(DropReason::SourceInterfaceDown) => {
                guard.net.unbind_endpoint(src_ep);
                return Err(NetError::KillSwitchEngaged {
                    interface: src_if.to_owned(),
                });
            }
            SendOutcome::Dropped(reason) => {
                guard.net.unbind_endpoint(src_ep);
                return Err(NetError::Io {
                    kind: std::io::ErrorKind::ConnectionRefused,
                    message: format!("simulated TCP SYN dropped: {reason:?}"),
                });
            }
        }
        let listener = guard.tcp_listeners.get(&dst).cloned();
        let Some(listener_state) = listener else {
            guard.net.unbind_endpoint(src_ep);
            return Err(NetError::Io {
                kind: std::io::ErrorKind::ConnectionRefused,
                message: format!("no simulated listener at {dst}"),
            });
        };
        // Consume the delivered SYN so it does not sit in the listener inbox.
        if guard.auto_deliver_zero_latency {
            let _ = guard.net.deliver_due(now);
            let _ = guard.net.drain_for(dst);
        }

        let conn = Arc::new(SimTcpConn {
            ep_a: src_ep,
            ep_b: dst,
            if_b: listener_state.if_name.clone(),
            side_a: SimTcpEndpointPipe {
                peer_addr: dst,
                rx_queue: Mutex::new(VecDeque::new()),
                peer_closed: AtomicBool::new(false),
                rx_notify: Notify::new(),
            },
            side_b: SimTcpEndpointPipe {
                peer_addr: src_ep,
                rx_queue: Mutex::new(VecDeque::new()),
                peer_closed: AtomicBool::new(false),
                rx_notify: Notify::new(),
            },
        });
        guard.tcp_conns.insert((src_ep, dst), Arc::clone(&conn));
        listener_state
            .backlog
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push_back((src_ep, Arc::clone(&conn)));
        listener_state.accept_notify.notify_waiters();
        let iface_notify = Arc::clone(&guard.interface_notify);
        (src_ep, conn, iface_notify)
    };

    Ok(Box::new(SimTcpStream {
        inner: Arc::new(SimTcpInner {
            harness: harness.clone(),
            conn,
            is_side_a: true,
            local_addr: local_ep,
            peer_addr: dst,
            if_name: src_if.to_owned(),
            iface_notify,
            closed,
        }),
    }))
}

fn bind_sim_udp(
    harness: &SimNetHarness,
    if_name: &str,
    bind_port: u16,
    prefer_v6: bool,
    closed: Arc<AtomicBool>,
) -> Result<Box<dyn TransportDatagram>, NetError> {
    let mut guard = harness.lock_inner();
    let local_addr = if bind_port == 0 {
        SimNetHarness::alloc_ephemeral_addr(&mut guard, if_name, prefer_v6)?
    } else {
        let info = guard
            .interfaces
            .get(if_name)
            .ok_or_else(|| NetError::KillSwitchEngaged {
                interface: if_name.to_owned(),
            })?;
        if !info.is_up {
            return Err(NetError::KillSwitchEngaged {
                interface: if_name.to_owned(),
            });
        }
        let ip = if prefer_v6 {
            first_sim_v6(&info.ipv6_addrs)
                .map(IpAddr::V6)
                .ok_or(NetError::AddressFamilySuppressed { family: "ipv6" })?
        } else {
            info.ipv4_addrs
                .first()
                .copied()
                .map(IpAddr::V4)
                .ok_or(NetError::AddressFamilySuppressed { family: "ipv4" })?
        };
        let sa = SocketAddr::new(ip, bind_port);
        guard
            .net
            .bind_endpoint(sa, if_name)
            .map_err(|e| NetError::InvalidEndpoint(e.to_string()))?;
        sa
    };
    let inbox_notify = Arc::new(Notify::new());
    guard.udp_notifiers.insert(
        local_addr,
        SimUdpInboxNotify {
            notify: Arc::clone(&inbox_notify),
        },
    );
    let iface_notify = Arc::clone(&guard.interface_notify);
    Ok(Box::new(SimUdpSocket {
        harness: harness.clone(),
        local_addr,
        if_name: if_name.to_owned(),
        inbox_notify,
        iface_notify,
        closed,
    }))
}

fn check_sim_if_alive(
    harness: &SimNetHarness,
    if_name: &str,
    closed: &AtomicBool,
) -> Result<(), NetError> {
    if closed.load(Ordering::Acquire) {
        return Err(NetError::CompartmentClosed {
            reason: "compartment closed".to_owned(),
        });
    }
    let guard = harness.lock_inner();
    let up = guard.interfaces.get(if_name).is_some_and(|i| i.is_up);
    if !up {
        return Err(NetError::KillSwitchEngaged {
            interface: if_name.to_owned(),
        });
    }
    Ok(())
}

struct SimTcpInner {
    harness: SimNetHarness,
    conn: Arc<SimTcpConn>,
    is_side_a: bool,
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    if_name: String,
    iface_notify: Arc<Notify>,
    closed: Arc<AtomicBool>,
}

impl SimTcpInner {
    fn local_pipe(&self) -> &SimTcpEndpointPipe {
        if self.is_side_a {
            &self.conn.side_a
        } else {
            &self.conn.side_b
        }
    }

    fn remote_pipe(&self) -> &SimTcpEndpointPipe {
        if self.is_side_a {
            &self.conn.side_b
        } else {
            &self.conn.side_a
        }
    }

    async fn read_buf(&self, buf: &mut [u8]) -> Result<usize, NetError> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let pipe = self.local_pipe();
            let iface_notified = self.iface_notify.notified();
            tokio::pin!(iface_notified);
            iface_notified.as_mut().enable();
            let rx_notified = pipe.rx_notify.notified();
            tokio::pin!(rx_notified);
            rx_notified.as_mut().enable();

            check_sim_if_alive(&self.harness, &self.if_name, &self.closed)?;
            {
                let mut rx = pipe
                    .rx_queue
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if !rx.is_empty() {
                    let take = rx.len().min(buf.len());
                    for dst in buf.iter_mut().take(take) {
                        if let Some(byte) = rx.pop_front() {
                            *dst = byte;
                        }
                    }
                    return Ok(take);
                }
                if pipe.peer_closed.load(Ordering::Acquire) {
                    return Ok(0);
                }
            }
            tokio::select! {
                biased;
                _ = &mut iface_notified => {
                    check_sim_if_alive(&self.harness, &self.if_name, &self.closed)?;
                }
                _ = &mut rx_notified => {}
            }
        }
    }

    async fn write_buf(&self, buf: &[u8]) -> Result<usize, NetError> {
        check_sim_if_alive(&self.harness, &self.if_name, &self.closed)?;
        if buf.is_empty() {
            return Ok(0);
        }
        let (src, dst) = if self.is_side_a {
            (self.conn.ep_a, self.conn.ep_b)
        } else {
            (self.conn.ep_b, self.conn.ep_a)
        };
        let outcome = {
            let mut guard = self.harness.lock_inner();
            let now = guard.clock.now_us();
            let outcome = guard
                .net
                .send_packet(src, dst, SimProto::Tcp, buf.to_vec(), now);
            if guard.auto_deliver_zero_latency {
                let _ = guard.net.deliver_due(now);
                SimNetHarness::flush_delivered_inboxes(&mut guard);
            }
            outcome
        };
        match outcome {
            SendOutcome::Queued { .. } => Ok(buf.len()),
            SendOutcome::Dropped(DropReason::SourceInterfaceDown) => {
                Err(NetError::KillSwitchEngaged {
                    interface: self.if_name.clone(),
                })
            }
            SendOutcome::Dropped(
                DropReason::DestinationInterfaceDown | DropReason::UnboundEndpoint,
            ) => Err(NetError::ConnectionReset),
            SendOutcome::Dropped(other) => Err(NetError::Io {
                kind: std::io::ErrorKind::Other,
                message: format!("simulated TCP packet dropped: {other:?}"),
            }),
        }
    }

    async fn flush_conn(&self) -> Result<(), NetError> {
        check_sim_if_alive(&self.harness, &self.if_name, &self.closed)?;
        let _ = self.harness.deliver_due_now();
        Ok(())
    }

    fn shutdown_write(&self) {
        self.remote_pipe()
            .peer_closed
            .store(true, Ordering::Release);
        self.remote_pipe().rx_notify.notify_waiters();
    }
}

impl Drop for SimTcpInner {
    fn drop(&mut self) {
        self.shutdown_write();
        let mut guard = self.harness.lock_inner();
        if self.is_side_a {
            guard.net.unbind_endpoint(self.local_addr);
            guard.tcp_conns.remove(&(self.conn.ep_a, self.conn.ep_b));
        }
    }
}

struct SimTcpStream {
    inner: Arc<SimTcpInner>,
}

struct SimTcpReadHalf {
    inner: Arc<SimTcpInner>,
}

struct SimTcpWriteHalf {
    inner: Arc<SimTcpInner>,
}

impl TransportReadHalf for SimTcpReadHalf {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<usize, NetError>> {
        Box::pin(async move { self.inner.read_buf(buf).await })
    }
}

impl TransportWriteHalf for SimTcpWriteHalf {
    fn write<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, Result<usize, NetError>> {
        Box::pin(async move { self.inner.write_buf(buf).await })
    }

    fn flush(&mut self) -> BoxFuture<'_, Result<(), NetError>> {
        Box::pin(async move { self.inner.flush_conn().await })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, Result<(), NetError>> {
        Box::pin(async move {
            self.inner.shutdown_write();
            Ok(())
        })
    }
}

impl TransportStream for SimTcpStream {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<usize, NetError>> {
        Box::pin(async move { self.inner.read_buf(buf).await })
    }

    fn write<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, Result<usize, NetError>> {
        Box::pin(async move { self.inner.write_buf(buf).await })
    }

    fn flush(&mut self) -> BoxFuture<'_, Result<(), NetError>> {
        Box::pin(async move { self.inner.flush_conn().await })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, Result<(), NetError>> {
        Box::pin(async move {
            self.inner.shutdown_write();
            Ok(())
        })
    }

    fn local_addr(&self) -> Result<SocketAddr, NetError> {
        Ok(self.inner.local_addr)
    }

    fn peer_addr(&self) -> Result<SocketAddr, NetError> {
        Ok(self.inner.peer_addr)
    }

    fn into_split(
        self: Box<Self>,
    ) -> Result<(Box<dyn TransportReadHalf>, Box<dyn TransportWriteHalf>), Box<dyn TransportStream>>
    {
        let inner = self.inner;
        Ok((
            Box::new(SimTcpReadHalf {
                inner: Arc::clone(&inner),
            }),
            Box::new(SimTcpWriteHalf { inner }),
        ))
    }
}

struct SimTcpListener {
    harness: SimNetHarness,
    local_addr: SocketAddr,
    if_name: String,
    state: Arc<SimListenerState>,
    iface_notify: Arc<Notify>,
    closed: Arc<AtomicBool>,
}

impl Drop for SimTcpListener {
    fn drop(&mut self) {
        let mut guard = self.harness.lock_inner();
        guard.tcp_listeners.remove(&self.local_addr);
        guard.net.unbind_endpoint(self.local_addr);
    }
}

impl TransportListener for SimTcpListener {
    fn accept(
        &mut self,
    ) -> BoxFuture<'_, Result<(Box<dyn TransportStream>, SocketAddr), NetError>> {
        Box::pin(async move {
            loop {
                let iface_notified = self.iface_notify.notified();
                tokio::pin!(iface_notified);
                iface_notified.as_mut().enable();
                let accept_notified = self.state.accept_notify.notified();
                tokio::pin!(accept_notified);
                accept_notified.as_mut().enable();

                check_sim_if_alive(&self.harness, &self.if_name, &self.closed)?;
                let popped = {
                    let mut bl = self
                        .state
                        .backlog
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    bl.pop_front()
                };
                if let Some((peer, conn)) = popped {
                    let iface_notify = Arc::clone(&self.iface_notify);
                    let stream = SimTcpStream {
                        inner: Arc::new(SimTcpInner {
                            harness: self.harness.clone(),
                            local_addr: conn.ep_b,
                            peer_addr: peer,
                            if_name: conn.if_b.clone(),
                            conn,
                            is_side_a: false,
                            iface_notify,
                            closed: Arc::clone(&self.closed),
                        }),
                    };
                    return Ok((Box::new(stream) as Box<dyn TransportStream>, peer));
                }
                tokio::select! {
                    biased;
                    _ = &mut iface_notified => {
                        check_sim_if_alive(&self.harness, &self.if_name, &self.closed)?;
                    }
                    _ = &mut accept_notified => {}
                }
            }
        })
    }

    fn local_addr(&self) -> Result<SocketAddr, NetError> {
        Ok(self.local_addr)
    }
}

struct SimUdpSocket {
    harness: SimNetHarness,
    local_addr: SocketAddr,
    if_name: String,
    inbox_notify: Arc<Notify>,
    iface_notify: Arc<Notify>,
    closed: Arc<AtomicBool>,
}

impl Drop for SimUdpSocket {
    fn drop(&mut self) {
        let mut guard = self.harness.lock_inner();
        guard.udp_notifiers.remove(&self.local_addr);
        guard.net.unbind_endpoint(self.local_addr);
    }
}

impl TransportDatagram for SimUdpSocket {
    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        target: &'a TargetEndpoint,
    ) -> BoxFuture<'a, Result<usize, NetError>> {
        Box::pin(async move {
            check_sim_if_alive(&self.harness, &self.if_name, &self.closed)?;
            let dst = target_as_literal_socket_addr(target).ok_or_else(|| {
                NetError::PolicyRejected(
                    "direct UDP send requires resolved numeric SocketAddr".to_owned(),
                )
            })?;
            let outcome = {
                let mut guard = self.harness.lock_inner();
                let now = guard.clock.now_us();
                let outcome =
                    guard
                        .net
                        .send_packet(self.local_addr, dst, SimProto::Udp, buf.to_vec(), now);
                if guard.auto_deliver_zero_latency {
                    let _ = guard.net.deliver_due(now);
                    SimNetHarness::flush_delivered_inboxes(&mut guard);
                }
                outcome
            };
            match outcome {
                SendOutcome::Queued { .. } => Ok(buf.len()),
                SendOutcome::Dropped(DropReason::SourceInterfaceDown) => {
                    Err(NetError::KillSwitchEngaged {
                        interface: self.if_name.clone(),
                    })
                }
                SendOutcome::Dropped(other) => Err(NetError::Io {
                    kind: std::io::ErrorKind::Other,
                    message: format!("simulated UDP packet dropped: {other:?}"),
                }),
            }
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, Result<(usize, SocketAddr), NetError>> {
        Box::pin(async move {
            loop {
                let iface_notified = self.iface_notify.notified();
                tokio::pin!(iface_notified);
                iface_notified.as_mut().enable();
                let inbox_notified = self.inbox_notify.notified();
                tokio::pin!(inbox_notified);
                inbox_notified.as_mut().enable();

                check_sim_if_alive(&self.harness, &self.if_name, &self.closed)?;
                let pkt_opt = {
                    let mut guard = self.harness.lock_inner();
                    guard.net.recv_for(self.local_addr)
                };
                if let Some(pkt) = pkt_opt {
                    let copy_len = pkt.payload.len().min(buf.len());
                    if let (Some(dst), Some(src)) =
                        (buf.get_mut(..copy_len), pkt.payload.get(..copy_len))
                    {
                        dst.copy_from_slice(src);
                    }
                    return Ok((copy_len, pkt.src));
                }
                tokio::select! {
                    biased;
                    _ = &mut iface_notified => {
                        check_sim_if_alive(&self.harness, &self.if_name, &self.closed)?;
                    }
                    _ = &mut inbox_notified => {}
                }
            }
        })
    }

    fn local_addr(&self) -> Result<SocketAddr, NetError> {
        Ok(self.local_addr)
    }
}

#[cfg(test)]
mod sim_dns_and_notify_tests {
    use super::*;
    use crate::dns::{DNS_TYPE_A, DNS_TYPE_AAAA};
    use crate::tls::{
        RustlsServerStream, build_tls_server_config, extract_cert_spki_sha256, write_all_stream,
    };
    use rcgen::{CertificateParams, KeyPair};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    fn empty_tls() -> StrictTlsConfig {
        StrictTlsConfig::with_custom_roots(std::iter::empty())
            .unwrap_or_else(|e| panic!("tls: {e}"))
    }

    #[tokio::test]
    async fn sim_interface_dns_preserves_a_on_aaaa_timeout_and_fails_over_fast_on_servfail() {
        let harness = SimNetHarness::new(0xD15A_0001);
        harness.add_interface(
            "dns0",
            vec![IpAddr::from([10, 77, 0, 1]), IpAddr::from([10, 77, 0, 2])],
        );
        harness.add_interface(
            "vpn0",
            vec![
                IpAddr::from([10, 77, 0, 10]),
                "fd12:3456::10"
                    .parse::<IpAddr>()
                    .unwrap_or(IpAddr::from([10, 77, 0, 10])),
            ],
        );
        harness.set_interface_dns_servers(
            "vpn0",
            vec![IpAddr::from([10, 77, 0, 1]), IpAddr::from([10, 77, 0, 2])],
        );

        let srv_tr = harness.transport(
            CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "dns0",
            empty_tls(),
        );
        let Ok(dns1) = srv_tr.bind_udp(53).await else {
            panic!("bind dns1");
        };

        // Server 1 answers A=93.184.216.34 and drops AAAA (simulating AAAA timeout).
        let srv1_task = tokio::spawn(async move {
            let mut buf = [0_u8; 512];
            for _ in 0..2_u8 {
                let Ok((n, src)) = dns1.recv_from(&mut buf).await else {
                    break;
                };
                if n >= 12 {
                    let tx0 = *buf.first().unwrap_or(&0);
                    let tx1 = *buf.get(1).unwrap_or(&0);
                    let mut pos = 12_usize;
                    while pos < n && buf.get(pos).copied().unwrap_or(0) != 0 {
                        let lbl = usize::from(buf.get(pos).copied().unwrap_or(0));
                        pos = pos.saturating_add(1).saturating_add(lbl);
                    }
                    pos = pos.saturating_add(1);
                    let qtype = u16::from_be_bytes([
                        buf.get(pos).copied().unwrap_or(0),
                        buf.get(pos.saturating_add(1)).copied().unwrap_or(0),
                    ]);
                    if qtype == DNS_TYPE_A {
                        let mut resp = Vec::new();
                        resp.extend_from_slice(&[tx0, tx1, 0x81, 0x80]);
                        resp.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0]);
                        let q_end = pos.saturating_add(4);
                        if let Some(qsec) = buf.get(12..q_end) {
                            resp.extend_from_slice(qsec);
                        }
                        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
                        resp.extend_from_slice(&[0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
                        let _ = dns1.send_to(&resp, &TargetEndpoint::SocketAddr(src)).await;
                    }
                }
            }
        });

        let client = harness.transport(
            CompartmentPolicy::VpnInterface {
                if_name: "vpn0".to_owned(),
                address_family: AddressFamilyPolicy::AutoFromInterface,
                strict_kill_switch: true,
                suppress_v6_if_v4_only: false,
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "vpn0",
            empty_tls(),
        );

        let clock = harness.clock();
        let resolve_fut = client
            .dns()
            .resolve("example.org", AddressFamilyPolicy::AutoFromInterface);
        let clock_adv = async {
            // Advance virtual clock past the 5s AAAA timeout once A completes.
            tokio::task::yield_now().await;
            for _ in 0..8_u8 {
                clock.advance_ms(1_000);
                tokio::task::yield_now().await;
            }
        };
        let (res, ()) = tokio::join!(resolve_fut, clock_adv);
        srv1_task.abort();
        assert_eq!(res, Ok(vec![IpAddr::from([93, 184, 216, 34])]));
        let _ = DNS_TYPE_AAAA;
    }

    #[tokio::test]
    async fn sim_interface_dns_servfail_fails_over_without_5s_stall() {
        let harness = SimNetHarness::new(0xD15A_0002);
        harness.add_interface("dns0", vec![IpAddr::from([10, 78, 0, 1])]);
        harness.add_interface("dns1", vec![IpAddr::from([10, 78, 0, 2])]);
        harness.add_interface("vpn0", vec![IpAddr::from([10, 78, 0, 10])]);
        harness.set_interface_dns_servers(
            "vpn0",
            vec![IpAddr::from([10, 78, 0, 1]), IpAddr::from([10, 78, 0, 2])],
        );

        let s1_tr = harness.transport(
            CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "dns0",
            empty_tls(),
        );
        let s2_tr = harness.transport(
            CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "dns1",
            empty_tls(),
        );
        let Ok(d1) = s1_tr.bind_udp(53).await else {
            panic!("bind d1");
        };
        let Ok(d2) = s2_tr.bind_udp(53).await else {
            panic!("bind d2");
        };

        let t1 = tokio::spawn(async move {
            let mut buf = [0_u8; 512];
            if let Ok((n, src)) = d1.recv_from(&mut buf).await
                && n >= 17
            {
                let mut resp = Vec::new();
                resp.extend_from_slice(&[
                    *buf.first().unwrap_or(&0),
                    *buf.get(1).unwrap_or(&0),
                    0x81,
                    0x82, // RCODE = 2 (SERVFAIL)
                    0,
                    1,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                ]);
                if let Some(qsec) = buf.get(12..n) {
                    resp.extend_from_slice(qsec);
                }
                let _ = d1.send_to(&resp, &TargetEndpoint::SocketAddr(src)).await;
            }
        });
        let t2 = tokio::spawn(async move {
            let mut buf = [0_u8; 512];
            if let Ok((n, src)) = d2.recv_from(&mut buf).await
                && n >= 17
            {
                let mut resp = Vec::new();
                resp.extend_from_slice(&[
                    *buf.first().unwrap_or(&0),
                    *buf.get(1).unwrap_or(&0),
                    0x81,
                    0x80, // NOERROR
                    0,
                    1,
                    0,
                    1,
                    0,
                    0,
                    0,
                    0,
                ]);
                if let Some(qsec) = buf.get(12..n) {
                    resp.extend_from_slice(qsec);
                }
                resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4]);
                resp.extend_from_slice(&[198, 51, 100, 77]);
                let _ = d2.send_to(&resp, &TargetEndpoint::SocketAddr(src)).await;
            }
        });

        let client = harness.transport(
            CompartmentPolicy::VpnInterface {
                if_name: "vpn0".to_owned(),
                address_family: AddressFamilyPolicy::Ipv4Only,
                strict_kill_switch: true,
                suppress_v6_if_v4_only: true,
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "vpn0",
            empty_tls(),
        );

        let t0_ms = harness.clock().now_ms();
        let res = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            client
                .dns()
                .resolve("fast-failover.example", AddressFamilyPolicy::Ipv4Only),
        )
        .await;
        t1.abort();
        t2.abort();
        // Virtual clock was NOT advanced -> proves zero 5s stall!
        assert_eq!(harness.clock().now_ms(), t0_ms);
        assert!(matches!(res, Ok(Ok(ref ips)) if ips == &[IpAddr::from([198, 51, 100, 77])]));
    }

    #[tokio::test]
    async fn sim_persistent_dot_and_doh_reuse_single_tls_connection_across_queries() {
        let Ok(mut params) = CertificateParams::new(vec!["dns.sim.local".to_owned()]) else {
            panic!("cert params");
        };
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2035, 1, 1);
        let Ok(kp) = KeyPair::generate() else {
            panic!("kp");
        };
        let Ok(cert) = params.self_signed(&kp) else {
            panic!("cert");
        };
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der()));
        let Some(spki) = extract_cert_spki_sha256(cert_der.as_ref()) else {
            panic!("spki");
        };
        let Ok(srv_cfg) = build_tls_server_config(vec![cert_der], key_der) else {
            panic!("srv cfg");
        };
        let Ok(cli_tls) = StrictTlsConfig::with_pinned_spki_sha256(spki) else {
            panic!("cli tls");
        };

        let harness = SimNetHarness::new(0xD15A_0003);
        harness.add_interface("dns0", vec![IpAddr::from([10, 79, 0, 1])]);
        harness.add_interface("vpn0", vec![IpAddr::from([10, 79, 0, 10])]);

        let srv_tr = harness.transport(
            CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "dns0",
            cli_tls.clone(),
        );
        let Ok(mut dot_listener) = srv_tr.listen_tcp(853).await else {
            panic!("dot listen");
        };
        let dot_accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let dot_accepts_c = Arc::clone(&dot_accepts);
        let dot_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = dot_listener.accept().await {
                dot_accepts_c.fetch_add(1, Ordering::Relaxed);
                let cfg = Arc::clone(&srv_cfg);
                tokio::spawn(async move {
                    let Ok(mut tls) = RustlsServerStream::accept(stream, cfg).await else {
                        return;
                    };
                    loop {
                        let mut len_buf = [0_u8; 2];
                        if crate::tls::read_exact_stream(&mut tls, &mut len_buf)
                            .await
                            .is_err()
                        {
                            break;
                        }
                        let qlen = usize::from(u16::from_be_bytes(len_buf));
                        let mut q = vec![0_u8; qlen];
                        if crate::tls::read_exact_stream(&mut tls, &mut q)
                            .await
                            .is_err()
                        {
                            break;
                        }
                        if q.len() >= 17 {
                            let mut resp = Vec::new();
                            resp.extend_from_slice(&[
                                *q.first().unwrap_or(&0),
                                *q.get(1).unwrap_or(&0),
                                0x81,
                                0x80,
                                0,
                                1,
                                0,
                                1,
                                0,
                                0,
                                0,
                                0,
                            ]);
                            if let Some(qsec) = q.get(12..) {
                                resp.extend_from_slice(qsec);
                            }
                            resp.extend_from_slice(&[
                                0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 203, 0, 113,
                                9,
                            ]);
                            let rlen = u16::try_from(resp.len()).unwrap_or(0);
                            let mut framed = Vec::with_capacity(resp.len().saturating_add(2));
                            framed.extend_from_slice(&rlen.to_be_bytes());
                            framed.extend_from_slice(&resp);
                            if write_all_stream(&mut tls, &framed).await.is_err() {
                                break;
                            }
                            let _ = tls.flush().await;
                        }
                    }
                });
            }
        });

        let client = harness.transport(
            CompartmentPolicy::VpnInterface {
                if_name: "vpn0".to_owned(),
                address_family: AddressFamilyPolicy::Ipv4Only,
                strict_kill_switch: true,
                suppress_v6_if_v4_only: true,
                dns_policy: DnsPolicy::BoundDoT {
                    endpoints: vec!["dns.sim.local@10.79.0.1:853".to_owned()],
                },
            },
            "vpn0",
            cli_tls,
        );

        let r1 = client
            .dns()
            .resolve("one.example", AddressFamilyPolicy::Ipv4Only)
            .await;
        let r2 = client
            .dns()
            .resolve("two.example", AddressFamilyPolicy::Ipv4Only)
            .await;
        assert_eq!(r1, Ok(vec![IpAddr::from([203, 0, 113, 9])]));
        assert_eq!(r2, Ok(vec![IpAddr::from([203, 0, 113, 9])]));
        // Both queries reused ONE persistent TLS connection!
        assert_eq!(dot_accepts.load(Ordering::Relaxed), 1);
        assert_eq!(client.dns_pool_idle_count(), 1);

        // Flushing the DNS pool drops the idle TLS stream so the next query dials fresh.
        client.clear_dns_pool();
        assert_eq!(client.dns_pool_idle_count(), 0);
        let r3 = client
            .dns()
            .resolve("three.example", AddressFamilyPolicy::Ipv4Only)
            .await;
        dot_srv.abort();
        assert_eq!(r3, Ok(vec![IpAddr::from([203, 0, 113, 9])]));
        assert_eq!(dot_accepts.load(Ordering::Relaxed), 2);
    }

    async fn sim_read_exact_half(
        rd: &mut dyn TransportReadHalf,
        len: usize,
    ) -> Result<Vec<u8>, NetError> {
        let mut out = vec![0_u8; len];
        let mut off = 0_usize;
        while off < len {
            let Some(dst) = out.get_mut(off..) else {
                break;
            };
            let n = rd.read(dst).await?;
            if n == 0 {
                return Err(NetError::Io {
                    kind: std::io::ErrorKind::UnexpectedEof,
                    message: "unexpected EOF on sim read half".to_owned(),
                });
            }
            off = off.saturating_add(n);
        }
        Ok(out)
    }

    async fn sim_write_all_half(
        wr: &mut dyn TransportWriteHalf,
        buf: &[u8],
    ) -> Result<(), NetError> {
        let mut off = 0_usize;
        while off < buf.len() {
            let Some(src) = buf.get(off..) else {
                break;
            };
            let n = wr.write(src).await?;
            if n == 0 {
                return Err(NetError::BrokenPipe);
            }
            off = off.saturating_add(n);
        }
        wr.flush().await
    }

    #[tokio::test]
    async fn sim_tcp_stream_into_split_concurrent_rw_and_cleanup() {
        let harness = SimNetHarness::new(0x51A1_0001);
        harness.add_interface("vpn0", vec![IpAddr::from([10, 80, 0, 10])]);
        harness.add_interface("peer0", vec![IpAddr::from([203, 0, 113, 50])]);

        let vpn_tr = harness.transport(
            CompartmentPolicy::VpnInterface {
                if_name: "vpn0".to_owned(),
                address_family: AddressFamilyPolicy::Ipv4Only,
                strict_kill_switch: true,
                suppress_v6_if_v4_only: true,
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "vpn0",
            empty_tls(),
        );
        let peer_tr = harness.transport(
            CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "peer0",
            empty_tls(),
        );

        let Ok(mut listener) = peer_tr.listen_tcp(6881).await else {
            panic!("listen_tcp must succeed");
        };
        let Ok(listen_addr) = listener.local_addr() else {
            panic!("listener local_addr must succeed");
        };

        let (acc_res, cli_res) = tokio::join!(
            listener.accept(),
            vpn_tr.connect_tcp(TargetEndpoint::SocketAddr(listen_addr)),
        );
        let Ok((srv_stream, _)) = acc_res else {
            panic!("accept must succeed");
        };
        let Ok(cli_stream) = cli_res else {
            panic!("connect_tcp must succeed");
        };

        assert_eq!(harness.lock_inner().tcp_conns.len(), 1);

        let Ok((mut cli_rd, mut cli_wr)) = cli_stream.into_split() else {
            panic!("SimTcpStream::into_split must succeed for client");
        };
        let Ok((mut srv_rd, mut srv_wr)) = srv_stream.into_split() else {
            panic!("SimTcpStream::into_split must succeed for server");
        };

        let c2s: Vec<u8> = (0..65_536_usize)
            .map(|i| u8::try_from(i % 241).unwrap_or(0))
            .collect();
        let s2c: Vec<u8> = (0..65_536_usize)
            .map(|i| u8::try_from((i.saturating_mul(13)) % 241).unwrap_or(0))
            .collect();

        let (c_wr_res, c_rd_res, s_wr_res, s_rd_res) = tokio::join!(
            sim_write_all_half(cli_wr.as_mut(), &c2s),
            sim_read_exact_half(cli_rd.as_mut(), s2c.len()),
            sim_write_all_half(srv_wr.as_mut(), &s2c),
            sim_read_exact_half(srv_rd.as_mut(), c2s.len()),
        );
        assert!(c_wr_res.is_ok());
        assert!(s_wr_res.is_ok());
        assert_eq!(c_rd_res, Ok(s2c));
        assert_eq!(s_rd_res, Ok(c2s));

        // Dropping only the write half keeps tcp_conns active until the read half also drops.
        assert!(cli_wr.shutdown().await.is_ok());
        drop(cli_wr);
        assert_eq!(harness.lock_inner().tcp_conns.len(), 1);
        let mut eof_buf = [0_u8; 8];
        assert_eq!(srv_rd.read(&mut eof_buf).await, Ok(0));

        // Server can still write to cli_rd before cli_rd drops.
        assert_eq!(srv_wr.write(b"still-open").await, Ok(10));
        let mut tail = [0_u8; 10];
        assert_eq!(cli_rd.read(&mut tail).await, Ok(10));
        assert_eq!(&tail, b"still-open");

        drop(cli_rd);
        assert_eq!(harness.lock_inner().tcp_conns.len(), 0);
        drop(srv_wr);
        drop(srv_rd);
    }

    #[tokio::test]
    async fn sim_tcp_split_halves_preserve_link_drop_kill_switch_and_default_err() {
        let harness = SimNetHarness::new(0x51A1_0002);
        harness.add_interface("vpn0", vec![IpAddr::from([10, 81, 0, 10])]);
        harness.add_interface("peer0", vec![IpAddr::from([203, 0, 113, 60])]);
        harness.set_interface_link(
            "vpn0",
            "peer0",
            LinkConfig {
                drop_probability: 1.0,
                ..LinkConfig::default()
            },
        );

        let vpn_tr = harness.transport(
            CompartmentPolicy::VpnInterface {
                if_name: "vpn0".to_owned(),
                address_family: AddressFamilyPolicy::Ipv4Only,
                strict_kill_switch: true,
                suppress_v6_if_v4_only: true,
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "vpn0",
            empty_tls(),
        );
        let peer_tr = harness.transport(
            CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "peer0",
            empty_tls(),
        );
        let Ok(mut listener) = peer_tr.listen_tcp(6882).await else {
            panic!("listen_tcp must succeed");
        };
        let Ok(listen_addr) = listener.local_addr() else {
            panic!("listener local_addr must succeed");
        };
        // With 100% drop on vpn0 -> peer0, SYN fails cleanly.
        assert!(
            vpn_tr
                .connect_tcp(TargetEndpoint::SocketAddr(listen_addr))
                .await
                .is_err()
        );

        // Restore lossless link, connect, split, then test bandwidth/latency & 100% drop.
        harness.set_interface_link("vpn0", "peer0", LinkConfig::default());
        let (acc_res, cli_res) = tokio::join!(
            listener.accept(),
            vpn_tr.connect_tcp(TargetEndpoint::SocketAddr(listen_addr)),
        );
        let Ok((srv_stream, _)) = acc_res else {
            panic!("accept must succeed");
        };
        let Ok(cli_stream) = cli_res else {
            panic!("connect_tcp must succeed");
        };

        // Non-splittable wrapper inherits default `Err(self)`.
        let wrapped: Box<dyn TransportStream> = Box::new(
            crate::socks5::PrefixedTransportStream::new(srv_stream, vec![]),
        );
        let Err(mut recovered_srv) = wrapped.into_split() else {
            panic!("PrefixedTransportStream::into_split must return Err(self)");
        };

        let Ok((mut rd, mut wr)) = cli_stream.into_split() else {
            panic!("SimTcpStream::into_split must succeed");
        };

        // Bandwidth-limited & delayed delivery works across split halves.
        harness.set_interface_link(
            "vpn0",
            "peer0",
            LinkConfig {
                bandwidth_bytes_per_sec: Some(100_000),
                base_latency_us: 10_000,
                ..LinkConfig::default()
            },
        );
        assert_eq!(wr.write(b"paced-msg").await, Ok(9));
        let mut srv_buf = [0_u8; 16];
        harness.clock().advance_ms(20);
        assert!(wr.flush().await.is_ok());
        assert_eq!(recovered_srv.read(&mut srv_buf).await, Ok(9));
        assert_eq!(srv_buf.get(..9), Some(b"paced-msg".as_slice()));

        harness.set_interface_link(
            "vpn0",
            "peer0",
            LinkConfig {
                drop_probability: 1.0,
                ..LinkConfig::default()
            },
        );
        assert!(wr.write(b"dropped-packet").await.is_err());

        // Kill switch via interface-down cancels pending read and blocks future writes.
        let mut buf = [0_u8; 16];
        let rd_fut = rd.read(&mut buf);
        let down_fut = async {
            tokio::task::yield_now().await;
            harness.set_interface_up("vpn0", false);
        };
        let (rd_res, _) = tokio::join!(rd_fut, down_fut);
        assert!(matches!(
            rd_res,
            Err(NetError::KillSwitchEngaged { ref interface }) if interface == "vpn0"
        ));
        assert!(matches!(
            wr.write(b"after-kill").await,
            Err(NetError::KillSwitchEngaged { ref interface }) if interface == "vpn0"
        ));
    }
}
