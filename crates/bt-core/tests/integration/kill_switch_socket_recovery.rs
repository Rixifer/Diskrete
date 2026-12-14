//! Session behaviour around a VPN kill-switch teardown (`bt-core`):
//! - once the kill switch trips, the TCP accept loop and the DHT loop stop calling into their dead
//!   sockets instead of spinning on the immediate `KillSwitchEngaged` error
//! - nothing is bound while the interface is down
//! - once the compartment is usable again the TCP listener, the uTP socket and the DHT socket are
//!   re-opened and serve traffic, while the sockets from before the teardown stay dead
//! - status never reports the compartment ready while a session socket is still dead
//!
//! Runs against a real `NetworkCompartment` bound to the OS loopback interface, with a
//! `MockInterfaceProvider` standing in for link and route events. The session's transport is
//! wrapped only to count calls; every bind still goes through the real kill switch.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bt_core::{
    BoxFuture, Clock, SessionConfig, SessionHandle, SessionOptions, SessionSocketState,
    SessionSocketStatus, SessionSupervisor,
};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend, StorageBackend};
use bt_net::{
    AcceptedStream, AddressFamilyPolicy, CompartmentPolicy, DnsPolicy, DnsResolver,
    InterfaceProvider, MockInterfaceProvider, NetError, NetTransport, NetworkCompartment,
    NetworkCompartmentConfig, StrictTlsConfig, TargetEndpoint, TransportDatagram,
    TransportListener, TransportStream,
};
use bt_sim::{SimDisk, SimDiskConfig, SystemClock, VirtualStorage};
use bt_state::EphemeralStateStore;
use bt_utp::{UtpConfig, UtpSocketActor};
use bt_wire::MsePolicy;
use parking_lot::Mutex;

/// A dead socket answers immediately, so a loop that keeps calling it makes hundreds of thousands
/// of calls in the sampling window; a loop that noticed makes none.
const MAX_CALLS_ON_DEAD_SOCKET: u64 = 20;
const SPIN_SAMPLE: Duration = Duration::from_millis(300);
/// Long enough to cover several of the session's rebind polls.
const LINK_DOWN_HOLD: Duration = Duration::from_millis(1_200);
const RECOVERY_DEADLINE: Duration = Duration::from_secs(5);
const SERVICE_DEADLINE: Duration = Duration::from_secs(3);

const ALL_BOUND: SessionSocketStatus = SessionSocketStatus {
    tcp_listener: SessionSocketState::Bound,
    utp: SessionSocketState::Bound,
    dht: SessionSocketState::Bound,
};
const ALL_DOWN: SessionSocketStatus = SessionSocketStatus {
    tcp_listener: SessionSocketState::Down,
    utp: SessionSocketState::Down,
    dht: SessionSocketState::Down,
};

/// Call counters for one socket the session obtained from its transport.
struct SocketProbe {
    local: SocketAddr,
    calls: AtomicU64,
    ok: AtomicU64,
    err: AtomicU64,
}

impl SocketProbe {
    fn new(local: SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            local,
            calls: AtomicU64::new(0),
            ok: AtomicU64::new(0),
            err: AtomicU64::new(0),
        })
    }

    fn calls(&self) -> u64 {
        self.calls.load(Ordering::Acquire)
    }

    fn ok(&self) -> u64 {
        self.ok.load(Ordering::Acquire)
    }

    fn err(&self) -> u64 {
        self.err.load(Ordering::Acquire)
    }

    fn record<T>(&self, res: &Result<T, NetError>) {
        let counter = if res.is_ok() { &self.ok } else { &self.err };
        counter.fetch_add(1, Ordering::AcqRel);
    }
}

/// Everything the session asked its transport for, in bind order.
#[derive(Default)]
struct Probes {
    listen_attempts: AtomicU64,
    bind_attempts: AtomicU64,
    dns_resolves: AtomicU64,
    listeners: Mutex<Vec<Arc<SocketProbe>>>,
    udp: Mutex<Vec<Arc<SocketProbe>>>,
}

impl Probes {
    fn listeners(&self) -> Vec<Arc<SocketProbe>> {
        self.listeners.lock().clone()
    }

    fn udp(&self) -> Vec<Arc<SocketProbe>> {
        self.udp.lock().clone()
    }

    fn accept_calls(&self) -> u64 {
        self.listeners().iter().map(|p| p.calls()).sum()
    }

    fn accepted(&self) -> u64 {
        self.listeners().iter().map(|p| p.ok()).sum()
    }

    fn recv_calls(&self) -> u64 {
        self.udp().iter().map(|p| p.calls()).sum()
    }

    fn attempts(&self) -> (u64, u64) {
        (
            self.listen_attempts.load(Ordering::Acquire),
            self.bind_attempts.load(Ordering::Acquire),
        )
    }
}

/// `NetTransport` that forwards to the real compartment and counts what the session does with it.
struct CountingTransport {
    inner: Arc<NetworkCompartment>,
    probes: Arc<Probes>,
    counting_dns: CountingDns,
}

struct CountingDns {
    inner: Arc<NetworkCompartment>,
    probes: Arc<Probes>,
}

impl DnsResolver for CountingDns {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        family: AddressFamilyPolicy,
    ) -> BoxFuture<'a, Result<Vec<std::net::IpAddr>, bt_net::DnsError>> {
        self.probes.dns_resolves.fetch_add(1, Ordering::AcqRel);
        self.inner.dns().resolve(host, family)
    }
}

impl NetTransport for CountingTransport {
    fn policy(&self) -> &CompartmentPolicy {
        self.inner.policy()
    }

    fn is_compartment_ready(&self) -> bool {
        self.inner.is_compartment_ready()
    }

    fn connect_tcp(
        &self,
        target: TargetEndpoint,
    ) -> BoxFuture<'_, Result<Box<dyn TransportStream>, NetError>> {
        self.inner.connect_tcp(target)
    }

    fn listen_tcp(
        &self,
        bind_port: u16,
    ) -> BoxFuture<'_, Result<Box<dyn TransportListener>, NetError>> {
        Box::pin(async move {
            self.probes.listen_attempts.fetch_add(1, Ordering::AcqRel);
            let inner = self.inner.listen_tcp(bind_port).await?;
            let probe = SocketProbe::new(inner.local_addr()?);
            self.probes.listeners.lock().push(Arc::clone(&probe));
            Ok(Box::new(CountingListener { inner, probe }) as Box<dyn TransportListener>)
        })
    }

    fn bind_udp(
        &self,
        bind_port: u16,
    ) -> BoxFuture<'_, Result<Box<dyn TransportDatagram>, NetError>> {
        Box::pin(async move {
            self.probes.bind_attempts.fetch_add(1, Ordering::AcqRel);
            let inner = self.inner.bind_udp(bind_port).await?;
            let probe = SocketProbe::new(inner.local_addr()?);
            self.probes.udp.lock().push(Arc::clone(&probe));
            Ok(Box::new(CountingDatagram { inner, probe }) as Box<dyn TransportDatagram>)
        })
    }

    fn dns(&self) -> &dyn DnsResolver {
        &self.counting_dns
    }

    fn clear_dns_pool(&self) {
        self.inner.clear_dns_pool();
    }

    fn subscribe_compartment_epoch(&self) -> Option<tokio::sync::watch::Receiver<u64>> {
        self.inner.subscribe_compartment_epoch()
    }
}

struct CountingListener {
    inner: Box<dyn TransportListener>,
    probe: Arc<SocketProbe>,
}

impl TransportListener for CountingListener {
    fn accept(&mut self) -> BoxFuture<'_, Result<AcceptedStream, NetError>> {
        Box::pin(async move {
            self.probe.calls.fetch_add(1, Ordering::AcqRel);
            let res = self.inner.accept().await;
            self.probe.record(&res);
            res
        })
    }

    fn local_addr(&self) -> Result<SocketAddr, NetError> {
        self.inner.local_addr()
    }
}

struct CountingDatagram {
    inner: Box<dyn TransportDatagram>,
    probe: Arc<SocketProbe>,
}

impl TransportDatagram for CountingDatagram {
    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        target: &'a TargetEndpoint,
    ) -> BoxFuture<'a, Result<usize, NetError>> {
        self.inner.send_to(buf, target)
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, Result<(usize, SocketAddr), NetError>> {
        Box::pin(async move {
            self.probe.calls.fetch_add(1, Ordering::AcqRel);
            let res = self.inner.recv_from(buf).await;
            self.probe.record(&res);
            res
        })
    }

    fn local_addr(&self) -> Result<SocketAddr, NetError> {
        self.inner.local_addr()
    }
}

struct Rig {
    provider: Arc<MockInterfaceProvider>,
    if_name: String,
    probes: Arc<Probes>,
    session: SessionHandle,
    /// Unwrapped compartment on the same interface, used as the remote side.
    client: Arc<NetworkCompartment>,
    clock: Arc<dyn Clock>,
}

fn empty_tls() -> StrictTlsConfig {
    let Ok(tls) = StrictTlsConfig::with_custom_roots(std::iter::empty()) else {
        panic!("empty RootCertStore must initialize");
    };
    tls
}

fn loopback_compartment(
    provider: &Arc<MockInterfaceProvider>,
    if_name: &str,
) -> Arc<NetworkCompartment> {
    Arc::new(NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::VpnInterface {
            if_name: if_name.to_owned(),
            address_family: AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        tls: empty_tls(),
        interface_provider: Arc::clone(provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 5_000,
        dns_timeout_ms: 5_000,
    }))
}

impl Rig {
    async fn start() -> Self {
        let Ok(ifaces) = bt_sys::list_network_interfaces() else {
            panic!("OS interface enumeration must succeed");
        };
        let Some(loopback) = ifaces
            .into_iter()
            .find(|i| i.is_up && i.ipv4_addrs.contains(&Ipv4Addr::LOCALHOST))
        else {
            panic!("host must have an active IPv4 loopback interface");
        };
        let if_name = loopback.name.clone();
        let provider = Arc::new(MockInterfaceProvider::new(vec![loopback]));
        let probes = Arc::new(Probes::default());
        let inner = loopback_compartment(&provider, &if_name);
        let transport: Arc<dyn NetTransport> = Arc::new(CountingTransport {
            inner: Arc::clone(&inner),
            probes: Arc::clone(&probes),
            counting_dns: CountingDns {
                inner,
                probes: Arc::clone(&probes),
            },
        });
        let client = loopback_compartment(&provider, &if_name);

        let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
        let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0x4B5F_D15C);
        sim_disk.set_mounted("/downloads", true);
        let disk = Arc::new(BtDiskEngine::with_backend(
            DiskConfig {
                probe_io_uring: false,
                io_threads: 1,
                hash_threads: 1,
                ..DiskConfig::default()
            },
            Arc::new(SimStorageBackend::new(sim_disk)) as Arc<dyn StorageBackend>,
            Arc::clone(&clock),
        ));
        let mut opts = SessionOptions::new(
            SessionConfig {
                swarm_shards: 1,
                max_connections: 16,
                max_half_open: 8,
                mse_policy: MsePolicy::Disabled,
                stealth_mode: false,
            },
            empty_tls(),
        );
        opts.listen_port = 0;
        opts.enable_tcp_listener = true;
        opts.enable_utp = true;
        opts.enable_dht = true;
        opts.enable_dht_socket = true;
        opts.utp_config = UtpConfig {
            enforce_per_ip_syn_ratelimit: false,
            ..UtpConfig::default()
        };
        let session = SessionSupervisor::start(
            opts,
            Arc::clone(&clock),
            transport,
            disk,
            Arc::new(EphemeralStateStore::new_locked()),
        )
        .await
        .unwrap_or_else(|e| panic!("session must start on the loopback compartment: {e}"));

        let rig = Self {
            provider,
            if_name,
            probes,
            session,
            client,
            clock,
        };
        assert!(rig.session.is_compartment_ready());
        assert_eq!(rig.session.socket_status(), ALL_BOUND);
        assert_eq!(rig.probes.listeners().len(), 1, "one TCP listener at start");
        assert_eq!(rig.probes.udp().len(), 2, "uTP and DHT sockets at start");
        rig
    }

    /// The DHT socket is the most recently bound UDP socket that is not the uTP socket.
    fn dht_addr(&self) -> Option<SocketAddr> {
        let utp = self.session.utp_listen_addr();
        self.probes
            .udp()
            .iter()
            .rev()
            .map(|p| p.local)
            .find(|addr| Some(*addr) != utp)
    }

    fn rebound(&self) -> bool {
        self.probes.listeners().len() >= 2 && self.probes.udp().len() >= 4
    }

    /// Waits until all three session sockets have reported the teardown to their owners.
    async fn wait_for_teardown_seen(&self, findings: &mut Vec<String>) {
        let seen = wait_for(Duration::from_secs(2), || {
            self.probes
                .listeners()
                .first()
                .is_some_and(|p| p.err() >= 1)
                && self.probes.udp().iter().take(2).all(|p| p.err() >= 1)
        })
        .await;
        if !seen {
            findings.push(format!(
                "not every session socket reported the teardown within 2s (errors: listener {:?}, UDP {:?})",
                self.probes.listeners().iter().map(|p| p.err()).collect::<Vec<_>>(),
                self.probes.udp().iter().map(|p| p.err()).collect::<Vec<_>>()
            ));
        }
    }

    /// Samples status until the session has re-opened its sockets. Returns `(recovered, lied)`,
    /// where `lied` means status said "ready" at a moment when the sockets had not been re-opened.
    async fn watch_recovery(&self) -> (bool, bool) {
        let deadline = tokio::time::Instant::now()
            .checked_add(RECOVERY_DEADLINE)
            .unwrap_or_else(|| panic!("deadline overflow"));
        let mut lied = false;
        loop {
            // Read status first: the bind counters only grow, so a "ready" answer followed by
            // "not rebound" really was a claim made over dead sockets.
            let ready = self.session.is_compartment_ready();
            let rebound = self.rebound();
            if ready && !rebound {
                lied = true;
            }
            if ready && rebound {
                return (true, lied);
            }
            if tokio::time::Instant::now() >= deadline {
                return (false, lied);
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    /// A new inbound TCP connection is accepted by the session, not just queued by the OS.
    async fn tcp_is_served(&self) -> bool {
        let Some(addr) = self.session.tcp_listen_addr() else {
            return false;
        };
        let before = self.probes.accepted();
        let Ok(Ok(_stream)) = tokio::time::timeout(
            SERVICE_DEADLINE,
            self.client.connect_tcp(TargetEndpoint::SocketAddr(addr)),
        )
        .await
        else {
            return false;
        };
        wait_for(SERVICE_DEADLINE, || self.probes.accepted() > before).await
    }

    /// A remote uTP endpoint completes a handshake with the session's uTP socket.
    async fn utp_is_served(&self) -> bool {
        let Some(addr) = self.session.utp_listen_addr() else {
            return false;
        };
        let Ok(sock) = self.client.bind_udp(0).await else {
            return false;
        };
        let cfg = UtpConfig {
            enforce_per_ip_syn_ratelimit: false,
            ..UtpConfig::default()
        };
        let Ok((remote, join)) = UtpSocketActor::spawn(sock, Arc::clone(&self.clock), cfg) else {
            return false;
        };
        let connected = matches!(
            tokio::time::timeout(SERVICE_DEADLINE, remote.connect(addr)).await,
            Ok(Ok(_))
        );
        remote.shutdown().await;
        let _ = join.await;
        connected
    }

    /// The session answers a KRPC `ping` on its DHT socket.
    async fn dht_is_served(&self) -> bool {
        let Some(addr) = self.dht_addr() else {
            return false;
        };
        let Ok(sock) = self.client.bind_udp(0).await else {
            return false;
        };
        let ping = b"d1:ad2:id20:kill-switch-test-001e1:q4:ping1:t2:ks1:y1:qe";
        if sock
            .send_to(ping, &TargetEndpoint::SocketAddr(addr))
            .await
            .is_err()
        {
            return false;
        }
        let mut buf = [0_u8; 512];
        match tokio::time::timeout(SERVICE_DEADLINE, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                from == addr
                    && buf.get(..n).is_some_and(|reply| {
                        contains(reply, b"1:t2:ks") && contains(reply, b"1:y1:r")
                    })
            }
            _ => false,
        }
    }

    /// Records which of the three session sockets do not serve a remote peer right now.
    async fn check_services(&self, when: &str, findings: &mut Vec<String>) {
        if !self.tcp_is_served().await {
            findings.push(format!("{when}: inbound TCP connections are not accepted"));
        }
        if !self.utp_is_served().await {
            findings.push(format!(
                "{when}: the uTP socket does not answer a handshake"
            ));
        }
        if !self.dht_is_served().await {
            findings.push(format!("{when}: the DHT socket does not answer a ping"));
        }
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

async fn wait_for(timeout: Duration, cond: impl Fn() -> bool) -> bool {
    let deadline = tokio::time::Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(|| panic!("deadline overflow"));
    loop {
        if cond() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Counters of the sockets that existed before the teardown; they must never move again.
fn old_socket_successes(probes: &Probes) -> (u64, u64) {
    let accepted = probes.listeners().first().map_or(0, |p| p.ok());
    let received = probes.udp().iter().take(2).map(|p| p.ok()).sum();
    (accepted, received)
}

/// Shuts the session down, then fails the test if anything was recorded.
///
/// Findings are collected instead of asserted on the spot because a session whose loops are
/// spinning has to be shut down before the test's runtime can be dropped.
async fn finish(rig: &Rig, findings: &[String]) {
    rig.session.shutdown().await;
    assert!(
        findings.is_empty(),
        "kill-switch recovery problems:
  - {}",
        findings.join(
            "
  - "
        )
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn link_down_parks_the_socket_loops_and_link_up_reopens_the_sockets() {
    let rig = Rig::start().await;
    let mut findings = Vec::new();
    rig.check_services("before the teardown", &mut findings)
        .await;

    rig.provider.set_interface_up(&rig.if_name, false);
    rig.wait_for_teardown_seen(&mut findings).await;
    let old_before = old_socket_successes(&rig.probes);
    let attempts_before = rig.probes.attempts();

    let (accept_0, recv_0) = (rig.probes.accept_calls(), rig.probes.recv_calls());
    tokio::time::sleep(SPIN_SAMPLE).await;
    let accept_spin = rig.probes.accept_calls().saturating_sub(accept_0);
    let recv_spin = rig.probes.recv_calls().saturating_sub(recv_0);
    if accept_spin > MAX_CALLS_ON_DEAD_SOCKET {
        findings.push(format!(
            "TCP accept loop busy-loops on the dead listener: {accept_spin} accept() calls in {SPIN_SAMPLE:?}"
        ));
    }
    if recv_spin > MAX_CALLS_ON_DEAD_SOCKET {
        findings.push(format!(
            "UDP loops busy-loop on dead sockets: {recv_spin} recv_from() calls in {SPIN_SAMPLE:?}"
        ));
    }

    tokio::time::sleep(LINK_DOWN_HOLD).await;
    if rig.session.is_compartment_ready() {
        findings.push("status reported compartment_ready while the interface was down".to_owned());
    }
    if rig.session.socket_status() != ALL_DOWN {
        findings.push(format!(
            "socket status while the interface was down: {:?}",
            rig.session.socket_status()
        ));
    }
    if rig.session.tcp_listen_addr().is_some() || rig.session.utp_listen_addr().is_some() {
        findings.push("a listen address was reported for a torn-down socket".to_owned());
    }
    if (rig.probes.listeners().len(), rig.probes.udp().len()) != (1, 2) {
        findings.push("a socket was bound while the interface was down".to_owned());
    }
    if rig.probes.attempts() != attempts_before {
        findings.push("a bind was attempted while the interface was down".to_owned());
    }

    rig.provider.set_interface_up(&rig.if_name, true);
    let (recovered, lied) = rig.watch_recovery().await;
    if lied {
        findings.push(
            "status reported compartment_ready while the session's sockets were still dead"
                .to_owned(),
        );
    }
    if !recovered {
        findings.push(format!(
            "sockets were not re-opened within {RECOVERY_DEADLINE:?} of the interface returning \
             (TCP listeners opened: {}, UDP sockets bound: {})",
            rig.probes.listeners().len(),
            rig.probes.udp().len()
        ));
    }
    rig.check_services("after the interface returned", &mut findings)
        .await;
    if old_socket_successes(&rig.probes) != old_before {
        findings.push("a socket bound before the teardown came back to life".to_owned());
    }
    if recovered && rig.session.socket_status() != ALL_BOUND {
        findings.push(format!(
            "socket status after recovery: {:?}",
            rig.session.socket_status()
        ));
    }

    finish(&rig, &findings).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn route_change_reopens_the_sockets_and_status_stays_truthful_meanwhile() {
    let rig = Rig::start().await;
    let mut findings = Vec::new();

    // The interface stays up with the same index and address, so the compartment itself never
    // stops being usable: only the session's own sockets are dead.
    rig.provider.trigger_route_change();
    rig.wait_for_teardown_seen(&mut findings).await;
    let old_before = old_socket_successes(&rig.probes);
    tokio::time::sleep(Duration::from_millis(30)).await;

    let (recovered, lied) = rig.watch_recovery().await;
    if lied {
        findings.push(
            "status reported compartment_ready while the session's sockets were still dead"
                .to_owned(),
        );
    }
    if !recovered {
        findings.push(format!(
            "sockets were not re-opened within {RECOVERY_DEADLINE:?} of the route change \
             (TCP listeners opened: {}, UDP sockets bound: {})",
            rig.probes.listeners().len(),
            rig.probes.udp().len()
        ));
    }
    rig.check_services("after the route change", &mut findings)
        .await;
    if old_socket_successes(&rig.probes) != old_before {
        findings.push("a socket bound before the teardown came back to life".to_owned());
    }
    if recovered && rig.session.socket_status() != ALL_BOUND {
        findings.push(format!(
            "socket status after recovery: {:?}",
            rig.session.socket_status()
        ));
    }

    finish(&rig, &findings).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dht_reopen_bootstraps_empty_table_when_recovered() {
    let rig = Rig::start().await;
    let mut findings = Vec::new();
    let dns_before = rig.probes.dns_resolves.load(Ordering::Acquire);

    rig.provider.set_interface_up(&rig.if_name, false);
    rig.wait_for_teardown_seen(&mut findings).await;
    tokio::time::sleep(LINK_DOWN_HOLD).await;
    rig.provider.set_interface_up(&rig.if_name, true);

    let (recovered, _) = rig.watch_recovery().await;
    assert!(recovered, "sockets must recover after link_up");

    // Wait briefly for the async `pending_bootstrap` future spawned on socket re-open to issue
    // at least one DNS resolution against the bootstrap routers when routing_table_len() == 0.
    let mut resolved = false;
    for _ in 0..40 {
        if rig.probes.dns_resolves.load(Ordering::Acquire) > dns_before {
            resolved = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        resolved,
        "DHT socket re-open with empty routing table must trigger bootstrap DNS resolution"
    );
    finish(&rig, &findings).await;
}
