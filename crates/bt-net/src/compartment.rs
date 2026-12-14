//! Fail-closed `NetworkCompartment` implementing [`NetTransport`] and
//! compartment-bound [`DnsResolver`] over real OS/Tokio sockets.

use std::collections::{BTreeMap, VecDeque};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bt_sim::{BoxFuture, Clock, SystemClock};
use bt_sys::{InterfaceIndex, InterfaceWatcher, OsInterfaceInfo, SocketFamily};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, watch};

use crate::dns::{
    DecodedDnsResponse, DnsPoolKey, DohEndpoint, DotEndpoint, PersistentDnsPool,
    decode_dns_response_for_query_with_ttl, encode_dns_query,
    exchange_doh_query_on_stream_with_ttl, exchange_dot_query_on_stream_with_ttl,
    map_net_to_dns_err, parse_doh_endpoint, parse_dot_endpoint, qtypes_for_family,
    random_dns_tx_id, target_as_literal_socket_addr, try_resolve_ip_literal,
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

/// Default connect timeout per dial attempt (`10 s`).
pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 10_000;
/// Default DNS query timeout (`5 s`).
pub const DEFAULT_DNS_TIMEOUT_MS: u64 = 5_000;
/// Maximum entries retained in the per-compartment DNS TTL cache.
const MAX_DNS_CACHE_ENTRIES: usize = 256;
/// Maximum TTL (in ms) for cached DNS answers (`5 min`).
const MAX_DNS_CACHE_TTL_MS: u64 = 300_000;
/// Maximum per-target connect sub-timeout when dialing multiple resolved addresses (`5 s`).
const DEFAULT_PER_TARGET_CONNECT_SUBTIMEOUT_MS: u64 = 5_000;

/// Source of OS interface state snapshots and live change events.
pub trait InterfaceProvider: Send + Sync {
    fn snapshot(&self) -> Vec<OsInterfaceInfo>;
    fn subscribe(&self) -> watch::Receiver<Vec<OsInterfaceInfo>>;
    fn is_healthy(&self) -> bool {
        true
    }
    /// Monotonic epoch incremented on global/default route-table changes.
    fn route_epoch(&self) -> u64 {
        0
    }
    /// Monotonic epoch incremented on global/default route changes or scoped route changes on `bound_index`.
    fn route_epoch_for(&self, bound_index: Option<InterfaceIndex>) -> u64 {
        let _ = bound_index;
        self.route_epoch()
    }
    /// Like [`InterfaceProvider::snapshot`], but reports "the interface list is unknown" as an
    /// error instead of an empty list, for callers where an empty list would be fail-open.
    fn try_snapshot(&self) -> Result<Vec<OsInterfaceInfo>, NetError> {
        if !self.is_healthy() {
            return Err(interface_state_unknown());
        }
        Ok(self.snapshot())
    }
    /// Async version of [`InterfaceProvider::snapshot`] that offloads blocking OS enumeration
    /// off Tokio async worker threads when overridden.
    fn snapshot_async(&self) -> BoxFuture<'_, Vec<OsInterfaceInfo>> {
        Box::pin(async move { self.snapshot() })
    }
    /// Async version of [`InterfaceProvider::try_snapshot`] that offloads blocking OS enumeration
    /// off Tokio async worker threads when overridden.
    fn try_snapshot_async(&self) -> BoxFuture<'_, Result<Vec<OsInterfaceInfo>, NetError>> {
        Box::pin(async move { self.try_snapshot() })
    }
    /// Async version of [`InterfaceProvider::is_healthy`] that offloads blocking recovery probes
    /// off Tokio async worker threads when overridden.
    fn is_healthy_async(&self) -> BoxFuture<'_, bool> {
        Box::pin(async move { self.is_healthy() })
    }
    /// Non-blocking health check returning `None` when an OS probe is needed.
    fn is_healthy_fast(&self) -> Option<bool> {
        Some(self.is_healthy())
    }
}

#[derive(Default)]
struct RouteChangeTracker {
    global_epoch: AtomicU64,
    per_iface: Mutex<BTreeMap<InterfaceIndex, u64>>,
}

impl RouteChangeTracker {
    fn record_global(&self) {
        self.global_epoch.fetch_add(1, Ordering::AcqRel);
    }

    fn record_route_event(&self, index: Option<InterfaceIndex>, is_default_route: bool) {
        if is_default_route || index.is_none() {
            self.record_global();
            return;
        }
        if let Some(idx) = index {
            let mut map = self
                .per_iface
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let slot = map.entry(idx).or_insert(0);
            *slot = slot.saturating_add(1);
        }
    }

    fn global_epoch(&self) -> u64 {
        self.global_epoch.load(Ordering::Acquire)
    }

    fn epoch_for(&self, bound_index: Option<InterfaceIndex>) -> u64 {
        let global = self.global_epoch.load(Ordering::Acquire);
        let Some(idx) = bound_index else {
            return global;
        };
        let per = self
            .per_iface
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&idx)
            .copied()
            .unwrap_or(0);
        global.saturating_add(per)
    }
}

fn interface_state_unknown() -> NetError {
    NetError::PolicyRejected(
        "OS interface state is unknown (enumeration failed); failing closed".to_owned(),
    )
}

/// Enumerates the OS interface list (`bt_sys::list_network_interfaces` in production).
type InterfaceEnumerator = dyn Fn() -> std::io::Result<Vec<OsInterfaceInfo>> + Send + Sync;

#[derive(Clone)]
struct OsEnumerationState {
    tx: Arc<watch::Sender<Vec<OsInterfaceInfo>>>,
    watcher_failed: Arc<AtomicBool>,
    enum_failed: Arc<AtomicBool>,
    enumerate: Arc<InterfaceEnumerator>,
    route_tracker: Arc<RouteChangeTracker>,
}

impl OsEnumerationState {
    fn enumerate_fail_closed(&self) -> Result<Vec<OsInterfaceInfo>, NetError> {
        match (self.enumerate)() {
            Ok(fresh) => {
                self.enum_failed.store(false, Ordering::Release);
                Ok(fresh)
            }
            Err(err) => {
                if !self.enum_failed.swap(true, Ordering::AcqRel) {
                    // First failure: wake every kill-switch registry so sockets bound under the
                    // now-unverifiable interface state are torn down immediately.
                    self.route_tracker.record_global();
                    self.tx.send_modify(|_| {});
                }
                Err(map_io_err(err))
            }
        }
    }

    fn try_snapshot_sync(&self) -> Result<Vec<OsInterfaceInfo>, NetError> {
        if self.watcher_failed.load(Ordering::Acquire) {
            return Err(interface_state_unknown());
        }
        self.enumerate_fail_closed().map_err(|err| {
            NetError::PolicyRejected(format!(
                "OS interface enumeration failed ({err}); failing closed"
            ))
        })
    }

    fn is_healthy_sync(&self) -> bool {
        if self.watcher_failed.load(Ordering::Acquire) {
            return false;
        }
        if !self.enum_failed.load(Ordering::Acquire) {
            return true;
        }
        // Latched by a failed enumeration: callers gate on `is_healthy()` before they ask for a
        // snapshot, so re-probe here or the provider could never recover.
        self.enumerate_fail_closed().is_ok()
    }
}

/// Live OS interface provider backed by `bt_sys::list_network_interfaces` and
/// `bt_sys::InterfaceWatcher`.
pub struct OsInterfaceProvider {
    tx: Arc<watch::Sender<Vec<OsInterfaceInfo>>>,
    // Keep at least one receiver alive so `send_replace` retains updates even with 0 active sockets.
    _keepalive_rx: watch::Receiver<Vec<OsInterfaceInfo>>,
    enum_state: OsEnumerationState,
    _stop: Arc<AtomicBool>,
}

impl OsInterfaceProvider {
    /// Initializes an OS interface provider backed by synchronous OS queries.
    pub fn new() -> Result<Self, NetError> {
        Self::with_enumerator(Arc::new(bt_sys::list_network_interfaces))
    }

    /// Initializes a provider over an explicit enumeration source (the seam used to exercise
    /// enumeration failures deterministically).
    pub(crate) fn with_enumerator(enumerate: Arc<InterfaceEnumerator>) -> Result<Self, NetError> {
        let initial = enumerate().map_err(map_io_err)?;
        let (tx, keepalive_rx) = watch::channel(initial);
        let tx = Arc::new(tx);
        let watcher_failed = Arc::new(AtomicBool::new(false));
        let enum_failed = Arc::new(AtomicBool::new(false));
        let route_tracker = Arc::new(RouteChangeTracker::default());
        Ok(Self {
            tx: Arc::clone(&tx),
            _keepalive_rx: keepalive_rx,
            enum_state: OsEnumerationState {
                tx,
                watcher_failed,
                enum_failed,
                enumerate,
                route_tracker,
            },
            _stop: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Runs one OS enumeration, keeping the fail-closed latch in sync with its outcome.
    ///
    /// A failure is never papered over with the last known list: a cached snapshot could still
    /// name a VPN interface that has since gone away, which would keep the kill switch open.
    fn enumerate_fail_closed(&self) -> Result<Vec<OsInterfaceInfo>, NetError> {
        self.enum_state.enumerate_fail_closed()
    }

    /// Spawns a blocking bridge forwarding OS watcher events into the `watch` channel.
    pub fn spawn_live() -> Result<Self, NetError> {
        let enumerate: Arc<InterfaceEnumerator> = Arc::new(bt_sys::list_network_interfaces);
        let initial = enumerate().map_err(map_io_err)?;
        let (tx, keepalive_rx) = watch::channel(initial);
        let tx = Arc::new(tx);
        let stop = Arc::new(AtomicBool::new(false));
        let watcher_failed = Arc::new(AtomicBool::new(false));
        let enum_failed = Arc::new(AtomicBool::new(false));
        let route_tracker = Arc::new(RouteChangeTracker::default());
        let watcher = InterfaceWatcher::spawn().map_err(map_io_err)?;
        let tx_clone = Arc::clone(&tx);
        let stop_clone = Arc::clone(&stop);
        let watcher_failed_clone = Arc::clone(&watcher_failed);
        let tracker_clone = Arc::clone(&route_tracker);

        std::thread::Builder::new()
            .name("bt-net-ifwatch".to_owned())
            .spawn(move || {
                while !stop_clone.load(Ordering::Acquire) {
                    match watcher.recv_timeout(Duration::from_millis(250)) {
                        Ok(ev) => {
                            match ev.kind {
                                bt_sys::InterfaceEventKind::WatcherError => {
                                    watcher_failed_clone.store(true, Ordering::Release);
                                    tracker_clone.record_global();
                                    let _ = tx_clone.send_replace(Vec::new());
                                    break;
                                }
                                bt_sys::InterfaceEventKind::SnapshotRefresh => {
                                    tracker_clone.record_global();
                                }
                                bt_sys::InterfaceEventKind::RouteChanged {
                                    index,
                                    is_default_route,
                                } => {
                                    tracker_clone.record_route_event(index, is_default_route);
                                }
                                bt_sys::InterfaceEventKind::Added
                                | bt_sys::InterfaceEventKind::Removed
                                | bt_sys::InterfaceEventKind::Up
                                | bt_sys::InterfaceEventKind::Down
                                | bt_sys::InterfaceEventKind::AddressChanged => {}
                            }
                            let _ = tx_clone.send_replace(ev.snapshot);
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                            if !stop_clone.load(Ordering::Acquire) {
                                watcher_failed_clone.store(true, Ordering::Release);
                                tracker_clone.record_global();
                                let _ = tx_clone.send_replace(Vec::new());
                            }
                            break;
                        }
                    }
                }
            })
            .map_err(map_io_err)?;

        Ok(Self {
            tx: Arc::clone(&tx),
            _keepalive_rx: keepalive_rx,
            enum_state: OsEnumerationState {
                tx,
                watcher_failed,
                enum_failed,
                enumerate,
                route_tracker,
            },
            _stop: stop,
        })
    }

    /// Refreshes the snapshot synchronously from the OS and notifies watchers unconditionally.
    pub fn refresh_now(&self) -> Result<Vec<OsInterfaceInfo>, NetError> {
        let fresh = self.enumerate_fail_closed()?;
        let _ = self.tx.send_replace(fresh.clone());
        Ok(fresh)
    }
}

impl Drop for OsInterfaceProvider {
    fn drop(&mut self) {
        self._stop.store(true, Ordering::Release);
    }
}

impl InterfaceProvider for OsInterfaceProvider {
    /// Fail-closed: an enumeration error yields an **empty** list (never the last known one)
    /// and marks the provider unhealthy until an enumeration succeeds again.
    fn snapshot(&self) -> Vec<OsInterfaceInfo> {
        self.try_snapshot().unwrap_or_default()
    }

    fn subscribe(&self) -> watch::Receiver<Vec<OsInterfaceInfo>> {
        self.tx.subscribe()
    }

    fn is_healthy(&self) -> bool {
        self.enum_state.is_healthy_sync()
    }

    fn route_epoch(&self) -> u64 {
        self.enum_state.route_tracker.global_epoch()
    }

    fn route_epoch_for(&self, bound_index: Option<InterfaceIndex>) -> u64 {
        self.enum_state.route_tracker.epoch_for(bound_index)
    }

    fn try_snapshot(&self) -> Result<Vec<OsInterfaceInfo>, NetError> {
        self.enum_state.try_snapshot_sync()
    }

    fn snapshot_async(&self) -> BoxFuture<'_, Vec<OsInterfaceInfo>> {
        Box::pin(async move { self.try_snapshot_async().await.unwrap_or_default() })
    }

    fn try_snapshot_async(&self) -> BoxFuture<'_, Result<Vec<OsInterfaceInfo>, NetError>> {
        let state = self.enum_state.clone();
        Box::pin(async move {
            if state.watcher_failed.load(Ordering::Acquire) {
                return Err(interface_state_unknown());
            }
            tokio::task::spawn_blocking(move || state.try_snapshot_sync())
                .await
                .map_err(|err| {
                    NetError::PolicyRejected(format!(
                        "OS interface enumeration task failed ({err}); failing closed"
                    ))
                })?
        })
    }

    fn is_healthy_async(&self) -> BoxFuture<'_, bool> {
        let state = self.enum_state.clone();
        Box::pin(async move {
            if state.watcher_failed.load(Ordering::Acquire) {
                return false;
            }
            if !state.enum_failed.load(Ordering::Acquire) {
                return true;
            }
            tokio::task::spawn_blocking(move || state.is_healthy_sync())
                .await
                .unwrap_or(false)
        })
    }

    fn is_healthy_fast(&self) -> Option<bool> {
        if self.enum_state.watcher_failed.load(Ordering::Acquire) {
            return Some(false);
        }
        if !self.enum_state.enum_failed.load(Ordering::Acquire) {
            return Some(true);
        }
        None
    }
}

/// Deterministic mock interface provider for unit tests (triggering instant link-down / IP rotation).
#[derive(Clone)]
pub struct MockInterfaceProvider {
    tx: Arc<watch::Sender<Vec<OsInterfaceInfo>>>,
    route_tracker: Arc<RouteChangeTracker>,
}

impl MockInterfaceProvider {
    /// Creates a mock provider initialized with `initial` interfaces.
    #[must_use]
    pub fn new(initial: Vec<OsInterfaceInfo>) -> Self {
        let (tx, _rx) = watch::channel(initial);
        Self {
            tx: Arc::new(tx),
            route_tracker: Arc::new(RouteChangeTracker::default()),
        }
    }

    /// Replaces the entire interface snapshot and wakes all active compartment watchers.
    pub fn set_interfaces(&self, next: Vec<OsInterfaceInfo>) {
        let _ = self.tx.send(next);
    }

    /// Sets `is_up` for `if_name` and notifies active compartment watchers.
    pub fn set_interface_up(&self, if_name: &str, is_up: bool) {
        self.tx.send_modify(|list| {
            for iface in list.iter_mut() {
                if iface.name == if_name {
                    iface.is_up = is_up;
                }
            }
        });
    }

    /// Simulates a global kernel route-table change without removing the interface, triggering active socket teardown.
    pub fn trigger_route_change(&self) {
        self.route_tracker.record_global();
        self.tx.send_modify(|_| {});
    }

    /// Simulates a scoped or default-route change event matching OS watcher delivery.
    pub fn trigger_scoped_route_change(
        &self,
        index: Option<InterfaceIndex>,
        is_default_route: bool,
    ) {
        self.route_tracker
            .record_route_event(index, is_default_route);
        self.tx.send_modify(|_| {});
    }
}

impl InterfaceProvider for MockInterfaceProvider {
    fn snapshot(&self) -> Vec<OsInterfaceInfo> {
        self.tx.borrow().clone()
    }

    fn subscribe(&self) -> watch::Receiver<Vec<OsInterfaceInfo>> {
        self.tx.subscribe()
    }

    fn route_epoch(&self) -> u64 {
        self.route_tracker.global_epoch()
    }

    fn route_epoch_for(&self, bound_index: Option<InterfaceIndex>) -> u64 {
        self.route_tracker.epoch_for(bound_index)
    }
}

/// Configuration for constructing a [`NetworkCompartment`].
pub struct NetworkCompartmentConfig {
    pub policy: CompartmentPolicy,
    pub tls: StrictTlsConfig,
    pub interface_provider: Arc<dyn InterfaceProvider>,
    pub bootstrap_hosts: BTreeMap<String, Vec<IpAddr>>,
    pub clock: Arc<dyn Clock>,
    pub connect_timeout_ms: u64,
    pub dns_timeout_ms: u64,
}

impl NetworkCompartmentConfig {
    /// Builds a configuration backed by live OS interface monitoring and system root certs.
    pub fn live(policy: CompartmentPolicy) -> Result<Self, NetError> {
        reject_disabled_kill_switch(&policy)?;
        let provider = Arc::new(OsInterfaceProvider::spawn_live()?);
        let tls = StrictTlsConfig::system_roots()?;
        Ok(Self {
            policy,
            tls,
            interface_provider: provider,
            bootstrap_hosts: BTreeMap::new(),
            clock: Arc::new(SystemClock::new()),
            connect_timeout_ms: DEFAULT_CONNECT_TIMEOUT_MS,
            dns_timeout_ms: DEFAULT_DNS_TIMEOUT_MS,
        })
    }
}

fn reject_disabled_kill_switch(policy: &CompartmentPolicy) -> Result<(), NetError> {
    if matches!(
        policy,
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
    Ok(())
}

type SocketBindingProbe = Box<dyn Fn(&OsInterfaceInfo) -> bool + Send + Sync>;

struct LiveSocketEntry {
    bound_epoch: u64,
    bound_index: InterfaceIndex,
    bound_ip: IpAddr,
    tcp_shutdown: Option<std::net::TcpStream>,
    binding_probe: Option<SocketBindingProbe>,
}

fn bump_compartment_epoch_sender(tx: &watch::Sender<u64>) {
    tx.send_modify(|epoch| {
        *epoch = epoch.saturating_add(1);
    });
}

struct KillSwitchRegistry {
    if_name: Arc<str>,
    epoch: AtomicU64,
    closed: Arc<AtomicBool>,
    teardown_notify: Notify,
    close_notify: Arc<Notify>,
    interfaces: Arc<dyn InterfaceProvider>,
    watch_rx: Mutex<watch::Receiver<Vec<OsInterfaceInfo>>>,
    last_known_index: Mutex<Option<InterfaceIndex>>,
    last_route_epoch: AtomicU64,
    next_reg_id: AtomicU64,
    reconcile_lock: Mutex<()>,
    sockets: Mutex<BTreeMap<u64, LiveSocketEntry>>,
    watcher_started: AtomicBool,
    degraded_teardown_sent: AtomicBool,
    closed_teardown_sent: AtomicBool,
    /// Raised while a reconcile has consumed a pending interface change but has not yet
    /// published its epoch decision. See [`Self::consume_watch_change`].
    change_in_flight: AtomicBool,
    dns_pool: Arc<PersistentDnsPool>,
    compartment_epoch_tx: Arc<watch::Sender<u64>>,
}

impl KillSwitchRegistry {
    fn new(
        if_name: &str,
        interfaces: Arc<dyn InterfaceProvider>,
        closed: Arc<AtomicBool>,
        close_notify: Arc<Notify>,
        dns_pool: Arc<PersistentDnsPool>,
        compartment_epoch_tx: Arc<watch::Sender<u64>>,
    ) -> Arc<Self> {
        let initial_idx = find_iface_in_slice(&interfaces.snapshot(), if_name).map(|i| i.index);
        Self::new_with_index(
            if_name,
            interfaces,
            closed,
            close_notify,
            dns_pool,
            compartment_epoch_tx,
            initial_idx,
        )
    }

    fn new_with_index(
        if_name: &str,
        interfaces: Arc<dyn InterfaceProvider>,
        closed: Arc<AtomicBool>,
        close_notify: Arc<Notify>,
        dns_pool: Arc<PersistentDnsPool>,
        compartment_epoch_tx: Arc<watch::Sender<u64>>,
        initial_idx: Option<InterfaceIndex>,
    ) -> Arc<Self> {
        let initial_re = interfaces.route_epoch_for(initial_idx);
        let watch_rx = interfaces.subscribe();
        Arc::new(Self {
            if_name: Arc::from(if_name),
            epoch: AtomicU64::new(0),
            closed,
            teardown_notify: Notify::new(),
            close_notify,
            interfaces,
            watch_rx: Mutex::new(watch_rx),
            last_known_index: Mutex::new(initial_idx),
            last_route_epoch: AtomicU64::new(initial_re),
            next_reg_id: AtomicU64::new(1),
            reconcile_lock: Mutex::new(()),
            sockets: Mutex::new(BTreeMap::new()),
            watcher_started: AtomicBool::new(false),
            degraded_teardown_sent: AtomicBool::new(false),
            closed_teardown_sent: AtomicBool::new(false),
            change_in_flight: AtomicBool::new(false),
            dns_pool,
            compartment_epoch_tx,
        })
    }

    fn ensure_watcher_started(self: &Arc<Self>) {
        if !self.watcher_started.swap(true, Ordering::AcqRel) {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let reg = Arc::clone(self);
                let mut rx = self.interfaces.subscribe();
                handle.spawn(async move {
                    let mut verify_interval = tokio::time::interval(Duration::from_secs(10));
                    verify_interval
                        .set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    // Consume the immediate initial tick so polling runs on a 10 s cadence.
                    let _ = verify_interval.tick().await;
                    loop {
                        tokio::select! {
                            () = reg.close_notify.notified() => {
                                reg.reconcile_and_teardown_async(false).await;
                                break;
                            }
                            res = rx.changed() => {
                                reg.reconcile_and_teardown_async(false).await;
                                if res.is_err() {
                                    break;
                                }
                            }
                            _ = verify_interval.tick() => {
                                reg.reconcile_and_teardown_async(true).await;
                            }
                        }
                    }
                });
            } else {
                self.watcher_started.store(false, Ordering::Release);
            }
        }
    }

    async fn reconcile_and_teardown_async(self: &Arc<Self>, force_snapshot: bool) {
        let reg = Arc::clone(self);
        let _ = tokio::task::spawn_blocking(move || {
            reg.reconcile_and_teardown_with_refresh(force_snapshot);
        })
        .await;
    }

    /// Marks the interface watch as seen and reports whether that consumed a pending change.
    ///
    /// Reconciles may run on a blocking thread, in parallel with `check_alive*` callers that do
    /// not take `reconcile_lock`. `change_in_flight` is raised before the change is consumed
    /// and, when one was consumed, stays raised until the caller has published its epoch
    /// decision. `check_alive*` treats a raised flag as "changed" and re-reads the epoch after
    /// seeing it clear, so it can never pair "no pending change" with the pre-teardown epoch.
    ///
    /// Must only be called with `reconcile_lock` held.
    fn consume_watch_change(&self, rx: &mut watch::Receiver<Vec<OsInterfaceInfo>>) -> bool {
        self.change_in_flight.store(true, Ordering::Release);
        let consumed = rx.borrow_and_update().has_changed();
        if !consumed {
            self.change_in_flight.store(false, Ordering::Release);
        }
        consumed
    }

    /// Returns the latest watched snapshot and whether a pending change was consumed.
    fn latest_snapshot(&self) -> (Vec<OsInterfaceInfo>, bool) {
        let mut rx = self
            .watch_rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let consumed = self.consume_watch_change(&mut rx);
        (rx.borrow().clone(), consumed)
    }

    fn reconcile_and_teardown(&self) {
        self.reconcile_and_teardown_with_refresh(false);
    }

    fn reconcile_and_teardown_with_refresh(&self, force_snapshot: bool) {
        let mut shutdown_handles: Vec<std::net::TcpStream> = Vec::new();
        let (closed, should_teardown, drained_dns) = {
            // Serialize snapshot/route consumption with epoch bump and socket invalidation so
            // concurrent `check_alive` and `register_socket_with_probe` calls can never observe
            // cleared dirty state before `self.epoch` advances.
            let _reconcile = self
                .reconcile_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let closed = self.closed.load(Ordering::Acquire);
            let healthy = self.interfaces.is_healthy();
            let (snap, consumed_change) = if force_snapshot {
                let mut rx = self
                    .watch_rx
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let consumed = self.consume_watch_change(&mut rx);
                (self.interfaces.snapshot(), consumed)
            } else {
                self.latest_snapshot()
            };
            let iface_opt = find_iface_in_slice(&snap, &self.if_name);
            let iface_up = iface_opt.is_some_and(|i| i.is_up);
            let query_index = {
                let mut last_idx = self
                    .last_known_index
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(iface) = iface_opt {
                    *last_idx = Some(iface.index);
                    Some(iface.index)
                } else {
                    *last_idx
                }
            };
            let cur_re = self.interfaces.route_epoch_for(query_index);
            let prev_re = self.last_route_epoch.load(Ordering::Acquire);
            let route_changed = cur_re != prev_re;

            let mut invalidated_any = false;
            let teardown = {
                let mut sockets = self
                    .sockets
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let cur_epoch = self.epoch.load(Ordering::Acquire);
                let mut drop_ids = Vec::new();
                for (&reg_id, entry) in &*sockets {
                    let valid = !closed
                        && healthy
                        && !route_changed
                        && entry.bound_epoch == cur_epoch
                        && iface_opt.is_some_and(|iface| {
                            iface.is_up
                                && iface.index == entry.bound_index
                                && iface.contains_ip(entry.bound_ip)
                                && entry
                                    .binding_probe
                                    .as_ref()
                                    .is_none_or(|probe| probe(iface))
                        });
                    if !valid {
                        drop_ids.push(reg_id);
                    }
                }
                for reg_id in drop_ids {
                    invalidated_any = true;
                    if let Some(mut entry) = sockets.remove(&reg_id)
                        && let Some(s) = entry.tcp_shutdown.take()
                    {
                        shutdown_handles.push(s);
                    }
                }
                let degraded_now = !healthy || !iface_up;
                let newly_degraded = if degraded_now {
                    !self.degraded_teardown_sent.swap(true, Ordering::AcqRel)
                } else {
                    self.degraded_teardown_sent.store(false, Ordering::Release);
                    false
                };
                let newly_closed =
                    closed && !self.closed_teardown_sent.swap(true, Ordering::AcqRel);
                newly_closed || newly_degraded || route_changed || invalidated_any
            };
            // Empty the DNS session pool before the epoch advances. This reconcile may run on a
            // blocking thread, so a caller that sees `KillSwitchEngaged` (epoch mismatch or a
            // shut-down socket) must never find idle DoT/DoH sessions still pooled. The pool is
            // only emptied here, outside the `sockets` lock; the streams are dropped after
            // `reconcile_lock` is released because their drop takes the `sockets` lock.
            let drained_dns = if teardown {
                let drained = self.dns_pool.take_idle_for_teardown();
                self.epoch.fetch_add(1, Ordering::AcqRel);
                Some(drained)
            } else {
                None
            };
            if route_changed {
                self.last_route_epoch.store(cur_re, Ordering::Release);
            }
            if consumed_change {
                // The epoch decision for the consumed change is now visible.
                self.change_in_flight.store(false, Ordering::Release);
            }
            (closed, teardown, drained_dns)
        };

        for s in shutdown_handles {
            let _ = s.shutdown(Shutdown::Both);
        }
        drop(drained_dns);
        if should_teardown {
            if !closed {
                bump_compartment_epoch_sender(&self.compartment_epoch_tx);
            }
            self.teardown_notify.notify_waiters();
        }
    }

    fn register_socket(
        self: &Arc<Self>,
        iface: &OsInterfaceInfo,
        bound_ip: IpAddr,
        tcp_shutdown: Option<std::net::TcpStream>,
    ) -> Result<SocketEpochGuard, NetError> {
        self.register_socket_with_probe(iface, bound_ip, tcp_shutdown, None)
    }

    fn register_socket_with_probe(
        self: &Arc<Self>,
        iface: &OsInterfaceInfo,
        bound_ip: IpAddr,
        tcp_shutdown: Option<std::net::TcpStream>,
        binding_probe: Option<SocketBindingProbe>,
    ) -> Result<SocketEpochGuard, NetError> {
        self.ensure_watcher_started();
        self.reconcile_and_teardown();

        let _reconcile = self
            .reconcile_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if self.closed.load(Ordering::Acquire) {
            return Err(NetError::CompartmentClosed {
                reason: "compartment shut down".to_owned(),
            });
        }
        if !self.interfaces.is_healthy() {
            return Err(NetError::KillSwitchEngaged {
                interface: self.if_name.to_string(),
            });
        }
        let route_epoch_now = self.interfaces.route_epoch_for(Some(iface.index));
        if route_epoch_now != self.last_route_epoch.load(Ordering::Acquire) {
            return Err(NetError::KillSwitchEngaged {
                interface: self.if_name.to_string(),
            });
        }
        let fresh_snap = self.interfaces.snapshot();
        let Some(fresh_iface) = find_iface_in_slice(&fresh_snap, &self.if_name) else {
            return Err(NetError::KillSwitchEngaged {
                interface: self.if_name.to_string(),
            });
        };
        if !fresh_iface.is_up
            || fresh_iface.index != iface.index
            || !fresh_iface.contains_ip(bound_ip)
        {
            return Err(NetError::KillSwitchEngaged {
                interface: self.if_name.to_string(),
            });
        }

        let reg_id = self.next_reg_id.fetch_add(1, Ordering::Relaxed);
        let bound_epoch = {
            let mut sockets = self
                .sockets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let cur_epoch = self.epoch.load(Ordering::Acquire);
            sockets.insert(
                reg_id,
                LiveSocketEntry {
                    bound_epoch: cur_epoch,
                    bound_index: iface.index,
                    bound_ip,
                    tcp_shutdown,
                    binding_probe,
                },
            );
            cur_epoch
        };
        drop(_reconcile);

        if self.closed.load(Ordering::Acquire) || self.epoch.load(Ordering::Acquire) != bound_epoch
        {
            let removed = self
                .sockets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&reg_id);
            if let Some(LiveSocketEntry {
                tcp_shutdown: Some(s),
                ..
            }) = removed
            {
                let _ = s.shutdown(Shutdown::Both);
            }
            return Err(if self.closed.load(Ordering::Acquire) {
                NetError::CompartmentClosed {
                    reason: "compartment shut down".to_owned(),
                }
            } else {
                NetError::KillSwitchEngaged {
                    interface: self.if_name.to_string(),
                }
            });
        }

        Ok(SocketEpochGuard {
            registry: Arc::clone(self),
            bound_epoch,
            bound_index: iface.index,
            reg_id,
        })
    }

    async fn register_socket_async(
        self: &Arc<Self>,
        iface: OsInterfaceInfo,
        bound_ip: IpAddr,
        tcp_shutdown: Option<std::net::TcpStream>,
    ) -> Result<SocketEpochGuard, NetError> {
        let reg = Arc::clone(self);
        tokio::task::spawn_blocking(move || reg.register_socket(&iface, bound_ip, tcp_shutdown))
            .await
            .map_err(|err| {
                NetError::PolicyRejected(format!("socket registration task failed: {err}"))
            })?
    }

    async fn register_socket_with_probe_async(
        self: &Arc<Self>,
        iface: OsInterfaceInfo,
        bound_ip: IpAddr,
        tcp_shutdown: Option<std::net::TcpStream>,
        binding_probe: Option<SocketBindingProbe>,
    ) -> Result<SocketEpochGuard, NetError> {
        let reg = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            reg.register_socket_with_probe(&iface, bound_ip, tcp_shutdown, binding_probe)
        })
        .await
        .map_err(|err| {
            NetError::PolicyRejected(format!("socket registration task failed: {err}"))
        })?
    }

    fn fresh_iface(&self) -> Result<OsInterfaceInfo, NetError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(NetError::CompartmentClosed {
                reason: "compartment shut down".to_owned(),
            });
        }
        if !self.interfaces.is_healthy() {
            return Err(NetError::KillSwitchEngaged {
                interface: self.if_name.to_string(),
            });
        }
        let snap = self.interfaces.snapshot();
        let Some(iface) = find_iface_in_slice(&snap, &self.if_name).cloned() else {
            return Err(NetError::KillSwitchEngaged {
                interface: self.if_name.to_string(),
            });
        };
        if !iface.is_up {
            return Err(NetError::KillSwitchEngaged {
                interface: self.if_name.to_string(),
            });
        }
        Ok(iface)
    }

    async fn fresh_iface_async(&self) -> Result<OsInterfaceInfo, NetError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(NetError::CompartmentClosed {
                reason: "compartment shut down".to_owned(),
            });
        }
        let Ok(snap) = self.interfaces.try_snapshot_async().await else {
            return Err(NetError::KillSwitchEngaged {
                interface: self.if_name.to_string(),
            });
        };
        let Some(iface) = find_iface_in_slice(&snap, &self.if_name).cloned() else {
            return Err(NetError::KillSwitchEngaged {
                interface: self.if_name.to_string(),
            });
        };
        if !iface.is_up {
            return Err(NetError::KillSwitchEngaged {
                interface: self.if_name.to_string(),
            });
        }
        Ok(iface)
    }
}

struct SocketEpochGuard {
    registry: Arc<KillSwitchRegistry>,
    bound_epoch: u64,
    bound_index: InterfaceIndex,
    reg_id: u64,
}

impl Drop for SocketEpochGuard {
    fn drop(&mut self) {
        let _ = self
            .registry
            .sockets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.reg_id);
    }
}

impl SocketEpochGuard {
    fn check_alive(&self) -> Result<(), NetError> {
        if self.registry.closed.load(Ordering::Acquire) {
            return Err(NetError::CompartmentClosed {
                reason: "compartment shut down".to_owned(),
            });
        }
        if self.registry.epoch.load(Ordering::Acquire) != self.bound_epoch {
            return Err(NetError::KillSwitchEngaged {
                interface: self.registry.if_name.to_string(),
            });
        }
        let changed = self
            .registry
            .interfaces
            .route_epoch_for(Some(self.bound_index))
            != self.registry.last_route_epoch.load(Ordering::Acquire)
            || !self.registry.interfaces.is_healthy()
            || self
                .registry
                .watch_rx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .has_changed()
                .unwrap_or(true)
            // Read last, after the watch state: see `KillSwitchRegistry::consume_watch_change`.
            || self.registry.change_in_flight.load(Ordering::Acquire);
        if changed {
            self.registry.reconcile_and_teardown();
        }
        // Re-read unconditionally: a reconcile on another thread may have consumed the pending
        // change and advanced the epoch between the first epoch read and the checks above.
        if self.registry.closed.load(Ordering::Acquire) {
            return Err(NetError::CompartmentClosed {
                reason: "compartment shut down".to_owned(),
            });
        }
        if self.registry.epoch.load(Ordering::Acquire) != self.bound_epoch {
            return Err(NetError::KillSwitchEngaged {
                interface: self.registry.if_name.to_string(),
            });
        }
        Ok(())
    }

    async fn check_alive_async(&self) -> Result<(), NetError> {
        if self.registry.closed.load(Ordering::Acquire) {
            return Err(NetError::CompartmentClosed {
                reason: "compartment shut down".to_owned(),
            });
        }
        if self.registry.epoch.load(Ordering::Acquire) != self.bound_epoch {
            return Err(NetError::KillSwitchEngaged {
                interface: self.registry.if_name.to_string(),
            });
        }
        let fast_healthy = self.registry.interfaces.is_healthy_fast();
        let changed = self
            .registry
            .interfaces
            .route_epoch_for(Some(self.bound_index))
            != self.registry.last_route_epoch.load(Ordering::Acquire)
            || !fast_healthy.unwrap_or(false)
            || self
                .registry
                .watch_rx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .has_changed()
                .unwrap_or(true)
            // Read last, after the watch state: see `KillSwitchRegistry::consume_watch_change`.
            || self.registry.change_in_flight.load(Ordering::Acquire);
        if changed {
            self.registry.reconcile_and_teardown_async(false).await;
        }
        // Re-read unconditionally: a reconcile on another thread may have consumed the pending
        // change and advanced the epoch between the first epoch read and the checks above.
        if self.registry.closed.load(Ordering::Acquire) {
            return Err(NetError::CompartmentClosed {
                reason: "compartment shut down".to_owned(),
            });
        }
        if self.registry.epoch.load(Ordering::Acquire) != self.bound_epoch {
            return Err(NetError::KillSwitchEngaged {
                interface: self.registry.if_name.to_string(),
            });
        }
        Ok(())
    }

    async fn wait_until_down(&self) -> NetError {
        loop {
            let notified = self.registry.teardown_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Err(err) = self.check_alive_async().await {
                return err;
            }
            notified.await;
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct DnsCacheKey {
    policy_tag: String,
    iface_name: Option<String>,
    host: String,
    family_code: u8,
}

struct DnsCacheEntry {
    ips: Vec<IpAddr>,
    expires_at_ms: u64,
    seq: u64,
}

#[derive(Default)]
struct DnsRecordCache {
    entries: BTreeMap<DnsCacheKey, DnsCacheEntry>,
    next_seq: u64,
    last_epoch: u64,
    last_pool_gen: u64,
}

impl DnsRecordCache {
    fn sync_generation(&mut self, cur_epoch: u64, cur_pool_gen: u64) {
        if cur_epoch != self.last_epoch || cur_pool_gen != self.last_pool_gen {
            self.entries.clear();
            self.last_epoch = cur_epoch;
            self.last_pool_gen = cur_pool_gen;
        }
    }

    fn lookup(
        &mut self,
        key: &DnsCacheKey,
        now_ms: u64,
        cur_epoch: u64,
        cur_pool_gen: u64,
    ) -> Option<Vec<IpAddr>> {
        self.sync_generation(cur_epoch, cur_pool_gen);
        self.entries.retain(|_, entry| now_ms < entry.expires_at_ms);
        self.entries.get(key).map(|entry| entry.ips.clone())
    }

    fn insert(
        &mut self,
        key: DnsCacheKey,
        ips: Vec<IpAddr>,
        ttl_secs: u32,
        now_ms: u64,
        cur_epoch: u64,
        cur_pool_gen: u64,
    ) {
        if ips.is_empty() || ttl_secs == 0 {
            return;
        }
        self.sync_generation(cur_epoch, cur_pool_gen);
        self.entries.retain(|_, entry| now_ms < entry.expires_at_ms);
        if !self.entries.contains_key(&key) {
            while self.entries.len() >= MAX_DNS_CACHE_ENTRIES {
                let oldest_key = self
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.seq)
                    .map(|(k, _)| k.clone());
                let Some(evict_k) = oldest_key else {
                    break;
                };
                self.entries.remove(&evict_k);
            }
        }
        let ttl_ms = u64::from(ttl_secs)
            .saturating_mul(1_000)
            .clamp(1_000, MAX_DNS_CACHE_TTL_MS);
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        self.entries.insert(
            key,
            DnsCacheEntry {
                ips,
                expires_at_ms: now_ms.saturating_add(ttl_ms),
                seq,
            },
        );
    }

    fn clear(&mut self) {
        self.entries.clear();
    }
}

struct CompartmentSocketCore {
    policy: CompartmentPolicy,
    tls: StrictTlsConfig,
    interfaces: Arc<dyn InterfaceProvider>,
    bootstrap_hosts: BTreeMap<String, Vec<IpAddr>>,
    clock: Arc<dyn Clock>,
    connect_timeout_ms: u64,
    dns_timeout_ms: u64,
    closed: Arc<AtomicBool>,
    close_notify: Arc<Notify>,
    registries: Mutex<BTreeMap<String, Arc<KillSwitchRegistry>>>,
    allow_cross_host_udp_relay: AtomicBool,
    dns_pool: Arc<PersistentDnsPool>,
    dns_cache: Mutex<DnsRecordCache>,
    compartment_epoch_tx: Arc<watch::Sender<u64>>,
    _compartment_epoch_rx: watch::Receiver<u64>,
    global_watcher_started: AtomicBool,
}

fn is_retryable_pooled_dns_err(err: &DnsError) -> bool {
    matches!(
        err,
        DnsError::UpstreamError(msg) if !msg.starts_with("upstream DNS returned RCODE ")
    )
}

fn filter_bootstrap_ips_for_family(
    ips: &[IpAddr],
    allow_v4: bool,
    allow_v6: bool,
) -> Result<Vec<IpAddr>, DnsError> {
    let filtered: Vec<IpAddr> = ips
        .iter()
        .copied()
        .filter(|ip| (ip.is_ipv4() && allow_v4) || (ip.is_ipv6() && allow_v6))
        .collect();
    if filtered.is_empty() {
        return Err(DnsError::LeakBlockedByPolicy(
            "bootstrap host addresses suppressed by compartment address-family policy".to_owned(),
        ));
    }
    Ok(filtered)
}

impl CompartmentSocketCore {
    fn dns_cache_key(
        &self,
        policy_kind: &str,
        iface_ctx: Option<(&OsInterfaceInfo, bool, bool)>,
        host: &str,
        requested_family: AddressFamilyPolicy,
        allow_v4: bool,
        allow_v6: bool,
    ) -> DnsCacheKey {
        let req_code = match requested_family {
            AddressFamilyPolicy::AutoFromInterface => 0_u8,
            AddressFamilyPolicy::Ipv4Only => 1_u8,
            AddressFamilyPolicy::Ipv6Only => 2_u8,
        };
        let family_code = (req_code << 2) | (u8::from(allow_v4) << 1) | u8::from(allow_v6);
        DnsCacheKey {
            policy_tag: format!("{policy_kind}:{}", compartment_identity_tag(&self.policy)),
            iface_name: iface_ctx.map(|(i, _, _)| i.name.clone()),
            host: host.trim().trim_end_matches('.').to_ascii_lowercase(),
            family_code,
        }
    }

    fn lookup_dns_cache(&self, key: &DnsCacheKey) -> Option<Vec<IpAddr>> {
        let now_ms = self.clock.now_ms();
        let cur_epoch = *self.compartment_epoch_tx.borrow();
        let cur_pool_gen = self.dns_pool.generation();
        self.dns_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .lookup(key, now_ms, cur_epoch, cur_pool_gen)
    }

    fn store_dns_cache(&self, key: DnsCacheKey, ips: Vec<IpAddr>, min_ttl_secs: Option<u32>) {
        let Some(ttl_secs) = min_ttl_secs else {
            return;
        };
        if ttl_secs == 0 || ips.is_empty() {
            return;
        }
        let now_ms = self.clock.now_ms();
        let cur_epoch = *self.compartment_epoch_tx.borrow();
        let cur_pool_gen = self.dns_pool.generation();
        self.dns_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key, ips, ttl_secs, now_ms, cur_epoch, cur_pool_gen);
    }

    fn registry_for(&self, if_name: &str) -> Arc<KillSwitchRegistry> {
        self.registry_for_with_index(if_name, None)
    }

    fn registry_for_with_index(
        &self,
        if_name: &str,
        known_index: Option<InterfaceIndex>,
    ) -> Arc<KillSwitchRegistry> {
        let mut guard = self
            .registries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = guard.get(if_name) {
            return Arc::clone(existing);
        }
        let reg = if known_index.is_some() {
            KillSwitchRegistry::new_with_index(
                if_name,
                Arc::clone(&self.interfaces),
                Arc::clone(&self.closed),
                Arc::clone(&self.close_notify),
                Arc::clone(&self.dns_pool),
                Arc::clone(&self.compartment_epoch_tx),
                known_index,
            )
        } else {
            KillSwitchRegistry::new(
                if_name,
                Arc::clone(&self.interfaces),
                Arc::clone(&self.closed),
                Arc::clone(&self.close_notify),
                Arc::clone(&self.dns_pool),
                Arc::clone(&self.compartment_epoch_tx),
            )
        };
        guard.insert(if_name.to_owned(), Arc::clone(&reg));
        reg
    }

    async fn registry_for_async(
        &self,
        if_name: &str,
        known_index: Option<InterfaceIndex>,
    ) -> Arc<KillSwitchRegistry> {
        {
            let guard = self
                .registries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing) = guard.get(if_name) {
                return Arc::clone(existing);
            }
        }
        let resolved_idx = match known_index {
            Some(idx) => Some(idx),
            None => find_iface_in_slice(&self.interfaces.snapshot_async().await, if_name)
                .map(|i| i.index),
        };
        let mut guard = self
            .registries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = guard.get(if_name) {
            return Arc::clone(existing);
        }
        let reg = KillSwitchRegistry::new_with_index(
            if_name,
            Arc::clone(&self.interfaces),
            Arc::clone(&self.closed),
            Arc::clone(&self.close_notify),
            Arc::clone(&self.dns_pool),
            Arc::clone(&self.compartment_epoch_tx),
            resolved_idx,
        );
        guard.insert(if_name.to_owned(), Arc::clone(&reg));
        reg
    }

    fn ensure_global_watcher_started(self: &Arc<Self>) {
        if !self.global_watcher_started.swap(true, Ordering::AcqRel) {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let core = Arc::clone(self);
                let mut rx = self.interfaces.subscribe();
                let mut last_re = self.interfaces.route_epoch_for(None);
                let mut was_healthy = self.interfaces.is_healthy_fast().unwrap_or(false);
                handle.spawn(async move {
                    loop {
                        tokio::select! {
                            () = core.close_notify.notified() => {
                                break;
                            }
                            res = rx.changed() => {
                                if core.closed.load(Ordering::Acquire) {
                                    break;
                                }
                                let healthy = core.interfaces.is_healthy_async().await;
                                let cur_re = core.interfaces.route_epoch_for(None);
                                let route_changed = cur_re != last_re;
                                last_re = cur_re;
                                if route_changed || (was_healthy && !healthy) {
                                    core.dns_pool.clear();
                                    core.dns_cache
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                                        .clear();
                                    bump_compartment_epoch_sender(&core.compartment_epoch_tx);
                                }
                                was_healthy = healthy;
                                if res.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            } else {
                self.global_watcher_started.store(false, Ordering::Release);
            }
        }
    }

    async fn fresh_iface_by_name_async(&self, if_name: &str) -> Result<OsInterfaceInfo, NetError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(NetError::CompartmentClosed {
                reason: "compartment closed".to_owned(),
            });
        }
        let Ok(snap) = self.interfaces.try_snapshot_async().await else {
            return Err(NetError::KillSwitchEngaged {
                interface: if_name.to_owned(),
            });
        };
        let Some(iface) = find_iface_in_slice(&snap, if_name).cloned() else {
            return Err(NetError::KillSwitchEngaged {
                interface: if_name.to_owned(),
            });
        };
        if !iface.is_up {
            return Err(NetError::KillSwitchEngaged {
                interface: if_name.to_owned(),
            });
        }
        Ok(iface)
    }

    fn fresh_iface_by_name(&self, if_name: &str) -> Result<OsInterfaceInfo, NetError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(NetError::CompartmentClosed {
                reason: "compartment closed".to_owned(),
            });
        }
        if !self.interfaces.is_healthy() {
            return Err(NetError::KillSwitchEngaged {
                interface: if_name.to_owned(),
            });
        }
        let snap = self.interfaces.snapshot();
        let Some(iface) = find_iface_in_slice(&snap, if_name).cloned() else {
            return Err(NetError::KillSwitchEngaged {
                interface: if_name.to_owned(),
            });
        };
        if !iface.is_up {
            return Err(NetError::KillSwitchEngaged {
                interface: if_name.to_owned(),
            });
        }
        Ok(iface)
    }

    async fn resolve_bound_interface_async(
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
        reject_disabled_kill_switch(&self.policy)?;
        let iface = self.fresh_iface_by_name_async(if_name).await?;
        evaluate_bound_interface_families(if_name, iface, family, suppress_v6_if_v4_only)
    }

    fn resolve_bound_interface(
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
        reject_disabled_kill_switch(&self.policy)?;
        let iface = self.fresh_iface_by_name(if_name)?;
        evaluate_bound_interface_families(if_name, iface, family, suppress_v6_if_v4_only)
    }

    async fn resolve_clearnet_interface_dns(
        &self,
        host: &str,
        family: AddressFamilyPolicy,
    ) -> Result<Vec<IpAddr>, DnsError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(DnsError::CompartmentClosed);
        }
        if let Some(res) = try_resolve_ip_literal(host, family) {
            return res;
        }
        if let Some(ips) = self.bootstrap_hosts.get(host) {
            let allow_v4 = family != AddressFamilyPolicy::Ipv6Only;
            let allow_v6 = family != AddressFamilyPolicy::Ipv4Only;
            return filter_bootstrap_ips_for_family(ips, allow_v4, allow_v6);
        }

        let snap = self.interfaces.snapshot_async().await;
        let candidates = select_clearnet_dns_interfaces(&snap, family);
        if candidates.is_empty() {
            return Err(DnsError::LeakBlockedByPolicy(
                "InterfaceDnsOnly requires an active interface with configured DNS servers"
                    .to_owned(),
            ));
        }

        let mut last_err: Option<DnsError> = None;
        for (iface, allow_v4, allow_v6) in candidates {
            match self
                .resolve_with_dns_policy(
                    &DnsPolicy::InterfaceDnsOnly,
                    host,
                    family,
                    Some((&iface, allow_v4, allow_v6)),
                )
                .await
            {
                Ok(ips) if !ips.is_empty() => return Ok(ips),
                Ok(_) | Err(DnsError::NoRecords) => return Err(DnsError::NoRecords),
                Err(DnsError::CompartmentClosed) => return Err(DnsError::CompartmentClosed),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or(DnsError::NoRecords))
    }

    async fn connect_raw_bound(
        &self,
        addr: SocketAddr,
        bound_if_name: Option<&str>,
    ) -> Result<Box<dyn TransportStream>, NetError> {
        self.connect_raw_bound_with_timeout(addr, bound_if_name, self.connect_timeout_ms)
            .await
    }

    async fn connect_raw_bound_with_timeout(
        &self,
        addr: SocketAddr,
        bound_if_name: Option<&str>,
        timeout_ms: u64,
    ) -> Result<Box<dyn TransportStream>, NetError> {
        let domain = match addr {
            SocketAddr::V4(_) => Domain::IPV4,
            SocketAddr::V6(_) => Domain::IPV6,
        };
        let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP)).map_err(map_io_err)?;
        sock.set_nonblocking(true).map_err(map_io_err)?;
        let _ = sock.set_tcp_nodelay(true);
        if domain == Domain::IPV6 {
            sock.set_only_v6(true).map_err(map_io_err)?;
        }

        let family = match addr {
            SocketAddr::V4(_) => SocketFamily::Ipv4,
            SocketAddr::V6(_) => SocketFamily::Ipv6,
        };
        let refreshed_if = if let Some(if_name) = bound_if_name {
            // SECURITY: Always refresh the interface snapshot immediately before bind so stale
            // pre-DNS snapshots cannot bind to a downed or re-indexed adapter.
            let bound_if = self.fresh_iface_by_name_async(if_name).await?;
            #[cfg(windows)]
            {
                let _ = bt_sys::bind_socket_to_interface_source(&sock, &bound_if, family, 0)
                    .map_err(map_io_err)?;
            }
            #[cfg(unix)]
            {
                bt_sys::bind_socket_to_interface(&sock, &bound_if, family).map_err(map_io_err)?;
                // Fail closed if the bound interface lacks a routable address for `family`.
                let Some(src_ip) = bound_if.first_addr_for(family) else {
                    return Err(NetError::KillSwitchEngaged {
                        interface: bound_if.name,
                    });
                };
                let src = SocketAddr::new(src_ip, 0);
                sock.bind(&src.into()).map_err(map_io_err)?;
            }
            Some(bound_if)
        } else {
            None
        };

        match sock.connect(&addr.into()) {
            Ok(()) => {}
            Err(err) if is_in_progress_io(&err) => {}
            Err(err) => return Err(map_io_err(err)),
        }

        let std_stream: std::net::TcpStream = sock.into();
        let tcp_shutdown = if refreshed_if.is_some() {
            std_stream.try_clone().ok()
        } else {
            None
        };
        let tokio_stream = tokio::net::TcpStream::from_std(std_stream).map_err(map_io_err)?;

        let guard = if let Some(ref bound_if) = refreshed_if {
            let local_ip = tokio_stream.local_addr().map_err(map_io_err)?.ip();
            let reg = self
                .registry_for_async(&bound_if.name, Some(bound_if.index))
                .await;
            Some(
                reg.register_socket_async(bound_if.clone(), local_ip, tcp_shutdown)
                    .await?,
            )
        } else {
            None
        };

        let write_ready = tokio_stream.writable();
        let timeout = self.clock.sleep_ms(timeout_ms);
        if let Some(ref g) = guard {
            tokio::select! {
                biased;
                err = g.wait_until_down() => return Err(err),
                _ = timeout => return Err(NetError::TimedOut),
                res = write_ready => res.map_err(map_io_err)?,
            }
            g.check_alive_async().await?;
        } else {
            tokio::select! {
                _ = timeout => return Err(NetError::TimedOut),
                res = write_ready => res.map_err(map_io_err)?,
            }
        }

        if let Some(err) = tokio_stream.take_error().map_err(map_io_err)? {
            return Err(map_io_err(err));
        }

        if let Some(ref bound_if) = refreshed_if {
            let fresh_verify = self.fresh_iface_by_name_async(&bound_if.name).await?;
            if !fresh_verify.is_up || fresh_verify.index != bound_if.index {
                return Err(NetError::KillSwitchEngaged {
                    interface: bound_if.name.clone(),
                });
            }
            let _verified = bt_sys::verify_socket_bound_to_interface(&tokio_stream, &fresh_verify)
                .map_err(map_io_err)?;
        }

        if let Some(ref g) = guard {
            g.check_alive_async().await?;
        }

        Ok(Box::new(OsTransportStream {
            inner: tokio_stream,
            guard: guard.map(Arc::new),
        }))
    }

    async fn bind_raw_udp(
        &self,
        bind_port: u16,
        bound_if_name: Option<&str>,
        family: SocketFamily,
    ) -> Result<Box<dyn TransportDatagram>, NetError> {
        let domain = match family {
            SocketFamily::Ipv4 => Domain::IPV4,
            SocketFamily::Ipv6 => Domain::IPV6,
        };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).map_err(map_io_err)?;
        sock.set_nonblocking(true).map_err(map_io_err)?;
        if domain == Domain::IPV6 {
            sock.set_only_v6(true).map_err(map_io_err)?;
        }

        let refreshed_if = if let Some(if_name) = bound_if_name {
            let bound_if = self.fresh_iface_by_name_async(if_name).await?;
            let _ = bt_sys::bind_socket_to_interface_source(&sock, &bound_if, family, bind_port)
                .map_err(map_io_err)?;
            Some(bound_if)
        } else {
            let unspec = match family {
                SocketFamily::Ipv4 => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), bind_port),
                SocketFamily::Ipv6 => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), bind_port),
            };
            sock.bind(&unspec.into()).map_err(map_io_err)?;
            None
        };

        let std_udp: std::net::UdpSocket = sock.into();
        let probe_udp = std_udp.try_clone().ok();
        let tokio_udp = tokio::net::UdpSocket::from_std(std_udp).map_err(map_io_err)?;
        let guard = if let Some(ref bound_if) = refreshed_if {
            let fresh_verify = self.fresh_iface_by_name_async(&bound_if.name).await?;
            if !fresh_verify.is_up || fresh_verify.index != bound_if.index {
                return Err(NetError::KillSwitchEngaged {
                    interface: bound_if.name.clone(),
                });
            }
            let verified = bt_sys::verify_socket_bound_to_interface(&tokio_udp, &fresh_verify)
                .map_err(map_io_err)?;
            let reg = self
                .registry_for_async(&bound_if.name, Some(bound_if.index))
                .await;
            let probe: Option<SocketBindingProbe> = probe_udp.map(|sock_handle| {
                Box::new(move |iface: &OsInterfaceInfo| {
                    bt_sys::verify_socket_bound_to_interface(&sock_handle, iface).is_ok()
                }) as SocketBindingProbe
            });
            Some(
                reg.register_socket_with_probe_async(fresh_verify, verified.ip(), None, probe)
                    .await?,
            )
        } else {
            None
        };

        Ok(Box::new(OsTransportDatagram {
            inner: tokio_udp,
            guard,
            first_send_verified: AtomicBool::new(false),
            clock: Arc::clone(&self.clock),
            last_verified_ms: AtomicU64::new(self.clock.now_ms()),
        }))
    }

    async fn query_dot_qtype(
        &self,
        pool_key: &DnsPoolKey,
        ep: &DotEndpoint,
        dot_tls: &StrictTlsConfig,
        iface_name: Option<&str>,
        host: &str,
        qtype: u16,
    ) -> Result<DecodedDnsResponse, DnsError> {
        let tx_id = random_dns_tx_id()?;
        let pool_gen = self.dns_pool.generation();
        let fut = async {
            let mut pooled = self.dns_pool.checkout(pool_key);
            let attempts = if pooled.is_some() { 2_u8 } else { 1_u8 };
            let mut err_out = None;
            for attempt in 0..attempts {
                let from_pool = pooled.is_some();
                let mut tls_stream = if let Some(existing) = pooled.take() {
                    existing
                } else {
                    let stream = self
                        .connect_raw_bound(ep.connect_addr, iface_name)
                        .await
                        .map_err(map_net_to_dns_err)?;
                    RustlsTransportStream::connect(stream, dot_tls, &ep.tls_server_name)
                        .await
                        .map_err(map_net_to_dns_err)?
                };
                match exchange_dot_query_on_stream_with_ttl(&mut tls_stream, tx_id, host, qtype)
                    .await
                {
                    Ok(decoded) => {
                        if self.dns_pool.generation() == pool_gen {
                            self.dns_pool.checkin_for_generation(
                                pool_key.clone(),
                                tls_stream,
                                pool_gen,
                            );
                        } else {
                            let _ = tls_stream.shutdown().await;
                        }
                        return Ok(decoded);
                    }
                    Err(err) => {
                        let _ = tls_stream.shutdown().await;
                        if from_pool
                            && attempt.saturating_add(1) < attempts
                            && is_retryable_pooled_dns_err(&err)
                        {
                            continue;
                        }
                        err_out = Some(err);
                        break;
                    }
                }
            }
            Err(err_out.unwrap_or(DnsError::NoRecords))
        };
        tokio::select! {
            _ = self.clock.sleep_ms(self.dns_timeout_ms) => Err(DnsError::Timeout),
            r = fut => r,
        }
    }

    async fn query_doh_qtype(
        &self,
        pool_key: &DnsPoolKey,
        ep: &DohEndpoint,
        iface_name: Option<&str>,
        host: &str,
        qtype: u16,
    ) -> Result<DecodedDnsResponse, DnsError> {
        let tx_id = random_dns_tx_id()?;
        let pool_gen = self.dns_pool.generation();
        let fut = async {
            let mut pooled = self.dns_pool.checkout(pool_key);
            let attempts = if pooled.is_some() { 2_u8 } else { 1_u8 };
            let mut err_out = None;
            for attempt in 0..attempts {
                let from_pool = pooled.is_some();
                let mut tls_stream = if let Some(existing) = pooled.take() {
                    existing
                } else {
                    let stream = self
                        .connect_raw_bound(ep.connect_addr, iface_name)
                        .await
                        .map_err(map_net_to_dns_err)?;
                    RustlsTransportStream::connect(stream, &self.tls, &ep.tls_server_name)
                        .await
                        .map_err(map_net_to_dns_err)?
                };
                match exchange_doh_query_on_stream_with_ttl(
                    &mut tls_stream,
                    ep,
                    tx_id,
                    host,
                    qtype,
                    true,
                )
                .await
                {
                    Ok((decoded, keep_alive)) => {
                        if keep_alive && self.dns_pool.generation() == pool_gen {
                            self.dns_pool.checkin_for_generation(
                                pool_key.clone(),
                                tls_stream,
                                pool_gen,
                            );
                        } else {
                            let _ = tls_stream.shutdown().await;
                        }
                        return Ok(decoded);
                    }
                    Err(err) => {
                        let _ = tls_stream.shutdown().await;
                        if from_pool
                            && attempt.saturating_add(1) < attempts
                            && is_retryable_pooled_dns_err(&err)
                        {
                            continue;
                        }
                        err_out = Some(err);
                        break;
                    }
                }
            }
            Err(err_out.unwrap_or(DnsError::NoRecords))
        };
        tokio::select! {
            _ = self.clock.sleep_ms(self.dns_timeout_ms) => Err(DnsError::Timeout),
            r = fut => r,
        }
    }

    async fn resolve_with_dns_policy(
        &self,
        dns_policy: &DnsPolicy,
        host: &str,
        requested_family: AddressFamilyPolicy,
        iface_ctx: Option<(&OsInterfaceInfo, bool, bool)>,
    ) -> Result<Vec<IpAddr>, DnsError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(DnsError::CompartmentClosed);
        }

        let (allow_v4, allow_v6) = if let Some((_, v4, v6)) = iface_ctx {
            (v4, v6)
        } else {
            (
                requested_family != AddressFamilyPolicy::Ipv6Only,
                requested_family != AddressFamilyPolicy::Ipv4Only,
            )
        };

        if let Some(res) = try_resolve_ip_literal(host, requested_family) {
            let ips = res?;
            for ip in &ips {
                if matches!(ip, IpAddr::V6(_)) && !allow_v6 {
                    return Err(DnsError::LeakBlockedByPolicy(
                        "IPv6 address suppressed on IPv4-only interface".to_owned(),
                    ));
                }
                if matches!(ip, IpAddr::V4(_)) && !allow_v4 {
                    return Err(DnsError::LeakBlockedByPolicy(
                        "IPv4 address suppressed on IPv6-only interface".to_owned(),
                    ));
                }
            }
            return Ok(ips);
        }

        let filtered_bootstrap: BTreeMap<String, Vec<IpAddr>> = self
            .bootstrap_hosts
            .iter()
            .map(|(k, ips)| {
                let keep = ips
                    .iter()
                    .copied()
                    .filter(|ip| (ip.is_ipv4() && allow_v4) || (ip.is_ipv6() && allow_v6))
                    .collect();
                (k.clone(), keep)
            })
            .collect();

        match dns_policy {
            DnsPolicy::ProxyRemoteOnly => Err(DnsError::LeakBlockedByPolicy(
                "local DNS lookup blocked under ProxyRemoteOnly policy".to_owned(),
            )),
            DnsPolicy::BoundDoT { endpoints } => {
                let qtypes = qtypes_for_family(requested_family, allow_v4, allow_v6);
                if qtypes.is_empty() {
                    return Err(DnsError::LeakBlockedByPolicy(
                        "requested address family suppressed by compartment".to_owned(),
                    ));
                }
                let cache_key = self.dns_cache_key(
                    "dot",
                    iface_ctx,
                    host,
                    requested_family,
                    allow_v4,
                    allow_v6,
                );
                if let Some(cached) = self.lookup_dns_cache(&cache_key) {
                    return Ok(cached);
                }
                let iface_name = iface_ctx.map(|(i, _, _)| i.name.as_str());
                let compartment_tag = compartment_identity_tag(&self.policy);
                let dot_tls = self.tls.for_dot();
                let mut results = Vec::new();
                let mut min_ttl_secs: Option<u32> = None;
                let mut last_err: Option<DnsError> = None;

                for raw_ep in endpoints {
                    let ep = parse_dot_endpoint(raw_ep, &filtered_bootstrap)?;
                    if ep.connect_addr.is_ipv6() && !allow_v6 {
                        continue;
                    }
                    if ep.connect_addr.is_ipv4() && !allow_v4 {
                        continue;
                    }
                    let pool_key = DnsPoolKey {
                        is_doh: false,
                        compartment_tag: compartment_tag.clone(),
                        connect_addr: ep.connect_addr,
                        tls_server_name: ep.tls_server_name.clone(),
                    };
                    let outcomes: [Option<Result<DecodedDnsResponse, DnsError>>; 2] =
                        match qtypes.as_slice() {
                            [q0, q1] => {
                                let (r0, r1) = tokio::join!(
                                    self.query_dot_qtype(
                                        &pool_key, &ep, &dot_tls, iface_name, host, *q0
                                    ),
                                    self.query_dot_qtype(
                                        &pool_key, &ep, &dot_tls, iface_name, host, *q1
                                    ),
                                );
                                [Some(r0), Some(r1)]
                            }
                            [q0] => [
                                Some(
                                    self.query_dot_qtype(
                                        &pool_key, &ep, &dot_tls, iface_name, host, *q0,
                                    )
                                    .await,
                                ),
                                None,
                            ],
                            _ => [None, None],
                        };
                    for res in outcomes.into_iter().flatten() {
                        match res {
                            Ok(decoded) => {
                                if let Some(ttl) = decoded.min_ttl_secs {
                                    min_ttl_secs = Some(min_ttl_secs.map_or(ttl, |c| c.min(ttl)));
                                }
                                for ip in decoded.addrs {
                                    if !results.contains(&ip) {
                                        results.push(ip);
                                    }
                                }
                            }
                            Err(err) => last_err = Some(err),
                        }
                    }
                    if !results.is_empty() {
                        self.store_dns_cache(cache_key, results.clone(), min_ttl_secs);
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
                let qtypes = qtypes_for_family(requested_family, allow_v4, allow_v6);
                if qtypes.is_empty() {
                    return Err(DnsError::LeakBlockedByPolicy(
                        "requested address family suppressed by compartment".to_owned(),
                    ));
                }
                let cache_key = self.dns_cache_key(
                    "doh",
                    iface_ctx,
                    host,
                    requested_family,
                    allow_v4,
                    allow_v6,
                );
                if let Some(cached) = self.lookup_dns_cache(&cache_key) {
                    return Ok(cached);
                }
                let iface_name = iface_ctx.map(|(i, _, _)| i.name.as_str());
                let compartment_tag = compartment_identity_tag(&self.policy);
                let mut results = Vec::new();
                let mut min_ttl_secs: Option<u32> = None;
                let mut last_err: Option<DnsError> = None;

                for raw_ep in endpoints {
                    let ep = parse_doh_endpoint(raw_ep, &filtered_bootstrap)?;
                    if ep.connect_addr.is_ipv6() && !allow_v6 {
                        continue;
                    }
                    if ep.connect_addr.is_ipv4() && !allow_v4 {
                        continue;
                    }
                    let pool_key = DnsPoolKey {
                        is_doh: true,
                        compartment_tag: compartment_tag.clone(),
                        connect_addr: ep.connect_addr,
                        tls_server_name: ep.tls_server_name.clone(),
                    };
                    let outcomes: [Option<Result<DecodedDnsResponse, DnsError>>; 2] =
                        match qtypes.as_slice() {
                            [q0, q1] => {
                                let (r0, r1) = tokio::join!(
                                    self.query_doh_qtype(&pool_key, &ep, iface_name, host, *q0),
                                    self.query_doh_qtype(&pool_key, &ep, iface_name, host, *q1),
                                );
                                [Some(r0), Some(r1)]
                            }
                            [q0] => [
                                Some(
                                    self.query_doh_qtype(&pool_key, &ep, iface_name, host, *q0)
                                        .await,
                                ),
                                None,
                            ],
                            _ => [None, None],
                        };
                    for res in outcomes.into_iter().flatten() {
                        match res {
                            Ok(decoded) => {
                                if let Some(ttl) = decoded.min_ttl_secs {
                                    min_ttl_secs = Some(min_ttl_secs.map_or(ttl, |c| c.min(ttl)));
                                }
                                for ip in decoded.addrs {
                                    if !results.contains(&ip) {
                                        results.push(ip);
                                    }
                                }
                            }
                            Err(err) => last_err = Some(err),
                        }
                    }
                    if !results.is_empty() {
                        self.store_dns_cache(cache_key, results.clone(), min_ttl_secs);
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
                let Some((iface, _, _)) = iface_ctx else {
                    if let Some(ips) = self.bootstrap_hosts.get(host) {
                        return filter_bootstrap_ips_for_family(ips, allow_v4, allow_v6);
                    }
                    return Err(DnsError::LeakBlockedByPolicy(
                        "InterfaceDnsOnly requires a bound interface with configured DNS servers"
                            .to_owned(),
                    ));
                };
                if iface.dns_servers.is_empty() {
                    if let Some(ips) = self.bootstrap_hosts.get(host) {
                        return filter_bootstrap_ips_for_family(ips, allow_v4, allow_v6);
                    }
                    return Err(DnsError::LeakBlockedByPolicy(format!(
                        "interface '{}' has no scoped DNS servers configured",
                        iface.name
                    )));
                }
                let cache_key =
                    self.dns_cache_key("if", iface_ctx, host, requested_family, allow_v4, allow_v6);
                if let Some(cached) = self.lookup_dns_cache(&cache_key) {
                    return Ok(cached);
                }
                let qtypes = qtypes_for_family(requested_family, allow_v4, allow_v6);
                let mut results = Vec::new();
                let mut min_ttl_secs: Option<u32> = None;
                let mut last_err: Option<DnsError> = None;
                for &server_ip in &iface.dns_servers {
                    let family = match server_ip {
                        IpAddr::V4(_) if allow_v4 => SocketFamily::Ipv4,
                        IpAddr::V6(_) if allow_v6 => SocketFamily::Ipv6,
                        _ => continue,
                    };
                    let sock = self
                        .bind_raw_udp(0, Some(&iface.name), family)
                        .await
                        .map_err(map_net_to_dns_err)?;
                    let server_addr = SocketAddr::new(server_ip, 53);
                    let server_ep = TargetEndpoint::SocketAddr(server_addr);
                    let mut timed_out = false;
                    for &qtype in &qtypes {
                        let tx_id = random_dns_tx_id()?;
                        let query = encode_dns_query(tx_id, host, qtype)?;
                        let _ = sock
                            .send_to(&query, &server_ep)
                            .await
                            .map_err(map_net_to_dns_err)?;
                        let deadline = self.clock.now_ms().saturating_add(self.dns_timeout_ms);
                        let mut buf = [0_u8; 4096];
                        loop {
                            if self.clock.now_ms() >= deadline {
                                last_err = Some(DnsError::Timeout);
                                timed_out = true;
                                break;
                            }
                            let (n, src) = tokio::select! {
                                _ = self.clock.sleep_until_ms(deadline) => {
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
                            match decode_dns_response_for_query_with_ttl(tx_id, host, qtype, pkt) {
                                Ok(decoded) => {
                                    if let Some(ttl) = decoded.min_ttl_secs {
                                        min_ttl_secs =
                                            Some(min_ttl_secs.map_or(ttl, |c| c.min(ttl)));
                                    }
                                    for ip in decoded.addrs {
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
                        self.store_dns_cache(cache_key, results.clone(), min_ttl_secs);
                        return Ok(results);
                    }
                }
                if let Some(err) = last_err {
                    Err(err)
                } else {
                    Err(DnsError::NoRecords)
                }
            }
        }
    }
}

fn evaluate_bound_interface_families(
    if_name: &str,
    iface: OsInterfaceInfo,
    family: AddressFamilyPolicy,
    suppress_v6_if_v4_only: bool,
) -> Result<(OsInterfaceInfo, bool, bool), NetError> {
    let has_v4 = !iface.ipv4_addrs.is_empty();
    // SECURITY: Link-local `fe80::/10` is OS-assigned on IPv4-only interfaces and must not count as routable IPv6.
    let has_v6 = iface.ipv6_addrs.iter().copied().any(is_routable_v6);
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
        if family == AddressFamilyPolicy::Ipv6Only && suppress_v6_if_v4_only && has_v4 && !has_v6 {
            return Err(NetError::AddressFamilySuppressed { family: "ipv6" });
        }
        if family == AddressFamilyPolicy::Ipv4Only && !has_v4 && has_v6 {
            return Err(NetError::AddressFamilySuppressed { family: "ipv4" });
        }
        return Err(NetError::KillSwitchEngaged {
            interface: if_name.to_owned(),
        });
    }

    Ok((iface, allow_v4, allow_v6))
}

/// Bound DNS resolver attached to a [`NetworkCompartment`].
pub struct CompartmentDnsResolver {
    core: Arc<CompartmentSocketCore>,
}

impl DnsResolver for CompartmentDnsResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        family: AddressFamilyPolicy,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, DnsError>> {
        Box::pin(async move {
            match &self.core.policy {
                CompartmentPolicy::Unconfigured => Err(DnsError::LeakBlockedByPolicy(
                    "network compartment is not configured".to_owned(),
                )),
                CompartmentPolicy::I2pSam { .. } => Err(DnsError::LeakBlockedByPolicy(
                    "I2P SAM compartment prohibits clearnet DNS lookups".to_owned(),
                )),
                CompartmentPolicy::Proxy {
                    proxy_hostnames: true,
                    ..
                } => Err(DnsError::LeakBlockedByPolicy(
                    "direct target DNS blocked under Proxy with proxy_hostnames=true".to_owned(),
                )),
                CompartmentPolicy::Proxy {
                    proxy_hostnames: false,
                    bind_interface,
                    ..
                } => {
                    if let Some(res) = try_resolve_ip_literal(host, family) {
                        return res;
                    }
                    if let Some(if_name) = bind_interface {
                        let (iface, v4, v6) = self
                            .core
                            .resolve_bound_interface_async(if_name, family, true)
                            .await
                            .map_err(map_net_to_dns_err)?;
                        self.core
                            .resolve_with_dns_policy(
                                &DnsPolicy::InterfaceDnsOnly,
                                host,
                                family,
                                Some((&iface, v4, v6)),
                            )
                            .await
                    } else if let Some(ips) = self.core.bootstrap_hosts.get(host) {
                        let allow_v4 = family != AddressFamilyPolicy::Ipv6Only;
                        let allow_v6 = family != AddressFamilyPolicy::Ipv4Only;
                        filter_bootstrap_ips_for_family(ips, allow_v4, allow_v6)
                    } else {
                        Err(DnsError::LeakBlockedByPolicy(
                            "proxy DNS requires proxy_hostnames=true or bound interface".to_owned(),
                        ))
                    }
                }
                CompartmentPolicy::VpnInterface {
                    if_name,
                    address_family,
                    suppress_v6_if_v4_only,
                    dns_policy,
                    ..
                } => {
                    if let Err(err) = reject_disabled_kill_switch(&self.core.policy) {
                        return Err(map_net_to_dns_err(err));
                    }
                    let effective_family =
                        combine_family_policy(*address_family, family).map_err(|_| {
                            DnsError::LeakBlockedByPolicy(
                                "requested DNS address family rejected by compartment policy"
                                    .to_owned(),
                            )
                        })?;
                    let (iface, v4, v6) = self
                        .core
                        .resolve_bound_interface_async(
                            if_name,
                            effective_family,
                            *suppress_v6_if_v4_only,
                        )
                        .await
                        .map_err(map_net_to_dns_err)?;
                    if effective_family == AddressFamilyPolicy::Ipv6Only && !v6 {
                        return Err(DnsError::LeakBlockedByPolicy(
                            "IPv6 DNS resolution suppressed on IPv4-only VPN interface".to_owned(),
                        ));
                    }
                    self.core
                        .resolve_with_dns_policy(
                            dns_policy,
                            host,
                            effective_family,
                            Some((&iface, v4, v6)),
                        )
                        .await
                }
                CompartmentPolicy::Clearnet { dns_policy } => {
                    if matches!(dns_policy, DnsPolicy::InterfaceDnsOnly) {
                        self.core.resolve_clearnet_interface_dns(host, family).await
                    } else {
                        self.core
                            .resolve_with_dns_policy(dns_policy, host, family, None)
                            .await
                    }
                }
            }
        })
    }
}

/// Fail-closed OS [`NetTransport`] enforcing `VpnInterface`, `Proxy`, `I2pSam`, and `Clearnet` policies.
pub struct NetworkCompartment {
    core: Arc<CompartmentSocketCore>,
    dns: CompartmentDnsResolver,
}

impl NetworkCompartment {
    /// Creates a new [`NetworkCompartment`] from [`NetworkCompartmentConfig`].
    #[must_use]
    pub fn new(config: NetworkCompartmentConfig) -> Self {
        let (compartment_epoch_tx, compartment_epoch_rx) = watch::channel(0_u64);
        let core = Arc::new(CompartmentSocketCore {
            policy: config.policy,
            tls: config.tls,
            interfaces: config.interface_provider,
            bootstrap_hosts: config.bootstrap_hosts,
            clock: config.clock,
            connect_timeout_ms: config.connect_timeout_ms,
            dns_timeout_ms: config.dns_timeout_ms,
            closed: Arc::new(AtomicBool::new(false)),
            close_notify: Arc::new(Notify::new()),
            registries: Mutex::new(BTreeMap::new()),
            allow_cross_host_udp_relay: AtomicBool::new(false),
            dns_pool: Arc::new(PersistentDnsPool::default()),
            dns_cache: Mutex::new(DnsRecordCache::default()),
            compartment_epoch_tx: Arc::new(compartment_epoch_tx),
            _compartment_epoch_rx: compartment_epoch_rx,
            global_watcher_started: AtomicBool::new(false),
        });
        let dns = CompartmentDnsResolver {
            core: Arc::clone(&core),
        };
        Self { core, dns }
    }

    /// Configures whether SOCKS5 `UDP ASSOCIATE` permits a cross-host `BND.ADDR`
    /// differing from the proxy TCP peer IP (`false` by default per `[M3]`).
    pub fn set_allow_cross_host_udp_relay(&self, allow: bool) {
        self.core
            .allow_cross_host_udp_relay
            .store(allow, Ordering::Release);
    }

    /// Builder variant enabling or disabling cross-host SOCKS5 UDP relay (`false` by default).
    #[must_use]
    pub fn with_allow_cross_host_udp_relay(self, allow: bool) -> Self {
        self.set_allow_cross_host_udp_relay(allow);
        self
    }

    /// Creates a Clearnet [`NetworkCompartment`] for explicit local/LAN TLS client operations.
    pub fn clearnet_client(tls: StrictTlsConfig) -> Result<Self, NetError> {
        let provider = Arc::new(OsInterfaceProvider::new()?);
        Ok(Self::new(NetworkCompartmentConfig {
            policy: CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            tls,
            interface_provider: provider,
            bootstrap_hosts: BTreeMap::new(),
            clock: Arc::new(SystemClock::new()),
            connect_timeout_ms: DEFAULT_CONNECT_TIMEOUT_MS,
            dns_timeout_ms: DEFAULT_DNS_TIMEOUT_MS,
        }))
    }

    /// Binds an explicit non-wildcard LAN TCP listener strictly on `bind_addr`
    /// (`never 0.0.0.0 / ::`, `never VpnInterface / Proxy / I2pSam`).
    pub fn listen_tcp_explicit(
        &self,
        bind_addr: SocketAddr,
    ) -> Result<Box<dyn TransportListener>, NetError> {
        if self.core.closed.load(Ordering::Acquire) {
            return Err(NetError::CompartmentClosed {
                reason: "compartment closed".to_owned(),
            });
        }
        if !matches!(self.core.policy, CompartmentPolicy::Clearnet { .. }) {
            return Err(NetError::PolicyRejected(
                "explicit LAN TCP listener cannot bind inside VPN/Proxy/I2P compartment".to_owned(),
            ));
        }
        validate_explicit_lan_bind_addr(bind_addr, &[])?;
        bind_os_tcp_listener_explicit(bind_addr)
    }

    /// Drops any pooled persistent DoH/DoT TLS streams held by this compartment.
    pub fn clear_dns_pool(&self) {
        self.core.dns_pool.clear();
        self.core
            .dns_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    /// Returns the number of idle persistent DoH/DoT TLS streams currently pooled.
    #[must_use]
    pub fn dns_pool_idle_count(&self) -> usize {
        self.core.dns_pool.idle_count()
    }

    /// Subscribes to monotonic compartment epoch increments triggered by route-table,
    /// interface kill-switch, or compartment shutdown transitions relevant to this compartment.
    #[must_use]
    pub fn subscribe_compartment_epoch(&self) -> Option<watch::Receiver<u64>> {
        match &self.core.policy {
            CompartmentPolicy::I2pSam { .. } | CompartmentPolicy::Unconfigured => None,
            CompartmentPolicy::VpnInterface { if_name, .. } => {
                let rx = self.core.compartment_epoch_tx.subscribe();
                self.core.registry_for(if_name).ensure_watcher_started();
                Some(rx)
            }
            CompartmentPolicy::Proxy {
                bind_interface: Some(if_name),
                ..
            } => {
                let rx = self.core.compartment_epoch_tx.subscribe();
                self.core.registry_for(if_name).ensure_watcher_started();
                Some(rx)
            }
            CompartmentPolicy::Clearnet { .. }
            | CompartmentPolicy::Proxy {
                bind_interface: None,
                ..
            } => {
                let rx = self.core.compartment_epoch_tx.subscribe();
                self.core.ensure_global_watcher_started();
                Some(rx)
            }
        }
    }

    /// Shuts down this compartment, actively tearing down all bound sockets and waking all pending operations.
    pub fn close(&self) {
        let was_closed = self.core.closed.swap(true, Ordering::AcqRel);
        self.core.dns_pool.clear();
        self.core
            .dns_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.core.close_notify.notify_waiters();
        if !was_closed {
            bump_compartment_epoch_sender(&self.core.compartment_epoch_tx);
        }
        let regs: Vec<Arc<KillSwitchRegistry>> = self
            .core
            .registries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        for reg in regs {
            reg.reconcile_and_teardown();
        }
    }

    /// Returns `true` if UDP transports (`bind_udp`, UDP trackers, uTP) are permitted.
    #[must_use]
    pub fn supports_udp(&self) -> bool {
        if reject_disabled_kill_switch(&self.core.policy).is_err() {
            return false;
        }
        match &self.core.policy {
            CompartmentPolicy::VpnInterface { .. } | CompartmentPolicy::Clearnet { .. } => true,
            CompartmentPolicy::Proxy {
                kind: ProxyKind::Socks5,
                udp_mode: ProxyUdpMode::Socks5UdpAssociate,
                ..
            } => true,
            CompartmentPolicy::Proxy { .. }
            | CompartmentPolicy::I2pSam { .. }
            | CompartmentPolicy::Unconfigured => false,
        }
    }

    /// Returns `true` if inbound TCP listening (`listen_tcp`) is permitted.
    #[must_use]
    pub fn supports_listen(&self) -> bool {
        matches!(
            self.core.policy,
            CompartmentPolicy::VpnInterface { .. } | CompartmentPolicy::Clearnet { .. }
        )
    }

    /// Returns `true` if DHT is permitted in this compartment.
    #[must_use]
    pub fn supports_dht(&self) -> bool {
        self.supports_udp()
    }

    /// Returns `true` if Local Service Discovery (LAN multicast) is permitted.
    #[must_use]
    pub fn supports_lsd(&self) -> bool {
        matches!(self.core.policy, CompartmentPolicy::Clearnet { .. })
    }

    /// Returns `true` if UPnP / NAT-PMP / PCP port forwarding is permitted.
    #[must_use]
    pub fn supports_upnp(&self) -> bool {
        matches!(self.core.policy, CompartmentPolicy::Clearnet { .. })
    }

    /// Confirms on Linux that the current network namespace exposes at most
    /// loopback (`lo`) plus the configured compartment interface.
    pub fn verify_netns_isolation(&self) -> Result<(), NetError> {
        let target_if = match &self.core.policy {
            CompartmentPolicy::VpnInterface { if_name, .. }
            | CompartmentPolicy::Proxy {
                bind_interface: Some(if_name),
                ..
            } => if_name.as_str(),
            CompartmentPolicy::Proxy {
                bind_interface: None,
                ..
            }
            | CompartmentPolicy::Clearnet { .. }
            | CompartmentPolicy::I2pSam { .. }
            | CompartmentPolicy::Unconfigured => return Ok(()),
        };
        let snapshot = self.core.interfaces.snapshot();
        bt_sys::verify_linux_netns_isolated(target_if, &snapshot).map_err(|err| {
            NetError::PolicyRejected(format!("network namespace isolation check failed: {err}"))
        })
    }

    async fn resolve_proxy_addr(
        &self,
        host: &str,
        port: u16,
        bind_iface: Option<&OsInterfaceInfo>,
    ) -> Result<Vec<SocketAddr>, NetError> {
        let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        if let Some(ips) = self.core.bootstrap_hosts.get(trimmed) {
            let (allow_v4, allow_v6) = if let Some(iface) = bind_iface {
                (
                    !iface.ipv4_addrs.is_empty(),
                    iface.ipv6_addrs.iter().copied().any(is_routable_v6),
                )
            } else {
                (true, true)
            };
            let filtered: Vec<SocketAddr> = ips
                .iter()
                .copied()
                .filter(|ip| (ip.is_ipv4() && allow_v4) || (ip.is_ipv6() && allow_v6))
                .map(|ip| SocketAddr::new(ip, port))
                .collect();
            if filtered.is_empty() {
                return Err(NetError::AddressFamilySuppressed {
                    family: if allow_v4 && !allow_v6 {
                        "ipv6"
                    } else {
                        "ipv4"
                    },
                });
            }
            return Ok(filtered);
        }
        if let Some(iface) = bind_iface
            && !iface.dns_servers.is_empty()
        {
            let has_v4 = !iface.ipv4_addrs.is_empty();
            let has_v6 = iface.ipv6_addrs.iter().copied().any(is_routable_v6);
            let ips = self
                .core
                .resolve_with_dns_policy(
                    &DnsPolicy::InterfaceDnsOnly,
                    trimmed,
                    AddressFamilyPolicy::AutoFromInterface,
                    Some((iface, has_v4, has_v6)),
                )
                .await
                .map_err(|_| NetError::ProxyUnreachable(format!("unresolvable proxy '{host}'")))?;
            return Ok(ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect());
        }
        Err(NetError::ProxyUnreachable(format!(
            "proxy host '{host}' could not be resolved without ambient OS DNS"
        )))
    }
}

impl NetTransport for NetworkCompartment {
    fn policy(&self) -> &CompartmentPolicy {
        &self.core.policy
    }

    fn is_compartment_ready(&self) -> bool {
        if self.core.closed.load(Ordering::Acquire) {
            return false;
        }
        match &self.core.policy {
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
                        .core
                        .resolve_bound_interface(if_name, *address_family, *suppress_v6_if_v4_only)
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
                    self.core
                        .resolve_bound_interface(
                            if_name,
                            AddressFamilyPolicy::AutoFromInterface,
                            true,
                        )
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
            if self.core.closed.load(Ordering::Acquire) {
                return Err(NetError::CompartmentClosed {
                    reason: "compartment closed".to_owned(),
                });
            }
            match &self.core.policy {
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
                    let (_iface, allow_v4, allow_v6) = self
                        .core
                        .resolve_bound_interface_async(
                            if_name,
                            *address_family,
                            *suppress_v6_if_v4_only,
                        )
                        .await?;
                    let addrs = resolve_target_for_compartment(
                        &target,
                        &self.dns,
                        *address_family,
                        allow_v4,
                        allow_v6,
                        *suppress_v6_if_v4_only,
                    )
                    .await?;
                    let sub_timeout_ms =
                        per_target_connect_timeout_ms(self.core.connect_timeout_ms, addrs.len());
                    let mut last_err = None;
                    for addr in addrs {
                        let (_, cur_v4, cur_v6) = self
                            .core
                            .resolve_bound_interface_async(
                                if_name,
                                *address_family,
                                *suppress_v6_if_v4_only,
                            )
                            .await?;
                        if addr.is_ipv6() && !cur_v6 {
                            last_err = Some(NetError::AddressFamilySuppressed { family: "ipv6" });
                            continue;
                        }
                        if addr.is_ipv4() && !cur_v4 {
                            last_err = Some(NetError::AddressFamilySuppressed { family: "ipv4" });
                            continue;
                        }
                        match self
                            .core
                            .connect_raw_bound_with_timeout(
                                addr,
                                Some(if_name.as_str()),
                                sub_timeout_ms,
                            )
                            .await
                        {
                            Ok(s) => return Ok(s),
                            Err(e) => last_err = Some(e),
                        }
                    }
                    Err(last_err.unwrap_or(NetError::KillSwitchEngaged {
                        interface: if_name.clone(),
                    }))
                }
                CompartmentPolicy::Clearnet { .. } => {
                    let addrs = resolve_target_for_compartment(
                        &target,
                        &self.dns,
                        AddressFamilyPolicy::AutoFromInterface,
                        true,
                        true,
                        false,
                    )
                    .await?;
                    let sub_timeout_ms =
                        per_target_connect_timeout_ms(self.core.connect_timeout_ms, addrs.len());
                    let mut last_err = None;
                    for addr in addrs {
                        match self
                            .core
                            .connect_raw_bound_with_timeout(addr, None, sub_timeout_ms)
                            .await
                        {
                            Ok(s) => return Ok(s),
                            Err(e) => last_err = Some(e),
                        }
                    }
                    Err(last_err.unwrap_or_else(|| {
                        NetError::InvalidEndpoint("no resolved clearnet addresses".to_owned())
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
                    let bound_if = if let Some(if_name) = bind_interface {
                        let (iface, _, _) = self
                            .core
                            .resolve_bound_interface_async(
                                if_name,
                                AddressFamilyPolicy::AutoFromInterface,
                                true,
                            )
                            .await?;
                        Some(iface)
                    } else {
                        None
                    };

                    if !*proxy_hostnames && target_as_literal_socket_addr(&target).is_none() {
                        return Err(NetError::PolicyRejected(
                            "hostname connection blocked when proxy_hostnames=false".to_owned(),
                        ));
                    }

                    let proxy_addrs = self
                        .resolve_proxy_addr(host, *port, bound_if.as_ref())
                        .await?;
                    let sub_timeout_ms = per_target_connect_timeout_ms(
                        self.core.connect_timeout_ms,
                        proxy_addrs.len(),
                    );
                    let mut last_err = None;
                    for proxy_addr in proxy_addrs {
                        if let Some(if_name) = bind_interface {
                            let _ = self
                                .core
                                .resolve_bound_interface_async(
                                    if_name,
                                    AddressFamilyPolicy::AutoFromInterface,
                                    true,
                                )
                                .await?;
                        }
                        let mut stream = match self
                            .core
                            .connect_raw_bound_with_timeout(
                                proxy_addr,
                                bind_interface.as_deref(),
                                sub_timeout_ms,
                            )
                            .await
                        {
                            Ok(s) => s,
                            Err(err) => {
                                last_err = Some(NetError::ProxyUnreachable(err.to_string()));
                                continue;
                            }
                        };
                        match kind {
                            ProxyKind::Socks5 => {
                                tokio::select! {
                                    _ = self.core.clock.sleep_ms(self.core.connect_timeout_ms) => {
                                        return Err(NetError::TimedOut);
                                    }
                                    res = socks5_handshake_connect(
                                        &mut *stream,
                                        auth.as_ref(),
                                        &target,
                                        *proxy_hostnames,
                                        proxy_addr.ip(),
                                        host,
                                    ) => { let _ = res?; }
                                }
                                return Ok(stream);
                            }
                            ProxyKind::HttpConnect => {
                                let tun = tokio::select! {
                                    _ = self.core.clock.sleep_ms(self.core.connect_timeout_ms) => {
                                        return Err(NetError::TimedOut);
                                    }
                                    res = http_connect_handshake(
                                        stream,
                                        auth.as_ref(),
                                        &target,
                                        *proxy_hostnames,
                                    ) => res?,
                                };
                                return Ok(Box::new(tun));
                            }
                        }
                    }
                    Err(last_err.unwrap_or_else(|| {
                        NetError::ProxyUnreachable(format!("unable to reach proxy {host}:{port}"))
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
            if self.core.closed.load(Ordering::Acquire) {
                return Err(NetError::CompartmentClosed {
                    reason: "compartment closed".to_owned(),
                });
            }
            match &self.core.policy {
                CompartmentPolicy::Proxy { .. }
                | CompartmentPolicy::I2pSam { .. }
                | CompartmentPolicy::Unconfigured => Err(NetError::PolicyRejected(
                    "inbound TCP listening suppressed by compartment policy".to_owned(),
                )),
                CompartmentPolicy::VpnInterface {
                    if_name,
                    address_family,
                    suppress_v6_if_v4_only,
                    ..
                } => {
                    let (iface, allow_v4, allow_v6) = self
                        .core
                        .resolve_bound_interface_async(
                            if_name,
                            *address_family,
                            *suppress_v6_if_v4_only,
                        )
                        .await?;
                    let family = select_bind_family(*address_family, allow_v4, allow_v6)?;
                    bind_os_tcp_listener_async(bind_port, Some(iface), family, &self.core).await
                }
                CompartmentPolicy::Clearnet { .. } => {
                    bind_os_tcp_listener_async(bind_port, None, SocketFamily::Ipv4, &self.core)
                        .await
                }
            }
        })
    }

    fn bind_udp(
        &self,
        bind_port: u16,
    ) -> BoxFuture<'_, Result<Box<dyn TransportDatagram>, NetError>> {
        Box::pin(async move {
            if self.core.closed.load(Ordering::Acquire) {
                return Err(NetError::CompartmentClosed {
                    reason: "compartment closed".to_owned(),
                });
            }
            match &self.core.policy {
                CompartmentPolicy::Unconfigured => Err(NetError::PolicyRejected(
                    "network compartment is not configured; complete initial setup".to_owned(),
                )),
                CompartmentPolicy::I2pSam { .. } => Err(NetError::PolicyRejected(
                    "UDP sockets disabled in I2P SAM compartment".to_owned(),
                )),
                CompartmentPolicy::Proxy {
                    kind: ProxyKind::HttpConnect,
                    ..
                }
                | CompartmentPolicy::Proxy {
                    udp_mode: ProxyUdpMode::Disabled,
                    ..
                } => Err(NetError::PolicyRejected(
                    "UDP suppressed by Proxy policy (fail-closed)".to_owned(),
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
                    let bound_if = if let Some(if_name) = bind_interface {
                        let (iface, _, _) = self
                            .core
                            .resolve_bound_interface_async(
                                if_name,
                                AddressFamilyPolicy::AutoFromInterface,
                                true,
                            )
                            .await?;
                        Some(iface)
                    } else {
                        None
                    };
                    let proxy_addrs = self
                        .resolve_proxy_addr(host, *port, bound_if.as_ref())
                        .await?;
                    let sub_timeout_ms = per_target_connect_timeout_ms(
                        self.core.connect_timeout_ms,
                        proxy_addrs.len(),
                    );
                    let mut last_err = None;
                    for proxy_addr in proxy_addrs {
                        let mut ctrl = match self
                            .core
                            .connect_raw_bound_with_timeout(
                                proxy_addr,
                                bind_interface.as_deref(),
                                sub_timeout_ms,
                            )
                            .await
                        {
                            Ok(s) => s,
                            Err(err) => {
                                last_err = Some(NetError::ProxyUnreachable(err.to_string()));
                                continue;
                            }
                        };
                        let allow_cross_host =
                            self.core.allow_cross_host_udp_relay.load(Ordering::Acquire);
                        let relay_addr = tokio::select! {
                            _ = self.core.clock.sleep_ms(self.core.connect_timeout_ms) => {
                                return Err(NetError::TimedOut);
                            }
                            res = socks5_handshake_udp_associate_with_options(
                                &mut *ctrl,
                                auth.as_ref(),
                                proxy_addr.ip(),
                                host,
                                allow_cross_host,
                            ) => res?,
                        };
                        let family = if relay_addr.is_ipv6() {
                            SocketFamily::Ipv6
                        } else {
                            SocketFamily::Ipv4
                        };
                        let udp = self
                            .core
                            .bind_raw_udp(bind_port, bind_interface.as_deref(), family)
                            .await?;
                        return Ok(Box::new(Socks5UdpRelay::new(
                            udp,
                            ctrl,
                            relay_addr,
                            *proxy_hostnames,
                        )) as Box<dyn TransportDatagram>);
                    }
                    Err(last_err.unwrap_or_else(|| {
                        NetError::ProxyUnreachable(format!("unable to reach SOCKS5 {host}:{port}"))
                    }))
                }
                CompartmentPolicy::VpnInterface {
                    if_name,
                    address_family,
                    suppress_v6_if_v4_only,
                    ..
                } => {
                    let (_iface, allow_v4, allow_v6) = self
                        .core
                        .resolve_bound_interface_async(
                            if_name,
                            *address_family,
                            *suppress_v6_if_v4_only,
                        )
                        .await?;
                    let family = select_bind_family(*address_family, allow_v4, allow_v6)?;
                    self.core
                        .bind_raw_udp(bind_port, Some(if_name.as_str()), family)
                        .await
                }
                CompartmentPolicy::Clearnet { .. } => {
                    self.core
                        .bind_raw_udp(bind_port, None, SocketFamily::Ipv4)
                        .await
                }
            }
        })
    }

    fn dns(&self) -> &dyn DnsResolver {
        &self.dns
    }

    fn clear_dns_pool(&self) {
        self.core.dns_pool.clear();
        self.core
            .dns_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    fn subscribe_compartment_epoch(&self) -> Option<watch::Receiver<u64>> {
        Self::subscribe_compartment_epoch(self)
    }
}

fn per_target_connect_timeout_ms(total_ms: u64, count: usize) -> u64 {
    if count <= 1 {
        return total_ms;
    }
    let n = u64::try_from(count).unwrap_or(u64::MAX).max(1);
    total_ms
        .checked_div(n)
        .unwrap_or(total_ms)
        .max(50)
        .min(total_ms)
        .min(DEFAULT_PER_TARGET_CONNECT_SUBTIMEOUT_MS)
}

async fn bind_os_tcp_listener_async(
    bind_port: u16,
    iface: Option<OsInterfaceInfo>,
    family: SocketFamily,
    core: &Arc<CompartmentSocketCore>,
) -> Result<Box<dyn TransportListener>, NetError> {
    let domain = match family {
        SocketFamily::Ipv4 => Domain::IPV4,
        SocketFamily::Ipv6 => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP)).map_err(map_io_err)?;
    sock.set_nonblocking(true).map_err(map_io_err)?;
    #[cfg(unix)]
    sock.set_reuse_address(true).map_err(map_io_err)?;
    if domain == Domain::IPV6 {
        sock.set_only_v6(true).map_err(map_io_err)?;
    }

    let refreshed_if = if let Some(hint_if) = iface {
        let bound_if = core.fresh_iface_by_name_async(&hint_if.name).await?;
        let _ = bt_sys::bind_socket_to_interface_source(&sock, &bound_if, family, bind_port)
            .map_err(map_io_err)?;
        Some(bound_if)
    } else {
        let unspec = match family {
            SocketFamily::Ipv4 => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), bind_port),
            SocketFamily::Ipv6 => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), bind_port),
        };
        sock.bind(&unspec.into()).map_err(map_io_err)?;
        None
    };
    sock.listen(128).map_err(map_io_err)?;

    let std_listener: std::net::TcpListener = sock.into();
    let probe_listener = std_listener.try_clone().ok();
    let tokio_listener = tokio::net::TcpListener::from_std(std_listener).map_err(map_io_err)?;
    let guard = if let Some(ref bound_if) = refreshed_if {
        let fresh_verify = core.fresh_iface_by_name_async(&bound_if.name).await?;
        if !fresh_verify.is_up || fresh_verify.index != bound_if.index {
            return Err(NetError::KillSwitchEngaged {
                interface: bound_if.name.clone(),
            });
        }
        let verified = bt_sys::verify_socket_bound_to_interface(&tokio_listener, &fresh_verify)
            .map_err(map_io_err)?;
        let reg = core
            .registry_for_async(&bound_if.name, Some(bound_if.index))
            .await;
        let probe: Option<SocketBindingProbe> = probe_listener.map(|sock_handle| {
            Box::new(move |iface: &OsInterfaceInfo| {
                bt_sys::verify_socket_bound_to_interface(&sock_handle, iface).is_ok()
            }) as SocketBindingProbe
        });
        Some(
            reg.register_socket_with_probe_async(fresh_verify, verified.ip(), None, probe)
                .await?,
        )
    } else {
        None
    };

    Ok(Box::new(OsTransportListener {
        inner: tokio_listener,
        guard,
    }))
}

fn normalize_ip_cmp(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

/// Validates that `bind_addr` is an explicit unicast LAN/loopback IP (never `0.0.0.0`, `::`,
/// multicast, or an address belonging to `forbidden_vpn_ips`).
pub fn validate_explicit_lan_bind_addr(
    bind_addr: SocketAddr,
    forbidden_vpn_ips: &[IpAddr],
) -> Result<(), NetError> {
    let norm = normalize_ip_cmp(bind_addr.ip());
    if norm.is_unspecified() {
        return Err(NetError::PolicyRejected(
            "explicit LAN IP bind required; wildcard 0.0.0.0 / :: is forbidden".to_owned(),
        ));
    }
    if norm.is_multicast() {
        return Err(NetError::PolicyRejected(
            "LAN listener cannot bind to multicast address".to_owned(),
        ));
    }
    if forbidden_vpn_ips
        .iter()
        .any(|&vpn_ip| normalize_ip_cmp(vpn_ip) == norm)
    {
        return Err(NetError::PolicyRejected(format!(
            "LAN listener address {bind_addr} is on the forbidden torrent VPN exit tunnel"
        )));
    }
    Ok(())
}

/// Collects all IP addresses assigned to the active torrent VPN interface, if any.
#[must_use]
pub fn vpn_exit_ips_for_policy(
    policy: &CompartmentPolicy,
    interfaces: &dyn InterfaceProvider,
) -> Vec<IpAddr> {
    let CompartmentPolicy::VpnInterface { if_name, .. } = policy else {
        return Vec::new();
    };
    vpn_exit_ips_in_snapshot(if_name, &interfaces.snapshot())
}

fn vpn_exit_ips_in_snapshot(if_name: &str, snap: &[OsInterfaceInfo]) -> Vec<IpAddr> {
    let Some(iface) = find_iface_in_slice(snap, if_name) else {
        return Vec::new();
    };
    let mut ips = Vec::with_capacity(
        iface
            .ipv4_addrs
            .len()
            .saturating_add(iface.ipv6_addrs.len()),
    );
    for &v4 in &iface.ipv4_addrs {
        ips.push(IpAddr::V4(v4));
    }
    for &v6 in &iface.ipv6_addrs {
        ips.push(IpAddr::V6(v6));
    }
    ips
}

/// Binds an OS [`TransportListener`] strictly to `bind_addr` for opt-in LAN HTTPS,
/// failing closed on wildcard (`0.0.0.0`/`::`) or addresses on the torrent VPN exit tunnel.
pub fn listen_explicit_lan_tcp(
    bind_addr: SocketAddr,
    torrent_policy: &CompartmentPolicy,
    interfaces: &dyn InterfaceProvider,
) -> Result<Box<dyn TransportListener>, NetError> {
    // An unknown interface list must not read as "the VPN owns no addresses": that would let
    // the LAN listener bind straight onto the torrent VPN exit address.
    let vpn_ips = match torrent_policy {
        CompartmentPolicy::VpnInterface { if_name, .. } => {
            vpn_exit_ips_in_snapshot(if_name, &interfaces.try_snapshot()?)
        }
        _ => Vec::new(),
    };
    validate_explicit_lan_bind_addr(bind_addr, &vpn_ips)?;
    bind_os_tcp_listener_explicit(bind_addr)
}

fn bind_os_tcp_listener_explicit(
    bind_addr: SocketAddr,
) -> Result<Box<dyn TransportListener>, NetError> {
    let domain = match bind_addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP)).map_err(map_io_err)?;
    sock.set_nonblocking(true).map_err(map_io_err)?;
    #[cfg(unix)]
    sock.set_reuse_address(true).map_err(map_io_err)?;
    if domain == Domain::IPV6 {
        sock.set_only_v6(true).map_err(map_io_err)?;
    }
    sock.bind(&bind_addr.into()).map_err(map_io_err)?;
    sock.listen(128).map_err(map_io_err)?;

    let std_listener: std::net::TcpListener = sock.into();
    let tokio_listener = tokio::net::TcpListener::from_std(std_listener).map_err(map_io_err)?;
    Ok(Box::new(OsTransportListener {
        inner: tokio_listener,
        guard: None,
    }))
}

/// Attempts to create and bind a synchronous IPv4 loopback UDP socket (`127.0.0.1:0`)
/// directly via the OS socket layer without starting an async runtime.
///
/// Used by process-confinement tests to verify that OS sandboxes block raw network
/// socket creation and binding inside capability-less worker processes.
pub fn probe_os_loopback_udp_bind() -> std::io::Result<SocketAddr> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into())?;
    let bound = sock.local_addr()?;
    bound.as_socket().ok_or_else(|| {
        std::io::Error::new(
            ErrorKind::InvalidData,
            "loopback UDP socket returned a non-IP local address",
        )
    })
}

async fn resolve_target_for_compartment(
    target: &TargetEndpoint,
    dns: &dyn DnsResolver,
    policy_family: AddressFamilyPolicy,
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
                return Box::pin(resolve_target_for_compartment(
                    &TargetEndpoint::SocketAddr(sa),
                    dns,
                    policy_family,
                    allow_v4,
                    allow_v6,
                    suppress_v6_if_v4_only,
                ))
                .await;
            }
            let ips = dns.resolve(host, policy_family).await?;
            let mut filtered = Vec::new();
            let mut saw_v6_only = false;
            let mut saw_v4_only = false;
            for ip in ips {
                match ip {
                    IpAddr::V4(_) if allow_v4 => filtered.push(SocketAddr::new(ip, *port)),
                    IpAddr::V6(_) if allow_v6 => filtered.push(SocketAddr::new(ip, *port)),
                    IpAddr::V6(_) => saw_v6_only = true,
                    IpAddr::V4(_) => saw_v4_only = true,
                }
            }
            if filtered.is_empty() {
                if saw_v6_only && (!allow_v6 || suppress_v6_if_v4_only) {
                    return Err(NetError::AddressFamilySuppressed { family: "ipv6" });
                }
                if saw_v4_only && !allow_v4 {
                    return Err(NetError::AddressFamilySuppressed { family: "ipv4" });
                }
                return Err(NetError::Dns(DnsError::NoRecords));
            }
            Ok(filtered)
        }
    }
}

fn select_bind_family(
    family: AddressFamilyPolicy,
    allow_v4: bool,
    allow_v6: bool,
) -> Result<SocketFamily, NetError> {
    match family {
        AddressFamilyPolicy::Ipv4Only => {
            if allow_v4 {
                Ok(SocketFamily::Ipv4)
            } else {
                Err(NetError::AddressFamilySuppressed { family: "ipv4" })
            }
        }
        AddressFamilyPolicy::Ipv6Only => {
            if allow_v6 {
                Ok(SocketFamily::Ipv6)
            } else {
                Err(NetError::AddressFamilySuppressed { family: "ipv6" })
            }
        }
        AddressFamilyPolicy::AutoFromInterface => {
            if allow_v4 {
                Ok(SocketFamily::Ipv4)
            } else if allow_v6 {
                Ok(SocketFamily::Ipv6)
            } else {
                Err(NetError::PolicyRejected(
                    "interface has no active IP addresses".to_owned(),
                ))
            }
        }
    }
}

fn combine_family_policy(
    compartment: AddressFamilyPolicy,
    requested: AddressFamilyPolicy,
) -> Result<AddressFamilyPolicy, ()> {
    match (compartment, requested) {
        (AddressFamilyPolicy::AutoFromInterface, req) => Ok(req),
        (comp, AddressFamilyPolicy::AutoFromInterface) => Ok(comp),
        (AddressFamilyPolicy::Ipv4Only, AddressFamilyPolicy::Ipv4Only) => {
            Ok(AddressFamilyPolicy::Ipv4Only)
        }
        (AddressFamilyPolicy::Ipv6Only, AddressFamilyPolicy::Ipv6Only) => {
            Ok(AddressFamilyPolicy::Ipv6Only)
        }
        _ => Err(()),
    }
}

fn iface_name_matches(iface_name: &str, query: &str) -> bool {
    #[cfg(windows)]
    {
        iface_name.eq_ignore_ascii_case(query)
    }
    #[cfg(not(windows))]
    {
        iface_name == query
    }
}

fn iface_matches_query(iface: &OsInterfaceInfo, query: &str) -> bool {
    iface_name_matches(&iface.name, query)
        || iface
            .os_guid
            .as_deref()
            .is_some_and(|guid| guid.eq_ignore_ascii_case(query))
}

fn find_iface_in_slice<'a>(
    slice: &'a [OsInterfaceInfo],
    query: &str,
) -> Option<&'a OsInterfaceInfo> {
    slice.iter().find(|i| iface_matches_query(i, query))
}

const fn is_global_v6(ip: Ipv6Addr) -> bool {
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_unicast_link_local()
        && !ip.is_unique_local()
}

const fn is_routable_v6(ip: Ipv6Addr) -> bool {
    !ip.is_loopback() && !ip.is_unspecified() && !ip.is_unicast_link_local()
}

/// Returns `true` when `policy` binds to an IPv4-only VPN interface while another active
/// non-loopback OS interface holds a global IPv6 address and IPv6 suppression is disabled.
#[must_use]
pub fn detect_ipv6_leak_risk(policy: &CompartmentPolicy, snapshot: &[OsInterfaceInfo]) -> bool {
    let CompartmentPolicy::VpnInterface {
        if_name,
        address_family: AddressFamilyPolicy::AutoFromInterface,
        suppress_v6_if_v4_only: false,
        ..
    } = policy
    else {
        return false;
    };

    let Some(bound) = find_iface_in_slice(snapshot, if_name) else {
        return false;
    };
    if !bound.is_up {
        return false;
    }
    // A tunnel that carries IPv6 through a unique-local address (NAT66, as several commercial
    // WireGuard providers assign) is dual-stack: only loopback/link-local/unspecified addresses
    // leave the bound interface "IPv4-only".
    let bound_has_v6 = bound.ipv6_addrs.iter().copied().any(is_routable_v6);
    if bound_has_v6 {
        return false;
    }

    snapshot.iter().any(|iface| {
        iface.is_up
            && iface.name != bound.name
            && iface.ipv6_addrs.iter().copied().any(is_global_v6)
    })
}

fn is_likely_tunnel_interface_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    [
        "wg",
        "wireguard",
        "tun",
        "tap",
        "utun",
        "tailscale",
        "mullvad",
        "proton",
        "nord",
        "openvpn",
        "vpn",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn is_likely_virtual_host_interface_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    [
        "vethernet",
        "wsl",
        "hyper-v",
        "default switch",
        "docker",
        "br-",
        "virbr",
        "vboxnet",
        "virtualbox",
        "vmnet",
        "vmware",
        "podman",
        "cni",
        "flannel",
        "kind-",
        "incusbr",
        "lxdbr",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

pub(crate) fn select_clearnet_dns_interfaces(
    snapshot: &[OsInterfaceInfo],
    family: AddressFamilyPolicy,
) -> Vec<(OsInterfaceInfo, bool, bool)> {
    let mut ranked: Vec<(bool, bool, bool, OsInterfaceInfo, bool, bool)> = Vec::new();
    for iface in snapshot {
        if !iface.is_up || iface.dns_servers.is_empty() {
            continue;
        }
        let lower_name = iface.name.trim().to_ascii_lowercase();
        let only_loopback_ips = (!iface.ipv4_addrs.is_empty() || !iface.ipv6_addrs.is_empty())
            && iface.ipv4_addrs.iter().all(|ip| ip.is_loopback())
            && iface.ipv6_addrs.iter().all(|ip| ip.is_loopback());
        if lower_name == "lo" || lower_name == "lo0" || only_loopback_ips {
            continue;
        }

        let allow_v4 = !iface.ipv4_addrs.is_empty()
            && matches!(
                family,
                AddressFamilyPolicy::Ipv4Only | AddressFamilyPolicy::AutoFromInterface
            );
        let allow_v6 = iface.ipv6_addrs.iter().copied().any(is_routable_v6)
            && matches!(
                family,
                AddressFamilyPolicy::Ipv6Only | AddressFamilyPolicy::AutoFromInterface
            );
        if !allow_v4 && !allow_v6 {
            continue;
        }

        let has_routable_unicast = iface
            .ipv4_addrs
            .iter()
            .any(|ip| !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified())
            || iface
                .ipv6_addrs
                .iter()
                .any(|ip| !ip.is_loopback() && !ip.is_unicast_link_local() && !ip.is_unspecified());
        let is_tunnel = is_likely_tunnel_interface_name(&iface.name);
        let is_virtual_host = !is_tunnel && is_likely_virtual_host_interface_name(&iface.name);
        ranked.push((
            has_routable_unicast,
            is_virtual_host,
            is_tunnel,
            iface.clone(),
            allow_v4,
            allow_v6,
        ));
    }

    ranked.sort_by_key(|(routable, is_virtual_host, is_tunnel, _, _, _)| {
        (!*routable, *is_virtual_host, !*is_tunnel)
    });
    ranked
        .into_iter()
        .map(|(_, _, _, iface, allow_v4, allow_v6)| (iface, allow_v4, allow_v6))
        .collect()
}

fn is_in_progress_io(err: &std::io::Error) -> bool {
    if err.kind() == ErrorKind::WouldBlock {
        return true;
    }
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(115) || err.raw_os_error() == Some(36) // EINPROGRESS Linux / BSD-macOS
    }
    #[cfg(windows)]
    {
        err.raw_os_error() == Some(10035) // WSAEWOULDBLOCK
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

pub(crate) fn map_io_err(err: std::io::Error) -> NetError {
    match err.kind() {
        ErrorKind::TimedOut => NetError::TimedOut,
        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted => NetError::ConnectionReset,
        ErrorKind::BrokenPipe => NetError::BrokenPipe,
        ErrorKind::WouldBlock => NetError::WouldBlock,
        kind => NetError::Io {
            kind,
            message: err.to_string(),
        },
    }
}

/// Minimum independent reporter quorum before passive external-IP observations
/// trigger consensus or leak warnings.
pub const PASSIVE_EXTERNAL_IP_QUORUM: usize = 3;
/// Maximum retained reporter votes per address family in [`PassiveExternalIpVoter`].
pub const MAX_PASSIVE_EXTERNAL_IP_VOTES_PER_FAMILY: usize = 64;
/// Maximum lifetime of a passive external-IP reporter vote (`15 min`).
pub const PASSIVE_EXTERNAL_IP_TTL_MS: u64 = 15 * 60 * 1_000;

/// Assessment produced by [`PassiveExternalIpVoter::evaluate`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PassiveExternalIpAssessment {
    pub consensus_v4: Option<IpAddr>,
    pub consensus_v6: Option<IpAddr>,
    pub v4_reporter_count: usize,
    pub v6_reporter_count: usize,
    pub leak_suspected: bool,
    pub warning_detail: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ReporterKey {
    PrefixV4([u8; 2]),
    PrefixV6([u16; 2]),
    TrackerHost(String),
}

impl ReporterKey {
    fn from_peer_ip(ip: IpAddr) -> Self {
        match normalize_ip_cmp(ip) {
            IpAddr::V4(v4) => {
                let [a, b, ..] = v4.octets();
                Self::PrefixV4([a, b])
            }
            IpAddr::V6(v6) => {
                let [a, b, ..] = v6.segments();
                Self::PrefixV6([a, b])
            }
        }
    }

    fn from_tracker_url(tracker_url: &str) -> Option<Self> {
        let trimmed = tracker_url.trim();
        let after_scheme = match trimmed.split_once("://") {
            Some((_, rest)) => rest,
            None => trimmed,
        };
        let authority = after_scheme.split(['/', '?', '#']).next()?;
        let host_port = authority.rsplit('@').next()?;
        let host = if let Some(rest) = host_port.strip_prefix('[') {
            let (inner, _) = rest.split_once(']')?;
            inner
        } else {
            host_port.split(':').next()?
        };
        if host.is_empty() || host.len() > 253 || host.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return None;
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Some(Self::from_peer_ip(ip));
        }
        Some(Self::TrackerHost(host.to_ascii_lowercase()))
    }
}

fn prune_expired_votes<T>(
    votes: &mut BTreeMap<ReporterKey, (T, u64)>,
    order: &mut VecDeque<ReporterKey>,
    now_ms: u64,
) {
    order.retain(|k| {
        votes
            .get(k)
            .is_some_and(|&(_, ts)| now_ms.saturating_sub(ts) <= PASSIVE_EXTERNAL_IP_TTL_MS)
    });
    votes.retain(|_, &mut (_, ts)| now_ms.saturating_sub(ts) <= PASSIVE_EXTERNAL_IP_TTL_MS);
}

fn insert_bounded_vote<T>(
    votes: &mut BTreeMap<ReporterKey, (T, u64)>,
    order: &mut VecDeque<ReporterKey>,
    key: ReporterKey,
    ip: T,
    now_ms: u64,
) {
    prune_expired_votes(votes, order, now_ms);
    if !votes.contains_key(&key) {
        while votes.len() >= MAX_PASSIVE_EXTERNAL_IP_VOTES_PER_FAMILY {
            let Some(oldest) = order.pop_front() else {
                break;
            };
            votes.remove(&oldest);
        }
        order.push_back(key.clone());
    }
    votes.insert(key, (ip, now_ms));
}

fn summarize_family_votes<T: Ord + Copy>(
    votes: &BTreeMap<ReporterKey, (T, u64)>,
    now_ms: u64,
) -> (Option<T>, usize, bool) {
    let mut active_reporters = 0_usize;
    let mut counts: BTreeMap<T, usize> = BTreeMap::new();
    for &(ip, ts) in votes.values() {
        if now_ms.saturating_sub(ts) > PASSIVE_EXTERNAL_IP_TTL_MS {
            continue;
        }
        active_reporters = active_reporters.saturating_add(1);
        let entry = counts.entry(ip).or_insert(0);
        *entry = entry.saturating_add(1);
    }
    let mut quorum_ips = 0_usize;
    let mut best: Option<(T, usize)> = None;
    for (ip, count) in counts {
        if count >= PASSIVE_EXTERNAL_IP_QUORUM {
            quorum_ips = quorum_ips.saturating_add(1);
            let replace = match best {
                None => true,
                Some((best_ip, best_count)) => {
                    count > best_count || (count == best_count && ip < best_ip)
                }
            };
            if replace {
                best = Some((ip, count));
            }
        }
    }
    (best.map(|(ip, _)| ip), active_reporters, quorum_ips >= 2)
}

fn collect_forbidden_local_ips(
    policy: &CompartmentPolicy,
    local_snapshot: &[OsInterfaceInfo],
) -> Vec<IpAddr> {
    if matches!(
        policy,
        CompartmentPolicy::Clearnet { .. } | CompartmentPolicy::Unconfigured
    ) {
        return Vec::new();
    }
    let allowed_iface_name = match policy {
        CompartmentPolicy::VpnInterface { if_name, .. } => Some(if_name.as_str()),
        CompartmentPolicy::Proxy {
            bind_interface: Some(if_name),
            ..
        } => Some(if_name.as_str()),
        _ => None,
    };
    let mut allowed_ips: Vec<IpAddr> = Vec::new();
    if let Some(name) = allowed_iface_name
        && let Some(bound) = find_iface_in_slice(local_snapshot, name)
    {
        for &v4 in &bound.ipv4_addrs {
            allowed_ips.push(IpAddr::V4(v4));
        }
        for &v6 in &bound.ipv6_addrs {
            allowed_ips.push(IpAddr::V6(v6));
        }
    }
    let mut forbidden_local_ips: Vec<IpAddr> = Vec::new();
    for iface in local_snapshot {
        if allowed_iface_name.is_some_and(|name| iface_matches_query(iface, name)) {
            continue;
        }
        for &v4 in &iface.ipv4_addrs {
            if !v4.is_loopback() && !v4.is_unspecified() {
                let ip = IpAddr::V4(v4);
                if !allowed_ips.contains(&ip) {
                    forbidden_local_ips.push(ip);
                }
            }
        }
        for &v6 in &iface.ipv6_addrs {
            if !v6.is_loopback() && !v6.is_unspecified() {
                let ip = IpAddr::V6(v6);
                if !allowed_ips.contains(&ip) {
                    forbidden_local_ips.push(ip);
                }
            }
        }
    }
    forbidden_local_ips
}

/// Bounded, Sybil-resistant passive external-IP quorum tracker aggregating
/// BEP 10 `yourip`, BEP 24 tracker `"external ip"`, and DHT `"ip"` reports.
#[derive(Clone, Debug, Default)]
pub struct PassiveExternalIpVoter {
    v4_votes: BTreeMap<ReporterKey, (Ipv4Addr, u64)>,
    v4_order: VecDeque<ReporterKey>,
    v6_votes: BTreeMap<ReporterKey, (Ipv6Addr, u64)>,
    v6_order: VecDeque<ReporterKey>,
}

impl PassiveExternalIpVoter {
    /// Records an external IP observation reported by a peer or DHT node.
    pub fn record_peer_vote(&mut self, reporter_ip: IpAddr, claimed_ip: IpAddr, now_ms: u64) {
        let reporter = normalize_ip_cmp(reporter_ip);
        let claimed = normalize_ip_cmp(claimed_ip);
        // An IPv4 peer/DHT socket cannot observe our IPv6 source address (or vice versa).
        if reporter.is_ipv4() != claimed.is_ipv4() {
            return;
        }
        self.record_vote_for_key(ReporterKey::from_peer_ip(reporter), claimed, now_ms);
    }

    /// Records an external IP observation returned by a tracker announce (stripping paths/passkeys).
    pub fn record_tracker_vote(&mut self, tracker_url: &str, claimed_ip: IpAddr, now_ms: u64) {
        if let Some(key) = ReporterKey::from_tracker_url(tracker_url) {
            self.record_vote_for_key(key, claimed_ip, now_ms);
        }
    }

    fn record_vote_for_key(&mut self, key: ReporterKey, claimed_ip: IpAddr, now_ms: u64) {
        let claimed = normalize_ip_cmp(claimed_ip);
        if claimed.is_unspecified() || claimed.is_multicast() || claimed.is_loopback() {
            return;
        }
        match claimed {
            IpAddr::V4(v4) => {
                insert_bounded_vote(&mut self.v4_votes, &mut self.v4_order, key, v4, now_ms);
            }
            IpAddr::V6(v6) => {
                insert_bounded_vote(&mut self.v6_votes, &mut self.v6_order, key, v6, now_ms);
            }
        }
    }

    /// Clears all retained external-IP observations (e.g. on exit-change rotation).
    pub fn clear(&mut self) {
        self.v4_votes.clear();
        self.v4_order.clear();
        self.v6_votes.clear();
        self.v6_order.clear();
    }

    /// Evaluates current non-expired quorum votes against `policy` and `local_snapshot`.
    #[must_use]
    pub fn evaluate(
        &self,
        policy: &CompartmentPolicy,
        local_snapshot: &[OsInterfaceInfo],
        now_ms: u64,
    ) -> PassiveExternalIpAssessment {
        let (consensus_v4, v4_reporter_count, v4_split) =
            summarize_family_votes(&self.v4_votes, now_ms);
        let (consensus_v6, v6_reporter_count, v6_split) =
            summarize_family_votes(&self.v6_votes, now_ms);

        let mut assessment = PassiveExternalIpAssessment {
            consensus_v4: consensus_v4.map(IpAddr::V4),
            consensus_v6: consensus_v6.map(IpAddr::V6),
            v4_reporter_count,
            v6_reporter_count,
            leak_suspected: false,
            warning_detail: None,
        };

        if matches!(
            policy,
            CompartmentPolicy::Clearnet { .. } | CompartmentPolicy::Unconfigured
        ) {
            return assessment;
        }

        let forbidden_local_ips = collect_forbidden_local_ips(policy, local_snapshot);
        for candidate in [assessment.consensus_v4, assessment.consensus_v6]
            .into_iter()
            .flatten()
        {
            let norm = normalize_ip_cmp(candidate);
            if forbidden_local_ips
                .iter()
                .any(|&lip| normalize_ip_cmp(lip) == norm)
            {
                assessment.leak_suspected = true;
                assessment.warning_detail = Some(format!(
                    "Passive peer/tracker/DHT consensus observed local non-tunnel address {candidate}"
                ));
                return assessment;
            }
        }

        if let CompartmentPolicy::VpnInterface {
            if_name,
            address_family,
            suppress_v6_if_v4_only,
            ..
        } = policy
        {
            let vpn_v4_only = *address_family == AddressFamilyPolicy::Ipv4Only
                || (*address_family == AddressFamilyPolicy::AutoFromInterface
                    && *suppress_v6_if_v4_only
                    && find_iface_in_slice(local_snapshot, if_name).is_some_and(|iface| {
                        iface
                            .ipv6_addrs
                            .iter()
                            .all(|v6| v6.is_unspecified() || v6.is_unicast_link_local())
                    }));
            if vpn_v4_only && let Some(v6) = assessment.consensus_v6 {
                assessment.leak_suspected = true;
                assessment.warning_detail = Some(format!(
                    "Passive peer/tracker/DHT consensus observed external IPv6 {v6} on an IPv4-only VPN tunnel"
                ));
                return assessment;
            }
            if v4_split || v6_split {
                assessment.leak_suspected = true;
                assessment.warning_detail = Some(
                    "Passive peer/tracker/DHT consensus observed multiple simultaneous external exit IPs"
                        .to_owned(),
                );
                return assessment;
            }
        }

        assessment
    }
}

/// Summary produced by [`verify_external_ip_consistency`] during unprivileged leak self-tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalIpConsistencyReport {
    pub exit_ip: Option<IpAddr>,
    pub vote_count: usize,
    pub consistent: bool,
}

/// Verifies external-IP and tracker/DHT vote consistency for unprivileged leak self-tests.
///
/// Fails closed if:
/// - Under `VpnInterface`, `Proxy`, or `I2pSam`, any observed exit IP or tracker/DHT vote matches
///   a non-tunnel local OS interface address (indicating a clearnet/physical NIC leak), or
/// - `observed_exit_ip` disagrees with any external tracker/DHT vote (split-tunnel leak), or
/// - Multiple distinct external votes disagree without an `observed_exit_ip`.
pub fn verify_external_ip_consistency(
    policy: &CompartmentPolicy,
    local_snapshot: &[OsInterfaceInfo],
    observed_exit_ip: Option<IpAddr>,
    tracker_or_dht_votes: &[IpAddr],
) -> Result<ExternalIpConsistencyReport, NetError> {
    let forbidden_local_ips = collect_forbidden_local_ips(policy, local_snapshot);
    if !forbidden_local_ips.is_empty() {
        if let Some(exit) = observed_exit_ip {
            let norm_exit = normalize_ip_cmp(exit);
            if forbidden_local_ips
                .iter()
                .any(|&lip| normalize_ip_cmp(lip) == norm_exit)
            {
                return Err(NetError::PolicyRejected(format!(
                    "observed exit IP {exit} matches non-compartment local interface address"
                )));
            }
        }
        for &vote in tracker_or_dht_votes {
            let norm_vote = normalize_ip_cmp(vote);
            if forbidden_local_ips
                .iter()
                .any(|&lip| normalize_ip_cmp(lip) == norm_vote)
            {
                return Err(NetError::PolicyRejected(format!(
                    "tracker/DHT external IP vote {vote} matches non-compartment local interface address"
                )));
            }
        }
    }

    if let Some(exit) = observed_exit_ip {
        let norm_exit = normalize_ip_cmp(exit);
        for &vote in tracker_or_dht_votes {
            if normalize_ip_cmp(vote) != norm_exit {
                return Err(NetError::PolicyRejected(format!(
                    "external IP consistency mismatch: exit={exit} vs tracker/DHT vote={vote}"
                )));
            }
        }
    } else if let Some(&first_vote) = tracker_or_dht_votes.first() {
        let norm_first = normalize_ip_cmp(first_vote);
        for &vote in tracker_or_dht_votes.iter().skip(1) {
            if normalize_ip_cmp(vote) != norm_first {
                return Err(NetError::PolicyRejected(format!(
                    "tracker/DHT external IP votes disagree: {first_vote} vs {vote}"
                )));
            }
        }
    }

    Ok(ExternalIpConsistencyReport {
        exit_ip: observed_exit_ip,
        vote_count: tracker_or_dht_votes.len(),
        consistent: true,
    })
}

struct OsTransportStream {
    inner: tokio::net::TcpStream,
    guard: Option<Arc<SocketEpochGuard>>,
}

struct OsTransportReadHalf {
    inner: tokio::net::tcp::OwnedReadHalf,
    guard: Option<Arc<SocketEpochGuard>>,
}

struct OsTransportWriteHalf {
    inner: tokio::net::tcp::OwnedWriteHalf,
    guard: Option<Arc<SocketEpochGuard>>,
}

impl TransportReadHalf for OsTransportReadHalf {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<usize, NetError>> {
        Box::pin(async move {
            if let Some(ref guard) = self.guard {
                guard.check_alive_async().await?;
                let n = tokio::select! {
                    biased;
                    err = guard.wait_until_down() => return Err(err),
                    res = self.inner.read(buf) => res.map_err(map_io_err)?,
                };
                guard.check_alive_async().await?;
                Ok(n)
            } else {
                self.inner.read(buf).await.map_err(map_io_err)
            }
        })
    }
}

impl TransportWriteHalf for OsTransportWriteHalf {
    fn write<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, Result<usize, NetError>> {
        Box::pin(async move {
            if let Some(ref guard) = self.guard {
                guard.check_alive_async().await?;
                let n = tokio::select! {
                    biased;
                    err = guard.wait_until_down() => return Err(err),
                    res = self.inner.write(buf) => res.map_err(map_io_err)?,
                };
                guard.check_alive_async().await?;
                Ok(n)
            } else {
                self.inner.write(buf).await.map_err(map_io_err)
            }
        })
    }

    fn flush(&mut self) -> BoxFuture<'_, Result<(), NetError>> {
        Box::pin(async move {
            if let Some(ref guard) = self.guard {
                guard.check_alive_async().await?;
                tokio::select! {
                    biased;
                    err = guard.wait_until_down() => return Err(err),
                    res = self.inner.flush() => res.map_err(map_io_err)?,
                }
                guard.check_alive_async().await?;
                Ok(())
            } else {
                self.inner.flush().await.map_err(map_io_err)
            }
        })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, Result<(), NetError>> {
        Box::pin(async move {
            if let Some(ref guard) = self.guard {
                guard.check_alive_async().await?;
                tokio::select! {
                    biased;
                    err = guard.wait_until_down() => return Err(err),
                    res = self.inner.shutdown() => res.map_err(map_io_err)?,
                }
                guard.check_alive_async().await?;
                Ok(())
            } else {
                self.inner.shutdown().await.map_err(map_io_err)
            }
        })
    }
}

impl TransportStream for OsTransportStream {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<usize, NetError>> {
        Box::pin(async move {
            if let Some(ref guard) = self.guard {
                guard.check_alive_async().await?;
                let n = tokio::select! {
                    biased;
                    err = guard.wait_until_down() => return Err(err),
                    res = self.inner.read(buf) => res.map_err(map_io_err)?,
                };
                guard.check_alive_async().await?;
                Ok(n)
            } else {
                self.inner.read(buf).await.map_err(map_io_err)
            }
        })
    }

    fn write<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, Result<usize, NetError>> {
        Box::pin(async move {
            if let Some(ref guard) = self.guard {
                guard.check_alive_async().await?;
                let n = tokio::select! {
                    biased;
                    err = guard.wait_until_down() => return Err(err),
                    res = self.inner.write(buf) => res.map_err(map_io_err)?,
                };
                guard.check_alive_async().await?;
                Ok(n)
            } else {
                self.inner.write(buf).await.map_err(map_io_err)
            }
        })
    }

    fn flush(&mut self) -> BoxFuture<'_, Result<(), NetError>> {
        Box::pin(async move {
            if let Some(ref guard) = self.guard {
                guard.check_alive_async().await?;
                tokio::select! {
                    biased;
                    err = guard.wait_until_down() => return Err(err),
                    res = self.inner.flush() => res.map_err(map_io_err)?,
                }
                guard.check_alive_async().await?;
                Ok(())
            } else {
                self.inner.flush().await.map_err(map_io_err)
            }
        })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, Result<(), NetError>> {
        Box::pin(async move {
            if let Some(ref guard) = self.guard {
                guard.check_alive_async().await?;
                tokio::select! {
                    biased;
                    err = guard.wait_until_down() => return Err(err),
                    res = self.inner.shutdown() => res.map_err(map_io_err)?,
                }
                guard.check_alive_async().await?;
                Ok(())
            } else {
                self.inner.shutdown().await.map_err(map_io_err)
            }
        })
    }

    fn local_addr(&self) -> Result<SocketAddr, NetError> {
        self.inner.local_addr().map_err(map_io_err)
    }

    fn peer_addr(&self) -> Result<SocketAddr, NetError> {
        self.inner.peer_addr().map_err(map_io_err)
    }

    fn verify_binding(&self) -> Result<(), NetError> {
        let Some(ref guard) = self.guard else {
            return Ok(());
        };
        guard.check_alive()?;
        let fresh_if = guard.registry.fresh_iface()?;
        if !fresh_if.is_up || fresh_if.index != guard.bound_index {
            return Err(NetError::KillSwitchEngaged {
                interface: guard.registry.if_name.to_string(),
            });
        }
        let _verified =
            bt_sys::verify_socket_bound_to_interface(&self.inner, &fresh_if).map_err(map_io_err)?;
        Ok(())
    }

    fn into_split(
        self: Box<Self>,
    ) -> Result<(Box<dyn TransportReadHalf>, Box<dyn TransportWriteHalf>), Box<dyn TransportStream>>
    {
        let OsTransportStream { inner, guard } = *self;
        let (read_half, write_half) = inner.into_split();
        Ok((
            Box::new(OsTransportReadHalf {
                inner: read_half,
                guard: guard.clone(),
            }),
            Box::new(OsTransportWriteHalf {
                inner: write_half,
                guard,
            }),
        ))
    }
}

struct OsTransportListener {
    inner: tokio::net::TcpListener,
    guard: Option<SocketEpochGuard>,
}

impl TransportListener for OsTransportListener {
    fn accept(
        &mut self,
    ) -> BoxFuture<'_, Result<(Box<dyn TransportStream>, SocketAddr), NetError>> {
        Box::pin(async move {
            if let Some(ref listener_guard) = self.guard {
                listener_guard.check_alive_async().await?;
                let (stream, peer) = tokio::select! {
                    biased;
                    err = listener_guard.wait_until_down() => return Err(err),
                    res = self.inner.accept() => res.map_err(map_io_err)?,
                };
                listener_guard.check_alive_async().await?;
                // Read back and verify local socket binding on accept before exposing the stream.
                let fresh_if = listener_guard.registry.fresh_iface_async().await?;
                if fresh_if.index != listener_guard.bound_index {
                    return Err(NetError::KillSwitchEngaged {
                        interface: listener_guard.registry.if_name.to_string(),
                    });
                }
                let accepted_local = bt_sys::verify_socket_bound_to_interface(&stream, &fresh_if)
                    .map_err(map_io_err)?;
                let std_stream = stream.into_std().map_err(map_io_err)?;
                let tcp_shutdown = std_stream.try_clone().ok();
                let tokio_stream =
                    tokio::net::TcpStream::from_std(std_stream).map_err(map_io_err)?;
                let _ = tokio_stream.set_nodelay(true);
                let stream_guard = listener_guard
                    .registry
                    .register_socket_async(fresh_if, accepted_local.ip(), tcp_shutdown)
                    .await?;
                Ok((
                    Box::new(OsTransportStream {
                        inner: tokio_stream,
                        guard: Some(Arc::new(stream_guard)),
                    }) as Box<dyn TransportStream>,
                    peer,
                ))
            } else {
                let (stream, peer) = self.inner.accept().await.map_err(map_io_err)?;
                let _ = stream.set_nodelay(true);
                Ok((
                    Box::new(OsTransportStream {
                        inner: stream,
                        guard: None,
                    }) as Box<dyn TransportStream>,
                    peer,
                ))
            }
        })
    }

    fn local_addr(&self) -> Result<SocketAddr, NetError> {
        self.inner.local_addr().map_err(map_io_err)
    }
}

struct OsTransportDatagram {
    inner: tokio::net::UdpSocket,
    guard: Option<SocketEpochGuard>,
    first_send_verified: AtomicBool,
    clock: Arc<dyn Clock>,
    last_verified_ms: AtomicU64,
}

impl TransportDatagram for OsTransportDatagram {
    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        target: &'a TargetEndpoint,
    ) -> BoxFuture<'a, Result<usize, NetError>> {
        Box::pin(async move {
            let addr = target_as_literal_socket_addr(target).ok_or_else(|| {
                NetError::PolicyRejected(
                    "direct UDP datagram requires numeric IP endpoint; resolve via bound DNS or use SOCKS5".to_owned(),
                )
            })?;
            if let Some(ref guard) = self.guard {
                guard.check_alive_async().await?;
                let now_ms = self.clock.now_ms();
                let last_ms = self.last_verified_ms.load(Ordering::Acquire);
                if !self.first_send_verified.load(Ordering::Acquire)
                    || now_ms.saturating_sub(last_ms) >= 10_000
                {
                    let fresh_if = guard.registry.fresh_iface_async().await?;
                    if !fresh_if.is_up || fresh_if.index != guard.bound_index {
                        return Err(NetError::KillSwitchEngaged {
                            interface: guard.registry.if_name.to_string(),
                        });
                    }
                    let _verified =
                        bt_sys::verify_socket_bound_to_interface(&self.inner, &fresh_if)
                            .map_err(map_io_err)?;
                    self.last_verified_ms.store(now_ms, Ordering::Release);
                    self.first_send_verified.store(true, Ordering::Release);
                }
                let n = tokio::select! {
                    biased;
                    err = guard.wait_until_down() => return Err(err),
                    res = self.inner.send_to(buf, addr) => res.map_err(map_io_err)?,
                };
                guard.check_alive_async().await?;
                Ok(n)
            } else {
                self.inner.send_to(buf, addr).await.map_err(map_io_err)
            }
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, Result<(usize, SocketAddr), NetError>> {
        Box::pin(async move {
            if let Some(ref guard) = self.guard {
                guard.check_alive_async().await?;
                let res = tokio::select! {
                    biased;
                    err = guard.wait_until_down() => return Err(err),
                    res = self.inner.recv_from(buf) => res.map_err(map_io_err)?,
                };
                guard.check_alive_async().await?;
                Ok(res)
            } else {
                self.inner.recv_from(buf).await.map_err(map_io_err)
            }
        })
    }

    fn local_addr(&self) -> Result<SocketAddr, NetError> {
        self.inner.local_addr().map_err(map_io_err)
    }
}

#[cfg(test)]
mod split_tests {
    use super::*;

    fn active_loopback_iface() -> OsInterfaceInfo {
        let Ok(ifaces) = bt_sys::list_network_interfaces() else {
            panic!("OS interface enumeration must succeed");
        };
        ifaces
            .into_iter()
            .find(|i| i.is_up && i.ipv4_addrs.contains(&Ipv4Addr::LOCALHOST))
            .unwrap_or_else(|| panic!("host must have an active IPv4 loopback interface"))
    }

    fn empty_tls() -> StrictTlsConfig {
        StrictTlsConfig::with_custom_roots(std::iter::empty())
            .unwrap_or_else(|e| panic!("tls init must succeed: {e}"))
    }

    async fn read_exact_half(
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
                    kind: ErrorKind::UnexpectedEof,
                    message: "unexpected EOF on split read half".to_owned(),
                });
            }
            off = off.saturating_add(n);
        }
        Ok(out)
    }

    async fn write_all_half(wr: &mut dyn TransportWriteHalf, buf: &[u8]) -> Result<(), NetError> {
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
    async fn os_transport_stream_into_split_concurrent_rw_and_shared_guard_drop() {
        let loopback = active_loopback_iface();
        let provider = Arc::new(MockInterfaceProvider::new(vec![loopback.clone()]));
        let compartment = NetworkCompartment::new(NetworkCompartmentConfig {
            policy: CompartmentPolicy::VpnInterface {
                if_name: loopback.name.clone(),
                address_family: AddressFamilyPolicy::Ipv4Only,
                strict_kill_switch: true,
                suppress_v6_if_v4_only: true,
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            tls: empty_tls(),
            interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
            bootstrap_hosts: BTreeMap::new(),
            clock: Arc::new(SystemClock::new()),
            connect_timeout_ms: 5_000,
            dns_timeout_ms: 5_000,
        });

        let Ok(mut listener) = compartment.listen_tcp(0).await else {
            panic!("listen_tcp must succeed");
        };
        let Ok(listen_addr) = listener.local_addr() else {
            panic!("listener local_addr must succeed");
        };

        let accept_fut = listener.accept();
        let connect_fut = compartment.connect_tcp(TargetEndpoint::SocketAddr(listen_addr));
        let (acc_res, cli_res) = tokio::join!(accept_fut, connect_fut);
        let Ok((srv_stream, _)) = acc_res else {
            panic!("accept must succeed");
        };
        let Ok(cli_stream) = cli_res else {
            panic!("connect_tcp must succeed");
        };

        // Listener (1) + accepted stream (1) + client stream (1) = 3 registered sockets.
        let reg = compartment.core.registry_for(&loopback.name);
        assert_eq!(
            reg.sockets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len(),
            3
        );
        drop(listener);
        assert_eq!(
            reg.sockets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len(),
            2
        );

        let Ok((mut cli_rd, mut cli_wr)) = cli_stream.into_split() else {
            panic!("OsTransportStream::into_split must succeed");
        };
        let Ok((mut srv_rd, mut srv_wr)) = srv_stream.into_split() else {
            panic!("accepted OsTransportStream::into_split must succeed");
        };

        let payload_c2s: Vec<u8> = (0..128_000_usize)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let payload_s2c: Vec<u8> = (0..128_000_usize)
            .map(|i| u8::try_from((i.saturating_mul(7)) % 251).unwrap_or(0))
            .collect();

        let (c_wr_res, c_rd_res, s_wr_res, s_rd_res) = tokio::join!(
            write_all_half(cli_wr.as_mut(), &payload_c2s),
            read_exact_half(cli_rd.as_mut(), payload_s2c.len()),
            write_all_half(srv_wr.as_mut(), &payload_s2c),
            read_exact_half(srv_rd.as_mut(), payload_c2s.len()),
        );
        assert!(c_wr_res.is_ok());
        assert!(s_wr_res.is_ok());
        assert_eq!(c_rd_res, Ok(payload_s2c));
        assert_eq!(s_rd_res, Ok(payload_c2s));

        // Dropping only one half of each stream must keep both guards registered.
        assert!(cli_wr.shutdown().await.is_ok());
        drop(cli_wr);
        assert_eq!(
            reg.sockets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len(),
            2
        );
        let mut eof_buf = [0_u8; 8];
        assert_eq!(srv_rd.read(&mut eof_buf).await, Ok(0));

        // Dropping the remaining half unregisters the client SocketEpochGuard.
        drop(cli_rd);
        assert_eq!(
            reg.sockets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len(),
            1
        );

        drop(srv_wr);
        assert_eq!(
            reg.sockets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len(),
            1
        );
        drop(srv_rd);
        assert_eq!(
            reg.sockets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len(),
            0
        );
    }

    #[tokio::test]
    async fn os_transport_split_halves_enforce_kill_switch_on_both_halves() {
        let loopback = active_loopback_iface();
        let provider = Arc::new(MockInterfaceProvider::new(vec![loopback.clone()]));
        let compartment = NetworkCompartment::new(NetworkCompartmentConfig {
            policy: CompartmentPolicy::VpnInterface {
                if_name: loopback.name.clone(),
                address_family: AddressFamilyPolicy::Ipv4Only,
                strict_kill_switch: true,
                suppress_v6_if_v4_only: true,
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            tls: empty_tls(),
            interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
            bootstrap_hosts: BTreeMap::new(),
            clock: Arc::new(SystemClock::new()),
            connect_timeout_ms: 5_000,
            dns_timeout_ms: 5_000,
        });

        let Ok(mut listener) = compartment.listen_tcp(0).await else {
            panic!("listen_tcp must succeed");
        };
        let Ok(listen_addr) = listener.local_addr() else {
            panic!("listener local_addr must succeed");
        };
        let (acc_res, cli_res) = tokio::join!(
            listener.accept(),
            compartment.connect_tcp(TargetEndpoint::SocketAddr(listen_addr)),
        );
        let Ok((_srv_stream, _)) = acc_res else {
            panic!("accept must succeed");
        };
        let Ok(cli_stream) = cli_res else {
            panic!("connect_tcp must succeed");
        };
        let Ok((mut rd, mut wr)) = cli_stream.into_split() else {
            panic!("into_split must succeed");
        };

        let mut buf = [0_u8; 16];
        let read_fut = rd.read(&mut buf);
        let trigger_fut = async {
            tokio::task::yield_now().await;
            provider.set_interface_up(&loopback.name, false);
        };
        let (rd_res, ()) = tokio::join!(read_fut, trigger_fut);
        assert!(matches!(
            rd_res,
            Err(NetError::KillSwitchEngaged { ref interface }) if interface == &loopback.name
        ));
        assert!(matches!(
            wr.write(b"leak-attempt").await,
            Err(NetError::KillSwitchEngaged { ref interface }) if interface == &loopback.name
        ));
    }

    #[test]
    fn find_iface_in_slice_matches_guid_case_insensitively_and_windows_names() {
        let ifaces = vec![OsInterfaceInfo {
            index: InterfaceIndex(7),
            name: "WireGuard-Tunnel".to_owned(),
            is_up: true,
            ipv4_addrs: vec![Ipv4Addr::new(10, 66, 0, 2)],
            ipv6_addrs: Vec::new(),
            dns_servers: Vec::new(),
            os_luid: None,
            os_guid: Some("{A1B2C3D4-0001-0002-0003-010203040506}".to_owned()),
        }];

        // GUID matching is case-insensitive on all platforms.
        let by_lower_guid = find_iface_in_slice(&ifaces, "{a1b2c3d4-0001-0002-0003-010203040506}");
        assert_eq!(by_lower_guid.map(|i| i.index), Some(InterfaceIndex(7)));

        // Windows interface names are matched case-insensitively; POSIX names stay exact.
        let by_lower_name = find_iface_in_slice(&ifaces, "wireguard-tunnel");
        #[cfg(windows)]
        assert_eq!(by_lower_name.map(|i| i.index), Some(InterfaceIndex(7)));
        #[cfg(not(windows))]
        assert!(by_lower_name.is_none());

        // `collect_forbidden_local_ips` skips the bound interface via GUID regardless of casing.
        let policy = CompartmentPolicy::VpnInterface {
            if_name: "{a1b2c3d4-0001-0002-0003-010203040506}".to_owned(),
            address_family: AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        };
        assert!(collect_forbidden_local_ips(&policy, &ifaces).is_empty());
    }

    #[tokio::test]
    async fn os_interface_provider_async_paths_offload_blocking_enum_off_tokio_worker() {
        let loopback = active_loopback_iface();
        let worker_tid = std::thread::current().id();
        let enum_threads: Arc<Mutex<Vec<std::thread::ThreadId>>> = Arc::new(Mutex::new(Vec::new()));
        let enum_threads_c = Arc::clone(&enum_threads);
        let init_done = Arc::new(AtomicBool::new(false));
        let init_done_c = Arc::clone(&init_done);
        let loop_clone = loopback.clone();

        let provider = Arc::new(
            OsInterfaceProvider::with_enumerator(Arc::new(move || {
                if init_done_c.load(Ordering::Acquire) {
                    enum_threads_c
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(std::thread::current().id());
                    std::thread::sleep(Duration::from_millis(15));
                }
                Ok(vec![loop_clone.clone()])
            }))
            .unwrap_or_else(|e| panic!("provider init: {e}")),
        );
        init_done.store(true, Ordering::Release);

        // Concurrent Tokio task must continue making progress on a current-thread runtime
        // while `try_snapshot_async()` and `connect_tcp()` run blocking OS enumeration.
        let ticks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ticks_c = Arc::clone(&ticks);
        let ticker = tokio::spawn(async move {
            for _ in 0..20_u8 {
                ticks_c.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });

        let snap_res = provider.try_snapshot_async().await;
        assert!(snap_res.is_ok());

        let compartment = NetworkCompartment::new(NetworkCompartmentConfig {
            policy: CompartmentPolicy::VpnInterface {
                if_name: loopback.name.clone(),
                address_family: AddressFamilyPolicy::Ipv4Only,
                strict_kill_switch: true,
                suppress_v6_if_v4_only: true,
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            tls: empty_tls(),
            interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
            bootstrap_hosts: BTreeMap::new(),
            clock: Arc::new(SystemClock::new()),
            connect_timeout_ms: 5_000,
            dns_timeout_ms: 5_000,
        });

        let Ok(mut listener) = compartment.listen_tcp(0).await else {
            panic!("listen_tcp must succeed");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("local_addr");
        };
        let (acc_res, cli_res) = tokio::join!(
            listener.accept(),
            compartment.connect_tcp(TargetEndpoint::SocketAddr(addr)),
        );
        assert!(acc_res.is_ok());
        assert!(cli_res.is_ok());
        let _ = ticker.await;
        assert!(ticks.load(Ordering::Relaxed) >= 5);

        let recorded = enum_threads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert!(!recorded.is_empty());
        for tid in recorded {
            assert_ne!(
                tid, worker_tid,
                "blocking OS interface enumeration must not execute on Tokio async worker thread"
            );
        }
    }

    #[test]
    fn dns_record_cache_respects_ttl_bounds_and_invalidates_on_epoch_and_pool_gen() {
        let mut cache = DnsRecordCache::default();
        let key = DnsCacheKey {
            policy_tag: "dot:vpn".to_owned(),
            iface_name: Some("tun0".to_owned()),
            host: "tracker.example".to_owned(),
            family_code: 2,
        };
        let ips = vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))];

        // TTL == 0 must not be cached.
        cache.insert(key.clone(), ips.clone(), 0, 1_000, 1, 1);
        assert!(cache.lookup(&key, 1_000, 1, 1).is_none());

        // TTL == 5s is cached until 6_000 ms.
        cache.insert(key.clone(), ips.clone(), 5, 1_000, 1, 1);
        assert_eq!(cache.lookup(&key, 5_999, 1, 1), Some(ips.clone()));
        assert!(cache.lookup(&key, 6_000, 1, 1).is_none());

        // Epoch bump or pool generation bump invalidates cached entries immediately.
        cache.insert(key.clone(), ips.clone(), 30, 10_000, 1, 1);
        assert!(cache.lookup(&key, 10_100, 2, 1).is_none());
        cache.insert(key.clone(), ips.clone(), 30, 10_000, 2, 1);
        assert!(cache.lookup(&key, 10_100, 2, 2).is_none());

        // Capacity stays bounded at MAX_DNS_CACHE_ENTRIES.
        for idx in 0..MAX_DNS_CACHE_ENTRIES.saturating_add(32) {
            let k = DnsCacheKey {
                host: format!("h{idx}.example"),
                ..key.clone()
            };
            cache.insert(k, ips.clone(), 60, 20_000, 2, 2);
        }
        assert_eq!(cache.entries.len(), MAX_DNS_CACHE_ENTRIES);
    }

    #[tokio::test]
    async fn dot_and_doh_resolve_a_and_aaaa_concurrently_for_dual_stack() {
        for is_doh in [false, true] {
            let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
                .await
                .unwrap_or_else(|e| panic!("bind: {e}"));
            let listen_addr = listener
                .local_addr()
                .unwrap_or_else(|e| panic!("local_addr: {e}"));

            let (tx_both, rx_both) = tokio::sync::oneshot::channel::<bool>();
            let accept_task = tokio::spawn(async move {
                let Ok((_s1, _)) = listener.accept().await else {
                    let _ = tx_both.send(false);
                    return;
                };
                // If A and AAAA are resolved concurrently, the second connection arrives
                // immediately while the first connection is still open (long before the 300ms DNS timeout).
                let second =
                    tokio::time::timeout(Duration::from_millis(120), listener.accept()).await;
                let ok = second.is_ok();
                let _ = tx_both.send(ok);
            });

            let dns_policy = if is_doh {
                DnsPolicy::BoundDoH {
                    endpoints: vec![format!("https://{listen_addr}/dns-query")],
                }
            } else {
                DnsPolicy::BoundDoT {
                    endpoints: vec![format!("{listen_addr}#dns.example")],
                }
            };
            let compartment = NetworkCompartment::new(NetworkCompartmentConfig {
                policy: CompartmentPolicy::Clearnet { dns_policy },
                tls: empty_tls(),
                interface_provider: Arc::new(MockInterfaceProvider::new(vec![
                    active_loopback_iface(),
                ])),
                bootstrap_hosts: BTreeMap::new(),
                clock: Arc::new(SystemClock::new()),
                connect_timeout_ms: 5_000,
                dns_timeout_ms: 300,
            });

            let res = compartment
                .dns
                .resolve("dualstack.example", AddressFamilyPolicy::AutoFromInterface)
                .await;
            assert!(res.is_err());
            let _ = accept_task.await;
            let both_arrived_concurrently = rx_both.await.unwrap_or(false);
            assert!(
                both_arrived_concurrently,
                "is_doh={is_doh}: expected A and AAAA queries to dial concurrently"
            );
        }
    }
}
