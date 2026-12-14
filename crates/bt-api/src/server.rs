//! `bt-api` control-plane server combining mandatory zero-TCP Local IPC
//! (`0600` UDS / Owner-only DACL Named Pipe) with optional Clearnet-only LAN HTTPS.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bt_core::SessionHandle;
use bt_net::{
    CompartmentPolicy, MockInterfaceProvider, NetError, OsInterfaceProvider, RustlsServerStream,
    TransportListener, listen_explicit_lan_tcp, validate_explicit_lan_bind_addr,
    vpn_exit_ips_for_policy,
};
use bt_sim::Clock;
use bt_sys::ipc::{LocalIpcEndpoint, LocalIpcListener};
use bt_sys::net::OsInterfaceInfo;
use parking_lot::Mutex;
use sha2::{Digest as _, Sha256};
use tokio::sync::{Semaphore, watch};

use crate::RbacScope;
use crate::auth::{AuthStore, QrPairingTicket};
use crate::error::ControlError;
use crate::http::{ApiRuntime, PeerOrigin, serve_http_connection};
use crate::security::{SecurityConfig, normalize_ip};
use crate::stream_io::TransportStreamIo;
use crate::sync::SharedSnapshotStore;
use crate::tls::LanTlsIdentity;

/// Maximum concurrent remote LAN HTTPS connections accepted (acquired before TLS handshake).
pub const DEFAULT_MAX_LAN_CONNECTIONS: usize = 128;
/// Maximum concurrent remote LAN HTTPS connections per normalized IP (before TLS handshake).
pub const DEFAULT_MAX_LAN_PER_IP_CONNECTIONS: usize = 16;
/// Maximum duration allowed for completing a LAN HTTPS TLS handshake (`5 s`).
pub const LAN_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Backoff duration after transient listener accept errors (`50 ms`).
pub const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// Buckets client IPs for per-origin connection limiting: IPv4 by `/32`, IPv6 by `/64`
/// (prevents SLAAC `/64` address rotation from exhausting all global LAN permits).
#[must_use]
pub fn conn_tracker_bucket(ip: IpAddr) -> IpAddr {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let masked = u128::from(v6) & 0xFFFF_FFFF_FFFF_FFFF_0000_0000_0000_0000_u128;
            IpAddr::V6(Ipv6Addr::from(masked))
        }
    }
}

#[derive(Default)]
struct PerIpConnTracker {
    counts: Mutex<HashMap<IpAddr, usize>>,
}

struct PerIpConnGuard {
    tracker: Arc<PerIpConnTracker>,
    ip: IpAddr,
}

impl Drop for PerIpConnGuard {
    fn drop(&mut self) {
        let mut counts = self.tracker.counts.lock();
        if let Some(cnt) = counts.get_mut(&self.ip) {
            if *cnt <= 1 {
                counts.remove(&self.ip);
            } else {
                *cnt = cnt.saturating_sub(1);
            }
        }
    }
}

impl PerIpConnTracker {
    fn try_acquire(self: &Arc<Self>, ip: IpAddr, max_per_ip: usize) -> Option<PerIpConnGuard> {
        let bucket = conn_tracker_bucket(ip);
        let mut counts = self.counts.lock();
        let cur = counts.get(&bucket).copied().unwrap_or(0);
        if cur >= max_per_ip {
            return None;
        }
        counts.insert(bucket, cur.saturating_add(1));
        Some(PerIpConnGuard {
            tracker: Arc::clone(self),
            ip: bucket,
        })
    }
}

/// Optional opt-in Clearnet LAN HTTPS listener configuration.
#[derive(Clone)]
pub struct LanHttpsConfig {
    /// Explicit unicast LAN IP to bind (NEVER `0.0.0.0`, `::`, multicast, or VPN exit IP).
    pub bind_ip: IpAddr,
    /// Bound port (`0` for ephemeral OS/sim port).
    pub bind_port: u16,
    /// Optional `.local` mDNS hostname included in certificate SAN + Host allowlist.
    pub mdns_hostname: Option<String>,
    /// Active network compartment policy checked to prevent binding over VPN tunnel interfaces.
    pub compartment_policy: CompartmentPolicy,
    /// Optional custom OS interface list (when `None`, uses live [`OsInterfaceProvider`]).
    pub os_interfaces: Option<Vec<OsInterfaceInfo>>,
    /// Optional pre-generated certificate identity (regenerated if `None`).
    pub tls_identity: Option<LanTlsIdentity>,
}

/// Top-level startup configuration for [`ControlPlaneServer`].
pub struct ControlServerConfig {
    pub local_ipc: LocalIpcEndpoint,
    pub security: SecurityConfig,
    pub lan_https: Option<LanHttpsConfig>,
    /// Optional pre-bound [`TransportListener`] (for deterministic `SimNetHarness` tests).
    pub lan_listener_override: Option<Box<dyn TransportListener>>,
    pub snapshot_tick_ms: u64,
}

/// Running `bt-api` control-plane server owning IPC and optional LAN HTTPS listener tasks.
pub struct ControlPlaneServer {
    runtime: Arc<ApiRuntime>,
    local_ipc_endpoint: LocalIpcEndpoint,
    lan_listen_addr: Option<SocketAddr>,
    tls_identity: Option<LanTlsIdentity>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl ControlPlaneServer {
    /// Starts the control-plane server over zero-TCP Local IPC and optional opt-in LAN HTTPS.
    pub async fn start(
        session: SessionHandle,
        clock: Arc<dyn Clock>,
        auth: Arc<AuthStore>,
        config: ControlServerConfig,
    ) -> Result<Self, ControlError> {
        Self::start_with_setup(session, clock, auth, config, |_| Ok(())).await
    }

    /// Starts the control-plane server and runs `before_accept` after binding listeners and
    /// creating [`ApiRuntime`], but strictly before spawning IPC/LAN accept loops.
    pub async fn start_with_setup<F>(
        session: SessionHandle,
        clock: Arc<dyn Clock>,
        auth: Arc<AuthStore>,
        mut config: ControlServerConfig,
        before_accept: F,
    ) -> Result<Self, ControlError>
    where
        F: FnOnce(&Arc<ApiRuntime>) -> Result<(), ControlError>,
    {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let snapshots = Arc::new(SharedSnapshotStore::default());

        let listener_override = config.lan_listener_override.take();
        let (lan_listener, lan_addr, tls_identity) = match config.lan_https.take() {
            Some(lan_cfg) => {
                let id = match lan_cfg.tls_identity {
                    Some(existing) => existing,
                    None => {
                        LanTlsIdentity::generate(lan_cfg.bind_ip, lan_cfg.mdns_hostname.as_deref())?
                    }
                };

                let vpn_ips = match lan_cfg.os_interfaces {
                    Some(ref ifaces) => vpn_exit_ips_for_policy(
                        &lan_cfg.compartment_policy,
                        &MockInterfaceProvider::new(ifaces.clone()),
                    ),
                    None => {
                        let os_prov = OsInterfaceProvider::new()?;
                        vpn_exit_ips_for_policy(&lan_cfg.compartment_policy, &os_prov)
                    }
                };
                for ov in &config.security.overlay_authorities {
                    if let Some(ov_ip) = ov.host_ip()
                        && vpn_ips
                            .iter()
                            .any(|vip| normalize_ip(*vip) == normalize_ip(ov_ip))
                    {
                        return Err(ControlError::Net(NetError::PolicyRejected(format!(
                            "refusing to advertise active torrent VPN tunnel IP {} as overlay endpoint",
                            ov.authority
                        ))));
                    }
                }

                let listener: Box<dyn TransportListener> = match listener_override {
                    Some(custom) => {
                        let bound = custom.local_addr()?;
                        validate_explicit_lan_bind_addr(bound, &vpn_ips)?;
                        custom
                    }
                    None => {
                        let target_addr = SocketAddr::new(lan_cfg.bind_ip, lan_cfg.bind_port);
                        match lan_cfg.os_interfaces {
                            Some(ref ifaces) => listen_explicit_lan_tcp(
                                target_addr,
                                &lan_cfg.compartment_policy,
                                &MockInterfaceProvider::new(ifaces.clone()),
                            )?,
                            None => {
                                let os_prov = OsInterfaceProvider::new()?;
                                listen_explicit_lan_tcp(
                                    target_addr,
                                    &lan_cfg.compartment_policy,
                                    &os_prov,
                                )?
                            }
                        }
                    }
                };
                let bound = listener.local_addr()?;
                let authority = format_authority(bound);
                add_allowed_host_if_missing(&mut config.security.allowed_hosts, &authority);
                if let Some(ref mdns) = id.mdns_hostname {
                    add_allowed_host_if_missing(
                        &mut config.security.allowed_hosts,
                        &format!("{mdns}:{}", bound.port()),
                    );
                }
                let overlays = config.security.overlay_authorities.clone();
                for ov in overlays {
                    add_allowed_host_if_missing(&mut config.security.allowed_hosts, &ov.authority);
                    add_allowed_origin_if_missing(
                        &mut config.security.allowed_origins,
                        &format!("https://{}", ov.authority),
                    );
                }
                (Some(listener), Some(bound), Some(id))
            }
            None => (None, None, None),
        };

        let runtime = Arc::new(ApiRuntime::new(
            session.clone(),
            clock,
            Arc::clone(&snapshots),
            auth,
            config.security,
            shutdown_tx.clone(),
        ));
        if let Some(bound) = lan_addr {
            *runtime.lan_authority.write() = Some(format_authority(bound));
        }
        if let Some(ref id) = tls_identity {
            *runtime.cert_spki_sha256_hex.write() = Some(id.current_spki_sha256_hex());
        }

        // Default control-plane endpoint: zero-TCP OS-authenticated local IPC (`0600` UDS / Owner DACL Pipe).
        let ipc_listener = LocalIpcListener::bind(config.local_ipc)?;
        let bound_ipc = ipc_listener.endpoint().clone();

        before_accept(&runtime)?;

        let mut tasks = Vec::new();
        let sync_task = snapshots.spawn_session_sync_loop(
            session,
            shutdown_rx.clone(),
            config.snapshot_tick_ms,
        );
        tasks.push(sync_task);
        tasks.push(runtime.spawn_interface_cache_loop(shutdown_rx.clone()));

        tasks.push(spawn_ipc_accept_loop(
            ipc_listener,
            Arc::clone(&runtime),
            shutdown_rx.clone(),
        ));

        if let (Some(listener), Some(id)) = (lan_listener, tls_identity.as_ref()) {
            if let Some((cert_path, key_path)) = id.custom_pem_paths() {
                tasks.push(spawn_tls_reload_loop(
                    cert_path.to_path_buf(),
                    key_path.to_path_buf(),
                    id.clone(),
                    Arc::clone(&runtime),
                    shutdown_rx.clone(),
                ));
            }
            tasks.push(spawn_lan_https_accept_loop(
                listener,
                Arc::clone(&id.server_config),
                Arc::clone(&runtime),
                shutdown_rx,
            ));
        }

        Ok(Self {
            runtime,
            local_ipc_endpoint: bound_ipc,
            lan_listen_addr: lan_addr,
            tls_identity,
            shutdown_tx,
            tasks,
        })
    }

    /// Returns the bound owner-only local IPC endpoint (`0600` UDS or Windows Named Pipe).
    #[must_use]
    pub const fn local_ipc_endpoint(&self) -> &LocalIpcEndpoint {
        &self.local_ipc_endpoint
    }

    /// Returns the explicit LAN HTTPS listener socket address, or `None` when disabled
    /// (zero open localhost/LAN TCP ports in default local IPC mode).
    #[must_use]
    pub const fn lan_listen_addr(&self) -> Option<SocketAddr> {
        self.lan_listen_addr
    }

    /// Returns the generated ECDSA P-256 LAN TLS identity, if LAN HTTPS is active.
    #[must_use]
    pub const fn tls_identity(&self) -> Option<&LanTlsIdentity> {
        self.tls_identity.as_ref()
    }

    /// Returns shared runtime state (snapshot engine, auth store, rate limiter, shutdown watch).
    #[must_use]
    pub fn runtime(&self) -> &Arc<ApiRuntime> {
        &self.runtime
    }

    /// Registers the opt-in [`UpdateService`] on the underlying [`ApiRuntime`].
    pub fn set_update_service(&self, service: Arc<dyn crate::http::UpdateService>) {
        self.runtime.set_update_service(service);
    }

    /// Registers the runtime [`DebugLogService`] on the underlying [`ApiRuntime`].
    pub fn set_debug_log_service(&self, service: Arc<dyn crate::http::DebugLogService>) {
        self.runtime.set_debug_log_service(service);
    }

    /// Subscribes to daemon shutdown notifications (triggered by `/api/v1/admin/shutdown` or
    /// programmatic [`Self::shutdown`]).
    #[must_use]
    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    /// Registers an externally supplied bootstrap bearer token on the underlying [`AuthStore`].
    pub fn register_bootstrap_token(
        &self,
        scope: RbacScope,
        raw_token: &str,
    ) -> Result<String, ControlError> {
        self.runtime.auth.register_bootstrap_token(scope, raw_token)
    }

    /// Mints a fresh single-use 120s QR pairing URL (plus configured overlay endpoints) when LAN HTTPS is enabled.
    pub fn create_qr_pairing(&self, scope: RbacScope) -> Result<QrPairingTicket, ControlError> {
        let authority = self
            .runtime
            .lan_authority
            .read()
            .clone()
            .ok_or_else(|| ControlError::BadRequest("LAN HTTPS is not enabled".to_owned()))?;
        let fp = self
            .runtime
            .cert_spki_sha256_hex
            .read()
            .clone()
            .unwrap_or_default();
        self.runtime.auth.create_qr_pairing_with_overlays(
            &authority,
            &self.runtime.security.overlay_authorities,
            &fp,
            scope,
        )
    }

    /// Manually triggers an immediate reload of custom `--tls-cert` / `--tls-key` PEM files,
    /// returning the updated SPKI SHA-256 fingerprint on success (or `Ok(None)` for self-signed).
    pub fn reload_tls_cert(&self) -> Result<Option<String>, ControlError> {
        let Some(ref id) = self.tls_identity else {
            return Ok(None);
        };
        let updated = id.reload_if_custom()?;
        if let Some(ref spki) = updated {
            *self.runtime.cert_spki_sha256_hex.write() = Some(spki.clone());
        }
        Ok(updated)
    }

    /// Stops listener accept loops and background sync task cleanly.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for task in &self.tasks {
            task.abort();
        }
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

fn spawn_ipc_accept_loop(
    mut listener: LocalIpcListener,
    runtime: Arc<ApiRuntime>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                res = listener.accept() => {
                    match res {
                        Ok(stream) => {
                            let rt = Arc::clone(&runtime);
                            tokio::spawn(async move {
                                serve_http_connection(stream, PeerOrigin::LocalIpc, rt).await;
                            });
                        }
                        Err(err) => {
                            eprintln!("[bt-api] IPC accept error (retrying in 50ms): {err}");
                            tokio::select! {
                                biased;
                                changed = shutdown_rx.changed() => {
                                    if changed.is_err() || *shutdown_rx.borrow() {
                                        break;
                                    }
                                }
                                () = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => {}
                            }
                            continue;
                        }
                    }
                }
            }
        }
    })
}

fn spawn_lan_https_accept_loop(
    mut listener: Box<dyn TransportListener>,
    server_config: Arc<rustls::ServerConfig>,
    runtime: Arc<ApiRuntime>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let global_sem = Arc::new(Semaphore::new(DEFAULT_MAX_LAN_CONNECTIONS));
    let per_ip = Arc::new(PerIpConnTracker::default());
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                res = listener.accept() => {
                    match res {
                        Ok((raw_stream, remote_addr)) => {
                            let Ok(global_permit) = Arc::clone(&global_sem).try_acquire_owned() else {
                                drop(raw_stream);
                                continue;
                            };
                            let bucket_ip = conn_tracker_bucket(remote_addr.ip());
                            let Some(ip_guard) =
                                per_ip.try_acquire(bucket_ip, DEFAULT_MAX_LAN_PER_IP_CONNECTIONS)
                            else {
                                drop(global_permit);
                                drop(raw_stream);
                                continue;
                            };
                            let cfg = Arc::clone(&server_config);
                            let rt = Arc::clone(&runtime);
                            tokio::spawn(async move {
                                let _global_permit = global_permit;
                                let _ip_guard = ip_guard;
                                let tls_timeout = rt.http_timeouts.read().tls_handshake;
                                let handshake = tokio::time::timeout(
                                    tls_timeout,
                                    RustlsServerStream::accept(raw_stream, cfg),
                                )
                                .await;
                                if let Ok(Ok(tls_stream)) = handshake {
                                    serve_http_connection(
                                        TransportStreamIo(tls_stream),
                                        PeerOrigin::RemoteTls(remote_addr),
                                        rt,
                                    )
                                    .await;
                                }
                            });
                        }
                        Err(err) => {
                            eprintln!("[bt-api] LAN HTTPS accept error (retrying in 50ms): {err}");
                            tokio::select! {
                                biased;
                                changed = shutdown_rx.changed() => {
                                    if changed.is_err() || *shutdown_rx.borrow() {
                                        break;
                                    }
                                }
                                () = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => {}
                            }
                            continue;
                        }
                    }
                }
            }
        }
    })
}

fn format_authority(addr: SocketAddr) -> String {
    match addr.ip() {
        IpAddr::V4(v4) => format!("{v4}:{}", addr.port()),
        IpAddr::V6(v6) => format!("[{v6}]:{}", addr.port()),
    }
}

fn add_allowed_host_if_missing(hosts: &mut Vec<String>, candidate: &str) {
    let lower = candidate.to_ascii_lowercase();
    if !hosts.iter().any(|h| h.eq_ignore_ascii_case(&lower)) {
        hosts.push(lower);
    }
}

fn add_allowed_origin_if_missing(origins: &mut Vec<String>, candidate: &str) {
    let lower = candidate.to_ascii_lowercase();
    if !origins.iter().any(|o| o.eq_ignore_ascii_case(&lower)) {
        origins.push(lower);
    }
}

fn read_bounded_bytes(path: &Path) -> Option<Vec<u8>> {
    let meta = std::fs::metadata(path).ok()?;
    let max_bytes = u64::try_from(crate::tls::MAX_PEM_FILE_BYTES).unwrap_or(u64::MAX);
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    if bytes.len() > crate::tls::MAX_PEM_FILE_BYTES {
        return None;
    }
    Some(bytes)
}

fn hash_cert_and_key_files(cert_path: &Path, key_path: &Path) -> Option<[u8; 32]> {
    let cert_bytes = read_bounded_bytes(cert_path)?;
    let key_bytes = zeroize::Zeroizing::new(read_bounded_bytes(key_path)?);
    let mut h = Sha256::new();
    h.update((cert_bytes.len() as u64).to_le_bytes());
    h.update(&cert_bytes);
    h.update((key_bytes.len() as u64).to_le_bytes());
    h.update(&*key_bytes);
    Some(h.finalize().into())
}

fn spawn_tls_reload_loop(
    cert_path: PathBuf,
    key_path: PathBuf,
    identity: LanTlsIdentity,
    runtime: Arc<ApiRuntime>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let poll_interval = Duration::from_millis(identity.reload_interval_ms().max(50));
    let mut last_hash = hash_cert_and_key_files(&cert_path, &key_path);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                () = tokio::time::sleep(poll_interval) => {}
            }
            let c_path = cert_path.clone();
            let k_path = key_path.clone();
            let id_clone = identity.clone();
            let reload_outcome = tokio::task::spawn_blocking(move || {
                let cur_hash = hash_cert_and_key_files(&c_path, &k_path);
                if cur_hash.is_some() && cur_hash != last_hash {
                    let res = id_clone.reload_if_custom();
                    Some((cur_hash, res))
                } else {
                    None
                }
            })
            .await;

            if let Ok(Some((cur_hash, reload_res))) = reload_outcome {
                match reload_res {
                    Ok(Some(new_spki)) => {
                        last_hash = cur_hash;
                        *runtime.cert_spki_sha256_hex.write() = Some(new_spki);
                    }
                    Ok(None) => {}
                    Err(err) => {
                        eprintln!("[bt-api] TLS PEM reload skipped (keeping active cert): {err}");
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    use bt_core::{
        NetworkSettingsSnapshot, SessionConfig, SessionOptions, SessionSupervisor, SwarmDisk,
    };
    use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
    use bt_net::{DnsPolicy, SimNetHarness, StrictTlsConfig};
    use bt_sim::{SimClock, SimDisk, SimDiskConfig};
    use bt_state::EphemeralStateStore;
    use bt_sys::ipc::LocalIpcStream;

    use crate::ControlClient;
    use crate::auth::RateLimitConfig;
    use crate::http::{RoleSandboxStatus, SandboxDiagnosticsView};

    fn must<T, E: std::fmt::Display>(res: Result<T, E>, msg: &str) -> T {
        match res {
            Ok(v) => v,
            Err(err) => panic!("{msg}: {err}"),
        }
    }

    async fn spawn_test_session(
        tag: &str,
    ) -> (PathBuf, LocalIpcEndpoint, Arc<SimClock>, SessionHandle) {
        let mut raw = [0_u8; 4];
        must(getrandom::fill(&mut raw), "temp dir nonce");
        let id = u32::from_le_bytes(raw);
        let dir = std::env::temp_dir().join(format!("bt-srv-{tag}-{id:08x}"));
        must(std::fs::create_dir_all(&dir), "mkdir tmp");
        let ipc = LocalIpcEndpoint::from_data_dir(&dir);

        let clock = Arc::new(SimClock::new());
        let harness = SimNetHarness::new(0x5E20_0001_u64 ^ u64::from(id));
        harness.add_interface("lan0", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 20, 10))]);
        let tls = must(StrictTlsConfig::with_custom_roots(Vec::new()), "empty tls");
        let transport = Arc::new(harness.transport(
            CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "lan0",
            tls.clone(),
        ));
        let sim_disk = SimDisk::new(SimDiskConfig::default(), 0x5E20_0002_u64 ^ u64::from(id));
        let backend = Arc::new(SimStorageBackend::new(sim_disk));
        let clock_dyn: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
        let disk = Arc::new(BtDiskEngine::with_backend(
            DiskConfig {
                probe_io_uring: false,
                io_threads: 1,
                hash_threads: 1,
                ..DiskConfig::default()
            },
            backend as Arc<dyn bt_disk::StorageBackend>,
            Arc::clone(&clock_dyn),
        ));
        let state = Arc::new(EphemeralStateStore::new_locked());
        let mut opts = SessionOptions::new(
            SessionConfig {
                swarm_shards: 2,
                ..SessionConfig::default()
            },
            tls,
        );
        opts.listen_port = 0;
        opts.enable_dht = false;
        opts.rng_seed = Some(0x5E20_0003_u64 ^ u64::from(id));
        let session = must(
            SessionSupervisor::start(
                opts,
                clock_dyn,
                transport,
                disk as Arc<dyn SwarmDisk>,
                state,
            )
            .await,
            "SessionSupervisor::start",
        );
        (dir, ipc, clock, session)
    }

    #[tokio::test]
    async fn start_with_setup_publishes_initial_state_before_accepting_ipc() {
        let (tmp_dir, ipc, clock, session) = spawn_test_session("ready").await;
        let auth = Arc::new(AuthStore::new(
            Arc::clone(&clock) as Arc<dyn Clock>,
            RateLimitConfig::default(),
        ));
        let cfg = ControlServerConfig {
            local_ipc: ipc.clone(),
            security: SecurityConfig::default(),
            lan_https: None,
            lan_listener_override: None,
            snapshot_tick_ms: 50,
        };

        let expected_sandbox = SandboxDiagnosticsView {
            engine: Some(RoleSandboxStatus {
                tier: "enforced".to_owned(),
                landlock_abi: Some(5),
                seccomp_mode: Some("denylist".to_owned()),
                job_object_applied: false,
                mitigations_applied: false,
                restricted_token_or_lpac: false,
                seatbelt_applied: false,
                wfp_active_vpn_luid: None,
                detail: "test engine sandbox".to_owned(),
            }),
            parser_worker: None,
            exec_launcher: None,
            wfp_helper: None,
        };
        let sandbox_clone = expected_sandbox.clone();

        let server = must(
            ControlPlaneServer::start_with_setup(
                session.clone(),
                Arc::clone(&clock) as Arc<dyn Clock>,
                auth,
                cfg,
                move |runtime| {
                    runtime.set_sandbox_diagnostics(Some(sandbox_clone));
                    runtime
                        .automation()
                        .update_network_settings(NetworkSettingsSnapshot {
                            compartment_mode: Some("clearnet".to_owned()),
                            ..NetworkSettingsSnapshot::default()
                        });
                    Ok(())
                },
            )
            .await,
            "ControlPlaneServer::start_with_setup",
        );

        let client = ControlClient::for_local_ipc(ipc);
        let status = must(client.status().await, "first GET /api/v1/status");
        assert_eq!(status.sandbox_tiers, Some(expected_sandbox));

        let net_resp = must(
            client
                .raw_request("GET", "/api/v1/admin/network", &[], None)
                .await,
            "GET /api/v1/admin/network",
        );
        assert_eq!(net_resp.status, 200);
        let net_json: serde_json::Value = must(net_resp.json(), "decode network settings");
        assert_eq!(
            net_json
                .get("network")
                .and_then(|n| n.get("compartment_mode"))
                .and_then(serde_json::Value::as_str),
            Some("clearnet")
        );

        server.shutdown().await;
        session.shutdown().await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn start_with_setup_abort_skips_accept_loop() {
        let (tmp_dir, ipc, clock, session) = spawn_test_session("abort").await;
        let auth = Arc::new(AuthStore::new(
            Arc::clone(&clock) as Arc<dyn Clock>,
            RateLimitConfig::default(),
        ));
        let cfg = ControlServerConfig {
            local_ipc: ipc.clone(),
            security: SecurityConfig::default(),
            lan_https: None,
            lan_listener_override: None,
            snapshot_tick_ms: 50,
        };

        let start_res = ControlPlaneServer::start_with_setup(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            auth,
            cfg,
            |_runtime| Err(ControlError::BadRequest("setup aborted".to_owned())),
        )
        .await;
        assert!(
            matches!(start_res, Err(ControlError::BadRequest(ref msg)) if msg == "setup aborted")
        );

        // Neither the Unix socket nor Named Pipe accept loop may be serving after abort.
        let connect_res =
            tokio::time::timeout(Duration::from_millis(250), LocalIpcStream::connect(&ipc)).await;
        assert!(
            matches!(connect_res, Ok(Err(_)) | Err(_)),
            "aborted server unexpectedly accepted Local IPC connection"
        );

        session.shutdown().await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
