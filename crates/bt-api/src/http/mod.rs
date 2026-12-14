//! Shared HTTP/1.1 + RFC 6455 WebSocket + RFC 9110 Range router (`bt-api`).

pub(crate) mod routes_automation;
mod routes_clusters;
mod routes_lifecycle;
mod routes_system;
mod routes_torrents;
mod routes_torrents_ingest;
mod routes_trackers;
mod routes_updates;
mod types;
mod wire;
mod ws_handler;

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use bt_core::{AutomationManager, SessionHandle, WebhookDispatcher};
use bt_metainfo::TorrentId;
use bt_net::CompartmentPolicy;
use bt_sim::Clock;
use tokio::sync::{Semaphore, watch};

use crate::auth::{ApiAction, AuthContext, AuthStore, check_rbac_scope};
use crate::error::ControlError;
use crate::security::{SecurityConfig, validate_save_path_against};
use crate::stream_io::StreamIo;
use crate::sync::SharedSnapshotStore;
use crate::{ApiError, RbacScope};

pub use routes_clusters::{
    ClusterRelocateRequest, ClusterRelocateResponse, LinkedClusterConflictResponse,
    RemoveTorrentResponse,
};
pub(crate) use routes_clusters::{handle_qbt_delete_torrents, parse_delete_mode_str};
pub(crate) use routes_trackers::apply_matching_tracker_policy;
pub use routes_updates::UpdateService;
pub use types::{
    AddTorrentRequest, AddTorrentResponse, AdminHooksUpdateRequest, AdminNetworkUpdateRequest,
    AdminNetworkUpdateResponse, CreatePairQrRequest, CreateTorrentRequest, CreateTorrentResponse,
    DEFAULT_RELEASE_MANIFEST_URL, DEFAULT_UPDATE_CHECK_INTERVAL_HOURS, DebugLogConfigPatch,
    DebugLogStatusView, DiagnosticsBundle, DiagnosticsScheduleSummary, FileEntryView,
    HTTP_BODY_READ_TIMEOUT, HTTP_HEADER_READ_TIMEOUT, HTTP_KEEPALIVE_IDLE_TIMEOUT,
    ImportTorrentRequest, ImportTorrentResponse, LoginRequest, MAX_HTTP_BODY_BYTES,
    MAX_HTTP_HEADER_BYTES, MAX_UNAUTH_BODY_BYTES, MAX_UPDATE_CHECK_INTERVAL_HOURS,
    MIN_UPDATE_CHECK_INTERVAL_HOURS, MintTokenRequest, OrphanScanRequest, OrphanSweepRequest,
    PairExchangeRequest, ParsedHttpRequestHead, PrivacyHealthView, RoleSandboxStatus,
    STREAM_WRITE_TIMEOUT, SandboxDiagnosticsView, ScheduleResponse, SelectFilesRequest,
    StatusResponse, TorrentFilesResponse, TorrentOptionsRequest, TorrentTrackersResponse,
    TrackerDomainSummaryEntry, TrackerEntryView, TrackerPoliciesPutRequest,
    TrackerPoliciesResponse, TrackerSummaryResponse, UpdateArtifactView, UpdateCandidateView,
    UpdateConfig, UpdateConfigPatch, UpdateDownloadReport, UpdateDownloadRequest,
    UpdateStatusSnapshot, WS_IDLE_TIMEOUT, WS_RESYNC_COOLDOWN_MS,
};
pub(crate) use types::{ConnectionAction, ParsedHttpRequest};
pub use wire::parse_http_request_head;
pub(crate) use wire::{
    parse_query_params, percent_decode, write_json_response, write_text_response,
};
pub use ws_handler::stream_content_type_for_path;

/// Configurable HTTP/TLS/WS connection timeouts (defaults to 30s idle, 5s header, 15s body, 5s TLS, 10s stream write, 60s WS idle).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpTimeouts {
    pub keepalive_idle: Duration,
    pub header_read: Duration,
    pub body_read: Duration,
    pub tls_handshake: Duration,
    pub stream_write: Duration,
    pub ws_idle: Duration,
}

impl Default for HttpTimeouts {
    fn default() -> Self {
        Self {
            keepalive_idle: HTTP_KEEPALIVE_IDLE_TIMEOUT,
            header_read: HTTP_HEADER_READ_TIMEOUT,
            body_read: HTTP_BODY_READ_TIMEOUT,
            tls_handshake: crate::server::LAN_TLS_HANDSHAKE_TIMEOUT,
            stream_write: STREAM_WRITE_TIMEOUT,
            ws_idle: WS_IDLE_TIMEOUT,
        }
    }
}

/// Callback returning bounded, redacted recent log lines for diagnostics export.
pub type DiagnosticsLogTailReader = Arc<dyn Fn() -> Vec<String> + Send + Sync>;

/// Application-supplied runtime Debug Mode & log tail controller registered on [`ApiRuntime`].
pub trait DebugLogService: Send + Sync {
    /// Returns whether runtime Debug Mode is currently enabled.
    fn is_enabled(&self) -> bool;

    /// Returns current debug logging status plus up to `max_lines` trailing redacted lines.
    fn status_and_tail(
        &self,
        max_lines: usize,
    ) -> bt_sim::BoxFuture<'_, Result<DebugLogStatusView, ControlError>>;

    /// Enables or disables runtime Debug Mode, persisting the choice across restarts when backed
    /// by persistent state.
    fn set_enabled(
        &self,
        enabled: bool,
    ) -> bt_sim::BoxFuture<'_, Result<DebugLogStatusView, ControlError>>;

    /// Clears the active and rotated debug log files and returns the updated status snapshot.
    fn clear(&self) -> bt_sim::BoxFuture<'_, Result<DebugLogStatusView, ControlError>>;
}

/// Shared immutable/thread-safe runtime state injected into every connection handler.
pub struct ApiRuntime {
    pub session: SessionHandle,
    pub clock: Arc<dyn Clock>,
    pub snapshots: Arc<SharedSnapshotStore>,
    pub auth: Arc<AuthStore>,
    pub security: Arc<SecurityConfig>,
    pub streams: Arc<crate::range::StreamCoordinator>,
    pub automation: Arc<AutomationManager>,
    pub shutdown_tx: watch::Sender<bool>,
    pub lan_authority: parking_lot::RwLock<Option<String>>,
    pub cert_spki_sha256_hex: parking_lot::RwLock<Option<String>>,
    pub next_torrent_id: AtomicU64,
    pub next_conn_id: AtomicU64,
    pub restart_required: AtomicBool,
    pub respawn_required: AtomicBool,
    pub http_timeouts: parking_lot::RwLock<HttpTimeouts>,
    pub(super) approved_save_roots: parking_lot::RwLock<Vec<PathBuf>>,
    sandbox_diagnostics: parking_lot::RwLock<Option<SandboxDiagnosticsView>>,
    diagnostics_log_tail: parking_lot::RwLock<Option<DiagnosticsLogTailReader>>,
    debug_log_service: parking_lot::RwLock<Option<Arc<dyn DebugLogService>>>,
    pub(super) webhook_dispatcher: parking_lot::RwLock<Option<Arc<WebhookDispatcher>>>,
    update_service: parking_lot::RwLock<Option<Arc<dyn UpdateService>>>,
    interface_cache_tx: watch::Sender<Option<Vec<bt_sys::OsInterfaceInfo>>>,
    interface_cache_rx: watch::Receiver<Option<Vec<bt_sys::OsInterfaceInfo>>>,
    pub(super) inspect_jobs: Arc<Semaphore>,
    pub(super) scan_jobs: Arc<Semaphore>,
    pub(super) create_jobs: Arc<Semaphore>,
    pub(super) orphan_jobs: Arc<Semaphore>,
    pub(super) cluster_jobs: Arc<Semaphore>,
    pub(super) update_jobs: Arc<Semaphore>,
    pub(super) lifecycle: Arc<tokio::sync::Mutex<bt_core::LifecycleEngine>>,
    pub(super) inspect_cooldowns: parking_lot::Mutex<HashMap<String, u64>>,
    pub(super) scan_cooldowns: parking_lot::Mutex<HashMap<String, u64>>,
}

impl ApiRuntime {
    /// Creates a new [`ApiRuntime`] wrapping `session`, `clock`, `auth`, and `security`.
    #[must_use]
    pub fn new(
        session: SessionHandle,
        clock: Arc<dyn Clock>,
        snapshots: Arc<SharedSnapshotStore>,
        auth: Arc<AuthStore>,
        security: SecurityConfig,
        shutdown_tx: watch::Sender<bool>,
    ) -> Self {
        let (interface_cache_tx, interface_cache_rx) = watch::channel(None);
        let approved_roots = security.approved_save_roots.clone();
        let default_lifecycle =
            match bt_core::LifecycleEngine::new(bt_core::LifecycleConfig::default()) {
                Ok(engine) => engine,
                Err(_) => unreachable!("default LifecycleConfig is always valid"),
            };
        Self {
            session,
            clock,
            snapshots,
            auth,
            security: Arc::new(security),
            streams: Arc::new(crate::range::StreamCoordinator::default()),
            automation: Arc::new(AutomationManager::default()),
            shutdown_tx,
            lan_authority: parking_lot::RwLock::new(None),
            cert_spki_sha256_hex: parking_lot::RwLock::new(None),
            next_torrent_id: AtomicU64::new(1),
            next_conn_id: AtomicU64::new(1),
            restart_required: AtomicBool::new(false),
            respawn_required: AtomicBool::new(false),
            http_timeouts: parking_lot::RwLock::new(HttpTimeouts::default()),
            approved_save_roots: parking_lot::RwLock::new(approved_roots),
            sandbox_diagnostics: parking_lot::RwLock::new(None),
            diagnostics_log_tail: parking_lot::RwLock::new(None),
            debug_log_service: parking_lot::RwLock::new(None),
            webhook_dispatcher: parking_lot::RwLock::new(None),
            update_service: parking_lot::RwLock::new(None),
            interface_cache_tx,
            interface_cache_rx,
            inspect_jobs: Arc::new(Semaphore::new(2)),
            scan_jobs: Arc::new(Semaphore::new(1)),
            create_jobs: Arc::new(Semaphore::new(1)),
            orphan_jobs: Arc::new(Semaphore::new(1)),
            cluster_jobs: Arc::new(Semaphore::new(1)),
            update_jobs: Arc::new(Semaphore::new(1)),
            lifecycle: Arc::new(tokio::sync::Mutex::new(default_lifecycle)),
            inspect_cooldowns: parking_lot::Mutex::new(HashMap::new()),
            scan_cooldowns: parking_lot::Mutex::new(HashMap::new()),
        }
    }

    /// Spawns a background task refreshing cached OS interface snapshots off-thread every 5 s.
    #[must_use]
    pub fn spawn_interface_cache_loop(
        self: &Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let runtime = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                if let Ok(Ok(ifaces)) =
                    tokio::task::spawn_blocking(bt_sys::list_network_interfaces).await
                {
                    let _ = runtime.interface_cache_tx.send(Some(ifaces));
                }
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    () = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
            }
        })
    }

    pub(super) async fn cached_os_interfaces(&self) -> Option<Vec<bt_sys::OsInterfaceInfo>> {
        if let Some(ref cached) = *self.interface_cache_rx.borrow() {
            return Some(cached.clone());
        }
        if let Ok(Ok(fresh)) = tokio::task::spawn_blocking(bt_sys::list_network_interfaces).await {
            let _ = self.interface_cache_tx.send(Some(fresh.clone()));
            return Some(fresh);
        }
        None
    }

    /// Overrides connection timeouts cleanly (primarily for deterministic regression tests).
    pub fn set_http_timeouts(&self, timeouts: HttpTimeouts) {
        *self.http_timeouts.write() = timeouts;
    }

    /// Accesses the shared declarative automation manager.
    #[must_use]
    pub const fn automation(&self) -> &Arc<AutomationManager> {
        &self.automation
    }

    /// Accesses the shared lifecycle rules engine.
    #[must_use]
    pub const fn lifecycle(&self) -> &Arc<tokio::sync::Mutex<bt_core::LifecycleEngine>> {
        &self.lifecycle
    }

    /// Synchronously configures the lifecycle engine before the server accept loop starts.
    pub fn set_lifecycle_config_sync(
        &self,
        config: bt_core::LifecycleConfig,
    ) -> Result<(), ControlError> {
        let normalized = config.validate_and_normalize()?;
        let mut guard = self
            .lifecycle
            .try_lock()
            .map_err(|_| ControlError::Internal("lifecycle engine lock contended".to_owned()))?;
        guard.set_config(normalized)?;
        Ok(())
    }

    /// Evaluates one lifecycle tick against active session torrents using `probe`.
    pub async fn evaluate_lifecycle_once(
        &self,
        probe: &dyn bt_core::DiskSpaceProbe,
    ) -> bt_core::LifecycleTickReport {
        let mut guard = self.lifecycle.lock().await;
        self.session
            .evaluate_lifecycle(&mut guard, &self.automation, probe)
            .await
    }

    /// Returns the currently active approved download root allowlist.
    #[must_use]
    pub fn approved_save_roots(&self) -> Vec<PathBuf> {
        self.approved_save_roots.read().clone()
    }

    /// Validates `raw_path` for `scope` against the live approved download roots.
    pub fn validate_save_path(
        &self,
        raw_path: &str,
        scope: RbacScope,
    ) -> Result<String, ControlError> {
        let roots = self.approved_save_roots.read();
        validate_save_path_against(raw_path, scope, &roots)
    }

    /// Sets or replaces the compartment-aware [`WebhookDispatcher`] used for webhook tests and triggers.
    pub fn set_webhook_dispatcher(&self, dispatcher: Arc<WebhookDispatcher>) {
        *self.webhook_dispatcher.write() = Some(dispatcher);
    }

    /// Registers or replaces the opt-in [`UpdateService`] handling `/api/v1/system/updates*`.
    pub fn set_update_service(&self, service: Arc<dyn UpdateService>) {
        *self.update_service.write() = Some(service);
    }

    /// Returns the registered [`UpdateService`], if configured.
    #[must_use]
    pub fn update_service(&self) -> Option<Arc<dyn UpdateService>> {
        self.update_service.read().clone()
    }

    /// Updates or clears sandbox tier diagnostics surfaced on `GET /api/v1/status`.
    pub fn set_sandbox_diagnostics(&self, diagnostics: Option<SandboxDiagnosticsView>) {
        *self.sandbox_diagnostics.write() = diagnostics;
    }

    /// Updates only the Windows Filtering Platform helper status while preserving process sandbox
    /// tiers captured at startup.
    pub fn set_wfp_helper_sandbox_status(&self, wfp_helper: Option<RoleSandboxStatus>) {
        let mut guard = self.sandbox_diagnostics.write();
        let entry = guard.get_or_insert_with(SandboxDiagnosticsView::default);
        entry.wfp_helper = wfp_helper;
    }

    /// Returns the latest sandbox tier diagnostics, if configured by the supervisor.
    #[must_use]
    pub fn sandbox_diagnostics(&self) -> Option<SandboxDiagnosticsView> {
        self.sandbox_diagnostics.read().clone()
    }

    /// Registers a bounded redacted debug log tail callback surfaced by `GET /api/v1/diagnostics`.
    pub fn set_diagnostics_log_tail(&self, reader: Option<DiagnosticsLogTailReader>) {
        *self.diagnostics_log_tail.write() = reader;
    }

    /// Registers or replaces the runtime [`DebugLogService`] handling `/api/v1/diagnostics/*`.
    pub fn set_debug_log_service(&self, service: Arc<dyn DebugLogService>) {
        *self.debug_log_service.write() = Some(service);
    }

    /// Returns the registered [`DebugLogService`], if configured.
    #[must_use]
    pub fn debug_log_service(&self) -> Option<Arc<dyn DebugLogService>> {
        self.debug_log_service.read().clone()
    }

    /// Reads recent redacted diagnostic log lines when a log reader is attached.
    #[must_use]
    pub fn recent_diagnostics_log_lines(&self) -> Vec<String> {
        let reader = self.diagnostics_log_tail.read().clone();
        match reader {
            Some(cb) => cb()
                .into_iter()
                .take(200)
                .map(|line| bt_state::redact_sensitive(&line))
                .collect(),
            None => Vec::new(),
        }
    }

    /// Marks or clears whether an engine respawn is needed to refresh sandbox directory rules.
    pub fn set_respawn_required(&self, required: bool) {
        self.respawn_required.store(required, Ordering::Release);
    }

    /// Returns `true` when approved download roots changed and a supervised respawn is needed.
    #[must_use]
    pub fn is_respawn_required(&self) -> bool {
        self.respawn_required.load(Ordering::Acquire)
    }

    pub(crate) fn allocate_torrent_id(
        &self,
        preferred: Option<u64>,
    ) -> Result<TorrentId, ControlError> {
        if let Some(id) = preferred {
            if id == 0 || id == u64::MAX {
                return Err(ControlError::BadRequest(
                    "torrent id must be within 1..u64::MAX".to_owned(),
                ));
            }
            let _ = self
                .next_torrent_id
                .fetch_max(id.saturating_add(1), Ordering::AcqRel);
            Ok(TorrentId(id))
        } else {
            loop {
                let cur = self.next_torrent_id.load(Ordering::Acquire);
                if cur == 0 || cur == u64::MAX {
                    return Err(ControlError::BadRequest(
                        "torrent id space exhausted".to_owned(),
                    ));
                }
                let next = cur.saturating_add(1);
                if self
                    .next_torrent_id
                    .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    let tid = TorrentId(cur);
                    if self.session.lookup_by_id(tid).is_none() {
                        return Ok(tid);
                    }
                }
            }
        }
    }
}

/// Connection origin metadata determining whether owner Local IPC privileges apply.
#[derive(Clone, Copy, Debug)]
pub enum PeerOrigin {
    LocalIpc,
    RemoteTls(SocketAddr),
}

impl PeerOrigin {
    pub(crate) const fn is_local_ipc(self) -> bool {
        matches!(self, Self::LocalIpc)
    }

    const fn direct_ip(self) -> IpAddr {
        match self {
            Self::LocalIpc => IpAddr::V4(Ipv4Addr::LOCALHOST),
            Self::RemoteTls(addr) => addr.ip(),
        }
    }
}

/// Evaluates honest compartment assurance tier (`enforced`, `best_effort`, or `degraded`)
/// from compartment policy, runtime health, OS interface isolation, and passive exit-IP state.
#[must_use]
pub fn evaluate_compartment_assurance(
    policy: &CompartmentPolicy,
    compartment_ready: bool,
    ipv6_leak_risk: bool,
    passive: &bt_net::PassiveExternalIpAssessment,
    os_ifaces: Option<&[bt_sys::OsInterfaceInfo]>,
    sandbox_tiers: Option<&SandboxDiagnosticsView>,
    target_os: &str,
) -> (&'static str, String) {
    if matches!(policy, CompartmentPolicy::Clearnet { .. }) {
        return (
            "degraded",
            "Direct clearnet compartment exposes the host IP without tunnel isolation.".to_owned(),
        );
    }
    if matches!(policy, CompartmentPolicy::Unconfigured) {
        return (
            "degraded",
            "Compartment is unconfigured and blocking all network traffic.".to_owned(),
        );
    }
    if matches!(policy, CompartmentPolicy::I2pSam { .. }) {
        return (
            "degraded",
            "I2P SAM support is a fail-closed stub in 0.3.x and rejects all connections."
                .to_owned(),
        );
    }
    if !compartment_ready {
        return (
            "degraded",
            "Bound compartment route is offline; fail-closed kill-switch is blocking traffic."
                .to_owned(),
        );
    }
    if passive.leak_suspected {
        return (
            "degraded",
            passive.warning_detail.clone().unwrap_or_else(|| {
                "Passive exit-IP check detected a potential compartment leak.".to_owned()
            }),
        );
    }
    if ipv6_leak_risk {
        return (
            "degraded",
            "Host has globally routable IPv6 on another interface while using an IPv4-only tunnel."
                .to_owned(),
        );
    }

    let bound_if_name = match policy {
        CompartmentPolicy::VpnInterface { if_name, .. } => Some(if_name.as_str()),
        CompartmentPolicy::Proxy {
            bind_interface: Some(if_name),
            ..
        } => Some(if_name.as_str()),
        CompartmentPolicy::Proxy {
            bind_interface: None,
            ..
        } => {
            return (
                "best_effort",
                "SOCKS5 proxy compartment enforces application routing without interface firewall pinning."
                    .to_owned(),
            );
        }
        CompartmentPolicy::Clearnet { .. }
        | CompartmentPolicy::I2pSam { .. }
        | CompartmentPolicy::Unconfigured => {
            return ("degraded", "Compartment is inactive.".to_owned());
        }
    };

    if let Some(if_name) = bound_if_name {
        if target_os == "linux"
            && os_ifaces
                .is_some_and(|snap| bt_sys::verify_linux_netns_isolated(if_name, snap).is_ok())
        {
            return (
                "enforced",
                "Isolated Linux network namespace and kernel socket binding verification active."
                    .to_owned(),
            );
        }
        if target_os == "windows"
            && let CompartmentPolicy::VpnInterface { if_name, .. } = policy
            && let Some(wfp) = sandbox_tiers.and_then(|t| t.wfp_helper.as_ref())
            && wfp.tier == "enforced"
            && let Some(active_luid) = wfp.wfp_active_vpn_luid
            && os_ifaces.is_some_and(|ifaces| {
                ifaces.iter().any(|iface| {
                    iface.is_up
                        && iface.name.eq_ignore_ascii_case(if_name)
                        && iface.os_luid == Some(active_luid)
                })
            })
        {
            return (
                "enforced",
                "Windows WFP App-ID block and kernel socket binding verification active."
                    .to_owned(),
            );
        }
    }

    let note = match target_os {
        "macos" => {
            "Kernel socket binding verification active (no macOS firewall helper; host-namespace enforcement unavailable)."
        }
        "windows" => {
            "Kernel socket binding verification active without confirmed persistent WFP helper."
        }
        "linux" => {
            "Kernel socket binding verification active in host namespace (no isolated network namespace)."
        }
        _ => "Kernel socket binding verification active without host-firewall enforcement.",
    };
    ("best_effort", note.to_owned())
}

/// Serves HTTP/1.1 + WebSocket + RFC 9110 Range connections cleanly until EOF, close,
/// timeout, or daemon shutdown.
pub async fn serve_http_connection<S: StreamIo>(
    mut stream: S,
    origin: PeerOrigin,
    runtime: Arc<ApiRuntime>,
) {
    let conn_id = runtime.next_conn_id.fetch_add(1, Ordering::AcqRel);
    let mut read_buf = Vec::new();
    let mut shutdown_rx = runtime.shutdown_tx.subscribe();

    loop {
        let timeouts = *runtime.http_timeouts.read();
        let head_opt = tokio::select! {
            biased;
            res = wire::read_next_http_head(&mut stream, &mut read_buf, timeouts) => {
                match res {
                    Ok(opt) => opt,
                    Err(err) => {
                        let _ = wire::write_error_response(&mut stream, &err, true).await;
                        break;
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
        };

        let Some(head) = head_opt else {
            break;
        };

        let close_requested = head
            .headers
            .get("connection")
            .is_some_and(|v| v.to_ascii_lowercase().contains("close"));

        match handle_http_request(
            &mut stream,
            &mut read_buf,
            head,
            timeouts,
            origin,
            conn_id,
            &runtime,
        )
        .await
        {
            Ok(ConnectionAction::KeepAlive) => {
                if close_requested {
                    break;
                }
            }
            Ok(ConnectionAction::Close) => break,
            Err(err) => {
                if wire::write_error_response(&mut stream, &err, true)
                    .await
                    .is_err()
                {
                    break;
                }
                break;
            }
        }
    }
    let _ = stream.shutdown_stream().await;
}

async fn handle_http_request<S: StreamIo>(
    stream: &mut S,
    read_buf: &mut Vec<u8>,
    head: ParsedHttpRequestHead,
    timeouts: HttpTimeouts,
    origin: PeerOrigin,
    conn_id: u64,
    runtime: &Arc<ApiRuntime>,
) -> Result<ConnectionAction, ControlError> {
    let effective_ip = runtime
        .security
        .resolve_client_ip(origin.direct_ip(), &head.headers);

    let (raw_path, raw_query) = wire::split_target(&head.raw_target);
    let path = runtime.security.strip_base_path(raw_path);
    let query = parse_query_params(raw_query);

    let validated_host = runtime.security.validate_host_header(
        head.headers.get("host").map(String::as_str),
        origin.is_local_ipc(),
    )?;

    let is_qbt_route = path == "/api/v2" || path.starts_with("/api/v2/");
    if is_qbt_route {
        if !runtime.security.enable_qbt_compat {
            return Err(ControlError::NotFound(raw_path.to_owned()));
        }
        let qbt_path = path.to_owned();
        return handle_qbt_http_request(
            stream,
            read_buf,
            head,
            &qbt_path,
            query,
            effective_ip,
            validated_host,
            timeouts,
            origin,
            runtime,
        )
        .await;
    }

    let is_health = head.method == "GET" && path == "/api/v1/health";
    let is_pair = path == "/pair";
    let is_login = head.method == "POST" && path == "/api/v1/auth/login";
    let is_public_bootstrap = is_health || is_pair || is_login;

    let is_ws_upgrade = head
        .headers
        .get("upgrade")
        .is_some_and(|u| u.eq_ignore_ascii_case("websocket"));

    let bearer = wire::extract_bearer_token(head.headers.get("authorization").map(String::as_str));
    let session_cookie =
        wire::extract_session_cookie(head.headers.get("cookie").map(String::as_str));

    let auth_ctx_res = if bearer.is_some() || (!is_public_bootstrap && session_cookie.is_some()) {
        if !origin.is_local_ipc() {
            runtime.auth.check_failed_secret_rate_limit(effective_ip)?;
        }
        match runtime.auth.authenticate_secret(
            bearer,
            if is_public_bootstrap {
                None
            } else {
                session_cookie
            },
        ) {
            Ok(mut ctx) => {
                ctx.is_local_ipc = origin.is_local_ipc();
                Ok(ctx)
            }
            Err(err) => {
                if !origin.is_local_ipc() {
                    runtime.auth.record_failed_secret_auth(effective_ip)?;
                }
                Err(err)
            }
        }
    } else if origin.is_local_ipc() && !runtime.security.require_local_ipc_auth {
        Ok(AuthContext {
            scope: RbacScope::Admin,
            via_cookie: false,
            is_local_ipc: true,
            token_id: None,
        })
    } else {
        Err(ControlError::Api(ApiError::Unauthorized))
    };

    let via_cookie = auth_ctx_res.as_ref().is_ok_and(|c| c.via_cookie)
        || (!is_public_bootstrap && session_cookie.is_some() && bearer.is_none());

    runtime.security.validate_csrf_and_origin(
        &head.method,
        &validated_host,
        &head.headers,
        origin.is_local_ipc(),
        via_cookie,
        is_ws_upgrade,
    )?;

    let content_len = head.content_length.unwrap_or(0);

    // Enforce bounded body cap BEFORE reading body bytes on unauthenticated/public routes.
    if (auth_ctx_res.is_err() || is_public_bootstrap) && content_len > MAX_UNAUTH_BODY_BYTES {
        return Err(ControlError::PayloadTooLarge);
    }

    // Reject unauthenticated callers to protected endpoints before reading body bytes.
    let maybe_auth = if is_public_bootstrap {
        None
    } else {
        Some(auth_ctx_res?)
    };

    if is_ws_upgrade
        && head.method == "GET"
        && path == "/api/v1/ws"
        && let Some(ref auth_ctx) = maybe_auth
    {
        check_rbac_scope(
            auth_ctx.scope,
            ApiAction::ReadStatus,
            runtime.security.allow_standard_remote_delete_files,
        )?;
        ws_handler::handle_ws_upgrade(
            stream,
            read_buf,
            &head,
            &query,
            auth_ctx.token_id.as_deref(),
            runtime,
        )
        .await?;
        return Ok(ConnectionAction::Close);
    }

    let body = wire::read_http_body(stream, read_buf, content_len, timeouts.body_read).await?;
    let req = ParsedHttpRequest {
        method: head.method,
        raw_target: head.raw_target.clone(),
        headers: head.headers,
        body,
    };

    // Unauthenticated / bootstrap routes
    if is_health {
        let payload = serde_json::json!({
            "status": "ok",
            "rid": runtime.snapshots.current_rid(),
        });
        write_json_response(stream, 200, &payload, &[], false).await?;
        return Ok(ConnectionAction::KeepAlive);
    }

    if is_pair {
        return routes_system::handle_pair_route(stream, &req, effective_ip, runtime).await;
    }

    if is_login {
        return routes_system::handle_login_route(stream, &req, effective_ip, runtime).await;
    }

    let auth_ctx = maybe_auth.ok_or(ControlError::Api(ApiError::Unauthorized))?;
    dispatch_authenticated_route(
        stream,
        &req,
        path,
        &query,
        effective_ip,
        conn_id,
        &auth_ctx,
        runtime,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_qbt_http_request<S: StreamIo>(
    stream: &mut S,
    read_buf: &mut Vec<u8>,
    head: ParsedHttpRequestHead,
    path: &str,
    query: BTreeMap<String, String>,
    effective_ip: IpAddr,
    validated_host: String,
    timeouts: HttpTimeouts,
    origin: PeerOrigin,
    runtime: &Arc<ApiRuntime>,
) -> Result<ConnectionAction, ControlError> {
    let is_qbt_login = head.method == "POST" && path == "/api/v2/auth/login";
    let bearer = wire::extract_bearer_token(head.headers.get("authorization").map(String::as_str));
    let qbt_sid = wire::extract_qbt_sid_cookie(head.headers.get("cookie").map(String::as_str));

    let auth_ctx_res = if bearer.is_some() || (!is_qbt_login && qbt_sid.is_some()) {
        if !origin.is_local_ipc() {
            runtime.auth.check_failed_secret_rate_limit(effective_ip)?;
        }
        match runtime
            .auth
            .authenticate_qbt_secret(bearer, if is_qbt_login { None } else { qbt_sid })
            .and_then(|mut ctx| {
                ctx.is_local_ipc = origin.is_local_ipc();
                let scope_ok = if ctx.via_cookie {
                    ctx.scope == RbacScope::ArrAutomation
                } else {
                    matches!(ctx.scope, RbacScope::ArrAutomation | RbacScope::Admin)
                };
                if scope_ok {
                    Ok(ctx)
                } else {
                    Err(ControlError::Api(ApiError::Unauthorized))
                }
            }) {
            Ok(ctx) => Ok(ctx),
            Err(err) => {
                if !origin.is_local_ipc() {
                    runtime.auth.record_failed_secret_auth(effective_ip)?;
                }
                Err(err)
            }
        }
    } else if origin.is_local_ipc() && !runtime.security.require_local_ipc_auth {
        Ok(AuthContext {
            scope: RbacScope::Admin,
            via_cookie: false,
            is_local_ipc: true,
            token_id: None,
        })
    } else {
        Err(ControlError::Api(ApiError::Unauthorized))
    };

    runtime.security.validate_qbt_csrf_and_origin(
        &head.method,
        &validated_host,
        &head.headers,
        origin.is_local_ipc(),
    )?;

    let content_len = head.content_length.unwrap_or(0);
    if (auth_ctx_res.is_err() || is_qbt_login) && content_len > MAX_UNAUTH_BODY_BYTES {
        return Err(ControlError::PayloadTooLarge);
    }

    if !is_qbt_login && auth_ctx_res.is_err() {
        write_text_response(stream, 403, "Forbidden", &[], true).await?;
        return Ok(ConnectionAction::Close);
    }

    let body = wire::read_http_body(stream, read_buf, content_len, timeouts.body_read).await?;
    let req = ParsedHttpRequest {
        method: head.method,
        raw_target: head.raw_target,
        headers: head.headers,
        body,
    };

    let auth_opt = auth_ctx_res.ok();
    crate::qbt_compat::dispatch_qbt_route(
        stream,
        &req,
        path,
        &query,
        effective_ip,
        origin,
        auth_opt.as_ref(),
        runtime,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_authenticated_route<S: StreamIo>(
    stream: &mut S,
    req: &ParsedHttpRequest,
    path: &str,
    query: &BTreeMap<String, String>,
    effective_ip: IpAddr,
    conn_id: u64,
    auth: &AuthContext,
    runtime: &Arc<ApiRuntime>,
) -> Result<ConnectionAction, ControlError> {
    if path == "/api/v1/torrents" || path.starts_with("/api/v1/torrents/") {
        return routes_torrents::dispatch_torrent_route(
            stream, req, path, query, conn_id, auth, runtime,
        )
        .await;
    }
    if path == "/api/v1/trackers" || path.starts_with("/api/v1/trackers/") {
        return routes_trackers::dispatch_tracker_route(stream, req, path, auth, runtime).await;
    }
    if path == "/api/v1/automation/lifecycle" || path.starts_with("/api/v1/automation/orphans/") {
        return routes_lifecycle::dispatch_lifecycle_route(stream, req, path, auth, runtime).await;
    }
    if path.starts_with("/api/v1/automation/") {
        return routes_automation::dispatch_automation_route(stream, req, path, auth, runtime)
            .await;
    }
    if path == "/api/v1/system/updates" || path.starts_with("/api/v1/system/updates/") {
        return routes_updates::dispatch_updates_route(stream, req, path, auth, runtime).await;
    }
    routes_system::dispatch_system_route(stream, req, path, effective_ip, auth, runtime).await
}

#[cfg(test)]
mod assurance_tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use bt_net::{AddressFamilyPolicy, DnsPolicy, PassiveExternalIpAssessment};

    use super::*;

    fn iface(name: &str, v4: [u8; 4]) -> bt_sys::OsInterfaceInfo {
        bt_sys::OsInterfaceInfo {
            index: bt_sys::InterfaceIndex(if name == "lo" { 1 } else { 2 }),
            name: name.to_owned(),
            is_up: true,
            ipv4_addrs: vec![Ipv4Addr::from(v4)],
            ipv6_addrs: if name == "lo" {
                vec![Ipv6Addr::LOCALHOST]
            } else {
                Vec::new()
            },
            dns_servers: Vec::new(),
            os_luid: None,
            os_guid: None,
        }
    }

    #[test]
    fn compartment_assurance_tier_transitions_honestly_across_platforms() {
        let vpn = CompartmentPolicy::VpnInterface {
            if_name: "wg0".to_owned(),
            address_family: AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        };
        let netns_snap = vec![iface("lo", [127, 0, 0, 1]), iface("wg0", [10, 64, 0, 2])];
        let host_snap = vec![
            iface("lo", [127, 0, 0, 1]),
            iface("wg0", [10, 64, 0, 2]),
            iface("eth0", [192, 168, 1, 50]),
        ];
        let clean = PassiveExternalIpAssessment::default();

        // Linux: netns -> enforced; host namespace -> best_effort.
        assert_eq!(
            evaluate_compartment_assurance(
                &vpn,
                true,
                false,
                &clean,
                Some(&netns_snap),
                None,
                "linux"
            )
            .0,
            "enforced"
        );
        assert_eq!(
            evaluate_compartment_assurance(
                &vpn,
                true,
                false,
                &clean,
                Some(&host_snap),
                None,
                "linux"
            )
            .0,
            "best_effort"
        );

        // Windows: enforced WFP helper with matching VpnInterface LUID -> enforced; mismatches,
        // missing snapshot, or Proxy compartments stay best_effort.
        let mut win_vpn_snap = host_snap.clone();
        if let Some(wg) = win_vpn_snap.iter_mut().find(|i| i.name == "wg0") {
            wg.os_luid = Some(42);
        }
        let win_wfp = SandboxDiagnosticsView {
            wfp_helper: Some(RoleSandboxStatus {
                tier: "enforced".to_owned(),
                landlock_abi: None,
                seccomp_mode: None,
                job_object_applied: false,
                mitigations_applied: false,
                restricted_token_or_lpac: false,
                seatbelt_applied: false,
                wfp_active_vpn_luid: Some(42),
                detail: "4/4 filters".to_owned(),
            }),
            ..SandboxDiagnosticsView::default()
        };
        assert_eq!(
            evaluate_compartment_assurance(
                &vpn,
                true,
                false,
                &clean,
                Some(&win_vpn_snap),
                Some(&win_wfp),
                "windows"
            )
            .0,
            "enforced"
        );
        assert_eq!(
            evaluate_compartment_assurance(
                &vpn,
                true,
                false,
                &clean,
                Some(&host_snap),
                Some(&win_wfp),
                "windows"
            )
            .0,
            "best_effort"
        );
        assert_eq!(
            evaluate_compartment_assurance(
                &vpn,
                true,
                false,
                &clean,
                None,
                Some(&win_wfp),
                "windows"
            )
            .0,
            "best_effort"
        );
        let bound_proxy = CompartmentPolicy::Proxy {
            kind: bt_net::ProxyKind::Socks5,
            host: "127.0.0.1".to_owned(),
            port: 1080,
            auth: None,
            proxy_hostnames: true,
            udp_mode: bt_net::ProxyUdpMode::Disabled,
            bind_interface: Some("wg0".to_owned()),
        };
        assert_eq!(
            evaluate_compartment_assurance(
                &bound_proxy,
                true,
                false,
                &clean,
                Some(&win_vpn_snap),
                Some(&win_wfp),
                "windows"
            )
            .0,
            "best_effort"
        );
        assert_eq!(
            evaluate_compartment_assurance(
                &vpn,
                true,
                false,
                &clean,
                Some(&host_snap),
                None,
                "windows"
            )
            .0,
            "best_effort"
        );

        // macOS stays capped at best_effort even if snapshot only shows lo + wg0.
        assert_eq!(
            evaluate_compartment_assurance(
                &vpn,
                true,
                false,
                &clean,
                Some(&netns_snap),
                None,
                "macos"
            )
            .0,
            "best_effort"
        );

        // Degraded triggers: leak_suspected, ipv6_leak_risk, offline, or clearnet.
        let suspect = PassiveExternalIpAssessment {
            leak_suspected: true,
            warning_detail: Some("local IP leak".to_owned()),
            ..PassiveExternalIpAssessment::default()
        };
        assert_eq!(
            evaluate_compartment_assurance(
                &vpn,
                true,
                false,
                &suspect,
                Some(&netns_snap),
                None,
                "linux"
            )
            .0,
            "degraded"
        );
        assert_eq!(
            evaluate_compartment_assurance(
                &vpn,
                true,
                true,
                &clean,
                Some(&netns_snap),
                None,
                "linux"
            )
            .0,
            "degraded"
        );
        assert_eq!(
            evaluate_compartment_assurance(
                &vpn,
                false,
                false,
                &clean,
                Some(&netns_snap),
                None,
                "linux"
            )
            .0,
            "degraded"
        );
        let clearnet = CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        };
        assert_eq!(
            evaluate_compartment_assurance(
                &clearnet,
                true,
                false,
                &clean,
                Some(&host_snap),
                None,
                "linux"
            )
            .0,
            "degraded"
        );
    }
}
