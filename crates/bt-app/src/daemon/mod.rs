//! `diskreted` headless daemon bootstrap, single-instance OS advisory lock (`bt-sys`),
//! and staged `<= 3s` graceful shutdown coordinator (`bt-app`).

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bt_api::{
    AuthStore, CidrPrefix, ControlError, ControlPlaneServer, ControlServerConfig, LanHttpsConfig,
    LanTlsIdentity, PasswordRecord, RateLimitConfig, RbacScope, SandboxDiagnosticsView,
    SecurityConfig,
};
use bt_core::{SessionHandle, SessionOptions, SessionSupervisor, SwarmDisk, WebhookDispatcher};
use bt_disk::{BtDiskEngine, DiskConfig};
use bt_net::{
    CompartmentPolicy, DnsPolicy, NetTransport, NetworkCompartment, NetworkCompartmentConfig,
    PrivacyPolicy, StrictTlsConfig, TransportListener,
};
use bt_sim::{Clock, SystemClock};
use bt_state::{SqliteStateStore, StateStore, StateStoreConfig};
use bt_sys::lock::{AdvisoryFileLock, is_lock_contention_error};
use bt_sys::sandbox::apply_current_process_sandbox;
use bt_sys::{AdvisoryLockMode, LocalIpcEndpoint};
use tokio::sync::watch;
use zeroize::Zeroizing;

mod args;
mod config_types;
mod restore;
mod sandbox;
mod vault;

pub(crate) use args::{
    CompartmentArgAcc, argv_for_echo, argv_secret_flag_rejection, engine_cli_args_from_config,
    parse_dns_policy_arg, parse_host_port_endpoint, unknown_arg_error,
};
pub use args::{
    compartment_policy_from_env, parse_daemon_args_from, resolve_debug_log_from_env,
    role_from_raw_args,
};
pub use config_types::{
    AppError, BootstrapTokens, DaemonConfig, DiskretedRole, compartment_policy_from_persisted,
    compartment_policy_snapshot_overlay,
};
pub(crate) use config_types::{format_lifecycle_toml_section, format_updates_toml_section};
pub use sandbox::{
    role_sandbox_status_from_report, role_sandbox_status_from_wfp_json,
    role_sandbox_status_from_wfp_json_for_exe,
};
pub(crate) use vault::write_owner_only_blob;
pub use vault::{
    VAULT_CANARY_SECRET_KEY, VaultKeySources, resolve_or_init_vault_key,
    resolve_or_init_vault_key_with, verify_or_init_vault_canary,
};

use restore::restore_persisted_torrents;
use sandbox::{
    build_engine_sandbox_policy, degraded_role_sandbox_status, probe_optional_wfp_helper_status,
};
use vault::load_or_generate_persisted_lan_tls;

/// Hard upper bound enforced by `ShutdownCoordinator` (`<= 3s`).
pub const MAX_GRACEFUL_SHUTDOWN_MS: u64 = 3_000;

/// Exit code returned when the exclusive single-instance daemon lock is already held.
pub const ALREADY_RUNNING_EXIT_CODE: u8 = 75;

/// Summary returned after staged daemon shutdown completes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShutdownReport {
    pub elapsed_ms: u64,
    pub within_3s_budget: bool,
}

/// Running headless daemon holding the exclusive [`AdvisoryFileLock`], SQLite WAL state,
/// `bt-core` session supervisor, and `bt-api` control-plane server.
pub struct DaemonInstance {
    lock: AdvisoryFileLock,
    lock_path: PathBuf,
    session: SessionHandle,
    control: ControlPlaneServer,
    shutdown_rx: watch::Receiver<bool>,
    heartbeat_join: Option<tokio::task::JoinHandle<()>>,
    motw_join: Option<tokio::task::JoinHandle<()>>,
    wfp_refresh_join: Option<tokio::task::JoinHandle<()>>,
    lifecycle_join: Option<tokio::task::JoinHandle<()>>,
    updater: Arc<crate::updater::ReleaseUpdater>,
}

/// Source of the disk engine's non-fatal Mark-of-the-Web stamping outcomes.
type MotwStatsSource = Arc<dyn Fn() -> bt_disk::MotwStats + Send + Sync>;

/// How often the daemon checks for new Mark-of-the-Web stamping failures.
const MOTW_REPORT_INTERVAL: Duration = Duration::from_secs(30);
const LIFECYCLE_TICK_INTERVAL: Duration = Duration::from_secs(5);

/// Returns the warning to emit when Mark-of-the-Web stamping failures grew past
/// `reported_failed`, or `None` when there is nothing new to report.
///
/// A file that could not be stamped is still saved normally, but it opens without the OS
/// "downloaded from the internet" warning, so the user has to be told.
#[must_use]
pub fn motw_failure_warning(reported_failed: u64, stats: &bt_disk::MotwStats) -> Option<String> {
    let new_failures = stats
        .failed
        .checked_sub(reported_failed)
        .filter(|n| *n > 0)?;
    let cause = stats
        .last_failure
        .as_deref()
        .unwrap_or("no failure detail recorded");
    Some(format!(
        "{new_failures} downloaded file(s) could not be marked with Mark-of-the-Web ({} in total this run); they were saved but will open without the OS 'downloaded from the internet' warning. Last failure: {cause}",
        stats.failed
    ))
}

impl DaemonInstance {
    /// Boots a live OS-backed daemon instance at `cfg.data_dir`.
    pub async fn start_live(mut cfg: DaemonConfig) -> Result<Self, AppError> {
        if let Err(err) = bt_sys::hygiene::harden_process_memory_and_dumps() {
            eprintln!("diskreted warning: process memory/dump hardening incomplete: {err}");
        }
        std::fs::create_dir_all(&cfg.data_dir)?;
        let lock_path = cfg.data_dir.join("diskreted.lock");
        let pre_lock = AdvisoryFileLock::try_open_and_lock(&lock_path, AdvisoryLockMode::Exclusive)
            .map_err(|err| {
                if is_lock_contention_error(&err) {
                    AppError::AlreadyRunning(lock_path.clone())
                } else {
                    AppError::Lock(err)
                }
            })?;
        let db_path = cfg.data_dir.join("state.db");
        let mut vault_sources = VaultKeySources::from_env();
        if let Some(pass_file) = cfg.vault_passphrase_file.clone() {
            vault_sources.passphrase_file = Some(pass_file);
        }
        let vault_key = resolve_or_init_vault_key_with(&cfg.data_dir, &vault_sources)?;
        let state: Arc<dyn StateStore> = Arc::new(SqliteStateStore::open(
            StateStoreConfig::with_key(db_path, vault_key),
        )?);
        // Fail closed before anything reads or applies persisted settings with a wrong / changed vault key.
        verify_or_init_vault_canary(&*state).await?;

        let persisted_net = match state.load_meta("network_settings").await {
            Ok(Some(bytes)) => {
                serde_json::from_slice::<bt_core::NetworkSettingsSnapshot>(&bytes).ok()
            }
            _ => None,
        };
        if cfg.prefer_persisted_network
            && let Some(ref net) = persisted_net
        {
            if let Some(policy) = compartment_policy_from_persisted(net) {
                cfg.compartment_policy = policy;
            }
            if let Some(port) = net.listen_port {
                cfg.listen_port = port;
            }
            if let Some(v) = net.enable_tcp_listener {
                cfg.enable_tcp_listener = v;
            }
            if let Some(v) = net.enable_utp {
                cfg.enable_utp = v;
            }
            if let Some(v) = net.enable_dht {
                cfg.enable_dht = v;
            }
            if let Some(v) = net.vpn_nat_pmp_enabled {
                cfg.vpn_nat_pmp_enabled = v;
            }
            if let Some(ref raw_gw) = net.vpn_nat_pmp_gateway {
                let trimmed = raw_gw.trim();
                if trimmed.is_empty() {
                    cfg.vpn_nat_pmp_gateway = None;
                } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
                    cfg.vpn_nat_pmp_gateway = Some(ip);
                }
            }
        }
        if matches!(cfg.compartment_policy, CompartmentPolicy::Unconfigured) {
            cfg.enable_tcp_listener = false;
            cfg.enable_utp = false;
            cfg.enable_dht = false;
        }

        for root in &cfg.approved_save_roots {
            if !root.as_os_str().is_empty() {
                std::fs::create_dir_all(root)?;
            }
        }
        let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
        let net_cfg = NetworkCompartmentConfig::live(cfg.compartment_policy.clone())?;
        let transport: Arc<dyn NetTransport> = Arc::new(NetworkCompartment::new(net_cfg));
        let disk_engine = Arc::new(BtDiskEngine::new(DiskConfig::default()));
        let motw_engine = Arc::clone(&disk_engine);
        let motw_source: MotwStatsSource = Arc::new(move || motw_engine.motw_stats());
        let disk: Arc<dyn SwarmDisk> = disk_engine;

        Self::start_with_backends_inner(
            cfg,
            clock,
            transport,
            disk,
            state,
            None,
            Some(motw_source),
            true,
            Some((pre_lock, lock_path)),
        )
        .await
    }

    /// Boots a daemon instance using injected clock/transport/disk/state backends while
    /// still acquiring a real OS [`AdvisoryFileLock`] and real [`bt_sys::ipc::LocalIpcListener`].
    pub async fn start_with_backends(
        cfg: DaemonConfig,
        clock: Arc<dyn Clock>,
        transport: Arc<dyn NetTransport>,
        disk: Arc<dyn SwarmDisk>,
        state: Arc<dyn StateStore>,
        lan_listener_override: Option<Box<dyn TransportListener>>,
    ) -> Result<Self, AppError> {
        Self::start_with_backends_inner(
            cfg,
            clock,
            transport,
            disk,
            state,
            lan_listener_override,
            None,
            false,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_with_backends_inner(
        cfg: DaemonConfig,
        clock: Arc<dyn Clock>,
        transport: Arc<dyn NetTransport>,
        disk: Arc<dyn SwarmDisk>,
        state: Arc<dyn StateStore>,
        lan_listener_override: Option<Box<dyn TransportListener>>,
        motw_source: Option<MotwStatsSource>,
        apply_engine_sandbox: bool,
        pre_locked: Option<(AdvisoryFileLock, PathBuf)>,
    ) -> Result<Self, AppError> {
        std::fs::create_dir_all(&cfg.data_dir)?;
        let (lock, lock_path) = match pre_locked {
            Some(pair) => pair,
            None => {
                let lock_path = cfg.data_dir.join("diskreted.lock");
                let lock =
                    AdvisoryFileLock::try_open_and_lock(&lock_path, AdvisoryLockMode::Exclusive)
                        .map_err(|err| {
                            if is_lock_contention_error(&err) {
                                AppError::AlreadyRunning(lock_path.clone())
                            } else {
                                AppError::Lock(err)
                            }
                        })?;
                (lock, lock_path)
            }
        };

        // Fail closed before anything reads or rewrites secrets with a wrong / changed vault key.
        verify_or_init_vault_canary(&*state).await?;

        let persisted_debug_mode =
            match state.load_meta(crate::debug_log::DEBUG_MODE_META_KEY).await {
                Ok(Some(bytes)) => Some(bytes.as_slice() == b"1"),
                _ => None,
            };
        let initial_debug_enabled =
            cfg.debug_log_path.is_some() || persisted_debug_mode == Some(true);
        let resolved_log_path = cfg
            .debug_log_path
            .clone()
            .unwrap_or_else(|| cfg.data_dir.join("logs").join("diskrete-debug.log"));
        let debug_controller = Arc::new(crate::debug_log::DebugLogController::new(
            resolved_log_path,
            cfg.debug_log_stderr,
            initial_debug_enabled,
            Some(Arc::clone(&state)),
        )?);

        let persisted_net = match state.load_meta("network_settings").await {
            Ok(Some(bytes)) => {
                serde_json::from_slice::<bt_core::NetworkSettingsSnapshot>(&bytes).ok()
            }
            _ => None,
        };
        let persisted_schedule = match state.load_meta("automation_schedule").await {
            Ok(Some(bytes)) => serde_json::from_slice::<bt_core::AltSpeedScheduler>(&bytes).ok(),
            _ => None,
        };
        let persisted_tracker_policies = match state.load_meta("automation_tracker_policies").await
        {
            Ok(Some(bytes)) => {
                serde_json::from_slice::<Vec<bt_core::TrackerDomainPolicy>>(&bytes).ok()
            }
            _ => None,
        };
        let persisted_lifecycle = match state.load_meta("automation_lifecycle").await {
            Ok(Some(bytes)) => serde_json::from_slice::<bt_core::LifecycleConfig>(&bytes)
                .ok()
                .and_then(|c| c.validate_and_normalize().ok()),
            _ => None,
        };
        #[derive(serde::Deserialize)]
        struct PersistedRssConfig {
            #[serde(default)]
            feeds: Vec<bt_core::RssFeedConfig>,
            #[serde(default)]
            rules: Vec<bt_core::RssRule>,
        }
        let persisted_categories = match state.load_meta("automation_categories").await {
            Ok(Some(bytes)) => serde_json::from_slice::<Vec<bt_core::CategoryConfig>>(&bytes).ok(),
            _ => None,
        };
        let persisted_watch_folders = match state.load_meta("automation_watch_folders").await {
            Ok(Some(bytes)) => serde_json::from_slice::<Vec<bt_core::WatchFolderRule>>(&bytes).ok(),
            _ => None,
        };
        let persisted_rss = match state.load_meta("automation_rss").await {
            Ok(Some(bytes)) => serde_json::from_slice::<PersistedRssConfig>(&bytes).ok(),
            _ => None,
        };
        let persisted_hooks = match state.load_meta("automation_hooks").await {
            Ok(Some(bytes)) => {
                serde_json::from_slice::<Vec<bt_core::ExternalHookConfig>>(&bytes).ok()
            }
            _ => None,
        };
        let persisted_webhooks = match state.load_meta("automation_webhooks").await {
            Ok(Some(bytes)) => serde_json::from_slice::<Vec<bt_core::WebhookConfig>>(&bytes).ok(),
            _ => None,
        };
        let persisted_updates = match state
            .load_meta(crate::updater::UPDATES_CONFIG_META_KEY)
            .await
        {
            Ok(Some(bytes)) => serde_json::from_slice::<bt_api::UpdateConfig>(&bytes)
                .ok()
                .and_then(|c| crate::updater::validate_and_normalize_update_config(c).ok()),
            _ => None,
        };
        let persisted_min_seq = match state
            .load_meta(crate::updater::UPDATES_MIN_SEQ_META_KEY)
            .await
        {
            Ok(Some(bytes)) => serde_json::from_slice::<u64>(&bytes)
                .ok()
                .filter(|&seq| seq > 0),
            _ => None,
        };
        let initial_updates = persisted_updates.unwrap_or_else(|| {
            crate::updater::validate_and_normalize_update_config(cfg.updates.clone())
                .unwrap_or_else(|_| cfg.updates.normalized())
        });
        let persisted_roots: Option<Vec<PathBuf>> =
            match state.load_meta("approved_save_roots").await {
                Ok(Some(bytes)) => serde_json::from_slice::<Vec<String>>(&bytes)
                    .ok()
                    .map(|list| {
                        let mut roots = Vec::with_capacity(list.len());
                        for raw in list {
                            if let Ok(sanitized) = bt_state::sanitize_resume_save_path(&raw) {
                                let p = PathBuf::from(sanitized);
                                if !p.as_os_str().is_empty() {
                                    roots.push(p);
                                }
                            }
                        }
                        roots
                    }),
                _ => None,
            };
        let effective_approved_roots = persisted_roots
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| cfg.approved_save_roots.clone());
        let persisted_default_save_path: Option<String> =
            match state.load_meta("default_save_path").await {
                Ok(Some(bytes)) => serde_json::from_slice::<String>(&bytes)
                    .ok()
                    .and_then(|raw| bt_state::sanitize_resume_save_path(&raw).ok()),
                _ => None,
            };
        let effective_default_save_path: Option<String> = match persisted_default_save_path {
            Some(p)
                if effective_approved_roots.is_empty()
                    || bt_api::validate_save_path_against(
                        &p,
                        RbacScope::DesktopUi,
                        &effective_approved_roots,
                    )
                    .is_ok() =>
            {
                Some(p)
            }
            _ => effective_approved_roots
                .first()
                .map(|p| p.to_string_lossy().into_owned()),
        };
        if apply_engine_sandbox {
            for root in &effective_approved_roots {
                if !root.as_os_str().is_empty() {
                    std::fs::create_dir_all(root)?;
                }
            }
        }

        let unconfigured = matches!(cfg.compartment_policy, CompartmentPolicy::Unconfigured);
        let mut session_opts = SessionOptions::try_from_session_config(cfg.session_config.clone())?;
        session_opts.session.mse_policy = match cfg.compartment_policy {
            CompartmentPolicy::I2pSam { .. } => bt_core::MsePolicy::Disabled,
            CompartmentPolicy::Unconfigured => bt_core::MsePolicy::Required,
            _ => match persisted_net
                .as_ref()
                .and_then(|n| n.encryption_policy.as_deref())
                .map(|s| s.trim().to_ascii_lowercase())
                .as_deref()
            {
                Some("required") => bt_core::MsePolicy::Required,
                Some("preferred") => bt_core::MsePolicy::Preferred,
                Some("disabled") => bt_core::MsePolicy::Disabled,
                _ => bt_core::default_mse_policy_for_compartment(&cfg.compartment_policy),
            },
        };
        session_opts.listen_port = cfg.listen_port;
        session_opts.enable_tcp_listener = !unconfigured && cfg.enable_tcp_listener;
        session_opts.enable_utp = !unconfigured && cfg.enable_utp;
        session_opts.enable_dht = !unconfigured && cfg.enable_dht;
        session_opts.enable_dht_socket = !unconfigured && cfg.enable_dht;
        let (vpn_nat_pmp_enabled, gateway_ip) =
            resolve_vpn_nat_pmp_options(&cfg, persisted_net.as_ref());
        session_opts.vpn_nat_pmp_enabled = vpn_nat_pmp_enabled;
        session_opts.gateway_ip = gateway_ip;
        if let Some(local_ip) = resolve_initial_local_client_ip(transport.as_ref()).await {
            session_opts.local_client_ip = local_ip;
        }
        session_opts.debug_log = Some(debug_controller.as_core_hook());

        let (parser_worker, pw_warm_join, el_warm_join, wfp_probe_join) = if apply_engine_sandbox
            && cfg.role == DiskretedRole::Engine
        {
            let worker_exe = std::env::current_exe()?;
            let parser_worker =
                Arc::new(bt_core::OutOfProcessParserWorker::new(worker_exe.clone()));
            let exec_launcher = Arc::new(bt_core::OutOfProcessExecLauncher::new(worker_exe));
            let pw_warm = Arc::clone(&parser_worker);
            let el_warm = Arc::clone(&exec_launcher);
            session_opts.parser_backend =
                Some(Arc::clone(&parser_worker) as Arc<dyn bt_core::ParserBackend>);
            let pw_join = tokio::task::spawn_blocking(move || pw_warm.warmup());
            let el_join = tokio::task::spawn_blocking(move || (exec_launcher, el_warm.warmup()));
            let wfp_join = tokio::spawn(probe_optional_wfp_helper_status());
            (
                Some(parser_worker),
                Some(pw_join),
                Some(el_join),
                Some(wfp_join),
            )
        } else {
            (None, None, None, None)
        };

        let session = SessionSupervisor::start(
            session_opts,
            Arc::clone(&clock),
            Arc::clone(&transport),
            disk,
            Arc::clone(&state),
        )
        .await?;
        debug_controller.attach_session(session.clone());

        let pw_status = if let Some(pw_join) = pw_warm_join {
            let pw_res = pw_join.await.map_err(|e| {
                AppError::InvalidArgs(format!("parser-worker warmup join error: {e}"))
            })?;
            Some(match pw_res {
                Ok(report) => role_sandbox_status_from_report(&report),
                Err(err) => {
                    eprintln!("diskreted warning: parser-worker warmup fallback: {err}");
                    degraded_role_sandbox_status(format!("parser-worker warmup fallback: {err}"))
                }
            })
        } else {
            None
        };

        let restored_meta =
            restore_persisted_torrents(&session, &*state, Some(debug_controller.as_ref())).await;

        if cfg.tls_cert_file.is_some() ^ cfg.tls_key_file.is_some() {
            return Err(AppError::InvalidArgs(
                "--tls-cert and --tls-key must both be provided together".to_owned(),
            ));
        }

        let mut remote_password = cfg.remote_password.clone();
        if remote_password.is_none()
            && !state.is_ephemeral()
            && let Ok(Some(bytes)) = state.load_secret("user:remote_password").await
        {
            let raw_bytes = Zeroizing::new(bytes);
            if let Ok(text) = core::str::from_utf8(&raw_bytes) {
                let trimmed = text.trim_end_matches(['\r', '\n']);
                if !trimmed.is_empty() {
                    remote_password = Some(trimmed.to_owned());
                }
            }
        }
        let mut qbt_password = cfg.qbt_password.clone();
        if qbt_password.is_none()
            && cfg.enable_qbt_compat
            && !state.is_ephemeral()
            && let Ok(Some(bytes)) = state.load_secret("user:qbt_password").await
        {
            let raw_bytes = Zeroizing::new(bytes);
            if let Ok(text) = core::str::from_utf8(&raw_bytes) {
                let trimmed = text.trim_end_matches(['\r', '\n']);
                if !trimmed.is_empty() {
                    qbt_password = Some(trimmed.to_owned());
                }
            }
        }

        let auth = Arc::new(AuthStore::new(
            Arc::clone(&clock),
            RateLimitConfig::default(),
        ));
        if let Some(pw) = remote_password {
            let rec = PasswordRecord::hash_off_thread(pw, RbacScope::Admin).await?;
            auth.set_password_record(rec);
        }
        if let Some(qbt_pw) = qbt_password {
            let qbt_user = cfg
                .qbt_username
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("diskrete");
            let rec = PasswordRecord::hash_off_thread(qbt_pw, RbacScope::ArrAutomation).await?;
            auth.set_qbt_password_record(qbt_user, rec)?;
        }
        if let Some(ref tok) = cfg.bootstrap_admin_token {
            auth.register_bootstrap_token(RbacScope::Admin, tok)?;
        }
        if let Some(ref tok) = cfg.bootstrap_desktop_token {
            auth.register_bootstrap_token(RbacScope::DesktopUi, tok)?;
        }

        let mut cidrs = Vec::with_capacity(cfg.trusted_proxy_cidrs.len());
        for raw in &cfg.trusted_proxy_cidrs {
            cidrs.push(CidrPrefix::parse(raw)?);
        }
        let security = SecurityConfig {
            allowed_hosts: Vec::new(),
            allowed_origins: Vec::new(),
            base_url: cfg.base_url.clone(),
            trusted_proxy_cidrs: cidrs,
            trusted_proxy_header: cfg.trusted_proxy_header,
            approved_save_roots: effective_approved_roots.clone(),
            allow_standard_remote_delete_files: cfg.allow_standard_remote_delete_files,
            require_local_ipc_auth: cfg.require_local_ipc_auth,
            enable_qbt_compat: cfg.enable_qbt_compat,
            overlay_authorities: cfg.remote_authorities.clone(),
        };

        let launch_network_snapshot = (!cfg.prefer_persisted_network)
            .then(|| compartment_policy_snapshot_overlay(&cfg.compartment_policy))
            .flatten();

        let local_ipc = cfg
            .local_ipc
            .unwrap_or_else(|| LocalIpcEndpoint::from_data_dir(&cfg.data_dir));
        let lan_https = if let Some(bind_ip) = cfg.lan_https_bind_ip {
            let tls_identity = match (cfg.tls_cert_file.as_ref(), cfg.tls_key_file.as_ref()) {
                (Some(cert_path), Some(key_path)) => LanTlsIdentity::from_pem_files(
                    bind_ip,
                    cfg.lan_mdns_hostname.clone(),
                    cert_path.clone(),
                    key_path.clone(),
                )?,
                (None, None) => {
                    load_or_generate_persisted_lan_tls(
                        &*state,
                        bind_ip,
                        cfg.lan_mdns_hostname.as_deref(),
                    )
                    .await?
                }
                _ => {
                    return Err(AppError::InvalidArgs(
                        "--tls-cert and --tls-key must both be provided together".to_owned(),
                    ));
                }
            };
            Some(LanHttpsConfig {
                bind_ip,
                bind_port: cfg.lan_https_port,
                mdns_hostname: cfg.lan_mdns_hostname.clone(),
                compartment_policy: cfg.compartment_policy.clone(),
                os_interfaces: None,
                tls_identity: Some(tls_identity),
            })
        } else {
            None
        };

        let webhook_tls = match StrictTlsConfig::system_roots() {
            Ok(tls) => tls,
            Err(_) => StrictTlsConfig::with_custom_roots(std::iter::empty())
                .map_err(|e| AppError::Control(ControlError::Net(e)))?,
        };
        let lan_webhook_transport = if apply_engine_sandbox {
            NetworkCompartmentConfig::live(CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            })
            .ok()
            .map(|c| Arc::new(NetworkCompartment::new(c)) as Arc<dyn NetTransport>)
        } else {
            None
        };
        let dispatcher = Arc::new(WebhookDispatcher::new(
            Arc::clone(&transport),
            lan_webhook_transport,
            webhook_tls.clone(),
            PrivacyPolicy::default(),
        ));
        let updater_slot: Arc<std::sync::Mutex<Option<Arc<crate::updater::ReleaseUpdater>>>> =
            Arc::new(std::sync::Mutex::new(None));
        let updater_slot_ref = Arc::clone(&updater_slot);
        let updater_transport = Arc::clone(&transport);
        let updater_state = Arc::clone(&state);
        let updater_data_dir = cfg.data_dir.clone();
        let updater_initial_cfg = initial_updates.clone();
        let (exec_launcher, el_status) = if let Some(el_join) = el_warm_join {
            let (launcher, el_res) = el_join.await.map_err(|e| {
                AppError::InvalidArgs(format!("exec-launcher warmup join error: {e}"))
            })?;
            let status = match el_res {
                Ok(report) => role_sandbox_status_from_report(&report),
                Err(err) => {
                    eprintln!("diskreted warning: exec-launcher warmup fallback: {err}");
                    degraded_role_sandbox_status(format!("exec-launcher warmup fallback: {err}"))
                }
            };
            (Some(launcher), Some(status))
        } else {
            (None, None)
        };
        let initial_wfp_helper = if let Some(wfp_join) = wfp_probe_join {
            wfp_join.await.unwrap_or(None)
        } else {
            None
        };
        let engine_workers = match (parser_worker, exec_launcher, pw_status, el_status) {
            (Some(pw), Some(el), Some(pw_s), Some(el_s)) => Some((pw, el, pw_s, el_s)),
            _ => None,
        };

        let control = ControlPlaneServer::start_with_setup(
            session.clone(),
            clock,
            auth,
            ControlServerConfig {
                local_ipc: local_ipc.clone(),
                security,
                lan_https,
                lan_listener_override,
                snapshot_tick_ms: cfg.snapshot_tick_ms,
            },
            |runtime| {
                runtime.set_webhook_dispatcher(dispatcher);
                if let Some(webhooks) = persisted_webhooks {
                    let _ = runtime.automation().set_webhooks(webhooks);
                } else if !cfg.webhooks.is_empty() {
                    runtime
                        .automation()
                        .set_webhooks(cfg.webhooks.clone())
                        .map_err(ControlError::Automation)?;
                }
                if let Some(cats) = persisted_categories {
                    let _ = runtime.automation().replace_categories(cats);
                }
                if let Some(watch_rules) = persisted_watch_folders {
                    let _ = runtime.automation().set_watch_rules(watch_rules);
                }
                if let Some(rss) = persisted_rss {
                    let _ = runtime.automation().set_rss_config(rss.feeds, rss.rules);
                }
                if let Some(hooks) = persisted_hooks {
                    let _ = runtime.automation().set_hooks(hooks);
                }
                if let Some(policies) = persisted_tracker_policies {
                    let _ = runtime.automation().set_tracker_domain_policies(policies);
                } else if !cfg.tracker_policies.is_empty() {
                    runtime
                        .automation()
                        .set_tracker_domain_policies(cfg.tracker_policies.clone())
                        .map_err(ControlError::Automation)?;
                }

                if let Some(ref net) = persisted_net {
                    runtime.automation().update_network_settings(net.clone());
                }
                if let Some(launch_net) = launch_network_snapshot {
                    runtime.automation().update_network_settings(launch_net);
                }
                if let Some(sched) = persisted_schedule {
                    runtime.automation().set_scheduler(sched);
                }
                if let Some(ref default_sp) = effective_default_save_path {
                    let _ = runtime.automation().set_default_save_path(default_sp, None);
                }
                let initial_lifecycle =
                    persisted_lifecycle.unwrap_or_else(|| cfg.lifecycle.clone());
                runtime.set_lifecycle_config_sync(initial_lifecycle)?;
                let updater = crate::updater::ReleaseUpdater::new(
                    updater_transport,
                    webhook_tls,
                    updater_state,
                    updater_data_dir,
                    updater_initial_cfg,
                    persisted_min_seq,
                    runtime.shutdown_tx.subscribe(),
                );
                runtime.set_update_service(Arc::clone(&updater) as Arc<dyn bt_api::UpdateService>);
                if let Ok(mut slot) = updater_slot_ref.lock() {
                    *slot = Some(updater);
                }
                let tail_ctrl = Arc::clone(&debug_controller);
                runtime.set_diagnostics_log_tail(Some(Arc::new(move || {
                    tail_ctrl.read_redacted_tail(200, 64 * 1024)
                })));
                runtime.set_debug_log_service(
                    Arc::clone(&debug_controller) as Arc<dyn bt_api::DebugLogService>
                );
                for (tid, cat, tags, save_path) in restored_meta {
                    let _ = runtime
                        .automation()
                        .record_added_metadata(tid, cat, tags, false, &save_path);
                }
                // Bandwidth limits and the weekly alt-speed schedule only reach peers once the
                // automation layer is attached to the session's data-plane rate limiter.
                session.attach_bandwidth_automation(
                    Arc::clone(runtime.automation()),
                    bt_core::automation::system_unix_seconds_source(),
                );

                if apply_engine_sandbox && cfg.role == DiskretedRole::Engine {
                    let (pw_status, el_status) =
                        if let Some((pw, el, pw_status, el_status)) = engine_workers {
                            let automation = runtime.automation();
                            automation.set_parser_backend(pw as Arc<dyn bt_core::ParserBackend>);
                            automation.set_exec_runner(el as Arc<dyn bt_core::ExecRunner>);
                            (Some(pw_status), Some(el_status))
                        } else {
                            (None, None)
                        };

                    let engine_status = if !cfg.no_engine_sandbox {
                        let policy = build_engine_sandbox_policy(
                            &cfg.data_dir,
                            &local_ipc,
                            cfg.debug_log_path.as_deref(),
                            &effective_approved_roots,
                            persisted_net.as_ref(),
                        );
                        match apply_current_process_sandbox(&policy) {
                            Ok(report) => Some(role_sandbox_status_from_report(&report)),
                            Err(err) => {
                                eprintln!("diskreted warning: engine sandbox fallback: {err}");
                                Some(degraded_role_sandbox_status(format!(
                                    "engine sandbox fallback: {err}"
                                )))
                            }
                        }
                    } else {
                        None
                    };

                    runtime.set_sandbox_diagnostics(Some(SandboxDiagnosticsView {
                        engine: engine_status,
                        parser_worker: pw_status,
                        exec_launcher: el_status,
                        wfp_helper: initial_wfp_helper,
                    }));
                }

                Ok(())
            },
        )
        .await?;
        let updater = updater_slot
            .lock()
            .ok()
            .and_then(|mut g| g.take())
            .ok_or_else(|| AppError::InvalidArgs("updater initialization missing".to_owned()))?;
        if initial_updates.auto_check_enabled {
            updater.sync_background_task();
        }

        #[cfg(windows)]
        let wfp_refresh_join = if apply_engine_sandbox
            && cfg.role == DiskretedRole::Engine
            && sandbox::configured_wfp_helper_pipe_name().is_some()
        {
            let refresh_runtime = Arc::clone(control.runtime());
            let mut refresh_shutdown = control.subscribe_shutdown();
            let wfp_in_flight = Arc::new(std::sync::atomic::AtomicBool::new(false));
            Some(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(15));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                // Consume immediate first tick; startup status was probed above.
                ticker.tick().await;
                loop {
                    tokio::select! {
                        biased;
                        _ = refresh_shutdown.changed() => {
                            if *refresh_shutdown.borrow() {
                                break;
                            }
                        }
                        _ = ticker.tick() => {
                            if let Some(status) = sandbox::probe_optional_wfp_helper_status_guarded(
                                Some(&wfp_in_flight),
                            )
                            .await
                            {
                                refresh_runtime.set_wfp_helper_sandbox_status(status);
                            }
                        }
                    }
                }
            }))
        } else {
            None
        };
        #[cfg(not(windows))]
        let wfp_refresh_join: Option<tokio::task::JoinHandle<()>> = None;

        let shutdown_rx = control.subscribe_shutdown();
        let lifecycle_join = {
            let lc_runtime = Arc::clone(control.runtime());
            let lc_session = session.clone();
            let mut lc_shutdown = control.subscribe_shutdown();
            Some(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(LIFECYCLE_TICK_INTERVAL);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                ticker.tick().await;
                let mut prev_queue_sched: Option<bt_core::QueueScheduleResult> = None;
                loop {
                    tokio::select! {
                        biased;
                        res = lc_shutdown.changed() => {
                            if res.is_err() || *lc_shutdown.borrow() {
                                break;
                            }
                        }
                        _ = ticker.tick() => {
                            let queue_sched = lc_session.evaluate_queue_and_share_limits().await;
                            let queue_changed = prev_queue_sched.as_ref() != Some(&queue_sched)
                                || !queue_sched.share_limit_triggered.is_empty();
                            prev_queue_sched = Some(queue_sched);

                            let lifecycle_changed = {
                                let mut engine = lc_runtime.lifecycle().lock().await;
                                if engine.config().enabled {
                                    let report = lc_session
                                        .evaluate_lifecycle(&mut engine, lc_runtime.automation(), &bt_core::OsDiskSpaceProbe)
                                        .await;
                                    !report.paused_for_low_space.is_empty()
                                        || !report.resumed_from_low_space.is_empty()
                                        || !report.tagged_unregistered.is_empty()
                                        || !report.untagged_recovered.is_empty()
                                } else {
                                    false
                                }
                            };

                            if queue_changed || lifecycle_changed {
                                let _ = lc_runtime.snapshots.refresh_from_session(&lc_session).await;
                            }
                        }
                    }
                }
            }))
        };
        // Mark-of-the-Web stamping is deliberately non-fatal in `bt-disk`; surface its failures
        // here instead of leaving them in a counter nobody reads.
        let motw_join = motw_source.map(|source| {
            let mut motw_shutdown = control.subscribe_shutdown();
            let motw_log = Arc::clone(&debug_controller);
            tokio::spawn(async move {
                let mut reported_failed = 0_u64;
                loop {
                    tokio::select! {
                        biased;
                        res = motw_shutdown.changed() => {
                            if res.is_err() || *motw_shutdown.borrow() {
                                break;
                            }
                        }
                        () = tokio::time::sleep(MOTW_REPORT_INTERVAL) => {}
                    }
                    let stats = source();
                    if let Some(warning) = motw_failure_warning(reported_failed, &stats) {
                        eprintln!("diskreted WARNING: {warning}");
                        motw_log.log("motw", &warning);
                    }
                    reported_failed = stats.failed;
                }
            })
        });
        debug_controller.log(
            "daemon",
            &format!(
                "started lan={:?} policy={:?}",
                control.lan_listen_addr(),
                cfg.compartment_policy,
            ),
        );
        let hb_log = Arc::clone(&debug_controller);
        let hb_session = session.clone();
        let mut hb_shutdown = control.subscribe_shutdown();
        let heartbeat_join = Some(tokio::spawn(async move {
            let mut next_wait = Duration::from_secs(5);
            loop {
                tokio::select! {
                    biased;
                    res = hb_shutdown.changed() => {
                        if res.is_err() || *hb_shutdown.borrow() {
                            break;
                        }
                    }
                    () = tokio::time::sleep(next_wait) => {
                        if !hb_log.is_enabled() {
                            next_wait = Duration::from_secs(5);
                            continue;
                        }
                        let snaps = hb_session.list_torrents().await;
                        if snaps.is_empty() {
                            hb_log.log("heartbeat", "torrents=0");
                            next_wait = Duration::from_secs(30);
                        } else {
                            next_wait = Duration::from_secs(5);
                            for s in &snaps {
                                hb_log.log(
                                    "heartbeat",
                                    &format!(
                                        "id={} have={}/{} down={} up={} left={} peers={}/{}/{} paused={} meta={} priv={} finished={}",
                                        s.id.0,
                                        s.num_have,
                                        s.num_pieces,
                                        s.downloaded_delta,
                                        s.uploaded_delta,
                                        s.left_bytes,
                                        s.connected_peers,
                                        s.known_peers,
                                        s.banned_peers,
                                        s.paused,
                                        s.metadata_known,
                                        s.is_private,
                                        s.is_finished,
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        }));
        Ok(Self {
            lock,
            lock_path,
            session,
            control,
            shutdown_rx,
            heartbeat_join,
            motw_join,
            wfp_refresh_join,
            lifecycle_join,
            updater,
        })
    }

    /// Returns the exclusive advisory lock file path.
    #[must_use]
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    /// Returns the bound owner-only local IPC endpoint.
    #[must_use]
    pub fn local_ipc_endpoint(&self) -> &LocalIpcEndpoint {
        self.control.local_ipc_endpoint()
    }

    /// Returns the explicit LAN HTTPS listen address if enabled, or `None` in default IPC mode.
    #[must_use]
    pub fn lan_listen_addr(&self) -> Option<std::net::SocketAddr> {
        self.control.lan_listen_addr()
    }

    /// Accesses the live `bt-core` session handle.
    #[must_use]
    pub const fn session(&self) -> &SessionHandle {
        &self.session
    }

    /// Accesses the `bt-api` control-plane server.
    #[must_use]
    pub const fn control(&self) -> &ControlPlaneServer {
        &self.control
    }

    /// Accesses the opt-in release updater service attached to this daemon.
    #[must_use]
    pub fn updater(&self) -> &Arc<crate::updater::ReleaseUpdater> {
        &self.updater
    }

    /// Waits until either `/api/v1/admin/shutdown` is requested or an OS shutdown signal fires,
    /// then performs staged `<= 3s` graceful shutdown.
    pub async fn run_until_shutdown(mut self) -> ShutdownReport {
        #[cfg(unix)]
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        #[cfg(unix)]
        let mut sighup =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();

        loop {
            if *self.shutdown_rx.borrow() {
                break;
            }
            #[cfg(unix)]
            {
                tokio::select! {
                    biased;
                    _ = tokio::signal::ctrl_c() => break,
                    _ = async {
                        match sigterm.as_mut() {
                            Some(s) => { let _ = s.recv().await; }
                            None => std::future::pending::<()>().await,
                        }
                    } => break,
                    _ = async {
                        match sighup.as_mut() {
                            Some(s) => { let _ = s.recv().await; }
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        if let Err(err) = self.control.reload_tls_cert() {
                            eprintln!("diskreted SIGHUP TLS reload failed (keeping active cert): {err}");
                        }
                    }
                    res = self.shutdown_rx.changed() => {
                        if res.is_err() || *self.shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
            #[cfg(not(unix))]
            {
                tokio::select! {
                    biased;
                    _ = tokio::signal::ctrl_c() => break,
                    res = self.shutdown_rx.changed() => {
                        if res.is_err() || *self.shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        }
        self.shutdown().await
    }

    /// Executes staged graceful shutdown (`<= 3s` total wall-clock cap), flushing SQLite WAL,
    /// stopping active listeners, draining announces/uTP/NAT, and releasing the OS lock.
    pub async fn shutdown(self) -> ShutdownReport {
        let wall_start = Instant::now();
        let Self {
            lock,
            lock_path: _,
            session,
            control,
            shutdown_rx: _,
            heartbeat_join,
            motw_join,
            wfp_refresh_join,
            lifecycle_join,
            updater,
        } = self;

        updater.stop_background_task();
        control.shutdown().await;
        if let Some(lc) = lifecycle_join {
            lc.abort();
        }
        if let Some(motw) = motw_join {
            motw.abort();
        }
        if let Some(wfp_refresh) = wfp_refresh_join {
            wfp_refresh.abort();
        }
        if let Some(hb) = heartbeat_join {
            let mut hb = hb;
            if tokio::time::timeout(Duration::from_millis(50), &mut hb)
                .await
                .is_err()
            {
                hb.abort();
                let _ = hb.await;
            }
        }
        let remaining =
            Duration::from_millis(MAX_GRACEFUL_SHUTDOWN_MS).saturating_sub(wall_start.elapsed());
        if !remaining.is_zero() {
            let _ = tokio::time::timeout(remaining, session.shutdown()).await;
        }
        drop(lock);

        let elapsed_ms = u64::try_from(wall_start.elapsed().as_millis()).unwrap_or(u64::MAX);
        ShutdownReport {
            elapsed_ms,
            within_3s_budget: elapsed_ms <= MAX_GRACEFUL_SHUTDOWN_MS.saturating_add(50),
        }
    }
}

/// Resolves the active compartment's initial local IPv4 address for NAT-PMP/PCP
/// without opening proxy connections when `Proxy` mode is active.
pub(crate) async fn resolve_initial_local_client_ip(
    transport: &dyn NetTransport,
) -> Option<IpAddr> {
    match transport.policy() {
        CompartmentPolicy::Unconfigured | CompartmentPolicy::I2pSam { .. } => return None,
        CompartmentPolicy::VpnInterface { .. } | CompartmentPolicy::Clearnet { .. } => {
            if let Ok(sock) = transport.bind_udp(0).await
                && let Ok(local) = sock.local_addr()
                && let IpAddr::V4(v4) = local.ip()
                && !v4.is_unspecified()
                && !v4.is_loopback()
            {
                return Some(IpAddr::V4(v4));
            }
        }
        CompartmentPolicy::Proxy { .. } => {}
    }

    if let CompartmentPolicy::VpnInterface { if_name, .. }
    | CompartmentPolicy::Proxy {
        bind_interface: Some(if_name),
        ..
    } = transport.policy()
    {
        let name = if_name.clone();
        if let Ok(Ok(Some(iface))) =
            tokio::task::spawn_blocking(move || bt_sys::find_network_interface(&name)).await
            && let Some(v4) = iface
                .ipv4_addrs
                .iter()
                .copied()
                .find(|ip| !ip.is_unspecified() && !ip.is_loopback())
        {
            return Some(IpAddr::V4(v4));
        }
    }

    None
}

fn resolve_vpn_nat_pmp_options(
    cfg: &DaemonConfig,
    persisted_net: Option<&bt_core::NetworkSettingsSnapshot>,
) -> (bool, Option<IpAddr>) {
    if cfg.prefer_persisted_network {
        let enabled = persisted_net
            .and_then(|n| n.vpn_nat_pmp_enabled)
            .unwrap_or(cfg.vpn_nat_pmp_enabled);
        let gw = match persisted_net.and_then(|n| n.vpn_nat_pmp_gateway.as_deref()) {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    trimmed.parse::<IpAddr>().ok().or(cfg.vpn_nat_pmp_gateway)
                }
            }
            None => cfg.vpn_nat_pmp_gateway,
        };
        (enabled, gw)
    } else {
        let enabled = if cfg.vpn_nat_pmp_enabled {
            true
        } else {
            persisted_net
                .and_then(|n| n.vpn_nat_pmp_enabled)
                .unwrap_or(false)
        };
        let gw = cfg.vpn_nat_pmp_gateway.or_else(|| {
            persisted_net
                .and_then(|n| n.vpn_nat_pmp_gateway.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|s| s.parse::<IpAddr>().ok())
        });
        (enabled, gw)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::Path;

    use bt_net::{CompartmentPolicy, DnsPolicy, SimNetHarness, StrictTlsConfig};

    use super::{
        DaemonConfig, resolve_initial_local_client_ip, resolve_vpn_nat_pmp_options,
        role_sandbox_status_from_wfp_json, role_sandbox_status_from_wfp_json_for_exe,
    };

    #[test]
    fn resolve_vpn_nat_pmp_options_honors_persisted_disable_and_cleared_gateway_on_respawn() {
        let cli_gw = IpAddr::V4(Ipv4Addr::new(10, 64, 0, 1));
        let persisted_gw = IpAddr::V4(Ipv4Addr::new(10, 8, 0, 1));
        let mut cfg = DaemonConfig {
            vpn_nat_pmp_enabled: true,
            vpn_nat_pmp_gateway: Some(cli_gw),
            prefer_persisted_network: true,
            ..DaemonConfig::default()
        };
        let persisted_cleared = bt_core::NetworkSettingsSnapshot {
            vpn_nat_pmp_enabled: Some(false),
            vpn_nat_pmp_gateway: Some(String::new()),
            ..bt_core::NetworkSettingsSnapshot::default()
        };
        assert_eq!(
            resolve_vpn_nat_pmp_options(&cfg, Some(&persisted_cleared)),
            (false, None)
        );

        let persisted_override = bt_core::NetworkSettingsSnapshot {
            vpn_nat_pmp_enabled: Some(true),
            vpn_nat_pmp_gateway: Some("10.8.0.1".to_owned()),
            ..bt_core::NetworkSettingsSnapshot::default()
        };
        assert_eq!(
            resolve_vpn_nat_pmp_options(&cfg, Some(&persisted_override)),
            (true, Some(persisted_gw))
        );

        cfg.prefer_persisted_network = false;
        assert_eq!(
            resolve_vpn_nat_pmp_options(&cfg, Some(&persisted_cleared)),
            (true, Some(cli_gw))
        );
    }

    #[tokio::test]
    async fn resolve_initial_local_client_ip_reads_bound_compartment_ipv4() {
        let harness = SimNetHarness::new(0x1234_5678);
        let vpn_ip = IpAddr::V4(Ipv4Addr::new(10, 2, 0, 17));
        harness.add_interface("wg0", vec![vpn_ip]);
        let tls = StrictTlsConfig::with_custom_roots(std::iter::empty())
            .unwrap_or_else(|e| panic!("empty tls failed: {e}"));
        let vpn_transport = harness.transport(
            CompartmentPolicy::VpnInterface {
                if_name: "wg0".to_owned(),
                address_family: bt_net::AddressFamilyPolicy::Ipv4Only,
                strict_kill_switch: true,
                suppress_v6_if_v4_only: true,
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "wg0",
            tls.clone(),
        );
        assert_eq!(
            resolve_initial_local_client_ip(&vpn_transport).await,
            Some(vpn_ip)
        );

        let unconfigured = harness.transport(CompartmentPolicy::Unconfigured, "wg0", tls);
        assert_eq!(resolve_initial_local_client_ip(&unconfigured).await, None);
    }

    #[test]
    fn parses_wfp_helper_status_tiers_accurately() {
        let enforced_json = r#"{"ok":true,"status":{"persistent_block_installed":true,"persistent_filters_verified":4,"dynamic_session_active":true,"loopback_permit_active":true,"active_vpn_luid":42,"detail":"4/4 persistent block filters verified in BFE"}}"#;
        let enforced = role_sandbox_status_from_wfp_json(enforced_json)
            .unwrap_or_else(|| panic!("expected enforced status"));
        assert_eq!(enforced.tier, "enforced");
        assert_eq!(enforced.wfp_active_vpn_luid, Some(42));
        assert!(enforced.detail.contains("4/4"));

        let missing_verified_json = r#"{"ok":true,"status":{"persistent_block_installed":true,"dynamic_session_active":false,"loopback_permit_active":false,"detail":"missing count"}}"#;
        let missing_verified = role_sandbox_status_from_wfp_json(missing_verified_json)
            .unwrap_or_else(|| panic!("expected degraded status when filter count omitted"));
        assert_eq!(missing_verified.tier, "degraded");

        let partial_json = r#"{"ok":true,"status":{"persistent_block_installed":false,"persistent_filters_verified":2,"dynamic_session_active":true,"loopback_permit_active":true,"detail":"2/4 filters"}}"#;
        let partial = role_sandbox_status_from_wfp_json(partial_json)
            .unwrap_or_else(|| panic!("expected best_effort status"));
        assert_eq!(partial.tier, "best_effort");

        let zero_json = r#"{"ok":true,"status":{"persistent_block_installed":false,"persistent_filters_verified":0,"dynamic_session_active":true,"loopback_permit_active":true,"detail":"0/4 filters"}}"#;
        let zero = role_sandbox_status_from_wfp_json(zero_json)
            .unwrap_or_else(|| panic!("expected degraded status for 0/4"));
        assert_eq!(zero.tier, "degraded");

        let err_json = r#"{"ok":false,"error":"pipe permission denied"}"#;
        let err = role_sandbox_status_from_wfp_json(err_json)
            .unwrap_or_else(|| panic!("expected degraded status on error"));
        assert_eq!(err.tier, "degraded");
        assert!(err.detail.contains("pipe permission denied"));

        let bad = role_sandbox_status_from_wfp_json("{not-json")
            .unwrap_or_else(|| panic!("expected degraded status on malformed json"));
        assert_eq!(bad.tier, "degraded");
    }

    #[test]
    fn wfp_status_exe_verification_enforces_matching_target_path() {
        let expected = Path::new(r"C:\Program Files\Diskrete\diskreted.exe");

        let matched_json = r#"{"ok":true,"status":{"persistent_block_installed":true,"persistent_filters_verified":4,"dynamic_session_active":true,"loopback_permit_active":true,"target_exe_path":"\\\\?\\c:/Program Files/Diskrete/DISKRETED.EXE","detail":"4/4 persistent block filters verified in BFE"}}"#;
        let matched = role_sandbox_status_from_wfp_json_for_exe(matched_json, Some(expected))
            .unwrap_or_else(|| panic!("expected status"));
        assert_eq!(matched.tier, "enforced");

        let mismatch_json = r#"{"ok":true,"status":{"persistent_block_installed":true,"persistent_filters_verified":4,"dynamic_session_active":true,"loopback_permit_active":true,"target_exe_path":"C:\\Program Files\\Other\\other.exe","detail":"4/4 persistent block filters verified in BFE"}}"#;
        let mismatch = role_sandbox_status_from_wfp_json_for_exe(mismatch_json, Some(expected))
            .unwrap_or_else(|| panic!("expected degraded on mismatch"));
        assert_eq!(mismatch.tier, "degraded");
        assert!(mismatch.detail.contains("does not match"));

        let unc_mixed_case_json = r#"{"ok":true,"status":{"persistent_block_installed":true,"persistent_filters_verified":4,"dynamic_session_active":true,"loopback_permit_active":true,"target_exe_path":"\\\\?\\Unc\\server\\share\\diskreted.exe","detail":"4/4 persistent block filters verified in BFE"}}"#;
        let unc_mixed =
            role_sandbox_status_from_wfp_json_for_exe(unc_mixed_case_json, Some(expected))
                .unwrap_or_else(|| panic!("expected degraded on UNC path"));
        assert_eq!(unc_mixed.tier, "degraded");
        assert!(unc_mixed.detail.contains("does not match"));

        let missing_json = r#"{"ok":true,"status":{"persistent_block_installed":true,"persistent_filters_verified":4,"dynamic_session_active":true,"loopback_permit_active":true,"detail":"4/4 persistent block filters verified in BFE"}}"#;
        let missing = role_sandbox_status_from_wfp_json_for_exe(missing_json, Some(expected))
            .unwrap_or_else(|| panic!("expected degraded on missing path"));
        assert_eq!(missing.tier, "degraded");
        assert!(missing.detail.contains("missing target_exe_path"));

        let partial_json = r#"{"ok":true,"status":{"persistent_block_installed":false,"persistent_filters_verified":3,"dynamic_session_active":true,"loopback_permit_active":true,"target_exe_path":"C:\\Program Files\\Diskrete\\diskreted.exe","detail":"3/4 filters"}}"#;
        let partial = role_sandbox_status_from_wfp_json_for_exe(partial_json, Some(expected))
            .unwrap_or_else(|| panic!("expected best_effort for 3/4"));
        assert_eq!(partial.tier, "best_effort");
    }
}
