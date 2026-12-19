#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

//! Thin Tauri v2 desktop shell delegating all BitTorrent engine, IPC, pinned-TLS, CSP,
//! tray, and `.torrent`/`magnet:` deep-link intake behavior to [`bt_app::desktop`].

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use bt_app::{
    AppError, BridgeWsState, DEFAULT_DESKTOP_CSP, DaemonConfig, DeepLinkIntake,
    DeltaSyncSubscription, DesktopBridgeEnvironment, DesktopBridgeHandler, DesktopBridgeRequest,
    DesktopBridgeResponse, DesktopShellConfig, DesktopShellMode, LeakSelfTestReport,
    MAX_DEEP_LINK_TORRENT_BYTES, ThemePreference, TrayMenuAction, preload_bridge_script,
    validate_strict_csp,
};
use bt_sys::lock::{AdvisoryFileLock, is_lock_contention_error};
use bt_sys::{AdvisoryLockMode, LocalIpcEndpoint};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{Emitter, Manager, State, WebviewWindowBuilder};
use tauri_plugin_dialog::{DialogExt as _, FilePath, MessageDialogButtons, MessageDialogKind};
use tokio::sync::{Mutex as AsyncMutex, watch};

const MAX_ACTIVE_SUBSCRIPTIONS: usize = 8;

#[derive(Clone)]
enum BackendStatus {
    Starting,
    Ready(Box<DesktopBridgeHandler>),
    AlreadyRunning,
    Failed(String),
}

struct BackendSlot {
    status_tx: watch::Sender<BackendStatus>,
    status_rx: watch::Receiver<BackendStatus>,
    close_to_tray: AtomicBool,
    shutdown_requested: AtomicBool,
    exiting: AtomicBool,
    app_handle: OnceLock<tauri::AppHandle>,
}

impl BackendSlot {
    fn new() -> Arc<Self> {
        let (status_tx, status_rx) = watch::channel(BackendStatus::Starting);
        Arc::new(Self {
            status_tx,
            status_rx,
            close_to_tray: AtomicBool::new(false),
            shutdown_requested: AtomicBool::new(false),
            exiting: AtomicBool::new(false),
            app_handle: OnceLock::new(),
        })
    }

    fn try_ready(&self) -> Option<DesktopBridgeHandler> {
        match &*self.status_rx.borrow() {
            BackendStatus::Ready(h) => Some(h.as_ref().clone()),
            _ => None,
        }
    }

    async fn wait_ready(&self) -> Result<DesktopBridgeHandler, String> {
        let mut rx = self.status_rx.clone();
        let status = rx
            .wait_for(|s| !matches!(s, BackendStatus::Starting))
            .await
            .map_err(|_| "desktop backend channel closed".to_owned())?;
        match &*status {
            BackendStatus::Ready(h) => Ok(h.as_ref().clone()),
            BackendStatus::AlreadyRunning => {
                Err("another Diskrete instance is already running".to_owned())
            }
            BackendStatus::Failed(msg) => Err(msg.clone()),
            BackendStatus::Starting => Err("desktop backend unavailable".to_owned()),
        }
    }
}

struct DesktopAppState {
    backend: Arc<BackendSlot>,
    subscriptions: Arc<AsyncMutex<BTreeMap<String, DeltaSyncSubscription>>>,
}

#[tauri::command]
async fn desktop_get_environment(
    state: State<'_, DesktopAppState>,
) -> Result<DesktopBridgeEnvironment, String> {
    let handler = state.backend.wait_ready().await?;
    Ok(handler.get_environment())
}

#[tauri::command]
async fn desktop_bridge_request(
    state: State<'_, DesktopAppState>,
    req: DesktopBridgeRequest,
) -> Result<DesktopBridgeResponse, String> {
    let handler = state.backend.wait_ready().await?;
    handler.request(&req).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn desktop_subscribe_delta_sync(
    app: tauri::AppHandle,
    state: State<'_, DesktopAppState>,
    subscription_id: String,
    since_rid: u64,
) -> Result<(), String> {
    if subscription_id.trim().is_empty() || subscription_id.len() > 64 {
        return Err("invalid delta-sync subscriptionId".to_owned());
    }
    let handler = state.backend.wait_ready().await?;
    {
        let guard = state.subscriptions.lock().await;
        if guard.len() >= MAX_ACTIVE_SUBSCRIPTIONS && !guard.contains_key(&subscription_id) {
            return Err(format!(
                "delta-sync subscription cap reached ({MAX_ACTIVE_SUBSCRIPTIONS})"
            ));
        }
    }

    let app_for_pkt = app.clone();
    let app_for_state = app.clone();
    let sub_id_for_pkt = subscription_id.clone();
    let sub_id_for_state = subscription_id.clone();

    let sub = handler
        .subscribe_delta_sync(
            since_rid,
            move |packet| {
                let payload = serde_json::json!({
                    "subscriptionId": sub_id_for_pkt,
                    "kind": "packet",
                    "packet": packet,
                });
                let _ = app_for_pkt.emit("bt://delta-sync", payload);
            },
            move |ws_state: BridgeWsState| {
                let payload = serde_json::json!({
                    "subscriptionId": sub_id_for_state,
                    "kind": "state",
                    "state": ws_state,
                });
                let _ = app_for_state.emit("bt://delta-sync", payload);
            },
        )
        .map_err(|e| e.to_string())?;

    let old = {
        let mut guard = state.subscriptions.lock().await;
        guard.insert(subscription_id, sub)
    };
    if let Some(prev) = old {
        prev.unsubscribe().await;
    }
    Ok(())
}

#[tauri::command]
async fn desktop_unsubscribe_delta_sync(
    state: State<'_, DesktopAppState>,
    subscription_id: String,
) -> Result<(), String> {
    let existing = {
        let mut guard = state.subscriptions.lock().await;
        guard.remove(&subscription_id)
    };
    if let Some(sub) = existing {
        sub.unsubscribe().await;
    }
    Ok(())
}

#[tauri::command]
async fn desktop_resolve_stream_url(
    state: State<'_, DesktopAppState>,
    torrent_id: u64,
    file_index: u32,
    raw_stream_url: String,
) -> Result<String, String> {
    let handler = state.backend.wait_ready().await?;
    handler
        .resolve_stream_url(torrent_id, file_index, &raw_stream_url)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn desktop_pick_directory(
    app: tauri::AppHandle,
    state: State<'_, DesktopAppState>,
) -> Result<Option<String>, String> {
    let handler = state.backend.wait_ready().await?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog().file().pick_folder(move |folder| {
        let _ = tx.send(folder);
    });
    let Ok(Some(FilePath::Path(path))) = rx.await else {
        return Ok(None);
    };
    handler
        .authorize_approved_save_root(&path)
        .await
        .map(Some)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn desktop_remove_approved_save_root(
    app: tauri::AppHandle,
    state: State<'_, DesktopAppState>,
    path: String,
) -> Result<Option<Vec<String>>, String> {
    let handler = state.backend.wait_ready().await?;
    let sanitized = bt_app::sanitize_approved_save_root(&path).map_err(|e| e.to_string())?;
    let prompt = format!(
        "Remove this folder from Diskrete's approved download folders?\n\n{sanitized}\n\nExisting files on disk will not be deleted."
    );
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .message(prompt)
        .title("Remove Approved Download Folder")
        .kind(MessageDialogKind::Warning)
        .buttons(MessageDialogButtons::OkCancelCustom(
            "Remove".to_owned(),
            "Cancel".to_owned(),
        ))
        .show(move |confirmed| {
            let _ = tx.send(confirmed);
        });
    if !rx.await.unwrap_or(false) {
        return Ok(None);
    }
    handler
        .remove_approved_save_root(Path::new(&sanitized))
        .await
        .map(Some)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn desktop_reveal_path(
    state: State<'_, DesktopAppState>,
    path: String,
) -> Result<(), String> {
    let handler = state.backend.wait_ready().await?;
    handler
        .reveal_approved_path(&path)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn desktop_run_leak_self_test(
    state: State<'_, DesktopAppState>,
    settings: serde_json::Value,
) -> Result<LeakSelfTestReport, String> {
    let handler = state.backend.wait_ready().await?;
    handler
        .run_leak_self_test(&settings)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn desktop_set_close_to_tray(state: State<'_, DesktopAppState>, enabled: bool) {
    state
        .backend
        .close_to_tray
        .store(enabled, Ordering::Release);
    if let Some(handler) = state.backend.try_ready() {
        handler.set_close_to_tray(enabled);
    }
}

fn parse_migration_source_kind(raw: &str) -> bt_core::MigrationSourceKind {
    match raw.trim().to_ascii_lowercase().as_str() {
        "qbittorrent" | "qbt" => bt_core::MigrationSourceKind::QBittorrent,
        "transmission" | "tr" => bt_core::MigrationSourceKind::Transmission,
        _ => bt_core::MigrationSourceKind::Auto,
    }
}

#[tauri::command]
async fn desktop_pick_import_source(
    app: tauri::AppHandle,
    state: State<'_, DesktopAppState>,
    source_kind: String,
) -> Result<Option<String>, String> {
    let handler = state.backend.wait_ready().await?;
    let kind = parse_migration_source_kind(&source_kind);
    let (tx, rx) = tokio::sync::oneshot::channel();
    let mut picker = app.dialog().file();
    if let Some(start_dir) = bt_core::default_client_source_dirs(kind)
        .into_iter()
        .find(|d| d.is_dir())
    {
        picker = picker.set_directory(start_dir);
    }
    picker.pick_folder(move |folder| {
        let _ = tx.send(folder);
    });
    let Ok(Some(FilePath::Path(path))) = rx.await else {
        return Ok(None);
    };
    handler
        .authorize_import_source_dir(&path)
        .map(Some)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn desktop_preview_migration(
    state: State<'_, DesktopAppState>,
    source_dir: String,
    options: bt_core::MigrationScanOptions,
) -> Result<bt_core::MigrationPlanSummary, String> {
    let handler = state.backend.wait_ready().await?;
    handler
        .preview_client_migration(std::path::Path::new(&source_dir), &options)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn desktop_execute_migration(
    app: tauri::AppHandle,
    state: State<'_, DesktopAppState>,
    source_dir: String,
    options: bt_core::MigrationScanOptions,
    authorize_roots: bool,
) -> Result<bt_core::MigrationExecutionReport, String> {
    let handler = state.backend.wait_ready().await?;
    let source_path = std::path::Path::new(&source_dir);
    let confirmed_roots = if authorize_roots {
        let planned = handler
            .plan_migration_destination_roots(source_path, &options)
            .await
            .map_err(|e| e.to_string())?;
        if !planned.is_empty() {
            let preview_lines: Vec<String> = planned
                .iter()
                .take(12)
                .map(|r| format!("  - {r}"))
                .collect();
            let extra = planned.len().saturating_sub(preview_lines.len());
            let mut prompt = format!(
                "Allow Diskrete to add {} destination folder(s) to your approved save roots?\n\n{}",
                planned.len(),
                preview_lines.join("\n")
            );
            if extra > 0 {
                prompt.push_str(&format!("\n  ... and {extra} more"));
            }
            let (tx, rx) = tokio::sync::oneshot::channel();
            app.dialog()
                .message(prompt)
                .title("Authorize Migration Folders")
                .kind(MessageDialogKind::Warning)
                .buttons(MessageDialogButtons::OkCancelCustom(
                    "Authorize".to_owned(),
                    "Cancel".to_owned(),
                ))
                .show(move |confirmed| {
                    let _ = tx.send(confirmed);
                });
            let approved = rx.await.unwrap_or(false);
            if !approved {
                return Err("migration folder authorization canceled by user".to_owned());
            }
        }
        planned
    } else {
        Vec::new()
    };

    handler
        .execute_client_migration_with_confirmed_roots(source_path, &options, &confirmed_roots)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn desktop_install_verified_update(
    app: tauri::AppHandle,
    state: State<'_, DesktopAppState>,
) -> Result<(), String> {
    let handler = state.backend.wait_ready().await?;
    let prepared = handler
        .prepare_verified_update_install()
        .await
        .map_err(|e| e.to_string())?;
    let target = bt_sys::fs::resolve_in_place_update_target()
        .map_err(|e| format!("in-place update unavailable: {e}"))?;

    // Require an explicit native OS confirmation dialog constructed in Rust (outside WebView
    // control) showing the exact version, filename, and SHA-256 prefix before shutting down or
    // launching any update binary.
    let sha_preview = prepared
        .sha256
        .get(..16)
        .unwrap_or(prepared.sha256.as_str());
    let prompt = format!(
        "Install Diskrete v{} and restart?\n\nInstaller: {}\nSHA-256: {}...",
        prepared.version, prepared.filename, sha_preview
    );
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .message(prompt)
        .title("Install Verified Update")
        .kind(MessageDialogKind::Info)
        .buttons(MessageDialogButtons::OkCancelCustom(
            "Install & Restart".to_owned(),
            "Cancel".to_owned(),
        ))
        .show(move |confirmed| {
            let _ = tx.send(confirmed);
        });
    if !rx.await.unwrap_or(false) {
        return Err("update installation canceled by user".to_owned());
    }

    // Stage and stream-verify the update BEFORE stopping the daemon or hiding the UI so any
    // disk/permission/hash error aborts cleanly while the app remains fully functional.
    let prepared_for_stage = prepared.clone();
    let target_for_stage = target.clone();
    let staged = tokio::task::spawn_blocking(move || {
        bt_app::stage_verified_in_place_update(&prepared_for_stage, &target_for_stage)
    })
    .await
    .map_err(|e| format!("update staging join error: {e}"))?
    .map_err(|e| format!("failed to stage verified update: {e}"))?;

    if state.backend.exiting.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    state
        .backend
        .shutdown_requested
        .store(true, Ordering::Release);
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.hide();
    }

    let subs: Vec<DeltaSyncSubscription> = {
        let mut guard = state.subscriptions.lock().await;
        std::mem::take(&mut *guard).into_values().collect()
    };
    for sub in subs {
        sub.unsubscribe().await;
    }

    let _ = handler.handle_tray_action(TrayMenuAction::Quit).await;

    let prepared_for_commit = prepared.clone();
    let apply_res = tokio::task::spawn_blocking(move || {
        bt_app::commit_staged_in_place_update(&prepared_for_commit, staged, &target)
    })
    .await
    .map_err(|e| format!("update launcher join error: {e}"))
    .and_then(|res| res.map_err(|e| format!("failed to launch verified update: {e}")));

    if let Err(err) = apply_res {
        eprintln!("Diskrete in-place update launch failed: {err}");
        // The embedded daemon and delta-sync subscriptions have already shut down; do not
        // restore a dead WebView. Inform the user natively and exit cleanly.
        let err_msg = format!(
            "Diskrete could not launch the verified update after shutdown:\n\n{err}\n\nStaged file: {}",
            prepared.artifact_path.display()
        );
        let (err_tx, err_rx) = tokio::sync::oneshot::channel();
        app.dialog()
            .message(err_msg)
            .title("Diskrete Update Failed")
            .kind(MessageDialogKind::Error)
            .show(move |_| {
                let _ = err_tx.send(());
            });
        let _ = err_rx.await;
        app.exit(1);
        return Err(err);
    }

    let app_for_exit = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        app_for_exit.exit(0);
    });
    Ok(())
}

fn default_data_dir() -> PathBuf {
    if let Some(val) = std::env::var_os("BT_DATA_DIR")
        && !val.is_empty()
    {
        return PathBuf::from(val);
    }

    #[cfg(windows)]
    {
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA")
            && !local_app_data.is_empty()
        {
            return PathBuf::from(local_app_data).join("Diskrete");
        }
        if let Some(app_data) = std::env::var_os("APPDATA")
            && !app_data.is_empty()
        {
            return PathBuf::from(app_data).join("Diskrete");
        }
        if let Some(user_profile) = std::env::var_os("USERPROFILE")
            && !user_profile.is_empty()
        {
            return PathBuf::from(user_profile)
                .join("AppData")
                .join("Local")
                .join("Diskrete");
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("Diskrete");
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
            && !xdg.is_empty()
        {
            let xdg_path = PathBuf::from(xdg);
            if xdg_path.is_absolute() {
                return xdg_path.join("diskrete");
            }
        }
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("diskrete");
        }
    }

    std::env::temp_dir().join("diskrete-desktop")
}

fn parse_bool_env(name: &str, default: bool) -> Result<bool, AppError> {
    let Ok(raw) = std::env::var(name) else {
        return Ok(default);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(default);
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        other => Err(AppError::InvalidArgs(format!(
            "invalid boolean '{other}' for {name}"
        ))),
    }
}

fn parse_u16_env(name: &str, default: u16) -> Result<u16, AppError> {
    let Ok(raw) = std::env::var(name) else {
        return Ok(default);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(default);
    }
    trimmed
        .parse::<u16>()
        .map_err(|e| AppError::InvalidArgs(format!("invalid u16 '{trimmed}' for {name}: {e}")))
}

fn resolve_diskreted_binary() -> PathBuf {
    if let Ok(explicit) = std::env::var("BT_DISKRETED_BIN")
        && !explicit.trim().is_empty()
    {
        return PathBuf::from(explicit.trim());
    }
    let bin_name = if cfg!(windows) {
        "diskreted.exe"
    } else {
        "diskreted"
    };
    if let Ok(cur) = std::env::current_exe()
        && let Some(dir) = cur.parent()
    {
        let sibling = dir.join(bin_name);
        if sibling.exists() {
            return sibling;
        }
    }
    PathBuf::from(bin_name)
}

fn build_shell_config(data_dir: PathBuf) -> Result<DesktopShellConfig, AppError> {
    if let Ok(authority) = std::env::var("BT_REMOTE_AUTHORITY")
        && !authority.trim().is_empty()
    {
        let spki = std::env::var("BT_REMOTE_SPKI_SHA256").unwrap_or_default();
        let bearer = if let Ok(path_str) = std::env::var("BT_REMOTE_BEARER_TOKEN_FILE")
            && !path_str.trim().is_empty()
        {
            let raw = std::fs::read_to_string(path_str.trim()).map_err(|e| {
                AppError::InvalidArgs(format!(
                    "failed reading BT_REMOTE_BEARER_TOKEN_FILE '{}': {e}",
                    path_str.trim()
                ))
            })?;
            let tok = raw.trim_end_matches(['\r', '\n']).to_owned();
            if tok.is_empty() {
                return Err(AppError::InvalidArgs(
                    "BT_REMOTE_BEARER_TOKEN_FILE was empty".to_owned(),
                ));
            }
            Some(tok)
        } else {
            None
        };
        let base_url = std::env::var("BT_REMOTE_BASE_URL").ok();
        return Ok(DesktopShellConfig::remote_thin_client(
            authority, spki, bearer, base_url,
        ));
    }

    let env_policy = bt_app::compartment_policy_from_env().map_err(AppError::InvalidArgs)?;
    let has_policy_override = env_policy.is_some();
    let compartment_policy = env_policy.unwrap_or(bt_net::CompartmentPolicy::Unconfigured);
    let prefer_persisted_network = !has_policy_override;

    let downloads_dir = std::env::var_os("BT_SAVE_ROOT")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .or_else(bt_sys::fs::default_downloads_dir)
        .unwrap_or_else(|| data_dir.join("downloads"));
    let _ = std::fs::create_dir_all(&downloads_dir);

    let listen_port = parse_u16_env("BT_LISTEN_PORT", 0)?;
    let enable_tcp_listener = parse_bool_env("BT_ENABLE_TCP_LISTENER", true)?;
    let enable_utp = parse_bool_env("BT_ENABLE_UTP", true)?;
    let enable_dht = parse_bool_env("BT_ENABLE_DHT", true)?;
    let (debug_log_path, debug_log_stderr) = bt_app::resolve_debug_log_from_env(&data_dir, false);

    let daemon_cfg = DaemonConfig {
        data_dir,
        approved_save_roots: vec![downloads_dir],
        session_config: bt_app::default_session_config(),
        local_ipc: None,
        lan_https_bind_ip: None,
        lan_https_port: 0,
        lan_mdns_hostname: None,
        compartment_policy,
        remote_password: None,
        allow_standard_remote_delete_files: false,
        trusted_proxy_cidrs: Vec::new(),
        trusted_proxy_header: bt_api::TrustedProxyHeader::None,
        base_url: None,
        snapshot_tick_ms: 250,
        listen_port,
        enable_tcp_listener,
        enable_utp,
        enable_dht,
        vpn_nat_pmp_enabled: parse_bool_env("BT_VPN_NAT_PMP", false)?,
        vpn_nat_pmp_gateway: std::env::var("BT_VPN_NAT_PMP_GATEWAY")
            .ok()
            .and_then(|s| s.trim().parse().ok()),
        debug_log_path,
        debug_log_stderr,
        prefer_persisted_network,
        ..DaemonConfig::default()
    };

    let use_embedded = cfg!(debug_assertions) && parse_bool_env("BT_EMBEDDED_MODE", false)?;
    let mut shell = if use_embedded {
        DesktopShellConfig::embedded(daemon_cfg)
    } else {
        DesktopShellConfig::supervised(daemon_cfg, resolve_diskreted_binary())
    };
    shell.theme = ThemePreference::System;
    shell.csp = Some(DEFAULT_DESKTOP_CSP.to_owned());
    Ok(shell)
}

fn collect_deep_links() -> Vec<String> {
    std::env::args()
        .skip(1)
        .filter(|arg| DeepLinkIntake::is_safe_deep_link_arg(arg))
        .collect()
}

async fn forward_links_to_running_instance(data_dir: &Path, pending_links: &[String]) {
    let ipc = LocalIpcEndpoint::from_data_dir(data_dir);
    let token = bt_app::read_desktop_ui_token(data_dir).ok().flatten();
    for raw in pending_links {
        if let Ok(payload) = DeepLinkIntake::read_raw_arg(raw, MAX_DEEP_LINK_TORRENT_BYTES) {
            let _ = DeepLinkIntake::dispatch_to_ipc_authenticated(
                &ipc,
                token.as_deref(),
                &payload,
                None,
                true,
            )
            .await;
        }
    }
}

fn trigger_clean_exit(
    app_handle: tauri::AppHandle,
    backend: Arc<BackendSlot>,
    subscriptions: Arc<AsyncMutex<BTreeMap<String, DeltaSyncSubscription>>>,
) {
    if let Some(win) = app_handle.get_webview_window("main") {
        let _ = win.hide();
    }
    if backend.exiting.swap(true, Ordering::AcqRel) {
        return;
    }
    backend.shutdown_requested.store(true, Ordering::Release);
    tauri::async_runtime::spawn(async move {
        let subs: Vec<DeltaSyncSubscription> = {
            let mut guard = subscriptions.lock().await;
            std::mem::take(&mut *guard).into_values().collect()
        };
        for sub in subs {
            sub.unsubscribe().await;
        }
        if let Ok(handler) = backend.wait_ready().await {
            let _ = handler.handle_tray_action(TrayMenuAction::Quit).await;
        }
        app_handle.exit(0);
    });
}

fn main() {
    if let Err(err) = bt_sys::hygiene::harden_process_memory_and_dumps() {
        eprintln!("Diskrete warning: process memory/dump hardening incomplete: {err}");
    }
    let data_dir = default_data_dir();
    let pending_links = collect_deep_links();

    let shell_cfg = match build_shell_config(data_dir.clone()) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("Diskrete desktop configuration error: {err}");
            std::process::exit(1);
        }
    };

    if let Err(err) = validate_strict_csp(shell_cfg.csp.as_deref()) {
        eprintln!("Diskrete CSP self-check failed: {err}");
        std::process::exit(1);
    }

    let is_remote = matches!(shell_cfg.mode, DesktopShellMode::RemoteThinClientTls { .. });
    if !is_remote {
        let lock_path = data_dir.join("diskreted.lock");
        if lock_path.exists() {
            match AdvisoryFileLock::try_open_and_lock(&lock_path, AdvisoryLockMode::Exclusive) {
                Ok(probe) => drop(probe),
                Err(err) if is_lock_contention_error(&err) => {
                    tauri::async_runtime::block_on(forward_links_to_running_instance(
                        &data_dir,
                        &pending_links,
                    ));
                    return;
                }
                Err(_) => {}
            }
        }
    }

    let backend = BackendSlot::new();
    let subscriptions: Arc<AsyncMutex<BTreeMap<String, DeltaSyncSubscription>>> =
        Arc::new(AsyncMutex::new(BTreeMap::new()));

    {
        let slot = Arc::clone(&backend);
        let links = pending_links.clone();
        let data_dir_for_boot = data_dir.clone();
        let _ = std::thread::Builder::new()
            .name("diskrete-boot".to_owned())
            .spawn(move || {
                tauri::async_runtime::block_on(async move {
                    match DesktopBridgeHandler::start(shell_cfg).await {
                        Ok(handler) => {
                            handler.set_close_to_tray(slot.close_to_tray.load(Ordering::Acquire));
                            if slot.shutdown_requested.load(Ordering::Acquire) {
                                let _ = handler.handle_tray_action(TrayMenuAction::Quit).await;
                                let _ = slot
                                    .status_tx
                                    .send(BackendStatus::Failed("shutting down".to_owned()));
                                if let Some(app) = slot.app_handle.get() {
                                    app.exit(0);
                                }
                                return;
                            }
                            let _ = slot
                                .status_tx
                                .send(BackendStatus::Ready(Box::new(handler.clone())));
                            for raw in links {
                                let h_clone = handler.clone();
                                tauri::async_runtime::spawn(async move {
                                    let _ = h_clone.intake_deep_link(&raw, None, true).await;
                                });
                            }
                        }
                        Err(AppError::AlreadyRunning(_)) if !is_remote => {
                            forward_links_to_running_instance(&data_dir_for_boot, &links).await;
                            let _ = slot.status_tx.send(BackendStatus::AlreadyRunning);
                            if let Some(app) = slot.app_handle.get() {
                                app.exit(0);
                            }
                        }
                        Err(err) => {
                            eprintln!("Diskrete failed to initialize desktop backend: {err}");
                            let _ = slot.status_tx.send(BackendStatus::Failed(err.to_string()));
                            if let Some(app) = slot.app_handle.get() {
                                app.exit(1);
                            }
                        }
                    }
                });
            });
    }

    let event_backend = Arc::clone(&backend);
    let stream_backend = Arc::clone(&backend);
    let setup_backend = Arc::clone(&backend);
    let setup_subs = Arc::clone(&subscriptions);
    let state = DesktopAppState {
        backend,
        subscriptions,
    };

    let build_res = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .register_asynchronous_uri_scheme_protocol(
            bt_app::DESKTOP_STREAM_URI_SCHEME,
            move |_ctx, request, responder| {
                let backend = Arc::clone(&stream_backend);
                let method = request.method().as_str().to_owned();
                let raw_path = request.uri().path().to_owned();
                let range_hdr = request
                    .headers()
                    .get("range")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let stream_id_hdr = request
                    .headers()
                    .get("x-stream-id")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                tauri::async_runtime::spawn(async move {
                    let Ok(h) = backend.wait_ready().await else {
                        let mut unavail = tauri::http::Response::new(Vec::new());
                        *unavail.status_mut() = tauri::http::StatusCode::SERVICE_UNAVAILABLE;
                        responder.respond(unavail);
                        return;
                    };
                    let out = h
                        .serve_desktop_stream_request(
                            &method,
                            &raw_path,
                            range_hdr.as_deref(),
                            stream_id_hdr.as_deref(),
                        )
                        .await;
                    let mut builder = tauri::http::Response::builder()
                        .status(out.status)
                        .header("Content-Type", out.content_type)
                        .header("X-Content-Type-Options", "nosniff")
                        .header("Cache-Control", "no-store");
                    if out.accept_ranges {
                        builder = builder.header("Accept-Ranges", "bytes");
                    }
                    if let Some(cr) = out.content_range {
                        builder = builder.header("Content-Range", cr);
                    }
                    let resp = builder.body(out.body).unwrap_or_else(|_| {
                        let mut fallback = tauri::http::Response::new(Vec::new());
                        *fallback.status_mut() = tauri::http::StatusCode::INTERNAL_SERVER_ERROR;
                        fallback
                    });
                    responder.respond(resp);
                });
            },
        )
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            desktop_get_environment,
            desktop_bridge_request,
            desktop_subscribe_delta_sync,
            desktop_unsubscribe_delta_sync,
            desktop_resolve_stream_url,
            desktop_pick_directory,
            desktop_remove_approved_save_root,
            desktop_reveal_path,
            desktop_run_leak_self_test,
            desktop_set_close_to_tray,
            desktop_pick_import_source,
            desktop_preview_migration,
            desktop_execute_migration,
            desktop_install_verified_update,
        ])
        .setup(move |app| {
            let _ = setup_backend.app_handle.set(app.handle().clone());
            match &*setup_backend.status_rx.borrow() {
                BackendStatus::AlreadyRunning => {
                    app.handle().exit(0);
                    return Ok(());
                }
                BackendStatus::Failed(_) => {
                    app.handle().exit(1);
                    return Ok(());
                }
                _ => {}
            }

            if let Some(win_cfg) = app.config().app.windows.first().cloned() {
                let main_win = WebviewWindowBuilder::from_config(app.handle(), &win_cfg)?
                    .initialization_script(preload_bridge_script())
                    .build()?;
                let win_for_close = main_win.clone();
                let close_backend = Arc::clone(&setup_backend);
                let close_subs = Arc::clone(&setup_subs);
                let app_for_close = app.handle().clone();
                main_win.on_window_event(move |event| {
                    if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                        if close_backend.close_to_tray.load(Ordering::Acquire) {
                            api.prevent_close();
                            if let Some(h) = close_backend.try_ready() {
                                h.set_window_visible(false);
                            }
                            let _ = win_for_close.hide();
                        } else {
                            api.prevent_close();
                            trigger_clean_exit(
                                app_for_close.clone(),
                                Arc::clone(&close_backend),
                                Arc::clone(&close_subs),
                            );
                        }
                    }
                });
            }

            let show_item = MenuItem::with_id(app, "show_hide", "Show / Hide", true, None::<&str>)?;
            let pause_item = MenuItem::with_id(app, "pause_all", "Pause All", true, None::<&str>)?;
            let resume_item =
                MenuItem::with_id(app, "resume_all", "Resume All", true, None::<&str>)?;
            let alt_item =
                MenuItem::with_id(app, "toggle_alt", "Toggle Alt-Speed", true, None::<&str>)?;
            let unlimited_item = MenuItem::with_id(
                app,
                "speed_unlimited",
                "Speed: Unlimited",
                true,
                None::<&str>,
            )?;
            let balanced_item = MenuItem::with_id(
                app,
                "speed_balanced",
                "Speed: 5 MiB/s Cap",
                true,
                None::<&str>,
            )?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;

            let tray_menu = Menu::with_items(
                app,
                &[
                    &show_item,
                    &pause_item,
                    &resume_item,
                    &alt_item,
                    &unlimited_item,
                    &balanced_item,
                    &quit_item,
                ],
            )?;

            let tray_backend = Arc::clone(&setup_backend);
            let tray_subs = Arc::clone(&setup_subs);
            let mut tray_builder = TrayIconBuilder::new()
                .menu(&tray_menu)
                .show_menu_on_left_click(false)
                .on_menu_event(move |app_handle, event| {
                    let b = Arc::clone(&tray_backend);
                    let app_cloned = app_handle.clone();
                    match event.id().as_ref() {
                        "show_hide" => {
                            tauri::async_runtime::spawn(async move {
                                if let Ok(h) = b.wait_ready().await
                                    && let Ok(outcome) =
                                        h.handle_tray_action(TrayMenuAction::ShowHide).await
                                    && let Some(win) = app_cloned.get_webview_window("main")
                                {
                                    if outcome.window_visible {
                                        let _ = win.show();
                                        let _ = win.set_focus();
                                    } else {
                                        let _ = win.hide();
                                    }
                                }
                            });
                        }
                        "pause_all" => {
                            tauri::async_runtime::spawn(async move {
                                if let Ok(h) = b.wait_ready().await {
                                    let _ = h.handle_tray_action(TrayMenuAction::PauseAll).await;
                                }
                            });
                        }
                        "resume_all" => {
                            tauri::async_runtime::spawn(async move {
                                if let Ok(h) = b.wait_ready().await {
                                    let _ = h.handle_tray_action(TrayMenuAction::ResumeAll).await;
                                }
                            });
                        }
                        "toggle_alt" => {
                            tauri::async_runtime::spawn(async move {
                                if let Ok(h) = b.wait_ready().await {
                                    let _ =
                                        h.handle_tray_action(TrayMenuAction::ToggleAltSpeed).await;
                                }
                            });
                        }
                        "speed_unlimited" => {
                            tauri::async_runtime::spawn(async move {
                                if let Ok(h) = b.wait_ready().await {
                                    let _ =
                                        h.handle_tray_action(TrayMenuAction::SpeedUnlimited).await;
                                }
                            });
                        }
                        "speed_balanced" => {
                            tauri::async_runtime::spawn(async move {
                                if let Ok(h) = b.wait_ready().await {
                                    let _ =
                                        h.handle_tray_action(TrayMenuAction::SpeedBalanced).await;
                                }
                            });
                        }
                        "quit" => {
                            trigger_clean_exit(app_cloned, b, Arc::clone(&tray_subs));
                        }
                        _ => {}
                    }
                });

            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            let _tray = tray_builder.build(app)?;
            Ok(())
        })
        .build(tauri::generate_context!());

    let app = match build_res {
        Ok(app) => app,
        Err(err) => {
            eprintln!("Diskrete Tauri runtime error: {err}");
            std::process::exit(1);
        }
    };

    app.run(move |_app_handle, event| {
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        if let tauri::RunEvent::Opened { urls } = event {
            for url in urls {
                let raw = url.as_str().to_owned();
                if DeepLinkIntake::is_safe_deep_link_arg(&raw) {
                    let b = Arc::clone(&event_backend);
                    tauri::async_runtime::spawn(async move {
                        if let Ok(h) = b.wait_ready().await {
                            let _ = h.intake_deep_link(&raw, None, true).await;
                        }
                    });
                }
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "ios")))]
        let _ = (&event_backend, &event);
    });
}
