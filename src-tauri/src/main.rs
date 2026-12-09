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
use std::path::PathBuf;
use std::sync::Arc;

use bt_app::{
    AppError, BridgeWsState, DEFAULT_DESKTOP_CSP, DaemonConfig, DeepLinkIntake,
    DeltaSyncSubscription, DesktopBridgeEnvironment, DesktopBridgeHandler, DesktopBridgeRequest,
    DesktopBridgeResponse, DesktopShellConfig, DesktopShellMode, LeakSelfTestReport,
    MAX_DEEP_LINK_TORRENT_BYTES, ThemePreference, TrayMenuAction, preload_bridge_script,
    validate_strict_csp,
};
use bt_sys::LocalIpcEndpoint;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{Emitter, Manager, State, WebviewWindowBuilder};
use tauri_plugin_dialog::{DialogExt as _, FilePath};
use tokio::sync::Mutex as AsyncMutex;

const MAX_ACTIVE_SUBSCRIPTIONS: usize = 8;

struct DesktopAppState {
    handler: DesktopBridgeHandler,
    subscriptions: Arc<AsyncMutex<BTreeMap<String, DeltaSyncSubscription>>>,
}

#[tauri::command]
fn desktop_get_environment(state: State<'_, DesktopAppState>) -> DesktopBridgeEnvironment {
    state.handler.get_environment()
}

#[tauri::command]
async fn desktop_bridge_request(
    state: State<'_, DesktopAppState>,
    req: DesktopBridgeRequest,
) -> Result<DesktopBridgeResponse, String> {
    state.handler.request(&req).await.map_err(|e| e.to_string())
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

    let sub = state
        .handler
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
fn desktop_resolve_stream_url(
    state: State<'_, DesktopAppState>,
    torrent_id: u64,
    file_index: u32,
    raw_stream_url: String,
) -> Result<String, String> {
    state
        .handler
        .resolve_stream_url(torrent_id, file_index, &raw_stream_url)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn desktop_pick_directory(
    app: tauri::AppHandle,
    state: State<'_, DesktopAppState>,
) -> Result<Option<String>, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog().file().pick_folder(move |folder| {
        let _ = tx.send(folder);
    });
    let Ok(Some(FilePath::Path(path))) = rx.await else {
        return Ok(None);
    };
    state
        .handler
        .authorize_approved_save_root(&path)
        .await
        .map(Some)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn desktop_reveal_path(
    state: State<'_, DesktopAppState>,
    path: String,
) -> Result<(), String> {
    state
        .handler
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
    state
        .handler
        .run_leak_self_test(&settings)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn desktop_set_close_to_tray(state: State<'_, DesktopAppState>, enabled: bool) {
    state.handler.set_close_to_tray(enabled);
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
    state
        .handler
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
    state
        .handler
        .preview_client_migration(std::path::Path::new(&source_dir), &options)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn desktop_execute_migration(
    state: State<'_, DesktopAppState>,
    source_dir: String,
    options: bt_core::MigrationScanOptions,
    authorize_roots: bool,
) -> Result<bt_core::MigrationExecutionReport, String> {
    state
        .handler
        .execute_client_migration(std::path::Path::new(&source_dir), &options, authorize_roots)
        .await
        .map_err(|e| e.to_string())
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
    let (debug_log_path, debug_log_stderr) =
        bt_app::resolve_debug_log_from_env(&data_dir, cfg!(debug_assertions));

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
    let handler = match tauri::async_runtime::block_on(DesktopBridgeHandler::start(shell_cfg)) {
        Ok(h) => h,
        Err(AppError::AlreadyRunning(_)) if !is_remote => {
            // Single-instance forwarding over owner-only Local IPC (`0600` UDS / Named Pipe).
            let ipc = LocalIpcEndpoint::from_data_dir(&data_dir);
            let token = bt_app::read_desktop_ui_token(&data_dir).ok().flatten();
            for raw in &pending_links {
                if let Ok(payload) = DeepLinkIntake::read_raw_arg(raw, MAX_DEEP_LINK_TORRENT_BYTES)
                {
                    let _ = tauri::async_runtime::block_on(
                        DeepLinkIntake::dispatch_to_ipc_authenticated(
                            &ipc,
                            token.as_deref(),
                            &payload,
                            None,
                            true,
                        ),
                    );
                }
            }
            return;
        }
        Err(err) => {
            eprintln!("Diskrete failed to initialize desktop backend: {err}");
            std::process::exit(1);
        }
    };

    for raw in &pending_links {
        let h_clone = handler.clone();
        let arg = raw.clone();
        tauri::async_runtime::spawn(async move {
            let _ = h_clone.intake_deep_link(&arg, None, true).await;
        });
    }

    let event_handler = handler.clone();
    let stream_handler = handler.clone();
    let state = DesktopAppState {
        handler: handler.clone(),
        subscriptions: Arc::new(AsyncMutex::new(BTreeMap::new())),
    };

    let build_res = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .register_asynchronous_uri_scheme_protocol(
            bt_app::DESKTOP_STREAM_URI_SCHEME,
            move |_ctx, request, responder| {
                let h = stream_handler.clone();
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
            desktop_reveal_path,
            desktop_run_leak_self_test,
            desktop_set_close_to_tray,
            desktop_pick_import_source,
            desktop_preview_migration,
            desktop_execute_migration,
        ])
        .setup(move |app| {
            if let Some(win_cfg) = app.config().app.windows.first().cloned() {
                let main_win = WebviewWindowBuilder::from_config(app.handle(), &win_cfg)?
                    .initialization_script(preload_bridge_script())
                    .build()?;
                let win_for_close = main_win.clone();
                let close_handler = handler.clone();
                let app_for_close = app.handle().clone();
                let exiting = Arc::new(std::sync::atomic::AtomicBool::new(false));
                main_win.on_window_event(move |event| {
                    if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                        if close_handler.close_to_tray() {
                            api.prevent_close();
                            close_handler.set_window_visible(false);
                            let _ = win_for_close.hide();
                        } else if !exiting.swap(true, std::sync::atomic::Ordering::AcqRel) {
                            api.prevent_close();
                            let h = close_handler.clone();
                            let app_c = app_for_close.clone();
                            tauri::async_runtime::spawn(async move {
                                let _ = h.handle_tray_action(TrayMenuAction::Quit).await;
                                app_c.exit(0);
                            });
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

            let tray_handler = handler.clone();
            let mut tray_builder = TrayIconBuilder::new()
                .menu(&tray_menu)
                .show_menu_on_left_click(false)
                .on_menu_event(move |app_handle, event| {
                    let h = tray_handler.clone();
                    let app_cloned = app_handle.clone();
                    match event.id().as_ref() {
                        "show_hide" => {
                            tauri::async_runtime::spawn(async move {
                                if let Ok(outcome) =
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
                                let _ = h.handle_tray_action(TrayMenuAction::PauseAll).await;
                            });
                        }
                        "resume_all" => {
                            tauri::async_runtime::spawn(async move {
                                let _ = h.handle_tray_action(TrayMenuAction::ResumeAll).await;
                            });
                        }
                        "toggle_alt" => {
                            tauri::async_runtime::spawn(async move {
                                let _ = h.handle_tray_action(TrayMenuAction::ToggleAltSpeed).await;
                            });
                        }
                        "speed_unlimited" => {
                            tauri::async_runtime::spawn(async move {
                                let _ = h.handle_tray_action(TrayMenuAction::SpeedUnlimited).await;
                            });
                        }
                        "speed_balanced" => {
                            tauri::async_runtime::spawn(async move {
                                let _ = h.handle_tray_action(TrayMenuAction::SpeedBalanced).await;
                            });
                        }
                        "quit" => {
                            tauri::async_runtime::spawn(async move {
                                let _ = h.handle_tray_action(TrayMenuAction::Quit).await;
                                app_cloned.exit(0);
                            });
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
                    let h = event_handler.clone();
                    tauri::async_runtime::spawn(async move {
                        let _ = h.intake_deep_link(&raw, None, true).await;
                    });
                }
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "ios")))]
        let _ = (&event_handler, &event);
    });
}
