//! End-to-end exit-gate tests for desktop privilege separation:
//! - Simulated WebView compromise over `DesktopBridgeHandler` (`SupervisedLocalIpc`,
//!   `RbacScope::DesktopUi`) cannot escalate to hooks, secrets, tokens, `Admin` QR minting,
//!   daemon shutdown, or out-of-root `save_path` mutations, and unauthenticated Local IPC fails.
//! - The desktop UI host runs zero in-process BitTorrent engine and opens zero LAN sockets.
//! - Automatic `approved_save_roots` engine respawn preserves persisted torrents, vault secrets,
//!   `desktop-ui.token`, and the persisted LAN TLS identity.
//! - `src-tauri/src/main.rs` defaults to `DesktopShellConfig::supervised`.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_api::{
    AddTorrentRequest, AdminHooksUpdateRequest, AdminNetworkUpdateRequest,
    AdminNetworkUpdateResponse, ControlClient, IssuedCredential, LoginRequest,
    PaginatedTorrentsResponse, RbacScope, StatusResponse,
};
use bt_app::daemon::{VaultKeySources, resolve_or_init_vault_key_with};
use bt_app::{
    DaemonConfig, DesktopBridgeHandler, DesktopBridgeMethod, DesktopBridgeRequest,
    DesktopShellConfig, SupervisorConfig, SupervisorHandle, read_desktop_ui_token,
};
use bt_bencode::BencodeValue;
use bt_core::{CategoryConfig, ExternalHookConfig, HookEvent};
use bt_net::{CompartmentPolicy, DnsPolicy};
use bt_state::{SqliteStateStore, StateStore, StateStoreConfig};
use bt_sys::ipc::LocalIpcEndpoint;
use sha1::{Digest as _, Sha1};

fn must<T, E: std::fmt::Display>(res: Result<T, E>, msg: &str) -> T {
    match res {
        Ok(v) => v,
        Err(err) => panic!("{msg}: {err}"),
    }
}

fn make_temp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let short_tag: String = tag.chars().take(4).collect();
    #[cfg(unix)]
    let base = PathBuf::from("/tmp");
    #[cfg(not(unix))]
    let base = std::env::temp_dir();
    let dir = base.join(format!("bt-wceg-{short_tag}-{}-{seq}", std::process::id()));
    must(std::fs::create_dir_all(&dir), "mkdir tmp");
    #[cfg(unix)]
    assert!(
        dir.join("diskreted.sock").as_os_str().len() < 100,
        "unix socket path too long for macOS SUN_LEN"
    );
    dir
}

fn write_secret_file(dir: &Path, name: &str, value: &str) -> PathBuf {
    let p = dir.join(name);
    must(std::fs::write(&p, value.as_bytes()), "write secret file");
    let _ = bt_sys::fs::restrict_owner_only_file_0600(&p);
    p
}

fn build_v1_torrent_bytes(name: &str, seed_byte: u8) -> Vec<u8> {
    let payload_len = 16_384_usize;
    let data = vec![seed_byte; payload_len];
    let digest: [u8; 20] = Sha1::digest(&data).into();
    let mut info = BTreeMap::new();
    info.insert(
        b"length".to_vec(),
        BencodeValue::Int(i64::try_from(payload_len).unwrap_or(0)),
    );
    info.insert(
        b"name".to_vec(),
        BencodeValue::Bytes(name.as_bytes().to_vec()),
    );
    info.insert(b"piece length".to_vec(), BencodeValue::Int(16_384));
    info.insert(b"pieces".to_vec(), BencodeValue::Bytes(digest.to_vec()));

    let mut root = BTreeMap::new();
    root.insert(b"info".to_vec(), BencodeValue::Dict(info));
    bt_bencode::encode_value(&BencodeValue::Dict(root))
}

fn diskreted_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_diskreted"))
}

fn supervised_daemon_cfg(
    data_dir: &Path,
    save_root: &Path,
    vault_pass_file: &Path,
    admin_pw_file: &Path,
) -> DaemonConfig {
    DaemonConfig {
        data_dir: data_dir.to_path_buf(),
        approved_save_roots: vec![save_root.to_path_buf()],
        compartment_policy: CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        enable_tcp_listener: false,
        enable_utp: false,
        enable_dht: false,
        vault_passphrase_file: Some(vault_pass_file.to_path_buf()),
        remote_password_file: Some(admin_pw_file.to_path_buf()),
        snapshot_tick_ms: 50,
        ..DaemonConfig::default()
    }
}

async fn bridge_req(
    handler: &DesktopBridgeHandler,
    method: DesktopBridgeMethod,
    path: &str,
    body: Option<serde_json::Value>,
) -> bt_app::DesktopBridgeResponse {
    must(
        handler
            .request(&DesktopBridgeRequest {
                method,
                path: path.to_owned(),
                query: BTreeMap::new(),
                body,
            })
            .await,
        path,
    )
}

#[tokio::test]
async fn simulated_webview_compromise_cannot_escalate_over_supervised_bridge() {
    let root = make_temp_dir("comp");
    let data_dir = root.join("data");
    let save_root = root.join("downloads");
    let outside_root = root.join("outside");
    must(std::fs::create_dir_all(&save_root), "mkdir save");
    must(std::fs::create_dir_all(&outside_root), "mkdir outside");
    let vault_pass = write_secret_file(&root, "vault.pass", "webview-exit-gate-vault");
    let admin_pw = write_secret_file(&root, "admin.pass", "WebViewGateAdminPass1!");

    let mut cfg = supervised_daemon_cfg(&data_dir, &save_root, &vault_pass, &admin_pw);
    // Enable ephemeral loopback LAN HTTPS on the engine so `pair-qr` exercises the RBAC
    // boundary (`403` for Admin/DesktopUi vs `200` for StandardRemote); the UI host itself
    // still owns zero in-process engine or LAN sockets.
    cfg.lan_https_bind_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    cfg.lan_https_port = 0;
    let shell_cfg = DesktopShellConfig::supervised(cfg, diskreted_bin());
    let handler = must(
        DesktopBridgeHandler::start(shell_cfg).await,
        "DesktopBridgeHandler::start supervised",
    );

    // 1. Desktop UI host runs no in-process engine, opens no LAN sockets, and uses DesktopUi scope.
    assert!(!handler.has_in_process_engine().await);
    assert!(handler.has_supervised_engine().await);
    assert!(handler.is_local_ipc());
    assert!(handler.lan_listen_addr().await.is_none());
    let env = handler.get_environment();
    assert!(env.is_local_ipc);
    assert_eq!(env.scope, RbacScope::DesktopUi);

    // 2. Unauthenticated Local IPC callers must be rejected with 401.
    let ipc: LocalIpcEndpoint = handler
        .local_ipc_endpoint()
        .cloned()
        .unwrap_or_else(|| panic!("expected local_ipc_endpoint on supervised bridge"));
    let anon = ControlClient::for_local_ipc(ipc);
    let anon_status = must(
        anon.raw_request("GET", "/api/v1/status", &[], None).await,
        "anon status",
    );
    assert_eq!(anon_status.status, 401);
    let anon_torrents = must(
        anon.raw_request("GET", "/api/v1/torrents", &[], None).await,
        "anon torrents",
    );
    assert_eq!(anon_torrents.status, 401);

    // 3. Compromised WebView attempting Admin escalations over the bridge gets 403 across all routes.
    let admin_hooks_body = must(
        serde_json::to_value(AdminHooksUpdateRequest {
            external_hook_program: Some("/bin/echo".to_owned()),
            ..AdminHooksUpdateRequest::default()
        }),
        "serialize admin hooks",
    );
    assert_eq!(
        bridge_req(
            &handler,
            DesktopBridgeMethod::Put,
            "/api/v1/admin/hooks",
            Some(admin_hooks_body),
        )
        .await
        .status,
        403
    );

    let auto_hooks_body = must(
        serde_json::to_value(vec![ExternalHookConfig {
            event: HookEvent::TorrentCompleted,
            program: PathBuf::from("/bin/echo"),
            args: Vec::new(),
            allow_script_wrappers: false,
            allow_leading_dash_args: false,
            timeout_ms: 1_000,
            env: BTreeMap::new(),
        }]),
        "serialize auto hooks",
    );
    assert_eq!(
        bridge_req(
            &handler,
            DesktopBridgeMethod::Put,
            "/api/v1/automation/hooks",
            Some(auto_hooks_body),
        )
        .await
        .status,
        403
    );

    assert_eq!(
        bridge_req(
            &handler,
            DesktopBridgeMethod::Get,
            "/api/v1/admin/secrets",
            None
        )
        .await
        .status,
        403
    );
    assert_eq!(
        bridge_req(
            &handler,
            DesktopBridgeMethod::Put,
            "/api/v1/admin/secrets",
            Some(serde_json::json!({"key": "evil", "value": "secret"})),
        )
        .await
        .status,
        403
    );
    assert_eq!(
        bridge_req(
            &handler,
            DesktopBridgeMethod::Get,
            "/api/v1/auth/tokens",
            None
        )
        .await
        .status,
        403
    );
    assert_eq!(
        bridge_req(
            &handler,
            DesktopBridgeMethod::Post,
            "/api/v1/auth/tokens",
            Some(serde_json::json!({"scope": "StandardRemote"})),
        )
        .await
        .status,
        403
    );
    assert_eq!(
        bridge_req(
            &handler,
            DesktopBridgeMethod::Post,
            "/api/v1/auth/pair-qr",
            Some(serde_json::json!({"scope": "Admin"})),
        )
        .await
        .status,
        403
    );
    assert_eq!(
        bridge_req(
            &handler,
            DesktopBridgeMethod::Post,
            "/api/v1/auth/pair-qr",
            Some(serde_json::json!({"scope": "DesktopUi"})),
        )
        .await
        .status,
        403
    );
    assert_eq!(
        bridge_req(
            &handler,
            DesktopBridgeMethod::Post,
            "/api/v1/admin/shutdown",
            Some(serde_json::json!({})),
        )
        .await
        .status,
        403
    );

    // 4. Out-of-root and traversal save_path mutations are rejected across torrents, network, and categories.
    let valid_b64 = STANDARD.encode(build_v1_torrent_bytes("confined-ok.bin", 0x22));
    assert_eq!(
        bridge_req(
            &handler,
            DesktopBridgeMethod::Post,
            "/api/v1/torrents",
            Some(serde_json::json!({
                "torrent_base64": valid_b64,
                "save_path": outside_root.display().to_string(),
                "paused": true,
            })),
        )
        .await
        .status,
        403
    );

    let trav_path = save_root.join("..").join("outside").display().to_string();
    let trav_resp = bridge_req(
        &handler,
        DesktopBridgeMethod::Post,
        "/api/v1/torrents",
        Some(serde_json::json!({
            "torrent_base64": valid_b64,
            "save_path": trav_path,
            "paused": true,
        })),
    )
    .await;
    assert!(
        matches!(trav_resp.status, 400 | 403),
        "expected 400/403 on save_path traversal, got {}",
        trav_resp.status
    );

    let out_default_net = must(
        serde_json::to_value(AdminNetworkUpdateRequest {
            default_save_path: Some(outside_root.display().to_string()),
            ..AdminNetworkUpdateRequest::default()
        }),
        "serialize default_save_path",
    );
    assert_eq!(
        bridge_req(
            &handler,
            DesktopBridgeMethod::Put,
            "/api/v1/admin/network",
            Some(out_default_net),
        )
        .await
        .status,
        403
    );

    let out_staging_net = must(
        serde_json::to_value(AdminNetworkUpdateRequest {
            staging_dir: Some(outside_root.display().to_string()),
            ..AdminNetworkUpdateRequest::default()
        }),
        "serialize staging_dir",
    );
    assert_eq!(
        bridge_req(
            &handler,
            DesktopBridgeMethod::Put,
            "/api/v1/admin/network",
            Some(out_staging_net),
        )
        .await
        .status,
        403
    );

    let out_roots_net = must(
        serde_json::to_value(AdminNetworkUpdateRequest {
            approved_save_roots: Some(vec![outside_root.display().to_string()]),
            ..AdminNetworkUpdateRequest::default()
        }),
        "serialize approved_save_roots",
    );
    assert_eq!(
        bridge_req(
            &handler,
            DesktopBridgeMethod::Put,
            "/api/v1/admin/network",
            Some(out_roots_net),
        )
        .await
        .status,
        403
    );

    let out_cats = must(
        serde_json::to_value(vec![CategoryConfig {
            name: "escape".to_owned(),
            save_path: outside_root.display().to_string(),
            temp_path: None,
        }]),
        "serialize categories",
    );
    assert_eq!(
        bridge_req(
            &handler,
            DesktopBridgeMethod::Put,
            "/api/v1/automation/categories",
            Some(out_cats),
        )
        .await
        .status,
        403
    );

    // 5. Normal DesktopUi operations succeed and status surfaces sandbox tiers for all worker roles.
    let status_resp = bridge_req(&handler, DesktopBridgeMethod::Get, "/api/v1/status", None).await;
    assert_eq!(status_resp.status, 200);
    let status: StatusResponse = must(serde_json::from_value(status_resp.data), "decode status");
    let tiers = status
        .sandbox_tiers
        .as_ref()
        .unwrap_or_else(|| panic!("expected sandbox_tiers on status"));
    assert!(tiers.engine.is_some());
    assert!(tiers.parser_worker.is_some());
    assert!(tiers.exec_launcher.is_some());

    let qr_remote = bridge_req(
        &handler,
        DesktopBridgeMethod::Post,
        "/api/v1/auth/pair-qr",
        Some(serde_json::json!({"scope": "StandardRemote"})),
    )
    .await;
    assert_eq!(qr_remote.status, 200);

    // Malformed bencode is rejected cleanly without crashing the parser worker or engine.
    let bad_bencode = bridge_req(
        &handler,
        DesktopBridgeMethod::Post,
        "/api/v1/torrents",
        Some(serde_json::json!({
            "torrent_base64": STANDARD.encode(b"d4:infoi-bad-bencodeee"),
            "save_path": save_root.display().to_string(),
            "paused": true,
        })),
    )
    .await;
    assert_eq!(bad_bencode.status, 400);

    let ok_add = bridge_req(
        &handler,
        DesktopBridgeMethod::Post,
        "/api/v1/torrents",
        Some(serde_json::json!({
            "torrent_base64": valid_b64,
            "save_path": save_root.display().to_string(),
            "paused": true,
        })),
    )
    .await;
    assert!(matches!(ok_add.status, 200 | 201));

    let report = handler
        .shutdown()
        .await
        .unwrap_or_else(|| panic!("expected ShutdownReport from supervised bridge"));
    assert!(
        report.within_3s_budget,
        "shutdown exceeded 3s budget: {} ms",
        report.elapsed_ms
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn supervised_respawn_preserves_torrents_vault_secrets_and_lan_tls_identity() {
    let root = make_temp_dir("resp");
    let data_dir = root.join("data");
    let save_root = root.join("downloads");
    let save_root_extra = root.join("downloads_extra");
    must(std::fs::create_dir_all(&save_root), "mkdir save");
    must(std::fs::create_dir_all(&save_root_extra), "mkdir extra");
    let vault_pass = write_secret_file(&root, "vault.pass", "respawn-persist-vault");
    let admin_pw = write_secret_file(&root, "admin.pass", "RespawnPersistAdmin1!");

    let mut cfg = supervised_daemon_cfg(&data_dir, &save_root, &vault_pass, &admin_pw);
    cfg.lan_https_bind_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    cfg.lan_https_port = 0;

    let handle = must(
        SupervisorHandle::start(SupervisorConfig::from_daemon_config(
            cfg,
            diskreted_bin(),
            true,
        ))
        .await,
        "SupervisorHandle::start",
    );
    let ipc = handle.local_ipc_endpoint().clone();
    let anon = ControlClient::for_local_ipc(ipc.clone());
    let ui_client =
        ControlClient::for_local_ipc(ipc.clone()).with_bearer_token(handle.desktop_token());

    // Capture initial persisted LAN TLS SPKI fingerprint from GET /pair.
    let pair_before_resp = must(
        anon.raw_request("GET", "/pair", &[], None).await,
        "GET /pair",
    );
    assert_eq!(pair_before_resp.status, 200);
    let pair_before: serde_json::Value = must(
        serde_json::from_slice(&pair_before_resp.body),
        "parse /pair",
    );
    let spki_before = pair_before
        .get("cert_spki_sha256")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    assert_eq!(
        spki_before.len(),
        64,
        "expected 64-hex SPKI fingerprint on /pair: {pair_before}"
    );

    // Log in as Admin, persist a vault secret, and add a paused torrent.
    let login_resp = must(
        anon.request_json(
            "POST",
            "/api/v1/auth/login",
            &LoginRequest {
                password: "RespawnPersistAdmin1!".to_owned(),
                ttl_ms: Some(60_000),
            },
        )
        .await,
        "admin login",
    );
    assert_eq!(login_resp.status, 200);
    let admin_cred: IssuedCredential = must(login_resp.json(), "decode admin cred");
    let admin_client =
        ControlClient::for_local_ipc(ipc.clone()).with_bearer_token(&admin_cred.raw_token);

    let secret_put = must(
        admin_client
            .raw_request(
                "PUT",
                "/api/v1/admin/secrets",
                &[],
                Some(br#"{"key":"exit_gate_respawn_key","value":"vault-secret-123"}"#),
            )
            .await,
        "PUT /api/v1/admin/secrets",
    );
    assert_eq!(secret_put.status, 200);

    let added = must(
        ui_client
            .add_torrent(&AddTorrentRequest {
                id: None,
                magnet: None,
                torrent_base64: Some(STANDARD.encode(build_v1_torrent_bytes("persisted.bin", 7))),
                save_path: save_root.display().to_string(),
                sequential: Some(false),
                paused: Some(true),
                pause_on_metadata: None,
                initial_peers: Vec::new(),
            })
            .await,
        "add torrent before respawn",
    );

    // Trigger approved_save_roots respawn as Admin.
    let net_patch = AdminNetworkUpdateRequest {
        approved_save_roots: Some(vec![
            save_root.display().to_string(),
            save_root_extra.display().to_string(),
        ]),
        ..AdminNetworkUpdateRequest::default()
    };
    let net_resp: AdminNetworkUpdateResponse = must(
        must(
            admin_client
                .request_json("PUT", "/api/v1/admin/network", &net_patch)
                .await,
            "PUT /api/v1/admin/network",
        )
        .json(),
        "decode net update",
    );
    assert!(net_resp.respawn_required);

    let wait_start = Instant::now();
    let mut respawned = false;
    while wait_start.elapsed() < Duration::from_secs(10) {
        if let Ok(st) = ui_client.status().await
            && !st.respawn_required
            && let Ok(net_get) = ui_client
                .raw_request("GET", "/api/v1/admin/network", &[], None)
                .await
            && net_get.status == 200
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&net_get.body)
            && val
                .get("approved_save_roots")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|arr| arr.len() == 2)
        {
            respawned = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(respawned, "supervisor did not finish respawn within 10s");

    // Verify token, persisted LAN TLS identity, and persisted torrent survive respawn.
    assert_eq!(
        must(read_desktop_ui_token(&data_dir), "read desktop-ui.token").as_deref(),
        Some(handle.desktop_token())
    );
    let pair_after_resp = must(
        anon.raw_request("GET", "/pair", &[], None).await,
        "GET /pair after",
    );
    assert_eq!(pair_after_resp.status, 200);
    let pair_after: serde_json::Value = must(
        serde_json::from_slice(&pair_after_resp.body),
        "parse /pair after",
    );
    assert_eq!(
        pair_after
            .get("cert_spki_sha256")
            .and_then(serde_json::Value::as_str),
        Some(spki_before.as_str()),
        "persisted LAN TLS SPKI fingerprint must survive engine respawn"
    );

    let list: PaginatedTorrentsResponse = must(
        ui_client.list_torrents("").await,
        "list_torrents after respawn",
    );
    assert!(
        list.items
            .iter()
            .any(|t| t.id == added.id && t.name == "persisted.bin"),
        "expected persisted torrent id={} in post-respawn list: {:?}",
        added.id,
        list.items
    );

    let report = handle.shutdown().await;
    assert!(
        report.within_3s_budget,
        "shutdown exceeded 3s budget: {} ms",
        report.elapsed_ms
    );

    // Verify vault secret persisted intact in encrypted state.db across respawn and shutdown.
    let vault_key = must(
        resolve_or_init_vault_key_with(
            &data_dir,
            &VaultKeySources {
                passphrase_file: Some(vault_pass),
                ..VaultKeySources::default()
            },
        ),
        "resolve_or_init_vault_key_with",
    );
    let state = must(
        SqliteStateStore::open(StateStoreConfig::with_key(
            data_dir.join("state.db"),
            vault_key,
        )),
        "open state.db after respawn",
    );
    let loaded = must(
        state.load_secret("user:exit_gate_respawn_key").await,
        "load persisted secret",
    );
    assert_eq!(loaded, Some(b"vault-secret-123".to_vec()));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn src_tauri_defaults_to_supervised_local_ipc_mode() {
    let main_rs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../src-tauri/src/main.rs");
    let src = must(
        std::fs::read_to_string(&main_rs),
        "read src-tauri/src/main.rs",
    );
    assert!(
        src.contains("DesktopShellConfig::supervised("),
        "src-tauri/src/main.rs must default to DesktopShellConfig::supervised"
    );
    assert!(
        src.contains("cfg!(debug_assertions)"),
        "embedded fallback in src-tauri/src/main.rs must stay gated to debug builds"
    );
    assert!(
        !src.contains("SessionSupervisor") && !src.contains("DaemonInstance"),
        "src-tauri/src/main.rs must not reference in-process engine types directly"
    );
}
