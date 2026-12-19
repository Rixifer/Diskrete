//! Real-process integration tests for multi-call `diskreted --role supervisor` + `--role engine`,
//! authenticated Local IPC, `RbacScope::DesktopUi`, `respawn_required` engine reload, and
//! clean `<= 3s` shutdown (`bt-app`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_api::{
    AddTorrentRequest, AdminHooksUpdateRequest, AdminNetworkUpdateRequest,
    AdminNetworkUpdateResponse, ControlClient, LoginRequest, StatusResponse,
};
use bt_app::{
    AppError, CliTargetOpts, DaemonConfig, DeepLinkIntake, DesktopBridgeHandler,
    DesktopShellConfig, MAX_DEEP_LINK_TORRENT_BYTES, SupervisorConfig, SupervisorHandle,
    build_client, read_desktop_ui_token,
};
use bt_bencode::BencodeValue;
use bt_net::{CompartmentPolicy, DnsPolicy, ProxyKind, ProxyUdpMode};
use bt_sys::ipc::LocalIpcEndpoint;
use sha1::{Digest as _, Sha1};

fn must<T, E: std::fmt::Display>(res: Result<T, E>, msg: &str) -> T {
    match res {
        Ok(v) => v,
        Err(err) => panic!("{msg}: {err}"),
    }
}

fn make_temp_dir(tag: &str) -> PathBuf {
    let mut raw = [0_u8; 4];
    must(getrandom::fill(&mut raw), "temp nonce");
    let id = u32::from_le_bytes(raw);
    let dir = std::env::temp_dir().join(format!("bt-sup-split-{tag}-{id:08x}"));
    must(std::fs::create_dir_all(&dir), "mkdir tmp");
    dir
}

fn write_test_passphrase_file(dir: &Path, name: &str, value: &str) -> PathBuf {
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
        snapshot_tick_ms: 50,
        ..DaemonConfig::default()
    }
}

#[tokio::test]
async fn supervised_engine_enforces_ipc_auth_desktop_scope_single_instance_and_shutdown() {
    let root = make_temp_dir("core");
    let data_dir = root.join("data");
    let save_root = root.join("downloads");
    let save_root_extra = root.join("downloads_extra");
    must(std::fs::create_dir_all(&save_root), "mkdir save");
    must(std::fs::create_dir_all(&save_root_extra), "mkdir extra");
    let vault_pass = write_test_passphrase_file(&root, "vault.pass", "test-vault-passphrase");
    let admin_pw = write_test_passphrase_file(&root, "admin.pass", "SupervisorTestAdminPass1!");

    let mut cfg = supervised_daemon_cfg(&data_dir, &save_root, &vault_pass);
    cfg.remote_password_file = Some(admin_pw.clone());
    cfg.remote_password = Some("SupervisorTestAdminPass1!".to_owned());

    let handle = must(
        SupervisorHandle::start(SupervisorConfig::from_daemon_config(
            cfg.clone(),
            diskreted_bin(),
            true,
        ))
        .await,
        "SupervisorHandle::start",
    );

    // 1. Token file exists with strict owner-only ACL and reads back cleanly.
    let token_path = handle.desktop_token_path().to_path_buf();
    must(
        bt_sys::fs::verify_owner_only_path_acl(&token_path),
        "verify owner-only desktop-ui.token ACL",
    );
    let token_on_disk = must(read_desktop_ui_token(&data_dir), "read desktop token");
    assert_eq!(token_on_disk.as_deref(), Some(handle.desktop_token()));

    // 2. Unauthenticated Local IPC must be rejected with 401.
    let ipc: LocalIpcEndpoint = handle.local_ipc_endpoint().clone();
    let anon = ControlClient::for_local_ipc(ipc.clone());
    let anon_status = must(
        anon.raw_request("GET", "/api/v1/status", &[], None).await,
        "anon status",
    );
    assert_eq!(anon_status.status, 401);

    // 3. DesktopUi token reads status (with engine sandbox tier diagnostics) and fails Admin routes with 403.
    let ui_client =
        ControlClient::for_local_ipc(ipc.clone()).with_bearer_token(handle.desktop_token());
    let status: StatusResponse = must(ui_client.status().await, "ui status");
    let tiers = status
        .sandbox_tiers
        .as_ref()
        .unwrap_or_else(|| panic!("expected sandbox_tiers on supervised engine status"));
    let engine_tier = tiers
        .engine
        .as_ref()
        .unwrap_or_else(|| panic!("expected sandbox_tiers.engine to be populated"));
    assert!(
        matches!(
            engine_tier.tier.as_str(),
            "enforced" | "best_effort" | "degraded"
        ),
        "unexpected engine sandbox tier: {:?}",
        engine_tier
    );
    let pw_tier = tiers
        .parser_worker
        .as_ref()
        .unwrap_or_else(|| panic!("expected sandbox_tiers.parser_worker to be populated"));
    assert!(
        matches!(pw_tier.tier.as_str(), "enforced" | "best_effort"),
        "expected enforced/best_effort parser_worker sandbox tier, got {:?}",
        pw_tier
    );
    let el_tier = tiers
        .exec_launcher
        .as_ref()
        .unwrap_or_else(|| panic!("expected sandbox_tiers.exec_launcher to be populated"));
    assert!(
        matches!(el_tier.tier.as_str(), "enforced" | "best_effort"),
        "expected enforced/best_effort exec_launcher sandbox tier, got {:?}",
        el_tier
    );

    // Malformed bencode sent to POST /api/v1/torrents fails cleanly without crashing parser-worker/engine.
    let bad_bencode_req = must(
        serde_json::to_vec(&AddTorrentRequest {
            id: None,
            magnet: None,
            torrent_base64: Some(STANDARD.encode(b"d4:infoi-bad-bencodeee")),
            save_path: save_root.display().to_string(),
            sequential: Some(false),
            paused: Some(true),
            pause_on_metadata: None,
            initial_peers: Vec::new(),
        }),
        "serialize bad torrent request",
    );
    let bad_resp = must(
        ui_client
            .raw_request("POST", "/api/v1/torrents", &[], Some(&bad_bencode_req))
            .await,
        "post bad bencode",
    );
    assert_eq!(bad_resp.status, 400);

    // diskrete-ctl auto-discovers desktop-ui.token from data_dir when no explicit token is given.
    let cli_client = must(
        build_client(&CliTargetOpts {
            data_dir: Some(data_dir.clone()),
            ipc_endpoint: None,
            lan_url: None,
            spki_pin_hex: None,
            bearer_token: None,
            json_output: false,
        }),
        "build_client auto token",
    );
    let cli_status = must(cli_client.status().await, "cli auto-token status");
    assert!(cli_status.sandbox_tiers.is_some());

    let hooks_body = must(
        serde_json::to_vec(&AdminHooksUpdateRequest {
            external_hook_program: Some("/usr/bin/env".to_owned()),
            ..AdminHooksUpdateRequest::default()
        }),
        "serialize hooks",
    );
    let ui_hooks_resp = must(
        ui_client
            .raw_request("PUT", "/api/v1/admin/hooks", &[], Some(&hooks_body))
            .await,
        "ui put hooks",
    );
    assert_eq!(ui_hooks_resp.status, 403);

    // 4. Second supervised launch against same data_dir fails cleanly with AlreadyRunning
    // without overwriting desktop-ui.token, and authenticated deep-link forwarding works.
    let second_res = SupervisorHandle::start(SupervisorConfig::from_daemon_config(
        cfg.clone(),
        diskreted_bin(),
        true,
    ))
    .await;
    assert!(
        matches!(second_res, Err(AppError::AlreadyRunning(_))),
        "second SupervisorHandle on same data_dir must fail with AlreadyRunning"
    );
    assert_eq!(
        must(read_desktop_ui_token(&data_dir), "token preserved").as_deref(),
        Some(handle.desktop_token())
    );

    let torrent_file = root.join("sample.torrent");
    must(
        std::fs::write(&torrent_file, build_v1_torrent_bytes("split-sample", 3)),
        "write .torrent",
    );
    let raw_payload = must(
        DeepLinkIntake::read_raw_arg(
            &torrent_file.display().to_string(),
            MAX_DEEP_LINK_TORRENT_BYTES,
        ),
        "read_raw_arg",
    );
    let forwarded = must(
        DeepLinkIntake::dispatch_to_ipc_authenticated(
            &ipc,
            Some(handle.desktop_token()),
            &raw_payload,
            Some(save_root.display().to_string()),
            true,
        )
        .await,
        "authenticated deep link forward",
    );
    assert!(forwarded.id >= 1);

    // 5. Admin PUT /api/v1/admin/network updating approved_save_roots sets respawn_required,
    // supervisor respawns engine automatically while preserving the original desktop-ui.token!
    let login_resp = must(
        anon.request_json(
            "POST",
            "/api/v1/auth/login",
            &LoginRequest {
                password: "SupervisorTestAdminPass1!".to_owned(),
                ttl_ms: Some(60_000),
            },
        )
        .await,
        "admin login",
    );
    assert_eq!(login_resp.status, 200);
    let admin_cred: bt_api::IssuedCredential = must(login_resp.json(), "decode admin cred");
    let admin_client =
        ControlClient::for_local_ipc(ipc.clone()).with_bearer_token(&admin_cred.raw_token);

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
            "put network roots",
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
        {
            let net_get = must(
                ui_client
                    .raw_request("GET", "/api/v1/admin/network", &[], None)
                    .await,
                "get network after respawn",
            );
            if net_get.status == 200
                && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&net_get.body)
                && let Some(arr) = val.get("approved_save_roots").and_then(|v| v.as_array())
                && arr.len() == 2
            {
                respawned = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        respawned,
        "expected supervisor to respawn engine with persisted approved_save_roots while preserving desktop-ui.token"
    );

    // 6. Adding into the newly approved save root now succeeds with original desktop_token.
    let extra_torrent = root.join("extra.torrent");
    must(
        std::fs::write(&extra_torrent, build_v1_torrent_bytes("split-extra", 11)),
        "write extra .torrent",
    );
    let raw_b64 = match DeepLinkIntake::read_raw_arg(
        &extra_torrent.display().to_string(),
        MAX_DEEP_LINK_TORRENT_BYTES,
    ) {
        Ok(bt_app::DeepLinkPayload::TorrentFile { torrent_base64, .. }) => torrent_base64,
        other => panic!("expected TorrentFile payload, got {other:?}"),
    };
    let added_extra = must(
        ui_client
            .add_torrent(&AddTorrentRequest {
                id: None,
                magnet: None,
                torrent_base64: Some(raw_b64),
                save_path: save_root_extra.display().to_string(),
                sequential: Some(false),
                paused: Some(true),
                pause_on_metadata: None,
                initial_peers: Vec::new(),
            })
            .await,
        "add torrent to new approved root after respawn",
    );
    assert!(added_extra.id >= 1);
    assert_ne!(added_extra.id, forwarded.id);

    // 7. Clean <= 3s shutdown tears down supervisor and confined engine.
    let report = handle.shutdown().await;
    assert!(
        report.within_3s_budget,
        "supervised shutdown exceeded 3s budget: {} ms",
        report.elapsed_ms
    );

    let _ = Arc::new(());
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn desktop_bridge_supervised_mode_enforces_desktop_ui_scope_and_forwards_torrents() {
    let root = make_temp_dir("bridge");
    let data_dir = root.join("data");
    let save_root = root.join("downloads");
    must(std::fs::create_dir_all(&save_root), "mkdir save");
    let vault_pass = write_test_passphrase_file(&root, "vault.pass", "test-vault-passphrase");

    let cfg = supervised_daemon_cfg(&data_dir, &save_root, &vault_pass);
    let shell_cfg = DesktopShellConfig::supervised(cfg, diskreted_bin());
    let handler = must(
        DesktopBridgeHandler::start(shell_cfg).await,
        "DesktopBridgeHandler::start supervised",
    );

    let env = handler.get_environment();
    assert!(env.is_local_ipc);
    assert_eq!(env.scope, bt_api::RbacScope::DesktopUi);

    // Deep-link intake sends raw base64 .torrent without parsing inside the desktop shell.
    let torrent_file = root.join("bridge.torrent");
    must(
        std::fs::write(&torrent_file, build_v1_torrent_bytes("bridge-split", 9)),
        "write .torrent",
    );
    let added = must(
        handler
            .intake_deep_link(
                &torrent_file.display().to_string(),
                Some(save_root.display().to_string()),
                true,
            )
            .await,
        "bridge intake_deep_link",
    );
    assert!(added.id >= 1);

    // Admin shutdown over HTTP route must be rejected (403) because bridge holds DesktopUi scope.
    let shut_resp = must(
        handler
            .request(&bt_app::DesktopBridgeRequest {
                method: bt_app::DesktopBridgeMethod::Post,
                path: "/api/v1/admin/shutdown".to_owned(),
                query: BTreeMap::new(),
                body: Some(serde_json::json!({})),
            })
            .await,
        "bridge admin shutdown attempt",
    );
    assert_eq!(shut_resp.status, 403);

    let report = handler
        .shutdown()
        .await
        .unwrap_or_else(|| panic!("expected ShutdownReport from supervised DesktopBridgeHandler"));
    assert!(
        report.within_3s_budget,
        "bridge shutdown exceeded 3s: {} ms",
        report.elapsed_ms
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn unconfigured_boot_wizard_respawn_cold_reload_and_trusted_folder_picker() {
    let root = make_temp_dir("wizard_boot");
    let data_dir = root.join("data");
    let save_root = root.join("downloads");
    let extra_dir = root.join("picked_extra");
    must(std::fs::create_dir_all(&save_root), "mkdir save");
    must(std::fs::create_dir_all(&extra_dir), "mkdir extra");
    let vault_pass = write_test_passphrase_file(&root, "vault.pass", "test-vault-passphrase");

    let cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        approved_save_roots: vec![save_root.clone()],
        compartment_policy: CompartmentPolicy::Unconfigured,
        prefer_persisted_network: true,
        enable_tcp_listener: true,
        enable_utp: true,
        enable_dht: true,
        vault_passphrase_file: Some(vault_pass.clone()),
        snapshot_tick_ms: 50,
        ..DaemonConfig::default()
    };

    // 1. Fresh unconfigured boot starts fail-closed with zero egress.
    let handler = must(
        DesktopBridgeHandler::start(DesktopShellConfig::supervised(cfg.clone(), diskreted_bin()))
            .await,
        "DesktopBridgeHandler::start unconfigured",
    );
    let initial_status_resp = must(
        handler
            .request(&bt_app::DesktopBridgeRequest {
                method: bt_app::DesktopBridgeMethod::Get,
                path: "/api/v1/status".to_owned(),
                query: BTreeMap::new(),
                body: None,
            })
            .await,
        "GET initial unconfigured status",
    );
    assert_eq!(initial_status_resp.status, 200);
    let initial_status: StatusResponse = must(
        serde_json::from_value(initial_status_resp.data),
        "decode initial status",
    );
    assert_eq!(initial_status.compartment_policy, "unconfigured");
    assert!(!initial_status.compartment_ready);

    // WebView DesktopUi scope still gets 403 trying to set approved_save_roots directly.
    let raw_roots_resp = must(
        handler
            .request(&bt_app::DesktopBridgeRequest {
                method: bt_app::DesktopBridgeMethod::Put,
                path: "/api/v1/admin/network".to_owned(),
                query: BTreeMap::new(),
                body: Some(serde_json::json!({
                    "approvedSaveRoots": [extra_dir.display().to_string()],
                })),
            })
            .await,
        "DesktopUi approvedSaveRoots rejection",
    );
    assert_eq!(raw_roots_resp.status, 403);

    // 2. First-Run Wizard save via DesktopUi updates network route and triggers supervisor respawn.
    let wizard_save = must(
        handler
            .request(&bt_app::DesktopBridgeRequest {
                method: bt_app::DesktopBridgeMethod::Put,
                path: "/api/v1/admin/network".to_owned(),
                query: BTreeMap::new(),
                body: Some(serde_json::json!({
                    "compartmentMode": "clearnet",
                    "dnsPolicy": "interface_dns_only",
                    "defaultSavePath": save_root.display().to_string(),
                })),
            })
            .await,
        "DesktopUi wizard save",
    );
    assert_eq!(wizard_save.status, 200);
    let net_upd: AdminNetworkUpdateResponse = must(
        serde_json::from_value(wizard_save.data),
        "decode wizard update response",
    );
    assert!(net_upd.respawn_required);

    let wait_start = Instant::now();
    let mut respawned_ok = false;
    while wait_start.elapsed() < Duration::from_secs(12) {
        if let Ok(resp) = handler
            .request(&bt_app::DesktopBridgeRequest {
                method: bt_app::DesktopBridgeMethod::Get,
                path: "/api/v1/status".to_owned(),
                query: BTreeMap::new(),
                body: None,
            })
            .await
            && resp.status == 200
            && let Ok(st) = serde_json::from_value::<StatusResponse>(resp.data)
            && st.compartment_policy == "clearnet"
            && st.compartment_ready
            && !st.respawn_required
        {
            respawned_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        respawned_ok,
        "expected supervisor to auto-respawn engine into persisted clearnet compartment"
    );

    // 3. Trusted host authorizes a picked directory via Supervisor stdin Admin channel.
    let authorized = must(
        handler.authorize_approved_save_root(&extra_dir).await,
        "authorize_approved_save_root",
    );
    assert_eq!(Path::new(&authorized), extra_dir.as_path());
    let env_after = handler.get_environment();
    assert!(
        env_after
            .approved_save_roots
            .as_ref()
            .is_some_and(|roots| roots.iter().any(|r| Path::new(r) == extra_dir.as_path())),
        "handler environment must reflect dynamically authorized folder"
    );

    // DesktopUi can now add a torrent into extra_dir while still barred from PUT approvedSaveRoots.
    let extra_torrent = root.join("picked.torrent");
    must(
        std::fs::write(&extra_torrent, build_v1_torrent_bytes("picked-save", 21)),
        "write picked.torrent",
    );
    let added = must(
        handler
            .intake_deep_link(
                &extra_torrent.display().to_string(),
                Some(extra_dir.display().to_string()),
                true,
            )
            .await,
        "add torrent into authorized picked folder",
    );
    assert!(added.id >= 1);

    let still_forbidden = must(
        handler
            .request(&bt_app::DesktopBridgeRequest {
                method: bt_app::DesktopBridgeMethod::Put,
                path: "/api/v1/admin/network".to_owned(),
                query: BTreeMap::new(),
                body: Some(serde_json::json!({
                    "approvedSaveRoots": [root.join("rogue").display().to_string()],
                })),
            })
            .await,
        "DesktopUi must still be blocked from arbitrary approvedSaveRoots",
    );
    assert_eq!(still_forbidden.status, 403);

    // DesktopUi can set default_save_path to the approved extra_dir and it persists across restart.
    let set_default_resp = must(
        handler
            .request(&bt_app::DesktopBridgeRequest {
                method: bt_app::DesktopBridgeMethod::Put,
                path: "/api/v1/admin/network".to_owned(),
                query: BTreeMap::new(),
                body: Some(serde_json::json!({
                    "default_save_path": extra_dir.display().to_string(),
                })),
            })
            .await,
        "PUT default_save_path to authorized folder",
    );
    assert_eq!(set_default_resp.status, 200);

    let report = handler
        .shutdown()
        .await
        .unwrap_or_else(|| panic!("expected ShutdownReport"));
    assert!(report.within_3s_budget);

    // 4. Cold restart with identical Unconfigured + prefer_persisted_network boots live into Clearnet.
    let restarted = must(
        DesktopBridgeHandler::start(DesktopShellConfig::supervised(cfg, diskreted_bin())).await,
        "cold restart DesktopBridgeHandler",
    );
    let restart_status_resp = must(
        restarted
            .request(&bt_app::DesktopBridgeRequest {
                method: bt_app::DesktopBridgeMethod::Get,
                path: "/api/v1/status".to_owned(),
                query: BTreeMap::new(),
                body: None,
            })
            .await,
        "GET cold-restarted status",
    );
    assert_eq!(restart_status_resp.status, 200);
    let restart_status: StatusResponse = must(
        serde_json::from_value(restart_status_resp.data),
        "decode restarted status",
    );
    assert_eq!(restart_status.compartment_policy, "clearnet");
    assert!(restart_status.compartment_ready);

    let restart_net_resp = must(
        restarted
            .request(&bt_app::DesktopBridgeRequest {
                method: bt_app::DesktopBridgeMethod::Get,
                path: "/api/v1/admin/network".to_owned(),
                query: BTreeMap::new(),
                body: None,
            })
            .await,
        "GET cold-restarted network",
    );
    assert_eq!(restart_net_resp.status, 200);
    assert!(
        restart_net_resp
            .data
            .get("approved_save_roots")
            .and_then(|v| v.as_array())
            .is_some_and(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .any(|s| Path::new(s) == extra_dir.as_path())
            }),
        "persisted picked folder must survive cold restart"
    );
    assert_eq!(
        restart_net_resp
            .data
            .get("default_save_path")
            .and_then(|v| v.as_str())
            .map(Path::new),
        Some(extra_dir.as_path()),
        "persisted default_save_path must survive cold restart"
    );

    // 5. Removing extra_dir via Supervisor stdin removes it, resets default_save_path,
    // and refuses removing the last remaining approved folder.
    let remaining_roots = must(
        restarted.remove_approved_save_root(&extra_dir).await,
        "remove_approved_save_root extra_dir",
    );
    assert!(
        !remaining_roots
            .iter()
            .any(|s| Path::new(s) == extra_dir.as_path()),
        "removed folder must no longer be in remaining approved_save_roots"
    );
    assert!(
        restarted
            .get_environment()
            .approved_save_roots
            .as_ref()
            .is_some_and(|roots| !roots.iter().any(|s| Path::new(s) == extra_dir.as_path())),
        "handler environment must reflect removed approved folder"
    );
    let after_remove_net = must(
        restarted
            .request(&bt_app::DesktopBridgeRequest {
                method: bt_app::DesktopBridgeMethod::Get,
                path: "/api/v1/admin/network".to_owned(),
                query: BTreeMap::new(),
                body: None,
            })
            .await,
        "GET network after removing extra_dir",
    );
    assert_eq!(after_remove_net.status, 200);
    assert_eq!(
        after_remove_net
            .data
            .get("default_save_path")
            .and_then(|v| v.as_str())
            .map(Path::new),
        Some(save_root.as_path()),
        "default_save_path must fall back to remaining approved folder"
    );
    assert!(
        restarted
            .remove_approved_save_root(&save_root)
            .await
            .is_err(),
        "removing the last remaining approved download folder must fail"
    );

    let _ = restarted.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn supervisor_respawn_honors_persisted_network_even_when_initial_flag_false() {
    let root = make_temp_dir("respawn_net");
    let data_dir = root.join("data");
    let save_root = root.join("downloads");
    must(std::fs::create_dir_all(&save_root), "mkdir save");
    let vault_pass = write_test_passphrase_file(&root, "vault.pass", "test-vault-passphrase");
    let admin_pw = write_test_passphrase_file(&root, "admin.pass", "RespawnPersistPass1!");

    let mut cfg = supervised_daemon_cfg(&data_dir, &save_root, &vault_pass);
    cfg.prefer_persisted_network = false;
    cfg.compartment_policy = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    cfg.remote_password_file = Some(admin_pw);
    cfg.remote_password = Some("RespawnPersistPass1!".to_owned());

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
    let ui_client =
        ControlClient::for_local_ipc(ipc.clone()).with_bearer_token(handle.desktop_token());
    let initial_status = must(ui_client.status().await, "initial status");
    assert_eq!(initial_status.compartment_policy, "clearnet");

    let anon = ControlClient::for_local_ipc(ipc.clone());
    let login_resp = must(
        anon.request_json(
            "POST",
            "/api/v1/auth/login",
            &LoginRequest {
                password: "RespawnPersistPass1!".to_owned(),
                ttl_ms: Some(60_000),
            },
        )
        .await,
        "admin login",
    );
    assert_eq!(login_resp.status, 200);
    let admin_cred: bt_api::IssuedCredential = must(login_resp.json(), "decode admin cred");
    let admin_client = ControlClient::for_local_ipc(ipc).with_bearer_token(&admin_cred.raw_token);

    let net_patch = AdminNetworkUpdateRequest {
        compartment_mode: Some("socks5_proxy".to_owned()),
        socks5_host: Some("127.0.0.1".to_owned()),
        socks5_port: Some(1080),
        ..AdminNetworkUpdateRequest::default()
    };
    let net_resp: AdminNetworkUpdateResponse = must(
        must(
            admin_client
                .request_json("PUT", "/api/v1/admin/network", &net_patch)
                .await,
            "put network socks5_proxy",
        )
        .json(),
        "decode net update",
    );
    assert!(net_resp.respawn_required);

    let wait_start = Instant::now();
    let mut adopted_policy = None;
    while wait_start.elapsed() < Duration::from_secs(12) {
        if let Ok(st) = ui_client.status().await
            && !st.respawn_required
            && st.compartment_policy != "clearnet"
        {
            adopted_policy = Some(st.compartment_policy);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        adopted_policy
            .as_deref()
            .is_some_and(|p| p != "clearnet" && (p.contains("socks5") || p.contains("proxy"))),
        "expected respawned engine to adopt persisted socks5_proxy instead of reverting to clearnet, got {adopted_policy:?}"
    );

    let report = handle.shutdown().await;
    assert!(report.within_3s_budget);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn supervisor_respawn_without_restart_required_preserves_explicit_policy_override() {
    let root = make_temp_dir("respawn_override");
    let data_dir = root.join("data");
    let save_root = root.join("downloads");
    let extra_dir = root.join("downloads_extra");
    must(std::fs::create_dir_all(&save_root), "mkdir save");
    must(std::fs::create_dir_all(&extra_dir), "mkdir extra");
    let vault_pass = write_test_passphrase_file(&root, "vault.pass", "test-vault-passphrase");
    let admin_pw = write_test_passphrase_file(&root, "admin.pass", "RespawnOverridePass1!");

    // 1. Seed `state.db` with a persisted `clearnet` network_settings row.
    let mut seed_cfg = supervised_daemon_cfg(&data_dir, &save_root, &vault_pass);
    seed_cfg.remote_password_file = Some(admin_pw.clone());
    seed_cfg.remote_password = Some("RespawnOverridePass1!".to_owned());
    let seed_handle = must(
        SupervisorHandle::start(SupervisorConfig::from_daemon_config(
            seed_cfg,
            diskreted_bin(),
            true,
        ))
        .await,
        "seed SupervisorHandle::start",
    );
    let seed_ipc = seed_handle.local_ipc_endpoint().clone();
    let seed_anon = ControlClient::for_local_ipc(seed_ipc.clone());
    let seed_login = must(
        seed_anon
            .request_json(
                "POST",
                "/api/v1/auth/login",
                &LoginRequest {
                    password: "RespawnOverridePass1!".to_owned(),
                    ttl_ms: Some(60_000),
                },
            )
            .await,
        "seed admin login",
    );
    assert_eq!(seed_login.status, 200);
    let seed_cred: bt_api::IssuedCredential = must(seed_login.json(), "decode seed cred");
    let seed_admin = ControlClient::for_local_ipc(seed_ipc).with_bearer_token(&seed_cred.raw_token);
    let seed_put = must(
        seed_admin
            .request_json(
                "PUT",
                "/api/v1/admin/network",
                &AdminNetworkUpdateRequest {
                    compartment_mode: Some("clearnet".to_owned()),
                    ..AdminNetworkUpdateRequest::default()
                },
            )
            .await,
        "seed clearnet network_settings",
    );
    assert_eq!(seed_put.status, 200);
    assert!(seed_handle.shutdown().await.within_3s_budget);

    // 2. Relaunch with explicit SOCKS5 override (`prefer_persisted_network = false`).
    let mut override_cfg = supervised_daemon_cfg(&data_dir, &save_root, &vault_pass);
    override_cfg.prefer_persisted_network = false;
    override_cfg.compartment_policy = CompartmentPolicy::Proxy {
        kind: ProxyKind::Socks5,
        host: "127.0.0.1".to_owned(),
        port: 1080,
        auth: None,
        proxy_hostnames: true,
        udp_mode: ProxyUdpMode::Socks5UdpAssociate,
        bind_interface: None,
    };
    override_cfg.remote_password_file = Some(admin_pw);
    override_cfg.remote_password = Some("RespawnOverridePass1!".to_owned());

    let mut handle = must(
        SupervisorHandle::start(SupervisorConfig::from_daemon_config(
            override_cfg,
            diskreted_bin(),
            true,
        ))
        .await,
        "override SupervisorHandle::start",
    );
    let ipc = handle.local_ipc_endpoint().clone();
    let ui_client = ControlClient::for_local_ipc(ipc).with_bearer_token(handle.desktop_token());
    let initial_status = must(ui_client.status().await, "initial override status");
    assert!(
        initial_status.compartment_policy != "clearnet"
            && (initial_status.compartment_policy.contains("socks5")
                || initial_status.compartment_policy.contains("proxy")),
        "expected initial policy to honor SOCKS5 override, got {}",
        initial_status.compartment_policy
    );

    // 3. Trigger a non-network respawn (`ApproveSaveRoot` sets respawn_required without restart_required).
    let approved = must(handle.approve_save_root(&extra_dir), "approve_save_root");
    assert_eq!(Path::new(&approved), extra_dir.as_path());

    let wait_start = Instant::now();
    let mut respawned_status: Option<StatusResponse> = None;
    while wait_start.elapsed() < Duration::from_secs(12) {
        if let Ok(resp) = ui_client
            .raw_request("GET", "/api/v1/admin/network", &[], None)
            .await
            && resp.status == 200
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&resp.body)
            && val
                .get("approved_save_roots")
                .and_then(|v| v.as_array())
                .is_some_and(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str())
                        .any(|s| Path::new(s) == extra_dir.as_path())
                })
            && let Ok(st) = ui_client.status().await
            && !st.respawn_required
        {
            respawned_status = Some(st);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let st = respawned_status
        .unwrap_or_else(|| panic!("expected engine respawn after approve_save_root"));
    assert!(
        st.compartment_policy != "clearnet"
            && (st.compartment_policy.contains("socks5")
                || st.compartment_policy.contains("proxy")),
        "respawn without restart_required must preserve explicit SOCKS5 override instead of reverting to stale clearnet, got {}",
        st.compartment_policy
    );

    let report = handle.shutdown().await;
    assert!(report.within_3s_budget);
    let _ = std::fs::remove_dir_all(&root);
}
