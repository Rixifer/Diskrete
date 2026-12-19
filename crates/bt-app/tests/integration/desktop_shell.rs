//! Integration & security audit suite for the Tauri v2 desktop shell (`bt-app::desktop`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_api::{
    AddTorrentResponse, AuthStore, ControlPlaneServer, ControlServerConfig, LanHttpsConfig,
    LanTlsIdentity, RateLimitConfig, RbacScope, SecurityConfig, UpdateConfigPatch, hex_encode,
};
use bt_app::{
    BridgeWsState, DEFAULT_DESKTOP_CSP, DaemonConfig, DaemonInstance, DeepLinkIntake,
    DesktopBridgeHandler, DesktopBridgeMethod, DesktopBridgeRequest, DesktopShellConfig,
    InstallEnvironment, LeakCheckStatus, MAX_DEEP_LINK_TORRENT_BYTES, ReleaseArtifact,
    ReleaseManifest, ThemePreference, TrayMenuAction, audit_tauri_capabilities_json,
    audit_tauri_config_json, default_session_config, desktop_stream_origin, preload_bridge_script,
    validate_strict_csp,
};
use bt_bencode::BencodeValue;
use bt_core::{SessionConfig, SessionOptions, SessionSupervisor, SwarmDisk};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_net::{
    CompartmentPolicy, DnsPolicy, InterfaceIndex, NetTransport, SimNetHarness, StrictTlsConfig,
};
use bt_sim::{Clock, SimClock, SimDisk, SimDiskConfig, VirtualStorage};
use bt_state::EphemeralStateStore;
use bt_sys::ipc::LocalIpcEndpoint;
use bt_sys::net::OsInterfaceInfo;
use sha1::{Digest as _, Sha1};
use sha2::Sha256;

fn must<T, E: std::fmt::Display>(res: Result<T, E>, msg: &str) -> T {
    match res {
        Ok(v) => v,
        Err(err) => panic!("{msg}: {err}"),
    }
}

fn empty_tls() -> StrictTlsConfig {
    must(StrictTlsConfig::with_custom_roots(Vec::new()), "empty tls")
}

fn make_temp_dir(tag: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let short_tag: String = tag.chars().take(4).collect();
    #[cfg(unix)]
    let base = PathBuf::from("/tmp");
    #[cfg(not(unix))]
    let base = std::env::temp_dir();
    let dir = base.join(format!("bt-ds-{short_tag}-{}-{seq}", std::process::id()));
    must(std::fs::create_dir_all(&dir), "mkdir tmp");
    #[cfg(unix)]
    assert!(
        dir.join("diskreted.sock").as_os_str().len() < 100,
        "unix socket path too long for macOS SUN_LEN: {}",
        dir.join("diskreted.sock").display()
    );
    dir
}

fn build_v1_torrent_bytes(name: &str, seed_byte: u8, payload_len: usize) -> Vec<u8> {
    let data = vec![seed_byte; payload_len];
    let piece_len = 16_384_usize;
    let mut pieces = Vec::new();
    for ch in data.chunks(piece_len) {
        let digest: [u8; 20] = Sha1::digest(ch).into();
        pieces.extend_from_slice(&digest);
    }
    let mut info = BTreeMap::new();
    info.insert(
        b"length".to_vec(),
        BencodeValue::Int(i64::try_from(payload_len).unwrap_or(0)),
    );
    info.insert(
        b"name".to_vec(),
        BencodeValue::Bytes(name.as_bytes().to_vec()),
    );
    info.insert(
        b"piece length".to_vec(),
        BencodeValue::Int(i64::try_from(piece_len).unwrap_or(16_384)),
    );
    info.insert(b"pieces".to_vec(), BencodeValue::Bytes(pieces));
    let mut root = BTreeMap::new();
    root.insert(b"info".to_vec(), BencodeValue::Dict(info));
    bt_bencode::encode_value(&BencodeValue::Dict(root))
}

async fn spawn_embedded_handler(data_dir: PathBuf, approved_root: &str) -> DesktopBridgeHandler {
    spawn_embedded_handler_with_policy(
        data_dir,
        approved_root,
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        true,
    )
    .await
}

async fn spawn_embedded_handler_with_policy(
    data_dir: PathBuf,
    approved_root: &str,
    policy: CompartmentPolicy,
    add_vpn_iface: bool,
) -> DesktopBridgeHandler {
    let harness = SimNetHarness::new(0xDE5C_0001);
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    if add_vpn_iface {
        harness.add_interface("vpn0", vec![ip]);
    }
    let transport = Arc::new(harness.transport(policy.clone(), "vpn0", empty_tls()));
    let clock: Arc<dyn Clock> = Arc::new(SimClock::new());
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0xDE5C_0002);
    sim_disk.set_mounted(approved_root, true);
    let backend = Arc::new(SimStorageBackend::new(sim_disk));
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        backend as Arc<dyn bt_disk::StorageBackend>,
        Arc::clone(&clock),
    ));
    let state = Arc::new(EphemeralStateStore::new_locked());

    let daemon_cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        approved_save_roots: vec![PathBuf::from(approved_root)],
        session_config: default_session_config(),
        local_ipc: None,
        lan_https_bind_ip: None,
        lan_https_port: 0,
        lan_mdns_hostname: None,
        compartment_policy: policy,
        remote_password: None,
        allow_standard_remote_delete_files: false,
        trusted_proxy_cidrs: Vec::new(),
        trusted_proxy_header: bt_api::TrustedProxyHeader::None,
        base_url: None,
        snapshot_tick_ms: 40,
        listen_port: 0,
        enable_tcp_listener: false,
        enable_utp: false,
        enable_dht: false,
        vpn_nat_pmp_enabled: false,
        vpn_nat_pmp_gateway: None,
        debug_log_path: None,
        debug_log_stderr: false,
        vault_passphrase_file: None,
        ..DaemonConfig::default()
    };

    let shell_cfg = DesktopShellConfig::embedded(daemon_cfg);
    must(
        DesktopBridgeHandler::start_embedded_with_backends(
            shell_cfg,
            clock,
            transport,
            disk as Arc<dyn SwarmDisk>,
            state,
            None,
        )
        .await,
        "start_embedded_with_backends",
    )
}

#[tokio::test]
async fn embedded_ipc_zero_tcp_ports_bridge_delta_sync_and_tray_lifecycle() {
    let data_dir = make_temp_dir("embedded");
    let handler = spawn_embedded_handler(data_dir.clone(), "/downloads").await;

    // Embedded Local IPC mode opens ZERO TCP control ports.
    assert!(handler.is_local_ipc());
    assert!(handler.local_ipc_endpoint().is_some());
    assert!(handler.lan_listen_addr().await.is_none());

    let env = handler.get_environment();
    assert!(env.is_local_ipc);
    assert_eq!(env.scope, RbacScope::Admin);
    assert_eq!(handler.theme(), ThemePreference::System);
    handler.set_theme(ThemePreference::Dark);
    assert_eq!(handler.theme(), ThemePreference::Dark);

    // Subscribe to delta sync over Local IPC and capture live frames + connection states.
    let packets = Arc::new(Mutex::new(Vec::new()));
    let states = Arc::new(Mutex::new(Vec::new()));
    let pkt_sink = Arc::clone(&packets);
    let st_sink = Arc::clone(&states);
    let sub = must(
        handler.subscribe_delta_sync(
            0,
            move |pkt| {
                if let Ok(mut g) = pkt_sink.lock() {
                    g.push(pkt);
                }
            },
            move |st| {
                if let Ok(mut g) = st_sink.lock() {
                    g.push(st);
                }
            },
        ),
        "subscribe_delta_sync",
    );

    // Add a torrent through the Local IPC bridge.
    let raw_torrent = build_v1_torrent_bytes("desktop-embedded.bin", 0x99, 16_384);
    let torrent_b64 = STANDARD.encode(&raw_torrent);
    let add_resp = must(
        handler
            .request(&DesktopBridgeRequest {
                method: DesktopBridgeMethod::Post,
                path: "/api/v1/torrents".to_owned(),
                query: BTreeMap::new(),
                body: Some(serde_json::json!({
                    "id": 1,
                    "torrent_base64": torrent_b64,
                    "save_path": "/downloads",
                    "paused": false
                })),
            })
            .await,
        "bridge add torrent",
    );
    assert!(add_resp.status < 300, "unexpected add status: {add_resp:?}");

    // HTTP error responses are preserved inside DesktopBridgeResponse without crashing transport.
    let not_found_resp = must(
        handler
            .request(&DesktopBridgeRequest {
                method: DesktopBridgeMethod::Get,
                path: "/api/v1/torrents/99999".to_owned(),
                query: BTreeMap::new(),
                body: None,
            })
            .await,
        "bridge get missing",
    );
    assert_eq!(not_found_resp.status, 404);
    assert!(not_found_resp.error.is_some());

    // Path traversal or scheme injection rejected cleanly at the bridge boundary.
    assert!(
        handler
            .request(&DesktopBridgeRequest {
                method: DesktopBridgeMethod::Get,
                path: "/api/v1/../admin/secrets".to_owned(),
                query: BTreeMap::new(),
                body: None,
            })
            .await
            .is_err()
    );

    tokio::time::sleep(Duration::from_millis(120)).await;
    sub.unsubscribe().await;

    let seen_states = states.lock().map(|g| g.clone()).unwrap_or_default();
    assert!(seen_states.contains(&BridgeWsState::Connected));
    let seen_packets = packets.lock().map(|g| g.len()).unwrap_or(0);
    assert!(
        seen_packets >= 1,
        "expected delta-sync packet over Local IPC"
    );

    // Stream URL sanitization resolves local IPC streams to the platform custom-protocol origin.
    assert_eq!(
        must(
            handler.resolve_stream_url(1, 0, "/api/v1/torrents/1/stream/0"),
            "resolve safe stream"
        ),
        format!("{}/api/v1/torrents/1/stream/0", desktop_stream_origin())
    );
    assert!(
        handler
            .resolve_stream_url(1, 0, "/api/v1/torrents/1/files/0/stream")
            .is_err()
    );
    assert!(
        handler
            .resolve_stream_url(1, 0, "javascript:alert(1)")
            .is_err()
    );
    assert!(
        handler
            .resolve_stream_url(1, 0, "//evil.example/stream")
            .is_err()
    );
    assert!(
        handler
            .resolve_stream_url(1, 0, "https://evil.example/api/v1/torrents/1/stream/0")
            .is_err()
    );

    // Leak self-test MUST ignore client-supplied posture JSON and query live daemon status.
    // Since `spawn_embedded_handler` uses live Clearnet, even spoofed VPN client JSON MUST fail!
    let spoofed_clearnet_report = must(
        handler
            .run_leak_self_test(&serde_json::json!({
                "compartmentMode": "vpn_interface",
                "vpnInterfaceName": "wg-vpn0",
                "strictKillSwitch": true,
                "dnsPolicy": "interface_dns_only",
                "stealthMode": true,
                "encryptionPolicy": "required",
                "bep27PrivateLockdown": true
            }))
            .await,
        "spoofed clearnet leak test",
    );
    assert_eq!(spoofed_clearnet_report.overall, LeakCheckStatus::Fail);
    assert_eq!(spoofed_clearnet_report.leaked_clearnet_bytes, None);

    // Live VPN daemon (`vpn0` UP) -> honest WARN (never fake PASS for unverified live drop),
    // and live VPN daemon with `vpn0` down -> FAIL!
    let vpn_dir_up = make_temp_dir("vpn-up");
    let vpn_handler_up = spawn_embedded_handler_with_policy(
        vpn_dir_up.clone(),
        "/downloads",
        CompartmentPolicy::VpnInterface {
            if_name: "vpn0".to_owned(),
            address_family: bt_net::AddressFamilyPolicy::AutoFromInterface,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        true,
    )
    .await;
    let vpn_up_report = must(
        vpn_handler_up
            .run_leak_self_test(&serde_json::json!({ "compartmentMode": "clearnet" }))
            .await,
        "live vpn-up leak test",
    );
    assert_eq!(vpn_up_report.overall, LeakCheckStatus::Warn);
    assert_eq!(vpn_up_report.leaked_clearnet_bytes, None);
    let dns_step = vpn_up_report
        .steps
        .iter()
        .find(|s| s.id == "dns-leak")
        .unwrap_or_else(|| panic!("missing dns-leak step"));
    assert_eq!(dns_step.status, LeakCheckStatus::Warn);
    let drop_step = vpn_up_report
        .steps
        .iter()
        .find(|s| s.id == "simulated-drop")
        .unwrap_or_else(|| panic!("missing simulated-drop step"));
    assert_eq!(drop_step.status, LeakCheckStatus::Warn);
    let remediation = drop_step.remediation.as_deref().unwrap_or("");
    #[cfg(target_os = "linux")]
    assert!(remediation.contains("ip netns"));
    #[cfg(windows)]
    {
        assert!(remediation.contains("run_live_drop.ps1"));
        assert!(!remediation.contains("ip netns"));
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        assert!(remediation.contains("disconnect your VPN"));
        assert!(!remediation.contains("ip netns"));
    }
    let _ = vpn_handler_up.shutdown().await;
    let _ = std::fs::remove_dir_all(&vpn_dir_up);

    let vpn_dir_down = make_temp_dir("vpn-down");
    let vpn_handler_down = spawn_embedded_handler_with_policy(
        vpn_dir_down.clone(),
        "/downloads",
        CompartmentPolicy::VpnInterface {
            if_name: "vpn0".to_owned(),
            address_family: bt_net::AddressFamilyPolicy::AutoFromInterface,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        false,
    )
    .await;
    let vpn_down_report = must(
        vpn_handler_down
            .run_leak_self_test(&serde_json::json!({}))
            .await,
        "live vpn-down leak test",
    );
    assert_eq!(vpn_down_report.overall, LeakCheckStatus::Fail);
    let _ = vpn_handler_down.shutdown().await;
    let _ = std::fs::remove_dir_all(&vpn_dir_down);

    // Tray actions: ShowHide, PauseAll, ResumeAll, ToggleAltSpeed, Quit (<= 3s).
    let show = must(
        handler.handle_tray_action(TrayMenuAction::ShowHide).await,
        "tray ShowHide",
    );
    assert!(!show.window_visible);

    let paused = must(
        handler.handle_tray_action(TrayMenuAction::PauseAll).await,
        "tray PauseAll",
    );
    assert_eq!(paused.affected_torrents, 1);

    let resumed = must(
        handler.handle_tray_action(TrayMenuAction::ResumeAll).await,
        "tray ResumeAll",
    );
    assert_eq!(resumed.affected_torrents, 1);

    let alt_on = must(
        handler
            .handle_tray_action(TrayMenuAction::ToggleAltSpeed)
            .await,
        "tray ToggleAltSpeed",
    );
    assert_eq!(alt_on.alt_speed_active, Some(true));

    let quit = must(
        handler.handle_tray_action(TrayMenuAction::Quit).await,
        "tray Quit",
    );
    assert!(!quit.window_visible);
    assert_eq!(quit.within_3s_budget, Some(true));

    let _ = std::fs::remove_dir_all(&data_dir);
}

#[tokio::test]
async fn remote_thin_client_spki_pinned_tls_and_pin_mismatch_rejection() {
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 55, 10));
    let client_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 55, 88));
    let tmp_dir = make_temp_dir("remote-tls");
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x715C_0001);
    harness.add_interface("lan0", vec![lan_ip]);
    harness.add_interface("cli0", vec![client_ip]);

    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0x715C_0002);
    sim_disk.set_mounted("/downloads", true);
    let backend = Arc::new(SimStorageBackend::new(sim_disk));
    let clock_dyn = Arc::clone(&clock) as Arc<dyn Clock>;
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
    let server_t = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    ));
    let session = must(
        SessionSupervisor::start(
            SessionOptions::new(SessionConfig::default(), empty_tls()),
            Arc::clone(&clock_dyn),
            Arc::clone(&server_t) as Arc<dyn bt_net::NetTransport>,
            disk as Arc<dyn SwarmDisk>,
            Arc::new(EphemeralStateStore::new_locked()),
        )
        .await,
        "start remote server session",
    );
    let listener = must(server_t.listen_tcp(8443).await, "listen lan");
    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock_dyn),
        RateLimitConfig::default(),
    ));
    let token = must(
        auth.mint_credential(RbacScope::StandardRemote, false, None),
        "mint token",
    );

    let lan_v4 = match lan_ip {
        IpAddr::V4(v4) => vec![v4],
        IpAddr::V6(_) => Vec::new(),
    };
    let server = must(
        ControlPlaneServer::start(
            session.clone(),
            clock_dyn,
            auth,
            ControlServerConfig {
                local_ipc: LocalIpcEndpoint::from_data_dir(&tmp_dir),
                security: SecurityConfig {
                    approved_save_roots: vec![PathBuf::from("/downloads")],
                    ..SecurityConfig::default()
                },
                lan_https: Some(LanHttpsConfig {
                    bind_ip: lan_ip,
                    bind_port: 8443,
                    mdns_hostname: Some("diskrete.local".to_owned()),
                    compartment_policy: CompartmentPolicy::Clearnet {
                        dns_policy: DnsPolicy::InterfaceDnsOnly,
                    },
                    os_interfaces: Some(vec![OsInterfaceInfo {
                        name: "lan0".to_owned(),
                        index: InterfaceIndex(1),
                        is_up: true,
                        ipv4_addrs: lan_v4,
                        ipv6_addrs: Vec::new(),
                        dns_servers: Vec::new(),
                        os_luid: None,
                        os_guid: None,
                    }]),
                    tls_identity: None,
                }),
                lan_listener_override: Some(listener),
                snapshot_tick_ms: 50,
            },
        )
        .await,
        "start ControlPlaneServer",
    );

    let spki = match server.tls_identity() {
        Some(id) => id.spki_sha256,
        None => panic!("expected LAN TLS identity"),
    };
    let spki_hex = hex_encode(&spki);
    let authority_sock = SocketAddr::new(lan_ip, 8443).to_string();

    let cli_t: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli0",
        empty_tls(),
    ));

    // Reject plain http:// base_url before even connecting.
    let insecure_cfg = DesktopShellConfig::remote_thin_client(
        authority_sock.clone(),
        spki_hex.clone(),
        Some(token.raw_token.clone()),
        Some(format!("http://{authority_sock}/bt")),
    );
    assert!(
        DesktopBridgeHandler::connect_remote_with_transport(insecure_cfg, Arc::clone(&cli_t))
            .is_err()
    );

    let remote_cfg = DesktopShellConfig::remote_thin_client(
        authority_sock.clone(),
        spki_hex,
        Some(token.raw_token),
        Some(format!("https://{authority_sock}")),
    );
    let remote_handler = must(
        DesktopBridgeHandler::connect_remote_with_transport(remote_cfg, Arc::clone(&cli_t)),
        "connect_remote_with_transport",
    );
    assert!(!remote_handler.is_local_ipc());
    assert_eq!(
        remote_handler.get_environment().scope,
        RbacScope::StandardRemote
    );

    let st_resp = must(
        remote_handler
            .request(&DesktopBridgeRequest {
                method: DesktopBridgeMethod::Get,
                path: "/api/v1/status".to_owned(),
                query: BTreeMap::new(),
                body: None,
            })
            .await,
        "remote status",
    );
    assert_eq!(st_resp.status, 200);
    assert_eq!(
        must(
            remote_handler.resolve_stream_url(5, 1, "/api/v1/torrents/5/stream/1"),
            "remote stream url"
        ),
        format!("https://{authority_sock}/api/v1/torrents/5/stream/1")
    );

    // Wrong SPKI pin must fail TLS verification cleanly!
    let wrong_pin = "ff".repeat(32);
    let wrong_cfg = DesktopShellConfig::remote_thin_client(authority_sock, wrong_pin, None, None);
    let wrong_handler = must(
        DesktopBridgeHandler::connect_remote_with_transport(wrong_cfg, cli_t),
        "construct wrong-pin handler",
    );
    let tls_fail = wrong_handler
        .request(&DesktopBridgeRequest {
            method: DesktopBridgeMethod::Get,
            path: "/api/v1/health".to_owned(),
            query: BTreeMap::new(),
            body: None,
        })
        .await;
    assert!(
        tls_fail.is_err(),
        "expected SPKI mismatch to reject connection"
    );

    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn strict_csp_validation_and_src_tauri_config_and_capabilities_audit() {
    assert!(validate_strict_csp(Some(DEFAULT_DESKTOP_CSP)).is_ok());

    let invalid_csps = [
        None,
        Some(""),
        Some("   "),
        Some(
            "default-src 'self'; script-src 'self' 'unsafe-eval'; object-src 'none'; frame-ancestors 'none'",
        ),
        Some(
            "default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'",
        ),
        Some("default-src *; script-src 'self'; object-src 'none'; frame-ancestors 'none'"),
        Some(
            "default-src 'self'; script-src http://127.0.0.1:5173; object-src 'none'; frame-ancestors 'none'",
        ),
        Some("default-src 'self'; script-src 'self'; object-src *; frame-ancestors 'none'"),
        Some("default-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'"),
        Some("default-src 'self'; script-src 'self'; object-src 'none'"),
        Some(
            "default-src 'self'; script-src 'self'; connect-src 'self' https:; object-src 'none'; frame-ancestors 'none'",
        ),
        Some(
            "default-src 'self'; script-src 'self'; connect-src 'self' ws:; object-src 'none'; frame-ancestors 'none'",
        ),
        Some(
            "default-src 'self'; script-src 'self'; connect-src 'self' wss:; object-src 'none'; frame-ancestors 'none'",
        ),
        Some(
            "default-src 'self'; script-src 'self'; connect-src 'self' http:; object-src 'none'; frame-ancestors 'none'",
        ),
        // Schemeless external host tricks.
        Some(
            "default-src 'self'; script-src 'self' evil.example; object-src 'none'; frame-ancestors 'none'",
        ),
        Some(
            "default-src 'self' *.attacker.test; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
        ),
        Some(
            "default-src 'self'; script-src 'self'; connect-src 'self' 1.2.3.4:8080; object-src 'none'; frame-ancestors 'none'",
        ),
    ];
    for case in invalid_csps {
        assert!(
            validate_strict_csp(case).is_err(),
            "expected CSP '{case:?}' to be rejected"
        );
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let tauri_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.join("src-tauri"))
        .unwrap_or_else(|| panic!("failed to locate workspace root"));

    let conf_raw = must(
        std::fs::read_to_string(tauri_root.join("tauri.conf.json")),
        "read src-tauri/tauri.conf.json",
    );
    must(audit_tauri_config_json(&conf_raw), "audit tauri.conf.json");

    let cap_raw = must(
        std::fs::read_to_string(tauri_root.join("capabilities").join("default.json")),
        "read src-tauri/capabilities/default.json",
    );
    must(
        audit_tauri_capabilities_json(&cap_raw),
        "audit capabilities/default.json",
    );

    let preload = preload_bridge_script();
    assert!(preload.contains("__BT_DESKTOP_BRIDGE__"));
    assert!(preload.contains("__TAURI_INTERNALS__"));
    assert!(preload.contains("plugin:event|listen"));
    assert!(preload.contains("subscriptionId"));
    assert!(preload.contains("/stream/"));
    assert!(preload.contains("diskrete-stream"));
    assert!(preload.contains("desktop_reveal_path"));
    assert!(!preload.contains("window.__TAURI__."));
    assert!(!preload.contains("eval("));
    assert!(!preload.contains("new Function"));

    // Config audit rejects `withGlobalTauri: true` and `plugins.deep-link`.
    let bad_global_tauri =
        conf_raw.replace("\"withGlobalTauri\": false", "\"withGlobalTauri\": true");
    assert!(audit_tauri_config_json(&bad_global_tauri).is_err());

    // Verify `ui/index.html` `<meta http-equiv="Content-Security-Policy">` matches the desktop
    // shell CSP (without header-only `frame-ancestors`) and never reintroduces `ws:`/`wss:` wildcards.
    let ui_index = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.join("ui").join("index.html"))
        .unwrap_or_else(|| panic!("failed to locate ui/index.html"));
    let html = must(std::fs::read_to_string(&ui_index), "read ui/index.html");
    let meta_pos = html
        .find("Content-Security-Policy")
        .unwrap_or_else(|| panic!("ui/index.html missing Content-Security-Policy meta tag"));
    let after_meta = html
        .get(meta_pos..)
        .unwrap_or_else(|| panic!("slice after meta"));
    let content_start = after_meta
        .find("content=\"")
        .map(|idx| idx.saturating_add("content=\"".len()))
        .unwrap_or_else(|| panic!("ui/index.html CSP meta missing content attribute"));
    let content_tail = after_meta
        .get(content_start..)
        .unwrap_or_else(|| panic!("slice content tail"));
    let content_end = content_tail
        .find('"')
        .unwrap_or_else(|| panic!("unterminated CSP meta content attribute"));
    let meta_csp = content_tail
        .get(..content_end)
        .unwrap_or_else(|| panic!("slice meta_csp"));
    assert!(!meta_csp.contains("ws:") && !meta_csp.contains("wss:"));
    let with_frame_ancestors = format!("{meta_csp}; frame-ancestors 'none'");
    must(
        validate_strict_csp(Some(&with_frame_ancestors)),
        "ui/index.html meta CSP must satisfy validate_strict_csp",
    );
    let expected_meta_csp = DEFAULT_DESKTOP_CSP.replace(" frame-ancestors 'none';", "");
    assert_eq!(
        meta_csp, expected_meta_csp,
        "ui/index.html meta CSP must stay aligned with DEFAULT_DESKTOP_CSP"
    );

    let mut conf_val: serde_json::Value =
        serde_json::from_str(&conf_raw).unwrap_or_else(|e| panic!("parse conf json failed: {e}"));
    if let Some(obj) = conf_val.as_object_mut() {
        obj.insert("plugins".to_owned(), serde_json::json!({ "deep-link": {} }));
    }
    assert!(audit_tauri_config_json(&conf_val.to_string()).is_err());
    assert!(
        !preload
            .replace("http://diskrete-stream.localhost", "")
            .contains("http://")
    );
}

#[tokio::test]
async fn deep_link_torrent_and_magnet_intake_and_ipc_forwarding() {
    let data_dir = make_temp_dir("deeplink");
    let handler = spawn_embedded_handler(data_dir.clone(), "/downloads").await;
    let endpoint = match handler.local_ipc_endpoint() {
        Some(ep) => ep.clone(),
        None => panic!("expected embedded Local IPC endpoint"),
    };

    let torrent_path = data_dir.join("sample-intake.torrent");
    let torrent_bytes = build_v1_torrent_bytes("sample-intake.iso", 0x22, 16_384);
    must(
        std::fs::write(&torrent_path, &torrent_bytes),
        "write torrent",
    );

    let exe_path = data_dir.join("bad.exe");
    must(std::fs::write(&exe_path, b"MZ"), "write exe");

    let corrupt_path = data_dir.join("corrupt.torrent");
    must(
        std::fs::write(&corrupt_path, b"not-bencode"),
        "write corrupt",
    );

    // Rejects unsupported extensions, corrupt .torrent, oversized .torrent, and control characters.
    assert!(
        DeepLinkIntake::parse_arg(&exe_path.display().to_string(), MAX_DEEP_LINK_TORRENT_BYTES)
            .is_err()
    );
    assert!(
        DeepLinkIntake::parse_arg(
            &corrupt_path.display().to_string(),
            MAX_DEEP_LINK_TORRENT_BYTES
        )
        .is_err()
    );
    assert!(DeepLinkIntake::parse_arg(&torrent_path.display().to_string(), 8).is_err());
    assert!(
        DeepLinkIntake::parse_arg("magnet:?xt=urn:btih:abc\n", MAX_DEEP_LINK_TORRENT_BYTES)
            .is_err()
    );

    // Valid .torrent single-instance dispatch over 0600 Local IPC / Named Pipe
    // with omitted save_path resolves daemon's configured default_save_path instead of `/downloads`.
    let custom_root = "/custom_media_root";
    let put_net = must(
        handler
            .request(&DesktopBridgeRequest {
                method: DesktopBridgeMethod::Put,
                path: "/api/v1/admin/network".to_owned(),
                query: BTreeMap::new(),
                body: Some(serde_json::json!({ "defaultSavePath": custom_root })),
            })
            .await,
        "configure custom default_save_path",
    );
    assert_eq!(put_net.status, 200);

    let parsed_torrent = must(
        DeepLinkIntake::parse_arg(
            &torrent_path.display().to_string(),
            MAX_DEEP_LINK_TORRENT_BYTES,
        ),
        "parse .torrent arg",
    );
    let resp1: AddTorrentResponse = must(
        DeepLinkIntake::dispatch_to_ipc(&endpoint, &parsed_torrent, None, true).await,
        "dispatch_to_ipc .torrent",
    );
    assert!(resp1.id >= 1);
    let fetched1 = must(
        handler
            .request(&DesktopBridgeRequest {
                method: DesktopBridgeMethod::Get,
                path: format!("/api/v1/torrents/{}", resp1.id),
                query: BTreeMap::new(),
                body: None,
            })
            .await,
        "fetch deep-linked torrent",
    );
    assert_eq!(
        fetched1.data.get("save_path").and_then(|v| v.as_str()),
        Some(custom_root)
    );
    assert_eq!(
        fetched1.data.get("paused").and_then(|v| v.as_bool()),
        Some(true)
    );

    // Valid magnet: URI intake forwarded through bridge.
    let magnet = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=DeepLinkTest";
    let resp2 = must(
        handler
            .intake_deep_link(magnet, Some("/downloads".to_owned()), true)
            .await,
        "intake magnet",
    );
    assert!(resp2.id > resp1.id);

    let _ = handler.shutdown().await;
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_bridge_captures_raw_token_on_login_and_checks_tauri_main_hardening() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let tauri_main = must(
        std::fs::read_to_string(
            manifest_dir
                .parent()
                .and_then(|p| p.parent())
                .map(|p| p.join("src-tauri").join("src").join("main.rs"))
                .unwrap_or_else(|| panic!("failed to locate src-tauri/src/main.rs")),
        ),
        "read src-tauri/src/main.rs",
    );
    assert!(tauri_main.contains("harden_process_memory_and_dumps"));
    assert!(tauri_main.contains("MAX_ACTIVE_SUBSCRIPTIONS"));
    assert!(tauri_main.contains("\"subscriptionId\""));
    assert!(!tauri_main.contains("\"BT_REMOTE_BEARER_TOKEN\""));

    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x0D15_7002);
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 92));
    harness.add_interface("lan0", vec![lan_ip]);
    harness.add_interface("cli0", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 93))]);

    let srv_t: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    ));
    let disk_be = Arc::new(SimStorageBackend::new(SimDisk::new(
        SimDiskConfig::default(),
        0x0D15_D200,
    )));
    let disk_engine = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        disk_be,
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let mut opts = SessionOptions::new(default_session_config(), empty_tls());
    opts.enable_tcp_listener = false;
    opts.enable_utp = false;
    opts.enable_dht = false;
    let session = must(
        SessionSupervisor::start(
            opts,
            Arc::clone(&clock) as Arc<dyn Clock>,
            Arc::clone(&srv_t),
            disk_engine as Arc<dyn SwarmDisk>,
            Arc::new(bt_state::EphemeralStateStore::new_locked()),
        )
        .await,
        "start session",
    );

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let pw_rec = must(
        bt_api::PasswordRecord::hash_off_thread("desktop-login-pass".to_owned(), RbacScope::Admin)
            .await,
        "hash password",
    );
    auth.set_password_record(pw_rec);

    let tmp_dir = std::env::temp_dir().join(format!("bt_desktop_tok_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let endpoint = LocalIpcEndpoint::from_data_dir(&tmp_dir);
    let listener = must(srv_t.listen_tcp(8443).await, "listen tcp 8443");

    let server = must(
        ControlPlaneServer::start(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            auth,
            ControlServerConfig {
                local_ipc: endpoint,
                security: SecurityConfig::default(),
                lan_https: Some(LanHttpsConfig {
                    bind_ip: lan_ip,
                    bind_port: 8443,
                    mdns_hostname: None,
                    compartment_policy: CompartmentPolicy::Clearnet {
                        dns_policy: DnsPolicy::InterfaceDnsOnly,
                    },
                    os_interfaces: Some(vec![OsInterfaceInfo {
                        name: "lan0".to_owned(),
                        index: InterfaceIndex(1),
                        is_up: true,
                        ipv4_addrs: vec![Ipv4Addr::new(192, 168, 1, 92)],
                        ipv6_addrs: Vec::new(),
                        dns_servers: Vec::new(),
                        os_luid: None,
                        os_guid: None,
                    }]),
                    tls_identity: None,
                }),
                lan_listener_override: Some(listener),
                snapshot_tick_ms: 50,
            },
        )
        .await,
        "start server",
    );

    let spki = match server.tls_identity() {
        Some(id) => id.spki_sha256,
        None => panic!("expected LAN TLS identity"),
    };
    let authority_sock = SocketAddr::new(lan_ip, 8443).to_string();
    let cli_t: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli0",
        empty_tls(),
    ));

    let remote_cfg =
        DesktopShellConfig::remote_thin_client(authority_sock, hex_encode(&spki), None, None);
    let remote_handler = must(
        DesktopBridgeHandler::connect_remote_with_transport(remote_cfg, cli_t),
        "connect unauthenticated remote",
    );

    // Login via bridge MUST capture `"raw_token"` (not `"bearer_token"`) and elevate scope.
    let login_resp = must(
        remote_handler
            .request(&DesktopBridgeRequest {
                method: DesktopBridgeMethod::Post,
                path: "/api/v1/auth/login".to_owned(),
                query: BTreeMap::new(),
                body: Some(serde_json::json!({ "password": "desktop-login-pass" })),
            })
            .await,
        "login request",
    );
    assert_eq!(login_resp.status, 200);
    assert_eq!(remote_handler.get_environment().scope, RbacScope::Admin);

    let tokens_resp = must(
        remote_handler
            .request(&DesktopBridgeRequest {
                method: DesktopBridgeMethod::Get,
                path: "/api/v1/auth/tokens".to_owned(),
                query: BTreeMap::new(),
                body: None,
            })
            .await,
        "admin tokens request with auto-captured raw_token",
    );
    assert_eq!(tokens_resp.status, 200);

    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

/// A delta-sync subscription survives a server-side close: it reports `Reconnecting`, waits
/// out the clock-driven backoff, redials with the credentials the bridge holds now, and
/// resumes from the last fully applied `rid` (answering with a delta, not a full snapshot).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delta_sync_subscription_reconnects_after_server_close_and_resumes_from_last_rid() {
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x0219_0D01);
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 94));
    harness.add_interface("lan0", vec![lan_ip]);
    harness.add_interface("cli0", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 95))]);
    let clearnet = || CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };

    let srv_t: Arc<dyn NetTransport> = Arc::new(harness.transport(clearnet(), "lan0", empty_tls()));
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0x0219_0D02);
    sim_disk.set_mounted("/downloads", true);
    let disk_engine = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        Arc::new(SimStorageBackend::new(sim_disk)),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let mut opts = SessionOptions::new(default_session_config(), empty_tls());
    opts.enable_tcp_listener = false;
    opts.enable_utp = false;
    opts.enable_dht = false;
    let session = must(
        SessionSupervisor::start(
            opts,
            Arc::clone(&clock) as Arc<dyn Clock>,
            Arc::clone(&srv_t),
            disk_engine as Arc<dyn SwarmDisk>,
            Arc::new(EphemeralStateStore::new_locked()),
        )
        .await,
        "start session",
    );

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    auth.set_password_record(must(
        bt_api::PasswordRecord::hash_off_thread("desktop-login-pass".to_owned(), RbacScope::Admin)
            .await,
        "hash password",
    ));

    let tmp_dir = std::env::temp_dir().join(format!("bt_dk219_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let listener = must(srv_t.listen_tcp(8443).await, "listen tcp 8443");
    let server = must(
        ControlPlaneServer::start(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            Arc::clone(&auth),
            ControlServerConfig {
                local_ipc: LocalIpcEndpoint::from_data_dir(&tmp_dir),
                security: SecurityConfig {
                    approved_save_roots: vec![PathBuf::from("/downloads")],
                    ..SecurityConfig::default()
                },
                lan_https: Some(LanHttpsConfig {
                    bind_ip: lan_ip,
                    bind_port: 8443,
                    mdns_hostname: None,
                    compartment_policy: clearnet(),
                    os_interfaces: Some(vec![OsInterfaceInfo {
                        name: "lan0".to_owned(),
                        index: InterfaceIndex(1),
                        is_up: true,
                        ipv4_addrs: vec![Ipv4Addr::new(192, 168, 1, 94)],
                        ipv6_addrs: Vec::new(),
                        dns_servers: Vec::new(),
                        os_luid: None,
                        os_guid: None,
                    }]),
                    tls_identity: None,
                }),
                lan_listener_override: Some(listener),
                snapshot_tick_ms: 50,
            },
        )
        .await,
        "start server",
    );
    let spki = match server.tls_identity() {
        Some(id) => id.spki_sha256,
        None => panic!("expected LAN TLS identity"),
    };

    // The reconnect backoff runs on its own virtual clock, advanced only by this test.
    let backoff_clock = Arc::new(SimClock::new());
    let cli_t: Arc<dyn NetTransport> = Arc::new(harness.transport(clearnet(), "cli0", empty_tls()));
    let handler = must(
        DesktopBridgeHandler::connect_remote_with_transport(
            DesktopShellConfig::remote_thin_client(
                SocketAddr::new(lan_ip, 8443).to_string(),
                hex_encode(&spki),
                None,
                None,
            ),
            cli_t,
        ),
        "connect remote",
    )
    .with_clock(Arc::clone(&backoff_clock) as Arc<dyn Clock>);

    let login = || async {
        let resp = must(
            handler
                .request(&DesktopBridgeRequest {
                    method: DesktopBridgeMethod::Post,
                    path: "/api/v1/auth/login".to_owned(),
                    query: BTreeMap::new(),
                    body: Some(serde_json::json!({ "password": "desktop-login-pass" })),
                })
                .await,
            "login request",
        );
        assert_eq!(resp.status, 200, "login failed: {resp:?}");
    };
    login().await;

    // Give the snapshot store a non-zero revision to resume from.
    let add_resp = must(
        handler
            .request(&DesktopBridgeRequest {
                method: DesktopBridgeMethod::Post,
                path: "/api/v1/torrents".to_owned(),
                query: BTreeMap::new(),
                body: Some(serde_json::json!({
                    "id": 1,
                    "torrent_base64": STANDARD.encode(build_v1_torrent_bytes("resume.bin", 0x42, 16_384)),
                    "save_path": "/downloads",
                    "paused": true
                })),
            })
            .await,
        "bridge add torrent",
    );
    assert!(add_resp.status < 300, "unexpected add status: {add_resp:?}");

    let packets = Arc::new(Mutex::new(Vec::new()));
    let states = Arc::new(Mutex::new(Vec::new()));
    let pkt_sink = Arc::clone(&packets);
    let st_sink = Arc::clone(&states);
    let sub = must(
        handler.subscribe_delta_sync(
            0,
            move |pkt| {
                if let Ok(mut g) = pkt_sink.lock() {
                    g.push(pkt);
                }
            },
            move |st| {
                if let Ok(mut g) = st_sink.lock() {
                    g.push(st);
                }
            },
        ),
        "subscribe_delta_sync",
    );
    let seen_states = || states.lock().map(|g| g.clone()).unwrap_or_default();
    let seen_packets = || packets.lock().map(|g| g.clone()).unwrap_or_default();
    let count_state =
        |wanted: BridgeWsState| seen_states().iter().filter(|s| **s == wanted).count();

    // 1. Initial connection: a full snapshot at a non-zero revision.
    for _ in 0..250 {
        if !seen_packets().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let initial = seen_packets();
    let Some(first) = initial.first() else {
        panic!("no initial delta-sync packet; states: {:?}", seen_states());
    };
    assert!(
        first.frame.full_update,
        "since_rid=0 starts with a full update"
    );
    assert_eq!(first.torrents.len(), 1);
    let rid_before_close = initial.iter().map(|p| p.frame.rid).max().unwrap_or(0);
    assert!(rid_before_close > 0, "the store must be past revision 0");
    assert_eq!(
        seen_states(),
        vec![BridgeWsState::Connecting, BridgeWsState::Connected]
    );

    // 2. Server-side close: revoking the session token makes the daemon close the socket.
    for token in auth.list_tokens() {
        assert!(auth.revoke_token(&token.token_id));
    }
    for _ in 0..250 {
        if count_state(BridgeWsState::Reconnecting) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        seen_states().last(),
        Some(&BridgeWsState::Reconnecting),
        "a server-side close must surface as Reconnecting, not Disconnected"
    );

    // 3. No redial happens until the backoff clock has advanced.
    let packets_at_close = seen_packets().len();
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(count_state(BridgeWsState::Connected), 1);
    assert_eq!(seen_states().last(), Some(&BridgeWsState::Reconnecting));

    // 4. The bridge obtains fresh credentials; the pending redial must pick them up.
    login().await;
    for _ in 0..400 {
        if count_state(BridgeWsState::Connected) >= 2 && seen_packets().len() > packets_at_close {
            break;
        }
        backoff_clock.advance_ms(100);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        count_state(BridgeWsState::Connected),
        2,
        "the subscription must reconnect; states: {:?}",
        seen_states()
    );
    assert!(
        backoff_clock.now_ms() >= 500,
        "the first redial waits out the 500 ms base backoff"
    );

    // 5. It resumed from the last fully applied rid: the daemon answers with a delta. Had the
    //    bridge re-sent the original since_rid=0 this would be another full update.
    let after = seen_packets();
    let resumed = after.get(packets_at_close..).unwrap_or(&[]);
    assert!(!resumed.is_empty(), "no packet after reconnecting");
    for pkt in resumed {
        assert!(
            !pkt.frame.full_update,
            "reconnect must resume from rid {rid_before_close}, got a full update: {pkt:?}"
        );
        assert!(pkt.frame.rid >= rid_before_close);
    }

    // 6. Unsubscribing ends the loop for good.
    sub.unsubscribe().await;
    assert_eq!(seen_states().last(), Some(&BridgeWsState::Disconnected));
    let states_after_unsubscribe = seen_states().len();
    backoff_clock.advance_ms(60_000);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(seen_states().len(), states_after_unsubscribe);

    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn desktop_stream_uri_protocol_serves_range_clamps_2mib_and_rejects_bad_paths() {
    let data_dir = make_temp_dir("streamuri");
    let approved_root = "/downloads";

    let total_big: usize = 2_621_440; // 2.5 MiB (exceeds 2 MiB desktop clamp)
    let mut big_bytes = vec![0_u8; total_big];
    for (idx, byte) in big_bytes.iter_mut().enumerate() {
        *byte = u8::try_from(idx.wrapping_mul(31) & 0xFF).unwrap_or(0);
    }
    let tiny_bytes = vec![0x5A_u8; 8_192];

    let big_torrent = {
        let piece_len = 65_536_usize;
        let mut pieces = Vec::new();
        for ch in big_bytes.chunks(piece_len) {
            let digest: [u8; 20] = Sha1::digest(ch).into();
            pieces.extend_from_slice(&digest);
        }
        let mut info = BTreeMap::new();
        info.insert(
            b"length".to_vec(),
            BencodeValue::Int(i64::try_from(big_bytes.len()).unwrap_or(0)),
        );
        info.insert(
            b"name".to_vec(),
            BencodeValue::Bytes(b"big_video.mp4".to_vec()),
        );
        info.insert(
            b"piece length".to_vec(),
            BencodeValue::Int(i64::try_from(piece_len).unwrap_or(65_536)),
        );
        info.insert(b"pieces".to_vec(), BencodeValue::Bytes(pieces));
        let mut root = BTreeMap::new();
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        bt_bencode::encode_value(&BencodeValue::Dict(root))
    };
    let tiny_torrent = build_v1_torrent_bytes("tiny_clip.mkv", 0x5A, tiny_bytes.len());

    let harness = SimNetHarness::new(0xD57E_0001);
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88));
    harness.add_interface("vpn0", vec![ip]);
    let policy = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let transport = Arc::new(harness.transport(policy.clone(), "vpn0", empty_tls()));
    let clock: Arc<dyn Clock> = Arc::new(SimClock::new());
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0xD57E_0002);
    sim_disk.set_mounted(approved_root, true);
    must(
        sim_disk.write_at(approved_root, "big_video.mp4", 0, &big_bytes),
        "write big_video.mp4",
    );
    must(
        sim_disk.write_at(approved_root, "tiny_clip.mkv", 0, &tiny_bytes),
        "write tiny_clip.mkv",
    );
    must(sim_disk.fsync_all(approved_root), "fsync sim_disk");
    let backend = Arc::new(SimStorageBackend::new(sim_disk));
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 2,
            hash_threads: 2,
            ..DiskConfig::default()
        },
        backend as Arc<dyn bt_disk::StorageBackend>,
        Arc::clone(&clock),
    ));
    let state = Arc::new(EphemeralStateStore::new_locked());
    let daemon_cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        approved_save_roots: vec![PathBuf::from(approved_root)],
        session_config: default_session_config(),
        compartment_policy: policy,
        snapshot_tick_ms: 40,
        enable_tcp_listener: false,
        enable_utp: false,
        enable_dht: false,
        ..DaemonConfig::default()
    };
    let handler = must(
        DesktopBridgeHandler::start_embedded_with_backends(
            DesktopShellConfig::embedded(daemon_cfg),
            clock,
            transport,
            disk as Arc<dyn SwarmDisk>,
            state,
            None,
        )
        .await,
        "start embedded handler for stream uri test",
    );
    assert!(handler.lan_listen_addr().await.is_none());

    for (id, raw) in [(1_u64, big_torrent), (2_u64, tiny_torrent)] {
        let resp = must(
            handler
                .request(&DesktopBridgeRequest {
                    method: DesktopBridgeMethod::Post,
                    path: "/api/v1/torrents".to_owned(),
                    query: BTreeMap::new(),
                    body: Some(serde_json::json!({
                        "id": id,
                        "torrent_base64": STANDARD.encode(&raw),
                        "save_path": approved_root,
                        "paused": false
                    })),
                })
                .await,
            "add torrent",
        );
        assert!(resp.status < 300, "unexpected add status: {resp:?}");
        let recheck = must(
            handler
                .request(&DesktopBridgeRequest {
                    method: DesktopBridgeMethod::Post,
                    path: format!("/api/v1/torrents/{id}/recheck"),
                    query: BTreeMap::new(),
                    body: Some(serde_json::json!({})),
                })
                .await,
            "recheck torrent",
        );
        assert!(
            recheck.status < 300,
            "unexpected recheck status: {recheck:?}"
        );
    }

    for _ in 0..250 {
        let r1 = handler
            .request(&DesktopBridgeRequest {
                method: DesktopBridgeMethod::Get,
                path: "/api/v1/torrents/1".to_owned(),
                query: BTreeMap::new(),
                body: None,
            })
            .await
            .ok();
        let r2 = handler
            .request(&DesktopBridgeRequest {
                method: DesktopBridgeMethod::Get,
                path: "/api/v1/torrents/2".to_owned(),
                query: BTreeMap::new(),
                body: None,
            })
            .await
            .ok();
        let done = |r: Option<bt_app::DesktopBridgeResponse>| {
            r.is_some_and(|v| {
                v.status == 200
                    && v.data.get("num_pieces").and_then(|x| x.as_u64()) > Some(0)
                    && v.data.get("num_have") == v.data.get("num_pieces")
            })
        };
        if done(r1) && done(r2) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // 1. Unbounded GET on >2 MiB file clamps to DESKTOP_STREAM_MAX_CHUNK_BYTES with 206 Partial Content.
    let head_chunk = handler
        .serve_desktop_stream_request("GET", "/api/v1/torrents/1/stream/0", None, Some("wv-1"))
        .await;
    assert_eq!(head_chunk.status, 206);
    assert_eq!(head_chunk.content_type, "video/mp4");
    assert_eq!(
        head_chunk.content_range.as_deref(),
        Some("bytes 0-2097151/2621440")
    );
    assert!(head_chunk.accept_ranges);
    assert_eq!(
        head_chunk.body.len(),
        usize::try_from(bt_app::DESKTOP_STREAM_MAX_CHUNK_BYTES).unwrap_or(0)
    );
    assert_eq!(
        head_chunk.body.as_slice(),
        big_bytes.get(..head_chunk.body.len()).unwrap_or(&[])
    );

    // 2. Open-ended tail Range serves exact remaining bytes.
    let tail = handler
        .serve_desktop_stream_request(
            "GET",
            "/api/v1/torrents/1/stream/0",
            Some("bytes=2097152-"),
            Some("wv-1"),
        )
        .await;
    assert_eq!(tail.status, 206);
    assert_eq!(
        tail.content_range.as_deref(),
        Some("bytes 2097152-2621439/2621440")
    );
    assert_eq!(tail.body, big_bytes.get(2_097_152..).unwrap_or(&[]));

    // 3. HEAD returns metadata/headers with empty body.
    let head_only = handler
        .serve_desktop_stream_request("HEAD", "/api/v1/torrents/1/stream/0", None, None)
        .await;
    assert_eq!(head_only.status, 206);
    assert!(head_only.body.is_empty());
    assert_eq!(
        head_only.content_range.as_deref(),
        Some("bytes 0-2097151/2621440")
    );

    // 4. Full read on <=2 MiB file returns 200 OK with no Content-Range header and strict MIME.
    let small = handler
        .serve_desktop_stream_request("GET", "/api/v1/torrents/2/stream/0", None, None)
        .await;
    assert_eq!(small.status, 200);
    assert_eq!(small.content_type, "video/x-matroska");
    assert_eq!(small.content_range, None);
    assert_eq!(small.body, tiny_bytes);

    // 5. Invalid ranges, methods, and paths fail closed.
    let bad_range = handler
        .serve_desktop_stream_request(
            "GET",
            "/api/v1/torrents/2/stream/0",
            Some("bytes=99999-"),
            None,
        )
        .await;
    assert_eq!(bad_range.status, 416);
    assert_eq!(bad_range.content_range.as_deref(), Some("bytes */8192"));

    for bad_path in [
        "/api/v1/admin/secrets",
        "/api/v1/torrents/1/stream/0?token=leak",
        "/api/v1/torrents/1/stream/0/../etc/passwd",
    ] {
        let resp = handler
            .serve_desktop_stream_request("GET", bad_path, None, None)
            .await;
        assert_eq!(resp.status, 404, "expected 404 for {bad_path}");
        assert!(resp.body.is_empty());
    }
    let bad_method = handler
        .serve_desktop_stream_request("POST", "/api/v1/torrents/1/stream/0", None, None)
        .await;
    assert_eq!(bad_method.status, 405);

    let _ = handler.shutdown().await;
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[tokio::test]
async fn resolve_approved_reveal_path_confines_to_approved_roots_and_blocks_symlink_escape() {
    let base = make_temp_dir("reveal");
    let approved_root = base.join("approved");
    let nested_dir = approved_root.join("Show Season 1");
    let nested_file = nested_dir.join("ep1.mkv");
    let outside_root = base.join("outside");
    let outside_file = outside_root.join("secret.txt");

    must(std::fs::create_dir_all(&nested_dir), "mkdir nested");
    must(std::fs::create_dir_all(&outside_root), "mkdir outside");
    must(std::fs::write(&nested_file, b"video"), "write nested file");
    must(
        std::fs::write(&outside_file, b"secret"),
        "write outside file",
    );

    let daemon_cfg = DaemonConfig {
        data_dir: base.join("daemon"),
        approved_save_roots: vec![approved_root.clone()],
        compartment_policy: CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        enable_tcp_listener: false,
        enable_utp: false,
        enable_dht: false,
        ..DaemonConfig::default()
    };
    must(
        std::fs::create_dir_all(&daemon_cfg.data_dir),
        "mkdir daemon",
    );
    let harness = SimNetHarness::new(0x52EA_0001);
    harness.add_interface("vpn0", vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 89))]);
    let transport =
        Arc::new(harness.transport(daemon_cfg.compartment_policy.clone(), "vpn0", empty_tls()));
    let clock: Arc<dyn Clock> = Arc::new(SimClock::new());
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0x52EA_0002);
    sim_disk.set_mounted(&approved_root.to_string_lossy(), true);
    let backend = Arc::new(SimStorageBackend::new(sim_disk));
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        backend as Arc<dyn bt_disk::StorageBackend>,
        Arc::clone(&clock),
    ));
    let state = Arc::new(EphemeralStateStore::new_locked());

    let handler = must(
        DesktopBridgeHandler::start_embedded_with_backends(
            DesktopShellConfig::embedded(daemon_cfg),
            clock,
            transport,
            disk as Arc<dyn SwarmDisk>,
            state,
            None,
        )
        .await,
        "start embedded handler for reveal test",
    );

    assert!(
        handler
            .resolve_approved_reveal_path(&approved_root.to_string_lossy())
            .await
            .is_ok()
    );
    assert!(
        handler
            .resolve_approved_reveal_path(&nested_dir.to_string_lossy())
            .await
            .is_ok()
    );
    assert!(
        handler
            .resolve_approved_reveal_path(&nested_file.to_string_lossy())
            .await
            .is_ok()
    );

    for bad in [
        outside_root.to_string_lossy().into_owned(),
        outside_file.to_string_lossy().into_owned(),
        "relative/path".to_owned(),
        r"\\attacker\share\file.mkv".to_owned(),
        format!("{}\nrm -rf /", approved_root.display()),
    ] {
        assert!(
            handler.resolve_approved_reveal_path(&bad).await.is_err(),
            "expected reveal confinement failure for '{bad}'"
        );
    }

    // Create a symlink / directory junction inside approved_root pointing outside_root.
    let escape_link = approved_root.join("escape_link");
    #[cfg(unix)]
    let link_created = std::os::unix::fs::symlink(&outside_root, &escape_link).is_ok();
    #[cfg(windows)]
    let link_created = std::process::Command::new("cmd.exe")
        .args(["/C", "mklink", "/J"])
        .arg(&escape_link)
        .arg(&outside_root)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if link_created {
        assert!(
            handler
                .resolve_approved_reveal_path(&escape_link.to_string_lossy())
                .await
                .is_err(),
            "canonical escape link pointing outside approved_save_roots must be rejected"
        );
        let _ = std::fs::remove_dir(&escape_link);
        let _ = std::fs::remove_file(&escape_link);
    }

    let _ = handler.shutdown().await;
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn resolve_approved_reveal_path_allows_updates_dir_and_rejects_state_siblings() {
    let base = make_temp_dir("uprev");
    let approved_root = base.join("approved");
    let state_dir = base.join("daemon");
    let updates_dir = state_dir.join("updates");
    let version_dir = updates_dir.join("0.4.0");
    let artifact = version_dir.join("diskrete-0.4.0-x86_64.msi");
    let outside_dir = base.join("outside");
    let outside_version_dir = outside_dir.join("0.4.0");
    let outside_file = outside_version_dir.join("escape.msi");

    must(std::fs::create_dir_all(&approved_root), "mkdir approved");
    must(std::fs::create_dir_all(&version_dir), "mkdir version_dir");
    must(std::fs::write(&artifact, b"installer"), "write artifact");
    must(
        std::fs::create_dir_all(&outside_version_dir),
        "mkdir outside",
    );
    must(
        std::fs::write(&outside_file, b"outside"),
        "write outside file",
    );

    let db_file = state_dir.join("diskrete.db");
    let token_file = state_dir.join("desktop-ui.token");
    let vault_file = state_dir.join("vault");
    must(std::fs::write(&db_file, b"db"), "write diskrete.db");
    must(
        std::fs::write(&token_file, b"secret-token"),
        "write desktop-ui.token",
    );
    must(std::fs::write(&vault_file, b"vault"), "write vault");

    let daemon_cfg = DaemonConfig {
        data_dir: state_dir.clone(),
        approved_save_roots: vec![approved_root.clone()],
        compartment_policy: CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        enable_tcp_listener: false,
        enable_utp: false,
        enable_dht: false,
        ..DaemonConfig::default()
    };
    let harness = SimNetHarness::new(0x52EA_0003);
    harness.add_interface("vpn0", vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 90))]);
    let transport =
        Arc::new(harness.transport(daemon_cfg.compartment_policy.clone(), "vpn0", empty_tls()));
    let clock: Arc<dyn Clock> = Arc::new(SimClock::new());
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0x52EA_0004);
    sim_disk.set_mounted(&approved_root.to_string_lossy(), true);
    let backend = Arc::new(SimStorageBackend::new(sim_disk));
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        backend as Arc<dyn bt_disk::StorageBackend>,
        Arc::clone(&clock),
    ));
    let state = Arc::new(EphemeralStateStore::new_locked());

    let handler = must(
        DesktopBridgeHandler::start_embedded_with_backends(
            DesktopShellConfig::embedded(daemon_cfg),
            clock,
            transport,
            disk as Arc<dyn SwarmDisk>,
            state,
            None,
        )
        .await,
        "start embedded handler for updates reveal test",
    );

    let resolved_artifact = must(
        handler
            .resolve_approved_reveal_path(&artifact.to_string_lossy())
            .await,
        "artifact inside <state_dir>/updates/<version>/ must be allowed",
    );
    assert_eq!(
        resolved_artifact,
        must(std::fs::canonicalize(&artifact), "canon artifact")
    );

    let resolved_version_dir = must(
        handler
            .resolve_approved_reveal_path(&version_dir.to_string_lossy())
            .await,
        "version subdir inside <state_dir>/updates/ must be allowed",
    );
    assert_eq!(
        resolved_version_dir,
        must(std::fs::canonicalize(&version_dir), "canon version_dir")
    );

    let traversal_db = format!("{}/../diskrete.db", updates_dir.display());
    let traversal_token = format!("{}/../../desktop-ui.token", version_dir.display());
    for bad in [
        state_dir.to_string_lossy().into_owned(),
        updates_dir.to_string_lossy().into_owned(),
        db_file.to_string_lossy().into_owned(),
        token_file.to_string_lossy().into_owned(),
        vault_file.to_string_lossy().into_owned(),
        traversal_db,
        traversal_token,
    ] {
        assert!(
            handler.resolve_approved_reveal_path(&bad).await.is_err(),
            "expected reveal confinement failure for '{bad}'"
        );
    }

    let inner_link = updates_dir.join("escape_link");
    #[cfg(unix)]
    let inner_created = std::os::unix::fs::symlink(&state_dir, &inner_link).is_ok();
    #[cfg(windows)]
    let inner_created = std::process::Command::new("cmd.exe")
        .args(["/C", "mklink", "/J"])
        .arg(&inner_link)
        .arg(&state_dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if inner_created {
        assert!(
            handler
                .resolve_approved_reveal_path(&inner_link.join("diskrete.db").to_string_lossy())
                .await
                .is_err(),
            "symlink/junction inside updates escaping to state_dir must fail closed"
        );
        let _ = std::fs::remove_dir(&inner_link);
        let _ = std::fs::remove_file(&inner_link);
    }

    must(std::fs::remove_dir_all(&updates_dir), "remove updates_dir");
    #[cfg(unix)]
    let root_link_created = std::os::unix::fs::symlink(&outside_dir, &updates_dir).is_ok();
    #[cfg(windows)]
    let root_link_created = std::process::Command::new("cmd.exe")
        .args(["/C", "mklink", "/J"])
        .arg(&updates_dir)
        .arg(&outside_dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if root_link_created {
        assert!(
            handler
                .resolve_approved_reveal_path(
                    &updates_dir
                        .join("0.4.0")
                        .join("escape.msi")
                        .to_string_lossy()
                )
                .await
                .is_err(),
            "symlink/reparse updates_dir pointing outside must fail closed"
        );
        let _ = std::fs::remove_dir(&updates_dir);
        let _ = std::fs::remove_file(&updates_dir);
    }

    let logs_dir = state_dir.join("logs");
    let log_file = logs_dir.join("diskrete-debug.log");
    must(std::fs::create_dir_all(&logs_dir), "mkdir logs_dir");
    must(
        std::fs::write(&log_file, b"100 [daemon] ok\n"),
        "write log file",
    );
    let resolved_logs_dir = must(
        handler
            .resolve_approved_reveal_path(&logs_dir.to_string_lossy())
            .await,
        "<state_dir>/logs directory must be allowed",
    );
    assert_eq!(
        resolved_logs_dir,
        must(std::fs::canonicalize(&logs_dir), "canon logs_dir")
    );
    let resolved_log_file = must(
        handler
            .resolve_approved_reveal_path(&log_file.to_string_lossy())
            .await,
        "<state_dir>/logs/diskrete-debug.log must be allowed",
    );
    assert_eq!(
        resolved_log_file,
        must(std::fs::canonicalize(&log_file), "canon log_file")
    );
    assert!(
        handler
            .resolve_approved_reveal_path(&format!("{}/../desktop-ui.token", logs_dir.display()))
            .await
            .is_err(),
        "traversal out of logs directory must fail closed"
    );

    let _ = handler.shutdown().await;
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn tray_speed_presets_and_close_to_tray_toggle_work_cleanly() {
    assert!(bt_app::preload_bridge_script().contains("setCloseToTray"));

    let base = make_temp_dir("tray");
    let approved_root = base.join("downloads");
    must(std::fs::create_dir_all(&approved_root), "mkdir approved");
    let daemon_cfg = DaemonConfig {
        data_dir: base.join("daemon"),
        approved_save_roots: vec![approved_root.clone()],
        compartment_policy: CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        enable_tcp_listener: false,
        enable_utp: false,
        enable_dht: false,
        ..DaemonConfig::default()
    };
    must(
        std::fs::create_dir_all(&daemon_cfg.data_dir),
        "mkdir daemon",
    );
    let harness = SimNetHarness::new(0x72A1_0001);
    harness.add_interface("vpn0", vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 91))]);
    let transport =
        Arc::new(harness.transport(daemon_cfg.compartment_policy.clone(), "vpn0", empty_tls()));
    let clock: Arc<dyn Clock> = Arc::new(SimClock::new());
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0x72A1_0002);
    sim_disk.set_mounted(&approved_root.to_string_lossy(), true);
    let backend = Arc::new(SimStorageBackend::new(sim_disk));
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        backend as Arc<dyn bt_disk::StorageBackend>,
        Arc::clone(&clock),
    ));
    let state = Arc::new(EphemeralStateStore::new_locked());

    let handler = must(
        DesktopBridgeHandler::start_embedded_with_backends(
            DesktopShellConfig::embedded(daemon_cfg),
            clock,
            transport,
            disk as Arc<dyn SwarmDisk>,
            state,
            None,
        )
        .await,
        "start embedded handler for tray test",
    );

    assert!(!handler.close_to_tray());
    handler.set_close_to_tray(true);
    assert!(handler.close_to_tray());

    let bal_out = must(
        handler
            .handle_tray_action(TrayMenuAction::SpeedBalanced)
            .await,
        "tray speed balanced",
    );
    assert_eq!(bal_out.alt_speed_active, Some(false));
    let get_bal = must(
        handler
            .request(&DesktopBridgeRequest {
                method: DesktopBridgeMethod::Get,
                path: "/api/v1/automation/schedule".to_owned(),
                query: BTreeMap::new(),
                body: None,
            })
            .await,
        "GET schedule after balanced preset",
    );
    assert_eq!(get_bal.status, 200);
    assert_eq!(
        get_bal
            .data
            .pointer("/normal_limits/download_kib_s")
            .and_then(|v| v.as_u64()),
        Some(5120)
    );
    assert_eq!(
        get_bal
            .data
            .pointer("/normal_limits/upload_kib_s")
            .and_then(|v| v.as_u64()),
        Some(1024)
    );

    let unlim_out = must(
        handler
            .handle_tray_action(TrayMenuAction::SpeedUnlimited)
            .await,
        "tray speed unlimited",
    );
    assert_eq!(unlim_out.alt_speed_active, Some(false));
    let get_unlim = must(
        handler
            .request(&DesktopBridgeRequest {
                method: DesktopBridgeMethod::Get,
                path: "/api/v1/automation/schedule".to_owned(),
                query: BTreeMap::new(),
                body: None,
            })
            .await,
        "GET schedule after unlimited preset",
    );
    assert_eq!(
        get_unlim
            .data
            .pointer("/normal_limits/download_kib_s")
            .and_then(|v| v.as_u64()),
        Some(0)
    );

    let _ = handler.shutdown().await;
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn desktop_migration_requires_source_authorization_and_imports_cleanly() {
    let base = make_temp_dir("mig");
    let data_dir = base.join("data");
    let approved_root = base.join("approved");
    let tr_dir = base.join("transmission");
    let tr_resume = tr_dir.join("resume");
    let tr_torrents = tr_dir.join("torrents");
    let new_dest = base.join("migrated_dest");
    let _ = std::fs::create_dir_all(&data_dir);
    let _ = std::fs::create_dir_all(&approved_root);
    let _ = std::fs::create_dir_all(&tr_resume);
    let _ = std::fs::create_dir_all(&tr_torrents);
    let _ = std::fs::create_dir_all(&new_dest);

    let data = vec![0x37_u8; 16_384];
    let piece_hash: [u8; 20] = Sha1::digest(&data).into();
    let info = BTreeMap::from([
        (b"length".to_vec(), BencodeValue::Int(16_384)),
        (
            b"name".to_vec(),
            BencodeValue::Bytes(b"tr-seed.iso".to_vec()),
        ),
        (b"piece length".to_vec(), BencodeValue::Int(16_384)),
        (b"pieces".to_vec(), BencodeValue::Bytes(piece_hash.to_vec())),
    ]);
    let info_bytes = bt_bencode::encode_value(&BencodeValue::Dict(info.clone()));
    let ih_v1: [u8; 20] = Sha1::digest(&info_bytes).into();
    let ih_hex: String = ih_v1.iter().map(|b| format!("{b:02x}")).collect();
    let raw_t = bt_bencode::encode_value(&BencodeValue::Dict(BTreeMap::from([(
        b"info".to_vec(),
        BencodeValue::Dict(info),
    )])));
    std::fs::write(tr_torrents.join(format!("{ih_hex}.torrent")), &raw_t)
        .unwrap_or_else(|e| panic!("write tr torrent: {e}"));
    std::fs::write(new_dest.join("tr-seed.iso"), &data)
        .unwrap_or_else(|e| panic!("write tr payload: {e}"));

    let tr_resume_bytes = bt_bencode::encode_value(&BencodeValue::Dict(BTreeMap::from([
        (
            b"destination".to_vec(),
            BencodeValue::Bytes(new_dest.to_string_lossy().as_bytes().to_vec()),
        ),
        (
            b"progress".to_vec(),
            BencodeValue::Dict(BTreeMap::from([(
                b"have".to_vec(),
                BencodeValue::Bytes(b"all".to_vec()),
            )])),
        ),
        (b"paused".to_vec(), BencodeValue::Int(1)),
    ])));
    std::fs::write(tr_resume.join(format!("{ih_hex}.resume")), &tr_resume_bytes)
        .unwrap_or_else(|e| panic!("write tr resume: {e}"));

    assert!(bt_app::preload_bridge_script().contains("pickImportSource"));
    assert!(bt_app::preload_bridge_script().contains("previewMigration"));
    assert!(bt_app::preload_bridge_script().contains("executeMigration"));
    let preload = bt_app::preload_bridge_script();
    assert!(
        preload.contains("ensureEventWiring()\n        .then("),
        "subscribeDeltaSync must await plugin:event|listen registration before starting desktop_subscribe_delta_sync"
    );

    let daemon_cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        approved_save_roots: vec![approved_root.clone()],
        compartment_policy: CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        enable_tcp_listener: false,
        enable_utp: false,
        enable_dht: false,
        snapshot_tick_ms: 50,
        ..DaemonConfig::default()
    };
    let harness = SimNetHarness::new(0x1149_D35C);
    harness.add_interface("lan0", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 99, 10))]);
    let transport =
        Arc::new(harness.transport(daemon_cfg.compartment_policy.clone(), "lan0", empty_tls()));
    let clock: Arc<dyn Clock> = Arc::new(SimClock::new());
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0x1149_D35D);
    sim_disk.set_mounted(&approved_root.to_string_lossy(), true);
    sim_disk.set_mounted(&new_dest.to_string_lossy(), true);
    let backend = Arc::new(SimStorageBackend::new(sim_disk));
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        backend as Arc<dyn bt_disk::StorageBackend>,
        Arc::clone(&clock),
    ));
    let state = Arc::new(EphemeralStateStore::new_locked());

    let handler = must(
        DesktopBridgeHandler::start_embedded_with_backends(
            DesktopShellConfig::embedded(daemon_cfg),
            clock,
            transport,
            disk as Arc<dyn SwarmDisk>,
            state,
            None,
        )
        .await,
        "start desktop handler",
    );

    let opts = bt_core::MigrationScanOptions::default();

    assert!(
        handler
            .preview_client_migration(&tr_dir, &opts)
            .await
            .is_err(),
        "preview must fail closed for unauthorized folder"
    );
    assert!(
        handler
            .execute_client_migration(&tr_dir, &opts, true)
            .await
            .is_err(),
        "execute must fail closed for unauthorized folder"
    );

    let authorized = must(
        handler.authorize_import_source_dir(&tr_dir),
        "authorize_import_source_dir",
    );
    assert!(!authorized.is_empty());

    let preview = must(
        handler.preview_client_migration(&tr_dir, &opts).await,
        "preview_client_migration",
    );
    assert_eq!(
        preview.detected_kind,
        bt_core::MigrationSourceKind::Transmission
    );
    assert_eq!(preview.ready_count, 1);

    let report = must(
        handler.execute_client_migration(&tr_dir, &opts, true).await,
        "execute_client_migration",
    );
    assert_eq!(report.imported_count, 1);
    assert!(report.approved_roots_added >= 1);
    assert_eq!(report.total_lazy_verify_pieces, 1);

    let list_resp = must(
        handler
            .request(&DesktopBridgeRequest {
                method: DesktopBridgeMethod::Get,
                path: "/api/v1/torrents".to_owned(),
                query: BTreeMap::new(),
                body: None,
            })
            .await,
        "GET torrents after migration",
    );
    assert_eq!(list_resp.status, 200);
    assert_eq!(
        list_resp
            .data
            .get("total_torrents")
            .and_then(|v| v.as_u64()),
        Some(1)
    );

    let _ = handler.shutdown().await;
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prepare_verified_update_install_rehashes_staged_artifact_and_fails_closed() {
    use bt_net::TransportStream as _;
    use ed25519_dalek::{Signer as _, SigningKey};

    let preload = preload_bridge_script();
    assert!(preload.contains("desktop_install_verified_update"));
    assert!(preload.contains("installVerifiedUpdate"));
    assert!(preload.contains("desktop_remove_approved_save_root"));
    assert!(preload.contains("removeApprovedSaveRoot"));
    let caps_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../src-tauri/capabilities/default.json");
    let caps_raw = must(std::fs::read_to_string(&caps_path), "read default.json");
    must(
        bt_app::audit_tauri_capabilities_json(&caps_raw),
        "audit default.json capabilities",
    );

    let base = make_temp_dir("upd-apply");
    let save_root = base.join("downloads");
    let data_dir = base.join("daemon");
    must(std::fs::create_dir_all(&save_root), "mkdir save_root");
    must(std::fs::create_dir_all(&data_dir), "mkdir data_dir");

    let harness = SimNetHarness::new(0x52EA_0077);
    let cli_ip = IpAddr::V4(Ipv4Addr::new(10, 92, 0, 2));
    let srv_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 92));
    harness.add_interface("cli", vec![cli_ip]);
    harness.add_interface("srv", vec![srv_ip]);

    let identity = must(LanTlsIdentity::generate(srv_ip, None), "LanTlsIdentity");
    let client_tls = must(
        StrictTlsConfig::with_pinned_spki_sha256(identity.spki_sha256),
        "pinned TLS",
    );
    let srv_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "srv",
        client_tls.clone(),
    );
    let mut listener = must(srv_tr.listen_tcp(443).await, "listen 443");

    let (target_triple, artifact_name) = if cfg!(windows) {
        ("x86_64-pc-windows-msvc", "Diskrete_0.9.1_x64-setup.exe")
    } else {
        ("x86_64-unknown-linux-gnu", "Diskrete_0.9.1_amd64.AppImage")
    };
    let payload = b"verified-installer-payload-0.9.1".to_vec();
    let payload_sha = hex_encode(&Sha256::digest(&payload));

    let signing_key = SigningKey::from_bytes(&[0x55_u8; 32]);
    let pubkey_hex = hex_encode(signing_key.verifying_key().as_bytes());
    let manifest = ReleaseManifest {
        version: "0.9.1".to_owned(),
        tag: "v0.9.1".to_owned(),
        published_at: "2026-12-10T12:00:00Z".to_owned(),
        seq: Some(30),
        expires_at: None,
        artifacts: vec![ReleaseArtifact {
            target: target_triple.to_owned(),
            filename: artifact_name.to_owned(),
            sha256: payload_sha.clone(),
            size_bytes: u64::try_from(payload.len()).unwrap_or(0),
        }],
    };
    let manifest_bytes = must(serde_json::to_vec_pretty(&manifest), "encode manifest");
    let sig_bytes = hex_encode(&signing_key.sign(&manifest_bytes).to_bytes()).into_bytes();

    let routes = Arc::new(BTreeMap::from([
        ("/release-manifest.json".to_owned(), manifest_bytes),
        ("/release-manifest.json.sig".to_owned(), sig_bytes),
        (format!("/{artifact_name}"), payload.clone()),
    ]));
    let server_cfg = Arc::clone(&identity.server_config);
    let srv_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let cfg = Arc::clone(&server_cfg);
            let routes = Arc::clone(&routes);
            tokio::spawn(async move {
                let Ok(mut tls) = bt_net::RustlsServerStream::accept(tcp, cfg).await else {
                    return;
                };
                let mut buf = Vec::new();
                let mut tmp = [0_u8; 2048];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let Ok(n) = tls.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    if let Some(s) = tmp.get(..n) {
                        buf.extend_from_slice(s);
                    }
                }
                let head = String::from_utf8_lossy(&buf);
                let path = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let wire = match routes.get(path) {
                    Some(body) => {
                        let mut out = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .into_bytes();
                        out.extend_from_slice(body);
                        out
                    }
                    None => {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec()
                    }
                };
                let _ = tls.write(&wire).await;
                let _ = tls.flush().await;
                let _ = tls.shutdown().await;
            });
        }
    });

    let cli_tr = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli",
        client_tls.clone(),
    ));
    let clock: Arc<dyn Clock> = Arc::new(SimClock::new());
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0x52EA_0078);
    sim_disk.set_mounted(&save_root.to_string_lossy(), true);
    let backend = Arc::new(SimStorageBackend::new(sim_disk));
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        backend as Arc<dyn bt_disk::StorageBackend>,
        Arc::clone(&clock),
    ));
    let daemon = must(
        DaemonInstance::start_with_backends(
            DaemonConfig {
                data_dir: data_dir.clone(),
                approved_save_roots: vec![save_root],
                compartment_policy: CompartmentPolicy::Clearnet {
                    dns_policy: DnsPolicy::InterfaceDnsOnly,
                },
                enable_tcp_listener: false,
                enable_utp: false,
                enable_dht: false,
                ..DaemonConfig::default()
            },
            clock,
            cli_tr,
            disk as Arc<dyn SwarmDisk>,
            Arc::new(EphemeralStateStore::new_locked()),
            None,
        )
        .await,
        "start daemon for update apply test",
    );
    let updater = Arc::clone(daemon.updater());
    updater.set_pinned_pubkey_hex(Some(pubkey_hex));
    updater.set_tls_config(client_tls.clone());
    updater.set_current_version("0.4.0");
    updater.set_target_triple(target_triple);
    updater.set_install_environment(InstallEnvironment {
        install_method: "standalone",
        package_manager_hint: None,
    });

    let handler = DesktopBridgeHandler::from_embedded_daemon(daemon, ThemePreference::System);

    // 1. Fails before any update is checked or downloaded.
    assert!(handler.prepare_verified_update_install().await.is_err());

    let cfg_resp = must(
        handler
            .request(&DesktopBridgeRequest {
                method: DesktopBridgeMethod::Put,
                path: "/api/v1/system/updates/config".to_owned(),
                query: BTreeMap::new(),
                body: Some(must(
                    serde_json::to_value(&UpdateConfigPatch {
                        manifest_url: Some("https://203.0.113.92/release-manifest.json".to_owned()),
                        ..UpdateConfigPatch::default()
                    }),
                    "encode config patch",
                )),
            })
            .await,
        "set manifest_url",
    );
    assert_eq!(cfg_resp.status, 200);

    let check_resp = must(
        handler
            .request(&DesktopBridgeRequest {
                method: DesktopBridgeMethod::Post,
                path: "/api/v1/system/updates/check".to_owned(),
                query: BTreeMap::new(),
                body: Some(serde_json::json!({})),
            })
            .await,
        "check updates",
    );
    assert_eq!(check_resp.status, 200);
    assert!(handler.prepare_verified_update_install().await.is_err());

    let dl_resp = must(
        handler
            .request(&DesktopBridgeRequest {
                method: DesktopBridgeMethod::Post,
                path: "/api/v1/system/updates/download".to_owned(),
                query: BTreeMap::new(),
                body: Some(serde_json::json!({})),
            })
            .await,
        "download update",
    );
    assert_eq!(dl_resp.status, 200);

    #[cfg(any(windows, target_os = "linux"))]
    {
        let prepared = must(
            handler.prepare_verified_update_install().await,
            "prepare_verified_update_install should succeed on valid staged artifact",
        );
        assert_eq!(prepared.version, "0.9.1");
        assert_eq!(prepared.filename, artifact_name);
        assert_eq!(prepared.sha256, payload_sha);
        assert_eq!(
            prepared.artifact_path,
            must(
                std::fs::canonicalize(data_dir.join("updates").join("0.9.1").join(artifact_name)),
                "canon staged artifact"
            )
        );

        // Tampering with the staged file on disk must be caught by re-hashing right before apply.
        let mut tampered = payload.clone();
        if let Some(first) = tampered.first_mut() {
            *first ^= 0xFF;
        }
        must(
            std::fs::write(&prepared.artifact_path, &tampered),
            "tamper staged file",
        );
        assert!(
            handler.prepare_verified_update_install().await.is_err(),
            "tampered staged artifact must fail re-verification"
        );

        // Restoring valid bytes but switching host target_triple (e.g. wrong-arch x86_64 vs aarch64)
        // must fail closed rather than allowing cross-architecture installer execution.
        must(
            std::fs::write(&prepared.artifact_path, &payload),
            "restore valid staged payload",
        );
        let wrong_arch_triple = if cfg!(windows) {
            "aarch64-pc-windows-msvc"
        } else {
            "aarch64-unknown-linux-gnu"
        };
        updater.set_target_triple(wrong_arch_triple);
        assert!(
            handler.prepare_verified_update_install().await.is_err(),
            "mismatched target_triple artifact must fail closed"
        );
    }

    // Remote thin-client mode must always reject in-place update application.
    let remote_cfg = DesktopShellConfig::remote_thin_client(
        "203.0.113.92:8443".to_owned(),
        hex_encode(&identity.spki_sha256),
        Some("tok".to_owned()),
        None,
    );
    let remote_tr = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli",
        client_tls,
    ));
    let remote_handler = must(
        DesktopBridgeHandler::connect_remote_with_transport(remote_cfg, remote_tr),
        "remote handler",
    );
    assert!(
        remote_handler
            .prepare_verified_update_install()
            .await
            .is_err()
    );

    let _ = handler.shutdown().await;
    srv_task.abort();
    let _ = std::fs::remove_dir_all(&base);
}
