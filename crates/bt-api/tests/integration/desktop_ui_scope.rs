//! Integration tests for `RbacScope::DesktopUi` least-privilege boundaries, hook/secret
//! lockout, approved download root confinement, and sandbox/respawn status diagnostics.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_api::{
    AddTorrentRequest, AdminHooksUpdateRequest, AdminNetworkUpdateRequest,
    AdminNetworkUpdateResponse, AuthStore, ControlClient, ControlPlaneServer, ControlServerConfig,
    LanHttpsConfig, RateLimitConfig, RbacScope, RoleSandboxStatus, SandboxDiagnosticsView,
    SecurityConfig, StatusResponse,
};
use bt_bencode::BencodeValue;
use bt_core::{
    CategoryConfig, ExternalHookConfig, HookEvent, SessionConfig, SessionHandle, SessionOptions,
    SessionSupervisor, SwarmDisk,
};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_net::{CompartmentPolicy, DnsPolicy, NetTransport, SimNetHarness, StrictTlsConfig};
use bt_sim::{Clock, SimClock, SimDisk, SimDiskConfig, VirtualStorage};
use bt_state::EphemeralStateStore;
use bt_sys::ipc::LocalIpcEndpoint;
use sha1::{Digest as _, Sha1};

fn must<T, E: std::fmt::Display>(res: Result<T, E>, msg: &str) -> T {
    match res {
        Ok(v) => v,
        Err(err) => panic!("{msg}: {err}"),
    }
}

fn empty_tls() -> StrictTlsConfig {
    must(StrictTlsConfig::with_custom_roots(Vec::new()), "empty tls")
}

fn make_temp_ipc(tag: &str) -> (PathBuf, LocalIpcEndpoint) {
    let mut raw = [0_u8; 4];
    must(getrandom::fill(&mut raw), "temp dir nonce");
    let id = u32::from_le_bytes(raw);
    let dir = std::env::temp_dir().join(format!("bt-dui-{tag}-{id:08x}"));
    must(std::fs::create_dir_all(&dir), "mkdir tmp");
    let ep = LocalIpcEndpoint::from_data_dir(&dir);
    (dir, ep)
}

fn build_v1_torrent_base64(name: &str, seed_byte: u8) -> String {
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
    let raw = bt_bencode::encode_value(&BencodeValue::Dict(root));
    STANDARD.encode(&raw)
}

async fn spawn_sim_session(
    harness: &SimNetHarness,
    clock: &Arc<SimClock>,
    iface: &str,
    ip: IpAddr,
    seed: u64,
) -> SessionHandle {
    harness.add_interface(iface, vec![ip]);
    let transport = Arc::new(harness.transport(
        CompartmentPolicy::VpnInterface {
            if_name: iface.to_owned(),
            address_family: bt_net::AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        iface,
        empty_tls(),
    ));
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), seed);
    sim_disk.set_mounted("/approved", true);
    sim_disk.set_mounted("/outside", true);
    let backend = Arc::new(SimStorageBackend::new(sim_disk));
    let clock_dyn: Arc<dyn Clock> = Arc::clone(clock) as Arc<dyn Clock>;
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
        empty_tls(),
    );
    opts.listen_port = 0;
    opts.enable_dht = false;
    opts.rng_seed = Some(seed);
    must(
        SessionSupervisor::start(
            opts,
            clock_dyn,
            transport,
            disk as Arc<dyn SwarmDisk>,
            state,
        )
        .await,
        "SessionSupervisor::start",
    )
}

fn assert_forbidden_admin(status: u16, body: &[u8], context: &str) {
    assert_eq!(
        status,
        403,
        "{context}: expected HTTP 403, got {status}: {}",
        String::from_utf8_lossy(body)
    );
    let text = String::from_utf8_lossy(body);
    assert!(
        text.contains("forbidden_scope") || text.contains("Admin"),
        "{context}: expected forbidden_scope Admin in 403 body, got {text}"
    );
}

#[tokio::test]
async fn desktop_ui_scope_rbac_matrix_confinement_and_diagnostics() {
    let (tmp_dir, ipc) = make_temp_ipc("matrix");
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0xDE5C_0001);
    let lan_ip = IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2));
    let session = spawn_sim_session(&harness, &clock, "wg0", lan_ip, 0xDE5C_0002).await;

    let transport = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "wg0",
        empty_tls(),
    );
    let lan_port = 9443_u16;
    let lan_listener = must(transport.listen_tcp(lan_port).await, "listen tcp");

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let admin_cred = must(auth.mint_credential(RbacScope::Admin, false, None), "admin");
    let ui_cred = must(
        auth.mint_credential(RbacScope::DesktopUi, false, None),
        "desktop_ui",
    );

    let cfg = ControlServerConfig {
        local_ipc: ipc.clone(),
        security: SecurityConfig {
            allowed_hosts: vec![format!("10.88.0.2:{lan_port}"), "localhost".to_owned()],
            allowed_origins: vec![format!("https://10.88.0.2:{lan_port}")],
            approved_save_roots: vec![PathBuf::from("/approved")],
            ..SecurityConfig::default()
        },
        lan_https: Some(LanHttpsConfig {
            bind_ip: lan_ip,
            bind_port: lan_port,
            mdns_hostname: None,
            compartment_policy: CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            os_interfaces: None,
            tls_identity: None,
        }),
        lan_listener_override: Some(lan_listener),
        snapshot_tick_ms: 50,
    };

    let server = must(
        ControlPlaneServer::start(session.clone(), clock, auth, cfg).await,
        "ControlPlaneServer::start",
    );
    let spki = match server.tls_identity() {
        Some(id) => id.spki_sha256,
        None => panic!("expected LAN TLS identity"),
    };
    let tls = must(StrictTlsConfig::with_pinned_spki_sha256(spki), "pin tls");
    let lan_addr = SocketAddr::new(lan_ip, lan_port);

    let make_client = |token: String| -> ControlClient {
        let tr: Arc<dyn NetTransport> = Arc::new(harness.transport(
            CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "wg0",
            empty_tls(),
        ));
        ControlClient::for_lan_https(tr, lan_addr, "10.88.0.2", tls.clone())
            .with_bearer_token(token)
    };

    let ui_client = make_client(ui_cred.raw_token);
    let admin_client = make_client(admin_cred.raw_token);

    // 1. Initial GET /api/v1/status: `sandbox_tiers` omitted when None, `bound_interface` visible to DesktopUi.
    let initial_status: StatusResponse = must(ui_client.status().await, "DesktopUi initial status");
    assert!(initial_status.sandbox_tiers.is_none());
    assert!(!initial_status.respawn_required);
    assert_eq!(
        initial_status
            .privacy_health
            .as_ref()
            .and_then(|p| p.bound_interface.as_deref()),
        Some("wg0")
    );

    // 2. Sandbox diagnostics configured on runtime surface in GET /api/v1/status.
    server
        .runtime()
        .set_sandbox_diagnostics(Some(SandboxDiagnosticsView {
            engine: Some(RoleSandboxStatus {
                tier: "enforced".to_owned(),
                landlock_abi: Some(5),
                seccomp_mode: Some("denylist".to_owned()),
                job_object_applied: false,
                mitigations_applied: false,
                restricted_token_or_lpac: false,
                seatbelt_applied: false,
                wfp_active_vpn_luid: None,
                detail: "landlock_abi=5; seccomp=denylist".to_owned(),
            }),
            parser_worker: Some(RoleSandboxStatus {
                tier: "enforced".to_owned(),
                landlock_abi: Some(5),
                seccomp_mode: Some("allowlist".to_owned()),
                job_object_applied: true,
                mitigations_applied: true,
                restricted_token_or_lpac: true,
                seatbelt_applied: false,
                wfp_active_vpn_luid: None,
                detail: "parser_worker".to_owned(),
            }),
            exec_launcher: None,
            wfp_helper: None,
        }));
    let diag_status = must(ui_client.status().await, "DesktopUi diagnostics status");
    let tiers = diag_status
        .sandbox_tiers
        .as_ref()
        .unwrap_or_else(|| panic!("expected sandbox_tiers in StatusResponse"));
    assert_eq!(
        tiers.engine.as_ref().map(|e| e.tier.as_str()),
        Some("enforced")
    );
    assert_eq!(
        tiers
            .parser_worker
            .as_ref()
            .and_then(|p| p.seccomp_mode.as_deref()),
        Some("allowlist")
    );

    // 3. Denied admin/escalation surfaces for DesktopUi -> 403 ForbiddenScope { required: Admin }.
    let hooks_resp = must(
        ui_client
            .request_json(
                "PUT",
                "/api/v1/admin/hooks",
                &AdminHooksUpdateRequest {
                    external_hook_program: Some("/usr/bin/env".to_owned()),
                    ..AdminHooksUpdateRequest::default()
                },
            )
            .await,
        "PUT /api/v1/admin/hooks",
    );
    assert_forbidden_admin(
        hooks_resp.status,
        &hooks_resp.body,
        "PUT /api/v1/admin/hooks",
    );

    let auto_hooks_resp = must(
        ui_client
            .request_json(
                "PUT",
                "/api/v1/automation/hooks",
                &vec![ExternalHookConfig {
                    event: HookEvent::TorrentCompleted,
                    program: PathBuf::from("/bin/true"),
                    args: Vec::new(),
                    allow_script_wrappers: false,
                    allow_leading_dash_args: false,
                    timeout_ms: 1_000,
                    env: BTreeMap::new(),
                }],
            )
            .await,
        "PUT /api/v1/automation/hooks",
    );
    assert_forbidden_admin(
        auto_hooks_resp.status,
        &auto_hooks_resp.body,
        "PUT /api/v1/automation/hooks",
    );

    let secrets_get = must(
        ui_client
            .raw_request("GET", "/api/v1/admin/secrets", &[], None)
            .await,
        "GET /api/v1/admin/secrets",
    );
    assert_forbidden_admin(
        secrets_get.status,
        &secrets_get.body,
        "GET /api/v1/admin/secrets",
    );

    let secrets_put = must(
        ui_client
            .raw_request(
                "PUT",
                "/api/v1/admin/secrets",
                &[],
                Some(br#"{"key":"api_k","value":"secret"}"#),
            )
            .await,
        "PUT /api/v1/admin/secrets",
    );
    assert_forbidden_admin(
        secrets_put.status,
        &secrets_put.body,
        "PUT /api/v1/admin/secrets",
    );

    let tokens_get = must(
        ui_client
            .raw_request("GET", "/api/v1/auth/tokens", &[], None)
            .await,
        "GET /api/v1/auth/tokens",
    );
    assert_forbidden_admin(
        tokens_get.status,
        &tokens_get.body,
        "GET /api/v1/auth/tokens",
    );

    let tokens_post = must(
        ui_client
            .raw_request(
                "POST",
                "/api/v1/auth/tokens",
                &[],
                Some(br#"{"scope":"StandardRemote"}"#),
            )
            .await,
        "POST /api/v1/auth/tokens",
    );
    assert_forbidden_admin(
        tokens_post.status,
        &tokens_post.body,
        "POST /api/v1/auth/tokens",
    );

    let pair_admin = must(
        ui_client
            .raw_request(
                "POST",
                "/api/v1/auth/pair-qr",
                &[],
                Some(br#"{"scope":"Admin"}"#),
            )
            .await,
        "POST /api/v1/auth/pair-qr Admin",
    );
    assert_forbidden_admin(pair_admin.status, &pair_admin.body, "pair-qr Admin");

    let pair_dui = must(
        ui_client
            .raw_request(
                "POST",
                "/api/v1/auth/pair-qr",
                &[],
                Some(br#"{"scope":"DesktopUi"}"#),
            )
            .await,
        "POST /api/v1/auth/pair-qr DesktopUi",
    );
    assert_forbidden_admin(pair_dui.status, &pair_dui.body, "pair-qr DesktopUi");

    // Non-Admin QR scopes succeed for DesktopUi.
    let qr_remote = must(
        ui_client
            .create_pair_qr(Some(RbacScope::StandardRemote))
            .await,
        "DesktopUi mint StandardRemote QR",
    );
    assert_eq!(qr_remote.scope, RbacScope::StandardRemote);

    let shutdown_resp = must(
        ui_client
            .raw_request("POST", "/api/v1/admin/shutdown", &[], Some(b"{}"))
            .await,
        "POST /api/v1/admin/shutdown",
    );
    assert_forbidden_admin(
        shutdown_resp.status,
        &shutdown_resp.body,
        "POST /api/v1/admin/shutdown",
    );

    // 4. Save-root confinement enforced for DesktopUi across torrents, admin/network, and categories.
    let t_b64 = build_v1_torrent_base64("confined.bin", 0x33);
    let out_add_resp = must(
        ui_client
            .request_json(
                "POST",
                "/api/v1/torrents",
                &AddTorrentRequest {
                    id: None,
                    magnet: None,
                    torrent_base64: Some(t_b64.clone()),
                    save_path: "/outside/escape".to_owned(),
                    sequential: Some(false),
                    paused: Some(true),
                    pause_on_metadata: None,
                    initial_peers: Vec::new(),
                },
            )
            .await,
        "POST /api/v1/torrents outside root",
    );
    assert_forbidden_admin(out_add_resp.status, &out_add_resp.body, "add outside root");

    let trav_add_resp = must(
        ui_client
            .request_json(
                "POST",
                "/api/v1/torrents",
                &AddTorrentRequest {
                    id: None,
                    magnet: None,
                    torrent_base64: Some(t_b64.clone()),
                    save_path: "/approved/../outside".to_owned(),
                    sequential: Some(false),
                    paused: Some(true),
                    pause_on_metadata: None,
                    initial_peers: Vec::new(),
                },
            )
            .await,
        "POST /api/v1/torrents traversal",
    );
    assert!(matches!(trav_add_resp.status, 400 | 403));

    let out_net_resp = must(
        ui_client
            .request_json(
                "PUT",
                "/api/v1/admin/network",
                &AdminNetworkUpdateRequest {
                    default_save_path: Some("/outside/default".to_owned()),
                    ..AdminNetworkUpdateRequest::default()
                },
            )
            .await,
        "PUT /api/v1/admin/network default_save_path",
    );
    assert_forbidden_admin(
        out_net_resp.status,
        &out_net_resp.body,
        "network default_save_path",
    );

    let out_stage_resp = must(
        ui_client
            .request_json(
                "PUT",
                "/api/v1/admin/network",
                &AdminNetworkUpdateRequest {
                    staging_dir: Some("/outside/stage".to_owned()),
                    ..AdminNetworkUpdateRequest::default()
                },
            )
            .await,
        "PUT /api/v1/admin/network staging_dir",
    );
    assert_forbidden_admin(
        out_stage_resp.status,
        &out_stage_resp.body,
        "network staging_dir",
    );

    let out_roots_resp = must(
        ui_client
            .request_json(
                "PUT",
                "/api/v1/admin/network",
                &AdminNetworkUpdateRequest {
                    approved_save_roots: Some(vec!["/outside".to_owned()]),
                    ..AdminNetworkUpdateRequest::default()
                },
            )
            .await,
        "PUT /api/v1/admin/network approved_save_roots",
    );
    assert_forbidden_admin(
        out_roots_resp.status,
        &out_roots_resp.body,
        "network approved_save_roots",
    );

    let cat_err_resp = must(
        ui_client
            .request_json(
                "PUT",
                "/api/v1/automation/categories",
                &vec![CategoryConfig {
                    name: "movies".to_owned(),
                    save_path: "/outside/movies".to_owned(),
                    temp_path: None,
                }],
            )
            .await,
        "PUT /api/v1/automation/categories out-of-root",
    );
    assert_forbidden_admin(
        cat_err_resp.status,
        &cat_err_resp.body,
        "categories out-of-root",
    );
    assert!(
        server.runtime().automation().list_categories().is_empty(),
        "rejected category PUT must leave categories unchanged"
    );

    // 5. Allowed DesktopUi operations inside `/approved` succeed, including delete_files=true.
    let cat_ok_resp = must(
        ui_client
            .request_json(
                "PUT",
                "/api/v1/automation/categories",
                &vec![CategoryConfig {
                    name: "linux".to_owned(),
                    save_path: "/approved/linux".to_owned(),
                    temp_path: None,
                }],
            )
            .await,
        "PUT /api/v1/automation/categories approved",
    );
    assert_eq!(cat_ok_resp.status, 200);

    let ok_net_resp = must(
        ui_client
            .request_json(
                "PUT",
                "/api/v1/admin/network",
                &AdminNetworkUpdateRequest {
                    default_save_path: Some("/approved/downloads".to_owned()),
                    staging_dir: Some("/approved/staging".to_owned()),
                    ..AdminNetworkUpdateRequest::default()
                },
            )
            .await,
        "DesktopUi in-root network update",
    );
    let ok_net: AdminNetworkUpdateResponse = must(ok_net_resp.json(), "decode net resp");
    assert!(!ok_net.respawn_required);

    let added = must(
        ui_client
            .add_torrent(&AddTorrentRequest {
                id: None,
                magnet: None,
                torrent_base64: Some(t_b64),
                save_path: "/approved/tv".to_owned(),
                sequential: Some(false),
                paused: Some(true),
                pause_on_metadata: None,
                initial_peers: Vec::new(),
            })
            .await,
        "DesktopUi add inside approved root",
    );
    must(
        ui_client.remove_torrent(added.id, true).await,
        "DesktopUi remove_torrent delete_files=true",
    );

    // 6. Admin updating approved_save_roots flips `respawn_required = true` in both responses.
    let admin_net_resp = must(
        admin_client
            .request_json(
                "PUT",
                "/api/v1/admin/network",
                &AdminNetworkUpdateRequest {
                    approved_save_roots: Some(vec!["/approved".to_owned(), "/outside".to_owned()]),
                    ..AdminNetworkUpdateRequest::default()
                },
            )
            .await,
        "Admin update approved_save_roots",
    );
    let admin_net: AdminNetworkUpdateResponse =
        must(admin_net_resp.json(), "decode admin net resp");
    assert!(admin_net.respawn_required);

    let after_status = must(ui_client.status().await, "status after roots update");
    assert!(after_status.respawn_required);

    server.shutdown().await;
    let _ = session.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
