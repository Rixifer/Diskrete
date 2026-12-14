//! Integration tests for `bt-api` automation endpoints, RBAC, and pre-start disk-space checks.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_api::{
    AddTorrentRequest, AddTorrentResponse, AuthStore, ControlClient, ControlPlaneServer,
    ControlServerConfig, LanHttpsConfig, RateLimitConfig, RbacScope, SecurityConfig,
};
use bt_bencode::BencodeValue;
use bt_core::{
    CategoryConfig, DiskSpacePolicy, SessionConfig, SessionHandle, SessionOptions,
    SessionSupervisor, SimDiskSpaceProbe, SwarmDisk,
};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_net::{
    CompartmentPolicy, DnsPolicy, InterfaceIndex, NetTransport, SimNetHarness, StrictTlsConfig,
};
use bt_sim::{Clock, SimClock, SimDisk, SimDiskConfig, VirtualStorage};
use bt_state::EphemeralStateStore;
use bt_sys::ipc::LocalIpcEndpoint;
use bt_sys::net::OsInterfaceInfo;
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

/// macOS caps `sockaddr_un.sun_path` at 104 bytes and its CI runner `$TMPDIR` is ~49 bytes long,
/// so `<TMPDIR>/<dir_name>/diskreted.sock` must stay under 100 bytes.
#[cfg(unix)]
fn assert_ipc_socket_path_fits(dir_name: &str) {
    const MACOS_CI_TMPDIR_LEN: usize = 49;
    let projected = MACOS_CI_TMPDIR_LEN
        .saturating_add("/".len())
        .saturating_add(dir_name.len())
        .saturating_add("/diskreted.sock".len());
    assert!(
        projected < 100,
        "IPC socket path under a {MACOS_CI_TMPDIR_LEN}-byte temp root would be {projected} bytes \
         (>= 100) for temp dir '{dir_name}'"
    );
}

fn make_temp_ipc(tag: &str) -> (PathBuf, LocalIpcEndpoint) {
    let mut raw = [0_u8; 4];
    must(getrandom::fill(&mut raw), "temp dir nonce");
    let id = u32::from_le_bytes(raw);
    let dir_name = format!("bt-s12-{tag}-{id:08x}");
    #[cfg(unix)]
    assert_ipc_socket_path_fits(&dir_name);
    let dir = std::env::temp_dir().join(dir_name);
    must(std::fs::create_dir_all(&dir), "mkdir tmp");
    let ep = LocalIpcEndpoint::from_data_dir(&dir);
    (dir, ep)
}

fn build_v1_torrent_base64(name: &str, seed_byte: u8, payload_len: usize) -> String {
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
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        iface,
        empty_tls(),
    ));
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), seed);
    sim_disk.set_mounted("/approved", true);
    sim_disk.set_mounted("/full", true);
    sim_disk.set_mounted("/forbidden", true);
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
            swarm_shards: 4,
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

#[tokio::test]
async fn pre_start_disk_space_check_rejects_507_on_add_and_resume() {
    let (tmp_dir, ipc) = make_temp_ipc("diskspace");
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0xD15C_A001);
    let session = spawn_sim_session(
        &harness,
        &clock,
        "lan0",
        IpAddr::V4(Ipv4Addr::new(192, 168, 10, 20)),
        0xD15C_A002,
    )
    .await;

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let cfg = ControlServerConfig {
        local_ipc: ipc.clone(),
        security: SecurityConfig {
            approved_save_roots: vec![PathBuf::from("/approved"), PathBuf::from("/full")],
            ..SecurityConfig::default()
        },
        lan_https: None,
        lan_listener_override: None,
        snapshot_tick_ms: 50,
    };

    let server = must(
        ControlPlaneServer::start(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            auth,
            cfg,
        )
        .await,
        "ControlPlaneServer::start",
    );

    let probe = Arc::new(SimDiskSpaceProbe::new(Some(50_000_000)));
    probe.set_available_bytes("/full", 500_000);
    probe.set_available_bytes("/approved", 50_000_000);
    let automation = server.runtime().automation();
    automation.set_disk_probe(Arc::clone(&probe) as Arc<dyn bt_core::DiskSpaceProbe>);
    automation.set_disk_space_policy(DiskSpacePolicy {
        pre_start_space_check: true,
        min_free_space_reserve_bytes: 1_000_000,
    });

    let client = ControlClient::for_local_ipc(ipc);
    let torrent_b64 = build_v1_torrent_base64("disk-check.bin", 0xAB, 32_768);

    // Unpaused add to "/full" must fail closed with HTTP 507 insufficient_disk_space.
    let add_unpaused = AddTorrentRequest {
        id: Some(1),
        torrent_base64: Some(torrent_b64.clone()),
        save_path: "/full".to_owned(),
        paused: Some(false),
        ..AddTorrentRequest::default()
    };
    let add_body = must(serde_json::to_vec(&add_unpaused), "encode add");
    let resp_507 = must(
        client
            .raw_request("POST", "/api/v1/torrents", &[], Some(&add_body))
            .await,
        "POST /api/v1/torrents unpaused",
    );
    assert_eq!(resp_507.status, 507);
    let err_json: serde_json::Value = must(serde_json::from_slice(&resp_507.body), "parse 507");
    assert_eq!(
        err_json.get("code").and_then(|v| v.as_str()),
        Some("insufficient_disk_space")
    );
    assert!(
        session
            .torrent_status(bt_metainfo::TorrentId(1))
            .await
            .is_none()
    );

    // Adding PAUSED succeeds because download has not started yet.
    let add_paused = AddTorrentRequest {
        id: Some(1),
        torrent_base64: Some(torrent_b64),
        save_path: "/full".to_owned(),
        paused: Some(true),
        ..AddTorrentRequest::default()
    };
    let added: AddTorrentResponse = must(client.add_torrent(&add_paused).await, "add paused");
    assert_eq!(added.id, 1);

    // Resuming while /full lacks disk space fails closed with HTTP 507.
    let resume_507 = must(
        client
            .raw_request("POST", "/api/v1/torrents/1/resume", &[], Some(b"{}"))
            .await,
        "POST /api/v1/torrents/1/resume low space",
    );
    assert_eq!(resume_507.status, 507);

    // Once free space rises above remaining + reserve, resume succeeds cleanly.
    probe.set_available_bytes("/full", 10_000_000);
    let resume_ok = must(
        client
            .raw_request("POST", "/api/v1/torrents/1/resume", &[], Some(b"{}"))
            .await,
        "POST /api/v1/torrents/1/resume ok",
    );
    assert_eq!(resume_ok.status, 200);

    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn admin_network_hooks_automation_endpoints_and_rbac_enforcement() {
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 20, 50));
    let client_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 20, 99));
    let (tmp_dir, ipc) = make_temp_ipc("rbac");
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0xA470_BEEF);
    let session = spawn_sim_session(&harness, &clock, "lan0", lan_ip, 0xA470_1234).await;
    harness.add_interface("cli0", vec![client_ip]);

    let sim_lan_t = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    );
    let listener = must(sim_lan_t.listen_tcp(8443).await, "listen lan https");
    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let admin_tok = must(
        auth.mint_credential(RbacScope::Admin, false, None),
        "mint admin",
    );
    let std_tok = must(
        auth.mint_credential(RbacScope::StandardRemote, false, None),
        "mint std",
    );
    let ro_tok = must(
        auth.mint_credential(RbacScope::ReadOnly, false, None),
        "mint ro",
    );

    let lan_v4 = match lan_ip {
        IpAddr::V4(v4) => vec![v4],
        IpAddr::V6(_) => Vec::new(),
    };
    let cfg = ControlServerConfig {
        local_ipc: ipc,
        security: SecurityConfig {
            approved_save_roots: vec![PathBuf::from("/approved")],
            allow_standard_remote_delete_files: false,
            ..SecurityConfig::default()
        },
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
    };

    let server = must(
        ControlPlaneServer::start(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            auth,
            cfg,
        )
        .await,
        "ControlPlaneServer::start",
    );

    let spki = match server.tls_identity() {
        Some(id) => id.spki_sha256,
        None => panic!("expected LAN TLS identity"),
    };
    let tls = must(StrictTlsConfig::with_pinned_spki_sha256(spki), "pin tls");
    let cli_t: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli0",
        empty_tls(),
    ));
    let addr = SocketAddr::new(lan_ip, 8443);

    let admin_client =
        ControlClient::for_lan_https(Arc::clone(&cli_t), addr, lan_ip.to_string(), tls.clone())
            .with_bearer_token(&admin_tok.raw_token);
    let std_client =
        ControlClient::for_lan_https(Arc::clone(&cli_t), addr, lan_ip.to_string(), tls.clone())
            .with_bearer_token(&std_tok.raw_token);
    let ro_client = ControlClient::for_lan_https(cli_t, addr, lan_ip.to_string(), tls)
        .with_bearer_token(&ro_tok.raw_token);

    // Non-admin scopes are denied automation & admin updates with 403 forbidden_scope.
    let ro_cat = must(
        ro_client
            .raw_request("GET", "/api/v1/automation/categories", &[], None)
            .await,
        "ro get categories",
    );
    assert_eq!(ro_cat.status, 403);
    let std_rss = must(
        std_client
            .raw_request("PUT", "/api/v1/automation/rss", &[], Some(b"{}"))
            .await,
        "std put rss",
    );
    assert_eq!(std_rss.status, 403);

    // Admin updates /api/v1/admin/network using UI camelCase fields.
    let net_payload = serde_json::json!({
        "compartmentMode": "vpn_interface",
        "vpnInterfaceName": "wg0",
        "preStartSpaceCheck": true,
        "minFreeSpaceReserveMiB": 256,
        "autoTmmEnabled": true,
        "defaultSavePath": "/approved"
    });
    let net_put = must(
        admin_client
            .raw_request(
                "PUT",
                "/api/v1/admin/network",
                &[],
                Some(&must(serde_json::to_vec(&net_payload), "net json")),
            )
            .await,
        "PUT /api/v1/admin/network",
    );
    assert_eq!(net_put.status, 200);
    let net_get = must(
        admin_client
            .raw_request("GET", "/api/v1/admin/network", &[], None)
            .await,
        "GET /api/v1/admin/network",
    );
    assert_eq!(net_get.status, 200);
    assert_eq!(
        server
            .runtime()
            .automation()
            .disk_space_policy()
            .min_free_space_reserve_bytes,
        256_u64.saturating_mul(1024 * 1024)
    );

    // PUT /api/v1/admin/hooks rejects script wrappers by default and accepts direct binary paths.
    let bad_hook = serde_json::json!({
        "externalHookProgram": "cmd.exe",
        "externalHookArgs": ["%N"],
        "allowScriptWrappers": false
    });
    let bad_hook_resp = must(
        admin_client
            .raw_request(
                "PUT",
                "/api/v1/admin/hooks",
                &[],
                Some(&must(serde_json::to_vec(&bad_hook), "bad hook json")),
            )
            .await,
        "PUT bad hook",
    );
    assert_eq!(bad_hook_resp.status, 400);

    let good_hook = serde_json::json!({
        "hooks": [
            {
                "event": "torrent_completed",
                "program": "/usr/bin/notify-send",
                "args": ["--title", "%N"],
                "allow_script_wrappers": false,
                "timeout_ms": 2000
            }
        ]
    });
    let good_hook_resp = must(
        admin_client
            .raw_request(
                "PUT",
                "/api/v1/automation/hooks",
                &[],
                Some(&must(serde_json::to_vec(&good_hook), "good hook json")),
            )
            .await,
        "PUT /api/v1/automation/hooks",
    );
    assert_eq!(good_hook_resp.status, 200);
    assert_eq!(server.runtime().automation().list_hooks().len(), 1);

    // Configure category inside /approved, add paused torrent, update metadata with Auto-TMM relocation.
    let cats_put = must(
        admin_client
            .raw_request(
                "PUT",
                "/api/v1/automation/categories",
                &[],
                Some(&must(
                    serde_json::to_vec(&vec![CategoryConfig {
                        name: "movies".to_owned(),
                        save_path: "/approved/movies".to_owned(),
                        temp_path: None,
                    }]),
                    "cats json",
                )),
            )
            .await,
        "PUT categories",
    );
    assert_eq!(cats_put.status, 200);

    let add_req = AddTorrentRequest {
        id: Some(7),
        torrent_base64: Some(build_v1_torrent_base64("cat-move.bin", 0x55, 16_384)),
        save_path: "/approved".to_owned(),
        paused: Some(true),
        ..AddTorrentRequest::default()
    };
    let _ = must(admin_client.add_torrent(&add_req).await, "add torrent 7");

    let meta_body = serde_json::json!({
        "category": "movies",
        "tags": ["4k", "hdr"],
        "auto_tmm": true
    });
    let meta_resp = must(
        std_client
            .raw_request(
                "POST",
                "/api/v1/torrents/7/metadata",
                &[],
                Some(&must(serde_json::to_vec(&meta_body), "meta json")),
            )
            .await,
        "POST /api/v1/torrents/7/metadata",
    );
    assert_eq!(meta_resp.status, 200);
    let meta_json: serde_json::Value = must(serde_json::from_slice(&meta_resp.body), "meta resp");
    assert_eq!(
        meta_json.get("relocated_to").and_then(|v| v.as_str()),
        Some("/approved/movies")
    );

    // StandardRemote manual_save_path escape to /forbidden must be rejected (403 ForbiddenScope).
    let escape_body = serde_json::json!({
        "auto_tmm": false,
        "manual_save_path": "/forbidden"
    });
    let escape_resp = must(
        std_client
            .raw_request(
                "POST",
                "/api/v1/torrents/7/metadata",
                &[],
                Some(&must(serde_json::to_vec(&escape_body), "escape json")),
            )
            .await,
        "POST /api/v1/torrents/7/metadata escape",
    );
    assert_eq!(escape_resp.status, 403);
    let kept = server
        .runtime()
        .automation()
        .torrent_metadata(bt_metainfo::TorrentId(7));
    assert_eq!(
        kept.as_ref().and_then(|m| m.effective_save_path.as_deref()),
        Some("/approved/movies")
    );

    // Toggle Alt-Speed scheduler through /api/v1/automation/schedule.
    let sched_put = must(
        admin_client
            .raw_request(
                "PUT",
                "/api/v1/automation/schedule",
                &[],
                Some(br#"{"toggle_manual_override":true,"week_minute":15}"#),
            )
            .await,
        "PUT schedule toggle",
    );
    assert_eq!(sched_put.status, 200);
    assert_eq!(
        server.runtime().automation().scheduler().manual_override,
        Some(true)
    );

    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn inspect_and_scan_endpoints_compute_sha256_detect_magic_mismatch_and_enforce_rbac() {
    let (tmp_dir, ipc) = make_temp_ipc("inspect-scan");
    let approved_dir = tmp_dir.join("downloads");
    must(std::fs::create_dir_all(&approved_dir), "mkdir approved");
    let save_dir_str = approved_dir.to_string_lossy().into_owned();
    let sample_file = approved_dir.join("movie-preview.mkv");
    must(
        std::fs::write(&sample_file, b"MZ\x90\x00not-actually-mkv"),
        "write sample file",
    );

    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 21, 50));
    let client_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 21, 99));
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x115E_C701);
    let session = spawn_sim_session(&harness, &clock, "lan0", lan_ip, 44).await;
    harness.add_interface("cli0", vec![client_ip]);

    let sim_lan_t = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    );
    let listener = must(sim_lan_t.listen_tcp(8443).await, "listen lan https");
    let clock_dyn: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
    let auth = Arc::new(AuthStore::new(clock_dyn, RateLimitConfig::default()));
    let admin_tok = must(
        auth.mint_credential(RbacScope::Admin, false, None),
        "mint admin",
    );
    let std_tok = must(
        auth.mint_credential(RbacScope::StandardRemote, false, None),
        "mint std",
    );
    let ro_tok = must(
        auth.mint_credential(RbacScope::ReadOnly, false, None),
        "mint ro",
    );
    let stream_tok = must(
        auth.mint_credential(RbacScope::StreamOnly, false, None),
        "mint stream",
    );

    let cfg = ControlServerConfig {
        local_ipc: ipc,
        security: SecurityConfig {
            approved_save_roots: vec![approved_dir.clone()],
            ..SecurityConfig::default()
        },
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
                ipv4_addrs: vec![Ipv4Addr::new(192, 168, 21, 50)],
                ipv6_addrs: Vec::new(),
                dns_servers: Vec::new(),
                os_luid: None,
                os_guid: None,
            }]),
            tls_identity: None,
        }),
        lan_listener_override: Some(listener),
        snapshot_tick_ms: 50,
    };

    let server = must(
        ControlPlaneServer::start(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            auth,
            cfg,
        )
        .await,
        "start server",
    );

    let spki = match server.tls_identity() {
        Some(id) => id.spki_sha256,
        None => panic!("expected LAN TLS identity"),
    };
    let tls = must(StrictTlsConfig::with_pinned_spki_sha256(spki), "pin tls");
    let cli_t: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli0",
        empty_tls(),
    ));
    let addr = SocketAddr::new(lan_ip, 8443);

    let admin_client =
        ControlClient::for_lan_https(Arc::clone(&cli_t), addr, lan_ip.to_string(), tls.clone())
            .with_bearer_token(&admin_tok.raw_token);
    let std_client =
        ControlClient::for_lan_https(Arc::clone(&cli_t), addr, lan_ip.to_string(), tls.clone())
            .with_bearer_token(&std_tok.raw_token);
    let ro_client =
        ControlClient::for_lan_https(Arc::clone(&cli_t), addr, lan_ip.to_string(), tls.clone())
            .with_bearer_token(&ro_tok.raw_token);
    let stream_client = ControlClient::for_lan_https(cli_t, addr, lan_ip.to_string(), tls)
        .with_bearer_token(&stream_tok.raw_token);

    let add_req = AddTorrentRequest {
        id: Some(9),
        torrent_base64: Some(build_v1_torrent_base64("movie-preview.mkv", 0x33, 16_384)),
        save_path: save_dir_str,
        paused: Some(true),
        ..AddTorrentRequest::default()
    };
    let _ = must(admin_client.add_torrent(&add_req).await, "add torrent 9");

    // GET /api/v1/admin/network includes local_scanner capability metadata.
    let net_resp = must(
        admin_client
            .raw_request("GET", "/api/v1/admin/network", &[], None)
            .await,
        "GET admin/network",
    );
    assert_eq!(net_resp.status, 200);
    let net_json: serde_json::Value = must(serde_json::from_slice(&net_resp.body), "net json");
    assert!(net_json.get("local_scanner").is_some());

    // StandardRemote can inspect local file SHA-256 + magic-byte mismatch.
    let inspect_resp = must(
        std_client
            .raw_request("POST", "/api/v1/torrents/9/inspect/0", &[], Some(b"{}"))
            .await,
        "POST inspect",
    );
    assert_eq!(inspect_resp.status, 200);
    let inspect_json: serde_json::Value =
        must(serde_json::from_slice(&inspect_resp.body), "inspect json");
    assert_eq!(
        inspect_json.get("exists").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert!(
        inspect_json
            .get("sha256_hex")
            .and_then(|v| v.as_str())
            .is_some_and(|h| h.len() == 64)
    );
    assert!(
        inspect_json
            .get("magic_mismatch_warning")
            .and_then(|v| v.as_str())
            .is_some_and(|w| w.contains("Windows PE Executable"))
    );

    // ReadOnly is denied both /inspect and /scan (403 Forbidden).
    let ro_inspect = must(
        ro_client
            .raw_request("POST", "/api/v1/torrents/9/inspect/0", &[], Some(b"{}"))
            .await,
        "RO inspect",
    );
    assert_eq!(ro_inspect.status, 403);
    let ro_scan = must(
        ro_client
            .raw_request("POST", "/api/v1/torrents/9/scan/0", &[], Some(b"{}"))
            .await,
        "RO scan",
    );
    assert_eq!(ro_scan.status, 403);

    let std_scan = must(
        std_client
            .raw_request("POST", "/api/v1/torrents/9/scan/0", &[], Some(b"{}"))
            .await,
        "StandardRemote scan",
    );
    assert_eq!(std_scan.status, 403);

    // StreamOnly is denied both /inspect and /scan (403 Forbidden).
    let stream_inspect = must(
        stream_client
            .raw_request("POST", "/api/v1/torrents/9/inspect/0", &[], Some(b"{}"))
            .await,
        "StreamOnly inspect",
    );
    assert_eq!(stream_inspect.status, 403);
    let stream_scan = must(
        stream_client
            .raw_request("POST", "/api/v1/torrents/9/scan/0", &[], Some(b"{}"))
            .await,
        "StreamOnly scan",
    );
    assert_eq!(stream_scan.status, 403);

    // Immediate repeat /inspect from same StandardRemote token triggers per-token cooldown (429).
    let cooldown_inspect = must(
        std_client
            .raw_request("POST", "/api/v1/torrents/9/inspect/0", &[], Some(b"{}"))
            .await,
        "cooldown inspect",
    );
    assert_eq!(cooldown_inspect.status, 429);

    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn status_health_files_select_quarantine_and_network_settings() {
    let (tmp_dir, ipc) = make_temp_ipc("status-health-net");
    let dl_dir = tmp_dir.join("downloads");
    let stage_dir = tmp_dir.join("staging");
    must(std::fs::create_dir_all(&dl_dir), "mkdir dl");
    must(std::fs::create_dir_all(&stage_dir), "mkdir staging");

    let lan_v4 = Ipv4Addr::new(192, 168, 22, 50);
    let lan_ip = IpAddr::V4(lan_v4);
    let client_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 22, 99));
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x2255_1234);
    let session = spawn_sim_session(&harness, &clock, "lan0", lan_ip, 55).await;
    harness.add_interface("cli0", vec![client_ip]);

    let sim_lan_t = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    );
    let listener = must(sim_lan_t.listen_tcp(8443).await, "listen lan https");
    let clock_dyn: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
    let auth = Arc::new(AuthStore::new(clock_dyn, RateLimitConfig::default()));
    let admin_tok = must(
        auth.mint_credential(RbacScope::Admin, false, None),
        "mint admin",
    );

    let cfg = ControlServerConfig {
        local_ipc: ipc,
        security: SecurityConfig {
            approved_save_roots: vec![dl_dir.clone(), stage_dir.clone()],
            ..SecurityConfig::default()
        },
        lan_https: Some(LanHttpsConfig {
            bind_ip: lan_ip,
            bind_port: 8443,
            mdns_hostname: None,
            compartment_policy: CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            os_interfaces: None,
            tls_identity: None,
        }),
        lan_listener_override: Some(listener),
        snapshot_tick_ms: 50,
    };
    let server = must(
        ControlPlaneServer::start(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            auth,
            cfg,
        )
        .await,
        "start server",
    );
    let spki = match server.tls_identity() {
        Some(id) => id.spki_sha256,
        None => panic!("expected LAN TLS identity"),
    };
    let tls = must(StrictTlsConfig::with_pinned_spki_sha256(spki), "pin tls");
    let cli_t: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli0",
        empty_tls(),
    ));
    let client = ControlClient::for_lan_https(
        cli_t,
        SocketAddr::new(lan_ip, 8443),
        lan_ip.to_string(),
        tls,
    )
    .with_bearer_token(&admin_tok.raw_token);

    // 1. GET /api/v1/status includes live privacy_health watchdog snapshot.
    let status = must(client.status().await, "GET /api/v1/status");
    let health = status
        .privacy_health
        .unwrap_or_else(|| panic!("privacy_health must be populated on /status"));
    assert_eq!(health.compartment_mode, "clearnet");
    assert!(health.compartment_ready);
    assert!(!health.vpn_nat_pmp_enabled);

    // 2. PUT /api/v1/admin/network accepts stagingDir, vpnNatPmpEnabled, vpnNatPmpGateway and validates IP.
    let bad_gw = must(
        client
            .raw_request(
                "PUT",
                "/api/v1/admin/network",
                &[],
                Some(br#"{"vpnNatPmpGateway":"not-an-ip"}"#),
            )
            .await,
        "bad gateway PUT",
    );
    assert_eq!(bad_gw.status, 400);

    let net_put_body = serde_json::json!({
        "stagingDir": stage_dir.to_string_lossy().into_owned(),
        "vpnNatPmpEnabled": true,
        "vpnNatPmpGateway": "10.2.0.1"
    });
    let net_put_bytes = must(serde_json::to_vec(&net_put_body), "serialize net put");
    let net_put = must(
        client
            .raw_request("PUT", "/api/v1/admin/network", &[], Some(&net_put_bytes))
            .await,
        "good network PUT",
    );
    assert_eq!(net_put.status, 200);
    let net_json: serde_json::Value = must(serde_json::from_slice(&net_put.body), "net json");
    assert_eq!(
        net_json.get("restart_required").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        net_json
            .pointer("/network/vpn_nat_pmp_enabled")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        net_json
            .pointer("/network/vpn_nat_pmp_gateway")
            .and_then(|v| v.as_str()),
        Some("10.2.0.1")
    );

    // 3. Add a valid 1-file torrent, verify /files/select and /quarantine/release routes succeed.
    let add_req = AddTorrentRequest {
        id: Some(42),
        torrent_base64: Some(build_v1_torrent_base64("preview_pkg.bin", 0x5A, 16_384)),
        save_path: dl_dir.to_string_lossy().into_owned(),
        paused: Some(true),
        ..AddTorrentRequest::default()
    };
    let _ = must(client.add_torrent(&add_req).await, "add torrent 42");

    let sel_resp = must(
        client
            .raw_request(
                "POST",
                "/api/v1/torrents/42/files/select",
                &[],
                Some(br#"{"selectedIndices":[0],"resume":true}"#),
            )
            .await,
        "POST files/select",
    );
    assert_eq!(sel_resp.status, 200);

    let rel_resp = must(
        client
            .raw_request(
                "POST",
                "/api/v1/torrents/42/quarantine/release",
                &[],
                Some(b"{}"),
            )
            .await,
        "POST quarantine/release",
    );
    assert_eq!(rel_resp.status, 200);

    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn torrent_files_safety_classification_and_diagnostics_redaction_hold() {
    let (tmp_dir, ipc) = make_temp_ipc("diag-sec");
    let dl_dir = tmp_dir.join("downloads");
    must(std::fs::create_dir_all(&dl_dir), "mkdir dl");

    let lan_v4 = Ipv4Addr::new(192, 168, 22, 50);
    let lan_ip = IpAddr::V4(lan_v4);
    let cli_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 22, 80));
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0xD1A6_0001);
    let session = spawn_sim_session(&harness, &clock, "lan0", lan_ip, 55).await;
    harness.add_interface("cli0", vec![cli_ip]);

    let sim_lan_t = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    );
    let lan_listener = must(sim_lan_t.listen_tcp(8443).await, "listen tcp 8443");
    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let admin_tok = must(
        auth.mint_credential(RbacScope::Admin, false, None),
        "mint admin",
    );
    let desktop_tok = must(
        auth.mint_credential(RbacScope::DesktopUi, false, None),
        "mint desktop_ui",
    );
    let std_tok = must(
        auth.mint_credential(RbacScope::StandardRemote, false, None),
        "mint standard",
    );
    let ro_tok = must(
        auth.mint_credential(RbacScope::ReadOnly, false, None),
        "mint readonly",
    );

    let server = must(
        ControlPlaneServer::start(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            auth,
            ControlServerConfig {
                local_ipc: ipc,
                security: SecurityConfig {
                    approved_save_roots: vec![dl_dir.clone()],
                    ..SecurityConfig::default()
                },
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
                        ipv4_addrs: vec![lan_v4],
                        ipv6_addrs: Vec::new(),
                        dns_servers: Vec::new(),
                        os_luid: None,
                        os_guid: None,
                    }]),
                    tls_identity: None,
                }),
                lan_listener_override: Some(lan_listener),
                snapshot_tick_ms: 50,
            },
        )
        .await,
        "start server",
    );
    server.runtime().set_diagnostics_log_tail(Some(Arc::new(|| {
        vec![
            "100 [api] Authorization: Bearer leaked_bearer_xyz fail".to_owned(),
            "200 [core] tracker https://tracker.priv/announce?passkey=supersecret999 err"
                .to_owned(),
            "300 [core] added id=99 ok".to_owned(),
        ]
    })));

    let spki = match server.tls_identity() {
        Some(id) => id.spki_sha256,
        None => panic!("expected LAN TLS identity"),
    };
    let tls = must(StrictTlsConfig::with_pinned_spki_sha256(spki), "pin tls");
    let cli_t: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli0",
        empty_tls(),
    ));
    let make_client = |tok: &str| {
        ControlClient::for_lan_https(
            Arc::clone(&cli_t),
            SocketAddr::new(lan_ip, 8443),
            lan_ip.to_string(),
            tls.clone(),
        )
        .with_bearer_token(tok)
    };
    let admin_client = make_client(&admin_tok.raw_token);
    let desktop_client = make_client(&desktop_tok.raw_token);
    let std_client = make_client(&std_tok.raw_token);
    let ro_client = make_client(&ro_tok.raw_token);

    // Multi-file torrent: 1 MiB video + double-extension exe + BiDi spoof batch script.
    let movie_len = 1_048_576_i64;
    let exe_len = 4096_i64;
    let bat_len = 2048_i64;
    let total_len = usize::try_from(movie_len + exe_len + bat_len).unwrap_or(0);
    let data = vec![0x33_u8; total_len];
    let mut pieces = Vec::new();
    for ch in data.chunks(16_384) {
        let d: [u8; 20] = Sha1::digest(ch).into();
        pieces.extend_from_slice(&d);
    }
    let files_list = BencodeValue::List(vec![
        BencodeValue::Dict(BTreeMap::from([
            (b"length".to_vec(), BencodeValue::Int(movie_len)),
            (
                b"path".to_vec(),
                BencodeValue::List(vec![BencodeValue::Bytes(b"Movie.mkv".to_vec())]),
            ),
        ])),
        BencodeValue::Dict(BTreeMap::from([
            (b"length".to_vec(), BencodeValue::Int(exe_len)),
            (
                b"path".to_vec(),
                BencodeValue::List(vec![BencodeValue::Bytes(b"Promo.mkv.exe".to_vec())]),
            ),
        ])),
        BencodeValue::Dict(BTreeMap::from([
            (b"length".to_vec(), BencodeValue::Int(bat_len)),
            (
                b"path".to_vec(),
                BencodeValue::List(vec![BencodeValue::Bytes(
                    "Subs\u{202E}txt.bat".as_bytes().to_vec(),
                )]),
            ),
        ])),
    ]);
    let info = BTreeMap::from([
        (b"files".to_vec(), files_list),
        (
            b"name".to_vec(),
            BencodeValue::Bytes(b"SecretTorrentTitle2026".to_vec()),
        ),
        (b"piece length".to_vec(), BencodeValue::Int(16_384)),
        (b"pieces".to_vec(), BencodeValue::Bytes(pieces)),
    ]);
    let root = BencodeValue::Dict(BTreeMap::from([(
        b"info".to_vec(),
        BencodeValue::Dict(info),
    )]));
    let b64 = STANDARD.encode(bt_bencode::encode_value(&root));

    let _ = must(
        admin_client
            .add_torrent(&AddTorrentRequest {
                id: Some(99),
                torrent_base64: Some(b64),
                save_path: dl_dir.to_string_lossy().into_owned(),
                paused: Some(true),
                ..AddTorrentRequest::default()
            })
            .await,
        "add multi-file safety torrent",
    );

    let files_resp = must(admin_client.torrent_files(99).await, "GET /files");
    assert_eq!(
        files_resp.safety_profile,
        Some(bt_core::TorrentSafetyProfile::Media)
    );
    assert_eq!(files_resp.files.len(), 3);
    let movie_safety = files_resp
        .files
        .first()
        .and_then(|f| f.safety.as_ref())
        .unwrap_or_else(|| panic!("missing safety on file 0"));
    assert!(!movie_safety.is_flagged);
    assert!(movie_safety.default_selected);

    let exe_safety = files_resp
        .files
        .get(1)
        .and_then(|f| f.safety.as_ref())
        .unwrap_or_else(|| panic!("missing safety on file 1"));
    assert!(exe_safety.is_flagged);
    assert!(exe_safety.has_double_extension_spoof);
    assert_eq!(exe_safety.risk_level, bt_core::FilenameRiskLevel::HighRisk);
    assert!(!exe_safety.default_selected);

    let bidi_safety = files_resp
        .files
        .get(2)
        .and_then(|f| f.safety.as_ref())
        .unwrap_or_else(|| panic!("missing safety on file 2"));
    assert!(bidi_safety.is_flagged);
    assert!(bidi_safety.has_dangerous_extension);
    assert_eq!(bidi_safety.matched_extension.as_deref(), Some(".bat"));
    assert!(!bidi_safety.safe_display_name.contains('\u{202E}'));
    assert_eq!(bidi_safety.risk_level, bt_core::FilenameRiskLevel::HighRisk);
    assert!(!bidi_safety.default_selected);

    // RBAC + redaction check for GET /api/v1/diagnostics.
    assert_eq!(
        must(
            std_client
                .raw_request("GET", "/api/v1/diagnostics", &[], None)
                .await,
            "std diagnostics",
        )
        .status,
        403
    );
    assert_eq!(
        must(
            ro_client
                .raw_request("GET", "/api/v1/diagnostics", &[], None)
                .await,
            "ro diagnostics",
        )
        .status,
        403
    );

    let desktop_diag = must(
        desktop_client
            .raw_request("GET", "/api/v1/diagnostics", &[], None)
            .await,
        "desktop diagnostics",
    );
    assert_eq!(desktop_diag.status, 200);
    let bundle_text = String::from_utf8_lossy(&desktop_diag.body);
    assert!(!bundle_text.contains("leaked_bearer_xyz"));
    assert!(!bundle_text.contains("supersecret999"));
    assert!(!bundle_text.contains("SecretTorrentTitle2026"));
    let bundle: bt_api::DiagnosticsBundle = must(desktop_diag.json(), "decode DiagnosticsBundle");
    assert_eq!(bundle.schema_version, 1);
    assert_eq!(bundle.stats.total_torrents, 1);
    assert_eq!(bundle.recent_log_lines.len(), 3);
    assert!(!bundle.debug_mode_enabled);

    // RBAC check for debug logs endpoints (ReadOnly/StandardRemote forbidden, DesktopUi/Admin allowed).
    assert_eq!(
        must(
            std_client
                .raw_request("GET", "/api/v1/diagnostics/logs?limit=10", &[], None)
                .await,
            "std logs",
        )
        .status,
        403
    );
    assert_eq!(
        must(
            ro_client
                .raw_request(
                    "PUT",
                    "/api/v1/diagnostics/debug-mode",
                    &[],
                    Some(br#"{"enabled":true}"#)
                )
                .await,
            "ro debug toggle",
        )
        .status,
        403
    );
    let logs_resp = must(
        desktop_client
            .raw_request("GET", "/api/v1/diagnostics/logs?limit=2", &[], None)
            .await,
        "desktop diagnostics logs",
    );
    assert_eq!(logs_resp.status, 200);
    let logs_view: bt_api::DebugLogStatusView = must(logs_resp.json(), "decode DebugLogStatusView");
    assert!(!logs_view.enabled);
    assert_eq!(logs_view.lines.len(), 2);

    // Register a mock DebugLogService and test PUT /api/v1/diagnostics/debug-mode + clear.
    struct MockDebugService {
        enabled: std::sync::atomic::AtomicBool,
        lines: parking_lot::Mutex<Vec<String>>,
    }
    impl bt_api::DebugLogService for MockDebugService {
        fn is_enabled(&self) -> bool {
            self.enabled.load(std::sync::atomic::Ordering::Acquire)
        }
        fn status_and_tail(
            &self,
            max_lines: usize,
        ) -> bt_sim::BoxFuture<'_, Result<bt_api::DebugLogStatusView, bt_api::ControlError>>
        {
            let enabled = self.is_enabled();
            let lines: Vec<String> = self
                .lines
                .lock()
                .iter()
                .rev()
                .take(max_lines)
                .cloned()
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            Box::pin(async move {
                Ok(bt_api::DebugLogStatusView {
                    enabled,
                    log_path: "/tmp/diskrete-debug.log".to_owned(),
                    log_dir: "/tmp".to_owned(),
                    file_size_bytes: 64,
                    max_bytes: 1024,
                    lines,
                    redaction_notice: "redacted".to_owned(),
                })
            })
        }
        fn set_enabled(
            &self,
            enabled: bool,
        ) -> bt_sim::BoxFuture<'_, Result<bt_api::DebugLogStatusView, bt_api::ControlError>>
        {
            self.enabled
                .store(enabled, std::sync::atomic::Ordering::Release);
            self.lines.lock().push(format!(
                "debug mode {}",
                if enabled { "enabled" } else { "disabled" }
            ));
            self.status_and_tail(200)
        }
        fn clear(
            &self,
        ) -> bt_sim::BoxFuture<'_, Result<bt_api::DebugLogStatusView, bt_api::ControlError>>
        {
            self.lines.lock().clear();
            self.status_and_tail(200)
        }
    }
    server.set_debug_log_service(Arc::new(MockDebugService {
        enabled: std::sync::atomic::AtomicBool::new(false),
        lines: parking_lot::Mutex::new(vec!["initial line".to_owned()]),
    }));

    let toggle_on = must(
        desktop_client
            .raw_request(
                "PUT",
                "/api/v1/diagnostics/debug-mode",
                &[],
                Some(br#"{"enabled":true}"#),
            )
            .await,
        "desktop debug toggle on",
    );
    assert_eq!(toggle_on.status, 200);
    let toggled_view: bt_api::DebugLogStatusView = must(toggle_on.json(), "decode toggled view");
    assert!(toggled_view.enabled);
    assert!(
        toggled_view
            .lines
            .iter()
            .any(|l| l.contains("debug mode enabled"))
    );

    let cleared_resp = must(
        desktop_client
            .raw_request("POST", "/api/v1/diagnostics/logs/clear", &[], None)
            .await,
        "desktop debug clear",
    );
    assert_eq!(cleared_resp.status, 200);
    let cleared_view: bt_api::DebugLogStatusView = must(cleared_resp.json(), "decode cleared view");
    assert!(cleared_view.lines.is_empty());

    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn import_endpoint_enforces_rbac_confinement_fastresume_remaps_and_idempotency() {
    let (tmp_dir, ipc) = make_temp_ipc("imp");
    let approved_dir = tmp_dir.join("approved");
    let iso_dest = approved_dir.join("isos");
    let outside_dir = tmp_dir.join("outside");
    must(std::fs::create_dir_all(&iso_dest), "mkdir approved/isos");
    must(std::fs::create_dir_all(&outside_dir), "mkdir outside");

    let lan_v4 = Ipv4Addr::new(192, 168, 50, 12);
    let lan_ip = IpAddr::V4(lan_v4);
    let cli_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 50, 80));
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x1149_0001);
    let session = spawn_sim_session(&harness, &clock, "lan0", lan_ip, 66).await;
    harness.add_interface("cli0", vec![cli_ip]);

    let sim_lan_t = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    );
    let lan_listener = must(sim_lan_t.listen_tcp(8443).await, "listen tcp 8443");
    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let desktop_tok = must(
        auth.mint_credential(RbacScope::DesktopUi, false, None),
        "mint desktop_ui",
    );
    let std_tok = must(
        auth.mint_credential(RbacScope::StandardRemote, false, None),
        "mint std",
    );
    let ro_tok = must(
        auth.mint_credential(RbacScope::ReadOnly, false, None),
        "mint ro",
    );
    let stream_tok = must(
        auth.mint_credential(RbacScope::StreamOnly, false, None),
        "mint stream",
    );

    let server = must(
        ControlPlaneServer::start(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            auth,
            ControlServerConfig {
                local_ipc: ipc,
                security: SecurityConfig {
                    approved_save_roots: vec![approved_dir.clone()],
                    ..SecurityConfig::default()
                },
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
                        ipv4_addrs: vec![lan_v4],
                        ipv6_addrs: Vec::new(),
                        dns_servers: Vec::new(),
                        os_luid: None,
                        os_guid: None,
                    }]),
                    tls_identity: None,
                }),
                lan_listener_override: Some(lan_listener),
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
    let tls = must(StrictTlsConfig::with_pinned_spki_sha256(spki), "pin tls");
    let cli_t: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli0",
        empty_tls(),
    ));
    let make_client = |tok: &str| {
        ControlClient::for_lan_https(
            Arc::clone(&cli_t),
            SocketAddr::new(lan_ip, 8443),
            lan_ip.to_string(),
            tls.clone(),
        )
        .with_bearer_token(tok)
    };
    let desktop_client = make_client(&desktop_tok.raw_token);
    let std_client = make_client(&std_tok.raw_token);
    let ro_client = make_client(&ro_tok.raw_token);
    let stream_client = make_client(&stream_tok.raw_token);

    let torrent_b64 = build_v1_torrent_base64("migrated.iso", 0x5A, 32_768);
    let bf_b64 = STANDARD.encode([0xC0_u8]);

    let valid_req = bt_api::ImportTorrentRequest {
        torrent_base64: torrent_b64,
        save_path: iso_dest.to_string_lossy().into_owned(),
        have_bitfield_base64: Some(bf_b64),
        file_priorities: Some(vec![4]),
        file_remaps: BTreeMap::from([(0, "renamed/migrated.iso".to_owned())]),
        tracker_tiers_override: Some(vec![vec!["https://tracker.example/announce".to_owned()]]),
        paused: true,
        sequential: true,
        category: Some("linux-isos".to_owned()),
        tags: vec!["seed".to_owned()],
        auto_tmm: None,
        uploaded_bytes: 65_536,
        downloaded_bytes: 32_768,
        lazy_verify_before_upload: true,
    };

    for denied in [&std_client, &ro_client, &stream_client] {
        let r = must(
            denied
                .raw_request(
                    "POST",
                    "/api/v1/torrents/import",
                    &[],
                    Some(&must(serde_json::to_vec(&valid_req), "json")),
                )
                .await,
            "denied import call",
        );
        assert_eq!(r.status, 403);
    }

    let mut oob_req = valid_req.clone();
    oob_req.save_path = outside_dir.to_string_lossy().into_owned();
    assert_eq!(
        must(
            desktop_client
                .raw_request(
                    "POST",
                    "/api/v1/torrents/import",
                    &[],
                    Some(&must(serde_json::to_vec(&oob_req), "json")),
                )
                .await,
            "oob import",
        )
        .status,
        403
    );

    let mut bad_remap_req = valid_req.clone();
    bad_remap_req.file_remaps = BTreeMap::from([(0, "../escape.bin".to_owned())]);
    assert_eq!(
        must(
            desktop_client
                .raw_request(
                    "POST",
                    "/api/v1/torrents/import",
                    &[],
                    Some(&must(serde_json::to_vec(&bad_remap_req), "json")),
                )
                .await,
            "bad remap import",
        )
        .status,
        400
    );

    let mut bad_tracker_req = valid_req.clone();
    bad_tracker_req.tracker_tiers_override = Some(vec![vec!["file:///etc/passwd".to_owned()]]);
    assert_eq!(
        must(
            desktop_client
                .raw_request(
                    "POST",
                    "/api/v1/torrents/import",
                    &[],
                    Some(&must(serde_json::to_vec(&bad_tracker_req), "json")),
                )
                .await,
            "bad tracker import",
        )
        .status,
        400
    );

    let first: bt_api::ImportTorrentResponse = must(
        desktop_client.import_torrent(&valid_req).await,
        "desktop import",
    );
    assert!(!first.already_exists);
    assert_eq!(first.lazy_verify_pieces, 2);

    let tv = must(
        desktop_client.get_torrent(first.id).await,
        "get imported torrent",
    );
    assert_eq!(tv.num_have, 2);
    assert_eq!(tv.num_pieces, 2);
    assert_eq!(tv.uploaded_delta, 65_536);

    let dup: bt_api::ImportTorrentResponse = must(
        desktop_client.import_torrent(&valid_req).await,
        "duplicate import",
    );
    assert!(dup.already_exists);
    assert_eq!(dup.id, first.id);

    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

struct ToggleFailMetaStore {
    inner: EphemeralStateStore,
    fail_save_meta: std::sync::atomic::AtomicBool,
}

impl ToggleFailMetaStore {
    fn new() -> Self {
        Self {
            inner: EphemeralStateStore::new_locked(),
            fail_save_meta: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn set_fail(&self, fail: bool) {
        self.fail_save_meta
            .store(fail, std::sync::atomic::Ordering::Release);
    }
}

impl bt_state::StateStore for ToggleFailMetaStore {
    fn is_ephemeral(&self) -> bool {
        self.inner.is_ephemeral()
    }

    fn save_torrent(
        &self,
        record: &bt_state::TorrentResumeRecord,
    ) -> bt_sim::BoxFuture<'_, Result<(), bt_state::StateError>> {
        self.inner.save_torrent(record)
    }

    fn save_torrents_batch(
        &self,
        records: &[bt_state::TorrentResumeRecord],
    ) -> bt_sim::BoxFuture<'_, Result<(), bt_state::StateError>> {
        self.inner.save_torrents_batch(records)
    }

    fn load_all_torrents(
        &self,
    ) -> bt_sim::BoxFuture<'_, Result<Vec<bt_state::TorrentResumeRecord>, bt_state::StateError>>
    {
        self.inner.load_all_torrents()
    }

    fn remove_torrent(
        &self,
        id: bt_metainfo::TorrentId,
    ) -> bt_sim::BoxFuture<'_, Result<(), bt_state::StateError>> {
        self.inner.remove_torrent(id)
    }

    fn checkpoint_flush(&self) -> bt_sim::BoxFuture<'_, Result<(), bt_state::StateError>> {
        self.inner.checkpoint_flush()
    }

    fn store_secret<'a>(
        &'a self,
        key: &'a str,
        secret: &'a [u8],
    ) -> bt_sim::BoxFuture<'a, Result<(), bt_state::StateError>> {
        self.inner.store_secret(key, secret)
    }

    fn load_secret<'a>(
        &'a self,
        key: &'a str,
    ) -> bt_sim::BoxFuture<'a, Result<Option<Vec<u8>>, bt_state::StateError>> {
        self.inner.load_secret(key)
    }

    fn save_meta<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
    ) -> bt_sim::BoxFuture<'a, Result<(), bt_state::StateError>> {
        if self
            .fail_save_meta
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Box::pin(async {
                Err(bt_state::StateError::DbError(
                    "injected save_meta failure".to_owned(),
                ))
            });
        }
        self.inner.save_meta(key, value)
    }

    fn load_meta<'a>(
        &'a self,
        key: &'a str,
    ) -> bt_sim::BoxFuture<'a, Result<Option<Vec<u8>>, bt_state::StateError>> {
        self.inner.load_meta(key)
    }

    fn delete_meta<'a>(
        &'a self,
        key: &'a str,
    ) -> bt_sim::BoxFuture<'a, Result<(), bt_state::StateError>> {
        self.inner.delete_meta(key)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m5_m6_automation_persistence_and_save_meta_failure_rollback() {
    use bt_state::StateStore as _;

    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x0506_0001);
    harness.add_interface("lan0", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 71))]);
    let transport = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    ));
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0x0506_0002);
    sim_disk.set_mounted("/approved", true);
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        Arc::new(SimStorageBackend::new(sim_disk)),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let state = Arc::new(ToggleFailMetaStore::new());
    let mut opts = SessionOptions::new(SessionConfig::default(), empty_tls());
    opts.enable_tcp_listener = false;
    opts.enable_utp = false;
    opts.enable_dht = false;
    let session = must(
        SessionSupervisor::start(
            opts,
            Arc::clone(&clock) as Arc<dyn Clock>,
            transport,
            disk,
            Arc::clone(&state) as Arc<dyn bt_core::StateStore>,
        )
        .await,
        "session start",
    );

    let (tmp_dir, ipc) = make_temp_ipc("m5_m6");
    let approved_root = tmp_dir.join("approved");
    let watch_dir = approved_root.join("watch");
    let cat_dir = approved_root.join("movies");
    must(std::fs::create_dir_all(&watch_dir), "mkdir watch");
    must(std::fs::create_dir_all(&cat_dir), "mkdir cat");

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let server = must(
        ControlPlaneServer::start(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            auth,
            ControlServerConfig {
                local_ipc: ipc.clone(),
                security: SecurityConfig {
                    approved_save_roots: vec![approved_root.clone()],
                    ..SecurityConfig::default()
                },
                lan_https: None,
                lan_listener_override: None,
                snapshot_tick_ms: 50,
            },
        )
        .await,
        "server start",
    );
    let client = ControlClient::for_local_ipc(ipc);

    // 1. M5: Persist all 5 automation domains under pinned keys & schemas.
    let cat_body = serde_json::json!([{
        "name": "movies",
        "save_path": cat_dir.to_string_lossy(),
    }]);
    assert_eq!(
        must(
            client
                .raw_request(
                    "PUT",
                    "/api/v1/automation/categories",
                    &[],
                    Some(cat_body.to_string().as_bytes())
                )
                .await,
            "put categories"
        )
        .status,
        200
    );
    let watch_body = serde_json::json!([{
        "dir": watch_dir.to_string_lossy(),
        "default_save_path": approved_root.to_string_lossy(),
        "paused": true
    }]);
    assert_eq!(
        must(
            client
                .raw_request(
                    "PUT",
                    "/api/v1/automation/watch-folders",
                    &[],
                    Some(watch_body.to_string().as_bytes())
                )
                .await,
            "put watch-folders"
        )
        .status,
        200
    );
    let rss_body = serde_json::json!({
        "feeds": [{
            "name": "linux-feed",
            "url": "https://feeds.example/rss.xml",
            "enabled": true
        }],
        "rules": [{
            "id": "ubuntu-1",
            "name": "ubuntu-rule",
            "must_contain": "Ubuntu",
            "save_path": approved_root.to_string_lossy()
        }]
    });
    assert_eq!(
        must(
            client
                .raw_request(
                    "PUT",
                    "/api/v1/automation/rss",
                    &[],
                    Some(rss_body.to_string().as_bytes())
                )
                .await,
            "put rss"
        )
        .status,
        200
    );
    let hooks_body = serde_json::json!([{
        "event": "torrent_completed",
        "program": "/usr/bin/notify-send",
        "args": ["--title", "%N"],
        "allow_script_wrappers": false,
        "timeout_ms": 5000
    }]);
    assert_eq!(
        must(
            client
                .raw_request(
                    "PUT",
                    "/api/v1/automation/hooks",
                    &[],
                    Some(hooks_body.to_string().as_bytes())
                )
                .await,
            "put hooks"
        )
        .status,
        200
    );
    let webhooks_body = serde_json::json!([{
        "name": "notify",
        "template": "jellyfin",
        "url": "https://hooks.example/event",
        "route": "lan_direct",
        "events": ["torrent_completed"],
        "enabled": true
    }]);
    assert_eq!(
        must(
            client
                .raw_request(
                    "PUT",
                    "/api/v1/automation/webhooks",
                    &[],
                    Some(webhooks_body.to_string().as_bytes())
                )
                .await,
            "put webhooks"
        )
        .status,
        200
    );

    let persisted_cats: Vec<CategoryConfig> = must(
        serde_json::from_slice(&must(
            must(state.load_meta("automation_categories").await, "load cats").ok_or("missing cats"),
            "cats present",
        )),
        "parse cats",
    );
    assert_eq!(persisted_cats.len(), 1);
    assert_eq!(
        persisted_cats.first().map(|c| c.name.as_str()),
        Some("movies")
    );

    let persisted_watches: Vec<bt_core::WatchFolderRule> = must(
        serde_json::from_slice(&must(
            must(
                state.load_meta("automation_watch_folders").await,
                "load watches",
            )
            .ok_or("missing watches"),
            "watches present",
        )),
        "parse watches",
    );
    assert_eq!(persisted_watches.len(), 1);

    let persisted_rss: serde_json::Value = must(
        serde_json::from_slice(&must(
            must(state.load_meta("automation_rss").await, "load rss").ok_or("missing rss"),
            "rss present",
        )),
        "parse rss",
    );
    assert_eq!(
        persisted_rss
            .get("feeds")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(1)
    );
    assert_eq!(
        persisted_rss
            .get("rules")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(1)
    );

    let persisted_hooks: Vec<bt_core::ExternalHookConfig> = must(
        serde_json::from_slice(&must(
            must(state.load_meta("automation_hooks").await, "load hooks").ok_or("missing hooks"),
            "hooks present",
        )),
        "parse hooks",
    );
    assert_eq!(persisted_hooks.len(), 1);

    let persisted_webhooks: Vec<bt_core::WebhookConfig> = must(
        serde_json::from_slice(&must(
            must(
                state.load_meta("automation_webhooks").await,
                "load webhooks",
            )
            .ok_or("missing webhooks"),
            "webhooks present",
        )),
        "parse webhooks",
    );
    assert_eq!(persisted_webhooks.len(), 1);

    // 2. M6: Failing StateStore::save_meta returns HTTP 500 AND rolls back in-memory mutations!
    state.set_fail(true);
    assert_eq!(
        must(
            client
                .raw_request("PUT", "/api/v1/automation/categories", &[], Some(b"[]"))
                .await,
            "fail cats"
        )
        .status,
        500
    );
    assert_eq!(server.runtime().automation().list_categories().len(), 1);

    assert_eq!(
        must(
            client
                .raw_request("PUT", "/api/v1/automation/watch-folders", &[], Some(b"[]"))
                .await,
            "fail watches"
        )
        .status,
        500
    );
    assert_eq!(server.runtime().automation().list_watch_rules().len(), 1);

    assert_eq!(
        must(
            client
                .raw_request(
                    "PUT",
                    "/api/v1/automation/rss",
                    &[],
                    Some(br#"{"feeds":[],"rules":[]}"#)
                )
                .await,
            "fail rss"
        )
        .status,
        500
    );
    assert_eq!(server.runtime().automation().list_rss_feeds().len(), 1);
    assert_eq!(server.runtime().automation().list_rss_rules().len(), 1);

    assert_eq!(
        must(
            client
                .raw_request("PUT", "/api/v1/automation/hooks", &[], Some(b"[]"))
                .await,
            "fail hooks"
        )
        .status,
        500
    );
    assert_eq!(server.runtime().automation().list_hooks().len(), 1);

    assert_eq!(
        must(
            client
                .raw_request("PUT", "/api/v1/automation/webhooks", &[], Some(b"[]"))
                .await,
            "fail webhooks"
        )
        .status,
        500
    );
    assert_eq!(server.runtime().automation().list_webhooks().len(), 1);

    assert_eq!(
        must(
            client
                .raw_request(
                    "PUT",
                    "/api/v1/automation/schedule",
                    &[],
                    Some(br#"{"enabled":true}"#)
                )
                .await,
            "fail schedule"
        )
        .status,
        500
    );
    assert!(!server.runtime().automation().scheduler().enabled);

    assert_eq!(
        must(
            client
                .raw_request(
                    "PUT",
                    "/api/v1/admin/hooks",
                    &[],
                    Some(br#"{"external_hook_program":"","alt_speed_schedule_enabled":true}"#)
                )
                .await,
            "fail admin hooks"
        )
        .status,
        500
    );
    assert_eq!(server.runtime().automation().list_hooks().len(), 1);
    assert!(!server.runtime().automation().scheduler().enabled);

    assert_eq!(
        must(
            client
                .raw_request(
                    "PUT",
                    "/api/v1/admin/network",
                    &[],
                    Some(br#"{"stealth_mode":true,"max_upload_kib_s":512}"#)
                )
                .await,
            "fail admin network"
        )
        .status,
        500
    );
    assert_ne!(
        server
            .runtime()
            .automation()
            .network_settings()
            .stealth_mode,
        Some(true)
    );
    assert!(
        !server
            .runtime()
            .respawn_required
            .load(std::sync::atomic::Ordering::Acquire)
    );

    state.set_fail(false);
    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m18_add_and_import_strict_validation_and_rollback() {
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x0018_0001);
    harness.add_interface("lan0", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 72))]);
    let transport = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    ));
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0x0018_0002);
    sim_disk.set_mounted("/approved", true);
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        Arc::new(SimStorageBackend::new(sim_disk)),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let state = Arc::new(EphemeralStateStore::new_locked());
    let mut opts = SessionOptions::new(SessionConfig::default(), empty_tls());
    opts.enable_tcp_listener = false;
    opts.enable_utp = false;
    opts.enable_dht = false;
    let session = must(
        SessionSupervisor::start(
            opts,
            Arc::clone(&clock) as Arc<dyn Clock>,
            transport,
            disk,
            state,
        )
        .await,
        "session start",
    );

    let (tmp_dir, ipc) = make_temp_ipc("m18");
    let approved_root = tmp_dir.join("approved");
    must(std::fs::create_dir_all(&approved_root), "mkdir approved");

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let server = must(
        ControlPlaneServer::start(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            auth,
            ControlServerConfig {
                local_ipc: ipc.clone(),
                security: SecurityConfig {
                    approved_save_roots: vec![approved_root.clone()],
                    ..SecurityConfig::default()
                },
                lan_https: None,
                lan_listener_override: None,
                snapshot_tick_ms: 50,
            },
        )
        .await,
        "server start",
    );
    let client = ControlClient::for_local_ipc(ipc);
    let torrent_b64 = build_v1_torrent_base64("m18.bin", 0x33, 16_384);
    let save_str = approved_root.to_string_lossy().into_owned();

    // Malformed OptionalAddAutomation types MUST return 400 (never silently dropped).
    for bad_body in [
        serde_json::json!({ "torrent_base64": torrent_b64, "save_path": save_str, "tags": "not-an-array" }),
        serde_json::json!({ "torrent_base64": torrent_b64, "save_path": save_str, "auto_tmm": "yes" }),
        serde_json::json!({ "torrent_base64": torrent_b64, "save_path": save_str, "category": 123 }),
        serde_json::json!({ "torrent_base64": torrent_b64, "save_path": save_str, "tags": ["bad\ntag"] }),
        serde_json::json!({ "torrent_base64": torrent_b64, "save_path": save_str, "category": "../escape" }),
    ] {
        let resp = must(
            client
                .raw_request(
                    "POST",
                    "/api/v1/torrents",
                    &[],
                    Some(bad_body.to_string().as_bytes()),
                )
                .await,
            "post bad add",
        );
        assert_eq!(resp.status, 400, "body: {bad_body}");
    }
    assert!(
        session.list_torrents().await.is_empty(),
        "rejected POST /api/v1/torrents requests must leave zero orphaned torrents"
    );

    // Control characters in tracker_tiers_override MUST return 400.
    for bad_url in [
        "https://tracker.example/announce\r\nX-Injected: 1",
        "https://tracker.example/announce\0evil",
        "https://tracker.example/announce with spaces",
    ] {
        let import_req = bt_api::ImportTorrentRequest {
            torrent_base64: torrent_b64.clone(),
            save_path: save_str.clone(),
            tracker_tiers_override: Some(vec![vec![bad_url.to_owned()]]),
            paused: true,
            ..bt_api::ImportTorrentRequest::default()
        };
        let resp = must(
            client
                .raw_request(
                    "POST",
                    "/api/v1/torrents/import",
                    &[],
                    Some(&must(serde_json::to_vec(&import_req), "json")),
                )
                .await,
            "post bad import",
        );
        assert_eq!(resp.status, 400, "bad tracker override '{bad_url}'");
    }
    assert!(session.list_torrents().await.is_empty());

    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m6_put_categories_wrapped_upsert_error_rolls_back_replace_categories() {
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x0006_0001);
    harness.add_interface("lan0", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 73))]);
    let transport = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    ));
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0x0006_0002);
    sim_disk.set_mounted("/approved", true);
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        Arc::new(SimStorageBackend::new(sim_disk)),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let state = Arc::new(EphemeralStateStore::new_locked());
    let mut opts = SessionOptions::new(SessionConfig::default(), empty_tls());
    opts.enable_tcp_listener = false;
    opts.enable_utp = false;
    opts.enable_dht = false;
    let session = must(
        SessionSupervisor::start(
            opts,
            Arc::clone(&clock) as Arc<dyn Clock>,
            transport,
            disk,
            state,
        )
        .await,
        "session start",
    );

    let (tmp_dir, ipc) = make_temp_ipc("m6_cat_rollback");
    let approved_root = tmp_dir.join("approved");
    must(std::fs::create_dir_all(&approved_root), "mkdir approved");

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let server = must(
        ControlPlaneServer::start(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            auth,
            ControlServerConfig {
                local_ipc: ipc.clone(),
                security: SecurityConfig {
                    approved_save_roots: vec![approved_root.clone()],
                    ..SecurityConfig::default()
                },
                lan_https: None,
                lan_listener_override: None,
                snapshot_tick_ms: 50,
            },
        )
        .await,
        "server start",
    );
    let client = ControlClient::for_local_ipc(ipc);
    let save_str = approved_root.to_string_lossy().into_owned();

    let seed_body = serde_json::json!([
        { "name": "initial", "save_path": save_str }
    ]);
    let seed_resp = must(
        client
            .raw_request(
                "PUT",
                "/api/v1/automation/categories",
                &[],
                Some(seed_body.to_string().as_bytes()),
            )
            .await,
        "seed categories",
    );
    assert_eq!(seed_resp.status, 200);

    let bad_wrapped = serde_json::json!({
        "categories": [
            { "name": "wiped_replacement", "save_path": save_str }
        ],
        "upsert": { "name": "", "save_path": save_str }
    });
    let err_resp = must(
        client
            .raw_request(
                "PUT",
                "/api/v1/automation/categories",
                &[],
                Some(bad_wrapped.to_string().as_bytes()),
            )
            .await,
        "put invalid wrapped upsert",
    );
    assert!(
        err_resp.status >= 400,
        "invalid wrapped upsert must fail, got {}",
        err_resp.status
    );

    let get_resp = must(
        client
            .raw_request("GET", "/api/v1/automation/categories", &[], None)
            .await,
        "get categories after error",
    );
    assert_eq!(get_resp.status, 200);
    let got: serde_json::Value = must(serde_json::from_slice(&get_resp.body), "decode cats");
    let names: Vec<&str> = got
        .get("categories")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|c| c.get("name").and_then(serde_json::Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(
        names,
        vec!["initial"],
        "failed wrapped PUT /api/v1/automation/categories must roll back prior replace_categories mutation"
    );

    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
