//! Integration tests closing unauthenticated Local IPC `Admin` escalation and
//! verifying bootstrap token scoping and `approved_save_roots` persistence.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_api::{
    AddTorrentRequest, AdminHooksUpdateRequest, AdminNetworkUpdateRequest,
    AdminNetworkUpdateResponse, AuthStore, ControlClient, ControlPlaneServer, ControlServerConfig,
    RateLimitConfig, RbacScope, SecurityConfig, generate_random_token,
};
use bt_bencode::BencodeValue;
use bt_core::{SessionConfig, SessionHandle, SessionOptions, SessionSupervisor, SwarmDisk};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_net::{CompartmentPolicy, DnsPolicy, SimNetHarness, StrictTlsConfig};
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
    let dir = std::env::temp_dir().join(format!("bt-ipc-auth-{tag}-{id:08x}"));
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
    sim_disk.set_mounted("/approved_extra", true);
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

#[tokio::test]
async fn require_local_ipc_auth_blocks_unauth_escalation_and_persists_roots() {
    let (tmp_dir, ipc) = make_temp_ipc("strict");
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0xA11C_0001);
    let session = spawn_sim_session(
        &harness,
        &clock,
        "wg0",
        IpAddr::V4(Ipv4Addr::new(10, 88, 1, 2)),
        0xA11C_0002,
    )
    .await;

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let cfg = ControlServerConfig {
        local_ipc: ipc.clone(),
        security: SecurityConfig {
            approved_save_roots: vec![PathBuf::from("/approved")],
            require_local_ipc_auth: true,
            ..SecurityConfig::default()
        },
        lan_https: None,
        lan_listener_override: None,
        snapshot_tick_ms: 50,
    };
    let server = must(
        ControlPlaneServer::start(session.clone(), clock, auth, cfg).await,
        "ControlPlaneServer::start",
    );

    let desktop_token = must(generate_random_token(), "desktop token");
    let admin_token = must(generate_random_token(), "admin token");
    must(
        server.register_bootstrap_token(RbacScope::DesktopUi, &desktop_token),
        "register desktop token",
    );
    must(
        server.register_bootstrap_token(RbacScope::Admin, &admin_token),
        "register admin token",
    );

    // Unauthenticated Local IPC must be rejected (401) across protected endpoints.
    let anon = ControlClient::for_local_ipc(ipc.clone());
    let health = must(
        anon.raw_request("GET", "/api/v1/health", &[], None).await,
        "health",
    );
    assert_eq!(health.status, 200);

    for (method, path, body) in [
        ("GET", "/api/v1/status", None),
        ("POST", "/api/v1/torrents", Some(b"{}".as_slice())),
        ("PUT", "/api/v1/admin/network", Some(b"{}".as_slice())),
        ("GET", "/api/v1/ws", None),
    ] {
        let resp = must(anon.raw_request(method, path, &[], body).await, path);
        assert_eq!(
            resp.status, 401,
            "unauthenticated Local IPC {method} {path} must fail closed with 401"
        );
    }

    // DesktopUi token can inspect status and add within approved roots, but never perform Admin actions.
    let ui_client = ControlClient::for_local_ipc(ipc.clone()).with_bearer_token(desktop_token);
    let ui_status = must(ui_client.status().await, "ui status");
    assert!(!ui_status.respawn_required);

    let add_req = AddTorrentRequest {
        id: None,
        magnet: None,
        torrent_base64: Some(build_v1_torrent_base64("ipc-auth-ok", 7)),
        save_path: "/approved/sub".to_owned(),
        sequential: Some(false),
        paused: Some(true),
        pause_on_metadata: None,
        initial_peers: Vec::new(),
    };
    let added = must(ui_client.add_torrent(&add_req).await, "ui add approved");
    assert_eq!(added.id, 1);

    let hooks_body = must(
        serde_json::to_vec(&AdminHooksUpdateRequest {
            external_hook_program: Some("/usr/bin/env".to_owned()),
            ..AdminHooksUpdateRequest::default()
        }),
        "serialize hooks",
    );
    let hooks_resp = must(
        ui_client
            .raw_request("PUT", "/api/v1/admin/hooks", &[], Some(&hooks_body))
            .await,
        "ui put hooks",
    );
    assert_eq!(hooks_resp.status, 403);

    let roots_body = must(
        serde_json::to_vec(&AdminNetworkUpdateRequest {
            approved_save_roots: Some(vec!["/approved".to_owned(), "/approved_extra".to_owned()]),
            ..AdminNetworkUpdateRequest::default()
        }),
        "serialize roots",
    );
    let ui_roots_resp = must(
        ui_client
            .raw_request("PUT", "/api/v1/admin/network", &[], Some(&roots_body))
            .await,
        "ui put roots",
    );
    assert_eq!(ui_roots_resp.status, 403);

    // Admin token succeeds and persists updated approved_save_roots to state store.
    let admin_client = ControlClient::for_local_ipc(ipc).with_bearer_token(admin_token);
    let admin_roots_raw = must(
        admin_client
            .raw_request("PUT", "/api/v1/admin/network", &[], Some(&roots_body))
            .await,
        "admin put roots",
    );
    assert_eq!(admin_roots_raw.status, 200);
    let admin_roots_resp: AdminNetworkUpdateResponse =
        must(admin_roots_raw.json(), "decode admin roots resp");
    assert!(admin_roots_resp.respawn_required);

    let persisted = must(
        session.state().load_meta("approved_save_roots").await,
        "load persisted roots",
    );
    let Some(bytes) = persisted else {
        panic!("expected approved_save_roots metadata to be persisted");
    };
    let decoded: Vec<String> = must(serde_json::from_slice(&bytes), "decode persisted roots");
    assert_eq!(decoded, vec!["/approved", "/approved_extra"]);

    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn legacy_local_ipc_allows_unauth_admin_when_flag_is_false() {
    let (tmp_dir, ipc) = make_temp_ipc("legacy");
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0xA11C_0011);
    let session = spawn_sim_session(
        &harness,
        &clock,
        "wg0",
        IpAddr::V4(Ipv4Addr::new(10, 88, 1, 3)),
        0xA11C_0012,
    )
    .await;

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let cfg = ControlServerConfig {
        local_ipc: ipc.clone(),
        security: SecurityConfig {
            approved_save_roots: vec![PathBuf::from("/approved")],
            require_local_ipc_auth: false,
            ..SecurityConfig::default()
        },
        lan_https: None,
        lan_listener_override: None,
        snapshot_tick_ms: 50,
    };
    let server = must(
        ControlPlaneServer::start(session.clone(), clock, auth, cfg).await,
        "ControlPlaneServer::start",
    );

    let anon = ControlClient::for_local_ipc(ipc);
    let status = must(anon.status().await, "legacy anon status");
    assert!(!status.respawn_required);

    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
