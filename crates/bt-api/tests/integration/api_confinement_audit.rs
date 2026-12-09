//! Audit regressions for the control-plane API:
//! - `POST /torrents/{id}/files/select` and `POST /torrents/{id}/quarantine/release` are denied
//!   to `ReadOnly` and `StreamOnly` credentials
//! - out-of-range file indices are a `400`, not a silent "deselect everything"
//! - duplicate indices are tolerated, unknown torrents are a `404`

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_api::{
    AddTorrentRequest, AuthStore, ControlClient, ControlPlaneServer, ControlServerConfig,
    LanHttpsConfig, RateLimitConfig, RbacScope, SecurityConfig,
};
use bt_bencode::BencodeValue;
use bt_core::{SessionConfig, SessionHandle, SessionOptions, SessionSupervisor, SwarmDisk};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_net::{CompartmentPolicy, DnsPolicy, NetTransport, SimNetHarness, StrictTlsConfig};
use bt_sim::{Clock, SimClock, SimDisk, SimDiskConfig, SimRng};
use bt_state::EphemeralStateStore;
use bt_sys::ipc::LocalIpcEndpoint;
use sha1::{Digest as _, Sha1};

const TORRENT_ID: u64 = 42;
const LAN_PORT: u16 = 8443;

fn must<T, E: std::fmt::Display>(res: Result<T, E>, msg: &str) -> T {
    match res {
        Ok(v) => v,
        Err(err) => panic!("{msg}: {err}"),
    }
}

fn empty_tls() -> StrictTlsConfig {
    must(StrictTlsConfig::with_custom_roots(Vec::new()), "empty tls")
}

fn clearnet() -> CompartmentPolicy {
    CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    }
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
    let dir_name = format!("bt-aud-{tag}-{id:08x}");
    #[cfg(unix)]
    assert_ipc_socket_path_fits(&dir_name);
    let dir = std::env::temp_dir().join(dir_name);
    must(std::fs::create_dir_all(&dir), "mkdir tmp");
    let ep = LocalIpcEndpoint::from_data_dir(&dir);
    (dir, ep)
}

/// Two-file v1 torrent (`movie.mkv` + `setup.exe`) with deterministic pseudo-random content.
fn two_file_torrent_base64() -> String {
    let piece_len = 16_384_usize;
    let mut data = vec![0_u8; piece_len.saturating_mul(2)];
    SimRng::fill_pattern_at(0xA0D1_7A91, 0, &mut data);
    let mut pieces = Vec::new();
    for chunk in data.chunks(piece_len) {
        let digest: [u8; 20] = Sha1::digest(chunk).into();
        pieces.extend_from_slice(&digest);
    }
    let mut files = Vec::new();
    for (name, len) in [("movie.mkv", 30_000_i64), ("setup.exe", 2_768_i64)] {
        let mut file = BTreeMap::new();
        file.insert(b"length".to_vec(), BencodeValue::Int(len));
        file.insert(
            b"path".to_vec(),
            BencodeValue::List(vec![BencodeValue::Bytes(name.as_bytes().to_vec())]),
        );
        files.push(BencodeValue::Dict(file));
    }
    let mut info = BTreeMap::new();
    info.insert(b"files".to_vec(), BencodeValue::List(files));
    info.insert(b"name".to_vec(), BencodeValue::Bytes(b"audit_pkg".to_vec()));
    info.insert(
        b"piece length".to_vec(),
        BencodeValue::Int(i64::try_from(piece_len).unwrap_or(16_384)),
    );
    info.insert(b"pieces".to_vec(), BencodeValue::Bytes(pieces));
    let mut root = BTreeMap::new();
    root.insert(b"info".to_vec(), BencodeValue::Dict(info));
    STANDARD.encode(bt_bencode::encode_value(&BencodeValue::Dict(root)))
}

async fn spawn_sim_session(
    harness: &SimNetHarness,
    clock: &Arc<SimClock>,
    ip: IpAddr,
) -> SessionHandle {
    harness.add_interface("lan0", vec![ip]);
    let transport = Arc::new(harness.transport(clearnet(), "lan0", empty_tls()));
    let backend = Arc::new(SimStorageBackend::new(SimDisk::new(
        SimDiskConfig::default(),
        0xA0D1_0001,
    )));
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
    let mut opts = SessionOptions::new(
        SessionConfig {
            swarm_shards: 2,
            ..SessionConfig::default()
        },
        empty_tls(),
    );
    opts.listen_port = 0;
    opts.enable_dht = false;
    opts.rng_seed = Some(0xA0D1_0002);
    must(
        SessionSupervisor::start(
            opts,
            clock_dyn,
            transport,
            disk as Arc<dyn SwarmDisk>,
            Arc::new(EphemeralStateStore::new_locked()),
        )
        .await,
        "SessionSupervisor::start",
    )
}

#[tokio::test]
async fn file_selection_and_quarantine_release_enforce_rbac_and_reject_bad_indices() {
    let (tmp_dir, ipc) = make_temp_ipc("select-release");
    let dl_dir = tmp_dir.join("downloads");
    must(std::fs::create_dir_all(&dl_dir), "mkdir dl");

    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 23, 50));
    let client_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 23, 99));
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0xA0D1_AB1E);
    let session = spawn_sim_session(&harness, &clock, lan_ip).await;
    harness.add_interface("cli0", vec![client_ip]);

    let listener = must(
        harness
            .transport(clearnet(), "lan0", empty_tls())
            .listen_tcp(LAN_PORT)
            .await,
        "listen lan https",
    );
    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let mut tokens = BTreeMap::new();
    for (label, scope) in [
        ("admin", RbacScope::Admin),
        ("standard", RbacScope::StandardRemote),
        ("read_only", RbacScope::ReadOnly),
        ("stream_only", RbacScope::StreamOnly),
    ] {
        let cred = must(auth.mint_credential(scope, false, None), "mint credential");
        tokens.insert(label, cred.raw_token);
    }

    let cfg = ControlServerConfig {
        local_ipc: ipc,
        security: SecurityConfig {
            approved_save_roots: vec![dl_dir.clone()],
            ..SecurityConfig::default()
        },
        lan_https: Some(LanHttpsConfig {
            bind_ip: lan_ip,
            bind_port: LAN_PORT,
            mdns_hostname: None,
            compartment_policy: clearnet(),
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
    let client_for = |label: &str| {
        let tls = must(StrictTlsConfig::with_pinned_spki_sha256(spki), "pin tls");
        let transport: Arc<dyn NetTransport> =
            Arc::new(harness.transport(clearnet(), "cli0", empty_tls()));
        let token = tokens
            .get(label)
            .unwrap_or_else(|| panic!("missing token {label}"));
        ControlClient::for_lan_https(
            transport,
            SocketAddr::new(lan_ip, LAN_PORT),
            lan_ip.to_string(),
            tls,
        )
        .with_bearer_token(token)
    };

    let admin = client_for("admin");
    let add_req = AddTorrentRequest {
        id: Some(TORRENT_ID),
        torrent_base64: Some(two_file_torrent_base64()),
        save_path: dl_dir.to_string_lossy().into_owned(),
        paused: Some(true),
        ..AddTorrentRequest::default()
    };
    let _ = must(admin.add_torrent(&add_req).await, "add torrent");

    let select_path = format!("/api/v1/torrents/{TORRENT_ID}/files/select");
    let release_path = format!("/api/v1/torrents/{TORRENT_ID}/quarantine/release");
    let keep_paused: &[u8] = br#"{"selectedIndices":[0],"resume":false}"#;

    // Read-only, stream-only, and StandardRemote credentials cannot release quarantine (Admin-only).
    // ReadOnly can read /status but sees sensitive interface/port details omitted on privacy_health;
    // StreamOnly cannot read /status at all (403).
    for label in ["read_only", "stream_only"] {
        let client = client_for(label);
        if label == "read_only" {
            let st = must(client.status().await, "status as read_only");
            let health = st
                .privacy_health
                .unwrap_or_else(|| panic!("{label}: expected privacy_health"));
            assert!(health.bound_interface.is_none());
            assert!(health.mapped_external_port.is_none());
        } else {
            assert!(
                client.status().await.is_err(),
                "{label} must not access /status"
            );
        }

        let sel = must(
            client
                .raw_request("POST", &select_path, &[], Some(keep_paused))
                .await,
            "files/select as restricted scope",
        );
        assert_eq!(sel.status, 403, "{label} must not select files");
        let rel = must(
            client
                .raw_request("POST", &release_path, &[], Some(b"{}"))
                .await,
            "quarantine/release as restricted scope",
        );
        assert_eq!(rel.status, 403, "{label} must not release quarantine");
    }

    let std_rel = must(
        client_for("standard")
            .raw_request("POST", &release_path, &[], Some(b"{}"))
            .await,
        "quarantine/release as StandardRemote",
    );
    assert_eq!(
        std_rel.status, 403,
        "StandardRemote must not release quarantined downloads (Admin-only)"
    );

    // Live vpn_nat_pmp_enabled on /status reflects session state even if config toggle changes pending restart.
    let put_net = must(
        admin
            .raw_request(
                "PUT",
                "/api/v1/admin/network",
                &[],
                Some(br#"{"vpnNatPmpEnabled":true}"#),
            )
            .await,
        "PUT admin/network",
    );
    assert_eq!(put_net.status, 200);
    let admin_status = must(admin.status().await, "admin status after network PUT");
    assert!(
        !admin_status
            .privacy_health
            .is_some_and(|h| h.vpn_nat_pmp_enabled),
        "live status must report session NAT-PMP state (false) until restart applies the change"
    );

    // Out-of-range indices are rejected for every scope that may select at all.
    for label in ["standard", "admin"] {
        let client = client_for(label);
        for body in [
            br#"{"selectedIndices":[2],"resume":false}"#.as_slice(),
            br#"{"selectedIndices":[0,99],"resume":false}"#.as_slice(),
            br#"{"selectedIndices":[18446744073709551615],"resume":false}"#.as_slice(),
        ] {
            let resp = must(
                client
                    .raw_request("POST", &select_path, &[], Some(body))
                    .await,
                "files/select out of range",
            );
            assert_eq!(
                resp.status, 400,
                "{label}: out-of-range index must be a 400"
            );
        }
        let malformed = must(
            client
                .raw_request(
                    "POST",
                    &select_path,
                    &[],
                    Some(br#"{"selectedIndices":[-1]}"#),
                )
                .await,
            "files/select negative index",
        );
        assert_eq!(
            malformed.status, 400,
            "{label}: negative index must be a 400"
        );
    }

    // Duplicate indices are harmless, and a valid selection by a standard remote succeeds.
    let standard = client_for("standard");
    let dup = must(
        standard
            .raw_request(
                "POST",
                &select_path,
                &[],
                Some(br#"{"selectedIndices":[0,0,0],"resume":false}"#),
            )
            .await,
        "files/select duplicates",
    );
    assert_eq!(dup.status, 200);

    // Unknown torrents are a 404 on both routes.
    for path in [
        "/api/v1/torrents/777/files/select",
        "/api/v1/torrents/777/quarantine/release",
    ] {
        let resp = must(
            admin
                .raw_request("POST", path, &[], Some(keep_paused))
                .await,
            "unknown torrent",
        );
        assert_eq!(resp.status, 404, "{path}");
    }

    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
