//! Mandatory security conformance suite for `bt-api`:
//! - Zero open TCP ports in default local IPC mode (`0600` UDS / Owner-only DACL Named Pipe)
//! - Opt-in LAN HTTPS binds ONLY explicit LAN IP (forbids `0.0.0.0`, `::`, multicast, VPN exit IP)
//! - ECDSA P-256 X.509 + SPKI SHA-256 pinning (wrong pin fails closed)
//! - Single-use 120s QR pairing URL (`https://<lan-ip>:<port>/pair?fp=<sha256>#<code>`) expiry + replay rejection
//! - Off-thread Argon2id verification (`spawn_blocking`) + capped LRU decaying per-IP `429` rate limit
//! - CSRF (`Origin` / `Sec-Fetch-Site` / `SameSite=Strict` / `Content-Type`), DNS rebinding (`Host`),
//!   `BASE_URL` prefix, and strict `trusted_proxy_cidrs` (zero `X-Forwarded-*` spoofing)
//! - Fail-closed RBAC matrix (`ReadOnly`, `StreamOnly`, `StandardRemote`, `Admin`) + approved save roots

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_api::{
    AddTorrentRequest, AuthStore, CidrPrefix, ControlClient, ControlPlaneServer,
    ControlServerConfig, LanHttpsConfig, LanTlsIdentity, PasswordRecord, RateLimitConfig,
    RbacScope, SecurityConfig, TrustedProxyHeader,
};
use bt_bencode::BencodeValue;
use bt_core::{SessionConfig, SessionOptions, SessionSupervisor};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_net::{
    AddressFamilyPolicy, CompartmentPolicy, DnsPolicy, InterfaceProvider as _,
    MockInterfaceProvider, PrivacyPolicy, SimNetHarness, StrictTlsConfig, listen_explicit_lan_tcp,
    validate_explicit_lan_bind_addr,
};
use bt_sim::{Clock, SimClock, SimDisk, SimDiskConfig, SimRng, VirtualStorage as _};
use bt_state::EphemeralStateStore;
use bt_sys::LocalIpcEndpoint;
use bt_sys::net::OsInterfaceInfo;
use sha1::{Digest as _, Sha1};

struct TempIpcDir(PathBuf);

impl TempIpcDir {
    fn new(tag: &str) -> Self {
        let mut raw = [0_u8; 4];
        let _ = getrandom::fill(&mut raw);
        let id = u32::from_le_bytes(raw);
        let dir = std::env::temp_dir().join(format!("bt_api_sec_{tag}_{id:08x}"));
        let _ = std::fs::create_dir_all(&dir);
        Self(dir)
    }

    fn ipc_endpoint(&self, tag: &str) -> LocalIpcEndpoint {
        #[cfg(unix)]
        {
            let _ = tag;
            LocalIpcEndpoint::from_data_dir(&self.0)
        }
        #[cfg(windows)]
        {
            let mut raw = [0_u8; 4];
            let _ = getrandom::fill(&mut raw);
            let id = u32::from_le_bytes(raw);
            let name = format!(r"\\.\pipe\bt-sec-{tag}-{id:08x}");
            LocalIpcEndpoint::from_raw(&name)
                .unwrap_or_else(|e| panic!("pipe endpoint failed: {e}"))
        }
    }
}

impl Drop for TempIpcDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn empty_tls() -> StrictTlsConfig {
    StrictTlsConfig::with_custom_roots(std::iter::empty())
        .unwrap_or_else(|e| panic!("empty TLS init failed: {e}"))
}

fn clearnet_policy() -> CompartmentPolicy {
    CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    }
}

fn build_test_torrent_bytes(name: &str, seed: u64, len: usize) -> Vec<u8> {
    let mut payload = vec![0_u8; len];
    SimRng::fill_pattern_at(seed, 0, &mut payload);
    let piece_len = 16 * 1024_usize;
    let mut pieces = Vec::new();
    for chunk in payload.chunks(piece_len) {
        pieces.extend_from_slice(&Sha1::digest(chunk));
    }
    let info = BencodeValue::Dict(std::collections::BTreeMap::from([
        (
            b"length".to_vec(),
            BencodeValue::Int(i64::try_from(len).unwrap_or(0)),
        ),
        (
            b"name".to_vec(),
            BencodeValue::Bytes(name.as_bytes().to_vec()),
        ),
        (
            b"piece length".to_vec(),
            BencodeValue::Int(i64::try_from(piece_len).unwrap_or(16_384)),
        ),
        (b"pieces".to_vec(), BencodeValue::Bytes(pieces)),
    ]));
    let root = BencodeValue::Dict(std::collections::BTreeMap::from([(b"info".to_vec(), info)]));
    bt_bencode::encode_value(&root)
}

async fn spawn_test_session(
    harness: &SimNetHarness,
    clock: &Arc<SimClock>,
    iface: &str,
    ip: IpAddr,
) -> bt_core::SessionHandle {
    harness.add_interface(iface, vec![ip]);
    let transport = Arc::new(harness.transport(clearnet_policy(), iface, empty_tls()));
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0x5EC0_0001);
    sim_disk.set_mounted("/approved", true);
    sim_disk.set_mounted("/forbidden", true);
    let backend = Arc::new(SimStorageBackend::new(sim_disk));
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        backend,
        Arc::clone(clock) as Arc<dyn Clock>,
    ));
    let state = Arc::new(EphemeralStateStore::new_locked());
    let mut opts = SessionOptions::new(SessionConfig::default(), empty_tls());
    opts.enable_tcp_listener = false;
    opts.enable_utp = false;
    opts.enable_dht = false;
    opts.privacy = PrivacyPolicy::default();

    SessionSupervisor::start(
        opts,
        Arc::clone(clock) as Arc<dyn Clock>,
        transport,
        disk,
        state,
    )
    .await
    .unwrap_or_else(|e| panic!("session start failed: {e}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_ipc_zero_tcp_ports_and_owner_roundtrip() {
    let tmp = TempIpcDir::new("ipc");
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x1BC0_0001);
    let session = spawn_test_session(
        &harness,
        &clock,
        "lan0",
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
    )
    .await;

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let server = ControlPlaneServer::start(
        session.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
        auth,
        ControlServerConfig {
            local_ipc: tmp.ipc_endpoint("default"),
            security: SecurityConfig::default(),
            lan_https: None,
            lan_listener_override: None,
            snapshot_tick_ms: 100,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("IPC server start failed: {e}"));

    // Zero open localhost/LAN TCP ports in default local IPC mode!
    assert!(server.lan_listen_addr().is_none());
    assert!(server.tls_identity().is_none());

    let client = ControlClient::for_local_ipc(server.local_ipc_endpoint().clone());
    let st = client
        .status()
        .await
        .unwrap_or_else(|e| panic!("IPC status failed: {e}"));
    assert_eq!(st.stats.total_torrents, 0);
    assert!(st.lan_https_authority.is_none());

    let torrent_bytes = build_test_torrent_bytes("ipc_test.bin", 42, 32 * 1024);
    let add_resp = client
        .add_torrent(&AddTorrentRequest {
            id: Some(7),
            magnet: None,
            torrent_base64: Some(STANDARD.encode(&torrent_bytes)),
            save_path: "/approved/ipc".to_owned(),
            sequential: Some(true),
            paused: Some(false),
            pause_on_metadata: None,
            initial_peers: Vec::new(),
        })
        .await
        .unwrap_or_else(|e| panic!("IPC add torrent failed: {e}"));
    assert_eq!(add_resp.id, 7);

    let list = client
        .list_torrents("")
        .await
        .unwrap_or_else(|e| panic!("IPC list failed: {e}"));
    assert_eq!(list.total_torrents, 1);

    client
        .pause_torrent(7)
        .await
        .unwrap_or_else(|e| panic!("IPC pause failed: {e}"));
    let view = client
        .get_torrent(7)
        .await
        .unwrap_or_else(|e| panic!("IPC get torrent failed: {e}"));
    assert!(view.paused);

    server.shutdown().await;
    session.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lan_https_explicit_ip_p256_spki_pin_and_rejects_wildcard_or_vpn() {
    let vpn_ip = IpAddr::V4(Ipv4Addr::new(10, 66, 0, 2));
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
    let phone_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 88));

    let mock_ifaces = MockInterfaceProvider::new(vec![
        OsInterfaceInfo {
            name: "tun0".to_owned(),
            index: bt_net::InterfaceIndex(1),
            is_up: true,
            ipv4_addrs: vec![Ipv4Addr::new(10, 66, 0, 2)],
            ipv6_addrs: Vec::new(),
            dns_servers: Vec::new(),
            os_luid: None,
            os_guid: None,
        },
        OsInterfaceInfo {
            name: "eth0".to_owned(),
            index: bt_net::InterfaceIndex(2),
            is_up: true,
            ipv4_addrs: vec![Ipv4Addr::new(192, 168, 1, 50)],
            ipv6_addrs: Vec::new(),
            dns_servers: Vec::new(),
            os_luid: None,
            os_guid: None,
        },
    ]);
    let vpn_policy = CompartmentPolicy::VpnInterface {
        if_name: "tun0".to_owned(),
        address_family: AddressFamilyPolicy::Ipv4Only,
        strict_kill_switch: true,
        suppress_v6_if_v4_only: true,
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };

    // Wildcards, multicast, and VPN exit IPs strictly refused with zero socket creation!
    assert!(
        listen_explicit_lan_tcp(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            &vpn_policy,
            &mock_ifaces
        )
        .is_err()
    );
    assert!(
        listen_explicit_lan_tcp(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            &vpn_policy,
            &mock_ifaces
        )
        .is_err()
    );
    assert!(
        listen_explicit_lan_tcp(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)), 0),
            &vpn_policy,
            &mock_ifaces
        )
        .is_err()
    );
    assert!(
        listen_explicit_lan_tcp(SocketAddr::new(vpn_ip, 8443), &vpn_policy, &mock_ifaces).is_err()
    );
    assert!(validate_explicit_lan_bind_addr(SocketAddr::new(lan_ip, 8443), &[vpn_ip]).is_ok());

    assert!(LanTlsIdentity::generate(IpAddr::V4(Ipv4Addr::UNSPECIFIED), None).is_err());
    assert!(LanTlsIdentity::generate(lan_ip, Some("not-mdns.com")).is_err());

    let tmp = TempIpcDir::new("lan_tls");
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x1A4_7150);
    let session = spawn_test_session(&harness, &clock, "eth0", lan_ip).await;
    harness.add_interface("phone0", vec![phone_ip]);

    let sim_lan_transport = harness.transport(clearnet_policy(), "eth0", empty_tls());
    let sim_listener = sim_lan_transport
        .listen_tcp_explicit(SocketAddr::new(lan_ip, 8443))
        .unwrap_or_else(|e| panic!("explicit sim listen failed: {e}"));

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let admin_cred = auth
        .mint_credential(RbacScope::Admin, false, None)
        .unwrap_or_else(|e| panic!("mint failed: {e}"));

    let server = ControlPlaneServer::start(
        session.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
        auth,
        ControlServerConfig {
            local_ipc: tmp.ipc_endpoint("lan_tls"),
            security: SecurityConfig::default(),
            lan_https: Some(LanHttpsConfig {
                bind_ip: lan_ip,
                bind_port: 8443,
                mdns_hostname: Some("mybt.local".to_owned()),
                compartment_policy: vpn_policy,
                os_interfaces: Some(mock_ifaces.snapshot()),
                tls_identity: None,
            }),
            lan_listener_override: Some(sim_listener),
            snapshot_tick_ms: 100,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("server start failed: {e}"));

    let bound_addr = server
        .lan_listen_addr()
        .unwrap_or_else(|| panic!("expected explicit LAN listen addr"));
    assert_eq!(bound_addr, SocketAddr::new(lan_ip, 8443));

    let tls_id = server
        .tls_identity()
        .unwrap_or_else(|| panic!("missing LAN TLS identity"));
    assert_eq!(tls_id.spki_sha256_hex.len(), 64);

    // Client pinned to wrong SPKI SHA-256 MUST fail TLS handshake!
    let wrong_tls = StrictTlsConfig::with_pinned_spki_sha256([0xFF_u8; 32])
        .unwrap_or_else(|e| panic!("wrong pin cfg failed: {e}"));
    let phone_transport_bad =
        Arc::new(harness.transport(clearnet_policy(), "phone0", wrong_tls.clone()));
    let bad_client =
        ControlClient::for_lan_https(phone_transport_bad, bound_addr, "192.168.1.50", wrong_tls)
            .with_bearer_token(&admin_cred.raw_token);
    assert!(bad_client.status().await.is_err());

    // Client pinned to exact server SPKI SHA-256 succeeds over TLS!
    let good_tls = tls_id
        .client_pinned_tls()
        .unwrap_or_else(|e| panic!("good pin cfg failed: {e}"));
    let phone_transport =
        Arc::new(harness.transport(clearnet_policy(), "phone0", good_tls.clone()));
    let good_client =
        ControlClient::for_lan_https(phone_transport, bound_addr, "mybt.local", good_tls)
            .with_host_header("mybt.local:8443")
            .with_origin_header(Some("https://mybt.local:8443".to_owned()))
            .with_bearer_token(&admin_cred.raw_token);

    let st = good_client
        .status()
        .await
        .unwrap_or_else(|e| panic!("TLS status failed: {e}"));
    assert_eq!(
        st.cert_spki_sha256.as_deref(),
        Some(tls_id.spki_sha256_hex.as_str())
    );

    server.shutdown().await;
    session.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn qr_pairing_120s_expiry_and_single_use_replay_rejected() {
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 51));
    let phone_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 89));
    let tmp = TempIpcDir::new("qr");
    let clock = Arc::new(SimClock::new());
    clock.advance_ms(50_000);
    let harness = SimNetHarness::new(0x0B00_0001);
    let session = spawn_test_session(&harness, &clock, "lan0", lan_ip).await;
    harness.add_interface("phone0", vec![phone_ip]);

    let sim_lan_transport = harness.transport(clearnet_policy(), "lan0", empty_tls());
    let sim_listener = sim_lan_transport
        .listen_tcp_explicit(SocketAddr::new(lan_ip, 8444))
        .unwrap_or_else(|e| panic!("listen failed: {e}"));

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let server = ControlPlaneServer::start(
        session.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
        auth,
        ControlServerConfig {
            local_ipc: tmp.ipc_endpoint("qr"),
            security: SecurityConfig::default(),
            lan_https: Some(LanHttpsConfig {
                bind_ip: lan_ip,
                bind_port: 8444,
                mdns_hostname: None,
                compartment_policy: clearnet_policy(),
                os_interfaces: Some(Vec::new()),
                tls_identity: None,
            }),
            lan_listener_override: Some(sim_listener),
            snapshot_tick_ms: 100,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("server start failed: {e}"));

    let tls_id = server
        .tls_identity()
        .unwrap_or_else(|| panic!("missing tls"));
    let good_tls = tls_id
        .client_pinned_tls()
        .unwrap_or_else(|e| panic!("pin err: {e}"));
    let phone_t = Arc::new(harness.transport(clearnet_policy(), "phone0", good_tls.clone()));
    let phone = ControlClient::for_lan_https(
        phone_t,
        SocketAddr::new(lan_ip, 8444),
        "192.168.1.51",
        good_tls,
    );

    // Admin creates single-use 120s QR pairing URL.
    let ticket1 = server
        .create_qr_pairing(RbacScope::StandardRemote)
        .unwrap_or_else(|e| panic!("QR create failed: {e}"));
    let expected_prefix = format!(
        "https://192.168.1.51:8444/pair?fp={}#",
        tls_id.spki_sha256_hex
    );
    assert!(ticket1.pairing_url.starts_with(&expected_prefix));
    assert_eq!(ticket1.expires_at_ms, 50_000_u64.saturating_add(120_000));

    // Redeem inside 120s window -> sets HttpOnly; SameSite=Strict; Secure cookie!
    let pair_resp = phone
        .request_json(
            "POST",
            "/pair",
            &serde_json::json!({ "code": ticket1.code }),
        )
        .await
        .unwrap_or_else(|e| panic!("pair POST failed: {e}"));
    assert_eq!(pair_resp.status, 200);
    let raw_set_cookie = pair_resp
        .set_cookies
        .first()
        .unwrap_or_else(|| panic!("expected Set-Cookie header"));
    assert!(raw_set_cookie.contains("HttpOnly"));
    assert!(raw_set_cookie.contains("SameSite=Strict"));
    assert!(raw_set_cookie.contains("Secure"));
    let cookie_val = pair_resp
        .session_cookie_value()
        .unwrap_or_else(|| panic!("expected bt_session cookie"));

    // Replay same QR code -> strictly rejected (401)!
    let replay_resp = phone
        .request_json(
            "POST",
            "/pair",
            &serde_json::json!({ "code": ticket1.code }),
        )
        .await
        .unwrap_or_else(|e| panic!("replay req failed: {e}"));
    assert_eq!(replay_resp.status, 401);

    // Cookie minted from QR pairing works on authenticated routes.
    let paired_client = phone.clone().with_session_cookie(cookie_val);
    let list_ok = paired_client
        .raw_request("GET", "/api/v1/torrents", &[], None)
        .await
        .unwrap_or_else(|e| panic!("paired GET failed: {e}"));
    assert_eq!(list_ok.status, 200);

    // Ticket 2 expires after exactly 120s -> rejected (401)!
    let ticket2 = server
        .create_qr_pairing(RbacScope::ReadOnly)
        .unwrap_or_else(|e| panic!("QR create 2 failed: {e}"));
    clock.advance_ms(120_000);
    let expired_resp = phone
        .request_json(
            "POST",
            "/pair",
            &serde_json::json!({ "code": ticket2.code }),
        )
        .await
        .unwrap_or_else(|e| panic!("expired req failed: {e}"));
    assert_eq!(expired_resp.status, 401);

    server.shutdown().await;
    session.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn argon2id_off_thread_and_capped_lru_decaying_rate_limiter() {
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 52));
    let attacker_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 200));
    let tmp = TempIpcDir::new("argon");
    let clock = Arc::new(SimClock::new());
    clock.advance_ms(1_000);
    let harness = SimNetHarness::new(0xA460_21D0);
    let session = spawn_test_session(&harness, &clock, "lan0", lan_ip).await;
    harness.add_interface("att0", vec![attacker_ip]);

    let sim_lan_transport = harness.transport(clearnet_policy(), "lan0", empty_tls());
    let sim_listener = sim_lan_transport
        .listen_tcp_explicit(SocketAddr::new(lan_ip, 8445))
        .unwrap_or_else(|e| panic!("listen failed: {e}"));

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig {
            max_tracked_ips: 4,
            max_tokens: 3,
            refill_ms_per_token: 5_000,
        },
    ));
    let pw_rec =
        PasswordRecord::hash_off_thread("correct-horse-battery".to_owned(), RbacScope::Admin)
            .await
            .unwrap_or_else(|e| panic!("Argon2id hash failed: {e}"));
    auth.set_password_record(pw_rec);

    // Flood 20 distinct IPs into rate limiter with max_tracked_ips = 4: memory strictly capped!
    for octet in 1..=20_u8 {
        let _ = auth.enforce_auth_rate_limit(IpAddr::V4(Ipv4Addr::new(203, 0, 113, octet)));
    }
    assert!(auth.rate_limiter().tracked_ip_count() <= 4);

    let server = ControlPlaneServer::start(
        session.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
        auth,
        ControlServerConfig {
            local_ipc: tmp.ipc_endpoint("argon"),
            security: SecurityConfig::default(),
            lan_https: Some(LanHttpsConfig {
                bind_ip: lan_ip,
                bind_port: 8445,
                mdns_hostname: None,
                compartment_policy: clearnet_policy(),
                os_interfaces: Some(Vec::new()),
                tls_identity: None,
            }),
            lan_listener_override: Some(sim_listener),
            snapshot_tick_ms: 100,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("server failed: {e}"));

    let tls_id = server
        .tls_identity()
        .unwrap_or_else(|| panic!("missing tls"));
    let good_tls = tls_id
        .client_pinned_tls()
        .unwrap_or_else(|e| panic!("pin err: {e}"));
    let att_t = Arc::new(harness.transport(clearnet_policy(), "att0", good_tls.clone()));
    let client = ControlClient::for_lan_https(
        att_t,
        SocketAddr::new(lan_ip, 8445),
        "192.168.1.52",
        good_tls,
    );

    // 3 wrong attempts => 401 Unauthorized, 4th immediate attempt => 429 RateLimited!
    for _ in 0..3 {
        let r = client
            .request_json(
                "POST",
                "/api/v1/auth/login",
                &serde_json::json!({ "password": "wrong" }),
            )
            .await
            .unwrap_or_else(|e| panic!("login req failed: {e}"));
        assert_eq!(r.status, 401);
    }
    let blocked = client
        .request_json(
            "POST",
            "/api/v1/auth/login",
            &serde_json::json!({ "password": "correct-horse-battery" }),
        )
        .await
        .unwrap_or_else(|e| panic!("rate-limited req failed: {e}"));
    assert_eq!(blocked.status, 429);

    // Advance virtual clock by 5_000 ms (1 recovered token) => Argon2id succeeds off-thread!
    clock.advance_ms(5_000);
    let ok = client
        .request_json(
            "POST",
            "/api/v1/auth/login",
            &serde_json::json!({ "password": "correct-horse-battery" }),
        )
        .await
        .unwrap_or_else(|e| panic!("recovered login req failed: {e}"));
    assert_eq!(ok.status, 200);
    assert!(ok.session_cookie_value().is_some());

    server.shutdown().await;
    session.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn csrf_origin_sec_fetch_site_dns_rebinding_and_trusted_proxy_cidr_enforcement() {
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 53));
    let untrusted_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
    let proxy_ip = IpAddr::V4(Ipv4Addr::new(10, 77, 0, 5));

    let tmp = TempIpcDir::new("csrf");
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0xC5EF_0001);
    let session = spawn_test_session(&harness, &clock, "lan0", lan_ip).await;
    harness.add_interface("untrusted0", vec![untrusted_ip]);
    harness.add_interface("proxy0", vec![proxy_ip]);

    let sim_lan_transport = harness.transport(clearnet_policy(), "lan0", empty_tls());
    let sim_listener = sim_lan_transport
        .listen_tcp_explicit(SocketAddr::new(lan_ip, 8446))
        .unwrap_or_else(|e| panic!("listen failed: {e}"));

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let cookie_cred = auth
        .mint_credential(RbacScope::Admin, true, None)
        .unwrap_or_else(|e| panic!("mint cookie failed: {e}"));

    let trusted_cidr =
        CidrPrefix::parse("10.77.0.0/16").unwrap_or_else(|e| panic!("cidr parse failed: {e}"));
    let security = SecurityConfig {
        allowed_hosts: vec!["192.168.1.53:8446".to_owned()],
        allowed_origins: vec!["https://192.168.1.53:8446".to_owned()],
        base_url: Some("https://remote.example.test/bt".to_owned()),
        trusted_proxy_cidrs: vec![trusted_cidr],
        trusted_proxy_header: TrustedProxyHeader::XForwardedFor,
        approved_save_roots: vec![PathBuf::from("/approved")],
        allow_standard_remote_delete_files: false,
        require_local_ipc_auth: false,
        enable_qbt_compat: false,
        overlay_authorities: Vec::new(),
    };

    let server = ControlPlaneServer::start(
        session.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
        auth,
        ControlServerConfig {
            local_ipc: tmp.ipc_endpoint("csrf"),
            security,
            lan_https: Some(LanHttpsConfig {
                bind_ip: lan_ip,
                bind_port: 8446,
                mdns_hostname: None,
                compartment_policy: clearnet_policy(),
                os_interfaces: Some(Vec::new()),
                tls_identity: None,
            }),
            lan_listener_override: Some(sim_listener),
            snapshot_tick_ms: 100,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("server start failed: {e}"));

    let tls_id = server
        .tls_identity()
        .unwrap_or_else(|| panic!("missing tls"));
    let good_tls = tls_id
        .client_pinned_tls()
        .unwrap_or_else(|e| panic!("pin err: {e}"));
    let addr = SocketAddr::new(lan_ip, 8446);

    let untrusted_t =
        Arc::new(harness.transport(clearnet_policy(), "untrusted0", good_tls.clone()));
    let att = ControlClient::for_lan_https(untrusted_t, addr, "192.168.1.53", good_tls.clone())
        .with_session_cookie(&cookie_cred.raw_token);

    // 1. DNS rebinding: invalid Host header MUST fail closed with 403!
    let rebind = att
        .clone()
        .with_host_header("evil.rebind.attacker:8446")
        .raw_request("GET", "/api/v1/status", &[], None)
        .await
        .unwrap_or_else(|e| panic!("rebind req failed: {e}"));
    assert_eq!(rebind.status, 403);

    // 2. CSRF: cross-origin `Origin` on mutation -> 403!
    let evil_origin = att
        .clone()
        .with_origin_header(Some("https://evil.attacker.com".to_owned()))
        .raw_request("POST", "/api/v1/torrents/1/pause", &[], Some(b"{}"))
        .await
        .unwrap_or_else(|e| panic!("evil origin req failed: {e}"));
    assert_eq!(evil_origin.status, 403);

    // 3. CSRF: Cookie mutation missing `Origin` and without `Sec-Fetch-Site: same-origin` -> 403!
    let missing_origin = att
        .clone()
        .with_origin_header(None)
        .raw_request("POST", "/api/v1/torrents/1/pause", &[], Some(b"{}"))
        .await
        .unwrap_or_else(|e| panic!("missing origin req failed: {e}"));
    assert_eq!(missing_origin.status, 403);

    // 4. CSRF: `Sec-Fetch-Site: cross-site` -> 403!
    let cross_site = att
        .raw_request(
            "POST",
            "/api/v1/torrents/1/pause",
            &[("Sec-Fetch-Site", "cross-site")],
            Some(b"{}"),
        )
        .await
        .unwrap_or_else(|e| panic!("cross-site req failed: {e}"));
    assert_eq!(cross_site.status, 403);

    // 5. CSRF: Simple form content-type on cookie mutation -> 403!
    let form_ct = att
        .raw_request(
            "POST",
            "/api/v1/torrents/1/pause",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            Some(b"a=1"),
        )
        .await
        .unwrap_or_else(|e| panic!("form ct req failed: {e}"));
    assert_eq!(form_ct.status, 403);

    // 6. Spoofed X-Forwarded-For from UNTRUSTED peer IP MUST be ignored!
    let spoof_status = att
        .raw_request(
            "GET",
            "/api/v1/status",
            &[("X-Forwarded-For", "127.0.0.1, 1.2.3.4")],
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("spoof status failed: {e}"));
    assert_eq!(spoof_status.status, 200);
    let parsed_untrusted: bt_api::StatusResponse = spoof_status
        .json()
        .unwrap_or_else(|e| panic!("status json failed: {e}"));
    assert_eq!(parsed_untrusted.client_ip, untrusted_ip.to_string());

    // 7. BASE_URL host + path stripping + trusted proxy CIDR (`10.77.0.5`) honors `X-Forwarded-For`!
    let proxy_t = Arc::new(harness.transport(clearnet_policy(), "proxy0", good_tls.clone()));
    let via_proxy = ControlClient::for_lan_https(proxy_t, addr, "192.168.1.53", good_tls)
        .with_host_header("remote.example.test")
        .with_origin_header(Some("https://remote.example.test".to_owned()))
        .with_session_cookie(&cookie_cred.raw_token);
    let proxy_resp = via_proxy
        .raw_request(
            "GET",
            "/bt/api/v1/status",
            &[("X-Forwarded-For", "203.0.113.44, 10.77.0.9")],
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("proxy status failed: {e}"));
    assert_eq!(proxy_resp.status, 200);
    let parsed_proxy: bt_api::StatusResponse = proxy_resp
        .json()
        .unwrap_or_else(|e| panic!("proxy status json failed: {e}"));
    assert_eq!(parsed_proxy.client_ip, "203.0.113.44");

    server.shutdown().await;
    session.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rbac_fail_closed_for_read_only_stream_only_and_standard_remote() {
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 54));
    let client_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 90));
    let tmp = TempIpcDir::new("rbac");
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x0BAC_0001);
    let session = spawn_test_session(&harness, &clock, "lan0", lan_ip).await;
    harness.add_interface("cli0", vec![client_ip]);

    let sim_lan_transport = harness.transport(clearnet_policy(), "lan0", empty_tls());
    let sim_listener = sim_lan_transport
        .listen_tcp_explicit(SocketAddr::new(lan_ip, 8447))
        .unwrap_or_else(|e| panic!("listen failed: {e}"));

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let ro_tok = auth
        .mint_credential(RbacScope::ReadOnly, false, None)
        .unwrap_or_else(|e| panic!("{e}"));
    let st_tok = auth
        .mint_credential(RbacScope::StreamOnly, false, None)
        .unwrap_or_else(|e| panic!("{e}"));
    let sr_tok = auth
        .mint_credential(RbacScope::StandardRemote, false, None)
        .unwrap_or_else(|e| panic!("{e}"));
    let ad_tok = auth
        .mint_credential(RbacScope::Admin, false, None)
        .unwrap_or_else(|e| panic!("{e}"));

    let security = SecurityConfig {
        approved_save_roots: vec![PathBuf::from("/approved")],
        allow_standard_remote_delete_files: false,
        ..SecurityConfig::default()
    };

    let server = ControlPlaneServer::start(
        session.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
        auth,
        ControlServerConfig {
            local_ipc: tmp.ipc_endpoint("rbac"),
            security,
            lan_https: Some(LanHttpsConfig {
                bind_ip: lan_ip,
                bind_port: 8447,
                mdns_hostname: None,
                compartment_policy: clearnet_policy(),
                os_interfaces: Some(Vec::new()),
                tls_identity: None,
            }),
            lan_listener_override: Some(sim_listener),
            snapshot_tick_ms: 100,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("server failed: {e}"));

    let tls_id = server
        .tls_identity()
        .unwrap_or_else(|| panic!("missing tls"));
    let good_tls = tls_id
        .client_pinned_tls()
        .unwrap_or_else(|e| panic!("pin err: {e}"));
    let cli_t = Arc::new(harness.transport(clearnet_policy(), "cli0", good_tls.clone()));
    let base_client = ControlClient::for_lan_https(
        cli_t,
        SocketAddr::new(lan_ip, 8447),
        "192.168.1.54",
        good_tls,
    );

    let raw_torrent = STANDARD.encode(build_test_torrent_bytes("rbac.bin", 77, 16 * 1024));

    // ReadOnly: can list, MUST fail closed (403) on add / stream / admin!
    let ro = base_client.clone().with_bearer_token(&ro_tok.raw_token);
    assert_eq!(
        ro.raw_request("GET", "/api/v1/torrents", &[], None)
            .await
            .unwrap_or_else(|e| panic!("{e}"))
            .status,
        200
    );
    assert_eq!(
        ro.raw_request("GET", "/api/v1/torrents/1/stream", &[], None)
            .await
            .unwrap_or_else(|e| panic!("{e}"))
            .status,
        403
    );
    assert_eq!(
        ro.request_json(
            "POST",
            "/api/v1/torrents",
            &serde_json::json!({
                "torrent_base64": raw_torrent, "save_path": "/approved/x"
            })
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"))
        .status,
        403
    );

    // StreamOnly: MUST fail closed (403) on mutations and admin/secrets!
    let st = base_client.clone().with_bearer_token(&st_tok.raw_token);
    assert_eq!(
        st.request_json(
            "POST",
            "/api/v1/torrents",
            &serde_json::json!({
                "torrent_base64": raw_torrent, "save_path": "/approved/x"
            })
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"))
        .status,
        403
    );
    assert_eq!(
        st.raw_request("GET", "/api/v1/admin/secrets", &[], None)
            .await
            .unwrap_or_else(|e| panic!("{e}"))
            .status,
        403
    );

    // StandardRemote: allowed inside `/approved`, denied outside or with traversal or `delete_files=true` or Admin actions!
    let sr = base_client.clone().with_bearer_token(&sr_tok.raw_token);
    let add_ok = sr
        .add_torrent(&AddTorrentRequest {
            id: Some(55),
            magnet: None,
            torrent_base64: Some(raw_torrent.clone()),
            save_path: "/approved/media".to_owned(),
            sequential: Some(false),
            paused: Some(false),
            pause_on_metadata: None,
            initial_peers: Vec::new(),
        })
        .await
        .unwrap_or_else(|e| panic!("StandardRemote approved root add failed: {e}"));
    assert_eq!(add_ok.id, 55);

    // Traversal / outside save root MUST fail closed!
    for bad_path in ["/forbidden/hack", "/approved/../forbidden/hack"] {
        let resp = sr
            .request_json(
                "POST",
                "/api/v1/torrents",
                &serde_json::json!({
                    "torrent_base64": raw_torrent,
                    "save_path": bad_path
                }),
            )
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(
            resp.status == 400 || resp.status == 403,
            "unexpected status {} for bad save_path {bad_path}",
            resp.status
        );
    }

    // StandardRemote delete_files=true MUST be forbidden (403); delete_files=false allowed!
    assert_eq!(
        sr.raw_request("DELETE", "/api/v1/torrents/55?delete_files=true", &[], None)
            .await
            .unwrap_or_else(|e| panic!("{e}"))
            .status,
        403
    );
    assert_eq!(
        sr.raw_request("PUT", "/api/v1/admin/network", &[], Some(b"{}"))
            .await
            .unwrap_or_else(|e| panic!("{e}"))
            .status,
        403
    );
    assert_eq!(
        sr.raw_request("PUT", "/api/v1/admin/hooks", &[], Some(b"{}"))
            .await
            .unwrap_or_else(|e| panic!("{e}"))
            .status,
        403
    );
    assert_eq!(
        sr.raw_request("GET", "/api/v1/admin/secrets", &[], None)
            .await
            .unwrap_or_else(|e| panic!("{e}"))
            .status,
        403
    );
    assert_eq!(
        sr.raw_request("GET", "/api/v1/auth/tokens", &[], None)
            .await
            .unwrap_or_else(|e| panic!("{e}"))
            .status,
        403
    );
    assert_eq!(
        sr.raw_request(
            "POST",
            "/api/v1/auth/tokens",
            &[],
            Some(b"{\"scope\":\"Admin\"}")
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"))
        .status,
        403
    );
    assert_eq!(
        sr.raw_request("POST", "/api/v1/auth/pair-qr", &[], Some(b"{}"))
            .await
            .unwrap_or_else(|e| panic!("{e}"))
            .status,
        403
    );
    assert_eq!(
        sr.raw_request("POST", "/api/v1/admin/shutdown", &[], Some(b"{}"))
            .await
            .unwrap_or_else(|e| panic!("{e}"))
            .status,
        403
    );

    sr.remove_torrent(55, false)
        .await
        .unwrap_or_else(|e| panic!("StandardRemote delete_files=false failed: {e}"));

    // Admin succeeds on privileged admin & token routes!
    let ad = base_client.with_bearer_token(&ad_tok.raw_token);
    assert_eq!(
        ad.raw_request("PUT", "/api/v1/admin/network", &[], Some(b"{}"))
            .await
            .unwrap_or_else(|e| panic!("{e}"))
            .status,
        200
    );
    assert_eq!(
        ad.raw_request("GET", "/api/v1/admin/secrets", &[], None)
            .await
            .unwrap_or_else(|e| panic!("{e}"))
            .status,
        200
    );
    assert_eq!(
        ad.raw_request("GET", "/api/v1/auth/tokens", &[], None)
            .await
            .unwrap_or_else(|e| panic!("{e}"))
            .status,
        200
    );

    server.shutdown().await;
    session.shutdown().await;
}
