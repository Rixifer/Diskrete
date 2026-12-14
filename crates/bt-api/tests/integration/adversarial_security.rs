//! Adversarial Security & Penetration Testing Suite (`bt-api`):
//! - DNS rebinding (`Host` variations, `[ip]evil`, malformed ports, duplicate/missing `Host`)
//! - CSRF & cross-origin bypasses (`Origin` authority tricks, `Sec-Fetch-Site`, simple form CTs, missing `Origin`)
//! - `X-Forwarded-For` / `Forwarded` IP spoofing from untrusted peers vs trusted CIDR proxies
//! - Full RBAC privilege-escalation matrix + `approved_save_roots` prefix confusion & traversal
//!   + concurrent QR pairing race/replay/expiry
//! - Rate-limiter 20,000-IP flood memory cap (`<= DEFAULT_RATE_LIMITER_MAX_IPS`) + zero admin lockout
//! - HTTP request-smuggling / 16 KiB header-cap / 16 MiB body-cap / unmasked & oversized WS frame hardening

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_api::stream_io::{StreamIo, TransportStreamIo};
use bt_api::{
    AddTorrentRequest, ApiError, AuthStore, CidrPrefix, ControlClient, ControlError,
    ControlPlaneServer, ControlServerConfig, DEFAULT_RATE_LIMITER_MAX_IPS, LanHttpsConfig,
    MAX_HTTP_BODY_BYTES, MAX_HTTP_HEADER_BYTES, MAX_UNAUTH_BODY_BYTES, MAX_WS_FRAME_BYTES,
    PasswordRecord, RateLimitConfig, RbacScope, SecurityConfig, TrustedProxyHeader, WsOpcode,
    encode_ws_frame, parse_http_request_head, try_decode_ws_frame,
};
use bt_bencode::BencodeValue;
use bt_core::{SessionConfig, SessionOptions, SessionSupervisor};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_net::{
    CompartmentPolicy, DnsPolicy, NetTransport as _, RustlsTransportStream, SimNetHarness,
    StrictTlsConfig, TargetEndpoint,
};
use bt_sim::{Clock, SimClock, SimDisk, SimDiskConfig, SimRng, VirtualStorage as _};
use bt_state::EphemeralStateStore;
use bt_sys::LocalIpcEndpoint;
use bt_sys::ipc::LocalIpcStream;
use sha1::{Digest as _, Sha1};

struct TempSecDir(PathBuf);

impl TempSecDir {
    fn new(tag: &str) -> Self {
        let mut raw = [0_u8; 4];
        let _ = getrandom::fill(&mut raw);
        let id = u32::from_le_bytes(raw);
        let dir = std::env::temp_dir().join(format!("bt_api_adv_{tag}_{id:08x}"));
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
            let name = format!(r"\\.\pipe\bt-adv-{tag}-{id:08x}");
            LocalIpcEndpoint::from_raw(&name)
                .unwrap_or_else(|e| panic!("pipe endpoint failed: {e}"))
        }
    }
}

impl Drop for TempSecDir {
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

fn build_torrent_b64(name: &str) -> String {
    let mut payload = vec![0_u8; 16 * 1024];
    SimRng::fill_pattern_at(0xAD5E_0001, 0, &mut payload);
    let h: [u8; 20] = Sha1::digest(&payload).into();
    let info = BencodeValue::Dict(std::collections::BTreeMap::from([
        (
            b"length".to_vec(),
            BencodeValue::Int(i64::try_from(payload.len()).unwrap_or(0)),
        ),
        (
            b"name".to_vec(),
            BencodeValue::Bytes(name.as_bytes().to_vec()),
        ),
        (b"piece length".to_vec(), BencodeValue::Int(16_384)),
        (b"pieces".to_vec(), BencodeValue::Bytes(h.to_vec())),
    ]));
    let root = BencodeValue::Dict(std::collections::BTreeMap::from([(b"info".to_vec(), info)]));
    STANDARD.encode(bt_bencode::encode_value(&root))
}

async fn spawn_session(
    harness: &SimNetHarness,
    clock: &Arc<SimClock>,
    if_name: &str,
    ip: IpAddr,
    approved_root: &str,
) -> bt_core::SessionHandle {
    harness.add_interface(if_name, vec![ip]);
    let transport = Arc::new(harness.transport(clearnet_policy(), if_name, empty_tls()));
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0xAD5E_D15C);
    sim_disk.set_mounted(approved_root, true);
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        Arc::new(SimStorageBackend::new(sim_disk)),
        Arc::clone(clock) as Arc<dyn Clock>,
    ));
    let mut opts = SessionOptions::new(SessionConfig::default(), empty_tls());
    opts.enable_tcp_listener = false;
    opts.enable_utp = false;
    opts.enable_dht = false;
    SessionSupervisor::start(
        opts,
        Arc::clone(clock) as Arc<dyn Clock>,
        transport,
        disk,
        Arc::new(EphemeralStateStore::new_locked()),
    )
    .await
    .unwrap_or_else(|e| panic!("session start failed: {e}"))
}

async fn send_raw_wire_http(stream: &mut dyn StreamIo, wire: &[u8]) -> Option<u16> {
    if stream.write_all_bytes(wire).await.is_err() {
        return None;
    }
    let _ = stream.flush_stream().await;
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 4096];
    loop {
        match stream.read_bytes(&mut tmp).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if let Some(s) = tmp.get(..n) {
                    buf.extend_from_slice(s);
                }
                if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 16_384 {
                    break;
                }
            }
        }
    }
    let head = String::from_utf8_lossy(&buf);
    head.lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_rebinding_host_tricks_and_duplicate_host_rejected() {
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 53));
    let att_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44));
    let tmp = TempSecDir::new("dns_rebind");
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x0D15_EB1D);
    let session = spawn_session(&harness, &clock, "lan0", lan_ip, "/approved").await;
    harness.add_interface("att0", vec![att_ip]);

    let lan_transport = harness.transport(clearnet_policy(), "lan0", empty_tls());
    let listener = lan_transport
        .listen_tcp_explicit(SocketAddr::new(lan_ip, 8450))
        .unwrap_or_else(|e| panic!("listen failed: {e}"));

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let admin_cred = auth
        .mint_credential(RbacScope::Admin, false, None)
        .unwrap_or_else(|e| panic!("mint admin failed: {e}"));

    let security = SecurityConfig {
        allowed_hosts: vec![
            "192.168.1.53:8450".to_owned(),
            "[::1]".to_owned(),
            "bt.internal".to_owned(),
        ],
        allowed_origins: vec!["https://192.168.1.53:8450".to_owned()],
        base_url: None,
        trusted_proxy_cidrs: Vec::new(),
        trusted_proxy_header: TrustedProxyHeader::None,
        approved_save_roots: vec![PathBuf::from("/approved")],
        allow_standard_remote_delete_files: false,
        require_local_ipc_auth: false,
        enable_qbt_compat: false,
        overlay_authorities: Vec::new(),
    };

    // Direct Host authority trick matrix.
    for evil_host in [
        "",
        "evil.example",
        "127.0.0.1.evil.com",
        "192.168.1.53.evil.com:8450",
        "[192.168.1.53]evil.com:8450",
        "[::1]evil.com:8450",
        "[::1",
        "[::1]]:8450",
        "192.168.1.53:abc",
        "192.168.1.53:99999",
        "192.168.1.53:0",
        "192.168.1.53:",
        "user@192.168.1.53:8450",
        "192.168.1.53:8450, evil.com",
        "192.168.1.53:9999", // wrong port when rule pinned :8450
    ] {
        assert!(
            security
                .validate_host_header(Some(evil_host), false)
                .is_err(),
            "host '{evil_host}' must be rejected"
        );
    }
    // IPv6 bracket without pinned port permits explicit port on valid bracketed literal.
    assert!(
        security
            .validate_host_header(Some("[::1]:8450"), false)
            .is_ok()
    );
    assert!(
        security
            .validate_host_header(Some("[::1]:8450"), true)
            .is_ok()
    );
    assert!(
        security
            .validate_host_header(Some("[::1]evil:8450"), true)
            .is_err()
    );

    let server = ControlPlaneServer::start(
        session.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
        auth,
        ControlServerConfig {
            local_ipc: tmp.ipc_endpoint("rebind"),
            security,
            lan_https: Some(LanHttpsConfig {
                bind_ip: lan_ip,
                bind_port: 8450,
                mdns_hostname: None,
                compartment_policy: clearnet_policy(),
                os_interfaces: Some(Vec::new()),
                tls_identity: None,
            }),
            lan_listener_override: Some(listener),
            snapshot_tick_ms: 100,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("server start failed: {e}"));

    let good_tls = server
        .tls_identity()
        .unwrap_or_else(|| panic!("missing tls"))
        .client_pinned_tls()
        .unwrap_or_else(|e| panic!("pin err: {e}"));
    let att_t = Arc::new(harness.transport(clearnet_policy(), "att0", good_tls.clone()));
    let addr = SocketAddr::new(lan_ip, 8450);

    for bad_host in [
        "evil.example",
        "127.0.0.1.evil.com",
        "[192.168.1.53]evil.com:8450",
        "192.168.1.53:abc",
        "[::1",
        "192.168.1.53:8450/evil",
    ] {
        let client = ControlClient::for_lan_https(
            Arc::clone(&att_t) as Arc<dyn bt_net::NetTransport>,
            addr,
            "192.168.1.53",
            good_tls.clone(),
        )
        .with_bearer_token(&admin_cred.raw_token)
        .with_host_header(bad_host);
        let resp = client
            .raw_request("GET", "/api/v1/status", &[], None)
            .await
            .unwrap_or_else(|e| panic!("request error for '{bad_host}': {e}"));
        assert_eq!(resp.status, 403, "expected 403 for Host '{bad_host}'");
    }

    // Raw TLS duplicate Host & missing Host must be rejected before routing.
    for raw_wire in [
        format!(
            "GET /api/v1/status HTTP/1.1\r\nHost: 192.168.1.53:8450\r\nHost: 192.168.1.53:8450\r\nAuthorization: Bearer {}\r\n\r\n",
            admin_cred.raw_token
        ),
        format!(
            "GET /api/v1/status HTTP/1.1\r\nAuthorization: Bearer {}\r\n\r\n",
            admin_cred.raw_token
        ),
    ] {
        let tcp = att_t
            .connect_tcp(TargetEndpoint::SocketAddr(addr))
            .await
            .unwrap_or_else(|e| panic!("connect failed: {e}"));
        let tls_s = RustlsTransportStream::connect(tcp, &good_tls, "192.168.1.53")
            .await
            .unwrap_or_else(|e| panic!("tls failed: {e}"));
        let mut io = TransportStreamIo(tls_s);
        let status = send_raw_wire_http(&mut io, raw_wire.as_bytes()).await;
        assert_eq!(status, Some(403));
    }

    server.shutdown().await;
    session.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn csrf_origin_bypass_and_x_forwarded_ip_spoofing_blocked() {
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 54));
    let att_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
    let proxy_ip = IpAddr::V4(Ipv4Addr::new(10, 88, 0, 5));
    let tmp = TempSecDir::new("csrf_xff");
    let clock = Arc::new(SimClock::new());
    clock.advance_ms(10_000);
    let harness = SimNetHarness::new(0xC5EF_7777);
    let session = spawn_session(&harness, &clock, "lan0", lan_ip, "/approved").await;
    harness.add_interface("att0", vec![att_ip]);
    harness.add_interface("proxy0", vec![proxy_ip]);

    let lan_t = harness.transport(clearnet_policy(), "lan0", empty_tls());
    let listener = lan_t
        .listen_tcp_explicit(SocketAddr::new(lan_ip, 8451))
        .unwrap_or_else(|e| panic!("listen failed: {e}"));

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig {
            max_tracked_ips: 32,
            max_tokens: 2,
            refill_ms_per_token: 60_000,
        },
    ));
    let pw = PasswordRecord::hash_off_thread("hunter2-hardened".to_owned(), RbacScope::Admin)
        .await
        .unwrap_or_else(|e| panic!("hash failed: {e}"));
    auth.set_password_record(pw);
    let cookie_cred = auth
        .mint_credential(RbacScope::Admin, true, None)
        .unwrap_or_else(|e| panic!("mint cookie failed: {e}"));

    let trusted_cidr =
        CidrPrefix::parse("10.88.0.0/16").unwrap_or_else(|e| panic!("cidr parse failed: {e}"));
    let security = SecurityConfig {
        allowed_hosts: vec!["192.168.1.54:8451".to_owned()],
        allowed_origins: vec!["https://192.168.1.54:8451".to_owned()],
        base_url: None,
        trusted_proxy_cidrs: vec![trusted_cidr],
        trusted_proxy_header: TrustedProxyHeader::Forwarded,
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
            local_ipc: tmp.ipc_endpoint("csrf_xff"),
            security,
            lan_https: Some(LanHttpsConfig {
                bind_ip: lan_ip,
                bind_port: 8451,
                mdns_hostname: None,
                compartment_policy: clearnet_policy(),
                os_interfaces: Some(Vec::new()),
                tls_identity: None,
            }),
            lan_listener_override: Some(listener),
            snapshot_tick_ms: 100,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("server start failed: {e}"));

    let good_tls = server
        .tls_identity()
        .unwrap_or_else(|| panic!("missing tls"))
        .client_pinned_tls()
        .unwrap_or_else(|e| panic!("pin failed: {e}"));
    let addr = SocketAddr::new(lan_ip, 8451);
    let att_t = Arc::new(harness.transport(clearnet_policy(), "att0", good_tls.clone()));
    let att = ControlClient::for_lan_https(
        Arc::clone(&att_t) as Arc<dyn bt_net::NetTransport>,
        addr,
        "192.168.1.54",
        good_tls.clone(),
    )
    .with_host_header("192.168.1.54:8451")
    .with_session_cookie(&cookie_cred.raw_token);

    // 1. CSRF matrix on cookie-authenticated mutations.
    type CsrfCase<'a> = (Option<&'a str>, &'a [(&'a str, &'a str)]);
    let csrf_cases: Vec<CsrfCase<'_>> = vec![
        (Some("https://evil.com"), &[]),
        (Some("https://user@192.168.1.54:8451"), &[]),
        (Some("https://192.168.1.54:8451/path"), &[]),
        (Some("http://192.168.1.54:8451"), &[]),
        (Some("null"), &[]),
        (None, &[]),
        (
            Some("https://192.168.1.54:8451"),
            &[("Sec-Fetch-Site", "cross-site")],
        ),
        (
            Some("https://192.168.1.54:8451"),
            &[("Sec-Fetch-Site", "same-site")],
        ),
        (
            Some("https://192.168.1.54:8451"),
            &[("Content-Type", "text/plain")],
        ),
        (
            Some("https://192.168.1.54:8451"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
        ),
        (
            Some("https://192.168.1.54:8451"),
            &[("Content-Type", "multipart/form-data; boundary=abc")],
        ),
    ];
    for (orig, extra_hdrs) in csrf_cases {
        let mut c = att.clone().with_origin_header(orig.map(str::to_owned));
        if orig.is_none() {
            c = c.with_origin_header(None);
        }
        let resp = c
            .raw_request("POST", "/api/v1/admin/network", extra_hdrs, Some(b"{}"))
            .await
            .unwrap_or_else(|e| panic!("csrf req failed: {e}"));
        assert_eq!(resp.status, 403, "expected CSRF 403 for origin={orig:?}");
    }

    // 2. Spoofed X-Forwarded-For / Forwarded from untrusted IP CANNOT bypass rate limiter.
    for (attempt, spoof_ip) in ["203.0.113.10", "203.0.113.11", "203.0.113.12"]
        .into_iter()
        .enumerate()
    {
        let r = att
            .clone()
            .with_origin_header(Some("https://192.168.1.54:8451".to_owned()))
            .raw_request(
                "POST",
                "/api/v1/auth/login",
                &[
                    ("X-Forwarded-For", spoof_ip),
                    ("Forwarded", &format!("for={spoof_ip}")),
                    ("X-Real-IP", spoof_ip),
                ],
                Some(br#"{"password":"wrong"}"#),
            )
            .await
            .unwrap_or_else(|e| panic!("login req failed: {e}"));
        if attempt < 2 {
            assert_eq!(r.status, 401);
        } else {
            assert_eq!(
                r.status, 429,
                "untrusted spoofed headers bypassed per-IP rate limiter!"
            );
        }
    }

    // 3. Trusted proxy CIDR (`10.88.0.5`) Forwarded chain skips trusted intermediate hop.
    let proxy_t = Arc::new(harness.transport(clearnet_policy(), "proxy0", good_tls.clone()));
    let via_proxy = ControlClient::for_lan_https(proxy_t, addr, "192.168.1.54", good_tls)
        .with_host_header("192.168.1.54:8451")
        .with_origin_header(Some("https://192.168.1.54:8451".to_owned()))
        .with_session_cookie(&cookie_cred.raw_token);
    let proxy_st = via_proxy
        .raw_request(
            "GET",
            "/api/v1/status",
            &[("Forwarded", r#"for="[198.51.100.77]:443", for=10.88.0.99"#)],
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("proxy status failed: {e}"));
    assert_eq!(proxy_st.status, 200);
    let parsed_st: bt_api::StatusResponse = proxy_st
        .json()
        .unwrap_or_else(|e| panic!("status json failed: {e}"));
    assert_eq!(parsed_st.client_ip, "198.51.100.77");

    server.shutdown().await;
    session.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rbac_escalation_matrix_save_root_confusion_and_qr_race_replay() {
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 55));
    let tmp = TempSecDir::new("rbac");
    let approved_real = tmp.0.join("approved");
    let approved_evil_sibling = tmp.0.join("approved_evil");
    let _ = std::fs::create_dir_all(&approved_real);
    let _ = std::fs::create_dir_all(&approved_evil_sibling);

    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x2BAC_1234);
    let approved_str = approved_real.to_string_lossy().into_owned();
    let session = spawn_session(&harness, &clock, "lan0", lan_ip, &approved_str).await;

    let lan_t = harness.transport(clearnet_policy(), "lan0", empty_tls());
    let listener = lan_t
        .listen_tcp_explicit(SocketAddr::new(lan_ip, 8452))
        .unwrap_or_else(|e| panic!("listen failed: {e}"));

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig {
            max_tracked_ips: 64,
            max_tokens: 100,
            refill_ms_per_token: 100,
        },
    ));
    let ro_tok = auth
        .mint_credential(RbacScope::ReadOnly, false, None)
        .unwrap_or_else(|e| panic!("mint RO: {e}"));
    let st_tok = auth
        .mint_credential(RbacScope::StreamOnly, false, None)
        .unwrap_or_else(|e| panic!("mint SO: {e}"));
    let sr_tok = auth
        .mint_credential(RbacScope::StandardRemote, false, None)
        .unwrap_or_else(|e| panic!("mint SR: {e}"));
    let ad_tok = auth
        .mint_credential(RbacScope::Admin, false, None)
        .unwrap_or_else(|e| panic!("mint Admin: {e}"));

    let security = SecurityConfig {
        allowed_hosts: vec!["192.168.1.55:8452".to_owned()],
        allowed_origins: vec!["https://192.168.1.55:8452".to_owned()],
        base_url: None,
        trusted_proxy_cidrs: Vec::new(),
        trusted_proxy_header: TrustedProxyHeader::None,
        approved_save_roots: vec![approved_real.clone()],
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
            local_ipc: tmp.ipc_endpoint("rbac"),
            security,
            lan_https: Some(LanHttpsConfig {
                bind_ip: lan_ip,
                bind_port: 8452,
                mdns_hostname: None,
                compartment_policy: clearnet_policy(),
                os_interfaces: Some(Vec::new()),
                tls_identity: None,
            }),
            lan_listener_override: Some(listener),
            snapshot_tick_ms: 100,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("server start failed: {e}"));

    let good_tls = server
        .tls_identity()
        .unwrap_or_else(|| panic!("missing tls"))
        .client_pinned_tls()
        .unwrap_or_else(|e| panic!("pin err: {e}"));
    let addr = SocketAddr::new(lan_ip, 8452);
    let cli_t = Arc::new(harness.transport(clearnet_policy(), "lan0", good_tls.clone()));
    let mk_client = |tok: &str| {
        ControlClient::for_lan_https(
            Arc::clone(&cli_t) as Arc<dyn bt_net::NetTransport>,
            addr,
            "192.168.1.55",
            good_tls.clone(),
        )
        .with_host_header("192.168.1.55:8452")
        .with_bearer_token(tok)
    };

    let ro = mk_client(&ro_tok.raw_token);
    let so = mk_client(&st_tok.raw_token);
    let sr = mk_client(&sr_tok.raw_token);
    let ad = mk_client(&ad_tok.raw_token);

    // Seed 1 torrent as Admin into approved root.
    let t_b64 = build_torrent_b64("rbac.bin");
    let add_ok = ad
        .add_torrent(&AddTorrentRequest {
            id: Some(1),
            save_path: approved_str.clone(),
            torrent_base64: Some(t_b64.clone()),
            ..AddTorrentRequest::default()
        })
        .await
        .unwrap_or_else(|e| panic!("admin add failed: {e}"));
    assert_eq!(add_ok.id, 1);

    // 1. ReadOnly & StreamOnly privilege escalation denials against all restricted/Admin routes.
    let admin_routes: &[(&str, &str, Option<&[u8]>)] = &[
        ("GET", "/api/v1/auth/tokens", None),
        ("POST", "/api/v1/auth/tokens", Some(br#"{"scope":"admin"}"#)),
        (
            "POST",
            "/api/v1/auth/pair-qr",
            Some(br#"{"scope":"admin"}"#),
        ),
        ("GET", "/api/v1/admin/network", None),
        ("PUT", "/api/v1/admin/network", Some(b"{}")),
        ("PUT", "/api/v1/admin/hooks", Some(b"{}")),
        ("GET", "/api/v1/admin/secrets", None),
        ("GET", "/api/v1/automation/rss", None),
        (
            "PUT",
            "/api/v1/automation/rss",
            Some(br#"{"feeds":[],"rules":[]}"#),
        ),
        ("GET", "/api/v1/automation/categories", None),
        ("PUT", "/api/v1/automation/categories", Some(b"[]")),
        ("GET", "/api/v1/automation/watch-folders", None),
        ("GET", "/api/v1/automation/schedule", None),
        ("GET", "/api/v1/automation/hooks", None),
        ("DELETE", "/api/v1/torrents/1?delete_files=true", None),
        ("POST", "/api/v1/admin/shutdown", Some(b"{}")),
    ];
    for (m, p, b) in admin_routes {
        for (label, cli) in [
            ("ReadOnly", &ro),
            ("StreamOnly", &so),
            ("StandardRemote", &sr),
        ] {
            let r = cli
                .raw_request(m, p, &[], *b)
                .await
                .unwrap_or_else(|e| panic!("{label} {m} {p} failed: {e}"));
            assert_eq!(r.status, 403, "{label} MUST get 403 on {m} {p}");
        }
    }

    // StreamOnly cannot read status/list or mutate torrents; ReadOnly cannot read /files or /stream.
    assert_eq!(
        so.raw_request("GET", "/api/v1/torrents", &[], None)
            .await
            .map(|r| r.status)
            .unwrap_or(0),
        403
    );
    assert_eq!(
        so.raw_request("POST", "/api/v1/torrents/1/pause", &[], Some(b"{}"))
            .await
            .map(|r| r.status)
            .unwrap_or(0),
        403
    );
    assert_eq!(
        ro.raw_request("GET", "/api/v1/torrents/1/files", &[], None)
            .await
            .map(|r| r.status)
            .unwrap_or(0),
        403
    );
    assert_eq!(
        ro.raw_request("POST", "/api/v1/torrents/1/pause", &[], Some(b"{}"))
            .await
            .map(|r| r.status)
            .unwrap_or(0),
        403
    );

    // 2. approved_save_roots prefix confusion (`/approved_evil`) & traversal blocked for StandardRemote.
    let evil_sibling_str = approved_evil_sibling.to_string_lossy().into_owned();
    let mixed_traversal = format!("{approved_str}/..\\approved_evil");
    let dotdot_traversal = format!("{approved_str}/../approved_evil");
    for (idx, bad_save) in [
        evil_sibling_str.as_str(),
        mixed_traversal.as_str(),
        dotdot_traversal.as_str(),
        "../outside",
    ]
    .into_iter()
    .enumerate()
    {
        let body = serde_json::to_vec(&AddTorrentRequest {
            id: Some(u64::try_from(idx).unwrap_or(0).saturating_add(10)),
            save_path: bad_save.to_owned(),
            torrent_base64: Some(t_b64.clone()),
            ..AddTorrentRequest::default()
        })
        .unwrap_or_default();
        let r = sr
            .raw_request("POST", "/api/v1/torrents", &[], Some(&body))
            .await
            .unwrap_or_else(|e| panic!("add request failed: {e}"));
        assert!(
            matches!(r.status, 400 | 403),
            "StandardRemote save_path '{bad_save}' must be rejected (got {})",
            r.status
        );
    }

    // 3. Concurrent single-use QR pairing race (10 parallel redeemers -> strictly 1 succeeds, 9 fail).
    let ticket = server
        .create_qr_pairing(RbacScope::StandardRemote)
        .unwrap_or_else(|e| panic!("create QR failed: {e}"));
    let mut joins = Vec::new();
    for _ in 0..10_usize {
        let code = ticket.code.clone();
        let unauth_cli = ControlClient::for_lan_https(
            Arc::clone(&cli_t) as Arc<dyn bt_net::NetTransport>,
            addr,
            "192.168.1.55",
            good_tls.clone(),
        )
        .with_host_header("192.168.1.55:8452");
        joins.push(tokio::spawn(async move {
            let body = serde_json::json!({ "code": code });
            unauth_cli
                .request_json("POST", "/pair", &body)
                .await
                .map(|r| r.status)
        }));
    }
    let mut ok_count = 0_usize;
    let mut reject_count = 0_usize;
    for jh in joins {
        match jh.await {
            Ok(Ok(200)) => ok_count = ok_count.saturating_add(1),
            Ok(Ok(401)) => reject_count = reject_count.saturating_add(1),
            other => panic!("unexpected QR race outcome: {other:?}"),
        }
    }
    assert_eq!(ok_count, 1, "strictly 1 QR race winner allowed");
    assert_eq!(reject_count, 9, "all 9 replay racers must fail with 401");

    // Expired ticket after 120s must fail closed.
    let t2 = server
        .create_qr_pairing(RbacScope::ReadOnly)
        .unwrap_or_else(|e| panic!("create QR 2 failed: {e}"));
    clock.advance_ms(120_000);
    let unauth = ControlClient::for_lan_https(cli_t, addr, "192.168.1.55", good_tls)
        .with_host_header("192.168.1.55:8452");
    let exp_resp = unauth
        .request_json("POST", "/pair", &serde_json::json!({ "code": t2.code }))
        .await
        .unwrap_or_else(|e| panic!("expired QR req failed: {e}"));
    assert_eq!(exp_resp.status, 401);

    server.shutdown().await;
    session.shutdown().await;
}

#[test]
fn rate_limiter_20k_ip_flood_stays_capped_without_admin_lockout() {
    let clock = Arc::new(SimClock::new());
    clock.advance_ms(1_000);
    let auth = AuthStore::new(clock, RateLimitConfig::default());
    let legit_admin = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));

    // Admin makes initial request.
    assert!(auth.enforce_auth_rate_limit(legit_admin).is_ok());

    // Flood 20,000 distinct synthetic IPs across /16 space.
    for i in 0..20_000_u32 {
        let b2 = u8::try_from((i >> 8) & 0xFF).unwrap_or(0);
        let b3 = u8::try_from(i & 0xFF).unwrap_or(0);
        let flood_ip = IpAddr::V4(Ipv4Addr::new(198, 18, b2, b3));
        assert!(auth.enforce_auth_rate_limit(flood_ip).is_ok());
        assert!(
            auth.rate_limiter().tracked_ip_count() <= DEFAULT_RATE_LIMITER_MAX_IPS,
            "LRU table exceeded cap {}",
            DEFAULT_RATE_LIMITER_MAX_IPS
        );
    }

    assert!(auth.rate_limiter().tracked_ip_count() <= DEFAULT_RATE_LIMITER_MAX_IPS);
    // Legitimate admin IP must NOT be locked out by attacker IP table eviction/flooding.
    assert!(auth.enforce_auth_rate_limit(legit_admin).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_smuggling_header_body_caps_and_ws_hardening() {
    let tmp = TempSecDir::new("smug");
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x5A06_1111);
    let session = spawn_session(
        &harness,
        &clock,
        "lan0",
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        "/approved",
    )
    .await;
    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let ep = tmp.ipc_endpoint("smug");

    let server = ControlPlaneServer::start(
        session.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
        auth,
        ControlServerConfig {
            local_ipc: ep.clone(),
            security: SecurityConfig::default(),
            lan_https: None,
            lan_listener_override: None,
            snapshot_tick_ms: 100,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("server start failed: {e}"));

    // 1. Unit HTTP request-head & WS frame parser hardening assertions.
    assert!(
        parse_http_request_head(b"GET /api/v1/health HTTP/1.1 SMUGGLE\r\nHost: localhost").is_err()
    );
    assert!(
        parse_http_request_head(
            b"GET /api/v1/health HTTP/1.1\r\nContent-Length : 0\r\nHost: localhost"
        )
        .is_err()
    );
    assert!(
        parse_http_request_head(
            b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 5"
        )
        .is_err()
    );
    assert!(
        parse_http_request_head(
            b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked"
        )
        .is_err()
    );
    assert!(parse_http_request_head(b"POST / HTTP/1.1\r\nHost: localhost\r\nOrigin: https://localhost\r\nOrigin: https://evil.com").is_err());

    let unmasked_client_ws = encode_ws_frame(WsOpcode::Text, b"hello", None);
    assert!(try_decode_ws_frame(&unmasked_client_ws, true).is_err());

    // Oversized 64-bit WS frame length header (> MAX_WS_FRAME_BYTES) fails immediately without OOM.
    let huge_len = u64::try_from(MAX_WS_FRAME_BYTES)
        .unwrap_or(0)
        .saturating_add(1);
    let mut oversized_hdr = vec![0x81_u8, 0xFF_u8];
    oversized_hdr.extend_from_slice(&huge_len.to_be_bytes());
    oversized_hdr.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]); // mask key
    assert!(matches!(
        try_decode_ws_frame(&oversized_hdr, true),
        Err(ControlError::PayloadTooLarge)
    ));

    // 2. Live server wire tests over LocalIpcStream for HTTP smuggling, >16 KiB headers, >16 MiB body.
    let smug_cases: &[(&str, u16)] = &[
        (
            "GET /api/v1/health HTTP/1.1 EXTRA\r\nHost: localhost\r\n\r\n",
            400,
        ),
        (
            "POST /api/v1/auth/login HTTP/1.1\r\nHost: localhost\r\nContent-Length : 2\r\n\r\n{}",
            400,
        ),
        (
            "POST /api/v1/auth/login HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            400,
        ),
        (
            "POST /api/v1/auth/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
            400,
        ),
        (
            "GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\nHost: localhost\r\n\r\n",
            403,
        ),
    ];
    for &(wire, expected_status) in smug_cases {
        let mut s = LocalIpcStream::connect(&ep)
            .await
            .unwrap_or_else(|e| panic!("ipc connect failed: {e}"));
        let st = send_raw_wire_http(&mut s, wire.as_bytes()).await;
        assert_eq!(st, Some(expected_status), "wire: {wire:?}");
    }

    // Header cap (> MAX_HTTP_HEADER_BYTES = 16 KiB) in single write -> 413 Payload Too Large!
    {
        let mut s = LocalIpcStream::connect(&ep)
            .await
            .unwrap_or_else(|e| panic!("ipc connect failed: {e}"));
        let pad = "a".repeat(MAX_HTTP_HEADER_BYTES.saturating_add(128));
        let wire =
            format!("GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\nX-Pad: {pad}\r\n\r\n");
        let st = send_raw_wire_http(&mut s, wire.as_bytes()).await;
        assert_eq!(st, Some(413));
    }

    // Body cap (> MAX_HTTP_BODY_BYTES = 16 MiB) -> 413 Payload Too Large!
    {
        let mut s = LocalIpcStream::connect(&ep)
            .await
            .unwrap_or_else(|e| panic!("ipc connect failed: {e}"));
        let over_body = MAX_HTTP_BODY_BYTES.saturating_add(1);
        let wire = format!(
            "POST /api/v1/torrents HTTP/1.1\r\nHost: localhost\r\nContent-Length: {over_body}\r\n\r\n"
        );
        let st = send_raw_wire_http(&mut s, wire.as_bytes()).await;
        assert_eq!(st, Some(413));
    }

    // Live WebSocket upgrade followed by UNMASKED or OVERSIZED client frame -> server sends Close & drops!
    for (frame_bytes, expected_close_code) in [
        (encode_ws_frame(WsOpcode::Text, b"{}", None), 1002_u16),
        (oversized_hdr, 1009_u16),
    ] {
        let mut s = LocalIpcStream::connect(&ep)
            .await
            .unwrap_or_else(|e| panic!("ipc connect failed: {e}"));
        let ws_upgrade = "GET /api/v1/ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        let st = send_raw_wire_http(&mut s, ws_upgrade.as_bytes()).await;
        assert_eq!(st, Some(101));

        let _ = s.write_all_bytes(&frame_bytes).await;
        let _ = s.flush_stream().await;

        let mut ws_buf = Vec::new();
        let mut tmp_buf = [0_u8; 4096];
        let mut saw_close_code: Option<u16> = None;
        let mut saw_eof = false;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            while let Ok(Some((f, used))) = try_decode_ws_frame(&ws_buf, false) {
                ws_buf.drain(..used);
                if f.opcode == WsOpcode::Close {
                    saw_close_code = f
                        .payload
                        .get(..2)
                        .and_then(|b| <[u8; 2]>::try_from(b).ok())
                        .map(u16::from_be_bytes);
                }
            }
            match tokio::time::timeout(
                std::time::Duration::from_millis(500),
                s.read_bytes(&mut tmp_buf),
            )
            .await
            {
                Ok(Ok(0)) | Ok(Err(_)) => {
                    saw_eof = true;
                    break;
                }
                Ok(Ok(n)) => {
                    if let Some(sl) = tmp_buf.get(..n) {
                        ws_buf.extend_from_slice(sl);
                    }
                }
                Err(_) => break,
            }
        }
        while let Ok(Some((f, used))) = try_decode_ws_frame(&ws_buf, false) {
            ws_buf.drain(..used);
            if f.opcode == WsOpcode::Close {
                saw_close_code = f
                    .payload
                    .get(..2)
                    .and_then(|b| <[u8; 2]>::try_from(b).ok())
                    .map(u16::from_be_bytes);
            }
        }
        assert_eq!(
            saw_close_code,
            Some(expected_close_code),
            "expected RFC 6455 close code {expected_close_code}"
        );
        assert!(
            saw_eof,
            "server must close socket after rejecting bad WS frame"
        );
    }

    server.shutdown().await;
    session.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h1_status_and_admin_network_live_compartment_honesty() {
    let tmp = TempSecDir::new("h1_comp");
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x4100_0001);
    let session = spawn_session(
        &harness,
        &clock,
        "lan0",
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        "/approved",
    )
    .await;
    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let ep = tmp.ipc_endpoint("h1_comp");
    let server = ControlPlaneServer::start(
        session.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
        auth,
        ControlServerConfig {
            local_ipc: ep.clone(),
            security: SecurityConfig::default(),
            lan_https: None,
            lan_listener_override: None,
            snapshot_tick_ms: 100,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("server start failed: {e}"));

    let client = ControlClient::for_local_ipc(ep);
    let st_before = client
        .status()
        .await
        .unwrap_or_else(|e| panic!("status before failed: {e}"));
    assert_eq!(st_before.compartment_policy, "clearnet");
    assert!(st_before.compartment_ready);
    assert!(!st_before.restart_required);

    // Reject disabling strict_kill_switch!
    let bad_ks = client
        .raw_request(
            "PUT",
            "/api/v1/admin/network",
            &[],
            Some(br#"{"strictKillSwitch":false}"#),
        )
        .await
        .unwrap_or_else(|e| panic!("put strictKillSwitch failed: {e}"));
    assert_eq!(bad_ks.status, 400);

    // Changing compartmentMode saves configuration but MUST accurately report unapplied / restart_required!
    let upd = client
        .raw_request(
            "PUT",
            "/api/v1/admin/network",
            &[],
            Some(br#"{"compartmentMode":"vpn_interface","vpnInterfaceName":"wg0"}"#),
        )
        .await
        .unwrap_or_else(|e| panic!("put network failed: {e}"));
    assert_eq!(upd.status, 200);
    let upd_json: serde_json::Value = upd
        .json()
        .unwrap_or_else(|e| panic!("upd json parse failed: {e}"));
    assert_eq!(
        upd_json.get("updated").and_then(|v| v.as_str()),
        Some("network")
    );
    assert_eq!(
        upd_json.get("applied").and_then(|v| v.as_bool()),
        Some(false)
    );
    assert_eq!(
        upd_json.get("restart_required").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        upd_json.get("live_compartment").and_then(|v| v.as_str()),
        Some("clearnet")
    );

    let st_after = client
        .status()
        .await
        .unwrap_or_else(|e| panic!("status after failed: {e}"));
    assert_eq!(st_after.compartment_policy, "clearnet");
    assert!(st_after.restart_required);

    server.shutdown().await;
    session.shutdown().await;
}

#[test]
fn m10_and_m11_ipv6_prefix_lru_exhausted_retention_and_explicit_proxy_header() {
    let clock = Arc::new(SimClock::new());
    clock.advance_ms(1_000);

    // [M11] Explicit TrustedProxyHeader selector: honors ONLY configured header.
    let trusted_cidr =
        CidrPrefix::parse("10.50.0.0/16").unwrap_or_else(|e| panic!("cidr parse: {e}"));
    let hdrs = std::collections::BTreeMap::from([
        ("x-forwarded-for".to_owned(), "203.0.113.10".to_owned()),
        ("x-real-ip".to_owned(), "203.0.113.20".to_owned()),
        ("forwarded".to_owned(), "for=203.0.113.30".to_owned()),
    ]);
    let peer = IpAddr::V4(Ipv4Addr::new(10, 50, 1, 2));

    let sec_none = SecurityConfig {
        trusted_proxy_cidrs: vec![trusted_cidr],
        trusted_proxy_header: TrustedProxyHeader::None,
        ..SecurityConfig::default()
    };
    assert_eq!(sec_none.resolve_client_ip(peer, &hdrs), peer);

    let sec_xri = SecurityConfig {
        trusted_proxy_cidrs: vec![trusted_cidr],
        trusted_proxy_header: TrustedProxyHeader::XRealIp,
        ..SecurityConfig::default()
    };
    assert_eq!(
        sec_xri.resolve_client_ip(peer, &hdrs),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20))
    );

    let hdrs_only_xff = std::collections::BTreeMap::from([(
        "x-forwarded-for".to_owned(),
        "203.0.113.10".to_owned(),
    )]);
    assert_eq!(sec_xri.resolve_client_ip(peer, &hdrs_only_xff), peer);

    // [M10] IPv6 /64 prefix bucketing & exhausted-bucket preservation under LRU flood.
    let auth = AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig {
            max_tracked_ips: 3,
            max_tokens: 2,
            refill_ms_per_token: 10_000,
        },
    );
    let v6_a = IpAddr::V6(
        "2001:db8:aaaa:1111::1"
            .parse()
            .unwrap_or_else(|e| panic!("{e}")),
    );
    let v6_b = IpAddr::V6(
        "2001:db8:aaaa:1111::2"
            .parse()
            .unwrap_or_else(|e| panic!("{e}")),
    );
    let v6_c = IpAddr::V6(
        "2001:db8:aaaa:1111:dead:beef:cafe:1"
            .parse()
            .unwrap_or_else(|e| panic!("{e}")),
    );
    assert!(auth.enforce_auth_rate_limit(v6_a).is_ok());
    assert!(auth.enforce_auth_rate_limit(v6_b).is_ok());
    assert!(auth.enforce_auth_rate_limit(v6_c).is_err());

    // Flood 20 non-exhausted IPv4 decoys (1 req each => tokens = 1 > 0).
    // Exhausted 2001:db8:aaaa:1111::/64 MUST NOT be evicted!
    for octet in 1..=20_u8 {
        assert!(
            auth.enforce_auth_rate_limit(IpAddr::V4(Ipv4Addr::new(198, 51, 100, octet)))
                .is_ok()
        );
    }
    assert!(auth.rate_limiter().tracked_ip_count() <= 3);
    assert!(auth.enforce_auth_rate_limit(v6_a).is_err());

    // Advance clock past refill -> recovered!
    clock.advance_ms(10_000);
    assert!(auth.enforce_auth_rate_limit(v6_a).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m9_ttl_logout_live_ws_range_revocation_and_m8_clean_close() {
    let tmp = TempSecDir::new("m8_m9");
    let clock = Arc::new(SimClock::new());
    clock.advance_ms(5_000);
    let harness = SimNetHarness::new(0x8900_0001);
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 89));
    let session = spawn_session(&harness, &clock, "lan0", lan_ip, "/approved").await;
    harness.add_interface("cli0", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 90))]);

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));

    // [M9] Non-None default TTL (24h) + interactive max TTL (7d) + Max-Age in cookie.
    let def_tok = auth
        .mint_credential(RbacScope::ReadOnly, false, None)
        .unwrap_or_else(|e| panic!("mint def failed: {e}"));
    assert_eq!(
        def_tok.expires_at_ms,
        Some(5_000 + bt_api::DEFAULT_SESSION_TTL_MS)
    );
    let huge_cookie = auth
        .mint_credential(RbacScope::StandardRemote, true, Some(u64::MAX / 4))
        .unwrap_or_else(|e| panic!("mint cookie failed: {e}"));
    assert_eq!(
        huge_cookie.expires_at_ms,
        Some(5_000 + bt_api::MAX_INTERACTIVE_SESSION_TTL_MS)
    );
    assert!(huge_cookie.cookie_value.contains("Max-Age=604800"));

    let stream_cred = auth
        .mint_credential(RbacScope::StreamOnly, false, None)
        .unwrap_or_else(|e| panic!("mint stream failed: {e}"));
    let ro_cred = auth
        .mint_credential(RbacScope::ReadOnly, false, None)
        .unwrap_or_else(|e| panic!("mint ro failed: {e}"));

    let security = SecurityConfig {
        allowed_hosts: vec!["192.168.1.89:8489".to_owned()],
        allowed_origins: vec!["https://192.168.1.89:8489".to_owned()],
        trusted_proxy_header: TrustedProxyHeader::None,
        approved_save_roots: vec![PathBuf::from("/approved")],
        ..SecurityConfig::default()
    };
    let lan_t = harness.transport(clearnet_policy(), "lan0", empty_tls());
    let listener = lan_t
        .listen_tcp_explicit(SocketAddr::new(lan_ip, 8489))
        .unwrap_or_else(|e| panic!("listen failed: {e}"));
    let server = ControlPlaneServer::start(
        session.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
        Arc::clone(&auth),
        ControlServerConfig {
            local_ipc: tmp.ipc_endpoint("m8_m9"),
            security,
            lan_https: Some(LanHttpsConfig {
                bind_ip: lan_ip,
                bind_port: 8489,
                mdns_hostname: None,
                compartment_policy: clearnet_policy(),
                os_interfaces: Some(Vec::new()),
                tls_identity: None,
            }),
            lan_listener_override: Some(listener),
            snapshot_tick_ms: 50,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("server failed: {e}"));

    let good_tls = server
        .tls_identity()
        .unwrap_or_else(|| panic!("missing tls"))
        .client_pinned_tls()
        .unwrap_or_else(|e| panic!("pin err: {e}"));
    let addr = SocketAddr::new(lan_ip, 8489);

    // Non-admin scope (`ReadOnly`) can connect WS and revoke self via `POST /api/v1/auth/logout`.
    let cli_t = Arc::new(harness.transport(clearnet_policy(), "cli0", good_tls.clone()));
    let ro_client = ControlClient::for_lan_https(
        Arc::clone(&cli_t) as Arc<dyn bt_net::NetTransport>,
        addr,
        "192.168.1.89",
        good_tls.clone(),
    )
    .with_bearer_token(&ro_cred.raw_token);
    let mut ws = ro_client
        .connect_ws(Some(0))
        .await
        .unwrap_or_else(|e| panic!("WS connect failed: {e}"));
    let first = ws
        .next_delta_packet()
        .await
        .unwrap_or_else(|e| panic!("first WS pkt failed: {e}"));
    assert!(first.is_some());

    // Logout from another request with same ReadOnly token -> revokes + terminates live WS!
    let logout_resp = ro_client
        .raw_request("POST", "/api/v1/auth/logout", &[], Some(b"{}"))
        .await
        .unwrap_or_else(|e| panic!("logout failed: {e}"));
    assert_eq!(logout_resp.status, 200);
    assert!(
        logout_resp
            .headers
            .get("set-cookie")
            .is_some_and(|v| v.contains("Max-Age=0"))
    );

    let after_logout =
        tokio::time::timeout(std::time::Duration::from_secs(2), ws.next_delta_packet())
            .await
            .unwrap_or_else(|_| {
                panic!("WS did not terminate promptly after token logout/revocation")
            })
            .unwrap_or_else(|e| panic!("unexpected WS error instead of clean Close: {e}"));
    assert!(
        after_logout.is_none(),
        "live WS MUST close cleanly after token revocation"
    );

    // Reusing revoked token fails 401.
    let post_revoke = ro_client
        .raw_request("GET", "/api/v1/status", &[], None)
        .await
        .unwrap_or_else(|e| panic!("post revoke req failed: {e}"));
    assert_eq!(post_revoke.status, 401);

    // [M8 + M9] Range stream: add zero-piece-acquired torrent, start GET /stream, revoke token ->
    // stream MUST close cleanly WITHOUT splicing HTTP JSON error onto `200`/`206` body!
    let admin_ipc = ControlClient::for_local_ipc(server.local_ipc_endpoint().clone());
    let add_resp = admin_ipc
        .add_torrent(&AddTorrentRequest {
            id: Some(77),
            torrent_base64: Some(build_torrent_b64("stream_m8.bin")),
            save_path: "/approved/m8".to_owned(),
            ..AddTorrentRequest::default()
        })
        .await
        .unwrap_or_else(|e| panic!("add torrent failed: {e}"));
    assert_eq!(add_resp.id, 77);

    let raw_tcp = cli_t
        .connect_tcp(TargetEndpoint::SocketAddr(addr))
        .await
        .unwrap_or_else(|e| panic!("tcp connect failed: {e}"));
    let tls_stream = RustlsTransportStream::connect(raw_tcp, &good_tls, "192.168.1.89")
        .await
        .unwrap_or_else(|e| panic!("tls connect failed: {e}"));
    let mut raw_stream = TransportStreamIo(tls_stream);
    let stream_req = format!(
        "GET /api/v1/torrents/77/stream HTTP/1.1\r\n\
         Host: 192.168.1.89:8489\r\n\
         Authorization: Bearer {}\r\n\r\n",
        stream_cred.raw_token
    );
    raw_stream
        .write_all_bytes(stream_req.as_bytes())
        .await
        .unwrap_or_else(|e| panic!("stream req write failed: {e}"));
    let _ = raw_stream.flush_stream().await;

    let mut rx_buf = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            raw_stream.read_bytes(&mut chunk),
        )
        .await
        .unwrap_or_else(|_| panic!("timeout waiting 200 OK stream headers"))
        .unwrap_or_else(|e| panic!("read failed: {e}"));
        assert!(n > 0);
        if let Some(sl) = chunk.get(..n) {
            rx_buf.extend_from_slice(sl);
        }
        if let Some(pos) = rx_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head_str = String::from_utf8_lossy(rx_buf.get(..pos).unwrap_or(&[]));
            assert!(head_str.starts_with("HTTP/1.1 200 OK"));
            rx_buf.drain(..pos.saturating_add(4));
            break;
        }
    }
    assert!(rx_buf.is_empty());

    assert!(auth.revoke_token(&stream_cred.token_id));
    let mut tail = Vec::new();
    loop {
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            raw_stream.read_bytes(&mut chunk),
        )
        .await
        .unwrap_or_else(|_| panic!("range stream did not terminate after token revocation"));
        match res {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if let Some(sl) = chunk.get(..n) {
                    tail.extend_from_slice(sl);
                }
            }
        }
    }
    assert!(
        tail.is_empty(),
        "post-header error/revocation MUST NOT splice JSON error bytes: {:?}",
        String::from_utf8_lossy(&tail)
    );

    server.shutdown().await;
    session.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_unauth_body_cap_and_per_ip_lan_connection_cap_and_m10_global_argon2() {
    let tmp = TempSecDir::new("h2_caps");
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x4200_0001);
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 91));
    let session = spawn_session(&harness, &clock, "lan0", lan_ip, "/approved").await;
    harness.add_interface("cli1", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 92))]);
    harness.add_interface("cli2", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 93))]);

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig {
            max_tracked_ips: 128,
            max_tokens: 8,
            refill_ms_per_token: 60_000,
        },
    ));
    let pw = PasswordRecord::hash_off_thread("test-secret".to_owned(), RbacScope::Admin)
        .await
        .unwrap_or_else(|e| panic!("hash failed: {e}"));
    auth.set_password_record(pw);

    let security = SecurityConfig {
        allowed_hosts: vec!["192.168.1.91:8491".to_owned()],
        allowed_origins: vec!["https://192.168.1.91:8491".to_owned()],
        approved_save_roots: vec![PathBuf::from("/approved")],
        ..SecurityConfig::default()
    };
    let lan_t = harness.transport(clearnet_policy(), "lan0", empty_tls());
    let listener = lan_t
        .listen_tcp_explicit(SocketAddr::new(lan_ip, 8491))
        .unwrap_or_else(|e| panic!("listen failed: {e}"));
    let server = ControlPlaneServer::start(
        session.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
        Arc::clone(&auth),
        ControlServerConfig {
            local_ipc: tmp.ipc_endpoint("h2_caps"),
            security,
            lan_https: Some(LanHttpsConfig {
                bind_ip: lan_ip,
                bind_port: 8491,
                mdns_hostname: None,
                compartment_policy: clearnet_policy(),
                os_interfaces: Some(Vec::new()),
                tls_identity: None,
            }),
            lan_listener_override: Some(listener),
            snapshot_tick_ms: 100,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("server start failed: {e}"));

    let good_tls = server
        .tls_identity()
        .unwrap_or_else(|| panic!("missing tls"))
        .client_pinned_tls()
        .unwrap_or_else(|e| panic!("pin failed: {e}"));
    let addr = SocketAddr::new(lan_ip, 8491);
    let t1 = Arc::new(harness.transport(clearnet_policy(), "cli1", good_tls.clone()));
    let t2 = Arc::new(harness.transport(clearnet_policy(), "cli2", good_tls.clone()));

    // 1. [H2] Unauthenticated oversized Content-Length (> 16 KiB) rejected with 413 WITHOUT waiting for body bytes!
    let over_unauth = MAX_UNAUTH_BODY_BYTES.saturating_add(128);
    let tcp_unauth_big = t1
        .connect_tcp(TargetEndpoint::SocketAddr(addr))
        .await
        .unwrap_or_else(|e| panic!("tcp fail: {e}"));
    let mut s_unauth_big = TransportStreamIo(
        RustlsTransportStream::connect(tcp_unauth_big, &good_tls, "192.168.1.91")
            .await
            .unwrap_or_else(|e| panic!("tls fail: {e}")),
    );
    let head_only = format!(
        "POST /api/v1/torrents HTTP/1.1\r\nHost: 192.168.1.91:8491\r\nContent-Length: {over_unauth}\r\n\r\n"
    );
    let st_413 = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        send_raw_wire_http(&mut s_unauth_big, head_only.as_bytes()),
    )
    .await
    .unwrap_or_else(|_| panic!("server buffered/blocked waiting for unauth oversized body!"));
    assert_eq!(st_413, Some(413));

    // Unauthenticated small Content-Length on protected route returns 401 before waiting for body!
    let tcp_unauth_small = t1
        .connect_tcp(TargetEndpoint::SocketAddr(addr))
        .await
        .unwrap_or_else(|e| panic!("tcp fail: {e}"));
    let mut s_unauth_small = TransportStreamIo(
        RustlsTransportStream::connect(tcp_unauth_small, &good_tls, "192.168.1.91")
            .await
            .unwrap_or_else(|e| panic!("tls fail: {e}")),
    );
    let st_401 = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        send_raw_wire_http(
            &mut s_unauth_small,
            b"POST /api/v1/torrents HTTP/1.1\r\nHost: 192.168.1.91:8491\r\nContent-Length: 512\r\n\r\n",
        ),
    )
    .await
    .unwrap_or_else(|_| panic!("server buffered body before checking auth!"));
    assert_eq!(st_401, Some(401));

    // 2. [H2] Per-IP concurrent cap (`16`) before TLS handshake: hold 16 raw TCP sockets from cli1;
    // #17 from cli1 is rejected before TLS handshake while cli2 connects fine!
    let mut held_tcp = Vec::new();
    for _ in 0..bt_api::DEFAULT_MAX_LAN_PER_IP_CONNECTIONS {
        let tcp = t1
            .connect_tcp(TargetEndpoint::SocketAddr(addr))
            .await
            .unwrap_or_else(|e| panic!("raw tcp open failed: {e}"));
        held_tcp.push(tcp);
    }
    let extra_tcp = t1
        .connect_tcp(TargetEndpoint::SocketAddr(addr))
        .await
        .unwrap_or_else(|e| panic!("raw tcp connect 17 failed: {e}"));
    let extra_cli1 = RustlsTransportStream::connect(extra_tcp, &good_tls, "192.168.1.91").await;
    assert!(
        extra_cli1.is_err(),
        "17th concurrent connection from same IP MUST be dropped before TLS handshake"
    );

    let cli2_client = ControlClient::for_lan_https(t2, addr, "192.168.1.91", good_tls);
    let cli2_health = cli2_client
        .raw_request("GET", "/api/v1/health", &[], None)
        .await
        .unwrap_or_else(|e| panic!("other IP health check failed: {e}"));
    assert_eq!(cli2_health.status, 200);
    drop(held_tcp);

    // 3. [M10] Argon2 concurrency semaphore (4 permits) rejects excess burst with 429 RateLimited.
    let mut argon_tasks = tokio::task::JoinSet::new();
    for _ in 0..20 {
        let a = Arc::clone(&auth);
        argon_tasks.spawn(async move {
            a.authenticate_password("test-secret".to_owned(), None)
                .await
        });
    }
    let mut saw_argon_429 = false;
    while let Some(res) = argon_tasks.join_next().await {
        if let Ok(Err(ControlError::Api(ApiError::RateLimited))) = res {
            saw_argon_429 = true;
        }
    }
    assert!(
        saw_argon_429,
        "Argon2 concurrency semaphore (4 permits) MUST shed excess concurrent calls with 429"
    );

    // 4. [M10] Global failed-auth bucket caps brute force across many distinct IPs.
    for i in 0..bt_api::DEFAULT_GLOBAL_FAILED_AUTH_BURST {
        let ip = IpAddr::V4(Ipv4Addr::new(
            100,
            64,
            u8::try_from(i / 250).unwrap_or(0),
            u8::try_from((i % 250) + 1).unwrap_or(1),
        ));
        assert!(auth.enforce_auth_rate_limit(ip).is_ok());
        assert!(
            auth.authenticate_password("wrong".to_owned(), None)
                .await
                .is_err()
        );
    }
    let fresh_ip = IpAddr::V4(Ipv4Addr::new(100, 65, 1, 1));
    assert!(
        auth.enforce_auth_rate_limit(fresh_ip).is_err(),
        "global failed-auth bucket MUST block brute force across distinct source IPs"
    );

    server.shutdown().await;
    session.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_slowloris_header_body_keepalive_and_tls_timeouts() {
    let tmp = TempSecDir::new("h2_time");
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x4200_5555);
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 95));
    let session = spawn_session(&harness, &clock, "lan0", lan_ip, "/approved").await;
    harness.add_interface("cli0", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 96))]);
    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let lan_t = harness.transport(clearnet_policy(), "lan0", empty_tls());
    let listener = lan_t
        .listen_tcp_explicit(SocketAddr::new(lan_ip, 8495))
        .unwrap_or_else(|e| panic!("listen failed: {e}"));
    let ep = tmp.ipc_endpoint("h2_time");
    let server = ControlPlaneServer::start(
        session.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
        auth,
        ControlServerConfig {
            local_ipc: ep.clone(),
            security: SecurityConfig::default(),
            lan_https: Some(LanHttpsConfig {
                bind_ip: lan_ip,
                bind_port: 8495,
                mdns_hostname: None,
                compartment_policy: clearnet_policy(),
                os_interfaces: Some(Vec::new()),
                tls_identity: None,
            }),
            lan_listener_override: Some(listener),
            snapshot_tick_ms: 500,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("server failed: {e}"));

    server.runtime().set_http_timeouts(bt_api::HttpTimeouts {
        keepalive_idle: std::time::Duration::from_millis(80),
        header_read: std::time::Duration::from_millis(80),
        body_read: std::time::Duration::from_millis(80),
        tls_handshake: std::time::Duration::from_millis(80),
        ..bt_api::HttpTimeouts::default()
    });

    // 1. Slowloris header stall > header timeout => 400 error & close.
    let mut s_hdr = LocalIpcStream::connect(&ep)
        .await
        .unwrap_or_else(|e| panic!("ipc connect: {e}"));
    s_hdr
        .write_all_bytes(b"GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\n")
        .await
        .unwrap_or_else(|e| panic!("write: {e}"));
    let _ = s_hdr.flush_stream().await;
    let mut hdr_buf = [0_u8; 2048];
    let n = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        s_hdr.read_bytes(&mut hdr_buf),
    )
    .await
    .unwrap_or_else(|_| panic!("timeout waiting 400 on header stall"))
    .unwrap_or_else(|e| panic!("read: {e}"));
    let reply = String::from_utf8_lossy(hdr_buf.get(..n).unwrap_or(&[]));
    assert!(
        reply.starts_with("HTTP/1.1 400"),
        "expected 400 on header timeout, got: {reply}"
    );

    // 2. Idle keep-alive wait > idle timeout => clean close (EOF).
    let mut s_idle = LocalIpcStream::connect(&ep)
        .await
        .unwrap_or_else(|e| panic!("ipc connect: {e}"));
    let idle_n = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        s_idle.read_bytes(&mut hdr_buf),
    )
    .await
    .unwrap_or_else(|_| panic!("timeout waiting EOF on keep-alive idle"))
    .unwrap_or(0);
    assert_eq!(idle_n, 0, "expected clean EOF on idle timeout");

    // 3. Slow POST body stall > body timeout (authenticated via IPC) => 400 error & close.
    let mut s_body = LocalIpcStream::connect(&ep)
        .await
        .unwrap_or_else(|e| panic!("ipc connect: {e}"));
    s_body
        .write_all_bytes(
            b"POST /api/v1/torrents HTTP/1.1\r\nHost: localhost\r\nContent-Length: 128\r\n\r\n{",
        )
        .await
        .unwrap_or_else(|e| panic!("write: {e}"));
    let _ = s_body.flush_stream().await;
    let bn = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        s_body.read_bytes(&mut hdr_buf),
    )
    .await
    .unwrap_or_else(|_| panic!("timeout waiting 400 on body stall"))
    .unwrap_or_else(|e| panic!("read: {e}"));
    let breply = String::from_utf8_lossy(hdr_buf.get(..bn).unwrap_or(&[]));
    assert!(
        breply.starts_with("HTTP/1.1 400"),
        "expected 400 on body timeout, got: {breply}"
    );

    // 4. Slow TLS handshake stall > tls_handshake timeout => server closes raw TCP socket cleanly.
    let cli_t = harness.transport(clearnet_policy(), "cli0", empty_tls());
    let mut stalled_tls = cli_t
        .connect_tcp(TargetEndpoint::SocketAddr(SocketAddr::new(lan_ip, 8495)))
        .await
        .unwrap_or_else(|e| panic!("tcp open failed: {e}"));
    let mut tls_tmp = [0_u8; 64];
    let tls_n = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        stalled_tls.read(&mut tls_tmp),
    )
    .await
    .unwrap_or_else(|_| panic!("stalled TLS handshake was not closed within timeout"));
    assert!(
        matches!(tls_n, Ok(0) | Err(_)),
        "expected server to drop stalled TLS socket, got {tls_n:?}"
    );

    server.shutdown().await;
    session.shutdown().await;
}

/// L23: When a WebSocket connection detects `!auth.is_token_active` at the top of its event loop
/// (e.g., clock-based TTL expiration triggered before `rev_rx` fires), it must emit a WS `Close(1008)`
/// frame directly rather than silently returning via `write_all_and_flush_bounded`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn l23_ws_expired_token_on_loop_top_emits_close_1008_frame() {
    let tmp = TempSecDir::new("l23_ws");
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x0023_0001);
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 97));
    let session = spawn_session(&harness, &clock, "lan0", lan_ip, "/approved").await;
    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let cred = auth
        .mint_credential(RbacScope::ReadOnly, false, Some(5_000))
        .unwrap_or_else(|e| panic!("mint token failed: {e}"));

    let ep = tmp.ipc_endpoint("l23_ws");
    let server = ControlPlaneServer::start(
        session.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
        auth,
        ControlServerConfig {
            local_ipc: ep.clone(),
            security: SecurityConfig {
                require_local_ipc_auth: true,
                ..SecurityConfig::default()
            },
            lan_https: None,
            lan_listener_override: None,
            snapshot_tick_ms: 500,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("server start failed: {e}"));

    let mut s = LocalIpcStream::connect(&ep)
        .await
        .unwrap_or_else(|e| panic!("ipc connect failed: {e}"));
    let upgrade = format!(
        "GET /api/v1/ws HTTP/1.1\r\n\
         Host: localhost\r\n\
         Authorization: Bearer {}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n",
        cred.raw_token
    );
    s.write_all_bytes(upgrade.as_bytes())
        .await
        .unwrap_or_else(|e| panic!("write upgrade failed: {e}"));
    let _ = s.flush_stream().await;

    // Drain 101 Switching Protocols + initial sync packet.
    let mut ws_buf = Vec::new();
    let mut tmp_buf = [0_u8; 4096];
    let mut saw_initial_text = false;
    let init_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while tokio::time::Instant::now() < init_deadline {
        if let Some(hdr_end) = ws_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(ws_buf.get(..hdr_end).unwrap_or(&[]));
            assert!(head.starts_with("HTTP/1.1 101"), "expected 101, got {head}");
            ws_buf.drain(..hdr_end.saturating_add(4));
        }
        while let Ok(Some((frame, used))) = try_decode_ws_frame(&ws_buf, false) {
            ws_buf.drain(..used);
            if frame.opcode == WsOpcode::Text {
                saw_initial_text = true;
            }
        }
        if saw_initial_text {
            break;
        }
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            s.read_bytes(&mut tmp_buf),
        )
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for initial WS frame"))
        .unwrap_or_else(|e| panic!("read initial frame failed: {e}"));
        assert!(n > 0, "unexpected EOF before initial WS frame");
        if let Some(sl) = tmp_buf.get(..n) {
            ws_buf.extend_from_slice(sl);
        }
    }
    assert!(saw_initial_text);

    // Expire the token via SimClock without calling revoke_token() so `rev_rx` does not fire;
    // sending a masked Pong wakes `read_bytes` and sends the server back to loop-top line 479.
    clock.advance_ms(6_000);
    let client_pong = encode_ws_frame(WsOpcode::Pong, b"wake", Some([0x11, 0x22, 0x33, 0x44]));
    s.write_all_bytes(&client_pong)
        .await
        .unwrap_or_else(|e| panic!("write client pong failed: {e}"));
    let _ = s.flush_stream().await;

    let mut saw_close_code: Option<u16> = None;
    let mut saw_eof = false;
    let close_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while tokio::time::Instant::now() < close_deadline {
        while let Ok(Some((frame, used))) = try_decode_ws_frame(&ws_buf, false) {
            ws_buf.drain(..used);
            if frame.opcode == WsOpcode::Close {
                saw_close_code = frame
                    .payload
                    .get(..2)
                    .and_then(|b| <[u8; 2]>::try_from(b).ok())
                    .map(u16::from_be_bytes);
            }
        }
        match tokio::time::timeout(
            std::time::Duration::from_millis(500),
            s.read_bytes(&mut tmp_buf),
        )
        .await
        {
            Ok(Ok(0)) | Ok(Err(_)) => {
                saw_eof = true;
                break;
            }
            Ok(Ok(n)) => {
                if let Some(sl) = tmp_buf.get(..n) {
                    ws_buf.extend_from_slice(sl);
                }
            }
            Err(_) => {
                if saw_close_code.is_some() {
                    break;
                }
            }
        }
    }
    while let Ok(Some((frame, used))) = try_decode_ws_frame(&ws_buf, false) {
        ws_buf.drain(..used);
        if frame.opcode == WsOpcode::Close {
            saw_close_code = frame
                .payload
                .get(..2)
                .and_then(|b| <[u8; 2]>::try_from(b).ok())
                .map(u16::from_be_bytes);
        }
    }
    assert_eq!(
        saw_close_code,
        Some(1008),
        "expired token at WS loop top must emit Close(1008) instead of dropping silently"
    );
    assert!(saw_eof || saw_close_code == Some(1008));

    server.shutdown().await;
    session.shutdown().await;
}
