//! End-to-end tests for homelab workflows: custom PEM TLS live reload, Tailscale/WireGuard
//! Dual-QR overlay pairing (with VPN-IP exclusion), and compartment-routed webhooks backed by
//! vault secrets and SSRF confinement.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bt_api::{
    AuthStore, ControlClient, ControlError, ControlPlaneServer, ControlServerConfig,
    LanHttpsConfig, LanTlsIdentity, OverlayAuthority, OverlayTransportKind, RateLimitConfig,
    RbacScope, SecurityConfig,
};
use bt_core::{
    HookEvent, HookMetadata, SessionConfig, SessionHandle, SessionOptions, SessionSupervisor,
    SwarmDisk, WebhookConfig, WebhookDispatcher, WebhookRouteMode, WebhookTemplate,
};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_net::{
    CompartmentPolicy, DnsPolicy, NetTransport, PrivacyPolicy, SimNetHarness, StrictTlsConfig,
    extract_cert_spki_sha256,
};
use bt_sim::{Clock, SimClock, SimDisk, SimDiskConfig, VirtualStorage};
use bt_state::{EphemeralStateStore, StateStore as _};
use bt_sys::ipc::LocalIpcEndpoint;
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair, PKCS_ECDSA_P256_SHA256};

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
    let dir = std::env::temp_dir().join(format!("bt-hl-{tag}-{id:08x}"));
    must(std::fs::create_dir_all(&dir), "mkdir tmp");
    let ep = LocalIpcEndpoint::from_data_dir(&dir);
    (dir, ep)
}

async fn spawn_sim_session(
    harness: &SimNetHarness,
    clock: &Arc<SimClock>,
    iface: &str,
    ip: IpAddr,
    seed: u64,
) -> (SessionHandle, Arc<EphemeralStateStore>) {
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
    let state = Arc::new(must(EphemeralStateStore::new(), "ephemeral vault"));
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
    let handle = must(
        SessionSupervisor::start(
            opts,
            clock_dyn,
            transport,
            disk as Arc<dyn SwarmDisk>,
            Arc::clone(&state) as Arc<dyn bt_core::StateStore>,
        )
        .await,
        "SessionSupervisor::start",
    );
    (handle, state)
}

fn generate_ecdsa_pem_pair(sans: Vec<String>, cn: &str) -> (String, String, [u8; 32], String) {
    let mut params = must(CertificateParams::new(sans), "cert params");
    params.distinguished_name.push(DnType::CommonName, cn);
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let kp = must(KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256), "keygen");
    let cert = must(params.self_signed(&kp), "self sign");
    let spki = match extract_cert_spki_sha256(cert.der().as_ref()) {
        Some(h) => h,
        None => panic!("generated cert missing SPKI"),
    };
    let spki_hex = bt_api::hex_encode(&spki);
    (cert.pem(), kp.serialize_pem(), spki, spki_hex)
}

#[derive(Clone, Debug)]
struct CapturedHttpRequest {
    request_line: String,
    headers_lower: std::collections::BTreeMap<String, String>,
    body: String,
}

struct CaptureHttpServer {
    captured: Arc<tokio::sync::Mutex<Vec<CapturedHttpRequest>>>,
    stop: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

fn spawn_capture_http_server(transport: Arc<dyn NetTransport>, port: u16) -> CaptureHttpServer {
    let captured = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let captured_srv = Arc::clone(&captured);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop_flag);
    let task = tokio::spawn(async move {
        let Ok(mut listener) = transport.listen_tcp(port).await else {
            return;
        };
        while !stop_srv.load(Ordering::Relaxed) {
            let accept_res =
                tokio::time::timeout(Duration::from_millis(50), listener.accept()).await;
            let Ok(Ok((mut stream, _))) = accept_res else {
                continue;
            };
            let mut raw = Vec::new();
            let mut tmp = [0_u8; 4096];
            loop {
                let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(200), stream.read(&mut tmp)).await
                else {
                    break;
                };
                if n == 0 {
                    break;
                }
                if let Some(chunk) = tmp.get(..n) {
                    raw.extend_from_slice(chunk);
                }
                if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head_str = String::from_utf8_lossy(raw.get(..hdr_end).unwrap_or(&[]));
                    let mut content_len = 0_usize;
                    for line in head_str.lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse::<usize>().unwrap_or(0);
                        }
                    }
                    if raw.len() >= hdr_end.saturating_add(4).saturating_add(content_len) {
                        break;
                    }
                }
            }
            if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                let head_str =
                    String::from_utf8_lossy(raw.get(..hdr_end).unwrap_or(&[])).into_owned();
                let body_start = hdr_end.saturating_add(4);
                let body =
                    String::from_utf8_lossy(raw.get(body_start..).unwrap_or(&[])).into_owned();
                let mut lines = head_str.lines();
                let request_line = lines.next().unwrap_or("").trim().to_owned();
                let mut headers_lower = std::collections::BTreeMap::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        headers_lower.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                    }
                }
                captured_srv.lock().await.push(CapturedHttpRequest {
                    request_line,
                    headers_lower,
                    body,
                });
            }
            let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            let mut written = 0_usize;
            while written < resp.len() {
                let Some(rest) = resp.get(written..) else {
                    break;
                };
                match stream.write(rest).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        written = written.saturating_add(n);
                    }
                }
            }
            let _ = stream.flush().await;
            let _ = stream.shutdown().await;
        }
    });
    CaptureHttpServer {
        captured,
        stop: stop_flag,
        task,
    }
}

#[tokio::test]
async fn custom_pem_tls_live_reload_rotates_active_cert_and_rejects_corrupt_updates() {
    let (tmp_dir, ipc) = make_temp_ipc("tlsrl");
    let cert_path = tmp_dir.join("server.crt");
    let key_path = tmp_dir.join("server.key");

    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x4B01_0001);
    let lan_ip = IpAddr::V4(Ipv4Addr::new(10, 99, 2, 2));
    let (session, _state) = spawn_sim_session(&harness, &clock, "wg0", lan_ip, 0x4B01_0002).await;

    let (cert1_pem, key1_pem, spki1, spki1_hex) = generate_ecdsa_pem_pair(
        vec![lan_ip.to_string(), "box.tailnet.ts.net".to_owned()],
        "box.tailnet.ts.net",
    );
    let (cert2_pem, key2_pem, spki2, spki2_hex) = generate_ecdsa_pem_pair(
        vec![lan_ip.to_string(), "box.tailnet.ts.net".to_owned()],
        "box.tailnet.ts.net",
    );
    assert_ne!(spki1, spki2);

    must(std::fs::write(&cert_path, &cert1_pem), "write cert1");
    must(std::fs::write(&key_path, &key1_pem), "write key1");

    let custom_id = must(
        LanTlsIdentity::from_pem_files(lan_ip, None, cert_path.clone(), key_path.clone()),
        "load initial PEM files",
    )
    .with_reload_interval_ms(60);
    assert_eq!(custom_id.current_spki_sha256_hex(), spki1_hex);

    let lan_port = 8443_u16;
    let lan_authority = format!("{lan_ip}:{lan_port}");
    let listener_transport = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "wg0",
        empty_tls(),
    );
    let lan_listener = must(listener_transport.listen_tcp(lan_port).await, "listen tcp");

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let admin_tok = must(auth.mint_credential(RbacScope::Admin, false, None), "admin");

    let server = must(
        ControlPlaneServer::start(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            Arc::clone(&auth),
            ControlServerConfig {
                local_ipc: ipc,
                security: SecurityConfig {
                    allowed_hosts: vec![lan_authority.clone()],
                    allowed_origins: vec![format!("https://{lan_authority}")],
                    approved_save_roots: vec![PathBuf::from("/approved")],
                    require_local_ipc_auth: true,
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
                    tls_identity: Some(custom_id),
                }),
                lan_listener_override: Some(lan_listener),
                snapshot_tick_ms: 50,
            },
        )
        .await,
        "start server",
    );

    let client_transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "wg0",
        empty_tls(),
    ));
    let client1 = ControlClient::for_lan_https(
        Arc::clone(&client_transport),
        SocketAddr::new(lan_ip, lan_port),
        lan_ip.to_string(),
        must(StrictTlsConfig::with_pinned_spki_sha256(spki1), "pin 1"),
    )
    .with_host_header(lan_authority.clone())
    .with_bearer_token(&admin_tok.raw_token);

    let st1 = must(client1.status().await, "initial custom cert status");
    assert_eq!(st1.cert_spki_sha256.as_deref(), Some(spki1_hex.as_str()));

    // Negative control 1: corrupt PEM fails cleanly while active cert1 stays live.
    must(
        std::fs::write(&cert_path, "not-a-valid-pem"),
        "write corrupt",
    );
    assert!(server.reload_tls_cert().is_err());
    assert!(client1.status().await.is_ok());

    // Negative control 2: mismatched cert2 + key1 fails cleanly while active cert1 stays live.
    must(
        std::fs::write(&cert_path, &cert2_pem),
        "write mismatched cert2",
    );
    assert!(server.reload_tls_cert().is_err());
    assert!(client1.status().await.is_ok());

    // Valid rotation: write cert2 + key2 and let the background reload watcher swap atomically.
    must(std::fs::write(&key_path, &key2_pem), "write matching key2");
    let mut observed_rotate = false;
    for _ in 0..40 {
        if server.runtime().cert_spki_sha256_hex.read().as_deref() == Some(spki2_hex.as_str()) {
            observed_rotate = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        observed_rotate,
        "background PEM reload watcher must swap SPKI to cert2"
    );

    // Old SPKI pin must fail TLS handshake now; new SPKI pin + newly minted QR ticket must succeed.
    assert!(client1.status().await.is_err());
    let client2 = ControlClient::for_lan_https(
        client_transport,
        SocketAddr::new(lan_ip, lan_port),
        lan_ip.to_string(),
        must(StrictTlsConfig::with_pinned_spki_sha256(spki2), "pin 2"),
    )
    .with_host_header(lan_authority)
    .with_bearer_token(&admin_tok.raw_token);
    let st2 = must(client2.status().await, "rotated cert2 status");
    assert_eq!(st2.cert_spki_sha256.as_deref(), Some(spki2_hex.as_str()));

    let qr = must(
        client2
            .create_pair_qr(Some(RbacScope::StandardRemote))
            .await,
        "mint QR after rotation",
    );
    assert!(qr.pairing_url.contains(&spki2_hex));

    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(tmp_dir);
}

#[tokio::test]
async fn dual_qr_overlay_pairing_and_vpn_ip_exclusion() {
    let (tmp_dir, ipc) = make_temp_ipc("dualqr");
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x4B02_0001);

    let vpn_exit_ip = IpAddr::V4(Ipv4Addr::new(10, 77, 0, 2));
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 50, 10));
    let ts_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10));
    harness.add_interface("wg0", vec![vpn_exit_ip]);
    harness.add_interface("lan0", vec![lan_ip]);
    harness.add_interface("ts0", vec![ts_ip]);
    let (session, _state) =
        spawn_sim_session(&harness, &clock, "wg0", vpn_exit_ip, 0x4B02_0002).await;

    let lan_port = 8444_u16;
    let vpn_policy = CompartmentPolicy::VpnInterface {
        if_name: "wg0".to_owned(),
        address_family: bt_net::AddressFamilyPolicy::Ipv4Only,
        strict_kill_switch: true,
        suppress_v6_if_v4_only: true,
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let os_ifaces = vec![
        bt_sys::net::OsInterfaceInfo {
            index: bt_sys::InterfaceIndex(1),
            name: "wg0".to_owned(),
            is_up: true,
            ipv4_addrs: vec![Ipv4Addr::new(10, 77, 0, 2)],
            ipv6_addrs: Vec::new(),
            dns_servers: vec![IpAddr::V4(Ipv4Addr::new(10, 77, 0, 1))],
            os_luid: None,
            os_guid: None,
        },
        bt_sys::net::OsInterfaceInfo {
            index: bt_sys::InterfaceIndex(2),
            name: "lan0".to_owned(),
            is_up: true,
            ipv4_addrs: vec![Ipv4Addr::new(192, 168, 50, 10)],
            ipv6_addrs: Vec::new(),
            dns_servers: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 50, 1))],
            os_luid: None,
            os_guid: None,
        },
        bt_sys::net::OsInterfaceInfo {
            index: bt_sys::InterfaceIndex(3),
            name: "ts0".to_owned(),
            is_up: true,
            ipv4_addrs: vec![Ipv4Addr::new(100, 64, 0, 10)],
            ipv6_addrs: Vec::new(),
            dns_servers: Vec::new(),
            os_luid: None,
            os_guid: None,
        },
    ];

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));

    // Negative control: advertising the torrent VPN tunnel exit IP as an overlay endpoint MUST fail closed.
    let bad_listener_t = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    );
    let bad_listener = must(bad_listener_t.listen_tcp(lan_port).await, "bad listen");
    let vpn_ov = must(
        OverlayAuthority::parse("10.77.0.2:8444"),
        "parse vpn overlay",
    );
    let rejected = ControlPlaneServer::start(
        session.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
        Arc::clone(&auth),
        ControlServerConfig {
            local_ipc: ipc.clone(),
            security: SecurityConfig {
                overlay_authorities: vec![vpn_ov],
                require_local_ipc_auth: true,
                ..SecurityConfig::default()
            },
            lan_https: Some(LanHttpsConfig {
                bind_ip: lan_ip,
                bind_port: lan_port,
                mdns_hostname: None,
                compartment_policy: vpn_policy.clone(),
                os_interfaces: Some(os_ifaces.clone()),
                tls_identity: None,
            }),
            lan_listener_override: Some(bad_listener),
            snapshot_tick_ms: 50,
        },
    )
    .await;
    assert!(
        rejected.is_err(),
        "active torrent VPN IP must not be allowed as overlay endpoint"
    );

    // Valid Dual-QR setup: Local LAN + Tailscale CGNAT IP + MagicDNS hostname.
    let ts_ov = must(
        OverlayAuthority::parse("100.64.0.10:8444"),
        "parse ts ip overlay",
    );
    assert_eq!(ts_ov.kind, OverlayTransportKind::Tailscale);
    let dns_ov = must(
        OverlayAuthority::parse("Tailscale=box.tailnet.ts.net:8444"),
        "parse ts dns overlay",
    );
    assert_eq!(dns_ov.kind, OverlayTransportKind::Tailscale);

    let tls_id = must(LanTlsIdentity::generate(lan_ip, None), "gen cert");
    let listener_t = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    );
    let lan_listener = must(listener_t.listen_tcp(lan_port).await, "listen lan");
    let admin_tok = must(auth.mint_credential(RbacScope::Admin, false, None), "admin");

    let server = must(
        ControlPlaneServer::start(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            Arc::clone(&auth),
            ControlServerConfig {
                local_ipc: ipc,
                security: SecurityConfig {
                    approved_save_roots: vec![PathBuf::from("/approved")],
                    require_local_ipc_auth: true,
                    overlay_authorities: vec![ts_ov, dns_ov],
                    ..SecurityConfig::default()
                },
                lan_https: Some(LanHttpsConfig {
                    bind_ip: lan_ip,
                    bind_port: lan_port,
                    mdns_hostname: None,
                    compartment_policy: vpn_policy,
                    os_interfaces: Some(os_ifaces),
                    tls_identity: Some(tls_id.clone()),
                }),
                lan_listener_override: Some(lan_listener),
                snapshot_tick_ms: 50,
            },
        )
        .await,
        "start dual qr server",
    );

    let client_t: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    ));
    let pinned = must(tls_id.client_pinned_tls(), "pin");
    let admin_client = ControlClient::for_lan_https(
        Arc::clone(&client_t),
        SocketAddr::new(lan_ip, lan_port),
        lan_ip.to_string(),
        pinned.clone(),
    )
    .with_host_header(format!("{lan_ip}:{lan_port}"))
    .with_bearer_token(&admin_tok.raw_token);

    let ticket = must(
        admin_client
            .create_pair_qr(Some(RbacScope::StandardRemote))
            .await,
        "create dual qr",
    );
    assert!(
        ticket
            .pairing_url
            .starts_with(&format!("https://{lan_ip}:{lan_port}/pair?fp="))
    );
    assert_eq!(ticket.alternate_endpoints.len(), 2);
    let first_alt = ticket
        .alternate_endpoints
        .first()
        .unwrap_or_else(|| panic!("expected first alternate endpoint"));
    assert_eq!(first_alt.authority, "100.64.0.10:8444");
    assert_eq!(
        first_alt.pairing_url,
        format!(
            "https://100.64.0.10:8444/pair?fp={}#{}",
            tls_id.current_spki_sha256_hex(),
            ticket.code
        )
    );

    // Redeem the Tailscale endpoint using Tailscale Host/Origin -> succeeds once!
    let ts_anon = ControlClient::for_lan_https(
        client_t,
        SocketAddr::new(lan_ip, lan_port),
        lan_ip.to_string(),
        pinned,
    )
    .with_host_header("100.64.0.10:8444");
    let pair_body = format!(r#"{{"code":"{}"}}"#, ticket.code);
    let redeem_resp = must(
        ts_anon
            .raw_request(
                "POST",
                "/pair",
                &[
                    ("Origin", "https://100.64.0.10:8444"),
                    ("Content-Type", "application/json"),
                ],
                Some(pair_body.as_bytes()),
            )
            .await,
        "redeem via tailscale origin",
    );
    assert_eq!(redeem_resp.status, 200);

    // Single-use code replay via primary LAN endpoint must fail closed with 401.
    let replay = must(
        admin_client
            .redeem_pair_code(&ticket.code, None)
            .await
            .err()
            .ok_or("expected replay err"),
        "check err",
    );
    assert!(matches!(
        replay,
        ControlError::BadRequest(ref msg)
            if msg.contains("HTTP 401") && msg.contains("pairing_invalid_or_expired")
    ));

    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(tmp_dir);
}

#[tokio::test]
async fn compartment_webhooks_vault_secrets_ssrf_and_rbac() {
    let (tmp_dir, ipc) = make_temp_ipc("whk");
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x4B03_0001);

    let vpn_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let lan_client_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 50, 20));
    let lan_media_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 50, 50));
    let pub_webhook_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let meta_ip = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
    let pub_block_ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));

    harness.add_interface("wg0", vec![vpn_ip]);
    harness.add_interface("lan0", vec![lan_client_ip]);
    harness.add_interface("media0", vec![lan_media_ip]);
    harness.add_interface("pub0", vec![pub_webhook_ip]);
    harness.add_interface("meta0", vec![meta_ip]);
    harness.add_interface("dns0", vec![pub_block_ip]);

    let (session, state) = spawn_sim_session(&harness, &clock, "wg0", vpn_ip, 0x4B03_0002).await;

    // Store webhook secrets exclusively in encrypted vault under user:* namespace.
    must(
        state
            .store_secret("user:wf.jelly", b"jelly-secret-tok-123")
            .await,
        "store jelly secret",
    );
    must(
        state
            .store_secret("user:wf.plex", b"plex-secret-tok-456")
            .await,
        "store plex secret",
    );
    must(
        state
            .store_secret("user:wf.gotify", b"gotify-secret-tok-789")
            .await,
        "store gotify secret",
    );

    let media_t: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "media0",
        empty_tls(),
    ));
    let CaptureHttpServer {
        captured: lan_captured,
        stop: lan_stop,
        task: lan_task,
    } = spawn_capture_http_server(media_t, 8096);

    let pub_t: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "pub0",
        empty_tls(),
    ));
    let CaptureHttpServer {
        captured: pub_captured,
        stop: pub_stop,
        task: pub_task,
    } = spawn_capture_http_server(pub_t, 8080);

    let vpn_transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::VpnInterface {
            if_name: "wg0".to_owned(),
            address_family: bt_net::AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "wg0",
        empty_tls(),
    ));
    let lan_transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    ));
    let dispatcher = Arc::new(WebhookDispatcher::new(
        vpn_transport,
        Some(lan_transport),
        empty_tls(),
        PrivacyPolicy::default(),
    ));

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let admin_tok = must(auth.mint_credential(RbacScope::Admin, false, None), "admin");
    let ui_tok = must(
        auth.mint_credential(RbacScope::DesktopUi, false, None),
        "ui",
    );
    let arr_tok = must(
        auth.mint_credential(RbacScope::ArrAutomation, false, None),
        "arr",
    );

    let server = must(
        ControlPlaneServer::start(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            auth,
            ControlServerConfig {
                local_ipc: ipc.clone(),
                security: SecurityConfig {
                    approved_save_roots: vec![PathBuf::from("/approved")],
                    require_local_ipc_auth: true,
                    ..SecurityConfig::default()
                },
                lan_https: None,
                lan_listener_override: None,
                snapshot_tick_ms: 50,
            },
        )
        .await,
        "start server",
    );
    server
        .runtime()
        .set_webhook_dispatcher(Arc::clone(&dispatcher));

    // RBAC negative control: DesktopUi and ArrAutomation denied (403) on webhook endpoints.
    let base_ipc = ControlClient::for_local_ipc(ipc);
    for scoped in [&ui_tok.raw_token, &arr_tok.raw_token] {
        let cli = base_ipc.clone().with_bearer_token(scoped);
        assert_eq!(
            must(
                cli.raw_request("GET", "/api/v1/automation/webhooks", &[], None)
                    .await,
                "get webhooks non-admin"
            )
            .status,
            403
        );
        assert_eq!(
            must(
                cli.raw_request("PUT", "/api/v1/automation/webhooks", &[], Some(b"[]"))
                    .await,
                "put webhooks non-admin"
            )
            .status,
            403
        );
        assert_eq!(
            must(
                cli.raw_request(
                    "POST",
                    "/api/v1/automation/webhooks/test",
                    &[],
                    Some(br#"{"name":"jelly"}"#),
                )
                .await,
                "test webhooks non-admin"
            )
            .status,
            403
        );
    }

    let admin_cli = base_ipc.with_bearer_token(&admin_tok.raw_token);

    // Query-secret / userinfo URL rejected with 400 on PUT.
    let bad_url_resp = must(
        admin_cli
            .raw_request(
                "PUT",
                "/api/v1/automation/webhooks",
                &[("Content-Type", "application/json")],
                Some(
                    br#"[{"name":"bad","template":"jellyfin","url":"http://192.168.50.50:8096?api_key=leak","route":"lan_direct","events":["torrent_completed"]}]"#,
                ),
            )
            .await,
        "bad webhook put",
    );
    assert_eq!(bad_url_resp.status, 400);

    // Valid webhooks configured via Admin API.
    let hooks = vec![
        WebhookConfig {
            name: "jelly".to_owned(),
            template: WebhookTemplate::Jellyfin,
            url: "http://192.168.50.50:8096".to_owned(),
            route: WebhookRouteMode::LanDirect,
            events: vec![HookEvent::TorrentCompleted],
            secret_vault_key: Some("wf.jelly".to_owned()),
            plex_section_id: None,
            enabled: true,
            timeout_ms: 3_000,
        },
        WebhookConfig {
            name: "plex".to_owned(),
            template: WebhookTemplate::Plex,
            url: "http://192.168.50.50:8096".to_owned(),
            route: WebhookRouteMode::LanDirect,
            events: vec![HookEvent::TorrentCompleted],
            secret_vault_key: Some("wf.plex".to_owned()),
            plex_section_id: Some("2".to_owned()),
            enabled: true,
            timeout_ms: 3_000,
        },
        WebhookConfig {
            name: "gotify".to_owned(),
            template: WebhookTemplate::Gotify,
            url: "http://93.184.216.34:8080".to_owned(),
            route: WebhookRouteMode::Compartment,
            events: vec![HookEvent::TorrentCompleted],
            secret_vault_key: Some("wf.gotify".to_owned()),
            plex_section_id: None,
            enabled: true,
            timeout_ms: 3_000,
        },
        WebhookConfig {
            name: "generic".to_owned(),
            template: WebhookTemplate::GenericJson,
            url: "http://93.184.216.34:8080/hook".to_owned(),
            route: WebhookRouteMode::Compartment,
            events: vec![HookEvent::TorrentCompleted],
            secret_vault_key: None,
            plex_section_id: None,
            enabled: true,
            timeout_ms: 3_000,
        },
    ];
    let put_body = must(serde_json::to_vec(&hooks), "serialize hooks");
    let put_resp = must(
        admin_cli
            .raw_request(
                "PUT",
                "/api/v1/automation/webhooks",
                &[("Content-Type", "application/json")],
                Some(&put_body),
            )
            .await,
        "put valid webhooks",
    );
    assert_eq!(put_resp.status, 200);

    for name in ["jelly", "plex", "gotify"] {
        let resp = must(
            admin_cli
                .raw_request(
                    "POST",
                    "/api/v1/automation/webhooks/test",
                    &[("Content-Type", "application/json")],
                    Some(format!(r#"{{"name":"{name}"}}"#).as_bytes()),
                )
                .await,
            "test webhook",
        );
        assert_eq!(resp.status, 200);
        let parsed: serde_json::Value = must(resp.json(), "parse test result");
        assert_eq!(
            parsed
                .get("result")
                .and_then(|r| r.get("ok"))
                .and_then(|b| b.as_bool()),
            Some(true),
            "webhook {name} failed: {parsed}"
        );
    }

    // Dispatch event with passkeyed tracker metadata -> GenericJson redacts passkey.
    let meta = HookMetadata {
        name: "Linux.ISO".to_owned(),
        tracker:
            "https://tracker.example/0123456789abcdef0123456789abcdef/announce?passkey=SECRETKEY99"
                .to_owned(),
        save_path: "/approved/linux".to_owned(),
        info_hash_v1: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        info_hash_v2: String::new(),
        category: "linux".to_owned(),
        tags: "iso".to_owned(),
        total_size: 4096,
    };
    let generic_hook = hooks
        .get(3)
        .unwrap_or_else(|| panic!("expected generic hook"));
    let generic_res = must(
        dispatcher
            .send_one(generic_hook, HookEvent::TorrentCompleted, &meta, &*state)
            .await,
        "send generic webhook",
    );
    assert!(generic_res.ok);

    // Inspect captured HTTP requests and verify vault secrets & passkey redaction.
    let lan_reqs = lan_captured.lock().await;
    assert_eq!(lan_reqs.len(), 2);
    let jelly_req = lan_reqs
        .first()
        .unwrap_or_else(|| panic!("expected jelly req"));
    assert!(jelly_req.request_line.starts_with("POST /Library/Refresh "));
    assert_eq!(
        jelly_req
            .headers_lower
            .get("x-emby-token")
            .map(String::as_str),
        Some("jelly-secret-tok-123")
    );
    let plex_req = lan_reqs
        .get(1)
        .unwrap_or_else(|| panic!("expected plex req"));
    assert!(
        plex_req
            .request_line
            .starts_with("GET /library/sections/2/refresh ")
    );
    assert_eq!(
        plex_req
            .headers_lower
            .get("x-plex-token")
            .map(String::as_str),
        Some("plex-secret-tok-456")
    );
    drop(lan_reqs);

    let pub_reqs = pub_captured.lock().await;
    assert_eq!(pub_reqs.len(), 2);
    let gotify_req = pub_reqs
        .first()
        .unwrap_or_else(|| panic!("expected gotify req"));
    assert!(gotify_req.request_line.starts_with("POST /message "));
    assert_eq!(
        gotify_req
            .headers_lower
            .get("x-gotify-key")
            .map(String::as_str),
        Some("gotify-secret-tok-789")
    );
    let gen_req = pub_reqs
        .get(1)
        .unwrap_or_else(|| panic!("expected generic req"));
    assert!(gen_req.request_line.starts_with("POST /hook "));
    assert!(!gen_req.body.contains("SECRETKEY99"));
    assert!(!gen_req.body.contains("0123456789abcdef0123456789abcdef"));
    assert!(gen_req.body.contains("<redacted>"));
    drop(pub_reqs);

    // SSRF negative controls: LanDirect blocks public IP & metadata; Compartment blocks RFC 1918 LAN IP.
    for (url, route) in [
        ("http://8.8.8.8:8080/hook", WebhookRouteMode::LanDirect),
        ("http://169.254.169.254/latest", WebhookRouteMode::LanDirect),
        (
            "http://192.168.50.50:8096/Library/Refresh",
            WebhookRouteMode::Compartment,
        ),
    ] {
        let ssrf_cfg = WebhookConfig {
            name: "ssrf_probe".to_owned(),
            template: WebhookTemplate::GenericJson,
            url: url.to_owned(),
            route,
            events: vec![HookEvent::TorrentCompleted],
            secret_vault_key: None,
            plex_section_id: None,
            enabled: true,
            timeout_ms: 2_000,
        };
        let ssrf_res = dispatcher
            .send_one(&ssrf_cfg, HookEvent::TorrentCompleted, &meta, &*state)
            .await;
        assert!(
            ssrf_res.is_err(),
            "route {route:?} must block SSRF destination {url}"
        );
    }

    lan_stop.store(true, Ordering::Relaxed);
    pub_stop.store(true, Ordering::Relaxed);
    let _ = lan_task.await;
    let _ = pub_task.await;
    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(tmp_dir);
}
