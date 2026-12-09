//! Standalone real-socket probe executed inside isolated Linux `ip netns`
//! namespaces by `tests/netns/run_netns_leak_test.sh`.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../tests/common/mod.rs"]
mod common;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bt_net::{
    AddressFamilyPolicy, CompartmentHttpClient, CompartmentPolicy, DnsError, DnsPolicy,
    HttpSsrfPolicy, InterfaceProvider, NetError, NetTransport, NetworkCompartment,
    NetworkCompartmentConfig, OsInterfaceProvider, PrivacyPolicy, ProxyAuth, ProxyKind,
    ProxyUdpMode, TargetEndpoint, verify_external_ip_consistency,
};
use bt_sim::{DeterministicRng, SimRng, SystemClock};

fn vpn_peer_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 200, 2, 1))
}

fn build_netns_pki() -> common::TestPki {
    match common::TestPki::generate(&["doh.vpn.local", "peer.vpn.local"], &[vpn_peer_ip()]) {
        Ok(p) => p,
        Err(e) => panic!("netns TestPki init failed: {e}"),
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let role = args
        .iter()
        .position(|a| a == "--role")
        .and_then(|i| args.get(i.saturating_add(1)))
        .map(String::as_str)
        .unwrap_or("help");
    let state_dir = args
        .iter()
        .position(|a| a == "--state-dir")
        .and_then(|i| args.get(i.saturating_add(1)))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp/bt-netns-state"));

    match role {
        "server" => run_server(state_dir).await,
        "client" => run_client(state_dir).await,
        "cold-boot" => run_cold_boot().await,
        "verify-netns" => run_verify_netns().await,
        _ => {
            eprintln!(
                "Usage: netns_probe --role <server|client|cold-boot|verify-netns> --state-dir <path>"
            );
            std::process::exit(2);
        }
    }
}

async fn run_server(state_dir: PathBuf) {
    let pki = build_netns_pki();
    let provider = match OsInterfaceProvider::spawn_live() {
        Ok(p) => Arc::new(p),
        Err(e) => panic!("server OsInterfaceProvider failed: {e}"),
    };
    let srv_transport = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::VpnInterface {
            if_name: "wg-vpn-peer".to_owned(),
            address_family: AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        tls: pki.client_tls.clone(),
        interface_provider: provider,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 5_000,
        dns_timeout_ms: 5_000,
    });

    let mut records = BTreeMap::new();
    records.insert("peer.vpn.local".to_owned(), vec![vpn_peer_ip()]);
    records.insert(
        "dualstack.vpn.local".to_owned(),
        vec![
            vpn_peer_ip(),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x200)),
        ],
    );

    let Ok(dot_listener) = srv_transport.listen_tcp(8853).await else {
        panic!("server DoT listen on wg-vpn-peer:8853 failed");
    };
    let Ok(doh_listener) = srv_transport.listen_tcp(8443).await else {
        panic!("server DoH listen on wg-vpn-peer:8443 failed");
    };
    let Ok(mut peer_listener) = srv_transport.listen_tcp(51413).await else {
        panic!("server TCP echo listen on wg-vpn-peer:51413 failed");
    };
    let Ok(mut https_listener) = srv_transport.listen_tcp(8444).await else {
        panic!("server HTTPS listen on wg-vpn-peer:8444 failed");
    };
    let Ok(socks_good_tcp) = srv_transport.listen_tcp(1080).await else {
        panic!("server good SOCKS5 TCP listen on 1080 failed");
    };
    let Ok(socks_good_udp) = srv_transport.bind_udp(1081).await else {
        panic!("server good SOCKS5 UDP bind on 1081 failed");
    };
    let Ok(socks_reject_tcp) = srv_transport.listen_tcp(1082).await else {
        panic!("server rejecting SOCKS5 TCP listen on 1082 failed");
    };

    tokio::spawn(common::run_mock_dot_server(
        dot_listener,
        Arc::clone(&pki.server_config),
        records.clone(),
    ));
    tokio::spawn(common::run_mock_doh_server(
        doh_listener,
        Arc::clone(&pki.server_config),
        records,
    ));

    let good_audit = Arc::new(common::MockSocks5Audit::default());
    tokio::spawn(common::run_mock_socks5_server(
        socks_good_tcp,
        Some(Arc::new(socks_good_udp)),
        Some(ProxyAuth {
            username: "vpnuser".to_owned(),
            password: "vpnsecret".to_owned(),
        }),
        false,
        common::MockSocks5UdpReplyMode::ActualRelayAddr,
        good_audit,
    ));

    let reject_audit = Arc::new(common::MockSocks5Audit::default());
    tokio::spawn(common::run_mock_socks5_server(
        socks_reject_tcp,
        None,
        None,
        true,
        common::MockSocks5UdpReplyMode::ActualRelayAddr,
        reject_audit,
    ));

    let srv_cfg_https = Arc::clone(&pki.server_config);
    tokio::spawn(async move {
        while let Ok((s, _)) = https_listener.accept().await {
            let cfg = Arc::clone(&srv_cfg_https);
            tokio::spawn(async move {
                if let Ok(mut tls) = common::RustlsServerStream::accept(s, cfg).await {
                    loop {
                        let mut req = Vec::new();
                        if tls.read_all_app_bytes(&mut req).await.is_err() || req.is_empty() {
                            break;
                        }
                        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: keep-alive\r\n\r\nnetns-ok!!";
                        if tls.write_all_app(resp.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                }
            });
        }
    });

    tokio::spawn(async move {
        while let Ok((mut s, _)) = peer_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if let Some(slice) = buf.get(..n)
                        && common::write_all_raw(&mut *s, slice).await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });

    let ready_file = state_dir.join("server_ready");
    if let Err(e) = std::fs::write(&ready_file, b"ready") {
        panic!("failed writing server_ready: {e}");
    }

    let stop_file = state_dir.join("stop_server");
    while !stop_file.exists() {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn run_client(state_dir: PathBuf) {
    let pki = build_netns_pki();
    let provider = match OsInterfaceProvider::spawn_live() {
        Ok(p) => Arc::new(p),
        Err(e) => panic!("client OsInterfaceProvider failed: {e}"),
    };

    // Scenario 1: Active transfer bound to `wg-vpn0` + BoundDoH + BoundDoT + HTTPS + SOCKS5.
    let vpn_doh = Arc::new(NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::VpnInterface {
            if_name: "wg-vpn0".to_owned(),
            address_family: AddressFamilyPolicy::AutoFromInterface,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::BoundDoH {
                endpoints: vec!["https://doh.vpn.local:8443/dns-query#10.200.2.1".to_owned()],
            },
        },
        tls: pki.client_tls.clone(),
        interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 5_000,
        dns_timeout_ms: 5_000,
    }));

    assert!(vpn_doh.is_compartment_ready());
    // Client namespace exposes both `eth-clearnet` and `wg-vpn0`, so strict netns isolation check must fail!
    assert!(vpn_doh.verify_netns_isolation().is_err());
    let old_ifindex = provider
        .snapshot()
        .into_iter()
        .find(|i| i.name == "wg-vpn0")
        .map(|i| i.index);
    let doh_res = vpn_doh
        .dns()
        .resolve("peer.vpn.local", AddressFamilyPolicy::AutoFromInterface)
        .await;
    assert_eq!(doh_res, Ok(vec![vpn_peer_ip()]));
    let doh_res_2 = vpn_doh
        .dns()
        .resolve("peer.vpn.local", AddressFamilyPolicy::AutoFromInterface)
        .await;
    assert_eq!(doh_res_2, Ok(vec![vpn_peer_ip()]));
    assert!(
        vpn_doh.dns_pool_idle_count() >= 1,
        "pooled DoH TLS stream must be retained on healthy compartment"
    );

    let vpn_dot = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::VpnInterface {
            if_name: "wg-vpn0".to_owned(),
            address_family: AddressFamilyPolicy::AutoFromInterface,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::BoundDoT {
                endpoints: vec!["doh.vpn.local@10.200.2.1:8853".to_owned()],
            },
        },
        tls: pki.client_tls.clone(),
        interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 5_000,
        dns_timeout_ms: 5_000,
    });
    let dot_res = vpn_dot
        .dns()
        .resolve("peer.vpn.local", AddressFamilyPolicy::AutoFromInterface)
        .await;
    assert_eq!(dot_res, Ok(vec![vpn_peer_ip()]));

    // PRNG byte stream over bound TCP socket.
    let Ok(mut stream) = vpn_doh
        .connect_tcp(TargetEndpoint::HostPort {
            host: "peer.vpn.local".to_owned(),
            port: 51413,
        })
        .await
    else {
        panic!("VPN TCP connect over wg-vpn0 must succeed");
    };
    let local_snap = provider.snapshot();
    assert_eq!(
        stream.local_addr().map(|a| a.ip()),
        Ok(IpAddr::V4(Ipv4Addr::new(10, 200, 2, 2)))
    );
    let consistency = verify_external_ip_consistency(
        vpn_doh.policy(),
        &local_snap,
        Some(IpAddr::V4(Ipv4Addr::new(10, 200, 2, 2))),
        &[IpAddr::V4(Ipv4Addr::new(10, 200, 2, 2))],
    );
    assert!(consistency.is_ok(), "VPN exit consistency check must pass");
    let mut prng_payload = vec![0_u8; 4096];
    let mut rng = SimRng::from_seed(0x9E7A_1234);
    rng.fill_bytes(&mut prng_payload);
    if let Err(e) = common::write_all_raw(&mut *stream, &prng_payload).await {
        panic!("VPN TCP write failed: {e}");
    }
    let mut echo = vec![0_u8; 4096];
    if let Err(e) = common::read_exact_raw(&mut *stream, &mut echo).await {
        panic!("VPN TCP echo read failed: {e}");
    }
    assert_eq!(SimRng::fnv1a_64(&echo), SimRng::fnv1a_64(&prng_payload));

    // HTTPS client over wg-vpn0 + BoundDoH.
    // `peer.vpn.local` resolves to an RFC 1918 address inside the test namespace, so the probe
    // opts in to private destinations (the default `PublicOnly` SSRF policy refuses them).
    let http_client = CompartmentHttpClient::new(
        Arc::clone(&vpn_doh) as Arc<dyn NetTransport>,
        pki.client_tls.clone(),
        PrivacyPolicy::default(),
        "netns-probe",
    )
    .with_ssrf_policy(HttpSsrfPolicy::AllowPrivateNetworks);
    let https_resp = http_client.get("https://peer.vpn.local:8444/test").await;
    match https_resp {
        Ok(r) => {
            assert_eq!(r.status, 200);
            assert_eq!(r.body, b"netns-ok!!");
        }
        Err(e) => panic!("HTTPS over wg-vpn0 failed: {e}"),
    }
    let https_resp_2 = http_client.get("https://peer.vpn.local:8444/test2").await;
    match https_resp_2 {
        Ok(r) => {
            assert_eq!(r.status, 200);
            assert_eq!(r.body, b"netns-ok!!");
        }
        Err(e) => panic!("pooled HTTPS over wg-vpn0 failed: {e}"),
    }
    assert!(
        http_client.pool_idle_count() >= 1,
        "HTTP pool must retain healthy keep-alive stream"
    );

    // Scenario 3: IPv4-only wg-vpn0 with dual-stack/IPv6 targets.
    let v6_target = TargetEndpoint::SocketAddr(SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
        51413,
    ));
    assert_eq!(
        vpn_doh.connect_tcp(v6_target).await.err(),
        Some(NetError::AddressFamilySuppressed { family: "ipv6" })
    );
    assert!(matches!(
        vpn_doh
            .dns()
            .resolve("dualstack.vpn.local", AddressFamilyPolicy::Ipv6Only)
            .await,
        Err(DnsError::LeakBlockedByPolicy(_))
    ));
    let dual_auto = vpn_doh
        .dns()
        .resolve(
            "dualstack.vpn.local",
            AddressFamilyPolicy::AutoFromInterface,
        )
        .await;
    assert_eq!(dual_auto, Ok(vec![vpn_peer_ip()]));

    // Scenario 1b: Active SOCKS5 TCP + UDP ASSOCIATE bound strictly to `wg-vpn0`.
    let socks_good = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::Proxy {
            kind: ProxyKind::Socks5,
            host: "10.200.2.1".to_owned(),
            port: 1080,
            auth: Some(ProxyAuth {
                username: "vpnuser".to_owned(),
                password: "vpnsecret".to_owned(),
            }),
            proxy_hostnames: true,
            udp_mode: ProxyUdpMode::Socks5UdpAssociate,
            bind_interface: Some("wg-vpn0".to_owned()),
        },
        tls: pki.client_tls.clone(),
        interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 5_000,
        dns_timeout_ms: 5_000,
    });
    let Ok(mut s5_tcp) = socks_good
        .connect_tcp(TargetEndpoint::HostPort {
            host: "peer.vpn.local".to_owned(),
            port: 51413,
        })
        .await
    else {
        panic!("SOCKS5 TCP over wg-vpn0 must succeed");
    };
    assert_eq!(s5_tcp.write(b"netns-s5-tcp").await, Ok(12));
    let mut s5_echo = [0_u8; 12];
    assert_eq!(s5_tcp.read(&mut s5_echo).await, Ok(12));
    assert_eq!(&s5_echo, b"netns-s5-tcp");

    let Ok(s5_udp) = socks_good.bind_udp(0).await else {
        panic!("SOCKS5 UDP ASSOCIATE over wg-vpn0 must succeed");
    };
    assert_eq!(
        s5_udp.local_addr().map(|a| a.ip()),
        Ok(IpAddr::V4(Ipv4Addr::new(10, 200, 2, 2)))
    );
    let udp_dst = TargetEndpoint::SocketAddr(SocketAddr::new(vpn_peer_ip(), 6969));
    assert_eq!(s5_udp.send_to(b"netns-s5-udp", &udp_dst).await, Ok(12));
    let mut s5_ubuf = [0_u8; 32];
    let s5_ures = s5_udp.recv_from(&mut s5_ubuf).await;
    assert_eq!(s5_ures, Ok((12, SocketAddr::new(vpn_peer_ip(), 6969))));
    assert_eq!(s5_ubuf.get(..12), Some(b"netns-s5-udp".as_slice()));

    // Scenario 4: Unreachable & rejecting SOCKS5 proxies (fail-closed, 0 leaks).
    let unreachable_port = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::Proxy {
            kind: ProxyKind::Socks5,
            host: "10.200.2.1".to_owned(),
            port: 19999,
            auth: None,
            proxy_hostnames: true,
            udp_mode: ProxyUdpMode::Socks5UdpAssociate,
            bind_interface: Some("wg-vpn0".to_owned()),
        },
        tls: pki.client_tls.clone(),
        interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 1_500,
        dns_timeout_ms: 1_500,
    });
    assert!(
        unreachable_port
            .connect_tcp(TargetEndpoint::HostPort {
                host: "evil.example".to_owned(),
                port: 80,
            })
            .await
            .is_err()
    );

    let unreachable_host = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::Proxy {
            kind: ProxyKind::Socks5,
            host: "non-existing.invalid".to_owned(),
            port: 1080,
            auth: None,
            proxy_hostnames: true,
            udp_mode: ProxyUdpMode::Socks5UdpAssociate,
            bind_interface: Some("wg-vpn0".to_owned()),
        },
        tls: pki.client_tls.clone(),
        interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 1_500,
        dns_timeout_ms: 1_500,
    });
    assert!(
        unreachable_host
            .connect_tcp(TargetEndpoint::HostPort {
                host: "evil.example".to_owned(),
                port: 80,
            })
            .await
            .is_err()
    );

    let rejecting_proxy = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::Proxy {
            kind: ProxyKind::Socks5,
            host: "10.200.2.1".to_owned(),
            port: 1082,
            auth: None,
            proxy_hostnames: true,
            udp_mode: ProxyUdpMode::Socks5UdpAssociate,
            bind_interface: Some("wg-vpn0".to_owned()),
        },
        tls: pki.client_tls.clone(),
        interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 1_500,
        dns_timeout_ms: 1_500,
    });
    assert_eq!(
        rejecting_proxy
            .connect_tcp(TargetEndpoint::HostPort {
                host: "evil.example".to_owned(),
                port: 80,
            })
            .await
            .err(),
        Some(NetError::ProxyAuthFailed)
    );

    // Scenario 2: Signal shell harness to drop `wg-vpn0` mid-transfer (`ip link set wg-vpn0 down`),
    // triggering Netlink kill-switch on the active blocked stream read!
    if let Err(e) = std::fs::write(state_dir.join("ready_for_down"), b"armed") {
        panic!("failed writing ready_for_down: {e}");
    }
    let mut hold_buf = [0_u8; 64];
    let abort_res = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut hold_buf)).await;
    assert!(
        matches!(abort_res, Ok(Err(NetError::KillSwitchEngaged { .. }))),
        "active wg-vpn0 stream must abort with KillSwitchEngaged when interface drops, got {abort_res:?}"
    );
    assert!(!vpn_doh.is_compartment_ready());
    assert_eq!(
        vpn_doh.dns_pool_idle_count(),
        0,
        "DNS pool must clear immediately when kill-switch trips"
    );
    assert!(
        http_client
            .get("https://peer.vpn.local:8444/test")
            .await
            .is_err(),
        "HTTPS client must reject pooled/new requests while wg-vpn0 is down"
    );
    assert!(matches!(
        vpn_doh
            .connect_tcp(TargetEndpoint::SocketAddr(SocketAddr::new(
                vpn_peer_ip(),
                51413
            )))
            .await,
        Err(NetError::KillSwitchEngaged { .. })
    ));
    assert!(matches!(
        vpn_doh.bind_udp(0).await,
        Err(NetError::KillSwitchEngaged { .. })
    ));

    // Also verify SOCKS5 bound to `wg-vpn0` fails closed once `wg-vpn0` is down!
    let socks_bound = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::Proxy {
            kind: ProxyKind::Socks5,
            host: "10.200.2.1".to_owned(),
            port: 1080,
            auth: Some(ProxyAuth {
                username: "vpnuser".to_owned(),
                password: "vpnsecret".to_owned(),
            }),
            proxy_hostnames: true,
            udp_mode: ProxyUdpMode::Socks5UdpAssociate,
            bind_interface: Some("wg-vpn0".to_owned()),
        },
        tls: pki.client_tls,
        interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 1_500,
        dns_timeout_ms: 1_500,
    });
    assert!(matches!(
        socks_bound
            .connect_tcp(TargetEndpoint::HostPort {
                host: "evil.example".to_owned(),
                port: 80,
            })
            .await,
        Err(NetError::KillSwitchEngaged { .. })
    ));

    // Scenario 5: Delete and recreate `wg-vpn0` (new `ifindex`): verify dead socket never
    // resurrects, pooled/new connections rebind cleanly to the recreated interface, and
    // BoundDoH resolves normally without touching eth-clearnet.
    if let Err(e) = std::fs::write(state_dir.join("ready_for_recreate"), b"recreate") {
        panic!("failed writing ready_for_recreate: {e}");
    }
    let mut recreated_seen = false;
    let recreated_flag = state_dir.join("recreated_ready");
    for _ in 0..300_u16 {
        if recreated_flag.exists() {
            recreated_seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(recreated_seen, "timed out waiting for recreated_ready");

    let mut ready_after_recreate = false;
    for _ in 0..100_u16 {
        let cur = provider.snapshot();
        let cur_iface = cur.into_iter().find(|i| i.name == "wg-vpn0");
        if let Some(iface) = cur_iface
            && iface.is_up
            && !iface.ipv4_addrs.is_empty()
            && Some(iface.index) != old_ifindex
            && vpn_doh.is_compartment_ready()
        {
            ready_after_recreate = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        ready_after_recreate,
        "recreated wg-vpn0 with new ifindex must restore compartment readiness"
    );

    // The pre-drop stream must remain dead forever even after `wg-vpn0` returns.
    let mut dead_buf = [0_u8; 8];
    assert!(matches!(
        stream.read(&mut dead_buf).await,
        Err(NetError::KillSwitchEngaged { .. })
    ));

    let Ok(mut new_stream) = vpn_doh
        .connect_tcp(TargetEndpoint::HostPort {
            host: "peer.vpn.local".to_owned(),
            port: 51413,
        })
        .await
    else {
        panic!("new TCP stream over recreated wg-vpn0 must succeed");
    };
    assert!(new_stream.verify_binding().is_ok());
    let mut prng_payload_2 = vec![0_u8; 2048];
    rng.fill_bytes(&mut prng_payload_2);
    if let Err(e) = common::write_all_raw(&mut *new_stream, &prng_payload_2).await {
        panic!("recreated VPN TCP write failed: {e}");
    }
    let mut echo_2 = vec![0_u8; 2048];
    if let Err(e) = common::read_exact_raw(&mut *new_stream, &mut echo_2).await {
        panic!("recreated VPN TCP read failed: {e}");
    }
    assert_eq!(SimRng::fnv1a_64(&echo_2), SimRng::fnv1a_64(&prng_payload_2));
    assert_eq!(
        vpn_doh
            .dns()
            .resolve("peer.vpn.local", AddressFamilyPolicy::AutoFromInterface)
            .await,
        Ok(vec![vpn_peer_ip()])
    );

    println!("NETNS_PROBE_CLIENT_OK");
}

async fn run_cold_boot() {
    let pki = build_netns_pki();
    let provider = match OsInterfaceProvider::spawn_live() {
        Ok(p) => Arc::new(p),
        Err(e) => panic!("cold-boot OsInterfaceProvider failed: {e}"),
    };
    let comp = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::VpnInterface {
            if_name: "wg-vpn0".to_owned(),
            address_family: AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::BoundDoH {
                endpoints: vec!["https://doh.vpn.local:8443/dns-query#10.200.2.1".to_owned()],
            },
        },
        tls: pki.client_tls,
        interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 1_500,
        dns_timeout_ms: 1_500,
    });
    assert!(!comp.is_compartment_ready());
    assert!(matches!(
        comp.connect_tcp(TargetEndpoint::SocketAddr(SocketAddr::new(
            vpn_peer_ip(),
            51413
        )))
        .await,
        Err(NetError::KillSwitchEngaged { .. })
    ));
    assert!(matches!(
        comp.bind_udp(0).await,
        Err(NetError::KillSwitchEngaged { .. })
    ));
    assert!(
        comp.dns()
            .resolve("peer.vpn.local", AddressFamilyPolicy::Ipv4Only)
            .await
            .is_err()
    );
    println!("NETNS_PROBE_COLD_BOOT_OK");
}

async fn run_verify_netns() {
    let pki = build_netns_pki();
    let provider = match OsInterfaceProvider::spawn_live() {
        Ok(p) => Arc::new(p),
        Err(e) => panic!("verify-netns OsInterfaceProvider failed: {e}"),
    };
    let comp = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::VpnInterface {
            if_name: "wg-vpn0".to_owned(),
            address_family: AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        tls: pki.client_tls,
        interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 1_500,
        dns_timeout_ms: 1_500,
    });
    assert!(
        comp.verify_netns_isolation().is_ok(),
        "isolated namespace with only lo + wg-vpn0 must pass verify_netns_isolation"
    );
    println!("NETNS_PROBE_VERIFY_NETNS_OK");
}
