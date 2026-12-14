//! Real OS loopback verification for `NetworkCompartment`, strict `rustls` TLS
//! (`BoundDoT`, `BoundDoH`), `CompartmentHttpClient` cross-origin redirect credential
//! stripping, live `MockInterfaceProvider` kill-switch, and fail-closed `I2pSam`.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bt_net::{
    AddressFamilyPolicy, CompartmentHttpClient, CompartmentPolicy, DnsPolicy, HttpRequest,
    HttpSsrfPolicy, InterfaceProvider, MockInterfaceProvider, NetError, NetTransport,
    NetworkCompartment, NetworkCompartmentConfig, PrivacyPolicy, TargetEndpoint,
};
use bt_sim::SystemClock;
use bt_sys::list_network_interfaces;

#[tokio::test]
async fn os_loopback_compartment_tcp_tls_doh_dot_http_and_kill_switch() {
    let Ok(ifaces) = list_network_interfaces() else {
        panic!("OS interface enumeration must succeed");
    };
    let Some(loopback) = ifaces
        .iter()
        .find(|i| i.is_up && i.ipv4_addrs.contains(&Ipv4Addr::LOCALHOST))
        .cloned()
    else {
        panic!("host must have an active IPv4 loopback interface");
    };

    let Ok(pki) = common::TestPki::generate(
        &["doh.local", "https.local", "wrong.local"],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
    ) else {
        panic!("TestPki generation must succeed");
    };

    let provider = Arc::new(MockInterfaceProvider::new(vec![loopback.clone()]));
    let server_transport = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::VpnInterface {
            if_name: loopback.name.clone(),
            address_family: AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        tls: pki.client_tls.clone(),
        interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 5_000,
        dns_timeout_ms: 5_000,
    });

    // 1. Bound DoT & DoH servers on real OS loopback sockets.
    let mut records = BTreeMap::new();
    records.insert(
        "peer.vpn.local".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    records.insert(
        "https.local".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );

    let Ok(dot_listener) = server_transport.listen_tcp(0).await else {
        panic!("DoT listener must bind to loopback interface");
    };
    let Ok(dot_addr) = dot_listener.local_addr() else {
        panic!("DoT listener must expose local_addr");
    };
    let dot_task = tokio::spawn(common::run_mock_dot_server(
        dot_listener,
        Arc::clone(&pki.server_config),
        records.clone(),
    ));

    let Ok(doh_listener) = server_transport.listen_tcp(0).await else {
        panic!("DoH listener must bind to loopback interface");
    };
    let Ok(doh_addr) = doh_listener.local_addr() else {
        panic!("DoH listener must expose local_addr");
    };
    let doh_task = tokio::spawn(common::run_mock_doh_server(
        doh_listener,
        Arc::clone(&pki.server_config),
        records.clone(),
    ));

    let dot_client = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::VpnInterface {
            if_name: loopback.name.clone(),
            address_family: AddressFamilyPolicy::AutoFromInterface,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::BoundDoT {
                endpoints: vec![format!("doh.local@{dot_addr}")],
            },
        },
        tls: pki.client_tls.clone(),
        interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 5_000,
        dns_timeout_ms: 5_000,
    });
    let resolved_dot = dot_client
        .dns()
        .resolve("peer.vpn.local", AddressFamilyPolicy::AutoFromInterface)
        .await;
    assert_eq!(resolved_dot, Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]));

    let doh_client = Arc::new(NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::VpnInterface {
            if_name: loopback.name.clone(),
            address_family: AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::BoundDoH {
                endpoints: vec![format!(
                    "https://doh.local:{}/dns-query#127.0.0.1",
                    doh_addr.port()
                )],
            },
        },
        tls: pki.client_tls.clone(),
        interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 5_000,
        dns_timeout_ms: 5_000,
    }));
    let resolved_doh = doh_client
        .dns()
        .resolve("peer.vpn.local", AddressFamilyPolicy::AutoFromInterface)
        .await;
    assert_eq!(resolved_doh, Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]));

    // Wrong TLS SNI must fail strict verification (never verify_none!).
    let bad_sni_client = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::VpnInterface {
            if_name: loopback.name.clone(),
            address_family: AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::BoundDoT {
                endpoints: vec![format!("attacker.invalid@{dot_addr}")],
            },
        },
        tls: pki.client_tls.clone(),
        interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 5_000,
        dns_timeout_ms: 5_000,
    });
    assert!(
        bad_sni_client
            .dns()
            .resolve("peer.vpn.local", AddressFamilyPolicy::Ipv4Only)
            .await
            .is_err()
    );

    // 2. Unified CompartmentHttpClient cross-origin redirect credential stripping over HTTPS!
    let Ok(mut https_a) = server_transport.listen_tcp(0).await else {
        panic!("HTTPS origin A listener must bind");
    };
    let https_a_port = https_a.local_addr().map(|a| a.port()).unwrap_or(0);
    let Ok(mut https_b) = server_transport.listen_tcp(0).await else {
        panic!("HTTPS origin B listener must bind");
    };
    let https_b_port = https_b.local_addr().map(|a| a.port()).unwrap_or(0);

    let srv_cfg_a = Arc::clone(&pki.server_config);
    let srv_cfg_b = Arc::clone(&pki.server_config);
    let seen_b_headers = Arc::new(tokio::sync::Mutex::new(String::new()));
    let seen_b_clone = Arc::clone(&seen_b_headers);

    let a_task = tokio::spawn(async move {
        if let Ok((s, _)) = https_a.accept().await
            && let Ok(mut tls) = common::RustlsServerStream::accept(s, srv_cfg_a).await
        {
            let mut buf = Vec::new();
            let _ = tls.read_all_app_bytes(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1:{https_b_port}/target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = tls.write_all_app(resp.as_bytes()).await;
        }
    });
    let b_task = tokio::spawn(async move {
        if let Ok((s, _)) = https_b.accept().await
            && let Ok(mut tls) = common::RustlsServerStream::accept(s, srv_cfg_b).await
        {
            let mut buf = Vec::new();
            let _ = tls.read_all_app_bytes(&mut buf).await;
            *seen_b_clone.lock().await = String::from_utf8_lossy(&buf).into_owned();
            let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
            let _ = tls.write_all_app(resp.as_bytes()).await;
        }
    });

    // Both origins live on 127.0.0.1, so this client opts in to loopback destinations; the
    // default `PublicOnly` SSRF policy would (correctly) refuse them.
    let http_client = CompartmentHttpClient::new(
        Arc::clone(&doh_client) as Arc<dyn NetTransport>,
        pki.client_tls.clone(),
        PrivacyPolicy::default(),
        "os-loopback-test",
    )
    .with_ssrf_policy(HttpSsrfPolicy::AllowPrivateNetworks);
    let mut http_req = HttpRequest::get(format!(
        "https://user:secretpass@https.local:{https_a_port}/start"
    ));
    http_req
        .headers
        .push(("Cookie".to_owned(), "sid=supersecret".to_owned()));
    let resp = http_client.execute(http_req).await;
    assert!(
        resp.is_ok(),
        "HTTPS redirect request must succeed: {resp:?}"
    );
    if let Ok(r) = resp {
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"hello");
    }
    let b_req_text = seen_b_headers.lock().await.clone();
    assert!(!b_req_text.contains("secretpass"));
    assert!(!b_req_text.contains("Authorization"));
    assert!(!b_req_text.contains("sid=supersecret"));

    // 3. Active stream immediately aborts with KillSwitchEngaged on live link-down!
    let Ok(mut kill_listener) = server_transport.listen_tcp(0).await else {
        panic!("kill listener must bind");
    };
    let kill_addr = kill_listener
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 0)));
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel::<()>();
    let accept_hold = tokio::spawn(async move {
        let _conn = kill_listener.accept().await;
        let _ = accepted_tx.send(());
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let Ok(mut active_stream) = doh_client
        .connect_tcp(TargetEndpoint::SocketAddr(kill_addr))
        .await
    else {
        panic!("active_stream connect must succeed while interface is UP");
    };
    let _ = accepted_rx.await;
    let provider_drop = Arc::clone(&provider);
    let if_name_drop = loopback.name.clone();
    tokio::spawn(async move {
        tokio::task::yield_now().await;
        provider_drop.set_interface_up(&if_name_drop, false);
    });

    let mut read_buf = [0_u8; 32];
    let read_res =
        tokio::time::timeout(Duration::from_secs(2), active_stream.read(&mut read_buf)).await;
    assert!(
        matches!(read_res, Ok(Err(NetError::KillSwitchEngaged { .. }))),
        "active socket must abort immediately on interface link-down, got {read_res:?}"
    );
    assert!(!doh_client.is_compartment_ready());
    assert_eq!(doh_client.dns_pool_idle_count(), 0);

    // 4. Restore interface & test real OS loopback SOCKS5 TCP + UDP ASSOCIATE!
    provider.set_interface_up(&loopback.name, true);
    let Ok(socks_tcp) = server_transport.listen_tcp(0).await else {
        panic!("OS SOCKS5 TCP listener must bind");
    };
    let socks_port = socks_tcp.local_addr().map(|a| a.port()).unwrap_or(0);
    let Ok(socks_udp) = server_transport.bind_udp(0).await else {
        panic!("OS SOCKS5 UDP listener must bind");
    };
    let socks_audit = Arc::new(common::MockSocks5Audit::default());
    let socks_auth = bt_net::ProxyAuth {
        username: "osuser".to_owned(),
        password: "ospassword".to_owned(),
    };
    let socks_task = tokio::spawn(common::run_mock_socks5_server(
        socks_tcp,
        Some(Arc::new(socks_udp)),
        Some(socks_auth.clone()),
        false,
        common::MockSocks5UdpReplyMode::EmptyDomainName,
        Arc::clone(&socks_audit),
    ));

    let socks_client = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::Proxy {
            kind: bt_net::ProxyKind::Socks5,
            host: "127.0.0.1".to_owned(),
            port: socks_port,
            auth: Some(socks_auth),
            proxy_hostnames: true,
            udp_mode: bt_net::ProxyUdpMode::Socks5UdpAssociate,
            bind_interface: Some(loopback.name.clone()),
        },
        tls: pki.client_tls.clone(),
        interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 5_000,
        dns_timeout_ms: 5_000,
    });

    let Ok(mut s5_tcp) = socks_client
        .connect_tcp(TargetEndpoint::HostPort {
            host: "remote.example".to_owned(),
            port: 6881,
        })
        .await
    else {
        panic!("OS SOCKS5 TCP connect must succeed");
    };
    assert_eq!(s5_tcp.write(b"ping-socks5").await, Ok(11));
    let mut s5_echo = [0_u8; 11];
    assert_eq!(s5_tcp.read(&mut s5_echo).await, Ok(11));
    assert_eq!(&s5_echo, b"ping-socks5");

    let Ok(s5_udp) = socks_client.bind_udp(0).await else {
        panic!("OS SOCKS5 UDP ASSOCIATE must succeed");
    };
    let target_udp =
        TargetEndpoint::SocketAddr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6969));
    assert_eq!(s5_udp.send_to(b"udp-prng", &target_udp).await, Ok(8));
    let mut ubuf = [0_u8; 32];
    let ures = s5_udp.recv_from(&mut ubuf).await;
    assert_eq!(
        ures,
        Ok((8, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6969)))
    );
    assert_eq!(ubuf.get(..8), Some(b"udp-prng".as_slice()));

    // 5. Verify fail-closed I2pSam boundary.
    let i2p = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::I2pSam {
            sam_endpoint: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7656),
        },
        tls: pki.client_tls,
        interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 5_000,
        dns_timeout_ms: 5_000,
    });
    assert!(!i2p.is_compartment_ready());
    assert!(matches!(
        i2p.connect_tcp(TargetEndpoint::SocketAddr(kill_addr)).await,
        Err(NetError::PolicyRejected(_))
    ));

    socks_task.abort();
    dot_task.abort();
    doh_task.abort();
    a_task.abort();
    b_task.abort();
    accept_hold.abort();
}

#[test]
fn test_pki_uses_ring_provider_without_rustcrypto() {
    let Ok(pki) =
        common::TestPki::generate(&["ring-test.local"], &[IpAddr::V4(Ipv4Addr::LOCALHOST)])
    else {
        panic!("TestPki with ring crypto provider must succeed");
    };
    assert!(!pki.server_cert_der.is_empty());
}

#[tokio::test]
async fn active_teardown_on_ifindex_recreation_route_change_and_compartment_close() {
    let Ok(ifaces) = list_network_interfaces() else {
        panic!("OS interface enumeration must succeed");
    };
    let Some(loopback) = ifaces
        .iter()
        .find(|i| i.is_up && i.ipv4_addrs.contains(&Ipv4Addr::LOCALHOST))
        .cloned()
    else {
        panic!("active IPv4 loopback must exist");
    };
    let Ok(pki) =
        common::TestPki::generate(&["teardown.local"], &[IpAddr::V4(Ipv4Addr::LOCALHOST)])
    else {
        panic!("TestPki generation must succeed");
    };

    // 1. InterfaceIndex recreation with identical name and IP actively tears down live TCP stream.
    let provider = Arc::new(MockInterfaceProvider::new(vec![loopback.clone()]));
    let transport = Arc::new(NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::VpnInterface {
            if_name: loopback.name.clone(),
            address_family: AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        tls: pki.client_tls.clone(),
        interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 5_000,
        dns_timeout_ms: 5_000,
    }));

    let Ok(mut listener) = transport.listen_tcp(0).await else {
        panic!("listener must bind");
    };
    let Ok(listen_addr) = listener.local_addr() else {
        panic!("listener local_addr");
    };
    let accept_task = tokio::spawn(async move {
        let Ok((mut srv_stream, _)) = listener.accept().await else {
            return;
        };
        let mut b = [0_u8; 16];
        let _ = srv_stream.read(&mut b).await;
    });

    let Ok(mut client_stream) = transport
        .connect_tcp(TargetEndpoint::SocketAddr(listen_addr))
        .await
    else {
        panic!("connect_tcp must succeed");
    };

    let mut recreated = loopback.clone();
    recreated.index = bt_net::InterfaceIndex(loopback.index.0.saturating_add(100));
    let provider_recreate = Arc::clone(&provider);
    tokio::spawn(async move {
        tokio::task::yield_now().await;
        provider_recreate.set_interfaces(vec![recreated]);
    });

    let mut buf = [0_u8; 32];
    let res = tokio::time::timeout(Duration::from_secs(2), client_stream.read(&mut buf)).await;
    assert!(
        matches!(res, Ok(Err(NetError::KillSwitchEngaged { .. }))),
        "InterfaceIndex recreation must actively tear down socket with KillSwitchEngaged, got {res:?}"
    );
    accept_task.abort();

    // 2. Route change triggers active teardown even while interface remains UP with same index/IP.
    let provider2 = Arc::new(MockInterfaceProvider::new(vec![loopback.clone()]));
    let transport2 = Arc::new(NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::VpnInterface {
            if_name: loopback.name.clone(),
            address_family: AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        tls: pki.client_tls.clone(),
        interface_provider: Arc::clone(&provider2) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 5_000,
        dns_timeout_ms: 5_000,
    }));
    let Ok(mut listener2) = transport2.listen_tcp(0).await else {
        panic!("listener2 must bind");
    };
    let Ok(addr2) = listener2.local_addr() else {
        panic!("listener2 local_addr");
    };
    let accept_task2 = tokio::spawn(async move {
        let Ok((mut srv, _)) = listener2.accept().await else {
            return;
        };
        let mut b = [0_u8; 16];
        let _ = srv.read(&mut b).await;
    });
    let Ok(mut stream2) = transport2
        .connect_tcp(TargetEndpoint::SocketAddr(addr2))
        .await
    else {
        panic!("connect_tcp 2 must succeed");
    };
    let provider2_route = Arc::clone(&provider2);
    tokio::spawn(async move {
        tokio::task::yield_now().await;
        provider2_route.trigger_route_change();
    });
    let route_res = tokio::time::timeout(Duration::from_secs(2), stream2.read(&mut buf)).await;
    assert!(
        matches!(route_res, Ok(Err(NetError::KillSwitchEngaged { .. }))),
        "route change must actively tear down socket, got {route_res:?}"
    );
    accept_task2.abort();

    // 3. NetworkCompartment::close() immediately wakes wait_until_down() on pending stream & UDP recv.
    let provider3 = Arc::new(MockInterfaceProvider::new(vec![loopback.clone()]));
    let transport3 = Arc::new(NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::VpnInterface {
            if_name: loopback.name,
            address_family: AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        tls: pki.client_tls,
        interface_provider: provider3,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 5_000,
        dns_timeout_ms: 5_000,
    }));
    let Ok(udp3) = transport3.bind_udp(0).await else {
        panic!("udp3 must bind");
    };
    let t3_close = Arc::clone(&transport3);
    tokio::spawn(async move {
        tokio::task::yield_now().await;
        t3_close.close();
    });
    let close_res = tokio::time::timeout(Duration::from_secs(2), udp3.recv_from(&mut buf)).await;
    assert!(
        matches!(close_res, Ok(Err(NetError::CompartmentClosed { .. }))),
        "NetworkCompartment::close() must wake pending wait_until_down, got {close_res:?}"
    );
}

#[cfg(windows)]
#[test]
fn windows_udp_ip_iflist_rejects_invalid_and_filters_receive() {
    use std::net::{SocketAddrV4, UdpSocket};
    use std::os::windows::io::AsRawSocket;

    let Ok(ifaces) = list_network_interfaces() else {
        panic!("list_network_interfaces must succeed");
    };
    let Some(loopback) = ifaces
        .iter()
        .find(|i| i.is_up && i.ipv4_addrs.contains(&Ipv4Addr::LOCALHOST))
        .cloned()
    else {
        panic!("active IPv4 loopback must exist");
    };

    // 1. Non-existent interface index must fail closed on UDP bind (WSAEINVAL, never fallback).
    let Ok(bad_sock) = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))
    else {
        panic!("ephemeral udp socket must open");
    };
    let bad_iface = bt_sys::OsInterfaceInfo {
        index: bt_net::InterfaceIndex(99_999),
        name: "missing-vpn0".to_owned(),
        is_up: true,
        ipv4_addrs: vec![Ipv4Addr::LOCALHOST],
        ipv6_addrs: Vec::new(),
        dns_servers: Vec::new(),
        os_luid: None,
        os_guid: None,
    };
    let Err(err) =
        bt_sys::bind_socket_to_interface(&bad_sock, &bad_iface, bt_sys::SocketFamily::Ipv4)
    else {
        panic!("invalid interface index must fail closed");
    };
    assert!(err.raw_os_error().is_some());

    // 2. Valid loopback UDP socket with IP_IFLIST + IP_ADD_IFLIST receives traffic on loopback.
    let Ok(rx_loop) = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
    else {
        panic!("loopback udp socket must bind");
    };
    if let Err(e) = rx_loop.set_read_timeout(Some(Duration::from_millis(150))) {
        panic!("set_read_timeout failed: {e}");
    }
    if let Err(e) =
        bt_sys::bind_socket_to_interface(&rx_loop, &loopback, bt_sys::SocketFamily::Ipv4)
    {
        panic!("loopback IP_IFLIST + IP_ADD_IFLIST must succeed: {e}");
    }
    let Ok(loop_addr) = rx_loop.local_addr() else {
        panic!("local_addr failed");
    };
    let Ok(tx_loop) = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
    else {
        panic!("tx loopback failed");
    };
    if let Err(e) = tx_loop.send_to(b"iflist-ok", loop_addr) {
        panic!("send_to failed: {e}");
    }
    let mut buf = [0_u8; 32];
    let Ok((n, _)) = rx_loop.recv_from(&mut buf) else {
        panic!("allowed loopback interface must receive datagram");
    };
    assert_eq!(buf.get(..n), Some(b"iflist-ok".as_slice()));

    // 3. If a non-loopback UP IPv4 interface exists, a UDP socket restricted to it via
    // IP_IFLIST + IP_ADD_IFLIST must reject datagrams sent over loopback.
    if let Some(non_loop) = ifaces.iter().find(|i| {
        i.is_up
            && i.index != loopback.index
            && i.ipv4_addrs
                .iter()
                .any(|ip| !ip.is_loopback() && !ip.is_unspecified())
    }) {
        let Ok(rx_nonloop) =
            UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))
        else {
            panic!("rx wildcard udp socket");
        };
        if let Err(e) = rx_nonloop.set_read_timeout(Some(Duration::from_millis(120))) {
            panic!("set_read_timeout failed: {e}");
        }
        if let Err(e) = bt_sys::bind_raw_socket_to_interface(
            rx_nonloop.as_raw_socket(),
            non_loop,
            bt_sys::SocketFamily::Ipv4,
        ) {
            panic!("non-loopback IP_IFLIST + IP_ADD_IFLIST must succeed: {e}");
        }
        let Ok(rx_addr) = rx_nonloop.local_addr() else {
            panic!("local_addr failed");
        };
        let _ = tx_loop.send_to(
            b"cross-if-drop",
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, rx_addr.port())),
        );
        assert!(
            rx_nonloop.recv_from(&mut buf).is_err(),
            "IP_IFLIST on interface {} must drop datagrams arriving via loopback",
            non_loop.name
        );
    }
}

#[tokio::test]
async fn scoped_unrelated_route_change_does_not_tear_down_vpn_or_bump_epoch() {
    let Ok(ifaces) = list_network_interfaces() else {
        panic!("OS interface enumeration must succeed");
    };
    let Some(loopback) = ifaces
        .iter()
        .find(|i| i.is_up && i.ipv4_addrs.contains(&Ipv4Addr::LOCALHOST))
        .cloned()
    else {
        panic!("active IPv4 loopback must exist");
    };
    let Ok(pki) = common::TestPki::generate(&["localhost"], &[IpAddr::V4(Ipv4Addr::LOCALHOST)])
    else {
        panic!("TestPki generation must succeed");
    };

    let unrelated_index =
        bt_net::InterfaceIndex(if loopback.index.0 == 9001 { 9002 } else { 9001 });
    let provider = Arc::new(MockInterfaceProvider::new(vec![loopback.clone()]));

    let vpn = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::VpnInterface {
            if_name: loopback.name.clone(),
            address_family: AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        tls: pki.client_tls.clone(),
        interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 5_000,
        dns_timeout_ms: 5_000,
    });
    let clearnet = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        tls: pki.client_tls.clone(),
        interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 5_000,
        dns_timeout_ms: 5_000,
    });
    let i2p = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::I2pSam {
            sam_endpoint: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7656),
        },
        tls: pki.client_tls,
        interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 5_000,
        dns_timeout_ms: 5_000,
    });

    assert!(i2p.subscribe_compartment_epoch().is_none());
    let Some(vpn_epoch_rx) = vpn.subscribe_compartment_epoch() else {
        panic!("VPN compartment must expose epoch subscription");
    };
    let Some(clearnet_epoch_rx) = clearnet.subscribe_compartment_epoch() else {
        panic!("Clearnet compartment must expose epoch subscription");
    };

    let Ok(mut listener) = vpn.listen_tcp(0).await else {
        panic!("VPN loopback listener must bind");
    };
    let Ok(listen_addr) = listener.local_addr() else {
        panic!("listener local_addr");
    };
    let accept_task = tokio::spawn(async move { listener.accept().await });
    let Ok(mut client) = vpn
        .connect_tcp(TargetEndpoint::SocketAddr(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            listen_addr.port(),
        )))
        .await
    else {
        panic!("VPN TCP dial over loopback must succeed");
    };
    let Ok(Ok((mut server, _peer))) = accept_task.await else {
        panic!("VPN listener accept must succeed");
    };

    // Unrelated non-default route change must neither bump epochs nor kill the active VPN socket.
    provider.trigger_scoped_route_change(Some(unrelated_index), false);
    tokio::time::sleep(Duration::from_millis(60)).await;

    assert!(
        !vpn_epoch_rx.has_changed().unwrap_or(true),
        "unrelated non-default route must not bump VPN epoch"
    );
    assert!(
        !clearnet_epoch_rx.has_changed().unwrap_or(true),
        "unrelated non-default route must not bump Clearnet epoch"
    );

    if let Err(err) = client.write(b"ping").await {
        panic!("active VPN stream must remain open after unrelated route event: {err}");
    }
    let mut recv_buf = [0_u8; 8];
    let Ok(n) = server.read(&mut recv_buf).await else {
        panic!("accepted VPN stream must read payload after unrelated route event");
    };
    assert_eq!(recv_buf.get(..n), Some(b"ping".as_slice()));

    vpn.close();
    clearnet.close();
}

#[tokio::test]
async fn scoped_bound_interface_route_tears_down_vpn_and_preserves_event_before_unrelated_route() {
    let Ok(ifaces) = list_network_interfaces() else {
        panic!("OS interface enumeration must succeed");
    };
    let Some(loopback) = ifaces
        .iter()
        .find(|i| i.is_up && i.ipv4_addrs.contains(&Ipv4Addr::LOCALHOST))
        .cloned()
    else {
        panic!("active IPv4 loopback must exist");
    };
    let Ok(pki) = common::TestPki::generate(&["localhost"], &[IpAddr::V4(Ipv4Addr::LOCALHOST)])
    else {
        panic!("TestPki generation must succeed");
    };

    let unrelated_index =
        bt_net::InterfaceIndex(if loopback.index.0 == 9001 { 9002 } else { 9001 });
    let provider = Arc::new(MockInterfaceProvider::new(vec![loopback.clone()]));
    let vpn = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::VpnInterface {
            if_name: loopback.name.clone(),
            address_family: AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        tls: pki.client_tls.clone(),
        interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 5_000,
        dns_timeout_ms: 5_000,
    });
    let clearnet = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        tls: pki.client_tls,
        interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 5_000,
        dns_timeout_ms: 5_000,
    });

    let Some(mut vpn_epoch_rx) = vpn.subscribe_compartment_epoch() else {
        panic!("VPN compartment must expose epoch subscription");
    };
    let Some(clearnet_epoch_rx) = clearnet.subscribe_compartment_epoch() else {
        panic!("Clearnet compartment must expose epoch subscription");
    };

    let Ok(mut listener) = vpn.listen_tcp(0).await else {
        panic!("VPN listener must bind");
    };
    let Ok(listen_addr) = listener.local_addr() else {
        panic!("listener local_addr");
    };
    let accept_task = tokio::spawn(async move { listener.accept().await });
    let Ok(mut client) = vpn
        .connect_tcp(TargetEndpoint::SocketAddr(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            listen_addr.port(),
        )))
        .await
    else {
        panic!("VPN TCP dial must succeed");
    };
    let Ok(Ok((_server, _peer))) = accept_task.await else {
        panic!("VPN listener accept must succeed");
    };

    // Scoped event on the bound interface followed immediately by an unrelated route event
    // must never be masked or dropped.
    provider.trigger_scoped_route_change(Some(loopback.index), false);
    provider.trigger_scoped_route_change(Some(unrelated_index), false);

    let Ok(Ok(())) = tokio::time::timeout(Duration::from_secs(2), vpn_epoch_rx.changed()).await
    else {
        panic!("VPN epoch must advance on bound-interface scoped route event");
    };
    assert!(*vpn_epoch_rx.borrow() >= 1);

    let mut buf = [0_u8; 8];
    let Err(read_err) = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
        .await
        .unwrap_or_else(|_| panic!("bound VPN stream must fail closed promptly"))
    else {
        panic!("bound VPN stream must not survive scoped route change on bound interface");
    };
    assert!(
        matches!(read_err, NetError::KillSwitchEngaged { .. }),
        "expected KillSwitchEngaged, got {read_err:?}"
    );
    assert!(
        !clearnet_epoch_rx.has_changed().unwrap_or(true),
        "non-default bound VPN route change must not bump Clearnet epoch"
    );

    vpn.close();
    clearnet.close();
}

#[tokio::test]
async fn default_route_change_bumps_both_vpn_and_clearnet_epochs() {
    let Ok(ifaces) = list_network_interfaces() else {
        panic!("OS interface enumeration must succeed");
    };
    let Some(loopback) = ifaces
        .iter()
        .find(|i| i.is_up && i.ipv4_addrs.contains(&Ipv4Addr::LOCALHOST))
        .cloned()
    else {
        panic!("active IPv4 loopback must exist");
    };
    let Ok(pki) = common::TestPki::generate(&["localhost"], &[IpAddr::V4(Ipv4Addr::LOCALHOST)])
    else {
        panic!("TestPki generation must succeed");
    };

    let gateway_index = bt_net::InterfaceIndex(if loopback.index.0 == 9001 { 9002 } else { 9001 });
    let provider = Arc::new(MockInterfaceProvider::new(vec![loopback.clone()]));
    let vpn = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::VpnInterface {
            if_name: loopback.name.clone(),
            address_family: AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        tls: pki.client_tls.clone(),
        interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 5_000,
        dns_timeout_ms: 5_000,
    });
    let clearnet = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        tls: pki.client_tls,
        interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 5_000,
        dns_timeout_ms: 5_000,
    });

    let Some(mut vpn_epoch_rx) = vpn.subscribe_compartment_epoch() else {
        panic!("VPN compartment must expose epoch subscription");
    };
    let Some(mut clearnet_epoch_rx) = clearnet.subscribe_compartment_epoch() else {
        panic!("Clearnet compartment must expose epoch subscription");
    };

    // Open a socket on VPN compartment to ensure KillSwitchRegistry also tears down sockets on default route change.
    let Ok(_listener) = vpn.listen_tcp(0).await else {
        panic!("VPN listener must bind");
    };

    provider.trigger_scoped_route_change(Some(gateway_index), true);

    let Ok(Ok(())) = tokio::time::timeout(Duration::from_secs(2), vpn_epoch_rx.changed()).await
    else {
        panic!("VPN epoch must increment on default-route change");
    };
    let Ok(Ok(())) =
        tokio::time::timeout(Duration::from_secs(2), clearnet_epoch_rx.changed()).await
    else {
        panic!("Clearnet epoch must increment on default-route change");
    };
    assert!(*vpn_epoch_rx.borrow() >= 1);
    assert!(*clearnet_epoch_rx.borrow() >= 1);

    clearnet.close();
    let Ok(Ok(())) =
        tokio::time::timeout(Duration::from_secs(2), clearnet_epoch_rx.changed()).await
    else {
        panic!("Clearnet epoch must increment when closed");
    };
    assert!(*clearnet_epoch_rx.borrow() >= 2);
    vpn.close();
}

#[tokio::test]
async fn os_loopback_dot_alpn_is_dot_and_dns_ttl_cache_avoids_duplicate_queries() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let Ok(ifaces) = list_network_interfaces() else {
        panic!("OS interface enumeration must succeed");
    };
    let Some(loopback) = ifaces
        .iter()
        .find(|i| i.is_up && i.ipv4_addrs.contains(&Ipv4Addr::LOCALHOST))
        .cloned()
    else {
        panic!("active IPv4 loopback must exist");
    };
    let Ok(pki) = common::TestPki::generate(&["dot.local"], &[IpAddr::V4(Ipv4Addr::LOCALHOST)])
    else {
        panic!("TestPki generation must succeed");
    };

    // Build a server config advertising both `http/1.1` and `dot` so we prove DoT selects `dot`.
    let provider_crypto = Arc::new(rustls::crypto::ring::default_provider());
    let Ok(builder) = rustls::ServerConfig::builder_with_provider(provider_crypto)
        .with_safe_default_protocol_versions()
    else {
        panic!("server TLS versions");
    };
    let Ok(mut srv_cfg) = builder.with_no_client_auth().with_single_cert(
        vec![pki.server_cert_der.clone()],
        pki.server_key_der.clone_key(),
    ) else {
        panic!("server TLS cert");
    };
    srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec(), b"dot".to_vec()];
    let srv_cfg = Arc::new(srv_cfg);

    let iface_provider = Arc::new(MockInterfaceProvider::new(vec![loopback.clone()]));
    let server_transport = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::VpnInterface {
            if_name: loopback.name.clone(),
            address_family: AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        tls: pki.client_tls.clone(),
        interface_provider: Arc::clone(&iface_provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 5_000,
        dns_timeout_ms: 5_000,
    });

    let Ok(mut dot_listener) = server_transport.listen_tcp(0).await else {
        panic!("DoT listener must bind");
    };
    let Ok(dot_addr) = dot_listener.local_addr() else {
        panic!("DoT listener local_addr");
    };

    let mut records = BTreeMap::new();
    records.insert(
        "cached.vpn.local".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44))],
    );
    let query_count = Arc::new(AtomicUsize::new(0));
    let seen_alpns = Arc::new(tokio::sync::Mutex::new(Vec::<Option<Vec<u8>>>::new()));
    let query_count_srv = Arc::clone(&query_count);
    let seen_alpns_srv = Arc::clone(&seen_alpns);
    let srv_task = tokio::spawn(async move {
        while let Ok((stream, _)) = dot_listener.accept().await {
            let cfg = Arc::clone(&srv_cfg);
            let recs = records.clone();
            let qc = Arc::clone(&query_count_srv);
            let alpns = Arc::clone(&seen_alpns_srv);
            tokio::spawn(async move {
                let Ok(mut tls) = common::RustlsServerStream::accept(stream, cfg).await else {
                    return;
                };
                alpns
                    .lock()
                    .await
                    .push(tls.conn.alpn_protocol().map(<[u8]>::to_vec));
                let mut app = Vec::new();
                while app.len() < 4 {
                    let prev = app.len();
                    if tls.read_all_app_bytes(&mut app).await.is_err() || app.len() == prev {
                        return;
                    }
                }
                let Some(len_arr) = app.get(..2).and_then(|s| s.try_into().ok()) else {
                    return;
                };
                let qlen = usize::from(u16::from_be_bytes(len_arr));
                while app.len() < qlen.saturating_add(2) {
                    let prev = app.len();
                    if tls.read_all_app_bytes(&mut app).await.is_err() || app.len() == prev {
                        return;
                    }
                }
                let Some(q) = app.get(2..qlen.saturating_add(2)) else {
                    return;
                };
                qc.fetch_add(1, Ordering::SeqCst);
                if let Some(ans) = common::build_dns_answer_for_query(q, &recs) {
                    let alen = u16::try_from(ans.len()).unwrap_or(0);
                    let mut framed = Vec::with_capacity(ans.len().saturating_add(2));
                    framed.extend_from_slice(&alen.to_be_bytes());
                    framed.extend_from_slice(&ans);
                    let _ = tls.write_all_app(&framed).await;
                }
            });
        }
    });

    let client = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::VpnInterface {
            if_name: loopback.name,
            address_family: AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::BoundDoT {
                endpoints: vec![format!("dot.local@{dot_addr}")],
            },
        },
        tls: pki.client_tls,
        interface_provider: iface_provider as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SystemClock::new()),
        connect_timeout_ms: 5_000,
        dns_timeout_ms: 5_000,
    });

    let r1 = client
        .dns()
        .resolve("cached.vpn.local", AddressFamilyPolicy::Ipv4Only)
        .await;
    assert_eq!(r1, Ok(vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44))]));
    assert_eq!(query_count.load(Ordering::SeqCst), 1);

    // Second lookup must hit the bounded wire-TTL DNS cache without hitting the DoT server.
    let r2 = client
        .dns()
        .resolve("cached.vpn.local", AddressFamilyPolicy::Ipv4Only)
        .await;
    assert_eq!(r2, Ok(vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44))]));
    assert_eq!(query_count.load(Ordering::SeqCst), 1);

    // Clearing the DNS pool also invalidates the DNS cache so the third lookup hits the server.
    client.clear_dns_pool();
    let r3 = client
        .dns()
        .resolve("cached.vpn.local", AddressFamilyPolicy::Ipv4Only)
        .await;
    assert_eq!(r3, Ok(vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44))]));
    assert_eq!(query_count.load(Ordering::SeqCst), 2);

    let alpns = seen_alpns.lock().await.clone();
    assert_eq!(alpns.len(), 2);
    for alpn in alpns {
        assert_eq!(alpn.as_deref(), Some(b"dot".as_slice()));
    }

    srv_task.abort();
    client.close();
    server_transport.close();
}
