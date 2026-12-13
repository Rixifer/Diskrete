use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use bt_sim::{Clock, SimClock, SimRng};

use super::*;

#[test]
fn proxy_auth_debug_redacts_password() {
    let auth = ProxyAuth {
        username: "alice".to_owned(),
        password: "super-secret-password".to_owned(),
    };
    let rendered = format!("{auth:?}");
    assert!(rendered.contains("alice"));
    assert!(!rendered.contains("super-secret-password"));
}

#[test]
fn bt_net_allows_std_and_tokio_socket_types_via_local_clippy_toml() {
    fn _assert_types(
        _s: Option<std::net::TcpStream>,
        _l: Option<std::net::TcpListener>,
        _u: Option<std::net::UdpSocket>,
        _ts: Option<tokio::net::TcpStream>,
        _tl: Option<tokio::net::TcpListener>,
        _tu: Option<tokio::net::UdpSocket>,
    ) {
    }
    _assert_types(None, None, None, None, None, None);
}

#[test]
fn dns_wire_codec_roundtrip_compression_and_loop_rejection() {
    let q = encode_dns_query(0xBEEF, "tracker.example.org", DNS_TYPE_A);
    assert!(q.is_ok());
    let q_bytes = q.unwrap_or_default();

    // Build RFC 1035 compressed A record reply pointing at question offset 12 (0xC00C).
    let mut ans = Vec::new();
    ans.extend_from_slice(&0xBEEF_u16.to_be_bytes());
    ans.extend_from_slice(&0x8180_u16.to_be_bytes());
    ans.extend_from_slice(&1_u16.to_be_bytes());
    ans.extend_from_slice(&1_u16.to_be_bytes());
    ans.extend_from_slice(&0_u16.to_be_bytes());
    ans.extend_from_slice(&0_u16.to_be_bytes());
    if let Some(question) = q_bytes.get(12..) {
        ans.extend_from_slice(question);
    }
    ans.extend_from_slice(&0xC00C_u16.to_be_bytes());
    ans.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
    ans.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    ans.extend_from_slice(&60_u32.to_be_bytes());
    ans.extend_from_slice(&4_u16.to_be_bytes());
    ans.extend_from_slice(&[203, 0, 113, 42]);

    let decoded = decode_dns_response(0xBEEF, &ans);
    assert_eq!(
        decoded,
        Ok(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))])
    );

    // Transaction ID mismatch rejected.
    assert!(decode_dns_response(0x1234, &ans).is_err());

    // Self-referential DNS pointer compression loop must error safely without looping.
    let mut loop_pkt = vec![
        0xBE, 0xEF, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    loop_pkt.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
    assert!(matches!(
        decode_dns_response(0xBEEF, &loop_pkt),
        Err(DnsError::UpstreamError(_))
    ));

    let bootstrap = BTreeMap::new();
    assert!(parse_doh_endpoint("http://1.1.1.1/dns-query", &bootstrap).is_err());
    assert!(parse_doh_endpoint("https://1.1.1.1/dns-query", &bootstrap).is_ok());
    assert!(parse_dot_endpoint("doh.local@1.1.1.1:853", &bootstrap).is_ok());
}

#[test]
fn socks5_udp_encap_decap_frag_and_spoof_guards() {
    let relay = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 1081);
    let spoof = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)), 1081);

    let mut payload = vec![0_u8; 64];
    SimRng::fill_pattern_at(9001, 0, &mut payload);

    let targets = [
        TargetEndpoint::SocketAddr(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
            6881,
        )),
        TargetEndpoint::SocketAddr(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 5)),
            6881,
        )),
        TargetEndpoint::HostPort {
            host: "tracker.example.org".to_owned(),
            port: 8080,
        },
    ];

    for target in &targets {
        let Ok(mut dgram) = encode_socks5_udp_datagram(target, &payload, true) else {
            panic!("SOCKS5 UDP datagram encoding must succeed");
        };
        let dec = decode_socks5_udp_datagram(&dgram, relay, relay);
        assert!(dec.is_some());
        if let Some(pkt) = dec {
            assert_eq!(&pkt.target, target);
            assert_eq!(pkt.payload, payload.as_slice());
        }
        // Spoofed source dropped.
        assert!(decode_socks5_udp_datagram(&dgram, relay, spoof).is_none());
        // Non-zero FRAG dropped.
        if let Some(frag) = dgram.get_mut(2) {
            *frag = 1;
        }
        assert!(decode_socks5_udp_datagram(&dgram, relay, relay).is_none());
    }

    // Distinct proxy UDP session keys do not collapse onto 0.0.0.0.
    let policy = CompartmentPolicy::Proxy {
        kind: ProxyKind::Socks5,
        host: "198.51.100.1".to_owned(),
        port: 1080,
        auth: None,
        proxy_hostnames: true,
        udp_mode: ProxyUdpMode::Socks5UdpAssociate,
        bind_interface: None,
    };
    let k1 = ProxyUdpSessionKey::from_policy(
        &policy,
        TargetEndpoint::HostPort {
            host: "a.example".to_owned(),
            port: 6969,
        },
    );
    let k2 = ProxyUdpSessionKey::from_policy(
        &policy,
        TargetEndpoint::HostPort {
            host: "b.example".to_owned(),
            port: 6969,
        },
    );
    assert_ne!(k1, k2);
}

#[test]
fn socks5_retry_backoff_uses_virtual_clock_and_enforces_5s_floor() {
    let clock = SimClock::new();
    let mut backoff = Socks5RetryBackoff::new(1_000, 30_000);
    assert!(backoff.can_attempt(clock.now_ms()));

    let d1 = backoff.record_disconnect(clock.now_ms());
    assert_eq!(d1, 5_000);
    assert!(!backoff.can_attempt(4_999));
    clock.advance_ms(5_000);
    assert!(backoff.can_attempt(clock.now_ms()));

    let d2 = backoff.record_disconnect(clock.now_ms());
    assert_eq!(d2, 10_000);
    let d3 = backoff.record_disconnect(clock.now_ms());
    assert_eq!(d3, 20_000);
    let d4 = backoff.record_disconnect(clock.now_ms());
    assert_eq!(d4, 30_000);

    backoff.record_success();
    assert_eq!(backoff.next_retry_at_ms(), 0);
}

#[test]
fn explicit_lan_bind_rejects_wildcards_multicast_and_vpn_ips() {
    let vpn_ip = IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2));
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));

    assert!(matches!(
        validate_explicit_lan_bind_addr(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8443),
            &[]
        ),
        Err(NetError::PolicyRejected(_))
    ));
    assert!(matches!(
        validate_explicit_lan_bind_addr(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 8443),
            &[]
        ),
        Err(NetError::PolicyRejected(_))
    ));
    assert!(matches!(
        validate_explicit_lan_bind_addr(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)), 8443),
            &[]
        ),
        Err(NetError::PolicyRejected(_))
    ));
    assert!(matches!(
        validate_explicit_lan_bind_addr(SocketAddr::new(vpn_ip, 8443), &[vpn_ip]),
        Err(NetError::PolicyRejected(_))
    ));
    assert!(validate_explicit_lan_bind_addr(SocketAddr::new(lan_ip, 8443), &[vpn_ip]).is_ok());

    let provider = MockInterfaceProvider::new(vec![bt_sys::OsInterfaceInfo {
        index: InterfaceIndex(10),
        name: "wg-vpn0".to_owned(),
        is_up: true,
        ipv4_addrs: vec![Ipv4Addr::new(10, 8, 0, 2)],
        ipv6_addrs: Vec::new(),
        dns_servers: Vec::new(),
        os_luid: None,
        os_guid: None,
    }]);
    let vpn_policy = CompartmentPolicy::VpnInterface {
        if_name: "wg-vpn0".to_owned(),
        address_family: AddressFamilyPolicy::Ipv4Only,
        strict_kill_switch: true,
        suppress_v6_if_v4_only: true,
        dns_policy: DnsPolicy::BoundDoH {
            endpoints: vec!["https://1.1.1.1/dns-query".to_owned()],
        },
    };
    let err = listen_explicit_lan_tcp(SocketAddr::new(vpn_ip, 0), &vpn_policy, &provider);
    assert!(matches!(err, Err(NetError::PolicyRejected(_))));
}

#[test]
fn h1_strict_kill_switch_false_fails_closed() {
    let policy = CompartmentPolicy::VpnInterface {
        if_name: "wg-vpn0".to_owned(),
        address_family: AddressFamilyPolicy::Ipv4Only,
        strict_kill_switch: false,
        suppress_v6_if_v4_only: true,
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    assert!(matches!(
        NetworkCompartmentConfig::live(policy.clone()),
        Err(NetError::PolicyRejected(_))
    ));

    let provider = Arc::new(MockInterfaceProvider::new(vec![bt_sys::OsInterfaceInfo {
        index: InterfaceIndex(10),
        name: "wg-vpn0".to_owned(),
        is_up: true,
        ipv4_addrs: vec![Ipv4Addr::new(10, 8, 0, 2)],
        ipv6_addrs: Vec::new(),
        dns_servers: Vec::new(),
        os_luid: None,
        os_guid: None,
    }]));
    let comp = NetworkCompartment::new(NetworkCompartmentConfig {
        policy,
        tls: StrictTlsConfig::with_custom_roots(core::iter::empty())
            .unwrap_or_else(|e| panic!("StrictTlsConfig init failed: {e}")),
        interface_provider: provider,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SimClock::new()),
        connect_timeout_ms: 1_000,
        dns_timeout_ms: 1_000,
    });
    assert!(!comp.is_compartment_ready());
    assert!(!comp.supports_udp());
}

#[test]
fn m1_os_interface_provider_retains_updates_with_zero_external_receivers() {
    let provider = OsInterfaceProvider::new()
        .unwrap_or_else(|e| panic!("OsInterfaceProvider::new failed: {e}"));
    // Keepalive receiver inside OsInterfaceProvider ensures `send_replace` retains state even
    // before any socket calls `subscribe()`.
    let _ = provider
        .refresh_now()
        .unwrap_or_else(|e| panic!("refresh_now failed: {e}"));
    let rx = provider.subscribe();
    assert!(!rx.borrow().is_empty());
}

/// Regression test: an OS enumeration failure must fail closed. The provider previously fell back
/// to its last known interface list, keeping the kill switch open if a VPN interface vanished;
/// now the snapshot is empty, the provider reports unhealthy, every `snapshot()` consumer refuses
/// to proceed, and all of it recovers once enumeration succeeds again.
#[tokio::test]
async fn enumeration_failure_fails_closed_and_recovers() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let vpn_ip = Ipv4Addr::new(10, 8, 0, 2);
    let wg = bt_sys::OsInterfaceInfo {
        index: InterfaceIndex(10),
        name: "wg-vpn0".to_owned(),
        is_up: true,
        ipv4_addrs: vec![vpn_ip],
        ipv6_addrs: Vec::new(),
        dns_servers: vec![IpAddr::V4(Ipv4Addr::new(10, 8, 0, 1))],
        os_luid: None,
        os_guid: None,
    };
    let failing = Arc::new(AtomicBool::new(false));
    let failing_c = Arc::clone(&failing);
    let provider = Arc::new(
        compartment::OsInterfaceProvider::with_enumerator(Arc::new(move || {
            if failing_c.load(Ordering::SeqCst) {
                Err(std::io::Error::other("simulated netlink failure"))
            } else {
                Ok(vec![wg.clone()])
            }
        }))
        .unwrap_or_else(|e| panic!("provider init failed: {e}")),
    );
    let vpn_policy = CompartmentPolicy::VpnInterface {
        if_name: "wg-vpn0".to_owned(),
        address_family: AddressFamilyPolicy::Ipv4Only,
        strict_kill_switch: true,
        suppress_v6_if_v4_only: true,
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let tls = StrictTlsConfig::with_custom_roots(core::iter::empty())
        .unwrap_or_else(|e| panic!("StrictTlsConfig init failed: {e}"));
    let make_compartment = |policy: CompartmentPolicy| {
        NetworkCompartment::new(NetworkCompartmentConfig {
            policy,
            tls: tls.clone(),
            interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
            bootstrap_hosts: BTreeMap::new(),
            clock: Arc::new(SimClock::new()),
            connect_timeout_ms: 1_000,
            dns_timeout_ms: 1_000,
        })
    };
    let vpn = make_compartment(vpn_policy.clone());
    let clearnet = make_compartment(CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    });
    let mut watch_rx = provider.subscribe();
    let _ = watch_rx.borrow_and_update();
    let epoch_before = provider.route_epoch();

    // Healthy baseline.
    assert!(provider.is_healthy());
    assert_eq!(provider.snapshot().len(), 1);
    assert!(vpn.is_compartment_ready());
    assert_eq!(
        vpn_exit_ips_for_policy(&vpn_policy, &*provider),
        vec![IpAddr::V4(vpn_ip)]
    );

    // Enumeration starts failing.
    failing.store(true, Ordering::SeqCst);
    assert!(
        provider.snapshot().is_empty(),
        "a failed enumeration must not fall back to the stale interface list"
    );
    assert!(!provider.is_healthy());
    assert!(provider.try_snapshot().is_err());
    assert!(provider.refresh_now().is_err());
    assert!(
        watch_rx.has_changed().unwrap_or(false),
        "watchers must be woken so bound sockets are torn down"
    );
    assert!(provider.route_epoch() > epoch_before);

    // Every snapshot() consumer treats the unknown state as fail-closed.
    assert!(!vpn.is_compartment_ready());
    let target = TargetEndpoint::SocketAddr(SocketAddr::from(([203, 0, 113, 1], 443)));
    assert!(matches!(
        vpn.connect_tcp(target.clone()).await.err(),
        Some(NetError::KillSwitchEngaged { .. })
    ));
    assert!(matches!(
        vpn.listen_tcp(0).await.err(),
        Some(NetError::KillSwitchEngaged { .. })
    ));
    assert!(matches!(
        vpn.bind_udp(0).await.err(),
        Some(NetError::KillSwitchEngaged { .. })
    ));
    assert!(matches!(
        clearnet
            .dns()
            .resolve(
                "tracker.example.org",
                AddressFamilyPolicy::AutoFromInterface
            )
            .await,
        Err(DnsError::LeakBlockedByPolicy(_))
    ));
    // The LAN listener guard must refuse rather than conclude "the VPN owns no addresses" and
    // bind onto the VPN exit address.
    assert!(vpn_exit_ips_for_policy(&vpn_policy, &*provider).is_empty());
    assert!(matches!(
        listen_explicit_lan_tcp(
            SocketAddr::new(IpAddr::V4(vpn_ip), 0),
            &vpn_policy,
            &*provider
        )
        .err(),
        Some(NetError::PolicyRejected(_))
    ));
    assert!(matches!(
        listen_explicit_lan_tcp(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            &vpn_policy,
            &*provider
        )
        .err(),
        Some(NetError::PolicyRejected(_))
    ));

    // Enumeration succeeds again: the provider and its consumers recover.
    failing.store(false, Ordering::SeqCst);
    assert!(provider.is_healthy());
    assert_eq!(provider.snapshot().len(), 1);
    assert!(provider.try_snapshot().is_ok());
    assert!(vpn.is_compartment_ready());
    assert!(
        listen_explicit_lan_tcp(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            &vpn_policy,
            &*provider
        )
        .is_ok(),
        "a loopback LAN listener is allowed again once the interface list is known"
    );
}

#[test]
fn m2_dns_response_query_validation_rejects_mismatched_qname_and_qtype() {
    let q = encode_dns_query(0xCAFE, "tracker.example.org", DNS_TYPE_A)
        .unwrap_or_else(|e| panic!("encode_dns_query failed: {e}"));
    let mut ans = Vec::new();
    ans.extend_from_slice(&0xCAFE_u16.to_be_bytes());
    ans.extend_from_slice(&0x8180_u16.to_be_bytes());
    ans.extend_from_slice(&1_u16.to_be_bytes());
    ans.extend_from_slice(&1_u16.to_be_bytes());
    ans.extend_from_slice(&0_u32.to_be_bytes());
    if let Some(q_part) = q.get(12..) {
        ans.extend_from_slice(q_part);
    }
    ans.extend_from_slice(&0xC00C_u16.to_be_bytes());
    ans.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
    ans.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    ans.extend_from_slice(&60_u32.to_be_bytes());
    ans.extend_from_slice(&4_u16.to_be_bytes());
    ans.extend_from_slice(&[203, 0, 113, 88]);

    assert_eq!(
        decode_dns_response_for_query(0xCAFE, "tracker.example.org", DNS_TYPE_A, &ans),
        Ok(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88))])
    );
    // Wrong QNAME rejected.
    assert!(decode_dns_response_for_query(0xCAFE, "evil.example.org", DNS_TYPE_A, &ans).is_err());
    // Wrong QTYPE rejected.
    assert!(
        decode_dns_response_for_query(0xCAFE, "tracker.example.org", DNS_TYPE_AAAA, &ans).is_err()
    );
    // Request packet (QR=0) rejected.
    let mut qr0 = ans.clone();
    if let Some(flags_hi) = qr0.get_mut(2) {
        *flags_hi &= !0x80;
    }
    assert!(
        decode_dns_response_for_query(0xCAFE, "tracker.example.org", DNS_TYPE_A, &qr0).is_err()
    );
}

#[tokio::test]
async fn clearnet_interface_dns_only_selects_active_non_loopback_interfaces() {
    let down_iface = bt_sys::OsInterfaceInfo {
        index: InterfaceIndex(1),
        name: "eth-down".to_owned(),
        is_up: false,
        ipv4_addrs: vec![Ipv4Addr::new(192, 168, 1, 10)],
        ipv6_addrs: Vec::new(),
        dns_servers: vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
        os_luid: None,
        os_guid: None,
    };
    let loopback_iface = bt_sys::OsInterfaceInfo {
        index: InterfaceIndex(2),
        name: "lo0".to_owned(),
        is_up: true,
        ipv4_addrs: vec![Ipv4Addr::LOCALHOST],
        ipv6_addrs: Vec::new(),
        dns_servers: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        os_luid: None,
        os_guid: None,
    };
    let link_local_iface = bt_sys::OsInterfaceInfo {
        index: InterfaceIndex(3),
        name: "veth-ll".to_owned(),
        is_up: true,
        ipv4_addrs: vec![Ipv4Addr::new(169, 254, 10, 2)],
        ipv6_addrs: Vec::new(),
        dns_servers: vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))],
        os_luid: None,
        os_guid: None,
    };
    let wifi_iface = bt_sys::OsInterfaceInfo {
        index: InterfaceIndex(4),
        name: "Wi-Fi".to_owned(),
        is_up: true,
        ipv4_addrs: vec![Ipv4Addr::new(192, 168, 1, 50)],
        ipv6_addrs: vec![Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 50)],
        dns_servers: vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 2))],
        os_luid: None,
        os_guid: None,
    };

    let selected = compartment::select_clearnet_dns_interfaces(
        &[
            down_iface,
            loopback_iface.clone(),
            link_local_iface,
            wifi_iface.clone(),
        ],
        AddressFamilyPolicy::AutoFromInterface,
    );
    assert_eq!(selected.len(), 2);
    assert_eq!(
        selected.first().map(|(i, ..)| i.name.as_str()),
        Some("Wi-Fi")
    );
    assert_eq!(
        selected.first().map(|(_, v4, v6)| (*v4, *v6)),
        Some((true, true))
    );
    assert_eq!(
        selected.get(1).map(|(i, ..)| i.name.as_str()),
        Some("veth-ll")
    );

    let v4_only = compartment::select_clearnet_dns_interfaces(
        core::slice::from_ref(&wifi_iface),
        AddressFamilyPolicy::Ipv4Only,
    );
    assert_eq!(
        v4_only.first().map(|(_, v4, v6)| (*v4, *v6)),
        Some((true, false))
    );

    let v6_only = compartment::select_clearnet_dns_interfaces(
        core::slice::from_ref(&wifi_iface),
        AddressFamilyPolicy::Ipv6Only,
    );
    assert_eq!(
        v6_only.first().map(|(_, v4, v6)| (*v4, *v6)),
        Some((false, true))
    );

    // Empty / loopback-only interfaces fail closed with LeakBlockedByPolicy.
    let provider = Arc::new(MockInterfaceProvider::new(vec![loopback_iface]));
    let mut bootstrap_hosts = BTreeMap::new();
    bootstrap_hosts.insert(
        "bootstrap.example.org".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))],
    );
    let comp = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        tls: StrictTlsConfig::with_custom_roots(core::iter::empty())
            .unwrap_or_else(|e| panic!("StrictTlsConfig init failed: {e}")),
        interface_provider: provider,
        bootstrap_hosts,
        clock: Arc::new(SimClock::new()),
        connect_timeout_ms: 500,
        dns_timeout_ms: 500,
    });
    assert!(matches!(
        comp.dns()
            .resolve(
                "unknown.tracker.org",
                AddressFamilyPolicy::AutoFromInterface
            )
            .await,
        Err(DnsError::LeakBlockedByPolicy(_))
    ));
    assert_eq!(
        comp.dns()
            .resolve(
                "bootstrap.example.org",
                AddressFamilyPolicy::AutoFromInterface
            )
            .await,
        Ok(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))])
    );
    assert_eq!(
        comp.dns()
            .resolve("127.0.0.1", AddressFamilyPolicy::Ipv4Only)
            .await,
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    );

    // Clearnet DNS ranking places VPN/tunnel-named adapters before physical adapters when both have DNS.
    let vpn_tunnel_iface = bt_sys::OsInterfaceInfo {
        index: InterfaceIndex(5),
        name: "wg0".to_owned(),
        is_up: true,
        ipv4_addrs: vec![Ipv4Addr::new(10, 64, 0, 2)],
        ipv6_addrs: Vec::new(),
        dns_servers: vec![IpAddr::V4(Ipv4Addr::new(10, 64, 0, 1))],
        os_luid: None,
        os_guid: None,
    };
    let tunnel_ranked = compartment::select_clearnet_dns_interfaces(
        &[wifi_iface, vpn_tunnel_iface],
        AddressFamilyPolicy::Ipv4Only,
    );
    assert_eq!(
        tunnel_ranked.first().map(|(i, ..)| i.name.as_str()),
        Some("wg0")
    );

    let vpn_v4_only = bt_sys::OsInterfaceInfo {
        index: InterfaceIndex(6),
        name: "wg-v4".to_owned(),
        is_up: true,
        ipv4_addrs: vec![Ipv4Addr::new(10, 2, 0, 2)],
        ipv6_addrs: Vec::new(),
        dns_servers: Vec::new(),
        os_luid: None,
        os_guid: None,
    };
    let dual_stack_phys = bt_sys::OsInterfaceInfo {
        index: InterfaceIndex(7),
        name: "Ethernet".to_owned(),
        is_up: true,
        ipv4_addrs: vec![Ipv4Addr::new(192, 168, 1, 20)],
        ipv6_addrs: vec![Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 10)],
        dns_servers: Vec::new(),
        os_luid: None,
        os_guid: None,
    };
    let unprotected_policy = CompartmentPolicy::VpnInterface {
        if_name: "wg-v4".to_owned(),
        address_family: AddressFamilyPolicy::AutoFromInterface,
        strict_kill_switch: true,
        suppress_v6_if_v4_only: false,
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let protected_policy = CompartmentPolicy::VpnInterface {
        if_name: "wg-v4".to_owned(),
        address_family: AddressFamilyPolicy::AutoFromInterface,
        strict_kill_switch: true,
        suppress_v6_if_v4_only: true,
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    assert!(compartment::detect_ipv6_leak_risk(
        &unprotected_policy,
        &[vpn_v4_only.clone(), dual_stack_phys.clone()]
    ));
    assert!(!compartment::detect_ipv6_leak_risk(
        &protected_policy,
        &[vpn_v4_only, dual_stack_phys]
    ));
}

#[test]
fn clearnet_dns_ranking_deprioritizes_virtual_host_switches() {
    let wsl_vethernet = bt_sys::OsInterfaceInfo {
        index: InterfaceIndex(10),
        name: "vEthernet (WSL (Hyper-V firewall))".to_owned(),
        is_up: true,
        ipv4_addrs: vec![Ipv4Addr::new(172, 24, 160, 1)],
        ipv6_addrs: Vec::new(),
        dns_servers: vec![IpAddr::V4(Ipv4Addr::new(172, 24, 160, 1))],
        os_luid: None,
        os_guid: None,
    };
    let default_switch = bt_sys::OsInterfaceInfo {
        index: InterfaceIndex(11),
        name: "vEthernet (Default Switch)".to_owned(),
        is_up: true,
        ipv4_addrs: vec![Ipv4Addr::new(172, 20, 0, 1)],
        ipv6_addrs: Vec::new(),
        dns_servers: vec![IpAddr::V4(Ipv4Addr::new(172, 20, 0, 1))],
        os_luid: None,
        os_guid: None,
    };
    let physical_eth = bt_sys::OsInterfaceInfo {
        index: InterfaceIndex(12),
        name: "Ethernet".to_owned(),
        is_up: true,
        ipv4_addrs: vec![Ipv4Addr::new(192, 168, 1, 20)],
        ipv6_addrs: Vec::new(),
        dns_servers: vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
        os_luid: None,
        os_guid: None,
    };
    let vpn_wg = bt_sys::OsInterfaceInfo {
        index: InterfaceIndex(13),
        name: "wg0".to_owned(),
        is_up: true,
        ipv4_addrs: vec![Ipv4Addr::new(10, 64, 0, 2)],
        ipv6_addrs: Vec::new(),
        dns_servers: vec![IpAddr::V4(Ipv4Addr::new(10, 64, 0, 1))],
        os_luid: None,
        os_guid: None,
    };

    let without_vpn = compartment::select_clearnet_dns_interfaces(
        &[
            wsl_vethernet.clone(),
            default_switch.clone(),
            physical_eth.clone(),
        ],
        AddressFamilyPolicy::Ipv4Only,
    );
    let names_no_vpn: Vec<&str> = without_vpn.iter().map(|(i, ..)| i.name.as_str()).collect();
    assert_eq!(names_no_vpn.first().copied(), Some("Ethernet"));
    assert_eq!(names_no_vpn.len(), 3);

    let with_vpn = compartment::select_clearnet_dns_interfaces(
        &[wsl_vethernet, default_switch, physical_eth, vpn_wg],
        AddressFamilyPolicy::Ipv4Only,
    );
    let names_with_vpn: Vec<&str> = with_vpn.iter().map(|(i, ..)| i.name.as_str()).collect();
    assert_eq!(names_with_vpn.first().copied(), Some("wg0"));
    assert_eq!(names_with_vpn.get(1).copied(), Some("Ethernet"));
}

#[test]
fn sec08_fe80_link_local_v6_ignored_and_routable_preferred() {
    let fe80 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0x1111, 0x2222, 0x3333, 0x4444);
    let routable_v6 = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x42);

    let iface_fe80_only = bt_sys::OsInterfaceInfo {
        index: InterfaceIndex(11),
        name: "wg-v4-fe80".to_owned(),
        is_up: true,
        ipv4_addrs: vec![Ipv4Addr::new(10, 8, 0, 2)],
        ipv6_addrs: vec![fe80],
        dns_servers: Vec::new(),
        os_luid: None,
        os_guid: None,
    };
    assert_eq!(
        iface_fe80_only.first_addr_for(bt_sys::SocketFamily::Ipv6),
        None
    );

    let iface_mixed = bt_sys::OsInterfaceInfo {
        index: InterfaceIndex(12),
        name: "wg-dual".to_owned(),
        is_up: true,
        ipv4_addrs: vec![Ipv4Addr::new(10, 8, 0, 3)],
        ipv6_addrs: vec![fe80, routable_v6],
        dns_servers: Vec::new(),
        os_luid: None,
        os_guid: None,
    };
    assert_eq!(
        iface_mixed.first_addr_for(bt_sys::SocketFamily::Ipv6),
        Some(IpAddr::V6(routable_v6))
    );

    let Ok(tls) = StrictTlsConfig::with_custom_roots([]) else {
        panic!("empty custom roots must construct");
    };
    let provider = Arc::new(MockInterfaceProvider::new(vec![iface_fe80_only.clone()]));
    let comp = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::VpnInterface {
            if_name: "wg-v4-fe80".to_owned(),
            address_family: AddressFamilyPolicy::AutoFromInterface,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        tls: tls.clone(),
        interface_provider: provider,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(bt_sim::SystemClock::new()),
        connect_timeout_ms: 1_000,
        dns_timeout_ms: 1_000,
    });
    assert!(comp.is_compartment_ready());

    // SimNetTransport must likewise ignore link-local fe80:: and suppress IPv6 on IPv4-only VPN.
    let sim = SimNetHarness::new(123);
    sim.add_interface(
        "wg-v4-fe80",
        vec![IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2)), IpAddr::V6(fe80)],
    );
    let sim_tr = sim.transport(
        CompartmentPolicy::VpnInterface {
            if_name: "wg-v4-fe80".to_owned(),
            address_family: AddressFamilyPolicy::AutoFromInterface,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "wg-v4-fe80",
        tls,
    );
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let Ok(rt) = rt else {
        panic!("tokio rt");
    };
    rt.block_on(async {
        let v6_dst = TargetEndpoint::SocketAddr(SocketAddr::new(IpAddr::V6(routable_v6), 6881));
        assert_eq!(
            sim_tr.connect_tcp(v6_dst).await.err(),
            Some(NetError::AddressFamilySuppressed { family: "ipv6" })
        );
        let res = comp
            .connect_tcp(TargetEndpoint::SocketAddr(SocketAddr::new(
                IpAddr::V6(routable_v6),
                6881,
            )))
            .await;
        assert_eq!(
            res.err(),
            Some(NetError::AddressFamilySuppressed { family: "ipv6" })
        );
    });
}

#[test]
fn sec09_proxy_and_i2p_suppress_private_torrent_announce_ips() {
    let privacy = PrivacyPolicy {
        stealth_mode: false,
        ..PrivacyPolicy::default()
    };
    let proxy = CompartmentPolicy::Proxy {
        kind: ProxyKind::Socks5,
        host: "127.0.0.1".to_owned(),
        port: 1080,
        auth: None,
        proxy_hostnames: true,
        udp_mode: ProxyUdpMode::Socks5UdpAssociate,
        bind_interface: Some("wg0".to_owned()),
    };
    let i2p = CompartmentPolicy::I2pSam {
        sam_endpoint: SocketAddr::from(([127, 0, 0, 1], 7656)),
    };

    for policy in [&proxy, &i2p] {
        let p =
            build_tracker_announce_privacy_with_iface(&privacy, policy, 51413, true, false, true);
        assert!(
            !p.send_ipv4,
            "proxy/I2P must never send &ipv4= ({policy:?})"
        );
        assert!(
            !p.send_ipv6,
            "proxy/I2P must never send &ipv6= ({policy:?})"
        );
        assert_eq!(p.reported_port, 1);
    }
}

/// Regression test: the explicit `&ip=` decision is `false` under Proxy and I2P for every
/// combination of private/public torrent and event, even with stealth mode off, while remaining
/// allowed under VPN-interface and clearnet compartments when stealth mode is off.
#[test]
fn announce_ip_decision_is_denied_under_proxy_and_i2p_only() {
    let open = PrivacyPolicy {
        stealth_mode: false,
        ..PrivacyPolicy::default()
    };
    let stealth = PrivacyPolicy {
        stealth_mode: true,
        ..PrivacyPolicy::default()
    };
    let proxy = CompartmentPolicy::Proxy {
        kind: ProxyKind::HttpConnect,
        host: "proxy.example".to_owned(),
        port: 3128,
        auth: None,
        proxy_hostnames: false,
        udp_mode: ProxyUdpMode::Disabled,
        bind_interface: None,
    };
    let i2p = CompartmentPolicy::I2pSam {
        sam_endpoint: SocketAddr::from(([127, 0, 0, 1], 7656)),
    };
    let vpn = CompartmentPolicy::VpnInterface {
        if_name: "wg0".to_owned(),
        address_family: AddressFamilyPolicy::AutoFromInterface,
        strict_kill_switch: true,
        suppress_v6_if_v4_only: true,
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let clearnet = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };

    assert!(compartment_hides_local_ip(&proxy));
    assert!(compartment_hides_local_ip(&i2p));
    assert!(!compartment_hides_local_ip(&vpn));
    assert!(!compartment_hides_local_ip(&clearnet));

    for is_private in [false, true] {
        for is_stopped in [false, true] {
            for policy in [&proxy, &i2p] {
                let p = build_tracker_announce_privacy_with_iface(
                    &open, policy, 51413, is_private, is_stopped, true,
                );
                assert!(
                    !p.send_announce_ip,
                    "proxy/I2P must never send &ip= ({policy:?}, private={is_private}, stopped={is_stopped})"
                );
                let ps = build_tracker_announce_privacy_with_iface(
                    &stealth, policy, 51413, is_private, is_stopped, true,
                );
                assert!(!ps.send_announce_ip);
                assert!(!ps.send_ipv4 && !ps.send_ipv6);
                assert_eq!(ps.reported_port, 1);
            }
            for policy in [&vpn, &clearnet] {
                let p = build_tracker_announce_privacy_with_iface(
                    &open, policy, 51413, is_private, is_stopped, true,
                );
                assert!(
                    p.send_announce_ip,
                    "VPN/clearnet keep the configured &ip= when stealth mode is off ({policy:?})"
                );
                let s = build_tracker_announce_privacy_with_iface(
                    &stealth, policy, 51413, is_private, is_stopped, true,
                );
                if is_private {
                    assert!(
                        s.send_announce_ip,
                        "stealth overrides must not suppress &ip= on private=1 torrents ({policy:?})"
                    );
                } else {
                    assert!(
                        !s.send_announce_ip,
                        "stealth mode suppresses &ip= on public torrents ({policy:?})"
                    );
                }
            }
        }
    }
}

#[test]
fn sec12_bootstrap_hosts_filtered_by_address_family() {
    let Ok(tls) = StrictTlsConfig::with_custom_roots([]) else {
        panic!("empty custom roots must construct");
    };
    let v4_only_if = bt_sys::OsInterfaceInfo {
        index: InterfaceIndex(21),
        name: "eth-v4".to_owned(),
        is_up: true,
        ipv4_addrs: vec![Ipv4Addr::new(192, 0, 2, 10)],
        ipv6_addrs: Vec::new(),
        dns_servers: Vec::new(),
        os_luid: None,
        os_guid: None,
    };
    let mut bootstrap = BTreeMap::new();
    bootstrap.insert(
        "tracker.example".to_owned(),
        vec![
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 99)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
        ],
    );
    bootstrap.insert(
        "v6only.example".to_owned(),
        vec![IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 88))],
    );

    let provider = Arc::new(MockInterfaceProvider::new(vec![v4_only_if.clone()]));
    let comp_v4 = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        tls: tls.clone(),
        interface_provider: provider,
        bootstrap_hosts: bootstrap.clone(),
        clock: Arc::new(bt_sim::SystemClock::new()),
        connect_timeout_ms: 1_000,
        dns_timeout_ms: 1_000,
    });

    let sim = SimNetHarness::new(456);
    sim.add_interface("eth-v4", vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))]);
    let sim_v4 = sim
        .transport(
            CompartmentPolicy::VpnInterface {
                if_name: "eth-v4".to_owned(),
                address_family: AddressFamilyPolicy::Ipv4Only,
                strict_kill_switch: true,
                suppress_v6_if_v4_only: true,
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "eth-v4",
            tls,
        )
        .with_bootstrap_hosts(bootstrap);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let Ok(rt) = rt else {
        panic!("tokio rt");
    };
    rt.block_on(async {
        let res_v4 = comp_v4
            .dns()
            .resolve("tracker.example", AddressFamilyPolicy::Ipv4Only)
            .await;
        assert_eq!(
            res_v4,
            Ok(vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))])
        );
        let res_suppressed = comp_v4
            .dns()
            .resolve("v6only.example", AddressFamilyPolicy::Ipv4Only)
            .await;
        assert!(matches!(
            res_suppressed,
            Err(DnsError::LeakBlockedByPolicy(_))
        ));

        let sim_res = sim_v4
            .dns()
            .resolve("tracker.example", AddressFamilyPolicy::AutoFromInterface)
            .await;
        assert_eq!(
            sim_res,
            Ok(vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))])
        );
        let sim_sup = sim_v4
            .dns()
            .resolve("v6only.example", AddressFamilyPolicy::AutoFromInterface)
            .await;
        assert!(matches!(sim_sup, Err(DnsError::LeakBlockedByPolicy(_))));
    });
}

#[test]
fn self_test_external_ip_consistency_detects_local_leak_and_vote_mismatch() {
    let vpn_iface = bt_sys::OsInterfaceInfo {
        index: InterfaceIndex(30),
        name: "wg0".to_owned(),
        is_up: true,
        ipv4_addrs: vec![Ipv4Addr::new(10, 64, 0, 2)],
        ipv6_addrs: Vec::new(),
        dns_servers: Vec::new(),
        os_luid: None,
        os_guid: None,
    };
    let clearnet_iface = bt_sys::OsInterfaceInfo {
        index: InterfaceIndex(31),
        name: "eth0".to_owned(),
        is_up: true,
        ipv4_addrs: vec![Ipv4Addr::new(192, 168, 1, 50)],
        ipv6_addrs: vec![Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 50)],
        dns_servers: Vec::new(),
        os_luid: None,
        os_guid: None,
    };
    let policy = CompartmentPolicy::VpnInterface {
        if_name: "wg0".to_owned(),
        address_family: AddressFamilyPolicy::Ipv4Only,
        strict_kill_switch: true,
        suppress_v6_if_v4_only: true,
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let snap = vec![vpn_iface, clearnet_iface];
    let exit_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));

    let ok = verify_external_ip_consistency(&policy, &snap, Some(exit_ip), &[exit_ip, exit_ip]);
    assert!(ok.is_ok(), "consistent VPN exit must pass: {ok:?}");

    // Leaking clearnet physical IP in tracker vote must fail.
    let leak_vote = verify_external_ip_consistency(
        &policy,
        &snap,
        Some(exit_ip),
        &[IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))],
    );
    assert!(matches!(leak_vote, Err(NetError::PolicyRejected(_))));

    // Split-tunnel mismatch between observed exit IP and tracker vote must fail.
    let split = verify_external_ip_consistency(
        &policy,
        &snap,
        Some(exit_ip),
        &[IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88))],
    );
    assert!(matches!(split, Err(NetError::PolicyRejected(_))));
}

#[test]
fn verify_netns_isolation_accepts_lo_plus_target_and_rejects_extra_iface() {
    let Ok(tls) = StrictTlsConfig::with_custom_roots([]) else {
        panic!("empty custom roots must construct");
    };
    let lo = bt_sys::OsInterfaceInfo {
        index: InterfaceIndex(1),
        name: "lo".to_owned(),
        is_up: true,
        ipv4_addrs: vec![Ipv4Addr::LOCALHOST],
        ipv6_addrs: vec![Ipv6Addr::LOCALHOST],
        dns_servers: Vec::new(),
        os_luid: None,
        os_guid: None,
    };
    let wg0 = bt_sys::OsInterfaceInfo {
        index: InterfaceIndex(2),
        name: "wg0".to_owned(),
        is_up: true,
        ipv4_addrs: vec![Ipv4Addr::new(10, 64, 0, 2)],
        ipv6_addrs: Vec::new(),
        dns_servers: Vec::new(),
        os_luid: None,
        os_guid: None,
    };
    let eth0 = bt_sys::OsInterfaceInfo {
        index: InterfaceIndex(3),
        name: "eth0".to_owned(),
        is_up: true,
        ipv4_addrs: vec![Ipv4Addr::new(192, 168, 1, 50)],
        ipv6_addrs: Vec::new(),
        dns_servers: Vec::new(),
        os_luid: None,
        os_guid: None,
    };
    let policy = CompartmentPolicy::VpnInterface {
        if_name: "wg0".to_owned(),
        address_family: AddressFamilyPolicy::Ipv4Only,
        strict_kill_switch: true,
        suppress_v6_if_v4_only: true,
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };

    let isolated = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: policy.clone(),
        tls: tls.clone(),
        interface_provider: Arc::new(MockInterfaceProvider::new(vec![lo.clone(), wg0.clone()])),
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SimClock::new()),
        connect_timeout_ms: 1_000,
        dns_timeout_ms: 1_000,
    });
    assert!(
        isolated.verify_netns_isolation().is_ok(),
        "lo + wg0 must satisfy netns isolation"
    );

    let leaked = NetworkCompartment::new(NetworkCompartmentConfig {
        policy,
        tls,
        interface_provider: Arc::new(MockInterfaceProvider::new(vec![lo, wg0, eth0])),
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SimClock::new()),
        connect_timeout_ms: 1_000,
        dns_timeout_ms: 1_000,
    });
    assert!(
        matches!(
            leaked.verify_netns_isolation(),
            Err(NetError::PolicyRejected(_))
        ),
        "extra eth0 interface must fail netns isolation check"
    );
}

#[test]
fn passive_external_ip_voter_enforces_prefix_quorum_ttl_and_leak_detection() {
    let vpn_iface = bt_sys::OsInterfaceInfo {
        index: InterfaceIndex(30),
        name: "wg0".to_owned(),
        is_up: true,
        ipv4_addrs: vec![Ipv4Addr::new(10, 64, 0, 2)],
        ipv6_addrs: Vec::new(),
        dns_servers: Vec::new(),
        os_luid: None,
        os_guid: None,
    };
    let eth_iface = bt_sys::OsInterfaceInfo {
        index: InterfaceIndex(31),
        name: "eth0".to_owned(),
        is_up: true,
        ipv4_addrs: vec![Ipv4Addr::new(192, 168, 1, 50)],
        ipv6_addrs: vec![Ipv6Addr::new(0x2001, 0x0db8, 1, 0, 0, 0, 0, 50)],
        dns_servers: Vec::new(),
        os_luid: None,
        os_guid: None,
    };
    let policy = CompartmentPolicy::VpnInterface {
        if_name: "wg0".to_owned(),
        address_family: AddressFamilyPolicy::AutoFromInterface,
        strict_kill_switch: true,
        suppress_v6_if_v4_only: true,
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let snap = vec![vpn_iface, eth_iface];

    let mut voter = PassiveExternalIpVoter::default();
    let local_leak_v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
    let local_leak_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 1, 0, 0, 0, 0, 50));

    // 0. Cross-family peer votes (IPv4 peer claiming IPv6 or IPv6 peer claiming IPv4) are dropped.
    for idx in 1..=4_u8 {
        voter.record_peer_vote(
            IpAddr::V4(Ipv4Addr::new(198, idx.saturating_add(10), 0, 1)),
            local_leak_v6,
            900,
        );
        voter.record_peer_vote(
            IpAddr::V6(Ipv6Addr::new(0x2606, u16::from(idx), 0, 0, 0, 0, 0, 1)),
            local_leak_v4,
            900,
        );
    }
    let cross = voter.evaluate(&policy, &snap, 900);
    assert_eq!(cross.v4_reporter_count, 0);
    assert_eq!(cross.v6_reporter_count, 0);
    assert!(!cross.leak_suspected);

    // 1. 10 Sybil reporters inside the same `/16` collapse to 1 vote -> no quorum!
    for host in 1..=10_u8 {
        voter.record_peer_vote(
            IpAddr::V4(Ipv4Addr::new(198, 51, 0, host)),
            local_leak_v4,
            1_000,
        );
    }
    let sybil = voter.evaluate(&policy, &snap, 1_000);
    assert_eq!(sybil.v4_reporter_count, 1);
    assert_eq!(sybil.consensus_v4, None);
    assert!(!sybil.leak_suspected);

    // 2. Duplicate tracker URLs sharing a host (with differing passkeys) deduplicate cleanly.
    voter.record_tracker_vote(
        "https://tracker.example:6969/announce?passkey=secret1",
        local_leak_v4,
        1_100,
    );
    voter.record_tracker_vote(
        "HTTPS://TRACKER.EXAMPLE:8080/announce?passkey=secret2",
        local_leak_v4,
        1_200,
    );
    let two_sources = voter.evaluate(&policy, &snap, 1_200);
    assert_eq!(two_sources.v4_reporter_count, 2);
    assert!(!two_sources.leak_suspected);

    // 3. 3rd distinct reporter reaches quorum and triggers local non-tunnel leak suspicion.
    voter.record_peer_vote(
        IpAddr::V4(Ipv4Addr::new(203, 0, 1, 9)),
        local_leak_v4,
        1_300,
    );
    let leak_detected = voter.evaluate(&policy, &snap, 1_300);
    assert_eq!(leak_detected.v4_reporter_count, 3);
    assert_eq!(leak_detected.consensus_v4, Some(local_leak_v4));
    assert!(leak_detected.leak_suspected);
    assert!(
        leak_detected
            .warning_detail
            .as_deref()
            .is_some_and(|w| w.contains("192.168.1.50"))
    );

    // 4. TTL expiry drops stale votes cleanly.
    let expired = voter.evaluate(&policy, &snap, 1_300 + PASSIVE_EXTERNAL_IP_TTL_MS + 1);
    assert_eq!(expired.v4_reporter_count, 0);
    assert_eq!(expired.consensus_v4, None);
    assert!(!expired.leak_suspected);

    // 5. Healthy VPN exit IP quorum does NOT suspect a leak.
    voter.clear();
    let vpn_exit = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    for oct in [11_u8, 12, 13] {
        voter.record_peer_vote(IpAddr::V4(Ipv4Addr::new(198, oct, 1, 1)), vpn_exit, 5_000);
    }
    let clean = voter.evaluate(&policy, &snap, 5_000);
    assert_eq!(clean.consensus_v4, Some(vpn_exit));
    assert!(!clean.leak_suspected);

    // 6. External IPv6 quorum on an IPv4-only VPN tunnel triggers leak suspicion.
    let external_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 9, 0, 0, 0, 0, 77));
    for pfx in [1_u16, 2, 3] {
        voter.record_peer_vote(
            IpAddr::V6(Ipv6Addr::new(0x2001, pfx, 0, 0, 0, 0, 0, 1)),
            external_v6,
            5_500,
        );
    }
    let v6_leak = voter.evaluate(&policy, &snap, 5_500);
    assert_eq!(v6_leak.consensus_v6, Some(external_v6));
    assert!(v6_leak.leak_suspected);
    assert!(
        v6_leak
            .warning_detail
            .as_deref()
            .is_some_and(|w| w.contains("IPv4-only VPN tunnel"))
    );
}

#[test]
fn offline_kill_switch_watcher_reconcile_does_not_repeat_epoch_bumps() {
    let Ok(tls) = StrictTlsConfig::with_custom_roots([]) else {
        panic!("empty custom roots must construct");
    };
    let wg0_up = bt_sys::OsInterfaceInfo {
        index: InterfaceIndex(30),
        name: "wg0".to_owned(),
        is_up: true,
        ipv4_addrs: vec![Ipv4Addr::new(10, 64, 0, 2)],
        ipv6_addrs: Vec::new(),
        dns_servers: Vec::new(),
        os_luid: None,
        os_guid: None,
    };
    let wg0_down = bt_sys::OsInterfaceInfo {
        is_up: false,
        ..wg0_up.clone()
    };
    let provider = Arc::new(MockInterfaceProvider::new(vec![wg0_down.clone()]));
    let comp = NetworkCompartment::new(NetworkCompartmentConfig {
        policy: CompartmentPolicy::VpnInterface {
            if_name: "wg0".to_owned(),
            address_family: AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        tls,
        interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::new(SimClock::new()),
        connect_timeout_ms: 1_000,
        dns_timeout_ms: 1_000,
    });
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio rt failed: {e}"));
    rt.block_on(async {
        let Some(mut epoch_rx) = comp.subscribe_compartment_epoch() else {
            panic!("compartment epoch receiver required");
        };
        let _ = epoch_rx.borrow_and_update();

        // Trigger initial degraded notification while `wg0` is down; epoch bumps once on edge.
        provider.set_interfaces(vec![wg0_down.clone()]);
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        for _ in 0..3 {
            assert!(comp.bind_udp(0).await.is_err());
        }
        let first_epoch = *epoch_rx.borrow_and_update();
        assert!(
            first_epoch >= 1,
            "initial degraded transition should bump epoch once"
        );

        // Repeated updates while `wg0` remains down must not keep bumping epoch.
        provider.set_interfaces(vec![wg0_down.clone()]);
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        assert_eq!(*epoch_rx.borrow(), first_epoch);

        // Recovery clears the edge latch so a subsequent second drop triggers a fresh bump.
        provider.set_interfaces(vec![wg0_up]);
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        provider.set_interfaces(vec![wg0_down]);
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        assert!(*epoch_rx.borrow() > first_epoch);
    });
}
