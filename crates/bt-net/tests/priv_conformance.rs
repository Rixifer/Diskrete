//! Clean-Room Privacy, Proxy, SOCKS5 & Kill-Switch Conformance Tests.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use bt_bencode::{BencodeValue, DecodeLimits, DecodeMode, decode, encode_value};
use bt_metainfo::{InfoHashV1, PeerId};
use bt_net::{
    AddressFamilyPolicy, Bep10PrivacyFields, CompartmentHttpClient, CompartmentPolicy, DnsError,
    DnsPolicy, HttpMethod, HttpRequest, NetError, NetTransport, PrivacyPolicy, ProxyAuth,
    ProxyKind, ProxyUdpMode, SimNetHarness, Socks5RetryBackoff, Socks5UdpRelay, TargetEndpoint,
    apply_privacy_http_headers, build_tracker_announce_privacy, encode_socks5_udp_datagram,
    generate_peer_id, generate_peer_id_for_torrent, resolve_non_compact_tracker_peer,
    scrub_bep10_fields,
};
use bt_sim::{Clock, SimClock, SimRng};
use bt_wire::{ExtendedHandshake, PeerHandshake};

fn test_pki() -> common::TestPki {
    match common::TestPki::generate(
        &["doh.vpn.local", "tracker.example", "webseed.example"],
        &[
            IpAddr::V4(Ipv4Addr::new(10, 8, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
        ],
    ) {
        Ok(p) => p,
        Err(e) => panic!("TestPki init failed: {e}"),
    }
}

/// Fail-closed matrix with ALL features ON (`DHT`, `LSD`, `UPnP`, `NAT-PMP`,
/// `uTP`, HTTP/UDP trackers, web seeds, and direct peers) across unreachable and rejecting
/// proxies (`Socks5`, `Socks5 + Auth`, `HttpConnect`).
#[tokio::test]
async fn priv_01_fail_closed_matrix_all_features_on() {
    let pki = test_pki();
    let harness = SimNetHarness::new(0x5017_0001);

    let client_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 10, 2));
    let proxy_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
    let tracker_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20));
    let dht_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 30));
    let webseed_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 40));
    let peer_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50));
    let lan_mcast_ip = IpAddr::V4(Ipv4Addr::new(239, 192, 152, 143));

    harness.add_interface("eth0", vec![client_ip]);
    harness.add_interface("proxy_net", vec![proxy_ip]);
    harness.add_interface("tracker", vec![tracker_ip]);
    harness.add_interface("dht", vec![dht_ip]);
    harness.add_interface("webseed", vec![webseed_ip]);
    harness.add_interface("peer", vec![peer_ip]);
    harness.add_interface("lan_mcast", vec![lan_mcast_ip]);

    harness.add_dns_record("tracker.evil.example", vec![tracker_ip]);
    harness.add_dns_record("dht.bootstrap.example", vec![dht_ip]);
    harness.add_dns_record("webseed.example", vec![webseed_ip]);

    // Spin up live target listeners on `tracker`, `dht`, `webseed`, `peer` so ANY leak would land.
    let target_tls = pki.client_tls.clone();
    let tracker_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "tracker",
        target_tls.clone(),
    );
    let _tracker_tcp = tracker_tr.listen_tcp(80).await;
    let _tracker_udp = tracker_tr.bind_udp(6969).await;

    let dht_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "dht",
        target_tls.clone(),
    );
    let _dht_udp = dht_tr.bind_udp(6881).await;

    let webseed_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "webseed",
        target_tls.clone(),
    );
    let _webseed_tcp = webseed_tr.listen_tcp(443).await;

    let peer_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "peer",
        target_tls.clone(),
    );
    let _peer_tcp = peer_tr.listen_tcp(51413).await;

    let lan_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan_mcast",
        target_tls.clone(),
    );
    let _lan_udp = lan_tr.bind_udp(6771).await;

    // Also spin up a rejecting SOCKS5 proxy (returns 0xFF / auth reject) on `proxy_net:1080`.
    let proxy_srv_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "proxy_net",
        target_tls.clone(),
    );
    let Ok(reject_listener) = proxy_srv_tr.listen_tcp(1080).await else {
        panic!("rejecting proxy listener must bind");
    };
    let reject_audit = Arc::new(common::MockSocks5Audit::default());
    let reject_task = tokio::spawn(common::run_mock_socks5_server(
        reject_listener,
        None,
        None,
        true,
        common::MockSocks5UdpReplyMode::ActualRelayAddr,
        Arc::clone(&reject_audit),
    ));

    let proxy_configs = vec![
        // Unresolvable host across SOCKS5, SOCKS5+auth, HTTP CONNECT.
        CompartmentPolicy::Proxy {
            kind: ProxyKind::Socks5,
            host: "non-existing.com".to_owned(),
            port: 4444,
            auth: None,
            proxy_hostnames: true,
            udp_mode: ProxyUdpMode::Socks5UdpAssociate,
            bind_interface: None,
        },
        CompartmentPolicy::Proxy {
            kind: ProxyKind::Socks5,
            host: "non-existing.com".to_owned(),
            port: 4444,
            auth: Some(ProxyAuth {
                username: "u".to_owned(),
                password: "p".to_owned(),
            }),
            proxy_hostnames: true,
            udp_mode: ProxyUdpMode::Disabled,
            bind_interface: None,
        },
        CompartmentPolicy::Proxy {
            kind: ProxyKind::HttpConnect,
            host: "non-existing.com".to_owned(),
            port: 4444,
            auth: Some(ProxyAuth {
                username: "u".to_owned(),
                password: "p".to_owned(),
            }),
            proxy_hostnames: true,
            udp_mode: ProxyUdpMode::Disabled,
            bind_interface: None,
        },
        // Rejecting SOCKS5 proxy by IP.
        CompartmentPolicy::Proxy {
            kind: ProxyKind::Socks5,
            host: "198.51.100.2".to_owned(),
            port: 1080,
            auth: None,
            proxy_hostnames: true,
            udp_mode: ProxyUdpMode::Socks5UdpAssociate,
            bind_interface: None,
        },
    ];

    for policy in proxy_configs {
        let tr = Arc::new(harness.transport(policy.clone(), "eth0", pki.client_tls.clone()));
        let http = CompartmentHttpClient::new(
            Arc::clone(&tr) as Arc<dyn NetTransport>,
            pki.client_tls.clone(),
            PrivacyPolicy::default(),
            "priv-01-proxy",
        );

        // Listeners, UPnP/LSD, and UDP-disabled operations must fail closed.
        assert!(matches!(
            tr.listen_tcp(51413).await,
            Err(NetError::PolicyRejected(_))
        ));

        // Exercise ALL features ON: HTTP tracker (host + IP), UDP tracker/uTP, DHT hostname, WebSeed, Direct Peer.
        assert!(
            http.get("http://tracker.evil.example/announce")
                .await
                .is_err()
        );
        assert!(http.get("http://203.0.113.20/announce").await.is_err());
        assert!(http.get("https://webseed.example/file.bin").await.is_err());
        assert!(
            tr.connect_tcp(TargetEndpoint::SocketAddr(SocketAddr::new(peer_ip, 51413)))
                .await
                .is_err()
        );
        assert!(tr.bind_udp(0).await.is_err());
        assert!(matches!(
            tr.dns()
                .resolve(
                    "dht.bootstrap.example",
                    AddressFamilyPolicy::AutoFromInterface
                )
                .await,
            Err(DnsError::LeakBlockedByPolicy(_))
        ));
    }

    // Verify 0 packets touched tracker, dht, webseed, peer, or lan_mcast!
    for victim in ["tracker", "dht", "webseed", "peer", "lan_mcast"] {
        let stats = harness.interface_stats(victim);
        assert_eq!(
            stats.as_ref().map(|s| s.rx_packets),
            Some(0),
            "{victim} received leaked packets!"
        );
        assert_eq!(
            stats.as_ref().map(|s| s.rx_bytes),
            Some(0),
            "{victim} received leaked bytes!"
        );
    }

    // Verify ONLY `non-existing.com` proxy-host resolution occurred; ZERO unblocked target DNS queries.
    for q in harness.dns_queries() {
        assert!(
            q.source == "proxy_host" || q.blocked,
            "unexpected local DNS leak: {q:?}"
        );
        if !q.blocked {
            assert_ne!(q.hostname, "tracker.evil.example");
            assert_ne!(q.hostname, "dht.bootstrap.example");
            assert_ne!(q.hostname, "webseed.example");
        }
    }

    reject_task.abort();
}

/// DHT bootstrap DNS leak prevention under SOCKS5/HTTP proxy.
#[tokio::test]
async fn priv_02_dht_bootstrap_dns_leak_under_proxy() {
    let pki = test_pki();
    let harness = SimNetHarness::new(0x5017_0002);

    let client_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 20, 2));
    let proxy_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let dht_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88));

    harness.add_interface("eth0", vec![client_ip]);
    harness.add_interface("proxy_net", vec![proxy_ip]);
    harness.add_interface("dht_wan", vec![dht_ip]);
    harness.add_dns_record("router.bittorrent.com", vec![dht_ip]);

    let proxy_srv_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "proxy_net",
        pki.client_tls.clone(),
    );
    let Ok(socks_tcp) = proxy_srv_tr.listen_tcp(1080).await else {
        panic!("SOCKS5 listener must bind");
    };
    let Ok(socks_udp) = proxy_srv_tr.bind_udp(1081).await else {
        panic!("SOCKS5 UDP relay must bind");
    };
    let audit = Arc::new(common::MockSocks5Audit::default());
    let server_task = tokio::spawn(common::run_mock_socks5_server(
        socks_tcp,
        Some(Arc::new(socks_udp)),
        None,
        false,
        common::MockSocks5UdpReplyMode::ActualRelayAddr,
        Arc::clone(&audit),
    ));

    // 1. Under HTTP CONNECT / SOCKS5 UdpDisabled: local DNS fails closed AND bind_udp fails closed.
    let http_proxy = harness.transport(
        CompartmentPolicy::Proxy {
            kind: ProxyKind::HttpConnect,
            host: "198.51.100.10".to_owned(),
            port: 1080,
            auth: None,
            proxy_hostnames: true,
            udp_mode: ProxyUdpMode::Disabled,
            bind_interface: None,
        },
        "eth0",
        pki.client_tls.clone(),
    );
    assert!(matches!(
        http_proxy
            .dns()
            .resolve(
                "router.bittorrent.com",
                AddressFamilyPolicy::AutoFromInterface
            )
            .await,
        Err(DnsError::LeakBlockedByPolicy(_))
    ));
    assert!(matches!(
        http_proxy.bind_udp(0).await,
        Err(NetError::PolicyRejected(_))
    ));

    // 2. Under SOCKS5 UDP ASSOCIATE + proxy_hostnames=true: hostname travels via SOCKS5 ATYP=0x03!
    let socks_proxy = harness.transport(
        CompartmentPolicy::Proxy {
            kind: ProxyKind::Socks5,
            host: "198.51.100.10".to_owned(),
            port: 1080,
            auth: None,
            proxy_hostnames: true,
            udp_mode: ProxyUdpMode::Socks5UdpAssociate,
            bind_interface: None,
        },
        "eth0",
        pki.client_tls.clone(),
    );
    assert!(matches!(
        socks_proxy
            .dns()
            .resolve(
                "router.bittorrent.com",
                AddressFamilyPolicy::AutoFromInterface
            )
            .await,
        Err(DnsError::LeakBlockedByPolicy(_))
    ));
    let Ok(udp) = socks_proxy.bind_udp(0).await else {
        panic!("SOCKS5 UDP ASSOCIATE must succeed");
    };
    let dht_target = TargetEndpoint::HostPort {
        host: "router.bittorrent.com".to_owned(),
        port: 6881,
    };
    let sent = udp
        .send_to(b"d1:ad2:id20:01234567890123456789e1:q4:pinge", &dht_target)
        .await;
    assert!(sent.is_ok());

    for _ in 0..32_u8 {
        tokio::task::yield_now().await;
        if !audit.relayed_udp_targets.lock().await.is_empty() {
            break;
        }
    }

    let relayed = audit.relayed_udp_targets.lock().await.clone();
    assert!(
        relayed.contains(&dht_target),
        "DHT bootstrap hostname must forward via SOCKS5 ATYP=0x03, got {relayed:?}"
    );
    assert_eq!(
        harness.interface_stats("dht_wan").map(|s| s.rx_packets),
        Some(0)
    );
    for q in harness.dns_queries() {
        assert!(q.blocked, "no unblocked local DNS query permitted: {q:?}");
    }

    server_task.abort();
}

/// VPN interface kill-switch (`tun0` vs `eth0`) + IPv4-only IPv6 suppression.
#[tokio::test]
async fn priv_03_vpn_interface_kill_switch_and_v6_suppression() {
    let pki = test_pki();
    let harness = SimNetHarness::new(0x5017_0003);

    let tun_ip = IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2));
    let eth_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
    let doh_ip = IpAddr::V4(Ipv4Addr::new(10, 8, 0, 1));
    let peer_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));

    harness.add_interface("tun0", vec![tun_ip]); // IPv4-only VPN!
    harness.add_interface("eth0", vec![eth_ip]); // Default clearnet NIC (MUST stay 0 bytes!)
    harness.add_interface("vpn_gw", vec![doh_ip]);
    harness.add_interface("wan_peer", vec![peer_ip]);

    let mut dns_recs = BTreeMap::new();
    dns_recs.insert("peer.swarm.example".to_owned(), vec![peer_ip]);

    // Bound DoH server reachable at 10.8.0.1:443.
    let gw_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "vpn_gw",
        pki.client_tls.clone(),
    );
    let Ok(doh_listener) = gw_tr.listen_tcp(443).await else {
        panic!("DoH listener on vpn_gw must bind");
    };
    let doh_task = tokio::spawn(common::run_mock_doh_server(
        doh_listener,
        Arc::clone(&pki.server_config),
        dns_recs,
    ));

    // Active peer listener on `wan_peer:51413` that accepts & holds stream open.
    let peer_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "wan_peer",
        pki.client_tls.clone(),
    );
    let Ok(mut peer_listener) = peer_tr.listen_tcp(51413).await else {
        panic!("peer listener must bind");
    };
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel::<()>();
    let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
    let peer_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = peer_listener.accept().await {
            let mut buf = [0_u8; 64];
            if let Ok(n) = s.read(&mut buf).await
                && let Some(slice) = buf.get(..n)
            {
                let _ = s.write(slice).await;
            }
            let _ = accepted_tx.send(());
            let _ = hold_rx.await;
        }
    });

    let vpn = harness.transport(
        CompartmentPolicy::VpnInterface {
            if_name: "tun0".to_owned(),
            address_family: AddressFamilyPolicy::AutoFromInterface,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::BoundDoH {
                endpoints: vec!["https://10.8.0.1/dns-query".to_owned()],
            },
        },
        "eth0", // intentionally passed to prove `VpnInterface` NEVER falls back to `eth0`!
        pki.client_tls.clone(),
    );

    // 1. IPv6 dial & IPv6-only DNS are strictly suppressed on IPv4-only `tun0`.
    let v6_target = TargetEndpoint::SocketAddr(SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
        51413,
    ));
    assert_eq!(
        vpn.connect_tcp(v6_target).await.err(),
        Some(NetError::AddressFamilySuppressed { family: "ipv6" })
    );
    assert!(matches!(
        vpn.dns()
            .resolve("peer.swarm.example", AddressFamilyPolicy::Ipv6Only)
            .await,
        Err(DnsError::LeakBlockedByPolicy(_))
    ));

    // 2. Active PRNG transfer + BoundDoH resolution run strictly over `tun0`.
    let resolved = vpn
        .dns()
        .resolve("peer.swarm.example", AddressFamilyPolicy::AutoFromInterface)
        .await;
    assert_eq!(resolved, Ok(vec![peer_ip]));

    let Ok(mut stream) = vpn
        .connect_tcp(TargetEndpoint::HostPort {
            host: "peer.swarm.example".to_owned(),
            port: 51413,
        })
        .await
    else {
        panic!("VPN TCP connect over tun0 must succeed");
    };
    let mut prng_chunk = vec![0_u8; 32];
    SimRng::fill_pattern_at(0xCAFE, 0, &mut prng_chunk);
    assert_eq!(stream.write(&prng_chunk).await, Ok(32));
    let mut echoed = vec![0_u8; 32];
    assert_eq!(stream.read(&mut echoed).await, Ok(32));
    assert_eq!(SimRng::fnv1a_64(&echoed), SimRng::fnv1a_64(&prng_chunk));
    assert!(
        harness
            .interface_stats("tun0")
            .map(|s| s.tx_bytes)
            .unwrap_or(0)
            > 0
    );
    assert_eq!(
        harness.interface_stats("eth0").map(|s| s.tx_packets),
        Some(0)
    );

    let _ = accepted_rx.await;
    // 3. Drop `tun0` mid-download! Active stream & all future dials/DNS fail closed; 0 bytes on `eth0`.
    let harness_drop = harness.clone();
    tokio::spawn(async move {
        tokio::task::yield_now().await;
        assert!(harness_drop.set_interface_up("tun0", false));
    });
    let mut after_drop_buf = [0_u8; 32];
    let abort_res = stream.read(&mut after_drop_buf).await;
    assert_eq!(
        abort_res,
        Err(NetError::KillSwitchEngaged {
            interface: "tun0".to_owned()
        })
    );
    let _ = hold_tx.send(());

    assert!(!vpn.is_compartment_ready());
    assert_eq!(
        vpn.connect_tcp(TargetEndpoint::SocketAddr(SocketAddr::new(peer_ip, 51413)))
            .await
            .err(),
        Some(NetError::KillSwitchEngaged {
            interface: "tun0".to_owned()
        })
    );
    assert_eq!(
        vpn.bind_udp(0).await.err(),
        Some(NetError::KillSwitchEngaged {
            interface: "tun0".to_owned()
        })
    );
    assert_eq!(
        vpn.dns()
            .resolve("peer.swarm.example", AddressFamilyPolicy::AutoFromInterface)
            .await,
        Err(DnsError::CompartmentClosed)
    );
    assert_eq!(
        harness.interface_stats("eth0").map(|s| s.tx_packets),
        Some(0)
    );
    assert_eq!(harness.interface_stats("eth0").map(|s| s.tx_bytes), Some(0));

    doh_task.abort();
    peer_task.abort();
}

/// SOCKS5 `UDP ASSOCIATE` quirks & security:
/// (a) `ATYP=0x03 len=0` & `0.0.0.0` `BND.ADDR` fallback + `0.0.0.0:0` request;
/// (b) IPv6 `ATYP=0x04` relay;
/// (c) Drop `FRAG != 0` and spoofed source `!= BND.ADDR:BND.PORT`;
/// (d) TCP control-channel drop tears down UDP relay & enforces `>= 5s` backoff in `SimClock`;
/// (e) Auth rejection fails closed with `ProxyAuthFailed`.
#[tokio::test]
async fn priv_04_socks5_udp_associate_quirks_and_security() {
    let pki = test_pki();
    let clock = SimClock::new();
    let harness = SimNetHarness::with_clock(clock.clone(), 0x5017_0004);

    let client_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 50, 2));
    let proxy_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50));
    harness.add_interface("eth0", vec![client_ip]);
    harness.add_interface("proxy_net", vec![proxy_ip]);
    harness.add_interface("attacker", vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99))]);

    let proxy_srv_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "proxy_net",
        pki.client_tls.clone(),
    );

    // (a1) ATYP=0x03, len=0 fallback + 0.0.0.0:0 client request + auth required.
    let auth = ProxyAuth {
        username: "btuser".to_owned(),
        password: "btpassword123".to_owned(),
    };
    let Ok(socks_tcp_1) = proxy_srv_tr.listen_tcp(1080).await else {
        panic!("SOCKS5 tcp 1 must bind");
    };
    let Ok(socks_udp_1) = proxy_srv_tr.bind_udp(1081).await else {
        panic!("SOCKS5 udp 1 must bind");
    };
    let audit_1 = Arc::new(common::MockSocks5Audit::default());
    let task_1 = tokio::spawn(common::run_mock_socks5_server(
        socks_tcp_1,
        Some(Arc::new(socks_udp_1)),
        Some(auth.clone()),
        false,
        common::MockSocks5UdpReplyMode::EmptyDomainName,
        Arc::clone(&audit_1),
    ));

    // (e) Wrong credentials -> ProxyAuthFailed!
    let bad_auth_client = harness.transport(
        CompartmentPolicy::Proxy {
            kind: ProxyKind::Socks5,
            host: "198.51.100.50".to_owned(),
            port: 1080,
            auth: Some(ProxyAuth {
                username: "btuser".to_owned(),
                password: "WRONG".to_owned(),
            }),
            proxy_hostnames: true,
            udp_mode: ProxyUdpMode::Socks5UdpAssociate,
            bind_interface: None,
        },
        "eth0",
        pki.client_tls.clone(),
    );
    assert_eq!(
        bad_auth_client.bind_udp(0).await.err(),
        Some(NetError::ProxyAuthFailed)
    );
    assert_eq!(audit_1.auth_failures.load(Ordering::Relaxed), 1);

    // Valid auth + ATYP=0x03 len=0 fallback + (b) ATYP=0x04 IPv6 target + (c) FRAG!=0 & spoof drop!
    let good_client = harness.transport(
        CompartmentPolicy::Proxy {
            kind: ProxyKind::Socks5,
            host: "198.51.100.50".to_owned(),
            port: 1080,
            auth: Some(auth.clone()),
            proxy_hostnames: true,
            udp_mode: ProxyUdpMode::Socks5UdpAssociate,
            bind_interface: None,
        },
        "eth0",
        pki.client_tls.clone(),
    );
    let Ok(relay_dgram) = good_client.bind_udp(0).await else {
        panic!("good SOCKS5 UDP ASSOCIATE must succeed");
    };

    // Confirm client sent `0.0.0.0:0` (`[0x01, 0,0,0,0, 0,0]`) in UDP ASSOCIATE, never LAN IP!
    let req_addrs = audit_1.udp_associate_client_addrs.lock().await.clone();
    assert_eq!(req_addrs, vec![vec![0x01, 0, 0, 0, 0, 0, 0]]);

    // Inject (c1) spoofed-source packet and (c2) FRAG != 0 packet before valid (b) ATYP=0x04 IPv6 packet!
    let client_udp_ep = relay_dgram
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    let v6_target = TargetEndpoint::SocketAddr(SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x42)),
        6881,
    ));
    let mut prng_payload = vec![0_u8; 48];
    SimRng::fill_pattern_at(0x5055, 0, &mut prng_payload);

    let spoofed_pkt = encode_socks5_udp_datagram(&v6_target, b"SPOOFED", true).unwrap_or_default();
    let _ = harness.inject_raw_udp(
        "attacker",
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)), 9999),
        client_udp_ep,
        spoofed_pkt,
    );
    let mut frag_pkt =
        encode_socks5_udp_datagram(&v6_target, b"FRAGMENTED", true).unwrap_or_default();
    if let Some(f) = frag_pkt.get_mut(2) {
        *f = 2; // FRAG != 0!
    }
    let _ = harness.inject_raw_udp(
        "proxy_net",
        SocketAddr::new(proxy_ip, 1081),
        client_udp_ep,
        frag_pkt,
    );

    // Send real PRNG payload to IPv6 ATYP=0x04 target through the relay; mock server echoes it back!
    assert_eq!(relay_dgram.send_to(&prng_payload, &v6_target).await, Ok(48));
    let mut recv_buf = [0_u8; 256];
    let recv_res = relay_dgram.recv_from(&mut recv_buf).await;
    assert_eq!(
        recv_res,
        Ok((
            48,
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x42)),
                6881
            )
        ))
    );
    assert_eq!(recv_buf.get(..48), Some(prng_payload.as_slice()));

    // (a2) Test `0.0.0.0` `BND.ADDR` fallback + (d) TCP control drop tears down UDP relay!
    let Ok(socks_tcp_2) = proxy_srv_tr.listen_tcp(2080).await else {
        panic!("SOCKS5 tcp 2 must bind");
    };
    let Ok(socks_udp_2) = proxy_srv_tr.bind_udp(2081).await else {
        panic!("SOCKS5 udp 2 must bind");
    };
    let audit_2 = Arc::new(common::MockSocks5Audit::default());
    let task_2 = tokio::spawn(common::run_mock_socks5_server(
        socks_tcp_2,
        Some(Arc::new(socks_udp_2)),
        None,
        false,
        common::MockSocks5UdpReplyMode::ZeroIpv4Addr,
        Arc::clone(&audit_2),
    ));

    let zero_client = harness.transport(
        CompartmentPolicy::Proxy {
            kind: ProxyKind::Socks5,
            host: "198.51.100.50".to_owned(),
            port: 2080,
            auth: None,
            proxy_hostnames: true,
            udp_mode: ProxyUdpMode::Socks5UdpAssociate,
            bind_interface: None,
        },
        "eth0",
        pki.client_tls.clone(),
    );
    let Ok(relay_2) = zero_client.bind_udp(0).await else {
        panic!("0.0.0.0 BND.ADDR fallback UDP ASSOCIATE must succeed");
    };
    // Trigger control-channel drop on proxy -> relay_2 recv_from must tear down immediately
    // with a terminal CompartmentClosed error so uTP/DHT actors tear down rather than spin!
    audit_2.force_drop_controls.store(true, Ordering::Release);
    let mut drop_buf = [0_u8; 64];
    let drop_res = relay_2.recv_from(&mut drop_buf).await;
    assert!(
        matches!(drop_res, Err(NetError::CompartmentClosed { .. })),
        "expected CompartmentClosed on SOCKS5 UDP control-channel drop, got {drop_res:?}"
    );

    // (d) Verify `Socks5RetryBackoff` over 60 virtual seconds in `SimClock`: >= 5s backoff, <= 12 attempts!
    let mut backoff = Socks5RetryBackoff::default();
    let mut attempts_in_60s = 0_usize;
    for sec in 0_u64..60 {
        clock.advance_to_ms(sec.saturating_mul(1_000));
        if backoff.can_attempt(clock.now_ms()) {
            attempts_in_60s = attempts_in_60s.saturating_add(1);
            let delay = backoff.record_disconnect(clock.now_ms());
            assert!(
                delay >= 5_000,
                "backoff delay {delay} ms must be >= 5000 ms"
            );
        }
    }
    assert!(
        (1..=12).contains(&attempts_in_60s),
        "expected <= 12 reconnect attempts in 60s, got {attempts_in_60s}"
    );
    let _ = std::mem::size_of::<Socks5UdpRelay>();

    task_1.abort();
    task_2.abort();
}

/// Non-compact BEP 3 dictionary tracker peer hostname drop under Proxy
/// (`proxy_hostnames=true`) vs resolution via bound DNS when no proxy is configured.
#[tokio::test]
async fn priv_05_non_compact_tracker_peer_hostname_drop() {
    let pki = test_pki();
    let harness = SimNetHarness::new(0x5017_0005);

    harness.add_interface("eth0", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2))]);
    harness.add_interface("vpn_gw", vec![IpAddr::V4(Ipv4Addr::new(10, 8, 0, 1))]);
    harness.add_interface("tun0", vec![IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2))]);

    // Encode a BEP 3 dictionary-model tracker reply containing `"ip": "evil.example"` and `"ip": "198.51.100.9"`.
    let mut p1 = BTreeMap::new();
    p1.insert(
        b"ip".to_vec(),
        BencodeValue::Bytes(b"evil.example".to_vec()),
    );
    p1.insert(b"port".to_vec(), BencodeValue::Int(6881));
    let mut p2 = BTreeMap::new();
    p2.insert(
        b"ip".to_vec(),
        BencodeValue::Bytes(b"198.51.100.9".to_vec()),
    );
    p2.insert(b"port".to_vec(), BencodeValue::Int(6882));
    let mut root = BTreeMap::new();
    root.insert(b"interval".to_vec(), BencodeValue::Int(1800));
    root.insert(
        b"peers".to_vec(),
        BencodeValue::List(vec![BencodeValue::Dict(p1), BencodeValue::Dict(p2)]),
    );
    let raw_reply = encode_value(&BencodeValue::Dict(root));

    let Ok(doc) = decode(&raw_reply, DecodeMode::LenientV1, DecodeLimits::dht()) else {
        panic!("bencode decode must succeed");
    };
    let Some(peers_list) = doc.root().as_dict().and_then(|d| d.get_list(b"peers")) else {
        panic!("peers list missing");
    };
    let peer_hosts: Vec<String> = peers_list
        .iter()
        .filter_map(|v| v.as_dict()?.get_utf8(b"ip").map(str::to_owned))
        .collect();
    assert_eq!(peer_hosts, vec!["evil.example", "198.51.100.9"]);

    // 1. Under Proxy + proxy_hostnames=true: `"evil.example"` MUST be dropped with 0 local DNS queries!
    let proxy_tr = harness.transport(
        CompartmentPolicy::Proxy {
            kind: ProxyKind::Socks5,
            host: "198.51.100.1".to_owned(),
            port: 1080,
            auth: None,
            proxy_hostnames: true,
            udp_mode: ProxyUdpMode::Socks5UdpAssociate,
            bind_interface: None,
        },
        "eth0",
        pki.client_tls.clone(),
    );

    let mut resolved_under_proxy = Vec::new();
    for h in &peer_hosts {
        let res = resolve_non_compact_tracker_peer(h, proxy_tr.policy(), proxy_tr.dns()).await;
        assert!(res.is_ok());
        if let Ok(Some(ip)) = res {
            resolved_under_proxy.push(ip);
        }
    }
    assert_eq!(
        resolved_under_proxy,
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))]
    );
    assert_eq!(harness.dns_queries().len(), 0);

    // 2. When NO proxy is configured (BoundDoH over tun0): hostname peer resolves via bound DoH!
    let mut recs = BTreeMap::new();
    recs.insert(
        "good.example".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))],
    );
    let gw_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "vpn_gw",
        pki.client_tls.clone(),
    );
    let Ok(doh_listener) = gw_tr.listen_tcp(443).await else {
        panic!("DoH listener must bind");
    };
    let doh_task = tokio::spawn(common::run_mock_doh_server(
        doh_listener,
        Arc::clone(&pki.server_config),
        recs,
    ));

    let vpn_tr = harness.transport(
        CompartmentPolicy::VpnInterface {
            if_name: "tun0".to_owned(),
            address_family: AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::BoundDoH {
                endpoints: vec!["https://10.8.0.1/dns-query".to_owned()],
            },
        },
        "eth0",
        pki.client_tls.clone(),
    );
    let good_res =
        resolve_non_compact_tracker_peer("good.example", vpn_tr.policy(), vpn_tr.dns()).await;
    assert_eq!(
        good_res,
        Ok(Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))))
    );

    doh_task.abort();
}

/// Anonymous / Stealth mode wire audit across HTTP tracker request,
/// UDP tracker payload, BT handshake, and BEP 10 extended handshake for both
/// public and private torrents.
#[tokio::test]
async fn priv_06_anonymous_mode_wire_audit() {
    let pki = test_pki();
    let harness = SimNetHarness::new(0x5017_0006);

    let tun_ip = IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2));
    let trk_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 66));
    harness.add_interface("tun0", vec![tun_ip]);
    harness.add_interface("tracker", vec![trk_ip]);

    let tracker_srv = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "tracker",
        pki.client_tls.clone(),
    );
    let Ok(mut trk_tcp) = tracker_srv.listen_tcp(80).await else {
        panic!("HTTP tracker listener must bind");
    };
    let Ok(trk_udp) = tracker_srv.bind_udp(6969).await else {
        panic!("UDP tracker listener must bind");
    };

    let captured_http = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let captured_http_c = Arc::clone(&captured_http);
    let http_srv_task = tokio::spawn(async move {
        for _ in 0..2_u8 {
            if let Ok((mut s, _)) = trk_tcp.accept().await {
                let mut buf = [0_u8; 4096];
                if let Ok(n) = s.read(&mut buf).await {
                    let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[])).into_owned();
                    captured_http_c.lock().await.push(req);
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\nd8:intervali60ee";
                    let _ = common::write_all_raw(&mut *s, resp.as_bytes()).await;
                }
            }
        }
    });

    let captured_udp = Arc::new(tokio::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let captured_udp_c = Arc::clone(&captured_udp);
    let udp_srv_task = tokio::spawn(async move {
        let mut buf = [0_u8; 1024];
        if let Ok((n, src)) = trk_udp.recv_from(&mut buf).await
            && let Some(pkt) = buf.get(..n)
        {
            captured_udp_c.lock().await.push(pkt.to_vec());
            let _ = trk_udp
                .send_to(b"ACK", &TargetEndpoint::SocketAddr(src))
                .await;
        }
    });

    let vpn_tr = Arc::new(harness.transport(
        CompartmentPolicy::VpnInterface {
            if_name: "tun0".to_owned(),
            address_family: AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "tun0",
        pki.client_tls.clone(),
    ));

    let privacy = PrivacyPolicy {
        stealth_mode: true,
        private_user_agent: Some("PrivateAllowlistClient/1.0".to_owned()),
        ..PrivacyPolicy::default()
    };

    let real_listen_port = 51413_u16;
    let pub_params =
        build_tracker_announce_privacy(&privacy, vpn_tr.policy(), real_listen_port, false, false);
    let priv_params =
        build_tracker_announce_privacy(&privacy, vpn_tr.policy(), real_listen_port, true, false);

    assert!(pub_params.reported_port <= 1);
    assert_eq!(priv_params.reported_port, real_listen_port);
    assert!(!pub_params.send_ipv4 && !pub_params.send_ipv6);
    assert!(priv_params.send_ipv4 && !priv_params.send_ipv6);
    assert_eq!(pub_params.user_agent, "");
    assert_eq!(priv_params.user_agent, "PrivateAllowlistClient/1.0");

    // 1. Capture live HTTP tracker requests for public and private torrents via CompartmentHttpClient.
    let http_client = CompartmentHttpClient::new(
        Arc::clone(&vpn_tr) as Arc<dyn NetTransport>,
        pki.client_tls.clone(),
        privacy.clone(),
        "priv-06-tracker",
    );

    let mut rng = SimRng::from_seed(0xABCDEF);
    let peer_id_bytes = generate_peer_id(&mut rng, &privacy);
    assert_ne!(peer_id_bytes.get(..8), Some(b"-DK0401-".as_slice()));
    let priv_peer_id_bytes = generate_peer_id_for_torrent(&mut rng, &privacy, true);
    assert_eq!(priv_peer_id_bytes.get(..8), Some(b"-DK0401-".as_slice()));

    for (is_private, params) in [(false, &pub_params), (true, &priv_params)] {
        let mut req = HttpRequest::get(format!(
            "http://203.0.113.66/announce?info_hash=01234567890123456789&port={}{}&uploaded=0&downloaded=0&left=1024",
            params.reported_port,
            if params.send_ipv4 {
                "&ipv4=10.8.0.2"
            } else {
                ""
            },
        ));
        req.is_private_torrent = is_private;
        apply_privacy_http_headers(&mut req.headers, &privacy, is_private);
        let resp = http_client.execute(req).await;
        assert!(resp.is_ok(), "HTTP tracker announce must succeed: {resp:?}");
    }

    let reqs = captured_http.lock().await.clone();
    assert_eq!(reqs.len(), 2);
    if let [pub_req, priv_req] = reqs.as_slice() {
        assert!(pub_req.contains("port=1"));
        assert!(!pub_req.contains("51413"));
        assert!(!pub_req.contains("ipv4=") && !pub_req.contains("ipv6="));
        assert!(!pub_req.to_ascii_lowercase().contains("user-agent:"));
        assert!(
            !pub_req.contains("curl")
                && !pub_req.contains("Diskrete")
                && !pub_req.contains("bt-client")
        );

        assert!(priv_req.contains("port=51413"));
        assert!(!priv_req.contains("port=1"));
        assert!(priv_req.contains("ipv4=10.8.0.2") && !priv_req.contains("ipv6="));
        assert!(priv_req.contains("User-Agent: PrivateAllowlistClient/1.0"));
    }

    // 2. Capture UDP tracker announce packet (BEP 15 format: port at bytes 96..98 = 1, never 51413!).
    let mut udp_announce = vec![0_u8; 98];
    if let Some(p) = udp_announce.get_mut(96..98) {
        p.copy_from_slice(&pub_params.reported_port.to_be_bytes());
    }
    if let Some(pid) = udp_announce.get_mut(36..56) {
        pid.copy_from_slice(&peer_id_bytes);
    }
    let Ok(udp_sock) = vpn_tr.bind_udp(0).await else {
        panic!("VPN UDP bind must succeed");
    };
    let _ = udp_sock
        .send_to(
            &udp_announce,
            &TargetEndpoint::SocketAddr(SocketAddr::new(trk_ip, 6969)),
        )
        .await;
    let mut ack_buf = [0_u8; 16];
    let ack_res = udp_sock.recv_from(&mut ack_buf).await;
    assert!(ack_res.is_ok(), "UDP tracker ACK must arrive: {ack_res:?}");
    let udp_pkts = captured_udp.lock().await.clone();
    assert_eq!(udp_pkts.len(), 1);
    if let Some(pkt) = udp_pkts.first() {
        assert_eq!(pkt.get(96..98), Some(1_u16.to_be_bytes().as_slice()));
        assert_eq!(pkt.get(36..56), Some(peer_id_bytes.as_slice()));
    }

    // 3. Audit BT PeerHandshake & BEP 10 ExtendedHandshake wire serialization!
    let hs =
        PeerHandshake::new(InfoHashV1([0x42_u8; 20]), PeerId(peer_id_bytes)).with_extended(true);
    let hs_bytes = hs.to_bytes();
    let decoded_hs = PeerHandshake::decode(&hs_bytes);
    assert!(matches!(decoded_hs, Ok(Some(_))));
    if let Ok(Some((dhs, _consumed))) = decoded_hs {
        assert_ne!(dhs.peer_id.0.get(..8), Some(b"-DK0401-".as_slice()));
    }

    let mut priv_fields = Bep10PrivacyFields {
        v: Some("Diskrete 0.4.1".to_owned()),
        p: Some(51413),
        ipv4: Some(Ipv4Addr::new(10, 8, 0, 2)),
        ipv6: Some(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2)),
        yourip: None,
    };
    scrub_bep10_fields(&mut priv_fields, privacy.stealth_mode);
    let ext = ExtendedHandshake {
        v: priv_fields.v,
        p: priv_fields.p,
        ipv4: priv_fields.ipv4,
        ipv6: priv_fields.ipv6,
        yourip: priv_fields.yourip,
        ..ExtendedHandshake::default()
    };
    let ext_wire = ext.encode();
    let decoded_ext = ExtendedHandshake::decode(&ext_wire);
    assert!(decoded_ext.is_ok());
    if let Ok(d) = decoded_ext {
        assert_eq!(d.v, None);
        assert_eq!(d.p, None);
        assert_eq!(d.ipv4, None);
        assert_eq!(d.ipv6, None);
    }

    let _ = HttpMethod::Get;
    http_srv_task.abort();
    udp_srv_task.abort();
}

#[tokio::test]
async fn m3_socks5_udp_associate_rejects_cross_host_bnd_addr_unless_opted_in() {
    let pki = test_pki();
    let harness = SimNetHarness::new(0x5017_00A3);
    let client_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 50, 2));
    let proxy_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50));
    harness.add_interface("eth0", vec![client_ip]);
    harness.add_interface("proxy_net", vec![proxy_ip]);

    let proxy_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "proxy_net",
        pki.client_tls.clone(),
    );
    let mut tcp_listener = proxy_tr
        .listen_tcp(1080)
        .await
        .unwrap_or_else(|e| panic!("socks5 listen failed: {e}"));

    let srv_task = tokio::spawn(async move {
        for _ in 0..2_u8 {
            if let Ok((mut stream, _peer)) = tcp_listener.accept().await {
                let mut auth_buf = [0_u8; 16];
                let _ = stream.read(&mut auth_buf).await;
                let _ = stream.write(&[0x05, 0x00]).await;
                let _ = stream.flush().await;
                let mut req_buf = [0_u8; 32];
                let _ = stream.read(&mut req_buf).await;
                // Return cross-host BND.ADDR `203.0.113.77:5555` != proxy_ip (`198.51.100.50`).
                let reply = [0x05, 0x00, 0x00, 0x01, 203, 0, 113, 77, 0x15, 0xB3];
                let _ = stream.write(&reply).await;
                let _ = stream.flush().await;
            }
        }
    });

    let default_client = harness.transport(
        CompartmentPolicy::Proxy {
            kind: ProxyKind::Socks5,
            host: "198.51.100.50".to_owned(),
            port: 1080,
            auth: None,
            proxy_hostnames: true,
            udp_mode: ProxyUdpMode::Socks5UdpAssociate,
            bind_interface: None,
        },
        "eth0",
        pki.client_tls.clone(),
    );
    let rejected = default_client.bind_udp(0).await.err();
    assert!(
        matches!(rejected, Some(NetError::PolicyRejected(_))),
        "cross-host SOCKS5 UDP BND.ADDR must be rejected by default, got {rejected:?}"
    );

    default_client.set_allow_cross_host_udp_relay(true);
    let opted_in = default_client.bind_udp(0).await;
    assert!(
        opted_in.is_ok(),
        "opted-in cross-host SOCKS5 UDP BND.ADDR must succeed: {:?}",
        opted_in.err()
    );

    srv_task.abort();
}

#[tokio::test]
async fn m2_udp_dns_loop_ignores_spoofed_port_and_mismatched_qname_until_valid_reply() {
    let pki = test_pki();
    let clock = SimClock::new();
    let harness = SimNetHarness::with_clock(clock.clone(), 0x5017_00A2);
    let vpn_ip = IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2));
    let dns_ip = IpAddr::V4(Ipv4Addr::new(10, 8, 0, 53));
    harness.add_interface("tun0", vec![vpn_ip]);
    harness.set_interface_dns_servers("tun0", vec![dns_ip]);
    harness.add_interface("dns_srv", vec![dns_ip]);
    harness.add_interface("spoof", vec![dns_ip]);

    let dns_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "dns_srv",
        pki.client_tls.clone(),
    );
    let legit_sock = dns_tr
        .bind_udp(53)
        .await
        .unwrap_or_else(|e| panic!("bind dns :53 failed: {e}"));
    let spoof_sock = dns_tr
        .bind_udp(5353)
        .await
        .unwrap_or_else(|e| panic!("bind spoof :5353 failed: {e}"));

    let dns_task = tokio::spawn(async move {
        let mut buf = [0_u8; 4096];
        if let Ok((n, src)) = legit_sock.recv_from(&mut buf).await
            && let Some(req) = buf.get(..n)
        {
            let tx_hi = *req.first().unwrap_or(&0);
            let tx_lo = *req.get(1).unwrap_or(&0);
            let src_ep = TargetEndpoint::SocketAddr(src);

            // 1. Spoof from wrong source port (5353 != 53) even with matching tx_id.
            let mut legit_reply = Vec::new();
            legit_reply
                .extend_from_slice(&[tx_hi, tx_lo, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0]);
            if let Some(q_tail) = req.get(12..) {
                legit_reply.extend_from_slice(q_tail);
            }
            legit_reply.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4]);
            legit_reply.extend_from_slice(&[198, 51, 100, 77]);
            let _ = spoof_sock.send_to(&legit_reply, &src_ep).await;

            // 2. Spoof from port 53 with wrong QNAME (`evil.invalid`) and poison IP.
            let evil_q =
                bt_net::encode_dns_query(u16::from_be_bytes([tx_hi, tx_lo]), "evil.invalid", 1)
                    .unwrap_or_default();
            let mut wrong_qname = Vec::new();
            wrong_qname
                .extend_from_slice(&[tx_hi, tx_lo, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0]);
            if let Some(q_tail) = evil_q.get(12..) {
                wrong_qname.extend_from_slice(q_tail);
            }
            wrong_qname.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4]);
            wrong_qname.extend_from_slice(&[127, 0, 0, 99]);
            let _ = legit_sock.send_to(&wrong_qname, &src_ep).await;

            // 3. Real reply from port 53 matching tx_id + QNAME + QTYPE.
            let _ = legit_sock.send_to(&legit_reply, &src_ep).await;
        }
    });

    let vpn_tr = harness.transport(
        CompartmentPolicy::VpnInterface {
            if_name: "tun0".to_owned(),
            address_family: AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "tun0",
        pki.client_tls,
    );
    let resolved = vpn_tr
        .dns()
        .resolve("tracker.example", AddressFamilyPolicy::Ipv4Only)
        .await;
    assert_eq!(
        resolved,
        Ok(vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))])
    );
    dns_task.abort();
}
