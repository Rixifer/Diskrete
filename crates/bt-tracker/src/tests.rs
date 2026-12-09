use super::*;

#[test]
fn url_parser_defaults_root_path_and_blocks_idna_and_ssrf() {
    let policy = TrackerUrlPolicy::default();

    // Case-insensitive scheme and omitted path defaults to `/`.
    let p = validate_tracker_url("HTTP://tracker.example.org:8080", &policy);
    assert!(p.is_ok());
    if let Ok(parsed) = p {
        assert_eq!(parsed.scheme, TrackerScheme::Http);
        assert_eq!(parsed.path, "/");
        assert_eq!(parsed.path_and_query, "/");
        assert_eq!(parsed.port, 8080);
    }

    // IDNA punycode blocked directly.
    assert!(matches!(
        validate_tracker_url("https://xn--tracker-.example/announce", &policy),
        Err(TrackerError::IdnaBlocked(_))
    ));
    assert!(matches!(
        validate_tracker_url("http://sub.XN--bcher-kva.example/announce", &policy),
        Err(TrackerError::IdnaBlocked(_))
    ));

    // Pre-baked query arguments blocked case-insensitively.
    assert!(matches!(
        validate_tracker_url(
            "http://tracker.example/announce?iNfo_HaSh=deadbeef",
            &policy
        ),
        Err(TrackerError::SsrfBlocked(_))
    ));
    assert!(matches!(
        validate_tracker_url(
            "http://tracker.example/announce?pass=1&EvEnT=started",
            &policy
        ),
        Err(TrackerError::SsrfBlocked(_))
    ));
    assert!(matches!(
        validate_tracker_url("http://tracker.example/announce?info%5fhash=abc", &policy),
        Err(TrackerError::SsrfBlocked(_))
    ));

    // Loopback, RFC 1918, IPv4-mapped IPv6, link-local metadata SSRF checks.
    for blocked in [
        "http://127.0.0.1:8080/admin",
        "http://localhost:8080/metrics",
        "http://[::1]:8080/secret",
        "http://[::ffff:127.0.0.1]:8080/admin",
        "http://169.254.169.254/latest/meta-data",
        "http://169.254.169.254/announce",
        "http://10.0.0.1:8080/internal",
        "http://172.16.5.4:8080/status",
        "http://192.168.1.1/router",
        "http://[fd00::1]/secret",
        "http://[fe80::1]/meta",
    ] {
        assert!(
            matches!(
                validate_tracker_url(blocked, &policy),
                Err(TrackerError::SsrfBlocked(_))
            ),
            "expected SsrfBlocked for {blocked}"
        );
    }

    // Redirects from public host to loopback/RFC1918 even on `/announce` and punycode must block.
    let base = validate_tracker_url("https://tracker.example/announce", &policy);
    assert!(base.is_ok());
    if let Ok(b) = base {
        for redir in [
            "http://127.0.0.1:8080/announce",
            "http://127.0.0.1:8080/admin",
            "http://[::1]:8080/announce",
            "http://[::ffff:127.0.0.1]:8080/announce",
            "http://169.254.169.254/latest/meta-data",
            "http://10.0.0.5/announce",
            "https://xn--evil-9za.example/announce",
        ] {
            assert!(
                validate_redirect_url(&b, redir, &policy).is_err(),
                "expected redirect to {redir} to be blocked"
            );
        }
        // Cross-origin redirect strips userinfo.
        let mut with_auth = b.clone();
        with_auth.userinfo = Some("user:passkey".to_owned());
        let next =
            validate_redirect_url(&with_auth, "https://cdn.tracker.example/announce", &policy);
        assert!(next.is_ok());
        if let Ok(n) = next {
            assert!(n.userinfo.is_none());
        }
    }
}

#[test]
fn bencode_response_interval_clamping_and_malformed_peers_guard() {
    let raw = b"d8:completei10e10:incompletei3e8:intervali5e12:min intervali999e5:peers6:\xcb\x00\x71\x01\x1a\xe110:tracker id7:trk-12315:warning message4:warned";
    let mut fixed = raw.to_vec();
    fixed.pop();
    let parsed = parse_http_tracker_response(&fixed);
    // Construct valid bencode via bt_bencode so byte offsets are exact.
    let mut dict = std::collections::BTreeMap::new();
    dict.insert(b"complete".to_vec(), bt_bencode::BencodeValue::Int(10));
    dict.insert(b"incomplete".to_vec(), bt_bencode::BencodeValue::Int(3));
    dict.insert(b"interval".to_vec(), bt_bencode::BencodeValue::Int(5));
    dict.insert(b"min interval".to_vec(), bt_bencode::BencodeValue::Int(999));
    dict.insert(
        b"peers".to_vec(),
        bt_bencode::BencodeValue::Bytes(vec![203, 0, 113, 1, 0x1A, 0xE1]),
    );
    dict.insert(
        b"tracker id".to_vec(),
        bt_bencode::BencodeValue::from_utf8("trk-123"),
    );
    dict.insert(
        b"warning message".to_vec(),
        bt_bencode::BencodeValue::from_utf8("slow down"),
    );
    let encoded = bt_bencode::encode_value(&bt_bencode::BencodeValue::Dict(dict));
    let _ = parsed;
    let resp = parse_http_tracker_response(&encoded);
    assert!(resp.is_ok());
    if let Ok(r) = resp {
        assert_eq!(r.interval_secs, 30);
        assert_eq!(r.min_interval_secs, Some(30));
        assert_eq!(r.complete, Some(10));
        assert_eq!(r.incomplete, Some(3));
        assert_eq!(r.tracker_id.as_deref(), Some("trk-123"));
        assert_eq!(r.warning_message.as_deref(), Some("slow down"));
        assert_eq!(r.peers.len(), 1);
    }

    // Misaligned peers / peers6 must fail safely without panic.
    let mut bad_peers = std::collections::BTreeMap::new();
    bad_peers.insert(b"interval".to_vec(), bt_bencode::BencodeValue::Int(60));
    bad_peers.insert(
        b"peers".to_vec(),
        bt_bencode::BencodeValue::Bytes(vec![1, 2, 3, 4, 5]),
    );
    assert!(matches!(
        parse_http_tracker_response(&bt_bencode::encode_value(&bt_bencode::BencodeValue::Dict(
            bad_peers
        ))),
        Err(TrackerError::InvalidResponse(_))
    ));
}

#[test]
fn udp_codec_roundtrip_bep41_and_truncation_guards() {
    let ih = InfoHashV1([0xAA_u8; 20]);
    let pid = PeerId([0xBB_u8; 20]);
    let req = AnnounceRequest {
        info_hash: ih,
        peer_id: pid,
        port: 51413,
        uploaded: 1024,
        downloaded: 2048,
        left: 4096,
        event: TrackerEvent::Started,
        compact: true,
        numwant: 50,
        is_private: true,
    };

    let url_data = b"/announce?passkey=secret_xyz_12345";
    let encoded = encode_udp_announce_request(
        0x1122_3344_5566_7788,
        0xCAFE_BABE,
        &req,
        51413,
        None,
        0x1234_5678,
        Some(url_data),
    );
    let decoded = decode_udp_announce_request(&encoded);
    assert!(decoded.is_ok());
    if let Ok(d) = decoded {
        assert_eq!(d.connection_id, 0x1122_3344_5566_7788);
        assert_eq!(d.transaction_id, 0xCAFE_BABE);
        assert_eq!(d.info_hash, ih);
        assert_eq!(d.peer_id, pid);
        assert_eq!(d.event, TrackerEvent::Started);
        assert_eq!(d.url_data, url_data);
    }

    // Truncated <16 connect & <20 announce replies rejected safely.
    assert!(matches!(
        decode_udp_connect_response(&[0; 15], 0),
        Err(TrackerError::InvalidResponse(_))
    ));
    assert!(matches!(
        decode_udp_announce_response(&[0, 0, 0, 1, 0, 0, 0, 42, 0, 0, 0, 60], 42, false),
        Err(TrackerError::InvalidResponse(_))
    ));
}

#[test]
fn scrape_url_derivation_and_decode_roundtrip() {
    assert_eq!(
        derive_scrape_url("https://tracker.example:8443/announce?pass=abc").as_deref(),
        Some("https://tracker.example:8443/scrape?pass=abc")
    );
    assert_eq!(
        derive_scrape_url("https://tracker.example:8443/custom"),
        None
    );

    let ih = InfoHashV1([0x55_u8; 20]);
    let mut stats = std::collections::BTreeMap::new();
    stats.insert(b"complete".to_vec(), bt_bencode::BencodeValue::Int(42));
    stats.insert(b"downloaded".to_vec(), bt_bencode::BencodeValue::Int(100));
    stats.insert(b"incomplete".to_vec(), bt_bencode::BencodeValue::Int(7));
    let mut files = std::collections::BTreeMap::new();
    files.insert(ih.0.to_vec(), bt_bencode::BencodeValue::Dict(stats));
    let mut root = std::collections::BTreeMap::new();
    root.insert(b"files".to_vec(), bt_bencode::BencodeValue::Dict(files));
    let raw = bt_bencode::encode_value(&bt_bencode::BencodeValue::Dict(root));
    let decoded = decode_http_scrape_body(&raw);
    assert!(decoded.is_ok());
    if let Ok(s) = decoded {
        assert_eq!(s.files.get(&ih).map(|f| f.complete), Some(42));
        assert_eq!(s.files.get(&ih).map(|f| f.downloaded), Some(100));
        assert_eq!(s.files.get(&ih).map(|f| f.incomplete), Some(7));
    }

    assert_eq!(clamp_tracker_intervals(Some(60), Some(120)), (60, Some(60)));
    assert_eq!(clamp_tracker_intervals(Some(-5), Some(-1)), (30, Some(30)));
}

#[test]
fn hmac_sha256_rfc4231_vectors_and_scoped_tracker_key_isolation() {
    let hex = |bytes: &[u8]| -> String {
        use std::fmt::Write as _;
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = write!(s, "{b:02x}");
        }
        s
    };

    // RFC 4231 Test Case 1
    let mac1 = hmac_sha256(&[0x0b_u8; 20], b"Hi There");
    assert_eq!(
        hex(&mac1),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    // RFC 4231 Test Case 2
    let mac2 = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(
        hex(&mac2),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    // RFC 4231 Test Case 3
    let mac3 = hmac_sha256(&[0xaa_u8; 20], &[0xdd_u8; 50]);
    assert_eq!(
        hex(&mac3),
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
    );

    let secret_a = [0x11_u8; 32];
    let secret_b = [0x22_u8; 32];
    let ih1 = bt_metainfo::InfoHashSet::V1(InfoHashV1([0xAA_u8; 20]));
    let ih2 = bt_metainfo::InfoHashSet::V1(InfoHashV1([0xBB_u8; 20]));

    // Same origin across case / path / query shares one key.
    let k_same1 = derive_tracker_key(
        &secret_a,
        "vpn:tun0",
        "https://Tracker.Example:8443/announce?passkey=abc",
        ih1,
    );
    let k_same2 = derive_tracker_key(
        &secret_a,
        "vpn:tun0",
        "HTTPS://tracker.example:8443/announce?passkey=xyz",
        ih1,
    );
    assert_eq!(k_same1, k_same2);

    // Distinct tracker origin -> distinct key.
    let k_other_origin = derive_tracker_key(
        &secret_a,
        "vpn:tun0",
        "https://tracker2.example:8443/announce?passkey=abc",
        ih1,
    );
    assert_ne!(k_same1, k_other_origin);

    // Distinct compartment -> distinct key.
    let k_other_comp = derive_tracker_key(
        &secret_a,
        "clearnet",
        "https://tracker.example:8443/announce?passkey=abc",
        ih1,
    );
    assert_ne!(k_same1, k_other_comp);

    // Distinct torrent -> distinct key.
    let k_other_torrent = derive_tracker_key(
        &secret_a,
        "vpn:tun0",
        "https://tracker.example:8443/announce?passkey=abc",
        ih2,
    );
    assert_ne!(k_same1, k_other_torrent);

    // Distinct secret -> distinct key.
    let k_other_secret = derive_tracker_key(
        &secret_b,
        "vpn:tun0",
        "https://tracker.example:8443/announce?passkey=abc",
        ih1,
    );
    assert_ne!(k_same1, k_other_secret);
}

/// Regression test: the tracker URL policy shares `bt_net::ssrf` classification, including the
/// RFC 2544 benchmarking range `198.18.0.0/15` (and its IPv4-mapped IPv6 form), bounded exactly.
#[test]
fn tracker_ssrf_blocks_benchmarking_range_198_18_slash_15() {
    let policy = TrackerUrlPolicy::default();
    for blocked in [
        "http://198.18.0.1:8080/admin",
        "http://198.19.255.254/status",
        "http://[::ffff:198.18.0.1]:8080/admin",
    ] {
        assert!(
            matches!(
                validate_tracker_url(blocked, &policy),
                Err(TrackerError::SsrfBlocked(_))
            ),
            "expected SsrfBlocked for {blocked}"
        );
    }
    for allowed in [
        "http://198.17.255.255:8080/announce",
        "http://198.20.0.1:8080/announce",
    ] {
        assert!(
            validate_tracker_url(allowed, &policy).is_ok(),
            "{allowed} is outside 198.18.0.0/15"
        );
    }
}

/// Regression test: a configured `announce_ip` is gated like `&ipv4=` / `&ipv6=`, so a
/// Proxy or I2P compartment never emits `&ip=` even with stealth mode off, while VPN-interface
/// and clearnet compartments keep sending it.
#[test]
fn configured_announce_ip_is_suppressed_under_proxy_and_i2p() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    use bt_net::{
        AddressFamilyPolicy, DnsPolicy, NetTransport, PrivacyPolicy, ProxyKind, ProxyUdpMode,
        SimNetHarness, StrictTlsConfig,
    };
    use bt_sim::SimClock;

    const REAL_IP: &str = "198.51.100.77";

    let harness = SimNetHarness::new(0x0219_0015);
    harness.add_interface("cli", vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))]);
    let Ok(tls) = StrictTlsConfig::with_custom_roots(std::iter::empty()) else {
        panic!("empty RootCertStore must initialize");
    };
    let open = PrivacyPolicy {
        stealth_mode: false,
        ..PrivacyPolicy::default()
    };
    let stealth = PrivacyPolicy {
        stealth_mode: true,
        ..PrivacyPolicy::default()
    };
    let config = TrackerClientConfig {
        announce_ip: Some(REAL_IP.to_owned()),
        ..TrackerClientConfig::default()
    };
    let ctx = AnnounceRuntimeContext {
        real_listen_port: 51413,
        iface_has_v6: true,
        ipv4_override: Some(Ipv4Addr::new(198, 51, 100, 78)),
        ipv6_override: Some(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x78)),
        ..AnnounceRuntimeContext::default()
    };

    let socks = CompartmentPolicy::Proxy {
        kind: ProxyKind::Socks5,
        host: "203.0.113.20".to_owned(),
        port: 1080,
        auth: None,
        proxy_hostnames: true,
        udp_mode: ProxyUdpMode::Socks5UdpAssociate,
        bind_interface: None,
    };
    let http_connect = CompartmentPolicy::Proxy {
        kind: ProxyKind::HttpConnect,
        host: "203.0.113.20".to_owned(),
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
        if_name: "cli".to_owned(),
        address_family: AddressFamilyPolicy::AutoFromInterface,
        strict_kill_switch: true,
        suppress_v6_if_v4_only: true,
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let clearnet = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };

    let query_for = |policy: &CompartmentPolicy, privacy: &PrivacyPolicy, req: &AnnounceRequest| {
        let transport: Arc<dyn NetTransport> =
            Arc::new(harness.transport(policy.clone(), "cli", tls.clone()));
        let client = CompartmentTrackerClient::new(
            transport,
            tls.clone(),
            privacy.clone(),
            Arc::new(SimClock::new()),
        )
        .with_config(config.clone());
        let extras = client.http_announce_extras(req, &ctx, 51413);
        build_http_announce_path_and_query("/announce", req, &extras)
    };

    for is_private in [false, true] {
        for event in [
            TrackerEvent::Started,
            TrackerEvent::None,
            TrackerEvent::Stopped,
        ] {
            let req = AnnounceRequest {
                info_hash: InfoHashV1([0x42_u8; 20]),
                peer_id: PeerId(*b"-DK0300-123456789012"),
                port: 51413,
                uploaded: 0,
                downloaded: 0,
                left: 1024,
                event,
                compact: true,
                numwant: 50,
                is_private,
            };

            for policy in [&socks, &http_connect, &i2p] {
                for privacy in [&open, &stealth] {
                    let query = query_for(policy, privacy, &req);
                    assert!(
                        !query.contains("&ip=") && !query.contains(REAL_IP),
                        "{policy:?} must not emit &ip= (private={is_private}, {event:?}): {query}"
                    );
                    assert!(!query.contains("&ipv4=") && !query.contains("&ipv6="));
                }
            }

            // Outside Proxy/I2P: sent when stealth mode is off, and preserved on `private=1` under stealth;
            // suppressed on public torrents (`is_private == false`) under stealth mode.
            for policy in [&vpn, &clearnet] {
                let query = query_for(policy, &open, &req);
                assert!(
                    query.contains(&format!("&ip={REAL_IP}")),
                    "{policy:?} keeps the configured &ip= (private={is_private}, {event:?}): {query}"
                );
                let stealth_q = query_for(policy, &stealth, &req);
                if is_private {
                    assert!(
                        stealth_q.contains(&format!("&ip={REAL_IP}")),
                        "stealth overrides must not drop &ip= on private=1 under {policy:?}: {stealth_q}"
                    );
                } else {
                    assert!(
                        !stealth_q.contains("&ip="),
                        "stealth mode must suppress &ip= on public torrents under {policy:?}: {stealth_q}"
                    );
                }
            }
        }
    }
}
