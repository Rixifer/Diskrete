//! Clean-Room Kademlia DHT Conformance Suite.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bt_bencode::{BencodeValue, DecodeLimits, DecodeMode, decode, encode_value};
use bt_dht::bep44::DEFAULT_BEP44_TTL_MS;
use bt_dht::{
    AnnounceTargetSpec, Bep44Store, DhtAction, DhtConfig, DhtEngine, DhtError, DhtNodeId,
    ExternalIpVoter, InsertOutcome, KrpcBody, KrpcQuery, KrpcResponse, KrpcWant,
    MAX_CONSECUTIVE_FAILS, NodeStatus, PerIpDosBlocker, RoutingTable, StandardDhtEngine,
    StoredBep44Item, bep44_immutable_target, bep44_mutable_target, build_bep42_node_id_with_r,
    decode_krpc_packet, encode_krpc_error, encode_krpc_query, encode_krpc_response,
    generate_bep42_node_id, sign_bep44_mutable, validate_bep44_value, verify_bep42_node_id,
    verify_bep44_mutable, xor_distance,
};
use bt_metainfo::InfoHashV1;
use bt_net::{AddressFamilyPolicy, CompartmentPolicy, DnsPolicy, ProxyKind, ProxyUdpMode};
use bt_sim::{Clock, DeterministicRng, SimClock, SimRng};
use ed25519_dalek::SigningKey;

fn make_public_ip(seed_idx: u8, host: u8) -> IpAddr {
    // Distinct routable /24 subnets outside RFC 1918 / RFC 6890 bogons.
    IpAddr::V4(Ipv4Addr::new(
        93,
        seed_idx.saturating_add(1),
        10,
        host.max(1),
    ))
}

/// Global token-bucket upload rate limit (±5% of configured ceiling under 100 pkt/s
/// flood with exact `messages_in_dropped + ping_in == 2000`) AND ban-extending per-IP DoS blocker
/// with bounded memory under 100+ spoofed source IPs.
#[test]
fn dht_01_rate_limit_amplification_and_ban_extending_dos_blocker() {
    let clock = SimClock::new();
    let mut rng = SimRng::from_seed(0xD470_0001);

    // Part A: 100 pkt/s ping flood (2,000 packets over 20s) with 400 B/s global upload cap.
    let cfg_rate = DhtConfig {
        enforce_bep42: false,
        dos_blocker_enabled: false,
        upload_rate_limit_bytes_per_sec: Some(400),
        ..DhtConfig::default()
    };
    let mut engine = StandardDhtEngine::with_seed(cfg_rate, 42, None, clock.now_ms());

    let mut total_sent_bytes: u64 = 0;
    for i in 0_u64..2_000 {
        let from_ip = make_public_ip(u8::try_from(i % 200).unwrap_or(0), 1);
        let from = SocketAddr::new(from_ip, 6881);
        let mut sender_id = [0_u8; 20];
        rng.fill_bytes(&mut sender_id);
        let tid = u16::try_from(i & 0xFFFF).unwrap_or(0).to_be_bytes();
        let pkt = encode_krpc_query(
            &tid,
            &KrpcQuery::Ping {
                sender_id: DhtNodeId(sender_id),
            },
            false,
            None,
        );
        if let Ok(actions) = engine.on_packet(from, &pkt, clock.now_ms()) {
            for act in actions {
                if let DhtAction::SendPacket { payload, .. } = act {
                    total_sent_bytes =
                        total_sent_bytes.saturating_add(u64::try_from(payload.len()).unwrap_or(0));
                }
            }
        }
        clock.advance_ms(10);
    }

    // Exact accounting: dropped + accepted pings == 2,000.
    assert_eq!(
        engine
            .stats()
            .messages_in_dropped
            .saturating_add(engine.stats().ping_in),
        2_000
    );
    // Over 20s @ 400 B/s (+ 1s initial 400 B burst = 8,400 B theoretical max),
    // steady-state average rate after subtracting 1s burst stays within ±5% of 400 B/s (8,000 B).
    let steady_bytes = total_sent_bytes.saturating_sub(400);
    assert!(
        (7_600..=8_400).contains(&steady_bytes),
        "steady outbound bytes {steady_bytes} outside ±5% of 8,000 B (total={total_sent_bytes})"
    );

    // Part B: Per-IP DoS blocker triggers ban, EXTENDS ban on continued flooding,
    // and caps tracked IP memory across 100+ spoofed source IPs.
    let dos_clock = SimClock::new();
    let cfg_dos = DhtConfig {
        enforce_bep42: false,
        dos_blocker_enabled: true,
        dos_window_ms: 1_000,
        dos_max_packets_per_window: 5,
        dos_ban_duration_ms: 10_000,
        dos_max_tracked_ips: 64,
        upload_rate_limit_bytes_per_sec: None,
        ..DhtConfig::default()
    };
    let mut dos_engine = StandardDhtEngine::with_seed(cfg_dos, 43, None, dos_clock.now_ms());
    let flooder = SocketAddr::new(make_public_ip(10, 5), 6881);
    let mut flood_id = [0_u8; 20];
    rng.fill_bytes(&mut flood_id);
    let ping_pkt = encode_krpc_query(
        b"aa",
        &KrpcQuery::Ping {
            sender_id: DhtNodeId(flood_id),
        },
        false,
        None,
    );

    for _ in 0..5 {
        assert!(
            dos_engine
                .on_packet(flooder, &ping_pkt, dos_clock.now_ms())
                .is_ok()
        );
    }
    // 6th packet inside 1s window triggers ban until t = 10_000 ms.
    assert_eq!(
        dos_engine.on_packet(flooder, &ping_pkt, dos_clock.now_ms()),
        Err(DhtError::RateLimited)
    );
    // Continued flood at t = 9_000 ms MUST extend ban until t = 19_000 ms!
    dos_clock.advance_to_ms(9_000);
    assert_eq!(
        dos_engine.on_packet(flooder, &ping_pkt, dos_clock.now_ms()),
        Err(DhtError::RateLimited)
    );
    // At t = 15_000 ms (past original 10_000 ms ban), flooder MUST still be banned!
    dos_clock.advance_to_ms(15_000);
    assert_eq!(
        dos_engine.on_packet(flooder, &ping_pkt, dos_clock.now_ms()),
        Err(DhtError::RateLimited)
    );

    // Flood with 150 distinct spoofed IPs -> memory strictly bounded to `dos_max_tracked_ips = 64`.
    for idx in 0_u8..150 {
        let spoof = SocketAddr::new(make_public_ip(idx, 7), 6881);
        let _ = dos_engine.on_packet(spoof, &ping_pkt, dos_clock.now_ms());
    }
    assert!(dos_engine.dos_tracked_ips() <= 64);
}

/// BEP 42 CRC32C node-ID enforcement, bogon/port-0 rejection, Sybil-resistant
/// external IP voting, and BEP 44 immutable + mutable Ed25519 item storage via KRPC.
#[test]
fn dht_02_bep42_node_id_bogon_filtering_sybil_voting_and_bep44() {
    let mut rng = SimRng::from_seed(0xD470_0002);
    let clock = SimClock::new();

    // 1. BEP 42 IPv4 & IPv6 vectors + routing table enforcement.
    let v4_pub = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let v6_pub = IpAddr::V6(Ipv6Addr::new(0x2606, 0x2800, 0x0220, 1, 0, 0, 0, 0x248));
    let id_v4 = generate_bep42_node_id(v4_pub, &mut rng);
    let id_v6 = generate_bep42_node_id(v6_pub, &mut rng);
    assert_eq!(verify_bep42_node_id(id_v4, v4_pub), Ok(()));
    assert_eq!(verify_bep42_node_id(id_v6, v6_pub), Ok(()));

    let cfg = DhtConfig {
        enforce_bep42: true,
        strict_bep42_responses: true,
        allow_bogon_contacts: false,
        ..DhtConfig::default()
    };
    let mut engine = StandardDhtEngine::with_seed(cfg, 99, Some(v4_pub), clock.now_ms());
    assert_eq!(verify_bep42_node_id(engine.node_id(), v4_pub), Ok(()));

    // Reject bogons (RFC 1918, loopback, multicast, 169.254) and port 0.
    for bogon in [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 6881),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 6881),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)), 6881),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 6881),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 6881),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)), 6881),
        SocketAddr::new(v4_pub, 0),
    ] {
        let bid = build_bep42_node_id_with_r(bogon.ip(), 3, [0x22; 20]);
        assert_eq!(
            engine.insert_node(bid, bogon, clock.now_ms()),
            Err(DhtError::InvalidPacket)
        );
    }

    // Reject invalid BEP 42 node ID.
    let mut forged = id_v4;
    forged.0[0] ^= 0x80;
    assert_eq!(
        engine.insert_node(forged, SocketAddr::new(v4_pub, 6881), clock.now_ms()),
        Err(DhtError::InvalidBep42Id)
    );
    assert_eq!(
        engine.insert_node(id_v4, SocketAddr::new(v4_pub, 6881), clock.now_ms()),
        Ok(InsertOutcome::Inserted)
    );

    // 2. Sybil-resistant external IP majority voting:
    // 10 peers all in `198.51.100.0/24` lie claiming `8.8.8.8` -> counts as ONLY 1 subnet vote!
    let mut voter = ExternalIpVoter::new(64, 4);
    let bogus_claim = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    for host in 1_u8..=10 {
        let sybil_voter = IpAddr::V4(Ipv4Addr::new(198, 51, 100, host));
        assert_eq!(voter.record_vote(sybil_voter, bogus_claim), None);
    }
    // 3 honest peers from distinct `/24` subnets vote `93.184.216.34` -> wins strict majority (3 vs 1)!
    for net_octet in 1_u8..=3 {
        let honest = make_public_ip(net_octet, 10);
        let res = voter.record_vote(honest, v4_pub);
        if net_octet < 3 {
            assert_eq!(res, None);
        } else {
            assert_eq!(res, Some(v4_pub));
        }
    }
    assert_eq!(voter.consensus_v4(), Some(Ipv4Addr::new(93, 184, 216, 34)));

    // 3. BEP 44 mutable & immutable KRPC put/get flow over `on_packet`.
    let peer = SocketAddr::new(make_public_ip(50, 2), 6881);
    let peer_id = generate_bep42_node_id(peer.ip(), &mut rng);
    let token = engine.issue_token_for_ip(peer.ip());
    let sk = SigningKey::from_bytes(&[0x55_u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let raw_v = encode_value(&BencodeValue::from_utf8("verified-bep44-payload"));
    let sig = sign_bep44_mutable(&sk, b"s", 1, &raw_v).unwrap_or([0; 64]);

    // Invalid signature in KRPC `put` fails with `SignatureInvalid`.
    let mut bad_sig = sig;
    bad_sig[1] ^= 0xFF;
    let bad_put = encode_krpc_query(
        b"p1",
        &KrpcQuery::PutItem {
            sender_id: peer_id,
            token: token.clone(),
            raw_v: raw_v.clone(),
            public_key: Some(pk),
            salt: b"s".to_vec(),
            seq: Some(1),
            cas: None,
            signature: Some(bad_sig),
        },
        false,
        None,
    );
    assert_eq!(
        engine.on_packet(peer, &bad_put, clock.now_ms()),
        Err(DhtError::SignatureInvalid)
    );

    // Valid signed `put` succeeds and is retrievable via `get`.
    let good_put = encode_krpc_query(
        b"p2",
        &KrpcQuery::PutItem {
            sender_id: peer_id,
            token,
            raw_v: raw_v.clone(),
            public_key: Some(pk),
            salt: b"s".to_vec(),
            seq: Some(1),
            cas: None,
            signature: Some(sig),
        },
        false,
        None,
    );
    assert!(engine.on_packet(peer, &good_put, clock.now_ms()).is_ok());
    let target = bt_dht::bep44_mutable_target(&pk, b"s");
    let get_q = encode_krpc_query(
        b"g1",
        &KrpcQuery::GetItem {
            sender_id: peer_id,
            target,
            seq: None,
        },
        false,
        None,
    );
    let get_acts = engine
        .on_packet(peer, &get_q, clock.now_ms())
        .unwrap_or_default();
    assert_eq!(get_acts.len(), 1);
    if let Some(DhtAction::SendPacket { payload, .. }) = get_acts.first() {
        let decoded = decode_krpc_packet(payload);
        assert!(matches!(
            decoded.map(|m| m.body),
            Ok(KrpcBody::Response(ref r)) if r.raw_v.as_deref() == Some(raw_v.as_slice())
        ));
    }
}

/// Hostile KRPC packet decoding, unsolicited responses dropped, `announce_peer`
/// rotating IP-bound tokens + `port=0` rejection + `implied_port=1`, BEP 32 `nodes6`/`want`,
/// BEP 43 `ro=1`, BEP 51 `sample_infohashes`, and bootstrap `"bs": 1` format.
#[test]
fn dht_03_hostile_krpc_unsolicited_tokens_bep32_bep43_bep51() {
    let clock = SimClock::new();
    let mut rng = SimRng::from_seed(0xD470_0003);
    let cfg = DhtConfig {
        enforce_bep42: false,
        dos_blocker_enabled: false,
        upload_rate_limit_bytes_per_sec: None,
        token_rotate_interval_ms: 300_000,
        ..DhtConfig::default()
    };
    let mut engine = StandardDhtEngine::with_seed(cfg, 100, None, clock.now_ms());

    // 1. Bootstrap packet carries `"bs": 1` in `"a"`.
    let bs_node = SocketAddr::new(make_public_ip(1, 1), 25401);
    let bs_acts = engine
        .bootstrap(&[bs_node], clock.now_ms())
        .unwrap_or_default();
    assert_eq!(bs_acts.len(), 1);
    if let Some(DhtAction::SendPacket { payload, .. }) = bs_acts.first() {
        let doc = decode(payload, DecodeMode::LenientV1, DecodeLimits::dht())
            .unwrap_or_else(|e| panic!("bootstrap bencode invalid: {e}"));
        let bs_flag = doc
            .root()
            .as_dict()
            .and_then(|d| d.get_dict(b"a"))
            .and_then(|a| a.get_int(b"bs"));
        assert_eq!(bs_flag, Some(1));
    }

    // 2. Unsolicited responses and unknown transaction IDs dropped silently (zero routing inserts / peers).
    let unsolicited_src = SocketAddr::new(make_public_ip(2, 2), 6881);
    let mut resp = bt_dht::KrpcResponse::with_sender(DhtNodeId([0x77_u8; 20]));
    resp.values = vec![SocketAddr::new(make_public_ip(3, 3), 51413)];
    let unsol_pkt = encode_krpc_response(b"zz", &resp, None, false, None);
    let unsol_res = engine.on_packet(unsolicited_src, &unsol_pkt, clock.now_ms());
    assert_eq!(unsol_res, Ok(Vec::new()));
    assert_eq!(engine.stats().unsolicited_responses_dropped, 1);
    assert_eq!(engine.routing_table_len(), 0);

    // 3. BEP 43 `ro=1` query receives reply yet is NEVER inserted into routing table.
    let ro_peer = SocketAddr::new(make_public_ip(4, 4), 6881);
    let ro_ping = encode_krpc_query(
        b"ro",
        &KrpcQuery::Ping {
            sender_id: DhtNodeId([0x88_u8; 20]),
        },
        true,
        None,
    );
    assert!(engine.on_packet(ro_peer, &ro_ping, clock.now_ms()).is_ok());
    assert_eq!(engine.routing_table_len(), 0);

    // 4. `announce_peer` IP-bound token validation, `port=0` rejection, `implied_port=1`, and rotation expiry.
    let peer = SocketAddr::new(make_public_ip(5, 5), 55555);
    let other_ip_peer = SocketAddr::new(make_public_ip(6, 6), 55555);
    let ih = InfoHashV1([0xAA_u8; 20]);
    let valid_token = engine.issue_token_for_ip(peer.ip());
    let wrong_ip_token = engine.issue_token_for_ip(other_ip_peer.ip());

    let bad_tok_ann = encode_krpc_query(
        b"a1",
        &KrpcQuery::AnnouncePeer {
            sender_id: DhtNodeId([0x12_u8; 20]),
            info_hash: ih,
            port: 6881,
            implied_port: false,
            token: wrong_ip_token,
            is_seed: false,
        },
        false,
        None,
    );
    assert!(engine.on_packet(peer, &bad_tok_ann, clock.now_ms()).is_ok());
    assert_eq!(engine.stats().invalid_announce_tokens, 1);

    // `port=0` without `implied_port` rejected cleanly.
    let port_zero_ann = encode_krpc_query(
        b"a2",
        &KrpcQuery::AnnouncePeer {
            sender_id: DhtNodeId([0x12_u8; 20]),
            info_hash: ih,
            port: 0,
            implied_port: false,
            token: valid_token.clone(),
            is_seed: false,
        },
        false,
        None,
    );
    assert!(
        engine
            .on_packet(peer, &port_zero_ann, clock.now_ms())
            .is_ok()
    );
    assert_eq!(engine.stats().rejected_port_zero, 1);

    // `implied_port=1` stores `peer.port()` (`55555`) even if `port` field was 0/bogus!
    let implied_ann = encode_krpc_query(
        b"a3",
        &KrpcQuery::AnnouncePeer {
            sender_id: DhtNodeId([0x12_u8; 20]),
            info_hash: ih,
            port: 1234,
            implied_port: true,
            token: valid_token.clone(),
            is_seed: true,
        },
        false,
        None,
    );
    assert!(engine.on_packet(peer, &implied_ann, clock.now_ms()).is_ok());

    // Query `get_peers` from another peer and verify stored peer port is `55555` (`implied_port=1`).
    let querier = SocketAddr::new(make_public_ip(7, 7), 6881);
    let get_q = encode_krpc_query(
        b"gp",
        &KrpcQuery::GetPeers {
            sender_id: DhtNodeId([0x13_u8; 20]),
            info_hash: ih,
            want: KrpcWant { n4: true, n6: true },
        },
        false,
        None,
    );
    let gp_acts = engine
        .on_packet(querier, &get_q, clock.now_ms())
        .unwrap_or_default();
    if let Some(DhtAction::SendPacket { payload, .. }) = gp_acts.first() {
        let dec = decode_krpc_packet(payload);
        assert!(matches!(
            dec.map(|m| m.body),
            Ok(KrpcBody::Response(ref r)) if r.values == vec![peer]
        ));
    } else {
        panic!("expected get_peers response");
    }

    // Rotate token secret twice -> old token expires!
    clock.advance_ms(300_000);
    let _ = engine.on_tick(clock.now_ms());
    clock.advance_ms(300_000);
    let _ = engine.on_tick(clock.now_ms());
    let expired_ann = encode_krpc_query(
        b"a4",
        &KrpcQuery::AnnouncePeer {
            sender_id: DhtNodeId([0x12_u8; 20]),
            info_hash: ih,
            port: 6881,
            implied_port: false,
            token: valid_token,
            is_seed: false,
        },
        false,
        None,
    );
    assert!(engine.on_packet(peer, &expired_ann, clock.now_ms()).is_ok());
    assert_eq!(engine.stats().invalid_announce_tokens, 2);

    // 5. BEP 51 `sample_infohashes` returns stored infohash and enforces interval cooldown.
    let sample_q = encode_krpc_query(
        b"s1",
        &KrpcQuery::SampleInfoHashes {
            sender_id: DhtNodeId([0x14_u8; 20]),
            target: ih.0,
        },
        false,
        None,
    );
    let s_acts = engine
        .on_packet(querier, &sample_q, clock.now_ms())
        .unwrap_or_default();
    if let Some(DhtAction::SendPacket { payload, .. }) = s_acts.first() {
        let dec = decode_krpc_packet(payload);
        assert!(matches!(
            dec.map(|m| m.body),
            Ok(KrpcBody::Response(ref r)) if r.samples.contains(&ih) && r.sample_interval == Some(300)
        ));
    }

    // Hostile malformed packet returns InvalidPacket cleanly.
    let mut junk = [0_u8; 32];
    rng.fill_bytes(&mut junk);
    assert_eq!(
        engine.on_packet(querier, &junk, clock.now_ms()),
        Err(DhtError::InvalidPacket)
    );
}

/// `private=1` & `NetworkCompartment` isolation, stealth mode `"v"` scrubbing,
/// and multi-homing / socket teardown race at the exact 2-second timeout boundary.
#[test]
fn dht_04_private_compartment_stealth_and_socket_teardown_race() {
    let clock = SimClock::new();
    let mut rng = SimRng::from_seed(0xD470_0004);
    let ih = InfoHashV1([0x55_u8; 20]);

    // 1. BEP 27 private=1 blocks get_peers cleanly.
    let mut clearnet = StandardDhtEngine::with_seed(
        DhtConfig {
            enforce_bep42: false,
            ..DhtConfig::default()
        },
        1,
        None,
        clock.now_ms(),
    );
    assert_eq!(
        clearnet.get_peers(ih, true, clock.now_ms()),
        Err(DhtError::DisabledByPrivateFlag)
    );

    // 2. Compartment isolation: HTTP CONNECT, SOCKS5 UDP disabled, I2P SAM, and downed VPN kill-switch.
    for blocked_policy in [
        CompartmentPolicy::Proxy {
            kind: ProxyKind::HttpConnect,
            host: "198.51.100.1".to_owned(),
            port: 8080,
            auth: None,
            proxy_hostnames: true,
            udp_mode: ProxyUdpMode::Disabled,
            bind_interface: None,
        },
        CompartmentPolicy::Proxy {
            kind: ProxyKind::Socks5,
            host: "198.51.100.1".to_owned(),
            port: 1080,
            auth: None,
            proxy_hostnames: true,
            udp_mode: ProxyUdpMode::Disabled,
            bind_interface: None,
        },
        CompartmentPolicy::I2pSam {
            sam_endpoint: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 7656),
        },
    ] {
        let mut eng = StandardDhtEngine::with_seed(
            DhtConfig {
                compartment_policy: blocked_policy,
                ..DhtConfig::default()
            },
            2,
            None,
            clock.now_ms(),
        );
        assert_eq!(
            eng.get_peers(ih, false, clock.now_ms()),
            Err(DhtError::DisabledByCompartment)
        );
        assert!(eng.on_tick(clock.now_ms()).is_empty());
    }

    // VPN interface IPv4-only suppresses IPv6 packets; kill-switch down disables DHT immediately.
    let mut vpn_eng = StandardDhtEngine::with_seed(
        DhtConfig {
            compartment_policy: CompartmentPolicy::VpnInterface {
                if_name: "tun0".to_owned(),
                address_family: AddressFamilyPolicy::Ipv4Only,
                strict_kill_switch: true,
                suppress_v6_if_v4_only: true,
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            enforce_bep42: false,
            ..DhtConfig::default()
        },
        3,
        None,
        clock.now_ms(),
    );
    let v6_peer = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2606, 0x2800, 1, 0, 0, 0, 0, 1)),
        6881,
    );
    let ping_q = encode_krpc_query(
        b"v6",
        &KrpcQuery::Ping {
            sender_id: DhtNodeId([0x99; 20]),
        },
        false,
        None,
    );
    assert_eq!(
        vpn_eng.on_packet(v6_peer, &ping_q, clock.now_ms()),
        Err(DhtError::DisabledByCompartment)
    );
    vpn_eng.set_compartment_ready(false);
    assert_eq!(
        vpn_eng.get_peers(ih, false, clock.now_ms()),
        Err(DhtError::DisabledByCompartment)
    );

    // 3. Multi-instance isolation & stealth mode `"v"` scrubbing.
    let mut stealth_eng = StandardDhtEngine::with_seed(
        DhtConfig {
            enforce_bep42: false,
            ..DhtConfig::default()
        },
        4,
        None,
        clock.now_ms(),
    );
    assert_ne!(clearnet.node_id(), stealth_eng.node_id());
    stealth_eng.set_stealth_mode(true);
    let q_src = SocketAddr::new(make_public_ip(12, 1), 6881);
    let out_acts = stealth_eng
        .on_packet(q_src, &ping_q, clock.now_ms())
        .unwrap_or_default();
    if let Some(DhtAction::SendPacket { payload, .. }) = out_acts.first() {
        let dec = decode_krpc_packet(payload).unwrap_or_else(|e| panic!("decode failed: {e}"));
        assert!(dec.version.is_none());
        assert!(dec.external_ip.is_none());
    } else {
        panic!("expected stealth ping reply");
    }

    // 4. Socket teardown & 2-second timeout boundary race:
    // Rapidly add/remove sockets while lookups & pending queries expire at exact t=2000ms.
    let mut race_eng = StandardDhtEngine::with_seed(
        DhtConfig {
            enforce_bep42: false,
            query_timeout_ms: 2_000,
            ..DhtConfig::default()
        },
        5,
        None,
        clock.now_ms(),
    );
    for i in 0_u8..12 {
        let ep = SocketAddr::new(make_public_ip(i.saturating_add(20), 1), 6881);
        let mut id = [0_u8; 20];
        rng.fill_bytes(&mut id);
        let _ = race_eng.insert_node(DhtNodeId(id), ep, clock.now_ms());
    }

    race_eng.add_socket(1, SocketAddr::new(make_public_ip(100, 1), 6881));
    let lookup_acts = race_eng
        .get_peers(ih, false, clock.now_ms())
        .unwrap_or_default();
    assert!(!lookup_acts.is_empty());
    assert!(race_eng.active_query_count() > 0);

    // Delete socket 1 at the EXACT 2-second timeout boundary (`t = 2000ms`), then run `on_tick(2000)`
    // and rapidly add/remove socket 2..10 without panics or leaked tasks/queries.
    clock.advance_ms(2_000);
    race_eng.remove_socket(1);
    assert_eq!(race_eng.active_query_count(), 0);
    let tick_acts = race_eng.on_tick(clock.now_ms());
    assert!(tick_acts.is_empty());

    for sock_id in 2_u64..=10 {
        race_eng.add_socket(
            sock_id,
            SocketAddr::new(
                make_public_ip(101, u8::try_from(sock_id).unwrap_or(2)),
                6881,
            ),
        );
        let _ = race_eng.get_peers(
            InfoHashV1([u8::try_from(sock_id).unwrap_or(1); 20]),
            false,
            clock.now_ms(),
        );
        race_eng.remove_socket(sock_id);
        let _ = race_eng.on_tick(clock.now_ms());
    }
    race_eng.shutdown();
    assert_eq!(race_eng.socket_count(), 0);
    assert_eq!(race_eng.active_query_count(), 0);
}

#[test]
fn daybreak_private_cancel_lookup_drops_inflight_and_ignores_delayed_response() {
    let clock = SimClock::new();
    let mut eng = StandardDhtEngine::with_seed(
        DhtConfig {
            enforce_bep42: false,
            allow_bogon_contacts: true,
            ..DhtConfig::default()
        },
        777,
        None,
        clock.now_ms(),
    );
    let peer_addr: SocketAddr = "203.0.113.44:6881"
        .parse()
        .unwrap_or_else(|_| SocketAddr::from(([203, 0, 113, 44], 6881)));
    let remote_id = DhtNodeId([0x5A_u8; 20]);
    let _ = eng.insert_node(remote_id, peer_addr, clock.now_ms());
    eng.add_socket(1, SocketAddr::from(([198, 51, 100, 10], 6881)));

    let ih = InfoHashV1([0xCD_u8; 20]);
    let acts = eng
        .get_peers(ih, false, clock.now_ms())
        .unwrap_or_else(|e| panic!("get_peers failed: {e}"));
    assert!(!acts.is_empty());
    assert!(eng.active_query_count() > 0);

    let tid = match acts.first() {
        Some(DhtAction::SendPacket { payload, .. }) => {
            let dec = decode_krpc_packet(payload).unwrap_or_else(|e| panic!("decode: {e}"));
            assert_eq!(
                bt_dht::krpc_query_info_hash(payload),
                Some(ih),
                "krpc_query_info_hash must identify target info_hash"
            );
            dec.tid
        }
        other => panic!("expected SendPacket, got {other:?}"),
    };

    // Cancel lookup synchronously upon private=1 lockdown.
    eng.cancel_lookup(ih);
    assert_eq!(eng.active_query_count(), 0);

    // Delayed UDP get_peers response containing nodes & values must produce NO further actions!
    let delayed_resp = bt_dht::encode_krpc_response(
        &tid,
        &bt_dht::KrpcResponse {
            sender_id: remote_id,
            token: Some(b"tok".to_vec()),
            nodes: vec![bt_dht::CompactNode {
                id: DhtNodeId([0x66_u8; 20]),
                addr: SocketAddr::from(([203, 0, 113, 99], 6881)),
            }],
            nodes6: Vec::new(),
            values: vec![SocketAddr::from(([198, 51, 100, 77], 51413))],
            raw_v: None,
            public_key: None,
            seq: None,
            signature: None,
            samples: Vec::new(),
            sample_interval: None,
            sample_num: None,
        },
        None,
        false,
        None,
    );
    let res = eng.on_packet(peer_addr, &delayed_resp, clock.now_ms().saturating_add(10));
    let follow_ups = res.unwrap_or_default();
    assert!(
        follow_ups.is_empty(),
        "delayed response after cancel_lookup must emit 0 actions, got {follow_ups:?}"
    );
}

#[test]
fn sec19_send_announce_peer_blocked_for_private_flag_and_tracked_hash() {
    let clock = SimClock::new();
    let mut eng = StandardDhtEngine::with_seed(
        DhtConfig {
            enforce_bep42: false,
            allow_bogon_contacts: true,
            ..DhtConfig::default()
        },
        778,
        None,
        clock.now_ms(),
    );
    let peer_addr = SocketAddr::from(([203, 0, 113, 44], 6881));
    let ih_direct = InfoHashV1([0xE1_u8; 20]);
    let res_direct = eng.send_announce_peer(
        peer_addr,
        bt_dht::AnnouncePeerParams {
            info_hash: ih_direct,
            port: 51_413,
            implied_port: false,
            token: b"tok".to_vec(),
            is_seed: true,
            is_private: true,
        },
        clock.now_ms(),
    );
    assert_eq!(res_direct, Err(DhtError::DisabledByPrivateFlag));

    // Also verify tracked private hash via get_peers(..., true) blocks late announce_peer.
    let ih_tracked = InfoHashV1([0xE2_u8; 20]);
    assert_eq!(
        eng.get_peers(ih_tracked, true, clock.now_ms()),
        Err(DhtError::DisabledByPrivateFlag)
    );
    let res_tracked = eng.send_announce_peer(
        peer_addr,
        bt_dht::AnnouncePeerParams {
            info_hash: ih_tracked,
            port: 51_413,
            implied_port: false,
            token: b"tok".to_vec(),
            is_seed: false,
            is_private: false,
        },
        clock.now_ms(),
    );
    assert_eq!(res_tracked, Err(DhtError::DisabledByPrivateFlag));
}

#[test]
fn bep5_get_peers_with_announce_emits_announce_peer_for_public_and_blocks_private() {
    let clock = SimClock::new();
    let responder_id = DhtNodeId([0x44_u8; 20]);
    let responder_addr = SocketAddr::new(make_public_ip(44, 4), 6881);
    let target_ih = InfoHashV1([0x55_u8; 20]);

    let mut eng = StandardDhtEngine::with_seed(
        DhtConfig {
            enforce_bep42: false,
            strict_bep42_responses: false,
            ..DhtConfig::default()
        },
        4444,
        None,
        clock.now_ms(),
    );
    assert!(
        eng.insert_node(responder_id, responder_addr, clock.now_ms())
            .is_ok()
    );

    let query_actions = eng
        .get_peers_with_announce(
            target_ih,
            false,
            Some(bt_dht::AnnounceTargetSpec {
                port: 51_413,
                implied_port: false,
                is_seed: true,
            }),
            clock.now_ms(),
        )
        .unwrap_or_else(|e| panic!("get_peers_with_announce: {e}"));
    let Some(DhtAction::SendPacket { payload, .. }) = query_actions.first() else {
        panic!("expected outbound get_peers query");
    };
    let decoded_q = decode_krpc_packet(payload).unwrap_or_else(|e| panic!("decode query: {e}"));
    assert!(matches!(
        decoded_q.body,
        KrpcBody::Query(KrpcQuery::GetPeers { .. })
    ));

    let token = b"write-token-55".to_vec();
    let resp_pkt = encode_krpc_response(
        &decoded_q.tid,
        &bt_dht::KrpcResponse {
            sender_id: responder_id,
            token: Some(token.clone()),
            nodes: Vec::new(),
            nodes6: Vec::new(),
            values: Vec::new(),
            raw_v: None,
            public_key: None,
            seq: None,
            signature: None,
            samples: Vec::new(),
            sample_interval: None,
            sample_num: None,
        },
        None,
        false,
        None,
    );
    clock.advance_ms(10);
    let reply_actions = eng
        .on_packet(responder_addr, &resp_pkt, clock.now_ms())
        .unwrap_or_else(|e| panic!("on_packet get_peers resp: {e}"));
    let mut saw_announce = false;
    for act in &reply_actions {
        if let DhtAction::SendPacket { to, payload } = act {
            let decoded_a =
                decode_krpc_packet(payload).unwrap_or_else(|e| panic!("decode announce: {e}"));
            if let KrpcBody::Query(KrpcQuery::AnnouncePeer {
                info_hash,
                port,
                implied_port,
                token: got_tok,
                is_seed,
                ..
            }) = decoded_a.body
            {
                assert_eq!(*to, responder_addr);
                assert_eq!(info_hash, target_ih);
                assert_eq!(port, 51_413);
                assert!(!implied_port);
                assert_eq!(got_tok, token);
                assert!(is_seed);
                saw_announce = true;
            }
        }
    }
    assert!(
        saw_announce,
        "expected automatic BEP 5 announce_peer after get_peers token reply"
    );
    assert_eq!(eng.stats().announce_peer_out, 1);

    // Read-only mode must never emit announce_peer.
    let mut ro_eng = StandardDhtEngine::with_seed(
        DhtConfig {
            enforce_bep42: false,
            strict_bep42_responses: false,
            read_only: true,
            ..DhtConfig::default()
        },
        4445,
        None,
        clock.now_ms(),
    );
    assert!(
        ro_eng
            .insert_node(responder_id, responder_addr, clock.now_ms())
            .is_ok()
    );
    let ro_q_acts = ro_eng
        .get_peers_with_announce(
            target_ih,
            false,
            Some(bt_dht::AnnounceTargetSpec {
                port: 51_413,
                implied_port: false,
                is_seed: true,
            }),
            clock.now_ms(),
        )
        .unwrap_or_else(|e| panic!("ro get_peers_with_announce: {e}"));
    let Some(DhtAction::SendPacket { payload: ro_q, .. }) = ro_q_acts.first() else {
        panic!("expected ro get_peers");
    };
    let ro_tid = decode_krpc_packet(ro_q)
        .unwrap_or_else(|e| panic!("ro decode: {e}"))
        .tid;
    let ro_resp = encode_krpc_response(
        &ro_tid,
        &bt_dht::KrpcResponse {
            sender_id: responder_id,
            token: Some(b"ro-tok".to_vec()),
            nodes: Vec::new(),
            nodes6: Vec::new(),
            values: Vec::new(),
            raw_v: None,
            public_key: None,
            seq: None,
            signature: None,
            samples: Vec::new(),
            sample_interval: None,
            sample_num: None,
        },
        None,
        false,
        None,
    );
    let ro_after = ro_eng
        .on_packet(responder_addr, &ro_resp, clock.now_ms())
        .unwrap_or_else(|e| panic!("ro on_packet: {e}"));
    assert!(ro_after.is_empty());
    assert_eq!(ro_eng.stats().announce_peer_out, 0);

    // Private=1 or mark_private refuses lookup and purges pending queries/tokens.
    let priv_ih = InfoHashV1([0x66_u8; 20]);
    assert_eq!(
        eng.get_peers_with_announce(
            priv_ih,
            true,
            Some(bt_dht::AnnounceTargetSpec {
                port: 51_413,
                implied_port: false,
                is_seed: false,
            }),
            clock.now_ms()
        ),
        Err(DhtError::DisabledByPrivateFlag)
    );
}

#[test]
fn h16_get_peers_krpc_error_and_bep42_rejection_decrement_inflight_and_flush_announce() {
    // Part A: GetPeers lookup receiving KRPC Error decrements in_flight to 0 and flushes announce_peer.
    let clock = SimClock::new();
    let ih = InfoHashV1([0x71_u8; 20]);
    let node_a_id = DhtNodeId([0x11_u8; 20]);
    let node_a_addr = SocketAddr::new(make_public_ip(10, 1), 6881);
    let node_b_id = DhtNodeId([0x22_u8; 20]);
    let node_b_addr = SocketAddr::new(make_public_ip(11, 1), 6881);

    let mut eng = StandardDhtEngine::with_seed(
        DhtConfig {
            enforce_bep42: false,
            strict_bep42_responses: false,
            dos_blocker_enabled: false,
            upload_rate_limit_bytes_per_sec: None,
            ..DhtConfig::default()
        },
        7101,
        None,
        clock.now_ms(),
    );
    assert!(
        eng.insert_node(node_a_id, node_a_addr, clock.now_ms())
            .is_ok()
    );
    assert!(
        eng.insert_node(node_b_id, node_b_addr, clock.now_ms())
            .is_ok()
    );

    let query_actions = eng
        .get_peers_with_announce(
            ih,
            false,
            Some(AnnounceTargetSpec {
                port: 51_413,
                implied_port: false,
                is_seed: true,
            }),
            clock.now_ms(),
        )
        .unwrap_or_else(|e| panic!("get_peers_with_announce: {e}"));

    let mut tid_a = None;
    let mut tid_b = None;
    for act in &query_actions {
        if let DhtAction::SendPacket { to, payload } = act {
            let dec = decode_krpc_packet(payload).unwrap_or_else(|e| panic!("decode query: {e}"));
            if *to == node_a_addr {
                tid_a = Some(dec.tid);
            } else if *to == node_b_addr {
                tid_b = Some(dec.tid);
            }
        }
    }
    let tid_a = tid_a.unwrap_or_else(|| panic!("expected query to node_a"));
    let tid_b = tid_b.unwrap_or_else(|| panic!("expected query to node_b"));
    assert_eq!(eng.active_query_count(), 2);

    // node_a replies with a write token while node_b is still in flight -> no announce_peer yet.
    let resp_a = encode_krpc_response(
        &tid_a,
        &KrpcResponse {
            token: Some(b"tok-a".to_vec()),
            ..KrpcResponse::with_sender(node_a_id)
        },
        None,
        false,
        None,
    );
    clock.advance_ms(10);
    let after_a = eng
        .on_packet(node_a_addr, &resp_a, clock.now_ms())
        .unwrap_or_else(|e| panic!("on_packet node_a: {e}"));
    assert!(after_a.is_empty());
    assert_eq!(eng.stats().announce_peer_out, 0);

    // node_b replies with a KRPC Error -> in_flight drops to 0 and announce_peer is flushed to node_a.
    let err_b = encode_krpc_error(&tid_b, 202, "server error", None);
    clock.advance_ms(10);
    let after_b = eng
        .on_packet(node_b_addr, &err_b, clock.now_ms())
        .unwrap_or_else(|e| panic!("on_packet node_b error: {e}"));
    assert_eq!(eng.stats().announce_peer_out, 1);
    assert!(after_b.iter().any(|act| {
        matches!(
            act,
            DhtAction::SendPacket { to, payload }
                if *to == node_a_addr
                    && matches!(
                        decode_krpc_packet(payload).map(|m| m.body),
                        Ok(KrpcBody::Query(KrpcQuery::AnnouncePeer { info_hash, port: 51_413, .. }))
                            if info_hash == ih
                    )
        )
    }));

    // Part B: GetPeers lookup receiving strict_bep42_responses rejection decrements in_flight to 0 and flushes announce_peer.
    let mut rng = SimRng::from_seed(0x4242_0016);
    let bep_a_addr = SocketAddr::new(make_public_ip(20, 2), 6881);
    let bep_b_addr = SocketAddr::new(make_public_ip(21, 2), 6881);
    let bep_a_id = generate_bep42_node_id(bep_a_addr.ip(), &mut rng);
    let bep_b_id = generate_bep42_node_id(bep_b_addr.ip(), &mut rng);

    let mut strict_eng = StandardDhtEngine::with_seed(
        DhtConfig {
            enforce_bep42: true,
            strict_bep42_responses: true,
            dos_blocker_enabled: false,
            upload_rate_limit_bytes_per_sec: None,
            ..DhtConfig::default()
        },
        7102,
        None,
        clock.now_ms(),
    );
    assert!(
        strict_eng
            .insert_node(bep_a_id, bep_a_addr, clock.now_ms())
            .is_ok()
    );
    assert!(
        strict_eng
            .insert_node(bep_b_id, bep_b_addr, clock.now_ms())
            .is_ok()
    );

    let strict_queries = strict_eng
        .get_peers_with_announce(
            ih,
            false,
            Some(AnnounceTargetSpec {
                port: 51_413,
                implied_port: false,
                is_seed: false,
            }),
            clock.now_ms(),
        )
        .unwrap_or_else(|e| panic!("strict get_peers_with_announce: {e}"));

    let mut strict_tid_a = None;
    let mut strict_tid_b = None;
    for act in &strict_queries {
        if let DhtAction::SendPacket { to, payload } = act {
            let dec = decode_krpc_packet(payload).unwrap_or_else(|e| panic!("decode query: {e}"));
            if *to == bep_a_addr {
                strict_tid_a = Some(dec.tid);
            } else if *to == bep_b_addr {
                strict_tid_b = Some(dec.tid);
            }
        }
    }
    let strict_tid_a = strict_tid_a.unwrap_or_else(|| panic!("expected strict query to bep_a"));
    let strict_tid_b = strict_tid_b.unwrap_or_else(|| panic!("expected strict query to bep_b"));

    let strict_resp_a = encode_krpc_response(
        &strict_tid_a,
        &KrpcResponse {
            token: Some(b"strict-tok".to_vec()),
            ..KrpcResponse::with_sender(bep_a_id)
        },
        None,
        false,
        None,
    );
    clock.advance_ms(10);
    let strict_after_a = strict_eng
        .on_packet(bep_a_addr, &strict_resp_a, clock.now_ms())
        .unwrap_or_else(|e| panic!("strict on_packet bep_a: {e}"));
    assert!(strict_after_a.is_empty());
    assert_eq!(strict_eng.stats().announce_peer_out, 0);

    // Forge bep_b's sender_id so strict_bep42_responses rejects it.
    let mut forged_b_id = bep_b_id;
    forged_b_id.0[0] ^= 0x80;
    let strict_resp_b = encode_krpc_response(
        &strict_tid_b,
        &KrpcResponse::with_sender(forged_b_id),
        None,
        false,
        None,
    );
    clock.advance_ms(10);
    let strict_after_b = strict_eng
        .on_packet(bep_b_addr, &strict_resp_b, clock.now_ms())
        .unwrap_or_else(|e| panic!("strict on_packet bep_b rejection: {e}"));
    assert_eq!(strict_eng.stats().bep42_rejections, 1);
    assert_eq!(strict_eng.stats().announce_peer_out, 1);
    assert!(strict_after_b.iter().any(|act| {
        matches!(
            act,
            DhtAction::SendPacket { to, payload }
                if *to == bep_a_addr
                    && matches!(
                        decode_krpc_packet(payload).map(|m| m.body),
                        Ok(KrpcBody::Query(KrpcQuery::AnnouncePeer { info_hash, .. }))
                            if info_hash == ih
                    )
        )
    }));
}

#[test]
fn h16_prune_oldest_pending_query_evicts_earliest_deadline_and_decrements_inflight() {
    let clock = SimClock::new();
    clock.advance_to_ms(1_000);
    let ih = InfoHashV1([0x82_u8; 20]);
    let node_a_id = DhtNodeId([0x31_u8; 20]);
    let node_a_addr = SocketAddr::new(make_public_ip(30, 1), 6881);
    let node_b_id = DhtNodeId([0x32_u8; 20]);
    let node_b_addr = SocketAddr::new(make_public_ip(31, 1), 6881);

    let mut eng = StandardDhtEngine::with_seed(
        DhtConfig {
            enforce_bep42: false,
            strict_bep42_responses: false,
            dos_blocker_enabled: false,
            upload_rate_limit_bytes_per_sec: None,
            query_timeout_ms: 10_000,
            ..DhtConfig::default()
        },
        8201,
        None,
        clock.now_ms(),
    );
    assert!(
        eng.insert_node(node_a_id, node_a_addr, clock.now_ms())
            .is_ok()
    );
    assert!(
        eng.insert_node(node_b_id, node_b_addr, clock.now_ms())
            .is_ok()
    );

    // Start lookup at t = 1_000 ms (deadline_ms = 11_000 ms).
    let query_actions = eng
        .get_peers_with_announce(
            ih,
            false,
            Some(AnnounceTargetSpec {
                port: 51_413,
                implied_port: false,
                is_seed: true,
            }),
            clock.now_ms(),
        )
        .unwrap_or_else(|e| panic!("get_peers_with_announce: {e}"));

    let mut tid_a = None;
    let mut tid_b = None;
    for act in &query_actions {
        if let DhtAction::SendPacket { to, payload } = act {
            let dec = decode_krpc_packet(payload).unwrap_or_else(|e| panic!("decode query: {e}"));
            if *to == node_a_addr {
                tid_a = Some(dec.tid);
            } else if *to == node_b_addr {
                tid_b = Some(dec.tid);
            }
        }
    }
    let tid_a = tid_a.unwrap_or_else(|| panic!("expected query to node_a"));
    let tid_b = tid_b.unwrap_or_else(|| panic!("expected query to node_b"));

    // node_a replies with token; node_b remains pending with earliest deadline_ms = 11_000 ms.
    let resp_a = encode_krpc_response(
        &tid_a,
        &KrpcResponse {
            token: Some(b"prune-tok".to_vec()),
            ..KrpcResponse::with_sender(node_a_id)
        },
        None,
        false,
        None,
    );
    clock.advance_ms(5);
    let after_a = eng
        .on_packet(node_a_addr, &resp_a, clock.now_ms())
        .unwrap_or_else(|e| panic!("on_packet node_a: {e}"));
    assert!(after_a.is_empty());
    assert_eq!(eng.active_query_count(), 1);
    assert_eq!(eng.stats().announce_peer_out, 0);

    // Fill the remaining 1,023 pending query slots at t = 2_000 ms (deadline_ms = 12_000 ms).
    clock.advance_to_ms(2_000);
    for idx in 0_u32..1_023 {
        let oct3 = u8::try_from((idx / 250).saturating_add(40)).unwrap_or(40);
        let oct4 = u8::try_from((idx % 250).saturating_add(1)).unwrap_or(1);
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(94, oct3, 1, oct4)), 6881);
        let target = [u8::try_from(idx & 0xFF).unwrap_or(0); 20];
        let _ = eng
            .send_find_node(peer, target, clock.now_ms())
            .unwrap_or_else(|e| panic!("send_find_node {idx}: {e}"));
    }
    assert_eq!(eng.active_query_count(), 1_024);

    // Triggering one more outbound query at t = 3_000 ms forces prune_oldest_pending_query,
    // which must evict node_b (earliest deadline_ms = 11_000), decrement in_flight to 0,
    // and flush announce_peer to node_a!
    clock.advance_to_ms(3_000);
    let overflow_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(94, 99, 1, 1)), 6881);
    let overflow_acts = eng
        .send_find_node(overflow_peer, [0xEE_u8; 20], clock.now_ms())
        .unwrap_or_else(|e| panic!("overflow send_find_node: {e}"));

    assert!(eng.active_query_count() <= 1_024);
    assert_eq!(eng.stats().announce_peer_out, 1);
    assert!(overflow_acts.iter().any(|act| {
        matches!(
            act,
            DhtAction::SendPacket { to, payload }
                if *to == node_a_addr
                    && matches!(
                        decode_krpc_packet(payload).map(|m| m.body),
                        Ok(KrpcBody::Query(KrpcQuery::AnnouncePeer { info_hash, .. }))
                            if info_hash == ih
                    )
        )
    }));

    // Verify node_b's query was indeed the evicted entry.
    let late_b = encode_krpc_response(
        &tid_b,
        &KrpcResponse::with_sender(node_b_id),
        None,
        false,
        None,
    );
    let late_acts = eng
        .on_packet(node_b_addr, &late_b, clock.now_ms())
        .unwrap_or_else(|e| panic!("late node_b response: {e}"));
    assert!(late_acts.is_empty());
    assert_eq!(eng.stats().unsolicited_responses_dropped, 1);
}

#[test]
fn h17_non_canonical_bep44_v_round_trips_verbatim_preserving_sha1_and_ed25519() {
    // Valid non-canonical bencode dict (`"z"` before `"a"`). Canonical re-encoding would reorder
    // this to `d1:a1:11:z1:9e`, breaking both SHA-1 immutable target and Ed25519 signature.
    let non_canonical_v = b"d1:z1:91:a1:1e";
    assert_eq!(validate_bep44_value(non_canonical_v), Ok(()));
    let expected_imm_target = bep44_immutable_target(non_canonical_v);

    let sk = SigningKey::from_bytes(&[0x77_u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let salt = b"h17-salt";
    let seq = 42_i64;
    let sig = sign_bep44_mutable(&sk, salt, seq, non_canonical_v)
        .unwrap_or_else(|e| panic!("sign_bep44_mutable: {e}"));
    assert_eq!(
        verify_bep44_mutable(&pk, salt, seq, non_canonical_v, &sig),
        Ok(())
    );

    // 1. Direct encode_krpc_query -> decode_krpc_packet preserves raw_v byte-for-byte.
    let sender_id = DhtNodeId([0x42_u8; 20]);
    let put_wire = encode_krpc_query(
        b"q1",
        &KrpcQuery::PutItem {
            sender_id,
            token: b"tok".to_vec(),
            raw_v: non_canonical_v.to_vec(),
            public_key: Some(pk),
            salt: salt.to_vec(),
            seq: Some(seq),
            cas: None,
            signature: Some(sig),
        },
        false,
        None,
    );
    let decoded_put =
        decode_krpc_packet(&put_wire).unwrap_or_else(|e| panic!("decode_krpc_packet put: {e}"));
    let KrpcBody::Query(KrpcQuery::PutItem {
        raw_v: decoded_put_v,
        ..
    }) = decoded_put.body
    else {
        panic!("expected PutItem query");
    };
    assert_eq!(decoded_put_v.as_slice(), non_canonical_v);
    assert_eq!(bep44_immutable_target(&decoded_put_v), expected_imm_target);
    assert_eq!(
        verify_bep44_mutable(&pk, salt, seq, &decoded_put_v, &sig),
        Ok(())
    );

    // 2. Direct encode_krpc_response -> decode_krpc_packet preserves raw_v byte-for-byte.
    let resp_wire = encode_krpc_response(
        b"r1",
        &KrpcResponse {
            raw_v: Some(non_canonical_v.to_vec()),
            public_key: Some(pk),
            seq: Some(seq),
            signature: Some(sig),
            ..KrpcResponse::with_sender(sender_id)
        },
        None,
        false,
        None,
    );
    let decoded_resp =
        decode_krpc_packet(&resp_wire).unwrap_or_else(|e| panic!("decode_krpc_packet resp: {e}"));
    let KrpcBody::Response(resp_body) = decoded_resp.body else {
        panic!("expected KRPC Response");
    };
    assert_eq!(resp_body.raw_v.as_deref(), Some(non_canonical_v.as_slice()));
    let resp_raw_v = resp_body.raw_v.unwrap_or_default();
    assert_eq!(bep44_immutable_target(&resp_raw_v), expected_imm_target);
    assert_eq!(
        verify_bep44_mutable(&pk, salt, seq, &resp_raw_v, &sig),
        Ok(())
    );

    // 3. End-to-end engine put/get round-trip for both immutable and mutable non-canonical "v".
    let clock = SimClock::new();
    let mut eng = StandardDhtEngine::with_seed(
        DhtConfig {
            enforce_bep42: false,
            dos_blocker_enabled: false,
            upload_rate_limit_bytes_per_sec: None,
            ..DhtConfig::default()
        },
        9001,
        None,
        clock.now_ms(),
    );
    let peer = SocketAddr::new(make_public_ip(60, 3), 6881);
    let token = eng.issue_token_for_ip(peer.ip());

    // Immutable put + get.
    let imm_put = encode_krpc_query(
        b"ip",
        &KrpcQuery::PutItem {
            sender_id,
            token: token.clone(),
            raw_v: non_canonical_v.to_vec(),
            public_key: None,
            salt: Vec::new(),
            seq: None,
            cas: None,
            signature: None,
        },
        false,
        None,
    );
    assert!(eng.on_packet(peer, &imm_put, clock.now_ms()).is_ok());
    let imm_get = encode_krpc_query(
        b"ig",
        &KrpcQuery::GetItem {
            sender_id,
            target: expected_imm_target,
            seq: None,
        },
        false,
        None,
    );
    let imm_acts = eng
        .on_packet(peer, &imm_get, clock.now_ms())
        .unwrap_or_else(|e| panic!("immutable get: {e}"));
    let Some(DhtAction::SendPacket {
        payload: imm_payload,
        ..
    }) = imm_acts.first()
    else {
        panic!("expected immutable get response");
    };
    let imm_dec = decode_krpc_packet(imm_payload).unwrap_or_else(|e| panic!("decode imm get: {e}"));
    assert!(matches!(
        imm_dec.body,
        KrpcBody::Response(ref r)
            if r.raw_v.as_deref() == Some(non_canonical_v.as_slice())
                && bep44_immutable_target(r.raw_v.as_deref().unwrap_or(&[])) == expected_imm_target
    ));

    // Mutable put + get.
    let mut_put = encode_krpc_query(
        b"mp",
        &KrpcQuery::PutItem {
            sender_id,
            token,
            raw_v: non_canonical_v.to_vec(),
            public_key: Some(pk),
            salt: salt.to_vec(),
            seq: Some(seq),
            cas: None,
            signature: Some(sig),
        },
        false,
        None,
    );
    assert!(eng.on_packet(peer, &mut_put, clock.now_ms()).is_ok());
    let mut_target = bep44_mutable_target(&pk, salt);
    let mut_get = encode_krpc_query(
        b"mg",
        &KrpcQuery::GetItem {
            sender_id,
            target: mut_target,
            seq: None,
        },
        false,
        None,
    );
    let mut_acts = eng
        .on_packet(peer, &mut_get, clock.now_ms())
        .unwrap_or_else(|e| panic!("mutable get: {e}"));
    let Some(DhtAction::SendPacket {
        payload: mut_payload,
        ..
    }) = mut_acts.first()
    else {
        panic!("expected mutable get response");
    };
    let mut_dec = decode_krpc_packet(mut_payload).unwrap_or_else(|e| panic!("decode mut get: {e}"));
    let KrpcBody::Response(mut_resp) = mut_dec.body else {
        panic!("expected mutable get response body");
    };
    assert_eq!(mut_resp.raw_v.as_deref(), Some(non_canonical_v.as_slice()));
    let returned_v = mut_resp.raw_v.unwrap_or_default();
    let returned_sig = mut_resp.signature.unwrap_or([0; 64]);
    assert_eq!(
        verify_bep44_mutable(&pk, salt, seq, &returned_v, &returned_sig),
        Ok(())
    );
}

#[test]
fn m25_bep44_expired_eviction_local_put_clock_and_same_seq_ttl_refresh() {
    // 1. Expired mutable entry is evicted before checking existing target between ticks,
    //    and seq == prev_seq refreshes TTL iff payload/salt/key/sig match identically.
    let mut store = Bep44Store::with_ttl_ms(8, 1_000);
    let sk = SigningKey::from_bytes(&[0x41_u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let salt = b"m25-salt".to_vec();
    let v1 = encode_value(&BencodeValue::from_utf8("v1"));
    let v2 = encode_value(&BencodeValue::from_utf8("v2"));
    let sig_s5_v1 = sign_bep44_mutable(&sk, &salt, 5, &v1)
        .unwrap_or_else(|e| panic!("sign_bep44_mutable: {e}"));
    let sig_s5_v2 = sign_bep44_mutable(&sk, &salt, 5, &v2)
        .unwrap_or_else(|e| panic!("sign_bep44_mutable: {e}"));
    let sig_s1_v2 = sign_bep44_mutable(&sk, &salt, 1, &v2)
        .unwrap_or_else(|e| panic!("sign_bep44_mutable: {e}"));

    let target = store
        .put_mutable_at(pk, salt.clone(), 5, None, sig_s5_v1, v1.clone(), 100)
        .unwrap_or_else(|e| panic!("initial put_mutable_at: {e}"));

    // Identical seq == 5 refreshes updated_ms to 900.
    assert_eq!(
        store.put_mutable_at(pk, salt.clone(), 5, None, sig_s5_v1, v1.clone(), 900),
        Ok(target)
    );
    // Differing payload at same seq == 5 is rejected while still live.
    assert_eq!(
        store.put_mutable_at(pk, salt.clone(), 5, None, sig_s5_v2, v2.clone(), 950),
        Err(DhtError::InvalidPacket)
    );

    // Advance past 1_000 ms TTL from the refreshed timestamp (900 + 1_000 = 1_900) WITHOUT calling evict_expired.
    // The identical refresh at t=900 kept it alive at t=1_500, and at t=1_900 the expired entry is replaced cleanly
    // even with a lower seq (seq = 1).
    let _ = store.evict_expired(1_500);
    assert!(store.get(&target).is_some());
    assert_eq!(
        store.put_mutable_at(pk, salt.clone(), 1, None, sig_s1_v2, v2.clone(), 1_900),
        Ok(target)
    );
    assert!(matches!(
        store.get(&target),
        Some(StoredBep44Item::Mutable { seq: 1, raw_v, .. }) if raw_v == &v2
    ));

    // 2. Local puts on StandardDhtEngine before the first on_tick use engine now_ms (not 0)
    //    so they are NOT immediately evicted on the first tick!
    let start_ms: u64 = 50_000_000;
    let mut eng = StandardDhtEngine::with_seed(
        DhtConfig {
            enforce_bep42: false,
            ..DhtConfig::default()
        },
        2501,
        None,
        start_ms,
    );
    let imm_key = eng
        .store_local_immutable(v1)
        .unwrap_or_else(|e| panic!("store_local_immutable: {e}"));
    let mut_key = eng
        .store_local_mutable(
            pk,
            salt,
            5,
            None,
            sig_s5_v1,
            encode_value(&BencodeValue::from_utf8("v1")),
        )
        .unwrap_or_else(|e| panic!("store_local_mutable: {e}"));

    // First tick 1 second later must retain both local items (well within DEFAULT_BEP44_TTL_MS).
    let _ = eng.on_tick(start_ms.saturating_add(1_000));
    assert!(eng.get_local_item(&imm_key).is_some());
    assert!(eng.get_local_item(&mut_key).is_some());

    // After DEFAULT_BEP44_TTL_MS has elapsed from `start_ms`, tick evicts both.
    let _ = eng.on_tick(start_ms.saturating_add(DEFAULT_BEP44_TTL_MS));
    assert!(eng.get_local_item(&imm_key).is_none());
    assert!(eng.get_local_item(&mut_key).is_none());
}

#[test]
fn m25_dos_blocker_preserves_active_bans_under_spoofed_ip_flood() {
    let mut blocker = PerIpDosBlocker::new(5_000, 3, 60_000, 32);
    let attacker_a = make_public_ip(1, 10);
    let attacker_b = make_public_ip(2, 20);

    // Ban both attackers at t = 1_000 ms.
    for _ in 0..3 {
        assert!(blocker.check_and_record(attacker_a, 1_000));
        assert!(blocker.check_and_record(attacker_b, 1_000));
    }
    assert!(!blocker.check_and_record(attacker_a, 1_000));
    assert!(!blocker.check_and_record(attacker_b, 1_000));
    assert!(blocker.is_banned(attacker_a, 1_000));
    assert!(blocker.is_banned(attacker_b, 1_000));

    // Flood with 500 distinct spoofed source IPs (>> max_entries = 32) within the same window.
    for idx in 0_u16..500 {
        let oct2 = u8::try_from((idx / 200).saturating_add(10)).unwrap_or(10);
        let oct3 = u8::try_from((idx % 200).saturating_add(1)).unwrap_or(1);
        let spoof = IpAddr::V4(Ipv4Addr::new(95, oct2, oct3, 7));
        assert!(blocker.check_and_record(spoof, 1_500));
        assert!(blocker.tracked_len() <= 32);
    }

    // Active bans MUST survive the spoofed-IP flood intact!
    assert!(blocker.is_banned(attacker_a, 2_000));
    assert!(blocker.is_banned(attacker_b, 2_000));
    assert!(!blocker.check_and_record(attacker_a, 2_000));
    assert!(!blocker.check_and_record(attacker_b, 2_000));
}

#[test]
fn m25_routing_closest_nodes_matches_bruteforce_xor_order() {
    let mut rng = SimRng::from_seed(0x25_00_00_25);
    let mut local_raw = [0_u8; 20];
    rng.fill_bytes(&mut local_raw);
    let local_id = DhtNodeId(local_raw);
    let mut rt = RoutingTable::new(local_id, false, false);

    // Populate contacts across many buckets (both IPv4 and IPv6), and mark a subset Bad.
    let mut bad_candidates = Vec::new();
    for i in 0_u32..320 {
        let mut id_raw = [0_u8; 20];
        rng.fill_bytes(&mut id_raw);
        let id = DhtNodeId(id_raw);
        let addr = if i % 4 == 0 {
            let seg = u16::try_from(i.saturating_add(1)).unwrap_or(1);
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2606, 0x2800, seg, 1, 0, 0, 0, 1)),
                6881,
            )
        } else {
            let oct2 = u8::try_from((i / 200).saturating_add(1)).unwrap_or(1);
            let oct3 = u8::try_from((i % 200).saturating_add(1)).unwrap_or(1);
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(96, oct2, oct3, 1)), 6881)
        };
        if let Ok(InsertOutcome::Inserted) = rt.insert_contact(id, addr, 1_000, true)
            && i % 7 == 0
        {
            bad_candidates.push((id, addr));
        }
    }
    for (id, addr) in bad_candidates {
        for fail in 0..MAX_CONSECUTIVE_FAILS {
            rt.mark_query_failed(id, addr, 2_000_u64.saturating_add(u64::from(fail)));
        }
    }

    let all = rt.all_nodes();
    assert!(all.len() > 32);

    // Compare closest_nodes against brute-force sort over all_nodes across 20 random targets & family masks.
    for t_idx in 0_u8..20 {
        let mut target = [0_u8; 20];
        rng.fill_bytes(&mut target);
        for (want_v4, want_v6) in [(true, true), (true, false), (false, true)] {
            for k in [1_usize, 8, 16, 32] {
                let got = rt.closest_nodes(&target, k, want_v4, want_v6);
                let mut expected: Vec<_> = all
                    .iter()
                    .copied()
                    .filter(|c| {
                        c.status != NodeStatus::Bad
                            && ((c.addr.is_ipv6() && want_v6) || (c.addr.is_ipv4() && want_v4))
                    })
                    .map(|c| (c, xor_distance(&c.id.0, &target)))
                    .collect();
                expected.sort_by_key(|a| a.1);
                let expected_contacts: Vec<_> =
                    expected.into_iter().take(k).map(|(c, _)| c).collect();
                assert_eq!(
                    got, expected_contacts,
                    "mismatch for target #{t_idx}, want_v4={want_v4}, want_v6={want_v6}, k={k}"
                );
            }
        }
    }
}
