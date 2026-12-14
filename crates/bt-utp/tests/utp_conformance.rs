//! Clean-room BEP 29 uTP conformance suite and real
//! multi-MB bidirectional OS loopback verification over `bt-net::NetworkCompartment`.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bt_net::{
    AddressFamilyPolicy, CompartmentPolicy, DnsPolicy, InterfaceProvider, MockInterfaceProvider,
    NetError, NetTransport, NetworkCompartment, NetworkCompartmentConfig, ProxyKind, ProxyUdpMode,
    SimNetHarness, StrictTlsConfig, TransportDatagram,
};
use bt_sim::{
    Clock, DeterministicRng, LinkConfig, QueueModel, SendOutcome, SimClock, SimNetwork, SimProto,
    SimRng, SystemClock,
};
use bt_utp::{
    BaseDelayHistory, CongestionAlgorithm, CongestionController, ConnState, EXT_CLOSE_REASON,
    EXT_NONE, EXT_PADDING, EXT_SACK, MAX_EXTENSIONS, OutboundDatagram, PacketType, SelectiveAck,
    StandardUtpMux, UTP_HEADER_LEN, UTP_VERSION, UdpSendErrorKind, UtpActorHandle, UtpConfig,
    UtpConnId, UtpError, UtpHeader, UtpMux, UtpPacket, UtpPollEvent, UtpSocketActor,
    classify_udp_send_error, encode_packet_into, ip_udp_overhead, seq_diff, seq_less,
    socks5_udp_headroom, ts_diff_us,
};

fn addr_a() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)), 51413)
}

fn addr_b() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2)), 51414)
}

fn make_prng_payload(seed: u64, len: usize) -> (Vec<u8>, u64) {
    let mut data = vec![0_u8; len];
    SimRng::fill_pattern_at(seed, 0, &mut data);
    let digest = SimRng::fnv1a_64(&data);
    (data, digest)
}

fn setup_sim_pair(link_ab: LinkConfig, link_ba: LinkConfig) -> (SimClock, SimNetwork) {
    let clock = SimClock::new();
    let mut net = SimNetwork::new(0x5EED_4444);
    net.add_interface("if_a", vec![addr_a().ip()]);
    net.add_interface("if_b", vec![addr_b().ip()]);
    assert!(net.bind_endpoint(addr_a(), "if_a").is_ok());
    assert!(net.bind_endpoint(addr_b(), "if_b").is_ok());
    net.set_interface_link("if_a", "if_b", link_ab);
    net.set_interface_link("if_b", "if_a", link_ba);
    (clock, net)
}

struct SimTransferResult {
    received: Vec<u8>,
    max_queue_ab: usize,
    sender_closed: bool,
    receiver_closed: bool,
}

fn run_sim_transfer(
    clock: &SimClock,
    net: &mut SimNetwork,
    mux_a: &mut StandardUtpMux,
    mux_b: &mut StandardUtpMux,
    payload: &[u8],
    max_virtual_us: u64,
) -> SimTransferResult {
    let conn_a = match mux_a.connect(addr_b(), clock.now_us()) {
        Ok(id) => id,
        Err(e) => panic!("connect failed: {e:?}"),
    };
    let mut conn_b: Option<UtpConnId> = None;
    let mut a_connected = false;
    let mut sent_offset = 0_usize;
    let mut received = Vec::with_capacity(payload.len());
    let mut max_queue_ab = 0_usize;
    let mut sender_closed = false;
    let mut receiver_closed = false;
    let mut close_sent = false;
    let mut rx_chunk = [0_u8; 8192];

    let start_us = clock.now_us();

    for _iter in 0..250_000_usize {
        let now = clock.now_us();

        // Feed pending outbound datagrams from both muxes into SimNetwork.
        while let Some(dgram) = mux_a.poll_outbound() {
            let outcome = net.send_packet(addr_a(), dgram.to, SimProto::Udp, dgram.payload, now);
            let q = net.link_queue_bytes(addr_a(), addr_b(), now);
            max_queue_ab = max_queue_ab.max(q);
            let _ = outcome;
        }
        while let Some(dgram) = mux_b.poll_outbound() {
            let _ = net.send_packet(addr_b(), dgram.to, SimProto::Udp, dgram.payload, now);
        }

        // Advance to earliest packet arrival or mux timer deadline.
        let t_net = net.next_arrival_us();
        let t_a = mux_a.next_deadline_us();
        let t_b = mux_b.next_deadline_us();
        let next_t = [t_net, t_a, t_b].into_iter().flatten().min();
        let Some(target_us) = next_t else {
            break;
        };
        if target_us > start_us.saturating_add(max_virtual_us) {
            break;
        }
        clock.advance_to_us(target_us);
        let now = clock.now_us();
        let _ = net.deliver_due(now);

        // Deliver packets to B.
        for pkt in net.drain_for(addr_b()) {
            if let Ok(events) = mux_b.on_udp_packet(pkt.src, &pkt.payload, now) {
                for ev in events {
                    match ev {
                        UtpPollEvent::IncomingAccepted(id, _) => conn_b = Some(id),
                        UtpPollEvent::Readable(id) => loop {
                            match mux_b.recv(id, &mut rx_chunk) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if let Some(s) = rx_chunk.get(..n) {
                                        received.extend_from_slice(s);
                                    }
                                }
                            }
                        },
                        UtpPollEvent::Closed(id) => {
                            loop {
                                match mux_b.recv(id, &mut rx_chunk) {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if let Some(s) = rx_chunk.get(..n) {
                                            received.extend_from_slice(s);
                                        }
                                    }
                                }
                            }
                            receiver_closed = true;
                            let _ = mux_b.close(id, now);
                        }
                        UtpPollEvent::Error(_, e) => panic!("mux_b error: {e:?}"),
                        _ => {}
                    }
                }
            }
        }

        // Deliver packets to A.
        for pkt in net.drain_for(addr_a()) {
            if let Ok(events) = mux_a.on_udp_packet(pkt.src, &pkt.payload, now) {
                for ev in events {
                    match ev {
                        UtpPollEvent::Connected(id) if id == conn_a => a_connected = true,
                        UtpPollEvent::Closed(id) if id == conn_a => sender_closed = true,
                        UtpPollEvent::Error(_, e) => panic!("mux_a error: {e:?}"),
                        _ => {}
                    }
                }
            }
        }

        // Tick timers.
        for ev in mux_a.on_tick(now) {
            match ev {
                UtpPollEvent::Connected(id) if id == conn_a => a_connected = true,
                UtpPollEvent::Closed(id) if id == conn_a => sender_closed = true,
                UtpPollEvent::Error(_, e) => panic!("mux_a tick error: {e:?}"),
                _ => {}
            }
        }
        for ev in mux_b.on_tick(now) {
            match ev {
                UtpPollEvent::Readable(id) => loop {
                    match mux_b.recv(id, &mut rx_chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if let Some(s) = rx_chunk.get(..n) {
                                received.extend_from_slice(s);
                            }
                        }
                    }
                },
                UtpPollEvent::Closed(id) => {
                    receiver_closed = true;
                    let _ = mux_b.close(id, now);
                }
                UtpPollEvent::Error(_, e) => panic!("mux_b tick error: {e:?}"),
                _ => {}
            }
        }

        // Feed TX stream on A.
        if a_connected && sent_offset < payload.len() {
            let chunk = payload.get(sent_offset..).unwrap_or(&[]);
            match mux_a.send(conn_a, chunk, now) {
                Ok(n) => sent_offset = sent_offset.saturating_add(n),
                Err(UtpError::BufferFull) => {}
                Err(e) => panic!("mux_a send error: {e:?}"),
            }
        }
        if a_connected && sent_offset == payload.len() && !close_sent {
            let _ = mux_a.close(conn_a, now);
            close_sent = true;
        }

        if let Some(id_b) = conn_b {
            loop {
                match mux_b.recv(id_b, &mut rx_chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Some(s) = rx_chunk.get(..n) {
                            received.extend_from_slice(s);
                        }
                    }
                }
            }
        }

        if sender_closed && receiver_closed && received.len() == payload.len() {
            break;
        }
    }

    SimTransferResult {
        received,
        max_queue_ab,
        sender_closed,
        receiver_closed,
    }
}

/// Hostile packet, extension chaining, SACK bounds, extreme timestamp_diff,
/// and spoofed `ST_RESET` resilience.
#[test]
fn utp_01_hostile_packet_extension_and_reset_matrix() {
    // 1. Truncated headers < 20 bytes.
    for len in 0..UTP_HEADER_LEN {
        let buf = vec![0x41_u8; len];
        assert_eq!(UtpPacket::decode(&buf), Err(UtpError::InvalidHeader));
    }

    // 2. Invalid version != 1 (`0`, `2..=15`).
    for ver in [0_u8, 2, 3, 7, 15] {
        let mut pkt = [0_u8; 20];
        pkt[0] = (PacketType::State.as_u8() << 4) | ver;
        assert_eq!(UtpPacket::decode(&pkt), Err(UtpError::InvalidHeader));
    }

    // 3. Invalid packet type 5..=15.
    for ptype in 5_u8..=15 {
        let mut pkt = [0_u8; 20];
        pkt[0] = (ptype << 4) | UTP_VERSION;
        assert_eq!(UtpPacket::decode(&pkt), Err(UtpError::InvalidHeader));
    }

    // 4. Truncated & overflowing extension chains.
    let mut trunc_ext = vec![0x21, EXT_SACK];
    trunc_ext.resize(20, 0);
    // Zero remaining bytes after header when ext = 1 -> TooManyExtensions.
    assert_eq!(
        UtpPacket::decode(&trunc_ext),
        Err(UtpError::TooManyExtensions)
    );
    // Only 1 remaining byte (missing len byte).
    trunc_ext.push(0);
    assert_eq!(
        UtpPacket::decode(&trunc_ext),
        Err(UtpError::TooManyExtensions)
    );
    // Length exceeds trailing bounds.
    let mut over_ext = vec![0x21, EXT_SACK];
    over_ext.resize(20, 0);
    over_ext.extend_from_slice(&[EXT_NONE, 64, 0xFF, 0xFF]);
    assert_eq!(
        UtpPacket::decode(&over_ext),
        Err(UtpError::TooManyExtensions)
    );

    // 5. Extension depth boundary: 16 extensions accepted; 17+ / loop rejected.
    let mut depth_16 = vec![0x21, EXT_PADDING];
    depth_16.resize(20, 0);
    for i in 0..MAX_EXTENSIONS {
        let next = if i.saturating_add(1) < MAX_EXTENSIONS {
            EXT_PADDING
        } else {
            EXT_NONE
        };
        depth_16.extend_from_slice(&[next, 0]);
    }
    assert!(UtpPacket::decode(&depth_16).is_ok());

    let mut depth_17 = vec![0x21, EXT_PADDING];
    depth_17.resize(20, 0);
    for i in 0..17_usize {
        let next = if i < 16 { EXT_PADDING } else { EXT_NONE };
        depth_17.extend_from_slice(&[next, 0]);
    }
    assert_eq!(
        UtpPacket::decode(&depth_17),
        Err(UtpError::TooManyExtensions)
    );

    // 6. SACK bitmask length matrix: 0, 3, 4, 64, 252, 255.
    assert_eq!(
        SelectiveAck::from_wire(&[]),
        Err(UtpError::TooManyExtensions)
    );
    assert_eq!(
        SelectiveAck::from_wire(&[1, 2, 3]),
        Err(UtpError::TooManyExtensions)
    );
    assert!(SelectiveAck::from_wire(&[0xFF; 4]).is_ok());
    let sack_64 = SelectiveAck::from_wire(&[0xAA; 64]);
    assert!(sack_64.is_ok());
    if let Ok(s) = sack_64 {
        assert_eq!(s.bit_len(), 512);
        assert!(s.is_seq_acked(100, 100_u16.wrapping_add(2).wrapping_add(501)));
    }
    assert!(SelectiveAck::from_wire(&[0x55; 252]).is_ok());
    assert_eq!(
        SelectiveAck::from_wire(&[0x55; 255]),
        Err(UtpError::TooManyExtensions)
    );

    // Build wire packets with SACK lengths 0, 4, 64, 255 and feed into `UtpPacket::decode`.
    for sack_len in [0_usize, 4, 64, 255] {
        let mut raw = vec![0x21, EXT_SACK];
        raw.resize(20, 0);
        raw.push(EXT_NONE);
        raw.push(u8::try_from(sack_len).unwrap_or(255));
        raw.resize(22_usize.saturating_add(sack_len), 0x0F);
        let decoded = UtpPacket::decode(&raw);
        if sack_len == 4 || sack_len == 64 {
            assert!(decoded.is_ok(), "valid SACK len {sack_len} must decode");
        } else {
            assert_eq!(decoded, Err(UtpError::TooManyExtensions));
        }
    }

    // 7. Regression check: chaining TWO extensions (SACK + CloseReason) preserves both + payload!
    let mut big_sack = SelectiveAck::new(12).unwrap_or_else(|e| panic!("sack: {e:?}"));
    big_sack.set_bit(0);
    big_sack.set_bit(80);
    let hdr = UtpHeader {
        packet_type: PacketType::Fin,
        version: UTP_VERSION,
        extension: 0,
        connection_id: 0x1234,
        timestamp_us: 0xAABB_CCDD,
        timestamp_diff_us: 0x1122_3344,
        wnd_size: 65_536,
        seq_nr: 42,
        ack_nr: 10,
    };
    let mut wire = Vec::new();
    assert!(
        encode_packet_into(
            &hdr,
            Some(&big_sack),
            Some(0xDEAD_BEEF),
            0,
            b"fin-tail",
            &mut wire
        )
        .is_ok()
    );
    let dec = UtpPacket::decode(&wire).unwrap_or_else(|e| panic!("decode failed: {e:?}"));
    assert_eq!(dec.sack, Some(big_sack));
    assert_eq!(dec.close_reason, Some(0xDEAD_BEEF));
    assert_eq!(dec.payload, b"fin-tail");
    assert_eq!(dec.ext_count, 2);

    // 8. Malformed CloseReason length != 4 rejected.
    let mut bad_cr = vec![0x11, EXT_CLOSE_REASON];
    bad_cr.resize(20, 0);
    bad_cr.extend_from_slice(&[EXT_NONE, 3, 1, 2, 3]);
    assert_eq!(UtpPacket::decode(&bad_cr), Err(UtpError::TooManyExtensions));

    // 9. Extreme timestamp_diff (`0` and `0xFFFF_FFFF`) + spoofed `ST_RESET` with wrong `conn_id`.
    let mut mux_a = StandardUtpMux::new(UtpConfig {
        rng_seed: Some(11),
        ..UtpConfig::default()
    });
    let mut mux_b = StandardUtpMux::new(UtpConfig {
        rng_seed: Some(22),
        ..UtpConfig::default()
    });
    let id_a = mux_a
        .connect(addr_b(), 1_000)
        .unwrap_or_else(|e| panic!("{e:?}"));
    let syn = mux_a
        .poll_outbound()
        .unwrap_or_else(|| panic!("expected ST_SYN"));
    let ev_b = mux_b
        .on_udp_packet(addr_a(), &syn.payload, 2_000)
        .unwrap_or_else(|e| panic!("{e:?}"));
    assert!(matches!(
        ev_b.first(),
        Some(UtpPollEvent::IncomingAccepted(_, _))
    ));
    let synack = mux_b
        .poll_outbound()
        .unwrap_or_else(|| panic!("expected SYN-ACK"));
    let ev_a = mux_a
        .on_udp_packet(addr_b(), &synack.payload, 3_000)
        .unwrap_or_else(|e| panic!("{e:?}"));
    assert!(ev_a.contains(&UtpPollEvent::Connected(id_a)));

    let parsed_synack = UtpPacket::decode(&synack.payload).unwrap_or_else(|e| panic!("{e:?}"));
    let real_conn_id_a = parsed_synack.header.connection_id;
    let spoofed_conn_id = real_conn_id_a.wrapping_add(77);

    // Spoofed ST_RESET with wrong conn_id MUST be dropped without resetting active connection!
    let spoof_reset_hdr = UtpHeader {
        packet_type: PacketType::Reset,
        version: UTP_VERSION,
        extension: 0,
        connection_id: spoofed_conn_id,
        timestamp_us: 4_000,
        timestamp_diff_us: 0,
        wnd_size: 0,
        seq_nr: 999,
        ack_nr: 0,
    };
    let mut spoof_buf = Vec::new();
    let _ = encode_packet_into(&spoof_reset_hdr, None, None, 0, &[], &mut spoof_buf);
    let reset_evs = mux_a
        .on_udp_packet(addr_b(), &spoof_buf, 4_000)
        .unwrap_or_else(|e| panic!("{e:?}"));
    assert!(reset_evs.is_empty());
    assert_eq!(mux_a.conn_state(id_a), Some(ConnState::Established));
    assert!(mux_a.mux_stats().spoofed_resets_dropped >= 1);

    // Extreme timestamp_diff = 0 and 0xFFFF_FFFF fed on ST_STATE must not panic or break flow.
    for ts_diff in [0_u32, u32::MAX] {
        let state_hdr = UtpHeader {
            packet_type: PacketType::State,
            version: UTP_VERSION,
            extension: 0,
            connection_id: real_conn_id_a,
            timestamp_us: 5_000,
            timestamp_diff_us: ts_diff,
            wnd_size: 65_536,
            seq_nr: parsed_synack.header.seq_nr,
            ack_nr: parsed_synack.header.ack_nr,
        };
        let mut st_buf = Vec::new();
        let _ = encode_packet_into(&state_hdr, None, None, 0, &[], &mut st_buf);
        let _ = mux_a.on_udp_packet(addr_b(), &st_buf, 5_000);
    }
    assert!(mux_a.metrics(id_a).is_some_and(|m| m.cwnd_bytes >= 500));

    // 10. 10,000 deterministic SimRng hostile packet mutations -> 0 panics, bounded memory.
    let mut rng = SimRng::from_seed(0x0070_01F0);
    let mut hostile = Vec::new();
    for iter in 0_u64..10_000 {
        let len = usize::try_from(rng.gen_range_u64(320)).unwrap_or(0);
        hostile.resize(len, 0);
        rng.fill_bytes(&mut hostile);
        let _ = UtpPacket::decode(&hostile);
        let _ = mux_a.on_udp_packet(addr_b(), &hostile, 10_000_u64.saturating_add(iter));
        while mux_a.poll_outbound().is_some() {}
    }
}

/// LEDBAT bufferbloat, taildrop ("straw"), 1464B PPPoE PLPMTUD without cwnd
/// collapse, SOCKS5 headroom, CUBIC seedbox mode, TCP bottleneck coexistence, and 2% loss+jitter.
#[test]
fn utp_02_ledbat_bufferbloat_taildrop_pppoe_plpmtud_tcp_coexistence_and_loss() {
    // (a) 50 kB/s + 500 kB Bufferbloat -> 0 packet loss, delay tracks 100 ms target.
    {
        let link = LinkConfig::bufferbloat(50_000, 10_000, 500_000);
        let (clock, mut net) = setup_sim_pair(link, link);
        let mut mux_a = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(101),
            enable_plpmtud: false,
            ..UtpConfig::default()
        });
        let mut mux_b = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(102),
            enable_plpmtud: false,
            ..UtpConfig::default()
        });
        let (payload, expected_hash) = make_prng_payload(0xBEEF_02A1, 128 * 1024);
        let res = run_sim_transfer(
            &clock, &mut net, &mut mux_a, &mut mux_b, &payload, 60_000_000,
        );

        assert!(res.sender_closed && res.receiver_closed);
        assert_eq!(res.received.len(), payload.len());
        assert_eq!(SimRng::fnv1a_64(&res.received), expected_hash);
        assert_eq!(net.stats().packets_dropped_taildrop, 0);
        // Queue stays controlled well below the 500 kB deep buffer!
        assert!(
            res.max_queue_ab <= 40_000,
            "LEDBAT must prevent 500kB bufferbloat, max_queue={}",
            res.max_queue_ab
        );
        if let Some(stats) = mux_a.conn_stats(UtpConnId(1)) {
            assert_eq!(stats.rto_timeouts, 0);
            assert_eq!(stats.total_retransmits, 0);
            assert!(stats.samples_below_target > 0);
        }
    }

    // (b) 50 kB/s + 1,500 B Taildrop ("straw") -> completes via loss recovery.
    {
        let link = LinkConfig::taildrop(50_000, 10_000, 1_500);
        let (clock, mut net) = setup_sim_pair(link, LinkConfig::taildrop(50_000, 10_000, 8_192));
        let mut mux_a = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(201),
            enable_plpmtud: false,
            ..UtpConfig::default()
        });
        let mut mux_b = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(202),
            enable_plpmtud: false,
            ..UtpConfig::default()
        });
        let (payload, expected_hash) = make_prng_payload(0xBEEF_02B2, 64 * 1024);
        let res = run_sim_transfer(
            &clock, &mut net, &mut mux_a, &mut mux_b, &payload, 60_000_000,
        );

        assert!(res.sender_closed && res.receiver_closed);
        assert_eq!(res.received.len(), payload.len());
        assert_eq!(SimRng::fnv1a_64(&res.received), expected_hash);
        assert!(net.stats().packets_dropped_taildrop > 0);
        if let Some(stats) = mux_a.conn_stats(UtpConnId(1)) {
            assert_eq!(stats.samples_above_target, 0);
            assert!(stats.total_retransmits > 0);
        }
    }

    // (c) 1464 B PPPoE PLPMTUD -> probes above 1464 drop without cwnd collapse + 100% PRNG integrity!
    {
        let mut link = LinkConfig::taildrop(2_000_000, 5_000, 256_000);
        link.mtu_bytes = Some(1_464);
        let (clock, mut net) = setup_sim_pair(link, link);
        let cfg = UtpConfig {
            rng_seed: Some(301),
            max_link_mtu: 1_500,
            mtu_overhead_override: Some(28), // ceiling UDP payload = 1472 > 1464
            enable_plpmtud: true,
            ..UtpConfig::default()
        };
        let mut mux_a = StandardUtpMux::new(cfg.clone());
        let mut mux_b = StandardUtpMux::new(cfg);
        let (payload, expected_hash) = make_prng_payload(0xBEEF_02C3, 256 * 1024);
        let res = run_sim_transfer(
            &clock, &mut net, &mut mux_a, &mut mux_b, &payload, 30_000_000,
        );

        assert_eq!(res.received.len(), payload.len());
        assert_eq!(SimRng::fnv1a_64(&res.received), expected_hash);
        assert!(net.stats().packets_dropped_mtu > 0);
        if let Some(stats) = mux_a.conn_stats(UtpConnId(1)) {
            assert!(stats.plpmtud_probes_sent > 0);
            assert!(stats.plpmtud_probes_failed > 0);
            assert_eq!(
                stats.congestion_losses, 0,
                "lost MTU probe must NEVER count as congestion loss"
            );
            assert_eq!(stats.rto_timeouts, 0);
        }
        if let Some(metrics) = mux_a.metrics(UtpConnId(1)) {
            assert!(metrics.mtu_bytes <= 1_464);
            assert!(metrics.mtu_bytes >= 1_400);
        }

        // Verify SOCKS5 UDP headroom & IPv4-mapped IPv6 canonical overhead calculation.
        let s5 = CompartmentPolicy::Proxy {
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".to_owned(),
            port: 1080,
            auth: None,
            proxy_hostnames: true,
            udp_mode: ProxyUdpMode::Socks5UdpAssociate,
            bind_interface: None,
        };
        assert_eq!(socks5_udp_headroom(&s5, addr_a()), 10);
        let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 51413);
        assert_eq!(socks5_udp_headroom(&s5, v6), 22);
        let mapped_v4 =
            SocketAddr::new(IpAddr::V6(Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped()), 80);
        assert_eq!(ip_udp_overhead(mapped_v4), 28);
        assert_eq!(socks5_udp_headroom(&s5, mapped_v4), 10);

        // Verify optional seedbox CUBIC congestion algorithm completes transfer cleanly too.
        let (clock_c, mut net_c) = setup_sim_pair(link, link);
        let cubic_cfg = UtpConfig {
            congestion: CongestionAlgorithm::Cubic,
            rng_seed: Some(309),
            max_link_mtu: 1_500,
            mtu_overhead_override: Some(28),
            enable_plpmtud: true,
            ..UtpConfig::default()
        };
        let mut mux_ca = StandardUtpMux::new(cubic_cfg.clone());
        let mut mux_cb = StandardUtpMux::new(cubic_cfg);
        let (c_payload, c_hash) = make_prng_payload(0xC0B1_C001, 128 * 1024);
        let c_res = run_sim_transfer(
            &clock_c,
            &mut net_c,
            &mut mux_ca,
            &mut mux_cb,
            &c_payload,
            30_000_000,
        );
        assert_eq!(c_res.received.len(), c_payload.len());
        assert_eq!(SimRng::fnv1a_64(&c_res.received), c_hash);
    }

    // (d) 1 uTP + 1 TCP bottleneck coexistence -> uTP yields cleanly while maintaining progress.
    {
        let shared_link = LinkConfig::taildrop(150_000, 10_000, 60_000); // 400 ms max standing queue
        let mut net = SimNetwork::new(0xC0E7);
        let clock = SimClock::new();
        let tcp_src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)), 52001);
        let tcp_dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2)), 52002);
        net.add_interface("if_a", vec![addr_a().ip()]);
        net.add_interface("if_b", vec![addr_b().ip()]);
        assert!(net.bind_endpoint(addr_a(), "if_a").is_ok());
        assert!(net.bind_endpoint(addr_b(), "if_b").is_ok());
        assert!(net.bind_endpoint(tcp_src, "if_a").is_ok());
        assert!(net.bind_endpoint(tcp_dst, "if_b").is_ok());
        net.set_interface_link("if_a", "if_b", shared_link);
        net.set_interface_link("if_b", "if_a", LinkConfig::ideal());

        let mut mux_a = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(401),
            enable_plpmtud: false,
            ..UtpConfig::default()
        });
        let mut mux_b = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(402),
            enable_plpmtud: false,
            ..UtpConfig::default()
        });
        let conn_a = mux_a
            .connect(addr_b(), 0)
            .unwrap_or_else(|e| panic!("{e:?}"));
        let mut utp_connected = false;
        let (utp_data, _) = make_prng_payload(0x7777, 1_500_000);
        let mut utp_sent = 0_usize;
        let mut utp_delivered = 0_usize;
        let mut rx_buf = [0_u8; 8192];

        // Simple AIMD TCP-Reno bulk sender sharing `(if_a -> if_b)` bottleneck.
        let mut tcp_cwnd = 4_200.0_f64;
        let mut tcp_ssthresh = 128_000.0_f64;
        let mut tcp_in_flight = 0_usize;
        let mut tcp_delivered = 0_usize;
        let mut tcp_next_send_seq = 0_u64;
        let mut tcp_unacked: BTreeMap<u64, u64> = BTreeMap::new();
        let tcp_mss = 1_400_usize;

        let run_duration_us = 8_000_000_u64; // 8 seconds virtual coexistence window
        let step_us = 2_000_u64;

        while clock.now_us() < run_duration_us {
            let now = clock.now_us();

            // TCP sender emits up to `tcp_cwnd` bytes per RTT.
            while tcp_in_flight.saturating_add(tcp_mss) <= (tcp_cwnd as usize) {
                let seq = tcp_next_send_seq;
                tcp_next_send_seq = tcp_next_send_seq.saturating_add(1);
                let mut pkt = vec![0_u8; tcp_mss];
                if let Some(hdr) = pkt.get_mut(..8) {
                    hdr.copy_from_slice(&seq.to_le_bytes());
                }
                match net.send_packet(tcp_src, tcp_dst, SimProto::Tcp, pkt, now) {
                    SendOutcome::Queued { .. } => {
                        tcp_in_flight = tcp_in_flight.saturating_add(tcp_mss);
                        tcp_unacked.insert(seq, now);
                    }
                    SendOutcome::Dropped(_) => {
                        // Taildrop loss triggers TCP multiplicative decrease.
                        tcp_ssthresh = (tcp_cwnd * 0.5).max(2_800.0);
                        tcp_cwnd = tcp_ssthresh;
                        break;
                    }
                }
            }

            // Drain uTP outbound into the same shared link.
            while let Some(dgram) = mux_a.poll_outbound() {
                let _ = net.send_packet(addr_a(), dgram.to, SimProto::Udp, dgram.payload, now);
            }
            while let Some(dgram) = mux_b.poll_outbound() {
                let _ = net.send_packet(addr_b(), dgram.to, SimProto::Udp, dgram.payload, now);
            }

            clock.advance_us(step_us);
            let now = clock.now_us();
            let _ = net.deliver_due(now);

            // Process TCP arrivals & ACKs.
            for pkt in net.drain_for(tcp_dst) {
                if let Some(arr) = pkt.payload.get(..8).and_then(|s| s.try_into().ok()) {
                    let seq = u64::from_le_bytes(arr);
                    if tcp_unacked.remove(&seq).is_some() {
                        tcp_in_flight = tcp_in_flight.saturating_sub(tcp_mss);
                        tcp_delivered = tcp_delivered.saturating_add(pkt.payload.len());
                        if tcp_cwnd < tcp_ssthresh {
                            tcp_cwnd += tcp_mss as f64;
                        } else {
                            tcp_cwnd += (tcp_mss as f64) * (tcp_mss as f64) / tcp_cwnd.max(1400.0);
                        }
                    }
                }
            }
            // Reap timed-out TCP packets.
            let stale_tcp: Vec<u64> = tcp_unacked
                .iter()
                .filter_map(|(&seq, &ts)| {
                    if now.saturating_sub(ts) > 600_000 {
                        Some(seq)
                    } else {
                        None
                    }
                })
                .collect();
            if !stale_tcp.is_empty() {
                for seq in stale_tcp {
                    tcp_unacked.remove(&seq);
                    tcp_in_flight = tcp_in_flight.saturating_sub(tcp_mss);
                }
                tcp_ssthresh = (tcp_cwnd * 0.5).max(2_800.0);
                tcp_cwnd = 2_800.0;
            }

            // Process uTP arrivals & ticks.
            for pkt in net.drain_for(addr_b()) {
                if let Ok(evs) = mux_b.on_udp_packet(pkt.src, &pkt.payload, now) {
                    for ev in evs {
                        if let UtpPollEvent::Readable(id) = ev {
                            while let Ok(n) = mux_b.recv(id, &mut rx_buf) {
                                if n == 0 {
                                    break;
                                }
                                utp_delivered = utp_delivered.saturating_add(n);
                            }
                        }
                    }
                }
            }
            for pkt in net.drain_for(addr_a()) {
                if let Ok(evs) = mux_a.on_udp_packet(pkt.src, &pkt.payload, now) {
                    for ev in evs {
                        if let UtpPollEvent::Connected(id) = ev
                            && id == conn_a
                        {
                            utp_connected = true;
                        }
                    }
                }
            }
            for ev in mux_a.on_tick(now) {
                if let UtpPollEvent::Connected(id) = ev
                    && id == conn_a
                {
                    utp_connected = true;
                }
            }
            let _ = mux_b.on_tick(now);

            if utp_connected && utp_sent < utp_data.len() {
                let slice = utp_data.get(utp_sent..).unwrap_or(&[]);
                if let Ok(n) = mux_a.send(conn_a, slice, now) {
                    utp_sent = utp_sent.saturating_add(n);
                }
            }
        }

        assert!(
            tcp_delivered > utp_delivered,
            "LEDBAT uTP must yield bottleneck share to competing TCP: tcp={tcp_delivered}, utp={utp_delivered}"
        );
        assert!(
            utp_delivered >= 10_000,
            "LEDBAT uTP must maintain forward progress via 1xMSS floor: utp={utp_delivered}"
        );
    }

    // (e) 2% random non-congestive loss + 10 ms jitter -> completes with exact PRNG integrity.
    {
        let link = LinkConfig {
            bandwidth_bytes_per_sec: Some(500_000),
            base_latency_us: 20_000,
            jitter_us: 10_000,
            drop_probability: 0.02,
            queue_model: QueueModel::TailDrop { max_bytes: 128_000 },
            mtu_bytes: Some(1_472),
        };
        let (clock, mut net) = setup_sim_pair(link, link);
        let mut mux_a = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(501),
            ..UtpConfig::default()
        });
        let mut mux_b = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(502),
            ..UtpConfig::default()
        });
        let (payload, expected_hash) = make_prng_payload(0xBEEF_02E5, 200 * 1024);
        let res = run_sim_transfer(
            &clock, &mut net, &mut mux_a, &mut mux_b, &payload, 60_000_000,
        );

        assert!(res.sender_closed && res.receiver_closed);
        assert_eq!(res.received.len(), payload.len());
        assert_eq!(SimRng::fnv1a_64(&res.received), expected_hash);
        assert!(net.stats().packets_dropped_random > 0);
    }
}

/// Zero-window (`wnd_size = 0`) persist probe recovery with dropped window-open ACK,
/// plus out-of-order `ST_FIN` ahead of last 3 `ST_DATA` packets and lost `ST_FIN` retry.
#[test]
fn utp_03_zero_window_persist_and_out_of_order_fin() {
    // (a) Zero-window (`wnd_size = 0`) persist probe recovery when window-open `ST_STATE` is dropped!
    {
        let link = LinkConfig::ideal();
        let (clock, mut net) = setup_sim_pair(link, link);
        let mut mux_a = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(601),
            enable_plpmtud: false,
            ..UtpConfig::default()
        });
        let mut mux_b = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(602),
            recv_buffer_bytes: 6 * 1024, // small RX buffer so wnd_size hits 0 quickly
            enable_plpmtud: false,
            ..UtpConfig::default()
        });

        let conn_a = mux_a
            .connect(addr_b(), 0)
            .unwrap_or_else(|e| panic!("{e:?}"));
        let mut conn_b: Option<UtpConnId> = None;
        let (payload, expected_hash) = make_prng_payload(0x0003_A111, 48 * 1024);
        let mut sent = 0_usize;
        let mut received = Vec::with_capacity(payload.len());
        let mut saw_zero_wnd = false;
        let mut dropped_reopen_ack = false;
        let mut rx_chunk = [0_u8; 8192];

        for _ in 0..20_000_usize {
            let now = clock.now_us();
            while let Some(d) = mux_a.poll_outbound() {
                let _ = net.send_packet(addr_a(), d.to, SimProto::Udp, d.payload, now);
            }
            while let Some(d) = mux_b.poll_outbound() {
                if let Ok(pkt) = UtpPacket::decode(&d.payload)
                    && pkt.header.wnd_size == 0
                {
                    saw_zero_wnd = true;
                }
                let _ = net.send_packet(addr_b(), d.to, SimProto::Udp, d.payload, now);
            }

            let next_t = [
                net.next_arrival_us(),
                mux_a.next_deadline_us(),
                mux_b.next_deadline_us(),
            ]
            .into_iter()
            .flatten()
            .min();
            let Some(t) = next_t else { break };
            clock.advance_to_us(t);
            let now = clock.now_us();
            let _ = net.deliver_due(now);

            for pkt in net.drain_for(addr_b()) {
                if let Ok(evs) = mux_b.on_udp_packet(pkt.src, &pkt.payload, now) {
                    for ev in evs {
                        if let UtpPollEvent::IncomingAccepted(id, _) = ev {
                            conn_b = Some(id);
                        }
                    }
                }
            }
            for pkt in net.drain_for(addr_a()) {
                let _ = mux_a.on_udp_packet(pkt.src, &pkt.payload, now);
            }
            let _ = mux_a.on_tick(now);
            let _ = mux_b.on_tick(now);

            if sent < payload.len()
                && mux_a.conn_state(conn_a) == Some(ConnState::Established)
                && let Ok(n) = mux_a.send(conn_a, payload.get(sent..).unwrap_or(&[]), now)
            {
                sent = sent.saturating_add(n);
            }

            // Once receiver advertised `wnd_size == 0`, drain receiver and drop its window-open ACK!
            if saw_zero_wnd
                && !dropped_reopen_ack
                && let Some(id_b) = conn_b
            {
                while let Ok(n) = mux_b.recv(id_b, &mut rx_chunk) {
                    if n == 0 {
                        break;
                    }
                    if let Some(s) = rx_chunk.get(..n) {
                        received.extend_from_slice(s);
                    }
                }
                // Drop the window-opening ST_STATE ACK intentionally!
                while mux_b.poll_outbound().is_some() {
                    dropped_reopen_ack = true;
                }
            } else if dropped_reopen_ack && let Some(id_b) = conn_b {
                while let Ok(n) = mux_b.recv(id_b, &mut rx_chunk) {
                    if n == 0 {
                        break;
                    }
                    if let Some(s) = rx_chunk.get(..n) {
                        received.extend_from_slice(s);
                    }
                }
            }

            if received.len() == payload.len() {
                break;
            }
        }

        assert!(saw_zero_wnd, "receiver must advertise wnd_size = 0");
        assert!(dropped_reopen_ack, "test must drop window-open ACK");
        assert!(
            mux_a
                .conn_stats(conn_a)
                .is_some_and(|s| s.zero_window_probes > 0),
            "zero-window persist probe must fire to break deadlock"
        );
        assert_eq!(received.len(), payload.len());
        assert_eq!(SimRng::fnv1a_64(&received), expected_hash);
    }

    // (b) Reorder `ST_FIN` ahead of last 3 `ST_DATA` packets + verify lost `ST_FIN` retransmission!
    {
        let mut mux_a = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(701),
            initial_seq_nr: Some(100),
            send_buffer_bytes: 256 * 1024,
            recv_buffer_bytes: 256 * 1024,
            enable_plpmtud: false,
            ..UtpConfig::default()
        });
        let mut mux_b = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(702),
            recv_buffer_bytes: 256 * 1024,
            enable_plpmtud: false,
            ..UtpConfig::default()
        });

        let conn_a = mux_a
            .connect(addr_b(), 1_000)
            .unwrap_or_else(|e| panic!("{e:?}"));
        let syn = mux_a.poll_outbound().unwrap_or_else(|| panic!("syn"));
        let ev_b = mux_b
            .on_udp_packet(addr_a(), &syn.payload, 2_000)
            .unwrap_or_default();
        let conn_b = ev_b
            .iter()
            .find_map(|e| match e {
                UtpPollEvent::IncomingAccepted(id, _) => Some(*id),
                _ => None,
            })
            .unwrap_or_else(|| panic!("accepted"));
        let synack = mux_b.poll_outbound().unwrap_or_else(|| panic!("synack"));
        let _ = mux_a.on_udp_packet(addr_b(), &synack.payload, 3_000);

        // Warm up cwnd past 10 KiB so all 10 final packets + ST_FIN emit in a single burst.
        let (warmup, warmup_hash) = make_prng_payload(0x0003_B111, 64 * 1024);
        let mut w_sent = 0_usize;
        let mut w_recv = Vec::new();
        let mut rx_w = [0_u8; 8192];
        let mut t = 4_000_u64;
        while w_recv.len() < warmup.len() {
            if w_sent < warmup.len()
                && let Ok(n) = mux_a.send(conn_a, warmup.get(w_sent..).unwrap_or(&[]), t)
            {
                w_sent = w_sent.saturating_add(n);
            }
            while let Some(d) = mux_a.poll_outbound() {
                let _ = mux_b.on_udp_packet(addr_a(), &d.payload, t.saturating_add(500));
            }
            while let Ok(n) = mux_b.recv(conn_b, &mut rx_w) {
                if n == 0 {
                    break;
                }
                if let Some(s) = rx_w.get(..n) {
                    w_recv.extend_from_slice(s);
                }
            }
            let _ = mux_b.on_tick(t.saturating_add(45_000));
            while let Some(d) = mux_b.poll_outbound() {
                let _ = mux_a.on_udp_packet(addr_b(), &d.payload, t.saturating_add(46_000));
            }
            t = t.saturating_add(50_000);
        }
        assert_eq!(SimRng::fnv1a_64(&w_recv), warmup_hash);
        assert!(mux_a.metrics(conn_a).is_some_and(|m| m.cwnd_bytes >= 8_000));

        let (payload, expected_hash) = make_prng_payload(0x0003_B222, 5_000);
        // Send 10 packets of 500 bytes each, then `ST_FIN`.
        for i in 0..10_usize {
            let start = i.saturating_mul(500);
            let end = start.saturating_add(500);
            assert_eq!(
                mux_a.send(conn_a, payload.get(start..end).unwrap_or(&[]), t),
                Ok(500)
            );
        }
        assert_eq!(mux_a.close(conn_a, t), Ok(()));

        let mut all_pkts: Vec<OutboundDatagram> = Vec::new();
        while let Some(d) = mux_a.poll_outbound() {
            all_pkts.push(d);
        }
        assert!(
            all_pkts.len() >= 4,
            "need >= 4 outbound packets including ST_FIN"
        );

        // Deliver all packets EXCEPT the last 3 `ST_DATA` packets and `ST_FIN`.
        let fin_pkt = all_pkts.pop().unwrap_or_else(|| panic!("fin"));
        assert_eq!(
            UtpPacket::decode(&fin_pkt.payload)
                .unwrap_or_else(|e| panic!("{e:?}"))
                .header
                .packet_type,
            PacketType::Fin
        );
        let data_3 = all_pkts.pop().unwrap_or_else(|| panic!("d3"));
        let data_2 = all_pkts.pop().unwrap_or_else(|| panic!("d2"));
        let data_1 = all_pkts.pop().unwrap_or_else(|| panic!("d1"));

        for d in all_pkts {
            let _ = mux_b.on_udp_packet(addr_a(), &d.payload, 5_000);
        }

        // Deliver `ST_FIN` BEFORE the last 3 `ST_DATA` packets!
        let fin_evs = mux_b
            .on_udp_packet(addr_a(), &fin_pkt.payload, 6_000)
            .unwrap_or_default();
        assert!(
            !fin_evs.contains(&UtpPollEvent::Closed(conn_b)),
            "must NOT signal EOF/Closed before missing seq_nr < eof_pkt data arrives"
        );
        assert!(!mux_b.is_remote_eof(conn_b));

        // Now deliver the 3 missing `ST_DATA` packets in reverse/out-of-order!
        let ev_d3 = mux_b
            .on_udp_packet(addr_a(), &data_3.payload, 7_000)
            .unwrap_or_default();
        assert!(!mux_b.is_remote_eof(conn_b));
        assert!(!ev_d3.contains(&UtpPollEvent::Closed(conn_b)));

        let _ = mux_b.on_udp_packet(addr_a(), &data_2.payload, 7_100);
        assert!(!mux_b.is_remote_eof(conn_b));

        let ev_d1 = mux_b
            .on_udp_packet(addr_a(), &data_1.payload, 7_200)
            .unwrap_or_default();
        assert!(ev_d1.contains(&UtpPollEvent::Readable(conn_b)));
        assert!(ev_d1.contains(&UtpPollEvent::Closed(conn_b)));
        assert!(mux_b.is_remote_eof(conn_b));

        let mut out = vec![0_u8; 8192];
        let n = mux_b.recv(conn_b, &mut out).unwrap_or(0);
        assert_eq!(n, payload.len());
        assert_eq!(SimRng::fnv1a_64(out.get(..n).unwrap_or(&[])), expected_hash);

        // Lost `ST_FIN` retransmission test: drop initial `ST_FIN`, tick clock -> resent!
        let mut mux_fin_a = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(711),
            enable_plpmtud: false,
            ..UtpConfig::default()
        });
        let mut mux_fin_b = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(712),
            enable_plpmtud: false,
            ..UtpConfig::default()
        });
        let fa = mux_fin_a
            .connect(addr_b(), 0)
            .unwrap_or_else(|e| panic!("{e:?}"));
        if let Some(s) = mux_fin_a.poll_outbound() {
            let _ = mux_fin_b.on_udp_packet(addr_a(), &s.payload, 100);
        }
        if let Some(sa) = mux_fin_b.poll_outbound() {
            let _ = mux_fin_a.on_udp_packet(addr_b(), &sa.payload, 200);
        }
        assert_eq!(mux_fin_a.close(fa, 300), Ok(()));
        // Drop initial ST_FIN!
        let dropped_fin = mux_fin_a.poll_outbound();
        assert!(dropped_fin.is_some());
        // Advance beyond initial RTO (500ms) -> mux_fin_a retransmits ST_FIN!
        let _ = mux_fin_a.on_tick(1_000_000);
        let resent_fin = mux_fin_a
            .poll_outbound()
            .unwrap_or_else(|| panic!("expected ST_FIN retransmission"));
        let fin_pkt_dec =
            UtpPacket::decode(&resent_fin.payload).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(fin_pkt_dec.header.packet_type, PacketType::Fin);
        let evs = mux_fin_b
            .on_udp_packet(addr_a(), &resent_fin.payload, 1_001_000)
            .unwrap_or_default();
        assert!(evs.iter().any(|e| matches!(e, UtpPollEvent::Closed(_))));
    }
}

/// Selective SACK (>64-bit bitmask) retransmission on dropped `#10, #12, #45`
/// and zero spurious fast-retransmits on 1-slot adjacent packet reordering.
#[test]
fn utp_04_selective_sack_over_64_bits_and_reordering_tolerance() {
    // (a) Large window (> 80 packets): drop #10, #12, #45 -> SACK >64 bits triggers exact selective resend!
    {
        let mut mux_a = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(801),
            initial_seq_nr: Some(1_000),
            send_buffer_bytes: 512 * 1024,
            recv_buffer_bytes: 512 * 1024,
            max_link_mtu: 1_500,
            enable_plpmtud: false,
            ..UtpConfig::default()
        });
        let mut mux_b = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(802),
            recv_buffer_bytes: 512 * 1024,
            enable_plpmtud: false,
            ..UtpConfig::default()
        });

        let conn_a = mux_a
            .connect(addr_b(), 0)
            .unwrap_or_else(|e| panic!("{e:?}"));
        let syn = mux_a.poll_outbound().unwrap_or_else(|| panic!("syn"));
        let ev_b = mux_b
            .on_udp_packet(addr_a(), &syn.payload, 1_000)
            .unwrap_or_default();
        let conn_b = ev_b
            .iter()
            .find_map(|e| match e {
                UtpPollEvent::IncomingAccepted(id, _) => Some(*id),
                _ => None,
            })
            .unwrap_or_else(|| panic!("conn_b"));
        let synack = mux_b.poll_outbound().unwrap_or_else(|| panic!("synack"));
        let _ = mux_a.on_udp_packet(addr_b(), &synack.payload, 2_000);

        // Warm up cwnd cleanly past 85 packets (`> 55 KiB`) so all 85 burst segments emit at once!
        let mut warmup_chunk = vec![0_u8; 64 * 1024];
        SimRng::fill_pattern_at(0x04A0, 0, &mut warmup_chunk);
        let mut t = 10_000_u64;
        let mut rx_tmp = [0_u8; 32_768];
        let mut warmup_sent = 0_usize;
        let mut warmup_recv = 0_usize;
        for _ in 0..1_000_usize {
            let cwnd_ok = mux_a
                .metrics(conn_a)
                .is_some_and(|m| m.cwnd_bytes >= 55_000);
            if !cwnd_ok && let Ok(n) = mux_a.send(conn_a, &warmup_chunk, t) {
                warmup_sent = warmup_sent.saturating_add(n);
            }
            while let Some(d) = mux_a.poll_outbound() {
                let _ = mux_b.on_udp_packet(addr_a(), &d.payload, t.saturating_add(1_000));
            }
            while let Ok(n) = mux_b.recv(conn_b, &mut rx_tmp) {
                if n == 0 {
                    break;
                }
                warmup_recv = warmup_recv.saturating_add(n);
            }
            let _ = mux_b.on_tick(t.saturating_add(50_000));
            while let Some(d) = mux_b.poll_outbound() {
                let _ = mux_a.on_udp_packet(addr_b(), &d.payload, t.saturating_add(52_000));
            }
            t = t.saturating_add(55_000);
            if cwnd_ok && warmup_recv == warmup_sent {
                break;
            }
        }
        assert_eq!(warmup_recv, warmup_sent);
        assert!(
            mux_a
                .metrics(conn_a)
                .is_some_and(|m| m.cwnd_bytes >= 55_000),
            "cwnd must exceed 55 KiB after warmup: {:?}",
            mux_a.metrics(conn_a)
        );

        // Now cwnd is > 60 KiB (`> 100` segments!). Send 85 distinct packets (`42,500` B).
        let (burst_data, burst_hash) = make_prng_payload(0x04A1, 85 * 500);
        for i in 0..85_usize {
            let start = i.saturating_mul(500);
            let end = start.saturating_add(500);
            let _ = mux_a.send(conn_a, burst_data.get(start..end).unwrap_or(&[]), t);
        }

        // Intercept Sender's burst packets and drop #10, #12, #45 (1-based) on first send!
        let mut packet_idx = 0_usize;
        let mut dropped_seqs: BTreeSet<u16> = BTreeSet::new();
        let mut saw_sack_over_64_bits = false;
        let mut burst_recv = Vec::new();
        let retransmit_baseline = mux_a.conn_stats(conn_a).map_or(0, |s| s.total_retransmits);

        for round in 0..30_usize {
            let now = t.saturating_add((round as u64).saturating_mul(10_000));
            while let Some(d) = mux_a.poll_outbound() {
                if let Ok(pkt) = UtpPacket::decode(&d.payload)
                    && pkt.header.packet_type == PacketType::Data
                    && !dropped_seqs.contains(&pkt.header.seq_nr)
                {
                    packet_idx = packet_idx.saturating_add(1);
                    if matches!(packet_idx, 10 | 12 | 45) {
                        dropped_seqs.insert(pkt.header.seq_nr);
                        continue;
                    }
                }
                let _ = mux_b.on_udp_packet(addr_a(), &d.payload, now.saturating_add(1_000));
            }
            while let Ok(n) = mux_b.recv(conn_b, &mut rx_tmp) {
                if n == 0 {
                    break;
                }
                if let Some(s) = rx_tmp.get(..n) {
                    burst_recv.extend_from_slice(s);
                }
            }
            let _ = mux_b.on_tick(now.saturating_add(45_000));
            while let Some(d) = mux_b.poll_outbound() {
                if let Ok(pkt) = UtpPacket::decode(&d.payload)
                    && let Some(sack) = pkt.sack
                    && sack.byte_len() > 8
                {
                    saw_sack_over_64_bits = true;
                }
                let _ = mux_a.on_udp_packet(addr_b(), &d.payload, now.saturating_add(46_000));
            }
            if burst_recv.len() == burst_data.len() {
                break;
            }
        }

        assert_eq!(dropped_seqs.len(), 3);
        assert!(
            saw_sack_over_64_bits,
            "receiver must emit >64-bit SACK bitmask (>8 bytes) for wide hole"
        );
        assert_eq!(burst_recv.len(), burst_data.len());
        assert_eq!(SimRng::fnv1a_64(&burst_recv), burst_hash);
        let stats = mux_a.conn_stats(conn_a).unwrap_or_default();
        assert_eq!(
            stats.total_retransmits.saturating_sub(retransmit_baseline),
            3,
            "must selectively retransmit ONLY the 3 dropped packets without go-back-N"
        );
        assert_eq!(stats.fast_retransmits, 3);
        assert_eq!(stats.rto_timeouts, 0);
    }

    // (b) 1-slot adjacent packet reordering -> 0 spurious fast-retransmits!
    {
        let mut mux_a = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(811),
            send_buffer_bytes: 256 * 1024,
            recv_buffer_bytes: 256 * 1024,
            enable_plpmtud: false,
            ..UtpConfig::default()
        });
        let mut mux_b = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(812),
            recv_buffer_bytes: 256 * 1024,
            enable_plpmtud: false,
            ..UtpConfig::default()
        });
        let conn_a = mux_a
            .connect(addr_b(), 0)
            .unwrap_or_else(|e| panic!("{e:?}"));
        let syn = mux_a.poll_outbound().unwrap_or_else(|| panic!("syn"));
        let ev_b = mux_b
            .on_udp_packet(addr_a(), &syn.payload, 1_000)
            .unwrap_or_default();
        let conn_b = ev_b
            .iter()
            .find_map(|e| match e {
                UtpPollEvent::IncomingAccepted(id, _) => Some(*id),
                _ => None,
            })
            .unwrap_or_else(|| panic!("conn_b"));
        let synack = mux_b.poll_outbound().unwrap_or_else(|| panic!("synack"));
        let _ = mux_a.on_udp_packet(addr_b(), &synack.payload, 2_000);

        let (payload, expected_hash) = make_prng_payload(0x04B2, 60 * 500);
        let mut sent = 0_usize;
        let mut received = Vec::new();
        let mut rx_tmp = [0_u8; 8192];
        let mut t = 5_000_u64;

        for _ in 0..100_usize {
            if sent < payload.len()
                && let Ok(n) = mux_a.send(conn_a, payload.get(sent..).unwrap_or(&[]), t)
            {
                sent = sent.saturating_add(n);
            }
            let mut batch: Vec<OutboundDatagram> = Vec::new();
            while let Some(d) = mux_a.poll_outbound() {
                batch.push(d);
            }
            // Swap every adjacent pair `(2k, 2k+1)` to induce 1-slot packet reordering!
            let mut idx = 0_usize;
            while idx.saturating_add(1) < batch.len() {
                batch.swap(idx, idx.saturating_add(1));
                idx = idx.saturating_add(2);
            }
            for (k, d) in batch.into_iter().enumerate() {
                let ts = t.saturating_add((k as u64).saturating_mul(200));
                let _ = mux_b.on_udp_packet(addr_a(), &d.payload, ts);
                while let Some(ack) = mux_b.poll_outbound() {
                    let _ = mux_a.on_udp_packet(addr_b(), &ack.payload, ts.saturating_add(100));
                }
            }
            while let Ok(n) = mux_b.recv(conn_b, &mut rx_tmp) {
                if n == 0 {
                    break;
                }
                if let Some(s) = rx_tmp.get(..n) {
                    received.extend_from_slice(s);
                }
            }
            if received.len() == payload.len() {
                break;
            }
            t = t.saturating_add(20_000);
        }

        assert_eq!(received.len(), payload.len());
        assert_eq!(SimRng::fnv1a_64(&received), expected_hash);
        let stats = mux_a.conn_stats(conn_a).unwrap_or_default();
        assert_eq!(
            stats.fast_retransmits, 0,
            "1-slot reordering must cause ZERO spurious fast-retransmits"
        );
        assert_eq!(stats.total_retransmits, 0);
    }
}

/// Live 16-bit `seq_nr = 0xfff0` & 32-bit `timestamp = 0xffff_f000` wraparound
/// (>100 packets across both boundaries) plus `±50 ppm` clock drift over 10 virtual minutes.
#[test]
fn utp_05_seq_and_timestamp_wraparound_plus_clock_drift() {
    // Verify static RFC 1982 wraparound edge cases as well.
    assert!(seq_less(0xFFF0, 0x000F));
    assert!(!seq_less(0xFFF0, 0xFF00));
    assert_eq!(seq_diff(0x000F, 0xFFF0), 31);
    assert_eq!(ts_diff_us(0x0000_0500, 0xFFFF_F000), 0x1500);

    // (a) Live transfer initialized at seq_nr = 0xfff0 and timestamp = 0xffff_f000.
    {
        let link = LinkConfig::bufferbloat(500_000, 5_000, 256_000);
        let (clock, mut net) = setup_sim_pair(link, link);
        let mut mux_a = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(901),
            initial_seq_nr: Some(0xFFF0),
            initial_timestamp_us: Some(0xFFFF_F000),
            enable_plpmtud: false,
            ..UtpConfig::default()
        });
        let mut mux_b = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(902),
            initial_seq_nr: Some(0xFFF0),
            initial_timestamp_us: Some(0xFFFF_F000),
            enable_plpmtud: false,
            ..UtpConfig::default()
        });

        let conn_a = mux_a
            .connect(addr_b(), 0)
            .unwrap_or_else(|e| panic!("{e:?}"));
        let mut conn_b: Option<UtpConnId> = None;
        let (payload, expected_hash) = make_prng_payload(0x0005_FFFF, 100 * 1024); // > 190 packets!
        let mut sent = 0_usize;
        let mut received = Vec::with_capacity(payload.len());
        let mut saw_pre_seq_wrap = false;
        let mut saw_post_seq_wrap = false;
        let mut saw_pre_ts_wrap = false;
        let mut saw_post_ts_wrap = false;
        let mut a_connected = false;
        let mut close_sent = false;
        let mut sender_closed = false;
        let mut receiver_closed = false;
        let mut rx_tmp = [0_u8; 8192];

        for _ in 0..100_000_usize {
            let now = clock.now_us();
            while let Some(d) = mux_a.poll_outbound() {
                if let Ok(pkt) = UtpPacket::decode(&d.payload) {
                    if pkt.header.seq_nr >= 0xFFF0 {
                        saw_pre_seq_wrap = true;
                    }
                    if pkt.header.seq_nr <= 0x0200 {
                        saw_post_seq_wrap = true;
                    }
                    if pkt.header.timestamp_us >= 0xFFFF_F000 {
                        saw_pre_ts_wrap = true;
                    }
                    if pkt.header.timestamp_us < 0x1000_0000 {
                        saw_post_ts_wrap = true;
                    }
                }
                let _ = net.send_packet(addr_a(), d.to, SimProto::Udp, d.payload, now);
            }
            while let Some(d) = mux_b.poll_outbound() {
                let _ = net.send_packet(addr_b(), d.to, SimProto::Udp, d.payload, now);
            }

            let next_t = [
                net.next_arrival_us(),
                mux_a.next_deadline_us(),
                mux_b.next_deadline_us(),
            ]
            .into_iter()
            .flatten()
            .min();
            let Some(t) = next_t else { break };
            if t > 30_000_000 {
                break;
            }
            clock.advance_to_us(t);
            let now = clock.now_us();
            let _ = net.deliver_due(now);

            for pkt in net.drain_for(addr_b()) {
                if let Ok(evs) = mux_b.on_udp_packet(pkt.src, &pkt.payload, now) {
                    for ev in evs {
                        match ev {
                            UtpPollEvent::IncomingAccepted(id, _) => conn_b = Some(id),
                            UtpPollEvent::Closed(id) => {
                                receiver_closed = true;
                                let _ = mux_b.close(id, now);
                            }
                            _ => {}
                        }
                    }
                }
            }
            for pkt in net.drain_for(addr_a()) {
                if let Ok(evs) = mux_a.on_udp_packet(pkt.src, &pkt.payload, now) {
                    for ev in evs {
                        if let UtpPollEvent::Connected(id) = ev
                            && id == conn_a
                        {
                            a_connected = true;
                        }
                        if let UtpPollEvent::Closed(id) = ev
                            && id == conn_a
                        {
                            sender_closed = true;
                        }
                    }
                }
            }
            let _ = mux_a.on_tick(now);
            let _ = mux_b.on_tick(now);

            if a_connected
                && sent < payload.len()
                && let Ok(n) = mux_a.send(conn_a, payload.get(sent..).unwrap_or(&[]), now)
            {
                sent = sent.saturating_add(n);
            }
            if a_connected && sent == payload.len() && !close_sent {
                let _ = mux_a.close(conn_a, now);
                close_sent = true;
            }
            if let Some(id_b) = conn_b {
                while let Ok(n) = mux_b.recv(id_b, &mut rx_tmp) {
                    if n == 0 {
                        break;
                    }
                    if let Some(s) = rx_tmp.get(..n) {
                        received.extend_from_slice(s);
                    }
                }
            }
            if sender_closed && receiver_closed && received.len() == payload.len() {
                break;
            }
        }

        assert!(
            saw_pre_seq_wrap && saw_post_seq_wrap,
            "must cross 16-bit seq_nr wrap"
        );
        assert!(
            saw_pre_ts_wrap && saw_post_ts_wrap,
            "must cross 32-bit timestamp wrap"
        );
        assert_eq!(received.len(), payload.len());
        assert_eq!(SimRng::fnv1a_64(&received), expected_hash);
    }

    // (b) `±50 ppm` clock drift over 10 virtual minutes (600,000,000 us) -> 2-minute window adapts cleanly.
    for drift_sign in [1_i64, -1_i64] {
        let mut hist = BaseDelayHistory::new();
        let link = LinkConfig::bufferbloat(150_000, 10_000, 256_000);
        let (clock, mut net) = setup_sim_pair(link, link);
        let mut mux_a = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(951),
            initial_timestamp_us: Some(0xFFFF_0000),
            enable_plpmtud: false,
            ..UtpConfig::default()
        });
        let mut mux_b = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(952),
            initial_timestamp_us: Some(0xFFFF_0000),
            enable_plpmtud: false,
            ..UtpConfig::default()
        });

        let conn_a = mux_a
            .connect(addr_b(), 0)
            .unwrap_or_else(|e| panic!("{e:?}"));
        let mut conn_b: Option<UtpConnId> = None;
        let mut a_connected = false;
        let mut total_received = 0_usize;
        let mut rx_tmp = [0_u8; 8192];
        let mut cwnd_samples_minute_9_to_10: Vec<u32> = Vec::new();
        let (chunk, _) = make_prng_payload(0x50_50_50, 8_192);

        // Step across 10 virtual minutes (`600_000_000` us) in periodic bursts.
        let mut minute_step = 0_u64;
        while minute_step <= 600_000_000 {
            clock.advance_to_us(minute_step);
            // Feed a virtual `BaseDelayHistory` sample at `±50 ppm` drift too (`50 us/s`).
            let drift_us = i64::try_from(minute_step / 20_000).unwrap_or(0) * drift_sign;
            let base_raw = 0xFFFF_0000_u32.wrapping_add(10_000);
            let drifted_sample = if drift_us >= 0 {
                base_raw.wrapping_add(u32::try_from(drift_us).unwrap_or(0))
            } else {
                base_raw.wrapping_sub(u32::try_from(drift_us.abs()).unwrap_or(0))
            };
            let (_base, q_delay) = hist.record(minute_step, drifted_sample);
            assert!(
                q_delay < 20_000,
                "2-minute sliding window must keep ±50ppm drift queuing error < 20ms, got {q_delay}us"
            );

            // Drive live packet exchange burst across `SimNetwork` with drifted peer clock!
            if a_connected {
                let _ = mux_a.send(conn_a, &chunk, clock.now_us());
            }
            for _ in 0..400_usize {
                let now = clock.now_us();
                while let Some(d) = mux_a.poll_outbound() {
                    let _ = net.send_packet(addr_a(), d.to, SimProto::Udp, d.payload, now);
                }
                while let Some(d) = mux_b.poll_outbound() {
                    let _ = net.send_packet(addr_b(), d.to, SimProto::Udp, d.payload, now);
                }
                let Some(next_arr) = net.next_arrival_us() else {
                    break;
                };
                clock.advance_to_us(next_arr);
                let now = clock.now_us();
                let peer_now = if drift_sign >= 0 {
                    now.saturating_add(now / 20_000)
                } else {
                    now.saturating_sub(now / 20_000)
                };
                let _ = net.deliver_due(now);
                for pkt in net.drain_for(addr_b()) {
                    if let Ok(evs) = mux_b.on_udp_packet(pkt.src, &pkt.payload, peer_now) {
                        for ev in evs {
                            if let UtpPollEvent::IncomingAccepted(id, _) = ev {
                                conn_b = Some(id);
                            }
                        }
                    }
                }
                for pkt in net.drain_for(addr_a()) {
                    if let Ok(evs) = mux_a.on_udp_packet(pkt.src, &pkt.payload, now) {
                        for ev in evs {
                            if let UtpPollEvent::Connected(id) = ev
                                && id == conn_a
                            {
                                a_connected = true;
                            }
                        }
                    }
                }
                let _ = mux_b.on_tick(peer_now);
                let _ = mux_a.on_tick(now);
                if let Some(id_b) = conn_b {
                    while let Ok(n) = mux_b.recv(id_b, &mut rx_tmp) {
                        if n == 0 {
                            break;
                        }
                        total_received = total_received.saturating_add(n);
                    }
                }
            }

            if minute_step >= 540_000_000
                && let Some(m) = mux_a.metrics(conn_a)
            {
                cwnd_samples_minute_9_to_10.push(m.cwnd_bytes);
            }
            minute_step = minute_step.saturating_add(20_000_000);
        }

        assert!(total_received > 100_000);
        assert!(
            cwnd_samples_minute_9_to_10.iter().any(|&c| c > 2_000),
            "throughput must NOT collapse after 10 virtual minutes under ±50ppm drift: {cwnd_samples_minute_9_to_10:?}"
        );
    }
}

/// Half-open `ST_SYN` flood protection (zero 5x amplification),
/// `EWOULDBLOCK`/`ENOBUFS` send backpressure without cwnd collapse, and real multi-MB
/// bidirectional OS loopback transfer over `bt-net::NetworkCompartment` UDP sockets!
#[tokio::test]
async fn utp_06_syn_flood_backpressure_and_os_loopback() {
    // (a) Half-open `ST_SYN` flood: 1,000 spoofed ST_SYN -> bounded table, <= 1x reply,
    // outbound connect() unblocked, and legitimate peer connects & transfers cleanly via SYN-cookie!
    {
        let mut listener = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(1101),
            syn_cookie_secret: Some([0x33_u8; 32]),
            max_unconfirmed_inbound: 16,
            max_connections: 128,
            max_outbound_connections: 64,
            ..UtpConfig::default()
        });

        let mut total_syn_replies = 0_usize;
        for i in 0_u32..1_000 {
            let b2 = u8::try_from((i >> 8) & 0xFF).unwrap_or(0);
            let b3 = u8::try_from(i & 0xFF).unwrap_or(0);
            let spoof_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, b2, b3)), 40_000);
            let syn_hdr = UtpHeader {
                packet_type: PacketType::Syn,
                version: UTP_VERSION,
                extension: 0,
                connection_id: u16::try_from(i.wrapping_add(100) & 0xFFFF).unwrap_or(100),
                timestamp_us: 10_000_u32.wrapping_add(i),
                timestamp_diff_us: 0,
                wnd_size: 65_536,
                seq_nr: 1,
                ack_nr: 0,
            };
            let mut buf = Vec::new();
            let _ = encode_packet_into(&syn_hdr, None, None, 0, &[], &mut buf);
            let _ =
                listener.on_udp_packet(spoof_ip, &buf, 100_000_u64.saturating_add(u64::from(i)));
            while listener.poll_outbound().is_some() {
                total_syn_replies = total_syn_replies.saturating_add(1);
            }
        }
        // Verify ZERO 5x SYN-ACK retransmissions across 1.5s active flood window (`< 2s` evict age),
        // AND keep half-open table full so legitimate peer exercises stateless SYN-cookie validation!
        for step in 1_u64..=6 {
            let _ = listener.on_tick(100_000_u64.saturating_add(step.saturating_mul(200_000)));
            while listener.poll_outbound().is_some() {
                total_syn_replies = total_syn_replies.saturating_add(1);
            }
        }

        assert!(
            total_syn_replies <= 1_000,
            "zero 5x amplification allowed: emitted {total_syn_replies} replies for 1000 SYNs"
        );
        let stats = listener.mux_stats();
        assert!(stats.unconfirmed_inbound <= 16);
        assert!(stats.syn_cookies_issued > 900);

        // Verify listener's outbound `connect()` quota is completely unblocked by inbound flood!
        let out_probe = listener.connect(addr_b(), 1_400_000);
        assert!(
            out_probe.is_ok(),
            "inbound SYN flood must never block outbound connect()"
        );
        while listener.poll_outbound().is_some() {}

        // Legitimate peer connects DURING the flood via stateless SYN-cookie and transfers PRNG stream!
        let legit_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 88, 0, 5)), 51413);
        let listener_addr = addr_a();
        let mut legit = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(1102),
            enable_plpmtud: false,
            ..UtpConfig::default()
        });
        let legit_id = legit
            .connect(listener_addr, 1_500_000)
            .unwrap_or_else(|e| panic!("{e:?}"));
        let syn = legit
            .poll_outbound()
            .unwrap_or_else(|| panic!("legit ST_SYN"));
        let mut accepted_id: Option<UtpConnId> = None;
        if let Ok(syn_evs) = listener.on_udp_packet(legit_addr, &syn.payload, 1_501_000) {
            for ev in syn_evs {
                if let UtpPollEvent::IncomingAccepted(id, _) = ev {
                    accepted_id = Some(id);
                }
            }
        }
        let synack = listener
            .poll_outbound()
            .unwrap_or_else(|| panic!("legit SYN-ACK cookie"));
        let evs = legit
            .on_udp_packet(listener_addr, &synack.payload, 1_502_000)
            .unwrap_or_default();
        assert!(evs.contains(&UtpPollEvent::Connected(legit_id)));

        let (msg, msg_hash) = make_prng_payload(0xC00C_1E00, 16 * 1024);
        let mut sent = 0_usize;
        let mut received = Vec::new();
        let mut rx_tmp = [0_u8; 4096];
        let mut t = 1_503_000_u64;

        for _ in 0..200_usize {
            if sent < msg.len()
                && let Ok(n) = legit.send(legit_id, msg.get(sent..).unwrap_or(&[]), t)
            {
                sent = sent.saturating_add(n);
            }
            while let Some(d) = legit.poll_outbound() {
                if let Ok(evs) =
                    listener.on_udp_packet(legit_addr, &d.payload, t.saturating_add(1_000))
                {
                    for ev in evs {
                        if let UtpPollEvent::IncomingAccepted(id, _) = ev {
                            accepted_id = Some(id);
                        }
                    }
                }
            }
            if let Some(id) = accepted_id {
                while let Ok(n) = listener.recv(id, &mut rx_tmp) {
                    if n == 0 {
                        break;
                    }
                    if let Some(s) = rx_tmp.get(..n) {
                        received.extend_from_slice(s);
                    }
                }
            }
            let _ = listener.on_tick(t.saturating_add(45_000));
            while let Some(d) = listener.poll_outbound() {
                let _ = legit.on_udp_packet(listener_addr, &d.payload, t.saturating_add(46_000));
            }
            if received.len() == msg.len() {
                break;
            }
            t = t.saturating_add(50_000);
        }

        assert!(accepted_id.is_some());
        assert!(listener.mux_stats().syn_cookies_validated >= 1);
        assert_eq!(received.len(), msg.len());
        assert_eq!(SimRng::fnv1a_64(&received), msg_hash);
    }

    // (b) Local `EWOULDBLOCK` / `ENOBUFS` backpressure -> resends cleanly WITHOUT cwnd collapse!
    {
        assert_eq!(
            classify_udp_send_error(&NetError::WouldBlock),
            UdpSendErrorKind::WouldBlockOrEnobufs
        );
        assert_eq!(
            classify_udp_send_error(&NetError::Io {
                kind: std::io::ErrorKind::Other,
                message: "No buffer space available (os error 105)".to_owned(),
            }),
            UdpSendErrorKind::WouldBlockOrEnobufs
        );
        assert_eq!(
            classify_udp_send_error(&NetError::Io {
                kind: std::io::ErrorKind::Other,
                message: "Message too long (os error 10040)".to_owned(),
            }),
            UdpSendErrorKind::MsgTooLong
        );

        let mut mux_a = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(1201),
            enable_plpmtud: false,
            ..UtpConfig::default()
        });
        let mut mux_b = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(1202),
            enable_plpmtud: false,
            ..UtpConfig::default()
        });

        let conn_a = mux_a
            .connect(addr_b(), 0)
            .unwrap_or_else(|e| panic!("{e:?}"));
        let syn = mux_a.poll_outbound().unwrap_or_else(|| panic!("syn"));
        let ev_b = mux_b
            .on_udp_packet(addr_a(), &syn.payload, 1_000)
            .unwrap_or_default();
        let conn_b = ev_b
            .iter()
            .find_map(|e| match e {
                UtpPollEvent::IncomingAccepted(id, _) => Some(*id),
                _ => None,
            })
            .unwrap_or_else(|| panic!("conn_b"));
        let synack = mux_b.poll_outbound().unwrap_or_else(|| panic!("synack"));
        let _ = mux_a.on_udp_packet(addr_b(), &synack.payload, 2_000);

        let (payload, expected_hash) = make_prng_payload(0xE0B0_F500, 64 * 1024);
        let mut sent = 0_usize;
        let mut received = Vec::new();
        let mut rx_tmp = [0_u8; 8192];
        let mut t = 10_000_u64;
        let mut tx_attempts = 0_usize;

        for _ in 0..500_usize {
            if sent < payload.len()
                && let Ok(n) = mux_a.send(conn_a, payload.get(sent..).unwrap_or(&[]), t)
            {
                sent = sent.saturating_add(n);
            }
            while let Some(d) = mux_a.poll_outbound() {
                tx_attempts = tx_attempts.saturating_add(1);
                // Simulate every 3rd local UDP send hitting `ENOBUFS` / `EWOULDBLOCK`!
                if tx_attempts.is_multiple_of(3) {
                    mux_a.on_outbound_would_block(d, t);
                    break;
                }
                let _ = mux_b.on_udp_packet(addr_a(), &d.payload, t.saturating_add(1_000));
            }
            while let Ok(n) = mux_b.recv(conn_b, &mut rx_tmp) {
                if n == 0 {
                    break;
                }
                if let Some(s) = rx_tmp.get(..n) {
                    received.extend_from_slice(s);
                }
            }
            let _ = mux_b.on_tick(t.saturating_add(45_000));
            while let Some(d) = mux_b.poll_outbound() {
                let _ = mux_a.on_udp_packet(addr_b(), &d.payload, t.saturating_add(46_000));
            }
            let _ = mux_a.on_tick(t.saturating_add(50_000));
            if received.len() == payload.len() {
                break;
            }
            t = t.saturating_add(55_000);
        }

        assert_eq!(received.len(), payload.len());
        assert_eq!(SimRng::fnv1a_64(&received), expected_hash);
        assert!(mux_a.mux_stats().backpressure_resends > 0);
        let c_stats = mux_a.conn_stats(conn_a).unwrap_or_default();
        assert_eq!(
            c_stats.congestion_losses, 0,
            "local ENOBUFS backpressure must NOT trigger congestion cwnd collapse"
        );
        assert_eq!(c_stats.rto_timeouts, 0);
    }

    // (c) Real multi-MB bidirectional PRNG-seeded loopback transfer over `bt-net::NetworkCompartment`!
    {
        let Ok(ifaces) = bt_sys::list_network_interfaces() else {
            panic!("OS interface enumeration must succeed");
        };
        let Some(loopback) = ifaces
            .iter()
            .find(|i| i.is_up && i.ipv4_addrs.contains(&Ipv4Addr::LOCALHOST))
            .cloned()
        else {
            panic!("active IPv4 loopback interface required");
        };

        let provider = Arc::new(MockInterfaceProvider::new(vec![loopback.clone()]));
        let tls = StrictTlsConfig::system_roots().unwrap_or_else(|e| panic!("tls: {e:?}"));
        let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());

        let make_compartment = || {
            NetworkCompartment::new(NetworkCompartmentConfig {
                policy: CompartmentPolicy::VpnInterface {
                    if_name: loopback.name.clone(),
                    address_family: AddressFamilyPolicy::Ipv4Only,
                    strict_kill_switch: true,
                    suppress_v6_if_v4_only: true,
                    dns_policy: DnsPolicy::InterfaceDnsOnly,
                },
                tls: tls.clone(),
                interface_provider: Arc::clone(&provider) as Arc<dyn InterfaceProvider>,
                bootstrap_hosts: BTreeMap::new(),
                clock: Arc::clone(&clock),
                connect_timeout_ms: 5_000,
                dns_timeout_ms: 5_000,
            })
        };

        let comp_a = make_compartment();
        let comp_b = make_compartment();

        let udp_a: Box<dyn TransportDatagram> = comp_a
            .bind_udp(0)
            .await
            .unwrap_or_else(|e| panic!("bind_udp A failed: {e:?}"));
        let udp_b: Box<dyn TransportDatagram> = comp_b
            .bind_udp(0)
            .await
            .unwrap_or_else(|e| panic!("bind_udp B failed: {e:?}"));

        let (actor_a, join_a) = UtpSocketActor::spawn(
            udp_a,
            Arc::clone(&clock),
            UtpConfig {
                send_buffer_bytes: 1024 * 1024,
                recv_buffer_bytes: 1024 * 1024,
                ..UtpConfig::default()
            },
        )
        .unwrap_or_else(|e| panic!("spawn A failed: {e:?}"));
        let (actor_b, join_b) = UtpSocketActor::spawn(
            udp_b,
            Arc::clone(&clock),
            UtpConfig {
                send_buffer_bytes: 1024 * 1024,
                recv_buffer_bytes: 1024 * 1024,
                ..UtpConfig::default()
            },
        )
        .unwrap_or_else(|e| panic!("spawn B failed: {e:?}"));

        let addr_b_local = actor_b.local_addr();
        let accept_fut = actor_b.accept();
        let connect_fut = actor_a.connect(addr_b_local);
        let (conn_res_a, accept_res_b) = tokio::join!(connect_fut, accept_fut);
        let id_a = conn_res_a.unwrap_or_else(|e| panic!("connect A->B failed: {e:?}"));
        let (id_b, _) = accept_res_b.unwrap_or_else(|| panic!("accept B failed"));

        // Simultaneous 4 MiB A->B and 4 MiB B->A non-uniform PRNG bidirectional streams!
        const XFER_BYTES: usize = 4 * 1024 * 1024;
        let (tx_a_data, hash_ab) = make_prng_payload(0x000A_11CE_2026, XFER_BYTES);
        let (tx_b_data, hash_ba) = make_prng_payload(0x0B0B_2026, XFER_BYTES);

        let a_send_handle = actor_a.clone();
        let a_recv_handle = actor_a.clone();
        let b_send_handle = actor_b.clone();
        let b_recv_handle = actor_b.clone();

        let tx_a_task = tokio::spawn(async move {
            a_send_handle
                .send_all(id_a, &tx_a_data)
                .await
                .unwrap_or_else(|e| panic!("send A->B failed: {e:?}"));
        });
        let tx_b_task = tokio::spawn(async move {
            b_send_handle
                .send_all(id_b, &tx_b_data)
                .await
                .unwrap_or_else(|e| panic!("send B->A failed: {e:?}"));
        });

        let recv_exact = |handle: UtpActorHandle, id: UtpConnId, expected_len: usize| async move {
            let mut out = Vec::with_capacity(expected_len);
            let mut buf = vec![0_u8; 64 * 1024];
            while out.len() < expected_len {
                let n = handle
                    .recv(id, &mut buf)
                    .await
                    .unwrap_or_else(|e| panic!("recv failed: {e:?}"));
                if n == 0 {
                    break;
                }
                if let Some(s) = buf.get(..n) {
                    out.extend_from_slice(s);
                }
            }
            out
        };

        let rx_b_task = tokio::spawn(recv_exact(b_recv_handle, id_b, XFER_BYTES));
        let rx_a_task = tokio::spawn(recv_exact(a_recv_handle, id_a, XFER_BYTES));

        let run_fut = async {
            let (sa, sb, ra, rb) = tokio::join!(tx_a_task, tx_b_task, rx_a_task, rx_b_task);
            assert!(sa.is_ok() && sb.is_ok());
            let got_a = ra.unwrap_or_else(|e| panic!("join rx_a: {e:?}"));
            let got_b = rb.unwrap_or_else(|e| panic!("join rx_b: {e:?}"));
            (got_a, got_b)
        };

        let (got_a, got_b) = tokio::time::timeout(Duration::from_secs(30), run_fut)
            .await
            .unwrap_or_else(|_| panic!("4 MiB bidirectional OS loopback transfer timed out"));

        assert_eq!(got_b.len(), XFER_BYTES);
        assert_eq!(got_a.len(), XFER_BYTES);
        assert_eq!(
            SimRng::fnv1a_64(&got_b),
            hash_ab,
            "A->B 4 MiB PRNG digest mismatch"
        );
        assert_eq!(
            SimRng::fnv1a_64(&got_a),
            hash_ba,
            "B->A 4 MiB PRNG digest mismatch"
        );

        let metrics_a = actor_a.metrics(id_a).await;
        assert!(metrics_a.is_some_and(|m| m.cwnd_bytes >= 1_024 && m.mtu_bytes >= 500));

        let _ = tokio::join!(actor_a.close(id_a), actor_b.close(id_b));
        actor_a.shutdown().await;
        actor_b.shutdown().await;
        let _ = tokio::join!(join_a, join_b);
    }
}

fn encode_reset_packet(connection_id: u16, timestamp_us: u32, seq_nr: u16, ack_nr: u16) -> Vec<u8> {
    let hdr = UtpHeader {
        packet_type: PacketType::Reset,
        version: UTP_VERSION,
        extension: 0,
        connection_id,
        timestamp_us,
        timestamp_diff_us: 0,
        wnd_size: 0,
        seq_nr,
        ack_nr,
    };
    let mut buf = Vec::new();
    let _ = encode_packet_into(&hdr, None, None, 0, &[], &mut buf);
    buf
}

#[test]
fn utp_07_st_reset_conn_id_send_both_directions_and_invalid_rejection() {
    // 1. Initiator (outbound) direction: `demux` keyed by `conn_id_recv = C`,
    //    `conn_id_send = C.wrapping_add(1)`.
    {
        let mut mux_a = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(71),
            enforce_per_ip_syn_ratelimit: false,
            ..UtpConfig::default()
        });
        let mut mux_b = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(72),
            enforce_per_ip_syn_ratelimit: false,
            ..UtpConfig::default()
        });

        let id_a = mux_a
            .connect(addr_b(), 1_000)
            .unwrap_or_else(|e| panic!("connect failed: {e:?}"));
        let syn = mux_a
            .poll_outbound()
            .unwrap_or_else(|| panic!("expected ST_SYN"));
        let decoded_syn =
            UtpPacket::decode(&syn.payload).unwrap_or_else(|e| panic!("decode ST_SYN: {e:?}"));
        let initiator_recv = decoded_syn.header.connection_id;
        let initiator_send = initiator_recv.wrapping_add(1);

        let _ = mux_b
            .on_udp_packet(addr_a(), &syn.payload, 2_000)
            .unwrap_or_else(|e| panic!("mux_b syn failed: {e:?}"));
        let synack = mux_b
            .poll_outbound()
            .unwrap_or_else(|| panic!("expected SYN-ACK"));
        let ev_a = mux_a
            .on_udp_packet(addr_b(), &synack.payload, 3_000)
            .unwrap_or_else(|e| panic!("mux_a synack failed: {e:?}"));
        assert!(ev_a.contains(&UtpPollEvent::Connected(id_a)));
        assert_eq!(mux_a.conn_state(id_a), Some(ConnState::Established));

        // Invalid conn_ids adjacent to `conn_id_recv` / `conn_id_send` MUST be rejected.
        for bad_id in [
            initiator_recv.wrapping_sub(1),
            initiator_send.wrapping_add(1),
        ] {
            let bad_reset = encode_reset_packet(bad_id, 4_000, 1, 0);
            let evs = mux_a
                .on_udp_packet(addr_b(), &bad_reset, 4_000)
                .unwrap_or_else(|e| panic!("bad reset failed: {e:?}"));
            assert!(
                evs.is_empty(),
                "invalid reset conn_id {bad_id} must be ignored"
            );
            assert_eq!(mux_a.conn_state(id_a), Some(ConnState::Established));
        }
        assert_eq!(mux_a.mux_stats().spoofed_resets_dropped, 2);

        // Valid ST_RESET carrying `conn_id_send` (`conn_id_recv + 1`) tears down cleanly.
        let reset_send = encode_reset_packet(initiator_send, 5_000, 1, 0);
        let evs = mux_a
            .on_udp_packet(addr_b(), &reset_send, 5_000)
            .unwrap_or_else(|e| panic!("valid reset failed: {e:?}"));
        assert_eq!(
            evs,
            vec![UtpPollEvent::Error(id_a, UtpError::ConnectionReset)]
        );
        assert!(mux_a.conn_state(id_a).is_none());
        assert_eq!(mux_a.mux_stats().active_connections, 0);
        assert_eq!(mux_a.mux_stats().spoofed_resets_dropped, 2);
    }

    // 2. Responder (inbound) direction: `demux` keyed by `conn_id_recv = C + 1`,
    //    `conn_id_send = C = conn_id_recv.wrapping_sub(1)`.
    {
        let mut mux_a = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(81),
            enforce_per_ip_syn_ratelimit: false,
            ..UtpConfig::default()
        });
        let mut mux_b = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(82),
            enforce_per_ip_syn_ratelimit: false,
            ..UtpConfig::default()
        });

        let id_a = mux_a
            .connect(addr_b(), 1_000)
            .unwrap_or_else(|e| panic!("connect failed: {e:?}"));
        let syn = mux_a
            .poll_outbound()
            .unwrap_or_else(|| panic!("expected ST_SYN"));
        let decoded_syn =
            UtpPacket::decode(&syn.payload).unwrap_or_else(|e| panic!("decode ST_SYN: {e:?}"));
        let responder_send = decoded_syn.header.connection_id;
        let responder_recv = responder_send.wrapping_add(1);

        let ev_b = mux_b
            .on_udp_packet(addr_a(), &syn.payload, 2_000)
            .unwrap_or_else(|e| panic!("mux_b syn failed: {e:?}"));
        let id_b = ev_b
            .iter()
            .find_map(|e| match e {
                UtpPollEvent::IncomingAccepted(id, _) => Some(*id),
                _ => None,
            })
            .unwrap_or_else(|| panic!("expected IncomingAccepted"));
        let synack = mux_b
            .poll_outbound()
            .unwrap_or_else(|| panic!("expected SYN-ACK"));
        let _ = mux_a
            .on_udp_packet(addr_b(), &synack.payload, 3_000)
            .unwrap_or_else(|e| panic!("mux_a synack failed: {e:?}"));
        let _ = mux_a.send(id_a, b"confirm", 3_500);
        let data_pkt = mux_a
            .poll_outbound()
            .unwrap_or_else(|| panic!("expected ST_DATA"));
        let _ = mux_b
            .on_udp_packet(addr_a(), &data_pkt.payload, 4_000)
            .unwrap_or_else(|e| panic!("mux_b data failed: {e:?}"));
        let mut drain_buf = [0_u8; 64];
        let _ = mux_b.recv(id_b, &mut drain_buf);
        assert_eq!(mux_b.conn_state(id_b), Some(ConnState::Established));
        assert_eq!(mux_b.mux_stats().unconfirmed_inbound, 0);

        // Invalid conn_ids adjacent to responder `conn_id_recv` / `conn_id_send` MUST be rejected.
        for bad_id in [
            responder_recv.wrapping_add(1),
            responder_send.wrapping_sub(1),
        ] {
            let bad_reset = encode_reset_packet(bad_id, 5_000, 1, 0);
            let evs = mux_b
                .on_udp_packet(addr_a(), &bad_reset, 5_000)
                .unwrap_or_else(|e| panic!("bad reset failed: {e:?}"));
            assert!(
                evs.is_empty(),
                "invalid reset conn_id {bad_id} must be ignored"
            );
            assert_eq!(mux_b.conn_state(id_b), Some(ConnState::Established));
        }
        assert_eq!(mux_b.mux_stats().spoofed_resets_dropped, 2);

        // Valid ST_RESET carrying `conn_id_send` (`conn_id_recv - 1`) tears down cleanly.
        let reset_send = encode_reset_packet(responder_send, 6_000, 1, 0);
        let evs = mux_b
            .on_udp_packet(addr_a(), &reset_send, 6_000)
            .unwrap_or_else(|e| panic!("valid reset failed: {e:?}"));
        assert_eq!(
            evs,
            vec![UtpPollEvent::Error(id_b, UtpError::ConnectionReset)]
        );
        assert!(mux_b.conn_state(id_b).is_none());
        assert_eq!(mux_b.mux_stats().active_connections, 0);
        assert_eq!(mux_b.mux_stats().spoofed_resets_dropped, 2);
    }

    // 3. Wraparound (`u16::MAX` <-> `0`), unconfirmed inbound cleanup, FinWait `Closed`,
    //    and non-shadowing by an adjacent demux entry.
    {
        let mut srv = StandardUtpMux::new(UtpConfig {
            rng_seed: Some(91),
            enforce_per_ip_syn_ratelimit: false,
            ..UtpConfig::default()
        });

        let make_syn = |conn_id: u16, seq: u16| -> Vec<u8> {
            let hdr = UtpHeader {
                packet_type: PacketType::Syn,
                version: UTP_VERSION,
                extension: 0,
                connection_id: conn_id,
                timestamp_us: 1_000,
                timestamp_diff_us: 0,
                wnd_size: 65_536,
                seq_nr: seq,
                ack_nr: 0,
            };
            let mut buf = Vec::new();
            let _ = encode_packet_into(&hdr, None, None, 0, &[], &mut buf);
            buf
        };

        // Inbound SYN with `conn_id = u16::MAX` -> `conn_id_recv = 0`, `conn_id_send = u16::MAX`.
        let syn_wrap = make_syn(u16::MAX, 1);
        let ev_wrap = srv
            .on_udp_packet(addr_a(), &syn_wrap, 1_000)
            .unwrap_or_else(|e| panic!("syn_wrap failed: {e:?}"));
        let id_wrap = ev_wrap
            .iter()
            .find_map(|e| match e {
                UtpPollEvent::IncomingAccepted(id, _) => Some(*id),
                _ => None,
            })
            .unwrap_or_else(|| panic!("expected id_wrap"));
        assert_eq!(srv.mux_stats().unconfirmed_inbound, 1);

        // Invalid `conn_id = 1` (`0 + 1`) rejected.
        let bad_wrap_reset = encode_reset_packet(1, 2_000, 1, 0);
        let ev_bad = srv
            .on_udp_packet(addr_a(), &bad_wrap_reset, 2_000)
            .unwrap_or_else(|e| panic!("bad wrap reset: {e:?}"));
        assert!(ev_bad.is_empty());
        assert_eq!(srv.mux_stats().unconfirmed_inbound, 1);
        assert_eq!(srv.mux_stats().spoofed_resets_dropped, 1);

        // Valid `ST_RESET` with `conn_id_send = u16::MAX` wraps `u16::MAX + 1 == 0` -> tears down!
        let good_wrap_reset = encode_reset_packet(u16::MAX, 3_000, 1, 0);
        let ev_good = srv
            .on_udp_packet(addr_a(), &good_wrap_reset, 3_000)
            .unwrap_or_else(|e| panic!("good wrap reset: {e:?}"));
        assert_eq!(
            ev_good,
            vec![UtpPollEvent::Error(id_wrap, UtpError::ConnectionReset)]
        );
        assert!(srv.conn_state(id_wrap).is_none());
        assert_eq!(srv.mux_stats().unconfirmed_inbound, 0);
        assert_eq!(srv.mux_stats().active_connections, 0);

        // Adjacent connection non-shadowing + `FinWait` -> `Closed(id_target)`:
        // `id_adj` has `recv = 201, send = 200`; `id_target` has `recv = 203, send = 202`.
        // `ST_RESET` with `hdr_id = 202` probes `201` (rejected by `id_adj.is_valid_reset_conn_id(202)`)
        // and then `203` (accepted by `id_target`)!
        let syn_adj = make_syn(200, 10);
        let ev_adj = srv
            .on_udp_packet(addr_a(), &syn_adj, 4_000)
            .unwrap_or_else(|e| panic!("syn_adj: {e:?}"));
        let id_adj = ev_adj
            .iter()
            .find_map(|e| match e {
                UtpPollEvent::IncomingAccepted(id, _) => Some(*id),
                _ => None,
            })
            .unwrap_or_else(|| panic!("expected id_adj"));

        let syn_target = make_syn(202, 20);
        let ev_target = srv
            .on_udp_packet(addr_a(), &syn_target, 5_000)
            .unwrap_or_else(|e| panic!("syn_target: {e:?}"));
        let id_target = ev_target
            .iter()
            .find_map(|e| match e {
                UtpPollEvent::IncomingAccepted(id, _) => Some(*id),
                _ => None,
            })
            .unwrap_or_else(|| panic!("expected id_target"));
        assert!(srv.close(id_target, 6_000).is_ok());
        assert_eq!(srv.conn_state(id_target), Some(ConnState::FinWait));

        let reset_target = encode_reset_packet(202, 7_000, 1, 0);
        let ev_reset_target = srv
            .on_udp_packet(addr_a(), &reset_target, 7_000)
            .unwrap_or_else(|e| panic!("reset_target: {e:?}"));
        assert_eq!(ev_reset_target, vec![UtpPollEvent::Closed(id_target)]);
        assert!(srv.conn_state(id_target).is_none());
        assert_eq!(srv.conn_state(id_adj), Some(ConnState::Established));
    }
}

#[tokio::test]
async fn utp_08_m24_cubic_timeout_updates_wmax_k_and_bulk_slice_transfer() {
    // 1. Verify `CongestionController::on_timeout` updates `cubic_w_max_bytes`,
    //    `cubic_w_last_max_bytes`, and `cubic_k` under CUBIC mode.
    {
        let mss = 1_400_u32;
        let mut cc = CongestionController::new(CongestionAlgorithm::Cubic, mss, 10 * 1024 * 1024);
        let mut t_us = 10_000_u64;
        // Grow cwnd in slow start to 100 * MSS (`140_000` bytes).
        while cc.cwnd_bytes() < 100_u32.saturating_mul(mss) {
            let cur = cc.cwnd_bytes();
            cc.on_ack(t_us, mss, cur, Some(20_000), 20_000);
            t_us = t_us.saturating_add(20_000);
        }
        let cwnd_before_rto = f64::from(cc.cwnd_bytes());
        assert!(cwnd_before_rto >= 140_000.0);

        cc.on_timeout(t_us);
        assert_eq!(cc.cwnd_bytes(), mss);
        assert!(
            (cc.cubic_w_last_max_bytes() - cwnd_before_rto).abs() < 1e-6,
            "expected W_last_max={cwnd_before_rto}, got {}",
            cc.cubic_w_last_max_bytes()
        );
        assert!(
            (cc.cubic_w_max_bytes() - cwnd_before_rto).abs() < 1e-6,
            "expected W_max={cwnd_before_rto}, got {}",
            cc.cubic_w_max_bytes()
        );
        let expected_k =
            (((cwnd_before_rto / f64::from(mss)) - (0.5 * cwnd_before_rto / f64::from(mss))) / 0.4)
                .cbrt();
        assert!(
            (cc.cubic_k() - expected_k).abs() < 1e-6,
            "expected K={expected_k}, got {}",
            cc.cubic_k()
        );
        assert!(cc.cubic_k() > 4.0);

        // Grow back up to 80 * MSS (< W_last_max) and trigger a second timeout -> fast convergence!
        t_us = t_us.saturating_add(100_000);
        while cc.cwnd_bytes() < 80_u32.saturating_mul(mss) {
            let cur = cc.cwnd_bytes();
            cc.on_ack(t_us, mss, cur, Some(20_000), 20_000);
            t_us = t_us.saturating_add(20_000);
        }
        let cwnd_second_rto = f64::from(cc.cwnd_bytes());
        assert!(cwnd_second_rto < cwnd_before_rto);
        cc.on_timeout(t_us);
        let exact_w_last = cc.cubic_w_last_max_bytes();
        assert!(
            (exact_w_last - cwnd_second_rto).abs() <= 1.0,
            "expected W_last_max≈{cwnd_second_rto}, got {exact_w_last}"
        );
        let expected_fast_conv_wmax = exact_w_last * 0.85;
        assert!(
            (cc.cubic_w_max_bytes() - expected_fast_conv_wmax).abs() < 1e-6,
            "expected fast-convergence W_max={expected_fast_conv_wmax}, got {}",
            cc.cubic_w_max_bytes()
        );
        let expected_k2 = (((expected_fast_conv_wmax / f64::from(mss))
            - (0.5 * exact_w_last / f64::from(mss)))
            / 0.4)
            .cbrt();
        assert!((cc.cubic_k() - expected_k2).abs() < 1e-6);
    }

    // 2. Verify bulk send/recv with slice-based `VecDeque` drain, hoisted `build_sack()`,
    //    and pending empty `recv()` over `UtpSocketActor`.
    {
        let clock = SimClock::new();
        let harness = SimNetHarness::with_clock(clock.clone(), 0xA424);
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 30, 0, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 30, 0, 2));
        harness.add_interface("if_a", vec![ip_a]);
        harness.add_interface("if_b", vec![ip_b]);
        harness.set_interface_link("if_a", "if_b", LinkConfig::ideal());
        harness.set_interface_link("if_b", "if_a", LinkConfig::ideal());

        let tls = StrictTlsConfig::system_roots().unwrap_or_else(|e| panic!("tls: {e:?}"));
        let trans_a = harness.transport(
            CompartmentPolicy::VpnInterface {
                if_name: "if_a".to_owned(),
                address_family: AddressFamilyPolicy::Ipv4Only,
                strict_kill_switch: true,
                suppress_v6_if_v4_only: true,
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "if_a",
            tls.clone(),
        );
        let trans_b = harness.transport(
            CompartmentPolicy::VpnInterface {
                if_name: "if_b".to_owned(),
                address_family: AddressFamilyPolicy::Ipv4Only,
                strict_kill_switch: true,
                suppress_v6_if_v4_only: true,
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "if_b",
            tls,
        );

        let udp_a = trans_a
            .bind_udp(0)
            .await
            .unwrap_or_else(|e| panic!("bind_udp A: {e:?}"));
        let udp_b = trans_b
            .bind_udp(0)
            .await
            .unwrap_or_else(|e| panic!("bind_udp B: {e:?}"));
        let arc_clock: Arc<dyn Clock> = Arc::new(clock.clone());
        let cfg = UtpConfig {
            congestion: CongestionAlgorithm::Cubic,
            send_buffer_bytes: 512 * 1024,
            recv_buffer_bytes: 512 * 1024,
            ..UtpConfig::default()
        };

        let (actor_a, join_a) = UtpSocketActor::spawn(udp_a, Arc::clone(&arc_clock), cfg.clone())
            .unwrap_or_else(|e| panic!("spawn A: {e:?}"));
        let (actor_b, join_b) = UtpSocketActor::spawn(udp_b, Arc::clone(&arc_clock), cfg)
            .unwrap_or_else(|e| panic!("spawn B: {e:?}"));

        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done_tick = Arc::clone(&done);
        let clock_tick = clock.clone();
        let ticker = tokio::spawn(async move {
            while !done_tick.load(std::sync::atomic::Ordering::Acquire) {
                tokio::task::yield_now().await;
                clock_tick.advance_ms(5);
            }
        });

        let addr_b = actor_b.local_addr();
        let (res_a, res_b) = tokio::join!(actor_a.connect(addr_b), actor_b.accept());
        let id_a = res_a.unwrap_or_else(|e| panic!("connect: {e:?}"));
        let (id_b, _) = res_b.unwrap_or_else(|| panic!("accept"));

        let (payload, expected_hash) = make_prng_payload(0x2424_2424, 256 * 1024);

        // Start receiver first so the initial `recv()` hits the empty-buffer path before TX begins.
        let recv_b = actor_b.clone();
        let expected_len = payload.len();
        let rx_task = tokio::spawn(async move {
            let mut out = Vec::with_capacity(expected_len);
            let mut buf = vec![0_u8; 64 * 1024];
            loop {
                let n = recv_b
                    .recv(id_b, &mut buf)
                    .await
                    .unwrap_or_else(|e| panic!("recv: {e:?}"));
                if n == 0 {
                    break;
                }
                if let Some(s) = buf.get(..n) {
                    out.extend_from_slice(s);
                }
            }
            out
        });

        tokio::task::yield_now().await;
        actor_a
            .send_all(id_a, &payload)
            .await
            .unwrap_or_else(|e| panic!("send_all: {e:?}"));
        actor_a
            .close_and_wait(id_a)
            .await
            .unwrap_or_else(|e| panic!("close_and_wait: {e:?}"));

        let got = tokio::time::timeout(Duration::from_secs(10), rx_task)
            .await
            .unwrap_or_else(|_| panic!("bulk transfer timed out"))
            .unwrap_or_else(|e| panic!("rx_task join: {e:?}"));
        assert_eq!(got.len(), payload.len());
        assert_eq!(SimRng::fnv1a_64(&got), expected_hash);

        let _ = actor_b.close(id_b).await;
        actor_a.shutdown().await;
        actor_b.shutdown().await;
        done.store(true, std::sync::atomic::Ordering::Release);
        let _ = tokio::join!(join_a, join_b, ticker);
    }
}
