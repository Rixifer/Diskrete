use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bt_net::{
    AddressFamilyPolicy, CompartmentPolicy, DnsPolicy, NetTransport, SimNetHarness, StrictTlsConfig,
};
use bt_sim::{Clock, LinkConfig, SimClock, SimRng};

use crate::{
    BufferPool, ConnState, HashedTimerWheel, PacketType, StandardUtpMux, UtpConfig, UtpError,
    UtpMux, UtpPacket, UtpPollEvent, UtpSocketActor, WHEEL_SLOTS, socks5_udp_headroom,
};

#[test]
fn syn_exponential_retransmit_microsecond_timestamp_and_connect_timeout() {
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 51413);
    let mut mux = StandardUtpMux::new(UtpConfig {
        rng_seed: Some(42),
        initial_timestamp_us: Some(1_000_000),
        connect_timeout_us: 8_000_000,
        max_retransmissions: 4,
        ..UtpConfig::default()
    });

    let start_us = 100_000_u64;
    let id = mux
        .connect(remote, start_us)
        .unwrap_or_else(|e| panic!("{e:?}"));
    let initial_syn = mux
        .poll_outbound()
        .unwrap_or_else(|| panic!("initial ST_SYN"));
    let syn_pkt = UtpPacket::decode(&initial_syn.payload).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(syn_pkt.header.packet_type, PacketType::Syn);
    // Timestamp MUST be in microseconds (not truncated to milliseconds!).
    assert_eq!(syn_pkt.header.timestamp_us, 1_000_000);

    // Next retry at +500 ms (`600_000`), then +1s (`1_600_000`), then +2s (`3_600_000`), then +4s (`7_600_000`).
    let mut syn_times = Vec::new();
    for step_ms in 1_u64..=90 {
        let now = start_us.saturating_add(step_ms.saturating_mul(100_000));
        let evs = mux.on_tick(now);
        if let Some(d) = mux.poll_outbound() {
            let p = UtpPacket::decode(&d.payload).unwrap_or_else(|e| panic!("{e:?}"));
            assert_eq!(p.header.packet_type, PacketType::Syn);
            assert_eq!(
                p.header.timestamp_us,
                1_000_000_u32
                    .wrapping_add(u32::try_from(now.saturating_sub(start_us)).unwrap_or(0))
            );
            syn_times.push(now.saturating_sub(start_us));
        }
        if evs.contains(&UtpPollEvent::Error(id, UtpError::TimedOut)) {
            assert_eq!(mux.conn_state(id), None);
            assert_eq!(syn_times, vec![500_000, 1_500_000, 3_500_000, 7_500_000]);
            return;
        }
    }
    panic!("connect timeout must fire by 8s");
}

#[test]
fn keepalive_29_seconds_on_idle_connection() {
    let a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 51413);
    let b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 51414);
    let mut mux_a = StandardUtpMux::new(UtpConfig {
        rng_seed: Some(1),
        ..UtpConfig::default()
    });
    let mut mux_b = StandardUtpMux::new(UtpConfig {
        rng_seed: Some(2),
        ..UtpConfig::default()
    });

    let id_a = mux_a.connect(b, 0).unwrap_or_else(|e| panic!("{e:?}"));
    let syn = mux_a.poll_outbound().unwrap_or_else(|| panic!("syn"));
    let _ = mux_b.on_udp_packet(a, &syn.payload, 1_000);
    let synack = mux_b.poll_outbound().unwrap_or_else(|| panic!("synack"));
    let _ = mux_a.on_udp_packet(b, &synack.payload, 2_000);
    assert_eq!(mux_a.conn_state(id_a), Some(ConnState::Established));

    // Before 29 seconds: zero idle keepalive emitted.
    let _ = mux_a.on_tick(28_999_000);
    assert!(mux_a.poll_outbound().is_none());

    // At 29 seconds: BEP 29 idle keepalive (`ST_STATE`) emitted!
    let _ = mux_a.on_tick(29_000_000);
    let ka = mux_a
        .poll_outbound()
        .unwrap_or_else(|| panic!("29s keepalive must fire"));
    let ka_pkt = UtpPacket::decode(&ka.payload).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(ka_pkt.header.packet_type, PacketType::State);
}

#[test]
fn two_slot_reordering_zero_spurious_fast_retransmit() {
    let a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)), 51413);
    let b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)), 51414);
    let mut mux_a = StandardUtpMux::new(UtpConfig {
        rng_seed: Some(10),
        send_buffer_bytes: 256 * 1024,
        recv_buffer_bytes: 256 * 1024,
        enable_plpmtud: false,
        ..UtpConfig::default()
    });
    let mut mux_b = StandardUtpMux::new(UtpConfig {
        rng_seed: Some(20),
        recv_buffer_bytes: 256 * 1024,
        enable_plpmtud: false,
        ..UtpConfig::default()
    });

    let id_a = mux_a.connect(b, 0).unwrap_or_else(|e| panic!("{e:?}"));
    let syn = mux_a.poll_outbound().unwrap_or_else(|| panic!("syn"));
    let ev_b = mux_b
        .on_udp_packet(a, &syn.payload, 500)
        .unwrap_or_default();
    let id_b = ev_b
        .iter()
        .find_map(|e| match e {
            UtpPollEvent::IncomingAccepted(id, _) => Some(*id),
            _ => None,
        })
        .unwrap_or_else(|| panic!("accepted"));
    let synack = mux_b.poll_outbound().unwrap_or_else(|| panic!("synack"));
    let _ = mux_a.on_udp_packet(b, &synack.payload, 1_000);

    // Send 3 packets of 300 bytes each (`seq 1, 2, 3`), deliver `2, 3, 1` (2-slot reordering!).
    let mut payload = vec![0_u8; 900];
    SimRng::fill_pattern_at(0x2222, 0, &mut payload);
    let expected = SimRng::fnv1a_64(&payload);
    assert_eq!(
        mux_a.send(id_a, payload.get(0..300).unwrap_or(&[]), 2_000),
        Ok(300)
    );
    assert_eq!(
        mux_a.send(id_a, payload.get(300..600).unwrap_or(&[]), 2_000),
        Ok(300)
    );
    assert_eq!(
        mux_a.send(id_a, payload.get(600..900).unwrap_or(&[]), 2_000),
        Ok(300)
    );

    let p1 = mux_a.poll_outbound().unwrap_or_else(|| panic!("p1"));
    let p2 = mux_a.poll_outbound().unwrap_or_else(|| panic!("p2"));
    let p3 = mux_a.poll_outbound().unwrap_or_else(|| panic!("p3"));

    for (ts, d) in [(3_000, p2), (3_100, p3), (3_200, p1)] {
        let _ = mux_b.on_udp_packet(a, &d.payload, ts);
        while let Some(ack) = mux_b.poll_outbound() {
            let _ = mux_a.on_udp_packet(b, &ack.payload, ts.saturating_add(100));
        }
    }

    let mut out = vec![0_u8; 2_048];
    let n = mux_b.recv(id_b, &mut out).unwrap_or(0);
    assert_eq!(n, 900);
    assert_eq!(SimRng::fnv1a_64(out.get(..900).unwrap_or(&[])), expected);
    assert_eq!(mux_a.conn_stats(id_a).map(|s| s.fast_retransmits), Some(0));
}

#[test]
fn timer_wheel_large_jump_and_cancellation() {
    let mut wheel = HashedTimerWheel::new(0);
    wheel.schedule(1, 50_000);
    wheel.schedule(2, 10_000_000);
    wheel.schedule(3, 20_000_000);
    wheel.cancel(2);
    assert_eq!(wheel.len(), 2);
    assert_eq!(wheel.next_deadline_us(), Some(50_000));

    // Jump across way more than WHEEL_SLOTS ticks (e.g., 10.24 seconds) cleanly!
    let mut due = Vec::new();
    let big_jump = u64::try_from(WHEEL_SLOTS)
        .unwrap_or(512)
        .saturating_mul(20_000);
    wheel.advance(big_jump, &mut due);
    assert!(due.contains(&1));
    assert!(!due.contains(&2));
    assert!(!due.contains(&3));
    assert_eq!(wheel.next_deadline_us(), Some(20_000_000));
    wheel.advance(30_000_000, &mut due);
    assert!(due.contains(&3));
    assert!(wheel.is_empty());
}

#[test]
fn buffer_pool_bounded_reuse() {
    let mut pool = BufferPool::new(2, 1600);
    let mut b1 = pool.acquire();
    b1.extend_from_slice(b"hello");
    let b2 = pool.acquire();
    let b3 = pool.acquire();
    pool.release(b1);
    pool.release(b2);
    pool.release(b3);
    assert_eq!(pool.pooled_count(), 2);
    let reused = pool.acquire();
    assert!(reused.is_empty());
}

#[tokio::test]
async fn utp_actor_drives_sim_net_transport() {
    let clock = SimClock::new();
    let harness = SimNetHarness::with_clock(clock.clone(), 0xA470);
    let ip_a = IpAddr::V4(Ipv4Addr::new(10, 20, 0, 1));
    let ip_b = IpAddr::V4(Ipv4Addr::new(10, 20, 0, 2));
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
        .unwrap_or_else(|e| panic!("{e:?}"));
    let udp_b = trans_b
        .bind_udp(0)
        .await
        .unwrap_or_else(|e| panic!("{e:?}"));
    let arc_clock: Arc<dyn Clock> = Arc::new(clock.clone());

    let mut cfg = UtpConfig {
        socks5_headroom_bytes: socks5_udp_headroom(
            trans_a.policy(),
            udp_b.local_addr().unwrap_or_else(|e| panic!("{e:?}")),
        ),
        ..UtpConfig::default()
    };
    assert_eq!(cfg.socks5_headroom_bytes, 0);
    cfg.enable_plpmtud = true;

    let (actor_a, join_a) = UtpSocketActor::spawn(udp_a, Arc::clone(&arc_clock), cfg.clone())
        .unwrap_or_else(|e| panic!("{e:?}"));
    let (actor_b, join_b) = UtpSocketActor::spawn(udp_b, Arc::clone(&arc_clock), cfg)
        .unwrap_or_else(|e| panic!("{e:?}"));

    // Advance virtual SimClock deterministically while async tasks execute.
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done_tick = Arc::clone(&done);
    let clock_tick = clock.clone();
    let ticker = tokio::spawn(async move {
        while !done_tick.load(std::sync::atomic::Ordering::Acquire) {
            tokio::task::yield_now().await;
            clock_tick.advance_ms(10);
        }
    });

    let addr_b = actor_b.local_addr();
    let (res_a, res_b) = tokio::join!(actor_a.connect(addr_b), actor_b.accept());
    let id_a = res_a.unwrap_or_else(|e| panic!("connect: {e:?}"));
    let (id_b, _) = res_b.unwrap_or_else(|| panic!("accept"));

    let mut payload = vec![0_u8; 32 * 1024];
    SimRng::fill_pattern_at(0x51A7, 0, &mut payload);
    let digest = SimRng::fnv1a_64(&payload);

    let send_a = actor_a.clone();
    let payload_tx = payload.clone();
    let tx_task = tokio::spawn(async move {
        send_a
            .send_all(id_a, &payload_tx)
            .await
            .unwrap_or_else(|e| panic!("send_all: {e:?}"));
    });

    let mut got = Vec::with_capacity(payload.len());
    let mut buf = vec![0_u8; 8_192];
    while got.len() < payload.len() {
        let n = actor_b
            .recv(id_b, &mut buf)
            .await
            .unwrap_or_else(|e| panic!("recv: {e:?}"));
        if n == 0 {
            break;
        }
        if let Some(s) = buf.get(..n) {
            got.extend_from_slice(s);
        }
    }
    assert!(tx_task.await.is_ok());
    assert_eq!(got.len(), payload.len());
    assert_eq!(SimRng::fnv1a_64(&got), digest);

    let _ = tokio::join!(actor_a.close(id_a), actor_b.close(id_b));
    actor_a.shutdown().await;
    actor_b.shutdown().await;
    done.store(true, std::sync::atomic::Ordering::Release);
    let _ = tokio::join!(join_a, join_b, ticker);
}
