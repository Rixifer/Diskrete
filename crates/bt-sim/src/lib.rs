//! Deterministic discrete-event network and fault-injecting virtual disk
//! simulator (`bt-sim`).
//!
//! Provides virtual monotonic time (`SimClock`, `Clock`), deterministic PRNG
//! (`SimRng`, `DeterministicRng`), discrete-event packet routing (`SimNetwork`
//! with tail-drop and bufferbloat queue models, latency, jitter, bandwidth cap,
//! and interface up/down telemetry), and sparse fault-injecting storage
//! (`SimDisk`, `VirtualStorage`).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

pub mod clock;
pub mod disk;
pub mod net;
pub mod rng;

pub use clock::{BoxFuture, Clock, SimClock, SystemClock};
pub use disk::{SimDisk, SimDiskConfig, SimDiskError, SimDiskFault, SimDiskStats, VirtualStorage};
pub use net::{
    DnsQueryRecord, DropReason, InterfaceState, LinkConfig, QueueModel, SendOutcome, SimNetError,
    SimNetwork, SimNetworkStats, SimPacket, SimProto,
};
pub use rng::{DeterministicRng, SimRng};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::task::{Context, Poll, Waker};

    use super::*;

    #[test]
    fn sim_clock_monotonic_and_async_timers() {
        let clock = SimClock::new();
        assert_eq!(clock.now_ms(), 0);
        assert_eq!(clock.now_us(), 0);

        let mut fut = clock.sleep_ms(25);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(clock.pending_timers(), 1);
        assert_eq!(clock.next_deadline_us(), Some(25_000));

        assert_eq!(clock.advance_ms(24), 0);
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);

        assert_eq!(clock.advance_ms(1), 1);
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(()));
        assert_eq!(clock.pending_timers(), 0);

        // Monotonicity: advancing backwards does not reduce `now_us`.
        clock.advance_to_us(1_000);
        assert_eq!(clock.now_us(), 25_000);
    }

    #[test]
    fn sim_rng_deterministic_and_seekable_pattern() {
        let mut rng_a = SimRng::from_seed(0xDEAD_BEEF_CAFE_BABE);
        let mut rng_b = SimRng::from_seed(0xDEAD_BEEF_CAFE_BABE);

        let mut buf_a = vec![0_u8; 4096];
        let mut buf_b = vec![0_u8; 4096];
        rng_a.fill_bytes(&mut buf_a);
        rng_b.fill_bytes(&mut buf_b);
        assert_eq!(buf_a, buf_b);
        assert_ne!(buf_a, vec![0_u8; 4096]);

        let mut full = vec![0_u8; 256];
        SimRng::fill_pattern_at(42, 1000, &mut full);
        let mut slice = vec![0_u8; 64];
        SimRng::fill_pattern_at(42, 1099, &mut slice);
        assert_eq!(full.get(99..163), Some(slice.as_slice()));
    }

    #[test]
    fn sim_network_taildrop_bufferbloat_and_kill_switch() {
        let clock = SimClock::new();
        let mut net = SimNetwork::new(77);

        let vpn_ip = IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2));
        let eth_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
        let peer_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));

        net.add_interface("tun0", vec![vpn_ip]);
        net.add_interface("eth0", vec![eth_ip]);
        net.add_interface("wan", vec![peer_ip]);

        let vpn_ep = SocketAddr::new(vpn_ip, 51413);
        let peer_ep = SocketAddr::new(peer_ip, 51413);
        assert!(net.bind_endpoint(vpn_ep, "tun0").is_ok());
        assert!(net.bind_endpoint(peer_ep, "wan").is_ok());

        // Taildrop test: 50 KB/s link, 10 ms base latency, 1500 B queue.
        net.set_interface_link("tun0", "wan", LinkConfig::taildrop(50_000, 10_000, 1_500));

        let mut payload = vec![0_u8; 1_000];
        SimRng::fill_pattern_at(1, 0, &mut payload);
        let expected_hash = SimRng::fnv1a_64(&payload);

        let first = net.send_packet(vpn_ep, peer_ep, SimProto::Udp, payload.clone(), 0);
        assert!(matches!(first, SendOutcome::Queued { .. }));

        // Second 1000 B packet immediately overflows 1500 B taildrop buffer.
        let second = net.send_packet(vpn_ep, peer_ep, SimProto::Udp, payload.clone(), 0);
        assert_eq!(second, SendOutcome::Dropped(DropReason::QueueOverflow));

        net.run_until_idle(&clock);
        let delivered = net.recv_for(peer_ep);
        assert!(delivered.is_some());
        if let Some(pkt) = delivered {
            assert_eq!(SimRng::fnv1a_64(&pkt.payload), expected_hash);
        }

        // Bufferbloat test: 50 KB/s link, 500 KB deep queue accumulates queuing delay.
        net.set_interface_link(
            "tun0",
            "wan",
            LinkConfig::bufferbloat(50_000, 10_000, 500_000),
        );
        let t0 = clock.now_us();
        let p1 = net.send_packet(vpn_ep, peer_ep, SimProto::Udp, vec![1_u8; 1_000], t0);
        let p2 = net.send_packet(vpn_ep, peer_ep, SimProto::Udp, vec![1_u8; 1_000], t0);
        match (p1, p2) {
            (
                SendOutcome::Queued {
                    queuing_delay_us: q1,
                    ..
                },
                SendOutcome::Queued {
                    queuing_delay_us: q2,
                    ..
                },
            ) => {
                assert_eq!(q1, 0);
                assert_eq!(q2, 20_000); // 1000 B / 50 KB/s = 20 ms standing queue
            }
            _ => panic!("bufferbloat queue should absorb both 1000 B packets"),
        }

        // Interface kill-switch test: bringing `tun0` down drops packets cleanly, 0 bytes on `eth0`.
        assert!(net.set_interface_up("tun0", false));
        let after_drop = net.send_packet(
            vpn_ep,
            peer_ep,
            SimProto::Udp,
            vec![2_u8; 100],
            clock.now_us(),
        );
        assert_eq!(
            after_drop,
            SendOutcome::Dropped(DropReason::SourceInterfaceDown)
        );
        assert_eq!(net.interface_stats("eth0").map(|s| s.tx_bytes), Some(0));
    }

    #[test]
    fn sim_network_jitter_and_deterministic_packet_loss() {
        let mut net_a = SimNetwork::new(999);
        let mut net_b = SimNetwork::new(999);

        for net in [&mut net_a, &mut net_b] {
            net.add_interface("a", vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]);
            net.add_interface("b", vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))]);
            let ep_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 1000);
            let ep_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 2000);
            assert!(net.bind_endpoint(ep_a, "a").is_ok());
            assert!(net.bind_endpoint(ep_b, "b").is_ok());
            net.set_default_link(LinkConfig {
                bandwidth_bytes_per_sec: Some(1_000_000),
                base_latency_us: 10_000,
                jitter_us: 5_000,
                drop_probability: 0.25,
                queue_model: QueueModel::TailDrop { max_bytes: 65_536 },
                mtu_bytes: Some(1_400),
            });
        }

        let ep_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 1000);
        let ep_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 2000);

        let mut outcomes_a = Vec::new();
        let mut outcomes_b = Vec::new();
        for i in 0_u64..64 {
            let mut payload = vec![0_u8; 512];
            SimRng::fill_pattern_at(123, i.saturating_mul(512), &mut payload);
            outcomes_a.push(net_a.send_packet(
                ep_a,
                ep_b,
                SimProto::Udp,
                payload.clone(),
                i.saturating_mul(1_000),
            ));
            outcomes_b.push(net_b.send_packet(
                ep_a,
                ep_b,
                SimProto::Udp,
                payload,
                i.saturating_mul(1_000),
            ));
        }

        assert_eq!(outcomes_a, outcomes_b);
        assert!(net_a.stats().packets_dropped_random > 0);
        assert!(net_a.stats().packets_dropped_random < 64);

        let mtu_drop = net_a.send_packet(ep_a, ep_b, SimProto::Udp, vec![0_u8; 1_500], 100_000);
        assert_eq!(
            mtu_drop,
            SendOutcome::Dropped(DropReason::MtuExceeded {
                mtu: 1_400,
                len: 1_500
            })
        );
    }

    #[test]
    fn sim_disk_enospc_power_loss_corruption_and_symlink_confinement() {
        let mut disk = SimDisk::new(
            SimDiskConfig {
                capacity_bytes: Some(16_384),
                ..SimDiskConfig::default()
            },
            42,
        );

        let root = "/sim/downloads";
        assert!(matches!(
            disk.write_at(root, "file.bin", 0, b"nope"),
            Err(SimDiskError::NotMounted(_))
        ));
        disk.set_mounted(root, true);

        // PRNG payload across sparse offset + fsync durability + power-loss rollback.
        let mut chunk = vec![0_u8; 4096];
        SimRng::fill_pattern_at(555, 0, &mut chunk);
        assert_eq!(disk.write_at(root, "a/data.bin", 0, &chunk), Ok(4096));
        assert_eq!(disk.fsync_all(root), Ok(()));

        let mut dirty = vec![0_u8; 4096];
        SimRng::fill_pattern_at(555, 4096, &mut dirty);
        assert_eq!(disk.write_at(root, "a/data.bin", 4096, &dirty), Ok(4096));
        assert_eq!(disk.file_len(root, "a/data.bin"), Ok(8192));

        // Unflushed write disappears on simulated power loss; durable chunk survives.
        disk.simulate_power_loss();
        assert_eq!(disk.file_len(root, "a/data.bin"), Ok(4096));
        let mut read_back = vec![0_u8; 4096];
        assert_eq!(
            disk.read_at(root, "a/data.bin", 0, &mut read_back),
            Ok(4096)
        );
        assert_eq!(read_back, chunk);

        // Inject silent read corruption and verify XOR bitflip.
        disk.queue_read_fault(SimDiskFault::CorruptRead { xor_mask: 0xFF });
        let mut corrupted = vec![0_u8; 4096];
        assert_eq!(
            disk.read_at(root, "a/data.bin", 0, &mut corrupted),
            Ok(4096)
        );
        assert_ne!(corrupted, chunk);
        assert_eq!(disk.stats().injected_corruptions, 1);

        // Fill remaining capacity to trigger ENOSPC.
        for idx in 1_u64..=3 {
            assert_eq!(
                disk.write_at(root, "a/data.bin", idx.saturating_mul(4096), &dirty),
                Ok(4096)
            );
        }
        assert_eq!(
            disk.write_at(root, "a/data.bin", 4 * 4096, &dirty),
            Err(SimDiskError::NoSpace)
        );

        // Symlink and path traversal confinement.
        assert!(matches!(
            disk.write_at(root, "../escape.bin", 0, b"x"),
            Err(SimDiskError::PathConfinementViolation(_))
        ));
        assert_eq!(
            disk.create_symlink(root, "evil_link", "../../etc/passwd"),
            Ok(())
        );
        assert!(matches!(
            disk.read_at(root, "evil_link", 0, &mut read_back),
            Err(SimDiskError::PathConfinementViolation(_))
        ));

        // Directory symlink escape & symlink loop detection.
        assert_eq!(disk.create_symlink(root, "sub/dir_link", "../.."), Ok(()));
        assert!(matches!(
            disk.write_at(root, "sub/dir_link/outside.bin", 0, b"x"),
            Err(SimDiskError::PathConfinementViolation(_))
        ));
        assert_eq!(disk.create_symlink(root, "loop_a", "loop_b"), Ok(()));
        assert_eq!(disk.create_symlink(root, "loop_b", "loop_a"), Ok(()));
        assert!(matches!(
            disk.file_len(root, "loop_a"),
            Err(SimDiskError::PathConfinementViolation(_))
        ));

        // Delete durability rollback on power loss vs durable delete after fsync.
        assert_eq!(disk.delete_file(root, "a/data.bin"), Ok(()));
        assert!(matches!(
            disk.file_len(root, "a/data.bin"),
            Err(SimDiskError::FileNotFound(_))
        ));
        disk.simulate_power_loss();
        assert_eq!(disk.file_len(root, "a/data.bin"), Ok(4096));
    }

    #[tokio::test]
    async fn sim_clock_wakes_tokio_task_and_step_next_drives_sim() {
        let clock = SimClock::new();
        let mut net = SimNetwork::new(7);
        let a_ip = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1));
        let b_ip = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2));
        net.add_interface("if0", vec![a_ip]);
        net.add_interface("if1", vec![b_ip]);
        let ep_a = SocketAddr::new(a_ip, 5000);
        let ep_b = SocketAddr::new(b_ip, 6000);
        assert!(net.bind_endpoint(ep_a, "if0").is_ok());
        assert!(net.bind_endpoint(ep_b, "if1").is_ok());
        net.set_default_link(LinkConfig::taildrop(1_000_000, 15_000, 65_536));

        let clock_task = clock.clone();
        let handle = tokio::spawn(async move {
            clock_task.sleep_ms(20).await;
            clock_task.now_ms()
        });
        tokio::task::yield_now().await;

        assert!(matches!(
            net.send_packet(ep_a, ep_b, SimProto::Tcp, vec![9_u8; 500], 0),
            SendOutcome::Queued { .. }
        ));
        // Step 1: packet arrives at 15.5 ms (15,500 us).
        assert_eq!(net.step_next(&clock), 1);
        assert!(net.recv_for(ep_b).is_some());
        // Step 2: timer fires at 20 ms (20,000 us).
        assert_eq!(net.step_next(&clock), 0);
        assert_eq!(clock.now_ms(), 20);
        let finished_ms = handle.await;
        assert!(matches!(finished_ms, Ok(20)));
    }

    #[test]
    fn sim_network_default_link_is_full_duplex() {
        let mut net = SimNetwork::new(11);
        let a_ip = IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1));
        let b_ip = IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2));
        net.add_interface("if_a", vec![a_ip]);
        net.add_interface("if_b", vec![b_ip]);
        let ep_a = SocketAddr::new(a_ip, 4000);
        let ep_b = SocketAddr::new(b_ip, 4000);
        assert!(net.bind_endpoint(ep_a, "if_a").is_ok());
        assert!(net.bind_endpoint(ep_b, "if_b").is_ok());
        net.set_default_link(LinkConfig::bufferbloat(50_000, 10_000, 200_000));

        // Saturate forward path `ep_a -> ep_b`.
        let fwd_1 = net.send_packet(ep_a, ep_b, SimProto::Udp, vec![7_u8; 1_000], 0);
        let fwd_2 = net.send_packet(ep_a, ep_b, SimProto::Udp, vec![7_u8; 1_000], 0);
        assert!(matches!(
            fwd_1,
            SendOutcome::Queued {
                queuing_delay_us: 0,
                ..
            }
        ));
        assert!(matches!(
            fwd_2,
            SendOutcome::Queued {
                queuing_delay_us: 20_000,
                ..
            }
        ));

        // Reverse path `ep_b -> ep_a` at t=0 must remain independent with 0 queuing delay.
        let rev_1 = net.send_packet(ep_b, ep_a, SimProto::Udp, vec![8_u8; 500], 0);
        assert!(matches!(
            rev_1,
            SendOutcome::Queued {
                queuing_delay_us: 0,
                ..
            }
        ));
    }

    #[test]
    fn sim_disk_enforces_max_open_files_and_tracks_latencies() {
        let mut disk = SimDisk::new(
            SimDiskConfig {
                max_open_files: Some(2),
                read_latency_us: 150,
                write_latency_us: 350,
                fsync_latency_us: 2_500,
                ..SimDiskConfig::default()
            },
            99,
        );
        let root = "/sim/fds";
        disk.set_mounted(root, true);

        let mut payload = vec![0_u8; 128];
        SimRng::fill_pattern_at(99, 0, &mut payload);
        assert_eq!(disk.write_at(root, "f1.bin", 0, &payload), Ok(128));
        assert_eq!(disk.last_op_latency_us(), 350);
        assert_eq!(disk.write_at(root, "f2.bin", 0, &payload), Ok(128));
        assert_eq!(disk.open_file_count(), 2);

        // Opening a third simultaneous file hits `TooManyOpenFiles { limit: 2 }`.
        assert_eq!(
            disk.write_at(root, "f3.bin", 0, &payload),
            Err(SimDiskError::TooManyOpenFiles { limit: 2 })
        );

        // Closing one handle frees an FD slot, and reads/fsyncs update reported latency.
        assert_eq!(disk.close_file(root, "f1.bin"), Ok(true));
        assert_eq!(disk.open_file_count(), 1);
        assert_eq!(disk.write_at(root, "f3.bin", 0, &payload), Ok(128));

        let mut read_back = vec![0_u8; 128];
        assert_eq!(disk.read_at(root, "f2.bin", 0, &mut read_back), Ok(128));
        assert_eq!(disk.last_op_latency_us(), 150);
        assert_eq!(read_back, payload);

        assert_eq!(disk.fsync_all(root), Ok(()));
        assert_eq!(disk.last_op_latency_us(), 2_500);
    }
}
