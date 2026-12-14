//! Adversarial regression suite for opt-in VPN-tunnel NAT-PMP / PCP (`bt-core`):
//! - zero gateway datagrams unless the mapper is enabled, opted in, inside a ready `VpnInterface`
//! - a silent gateway costs a bounded (virtual-time) wait instead of parking the caller forever
//! - PCP -> NAT-PMP fallback maps and unmaps both protocols
//! - unusable "success" replies (external port 0, zero lifetime, wrong internal port), a wrong PCP
//!   nonce, and replies from a host that is not the gateway are all refused
//! - at session level, a gateway that goes silent clears the advertised mapped port
//!
//! Everything runs on `SimNetHarness` + `SimClock`: no real sockets, no wall-clock sleeps.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use bt_core::{
    CoreError, MappedPort, NATPMP_PCP_PORT, NatBackendKind, NatMapper, NatProtocol,
    OutboundTransportPreference, SessionConfig, SessionOptions, SessionSupervisor,
};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_net::{
    AddressFamilyPolicy, CompartmentPolicy, DnsPolicy, NetTransport, SimNetHarness,
    StrictTlsConfig, TargetEndpoint,
};
use bt_sim::{Clock, SimClock, SimDisk, SimDiskConfig, SimRng, VirtualStorage};
use bt_state::EphemeralStateStore;
use bt_wire::MsePolicy;
use tokio::sync::mpsc;

const TUN_IF: &str = "tun0";
const TUN_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2));
const GW_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1));
const ROGUE_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 2, 0, 77));
const INTERNAL_PORT: u16 = 51_413;
const EXTERNAL_PORT: u16 = 40_123;
const REPLY_TIMEOUT_MS: u64 = 3_000;

/// Gateway behaviours, switchable while a test runs.
mod mode {
    /// Receives and logs every datagram, never answers.
    pub const SILENT: u8 = 0;
    /// Rejects PCP with NAT-PMP "unsupported version", answers NAT-PMP with a valid lease.
    pub const NATPMP_ONLY: u8 = 1;
    /// PCP "success" with external port 0, NAT-PMP "success" with a zero lifetime.
    pub const UNUSABLE_LEASES: u8 = 2;
    /// PCP unsupported, NAT-PMP "success" for a different internal port.
    pub const WRONG_INTERNAL_PORT: u8 = 3;
    /// PCP success carrying a corrupted nonce, NAT-PMP refused (not authorized).
    pub const WRONG_NONCE: u8 = 4;
    /// The gateway stays quiet; an on-link host that saw the request answers instead.
    pub const ROGUE_ANSWERS: u8 = 5;
    /// Answers PCP with a valid lease.
    pub const PCP_OK: u8 = 6;
}

fn empty_tls() -> StrictTlsConfig {
    let Ok(tls) = StrictTlsConfig::with_custom_roots(std::iter::empty()) else {
        panic!("empty RootCertStore must initialize");
    };
    tls
}

fn vpn_policy() -> CompartmentPolicy {
    CompartmentPolicy::VpnInterface {
        if_name: TUN_IF.to_owned(),
        address_family: AddressFamilyPolicy::Ipv4Only,
        strict_kill_switch: true,
        suppress_v6_if_v4_only: true,
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    }
}

fn clearnet_policy() -> CompartmentPolicy {
    CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    }
}

fn put(buf: &mut [u8], at: usize, bytes: &[u8]) {
    let end = at.saturating_add(bytes.len());
    if let Some(dst) = buf.get_mut(at..end) {
        dst.copy_from_slice(bytes);
    }
}

fn be16(buf: &[u8], at: usize) -> u16 {
    let hi = buf.get(at).copied().unwrap_or(0);
    let lo = buf.get(at.saturating_add(1)).copied().unwrap_or(0);
    u16::from_be_bytes([hi, lo])
}

fn be32(buf: &[u8], at: usize) -> u32 {
    (u32::from(be16(buf, at)) << 16) | u32::from(be16(buf, at.saturating_add(2)))
}

fn is_pcp_request(pkt: &[u8]) -> bool {
    pkt.len() == 60 && pkt.first() == Some(&2)
}

fn is_natpmp_request(pkt: &[u8]) -> bool {
    pkt.len() == 12 && pkt.first() == Some(&0)
}

/// RFC 6886 "unsupported version" answer a NAT-PMP-only gateway gives to a PCP request.
fn natpmp_unsupported_version() -> Vec<u8> {
    vec![0, 0x80, 0, 1, 0, 0, 0, 0]
}

fn natpmp_reply(req: &[u8], result: u16, internal: u16, external: u16, lifetime: u32) -> Vec<u8> {
    let mut resp = vec![0_u8; 16];
    let opcode = req.get(1).copied().unwrap_or(0).saturating_add(128);
    put(&mut resp, 1, &[opcode]);
    put(&mut resp, 2, &result.to_be_bytes());
    put(&mut resp, 8, &internal.to_be_bytes());
    put(&mut resp, 10, &external.to_be_bytes());
    put(&mut resp, 12, &lifetime.to_be_bytes());
    resp
}

fn pcp_reply(req: &[u8], external: u16, corrupt_nonce: bool) -> Vec<u8> {
    let mut resp = req.to_vec();
    let opcode = req.get(1).copied().unwrap_or(0) | 0x80;
    put(&mut resp, 1, &[opcode]);
    put(&mut resp, 3, &[0]);
    put(&mut resp, 42, &external.to_be_bytes());
    let ext_ip = Ipv4Addr::new(198, 51, 100, 99).to_ipv6_mapped().octets();
    put(&mut resp, 44, &ext_ip);
    if corrupt_nonce {
        let flipped = req.get(24).copied().unwrap_or(0) ^ 0xFF;
        put(&mut resp, 24, &[flipped]);
    }
    resp
}

/// What the gateway itself answers to `req` in `mode` (`None` = stay silent).
fn gateway_answer(mode: u8, req: &[u8]) -> Option<Vec<u8>> {
    let internal = if is_pcp_request(req) {
        be16(req, 40)
    } else {
        be16(req, 4)
    };
    let lifetime = if is_pcp_request(req) {
        be32(req, 4)
    } else {
        be32(req, 8)
    };
    match (mode, is_pcp_request(req), is_natpmp_request(req)) {
        (mode::NATPMP_ONLY | mode::WRONG_INTERNAL_PORT, true, _) => {
            Some(natpmp_unsupported_version())
        }
        (mode::NATPMP_ONLY, _, true) => {
            Some(natpmp_reply(req, 0, internal, EXTERNAL_PORT, lifetime))
        }
        (mode::UNUSABLE_LEASES, true, _) => Some(pcp_reply(req, 0, false)),
        (mode::UNUSABLE_LEASES, _, true) => Some(natpmp_reply(req, 0, internal, EXTERNAL_PORT, 0)),
        (mode::WRONG_INTERNAL_PORT, _, true) => Some(natpmp_reply(
            req,
            0,
            internal.wrapping_add(1),
            EXTERNAL_PORT,
            lifetime,
        )),
        (mode::WRONG_NONCE, true, _) => Some(pcp_reply(req, EXTERNAL_PORT, true)),
        (mode::WRONG_NONCE, _, true) => Some(natpmp_reply(req, 2, internal, 0, 0)),
        (mode::PCP_OK, true, _) => Some(pcp_reply(req, EXTERNAL_PORT, false)),
        _ => None,
    }
}

struct Gateway {
    mode: Arc<AtomicU8>,
    seen: mpsc::UnboundedReceiver<Vec<u8>>,
}

impl Gateway {
    fn set_mode(&self, mode: u8) {
        self.mode.store(mode, Ordering::Release);
    }

    /// Returns every datagram the gateway has received since the last call.
    fn drain(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while let Ok(pkt) = self.seen.try_recv() {
            out.push(pkt);
        }
        out
    }
}

struct Net {
    harness: SimNetHarness,
    clock: SimClock,
    vpn: Arc<dyn NetTransport>,
    gateway: Gateway,
}

/// Brings up `tun0` (client), the tunnel gateway on `:5351`, and an on-link rogue host that also
/// listens on `:5351` and answers only in [`mode::ROGUE_ANSWERS`].
async fn build_net(seed: u64, initial_mode: u8) -> Net {
    let harness = SimNetHarness::new(seed);
    let clock = harness.clock();
    harness.add_interface(TUN_IF, vec![TUN_IP]);
    harness.add_interface("gw0", vec![GW_IP]);
    harness.add_interface("rogue0", vec![ROGUE_IP]);

    let vpn: Arc<dyn NetTransport> = Arc::new(harness.transport(vpn_policy(), TUN_IF, empty_tls()));
    let gw_t = harness.transport(clearnet_policy(), "gw0", empty_tls());
    let rogue_t = harness.transport(clearnet_policy(), "rogue0", empty_tls());
    let gw_sock = gw_t
        .bind_udp(NATPMP_PCP_PORT)
        .await
        .unwrap_or_else(|e| panic!("gateway bind failed: {e}"));
    let rogue_sock = rogue_t
        .bind_udp(NATPMP_PCP_PORT)
        .await
        .unwrap_or_else(|e| panic!("rogue bind failed: {e}"));

    let mode = Arc::new(AtomicU8::new(initial_mode));
    let (seen_tx, seen) = mpsc::unbounded_channel();
    let task_mode = Arc::clone(&mode);
    tokio::spawn(async move {
        let mut buf = [0_u8; 128];
        while let Ok((n, src)) = gw_sock.recv_from(&mut buf).await {
            let req = buf.get(..n).unwrap_or(&[]).to_vec();
            let _ = seen_tx.send(req.clone());
            let current = task_mode.load(Ordering::Acquire);
            let target = TargetEndpoint::SocketAddr(src);
            if current == mode::ROGUE_ANSWERS {
                // The rogue host forges a fully valid lease (it sniffed the request, nonce
                // included) but can only send it from its own address.
                let forged = if is_pcp_request(&req) {
                    pcp_reply(&req, EXTERNAL_PORT, false)
                } else {
                    natpmp_reply(&req, 0, be16(&req, 4), EXTERNAL_PORT, be32(&req, 8))
                };
                let _ = rogue_sock.send_to(&forged, &target).await;
            } else if let Some(resp) = gateway_answer(current, &req) {
                let _ = gw_sock.send_to(&resp, &target).await;
            }
        }
    });

    Net {
        harness,
        clock,
        vpn,
        gateway: Gateway { mode, seen },
    }
}

/// Lets spawned tasks run and in-flight sim datagrams land, without advancing virtual time.
async fn settle(harness: &SimNetHarness) {
    for _ in 0..64 {
        harness.deliver_due_now();
        tokio::task::yield_now().await;
    }
}

fn vpn_mapper(net: &Net) -> NatMapper {
    let clock: Arc<dyn Clock> = Arc::new(net.clock.clone());
    NatMapper::new(Arc::clone(&net.vpn), true, false, None, TUN_IP)
        .with_vpn_nat_pmp(true)
        .with_reply_timeout(clock, REPLY_TIMEOUT_MS)
}

/// Runs one TCP+UDP map attempt to completion, advancing virtual time in small steps, and
/// returns the outcome together with the virtual milliseconds it took.
async fn run_map(
    net: &Net,
    mapper: NatMapper,
    rng_seed: u64,
) -> (Result<Vec<MappedPort>, CoreError>, u64) {
    let started_ms = net.clock.now_ms();
    let task = tokio::spawn(async move {
        let mut rng = SimRng::from_seed(rng_seed);
        mapper
            .map_vpn_tunnel_tcp_and_udp(INTERNAL_PORT, 60, &mut rng)
            .await
    });
    for _ in 0..200 {
        settle(&net.harness).await;
        if task.is_finished() {
            break;
        }
        net.clock.advance_ms(250);
    }
    assert!(
        task.is_finished(),
        "map attempt must finish in bounded virtual time (waited {} ms)",
        net.clock.now_ms().saturating_sub(started_ms)
    );
    let outcome = task
        .await
        .unwrap_or_else(|e| panic!("map task panicked: {e}"));
    (outcome, net.clock.now_ms().saturating_sub(started_ms))
}

#[tokio::test]
async fn no_gateway_datagram_unless_enabled_opted_in_and_inside_a_ready_vpn_tunnel() {
    let mut net = build_net(0x5650_0001, mode::PCP_OK).await;
    net.harness
        .add_interface("lan0", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))]);
    let lan: Arc<dyn NetTransport> = Arc::new(net.harness.transport(
        clearnet_policy(),
        "lan0",
        empty_tls(),
    ));
    let i2p: Arc<dyn NetTransport> = Arc::new(net.harness.transport(
        CompartmentPolicy::I2pSam {
            sam_endpoint: SocketAddr::from((Ipv4Addr::LOCALHOST, 7656)),
        },
        "lan0",
        empty_tls(),
    ));
    let lease = MappedPort {
        backend: NatBackendKind::NatPmp,
        protocol: NatProtocol::Tcp,
        internal_port: INTERNAL_PORT,
        external_port: EXTERNAL_PORT,
        external_ip: None,
        lifetime_secs: 60,
    };

    let refused = [
        // Opt-in flag missing (clearnet NAT enabled must not imply tunnel mapping).
        NatMapper::new(Arc::clone(&net.vpn), true, false, Some(GW_IP), TUN_IP),
        // Opted in, but NAT mapping globally disabled.
        NatMapper::new(Arc::clone(&net.vpn), false, false, Some(GW_IP), TUN_IP)
            .with_vpn_nat_pmp(true),
        // Opted in, but the compartment is not a VPN interface.
        NatMapper::new(lan, true, false, Some(GW_IP), TUN_IP).with_vpn_nat_pmp(true),
        NatMapper::new(i2p, true, false, Some(GW_IP), TUN_IP).with_vpn_nat_pmp(true),
    ];
    for (idx, mapper) in refused.into_iter().enumerate() {
        let (outcome, _) = run_map(&net, mapper.clone(), 11).await;
        assert!(outcome.is_err(), "mapper #{idx} must refuse to map");
        let mut rng = SimRng::from_seed(12);
        let _ = mapper
            .unmap_vpn_tunnel_ports(std::slice::from_ref(&lease), &mut rng)
            .await;
        settle(&net.harness).await;
    }

    // Kill switch engaged: the tunnel interface is down.
    assert!(net.harness.set_interface_up(TUN_IF, false));
    let (outcome, _) = run_map(&net, vpn_mapper(&net), 13).await;
    assert!(
        matches!(
            outcome,
            Err(CoreError::Net(bt_net::NetError::KillSwitchEngaged { .. }))
        ),
        "a down tunnel must fail closed, got {outcome:?}"
    );
    let mut rng = SimRng::from_seed(14);
    let _ = vpn_mapper(&net)
        .unmap_vpn_tunnel_ports(std::slice::from_ref(&lease), &mut rng)
        .await;
    settle(&net.harness).await;

    assert_eq!(
        net.gateway.drain().len(),
        0,
        "no PCP/NAT-PMP datagram may reach the gateway in any refused configuration"
    );

    // Control: the same gateway is reachable once every condition holds.
    assert!(net.harness.set_interface_up(TUN_IF, true));
    let (outcome, _) = run_map(&net, vpn_mapper(&net), 15).await;
    assert!(outcome.is_ok(), "control mapping must succeed: {outcome:?}");
    assert!(!net.gateway.drain().is_empty());
}

#[tokio::test]
async fn silent_gateway_fails_in_bounded_virtual_time_after_trying_pcp_then_nat_pmp() {
    let mut net = build_net(0x5650_0002, mode::SILENT).await;
    let (outcome, elapsed_ms) = run_map(&net, vpn_mapper(&net), 21).await;

    assert!(
        matches!(outcome, Err(CoreError::Net(bt_net::NetError::TimedOut))),
        "a silent gateway must surface a timeout, got {outcome:?}"
    );
    // One PCP wait plus one NAT-PMP wait for the first protocol, then the attempt is abandoned.
    assert!(
        (REPLY_TIMEOUT_MS..=REPLY_TIMEOUT_MS.saturating_mul(2).saturating_add(500))
            .contains(&elapsed_ms),
        "expected ~2 reply timeouts, took {elapsed_ms} ms"
    );
    let seen = net.gateway.drain();
    assert_eq!(seen.len(), 2, "exactly one PCP and one NAT-PMP request");
    assert!(seen.first().is_some_and(|p| is_pcp_request(p)));
    assert!(seen.get(1).is_some_and(|p| is_natpmp_request(p)));
}

#[tokio::test]
async fn nat_pmp_fallback_maps_both_protocols_and_unmap_releases_them() {
    let mut net = build_net(0x5650_0003, mode::NATPMP_ONLY).await;
    let mapper = vpn_mapper(&net);
    let (outcome, elapsed_ms) = run_map(&net, mapper.clone(), 31).await;
    let mapped = outcome.unwrap_or_else(|e| panic!("NAT-PMP fallback must map: {e}"));

    assert_eq!(elapsed_ms, 0, "an answering gateway needs no timeout");
    assert_eq!(mapped.len(), 2);
    for (lease, proto) in mapped.iter().zip([NatProtocol::Tcp, NatProtocol::Udp]) {
        assert_eq!(lease.backend, NatBackendKind::NatPmp);
        assert_eq!(lease.protocol, proto);
        assert_eq!(lease.internal_port, INTERNAL_PORT);
        assert_eq!(lease.external_port, EXTERNAL_PORT);
        assert_eq!(lease.lifetime_secs, 60);
    }
    let map_requests = net.gateway.drain();
    let natpmp_maps: Vec<&Vec<u8>> = map_requests
        .iter()
        .filter(|p| is_natpmp_request(p))
        .collect();
    assert_eq!(natpmp_maps.len(), 2);
    assert!(
        natpmp_maps
            .iter()
            .all(|p| be16(p, 4) == INTERNAL_PORT && be32(p, 8) == 60)
    );

    // Shutdown path: both leases are released with lifetime 0. The gateway stays quiet for the
    // delete, so the (bounded by the caller in production) unmap is driven as a task here.
    net.gateway.set_mode(mode::SILENT);
    let unmap = tokio::spawn(async move {
        let mut rng = SimRng::from_seed(32);
        mapper.unmap_vpn_tunnel_ports(&mapped, &mut rng).await
    });
    settle(&net.harness).await;
    let deletes = net.gateway.drain();
    assert!(
        deletes.first().is_some_and(|p| is_natpmp_request(p)
            && be16(p, 4) == INTERNAL_PORT
            && be32(p, 8) == 0),
        "unmap must send a lifetime-0 NAT-PMP request, saw {deletes:?}"
    );
    unmap.abort();
}

#[tokio::test]
async fn unusable_wrong_port_wrong_nonce_and_off_gateway_replies_are_all_refused() {
    for (label, gw_mode) in [
        ("external port 0 / zero lifetime", mode::UNUSABLE_LEASES),
        (
            "lease for a different internal port",
            mode::WRONG_INTERNAL_PORT,
        ),
        ("corrupted PCP nonce", mode::WRONG_NONCE),
        ("forged lease from a non-gateway host", mode::ROGUE_ANSWERS),
    ] {
        let mut net = build_net(0x5650_0004 ^ u64::from(gw_mode), gw_mode).await;
        let (outcome, _) = run_map(&net, vpn_mapper(&net), 41).await;
        assert!(
            outcome.is_err(),
            "{label}: mapping must be refused, got {outcome:?}"
        );
        let seen = net.gateway.drain();
        assert!(
            seen.iter().any(|p| is_pcp_request(p)) && seen.iter().any(|p| is_natpmp_request(p)),
            "{label}: both PCP and the NAT-PMP fallback must have been attempted"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_reports_no_mapped_port_while_disabled_and_clears_it_when_gateway_goes_silent() {
    // Opt-out session: a ready VPN tunnel alone must not produce a single gateway datagram.
    let mut net = build_net(0x5650_0005, mode::PCP_OK).await;
    let disabled = start_session(&net, false).await;
    for _ in 0..12 {
        net.clock.advance_ms(10_000);
        pump(&net.harness).await;
    }
    assert_eq!(disabled.mapped_external_port(), None);
    assert_eq!(
        net.gateway.drain().len(),
        0,
        "disabled NAT-PMP must be silent"
    );
    let _ = disabled.shutdown().await;
    pump(&net.harness).await;
    assert_eq!(
        net.gateway.drain().len(),
        0,
        "shutdown must not unmap what was never mapped"
    );

    // Opt-in session: maps through the tunnel gateway and advertises the external port.
    let enabled = start_session(&net, true).await;
    for _ in 0..50 {
        if enabled.mapped_external_port().is_some() {
            break;
        }
        pump(&net.harness).await;
    }
    assert_eq!(enabled.mapped_external_port(), Some(EXTERNAL_PORT));
    assert!(net.gateway.drain().iter().all(|p| is_pcp_request(p)));

    // The provider stops answering (port forwarding revoked / gateway restarted). The renewal
    // must time out and withdraw the advertised port instead of hanging with a stale value.
    net.gateway.set_mode(mode::SILENT);
    let mut cleared = false;
    for _ in 0..400 {
        net.clock.advance_ms(500);
        pump(&net.harness).await;
        if enabled.mapped_external_port().is_none() {
            cleared = true;
            break;
        }
    }
    assert!(
        cleared,
        "a silent gateway must clear the mapped external port"
    );
    assert!(
        !net.gateway.drain().is_empty(),
        "the renewal must actually have been attempted"
    );
    let _ = enabled.shutdown().await;
}

async fn pump(harness: &SimNetHarness) {
    for _ in 0..8 {
        harness.deliver_due_now();
        tokio::task::yield_now().await;
    }
    harness.deliver_due_now();
    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
}

async fn start_session(net: &Net, vpn_nat_pmp_enabled: bool) -> bt_core::SessionHandle {
    let clock_dyn: Arc<dyn Clock> = Arc::new(net.clock.clone());
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0x5650_D15C);
    sim_disk.set_mounted("/downloads", true);
    let backend = Arc::new(SimStorageBackend::new(sim_disk));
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
    let mut opts = SessionOptions::new(
        SessionConfig {
            swarm_shards: 1,
            max_connections: 16,
            max_half_open: 4,
            mse_policy: MsePolicy::Disabled,
            stealth_mode: false,
        },
        empty_tls(),
    );
    opts.listen_port = INTERNAL_PORT;
    opts.outbound_transport = OutboundTransportPreference::Tcp;
    opts.enable_utp = false;
    opts.enable_dht = false;
    opts.vpn_nat_pmp_enabled = vpn_nat_pmp_enabled;
    opts.local_client_ip = TUN_IP;
    opts.rng_seed = Some(0x5650_5EED);
    let state = Arc::new(EphemeralStateStore::new_locked());
    SessionSupervisor::start(opts, clock_dyn, Arc::clone(&net.vpn), disk, state)
        .await
        .unwrap_or_else(|e| panic!("supervisor start failed: {e}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vpn_nat_session_resolves_bound_ip_and_infers_gateway_from_default_loopback() {
    let mut net = build_net(0x5650_4819, mode::PCP_OK).await;
    let clock_dyn: Arc<dyn Clock> = Arc::new(net.clock.clone());
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0x5650_D15E);
    sim_disk.set_mounted("/downloads", true);
    let backend = Arc::new(SimStorageBackend::new(sim_disk));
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
    let mut opts = SessionOptions::new(
        SessionConfig {
            swarm_shards: 1,
            max_connections: 16,
            max_half_open: 4,
            mse_policy: MsePolicy::Disabled,
            stealth_mode: false,
        },
        empty_tls(),
    );
    opts.listen_port = INTERNAL_PORT;
    opts.outbound_transport = OutboundTransportPreference::Tcp;
    opts.enable_utp = false;
    opts.enable_dht = false;
    opts.vpn_nat_pmp_enabled = true;
    opts.gateway_ip = None;
    // Intentionally keep default `local_client_ip = 127.0.0.1` (`H19`): supervisor/mapper must
    // resolve `TUN_IP` (`10.2.0.2`) dynamically from the compartment and infer `10.2.0.1`.
    assert_eq!(opts.local_client_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
    opts.rng_seed = Some(0x5650_5EEE);

    let session = SessionSupervisor::start(
        opts,
        clock_dyn,
        Arc::clone(&net.vpn),
        disk,
        Arc::new(EphemeralStateStore::new_locked()),
    )
    .await
    .unwrap_or_else(|e| panic!("supervisor start failed: {e}"));

    for _ in 0..80 {
        net.clock.advance_ms(50);
        pump(&net.harness).await;
        if session.mapped_external_port().is_some() {
            break;
        }
    }
    assert_eq!(session.mapped_external_port(), Some(EXTERNAL_PORT));

    let pkts = net.gateway.drain();
    assert!(
        !pkts.is_empty(),
        "gateway must receive PCP requests on inferred 10.2.0.1"
    );
    let tun_v4_bytes = match TUN_IP {
        IpAddr::V4(v4) => v4.octets(),
        IpAddr::V6(_) => panic!("expected v4"),
    };
    assert!(
        pkts.iter()
            .all(|p| is_pcp_request(p) && p.get(20..24) == Some(&tun_v4_bytes)),
        "PCP requests must encode dynamically resolved TUN_IP (10.2.0.2) instead of 127.0.0.1"
    );

    let shutdown_fut = session.shutdown();
    tokio::pin!(shutdown_fut);
    for _ in 0..40 {
        tokio::select! {
            biased;
            () = &mut shutdown_fut => break,
            () = pump(&net.harness) => {
                net.clock.advance_ms(50);
            }
        }
    }
    let unmap_pkts = net.gateway.drain();
    assert!(
        unmap_pkts
            .iter()
            .any(|p| is_pcp_request(p) && be32(p, 4) == 0 && p.get(20..24) == Some(&tun_v4_bytes)),
        "shutdown unmap must also use resolved TUN_IP"
    );
}
