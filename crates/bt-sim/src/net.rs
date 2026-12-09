//! Deterministic discrete-event virtual packet router (`SimNetwork`).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, VecDeque};
use std::net::{IpAddr, SocketAddr};

use thiserror::Error;

use crate::clock::{Clock, SimClock};
use crate::rng::{DeterministicRng, SimRng};

/// Transport protocol carried by a simulated packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SimProto {
    Tcp,
    Udp,
}

/// Queue management discipline for a simulated bottleneck link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueModel {
    /// Drops incoming packets immediately when `queued_bytes + packet_len > max_bytes`.
    TailDrop { max_bytes: usize },
    /// Absorbs large bursts up to `max_bytes`, inducing queuing delay (bufferbloat).
    Bufferbloat { max_bytes: usize },
}

impl QueueModel {
    /// Returns the configured byte capacity of this queue model.
    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        match self {
            Self::TailDrop { max_bytes } | Self::Bufferbloat { max_bytes } => *max_bytes,
        }
    }

    /// Returns the effective drop ceiling in bytes, differentiating tight [`Self::TailDrop`]
    /// from over-buffered [`Self::Bufferbloat`].
    #[must_use]
    pub const fn effective_drop_bytes(&self) -> usize {
        match self {
            Self::TailDrop { max_bytes } => *max_bytes,
            Self::Bufferbloat { max_bytes } => max_bytes.saturating_mul(8),
        }
    }
}

/// Link impairments and shaping parameters between endpoints or interfaces.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LinkConfig {
    /// Optional bottleneck link bandwidth in bytes per second (`None` = infinite).
    pub bandwidth_bytes_per_sec: Option<u64>,
    /// One-way propagation delay in microseconds.
    pub base_latency_us: u64,
    /// Maximum uniform additional jitter in microseconds.
    pub jitter_us: u64,
    /// Independent random packet drop probability in `[0.0, 1.0]`.
    pub drop_probability: f64,
    /// Queue discipline (`TailDrop` or `Bufferbloat`).
    pub queue_model: QueueModel,
    /// Optional path MTU limit in bytes; packets exceeding it are dropped.
    pub mtu_bytes: Option<u16>,
}

impl Default for LinkConfig {
    fn default() -> Self {
        Self::ideal()
    }
}

impl LinkConfig {
    /// Lossless, zero-latency link with generous tail-drop queue.
    #[must_use]
    pub const fn ideal() -> Self {
        Self {
            bandwidth_bytes_per_sec: None,
            base_latency_us: 0,
            jitter_us: 0,
            drop_probability: 0.0,
            queue_model: QueueModel::TailDrop {
                max_bytes: 16 * 1024 * 1024,
            },
            mtu_bytes: None,
        }
    }

    /// Creates a tail-drop link with explicit bandwidth, one-way latency, and queue cap.
    #[must_use]
    pub const fn taildrop(
        bandwidth_bytes_per_sec: u64,
        base_latency_us: u64,
        max_queue_bytes: usize,
    ) -> Self {
        Self {
            bandwidth_bytes_per_sec: Some(bandwidth_bytes_per_sec),
            base_latency_us,
            jitter_us: 0,
            drop_probability: 0.0,
            queue_model: QueueModel::TailDrop {
                max_bytes: max_queue_bytes,
            },
            mtu_bytes: None,
        }
    }

    /// Creates a bufferbloat link with a deep delay-inducing queue.
    #[must_use]
    pub const fn bufferbloat(
        bandwidth_bytes_per_sec: u64,
        base_latency_us: u64,
        max_queue_bytes: usize,
    ) -> Self {
        Self {
            bandwidth_bytes_per_sec: Some(bandwidth_bytes_per_sec),
            base_latency_us,
            jitter_us: 0,
            drop_probability: 0.0,
            queue_model: QueueModel::Bufferbloat {
                max_bytes: max_queue_bytes,
            },
            mtu_bytes: None,
        }
    }
}

/// Virtual interface state and packet/byte counters for zero-leak assertions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceState {
    pub name: String,
    pub addrs: Vec<IpAddr>,
    pub is_up: bool,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
}

/// Packet delivered to a virtual endpoint inbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimPacket {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub proto: SimProto,
    pub payload: Vec<u8>,
    pub sent_at_us: u64,
    pub arrival_us: u64,
}

/// Reason a simulated packet was dropped before delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    SourceInterfaceDown,
    DestinationInterfaceDown,
    UnboundEndpoint,
    MtuExceeded { mtu: u16, len: usize },
    QueueOverflow,
    RandomLoss,
}

/// Outcome of submitting a packet to `SimNetwork`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendOutcome {
    Queued {
        arrival_us: u64,
        queuing_delay_us: u64,
    },
    Dropped(DropReason),
}

/// Recorded DNS query emitted inside a simulation for leak auditing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsQueryRecord {
    pub timestamp_us: u64,
    pub hostname: String,
    pub source: String,
    pub blocked: bool,
}

/// Aggregate packet and drop statistics across `SimNetwork`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SimNetworkStats {
    pub packets_sent: u64,
    pub bytes_sent: u64,
    pub packets_delivered: u64,
    pub bytes_delivered: u64,
    pub packets_dropped_random: u64,
    pub packets_dropped_taildrop: u64,
    pub packets_dropped_interface_down: u64,
    pub packets_dropped_mtu: u64,
    pub packets_dropped_unbound: u64,
    pub total_queuing_delay_us: u64,
}

/// Errors returned when configuring `SimNetwork`.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum SimNetError {
    #[error("virtual interface not found: {0}")]
    UnknownInterface(String),
    #[error("endpoint {0} is already bound")]
    EndpointAlreadyBound(SocketAddr),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum LinkKey {
    InterfacePair(String, String),
    EndpointPair(SocketAddr, SocketAddr),
}

#[derive(Debug, Default)]
struct LinkQueueState {
    last_departure_us: u64,
    queued_bytes: usize,
    departures: VecDeque<(u64, usize)>,
}

impl LinkQueueState {
    fn drain_departed(&mut self, now_us: u64) {
        while let Some(&(dep_us, len)) = self.departures.front() {
            if dep_us <= now_us {
                self.departures.pop_front();
                self.queued_bytes = self.queued_bytes.saturating_sub(len);
            } else {
                break;
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ScheduledPacket {
    arrival_us: u64,
    seq_id: u64,
    packet: SimPacket,
}

impl Ord for ScheduledPacket {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.arrival_us
            .cmp(&other.arrival_us)
            .then_with(|| self.seq_id.cmp(&other.seq_id))
    }
}

impl PartialOrd for ScheduledPacket {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Deterministic discrete-event packet router simulating interfaces, bandwidth
/// shaping, latency, jitter, packet loss, taildrop/bufferbloat queues, and DNS audits.
#[derive(Debug)]
pub struct SimNetwork {
    rng: SimRng,
    next_seq_id: u64,
    interfaces: BTreeMap<String, InterfaceState>,
    endpoints: BTreeMap<SocketAddr, String>,
    default_link: LinkConfig,
    interface_links: BTreeMap<(String, String), LinkConfig>,
    endpoint_links: BTreeMap<(SocketAddr, SocketAddr), LinkConfig>,
    queues: BTreeMap<LinkKey, LinkQueueState>,
    in_flight: BinaryHeap<Reverse<ScheduledPacket>>,
    inboxes: BTreeMap<SocketAddr, VecDeque<SimPacket>>,
    dns_queries: Vec<DnsQueryRecord>,
    stats: SimNetworkStats,
}

impl SimNetwork {
    /// Creates a new `SimNetwork` seeded deterministically.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self {
            rng: SimRng::from_seed(seed),
            next_seq_id: 1,
            interfaces: BTreeMap::new(),
            endpoints: BTreeMap::new(),
            default_link: LinkConfig::ideal(),
            interface_links: BTreeMap::new(),
            endpoint_links: BTreeMap::new(),
            queues: BTreeMap::new(),
            in_flight: BinaryHeap::new(),
            inboxes: BTreeMap::new(),
            dns_queries: Vec::new(),
            stats: SimNetworkStats::default(),
        }
    }

    /// Registers an initially-up virtual network interface.
    pub fn add_interface(&mut self, name: impl Into<String>, addrs: Vec<IpAddr>) {
        let name = name.into();
        self.interfaces.insert(
            name.clone(),
            InterfaceState {
                name,
                addrs,
                is_up: true,
                tx_packets: 0,
                tx_bytes: 0,
                rx_packets: 0,
                rx_bytes: 0,
            },
        );
    }

    /// Brings a virtual interface up or down (simulating VPN tunnel drop/recovery).
    pub fn set_interface_up(&mut self, name: &str, up: bool) -> bool {
        if let Some(iface) = self.interfaces.get_mut(name) {
            iface.is_up = up;
            true
        } else {
            false
        }
    }

    /// Returns interface packet/byte counters and link state.
    #[must_use]
    pub fn interface_stats(&self, name: &str) -> Option<&InterfaceState> {
        self.interfaces.get(name)
    }

    /// Binds a virtual socket endpoint to an existing virtual interface.
    pub fn bind_endpoint(
        &mut self,
        addr: SocketAddr,
        interface_name: &str,
    ) -> Result<(), SimNetError> {
        if !self.interfaces.contains_key(interface_name) {
            return Err(SimNetError::UnknownInterface(interface_name.to_owned()));
        }
        if self.endpoints.contains_key(&addr) {
            return Err(SimNetError::EndpointAlreadyBound(addr));
        }
        self.endpoints.insert(addr, interface_name.to_owned());
        self.inboxes.entry(addr).or_default();
        Ok(())
    }

    /// Unbinds a virtual socket endpoint and clears its inbox.
    pub fn unbind_endpoint(&mut self, addr: SocketAddr) {
        self.endpoints.remove(&addr);
        self.inboxes.remove(&addr);
    }

    /// Sets the fallback link profile for pairs without specific overrides.
    pub fn set_default_link(&mut self, config: LinkConfig) {
        self.default_link = config;
    }

    /// Sets the directed link profile between two virtual interfaces.
    pub fn set_interface_link(&mut self, src_if: &str, dst_if: &str, config: LinkConfig) {
        self.interface_links
            .insert((src_if.to_owned(), dst_if.to_owned()), config);
    }

    /// Sets the directed link profile between two virtual socket endpoints.
    pub fn set_endpoint_link(&mut self, src: SocketAddr, dst: SocketAddr, config: LinkConfig) {
        self.endpoint_links.insert((src, dst), config);
    }

    fn resolve_link(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        src_if: &str,
        dst_if: &str,
    ) -> (LinkKey, LinkConfig) {
        if let Some(&cfg) = self.endpoint_links.get(&(src, dst)) {
            return (LinkKey::EndpointPair(src, dst), cfg);
        }
        let if_pair = (src_if.to_owned(), dst_if.to_owned());
        if let Some(&cfg) = self.interface_links.get(&if_pair) {
            return (LinkKey::InterfacePair(if_pair.0, if_pair.1), cfg);
        }
        (
            LinkKey::InterfacePair(if_pair.0, if_pair.1),
            self.default_link,
        )
    }

    /// Submits a packet into `SimNetwork` at `now_us` microseconds.
    pub fn send_packet(
        &mut self,
        src: SocketAddr,
        dst: SocketAddr,
        proto: SimProto,
        payload: Vec<u8>,
        now_us: u64,
    ) -> SendOutcome {
        let Some(src_if_name) = self.endpoints.get(&src).cloned() else {
            self.stats.packets_dropped_unbound =
                self.stats.packets_dropped_unbound.saturating_add(1);
            return SendOutcome::Dropped(DropReason::UnboundEndpoint);
        };
        let Some(dst_if_name) = self.endpoints.get(&dst).cloned() else {
            self.stats.packets_dropped_unbound =
                self.stats.packets_dropped_unbound.saturating_add(1);
            return SendOutcome::Dropped(DropReason::UnboundEndpoint);
        };

        let src_up = self
            .interfaces
            .get(&src_if_name)
            .is_some_and(|iface| iface.is_up);
        if !src_up {
            self.stats.packets_dropped_interface_down =
                self.stats.packets_dropped_interface_down.saturating_add(1);
            return SendOutcome::Dropped(DropReason::SourceInterfaceDown);
        }

        let dst_up = self
            .interfaces
            .get(&dst_if_name)
            .is_some_and(|iface| iface.is_up);
        if !dst_up {
            self.stats.packets_dropped_interface_down =
                self.stats.packets_dropped_interface_down.saturating_add(1);
            return SendOutcome::Dropped(DropReason::DestinationInterfaceDown);
        }

        let len = payload.len();
        let len_u64 = u64::try_from(len).unwrap_or(u64::MAX);
        let (link_key, link) = self.resolve_link(src, dst, &src_if_name, &dst_if_name);

        if let Some(mtu) = link.mtu_bytes
            && len > usize::from(mtu)
        {
            self.stats.packets_dropped_mtu = self.stats.packets_dropped_mtu.saturating_add(1);
            return SendOutcome::Dropped(DropReason::MtuExceeded { mtu, len });
        }

        let max_queue_bytes = link.queue_model.effective_drop_bytes();
        {
            let queue_state = self.queues.entry(link_key.clone()).or_default();
            queue_state.drain_departed(now_us);
            if queue_state.queued_bytes.saturating_add(len) > max_queue_bytes {
                self.stats.packets_dropped_taildrop =
                    self.stats.packets_dropped_taildrop.saturating_add(1);
                return SendOutcome::Dropped(DropReason::QueueOverflow);
            }
        }

        if self.rng.gen_bool(link.drop_probability) {
            self.stats.packets_dropped_random = self.stats.packets_dropped_random.saturating_add(1);
            return SendOutcome::Dropped(DropReason::RandomLoss);
        }

        let tx_time_us = match link.bandwidth_bytes_per_sec {
            Some(bw) if bw > 0 => {
                let scaled = u128::from(len_u64).saturating_mul(1_000_000);
                let micros = scaled.div_ceil(u128::from(bw));
                u64::try_from(micros).unwrap_or(u64::MAX)
            }
            _ => 0,
        };

        let queue_state = self.queues.entry(link_key).or_default();
        let start_tx_us = now_us.max(queue_state.last_departure_us);
        let departure_us = start_tx_us.saturating_add(tx_time_us);
        let queuing_delay_us = start_tx_us.saturating_sub(now_us);

        queue_state.last_departure_us = departure_us;
        queue_state.queued_bytes = queue_state.queued_bytes.saturating_add(len);
        queue_state.departures.push_back((departure_us, len));

        self.stats.packets_sent = self.stats.packets_sent.saturating_add(1);
        self.stats.bytes_sent = self.stats.bytes_sent.saturating_add(len_u64);
        if let Some(src_iface) = self.interfaces.get_mut(&src_if_name) {
            src_iface.tx_packets = src_iface.tx_packets.saturating_add(1);
            src_iface.tx_bytes = src_iface.tx_bytes.saturating_add(len_u64);
        }

        let jitter_sample = if link.jitter_us > 0 {
            self.rng.gen_range_u64(link.jitter_us.saturating_add(1))
        } else {
            0
        };
        let arrival_us = departure_us
            .saturating_add(link.base_latency_us)
            .saturating_add(jitter_sample);

        self.stats.total_queuing_delay_us = self
            .stats
            .total_queuing_delay_us
            .saturating_add(queuing_delay_us);

        let seq_id = self.next_seq_id;
        self.next_seq_id = self.next_seq_id.wrapping_add(1);

        self.in_flight.push(Reverse(ScheduledPacket {
            arrival_us,
            seq_id,
            packet: SimPacket {
                src,
                dst,
                proto,
                payload,
                sent_at_us: now_us,
                arrival_us,
            },
        }));

        SendOutcome::Queued {
            arrival_us,
            queuing_delay_us,
        }
    }

    /// Returns the earliest scheduled packet arrival timestamp in microseconds.
    #[must_use]
    pub fn next_arrival_us(&self) -> Option<u64> {
        self.in_flight.peek().map(|Reverse(pkt)| pkt.arrival_us)
    }

    /// Delivers all scheduled packets with `arrival_us <= now_us`.
    pub fn deliver_due(&mut self, now_us: u64) -> usize {
        let mut delivered = 0_usize;
        while let Some(Reverse(head)) = self.in_flight.peek() {
            if head.arrival_us > now_us {
                break;
            }
            if let Some(Reverse(scheduled)) = self.in_flight.pop() {
                let pkt = scheduled.packet;
                let dst = pkt.dst;
                let len_u64 = u64::try_from(pkt.payload.len()).unwrap_or(u64::MAX);
                let dst_if_opt = self.endpoints.get(&dst).cloned();
                let dst_up = dst_if_opt
                    .as_ref()
                    .and_then(|if_name| self.interfaces.get(if_name))
                    .is_some_and(|iface| iface.is_up);
                if !dst_up {
                    self.stats.packets_dropped_interface_down =
                        self.stats.packets_dropped_interface_down.saturating_add(1);
                    continue;
                }
                if let Some(if_name) = dst_if_opt
                    && let Some(dst_iface) = self.interfaces.get_mut(&if_name)
                {
                    dst_iface.rx_packets = dst_iface.rx_packets.saturating_add(1);
                    dst_iface.rx_bytes = dst_iface.rx_bytes.saturating_add(len_u64);
                }
                self.inboxes.entry(dst).or_default().push_back(pkt);
                self.stats.packets_delivered = self.stats.packets_delivered.saturating_add(1);
                self.stats.bytes_delivered = self.stats.bytes_delivered.saturating_add(len_u64);
                delivered = delivered.saturating_add(1);
            }
        }
        delivered
    }

    /// Advances `clock` to the next scheduled packet or timer event and delivers due packets.
    pub fn step_next(&mut self, clock: &SimClock) -> usize {
        let next_time = match (self.next_arrival_us(), clock.next_deadline_us()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        if let Some(target_us) = next_time {
            clock.advance_to_us(target_us);
            self.deliver_due(clock.now_us())
        } else {
            0
        }
    }

    /// Runs the discrete-event packet router until no in-flight packets remain.
    pub fn run_until_idle(&mut self, clock: &SimClock) -> usize {
        let mut total = 0_usize;
        while let Some(arrival) = self.next_arrival_us() {
            clock.advance_to_us(arrival);
            total = total.saturating_add(self.deliver_due(clock.now_us()));
        }
        total
    }

    /// Pops the next delivered packet for `addr`, if any.
    pub fn recv_for(&mut self, addr: SocketAddr) -> Option<SimPacket> {
        self.inboxes.get_mut(&addr).and_then(VecDeque::pop_front)
    }

    /// Drains all currently delivered packets waiting in `addr`'s inbox.
    pub fn drain_for(&mut self, addr: SocketAddr) -> Vec<SimPacket> {
        self.inboxes
            .get_mut(&addr)
            .map(|q| q.drain(..).collect())
            .unwrap_or_default()
    }

    /// Returns the instantaneous queued byte depth on the directed link from `src` to `dst`.
    #[must_use]
    pub fn link_queue_bytes(&mut self, src: SocketAddr, dst: SocketAddr, now_us: u64) -> usize {
        let (Some(src_if), Some(dst_if)) = (self.endpoints.get(&src), self.endpoints.get(&dst))
        else {
            return 0;
        };
        let (key, _) = self.resolve_link(src, dst, src_if, dst_if);
        if let Some(queue_state) = self.queues.get_mut(&key) {
            queue_state.drain_departed(now_us);
            queue_state.queued_bytes
        } else {
            0
        }
    }

    /// Records a DNS resolution attempt for privacy/leak verification.
    pub fn record_dns_query(&mut self, record: DnsQueryRecord) {
        self.dns_queries.push(record);
    }

    /// Returns all DNS queries captured during this simulation.
    #[must_use]
    pub fn dns_queries(&self) -> &[DnsQueryRecord] {
        &self.dns_queries
    }

    /// Returns aggregate packet/drop counters.
    #[must_use]
    pub const fn stats(&self) -> &SimNetworkStats {
        &self.stats
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;

    #[test]
    fn taildrop_and_bufferbloat_diverge_and_drops_do_not_inflate_tx_counters() {
        let ep_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 5000);
        let ep_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 5000);

        let setup = |link: LinkConfig| {
            let mut net = SimNetwork::new(9);
            net.add_interface("if0", vec![ep_a.ip()]);
            net.add_interface("if1", vec![ep_b.ip()]);
            assert!(net.bind_endpoint(ep_a, "if0").is_ok());
            assert!(net.bind_endpoint(ep_b, "if1").is_ok());
            net.set_interface_link("if0", "if1", link);
            net
        };

        // TailDrop with max_bytes = 2_000 drops the 3rd 1_000-byte packet; Bufferbloat with the
        // same nominal max_bytes = 2_000 absorbs it and builds standing queuing latency.
        let mut net_td = setup(LinkConfig::taildrop(100_000, 1_000, 2_000));
        let mut net_bb = setup(LinkConfig::bufferbloat(100_000, 1_000, 2_000));
        let payload = vec![0xAB_u8; 1_000];

        let td_outcomes: Vec<_> = (0..4)
            .map(|_| net_td.send_packet(ep_a, ep_b, SimProto::Udp, payload.clone(), 0))
            .collect();
        let bb_outcomes: Vec<_> = (0..4)
            .map(|_| net_bb.send_packet(ep_a, ep_b, SimProto::Udp, payload.clone(), 0))
            .collect();

        assert!(matches!(
            td_outcomes.get(2),
            Some(SendOutcome::Dropped(DropReason::QueueOverflow))
        ));
        assert!(matches!(
            bb_outcomes.get(3),
            Some(SendOutcome::Queued {
                queuing_delay_us,
                ..
            }) if *queuing_delay_us >= 30_000
        ));
        assert_eq!(net_td.stats().packets_dropped_taildrop, 2);
        assert_eq!(net_td.stats().packets_sent, 2);
        assert_eq!(net_td.stats().bytes_sent, 2_000);
        let Some(iface_td) = net_td.interfaces.get("if0") else {
            panic!("missing if0");
        };
        assert_eq!(iface_td.tx_packets, 2);
        assert_eq!(iface_td.tx_bytes, 2_000);

        // MTU and random drops must also leave tx_packets/tx_bytes untouched.
        let mut link_mtu_loss = LinkConfig::ideal();
        link_mtu_loss.mtu_bytes = Some(500);
        let mut net_mtu = setup(link_mtu_loss);
        assert_eq!(
            net_mtu.send_packet(ep_a, ep_b, SimProto::Udp, vec![1_u8; 600], 0),
            SendOutcome::Dropped(DropReason::MtuExceeded { mtu: 500, len: 600 })
        );
        assert_eq!(net_mtu.stats().packets_dropped_mtu, 1);
        assert_eq!(net_mtu.stats().packets_sent, 0);
        assert_eq!(net_mtu.interfaces.get("if0").map(|i| i.tx_packets), Some(0));

        let mut link_loss = LinkConfig::ideal();
        link_loss.drop_probability = 1.0;
        let mut net_loss = setup(link_loss);
        assert_eq!(
            net_loss.send_packet(ep_a, ep_b, SimProto::Udp, vec![1_u8; 256], 0),
            SendOutcome::Dropped(DropReason::RandomLoss)
        );
        assert_eq!(net_loss.stats().packets_dropped_random, 1);
        assert_eq!(net_loss.stats().packets_sent, 0);
        assert_eq!(
            net_loss.interfaces.get("if0").map(|i| i.tx_packets),
            Some(0)
        );
        assert_eq!(net_loss.link_queue_bytes(ep_a, ep_b, 0), 0);
    }
}
