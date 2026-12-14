//! Per-connection sans-I/O BEP 29 uTP state machine (`UtpConnection`).
//!
//! Handles RFC 1982 wraparound, microsecond timestamps, exponential SYN
//! retransmits, zero-window persist probing, 29-second keepalive, out-of-order
//! `ST_FIN` buffering, SACK selective retransmission (>64-bit bitmasks),
//! reordering tolerance, native LEDBAT / optional CUBIC, and safe PLPMTUD.

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;

use crate::congestion::{CongestionAlgorithm, CongestionController, RttEstimator};
use crate::mtu::Plpmtud;
use crate::packet::{
    EXT_CLOSE_REASON, MAX_SACK_BYTES, PacketType, SelectiveAck, UTP_HEADER_LEN, UTP_VERSION,
    UtpHeader, UtpPacket, encode_packet_into, sack_wire_len,
};
use crate::pool::BufferPool;
use crate::seq::{seq_diff, seq_less, seq_less_eq, ts_diff_us, ts_from_u64};
use crate::{OutboundDatagram, UtpConnId, UtpError, UtpMetrics, UtpPollEvent};

/// Default delayed ACK timeout (`40 ms`).
pub const DEFAULT_DELAYED_ACK_US: u64 = 40_000;
/// Default BEP 29 idle keepalive interval (`29 s`).
pub const DEFAULT_KEEPALIVE_US: u64 = 29_000_000;
/// Default initial SYN retransmit timeout (`500 ms`).
pub const DEFAULT_INITIAL_SYN_RTO_US: u64 = 500_000;
/// Default connect timeout (`10 s`).
pub const DEFAULT_CONNECT_TIMEOUT_US: u64 = 10_000_000;
/// Default initial zero-window persist interval (`500 ms`).
pub const DEFAULT_INITIAL_PERSIST_US: u64 = 500_000;
/// Maximum zero-window persist interval (`5 s`).
pub const MAX_PERSIST_US: u64 = 5_000_000;
/// Default maximum retransmissions per segment before timing out.
pub const DEFAULT_MAX_RETRANSMITS: u32 = 6;
/// Default FIN-WAIT linger after local `ST_FIN` is acknowledged (`1 s`).
pub const DEFAULT_FIN_WAIT_GRACE_US: u64 = 1_000_000;
/// Default connection idle timeout (`120 s`) when zero packets arrive.
pub const DEFAULT_IDLE_TIMEOUT_US: u64 = 120_000_000;
/// Shorter idle timeout (`10 s`) for unconfirmed inbound connections awaiting handshake ACK.
const UNCONFIRMED_IDLE_TIMEOUT_US: u64 = 10_000_000;
/// Minimum cooldown between immediate duplicate-DATA/full-window ACKs (`10 ms`).
const DUP_ACK_COOLDOWN_US: u64 = 10_000;
/// Number of SACKed packets above a gap required to trigger selective fast retransmit.
pub const SACK_DUP_THRESH: usize = 3;
/// Maximum out-of-order buffered packet span beyond `peer_ack_nr`.
const MAX_OOO_SPAN: i32 = 2_016;
/// Maximum number of unacknowledged segments retained per connection.
pub const MAX_UNACKED_SEGMENTS: usize = 4_096;
/// Maximum 16-bit sequence distance `next_seq_nr - peer_last_acked` before pausing TX (`< 0x8000` RFC 1982 half-space).
const MAX_UNACKED_SEQ_DISTANCE: u16 = 0x4000;

/// Connection configuration parameters derived from `UtpConfig`.
#[derive(Clone, Copy, Debug)]
pub struct ConnParams {
    pub congestion: CongestionAlgorithm,
    pub send_buffer_bytes: usize,
    pub recv_buffer_bytes: usize,
    pub max_link_mtu: u16,
    pub socks5_headroom_bytes: u16,
    pub mtu_overhead_override: Option<u16>,
    pub enable_plpmtud: bool,
    pub nagle: bool,
    pub max_retransmissions: u32,
    pub connect_timeout_us: u64,
    pub keepalive_us: u64,
}

/// Internal connection lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnState {
    SynSent,
    Established,
    FinWait,
    Closed,
}

#[derive(Clone, Debug)]
enum SegmentKind {
    Data(Vec<u8>),
    Fin,
}

impl SegmentKind {
    fn payload_len(&self) -> usize {
        match self {
            Self::Data(b) => b.len(),
            Self::Fin => 0,
        }
    }

    fn as_payload(&self) -> &[u8] {
        match self {
            Self::Data(b) => b.as_slice(),
            Self::Fin => &[],
        }
    }
}

#[derive(Clone, Debug)]
struct UnackedSegment {
    seq_nr: u16,
    kind: SegmentKind,
    first_sent_us: u64,
    last_sent_us: u64,
    retransmits: u32,
    sacked: bool,
    counted_in_cc: bool,
    is_mtu_probe: bool,
    probe_udp_mtu: u16,
    resent_in_recovery: bool,
}

/// Telemetry counters per connection useful for conformance verification.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConnStats {
    pub fast_retransmits: u64,
    pub total_retransmits: u64,
    pub rto_timeouts: u64,
    pub congestion_losses: u64,
    pub zero_window_probes: u64,
    pub samples_above_target: u64,
    pub samples_below_target: u64,
    pub plpmtud_probes_sent: u64,
    pub plpmtud_probes_failed: u64,
    pub plpmtud_probes_succeeded: u64,
}

/// Complete sans-I/O state machine for a single BEP 29 uTP stream.
#[derive(Debug)]
pub struct UtpConnection {
    pub id: UtpConnId,
    pub remote: SocketAddr,
    pub conn_id_recv: u16,
    pub conn_id_send: u16,
    pub is_outbound: bool,
    pub inbound_confirmed: bool,
    state: ConnState,
    params: ConnParams,

    // Sequence and timestamp state
    timestamp_offset_us: u32,
    reply_micro_us: u32,
    syn_seq_nr: u16,
    syn_sent_at_us: u64,
    syn_last_sent_us: u64,
    syn_retransmits: u32,
    syn_rto_us: u64,
    connect_deadline_us: u64,
    initial_server_seq_nr: u16,

    next_seq_nr: u16,
    peer_last_acked: u16,
    peer_ack_nr: u16,
    peer_logical_ack: u64,
    peer_wnd_size: u32,
    prev_peer_wnd_size: u32,
    dup_acks: usize,

    // Buffers
    send_buf: VecDeque<u8>,
    unacked: VecDeque<UnackedSegment>,
    unacked_data_bytes: usize,
    bytes_in_flight: u32,

    recv_buf: VecDeque<u8>,
    ooo: BTreeMap<u64, Vec<u8>>,
    ooo_bytes: usize,
    eof_logical_idx: Option<u64>,
    eof_seq_nr: Option<u16>,
    remote_eof_reached: bool,
    closed_event_emitted: bool,

    // Local close tracking
    local_closing: bool,
    local_fin_seq: Option<u16>,
    local_fin_acked_at_us: Option<u64>,
    close_reason: Option<u32>,

    // Congestion control, RTT, PLPMTUD
    rtt: RttEstimator,
    cc: CongestionController,
    plpmtud: Plpmtud,

    // Timers and ACK pacing
    last_tx_us: u64,
    last_rx_us: u64,
    last_dup_ack_us: Option<u64>,
    delayed_ack_deadline_us: Option<u64>,
    ack_pending: bool,
    last_sent_wnd_size: u32,
    unacked_rx_bytes: usize,

    persist_deadline_us: Option<u64>,
    persist_interval_us: u64,
    persist_probes_without_progress: u32,

    // Stats
    pub fast_retransmits: u64,
    pub total_retransmits: u64,
    pub zero_window_probes: u64,
}

impl UtpConnection {
    /// Creates an outbound connection in `SynSent` and immediately queues its initial `ST_SYN`.
    #[expect(clippy::too_many_arguments)]
    pub fn new_outbound(
        id: UtpConnId,
        remote: SocketAddr,
        conn_id_recv: u16,
        initial_seq_nr: u16,
        timestamp_offset_us: u32,
        now_us: u64,
        params: ConnParams,
        pool: &mut BufferPool,
        outbound: &mut VecDeque<OutboundDatagram>,
    ) -> Self {
        let conn_id_send = conn_id_recv.wrapping_add(1);
        let ts_offset = timestamp_offset_us;
        let plpmtud = Plpmtud::new(
            remote,
            params.max_link_mtu,
            params.socks5_headroom_bytes,
            params.mtu_overhead_override,
            params.enable_plpmtud,
        );
        let init_mss = u32::try_from(plpmtud.max_utp_payload_bytes(0)).unwrap_or(508);
        let max_cwnd =
            u32::try_from(params.send_buffer_bytes.max(1024 * 1024)).unwrap_or(1_048_576);
        let cc = CongestionController::new(params.congestion, init_mss, max_cwnd);

        let mut conn = Self {
            id,
            remote,
            conn_id_recv,
            conn_id_send,
            is_outbound: true,
            inbound_confirmed: true,
            state: ConnState::SynSent,
            params,
            timestamp_offset_us: ts_offset,
            reply_micro_us: 0,
            syn_seq_nr: initial_seq_nr,
            syn_sent_at_us: now_us,
            syn_last_sent_us: now_us,
            syn_retransmits: 0,
            syn_rto_us: DEFAULT_INITIAL_SYN_RTO_US,
            connect_deadline_us: now_us.saturating_add(params.connect_timeout_us),
            initial_server_seq_nr: 0,
            next_seq_nr: initial_seq_nr.wrapping_add(1),
            peer_last_acked: initial_seq_nr,
            peer_ack_nr: 0,
            peer_logical_ack: 0,
            peer_wnd_size: 0,
            prev_peer_wnd_size: 0,
            dup_acks: 0,
            send_buf: VecDeque::new(),
            unacked: VecDeque::new(),
            unacked_data_bytes: 0,
            bytes_in_flight: 0,
            recv_buf: VecDeque::new(),
            ooo: BTreeMap::new(),
            ooo_bytes: 0,
            eof_logical_idx: None,
            eof_seq_nr: None,
            remote_eof_reached: false,
            closed_event_emitted: false,
            local_closing: false,
            local_fin_seq: None,
            local_fin_acked_at_us: None,
            close_reason: None,
            rtt: RttEstimator::new(),
            cc,
            plpmtud,
            last_tx_us: now_us,
            last_rx_us: now_us,
            last_dup_ack_us: None,
            delayed_ack_deadline_us: None,
            ack_pending: false,
            last_sent_wnd_size: u32::try_from(params.recv_buffer_bytes).unwrap_or(u32::MAX),
            unacked_rx_bytes: 0,
            persist_deadline_us: None,
            persist_interval_us: DEFAULT_INITIAL_PERSIST_US,
            persist_probes_without_progress: 0,
            fast_retransmits: 0,
            total_retransmits: 0,
            zero_window_probes: 0,
        };
        conn.emit_syn(now_us, pool, outbound);
        conn
    }

    /// Creates an established inbound connection from an incoming `ST_SYN` (or SYN-cookie).
    #[expect(clippy::too_many_arguments)]
    pub fn new_inbound(
        id: UtpConnId,
        remote: SocketAddr,
        syn_conn_id: u16,
        syn_seq_nr: u16,
        syn_timestamp_us: u32,
        syn_wnd_size: u32,
        our_seq_nr: u16,
        timestamp_offset_us: u32,
        now_us: u64,
        params: ConnParams,
        confirmed: bool,
    ) -> Self {
        let ts_offset = timestamp_offset_us;
        let local_ts = ts_from_u64(now_us).wrapping_add(ts_offset);
        let reply_micro = ts_diff_us(local_ts, syn_timestamp_us);
        let plpmtud = Plpmtud::new(
            remote,
            params.max_link_mtu,
            params.socks5_headroom_bytes,
            params.mtu_overhead_override,
            params.enable_plpmtud,
        );
        let init_mss = u32::try_from(plpmtud.max_utp_payload_bytes(0)).unwrap_or(508);
        let max_cwnd =
            u32::try_from(params.send_buffer_bytes.max(1024 * 1024)).unwrap_or(1_048_576);
        let cc = CongestionController::new(params.congestion, init_mss, max_cwnd);

        Self {
            id,
            remote,
            conn_id_recv: syn_conn_id.wrapping_add(1),
            conn_id_send: syn_conn_id,
            is_outbound: false,
            inbound_confirmed: confirmed,
            state: ConnState::Established,
            params,
            timestamp_offset_us: ts_offset,
            reply_micro_us: reply_micro,
            syn_seq_nr,
            syn_sent_at_us: now_us,
            syn_last_sent_us: now_us,
            syn_retransmits: 0,
            syn_rto_us: DEFAULT_INITIAL_SYN_RTO_US,
            connect_deadline_us: now_us,
            initial_server_seq_nr: our_seq_nr,
            next_seq_nr: our_seq_nr,
            peer_last_acked: our_seq_nr.wrapping_sub(1),
            peer_ack_nr: syn_seq_nr,
            peer_logical_ack: 0,
            peer_wnd_size: syn_wnd_size.max(u32::from(plpmtud.current_udp_mtu())),
            prev_peer_wnd_size: syn_wnd_size,
            dup_acks: 0,
            send_buf: VecDeque::new(),
            unacked: VecDeque::new(),
            unacked_data_bytes: 0,
            bytes_in_flight: 0,
            recv_buf: VecDeque::new(),
            ooo: BTreeMap::new(),
            ooo_bytes: 0,
            eof_logical_idx: None,
            eof_seq_nr: None,
            remote_eof_reached: false,
            closed_event_emitted: false,
            local_closing: false,
            local_fin_seq: None,
            local_fin_acked_at_us: None,
            close_reason: None,
            rtt: RttEstimator::new(),
            cc,
            plpmtud,
            last_tx_us: now_us,
            last_rx_us: now_us,
            last_dup_ack_us: None,
            delayed_ack_deadline_us: None,
            ack_pending: false,
            last_sent_wnd_size: u32::try_from(params.recv_buffer_bytes).unwrap_or(u32::MAX),
            unacked_rx_bytes: 0,
            persist_deadline_us: None,
            persist_interval_us: DEFAULT_INITIAL_PERSIST_US,
            persist_probes_without_progress: 0,
            fast_retransmits: 0,
            total_retransmits: 0,
            zero_window_probes: 0,
        }
    }

    /// Returns the current connection lifecycle state.
    #[must_use]
    pub const fn state(&self) -> ConnState {
        self.state
    }

    /// Returns `true` if `Closed` and safe to garbage-collect once `recv_buf` is drained.
    #[must_use]
    pub fn is_reapable(&self) -> bool {
        self.state == ConnState::Closed && self.recv_buf.is_empty()
    }

    /// Returns `true` if remote EOF (`ST_FIN`) has been contiguously reached.
    #[must_use]
    pub const fn is_remote_eof(&self) -> bool {
        self.remote_eof_reached
    }

    /// Returns telemetry counters for tests and diagnostics.
    #[must_use]
    pub fn stats(&self) -> ConnStats {
        ConnStats {
            fast_retransmits: self.fast_retransmits,
            total_retransmits: self.total_retransmits,
            rto_timeouts: self.cc.rto_timeouts,
            congestion_losses: self.cc.congestion_losses,
            zero_window_probes: self.zero_window_probes,
            samples_above_target: self.cc.samples_above_target,
            samples_below_target: self.cc.samples_below_target,
            plpmtud_probes_sent: self.plpmtud.probes_sent,
            plpmtud_probes_failed: self.plpmtud.probes_failed,
            plpmtud_probes_succeeded: self.plpmtud.probes_succeeded,
        }
    }

    /// Builds a `UtpMetrics` snapshot for `UtpMux::metrics`.
    #[must_use]
    pub fn metrics(&self) -> UtpMetrics {
        UtpMetrics {
            cwnd_bytes: self.cc.cwnd_bytes(),
            base_delay_us: self.cc.base_delay_us(),
            current_delay_us: self.cc.current_delay_us(),
            rtt_ms: self.rtt.srtt_ms(),
            retransmits: self.total_retransmits,
            mtu_bytes: self.plpmtud.current_udp_mtu(),
        }
    }

    /// Computes our current advertised receive window (`wnd_size`).
    #[must_use]
    pub fn advertised_window(&self) -> u32 {
        let used = self.recv_buf.len().saturating_add(self.ooo_bytes);
        let avail = self.params.recv_buffer_bytes.saturating_sub(used);
        u32::try_from(avail).unwrap_or(u32::MAX)
    }

    fn local_ts_u32(&self, now_us: u64) -> u32 {
        ts_from_u64(now_us).wrapping_add(self.timestamp_offset_us)
    }

    /// Queues outbound stream bytes and flushes as many segments as cwnd & rwnd allow.
    pub fn send(
        &mut self,
        data: &[u8],
        now_us: u64,
        pool: &mut BufferPool,
        outbound: &mut VecDeque<OutboundDatagram>,
    ) -> Result<usize, UtpError> {
        if self.state == ConnState::Closed || self.local_closing {
            return Err(UtpError::InvalidState);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let used = self.send_buf.len().saturating_add(self.unacked_data_bytes);
        let avail = self.params.send_buffer_bytes.saturating_sub(used);
        if avail == 0 {
            return Err(UtpError::BufferFull);
        }
        let take = data.len().min(avail);
        if let Some(slice) = data.get(..take) {
            self.send_buf.extend(slice);
        }
        if self.state == ConnState::Established {
            self.flush_tx(now_us, pool, outbound);
        }
        Ok(take)
    }

    /// Drains available in-order bytes into `out`.
    pub fn recv(
        &mut self,
        out: &mut [u8],
        now_us: u64,
        pool: &mut BufferPool,
        outbound: &mut VecDeque<OutboundDatagram>,
    ) -> Result<usize, UtpError> {
        if out.is_empty() || self.recv_buf.is_empty() {
            return Ok(0);
        }
        let prev_wnd = self.last_sent_wnd_size;
        let take = self.recv_buf.len().min(out.len());
        let (front, back) = self.recv_buf.as_slices();
        let first_len = front.len().min(take);
        if let (Some(dst), Some(src)) = (out.get_mut(..first_len), front.get(..first_len)) {
            dst.copy_from_slice(src);
        }
        let rem = take.saturating_sub(first_len);
        if rem > 0
            && let (Some(dst), Some(src)) = (out.get_mut(first_len..take), back.get(..rem))
        {
            dst.copy_from_slice(src);
        }
        self.recv_buf.drain(..take);
        let new_wnd = self.advertised_window();
        // If window was 0 (or tight) and now re-opened meaningfully, advertise immediately.
        if self.state != ConnState::Closed && prev_wnd == 0 && new_wnd > 0 {
            self.emit_state_ack(now_us, pool, outbound);
        }
        Ok(take)
    }

    /// Initiates graceful stream shutdown (`ST_FIN` after pending TX data drains).
    pub fn close(
        &mut self,
        now_us: u64,
        pool: &mut BufferPool,
        outbound: &mut VecDeque<OutboundDatagram>,
    ) -> Result<(), UtpError> {
        if self.state == ConnState::Closed {
            return Ok(());
        }
        if self.state == ConnState::SynSent {
            self.state = ConnState::Closed;
            self.closed_event_emitted = true;
            return Ok(());
        }
        self.local_closing = true;
        self.state = ConnState::FinWait;
        self.flush_tx(now_us, pool, outbound);
        Ok(())
    }

    /// Processes a validated incoming `UtpPacket` matching this connection.
    pub fn on_packet(
        &mut self,
        pkt: &UtpPacket<'_>,
        now_us: u64,
        pool: &mut BufferPool,
        outbound: &mut VecDeque<OutboundDatagram>,
        events: &mut Vec<UtpPollEvent>,
    ) {
        if self.state == ConnState::Closed {
            return;
        }
        self.last_rx_us = now_us;
        let local_ts = self.local_ts_u32(now_us);
        self.reply_micro_us = ts_diff_us(local_ts, pkt.header.timestamp_us);

        match pkt.header.packet_type {
            PacketType::Reset => {
                // `conn_id` already verified by `StandardUtpMux` before dispatching!
                if self.state == ConnState::FinWait {
                    self.state = ConnState::Closed;
                    if !self.closed_event_emitted {
                        self.closed_event_emitted = true;
                        events.push(UtpPollEvent::Closed(self.id));
                    }
                } else {
                    self.state = ConnState::Closed;
                    self.closed_event_emitted = true;
                    events.push(UtpPollEvent::Error(self.id, UtpError::ConnectionReset));
                }
            }
            PacketType::Syn => {
                // Duplicate ST_SYN on already-established inbound stream -> re-emit 1x 20B SYN-ACK.
                if !self.is_outbound && pkt.header.seq_nr == self.syn_seq_nr {
                    self.emit_syn_ack(now_us, pool, outbound);
                }
            }
            PacketType::State => {
                if self.state == ConnState::SynSent {
                    if pkt.header.ack_nr == self.syn_seq_nr {
                        self.handle_syn_ack(pkt, now_us, pool, outbound, events);
                    }
                    return;
                }
                if !self.is_outbound && !self.inbound_confirmed {
                    if !self.echoes_initial_server_seq(pkt.header.ack_nr) {
                        return;
                    }
                    self.inbound_confirmed = true;
                }
                self.process_acks_and_cc(pkt, now_us, pool, outbound, events);
                self.flush_tx(now_us, pool, outbound);
            }
            PacketType::Data => {
                if self.state == ConnState::SynSent {
                    return;
                }
                if !self.is_outbound && !self.inbound_confirmed {
                    if !self.echoes_initial_server_seq(pkt.header.ack_nr) {
                        return;
                    }
                    self.inbound_confirmed = true;
                }
                self.process_acks_and_cc(pkt, now_us, pool, outbound, events);
                let need_immediate_ack = self.handle_incoming_data(pkt, now_us, events);
                self.flush_tx(now_us, pool, outbound);
                if need_immediate_ack && self.ack_pending {
                    self.emit_state_ack(now_us, pool, outbound);
                }
            }
            PacketType::Fin => {
                if self.state == ConnState::SynSent {
                    return;
                }
                if !self.is_outbound && !self.inbound_confirmed {
                    if !self.echoes_initial_server_seq(pkt.header.ack_nr) {
                        return;
                    }
                    self.inbound_confirmed = true;
                }
                if let Some(code) = pkt.close_reason {
                    self.close_reason = Some(code);
                }
                self.process_acks_and_cc(pkt, now_us, pool, outbound, events);
                self.handle_incoming_fin(pkt, now_us, pool, outbound, events);
                self.flush_tx(now_us, pool, outbound);
            }
        }
    }

    fn handle_syn_ack(
        &mut self,
        pkt: &UtpPacket<'_>,
        now_us: u64,
        pool: &mut BufferPool,
        outbound: &mut VecDeque<OutboundDatagram>,
        events: &mut Vec<UtpPollEvent>,
    ) {
        if self.syn_retransmits == 0 {
            self.rtt
                .on_sample(now_us.saturating_sub(self.syn_sent_at_us));
        }
        // In BEP 29 (`libutp` convention), ST_STATE does not consume a sequence number,
        // so responder's first ST_DATA will use `pkt.header.seq_nr`.
        self.peer_ack_nr = pkt.header.seq_nr.wrapping_sub(1);
        self.peer_logical_ack = 0;
        self.peer_wnd_size = pkt.header.wnd_size;
        self.prev_peer_wnd_size = pkt.header.wnd_size;
        self.last_sent_wnd_size = self.advertised_window();

        self.cc.on_ack(
            now_us,
            0,
            0,
            (pkt.header.timestamp_diff_us != 0).then_some(pkt.header.timestamp_diff_us),
            self.rtt.srtt_us(),
        );

        self.state = ConnState::Established;
        events.push(UtpPollEvent::Connected(self.id));
        events.push(UtpPollEvent::Writable(self.id));
        self.flush_tx(now_us, pool, outbound);
    }

    fn process_acks_and_cc(
        &mut self,
        pkt: &UtpPacket<'_>,
        now_us: u64,
        pool: &mut BufferPool,
        outbound: &mut VecDeque<OutboundDatagram>,
        events: &mut Vec<UtpPollEvent>,
    ) {
        let ack_nr = pkt.header.ack_nr;
        self.prev_peer_wnd_size = self.peer_wnd_size;
        self.peer_wnd_size = pkt.header.wnd_size;
        if self.peer_wnd_size > 0 {
            self.persist_deadline_us = None;
            self.persist_interval_us = DEFAULT_INITIAL_PERSIST_US;
            self.persist_probes_without_progress = 0;
        } else if self.persist_deadline_us.is_none()
            && (!self.send_buf.is_empty() || !self.unacked.is_empty())
        {
            self.persist_deadline_us = Some(now_us.saturating_add(self.persist_interval_us));
        }

        let in_flight_before = self.bytes_in_flight;
        let mut newly_acked_segs = 0_usize;
        let mut newly_acked_cc_bytes = 0_u32;
        let mut freed_send_space = false;

        // Validate `ack_nr` lies within `[peer_last_acked, next_seq_nr - 1]`.
        let ack_in_window =
            seq_less_eq(self.peer_last_acked, ack_nr) && seq_less(ack_nr, self.next_seq_nr);

        if ack_in_window {
            while let Some(front) = self.unacked.front() {
                if !seq_less_eq(front.seq_nr, ack_nr) {
                    break;
                }
                if let Some(seg) = self.unacked.pop_front() {
                    newly_acked_segs = newly_acked_segs.saturating_add(1);
                    let plen = seg.kind.payload_len();
                    if plen > 0 {
                        freed_send_space = true;
                        self.unacked_data_bytes = self.unacked_data_bytes.saturating_sub(plen);
                        if !seg.sacked {
                            let plen_u32 = u32::try_from(plen).unwrap_or(u32::MAX);
                            self.bytes_in_flight = self.bytes_in_flight.saturating_sub(plen_u32);
                        }
                        if !seg.counted_in_cc {
                            let plen_u32 = u32::try_from(plen).unwrap_or(u32::MAX);
                            newly_acked_cc_bytes = newly_acked_cc_bytes.saturating_add(plen_u32);
                        }
                    }
                    if seg.retransmits == 0 && seg.seq_nr == ack_nr {
                        self.rtt.on_sample(now_us.saturating_sub(seg.first_sent_us));
                    }
                    if seg.is_mtu_probe
                        && let Some(_new_udp_mtu) = self.plpmtud.on_probe_acked(seg.seq_nr)
                    {
                        let new_mss =
                            u32::try_from(self.plpmtud.max_utp_payload_bytes(0)).unwrap_or(508);
                        self.cc.set_mss(new_mss);
                    }
                    if matches!(seg.kind, SegmentKind::Fin) {
                        self.local_fin_acked_at_us = Some(now_us);
                        if self.remote_eof_reached && self.state == ConnState::FinWait {
                            self.state = ConnState::Closed;
                            if !self.closed_event_emitted {
                                self.closed_event_emitted = true;
                                events.push(UtpPollEvent::Closed(self.id));
                            }
                        }
                    }
                }
            }
            if seq_less(self.peer_last_acked, ack_nr) {
                self.peer_last_acked = ack_nr;
                self.dup_acks = 0;
            }
        }

        // Process SACK extension bitmask (>64-bit supported).
        let mut newly_sacked = 0_usize;
        if let Some(sack) = &pkt.sack
            && ack_in_window
        {
            for seg in &mut self.unacked {
                if !seg.sacked && sack.is_seq_acked(ack_nr, seg.seq_nr) {
                    seg.sacked = true;
                    newly_sacked = newly_sacked.saturating_add(1);
                    let plen = seg.kind.payload_len();
                    if plen > 0 {
                        let plen_u32 = u32::try_from(plen).unwrap_or(u32::MAX);
                        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(plen_u32);
                        if !seg.counted_in_cc {
                            seg.counted_in_cc = true;
                            newly_acked_cc_bytes = newly_acked_cc_bytes.saturating_add(plen_u32);
                        }
                    }
                    if seg.is_mtu_probe
                        && let Some(_new_udp_mtu) = self.plpmtud.on_probe_acked(seg.seq_nr)
                    {
                        let new_mss =
                            u32::try_from(self.plpmtud.max_utp_payload_bytes(0)).unwrap_or(508);
                        self.cc.set_mss(new_mss);
                    }
                }
            }
        }

        // Feed LEDBAT / CUBIC congestion control.
        let delay_sample =
            (pkt.header.timestamp_diff_us != 0).then_some(pkt.header.timestamp_diff_us);
        self.cc.on_ack(
            now_us,
            newly_acked_cc_bytes,
            in_flight_before,
            delay_sample,
            self.rtt.srtt_us(),
        );

        if freed_send_space && !self.local_closing && self.state == ConnState::Established {
            events.push(UtpPollEvent::Writable(self.id));
        }

        // Selective SACK loss detection vs non-SACK duplicate ACK detection.
        if pkt.sack.is_some() && ack_in_window {
            self.detect_and_retransmit_sack_holes(now_us, pool, outbound);
        } else if pkt.header.packet_type == PacketType::State
            && ack_in_window
            && newly_acked_segs == 0
            && !self.unacked.is_empty()
            && self.peer_wnd_size > 0
            && self.peer_wnd_size == self.prev_peer_wnd_size
        {
            self.dup_acks = self.dup_acks.saturating_add(1);
            if self.dup_acks == SACK_DUP_THRESH {
                self.retransmit_segment_at(0, true, now_us, pool, outbound);
            }
        }
    }

    fn detect_and_retransmit_sack_holes(
        &mut self,
        now_us: u64,
        pool: &mut BufferPool,
        outbound: &mut VecDeque<OutboundDatagram>,
    ) {
        if self.unacked.is_empty() || self.peer_wnd_size == 0 {
            return;
        }
        // Scan from the back counting how many segments above `i` are SACKed.
        let mut sacked_above = 0_usize;
        let mut indices_to_resend: Vec<usize> = Vec::new();

        for idx in (0..self.unacked.len()).rev() {
            let Some(seg) = self.unacked.get(idx) else {
                continue;
            };
            if seg.sacked {
                sacked_above = sacked_above.saturating_add(1);
            } else if sacked_above >= SACK_DUP_THRESH && !seg.resent_in_recovery {
                indices_to_resend.push(idx);
            }
        }

        // Retransmit in ascending sequence order without go-back-N over SACKed segments.
        for idx in indices_to_resend.into_iter().rev() {
            if self.peer_wnd_size == 0 {
                break;
            }
            self.retransmit_segment_at(idx, true, now_us, pool, outbound);
        }
    }

    fn retransmit_segment_at(
        &mut self,
        idx: usize,
        is_fast_retransmit: bool,
        now_us: u64,
        pool: &mut BufferPool,
        outbound: &mut VecDeque<OutboundDatagram>,
    ) {
        let Some(seg) = self.unacked.get_mut(idx) else {
            return;
        };
        let was_probe = seg.is_mtu_probe;
        let probe_mtu = seg.probe_udp_mtu;
        if was_probe {
            seg.is_mtu_probe = false;
            seg.probe_udp_mtu = 0;
        }
        seg.retransmits = seg.retransmits.saturating_add(1);
        seg.last_sent_us = now_us;
        seg.resent_in_recovery = true;

        let seq_nr = seg.seq_nr;
        let is_fin = matches!(seg.kind, SegmentKind::Fin);
        let payload = seg.kind.as_payload().to_vec();

        if was_probe {
            // Probe loss MUST NOT penalize `cwnd`.
            self.plpmtud.on_probe_failed(Some(probe_mtu));
        } else if is_fast_retransmit {
            self.cc.on_loss(now_us, self.rtt.srtt_us());
        }

        if is_fast_retransmit {
            self.fast_retransmits = self.fast_retransmits.saturating_add(1);
        }
        self.total_retransmits = self.total_retransmits.saturating_add(1);

        let pkt_type = if is_fin {
            PacketType::Fin
        } else {
            PacketType::Data
        };
        self.send_wire_packet(pkt_type, seq_nr, None, 0, &payload, now_us, pool, outbound);
    }

    fn handle_incoming_data(
        &mut self,
        pkt: &UtpPacket<'_>,
        now_us: u64,
        events: &mut Vec<UtpPollEvent>,
    ) -> bool {
        // BEP 29 drops empty `ST_DATA` packets cleanly.
        if pkt.payload.is_empty() {
            return false;
        }

        let diff = seq_diff(pkt.header.seq_nr, self.peer_ack_nr);
        if diff <= 0 {
            // Duplicate data packet -> pace immediate ACK so duplicate floods cannot amplify ACKs.
            self.ack_pending = true;
            if self.delayed_ack_deadline_us.is_none() {
                self.delayed_ack_deadline_us = Some(now_us.saturating_add(DEFAULT_DELAYED_ACK_US));
            }
            return self.allow_throttled_dup_ack(now_us);
        }
        if diff > MAX_OOO_SPAN {
            return false;
        }

        let logical_idx = self
            .peer_logical_ack
            .saturating_add(u64::try_from(diff).unwrap_or(0));

        // Do not accept data beyond an already-received `eof_pkt`.
        if let Some(eof_idx) = self.eof_logical_idx
            && logical_idx >= eof_idx
        {
            return false;
        }

        let recv_avail = self
            .params
            .recv_buffer_bytes
            .saturating_sub(self.recv_buf.len().saturating_add(self.ooo_bytes));
        if pkt.payload.len() > recv_avail {
            // Window is full: pace immediate window-update ACK.
            self.ack_pending = true;
            if self.delayed_ack_deadline_us.is_none() {
                self.delayed_ack_deadline_us = Some(now_us.saturating_add(DEFAULT_DELAYED_ACK_US));
            }
            return self.allow_throttled_dup_ack(now_us);
        }

        let mut immediate_ack = false;
        let mut delivered_bytes = 0_usize;

        if diff == 1 {
            // In-order packet!
            self.recv_buf.extend(pkt.payload);
            delivered_bytes = delivered_bytes.saturating_add(pkt.payload.len());
            self.peer_logical_ack = self.peer_logical_ack.saturating_add(1);
            self.peer_ack_nr = self.peer_ack_nr.wrapping_add(1);

            let had_ooo = !self.ooo.is_empty();
            while let Some(next_data) = self.ooo.remove(&self.peer_logical_ack.saturating_add(1)) {
                self.ooo_bytes = self.ooo_bytes.saturating_sub(next_data.len());
                self.recv_buf.extend(&next_data);
                delivered_bytes = delivered_bytes.saturating_add(next_data.len());
                self.peer_logical_ack = self.peer_logical_ack.saturating_add(1);
                self.peer_ack_nr = self.peer_ack_nr.wrapping_add(1);
            }
            if had_ooo {
                // Gap filled -> immediate ACK!
                immediate_ack = true;
            }
        } else {
            // Out-of-order packet -> buffer cleanly if not already present, trigger immediate SACK!
            if !self.ooo.contains_key(&logical_idx) {
                self.ooo_bytes = self.ooo_bytes.saturating_add(pkt.payload.len());
                self.ooo.insert(logical_idx, pkt.payload.to_vec());
            }
            immediate_ack = true;
        }

        if delivered_bytes > 0 {
            events.push(UtpPollEvent::Readable(self.id));
            self.unacked_rx_bytes = self.unacked_rx_bytes.saturating_add(delivered_bytes);
        }

        // Check whether a previously buffered out-of-order `ST_FIN` is now contiguous!
        if self.check_contiguous_eof(events) {
            immediate_ack = true;
        }

        let current_wnd = self.advertised_window();
        let wnd_zero_crossed = (current_wnd == 0) ^ (self.last_sent_wnd_size == 0);
        let two_mss = self.plpmtud.max_utp_payload_bytes(0).saturating_mul(2);
        self.ack_pending = true;
        if immediate_ack || wnd_zero_crossed || self.unacked_rx_bytes >= two_mss {
            true
        } else {
            if self.delayed_ack_deadline_us.is_none() {
                self.delayed_ack_deadline_us = Some(now_us.saturating_add(DEFAULT_DELAYED_ACK_US));
            }
            false
        }
    }

    fn handle_incoming_fin(
        &mut self,
        pkt: &UtpPacket<'_>,
        now_us: u64,
        pool: &mut BufferPool,
        outbound: &mut VecDeque<OutboundDatagram>,
        events: &mut Vec<UtpPollEvent>,
    ) {
        let diff = seq_diff(pkt.header.seq_nr, self.peer_ack_nr);
        if diff <= 0 {
            self.emit_state_ack(now_us, pool, outbound);
            return;
        }
        if diff > MAX_OOO_SPAN {
            return;
        }
        let fin_logical = self
            .peer_logical_ack
            .saturating_add(u64::try_from(diff).unwrap_or(0));
        // Record earliest `eof_pkt` without discarding missing `seq_nr < eof_pkt` segments!
        match self.eof_logical_idx {
            Some(prev) if prev <= fin_logical => {}
            _ => {
                self.eof_logical_idx = Some(fin_logical);
                self.eof_seq_nr = Some(pkt.header.seq_nr);
            }
        }
        let _ = self.check_contiguous_eof(events);
        self.emit_state_ack(now_us, pool, outbound);
    }

    fn check_contiguous_eof(&mut self, events: &mut Vec<UtpPollEvent>) -> bool {
        if self.remote_eof_reached {
            return false;
        }
        let Some(eof_idx) = self.eof_logical_idx else {
            return false;
        };
        if self.peer_logical_ack.saturating_add(1) == eof_idx {
            self.peer_logical_ack = eof_idx;
            if let Some(eof_seq) = self.eof_seq_nr {
                self.peer_ack_nr = eof_seq;
            } else {
                self.peer_ack_nr = self.peer_ack_nr.wrapping_add(1);
            }
            self.remote_eof_reached = true;
            if !self.closed_event_emitted {
                self.closed_event_emitted = true;
                events.push(UtpPollEvent::Closed(self.id));
            }
            if self.local_closing && self.local_fin_acked_at_us.is_some() {
                self.state = ConnState::Closed;
            }
            return true;
        }
        false
    }

    /// Transmits as many segments from `send_buf` (and trailing `ST_FIN`) as cwnd & rwnd allow.
    pub fn flush_tx(
        &mut self,
        now_us: u64,
        pool: &mut BufferPool,
        outbound: &mut VecDeque<OutboundDatagram>,
    ) {
        if self.state != ConnState::Established && self.state != ConnState::FinWait {
            return;
        }
        if self.peer_wnd_size == 0 {
            if self.persist_deadline_us.is_none()
                && (!self.send_buf.is_empty() || !self.unacked.is_empty())
            {
                self.persist_deadline_us = Some(now_us.saturating_add(self.persist_interval_us));
            }
            return;
        }

        let effective_wnd = self.cc.cwnd_bytes().min(self.peer_wnd_size);
        let mut cached_sack: Option<Option<SelectiveAck>> = None;

        while !self.send_buf.is_empty() {
            if self.unacked.len() >= MAX_UNACKED_SEGMENTS
                || self.next_seq_nr.wrapping_sub(self.peer_last_acked) >= MAX_UNACKED_SEQ_DISTANCE
            {
                break;
            }
            let room = effective_wnd.saturating_sub(self.bytes_in_flight);
            if room == 0 {
                break;
            }

            let sack_bytes = {
                let sack_opt = cached_sack.get_or_insert_with(|| self.build_sack());
                sack_wire_len(sack_opt.as_ref())
            };
            let max_payload = self.plpmtud.max_utp_payload_bytes(sack_bytes);

            let room_usize = usize::try_from(room).unwrap_or(usize::MAX);
            // Coalesce tiny segments when `unacked` is non-empty to prevent memory amplification.
            if !self.unacked.is_empty()
                && room_usize < max_payload
                && room_usize < self.send_buf.len()
            {
                break;
            }

            if self.params.nagle
                && self.send_buf.len() < max_payload
                && !self.unacked.is_empty()
                && !self.local_closing
            {
                break;
            }

            // Allow at least 1 byte/packet when nothing is in flight and peer_wnd_size > 0.
            let seg_cap = if self.bytes_in_flight == 0 {
                max_payload.min(room_usize.max(1))
            } else {
                max_payload.min(room_usize)
            };
            if seg_cap == 0 {
                break;
            }

            let take = self.send_buf.len().min(seg_cap);
            let mut payload = Vec::with_capacity(take);
            let (front, back) = self.send_buf.as_slices();
            let first_len = front.len().min(take);
            if let Some(src) = front.get(..first_len) {
                payload.extend_from_slice(src);
            }
            let rem = take.saturating_sub(first_len);
            if rem > 0
                && let Some(src) = back.get(..rem)
            {
                payload.extend_from_slice(src);
            }
            self.send_buf.drain(..take);

            // Decide if this full-MSS segment should carry a non-corrupting PLPMTUD probe.
            let base_udp_len = UTP_HEADER_LEN
                .saturating_add(sack_bytes)
                .saturating_add(payload.len());
            let mut padding_ext_bytes = 0_usize;
            let mut is_mtu_probe = false;
            let mut probe_udp_mtu = 0_u16;

            if take == max_payload
                && let Some(cand_mtu) = self.plpmtud.candidate_probe_udp_mtu()
            {
                let cand_usize = usize::from(cand_mtu);
                if cand_usize >= base_udp_len.saturating_add(2) {
                    padding_ext_bytes = cand_usize.saturating_sub(base_udp_len);
                    is_mtu_probe = true;
                    probe_udp_mtu = cand_mtu;
                }
            }

            let seq_nr = self.next_seq_nr;
            self.next_seq_nr = self.next_seq_nr.wrapping_add(1);

            if is_mtu_probe {
                self.plpmtud
                    .start_probe(seq_nr, probe_mtu_or(probe_udp_mtu), now_us);
            } else {
                self.plpmtud.on_data_sent();
            }

            let mut buf = pool.acquire();
            let wnd = self.advertised_window();
            self.last_sent_wnd_size = wnd;
            self.delayed_ack_deadline_us = None;
            self.ack_pending = false;
            self.unacked_rx_bytes = 0;

            let hdr = UtpHeader {
                packet_type: PacketType::Data,
                version: UTP_VERSION,
                extension: 0,
                connection_id: self.conn_id_send,
                timestamp_us: self.local_ts_u32(now_us),
                timestamp_diff_us: self.reply_micro_us,
                wnd_size: wnd,
                seq_nr,
                ack_nr: self.peer_ack_nr,
            };
            let sack_ref = cached_sack.as_ref().and_then(Option::as_ref);
            if encode_packet_into(&hdr, sack_ref, None, padding_ext_bytes, &payload, &mut buf)
                .is_ok()
            {
                outbound.push_back(OutboundDatagram {
                    to: self.remote,
                    payload: buf,
                });
                self.last_tx_us = now_us;
            } else {
                pool.release(buf);
            }

            let plen = payload.len();
            let plen_u32 = u32::try_from(plen).unwrap_or(u32::MAX);
            self.unacked_data_bytes = self.unacked_data_bytes.saturating_add(plen);
            self.bytes_in_flight = self.bytes_in_flight.saturating_add(plen_u32);
            self.unacked.push_back(UnackedSegment {
                seq_nr,
                kind: SegmentKind::Data(payload),
                first_sent_us: now_us,
                last_sent_us: now_us,
                retransmits: 0,
                sacked: false,
                counted_in_cc: false,
                is_mtu_probe,
                probe_udp_mtu,
                resent_in_recovery: false,
            });
        }

        // Send `ST_FIN` once all outbound application bytes have been packetized.
        if self.local_closing
            && self.send_buf.is_empty()
            && self.local_fin_seq.is_none()
            && self.unacked.len() < MAX_UNACKED_SEGMENTS
            && self.next_seq_nr.wrapping_sub(self.peer_last_acked) < MAX_UNACKED_SEQ_DISTANCE
        {
            let fin_seq = self.next_seq_nr;
            self.next_seq_nr = self.next_seq_nr.wrapping_add(1);
            self.local_fin_seq = Some(fin_seq);
            let _ = cached_sack.get_or_insert_with(|| self.build_sack());
            let mut buf = pool.acquire();
            let wnd = self.advertised_window();
            self.last_sent_wnd_size = wnd;
            self.delayed_ack_deadline_us = None;
            self.ack_pending = false;
            self.unacked_rx_bytes = 0;

            let hdr = UtpHeader {
                packet_type: PacketType::Fin,
                version: UTP_VERSION,
                extension: 0,
                connection_id: self.conn_id_send,
                timestamp_us: self.local_ts_u32(now_us),
                timestamp_diff_us: self.reply_micro_us,
                wnd_size: wnd,
                seq_nr: fin_seq,
                ack_nr: self.peer_ack_nr,
            };
            let sack_ref = cached_sack.as_ref().and_then(Option::as_ref);
            if encode_packet_into(&hdr, sack_ref, None, 0, &[], &mut buf).is_ok() {
                outbound.push_back(OutboundDatagram {
                    to: self.remote,
                    payload: buf,
                });
                self.last_tx_us = now_us;
            } else {
                pool.release(buf);
            }
            self.unacked.push_back(UnackedSegment {
                seq_nr: fin_seq,
                kind: SegmentKind::Fin,
                first_sent_us: now_us,
                last_sent_us: now_us,
                retransmits: 0,
                sacked: false,
                counted_in_cc: false,
                is_mtu_probe: false,
                probe_udp_mtu: 0,
                resent_in_recovery: false,
            });
        }
    }

    /// Evaluates timers at `now_us` (SYN retry, RTO, zero-window persist, delayed ACK,
    /// keepalive, and FIN-WAIT grace).
    pub fn on_tick(
        &mut self,
        now_us: u64,
        pool: &mut BufferPool,
        outbound: &mut VecDeque<OutboundDatagram>,
        events: &mut Vec<UtpPollEvent>,
    ) {
        if self.state == ConnState::Closed {
            return;
        }

        // 1. Handshake timeout / exponential SYN retransmit.
        if self.state == ConnState::SynSent {
            if now_us >= self.connect_deadline_us {
                self.state = ConnState::Closed;
                self.closed_event_emitted = true;
                events.push(UtpPollEvent::Error(self.id, UtpError::TimedOut));
                return;
            }
            if now_us >= self.syn_last_sent_us.saturating_add(self.syn_rto_us) {
                if self.syn_retransmits >= self.params.max_retransmissions {
                    self.state = ConnState::Closed;
                    self.closed_event_emitted = true;
                    events.push(UtpPollEvent::Error(self.id, UtpError::TimedOut));
                    return;
                }
                self.syn_retransmits = self.syn_retransmits.saturating_add(1);
                self.syn_rto_us = self.syn_rto_us.saturating_mul(2).min(4_000_000);
                self.syn_last_sent_us = now_us;
                self.total_retransmits = self.total_retransmits.saturating_add(1);
                self.emit_syn(now_us, pool, outbound);
            }
            return;
        }

        // 2. FIN-WAIT completion grace after local ST_FIN was ACKed.
        if self.state == ConnState::FinWait
            && let Some(acked_at) = self.local_fin_acked_at_us
            && (self.remote_eof_reached
                || now_us >= acked_at.saturating_add(DEFAULT_FIN_WAIT_GRACE_US))
        {
            self.state = ConnState::Closed;
            if !self.closed_event_emitted {
                self.closed_event_emitted = true;
                events.push(UtpPollEvent::Closed(self.id));
            }
            return;
        }

        // 2b. Idle timeout on `last_rx_us` so abandoned half-open or dead peers get reaped.
        if let Some(idle_dl) = self.idle_deadline_us()
            && now_us >= idle_dl
        {
            self.state = ConnState::Closed;
            self.closed_event_emitted = true;
            events.push(UtpPollEvent::Error(self.id, UtpError::TimedOut));
            return;
        }

        // 3. Delayed ACK expiration.
        if let Some(ack_dl) = self.delayed_ack_deadline_us
            && now_us >= ack_dl
        {
            self.emit_state_ack(now_us, pool, outbound);
        }

        // 4. Zero-window persist probe timer.
        if self.peer_wnd_size == 0
            && let Some(p_dl) = self.persist_deadline_us
            && now_us >= p_dl
            && (!self.send_buf.is_empty() || !self.unacked.is_empty())
        {
            if self.persist_probes_without_progress >= 30 {
                self.state = ConnState::Closed;
                self.closed_event_emitted = true;
                events.push(UtpPollEvent::Error(self.id, UtpError::TimedOut));
                return;
            }
            self.send_zero_window_probe(now_us, pool, outbound);
            self.persist_probes_without_progress =
                self.persist_probes_without_progress.saturating_add(1);
            self.persist_interval_us = self
                .persist_interval_us
                .saturating_mul(2)
                .min(MAX_PERSIST_US);
            self.persist_deadline_us = Some(now_us.saturating_add(self.persist_interval_us));
            return;
        }

        // 5. RTO check on unacked segments (only when remote window > 0).
        if self.peer_wnd_size > 0
            && let Some(front) = self.unacked.front()
        {
            let rto = self.rtt.rto_us();
            if now_us >= front.last_sent_us.saturating_add(rto) {
                if front.is_mtu_probe {
                    // MTU probe expiry: drop probe padding and resend safely WITHOUT cwnd collapse!
                    self.retransmit_segment_at(0, false, now_us, pool, outbound);
                    return;
                }
                if front.retransmits >= self.params.max_retransmissions {
                    self.state = ConnState::Closed;
                    self.closed_event_emitted = true;
                    events.push(UtpPollEvent::Error(self.id, UtpError::TimedOut));
                    return;
                }
                self.rtt.on_timeout();
                self.cc.on_timeout(now_us);
                self.retransmit_segment_at(0, false, now_us, pool, outbound);
            }
        }

        // 6. 29-second BEP 29 idle keepalive.
        if now_us >= self.last_tx_us.saturating_add(self.params.keepalive_us) {
            self.emit_state_ack(now_us, pool, outbound);
        }
    }

    fn send_zero_window_probe(
        &mut self,
        now_us: u64,
        pool: &mut BufferPool,
        outbound: &mut VecDeque<OutboundDatagram>,
    ) {
        self.zero_window_probes = self.zero_window_probes.saturating_add(1);
        if let Some(front) = self.unacked.front_mut() {
            front.last_sent_us = now_us;
            let seq_nr = front.seq_nr;
            let is_fin = matches!(front.kind, SegmentKind::Fin);
            let payload = front.kind.as_payload().to_vec();
            let pkt_type = if is_fin {
                PacketType::Fin
            } else {
                PacketType::Data
            };
            self.send_wire_packet(pkt_type, seq_nr, None, 0, &payload, now_us, pool, outbound);
            return;
        }

        // If `unacked` is empty, slice a 1-byte `ST_DATA` probe from `send_buf` so the
        // receiver is guaranteed to respond with an `ST_STATE` carrying its latest `wnd_size`.
        if let Some(byte) = self.send_buf.pop_front() {
            let seq_nr = self.next_seq_nr;
            self.next_seq_nr = self.next_seq_nr.wrapping_add(1);
            let payload = vec![byte];
            self.unacked_data_bytes = self.unacked_data_bytes.saturating_add(1);
            self.bytes_in_flight = self.bytes_in_flight.saturating_add(1);
            self.send_wire_packet(
                PacketType::Data,
                seq_nr,
                None,
                0,
                &payload,
                now_us,
                pool,
                outbound,
            );
            self.unacked.push_back(UnackedSegment {
                seq_nr,
                kind: SegmentKind::Data(payload),
                first_sent_us: now_us,
                last_sent_us: now_us,
                retransmits: 0,
                sacked: false,
                counted_in_cc: false,
                is_mtu_probe: false,
                probe_udp_mtu: 0,
                resent_in_recovery: false,
            });
        }
    }

    /// Handles a local socket `EMSGSIZE` / `WSAEMSGSIZE` error without collapsing `cwnd`.
    pub fn on_emsgsize(
        &mut self,
        datagram_len: usize,
        now_us: u64,
        pool: &mut BufferPool,
        outbound: &mut VecDeque<OutboundDatagram>,
    ) {
        let was_active_probe = self.plpmtud.on_emsgsize(datagram_len);
        let new_mss = u32::try_from(self.plpmtud.max_utp_payload_bytes(0)).unwrap_or(508);
        self.cc.set_mss(new_mss);
        if was_active_probe && let Some(idx) = self.unacked.iter().position(|s| s.is_mtu_probe) {
            self.retransmit_segment_at(idx, false, now_us, pool, outbound);
        }
    }

    /// Adjusts segment timestamps when local UDP `EWOULDBLOCK` / `ENOBUFS` defers sending
    /// without counting congestion loss.
    pub fn on_local_backpressure(&mut self, now_us: u64) {
        for seg in &mut self.unacked {
            if seg.last_sent_us > now_us.saturating_sub(20_000) {
                seg.last_sent_us = now_us;
            }
        }
    }

    /// Returns the earliest monotonic deadline in microseconds when this connection
    /// next needs an `on_tick` wakeup.
    #[must_use]
    pub fn next_deadline_us(&self) -> Option<u64> {
        if self.state == ConnState::Closed {
            return None;
        }
        if self.state == ConnState::SynSent {
            let retry_dl = self.syn_last_sent_us.saturating_add(self.syn_rto_us);
            return Some(retry_dl.min(self.connect_deadline_us));
        }

        let mut best: Option<u64> = Some(self.last_tx_us.saturating_add(self.params.keepalive_us));

        if let Some(ack_dl) = self.delayed_ack_deadline_us {
            best = Some(best.map_or(ack_dl, |b| b.min(ack_dl)));
        }
        if let Some(p_dl) = self.persist_deadline_us
            && self.peer_wnd_size == 0
        {
            best = Some(best.map_or(p_dl, |b| b.min(p_dl)));
        }
        if self.peer_wnd_size > 0
            && let Some(front) = self.unacked.front()
        {
            let rto_dl = front.last_sent_us.saturating_add(self.rtt.rto_us());
            best = Some(best.map_or(rto_dl, |b| b.min(rto_dl)));
        }
        if self.state == ConnState::FinWait
            && let Some(acked_at) = self.local_fin_acked_at_us
        {
            let fin_dl = acked_at.saturating_add(DEFAULT_FIN_WAIT_GRACE_US);
            best = Some(best.map_or(fin_dl, |b| b.min(fin_dl)));
        }
        if let Some(idle_dl) = self.idle_deadline_us() {
            best = Some(best.map_or(idle_dl, |b| b.min(idle_dl)));
        }
        best
    }

    const fn echoes_initial_server_seq(&self, ack_nr: u16) -> bool {
        ack_nr == self.initial_server_seq_nr || ack_nr == self.initial_server_seq_nr.wrapping_sub(1)
    }

    fn allow_throttled_dup_ack(&mut self, now_us: u64) -> bool {
        if self
            .last_dup_ack_us
            .is_some_and(|prev| now_us < prev.saturating_add(DUP_ACK_COOLDOWN_US))
        {
            return false;
        }
        self.last_dup_ack_us = Some(now_us);
        true
    }

    fn idle_deadline_us(&self) -> Option<u64> {
        if matches!(self.state, ConnState::SynSent | ConnState::Closed) {
            return None;
        }
        if !self.is_outbound && !self.inbound_confirmed {
            return Some(self.last_rx_us.saturating_add(UNCONFIRMED_IDLE_TIMEOUT_US));
        }
        Some(self.last_rx_us.saturating_add(DEFAULT_IDLE_TIMEOUT_US))
    }

    /// Emits a strict 20-byte `ST_STATE` SYN-ACK with zero SACK extensions.
    pub fn emit_syn_ack(
        &mut self,
        now_us: u64,
        pool: &mut BufferPool,
        outbound: &mut VecDeque<OutboundDatagram>,
    ) {
        self.delayed_ack_deadline_us = None;
        self.ack_pending = false;
        self.unacked_rx_bytes = 0;
        self.send_wire_packet(
            PacketType::State,
            self.initial_server_seq_nr,
            None,
            0,
            &[],
            now_us,
            pool,
            outbound,
        );
    }

    /// Emits a single `ST_STATE` ACK (omits SACK while inbound handshake is unconfirmed).
    pub fn emit_state_ack(
        &mut self,
        now_us: u64,
        pool: &mut BufferPool,
        outbound: &mut VecDeque<OutboundDatagram>,
    ) {
        self.delayed_ack_deadline_us = None;
        self.ack_pending = false;
        self.unacked_rx_bytes = 0;
        let sack = if self.inbound_confirmed {
            self.build_sack()
        } else {
            None
        };
        self.send_wire_packet(
            PacketType::State,
            self.next_seq_nr,
            sack.as_ref(),
            0,
            &[],
            now_us,
            pool,
            outbound,
        );
    }

    fn emit_syn(
        &mut self,
        now_us: u64,
        pool: &mut BufferPool,
        outbound: &mut VecDeque<OutboundDatagram>,
    ) {
        let wnd = self.advertised_window();
        self.last_sent_wnd_size = wnd;
        let hdr = UtpHeader {
            packet_type: PacketType::Syn,
            version: UTP_VERSION,
            extension: 0,
            connection_id: self.conn_id_recv,
            timestamp_us: self.local_ts_u32(now_us),
            timestamp_diff_us: 0,
            wnd_size: wnd,
            seq_nr: self.syn_seq_nr,
            ack_nr: 0,
        };
        let mut buf = pool.acquire();
        if encode_packet_into(&hdr, None, None, 0, &[], &mut buf).is_ok() {
            outbound.push_back(OutboundDatagram {
                to: self.remote,
                payload: buf,
            });
            self.last_tx_us = now_us;
        } else {
            pool.release(buf);
        }
    }

    #[expect(clippy::too_many_arguments)]
    fn send_wire_packet(
        &mut self,
        packet_type: PacketType,
        seq_nr: u16,
        sack: Option<&SelectiveAck>,
        padding_ext_bytes: usize,
        payload: &[u8],
        now_us: u64,
        pool: &mut BufferPool,
        outbound: &mut VecDeque<OutboundDatagram>,
    ) {
        let wnd = self.advertised_window();
        self.last_sent_wnd_size = wnd;
        self.delayed_ack_deadline_us = None;
        self.ack_pending = false;
        self.unacked_rx_bytes = 0;

        let hdr = UtpHeader {
            packet_type,
            version: UTP_VERSION,
            extension: 0,
            connection_id: self.conn_id_send,
            timestamp_us: self.local_ts_u32(now_us),
            timestamp_diff_us: self.reply_micro_us,
            wnd_size: wnd,
            seq_nr,
            ack_nr: self.peer_ack_nr,
        };

        let mut buf = pool.acquire();
        if encode_packet_into(&hdr, sack, None, padding_ext_bytes, payload, &mut buf).is_ok() {
            outbound.push_back(OutboundDatagram {
                to: self.remote,
                payload: buf,
            });
            self.last_tx_us = now_us;
        } else {
            pool.release(buf);
        }
    }

    /// Builds a variable-size BEP 29 Selective ACK bitmask (4..=252 bytes, multiple of 4)
    /// covering all buffered out-of-order packets and out-of-order `ST_FIN`.
    #[must_use]
    pub fn build_sack(&self) -> Option<SelectiveAck> {
        let max_ooo = self.ooo.keys().next_back().copied();
        let max_eof = self
            .eof_logical_idx
            .filter(|&e| e > self.peer_logical_ack.saturating_add(1));
        let highest = match (max_ooo, max_eof) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        }?;

        let base_logical = self.peer_logical_ack.saturating_add(2);
        if highest < base_logical {
            return None;
        }
        let max_bit = usize::try_from(highest.saturating_sub(base_logical))
            .unwrap_or(usize::MAX)
            .min(MAX_SACK_BYTES.saturating_mul(8).saturating_sub(1));
        let needed_bytes = (max_bit / 8).saturating_add(1);
        let padded_bytes = needed_bytes
            .div_ceil(4)
            .saturating_mul(4)
            .clamp(4, MAX_SACK_BYTES);

        let mut sack = SelectiveAck::new(padded_bytes).ok()?;
        for &idx in self.ooo.keys() {
            if idx >= base_logical {
                let bit = usize::try_from(idx.saturating_sub(base_logical)).unwrap_or(usize::MAX);
                sack.set_bit(bit);
            }
        }
        if let Some(eof_idx) = max_eof
            && eof_idx >= base_logical
        {
            let bit = usize::try_from(eof_idx.saturating_sub(base_logical)).unwrap_or(usize::MAX);
            sack.set_bit(bit);
        }
        Some(sack)
    }

    /// Returns `true` if `hdr_conn_id` matches either `conn_id_recv` or `conn_id_send`
    /// for this connection (used to validate incoming `ST_RESET` packets).
    #[must_use]
    pub fn is_valid_reset_conn_id(&self, hdr_conn_id: u16) -> bool {
        hdr_conn_id == self.conn_id_recv || hdr_conn_id == self.conn_id_send
    }

    /// Emits an `ST_RESET` with optional close reason code on force abort.
    pub fn emit_reset(
        &mut self,
        close_reason: Option<u32>,
        now_us: u64,
        pool: &mut BufferPool,
        outbound: &mut VecDeque<OutboundDatagram>,
    ) {
        let _ = EXT_CLOSE_REASON;
        let hdr = UtpHeader {
            packet_type: PacketType::Reset,
            version: UTP_VERSION,
            extension: 0,
            connection_id: self.conn_id_send,
            timestamp_us: self.local_ts_u32(now_us),
            timestamp_diff_us: self.reply_micro_us,
            wnd_size: 0,
            seq_nr: self.next_seq_nr,
            ack_nr: self.peer_ack_nr,
        };
        let mut buf = pool.acquire();
        if encode_packet_into(&hdr, None, close_reason, 0, &[], &mut buf).is_ok() {
            outbound.push_back(OutboundDatagram {
                to: self.remote,
                payload: buf,
            });
            self.last_tx_us = now_us;
        } else {
            pool.release(buf);
        }
    }
}

const fn probe_mtu_or(v: u16) -> u16 {
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn make_established_conn() -> UtpConnection {
        let mut pool = BufferPool::default();
        let mut out = VecDeque::new();
        let mut events = Vec::new();
        let mut conn = UtpConnection::new_outbound(
            UtpConnId(1),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 5000),
            100,
            10,
            0,
            1_000,
            ConnParams {
                congestion: CongestionAlgorithm::Ledbat,
                send_buffer_bytes: 2 * 1024 * 1024,
                recv_buffer_bytes: 1024 * 1024,
                max_link_mtu: 1500,
                socks5_headroom_bytes: 0,
                mtu_overhead_override: None,
                enable_plpmtud: false,
                nagle: false,
                max_retransmissions: 6,
                connect_timeout_us: 10_000_000,
                keepalive_us: 29_000_000,
            },
            &mut pool,
            &mut out,
        );
        out.clear();
        let syn_ack = UtpPacket {
            header: UtpHeader {
                packet_type: PacketType::State,
                version: UTP_VERSION,
                extension: 0,
                connection_id: 100,
                timestamp_us: 2_000,
                timestamp_diff_us: 50_000,
                wnd_size: 65_536,
                seq_nr: 20,
                ack_nr: 10,
            },
            sack: None,
            close_reason: None,
            ext_count: 0,
            payload: &[],
        };
        conn.on_packet(&syn_ack, 2_000, &mut pool, &mut out, &mut events);
        out.clear();
        conn
    }

    #[test]
    fn ledbat_zero_timestamp_diff_does_not_poison_base_delay() {
        let mut conn = make_established_conn();
        assert_eq!(conn.cc.base_delay_us(), 50_000);

        let mut pool = BufferPool::default();
        let mut out = VecDeque::new();
        let mut events = Vec::new();
        let _ = conn.send(b"hello", 3_000, &mut pool, &mut out);
        out.clear();

        let ack_zero_ts = UtpPacket {
            header: UtpHeader {
                packet_type: PacketType::State,
                version: UTP_VERSION,
                extension: 0,
                connection_id: 100,
                timestamp_us: 4_000,
                timestamp_diff_us: 0,
                wnd_size: 65_536,
                seq_nr: 20,
                ack_nr: 11,
            },
            sack: None,
            close_reason: None,
            ext_count: 0,
            payload: &[],
        };
        conn.on_packet(&ack_zero_ts, 4_000, &mut pool, &mut out, &mut events);
        assert_eq!(
            conn.cc.base_delay_us(),
            50_000,
            "timestamp_diff_us == 0 must not overwrite base_delay_us with 0"
        );
    }

    #[test]
    fn tiny_wnd_size_caps_unacked_coalesces_and_avoids_wraparound_deadlock() {
        let mut conn = make_established_conn();
        let mut pool = BufferPool::default();
        let mut out = VecDeque::new();
        let mut events = Vec::new();

        // Peer advertises 1-byte receive window and stops ACKing while unacked fills.
        let tiny_wnd_ack = UtpPacket {
            header: UtpHeader {
                packet_type: PacketType::State,
                version: UTP_VERSION,
                extension: 0,
                connection_id: 100,
                timestamp_us: 5_000,
                timestamp_diff_us: 50_000,
                wnd_size: 1,
                seq_nr: 20,
                ack_nr: 10,
            },
            sack: None,
            close_reason: None,
            ext_count: 0,
            payload: &[],
        };
        conn.on_packet(&tiny_wnd_ack, 5_000, &mut pool, &mut out, &mut events);
        out.clear();

        // Queue 32 KiB: with wnd_size=1, coalescing must send at most 1 segment (not 32,768).
        let big = vec![0xAA_u8; 32 * 1024];
        let _ = conn.send(&big, 6_000, &mut pool, &mut out);
        assert_eq!(conn.unacked.len(), 1);
        assert!(conn.unacked.len() <= MAX_UNACKED_SEGMENTS);

        // Now drive >70,000 1-byte ACKs across 16-bit sequence wraparound: distance stays < 0x4000 and never deadlocks.
        let mut now = 7_000_u64;
        for _ in 0..70_000_u32 {
            let Some(front_seq) = conn.unacked.front().map(|s| s.seq_nr) else {
                break;
            };
            let dist = conn.next_seq_nr.wrapping_sub(conn.peer_last_acked);
            assert!(dist < MAX_UNACKED_SEQ_DISTANCE);
            assert!(conn.unacked.len() <= MAX_UNACKED_SEGMENTS);

            let ack = UtpPacket {
                header: UtpHeader {
                    packet_type: PacketType::State,
                    version: UTP_VERSION,
                    extension: 0,
                    connection_id: 100,
                    timestamp_us: 5_000,
                    timestamp_diff_us: 50_000,
                    wnd_size: 1,
                    seq_nr: 20,
                    ack_nr: front_seq,
                },
                sack: None,
                close_reason: None,
                ext_count: 0,
                payload: &[],
            };
            conn.on_packet(&ack, now, &mut pool, &mut out, &mut events);
            out.clear();
            now = now.saturating_add(100);
        }
        assert!(conn.send_buf.is_empty());
        assert!(conn.unacked.is_empty());
    }

    #[test]
    fn flush_tx_and_recv_handle_wrapped_vecdeque_with_hoisted_sack() {
        let mut conn = make_established_conn();
        let mut pool = BufferPool::default();
        let mut out = VecDeque::new();
        let mut events = Vec::new();

        // Populate `ooo` so `build_sack()` returns `Some(...)` across a multi-packet flush.
        let ooo_pkt = UtpPacket {
            header: UtpHeader {
                packet_type: PacketType::Data,
                version: UTP_VERSION,
                extension: 0,
                connection_id: 100,
                timestamp_us: 3_000,
                timestamp_diff_us: 0,
                wnd_size: 65_536,
                seq_nr: 21, // peer_ack_nr is 19 -> seq 21 is OOO (+2)
                ack_nr: 10,
            },
            sack: None,
            close_reason: None,
            ext_count: 0,
            payload: b"ooo",
        };
        conn.on_packet(&ooo_pkt, 3_000, &mut pool, &mut out, &mut events);
        out.clear();
        assert!(conn.build_sack().is_some());

        // Force `send_buf` ring wraparound so `as_slices()` has two non-empty slices.
        conn.send_buf = VecDeque::with_capacity(8);
        conn.send_buf.extend([1_u8, 2, 3, 4, 5, 6]);
        let _ = conn.send_buf.drain(..4);
        conn.send_buf.extend([7_u8, 8, 9, 10, 11, 12]);
        let (f, b) = conn.send_buf.as_slices();
        assert!(!f.is_empty() && !b.is_empty());

        conn.flush_tx(4_000, &mut pool, &mut out);
        assert!(conn.send_buf.is_empty());
        let dgram = out.pop_front().unwrap_or_else(|| panic!("expected dgram"));
        let dec = UtpPacket::decode(&dgram.payload).unwrap_or_else(|e| panic!("decode: {e:?}"));
        assert_eq!(dec.payload, &[5_u8, 6, 7, 8, 9, 10, 11, 12]);
        assert!(dec.sack.is_some());

        // Force `recv_buf` ring wraparound and verify `recv()` copies across both slices cleanly.
        conn.recv_buf = VecDeque::with_capacity(8);
        conn.recv_buf.extend([10_u8, 20, 30, 40, 50, 60]);
        let _ = conn.recv_buf.drain(..4);
        conn.recv_buf.extend([70_u8, 80, 90, 100]);
        let (rf, rb) = conn.recv_buf.as_slices();
        assert!(!rf.is_empty() && !rb.is_empty());

        let mut dst = [0_u8; 6];
        let n = conn
            .recv(&mut dst, 5_000, &mut pool, &mut out)
            .unwrap_or_else(|e| panic!("recv: {e:?}"));
        assert_eq!(n, 6);
        assert_eq!(dst, [50_u8, 60, 70, 80, 90, 100]);
        assert!(conn.recv_buf.is_empty());
    }
}
