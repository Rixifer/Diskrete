//! Clean-room sans-I/O BEP 29 LEDBAT uTP state machine and UDP mux (`bt-utp`).
//!
//! Provides the packet codec, RFC 1982 wraparound state machine, BEP 29 LEDBAT
//! and optional CUBIC congestion control, binary-search PLPMTUD, single-actor
//! `StandardUtpMux`, hashed timer wheel, SYN-cookie anti-amplification guard,
//! and `bt-net` async adapter.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

pub mod actor;
pub mod congestion;
pub mod conn;
pub mod mtu;
pub mod mux;
pub mod packet;
pub mod pool;
pub mod seq;
pub mod timer_wheel;

#[cfg(test)]
mod tests;

pub use actor::{UdpSendErrorKind, UtpActorHandle, UtpSocketActor, classify_udp_send_error};
pub use congestion::{
    BASE_DELAY_BUCKET_US, BASE_DELAY_BUCKETS, BASE_DELAY_WINDOW_US, BaseDelayHistory,
    CongestionAlgorithm, CongestionController, INITIAL_RTO_US, LEDBAT_TARGET_DELAY_US, MAX_RTO_US,
    MIN_RTO_US, RttEstimator,
};
pub use conn::{
    ConnParams, ConnState, ConnStats, DEFAULT_CONNECT_TIMEOUT_US, DEFAULT_DELAYED_ACK_US,
    DEFAULT_FIN_WAIT_GRACE_US, DEFAULT_INITIAL_PERSIST_US, DEFAULT_INITIAL_SYN_RTO_US,
    DEFAULT_KEEPALIVE_US, DEFAULT_MAX_RETRANSMITS, MAX_PERSIST_US, SACK_DUP_THRESH, UtpConnection,
};
pub use mtu::{
    DEFAULT_MAX_LINK_MTU, MIN_IPV4_LINK_MTU, MIN_IPV6_LINK_MTU, Plpmtud, ProbeAttempt,
    ip_udp_overhead, min_link_mtu_for_addr, socks5_udp_headroom,
};
pub use mux::{
    DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_OUTBOUND_CONNECTIONS, DEFAULT_MAX_UNCONFIRMED_INBOUND,
    DEFAULT_RECV_BUFFER_BYTES, DEFAULT_SEND_BUFFER_BYTES, MuxStats, StandardUtpMux, UtpConfig,
    canonical_addr,
};
pub use packet::{
    EXT_CLOSE_REASON, EXT_EXT_BITS, EXT_NONE, EXT_PADDING, EXT_SACK, MAX_EXTENSIONS,
    MAX_SACK_BYTES, MAX_SINGLE_EXT_BYTES, PacketType, SelectiveAck, UTP_HEADER_LEN, UTP_VERSION,
    UtpHeader, UtpPacket, encode_packet_into, sack_wire_len,
};
pub use pool::{BufferPool, DEFAULT_MAX_POOLED_BUFS, DEFAULT_POOL_BUF_CAP};
pub use seq::{
    SeqNr, seq_diff, seq_less, seq_less_eq, ts_diff_signed, ts_diff_us, ts_from_u64, ts_less,
    ts_min,
};
pub use timer_wheel::{HashedTimerWheel, WHEEL_SLOTS, WHEEL_TICK_US};

use std::net::SocketAddr;

use thiserror::Error;

/// Internal handle identifying an active uTP virtual stream inside a `UtpMux`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtpConnId(pub u32);

/// BEP 29 LEDBAT congestion control and PLPMTUD telemetry snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UtpMetrics {
    pub cwnd_bytes: u32,
    pub base_delay_us: u32,
    pub current_delay_us: u32,
    pub rtt_ms: u32,
    pub retransmits: u64,
    pub mtu_bytes: u16,
}

/// Outbound UDP datagram emitted by `UtpMux` for transmission via `NetTransport`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundDatagram {
    pub to: SocketAddr,
    pub payload: Vec<u8>,
}

/// uTP protocol and state-machine errors.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum UtpError {
    #[error("invalid uTP packet header")]
    InvalidHeader,
    #[error("too many or malformed uTP extensions")]
    TooManyExtensions,
    #[error("16-bit sequence number wrap violation")]
    SequenceWrapViolation,
    #[error("uTP send or receive buffer full")]
    BufferFull,
    #[error("uTP connection reset")]
    ConnectionReset,
    #[error("uTP connection timed out")]
    TimedOut,
    #[error("invalid uTP state transition")]
    InvalidState,
}

/// Events emitted by `UtpMux` during packet processing or timer wheel ticks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UtpPollEvent {
    IncomingAccepted(UtpConnId, SocketAddr),
    Connected(UtpConnId),
    Readable(UtpConnId),
    Writable(UtpConnId),
    Closed(UtpConnId),
    Error(UtpConnId, UtpError),
}

/// Sans-I/O single-actor uTP multiplexer contract.
pub trait UtpMux: Send {
    fn connect(&mut self, remote: SocketAddr, now_us: u64) -> Result<UtpConnId, UtpError>;

    fn on_udp_packet(
        &mut self,
        from: SocketAddr,
        packet: &[u8],
        now_us: u64,
    ) -> Result<Vec<UtpPollEvent>, UtpError>;

    fn on_tick(&mut self, now_us: u64) -> Vec<UtpPollEvent>;

    fn poll_outbound(&mut self) -> Option<OutboundDatagram>;

    fn send(&mut self, id: UtpConnId, data: &[u8], now_us: u64) -> Result<usize, UtpError>;

    fn recv(&mut self, id: UtpConnId, out: &mut [u8]) -> Result<usize, UtpError>;

    fn close(&mut self, id: UtpConnId, now_us: u64) -> Result<(), UtpError>;

    fn metrics(&self, id: UtpConnId) -> Option<UtpMetrics>;
}
