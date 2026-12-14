//! Capability-gated `NetworkCompartment`, VPN kill-switch, bound DoH/DoT DNS,
//! and SOCKS5 TCP/UDP transport boundary (`bt-net`).
//!
//! `bt-net` is the **sole** crate in the workspace permitted to use OS/Tokio
//! sockets (`crates/bt-net/clippy.toml`). Provides `NetworkCompartment`,
//! `NetTransport`, `DnsResolver`, OS socket/interface binding, kill-switch
//! route monitoring, DoH/DoT resolvers, SOCKS5, TLS, pooled HTTP transport,
//! and the `bt-sim` deterministic simulation transport.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

pub mod compartment;
pub mod dns;
pub mod http;
pub mod privacy;
pub mod sim_transport;
pub mod socks5;
pub mod ssrf;
pub mod tls;

#[cfg(test)]
mod tests;

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use bt_sim::BoxFuture;
pub use bt_sys::InterfaceIndex;
use thiserror::Error;

pub use compartment::{
    CompartmentDnsResolver, DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_DNS_TIMEOUT_MS,
    ExternalIpConsistencyReport, InterfaceProvider, MAX_PASSIVE_EXTERNAL_IP_VOTES_PER_FAMILY,
    MockInterfaceProvider, NetworkCompartment, NetworkCompartmentConfig, OsInterfaceProvider,
    PASSIVE_EXTERNAL_IP_QUORUM, PASSIVE_EXTERNAL_IP_TTL_MS, PassiveExternalIpAssessment,
    PassiveExternalIpVoter, detect_ipv6_leak_risk, listen_explicit_lan_tcp,
    probe_os_loopback_udp_bind, validate_explicit_lan_bind_addr, verify_external_ip_consistency,
    vpn_exit_ips_for_policy,
};
pub use dns::{
    DNS_CLASS_IN, DNS_TYPE_A, DNS_TYPE_AAAA, DohEndpoint, DotEndpoint, MAX_DNS_MESSAGE_BYTES,
    MAX_DNS_POINTER_JUMPS, decode_dns_response, decode_dns_response_for_query, encode_dns_query,
    parse_doh_endpoint, parse_dot_endpoint, qtypes_for_family, random_dns_tx_id,
    target_as_literal_socket_addr, try_resolve_ip_literal,
};
pub use http::{
    CompartmentHttpClient, DEFAULT_MAX_HTTP_BODY_BYTES, DEFAULT_MAX_REDIRECTS, HttpMethod,
    HttpRequest, HttpResponse,
};
pub use privacy::{
    Bep10PrivacyFields, DISKRETE_BEP10_CLIENT_VERSION, DISKRETE_DHT_VERSION,
    DISKRETE_PEER_ID_PREFIX, DISKRETE_USER_AGENT, PrivacyPolicy, TrackerAnnouncePrivacy,
    apply_privacy_http_headers, build_tracker_announce_privacy,
    build_tracker_announce_privacy_with_iface, compartment_hides_local_ip,
    compartment_identity_tag, effective_listen_port, effective_user_agent, generate_peer_id,
    generate_peer_id_for_torrent, resolve_non_compact_tracker_peer, scrub_bep10_fields,
    try_generate_peer_id_os,
};
pub use sim_transport::{SimDnsResolver, SimNetHarness, SimNetTransport};
pub use socks5::{
    MAX_SOCKS5_RETRY_BACKOFF_MS, MIN_SOCKS5_RETRY_BACKOFF_MS, PrefixedTransportStream,
    ProxyUdpSessionKey, Socks5RetryBackoff, Socks5UdpPacket, Socks5UdpRelay,
    decode_socks5_udp_datagram, encode_socks5_addr, encode_socks5_udp_datagram,
    http_connect_handshake, read_socks5_reply, read_socks5_reply_with_options,
    socks5_handshake_connect, socks5_handshake_udp_associate,
    socks5_handshake_udp_associate_with_options, socks5_negotiate_auth,
};
pub use ssrf::{HttpSsrfPolicy, SsrfIpClass, classify_ssrf_ip};
pub use tls::{
    RustlsServerStream, RustlsTransportStream, StrictTlsConfig, build_tls_server_config,
    build_tls_server_config_with_resolver, certified_key_from_der, extract_cert_spki_bytes,
    extract_cert_spki_sha256, parse_tls_server_name,
};

/// Address-family enforcement policy for a `NetworkCompartment`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressFamilyPolicy {
    AutoFromInterface,
    Ipv4Only,
    Ipv6Only,
}

/// DNS resolution transport bound to the active `NetworkCompartment`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsPolicy {
    BoundDoH { endpoints: Vec<String> },
    BoundDoT { endpoints: Vec<String> },
    InterfaceDnsOnly,
    ProxyRemoteOnly,
}

/// Supported proxy protocol backends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyKind {
    Socks5,
    HttpConnect,
}

/// Proxy credentials with redacted `Debug` formatting so secrets never leak.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyAuth {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for ProxyAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyAuth")
            .field("username", &self.username)
            .field("password", &"<REDACTED>")
            .finish()
    }
}

/// UDP transport behavior under a `Proxy` compartment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyUdpMode {
    Disabled,
    Socks5UdpAssociate,
}

/// Fail-closed privacy and routing policy for a `NetworkCompartment`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompartmentPolicy {
    VpnInterface {
        if_name: String,
        address_family: AddressFamilyPolicy,
        strict_kill_switch: bool,
        suppress_v6_if_v4_only: bool,
        dns_policy: DnsPolicy,
    },
    Proxy {
        kind: ProxyKind,
        host: String,
        port: u16,
        auth: Option<ProxyAuth>,
        proxy_hostnames: bool,
        udp_mode: ProxyUdpMode,
        bind_interface: Option<String>,
    },
    I2pSam {
        sam_endpoint: SocketAddr,
    },
    Clearnet {
        dns_policy: DnsPolicy,
    },
    /// Fail-closed first-run standby before a route is configured; rejects all connects,
    /// binds, listeners, and DNS lookups until the user chooses a network route.
    Unconfigured,
}

/// Remote destination passed to `NetTransport` without forcing premature local DNS.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TargetEndpoint {
    SocketAddr(SocketAddr),
    HostPort { host: String, port: u16 },
}

/// DNS resolver errors bound to `NetworkCompartment`.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum DnsError {
    #[error("ambient DNS lookup blocked by compartment policy: {0}")]
    LeakBlockedByPolicy(String),
    #[error("network compartment is closed")]
    CompartmentClosed,
    #[error("DNS query timed out")]
    Timeout,
    #[error("upstream DNS resolver error: {0}")]
    UpstreamError(String),
    #[error("no DNS address records found")]
    NoRecords,
}

/// Errors emitted by `NetTransport`, sockets, listeners, and compartment guards.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum NetError {
    #[error("network compartment closed: {reason}")]
    CompartmentClosed { reason: String },
    #[error("VPN kill-switch engaged for interface {interface}")]
    KillSwitchEngaged { interface: String },
    #[error("address family suppressed by compartment policy: {family}")]
    AddressFamilySuppressed { family: &'static str },
    #[error("DNS error: {0}")]
    Dns(#[from] DnsError),
    #[error("proxy authentication failed")]
    ProxyAuthFailed,
    #[error("proxy unreachable: {0}")]
    ProxyUnreachable(String),
    #[error("operation rejected by compartment policy: {0}")]
    PolicyRejected(String),
    #[error("network operation timed out")]
    TimedOut,
    #[error("connection reset by peer")]
    ConnectionReset,
    #[error("broken pipe")]
    BrokenPipe,
    #[error("operation would block")]
    WouldBlock,
    #[error("invalid endpoint: {0}")]
    InvalidEndpoint(String),
    #[error("I/O error ({kind:?}): {message}")]
    Io {
        kind: std::io::ErrorKind,
        message: String,
    },
}

/// Async read half of a split [`TransportStream`].
pub trait TransportReadHalf: Send + Sync {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<usize, NetError>>;
}

/// Async write half of a split [`TransportStream`].
pub trait TransportWriteHalf: Send + Sync {
    fn write<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, Result<usize, NetError>>;
    fn flush(&mut self) -> BoxFuture<'_, Result<(), NetError>>;
    fn shutdown(&mut self) -> BoxFuture<'_, Result<(), NetError>>;
}

/// Helper trait allowing a default `TransportStream::into_split` implementation to return
/// `Err(self)` as `Box<dyn TransportStream>` while keeping `into_split` object-safe.
#[doc(hidden)]
pub trait IntoBoxedTransportStream {
    fn into_boxed_transport_stream(self: Box<Self>) -> Box<dyn TransportStream>;
}

impl<T: TransportStream + 'static> IntoBoxedTransportStream for T {
    fn into_boxed_transport_stream(self: Box<Self>) -> Box<dyn TransportStream> {
        self
    }
}

/// Async stream socket abstraction produced exclusively by `NetTransport`.
pub trait TransportStream: Send + Sync + IntoBoxedTransportStream {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<usize, NetError>>;
    fn write<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, Result<usize, NetError>>;
    fn flush(&mut self) -> BoxFuture<'_, Result<(), NetError>>;
    fn shutdown(&mut self) -> BoxFuture<'_, Result<(), NetError>>;
    fn local_addr(&self) -> Result<SocketAddr, NetError>;
    fn peer_addr(&self) -> Result<SocketAddr, NetError>;

    /// Re-verifies that the underlying socket still holds its compartment
    /// interface binding in the kernel before a pooled stream is reused.
    fn verify_binding(&self) -> Result<(), NetError> {
        Ok(())
    }

    /// Splits this stream into independent read and write halves for concurrent full-duplex I/O.
    ///
    /// Streams that do not support splitting return `Err(self)` untouched.
    #[allow(clippy::type_complexity)]
    fn into_split(
        self: Box<Self>,
    ) -> Result<(Box<dyn TransportReadHalf>, Box<dyn TransportWriteHalf>), Box<dyn TransportStream>>
    {
        Err(self.into_boxed_transport_stream())
    }
}

/// Accepted inbound stream paired with the remote peer's socket address.
pub type AcceptedStream = (Box<dyn TransportStream>, SocketAddr);

/// Async inbound TCP listener abstraction produced exclusively by `NetTransport`.
pub trait TransportListener: Send + Sync {
    fn accept(&mut self) -> BoxFuture<'_, Result<AcceptedStream, NetError>>;
    fn local_addr(&self) -> Result<SocketAddr, NetError>;
}

/// Async datagram socket abstraction produced exclusively by `NetTransport`.
pub trait TransportDatagram: Send + Sync {
    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        target: &'a TargetEndpoint,
    ) -> BoxFuture<'a, Result<usize, NetError>>;
    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, Result<(usize, SocketAddr), NetError>>;
    fn local_addr(&self) -> Result<SocketAddr, NetError>;
}

/// Bound DoH / DoT / interface-scoped DNS resolver contract.
pub trait DnsResolver: Send + Sync {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        family: AddressFamilyPolicy,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, DnsError>>;
}

/// Capability-enforced async transport factory replacing all ambient OS networking.
pub trait NetTransport: Send + Sync {
    fn policy(&self) -> &CompartmentPolicy;
    fn is_compartment_ready(&self) -> bool;
    fn connect_tcp(
        &self,
        target: TargetEndpoint,
    ) -> BoxFuture<'_, Result<Box<dyn TransportStream>, NetError>>;
    fn listen_tcp(
        &self,
        bind_port: u16,
    ) -> BoxFuture<'_, Result<Box<dyn TransportListener>, NetError>>;
    fn bind_udp(
        &self,
        bind_port: u16,
    ) -> BoxFuture<'_, Result<Box<dyn TransportDatagram>, NetError>>;
    fn dns(&self) -> &dyn DnsResolver;
    /// Drops any pooled persistent DNS TLS streams held by this transport.
    fn clear_dns_pool(&self) {}
    /// Subscribes to monotonic compartment-epoch updates on route/kill-switch/close transitions.
    fn subscribe_compartment_epoch(&self) -> Option<tokio::sync::watch::Receiver<u64>> {
        None
    }
}
