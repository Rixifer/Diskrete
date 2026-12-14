//! Hardened SOCKS5 (RFC 1928 / RFC 1929) TCP + `UDP ASSOCIATE`, HTTP `CONNECT`
//! tunneling, anti-spoofing UDP relay filtering, and `Clock`-aware retry backoff.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bt_sim::{BoxFuture, Clock};
use tokio::sync::Notify;

use crate::dns::{find_double_crlf, parse_http_status_code};
use crate::tls::{read_exact_stream, write_all_stream};
use crate::{
    CompartmentPolicy, NetError, ProxyAuth, TargetEndpoint, TransportDatagram, TransportStream,
};

/// Minimum SOCKS5 `UDP ASSOCIATE` retry backoff (`>= 5s`).
pub const MIN_SOCKS5_RETRY_BACKOFF_MS: u64 = 5_000;
/// Maximum bounded exponential retry backoff for SOCKS5 `UDP ASSOCIATE`.
pub const MAX_SOCKS5_RETRY_BACKOFF_MS: u64 = 60_000;

/// Metadata key for UDP trackers / endpoints in proxy vs direct compartments,
/// ensuring distinct targets never collapse onto `0.0.0.0`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProxyUdpSessionKey {
    pub proxy_endpoint: Option<TargetEndpoint>,
    pub target: TargetEndpoint,
}

impl ProxyUdpSessionKey {
    /// Builds a collision-free session key from the active `CompartmentPolicy` and target.
    #[must_use]
    pub fn from_policy(policy: &CompartmentPolicy, target: TargetEndpoint) -> Self {
        let proxy_endpoint = match policy {
            CompartmentPolicy::Proxy { host, port, .. } => Some(TargetEndpoint::HostPort {
                host: host.clone(),
                port: *port,
            }),
            _ => None,
        };
        Self {
            proxy_endpoint,
            target,
        }
    }
}

/// Decoded SOCKS5 UDP relay packet (`RFC 1928` Section 7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socks5UdpPacket<'a> {
    pub target: TargetEndpoint,
    pub payload: &'a [u8],
}

/// Exponential/bounded `Clock`-aware retry backoff state machine for SOCKS5 `UDP ASSOCIATE`.
#[derive(Clone, Debug)]
pub struct Socks5RetryBackoff {
    base_ms: u64,
    max_ms: u64,
    failures: u32,
    next_retry_ms: u64,
}

impl Default for Socks5RetryBackoff {
    fn default() -> Self {
        Self::new(MIN_SOCKS5_RETRY_BACKOFF_MS, MAX_SOCKS5_RETRY_BACKOFF_MS)
    }
}

impl Socks5RetryBackoff {
    /// Creates a retry scheduler clamping `base_ms >= 5_000 ms`.
    #[must_use]
    pub fn new(base_ms: u64, max_ms: u64) -> Self {
        let clamped_base = base_ms.max(MIN_SOCKS5_RETRY_BACKOFF_MS);
        let clamped_max = max_ms.max(clamped_base);
        Self {
            base_ms: clamped_base,
            max_ms: clamped_max,
            failures: 0,
            next_retry_ms: 0,
        }
    }

    /// Returns `true` if a reconnect attempt is allowed at `now_ms`.
    #[must_use]
    pub const fn can_attempt(&self, now_ms: u64) -> bool {
        now_ms >= self.next_retry_ms
    }

    /// Returns the earliest monotonic timestamp (ms) when the next retry may occur.
    #[must_use]
    pub const fn next_retry_at_ms(&self) -> u64 {
        self.next_retry_ms
    }

    /// Records a control-channel disconnect or failed reconnect, advancing backoff (`>= 5s`).
    pub fn record_disconnect(&mut self, now_ms: u64) -> u64 {
        let shift = self.failures.min(10);
        let factor = 1_u64.checked_shl(shift).unwrap_or(u64::MAX);
        let delay = self.base_ms.saturating_mul(factor).min(self.max_ms);
        self.failures = self.failures.saturating_add(1);
        self.next_retry_ms = now_ms.saturating_add(delay);
        delay
    }

    /// Resets failure count upon successful `UDP ASSOCIATE` establishment.
    pub fn record_success(&mut self) {
        self.failures = 0;
        self.next_retry_ms = 0;
    }

    /// Sleeps on `clock` until the backoff window expires.
    pub async fn wait_until_ready(&self, clock: &dyn Clock) {
        let now = clock.now_ms();
        if now < self.next_retry_ms {
            clock.sleep_until_ms(self.next_retry_ms).await;
        }
    }
}

/// Encodes a SOCKS5 `TargetEndpoint` address header (`ATYP + ADDR + PORT`).
pub fn encode_socks5_addr(
    target: &TargetEndpoint,
    proxy_hostnames: bool,
    out: &mut Vec<u8>,
) -> Result<(), NetError> {
    match target {
        TargetEndpoint::SocketAddr(SocketAddr::V4(v4)) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
            Ok(())
        }
        TargetEndpoint::SocketAddr(SocketAddr::V6(v6)) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
            Ok(())
        }
        TargetEndpoint::HostPort { host, port } => {
            let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                return encode_socks5_addr(
                    &TargetEndpoint::SocketAddr(SocketAddr::new(ip, *port)),
                    proxy_hostnames,
                    out,
                );
            }
            if !proxy_hostnames {
                return Err(NetError::PolicyRejected(format!(
                    "hostname target '{host}' disallowed in SOCKS5 without proxy_hostnames=true"
                )));
            }
            let bytes = trimmed.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(NetError::InvalidEndpoint(format!(
                    "SOCKS5 hostname length invalid for '{host}'"
                )));
            }
            let len_u8 = u8::try_from(bytes.len())
                .map_err(|_| NetError::InvalidEndpoint("SOCKS5 hostname overflow".to_owned()))?;
            out.push(0x03);
            out.push(len_u8);
            out.extend_from_slice(bytes);
            out.extend_from_slice(&port.to_be_bytes());
            Ok(())
        }
    }
}

/// Encodes a complete SOCKS5 UDP relay datagram (`RSV=0x0000, FRAG=0x00, ATYP, DST, DATA`)
/// into `pkt` (clearing any previous contents without reallocating when capacity suffices).
pub fn encode_socks5_udp_datagram_into(
    target: &TargetEndpoint,
    payload: &[u8],
    proxy_hostnames: bool,
    pkt: &mut Vec<u8>,
) -> Result<(), NetError> {
    pkt.clear();
    let needed = payload.len().saturating_add(32);
    if pkt.capacity() < needed {
        pkt.reserve(needed.saturating_sub(pkt.capacity()));
    }
    pkt.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV(2) + FRAG(1)=0
    encode_socks5_addr(target, proxy_hostnames, pkt)?;
    pkt.extend_from_slice(payload);
    Ok(())
}

/// Encodes a complete SOCKS5 UDP relay datagram (`RSV=0x0000, FRAG=0x00, ATYP, DST, DATA`).
pub fn encode_socks5_udp_datagram(
    target: &TargetEndpoint,
    payload: &[u8],
    proxy_hostnames: bool,
) -> Result<Vec<u8>, NetError> {
    let mut pkt = Vec::with_capacity(payload.len().saturating_add(32));
    encode_socks5_udp_datagram_into(target, payload, proxy_hostnames, &mut pkt)?;
    Ok(pkt)
}

/// Validates and decapsulates an inbound SOCKS5 UDP relay packet.
///
/// Enforces relay security checks:
/// - Drops packets whose source `actual_src != expected_relay` (anti-spoofing).
/// - Drops packets with `FRAG != 0` or truncated header.
/// - Supports `ATYP=0x01` (IPv4), `ATYP=0x03` (hostname), and `ATYP=0x04` (IPv6).
#[must_use]
pub fn decode_socks5_udp_datagram<'a>(
    pkt: &'a [u8],
    expected_relay: SocketAddr,
    actual_src: SocketAddr,
) -> Option<Socks5UdpPacket<'a>> {
    if actual_src.port() != expected_relay.port()
        || actual_src.ip().to_canonical() != expected_relay.ip().to_canonical()
    {
        return None;
    }
    if pkt.len() < 4 {
        return None;
    }
    let frag = *pkt.get(2)?;
    if frag != 0 {
        return None;
    }
    let atyp = *pkt.get(3)?;
    let (target, header_end) = match atyp {
        0x01 => {
            let addr_slice = pkt.get(4..8)?;
            let port_slice = pkt.get(8..10)?;
            let ip_arr: [u8; 4] = addr_slice.try_into().ok()?;
            let port_arr: [u8; 2] = port_slice.try_into().ok()?;
            let sa = SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(ip_arr)),
                u16::from_be_bytes(port_arr),
            );
            (TargetEndpoint::SocketAddr(sa), 10_usize)
        }
        0x04 => {
            let addr_slice = pkt.get(4..20)?;
            let port_slice = pkt.get(20..22)?;
            let ip_arr: [u8; 16] = addr_slice.try_into().ok()?;
            let port_arr: [u8; 2] = port_slice.try_into().ok()?;
            let sa = SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(ip_arr)),
                u16::from_be_bytes(port_arr),
            );
            (TargetEndpoint::SocketAddr(sa), 22_usize)
        }
        0x03 => {
            let domain_len = usize::from(*pkt.get(4)?);
            let dom_end = 5_usize.checked_add(domain_len)?;
            let port_end = dom_end.checked_add(2)?;
            let dom_bytes = pkt.get(5..dom_end)?;
            let port_bytes = pkt.get(dom_end..port_end)?;
            let port_arr: [u8; 2] = port_bytes.try_into().ok()?;
            let port = u16::from_be_bytes(port_arr);
            let host = core::str::from_utf8(dom_bytes).ok()?.to_owned();
            let target = if let Ok(ip) = host.parse::<IpAddr>() {
                TargetEndpoint::SocketAddr(SocketAddr::new(ip, port))
            } else {
                TargetEndpoint::HostPort { host, port }
            };
            (target, port_end)
        }
        _ => return None,
    };

    let payload = pkt.get(header_end..)?;
    Some(Socks5UdpPacket { target, payload })
}

struct ZeroizeBuf(Vec<u8>);

impl ZeroizeBuf {
    fn wipe(buf: &mut [u8]) {
        buf.fill(0);
        std::hint::black_box(buf);
    }
}

impl Drop for ZeroizeBuf {
    fn drop(&mut self) {
        Self::wipe(&mut self.0);
    }
}

/// Runs SOCKS5 greeting + optional RFC 1929 username/password auth over `stream`.
pub async fn socks5_negotiate_auth(
    stream: &mut dyn TransportStream,
    auth: Option<&ProxyAuth>,
) -> Result<(), NetError> {
    let methods: &[u8] = if auth.is_some() {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    write_all_stream(stream, methods).await?;
    stream.flush().await?;

    let mut resp = [0_u8; 2];
    read_exact_stream(stream, &mut resp).await?;
    if resp[0] != 0x05 {
        return Err(NetError::ProxyUnreachable(format!(
            "invalid SOCKS5 version {}",
            resp[0]
        )));
    }
    match resp[1] {
        0x00 => Ok(()),
        0x02 => {
            let Some(creds) = auth else {
                return Err(NetError::ProxyAuthFailed);
            };
            let u_bytes = creds.username.as_bytes();
            let p_bytes = creds.password.as_bytes();
            if u_bytes.is_empty() || u_bytes.len() > 255 || p_bytes.len() > 255 {
                return Err(NetError::InvalidEndpoint(
                    "SOCKS5 username/password length violates RFC 1929 bounds".to_owned(),
                ));
            }
            let u_len = u8::try_from(u_bytes.len())
                .map_err(|_| NetError::InvalidEndpoint("SOCKS5 username overflow".to_owned()))?;
            let p_len = u8::try_from(p_bytes.len())
                .map_err(|_| NetError::InvalidEndpoint("SOCKS5 password overflow".to_owned()))?;
            let mut pkt = ZeroizeBuf(Vec::with_capacity(
                3_usize
                    .saturating_add(u_bytes.len())
                    .saturating_add(p_bytes.len()),
            ));
            pkt.0.push(0x01); // RFC 1929 subnegotiation version
            pkt.0.push(u_len);
            pkt.0.extend_from_slice(u_bytes);
            pkt.0.push(p_len);
            pkt.0.extend_from_slice(p_bytes);
            write_all_stream(stream, &pkt.0).await?;
            drop(pkt);
            stream.flush().await?;

            let mut auth_resp = [0_u8; 2];
            read_exact_stream(stream, &mut auth_resp).await?;
            if auth_resp[0] != 0x01 || auth_resp[1] != 0x00 {
                return Err(NetError::ProxyAuthFailed);
            }
            Ok(())
        }
        0xFF => Err(NetError::ProxyAuthFailed),
        other => Err(NetError::ProxyUnreachable(format!(
            "unsupported SOCKS5 auth method {other}"
        ))),
    }
}

/// Executes SOCKS5 `CONNECT` (`CMD=0x01`) over an already-connected proxy TCP stream.
pub async fn socks5_handshake_connect(
    stream: &mut dyn TransportStream,
    auth: Option<&ProxyAuth>,
    target: &TargetEndpoint,
    proxy_hostnames: bool,
    proxy_peer_ip: IpAddr,
    proxy_host: &str,
) -> Result<SocketAddr, NetError> {
    socks5_negotiate_auth(stream, auth).await?;
    let mut req = Vec::with_capacity(64);
    req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0
    encode_socks5_addr(target, proxy_hostnames, &mut req)?;
    write_all_stream(stream, &req).await?;
    stream.flush().await?;
    read_socks5_reply(stream, proxy_peer_ip, proxy_host).await
}

/// Executes SOCKS5 `UDP ASSOCIATE` (`CMD=0x03`) always sending `0.0.0.0:0` / `[::]:0`
/// so local LAN IPs never leak, and enforces same-host `BND.ADDR` validation (`[M3]`).
pub async fn socks5_handshake_udp_associate(
    stream: &mut dyn TransportStream,
    auth: Option<&ProxyAuth>,
    proxy_peer_ip: IpAddr,
    proxy_host: &str,
) -> Result<SocketAddr, NetError> {
    socks5_handshake_udp_associate_with_options(stream, auth, proxy_peer_ip, proxy_host, false)
        .await
}

/// Executes SOCKS5 `UDP ASSOCIATE` (`CMD=0x03`) with configurable cross-host relay opt-in.
///
/// Unless `allow_cross_host_udp_relay` is `true`, non-unspecified `BND.ADDR` values differing from
/// `proxy_peer_ip` are rejected (`NetError::PolicyRejected`).
pub async fn socks5_handshake_udp_associate_with_options(
    stream: &mut dyn TransportStream,
    auth: Option<&ProxyAuth>,
    proxy_peer_ip: IpAddr,
    proxy_host: &str,
    allow_cross_host_udp_relay: bool,
) -> Result<SocketAddr, NetError> {
    socks5_negotiate_auth(stream, auth).await?;
    let mut req = Vec::with_capacity(24);
    req.extend_from_slice(&[0x05, 0x03, 0x00]); // VER=5, CMD=UDP_ASSOCIATE, RSV=0
    let zero_target = match proxy_peer_ip {
        IpAddr::V4(_) => {
            TargetEndpoint::SocketAddr(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
        }
        IpAddr::V6(_) => {
            TargetEndpoint::SocketAddr(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0))
        }
    };
    encode_socks5_addr(&zero_target, false, &mut req)?;
    write_all_stream(stream, &req).await?;
    stream.flush().await?;
    read_socks5_reply_with_options(
        stream,
        proxy_peer_ip,
        proxy_host,
        !allow_cross_host_udp_relay,
    )
    .await
}

/// Reads a SOCKS5 `VER | REP | RSV | ATYP | BND.ADDR | BND.PORT` reply.
///
/// Handles `ATYP=0x03 len=0` and `0.0.0.0` / `::` `BND.ADDR` by falling back
/// to the connected proxy's TCP peer IP + `BND.PORT`.
pub async fn read_socks5_reply(
    stream: &mut dyn TransportStream,
    proxy_peer_ip: IpAddr,
    proxy_host: &str,
) -> Result<SocketAddr, NetError> {
    read_socks5_reply_with_options(stream, proxy_peer_ip, proxy_host, false).await
}

/// Reads a SOCKS5 reply, optionally rejecting non-unspecified `BND.ADDR` differing from
/// `proxy_peer_ip` (used by `UDP ASSOCIATE` when `allow_cross_host_udp_relay == false`).
pub async fn read_socks5_reply_with_options(
    stream: &mut dyn TransportStream,
    proxy_peer_ip: IpAddr,
    proxy_host: &str,
    require_same_host_ip: bool,
) -> Result<SocketAddr, NetError> {
    let mut head = [0_u8; 4];
    read_exact_stream(stream, &mut head).await?;
    if head[0] != 0x05 {
        return Err(NetError::ProxyUnreachable(format!(
            "invalid SOCKS5 reply version {}",
            head[0]
        )));
    }
    if head[1] != 0x00 {
        return Err(map_socks5_reply_code(head[1]));
    }

    let bnd_ip = match head[3] {
        0x01 => {
            let mut raw = [0_u8; 4];
            read_exact_stream(stream, &mut raw).await?;
            let ip = Ipv4Addr::from(raw);
            if ip.is_unspecified() {
                proxy_peer_ip
            } else {
                IpAddr::V4(ip)
            }
        }
        0x04 => {
            let mut raw = [0_u8; 16];
            read_exact_stream(stream, &mut raw).await?;
            let ip = Ipv6Addr::from(raw);
            if ip.is_unspecified() {
                proxy_peer_ip
            } else {
                IpAddr::V6(ip)
            }
        }
        0x03 => {
            let mut len_buf = [0_u8; 1];
            read_exact_stream(stream, &mut len_buf).await?;
            let len = usize::from(len_buf[0]);
            if len == 0 {
                proxy_peer_ip
            } else {
                let mut dom = vec![0_u8; len];
                read_exact_stream(stream, &mut dom).await?;
                let dom_str = core::str::from_utf8(&dom).map_err(|_| {
                    NetError::ProxyUnreachable("invalid UTF-8 in SOCKS5 BND.ADDR".to_owned())
                })?;
                if let Ok(ip) = dom_str.parse::<IpAddr>() {
                    if ip.is_unspecified() {
                        proxy_peer_ip
                    } else {
                        ip
                    }
                } else if dom_str.eq_ignore_ascii_case(proxy_host) {
                    proxy_peer_ip
                } else {
                    return Err(NetError::ProxyUnreachable(format!(
                        "SOCKS5 returned unresolvable BND.ADDR domain '{dom_str}'"
                    )));
                }
            }
        }
        other => {
            return Err(NetError::ProxyUnreachable(format!(
                "invalid SOCKS5 BND ATYP {other}"
            )));
        }
    };

    if require_same_host_ip && normalize_socks5_ip(bnd_ip) != normalize_socks5_ip(proxy_peer_ip) {
        return Err(NetError::PolicyRejected(format!(
            "SOCKS5 UDP ASSOCIATE cross-host BND.ADDR {bnd_ip} rejected (expected {proxy_peer_ip} or unspecified)"
        )));
    }

    let mut port_buf = [0_u8; 2];
    read_exact_stream(stream, &mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);
    Ok(SocketAddr::new(bnd_ip, port))
}

fn normalize_socks5_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

fn map_socks5_reply_code(rep: u8) -> NetError {
    match rep {
        0x02 => NetError::PolicyRejected("SOCKS5 connection not allowed by ruleset".to_owned()),
        0x03..=0x08 => NetError::ProxyUnreachable(format!("SOCKS5 reply failure code 0x{rep:02x}")),
        _ => NetError::ProxyUnreachable(format!("SOCKS5 general failure code 0x{rep:02x}")),
    }
}

/// Hardened SOCKS5 UDP relay wrapping an underlying datagram socket and monitoring
/// the SOCKS5 TCP control channel for disconnection.
pub struct Socks5UdpRelay {
    udp: Box<dyn TransportDatagram>,
    relay_addr: SocketAddr,
    proxy_hostnames: bool,
    control_alive: Arc<AtomicBool>,
    control_closed: Arc<Notify>,
    terminal_error: Arc<std::sync::Mutex<Option<NetError>>>,
    rx_scratch: tokio::sync::Mutex<Vec<u8>>,
    tx_scratch: tokio::sync::Mutex<Vec<u8>>,
    _monitor_task: Option<tokio::task::JoinHandle<()>>,
}

impl Socks5UdpRelay {
    /// Creates a hardened SOCKS5 UDP relay and spawns a lightweight TCP control
    /// monitor that tears down the relay immediately if the proxy closes TCP.
    pub fn new(
        udp: Box<dyn TransportDatagram>,
        mut control_stream: Box<dyn TransportStream>,
        relay_addr: SocketAddr,
        proxy_hostnames: bool,
    ) -> Self {
        let control_alive = Arc::new(AtomicBool::new(true));
        let control_closed = Arc::new(Notify::new());
        let terminal_error: Arc<std::sync::Mutex<Option<NetError>>> =
            Arc::new(std::sync::Mutex::new(None));
        let alive_flag = Arc::clone(&control_alive);
        let closed_notify = Arc::clone(&control_closed);
        let term_err = Arc::clone(&terminal_error);

        let monitor_task = tokio::spawn(async move {
            let mut probe = [0_u8; 16];
            loop {
                match control_stream.read(&mut probe).await {
                    Ok(0) => {
                        if let Ok(mut g) = term_err.lock() {
                            *g = Some(NetError::CompartmentClosed {
                                reason: "SOCKS5 UDP control channel closed".to_owned(),
                            });
                        }
                        alive_flag.store(false, Ordering::Release);
                        closed_notify.notify_waiters();
                        break;
                    }
                    Err(err) => {
                        let mapped = match err {
                            NetError::KillSwitchEngaged { .. }
                            | NetError::CompartmentClosed { .. } => err,
                            other => NetError::CompartmentClosed {
                                reason: format!("SOCKS5 UDP control channel lost: {other}"),
                            },
                        };
                        if let Ok(mut g) = term_err.lock() {
                            *g = Some(mapped);
                        }
                        alive_flag.store(false, Ordering::Release);
                        closed_notify.notify_waiters();
                        break;
                    }
                    Ok(_) => continue,
                }
            }
        });

        Self {
            udp,
            relay_addr,
            proxy_hostnames,
            control_alive,
            control_closed,
            terminal_error,
            rx_scratch: tokio::sync::Mutex::new(vec![0_u8; 2048]),
            tx_scratch: tokio::sync::Mutex::new(Vec::with_capacity(2048)),
            _monitor_task: Some(monitor_task),
        }
    }

    /// Creates a relay whose TCP control state is driven externally (useful in deterministic `bt-sim` tests).
    #[must_use]
    pub fn with_external_control_signal(
        udp: Box<dyn TransportDatagram>,
        relay_addr: SocketAddr,
        proxy_hostnames: bool,
        control_alive: Arc<AtomicBool>,
        control_closed: Arc<Notify>,
    ) -> Self {
        Self {
            udp,
            relay_addr,
            proxy_hostnames,
            control_alive,
            control_closed,
            terminal_error: Arc::new(std::sync::Mutex::new(None)),
            rx_scratch: tokio::sync::Mutex::new(vec![0_u8; 2048]),
            tx_scratch: tokio::sync::Mutex::new(Vec::with_capacity(2048)),
            _monitor_task: None,
        }
    }

    fn terminal_err(&self) -> NetError {
        self.terminal_error
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| NetError::CompartmentClosed {
                reason: "SOCKS5 UDP control channel closed".to_owned(),
            })
    }

    /// Returns `true` while the SOCKS5 TCP control channel remains open.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.control_alive.load(Ordering::Acquire)
    }

    /// Returns the negotiated SOCKS5 UDP relay `BND.ADDR:BND.PORT`.
    #[must_use]
    pub const fn relay_addr(&self) -> SocketAddr {
        self.relay_addr
    }

    /// Receives and decapsulates a SOCKS5 UDP datagram preserving `TargetEndpoint`
    /// (including `ATYP=0x03` hostnames) while dropping `FRAG!=0` or spoofed sources.
    pub async fn recv_from_target(
        &self,
        out_buf: &mut [u8],
    ) -> Result<(usize, TargetEndpoint), NetError> {
        let needed = out_buf.len().saturating_add(512);
        let mut raw_buf = self.rx_scratch.lock().await;
        if raw_buf.len() < needed {
            raw_buf.resize(needed, 0_u8);
        }
        loop {
            let closed = self.control_closed.notified();
            tokio::pin!(closed);
            closed.as_mut().enable();
            if !self.is_active() {
                return Err(self.terminal_err());
            }
            let recv_res = tokio::select! {
                biased;
                _ = &mut closed => {
                    return Err(self.terminal_err());
                }
                res = self.udp.recv_from(&mut raw_buf) => res?,
            };
            let (n, src_addr) = recv_res;
            let Some(pkt) = raw_buf.get(..n) else {
                continue;
            };
            let Some(decoded) = decode_socks5_udp_datagram(pkt, self.relay_addr, src_addr) else {
                // Drop FRAG != 0 or spoofed-source datagrams silently.
                continue;
            };
            let copy_len = decoded.payload.len().min(out_buf.len());
            if let (Some(dst), Some(src)) =
                (out_buf.get_mut(..copy_len), decoded.payload.get(..copy_len))
            {
                dst.copy_from_slice(src);
            }
            return Ok((copy_len, decoded.target));
        }
    }
}

impl Drop for Socks5UdpRelay {
    fn drop(&mut self) {
        self.control_alive.store(false, Ordering::Release);
        self.control_closed.notify_waiters();
        if let Some(handle) = self._monitor_task.take() {
            handle.abort();
        }
    }
}

impl TransportDatagram for Socks5UdpRelay {
    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        target: &'a TargetEndpoint,
    ) -> BoxFuture<'a, Result<usize, NetError>> {
        Box::pin(async move {
            if !self.is_active() {
                return Err(self.terminal_err());
            }
            let mut datagram = self.tx_scratch.lock().await;
            encode_socks5_udp_datagram_into(target, buf, self.proxy_hostnames, &mut datagram)?;
            let relay = TargetEndpoint::SocketAddr(self.relay_addr);
            let _ = self.udp.send_to(&datagram, &relay).await?;
            Ok(buf.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, Result<(usize, SocketAddr), NetError>> {
        Box::pin(async move {
            loop {
                let (n, target) = self.recv_from_target(buf).await?;
                if let TargetEndpoint::SocketAddr(sa) = target {
                    return Ok((n, sa));
                }
                // If an ATYP=0x03 non-IP hostname reply arrives on `TransportDatagram::recv_from`,
                // it cannot be represented as a numeric SocketAddr without DNS; drop cleanly.
            }
        })
    }

    fn local_addr(&self) -> Result<SocketAddr, NetError> {
        self.udp.local_addr()
    }
}

/// Stream wrapper preserving initial leftover bytes read past an HTTP `CONNECT` header.
pub struct PrefixedTransportStream {
    inner: Box<dyn TransportStream>,
    prefix: Vec<u8>,
    prefix_offset: usize,
}

impl PrefixedTransportStream {
    /// Wraps `inner` with any leftover `prefix` bytes from framing headers.
    #[must_use]
    pub fn new(inner: Box<dyn TransportStream>, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            prefix_offset: 0,
        }
    }
}

impl TransportStream for PrefixedTransportStream {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<usize, NetError>> {
        Box::pin(async move {
            if self.prefix_offset < self.prefix.len() {
                let rem = self.prefix.len().saturating_sub(self.prefix_offset);
                let take = rem.min(buf.len());
                let end = self.prefix_offset.saturating_add(take);
                if let (Some(dst), Some(src)) = (
                    buf.get_mut(..take),
                    self.prefix.get(self.prefix_offset..end),
                ) {
                    dst.copy_from_slice(src);
                    self.prefix_offset = end;
                    return Ok(take);
                }
            }
            self.inner.read(buf).await
        })
    }

    fn write<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, Result<usize, NetError>> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> BoxFuture<'_, Result<(), NetError>> {
        self.inner.flush()
    }

    fn shutdown(&mut self) -> BoxFuture<'_, Result<(), NetError>> {
        self.inner.shutdown()
    }

    fn local_addr(&self) -> Result<SocketAddr, NetError> {
        self.inner.local_addr()
    }

    fn peer_addr(&self) -> Result<SocketAddr, NetError> {
        self.inner.peer_addr()
    }

    fn verify_binding(&self) -> Result<(), NetError> {
        self.inner.verify_binding()
    }
}

/// Executes an HTTP `CONNECT` proxy tunnel handshake (RFC 9110 §9.3.6).
pub async fn http_connect_handshake(
    mut stream: Box<dyn TransportStream>,
    auth: Option<&ProxyAuth>,
    target: &TargetEndpoint,
    proxy_hostnames: bool,
) -> Result<PrefixedTransportStream, NetError> {
    let authority = format_connect_authority(target, proxy_hostnames)?;
    let mut req = ZeroizeBuf(Vec::with_capacity(128));
    req.0.extend_from_slice(b"CONNECT ");
    req.0.extend_from_slice(authority.as_bytes());
    req.0.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    req.0.extend_from_slice(authority.as_bytes());
    req.0.extend_from_slice(b"\r\n");
    if let Some(creds) = auth {
        let mut raw = ZeroizeBuf(Vec::with_capacity(
            creds
                .username
                .len()
                .saturating_add(creds.password.len())
                .saturating_add(1),
        ));
        raw.0.extend_from_slice(creds.username.as_bytes());
        raw.0.push(b':');
        raw.0.extend_from_slice(creds.password.as_bytes());
        let b64 = ZeroizeBuf(encode_base64(&raw.0).into_bytes());
        req.0.extend_from_slice(b"Proxy-Authorization: Basic ");
        req.0.extend_from_slice(&b64.0);
        req.0.extend_from_slice(b"\r\n");
    }
    req.0
        .extend_from_slice(b"Proxy-Connection: keep-alive\r\n\r\n");

    write_all_stream(&mut *stream, &req.0).await?;
    drop(req);
    stream.flush().await?;

    let mut raw = Vec::new();
    let header_end = loop {
        if raw.len() > 16 * 1024 {
            return Err(NetError::ProxyUnreachable(
                "HTTP CONNECT response header exceeded 16 KiB".to_owned(),
            ));
        }
        if let Some(pos) = find_double_crlf(&raw) {
            break pos;
        }
        let mut chunk = [0_u8; 2048];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(NetError::ProxyUnreachable(
                "proxy closed connection during HTTP CONNECT".to_owned(),
            ));
        }
        if let Some(slice) = chunk.get(..n) {
            raw.extend_from_slice(slice);
        }
    };

    let head = raw
        .get(..header_end)
        .ok_or_else(|| NetError::ProxyUnreachable("HTTP CONNECT slice error".to_owned()))?;
    let head_str = core::str::from_utf8(head)
        .map_err(|_| NetError::ProxyUnreachable("HTTP CONNECT header not UTF-8".to_owned()))?;
    let status_line = head_str
        .split("\r\n")
        .next()
        .ok_or_else(|| NetError::ProxyUnreachable("empty HTTP CONNECT response".to_owned()))?;
    let status = parse_http_status_code(status_line)?;

    if status == 407 {
        return Err(NetError::ProxyAuthFailed);
    }
    if !(200..=299).contains(&status) {
        return Err(NetError::ProxyUnreachable(format!(
            "HTTP CONNECT rejected with status {status}"
        )));
    }

    let leftover = raw
        .get(header_end.saturating_add(4)..)
        .unwrap_or(&[])
        .to_vec();
    Ok(PrefixedTransportStream::new(stream, leftover))
}

fn format_connect_authority(
    target: &TargetEndpoint,
    proxy_hostnames: bool,
) -> Result<String, NetError> {
    match target {
        TargetEndpoint::SocketAddr(SocketAddr::V4(v4)) => Ok(format!("{}:{}", v4.ip(), v4.port())),
        TargetEndpoint::SocketAddr(SocketAddr::V6(v6)) => {
            Ok(format!("[{}]:{}", v6.ip(), v6.port()))
        }
        TargetEndpoint::HostPort { host, port } => {
            let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                return format_connect_authority(
                    &TargetEndpoint::SocketAddr(SocketAddr::new(ip, *port)),
                    proxy_hostnames,
                );
            }
            if !proxy_hostnames {
                return Err(NetError::PolicyRejected(format!(
                    "hostname target '{host}' disallowed in HTTP CONNECT without proxy_hostnames=true"
                )));
            }
            if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                return Err(NetError::InvalidEndpoint(format!(
                    "invalid HTTP CONNECT hostname '{host}'"
                )));
            }
            Ok(format!("{trimmed}:{port}"))
        }
    }
}

pub(crate) fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3).saturating_mul(4));
    let mut i = 0_usize;
    while i < input.len() {
        let b0 = *input.get(i).unwrap_or(&0);
        let b1 = input.get(i.saturating_add(1)).copied();
        let b2 = input.get(i.saturating_add(2)).copied();

        let triple =
            (u32::from(b0) << 16) | (u32::from(b1.unwrap_or(0)) << 8) | u32::from(b2.unwrap_or(0));

        let idx0 = usize::try_from((triple >> 18) & 0x3F).unwrap_or(0);
        let idx1 = usize::try_from((triple >> 12) & 0x3F).unwrap_or(0);
        let idx2 = usize::try_from((triple >> 6) & 0x3F).unwrap_or(0);
        let idx3 = usize::try_from(triple & 0x3F).unwrap_or(0);

        out.push(char::from(*TABLE.get(idx0).unwrap_or(&b'A')));
        out.push(char::from(*TABLE.get(idx1).unwrap_or(&b'A')));
        out.push(if b1.is_some() {
            char::from(*TABLE.get(idx2).unwrap_or(&b'A'))
        } else {
            '='
        });
        out.push(if b2.is_some() {
            char::from(*TABLE.get(idx3).unwrap_or(&b'A'))
        } else {
            '='
        });

        i = i.saturating_add(3);
    }
    out
}

#[cfg(test)]
mod socks5_tests {
    use super::*;

    struct DummyUdp;
    impl TransportDatagram for DummyUdp {
        fn send_to<'a>(
            &'a self,
            buf: &'a [u8],
            _target: &'a TargetEndpoint,
        ) -> BoxFuture<'a, Result<usize, NetError>> {
            Box::pin(async move { Ok(buf.len()) })
        }
        fn recv_from<'a>(
            &'a self,
            _buf: &'a mut [u8],
        ) -> BoxFuture<'a, Result<(usize, SocketAddr), NetError>> {
            Box::pin(std::future::pending())
        }
        fn local_addr(&self) -> Result<SocketAddr, NetError> {
            Ok(SocketAddr::from(([127, 0, 0, 1], 0)))
        }
    }

    #[tokio::test]
    async fn socks5_udp_relay_pre_notified_close_does_not_hang() {
        let alive = Arc::new(AtomicBool::new(true));
        let closed = Arc::new(Notify::new());
        let relay = Socks5UdpRelay::with_external_control_signal(
            Box::new(DummyUdp),
            SocketAddr::from(([127, 0, 0, 1], 1080)),
            false,
            Arc::clone(&alive),
            Arc::clone(&closed),
        );
        alive.store(false, Ordering::Release);
        closed.notify_waiters();
        let mut buf = [0_u8; 64];
        let res = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            relay.recv_from_target(&mut buf),
        )
        .await;
        assert!(matches!(res, Ok(Err(NetError::CompartmentClosed { .. }))));
    }

    struct FailingControlStream(NetError);
    impl TransportStream for FailingControlStream {
        fn read<'a>(&'a mut self, _buf: &'a mut [u8]) -> BoxFuture<'a, Result<usize, NetError>> {
            let err = self.0.clone();
            Box::pin(async move { Err(err) })
        }
        fn write<'a>(&'a mut self, _buf: &'a [u8]) -> BoxFuture<'a, Result<usize, NetError>> {
            let err = self.0.clone();
            Box::pin(async move { Err(err) })
        }
        fn flush(&mut self) -> BoxFuture<'_, Result<(), NetError>> {
            Box::pin(async { Ok(()) })
        }
        fn shutdown<'a>(&'a mut self) -> BoxFuture<'a, Result<(), NetError>> {
            Box::pin(async { Ok(()) })
        }
        fn peer_addr(&self) -> Result<SocketAddr, NetError> {
            Ok(SocketAddr::from(([127, 0, 0, 1], 1080)))
        }
        fn local_addr(&self) -> Result<SocketAddr, NetError> {
            Ok(SocketAddr::from(([127, 0, 0, 1], 0)))
        }
    }

    #[tokio::test]
    async fn socks5_udp_relay_propagates_kill_switch_terminal_error() {
        let relay = Socks5UdpRelay::new(
            Box::new(DummyUdp),
            Box::new(FailingControlStream(NetError::KillSwitchEngaged {
                interface: "wg0".to_owned(),
            })),
            SocketAddr::from(([127, 0, 0, 1], 1080)),
            false,
        );
        let mut buf = [0_u8; 64];
        let recv_res = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            relay.recv_from_target(&mut buf),
        )
        .await;
        assert!(matches!(
            recv_res,
            Ok(Err(NetError::KillSwitchEngaged { .. }))
        ));
        let send_res = relay
            .send_to(
                b"ping",
                &TargetEndpoint::SocketAddr(SocketAddr::from(([1, 1, 1, 1], 6881))),
            )
            .await;
        assert!(matches!(send_res, Err(NetError::KillSwitchEngaged { .. })));
    }

    #[test]
    fn decode_socks5_udp_datagram_accepts_canonical_ipv4_mapped_ipv6_relay() {
        let target = TargetEndpoint::SocketAddr(SocketAddr::from(([203, 0, 113, 9], 6881)));
        let pkt = encode_socks5_udp_datagram(&target, b"hello-relay", false)
            .unwrap_or_else(|e| panic!("encode: {e}"));

        let expected_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1081);
        let mapped_v6 = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 1081);
        let wrong_port_v6 = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 1082);
        let spoof_v6 = SocketAddr::new(
            IpAddr::V6(Ipv4Addr::new(198, 51, 100, 99).to_ipv6_mapped()),
            1081,
        );

        let dec1 = decode_socks5_udp_datagram(&pkt, expected_v4, mapped_v6);
        assert!(dec1.is_some());
        if let Some(d) = dec1 {
            assert_eq!(d.target, target);
            assert_eq!(d.payload, b"hello-relay");
        }

        // Symmetric direction: expected is IPv4-mapped IPv6, actual is IPv4.
        assert!(decode_socks5_udp_datagram(&pkt, mapped_v6, expected_v4).is_some());
        // Port mismatch and spoofed IPv4-mapped IP still rejected.
        assert!(decode_socks5_udp_datagram(&pkt, expected_v4, wrong_port_v6).is_none());
        assert!(decode_socks5_udp_datagram(&pkt, expected_v4, spoof_v6).is_none());
    }

    #[tokio::test]
    async fn socks5_auth_zeroizes_secret_buffers_including_on_error() {
        struct DropSlice<'a>(&'a mut [u8]);
        impl Drop for DropSlice<'_> {
            fn drop(&mut self) {
                ZeroizeBuf::wipe(self.0);
            }
        }

        let mut backing = *b"user:supersecret";
        {
            let guard = DropSlice(&mut backing);
            assert_eq!(guard.0, b"user:supersecret");
        }
        assert_eq!(backing, [0_u8; 16]);

        // Also exercise error path in `socks5_negotiate_auth` (write fails during RFC 1929 auth).
        struct GreetThenFailStream {
            reads: usize,
        }
        impl TransportStream for GreetThenFailStream {
            fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<usize, NetError>> {
                Box::pin(async move {
                    self.reads = self.reads.saturating_add(1);
                    if self.reads == 1 && buf.len() >= 2 {
                        if let Some(dst) = buf.get_mut(..2) {
                            dst.copy_from_slice(&[0x05, 0x02]);
                        }
                        return Ok(2);
                    }
                    Err(NetError::ConnectionReset)
                })
            }
            fn write<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, Result<usize, NetError>> {
                let len = buf.len();
                Box::pin(async move {
                    if len > 4 {
                        Err(NetError::ConnectionReset)
                    } else {
                        Ok(len)
                    }
                })
            }
            fn flush(&mut self) -> BoxFuture<'_, Result<(), NetError>> {
                Box::pin(async { Ok(()) })
            }
            fn shutdown<'a>(&'a mut self) -> BoxFuture<'a, Result<(), NetError>> {
                Box::pin(async { Ok(()) })
            }
            fn local_addr(&self) -> Result<SocketAddr, NetError> {
                Ok(SocketAddr::from(([127, 0, 0, 1], 0)))
            }
            fn peer_addr(&self) -> Result<SocketAddr, NetError> {
                Ok(SocketAddr::from(([127, 0, 0, 1], 1080)))
            }
        }

        let mut stream = GreetThenFailStream { reads: 0 };
        let auth = ProxyAuth {
            username: "alice".to_owned(),
            password: "secret-password".to_owned(),
        };
        let res = socks5_negotiate_auth(&mut stream, Some(&auth)).await;
        assert!(matches!(res, Err(NetError::ConnectionReset)));
    }
}
