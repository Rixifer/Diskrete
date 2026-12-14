//! Clearnet-only NAT traversal (PCP RFC 6887, NAT-PMP RFC 6886, UPnP IGD TCP+UDP)
//! and opt-in Local Service Discovery (BEP 14) routed strictly through `bt-net::NetTransport`.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bt_metainfo::InfoHashV1;
use bt_net::{
    CompartmentPolicy, NetError, NetTransport, TargetEndpoint, TransportDatagram, TransportStream,
};
use bt_sim::{Clock, DeterministicRng};
use bt_tracker::{TrackerScheme, check_no_idna_punycode, parse_tracker_url_basic};

use crate::CoreError;

/// Standard PCP / NAT-PMP gateway port (`5351`).
pub const NATPMP_PCP_PORT: u16 = 5351;
/// Standard UPnP SSDP multicast socket (`239.255.255.250:1900`).
pub const SSDP_MULTICAST_ADDR: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)), 1900);
/// Standard BEP 14 IPv4 LSD multicast endpoint (`239.192.152.143:6771`).
pub const LSD_MULTICAST_V4: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(239, 192, 152, 143)), 6771);
/// Standard BEP 14 IPv6 LSD multicast endpoint (`[ff15::efc0:988f]:6771`).
pub const LSD_MULTICAST_V6: SocketAddr = SocketAddr::new(
    IpAddr::V6(Ipv6Addr::new(0xff15, 0, 0, 0, 0, 0, 0xefc0, 0x988f)),
    6771,
);
/// Default bound (ms) applied to NAT-PMP / PCP / UPnP I/O when no custom `reply_timeout` is configured.
pub const DEFAULT_NAT_TIMEOUT_MS: u64 = 3_000;
/// Maximum number of per-infohash LSD cooldown timestamps tracked in memory.
const MAX_LSD_COOLDOWN_ENTRIES: usize = 16_384;

/// Protocol to map via PCP / NAT-PMP / UPnP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NatProtocol {
    Tcp,
    Udp,
}

impl NatProtocol {
    const fn pcp_iana_proto(self) -> u8 {
        match self {
            Self::Tcp => 6,
            Self::Udp => 17,
        }
    }

    const fn natpmp_opcode(self) -> u8 {
        match self {
            Self::Udp => 1,
            Self::Tcp => 2,
        }
    }

    const fn upnp_str(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
}

/// Active port mapping lease returned by PCP, NAT-PMP, or UPnP IGD.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MappedPort {
    pub backend: NatBackendKind,
    pub protocol: NatProtocol,
    pub internal_port: u16,
    pub external_port: u16,
    pub external_ip: Option<IpAddr>,
    pub lifetime_secs: u32,
}

/// Which Clearnet NAT mapping protocol succeeded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NatBackendKind {
    Pcp,
    NatPmp,
    UpnpIgd,
}

/// Ensures the compartment policy is strictly `Clearnet`.
fn ensure_clearnet(policy: &CompartmentPolicy, feature: &str) -> Result<(), CoreError> {
    if matches!(policy, CompartmentPolicy::Clearnet { .. }) {
        Ok(())
    } else {
        Err(CoreError::Net(NetError::PolicyRejected(format!(
            "{feature} is strictly disabled outside Clearnet compartment"
        ))))
    }
}

/// Encodes a 60-byte RFC 6887 PCP MAP request (`version=2`, `opcode=1`).
#[must_use]
pub fn encode_pcp_map_request(
    client_ip: IpAddr,
    nonce: [u8; 12],
    protocol: NatProtocol,
    internal_port: u16,
    suggested_external_port: u16,
    lifetime_secs: u32,
) -> [u8; 60] {
    let mut pkt = [0_u8; 60];
    pkt[0] = 2; // PCP version 2
    pkt[1] = 1; // opcode 1 = MAP
    let life = lifetime_secs.to_be_bytes();
    pkt[4] = life[0];
    pkt[5] = life[1];
    pkt[6] = life[2];
    pkt[7] = life[3];
    let client_v6 = match client_ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    };
    if let Some(dst) = pkt.get_mut(8..24) {
        dst.copy_from_slice(&client_v6);
    }
    if let Some(dst) = pkt.get_mut(24..36) {
        dst.copy_from_slice(&nonce);
    }
    pkt[36] = protocol.pcp_iana_proto();
    let int_p = internal_port.to_be_bytes();
    pkt[40] = int_p[0];
    pkt[41] = int_p[1];
    let ext_p = suggested_external_port.to_be_bytes();
    pkt[42] = ext_p[0];
    pkt[43] = ext_p[1];
    pkt
}

/// Encodes a 60-byte RFC 6887 PCP MAP unmap request (`lifetime_secs = 0`).
#[must_use]
pub fn encode_pcp_unmap_request(
    client_ip: IpAddr,
    nonce: [u8; 12],
    protocol: NatProtocol,
    internal_port: u16,
) -> [u8; 60] {
    encode_pcp_map_request(client_ip, nonce, protocol, internal_port, 0, 0)
}

/// Decodes a 60-byte RFC 6887 PCP MAP response, verifying `expected_nonce` and `R=1`.
pub fn decode_pcp_map_response(
    pkt: &[u8],
    expected_nonce: &[u8; 12],
    expected_proto: NatProtocol,
) -> Result<MappedPort, NetError> {
    if pkt.len() < 60 {
        return Err(NetError::InvalidEndpoint(
            "PCP response < 60 bytes".to_owned(),
        ));
    }
    let version = pkt.first().copied().unwrap_or(0);
    let opcode = pkt.get(1).copied().unwrap_or(0);
    let result_code = pkt.get(3).copied().unwrap_or(255);
    if version != 2 || (opcode & 0x80) == 0 || (opcode & 0x7F) != 1 {
        return Err(NetError::InvalidEndpoint("invalid PCP header".to_owned()));
    }
    if result_code != 0 {
        return Err(NetError::PolicyRejected(format!(
            "PCP MAP rejected with result code {result_code}"
        )));
    }
    let nonce_slice = pkt.get(24..36).unwrap_or(&[]);
    if nonce_slice != expected_nonce {
        return Err(NetError::InvalidEndpoint("PCP nonce mismatch".to_owned()));
    }
    let lifetime_secs = u32::from_be_bytes([
        pkt.get(4).copied().unwrap_or(0),
        pkt.get(5).copied().unwrap_or(0),
        pkt.get(6).copied().unwrap_or(0),
        pkt.get(7).copied().unwrap_or(0),
    ]);
    let proto_byte = pkt.get(36).copied().unwrap_or(0);
    if proto_byte != expected_proto.pcp_iana_proto() {
        return Err(NetError::InvalidEndpoint(
            "PCP protocol mismatch".to_owned(),
        ));
    }
    let internal_port = u16::from_be_bytes([
        pkt.get(40).copied().unwrap_or(0),
        pkt.get(41).copied().unwrap_or(0),
    ]);
    let external_port = u16::from_be_bytes([
        pkt.get(42).copied().unwrap_or(0),
        pkt.get(43).copied().unwrap_or(0),
    ]);
    let ext_slice = pkt.get(44..60).unwrap_or(&[0_u8; 16]);
    let ext_arr: [u8; 16] = ext_slice.try_into().unwrap_or([0_u8; 16]);
    let v6 = Ipv6Addr::from(ext_arr);
    let external_ip = Some(match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(v6),
    });
    Ok(MappedPort {
        backend: NatBackendKind::Pcp,
        protocol: expected_proto,
        internal_port,
        external_port,
        external_ip,
        lifetime_secs,
    })
}

/// Encodes a 12-byte RFC 6886 NAT-PMP port mapping request.
#[must_use]
pub fn encode_natpmp_map_request(
    protocol: NatProtocol,
    internal_port: u16,
    suggested_external_port: u16,
    lifetime_secs: u32,
) -> [u8; 12] {
    let mut pkt = [0_u8; 12];
    pkt[0] = 0; // NAT-PMP version 0
    pkt[1] = protocol.natpmp_opcode();
    let int_p = internal_port.to_be_bytes();
    pkt[4] = int_p[0];
    pkt[5] = int_p[1];
    let ext_p = suggested_external_port.to_be_bytes();
    pkt[6] = ext_p[0];
    pkt[7] = ext_p[1];
    let life = lifetime_secs.to_be_bytes();
    pkt[8] = life[0];
    pkt[9] = life[1];
    pkt[10] = life[2];
    pkt[11] = life[3];
    pkt
}

/// Encodes a 12-byte RFC 6886 NAT-PMP port unmap request (`lifetime_secs = 0`).
#[must_use]
pub fn encode_natpmp_unmap_request(protocol: NatProtocol, internal_port: u16) -> [u8; 12] {
    encode_natpmp_map_request(protocol, internal_port, 0, 0)
}

/// Decodes a 16-byte RFC 6886 NAT-PMP mapping response.
pub fn decode_natpmp_map_response(
    pkt: &[u8],
    expected_proto: NatProtocol,
) -> Result<MappedPort, NetError> {
    if pkt.len() < 16 {
        return Err(NetError::InvalidEndpoint(
            "NAT-PMP response < 16 bytes".to_owned(),
        ));
    }
    let version = pkt.first().copied().unwrap_or(255);
    let opcode = pkt.get(1).copied().unwrap_or(0);
    let result_code = u16::from_be_bytes([
        pkt.get(2).copied().unwrap_or(0),
        pkt.get(3).copied().unwrap_or(0),
    ]);
    if version != 0 || opcode != expected_proto.natpmp_opcode().saturating_add(128) {
        return Err(NetError::InvalidEndpoint(
            "invalid NAT-PMP response header".to_owned(),
        ));
    }
    if result_code != 0 {
        return Err(NetError::PolicyRejected(format!(
            "NAT-PMP rejected with code {result_code}"
        )));
    }
    let internal_port = u16::from_be_bytes([
        pkt.get(8).copied().unwrap_or(0),
        pkt.get(9).copied().unwrap_or(0),
    ]);
    let external_port = u16::from_be_bytes([
        pkt.get(10).copied().unwrap_or(0),
        pkt.get(11).copied().unwrap_or(0),
    ]);
    let lifetime_secs = u32::from_be_bytes([
        pkt.get(12).copied().unwrap_or(0),
        pkt.get(13).copied().unwrap_or(0),
        pkt.get(14).copied().unwrap_or(0),
        pkt.get(15).copied().unwrap_or(0),
    ]);
    Ok(MappedPort {
        backend: NatBackendKind::NatPmp,
        protocol: expected_proto,
        internal_port,
        external_port,
        external_ip: None,
        lifetime_secs,
    })
}

/// Validates a UPnP IGD `Location` or `controlURL` against CallStranger / SSRF attacks:
/// - Rejects non-HTTP schemes (or IDNA punycode)
/// - Requires host to be a literal IP matching `expected_gateway_ip` (never an arbitrary public/different LAN IP!)
pub fn validate_upnp_gateway_url(
    url_or_rel: &str,
    base_url: Option<&str>,
    expected_gateway_ip: IpAddr,
) -> Result<String, CoreError> {
    let trimmed = url_or_rel.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(CoreError::Net(NetError::PolicyRejected(
            "invalid UPnP URL".to_owned(),
        )));
    }
    let full = if trimmed.contains("://") {
        trimmed.to_owned()
    } else if let Some(base) = base_url {
        let base_parsed = parse_tracker_url_basic(base)?;
        let scheme = match base_parsed.scheme {
            TrackerScheme::Http => "http",
            _ => {
                return Err(CoreError::Net(NetError::PolicyRejected(
                    "UPnP base URL must be HTTP".to_owned(),
                )));
            }
        };
        let host_hdr = base_parsed.host_header();
        if trimmed.starts_with('/') {
            format!("{scheme}://{host_hdr}{trimmed}")
        } else {
            format!("{scheme}://{host_hdr}/{trimmed}")
        }
    } else {
        return Err(CoreError::Net(NetError::PolicyRejected(
            "relative UPnP Location without base".to_owned(),
        )));
    };

    let parsed = parse_tracker_url_basic(&full)?;
    if parsed.scheme != TrackerScheme::Http {
        return Err(CoreError::Net(NetError::PolicyRejected(
            "UPnP URL must strictly use plaintext HTTP on local gateway".to_owned(),
        )));
    }
    check_no_idna_punycode(&parsed.host)?;
    let clean_host = parsed.host.trim_start_matches('[').trim_end_matches(']');
    let Ok(ip) = clean_host.parse::<IpAddr>() else {
        return Err(CoreError::Net(NetError::PolicyRejected(format!(
            "UPnP URL host '{}' must be gateway IP literal",
            parsed.host
        ))));
    };
    if ip != expected_gateway_ip {
        return Err(CoreError::Net(NetError::PolicyRejected(format!(
            "UPnP URL host {ip} does not match expected gateway {expected_gateway_ip}"
        ))));
    }
    if !is_rfc1918_or_ula(ip) {
        return Err(CoreError::Net(NetError::PolicyRejected(format!(
            "UPnP gateway IP {ip} is not RFC 1918 / ULA"
        ))));
    }
    Ok(full)
}

const fn is_rfc1918_or_ula(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

/// Infers the conventional VPN NAT-PMP/PCP gateway (`a.b.c.1`) from a tunnel interface's local IPv4 address.
#[must_use]
pub const fn infer_vpn_natpmp_gateway(local_ip: IpAddr) -> Option<IpAddr> {
    match local_ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            let is_cgnat = a == 100 && (b & 0b1100_0000) == 64;
            if (v4.is_private() || is_cgnat) && d != 1 {
                Some(IpAddr::V4(Ipv4Addr::new(a, b, c, 1)))
            } else {
                None
            }
        }
        IpAddr::V6(_) => None,
    }
}

/// Resolves the bound compartment's local IP address (preferring non-loopback IPv4) for PCP
/// client-address encoding and VPN NAT-PMP/PCP gateway inference.
///
/// Falls back to `fallback` when the transport yields an unspecified/loopback address and no
/// matching OS interface address is found.
pub async fn resolve_local_client_ip_for_transport(
    transport: &Arc<dyn NetTransport>,
    fallback: IpAddr,
) -> IpAddr {
    if let CompartmentPolicy::VpnInterface { if_name, .. } = transport.policy()
        && let Ok(Some(iface)) = bt_sys::find_network_interface(if_name)
        && let Some(v4) = iface
            .ipv4_addrs
            .iter()
            .copied()
            .find(|ip| !ip.is_unspecified() && !ip.is_loopback() && !ip.is_link_local())
    {
        return IpAddr::V4(v4);
    }
    if let Ok(sock) = transport.bind_udp(0).await
        && let Ok(local) = sock.local_addr()
    {
        let ip = local.ip().to_canonical();
        if !ip.is_unspecified() && !ip.is_loopback() {
            return ip;
        }
    }
    fallback
}

/// Clearnet or opt-in VPN-tunnel PCP / NAT-PMP / UPnP IGD port mapper (`TCP` + `UDP`).
#[derive(Clone)]
pub struct NatMapper {
    transport: Arc<dyn NetTransport>,
    enabled: bool,
    allow_vpn_nat_pmp: bool,
    stealth_mode: bool,
    gateway_ip: Option<IpAddr>,
    local_client_ip: IpAddr,
    /// Clock and per-exchange bound (ms) for waiting on a PCP / NAT-PMP gateway reply.
    reply_timeout: Option<(Arc<dyn Clock>, u64)>,
}

/// Rejects a "successful" MAP reply that does not describe a usable lease for the port we
/// asked about (wrong internal port, external port `0`, or a zero lifetime).
fn ensure_usable_mapping(mapped: MappedPort, internal_port: u16) -> Result<MappedPort, CoreError> {
    if mapped.internal_port != internal_port
        || mapped.external_port == 0
        || mapped.lifetime_secs == 0
    {
        return Err(CoreError::Net(NetError::PolicyRejected(format!(
            "gateway returned an unusable port mapping (internal {}, external {}, lifetime {}s)",
            mapped.internal_port, mapped.external_port, mapped.lifetime_secs
        ))));
    }
    Ok(mapped)
}

impl NatMapper {
    /// Creates a new NAT mapper (Clearnet-only by default unless [`Self::with_vpn_nat_pmp`] is enabled).
    #[must_use]
    pub fn new(
        transport: Arc<dyn NetTransport>,
        enabled: bool,
        stealth_mode: bool,
        gateway_ip: Option<IpAddr>,
        local_client_ip: IpAddr,
    ) -> Self {
        Self {
            transport,
            enabled,
            allow_vpn_nat_pmp: false,
            stealth_mode,
            gateway_ip,
            local_client_ip,
            reply_timeout: None,
        }
    }

    /// Bounds every PCP / NAT-PMP request/reply exchange to `timeout_ms` on `clock`.
    ///
    /// Without a bound, a gateway that silently drops the request (or one lost datagram) parks
    /// the caller forever: no NAT-PMP fallback, no later renewal, and a stale mapped-port status.
    #[must_use]
    pub fn with_reply_timeout(mut self, clock: Arc<dyn Clock>, timeout_ms: u64) -> Self {
        self.reply_timeout = Some((clock, timeout_ms));
        self
    }

    /// Overrides the local client IP address used for PCP requests and VPN gateway inference.
    #[must_use]
    pub fn with_local_client_ip(mut self, local_client_ip: IpAddr) -> Self {
        self.local_client_ip = local_client_ip;
        self
    }

    /// Updates the local client IP address used for subsequent PCP requests and VPN gateway inference.
    pub fn set_local_client_ip(&mut self, local_client_ip: IpAddr) {
        self.local_client_ip = local_client_ip;
    }

    /// Returns the currently configured local client IP address.
    #[must_use]
    pub const fn local_client_ip(&self) -> IpAddr {
        self.local_client_ip
    }

    async fn effective_local_client_ip(&self) -> IpAddr {
        if !self.local_client_ip.is_loopback() && !self.local_client_ip.is_unspecified() {
            return self.local_client_ip;
        }
        resolve_local_client_ip_for_transport(&self.transport, self.local_client_ip).await
    }

    /// Executes `fut` under the configured `reply_timeout` (or `DEFAULT_NAT_TIMEOUT_MS` wall bound).
    async fn run_with_timeout<T, Fut>(&self, fut: Fut) -> Result<T, CoreError>
    where
        Fut: Future<Output = Result<T, CoreError>>,
    {
        if let Some((clock, timeout_ms)) = self.reply_timeout.as_ref() {
            tokio::select! {
                res = fut => res,
                () = clock.sleep_ms(*timeout_ms) => Err(CoreError::Net(NetError::TimedOut)),
            }
        } else {
            match tokio::time::timeout(Duration::from_millis(DEFAULT_NAT_TIMEOUT_MS), fut).await {
                Ok(res) => res,
                Err(_) => Err(CoreError::Net(NetError::TimedOut)),
            }
        }
    }

    /// Waits for one gateway datagram, giving up after the configured reply timeout.
    async fn recv_gateway_reply(
        &self,
        sock: &dyn TransportDatagram,
        buf: &mut [u8],
    ) -> Result<(usize, SocketAddr), CoreError> {
        self.run_with_timeout(async { Ok(sock.recv_from(buf).await?) })
            .await
    }

    /// Receives SSDP multicast replies until one arrives from `gw_ip` or the timeout expires,
    /// ignoring stray non-gateway LAN datagrams instead of aborting on the first packet.
    async fn recv_ssdp_from_gateway(
        &self,
        sock: &dyn TransportDatagram,
        gw_ip: IpAddr,
        buf: &mut [u8],
    ) -> Result<usize, CoreError> {
        let timeout_ms = self
            .reply_timeout
            .as_ref()
            .map_or(DEFAULT_NAT_TIMEOUT_MS, |(_, ms)| *ms);
        let fut = async {
            loop {
                let (n, from) = sock.recv_from(buf).await?;
                if from.ip() == gw_ip {
                    return Ok(n);
                }
            }
        };
        if let Some((clock, _)) = self.reply_timeout.as_ref() {
            tokio::select! {
                res = fut => res,
                () = clock.sleep_ms(timeout_ms) => Err(CoreError::Net(NetError::TimedOut)),
            }
        } else {
            match tokio::time::timeout(Duration::from_millis(timeout_ms), fut).await {
                Ok(res) => res,
                Err(_) => Err(CoreError::Net(NetError::TimedOut)),
            }
        }
    }

    /// Opts into compartment-bound PCP / NAT-PMP mapping inside a ready `VpnInterface` tunnel.
    #[must_use]
    pub const fn with_vpn_nat_pmp(mut self, allow: bool) -> Self {
        self.allow_vpn_nat_pmp = allow;
        self
    }

    /// Returns whether Clearnet NAT mapping is enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Maps BOTH `Tcp` and `Udp` inside an active `VpnInterface` tunnel using PCP -> NAT-PMP ONLY
    /// (zero UPnP/SSDP multicast and zero clearnet fallback).
    pub async fn map_vpn_tunnel_tcp_and_udp(
        &self,
        internal_port: u16,
        lifetime_secs: u32,
        rng: &mut dyn DeterministicRng,
    ) -> Result<Vec<MappedPort>, CoreError> {
        if !self.enabled || !self.allow_vpn_nat_pmp {
            return Err(CoreError::Net(NetError::PolicyRejected(
                "VPN NAT-PMP/PCP port mapping is disabled".to_owned(),
            )));
        }
        if !matches!(
            self.transport.policy(),
            CompartmentPolicy::VpnInterface { .. }
        ) {
            return Err(CoreError::Net(NetError::PolicyRejected(
                "VPN NAT-PMP/PCP requires an active VpnInterface compartment".to_owned(),
            )));
        }
        if !self.transport.is_compartment_ready() {
            return Err(CoreError::Net(NetError::KillSwitchEngaged {
                interface: "vpn".to_owned(),
            }));
        }
        let effective_local_ip = self.effective_local_client_ip().await;
        let gw_ip = self
            .gateway_ip
            .or_else(|| infer_vpn_natpmp_gateway(effective_local_ip))
            .ok_or_else(|| {
                CoreError::Net(NetError::InvalidEndpoint(
                    "VPN NAT-PMP/PCP gateway IP could not be inferred".to_owned(),
                ))
            })?;
        let gw_ep = SocketAddr::new(gw_ip, NATPMP_PCP_PORT);

        let mut results = Vec::new();
        for proto in [NatProtocol::Tcp, NatProtocol::Udp] {
            let mapped = if let Ok(pcp) = self
                .try_pcp_with_ip(
                    gw_ep,
                    effective_local_ip,
                    proto,
                    internal_port,
                    lifetime_secs,
                    rng,
                )
                .await
            {
                pcp
            } else {
                self.try_natpmp(gw_ep, proto, internal_port, lifetime_secs)
                    .await?
            };
            results.push(mapped);
        }
        Ok(results)
    }

    /// Releases previously acquired VPN-tunnel PCP / NAT-PMP leases (`lifetime = 0`).
    pub async fn unmap_vpn_tunnel_ports(
        &self,
        mapped: &[MappedPort],
        rng: &mut dyn DeterministicRng,
    ) -> Result<(), CoreError> {
        if !self.enabled || !self.allow_vpn_nat_pmp || mapped.is_empty() {
            return Ok(());
        }
        if !matches!(
            self.transport.policy(),
            CompartmentPolicy::VpnInterface { .. }
        ) || !self.transport.is_compartment_ready()
        {
            return Ok(());
        }
        let effective_local_ip = self.effective_local_client_ip().await;
        let Some(gw_ip) = self
            .gateway_ip
            .or_else(|| infer_vpn_natpmp_gateway(effective_local_ip))
        else {
            return Ok(());
        };
        let gw_ep = SocketAddr::new(gw_ip, NATPMP_PCP_PORT);
        for entry in mapped {
            match entry.backend {
                NatBackendKind::Pcp => {
                    let mut nonce = [0_u8; 12];
                    rng.fill_bytes(&mut nonce);
                    let req = encode_pcp_unmap_request(
                        effective_local_ip,
                        nonce,
                        entry.protocol,
                        entry.internal_port,
                    );
                    if let Ok(sock) = self.transport.bind_udp(0).await {
                        let _ = sock.send_to(&req, &TargetEndpoint::SocketAddr(gw_ep)).await;
                        let mut buf = [0_u8; 64];
                        let _ = self.recv_gateway_reply(sock.as_ref(), &mut buf).await;
                    }
                }
                NatBackendKind::NatPmp => {
                    let req = encode_natpmp_unmap_request(entry.protocol, entry.internal_port);
                    if let Ok(sock) = self.transport.bind_udp(0).await {
                        let _ = sock.send_to(&req, &TargetEndpoint::SocketAddr(gw_ep)).await;
                        let mut buf = [0_u8; 64];
                        let _ = self.recv_gateway_reply(sock.as_ref(), &mut buf).await;
                    }
                }
                NatBackendKind::UpnpIgd => {}
            }
        }
        Ok(())
    }

    /// Maps BOTH `Tcp` and `Udp` on `port`, trying PCP -> NAT-PMP -> UPnP IGD in order.
    ///
    /// Strictly refuses execution with zero packets outside `CompartmentPolicy::Clearnet`.
    pub async fn map_tcp_and_udp(
        &self,
        internal_port: u16,
        lifetime_secs: u32,
        rng: &mut dyn DeterministicRng,
    ) -> Result<Vec<MappedPort>, CoreError> {
        ensure_clearnet(self.transport.policy(), "PCP/NAT-PMP/UPnP")?;
        if !self.enabled {
            return Err(CoreError::Net(NetError::PolicyRejected(
                "NAT port mapping disabled".to_owned(),
            )));
        }

        let mut results = Vec::new();
        for proto in [NatProtocol::Tcp, NatProtocol::Udp] {
            let mapped = self
                .map_single_protocol(proto, internal_port, lifetime_secs, rng)
                .await?;
            results.push(mapped);
        }
        Ok(results)
    }

    /// Releases previously acquired `mapped` port leases (PCP/NAT-PMP lifetime=0 or
    /// UPnP IGD `DeletePortMapping`). Strictly refuses execution outside `Clearnet`.
    pub async fn unmap_ports(
        &self,
        mapped: &[MappedPort],
        rng: &mut dyn DeterministicRng,
    ) -> Result<(), CoreError> {
        ensure_clearnet(self.transport.policy(), "PCP/NAT-PMP/UPnP unmap")?;
        if !self.enabled || mapped.is_empty() {
            return Ok(());
        }
        let Some(gw_ip) = self.gateway_ip else {
            return Ok(());
        };
        let gw_ep = SocketAddr::new(gw_ip, NATPMP_PCP_PORT);
        let effective_local_ip = self.effective_local_client_ip().await;
        for entry in mapped {
            match entry.backend {
                NatBackendKind::Pcp => {
                    let mut nonce = [0_u8; 12];
                    rng.fill_bytes(&mut nonce);
                    let req = encode_pcp_unmap_request(
                        effective_local_ip,
                        nonce,
                        entry.protocol,
                        entry.internal_port,
                    );
                    if let Ok(sock) = self.transport.bind_udp(0).await {
                        let _ = sock.send_to(&req, &TargetEndpoint::SocketAddr(gw_ep)).await;
                        let mut buf = [0_u8; 64];
                        let _ = self.recv_gateway_reply(sock.as_ref(), &mut buf).await;
                    }
                }
                NatBackendKind::NatPmp => {
                    let req = encode_natpmp_unmap_request(entry.protocol, entry.internal_port);
                    if let Ok(sock) = self.transport.bind_udp(0).await {
                        let _ = sock.send_to(&req, &TargetEndpoint::SocketAddr(gw_ep)).await;
                        let mut buf = [0_u8; 64];
                        let _ = self.recv_gateway_reply(sock.as_ref(), &mut buf).await;
                    }
                }
                NatBackendKind::UpnpIgd => {
                    let _ = self
                        .try_upnp_unmap(gw_ip, entry.protocol, entry.external_port)
                        .await;
                }
            }
        }
        Ok(())
    }

    async fn map_single_protocol(
        &self,
        proto: NatProtocol,
        internal_port: u16,
        lifetime_secs: u32,
        rng: &mut dyn DeterministicRng,
    ) -> Result<MappedPort, CoreError> {
        if let Some(gw_ip) = self.gateway_ip {
            let gw_ep = SocketAddr::new(gw_ip, NATPMP_PCP_PORT);
            if let Ok(mapped) = self
                .try_pcp(gw_ep, proto, internal_port, lifetime_secs, rng)
                .await
            {
                return Ok(mapped);
            }
            if let Ok(mapped) = self
                .try_natpmp(gw_ep, proto, internal_port, lifetime_secs)
                .await
            {
                return Ok(mapped);
            }
            if let Ok(mapped) = self
                .try_upnp(gw_ip, proto, internal_port, lifetime_secs)
                .await
            {
                return Ok(mapped);
            }
        }
        Err(CoreError::Net(NetError::PolicyRejected(
            "no Clearnet NAT mapping backend succeeded".to_owned(),
        )))
    }

    async fn try_pcp(
        &self,
        gw_ep: SocketAddr,
        proto: NatProtocol,
        internal_port: u16,
        lifetime_secs: u32,
        rng: &mut dyn DeterministicRng,
    ) -> Result<MappedPort, CoreError> {
        let local_ip = self.effective_local_client_ip().await;
        self.try_pcp_with_ip(gw_ep, local_ip, proto, internal_port, lifetime_secs, rng)
            .await
    }

    async fn try_pcp_with_ip(
        &self,
        gw_ep: SocketAddr,
        local_client_ip: IpAddr,
        proto: NatProtocol,
        internal_port: u16,
        lifetime_secs: u32,
        rng: &mut dyn DeterministicRng,
    ) -> Result<MappedPort, CoreError> {
        let mut nonce = [0_u8; 12];
        rng.fill_bytes(&mut nonce);
        let sock = self.transport.bind_udp(0).await?;
        let client_ip = if local_client_ip.is_loopback() || local_client_ip.is_unspecified() {
            sock.local_addr()
                .ok()
                .map(|a| a.ip().to_canonical())
                .filter(|ip| !ip.is_unspecified() && !ip.is_loopback())
                .unwrap_or(local_client_ip)
        } else {
            local_client_ip
        };
        let req = encode_pcp_map_request(
            client_ip,
            nonce,
            proto,
            internal_port,
            internal_port,
            lifetime_secs,
        );
        let target = TargetEndpoint::SocketAddr(gw_ep);
        let _ = sock.send_to(&req, &target).await?;
        let mut buf = [0_u8; 256];
        let (n, from) = self.recv_gateway_reply(sock.as_ref(), &mut buf).await?;
        if from != gw_ep {
            return Err(CoreError::Net(NetError::PolicyRejected(
                "PCP reply from non-gateway responder".to_owned(),
            )));
        }
        let slice = buf.get(..n).unwrap_or(&[]);
        ensure_usable_mapping(
            decode_pcp_map_response(slice, &nonce, proto)?,
            internal_port,
        )
    }

    async fn try_natpmp(
        &self,
        gw_ep: SocketAddr,
        proto: NatProtocol,
        internal_port: u16,
        lifetime_secs: u32,
    ) -> Result<MappedPort, CoreError> {
        let req = encode_natpmp_map_request(proto, internal_port, internal_port, lifetime_secs);
        let sock = self.transport.bind_udp(0).await?;
        let target = TargetEndpoint::SocketAddr(gw_ep);
        let _ = sock.send_to(&req, &target).await?;
        let mut buf = [0_u8; 256];
        let (n, from) = self.recv_gateway_reply(sock.as_ref(), &mut buf).await?;
        if from != gw_ep {
            return Err(CoreError::Net(NetError::PolicyRejected(
                "NAT-PMP reply from non-gateway responder".to_owned(),
            )));
        }
        let slice = buf.get(..n).unwrap_or(&[]);
        ensure_usable_mapping(decode_natpmp_map_response(slice, proto)?, internal_port)
    }

    async fn try_upnp(
        &self,
        gw_ip: IpAddr,
        proto: NatProtocol,
        internal_port: u16,
        lifetime_secs: u32,
    ) -> Result<MappedPort, CoreError> {
        let sock = self.transport.bind_udp(0).await?;
        let msearch = concat!(
            "M-SEARCH * HTTP/1.1\r\n",
            "HOST: 239.255.255.250:1900\r\n",
            "MAN: \"ssdp:discover\"\r\n",
            "MX: 2\r\n",
            "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n",
            "\r\n"
        );
        let _ = sock
            .send_to(
                msearch.as_bytes(),
                &TargetEndpoint::SocketAddr(SSDP_MULTICAST_ADDR),
            )
            .await?;

        let mut buf = [0_u8; 4096];
        let n = self
            .recv_ssdp_from_gateway(sock.as_ref(), gw_ip, &mut buf)
            .await?;
        let ssdp_text = core::str::from_utf8(buf.get(..n).unwrap_or(&[])).map_err(|_| {
            CoreError::Net(NetError::InvalidEndpoint("invalid SSDP UTF-8".to_owned()))
        })?;
        let location = extract_header_ci(ssdp_text, "location").ok_or_else(|| {
            CoreError::Net(NetError::InvalidEndpoint(
                "SSDP missing LOCATION".to_owned(),
            ))
        })?;
        let validated_loc = validate_upnp_gateway_url(&location, None, gw_ip)?;

        let desc_xml = self
            .http_local_no_redirect(&validated_loc, "GET", None, None)
            .await?;
        let (control_rel, service_urn) =
            extract_upnp_service_control(&desc_xml).ok_or_else(|| {
                CoreError::Net(NetError::InvalidEndpoint(
                    "UPnP description missing WANIPConnection/WANPPPConnection controlURL"
                        .to_owned(),
                ))
            })?;
        let control_url = validate_upnp_gateway_url(&control_rel, Some(&validated_loc), gw_ip)?;

        let desc_label = if self.stealth_mode {
            "mapping"
        } else {
            "Diskrete"
        };
        let mut local_ip = self.effective_local_client_ip().await;
        if (local_ip.is_loopback() || local_ip.is_unspecified())
            && let Ok(addr) = sock.local_addr()
        {
            let cand = addr.ip().to_canonical();
            if !cand.is_unspecified() && !cand.is_loopback() {
                local_ip = cand;
            }
        }
        let client_ip_str = local_ip.to_string();
        let proto_str = proto.upnp_str();
        let soap = format!(
            "<?xml version=\"1.0\"?>\
             <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
             s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
             <s:Body><u:AddPortMapping xmlns:u=\"{service_urn}\">\
             <NewRemoteHost></NewRemoteHost>\
             <NewExternalPort>{internal_port}</NewExternalPort>\
             <NewProtocol>{proto_str}</NewProtocol>\
             <NewInternalPort>{internal_port}</NewInternalPort>\
             <NewInternalClient>{client_ip_str}</NewInternalClient>\
             <NewEnabled>1</NewEnabled>\
             <NewPortMappingDescription>{desc_label}</NewPortMappingDescription>\
             <NewLeaseDuration>{lifetime_secs}</NewLeaseDuration>\
             </u:AddPortMapping></s:Body></s:Envelope>"
        );
        let soap_action = format!("\"{service_urn}#AddPortMapping\"");
        let _soap_resp = self
            .http_local_no_redirect(
                &control_url,
                "POST",
                Some(&soap_action),
                Some(soap.as_bytes()),
            )
            .await?;

        Ok(MappedPort {
            backend: NatBackendKind::UpnpIgd,
            protocol: proto,
            internal_port,
            external_port: internal_port,
            external_ip: None,
            lifetime_secs,
        })
    }

    async fn try_upnp_unmap(
        &self,
        gw_ip: IpAddr,
        proto: NatProtocol,
        external_port: u16,
    ) -> Result<(), CoreError> {
        let sock = self.transport.bind_udp(0).await?;
        let msearch = concat!(
            "M-SEARCH * HTTP/1.1\r\n",
            "HOST: 239.255.255.250:1900\r\n",
            "MAN: \"ssdp:discover\"\r\n",
            "MX: 1\r\n",
            "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n",
            "\r\n"
        );
        let _ = sock
            .send_to(
                msearch.as_bytes(),
                &TargetEndpoint::SocketAddr(SSDP_MULTICAST_ADDR),
            )
            .await?;

        let mut buf = [0_u8; 4096];
        let n = self
            .recv_ssdp_from_gateway(sock.as_ref(), gw_ip, &mut buf)
            .await?;
        let ssdp_text = core::str::from_utf8(buf.get(..n).unwrap_or(&[])).map_err(|_| {
            CoreError::Net(NetError::InvalidEndpoint("invalid SSDP UTF-8".to_owned()))
        })?;
        let location = extract_header_ci(ssdp_text, "location").ok_or_else(|| {
            CoreError::Net(NetError::InvalidEndpoint(
                "SSDP missing LOCATION".to_owned(),
            ))
        })?;
        let validated_loc = validate_upnp_gateway_url(&location, None, gw_ip)?;
        let desc_xml = self
            .http_local_no_redirect(&validated_loc, "GET", None, None)
            .await?;
        let (control_rel, service_urn) =
            extract_upnp_service_control(&desc_xml).ok_or_else(|| {
                CoreError::Net(NetError::InvalidEndpoint(
                    "UPnP description missing controlURL".to_owned(),
                ))
            })?;
        let control_url = validate_upnp_gateway_url(&control_rel, Some(&validated_loc), gw_ip)?;
        let proto_str = proto.upnp_str();
        let soap = format!(
            "<?xml version=\"1.0\"?>\
             <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
             s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
             <s:Body><u:DeletePortMapping xmlns:u=\"{service_urn}\">\
             <NewRemoteHost></NewRemoteHost>\
             <NewExternalPort>{external_port}</NewExternalPort>\
             <NewProtocol>{proto_str}</NewProtocol>\
             </u:DeletePortMapping></s:Body></s:Envelope>"
        );
        let soap_action = format!("\"{service_urn}#DeletePortMapping\"");
        let _ = self
            .http_local_no_redirect(
                &control_url,
                "POST",
                Some(&soap_action),
                Some(soap.as_bytes()),
            )
            .await?;
        Ok(())
    }

    async fn http_local_no_redirect(
        &self,
        url: &str,
        method: &str,
        soap_action: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<String, CoreError> {
        let parsed = parse_tracker_url_basic(url)?;
        let body_bytes = body.unwrap_or(&[]);
        self.run_with_timeout(async {
            let mut stream = self.transport.connect_tcp(parsed.target_endpoint()).await?;
            let mut req = format!(
                "{method} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
                parsed.path_and_query,
                parsed.host_header()
            );
            if let Some(sa) = soap_action {
                req.push_str(&format!(
                    "Content-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: {sa}\r\nContent-Length: {}\r\n",
                    body_bytes.len()
                ));
            }
            req.push_str("\r\n");
            let mut wire = req.into_bytes();
            wire.extend_from_slice(body_bytes);
            write_all_stream(&mut *stream, &wire).await?;
            stream.flush().await?;

            let mut raw = Vec::new();
            let mut tmp = [0_u8; 4096];
            loop {
                if raw.len() > 256 * 1024 {
                    return Err(CoreError::Net(NetError::PolicyRejected(
                        "UPnP HTTP response exceeded 256 KiB".to_owned(),
                    )));
                }
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                if let Some(s) = tmp.get(..n) {
                    raw.extend_from_slice(s);
                }
            }
            let pos = raw
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .ok_or_else(|| {
                    CoreError::Net(NetError::InvalidEndpoint("malformed UPnP HTTP".to_owned()))
                })?;
            let head = core::str::from_utf8(raw.get(..pos).unwrap_or(&[])).unwrap_or("");
            let status: u16 = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|c| c.parse().ok())
                .unwrap_or(0);
            if status != 200 {
                return Err(CoreError::Net(NetError::PolicyRejected(format!(
                    "UPnP HTTP status {status} rejected (redirects strictly disabled)"
                ))));
            }
            let body_str =
                String::from_utf8_lossy(raw.get(pos.saturating_add(4)..).unwrap_or(&[])).into_owned();
            Ok(body_str)
        })
        .await
    }
}

async fn write_all_stream(
    stream: &mut dyn TransportStream,
    mut data: &[u8],
) -> Result<(), NetError> {
    while !data.is_empty() {
        let n = stream.write(data).await?;
        if n == 0 {
            return Err(NetError::BrokenPipe);
        }
        let (_, rest) = data.split_at(n);
        data = rest;
    }
    Ok(())
}

/// Extracts the `Location` header value (case-insensitive) from an SSDP HTTP response.
#[must_use]
pub fn extract_ssdp_location(ssdp_text: &str) -> Option<String> {
    extract_header_ci(ssdp_text, "location")
}

fn extract_header_ci(text: &str, name: &str) -> Option<String> {
    for line in text.split("\r\n") {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(name)
        {
            return Some(v.trim().to_owned());
        }
    }
    None
}

/// Extracts `(control_url, service_urn)` for `WANIPConnection` or `WANPPPConnection`
/// from UPnP IGD XML, preserving the exact `<serviceType>` URN (`WANIPConnection:1`,
/// `WANIPConnection:2`, `WANPPPConnection:1`, etc.).
#[must_use]
pub fn extract_upnp_service_control(xml: &str) -> Option<(String, String)> {
    let mut rest = xml;
    while let Some(s_idx) = find_ascii_ci(rest, "<service>") {
        let after_start = rest.get(s_idx.saturating_add("<service>".len())..)?;
        let Some(e_idx) = find_ascii_ci(after_start, "</service>") else {
            break;
        };
        let block = after_start.get(..e_idx)?;
        if let Some(pair) = parse_upnp_service_block(block) {
            return Some(pair);
        }
        rest = after_start.get(e_idx.saturating_add("</service>".len())..)?;
    }
    parse_upnp_service_block(xml)
}

fn parse_upnp_service_block(block: &str) -> Option<(String, String)> {
    let service_urn = if let Some(st) = extract_xml_tag_ci(block, "serviceType") {
        let trimmed = st.trim();
        let valid_prefix = trimmed.starts_with("urn:schemas-upnp-org:service:WANIPConnection:")
            || trimmed.starts_with("urn:schemas-upnp-org:service:WANPPPConnection:");
        let safe_chars = trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'-' | b'.' | b'_'));
        if !valid_prefix || !safe_chars {
            return None;
        }
        trimmed.to_owned()
    } else if block.contains("WANPPPConnection") {
        "urn:schemas-upnp-org:service:WANPPPConnection:1".to_owned()
    } else if block.contains("WANIPConnection") {
        "urn:schemas-upnp-org:service:WANIPConnection:1".to_owned()
    } else {
        return None;
    };
    let control = extract_xml_tag_ci(block, "controlURL")?;
    let trimmed = control.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some((trimmed.to_owned(), service_urn))
}

fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return Some(0);
    }
    h.windows(n.len()).position(|w| w.eq_ignore_ascii_case(n))
}

fn extract_xml_tag_ci(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = find_ascii_ci(xml, &open)?.saturating_add(open.len());
    let after = xml.get(s..)?;
    let e = find_ascii_ci(after, &close)?;
    after.get(..e).map(|v| v.trim().to_owned())
}

/// Extracts the `<controlURL>` element for `WANIPConnection` or `WANPPPConnection` from UPnP IGD XML.
#[must_use]
pub fn extract_upnp_control_url(xml: &str) -> Option<String> {
    extract_upnp_service_control(xml).map(|(url, _)| url)
}

/// Decoded BEP 14 Local Service Discovery (`BT-SEARCH`) announcement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LsdAnnounce {
    pub port: u16,
    pub info_hashes: Vec<InfoHashV1>,
    pub cookie: Option<String>,
}

/// Opt-in Clearnet-only BEP 14 Local Service Discovery service.
///
/// Refuses non-Clearnet compartments and `private=1` (BEP 27) torrents.
#[derive(Clone, Debug)]
pub struct LsdService {
    enabled: bool,
    cookie: String,
    interval_ms: u64,
    last_announce_ms: HashMap<InfoHashV1, u64>,
}

impl LsdService {
    /// Creates a new LSD service using a deterministic or CSPRNG random 32-bit hex cookie.
    #[must_use]
    pub fn new(enabled: bool, rng: &mut dyn DeterministicRng) -> Self {
        let c = rng.next_u32();
        Self {
            enabled,
            cookie: format!("{c:08x}"),
            interval_ms: 300_000,
            last_announce_ms: HashMap::new(),
        }
    }

    /// Returns this instance's random self-echo suppression cookie.
    #[must_use]
    pub fn cookie(&self) -> &str {
        &self.cookie
    }

    /// Encodes a BEP 14 `BT-SEARCH * HTTP/1.1` multicast payload for `info_hash`,
    /// failing closed if `!enabled`, `is_private`, or compartment is not `Clearnet`.
    pub fn build_announce_packet(
        &mut self,
        policy: &CompartmentPolicy,
        is_private: bool,
        listen_port: u16,
        info_hash: InfoHashV1,
        now_ms: u64,
    ) -> Result<Option<Vec<u8>>, CoreError> {
        ensure_clearnet(policy, "BEP 14 LSD")?;
        if !self.enabled || is_private || listen_port == 0 {
            return Ok(None);
        }
        if let Some(&last) = self.last_announce_ms.get(&info_hash)
            && now_ms.saturating_sub(last) < self.interval_ms
        {
            return Ok(None);
        }
        if self.last_announce_ms.len() >= MAX_LSD_COOLDOWN_ENTRIES
            && !self.last_announce_ms.contains_key(&info_hash)
        {
            self.last_announce_ms
                .retain(|_, ts| now_ms.saturating_sub(*ts) < self.interval_ms);
            if self.last_announce_ms.len() >= MAX_LSD_COOLDOWN_ENTRIES
                && let Some(&oldest_ih) = self
                    .last_announce_ms
                    .iter()
                    .min_by_key(|(_, ts)| *ts)
                    .map(|(ih, _)| ih)
            {
                self.last_announce_ms.remove(&oldest_ih);
            }
        }
        self.last_announce_ms.insert(info_hash, now_ms);
        let hex = hex_encode_20(&info_hash.0);
        let msg = format!(
            "BT-SEARCH * HTTP/1.1\r\n\
             Host: 239.192.152.143:6771\r\n\
             Port: {listen_port}\r\n\
             Infohash: {hex}\r\n\
             cookie: {}\r\n\r\n",
            self.cookie
        );
        Ok(Some(msg.into_bytes()))
    }

    /// Broadcasts an LSD `BT-SEARCH` datagram via `transport` (enforcing Clearnet + `!is_private`).
    pub async fn announce_via_transport(
        &mut self,
        transport: &dyn NetTransport,
        is_private: bool,
        listen_port: u16,
        info_hash: InfoHashV1,
        now_ms: u64,
    ) -> Result<bool, CoreError> {
        let Some(pkt) = self.build_announce_packet(
            transport.policy(),
            is_private,
            listen_port,
            info_hash,
            now_ms,
        )?
        else {
            return Ok(false);
        };
        let sock = transport.bind_udp(0).await?;
        let _ = sock
            .send_to(&pkt, &TargetEndpoint::SocketAddr(LSD_MULTICAST_V4))
            .await?;
        Ok(true)
    }

    /// Parses an incoming BEP 14 `BT-SEARCH` packet, ignoring self-echoed cookies and
    /// filtering any info-hash that belongs to a `private=1` torrent.
    #[must_use]
    pub fn parse_announce_packet(
        &self,
        policy: &CompartmentPolicy,
        raw: &[u8],
        is_private_lookup: impl Fn(&InfoHashV1) -> bool,
    ) -> Option<LsdAnnounce> {
        if !self.enabled || !matches!(policy, CompartmentPolicy::Clearnet { .. }) {
            return None;
        }
        let text = core::str::from_utf8(raw).ok()?;
        let mut lines = text.split("\r\n");
        let first = lines.next()?;
        if !first.starts_with("BT-SEARCH * HTTP/1.") {
            return None;
        }
        let mut port: Option<u16> = None;
        let mut cookie: Option<String> = None;
        let mut info_hashes = Vec::new();
        let mut seen = HashSet::new();

        for line in lines {
            if line.is_empty() {
                break;
            }
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let kt = k.trim();
            let vt = v.trim();
            if kt.eq_ignore_ascii_case("port") {
                port = vt.parse::<u16>().ok().filter(|&p| p > 0);
            } else if kt.eq_ignore_ascii_case("cookie") {
                if vt == self.cookie {
                    return None;
                }
                cookie = Some(vt.to_owned());
            } else if kt.eq_ignore_ascii_case("infohash")
                && let Some(ih) = parse_hex_20(vt)
                && !is_private_lookup(&ih)
                && seen.insert(ih)
            {
                info_hashes.push(ih);
            }
        }
        let valid_port = port?;
        if info_hashes.is_empty() {
            return None;
        }
        Some(LsdAnnounce {
            port: valid_port,
            info_hashes,
            cookie,
        })
    }
}

fn hex_encode_20(bytes: &[u8; 20]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(40);
    for &b in bytes {
        let hi = HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0');
        let lo = HEX.get(usize::from(b & 0x0F)).copied().unwrap_or(b'0');
        out.push(char::from(hi));
        out.push(char::from(lo));
    }
    out
}

fn parse_hex_20(s: &str) -> Option<InfoHashV1> {
    if s.len() != 40 {
        return None;
    }
    let mut out = [0_u8; 20];
    let bytes = s.as_bytes();
    for (i, dst) in out.iter_mut().enumerate() {
        let hi = hex_nibble(*bytes.get(i.saturating_mul(2))?)?;
        let lo = hex_nibble(*bytes.get(i.saturating_mul(2).saturating_add(1))?)?;
        *dst = (hi << 4) | lo;
    }
    Some(InfoHashV1(out))
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

#[cfg(test)]
mod m23_tests {
    use super::*;
    use bt_net::{CompartmentPolicy, DnsPolicy, SimNetHarness, StrictTlsConfig, TargetEndpoint};
    use bt_sim::SimRng;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn extract_upnp_service_control_matches_wanppp_and_wanip2_blocks() {
        let ppp_xml = r#"
<root>
  <serviceList>
    <service>
      <serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>
      <controlURL>/ctl/L3F</controlURL>
    </service>
    <service>
      <serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>
      <controlURL>/ctl/WANPPP</controlURL>
    </service>
  </serviceList>
</root>"#;
        assert_eq!(
            extract_upnp_service_control(ppp_xml),
            Some((
                "/ctl/WANPPP".to_owned(),
                "urn:schemas-upnp-org:service:WANPPPConnection:1".to_owned()
            ))
        );

        let ip2_xml = r#"
<service>
  <serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType>
  <controlURL>/ctl/IPConn2</controlURL>
</service>"#;
        assert_eq!(
            extract_upnp_service_control(ip2_xml),
            Some((
                "/ctl/IPConn2".to_owned(),
                "urn:schemas-upnp-org:service:WANIPConnection:2".to_owned()
            ))
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn upnp_wanpppconnection_uses_matched_service_urn_in_soap_and_action() {
        let harness = SimNetHarness::new(0x4D23);
        let gw_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        let client_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
        harness.add_interface("eth0", vec![client_ip]);
        harness.add_interface("gw0", vec![gw_ip]);
        harness.add_interface(
            "mcast0",
            vec![IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250))],
        );
        let tls = StrictTlsConfig::with_custom_roots(std::iter::empty())
            .unwrap_or_else(|e| panic!("tls init failed: {e}"));
        let clearnet = CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        };
        let client_tr: Arc<dyn NetTransport> =
            Arc::new(harness.transport(clearnet.clone(), "eth0", tls.clone()));
        let gw_tr = harness.transport(clearnet.clone(), "gw0", tls.clone());
        let mcast_tr = harness.transport(clearnet, "mcast0", tls);

        let mcast_sock = mcast_tr
            .bind_udp(1900)
            .await
            .unwrap_or_else(|e| panic!("ssdp bind: {e}"));
        let gw_reply_sock = gw_tr
            .bind_udp(0)
            .await
            .unwrap_or_else(|e| panic!("gw reply bind: {e}"));
        let mut http_listener = gw_tr
            .listen_tcp(49152)
            .await
            .unwrap_or_else(|e| panic!("http listen: {e}"));

        let ssdp_task = tokio::spawn(async move {
            let mut buf = [0_u8; 1024];
            if let Ok((_, from)) = mcast_sock.recv_from(&mut buf).await {
                let reply =
                    b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:49152/rootDesc.xml\r\n\r\n";
                let _ = gw_reply_sock
                    .send_to(reply, &TargetEndpoint::SocketAddr(from))
                    .await;
            }
        });

        let captured_requests = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let captured_clone = Arc::clone(&captured_requests);
        let http_task = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut stream, _)) = http_listener.accept().await else {
                    break;
                };
                let mut req_buf = vec![0_u8; 4096];
                let n = stream.read(&mut req_buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(req_buf.get(..n).unwrap_or(&[])).into_owned();
                captured_clone.lock().push(req_str.clone());
                let body = if req_str.starts_with("GET /rootDesc.xml") {
                    "<root><serviceList><service>\
                     <serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>\
                     <controlURL>/ctl/PPPConn</controlURL>\
                     </service></serviceList></root>"
                } else {
                    "<s:Envelope><s:Body><u:AddPortMappingResponse/></s:Body></s:Envelope>"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = write_all_stream(&mut *stream, resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let mapper = NatMapper::new(client_tr, true, false, Some(gw_ip), client_ip);
        let rng = SimRng::from_seed(0x4D23);
        let mapped = mapper
            .try_upnp(gw_ip, NatProtocol::Tcp, 51413, 60)
            .await
            .unwrap_or_else(|e| panic!("try_upnp failed: {e}"));
        assert_eq!(mapped.backend, NatBackendKind::UpnpIgd);
        assert_eq!(mapped.external_port, 51413);
        let _ = (ssdp_task.await, http_task.await, rng);

        let reqs = captured_requests.lock();
        let post_req = reqs
            .iter()
            .find(|r| r.starts_with("POST /ctl/PPPConn"))
            .unwrap_or_else(|| panic!("expected POST /ctl/PPPConn, got {reqs:?}"));
        assert!(
            post_req.contains(
                "SOAPAction: \"urn:schemas-upnp-org:service:WANPPPConnection:1#AddPortMapping\""
            ),
            "SOAPAction header must use WANPPPConnection:1: {post_req}"
        );
        assert!(
            post_req.contains("xmlns:u=\"urn:schemas-upnp-org:service:WANPPPConnection:1\""),
            "SOAP body must use WANPPPConnection:1: {post_req}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn upnp_resolves_bound_non_loopback_client_ip_when_constructed_with_loopback() {
        let harness = SimNetHarness::new(0x4D24);
        let gw_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        let client_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
        harness.add_interface("eth0", vec![client_ip]);
        harness.add_interface("gw0", vec![gw_ip]);
        harness.add_interface(
            "mcast0",
            vec![IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250))],
        );
        let tls = StrictTlsConfig::with_custom_roots(std::iter::empty())
            .unwrap_or_else(|e| panic!("tls init failed: {e}"));
        let clearnet = CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        };
        let client_tr: Arc<dyn NetTransport> =
            Arc::new(harness.transport(clearnet.clone(), "eth0", tls.clone()));
        let gw_tr = harness.transport(clearnet.clone(), "gw0", tls.clone());
        let mcast_tr = harness.transport(clearnet, "mcast0", tls);

        let mcast_sock = mcast_tr
            .bind_udp(1900)
            .await
            .unwrap_or_else(|e| panic!("ssdp bind: {e}"));
        let gw_reply_sock = gw_tr
            .bind_udp(0)
            .await
            .unwrap_or_else(|e| panic!("gw reply bind: {e}"));
        let mut http_listener = gw_tr
            .listen_tcp(49152)
            .await
            .unwrap_or_else(|e| panic!("http listen: {e}"));

        let ssdp_task = tokio::spawn(async move {
            let mut buf = [0_u8; 1024];
            if let Ok((_, from)) = mcast_sock.recv_from(&mut buf).await {
                let reply =
                    b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:49152/rootDesc.xml\r\n\r\n";
                let _ = gw_reply_sock
                    .send_to(reply, &TargetEndpoint::SocketAddr(from))
                    .await;
            }
        });

        let captured_requests = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let captured_clone = Arc::clone(&captured_requests);
        let http_task = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut stream, _)) = http_listener.accept().await else {
                    break;
                };
                let mut req_buf = vec![0_u8; 4096];
                let n = stream.read(&mut req_buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(req_buf.get(..n).unwrap_or(&[])).into_owned();
                captured_clone.lock().push(req_str.clone());
                let body = if req_str.starts_with("GET /rootDesc.xml") {
                    "<root><serviceList><service>\
                     <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>\
                     <controlURL>/ctl/IPConn</controlURL>\
                     </service></serviceList></root>"
                } else {
                    "<s:Envelope><s:Body><u:AddPortMappingResponse/></s:Body></s:Envelope>"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = write_all_stream(&mut *stream, resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let mapper = NatMapper::new(
            client_tr,
            true,
            false,
            Some(gw_ip),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        );
        let mapped = mapper
            .try_upnp(gw_ip, NatProtocol::Tcp, 51413, 60)
            .await
            .unwrap_or_else(|e| panic!("try_upnp failed: {e}"));
        assert_eq!(mapped.backend, NatBackendKind::UpnpIgd);
        let _ = (ssdp_task.await, http_task.await);

        let reqs = captured_requests.lock();
        let post_req = reqs
            .iter()
            .find(|r| r.starts_with("POST /ctl/IPConn"))
            .unwrap_or_else(|| panic!("expected POST /ctl/IPConn, got {reqs:?}"));
        assert!(
            post_req.contains("<NewInternalClient>192.168.1.50</NewInternalClient>"),
            "UPnP must send resolved bound non-loopback client IP instead of 127.0.0.1: {post_req}"
        );
    }
}
