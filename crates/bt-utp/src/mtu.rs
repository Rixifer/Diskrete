//! Safe binary-search PLPMTUD accounting for IP/UDP and SOCKS5 encapsulation
//! headroom without mutating TX ring offsets or collapsing `cwnd` on probe loss.

use std::net::{IpAddr, SocketAddr};

use bt_net::{CompartmentPolicy, ProxyKind, ProxyUdpMode};

use crate::packet::UTP_HEADER_LEN;

/// Minimum IPv4 path MTU floor (RFC 1122 / BEP 29: 576 bytes).
pub const MIN_IPV4_LINK_MTU: u16 = 576;
/// Minimum IPv6 path MTU floor (RFC 8200: 1280 bytes).
pub const MIN_IPV6_LINK_MTU: u16 = 1280;
/// Default Ethernet link MTU ceiling (1500 bytes).
pub const DEFAULT_MAX_LINK_MTU: u16 = 1500;
/// Minimum safe uTP payload length when overhead leaves tight space.
const MIN_UTP_PAYLOAD_BYTES: usize = 64;
/// Convergence threshold in bytes for binary search termination.
const PLPMTUD_CONVERGE_BYTES: u16 = 4;

/// Returns IP + UDP header overhead in bytes using `ip.to_canonical()` so
/// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are treated accurately as IPv4.
#[must_use]
pub fn ip_udp_overhead(remote: SocketAddr) -> u16 {
    match remote.ip().to_canonical() {
        IpAddr::V4(_) => 28, // 20B IPv4 + 8B UDP
        IpAddr::V6(_) => 48, // 40B IPv6 + 8B UDP
    }
}

/// Returns the minimum RFC path MTU floor for the canonical address family of `remote`.
#[must_use]
pub fn min_link_mtu_for_addr(remote: SocketAddr) -> u16 {
    match remote.ip().to_canonical() {
        IpAddr::V4(_) => MIN_IPV4_LINK_MTU,
        IpAddr::V6(_) => MIN_IPV6_LINK_MTU,
    }
}

/// Computes the SOCKS5 UDP relay header overhead (`RFC 1928` §7) for `policy` and `remote`.
///
/// - Direct / VPN / Clearnet: `0` bytes
/// - SOCKS5 `UDP ASSOCIATE` with IPv4 target: `10` bytes (`RSV=2, FRAG=1, ATYP=1, IPv4=4, PORT=2`)
/// - SOCKS5 `UDP ASSOCIATE` with IPv6 target: `22` bytes (`RSV=2, FRAG=1, ATYP=1, IPv6=16, PORT=2`)
#[must_use]
pub fn socks5_udp_headroom(policy: &CompartmentPolicy, remote: SocketAddr) -> u16 {
    match policy {
        CompartmentPolicy::Proxy {
            kind: ProxyKind::Socks5,
            udp_mode: ProxyUdpMode::Socks5UdpAssociate,
            ..
        } => match remote.ip().to_canonical() {
            IpAddr::V4(_) => 10,
            IpAddr::V6(_) => 22,
        },
        _ => 0,
    }
}

/// In-flight PLPMTUD probe metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeAttempt {
    pub seq_nr: u16,
    pub target_udp_mtu: u16,
    pub sent_at_us: u64,
}

/// Binary-search PLPMTUD controller operating strictly on UDP datagram payload size.
#[derive(Clone, Debug)]
pub struct Plpmtud {
    enabled: bool,
    overhead_bytes: u16,
    floor_udp_mtu: u16,
    ceiling_udp_mtu: u16,
    current_udp_mtu: u16,
    active_probe: Option<ProbeAttempt>,
    packets_since_probe: u32,
    converged: bool,
    pub probes_sent: u64,
    pub probes_succeeded: u64,
    pub probes_failed: u64,
}

impl Plpmtud {
    /// Initializes PLPMTUD for `remote` with optional `max_link_mtu`,
    /// `socks5_headroom_bytes`, and `overhead_override`.
    #[must_use]
    pub fn new(
        remote: SocketAddr,
        max_link_mtu: u16,
        socks5_headroom_bytes: u16,
        overhead_override: Option<u16>,
        enabled: bool,
    ) -> Self {
        let ip_udp = overhead_override.unwrap_or_else(|| ip_udp_overhead(remote));
        let total_overhead = ip_udp.saturating_add(socks5_headroom_bytes);
        let min_link = min_link_mtu_for_addr(remote).min(max_link_mtu);
        let floor_udp = min_link
            .saturating_sub(total_overhead)
            .max(u16::try_from(UTP_HEADER_LEN.saturating_add(MIN_UTP_PAYLOAD_BYTES)).unwrap_or(84));
        let ceiling_udp = max_link_mtu.saturating_sub(total_overhead).max(floor_udp);
        let converged = !enabled || ceiling_udp.saturating_sub(floor_udp) <= PLPMTUD_CONVERGE_BYTES;

        Self {
            enabled,
            overhead_bytes: total_overhead,
            floor_udp_mtu: floor_udp,
            ceiling_udp_mtu: ceiling_udp,
            current_udp_mtu: floor_udp,
            active_probe: None,
            packets_since_probe: 0,
            converged,
            probes_sent: 0,
            probes_succeeded: 0,
            probes_failed: 0,
        }
    }

    /// Returns the currently verified UDP payload MTU (excluding IP/UDP & SOCKS5 headers).
    #[must_use]
    pub const fn current_udp_mtu(&self) -> u16 {
        self.current_udp_mtu
    }

    /// Returns the currently verified path MTU including IP/UDP and encapsulation overhead.
    #[must_use]
    pub const fn current_link_mtu(&self) -> u16 {
        self.current_udp_mtu.saturating_add(self.overhead_bytes)
    }

    /// Returns the maximum uTP payload bytes fitting inside `current_udp_mtu`
    /// given `extra_ext_bytes` of wire extensions.
    #[must_use]
    pub fn max_utp_payload_bytes(&self, extra_ext_bytes: usize) -> usize {
        usize::from(self.current_udp_mtu)
            .saturating_sub(UTP_HEADER_LEN)
            .saturating_sub(extra_ext_bytes)
            .max(MIN_UTP_PAYLOAD_BYTES)
    }

    /// Returns the currently active probe attempt, if any.
    #[must_use]
    pub const fn active_probe(&self) -> Option<ProbeAttempt> {
        self.active_probe
    }

    /// Records a normal data packet emission (paces probe attempts).
    pub fn on_data_sent(&mut self) {
        self.packets_since_probe = self.packets_since_probe.saturating_add(1);
    }

    /// Suggests a probe target UDP MTU if PLPMTUD is ready to send the next probe.
    #[must_use]
    pub fn candidate_probe_udp_mtu(&self) -> Option<u16> {
        if !self.enabled || self.converged || self.active_probe.is_some() {
            return None;
        }
        let span = self.ceiling_udp_mtu.saturating_sub(self.floor_udp_mtu);
        if span <= PLPMTUD_CONVERGE_BYTES {
            return None;
        }
        if self.probes_sent > 0 && self.packets_since_probe < 2 {
            return None;
        }
        let mid = self.floor_udp_mtu.saturating_add(span.div_ceil(2));
        if mid <= self.current_udp_mtu.saturating_add(1) {
            None
        } else {
            Some(mid)
        }
    }

    /// Marks `seq_nr` as the active in-flight MTU probe targeting `target_udp_mtu`.
    pub fn start_probe(&mut self, seq_nr: u16, target_udp_mtu: u16, now_us: u64) {
        self.active_probe = Some(ProbeAttempt {
            seq_nr,
            target_udp_mtu,
            sent_at_us: now_us,
        });
        self.packets_since_probe = 0;
        self.probes_sent = self.probes_sent.saturating_add(1);
    }

    /// Marks the active probe as succeeded if `seq_nr` was acknowledged; returns new MSS if updated.
    pub fn on_probe_acked(&mut self, seq_nr: u16) -> Option<u16> {
        let probe = self.active_probe?;
        if probe.seq_nr != seq_nr {
            return None;
        }
        self.active_probe = None;
        self.probes_succeeded = self.probes_succeeded.saturating_add(1);
        if probe.target_udp_mtu > self.floor_udp_mtu {
            self.floor_udp_mtu = probe.target_udp_mtu;
            self.current_udp_mtu = self.floor_udp_mtu;
        }
        if self.ceiling_udp_mtu.saturating_sub(self.floor_udp_mtu) <= PLPMTUD_CONVERGE_BYTES {
            self.converged = true;
        }
        Some(self.current_udp_mtu)
    }

    /// Marks the active probe as failed (via `EMSGSIZE`, SACK skip, or probe expiry)
    /// without penalizing `cwnd`.
    pub fn on_probe_failed(&mut self, failed_udp_mtu: Option<u16>) {
        let target = if let Some(probe) = self.active_probe.take() {
            probe.target_udp_mtu
        } else if let Some(explicit) = failed_udp_mtu {
            explicit
        } else {
            return;
        };
        self.probes_failed = self.probes_failed.saturating_add(1);
        let new_ceil = target.saturating_sub(1).max(self.floor_udp_mtu);
        if new_ceil < self.ceiling_udp_mtu {
            self.ceiling_udp_mtu = new_ceil;
        }
        if self.current_udp_mtu > self.ceiling_udp_mtu {
            self.current_udp_mtu = self.ceiling_udp_mtu;
        }
        if self.ceiling_udp_mtu.saturating_sub(self.floor_udp_mtu) <= PLPMTUD_CONVERGE_BYTES {
            self.converged = true;
        }
    }

    /// Handles an OS `EMSGSIZE` / `WSAEMSGSIZE` error on a datagram of `datagram_len` bytes,
    /// shrinking ceiling safely even outside an active probe.
    pub fn on_emsgsize(&mut self, datagram_len: usize) -> bool {
        let len_u16 = u16::try_from(datagram_len).unwrap_or(u16::MAX);
        if let Some(probe) = self.active_probe
            && len_u16 >= probe.target_udp_mtu.saturating_sub(2)
        {
            self.on_probe_failed(Some(probe.target_udp_mtu));
            return true;
        }
        let next_ceil = len_u16.saturating_sub(1).max(self.floor_udp_mtu);
        if next_ceil < self.ceiling_udp_mtu {
            self.ceiling_udp_mtu = next_ceil;
            self.floor_udp_mtu = self.floor_udp_mtu.min(self.ceiling_udp_mtu);
            self.current_udp_mtu = self.current_udp_mtu.min(self.ceiling_udp_mtu);
            if self.ceiling_udp_mtu.saturating_sub(self.floor_udp_mtu) <= PLPMTUD_CONVERGE_BYTES {
                self.converged = true;
            }
        }
        false
    }

    /// Returns `true` if binary search has converged.
    #[must_use]
    pub const fn is_converged(&self) -> bool {
        self.converged
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn plpmtud_tracks_socks5_headroom_and_aligns_emsgsize_floor() {
        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), 51413);
        let p_v4 = Plpmtud::new(v4, 1500, 10, None, true);
        // 576 - (28 + 10) = 538 UDP MTU; link MTU must include 38B total overhead = 576.
        assert_eq!(p_v4.current_udp_mtu(), 538);
        assert_eq!(p_v4.current_link_mtu(), 576);

        // Non-probe EMSGSIZE below IPv4-only floor (548) can shrink down to 538 (not clamped at 548).
        let mut p_v4_emsg = Plpmtud::new(v4, 1500, 10, None, true);
        assert!(!p_v4_emsg.on_emsgsize(543));
        assert_eq!(p_v4_emsg.ceiling_udp_mtu, 542);
        assert!(!p_v4_emsg.on_emsgsize(500));
        assert_eq!(p_v4_emsg.ceiling_udp_mtu, 538);

        // IPv6 floor (1280 - 48 = 1232) must NOT be collapsed to 548 by small EMSGSIZE.
        let v6 = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            51413,
        );
        let mut p_v6 = Plpmtud::new(v6, 1500, 0, None, true);
        assert_eq!(p_v6.current_udp_mtu(), 1232);
        assert!(!p_v6.on_emsgsize(700));
        assert_eq!(p_v6.ceiling_udp_mtu, 1232);
        assert_eq!(p_v6.current_udp_mtu(), 1232);
    }
}
