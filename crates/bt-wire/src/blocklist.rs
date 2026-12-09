//! IP normalization (`::ffff:a.b.c.d` -> `a.b.c.d`), RFC 6890 bogon filtering,
//! and `O(log N)` UB-free CIDR/range IP blocklist matching.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::WireError;

/// Normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to their underlying `IpAddr::V4`.
#[must_use]
pub const fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Returns `true` if `ip` (after normalizing `::ffff:a.b.c.d` -> `a.b.c.d`) is unspecified,
/// loopback, RFC 1918 private, link-local, CGNAT (`100.64.0.0/10`), IPv6 ULA (`fc00::/7`),
/// multicast, broadcast, documentation, benchmarking, or reserved space per RFC 6890.
///
/// Note: Routable public Class-A ranges (`3.0.0.0/8`, `48.0.0.0/8`, etc.) are permitted.
#[must_use]
pub const fn is_bogon_or_local_ip(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => is_bogon_v4(v4),
        IpAddr::V6(v6) => is_bogon_v6(v6),
    }
}

/// Returns `true` if `addr` is suitable for BEP 11 `ut_pex` / BEP 55 `ut_holepunch`
/// exchange (non-zero port and globally routable non-local, non-bogon IP).
#[must_use]
pub const fn is_valid_public_peer_addr(addr: SocketAddr) -> bool {
    addr.port() != 0 && !is_bogon_or_local_ip(addr.ip())
}

const fn is_bogon_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    // 0.0.0.0/8 ("this network"), 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16,
    // 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4, 255.255.255.255
    if o[0] == 0
        || v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_broadcast()
        || o[0] >= 240
    {
        return true;
    }
    // 100.64.0.0/10 (RFC 6598 Shared Address Space / CGNAT)
    if o[0] == 100 && (o[1] & 0xC0) == 64 {
        return true;
    }
    // 192.0.0.0/24 (IETF protocol assignments) & 192.0.2.0/24 (TEST-NET-1)
    if o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2) {
        return true;
    }
    // 198.18.0.0/15 (benchmarking)
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return true;
    }
    // 198.51.100.0/24 (TEST-NET-2)
    if o[0] == 198 && o[1] == 51 && o[2] == 100 {
        return true;
    }
    // 203.0.113.0/24 (TEST-NET-3)
    if o[0] == 203 && o[1] == 0 && o[2] == 113 {
        return true;
    }
    false
}

const fn is_bogon_v6(v6: Ipv6Addr) -> bool {
    if v6.is_unspecified()
        || v6.is_loopback()
        || v6.is_multicast()
        || v6.is_unique_local()
        || v6.is_unicast_link_local()
    {
        return true;
    }
    let s = v6.segments();
    // 2001:db8::/32 (documentation) and 2001::/32 (Teredo)
    if s[0] == 0x2001 && (s[1] == 0x0db8 || s[1] == 0) {
        return true;
    }
    // 2002::/16 (6to4)
    if s[0] == 0x2002 {
        return true;
    }
    // fec0::/10 (deprecated site-local)
    if (s[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // 100::/64 (RFC 6666 discard-only)
    if s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0 {
        return true;
    }
    // 64:ff9b::/96 (NAT64) and 64:ff9b:1::/48 (local-use NAT64)
    if s[0] == 0x0064
        && s[1] == 0xff9b
        && ((s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0) || s[2] == 0x0001)
    {
        return true;
    }
    // ::ffff:0:0:0/96 (RFC 2765 IPv4-translated)
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0xffff && s[5] == 0 {
        return true;
    }
    // ::/96 deprecated IPv4-compatible IPv6
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        return true;
    }
    false
}

/// Coalesced `O(log N)` IPv4/IPv6 blocklist normalizing `::ffff:a.b.c.d` to IPv4.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpBlocklist {
    v4_ranges: Vec<(u32, u32)>,
    v6_ranges: Vec<(u128, u128)>,
}

impl IpBlocklist {
    /// Creates an empty IP blocklist.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            v4_ranges: Vec::new(),
            v6_ranges: Vec::new(),
        }
    }

    /// Clears all rules from the blocklist.
    pub fn clear(&mut self) {
        self.v4_ranges.clear();
        self.v6_ranges.clear();
    }

    /// Returns `true` if no blocklist rules are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.v4_ranges.is_empty() && self.v6_ranges.is_empty()
    }

    /// Returns the number of coalesced IPv4 and IPv6 ranges currently active.
    #[must_use]
    pub fn range_count(&self) -> usize {
        self.v4_ranges.len().saturating_add(self.v6_ranges.len())
    }

    /// Blocks a single IP address (normalizing IPv4-mapped IPv6 addresses).
    pub fn add_ip(&mut self, ip: IpAddr) {
        match normalize_ip(ip) {
            IpAddr::V4(v4) => {
                let n = u32::from(v4);
                self.push_v4_range(n, n);
            }
            IpAddr::V6(v6) => {
                let n = u128::from(v6);
                self.push_v6_range(n, n);
            }
        }
    }

    /// Blocks an inclusive `[start, end]` IP range (both bounds normalized; must share family).
    pub fn add_range(&mut self, start: IpAddr, end: IpAddr) -> Result<(), WireError> {
        match (normalize_ip(start), normalize_ip(end)) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let lo = u32::from(a).min(u32::from(b));
                let hi = u32::from(a).max(u32::from(b));
                self.push_v4_range(lo, hi);
                Ok(())
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let lo = u128::from(a).min(u128::from(b));
                let hi = u128::from(a).max(u128::from(b));
                self.push_v6_range(lo, hi);
                if let Some((v4_lo, v4_hi)) = v6_intersect_v4_mapped(lo, hi) {
                    self.push_v4_range(v4_lo, v4_hi);
                }
                Ok(())
            }
            _ => Err(WireError::ProtocolViolation(
                "blocklist range endpoints must share IP family".to_owned(),
            )),
        }
    }

    /// Blocks a CIDR prefix (`prefix <= 32` for IPv4, `prefix <= 128` for IPv6),
    /// handling `/0`, `/32`, and `/128` without shift overflow or undefined behavior.
    pub fn add_cidr(&mut self, addr: IpAddr, prefix: u8) -> Result<(), WireError> {
        match addr {
            IpAddr::V4(v4) => {
                let (lo, hi) = ipv4_cidr_bounds(v4, prefix)?;
                self.push_v4_range(lo, hi);
                Ok(())
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(WireError::ProtocolViolation(format!(
                        "IPv6 CIDR prefix {prefix} > 128"
                    )));
                }
                if let Some(v4) = v6.to_ipv4_mapped()
                    && prefix >= 96
                {
                    let (lo, hi) = ipv4_cidr_bounds(v4, prefix.saturating_sub(96))?;
                    self.push_v4_range(lo, hi);
                    return Ok(());
                }
                let (lo, hi) = ipv6_cidr_bounds(v6, prefix)?;
                self.push_v6_range(lo, hi);
                if let Some((v4_lo, v4_hi)) = v6_intersect_v4_mapped(lo, hi) {
                    self.push_v4_range(v4_lo, v4_hi);
                }
                Ok(())
            }
        }
    }

    /// Parses PeerGuardian `.p2p` (`Desc:start-end`), CIDR (`ip/prefix`), or single-IP rules.
    /// Supports both IPv4 and IPv6 ranges/CIDRs without corrupting IPv6 colons.
    pub fn add_p2p_rules(&mut self, rules: &str) -> Result<(), WireError> {
        let mut raw_v4 = Vec::new();
        let mut raw_v6 = Vec::new();

        for raw_line in rules.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            parse_p2p_rule_line(line, &mut raw_v4, &mut raw_v6)?;
        }

        if !raw_v4.is_empty() {
            self.v4_ranges.extend(raw_v4);
            coalesce_ranges(&mut self.v4_ranges);
        }
        if !raw_v6.is_empty() {
            self.v6_ranges.extend(raw_v6);
            coalesce_ranges(&mut self.v6_ranges);
        }
        Ok(())
    }

    /// Returns `true` if `ip` (after normalizing `::ffff:a.b.c.d` -> `a.b.c.d`) matches any rule.
    #[must_use]
    pub fn is_blocked(&self, ip: IpAddr) -> bool {
        match normalize_ip(ip) {
            IpAddr::V4(v4) => contains_in_sorted(&self.v4_ranges, u32::from(v4)),
            IpAddr::V6(v6) => contains_in_sorted(&self.v6_ranges, u128::from(v6)),
        }
    }

    fn push_v4_range(&mut self, lo: u32, hi: u32) {
        self.v4_ranges.push((lo, hi));
        coalesce_ranges(&mut self.v4_ranges);
    }

    fn push_v6_range(&mut self, lo: u128, hi: u128) {
        self.v6_ranges.push((lo, hi));
        coalesce_ranges(&mut self.v6_ranges);
    }
}

const V4_MAPPED_PREFIX_LO: u128 = 0x0000_0000_0000_0000_0000_ffff_0000_0000;
const V4_MAPPED_PREFIX_HI: u128 = 0x0000_0000_0000_0000_0000_ffff_ffff_ffff;

fn v6_intersect_v4_mapped(lo: u128, hi: u128) -> Option<(u32, u32)> {
    if lo > V4_MAPPED_PREFIX_HI || hi < V4_MAPPED_PREFIX_LO {
        return None;
    }
    let ov_lo = lo
        .max(V4_MAPPED_PREFIX_LO)
        .saturating_sub(V4_MAPPED_PREFIX_LO);
    let ov_hi = hi
        .min(V4_MAPPED_PREFIX_HI)
        .saturating_sub(V4_MAPPED_PREFIX_LO);
    Some((
        u32::try_from(ov_lo).unwrap_or(0),
        u32::try_from(ov_hi).unwrap_or(u32::MAX),
    ))
}

fn parse_p2p_rule_line(
    line: &str,
    raw_v4: &mut Vec<(u32, u32)>,
    raw_v6: &mut Vec<(u128, u128)>,
) -> Result<(), WireError> {
    if parse_p2p_target(line, raw_v4, raw_v6).is_ok() {
        return Ok(());
    }
    let mut last_err = None;
    for (idx, _) in line.match_indices(':') {
        let Some(candidate) = line.get(idx.saturating_add(1)..).map(str::trim) else {
            continue;
        };
        if candidate.is_empty() {
            continue;
        }
        match parse_p2p_target(candidate, raw_v4, raw_v6) {
            Ok(()) => return Ok(()),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        WireError::ProtocolViolation(format!("invalid blocklist entry `{line}`"))
    }))
}

fn parse_p2p_target(
    target: &str,
    raw_v4: &mut Vec<(u32, u32)>,
    raw_v6: &mut Vec<(u128, u128)>,
) -> Result<(), WireError> {
    if let Some((ip_str, prefix_str)) = target.split_once('/') {
        let addr: IpAddr = ip_str.trim().parse().map_err(|_| {
            WireError::ProtocolViolation(format!("invalid blocklist IP `{ip_str}`"))
        })?;
        let prefix: u8 = prefix_str.trim().parse().map_err(|_| {
            WireError::ProtocolViolation(format!("invalid blocklist CIDR prefix `{prefix_str}`"))
        })?;
        match addr {
            IpAddr::V4(v4) => raw_v4.push(ipv4_cidr_bounds(v4, prefix)?),
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(WireError::ProtocolViolation(format!(
                        "IPv6 CIDR prefix {prefix} > 128"
                    )));
                }
                if let Some(v4) = v6.to_ipv4_mapped()
                    && prefix >= 96
                {
                    raw_v4.push(ipv4_cidr_bounds(v4, prefix.saturating_sub(96))?);
                } else {
                    let (lo, hi) = ipv6_cidr_bounds(v6, prefix)?;
                    raw_v6.push((lo, hi));
                    if let Some((v4_lo, v4_hi)) = v6_intersect_v4_mapped(lo, hi) {
                        raw_v4.push((v4_lo, v4_hi));
                    }
                }
            }
        }
        return Ok(());
    }
    if let Some((lo_str, hi_str)) = target.split_once('-') {
        let lo_ip: IpAddr = lo_str
            .trim()
            .parse()
            .map_err(|_| WireError::ProtocolViolation(format!("invalid range start `{lo_str}`")))?;
        let hi_ip: IpAddr = hi_str
            .trim()
            .parse()
            .map_err(|_| WireError::ProtocolViolation(format!("invalid range end `{hi_str}`")))?;
        match (normalize_ip(lo_ip), normalize_ip(hi_ip)) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                raw_v4.push((
                    u32::from(a).min(u32::from(b)),
                    u32::from(a).max(u32::from(b)),
                ));
                return Ok(());
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let lo = u128::from(a).min(u128::from(b));
                let hi = u128::from(a).max(u128::from(b));
                raw_v6.push((lo, hi));
                if let Some((v4_lo, v4_hi)) = v6_intersect_v4_mapped(lo, hi) {
                    raw_v4.push((v4_lo, v4_hi));
                }
                return Ok(());
            }
            _ => {
                return Err(WireError::ProtocolViolation(
                    "blocklist range endpoints must share IP family".to_owned(),
                ));
            }
        }
    }
    let ip: IpAddr = target
        .parse()
        .map_err(|_| WireError::ProtocolViolation(format!("invalid blocklist entry `{target}`")))?;
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            let n = u32::from(v4);
            raw_v4.push((n, n));
        }
        IpAddr::V6(v6) => {
            let n = u128::from(v6);
            raw_v6.push((n, n));
        }
    }
    Ok(())
}

fn ipv4_cidr_bounds(addr: Ipv4Addr, prefix: u8) -> Result<(u32, u32), WireError> {
    if prefix > 32 {
        return Err(WireError::ProtocolViolation(format!(
            "IPv4 CIDR prefix {prefix} > 32"
        )));
    }
    let mask = if prefix == 0 {
        0_u32
    } else {
        (!0_u32)
            .checked_shl(u32::from(32_u8.saturating_sub(prefix)))
            .unwrap_or(0)
    };
    let ip = u32::from(addr);
    let lo = ip & mask;
    let hi = lo | !mask;
    Ok((lo, hi))
}

fn ipv6_cidr_bounds(addr: Ipv6Addr, prefix: u8) -> Result<(u128, u128), WireError> {
    if prefix > 128 {
        return Err(WireError::ProtocolViolation(format!(
            "IPv6 CIDR prefix {prefix} > 128"
        )));
    }
    let mask = if prefix == 0 {
        0_u128
    } else {
        (!0_u128)
            .checked_shl(u32::from(128_u8.saturating_sub(prefix)))
            .unwrap_or(0)
    };
    let ip = u128::from(addr);
    let lo = ip & mask;
    let hi = lo | !mask;
    Ok((lo, hi))
}

trait RangeInt: Copy + Ord {
    fn saturating_add_one(self) -> Self;
}

impl RangeInt for u32 {
    fn saturating_add_one(self) -> Self {
        self.saturating_add(1)
    }
}

impl RangeInt for u128 {
    fn saturating_add_one(self) -> Self {
        self.saturating_add(1)
    }
}

fn coalesce_ranges<T: RangeInt>(ranges: &mut Vec<(T, T)>) {
    if ranges.len() <= 1 {
        return;
    }
    ranges.sort_unstable();
    let mut write_idx: usize = 0;
    for read_idx in 1..ranges.len() {
        let Some(&(cur_lo, cur_hi)) = ranges.get(read_idx) else {
            continue;
        };
        let Some(prev) = ranges.get_mut(write_idx) else {
            continue;
        };
        if cur_lo <= prev.1.saturating_add_one() {
            if cur_hi > prev.1 {
                prev.1 = cur_hi;
            }
        } else {
            write_idx = write_idx.saturating_add(1);
            if let Some(slot) = ranges.get_mut(write_idx) {
                *slot = (cur_lo, cur_hi);
            }
        }
    }
    ranges.truncate(write_idx.saturating_add(1));
}

fn contains_in_sorted<T: Copy + Ord>(ranges: &[(T, T)], target: T) -> bool {
    let idx = ranges.partition_point(|&(lo, _)| lo <= target);
    let Some(prev_idx) = idx.checked_sub(1) else {
        return false;
    };
    ranges
        .get(prev_idx)
        .is_some_and(|&(lo, hi)| target >= lo && target <= hi)
}
