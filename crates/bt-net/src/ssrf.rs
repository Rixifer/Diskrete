//! Server-side request forgery (SSRF) destination classification.
//!
//! Single source of truth for the IP ranges and hostnames that an outbound HTTP(S) request
//! must not be steered to by an untrusted URL, redirect `Location`, or DNS answer. Enforced by
//! [`crate::http::CompartmentHttpClient`] on the initial request and on every redirect hop, and
//! reused by `bt-tracker`'s path-aware tracker URL policy.

use std::net::IpAddr;

use crate::NetError;

/// Destination policy enforced by [`crate::http::CompartmentHttpClient`] on every hop.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HttpSsrfPolicy {
    /// Default. Only globally routable destinations: loopback, RFC 1918, CGNAT, benchmarking,
    /// IPv6 ULA, link-local / cloud-metadata, multicast, and other non-public ranges are refused,
    /// as are `localhost`, `.local`, `.internal`, and `.home.arpa` hostnames.
    #[default]
    PublicOnly,
    /// Explicit opt-in for callers that deliberately talk to loopback or private-network
    /// services (LAN tooling, local test rigs). Link-local / cloud-metadata, multicast,
    /// unspecified, and translation-prefix ranges stay refused.
    AllowPrivateNetworks,
    /// Strict LAN/overlay-only routing (e.g. `LanDirect` webhooks for local Jellyfin/Plex/Emby).
    /// Allows loopback, RFC 1918, CGNAT (`100.64.0.0/10`), and IPv6 ULA while refusing BOTH
    /// globally routable public internet destinations and forbidden metadata/link-local ranges.
    PrivateNetworksOnly,
}

/// SSRF sensitivity class of a destination IP address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SsrfIpClass {
    /// Globally routable unicast address.
    Public,
    /// Loopback, RFC 1918, CGNAT (`100.64.0.0/10`), benchmarking (`198.18.0.0/15`), or IPv6 ULA.
    PrivateOrLoopback,
    /// Never a legitimate HTTP destination: unspecified, link-local / cloud metadata,
    /// multicast / reserved, and IPv6 translation, tunnelling, or documentation prefixes.
    Forbidden,
}

/// Unwraps an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) to its IPv4 form so one address
/// cannot evade classification by switching notation.
#[must_use]
pub const fn normalize_ssrf_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Classifies `ip` (IPv4-mapped IPv6 is normalized first).
#[must_use]
pub const fn classify_ssrf_ip(ip: IpAddr) -> SsrfIpClass {
    let norm = normalize_ssrf_ip(ip);
    if is_always_blocked_ssrf_ip(norm) {
        SsrfIpClass::Forbidden
    } else if is_private_or_loopback_ssrf_ip(norm) {
        SsrfIpClass::PrivateOrLoopback
    } else {
        SsrfIpClass::Public
    }
}

/// Returns `true` for ranges that are refused under every SSRF policy. `ip` must already be
/// normalized with [`normalize_ssrf_ip`].
#[must_use]
pub const fn is_always_blocked_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // 0.0.0.0/8, 169.254.0.0/16 (cloud metadata / link-local), 224.0.0.0/3 (multicast/reserved/broadcast)
            o[0] == 0 || v4.is_link_local() || o[0] >= 224
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_unicast_link_local() || v6.is_multicast() {
                return true;
            }
            let s = v6.segments();
            // Deprecated IPv4-compatible `::/96` (excluding `::1` which is loopback)
            if s[0] == 0
                && s[1] == 0
                && s[2] == 0
                && s[3] == 0
                && s[4] == 0
                && s[5] == 0
                && !v6.is_loopback()
            {
                return true;
            }
            // IPv4-translated RFC 2765 `::ffff:0:0:0/96`
            if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0xffff && s[5] == 0 {
                return true;
            }
            // NAT64 `64:ff9b::/96` and local-use NAT64 `64:ff9b:1::/48`
            if s[0] == 0x0064
                && s[1] == 0xff9b
                && ((s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0) || s[2] == 0x0001)
            {
                return true;
            }
            // Discard-only RFC 6666 `100::/64`
            if s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0 {
                return true;
            }
            // Teredo `2001::/32` and documentation `2001:db8::/32`
            if s[0] == 0x2001 && (s[1] == 0 || s[1] == 0x0db8) {
                return true;
            }
            // 6to4 `2002::/16`
            if s[0] == 0x2002 {
                return true;
            }
            // Deprecated site-local `fec0::/10`
            if (s[0] & 0xffc0) == 0xfec0 {
                return true;
            }
            // AWS EC2 IPv6 metadata `fd00:ec2::254`
            matches!(s, [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254])
        }
    }
}

/// Returns `true` for loopback and private-network ranges. `ip` must already be normalized
/// with [`normalize_ssrf_ip`].
#[must_use]
pub const fn is_private_or_loopback_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // Loopback 127.0.0.0/8, RFC 1918 (10/8, 172.16/12, 192.168/16), CGNAT 100.64.0.0/10,
            // RFC 2544 benchmarking 198.18.0.0/15 (routed inside labs and some LANs).
            v4.is_loopback()
                || v4.is_private()
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
                || (o[0] == 198 && (o[1] & 0xFE) == 18)
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
    }
}

/// Returns `true` for `localhost` and any `*.localhost` name.
#[must_use]
pub fn is_localhost_name(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || ends_with_ignore_ascii_case(host, ".localhost")
}

/// Returns `true` for mDNS / intranet-only names (`.local`, `.internal`, `.home.arpa`).
#[must_use]
pub fn is_internal_or_mdns_hostname(host: &str) -> bool {
    host.eq_ignore_ascii_case("local")
        || host.eq_ignore_ascii_case("internal")
        || ends_with_ignore_ascii_case(host, ".local")
        || ends_with_ignore_ascii_case(host, ".internal")
        || ends_with_ignore_ascii_case(host, ".home.arpa")
}

fn ends_with_ignore_ascii_case(haystack: &str, suffix: &str) -> bool {
    haystack.len() >= suffix.len()
        && haystack
            .get(haystack.len().saturating_sub(suffix.len())..)
            .is_some_and(|s| s.eq_ignore_ascii_case(suffix))
}

/// Returns `true` for non-canonical numeric hosts that some resolvers still read as an IPv4
/// address (octal `0177.0.0.1`, decimal `2130706433`, hex `0x7f000001`).
#[must_use]
pub fn is_obfuscated_numeric_host(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    if host.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if host.len() >= 2 && host.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("0x")) {
        return true;
    }
    // Dotted components where all labels look numeric (octal/hex/int) yet failed strict IPv4 parse.
    let mut parts = host.split('.');
    let mut count = 0_usize;
    let all_numericish = parts.all(|part| {
        count = count.saturating_add(1);
        !part.is_empty()
            && (part.bytes().all(|b| b.is_ascii_digit())
                || (part.len() > 2
                    && part.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("0x"))
                    && part
                        .get(2..)
                        .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))))
    });
    all_numericish && count <= 4
}

/// Validates a literal or DNS-resolved destination IP under `policy`.
pub fn check_ssrf_ip(ip: IpAddr, policy: HttpSsrfPolicy) -> Result<(), NetError> {
    match (classify_ssrf_ip(ip), policy) {
        (
            SsrfIpClass::Public,
            HttpSsrfPolicy::PublicOnly | HttpSsrfPolicy::AllowPrivateNetworks,
        )
        | (
            SsrfIpClass::PrivateOrLoopback,
            HttpSsrfPolicy::AllowPrivateNetworks | HttpSsrfPolicy::PrivateNetworksOnly,
        ) => Ok(()),
        (SsrfIpClass::PrivateOrLoopback, HttpSsrfPolicy::PublicOnly) => {
            Err(NetError::PolicyRejected(format!(
                "SSRF policy blocked private/loopback destination {ip}"
            )))
        }
        (SsrfIpClass::Public, HttpSsrfPolicy::PrivateNetworksOnly) => {
            Err(NetError::PolicyRejected(format!(
                "SSRF policy blocked public internet destination {ip} on private-only route"
            )))
        }
        (SsrfIpClass::Forbidden, _) => Err(NetError::PolicyRejected(format!(
            "SSRF policy blocked link-local/metadata/reserved destination {ip}"
        ))),
    }
}

/// Validates a destination hostname (not an IP literal) before it is resolved.
///
/// `resolved_remotely` is `true` when a proxy resolves the name (`proxy_hostnames = true`), so
/// the resulting address can never be inspected locally: there single-label intranet names are
/// refused as well under [`HttpSsrfPolicy::PublicOnly`].
pub fn check_ssrf_hostname(
    host: &str,
    policy: HttpSsrfPolicy,
    resolved_remotely: bool,
) -> Result<(), NetError> {
    let clean = host.trim().trim_end_matches('.');
    if clean.is_empty() {
        return Err(NetError::PolicyRejected(
            "SSRF policy blocked empty destination host".to_owned(),
        ));
    }
    if is_obfuscated_numeric_host(clean) {
        return Err(NetError::PolicyRejected(format!(
            "SSRF policy blocked ambiguous numeric host '{host}'"
        )));
    }
    match policy {
        HttpSsrfPolicy::AllowPrivateNetworks => return Ok(()),
        HttpSsrfPolicy::PrivateNetworksOnly => {
            if resolved_remotely {
                return Err(NetError::PolicyRejected(format!(
                    "SSRF policy blocked remote-resolved hostname '{host}' on private-only route"
                )));
            }
            return Ok(());
        }
        HttpSsrfPolicy::PublicOnly => {}
    }
    if is_localhost_name(clean) || is_internal_or_mdns_hostname(clean) {
        return Err(NetError::PolicyRejected(format!(
            "SSRF policy blocked local/internal hostname '{host}'"
        )));
    }
    if resolved_remotely && !clean.contains('.') {
        return Err(NetError::PolicyRejected(format!(
            "SSRF policy blocked single-label hostname '{host}' behind a resolving proxy"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn classifies_private_loopback_mapped_and_forbidden_ranges() {
        for ip in [
            v4(127, 0, 0, 1),
            v4(10, 1, 2, 3),
            v4(172, 16, 0, 1),
            v4(172, 31, 255, 254),
            v4(192, 168, 1, 1),
            v4(100, 64, 0, 1),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv4Addr::new(127, 0, 0, 1).to_ipv6_mapped()),
            IpAddr::V6(Ipv4Addr::new(192, 168, 0, 9).to_ipv6_mapped()),
        ] {
            assert_eq!(
                classify_ssrf_ip(ip),
                SsrfIpClass::PrivateOrLoopback,
                "{ip} must classify as private/loopback"
            );
            assert!(check_ssrf_ip(ip, HttpSsrfPolicy::PublicOnly).is_err());
            assert!(check_ssrf_ip(ip, HttpSsrfPolicy::AllowPrivateNetworks).is_ok());
        }

        for ip in [
            v4(0, 0, 0, 0),
            v4(169, 254, 169, 254),
            v4(224, 0, 0, 1),
            v4(255, 255, 255, 255),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv4Addr::new(169, 254, 169, 254).to_ipv6_mapped()),
            IpAddr::V6(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0x7f00, 1)),
        ] {
            assert_eq!(
                classify_ssrf_ip(ip),
                SsrfIpClass::Forbidden,
                "{ip} must be refused under every policy"
            );
            assert!(check_ssrf_ip(ip, HttpSsrfPolicy::PublicOnly).is_err());
            assert!(check_ssrf_ip(ip, HttpSsrfPolicy::AllowPrivateNetworks).is_err());
        }

        for ip in [
            v4(8, 8, 8, 8),
            v4(203, 0, 113, 10),
            v4(172, 32, 0, 1),
            v4(100, 128, 0, 1),
            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111)),
        ] {
            assert_eq!(classify_ssrf_ip(ip), SsrfIpClass::Public, "{ip} is public");
            assert!(check_ssrf_ip(ip, HttpSsrfPolicy::PublicOnly).is_ok());
        }
    }

    #[test]
    fn benchmarking_range_198_18_slash_15_is_private_and_bounded_exactly() {
        for ip in [
            v4(198, 18, 0, 0),
            v4(198, 18, 0, 1),
            v4(198, 19, 255, 255),
            IpAddr::V6(Ipv4Addr::new(198, 19, 7, 7).to_ipv6_mapped()),
        ] {
            assert_eq!(
                classify_ssrf_ip(ip),
                SsrfIpClass::PrivateOrLoopback,
                "{ip} is inside 198.18.0.0/15"
            );
            assert!(check_ssrf_ip(ip, HttpSsrfPolicy::PublicOnly).is_err());
        }
        for ip in [
            v4(198, 17, 255, 255),
            v4(198, 20, 0, 0),
            v4(198, 51, 100, 1),
        ] {
            assert_eq!(
                classify_ssrf_ip(ip),
                SsrfIpClass::Public,
                "{ip} is outside 198.18.0.0/15"
            );
        }
    }

    #[test]
    fn hostname_checks_follow_policy_and_resolution_side() {
        let strict = HttpSsrfPolicy::PublicOnly;
        let lan = HttpSsrfPolicy::AllowPrivateNetworks;
        for host in [
            "localhost",
            "LOCALHOST.",
            "app.localhost",
            "printer.local",
            "metadata.google.internal",
            "router.home.arpa",
        ] {
            assert!(check_ssrf_hostname(host, strict, false).is_err(), "{host}");
            assert!(check_ssrf_hostname(host, lan, false).is_ok(), "{host}");
        }
        for host in ["2130706433", "0x7f000001", "0177.0.0.1", "0x7f.1"] {
            assert!(check_ssrf_hostname(host, strict, false).is_err(), "{host}");
            assert!(check_ssrf_hostname(host, lan, false).is_err(), "{host}");
        }
        assert!(check_ssrf_hostname("redis", strict, false).is_ok());
        assert!(check_ssrf_hostname("redis", strict, true).is_err());
        assert!(check_ssrf_hostname("tracker.example.org", strict, true).is_ok());
        assert!(check_ssrf_hostname("", strict, false).is_err());
    }

    #[test]
    fn private_networks_only_allows_lan_tailnet_and_blocks_public_and_metadata() {
        let priv_only = HttpSsrfPolicy::PrivateNetworksOnly;
        for ip in [
            v4(192, 168, 1, 50),
            v4(100, 64, 0, 10),
            v4(127, 0, 0, 1),
            IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1)),
        ] {
            assert!(check_ssrf_ip(ip, priv_only).is_ok(), "{ip} allowed");
        }
        for ip in [v4(8, 8, 8, 8), v4(1, 1, 1, 1), v4(169, 254, 169, 254)] {
            assert!(check_ssrf_ip(ip, priv_only).is_err(), "{ip} blocked");
        }
        assert!(check_ssrf_hostname("jellyfin.local", priv_only, false).is_ok());
        assert!(check_ssrf_hostname("jellyfin.local", priv_only, true).is_err());
    }
}
