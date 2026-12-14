//! Clean-room RFC 1035 DNS wire-format codec and compartment-bound
//! DoH (RFC 8484), DoT (RFC 7858), and Interface-DNS resolvers.
//!
//! Zero ambient OS `getaddrinfo` / `lookup_host` / `ToSocketAddrs` calls exist.

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::http::{
    MAX_HTTP_HEADER_BYTES, read_http_response_incremental, validate_http_request_target,
};
use crate::tls::{RustlsTransportStream, StrictTlsConfig, read_exact_stream, write_all_stream};
use crate::{AddressFamilyPolicy, DnsError, NetError, TargetEndpoint, TransportStream};

/// DNS resource record type constants (RFC 1035 / RFC 3596).
pub const DNS_TYPE_A: u16 = 1;
pub const DNS_TYPE_AAAA: u16 = 28;
pub const DNS_CLASS_IN: u16 = 1;

/// Maximum DNS wire message accepted from upstream resolvers (`64 KiB`).
pub const MAX_DNS_MESSAGE_BYTES: usize = 64 * 1024;
/// Maximum pointer-compression hops allowed while parsing a DNS name.
pub const MAX_DNS_POINTER_JUMPS: usize = 16;

/// Parsed DNS-over-HTTPS (RFC 8484) endpoint descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DohEndpoint {
    pub connect_addr: SocketAddr,
    pub tls_server_name: String,
    pub host_header: String,
    pub path: String,
}

/// Parsed DNS-over-TLS (RFC 7858) endpoint descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DotEndpoint {
    pub connect_addr: SocketAddr,
    pub tls_server_name: String,
}

/// Encodes a standard recursive DNS query (`RD = 1`, `QDCOUNT = 1`).
pub fn encode_dns_query(id: u16, host: &str, qtype: u16) -> Result<Vec<u8>, DnsError> {
    let trimmed = host.trim();
    let normalized = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if normalized.is_empty() || normalized.len() > 253 {
        return Err(DnsError::UpstreamError(format!(
            "invalid DNS hostname length: '{host}'"
        )));
    }
    if normalized
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'/')
    {
        return Err(DnsError::UpstreamError(format!(
            "invalid characters in DNS hostname: '{host}'"
        )));
    }

    let mut out = Vec::with_capacity(normalized.len().saturating_add(18));
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100_u16.to_be_bytes()); // standard query, RD=1
    out.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0_u16.to_be_bytes()); // ANCOUNT=0
    out.extend_from_slice(&0_u16.to_be_bytes()); // NSCOUNT=0
    out.extend_from_slice(&0_u16.to_be_bytes()); // ARCOUNT=0

    for label in normalized.split('.') {
        let len = label.len();
        if len == 0 || len > 63 {
            return Err(DnsError::UpstreamError(format!(
                "invalid DNS label length in '{host}'"
            )));
        }
        let len_u8 = u8::try_from(len)
            .map_err(|_| DnsError::UpstreamError("DNS label overflow".to_owned()))?;
        out.push(len_u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0); // root label
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    Ok(out)
}

/// Generates a cryptographically random 16-bit DNS transaction ID via OS entropy (`getrandom`).
pub fn random_dns_tx_id() -> Result<u16, DnsError> {
    let mut buf = [0_u8; 2];
    getrandom::fill(&mut buf).map_err(|err| {
        DnsError::UpstreamError(format!("OS CSPRNG failure generating DNS tx_id: {err}"))
    })?;
    Ok(u16::from_be_bytes(buf))
}

/// Parsed DNS answer records together with the minimum answer RR TTL in seconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DecodedDnsResponse {
    pub addrs: Vec<IpAddr>,
    pub min_ttl_secs: Option<u32>,
}

/// Parses an RFC 1035 DNS wire-format response message matching `expected_id`.
pub fn decode_dns_response(expected_id: u16, msg: &[u8]) -> Result<Vec<IpAddr>, DnsError> {
    parse_dns_response_inner(expected_id, None, None, msg).map(|r| r.addrs)
}

/// Strictly parses an RFC 1035 DNS wire-format response matching `expected_id`,
/// echoed `expected_host` question QNAME, `expected_qtype`, `QR=1`, and matching answer RR types.
pub fn decode_dns_response_for_query(
    expected_id: u16,
    expected_host: &str,
    expected_qtype: u16,
    msg: &[u8],
) -> Result<Vec<IpAddr>, DnsError> {
    parse_dns_response_inner(expected_id, Some(expected_host), Some(expected_qtype), msg)
        .map(|r| r.addrs)
}

/// Same as [`decode_dns_response_for_query`], also returning the minimum answer RR TTL.
pub(crate) fn decode_dns_response_for_query_with_ttl(
    expected_id: u16,
    expected_host: &str,
    expected_qtype: u16,
    msg: &[u8],
) -> Result<DecodedDnsResponse, DnsError> {
    parse_dns_response_inner(expected_id, Some(expected_host), Some(expected_qtype), msg)
}

fn parse_dns_response_inner(
    expected_id: u16,
    expected_host: Option<&str>,
    expected_qtype: Option<u16>,
    msg: &[u8],
) -> Result<DecodedDnsResponse, DnsError> {
    if msg.len() < 12 || msg.len() > MAX_DNS_MESSAGE_BYTES {
        return Err(DnsError::UpstreamError(format!(
            "invalid DNS response length {}",
            msg.len()
        )));
    }

    let id = read_u16_be(msg, 0)?;
    if id != expected_id {
        return Err(DnsError::UpstreamError(format!(
            "DNS transaction id mismatch: expected {expected_id}, got {id}"
        )));
    }

    let flags = read_u16_be(msg, 2)?;
    if (flags & 0x8000) == 0 {
        return Err(DnsError::UpstreamError(
            "DNS message does not have QR response bit set".to_owned(),
        ));
    }

    let qdcount = usize::from(read_u16_be(msg, 4)?);
    let ancount = usize::from(read_u16_be(msg, 6)?);
    let mut pos = 12_usize;

    if let (Some(want_host), Some(want_qtype)) = (expected_host, expected_qtype) {
        if qdcount != 1 {
            return Err(DnsError::UpstreamError(format!(
                "expected QDCOUNT=1 in DNS response, got {qdcount}"
            )));
        }
        let (qname, next_pos) = decode_dns_name(msg, pos)?;
        let want_norm = want_host.trim().trim_end_matches('.');
        if !qname.eq_ignore_ascii_case(want_norm) {
            return Err(DnsError::UpstreamError(format!(
                "DNS question QNAME mismatch: expected '{want_norm}', got '{qname}'"
            )));
        }
        let qtype = read_u16_be(msg, next_pos)?;
        let qclass = read_u16_be(msg, next_pos.saturating_add(2))?;
        if qtype != want_qtype || qclass != DNS_CLASS_IN {
            return Err(DnsError::UpstreamError(format!(
                "DNS question type/class mismatch: expected ({want_qtype}, {DNS_CLASS_IN}), got ({qtype}, {qclass})"
            )));
        }
        pos = next_pos
            .checked_add(4)
            .filter(|&end| end <= msg.len())
            .ok_or_else(|| DnsError::UpstreamError("truncated DNS question".to_owned()))?;
    } else {
        for _ in 0..qdcount {
            pos = skip_dns_name(msg, pos)?;
            pos = pos
                .checked_add(4)
                .filter(|&end| end <= msg.len())
                .ok_or_else(|| DnsError::UpstreamError("truncated DNS question".to_owned()))?;
        }
    }

    let rcode = flags & 0x000F;
    if rcode == 3 {
        return Ok(DecodedDnsResponse {
            addrs: Vec::new(),
            min_ttl_secs: None,
        });
    }
    if rcode != 0 {
        return Err(DnsError::UpstreamError(format!(
            "upstream DNS returned RCODE {rcode}"
        )));
    }

    let mut addrs = Vec::new();
    let mut min_ttl_secs: Option<u32> = None;
    for _ in 0..ancount {
        pos = skip_dns_name(msg, pos)?;
        let rtype = read_u16_be(msg, pos)?;
        let rclass = read_u16_be(msg, pos.saturating_add(2))?;
        let ttl_hi = read_u16_be(msg, pos.saturating_add(4))?;
        let ttl_lo = read_u16_be(msg, pos.saturating_add(6))?;
        let raw_ttl = (u32::from(ttl_hi) << 16) | u32::from(ttl_lo);
        // RFC 2181 Section 8: treat TTLs with the high-order bit set as zero.
        let ttl = if (raw_ttl & 0x8000_0000) != 0 {
            0
        } else {
            raw_ttl
        };
        let rdlength = usize::from(read_u16_be(msg, pos.saturating_add(8))?);
        let rdata_start = pos
            .checked_add(10)
            .ok_or_else(|| DnsError::UpstreamError("DNS RR header overflow".to_owned()))?;
        let rdata_end = rdata_start
            .checked_add(rdlength)
            .filter(|&end| end <= msg.len())
            .ok_or_else(|| DnsError::UpstreamError("truncated DNS RR payload".to_owned()))?;

        if rclass == DNS_CLASS_IN {
            let allow_type = expected_qtype.is_none_or(|qt| qt == rtype);
            if allow_type && rtype == DNS_TYPE_A && rdlength == 4 {
                let raw = msg
                    .get(rdata_start..rdata_end)
                    .ok_or_else(|| DnsError::UpstreamError("invalid A rdata".to_owned()))?;
                let octets: [u8; 4] = raw
                    .try_into()
                    .map_err(|_| DnsError::UpstreamError("invalid A record length".to_owned()))?;
                let ip = IpAddr::V4(Ipv4Addr::from(octets));
                if !addrs.contains(&ip) {
                    addrs.push(ip);
                }
                min_ttl_secs = Some(min_ttl_secs.map_or(ttl, |cur| cur.min(ttl)));
            } else if allow_type && rtype == DNS_TYPE_AAAA && rdlength == 16 {
                let raw = msg
                    .get(rdata_start..rdata_end)
                    .ok_or_else(|| DnsError::UpstreamError("invalid AAAA rdata".to_owned()))?;
                let octets: [u8; 16] = raw.try_into().map_err(|_| {
                    DnsError::UpstreamError("invalid AAAA record length".to_owned())
                })?;
                let ip = IpAddr::V6(Ipv6Addr::from(octets));
                if !addrs.contains(&ip) {
                    addrs.push(ip);
                }
                min_ttl_secs = Some(min_ttl_secs.map_or(ttl, |cur| cur.min(ttl)));
            }
        }
        pos = rdata_end;
    }

    Ok(DecodedDnsResponse {
        addrs,
        min_ttl_secs,
    })
}

fn read_u16_be(buf: &[u8], offset: usize) -> Result<u16, DnsError> {
    let end = offset
        .checked_add(2)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| DnsError::UpstreamError("unexpected EOF reading DNS u16".to_owned()))?;
    let bytes = buf
        .get(offset..end)
        .ok_or_else(|| DnsError::UpstreamError("unexpected EOF reading DNS u16".to_owned()))?;
    let arr: [u8; 2] = bytes
        .try_into()
        .map_err(|_| DnsError::UpstreamError("DNS u16 slice conversion failed".to_owned()))?;
    Ok(u16::from_be_bytes(arr))
}

fn decode_dns_name(msg: &[u8], start: usize) -> Result<(String, usize), DnsError> {
    parse_dns_name_inner(msg, start, true)
}

fn skip_dns_name(msg: &[u8], start: usize) -> Result<usize, DnsError> {
    let (_, next_pos) = parse_dns_name_inner(msg, start, false)?;
    Ok(next_pos)
}

fn parse_dns_name_inner(
    msg: &[u8],
    start: usize,
    collect: bool,
) -> Result<(String, usize), DnsError> {
    let mut pos = start;
    let mut jumped = false;
    let mut end_pos = start;
    let mut jumps = 0_usize;
    let mut out = String::new();

    loop {
        let &tag = msg
            .get(pos)
            .ok_or_else(|| DnsError::UpstreamError("truncated DNS name".to_owned()))?;
        if tag == 0 {
            if !jumped {
                end_pos = pos.saturating_add(1);
            }
            return Ok((out, end_pos));
        }
        match tag & 0xC0 {
            0xC0 => {
                let ptr_word = read_u16_be(msg, pos)?;
                let target = usize::from(ptr_word & 0x3FFF);
                if target >= msg.len() {
                    return Err(DnsError::UpstreamError(
                        "DNS compression pointer out of bounds".to_owned(),
                    ));
                }
                if !jumped {
                    end_pos = pos.saturating_add(2);
                    jumped = true;
                }
                jumps = jumps.saturating_add(1);
                if jumps > MAX_DNS_POINTER_JUMPS {
                    return Err(DnsError::UpstreamError(
                        "DNS compression pointer loop limit exceeded".to_owned(),
                    ));
                }
                pos = target;
            }
            0x00 => {
                let label_len = usize::from(tag);
                let label_start = pos.saturating_add(1);
                let next = label_start
                    .checked_add(label_len)
                    .filter(|&v| v <= msg.len())
                    .ok_or_else(|| DnsError::UpstreamError("truncated DNS label".to_owned()))?;
                if collect {
                    let raw_label = msg
                        .get(label_start..next)
                        .ok_or_else(|| DnsError::UpstreamError("truncated DNS label".to_owned()))?;
                    let label_str = core::str::from_utf8(raw_label).map_err(|_| {
                        DnsError::UpstreamError("non-UTF8 DNS label in question".to_owned())
                    })?;
                    if out.len().saturating_add(label_str.len()).saturating_add(1) > 255 {
                        return Err(DnsError::UpstreamError(
                            "decoded DNS name exceeds 255 bytes".to_owned(),
                        ));
                    }
                    if !out.is_empty() {
                        out.push('.');
                    }
                    out.push_str(label_str);
                }
                pos = next;
            }
            _ => {
                return Err(DnsError::UpstreamError(
                    "invalid reserved DNS label tag".to_owned(),
                ));
            }
        }
    }
}

/// Parses a DoH URL (e.g. `https://1.1.1.1/dns-query` or `https://dns.example:8443/dns-query#1.1.1.1`).
pub fn parse_doh_endpoint(
    raw: &str,
    bootstrap_hosts: &BTreeMap<String, Vec<IpAddr>>,
) -> Result<DohEndpoint, DnsError> {
    let (main_url, pinned_ip_opt) = match raw.split_once('#') {
        Some((left, right)) => {
            let trimmed_right = right.trim();
            if trimmed_right.is_empty() {
                (left.trim(), None)
            } else {
                (left.trim(), Some(trimmed_right))
            }
        }
        None => (raw.trim(), None),
    };

    let after_scheme = main_url
        .strip_prefix("https://")
        .or_else(|| {
            if main_url.len() >= 8
                && main_url
                    .get(..8)
                    .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
            {
                main_url.get(8..)
            } else {
                None
            }
        })
        .ok_or_else(|| {
            DnsError::LeakBlockedByPolicy(format!(
                "DoH endpoint '{raw}' must use strict https:// scheme"
            ))
        })?;

    let (authority, raw_path) = match after_scheme.find(['/', '?']) {
        Some(idx) => {
            let tail = after_scheme.get(idx..).unwrap_or("/dns-query");
            let normalized = if tail.starts_with('?') {
                format!("/dns-query{tail}")
            } else {
                tail.to_owned()
            };
            (after_scheme.get(..idx).unwrap_or(""), normalized)
        }
        None => (after_scheme, "/dns-query".to_owned()),
    };
    let path = validate_http_request_target(&raw_path).map_err(map_net_to_dns_err)?;
    let (host, port) = split_host_port(authority, 443)?;
    if host.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(DnsError::UpstreamError(format!(
            "invalid whitespace or control character in DoH host '{host}'"
        )));
    }
    let host_header = format_http_host_header(&host, port, 443);
    if host_header.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(DnsError::UpstreamError(
            "invalid whitespace or control character in DoH Host header".to_owned(),
        ));
    }

    let connect_ip = if let Some(pinned) = pinned_ip_opt {
        if pinned.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(DnsError::UpstreamError(format!(
                "invalid pinned DoH IP '{pinned}' in '{raw}'"
            )));
        }
        let stripped = pinned.trim_start_matches('[').trim_end_matches(']');
        if let Ok(sa) = pinned.parse::<SocketAddr>() {
            return Ok(DohEndpoint {
                connect_addr: sa,
                tls_server_name: host,
                host_header,
                path,
            });
        }
        stripped.parse::<IpAddr>().map_err(|_| {
            DnsError::UpstreamError(format!("invalid pinned DoH IP '{pinned}' in '{raw}'"))
        })?
    } else if let Ok(ip) = host.parse::<IpAddr>() {
        ip
    } else if let Some(ip) = bootstrap_hosts
        .get(&host)
        .and_then(|ips| ips.first().copied())
    {
        ip
    } else {
        return Err(DnsError::LeakBlockedByPolicy(format!(
            "DoH endpoint hostname '{host}' cannot be resolved without ambient OS DNS; supply IP or #pinned_ip"
        )));
    };

    Ok(DohEndpoint {
        connect_addr: SocketAddr::new(connect_ip, port),
        tls_server_name: host,
        host_header,
        path,
    })
}

/// Parses a DoT endpoint (e.g. `1.1.1.1:853`, `[::1]:853`, `dns.example@1.1.1.1:853`, `1.1.1.1:853#dns.example`).
pub fn parse_dot_endpoint(
    raw: &str,
    bootstrap_hosts: &BTreeMap<String, Vec<IpAddr>>,
) -> Result<DotEndpoint, DnsError> {
    let trimmed = raw.trim();
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(DnsError::UpstreamError(format!(
            "invalid whitespace or control character in DoT endpoint '{raw}'"
        )));
    }
    let (addr_part, sni_override) = if let Some((sni, addr)) = trimmed.split_once('@') {
        (addr.trim(), Some(sni.trim()))
    } else if let Some((addr, sni)) = trimmed.split_once('#') {
        (addr.trim(), Some(sni.trim()))
    } else {
        (trimmed, None)
    };

    let (host, port) = split_host_port(addr_part, 853)?;
    if host.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(DnsError::UpstreamError(format!(
            "invalid whitespace or control character in DoT host '{host}'"
        )));
    }
    if let Some(sni) = sni_override
        && sni.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(DnsError::UpstreamError(format!(
            "invalid whitespace or control character in DoT SNI '{sni}'"
        )));
    }
    let connect_ip = if let Ok(ip) = host.parse::<IpAddr>() {
        ip
    } else if let Some(ip) = bootstrap_hosts
        .get(&host)
        .and_then(|ips| ips.first().copied())
    {
        ip
    } else {
        return Err(DnsError::LeakBlockedByPolicy(format!(
            "DoT endpoint hostname '{host}' cannot be resolved without ambient OS DNS; supply IP or sni@ip:port"
        )));
    };

    let tls_server_name = sni_override
        .filter(|s| !s.is_empty())
        .map_or(host, str::to_owned);
    Ok(DotEndpoint {
        connect_addr: SocketAddr::new(connect_ip, port),
        tls_server_name,
    })
}

pub(crate) fn split_host_port(
    authority: &str,
    default_port: u16,
) -> Result<(String, u16), DnsError> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return Err(DnsError::UpstreamError("empty host authority".to_owned()));
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ip_str, tail)) = rest.split_once(']') else {
            return Err(DnsError::UpstreamError(format!(
                "unclosed IPv6 bracket in '{authority}'"
            )));
        };
        if tail.is_empty() {
            return Ok((ip_str.to_owned(), default_port));
        }
        let port_str = tail.strip_prefix(':').ok_or_else(|| {
            DnsError::UpstreamError(format!("invalid IPv6 port separator in '{authority}'"))
        })?;
        let port = port_str.parse::<u16>().map_err(|_| {
            DnsError::UpstreamError(format!("invalid port '{port_str}' in '{authority}'"))
        })?;
        return Ok((ip_str.to_owned(), port));
    }

    if let Ok(v6) = trimmed.parse::<Ipv6Addr>() {
        return Ok((v6.to_string(), default_port));
    }

    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if host.is_empty() {
            return Err(DnsError::UpstreamError(format!(
                "missing host in '{authority}'"
            )));
        }
        let port = port_str.parse::<u16>().map_err(|_| {
            DnsError::UpstreamError(format!("invalid port '{port_str}' in '{authority}'"))
        })?;
        return Ok((host.to_owned(), port));
    }

    Ok((trimmed.to_owned(), default_port))
}

fn format_http_host_header(host: &str, port: u16, default_port: u16) -> String {
    let is_v6 = host.contains(':');
    let formatted_host = if is_v6 {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == default_port {
        formatted_host
    } else {
        format!("{formatted_host}:{port}")
    }
}

/// Returns the DNS record types to query for a given `AddressFamilyPolicy` and interface capabilities.
#[must_use]
pub fn qtypes_for_family(family: AddressFamilyPolicy, allow_v4: bool, allow_v6: bool) -> Vec<u16> {
    match family {
        AddressFamilyPolicy::Ipv4Only => {
            if allow_v4 {
                vec![DNS_TYPE_A]
            } else {
                Vec::new()
            }
        }
        AddressFamilyPolicy::Ipv6Only => {
            if allow_v6 {
                vec![DNS_TYPE_AAAA]
            } else {
                Vec::new()
            }
        }
        AddressFamilyPolicy::AutoFromInterface => {
            let mut out = Vec::new();
            if allow_v4 {
                out.push(DNS_TYPE_A);
            }
            if allow_v6 {
                out.push(DNS_TYPE_AAAA);
            }
            out
        }
    }
}

/// Pool isolation key for persistent DoT / DoH TLS sessions.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DnsPoolKey {
    pub is_doh: bool,
    pub compartment_tag: String,
    pub connect_addr: SocketAddr,
    pub tls_server_name: String,
}

struct PooledDnsEntry {
    stream: RustlsTransportStream,
    inserted_at: Instant,
}

/// Idle streams removed from a [`PersistentDnsPool`] by
/// [`PersistentDnsPool::take_idle_for_teardown`]; dropping it closes them.
pub(crate) struct DrainedDnsPool {
    _idle: BTreeMap<DnsPoolKey, VecDeque<PooledDnsEntry>>,
}

/// Bounded persistent TLS session cache for DoT (RFC 7858) and DoH (RFC 8484)
/// connections, isolated by [`DnsPoolKey`] (`compartment_tag`, endpoint, SNI).
pub struct PersistentDnsPool {
    idle: Mutex<BTreeMap<DnsPoolKey, VecDeque<PooledDnsEntry>>>,
    idle_ttl: Duration,
    max_idle_per_key: usize,
    max_total_idle: usize,
    generation: AtomicU64,
}

impl Default for PersistentDnsPool {
    fn default() -> Self {
        Self::new(Duration::from_secs(30), 2, 16)
    }
}

impl PersistentDnsPool {
    /// Creates a bounded persistent DNS TLS session pool.
    #[must_use]
    pub fn new(idle_ttl: Duration, max_idle_per_key: usize, max_total_idle: usize) -> Self {
        Self {
            idle: Mutex::new(BTreeMap::new()),
            idle_ttl,
            max_idle_per_key,
            max_total_idle,
            generation: AtomicU64::new(0),
        }
    }

    /// Returns the monotonic pool clear generation.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Checks out an active non-expired TLS session for `key`, discarding any
    /// pooled stream whose kernel interface binding verification fails.
    ///
    /// Releases the internal pool mutex before calling `verify_binding()` so
    /// re-entrant watcher teardowns invoking [`Self::clear`] cannot self-deadlock.
    pub fn checkout(&self, key: &DnsPoolKey) -> Option<RustlsTransportStream> {
        loop {
            let candidate = {
                let now = Instant::now();
                let mut guard = self
                    .idle
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                Self::evict_expired_locked(&mut guard, self.idle_ttl, now);
                let q = guard.get_mut(key)?;
                let entry = q.pop_front()?;
                if q.is_empty() {
                    guard.remove(key);
                }
                entry
            };
            if candidate.stream.verify_binding().is_ok() {
                return Some(candidate.stream);
            }
        }
    }

    /// Returns a clean TLS session to the pool if within capacity limits and
    /// `self.generation()` still equals `expected_gen`.
    pub fn checkin_for_generation(
        &self,
        key: DnsPoolKey,
        stream: RustlsTransportStream,
        expected_gen: u64,
    ) {
        if self.max_idle_per_key == 0 || self.max_total_idle == 0 {
            return;
        }
        let now = Instant::now();
        let mut guard = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.generation.load(Ordering::Acquire) != expected_gen {
            return;
        }
        Self::evict_expired_locked(&mut guard, self.idle_ttl, now);
        let total: usize = guard.values().map(VecDeque::len).sum();
        if total >= self.max_total_idle {
            return;
        }
        let q_len = guard.get(&key).map_or(0, VecDeque::len);
        if q_len >= self.max_idle_per_key {
            return;
        }
        guard.entry(key).or_default().push_back(PooledDnsEntry {
            stream,
            inserted_at: now,
        });
    }

    /// Returns a clean TLS session to the pool at the current generation.
    pub fn checkin(&self, key: DnsPoolKey, stream: RustlsTransportStream) {
        self.checkin_for_generation(key, stream, self.generation());
    }

    /// Returns the total number of currently pooled idle DoT/DoH TLS streams.
    #[must_use]
    pub fn idle_count(&self) -> usize {
        let mut guard = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::evict_expired_locked(&mut guard, self.idle_ttl, Instant::now());
        guard.values().map(VecDeque::len).sum()
    }

    /// Drops all pooled idle DoT/DoH TLS streams and advances the pool clear generation.
    pub fn clear(&self) {
        let mut guard = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.generation.fetch_add(1, Ordering::AcqRel);
        guard.clear();
    }

    /// Empties the pool and advances the clear generation, handing the pooled streams back to
    /// the caller instead of dropping them here.
    ///
    /// Kill-switch teardown calls this inside its reconcile critical section, before the socket
    /// epoch advances, so nobody can observe `KillSwitchEngaged` while idle DoT/DoH sessions are
    /// still pooled. Dropping a pooled stream re-enters the kill-switch socket registry, so the
    /// caller must drop the returned batch only after releasing its own locks.
    #[must_use = "drop the batch after releasing locks; dropping it closes the pooled streams"]
    pub(crate) fn take_idle_for_teardown(&self) -> DrainedDnsPool {
        let mut guard = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.generation.fetch_add(1, Ordering::AcqRel);
        DrainedDnsPool {
            _idle: std::mem::take(&mut *guard),
        }
    }

    fn evict_expired_locked(
        guard: &mut BTreeMap<DnsPoolKey, VecDeque<PooledDnsEntry>>,
        ttl: Duration,
        now: Instant,
    ) {
        guard.retain(|_, q| {
            q.retain(|entry| now.saturating_duration_since(entry.inserted_at) <= ttl);
            !q.is_empty()
        });
    }
}

/// Executes a DNS-over-TLS (RFC 7858) query over an already-established TLS stream.
pub async fn exchange_dot_query_on_stream(
    tls_stream: &mut RustlsTransportStream,
    tx_id: u16,
    host: &str,
    qtype: u16,
) -> Result<Vec<IpAddr>, DnsError> {
    exchange_dot_query_on_stream_with_ttl(tls_stream, tx_id, host, qtype)
        .await
        .map(|r| r.addrs)
}

pub(crate) async fn exchange_dot_query_on_stream_with_ttl(
    tls_stream: &mut RustlsTransportStream,
    tx_id: u16,
    host: &str,
    qtype: u16,
) -> Result<DecodedDnsResponse, DnsError> {
    let query = encode_dns_query(tx_id, host, qtype)?;
    let query_len = u16::try_from(query.len())
        .map_err(|_| DnsError::UpstreamError("DNS query exceeds 64 KiB".to_owned()))?;

    let mut framed = Vec::with_capacity(query.len().saturating_add(2));
    framed.extend_from_slice(&query_len.to_be_bytes());
    framed.extend_from_slice(&query);
    write_all_stream(tls_stream, &framed)
        .await
        .map_err(map_net_to_dns_err)?;
    tls_stream.flush().await.map_err(map_net_to_dns_err)?;

    let mut len_buf = [0_u8; 2];
    read_exact_stream(tls_stream, &mut len_buf)
        .await
        .map_err(map_net_to_dns_err)?;
    let resp_len = usize::from(u16::from_be_bytes(len_buf));
    if !(12..=MAX_DNS_MESSAGE_BYTES).contains(&resp_len) {
        return Err(DnsError::UpstreamError(format!(
            "invalid DoT response frame length {resp_len}"
        )));
    }
    let mut resp = vec![0_u8; resp_len];
    read_exact_stream(tls_stream, &mut resp)
        .await
        .map_err(map_net_to_dns_err)?;
    decode_dns_response_for_query_with_ttl(tx_id, host, qtype, &resp)
}

/// Executes a single DNS-over-TLS (RFC 7858) query over a compartment-bound stream.
pub async fn exchange_dot_query(
    stream: Box<dyn TransportStream>,
    tls: &StrictTlsConfig,
    endpoint: &DotEndpoint,
    tx_id: u16,
    host: &str,
    qtype: u16,
) -> Result<Vec<IpAddr>, DnsError> {
    let dot_tls = tls.for_dot();
    let mut tls_stream =
        RustlsTransportStream::connect(stream, &dot_tls, &endpoint.tls_server_name)
            .await
            .map_err(map_net_to_dns_err)?;
    let res = exchange_dot_query_on_stream(&mut tls_stream, tx_id, host, qtype).await;
    let _ = tls_stream.shutdown().await;
    res
}

/// Executes a DNS-over-HTTPS (RFC 8484 POST `application/dns-message`) query over an
/// already-established TLS stream, returning `(ips, server_keep_alive)`.
pub async fn exchange_doh_query_on_stream(
    tls_stream: &mut RustlsTransportStream,
    endpoint: &DohEndpoint,
    tx_id: u16,
    host: &str,
    qtype: u16,
    request_keep_alive: bool,
) -> Result<(Vec<IpAddr>, bool), DnsError> {
    let (decoded, keep_alive) = exchange_doh_query_on_stream_with_ttl(
        tls_stream,
        endpoint,
        tx_id,
        host,
        qtype,
        request_keep_alive,
    )
    .await?;
    Ok((decoded.addrs, keep_alive))
}

pub(crate) async fn exchange_doh_query_on_stream_with_ttl(
    tls_stream: &mut RustlsTransportStream,
    endpoint: &DohEndpoint,
    tx_id: u16,
    host: &str,
    qtype: u16,
    request_keep_alive: bool,
) -> Result<(DecodedDnsResponse, bool), DnsError> {
    let query = encode_dns_query(tx_id, host, qtype)?;
    let path = validate_http_request_target(&endpoint.path).map_err(map_net_to_dns_err)?;
    if endpoint.host_header.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(DnsError::UpstreamError(
            "invalid DoH Host header characters".to_owned(),
        ));
    }
    let conn_hdr = if request_keep_alive {
        "keep-alive"
    } else {
        "close"
    };
    let header = format!(
        "POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n",
        endpoint.host_header,
        query.len()
    );
    let mut req = Vec::with_capacity(header.len().saturating_add(query.len()));
    req.extend_from_slice(header.as_bytes());
    req.extend_from_slice(&query);
    write_all_stream(tls_stream, &req)
        .await
        .map_err(map_net_to_dns_err)?;
    tls_stream.flush().await.map_err(map_net_to_dns_err)?;

    let resp = read_http_response_incremental(
        tls_stream,
        MAX_HTTP_HEADER_BYTES,
        MAX_DNS_MESSAGE_BYTES,
        false,
    )
    .await
    .map_err(map_net_to_dns_err)?;
    if resp.status != 200 {
        return Err(DnsError::UpstreamError(format!(
            "DoH endpoint returned HTTP {}",
            resp.status
        )));
    }
    let decoded = decode_dns_response_for_query_with_ttl(tx_id, host, qtype, &resp.body)?;
    Ok((decoded, resp.keep_alive))
}

/// Executes a single DNS-over-HTTPS (RFC 8484 POST `application/dns-message`) query
/// over a compartment-bound stream.
pub async fn exchange_doh_query(
    stream: Box<dyn TransportStream>,
    tls: &StrictTlsConfig,
    endpoint: &DohEndpoint,
    tx_id: u16,
    host: &str,
    qtype: u16,
) -> Result<Vec<IpAddr>, DnsError> {
    let mut tls_stream = RustlsTransportStream::connect(stream, tls, &endpoint.tls_server_name)
        .await
        .map_err(map_net_to_dns_err)?;
    let res =
        exchange_doh_query_on_stream(&mut tls_stream, endpoint, tx_id, host, qtype, false).await;
    let _ = tls_stream.shutdown().await;
    res.map(|(ips, _)| ips)
}

pub(crate) fn map_net_to_dns_err(err: NetError) -> DnsError {
    match err {
        NetError::Dns(d) => d,
        NetError::CompartmentClosed { .. } | NetError::KillSwitchEngaged { .. } => {
            DnsError::CompartmentClosed
        }
        NetError::TimedOut => DnsError::Timeout,
        NetError::AddressFamilySuppressed { family } => {
            DnsError::LeakBlockedByPolicy(format!("address family '{family}' suppressed"))
        }
        NetError::PolicyRejected(msg) => DnsError::LeakBlockedByPolicy(msg),
        other => DnsError::UpstreamError(other.to_string()),
    }
}

pub(crate) fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

pub(crate) fn parse_http_status_code(status_line: &str) -> Result<u16, NetError> {
    let mut parts = status_line.split_whitespace();
    let _proto = parts
        .next()
        .filter(|p| p.starts_with("HTTP/"))
        .ok_or_else(|| NetError::InvalidEndpoint(format!("invalid HTTP status '{status_line}'")))?;
    let code_str = parts.next().ok_or_else(|| {
        NetError::InvalidEndpoint(format!("missing HTTP status code '{status_line}'"))
    })?;
    code_str
        .parse::<u16>()
        .map_err(|_| NetError::InvalidEndpoint(format!("invalid HTTP status code '{code_str}'")))
}

/// Checks if `target` is already an IP literal; if so, validates against `AddressFamilyPolicy`.
pub fn try_resolve_ip_literal(
    host: &str,
    family: AddressFamilyPolicy,
) -> Option<Result<Vec<IpAddr>, DnsError>> {
    let stripped = host.trim().trim_start_matches('[').trim_end_matches(']');
    let ip = stripped.parse::<IpAddr>().ok()?;
    let allowed = match (family, ip) {
        (AddressFamilyPolicy::Ipv4Only, IpAddr::V6(_)) => Err(DnsError::LeakBlockedByPolicy(
            "IPv6 literal rejected under Ipv4Only policy".to_owned(),
        )),
        (AddressFamilyPolicy::Ipv6Only, IpAddr::V4(_)) => Err(DnsError::LeakBlockedByPolicy(
            "IPv4 literal rejected under Ipv6Only policy".to_owned(),
        )),
        _ => Ok(vec![ip]),
    };
    Some(allowed)
}

/// Helper converting [`TargetEndpoint`] into a direct `SocketAddr` when already numeric.
#[must_use]
pub fn target_as_literal_socket_addr(target: &TargetEndpoint) -> Option<SocketAddr> {
    match target {
        TargetEndpoint::SocketAddr(sa) => Some(*sa),
        TargetEndpoint::HostPort { host, port } => host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, *port)),
    }
}

#[cfg(test)]
mod dns_hardening_tests {
    use super::*;

    #[test]
    fn doh_and_dot_parsers_reject_injection_and_strip_empty_fragment() {
        let map = BTreeMap::new();
        assert!(parse_doh_endpoint("https://1.1.1.1/dns-query\r\nX: 1", &map).is_err());
        assert!(parse_doh_endpoint("https://1.1.1.1/dns query", &map).is_err());
        let bare_frag = parse_doh_endpoint("https://1.1.1.1/dns-query#", &map);
        assert!(bare_frag.is_ok());
        if let Ok(ep) = bare_frag {
            assert_eq!(ep.path, "/dns-query");
            assert_eq!(ep.host_header, "1.1.1.1");
        }
        assert!(parse_dot_endpoint("bad sni@1.1.1.1:853", &map).is_err());
        assert!(parse_dot_endpoint("good.sni\r\n@1.1.1.1:853", &map).is_err());
    }

    #[tokio::test]
    async fn dns_pool_checkout_discards_unbound_tls_streams() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        use rcgen::{CertificateParams, KeyPair};
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio::sync::Notify;

        use crate::tls::{
            RustlsServerStream, StrictTlsConfig, build_tls_server_config, extract_cert_spki_sha256,
        };

        struct DnsPipeSide {
            port: u16,
            bound: Arc<AtomicBool>,
            rx: Arc<Mutex<VecDeque<u8>>>,
            rx_closed: Arc<AtomicBool>,
            rx_notify: Arc<Notify>,
            tx: Arc<Mutex<VecDeque<u8>>>,
            tx_closed: Arc<AtomicBool>,
            tx_notify: Arc<Notify>,
        }

        impl TransportStream for DnsPipeSide {
            fn read<'a>(
                &'a mut self,
                buf: &'a mut [u8],
            ) -> bt_sim::BoxFuture<'a, Result<usize, NetError>> {
                Box::pin(async move {
                    loop {
                        let notified = self.rx_notify.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        {
                            let mut q = self
                                .rx
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if !q.is_empty() {
                                let take = q.len().min(buf.len());
                                for slot in buf.iter_mut().take(take) {
                                    if let Some(b) = q.pop_front() {
                                        *slot = b;
                                    }
                                }
                                return Ok(take);
                            }
                            if self.rx_closed.load(Ordering::Acquire) {
                                return Ok(0);
                            }
                        }
                        notified.await;
                    }
                })
            }

            fn write<'a>(
                &'a mut self,
                buf: &'a [u8],
            ) -> bt_sim::BoxFuture<'a, Result<usize, NetError>> {
                Box::pin(async move {
                    if self.tx_closed.load(Ordering::Acquire) {
                        return Err(NetError::BrokenPipe);
                    }
                    {
                        let mut q = self
                            .tx
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        q.extend(buf);
                    }
                    self.tx_notify.notify_waiters();
                    Ok(buf.len())
                })
            }

            fn flush(&mut self) -> bt_sim::BoxFuture<'_, Result<(), NetError>> {
                Box::pin(async { Ok(()) })
            }

            fn shutdown(&mut self) -> bt_sim::BoxFuture<'_, Result<(), NetError>> {
                Box::pin(async move {
                    self.tx_closed.store(true, Ordering::Release);
                    self.tx_notify.notify_waiters();
                    Ok(())
                })
            }

            fn local_addr(&self) -> Result<SocketAddr, NetError> {
                Ok(SocketAddr::from(([127, 0, 0, 1], self.port)))
            }

            fn peer_addr(&self) -> Result<SocketAddr, NetError> {
                Ok(SocketAddr::from(([127, 0, 0, 1], 853)))
            }

            fn verify_binding(&self) -> Result<(), NetError> {
                if self.bound.load(Ordering::Acquire) {
                    Ok(())
                } else {
                    Err(NetError::KillSwitchEngaged {
                        interface: "tun0".to_owned(),
                    })
                }
            }
        }

        let Ok(mut params) = CertificateParams::new(vec!["dns.example".to_owned()]) else {
            panic!("cert params");
        };
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2035, 1, 1);
        let Ok(kp) = KeyPair::generate() else {
            panic!("keypair");
        };
        let Ok(cert) = params.self_signed(&kp) else {
            panic!("self-signed");
        };
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der()));
        let Some(spki) = extract_cert_spki_sha256(cert_der.as_ref()) else {
            panic!("spki");
        };
        let Ok(srv_cfg) = build_tls_server_config(vec![cert_der], key_der) else {
            panic!("server cfg");
        };
        let Ok(cli_cfg) = StrictTlsConfig::with_pinned_spki_sha256(spki) else {
            panic!("client cfg");
        };

        let make_tls_pair = |port: u16, initial_bound: bool| {
            let a_to_b = Arc::new(Mutex::new(VecDeque::new()));
            let b_to_a = Arc::new(Mutex::new(VecDeque::new()));
            let a_closed = Arc::new(AtomicBool::new(false));
            let b_closed = Arc::new(AtomicBool::new(false));
            let a_notify = Arc::new(Notify::new());
            let b_notify = Arc::new(Notify::new());
            let bound = Arc::new(AtomicBool::new(initial_bound));
            let cli_pipe: Box<dyn TransportStream> = Box::new(DnsPipeSide {
                port,
                bound: Arc::clone(&bound),
                rx: Arc::clone(&b_to_a),
                rx_closed: Arc::clone(&b_closed),
                rx_notify: Arc::clone(&b_notify),
                tx: Arc::clone(&a_to_b),
                tx_closed: Arc::clone(&a_closed),
                tx_notify: Arc::clone(&a_notify),
            });
            let srv_pipe: Box<dyn TransportStream> = Box::new(DnsPipeSide {
                port: 853,
                bound: Arc::new(AtomicBool::new(true)),
                rx: a_to_b,
                rx_closed: a_closed,
                rx_notify: a_notify,
                tx: b_to_a,
                tx_closed: b_closed,
                tx_notify: b_notify,
            });
            (cli_pipe, srv_pipe, bound)
        };

        let (c1, s1, bound1) = make_tls_pair(2001, true);
        let (c2, s2, _bound2) = make_tls_pair(2002, true);
        let srv_cfg_1 = std::sync::Arc::clone(&srv_cfg);
        let srv_task_1 = tokio::spawn(async move {
            let _ = RustlsServerStream::accept(s1, srv_cfg_1).await;
        });
        let Ok(tls1) = RustlsTransportStream::connect(c1, &cli_cfg, "dns.example").await else {
            panic!("tls1 connect");
        };
        let _ = srv_task_1.await;

        let srv_task_2 = tokio::spawn(async move {
            let _ = RustlsServerStream::accept(s2, srv_cfg).await;
        });
        let Ok(tls2) = RustlsTransportStream::connect(c2, &cli_cfg, "dns.example").await else {
            panic!("tls2 connect");
        };
        let _ = srv_task_2.await;

        let pool = PersistentDnsPool::default();
        let key = DnsPoolKey {
            is_doh: false,
            compartment_tag: "vpn".to_owned(),
            connect_addr: SocketAddr::from(([127, 0, 0, 1], 853)),
            tls_server_name: "dns.example".to_owned(),
        };
        pool.checkin(key.clone(), tls1);
        pool.checkin(key.clone(), tls2);
        // Flip the first pooled stream's kernel binding invalid before checkout.
        bound1.store(false, Ordering::Release);

        let checked = pool.checkout(&key);
        assert!(checked.is_some());
        if let Some(stream) = checked {
            assert_eq!(stream.local_addr().map(|a| a.port()), Ok(2002));
            assert!(stream.verify_binding().is_ok());
        }
        assert!(pool.checkout(&key).is_none());

        // Regression test: `verify_binding()` re-entering `pool.clear()` must not deadlock,
        // and stale-generation checkins captured before `clear()` must be dropped.
        struct ReentrantClearPipe {
            pool: Arc<PersistentDnsPool>,
            rx: Arc<Mutex<VecDeque<u8>>>,
            rx_closed: Arc<AtomicBool>,
            rx_notify: Arc<Notify>,
            tx: Arc<Mutex<VecDeque<u8>>>,
            tx_closed: Arc<AtomicBool>,
            tx_notify: Arc<Notify>,
        }

        impl TransportStream for ReentrantClearPipe {
            fn read<'a>(
                &'a mut self,
                buf: &'a mut [u8],
            ) -> bt_sim::BoxFuture<'a, Result<usize, NetError>> {
                Box::pin(async move {
                    loop {
                        let notified = self.rx_notify.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        {
                            let mut q = self
                                .rx
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if !q.is_empty() {
                                let take = q.len().min(buf.len());
                                for slot in buf.iter_mut().take(take) {
                                    if let Some(b) = q.pop_front() {
                                        *slot = b;
                                    }
                                }
                                return Ok(take);
                            }
                            if self.rx_closed.load(Ordering::Acquire) {
                                return Ok(0);
                            }
                        }
                        notified.await;
                    }
                })
            }

            fn write<'a>(
                &'a mut self,
                buf: &'a [u8],
            ) -> bt_sim::BoxFuture<'a, Result<usize, NetError>> {
                Box::pin(async move {
                    if self.tx_closed.load(Ordering::Acquire) {
                        return Err(NetError::BrokenPipe);
                    }
                    {
                        let mut q = self
                            .tx
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        q.extend(buf);
                    }
                    self.tx_notify.notify_waiters();
                    Ok(buf.len())
                })
            }

            fn flush(&mut self) -> bt_sim::BoxFuture<'_, Result<(), NetError>> {
                Box::pin(async { Ok(()) })
            }

            fn shutdown(&mut self) -> bt_sim::BoxFuture<'_, Result<(), NetError>> {
                Box::pin(async move {
                    self.tx_closed.store(true, Ordering::Release);
                    self.tx_notify.notify_waiters();
                    Ok(())
                })
            }

            fn local_addr(&self) -> Result<SocketAddr, NetError> {
                Ok(SocketAddr::from(([127, 0, 0, 1], 2003)))
            }

            fn peer_addr(&self) -> Result<SocketAddr, NetError> {
                Ok(SocketAddr::from(([127, 0, 0, 1], 853)))
            }

            fn verify_binding(&self) -> Result<(), NetError> {
                self.pool.clear();
                Err(NetError::KillSwitchEngaged {
                    interface: "tun0".to_owned(),
                })
            }
        }

        let pool_arc = Arc::new(PersistentDnsPool::default());
        let a_to_b = Arc::new(Mutex::new(VecDeque::new()));
        let b_to_a = Arc::new(Mutex::new(VecDeque::new()));
        let a_closed = Arc::new(AtomicBool::new(false));
        let b_closed = Arc::new(AtomicBool::new(false));
        let a_notify = Arc::new(Notify::new());
        let b_notify = Arc::new(Notify::new());
        let re_cli: Box<dyn TransportStream> = Box::new(ReentrantClearPipe {
            pool: Arc::clone(&pool_arc),
            rx: Arc::clone(&b_to_a),
            rx_closed: Arc::clone(&b_closed),
            rx_notify: Arc::clone(&b_notify),
            tx: Arc::clone(&a_to_b),
            tx_closed: Arc::clone(&a_closed),
            tx_notify: Arc::clone(&a_notify),
        });
        let re_srv: Box<dyn TransportStream> = Box::new(DnsPipeSide {
            port: 853,
            bound: Arc::new(AtomicBool::new(true)),
            rx: a_to_b,
            rx_closed: a_closed,
            rx_notify: a_notify,
            tx: b_to_a,
            tx_closed: b_closed,
            tx_notify: b_notify,
        });
        let Ok(mut params3) = CertificateParams::new(vec!["dns.example".to_owned()]) else {
            panic!("cert params3");
        };
        params3.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params3.not_after = rcgen::date_time_ymd(2035, 1, 1);
        let Ok(kp3) = KeyPair::generate() else {
            panic!("keypair3");
        };
        let Ok(cert3) = params3.self_signed(&kp3) else {
            panic!("self-signed3");
        };
        let cert3_der = CertificateDer::from(cert3.der().to_vec());
        let key3_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp3.serialize_der()));
        let Some(spki3) = extract_cert_spki_sha256(cert3_der.as_ref()) else {
            panic!("spki3");
        };
        let Ok(srv_cfg3) = build_tls_server_config(vec![cert3_der], key3_der) else {
            panic!("srv_cfg3");
        };
        let Ok(cli_cfg3) = StrictTlsConfig::with_pinned_spki_sha256(spki3) else {
            panic!("cli_cfg3");
        };
        let srv_task_3 = tokio::spawn(async move {
            let _ = RustlsServerStream::accept(re_srv, srv_cfg3).await;
        });
        let Ok(tls3) = RustlsTransportStream::connect(re_cli, &cli_cfg3, "dns.example").await
        else {
            panic!("tls3 connect");
        };
        let _ = srv_task_3.await;

        let gen_before = pool_arc.generation();
        pool_arc.checkin_for_generation(key.clone(), tls3, gen_before);
        assert!(pool_arc.checkout(&key).is_none());
        let gen_after_clear = pool_arc.generation();
        assert!(gen_after_clear > gen_before);

        let (c4, s4, _) = make_tls_pair(2004, true);
        let Ok(srv_cfg4) = build_tls_server_config(
            vec![CertificateDer::from(cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der())),
        ) else {
            panic!("srv_cfg4");
        };
        let srv_task_4 = tokio::spawn(async move {
            let _ = RustlsServerStream::accept(s4, srv_cfg4).await;
        });
        let Ok(tls4) = RustlsTransportStream::connect(c4, &cli_cfg, "dns.example").await else {
            panic!("tls4 connect");
        };
        let _ = srv_task_4.await;
        // Stale generation checkin must be rejected.
        pool_arc.checkin_for_generation(key.clone(), tls4, gen_before);
        assert_eq!(pool_arc.idle_count(), 0);
    }

    #[tokio::test]
    async fn exchange_dot_query_negotiates_dot_alpn_and_parses_ttl() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        use rcgen::{CertificateParams, KeyPair};
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio::sync::Notify;

        use crate::tls::{RustlsServerStream, StrictTlsConfig, extract_cert_spki_sha256};

        let mut params = CertificateParams::new(vec!["dot.example".to_owned()])
            .unwrap_or_else(|e| panic!("cert params: {e}"));
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2035, 1, 1);
        let kp = KeyPair::generate().unwrap_or_else(|e| panic!("keypair: {e}"));
        let cert = params
            .self_signed(&kp)
            .unwrap_or_else(|e| panic!("self-signed: {e}"));
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der()));
        let spki = extract_cert_spki_sha256(cert_der.as_ref()).unwrap_or_else(|| panic!("spki"));

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap_or_else(|e| panic!("srv versions: {e}"))
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap_or_else(|e| panic!("srv cert: {e}"));
        // Server accepts both `dot` and `http/1.1`, preferring `dot` if offered;
        // if DoT mistakenly advertised `http/1.1`, `alpn_protocol()` would be `http/1.1`!
        srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec(), b"dot".to_vec()];
        let srv_cfg = Arc::new(srv_cfg);
        let cli_cfg = StrictTlsConfig::with_pinned_spki_sha256(spki)
            .unwrap_or_else(|e| panic!("cli cfg: {e}"));

        struct MemDotPipe {
            rx: Arc<Mutex<VecDeque<u8>>>,
            rx_closed: Arc<AtomicBool>,
            rx_notify: Arc<Notify>,
            tx: Arc<Mutex<VecDeque<u8>>>,
            tx_closed: Arc<AtomicBool>,
            tx_notify: Arc<Notify>,
        }
        impl TransportStream for MemDotPipe {
            fn read<'a>(
                &'a mut self,
                buf: &'a mut [u8],
            ) -> bt_sim::BoxFuture<'a, Result<usize, NetError>> {
                Box::pin(async move {
                    loop {
                        let n = self.rx_notify.notified();
                        tokio::pin!(n);
                        n.as_mut().enable();
                        {
                            let mut q = self
                                .rx
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if !q.is_empty() {
                                let take = q.len().min(buf.len());
                                for d in buf.iter_mut().take(take) {
                                    if let Some(b) = q.pop_front() {
                                        *d = b;
                                    }
                                }
                                return Ok(take);
                            }
                            if self.rx_closed.load(Ordering::Acquire) {
                                return Ok(0);
                            }
                        }
                        n.await;
                    }
                })
            }
            fn write<'a>(
                &'a mut self,
                buf: &'a [u8],
            ) -> bt_sim::BoxFuture<'a, Result<usize, NetError>> {
                Box::pin(async move {
                    self.tx
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .extend(buf);
                    self.tx_notify.notify_waiters();
                    Ok(buf.len())
                })
            }
            fn flush(&mut self) -> bt_sim::BoxFuture<'_, Result<(), NetError>> {
                Box::pin(async { Ok(()) })
            }
            fn shutdown(&mut self) -> bt_sim::BoxFuture<'_, Result<(), NetError>> {
                Box::pin(async {
                    self.tx_closed.store(true, Ordering::Release);
                    self.tx_notify.notify_waiters();
                    Ok(())
                })
            }
            fn local_addr(&self) -> Result<SocketAddr, NetError> {
                Ok(SocketAddr::from(([127, 0, 0, 1], 10853)))
            }
            fn peer_addr(&self) -> Result<SocketAddr, NetError> {
                Ok(SocketAddr::from(([127, 0, 0, 1], 853)))
            }
        }

        let a_to_b = Arc::new(Mutex::new(VecDeque::new()));
        let b_to_a = Arc::new(Mutex::new(VecDeque::new()));
        let a_closed = Arc::new(AtomicBool::new(false));
        let b_closed = Arc::new(AtomicBool::new(false));
        let a_notify = Arc::new(Notify::new());
        let b_notify = Arc::new(Notify::new());
        let cli_pipe: Box<dyn TransportStream> = Box::new(MemDotPipe {
            rx: Arc::clone(&b_to_a),
            rx_closed: Arc::clone(&b_closed),
            rx_notify: Arc::clone(&b_notify),
            tx: Arc::clone(&a_to_b),
            tx_closed: Arc::clone(&a_closed),
            tx_notify: Arc::clone(&a_notify),
        });
        let srv_pipe: Box<dyn TransportStream> = Box::new(MemDotPipe {
            rx: a_to_b,
            rx_closed: a_closed,
            rx_notify: a_notify,
            tx: b_to_a,
            tx_closed: b_closed,
            tx_notify: b_notify,
        });

        let srv_task = tokio::spawn(async move {
            let Ok(mut tls) = RustlsServerStream::accept(srv_pipe, srv_cfg).await else {
                panic!("server accept");
            };
            let negotiated = tls.alpn_protocol().map(<[u8]>::to_vec);
            let mut len_buf = [0_u8; 2];
            read_exact_stream(&mut tls, &mut len_buf)
                .await
                .unwrap_or_else(|e| panic!("read len: {e}"));
            let qlen = usize::from(u16::from_be_bytes(len_buf));
            let mut q = vec![0_u8; qlen];
            read_exact_stream(&mut tls, &mut q)
                .await
                .unwrap_or_else(|e| panic!("read query: {e}"));

            let mut resp = Vec::new();
            resp.extend_from_slice(&[
                *q.first().unwrap_or(&0),
                *q.get(1).unwrap_or(&0),
                0x81,
                0x80,
                0,
                1,
                0,
                1,
                0,
                0,
                0,
                0,
            ]);
            if let Some(qsec) = q.get(12..) {
                resp.extend_from_slice(qsec);
            }
            resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
            resp.extend_from_slice(&42_u32.to_be_bytes()); // TTL = 42s
            resp.extend_from_slice(&[0, 4, 93, 184, 216, 34]);
            let rlen = u16::try_from(resp.len()).unwrap_or(0);
            let mut framed = Vec::with_capacity(resp.len().saturating_add(2));
            framed.extend_from_slice(&rlen.to_be_bytes());
            framed.extend_from_slice(&resp);
            write_all_stream(&mut tls, &framed)
                .await
                .unwrap_or_else(|e| panic!("write resp: {e}"));
            let _ = tls.flush().await;
            negotiated
        });

        let ep = DotEndpoint {
            connect_addr: SocketAddr::from(([127, 0, 0, 1], 853)),
            tls_server_name: "dot.example".to_owned(),
        };
        let ips = exchange_dot_query(cli_pipe, &cli_cfg, &ep, 0xCAFE, "example.org", DNS_TYPE_A)
            .await
            .unwrap_or_else(|e| panic!("dot query: {e}"));
        assert_eq!(ips, vec![IpAddr::from([93, 184, 216, 34])]);

        let negotiated_alpn = srv_task.await.unwrap_or(None);
        assert_eq!(negotiated_alpn.as_deref(), Some(b"dot".as_slice()));
    }

    #[test]
    fn decode_dns_response_with_ttl_extracts_min_ttl_and_treats_msb_as_zero() {
        let q = encode_dns_query(0x1357, "ttl.example", DNS_TYPE_A)
            .unwrap_or_else(|e| panic!("encode: {e}"));
        let qsec = q.get(12..).unwrap_or(&[]);

        let mut resp = Vec::new();
        resp.extend_from_slice(&0x1357_u16.to_be_bytes());
        resp.extend_from_slice(&0x8180_u16.to_be_bytes());
        resp.extend_from_slice(&1_u16.to_be_bytes());
        resp.extend_from_slice(&2_u16.to_be_bytes());
        resp.extend_from_slice(&0_u16.to_be_bytes());
        resp.extend_from_slice(&0_u16.to_be_bytes());
        resp.extend_from_slice(qsec);
        // Answer 1: TTL = 120s
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        resp.extend_from_slice(&120_u32.to_be_bytes());
        resp.extend_from_slice(&[0, 4, 203, 0, 113, 1]);
        // Answer 2: TTL = 15s
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        resp.extend_from_slice(&15_u32.to_be_bytes());
        resp.extend_from_slice(&[0, 4, 203, 0, 113, 2]);

        let decoded =
            decode_dns_response_for_query_with_ttl(0x1357, "ttl.example", DNS_TYPE_A, &resp)
                .unwrap_or_else(|e| panic!("decode: {e}"));
        assert_eq!(
            decoded.addrs,
            vec![
                IpAddr::from([203, 0, 113, 1]),
                IpAddr::from([203, 0, 113, 2])
            ]
        );
        assert_eq!(decoded.min_ttl_secs, Some(15));

        // RFC 2181: MSB set in TTL must be treated as 0.
        let mut resp_msb = Vec::new();
        resp_msb.extend_from_slice(&0x1357_u16.to_be_bytes());
        resp_msb.extend_from_slice(&0x8180_u16.to_be_bytes());
        resp_msb.extend_from_slice(&1_u16.to_be_bytes());
        resp_msb.extend_from_slice(&1_u16.to_be_bytes());
        resp_msb.extend_from_slice(&0_u16.to_be_bytes());
        resp_msb.extend_from_slice(&0_u16.to_be_bytes());
        resp_msb.extend_from_slice(qsec);
        resp_msb.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        resp_msb.extend_from_slice(&0x8000_003C_u32.to_be_bytes());
        resp_msb.extend_from_slice(&[0, 4, 203, 0, 113, 3]);
        let decoded_msb =
            decode_dns_response_for_query_with_ttl(0x1357, "ttl.example", DNS_TYPE_A, &resp_msb)
                .unwrap_or_else(|e| panic!("decode msb: {e}"));
        assert_eq!(decoded_msb.min_ttl_secs, Some(0));
    }
}
