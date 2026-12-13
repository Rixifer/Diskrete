//! Tracker URL parser, percent-encoding, IDNA/punycode filter, and SSRF defense.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bt_metainfo::{InfoHashV1, PeerId};
use bt_net::ssrf::{
    is_always_blocked_ssrf_ip, is_internal_or_mdns_hostname, is_localhost_name,
    is_obfuscated_numeric_host, is_private_or_loopback_ssrf_ip,
};
use bt_net::{NetError, TargetEndpoint};
use bt_wire::normalize_ip;

use crate::{AnnounceRequest, TrackerError, TrackerEvent};

/// SSRF protection mode for tracker URLs and HTTP 30x redirects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SsrfPolicy {
    /// SSRF checks disabled (not recommended; testing only).
    Disabled,
    /// Blocks always-forbidden ranges (`169.254.0.0/16`, `0.0.0.0/8`, multicast, link-local)
    /// everywhere, blocks loopback/RFC1918/CGNAT/ULA on non-`/announce` paths, and blocks
    /// ALL private/loopback/metadata targets across HTTP 30x redirects.
    Standard,
    /// Strict mode: blocks ALL loopback, RFC 1918, CGNAT, ULA, link-local, and bogon targets
    /// unconditionally regardless of URL path.
    Strict,
}

/// Configuration for tracker URL validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrackerUrlPolicy {
    pub ssrf_policy: SsrfPolicy,
    pub allow_idna: bool,
    pub allow_i2p_mixed: bool,
}

impl Default for TrackerUrlPolicy {
    fn default() -> Self {
        Self {
            ssrf_policy: SsrfPolicy::Strict,
            allow_idna: false,
            allow_i2p_mixed: false,
        }
    }
}

/// Supported BitTorrent tracker transport schemes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TrackerScheme {
    Http,
    Https,
    Udp,
}

/// Parsed and validated tracker URL components.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedTrackerUrl {
    pub scheme: TrackerScheme,
    pub userinfo: Option<String>,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub query: Option<String>,
    pub path_and_query: String,
    pub is_i2p: bool,
}

impl ParsedTrackerUrl {
    /// Returns the `(scheme, lowercase_host, port)` origin tuple for redirect checks.
    #[must_use]
    pub fn origin(&self) -> (TrackerScheme, String, u16) {
        (self.scheme, self.host.to_ascii_lowercase(), self.port)
    }

    /// Formats the HTTP `Host` header, omitting standard default ports `80` / `443`.
    #[must_use]
    pub fn host_header(&self) -> String {
        let default_port = match self.scheme {
            TrackerScheme::Https => 443,
            TrackerScheme::Http | TrackerScheme::Udp => 80,
        };
        let formatted = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default_port {
            formatted
        } else {
            format!("{formatted}:{}", self.port)
        }
    }

    /// Formats the canonical URL without `userinfo` credentials for logging/final URL tracking.
    #[must_use]
    pub fn canonical_url_no_userinfo(&self) -> String {
        let scheme = match self.scheme {
            TrackerScheme::Http => "http",
            TrackerScheme::Https => "https",
            TrackerScheme::Udp => "udp",
        };
        let host_part = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let is_default = matches!(
            (self.scheme, self.port),
            (TrackerScheme::Http, 80) | (TrackerScheme::Https, 443)
        );
        if is_default {
            format!("{scheme}://{host_part}{}", self.path_and_query)
        } else {
            format!(
                "{scheme}://{host_part}:{}{}",
                self.port, self.path_and_query
            )
        }
    }

    /// Converts host + port into a [`TargetEndpoint`] without performing ambient DNS.
    #[must_use]
    pub fn target_endpoint(&self) -> TargetEndpoint {
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            TargetEndpoint::SocketAddr(SocketAddr::new(ip, self.port))
        } else {
            TargetEndpoint::HostPort {
                host: self.host.clone(),
                port: self.port,
            }
        }
    }

    /// Returns a [`TargetEndpoint`] using lowercase host so cache keys normalize cleanly.
    #[must_use]
    pub fn normalized_target_endpoint(&self) -> TargetEndpoint {
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            TargetEndpoint::SocketAddr(SocketAddr::new(normalize_ip(ip), self.port))
        } else {
            TargetEndpoint::HostPort {
                host: self.host.to_ascii_lowercase(),
                port: self.port,
            }
        }
    }
}

/// Parses tracker URL syntax (case-insensitive `http`/`https`/`udp` schemes, root `/` default).
pub fn parse_tracker_url_basic(raw: &str) -> Result<ParsedTrackerUrl, TrackerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(TrackerError::UnsupportedScheme(
            bt_metainfo::redact_tracker_url_passkey(raw),
        ));
    }

    let (scheme, rest) = if starts_with_ignore_ascii_case(trimmed, "https://") {
        (TrackerScheme::Https, trimmed.get(8..).unwrap_or(""))
    } else if starts_with_ignore_ascii_case(trimmed, "http://") {
        (TrackerScheme::Http, trimmed.get(7..).unwrap_or(""))
    } else if starts_with_ignore_ascii_case(trimmed, "udp://") {
        (TrackerScheme::Udp, trimmed.get(6..).unwrap_or(""))
    } else {
        return Err(TrackerError::UnsupportedScheme(
            bt_metainfo::redact_tracker_url_passkey(raw),
        ));
    };

    let without_fragment = rest.split('#').next().unwrap_or(rest);
    let auth_end = without_fragment
        .find(['/', '?'])
        .unwrap_or(without_fragment.len());
    let authority = without_fragment.get(..auth_end).unwrap_or("");
    let tail = without_fragment.get(auth_end..).unwrap_or("");
    if authority.is_empty() {
        let safe = bt_metainfo::redact_tracker_url_passkey(raw);
        return Err(TrackerError::Transport(NetError::InvalidEndpoint(format!(
            "missing tracker host in '{safe}'"
        ))));
    }

    let (path, query, path_and_query) = if tail.is_empty() {
        ("/".to_owned(), None, "/".to_owned())
    } else if let Some(q) = tail.strip_prefix('?') {
        ("/".to_owned(), Some(q.to_owned()), format!("/{tail}"))
    } else {
        match tail.split_once('?') {
            Some((p, q)) => (p.to_owned(), Some(q.to_owned()), tail.to_owned()),
            None => (tail.to_owned(), None, tail.to_owned()),
        }
    };

    if path_and_query.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(TrackerError::SsrfBlocked(
            "tracker URL path/query contains whitespace or control characters".to_owned(),
        ));
    }

    let (userinfo, host_port) = match authority.rsplit_once('@') {
        Some((ui, hp)) => (Some(ui.to_owned()), hp),
        None => (None, authority),
    };

    let default_port = match scheme {
        TrackerScheme::Http => Some(80_u16),
        TrackerScheme::Https => Some(443_u16),
        TrackerScheme::Udp => None,
    };

    let (host, port) = split_tracker_host_port(host_port, default_port, raw)?;
    if port == 0 {
        let safe = bt_metainfo::redact_tracker_url_passkey(raw);
        return Err(TrackerError::Transport(NetError::InvalidEndpoint(format!(
            "tracker port 0 invalid in '{safe}'"
        ))));
    }
    if host.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        let safe = bt_metainfo::redact_tracker_url_passkey(raw);
        return Err(TrackerError::Transport(NetError::InvalidEndpoint(format!(
            "invalid tracker host in '{safe}'"
        ))));
    }

    let stripped_host = host.trim_end_matches('.');
    let is_i2p = stripped_host.eq_ignore_ascii_case("i2p")
        || stripped_host
            .get(stripped_host.len().saturating_sub(4)..)
            .is_some_and(|suf| suf.eq_ignore_ascii_case(".i2p"));

    Ok(ParsedTrackerUrl {
        scheme,
        userinfo,
        host,
        port,
        path,
        query,
        path_and_query,
        is_i2p,
    })
}

/// Parses and validates a tracker URL against IDNA, pre-baked query args, and SSRF rules.
pub fn validate_tracker_url(
    raw: &str,
    policy: &TrackerUrlPolicy,
) -> Result<ParsedTrackerUrl, TrackerError> {
    let parsed = parse_tracker_url_basic(raw)?;
    validate_parsed_tracker_url(&parsed, policy, false)?;
    Ok(parsed)
}

/// Resolves and validates an HTTP 30x redirect `Location` against IDNA, SSRF, scheme,
/// and cross-origin credential stripping.
pub fn validate_redirect_url(
    base: &ParsedTrackerUrl,
    location: &str,
    policy: &TrackerUrlPolicy,
) -> Result<ParsedTrackerUrl, TrackerError> {
    let trimmed = location.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(TrackerError::SsrfBlocked(
            "empty or whitespace/control-character redirect Location".to_owned(),
        ));
    }

    let mut next = if trimmed.contains("://") {
        let parsed = parse_tracker_url_basic(trimmed)?;
        if !matches!(parsed.scheme, TrackerScheme::Http | TrackerScheme::Https) {
            return Err(TrackerError::UnsupportedScheme(
                bt_metainfo::redact_tracker_url_passkey(trimmed),
            ));
        }
        if base.scheme == TrackerScheme::Https && parsed.scheme != TrackerScheme::Https {
            let safe = bt_metainfo::redact_tracker_url_passkey(trimmed);
            return Err(TrackerError::SsrfBlocked(format!(
                "HTTPS to HTTP redirect downgrade blocked: '{safe}'"
            )));
        }
        parsed
    } else if let Some(scheme_rel) = trimmed.strip_prefix("//") {
        let prefix = match base.scheme {
            TrackerScheme::Https => "https://",
            TrackerScheme::Http | TrackerScheme::Udp => "http://",
        };
        parse_tracker_url_basic(&format!("{prefix}{scheme_rel}"))?
    } else {
        let clean_rel = trimmed.split('#').next().unwrap_or(trimmed);
        let (path, query, path_and_query) = if clean_rel.is_empty() {
            (base.path.clone(), None, base.path.clone())
        } else if clean_rel.starts_with('/') {
            match clean_rel.split_once('?') {
                Some((p, q)) => (p.to_owned(), Some(q.to_owned()), clean_rel.to_owned()),
                None => (clean_rel.to_owned(), None, clean_rel.to_owned()),
            }
        } else if let Some(q) = clean_rel.strip_prefix('?') {
            (
                base.path.clone(),
                Some(q.to_owned()),
                format!("{}{clean_rel}", base.path),
            )
        } else {
            let dir = match base.path.rfind('/') {
                Some(idx) => base.path.get(..idx.saturating_add(1)).unwrap_or("/"),
                None => "/",
            };
            let joined = format!("{dir}{clean_rel}");
            match joined.split_once('?') {
                Some((p, q)) => (p.to_owned(), Some(q.to_owned()), joined),
                None => (joined.clone(), None, joined),
            }
        };
        if path_and_query.bytes().any(|b| b <= 0x20 || b == 0x7F) {
            return Err(TrackerError::SsrfBlocked(
                "redirect target contains whitespace or control characters".to_owned(),
            ));
        }
        ParsedTrackerUrl {
            scheme: base.scheme,
            userinfo: base.userinfo.clone(),
            host: base.host.clone(),
            port: base.port,
            path,
            query,
            path_and_query,
            is_i2p: base.is_i2p,
        }
    };

    if next.origin() != base.origin() {
        next.userinfo = None;
    }

    validate_parsed_tracker_url(&next, policy, true)?;
    Ok(next)
}

fn validate_parsed_tracker_url(
    parsed: &ParsedTrackerUrl,
    policy: &TrackerUrlPolicy,
    is_redirect: bool,
) -> Result<(), TrackerError> {
    if !policy.allow_idna {
        check_no_idna_punycode(&parsed.host)?;
    }
    if let Some(ref query) = parsed.query {
        check_no_prebaked_query_params(query)?;
    }
    validate_ssrf_host_and_path(&parsed.host, &parsed.path, policy.ssrf_policy, is_redirect)?;
    Ok(())
}

/// Checks a hostname against non-ASCII / punycode (`xn--`) IDNA homograph policies.
pub fn check_no_idna_punycode(host: &str) -> Result<(), TrackerError> {
    if !host.is_ascii() {
        return Err(TrackerError::IdnaBlocked(host.to_owned()));
    }
    for label in host.trim_end_matches('.').split('.') {
        if label.len() >= 4
            && label
                .get(..4)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("xn--"))
        {
            return Err(TrackerError::IdnaBlocked(host.to_owned()));
        }
    }
    Ok(())
}

/// Rejects pre-baked `?info_hash=` or `?event=` query parameters case-insensitively.
pub fn check_no_prebaked_query_params(query: &str) -> Result<(), TrackerError> {
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let raw_key = pair.split_once('=').map_or(pair, |(k, _)| k);
        let decoded_key = percent_decode_ascii_lossy(raw_key);
        if decoded_key.eq_ignore_ascii_case("info_hash")
            || decoded_key.eq_ignore_ascii_case("event")
        {
            return Err(TrackerError::SsrfBlocked(format!(
                "pre-baked '{raw_key}' query parameter blocked"
            )));
        }
    }
    Ok(())
}

/// Validates a host literal or hostname against SSRF policies for `path` and `is_redirect`.
pub fn validate_ssrf_host_and_path(
    host: &str,
    path: &str,
    policy: SsrfPolicy,
    is_redirect: bool,
) -> Result<(), TrackerError> {
    if policy == SsrfPolicy::Disabled {
        return Ok(());
    }
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');

    if let Ok(ip) = clean.parse::<IpAddr>() {
        return validate_ssrf_ip(ip, path, policy, is_redirect);
    }

    if is_localhost_name(clean) {
        if is_redirect || policy == SsrfPolicy::Strict || path != "/announce" {
            let safe_path = redact_path_for_error(path);
            return Err(TrackerError::SsrfBlocked(format!(
                "loopback hostname '{host}' blocked on path '{safe_path}'"
            )));
        }
        return Ok(());
    }

    if (policy == SsrfPolicy::Strict || is_redirect) && is_internal_or_mdns_hostname(clean) {
        let safe_path = redact_path_for_error(path);
        return Err(TrackerError::SsrfBlocked(format!(
            "internal/local hostname '{host}' blocked on path '{safe_path}'"
        )));
    }

    // Block obfuscated non-canonical IP representations (octal `0177.0.0.1`, decimal `2130706433`, hex `0x7f000001`).
    if is_obfuscated_numeric_host(clean) {
        return Err(TrackerError::SsrfBlocked(format!(
            "ambiguous numeric host '{host}' blocked"
        )));
    }

    Ok(())
}

/// Validates a host before handing it to a remote proxy (`proxy_hostnames=true`) for
/// resolution/connection (`[Daybreak Proxy SSRF]`), rejecting literal loopback/RFC1918/link-local/ULA
/// IPs, `localhost`, `.localhost`, `.local`, `.internal`, `.home.arpa`, obfuscated IPs, and
/// single-label intranet hostnames even when `/announce` would permit Clearnet loopback tests.
pub fn validate_proxy_remote_dns_host(host: &str, policy: SsrfPolicy) -> Result<(), TrackerError> {
    if policy == SsrfPolicy::Disabled {
        return Ok(());
    }
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if clean.is_empty() {
        return Err(TrackerError::SsrfBlocked(
            "empty host blocked under proxy SSRF policy".to_owned(),
        ));
    }

    if let Ok(ip) = clean.parse::<IpAddr>() {
        let norm = normalize_ip(ip);
        if is_always_blocked_ssrf_ip(norm) || is_private_or_loopback_ssrf_ip(norm) {
            return Err(TrackerError::SsrfBlocked(format!(
                "private/loopback/link-local/ULA IP {ip} blocked under proxy SSRF policy"
            )));
        }
        return Ok(());
    }

    if is_localhost_name(clean) || is_internal_or_mdns_hostname(clean) || !clean.contains('.') {
        return Err(TrackerError::SsrfBlocked(format!(
            "local/internal/single-label hostname '{host}' blocked under proxy_hostnames=true"
        )));
    }

    if is_obfuscated_numeric_host(clean) {
        return Err(TrackerError::SsrfBlocked(format!(
            "ambiguous numeric host '{host}' blocked under proxy_hostnames=true"
        )));
    }

    Ok(())
}

/// Validates a numeric IP address (including DNS-resolved IPs) against SSRF policies.
///
/// The address-range classification itself is shared with `bt-net`'s HTTP client
/// (`bt_net::ssrf`); only the path / redirect policy below is tracker-specific.
pub fn validate_ssrf_ip(
    ip: IpAddr,
    path: &str,
    policy: SsrfPolicy,
    is_redirect: bool,
) -> Result<(), TrackerError> {
    if policy == SsrfPolicy::Disabled {
        return Ok(());
    }
    let norm = normalize_ip(ip);

    if is_always_blocked_ssrf_ip(norm) {
        return Err(TrackerError::SsrfBlocked(format!(
            "forbidden link-local/metadata/unspecified/multicast IP {ip}"
        )));
    }

    if is_private_or_loopback_ssrf_ip(norm)
        && (is_redirect || policy == SsrfPolicy::Strict || path != "/announce")
    {
        let safe_path = redact_path_for_error(path);
        return Err(TrackerError::SsrfBlocked(format!(
            "private/loopback IP {ip} blocked (path='{safe_path}', redirect={is_redirect})"
        )));
    }

    Ok(())
}

fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    haystack.len() >= prefix.len()
        && haystack
            .get(..prefix.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
}

fn redact_path_for_error(path: &str) -> String {
    let synthetic = format!("https://tracker.invalid{path}");
    let redacted = bt_metainfo::redact_tracker_url_passkey(&synthetic);
    redacted
        .strip_prefix("https://tracker.invalid")
        .unwrap_or("[REDACTED]")
        .to_owned()
}

fn split_tracker_host_port(
    authority: &str,
    default_port: Option<u16>,
    raw_url: &str,
) -> Result<(String, u16), TrackerError> {
    let safe_url = bt_metainfo::redact_tracker_url_passkey(raw_url);
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return Err(TrackerError::Transport(NetError::InvalidEndpoint(format!(
            "empty authority in '{safe_url}'"
        ))));
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ip_str, tail)) = rest.split_once(']') else {
            return Err(TrackerError::Transport(NetError::InvalidEndpoint(format!(
                "unclosed IPv6 bracket in '{safe_url}'"
            ))));
        };
        if ip_str.is_empty() {
            return Err(TrackerError::Transport(NetError::InvalidEndpoint(format!(
                "empty IPv6 literal in '{safe_url}'"
            ))));
        }
        if tail.is_empty() {
            let port = default_port.ok_or_else(|| {
                TrackerError::Transport(NetError::InvalidEndpoint(format!(
                    "missing UDP port in '{safe_url}'"
                )))
            })?;
            return Ok((ip_str.to_owned(), port));
        }
        let port_str = tail.strip_prefix(':').ok_or_else(|| {
            TrackerError::Transport(NetError::InvalidEndpoint(format!(
                "invalid IPv6 port separator in '{safe_url}'"
            )))
        })?;
        let port = port_str.parse::<u16>().map_err(|_| {
            TrackerError::Transport(NetError::InvalidEndpoint(format!(
                "invalid port '{port_str}' in '{safe_url}'"
            )))
        })?;
        return Ok((ip_str.to_owned(), port));
    }

    if let Ok(v6) = trimmed.parse::<Ipv6Addr>() {
        let port = default_port.ok_or_else(|| {
            TrackerError::Transport(NetError::InvalidEndpoint(format!(
                "missing UDP port in '{safe_url}'"
            )))
        })?;
        return Ok((v6.to_string(), port));
    }

    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if host.is_empty() {
            return Err(TrackerError::Transport(NetError::InvalidEndpoint(format!(
                "missing host in '{safe_url}'"
            ))));
        }
        let port = port_str.parse::<u16>().map_err(|_| {
            TrackerError::Transport(NetError::InvalidEndpoint(format!(
                "invalid port '{port_str}' in '{safe_url}'"
            )))
        })?;
        return Ok((host.to_owned(), port));
    }

    let port = default_port.ok_or_else(|| {
        TrackerError::Transport(NetError::InvalidEndpoint(format!(
            "missing UDP port in '{safe_url}'"
        )))
    })?;
    Ok((trimmed.to_owned(), port))
}

fn percent_decode_ascii_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0_usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'%'
            && let (Some(&h1), Some(&h2)) = (
                bytes.get(i.saturating_add(1)),
                bytes.get(i.saturating_add(2)),
            )
            && let (Some(d1), Some(d2)) = (hex_val(h1), hex_val(h2))
        {
            out.push(char::from((d1 << 4) | d2));
            i = i.saturating_add(3);
            continue;
        }
        out.push(char::from(b));
        i = i.saturating_add(1);
    }
    out
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

/// Percent-encodes arbitrary bytes per RFC 3986 (`A-Z a-z 0-9 - _ . ~` unencoded).
#[must_use]
pub fn percent_encode_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len().saturating_mul(3));
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            let hi = usize::from(b >> 4);
            let lo = usize::from(b & 0x0F);
            if let (Some(&c1), Some(&c2)) = (HEX.get(hi), HEX.get(lo)) {
                out.push(char::from(c1));
                out.push(char::from(c2));
            }
        }
    }
    out
}

/// Percent-encodes a UTF-8 string parameter value.
#[must_use]
pub fn percent_encode_str(s: &str) -> String {
    percent_encode_bytes(s.as_bytes())
}

/// Optional privacy-scrubbed fields appended to an HTTP tracker announce query.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HttpAnnounceExtras<'a> {
    pub reported_port: u16,
    pub key: Option<u32>,
    pub tracker_id: Option<&'a str>,
    pub announce_ip: Option<&'a str>,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

/// Formats an HTTP tracker announce `path?query` string with RFC 3986 percent-encoded
/// `info_hash`, `peer_id`, `trackerid`, and optional `&ipv4=` / `&ipv6=`.
#[must_use]
pub fn build_http_announce_path_and_query(
    base_path_and_query: &str,
    req: &AnnounceRequest,
    extras: &HttpAnnounceExtras<'_>,
) -> String {
    let sep = if base_path_and_query.contains('?') {
        if base_path_and_query.ends_with('?') || base_path_and_query.ends_with('&') {
            ""
        } else {
            "&"
        }
    } else {
        "?"
    };

    let ih = percent_encode_bytes(&req.info_hash.0);
    let pid = percent_encode_bytes(&req.peer_id.0);
    let compact_flag: u8 = u8::from(req.compact);
    let numwant = if req.event == TrackerEvent::Stopped {
        0
    } else {
        req.numwant
    };

    let mut out = format!(
        "{base_path_and_query}{sep}info_hash={ih}&peer_id={pid}&port={}&uploaded={}&downloaded={}&left={}&compact={compact_flag}&numwant={numwant}",
        extras.reported_port, req.uploaded, req.downloaded, req.left
    );

    match req.event {
        TrackerEvent::None => {}
        TrackerEvent::Started => out.push_str("&event=started"),
        TrackerEvent::Completed => out.push_str("&event=completed"),
        TrackerEvent::Stopped => out.push_str("&event=stopped"),
    }

    if let Some(key) = extras.key {
        out.push_str(&format!("&key={key:08X}"));
    }
    if let Some(tid) = extras.tracker_id
        && !tid.is_empty()
    {
        out.push_str("&trackerid=");
        out.push_str(&percent_encode_str(tid));
    }
    if let Some(ip) = extras.announce_ip
        && !ip.is_empty()
    {
        out.push_str("&ip=");
        out.push_str(&percent_encode_str(ip));
    }
    if let Some(v4) = extras.ipv4 {
        out.push_str("&ipv4=");
        out.push_str(&percent_encode_str(&v4.to_string()));
    }
    if let Some(v6) = extras.ipv6 {
        out.push_str("&ipv6=");
        out.push_str(&percent_encode_str(&v6.to_string()));
    }

    out
}

/// Formats an HTTP `/scrape` path+query from a parsed announce URL (`BEP 48`).
#[must_use]
pub fn derive_scrape_url(announce_url: &str) -> Option<String> {
    let parsed = parse_tracker_url_basic(announce_url).ok()?;
    let idx = parsed.path.rfind('/')?;
    let prefix = parsed.path.get(..idx.saturating_add(1))?;
    let last_seg = parsed.path.get(idx.saturating_add(1)..)?;
    let suffix = last_seg.strip_prefix("announce")?;
    let new_path = format!("{prefix}scrape{suffix}");
    let scheme = match parsed.scheme {
        TrackerScheme::Http => "http",
        TrackerScheme::Https => "https",
        TrackerScheme::Udp => return None,
    };
    let host_part = if parsed.host.contains(':') {
        format!("[{}]", parsed.host)
    } else {
        parsed.host.clone()
    };
    let query_part = match parsed.query {
        Some(ref q) if !q.is_empty() => format!("?{q}"),
        _ => String::new(),
    };
    Some(format!(
        "{scheme}://{host_part}:{}{new_path}{query_part}",
        parsed.port
    ))
}

/// Encodes `/scrape?info_hash=...` query path from a scrape base path+query and info-hashes.
#[must_use]
pub fn build_http_scrape_path_and_query(
    base_path_and_query: &str,
    hashes: &[InfoHashV1],
) -> String {
    let mut out = base_path_and_query.to_owned();
    let mut first = !base_path_and_query.contains('?');
    for ih in hashes {
        if first {
            out.push('?');
            first = false;
        } else if !out.ends_with('?') && !out.ends_with('&') {
            out.push('&');
        }
        out.push_str("info_hash=");
        out.push_str(&percent_encode_bytes(&ih.0));
    }
    out
}

/// Decodes an HTTP announce URL query string's `info_hash` and `peer_id` helper (used in tests).
#[must_use]
pub fn extract_raw_20byte_param(query: &str, param_name: &str) -> Option<[u8; 20]> {
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if k.eq_ignore_ascii_case(param_name) {
            let bytes = percent_decode_bytes(v)?;
            if bytes.len() == 20 {
                return bytes.as_slice().try_into().ok();
            }
        }
    }
    None
}

fn percent_decode_bytes(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0_usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let &h1 = bytes.get(i.saturating_add(1))?;
            let &h2 = bytes.get(i.saturating_add(2))?;
            let d1 = hex_val(h1)?;
            let d2 = hex_val(h2)?;
            out.push((d1 << 4) | d2);
            i = i.saturating_add(3);
        } else {
            out.push(b);
            i = i.saturating_add(1);
        }
    }
    Some(out)
}

/// Helper matching `PeerId` construction cleanly for request builders.
#[must_use]
pub fn peer_id_from_bytes(bytes: [u8; 20]) -> PeerId {
    PeerId(bytes)
}

#[cfg(test)]
mod sec17_18_url_tests {
    use super::*;

    #[test]
    fn tracker_url_policy_defaults_strict_and_blocks_ipv6_ssrf_spaces_and_https_downgrade() {
        assert_eq!(TrackerUrlPolicy::default().ssrf_policy, SsrfPolicy::Strict);
        let policy = TrackerUrlPolicy::default();

        // Loopback blocked by default even on /announce.
        assert!(matches!(
            validate_tracker_url("http://127.0.0.1:8080/announce", &policy),
            Err(TrackerError::SsrfBlocked(_))
        ));

        // IPv6 NAT64, 6to4, Teredo, site-local, and discard ranges blocked.
        for addr in [
            "[64:ff9b::7f00:1]",
            "[2002:7f00:0001::1]",
            "[2001:0::1]",
            "[fec0::1]",
            "[100::1]",
        ] {
            let url = format!("https://{addr}/announce");
            assert!(
                matches!(
                    validate_tracker_url(&url, &policy),
                    Err(TrackerError::SsrfBlocked(_))
                ),
                "expected SSRF block for {url}"
            );
        }

        // Redirects reject spaces, preserve/strip #fragments, and block HTTPS -> HTTP downgrades.
        let base_https = parse_tracker_url_basic("https://tracker.example/announce")
            .unwrap_or_else(|_| panic!("parse base"));
        assert!(matches!(
            validate_redirect_url(&base_https, "http://tracker.example/announce", &policy),
            Err(TrackerError::SsrfBlocked(_))
        ));
        assert!(matches!(
            validate_redirect_url(&base_https, "/announce with space", &policy),
            Err(TrackerError::SsrfBlocked(_))
        ));
        let rel_frag = validate_redirect_url(&base_https, "/v2/announce?ok=1#frag", &policy);
        assert!(rel_frag.is_ok());
        if let Ok(next) = rel_frag {
            assert_eq!(next.path_and_query, "/v2/announce?ok=1");
        }
    }
}
