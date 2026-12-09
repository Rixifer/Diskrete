//! HTTP request origin, DNS-rebinding (`Host`), trusted reverse proxy CIDR,
//! CSRF (`Origin` / `Sec-Fetch-Site` / `SameSite=Strict`), and save-root security policy.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path, PathBuf};

use bt_state::sanitize_resume_save_path;
use serde::{Deserialize, Serialize};

use crate::error::ControlError;
use crate::{ApiError, RbacScope};

pub(crate) const fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

/// Parsed IPv4 or IPv6 CIDR prefix for `trusted_proxy_cidrs` matching.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CidrPrefix {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl CidrPrefix {
    /// Parses `<ip>/<prefix>` CIDR notation strictly.
    pub fn parse(cidr: &str) -> Result<Self, ControlError> {
        let Some((ip_str, prefix_str)) = cidr.trim().split_once('/') else {
            return Err(ControlError::BadRequest(format!(
                "invalid CIDR '{cidr}': missing '/'"
            )));
        };
        let ip: IpAddr = ip_str
            .trim()
            .parse()
            .map_err(|_| ControlError::BadRequest(format!("invalid CIDR IP '{ip_str}'")))?;
        let prefix_len: u32 = prefix_str
            .trim()
            .parse()
            .map_err(|_| ControlError::BadRequest(format!("invalid CIDR prefix '{prefix_str}'")))?;
        match ip {
            IpAddr::V4(v4) => {
                if prefix_len > 32 {
                    return Err(ControlError::BadRequest(format!(
                        "IPv4 CIDR prefix /{prefix_len} > 32"
                    )));
                }
                let mask = if prefix_len == 0 {
                    0_u32
                } else {
                    !0_u32 << 32_u32.saturating_sub(prefix_len)
                };
                Ok(Self::V4 {
                    network: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                if prefix_len > 128 {
                    return Err(ControlError::BadRequest(format!(
                        "IPv6 CIDR prefix /{prefix_len} > 128"
                    )));
                }
                let mask = if prefix_len == 0 {
                    0_u128
                } else {
                    !0_u128 << 128_u32.saturating_sub(prefix_len)
                };
                Ok(Self::V6 {
                    network: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    /// Returns `true` if `ip` (after IPv4-mapped IPv6 normalization) matches this prefix.
    #[must_use]
    pub fn contains(self, ip: IpAddr) -> bool {
        match (self, normalize_ip(ip)) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == network,
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == network,
            (Self::V6 { network, mask }, IpAddr::V4(v4)) => {
                let mapped: Ipv6Addr = Ipv4Addr::from(u32::from(v4)).to_ipv6_mapped();
                (u128::from(mapped) & mask) == network
            }
            _ => false,
        }
    }
}

/// Explicit forwarding header accepted from `trusted_proxy_cidrs` (all others ignored).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustedProxyHeader {
    /// Do not honor any forwarding header (`default`, fail closed).
    #[default]
    None,
    /// Honor only `X-Forwarded-For`.
    XForwardedFor,
    /// Honor only `X-Real-IP`.
    XRealIp,
    /// Honor only RFC 7239 `Forwarded`.
    Forwarded,
}

/// Transport kind for a secondary overlay control-plane endpoint advertised in Dual-QR pairing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OverlayTransportKind {
    Tailscale,
    WireGuard,
    Custom,
}

/// Explicit remote overlay authority (`host[:port]`) advertised alongside local LAN pairing.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct OverlayAuthority {
    pub label: String,
    pub kind: OverlayTransportKind,
    pub authority: String,
}

impl OverlayAuthority {
    /// Parses `[label=]host[:port]` (supporting bracketed IPv6, Tailscale `.ts.net` / CGNAT, and
    /// WireGuard endpoints) while rejecting whitespace, userinfo (`@`), and URL paths.
    pub fn parse(spec: &str) -> Result<Self, ControlError> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(ControlError::BadRequest(
                "overlay authority specification cannot be empty".to_owned(),
            ));
        }
        let (explicit_label, raw_auth) = match trimmed.split_once('=') {
            Some((lbl, auth)) => (Some(lbl.trim()), auth.trim()),
            None => (None, trimmed),
        };
        let norm_auth = raw_auth.to_ascii_lowercase();
        let Some((host, _port)) = parse_host_authority(&norm_auth) else {
            return Err(ControlError::BadRequest(format!(
                "invalid overlay authority '{raw_auth}': expected host[:port] without path or '@'"
            )));
        };
        if let Ok(ip) = host.parse::<IpAddr>()
            && (ip.is_unspecified() || ip.is_multicast())
        {
            return Err(ControlError::BadRequest(format!(
                "overlay authority IP '{ip}' cannot be unspecified or multicast"
            )));
        }

        let kind = classify_overlay_kind(explicit_label, host);
        let label = match explicit_label {
            Some(lbl) => {
                if lbl.is_empty()
                    || lbl.len() > 32
                    || !lbl
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b' '))
                {
                    return Err(ControlError::BadRequest(format!(
                        "invalid overlay label '{lbl}'"
                    )));
                }
                lbl.to_owned()
            }
            None => match kind {
                OverlayTransportKind::Tailscale => "Tailscale".to_owned(),
                OverlayTransportKind::WireGuard => "WireGuard".to_owned(),
                OverlayTransportKind::Custom => "Overlay".to_owned(),
            },
        };

        Ok(Self {
            label,
            kind,
            authority: norm_auth,
        })
    }

    /// Returns the parsed IP address if `self.authority` specifies an IP literal.
    #[must_use]
    pub fn host_ip(&self) -> Option<IpAddr> {
        let (host, _) = parse_host_authority(&self.authority)?;
        host.parse::<IpAddr>().ok()
    }
}

fn classify_overlay_kind(explicit_label: Option<&str>, host: &str) -> OverlayTransportKind {
    if let Some(lbl) = explicit_label {
        let lower = lbl.to_ascii_lowercase();
        if lower.starts_with("tailscale") || lower == "ts" || lower.starts_with("ts-") {
            return OverlayTransportKind::Tailscale;
        }
        if lower.starts_with("wireguard") || lower == "wg" || lower.starts_with("wg-") {
            return OverlayTransportKind::WireGuard;
        }
    }
    if host.ends_with(".ts.net") {
        return OverlayTransportKind::Tailscale;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        match normalize_ip(ip) {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                if o[0] == 100 && (o[1] & 0xC0) == 64 {
                    return OverlayTransportKind::Tailscale;
                }
            }
            IpAddr::V6(v6) => {
                let segs = v6.segments();
                if segs[0] == 0xFD7A && segs[1] == 0x115C && segs[2] == 0xA1E0 {
                    return OverlayTransportKind::Tailscale;
                }
            }
        }
    }
    OverlayTransportKind::Custom
}

/// Runtime security policy protecting `bt-api` against DNS rebinding, CSRF,
/// untrusted proxy spoofing, and arbitrary-directory escape.
#[derive(Clone, Debug, Default)]
pub struct SecurityConfig {
    /// Strict `Host` allowlist for DNS-rebinding defense (normalized lowercase `host` or `host:port`).
    pub allowed_hosts: Vec<String>,
    /// Explicit CORS / WebSocket / mutation `Origin` allowlist (`scheme://host[:port]`).
    pub allowed_origins: Vec<String>,
    /// Optional canonical reverse-proxy public base URL (e.g. `https://remote.example.com/bt`).
    pub base_url: Option<String>,
    /// Only connections whose direct remote IP matches one of these CIDRs may supply
    /// the forwarding header selected by [`Self::trusted_proxy_header`].
    pub trusted_proxy_cidrs: Vec<CidrPrefix>,
    /// Explicit header honored from `trusted_proxy_cidrs`; defaults to [`TrustedProxyHeader::None`].
    pub trusted_proxy_header: TrustedProxyHeader,
    /// Pre-approved download roots enforced for `StandardRemote` and `DesktopUi` mutations.
    pub approved_save_roots: Vec<PathBuf>,
    /// Whether `StandardRemote` is permitted to pass `delete_files=true` on remove.
    /// Defaults strictly to `false` (files retained unless `Admin`).
    pub allow_standard_remote_delete_files: bool,
    /// When `true`, owner-only Local IPC requests without an `Authorization` / session credential
    /// fail closed with `401 Unauthorized` instead of receiving `RbacScope::Admin`.
    pub require_local_ipc_auth: bool,
    /// When `true`, exposes opt-in qBittorrent Web API v2 compatibility endpoints under `/api/v2/*`.
    /// Strictly disabled (`false`) by default.
    pub enable_qbt_compat: bool,
    /// Optional explicit Tailscale / WireGuard / overlay control-plane endpoints advertised in
    /// Dual-QR pairing tickets and admitted into `allowed_hosts` / `allowed_origins`.
    pub overlay_authorities: Vec<OverlayAuthority>,
}

impl SecurityConfig {
    /// Parses a `BASE_URL` (returning normalized `(scheme, authority, path_prefix)`), rejecting
    /// userinfo (`@`), query/fragment, or non-http(s) schemes.
    pub fn normalized_base_origin_and_prefix(
        &self,
    ) -> Result<Option<(String, String)>, ControlError> {
        let Some(ref raw) = self.base_url else {
            return Ok(None);
        };
        let trimmed = raw.trim().trim_end_matches('/');
        let (scheme, rest) = trimmed.split_once("://").ok_or_else(|| {
            ControlError::BadRequest(format!("invalid BASE_URL '{raw}': missing scheme"))
        })?;
        let scheme_l = scheme.to_ascii_lowercase();
        if scheme_l != "https" && scheme_l != "http" {
            return Err(ControlError::BadRequest(format!(
                "invalid BASE_URL scheme '{scheme}': expected https or http"
            )));
        }
        if rest.is_empty() || rest.contains('@') || rest.contains('?') || rest.contains('#') {
            return Err(ControlError::BadRequest(format!(
                "invalid BASE_URL authority/query: '{raw}'"
            )));
        }
        let (authority, prefix) = match rest.split_once('/') {
            Some((auth, path)) => {
                let p = if path.is_empty() {
                    String::new()
                } else {
                    format!("/{}", path.trim_matches('/'))
                };
                (auth.to_ascii_lowercase(), p)
            }
            None => (rest.to_ascii_lowercase(), String::new()),
        };
        if authority.is_empty() {
            return Err(ControlError::BadRequest(
                "BASE_URL host authority cannot be empty".to_owned(),
            ));
        }
        Ok(Some((format!("{scheme_l}://{authority}"), prefix)))
    }

    /// Strips configured `BASE_URL` path prefix (when present and boundary-matched) before routing.
    #[must_use]
    pub fn strip_base_path<'a>(&self, req_path: &'a str) -> &'a str {
        if let Ok(Some((_, prefix))) = self.normalized_base_origin_and_prefix()
            && !prefix.is_empty()
            && let Some(stripped) = req_path.strip_prefix(&prefix)
            && (stripped.is_empty() || stripped.starts_with('/'))
        {
            return if stripped.is_empty() { "/" } else { stripped };
        }
        req_path
    }

    /// Resolves effective client IP for rate limiting & auditing, ignoring forwarding
    /// headers unless `direct_peer_ip` matches `trusted_proxy_cidrs` AND honoring ONLY
    /// the single header explicitly selected by `trusted_proxy_header`.
    #[must_use]
    pub fn resolve_client_ip(
        &self,
        direct_peer_ip: IpAddr,
        headers: &BTreeMap<String, String>,
    ) -> IpAddr {
        let norm_peer = normalize_ip(direct_peer_ip);
        let is_trusted_proxy = self
            .trusted_proxy_cidrs
            .iter()
            .any(|cidr| cidr.contains(norm_peer));
        if !is_trusted_proxy {
            return norm_peer;
        }

        match self.trusted_proxy_header {
            TrustedProxyHeader::None => norm_peer,
            TrustedProxyHeader::XForwardedFor => {
                if let Some(xff) = headers.get("x-forwarded-for") {
                    let parts: Vec<&str> = xff.split(',').map(str::trim).collect();
                    for item in parts.into_iter().rev() {
                        if let Ok(ip) = item.parse::<IpAddr>() {
                            let norm = normalize_ip(ip);
                            if !self.trusted_proxy_cidrs.iter().any(|c| c.contains(norm)) {
                                return norm;
                            }
                        }
                    }
                }
                norm_peer
            }
            TrustedProxyHeader::XRealIp => {
                if let Some(xri) = headers.get("x-real-ip")
                    && let Ok(ip) = xri.trim().parse::<IpAddr>()
                {
                    let norm = normalize_ip(ip);
                    if !self.trusted_proxy_cidrs.iter().any(|c| c.contains(norm)) {
                        return norm;
                    }
                }
                norm_peer
            }
            TrustedProxyHeader::Forwarded => {
                if let Some(fwd) = headers.get("forwarded") {
                    for seg in fwd.split(',').rev() {
                        for kv in seg.split(';') {
                            if let Some((k, v)) = kv.trim().split_once('=')
                                && k.trim().eq_ignore_ascii_case("for")
                                && let Some(ip) = parse_forwarded_for_ip(v)
                            {
                                let norm = normalize_ip(ip);
                                if !self.trusted_proxy_cidrs.iter().any(|c| c.contains(norm)) {
                                    return norm;
                                }
                            }
                        }
                    }
                }
                norm_peer
            }
        }
    }

    /// Enforces strict `Host` header validation against DNS-rebinding attacks.
    pub fn validate_host_header(
        &self,
        host_header: Option<&str>,
        is_local_ipc: bool,
    ) -> Result<String, ControlError> {
        let raw_host = host_header
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .ok_or(ControlError::Api(ApiError::HostOrOriginRejected))?;
        let norm = raw_host.to_ascii_lowercase();
        let Some((host_only, req_port)) = parse_host_authority(&norm) else {
            return Err(ControlError::Api(ApiError::HostOrOriginRejected));
        };

        if is_local_ipc && matches!(host_only, "localhost" | "127.0.0.1" | "::1" | "ipc.local") {
            return Ok(norm);
        }

        let base_host = self
            .normalized_base_origin_and_prefix()
            .ok()
            .flatten()
            .and_then(|(origin, _)| origin.split_once("://").map(|(_, a)| a.to_owned()));

        let host_matches_rule = |rule: &str| -> bool {
            let rule_l = rule.trim().to_ascii_lowercase();
            let Some((allowed_host, allowed_port)) = parse_host_authority(&rule_l) else {
                return false;
            };
            if host_only != allowed_host {
                return false;
            }
            match allowed_port {
                Some(p) => req_port == Some(p),
                None => true,
            }
        };

        let matched = self
            .allowed_hosts
            .iter()
            .any(|allowed| host_matches_rule(allowed))
            || base_host.as_deref().is_some_and(host_matches_rule);

        if matched {
            Ok(norm)
        } else {
            Err(ControlError::Api(ApiError::HostOrOriginRejected))
        }
    }

    /// Enforces `Origin` + `Sec-Fetch-Site` + `Content-Type` CSRF defenses.
    pub fn validate_csrf_and_origin(
        &self,
        method: &str,
        validated_host: &str,
        headers: &BTreeMap<String, String>,
        is_local_ipc: bool,
        auth_via_cookie: bool,
        is_websocket_upgrade: bool,
    ) -> Result<(), ControlError> {
        if let Some(sfs) = headers.get("sec-fetch-site") {
            let sfs_l = sfs.trim().to_ascii_lowercase();
            let is_mutation = !matches!(method, "GET" | "HEAD" | "OPTIONS");
            if sfs_l == "cross-site"
                || ((is_mutation || is_websocket_upgrade)
                    && sfs_l != "same-origin"
                    && sfs_l != "none")
            {
                return Err(ControlError::Api(ApiError::HostOrOriginRejected));
            }
        }

        if let Some(origin) = headers.get("origin") {
            if !self.is_origin_allowed(origin.trim(), validated_host, is_local_ipc) {
                return Err(ControlError::Api(ApiError::HostOrOriginRejected));
            }
        } else if !is_local_ipc && (auth_via_cookie || is_websocket_upgrade) {
            let is_mutation = !matches!(method, "GET" | "HEAD" | "OPTIONS");
            if is_mutation || is_websocket_upgrade {
                let sfs_ok = headers
                    .get("sec-fetch-site")
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("same-origin"));
                if !sfs_ok {
                    return Err(ControlError::Api(ApiError::HostOrOriginRejected));
                }
            }
        }

        let is_mutation = matches!(method, "POST" | "PUT" | "PATCH" | "DELETE");
        if is_mutation
            && auth_via_cookie
            && let Some(ct) = headers.get("content-type")
        {
            let media_type = ct
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if matches!(
                media_type.as_str(),
                "application/x-www-form-urlencoded" | "multipart/form-data" | "text/plain"
            ) {
                return Err(ControlError::Api(ApiError::HostOrOriginRejected));
            }
        }

        Ok(())
    }

    /// Enforces origin and `Sec-Fetch-Site` defenses for the opt-in qBittorrent Web API v2
    /// routes while allowing non-browser `*arr` automation clients to send standard
    /// `application/x-www-form-urlencoded` and `multipart/form-data` mutations.
    pub fn validate_qbt_csrf_and_origin(
        &self,
        method: &str,
        validated_host: &str,
        headers: &BTreeMap<String, String>,
        is_local_ipc: bool,
    ) -> Result<(), ControlError> {
        if let Some(sfs) = headers.get("sec-fetch-site") {
            let sfs_l = sfs.trim().to_ascii_lowercase();
            let is_mutation = !matches!(method, "GET" | "HEAD" | "OPTIONS");
            if sfs_l == "cross-site" || (is_mutation && sfs_l != "same-origin" && sfs_l != "none") {
                return Err(ControlError::Api(ApiError::HostOrOriginRejected));
            }
        }

        if let Some(origin) = headers.get("origin")
            && !self.is_origin_allowed(origin.trim(), validated_host, is_local_ipc)
        {
            return Err(ControlError::Api(ApiError::HostOrOriginRejected));
        }

        let is_mutation = matches!(method, "POST" | "PUT" | "PATCH" | "DELETE");
        if is_mutation && let Some(referer) = headers.get("referer") {
            let trimmed = referer.trim();
            if !trimmed.is_empty() {
                let Some(ref_origin) = extract_origin_from_url(trimmed) else {
                    return Err(ControlError::Api(ApiError::HostOrOriginRejected));
                };
                if !self.is_origin_allowed(&ref_origin, validated_host, is_local_ipc) {
                    return Err(ControlError::Api(ApiError::HostOrOriginRejected));
                }
            }
        }

        Ok(())
    }

    fn is_origin_allowed(&self, origin: &str, validated_host: &str, is_local_ipc: bool) -> bool {
        if origin.is_empty() || origin.eq_ignore_ascii_case("null") {
            return false;
        }
        let origin_l = origin.trim_end_matches('/').to_ascii_lowercase();
        let Some((scheme, auth)) = origin_l.split_once("://") else {
            return false;
        };
        if scheme != "https" && (!is_local_ipc || scheme != "http") {
            return false;
        }
        if parse_host_authority(auth).is_none() {
            return false;
        }
        if auth == validated_host {
            return true;
        }
        if let Ok(Some((base_origin, _))) = self.normalized_base_origin_and_prefix()
            && origin_l == base_origin
        {
            return true;
        }
        self.allowed_origins.iter().any(|allowed| {
            allowed
                .trim()
                .trim_end_matches('/')
                .eq_ignore_ascii_case(&origin_l)
        })
    }

    /// Validates a requested `save_path` against traversal/safety rules and, for non-`Admin`
    /// scopes (`StandardRemote`, `DesktopUi`, etc.), strictly confines it to
    /// [`Self::approved_save_roots`].
    pub fn validate_save_path(
        &self,
        raw_path: &str,
        scope: RbacScope,
    ) -> Result<String, ControlError> {
        validate_save_path_against(raw_path, scope, &self.approved_save_roots)
    }
}

/// Validates a requested `save_path` against traversal/safety rules and, for non-`Admin`
/// scopes, strictly confines it to `approved_save_roots`.
pub fn validate_save_path_against(
    raw_path: &str,
    scope: RbacScope,
    approved_save_roots: &[PathBuf],
) -> Result<String, ControlError> {
    let sanitized = sanitize_resume_save_path(raw_path)
        .map_err(|e| ControlError::InvalidSavePath(e.to_string()))?;

    if scope == RbacScope::Admin {
        return Ok(sanitized);
    }

    if approved_save_roots.is_empty() {
        return Err(ControlError::Api(ApiError::ForbiddenScope {
            required: RbacScope::Admin,
        }));
    }

    let target_norm = resolve_lexical_or_canonical(Path::new(&sanitized));
    let contained = approved_save_roots.iter().any(|root| {
        let root_norm = resolve_lexical_or_canonical(root);
        target_norm.starts_with(&root_norm)
    });

    if contained {
        Ok(sanitized)
    } else {
        Err(ControlError::Api(ApiError::ForbiddenScope {
            required: RbacScope::Admin,
        }))
    }
}

fn parse_host_authority(auth: &str) -> Option<(&str, Option<u16>)> {
    if auth.is_empty()
        || auth.bytes().any(|b| {
            b <= 0x20 || b == 0x7F || matches!(b, b',' | b'@' | b'/' | b'\\' | b'?' | b'#')
        })
    {
        return None;
    }
    if let Some(rest) = auth.strip_prefix('[') {
        let (ip_str, after_bracket) = rest.split_once(']')?;
        if ip_str.is_empty() || ip_str.parse::<Ipv6Addr>().is_err() {
            return None;
        }
        if after_bracket.is_empty() {
            return Some((ip_str, None));
        }
        let port_str = after_bracket.strip_prefix(':')?;
        let port = parse_nonzero_u16_port(port_str)?;
        return Some((ip_str, Some(port)));
    }
    if auth.contains('[') || auth.contains(']') {
        return None;
    }
    match auth.split_once(':') {
        Some((host, port_str)) => {
            if host.is_empty() || port_str.contains(':') {
                return None;
            }
            let port = parse_nonzero_u16_port(port_str)?;
            Some((host, Some(port)))
        }
        None => Some((auth, None)),
    }
}

fn parse_nonzero_u16_port(s: &str) -> Option<u16> {
    if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = s.parse().ok()?;
    (port > 0).then_some(port)
}

fn parse_forwarded_for_ip(raw_val: &str) -> Option<IpAddr> {
    let unquoted = raw_val.trim();
    let val = if unquoted.starts_with('"') && unquoted.ends_with('"') && unquoted.len() >= 2 {
        unquoted.get(1..unquoted.len().saturating_sub(1))?
    } else {
        unquoted
    }
    .trim();
    if let Some(rest) = val.strip_prefix('[') {
        let (ip_str, after) = rest.split_once(']')?;
        if !after.is_empty() {
            let port_str = after.strip_prefix(':')?;
            let _ = parse_nonzero_u16_port(port_str)?;
        }
        return ip_str.parse::<IpAddr>().ok();
    }
    if let Ok(ip) = val.parse::<IpAddr>() {
        return Some(ip);
    }
    let (host, port_str) = val.split_once(':')?;
    let _ = parse_nonzero_u16_port(port_str)?;
    host.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
}

fn resolve_lexical_or_canonical(path: &Path) -> PathBuf {
    // Walk up until we find an existing ancestor so symlink targets inside real filesystems
    // cannot bypass approved-root containment, while preserving non-existent virtual/SimDisk paths.
    let mut suffix = Vec::new();
    let mut cur = path;
    loop {
        if let Ok(canon) = std::fs::canonicalize(cur) {
            let mut out = canon;
            for seg in suffix.into_iter().rev() {
                out.push(seg);
            }
            return normalize_lexical_path(&out);
        }
        let Some(name) = cur.file_name() else {
            break;
        };
        suffix.push(name.to_os_string());
        match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() => cur = p,
            _ => break,
        }
    }
    normalize_lexical_path(path)
}

fn extract_origin_from_url(raw_url: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    let (scheme, rest) = trimmed.split_once("://")?;
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let auth = rest.get(..auth_end)?;
    if auth.is_empty() {
        return None;
    }
    Some(format!(
        "{}://{}",
        scheme.to_ascii_lowercase(),
        auth.to_ascii_lowercase()
    ))
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}
