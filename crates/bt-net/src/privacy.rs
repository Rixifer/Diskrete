//! Anonymous / Stealth mode wire-scrubbing and privacy policy helpers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bt_sim::DeterministicRng;

use crate::{CompartmentPolicy, DnsError, DnsResolver};

/// Canonical BEP 20 Azureus-style peer ID prefix for Diskrete (`0300` = `0.3.0`).
pub const DISKRETE_PEER_ID_PREFIX: [u8; 8] = *b"-DK0300-";

/// Canonical HTTP `User-Agent` advertised in standard and private-tracker modes.
pub const DISKRETE_USER_AGENT: &str = "Diskrete/0.3.0";

/// Canonical BEP 10 extended handshake `v` string advertised in standard and private-tracker modes.
pub const DISKRETE_BEP10_CLIENT_VERSION: &str = "Diskrete 0.3.0";

/// Canonical 4-byte DHT KRPC `v` client version advertised in standard mode.
pub const DISKRETE_DHT_VERSION: [u8; 4] = *b"DK03";

/// Client privacy / stealth mode configuration governing wire identities,
/// tracker announcements, HTTP `User-Agent`, and BEP 10 extended handshake metadata.
///
/// ## Public vs. Private Torrent `User-Agent` Rule
/// When `stealth_mode == true`:
/// - **Public torrents (`is_private == false`)**: Uses a minimal, uniform, non-mimicking
///   policy (`stealth_public_user_agent`, default empty = omit `User-Agent` header)
///   documented as anonymous-looking rather than claiming browser/curl mimicry over rustls.
/// - **Private torrents (`is_private == true`)**: Stealth identity overrides (`port=1`,
///   IP suppression, randomized `peer_id`, omitted `User-Agent`, scrubbed BEP 10 fields)
///   are disabled on private torrents so private-tracker client allowlists (`private_user_agent`
///   or `default_user_agent`), listen ports, and connectable peer behavior keep working.
///   `Proxy` and `I2pSam` compartments still suppress real local ports and addresses
///   unconditionally on every torrent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivacyPolicy {
    pub stealth_mode: bool,
    pub default_user_agent: String,
    pub stealth_public_user_agent: String,
    pub private_user_agent: Option<String>,
    pub client_peer_id_prefix: [u8; 8],
}

impl Default for PrivacyPolicy {
    fn default() -> Self {
        Self {
            stealth_mode: false,
            default_user_agent: DISKRETE_USER_AGENT.to_owned(),
            stealth_public_user_agent: String::new(),
            private_user_agent: None,
            client_peer_id_prefix: DISKRETE_PEER_ID_PREFIX,
        }
    }
}

/// Returns the HTTP `User-Agent` header value according to [`PrivacyPolicy`] and
/// whether the torrent has `private=1`.
#[must_use]
pub fn effective_user_agent(policy: &PrivacyPolicy, is_private: bool) -> &str {
    if !policy.stealth_mode {
        return &policy.default_user_agent;
    }
    if is_private {
        policy
            .private_user_agent
            .as_deref()
            .unwrap_or(&policy.default_user_agent)
    } else {
        &policy.stealth_public_user_agent
    }
}

/// Computes the listen port reported to trackers (`0` or `1` when suppressed).
///
/// Suppresses the real local listen port whenever `stealth_mode == true` or the
/// compartment routes through a `Proxy` or `I2pSam` tunnel.
#[must_use]
pub fn effective_listen_port(
    real_listen_port: u16,
    compartment: &CompartmentPolicy,
    stealth_mode: bool,
) -> u16 {
    let proxy_or_i2p = matches!(
        compartment,
        CompartmentPolicy::Proxy { .. }
            | CompartmentPolicy::I2pSam { .. }
            | CompartmentPolicy::Unconfigured
    );
    if stealth_mode || proxy_or_i2p {
        1
    } else {
        real_listen_port
    }
}

/// Scrubbed tracker announce privacy parameters (`port`, `&ip=`, `&ipv4=`, `&ipv6=`,
/// `User-Agent`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackerAnnouncePrivacy {
    pub reported_port: u16,
    /// Whether an operator-configured announce address may be sent as `&ip=`.
    ///
    /// `false` in `stealth_mode` and, regardless of stealth, whenever the compartment routes
    /// through a `Proxy` or `I2pSam` tunnel: there the configured address is the host's real
    /// address, which the tunnel exists to hide.
    pub send_announce_ip: bool,
    pub send_ipv4: bool,
    pub send_ipv6: bool,
    pub user_agent: String,
}

/// Returns `true` if `compartment` hides the host's real address behind a `Proxy` or `I2pSam`
/// tunnel, so no locally known IP may be volunteered to a tracker.
#[must_use]
pub const fn compartment_hides_local_ip(compartment: &CompartmentPolicy) -> bool {
    matches!(
        compartment,
        CompartmentPolicy::Proxy { .. }
            | CompartmentPolicy::I2pSam { .. }
            | CompartmentPolicy::Unconfigured
    )
}

/// Computes tracker announce parameters enforcing `stealth_mode`, `private=1`,
/// `event=stopped`, and compartment address-family suppression.
#[must_use]
pub fn build_tracker_announce_privacy(
    privacy: &PrivacyPolicy,
    compartment: &CompartmentPolicy,
    real_listen_port: u16,
    is_private: bool,
    is_stopped_event: bool,
) -> TrackerAnnouncePrivacy {
    build_tracker_announce_privacy_with_iface(
        privacy,
        compartment,
        real_listen_port,
        is_private,
        is_stopped_event,
        false,
    )
}

/// Computes tracker announce parameters enforcing `stealth_mode` (public torrents only),
/// `private=1`, `event=stopped`, and compartment address-family suppression.
#[must_use]
pub fn build_tracker_announce_privacy_with_iface(
    privacy: &PrivacyPolicy,
    compartment: &CompartmentPolicy,
    real_listen_port: u16,
    is_private: bool,
    is_stopped_event: bool,
    iface_has_v6: bool,
) -> TrackerAnnouncePrivacy {
    let apply_stealth = privacy.stealth_mode && !is_private;
    let reported_port = effective_listen_port(real_listen_port, compartment, apply_stealth);
    let proxy_or_i2p = compartment_hides_local_ip(compartment);
    let send_announce_ip = !apply_stealth && !proxy_or_i2p;
    let send_ip_allowed = send_announce_ip && is_private && !is_stopped_event;
    let v6_suppressed = match compartment {
        CompartmentPolicy::VpnInterface {
            address_family: crate::AddressFamilyPolicy::Ipv4Only,
            ..
        } => true,
        CompartmentPolicy::VpnInterface {
            suppress_v6_if_v4_only: true,
            ..
        } => !iface_has_v6,
        _ => false,
    };
    let v4_suppressed = matches!(
        compartment,
        CompartmentPolicy::VpnInterface {
            address_family: crate::AddressFamilyPolicy::Ipv6Only,
            ..
        }
    );

    TrackerAnnouncePrivacy {
        reported_port,
        send_announce_ip,
        send_ipv4: send_ip_allowed && !v4_suppressed,
        send_ipv6: send_ip_allowed && !v6_suppressed,
        user_agent: effective_user_agent(privacy, is_private).to_owned(),
    }
}

/// Generates a 20-byte BitTorrent `peer_id` for a specific torrent from `rng`.
///
/// For `private=1` torrents (`is_private == true`), stealth identity overrides are
/// hard-disabled and `privacy.client_peer_id_prefix` (`-DK0300-`) is always preserved.
/// For public torrents in `stealth_mode`, all 20 bytes are randomized with no client prefix.
#[must_use]
pub fn generate_peer_id_for_torrent(
    rng: &mut dyn DeterministicRng,
    privacy: &PrivacyPolicy,
    is_private: bool,
) -> [u8; 20] {
    let mut id = [0_u8; 20];
    rng.fill_bytes(&mut id);
    if (is_private || !privacy.stealth_mode)
        && let Some(prefix) = id.get_mut(..8)
    {
        prefix.copy_from_slice(&privacy.client_peer_id_prefix);
    }
    id
}

/// Generates a 20-byte BitTorrent `peer_id`.
///
/// In `stealth_mode`, ALL 20 bytes are randomized with no client prefix.
#[must_use]
pub fn generate_peer_id(rng: &mut dyn DeterministicRng, privacy: &PrivacyPolicy) -> [u8; 20] {
    generate_peer_id_for_torrent(rng, privacy, false)
}

/// Generates a 20-byte BitTorrent `peer_id` directly from the OS CSPRNG (`getrandom`),
/// failing closed on entropy error.
///
/// For `private=1` torrents (`is_private == true`), stealth identity overrides are
/// hard-disabled and `privacy.client_peer_id_prefix` (`-DK0300-`) is always preserved.
pub fn try_generate_peer_id_os(
    privacy: &PrivacyPolicy,
    is_private: bool,
) -> Result<[u8; 20], crate::NetError> {
    let mut id = [0_u8; 20];
    getrandom::fill(&mut id).map_err(|_| {
        crate::NetError::PolicyRejected("OS CSPRNG unavailable for peer_id generation".to_owned())
    })?;
    if (is_private || !privacy.stealth_mode)
        && let Some(prefix) = id.get_mut(..8)
    {
        prefix.copy_from_slice(&privacy.client_peer_id_prefix);
    }
    Ok(id)
}

/// Returns a deterministic canonical scope tag identifying the active network compartment.
#[must_use]
pub fn compartment_identity_tag(policy: &CompartmentPolicy) -> String {
    match policy {
        CompartmentPolicy::Clearnet { .. } => "clearnet".to_owned(),
        CompartmentPolicy::VpnInterface { if_name, .. } => format!("vpn:{if_name}"),
        CompartmentPolicy::Proxy {
            kind, host, port, ..
        } => {
            format!("proxy:{kind:?}:{}:{port}", host.to_ascii_lowercase())
        }
        CompartmentPolicy::I2pSam { sam_endpoint } => format!("i2p:{sam_endpoint}"),
        CompartmentPolicy::Unconfigured => "unconfigured".to_owned(),
    }
}

/// Privacy-sensitive fields of a BEP 10 extended handshake (`v`, `p`, `ipv4`, `ipv6`, `yourip`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bep10PrivacyFields {
    pub v: Option<String>,
    pub p: Option<u16>,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub yourip: Option<IpAddr>,
}

/// Scrubs identifying client version, local port, and local IP fields from BEP 10
/// extended handshake metadata when `stealth_mode == true`.
pub fn scrub_bep10_fields(fields: &mut Bep10PrivacyFields, stealth_mode: bool) {
    if stealth_mode {
        fields.v = None;
        fields.p = None;
        fields.ipv4 = None;
        fields.ipv6 = None;
    }
}

/// Scrubs sensitive outbound HTTP headers (such as `User-Agent`) according to [`PrivacyPolicy`].
///
/// When [`effective_user_agent`] is empty (default public stealth mode), removes any `User-Agent`
/// header rather than emitting an empty value or mimicking another client.
pub fn apply_privacy_http_headers(
    headers: &mut Vec<(String, String)>,
    privacy: &PrivacyPolicy,
    is_private: bool,
) {
    let ua = effective_user_agent(privacy, is_private);
    if ua.is_empty() {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case("user-agent"));
        return;
    }
    let ua_owned = ua.to_owned();
    if let Some((_, val)) = headers
        .iter_mut()
        .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
    {
        *val = ua_owned;
    } else {
        headers.push(("User-Agent".to_owned(), ua_owned));
    }
}

/// Resolves BEP 3 non-compact dictionary-model tracker peer entries without DNS leaks:
/// - If `"ip"` parses as an `IpAddr`, returns `Ok(Some(ip))` without touching DNS.
/// - If `"ip"` is a DNS hostname while `Proxy` with `proxy_hostnames == true` is active
///   (or `I2pSam`), drops the peer (`Ok(None)`) with **zero** local DNS queries!
/// - Otherwise resolves via the compartment's bound [`DnsResolver`].
pub async fn resolve_non_compact_tracker_peer(
    peer_host_or_ip: &str,
    policy: &CompartmentPolicy,
    dns: &dyn DnsResolver,
) -> Result<Option<IpAddr>, DnsError> {
    let trimmed = peer_host_or_ip
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(Some(ip));
    }

    match policy {
        CompartmentPolicy::Proxy {
            proxy_hostnames: true,
            ..
        }
        | CompartmentPolicy::I2pSam { .. }
        | CompartmentPolicy::Unconfigured => Ok(None),
        CompartmentPolicy::VpnInterface { address_family, .. } => {
            let addrs = dns.resolve(trimmed, *address_family).await?;
            Ok(addrs.into_iter().next())
        }
        CompartmentPolicy::Proxy {
            proxy_hostnames: false,
            ..
        }
        | CompartmentPolicy::Clearnet { .. } => {
            let addrs = dns
                .resolve(trimmed, crate::AddressFamilyPolicy::AutoFromInterface)
                .await?;
            Ok(addrs.into_iter().next())
        }
    }
}
