//! Magnet URI parser and `make_magnet_uri` builder (BEP 9, BEP 52, BEP 53).

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::ops::RangeInclusive;

use crate::torrent::{TorrentMetainfo, sanitize_http_url, sanitize_tracker_url, to_lower_hex};
use crate::{InfoHashSet, InfoHashV1, InfoHashV2, MetainfoError};

/// Hard cap on BEP 53 `so=` file indices and range span expansion (`100,000` files max).
pub const MAX_SO_INDEX: u32 = 100_000;

/// Parsed BEP 9 / BEP 52 / BEP 53 magnet link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MagnetUri {
    pub info_hashes: InfoHashSet,
    pub display_name: Option<String>,
    pub tracker_tiers: Vec<Vec<String>>,
    pub web_seeds: Vec<String>,
    pub select_only: Vec<RangeInclusive<u32>>,
    pub peers: Vec<SocketAddr>,
    pub dht_nodes: Vec<String>,
}

impl MagnetUri {
    /// Returns `true` if `file_index` is selected by BEP 53 `so=` (or `false` if `select_only` is empty).
    #[must_use]
    pub fn is_file_selected(&self, file_index: u32) -> bool {
        self.select_only
            .binary_search_by(|range| {
                if file_index < *range.start() {
                    std::cmp::Ordering::Greater
                } else if file_index > *range.end() {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }

    /// Formats `select_only` as a canonical compact BEP 53 string (e.g. `"0,2-5"`).
    #[must_use]
    pub fn select_only_string(&self) -> String {
        format_so_ranges(&self.select_only)
    }
}

/// Parses a magnet URI string (BEP 9 / BEP 52 / BEP 53), enforcing strict validation on info-hashes,
/// percent escapes, NUL/control bytes, conflicting `xt` values, tracker schemes, and bounded `so=`.
pub fn parse_magnet_uri(uri: &str) -> Result<MagnetUri, MetainfoError> {
    if uri.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(MetainfoError::InvalidMagnet(
            "magnet URI contains raw control character or newline".to_owned(),
        ));
    }

    let prefix = uri
        .get(..8)
        .ok_or_else(|| MetainfoError::InvalidMagnet("URI too short".to_owned()))?;
    if !prefix.eq_ignore_ascii_case("magnet:?") {
        return Err(MetainfoError::InvalidMagnet(
            "missing magnet:? prefix".to_owned(),
        ));
    }

    let query = uri.get(8..).unwrap_or("");
    let mut v1_hash: Option<InfoHashV1> = None;
    let mut v2_hash: Option<InfoHashV2> = None;
    let mut display_name: Option<String> = None;
    let mut tier_map: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut seen_trackers: HashSet<String> = HashSet::new();
    let mut web_seeds: Vec<String> = Vec::new();
    let mut seen_ws: HashSet<String> = HashSet::new();
    let mut so_ranges: Vec<RangeInclusive<u32>> = Vec::new();
    let mut peers: Vec<SocketAddr> = Vec::new();
    let mut seen_peers: HashSet<SocketAddr> = HashSet::new();
    let mut dht_nodes: Vec<String> = Vec::new();
    let mut seen_dht: HashSet<String> = HashSet::new();

    for param in query.split('&') {
        if param.is_empty() {
            continue;
        }
        let Some((raw_key, raw_val)) = param.split_once('=') else {
            continue;
        };

        let key = percent_decode_utf8_no_nul(raw_key)?.to_ascii_lowercase();
        let val = percent_decode_utf8_no_nul(raw_val)?;

        if key == "xt" {
            parse_xt_param(&val, &mut v1_hash, &mut v2_hash)?;
        } else if key == "dn" {
            if !val.is_empty() && display_name.is_none() {
                display_name = Some(val);
            }
        } else if key == "tr" {
            if let Some(clean) = sanitize_tracker_url(val.as_bytes())
                && seen_trackers.insert(clean.clone())
            {
                tier_map.entry(0).or_default().push(clean);
            }
        } else if let Some(tier_str) = key.strip_prefix("tr.") {
            if !tier_str.is_empty()
                && tier_str.bytes().all(|b| b.is_ascii_digit())
                && let Ok(tier_idx) = tier_str.parse::<usize>()
                && let Some(clean) = sanitize_tracker_url(val.as_bytes())
                && seen_trackers.insert(clean.clone())
            {
                tier_map.entry(tier_idx).or_default().push(clean);
            }
        } else if key == "ws" || key == "as" {
            if let Some(clean) = sanitize_http_url(val.as_bytes())
                && seen_ws.insert(clean.clone())
            {
                web_seeds.push(clean);
            }
        } else if key == "so" {
            parse_so_param(&val, &mut so_ranges);
        } else if key == "x.pe" {
            if let Ok(addr) = val.parse::<SocketAddr>()
                && addr.port() > 0
                && seen_peers.insert(addr)
            {
                peers.push(addr);
            }
        } else if key == "dht" && is_valid_dht_node(&val) && seen_dht.insert(val.clone()) {
            dht_nodes.push(val);
        }
    }

    let info_hashes = match (v1_hash, v2_hash) {
        (Some(v1), Some(v2)) => InfoHashSet::Hybrid { v1, v2 },
        (Some(v1), None) => InfoHashSet::V1(v1),
        (None, Some(v2)) => InfoHashSet::V2(v2),
        (None, None) => {
            return Err(MetainfoError::InvalidMagnet(
                "magnet URI missing valid btih or btmh xt hash".to_owned(),
            ));
        }
    };

    let tracker_tiers = tier_map.into_values().filter(|v| !v.is_empty()).collect();
    let select_only = merge_so_ranges(so_ranges);

    Ok(MagnetUri {
        info_hashes,
        display_name,
        tracker_tiers,
        web_seeds,
        select_only,
        peers,
        dht_nodes,
    })
}

/// Returns `true` if `url` appears to embed a private-tracker passkey, token, or userinfo
/// credential in its authority, path segments, or query parameters.
#[must_use]
pub fn tracker_url_looks_passkeyed(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return false;
    }
    let after_scheme = if trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        trimmed.get(8..).unwrap_or("")
    } else if trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        trimmed.get(7..).unwrap_or("")
    } else if trimmed
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("udp://"))
    {
        trimmed.get(6..).unwrap_or("")
    } else {
        trimmed
    };

    let without_fragment = after_scheme.split('#').next().unwrap_or(after_scheme);
    let auth_end = without_fragment
        .find(['/', '?'])
        .unwrap_or(without_fragment.len());
    let authority = without_fragment.get(..auth_end).unwrap_or("");
    if authority.contains('@') {
        return true;
    }

    let tail = without_fragment.get(auth_end..).unwrap_or("");
    let (path_part, query_part) = match tail.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (tail, None),
    };

    if let Some(q) = query_part {
        for kv in q.split('&') {
            if let Some((k, v)) = kv.split_once('=')
                && !v.is_empty()
                && is_passkey_query_param(k)
            {
                return true;
            }
        }
    }

    let segs: Vec<&str> = path_part.split('/').collect();
    for idx in 0..segs.len() {
        let seg = segs.get(idx).copied().unwrap_or("");
        let prev = idx.checked_sub(1).and_then(|p| segs.get(p).copied());
        let next = segs.get(idx.saturating_add(1)).copied();
        if segment_is_passkey(seg, prev, next) {
            return true;
        }
    }

    false
}

/// Returns `true` when `seg` at `(prev, next)` position in a tracker URL path looks like an
/// inline passkey/token segment.
#[must_use]
pub fn is_passkey_path_segment(seg: &str, prev: Option<&str>, next: Option<&str>) -> bool {
    segment_is_passkey(seg, prev, next)
}

fn segment_is_passkey(seg: &str, prev: Option<&str>, next: Option<&str>) -> bool {
    if seg.is_empty() {
        return false;
    }
    if prev.is_some_and(|p| {
        p.eq_ignore_ascii_case("passkey")
            || p.eq_ignore_ascii_case("secret")
            || p.eq_ignore_ascii_case("auth")
            || p.eq_ignore_ascii_case("token")
    }) {
        return true;
    }
    if !is_passkey_path_token(seg) {
        return false;
    }
    if seg.len() >= 32 && seg.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    if next.is_some_and(is_announce_endpoint_segment)
        && (seg.len() >= 24 || (seg.len() >= 16 && seg.bytes().all(|b| b.is_ascii_hexdigit())))
    {
        return true;
    }
    prev.is_some_and(is_announce_endpoint_segment) && seg.len() >= 16
}

/// Redacts any passkey/credential embedded in a tracker URL's authority userinfo,
/// path segments, or query parameters while keeping the scheme, host, and `/announce`
/// endpoint legible for operator diagnostics and API views.
#[must_use]
pub fn redact_tracker_url_passkey(url: &str) -> String {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let scheme_len = if trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        8
    } else if trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        7
    } else if trimmed
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("udp://"))
    {
        6
    } else {
        0
    };
    let scheme_prefix = trimmed.get(..scheme_len).unwrap_or("");
    let rest = trimmed.get(scheme_len..).unwrap_or(trimmed);
    let (without_fragment, fragment) = match rest.split_once('#') {
        Some((head, frag)) => (head, Some(frag)),
        None => (rest, None),
    };
    let auth_end = without_fragment
        .find(['/', '?'])
        .unwrap_or(without_fragment.len());
    let authority = without_fragment.get(..auth_end).unwrap_or("");
    let masked_authority = match authority.rsplit_once('@') {
        Some((_, host_port)) => format!("<redacted>@{host_port}"),
        None => authority.to_owned(),
    };
    let tail = without_fragment.get(auth_end..).unwrap_or("");
    let (path_part, query_part) = match tail.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (tail, None),
    };

    let segs: Vec<&str> = path_part.split('/').collect();
    let mut masked_segs = Vec::with_capacity(segs.len());
    for idx in 0..segs.len() {
        let seg = segs.get(idx).copied().unwrap_or("");
        let prev = idx.checked_sub(1).and_then(|p| segs.get(p).copied());
        let next = segs.get(idx.saturating_add(1)).copied();
        if segment_is_passkey(seg, prev, next) {
            masked_segs.push("<redacted>");
        } else {
            masked_segs.push(seg);
        }
    }
    let masked_path = masked_segs.join("/");

    let mut out = format!("{scheme_prefix}{masked_authority}{masked_path}");
    if let Some(q) = query_part {
        out.push('?');
        let mut first = true;
        for kv in q.split('&') {
            if !first {
                out.push('&');
            }
            first = false;
            match kv.split_once('=') {
                Some((k, v)) if !v.is_empty() && is_passkey_query_param(k) => {
                    let _ = write!(out, "{k}=<redacted>");
                }
                _ => out.push_str(kv),
            }
        }
    }
    if let Some(frag) = fragment {
        out.push('#');
        out.push_str(frag);
    }
    out
}

/// Returns `true` when `key` is a recognized passkey/credential tracker query parameter name.
#[must_use]
pub fn is_passkey_query_param(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "passkey"
            | "key"
            | "authkey"
            | "auth"
            | "token"
            | "pid"
            | "torrent_pass"
            | "secret"
            | "uk"
            | "rsskey"
            | "apikey"
            | "api_key"
            | "access_token"
            | "signature"
            | "sig"
            | "x-amz-signature"
            | "x-amz-security-token"
            | "x-amz-credential"
            | "password"
            | "passwd"
    )
}

fn is_announce_endpoint_segment(seg: &str) -> bool {
    let lower = seg.to_ascii_lowercase();
    ["announce", "scrape"].iter().any(|base| {
        lower == *base
            || lower
                .strip_prefix(base)
                .is_some_and(|rest| rest.starts_with('.'))
    })
}

fn is_passkey_path_token(seg: &str) -> bool {
    !seg.is_empty()
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Returns `true` when a torrent is marked `private=0` (`is_private == false`), has at least one
/// configured tracker URL, and **every** configured tracker URL appears passkey-bearing.
#[must_use]
pub fn has_public_passkeyed_trackers_warning(
    is_private: bool,
    tracker_tiers: &[Vec<String>],
) -> bool {
    if is_private {
        return false;
    }
    let mut count = 0_usize;
    for tier in tracker_tiers {
        for raw in tier {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !tracker_url_looks_passkeyed(trimmed) {
                return false;
            }
            count = count.saturating_add(1);
        }
    }
    count > 0
}

/// Renders a canonical magnet URI string from a [`MagnetUri`] struct, stripping passkey-shaped
/// tracker URLs by default to avoid leaking private-tracker credentials on export.
#[must_use]
pub fn make_magnet_uri(magnet: &MagnetUri) -> String {
    make_magnet_uri_with_options(magnet, false)
}

/// Renders a canonical magnet URI string from a [`MagnetUri`] struct with explicit control over
/// whether passkey-shaped tracker URLs are retained (`include_passkey_trackers = false` strips them).
#[must_use]
pub fn make_magnet_uri_with_options(magnet: &MagnetUri, include_passkey_trackers: bool) -> String {
    render_magnet_uri(magnet, true, include_passkey_trackers)
}

/// Renders a magnet URI that is safe to persist in plaintext state: it carries **no** `tr=`
/// tracker and **no** `ws=` web-seed parameters at all (either may embed passkeys or access
/// tokens), while keeping `xt`, `dn`, `so`, `x.pe`, and `dht`. Callers must store tracker tiers
/// and web seeds separately in an encrypted vault and graft them back after parsing.
#[must_use]
pub fn make_persistable_magnet_uri(magnet: &MagnetUri) -> String {
    render_magnet_uri(magnet, false, false)
}

fn render_magnet_uri(
    magnet: &MagnetUri,
    include_trackers_and_web_seeds: bool,
    include_passkey_trackers: bool,
) -> String {
    let mut out = String::from("magnet:?");
    let mut first = true;

    let push_param = |buf: &mut String, first_flag: &mut bool, key: &str, val: &str| {
        if !*first_flag {
            buf.push('&');
        }
        *first_flag = false;
        buf.push_str(key);
        buf.push('=');
        buf.push_str(val);
    };

    if let Some(v1) = magnet.info_hashes.v1() {
        let xt = format!("urn:btih:{}", to_lower_hex(&v1.0));
        push_param(&mut out, &mut first, "xt", &xt);
    }
    if let Some(v2) = magnet.info_hashes.v2() {
        let xt = format!("urn:btmh:1220{}", to_lower_hex(&v2.0));
        push_param(&mut out, &mut first, "xt", &xt);
    }
    if let Some(dn) = &magnet.display_name {
        let enc = percent_encode(dn);
        push_param(&mut out, &mut first, "dn", &enc);
    }

    let no_tiers: &[Vec<String>] = &[];
    let source_tiers = if include_trackers_and_web_seeds {
        magnet.tracker_tiers.as_slice()
    } else {
        no_tiers
    };
    let filtered_tiers: Vec<Vec<&str>> = source_tiers
        .iter()
        .map(|tier| {
            tier.iter()
                .map(String::as_str)
                .filter(|tr| include_passkey_trackers || !tracker_url_looks_passkeyed(tr))
                .collect::<Vec<_>>()
        })
        .filter(|tier| !tier.is_empty())
        .collect();

    if filtered_tiers.len() <= 1 {
        if let Some(tier0) = filtered_tiers.first() {
            for tr in tier0 {
                let enc = percent_encode(tr);
                push_param(&mut out, &mut first, "tr", &enc);
            }
        }
    } else {
        for (tier_idx, tier) in filtered_tiers.iter().enumerate() {
            let key = if tier_idx == 0 {
                "tr".to_owned()
            } else {
                format!("tr.{tier_idx}")
            };
            for tr in tier {
                let enc = percent_encode(tr);
                push_param(&mut out, &mut first, &key, &enc);
            }
        }
    }

    if include_trackers_and_web_seeds {
        for ws in &magnet.web_seeds {
            if include_passkey_trackers || !tracker_url_looks_passkeyed(ws) {
                let enc = percent_encode(ws);
                push_param(&mut out, &mut first, "ws", &enc);
            }
        }
    }

    if !magnet.select_only.is_empty() {
        let so = format_so_ranges(&magnet.select_only);
        push_param(&mut out, &mut first, "so", &so);
    }

    for peer in &magnet.peers {
        let addr_str = peer.to_string();
        let enc = percent_encode(&addr_str);
        push_param(&mut out, &mut first, "x.pe", &enc);
    }

    for node in &magnet.dht_nodes {
        let enc = percent_encode(node);
        push_param(&mut out, &mut first, "dht", &enc);
    }

    out
}

/// Builds a magnet URI directly from a parsed [`TorrentMetainfo`].
#[must_use]
pub fn make_magnet_from_metainfo(meta: &TorrentMetainfo) -> String {
    let magnet = MagnetUri {
        info_hashes: meta.info_hashes,
        display_name: Some(meta.name.clone()),
        tracker_tiers: meta.tracker_tiers.clone(),
        web_seeds: meta.web_seeds.clone(),
        select_only: Vec::new(),
        peers: Vec::new(),
        dht_nodes: Vec::new(),
    };
    make_magnet_uri(&magnet)
}

fn percent_decode_utf8_no_nul(input: &str) -> Result<String, MetainfoError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx: usize = 0;

    while let Some(&b) = bytes.get(idx) {
        if b == b'%' {
            let Some(&h1) = bytes.get(idx.saturating_add(1)) else {
                return Err(MetainfoError::InvalidMagnet(
                    "truncated percent escape".to_owned(),
                ));
            };
            let Some(&h2) = bytes.get(idx.saturating_add(2)) else {
                return Err(MetainfoError::InvalidMagnet(
                    "truncated percent escape".to_owned(),
                ));
            };
            let d1 = hex_val(h1).ok_or_else(|| {
                MetainfoError::InvalidMagnet("invalid hex digit in percent escape".to_owned())
            })?;
            let d2 = hex_val(h2).ok_or_else(|| {
                MetainfoError::InvalidMagnet("invalid hex digit in percent escape".to_owned())
            })?;
            let decoded = (d1 << 4) | d2;
            if decoded == 0 || decoded < 0x20 || decoded == 0x7F {
                return Err(MetainfoError::InvalidMagnet(
                    "magnet parameter contains encoded NUL or control character".to_owned(),
                ));
            }
            out.push(decoded);
            idx = idx.saturating_add(3);
        } else {
            if b == 0 || b < 0x20 || b == 0x7F {
                return Err(MetainfoError::InvalidMagnet(
                    "magnet parameter contains raw control byte".to_owned(),
                ));
            }
            out.push(b);
            idx = idx.saturating_add(1);
        }
    }

    String::from_utf8(out)
        .map_err(|_| MetainfoError::InvalidMagnet("magnet parameter is not valid UTF-8".to_owned()))
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn parse_xt_param(
    val: &str,
    v1_hash: &mut Option<InfoHashV1>,
    v2_hash: &mut Option<InfoHashV2>,
) -> Result<(), MetainfoError> {
    if let Some(prefix) = val.get(..9)
        && prefix.eq_ignore_ascii_case("urn:btih:")
    {
        let digest = val.get(9..).unwrap_or("");
        let parsed = if digest.len() == 40 {
            InfoHashV1(decode_hex_20(digest)?)
        } else if digest.len() == 32 {
            InfoHashV1(decode_base32_20(digest)?)
        } else {
            return Err(MetainfoError::InvalidMagnet(format!(
                "invalid btih length {}",
                digest.len()
            )));
        };

        if let Some(existing) = *v1_hash {
            if existing != parsed {
                return Err(MetainfoError::InvalidMagnet(
                    "conflicting duplicate urn:btih xt hashes".to_owned(),
                ));
            }
        } else {
            *v1_hash = Some(parsed);
        }
        return Ok(());
    }

    if let Some(prefix) = val.get(..9)
        && prefix.eq_ignore_ascii_case("urn:btmh:")
    {
        let mh = val.get(9..).unwrap_or("");
        if mh.len() != 68 {
            return Err(MetainfoError::InvalidMagnet(
                "invalid urn:btmh multihash length".to_owned(),
            ));
        }
        if mh.get(..4) != Some("1220") {
            return Err(MetainfoError::InvalidMagnet(
                "unsupported urn:btmh multihash prefix (expected 1220)".to_owned(),
            ));
        }
        let hex_part = mh.get(4..).unwrap_or("");
        let parsed = InfoHashV2(decode_hex_32(hex_part)?);

        if let Some(existing) = *v2_hash {
            if existing != parsed {
                return Err(MetainfoError::InvalidMagnet(
                    "conflicting duplicate urn:btmh xt hashes".to_owned(),
                ));
            }
        } else {
            *v2_hash = Some(parsed);
        }
        return Ok(());
    }

    // Reject unknown `urn:bt*` BitTorrent URNs while ignoring unrelated URNs like `urn:ed2k:`.
    if let Some(prefix) = val.get(..6)
        && prefix.eq_ignore_ascii_case("urn:bt")
    {
        return Err(MetainfoError::InvalidMagnet(format!(
            "unsupported BitTorrent URN: {val}"
        )));
    }

    Ok(())
}

fn decode_hex_20(s: &str) -> Result<[u8; 20], MetainfoError> {
    let mut out = [0_u8; 20];
    decode_hex_into(s, &mut out)?;
    Ok(out)
}

fn decode_hex_32(s: &str) -> Result<[u8; 32], MetainfoError> {
    let mut out = [0_u8; 32];
    decode_hex_into(s, &mut out)?;
    Ok(out)
}

fn decode_hex_into(s: &str, out: &mut [u8]) -> Result<(), MetainfoError> {
    if s.len() != out.len().saturating_mul(2) {
        return Err(MetainfoError::InvalidMagnet(
            "hex digest length mismatch".to_owned(),
        ));
    }
    let bytes = s.as_bytes();
    for (idx, dst) in out.iter_mut().enumerate() {
        let pos = idx.saturating_mul(2);
        let Some(&b1) = bytes.get(pos) else {
            return Err(MetainfoError::InvalidMagnet("hex out of bounds".to_owned()));
        };
        let Some(&b2) = bytes.get(pos.saturating_add(1)) else {
            return Err(MetainfoError::InvalidMagnet("hex out of bounds".to_owned()));
        };
        let hi = hex_val(b1)
            .ok_or_else(|| MetainfoError::InvalidMagnet("invalid hex digit".to_owned()))?;
        let lo = hex_val(b2)
            .ok_or_else(|| MetainfoError::InvalidMagnet("invalid hex digit".to_owned()))?;
        *dst = (hi << 4) | lo;
    }
    Ok(())
}

fn decode_base32_20(s: &str) -> Result<[u8; 20], MetainfoError> {
    if s.len() != 32 {
        return Err(MetainfoError::InvalidMagnet(
            "Base32 btih must be 32 characters".to_owned(),
        ));
    }
    let mut out = [0_u8; 20];
    let mut acc: u16 = 0;
    let mut bits: u8 = 0;
    let mut out_idx: usize = 0;

    for &b in s.as_bytes() {
        let val = match b {
            b'A'..=b'Z' => b.saturating_sub(b'A'),
            b'a'..=b'z' => b.saturating_sub(b'a'),
            b'2'..=b'7' => b.saturating_sub(b'2').saturating_add(26),
            _ => {
                return Err(MetainfoError::InvalidMagnet(
                    "invalid Base32 character in btih".to_owned(),
                ));
            }
        };
        acc = (acc << 5) | u16::from(val);
        bits = bits.saturating_add(5);
        if bits >= 8 {
            bits = bits.saturating_sub(8);
            let byte = u8::try_from((acc >> bits) & 0xff).unwrap_or(0);
            if let Some(slot) = out.get_mut(out_idx) {
                *slot = byte;
                out_idx = out_idx.saturating_add(1);
            }
        }
    }

    if out_idx != 20 {
        return Err(MetainfoError::InvalidMagnet(
            "invalid Base32 decoded length".to_owned(),
        ));
    }
    Ok(out)
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

fn parse_so_param(val: &str, out: &mut Vec<RangeInclusive<u32>>) {
    let mut total_selected: u64 = out
        .iter()
        .map(|r| {
            u64::from(*r.end())
                .saturating_sub(u64::from(*r.start()))
                .saturating_add(1)
        })
        .sum();

    for token in val.split(',') {
        if token.is_empty() {
            continue;
        }
        let parsed = if let Some((a, b)) = token.split_once('-') {
            let Some(start) = parse_strict_u32(a) else {
                continue;
            };
            let Some(end) = parse_strict_u32(b) else {
                continue;
            };
            if start > end || end > MAX_SO_INDEX {
                continue;
            }
            start..=end
        } else {
            let Some(idx) = parse_strict_u32(token) else {
                continue;
            };
            if idx > MAX_SO_INDEX {
                continue;
            }
            idx..=idx
        };

        let span = u64::from(*parsed.end())
            .saturating_sub(u64::from(*parsed.start()))
            .saturating_add(1);
        if total_selected.saturating_add(span) > u64::from(MAX_SO_INDEX).saturating_add(1) {
            continue;
        }
        total_selected = total_selected.saturating_add(span);
        out.push(parsed);
    }
}

fn parse_strict_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

fn merge_so_ranges(mut ranges: Vec<RangeInclusive<u32>>) -> Vec<RangeInclusive<u32>> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_by_key(|r| (*r.start(), *r.end()));
    let mut merged: Vec<RangeInclusive<u32>> = Vec::with_capacity(ranges.len());
    for range in ranges {
        if let Some(last) = merged.last_mut()
            && *range.start() <= last.end().saturating_add(1)
        {
            let new_end = (*last.end()).max(*range.end());
            *last = *last.start()..=new_end;
            continue;
        }
        merged.push(range);
    }
    merged
}

fn format_so_ranges(ranges: &[RangeInclusive<u32>]) -> String {
    let mut out = String::new();
    for (idx, range) in ranges.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        if range.start() == range.end() {
            let _ = write!(out, "{}", range.start());
        } else {
            let _ = write!(out, "{}-{}", range.start(), range.end());
        }
    }
    out
}

fn is_valid_dht_node(s: &str) -> bool {
    if s.starts_with('[') {
        if let Some((host, port_str)) = s.rsplit_once("]:") {
            let ip_part = host.get(1..).unwrap_or("");
            return !ip_part.is_empty() && port_str.parse::<u16>().is_ok_and(|p| p > 0);
        }
        return false;
    }
    if let Some((host, port_str)) = s.rsplit_once(':') {
        return !host.is_empty()
            && !host.contains(char::is_whitespace)
            && port_str.parse::<u16>().is_ok_and(|p| p > 0);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::torrent::parse_torrent;
    use bt_bencode::{BencodeValue, encode_value};

    #[test]
    fn magnet_export_strips_passkeyed_and_tokenized_web_seeds_by_default() {
        let magnet = MagnetUri {
            info_hashes: InfoHashSet::V1(InfoHashV1([0x55_u8; 20])),
            display_name: Some("WebSeed Secret Check".to_owned()),
            tracker_tiers: vec![vec![
                "https://priv.example/announce?passkey=SECRET_TR_PASSKEY".to_owned(),
                "udp://open.example:6969/announce".to_owned(),
            ]],
            web_seeds: vec![
                "https://cdn.example/files/public.bin".to_owned(),
                "https://cdn.example/files/priv.bin?token=SECRET_WS_TOKEN".to_owned(),
                "https://cdn.example/files/priv2.bin?auth=SECRET_WS_AUTH".to_owned(),
                "https://cdn.example/files/priv3.bin?secret=SECRET_WS_SECRET".to_owned(),
                "https://cdn.example/files/priv4.bin?X-Amz-Signature=SECRET_SIG".to_owned(),
                "https://user:SECRET_USER_PASS@cdn.example/files/priv5.bin".to_owned(),
                "https://cdn.example/passkey/SECRET_PATH_PASSKEY/priv6.bin".to_owned(),
            ],
            select_only: Vec::new(),
            peers: Vec::new(),
            dht_nodes: Vec::new(),
        };

        let exported = make_magnet_uri(&magnet);
        for leaked in [
            "SECRET_TR_PASSKEY",
            "SECRET_WS_TOKEN",
            "SECRET_WS_AUTH",
            "SECRET_WS_SECRET",
            "SECRET_SIG",
            "SECRET_USER_PASS",
            "SECRET_PATH_PASSKEY",
        ] {
            assert!(
                !exported.contains(leaked),
                "default magnet export leaked {leaked}: {exported}"
            );
        }
        let parsed = match parse_magnet_uri(&exported) {
            Ok(m) => m,
            Err(e) => panic!("parse stripped magnet failed: {e}"),
        };
        assert_eq!(
            parsed.web_seeds,
            vec!["https://cdn.example/files/public.bin".to_owned()]
        );
        assert_eq!(
            parsed.tracker_tiers,
            vec![vec!["udp://open.example:6969/announce".to_owned()]]
        );

        let full = make_magnet_uri_with_options(&magnet, true);
        assert!(full.contains("SECRET_TR_PASSKEY"));
        assert!(full.contains("SECRET_WS_TOKEN"));
    }

    #[test]
    fn make_magnet_from_metainfo_strips_passkeyed_trackers_and_web_seeds() {
        let mut info = BTreeMap::new();
        info.insert(b"length".to_vec(), BencodeValue::Int(16_384));
        info.insert(b"name".to_vec(), BencodeValue::from_utf8("sample.bin"));
        info.insert(b"piece length".to_vec(), BencodeValue::Int(16_384));
        info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0x11_u8; 20]));

        let mut root = BTreeMap::new();
        root.insert(
            b"announce-list".to_vec(),
            BencodeValue::List(vec![BencodeValue::List(vec![
                BencodeValue::from_utf8("https://priv.example/announce?passkey=META_PASSKEY"),
                BencodeValue::from_utf8("https://pub.example/announce"),
            ])]),
        );
        root.insert(
            b"url-list".to_vec(),
            BencodeValue::List(vec![
                BencodeValue::from_utf8("https://cdn.example/public/sample.bin"),
                BencodeValue::from_utf8("https://cdn.example/priv/sample.bin?token=META_WS_TOKEN"),
            ]),
        );
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));

        let raw = encode_value(&BencodeValue::Dict(root));
        let meta = match parse_torrent(&raw) {
            Ok(m) => m,
            Err(e) => panic!("parse_torrent failed: {e}"),
        };
        let uri = make_magnet_from_metainfo(&meta);
        assert!(!uri.contains("META_PASSKEY"), "leaked tr passkey: {uri}");
        assert!(!uri.contains("META_WS_TOKEN"), "leaked ws token: {uri}");
        let parsed = match parse_magnet_uri(&uri) {
            Ok(m) => m,
            Err(e) => panic!("parse_magnet_uri failed: {e}"),
        };
        assert_eq!(
            parsed.tracker_tiers,
            vec![vec!["https://pub.example/announce".to_owned()]]
        );
        assert_eq!(
            parsed.web_seeds,
            vec!["https://cdn.example/public/sample.bin".to_owned()]
        );
    }
}
