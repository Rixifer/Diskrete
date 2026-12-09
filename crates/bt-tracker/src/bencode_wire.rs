//! HTTP/bencode tracker announce & scrape response parser.

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bt_bencode::{BencodeDict, DecodeLimits, DecodeMode, decode};
use bt_metainfo::InfoHashV1;
use bt_net::{CompartmentPolicy, DnsResolver, resolve_non_compact_tracker_peer};

use crate::{AnnounceResponse, TrackerError};

/// Maximum HTTP tracker response body accepted (`1 MiB`).
pub const MAX_TRACKER_BODY_BYTES: usize = 1024 * 1024;
/// Maximum total decoded peers accepted from a single tracker response.
pub const MAX_DECODED_TRACKER_PEERS: usize = 500;
/// Maximum non-compact DNS peer hostnames queued for resolution per response.
pub const MAX_NON_COMPACT_HOSTS: usize = 50;
/// Minimum tracker announce interval floor (`30 s`, prevents tracker hammering).
pub const MIN_TRACKER_INTERVAL_SECS: u32 = 30;
/// Fallback default tracker announce interval (`1800 s`) when omitted.
pub const DEFAULT_TRACKER_INTERVAL_SECS: u32 = 1800;
/// Upper bound clamping unreasonably huge tracker intervals (`7 days`).
pub const MAX_TRACKER_INTERVAL_SECS: u32 = 7 * 24 * 3600;

/// Parsed tracker reply separating compact/literal peers from non-compact DNS hostnames
/// so callers can filter or reject hostnames before resolving them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedTrackerReply {
    pub response: AnnounceResponse,
    pub non_compact_hosts: Vec<(String, u16)>,
}

/// Single entry inside a BEP 48 `/scrape` response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrapeFileStats {
    pub complete: u32,
    pub downloaded: u32,
    pub incomplete: u32,
    pub name: Option<String>,
}

/// Decoded HTTP/bencode `/scrape` reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrapeResponse {
    pub files: BTreeMap<InfoHashV1, ScrapeFileStats>,
}

/// Clamps raw tracker `interval` and `min interval` values safely (`>= 30 s` floor,
/// `min_interval <= interval`).
#[must_use]
pub fn clamp_tracker_intervals(
    raw_interval: Option<i64>,
    raw_min_interval: Option<i64>,
) -> (u32, Option<u32>) {
    let interval = match raw_interval {
        Some(v) => clamp_i64_to_u32(v, MIN_TRACKER_INTERVAL_SECS, MAX_TRACKER_INTERVAL_SECS),
        None => DEFAULT_TRACKER_INTERVAL_SECS,
    };
    let min_interval =
        raw_min_interval.map(|m| clamp_i64_to_u32(m, MIN_TRACKER_INTERVAL_SECS, interval));
    (interval, min_interval)
}

fn clamp_i64_to_u32(val: i64, min_val: u32, max_val: u32) -> u32 {
    if val <= i64::from(min_val) {
        return min_val;
    }
    if val >= i64::from(max_val) {
        return max_val;
    }
    u32::try_from(val).unwrap_or(max_val)
}

fn non_neg_i64_to_u32(val: i64) -> Option<u32> {
    if val < 0 {
        None
    } else {
        Some(u32::try_from(val).unwrap_or(u32::MAX))
    }
}

/// Parses a bencoded HTTP tracker announce response body up to `MAX_TRACKER_BODY_BYTES`.
pub fn decode_http_announce_payload(bytes: &[u8]) -> Result<ParsedTrackerReply, TrackerError> {
    if bytes.len() > MAX_TRACKER_BODY_BYTES {
        return Err(TrackerError::InvalidResponse(format!(
            "tracker body {} bytes exceeds {} byte cap",
            bytes.len(),
            MAX_TRACKER_BODY_BYTES
        )));
    }
    let limits = DecodeLimits::dht().with_max_bytes(MAX_TRACKER_BODY_BYTES);
    let doc = decode(bytes, DecodeMode::LenientV1, limits)
        .map_err(|e| TrackerError::InvalidResponse(format!("invalid tracker bencode: {e}")))?;
    let root = doc.root().as_dict().ok_or_else(|| {
        TrackerError::InvalidResponse("tracker reply root is not a dictionary".to_owned())
    })?;

    if let Some(failure_bytes) = root.get_bytes(b"failure reason") {
        let msg = String::from_utf8_lossy(failure_bytes).into_owned();
        return Err(TrackerError::TrackerFailureReason(msg));
    }

    let warning_message = root
        .get_bytes(b"warning message")
        .map(|b| String::from_utf8_lossy(b).into_owned());
    let tracker_id = root
        .get_bytes(b"tracker id")
        .map(|b| String::from_utf8_lossy(b).into_owned());

    let (interval_secs, min_interval_secs) =
        clamp_tracker_intervals(root.get_int(b"interval"), root.get_int(b"min interval"));

    let complete = root.get_int(b"complete").and_then(non_neg_i64_to_u32);
    let incomplete = root.get_int(b"incomplete").and_then(non_neg_i64_to_u32);

    let mut peers = Vec::new();
    let mut non_compact_hosts = Vec::new();

    if let Some(peers_ref) = root.get(b"peers") {
        if let Some(compact_v4) = peers_ref.as_bytes() {
            decode_compact_v4_peers(compact_v4, &mut peers)?;
        } else if let Some(list) = peers_ref.as_list() {
            for item in list {
                if peers.len() >= MAX_DECODED_TRACKER_PEERS
                    && non_compact_hosts.len() >= MAX_NON_COMPACT_HOSTS
                {
                    break;
                }
                let peer_dict = item.as_dict().ok_or_else(|| {
                    TrackerError::InvalidResponse("non-dict item in tracker peers list".to_owned())
                })?;
                decode_non_compact_peer_dict(peer_dict, &mut peers, &mut non_compact_hosts)?;
            }
        } else {
            return Err(TrackerError::InvalidResponse(
                "tracker 'peers' field must be compact bytes or list".to_owned(),
            ));
        }
    }

    if let Some(peers6_ref) = root.get(b"peers6") {
        let compact_v6 = peers6_ref.as_bytes().ok_or_else(|| {
            TrackerError::InvalidResponse("tracker 'peers6' field must be byte string".to_owned())
        })?;
        decode_compact_v6_peers(compact_v6, &mut peers)?;
    }

    let external_ip = root.get_bytes(b"external ip").and_then(|bytes| {
        if let Ok(octets4) = <[u8; 4]>::try_from(bytes) {
            Some(IpAddr::V4(Ipv4Addr::from(octets4)))
        } else if let Ok(octets16) = <[u8; 16]>::try_from(bytes) {
            Some(IpAddr::V6(Ipv6Addr::from(octets16)))
        } else {
            None
        }
    });

    Ok(ParsedTrackerReply {
        response: AnnounceResponse {
            interval_secs,
            min_interval_secs,
            warning_message,
            tracker_id,
            complete,
            incomplete,
            peers,
            external_ip,
        },
        non_compact_hosts,
    })
}

/// Pure synchronous HTTP tracker response parser (suitable for unit tests & fuzzing).
/// Non-compact DNS hostnames are omitted unless they parse as numeric IP literals.
pub fn parse_http_tracker_response(bytes: &[u8]) -> Result<AnnounceResponse, TrackerError> {
    decode_http_announce_payload(bytes).map(|parsed| parsed.response)
}

/// Resolves any non-compact hostname peers in [`ParsedTrackerReply`] strictly through
/// [`bt_net::resolve_non_compact_tracker_peer`].
pub async fn resolve_reply_non_compact_peers(
    mut parsed: ParsedTrackerReply,
    policy: &CompartmentPolicy,
    dns: &dyn DnsResolver,
) -> AnnounceResponse {
    let mut seen: HashSet<SocketAddr> = parsed.response.peers.iter().copied().collect();
    for (host, port) in parsed
        .non_compact_hosts
        .into_iter()
        .take(MAX_NON_COMPACT_HOSTS)
    {
        if parsed.response.peers.len() >= MAX_DECODED_TRACKER_PEERS {
            break;
        }
        if port == 0 {
            continue;
        }
        if let Ok(Some(ip)) = resolve_non_compact_tracker_peer(&host, policy, dns).await {
            let sa = SocketAddr::new(ip, port);
            if seen.insert(sa) {
                parsed.response.peers.push(sa);
            }
        }
    }
    parsed.response
}

/// Decodes compact 6-byte IPv4 peer entries (`BEP 23`), capped at [`MAX_DECODED_TRACKER_PEERS`].
pub fn decode_compact_v4_peers(raw: &[u8], out: &mut Vec<SocketAddr>) -> Result<(), TrackerError> {
    if raw.len().rem_euclid(6) != 0 {
        return Err(TrackerError::InvalidResponse(format!(
            "compact IPv4 peers length {} is not a multiple of 6",
            raw.len()
        )));
    }
    let (chunks, _) = raw.as_chunks::<6>();
    for chunk in chunks {
        if out.len() >= MAX_DECODED_TRACKER_PEERS {
            break;
        }
        let (ip_bytes, port_bytes) = chunk.split_at(4);
        let ip_arr: [u8; 4] = ip_bytes
            .try_into()
            .map_err(|_| TrackerError::InvalidResponse("invalid IPv4 peer slice".to_owned()))?;
        let port_arr: [u8; 2] = port_bytes
            .try_into()
            .map_err(|_| TrackerError::InvalidResponse("invalid IPv4 port slice".to_owned()))?;
        let port = u16::from_be_bytes(port_arr);
        if port != 0 {
            out.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip_arr)), port));
        }
    }
    Ok(())
}

/// Decodes compact 18-byte IPv6 peer entries (`BEP 7`), capped at [`MAX_DECODED_TRACKER_PEERS`].
pub fn decode_compact_v6_peers(raw: &[u8], out: &mut Vec<SocketAddr>) -> Result<(), TrackerError> {
    if raw.len().rem_euclid(18) != 0 {
        return Err(TrackerError::InvalidResponse(format!(
            "compact IPv6 peers length {} is not a multiple of 18",
            raw.len()
        )));
    }
    let (chunks, _) = raw.as_chunks::<18>();
    for chunk in chunks {
        if out.len() >= MAX_DECODED_TRACKER_PEERS {
            break;
        }
        let (ip_bytes, port_bytes) = chunk.split_at(16);
        let ip_arr: [u8; 16] = ip_bytes
            .try_into()
            .map_err(|_| TrackerError::InvalidResponse("invalid IPv6 peer slice".to_owned()))?;
        let port_arr: [u8; 2] = port_bytes
            .try_into()
            .map_err(|_| TrackerError::InvalidResponse("invalid IPv6 port slice".to_owned()))?;
        let port = u16::from_be_bytes(port_arr);
        if port != 0 {
            out.push(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip_arr)), port));
        }
    }
    Ok(())
}

fn decode_non_compact_peer_dict(
    dict: BencodeDict<'_, '_>,
    peers: &mut Vec<SocketAddr>,
    non_compact_hosts: &mut Vec<(String, u16)>,
) -> Result<(), TrackerError> {
    let ip_bytes = dict
        .get_bytes(b"ip")
        .ok_or_else(|| TrackerError::InvalidResponse("non-compact peer missing 'ip'".to_owned()))?;
    let port_i64 = dict.get_int(b"port").ok_or_else(|| {
        TrackerError::InvalidResponse("non-compact peer missing 'port'".to_owned())
    })?;
    let port = u16::try_from(port_i64).unwrap_or(0);
    if port == 0 {
        return Ok(());
    }
    let ip_str = core::str::from_utf8(ip_bytes).map_err(|_| {
        TrackerError::InvalidResponse("non-compact peer 'ip' is not valid UTF-8".to_owned())
    })?;
    let trimmed = ip_str.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        if peers.len() < MAX_DECODED_TRACKER_PEERS {
            peers.push(SocketAddr::new(ip, port));
        }
    } else if !trimmed.is_empty() && non_compact_hosts.len() < MAX_NON_COMPACT_HOSTS {
        non_compact_hosts.push((trimmed.to_owned(), port));
    }
    Ok(())
}

/// Parses a bencoded BEP 48 HTTP `/scrape` response body.
pub fn decode_http_scrape_body(bytes: &[u8]) -> Result<ScrapeResponse, TrackerError> {
    if bytes.len() > MAX_TRACKER_BODY_BYTES {
        return Err(TrackerError::InvalidResponse(format!(
            "scrape body {} bytes exceeds {} byte cap",
            bytes.len(),
            MAX_TRACKER_BODY_BYTES
        )));
    }
    let limits = DecodeLimits::dht().with_max_bytes(MAX_TRACKER_BODY_BYTES);
    let doc = decode(bytes, DecodeMode::LenientV1, limits)
        .map_err(|e| TrackerError::InvalidResponse(format!("invalid scrape bencode: {e}")))?;
    let root = doc.root().as_dict().ok_or_else(|| {
        TrackerError::InvalidResponse("scrape root is not a dictionary".to_owned())
    })?;

    if let Some(failure_bytes) = root.get_bytes(b"failure reason") {
        return Err(TrackerError::TrackerFailureReason(
            String::from_utf8_lossy(failure_bytes).into_owned(),
        ));
    }

    let mut files = BTreeMap::new();
    let Some(files_dict) = root.get_dict(b"files") else {
        return Err(TrackerError::InvalidResponse(
            "scrape response missing 'files' dictionary".to_owned(),
        ));
    };

    for (key, val) in files_dict {
        if key.len() != 20 {
            continue;
        }
        let Ok(hash_arr) = <[u8; 20]>::try_from(key) else {
            continue;
        };
        let Some(entry_dict) = val.as_dict() else {
            continue;
        };
        let complete = entry_dict
            .get_int(b"complete")
            .and_then(non_neg_i64_to_u32)
            .unwrap_or(0);
        let downloaded = entry_dict
            .get_int(b"downloaded")
            .and_then(non_neg_i64_to_u32)
            .unwrap_or(0);
        let incomplete = entry_dict
            .get_int(b"incomplete")
            .and_then(non_neg_i64_to_u32)
            .unwrap_or(0);
        let name = entry_dict
            .get_bytes(b"name")
            .map(|b| String::from_utf8_lossy(b).into_owned());
        files.insert(
            InfoHashV1(hash_arr),
            ScrapeFileStats {
                complete,
                downloaded,
                incomplete,
                name,
            },
        );
    }

    Ok(ScrapeResponse { files })
}

#[cfg(test)]
mod sec06_peer_cap_tests {
    use super::*;

    #[test]
    fn bencode_wire_caps_non_compact_hosts_and_total_peers() {
        // 80 non-compact hostname peers + 600 compact IPv4 peers must be capped cleanly.
        let mut list_items = Vec::new();
        for i in 0..80_u32 {
            let host = format!("peer-{i}.example");
            list_items
                .extend_from_slice(format!("d2:ip{}:{host}4:porti6881ee", host.len()).as_bytes());
        }
        let mut payload = b"d8:intervali60e5:peersl".to_vec();
        payload.extend_from_slice(&list_items);
        payload.extend_from_slice(b"ee");

        let parsed = decode_http_announce_payload(&payload);
        assert!(parsed.is_ok());
        if let Ok(reply) = parsed {
            assert_eq!(reply.non_compact_hosts.len(), MAX_NON_COMPACT_HOSTS);
        }

        let mut compact = Vec::with_capacity(650 * 6);
        for i in 0..650_u16 {
            let a = u8::try_from((i >> 8) & 0xff).unwrap_or(0);
            let b = u8::try_from(i & 0xff).unwrap_or(0);
            compact.extend_from_slice(&[203, 0, a, b, 0x1A, 0xE1]);
        }
        let mut c_payload = format!("d8:intervali60e5:peers{}:", compact.len()).into_bytes();
        c_payload.extend_from_slice(&compact);
        c_payload.push(b'e');
        let c_parsed = decode_http_announce_payload(&c_payload);
        assert!(c_parsed.is_ok());
        if let Ok(reply) = c_parsed {
            assert_eq!(reply.response.peers.len(), MAX_DECODED_TRACKER_PEERS);
        }
    }

    #[test]
    fn bencode_wire_decodes_bep24_external_ip_and_ignores_invalid_values() {
        // 4-byte compact IPv4 `198.51.100.42`
        let mut v4_payload = b"d11:external ip4:".to_vec();
        v4_payload.extend_from_slice(&[198, 51, 100, 42]);
        v4_payload.extend_from_slice(b"8:intervali60e5:peers0:e");
        let parsed_v4 = decode_http_announce_payload(&v4_payload);
        assert!(parsed_v4.is_ok());
        if let Ok(reply) = parsed_v4 {
            assert_eq!(
                reply.response.external_ip,
                Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)))
            );
        }

        // 16-byte compact IPv6 `2001:db8::42`
        let v6_ip = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x42);
        let mut v6_payload = b"d11:external ip16:".to_vec();
        v6_payload.extend_from_slice(&v6_ip.octets());
        v6_payload.extend_from_slice(b"8:intervali60e5:peers0:e");
        let parsed_v6 = decode_http_announce_payload(&v6_payload);
        assert!(parsed_v6.is_ok());
        if let Ok(reply) = parsed_v6 {
            assert_eq!(reply.response.external_ip, Some(IpAddr::V6(v6_ip)));
        }

        // Invalid length and non-bytes must yield `None` without failing announce decoding.
        let bad_len = b"d11:external ip3:abc8:intervali60e5:peers0:e";
        if let Ok(reply) = decode_http_announce_payload(bad_len) {
            assert_eq!(reply.response.external_ip, None);
        } else {
            panic!("invalid external ip length must not fail announce");
        }

        let bad_type = b"d11:external ipi12345e8:intervali60e5:peers0:e";
        if let Ok(reply) = decode_http_announce_payload(bad_type) {
            assert_eq!(reply.response.external_ip, None);
        } else {
            panic!("non-bytes external ip must not fail announce");
        }

        let absent = b"d8:intervali60e5:peers0:e";
        if let Ok(reply) = decode_http_announce_payload(absent) {
            assert_eq!(reply.response.external_ip, None);
        } else {
            panic!("absent external ip must decode cleanly");
        }
    }
}
