//! Clean-room BEP 15 UDP tracker & BEP 41 URLData codec.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use bt_metainfo::{InfoHashV1, PeerId};

use crate::bencode_wire::{
    MAX_TRACKER_INTERVAL_SECS, MIN_TRACKER_INTERVAL_SECS, decode_compact_v4_peers,
    decode_compact_v6_peers,
};
use crate::{AnnounceRequest, AnnounceResponse, TrackerError, TrackerEvent};

/// BEP 15 magic connection protocol ID (`0x41727101980`).
pub const BEP15_PROTOCOL_ID: u64 = 0x0417_2710_1980;
/// BEP 15 action code: connect.
pub const BEP15_ACTION_CONNECT: u32 = 0;
/// BEP 15 action code: announce.
pub const BEP15_ACTION_ANNOUNCE: u32 = 1;
/// BEP 15 action code: scrape.
pub const BEP15_ACTION_SCRAPE: u32 = 2;
/// BEP 15 action code: error.
pub const BEP15_ACTION_ERROR: u32 = 3;

/// BEP 15 `connection_id` lifetime (`60_000 ms` = 60 seconds).
pub const BEP15_CONN_ID_TTL_MS: u64 = 60_000;
/// BEP 15 base retransmit interval (`15 s`, doubling per `15 * 2^n`).
pub const BEP15_BASE_RETRY_SECS: u64 = 15;

/// BEP 41 extension option: end of options.
pub const BEP41_OPT_END: u8 = 0x00;
/// BEP 41 extension option: no-op.
pub const BEP41_OPT_NOP: u8 = 0x01;
/// BEP 41 extension option: URLData (`path?query`).
pub const BEP41_OPT_URL_DATA: u8 = 0x02;

/// Minimum BEP 15 connect request/response size (`16` bytes).
pub const BEP15_CONNECT_LEN: usize = 16;
/// Minimum BEP 15 announce request size (`98` bytes without BEP 41 extensions).
pub const BEP15_ANNOUNCE_REQ_MIN_LEN: usize = 98;
/// Minimum BEP 15 announce response size (`20` bytes without peers).
pub const BEP15_ANNOUNCE_RESP_MIN_LEN: usize = 20;
/// Minimum BEP 15 error response header size (`8` bytes).
pub const BEP15_ERROR_HEADER_LEN: usize = 8;

/// Decoded BEP 15 UDP announce request (including BEP 41 `URLData`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpAnnouncePacket {
    pub connection_id: u64,
    pub transaction_id: u32,
    pub info_hash: InfoHashV1,
    pub peer_id: PeerId,
    pub downloaded: u64,
    pub left: u64,
    pub uploaded: u64,
    pub event: TrackerEvent,
    pub ip_addr: Ipv4Addr,
    pub key: u32,
    pub num_want: i32,
    pub port: u16,
    pub url_data: Vec<u8>,
}

/// Decoded BEP 15 UDP scrape entry (`seeders`, `completed`, `leechers`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpScrapeEntry {
    pub seeders: u32,
    pub completed: u32,
    pub leechers: u32,
}

/// Encodes a 16-byte BEP 15 UDP `connect` request.
#[must_use]
pub fn encode_udp_connect_request(tx_id: u32) -> [u8; BEP15_CONNECT_LEN] {
    let mut out = [0_u8; BEP15_CONNECT_LEN];
    let proto = BEP15_PROTOCOL_ID.to_be_bytes();
    let act = BEP15_ACTION_CONNECT.to_be_bytes();
    let tx = tx_id.to_be_bytes();
    let (p_dst, rest) = out.split_at_mut(8);
    let (a_dst, t_dst) = rest.split_at_mut(4);
    p_dst.copy_from_slice(&proto);
    a_dst.copy_from_slice(&act);
    t_dst.copy_from_slice(&tx);
    out
}

/// Decodes a BEP 15 `connect` request (`16` bytes), returning `tx_id` if valid.
pub fn decode_udp_connect_request(pkt: &[u8]) -> Result<u32, TrackerError> {
    if pkt.len() < BEP15_CONNECT_LEN {
        return Err(TrackerError::InvalidResponse(
            "truncated UDP connect request".to_owned(),
        ));
    }
    let proto = read_u64_be(pkt, 0)?;
    let action = read_u32_be(pkt, 8)?;
    let tx_id = read_u32_be(pkt, 12)?;
    if proto != BEP15_PROTOCOL_ID || action != BEP15_ACTION_CONNECT {
        return Err(TrackerError::InvalidResponse(
            "invalid UDP connect protocol_id or action".to_owned(),
        ));
    }
    Ok(tx_id)
}

/// Encodes a BEP 15 UDP `announce` request with optional BEP 41 `URLData` (`0x02`) chunks.
#[must_use]
pub fn encode_udp_announce_request(
    connection_id: u64,
    tx_id: u32,
    req: &AnnounceRequest,
    reported_port: u16,
    ipv4_override: Option<Ipv4Addr>,
    key: u32,
    url_data: Option<&[u8]>,
) -> Vec<u8> {
    let extra = url_data.map_or(0, |u| u.len().saturating_add(16));
    let mut out = Vec::with_capacity(BEP15_ANNOUNCE_REQ_MIN_LEN.saturating_add(extra));

    out.extend_from_slice(&connection_id.to_be_bytes());
    out.extend_from_slice(&BEP15_ACTION_ANNOUNCE.to_be_bytes());
    out.extend_from_slice(&tx_id.to_be_bytes());
    out.extend_from_slice(&req.info_hash.0);
    out.extend_from_slice(&req.peer_id.0);
    out.extend_from_slice(&req.downloaded.to_be_bytes());
    out.extend_from_slice(&req.left.to_be_bytes());
    out.extend_from_slice(&req.uploaded.to_be_bytes());

    let event_code: u32 = match req.event {
        TrackerEvent::None => 0,
        TrackerEvent::Completed => 1,
        TrackerEvent::Started => 2,
        TrackerEvent::Stopped => 3,
    };
    out.extend_from_slice(&event_code.to_be_bytes());

    let ip_octets = ipv4_override.map_or([0_u8; 4], |ip| ip.octets());
    out.extend_from_slice(&ip_octets);
    out.extend_from_slice(&key.to_be_bytes());

    let num_want: i32 = if req.event == TrackerEvent::Stopped {
        0
    } else if req.numwant == 0 {
        -1
    } else {
        i32::from(req.numwant)
    };
    out.extend_from_slice(&num_want.to_be_bytes());
    out.extend_from_slice(&reported_port.to_be_bytes());

    if let Some(data) = url_data
        && !data.is_empty()
    {
        for chunk in data.chunks(255) {
            out.push(BEP41_OPT_URL_DATA);
            out.push(u8::try_from(chunk.len()).unwrap_or(255));
            out.extend_from_slice(chunk);
        }
    }

    out
}

/// Decodes a BEP 15 UDP `announce` request and any trailing BEP 41 options (`URLData`).
pub fn decode_udp_announce_request(pkt: &[u8]) -> Result<UdpAnnouncePacket, TrackerError> {
    if pkt.len() < BEP15_ANNOUNCE_REQ_MIN_LEN {
        return Err(TrackerError::InvalidResponse(format!(
            "UDP announce request too short ({} < 98 bytes)",
            pkt.len()
        )));
    }
    let connection_id = read_u64_be(pkt, 0)?;
    let action = read_u32_be(pkt, 8)?;
    if action != BEP15_ACTION_ANNOUNCE {
        return Err(TrackerError::InvalidResponse(format!(
            "expected UDP announce action=1, got {action}"
        )));
    }
    let transaction_id = read_u32_be(pkt, 12)?;
    let ih_slice = pkt
        .get(16..36)
        .ok_or_else(|| TrackerError::InvalidResponse("missing info_hash".to_owned()))?;
    let pid_slice = pkt
        .get(36..56)
        .ok_or_else(|| TrackerError::InvalidResponse("missing peer_id".to_owned()))?;
    let ih: [u8; 20] = ih_slice
        .try_into()
        .map_err(|_| TrackerError::InvalidResponse("invalid info_hash length".to_owned()))?;
    let pid: [u8; 20] = pid_slice
        .try_into()
        .map_err(|_| TrackerError::InvalidResponse("invalid peer_id length".to_owned()))?;

    let downloaded = read_u64_be(pkt, 56)?;
    let left = read_u64_be(pkt, 64)?;
    let uploaded = read_u64_be(pkt, 72)?;
    let event_raw = read_u32_be(pkt, 80)?;
    let event = match event_raw {
        0 => TrackerEvent::None,
        1 => TrackerEvent::Completed,
        2 => TrackerEvent::Started,
        3 => TrackerEvent::Stopped,
        _ => {
            return Err(TrackerError::InvalidResponse(format!(
                "invalid BEP 15 event code {event_raw}"
            )));
        }
    };
    let ip_raw = read_u32_be(pkt, 84)?;
    let key = read_u32_be(pkt, 88)?;
    let num_want = i32::from_be_bytes(read_u32_be(pkt, 92)?.to_be_bytes());
    let port = read_u16_be(pkt, 96)?;

    let mut url_data = Vec::new();
    let mut pos = BEP15_ANNOUNCE_REQ_MIN_LEN;
    while let Some(&opt) = pkt.get(pos) {
        match opt {
            BEP41_OPT_END => break,
            BEP41_OPT_NOP => {
                pos = pos.saturating_add(1);
            }
            BEP41_OPT_URL_DATA => {
                let len_byte = *pkt.get(pos.saturating_add(1)).ok_or_else(|| {
                    TrackerError::InvalidResponse("truncated BEP 41 URLData length".to_owned())
                })?;
                let len = usize::from(len_byte);
                let data_start = pos.saturating_add(2);
                let data_end = data_start.saturating_add(len);
                let slice = pkt.get(data_start..data_end).ok_or_else(|| {
                    TrackerError::InvalidResponse("truncated BEP 41 URLData payload".to_owned())
                })?;
                url_data.extend_from_slice(slice);
                pos = data_end;
            }
            _ => {
                let len_byte = *pkt.get(pos.saturating_add(1)).ok_or_else(|| {
                    TrackerError::InvalidResponse("truncated BEP 41 option length".to_owned())
                })?;
                let next_pos = pos.saturating_add(2).saturating_add(usize::from(len_byte));
                if next_pos > pkt.len() {
                    return Err(TrackerError::InvalidResponse(
                        "truncated BEP 41 extension option".to_owned(),
                    ));
                }
                pos = next_pos;
            }
        }
    }

    Ok(UdpAnnouncePacket {
        connection_id,
        transaction_id,
        info_hash: InfoHashV1(ih),
        peer_id: PeerId(pid),
        downloaded,
        left,
        uploaded,
        event,
        ip_addr: Ipv4Addr::from(ip_raw),
        key,
        num_want,
        port,
        url_data,
    })
}

/// Encodes a BEP 15 UDP `scrape` (`action=2`) request for up to 74 info-hashes.
pub fn encode_udp_scrape_request(
    connection_id: u64,
    tx_id: u32,
    hashes: &[InfoHashV1],
) -> Result<Vec<u8>, TrackerError> {
    if hashes.is_empty() || hashes.len() > 74 {
        return Err(TrackerError::InvalidResponse(format!(
            "UDP scrape supports 1..=74 hashes, got {}",
            hashes.len()
        )));
    }
    let mut out = Vec::with_capacity(16_usize.saturating_add(hashes.len().saturating_mul(20)));
    out.extend_from_slice(&connection_id.to_be_bytes());
    out.extend_from_slice(&BEP15_ACTION_SCRAPE.to_be_bytes());
    out.extend_from_slice(&tx_id.to_be_bytes());
    for ih in hashes {
        out.extend_from_slice(&ih.0);
    }
    Ok(out)
}

/// Decodes a BEP 15 UDP `connect` reply (`>= 16` bytes) or `action=3` error reply.
pub fn decode_udp_connect_response(pkt: &[u8], expected_tx_id: u32) -> Result<u64, TrackerError> {
    let action = verify_udp_reply_header(pkt, expected_tx_id)?;
    if action == BEP15_ACTION_ERROR {
        return Err(parse_udp_error_message(pkt));
    }
    if action != BEP15_ACTION_CONNECT {
        return Err(TrackerError::InvalidResponse(format!(
            "unexpected UDP connect reply action {action}"
        )));
    }
    if pkt.len() < BEP15_CONNECT_LEN {
        return Err(TrackerError::InvalidResponse(format!(
            "truncated UDP connect response ({} < 16 bytes)",
            pkt.len()
        )));
    }
    read_u64_be(pkt, 8)
}

/// Decodes a BEP 15 UDP `announce` reply (`>= 20` bytes + 6B IPv4 or 18B IPv6 peers)
/// or `action=3` error reply.
pub fn decode_udp_announce_response(
    pkt: &[u8],
    expected_tx_id: u32,
    is_ipv6: bool,
) -> Result<AnnounceResponse, TrackerError> {
    let action = verify_udp_reply_header(pkt, expected_tx_id)?;
    if action == BEP15_ACTION_ERROR {
        return Err(parse_udp_error_message(pkt));
    }
    if action != BEP15_ACTION_ANNOUNCE {
        return Err(TrackerError::InvalidResponse(format!(
            "unexpected UDP announce reply action {action}"
        )));
    }
    if pkt.len() < BEP15_ANNOUNCE_RESP_MIN_LEN {
        return Err(TrackerError::InvalidResponse(format!(
            "truncated UDP announce response ({} < 20 bytes)",
            pkt.len()
        )));
    }

    let raw_interval = read_u32_be(pkt, 8)?;
    let interval_secs = raw_interval.clamp(MIN_TRACKER_INTERVAL_SECS, MAX_TRACKER_INTERVAL_SECS);
    let leechers = read_u32_be(pkt, 12)?;
    let seeders = read_u32_be(pkt, 16)?;
    let peers_bytes = pkt.get(BEP15_ANNOUNCE_RESP_MIN_LEN..).unwrap_or(&[]);

    let mut peers = Vec::new();
    if is_ipv6 {
        decode_compact_v6_peers(peers_bytes, &mut peers)?;
    } else {
        decode_compact_v4_peers(peers_bytes, &mut peers)?;
    }

    Ok(AnnounceResponse {
        interval_secs,
        min_interval_secs: None,
        warning_message: None,
        tracker_id: None,
        complete: Some(seeders),
        incomplete: Some(leechers),
        peers,
        external_ip: None,
    })
}

/// Decodes a BEP 15 UDP `scrape` reply (`8 + 12 * N` bytes) or `action=3` error reply.
pub fn decode_udp_scrape_response(
    pkt: &[u8],
    expected_tx_id: u32,
    expected_count: usize,
) -> Result<Vec<UdpScrapeEntry>, TrackerError> {
    let action = verify_udp_reply_header(pkt, expected_tx_id)?;
    if action == BEP15_ACTION_ERROR {
        return Err(parse_udp_error_message(pkt));
    }
    if action != BEP15_ACTION_SCRAPE {
        return Err(TrackerError::InvalidResponse(format!(
            "unexpected UDP scrape reply action {action}"
        )));
    }
    let body = pkt.get(BEP15_ERROR_HEADER_LEN..).unwrap_or(&[]);
    let required = expected_count.saturating_mul(12);
    if body.len() < required || body.len().rem_euclid(12) != 0 {
        return Err(TrackerError::InvalidResponse(format!(
            "truncated or misaligned UDP scrape response ({} bytes)",
            pkt.len()
        )));
    }
    let mut entries = Vec::with_capacity(expected_count);
    let (chunks, _) = body.as_chunks::<12>();
    for chunk in chunks.iter().take(expected_count) {
        let seeders = read_u32_be(chunk, 0)?;
        let completed = read_u32_be(chunk, 4)?;
        let leechers = read_u32_be(chunk, 8)?;
        entries.push(UdpScrapeEntry {
            seeders,
            completed,
            leechers,
        });
    }
    Ok(entries)
}

/// Encodes a BEP 15 `connect` reply (`16` bytes) — useful in tests & local servers.
#[must_use]
pub fn encode_udp_connect_response(tx_id: u32, connection_id: u64) -> [u8; BEP15_CONNECT_LEN] {
    let mut out = [0_u8; BEP15_CONNECT_LEN];
    let (a, rest) = out.split_at_mut(4);
    let (t, c) = rest.split_at_mut(4);
    a.copy_from_slice(&BEP15_ACTION_CONNECT.to_be_bytes());
    t.copy_from_slice(&tx_id.to_be_bytes());
    c.copy_from_slice(&connection_id.to_be_bytes());
    out
}

/// Encodes a BEP 15 `announce` reply (`20 + 6*N` or `20 + 18*N` bytes).
#[must_use]
pub fn encode_udp_announce_response(
    tx_id: u32,
    interval: u32,
    leechers: u32,
    seeders: u32,
    peers: &[SocketAddr],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        BEP15_ANNOUNCE_RESP_MIN_LEN.saturating_add(peers.len().saturating_mul(18)),
    );
    out.extend_from_slice(&BEP15_ACTION_ANNOUNCE.to_be_bytes());
    out.extend_from_slice(&tx_id.to_be_bytes());
    out.extend_from_slice(&interval.to_be_bytes());
    out.extend_from_slice(&leechers.to_be_bytes());
    out.extend_from_slice(&seeders.to_be_bytes());
    for peer in peers {
        match peer.ip() {
            IpAddr::V4(v4) => out.extend_from_slice(&v4.octets()),
            IpAddr::V6(v6) => out.extend_from_slice(&v6.octets()),
        }
        out.extend_from_slice(&peer.port().to_be_bytes());
    }
    out
}

/// Encodes a BEP 15 `action=3` error packet.
#[must_use]
pub fn encode_udp_error_response(tx_id: u32, message: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(BEP15_ERROR_HEADER_LEN.saturating_add(message.len()));
    out.extend_from_slice(&BEP15_ACTION_ERROR.to_be_bytes());
    out.extend_from_slice(&tx_id.to_be_bytes());
    out.extend_from_slice(message.as_bytes());
    out
}

pub(crate) fn extract_udp_reply_tx_id(pkt: &[u8]) -> Option<(u32, u32)> {
    if pkt.len() < BEP15_ERROR_HEADER_LEN {
        return None;
    }
    let action = read_u32_be(pkt, 0).ok()?;
    let tx_id = read_u32_be(pkt, 4).ok()?;
    Some((action, tx_id))
}

fn verify_udp_reply_header(pkt: &[u8], expected_tx_id: u32) -> Result<u32, TrackerError> {
    if pkt.len() < BEP15_ERROR_HEADER_LEN {
        return Err(TrackerError::InvalidResponse(format!(
            "truncated UDP tracker response ({} < 8 bytes)",
            pkt.len()
        )));
    }
    let action = read_u32_be(pkt, 0)?;
    let tx_id = read_u32_be(pkt, 4)?;
    if tx_id != expected_tx_id {
        return Err(TrackerError::InvalidResponse(format!(
            "UDP transaction_id mismatch: expected {expected_tx_id:#010x}, got {tx_id:#010x}"
        )));
    }
    Ok(action)
}

fn parse_udp_error_message(pkt: &[u8]) -> TrackerError {
    let msg_bytes = pkt.get(BEP15_ERROR_HEADER_LEN..).unwrap_or(&[]);
    let trimmed = match msg_bytes.iter().position(|&b| b == 0) {
        Some(nul) => msg_bytes.get(..nul).unwrap_or(msg_bytes),
        None => msg_bytes,
    };
    TrackerError::TrackerFailureReason(String::from_utf8_lossy(trimmed).into_owned())
}

fn read_u16_be(buf: &[u8], offset: usize) -> Result<u16, TrackerError> {
    let end = offset
        .checked_add(2)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| TrackerError::InvalidResponse("unexpected EOF reading u16".to_owned()))?;
    let bytes = buf
        .get(offset..end)
        .ok_or_else(|| TrackerError::InvalidResponse("u16 bounds error".to_owned()))?;
    let arr: [u8; 2] = bytes
        .try_into()
        .map_err(|_| TrackerError::InvalidResponse("u16 conversion error".to_owned()))?;
    Ok(u16::from_be_bytes(arr))
}

fn read_u32_be(buf: &[u8], offset: usize) -> Result<u32, TrackerError> {
    let end = offset
        .checked_add(4)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| TrackerError::InvalidResponse("unexpected EOF reading u32".to_owned()))?;
    let bytes = buf
        .get(offset..end)
        .ok_or_else(|| TrackerError::InvalidResponse("u32 bounds error".to_owned()))?;
    let arr: [u8; 4] = bytes
        .try_into()
        .map_err(|_| TrackerError::InvalidResponse("u32 conversion error".to_owned()))?;
    Ok(u32::from_be_bytes(arr))
}

fn read_u64_be(buf: &[u8], offset: usize) -> Result<u64, TrackerError> {
    let end = offset
        .checked_add(8)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| TrackerError::InvalidResponse("unexpected EOF reading u64".to_owned()))?;
    let bytes = buf
        .get(offset..end)
        .ok_or_else(|| TrackerError::InvalidResponse("u64 bounds error".to_owned()))?;
    let arr: [u8; 8] = bytes
        .try_into()
        .map_err(|_| TrackerError::InvalidResponse("u64 conversion error".to_owned()))?;
    Ok(u64::from_be_bytes(arr))
}
