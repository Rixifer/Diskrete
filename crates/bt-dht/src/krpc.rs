//! Clean-room BEP 5 / 32 / 42 / 43 / 44 / 51 KRPC wire codec.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bt_bencode::{
    BencodeDict, BencodeValue, DecodeLimits, DecodeMode, decode, encode_bytes, encode_value,
};
use bt_metainfo::InfoHashV1;
use bt_wire::normalize_ip;

use crate::bep44::validate_bep44_value;
use crate::{DhtError, DhtNodeId};

/// Maximum KRPC UDP packet accepted (`16 KiB`).
pub const MAX_KRPC_PACKET_BYTES: usize = 16 * 1024;
/// Maximum `"t"` transaction ID length in bytes.
pub const MAX_KRPC_TID_BYTES: usize = 32;

/// Compact node contact decoded from `"nodes"` (26B) or `"nodes6"` (38B).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactNode {
    pub id: DhtNodeId,
    pub addr: SocketAddr,
}

/// Requested address families in BEP 32 `"want"` list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KrpcWant {
    pub n4: bool,
    pub n6: bool,
}

/// Decoded KRPC query (`"y": "q"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KrpcQuery {
    Ping {
        sender_id: DhtNodeId,
    },
    FindNode {
        sender_id: DhtNodeId,
        target: [u8; 20],
        want: KrpcWant,
        bootstrap: bool,
    },
    GetPeers {
        sender_id: DhtNodeId,
        info_hash: InfoHashV1,
        want: KrpcWant,
    },
    AnnouncePeer {
        sender_id: DhtNodeId,
        info_hash: InfoHashV1,
        port: u16,
        implied_port: bool,
        token: Vec<u8>,
        is_seed: bool,
    },
    GetItem {
        sender_id: DhtNodeId,
        target: [u8; 20],
        seq: Option<i64>,
    },
    PutItem {
        sender_id: DhtNodeId,
        token: Vec<u8>,
        raw_v: Vec<u8>,
        public_key: Option<[u8; 32]>,
        salt: Vec<u8>,
        seq: Option<i64>,
        cas: Option<i64>,
        signature: Option<[u8; 64]>,
    },
    SampleInfoHashes {
        sender_id: DhtNodeId,
        target: [u8; 20],
    },
}

impl KrpcQuery {
    /// Returns the querying node's 20-byte ID.
    #[must_use]
    pub const fn sender_id(&self) -> DhtNodeId {
        match self {
            Self::Ping { sender_id }
            | Self::FindNode { sender_id, .. }
            | Self::GetPeers { sender_id, .. }
            | Self::AnnouncePeer { sender_id, .. }
            | Self::GetItem { sender_id, .. }
            | Self::PutItem { sender_id, .. }
            | Self::SampleInfoHashes { sender_id, .. } => *sender_id,
        }
    }
}

/// Extracts the target `InfoHashV1` from an outbound/wire KRPC `get_peers` or `announce_peer` packet.
#[must_use]
pub fn krpc_query_info_hash(payload: &[u8]) -> Option<InfoHashV1> {
    let msg = decode_krpc_packet(payload).ok()?;
    match msg.body {
        KrpcBody::Query(KrpcQuery::GetPeers { info_hash, .. })
        | KrpcBody::Query(KrpcQuery::AnnouncePeer { info_hash, .. }) => Some(info_hash),
        _ => None,
    }
}

/// Decoded KRPC response (`"y": "r"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KrpcResponse {
    pub sender_id: DhtNodeId,
    pub token: Option<Vec<u8>>,
    pub nodes: Vec<CompactNode>,
    pub nodes6: Vec<CompactNode>,
    pub values: Vec<SocketAddr>,
    pub raw_v: Option<Vec<u8>>,
    pub public_key: Option<[u8; 32]>,
    pub seq: Option<i64>,
    pub signature: Option<[u8; 64]>,
    pub samples: Vec<InfoHashV1>,
    pub sample_interval: Option<u32>,
    pub sample_num: Option<u32>,
}

impl KrpcResponse {
    /// Creates a minimal response carrying only `sender_id`.
    #[must_use]
    pub const fn with_sender(sender_id: DhtNodeId) -> Self {
        Self {
            sender_id,
            token: None,
            nodes: Vec::new(),
            nodes6: Vec::new(),
            values: Vec::new(),
            raw_v: None,
            public_key: None,
            seq: None,
            signature: None,
            samples: Vec::new(),
            sample_interval: None,
            sample_num: None,
        }
    }
}

/// Decoded KRPC error (`"y": "e"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KrpcErrorMsg {
    pub code: i64,
    pub message: String,
}

/// KRPC message body variant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KrpcBody {
    Query(KrpcQuery),
    Response(KrpcResponse),
    Error(KrpcErrorMsg),
}

/// Decoded KRPC packet envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KrpcMessage {
    pub tid: Vec<u8>,
    pub read_only: bool,
    pub external_ip: Option<SocketAddr>,
    pub version: Option<Vec<u8>>,
    pub body: KrpcBody,
}

/// Decodes an untrusted KRPC UDP datagram with strict type, length, and limit checks.
pub fn decode_krpc_packet(bytes: &[u8]) -> Result<KrpcMessage, DhtError> {
    if bytes.is_empty() || bytes.len() > MAX_KRPC_PACKET_BYTES {
        return Err(DhtError::InvalidPacket);
    }
    let limits = DecodeLimits::dht().with_max_bytes(MAX_KRPC_PACKET_BYTES);
    let doc = decode(bytes, DecodeMode::LenientV1, limits).map_err(|_| DhtError::InvalidPacket)?;
    let root = doc.root().as_dict().ok_or(DhtError::InvalidPacket)?;

    let tid = root.get_bytes(b"t").ok_or(DhtError::InvalidPacket)?;
    if tid.is_empty() || tid.len() > MAX_KRPC_TID_BYTES {
        return Err(DhtError::InvalidPacket);
    }
    let y = root.get_bytes(b"y").ok_or(DhtError::InvalidPacket)?;
    let read_only = root.get_int(b"ro") == Some(1);
    let version = root.get_bytes(b"v").map(<[u8]>::to_vec);
    let external_ip = root.get_bytes(b"ip").and_then(decode_compact_ip_port);

    let body = match y {
        b"q" => {
            let q_name = root.get_bytes(b"q").ok_or(DhtError::InvalidPacket)?;
            let args = root.get_dict(b"a").ok_or(DhtError::InvalidPacket)?;
            KrpcBody::Query(decode_query(q_name, args)?)
        }
        b"r" => {
            let r_dict = root.get_dict(b"r").ok_or(DhtError::InvalidPacket)?;
            KrpcBody::Response(decode_response(r_dict)?)
        }
        b"e" => {
            let e_list = root.get_list(b"e").ok_or(DhtError::InvalidPacket)?;
            let mut it = e_list.iter();
            let code = it
                .next()
                .and_then(|v| v.as_int())
                .ok_or(DhtError::InvalidPacket)?;
            let msg_bytes = it
                .next()
                .and_then(|v| v.as_bytes())
                .ok_or(DhtError::InvalidPacket)?;
            KrpcBody::Error(KrpcErrorMsg {
                code,
                message: String::from_utf8_lossy(msg_bytes).into_owned(),
            })
        }
        _ => return Err(DhtError::InvalidPacket),
    };

    Ok(KrpcMessage {
        tid: tid.to_vec(),
        read_only,
        external_ip,
        version,
        body,
    })
}

fn decode_query(q_name: &[u8], args: BencodeDict<'_, '_>) -> Result<KrpcQuery, DhtError> {
    let sender_id = DhtNodeId(read_bytes20(args, b"id")?);
    match q_name {
        b"ping" => Ok(KrpcQuery::Ping { sender_id }),
        b"find_node" => {
            let target = read_bytes20(args, b"target")?;
            let want = parse_want(args);
            let bootstrap = args.get_int(b"bs") == Some(1);
            Ok(KrpcQuery::FindNode {
                sender_id,
                target,
                want,
                bootstrap,
            })
        }
        b"get_peers" => {
            let info_hash = InfoHashV1(read_bytes20(args, b"info_hash")?);
            let want = parse_want(args);
            Ok(KrpcQuery::GetPeers {
                sender_id,
                info_hash,
                want,
            })
        }
        b"announce_peer" => {
            let info_hash = InfoHashV1(read_bytes20(args, b"info_hash")?);
            let port_i64 = args.get_int(b"port").ok_or(DhtError::InvalidPacket)?;
            let port = u16::try_from(port_i64).map_err(|_| DhtError::InvalidPacket)?;
            let implied_port = args.get_int(b"implied_port") == Some(1);
            let token = args
                .get_bytes(b"token")
                .ok_or(DhtError::InvalidPacket)?
                .to_vec();
            let is_seed = args.get_int(b"seed") == Some(1);
            Ok(KrpcQuery::AnnouncePeer {
                sender_id,
                info_hash,
                port,
                implied_port,
                token,
                is_seed,
            })
        }
        b"get" => {
            let target = read_bytes20(args, b"target")?;
            let seq = args.get_int(b"seq");
            Ok(KrpcQuery::GetItem {
                sender_id,
                target,
                seq,
            })
        }
        b"put" => {
            let token = args
                .get_bytes(b"token")
                .ok_or(DhtError::InvalidPacket)?
                .to_vec();
            let v_ref = args.get(b"v").ok_or(DhtError::InvalidPacket)?;
            let raw_v = v_ref.data_section().to_vec();
            validate_bep44_value(&raw_v)?;
            let public_key = match args.get_bytes(b"k") {
                Some(k) => Some(<[u8; 32]>::try_from(k).map_err(|_| DhtError::InvalidPacket)?),
                None => None,
            };
            let salt = args.get_bytes(b"salt").unwrap_or(&[]).to_vec();
            if salt.len() > crate::bep44::MAX_BEP44_SALT_BYTES {
                return Err(DhtError::InvalidPacket);
            }
            let seq = args.get_int(b"seq");
            let cas = args.get_int(b"cas");
            let signature = match args.get_bytes(b"sig") {
                Some(s) => Some(<[u8; 64]>::try_from(s).map_err(|_| DhtError::InvalidPacket)?),
                None => None,
            };
            Ok(KrpcQuery::PutItem {
                sender_id,
                token,
                raw_v,
                public_key,
                salt,
                seq,
                cas,
                signature,
            })
        }
        b"sample_infohashes" => {
            let target = read_bytes20(args, b"target")?;
            Ok(KrpcQuery::SampleInfoHashes { sender_id, target })
        }
        _ => Err(DhtError::InvalidPacket),
    }
}

fn decode_response(r: BencodeDict<'_, '_>) -> Result<KrpcResponse, DhtError> {
    let sender_id = DhtNodeId(read_bytes20(r, b"id")?);
    let token = r.get_bytes(b"token").map(<[u8]>::to_vec);

    let nodes = match r.get(b"nodes") {
        Some(n_ref) => {
            let bytes = n_ref.as_bytes().ok_or(DhtError::InvalidPacket)?;
            decode_compact_nodes_v4(bytes)?
        }
        None => Vec::new(),
    };
    let nodes6 = match r.get(b"nodes6") {
        Some(n6_ref) => {
            let bytes = n6_ref.as_bytes().ok_or(DhtError::InvalidPacket)?;
            decode_compact_nodes_v6(bytes)?
        }
        None => Vec::new(),
    };

    let mut values = Vec::new();
    if let Some(vals_ref) = r.get(b"values") {
        let vals_list = vals_ref.as_list().ok_or(DhtError::InvalidPacket)?;
        for item in vals_list {
            let b = item.as_bytes().ok_or(DhtError::InvalidPacket)?;
            let sa = decode_compact_peer(b).ok_or(DhtError::InvalidPacket)?;
            values.push(sa);
        }
    }

    let raw_v = match r.get(b"v") {
        Some(v_ref) => {
            let raw = v_ref.data_section().to_vec();
            validate_bep44_value(&raw)?;
            Some(raw)
        }
        None => None,
    };
    let public_key = match r.get_bytes(b"k") {
        Some(k) => Some(<[u8; 32]>::try_from(k).map_err(|_| DhtError::InvalidPacket)?),
        None => None,
    };
    let seq = r.get_int(b"seq");
    let signature = match r.get_bytes(b"sig") {
        Some(s) => Some(<[u8; 64]>::try_from(s).map_err(|_| DhtError::InvalidPacket)?),
        None => None,
    };

    let samples = match r.get(b"samples") {
        Some(s_ref) => {
            let bytes = s_ref.as_bytes().ok_or(DhtError::InvalidPacket)?;
            if bytes.len().rem_euclid(20) != 0 {
                return Err(DhtError::InvalidPacket);
            }
            let (chunks, _) = bytes.as_chunks::<20>();
            chunks.iter().map(|&arr| InfoHashV1(arr)).collect()
        }
        None => Vec::new(),
    };
    let sample_interval = r.get_int(b"interval").and_then(|v| {
        if v >= 0 {
            Some(u32::try_from(v).unwrap_or(u32::MAX))
        } else {
            None
        }
    });
    let sample_num = r.get_int(b"num").and_then(|v| {
        if v >= 0 {
            Some(u32::try_from(v).unwrap_or(u32::MAX))
        } else {
            None
        }
    });

    Ok(KrpcResponse {
        sender_id,
        token,
        nodes,
        nodes6,
        values,
        raw_v,
        public_key,
        seq,
        signature,
        samples,
        sample_interval,
        sample_num,
    })
}

fn read_bytes20(dict: BencodeDict<'_, '_>, key: &[u8]) -> Result<[u8; 20], DhtError> {
    let raw = dict.get_bytes(key).ok_or(DhtError::InvalidPacket)?;
    raw.try_into().map_err(|_| DhtError::InvalidPacket)
}

fn parse_want(dict: BencodeDict<'_, '_>) -> KrpcWant {
    let Some(list) = dict.get_list(b"want") else {
        return KrpcWant::default();
    };
    let mut want = KrpcWant::default();
    for item in list {
        if let Some(b) = item.as_bytes() {
            if b == b"n4" {
                want.n4 = true;
            } else if b == b"n6" {
                want.n6 = true;
            }
        }
    }
    want
}

/// Decodes BEP 5 compact IPv4 nodes (`26 * N` bytes).
pub fn decode_compact_nodes_v4(raw: &[u8]) -> Result<Vec<CompactNode>, DhtError> {
    if raw.len().rem_euclid(26) != 0 {
        return Err(DhtError::InvalidPacket);
    }
    let (chunks, _) = raw.as_chunks::<26>();
    let mut out = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let (id_slice, addr_slice) = chunk.split_at(20);
        let (ip_slice, port_slice) = addr_slice.split_at(4);
        let id: [u8; 20] = id_slice.try_into().map_err(|_| DhtError::InvalidPacket)?;
        let ip: [u8; 4] = ip_slice.try_into().map_err(|_| DhtError::InvalidPacket)?;
        let port: [u8; 2] = port_slice.try_into().map_err(|_| DhtError::InvalidPacket)?;
        out.push(CompactNode {
            id: DhtNodeId(id),
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), u16::from_be_bytes(port)),
        });
    }
    Ok(out)
}

/// Decodes BEP 32 compact IPv6 nodes (`38 * N` bytes).
pub fn decode_compact_nodes_v6(raw: &[u8]) -> Result<Vec<CompactNode>, DhtError> {
    if raw.len().rem_euclid(38) != 0 {
        return Err(DhtError::InvalidPacket);
    }
    let (chunks, _) = raw.as_chunks::<38>();
    let mut out = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let (id_slice, addr_slice) = chunk.split_at(20);
        let (ip_slice, port_slice) = addr_slice.split_at(16);
        let id: [u8; 20] = id_slice.try_into().map_err(|_| DhtError::InvalidPacket)?;
        let ip: [u8; 16] = ip_slice.try_into().map_err(|_| DhtError::InvalidPacket)?;
        let port: [u8; 2] = port_slice.try_into().map_err(|_| DhtError::InvalidPacket)?;
        out.push(CompactNode {
            id: DhtNodeId(id),
            addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), u16::from_be_bytes(port)),
        });
    }
    Ok(out)
}

fn decode_compact_peer(raw: &[u8]) -> Option<SocketAddr> {
    match raw.len() {
        6 => {
            let (ip_slice, port_slice) = raw.split_at(4);
            let ip: [u8; 4] = ip_slice.try_into().ok()?;
            let port: [u8; 2] = port_slice.try_into().ok()?;
            Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(ip)),
                u16::from_be_bytes(port),
            ))
        }
        18 => {
            let (ip_slice, port_slice) = raw.split_at(16);
            let ip: [u8; 16] = ip_slice.try_into().ok()?;
            let port: [u8; 2] = port_slice.try_into().ok()?;
            Some(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(ip)),
                u16::from_be_bytes(port),
            ))
        }
        _ => None,
    }
}

fn decode_compact_ip_port(raw: &[u8]) -> Option<SocketAddr> {
    match raw.len() {
        4 => {
            let ip: [u8; 4] = raw.try_into().ok()?;
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), 0))
        }
        16 => {
            let ip: [u8; 16] = raw.try_into().ok()?;
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), 0))
        }
        6 | 18 => decode_compact_peer(raw),
        _ => None,
    }
}

/// Encodes BEP 5 compact IPv4 nodes (`26 * N` bytes).
#[must_use]
pub fn encode_compact_nodes_v4(nodes: &[CompactNode]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nodes.len().saturating_mul(26));
    for n in nodes {
        if let IpAddr::V4(v4) = normalize_ip(n.addr.ip()) {
            out.extend_from_slice(&n.id.0);
            out.extend_from_slice(&v4.octets());
            out.extend_from_slice(&n.addr.port().to_be_bytes());
        }
    }
    out
}

/// Encodes BEP 32 compact IPv6 nodes (`38 * N` bytes).
#[must_use]
pub fn encode_compact_nodes_v6(nodes: &[CompactNode]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nodes.len().saturating_mul(38));
    for n in nodes {
        if let IpAddr::V6(v6) = n.addr.ip()
            && v6.to_ipv4_mapped().is_none()
        {
            out.extend_from_slice(&n.id.0);
            out.extend_from_slice(&v6.octets());
            out.extend_from_slice(&n.addr.port().to_be_bytes());
        }
    }
    out
}

fn encode_compact_ip_port(addr: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(18);
    match normalize_ip(addr.ip()) {
        IpAddr::V4(v4) => out.extend_from_slice(&v4.octets()),
        IpAddr::V6(v6) => out.extend_from_slice(&v6.octets()),
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
    out
}

/// Encodes a KRPC query packet, omitting `"v"` in stealth mode and adding `"ro": 1` when read-only.
#[must_use]
pub fn encode_krpc_query(
    tid: &[u8],
    query: &KrpcQuery,
    read_only: bool,
    client_version: Option<&[u8]>,
) -> Vec<u8> {
    let mut root = BTreeMap::new();
    root.insert(b"t".to_vec(), BencodeValue::Bytes(tid.to_vec()));
    root.insert(b"y".to_vec(), BencodeValue::Bytes(b"q".to_vec()));
    if read_only {
        root.insert(b"ro".to_vec(), BencodeValue::Int(1));
    }
    if let Some(v) = client_version {
        root.insert(b"v".to_vec(), BencodeValue::Bytes(v.to_vec()));
    }

    let mut args = BTreeMap::new();
    let mut raw_v_for_args: Option<&[u8]> = None;
    let q_name: &[u8] = match query {
        KrpcQuery::Ping { sender_id } => {
            args.insert(b"id".to_vec(), BencodeValue::Bytes(sender_id.0.to_vec()));
            b"ping"
        }
        KrpcQuery::FindNode {
            sender_id,
            target,
            want,
            bootstrap,
        } => {
            args.insert(b"id".to_vec(), BencodeValue::Bytes(sender_id.0.to_vec()));
            args.insert(b"target".to_vec(), BencodeValue::Bytes(target.to_vec()));
            insert_want(&mut args, *want);
            if *bootstrap {
                args.insert(b"bs".to_vec(), BencodeValue::Int(1));
            }
            b"find_node"
        }
        KrpcQuery::GetPeers {
            sender_id,
            info_hash,
            want,
        } => {
            args.insert(b"id".to_vec(), BencodeValue::Bytes(sender_id.0.to_vec()));
            args.insert(
                b"info_hash".to_vec(),
                BencodeValue::Bytes(info_hash.0.to_vec()),
            );
            insert_want(&mut args, *want);
            b"get_peers"
        }
        KrpcQuery::AnnouncePeer {
            sender_id,
            info_hash,
            port,
            implied_port,
            token,
            is_seed,
        } => {
            args.insert(b"id".to_vec(), BencodeValue::Bytes(sender_id.0.to_vec()));
            args.insert(
                b"info_hash".to_vec(),
                BencodeValue::Bytes(info_hash.0.to_vec()),
            );
            args.insert(b"port".to_vec(), BencodeValue::Int(i64::from(*port)));
            if *implied_port {
                args.insert(b"implied_port".to_vec(), BencodeValue::Int(1));
            }
            args.insert(b"token".to_vec(), BencodeValue::Bytes(token.clone()));
            if *is_seed {
                args.insert(b"seed".to_vec(), BencodeValue::Int(1));
            }
            b"announce_peer"
        }
        KrpcQuery::GetItem {
            sender_id,
            target,
            seq,
        } => {
            args.insert(b"id".to_vec(), BencodeValue::Bytes(sender_id.0.to_vec()));
            args.insert(b"target".to_vec(), BencodeValue::Bytes(target.to_vec()));
            if let Some(s) = seq {
                args.insert(b"seq".to_vec(), BencodeValue::Int(*s));
            }
            b"get"
        }
        KrpcQuery::PutItem {
            sender_id,
            token,
            raw_v,
            public_key,
            salt,
            seq,
            cas,
            signature,
        } => {
            args.insert(b"id".to_vec(), BencodeValue::Bytes(sender_id.0.to_vec()));
            args.insert(b"token".to_vec(), BencodeValue::Bytes(token.clone()));
            if validate_bep44_value(raw_v).is_ok() {
                raw_v_for_args = Some(raw_v.as_slice());
            }
            if let Some(pk) = public_key {
                args.insert(b"k".to_vec(), BencodeValue::Bytes(pk.to_vec()));
            }
            if !salt.is_empty() {
                args.insert(b"salt".to_vec(), BencodeValue::Bytes(salt.clone()));
            }
            if let Some(s) = seq {
                args.insert(b"seq".to_vec(), BencodeValue::Int(*s));
            }
            if let Some(c) = cas {
                args.insert(b"cas".to_vec(), BencodeValue::Int(*c));
            }
            if let Some(sig) = signature {
                args.insert(b"sig".to_vec(), BencodeValue::Bytes(sig.to_vec()));
            }
            b"put"
        }
        KrpcQuery::SampleInfoHashes { sender_id, target } => {
            args.insert(b"id".to_vec(), BencodeValue::Bytes(sender_id.0.to_vec()));
            args.insert(b"target".to_vec(), BencodeValue::Bytes(target.to_vec()));
            b"sample_infohashes"
        }
    };

    let args_bytes =
        encode_dict_with_raw_entry(args, raw_v_for_args.map(|rv| (b"v".as_slice(), rv)));
    root.insert(b"q".to_vec(), BencodeValue::Bytes(q_name.to_vec()));
    encode_dict_with_raw_entry(root, Some((b"a".as_slice(), &args_bytes)))
}

fn encode_dict_with_raw_entry(
    mut entries: BTreeMap<Vec<u8>, BencodeValue>,
    raw_entry: Option<(&[u8], &[u8])>,
) -> Vec<u8> {
    if let Some((rk, _)) = raw_entry {
        entries.remove(rk);
    }
    let mut out = Vec::new();
    out.push(b'd');
    let mut pending_raw = raw_entry;
    for (k, v) in entries {
        if let Some((rk, rv)) = pending_raw
            && rk < k.as_slice()
        {
            encode_bytes(rk, &mut out);
            out.extend_from_slice(rv);
            pending_raw = None;
        }
        encode_bytes(&k, &mut out);
        out.extend_from_slice(&encode_value(&v));
    }
    if let Some((rk, rv)) = pending_raw {
        encode_bytes(rk, &mut out);
        out.extend_from_slice(rv);
    }
    out.push(b'e');
    out
}

fn insert_want(args: &mut BTreeMap<Vec<u8>, BencodeValue>, want: KrpcWant) {
    let mut items = Vec::new();
    if want.n4 {
        items.push(BencodeValue::Bytes(b"n4".to_vec()));
    }
    if want.n6 {
        items.push(BencodeValue::Bytes(b"n6".to_vec()));
    }
    if !items.is_empty() {
        args.insert(b"want".to_vec(), BencodeValue::List(items));
    }
}

/// Encodes a KRPC response packet with optional outer BEP 42 `"ip"`, `"ro"`, and `"v"`.
#[must_use]
pub fn encode_krpc_response(
    tid: &[u8],
    resp: &KrpcResponse,
    external_ip: Option<SocketAddr>,
    read_only: bool,
    client_version: Option<&[u8]>,
) -> Vec<u8> {
    let mut root = BTreeMap::new();
    root.insert(b"t".to_vec(), BencodeValue::Bytes(tid.to_vec()));
    root.insert(b"y".to_vec(), BencodeValue::Bytes(b"r".to_vec()));
    if let Some(ext) = external_ip {
        root.insert(
            b"ip".to_vec(),
            BencodeValue::Bytes(encode_compact_ip_port(ext)),
        );
    }
    if read_only {
        root.insert(b"ro".to_vec(), BencodeValue::Int(1));
    }
    if let Some(v) = client_version {
        root.insert(b"v".to_vec(), BencodeValue::Bytes(v.to_vec()));
    }

    let mut r = BTreeMap::new();
    r.insert(
        b"id".to_vec(),
        BencodeValue::Bytes(resp.sender_id.0.to_vec()),
    );
    if let Some(ref tok) = resp.token {
        r.insert(b"token".to_vec(), BencodeValue::Bytes(tok.clone()));
    }
    if !resp.nodes.is_empty() {
        r.insert(
            b"nodes".to_vec(),
            BencodeValue::Bytes(encode_compact_nodes_v4(&resp.nodes)),
        );
    }
    if !resp.nodes6.is_empty() {
        r.insert(
            b"nodes6".to_vec(),
            BencodeValue::Bytes(encode_compact_nodes_v6(&resp.nodes6)),
        );
    }
    if !resp.values.is_empty() {
        let vals = resp
            .values
            .iter()
            .map(|&sa| BencodeValue::Bytes(encode_compact_ip_port(sa)))
            .collect();
        r.insert(b"values".to_vec(), BencodeValue::List(vals));
    }
    let raw_v_entry = resp
        .raw_v
        .as_deref()
        .filter(|rv| validate_bep44_value(rv).is_ok())
        .map(|rv| (b"v".as_slice(), rv));
    if let Some(pk) = resp.public_key {
        r.insert(b"k".to_vec(), BencodeValue::Bytes(pk.to_vec()));
    }
    if let Some(seq) = resp.seq {
        r.insert(b"seq".to_vec(), BencodeValue::Int(seq));
    }
    if let Some(sig) = resp.signature {
        r.insert(b"sig".to_vec(), BencodeValue::Bytes(sig.to_vec()));
    }
    if !resp.samples.is_empty() || resp.sample_interval.is_some() {
        let mut s_bytes = Vec::with_capacity(resp.samples.len().saturating_mul(20));
        for ih in &resp.samples {
            s_bytes.extend_from_slice(&ih.0);
        }
        r.insert(b"samples".to_vec(), BencodeValue::Bytes(s_bytes));
    }
    if let Some(interval) = resp.sample_interval {
        r.insert(b"interval".to_vec(), BencodeValue::Int(i64::from(interval)));
    }
    if let Some(num) = resp.sample_num {
        r.insert(b"num".to_vec(), BencodeValue::Int(i64::from(num)));
    }

    let r_bytes = encode_dict_with_raw_entry(r, raw_v_entry);
    encode_dict_with_raw_entry(root, Some((b"r".as_slice(), &r_bytes)))
}

/// Encodes a KRPC error packet (`"y": "e"`).
#[must_use]
pub fn encode_krpc_error(
    tid: &[u8],
    code: i64,
    message: &str,
    client_version: Option<&[u8]>,
) -> Vec<u8> {
    let mut root = BTreeMap::new();
    root.insert(b"t".to_vec(), BencodeValue::Bytes(tid.to_vec()));
    root.insert(b"y".to_vec(), BencodeValue::Bytes(b"e".to_vec()));
    if let Some(v) = client_version {
        root.insert(b"v".to_vec(), BencodeValue::Bytes(v.to_vec()));
    }
    root.insert(
        b"e".to_vec(),
        BencodeValue::List(vec![
            BencodeValue::Int(code),
            BencodeValue::from_utf8(message),
        ]),
    );
    encode_value(&BencodeValue::Dict(root))
}
