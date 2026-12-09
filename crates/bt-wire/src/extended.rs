//! BEP 10 extended handshake & registry, BEP 9 `ut_metadata`, BEP 11 `ut_pex`,
//! BEP 21 `upload_only`, BEP 54 `lt_donthave`, and BEP 55 `ut_holepunch`.

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bt_bencode::{BencodeValue, DecodeLimits, DecodeMode, decode, decode_prefix, encode_value};
use bt_metainfo::{InfoHashSet, sha256};
use sha1::{Digest as _, Sha1};

use crate::WireError;
use crate::blocklist::is_valid_public_peer_addr;

/// Standard BEP 10 extension name for BEP 9 metadata exchange.
pub const EXT_UT_METADATA: &str = "ut_metadata";
/// Standard BEP 10 extension name for BEP 11 Peer Exchange.
pub const EXT_UT_PEX: &str = "ut_pex";
/// Standard BEP 10 extension name for BEP 54 `lt_donthave`.
pub const EXT_LT_DONTHAVE: &str = "lt_donthave";
/// Standard BEP 10 extension name for BEP 21 `upload_only`.
pub const EXT_UPLOAD_ONLY: &str = "upload_only";
/// Standard BEP 10 extension name for BEP 55 `ut_holepunch`.
pub const EXT_UT_HOLEPUNCH: &str = "ut_holepunch";

/// BEP 9 metadata chunk size (`16 KiB`).
pub const METADATA_PIECE_SIZE: u32 = 16 * 1024;
/// Default maximum BEP 9 metadata blob size (`4 MiB`).
pub const DEFAULT_MAX_METADATA_SIZE: u32 = 4 * 1024 * 1024;
/// Maximum BEP 10 extended handshake dictionary size (`64 KiB`).
pub const MAX_EXTENDED_HANDSHAKE_BYTES: usize = 64 * 1024;
/// Maximum bencode header size for a BEP 9 `ut_metadata` message (`16 KiB`).
pub const MAX_UT_METADATA_HEADER_BYTES: usize = 16 * 1024;
/// Maximum BEP 11 `ut_pex` payload size (`64 KiB`).
pub const MAX_UT_PEX_BYTES: usize = 64 * 1024;
/// Default maximum peers per category in a single `ut_pex` frame.
pub const DEFAULT_MAX_PEX_PEERS_PER_MSG: usize = 100;

/// Parsed or outbound BEP 10 extended handshake dictionary (`extended_id == 0`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtendedHandshake {
    /// Extension map (`name -> dynamic_id`, where `0` strictly means disabled).
    pub m: BTreeMap<String, u8>,
    /// Optional peer client/version string (`v`).
    pub v: Option<String>,
    /// Optional peer TCP listening port (`p`).
    pub p: Option<u16>,
    /// Optional external IP reported by the peer (`yourip`, 4 or 16 bytes).
    pub yourip: Option<IpAddr>,
    /// Optional peer IPv4 address (`ipv4`, 4 bytes).
    pub ipv4: Option<Ipv4Addr>,
    /// Optional peer IPv6 address (`ipv6`, 16 bytes).
    pub ipv6: Option<Ipv6Addr>,
    /// Optional max outstanding request queue size (`reqq`).
    pub reqq: Option<u32>,
    /// Optional BEP 9 info dictionary size (`metadata_size`).
    pub metadata_size: Option<u32>,
    /// Optional BEP 21 upload-only flag (`upload_only`).
    pub upload_only: Option<bool>,
    /// Optional BEP 10 MSE obfuscation preference flag (`e`, `1` = prefers MSE).
    pub prefers_encryption: Option<bool>,
}

impl ExtendedHandshake {
    /// Decodes a BEP 10 extended handshake bencoded dictionary.
    pub fn decode(payload: &[u8]) -> Result<Self, WireError> {
        let limits = DecodeLimits::dht().with_max_bytes(MAX_EXTENDED_HANDSHAKE_BYTES);
        let doc = decode(payload, DecodeMode::LenientV1, limits)
            .map_err(|e| WireError::ProtocolViolation(format!("invalid BEP 10 handshake: {e}")))?;
        let Some(dict) = doc.root().as_dict() else {
            return Err(WireError::ProtocolViolation(
                "BEP 10 handshake root must be a dictionary".to_owned(),
            ));
        };

        let mut hs = Self::default();

        if let Some(m_val) = dict.get(b"m") {
            let Some(m_dict) = m_val.as_dict() else {
                return Err(WireError::ProtocolViolation(
                    "BEP 10 `m` must be a dictionary".to_owned(),
                ));
            };
            for (k_bytes, v_ref) in m_dict.iter() {
                let name = String::from_utf8_lossy(k_bytes).into_owned();
                let Some(raw_id) = v_ref.as_int() else {
                    return Err(WireError::ProtocolViolation(format!(
                        "BEP 10 `m[{name}]` must be an integer"
                    )));
                };
                let id = u8::try_from(raw_id).map_err(|_| {
                    WireError::ProtocolViolation(format!(
                        "BEP 10 `m[{name}]` id {raw_id} out of 0..=255 range"
                    ))
                })?;
                hs.m.insert(name, id);
            }
        }

        if let Some(v_bytes) = dict.get_bytes(b"v") {
            hs.v = Some(String::from_utf8_lossy(v_bytes).into_owned());
        }

        if let Some(p_raw) = dict.get_int(b"p") {
            let port = u16::try_from(p_raw).map_err(|_| {
                WireError::ProtocolViolation(format!("BEP 10 `p` port {p_raw} out of range"))
            })?;
            hs.p = Some(port);
        }

        if let Some(ip_bytes) = dict.get_bytes(b"yourip") {
            hs.yourip = Some(parse_compact_ip(ip_bytes, "yourip")?);
        }

        if let Some(v4_bytes) = dict.get_bytes(b"ipv4") {
            let arr: [u8; 4] = v4_bytes.try_into().map_err(|_| {
                WireError::ProtocolViolation("BEP 10 `ipv4` must be 4 bytes".to_owned())
            })?;
            hs.ipv4 = Some(Ipv4Addr::from(arr));
        }

        if let Some(v6_bytes) = dict.get_bytes(b"ipv6") {
            let arr: [u8; 16] = v6_bytes.try_into().map_err(|_| {
                WireError::ProtocolViolation("BEP 10 `ipv6` must be 16 bytes".to_owned())
            })?;
            hs.ipv6 = Some(Ipv6Addr::from(arr));
        }

        if let Some(reqq_raw) = dict.get_int(b"reqq") {
            let reqq = u32::try_from(reqq_raw).map_err(|_| {
                WireError::ProtocolViolation(format!("BEP 10 `reqq` {reqq_raw} out of range"))
            })?;
            hs.reqq = Some(reqq);
        }

        if let Some(meta_raw) = dict.get_int(b"metadata_size") {
            let meta_sz = u32::try_from(meta_raw).map_err(|_| {
                WireError::ProtocolViolation(format!(
                    "BEP 10 `metadata_size` {meta_raw} out of range"
                ))
            })?;
            hs.metadata_size = Some(meta_sz);
        }

        if let Some(uo_raw) = dict.get_int(b"upload_only") {
            hs.upload_only = Some(uo_raw != 0);
        }

        if let Some(e_raw) = dict.get_int(b"e") {
            hs.prefers_encryption = Some(e_raw != 0);
        }

        Ok(hs)
    }

    /// Encodes this BEP 10 extended handshake into canonical bencode bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut root = BTreeMap::new();
        if !self.m.is_empty() {
            let mut m_map = BTreeMap::new();
            for (k, &v) in &self.m {
                m_map.insert(k.as_bytes().to_vec(), BencodeValue::Int(i64::from(v)));
            }
            root.insert(b"m".to_vec(), BencodeValue::Dict(m_map));
        }
        if let Some(ref v) = self.v {
            root.insert(b"v".to_vec(), BencodeValue::Bytes(v.as_bytes().to_vec()));
        }
        if let Some(p) = self.p {
            root.insert(b"p".to_vec(), BencodeValue::Int(i64::from(p)));
        }
        if let Some(yourip) = self.yourip {
            let bytes = match yourip {
                IpAddr::V4(v4) => v4.octets().to_vec(),
                IpAddr::V6(v6) => v6.octets().to_vec(),
            };
            root.insert(b"yourip".to_vec(), BencodeValue::Bytes(bytes));
        }
        if let Some(v4) = self.ipv4 {
            root.insert(b"ipv4".to_vec(), BencodeValue::Bytes(v4.octets().to_vec()));
        }
        if let Some(v6) = self.ipv6 {
            root.insert(b"ipv6".to_vec(), BencodeValue::Bytes(v6.octets().to_vec()));
        }
        if let Some(reqq) = self.reqq {
            root.insert(b"reqq".to_vec(), BencodeValue::Int(i64::from(reqq)));
        }
        if let Some(meta_sz) = self.metadata_size {
            root.insert(
                b"metadata_size".to_vec(),
                BencodeValue::Int(i64::from(meta_sz)),
            );
        }
        if let Some(uo) = self.upload_only {
            root.insert(
                b"upload_only".to_vec(),
                BencodeValue::Int(if uo { 1 } else { 0 }),
            );
        }
        if let Some(pref) = self.prefers_encryption {
            root.insert(b"e".to_vec(), BencodeValue::Int(if pref { 1 } else { 0 }));
        }
        encode_value(&BencodeValue::Dict(root))
    }
}

fn parse_compact_ip(bytes: &[u8], field: &str) -> Result<IpAddr, WireError> {
    match bytes.len() {
        4 => {
            let arr: [u8; 4] = bytes
                .try_into()
                .map_err(|_| WireError::ProtocolViolation(format!("invalid {field}")))?;
            Ok(IpAddr::V4(Ipv4Addr::from(arr)))
        }
        16 => {
            let arr: [u8; 16] = bytes
                .try_into()
                .map_err(|_| WireError::ProtocolViolation(format!("invalid {field}")))?;
            Ok(IpAddr::V6(Ipv6Addr::from(arr)))
        }
        len => Err(WireError::ProtocolViolation(format!(
            "BEP 10 `{field}` invalid length {len}"
        ))),
    }
}

/// Maximum BEP 10 extension entries retained in [`Bep10Registry`] for a single peer.
pub const MAX_REMOTE_BEP10_ENTRIES: usize = 32;
/// Maximum BEP 10 extension name length in bytes.
pub const MAX_REMOTE_BEP10_NAME_LEN: usize = 64;

/// Bidirectional BEP 10 dynamic extension ID table enforcing strict `0 = disabled` semantics.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bep10Registry {
    local_name_to_id: BTreeMap<String, u8>,
    local_id_to_name: BTreeMap<u8, String>,
    remote_name_to_id: BTreeMap<String, u8>,
}

impl Bep10Registry {
    /// Creates an empty extension registry.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            local_name_to_id: BTreeMap::new(),
            local_id_to_name: BTreeMap::new(),
            remote_name_to_id: BTreeMap::new(),
        }
    }

    /// Creates a registry populated with standard supported extensions (`1..=5`),
    /// disabling `ut_pex` and `ut_holepunch` when `is_private == true` per BEP 27.
    #[must_use]
    pub fn with_standard_defaults(is_private: bool) -> Self {
        let mut reg = Self::new();
        let _ = reg.set_local(EXT_UT_METADATA, 1);
        if !is_private {
            let _ = reg.set_local(EXT_UT_PEX, 2);
            let _ = reg.set_local(EXT_UT_HOLEPUNCH, 5);
        }
        let _ = reg.set_local(EXT_LT_DONTHAVE, 3);
        let _ = reg.set_local(EXT_UPLOAD_ONLY, 4);
        reg
    }

    /// Registers or disables (`id == 0`) a local extension mapping.
    ///
    /// Returns `Err` if `id != 0` is already bound to a different extension name.
    pub fn set_local(&mut self, name: &str, id: u8) -> Result<(), WireError> {
        if id == 0 {
            if let Some(prev_id) = self.local_name_to_id.remove(name) {
                self.local_id_to_name.remove(&prev_id);
            }
            return Ok(());
        }
        if let Some(existing_name) = self.local_id_to_name.get(&id)
            && existing_name != name
        {
            return Err(WireError::ProtocolViolation(format!(
                "duplicate local BEP 10 id {id} for `{name}` and `{existing_name}`"
            )));
        }
        if let Some(prev_id) = self.local_name_to_id.insert(name.to_owned(), id) {
            self.local_id_to_name.remove(&prev_id);
        }
        self.local_id_to_name.insert(id, name.to_owned());
        Ok(())
    }

    /// Applies an incoming peer BEP 10 handshake `m` dictionary, replacing any prior
    /// remote mapping and enforcing bounded extension count and key lengths.
    pub fn apply_remote_handshake(&mut self, hs: &ExtendedHandshake) {
        self.remote_name_to_id.clear();
        for &known in &[
            EXT_UT_METADATA,
            EXT_UT_PEX,
            EXT_UT_HOLEPUNCH,
            EXT_LT_DONTHAVE,
            EXT_UPLOAD_ONLY,
        ] {
            if let Some(&id) = hs.m.get(known)
                && id != 0
                && self.remote_name_to_id.len() < MAX_REMOTE_BEP10_ENTRIES
            {
                self.remote_name_to_id.insert(known.to_owned(), id);
            }
        }
        for (name, &id) in &hs.m {
            if self.remote_name_to_id.len() >= MAX_REMOTE_BEP10_ENTRIES {
                break;
            }
            if id != 0
                && name.len() <= MAX_REMOTE_BEP10_NAME_LEN
                && !self.remote_name_to_id.contains_key(name)
            {
                self.remote_name_to_id.insert(name.clone(), id);
            }
        }
    }

    /// Builds an outbound `m` map reflecting all locally enabled extensions.
    #[must_use]
    pub fn local_m_map(&self) -> BTreeMap<String, u8> {
        self.local_name_to_id.clone()
    }

    /// Looks up the local extension name for an incoming `Extended { id, .. }` message.
    /// Always returns `None` for `id == 0` (the extended handshake ID) or disabled IDs.
    #[must_use]
    pub fn lookup_local(&self, id: u8) -> Option<&str> {
        if id == 0 {
            return None;
        }
        self.local_id_to_name.get(&id).map(String::as_str)
    }

    /// Returns the peer's dynamic ID for sending `name`, or `None` if disabled/unsupported.
    #[must_use]
    pub fn remote_id(&self, name: &str) -> Option<u8> {
        self.remote_name_to_id
            .get(name)
            .copied()
            .filter(|&id| id != 0)
    }

    /// Returns our local dynamic ID for `name`, or `None` if disabled.
    #[must_use]
    pub fn local_id(&self, name: &str) -> Option<u8> {
        self.local_name_to_id
            .get(name)
            .copied()
            .filter(|&id| id != 0)
    }
}

/// BEP 9 `ut_metadata` message variants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UtMetadataMsg {
    Request {
        piece: u32,
    },
    Data {
        piece: u32,
        total_size: u32,
        data: Vec<u8>,
    },
    Reject {
        piece: u32,
    },
}

impl UtMetadataMsg {
    /// Decodes a BEP 9 `ut_metadata` payload enforcing `max_metadata_size` and exact
    /// 16 KiB non-last / exact-remainder last block length checks.
    pub fn decode(payload: &[u8], max_metadata_size: u32) -> Result<Self, WireError> {
        let max_total = MAX_UT_METADATA_HEADER_BYTES.saturating_add(METADATA_PIECE_SIZE as usize);
        if payload.len() > max_total {
            return Err(WireError::FrameTooLarge(
                u32::try_from(payload.len()).unwrap_or(u32::MAX),
            ));
        }
        let limits = DecodeLimits::dht().with_max_bytes(max_total);
        let (doc, header_len) =
            decode_prefix(payload, DecodeMode::LenientV1, limits).map_err(|e| {
                WireError::ProtocolViolation(format!("invalid ut_metadata bencode: {e}"))
            })?;
        if header_len > MAX_UT_METADATA_HEADER_BYTES {
            return Err(WireError::ProtocolViolation(format!(
                "ut_metadata header length {header_len} exceeds cap {MAX_UT_METADATA_HEADER_BYTES}"
            )));
        }
        let Some(dict) = doc.root().as_dict() else {
            return Err(WireError::ProtocolViolation(
                "ut_metadata header must be a dictionary".to_owned(),
            ));
        };

        let msg_type = dict.get_int(b"msg_type").ok_or_else(|| {
            WireError::ProtocolViolation("ut_metadata missing integer `msg_type`".to_owned())
        })?;
        let piece_raw = dict.get_int(b"piece").ok_or_else(|| {
            WireError::ProtocolViolation("ut_metadata missing integer `piece`".to_owned())
        })?;
        let piece = u32::try_from(piece_raw).map_err(|_| {
            WireError::ProtocolViolation(format!("ut_metadata `piece` {piece_raw} out of range"))
        })?;

        let trailing = payload.get(header_len..).unwrap_or(&[]);

        match msg_type {
            0 => {
                if !trailing.is_empty() {
                    return Err(WireError::InvalidMessageLength);
                }
                Ok(Self::Request { piece })
            }
            1 => {
                let total_raw = dict.get_int(b"total_size").ok_or_else(|| {
                    WireError::ProtocolViolation(
                        "ut_metadata data missing integer `total_size`".to_owned(),
                    )
                })?;
                if total_raw <= 0 {
                    return Err(WireError::ProtocolViolation(
                        "ut_metadata `total_size` must be positive".to_owned(),
                    ));
                }
                let total_size =
                    u32::try_from(total_raw).map_err(|_| WireError::FrameTooLarge(u32::MAX))?;
                if total_size > max_metadata_size {
                    return Err(WireError::FrameTooLarge(total_size));
                }
                let expected_len = expected_metadata_piece_len(piece, total_size)?;
                if trailing.len() != expected_len {
                    return Err(WireError::InvalidMessageLength);
                }
                Ok(Self::Data {
                    piece,
                    total_size,
                    data: trailing.to_vec(),
                })
            }
            2 => {
                if !trailing.is_empty() {
                    return Err(WireError::InvalidMessageLength);
                }
                Ok(Self::Reject { piece })
            }
            other => Err(WireError::ProtocolViolation(format!(
                "unknown ut_metadata msg_type {other}"
            ))),
        }
    }

    /// Encodes this `ut_metadata` message onto a new byte buffer.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut dict = BTreeMap::new();
        match self {
            Self::Request { piece } => {
                dict.insert(b"msg_type".to_vec(), BencodeValue::Int(0));
                dict.insert(b"piece".to_vec(), BencodeValue::Int(i64::from(*piece)));
                encode_value(&BencodeValue::Dict(dict))
            }
            Self::Data {
                piece,
                total_size,
                data,
            } => {
                dict.insert(b"msg_type".to_vec(), BencodeValue::Int(1));
                dict.insert(b"piece".to_vec(), BencodeValue::Int(i64::from(*piece)));
                dict.insert(
                    b"total_size".to_vec(),
                    BencodeValue::Int(i64::from(*total_size)),
                );
                let mut out = encode_value(&BencodeValue::Dict(dict));
                out.extend_from_slice(data);
                out
            }
            Self::Reject { piece } => {
                dict.insert(b"msg_type".to_vec(), BencodeValue::Int(2));
                dict.insert(b"piece".to_vec(), BencodeValue::Int(i64::from(*piece)));
                encode_value(&BencodeValue::Dict(dict))
            }
        }
    }
}

/// Computes the exact required byte length for BEP 9 piece `piece` given `total_size > 0`.
pub fn expected_metadata_piece_len(piece: u32, total_size: u32) -> Result<usize, WireError> {
    if total_size == 0 {
        return Err(WireError::ProtocolViolation(
            "metadata total_size cannot be zero".to_owned(),
        ));
    }
    let num_pieces = total_size.div_ceil(METADATA_PIECE_SIZE);
    if piece >= num_pieces {
        return Err(WireError::ProtocolViolation(format!(
            "ut_metadata piece {piece} out of range ({num_pieces})"
        )));
    }
    let last_idx = num_pieces.saturating_sub(1);
    let expected = if piece < last_idx {
        METADATA_PIECE_SIZE
    } else {
        let rem = total_size.checked_rem(METADATA_PIECE_SIZE).unwrap_or(0);
        if rem == 0 { METADATA_PIECE_SIZE } else { rem }
    };
    usize::try_from(expected).map_err(|_| WireError::InvalidMessageLength)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MetadataSlot {
    Missing,
    Requested { peer_id: u64, requested_at_ms: u64 },
    Received(Vec<u8>),
}

/// Result of feeding a `ut_metadata` `Data` piece into [`MetadataAssembler`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetadataAssemblyStatus {
    /// Piece accepted; more pieces remain.
    InProgress,
    /// All pieces received and cryptographically verified against `InfoHashSet`.
    Completed(Vec<u8>),
    /// All pieces arrived, but SHA-1/SHA-256 verification failed; assembler reset for retry.
    HashMismatch { contributors: Vec<u64> },
}

/// Bounded lazy-allocating BEP 9 metadata assembler supporting v1, v2, and hybrid hashes.
#[derive(Clone, Debug)]
pub struct MetadataAssembler {
    expected_hashes: InfoHashSet,
    max_metadata_size: u32,
    total_size: Option<u32>,
    slots: Vec<MetadataSlot>,
    contributors: Vec<Option<u64>>,
    received_count: usize,
    completed: bool,
}

impl MetadataAssembler {
    /// Creates a new assembler enforcing `max_metadata_size` and verifying against `expected_hashes`.
    #[must_use]
    pub const fn new(expected_hashes: InfoHashSet, max_metadata_size: u32) -> Self {
        Self {
            expected_hashes,
            max_metadata_size,
            total_size: None,
            slots: Vec::new(),
            contributors: Vec::new(),
            received_count: 0,
            completed: false,
        }
    }

    /// Returns the configured hard cap in bytes.
    #[must_use]
    pub const fn max_metadata_size(&self) -> u32 {
        self.max_metadata_size
    }

    /// Returns `true` if metadata has been verified and completed.
    #[must_use]
    pub const fn is_completed(&self) -> bool {
        self.completed
    }

    /// Initializes the piece slot table once `total_size` is known (rejecting `0` or `> max`).
    pub fn announce_size(&mut self, total_size: u32) -> Result<u32, WireError> {
        if total_size == 0 {
            return Err(WireError::ProtocolViolation(
                "metadata total_size cannot be zero".to_owned(),
            ));
        }
        if total_size > self.max_metadata_size {
            return Err(WireError::FrameTooLarge(total_size));
        }
        if let Some(existing) = self.total_size {
            if existing != total_size {
                return Err(WireError::ProtocolViolation(format!(
                    "conflicting metadata_size {total_size} vs existing {existing}"
                )));
            }
            return Ok(u32::try_from(self.slots.len()).unwrap_or(u32::MAX));
        }
        let num_pieces = total_size.div_ceil(METADATA_PIECE_SIZE);
        let num_slots =
            usize::try_from(num_pieces).map_err(|_| WireError::FrameTooLarge(total_size))?;
        self.total_size = Some(total_size);
        self.slots = vec![MetadataSlot::Missing; num_slots];
        self.contributors = vec![None; num_slots];
        self.received_count = 0;
        Ok(num_pieces)
    }

    /// Reserves the next missing metadata piece for `peer_id` at `now_ms`.
    pub fn next_request(&mut self, peer_id: u64, now_ms: u64) -> Option<u32> {
        if self.completed {
            return None;
        }
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if matches!(slot, MetadataSlot::Missing) {
                *slot = MetadataSlot::Requested {
                    peer_id,
                    requested_at_ms: now_ms,
                };
                return u32::try_from(idx).ok();
            }
        }
        None
    }

    /// Releases an inflight piece reservation upon `Reject` so another peer can fetch it.
    pub fn on_reject(&mut self, peer_id: u64, piece: u32) {
        let Ok(idx) = usize::try_from(piece) else {
            return;
        };
        if let Some(slot) = self.slots.get_mut(idx)
            && matches!(slot, MetadataSlot::Requested { peer_id: owner, .. } if *owner == peer_id)
        {
            *slot = MetadataSlot::Missing;
        }
    }

    /// Releases all pending piece requests assigned to `peer_id` (e.g. on disconnect).
    pub fn release_peer(&mut self, peer_id: u64) {
        for slot in &mut self.slots {
            if matches!(slot, MetadataSlot::Requested { peer_id: owner, .. } if *owner == peer_id) {
                *slot = MetadataSlot::Missing;
            }
        }
    }

    /// Expires stale requests older than `timeout_ms` at `now_ms`.
    pub fn expire_stale_requests(&mut self, now_ms: u64, timeout_ms: u64) {
        for slot in &mut self.slots {
            if let MetadataSlot::Requested {
                requested_at_ms, ..
            } = *slot
                && now_ms.saturating_sub(requested_at_ms) >= timeout_ms
            {
                *slot = MetadataSlot::Missing;
            }
        }
    }

    /// Consumes a received `ut_metadata` `Data` message, rejecting unsolicited or malformed chunks.
    pub fn on_data(
        &mut self,
        peer_id: u64,
        piece: u32,
        total_size: u32,
        data: &[u8],
    ) -> Result<MetadataAssemblyStatus, WireError> {
        if self.completed {
            return Err(WireError::ProtocolViolation(
                "metadata already completed".to_owned(),
            ));
        }
        if total_size == 0 || total_size > self.max_metadata_size {
            return Err(WireError::FrameTooLarge(total_size));
        }
        let expected_total = self.total_size.ok_or_else(|| {
            WireError::ProtocolViolation(
                "unsolicited ut_metadata data before size handshake".to_owned(),
            )
        })?;
        if total_size != expected_total {
            return Err(WireError::ProtocolViolation(format!(
                "ut_metadata total_size mismatch ({total_size} vs {expected_total})"
            )));
        }

        let expected_len = expected_metadata_piece_len(piece, total_size)?;
        if data.len() != expected_len {
            return Err(WireError::InvalidMessageLength);
        }

        let idx = usize::try_from(piece).map_err(|_| WireError::InvalidMessageLength)?;
        let Some(slot) = self.slots.get_mut(idx) else {
            return Err(WireError::ProtocolViolation(format!(
                "ut_metadata piece {piece} out of bounds"
            )));
        };

        match *slot {
            MetadataSlot::Requested { peer_id: owner, .. } if owner == peer_id => {}
            MetadataSlot::Requested { .. } | MetadataSlot::Missing => {
                return Err(WireError::ProtocolViolation(format!(
                    "unsolicited ut_metadata data for piece {piece} from peer {peer_id}"
                )));
            }
            MetadataSlot::Received(_) => {
                return Err(WireError::ProtocolViolation(format!(
                    "duplicate ut_metadata data for piece {piece}"
                )));
            }
        }

        *slot = MetadataSlot::Received(data.to_vec());
        if let Some(c) = self.contributors.get_mut(idx) {
            *c = Some(peer_id);
        }
        self.received_count = self.received_count.saturating_add(1);

        if self.received_count < self.slots.len() {
            return Ok(MetadataAssemblyStatus::InProgress);
        }

        let mut assembled = Vec::with_capacity(usize::try_from(expected_total).unwrap_or(0));
        for s in &self.slots {
            if let MetadataSlot::Received(chunk) = s {
                assembled.extend_from_slice(chunk);
            }
        }

        if verify_info_hash(&self.expected_hashes, &assembled) {
            self.completed = true;
            return Ok(MetadataAssemblyStatus::Completed(assembled));
        }

        let mut bad_peers: Vec<u64> = self.contributors.iter().flatten().copied().collect();
        bad_peers.sort_unstable();
        bad_peers.dedup();
        // Reset slots so an honest peer can retry cleanly.
        self.total_size = None;
        self.slots.clear();
        self.contributors.clear();
        self.received_count = 0;

        Ok(MetadataAssemblyStatus::HashMismatch {
            contributors: bad_peers,
        })
    }
}

fn verify_info_hash(expected: &InfoHashSet, raw_info: &[u8]) -> bool {
    match expected {
        InfoHashSet::V1(v1) => {
            let digest: [u8; 20] = Sha1::digest(raw_info).into();
            digest == v1.0
        }
        InfoHashSet::V2(v2) => sha256(raw_info) == v2.0,
        InfoHashSet::Hybrid { v1, v2 } => {
            let d1: [u8; 20] = Sha1::digest(raw_info).into();
            d1 == v1.0 && sha256(raw_info) == v2.0
        }
    }
}

/// BEP 11 `ut_pex` peer flags (`added.f` / `added6.f`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PexFlags(pub u8);

impl PexFlags {
    pub const ENCRYPTION: u8 = 0x01;
    pub const SEED: u8 = 0x02;
    pub const UTP: u8 = 0x04;
    pub const HOLEPUNCH: u8 = 0x08;
    pub const REACHABLE: u8 = 0x10;

    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    #[must_use]
    pub const fn prefers_encryption(self) -> bool {
        (self.0 & Self::ENCRYPTION) != 0
    }

    #[must_use]
    pub const fn is_seed(self) -> bool {
        (self.0 & Self::SEED) != 0
    }

    #[must_use]
    pub const fn supports_utp(self) -> bool {
        (self.0 & Self::UTP) != 0
    }

    #[must_use]
    pub const fn supports_holepunch(self) -> bool {
        (self.0 & Self::HOLEPUNCH) != 0
    }

    #[must_use]
    pub const fn is_reachable(self) -> bool {
        (self.0 & Self::REACHABLE) != 0
    }
}

/// Peer entry inside a BEP 11 `ut_pex` message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PexPeer {
    pub addr: SocketAddr,
    pub flags: PexFlags,
}

/// Decoded or outbound BEP 11 `ut_pex` message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UtPexMsg {
    pub added: Vec<PexPeer>,
    pub dropped: Vec<SocketAddr>,
    pub added6: Vec<PexPeer>,
    pub dropped6: Vec<SocketAddr>,
}

impl UtPexMsg {
    /// Decodes a BEP 11 `ut_pex` payload safely, enforcing per-message peer caps
    /// and tolerating omitted `added.f` / `added6.f` flag strings.
    pub fn decode(payload: &[u8], max_peers_per_category: usize) -> Result<Self, WireError> {
        let limits = DecodeLimits::dht().with_max_bytes(MAX_UT_PEX_BYTES);
        let doc = decode(payload, DecodeMode::LenientV1, limits)
            .map_err(|e| WireError::ProtocolViolation(format!("invalid ut_pex bencode: {e}")))?;
        let Some(dict) = doc.root().as_dict() else {
            return Err(WireError::ProtocolViolation(
                "ut_pex payload must be a dictionary".to_owned(),
            ));
        };

        let added_raw = dict.get_bytes(b"added").unwrap_or(&[]);
        let added_f = dict.get_bytes(b"added.f");
        let dropped_raw = dict.get_bytes(b"dropped").unwrap_or(&[]);
        let added6_raw = dict.get_bytes(b"added6").unwrap_or(&[]);
        let added6_f = dict.get_bytes(b"added6.f");
        let dropped6_raw = dict.get_bytes(b"dropped6").unwrap_or(&[]);

        let added = decode_pex_v4_list(added_raw, added_f, max_peers_per_category, "added")?;
        let dropped = decode_pex_v4_addrs(dropped_raw, max_peers_per_category, "dropped")?;
        let added6 = decode_pex_v6_list(added6_raw, added6_f, max_peers_per_category, "added6")?;
        let dropped6 = decode_pex_v6_addrs(dropped6_raw, max_peers_per_category, "dropped6")?;

        Ok(Self {
            added,
            dropped,
            added6,
            dropped6,
        })
    }

    /// Returns all inbound `added` and `added6` peers after removing LAN/bogon/port-0 addresses.
    #[must_use]
    pub fn filtered_added(&self) -> Vec<PexPeer> {
        self.added
            .iter()
            .chain(self.added6.iter())
            .copied()
            .filter(|p| is_valid_public_peer_addr(p.addr))
            .collect()
    }

    /// Encodes this PEX message after strictly stripping LAN/unspecified/bogon/port-0
    /// entries from `added`, `dropped`, `added6`, and `dropped6`.
    #[must_use]
    pub fn encode_filtered(&self) -> Vec<u8> {
        let mut added_bytes = Vec::new();
        let mut added_f = Vec::new();
        for p in &self.added {
            if let SocketAddr::V4(v4) = p.addr
                && is_valid_public_peer_addr(p.addr)
            {
                added_bytes.extend_from_slice(&v4.ip().octets());
                added_bytes.extend_from_slice(&v4.port().to_be_bytes());
                added_f.push(p.flags.0);
            }
        }

        let mut dropped_bytes = Vec::new();
        for &addr in &self.dropped {
            if let SocketAddr::V4(v4) = addr
                && is_valid_public_peer_addr(addr)
            {
                dropped_bytes.extend_from_slice(&v4.ip().octets());
                dropped_bytes.extend_from_slice(&v4.port().to_be_bytes());
            }
        }

        let mut added6_bytes = Vec::new();
        let mut added6_f = Vec::new();
        for p in &self.added6 {
            if let SocketAddr::V6(v6) = p.addr
                && is_valid_public_peer_addr(p.addr)
            {
                added6_bytes.extend_from_slice(&v6.ip().octets());
                added6_bytes.extend_from_slice(&v6.port().to_be_bytes());
                added6_f.push(p.flags.0);
            }
        }

        let mut dropped6_bytes = Vec::new();
        for &addr in &self.dropped6 {
            if let SocketAddr::V6(v6) = addr
                && is_valid_public_peer_addr(addr)
            {
                dropped6_bytes.extend_from_slice(&v6.ip().octets());
                dropped6_bytes.extend_from_slice(&v6.port().to_be_bytes());
            }
        }

        let mut dict = BTreeMap::new();
        if !added_bytes.is_empty() {
            dict.insert(b"added".to_vec(), BencodeValue::Bytes(added_bytes));
            dict.insert(b"added.f".to_vec(), BencodeValue::Bytes(added_f));
        }
        if !dropped_bytes.is_empty() {
            dict.insert(b"dropped".to_vec(), BencodeValue::Bytes(dropped_bytes));
        }
        if !added6_bytes.is_empty() {
            dict.insert(b"added6".to_vec(), BencodeValue::Bytes(added6_bytes));
            dict.insert(b"added6.f".to_vec(), BencodeValue::Bytes(added6_f));
        }
        if !dropped6_bytes.is_empty() {
            dict.insert(b"dropped6".to_vec(), BencodeValue::Bytes(dropped6_bytes));
        }
        encode_value(&BencodeValue::Dict(dict))
    }
}

fn decode_pex_v4_list(
    raw: &[u8],
    flags_opt: Option<&[u8]>,
    max_entries: usize,
    name: &str,
) -> Result<Vec<PexPeer>, WireError> {
    let addrs = decode_pex_v4_addrs(raw, max_entries, name)?;
    if let Some(flags) = flags_opt
        && flags.len() != addrs.len()
    {
        return Err(WireError::ProtocolViolation(format!(
            "ut_pex `{name}.f` length {} does not match peer count {}",
            flags.len(),
            addrs.len()
        )));
    }
    Ok(addrs
        .into_iter()
        .enumerate()
        .map(|(i, addr)| PexPeer {
            addr,
            flags: flags_opt
                .and_then(|f| f.get(i).copied())
                .map_or_else(PexFlags::empty, PexFlags),
        })
        .collect())
}

fn decode_pex_v4_addrs(
    raw: &[u8],
    max_entries: usize,
    name: &str,
) -> Result<Vec<SocketAddr>, WireError> {
    if raw.len().checked_rem(6) != Some(0) {
        return Err(WireError::ProtocolViolation(format!(
            "ut_pex `{name}` byte length {} is not a multiple of 6",
            raw.len()
        )));
    }
    let count = raw.len() / 6;
    if count > max_entries {
        return Err(WireError::ProtocolViolation(format!(
            "ut_pex `{name}` count {count} exceeds cap {max_entries}"
        )));
    }
    let mut out = Vec::with_capacity(count);
    let (chunks, _) = raw.as_chunks::<6>();
    for chunk in chunks {
        let ip_arr = [chunk[0], chunk[1], chunk[2], chunk[3]];
        let port_arr = [chunk[4], chunk[5]];
        out.push(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::from(ip_arr)),
            u16::from_be_bytes(port_arr),
        ));
    }
    Ok(out)
}

fn decode_pex_v6_list(
    raw: &[u8],
    flags_opt: Option<&[u8]>,
    max_entries: usize,
    name: &str,
) -> Result<Vec<PexPeer>, WireError> {
    let addrs = decode_pex_v6_addrs(raw, max_entries, name)?;
    if let Some(flags) = flags_opt
        && flags.len() != addrs.len()
    {
        return Err(WireError::ProtocolViolation(format!(
            "ut_pex `{name}.f` length {} does not match peer count {}",
            flags.len(),
            addrs.len()
        )));
    }
    Ok(addrs
        .into_iter()
        .enumerate()
        .map(|(i, addr)| PexPeer {
            addr,
            flags: flags_opt
                .and_then(|f| f.get(i).copied())
                .map_or_else(PexFlags::empty, PexFlags),
        })
        .collect())
}

fn decode_pex_v6_addrs(
    raw: &[u8],
    max_entries: usize,
    name: &str,
) -> Result<Vec<SocketAddr>, WireError> {
    if raw.len().checked_rem(18) != Some(0) {
        return Err(WireError::ProtocolViolation(format!(
            "ut_pex `{name}` byte length {} is not a multiple of 18",
            raw.len()
        )));
    }
    let count = raw.len() / 18;
    if count > max_entries {
        return Err(WireError::ProtocolViolation(format!(
            "ut_pex `{name}` count {count} exceeds cap {max_entries}"
        )));
    }
    let mut out = Vec::with_capacity(count);
    let (chunks, _) = raw.as_chunks::<18>();
    for chunk in chunks {
        let Some(ip_b) = chunk.get(0..16) else {
            return Err(WireError::InvalidMessageLength);
        };
        let ip_arr: [u8; 16] = ip_b
            .try_into()
            .map_err(|_| WireError::InvalidMessageLength)?;
        let port_arr = [chunk[16], chunk[17]];
        out.push(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::from(ip_arr)),
            u16::from_be_bytes(port_arr),
        ));
    }
    Ok(out)
}

/// Configuration for BEP 11 `ut_pex` flood protection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PexConfig {
    /// Sliding window duration in milliseconds (default `60_000` ms).
    pub window_ms: u64,
    /// Maximum `ut_pex` messages accepted within `window_ms` (default `2`).
    pub max_messages_per_window: usize,
    /// Maximum peer entries permitted per category in one `ut_pex` message (default `100`).
    pub max_peers_per_category: usize,
}

impl Default for PexConfig {
    fn default() -> Self {
        Self {
            window_ms: 60_000,
            max_messages_per_window: 2,
            max_peers_per_category: DEFAULT_MAX_PEX_PEERS_PER_MSG,
        }
    }
}

/// Sliding-window rate/flood limiter for incoming BEP 11 `ut_pex` messages.
#[derive(Clone, Debug)]
pub struct PexRateLimiter {
    config: PexConfig,
    timestamps_ms: VecDeque<u64>,
}

impl Default for PexRateLimiter {
    fn default() -> Self {
        Self::new(PexConfig::default())
    }
}

impl PexRateLimiter {
    /// Creates a new sliding-window rate limiter.
    #[must_use]
    pub const fn new(config: PexConfig) -> Self {
        Self {
            config,
            timestamps_ms: VecDeque::new(),
        }
    }

    /// Checks and records an incoming `ut_pex` arrival at `now_ms`, rejecting floods.
    pub fn check_and_record(&mut self, now_ms: u64) -> Result<(), WireError> {
        let cutoff = now_ms.saturating_sub(self.config.window_ms);
        while let Some(&oldest) = self.timestamps_ms.front() {
            if oldest <= cutoff {
                self.timestamps_ms.pop_front();
            } else {
                break;
            }
        }
        if self.timestamps_ms.len() >= self.config.max_messages_per_window {
            return Err(WireError::ProtocolViolation(
                "ut_pex sliding-window rate limit exceeded".to_owned(),
            ));
        }
        self.timestamps_ms.push_back(now_ms);
        Ok(())
    }

    /// Returns the configured per-category peer limit.
    #[must_use]
    pub const fn max_peers_per_category(&self) -> usize {
        self.config.max_peers_per_category
    }
}

/// BEP 21 `upload_only` extended message codec.
pub struct UploadOnlyMsg;

impl UploadOnlyMsg {
    /// Decodes a 1-byte BEP 21 `upload_only` payload (`0` = false, `1` = true).
    pub fn decode(payload: &[u8]) -> Result<bool, WireError> {
        if payload.len() != 1 {
            return Err(WireError::InvalidMessageLength);
        }
        match payload.first().copied() {
            Some(0) => Ok(false),
            Some(1) => Ok(true),
            Some(v) => Err(WireError::ProtocolViolation(format!(
                "invalid upload_only value {v}"
            ))),
            None => Err(WireError::InvalidMessageLength),
        }
    }

    /// Encodes a BEP 21 `upload_only` payload byte.
    #[must_use]
    pub const fn encode(upload_only: bool) -> [u8; 1] {
        [if upload_only { 1 } else { 0 }]
    }
}

/// BEP 54 `lt_donthave` extended message codec.
pub struct DontHaveMsg;

impl DontHaveMsg {
    /// Decodes a 4-byte BEP 54 `lt_donthave` piece index.
    pub fn decode(payload: &[u8]) -> Result<u32, WireError> {
        let arr: [u8; 4] = payload
            .try_into()
            .map_err(|_| WireError::InvalidMessageLength)?;
        Ok(u32::from_be_bytes(arr))
    }

    /// Encodes a 4-byte BEP 54 `lt_donthave` piece index.
    #[must_use]
    pub const fn encode(piece: u32) -> [u8; 4] {
        piece.to_be_bytes()
    }
}

/// BEP 55 `ut_holepunch` message type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum HolepunchMsgType {
    Rendezvous = 0,
    Connect = 1,
    Error = 2,
}

/// BEP 55 `ut_holepunch` extended message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HolepunchMsg {
    pub msg_type: HolepunchMsgType,
    pub addr: IpAddr,
    pub port: u16,
    pub error_code: u32,
}

impl HolepunchMsg {
    /// Decodes a BEP 55 `ut_holepunch` message (`12` bytes IPv4 or `24` bytes IPv6).
    pub fn decode(payload: &[u8]) -> Result<Self, WireError> {
        let Some(&raw_type) = payload.first() else {
            return Err(WireError::InvalidMessageLength);
        };
        let Some(&addr_type) = payload.get(1) else {
            return Err(WireError::InvalidMessageLength);
        };
        let msg_type = match raw_type {
            0 => HolepunchMsgType::Rendezvous,
            1 => HolepunchMsgType::Connect,
            2 => HolepunchMsgType::Error,
            other => {
                return Err(WireError::ProtocolViolation(format!(
                    "unknown ut_holepunch msg_type {other}"
                )));
            }
        };

        let (addr, port_off) = match addr_type {
            0 => {
                if payload.len() != 12 {
                    return Err(WireError::InvalidMessageLength);
                }
                let ip_slice = payload.get(2..6).ok_or(WireError::InvalidMessageLength)?;
                let arr: [u8; 4] = ip_slice
                    .try_into()
                    .map_err(|_| WireError::InvalidMessageLength)?;
                (IpAddr::V4(Ipv4Addr::from(arr)), 6_usize)
            }
            1 => {
                if payload.len() != 24 {
                    return Err(WireError::InvalidMessageLength);
                }
                let ip_slice = payload.get(2..18).ok_or(WireError::InvalidMessageLength)?;
                let arr: [u8; 16] = ip_slice
                    .try_into()
                    .map_err(|_| WireError::InvalidMessageLength)?;
                (IpAddr::V6(Ipv6Addr::from(arr)), 18_usize)
            }
            other => {
                return Err(WireError::ProtocolViolation(format!(
                    "unknown ut_holepunch addr_type {other}"
                )));
            }
        };

        let port_end = port_off
            .checked_add(2)
            .ok_or(WireError::InvalidMessageLength)?;
        let err_end = port_end
            .checked_add(4)
            .ok_or(WireError::InvalidMessageLength)?;
        let (Some(port_b), Some(err_b)) = (
            payload.get(port_off..port_end),
            payload.get(port_end..err_end),
        ) else {
            return Err(WireError::InvalidMessageLength);
        };
        let port_arr: [u8; 2] = port_b
            .try_into()
            .map_err(|_| WireError::InvalidMessageLength)?;
        let err_arr: [u8; 4] = err_b
            .try_into()
            .map_err(|_| WireError::InvalidMessageLength)?;

        Ok(Self {
            msg_type,
            addr,
            port: u16::from_be_bytes(port_arr),
            error_code: u32::from_be_bytes(err_arr),
        })
    }

    /// Encodes this BEP 55 `ut_holepunch` message.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(24);
        out.push(self.msg_type as u8);
        match self.addr {
            IpAddr::V4(v4) => {
                out.push(0);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(1);
                out.extend_from_slice(&v6.octets());
            }
        }
        out.extend_from_slice(&self.port.to_be_bytes());
        out.extend_from_slice(&self.error_code.to_be_bytes());
        out
    }

    /// Validates that a `Connect` / `Rendezvous` target is not a local/bogon SSRF target.
    pub fn validate_target(&self, allow_local: bool) -> Result<(), WireError> {
        if matches!(self.msg_type, HolepunchMsgType::Error) {
            return Ok(());
        }
        let target = SocketAddr::new(self.addr, self.port);
        if target.port() == 0 {
            return Err(WireError::ProtocolViolation(
                "ut_holepunch target port cannot be 0".to_owned(),
            ));
        }
        if !allow_local && !is_valid_public_peer_addr(target) {
            return Err(WireError::ProtocolViolation(format!(
                "ut_holepunch rejected non-public target {target}"
            )));
        }
        Ok(())
    }
}
