//! BEP 3 peer wire handshake encoding, incremental decoding, and reserved feature flags.

use bt_metainfo::{InfoHashV1, PeerId};

use crate::{PeerHandshake, WireError};

/// Fixed length of a BEP 3 BitTorrent peer wire handshake in bytes.
pub const HANDSHAKE_LEN: usize = 68;

/// Standard BEP 3 protocol identifier string (`19` bytes).
pub const PROTOCOL_STRING: &[u8; 19] = b"BitTorrent protocol";

/// Complete 20-byte handshake prefix (`19 || "BitTorrent protocol"`).
pub const HANDSHAKE_HEADER: [u8; 20] = [
    19, b'B', b'i', b't', b'T', b'o', b'r', b'r', b'e', b'n', b't', b' ', b'p', b'r', b'o', b't',
    b'o', b'c', b'o', b'l',
];

/// Reserved byte index for BEP 10 (Extension Protocol).
pub const RESERVED_EXTENDED_BYTE: usize = 5;
/// Reserved bit mask for BEP 10 (`reserved[5] & 0x10`).
pub const RESERVED_EXTENDED_MASK: u8 = 0x10;

/// Reserved byte index for BEP 5, BEP 6, and BEP 52 bits.
pub const RESERVED_TAIL_BYTE: usize = 7;
/// Reserved bit mask for BEP 5 DHT (`reserved[7] & 0x01`).
pub const RESERVED_DHT_MASK: u8 = 0x01;
/// Reserved bit mask for BEP 6 Fast Extension (`reserved[7] & 0x04`).
pub const RESERVED_FAST_MASK: u8 = 0x04;
/// Reserved bit mask for BEP 52 BitTorrent v2 support (`reserved[7] & 0x10`).
pub const RESERVED_V2_MASK: u8 = 0x10;

impl PeerHandshake {
    /// Constructs a new handshake with all reserved feature bits cleared.
    #[must_use]
    pub const fn new(info_hash: InfoHashV1, peer_id: PeerId) -> Self {
        Self {
            reserved: [0_u8; 8],
            info_hash,
            peer_id,
        }
    }

    /// Sets or clears the BEP 5 DHT reserved bit (`reserved[7] & 0x01`).
    #[must_use]
    pub const fn with_dht(mut self, enabled: bool) -> Self {
        let [_, _, _, _, _, _, _, ref mut b7] = self.reserved;
        if enabled {
            *b7 |= RESERVED_DHT_MASK;
        } else {
            *b7 &= !RESERVED_DHT_MASK;
        }
        self
    }

    /// Sets or clears the BEP 6 Fast Extension reserved bit (`reserved[7] & 0x04`).
    #[must_use]
    pub const fn with_fast(mut self, enabled: bool) -> Self {
        let [_, _, _, _, _, _, _, ref mut b7] = self.reserved;
        if enabled {
            *b7 |= RESERVED_FAST_MASK;
        } else {
            *b7 &= !RESERVED_FAST_MASK;
        }
        self
    }

    /// Sets or clears the BEP 10 Extension Protocol reserved bit (`reserved[5] & 0x10`).
    #[must_use]
    pub const fn with_extended(mut self, enabled: bool) -> Self {
        let [_, _, _, _, _, ref mut b5, _, _] = self.reserved;
        if enabled {
            *b5 |= RESERVED_EXTENDED_MASK;
        } else {
            *b5 &= !RESERVED_EXTENDED_MASK;
        }
        self
    }

    /// Sets or clears the BEP 52 BitTorrent v2 support bit (`reserved[7] & 0x10`).
    #[must_use]
    pub const fn with_v2(mut self, enabled: bool) -> Self {
        let [_, _, _, _, _, _, _, ref mut b7] = self.reserved;
        if enabled {
            *b7 |= RESERVED_V2_MASK;
        } else {
            *b7 &= !RESERVED_V2_MASK;
        }
        self
    }

    /// Returns `true` if the BEP 5 DHT reserved bit is set.
    #[must_use]
    pub const fn supports_dht(&self) -> bool {
        (self.reserved[RESERVED_TAIL_BYTE] & RESERVED_DHT_MASK) != 0
    }

    /// Returns `true` if the BEP 6 Fast Extension reserved bit (`0x04`) is set.
    #[must_use]
    pub const fn supports_fast(&self) -> bool {
        (self.reserved[RESERVED_TAIL_BYTE] & RESERVED_FAST_MASK) != 0
    }

    /// Returns `true` if the BEP 10 Extension Protocol reserved bit (`reserved[5] & 0x10`) is set.
    #[must_use]
    pub const fn supports_extended(&self) -> bool {
        (self.reserved[RESERVED_EXTENDED_BYTE] & RESERVED_EXTENDED_MASK) != 0
    }

    /// Returns `true` if the BEP 52 v2 support bit (`reserved[7] & 0x10`) is set.
    #[must_use]
    pub const fn supports_v2(&self) -> bool {
        (self.reserved[RESERVED_TAIL_BYTE] & RESERVED_V2_MASK) != 0
    }

    /// Serializes this handshake into a fixed 68-byte array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HANDSHAKE_LEN] {
        let mut out = [0_u8; HANDSHAKE_LEN];
        if let Some(hdr) = out.get_mut(0..20) {
            hdr.copy_from_slice(&HANDSHAKE_HEADER);
        }
        if let Some(res) = out.get_mut(20..28) {
            res.copy_from_slice(&self.reserved);
        }
        if let Some(ih) = out.get_mut(28..48) {
            ih.copy_from_slice(&self.info_hash.0);
        }
        if let Some(pid) = out.get_mut(48..68) {
            pid.copy_from_slice(&self.peer_id.0);
        }
        out
    }

    /// Encodes this handshake onto `dst`.
    pub fn encode(&self, dst: &mut Vec<u8>) {
        dst.extend_from_slice(&self.to_bytes());
    }

    /// Incrementally decodes a BEP 3 handshake from `src`.
    ///
    /// Returns `Ok(None)` when more bytes are needed, immediately failing with
    /// `Err(WireError::MalformedHandshake)` as soon as any prefix byte mismatches
    /// `19 || "BitTorrent protocol"`.
    pub fn decode(src: &[u8]) -> Result<Option<(Self, usize)>, WireError> {
        let prefix_len = src.len().min(HANDSHAKE_HEADER.len());
        if src.get(..prefix_len) != HANDSHAKE_HEADER.get(..prefix_len) {
            return Err(WireError::MalformedHandshake);
        }
        if src.len() < HANDSHAKE_LEN {
            return Ok(None);
        }

        let mut reserved = [0_u8; 8];
        let mut info_hash = [0_u8; 20];
        let mut peer_id = [0_u8; 20];

        let (Some(res_src), Some(ih_src), Some(pid_src)) =
            (src.get(20..28), src.get(28..48), src.get(48..68))
        else {
            return Err(WireError::MalformedHandshake);
        };

        reserved.copy_from_slice(res_src);
        info_hash.copy_from_slice(ih_src);
        peer_id.copy_from_slice(pid_src);

        Ok(Some((
            Self {
                reserved,
                info_hash: InfoHashV1(info_hash),
                peer_id: PeerId(peer_id),
            },
            HANDSHAKE_LEN,
        )))
    }

    /// Checks whether `src` currently matches the BEP 3 handshake prefix (20 bytes).
    ///
    /// Returns `Some(true)` if the full 20-byte header matches, `Some(false)` if any
    /// available byte diverges, or `None` if fewer than 20 bytes match so far.
    #[must_use]
    pub fn matches_prefix_incremental(src: &[u8]) -> Option<bool> {
        let prefix_len = src.len().min(HANDSHAKE_HEADER.len());
        if src.get(..prefix_len) != HANDSHAKE_HEADER.get(..prefix_len) {
            return Some(false);
        }
        if src.len() >= HANDSHAKE_HEADER.len() {
            Some(true)
        } else {
            None
        }
    }

    /// Validates that the remote handshake matches `expected_info_hash` (if known)
    /// and is not a self-connection (`peer_id == local_peer_id`).
    pub fn validate(
        &self,
        expected_info_hash: Option<&InfoHashV1>,
        local_peer_id: &PeerId,
    ) -> Result<(), WireError> {
        if let Some(expected) = expected_info_hash
            && &self.info_hash != expected
        {
            return Err(WireError::ProtocolViolation(
                "remote handshake info_hash mismatch".to_owned(),
            ));
        }
        if &self.peer_id == local_peer_id {
            return Err(WireError::ProtocolViolation(
                "self-connection: remote peer_id matches local peer_id".to_owned(),
            ));
        }
        Ok(())
    }
}
