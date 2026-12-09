//! Zero-copy/ring-buffered BitTorrent peer wire framing codec (BEP 3/6/10/52).

use crate::{PeerMessage, PeerWireCodec, WireError};

/// Default maximum peer wire frame payload size (4 MiB, supporting > 33M pieces).
pub const DEFAULT_MAX_FRAME_SIZE: u32 = 4 * 1024 * 1024;

/// Default maximum standard BitTorrent block size (`16 KiB`).
pub const DEFAULT_MAX_BLOCK_SIZE: u32 = 16 * 1024;

/// Default maximum BEP 10 `Extended` message payload length (`64 KiB`).
pub const DEFAULT_MAX_EXTENDED_SIZE: u32 = 64 * 1024;

/// Maximum valid BEP 52 `Hashes` frame payload length (`43 + (512 + 64) * 32 = 18,475` bytes).
pub const MAX_BEP52_HASHES_FRAME_SIZE: u32 = 43 + (512 + 64) * 32;

/// Standard BitTorrent peer wire message IDs.
pub mod msg_id {
    pub const CHOKE: u8 = 0;
    pub const UNCHOKE: u8 = 1;
    pub const INTERESTED: u8 = 2;
    pub const NOT_INTERESTED: u8 = 3;
    pub const HAVE: u8 = 4;
    pub const BITFIELD: u8 = 5;
    pub const REQUEST: u8 = 6;
    pub const PIECE: u8 = 7;
    pub const CANCEL: u8 = 8;
    pub const PORT: u8 = 9;
    pub const SUGGEST_PIECE: u8 = 13;
    pub const HAVE_ALL: u8 = 14;
    pub const HAVE_NONE: u8 = 15;
    pub const REJECT_REQUEST: u8 = 16;
    pub const ALLOWED_FAST: u8 = 17;
    pub const EXTENDED: u8 = 20;
    pub const HASH_REQUEST: u8 = 21;
    pub const HASHES: u8 = 22;
    pub const HASH_REJECT: u8 = 23;
}

/// Configuration for [`StandardWireCodec`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireConfig {
    /// Maximum frame payload length in bytes (after the 4-byte length prefix).
    pub max_frame_size: u32,
    /// Optional expected bitfield byte length; when set, mismatched `Bitfield` frames
    /// are rejected immediately upon reading the 5-byte header before allocation.
    pub expected_bitfield_len: Option<u32>,
    /// Optional maximum `Piece` data payload size in bytes; when set, oversized
    /// `Piece` frames are rejected immediately upon reading the 5-byte header.
    pub max_piece_data_size: Option<u32>,
}

impl Default for WireConfig {
    fn default() -> Self {
        Self {
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            expected_bitfield_len: None,
            max_piece_data_size: None,
        }
    }
}

impl WireConfig {
    /// Computes geometry-derived frame ceilings from torrent piece count and block size,
    /// avoiding 4 MiB per-peer frame allocations on normal torrents.
    #[must_use]
    pub const fn for_torrent_geometry(
        num_pieces: u32,
        max_block_size: u32,
        max_extended_size: u32,
    ) -> Self {
        let bf_len = num_pieces.div_ceil(8);
        let bf_frame = bf_len.saturating_add(1);
        let piece_frame = max_block_size.saturating_add(9);
        let ext_frame = max_extended_size.saturating_add(2);
        let mut max_frame = bf_frame;
        if piece_frame > max_frame {
            max_frame = piece_frame;
        }
        if ext_frame > max_frame {
            max_frame = ext_frame;
        }
        if MAX_BEP52_HASHES_FRAME_SIZE > max_frame {
            max_frame = MAX_BEP52_HASHES_FRAME_SIZE;
        }
        Self {
            max_frame_size: max_frame,
            expected_bitfield_len: Some(bf_len),
            max_piece_data_size: Some(max_block_size),
        }
    }
}

/// Result of decoding one peer wire frame when streaming `Piece` payloads directly into a slab.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodedWireFrame {
    Message(PeerMessage),
    PieceHandled { index: u32, begin: u32, len: u32 },
}

/// Standard length-prefixed BitTorrent wire framing codec implementing [`PeerWireCodec`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StandardWireCodec {
    config: WireConfig,
    max_extended_size: u32,
}

impl Default for StandardWireCodec {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_FRAME_SIZE)
    }
}

impl StandardWireCodec {
    /// Creates a codec with the given `max_frame_size` ceiling in bytes.
    #[must_use]
    pub const fn new(max_frame_size: u32) -> Self {
        Self {
            config: WireConfig {
                max_frame_size,
                expected_bitfield_len: None,
                max_piece_data_size: None,
            },
            max_extended_size: DEFAULT_MAX_EXTENDED_SIZE,
        }
    }

    /// Creates a codec from an explicit [`WireConfig`] (defaulting `max_extended_size` to `64 KiB`).
    #[must_use]
    pub const fn with_config(config: WireConfig) -> Self {
        Self {
            config,
            max_extended_size: DEFAULT_MAX_EXTENDED_SIZE,
        }
    }

    /// Creates a codec configured with tight geometry-derived ceilings for a torrent.
    #[must_use]
    pub const fn for_torrent_geometry(
        num_pieces: u32,
        max_block_size: u32,
        max_extended_size: u32,
    ) -> Self {
        Self {
            config: WireConfig::for_torrent_geometry(num_pieces, max_block_size, max_extended_size),
            max_extended_size,
        }
    }

    /// Builder method overriding the `Extended` frame payload ceiling in bytes.
    #[must_use]
    pub const fn with_max_extended_size(mut self, max_extended_size: u32) -> Self {
        self.max_extended_size = max_extended_size;
        self
    }

    /// Returns a reference to the current codec configuration.
    #[must_use]
    pub const fn config(&self) -> &WireConfig {
        &self.config
    }

    /// Returns the maximum allowed `Extended` payload size (excluding the 1-byte wire msg ID).
    #[must_use]
    pub const fn max_extended_size(&self) -> u32 {
        self.max_extended_size
    }

    /// Sets or clears the expected `Bitfield` byte length for early header rejection.
    pub fn set_expected_bitfield_len(&mut self, len: Option<u32>) {
        self.config.expected_bitfield_len = len;
    }

    /// Sets or clears the maximum `Piece` payload byte length for early header rejection.
    pub fn set_max_piece_data_size(&mut self, len: Option<u32>) {
        self.config.max_piece_data_size = len;
    }

    /// Sets the maximum `Extended` payload byte length for early header rejection.
    pub fn set_max_extended_size(&mut self, max_extended_size: u32) {
        self.max_extended_size = max_extended_size;
    }

    fn validate_header(&self, frame_len: u32, id: u8) -> Result<(), WireError> {
        match id {
            msg_id::CHOKE
            | msg_id::UNCHOKE
            | msg_id::INTERESTED
            | msg_id::NOT_INTERESTED
            | msg_id::HAVE_ALL
            | msg_id::HAVE_NONE => {
                if frame_len != 1 {
                    return Err(WireError::InvalidMessageLength);
                }
            }
            msg_id::HAVE | msg_id::SUGGEST_PIECE | msg_id::ALLOWED_FAST => {
                if frame_len != 5 {
                    return Err(WireError::InvalidMessageLength);
                }
            }
            msg_id::PORT => {
                if frame_len != 3 {
                    return Err(WireError::InvalidMessageLength);
                }
            }
            msg_id::REQUEST | msg_id::CANCEL | msg_id::REJECT_REQUEST => {
                if frame_len != 13 {
                    return Err(WireError::InvalidMessageLength);
                }
            }
            msg_id::BITFIELD => {
                if frame_len < 1 {
                    return Err(WireError::InvalidMessageLength);
                }
                if let Some(expected) = self.config.expected_bitfield_len
                    && frame_len.saturating_sub(1) != expected
                {
                    return Err(WireError::InvalidBitfield);
                }
            }
            msg_id::PIECE => {
                if frame_len < 9 {
                    return Err(WireError::InvalidMessageLength);
                }
                let data_len = frame_len.saturating_sub(9);
                if let Some(max_data) = self.config.max_piece_data_size
                    && data_len > max_data
                {
                    return Err(WireError::FrameTooLarge(frame_len));
                }
            }
            msg_id::EXTENDED => {
                if frame_len < 2 {
                    return Err(WireError::InvalidMessageLength);
                }
                if frame_len.saturating_sub(1) > self.max_extended_size {
                    return Err(WireError::FrameTooLarge(frame_len));
                }
            }
            msg_id::HASH_REQUEST | msg_id::HASH_REJECT => {
                if frame_len != 43 {
                    return Err(WireError::InvalidMessageLength);
                }
            }
            msg_id::HASHES => {
                if frame_len < 43 {
                    return Err(WireError::InvalidMessageLength);
                }
                if frame_len > MAX_BEP52_HASHES_FRAME_SIZE {
                    return Err(WireError::FrameTooLarge(frame_len));
                }
                let hash_bytes = frame_len.saturating_sub(43);
                if hash_bytes.checked_rem(32) != Some(0) {
                    return Err(WireError::InvalidMessageLength);
                }
            }
            unknown => {
                return Err(WireError::ProtocolViolation(format!(
                    "unknown peer wire message id {unknown}"
                )));
            }
        }
        Ok(())
    }
    /// Decodes the next complete frame from `src`, invoking `on_piece` with borrowed
    /// `(index, begin, data)` bytes for `Piece` frames so callers can copy straight into
    /// a preallocated disk slab without allocating an intermediate `Vec<u8>`.
    pub fn decode_next_with_piece_handler<F>(
        &mut self,
        src: &[u8],
        on_piece: &mut F,
    ) -> Result<(Option<DecodedWireFrame>, usize), WireError>
    where
        F: FnMut(u32, u32, &[u8]) -> Result<(), WireError>,
    {
        let Some(len_bytes) = src.get(0..4) else {
            return Ok((None, 0));
        };
        let mut len_arr = [0_u8; 4];
        len_arr.copy_from_slice(len_bytes);
        let frame_len = u32::from_be_bytes(len_arr);

        if frame_len == 0 {
            return Ok((Some(DecodedWireFrame::Message(PeerMessage::KeepAlive)), 4));
        }
        if frame_len > self.config.max_frame_size {
            return Err(WireError::FrameTooLarge(frame_len));
        }
        let Some(&id) = src.get(4) else {
            return Ok((None, 0));
        };
        self.validate_header(frame_len, id)?;

        let frame_len_usize =
            usize::try_from(frame_len).map_err(|_| WireError::FrameTooLarge(frame_len))?;
        let total_len = 4_usize
            .checked_add(frame_len_usize)
            .ok_or(WireError::FrameTooLarge(frame_len))?;
        let Some(frame) = src.get(4..total_len) else {
            return Ok((None, 0));
        };
        if id == msg_id::PIECE {
            let payload = frame.get(1..).unwrap_or(&[]);
            let index = read_u32_be(payload, 0)?;
            let begin = read_u32_be(payload, 4)?;
            let data = payload.get(8..).ok_or(WireError::InvalidMessageLength)?;
            let len = u32::try_from(data.len()).map_err(|_| WireError::FrameTooLarge(frame_len))?;
            on_piece(index, begin, data)?;
            return Ok((
                Some(DecodedWireFrame::PieceHandled { index, begin, len }),
                total_len,
            ));
        }
        let (msg_opt, consumed) = self.decode_next(src)?;
        Ok((msg_opt.map(DecodedWireFrame::Message), consumed))
    }
}

impl PeerWireCodec for StandardWireCodec {
    fn max_frame_size(&self) -> u32 {
        self.config.max_frame_size
    }

    fn decode_next(&mut self, src: &[u8]) -> Result<(Option<PeerMessage>, usize), WireError> {
        let Some(len_bytes) = src.get(0..4) else {
            return Ok((None, 0));
        };
        let mut len_arr = [0_u8; 4];
        len_arr.copy_from_slice(len_bytes);
        let frame_len = u32::from_be_bytes(len_arr);

        if frame_len == 0 {
            return Ok((Some(PeerMessage::KeepAlive), 4));
        }

        if frame_len > self.config.max_frame_size {
            return Err(WireError::FrameTooLarge(frame_len));
        }

        let Some(&id) = src.get(4) else {
            return Ok((None, 0));
        };

        self.validate_header(frame_len, id)?;

        let frame_len_usize =
            usize::try_from(frame_len).map_err(|_| WireError::FrameTooLarge(frame_len))?;
        let total_len = 4_usize
            .checked_add(frame_len_usize)
            .ok_or(WireError::FrameTooLarge(frame_len))?;
        let Some(frame) = src.get(4..total_len) else {
            return Ok((None, 0));
        };
        let payload = frame.get(1..).unwrap_or(&[]);

        let msg = match id {
            msg_id::CHOKE => PeerMessage::Choke,
            msg_id::UNCHOKE => PeerMessage::Unchoke,
            msg_id::INTERESTED => PeerMessage::Interested,
            msg_id::NOT_INTERESTED => PeerMessage::NotInterested,
            msg_id::HAVE => PeerMessage::Have(read_u32_be(payload, 0)?),
            msg_id::BITFIELD => PeerMessage::Bitfield(payload.to_vec()),
            msg_id::REQUEST => PeerMessage::Request {
                index: read_u32_be(payload, 0)?,
                begin: read_u32_be(payload, 4)?,
                length: read_u32_be(payload, 8)?,
            },
            msg_id::PIECE => PeerMessage::Piece {
                index: read_u32_be(payload, 0)?,
                begin: read_u32_be(payload, 4)?,
                data: payload
                    .get(8..)
                    .ok_or(WireError::InvalidMessageLength)?
                    .to_vec(),
            },
            msg_id::CANCEL => PeerMessage::Cancel {
                index: read_u32_be(payload, 0)?,
                begin: read_u32_be(payload, 4)?,
                length: read_u32_be(payload, 8)?,
            },
            msg_id::PORT => PeerMessage::Port(read_u16_be(payload, 0)?),
            msg_id::SUGGEST_PIECE => PeerMessage::SuggestPiece(read_u32_be(payload, 0)?),
            msg_id::HAVE_ALL => PeerMessage::HaveAll,
            msg_id::HAVE_NONE => PeerMessage::HaveNone,
            msg_id::REJECT_REQUEST => PeerMessage::RejectRequest {
                index: read_u32_be(payload, 0)?,
                begin: read_u32_be(payload, 4)?,
                length: read_u32_be(payload, 8)?,
            },
            msg_id::ALLOWED_FAST => PeerMessage::AllowedFast(read_u32_be(payload, 0)?),
            msg_id::EXTENDED => {
                let Some(&ext_id) = payload.first() else {
                    return Err(WireError::InvalidMessageLength);
                };
                let ext_payload = payload.get(1..).unwrap_or(&[]).to_vec();
                PeerMessage::Extended {
                    id: ext_id,
                    payload: ext_payload,
                }
            }
            msg_id::HASH_REQUEST => {
                let hdr = decode_hash_header(payload)?;
                if !hdr.rest.is_empty() {
                    return Err(WireError::InvalidMessageLength);
                }
                validate_hash_header_bounds(&hdr)?;
                PeerMessage::HashRequest {
                    pieces_root: hdr.pieces_root,
                    base_layer: hdr.base_layer,
                    index: hdr.index,
                    length: hdr.length,
                    proof_layers: hdr.proof_layers,
                }
            }
            msg_id::HASHES => {
                let hdr = decode_hash_header(payload)?;
                validate_hash_header_bounds(&hdr)?;
                if hdr.rest.len().checked_rem(32) != Some(0) {
                    return Err(WireError::InvalidMessageLength);
                }
                let (chunks, remainder) = hdr.rest.as_chunks::<32>();
                if !remainder.is_empty()
                    || chunks.len() < usize::try_from(hdr.length).unwrap_or(usize::MAX)
                {
                    return Err(WireError::InvalidMessageLength);
                }
                let hashes = chunks.to_vec();
                PeerMessage::Hashes {
                    pieces_root: hdr.pieces_root,
                    base_layer: hdr.base_layer,
                    index: hdr.index,
                    length: hdr.length,
                    proof_layers: hdr.proof_layers,
                    hashes,
                }
            }
            msg_id::HASH_REJECT => {
                let hdr = decode_hash_header(payload)?;
                if !hdr.rest.is_empty() {
                    return Err(WireError::InvalidMessageLength);
                }
                validate_hash_header_bounds(&hdr)?;
                PeerMessage::HashReject {
                    pieces_root: hdr.pieces_root,
                    base_layer: hdr.base_layer,
                    index: hdr.index,
                    length: hdr.length,
                    proof_layers: hdr.proof_layers,
                }
            }
            unknown => {
                return Err(WireError::ProtocolViolation(format!(
                    "unknown peer wire message id {unknown}"
                )));
            }
        };

        Ok((Some(msg), total_len))
    }

    fn encode(&mut self, msg: &PeerMessage, dst: &mut Vec<u8>) -> Result<(), WireError> {
        let frame_len_usize: usize = match msg {
            PeerMessage::KeepAlive => {
                dst.extend_from_slice(&0_u32.to_be_bytes());
                return Ok(());
            }
            PeerMessage::Choke
            | PeerMessage::Unchoke
            | PeerMessage::Interested
            | PeerMessage::NotInterested
            | PeerMessage::HaveAll
            | PeerMessage::HaveNone => 1,
            PeerMessage::Have(_) | PeerMessage::SuggestPiece(_) | PeerMessage::AllowedFast(_) => 5,
            PeerMessage::Port(_) => 3,
            PeerMessage::Request { .. }
            | PeerMessage::Cancel { .. }
            | PeerMessage::RejectRequest { .. } => 13,
            PeerMessage::Bitfield(bf) => 1_usize
                .checked_add(bf.len())
                .ok_or(WireError::FrameTooLarge(u32::MAX))?,
            PeerMessage::Piece { data, .. } => 9_usize
                .checked_add(data.len())
                .ok_or(WireError::FrameTooLarge(u32::MAX))?,
            PeerMessage::Extended { payload, .. } => 2_usize
                .checked_add(payload.len())
                .ok_or(WireError::FrameTooLarge(u32::MAX))?,
            PeerMessage::HashRequest { .. } | PeerMessage::HashReject { .. } => 43,
            PeerMessage::Hashes { hashes, .. } => {
                let hashes_bytes = hashes
                    .len()
                    .checked_mul(32)
                    .ok_or(WireError::FrameTooLarge(u32::MAX))?;
                43_usize
                    .checked_add(hashes_bytes)
                    .ok_or(WireError::FrameTooLarge(u32::MAX))?
            }
        };

        let frame_len =
            u32::try_from(frame_len_usize).map_err(|_| WireError::FrameTooLarge(u32::MAX))?;
        if frame_len > self.config.max_frame_size {
            return Err(WireError::FrameTooLarge(frame_len));
        }

        if let PeerMessage::Extended { .. } = msg
            && frame_len.saturating_sub(1) > self.max_extended_size
        {
            return Err(WireError::FrameTooLarge(frame_len));
        }

        if let PeerMessage::Bitfield(bf) = msg
            && let Some(expected) = self.config.expected_bitfield_len
            && bf.len() != usize::try_from(expected).unwrap_or(usize::MAX)
        {
            return Err(WireError::InvalidBitfield);
        }

        dst.reserve(4_usize.saturating_add(frame_len_usize));
        dst.extend_from_slice(&frame_len.to_be_bytes());

        match msg {
            PeerMessage::KeepAlive => {}
            PeerMessage::Choke => dst.push(msg_id::CHOKE),
            PeerMessage::Unchoke => dst.push(msg_id::UNCHOKE),
            PeerMessage::Interested => dst.push(msg_id::INTERESTED),
            PeerMessage::NotInterested => dst.push(msg_id::NOT_INTERESTED),
            PeerMessage::Have(piece) => {
                dst.push(msg_id::HAVE);
                dst.extend_from_slice(&piece.to_be_bytes());
            }
            PeerMessage::Bitfield(bf) => {
                dst.push(msg_id::BITFIELD);
                dst.extend_from_slice(bf);
            }
            PeerMessage::Request {
                index,
                begin,
                length,
            } => {
                dst.push(msg_id::REQUEST);
                dst.extend_from_slice(&index.to_be_bytes());
                dst.extend_from_slice(&begin.to_be_bytes());
                dst.extend_from_slice(&length.to_be_bytes());
            }
            PeerMessage::Piece { index, begin, data } => {
                dst.push(msg_id::PIECE);
                dst.extend_from_slice(&index.to_be_bytes());
                dst.extend_from_slice(&begin.to_be_bytes());
                dst.extend_from_slice(data);
            }
            PeerMessage::Cancel {
                index,
                begin,
                length,
            } => {
                dst.push(msg_id::CANCEL);
                dst.extend_from_slice(&index.to_be_bytes());
                dst.extend_from_slice(&begin.to_be_bytes());
                dst.extend_from_slice(&length.to_be_bytes());
            }
            PeerMessage::Port(port) => {
                dst.push(msg_id::PORT);
                dst.extend_from_slice(&port.to_be_bytes());
            }
            PeerMessage::SuggestPiece(piece) => {
                dst.push(msg_id::SUGGEST_PIECE);
                dst.extend_from_slice(&piece.to_be_bytes());
            }
            PeerMessage::HaveAll => dst.push(msg_id::HAVE_ALL),
            PeerMessage::HaveNone => dst.push(msg_id::HAVE_NONE),
            PeerMessage::RejectRequest {
                index,
                begin,
                length,
            } => {
                dst.push(msg_id::REJECT_REQUEST);
                dst.extend_from_slice(&index.to_be_bytes());
                dst.extend_from_slice(&begin.to_be_bytes());
                dst.extend_from_slice(&length.to_be_bytes());
            }
            PeerMessage::AllowedFast(piece) => {
                dst.push(msg_id::ALLOWED_FAST);
                dst.extend_from_slice(&piece.to_be_bytes());
            }
            PeerMessage::Extended { id, payload } => {
                dst.push(msg_id::EXTENDED);
                dst.push(*id);
                dst.extend_from_slice(payload);
            }
            PeerMessage::HashRequest {
                pieces_root,
                base_layer,
                index,
                length,
                proof_layers,
            } => {
                dst.push(msg_id::HASH_REQUEST);
                encode_hash_header(
                    dst,
                    pieces_root,
                    *base_layer,
                    *index,
                    *length,
                    *proof_layers,
                );
            }
            PeerMessage::Hashes {
                pieces_root,
                base_layer,
                index,
                length,
                proof_layers,
                hashes,
            } => {
                dst.push(msg_id::HASHES);
                encode_hash_header(
                    dst,
                    pieces_root,
                    *base_layer,
                    *index,
                    *length,
                    *proof_layers,
                );
                for h in hashes {
                    dst.extend_from_slice(h);
                }
            }
            PeerMessage::HashReject {
                pieces_root,
                base_layer,
                index,
                length,
                proof_layers,
            } => {
                dst.push(msg_id::HASH_REJECT);
                encode_hash_header(
                    dst,
                    pieces_root,
                    *base_layer,
                    *index,
                    *length,
                    *proof_layers,
                );
            }
        }
        Ok(())
    }
}

fn encode_hash_header(
    dst: &mut Vec<u8>,
    pieces_root: &[u8; 32],
    base_layer: u8,
    index: u32,
    length: u32,
    proof_layers: u8,
) {
    dst.extend_from_slice(pieces_root);
    dst.push(base_layer);
    dst.extend_from_slice(&index.to_be_bytes());
    dst.extend_from_slice(&length.to_be_bytes());
    dst.push(proof_layers);
}

struct HashHeader<'a> {
    pieces_root: [u8; 32],
    base_layer: u8,
    index: u32,
    length: u32,
    proof_layers: u8,
    rest: &'a [u8],
}

fn decode_hash_header(payload: &[u8]) -> Result<HashHeader<'_>, WireError> {
    let Some(root_slice) = payload.get(0..32) else {
        return Err(WireError::InvalidMessageLength);
    };
    let mut pieces_root = [0_u8; 32];
    pieces_root.copy_from_slice(root_slice);
    let Some(&base_layer) = payload.get(32) else {
        return Err(WireError::InvalidMessageLength);
    };
    let index = read_u32_be(payload, 33)?;
    let length = read_u32_be(payload, 37)?;
    let Some(&proof_layers) = payload.get(41) else {
        return Err(WireError::InvalidMessageLength);
    };
    let rest = payload.get(42..).unwrap_or(&[]);
    Ok(HashHeader {
        pieces_root,
        base_layer,
        index,
        length,
        proof_layers,
        rest,
    })
}

/// Validates BEP 52 Merkle hash query bounds (`length` power-of-two in `1..=512`, aligned `index`)
/// before any allocation or downstream task dispatch.
fn validate_hash_header_bounds(hdr: &HashHeader<'_>) -> Result<(), WireError> {
    if !hdr.length.is_power_of_two() || hdr.length > 512 || !hdr.index.is_multiple_of(hdr.length) {
        return Err(WireError::ProtocolViolation(format!(
            "invalid BEP 52 hash request bounds: index={}, length={}",
            hdr.index, hdr.length
        )));
    }
    Ok(())
}

fn read_u32_be(buf: &[u8], offset: usize) -> Result<u32, WireError> {
    let end = offset
        .checked_add(4)
        .ok_or(WireError::InvalidMessageLength)?;
    let slice = buf
        .get(offset..end)
        .ok_or(WireError::InvalidMessageLength)?;
    let mut arr = [0_u8; 4];
    arr.copy_from_slice(slice);
    Ok(u32::from_be_bytes(arr))
}

fn read_u16_be(buf: &[u8], offset: usize) -> Result<u16, WireError> {
    let end = offset
        .checked_add(2)
        .ok_or(WireError::InvalidMessageLength)?;
    let slice = buf
        .get(offset..end)
        .ok_or(WireError::InvalidMessageLength)?;
    let mut arr = [0_u8; 2];
    arr.copy_from_slice(slice);
    Ok(u16::from_be_bytes(arr))
}

/// Default lazy initial capacity for [`WireRingBuffer`] (4 KiB, avoiding eager 1 MiB/socket allocs).
const INITIAL_RING_CAPACITY: usize = 4096;

/// Bounded circular receive buffer supporting zero-copy contiguous framing when unwrapped
/// and `O(1)` consumption without `Vec::remove(0)` quadratic shifts.
#[derive(Clone, Debug)]
pub struct WireRingBuffer {
    buf: Vec<u8>,
    head: usize,
    len: usize,
    max_capacity: usize,
}

impl WireRingBuffer {
    /// Creates a ring buffer bounded by `max_frame_size + 4` bytes.
    #[must_use]
    pub fn with_max_frame_size(max_frame_size: u32) -> Self {
        let max_capacity = usize::try_from(max_frame_size)
            .unwrap_or(usize::MAX.saturating_sub(4))
            .saturating_add(4)
            .max(INITIAL_RING_CAPACITY);
        Self {
            buf: vec![0_u8; INITIAL_RING_CAPACITY.min(max_capacity)],
            head: 0,
            len: 0,
            max_capacity,
        }
    }

    /// Returns the number of unread bytes currently buffered.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no unread bytes are buffered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the currently allocated ring capacity in bytes.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    /// Returns the maximum allowed buffered capacity in bytes.
    #[must_use]
    pub const fn max_capacity(&self) -> usize {
        self.max_capacity
    }

    /// Clears all buffered bytes without shrinking allocation.
    pub fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }

    /// Appends `data` to the ring buffer, growing lazily up to `max_capacity`.
    pub fn push_slice(&mut self, data: &[u8]) -> Result<(), WireError> {
        if data.is_empty() {
            return Ok(());
        }
        let needed = self
            .len
            .checked_add(data.len())
            .ok_or(WireError::FrameTooLarge(u32::MAX))?;
        if needed > self.max_capacity {
            let reported = u32::try_from(needed).unwrap_or(u32::MAX);
            return Err(WireError::FrameTooLarge(reported));
        }

        self.ensure_capacity(needed)?;
        let cap = self.buf.len();
        if cap == 0 {
            return Err(WireError::FrameTooLarge(u32::MAX));
        }
        let tail = self
            .head
            .saturating_add(self.len)
            .checked_rem(cap)
            .unwrap_or(0);
        let first_part = cap.saturating_sub(tail).min(data.len());
        if let (Some(dst1), Some(src1)) = (
            self.buf.get_mut(tail..tail.saturating_add(first_part)),
            data.get(..first_part),
        ) {
            dst1.copy_from_slice(src1);
        }
        let rem = data.len().saturating_sub(first_part);
        if rem > 0
            && let (Some(dst2), Some(src2)) = (self.buf.get_mut(..rem), data.get(first_part..))
        {
            dst2.copy_from_slice(src2);
        }
        self.len = needed;
        Ok(())
    }

    /// Returns a contiguous readable slice of all buffered bytes (rotating only when wrapped).
    pub fn make_contiguous(&mut self) -> &[u8] {
        if self.len == 0 {
            self.head = 0;
            return &[];
        }
        let cap = self.buf.len();
        if self.head.saturating_add(self.len) > cap {
            self.buf.rotate_left(self.head);
            self.head = 0;
        }
        self.buf
            .get(self.head..self.head.saturating_add(self.len))
            .unwrap_or(&[])
    }

    /// Marks `n` leading bytes as consumed in `O(1)` time.
    pub fn consume(&mut self, n: usize) {
        let take = n.min(self.len);
        self.len = self.len.saturating_sub(take);
        if self.len == 0 {
            self.head = 0;
        } else if !self.buf.is_empty() {
            self.head = self
                .head
                .saturating_add(take)
                .checked_rem(self.buf.len())
                .unwrap_or(0);
        }
    }

    /// Attempts to decode the next complete [`PeerMessage`] from the ring buffer.
    pub fn decode_next<C: PeerWireCodec>(
        &mut self,
        codec: &mut C,
    ) -> Result<Option<PeerMessage>, WireError> {
        let slice = self.make_contiguous();
        let (msg, consumed) = codec.decode_next(slice)?;
        if consumed > 0 {
            self.consume(consumed);
        }
        Ok(msg)
    }

    /// Feeds `chunk` incrementally (rejecting oversized frame headers before buffering)
    /// and decodes all complete messages currently available.
    pub fn feed_and_decode<C: PeerWireCodec>(
        &mut self,
        mut chunk: &[u8],
        codec: &mut C,
        out: &mut Vec<PeerMessage>,
    ) -> Result<(), WireError> {
        // Feed in bounded increments so an oversized frame prefix fails immediately
        // before reserving a multi-megabyte buffer.
        while !chunk.is_empty() {
            let space = self.buf.len().saturating_sub(self.len);
            let take = if space > 0 {
                chunk.len().min(space)
            } else {
                // Only grow once we've tried decoding or inspected any pending header.
                chunk.len().min(INITIAL_RING_CAPACITY)
            };
            let Some((head_chunk, rest)) = chunk.split_at_checked(take) else {
                break;
            };
            self.push_slice(head_chunk)?;
            chunk = rest;
            while let Some(msg) = self.decode_next(codec)? {
                out.push(msg);
            }
        }
        // Drain any remaining complete frames if chunk was empty.
        while let Some(msg) = self.decode_next(codec)? {
            out.push(msg);
        }
        Ok(())
    }

    /// Feeds `chunk` incrementally (rejecting oversized frame headers before buffering)
    /// and decodes all complete frames, invoking `on_piece` directly for `Piece` payloads.
    pub fn feed_and_decode_with_piece_handler<F>(
        &mut self,
        mut chunk: &[u8],
        codec: &mut StandardWireCodec,
        out: &mut Vec<DecodedWireFrame>,
        on_piece: &mut F,
    ) -> Result<(), WireError>
    where
        F: FnMut(u32, u32, &[u8]) -> Result<(), WireError>,
    {
        while !chunk.is_empty() {
            let space = self.buf.len().saturating_sub(self.len);
            let take = if space > 0 {
                chunk.len().min(space)
            } else {
                chunk.len().min(INITIAL_RING_CAPACITY)
            };
            let Some((head_chunk, rest)) = chunk.split_at_checked(take) else {
                break;
            };
            self.push_slice(head_chunk)?;
            chunk = rest;
            loop {
                let slice = self.make_contiguous();
                let (frame_opt, consumed) =
                    codec.decode_next_with_piece_handler(slice, on_piece)?;
                if consumed > 0 {
                    self.consume(consumed);
                }
                match frame_opt {
                    Some(frame) => out.push(frame),
                    None => break,
                }
            }
        }
        loop {
            let slice = self.make_contiguous();
            let (frame_opt, consumed) = codec.decode_next_with_piece_handler(slice, on_piece)?;
            if consumed > 0 {
                self.consume(consumed);
            }
            match frame_opt {
                Some(frame) => out.push(frame),
                None => break,
            }
        }
        Ok(())
    }

    fn ensure_capacity(&mut self, needed: usize) -> Result<(), WireError> {
        if needed <= self.buf.len() {
            return Ok(());
        }
        // Linearize before resizing so circular wrap remains intact.
        let _ = self.make_contiguous();
        if self.head > 0 {
            self.buf
                .copy_within(self.head..self.head.saturating_add(self.len), 0);
            self.head = 0;
        }
        let mut new_cap = self.buf.len().max(INITIAL_RING_CAPACITY);
        while new_cap < needed {
            new_cap = new_cap
                .checked_mul(2)
                .unwrap_or(self.max_capacity)
                .min(self.max_capacity);
            if new_cap == self.max_capacity {
                break;
            }
        }
        if new_cap < needed {
            let reported = u32::try_from(needed).unwrap_or(u32::MAX);
            return Err(WireError::FrameTooLarge(reported));
        }
        self.buf.resize(new_cap, 0);
        Ok(())
    }
}
