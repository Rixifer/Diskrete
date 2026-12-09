//! BitTorrent peer wire framing (BEP 3/6/9/10/11/21/52/54/55) and pure-Rust
//! fail-closed MSE/PE stream obfuscation state machine (`bt-wire`).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

pub mod blocklist;
pub mod codec;
pub mod extended;
pub mod fast;
pub mod handshake;
pub mod mse;
pub mod session;

#[cfg(test)]
mod tests;

pub use blocklist::{IpBlocklist, is_bogon_or_local_ip, is_valid_public_peer_addr, normalize_ip};
pub use codec::{
    DEFAULT_MAX_BLOCK_SIZE, DEFAULT_MAX_FRAME_SIZE, StandardWireCodec, WireConfig, WireRingBuffer,
};
pub use extended::{
    Bep10Registry, DEFAULT_MAX_METADATA_SIZE, DEFAULT_MAX_PEX_PEERS_PER_MSG, DontHaveMsg,
    EXT_LT_DONTHAVE, EXT_UPLOAD_ONLY, EXT_UT_HOLEPUNCH, EXT_UT_METADATA, EXT_UT_PEX,
    ExtendedHandshake, HolepunchMsg, HolepunchMsgType, METADATA_PIECE_SIZE, MetadataAssembler,
    MetadataAssemblyStatus, PexConfig, PexFlags, PexPeer, PexRateLimiter, UploadOnlyMsg,
    UtMetadataMsg, UtPexMsg, expected_metadata_piece_len,
};
pub use fast::{
    DEFAULT_ALLOWED_FAST_SET_SIZE, MAX_ALLOWED_FAST_ITERATIONS, allowed_fast_for_peer,
    allowed_fast_set, allowed_fast_set_with_max_iters, mask_peer_ip_for_allowed_fast,
};
pub use handshake::{
    HANDSHAKE_HEADER, HANDSHAKE_LEN, PROTOCOL_STRING, RESERVED_DHT_MASK, RESERVED_EXTENDED_BYTE,
    RESERVED_EXTENDED_MASK, RESERVED_FAST_MASK, RESERVED_TAIL_BYTE, RESERVED_V2_MASK,
};
pub use mse::{
    Arcfour, DH_KEY_LEN, DhKeyPair, MSE_CRYPTO_PLAINTEXT, MSE_CRYPTO_RC4, MSE_DH_PRIME,
    MSE_MAX_PAD, MSE_RC4_DROP, MSE_VC, MseInitiator, MseResponder, MseSessionMode, MseStepOutcome,
    MseStreamCipher, mse_req1_hash, mse_req2_hash, mse_req3_hash, mse_stream_keys,
    validate_peer_public_key, xor_hash20,
};
pub use session::{
    DEFAULT_HANDSHAKE_TIMEOUT_MS, DEFAULT_PEER_TIMEOUT_MS, PeerBitfield, PeerWireEvent,
    PeerWireSession, PeerWireSessionConfig,
};

use bt_metainfo::{InfoHashV1, PeerId};
use thiserror::Error;

/// Alias for [`MsePolicy`].
pub type EncryptionPolicy = MsePolicy;

/// BEP 3 peer wire handshake header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerHandshake {
    pub reserved: [u8; 8],
    pub info_hash: InfoHashV1,
    pub peer_id: PeerId,
}

/// Message Stream Encryption (MSE/PE) stream obfuscation policy.
///
/// MSE/PE provides passive-DPI obfuscation only (not confidentiality against active or
/// precomputation-capable observers); use a VPN or overlay compartment for confidentiality.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsePolicy {
    Disabled,
    Preferred,
    Required,
}

/// Decoded BitTorrent peer wire protocol message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerMessage {
    KeepAlive,
    Choke,
    Unchoke,
    Interested,
    NotInterested,
    Have(u32),
    Bitfield(Vec<u8>),
    Request {
        index: u32,
        begin: u32,
        length: u32,
    },
    Piece {
        index: u32,
        begin: u32,
        data: Vec<u8>,
    },
    Cancel {
        index: u32,
        begin: u32,
        length: u32,
    },
    Port(u16),
    SuggestPiece(u32),
    HaveAll,
    HaveNone,
    RejectRequest {
        index: u32,
        begin: u32,
        length: u32,
    },
    AllowedFast(u32),
    Extended {
        id: u8,
        payload: Vec<u8>,
    },
    HashRequest {
        pieces_root: [u8; 32],
        base_layer: u8,
        index: u32,
        length: u32,
        proof_layers: u8,
    },
    Hashes {
        pieces_root: [u8; 32],
        base_layer: u8,
        index: u32,
        length: u32,
        proof_layers: u8,
        hashes: Vec<[u8; 32]>,
    },
    HashReject {
        pieces_root: [u8; 32],
        base_layer: u8,
        index: u32,
        length: u32,
        proof_layers: u8,
    },
}

/// Peer wire framing and MSE/PE errors.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum WireError {
    #[error("wire frame length {0} exceeds maximum")]
    FrameTooLarge(u32),
    #[error("malformed BitTorrent or MSE handshake")]
    MalformedHandshake,
    #[error("peer wire protocol violation: {0}")]
    ProtocolViolation(String),
    #[error("connection rejected by MSE encryption policy")]
    MsePolicyRejected,
    #[error("invalid message length")]
    InvalidMessageLength,
    #[error("invalid bitfield payload")]
    InvalidBitfield,
    #[error("incomplete frame in receive buffer")]
    IncompleteFrame,
}

/// Sans-I/O peer wire encoder/decoder contract.
pub trait PeerWireCodec: Send {
    /// Configured maximum frame payload length in bytes (default 4 MiB).
    fn max_frame_size(&self) -> u32;

    /// Attempts to decode the next complete message from `src`, returning
    /// `(Some(msg), bytes_consumed)` or `(None, 0)` when more bytes are needed.
    fn decode_next(&mut self, src: &[u8]) -> Result<(Option<PeerMessage>, usize), WireError>;

    /// Encodes `msg` onto `dst`.
    fn encode(&mut self, msg: &PeerMessage, dst: &mut Vec<u8>) -> Result<(), WireError>;
}
