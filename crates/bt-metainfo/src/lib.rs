//! BitTorrent metainfo, BEP 52 v2/hybrid Merkle math, magnet URIs, and
//! cross-platform path sanitization (`bt-metainfo`).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

pub mod creator;
pub mod magnet;
pub mod merkle;
pub mod path;
pub mod torrent;

#[cfg(test)]
mod tests;

pub use creator::{
    CreateTorrentError, CreateTorrentOptions, CreateTorrentProgress, CreatedTorrent,
    DEFAULT_CREATED_BY, DEFAULT_EXCLUDE_GLOBS, MAX_AUTO_PIECE_LENGTH, MAX_CREATOR_FILES,
    MAX_CREATOR_GLOB_LEN, MAX_CREATOR_GLOBS, MAX_EXPLICIT_PIECE_LENGTH, MIN_PIECE_LENGTH,
    create_torrent_from_path, create_torrent_from_path_with_hooks, glob_match,
    parse_piece_size_str, recommend_piece_length,
};

pub use magnet::{
    MAX_SO_INDEX, MagnetUri, has_public_passkeyed_trackers_warning, is_passkey_path_segment,
    is_passkey_query_param, make_magnet_from_metainfo, make_magnet_uri,
    make_magnet_uri_with_options, make_persistable_magnet_uri, parse_magnet_uri,
    redact_tracker_url_passkey, tracker_url_looks_passkeyed,
};
pub use merkle::{
    MERKLE_BLOCK_SIZE, compute_piece_layer, merkle_root_from_file_bytes, merkle_root_from_nodes,
    merkle_root_from_piece_layer, merkle_zero_hash, sha256, sha256_pair,
};
pub use path::{
    CollisionCandidate, MAX_COMPONENT_BYTES, MAX_PATH_DEPTH, is_windows_reserved_name,
    resolve_file_collisions, sanitize_relative_path, sanitize_symlink_path, sanitize_torrent_name,
    truncate_component_preserving_ext,
};
pub use torrent::{
    FileEntry, PieceSpan, TorrentMetainfo, TorrentVersion, parse_info_bytes,
    parse_info_bytes_with_limits, parse_torrent, parse_torrent_with_limits, sanitize_http_url,
    sanitize_tracker_url,
};

use bt_bencode::BencodeError;
use thiserror::Error;

/// Internal opaque torrent identifier (multi-index primary key).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TorrentId(pub u64);

/// 20-byte SHA-1 BitTorrent v1 info-hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InfoHashV1(pub [u8; 20]);

/// 32-byte SHA-256 BitTorrent v2 (BEP 52) info-hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InfoHashV2(pub [u8; 32]);

impl InfoHashV2 {
    /// Returns the 20-byte truncated v2 info-hash used in v2 tracker/handshake slots.
    #[must_use]
    pub fn truncated_v1(&self) -> InfoHashV1 {
        let mut out = [0_u8; 20];
        let (prefix, _) = self.0.split_at(20);
        out.copy_from_slice(prefix);
        InfoHashV1(out)
    }
}

/// Unified v1, v2, or hybrid info-hash representation (BEP 52).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InfoHashSet {
    V1(InfoHashV1),
    V2(InfoHashV2),
    Hybrid { v1: InfoHashV1, v2: InfoHashV2 },
}

impl InfoHashSet {
    /// Returns the v1 info-hash if present.
    #[must_use]
    pub const fn v1(&self) -> Option<InfoHashV1> {
        match self {
            Self::V1(v1) | Self::Hybrid { v1, .. } => Some(*v1),
            Self::V2(_) => None,
        }
    }

    /// Returns the v2 info-hash if present.
    #[must_use]
    pub const fn v2(&self) -> Option<InfoHashV2> {
        match self {
            Self::V2(v2) | Self::Hybrid { v2, .. } => Some(*v2),
            Self::V1(_) => None,
        }
    }

    /// Returns the 20-byte handshake key for v1 or truncated-v2 lookup.
    #[must_use]
    pub fn primary_v1_or_truncated(&self) -> InfoHashV1 {
        match self {
            Self::V1(v1) | Self::Hybrid { v1, .. } => *v1,
            Self::V2(v2) => v2.truncated_v1(),
        }
    }
}

/// 20-byte BitTorrent peer identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId(pub [u8; 20]);

/// Metainfo, BEP 52, magnet, and path sanitization errors.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum MetainfoError {
    #[error("bencode decode error: {0}")]
    Bencode(#[from] BencodeError),
    #[error("missing or invalid info dictionary")]
    InvalidInfoDict,
    #[error("invalid BEP 52 v2 or hybrid layout: {0}")]
    InvalidV2Layout(String),
    #[error("invalid magnet URI: {0}")]
    InvalidMagnet(String),
    #[error("unsafe or invalid file path: {0}")]
    UnsafePath(String),
    #[error("path depth exceeded maximum ({limit})")]
    PathDepthExceeded { limit: usize },
}
