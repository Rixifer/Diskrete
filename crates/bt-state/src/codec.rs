//! Compact 1-bit piece bitfield encoding, 5-state sparse Merkle blob framing,
//! `InfoHashSet` serialization, and resume record validation.

use std::collections::{BTreeMap, HashSet};

use bt_metainfo::{InfoHashSet, InfoHashV1, InfoHashV2, TorrentId};

use crate::safety::{sanitize_resume_remap_path, sanitize_resume_save_path};
use crate::{SparseMerkleState, StateError, TorrentResumeRecord};

/// Maximum tags per torrent accepted on resume load/save.
const MAX_TAGS_PER_TORRENT: usize = 256;
/// Maximum file remaps per torrent accepted on resume load/save.
const MAX_REMAPS_PER_TORRENT: usize = 200_000;

/// Compact 1-bit-per-piece bitfield (MSB-first BEP 3 bit ordering).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactBitfield {
    piece_count: u32,
    bytes: Vec<u8>,
}

impl CompactBitfield {
    /// Expected byte length for `piece_count` pieces (`ceil(piece_count / 8)`).
    #[must_use]
    pub fn expected_byte_len(piece_count: u32) -> usize {
        (piece_count as usize).div_ceil(8)
    }

    /// Creates an empty (all-zero) compact bitfield for `piece_count` pieces.
    #[must_use]
    pub fn new(piece_count: u32) -> Self {
        Self {
            piece_count,
            bytes: vec![0_u8; Self::expected_byte_len(piece_count)],
        }
    }

    /// Wraps raw bitfield bytes, validating exact byte length and zeroed spare trailing bits.
    pub fn from_bytes(piece_count: u32, bytes: Vec<u8>) -> Result<Self, StateError> {
        let expected_len = Self::expected_byte_len(piece_count);
        if bytes.len() != expected_len {
            return Err(StateError::CorruptResume(format!(
                "bitfield length mismatch for {piece_count} pieces: expected {expected_len} bytes, got {}",
                bytes.len()
            )));
        }
        let remainder = piece_count % 8;
        if remainder != 0
            && let Some(&last_byte) = bytes.last()
        {
            let shift = 8_u32.saturating_sub(remainder);
            let spare_mask = (1_u8 << shift).saturating_sub(1);
            if (last_byte & spare_mask) != 0 {
                return Err(StateError::CorruptResume(
                    "bitfield has non-zero spare trailing bits".to_owned(),
                ));
            }
        }
        Ok(Self { piece_count, bytes })
    }

    /// Returns the total number of pieces tracked by this bitfield.
    #[must_use]
    pub const fn piece_count(&self) -> u32 {
        self.piece_count
    }

    /// Returns `true` if `piece` is within bounds and marked present.
    #[must_use]
    pub fn get(&self, piece: u32) -> bool {
        if piece >= self.piece_count {
            return false;
        }
        let byte_idx = (piece / 8) as usize;
        let bit_offset = piece % 8;
        let mask = 0x80_u8 >> bit_offset;
        self.bytes
            .get(byte_idx)
            .is_some_and(|&byte| (byte & mask) != 0)
    }

    /// Marks `piece` as present or missing; returns `false` if `piece >= piece_count`.
    pub fn set(&mut self, piece: u32, have: bool) -> bool {
        if piece >= self.piece_count {
            return false;
        }
        let byte_idx = (piece / 8) as usize;
        let bit_offset = piece % 8;
        let mask = 0x80_u8 >> bit_offset;
        if let Some(byte) = self.bytes.get_mut(byte_idx) {
            if have {
                *byte |= mask;
            } else {
                *byte &= !mask;
            }
            true
        } else {
            false
        }
    }

    /// Returns the number of pieces marked present.
    #[must_use]
    pub fn count_ones(&self) -> u32 {
        self.bytes
            .iter()
            .fold(0_u32, |acc, &b| acc.saturating_add(b.count_ones()))
    }

    /// Returns `true` if at least one piece is marked present.
    #[must_use]
    pub fn has_any(&self) -> bool {
        self.bytes.iter().any(|&b| b != 0)
    }

    /// Borrows the underlying packed byte slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consumes the bitfield into its packed byte representation.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

/// Validated view over `(SparseMerkleState, Vec<u8>)` ensuring persisted Merkle blobs
/// match the invariants of the 5 adaptive BEP 52 states.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SparseMerkleBlob {
    state: SparseMerkleState,
    blob: Vec<u8>,
}

impl SparseMerkleBlob {
    /// Creates and validates a sparse Merkle persistence payload.
    pub fn new(state: SparseMerkleState, blob: Vec<u8>) -> Result<Self, StateError> {
        validate_merkle_state_blob(state, &blob)?;
        Ok(Self { state, blob })
    }

    /// Returns the adaptive state tier.
    #[must_use]
    pub const fn state(&self) -> SparseMerkleState {
        self.state
    }

    /// Returns the raw serialized Merkle bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.blob
    }

    /// Consumes the wrapper into `(SparseMerkleState, Vec<u8>)`.
    #[must_use]
    pub fn into_parts(self) -> (SparseMerkleState, Vec<u8>) {
        (self.state, self.blob)
    }
}

/// Validates that `blob` matches structural expectations for `state`.
pub fn validate_merkle_state_blob(state: SparseMerkleState, blob: &[u8]) -> Result<(), StateError> {
    match state {
        SparseMerkleState::Empty => {
            if !blob.is_empty() {
                return Err(StateError::CorruptResume(
                    "SparseMerkleState::Empty must have an empty merkle_blob".to_owned(),
                ));
            }
        }
        SparseMerkleState::PieceLayer | SparseMerkleState::FullTree => {
            if blob.is_empty() || !blob.len().is_multiple_of(32) {
                return Err(StateError::CorruptResume(format!(
                    "Merkle hash blob for {state:?} must be a non-empty multiple of 32 bytes (got {})",
                    blob.len()
                )));
            }
        }
        SparseMerkleState::CompactBlockLayer => {
            if blob.is_empty() {
                return Err(StateError::CorruptResume(
                    "SparseMerkleState::CompactBlockLayer requires non-empty compacted payload"
                        .to_owned(),
                ));
            }
        }
        SparseMerkleState::VerifiedAll => {
            // Optional 32-byte root summary or empty marker.
            if !blob.is_empty() && blob.len() != 32 {
                return Err(StateError::CorruptResume(format!(
                    "SparseMerkleState::VerifiedAll blob must be 0 or 32 bytes (got {})",
                    blob.len()
                )));
            }
        }
    }
    Ok(())
}

/// Converts `TorrentId(u64)` losslessly into SQLite signed 64-bit integer representation.
#[must_use]
pub const fn torrent_id_to_sql(id: TorrentId) -> i64 {
    i64::from_le_bytes(id.0.to_le_bytes())
}

/// Converts a SQLite signed 64-bit integer back into `TorrentId(u64)` losslessly.
#[must_use]
pub const fn torrent_id_from_sql(raw: i64) -> TorrentId {
    TorrentId(u64::from_le_bytes(raw.to_le_bytes()))
}

/// Encodes `InfoHashSet` into `(hash_kind, v1_blob, v2_blob)` SQLite column values.
#[must_use]
pub fn encode_info_hashes(hashes: &InfoHashSet) -> (i64, Option<Vec<u8>>, Option<Vec<u8>>) {
    match hashes {
        InfoHashSet::V1(v1) => (1, Some(v1.0.to_vec()), None),
        InfoHashSet::V2(v2) => (2, None, Some(v2.0.to_vec())),
        InfoHashSet::Hybrid { v1, v2 } => (3, Some(v1.0.to_vec()), Some(v2.0.to_vec())),
    }
}

/// Decodes and validates `(hash_kind, v1_blob, v2_blob)` SQLite columns into `InfoHashSet`.
pub fn decode_info_hashes(
    hash_kind: i64,
    v1_blob: Option<&[u8]>,
    v2_blob: Option<&[u8]>,
) -> Result<InfoHashSet, StateError> {
    let parse_v1 = |bytes: &[u8]| -> Result<InfoHashV1, StateError> {
        let arr: [u8; 20] = bytes.try_into().map_err(|_| {
            StateError::CorruptResume(format!("invalid v1 info_hash length: {}", bytes.len()))
        })?;
        Ok(InfoHashV1(arr))
    };
    let parse_v2 = |bytes: &[u8]| -> Result<InfoHashV2, StateError> {
        let arr: [u8; 32] = bytes.try_into().map_err(|_| {
            StateError::CorruptResume(format!("invalid v2 info_hash length: {}", bytes.len()))
        })?;
        Ok(InfoHashV2(arr))
    };

    match hash_kind {
        1 => match (v1_blob, v2_blob) {
            (Some(v1), None) => Ok(InfoHashSet::V1(parse_v1(v1)?)),
            _ => Err(StateError::CorruptResume(
                "v1 torrent row has invalid v1/v2 info_hash columns".to_owned(),
            )),
        },
        2 => match (v1_blob, v2_blob) {
            (None, Some(v2)) => Ok(InfoHashSet::V2(parse_v2(v2)?)),
            _ => Err(StateError::CorruptResume(
                "v2 torrent row has invalid v1/v2 info_hash columns".to_owned(),
            )),
        },
        3 => match (v1_blob, v2_blob) {
            (Some(v1), Some(v2)) => Ok(InfoHashSet::Hybrid {
                v1: parse_v1(v1)?,
                v2: parse_v2(v2)?,
            }),
            _ => Err(StateError::CorruptResume(
                "hybrid torrent row has invalid v1/v2 info_hash columns".to_owned(),
            )),
        },
        other => Err(StateError::CorruptResume(format!(
            "invalid info_hash kind: {other}"
        ))),
    }
}

/// Validates and normalizes a `TorrentResumeRecord` before persisting or after loading.
pub fn validate_and_normalize_record(
    record: &TorrentResumeRecord,
) -> Result<TorrentResumeRecord, StateError> {
    let clean_save_path = sanitize_resume_save_path(&record.save_path)?;

    let bitfield = CompactBitfield::from_bytes(record.piece_count, record.have_bitfield.clone())?;
    validate_merkle_state_blob(record.merkle_state, &record.merkle_blob)?;

    if let Some(cp) = record.verified_checkpoint_piece
        && record.piece_count > 0
        && cp >= record.piece_count
    {
        return Err(StateError::CorruptResume(format!(
            "verified_checkpoint_piece ({cp}) out of range for piece_count ({})",
            record.piece_count
        )));
    }
    if record.piece_count == 0 && record.verified_checkpoint_piece.is_some() {
        return Err(StateError::CorruptResume(
            "verified_checkpoint_piece set while piece_count is 0".to_owned(),
        ));
    }

    if i64::try_from(record.uploaded_delta).is_err()
        || i64::try_from(record.downloaded_delta).is_err()
        || i64::try_from(record.left).is_err()
    {
        return Err(StateError::CorruptResume(
            "tracker byte counter exceeds i64::MAX".to_owned(),
        ));
    }

    let clean_category = match &record.category {
        Some(cat) => {
            validate_label("category", cat)?;
            Some(cat.clone())
        }
        None => None,
    };

    if record.tags.len() > MAX_TAGS_PER_TORRENT {
        return Err(StateError::CorruptResume(format!(
            "too many tags ({} > {MAX_TAGS_PER_TORRENT})",
            record.tags.len()
        )));
    }
    let mut seen_tags = HashSet::with_capacity(record.tags.len());
    let mut clean_tags = Vec::with_capacity(record.tags.len());
    for tag in &record.tags {
        validate_label("tag", tag)?;
        if seen_tags.insert(tag.clone()) {
            clean_tags.push(tag.clone());
        }
    }

    if record.file_remaps.len() > MAX_REMAPS_PER_TORRENT {
        return Err(StateError::CorruptResume(format!(
            "too many file remaps ({} > {MAX_REMAPS_PER_TORRENT})",
            record.file_remaps.len()
        )));
    }
    let mut clean_remaps = BTreeMap::new();
    for (&file_idx, raw_rel) in &record.file_remaps {
        let clean_rel = sanitize_resume_remap_path(raw_rel)?;
        clean_remaps.insert(file_idx, clean_rel);
    }

    Ok(TorrentResumeRecord {
        id: record.id,
        info_hashes: record.info_hashes,
        save_path: clean_save_path,
        piece_count: record.piece_count,
        have_bitfield: bitfield.into_bytes(),
        merkle_state: record.merkle_state,
        merkle_blob: record.merkle_blob.clone(),
        verified_checkpoint_piece: record.verified_checkpoint_piece,
        paused: record.paused,
        is_private: record.is_private,
        category: clean_category,
        tags: clean_tags,
        uploaded_delta: record.uploaded_delta,
        downloaded_delta: record.downloaded_delta,
        left: record.left,
        file_remaps: clean_remaps,
    })
}

fn validate_label(kind: &str, value: &str) -> Result<(), StateError> {
    if value.is_empty() || value.len() > 255 {
        return Err(StateError::CorruptResume(format!(
            "{kind} length must be 1..=255 bytes"
        )));
    }
    if value.chars().any(|ch| {
        let code = ch as u32;
        code < 0x20 || code == 0x7F || bt_metainfo::path::is_forbidden_bidi_or_bom(ch)
    }) {
        return Err(StateError::CorruptResume(format!(
            "{kind} contains control or BiDi characters"
        )));
    }
    Ok(())
}
