//! `O(log F)` multi-file offset mapping, BEP 47 virtual padding, and BEP 52 Merkle math.

use sha2::{Digest, Sha256};

use bt_metainfo::TorrentId;

use crate::path::validate_relative_path;
use crate::{BLOCK_SIZE, DiskError};

/// Disk space allocation policy for created torrent files.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AllocationMode {
    #[default]
    Sparse,
    Allocate,
}

/// OS page-cache policy for reads and writes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OsCacheMode {
    #[default]
    Auto,
    HintDontNeed,
    Direct,
}

/// Hashing mode for a registered torrent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TorrentHashMode {
    V1,
    V2,
    Hybrid,
}

/// Single file entry within a torrent layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileLayoutEntry {
    pub rel_path: String,
    pub len: u64,
    pub is_pad: bool,
    pub priority: u8,
}

/// Expected cryptographic hashes for one torrent piece.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PieceHashExpectation {
    pub v1_sha1: Option<[u8; 20]>,
    pub v2_piece_root: Option<[u8; 32]>,
    pub v2_block_hashes: Option<Vec<[u8; 32]>>,
    /// Byte length of real file payload within this piece for BEP 52 v2 hashing.
    /// Defaults to the full piece length when `None`.
    pub v2_data_len: Option<u32>,
    /// True when this piece is the sole piece of a `<= piece_length` BEP 52 file
    /// (whose `pieces_root` uses `next_power_of_two(blocks)` leaves rather than `piece_blocks`).
    pub v2_single_piece_file: bool,
}

/// Contiguous non-empty file span used for `O(log F)` cumulative offset binary search.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileSpan {
    pub file_idx: usize,
    pub start_offset: u64,
    pub end_offset: u64,
    pub rel_path: String,
    pub is_pad: bool,
    pub priority: u8,
}

/// Sliced segment of a single file returned by `O(log F)` range mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MappedFileSlice {
    pub file_idx: usize,
    pub file_offset: u64,
    pub len: u64,
    pub is_pad: bool,
    pub priority: u8,
}

/// Geometry metadata for a specific piece index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PieceGeometry {
    pub piece: u32,
    pub start_offset: u64,
    pub piece_len: u32,
    pub blocks_in_piece: u32,
    pub v2_data_len: u32,
}

/// Registered storage layout for one torrent with precomputed `O(log F)` file spans.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TorrentStorageLayout {
    pub id: TorrentId,
    pub save_path: String,
    pub piece_length: u32,
    pub total_size: u64,
    pub hash_mode: TorrentHashMode,
    pub allocation_mode: AllocationMode,
    pub disable_cow: bool,
    pub files: Vec<FileLayoutEntry>,
    non_empty_spans: Vec<FileSpan>,
    pub piece_expectations: Vec<PieceHashExpectation>,
}

impl TorrentStorageLayout {
    /// Builds and validates a torrent storage layout from explicit file entries and piece expectations.
    pub fn try_new(
        id: TorrentId,
        save_path: String,
        piece_length: u32,
        hash_mode: TorrentHashMode,
        files: Vec<FileLayoutEntry>,
        piece_expectations: Vec<PieceHashExpectation>,
    ) -> Result<Self, DiskError> {
        if save_path.is_empty() {
            return Err(DiskError::PathConfinementViolation(
                "empty save_path".to_owned(),
            ));
        }
        let block_u32 = u32::try_from(BLOCK_SIZE).unwrap_or(16_384);
        if piece_length == 0
            || !piece_length.is_multiple_of(block_u32)
            || (matches!(hash_mode, TorrentHashMode::V2 | TorrentHashMode::Hybrid)
                && !piece_length.is_power_of_two())
        {
            return Err(DiskError::InvalidOffset);
        }

        let mut non_empty_spans = Vec::new();
        let mut cursor = 0_u64;

        for (file_idx, entry) in files.iter().enumerate() {
            if !entry.is_pad {
                validate_relative_path(&entry.rel_path)?;
            }
            if entry.len > 0 {
                let end = cursor
                    .checked_add(entry.len)
                    .ok_or(DiskError::InvalidOffset)?;
                non_empty_spans.push(FileSpan {
                    file_idx,
                    start_offset: cursor,
                    end_offset: end,
                    rel_path: entry.rel_path.clone(),
                    is_pad: entry.is_pad,
                    priority: entry.priority,
                });
                cursor = end;
            }
        }

        let expected_pieces = if cursor == 0 {
            0_usize
        } else {
            let pl_u64 = u64::from(piece_length);
            let count = cursor.div_ceil(pl_u64);
            let count_u32 = u32::try_from(count).map_err(|_| DiskError::InvalidOffset)?;
            usize::try_from(count_u32).map_err(|_| DiskError::InvalidOffset)?
        };
        if piece_expectations.len() != expected_pieces {
            return Err(DiskError::InvalidOffset);
        }

        Ok(Self {
            id,
            save_path,
            piece_length,
            total_size: cursor,
            hash_mode,
            allocation_mode: AllocationMode::Sparse,
            disable_cow: false,
            files,
            non_empty_spans,
            piece_expectations,
        })
    }

    /// Sets the file allocation mode (`Sparse` vs `Allocate`).
    #[must_use]
    pub const fn with_allocation_mode(mut self, mode: AllocationMode) -> Self {
        self.allocation_mode = mode;
        self
    }

    /// Sets whether Linux Btrfs `FS_NOCOW_FL` should be requested on new files.
    #[must_use]
    pub const fn with_disable_cow(mut self, disable_cow: bool) -> Self {
        self.disable_cow = disable_cow;
        self
    }

    /// Convenience builder for a BitTorrent v1 torrent layout.
    pub fn new_v1(
        id: TorrentId,
        save_path: impl Into<String>,
        piece_length: u32,
        files: Vec<FileLayoutEntry>,
        v1_hashes: Vec<[u8; 20]>,
    ) -> Result<Self, DiskError> {
        let expectations = v1_hashes
            .into_iter()
            .map(|h| PieceHashExpectation {
                v1_sha1: Some(h),
                ..PieceHashExpectation::default()
            })
            .collect();
        Self::try_new(
            id,
            save_path.into(),
            piece_length,
            TorrentHashMode::V1,
            files,
            expectations,
        )
    }

    /// Convenience builder for a BEP 52 v2 torrent layout, inserting virtual alignment padding
    /// between non-empty files so each non-empty file starts on a `piece_length` boundary.
    pub fn new_v2(
        id: TorrentId,
        save_path: impl Into<String>,
        piece_length: u32,
        files: Vec<FileLayoutEntry>,
        piece_expectations: Vec<PieceHashExpectation>,
    ) -> Result<Self, DiskError> {
        if piece_length == 0 {
            return Err(DiskError::InvalidOffset);
        }
        let piece_len_u64 = u64::from(piece_length);
        let mut aligned_files = Vec::new();
        let mut cursor = 0_u64;
        for f in files {
            if f.len == 0 {
                aligned_files.push(f);
                continue;
            }
            let rem = cursor.checked_rem(piece_len_u64).unwrap_or(0);
            if rem != 0 {
                let pad_len = piece_len_u64.saturating_sub(rem);
                aligned_files.push(FileLayoutEntry {
                    rel_path: format!(".pad/{pad_len}"),
                    len: pad_len,
                    is_pad: true,
                    priority: 0,
                });
                cursor = cursor
                    .checked_add(pad_len)
                    .ok_or(DiskError::InvalidOffset)?;
            }
            cursor = cursor.checked_add(f.len).ok_or(DiskError::InvalidOffset)?;
            aligned_files.push(f);
        }
        Self::try_new(
            id,
            save_path.into(),
            piece_length,
            TorrentHashMode::V2,
            aligned_files,
            piece_expectations,
        )
    }

    /// Convenience builder for a BEP 52 hybrid torrent layout (both v1 and v2 hashes).
    pub fn new_hybrid(
        id: TorrentId,
        save_path: impl Into<String>,
        piece_length: u32,
        files: Vec<FileLayoutEntry>,
        piece_expectations: Vec<PieceHashExpectation>,
    ) -> Result<Self, DiskError> {
        Self::try_new(
            id,
            save_path.into(),
            piece_length,
            TorrentHashMode::Hybrid,
            files,
            piece_expectations,
        )
    }

    /// Number of pieces in this torrent.
    #[must_use]
    pub fn num_pieces(&self) -> u32 {
        if self.total_size == 0 || self.piece_length == 0 {
            return 0;
        }
        let count = self.total_size.div_ceil(u64::from(self.piece_length));
        u32::try_from(count).unwrap_or(u32::MAX)
    }

    /// Returns geometry for `piece`, or `DiskError::InvalidOffset` if out of range.
    pub fn piece_geometry(&self, piece: u32) -> Result<PieceGeometry, DiskError> {
        let piece_idx = usize::try_from(piece).map_err(|_| DiskError::InvalidOffset)?;
        let exp = self
            .piece_expectations
            .get(piece_idx)
            .ok_or(DiskError::InvalidOffset)?;
        let start_offset = u64::from(piece)
            .checked_mul(u64::from(self.piece_length))
            .ok_or(DiskError::InvalidOffset)?;
        if start_offset >= self.total_size {
            return Err(DiskError::InvalidOffset);
        }
        let remaining = self.total_size.saturating_sub(start_offset);
        let piece_len_u64 = remaining.min(u64::from(self.piece_length));
        let piece_len = u32::try_from(piece_len_u64).map_err(|_| DiskError::InvalidOffset)?;
        let block_u32 = u32::try_from(BLOCK_SIZE).unwrap_or(16_384);
        let blocks_in_piece = piece_len.div_ceil(block_u32);
        let v2_data_len = exp.v2_data_len.unwrap_or(piece_len).min(piece_len);
        Ok(PieceGeometry {
            piece,
            start_offset,
            piece_len,
            blocks_in_piece,
            v2_data_len,
        })
    }

    /// Maps `[torrent_offset .. torrent_offset + len)` across files in `O(log F + touched_files)`.
    pub fn map_range(
        &self,
        torrent_offset: u64,
        len: u64,
    ) -> Result<Vec<MappedFileSlice>, DiskError> {
        let end = torrent_offset
            .checked_add(len)
            .ok_or(DiskError::InvalidOffset)?;
        if end > self.total_size {
            return Err(DiskError::InvalidOffset);
        }
        if len == 0 {
            return Ok(Vec::new());
        }

        let first = self
            .non_empty_spans
            .partition_point(|span| span.end_offset <= torrent_offset);
        let mut out = Vec::new();
        let mut idx = first;
        while let Some(span) = self.non_empty_spans.get(idx) {
            if span.start_offset >= end {
                break;
            }
            let clip_start = torrent_offset.max(span.start_offset);
            let clip_end = end.min(span.end_offset);
            if clip_end > clip_start {
                out.push(MappedFileSlice {
                    file_idx: span.file_idx,
                    file_offset: clip_start.saturating_sub(span.start_offset),
                    len: clip_end.saturating_sub(clip_start),
                    is_pad: span.is_pad,
                    priority: span.priority,
                });
            }
            idx = idx.saturating_add(1);
        }
        Ok(out)
    }

    /// Updates file priority across `files` and `non_empty_spans`.
    pub fn set_file_priority(&mut self, file_idx: usize, priority: u8) -> Result<(), DiskError> {
        let entry = self
            .files
            .get_mut(file_idx)
            .ok_or(DiskError::InvalidOffset)?;
        entry.priority = priority;
        for span in &mut self.non_empty_spans {
            if span.file_idx == file_idx {
                span.priority = priority;
            }
        }
        Ok(())
    }

    /// Returns a slice of non-empty spans for inspection or move/delete operations.
    #[must_use]
    pub fn non_empty_spans(&self) -> &[FileSpan] {
        &self.non_empty_spans
    }
}

/// Computes the BEP 52 SHA-256 Merkle root over `leaf_hashes`, zero-padding missing
/// leaves up to `pad_to_leaves` (must be a power of 2, or clamped to `next_power_of_two`).
#[must_use]
pub fn compute_v2_piece_merkle_root(leaf_hashes: &[[u8; 32]], pad_to_leaves: usize) -> [u8; 32] {
    if leaf_hashes.is_empty() {
        return [0_u8; 32];
    }
    let width = leaf_hashes
        .len()
        .max(pad_to_leaves)
        .max(1)
        .next_power_of_two();
    if width == 1 {
        return leaf_hashes.first().copied().unwrap_or([0_u8; 32]);
    }
    let mut layer: Vec<[u8; 32]> = Vec::with_capacity(width);
    layer.extend_from_slice(leaf_hashes);
    layer.resize(width, [0_u8; 32]);

    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len() / 2);
        for [left, right] in layer.as_chunks::<2>().0 {
            let mut hasher = Sha256::new();
            hasher.update(left);
            hasher.update(right);
            next.push(hasher.finalize().into());
        }
        layer = next;
    }

    layer.first().copied().unwrap_or([0_u8; 32])
}
