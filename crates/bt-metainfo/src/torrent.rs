//! BitTorrent `.torrent` and BEP 9 raw `info` dictionary parser (BEP 3/12/19/27/47/52).

use std::collections::{BTreeMap, HashMap, HashSet};

use bt_bencode::{BencodeDict, BencodeDoc, BencodeError, DecodeLimits, DecodeMode};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;

use crate::merkle::{MERKLE_BLOCK_SIZE, merkle_root_from_piece_layer};
use crate::path::{
    CollisionCandidate, MAX_PATH_DEPTH, clean_utf8_and_controls, resolve_file_collisions,
    sanitize_relative_path, sanitize_symlink_path, sanitize_torrent_name,
};
use crate::{InfoHashSet, InfoHashV1, InfoHashV2, MetainfoError};

/// Maximum piece length accepted for v1/v2 torrents (1 GiB, fits cleanly in `u32` and `i32`).
const MAX_PIECE_LENGTH: u64 = 1 << 30;

/// Maximum cumulative piece count accepted in a BEP 52 v2 file tree to prevent OOM.
pub const MAX_PIECES: u64 = 2_000_000;

/// BitTorrent metainfo format version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TorrentVersion {
    V1,
    V2,
    Hybrid,
}

/// Sanitized file entry inside a parsed torrent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    /// Sanitized path components relative to torrent root (or `[name]` for single-file torrents).
    pub path: Vec<String>,
    /// File length in bytes.
    pub length: u64,
    /// Linear byte offset in v1 piece space (or cumulative virtual offset for v2).
    pub offset: u64,
    /// BEP 47 pad file (`attr` contains `'p'`). Virtual zeroes, never written to disk.
    pub is_pad: bool,
    /// BEP 47 executable bit (`attr` contains `'x'`).
    pub is_executable: bool,
    /// BEP 47 hidden bit (`attr` contains `'h'`).
    pub is_hidden: bool,
    /// BEP 47 symlink target path components (`attr` contains `'l'`).
    pub symlink_target: Option<Vec<String>>,
    /// BEP 52 SHA-256 Merkle tree root for non-empty regular v2/hybrid files.
    pub pieces_root: Option<[u8; 32]>,
}

impl FileEntry {
    /// Returns the slash-joined relative path (`"dir/file.ext"`).
    #[must_use]
    pub fn rel_path(&self) -> String {
        self.path.join("/")
    }

    /// Returns `true` if this entry is a BEP 47 symlink.
    #[must_use]
    pub const fn is_symlink(&self) -> bool {
        self.symlink_target.is_some()
    }
}

/// A slice within a torrent piece mapping to either a real file span or virtual zero padding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PieceSpan {
    FileSlice {
        file_index: usize,
        file_offset: u64,
        len: u64,
    },
    VirtualZeroPad {
        len: u64,
    },
}

/// Complete validated metainfo parsed from a `.torrent` file or BEP 9 `info` bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TorrentMetainfo {
    pub version: TorrentVersion,
    pub info_hashes: InfoHashSet,
    pub name: String,
    pub is_single_file: bool,
    pub piece_length: u32,
    pub total_size: u64,
    pub is_private: bool,
    pub files: Vec<FileEntry>,
    pub v1_piece_hashes: Vec<[u8; 20]>,
    pub piece_layers: BTreeMap<[u8; 32], Vec<[u8; 32]>>,
    pub tracker_tiers: Vec<Vec<String>>,
    pub web_seeds: Vec<String>,
    pub http_seeds: Vec<String>,
    pub comment: Option<String>,
    pub created_by: Option<String>,
    pub creation_date: Option<i64>,
    pub raw_info_bytes: Vec<u8>,
}

impl TorrentMetainfo {
    /// Returns the v1/hybrid piece count, or total v2 piece count across non-empty files for pure v2.
    #[must_use]
    pub fn piece_count(&self) -> usize {
        if !self.v1_piece_hashes.is_empty() {
            return self.v1_piece_hashes.len();
        }
        let pl = u64::from(self.piece_length);
        if pl == 0 {
            return 0;
        }
        match self.version {
            TorrentVersion::V1 | TorrentVersion::Hybrid => {
                if self.total_size == 0 {
                    0
                } else {
                    usize::try_from(self.total_size.div_ceil(pl)).unwrap_or(usize::MAX)
                }
            }
            TorrentVersion::V2 => {
                let mut count: u64 = 0;
                for f in &self.files {
                    if !f.is_pad && !f.is_symlink() && f.length > 0 {
                        count = count.saturating_add(f.length.div_ceil(pl));
                    }
                }
                usize::try_from(count).unwrap_or(usize::MAX)
            }
        }
    }

    /// Returns all non-pad files (skipping BEP 47 virtual `.pad` entries).
    pub fn real_files(&self) -> impl Iterator<Item = &FileEntry> {
        self.files.iter().filter(|f| !f.is_pad)
    }

    /// Returns the optional `info["source"]` private-tracker cross-seed tag, if present.
    #[must_use]
    pub fn source(&self) -> Option<String> {
        extract_top_level_dict_bytes(&self.raw_info_bytes, b"source").map(clean_utf8_and_controls)
    }

    /// Returns a warning if `is_private == false` (`private=0`) yet every configured tracker URL
    /// appears to carry a private-tracker passkey.
    #[must_use]
    pub fn public_passkeyed_trackers_warning(&self) -> Option<String> {
        if crate::magnet::has_public_passkeyed_trackers_warning(
            self.is_private,
            &self.tracker_tiers,
        ) {
            Some(
                "torrent has private=0 (public) but every configured tracker URL appears passkey-bearing; DHT/PEX/LSD may expose swarm membership unless private=1 is set".to_owned(),
            )
        } else {
            None
        }
    }

    /// Maps a v1/hybrid piece index to file spans and BEP 47 virtual zero-pad spans.
    #[must_use]
    pub fn v1_piece_spans(&self, piece_index: u32) -> Vec<PieceSpan> {
        let pl = u64::from(self.piece_length);
        if pl == 0 {
            return Vec::new();
        }
        let Some(piece_start) = u64::from(piece_index).checked_mul(pl) else {
            return Vec::new();
        };
        if piece_start >= self.total_size {
            return Vec::new();
        }
        let piece_end = piece_start.saturating_add(pl).min(self.total_size);
        let mut cursor = piece_start;
        let mut spans = Vec::new();
        let start_idx = self
            .files
            .partition_point(|f| f.offset.saturating_add(f.length) <= cursor);

        for (rel_idx, file) in self
            .files
            .get(start_idx..)
            .unwrap_or(&[])
            .iter()
            .enumerate()
        {
            let file_index = start_idx.saturating_add(rel_idx);
            if file.length == 0 {
                continue;
            }
            let file_end = file.offset.saturating_add(file.length);
            if file_end <= cursor {
                continue;
            }
            if file.offset >= piece_end {
                break;
            }
            let overlap_start = cursor.max(file.offset);
            let overlap_end = piece_end.min(file_end);
            if overlap_end > overlap_start {
                let len = overlap_end.saturating_sub(overlap_start);
                if file.is_pad {
                    spans.push(PieceSpan::VirtualZeroPad { len });
                } else {
                    spans.push(PieceSpan::FileSlice {
                        file_index,
                        file_offset: overlap_start.saturating_sub(file.offset),
                        len,
                    });
                }
                cursor = overlap_end;
            }
            if cursor >= piece_end {
                break;
            }
        }
        spans
    }
}

fn parse_bencode_bytes_at(input: &[u8], pos: usize) -> Option<(&[u8], usize)> {
    let &first = input.get(pos)?;
    if first == b'0' {
        let p_colon = pos.checked_add(1)?;
        if input.get(p_colon) != Some(&b':') {
            return None;
        }
        let start = p_colon.checked_add(1)?;
        return Some((&[], start));
    }
    if !first.is_ascii_digit() {
        return None;
    }
    let mut p = pos;
    let mut len: usize = 0;
    loop {
        let &byte = input.get(p)?;
        if byte == b':' {
            let start = p.checked_add(1)?;
            let end = start.checked_add(len)?;
            let slice = input.get(start..end)?;
            return Some((slice, end));
        }
        if !byte.is_ascii_digit() {
            return None;
        }
        let digit = usize::from(byte.saturating_sub(b'0'));
        len = len.checked_mul(10)?.checked_add(digit)?;
        p = p.checked_add(1)?;
    }
}

fn skip_bencode_value_at(input: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    let mut depth: usize = 0;
    loop {
        let &b = input.get(pos)?;
        match b {
            b'd' | b'l' => {
                depth = depth.saturating_add(1);
                pos = pos.checked_add(1)?;
            }
            b'e' => {
                if depth == 0 {
                    return None;
                }
                depth = depth.saturating_sub(1);
                pos = pos.checked_add(1)?;
                if depth == 0 {
                    return Some(pos);
                }
            }
            b'i' => {
                let int_start = pos.checked_add(1)?;
                let rest = input.get(int_start..)?;
                let rel_end = rest.iter().position(|&c| c == b'e')?;
                pos = int_start.checked_add(rel_end)?.checked_add(1)?;
                if depth == 0 {
                    return Some(pos);
                }
            }
            b'0'..=b'9' => {
                let (_, end_pos) = parse_bencode_bytes_at(input, pos)?;
                pos = end_pos;
                if depth == 0 {
                    return Some(pos);
                }
            }
            _ => return None,
        }
    }
}

fn extract_top_level_dict_bytes<'a>(input: &'a [u8], target_key: &[u8]) -> Option<&'a [u8]> {
    if input.first() != Some(&b'd') {
        return None;
    }
    let mut pos: usize = 1;
    while let Some(&b) = input.get(pos) {
        if b == b'e' {
            return None;
        }
        let (key_slice, val_pos) = parse_bencode_bytes_at(input, pos)?;
        if key_slice == target_key {
            let (val_slice, _) = parse_bencode_bytes_at(input, val_pos)?;
            return Some(val_slice);
        }
        pos = skip_bencode_value_at(input, val_pos)?;
    }
    None
}

/// Returns [`DecodeLimits`] sized for torrents generated within creator bounds
/// (`MAX_PATH_DEPTH`, `MAX_CREATOR_FILES`, `MAX_PIECES`) and `byte_len` total bytes.
#[must_use]
pub(crate) fn creator_decode_limits(byte_len: usize) -> DecodeLimits {
    let defaults = DecodeLimits::default();
    DecodeLimits::new(
        defaults.max_depth.max(MAX_PATH_DEPTH.saturating_add(16)),
        defaults.max_tokens.max(byte_len),
        defaults.max_bytes.max(byte_len),
    )
}

/// Parses and validates a complete `.torrent` file (v1, BEP 52 v2, or hybrid) using default limits.
pub fn parse_torrent(bytes: &[u8]) -> Result<TorrentMetainfo, MetainfoError> {
    parse_torrent_with_limits(bytes, DecodeLimits::default())
}

/// Parses and validates a `.torrent` file with custom bencode decoder resource limits.
pub fn parse_torrent_with_limits(
    bytes: &[u8],
    limits: DecodeLimits,
) -> Result<TorrentMetainfo, MetainfoError> {
    let (doc, consumed) = bt_bencode::decode_prefix(bytes, DecodeMode::LenientV1, limits)?;
    let has_trailing = consumed != bytes.len();
    let root_dict = doc.root().as_dict().ok_or(MetainfoError::InvalidInfoDict)?;
    let info_ref = root_dict
        .get_unique(b"info")?
        .ok_or(MetainfoError::InvalidInfoDict)?;
    let info_dict = info_ref.as_dict().ok_or(MetainfoError::InvalidInfoDict)?;
    let info_raw = info_ref.data_section();

    parse_loaded_info(
        &doc,
        bytes,
        info_dict,
        info_raw,
        Some(root_dict),
        limits,
        has_trailing,
    )
}

/// Parses and validates raw BEP 9 `ut_metadata` `info` dictionary bytes with identical path
/// sanitization and collision resolution as [`parse_torrent`].
pub fn parse_info_bytes(info_bytes: &[u8]) -> Result<TorrentMetainfo, MetainfoError> {
    parse_info_bytes_with_limits(info_bytes, DecodeLimits::default())
}

/// Parses and validates raw BEP 9 `info` dictionary bytes with custom decoder limits.
pub fn parse_info_bytes_with_limits(
    info_bytes: &[u8],
    limits: DecodeLimits,
) -> Result<TorrentMetainfo, MetainfoError> {
    let doc = bt_bencode::decode(info_bytes, DecodeMode::LenientV1, limits)?;
    let info_dict = doc.root().as_dict().ok_or(MetainfoError::InvalidInfoDict)?;
    parse_loaded_info(&doc, info_bytes, info_dict, info_bytes, None, limits, false)
}

#[derive(Clone, Debug)]
struct ParsedAttrs {
    is_pad: bool,
    is_executable: bool,
    is_hidden: bool,
    is_symlink: bool,
}

fn parse_attr_bytes(raw: Option<&[u8]>) -> ParsedAttrs {
    let mut attrs = ParsedAttrs {
        is_pad: false,
        is_executable: false,
        is_hidden: false,
        is_symlink: false,
    };
    if let Some(bytes) = raw {
        for &b in bytes {
            match b {
                b'p' => attrs.is_pad = true,
                b'x' => attrs.is_executable = true,
                b'h' => attrs.is_hidden = true,
                b'l' => attrs.is_symlink = true,
                _ => {}
            }
        }
    }
    attrs
}

#[derive(Clone, Debug)]
struct RawV1File {
    raw_utf8_path: Vec<Vec<u8>>,
    sanitized_path: Vec<String>,
    length: u64,
    offset: u64,
    attrs: ParsedAttrs,
    raw_symlink_path: Option<Vec<Vec<u8>>>,
    symlink_target: Option<Vec<String>>,
}

#[derive(Clone, Debug)]
struct RawV2File {
    raw_utf8_path: Vec<Vec<u8>>,
    sanitized_path: Vec<String>,
    length: u64,
    attrs: ParsedAttrs,
    raw_symlink_path: Option<Vec<Vec<u8>>>,
    symlink_target: Option<Vec<String>>,
    pieces_root: Option<[u8; 32]>,
}

fn parse_loaded_info(
    full_doc: &BencodeDoc<'_>,
    full_bytes: &[u8],
    info: BencodeDict<'_, '_>,
    info_raw: &[u8],
    outer: Option<BencodeDict<'_, '_>>,
    limits: DecodeLimits,
    has_trailing: bool,
) -> Result<TorrentMetainfo, MetainfoError> {
    let meta_version_val = info.get(b"meta version");
    let has_v1_keys = info.get(b"pieces").is_some()
        || info.get(b"length").is_some()
        || info.get(b"files").is_some();

    let version = match meta_version_val {
        None => {
            if info.get(b"file tree").is_some() {
                return Err(MetainfoError::InvalidV2Layout(
                    "file tree present without meta version = 2".to_owned(),
                ));
            }
            if outer.and_then(|o| o.get(b"piece layers")).is_some() {
                return Err(MetainfoError::InvalidV2Layout(
                    "piece layers present without meta version = 2".to_owned(),
                ));
            }
            TorrentVersion::V1
        }
        Some(ver_ref) => {
            let Some(ver) = ver_ref.as_int() else {
                return Err(MetainfoError::InvalidV2Layout(
                    "meta version must be an integer".to_owned(),
                ));
            };
            if ver != 2 {
                return Err(MetainfoError::InvalidV2Layout(format!(
                    "unsupported meta version {ver}"
                )));
            }
            if has_trailing {
                return Err(MetainfoError::Bencode(BencodeError::TrailingBytes));
            }
            // Enforce strict canonical bencode across the entire v2/hybrid document (outer, info, piece layers).
            if !full_doc.is_canonical() {
                let _ = bt_bencode::decode(full_bytes, DecodeMode::StrictCanonical, limits)?;
                return Err(MetainfoError::Bencode(BencodeError::UnsortedDictKeys));
            }
            if has_v1_keys {
                TorrentVersion::Hybrid
            } else {
                TorrentVersion::V2
            }
        }
    };

    let v1_hash = || InfoHashV1(Sha1::digest(info_raw).into());
    let v2_hash = || InfoHashV2(Sha256::digest(info_raw).into());

    let (info_hashes, fallback_hex) = match version {
        TorrentVersion::V1 => {
            let h = v1_hash();
            let hex = to_lower_hex(&h.0);
            (InfoHashSet::V1(h), hex)
        }
        TorrentVersion::V2 => {
            let h = v2_hash();
            let hex = to_lower_hex(&h.0);
            (InfoHashSet::V2(h), hex)
        }
        TorrentVersion::Hybrid => {
            let h1 = v1_hash();
            let h2 = v2_hash();
            let hex = to_lower_hex(&h1.0);
            (InfoHashSet::Hybrid { v1: h1, v2: h2 }, hex)
        }
    };

    let piece_length_i64 = info
        .get_int(b"piece length")
        .ok_or(MetainfoError::InvalidInfoDict)?;
    let piece_length_u64 = u64::try_from(piece_length_i64).map_err(|_| {
        if version == TorrentVersion::V1 {
            MetainfoError::InvalidInfoDict
        } else {
            MetainfoError::InvalidV2Layout("negative piece length".to_owned())
        }
    })?;

    if piece_length_u64 == 0 || piece_length_u64 > MAX_PIECE_LENGTH {
        return Err(if version == TorrentVersion::V1 {
            MetainfoError::InvalidInfoDict
        } else {
            MetainfoError::InvalidV2Layout("piece length out of bounds".to_owned())
        });
    }

    if matches!(version, TorrentVersion::V2 | TorrentVersion::Hybrid) {
        if piece_length_u64 < MERKLE_BLOCK_SIZE as u64 {
            return Err(MetainfoError::InvalidV2Layout(
                "BEP 52 piece length must be >= 16384 bytes".to_owned(),
            ));
        }
        if !piece_length_u64.is_power_of_two() {
            return Err(MetainfoError::InvalidV2Layout(
                "BEP 52 piece length must be a power of two".to_owned(),
            ));
        }
    }
    let piece_length =
        u32::try_from(piece_length_u64).map_err(|_| MetainfoError::InvalidInfoDict)?;

    // `name.utf-8` takes precedence over `name` when present.
    let raw_name = match info.get(b"name.utf-8") {
        Some(utf8_ref) => {
            let bytes = utf8_ref.as_bytes().ok_or(MetainfoError::InvalidInfoDict)?;
            if let Some(name_ref) = info.get(b"name")
                && name_ref.as_bytes().is_none()
            {
                return Err(MetainfoError::InvalidInfoDict);
            }
            bytes
        }
        None => info
            .get_bytes(b"name")
            .ok_or(MetainfoError::InvalidInfoDict)?,
    };
    let sanitized_name = sanitize_torrent_name(raw_name, &fallback_hex);
    let is_private = info.get_int(b"private") == Some(1);

    let (v1_files_opt, v1_single_file, v1_total_size, v1_piece_hashes) =
        if matches!(version, TorrentVersion::V1 | TorrentVersion::Hybrid) {
            let (files, single, total, hashes) =
                parse_v1_layout(info, piece_length, raw_name, &sanitized_name)?;
            (Some(files), single, total, hashes)
        } else {
            (None, false, 0, Vec::new())
        };

    let (v2_files_opt, v2_total_size, root_lengths, expected_piece_layer_roots) =
        if matches!(version, TorrentVersion::V2 | TorrentVersion::Hybrid) {
            let (files, total, roots, layer_roots) = parse_v2_file_tree(info, piece_length)?;
            (Some(files), total, roots, layer_roots)
        } else {
            (None, 0, HashMap::new(), HashMap::new())
        };

    let mut piece_layers: BTreeMap<[u8; 32], Vec<[u8; 32]>> = BTreeMap::new();
    if matches!(version, TorrentVersion::V2 | TorrentVersion::Hybrid)
        && let Some(outer_dict) = outer
    {
        if let Some(layers_ref) = outer_dict.get(b"piece layers") {
            piece_layers = parse_and_verify_piece_layers(
                layers_ref,
                piece_length,
                &expected_piece_layer_roots,
            )?;
        } else if !expected_piece_layer_roots.is_empty() {
            return Err(MetainfoError::InvalidV2Layout(
                "missing required \"piece layers\" dictionary in v2/hybrid .torrent".to_owned(),
            ));
        }
    }

    let (is_single_file, total_size, mut file_entries) = match version {
        TorrentVersion::V1 => {
            let v1_files = v1_files_opt.ok_or(MetainfoError::InvalidInfoDict)?;
            let entries = v1_files
                .into_iter()
                .map(|f| FileEntry {
                    path: f.sanitized_path,
                    length: f.length,
                    offset: f.offset,
                    is_pad: f.attrs.is_pad,
                    is_executable: f.attrs.is_executable,
                    is_hidden: f.attrs.is_hidden,
                    symlink_target: f.symlink_target,
                    pieces_root: None,
                })
                .collect();
            (v1_single_file, v1_total_size, entries)
        }
        TorrentVersion::V2 => {
            let v2_files = v2_files_opt
                .ok_or_else(|| MetainfoError::InvalidV2Layout("missing v2 file tree".to_owned()))?;
            let is_single = v2_files.len() == 1
                && v2_files.first().is_some_and(|f| {
                    f.raw_utf8_path.len() == 1
                        && f.raw_utf8_path.first().map(Vec::as_slice) == Some(raw_name)
                });
            let mut virtual_offset: u64 = 0;
            let entries = v2_files
                .into_iter()
                .map(|f| {
                    let off = virtual_offset;
                    if f.length > 0 && !f.attrs.is_symlink {
                        let aligned = f
                            .length
                            .div_ceil(u64::from(piece_length))
                            .saturating_mul(u64::from(piece_length));
                        virtual_offset = virtual_offset.saturating_add(aligned);
                    }
                    FileEntry {
                        path: f.sanitized_path,
                        length: f.length,
                        offset: off,
                        is_pad: false,
                        is_executable: f.attrs.is_executable,
                        is_hidden: f.attrs.is_hidden,
                        symlink_target: f.symlink_target,
                        pieces_root: f.pieces_root,
                    }
                })
                .collect();
            (is_single, v2_total_size, entries)
        }
        TorrentVersion::Hybrid => {
            let v1_files = v1_files_opt.ok_or_else(|| {
                MetainfoError::InvalidV2Layout("missing v1 files in hybrid".to_owned())
            })?;
            let v2_files = v2_files_opt.ok_or_else(|| {
                MetainfoError::InvalidV2Layout("missing v2 file tree in hybrid".to_owned())
            })?;
            let entries = verify_and_merge_hybrid(
                v1_files,
                v2_files,
                v1_single_file,
                raw_name,
                piece_length,
            )?;
            (v1_single_file, v1_total_size, entries)
        }
    };

    let _ = root_lengths;

    // Resolve case-insensitive, NFC/NFD, file-vs-dir, and pad collisions identically
    // for `.torrent` files and BEP 9 raw `info` bytes.
    let mut candidates: Vec<CollisionCandidate> = file_entries
        .iter()
        .map(|f| CollisionCandidate {
            path: f.path.clone(),
            length: f.length,
            is_pad: f.is_pad,
        })
        .collect();
    resolve_file_collisions(&mut candidates)?;
    for (entry, resolved) in file_entries.iter_mut().zip(candidates) {
        entry.path = resolved.path;
    }

    let (tracker_tiers, web_seeds, http_seeds, comment, created_by, creation_date) = match outer {
        Some(outer_dict) => parse_outer_metadata(outer_dict),
        None => (Vec::new(), Vec::new(), Vec::new(), None, None, None),
    };

    Ok(TorrentMetainfo {
        version,
        info_hashes,
        name: sanitized_name,
        is_single_file,
        piece_length,
        total_size,
        is_private,
        files: file_entries,
        v1_piece_hashes,
        piece_layers,
        tracker_tiers,
        web_seeds,
        http_seeds,
        comment,
        created_by,
        creation_date,
        raw_info_bytes: info_raw.to_vec(),
    })
}

type V1LayoutResult = (Vec<RawV1File>, bool, u64, Vec<[u8; 20]>);

fn parse_v1_layout(
    info: BencodeDict<'_, '_>,
    piece_length: u32,
    raw_name: &[u8],
    sanitized_name: &str,
) -> Result<V1LayoutResult, MetainfoError> {
    let pieces_bytes = info
        .get_bytes(b"pieces")
        .ok_or(MetainfoError::InvalidInfoDict)?;
    if pieces_bytes.len().rem_euclid(20) != 0 {
        return Err(MetainfoError::InvalidInfoDict);
    }

    let (piece_chunks, _) = pieces_bytes.as_chunks::<20>();
    let v1_piece_hashes = piece_chunks.to_vec();

    let has_length = info.get(b"length").is_some();
    let has_files = info.get(b"files").is_some();
    if has_length == has_files {
        return Err(MetainfoError::InvalidInfoDict);
    }

    let max_i64_u64 = u64::try_from(i64::MAX).unwrap_or(u64::MAX);
    let mut files = Vec::new();
    let mut total_size: u64 = 0;

    if has_length {
        let len_i64 = info
            .get_int(b"length")
            .ok_or(MetainfoError::InvalidInfoDict)?;
        let length = u64::try_from(len_i64).map_err(|_| MetainfoError::InvalidInfoDict)?;
        let attrs = parse_attr_bytes(info.get_bytes(b"attr"));
        let (raw_symlink_path, symlink_target) = parse_optional_symlink(info, &attrs)?;
        if attrs.is_symlink && length != 0 {
            return Err(MetainfoError::InvalidInfoDict);
        }
        files.push(RawV1File {
            raw_utf8_path: vec![raw_name.to_vec()],
            sanitized_path: vec![sanitized_name.to_owned()],
            length,
            offset: 0,
            attrs,
            raw_symlink_path,
            symlink_target,
        });
        total_size = length;
    } else {
        let files_list = info
            .get_list(b"files")
            .ok_or(MetainfoError::InvalidInfoDict)?;
        if files_list.is_empty() {
            return Err(MetainfoError::InvalidInfoDict);
        }
        for item in files_list {
            let file_dict = item.as_dict().ok_or(MetainfoError::InvalidInfoDict)?;
            let len_i64 = file_dict
                .get_int(b"length")
                .ok_or(MetainfoError::InvalidInfoDict)?;
            let length = u64::try_from(len_i64).map_err(|_| MetainfoError::InvalidInfoDict)?;

            let attrs = parse_attr_bytes(file_dict.get_bytes(b"attr"));
            if attrs.is_symlink && length != 0 {
                return Err(MetainfoError::InvalidInfoDict);
            }

            // `path.utf-8` takes precedence over `path` even if `path` exceeds depth 100.
            let path_list = if let Some(utf8_ref) = file_dict.get(b"path.utf-8") {
                utf8_ref.as_list().ok_or(MetainfoError::InvalidInfoDict)?
            } else {
                file_dict
                    .get_list(b"path")
                    .ok_or(MetainfoError::InvalidInfoDict)?
            };

            let mut raw_elems: Vec<&[u8]> = Vec::new();
            for seg in path_list {
                if raw_elems.len() >= MAX_PATH_DEPTH {
                    return Err(MetainfoError::PathDepthExceeded {
                        limit: MAX_PATH_DEPTH,
                    });
                }
                let seg_bytes = seg.as_bytes().ok_or(MetainfoError::InvalidInfoDict)?;
                raw_elems.push(seg_bytes);
            }
            if raw_elems.is_empty() {
                return Err(MetainfoError::UnsafePath(
                    "empty path list in files entry".to_owned(),
                ));
            }
            let sanitized_path = sanitize_relative_path(raw_elems.iter().copied())?;
            let raw_utf8_path = raw_elems.into_iter().map(<[u8]>::to_vec).collect();

            let (raw_symlink_path, symlink_target) = parse_optional_symlink(file_dict, &attrs)?;

            let offset = total_size;
            total_size = total_size
                .checked_add(length)
                .ok_or(MetainfoError::InvalidInfoDict)?;
            if total_size > max_i64_u64 {
                return Err(MetainfoError::InvalidInfoDict);
            }

            files.push(RawV1File {
                raw_utf8_path,
                sanitized_path,
                length,
                offset,
                attrs,
                raw_symlink_path,
                symlink_target,
            });
        }
    }

    let expected_pieces = if total_size == 0 {
        0_u64
    } else {
        total_size.div_ceil(u64::from(piece_length))
    };
    if u64::try_from(v1_piece_hashes.len()).unwrap_or(u64::MAX) != expected_pieces {
        return Err(MetainfoError::InvalidInfoDict);
    }

    Ok((files, has_length, total_size, v1_piece_hashes))
}

type SymlinkParseResult = (Option<Vec<Vec<u8>>>, Option<Vec<String>>);

fn parse_optional_symlink(
    dict: BencodeDict<'_, '_>,
    attrs: &ParsedAttrs,
) -> Result<SymlinkParseResult, MetainfoError> {
    if !attrs.is_symlink {
        return Ok((None, None));
    }
    let sym_list = dict
        .get_list(b"symlink path")
        .ok_or_else(|| MetainfoError::UnsafePath("symlink missing symlink path".to_owned()))?;
    let mut raw_elems: Vec<&[u8]> = Vec::new();
    for seg in sym_list {
        if raw_elems.len() >= MAX_PATH_DEPTH {
            return Err(MetainfoError::PathDepthExceeded {
                limit: MAX_PATH_DEPTH,
            });
        }
        let seg_bytes = seg
            .as_bytes()
            .ok_or_else(|| MetainfoError::UnsafePath("non-bytes symlink segment".to_owned()))?;
        raw_elems.push(seg_bytes);
    }
    let sanitized = sanitize_symlink_path(raw_elems.iter().copied())?;
    let raw_owned = raw_elems.into_iter().map(<[u8]>::to_vec).collect();
    Ok((Some(raw_owned), Some(sanitized)))
}

type V2TreeResult = (
    Vec<RawV2File>,
    u64,
    HashMap<[u8; 32], u64>,
    HashMap<[u8; 32], u64>,
);

fn parse_v2_file_tree(
    info: BencodeDict<'_, '_>,
    piece_length: u32,
) -> Result<V2TreeResult, MetainfoError> {
    let tree_dict = info
        .get_dict(b"file tree")
        .ok_or_else(|| MetainfoError::InvalidV2Layout("missing file tree dictionary".to_owned()))?;
    if tree_dict.is_empty() {
        return Err(MetainfoError::InvalidV2Layout(
            "file tree must not be empty".to_owned(),
        ));
    }

    struct TreeFrame<'a, 'doc> {
        entries: Vec<(&'a [u8], BencodeDict<'a, 'doc>)>,
        path_raw: Vec<Vec<u8>>,
        depth: usize,
    }

    fn collect_dir_entries<'a, 'doc>(
        dict: BencodeDict<'a, 'doc>,
    ) -> Result<Vec<(&'a [u8], BencodeDict<'a, 'doc>)>, MetainfoError> {
        if dict.is_empty() {
            return Err(MetainfoError::InvalidV2Layout(
                "empty directory dictionary in file tree".to_owned(),
            ));
        }
        if dict.get(b"").is_some() {
            return Err(MetainfoError::InvalidV2Layout(
                "file tree root or unexpected marker".to_owned(),
            ));
        }
        let mut out = Vec::new();
        for (k, v) in dict.iter() {
            if core::str::from_utf8(k).is_err() {
                return Err(MetainfoError::InvalidV2Layout(
                    "non-UTF-8 key in BEP 52 file tree".to_owned(),
                ));
            }
            let sub = v.as_dict().ok_or_else(|| {
                MetainfoError::InvalidV2Layout("file tree entry must be a dictionary".to_owned())
            })?;
            out.push((k, sub));
        }
        out.reverse();
        Ok(out)
    }

    let initial_entries = collect_dir_entries(tree_dict)?;
    let mut stack = vec![TreeFrame {
        entries: initial_entries,
        path_raw: Vec::new(),
        depth: 0,
    }];

    let max_i64_u64 = u64::try_from(i64::MAX).unwrap_or(u64::MAX);
    let mut out_files: Vec<RawV2File> = Vec::new();
    let mut total_size: u64 = 0;
    let mut total_pieces: u64 = 0;
    let mut root_lengths: HashMap<[u8; 32], u64> = HashMap::new();
    let mut expected_piece_layer_roots: HashMap<[u8; 32], u64> = HashMap::new();

    while let Some(frame) = stack.last_mut() {
        let Some((key_bytes, node_dict)) = frame.entries.pop() else {
            stack.pop();
            continue;
        };

        let next_depth = frame.depth.saturating_add(1);
        if next_depth > MAX_PATH_DEPTH {
            return Err(MetainfoError::PathDepthExceeded {
                limit: MAX_PATH_DEPTH,
            });
        }

        if key_bytes.is_empty() {
            return Err(MetainfoError::InvalidV2Layout(
                "empty filename key in file tree".to_owned(),
            ));
        }
        let key_str = core::str::from_utf8(key_bytes)
            .map_err(|_| MetainfoError::InvalidV2Layout("non-UTF-8 key in file tree".to_owned()))?;
        if key_str == "."
            || key_str == ".."
            || key_str.contains('/')
            || key_str.contains('\\')
            || key_str.contains('\0')
        {
            return Err(MetainfoError::UnsafePath(format!(
                "illegal component in BEP 52 file tree: {key_str:?}"
            )));
        }

        let mut next_path = frame.path_raw.clone();
        next_path.push(key_bytes.to_vec());

        if node_dict.is_empty() {
            return Err(MetainfoError::InvalidV2Layout(
                "empty file tree node dictionary".to_owned(),
            ));
        }

        if let Some(leaf_ref) = node_dict.get(b"") {
            // SECURITY: Reject file tree nodes containing both a `""` file leaf and sibling directory keys.
            if node_dict.len() > 1 {
                return Err(MetainfoError::InvalidV2Layout(
                    "file tree node contains both \"\" file marker and sibling keys".to_owned(),
                ));
            }
            let leaf_dict = leaf_ref.as_dict().ok_or_else(|| {
                MetainfoError::InvalidV2Layout("file leaf \"\" must be a dictionary".to_owned())
            })?;

            let attrs = parse_attr_bytes(leaf_dict.get_bytes(b"attr"));
            if attrs.is_pad {
                return Err(MetainfoError::InvalidV2Layout(
                    "BEP 47 pad file forbidden inside BEP 52 file tree".to_owned(),
                ));
            }

            let length = if attrs.is_symlink {
                match leaf_dict.get(b"length") {
                    None => 0_u64,
                    Some(l) => {
                        if l.as_int() != Some(0) {
                            return Err(MetainfoError::InvalidV2Layout(
                                "symlink in file tree must have zero length".to_owned(),
                            ));
                        }
                        0_u64
                    }
                }
            } else {
                let len_i64 = leaf_dict.get_int(b"length").ok_or_else(|| {
                    MetainfoError::InvalidV2Layout("file leaf missing integer length".to_owned())
                })?;
                u64::try_from(len_i64).map_err(|_| {
                    MetainfoError::InvalidV2Layout("negative file length in file tree".to_owned())
                })?
            };

            total_size = total_size.checked_add(length).ok_or_else(|| {
                MetainfoError::InvalidV2Layout("total v2 size overflows u64".to_owned())
            })?;
            if total_size > max_i64_u64 {
                return Err(MetainfoError::InvalidV2Layout(
                    "cumulative file size exceeds i64::MAX".to_owned(),
                ));
            }
            if !attrs.is_symlink && length > 0 {
                let file_pieces = length.div_ceil(u64::from(piece_length));
                total_pieces = total_pieces.checked_add(file_pieces).ok_or_else(|| {
                    MetainfoError::InvalidV2Layout("total v2 piece count overflows u64".to_owned())
                })?;
                if total_pieces > MAX_PIECES {
                    return Err(MetainfoError::InvalidV2Layout(format!(
                        "total v2 piece count {total_pieces} exceeds limit {MAX_PIECES}"
                    )));
                }
            }

            let pieces_root = match leaf_dict.get(b"pieces root") {
                None => {
                    if length > 0 {
                        return Err(MetainfoError::InvalidV2Layout(
                            "non-empty v2 file missing pieces root".to_owned(),
                        ));
                    }
                    None
                }
                Some(root_ref) => {
                    if length == 0 || attrs.is_symlink {
                        return Err(MetainfoError::InvalidV2Layout(
                            "zero-length or symlink file must not have pieces root".to_owned(),
                        ));
                    }
                    let root_bytes = root_ref.as_bytes().ok_or_else(|| {
                        MetainfoError::InvalidV2Layout("pieces root must be byte string".to_owned())
                    })?;
                    if root_bytes.len() != 32 {
                        return Err(MetainfoError::InvalidV2Layout(
                            "pieces root must be exactly 32 bytes".to_owned(),
                        ));
                    }
                    let mut root = [0_u8; 32];
                    root.copy_from_slice(root_bytes);
                    if root == [0_u8; 32] {
                        return Err(MetainfoError::InvalidV2Layout(
                            "all-zero pieces root is invalid".to_owned(),
                        ));
                    }
                    if let Some(&prev_len) = root_lengths.get(&root) {
                        if prev_len != length {
                            return Err(MetainfoError::InvalidV2Layout(
                                "identical pieces root used for files of different lengths"
                                    .to_owned(),
                            ));
                        }
                    } else {
                        root_lengths.insert(root, length);
                    }
                    if length > u64::from(piece_length) {
                        expected_piece_layer_roots.insert(root, length);
                    }
                    Some(root)
                }
            };

            let (raw_symlink_path, symlink_target) = parse_optional_symlink(leaf_dict, &attrs)?;
            let sanitized_path = sanitize_relative_path(next_path.iter().map(Vec::as_slice))?;

            out_files.push(RawV2File {
                raw_utf8_path: next_path,
                sanitized_path,
                length,
                attrs,
                raw_symlink_path,
                symlink_target,
                pieces_root,
            });
        } else {
            let child_entries = collect_dir_entries(node_dict)?;
            stack.push(TreeFrame {
                entries: child_entries,
                path_raw: next_path,
                depth: next_depth,
            });
        }
    }

    if out_files.is_empty() {
        return Err(MetainfoError::InvalidV2Layout(
            "BEP 52 file tree contains no files".to_owned(),
        ));
    }

    Ok((
        out_files,
        total_size,
        root_lengths,
        expected_piece_layer_roots,
    ))
}

fn parse_and_verify_piece_layers(
    layers_ref: bt_bencode::BencodeRef<'_, '_>,
    piece_length: u32,
    expected_piece_layer_roots: &HashMap<[u8; 32], u64>,
) -> Result<BTreeMap<[u8; 32], Vec<[u8; 32]>>, MetainfoError> {
    let layers_dict = layers_ref.as_dict().ok_or_else(|| {
        MetainfoError::InvalidV2Layout("piece layers must be a dictionary".to_owned())
    })?;

    let blocks_per_piece = piece_length
        .checked_div(u32::try_from(MERKLE_BLOCK_SIZE).unwrap_or(16_384))
        .ok_or_else(|| MetainfoError::InvalidV2Layout("invalid blocks per piece".to_owned()))?;

    let mut out = BTreeMap::new();
    for (key_bytes, val_ref) in layers_dict.iter() {
        if key_bytes.len() != 32 {
            return Err(MetainfoError::InvalidV2Layout(
                "piece layers key must be 32 bytes".to_owned(),
            ));
        }
        let mut root = [0_u8; 32];
        root.copy_from_slice(key_bytes);

        let Some(&file_len) = expected_piece_layer_roots.get(&root) else {
            return Err(MetainfoError::InvalidV2Layout(
                "piece layers contains unknown or single-piece pieces root".to_owned(),
            ));
        };

        let layer_bytes = val_ref.as_bytes().ok_or_else(|| {
            MetainfoError::InvalidV2Layout("piece layer entry must be a byte string".to_owned())
        })?;
        if layer_bytes.len().rem_euclid(32) != 0 || layer_bytes.is_empty() {
            return Err(MetainfoError::InvalidV2Layout(
                "piece layer byte length must be a non-zero multiple of 32".to_owned(),
            ));
        }
        let expected_pieces = file_len.div_ceil(u64::from(piece_length));
        let num_hashes = u64::try_from(layer_bytes.len() / 32).unwrap_or(u64::MAX);
        if num_hashes != expected_pieces {
            return Err(MetainfoError::InvalidV2Layout(format!(
                "piece layer hash count mismatch: got {num_hashes}, expected {expected_pieces}"
            )));
        }

        let (hash_chunks, _) = layer_bytes.as_chunks::<32>();
        let hashes = hash_chunks.to_vec();

        let computed_root =
            merkle_root_from_piece_layer(&hashes, blocks_per_piece).ok_or_else(|| {
                MetainfoError::InvalidV2Layout(
                    "failed to compute Merkle root from piece layer".to_owned(),
                )
            })?;
        if computed_root != root {
            return Err(MetainfoError::InvalidV2Layout(
                "piece layer Merkle root does not match file tree pieces root".to_owned(),
            ));
        }

        out.insert(root, hashes);
    }

    if out.len() != expected_piece_layer_roots.len() {
        return Err(MetainfoError::InvalidV2Layout(
            "incomplete \"piece layers\" dictionary: missing multi-piece file root".to_owned(),
        ));
    }

    Ok(out)
}

fn verify_and_merge_hybrid(
    v1_files: Vec<RawV1File>,
    v2_files: Vec<RawV2File>,
    v1_single_file: bool,
    raw_name: &[u8],
    piece_length: u32,
) -> Result<Vec<FileEntry>, MetainfoError> {
    let pl_u64 = u64::from(piece_length);

    if v1_single_file {
        let Some(v1_f) = v1_files.first() else {
            return Err(MetainfoError::InvalidV2Layout("missing v1 file".to_owned()));
        };
        if v1_files.len() != 1 || v2_files.len() != 1 {
            return Err(MetainfoError::InvalidV2Layout(
                "hybrid single-file count mismatch".to_owned(),
            ));
        }
        let Some(v2_f) = v2_files.first() else {
            return Err(MetainfoError::InvalidV2Layout("missing v2 file".to_owned()));
        };
        if v1_f.attrs.is_pad || v1_f.attrs.is_symlink || v2_f.attrs.is_symlink {
            return Err(MetainfoError::InvalidV2Layout(
                "hybrid single-file cannot be pad or symlink".to_owned(),
            ));
        }
        if v2_f.raw_utf8_path.len() != 1
            || v2_f.raw_utf8_path.first().map(Vec::as_slice) != Some(raw_name)
        {
            return Err(MetainfoError::InvalidV2Layout(
                "hybrid single-file name mismatch between v1 and file tree".to_owned(),
            ));
        }
        if v1_f.length != v2_f.length {
            return Err(MetainfoError::InvalidV2Layout(
                "hybrid single-file length mismatch".to_owned(),
            ));
        }
        return Ok(vec![FileEntry {
            path: v1_f.sanitized_path.clone(),
            length: v1_f.length,
            offset: 0,
            is_pad: false,
            is_executable: v1_f.attrs.is_executable || v2_f.attrs.is_executable,
            is_hidden: v1_f.attrs.is_hidden || v2_f.attrs.is_hidden,
            symlink_target: None,
            pieces_root: v2_f.pieces_root,
        }]);
    }

    let mut non_pad_indices: Vec<usize> = Vec::new();
    let mut expected_offset: u64 = 0;

    for (idx, v1_f) in v1_files.iter().enumerate() {
        if v1_f.offset != expected_offset {
            return Err(MetainfoError::InvalidV2Layout(
                "v1 offset calculation mismatch".to_owned(),
            ));
        }
        if v1_f.attrs.is_pad {
            let rem = expected_offset.rem_euclid(pl_u64);
            let needed_pad = pl_u64.saturating_sub(rem);
            if rem == 0 || v1_f.length == 0 || v1_f.length >= pl_u64 || v1_f.length != needed_pad {
                return Err(MetainfoError::InvalidV2Layout(
                    "invalid or misaligned BEP 47 pad file in hybrid torrent".to_owned(),
                ));
            }
        } else {
            if v1_f.length > 0 && expected_offset.rem_euclid(pl_u64) != 0 {
                return Err(MetainfoError::InvalidV2Layout(
                    "non-empty hybrid file is not piece-aligned".to_owned(),
                ));
            }
            non_pad_indices.push(idx);
        }
        expected_offset = expected_offset.saturating_add(v1_f.length);
    }

    if non_pad_indices.len() != v2_files.len() {
        return Err(MetainfoError::InvalidV2Layout(
            "hybrid non-pad v1 file count differs from v2 file tree".to_owned(),
        ));
    }

    let mut v2_iter = v2_files.into_iter();
    let mut merged = Vec::with_capacity(v1_files.len());
    for v1_f in v1_files {
        if v1_f.attrs.is_pad {
            merged.push(FileEntry {
                path: v1_f.sanitized_path,
                length: v1_f.length,
                offset: v1_f.offset,
                is_pad: true,
                is_executable: false,
                is_hidden: false,
                symlink_target: None,
                pieces_root: None,
            });
            continue;
        }
        let Some(v2_f) = v2_iter.next() else {
            return Err(MetainfoError::InvalidV2Layout(
                "hybrid v2 file list exhausted early".to_owned(),
            ));
        };
        if v1_f.raw_utf8_path != v2_f.raw_utf8_path
            || v1_f.length != v2_f.length
            || v1_f.attrs.is_symlink != v2_f.attrs.is_symlink
            || v1_f.raw_symlink_path != v2_f.raw_symlink_path
        {
            return Err(MetainfoError::InvalidV2Layout(
                "hybrid v1/v2 file layout mismatch".to_owned(),
            ));
        }
        merged.push(FileEntry {
            path: v1_f.sanitized_path,
            length: v1_f.length,
            offset: v1_f.offset,
            is_pad: false,
            is_executable: v1_f.attrs.is_executable || v2_f.attrs.is_executable,
            is_hidden: v1_f.attrs.is_hidden || v2_f.attrs.is_hidden,
            symlink_target: v1_f.symlink_target,
            pieces_root: v2_f.pieces_root,
        });
    }

    Ok(merged)
}

type OuterMetadata = (
    Vec<Vec<String>>,
    Vec<String>,
    Vec<String>,
    Option<String>,
    Option<String>,
    Option<i64>,
);

fn parse_outer_metadata(outer: BencodeDict<'_, '_>) -> OuterMetadata {
    let mut seen_trackers: HashSet<String> = HashSet::new();
    let mut tiers: Vec<Vec<String>> = Vec::new();

    if let Some(announce_list) = outer.get_list(b"announce-list") {
        for tier_val in announce_list {
            if let Some(tier_list) = tier_val.as_list() {
                let mut tier_urls = Vec::new();
                for url_val in tier_list {
                    if let Some(bytes) = url_val.as_bytes()
                        && let Some(clean) = sanitize_tracker_url(bytes)
                        && seen_trackers.insert(clean.clone())
                    {
                        tier_urls.push(clean);
                    }
                }
                if !tier_urls.is_empty() {
                    tiers.push(tier_urls);
                }
            }
        }
    }

    if tiers.is_empty()
        && let Some(announce_bytes) = outer.get_bytes(b"announce")
        && let Some(clean) = sanitize_tracker_url(announce_bytes)
    {
        seen_trackers.insert(clean.clone());
        tiers.push(vec![clean]);
    }

    let web_seeds = parse_url_list_field(outer.get(b"url-list"));
    let http_seeds = parse_url_list_field(outer.get(b"httpseeds"));

    let comment = outer
        .get_bytes(b"comment.utf-8")
        .or_else(|| outer.get_bytes(b"comment"))
        .map(clean_utf8_and_controls);
    let created_by = outer.get_bytes(b"created by").map(clean_utf8_and_controls);
    let creation_date = outer.get_int(b"creation date");

    (
        tiers,
        web_seeds,
        http_seeds,
        comment,
        created_by,
        creation_date,
    )
}

fn parse_url_list_field(val_opt: Option<bt_bencode::BencodeRef<'_, '_>>) -> Vec<String> {
    let Some(val) = val_opt else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    if let Some(bytes) = val.as_bytes() {
        if let Some(clean) = sanitize_http_url(bytes)
            && seen.insert(clean.clone())
        {
            out.push(clean);
        }
    } else if let Some(list) = val.as_list() {
        for item in list {
            if let Some(bytes) = item.as_bytes()
                && let Some(clean) = sanitize_http_url(bytes)
                && seen.insert(clean.clone())
            {
                out.push(clean);
            }
        }
    }
    out
}

/// Validates and trims a tracker URL, accepting only `http://`, `https://`, and `udp://`.
#[must_use]
pub fn sanitize_tracker_url(raw: &[u8]) -> Option<String> {
    sanitize_url_with_schemes(raw, &["http://", "https://", "udp://"])
}

/// Validates and trims a web-seed URL, accepting only `http://` and `https://`.
#[must_use]
pub fn sanitize_http_url(raw: &[u8]) -> Option<String> {
    sanitize_url_with_schemes(raw, &["http://", "https://"])
}

fn sanitize_url_with_schemes(raw: &[u8], allowed_schemes: &[&str]) -> Option<String> {
    let s = core::str::from_utf8(raw).ok()?;
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return None;
    }
    let matched_scheme = allowed_schemes.iter().find(|&&scheme| {
        trimmed
            .get(..scheme.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(scheme))
    })?;
    let rest = trimmed.get(matched_scheme.len()..)?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || !authority.is_ascii() {
        return None;
    }
    Some(trimmed.to_owned())
}

#[must_use]
pub(crate) fn to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0f);
        if let (Some(&c1), Some(&c2)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(c1));
            out.push(char::from(c2));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_bencode::{BencodeValue, encode_value};

    #[test]
    fn creator_decode_limits_scales_past_default_bytes_and_depth() {
        let big_len = DecodeLimits::default().max_bytes.saturating_add(1024);
        let limits = creator_decode_limits(big_len);
        assert!(limits.max_bytes >= big_len);
        assert!(limits.max_tokens >= big_len);
        assert!(limits.max_depth >= MAX_PATH_DEPTH);

        // Construct a valid v1 info dictionary > 32 MiB (`1_700_000` pieces = 34 MB) with `source`.
        let num_pieces = 1_700_000_usize;
        let piece_len = 16_384_u64;
        let total_len = u64::try_from(num_pieces)
            .unwrap_or(0)
            .saturating_mul(piece_len);
        let mut info = BTreeMap::new();
        info.insert(
            b"length".to_vec(),
            BencodeValue::Int(i64::try_from(total_len).unwrap_or(i64::MAX)),
        );
        info.insert(b"name".to_vec(), BencodeValue::from_utf8("huge.bin"));
        info.insert(
            b"piece length".to_vec(),
            BencodeValue::Int(i64::try_from(piece_len).unwrap_or(16_384)),
        );
        info.insert(
            b"pieces".to_vec(),
            BencodeValue::Bytes(vec![0xAA_u8; num_pieces.saturating_mul(20)]),
        );
        info.insert(b"source".to_vec(), BencodeValue::from_utf8("BIGTAG"));

        let mut root = BTreeMap::new();
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        let torrent_bytes = encode_value(&BencodeValue::Dict(root));
        assert!(torrent_bytes.len() > DecodeLimits::default().max_bytes);

        assert!(matches!(
            parse_torrent(&torrent_bytes),
            Err(MetainfoError::Bencode(BencodeError::InputTooLarge { .. }))
        ));
        let meta = match parse_torrent_with_limits(
            &torrent_bytes,
            creator_decode_limits(torrent_bytes.len()),
        ) {
            Ok(m) => m,
            Err(e) => panic!("parse_torrent_with_limits failed: {e}"),
        };
        assert_eq!(meta.source().as_deref(), Some("BIGTAG"));
    }

    #[test]
    fn source_ignores_nested_keys_and_v1_piece_spans_uses_partition_point() {
        // Nested `"source"` inside `files` must not shadow top-level absence or presence.
        let nested_only = b"d5:filesld6:source3:FOOee4:name1:ae";
        assert_eq!(extract_top_level_dict_bytes(nested_only, b"source"), None);

        let nested_and_top = b"d5:filesld6:source3:FOOee4:name1:a6:source3:BARe";
        assert_eq!(
            extract_top_level_dict_bytes(nested_and_top, b"source"),
            Some(b"BAR".as_slice())
        );

        let non_bytes_source = b"d6:sourcei42ee";
        assert_eq!(
            extract_top_level_dict_bytes(non_bytes_source, b"source"),
            None
        );

        // Multi-file layout with zero-length files and spanning boundaries.
        let mut files = Vec::new();
        let mut offset = 0_u64;
        for idx in 0..200_u64 {
            // Insert occasional zero-length files at piece boundaries.
            if idx.rem_euclid(10) == 0 {
                files.push(FileEntry {
                    path: vec![format!("empty_{idx}")],
                    length: 0,
                    offset,
                    is_pad: false,
                    is_executable: false,
                    is_hidden: false,
                    symlink_target: None,
                    pieces_root: None,
                });
            }
            let len = 5_000_u64;
            files.push(FileEntry {
                path: vec![format!("f_{idx}.bin")],
                length: len,
                offset,
                is_pad: idx == 5,
                is_executable: false,
                is_hidden: false,
                symlink_target: None,
                pieces_root: None,
            });
            offset = offset.saturating_add(len);
        }
        let meta = TorrentMetainfo {
            version: TorrentVersion::V1,
            info_hashes: InfoHashSet::V1(InfoHashV1([0x12_u8; 20])),
            name: "spans".to_owned(),
            is_single_file: false,
            piece_length: 16_384,
            total_size: offset,
            is_private: false,
            files,
            v1_piece_hashes: Vec::new(),
            piece_layers: BTreeMap::new(),
            tracker_tiers: Vec::new(),
            web_seeds: Vec::new(),
            http_seeds: Vec::new(),
            comment: None,
            created_by: None,
            creation_date: None,
            raw_info_bytes: nested_and_top.to_vec(),
        };
        assert_eq!(meta.source().as_deref(), Some("BAR"));

        // Piece 0 covers 0..16384 -> files[1] (0..5000), files[2] (5000..10000),
        // files[3] (10000..15000), files[4] (15000..16384)
        let spans0 = meta.v1_piece_spans(0);
        assert_eq!(
            spans0,
            vec![
                PieceSpan::FileSlice {
                    file_index: 1,
                    file_offset: 0,
                    len: 5_000,
                },
                PieceSpan::FileSlice {
                    file_index: 2,
                    file_offset: 0,
                    len: 5_000,
                },
                PieceSpan::FileSlice {
                    file_index: 3,
                    file_offset: 0,
                    len: 5_000,
                },
                PieceSpan::FileSlice {
                    file_index: 4,
                    file_offset: 0,
                    len: 1_384,
                },
            ]
        );
        // Piece covering the pad file (index 6 in vec, idx=5 at offset 25000..30000 -> piece 1: 16384..32768)
        let spans1 = meta.v1_piece_spans(1);
        assert!(
            spans1
                .iter()
                .any(|s| matches!(s, PieceSpan::VirtualZeroPad { len: 5_000 }))
        );
        // Out-of-bounds piece returns empty.
        assert!(meta.v1_piece_spans(1_000_000).is_empty());
    }
}
