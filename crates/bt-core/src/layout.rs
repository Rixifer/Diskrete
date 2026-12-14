//! Conversion from [`TorrentMetainfo`] to [`TorrentStorageLayout`] (v1, v2, hybrid)
//! and cryptographic BEP 52 `HashRequest`/`Hashes` Merkle proof verification.

use std::collections::{BTreeMap, HashMap};

use bt_disk::{
    BLOCK_SIZE, FileLayoutEntry, PieceHashExpectation, TorrentHashMode, TorrentStorageLayout,
};
use bt_metainfo::{
    PieceSpan, TorrentId, TorrentMetainfo, TorrentVersion, merkle_zero_hash, sha256_pair,
};

use crate::CoreError;

/// Per-file BEP 52 Merkle mapping used for dynamic piece-layer & block-hash requests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V2FileMerkleInfo {
    pub pieces_root: [u8; 32],
    pub file_length: u64,
    pub first_global_piece: u32,
    pub num_file_pieces: u32,
}

/// Built storage layout plus auxiliary BEP 47 pad lengths and BEP 52 Merkle metadata.
#[derive(Clone, Debug)]
pub struct BuiltTorrentLayout {
    pub storage: TorrentStorageLayout,
    pub pad_bytes_per_piece: Vec<u32>,
    pub v2_files_by_root: HashMap<[u8; 32], Vec<V2FileMerkleInfo>>,
    pub piece_to_v2_file: HashMap<
        u32,
        (
            [u8; 32],
            u32,  /* file_piece_idx */
            u32,  /* v2_data_len */
            bool, /* single_piece_file */
        ),
    >,
}

impl BuiltTorrentLayout {
    /// Returns all BEP 52 file Merkle descriptors sharing `pieces_root`.
    #[must_use]
    pub fn v2_files_for_root(&self, root: &[u8; 32]) -> &[V2FileMerkleInfo] {
        self.v2_files_by_root.get(root).map_or(&[], Vec::as_slice)
    }
}

/// Converts a validated [`TorrentMetainfo`] into a [`TorrentStorageLayout`] and BEP 47/52
/// metadata for [`bt_disk::BtDiskEngine`] and [`crate::picker::PiecePicker`].
pub fn build_torrent_layout(
    id: TorrentId,
    save_path: &str,
    metainfo: &TorrentMetainfo,
    file_priorities: Option<&[u8]>,
) -> Result<BuiltTorrentLayout, CoreError> {
    build_torrent_layout_with_remaps(id, save_path, metainfo, file_priorities, None)
}

/// Converts a validated [`TorrentMetainfo`] into a [`TorrentStorageLayout`] with optional
/// validated relative path overrides (`file_remaps`) for renamed or moved files.
pub fn build_torrent_layout_with_remaps(
    id: TorrentId,
    save_path: &str,
    metainfo: &TorrentMetainfo,
    file_priorities: Option<&[u8]>,
    file_remaps: Option<&BTreeMap<u32, String>>,
) -> Result<BuiltTorrentLayout, CoreError> {
    let piece_length = metainfo.piece_length;
    let piece_len_u64 = u64::from(piece_length);
    if piece_len_u64 == 0 {
        return Err(CoreError::Disk(bt_disk::DiskError::InvalidOffset));
    }

    let mut v2_files_by_root = HashMap::new();
    let mut piece_to_v2_file = HashMap::new();

    match metainfo.version {
        TorrentVersion::V1 => {
            let mut files = Vec::with_capacity(metainfo.files.len());
            for (idx, f) in metainfo.files.iter().enumerate() {
                let prio = if f.is_pad || f.is_symlink() {
                    0
                } else {
                    file_priorities
                        .and_then(|p| p.get(idx).copied())
                        .unwrap_or(4)
                };
                files.push(FileLayoutEntry {
                    rel_path: resolve_remapped_rel_path(idx, f, file_remaps)?,
                    len: f.length,
                    is_pad: f.is_pad,
                    priority: prio,
                });
            }
            let storage = TorrentStorageLayout::new_v1(
                id,
                save_path,
                piece_length,
                files,
                metainfo.v1_piece_hashes.clone(),
            )?;
            let has_pad_files = metainfo.files.iter().any(|f| f.is_pad);
            let pad_bytes_per_piece = if has_pad_files {
                let num_pieces = metainfo.piece_count();
                let mut pads = vec![0_u32; num_pieces];
                for (p_idx, pad_slot) in pads.iter_mut().enumerate() {
                    if let Ok(p_u32) = u32::try_from(p_idx) {
                        let pad_sum: u64 = metainfo
                            .v1_piece_spans(p_u32)
                            .into_iter()
                            .filter_map(|s| match s {
                                PieceSpan::VirtualZeroPad { len } => Some(len),
                                PieceSpan::FileSlice { .. } => None,
                            })
                            .sum();
                        *pad_slot = u32::try_from(pad_sum).unwrap_or(u32::MAX);
                    }
                }
                pads
            } else {
                Vec::new()
            };
            Ok(BuiltTorrentLayout {
                storage,
                pad_bytes_per_piece,
                v2_files_by_root,
                piece_to_v2_file,
            })
        }
        TorrentVersion::V2 => {
            let mut files = Vec::with_capacity(metainfo.files.len());
            let mut non_empty_real: Vec<(usize, &bt_metainfo::FileEntry)> = Vec::new();
            for (idx, f) in metainfo.files.iter().enumerate() {
                let prio = if f.is_pad || f.is_symlink() {
                    0
                } else {
                    file_priorities
                        .and_then(|p| p.get(idx).copied())
                        .unwrap_or(4)
                };
                files.push(FileLayoutEntry {
                    rel_path: resolve_remapped_rel_path(idx, f, file_remaps)?,
                    len: f.length,
                    is_pad: f.is_pad,
                    priority: prio,
                });
                if !f.is_pad && !f.is_symlink() && f.length > 0 {
                    non_empty_real.push((idx, f));
                }
            }

            let mut expectations = Vec::new();
            let mut pad_bytes_per_piece = Vec::new();
            let mut global_piece = 0_u32;

            for (pos, (_, f)) in non_empty_real.iter().enumerate() {
                let is_last_non_empty = pos.saturating_add(1) == non_empty_real.len();
                let num_file_pieces_u64 = f.length.div_ceil(piece_len_u64);
                let num_file_pieces = u32::try_from(num_file_pieces_u64)
                    .map_err(|_| CoreError::Disk(bt_disk::DiskError::InvalidOffset))?;
                let single_piece_file = f.length <= piece_len_u64;
                let layer_opt = f.pieces_root.and_then(|r| metainfo.piece_layers.get(&r));

                if let Some(root) = f.pieces_root {
                    v2_files_by_root
                        .entry(root)
                        .or_insert_with(Vec::new)
                        .push(V2FileMerkleInfo {
                            pieces_root: root,
                            file_length: f.length,
                            first_global_piece: global_piece,
                            num_file_pieces,
                        });
                }

                for fp in 0..num_file_pieces {
                    let is_last_in_file = fp.saturating_add(1) == num_file_pieces;
                    let rem_u64 = f.length.checked_rem(piece_len_u64).unwrap_or(0);
                    let data_len = if is_last_in_file && rem_u64 != 0 {
                        u32::try_from(rem_u64).unwrap_or(piece_length)
                    } else {
                        piece_length
                    };
                    let v2_piece_root = if single_piece_file {
                        f.pieces_root
                    } else {
                        layer_opt.and_then(|l| l.get(fp as usize)).copied()
                    };
                    if let Some(root) = f.pieces_root {
                        piece_to_v2_file
                            .insert(global_piece, (root, fp, data_len, single_piece_file));
                    }
                    expectations.push(PieceHashExpectation {
                        v1_sha1: None,
                        v2_piece_root,
                        v2_block_hashes: None,
                        v2_data_len: Some(data_len),
                        v2_single_piece_file: single_piece_file,
                    });

                    let pad_len = if is_last_in_file && !is_last_non_empty && rem_u64 != 0 {
                        u32::try_from(piece_len_u64.saturating_sub(rem_u64)).unwrap_or(0)
                    } else {
                        0
                    };
                    pad_bytes_per_piece.push(pad_len);
                    global_piece = global_piece.saturating_add(1);
                }
            }

            let storage =
                TorrentStorageLayout::new_v2(id, save_path, piece_length, files, expectations)?;
            Ok(BuiltTorrentLayout {
                storage,
                pad_bytes_per_piece,
                v2_files_by_root,
                piece_to_v2_file,
            })
        }
        TorrentVersion::Hybrid => {
            let mut files = Vec::with_capacity(metainfo.files.len());
            let mut file_first_piece: HashMap<usize, u32> = HashMap::new();
            for (idx, f) in metainfo.files.iter().enumerate() {
                let prio = if f.is_pad || f.is_symlink() {
                    0
                } else {
                    file_priorities
                        .and_then(|p| p.get(idx).copied())
                        .unwrap_or(4)
                };
                files.push(FileLayoutEntry {
                    rel_path: resolve_remapped_rel_path(idx, f, file_remaps)?,
                    len: f.length,
                    is_pad: f.is_pad,
                    priority: prio,
                });
                if !f.is_pad && !f.is_symlink() && f.length > 0 {
                    let first_p = u32::try_from(f.offset.checked_div(piece_len_u64).unwrap_or(0))
                        .unwrap_or(0);
                    file_first_piece.insert(idx, first_p);
                    if let Some(root) = f.pieces_root {
                        let num_fp = u32::try_from(f.length.div_ceil(piece_len_u64)).unwrap_or(0);
                        v2_files_by_root.entry(root).or_insert_with(Vec::new).push(
                            V2FileMerkleInfo {
                                pieces_root: root,
                                file_length: f.length,
                                first_global_piece: first_p,
                                num_file_pieces: num_fp,
                            },
                        );
                    }
                }
            }

            let has_pad_files = metainfo.files.iter().any(|f| f.is_pad);
            let num_pieces = metainfo.v1_piece_hashes.len();
            let mut expectations = Vec::with_capacity(num_pieces);
            let mut pad_bytes_per_piece = if has_pad_files {
                vec![0_u32; num_pieces]
            } else {
                Vec::new()
            };

            for (p_idx, &v1_sha1) in metainfo.v1_piece_hashes.iter().enumerate() {
                let p_u32 = u32::try_from(p_idx)
                    .map_err(|_| CoreError::Disk(bt_disk::DiskError::InvalidOffset))?;
                let spans = metainfo.v1_piece_spans(p_u32);
                let mut pad_sum = 0_u64;
                let mut owner_file: Option<(usize, u64)> = None;
                for span in spans {
                    match span {
                        PieceSpan::VirtualZeroPad { len } => {
                            pad_sum = pad_sum.saturating_add(len);
                        }
                        PieceSpan::FileSlice {
                            file_index,
                            file_offset,
                            ..
                        } => {
                            if owner_file.is_none() {
                                owner_file = Some((file_index, file_offset));
                            }
                        }
                    }
                }
                if let Some(slot) = pad_bytes_per_piece.get_mut(p_idx) {
                    *slot = u32::try_from(pad_sum).unwrap_or(u32::MAX);
                }

                let piece_total = {
                    let start = u64::from(p_u32).saturating_mul(piece_len_u64);
                    metainfo.total_size.saturating_sub(start).min(piece_len_u64)
                };
                let data_len_u32 =
                    u32::try_from(piece_total.saturating_sub(pad_sum)).unwrap_or(piece_length);

                let (v2_piece_root, single_piece_file) = if let Some((file_idx, file_off)) =
                    owner_file
                    && let Some(f) = metainfo.files.get(file_idx)
                    && let Some(root) = f.pieces_root
                {
                    let single = f.length <= piece_len_u64;
                    let fp = u32::try_from(file_off.checked_div(piece_len_u64).unwrap_or(0))
                        .unwrap_or(0);
                    let p_root = if single {
                        Some(root)
                    } else {
                        metainfo
                            .piece_layers
                            .get(&root)
                            .and_then(|l| l.get(fp as usize))
                            .copied()
                    };
                    piece_to_v2_file.insert(p_u32, (root, fp, data_len_u32, single));
                    (p_root, single)
                } else {
                    (None, false)
                };

                expectations.push(PieceHashExpectation {
                    v1_sha1: Some(v1_sha1),
                    v2_piece_root,
                    v2_block_hashes: None,
                    v2_data_len: Some(data_len_u32),
                    v2_single_piece_file: single_piece_file,
                });
            }

            let storage =
                TorrentStorageLayout::new_hybrid(id, save_path, piece_length, files, expectations)?;
            Ok(BuiltTorrentLayout {
                storage,
                pad_bytes_per_piece,
                v2_files_by_root,
                piece_to_v2_file,
            })
        }
    }
}

/// Returns the BEP 52 Merkle `base_layer` height for `piece_length` (`log2(piece_length / 16384)`).
fn resolve_remapped_rel_path(
    idx: usize,
    file: &bt_metainfo::FileEntry,
    file_remaps: Option<&BTreeMap<u32, String>>,
) -> Result<String, CoreError> {
    if !file.is_pad
        && !file.is_symlink()
        && let Ok(idx_u32) = u32::try_from(idx)
        && let Some(raw_remap) = file_remaps.and_then(|m| m.get(&idx_u32))
    {
        let clean = bt_state::sanitize_resume_remap_path(raw_remap)?;
        return Ok(clean);
    }
    Ok(file.rel_path())
}

#[must_use]
pub fn piece_layer_level(piece_length: u32) -> u8 {
    let blk = u32::try_from(BLOCK_SIZE).unwrap_or(16_384);
    let blocks = piece_length.checked_div(blk).unwrap_or(1).max(1);
    u8::try_from(blocks.trailing_zeros()).unwrap_or(0)
}

/// Cryptographically verifies a BEP 52 `Hashes` response (`hashes[0..length]` data nodes plus
/// `hashes[length..]` sibling proof uncles) against the expected `pieces_root` of a file of
/// `file_length` bytes.
///
/// Returns the verified slice of `length` hashes at `base_layer` starting at `index`.
pub fn verify_bep52_hashes_proof<'a>(
    expected_pieces_root: &[u8; 32],
    file_length: u64,
    base_layer: u8,
    index: u32,
    length: u32,
    proof_layers: u8,
    hashes: &'a [[u8; 32]],
) -> Result<&'a [[u8; 32]], String> {
    if file_length == 0 || length == 0 {
        return Err("empty file or zero hash length".to_owned());
    }
    let len_usize = usize::try_from(length).map_err(|_| "length overflow".to_owned())?;
    let data_nodes = hashes
        .get(..len_usize)
        .ok_or_else(|| "hashes shorter than requested length".to_owned())?;
    let uncles = hashes.get(len_usize..).unwrap_or(&[]);

    let leaf_blocks = file_length.div_ceil(u64::try_from(BLOCK_SIZE).unwrap_or(16_384));
    let tree_leaves_pow2 = leaf_blocks.max(1).next_power_of_two();
    let tree_height = u8::try_from(tree_leaves_pow2.trailing_zeros()).unwrap_or(0);
    if base_layer > tree_height {
        return Err("base_layer exceeds file Merkle tree height".to_owned());
    }

    let nodes_at_base_pow2 = tree_leaves_pow2 >> u32::from(base_layer);
    let idx_u64 = u64::from(index);
    if idx_u64 >= nodes_at_base_pow2 {
        return Err("hash index out of bounds at base_layer".to_owned());
    }

    let span_pow2 = (len_usize as u64).next_power_of_two();
    if span_pow2 > nodes_at_base_pow2 {
        return Err("BEP 52 hash length exceeds Merkle layer width".to_owned());
    }
    let span_height = u8::try_from(span_pow2.trailing_zeros()).unwrap_or(0);
    if !idx_u64.is_multiple_of(span_pow2) {
        return Err("BEP 52 hash index must be aligned to span power of two".to_owned());
    }

    // Reduce `data_nodes` up by `span_height`, padding trailing slots with `merkle_zero_hash(base_layer)`.
    let zero_at_base = merkle_zero_hash(u32::from(base_layer));
    let mut layer = Vec::with_capacity(usize::try_from(span_pow2).unwrap_or(len_usize));
    layer.extend_from_slice(data_nodes);
    layer.resize(
        usize::try_from(span_pow2).unwrap_or(len_usize),
        zero_at_base,
    );

    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len() / 2);
        for [left, right] in layer.as_chunks::<2>().0 {
            next.push(sha256_pair(left, right));
        }
        layer = next;
    }

    let mut cur_hash = layer
        .first()
        .copied()
        .ok_or_else(|| "empty reduction".to_owned())?;
    let mut cur_layer = base_layer.saturating_add(span_height);
    let mut cur_idx = idx_u64 >> u32::from(span_height);

    // Walk sibling proofs up to `tree_height`.
    let needed_steps = tree_height.saturating_sub(cur_layer);
    if usize::from(proof_layers) > usize::from(needed_steps)
        || uncles.len() != usize::from(proof_layers)
    {
        return Err("BEP 52 Merkle proof_layers does not match uncle count".to_owned());
    }

    let mut uncle_iter = uncles.iter();
    while cur_layer < tree_height {
        let sibling = if let Some(&u) = uncle_iter.next() {
            u
        } else if (cur_idx & 1) == 0 {
            // Right sibling beyond real file data can be zero-pad if no uncle supplied.
            let real_nodes_at_layer = leaf_blocks.div_ceil(1_u64 << u32::from(cur_layer));
            let sibling_idx = cur_idx.saturating_add(1);
            if sibling_idx >= real_nodes_at_layer {
                merkle_zero_hash(u32::from(cur_layer))
            } else {
                return Err("missing Merkle proof uncle for populated subtree".to_owned());
            }
        } else {
            return Err("missing Merkle proof left uncle".to_owned());
        };

        cur_hash = if (cur_idx & 1) == 0 {
            sha256_pair(&cur_hash, &sibling)
        } else {
            sha256_pair(&sibling, &cur_hash)
        };
        cur_idx >>= 1;
        cur_layer = cur_layer.saturating_add(1);
    }
    if uncle_iter.next().is_some() {
        return Err("unexpected trailing BEP 52 Merkle proof uncles".to_owned());
    }

    if &cur_hash != expected_pieces_root {
        return Err("BEP 52 Merkle proof root mismatch".to_owned());
    }

    Ok(data_nodes)
}

/// Computes `TorrentHashMode` directly from [`TorrentVersion`].
#[must_use]
pub const fn hash_mode_for_version(v: TorrentVersion) -> TorrentHashMode {
    match v {
        TorrentVersion::V1 => TorrentHashMode::V1,
        TorrentVersion::V2 => TorrentHashMode::V2,
        TorrentVersion::Hybrid => TorrentHashMode::Hybrid,
    }
}

/// BEP 52 Merkle hash query coordinates (`base_layer`, `index`, `length`, `proof_layers`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bep52HashQuery {
    pub base_layer: u8,
    pub index: u32,
    pub length: u32,
    pub proof_layers: u8,
}

/// Maximum BEP 52 Merkle hash request length (`512` nodes per BEP 52).
pub const MAX_BEP52_HASH_REQUEST_LEN: u32 = 512;

/// Validates BEP 52 `HashRequest` coordinates against a file's Merkle tree geometry
/// before allocating any buffers so malformed inputs cannot trigger OOM.
pub fn validate_bep52_hash_request(
    file_length: u64,
    piece_length: u32,
    query: Bep52HashQuery,
) -> Result<(), &'static str> {
    if file_length == 0 || piece_length == 0 {
        return Err("empty file or zero piece length");
    }
    let blk_u64 = u64::try_from(BLOCK_SIZE).unwrap_or(16_384);
    let leaf_blocks = file_length.div_ceil(blk_u64).max(1);
    let tree_pow2 = leaf_blocks.next_power_of_two();
    let tree_height =
        u8::try_from(tree_pow2.trailing_zeros()).map_err(|_| "tree height overflow")?;
    let piece_lvl = piece_layer_level(piece_length);

    if query.base_layer > piece_lvl || query.base_layer > tree_height {
        return Err("base_layer exceeds Merkle tree height or piece layer level");
    }

    let nodes_at_layer = tree_pow2 >> u32::from(query.base_layer);
    if nodes_at_layer == 1 {
        if query.length != 1 {
            return Err("length must be 1 when nodes_at_layer is 1");
        }
    } else if !query.length.is_power_of_two()
        || query.length < 2
        || query.length > MAX_BEP52_HASH_REQUEST_LEN
    {
        return Err("length must be power of two in 2..=512");
    }

    if !u64::from(query.index).is_multiple_of(u64::from(query.length)) {
        return Err("index must be a multiple of length");
    }

    let req_end = u64::from(query.index)
        .checked_add(u64::from(query.length))
        .ok_or("index + length overflows u64")?;
    if req_end > nodes_at_layer {
        return Err("index + length exceeds nodes_at_layer");
    }

    let span_h = u8::try_from(query.length.trailing_zeros()).map_err(|_| "span height overflow")?;
    let max_proof = tree_height.saturating_sub(query.base_layer.saturating_add(span_h));
    if query.proof_layers > max_proof {
        return Err("proof_layers exceeds remaining Merkle tree height");
    }

    Ok(())
}

/// Returns the range of global torrent pieces covered by a validated BEP 52 hash query,
/// or `None` if the request violates BEP 52 bounds or spans unsupported sub-piece layers.
#[must_use]
pub fn bep52_query_covered_pieces(
    file: &V2FileMerkleInfo,
    piece_length: u32,
    block_size: u32,
    query: Bep52HashQuery,
) -> Option<std::ops::Range<u32>> {
    validate_bep52_hash_request(file.file_length, piece_length, query).ok()?;
    let piece_lvl = piece_layer_level(piece_length);
    if query.base_layer == piece_lvl {
        if query.index >= file.num_file_pieces {
            return None;
        }
        let fp_end = query
            .index
            .saturating_add(query.length)
            .min(file.num_file_pieces);
        let start = file.first_global_piece.saturating_add(query.index);
        let end = file.first_global_piece.saturating_add(fp_end);
        Some(start..end)
    } else if query.base_layer == 0 {
        let blk = block_size.max(1);
        let blocks_per_piece = piece_length.checked_div(blk).unwrap_or(1).max(1);
        let fp_idx = query.index.checked_div(blocks_per_piece).unwrap_or(0);
        if fp_idx >= file.num_file_pieces {
            return None;
        }
        let piece_end_blk =
            u64::from(fp_idx.saturating_add(1)).saturating_mul(u64::from(blocks_per_piece));
        let query_end_blk = u64::from(query.index).checked_add(u64::from(query.length))?;
        if query_end_blk > piece_end_blk {
            return None;
        }
        let gp = file.first_global_piece.saturating_add(fp_idx);
        Some(gp..gp.saturating_add(1))
    } else {
        None
    }
}

/// Returns `true` when a block-layer proof still has uncle hashes to take from the piece layer.
const fn cur_tree_needs_piece_layer(
    piece_lvl: u8,
    tree_height: u8,
    steps_emitted: u8,
    proof_layers: u8,
) -> bool {
    piece_lvl < tree_height && steps_emitted < proof_layers
}

/// Builds the BEP 52 `Hashes` vector (`data_nodes || sibling_uncles`) from a piece's 16 KiB
/// block leaf hashes (when `base_layer == 0`) or from `piece_layer_hashes` (when
/// `base_layer == piece_layer_level(piece_length)`).
pub fn build_bep52_hashes_proof(
    file_length: u64,
    piece_length: u32,
    piece_layer_hashes: &[[u8; 32]],
    piece_leaf_blocks: Option<(u32 /* file_piece_idx */, &[[u8; 32]])>,
    query: Bep52HashQuery,
) -> Option<Vec<[u8; 32]>> {
    validate_bep52_hash_request(file_length, piece_length, query).ok()?;
    let Bep52HashQuery {
        base_layer,
        index,
        length,
        proof_layers,
    } = query;
    let blk_u64 = u64::try_from(BLOCK_SIZE).unwrap_or(16_384);
    let leaf_blocks = file_length.div_ceil(blk_u64).max(1);
    let tree_pow2 = leaf_blocks.next_power_of_two();
    let tree_height = u8::try_from(tree_pow2.trailing_zeros()).ok()?;
    let piece_lvl = piece_layer_level(piece_length);
    let len_usize = usize::try_from(length).ok()?;
    if length == 0 || !u64::from(index).is_multiple_of((len_usize as u64).next_power_of_two()) {
        return None;
    }

    let blocks_per_piece = u64::from(piece_length)
        .checked_div(blk_u64)
        .unwrap_or(1)
        .max(1);
    // The piece layer may only be padded with Merkle zero hashes *beyond* the file's real pieces
    // (BEP 52 pads the layer to a power of two). A layer that is missing or shorter than the
    // file's piece count would otherwise have real nodes replaced by zero hashes, producing a
    // fabricated `Hashes` reply that fails the requester's proof check. Refuse instead so the
    // caller answers `HashReject`.
    let num_file_pieces = file_length.div_ceil(u64::from(piece_length)).max(1);
    let layer_complete =
        u64::try_from(piece_layer_hashes.len()).is_ok_and(|have| have >= num_file_pieces);

    if base_layer == 0 && (piece_lvl > 0 || piece_leaf_blocks.is_some()) {
        let (fp_idx, leaves) = piece_leaf_blocks?;
        let start_global = u64::from(fp_idx).saturating_mul(blocks_per_piece);
        if u64::from(index) < start_global
            || u64::from(index).saturating_add(u64::from(length))
                > start_global.saturating_add(blocks_per_piece)
        {
            return None;
        }
        let local_start = usize::try_from(u64::from(index).saturating_sub(start_global)).ok()?;
        let mut out = Vec::with_capacity(len_usize.saturating_add(usize::from(proof_layers)));
        let mut padded_leaves = leaves.to_vec();
        padded_leaves.resize(usize::try_from(blocks_per_piece).ok()?, [0_u8; 32]);
        let node_slice = padded_leaves.get(local_start..local_start.saturating_add(len_usize))?;
        out.extend_from_slice(node_slice);

        // Reduce leaf nodes up to `target_sub_lvl`, and if `target_sub_lvl < min(piece_lvl, tree_height)`
        // also emit intra-piece sibling uncles up to `min(piece_lvl, tree_height)`.
        let mut cur_layer = padded_leaves;
        let mut lvl = 0_u8;
        let span_pow2 = (len_usize as u64).next_power_of_two();
        let target_sub_lvl = u8::try_from(span_pow2.trailing_zeros()).unwrap_or(0);
        let max_intra_lvl = piece_lvl.min(tree_height);
        let mut intra_idx = usize::try_from(index)
            .ok()?
            .saturating_sub(usize::try_from(start_global).ok()?);
        let mut steps = 0_u8;
        while cur_layer.len() > 1 && lvl < max_intra_lvl {
            if lvl >= target_sub_lvl && steps < proof_layers {
                let sib_idx = intra_idx ^ 1;
                let sib = cur_layer
                    .get(sib_idx)
                    .copied()
                    .unwrap_or_else(|| merkle_zero_hash(u32::from(lvl)));
                out.push(sib);
                steps = steps.saturating_add(1);
            }
            let mut next = Vec::with_capacity(cur_layer.len() / 2);
            for [l, r] in cur_layer.as_chunks::<2>().0 {
                next.push(sha256_pair(l, r));
            }
            cur_layer = next;
            intra_idx >>= 1;
            lvl = lvl.saturating_add(1);
        }

        // Now walk up from `piece_lvl` (using `piece_layer_hashes`) up to `tree_height`!
        if cur_tree_needs_piece_layer(piece_lvl, tree_height, steps, proof_layers)
            && !layer_complete
        {
            return None;
        }
        let piece_tree_width = piece_layer_hashes.len().max(1).next_power_of_two();
        let mut lvl_nodes: Vec<[u8; 32]> = piece_layer_hashes.to_vec();
        lvl_nodes.resize(piece_tree_width, merkle_zero_hash(u32::from(piece_lvl)));

        let mut cur_idx = usize::try_from(fp_idx).ok()?;
        let mut cur_tree_lvl = piece_lvl;
        while cur_tree_lvl < tree_height && steps < proof_layers {
            let sib_idx = cur_idx ^ 1;
            let sib = lvl_nodes
                .get(sib_idx)
                .copied()
                .unwrap_or_else(|| merkle_zero_hash(u32::from(cur_tree_lvl)));
            out.push(sib);

            if lvl_nodes.len() <= 1 {
                break;
            }
            let mut next = Vec::with_capacity(lvl_nodes.len() / 2);
            for [l, r] in lvl_nodes.as_chunks::<2>().0 {
                next.push(sha256_pair(l, r));
            }
            lvl_nodes = next;
            cur_idx >>= 1;
            cur_tree_lvl = cur_tree_lvl.saturating_add(1);
            steps = steps.saturating_add(1);
        }
        return Some(out);
    }

    if base_layer == piece_lvl {
        if !layer_complete {
            return None;
        }
        let start = usize::try_from(index).ok()?;
        let end = start.checked_add(len_usize)?;
        let zero_p = merkle_zero_hash(u32::from(piece_lvl));
        let mut out = Vec::with_capacity(len_usize.saturating_add(usize::from(proof_layers)));
        for i in start..end {
            out.push(piece_layer_hashes.get(i).copied().unwrap_or(zero_p));
        }

        let span_pow2 = (len_usize as u64).next_power_of_two();
        let span_h = u8::try_from(span_pow2.trailing_zeros()).unwrap_or(0);
        let piece_tree_width = piece_layer_hashes.len().max(1).next_power_of_two();
        let mut lvl_nodes = piece_layer_hashes.to_vec();
        lvl_nodes.resize(piece_tree_width, zero_p);
        let mut cur_idx = start;
        let mut cur_tree_lvl = piece_lvl;
        for _ in 0..span_h {
            if lvl_nodes.len() <= 1 {
                break;
            }
            let mut next = Vec::with_capacity(lvl_nodes.len() / 2);
            for [l, r] in lvl_nodes.as_chunks::<2>().0 {
                next.push(sha256_pair(l, r));
            }
            lvl_nodes = next;
            cur_idx >>= 1;
            cur_tree_lvl = cur_tree_lvl.saturating_add(1);
        }

        let mut steps = 0_u8;
        while cur_tree_lvl < tree_height && steps < proof_layers {
            let sib_idx = cur_idx ^ 1;
            let sib = lvl_nodes
                .get(sib_idx)
                .copied()
                .unwrap_or_else(|| merkle_zero_hash(u32::from(cur_tree_lvl)));
            out.push(sib);
            if lvl_nodes.len() <= 1 {
                break;
            }
            let mut next = Vec::with_capacity(lvl_nodes.len() / 2);
            for [l, r] in lvl_nodes.as_chunks::<2>().0 {
                next.push(sha256_pair(l, r));
            }
            lvl_nodes = next;
            cur_idx >>= 1;
            cur_tree_lvl = cur_tree_lvl.saturating_add(1);
            steps = steps.saturating_add(1);
        }
        return Some(out);
    }

    None
}

/// Default byte window at the start and end of every media/container file
/// whose covering pieces are prioritized ahead of rarest-first (`256 KiB`).
pub const DEFAULT_CONTAINER_HEADER_BYTES: u64 = 256 * 1024;

/// Computes deduplicated, sorted piece indices covering the leading and trailing
/// `header_bytes` container boundaries (clamped with `.max(span.start_offset)`)
/// of every wanted, non-pad, non-empty file in `storage`.
#[must_use]
pub fn compute_container_header_pieces(
    storage: &TorrentStorageLayout,
    header_bytes: u64,
) -> Vec<u32> {
    if header_bytes == 0 || storage.piece_length == 0 || storage.num_pieces() == 0 {
        return Vec::new();
    }
    let piece_len = u64::from(storage.piece_length);
    let max_piece = storage.num_pieces().saturating_sub(1);
    let mut pieces = std::collections::BTreeSet::new();

    for span in storage.non_empty_spans() {
        if span.is_pad || span.priority == 0 || span.end_offset <= span.start_offset {
            continue;
        }
        let head_start = span.start_offset;
        let head_end_incl = head_start
            .saturating_add(header_bytes)
            .min(span.end_offset)
            .saturating_sub(1)
            .max(head_start);
        let head_first_p = head_start
            .checked_div(piece_len)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(max_piece)
            .min(max_piece);
        let head_last_p = head_end_incl
            .checked_div(piece_len)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(max_piece)
            .min(max_piece)
            .max(head_first_p);
        for p in head_first_p..=head_last_p {
            pieces.insert(p);
        }

        let tail_start = span
            .end_offset
            .saturating_sub(header_bytes)
            .max(span.start_offset);
        let tail_end_incl = span.end_offset.saturating_sub(1).max(tail_start);
        let tail_first_p = tail_start
            .checked_div(piece_len)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(max_piece)
            .min(max_piece)
            .max(head_first_p);
        let tail_last_p = tail_end_incl
            .checked_div(piece_len)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(max_piece)
            .min(max_piece)
            .max(tail_first_p);
        for p in tail_first_p..=tail_last_p {
            pieces.insert(p);
        }
    }

    pieces.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use bt_disk::BLOCK_SIZE;
    use bt_metainfo::{merkle_zero_hash, sha256_pair};
    use sha2::{Digest as _, Sha256};

    use super::verify_bep52_hashes_proof;

    #[test]
    fn verify_bep52_hashes_proof_rejects_oversized_span_trailing_uncles_and_proof_layer_mismatch() {
        // 2-block file (32 KiB) -> tree_leaves_pow2 = 2, tree_height = 1.
        let file_len = u64::try_from(BLOCK_SIZE.saturating_mul(2)).unwrap_or(32_768);
        let h0: [u8; 32] = Sha256::digest([0x11_u8; 16_384]).into();
        let h1: [u8; 32] = Sha256::digest([0x22_u8; 16_384]).into();
        let root = sha256_pair(&h0, &h1);

        // Valid baseline: length=2, proof_layers=0.
        assert_eq!(
            verify_bep52_hashes_proof(&root, file_len, 0, 0, 2, 0, &[h0, h1]),
            Ok(&[h0, h1][..])
        );

        // 1) span_pow2 > nodes_at_base_pow2 when index == 0 must be rejected.
        let z0 = merkle_zero_hash(0);
        let oversized = [h0, h1, z0, z0];
        assert!(verify_bep52_hashes_proof(&root, file_len, 0, 0, 4, 0, &oversized).is_err());

        // 2) Trailing unused uncle with proof_layers=0 must be rejected.
        let with_trailing = [h0, h1, z0];
        assert!(verify_bep52_hashes_proof(&root, file_len, 0, 0, 2, 0, &with_trailing).is_err());

        // 3) proof_layers != uncles.len() (or exceeding needed_steps) must be rejected.
        assert!(verify_bep52_hashes_proof(&root, file_len, 0, 0, 1, 0, &[h0, h1]).is_err());
        assert!(verify_bep52_hashes_proof(&root, file_len, 0, 0, 2, 1, &with_trailing).is_err());
        assert!(verify_bep52_hashes_proof(&root, file_len, 0, 0, 1, 1, &[h0]).is_err());
    }
}
