//! BEP 52 SHA-256 16 KiB Merkle tree verification and computation helpers.

use sha2::{Digest, Sha256};

/// Standard BitTorrent v2 (BEP 52) Merkle leaf block size (16 KiB).
pub const MERKLE_BLOCK_SIZE: usize = 16_384;

/// Computes `SHA-256(data)`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Computes `SHA-256(left || right)` for two 32-byte Merkle nodes.
#[must_use]
pub fn sha256_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Computes the BEP 52 canonical padding hash for an empty subtree of `height`
/// levels above the 16 KiB leaf block layer (`height == 0` yields `[0; 32]`).
#[must_use]
pub fn merkle_zero_hash(height: u32) -> [u8; 32] {
    let mut h = [0_u8; 32];
    let capped = height.min(32);
    for _ in 0..capped {
        h = sha256_pair(&h, &h);
    }
    h
}

/// Computes the binary Merkle root of `nodes` using `O(log N)` stack space,
/// padding trailing slots up to the next power of two with `zero_pad` (and its
/// parent hashes at higher levels).
///
/// Returns `None` if `nodes` is empty.
#[must_use]
pub fn merkle_root_from_nodes(nodes: &[[u8; 32]], zero_pad: [u8; 32]) -> Option<[u8; 32]> {
    let count = nodes.len();
    if count == 0 {
        return None;
    }
    if count == 1 {
        return nodes.first().copied();
    }

    let target_pow2 = count.checked_next_power_of_two()?;
    let target_height = usize::try_from(target_pow2.trailing_zeros()).ok()?;
    if target_height >= 64 {
        return None;
    }

    let mut stack: [Option<[u8; 32]>; 64] = [None; 64];
    for &node in nodes {
        let mut cur = node;
        let mut h: usize = 0;
        while h < 64 {
            let slot = stack.get_mut(h)?;
            match slot.take() {
                None => {
                    *slot = Some(cur);
                    break;
                }
                Some(left) => {
                    cur = sha256_pair(&left, &cur);
                    h = h.saturating_add(1);
                }
            }
        }
    }

    let mut pad_at = [[0_u8; 32]; 64];
    if let Some(first_pad) = pad_at.get_mut(0) {
        *first_pad = zero_pad;
    }
    for idx in 1..=target_height {
        let prev = pad_at
            .get(idx.saturating_sub(1))
            .copied()
            .unwrap_or([0_u8; 32]);
        if let Some(slot) = pad_at.get_mut(idx) {
            *slot = sha256_pair(&prev, &prev);
        }
    }

    let mut carry: Option<[u8; 32]> = None;
    for h in 0..target_height {
        let left_opt = stack.get_mut(h).and_then(Option::take);
        let pad = pad_at.get(h).copied().unwrap_or([0_u8; 32]);
        carry = match (left_opt, carry) {
            (None, None) => None,
            (Some(left), None) => Some(sha256_pair(&left, &pad)),
            (None, Some(c)) => Some(sha256_pair(&c, &pad)),
            (Some(left), Some(right)) => Some(sha256_pair(&left, &right)),
        };
    }

    if let Some(c) = carry {
        return Some(c);
    }
    stack.get(target_height).and_then(|s| *s)
}

/// Computes the BEP 52 `pieces root` from a `"piece layers"` slice for a file whose
/// size exceeds `piece_length` (`blocks_per_piece = piece_length / 16_384`).
#[must_use]
pub fn merkle_root_from_piece_layer(
    piece_hashes: &[[u8; 32]],
    blocks_per_piece: u32,
) -> Option<[u8; 32]> {
    if piece_hashes.is_empty() || !blocks_per_piece.is_power_of_two() || blocks_per_piece == 0 {
        return None;
    }
    let layer_height = blocks_per_piece.trailing_zeros();
    let zero_pad = merkle_zero_hash(layer_height);
    merkle_root_from_nodes(piece_hashes, zero_pad)
}

/// Computes the BEP 52 `pieces root` directly from raw non-empty file bytes.
#[must_use]
pub fn merkle_root_from_file_bytes(data: &[u8]) -> Option<[u8; 32]> {
    if data.is_empty() {
        return None;
    }
    let leaves: Vec<[u8; 32]> = data.chunks(MERKLE_BLOCK_SIZE).map(sha256).collect();
    merkle_root_from_nodes(&leaves, [0_u8; 32])
}

/// Computes the BEP 52 `"piece layers"` hashes for a file larger than `piece_length`.
#[must_use]
pub fn compute_piece_layer(data: &[u8], piece_length: u32) -> Option<Vec<[u8; 32]>> {
    let piece_len_usize = usize::try_from(piece_length).ok()?;
    if piece_len_usize < MERKLE_BLOCK_SIZE
        || !piece_length.is_power_of_two()
        || data.len() <= piece_len_usize
    {
        return None;
    }
    let blocks_per_piece = piece_len_usize.checked_div(MERKLE_BLOCK_SIZE)?;
    let mut out = Vec::new();
    for piece_chunk in data.chunks(piece_len_usize) {
        let mut piece_leaves: Vec<[u8; 32]> =
            piece_chunk.chunks(MERKLE_BLOCK_SIZE).map(sha256).collect();
        piece_leaves.resize(blocks_per_piece, [0_u8; 32]);
        let node = merkle_root_from_nodes(&piece_leaves, [0_u8; 32])?;
        out.push(node);
    }
    Some(out)
}
