//! BEP 6 Fast Extension helpers (`ALLOWED_FAST` canonical `/24` IPv4 mask +
//! bounded coupon-collector loop against CPU DoS).

use std::collections::HashSet;
use std::net::IpAddr;

use bt_metainfo::InfoHashV1;
use sha1::{Digest as _, Sha1};

use crate::blocklist::normalize_ip;

/// Default number of pieces in a peer's `ALLOWED_FAST` set.
pub const DEFAULT_ALLOWED_FAST_SET_SIZE: usize = 10;

/// Maximum SHA-1 iterations in `ALLOWED_FAST` generation to prevent coupon-collector CPU DoS
/// on torrents where `set_size` approaches `num_pieces`.
pub const MAX_ALLOWED_FAST_ITERATIONS: usize = 100;

/// Masks `peer_ip` according to BEP 6 (`::ffff:a.b.c.d` normalized first;
/// canonical `/24` mask `[a, b, c, 0]` for IPv4, `/48` prefix for IPv6).
#[must_use]
pub fn mask_peer_ip_for_allowed_fast(peer_ip: IpAddr) -> Vec<u8> {
    match normalize_ip(peer_ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            vec![o[0], o[1], o[2], 0]
        }
        IpAddr::V6(v6) => {
            let b = v6.octets();
            let mut masked = [0_u8; 16];
            if let (Some(dst), Some(src)) = (masked.get_mut(..6), b.get(..6)) {
                dst.copy_from_slice(src);
            }
            masked.to_vec()
        }
    }
}

/// Computes the canonical deterministic BEP 6 `ALLOWED_FAST` piece set for
/// `(peer_ip, info_hash, num_pieces)` with the default bounded SHA-1 iteration cap
/// (`MAX_ALLOWED_FAST_ITERATIONS = 100`).
#[must_use]
pub fn allowed_fast_set(
    peer_ip: IpAddr,
    info_hash: &InfoHashV1,
    num_pieces: u32,
    set_size: usize,
) -> Vec<u32> {
    allowed_fast_set_with_max_iters(
        peer_ip,
        info_hash,
        num_pieces,
        set_size,
        MAX_ALLOWED_FAST_ITERATIONS,
    )
}

/// Computes the deterministic BEP 6 `ALLOWED_FAST` piece set capped at `max_sha1_iters` rounds.
///
/// Bounding SHA-1 rounds prevents O(N log N) coupon-collector spin when `set_size` is close
/// to `num_pieces` (e.g., `set_size = 49_999` on a `50_000`-piece torrent terminates in <= 100
/// iterations and emits <= 500 pieces < `num_pieces / 80`).
#[must_use]
pub fn allowed_fast_set_with_max_iters(
    peer_ip: IpAddr,
    info_hash: &InfoHashV1,
    num_pieces: u32,
    set_size: usize,
    max_sha1_iters: usize,
) -> Vec<u32> {
    if num_pieces == 0 || set_size == 0 || max_sha1_iters == 0 {
        return Vec::new();
    }
    let num_pieces_usize = usize::try_from(num_pieces).unwrap_or(usize::MAX);
    let target = set_size.min(num_pieces_usize);

    let masked_ip = mask_peer_ip_for_allowed_fast(peer_ip);
    let mut seed = Vec::with_capacity(masked_ip.len().saturating_add(20));
    seed.extend_from_slice(&masked_ip);
    seed.extend_from_slice(&info_hash.0);

    let mut out = Vec::with_capacity(target.min(max_sha1_iters.saturating_mul(5)));
    let mut seen = HashSet::with_capacity(target.min(max_sha1_iters.saturating_mul(5)));
    let mut x = Sha1::digest(&seed);

    for iter in 0..max_sha1_iters {
        if iter > 0 {
            x = Sha1::digest(x);
        }
        for &arr in x.as_chunks::<4>().0 {
            if out.len() >= target {
                return out;
            }
            let y = u32::from_be_bytes(arr);
            let idx = y.checked_rem(num_pieces).unwrap_or(0);
            if seen.insert(idx) {
                out.push(idx);
            }
        }
        if out.len() >= target {
            break;
        }
    }

    out
}

/// Computes the canonical `ALLOWED_FAST` set for `peer_ip` and filters out any pieces
/// the peer already possesses (`peer_has_piece(idx) == true`).
#[must_use]
pub fn allowed_fast_for_peer<F>(
    peer_ip: IpAddr,
    info_hash: &InfoHashV1,
    num_pieces: u32,
    set_size: usize,
    mut peer_has_piece: F,
) -> Vec<u32>
where
    F: FnMut(u32) -> bool,
{
    let canonical = allowed_fast_set(peer_ip, info_hash, num_pieces, set_size);
    canonical
        .into_iter()
        .filter(|&piece| !peer_has_piece(piece))
        .collect()
}
