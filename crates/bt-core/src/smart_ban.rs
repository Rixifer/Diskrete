//! Multi-entry `SmallVec` Smart Ban, Parole isolation, and BEP 52 Merkle
//! one-strike block-level poisoner forensics.

use std::collections::{HashMap, HashSet, VecDeque};

use sha2::{Digest, Sha256};
use smallvec::SmallVec;

/// Default maximum number of `(piece, block)` Smart Ban entries retained per torrent.
pub const DEFAULT_MAX_SMART_BAN_BLOCKS: usize = 16_384;

/// Computes the 32-byte SHA-256 fingerprint of a downloaded block payload for Smart Ban.
#[must_use]
pub fn smart_ban_block_digest(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

type BlockAttributionMap = HashMap<(u32, u32), SmallVec<[(u64, [u8; 32]); 4]>>;

/// Multi-entry per-block forensic attribution table (`SmallVec<[(peer_id, sha256); 4]>`),
/// preventing `libtorrent`-style single-entry overwrites when multiple peers serve the
/// same block across retries.
#[derive(Clone, Debug)]
pub struct SmartBan {
    max_entries: usize,
    entries: BlockAttributionMap,
    fifo_order: VecDeque<(u32, u32)>,
    parole_peers: HashSet<u64>,
    banned_peers: HashSet<u64>,
    trust_scores: HashMap<u64, i32>,
}

impl Default for SmartBan {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_SMART_BAN_BLOCKS)
    }
}

impl SmartBan {
    /// Creates a new bounded `SmartBan` tracker.
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(64),
            entries: HashMap::new(),
            fifo_order: VecDeque::new(),
            parole_peers: HashSet::new(),
            banned_peers: HashSet::new(),
            trust_scores: HashMap::new(),
        }
    }

    /// Returns `true` if `peer_id` is currently placed on Parole (solo-piece isolation).
    #[must_use]
    pub fn is_on_parole(&self, peer_id: u64) -> bool {
        self.parole_peers.contains(&peer_id)
    }

    /// Returns `true` if `peer_id` has been permanently banned by Smart Ban or BEP 52 Merkle check.
    #[must_use]
    pub fn is_banned(&self, peer_id: u64) -> bool {
        self.banned_peers.contains(&peer_id)
    }

    /// Returns the set of all banned peer IDs.
    #[must_use]
    pub fn banned_peers(&self) -> &HashSet<u64> {
        &self.banned_peers
    }

    /// Immediately bans `peer_id` (used for one-strike BEP 52 v2 Merkle block corruption).
    pub fn ban_peer(&mut self, peer_id: u64) {
        self.parole_peers.remove(&peer_id);
        self.banned_peers.insert(peer_id);
    }

    /// Records a BEP 52 v2 block-level Merkle corruption, immediately 1-strike banning
    /// every contributor to `bad_blocks`.
    pub fn record_v2_corrupt_blocks(
        &mut self,
        contributors: impl IntoIterator<Item = u64>,
    ) -> Vec<u64> {
        let mut newly_banned = Vec::new();
        for peer_id in contributors {
            if self.banned_peers.insert(peer_id) {
                newly_banned.push(peer_id);
            }
            self.parole_peers.remove(&peer_id);
        }
        newly_banned
    }

    /// Records all `(block_idx, peer_id, block_sha256)` entries from a piece that failed
    /// v1 SHA-1 verification, placing contributors on Parole (or banning if a solo parole
    /// contributor failed again).
    ///
    /// Returns any peers that must be banned immediately (e.g., solo parole offender).
    pub fn record_failed_v1_piece(
        &mut self,
        piece: u32,
        blocks: &[(u32, u64, [u8; 32])],
    ) -> Vec<u64> {
        let mut unique_peers: SmallVec<[u64; 8]> = SmallVec::new();
        for &(block_idx, peer_id, digest) in blocks {
            if !unique_peers.contains(&peer_id) {
                unique_peers.push(peer_id);
            }
            self.insert_block_attribution(piece, block_idx, peer_id, digest);
        }

        let mut banned_now = Vec::new();
        if unique_peers.len() == 1
            && let Some(&sole_peer) = unique_peers.first()
        {
            // Single contributor to a failed piece: if already on parole (or sole source), ban!
            if self.parole_peers.contains(&sole_peer) || !blocks.is_empty() {
                let score = self.trust_scores.entry(sole_peer).or_insert(0);
                *score = score.saturating_sub(2);
                if self.parole_peers.contains(&sole_peer) || *score <= -4 {
                    self.ban_peer(sole_peer);
                    banned_now.push(sole_peer);
                    return banned_now;
                }
            }
        }

        for &peer_id in &unique_peers {
            if !self.banned_peers.contains(&peer_id) {
                self.parole_peers.insert(peer_id);
                let score = self.trust_scores.entry(peer_id).or_insert(0);
                *score = score.saturating_sub(1);
            }
        }
        banned_now
    }

    /// Verifies previously failed block digests for `piece` against ground-truth `true_block_hashes`
    /// once `piece` passes verification, convicting and banning every peer that supplied a mismatched
    /// block digest and exonerating honest peers.
    pub fn on_v1_piece_passed(
        &mut self,
        piece: u32,
        true_block_hashes: &[[u8; 32]],
        passing_contributors: &[u64],
    ) -> Vec<u64> {
        let exonerating_sole_parole = passing_contributors.len() == 1
            && passing_contributors
                .first()
                .is_some_and(|sole| self.parole_peers.contains(sole));
        if self.entries.is_empty() && !exonerating_sole_parole {
            return Vec::new();
        }
        let mut convicted = Vec::new();
        for (idx, true_hash) in true_block_hashes.iter().enumerate() {
            let Ok(block_idx) = u32::try_from(idx) else {
                continue;
            };
            if let Some(records) = self.entries.remove(&(piece, block_idx)) {
                for (peer_id, bad_hash) in records {
                    if &bad_hash != true_hash && self.banned_peers.insert(peer_id) {
                        self.parole_peers.remove(&peer_id);
                        convicted.push(peer_id);
                    }
                }
            }
        }
        self.fifo_order.retain(|&(p, _)| p != piece);

        // Exonerate sole/honest parole contributors on clean pass.
        if passing_contributors.len() == 1
            && let Some(&sole) = passing_contributors.first()
            && !self.banned_peers.contains(&sole)
        {
            self.parole_peers.remove(&sole);
            let score = self.trust_scores.entry(sole).or_insert(0);
            *score = score.saturating_add(1).min(8);
        }

        convicted.sort_unstable();
        convicted.dedup();
        convicted
    }

    /// Removes a peer's temporary parole/score state if evicted, keeping `banned_peers` intact.
    pub fn forget_peer_ephemeral(&mut self, peer_id: u64) {
        self.parole_peers.remove(&peer_id);
        self.trust_scores.remove(&peer_id);
    }

    /// Number of distinct `(piece, block)` keys currently stored in Smart Ban.
    #[must_use]
    pub fn tracked_block_count(&self) -> usize {
        self.entries.len()
    }

    fn insert_block_attribution(
        &mut self,
        piece: u32,
        block_idx: u32,
        peer_id: u64,
        digest: [u8; 32],
    ) {
        let key = (piece, block_idx);
        if !self.entries.contains_key(&key) {
            while self.entries.len() >= self.max_entries {
                let Some(evict_key) = self.fifo_order.pop_front() else {
                    break;
                };
                self.entries.remove(&evict_key);
            }
            self.fifo_order.push_back(key);
        }
        let vec = self.entries.entry(key).or_default();
        if let Some(existing) = vec.iter_mut().find(|(p, _)| *p == peer_id) {
            existing.1 = digest;
        } else if vec.len() < 16 {
            vec.push((peer_id, digest));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SmartBan;

    #[test]
    fn on_v1_piece_passed_early_returns_when_clean_and_forgets_ephemeral_peers() {
        let mut sb = SmartBan::default();
        let digest = [0x11_u8; 32];
        assert!(sb.on_v1_piece_passed(0, &[digest], &[100]).is_empty());
        assert!(!sb.is_on_parole(100));
        assert!(sb.trust_scores.is_empty());

        // Put peer 200 on parole via a multi-contributor failed piece, then exonerate it cleanly.
        let _ = sb.record_failed_v1_piece(1, &[(0, 200, [0x22_u8; 32]), (1, 201, [0x33_u8; 32])]);
        assert!(sb.is_on_parole(200));
        let convicted = sb.on_v1_piece_passed(1, &[[0x22_u8; 32], [0x44_u8; 32]], &[200]);
        assert_eq!(convicted, vec![201]);
        assert!(sb.is_banned(201));
        assert!(!sb.is_on_parole(200));
        assert_eq!(sb.trust_scores.get(&200).copied(), Some(0));

        // Disconnecting/evicting clears ephemeral parole/trust_scores while keeping banned_peers.
        sb.forget_peer_ephemeral(200);
        sb.forget_peer_ephemeral(201);
        assert!(sb.trust_scores.is_empty());
        assert!(sb.is_banned(201));
    }
}
