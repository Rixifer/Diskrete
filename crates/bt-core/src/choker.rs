//! Download choking (`FixedSlots`, `RateBased`), seed choking (`RoundRobin`,
//! `FastestUpload`, `AntiLeech`), 30 s optimistic unchoke rotation, anti-snubbing,
//! and BEP 16 super-seeding.

use std::collections::{HashMap, HashSet};

/// Download choking algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DownloadChokeAlgorithm {
    /// Fixed number of unchoke slots (regular tit-for-tat + 1 optimistic slot).
    FixedSlots,
    /// Dynamically scales unchoke slots based on upload rate budget.
    RateBased {
        target_upload_bps: u64,
        min_slots: usize,
        max_slots: usize,
    },
}

/// Seed choking algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedChokeAlgorithm {
    RoundRobin,
    FastestUpload,
    AntiLeech,
}

/// Choker timing and slot configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChokeConfig {
    pub download_algorithm: DownloadChokeAlgorithm,
    pub seed_algorithm: SeedChokeAlgorithm,
    pub unchoke_slots: usize,
    pub unchoke_interval_ms: u64,
    pub optimistic_interval_ms: u64,
    pub snub_timeout_ms: u64,
    pub rate_slot_threshold_bps: u64,
}

impl Default for ChokeConfig {
    fn default() -> Self {
        Self {
            download_algorithm: DownloadChokeAlgorithm::FixedSlots,
            seed_algorithm: SeedChokeAlgorithm::FastestUpload,
            unchoke_slots: 8,
            unchoke_interval_ms: 15_000,
            optimistic_interval_ms: 30_000,
            snub_timeout_ms: 60_000,
            rate_slot_threshold_bps: 16 * 1024,
        }
    }
}

/// Per-peer metrics snapshot passed into [`ChokeEngine::evaluate`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PeerChokeInput {
    pub peer_id: u64,
    pub am_choking: bool,
    pub peer_interested: bool,
    pub download_rate_bps: u64,
    pub upload_rate_bps: u64,
    pub last_block_received_ms: Option<u64>,
    pub has_pending_request_since_ms: Option<u64>,
    pub peer_progress: f64,
    pub is_seed: bool,
}

impl PeerChokeInput {
    /// Returns `true` if the peer has stalled past `snub_timeout_ms` on an active request.
    #[must_use]
    pub fn is_snubbed(&self, now_ms: u64, snub_timeout_ms: u64) -> bool {
        let Some(req_since) = self.has_pending_request_since_ms else {
            return false;
        };
        if now_ms.saturating_sub(req_since) < snub_timeout_ms {
            return false;
        }
        match self.last_block_received_ms {
            Some(last_rx) => now_ms.saturating_sub(last_rx) >= snub_timeout_ms,
            None => true,
        }
    }
}

/// Decision emitted by [`ChokeEngine::evaluate`] for one peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChokeDecision {
    pub peer_id: u64,
    pub am_choking: bool,
}

/// Deterministic tit-for-tat / seed / optimistic choker state machine.
#[derive(Clone, Debug)]
pub struct ChokeEngine {
    config: ChokeConfig,
    last_unchoke_ms: Option<u64>,
    last_optimistic_ms: Option<u64>,
    optimistic_peer: Option<u64>,
    round_robin_cursor: usize,
}

impl ChokeEngine {
    /// Creates a new `ChokeEngine` with `config`.
    #[must_use]
    pub const fn new(config: ChokeConfig) -> Self {
        Self {
            config,
            last_unchoke_ms: None,
            last_optimistic_ms: None,
            optimistic_peer: None,
            round_robin_cursor: 0,
        }
    }

    /// Returns a reference to active configuration.
    #[must_use]
    pub const fn config(&self) -> &ChokeConfig {
        &self.config
    }

    /// Returns the currently chosen optimistic unchoke peer ID, if any.
    #[must_use]
    pub const fn optimistic_peer(&self) -> Option<u64> {
        self.optimistic_peer
    }

    /// Evaluates choke/unchoke transitions at monotonic timestamp `now_ms`.
    ///
    /// Returns only peers whose `am_choking` state changed.
    pub fn evaluate(
        &mut self,
        peers: &[PeerChokeInput],
        is_seeding: bool,
        now_ms: u64,
    ) -> Vec<ChokeDecision> {
        let should_sweep = self
            .last_unchoke_ms
            .is_none_or(|prev| now_ms.saturating_sub(prev) >= self.config.unchoke_interval_ms);
        if !should_sweep {
            return Vec::new();
        }
        self.last_unchoke_ms = Some(now_ms);

        let interested: Vec<&PeerChokeInput> = peers
            .iter()
            .filter(|p| p.peer_interested && !(is_seeding && p.is_seed))
            .collect();

        let total_slots = self.effective_slot_count(&interested, is_seeding);
        let regular_slots = if total_slots > 1 {
            total_slots.saturating_sub(1)
        } else {
            total_slots
        };

        let mut ranked = interested.clone();
        if is_seeding {
            self.sort_seed_candidates(&mut ranked);
        } else {
            let snub_timeout = self.config.snub_timeout_ms;
            ranked.sort_by(|a, b| {
                let a_snub = a.is_snubbed(now_ms, snub_timeout);
                let b_snub = b.is_snubbed(now_ms, snub_timeout);
                a_snub
                    .cmp(&b_snub)
                    .then_with(|| b.download_rate_bps.cmp(&a.download_rate_bps))
                    .then_with(|| b.upload_rate_bps.cmp(&a.upload_rate_bps))
                    .then_with(|| a.peer_id.cmp(&b.peer_id))
            });
        }

        let mut unchoke_set: HashSet<u64> = ranked
            .iter()
            .take(regular_slots)
            .map(|p| p.peer_id)
            .collect();

        // Rotate optimistic unchoke every `optimistic_interval_ms` (default 30s) when downloading,
        // or fill remaining slot if `total_slots > regular_slots`.
        if total_slots > regular_slots {
            let rotate_opt = self.last_optimistic_ms.is_none_or(|prev| {
                now_ms.saturating_sub(prev) >= self.config.optimistic_interval_ms
            }) || self.optimistic_peer.is_none_or(|opt| {
                !interested.iter().any(|p| p.peer_id == opt) || unchoke_set.contains(&opt)
            });

            if rotate_opt {
                self.last_optimistic_ms = Some(now_ms);
                let mut pool: Vec<u64> = interested
                    .iter()
                    .map(|p| p.peer_id)
                    .filter(|id| !unchoke_set.contains(id))
                    .collect();
                pool.sort_unstable();
                if pool.is_empty() {
                    self.optimistic_peer = None;
                } else {
                    let idx = self.round_robin_cursor.checked_rem(pool.len()).unwrap_or(0);
                    self.round_robin_cursor = self.round_robin_cursor.saturating_add(1);
                    self.optimistic_peer = pool.get(idx).copied();
                }
            }
            if let Some(opt_id) = self.optimistic_peer {
                unchoke_set.insert(opt_id);
            }
        }

        let mut changes = Vec::new();
        for peer in peers {
            let want_choke = !unchoke_set.contains(&peer.peer_id);
            if peer.am_choking != want_choke {
                changes.push(ChokeDecision {
                    peer_id: peer.peer_id,
                    am_choking: want_choke,
                });
            }
        }
        changes
    }

    fn effective_slot_count(&self, interested: &[&PeerChokeInput], is_seeding: bool) -> usize {
        if is_seeding {
            return self.config.unchoke_slots.max(1);
        }
        match self.config.download_algorithm {
            DownloadChokeAlgorithm::FixedSlots => self.config.unchoke_slots.max(1),
            DownloadChokeAlgorithm::RateBased {
                target_upload_bps,
                min_slots,
                max_slots,
            } => {
                let min_s = min_slots.max(1);
                let max_s = max_slots.max(min_s);
                let thresh = self.config.rate_slot_threshold_bps.max(1024);
                let active_upload_sum: u64 = interested
                    .iter()
                    .filter(|p| !p.am_choking)
                    .map(|p| p.upload_rate_bps)
                    .sum();
                let budget_slots =
                    usize::try_from(target_upload_bps.checked_div(thresh).unwrap_or(1))
                        .unwrap_or(max_s);
                let dynamic = if active_upload_sum >= target_upload_bps {
                    budget_slots
                } else {
                    budget_slots.saturating_add(1)
                };
                dynamic.clamp(min_s, max_s)
            }
        }
    }

    fn sort_seed_candidates(&mut self, ranked: &mut [&PeerChokeInput]) {
        match self.config.seed_algorithm {
            SeedChokeAlgorithm::FastestUpload => {
                ranked.sort_by(|a, b| {
                    b.upload_rate_bps
                        .cmp(&a.upload_rate_bps)
                        .then_with(|| a.peer_id.cmp(&b.peer_id))
                });
            }
            SeedChokeAlgorithm::RoundRobin => {
                ranked.sort_by_key(|p| p.peer_id);
                if !ranked.is_empty() {
                    let rot = self
                        .round_robin_cursor
                        .checked_rem(ranked.len())
                        .unwrap_or(0);
                    ranked.rotate_left(rot);
                    self.round_robin_cursor = self.round_robin_cursor.saturating_add(1);
                }
            }
            SeedChokeAlgorithm::AntiLeech => {
                ranked.sort_by(|a, b| {
                    let score_a = anti_leech_score(a);
                    let score_b = anti_leech_score(b);
                    score_b
                        .total_cmp(&score_a)
                        .then_with(|| a.peer_id.cmp(&b.peer_id))
                });
            }
        }
    }
}

fn anti_leech_score(peer: &PeerChokeInput) -> f64 {
    let progress = if peer.peer_progress.is_finite() {
        peer.peer_progress
    } else {
        0.0
    };
    let clamped = progress.clamp(0.0, 1.0);
    let completion_bonus = (1.0 - clamped) * 1000.0;
    let rate = peer.upload_rate_bps as f64;
    let penalty = if clamped < 0.05 && peer.upload_rate_bps == 0 {
        -500.0
    } else {
        0.0
    };
    rate + completion_bonus + penalty
}

/// BEP 16 Super-Seeding state machine.
///
/// Sends `HAVE_NONE` on connection and reveals **one** rare piece per peer, refusing to
/// reveal a second piece to that peer until a *different* peer in the swarm announces
/// possessing the first piece.
#[derive(Clone, Debug)]
pub struct SuperSeedState {
    num_pieces: u32,
    /// `peer_id -> piece` currently leased/revealed to that peer.
    peer_offered_piece: HashMap<u64, u32>,
    /// `piece -> set of peer_ids` known to possess `piece` (via `HAVE`/`BITFIELD`).
    piece_holders: HashMap<u32, HashSet<u64>>,
    /// Pieces that have never been offered yet or have fewest holders.
    next_piece_cursor: u32,
}

impl SuperSeedState {
    /// Creates a new BEP 16 super-seed tracker for `num_pieces` pieces.
    #[must_use]
    pub fn new(num_pieces: u32) -> Self {
        Self {
            num_pieces,
            peer_offered_piece: HashMap::new(),
            piece_holders: HashMap::new(),
            next_piece_cursor: 0,
        }
    }

    /// Records initial peer bitfield knowledge (called on `Bitfield` / `HaveAll` / `HaveNone`).
    pub fn on_peer_bitfield(&mut self, peer_id: u64, has_piece: impl Fn(u32) -> bool) {
        for p in 0..self.num_pieces {
            if has_piece(p) {
                self.piece_holders.entry(p).or_default().insert(peer_id);
            }
        }
    }

    /// Cleans up state when a peer disconnects.
    pub fn on_peer_disconnected(&mut self, peer_id: u64) {
        self.peer_offered_piece.remove(&peer_id);
        self.piece_holders.retain(|_, holders| {
            holders.remove(&peer_id);
            !holders.is_empty()
        });
    }

    /// Assigns an initial rare piece to reveal to `peer_id`, if any eligible piece exists.
    pub fn assign_initial_piece(
        &mut self,
        peer_id: u64,
        peer_has_piece: impl Fn(u32) -> bool,
    ) -> Option<u32> {
        if self.peer_offered_piece.contains_key(&peer_id) {
            return None;
        }
        self.pick_and_assign_rare_piece(peer_id, peer_has_piece)
    }

    /// Records `HAVE(piece)` from `announcing_peer_id`, returning `Vec<(target_peer_id, next_piece)>`
    /// for any peer whose leased super-seed piece was just proven redistributed to another peer!
    pub fn on_peer_have(
        &mut self,
        announcing_peer_id: u64,
        piece: u32,
        peer_has_fn: &dyn Fn(u64, u32) -> bool,
    ) -> Vec<(u64, u32)> {
        if piece >= self.num_pieces {
            return Vec::new();
        }
        self.piece_holders
            .entry(piece)
            .or_default()
            .insert(announcing_peer_id);

        // Find any OTHER peer whose currently assigned piece is `piece`.
        let satisfied_peers: Vec<u64> = self
            .peer_offered_piece
            .iter()
            .filter_map(|(&owner_peer, &assigned)| {
                if assigned == piece && owner_peer != announcing_peer_id {
                    Some(owner_peer)
                } else {
                    None
                }
            })
            .collect();

        let mut reveals = Vec::new();
        for owner_peer in satisfied_peers {
            self.peer_offered_piece.remove(&owner_peer);
            if let Some(next_piece) =
                self.pick_and_assign_rare_piece(owner_peer, |p| peer_has_fn(owner_peer, p))
            {
                reveals.push((owner_peer, next_piece));
            }
        }
        reveals
    }

    /// Returns the piece currently leased to `peer_id`, if any.
    #[must_use]
    pub fn offered_piece_for(&self, peer_id: u64) -> Option<u32> {
        self.peer_offered_piece.get(&peer_id).copied()
    }

    fn pick_and_assign_rare_piece(
        &mut self,
        peer_id: u64,
        peer_has_piece: impl Fn(u32) -> bool,
    ) -> Option<u32> {
        if self.num_pieces == 0 {
            return None;
        }
        let assigned_counts = {
            let mut map: HashMap<u32, usize> = HashMap::new();
            for &p in self.peer_offered_piece.values() {
                let entry = map.entry(p).or_insert(0);
                *entry = entry.saturating_add(1);
            }
            map
        };

        let mut best: Option<(usize, usize, u32)> = None; // (holders_count, active_leases, piece)
        for offset in 0..self.num_pieces {
            let p = self
                .next_piece_cursor
                .saturating_add(offset)
                .checked_rem(self.num_pieces)
                .unwrap_or(0);
            if peer_has_piece(p) {
                continue;
            }
            let holders = self.piece_holders.get(&p).map_or(0, HashSet::len);
            let leases = assigned_counts.get(&p).copied().unwrap_or(0);
            if best.is_none_or(|(bh, bl, _)| (holders, leases) < (bh, bl)) {
                best = Some((holders, leases, p));
                if holders == 0 && leases == 0 {
                    break;
                }
            }
        }

        if let Some((_, _, chosen)) = best {
            self.peer_offered_piece.insert(peer_id, chosen);
            self.next_piece_cursor = chosen
                .saturating_add(1)
                .checked_rem(self.num_pieces)
                .unwrap_or(0);
            Some(chosen)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{PeerChokeInput, SuperSeedState, anti_leech_score};

    #[test]
    fn anti_leech_handles_non_finite_progress_and_super_seed_prunes_empty_sets() {
        let nan_peer = PeerChokeInput {
            peer_id: 1,
            am_choking: true,
            peer_interested: true,
            download_rate_bps: 0,
            upload_rate_bps: 0,
            last_block_received_ms: None,
            has_pending_request_since_ms: None,
            peer_progress: f64::NAN,
            is_seed: false,
        };
        let score = anti_leech_score(&nan_peer);
        assert!(score.is_finite());
        assert!((score - 500.0).abs() < f64::EPSILON);

        let inf_peer = PeerChokeInput {
            peer_progress: f64::INFINITY,
            ..nan_peer
        };
        assert!((anti_leech_score(&inf_peer) - 500.0).abs() < f64::EPSILON);

        let mut ss = SuperSeedState::new(4);
        ss.on_peer_bitfield(10, |p| p == 0 || p == 1);
        ss.on_peer_bitfield(11, |p| p == 1);
        ss.on_peer_disconnected(10);
        assert!(
            !ss.piece_holders.contains_key(&0),
            "empty holder set for piece 0 must be pruned"
        );
        assert_eq!(
            ss.piece_holders.get(&1).map(std::collections::HashSet::len),
            Some(1)
        );
    }
}
