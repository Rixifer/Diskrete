//! $O(1)$ multi-index torrent registry (`TorrentId`, v1, v2, truncated v2, MSE `req2`).

use std::collections::HashMap;

use bt_metainfo::{InfoHashSet, InfoHashV1, InfoHashV2, TorrentId};
use bt_wire::mse_req2_hash;

use crate::CoreError;

/// Deterministically maps a [`TorrentId`] to one of `shard_count` swarm shards in $O(1)$.
#[must_use]
pub fn shard_for_torrent(id: TorrentId, shard_count: usize) -> usize {
    let count = shard_count.max(1);
    let mixed = id.0.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let folded = mixed ^ (mixed >> 32);
    let idx_u64 = folded.checked_rem(count as u64).unwrap_or(0);
    usize::try_from(idx_u64).unwrap_or(0)
}

/// Metadata stored in [`TorrentIndex`] for $O(1)$ routing and generation checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TorrentIndexEntry {
    pub id: TorrentId,
    pub generation: u64,
    pub shard_idx: usize,
    pub info_hashes: InfoHashSet,
    pub mse_req2_v1: Option<[u8; 20]>,
    pub mse_req2_v2_trunc: Option<[u8; 20]>,
    pub inbound_accept_enabled: bool,
}

/// Multi-index lookup table supporting $O(1)$ lookup by `TorrentId`, v1 `InfoHashV1`,
/// v2 `InfoHashV2`, truncated v2 `InfoHashV1`, and MSE `SHA1("req2" || SKEY)`.
#[derive(Clone, Debug)]
pub struct TorrentIndex {
    next_generation: u64,
    by_id: HashMap<TorrentId, TorrentIndexEntry>,
    by_v1: HashMap<InfoHashV1, TorrentId>,
    by_v2: HashMap<InfoHashV2, TorrentId>,
    by_v2_trunc: HashMap<InfoHashV1, TorrentId>,
    by_mse_req2: HashMap<[u8; 20], TorrentId>,
}

impl Default for TorrentIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl TorrentIndex {
    /// Creates an empty multi-index table.
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_generation: 1,
            by_id: HashMap::new(),
            by_v1: HashMap::new(),
            by_v2: HashMap::new(),
            by_v2_trunc: HashMap::new(),
            by_mse_req2: HashMap::new(),
        }
    }

    /// Returns the total number of registered torrents.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    /// Returns `true` if no torrents are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    /// Inserts a new torrent into all $O(1)$ hash indexes with inbound handshakes enabled,
    /// rejecting duplicate `TorrentId` or overlapping info-hashes with [`CoreError::DuplicateTorrent`].
    pub fn insert(
        &mut self,
        id: TorrentId,
        info_hashes: InfoHashSet,
        shard_count: usize,
    ) -> Result<TorrentIndexEntry, CoreError> {
        self.insert_with_inbound(id, info_hashes, shard_count, true)
    }

    /// Inserts a new torrent into all $O(1)$ hash indexes with explicit initial inbound
    /// handshake acceptance (`inbound_accept_enabled`), rejecting duplicate `TorrentId` or
    /// overlapping info-hashes with [`CoreError::DuplicateTorrent`].
    pub fn insert_with_inbound(
        &mut self,
        id: TorrentId,
        info_hashes: InfoHashSet,
        shard_count: usize,
        inbound_accept_enabled: bool,
    ) -> Result<TorrentIndexEntry, CoreError> {
        if self.by_id.contains_key(&id) {
            return Err(CoreError::DuplicateTorrent(id));
        }
        if let Some(v1) = info_hashes.v1()
            && let Some(&existing) = self.by_v1.get(&v1).or_else(|| self.by_v2_trunc.get(&v1))
        {
            return Err(CoreError::DuplicateTorrent(existing));
        }
        if let Some(v2) = info_hashes.v2() {
            if let Some(&existing) = self.by_v2.get(&v2) {
                return Err(CoreError::DuplicateTorrent(existing));
            }
            let trunc = v2.truncated_v1();
            if let Some(&existing) = self
                .by_v1
                .get(&trunc)
                .or_else(|| self.by_v2_trunc.get(&trunc))
            {
                return Err(CoreError::DuplicateTorrent(existing));
            }
        }

        let generation = self.next_generation;
        self.next_generation = self.next_generation.saturating_add(1);
        let shard_idx = shard_for_torrent(id, shard_count);
        let mse_req2_v1 = info_hashes.v1().map(|h| mse_req2_hash(&h));
        let mse_req2_v2_trunc = info_hashes.v2().map(|h| mse_req2_hash(&h.truncated_v1()));

        let entry = TorrentIndexEntry {
            id,
            generation,
            shard_idx,
            info_hashes,
            mse_req2_v1,
            mse_req2_v2_trunc,
            inbound_accept_enabled,
        };

        if let Some(v1) = info_hashes.v1() {
            self.by_v1.insert(v1, id);
        }
        if let Some(v2) = info_hashes.v2() {
            self.by_v2.insert(v2, id);
            self.by_v2_trunc.insert(v2.truncated_v1(), id);
        }
        if let Some(req2) = mse_req2_v1 {
            self.by_mse_req2.insert(req2, id);
        }
        if let Some(req2) = mse_req2_v2_trunc {
            self.by_mse_req2.insert(req2, id);
        }
        self.by_id.insert(id, entry.clone());
        Ok(entry)
    }

    /// Removes `id` from all 5 indexes immediately, returning its removed entry if present.
    pub fn remove(&mut self, id: TorrentId) -> Option<TorrentIndexEntry> {
        let entry = self.by_id.remove(&id)?;
        if let Some(v1) = entry.info_hashes.v1() {
            self.by_v1.remove(&v1);
        }
        if let Some(v2) = entry.info_hashes.v2() {
            self.by_v2.remove(&v2);
            self.by_v2_trunc.remove(&v2.truncated_v1());
        }
        if let Some(req2) = entry.mse_req2_v1 {
            self.by_mse_req2.remove(&req2);
        }
        if let Some(req2) = entry.mse_req2_v2_trunc {
            self.by_mse_req2.remove(&req2);
        }
        Some(entry)
    }

    /// Enables or disables inbound handshake / MSE `SKEY` resolution for `id`, returning `true`
    /// if the torrent was present in the index.
    pub fn set_inbound_accept_enabled(&mut self, id: TorrentId, enabled: bool) -> bool {
        if let Some(entry) = self.by_id.get_mut(&id) {
            entry.inbound_accept_enabled = enabled;
            true
        } else {
            false
        }
    }

    /// $O(1)$ lookup by [`TorrentId`].
    #[must_use]
    pub fn get_by_id(&self, id: TorrentId) -> Option<&TorrentIndexEntry> {
        self.by_id.get(&id)
    }

    /// $O(1)$ lookup by v1 [`InfoHashV1`].
    #[must_use]
    pub fn get_by_v1(&self, hash: &InfoHashV1) -> Option<&TorrentIndexEntry> {
        let id = self.by_v1.get(hash)?;
        self.by_id.get(id)
    }

    /// $O(1)$ lookup by BEP 52 v2 [`InfoHashV2`].
    #[must_use]
    pub fn get_by_v2(&self, hash: &InfoHashV2) -> Option<&TorrentIndexEntry> {
        let id = self.by_v2.get(hash)?;
        self.by_id.get(id)
    }

    /// $O(1)$ lookup by 20-byte truncated v2 info-hash.
    #[must_use]
    pub fn get_by_v2_truncated(&self, trunc: &InfoHashV1) -> Option<&TorrentIndexEntry> {
        let id = self.by_v2_trunc.get(trunc)?;
        self.by_id.get(id)
    }

    /// $O(1)$ lookup by either v1 info-hash or truncated v2 info-hash for active torrents
    /// accepting inbound handshakes (paused torrents return `None`).
    #[must_use]
    pub fn get_by_handshake_hash(&self, hash: &InfoHashV1) -> Option<&TorrentIndexEntry> {
        self.get_by_v1(hash)
            .or_else(|| self.get_by_v2_truncated(hash))
            .filter(|entry| entry.inbound_accept_enabled)
    }

    /// $O(1)$ lookup by MSE `SHA1("req2" || SKEY)` hash for active torrents accepting inbound
    /// handshakes (paused torrents return `None`).
    #[must_use]
    pub fn get_by_mse_req2(&self, req2: &[u8; 20]) -> Option<&TorrentIndexEntry> {
        let id = self.by_mse_req2.get(req2)?;
        self.by_id
            .get(id)
            .filter(|entry| entry.inbound_accept_enabled)
    }

    /// $O(1)$ lookup returning the handshake [`InfoHashV1`] (`v1` or truncated `v2`)
    /// matching `req2 = SHA1("req2" || SKEY)` for inbound MSE demuxing on active torrents
    /// (paused torrents return `None`).
    #[must_use]
    pub fn lookup_mse_req2_info_hash(&self, req2: &[u8; 20]) -> Option<InfoHashV1> {
        let id = self.by_mse_req2.get(req2)?;
        let entry = self.by_id.get(id)?;
        if !entry.inbound_accept_enabled {
            return None;
        }
        if entry.mse_req2_v1.as_ref() == Some(req2) {
            return entry.info_hashes.v1();
        }
        if entry.mse_req2_v2_trunc.as_ref() == Some(req2) {
            return entry.info_hashes.v2().map(|v2| v2.truncated_v1());
        }
        None
    }

    /// Collects all 20-byte handshake hashes (`v1` and truncated `v2`) of active torrents
    /// accepting inbound connections for MSE `SKEY` demuxing.
    #[must_use]
    pub fn all_handshake_hashes(&self) -> Vec<InfoHashV1> {
        let active = self
            .by_id
            .values()
            .filter(|entry| entry.inbound_accept_enabled);
        let mut out = Vec::new();
        for entry in active {
            if let Some(v1) = entry.info_hashes.v1() {
                out.push(v1);
            }
            if let Some(v2) = entry.info_hashes.v2() {
                out.push(v2.truncated_v1());
            }
        }
        out
    }

    /// Iterates over all active entries.
    pub fn entries(&self) -> impl Iterator<Item = &TorrentIndexEntry> {
        self.by_id.values()
    }
}

#[cfg(test)]
mod tests {
    use bt_metainfo::{InfoHashSet, InfoHashV1, TorrentId};
    use bt_wire::mse_req2_hash;

    use super::TorrentIndex;

    #[test]
    fn default_starts_generation_at_one_and_mse_req2_filters_paused_torrents() {
        let mut idx = TorrentIndex::default();
        let v1 = InfoHashV1([0x42_u8; 20]);
        let hashes = InfoHashSet::V1(v1);
        let entry = idx
            .insert(TorrentId(1), hashes, 4)
            .unwrap_or_else(|e| panic!("insert failed: {e}"));
        assert_eq!(
            entry.generation, 1,
            "TorrentIndex::default() must start generation at 1"
        );

        let req2 = mse_req2_hash(&v1);
        assert!(idx.get_by_mse_req2(&req2).is_some());

        idx.set_inbound_accept_enabled(TorrentId(1), false);
        assert!(
            idx.get_by_mse_req2(&req2).is_none(),
            "get_by_mse_req2 must ignore torrents with inbound_accept_enabled = false"
        );
    }
}
