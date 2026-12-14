//! Kademlia K-bucket routing table (`K = 8`), LRU/replacement cache eviction,
//! bogon filtering, BEP 42 enforcement, and `/24`/`/64` Sybil prefix diversity.

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, SocketAddr};

use bt_wire::{is_bogon_or_local_ip, normalize_ip};

use crate::bep42::{VoterSubnet, verify_bep42_node_id};
use crate::{DhtError, DhtNodeId};

/// Standard Kademlia K-bucket capacity (`K = 8`).
pub const KBUCKET_SIZE: usize = 8;
/// Number of 160-bit XOR-distance buckets.
pub const NUM_BUCKETS: usize = 160;
/// Questionable threshold (`15 minutes = 900_000 ms`).
pub const NODE_QUESTIONABLE_MS: u64 = 900_000;
/// Maximum consecutive failed queries before marking node `Bad`.
pub const MAX_CONSECUTIVE_FAILS: u32 = 3;

/// Health classification of a K-bucket contact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeStatus {
    Good,
    Questionable,
    Bad,
}

/// Entry stored inside a Kademlia routing bucket or replacement cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoutingContact {
    pub id: DhtNodeId,
    pub addr: SocketAddr,
    pub last_seen_ms: u64,
    pub last_queried_ms: u64,
    pub failed_queries: u32,
    pub status: NodeStatus,
}

/// Outcome of attempting to insert or refresh a node in [`RoutingTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InsertOutcome {
    Inserted,
    Updated,
    CachedReplacement {
        ping_candidate: Option<(DhtNodeId, SocketAddr)>,
    },
    IgnoredDuplicateSubnet,
}

#[derive(Clone, Debug, Default)]
struct KBucket {
    nodes: VecDeque<RoutingContact>,
    replacements: VecDeque<RoutingContact>,
}

/// 160-bucket Kademlia routing table enforcing `K = 8`, bogon filtering, BEP 42 checks,
/// and anti-Sybil prefix diversity.
#[derive(Clone, Debug)]
pub struct RoutingTable {
    local_id: DhtNodeId,
    enforce_bep42: bool,
    allow_bogon_contacts: bool,
    max_per_subnet_per_bucket: usize,
    buckets: Vec<KBucket>,
}

impl RoutingTable {
    /// Creates a new routing table anchored at `local_id`.
    #[must_use]
    pub fn new(local_id: DhtNodeId, enforce_bep42: bool, allow_bogon_contacts: bool) -> Self {
        Self {
            local_id,
            enforce_bep42,
            allow_bogon_contacts,
            max_per_subnet_per_bucket: 1,
            buckets: vec![KBucket::default(); NUM_BUCKETS],
        }
    }

    /// Updates `local_id` (e.g., when BEP 42 consensus external IP rotates) and re-buckets contacts.
    pub fn set_local_id(&mut self, new_id: DhtNodeId) {
        if self.local_id == new_id {
            return;
        }
        let mut all_contacts = Vec::new();
        for bucket in &mut self.buckets {
            all_contacts.extend(bucket.nodes.drain(..));
            all_contacts.extend(bucket.replacements.drain(..));
        }
        self.local_id = new_id;
        for c in all_contacts {
            let _ = self.insert_contact(c.id, c.addr, c.last_seen_ms, false);
        }
    }

    /// Clears all live nodes and replacement caches across every bucket and binds to `new_local_id`.
    pub fn reset(&mut self, new_local_id: DhtNodeId) {
        for bucket in &mut self.buckets {
            bucket.nodes.clear();
            bucket.replacements.clear();
        }
        self.local_id = new_local_id;
    }

    /// Returns total live nodes across all 160 K-buckets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buckets.iter().map(|b| b.nodes.len()).sum()
    }

    /// Returns `true` if no nodes are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns total replacement-cache entries across all buckets.
    #[must_use]
    pub fn replacement_len(&self) -> usize {
        self.buckets.iter().map(|b| b.replacements.len()).sum()
    }

    /// Inserts or refreshes a contact in the routing table, validating `port != 0`,
    /// RFC 6890 bogon rejection, BEP 42 node ID verification, and `/24`/`/64` diversity.
    pub fn insert_contact(
        &mut self,
        id: DhtNodeId,
        addr: SocketAddr,
        now_ms: u64,
        verified_reply: bool,
    ) -> Result<InsertOutcome, DhtError> {
        if id == self.local_id {
            return Err(DhtError::InvalidPacket);
        }
        if addr.port() == 0 {
            return Err(DhtError::InvalidPacket);
        }
        let norm_ip = normalize_ip(addr.ip());
        if !self.allow_bogon_contacts && is_bogon_or_local_ip(norm_ip) {
            return Err(DhtError::InvalidPacket);
        }
        let norm_addr = SocketAddr::new(norm_ip, addr.port());
        if self.enforce_bep42 {
            verify_bep42_node_id(id, norm_ip)?;
        }

        let Some(bucket_idx) = distance_bucket_index(self.local_id, id) else {
            return Err(DhtError::InvalidPacket);
        };
        let Some(bucket) = self.buckets.get_mut(bucket_idx) else {
            return Err(DhtError::InvalidPacket);
        };

        // Only refresh an existing contact on exact `(id, norm_addr)` match, and never let
        // unverified packets refresh a `NodeStatus::Good` contact or hijack a partial match.
        if let Some(pos) = bucket
            .nodes
            .iter()
            .position(|n| n.id == id && n.addr == norm_addr)
        {
            if !verified_reply
                && bucket
                    .nodes
                    .get(pos)
                    .is_some_and(|n| n.status == NodeStatus::Good)
            {
                return Ok(InsertOutcome::Updated);
            }
            if let Some(mut existing) = bucket.nodes.remove(pos) {
                existing.last_seen_ms = now_ms;
                if verified_reply {
                    existing.failed_queries = 0;
                    existing.status = NodeStatus::Good;
                }
                bucket.nodes.push_back(existing);
                return Ok(InsertOutcome::Updated);
            }
        }

        if let Some(conflict_pos) = bucket
            .nodes
            .iter()
            .position(|n| n.id == id || n.addr == norm_addr)
        {
            let is_good_or_unverified = !verified_reply
                || bucket
                    .nodes
                    .get(conflict_pos)
                    .is_some_and(|n| n.status == NodeStatus::Good);
            if is_good_or_unverified {
                return Err(DhtError::InvalidPacket);
            }
            bucket.nodes.remove(conflict_pos);
        }

        // Anti-Sybil `/24` (IPv4) / `/64` (IPv6) prefix cap per bucket.
        let subnet = VoterSubnet::from_ip(norm_ip);
        let same_subnet_count = bucket
            .nodes
            .iter()
            .filter(|n| VoterSubnet::from_ip(n.addr.ip()) == subnet)
            .count();
        if same_subnet_count >= self.max_per_subnet_per_bucket {
            return Ok(InsertOutcome::IgnoredDuplicateSubnet);
        }

        let contact = RoutingContact {
            id,
            addr: norm_addr,
            last_seen_ms: now_ms,
            last_queried_ms: 0,
            failed_queries: 0,
            status: if verified_reply {
                NodeStatus::Good
            } else {
                NodeStatus::Questionable
            },
        };

        if bucket.nodes.len() < KBUCKET_SIZE {
            bucket.nodes.push_back(contact);
            return Ok(InsertOutcome::Inserted);
        }

        // Evict any `Bad` node immediately.
        refresh_bucket_statuses(bucket, now_ms);
        if let Some(bad_pos) = bucket
            .nodes
            .iter()
            .position(|n| n.status == NodeStatus::Bad)
        {
            bucket.nodes.remove(bad_pos);
            bucket.nodes.push_back(contact);
            return Ok(InsertOutcome::Inserted);
        }

        // Otherwise store in bounded replacement cache and return LRU questionable head to ping.
        bucket
            .replacements
            .retain(|r| r.id != id && r.addr != contact.addr);
        while bucket.replacements.len() >= KBUCKET_SIZE {
            bucket.replacements.pop_front();
        }
        bucket.replacements.push_back(contact);

        let ping_candidate = bucket
            .nodes
            .front()
            .filter(|n| n.status != NodeStatus::Good)
            .map(|n| (n.id, n.addr));
        Ok(InsertOutcome::CachedReplacement { ping_candidate })
    }

    /// Marks a node query timeout (`failed_queries += 1`) and promotes from replacement cache if `Bad`.
    pub fn mark_query_failed(&mut self, id: DhtNodeId, addr: SocketAddr, now_ms: u64) {
        let Some(bucket_idx) = distance_bucket_index(self.local_id, id) else {
            return;
        };
        let Some(bucket) = self.buckets.get_mut(bucket_idx) else {
            return;
        };
        if let Some(pos) = bucket
            .nodes
            .iter()
            .position(|n| n.id == id && n.addr == addr)
        {
            let became_bad = if let Some(node) = bucket.nodes.get_mut(pos) {
                node.failed_queries = node.failed_queries.saturating_add(1);
                if node.failed_queries >= MAX_CONSECUTIVE_FAILS {
                    node.status = NodeStatus::Bad;
                    true
                } else {
                    node.status = NodeStatus::Questionable;
                    false
                }
            } else {
                false
            };

            if became_bad {
                bucket.nodes.remove(pos);
                while let Some(mut replacement) = bucket.replacements.pop_back() {
                    let rep_subnet = VoterSubnet::from_ip(replacement.addr.ip());
                    let same_subnet = bucket
                        .nodes
                        .iter()
                        .filter(|n| VoterSubnet::from_ip(n.addr.ip()) == rep_subnet)
                        .count();
                    let conflict = bucket
                        .nodes
                        .iter()
                        .any(|n| n.id == replacement.id || n.addr == replacement.addr);
                    if !conflict && same_subnet < self.max_per_subnet_per_bucket {
                        replacement.last_seen_ms = now_ms;
                        bucket.nodes.push_back(replacement);
                        break;
                    }
                }
            }
        }
    }

    /// Returns up to `k` closest non-`Bad` nodes to `target` filtered by address family (`v4`/`v6`).
    #[must_use]
    pub fn closest_nodes(
        &self,
        target: &[u8; 20],
        k: usize,
        want_v4: bool,
        want_v6: bool,
    ) -> Vec<RoutingContact> {
        if k == 0 || (!want_v4 && !want_v6) {
            return Vec::new();
        }
        let d = xor_distance(&self.local_id.0, target);
        let mut collected: Vec<(RoutingContact, [u8; 20])> = Vec::with_capacity(k.min(64));

        // Pass 1: buckets where bit(local ^ target, bit_pos) == 1, ordered from MSB to LSB.
        for (byte_idx, &byte_val) in d.iter().enumerate() {
            if byte_val == 0 {
                continue;
            }
            for bit_in_byte in 0_usize..8 {
                let shift = 7_usize.saturating_sub(bit_in_byte);
                if ((byte_val >> shift) & 1) != 0 {
                    let bit_pos = byte_idx.saturating_mul(8).saturating_add(bit_in_byte);
                    let bucket_idx = 159_usize.saturating_sub(bit_pos);
                    if let Some(bucket) = self.buckets.get(bucket_idx) {
                        collect_bucket_candidates(bucket, target, want_v4, want_v6, &mut collected);
                        if collected.len() >= k {
                            collected.sort_by_key(|a| a.1);
                            collected.truncate(k);
                            return collected.into_iter().map(|(c, _)| c).collect();
                        }
                    }
                }
            }
        }

        // Pass 2: buckets where bit(local ^ target, bit_pos) == 0, ordered from LSB to MSB.
        for (byte_idx, &byte_val) in d.iter().enumerate().rev() {
            if byte_val == u8::MAX {
                continue;
            }
            for bit_in_byte in (0_usize..8).rev() {
                let shift = 7_usize.saturating_sub(bit_in_byte);
                if ((byte_val >> shift) & 1) == 0 {
                    let bit_pos = byte_idx.saturating_mul(8).saturating_add(bit_in_byte);
                    let bucket_idx = 159_usize.saturating_sub(bit_pos);
                    if let Some(bucket) = self.buckets.get(bucket_idx) {
                        collect_bucket_candidates(bucket, target, want_v4, want_v6, &mut collected);
                        if collected.len() >= k {
                            collected.sort_by_key(|a| a.1);
                            collected.truncate(k);
                            return collected.into_iter().map(|(c, _)| c).collect();
                        }
                    }
                }
            }
        }

        collected.sort_by_key(|a| a.1);
        collected.truncate(k);
        collected.into_iter().map(|(c, _)| c).collect()
    }

    /// Returns all nodes currently stored (for tick refresh checks).
    #[must_use]
    pub fn all_nodes(&self) -> Vec<RoutingContact> {
        let mut out = Vec::with_capacity(self.len());
        for b in &self.buckets {
            out.extend(b.nodes.iter().copied());
        }
        out
    }

    /// Returns nodes filtered by subnet count (helper verifying Sybil diversity in tests).
    #[must_use]
    pub fn subnet_counts(&self) -> BTreeMap<VoterSubnet, usize> {
        let mut counts = BTreeMap::new();
        for b in &self.buckets {
            for c in &b.nodes {
                let entry = counts
                    .entry(VoterSubnet::from_ip(c.addr.ip()))
                    .or_insert(0_usize);
                *entry = (*entry).saturating_add(1);
            }
        }
        counts
    }
}

fn collect_bucket_candidates(
    bucket: &KBucket,
    target: &[u8; 20],
    want_v4: bool,
    want_v6: bool,
    out: &mut Vec<(RoutingContact, [u8; 20])>,
) {
    for &c in &bucket.nodes {
        if c.status == NodeStatus::Bad {
            continue;
        }
        let is_v6 = matches!(c.addr.ip(), IpAddr::V6(_));
        if (is_v6 && !want_v6) || (!is_v6 && !want_v4) {
            continue;
        }
        out.push((c, xor_distance(&c.id.0, target)));
    }
}

fn refresh_bucket_statuses(bucket: &mut KBucket, now_ms: u64) {
    for node in &mut bucket.nodes {
        if node.status == NodeStatus::Good
            && now_ms.saturating_sub(node.last_seen_ms) >= NODE_QUESTIONABLE_MS
        {
            node.status = NodeStatus::Questionable;
        }
    }
}

/// Computes the bucket index (`0..160`) of `remote` relative to `local` (highest differing bit,
/// where `159` is closest and `0` is farthest, or `None` when `local == remote`).
#[must_use]
pub fn distance_bucket_index(local: DhtNodeId, remote: DhtNodeId) -> Option<usize> {
    let dist = xor_distance(&local.0, &remote.0);
    for (byte_idx, &b) in dist.iter().enumerate() {
        if b != 0 {
            let leading = b.leading_zeros() as usize;
            let bit_pos = byte_idx.saturating_mul(8).saturating_add(leading);
            return Some(159_usize.saturating_sub(bit_pos));
        }
    }
    None
}

/// Computes 160-bit XOR distance `a ^ b`.
#[must_use]
pub fn xor_distance(a: &[u8; 20], b: &[u8; 20]) -> [u8; 20] {
    let mut out = [0_u8; 20];
    for (dst, (&x, &y)) in out.iter_mut().zip(a.iter().zip(b.iter())) {
        *dst = x ^ y;
    }
    out
}

#[cfg(test)]
mod sec_tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn node_in_bucket_zero(local: DhtNodeId, tag: u8) -> DhtNodeId {
        let mut raw = local.0;
        if let Some(b0) = raw.first_mut() {
            *b0 ^= 0x80;
        }
        if let Some(b19) = raw.get_mut(19) {
            *b19 = tag;
        }
        DhtNodeId(raw)
    }

    #[test]
    fn unverified_contact_cannot_hijack_or_refresh_good_node() {
        let local = DhtNodeId([0x00_u8; 20]);
        let mut rt = RoutingTable::new(local, false, false);
        let good_id = node_in_bucket_zero(local, 1);
        let good_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 10, 10)), 6881);
        assert_eq!(
            rt.insert_contact(good_id, good_addr, 1_000, true),
            Ok(InsertOutcome::Inserted)
        );

        // Unverified packet with same ID from attacker IP must fail instead of hijacking `good_id`.
        let attacker_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 20, 99)), 6881);
        assert!(
            rt.insert_contact(good_id, attacker_addr, 2_000, false)
                .is_err()
        );

        // Unverified packet from same IP claiming a different ID must fail too.
        let spoof_id = node_in_bucket_zero(local, 2);
        assert!(
            rt.insert_contact(spoof_id, good_addr, 3_000, false)
                .is_err()
        );

        // Unverified exact match must NOT refresh a `NodeStatus::Good` contact's `last_seen_ms`.
        assert_eq!(
            rt.insert_contact(good_id, good_addr, 4_000, false),
            Ok(InsertOutcome::Updated)
        );
        let nodes = rt.all_nodes();
        let kept = nodes.first().unwrap_or_else(|| panic!("missing good node"));
        assert_eq!(kept.id, good_id);
        assert_eq!(kept.addr, good_addr);
        assert_eq!(kept.last_seen_ms, 1_000);
    }

    #[test]
    fn replacement_promotion_enforces_subnet_cap() {
        let local = DhtNodeId([0x00_u8; 20]);
        let mut rt = RoutingTable::new(local, false, false);

        // Fill bucket 159 with 8 nodes across 8 distinct `/24` subnets.
        for i in 1_u8..=8 {
            let id = node_in_bucket_zero(local, i);
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, i, 1)), 6881);
            assert_eq!(
                rt.insert_contact(id, addr, 100, true),
                Ok(InsertOutcome::Inserted)
            );
        }

        // Insert candidate `rep_same_subnet` from a fresh `/24` (`198.51.20.1`) -> goes to replacements.
        let rep_id = node_in_bucket_zero(local, 20);
        let rep_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 20, 1)), 6881);
        assert!(matches!(
            rt.insert_contact(rep_id, rep_addr, 200, false),
            Ok(InsertOutcome::CachedReplacement { .. })
        ));

        // Fail node 1 so it becomes `Bad` (`MAX_CONSECUTIVE_FAILS` = 3), then reinsert from `198.51.20.2`
        // (same `/24` as `rep_addr`) before `mark_query_failed` runs again on node 2!
        let n1_id = node_in_bucket_zero(local, 1);
        let n1_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 1, 1)), 6881);
        for fail in 0..MAX_CONSECUTIVE_FAILS {
            rt.mark_query_failed(n1_id, n1_addr, 300 + u64::from(fail));
        }
        // Now node 20 (`198.51.20.1`) was promoted cleanly; queue a sibling in `198.51.20.2` or test conflict:
        // First fill another replacement from `198.51.30.1` vs `198.51.2.2` (already in bucket via node 2!).
        // Force a replacement from node 20's subnet by seeding replacement first when node 20 wasn't in bucket,
        // or failing node 2 -> note node 2 is in `198.51.2.1`. Wait: test direct bucket scenario where a
        // cached replacement shares a subnet with an active node added via Bad-eviction:
        let bucket_idx = distance_bucket_index(local, rep_id).unwrap_or(0);
        if let Some(bucket) = rt.buckets.get_mut(bucket_idx) {
            // Put a replacement from the SAME `/24` (`198.51.2.99`) as live node 2 (`198.51.2.1`),
            // and fail node 3 (`198.51.3.1`): replacement promotion MUST skip `198.51.2.99`!
            bucket.replacements.push_back(RoutingContact {
                id: node_in_bucket_zero(local, 99),
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 2, 99)), 6881),
                last_seen_ms: 400,
                last_queried_ms: 0,
                failed_queries: 0,
                status: NodeStatus::Questionable,
            });
        }
        let n3_id = node_in_bucket_zero(local, 3);
        let n3_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 3, 1)), 6881);
        for fail in 0..MAX_CONSECUTIVE_FAILS {
            rt.mark_query_failed(n3_id, n3_addr, 500 + u64::from(fail));
        }
        let promoted_dup = rt
            .all_nodes()
            .into_iter()
            .any(|c| c.id == node_in_bucket_zero(local, 99));
        assert!(
            !promoted_dup,
            "replacement violating /24 subnet cap must not be promoted"
        );
    }
}
