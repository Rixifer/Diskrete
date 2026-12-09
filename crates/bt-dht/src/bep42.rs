//! Pure-Rust BEP 42 DHT Security Extension: CRC32C Castagnoli node ID derivation,
//! verification, and Sybil-resistant external IP majority voting.

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bt_sim::DeterministicRng;
use bt_wire::{is_bogon_or_local_ip, normalize_ip};

use crate::{DhtError, DhtNodeId};

/// Reflected Castagnoli CRC-32C polynomial (`0x1EDC6F41` normal, `0x82F63B78` reflected).
const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

const BEP42_V4_MASK: [u8; 4] = [0x03, 0x0F, 0x3F, 0xFF];
const BEP42_V6_MASK: [u8; 8] = [0x01, 0x03, 0x07, 0x0F, 0x1F, 0x3F, 0x7F, 0xFF];

/// Computes standard Castagnoli CRC-32C (`init = 0xFFFFFFFF`, `xorout = 0xFFFFFFFF`,
/// reflected input/output) in pure Rust with zero external crates or unsafe code.
#[must_use]
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let lsb = crc & 1;
            crc >>= 1;
            if lsb != 0 {
                crc ^= CRC32C_POLY_REFLECTED;
            }
        }
    }
    crc ^ 0xFFFF_FFFF_u32
}

/// Computes the 32-bit BEP 42 CRC-32C value for `ip` (after normalizing `::ffff:a.b.c.d`)
/// and 3-bit randomizer `rand_low3` (`0..=7`).
#[must_use]
pub fn compute_bep42_crc(ip: IpAddr, rand_low3: u8) -> u32 {
    let r = rand_low3 & 0x07;
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let mut masked = [
                o[0] & BEP42_V4_MASK[0],
                o[1] & BEP42_V4_MASK[1],
                o[2] & BEP42_V4_MASK[2],
                o[3] & BEP42_V4_MASK[3],
            ];
            masked[0] |= r << 5;
            crc32c(&masked)
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            let mut masked = [
                o[0] & BEP42_V6_MASK[0],
                o[1] & BEP42_V6_MASK[1],
                o[2] & BEP42_V6_MASK[2],
                o[3] & BEP42_V6_MASK[3],
                o[4] & BEP42_V6_MASK[4],
                o[5] & BEP42_V6_MASK[5],
                o[6] & BEP42_V6_MASK[6],
                o[7] & BEP42_V6_MASK[7],
            ];
            masked[0] |= r << 5;
            crc32c(&masked)
        }
    }
}

/// Generates a valid BEP 42 [`DhtNodeId`] bound to `ip` using `rng`.
#[must_use]
pub fn generate_bep42_node_id(ip: IpAddr, rng: &mut dyn DeterministicRng) -> DhtNodeId {
    let mut id = [0_u8; 20];
    rng.fill_bytes(&mut id);
    let r = id[19] & 0x07;
    let crc = compute_bep42_crc(ip, r);
    id[0] = u8::try_from((crc >> 24) & 0xFF).unwrap_or(0);
    id[1] = u8::try_from((crc >> 16) & 0xFF).unwrap_or(0);
    id[2] = (u8::try_from((crc >> 8) & 0xF8).unwrap_or(0)) | (id[2] & 0x07);
    DhtNodeId(id)
}

/// Generates a BEP 42 node ID with explicit `r` and middle seed bytes (helpful for test vectors).
#[must_use]
pub fn build_bep42_node_id_with_r(ip: IpAddr, rand_low3: u8, mut base: [u8; 20]) -> DhtNodeId {
    let r = rand_low3 & 0x07;
    base[19] = (base[19] & 0xF8) | r;
    let crc = compute_bep42_crc(ip, r);
    base[0] = u8::try_from((crc >> 24) & 0xFF).unwrap_or(0);
    base[1] = u8::try_from((crc >> 16) & 0xFF).unwrap_or(0);
    base[2] = (u8::try_from((crc >> 8) & 0xF8).unwrap_or(0)) | (base[2] & 0x07);
    DhtNodeId(base)
}

/// Verifies a [`DhtNodeId`] against `ip` per BEP 42 (top 21 bits match CRC32C with `r = id[19] & 7`).
pub fn verify_bep42_node_id(node_id: DhtNodeId, ip: IpAddr) -> Result<(), DhtError> {
    let id = node_id.0;
    let r = id[19] & 0x07;
    let expected = compute_bep42_crc(ip, r);
    let b0 = u8::try_from((expected >> 24) & 0xFF).unwrap_or(0);
    let b1 = u8::try_from((expected >> 16) & 0xFF).unwrap_or(0);
    let b2_top = u8::try_from((expected >> 8) & 0xF8).unwrap_or(0);
    if id[0] == b0 && id[1] == b1 && (id[2] & 0xF8) == b2_top {
        Ok(())
    } else {
        Err(DhtError::InvalidBep42Id)
    }
}

/// Subnet key deduplicating external-IP votes by `/24` (IPv4) or `/64` (IPv6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VoterSubnet {
    V4([u8; 3]),
    V6([u8; 8]),
}

impl VoterSubnet {
    /// Extracts the `/24` (IPv4) or `/64` (IPv6) prefix for Sybil-resistant deduplication.
    #[must_use]
    pub fn from_ip(ip: IpAddr) -> Self {
        match normalize_ip(ip) {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                Self::V4([o[0], o[1], o[2]])
            }
            IpAddr::V6(v6) => {
                let o = v6.octets();
                Self::V6([o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7]])
            }
        }
    }
}

/// Bounded Sybil-resistant majority voter tracking external IPv4 & IPv6 reports
/// from distinct `/24` (IPv4) and `/64` (IPv6) source subnets.
#[derive(Clone, Debug)]
pub struct ExternalIpVoter {
    max_voters: usize,
    min_quorum: usize,
    v4_order: VecDeque<VoterSubnet>,
    v4_votes: BTreeMap<VoterSubnet, Ipv4Addr>,
    v6_order: VecDeque<VoterSubnet>,
    v6_votes: BTreeMap<VoterSubnet, Ipv6Addr>,
}

impl Default for ExternalIpVoter {
    fn default() -> Self {
        Self::new(64, 3)
    }
}

impl ExternalIpVoter {
    /// Creates an external IP voter retaining up to `max_voters` distinct subnets per family
    /// and requiring at least `min_quorum` distinct subnet votes with strict majority.
    #[must_use]
    pub fn new(max_voters: usize, min_quorum: usize) -> Self {
        Self {
            max_voters: max_voters.max(1),
            min_quorum: min_quorum.max(1),
            v4_order: VecDeque::new(),
            v4_votes: BTreeMap::new(),
            v6_order: VecDeque::new(),
            v6_votes: BTreeMap::new(),
        }
    }

    /// Records a peer's reported external `claimed_ip` from `voter_ip` (ignoring bogons).
    /// Returns `Some(IpAddr)` if a new consensus IPv4/IPv6 address has strict majority quorum.
    pub fn record_vote(&mut self, voter_ip: IpAddr, claimed_ip: IpAddr) -> Option<IpAddr> {
        let norm_voter = normalize_ip(voter_ip);
        let norm_claimed = normalize_ip(claimed_ip);
        if is_bogon_or_local_ip(norm_claimed) {
            return None;
        }
        let subnet = VoterSubnet::from_ip(norm_voter);
        match (subnet, norm_claimed) {
            (VoterSubnet::V4(_), IpAddr::V4(v4)) => {
                Self::insert_bounded(
                    &mut self.v4_order,
                    &mut self.v4_votes,
                    subnet,
                    v4,
                    self.max_voters,
                );
                Self::compute_majority(&self.v4_votes, self.min_quorum).map(IpAddr::V4)
            }
            (VoterSubnet::V6(_), IpAddr::V6(v6)) => {
                Self::insert_bounded(
                    &mut self.v6_order,
                    &mut self.v6_votes,
                    subnet,
                    v6,
                    self.max_voters,
                );
                Self::compute_majority(&self.v6_votes, self.min_quorum).map(IpAddr::V6)
            }
            _ => None,
        }
    }

    /// Current consensus external IPv4 address if quorum is reached.
    #[must_use]
    pub fn consensus_v4(&self) -> Option<Ipv4Addr> {
        Self::compute_majority(&self.v4_votes, self.min_quorum)
    }

    /// Current consensus external IPv6 address if quorum is reached.
    #[must_use]
    pub fn consensus_v6(&self) -> Option<Ipv6Addr> {
        Self::compute_majority(&self.v6_votes, self.min_quorum)
    }

    /// Clears all recorded votes (used on network interface / compartment change).
    pub fn clear(&mut self) {
        self.v4_order.clear();
        self.v4_votes.clear();
        self.v6_order.clear();
        self.v6_votes.clear();
    }

    fn insert_bounded<T: Copy>(
        order: &mut VecDeque<VoterSubnet>,
        map: &mut BTreeMap<VoterSubnet, T>,
        subnet: VoterSubnet,
        val: T,
        cap: usize,
    ) {
        if let std::collections::btree_map::Entry::Occupied(mut e) = map.entry(subnet) {
            e.insert(val);
            return;
        }
        while map.len() >= cap {
            let Some(oldest) = order.pop_front() else {
                break;
            };
            map.remove(&oldest);
        }
        order.push_back(subnet);
        map.insert(subnet, val);
    }

    fn compute_majority<T: Copy + Ord>(
        votes: &BTreeMap<VoterSubnet, T>,
        min_quorum: usize,
    ) -> Option<T> {
        let total = votes.len();
        if total < min_quorum {
            return None;
        }
        let mut counts: BTreeMap<T, usize> = BTreeMap::new();
        for &cand in votes.values() {
            let entry = counts.entry(cand).or_insert(0);
            *entry = entry.saturating_add(1);
        }
        let mut best: Option<(T, usize)> = None;
        for (cand, cnt) in counts {
            if best.is_none_or(|(_, b_cnt)| cnt > b_cnt) {
                best = Some((cand, cnt));
            }
        }
        let (winner, winner_votes) = best?;
        if winner_votes.saturating_mul(2) > total {
            Some(winner)
        } else {
            None
        }
    }
}
