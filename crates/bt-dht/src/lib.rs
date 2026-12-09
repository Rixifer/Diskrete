//! Sans-I/O multi-instance per-compartment Kademlia DHT engine
//! (BEP 5/32/42/43/44/51) (`bt-dht`).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

pub mod bep42;
pub mod bep44;
pub mod dos;
pub mod engine;
pub mod krpc;
pub mod routing;

#[cfg(test)]
mod tests;

use std::net::SocketAddr;

use bt_metainfo::InfoHashV1;
use thiserror::Error;

pub use bep42::{
    ExternalIpVoter, VoterSubnet, build_bep42_node_id_with_r, compute_bep42_crc, crc32c,
    generate_bep42_node_id, verify_bep42_node_id,
};
pub use bep44::{
    Bep44Store, MAX_BEP44_SALT_BYTES, MAX_BEP44_VALUE_BYTES, StoredBep44Item,
    bep44_immutable_target, bep44_mutable_target, encode_bep44_signable, sign_bep44_mutable,
    validate_bep44_value, verify_bep44_mutable,
};
pub use dos::{GlobalUploadLimiter, PerIpDosBlocker};
pub use engine::{
    AnnouncePeerParams, AnnounceTargetSpec, Bep44PutParams, DEFAULT_CLIENT_VERSION, DhtConfig,
    DhtStats, StandardDhtEngine,
};
pub use krpc::{
    CompactNode, KrpcBody, KrpcErrorMsg, KrpcMessage, KrpcQuery, KrpcResponse, KrpcWant,
    MAX_KRPC_PACKET_BYTES, MAX_KRPC_TID_BYTES, decode_compact_nodes_v4, decode_compact_nodes_v6,
    decode_krpc_packet, encode_compact_nodes_v4, encode_compact_nodes_v6, encode_krpc_error,
    encode_krpc_query, encode_krpc_response, krpc_query_info_hash,
};
pub use routing::{
    InsertOutcome, KBUCKET_SIZE, MAX_CONSECUTIVE_FAILS, NODE_QUESTIONABLE_MS, NUM_BUCKETS,
    NodeStatus, RoutingContact, RoutingTable, distance_bucket_index, xor_distance,
};

/// 20-byte Kademlia DHT node ID (BEP 42 CRC32C derived when enforced).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DhtNodeId(pub [u8; 20]);

/// Outbound packet or discovery action emitted by sans-I/O `DhtEngine`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DhtAction {
    SendPacket {
        to: SocketAddr,
        payload: Vec<u8>,
    },
    DiscoveredPeers {
        info_hash: InfoHashV1,
        peers: Vec<SocketAddr>,
    },
    SampledInfoHashes(Vec<InfoHashV1>),
}

/// DHT protocol, BEP 42/44 validation, isolation, and DoS blocker errors.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum DhtError {
    #[error("DHT query prohibited for BEP 27 private=1 torrent")]
    DisabledByPrivateFlag,
    #[error("DHT disabled by active NetworkCompartment policy")]
    DisabledByCompartment,
    #[error("peer rate-limited by DHT DoS blocker")]
    RateLimited,
    #[error("invalid KRPC DHT packet")]
    InvalidPacket,
    #[error("BEP 42 node ID verification failed")]
    InvalidBep42Id,
    #[error("BEP 44 Ed25519 signature verification failed")]
    SignatureInvalid,
    #[error("DHT routing or item storage full")]
    StorageFull,
}

/// Sans-I/O per-compartment Kademlia DHT state machine contract.
pub trait DhtEngine: Send {
    fn node_id(&self) -> DhtNodeId;

    fn set_stealth_mode(&mut self, enabled: bool);

    fn on_packet(
        &mut self,
        from: SocketAddr,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<Vec<DhtAction>, DhtError>;

    fn on_tick(&mut self, now_ms: u64) -> Vec<DhtAction>;

    fn get_peers(
        &mut self,
        info_hash: InfoHashV1,
        is_private: bool,
        now_ms: u64,
    ) -> Result<Vec<DhtAction>, DhtError>;

    /// Immediately cancels any active DHT lookup and removes all in-flight query entries for
    /// `info_hash` so late UDP responses cannot trigger further `get_peers` steps.
    fn cancel_lookup(&mut self, info_hash: InfoHashV1);
}
