//! Per-torrent swarm coordinator (`TorrentSwarm`) unifying `PiecePicker`,
//! `SmartBan`, `ChokeEngine`, `SuperSeedState`, `PeerTable`, BEP 9 `MetadataAssembler`,
//! `TrackerSwarmState`, BEP 52 Merkle hash verification, and `HolepunchManager`.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use tokio::sync::mpsc;

use bt_disk::{TorrentStorageLayout, VerifyResult};
use bt_metainfo::{InfoHashSet, InfoHashV1, MagnetUri, PeerId, TorrentId, TorrentMetainfo};
use bt_net::{
    CompartmentPolicy, DISKRETE_BEP10_CLIENT_VERSION, NetError, PrivacyPolicy,
    compartment_hides_local_ip, try_generate_peer_id_os,
};
use bt_sim::SimRng;
use bt_state::{CompactBitfield, SparseMerkleState, TorrentResumeRecord};
use bt_tracker::{
    AnnounceResponse, CompartmentTrackerClient, ListenEndpoint, ScheduledAnnounceJob,
    TrackerBackend, TrackerEndpointStatus, TrackerError, TrackerStatusSnapshot, TrackerSwarmConfig,
    TrackerSwarmState,
};
use bt_wire::{
    DEFAULT_MAX_METADATA_SIZE, IpBlocklist, MetadataAssembler, MetadataAssemblyStatus, MsePolicy,
    PeerBitfield, PeerHandshake, PeerMessage, PeerWireEvent, UtMetadataMsg, UtPexMsg,
};

use crate::choker::{ChokeConfig, ChokeEngine, PeerChokeInput, SuperSeedState};
use crate::holepunch::{HolepunchAction, HolepunchManager};
use crate::layout::{
    Bep52HashQuery, BuiltTorrentLayout, DEFAULT_CONTAINER_HEADER_BYTES, bep52_query_covered_pieces,
    build_torrent_layout, build_torrent_layout_with_remaps, compute_container_header_pieces,
    piece_layer_level, validate_bep52_hash_request, verify_bep52_hashes_proof,
};
use crate::peer_conn::{
    BlockPayload, PEER_UPLOAD_PIPELINE_WATERMARK_BYTES, PeerDriverConfig, PeerTransportKind,
    PeerTxCmd, ReceivedBlock,
};
use crate::peer_table::{
    DEFAULT_MAX_PEERS_ACTIVE, DEFAULT_MAX_PEERS_PAUSED, PeerConnState, PeerKey, PeerSource,
    PeerTable,
};
use crate::picker::{DEFAULT_MAX_PARTIAL_BYTES, PickPeerContext, PickerConfig, PiecePicker};
use crate::queue::ShareLimitPolicy;
use crate::rate_estimator::{SlidingRateWindow, TorrentRateTrackers};
use crate::smart_ban::{SmartBan, smart_ban_block_digest};
use crate::{CoreError, SessionConfig};

type PendingHashReqKey = ([u8; 32], u8, u32, u32, u8);
type PendingHashReqMap = HashMap<PeerKey, HashSet<PendingHashReqKey>>;

/// Default request pipeline depth per unchoked peer (`32` blocks = 512 KiB).
pub const DEFAULT_PEER_PIPELINE_DEPTH: usize = 32;
/// Minimum adaptive request pipeline depth after timeouts.
pub const MIN_PEER_PIPELINE_DEPTH: usize = 4;
/// Maximum adaptive request pipeline depth per peer.
pub const MAX_PEER_PIPELINE_DEPTH: usize = 250;
/// Lower bound for stalled block request timeout (`10 s`).
pub const MIN_BLOCK_REQUEST_TIMEOUT_MS: u64 = 10_000;
/// Upper bound for stalled block request timeout (`30 s`).
pub const MAX_BLOCK_REQUEST_TIMEOUT_MS: u64 = 30_000;
const RATE_TICK_INTERVAL_MS: u64 = 1_000;
const FAST_DIAL_INTERVAL_MS: u64 = 2_000;
const FAST_DIAL_PEER_THRESHOLD: usize = 40;
const DHT_REFRESH_INTERVAL_MS: u64 = 30_000;
const DHT_MIN_ACTIVE_PEERS: usize = 30;
const DHT_MIN_UNCHOKED_PEERS: usize = 15;
/// Default PEX broadcast interval (`60 s`).
pub const DEFAULT_PEX_INTERVAL_MS: u64 = 60_000;
/// Default metadata piece request timeout (`5 s`).
pub const DEFAULT_METADATA_REQ_TIMEOUT_MS: u64 = 5_000;
/// Default streaming preemptive duplicate window before deadline (`1_500 ms`).
pub const DEFAULT_PREEMPT_WINDOW_MS: u64 = 1_500;
/// Deadline for one BEP 52 `HashRequest` (or for a stalled piece waiting for an eligible v2 peer)
/// before the swarm rotates to another peer or hands the piece back to the picker (`15 s`).
pub const BEP52_HASH_REQUEST_TIMEOUT_MS: u64 = 15_000;
/// How long a peer that timed out on, or rejected, a BEP 52 `HashRequest` is skipped for further
/// hash requests (`60 s`). The exclusion expires: a peer that was merely busy is asked again.
pub const BEP52_HASH_PEER_EXCLUSION_MS: u64 = 60_000;
/// Maximum `HashRequest` attempts per stalled piece before it is released back to the picker.
pub const BEP52_HASH_RECOVERY_MAX_ATTEMPTS: u32 = 4;
/// Maximum BEP 52 hash requests outstanding to a single peer.
const BEP52_MAX_PENDING_HASH_REQUESTS_PER_PEER: usize = 64;

/// Which BEP 52 hashes a stalled piece is waiting for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum HashRecoveryKind {
    /// 16 KiB block (leaf) hashes, to isolate the corrupt blocks of a piece that failed its root.
    BlockHashes,
    /// Piece-layer hashes, because the expected piece root is not known yet.
    PieceRoots,
}

/// Recovery progress of one piece stalled on BEP 52 hashes.
#[derive(Clone, Copy, Debug)]
struct HashRecovery {
    /// `HashRequest`s sent on behalf of this piece so far.
    attempts: u32,
    /// The outstanding request this piece is waiting on, if any.
    waiting_on: Option<(PeerKey, PendingHashReqKey)>,
    /// When the outstanding request (or, with none outstanding, the wait for an eligible peer)
    /// expires.
    deadline_ms: u64,
}

/// Public events emitted by the session supervisor for UI, automation, and tests.
#[derive(Clone, Debug)]
pub enum SwarmEvent {
    TorrentAdded {
        id: TorrentId,
        info_hashes: InfoHashSet,
    },
    MetadataReceived {
        id: TorrentId,
        metainfo: Box<TorrentMetainfo>,
    },
    PrivateLockdownActivated {
        id: TorrentId,
    },
    PiecePassed {
        id: TorrentId,
        piece: u32,
    },
    PieceFailed {
        id: TorrentId,
        piece: u32,
    },
    V2BlocksIsolated {
        id: TorrentId,
        piece: u32,
        bad_blocks: Vec<u32>,
        banned_peers: Vec<PeerKey>,
    },
    PeerBanned {
        id: TorrentId,
        peer_key: PeerKey,
        addr: SocketAddr,
    },
    TorrentCompleted {
        id: TorrentId,
    },
    TrackerStatusChanged {
        id: TorrentId,
    },
    TorrentRemoved {
        id: TorrentId,
    },
}

/// Default TTL (`5 minutes`) for opportunistic `MsePolicy::Preferred` plaintext fallback before retrying MSE.
pub const MSE_FALLBACK_TTL_MS: u64 = 5 * 60 * 1_000;

/// Read-only point-in-time status snapshot for a torrent swarm.
#[derive(Clone, Debug)]
pub struct TorrentStatusSnapshot {
    pub id: TorrentId,
    pub generation: u64,
    pub info_hashes: InfoHashSet,
    pub local_peer_id: PeerId,
    pub name: String,
    pub save_path: String,
    pub is_private: bool,
    pub paused: bool,
    pub metadata_known: bool,
    pub is_finished: bool,
    pub is_seeding: bool,
    pub num_pieces: u32,
    pub num_have: u32,
    pub num_flushed: u32,
    pub total_size: u64,
    pub left_bytes: u64,
    pub download_rate_bps: u64,
    pub upload_rate_bps: u64,
    pub eta_secs: Option<u64>,
    pub uploaded_delta: u64,
    pub downloaded_delta: u64,
    pub connected_peers: usize,
    pub known_peers: usize,
    pub banned_peers: usize,
    pub encrypted_peers: usize,
    pub mse_fallback_peers: usize,
    pub blocked_internal_peers: u64,
    pub awaiting_file_selection: bool,
    pub quarantine_reason: Option<String>,
    pub paused_for_exit_change: bool,
    pub warnings: Vec<String>,
    pub seed_memory_shed: bool,
    pub has_unregistered_tracker: bool,
    pub primary_tracker_domain: Option<String>,
}

/// Side-effect commands returned by [`TorrentSwarm`] for asynchronous execution by [`crate::shard::SwarmShard`].
#[derive(Debug)]
pub enum SwarmEffect {
    SendPeerCmd(PeerKey, PeerTxCmd),
    ClosePeerChannel(mpsc::Sender<PeerTxCmd>),
    AbortPeerLocal(mpsc::Sender<PeerTxCmd>),
    SyncInboundAccept {
        id: TorrentId,
        enabled: bool,
    },
    DisconnectPeer {
        peer_key: PeerKey,
        reason: Option<String>,
        ban: bool,
    },
    DialPeers(Vec<(PeerKey, SocketAddr)>),
    DialHolepunchUtp(SocketAddr),
    RegisterDiskLayout {
        id: TorrentId,
        generation: u64,
        layout: TorrentStorageLayout,
    },
    WriteBlockToDisk {
        id: TorrentId,
        generation: u64,
        piece: u32,
        block: u32,
        peer_key: PeerKey,
        data: BlockPayload,
    },
    VerifyPieceOnDisk {
        id: TorrentId,
        generation: u64,
        piece: u32,
    },
    UpdateDiskV2PieceRoots {
        id: TorrentId,
        generation: u64,
        roots: Vec<(u32, [u8; 32])>,
        verify_pieces: Vec<u32>,
    },
    ReadBlockForUpload {
        id: TorrentId,
        generation: u64,
        peer_key: PeerKey,
        piece: u32,
        begin: u32,
        length: u32,
        /// The request was made through the allowed-fast set (it survives a choke).
        via_allowed_fast: bool,
    },
    ReadBlocksForV2Isolation {
        id: TorrentId,
        generation: u64,
        piece: u32,
        expected_hashes: Vec<[u8; 32]>,
    },
    ServeHashRequest {
        id: TorrentId,
        generation: u64,
        peer_key: PeerKey,
        pieces_root: [u8; 32],
        base_layer: u8,
        index: u32,
        length: u32,
        proof_layers: u8,
    },
    ServeUtMetadata {
        id: TorrentId,
        generation: u64,
        peer_key: PeerKey,
        piece: u32,
    },
    SendDhtGetPeers {
        id: TorrentId,
        info_hash: InfoHashV1,
        is_private: bool,
    },
    CancelDhtForTorrent(TorrentId),
    RunTrackerJobs {
        id: TorrentId,
        generation: u64,
        jobs: Vec<ScheduledAnnounceJob>,
    },
    BroadcastLsd {
        id: TorrentId,
        info_hash: InfoHashV1,
        is_private: bool,
    },
    PersistResume(TorrentResumeRecord),
    PersistExtras(TorrentId),
    EmitEvent(SwarmEvent),
    ParseBep9Metadata {
        id: TorrentId,
        generation: u64,
        peer_key: PeerKey,
        raw_info: Vec<u8>,
        expected_v1: Option<[u8; 20]>,
        expected_v2: Option<[u8; 32]>,
    },
    TriggerMetadataCallback {
        id: TorrentId,
        generation: u64,
        metainfo: Box<TorrentMetainfo>,
    },
}

/// Single file offset entry for HTTP `Range` streaming and UI inspection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamFileInfo {
    pub file_index: usize,
    pub rel_path: String,
    pub start_offset: u64,
    pub length: u64,
    pub is_pad: bool,
}

/// Complete stream geometry and header piece metadata for a torrent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TorrentStreamInfo {
    pub id: TorrentId,
    pub name: String,
    pub save_path: String,
    pub total_size: u64,
    pub piece_length: u32,
    pub num_pieces: u32,
    pub sequential: bool,
    pub metadata_known: bool,
    pub files: Vec<StreamFileInfo>,
    pub header_pieces: Vec<u32>,
}

/// Active peer connection handle owned by [`TorrentSwarm`].
#[derive(Debug)]
pub struct ActivePeerHandle {
    pub key: PeerKey,
    pub addr: SocketAddr,
    pub transport: PeerTransportKind,
    pub encrypted: bool,
    pub mse_attempted: bool,
    pub tx: mpsc::Sender<PeerTxCmd>,
    pub remote_handshake: Option<PeerHandshake>,
    pub bitfield: PeerBitfield,
    pub counted_as_seed_in_picker: bool,
    pub counted_in_picker: bool,
    pub am_choking: bool,
    pub am_interested: bool,
    pub peer_choking: bool,
    pub peer_interested: bool,
    pub supports_ut_metadata: bool,
    pub supports_ut_pex: bool,
    pub supports_holepunch: bool,
    pub upload_only: bool,
    pub metadata_size_advertised: Option<u32>,
    pub remote_allowed_fast: HashSet<u32>,
    pub suggested_pieces: Vec<u32>,
    pub in_flight_requests: usize,
    pub max_pipeline: usize,
    pub remote_reqq: Option<usize>,
    pub is_reverse: bool,
    pub ewma_block_ms: Option<u64>,
    pub ewma_dev_ms: Option<u64>,
    pub pending_request_times: HashMap<(u32, u32), u64>,
    pub inflight_hash_requests: Arc<AtomicUsize>,
    pub inflight_ut_metadata_requests: Arc<AtomicUsize>,
    pub dl_rate: SlidingRateWindow<6>,
    pub ul_rate: SlidingRateWindow<6>,
    /// Accepted inbound block requests `(piece, begin, length, via_allowed_fast)` whose disk read
    /// has not been issued yet (pull-based upload backpressure queue, oldest first).
    pub pending_upload_requests: VecDeque<(u32, u32, u32, bool)>,
    /// Payload bytes of `Piece` replies in flight for this peer: disk read issued and not yet
    /// reported written to the peer's transport.
    pub upload_inflight_bytes: u64,
    /// Number of bounded critical command sends currently waiting on `tx.send().await`.
    pub critical_sends_in_flight: Arc<AtomicUsize>,
}

/// Sidecar persistence record for per-torrent fields beyond [`TorrentResumeRecord`].
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TorrentExtrasRecord {
    pub raw_info_bytes: Option<Vec<u8>>,
    pub magnet_uri: Option<String>,
    pub final_save_path: Option<String>,
    pub quarantine_reason: Option<String>,
    pub awaiting_file_selection: bool,
    pub pause_on_metadata: bool,
    pub file_priorities: Vec<u8>,
    #[serde(default)]
    pub tracker_tiers: Vec<Vec<String>>,
    #[serde(default)]
    pub piece_layers: Vec<([u8; 32], Vec<[u8; 32]>)>,
    #[serde(default)]
    pub web_seeds: Vec<String>,
    /// Whether the torrent's web seeds came from a magnet link (`ws=`) rather than from a
    /// `.torrent` file's own `url-list`. `None` in legacy records: the origin is then unknown
    /// and the restored torrent is treated as magnet-origin (the restrictive default). Not a secret,
    /// so it stays in this plaintext record.
    #[serde(default)]
    pub web_seeds_from_magnet: Option<bool>,
    /// Compact MSB-first bitfield of pieces trusted via fast migration that must be verified on
    /// disk before their first upload read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unverified_upload_bits: Option<Vec<u8>>,
}

/// Format version written into [`TorrentSecretsRecord::version`].
pub const TORRENT_SECRETS_RECORD_VERSION: u32 = 1;

/// Versioned vault payload stored encrypted under `"torrent_trackers:{id}"`.
///
/// Tracker tiers and web seeds may embed passkeys or access tokens, so persistent stores keep
/// them here instead of in the plaintext [`TorrentExtrasRecord`]. The payload is bound to the
/// torrent's info-hash(es): a secret left behind by a removed torrent can never be grafted onto
/// an unrelated torrent that later reuses the same numeric id.
#[derive(Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TorrentSecretsRecord {
    pub version: u32,
    pub info_hash_v1: Option<[u8; 20]>,
    pub info_hash_v2: Option<[u8; 32]>,
    #[serde(default)]
    pub tracker_tiers: Vec<Vec<String>>,
    #[serde(default)]
    pub web_seeds: Vec<String>,
}

impl core::fmt::Debug for TorrentSecretsRecord {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Never print tracker or web-seed URLs: they may embed passkeys / tokens.
        f.debug_struct("TorrentSecretsRecord")
            .field("version", &self.version)
            .field("bound_v1", &self.info_hash_v1.is_some())
            .field("bound_v2", &self.info_hash_v2.is_some())
            .field(
                "tracker_urls",
                &self.tracker_tiers.iter().map(Vec::len).sum::<usize>(),
            )
            .field("web_seeds", &self.web_seeds.len())
            .finish()
    }
}

impl TorrentSecretsRecord {
    /// Builds a payload bound to `info_hashes`.
    #[must_use]
    pub fn bound_to(
        info_hashes: &InfoHashSet,
        tracker_tiers: Vec<Vec<String>>,
        web_seeds: Vec<String>,
    ) -> Self {
        Self {
            version: TORRENT_SECRETS_RECORD_VERSION,
            info_hash_v1: info_hashes.v1().map(|h| h.0),
            info_hash_v2: info_hashes.v2().map(|h| h.0),
            tracker_tiers,
            web_seeds,
        }
    }

    /// Returns `true` when the payload carries neither tracker tiers nor web seeds.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tracker_tiers.iter().all(Vec::is_empty) && self.web_seeds.is_empty()
    }

    /// Returns `true` only when this payload was written for the torrent identified by
    /// `info_hashes`: at least one hash must be present on both sides and equal, and no hash
    /// present on both sides may differ (so a v1-only magnet still matches its hybrid metadata).
    #[must_use]
    pub fn is_bound_to(&self, info_hashes: &InfoHashSet) -> bool {
        let v1 = match (self.info_hash_v1, info_hashes.v1()) {
            (Some(mine), Some(theirs)) => Some(mine == theirs.0),
            _ => None,
        };
        let v2 = match (self.info_hash_v2, info_hashes.v2()) {
            (Some(mine), Some(theirs)) => Some(mine == theirs.0),
            _ => None,
        };
        v1 != Some(false) && v2 != Some(false) && (v1 == Some(true) || v2 == Some(true))
    }

    /// Serializes the payload for [`bt_state::StateStore::store_secret`].
    #[must_use]
    pub fn encode(&self) -> Option<Vec<u8>> {
        serde_json::to_vec(self).ok()
    }

    /// Decodes a vault payload, accepting only the current versioned, info-hash-bound envelope.
    ///
    /// A legacy bare `Vec<Vec<String>>` JSON array carries no binding at all, so nothing can
    /// prove which torrent it belongs to; it is deliberately rejected (`None`) rather than trusted.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let first = bytes.iter().copied().find(|b| !b.is_ascii_whitespace())?;
        if first != b'{' {
            return None;
        }
        let rec: Self = serde_json::from_slice(bytes).ok()?;
        (rec.version == TORRENT_SECRETS_RECORD_VERSION
            && (rec.info_hash_v1.is_some() || rec.info_hash_v2.is_some()))
        .then_some(rec)
    }
}

/// Configuration snapshot passed when constructing a [`TorrentSwarm`].
#[derive(Clone, Debug)]
pub struct SwarmInitConfig {
    pub session: SessionConfig,
    pub privacy: PrivacyPolicy,
    pub max_peers_per_torrent: usize,
    pub max_peers_paused: usize,
    pub max_metadata_size: u32,
    pub picker_config: PickerConfig,
    pub choke_config: ChokeConfig,
    pub listen_endpoints: Vec<ListenEndpoint>,
    pub listen_port: u16,
    pub holepunch_enabled: bool,
    pub lsd_enabled: bool,
    pub super_seeding: bool,
    pub sequential: bool,
    pub queue_position: u32,
    pub force_start: bool,
    pub share_limit: Option<ShareLimitPolicy>,
    pub global_public_trackers: Vec<String>,
    pub prioritize_container_headers: bool,
    pub container_header_bytes: u64,
    pub pause_on_metadata: bool,
    pub initial_paused: bool,
    pub initial_final_save_path: Option<String>,
    pub initial_quarantine_reason: Option<String>,
    /// Persisted origin of the torrent's web seeds (see
    /// [`TorrentExtrasRecord::web_seeds_from_magnet`]). `None` when unknown: a torrent added
    /// fresh from a `.torrent` file then owns its `url-list`, and one rebuilt from a resume
    /// record is treated as magnet-origin.
    pub initial_web_seeds_from_magnet: Option<bool>,
    pub initial_awaiting_file_selection: bool,
    pub initial_file_priorities: Option<Vec<u8>>,
    pub tracker_key_secret: Option<[u8; 32]>,
    pub compartment_tag: String,
    /// Non-empty when `initial_unverified_upload_bits` should gate first upload per piece via
    /// on-demand disk verification after zero-rehash migration.
    pub initial_unverified_upload_bits: Option<Vec<u8>>,
    /// When `true`, BEP 9 `info` dictionary parsing is deferred to `ShardEnv::parser_backend`.
    pub defer_bep9_parse: bool,
}

impl Default for SwarmInitConfig {
    fn default() -> Self {
        Self {
            session: SessionConfig::default(),
            privacy: PrivacyPolicy::default(),
            max_peers_per_torrent: DEFAULT_MAX_PEERS_ACTIVE,
            max_peers_paused: DEFAULT_MAX_PEERS_PAUSED,
            max_metadata_size: DEFAULT_MAX_METADATA_SIZE,
            picker_config: PickerConfig::default(),
            choke_config: ChokeConfig::default(),
            listen_endpoints: Vec::new(),
            listen_port: 0,
            holepunch_enabled: true,
            lsd_enabled: false,
            super_seeding: false,
            sequential: false,
            queue_position: 0,
            force_start: false,
            share_limit: None,
            global_public_trackers: Vec::new(),
            prioritize_container_headers: true,
            container_header_bytes: DEFAULT_CONTAINER_HEADER_BYTES,
            pause_on_metadata: false,
            initial_paused: false,
            initial_final_save_path: None,
            initial_quarantine_reason: None,
            initial_web_seeds_from_magnet: None,
            initial_awaiting_file_selection: false,
            initial_file_priorities: None,
            tracker_key_secret: None,
            compartment_tag: "clearnet".to_owned(),
            initial_unverified_upload_bits: None,
            defer_bep9_parse: false,
        }
    }
}

/// Complete mutable swarm state for a single torrent owned exclusively by one shard actor.
pub struct TorrentSwarm {
    pub id: TorrentId,
    pub generation: u64,
    pub info_hashes: InfoHashSet,
    pub local_peer_id: PeerId,
    pub name: String,
    pub save_path: String,
    pub is_private: bool,
    pub paused: bool,
    pub queue_paused: bool,
    pub rechecking: bool,
    deferred_recheck_pending: bool,
    pub paused_for_exit_change: bool,
    exit_rotation_resume_at_ms: Option<u64>,
    pub super_seeding: bool,
    pub metadata_known: bool,
    pub metainfo: Option<TorrentMetainfo>,
    raw_info_len: Option<u32>,
    piece_length: u32,
    symlink_file_indices: Vec<usize>,
    persisted_tracker_tiers: Vec<Vec<String>>,
    persisted_piece_layers: Vec<([u8; 32], Vec<[u8; 32]>)>,
    pub built_layout: Option<BuiltTorrentLayout>,
    pub disk_registered: bool,
    pub metadata_assembler: Option<MetadataAssembler>,
    bep9_parse_in_flight: bool,
    metadata_rejected_peers: HashSet<PeerKey>,
    metadata_max_size: u32,
    pub picker: Option<PiecePicker>,
    pub have_bits: Vec<u8>,
    pub smart_ban: SmartBan,
    pending_piece_blocks: HashMap<u32, HashMap<u32, (PeerKey, [u8; 32])>>,
    verifying_pieces: HashSet<u32>,
    awaiting_v2_isolation: HashSet<u32>,
    reading_v2_isolation: HashSet<u32>,
    awaiting_v2_piece_roots: HashSet<u32>,
    /// Peers skipped for BEP 52 hash requests until the stored monotonic time (rejected a request
    /// or let one time out). Entries expire; see [`BEP52_HASH_PEER_EXCLUSION_MS`].
    hash_rejected_peers: HashMap<PeerKey, u64>,
    pending_hash_requests: PendingHashReqMap,
    v2_block_hashes_cache: HashMap<u32, Vec<[u8; 32]>>,
    v2_piece_roots_cache: HashMap<u32, [u8; 32]>,
    pub peer_table: PeerTable,
    pub active_peers: HashMap<PeerKey, ActivePeerHandle>,
    pub choker: ChokeEngine,
    pub super_seed: Option<SuperSeedState>,
    pub holepunch: HolepunchManager,
    pub tracker_state: Option<TrackerSwarmState>,
    pub web_seeds: Vec<String>,
    magnet_tracker_tiers: Vec<Vec<String>>,
    select_only_files: Vec<RangeInclusive<u32>>,
    pub uploaded_delta: u64,
    pub downloaded_delta: u64,
    pub left_bytes: u64,
    pub seeding_started_ms: Option<u64>,
    pub inactive_seeding_started_ms: Option<u64>,
    last_choke_ms: u64,
    last_pex_broadcast_ms: u64,
    last_lsd_ms: u64,
    last_dht_lookup_ms: u64,
    last_dial_ms: u64,
    last_rate_tick_ms: u64,
    last_clock_ms: u64,
    pub queue_position: u32,
    pub force_start: bool,
    pub share_limit: Option<ShareLimitPolicy>,
    pub pause_on_metadata: bool,
    pub awaiting_file_selection: bool,
    pub final_save_path: Option<String>,
    pub quarantine_reason: Option<String>,
    warnings: Vec<String>,
    pub promotion_in_flight: bool,
    pub post_completion_verify_seq: u64,
    category: Option<String>,
    tags: Vec<String>,
    magnet_raw_uri: Option<String>,
    stamped_motw_files: HashSet<usize>,
    tracker_key_secret: [u8; 32],
    config: SwarmInitConfig,
    rng: SimRng,
    /// Per-piece BEP 52 hash recovery progress (deadline, attempts, outstanding request).
    hash_recovery: HashMap<(u32, HashRecoveryKind), HashRecovery>,
    /// Deadline of every outstanding BEP 52 `HashRequest`, keyed by `(peer, request)`.
    hash_request_deadlines: HashMap<(PeerKey, PendingHashReqKey), u64>,
    /// `true` when [`Self::web_seeds`] did not come from a `.torrent` file added in this
    /// session: magnet `ws=` parameters, or a torrent restored from persisted state whose origin
    /// is not recorded (treated as magnet-origin, the restrictive default).
    web_seeds_from_magnet: bool,
    file_remaps: BTreeMap<u32, String>,
    unverified_upload_bits: Option<Vec<u8>>,
    lazy_verifying_pieces: HashSet<u32>,
    lazy_upload_waiters: HashMap<u32, Vec<(PeerKey, u32, u32, bool)>>,
    /// Pieces locked by a transient disk `write_block` error, mapped to `(retry_at_ms, attempts)`.
    write_failed_pieces: HashMap<u32, (u64, u8)>,
    rate_trackers: Option<Box<TorrentRateTrackers>>,
    last_tick_timed_out_requests: usize,
}

/// Identity & path tuple passed into [`TorrentSwarm`] constructors.
#[derive(Clone, Debug)]
pub struct SwarmIdentity {
    pub id: TorrentId,
    pub generation: u64,
    pub local_peer_id: PeerId,
    pub save_path: String,
}

impl TorrentSwarm {
    /// Returns whether this swarm holds active 1 Hz rate smoothing trackers.
    #[must_use]
    pub const fn has_active_rate_trackers(&self) -> bool {
        self.rate_trackers.is_some()
    }

    /// Takes and clears the count of timed-out block requests from the most recent `on_tick`.
    pub fn take_last_tick_timed_out_requests(&mut self) -> usize {
        std::mem::take(&mut self.last_tick_timed_out_requests)
    }

    /// Formats a redacted single-line transfer telemetry summary for runtime Debug Mode logs.
    #[must_use]
    pub fn debug_transfer_summary(&self, now_ms: u64) -> String {
        let mut unchoked = 0_usize;
        let mut interested = 0_usize;
        let mut peer_choking = 0_usize;
        let mut seeds = 0_usize;
        let mut encrypted = 0_usize;
        let mut inflight_sum = 0_usize;
        let mut pipeline_cap_sum = 0_usize;
        let mut peer_dl_sum = 0_u64;
        let mut peer_ul_sum = 0_u64;
        for peer in self.active_peers.values() {
            if !peer.peer_choking {
                unchoked = unchoked.saturating_add(1);
                pipeline_cap_sum = pipeline_cap_sum.saturating_add(peer.max_pipeline);
            } else {
                peer_choking = peer_choking.saturating_add(1);
            }
            if peer.am_interested {
                interested = interested.saturating_add(1);
            }
            if peer.counted_as_seed_in_picker || peer.upload_only || peer.bitfield.is_seed() {
                seeds = seeds.saturating_add(1);
            }
            if peer.encrypted {
                encrypted = encrypted.saturating_add(1);
            }
            inflight_sum = inflight_sum.saturating_add(peer.in_flight_requests);
            peer_dl_sum = peer_dl_sum.saturating_add(peer.dl_rate.rate_bps(now_ms));
            peer_ul_sum = peer_ul_sum.saturating_add(peer.ul_rate.rate_bps(now_ms));
        }
        let (dl_bps, ul_bps) = if let Some(ref rt) = self.rate_trackers {
            (rt.published_dl_bps(), rt.published_ul_bps())
        } else {
            (peer_dl_sum, peer_ul_sum)
        };
        let (num_have, num_pieces, num_partials, partial_bytes, max_partial_bytes, is_finished) =
            if let Some(ref picker) = self.picker {
                (
                    picker.num_have(),
                    picker.num_pieces(),
                    picker.num_partials(),
                    picker.partial_bytes(),
                    picker.max_partial_bytes(),
                    picker.is_finished(),
                )
            } else {
                (0, 0, 0, 0, 0, false)
            };
        let state = if !self.metadata_known {
            "metadata"
        } else if self.paused {
            "paused"
        } else if self.queue_paused {
            "queued"
        } else if self.rechecking {
            "checking"
        } else if is_finished {
            "seeding"
        } else {
            "downloading"
        };
        format!(
            "transfer tick id={} state={} progress={}/{} left={}B dl={}B/s ul={}B/s peers={}(unchoked={} interested={} choking={} seeds={} enc={}) table={} inflight={}/{} partials={}({}B/{}B) write_retry={} hash_stalled={} metadata={}",
            self.id.0,
            state,
            num_have,
            num_pieces,
            self.left_bytes,
            dl_bps,
            ul_bps,
            self.active_peers.len(),
            unchoked,
            interested,
            peer_choking,
            seeds,
            encrypted,
            self.peer_table.len(),
            inflight_sum,
            pipeline_cap_sum,
            num_partials,
            partial_bytes,
            max_partial_bytes,
            self.write_failed_pieces.len(),
            self.hash_stalled_piece_count(),
            self.metadata_known,
        )
    }

    /// Returns this swarm's active [`PrivacyPolicy`].
    #[must_use]
    pub(crate) fn privacy_policy(&self) -> &PrivacyPolicy {
        &self.config.privacy
    }

    /// Creates a new torrent swarm from a complete [`TorrentMetainfo`] (`.torrent`).
    pub fn from_metainfo(
        ident: SwarmIdentity,
        metainfo: TorrentMetainfo,
        resume: Option<&TorrentResumeRecord>,
        initial_peers: Vec<(SocketAddr, PeerSource)>,
        config: SwarmInitConfig,
        blocklist: &IpBlocklist,
        now_ms: u64,
    ) -> Result<(Self, Vec<SwarmEffect>), CoreError> {
        let SwarmIdentity {
            id,
            generation,
            local_peer_id,
            save_path,
        } = ident;
        let rng_seed = id.0 ^ generation.rotate_left(17) ^ now_ms.wrapping_mul(0x9E37_79B9);
        let mut rng = SimRng::from_seed(rng_seed);

        let info_hashes = metainfo.info_hashes;
        let is_private = metainfo.is_private;
        let name = metainfo.name.clone();
        let web_seeds = metainfo.web_seeds.clone();
        let has_initial_file_priorities = config.initial_file_priorities.is_some();
        let file_remaps: BTreeMap<u32, String> =
            resume.map(|r| r.file_remaps.clone()).unwrap_or_default();
        let mut built = build_torrent_layout_with_remaps(
            id,
            &save_path,
            &metainfo,
            config.initial_file_priorities.as_deref(),
            (!file_remaps.is_empty()).then_some(&file_remaps),
        )?;

        let total_size = built.storage.total_size;
        let num_pieces = built.storage.num_pieces();
        let have_bits = if let Some(rec) = resume
            && let Ok(loaded) = CompactBitfield::from_bytes(num_pieces, rec.have_bitfield.clone())
        {
            loaded.into_bytes()
        } else {
            CompactBitfield::new(num_pieces).into_bytes()
        };
        let has_pad_bytes = built.pad_bytes_per_piece.iter().any(|&p| p > 0);
        let all_have = PiecePicker::all_have_bitfield(num_pieces, &have_bits);

        let mut picker_cfg = config.picker_config.clone();
        apply_default_partial_headroom(&mut picker_cfg, metainfo.piece_length);
        if is_private {
            picker_cfg.auto_sequential_threshold = None;
        }

        let mut picker = if all_have && !has_pad_bytes {
            PiecePicker::new_seed(total_size, metainfo.piece_length, picker_cfg).map_err(|e| {
                CoreError::Metainfo(bt_metainfo::MetainfoError::InvalidV2Layout(e.to_string()))
            })?
        } else {
            let mut p =
                PiecePicker::new(total_size, metainfo.piece_length, picker_cfg).map_err(|e| {
                    CoreError::Metainfo(bt_metainfo::MetainfoError::InvalidV2Layout(e.to_string()))
                })?;
            if config.prioritize_container_headers && !all_have {
                p.set_header_pieces(compute_container_header_pieces(
                    &built.storage,
                    config.container_header_bytes,
                ));
            }
            for (idx, &pad) in built.pad_bytes_per_piece.iter().enumerate() {
                if pad > 0
                    && let Ok(p_u32) = u32::try_from(idx)
                {
                    let _ = p.set_pad_bytes(p_u32, pad);
                }
            }
            p.apply_have_bitfield(&have_bits);
            p
        };
        picker.set_sequential_mode(config.sequential);
        let left_bytes = total_size.saturating_sub(picker.have_bytes());

        let mut peer_table = PeerTable::new(config.max_peers_per_torrent);
        for (addr, src) in initial_peers {
            if !is_private || src == PeerSource::Tracker {
                let _ = peer_table.insert_or_get(addr, src, blocklist);
            }
        }

        let tracker_key_secret = match config.tracker_key_secret {
            Some(s) => s,
            None => {
                let mut secret = [0_u8; 32];
                getrandom::fill(&mut secret).map_err(|_| {
                    CoreError::Net(NetError::PolicyRejected(
                        "OS CSPRNG unavailable for tracker key secret".to_owned(),
                    ))
                })?;
                secret
            }
        };

        let mut warnings = Vec::new();
        if let Some(w) = metainfo.public_passkeyed_trackers_warning() {
            warnings.push(w);
        }

        let mut tracker_state = TrackerSwarmState::new_with_scope(
            TrackerSwarmConfig {
                info_hashes,
                peer_id: local_peer_id,
                is_private,
                left: left_bytes,
                raw_tiers: metainfo.tracker_tiers.clone(),
                listen_endpoints: config.listen_endpoints.clone(),
            },
            &mut rng,
            now_ms,
            tracker_key_secret,
            config.compartment_tag.clone(),
        );
        if !is_private {
            tracker_state.set_announce_policy(true, false);
            if !config.global_public_trackers.is_empty() {
                let _ = tracker_state
                    .add_global_public_trackers(config.global_public_trackers.clone(), now_ms);
            }
        }

        let super_seed = if config.super_seeding {
            Some(SuperSeedState::new(num_pieces))
        } else {
            None
        };

        let seeding_started_ms = if picker.is_finished() {
            Some(now_ms)
        } else {
            None
        };

        let storage_layout = built.storage.clone();
        // `BtDiskEngine` owns the authoritative `piece_expectations` for hashing; shed duplicate
        // per-piece vectors from swarm state so 10k-torrent memory stays lean.
        built.storage.piece_expectations = Vec::new();
        built.pad_bytes_per_piece = Vec::new();
        let mut effects = vec![
            SwarmEffect::RegisterDiskLayout {
                id,
                generation,
                layout: storage_layout,
            },
            SwarmEffect::EmitEvent(SwarmEvent::TorrentAdded { id, info_hashes }),
        ];

        let raw_info_len = u32::try_from(metainfo.raw_info_bytes.len()).ok();
        let piece_length = metainfo.piece_length;
        let symlink_file_indices: Vec<usize> = metainfo
            .files
            .iter()
            .enumerate()
            .filter(|(_, f)| f.is_symlink())
            .map(|(i, _)| i)
            .collect();
        let persisted_tracker_tiers = metainfo.tracker_tiers.clone();
        let persisted_piece_layers: Vec<([u8; 32], Vec<[u8; 32]>)> = metainfo
            .piece_layers
            .iter()
            .map(|(root, layer)| (*root, layer.clone()))
            .collect();
        // A torrent added from a `.torrent` file in this session owns its `url-list`. One rebuilt
        // from persisted state (`resume` present) may have been a magnet whose `ws=` seeds were
        // persisted with it, so it is magnet-origin unless the persisted origin says otherwise.
        let web_seeds_from_magnet = config
            .initial_web_seeds_from_magnet
            .unwrap_or(resume.is_some());
        let unverified_upload_bits = normalize_unverified_upload_bits(
            config.initial_unverified_upload_bits.as_deref(),
            &have_bits,
        );

        let mut swarm = Self {
            id,
            generation,
            info_hashes,
            local_peer_id,
            name,
            save_path,
            is_private,
            paused: resume.is_some_and(|r| r.paused)
                || config.initial_paused
                || config.initial_awaiting_file_selection,
            queue_paused: false,
            rechecking: false,
            deferred_recheck_pending: false,
            paused_for_exit_change: false,
            exit_rotation_resume_at_ms: None,
            super_seeding: config.super_seeding,
            metadata_known: true,
            metainfo: Some(metainfo),
            raw_info_len,
            piece_length,
            symlink_file_indices,
            persisted_tracker_tiers,
            persisted_piece_layers,
            built_layout: Some(built),
            disk_registered: true,
            metadata_assembler: None,
            bep9_parse_in_flight: false,
            metadata_rejected_peers: HashSet::new(),
            metadata_max_size: config.max_metadata_size,
            picker: Some(picker),
            have_bits,
            smart_ban: SmartBan::default(),
            pending_piece_blocks: HashMap::new(),
            verifying_pieces: HashSet::new(),
            awaiting_v2_isolation: HashSet::new(),
            reading_v2_isolation: HashSet::new(),
            awaiting_v2_piece_roots: HashSet::new(),
            hash_rejected_peers: HashMap::new(),
            pending_hash_requests: HashMap::new(),
            v2_block_hashes_cache: HashMap::new(),
            v2_piece_roots_cache: HashMap::new(),
            peer_table,
            active_peers: HashMap::new(),
            choker: ChokeEngine::new(config.choke_config.clone()),
            super_seed,
            holepunch: HolepunchManager::new(config.holepunch_enabled, config.session.stealth_mode),
            tracker_state: Some(tracker_state),
            web_seeds,
            magnet_tracker_tiers: Vec::new(),
            select_only_files: Vec::new(),
            uploaded_delta: resume.map_or(0, |r| r.uploaded_delta),
            downloaded_delta: resume.map_or(0, |r| r.downloaded_delta),
            left_bytes,
            seeding_started_ms,
            inactive_seeding_started_ms: None,
            last_choke_ms: now_ms,
            last_pex_broadcast_ms: now_ms,
            last_lsd_ms: 0,
            last_dht_lookup_ms: 0,
            last_dial_ms: 0,
            last_rate_tick_ms: now_ms,
            last_clock_ms: now_ms,
            queue_position: config.queue_position,
            force_start: config.force_start,
            share_limit: config.share_limit,
            pause_on_metadata: config.pause_on_metadata,
            awaiting_file_selection: config.initial_awaiting_file_selection,
            final_save_path: config.initial_final_save_path.clone(),
            quarantine_reason: config.initial_quarantine_reason.clone(),
            warnings,
            promotion_in_flight: false,
            post_completion_verify_seq: 0,
            category: resume.and_then(|r| r.category.clone()),
            tags: resume.map_or_else(Vec::new, |r| r.tags.clone()),
            magnet_raw_uri: None,
            stamped_motw_files: HashSet::new(),
            tracker_key_secret,
            config,
            rng,
            hash_recovery: HashMap::new(),
            hash_request_deadlines: HashMap::new(),
            web_seeds_from_magnet,
            file_remaps,
            unverified_upload_bits,
            lazy_verifying_pieces: HashSet::new(),
            lazy_upload_waiters: HashMap::new(),
            write_failed_pieces: HashMap::new(),
            rate_trackers: None,
            last_tick_timed_out_requests: 0,
        };

        if has_initial_file_priorities {
            swarm.sync_picker_priorities_from_storage();
        }
        if resume.is_some() {
            effects.push(SwarmEffect::PersistResume(swarm.build_resume_record()));
        }
        if !swarm.paused {
            swarm.schedule_discovery_on_start(now_ms, &mut effects);
        }
        Ok((swarm, effects))
    }

    /// Creates a new magnet torrent swarm awaiting BEP 9 `ut_metadata` completion.
    pub fn from_magnet(
        ident: SwarmIdentity,
        magnet: MagnetUri,
        config: SwarmInitConfig,
        blocklist: &IpBlocklist,
        now_ms: u64,
    ) -> (Self, Vec<SwarmEffect>) {
        let SwarmIdentity {
            id,
            generation,
            local_peer_id,
            save_path,
        } = ident;
        let rng_seed = id.0 ^ generation.rotate_left(17) ^ now_ms.wrapping_mul(0x517C_C1B7);
        let mut rng = SimRng::from_seed(rng_seed);
        let info_hashes = magnet.info_hashes;
        let name = magnet
            .display_name
            .clone()
            .unwrap_or_else(|| format!("{:02x?}", info_hashes.primary_v1_or_truncated().0));

        let mut peer_table = PeerTable::new(config.max_peers_per_torrent);
        for &addr in &magnet.peers {
            let _ = peer_table.insert_or_get(addr, PeerSource::MagnetHint, blocklist);
        }

        let tracker_key_secret = match config.tracker_key_secret {
            Some(s) => s,
            None => {
                let mut secret = [0_u8; 32];
                if getrandom::fill(&mut secret).is_err() {
                    panic!("OS CSPRNG unavailable for tracker key secret");
                }
                secret
            }
        };

        let mut tracker_state = TrackerSwarmState::new_with_scope(
            TrackerSwarmConfig {
                info_hashes,
                peer_id: local_peer_id,
                is_private: false,
                left: 1, // unknown until metadata arrives
                raw_tiers: magnet.tracker_tiers.clone(),
                listen_endpoints: config.listen_endpoints.clone(),
            },
            &mut rng,
            now_ms,
            tracker_key_secret,
            config.compartment_tag.clone(),
        );
        tracker_state.set_announce_policy(true, false);
        if magnet.tracker_tiers.is_empty() && !config.global_public_trackers.is_empty() {
            let _ = tracker_state
                .add_global_public_trackers(config.global_public_trackers.clone(), now_ms);
        }

        let assembler = MetadataAssembler::new(info_hashes, config.max_metadata_size);
        let mut effects = vec![SwarmEffect::EmitEvent(SwarmEvent::TorrentAdded {
            id,
            info_hashes,
        })];
        // SECURITY: persisted in plaintext `torrent_extras:{id}`, so never store `tr=`/`ws=` here;
        // tracker tiers and web seeds are restored from the encrypted vault instead.
        let magnet_raw_uri = Some(bt_metainfo::make_magnet_uri_with_options(&magnet, true));

        let mut swarm = Self {
            id,
            generation,
            info_hashes,
            local_peer_id,
            name,
            save_path,
            is_private: false,
            paused: config.initial_paused,
            queue_paused: false,
            rechecking: false,
            deferred_recheck_pending: false,
            paused_for_exit_change: false,
            exit_rotation_resume_at_ms: None,
            super_seeding: config.super_seeding,
            metadata_known: false,
            metainfo: None,
            raw_info_len: None,
            piece_length: 0,
            symlink_file_indices: Vec::new(),
            persisted_tracker_tiers: Vec::new(),
            persisted_piece_layers: Vec::new(),
            built_layout: None,
            disk_registered: false,
            metadata_assembler: Some(assembler),
            bep9_parse_in_flight: false,
            metadata_rejected_peers: HashSet::new(),
            metadata_max_size: config.max_metadata_size,
            picker: None,
            have_bits: Vec::new(),
            smart_ban: SmartBan::default(),
            pending_piece_blocks: HashMap::new(),
            verifying_pieces: HashSet::new(),
            awaiting_v2_isolation: HashSet::new(),
            reading_v2_isolation: HashSet::new(),
            awaiting_v2_piece_roots: HashSet::new(),
            hash_rejected_peers: HashMap::new(),
            pending_hash_requests: HashMap::new(),
            v2_block_hashes_cache: HashMap::new(),
            v2_piece_roots_cache: HashMap::new(),
            peer_table,
            active_peers: HashMap::new(),
            choker: ChokeEngine::new(config.choke_config.clone()),
            super_seed: None,
            holepunch: HolepunchManager::new(config.holepunch_enabled, config.session.stealth_mode),
            tracker_state: Some(tracker_state),
            web_seeds: magnet.web_seeds,
            magnet_tracker_tiers: magnet.tracker_tiers,
            select_only_files: magnet.select_only,
            uploaded_delta: 0,
            downloaded_delta: 0,
            left_bytes: 0,
            seeding_started_ms: None,
            inactive_seeding_started_ms: None,
            last_choke_ms: now_ms,
            last_pex_broadcast_ms: now_ms,
            last_lsd_ms: 0,
            last_dht_lookup_ms: 0,
            last_dial_ms: 0,
            last_rate_tick_ms: now_ms,
            last_clock_ms: now_ms,
            queue_position: config.queue_position,
            force_start: config.force_start,
            share_limit: config.share_limit,
            pause_on_metadata: config.pause_on_metadata,
            awaiting_file_selection: false,
            final_save_path: config.initial_final_save_path.clone(),
            quarantine_reason: config.initial_quarantine_reason.clone(),
            warnings: Vec::new(),
            promotion_in_flight: false,
            post_completion_verify_seq: 0,
            category: None,
            tags: Vec::new(),
            magnet_raw_uri,
            stamped_motw_files: HashSet::new(),
            tracker_key_secret,
            config,
            rng,
            hash_recovery: HashMap::new(),
            hash_request_deadlines: HashMap::new(),
            web_seeds_from_magnet: true,
            file_remaps: BTreeMap::new(),
            unverified_upload_bits: None,
            lazy_verifying_pieces: HashSet::new(),
            lazy_upload_waiters: HashMap::new(),
            write_failed_pieces: HashMap::new(),
            rate_trackers: None,
            last_tick_timed_out_requests: 0,
        };

        if !swarm.paused {
            swarm.schedule_discovery_on_start(now_ms, &mut effects);
        }
        (swarm, effects)
    }

    fn schedule_discovery_on_start(&mut self, now_ms: u64, effects: &mut Vec<SwarmEffect>) {
        if !self.is_private {
            self.last_dht_lookup_ms = now_ms;
            effects.push(SwarmEffect::SendDhtGetPeers {
                id: self.id,
                info_hash: self.info_hashes.primary_v1_or_truncated(),
                is_private: false,
            });
            if self.config.lsd_enabled {
                self.last_lsd_ms = now_ms;
                effects.push(SwarmEffect::BroadcastLsd {
                    id: self.id,
                    info_hash: self.info_hashes.primary_v1_or_truncated(),
                    is_private: false,
                });
            }
        }
        let candidates = self.peer_table.select_connect_candidates_filtered(
            now_ms,
            5_000,
            16,
            self.is_full_seed(),
        );
        if !candidates.is_empty() {
            for &(pk, _) in &candidates {
                if let Some(entry) = self.peer_table.get_mut(pk) {
                    entry.state = PeerConnState::Connecting;
                    entry.last_attempt_ms = Some(now_ms);
                }
            }
            effects.push(SwarmEffect::DialPeers(candidates));
        }
    }

    /// Builds a [`PeerDriverConfig`] matching current torrent metadata and privacy state.
    #[must_use]
    pub fn peer_driver_config(&self) -> PeerDriverConfig {
        let (num_pieces, piece_length, total_length) = if let Some(ref picker) = self.picker {
            (
                picker.num_pieces(),
                picker.piece_length(),
                picker.total_size(),
            )
        } else {
            (0, DEFAULT_MAX_METADATA_SIZE.min(16_384), 0)
        };
        PeerDriverConfig {
            mse_policy: self.config.session.mse_policy,
            metadata_known: self.metadata_known,
            num_pieces,
            piece_length,
            total_length,
            is_private: self.is_private,
            max_metadata_size: self.metadata_max_size,
            allow_local_holepunch: false,
            ..PeerDriverConfig::default()
        }
    }

    /// Builds a [`PeerDriverConfig`] for a specific `peer_key`, falling back to plaintext
    /// on retry only when [`MsePolicy::Preferred`] failed before BitTorrent handshake completion
    /// within the last [`MSE_FALLBACK_TTL_MS`] and never previously succeeded via MSE.
    #[must_use]
    pub fn peer_driver_config_for(&self, peer_key: PeerKey) -> PeerDriverConfig {
        self.peer_driver_config_for_at(peer_key, self.last_clock_ms)
    }

    /// Returns torrent-level metadata or security warnings (e.g. `private=0` passkeyed trackers).
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Records whether MSE encryption was actually initiated on `peer_key`'s transport.
    pub fn mark_peer_mse_attempted(&mut self, peer_key: PeerKey, attempted: bool) {
        if let Some(p) = self.active_peers.get_mut(&peer_key) {
            p.mse_attempted = attempted;
        }
    }

    /// Updates `ActivePeerHandle.encrypted` (and `mse_ever_succeeded` when `encrypted == true`)
    /// from live `WireEvents` notifications reported by the peer I/O task.
    pub fn record_peer_encryption_state(&mut self, peer_key: PeerKey, encrypted: bool) {
        if let Some(p) = self.active_peers.get_mut(&peer_key) {
            p.encrypted = encrypted;
            if encrypted {
                p.mse_attempted = true;
            }
        }
        if encrypted {
            self.record_peer_mse_established(peer_key);
        }
    }

    /// Updates live upload byte/rate telemetry when a peer block write completes.
    pub fn on_upload_completed(&mut self, peer_key: PeerKey, bytes: u64, now_ms: u64) {
        self.last_clock_ms = self.last_clock_ms.max(now_ms);
        self.uploaded_delta = self.uploaded_delta.saturating_add(bytes);
        if bytes > 0 {
            self.inactive_seeding_started_ms = None;
        }
        let mut peer_ul_bps = None;
        if let Some(p) = self.active_peers.get_mut(&peer_key) {
            p.ul_rate.record(bytes, now_ms);
            if bytes > 0 {
                peer_ul_bps = Some(p.ul_rate.rate_bps(now_ms));
            }
        }
        if let Some(entry) = self.peer_table.get_mut(peer_key) {
            entry.tx_bytes = entry.tx_bytes.saturating_add(bytes);
            if let Some(bps) = peer_ul_bps {
                entry.upload_rate_bps = bps;
            }
        }
        if bytes > 0 {
            let is_finished = self.picker.as_ref().is_some_and(PiecePicker::is_finished);
            let trackers = self
                .rate_trackers
                .get_or_insert_with(|| Box::new(TorrentRateTrackers::new(now_ms)));
            trackers.record_upload(
                bytes,
                now_ms,
                self.left_bytes,
                self.metadata_known,
                is_finished,
            );
        }
        if let Some(ref mut ts) = self.tracker_state {
            ts.record_session_traffic(bytes, 0, self.left_bytes);
        }
    }

    /// Marks `peer_key` as having established an MSE obfuscated transport session.
    pub fn record_peer_mse_established(&mut self, peer_key: PeerKey) {
        if let Some(p) = self.active_peers.get_mut(&peer_key) {
            p.encrypted = true;
        }
        if let Some(entry) = self.peer_table.get_mut(peer_key) {
            entry.supports_encryption = true;
            entry.mse_ever_succeeded = true;
            entry.mse_failed = false;
            entry.mse_failed_at_ms = None;
        }
    }

    /// Records that `peer_key` advertised MSE capability (BEP 10 `e=1` or PEX `0x01`),
    /// preventing future silent plaintext fallback on RST.
    pub fn record_peer_mse_advertised(&mut self, peer_key: PeerKey) {
        if let Some(entry) = self.peer_table.get_mut(peer_key) {
            entry.supports_encryption = true;
            entry.mse_advertised = true;
            entry.mse_failed = false;
            entry.mse_failed_at_ms = None;
        }
    }

    /// Time-aware variant of [`Self::peer_driver_config_for`] expiring `mse_failed` after [`MSE_FALLBACK_TTL_MS`]
    /// only when the peer has neither succeeded with MSE nor advertised MSE capability.
    #[must_use]
    pub fn peer_driver_config_for_at(&self, peer_key: PeerKey, now_ms: u64) -> PeerDriverConfig {
        let mut cfg = self.peer_driver_config();
        if cfg.mse_policy == MsePolicy::Preferred
            && let Some(entry) = self.peer_table.get(peer_key)
            && entry.mse_failed
            && !entry.is_mse_capable()
            && entry
                .mse_failed_at_ms
                .is_some_and(|failed_at| now_ms.saturating_sub(failed_at) < MSE_FALLBACK_TTL_MS)
        {
            cfg.mse_policy = MsePolicy::Disabled;
        }
        cfg
    }

    /// Returns a [`PeerHandshake`] configured with this torrent's handshake hash and privacy bits.
    #[must_use]
    pub fn local_handshake(&self) -> PeerHandshake {
        let is_v2 = matches!(
            self.info_hashes,
            InfoHashSet::V2(_) | InfoHashSet::Hybrid { .. }
        );
        PeerHandshake::new(
            self.info_hashes.primary_v1_or_truncated(),
            self.local_peer_id,
        )
        .with_dht(!self.is_private)
        .with_fast(true)
        .with_extended(true)
        .with_v2(is_v2)
    }

    /// Registers a newly connected active peer channel and runs initial handshake responses.
    pub fn on_peer_connected(
        &mut self,
        peer_key: PeerKey,
        addr: SocketAddr,
        transport: PeerTransportKind,
        encrypted: bool,
        tx: mpsc::Sender<PeerTxCmd>,
        now_ms: u64,
    ) -> Vec<SwarmEffect> {
        self.last_clock_ms = self.last_clock_ms.max(now_ms);
        let effects = Vec::new();
        if let Some(entry) = self.peer_table.get_mut(peer_key) {
            entry.state = PeerConnState::Connected;
            entry.connected_at_ms = Some(now_ms);
            entry.supports_encryption = encrypted;
            if transport == PeerTransportKind::Utp {
                entry.supports_utp = true;
            }
        }
        let num_pieces = self.picker.as_ref().map_or(0, PiecePicker::num_pieces);
        self.active_peers.insert(
            peer_key,
            ActivePeerHandle {
                key: peer_key,
                addr,
                transport,
                encrypted,
                mse_attempted: encrypted,
                tx,
                remote_handshake: None,
                bitfield: PeerBitfield::empty(num_pieces),
                counted_as_seed_in_picker: false,
                counted_in_picker: false,
                am_choking: true,
                am_interested: false,
                peer_choking: true,
                peer_interested: false,
                supports_ut_metadata: false,
                supports_ut_pex: false,
                supports_holepunch: false,
                upload_only: false,
                metadata_size_advertised: None,
                remote_allowed_fast: HashSet::new(),
                suggested_pieces: Vec::new(),
                in_flight_requests: 0,
                max_pipeline: DEFAULT_PEER_PIPELINE_DEPTH,
                remote_reqq: None,
                is_reverse: false,
                ewma_block_ms: None,
                ewma_dev_ms: None,
                pending_request_times: HashMap::new(),
                inflight_hash_requests: Arc::new(AtomicUsize::new(0)),
                inflight_ut_metadata_requests: Arc::new(AtomicUsize::new(0)),
                dl_rate: SlidingRateWindow::new(now_ms),
                ul_rate: SlidingRateWindow::new(now_ms),
                pending_upload_requests: VecDeque::new(),
                upload_inflight_bytes: 0,
                critical_sends_in_flight: Arc::new(AtomicUsize::new(0)),
            },
        );
        effects
    }

    /// Processes decoded wire events and direct-to-slab blocks from `peer_key`,
    /// honoring session `blocklist` (`UtPex`) and returning asynchronous shard effects.
    pub fn on_peer_wire_batch(
        &mut self,
        peer_key: PeerKey,
        events: Vec<PeerWireEvent>,
        blocks: Vec<ReceivedBlock>,
        policy: &CompartmentPolicy,
        blocklist: &IpBlocklist,
        now_ms: u64,
    ) -> Vec<SwarmEffect> {
        self.last_clock_ms = self.last_clock_ms.max(now_ms);
        let mut effects = Vec::new();
        for ev in events {
            self.handle_single_wire_event(peer_key, ev, policy, blocklist, now_ms, &mut effects);
            if !self.active_peers.contains_key(&peer_key) {
                return effects;
            }
        }
        for blk in blocks {
            self.on_piece_block_received(
                peer_key,
                blk.index,
                blk.begin,
                blk.payload,
                now_ms,
                &mut effects,
            );
            if !self.active_peers.contains_key(&peer_key) {
                break;
            }
        }
        effects
    }

    /// Processes decoded wire events from `peer_key`, honoring session `blocklist`.
    pub fn on_peer_events(
        &mut self,
        peer_key: PeerKey,
        events: Vec<PeerWireEvent>,
        policy: &CompartmentPolicy,
        blocklist: &IpBlocklist,
        now_ms: u64,
    ) -> Vec<SwarmEffect> {
        self.on_peer_wire_batch(peer_key, events, Vec::new(), policy, blocklist, now_ms)
    }

    fn handle_single_wire_event(
        &mut self,
        peer_key: PeerKey,
        ev: PeerWireEvent,
        policy: &CompartmentPolicy,
        blocklist: &IpBlocklist,
        now_ms: u64,
        effects: &mut Vec<SwarmEffect>,
    ) {
        match ev {
            PeerWireEvent::HandshakeCompleted(hs) => {
                let supports_v2 = hs.supports_v2();
                let is_encrypted = if let Some(p) = self.active_peers.get_mut(&peer_key) {
                    p.remote_handshake = Some(hs);
                    p.encrypted
                } else {
                    false
                };
                if is_encrypted && let Some(entry) = self.peer_table.get_mut(peer_key) {
                    entry.mse_ever_succeeded = true;
                    entry.mse_failed = false;
                    entry.mse_failed_at_ms = None;
                }
                if supports_v2 {
                    // A new eligible v2 peer: pieces parked without a live hash request (their
                    // peer left, rejected, timed out, or none was eligible) can be asked again.
                    self.redrive_unattached_hash_recovery(now_ms, effects);
                }
                let meta_sz = self.raw_info_len.or_else(|| {
                    self.metainfo
                        .as_ref()
                        .and_then(|m| u32::try_from(m.raw_info_bytes.len()).ok())
                });
                let (listen_p, client_v) = if self.config.session.stealth_mode && !self.is_private {
                    (None, None)
                } else {
                    let listen_p = if compartment_hides_local_ip(policy) {
                        None
                    } else {
                        (self.config.listen_port > 0).then_some(self.config.listen_port)
                    };
                    (listen_p, Some(DISKRETE_BEP10_CLIENT_VERSION.to_owned()))
                };
                let upload_only = self.picker.as_ref().is_some_and(PiecePicker::is_finished);
                effects.push(SwarmEffect::SendPeerCmd(
                    peer_key,
                    PeerTxCmd::SendExtendedHandshake {
                        metadata_size: meta_sz,
                        listen_port: listen_p,
                        client_version: client_v,
                        upload_only: Some(upload_only),
                    },
                ));

                if self.metadata_known {
                    let have_count = self.picker.as_ref().map_or(0, PiecePicker::num_have);
                    effects.push(SwarmEffect::SendPeerCmd(
                        peer_key,
                        PeerTxCmd::SendOurBitfield {
                            have_bits: self.have_bits.clone(),
                            have_count,
                            super_seeding: self.super_seeding,
                        },
                    ));
                    effects.push(SwarmEffect::SendPeerCmd(
                        peer_key,
                        PeerTxCmd::SendAllowedFast,
                    ));
                }
            }
            PeerWireEvent::ExtendedHandshake(ext) => {
                if let Some(p) = self.active_peers.get_mut(&peer_key) {
                    p.supports_ut_metadata =
                        ext.m.get("ut_metadata").copied().is_some_and(|id| id != 0);
                    p.supports_ut_pex = ext.m.get("ut_pex").copied().is_some_and(|id| id != 0);
                    p.supports_holepunch =
                        ext.m.get("ut_holepunch").copied().is_some_and(|id| id != 0);
                    p.metadata_size_advertised = ext.metadata_size;
                    if let Some(uo) = ext.upload_only {
                        p.upload_only = uo;
                    }
                    if let Some(reqq) = ext.reqq {
                        let cap = usize::try_from(reqq)
                            .unwrap_or(MAX_PEER_PIPELINE_DEPTH)
                            .clamp(1, MAX_PEER_PIPELINE_DEPTH);
                        p.remote_reqq = Some(cap);
                        p.max_pipeline = p.max_pipeline.min(cap).max(1);
                    }
                }
                if let Some(entry) = self.peer_table.get_mut(peer_key) {
                    entry.supports_holepunch =
                        ext.m.get("ut_holepunch").copied().is_some_and(|id| id != 0);
                    if ext.prefers_encryption == Some(true) {
                        entry.supports_encryption = true;
                        entry.mse_advertised = true;
                        entry.mse_failed = false;
                        entry.mse_failed_at_ms = None;
                    }
                    if let Some(uo) = ext.upload_only {
                        entry.upload_only = uo;
                    }
                }
                if ext.upload_only == Some(true) && self.is_full_seed() {
                    self.disconnect_seed_to_seed_peer(peer_key, effects);
                    return;
                }

                if !self.metadata_known
                    && let Some(sz) = ext.metadata_size
                {
                    if sz == 0 || sz > self.metadata_max_size {
                        // Hostile `metadata_size` advertisement: reject without allocating.
                        self.ban_and_disconnect_peer(
                            peer_key,
                            format!(
                                "hostile metadata_size {sz} > cap {}",
                                self.metadata_max_size
                            ),
                            effects,
                        );
                        return;
                    }
                    if let Some(ref mut asm) = self.metadata_assembler {
                        if let Err(err) = asm.announce_size(sz) {
                            self.ban_and_disconnect_peer(peer_key, err.to_string(), effects);
                            return;
                        }
                        self.request_next_metadata_for_peer(peer_key, now_ms, effects);
                    }
                }
            }
            PeerWireEvent::UtMetadata(msg) => {
                self.handle_ut_metadata(peer_key, msg, policy, now_ms, effects);
            }
            PeerWireEvent::UtPex(pex) => {
                if self.is_private {
                    self.ban_and_disconnect_peer(
                        peer_key,
                        "ut_pex received on private=1 torrent".to_owned(),
                        effects,
                    );
                    return;
                }
                let mut inserted_any = false;
                for p in pex.filtered_added() {
                    if let Some(pk) =
                        self.peer_table
                            .insert_or_get(p.addr, PeerSource::Pex, blocklist)
                    {
                        inserted_any = true;
                        if (p.flags.0 & bt_wire::PexFlags::ENCRYPTION) != 0 {
                            self.record_peer_mse_advertised(pk);
                        }
                        if (p.flags.0 & bt_wire::PexFlags::SEED) != 0
                            && let Some(entry) = self.peer_table.get_mut(pk)
                            && entry.state == PeerConnState::Candidate
                        {
                            entry.pex_seed_hint = true;
                        }
                        if (p.flags.0 & bt_wire::PexFlags::UTP) != 0
                            && let Some(entry) = self.peer_table.get_mut(pk)
                        {
                            entry.supports_utp = true;
                        }
                    }
                }
                let is_finished = self.picker.as_ref().is_some_and(PiecePicker::is_finished);
                if inserted_any && !self.paused && !self.queue_paused && !is_finished {
                    let avail = self
                        .config
                        .max_peers_per_torrent
                        .saturating_sub(self.active_peers.len());
                    if avail > 0 {
                        let candidates =
                            self.peer_table
                                .select_connect_candidates(now_ms, 5_000, avail.min(16));
                        if !candidates.is_empty() {
                            for &(pk, _) in &candidates {
                                if let Some(e) = self.peer_table.get_mut(pk) {
                                    e.state = PeerConnState::Connecting;
                                    e.last_attempt_ms = Some(now_ms);
                                }
                            }
                            effects.push(SwarmEffect::DialPeers(candidates));
                        }
                    }
                }
            }
            PeerWireEvent::UploadOnly(uo) => {
                if let Some(p) = self.active_peers.get_mut(&peer_key) {
                    p.upload_only = uo;
                }
                if let Some(e) = self.peer_table.get_mut(peer_key) {
                    e.upload_only = uo;
                }
                if uo && self.is_full_seed() {
                    self.disconnect_seed_to_seed_peer(peer_key, effects);
                }
            }
            PeerWireEvent::Choke => {
                if let Some(p) = self.active_peers.get_mut(&peer_key) {
                    p.peer_choking = true;
                    p.in_flight_requests = 0;
                    p.pending_request_times.clear();
                }
                if let Some(entry) = self.peer_table.get_mut(peer_key) {
                    entry.has_pending_request_since_ms = None;
                }
                if let Some(ref mut picker) = self.picker {
                    picker.abort_peer_requests(peer_key.0);
                }
                self.refill_all_pipelines(now_ms, effects);
            }
            PeerWireEvent::Unchoke => {
                if let Some(p) = self.active_peers.get_mut(&peer_key) {
                    p.peer_choking = false;
                }
                self.fill_peer_pipeline(peer_key, now_ms, effects);
            }
            PeerWireEvent::Interested => {
                if let Some(p) = self.active_peers.get_mut(&peer_key) {
                    p.peer_interested = true;
                }
                let currently_unchoked =
                    self.active_peers.values().filter(|p| !p.am_choking).count();
                let limit = self.choker.config().unchoke_slots.max(1);
                if currently_unchoked < limit
                    && let Some(p) = self.active_peers.get_mut(&peer_key)
                    && p.am_choking
                {
                    p.am_choking = false;
                    effects.push(SwarmEffect::SendPeerCmd(
                        peer_key,
                        PeerTxCmd::SetAmChoking(false),
                    ));
                }
            }
            PeerWireEvent::NotInterested => {
                if let Some(p) = self.active_peers.get_mut(&peer_key) {
                    p.peer_interested = false;
                }
            }
            PeerWireEvent::BitfieldInitialized => {
                // Handled when peer sends Bitfield/HaveAll/HaveNone via driver; update picker refcounts
                // once metadata is known.
                self.refresh_peer_interested_and_pipeline(peer_key, now_ms, effects);
            }
            PeerWireEvent::Have(piece) => {
                self.on_peer_have_piece(peer_key, piece, now_ms, effects);
            }
            PeerWireEvent::LtDontHave(piece) => {
                self.on_peer_donthave_piece(peer_key, piece, now_ms, effects);
            }
            PeerWireEvent::AllowedFast(piece) => {
                let in_range = self
                    .picker
                    .as_ref()
                    .is_none_or(|picker| piece < picker.num_pieces());
                let inserted = if in_range && let Some(p) = self.active_peers.get_mut(&peer_key) {
                    p.remote_allowed_fast.len() < 1024 && p.remote_allowed_fast.insert(piece)
                } else {
                    false
                };
                if inserted {
                    self.fill_peer_pipeline(peer_key, now_ms, effects);
                }
            }
            PeerWireEvent::SuggestPiece(piece) => {
                if let Some(p) = self.active_peers.get_mut(&peer_key)
                    && p.suggested_pieces.len() < 16
                    && !p.suggested_pieces.contains(&piece)
                {
                    p.suggested_pieces.push(piece);
                }
            }
            PeerWireEvent::RejectRequest {
                index,
                begin,
                length: _,
            } => {
                let blk_sz = self.config.picker_config.block_size.max(1);
                let block_idx = begin.checked_div(blk_sz).unwrap_or(0);
                if let Some(ref mut picker) = self.picker {
                    picker.abort_download(index, block_idx, peer_key.0);
                }
                let oldest_pending = if let Some(p) = self.active_peers.get_mut(&peer_key) {
                    p.in_flight_requests = p.in_flight_requests.saturating_sub(1);
                    p.pending_request_times.remove(&(index, begin));
                    p.pending_request_times.values().copied().min()
                } else {
                    None
                };
                if let Some(entry) = self.peer_table.get_mut(peer_key) {
                    entry.has_pending_request_since_ms = oldest_pending;
                }
                self.fill_peer_pipeline(peer_key, now_ms, effects);
            }
            PeerWireEvent::Piece { index, begin, data } => {
                self.on_piece_block_received(
                    peer_key,
                    index,
                    begin,
                    BlockPayload::Owned(data),
                    now_ms,
                    effects,
                );
            }
            PeerWireEvent::Request {
                index,
                begin,
                length,
                via_allowed_fast,
            } => {
                let allowed = self
                    .active_peers
                    .get(&peer_key)
                    .is_some_and(|p| !p.am_choking || via_allowed_fast);
                let have_it = self.picker.as_ref().is_some_and(|pk| pk.have_piece(index));
                if allowed && have_it {
                    // Pull-based upload: the request is queued here and its disk read is only
                    // issued while the peer's in-flight reply bytes are under the watermark.
                    if let Some(p) = self.active_peers.get_mut(&peer_key) {
                        p.pending_upload_requests.push_back((
                            index,
                            begin,
                            length,
                            via_allowed_fast,
                        ));
                    }
                    self.drive_peer_uploads(peer_key, effects);
                } else {
                    let supports_fast = self
                        .active_peers
                        .get(&peer_key)
                        .and_then(|p| p.remote_handshake.as_ref())
                        .is_some_and(PeerHandshake::supports_fast);
                    let reject_cmd = if supports_fast {
                        PeerTxCmd::SendMessage(PeerMessage::RejectRequest {
                            index,
                            begin,
                            length,
                        })
                    } else {
                        PeerTxCmd::ClearInboundRequest {
                            index,
                            begin,
                            length,
                        }
                    };
                    effects.push(SwarmEffect::SendPeerCmd(peer_key, reject_cmd));
                }
            }
            PeerWireEvent::UtHolepunch(hp) => {
                let lookup = |target: SocketAddr| -> Option<(u64, bool)> {
                    let entry = self.peer_table.get_by_addr(target)?;
                    if entry.state != PeerConnState::Connected {
                        return None;
                    }
                    let hp_sup = self
                        .active_peers
                        .get(&entry.key)
                        .is_some_and(|p| p.supports_holepunch);
                    Some((entry.key.0, hp_sup))
                };
                let from_addr = self
                    .active_peers
                    .get(&peer_key)
                    .map_or(SocketAddr::from(([0, 0, 0, 0], 0)), |p| p.addr);
                let actions = self.holepunch.on_message(
                    policy,
                    self.is_private,
                    (peer_key.0, from_addr),
                    hp,
                    lookup,
                    now_ms,
                );
                for act in actions {
                    match act {
                        HolepunchAction::SendToPeer {
                            peer_key: dst_key,
                            msg,
                        } => {
                            effects.push(SwarmEffect::SendPeerCmd(
                                PeerKey(dst_key),
                                PeerTxCmd::SendUtHolepunch(msg),
                            ));
                        }
                        HolepunchAction::DialUtp { target } => {
                            effects.push(SwarmEffect::DialHolepunchUtp(target));
                        }
                    }
                }
            }
            PeerWireEvent::HashRequest {
                pieces_root,
                base_layer,
                index,
                length,
                proof_layers,
            } => {
                let supports_v2 = self
                    .active_peers
                    .get(&peer_key)
                    .and_then(|p| p.remote_handshake.as_ref())
                    .is_some_and(PeerHandshake::supports_v2);
                let query = Bep52HashQuery {
                    base_layer,
                    index,
                    length,
                    proof_layers,
                };
                if supports_v2
                    && self.metadata_known
                    && self.piece_length > 0
                    && let Some(built) = self.built_layout.as_ref()
                    && built
                        .v2_files_for_root(&pieces_root)
                        .iter()
                        .any(|file_info| {
                            bep52_query_covered_pieces(
                                file_info,
                                self.piece_length,
                                self.config.picker_config.block_size.max(1),
                                query,
                            )
                            .is_some_and(|mut covered| covered.all(|gp| self.has_piece(gp)))
                        })
                {
                    effects.push(SwarmEffect::ServeHashRequest {
                        id: self.id,
                        generation: self.generation,
                        peer_key,
                        pieces_root,
                        base_layer,
                        index,
                        length,
                        proof_layers,
                    });
                } else {
                    effects.push(SwarmEffect::SendPeerCmd(
                        peer_key,
                        PeerTxCmd::SendMessage(PeerMessage::HashReject {
                            pieces_root,
                            base_layer,
                            index,
                            length,
                            proof_layers,
                        }),
                    ));
                }
            }
            PeerWireEvent::Hashes {
                pieces_root,
                base_layer,
                index,
                length,
                proof_layers,
                hashes,
            } => {
                self.on_bep52_hashes(
                    peer_key,
                    pieces_root,
                    base_layer,
                    index,
                    length,
                    proof_layers,
                    hashes,
                    effects,
                );
            }
            PeerWireEvent::HashReject {
                pieces_root,
                base_layer,
                index,
                length,
                proof_layers,
            } => {
                let key = (pieces_root, base_layer, index, length, proof_layers);
                if let Some(pending) = self.pending_hash_requests.get_mut(&peer_key) {
                    pending.remove(&key);
                }
                self.hash_request_deadlines.remove(&(peer_key, key));
                // Time-limited: the peer may hold the hashes later (it is still downloading), so
                // it becomes eligible again after `BEP52_HASH_PEER_EXCLUSION_MS`.
                self.hash_rejected_peers.insert(
                    peer_key,
                    now_ms.saturating_add(BEP52_HASH_PEER_EXCLUSION_MS),
                );
                // Rotate every piece that was waiting on this request to another eligible peer,
                // or release it to the picker when there is none / the retry budget is spent.
                self.redrive_unattached_hash_recovery(now_ms, effects);
            }
            PeerWireEvent::Cancel {
                index,
                begin,
                length,
            } => {
                // A request still waiting in the upload queue is simply forgotten; one whose read
                // was already issued is served (the peer tolerates a late block).
                if let Some(p) = self.active_peers.get_mut(&peer_key) {
                    p.pending_upload_requests
                        .retain(|&(i, b, l, _)| (i, b, l) != (index, begin, length));
                }
                if let Some(waiters) = self.lazy_upload_waiters.get_mut(&index) {
                    waiters.retain(|&(pk, b, l, _)| (pk, b, l) != (peer_key, begin, length));
                    if waiters.is_empty() {
                        self.lazy_upload_waiters.remove(&index);
                    }
                }
            }
            PeerWireEvent::KeepAlive
            | PeerWireEvent::Port(_)
            | PeerWireEvent::UnknownExtended { .. } => {}
        }
    }

    /// Returns the number of pieces still waiting for lazy verification before first upload.
    #[must_use]
    pub fn unverified_upload_piece_count(&self) -> u32 {
        self.unverified_upload_bits.as_ref().map_or(0, |bits| {
            bits.iter()
                .fold(0_u32, |acc, &b| acc.saturating_add(b.count_ones()))
        })
    }

    /// Issues disk reads for `peer_key`'s queued block requests while its in-flight reply bytes
    /// stay under [`PEER_UPLOAD_PIPELINE_WATERMARK_BYTES`], lazily verifying any fast-imported
    /// piece before emitting a disk read for its first upload.
    fn drive_peer_uploads(&mut self, peer_key: PeerKey, effects: &mut Vec<SwarmEffect>) {
        let (id, generation) = (self.id, self.generation);
        let mut to_park: Vec<(u32, u32, u32, bool)> = Vec::new();
        {
            let Some(p) = self.active_peers.get_mut(&peer_key) else {
                return;
            };
            while p.upload_inflight_bytes < PEER_UPLOAD_PIPELINE_WATERMARK_BYTES {
                let Some((piece, begin, length, via_allowed_fast)) =
                    p.pending_upload_requests.pop_front()
                else {
                    break;
                };
                if needs_lazy_upload_bit(self.unverified_upload_bits.as_deref(), piece) {
                    to_park.push((piece, begin, length, via_allowed_fast));
                    continue;
                }
                p.upload_inflight_bytes = p.upload_inflight_bytes.saturating_add(u64::from(length));
                effects.push(SwarmEffect::ReadBlockForUpload {
                    id,
                    generation,
                    peer_key,
                    piece,
                    begin,
                    length,
                    via_allowed_fast,
                });
            }
        }
        for (piece, begin, length, via_allowed_fast) in to_park {
            let waiters = self.lazy_upload_waiters.entry(piece).or_default();
            if !waiters
                .iter()
                .any(|&(pk, b, l, _)| pk == peer_key && b == begin && l == length)
            {
                waiters.push((peer_key, begin, length, via_allowed_fast));
            }
            if self.lazy_verifying_pieces.insert(piece) {
                effects.push(SwarmEffect::VerifyPieceOnDisk {
                    id,
                    generation,
                    piece,
                });
            }
        }
    }

    /// Credits `payload_bytes` of `Piece` replies that `peer_key`'s I/O task reports as written to
    /// its transport, and releases the next queued disk reads for that peer.
    pub fn on_peer_upload_flushed(
        &mut self,
        peer_key: PeerKey,
        payload_bytes: u64,
    ) -> Vec<SwarmEffect> {
        let mut effects = Vec::new();
        if let Some(p) = self.active_peers.get_mut(&peer_key) {
            p.upload_inflight_bytes = p.upload_inflight_bytes.saturating_sub(payload_bytes);
        }
        self.drive_peer_uploads(peer_key, &mut effects);
        effects
    }

    /// Returns a block request whose disk read could not start (the shard's read permits were
    /// exhausted) to the *front* of `peer_key`'s upload queue. Nothing is rejected or dropped; the
    /// shard retries through [`Self::drive_pending_uploads`] once a permit frees up.
    ///
    /// When several reads of one batch are deferred, call this in reverse issue order so the
    /// queue keeps its original order.
    pub fn on_upload_read_deferred(
        &mut self,
        peer_key: PeerKey,
        piece: u32,
        begin: u32,
        length: u32,
        via_allowed_fast: bool,
    ) {
        if let Some(p) = self.active_peers.get_mut(&peer_key) {
            p.upload_inflight_bytes = p.upload_inflight_bytes.saturating_sub(u64::from(length));
            p.pending_upload_requests
                .push_front((piece, begin, length, via_allowed_fast));
        }
    }

    /// Credits a block reply that will never reach `peer_key`'s transport (the disk read failed
    /// or the peer task went away) and releases the next queued disk reads for that peer.
    pub fn on_upload_read_aborted(&mut self, peer_key: PeerKey, length: u32) -> Vec<SwarmEffect> {
        self.on_peer_upload_flushed(peer_key, u64::from(length))
    }

    /// Re-drives every peer that still has queued block requests and room under the watermark.
    /// Called by the shard when a disk-read permit frees up, and from [`Self::on_tick`].
    pub fn drive_pending_uploads(&mut self) -> Vec<SwarmEffect> {
        let mut effects = Vec::new();
        let mut keys: Vec<PeerKey> = self
            .active_peers
            .values()
            .filter(|p| {
                !p.pending_upload_requests.is_empty()
                    && p.upload_inflight_bytes < PEER_UPLOAD_PIPELINE_WATERMARK_BYTES
            })
            .map(|p| p.key)
            .collect();
        keys.sort_by_key(|k| k.0);
        for pk in keys {
            self.drive_peer_uploads(pk, &mut effects);
        }
        effects
    }

    /// Returns `(queued block requests, in-flight reply payload bytes)` for `peer_key`'s uploads.
    #[must_use]
    pub fn peer_upload_backlog(&self, peer_key: PeerKey) -> Option<(usize, u64)> {
        self.active_peers
            .get(&peer_key)
            .map(|p| (p.pending_upload_requests.len(), p.upload_inflight_bytes))
    }

    /// Drops `peer_key`'s queued block requests after we choked it. Requests made through the
    /// allowed-fast set survive a choke (BEP 6); the others are answered with `RejectRequest`
    /// when the peer speaks the Fast Extension and are implicitly void otherwise (BEP 3).
    fn purge_upload_queue_on_choke(&mut self, peer_key: PeerKey, effects: &mut Vec<SwarmEffect>) {
        let Some(p) = self.active_peers.get_mut(&peer_key) else {
            return;
        };
        if p.pending_upload_requests.is_empty() {
            return;
        }
        let supports_fast = p
            .remote_handshake
            .as_ref()
            .is_some_and(PeerHandshake::supports_fast);
        let mut kept = VecDeque::with_capacity(p.pending_upload_requests.len());
        for req in std::mem::take(&mut p.pending_upload_requests) {
            let (index, begin, length, via_allowed_fast) = req;
            if via_allowed_fast {
                kept.push_back(req);
            } else if supports_fast {
                effects.push(SwarmEffect::SendPeerCmd(
                    peer_key,
                    PeerTxCmd::SendMessage(PeerMessage::RejectRequest {
                        index,
                        begin,
                        length,
                    }),
                ));
            }
        }
        p.pending_upload_requests = kept;
        let mut empty_wait_pieces = Vec::new();
        for (&piece_idx, waiters) in &mut self.lazy_upload_waiters {
            let mut retained = Vec::with_capacity(waiters.len());
            for &(pk, begin, length, via_allowed_fast) in waiters.iter() {
                if pk == peer_key && !via_allowed_fast {
                    if supports_fast {
                        effects.push(SwarmEffect::SendPeerCmd(
                            peer_key,
                            PeerTxCmd::SendMessage(PeerMessage::RejectRequest {
                                index: piece_idx,
                                begin,
                                length,
                            }),
                        ));
                    }
                } else {
                    retained.push((pk, begin, length, via_allowed_fast));
                }
            }
            *waiters = retained;
            if waiters.is_empty() {
                empty_wait_pieces.push(piece_idx);
            }
        }
        for piece_idx in empty_wait_pieces {
            self.lazy_upload_waiters.remove(&piece_idx);
        }
    }

    /// Updates a connected peer's known bitfield from the wire driver and updates picker refcounts.
    pub fn sync_peer_bitfield(
        &mut self,
        peer_key: PeerKey,
        new_bitfield: PeerBitfield,
        now_ms: u64,
    ) -> Vec<SwarmEffect> {
        let mut effects = Vec::new();
        let Some(ref mut picker) = self.picker else {
            return effects;
        };
        let Some(p) = self.active_peers.get_mut(&peer_key) else {
            return effects;
        };
        let old_bitfield = std::mem::replace(&mut p.bitfield, new_bitfield);
        if p.counted_in_picker {
            if p.counted_as_seed_in_picker {
                picker.dec_refcount_all();
            } else {
                picker.dec_refcount_bitfield(|idx| old_bitfield.has(idx));
            }
        }
        let is_seed = p.bitfield.is_seed();
        if is_seed {
            picker.inc_refcount_all();
            p.counted_as_seed_in_picker = true;
        } else {
            let cur_bf = &p.bitfield;
            picker.inc_refcount_bitfield(|idx| cur_bf.has(idx));
            p.counted_as_seed_in_picker = false;
        }
        p.counted_in_picker = true;
        let peer_have_count = p.bitfield.have_count();
        if let Some(entry) = self.peer_table.get_mut(peer_key) {
            entry.is_seed = is_seed;
            entry.pex_seed_hint = false;
            let total = picker.num_pieces().max(1);
            entry.peer_progress = f64::from(peer_have_count) / f64::from(total);
        }
        if is_seed && self.is_full_seed() {
            self.disconnect_seed_to_seed_peer(peer_key, &mut effects);
            return effects;
        }
        if let Some(ref mut ss) = self.super_seed
            && let Some(p_ref) = self.active_peers.get(&peer_key)
        {
            ss.on_peer_bitfield(peer_key.0, |idx| p_ref.bitfield.has(idx));
            if let Some(first_piece) =
                ss.assign_initial_piece(peer_key.0, |idx| p_ref.bitfield.has(idx))
            {
                effects.push(SwarmEffect::SendPeerCmd(
                    peer_key,
                    PeerTxCmd::SendMessage(PeerMessage::Have(first_piece)),
                ));
            }
        }
        self.refresh_peer_interested_and_pipeline(peer_key, now_ms, &mut effects);
        effects
    }

    fn on_peer_have_piece(
        &mut self,
        peer_key: PeerKey,
        piece: u32,
        now_ms: u64,
        effects: &mut Vec<SwarmEffect>,
    ) {
        let mut peer_seed_update: Option<(u32, u32, bool)> = None;
        if let Some(p) = self.active_peers.get_mut(&peer_key)
            && self.metadata_known
            && p.bitfield.set_have(piece).unwrap_or(false)
            && let Some(ref mut picker) = self.picker
        {
            picker.inc_refcount(piece);
            peer_seed_update = Some((
                p.bitfield.have_count(),
                picker.num_pieces().max(1),
                p.bitfield.is_seed(),
            ));
        }
        if let Some((peer_have_count, total, peer_is_seed)) = peer_seed_update {
            if let Some(entry) = self.peer_table.get_mut(peer_key) {
                entry.is_seed = peer_is_seed;
                entry.pex_seed_hint = false;
                entry.peer_progress = f64::from(peer_have_count) / f64::from(total);
            }
            if peer_is_seed && self.is_full_seed() {
                self.disconnect_seed_to_seed_peer(peer_key, effects);
                return;
            }
        }
        if let Some(ref mut ss) = self.super_seed {
            let active = &self.active_peers;
            let reveals = ss.on_peer_have(peer_key.0, piece, &|other_id, p_idx| {
                active
                    .get(&PeerKey(other_id))
                    .is_some_and(|peer| peer.bitfield.has(p_idx))
            });
            for (target_peer, next_p) in reveals {
                effects.push(SwarmEffect::SendPeerCmd(
                    PeerKey(target_peer),
                    PeerTxCmd::SendMessage(PeerMessage::Have(next_p)),
                ));
            }
        }
        self.refresh_peer_interested_and_pipeline(peer_key, now_ms, effects);
    }

    fn on_peer_donthave_piece(
        &mut self,
        peer_key: PeerKey,
        piece: u32,
        now_ms: u64,
        effects: &mut Vec<SwarmEffect>,
    ) {
        if let Some(p) = self.active_peers.get_mut(&peer_key)
            && self.metadata_known
            && p.bitfield.clear_have(piece).unwrap_or(false)
            && let Some(ref mut picker) = self.picker
        {
            if p.counted_as_seed_in_picker {
                picker.dec_refcount_split_seed(piece);
                p.counted_as_seed_in_picker = false;
            } else {
                picker.dec_refcount(piece);
            }
        }
        self.refresh_peer_interested_and_pipeline(peer_key, now_ms, effects);
    }

    fn handle_ut_metadata(
        &mut self,
        peer_key: PeerKey,
        msg: UtMetadataMsg,
        policy: &CompartmentPolicy,
        now_ms: u64,
        effects: &mut Vec<SwarmEffect>,
    ) {
        match msg {
            UtMetadataMsg::Request { piece } => {
                let Some(ref meta) = self.metainfo else {
                    let chunk_sz = usize::try_from(bt_wire::METADATA_PIECE_SIZE).unwrap_or(16_384);
                    let start = usize::try_from(piece)
                        .unwrap_or(usize::MAX)
                        .saturating_mul(chunk_sz);
                    if self.metadata_known
                        && self
                            .raw_info_len
                            .is_some_and(|len| usize::try_from(len).is_ok_and(|l| start < l))
                    {
                        effects.push(SwarmEffect::ServeUtMetadata {
                            id: self.id,
                            generation: self.generation,
                            peer_key,
                            piece,
                        });
                    } else {
                        effects.push(SwarmEffect::SendPeerCmd(
                            peer_key,
                            PeerTxCmd::SendUtMetadata(UtMetadataMsg::Reject { piece }),
                        ));
                    }
                    return;
                };
                let raw = &meta.raw_info_bytes;
                let total_u32 = u32::try_from(raw.len()).unwrap_or(u32::MAX);
                let chunk_sz = usize::try_from(bt_wire::METADATA_PIECE_SIZE).unwrap_or(16_384);
                let start = usize::try_from(piece)
                    .unwrap_or(usize::MAX)
                    .saturating_mul(chunk_sz);
                if start >= raw.len() {
                    effects.push(SwarmEffect::SendPeerCmd(
                        peer_key,
                        PeerTxCmd::SendUtMetadata(UtMetadataMsg::Reject { piece }),
                    ));
                    return;
                }
                let end = start.saturating_add(chunk_sz).min(raw.len());
                let slice = raw.get(start..end).unwrap_or(&[]).to_vec();
                effects.push(SwarmEffect::SendPeerCmd(
                    peer_key,
                    PeerTxCmd::SendUtMetadata(UtMetadataMsg::Data {
                        piece,
                        total_size: total_u32,
                        data: slice,
                    }),
                ));
            }
            UtMetadataMsg::Reject { piece } => {
                self.metadata_rejected_peers.insert(peer_key);
                if let Some(ref mut asm) = self.metadata_assembler {
                    asm.on_reject(peer_key.0, piece);
                    self.request_next_metadata_from_any_other(peer_key, now_ms, effects);
                }
            }
            UtMetadataMsg::Data {
                piece,
                total_size,
                data,
            } => {
                if self.metadata_known {
                    return;
                }
                let Some(ref mut asm) = self.metadata_assembler else {
                    return;
                };
                match asm.on_data(peer_key.0, piece, total_size, &data) {
                    Ok(MetadataAssemblyStatus::InProgress) => {
                        self.request_next_metadata_for_peer(peer_key, now_ms, effects);
                    }
                    Ok(MetadataAssemblyStatus::HashMismatch { contributors }) => {
                        // Corrupt metadata: penalize and ban offending peer(s) and retry from honest peers.
                        for bad_id in contributors {
                            self.ban_and_disconnect_peer(
                                PeerKey(bad_id),
                                "BEP 9 metadata hash verification failed".to_owned(),
                                effects,
                            );
                        }
                        self.retry_metadata_from_honest_peers(now_ms, effects);
                    }
                    Ok(MetadataAssemblyStatus::Completed(raw_info)) => {
                        if self.bep9_parse_in_flight {
                            return;
                        }
                        if self.config.defer_bep9_parse {
                            self.bep9_parse_in_flight = true;
                            effects.push(SwarmEffect::ParseBep9Metadata {
                                id: self.id,
                                generation: self.generation,
                                peer_key,
                                raw_info,
                                expected_v1: self.info_hashes.v1().map(|h| h.0),
                                expected_v2: self.info_hashes.v2().map(|h| h.0),
                            });
                        } else {
                            let res = bt_metainfo::parse_info_bytes(&raw_info);
                            effects.extend(
                                self.on_bep9_metadata_parsed(peer_key, res, policy, now_ms),
                            );
                        }
                    }
                    Err(e) => {
                        asm.release_peer(peer_key.0);
                        self.ban_and_disconnect_peer(
                            peer_key,
                            format!("hostile ut_metadata frame: {e}"),
                            effects,
                        );
                        self.retry_metadata_from_honest_peers(now_ms, effects);
                    }
                }
            }
        }
    }

    /// Completes or rejects deferred BEP 9 `info` dictionary parsing on the swarm.
    pub fn on_bep9_metadata_parsed(
        &mut self,
        peer_key: PeerKey,
        result: Result<TorrentMetainfo, bt_metainfo::MetainfoError>,
        policy: &CompartmentPolicy,
        now_ms: u64,
    ) -> Vec<SwarmEffect> {
        self.bep9_parse_in_flight = false;
        let mut effects = Vec::new();
        if self.metadata_known {
            return effects;
        }
        match result {
            Ok(mut parsed) => {
                if parsed.tracker_tiers.is_empty() && !self.magnet_tracker_tiers.is_empty() {
                    parsed.tracker_tiers = self.magnet_tracker_tiers.clone();
                }
                parsed.web_seeds = self.web_seeds.clone();
                self.apply_resolved_metadata(parsed, policy, now_ms, &mut effects);
            }
            Err(e) => {
                self.ban_and_disconnect_peer(
                    peer_key,
                    format!("invalid BEP 9 info dict: {e}"),
                    &mut effects,
                );
                self.metadata_assembler = Some(MetadataAssembler::new(
                    self.info_hashes,
                    self.metadata_max_size,
                ));
                self.retry_metadata_from_honest_peers(now_ms, &mut effects);
            }
        }
        effects
    }

    fn apply_resolved_metadata(
        &mut self,
        metainfo: TorrentMetainfo,
        policy: &CompartmentPolicy,
        now_ms: u64,
        effects: &mut Vec<SwarmEffect>,
    ) {
        self.metadata_assembler = None;
        self.metadata_known = true;
        self.name = metainfo.name.clone();
        let became_private = metainfo.is_private;
        self.is_private = became_private;
        self.warnings.clear();
        if let Some(w) = metainfo.public_passkeyed_trackers_warning() {
            self.warnings.push(w);
        }

        let file_prios: Option<Vec<u8>> = if self.select_only_files.is_empty() {
            None
        } else {
            let mut prios = Vec::with_capacity(metainfo.files.len());
            for (idx, f) in metainfo.files.iter().enumerate() {
                if f.is_pad || f.is_symlink() {
                    prios.push(0);
                } else {
                    let idx_u32 = u32::try_from(idx).unwrap_or(u32::MAX);
                    let selected = self.select_only_files.iter().any(|r| r.contains(&idx_u32));
                    prios.push(if selected { 4 } else { 0 });
                }
            }
            Some(prios)
        };

        if let Ok(mut built) =
            build_torrent_layout(self.id, &self.save_path, &metainfo, file_prios.as_deref())
        {
            let total_size = built.storage.total_size;
            let num_pieces = built.storage.num_pieces();
            for peer in self.active_peers.values_mut() {
                peer.remote_allowed_fast.retain(|&idx| idx < num_pieces);
            }
            let mut picker_cfg = self.config.picker_config.clone();
            apply_default_partial_headroom(&mut picker_cfg, metainfo.piece_length);
            if self.is_private {
                picker_cfg.auto_sequential_threshold = None;
            }
            if let Ok(mut picker) = PiecePicker::new(total_size, metainfo.piece_length, picker_cfg)
            {
                picker.set_sequential_mode(self.config.sequential);
                if self.config.prioritize_container_headers {
                    picker.set_header_pieces(compute_container_header_pieces(
                        &built.storage,
                        self.config.container_header_bytes,
                    ));
                }
                for (idx, &pad) in built.pad_bytes_per_piece.iter().enumerate() {
                    if pad > 0
                        && let Ok(p_u32) = u32::try_from(idx)
                    {
                        let _ = picker.set_pad_bytes(p_u32, pad);
                    }
                }
                self.have_bits = CompactBitfield::new(num_pieces).into_bytes();
                self.left_bytes = total_size.saturating_sub(picker.have_bytes());
                self.picker = Some(picker);
            }
            if self.super_seeding {
                self.super_seed = Some(SuperSeedState::new(num_pieces));
            }
            effects.push(SwarmEffect::RegisterDiskLayout {
                id: self.id,
                generation: self.generation,
                layout: built.storage.clone(),
            });
            built.storage.piece_expectations = Vec::new();
            built.pad_bytes_per_piece = Vec::new();
            self.built_layout = Some(built);
            self.disk_registered = true;
            if !self.select_only_files.is_empty() {
                self.sync_picker_priorities_from_storage();
            }
        }

        // SECURITY: Enforce immediate `private=1` (BEP 27) lockdown as soon as metadata arrives.
        if became_private {
            if self.local_peer_id.0.get(..8)
                != Some(self.config.privacy.client_peer_id_prefix.as_slice())
            {
                if let Ok(id) = try_generate_peer_id_os(&self.config.privacy, true) {
                    self.local_peer_id = PeerId(id);
                } else if let Some(prefix) = self.local_peer_id.0.get_mut(..8) {
                    prefix.copy_from_slice(&self.config.privacy.client_peer_id_prefix);
                }
            }
            let existing_private_tiers = if metainfo.tracker_tiers.is_empty() {
                self.magnet_tracker_tiers.clone()
            } else {
                metainfo.tracker_tiers.clone()
            };
            let mut new_ts = TrackerSwarmState::new_with_scope(
                TrackerSwarmConfig {
                    info_hashes: self.info_hashes,
                    peer_id: self.local_peer_id,
                    is_private: true,
                    left: self.left_bytes,
                    raw_tiers: existing_private_tiers,
                    listen_endpoints: self.config.listen_endpoints.clone(),
                },
                &mut self.rng,
                now_ms,
                self.tracker_key_secret,
                self.config.compartment_tag.clone(),
            );
            new_ts.record_session_traffic(
                self.uploaded_delta,
                self.downloaded_delta,
                self.left_bytes,
            );
            self.tracker_state = Some(new_ts);

            let drop_keys = self.peer_table.enforce_private_lockdown();
            for dk in drop_keys {
                self.disconnect_peer_internal(
                    dk,
                    Some("BEP 27 private=1 lockdown".to_owned()),
                    false,
                    effects,
                );
            }
            effects.push(SwarmEffect::CancelDhtForTorrent(self.id));
            effects.push(SwarmEffect::EmitEvent(
                SwarmEvent::PrivateLockdownActivated { id: self.id },
            ));
        } else if let Some(ref mut ts) = self.tracker_state {
            if !self.is_private && !self.config.global_public_trackers.is_empty() {
                let _ = ts
                    .add_global_public_trackers(self.config.global_public_trackers.clone(), now_ms);
            }
            ts.record_session_traffic(0, 0, self.left_bytes);
        }

        let (num_pieces, piece_length, total_length) =
            self.picker.as_ref().map_or((0, 16_384, 0), |pk| {
                (pk.num_pieces(), pk.piece_length(), pk.total_size())
            });
        let peer_keys: Vec<PeerKey> = self.active_peers.keys().copied().collect();
        for pk in &peer_keys {
            let pk = *pk;
            if num_pieces > 0
                && let Some(p) = self.active_peers.get_mut(&pk)
                && !p.counted_in_picker
                && p.bitfield.have_count() == 0
            {
                p.bitfield = PeerBitfield::empty(num_pieces);
            }
            effects.push(SwarmEffect::SendPeerCmd(
                pk,
                PeerTxCmd::UpdateMetadata {
                    num_pieces,
                    piece_length,
                    total_length,
                    is_private: self.is_private,
                },
            ));
            if became_private {
                let meta_sz = u32::try_from(metainfo.raw_info_bytes.len()).ok();
                let (lp, cv) = if self.config.session.stealth_mode && !self.is_private {
                    (None, None)
                } else {
                    let lp = if compartment_hides_local_ip(policy) {
                        None
                    } else {
                        (self.config.listen_port > 0).then_some(self.config.listen_port)
                    };
                    (lp, Some(DISKRETE_BEP10_CLIENT_VERSION.to_owned()))
                };
                effects.push(SwarmEffect::SendPeerCmd(
                    pk,
                    PeerTxCmd::SendExtendedHandshake {
                        metadata_size: meta_sz,
                        listen_port: lp,
                        client_version: cv,
                        upload_only: Some(false),
                    },
                ));
            }
            let have_count = self.picker.as_ref().map_or(0, PiecePicker::num_have);
            effects.push(SwarmEffect::SendPeerCmd(
                pk,
                PeerTxCmd::SendOurBitfield {
                    have_bits: self.have_bits.clone(),
                    have_count,
                    super_seeding: self.super_seeding,
                },
            ));
        }

        let meta_box = Box::new(metainfo.clone());
        self.raw_info_len = u32::try_from(metainfo.raw_info_bytes.len()).ok();
        self.piece_length = metainfo.piece_length;
        self.symlink_file_indices = metainfo
            .files
            .iter()
            .enumerate()
            .filter(|(_, f)| f.is_symlink())
            .map(|(i, _)| i)
            .collect();
        self.persisted_tracker_tiers = metainfo.tracker_tiers.clone();
        self.persisted_piece_layers = metainfo
            .piece_layers
            .iter()
            .map(|(root, layer)| (*root, layer.clone()))
            .collect();
        self.metainfo = Some(metainfo);
        if self.pause_on_metadata {
            self.paused = true;
            self.awaiting_file_selection = true;
            self.peer_table
                .set_max_entries(self.config.max_peers_paused);
            for &pk in &peer_keys {
                if let Some(p) = self.active_peers.get_mut(&pk)
                    && p.am_interested
                {
                    p.am_interested = false;
                    effects.push(SwarmEffect::SendPeerCmd(
                        pk,
                        PeerTxCmd::SetAmInterested(false),
                    ));
                }
            }
        }
        effects.push(SwarmEffect::EmitEvent(SwarmEvent::MetadataReceived {
            id: self.id,
            metainfo: meta_box.clone(),
        }));
        effects.push(SwarmEffect::TriggerMetadataCallback {
            id: self.id,
            generation: self.generation,
            metainfo: meta_box,
        });
    }

    fn request_next_metadata_for_peer(
        &mut self,
        peer_key: PeerKey,
        now_ms: u64,
        effects: &mut Vec<SwarmEffect>,
    ) {
        if self.metadata_rejected_peers.contains(&peer_key) {
            return;
        }
        let Some(ref mut asm) = self.metadata_assembler else {
            return;
        };
        if let Some(piece) = asm.next_request(peer_key.0, now_ms) {
            effects.push(SwarmEffect::SendPeerCmd(
                peer_key,
                PeerTxCmd::SendUtMetadata(UtMetadataMsg::Request { piece }),
            ));
        }
    }

    fn request_next_metadata_from_any_other(
        &mut self,
        exclude_peer: PeerKey,
        now_ms: u64,
        effects: &mut Vec<SwarmEffect>,
    ) {
        let mut candidates: Vec<PeerKey> = self
            .active_peers
            .values()
            .filter(|p| {
                p.key != exclude_peer
                    && p.supports_ut_metadata
                    && !self.metadata_rejected_peers.contains(&p.key)
                    && !self.smart_ban.is_banned(p.key.0)
            })
            .map(|p| p.key)
            .collect();
        candidates.sort_by_key(|k| k.0);
        if let Some(target) = candidates.first().copied() {
            self.request_next_metadata_for_peer(target, now_ms, effects);
        }
    }

    fn retry_metadata_from_honest_peers(&mut self, now_ms: u64, effects: &mut Vec<SwarmEffect>) {
        let mut honest: Vec<(PeerKey, u32)> = self
            .active_peers
            .values()
            .filter(|p| {
                p.supports_ut_metadata
                    && !self.metadata_rejected_peers.contains(&p.key)
                    && !self.smart_ban.is_banned(p.key.0)
            })
            .filter_map(|p| p.metadata_size_advertised.map(|sz| (p.key, sz)))
            .collect();
        honest.sort_by_key(|(k, _)| k.0);
        if let Some((pk, sz)) = honest.first().copied()
            && let Some(ref mut asm) = self.metadata_assembler
            && sz > 0
            && sz <= self.metadata_max_size
            && asm.announce_size(sz).is_ok()
        {
            self.request_next_metadata_for_peer(pk, now_ms, effects);
        }
    }

    fn on_piece_block_received(
        &mut self,
        peer_key: PeerKey,
        index: u32,
        begin: u32,
        data: BlockPayload,
        now_ms: u64,
        effects: &mut Vec<SwarmEffect>,
    ) {
        let data_len = u64::try_from(data.len()).unwrap_or(0);
        self.downloaded_delta = self.downloaded_delta.saturating_add(data_len);
        if let Some(ts) = self.tracker_state.as_mut() {
            ts.record_session_traffic(0, data_len, self.left_bytes);
        }
        if data_len > 0 {
            let is_finished = self.picker.as_ref().is_some_and(PiecePicker::is_finished);
            let trackers = self
                .rate_trackers
                .get_or_insert_with(|| Box::new(TorrentRateTrackers::new(now_ms)));
            trackers.record_download(
                data_len,
                now_ms,
                self.left_bytes,
                self.metadata_known,
                is_finished,
            );
        }
        let mut oldest_pending = None;
        let mut win_dl_bps = None;
        if let Some(p) = self.active_peers.get_mut(&peer_key) {
            p.in_flight_requests = p.in_flight_requests.saturating_sub(1);
            p.dl_rate.record(data_len, now_ms);
            win_dl_bps = Some(p.dl_rate.rate_bps(now_ms));
            if let Some(sent_ms) = p.pending_request_times.remove(&(index, begin)) {
                let sample = now_ms.saturating_sub(sent_ms).max(1);
                match (p.ewma_block_ms, p.ewma_dev_ms) {
                    (Some(avg), Some(dev)) => {
                        let err = sample.abs_diff(avg);
                        p.ewma_block_ms =
                            Some((avg.saturating_mul(7).saturating_add(sample) >> 3).max(1));
                        p.ewma_dev_ms = Some(dev.saturating_mul(3).saturating_add(err) >> 2);
                    }
                    _ => {
                        p.ewma_block_ms = Some(sample);
                        p.ewma_dev_ms = Some((sample >> 1).max(1));
                    }
                }
                if let Some(ref mut picker) = self.picker {
                    picker.record_block_completion_ms(sample);
                }
            }
            oldest_pending = p.pending_request_times.values().copied().min();
        }
        if let Some(entry) = self.peer_table.get_mut(peer_key) {
            entry.rx_bytes = entry.rx_bytes.saturating_add(data_len);
            entry.last_block_received_ms = Some(now_ms);
            entry.has_pending_request_since_ms = oldest_pending;
            if let Some(bps) = win_dl_bps {
                entry.download_rate_bps = bps;
            }
        }

        let blk_sz = self.config.picker_config.block_size.max(1);
        let block_idx = begin.checked_div(blk_sz).unwrap_or(0);

        let skip_write = self.verifying_pieces.contains(&index)
            || self.awaiting_v2_isolation.contains(&index)
            || self.reading_v2_isolation.contains(&index)
            || self.awaiting_v2_piece_roots.contains(&index)
            || self
                .picker
                .as_ref()
                .is_some_and(|pk| pk.is_block_received_or_writing(index, block_idx));
        if skip_write {
            self.fill_peer_pipeline(peer_key, now_ms, effects);
            return;
        }

        let mut canceled_peers: Vec<PeerKey> = Vec::new();
        if let Some(ref mut picker) = self.picker {
            if picker.have_piece(index) {
                self.fill_peer_pipeline(peer_key, now_ms, effects);
                return;
            }
            if let Ok(cancels) = picker.mark_as_writing(index, block_idx, peer_key.0)
                && let Some((off, len)) = picker.block_geometry(index, block_idx)
            {
                for cancel_peer_id in cancels {
                    let cancel_pk = PeerKey(cancel_peer_id);
                    let cancel_oldest = if let Some(cp) = self.active_peers.get_mut(&cancel_pk) {
                        cp.in_flight_requests = cp.in_flight_requests.saturating_sub(1);
                        cp.pending_request_times.remove(&(index, off));
                        cp.pending_request_times.values().copied().min()
                    } else {
                        None
                    };
                    if let Some(entry) = self.peer_table.get_mut(cancel_pk) {
                        entry.has_pending_request_since_ms = cancel_oldest;
                    }
                    if cancel_pk != peer_key && !canceled_peers.contains(&cancel_pk) {
                        canceled_peers.push(cancel_pk);
                    }
                    effects.push(SwarmEffect::SendPeerCmd(
                        cancel_pk,
                        PeerTxCmd::SendCancel {
                            index,
                            begin: off,
                            length: len,
                        },
                    ));
                }
            }
        }

        // Only compute SmartBan SHA-256 after `skip_write` & `have_piece` checks, and skip for
        // pure v2 torrents (which isolate bad blocks via BEP 52 Merkle trees, not v1 SmartBan).
        let digest = if self.info_hashes.v1().is_some() {
            smart_ban_block_digest(data.as_slice())
        } else {
            [0_u8; 32]
        };

        self.pending_piece_blocks
            .entry(index)
            .or_default()
            .insert(block_idx, (peer_key, digest));

        effects.push(SwarmEffect::WriteBlockToDisk {
            id: self.id,
            generation: self.generation,
            piece: index,
            block: block_idx,
            peer_key,
            data,
        });

        self.fill_peer_pipeline(peer_key, now_ms, effects);
        for cancel_pk in canceled_peers {
            self.fill_peer_pipeline(cancel_pk, now_ms, effects);
        }
    }

    /// Called by the shard once `DiskEngine::write_block` finishes for `(piece, block)`.
    pub fn on_block_write_finished(
        &mut self,
        piece: u32,
        block: u32,
        peer_key: PeerKey,
        ok: bool,
        now_ms: u64,
    ) -> Vec<SwarmEffect> {
        let mut effects = Vec::new();
        let Some(ref mut picker) = self.picker else {
            return effects;
        };
        if !ok {
            let _ = picker.write_failed(piece, block);
            let prev_attempts = self
                .write_failed_pieces
                .get(&piece)
                .map_or(0_u8, |&(_, a)| a);
            let attempts = prev_attempts.saturating_add(1);
            if attempts <= 5 {
                let shift = u32::from(prev_attempts.min(4));
                let delay_ms = 2_000_u64.saturating_mul(1_u64.checked_shl(shift).unwrap_or(16));
                self.write_failed_pieces
                    .insert(piece, (now_ms.saturating_add(delay_ms), attempts));
            } else {
                // Keep entry with sentinel u64::MAX so manual `resume()` still unlocks it.
                self.write_failed_pieces.insert(piece, (u64::MAX, attempts));
            }
            return effects;
        }
        self.write_failed_pieces.remove(&piece);
        let _ = picker.mark_as_finished(piece, block, Some(peer_key.0));

        // Verify only once every block of `piece` has completed disk write (`BlockState::Finished`).
        if picker.is_piece_ready_to_verify(piece)
            && !picker.have_piece(piece)
            && !self.verifying_pieces.contains(&piece)
            && !self.awaiting_v2_isolation.contains(&piece)
            && !self.reading_v2_isolation.contains(&piece)
        {
            self.verifying_pieces.insert(piece);
            effects.push(SwarmEffect::VerifyPieceOnDisk {
                id: self.id,
                generation: self.generation,
                piece,
            });
        }
        let _ = now_ms;
        effects
    }

    /// Called by the shard when `DiskEngine::verify_piece` completes for `piece`.
    pub fn on_piece_verified(
        &mut self,
        piece: u32,
        result: Result<VerifyResult, bt_disk::DiskError>,
        now_ms: u64,
    ) -> Vec<SwarmEffect> {
        self.last_clock_ms = self.last_clock_ms.max(now_ms);
        if self.lazy_verifying_pieces.remove(&piece) {
            return self.on_lazy_upload_piece_verified(piece, result, now_ms);
        }
        self.verifying_pieces.remove(&piece);
        if self.verifying_pieces.is_empty() && !self.deferred_recheck_pending {
            self.rechecking = false;
        }
        let mut effects = Vec::new();

        match result {
            Ok(VerifyResult::V1Passed(p) | VerifyResult::V2Passed(p)) => {
                self.complete_verified_piece(p, now_ms, &mut effects);
            }
            Ok(VerifyResult::V1Failed(p)) => {
                self.v2_block_hashes_cache.remove(&p);
                let block_records: Vec<(u32, u64, [u8; 32])> = self
                    .pending_piece_blocks
                    .remove(&p)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(b, (pk, d))| (b, pk.0, d))
                    .collect();
                let banned = self.smart_ban.record_failed_v1_piece(p, &block_records);
                for b_id in banned {
                    self.ban_and_disconnect_peer(
                        PeerKey(b_id),
                        "Smart Ban solo/parole v1 piece corruption".to_owned(),
                        &mut effects,
                    );
                }
                if let Some(ref mut picker) = self.picker {
                    let _ = picker.restore_piece(p, true);
                }
                effects.push(SwarmEffect::EmitEvent(SwarmEvent::PieceFailed {
                    id: self.id,
                    piece: p,
                }));
                self.refill_all_pipelines(now_ms, &mut effects);
            }
            Ok(VerifyResult::V2BlockFailed {
                piece: p,
                bad_blocks,
            }) => {
                if !bad_blocks.is_empty() {
                    self.handle_isolated_v2_bad_blocks(p, bad_blocks, now_ms, &mut effects);
                } else if let Some(cached_hashes) = self.v2_block_hashes_cache.get(&p).cloned() {
                    if self.reading_v2_isolation.insert(p) {
                        effects.push(SwarmEffect::ReadBlocksForV2Isolation {
                            id: self.id,
                            generation: self.generation,
                            piece: p,
                            expected_hashes: cached_hashes,
                        });
                    }
                } else if !self.reading_v2_isolation.contains(&p)
                    && self.awaiting_v2_isolation.insert(p)
                {
                    self.hash_recovery
                        .remove(&(p, HashRecoveryKind::BlockHashes));
                    self.drive_hash_recovery(
                        p,
                        HashRecoveryKind::BlockHashes,
                        now_ms,
                        &mut effects,
                    );
                }
            }
            Ok(VerifyResult::MissingExpectedHash(p)) => {
                if let Some(&root) = self.v2_piece_roots_cache.get(&p) {
                    self.awaiting_v2_piece_roots.remove(&p);
                    self.hash_recovery
                        .remove(&(p, HashRecoveryKind::PieceRoots));
                    if self.verifying_pieces.insert(p) {
                        effects.push(SwarmEffect::UpdateDiskV2PieceRoots {
                            id: self.id,
                            generation: self.generation,
                            roots: vec![(p, root)],
                            verify_pieces: vec![p],
                        });
                    }
                } else {
                    if self.awaiting_v2_piece_roots.insert(p) {
                        self.hash_recovery
                            .remove(&(p, HashRecoveryKind::PieceRoots));
                    }
                    self.drive_hash_recovery(p, HashRecoveryKind::PieceRoots, now_ms, &mut effects);
                }
            }
            Ok(VerifyResult::HybridHashConflict(p)) => {
                // Hard-fail and quarantine the hybrid torrent without seeding or retrying.
                self.paused = true;
                self.quarantine_reason = Some(format!(
                    "hybrid split-view hash conflict on piece {p}: v1 and v2 verification disagreed"
                ));
                self.pending_piece_blocks.clear();
                self.awaiting_v2_isolation.clear();
                self.reading_v2_isolation.clear();
                self.awaiting_v2_piece_roots.clear();
                self.hash_recovery.clear();
                self.hash_request_deadlines.clear();
                self.v2_block_hashes_cache.clear();
                let peer_keys: Vec<PeerKey> = self.active_peers.keys().copied().collect();
                for pk in peer_keys {
                    self.disconnect_peer_internal(
                        pk,
                        Some("hybrid hash conflict quarantine".to_owned()),
                        false,
                        &mut effects,
                    );
                }
                effects.push(SwarmEffect::CancelDhtForTorrent(self.id));
                effects.push(SwarmEffect::EmitEvent(SwarmEvent::PieceFailed {
                    id: self.id,
                    piece: p,
                }));
                effects.push(SwarmEffect::PersistResume(self.build_resume_record()));
            }
            Err(_) => {
                self.v2_block_hashes_cache.remove(&piece);
                if let Some(ref mut picker) = self.picker {
                    let _ = picker.restore_piece(piece, true);
                }
                self.refill_all_pipelines(now_ms, &mut effects);
            }
        }

        effects
    }

    fn on_lazy_upload_piece_verified(
        &mut self,
        piece: u32,
        result: Result<VerifyResult, bt_disk::DiskError>,
        now_ms: u64,
    ) -> Vec<SwarmEffect> {
        let mut effects = Vec::new();
        clear_lazy_upload_bit(&mut self.unverified_upload_bits, piece);
        let waiters = self.lazy_upload_waiters.remove(&piece).unwrap_or_default();

        match result {
            Ok(VerifyResult::V1Passed(_) | VerifyResult::V2Passed(_)) => {
                let still_has_piece = self.has_piece(piece);
                let mut peers_to_drive = Vec::new();
                for (pk, begin, length, via_allowed_fast) in waiters {
                    let Some(p) = self.active_peers.get_mut(&pk) else {
                        continue;
                    };
                    if (!p.am_choking || via_allowed_fast) && still_has_piece {
                        p.pending_upload_requests.push_back((
                            piece,
                            begin,
                            length,
                            via_allowed_fast,
                        ));
                        if !peers_to_drive.contains(&pk) {
                            peers_to_drive.push(pk);
                        }
                    } else {
                        let supports_fast = p
                            .remote_handshake
                            .as_ref()
                            .is_some_and(PeerHandshake::supports_fast);
                        let cmd = if supports_fast {
                            PeerTxCmd::SendMessage(PeerMessage::RejectRequest {
                                index: piece,
                                begin,
                                length,
                            })
                        } else {
                            PeerTxCmd::ClearInboundRequest {
                                index: piece,
                                begin,
                                length,
                            }
                        };
                        effects.push(SwarmEffect::SendPeerCmd(pk, cmd));
                    }
                }
                for pk in peers_to_drive {
                    self.drive_peer_uploads(pk, &mut effects);
                }
                effects.push(SwarmEffect::PersistExtras(self.id));
            }
            Ok(VerifyResult::HybridHashConflict(p)) => {
                for (pk, begin, length, _) in waiters {
                    self.send_upload_reject_or_clear(pk, piece, begin, length, &mut effects);
                }
                self.unmark_lazy_failed_piece(piece);
                self.paused = true;
                self.quarantine_reason = Some(format!(
                    "hybrid split-view hash conflict on piece {p}: v1 and v2 verification disagreed"
                ));
                self.pending_piece_blocks.clear();
                self.lazy_verifying_pieces.clear();
                self.lazy_upload_waiters.clear();
                let peer_keys: Vec<PeerKey> = self.active_peers.keys().copied().collect();
                for pk in peer_keys {
                    self.disconnect_peer_internal(
                        pk,
                        Some("hybrid hash conflict quarantine".to_owned()),
                        false,
                        &mut effects,
                    );
                }
                effects.push(SwarmEffect::CancelDhtForTorrent(self.id));
                effects.push(SwarmEffect::EmitEvent(SwarmEvent::PieceFailed {
                    id: self.id,
                    piece: p,
                }));
                effects.push(SwarmEffect::PersistResume(self.build_resume_record()));
                effects.push(SwarmEffect::PersistExtras(self.id));
            }
            _ => {
                let mut peers_to_drive = Vec::new();
                for (pk, begin, length, _) in waiters {
                    self.send_upload_reject_or_clear(pk, piece, begin, length, &mut effects);
                    if !peers_to_drive.contains(&pk) {
                        peers_to_drive.push(pk);
                    }
                }
                self.unmark_lazy_failed_piece(piece);
                for pk in peers_to_drive {
                    self.drive_peer_uploads(pk, &mut effects);
                }
                effects.push(SwarmEffect::EmitEvent(SwarmEvent::PieceFailed {
                    id: self.id,
                    piece,
                }));
                effects.push(SwarmEffect::PersistResume(self.build_resume_record()));
                effects.push(SwarmEffect::PersistExtras(self.id));
                self.refill_all_pipelines(now_ms, &mut effects);
            }
        }
        effects
    }

    fn send_upload_reject_or_clear(
        &self,
        peer_key: PeerKey,
        piece: u32,
        begin: u32,
        length: u32,
        effects: &mut Vec<SwarmEffect>,
    ) {
        let Some(p) = self.active_peers.get(&peer_key) else {
            return;
        };
        let supports_fast = p
            .remote_handshake
            .as_ref()
            .is_some_and(PeerHandshake::supports_fast);
        let cmd = if supports_fast {
            PeerTxCmd::SendMessage(PeerMessage::RejectRequest {
                index: piece,
                begin,
                length,
            })
        } else {
            PeerTxCmd::ClearInboundRequest {
                index: piece,
                begin,
                length,
            }
        };
        effects.push(SwarmEffect::SendPeerCmd(peer_key, cmd));
    }

    fn unmark_lazy_failed_piece(&mut self, piece: u32) {
        if let Some(ref mut picker) = self.picker {
            let _ = picker.we_dont_have(piece);
            self.left_bytes = picker.total_size().saturating_sub(picker.have_bytes());
        }
        let byte_idx = (piece / 8) as usize;
        let bit_mask = 0x80_u8.checked_shr(piece % 8).unwrap_or(0);
        if let Some(slot) = self.have_bits.get_mut(byte_idx) {
            *slot &= !bit_mask;
        }
        self.seeding_started_ms = None;
    }

    /// Called after reading blocks for BEP 52 v2 block-level Merkle isolation.
    pub fn on_v2_blocks_isolated(
        &mut self,
        piece: u32,
        bad_blocks: Vec<u32>,
        now_ms: u64,
    ) -> Vec<SwarmEffect> {
        self.awaiting_v2_isolation.remove(&piece);
        self.hash_recovery
            .remove(&(piece, HashRecoveryKind::BlockHashes));
        self.reading_v2_isolation.remove(&piece);
        self.v2_block_hashes_cache.remove(&piece);
        let mut effects = Vec::new();
        if bad_blocks.is_empty() {
            // Fallback if no block mismatch found locally.
            if let Some(ref mut picker) = self.picker {
                let _ = picker.restore_piece(piece, true);
            }
            self.pending_piece_blocks.remove(&piece);
            self.refill_all_pipelines(now_ms, &mut effects);
        } else {
            self.handle_isolated_v2_bad_blocks(piece, bad_blocks, now_ms, &mut effects);
        }
        effects
    }

    fn handle_isolated_v2_bad_blocks(
        &mut self,
        piece: u32,
        bad_blocks: Vec<u32>,
        now_ms: u64,
        effects: &mut Vec<SwarmEffect>,
    ) {
        let mut guilty_ids = Vec::new();
        if let Some(block_map) = self.pending_piece_blocks.get_mut(&piece) {
            for &b in &bad_blocks {
                if let Some((pk, _)) = block_map.remove(&b) {
                    guilty_ids.push(pk.0);
                }
            }
        }
        let banned_u64 = self.smart_ban.record_v2_corrupt_blocks(guilty_ids);
        let mut banned_keys = Vec::new();
        for b_id in banned_u64 {
            let pk = PeerKey(b_id);
            banned_keys.push(pk);
            self.ban_and_disconnect_peer(
                pk,
                format!("BEP 52 Merkle block corruption in piece {piece}"),
                effects,
            );
        }

        if let Some(ref mut picker) = self.picker {
            let _ = picker.restore_piece_blocks(piece, &bad_blocks);
        }

        effects.push(SwarmEffect::EmitEvent(SwarmEvent::V2BlocksIsolated {
            id: self.id,
            piece,
            bad_blocks,
            banned_peers: banned_keys,
        }));
        self.refill_all_pipelines(now_ms, effects);
    }

    /// Returns `true` while `peer_key` is skipped for BEP 52 hash requests at `now_ms`.
    fn is_hash_peer_excluded(&self, peer_key: PeerKey, now_ms: u64) -> bool {
        self.hash_rejected_peers
            .get(&peer_key)
            .is_some_and(|&until_ms| now_ms < until_ms)
    }

    /// Returns `true` while `piece` is still parked waiting for the hashes of `kind`.
    fn is_parked_for_hashes(&self, piece: u32, kind: HashRecoveryKind) -> bool {
        match kind {
            HashRecoveryKind::BlockHashes => self.awaiting_v2_isolation.contains(&piece),
            HashRecoveryKind::PieceRoots => self.awaiting_v2_piece_roots.contains(&piece),
        }
    }

    /// Builds the BEP 52 `HashRequest` coordinates that would unblock `piece`, or `None` when no
    /// request a conforming peer accepts exists for it (see [`validate_bep52_hash_request`]).
    ///
    /// In particular a piece larger than `512` blocks (`8 MiB`) cannot have its block hashes
    /// fetched in one request (BEP 52 caps `length` at 512), so block-level isolation is not
    /// attempted for it: the caller releases the whole piece for re-download instead.
    fn hash_request_key_for(
        &self,
        piece: u32,
        kind: HashRecoveryKind,
    ) -> Option<PendingHashReqKey> {
        let built = self.built_layout.as_ref()?;
        let &(pieces_root, fp_idx, v2_data_len, _single) = built.piece_to_v2_file.get(&piece)?;
        let files_for_root = built.v2_files_for_root(&pieces_root);
        let file_info = files_for_root
            .iter()
            .find(|info| {
                let end = info.first_global_piece.saturating_add(info.num_file_pieces);
                piece >= info.first_global_piece && piece < end
            })
            .or_else(|| files_for_root.first())?;
        let blk_sz = self.config.picker_config.block_size.max(1);
        let piece_len = self
            .picker
            .as_ref()
            .map_or(self.piece_length, PiecePicker::piece_length)
            .max(1);
        let leaf_blocks = file_info.file_length.div_ceil(u64::from(blk_sz)).max(1);
        let tree_height =
            u8::try_from(leaf_blocks.next_power_of_two().trailing_zeros()).unwrap_or(0);

        let query = match kind {
            HashRecoveryKind::BlockHashes => {
                let blocks_per_piece = piece_len.checked_div(blk_sz).unwrap_or(1).max(1);
                let span_blocks = v2_data_len
                    .div_ceil(blk_sz)
                    .max(1)
                    .checked_next_power_of_two()?;
                let span_h = u8::try_from(span_blocks.trailing_zeros()).unwrap_or(0);
                Bep52HashQuery {
                    base_layer: 0,
                    index: fp_idx.checked_mul(blocks_per_piece)?,
                    length: span_blocks,
                    proof_layers: tree_height.saturating_sub(span_h),
                }
            }
            HashRecoveryKind::PieceRoots => {
                if file_info.num_file_pieces <= 1 {
                    return None;
                }
                let base_layer = piece_layer_level(piece_len);
                if base_layer > tree_height {
                    return None;
                }
                let req_len = file_info
                    .num_file_pieces
                    .min(crate::layout::MAX_BEP52_HASH_REQUEST_LEN)
                    .next_power_of_two()
                    .clamp(2, crate::layout::MAX_BEP52_HASH_REQUEST_LEN);
                let index = fp_idx
                    .checked_div(req_len)
                    .unwrap_or(0)
                    .saturating_mul(req_len);
                let span_h = u8::try_from(req_len.trailing_zeros()).unwrap_or(0);
                Bep52HashQuery {
                    base_layer,
                    index,
                    length: req_len,
                    proof_layers: tree_height.saturating_sub(base_layer.saturating_add(span_h)),
                }
            }
        };
        // Never emit a request our own serving side (or any conforming peer) would refuse.
        validate_bep52_hash_request(file_info.file_length, piece_len, query).ok()?;
        Some((
            pieces_root,
            query.base_layer,
            query.index,
            query.length,
            query.proof_layers,
        ))
    }

    /// Picks the peer to ask for `piece`'s hashes: a connected, unbanned, v2-capable peer that is
    /// not excluded and has request capacity, preferring one whose bitfield has the piece.
    fn pick_hash_peer(&self, piece: u32, now_ms: u64) -> Option<PeerKey> {
        self.active_peers
            .values()
            .filter(|p| {
                !self.smart_ban.is_banned(p.key.0)
                    && !self.is_hash_peer_excluded(p.key, now_ms)
                    && p.remote_handshake
                        .as_ref()
                        .is_some_and(PeerHandshake::supports_v2)
                    && self
                        .pending_hash_requests
                        .get(&p.key)
                        .is_none_or(|q| q.len() < BEP52_MAX_PENDING_HASH_REQUESTS_PER_PEER)
            })
            .min_by_key(|p| {
                (
                    !p.bitfield.has(piece),
                    self.pending_hash_requests
                        .get(&p.key)
                        .map_or(0, HashSet::len),
                    p.key.0,
                )
            })
            .map(|p| p.key)
    }

    /// Advances BEP 52 hash recovery for one parked piece: joins or sends a `HashRequest`, keeps
    /// waiting for an eligible peer, or releases the piece back to the picker.
    ///
    /// A piece never leaves the parked state as "verified" from here; only a `Hashes` reply whose
    /// Merkle proof checks out against the file's `pieces root` can lead to that.
    fn drive_hash_recovery(
        &mut self,
        piece: u32,
        kind: HashRecoveryKind,
        now_ms: u64,
        effects: &mut Vec<SwarmEffect>,
    ) {
        if !self.is_parked_for_hashes(piece, kind) {
            self.hash_recovery.remove(&(piece, kind));
            return;
        }
        let Some(key) = self.hash_request_key_for(piece, kind) else {
            self.release_hash_stalled_piece(piece, kind, now_ms, effects);
            return;
        };
        let mut state = self
            .hash_recovery
            .get(&(piece, kind))
            .copied()
            .unwrap_or(HashRecovery {
                attempts: 0,
                waiting_on: None,
                deadline_ms: now_ms.saturating_add(BEP52_HASH_REQUEST_TIMEOUT_MS),
            });

        // Still attached to a live request: nothing to do until it answers or times out.
        if let Some(waiting_on) = state.waiting_on
            && self.hash_request_deadlines.contains_key(&waiting_on)
        {
            self.hash_recovery.insert((piece, kind), state);
            return;
        }
        state.waiting_on = None;

        // The same request may already be outstanding on behalf of a sibling piece: join it.
        let joinable = self
            .hash_request_deadlines
            .iter()
            .filter(|((_, k), _)| *k == key)
            .map(|(&(peer, _), &deadline_ms)| (peer, deadline_ms))
            .min_by_key(|(peer, _)| peer.0);
        if let Some((peer, deadline_ms)) = joinable {
            state.waiting_on = Some((peer, key));
            state.deadline_ms = deadline_ms;
            self.hash_recovery.insert((piece, kind), state);
            return;
        }

        if state.attempts >= BEP52_HASH_RECOVERY_MAX_ATTEMPTS {
            self.release_hash_stalled_piece(piece, kind, now_ms, effects);
            return;
        }

        let Some(peer) = self.pick_hash_peer(piece, now_ms) else {
            if state.attempts == 0 && now_ms < state.deadline_ms {
                // No eligible v2 peer yet: hold the piece until the deadline in case one
                // connects or an exclusion lapses (re-driven from the handshake and the tick).
                self.hash_recovery.insert((piece, kind), state);
            } else {
                self.release_hash_stalled_piece(piece, kind, now_ms, effects);
            }
            return;
        };

        let deadline_ms = now_ms.saturating_add(BEP52_HASH_REQUEST_TIMEOUT_MS);
        // Only put a request on the wire when it is newly tracked for this peer; a duplicate
        // would be answered once and leave the second copy pending forever.
        let newly_pending = self
            .pending_hash_requests
            .entry(peer)
            .or_default()
            .insert(key);
        self.hash_request_deadlines
            .entry((peer, key))
            .or_insert(deadline_ms);
        state.attempts = state.attempts.saturating_add(1);
        state.waiting_on = Some((peer, key));
        state.deadline_ms = deadline_ms;
        self.hash_recovery.insert((piece, kind), state);
        if newly_pending {
            let (pieces_root, base_layer, index, length, proof_layers) = key;
            effects.push(SwarmEffect::SendPeerCmd(
                peer,
                PeerTxCmd::SendMessage(PeerMessage::HashRequest {
                    pieces_root,
                    base_layer,
                    index,
                    length,
                    proof_layers,
                }),
            ));
        }
    }

    /// Gives a piece that could not obtain its BEP 52 hashes back to the picker: every block is
    /// reset so the piece is downloaded and verified again from scratch. It is never marked as
    /// verified on this path.
    fn release_hash_stalled_piece(
        &mut self,
        piece: u32,
        kind: HashRecoveryKind,
        now_ms: u64,
        effects: &mut Vec<SwarmEffect>,
    ) {
        self.hash_recovery.remove(&(piece, kind));
        let was_parked = match kind {
            HashRecoveryKind::BlockHashes => self.awaiting_v2_isolation.remove(&piece),
            HashRecoveryKind::PieceRoots => self.awaiting_v2_piece_roots.remove(&piece),
        };
        if !was_parked {
            return;
        }
        self.v2_block_hashes_cache.remove(&piece);
        self.pending_piece_blocks.remove(&piece);
        if let Some(ref mut picker) = self.picker {
            let _ = picker.restore_piece(piece, true);
            self.left_bytes = picker.remaining_want_bytes();
        }
        effects.push(SwarmEffect::EmitEvent(SwarmEvent::PieceFailed {
            id: self.id,
            piece,
        }));
        self.refill_all_pipelines(now_ms, effects);
    }

    /// Re-drives every parked piece that is not attached to a live `HashRequest` (its peer
    /// disconnected, rejected, timed out, or it is still waiting for an eligible peer).
    fn redrive_unattached_hash_recovery(&mut self, now_ms: u64, effects: &mut Vec<SwarmEffect>) {
        if self.hash_recovery.is_empty() {
            return;
        }
        let mut unattached: Vec<(u32, HashRecoveryKind, HashRecovery)> = self
            .hash_recovery
            .iter()
            .filter(|(_, st)| {
                st.waiting_on
                    .is_none_or(|w| !self.hash_request_deadlines.contains_key(&w))
            })
            .map(|(&(piece, kind), &st)| (piece, kind, st))
            .collect();
        unattached.sort_by_key(|&(piece, kind, _)| (piece, kind == HashRecoveryKind::PieceRoots));
        for (piece, kind, st) in unattached {
            if st.waiting_on.is_none()
                && now_ms >= st.deadline_ms
                && self.is_parked_for_hashes(piece, kind)
            {
                // Waited a full deadline without ever finding an eligible peer.
                self.release_hash_stalled_piece(piece, kind, now_ms, effects);
            } else {
                self.drive_hash_recovery(piece, kind, now_ms, effects);
            }
        }
    }

    /// Expires overdue BEP 52 hash requests and lapsed peer exclusions at `now_ms`, then rotates
    /// the affected pieces to another eligible peer or releases them back to the picker.
    ///
    /// Driven by [`Self::on_tick`]; the shard also calls it after a peer disconnects so pieces
    /// that were waiting on that peer are re-requested immediately.
    pub fn service_hash_recovery(&mut self, now_ms: u64) -> Vec<SwarmEffect> {
        let mut effects = Vec::new();
        self.service_hash_recovery_into(now_ms, &mut effects);
        effects
    }

    fn service_hash_recovery_into(&mut self, now_ms: u64, effects: &mut Vec<SwarmEffect>) {
        self.hash_rejected_peers
            .retain(|_, until_ms| now_ms < *until_ms);
        let mut expired: Vec<(PeerKey, PendingHashReqKey)> = self
            .hash_request_deadlines
            .iter()
            .filter(|&(_, &deadline_ms)| now_ms >= deadline_ms)
            .map(|(&req, _)| req)
            .collect();
        expired.sort_by_key(|&(peer, _)| peer.0);
        for (peer, key) in expired {
            self.hash_request_deadlines.remove(&(peer, key));
            if let Some(pending) = self.pending_hash_requests.get_mut(&peer) {
                pending.remove(&key);
            }
            // A silent peer is skipped for a while, not forever: it may simply have been busy.
            self.hash_rejected_peers
                .insert(peer, now_ms.saturating_add(BEP52_HASH_PEER_EXCLUSION_MS));
        }
        self.redrive_unattached_hash_recovery(now_ms, effects);
    }

    /// Number of pieces currently parked waiting for BEP 52 hashes (block hashes or piece roots).
    #[must_use]
    pub fn hash_stalled_piece_count(&self) -> usize {
        self.awaiting_v2_isolation
            .len()
            .saturating_add(self.awaiting_v2_piece_roots.len())
    }

    #[allow(clippy::too_many_arguments)]
    fn on_bep52_hashes(
        &mut self,
        peer_key: PeerKey,
        pieces_root: [u8; 32],
        base_layer: u8,
        index: u32,
        length: u32,
        proof_layers: u8,
        hashes: Vec<[u8; 32]>,
        effects: &mut Vec<SwarmEffect>,
    ) {
        let solicited = self
            .pending_hash_requests
            .get_mut(&peer_key)
            .is_some_and(|pending| {
                pending.remove(&(pieces_root, base_layer, index, length, proof_layers))
            });
        if !solicited {
            return;
        }
        let now_ms = self.last_clock_ms;
        self.hash_request_deadlines.remove(&(
            peer_key,
            (pieces_root, base_layer, index, length, proof_layers),
        ));
        let Some(file_infos) = self
            .built_layout
            .as_ref()
            .map(|built| built.v2_files_for_root(&pieces_root).to_vec())
            .filter(|infos| !infos.is_empty())
        else {
            self.redrive_unattached_hash_recovery(now_ms, effects);
            return;
        };
        let Some(primary_info) = file_infos.first() else {
            self.redrive_unattached_hash_recovery(now_ms, effects);
            return;
        };
        let Ok(verified_nodes) = verify_bep52_hashes_proof(
            &pieces_root,
            primary_info.file_length,
            base_layer,
            index,
            length,
            proof_layers,
            &hashes,
        ) else {
            // Banning disconnects the peer, which re-drives every piece that was waiting on it
            // towards another eligible peer (see `disconnect_peer_internal`).
            self.ban_and_disconnect_peer(
                peer_key,
                "invalid BEP 52 Merkle proof in Hashes message".to_owned(),
                effects,
            );
            return;
        };

        let piece_len = self
            .picker
            .as_ref()
            .map_or(16_384, PiecePicker::piece_length);
        let blk_u32 = self.config.picker_config.block_size.max(1);
        let blocks_per_piece = piece_len.checked_div(blk_u32).unwrap_or(1).max(1);

        let is_piece_layer = base_layer == piece_layer_level(piece_len);
        if base_layer == 0 {
            let fp_idx = index.checked_div(blocks_per_piece).unwrap_or(0);
            let node_vec = verified_nodes.to_vec();
            if blocks_per_piece > 1 || node_vec.len() == 1 {
                for file_info in &file_infos {
                    if file_info.file_length != primary_info.file_length
                        && verify_bep52_hashes_proof(
                            &pieces_root,
                            file_info.file_length,
                            base_layer,
                            index,
                            length,
                            proof_layers,
                            &hashes,
                        )
                        .is_err()
                    {
                        continue;
                    }
                    if fp_idx >= file_info.num_file_pieces {
                        continue;
                    }
                    let global_piece = file_info.first_global_piece.saturating_add(fp_idx);
                    self.v2_block_hashes_cache
                        .insert(global_piece, node_vec.clone());
                    self.hash_recovery
                        .remove(&(global_piece, HashRecoveryKind::BlockHashes));
                    if self.awaiting_v2_isolation.remove(&global_piece)
                        && self.reading_v2_isolation.insert(global_piece)
                    {
                        effects.push(SwarmEffect::ReadBlocksForV2Isolation {
                            id: self.id,
                            generation: self.generation,
                            piece: global_piece,
                            expected_hashes: node_vec.clone(),
                        });
                    }
                }
            }
        }
        if is_piece_layer {
            let mut updated_roots = Vec::new();
            let mut verify_pieces = Vec::new();
            for file_info in &file_infos {
                if file_info.file_length != primary_info.file_length
                    && verify_bep52_hashes_proof(
                        &pieces_root,
                        file_info.file_length,
                        base_layer,
                        index,
                        length,
                        proof_layers,
                        &hashes,
                    )
                    .is_err()
                {
                    continue;
                }
                for (off, &root) in verified_nodes.iter().enumerate() {
                    let fp = index.saturating_add(u32::try_from(off).unwrap_or(0));
                    if fp >= file_info.num_file_pieces {
                        break;
                    }
                    let gp = file_info.first_global_piece.saturating_add(fp);
                    self.v2_piece_roots_cache.insert(gp, root);
                    updated_roots.push((gp, root));
                    self.hash_recovery
                        .remove(&(gp, HashRecoveryKind::PieceRoots));
                    if self.awaiting_v2_piece_roots.remove(&gp) && self.verifying_pieces.insert(gp)
                    {
                        verify_pieces.push(gp);
                    }
                }
            }
            if !updated_roots.is_empty() {
                effects.push(SwarmEffect::UpdateDiskV2PieceRoots {
                    id: self.id,
                    generation: self.generation,
                    roots: updated_roots,
                    verify_pieces,
                });
            }
        }
        // Any piece that was attached to this request but was not satisfied by the reply must
        // not stay parked on a request that no longer exists.
        self.redrive_unattached_hash_recovery(now_ms, effects);
    }

    fn complete_verified_piece(&mut self, piece: u32, now_ms: u64, effects: &mut Vec<SwarmEffect>) {
        self.v2_block_hashes_cache.remove(&piece);
        let true_block_hashes_and_contribs = self.pending_piece_blocks.remove(&piece);

        if let Some(ref mut picker) = self.picker {
            let _ = picker.piece_passed(piece);
            self.left_bytes = picker.remaining_want_bytes();
        }
        if let Some(byte) = self.have_bits.get_mut((piece / 8) as usize) {
            let bit = 7_u32.saturating_sub(piece.checked_rem(8).unwrap_or(0));
            *byte |= 1_u8.checked_shl(bit).unwrap_or(0);
        }

        if let Some(map) = true_block_hashes_and_contribs {
            let mut max_b = 0_u32;
            for &b in map.keys() {
                max_b = max_b.max(b.saturating_add(1));
            }
            let mut hashes = vec![[0_u8; 32]; max_b as usize];
            let mut contribs = Vec::new();
            for (b, (pk, d)) in map {
                if let Some(slot) = hashes.get_mut(b as usize) {
                    *slot = d;
                }
                if !contribs.contains(&pk.0) {
                    contribs.push(pk.0);
                }
            }
            let convicted = self.smart_ban.on_v1_piece_passed(piece, &hashes, &contribs);
            for c_id in convicted {
                self.ban_and_disconnect_peer(
                    PeerKey(c_id),
                    format!("Smart Ban convicted poisoner after piece {piece} passed"),
                    effects,
                );
            }
        }

        effects.push(SwarmEffect::EmitEvent(SwarmEvent::PiecePassed {
            id: self.id,
            piece,
        }));

        if !self.super_seeding {
            let keys: Vec<PeerKey> = self.active_peers.keys().copied().collect();
            for pk in keys {
                effects.push(SwarmEffect::SendPeerCmd(
                    pk,
                    PeerTxCmd::SendMessage(PeerMessage::Have(piece)),
                ));
            }
        }

        let finished = self.picker.as_ref().is_some_and(PiecePicker::is_finished);
        let full_seed = self.is_full_seed();
        if finished {
            let keys: Vec<PeerKey> = self.active_peers.keys().copied().collect();
            for pk in keys {
                let peer_is_seed = self.active_peers.get(&pk).is_some_and(|p| {
                    p.bitfield.is_seed() || p.counted_as_seed_in_picker || p.upload_only
                });
                if full_seed && peer_is_seed {
                    self.disconnect_seed_to_seed_peer(pk, effects);
                } else if let Some(p) = self.active_peers.get_mut(&pk)
                    && p.am_interested
                {
                    p.am_interested = false;
                    effects.push(SwarmEffect::SendPeerCmd(
                        pk,
                        PeerTxCmd::SetAmInterested(false),
                    ));
                }
            }
        } else if let Some(ref picker) = self.picker {
            for p in self.active_peers.values_mut() {
                if !p.am_interested || p.counted_as_seed_in_picker || !p.bitfield.has(piece) {
                    continue;
                }
                let mut any_needed = false;
                for idx in 0..picker.num_pieces() {
                    if !picker.have_piece(idx)
                        && picker.piece_priority(idx) > 0
                        && p.bitfield.has(idx)
                    {
                        any_needed = true;
                        break;
                    }
                }
                if !any_needed {
                    p.am_interested = false;
                    effects.push(SwarmEffect::SendPeerCmd(
                        p.key,
                        PeerTxCmd::SetAmInterested(false),
                    ));
                }
            }
        }
        if finished && let Some(ref mut rt) = self.rate_trackers {
            rt.clear_download_on_finish();
        }
        if let Some(ref mut ts) = self.tracker_state {
            ts.record_session_traffic(0, 0, self.left_bytes);
            if finished {
                ts.on_download_completed(now_ms);
            }
        }

        if finished && self.seeding_started_ms.is_none() {
            self.seeding_started_ms = Some(now_ms);
            effects.push(SwarmEffect::EmitEvent(SwarmEvent::TorrentCompleted {
                id: self.id,
            }));
            if !self.is_private {
                self.last_dht_lookup_ms = now_ms;
                effects.push(SwarmEffect::SendDhtGetPeers {
                    id: self.id,
                    info_hash: self.info_hashes.primary_v1_or_truncated(),
                    is_private: false,
                });
            }
        }
        effects.push(SwarmEffect::PersistResume(self.build_resume_record()));
        if !finished && !self.paused && !self.queue_paused {
            self.refill_all_pipelines(now_ms, effects);
        }
    }

    fn refresh_peer_interested_and_pipeline(
        &mut self,
        peer_key: PeerKey,
        now_ms: u64,
        effects: &mut Vec<SwarmEffect>,
    ) {
        let (want_interested, cur_interested) = {
            let Some(p) = self.active_peers.get(&peer_key) else {
                return;
            };
            let Some(ref picker) = self.picker else {
                return;
            };
            let mut any_needed = false;
            if !self.paused && !self.queue_paused {
                for idx in 0..picker.num_pieces() {
                    if !picker.have_piece(idx)
                        && picker.piece_priority(idx) > 0
                        && p.bitfield.has(idx)
                    {
                        any_needed = true;
                        break;
                    }
                }
            }
            (any_needed, p.am_interested)
        };

        if want_interested != cur_interested {
            if let Some(p) = self.active_peers.get_mut(&peer_key) {
                p.am_interested = want_interested;
            }
            effects.push(SwarmEffect::SendPeerCmd(
                peer_key,
                PeerTxCmd::SetAmInterested(want_interested),
            ));
        }

        if want_interested {
            self.fill_peer_pipeline(peer_key, now_ms, effects);
        }
    }

    /// Restores a deferred outbound dial candidate to `Candidate` without penalizing `fail_count`.
    pub fn on_peer_dial_deferred(&mut self, peer_key: PeerKey) {
        self.peer_table.on_dial_deferred(peer_key);
    }

    /// Collects request pipeline refills across all active peers.
    pub fn refill_all_pipelines_effects(&mut self, now_ms: u64) -> Vec<SwarmEffect> {
        let mut effects = Vec::new();
        if !self.paused && !self.queue_paused {
            self.refill_all_pipelines(now_ms, &mut effects);
        }
        effects
    }

    fn refill_all_pipelines(&mut self, now_ms: u64, effects: &mut Vec<SwarmEffect>) {
        let mut keys: Vec<(u64, usize, PeerKey)> = self
            .active_peers
            .iter()
            .map(|(&pk, p)| (p.dl_rate.rate_bps(now_ms), p.max_pipeline, pk))
            .collect();
        keys.sort_unstable_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| a.2.0.cmp(&b.2.0))
        });
        for (_, _, pk) in keys {
            self.fill_peer_pipeline(pk, now_ms, effects);
        }
    }

    fn fill_peer_pipeline(
        &mut self,
        peer_key: PeerKey,
        now_ms: u64,
        effects: &mut Vec<SwarmEffect>,
    ) {
        if self.paused || self.queue_paused || !self.metadata_known {
            return;
        }
        let picked = {
            let Self {
                picker,
                active_peers,
                smart_ban,
                rng,
                ..
            } = self;
            let Some(picker) = picker.as_mut() else {
                return;
            };
            if picker.is_finished() {
                return;
            }
            let Some(peer) = active_peers.get(&peer_key) else {
                return;
            };
            let room = peer.max_pipeline.saturating_sub(peer.in_flight_requests);
            if room == 0 {
                return;
            }
            let choked = peer.peer_choking;
            let allowed_fast = &peer.remote_allowed_fast;
            if choked
                && !allowed_fast.iter().any(|&p| {
                    peer.bitfield.has(p) && !picker.have_piece(p) && picker.piece_priority(p) > 0
                })
            {
                return;
            }
            let bitfield = &peer.bitfield;
            let suggested = peer.suggested_pieces.as_slice();
            let is_reverse = peer.is_reverse;
            let ewma_ms = peer.ewma_block_ms;
            let on_parole = smart_ban.is_on_parole(peer_key.0);

            let has_fn = |p_idx: u32| -> bool {
                if !bitfield.has(p_idx) {
                    return false;
                }
                if choked && !allowed_fast.contains(&p_idx) {
                    return false;
                }
                true
            };

            let ctx = PickPeerContext {
                peer_id: peer_key.0,
                has_piece: &has_fn,
                on_parole,
                prefer_contiguous_blocks: 0,
                align_expanded_pieces: false,
                is_reverse,
                allow_endgame: true,
                now_ms,
                preempt_window_ms: DEFAULT_PREEMPT_WINDOW_MS,
                peer_ewma_block_ms: ewma_ms,
                suggested_pieces: suggested,
            };

            picker.pick_pieces(&ctx, room, rng)
        };
        if picked.is_empty() {
            return;
        }
        let oldest_pending = if let Some(p) = self.active_peers.get_mut(&peer_key) {
            p.in_flight_requests = p.in_flight_requests.saturating_add(picked.len());
            for blk in &picked {
                p.pending_request_times
                    .insert((blk.piece, blk.offset), now_ms);
            }
            p.pending_request_times.values().copied().min()
        } else {
            None
        };
        if let Some(entry) = self.peer_table.get_mut(peer_key) {
            entry.has_pending_request_since_ms = oldest_pending;
        }
        for blk in picked {
            effects.push(SwarmEffect::SendPeerCmd(
                peer_key,
                PeerTxCmd::QueueRequest {
                    index: blk.piece,
                    begin: blk.offset,
                    length: blk.length,
                },
            ));
        }
    }

    /// Rolls back a `QueueRequest` reservation when the peer's outbound command channel is full
    /// or closed, releasing the block in [`PiecePicker`] and restoring `in_flight_requests`.
    pub fn rollback_queued_request(&mut self, peer_key: PeerKey, index: u32, begin: u32) {
        let blk_sz = self.config.picker_config.block_size.max(1);
        let block_idx = begin.checked_div(blk_sz).unwrap_or(0);
        if let Some(ref mut picker) = self.picker {
            picker.abort_download(index, block_idx, peer_key.0);
        }
        let oldest_pending = if let Some(p) = self.active_peers.get_mut(&peer_key) {
            if p.pending_request_times.remove(&(index, begin)).is_some() {
                p.in_flight_requests = p.in_flight_requests.saturating_sub(1);
            }
            p.pending_request_times.values().copied().min()
        } else {
            return;
        };
        if let Some(entry) = self.peer_table.get_mut(peer_key) {
            entry.has_pending_request_since_ms = oldest_pending;
        }
    }

    /// Handles a peer disconnection, releasing picker requests/refcounts cleanly.
    ///
    /// BEP 52 hash requests outstanding to the peer are forgotten here; the pieces that were
    /// waiting on them are re-requested from another peer by [`Self::service_hash_recovery`]
    /// (called by the shard right after this, and by every tick).
    pub fn on_peer_disconnected(&mut self, peer_key: PeerKey, failed: bool) {
        self.pending_hash_requests.remove(&peer_key);
        self.hash_request_deadlines
            .retain(|(peer, _), _| *peer != peer_key);
        self.lazy_upload_waiters.retain(|_, waiters| {
            waiters.retain(|&(pk, _, _, _)| pk != peer_key);
            !waiters.is_empty()
        });
        if let Some(removed) = self.active_peers.remove(&peer_key) {
            // Only an obfuscated attempt that died before the BitTorrent handshake—and never
            // previously completed or advertised MSE—arms the bounded-TTL plaintext retry flag.
            if self.config.session.mse_policy == MsePolicy::Preferred
                && (removed.encrypted || removed.mse_attempted)
                && removed.remote_handshake.is_none()
                && let Some(entry) = self.peer_table.get_mut(peer_key)
                && !entry.is_mse_capable()
            {
                entry.mse_failed = true;
                entry.mse_failed_at_ms = Some(self.last_clock_ms);
            }
            if let Some(ref mut picker) = self.picker {
                picker.abort_peer_requests(peer_key.0);
                if removed.counted_in_picker {
                    if removed.counted_as_seed_in_picker {
                        picker.dec_refcount_all();
                    } else {
                        picker.dec_refcount_bitfield(|idx| removed.bitfield.has(idx));
                    }
                }
            }
            if let Some(ref mut ss) = self.super_seed {
                ss.on_peer_disconnected(peer_key.0);
            }
        }
        if let Some(ref mut asm) = self.metadata_assembler {
            asm.release_peer(peer_key.0);
        }
        self.smart_ban.forget_peer_ephemeral(peer_key.0);
        self.peer_table.on_disconnected(peer_key, failed);
    }

    fn ban_and_disconnect_peer(
        &mut self,
        peer_key: PeerKey,
        reason: String,
        effects: &mut Vec<SwarmEffect>,
    ) {
        self.smart_ban.ban_peer(peer_key.0);
        if let Some(addr) = self.peer_table.get(peer_key).map(|e| e.addr) {
            effects.push(SwarmEffect::EmitEvent(SwarmEvent::PeerBanned {
                id: self.id,
                peer_key,
                addr,
            }));
        }
        self.disconnect_peer_internal(peer_key, Some(reason), true, effects);
    }

    #[must_use]
    fn is_full_seed(&self) -> bool {
        self.picker
            .as_ref()
            .is_some_and(|p| p.num_pieces() > 0 && p.num_have() == p.num_pieces())
    }

    fn disconnect_seed_to_seed_peer(&mut self, peer_key: PeerKey, effects: &mut Vec<SwarmEffect>) {
        if let Some(peer) = self.active_peers.get(&peer_key) {
            match peer.tx.try_send(PeerTxCmd::Close) {
                Ok(()) => {}
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                    effects.push(SwarmEffect::ClosePeerChannel(peer.tx.clone()));
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {}
            }
        }
        self.on_peer_disconnected(peer_key, false);
        if let Some(entry) = self.peer_table.get_mut(peer_key) {
            entry.is_seed = true;
            entry.pex_seed_hint = false;
        }
        effects.push(SwarmEffect::DisconnectPeer {
            peer_key,
            reason: Some("seed-to-seed disconnect".to_owned()),
            ban: false,
        });
        if !self.paused && !self.queue_paused {
            self.redrive_unattached_hash_recovery(self.last_clock_ms, effects);
        }
    }

    fn disconnect_peer_internal(
        &mut self,
        peer_key: PeerKey,
        reason: Option<String>,
        ban: bool,
        effects: &mut Vec<SwarmEffect>,
    ) {
        if let Some(peer) = self.active_peers.get(&peer_key) {
            match peer.tx.try_send(PeerTxCmd::Close) {
                Ok(()) => {}
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                    effects.push(SwarmEffect::ClosePeerChannel(peer.tx.clone()));
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {}
            }
        }
        self.on_peer_disconnected(peer_key, true);
        if ban {
            self.peer_table.ban_peer(peer_key);
        } else {
            self.peer_table.remove(peer_key);
        }
        effects.push(SwarmEffect::DisconnectPeer {
            peer_key,
            reason,
            ban,
        });
        // Pieces that were waiting on a BEP 52 hash request to this peer move to another peer.
        if !self.paused && !self.queue_paused {
            self.redrive_unattached_hash_recovery(self.last_clock_ms, effects);
        }
    }

    /// Inserts discovered peers (Tracker, DHT, LSD) while strictly rejecting non-tracker
    /// sources for `private=1` (BEP 27) torrents.
    pub fn add_discovered_peers(
        &mut self,
        addrs: Vec<SocketAddr>,
        source: PeerSource,
        blocklist: &IpBlocklist,
        now_ms: u64,
    ) -> Vec<SwarmEffect> {
        let mut effects = Vec::new();
        if self.is_private && source != PeerSource::Tracker {
            return effects;
        }
        for addr in addrs {
            let _ = self.peer_table.insert_or_get(addr, source, blocklist);
        }
        if !self.paused && !self.queue_paused {
            let avail_slots = self
                .config
                .max_peers_per_torrent
                .saturating_sub(self.active_peers.len());
            if avail_slots > 0 {
                let candidates = self.peer_table.select_connect_candidates_filtered(
                    now_ms,
                    5_000,
                    avail_slots.min(16),
                    self.is_full_seed(),
                );
                if !candidates.is_empty() {
                    for &(pk, _) in &candidates {
                        if let Some(e) = self.peer_table.get_mut(pk) {
                            e.state = PeerConnState::Connecting;
                            e.last_attempt_ms = Some(now_ms);
                        }
                    }
                    effects.push(SwarmEffect::DialPeers(candidates));
                }
            }
        }
        effects
    }

    /// Advances periodic swarm maintenance (choker, PEX, metadata timeouts, tracker announces, dials)
    /// at monotonic `now_ms`, without per-torrent background timers when idle.
    pub fn on_tick(
        &mut self,
        now_ms: u64,
        policy: &CompartmentPolicy,
        tracker_backend: Option<&dyn TrackerBackend>,
        tracker_client: Option<&CompartmentTrackerClient>,
    ) -> Vec<SwarmEffect> {
        self.last_clock_ms = self.last_clock_ms.max(now_ms);
        self.last_tick_timed_out_requests = 0;
        let mut effects = Vec::new();
        if self.paused || self.queue_paused {
            return effects;
        }
        if let Some(resume_at) = self.exit_rotation_resume_at_ms {
            if now_ms < resume_at {
                return effects;
            }
            self.exit_rotation_resume_at_ms = None;
            effects.push(SwarmEffect::SyncInboundAccept {
                id: self.id,
                enabled: true,
            });
            if !self.is_private {
                self.last_dht_lookup_ms = now_ms;
                effects.push(SwarmEffect::SendDhtGetPeers {
                    id: self.id,
                    info_hash: self.info_hashes.primary_v1_or_truncated(),
                    is_private: false,
                });
            }
        }

        // 1. Metadata timeout expiration and retries.
        if !self.metadata_known
            && let Some(ref mut asm) = self.metadata_assembler
        {
            asm.expire_stale_requests(now_ms, DEFAULT_METADATA_REQ_TIMEOUT_MS);
            self.retry_metadata_from_honest_peers(now_ms, &mut effects);
        }

        // 1b. Unlock pieces whose transient disk write-failure backoff has elapsed.
        if !self.write_failed_pieces.is_empty() {
            let due_write_retries: Vec<u32> = self
                .write_failed_pieces
                .iter()
                .filter_map(|(&p, &(retry_at, _))| (now_ms >= retry_at).then_some(p))
                .collect();
            if !due_write_retries.is_empty()
                && let Some(ref mut picker) = self.picker
            {
                for p in &due_write_retries {
                    let _ = picker.restore_piece(*p, false);
                    if let Some(entry) = self.write_failed_pieces.get_mut(p) {
                        entry.0 = u64::MAX;
                    }
                }
                let peer_keys: Vec<PeerKey> = self.active_peers.keys().copied().collect();
                for pk in peer_keys {
                    self.fill_peer_pipeline(pk, now_ms, &mut effects);
                }
            }
        }

        // 2. Roll per-peer smoothed rates, expire stalled requests, scale adaptive pipelines,
        // and run choker sweep.
        let blk_sz = self.config.picker_config.block_size.max(1);
        let is_seeding = self.picker.as_ref().is_some_and(PiecePicker::is_finished);
        let mut total_ul_bps = 0_u64;
        let mut need_pipeline_refill = false;
        let mut timed_out_requests: Vec<(PeerKey, u32, u32)> = Vec::new();
        let mut peer_rate_updates: Vec<(PeerKey, u64, u64, Option<u64>)> =
            Vec::with_capacity(self.active_peers.len());

        for p in self.active_peers.values_mut() {
            p.dl_rate.advance(now_ms);
            p.ul_rate.advance(now_ms);
            let dl_bps = p.dl_rate.rate_bps(now_ms);
            let ul_bps = p.ul_rate.rate_bps(now_ms);
            total_ul_bps = total_ul_bps.saturating_add(ul_bps);

            let timeout_ms = match (p.ewma_block_ms, p.ewma_dev_ms) {
                (Some(avg), Some(dev)) => avg
                    .saturating_mul(4)
                    .saturating_add(dev.saturating_mul(4))
                    .clamp(MIN_BLOCK_REQUEST_TIMEOUT_MS, MAX_BLOCK_REQUEST_TIMEOUT_MS),
                _ => MIN_BLOCK_REQUEST_TIMEOUT_MS,
            };
            let mut expired_keys: Vec<(u32, u32)> = p
                .pending_request_times
                .iter()
                .filter_map(|(&(piece, begin), &sent_ms)| {
                    (now_ms.saturating_sub(sent_ms) >= timeout_ms).then_some((piece, begin))
                })
                .collect();
            expired_keys.sort_unstable();
            let had_timeout = !expired_keys.is_empty();
            for (piece, begin) in expired_keys {
                p.pending_request_times.remove(&(piece, begin));
                p.in_flight_requests = p.in_flight_requests.saturating_sub(1);
                timed_out_requests.push((p.key, piece, begin));
            }

            let cap = p
                .remote_reqq
                .unwrap_or(MAX_PEER_PIPELINE_DEPTH)
                .clamp(1, MAX_PEER_PIPELINE_DEPTH);
            if had_timeout {
                let shrunk = p.max_pipeline.checked_div(2).unwrap_or(1);
                p.max_pipeline = shrunk.max(MIN_PEER_PIPELINE_DEPTH.min(cap)).min(cap);
                need_pipeline_refill = true;
            } else if !is_seeding && dl_bps > 0 {
                let denom = u64::from(blk_sz).saturating_mul(2).max(1);
                let target_blocks = dl_bps.saturating_mul(3).checked_div(denom).unwrap_or(0);
                let floor = DEFAULT_PEER_PIPELINE_DEPTH.min(cap);
                p.max_pipeline = usize::try_from(target_blocks)
                    .unwrap_or(cap)
                    .clamp(floor, cap);
            }
            if !is_seeding
                && (!p.peer_choking || !p.remote_allowed_fast.is_empty())
                && p.in_flight_requests < p.max_pipeline
            {
                need_pipeline_refill = true;
            }

            let oldest_pending = p.pending_request_times.values().copied().min();
            peer_rate_updates.push((p.key, dl_bps, ul_bps, oldest_pending));
        }

        self.last_tick_timed_out_requests = timed_out_requests.len();
        for (pk, piece, begin) in timed_out_requests {
            let block_idx = begin.checked_div(blk_sz).unwrap_or(0);
            let (off, len) = self
                .picker
                .as_ref()
                .and_then(|pk_state| pk_state.block_geometry(piece, block_idx))
                .unwrap_or((begin, blk_sz));
            if let Some(ref mut picker) = self.picker {
                picker.abort_download(piece, block_idx, pk.0);
            }
            effects.push(SwarmEffect::SendPeerCmd(
                pk,
                PeerTxCmd::SendCancel {
                    index: piece,
                    begin: off,
                    length: len,
                },
            ));
        }
        if need_pipeline_refill {
            self.refill_all_pipelines(now_ms, &mut effects);
        }

        for (pk, dl_bps, ul_bps, oldest_pending) in peer_rate_updates {
            if let Some(entry) = self.peer_table.get_mut(pk) {
                entry.download_rate_bps = dl_bps;
                entry.upload_rate_bps = ul_bps;
                entry.has_pending_request_since_ms = oldest_pending;
            }
        }
        if let Some(ref mut rt) = self.rate_trackers {
            let _ = rt.on_tick(now_ms, self.left_bytes, self.metadata_known, is_seeding);
            if self.active_peers.is_empty() && rt.is_idle(now_ms) {
                self.rate_trackers = None;
            }
        }
        if now_ms.saturating_sub(self.last_rate_tick_ms) >= RATE_TICK_INTERVAL_MS {
            self.last_rate_tick_ms = now_ms;
        }
        if is_seeding && total_ul_bps == 0 {
            if self.inactive_seeding_started_ms.is_none() {
                self.inactive_seeding_started_ms = Some(now_ms);
            }
        } else {
            self.inactive_seeding_started_ms = None;
        }

        let choke_interval = self.choker.config().unchoke_interval_ms;
        if !self.active_peers.is_empty()
            && now_ms.saturating_sub(self.last_choke_ms) >= choke_interval
        {
            self.last_choke_ms = now_ms;
            let inputs: Vec<PeerChokeInput> = self
                .active_peers
                .values()
                .map(|p| {
                    let entry = self.peer_table.get(p.key);
                    PeerChokeInput {
                        peer_id: p.key.0,
                        am_choking: p.am_choking,
                        peer_interested: p.peer_interested,
                        download_rate_bps: entry.map_or(0, |e| e.download_rate_bps),
                        upload_rate_bps: entry.map_or(0, |e| e.upload_rate_bps),
                        last_block_received_ms: entry.and_then(|e| e.last_block_received_ms),
                        has_pending_request_since_ms: entry
                            .and_then(|e| e.has_pending_request_since_ms),
                        peer_progress: entry.map_or(0.0, |e| e.peer_progress),
                        is_seed: entry.is_some_and(|e| e.is_seed),
                    }
                })
                .collect();
            for decision in self.choker.evaluate(&inputs, is_seeding, now_ms) {
                let pk = PeerKey(decision.peer_id);
                if let Some(p) = self.active_peers.get_mut(&pk) {
                    p.am_choking = decision.am_choking;
                }
                effects.push(SwarmEffect::SendPeerCmd(
                    pk,
                    PeerTxCmd::SetAmChoking(decision.am_choking),
                ));
                if decision.am_choking {
                    self.purge_upload_queue_on_choke(pk, &mut effects);
                }
            }
        }

        // 2b. BEP 52 hash-request deadlines: rotate timed-out requests to another peer or release
        // the piece, and retry queued uploads that were waiting for a disk-read permit.
        self.service_hash_recovery_into(now_ms, &mut effects);
        effects.extend(self.drive_pending_uploads());

        // 3. PEX delta broadcast (strictly disabled on `private=1`).
        if !self.is_private
            && !self.active_peers.is_empty()
            && now_ms.saturating_sub(self.last_pex_broadcast_ms) >= DEFAULT_PEX_INTERVAL_MS
        {
            self.last_pex_broadcast_ms = now_ms;
            if let Some(pex_msg) = self.peer_table.collect_pex_diff_if_any() {
                for p in self.active_peers.values() {
                    if p.supports_ut_pex {
                        effects.push(SwarmEffect::SendPeerCmd(
                            p.key,
                            PeerTxCmd::SendUtPex(pex_msg.clone()),
                        ));
                    }
                }
            }
        }

        // 4. Tracker announce collection (matching the timer scheduler's skip predicate).
        if let (Some(ts), Some(backend)) = (self.tracker_state.as_mut(), tracker_backend) {
            let jobs = ts.collect_due_announces(now_ms, policy, backend, tracker_client);
            if !jobs.is_empty() {
                effects.push(SwarmEffect::RunTrackerJobs {
                    id: self.id,
                    generation: self.generation,
                    jobs,
                });
            }
        }

        // 5. Periodic candidate dial sweep when under peer target.
        let is_finished = self.picker.as_ref().is_some_and(PiecePicker::is_finished);
        let dial_interval = if self.active_peers.len() < FAST_DIAL_PEER_THRESHOLD {
            FAST_DIAL_INTERVAL_MS
        } else {
            5_000
        };
        let dial_batch_cap = if self.active_peers.len() < FAST_DIAL_PEER_THRESHOLD {
            24
        } else {
            12
        };
        if now_ms.saturating_sub(self.last_dial_ms) >= dial_interval {
            self.last_dial_ms = now_ms;
            let avail = self
                .config
                .max_peers_per_torrent
                .saturating_sub(self.active_peers.len());
            if avail > 0 && !is_finished {
                let candidates = self.peer_table.select_connect_candidates(
                    now_ms,
                    5_000,
                    avail.min(dial_batch_cap),
                );
                if !candidates.is_empty() {
                    for &(pk, _) in &candidates {
                        if let Some(e) = self.peer_table.get_mut(pk) {
                            e.state = PeerConnState::Connecting;
                            e.last_attempt_ms = Some(now_ms);
                        }
                    }
                    effects.push(SwarmEffect::DialPeers(candidates));
                }
            }
        }

        // 6. Periodic DHT refresh for active public downloads needing peers.
        let unchoked_peers = self
            .active_peers
            .values()
            .filter(|p| !p.peer_choking)
            .count();
        if !self.is_private
            && !is_finished
            && (self.active_peers.len() < DHT_MIN_ACTIVE_PEERS
                || unchoked_peers < DHT_MIN_UNCHOKED_PEERS)
            && now_ms.saturating_sub(self.last_dht_lookup_ms) >= DHT_REFRESH_INTERVAL_MS
        {
            self.last_dht_lookup_ms = now_ms;
            effects.push(SwarmEffect::SendDhtGetPeers {
                id: self.id,
                info_hash: self.info_hashes.primary_v1_or_truncated(),
                is_private: false,
            });
        }

        effects
    }

    /// Computes next monotonic wakeup timestamp in ms (`None` if paused or completely idle!).
    ///
    /// Idle seeding torrents with zero active peers and no due trackers return `None` (0 timers!).
    #[must_use]
    pub fn next_wake_ms(
        &self,
        policy: &CompartmentPolicy,
        tracker_backend: Option<&dyn TrackerBackend>,
        tracker_client: Option<&CompartmentTrackerClient>,
    ) -> Option<u64> {
        if self.paused || self.queue_paused {
            return None;
        }
        if let Some(resume_at) = self.exit_rotation_resume_at_ms {
            return Some(resume_at);
        }
        let mut earliest: Option<u64> = None;
        if let (Some(ts), Some(backend)) = (self.tracker_state.as_ref(), tracker_backend)
            && let Some(t) = ts.next_announce_at_ms(policy, backend, tracker_client)
        {
            earliest = Some(earliest.map_or(t, |cur| cur.min(t)));
        }
        if !self.active_peers.is_empty() || self.rate_trackers.is_some() {
            let rate_due = self.last_rate_tick_ms.saturating_add(RATE_TICK_INTERVAL_MS);
            earliest = Some(earliest.map_or(rate_due, |cur| cur.min(rate_due)));
        }
        if !self.active_peers.is_empty() {
            let choke_due = self
                .last_choke_ms
                .saturating_add(self.choker.config().unchoke_interval_ms);
            earliest = Some(earliest.map_or(choke_due, |cur| cur.min(choke_due)));
        }
        if !self.metadata_known
            && self.metadata_assembler.is_some()
            && !self.active_peers.is_empty()
        {
            let meta_due = self
                .last_dial_ms
                .saturating_add(DEFAULT_METADATA_REQ_TIMEOUT_MS);
            earliest = Some(earliest.map_or(meta_due, |cur| cur.min(meta_due)));
        }
        // A parked BEP 52 piece must be revisited when its hash request (or its wait for an
        // eligible peer) expires, even if nothing else would wake this torrent.
        if let Some(hash_due) = self.hash_recovery.values().map(|st| st.deadline_ms).min() {
            earliest = Some(earliest.map_or(hash_due, |cur| cur.min(hash_due)));
        }
        let is_finished = self.picker.as_ref().is_some_and(PiecePicker::is_finished);
        if !is_finished {
            let unchoked_peers = self
                .active_peers
                .values()
                .filter(|p| !p.peer_choking)
                .count();
            if !self.is_private
                && (self.active_peers.len() < DHT_MIN_ACTIVE_PEERS
                    || unchoked_peers < DHT_MIN_UNCHOKED_PEERS)
            {
                let dht_due = self
                    .last_dht_lookup_ms
                    .saturating_add(DHT_REFRESH_INTERVAL_MS);
                earliest = Some(earliest.map_or(dht_due, |cur| cur.min(dht_due)));
            }
            if self.active_peers.len() < self.config.max_peers_per_torrent
                && self.peer_table.len() > self.active_peers.len()
            {
                let dial_interval = if self.active_peers.len() < FAST_DIAL_PEER_THRESHOLD {
                    FAST_DIAL_INTERVAL_MS
                } else {
                    5_000
                };
                let dial_due = self.last_dial_ms.saturating_add(dial_interval);
                earliest = Some(earliest.map_or(dial_due, |cur| cur.min(dial_due)));
            }
        }
        earliest
    }

    /// Applies a tracker announce outcome to `TrackerSwarmState`.
    pub fn on_tracker_result(
        &mut self,
        job: &ScheduledAnnounceJob,
        res: Result<AnnounceResponse, TrackerError>,
        blocklist: &IpBlocklist,
        now_ms: u64,
    ) -> Vec<SwarmEffect> {
        self.last_clock_ms = self.last_clock_ms.max(now_ms);
        let mut effects = Vec::new();
        if self.is_private && job.is_session_public_tracker {
            return effects;
        }
        match res {
            Ok(resp) => {
                if let Some(ref mut ts) = self.tracker_state {
                    ts.on_announce_success(job, &resp, now_ms);
                    effects.push(SwarmEffect::EmitEvent(SwarmEvent::TrackerStatusChanged {
                        id: self.id,
                    }));
                }
                let source = if job.is_session_public_tracker {
                    PeerSource::SessionPublicTracker
                } else {
                    PeerSource::Tracker
                };
                effects.extend(self.add_discovered_peers(resp.peers, source, blocklist, now_ms));
            }
            Err(err) => {
                if let Some(ref mut ts) = self.tracker_state {
                    ts.on_announce_failure(job, err, now_ms);
                    effects.push(SwarmEffect::EmitEvent(SwarmEvent::TrackerStatusChanged {
                        id: self.id,
                    }));
                }
            }
        }
        effects
    }

    /// Pauses the torrent swarm, disconnecting active peers and collecting `event=stopped`
    /// tracker jobs.
    pub fn pause(
        &mut self,
        tracker_client: Option<&CompartmentTrackerClient>,
    ) -> (Vec<SwarmEffect>, Vec<ScheduledAnnounceJob>) {
        self.paused = true;
        self.queue_paused = false;
        self.rechecking = false;
        self.paused_for_exit_change = false;
        self.exit_rotation_resume_at_ms = None;
        self.rate_trackers = None;
        self.peer_table
            .set_max_entries(self.config.max_peers_paused);
        let mut effects = Vec::new();
        let peer_keys: Vec<PeerKey> = self.active_peers.keys().copied().collect();
        for pk in &peer_keys {
            let pk = *pk;
            self.disconnect_peer_internal(
                pk,
                Some("torrent paused".to_owned()),
                false,
                &mut effects,
            );
        }
        let stop_jobs = match (self.tracker_state.as_mut(), tracker_client) {
            (Some(ts), Some(client)) => ts.pause(client),
            _ => Vec::new(),
        };
        effects.push(SwarmEffect::PersistResume(self.build_resume_record()));
        (effects, stop_jobs)
    }

    /// Resumes a paused torrent swarm.
    pub fn resume(
        &mut self,
        tracker_client: Option<&CompartmentTrackerClient>,
        now_ms: u64,
    ) -> Vec<SwarmEffect> {
        self.paused = false;
        self.queue_paused = false;
        self.paused_for_exit_change = false;
        self.exit_rotation_resume_at_ms = None;
        self.awaiting_file_selection = false;
        if !self.write_failed_pieces.is_empty()
            && let Some(ref mut picker) = self.picker
        {
            for piece in self.write_failed_pieces.drain().map(|(p, _)| p) {
                let _ = picker.restore_piece(piece, false);
            }
        }
        self.peer_table
            .set_max_entries(self.config.max_peers_per_torrent);
        if let Some(ts) = self.tracker_state.as_mut() {
            if let Some(client) = tracker_client {
                ts.resume(client, now_ms);
            } else {
                ts.set_paused_without_client(false);
            }
        }
        let mut effects = Vec::new();
        if self.deferred_recheck_pending {
            self.begin_recheck_now(&mut effects);
        }
        self.schedule_discovery_on_start(now_ms, &mut effects);
        let peer_keys: Vec<PeerKey> = self.active_peers.keys().copied().collect();
        for pk in &peer_keys {
            let pk = *pk;
            self.refresh_peer_interested_and_pipeline(pk, now_ms, &mut effects);
        }
        effects
    }

    /// Toggles queue-enforced pausing without altering the user's explicit `paused` flag
    /// or persisted resume state (`M26`).
    pub fn set_queue_paused(
        &mut self,
        queue_paused: bool,
        tracker_client: Option<&CompartmentTrackerClient>,
        now_ms: u64,
    ) -> Vec<SwarmEffect> {
        if self.paused {
            self.queue_paused = false;
            return Vec::new();
        }
        if self.queue_paused == queue_paused {
            return Vec::new();
        }
        self.queue_paused = queue_paused;
        let mut effects = Vec::new();
        if queue_paused {
            self.exit_rotation_resume_at_ms = None;
            self.rate_trackers = None;
            self.peer_table
                .set_max_entries(self.config.max_peers_paused);
            let peer_keys: Vec<PeerKey> = self.active_peers.keys().copied().collect();
            for pk in peer_keys {
                self.disconnect_peer_internal(
                    pk,
                    Some("torrent queued by session limit".to_owned()),
                    false,
                    &mut effects,
                );
            }
            if let Some(ts) = self.tracker_state.as_mut() {
                if let Some(client) = tracker_client {
                    ts.pause_without_stopped(client);
                } else {
                    ts.set_paused_without_client(true);
                }
            }
            effects.push(SwarmEffect::SyncInboundAccept {
                id: self.id,
                enabled: false,
            });
        } else {
            self.peer_table
                .set_max_entries(self.config.max_peers_per_torrent);
            if let Some(ts) = self.tracker_state.as_mut() {
                if let Some(client) = tracker_client {
                    ts.resume(client, now_ms);
                } else {
                    ts.set_paused_without_client(false);
                }
            }
            if self.deferred_recheck_pending {
                self.begin_recheck_now(&mut effects);
            }
            self.schedule_discovery_on_start(now_ms, &mut effects);
            let peer_keys: Vec<PeerKey> = self.active_peers.keys().copied().collect();
            for pk in peer_keys {
                self.refresh_peer_interested_and_pipeline(pk, now_ms, &mut effects);
            }
            effects.push(SwarmEffect::SyncInboundAccept {
                id: self.id,
                enabled: true,
            });
        }
        effects
    }

    /// Returns `true` when inbound peer handshakes should be rejected (paused, queue-paused, or in rotation jitter).
    #[must_use]
    pub(crate) const fn blocks_inbound(&self) -> bool {
        self.paused || self.queue_paused || self.exit_rotation_resume_at_ms.is_some()
    }

    /// Aborts active public peers/lookups silently on an exit-IP/compartment transition,
    /// clears learned public peer tables and session deltas, rotates peer/tracker identities,
    /// and either pauses partial public swarms (`PausedForExitChange`) or schedules staggered
    /// recovery over `jitter_delay_ms`. Strictly a no-op for `private=1` torrents.
    #[allow(clippy::too_many_arguments)]
    pub fn rotate_public_on_exit_change(
        &mut self,
        new_peer_id: PeerId,
        new_public_tracker_key_secret: [u8; 32],
        new_compartment_tag: &str,
        jitter_delay_ms: u64,
        pause_partial_on_exit_change: bool,
        tracker_client: Option<&CompartmentTrackerClient>,
        now_ms: u64,
    ) -> Vec<SwarmEffect> {
        if self.is_private {
            return Vec::new();
        }
        self.last_clock_ms = self.last_clock_ms.max(now_ms);
        let mut effects = Vec::new();

        let peer_keys: Vec<PeerKey> = self.active_peers.keys().copied().collect();
        for pk in peer_keys {
            if let Some(peer) = self.active_peers.get(&pk) {
                match peer.tx.try_send(PeerTxCmd::AbortLocal) {
                    Ok(()) => {}
                    Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                        effects.push(SwarmEffect::AbortPeerLocal(peer.tx.clone()));
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {}
                }
            }
            self.on_peer_disconnected(pk, false);
        }
        self.peer_table.clear_peers_preserve_bans();
        self.metadata_rejected_peers.clear();
        self.hash_rejected_peers.clear();
        effects.push(SwarmEffect::CancelDhtForTorrent(self.id));

        if let Some(client) = tracker_client {
            if let Some(v1) = self.info_hashes.v1() {
                client.cancel_torrent_inflight(v1);
            }
            if let Some(v2) = self.info_hashes.v2() {
                client.cancel_torrent_inflight(v2.truncated_v1());
            }
        }

        self.local_peer_id = new_peer_id;
        self.tracker_key_secret = new_public_tracker_key_secret;
        self.config.compartment_tag = new_compartment_tag.to_owned();
        self.uploaded_delta = 0;
        self.downloaded_delta = 0;

        let is_partial_bitfield = self
            .picker
            .as_ref()
            .is_some_and(|p| p.num_have() > 0 && p.num_have() < p.num_pieces());

        if pause_partial_on_exit_change && !self.paused && is_partial_bitfield {
            self.paused = true;
            self.paused_for_exit_change = true;
            self.exit_rotation_resume_at_ms = None;
            self.peer_table
                .set_max_entries(self.config.max_peers_paused);
            if let Some(ref mut ts) = self.tracker_state {
                ts.rotate_public_identity(
                    new_peer_id,
                    new_public_tracker_key_secret,
                    new_compartment_tag,
                    now_ms,
                );
                if let Some(client) = tracker_client {
                    ts.pause_without_stopped(client);
                } else {
                    ts.set_paused_without_client(true);
                }
            }
            effects.push(SwarmEffect::SyncInboundAccept {
                id: self.id,
                enabled: false,
            });
            effects.push(SwarmEffect::PersistResume(self.build_resume_record()));
        } else if self.paused {
            self.exit_rotation_resume_at_ms = None;
            if let Some(ref mut ts) = self.tracker_state {
                ts.rotate_public_identity(
                    new_peer_id,
                    new_public_tracker_key_secret,
                    new_compartment_tag,
                    now_ms,
                );
            }
        } else {
            let resume_at = now_ms.saturating_add(jitter_delay_ms);
            self.paused_for_exit_change = false;
            self.exit_rotation_resume_at_ms = (jitter_delay_ms > 0).then_some(resume_at);
            self.last_dht_lookup_ms = resume_at;
            self.last_dial_ms = resume_at;
            if let Some(ref mut ts) = self.tracker_state {
                ts.rotate_public_identity(
                    new_peer_id,
                    new_public_tracker_key_secret,
                    new_compartment_tag,
                    resume_at,
                );
            }
            let inbound_ready = jitter_delay_ms == 0;
            effects.push(SwarmEffect::SyncInboundAccept {
                id: self.id,
                enabled: inbound_ready,
            });
            if inbound_ready {
                effects.push(SwarmEffect::SendDhtGetPeers {
                    id: self.id,
                    info_hash: self.info_hashes.primary_v1_or_truncated(),
                    is_private: false,
                });
            }
        }

        effects
    }

    fn sync_picker_priorities_from_storage(&mut self) {
        let Some(ref built) = self.built_layout else {
            return;
        };
        let Some(ref mut picker) = self.picker else {
            return;
        };
        let num_pieces = picker.num_pieces();
        let wanted_len = usize::try_from(num_pieces).unwrap_or(0);
        let mut wanted = vec![false; wanted_len];
        if built.storage.piece_length > 0 && num_pieces > 0 {
            let piece_len = u64::from(built.storage.piece_length);
            let max_piece = num_pieces.saturating_sub(1);
            for span in built.storage.non_empty_spans() {
                if span.is_pad || span.priority == 0 || span.end_offset <= span.start_offset {
                    continue;
                }
                let (first_p, last_p) = span_piece_range(span, piece_len, max_piece);
                for p in first_p..=last_p {
                    if let Some(slot) = usize::try_from(p).ok().and_then(|i| wanted.get_mut(i)) {
                        *slot = true;
                    }
                }
            }
        }
        let priorities: Vec<u8> = wanted
            .iter()
            .map(|&is_wanted| if is_wanted { 4 } else { 0 })
            .collect();
        picker.set_piece_priorities_bulk(&priorities);
        if self.config.prioritize_container_headers {
            picker.set_header_pieces(compute_container_header_pieces(
                &built.storage,
                self.config.container_header_bytes,
            ));
        }
        self.left_bytes = picker.remaining_want_bytes();
        // Re-arm completion when the wanted set grew past what is already on disk. Completion is
        // edge-triggered on `seeding_started_ms`, so without this reset a torrent that finished
        // with one file selected would never emit `TorrentCompleted` again after more files are
        // enabled, and the newly downloaded files would skip the post-completion flush, static
        // quarantine inspection and Mark-of-the-Web pass that event drives.
        //
        // Stats: upload/download counters and therefore the share ratio are untouched. The
        // seeding-time clock (`seeding_started_ms`) and the inactive-seeding clock restart when
        // the torrent finishes again; while it is downloading it is not seeding and both report
        // zero, so seeding-time share limits cannot fire mid-download.
        if self.seeding_started_ms.is_some() && !picker.is_finished() {
            self.seeding_started_ms = None;
            self.inactive_seeding_started_ms = None;
        }
        if let Some(ref mut ts) = self.tracker_state {
            ts.record_session_traffic(0, 0, self.left_bytes);
        }
    }

    /// Returns `true` when this torrent's web seeds are of magnet (or unrecorded) origin and are
    /// therefore subject to the magnet web-seed policy.
    #[must_use]
    pub const fn web_seeds_from_magnet(&self) -> bool {
        self.web_seeds_from_magnet
    }

    /// Overrides the recorded web-seed origin. Intended for the persistence layer once it stores
    /// the origin: a restored torrent that is known to come from a `.torrent` file passes `false`.
    pub const fn set_web_seeds_from_magnet(&mut self, from_magnet: bool) {
        self.web_seeds_from_magnet = from_magnet;
    }

    /// Returns `true` when `url` is one of this torrent's own BEP 19 web seeds (exact match after
    /// trimming surrounding whitespace). Anything else must not be fetched on its behalf.
    #[must_use]
    pub fn is_listed_web_seed(&self, url: &str) -> bool {
        let wanted = url.trim();
        !wanted.is_empty() && self.web_seeds.iter().any(|ws| ws.trim() == wanted)
    }

    /// Validates `selected_indices` against the resolved file list and returns the per-file
    /// priorities (`4` = wanted, `0` = deselected) the selection implies, without mutating state.
    ///
    /// Rejects selections made before metadata is known and any out-of-range file index, so a
    /// malformed request can never silently deselect (or implicitly keep) files.
    pub fn plan_selected_file_priorities(
        &self,
        selected_indices: &[usize],
    ) -> Result<Vec<u8>, CoreError> {
        let selection_err =
            |msg: String| CoreError::Metainfo(bt_metainfo::MetainfoError::InvalidV2Layout(msg));
        let built = self.built_layout.as_ref().ok_or_else(|| {
            selection_err("torrent metadata has not been received yet".to_owned())
        })?;
        let file_count = built.storage.files.len();
        if let Some(&bad) = selected_indices.iter().find(|&&idx| idx >= file_count) {
            return Err(selection_err(format!(
                "selected file index {bad} is out of range (torrent has {file_count} files)"
            )));
        }
        let selected_set: HashSet<usize> = selected_indices.iter().copied().collect();
        let mut priorities = Vec::with_capacity(file_count);
        for (idx, entry) in built.storage.files.iter().enumerate() {
            let is_symlink = self.symlink_file_indices.contains(&idx)
                || self
                    .metainfo
                    .as_ref()
                    .and_then(|m| m.files.get(idx))
                    .is_some_and(|f| f.is_symlink());
            let wanted = !entry.is_pad && !is_symlink && selected_set.contains(&idx);
            priorities.push(if wanted { 4 } else { 0 });
        }
        Ok(priorities)
    }

    /// Updates selected files (for example after magnet metadata preview) and optionally resumes
    /// downloading.
    ///
    /// The caller must already have pushed the same priorities to the disk engine (see
    /// `ShardCmd::SetSelectedFiles`), otherwise boundary-piece bytes of deselected files would be
    /// written into real files instead of the `.parts` store.
    pub fn set_selected_files(
        &mut self,
        selected_indices: &[usize],
        resume: bool,
        tracker_client: Option<&CompartmentTrackerClient>,
        now_ms: u64,
    ) -> Result<Vec<SwarmEffect>, CoreError> {
        let priorities = self.plan_selected_file_priorities(selected_indices)?;
        if let Some(ref mut built) = self.built_layout {
            for (idx, &prio) in priorities.iter().enumerate() {
                let _ = built.storage.set_file_priority(idx, prio);
            }
        }

        self.select_only_files = selected_indices
            .iter()
            .filter_map(|&idx| u32::try_from(idx).ok())
            .map(|idx| idx..=idx)
            .collect();
        self.awaiting_file_selection = false;
        self.sync_picker_priorities_from_storage();

        let mut effects = Vec::new();
        effects.push(SwarmEffect::PersistResume(self.build_resume_record()));
        if resume && self.paused {
            effects.extend(self.resume(tracker_client, now_ms));
        } else {
            let peer_keys: Vec<PeerKey> = self.active_peers.keys().copied().collect();
            for pk in &peer_keys {
                let pk = *pk;
                self.refresh_peer_interested_and_pipeline(pk, now_ms, &mut effects);
            }
        }
        Ok(effects)
    }

    /// Sets streaming deadline on `piece`.
    pub fn set_piece_deadline(&mut self, piece: u32, deadline_ms: u64) -> Result<(), CoreError> {
        if let Some(ref mut picker) = self.picker {
            picker.set_piece_deadline(piece, deadline_ms).map_err(|e| {
                CoreError::Metainfo(bt_metainfo::MetainfoError::InvalidV2Layout(e.to_string()))
            })?;
        }
        Ok(())
    }

    /// Cancels streaming deadlines outside `[keep_start, keep_end_excl)` and emits `CANCEL` frames.
    pub fn seek_stream_window(
        &mut self,
        keep_start: u32,
        keep_end_excl: u32,
        new_deadlines: &[(u32, u64)],
    ) -> Vec<SwarmEffect> {
        let mut effects = Vec::new();
        if let Some(ref mut picker) = self.picker {
            let cancels = picker.cancel_deadlines_outside(keep_start, keep_end_excl);
            for (peer_id, blk) in cancels {
                if let Some((offset, length)) = picker.block_geometry(blk.piece, blk.block) {
                    let pk = PeerKey(peer_id);
                    if let Some(p) = self.active_peers.get_mut(&pk) {
                        p.in_flight_requests = p.in_flight_requests.saturating_sub(1);
                        p.pending_request_times.remove(&(blk.piece, offset));
                    }
                    effects.push(SwarmEffect::SendPeerCmd(
                        pk,
                        PeerTxCmd::SendCancel {
                            index: blk.piece,
                            begin: offset,
                            length,
                        },
                    ));
                }
            }
            for &(p, dl) in new_deadlines {
                let _ = picker.set_piece_deadline(p, dl);
            }
        }
        effects
    }

    /// Toggles explicit sequential piece selection on this swarm.
    pub fn set_sequential(&mut self, sequential: bool) {
        self.config.sequential = sequential;
        if let Some(ref mut picker) = self.picker {
            picker.set_sequential_mode(sequential);
        }
    }

    fn begin_recheck_now(&mut self, effects: &mut Vec<SwarmEffect>) {
        self.deferred_recheck_pending = false;
        let Some(ref mut picker) = self.picker else {
            self.rechecking = false;
            return;
        };
        if !self.disk_registered {
            self.rechecking = false;
            return;
        }
        let num_pieces = picker.num_pieces();
        let total_size = picker.total_size();
        let mut have_bf = CompactBitfield::new(num_pieces);
        let mut verify_list = Vec::new();
        for piece in 0..num_pieces {
            if picker.real_piece_bytes(piece) == 0 {
                let _ = picker.piece_passed(piece);
                have_bf.set(piece, true);
            } else {
                let _ = picker.we_dont_have(piece);
                verify_list.push(piece);
            }
        }
        self.have_bits = have_bf.into_bytes();
        self.left_bytes = total_size.saturating_sub(picker.have_bytes());
        self.pending_piece_blocks.clear();
        let had_lazy_bits = self.unverified_upload_bits.take().is_some();
        self.lazy_verifying_pieces.clear();
        self.lazy_upload_waiters.clear();
        self.rechecking = !verify_list.is_empty();
        for piece in verify_list {
            if self.verifying_pieces.insert(piece) {
                effects.push(SwarmEffect::VerifyPieceOnDisk {
                    id: self.id,
                    generation: self.generation,
                    piece,
                });
            }
        }
        effects.push(SwarmEffect::PersistResume(self.build_resume_record()));
        if had_lazy_bits {
            effects.push(SwarmEffect::PersistExtras(self.id));
        }
    }

    /// Initiates full on-disk verification (`recheck`) across all non-full-pad pieces.
    pub fn recheck(&mut self) -> Vec<SwarmEffect> {
        let mut effects = Vec::new();
        if self.picker.is_none() || !self.disk_registered {
            return effects;
        }
        if self.queue_paused {
            let has_real_pieces = self
                .picker
                .as_ref()
                .is_some_and(|p| (0..p.num_pieces()).any(|piece| p.real_piece_bytes(piece) > 0));
            self.deferred_recheck_pending = has_real_pieces;
            self.rechecking = has_real_pieces;
            return effects;
        }
        self.begin_recheck_now(&mut effects);
        effects
    }

    /// Returns `true` if `piece` has been verified & acquired locally.
    #[must_use]
    pub fn has_piece(&self, piece: u32) -> bool {
        self.picker.as_ref().is_some_and(|p| p.have_piece(piece))
    }

    /// Returns geometry and container-header pieces for streaming/API inspection.
    #[must_use]
    pub fn stream_info(&self) -> Option<TorrentStreamInfo> {
        let layout = self.built_layout.as_ref()?;
        let num_pieces = layout.storage.num_pieces();
        let piece_length = layout.storage.piece_length;
        let total_size = layout.storage.total_size;
        let header_pieces = match self.picker.as_ref() {
            Some(p) if p.is_seed_memory_shed() => {
                if self.config.prioritize_container_headers {
                    compute_container_header_pieces(
                        &layout.storage,
                        self.config.container_header_bytes,
                    )
                } else {
                    Vec::new()
                }
            }
            Some(p) => p.header_pieces(),
            None => Vec::new(),
        };
        let files = layout
            .storage
            .non_empty_spans()
            .iter()
            .map(|span| StreamFileInfo {
                file_index: span.file_idx,
                rel_path: span.rel_path.clone(),
                start_offset: span.start_offset,
                length: span.end_offset.saturating_sub(span.start_offset),
                is_pad: span.is_pad,
            })
            .collect();
        Some(TorrentStreamInfo {
            id: self.id,
            name: self.name.clone(),
            save_path: self.save_path.clone(),
            total_size,
            piece_length,
            num_pieces,
            sequential: self
                .picker
                .as_ref()
                .map_or(self.config.sequential, PiecePicker::is_sequential_mode),
            metadata_known: self.metadata_known,
            files,
            header_pieces,
        })
    }

    /// Updates the announced listen port across swarm config and active tracker endpoints.
    pub fn update_external_port(&mut self, port: u16, now_ms: u64) {
        self.config.listen_port = port;
        for ep in &mut self.config.listen_endpoints {
            if let Some(ref mut addr) = ep.addr {
                addr.set_port(port);
            }
        }
        if let Some(ref mut ts) = self.tracker_state {
            ts.update_listen_endpoints(self.config.listen_endpoints.clone(), now_ms);
        }
    }

    /// Returns per-tracker endpoint snapshots, falling back to `NotContacted` entries when the
    /// tracker state machine has not been initialized yet (for example on unstarted torrents).
    #[must_use]
    pub fn tracker_snapshots(&self) -> Vec<TrackerStatusSnapshot> {
        if let Some(ref ts) = self.tracker_state {
            return ts.tracker_snapshots();
        }
        let tiers = if let Some(ref meta) = self.metainfo {
            &meta.tracker_tiers
        } else if !self.magnet_tracker_tiers.is_empty() {
            &self.magnet_tracker_tiers
        } else {
            &self.persisted_tracker_tiers
        };
        let mut out = Vec::new();
        for (tier_idx, urls) in tiers.iter().enumerate() {
            for url in urls {
                let domain = bt_tracker::tracker_domain_from_url(url).unwrap_or_default();
                out.push(TrackerStatusSnapshot {
                    url: url.clone(),
                    domain,
                    tier: tier_idx,
                    status: TrackerEndpointStatus::NotContacted,
                    error_class: bt_tracker::TrackerErrorClass::None,
                    fails: 0,
                    message: String::new(),
                    is_session_public_tracker: false,
                });
            }
        }
        out
    }

    /// Returns the primary configured tracker domain (`None` if no valid tracker URL).
    #[must_use]
    pub fn primary_tracker_domain(&self) -> Option<String> {
        if let Some(ref ts) = self.tracker_state
            && let Some(dom) = ts.primary_tracker_domain()
        {
            return Some(dom);
        }
        let tiers = self.raw_tracker_tiers();
        tiers
            .iter()
            .flat_map(|t| t.iter())
            .find_map(|url| bt_tracker::tracker_domain_from_url(url))
    }

    /// Returns the raw configured tracker tiers (excluding session-injected public trackers).
    #[must_use]
    pub fn raw_tracker_tiers(&self) -> Vec<Vec<String>> {
        if let Some(ref ts) = self.tracker_state {
            return ts.raw_tiers();
        }
        if let Some(ref meta) = self.metainfo
            && !meta.tracker_tiers.is_empty()
        {
            return meta.tracker_tiers.clone();
        }
        if !self.magnet_tracker_tiers.is_empty() {
            return self.magnet_tracker_tiers.clone();
        }
        self.persisted_tracker_tiers.clone()
    }

    /// Atomically replaces configured tracker tiers in-memory and resets tracker announce slots.
    pub fn replace_tracker_tiers(
        &mut self,
        tiers: Vec<Vec<String>>,
        now_ms: u64,
    ) -> Vec<SwarmEffect> {
        self.persisted_tracker_tiers = tiers.clone();
        self.magnet_tracker_tiers = tiers.clone();
        if let Some(ref mut meta) = self.metainfo {
            meta.tracker_tiers = tiers.clone();
        }
        if let Some(ref mut ts) = self.tracker_state {
            ts.replace_tiers(tiers, now_ms);
            if !self.is_private && !self.config.global_public_trackers.is_empty() {
                let _ = ts
                    .add_global_public_trackers(self.config.global_public_trackers.clone(), now_ms);
            }
        }
        vec![SwarmEffect::EmitEvent(SwarmEvent::TrackerStatusChanged {
            id: self.id,
        })]
    }

    /// Returns relative paths of MOTW-risky wanted files whose final missing piece was `piece`,
    /// recording each stamped file index so it is returned at most once per swarm lifetime.
    pub fn completed_risky_files_for_piece(&mut self, piece: u32) -> Vec<String> {
        let Some(ref built) = self.built_layout else {
            return Vec::new();
        };
        let Some(ref picker) = self.picker else {
            return Vec::new();
        };
        let piece_length = built.storage.piece_length;
        let num_pieces = built.storage.num_pieces();
        if piece_length == 0 || num_pieces == 0 {
            return Vec::new();
        }
        let piece_len = u64::from(piece_length);
        let max_piece = num_pieces.saturating_sub(1);

        let mut candidates: Vec<(usize, String)> = Vec::new();
        let mut seen_candidates: HashSet<usize> = HashSet::new();
        for span in built.storage.non_empty_spans() {
            if span.is_pad || span.priority == 0 || span.end_offset <= span.start_offset {
                continue;
            }
            if self.stamped_motw_files.contains(&span.file_idx) {
                continue;
            }
            if !crate::scanner::is_motw_risky_extension(&span.rel_path) {
                continue;
            }
            let (first_p, last_p) = span_piece_range(span, piece_len, max_piece);
            if piece >= first_p && piece <= last_p && seen_candidates.insert(span.file_idx) {
                candidates.push((span.file_idx, span.rel_path.clone()));
            }
        }

        let mut completed = Vec::new();
        for (file_idx, rel_path) in candidates {
            let all_have = built
                .storage
                .non_empty_spans()
                .iter()
                .filter(|s| {
                    s.file_idx == file_idx
                        && !s.is_pad
                        && s.priority > 0
                        && s.end_offset > s.start_offset
                })
                .all(|s| {
                    let (first_p, last_p) = span_piece_range(s, piece_len, max_piece);
                    (first_p..=last_p).all(|p| picker.have_piece(p))
                });
            if all_have {
                self.stamped_motw_files.insert(file_idx);
                completed.push(rel_path);
            }
        }
        completed
    }

    /// Builds a crash-safe [`TorrentResumeRecord`] for `bt-state` persistence.
    #[must_use]
    pub fn build_resume_record(&self) -> TorrentResumeRecord {
        let num_pieces = self.picker.as_ref().map_or(0, PiecePicker::num_pieces);
        let mut rec =
            TorrentResumeRecord::new(self.id, self.info_hashes, &self.save_path, num_pieces);
        if self.have_bits.len() == rec.have_bitfield.len() {
            rec.have_bitfield = self.have_bits.clone();
        }
        rec.paused = self.paused;
        rec.is_private = self.is_private;
        rec.category.clone_from(&self.category);
        rec.tags.clone_from(&self.tags);
        rec.uploaded_delta = self.uploaded_delta;
        rec.downloaded_delta = self.downloaded_delta;
        rec.left = self.left_bytes;
        rec.file_remaps.clone_from(&self.file_remaps);
        if self.picker.as_ref().is_some_and(PiecePicker::is_seeding)
            && matches!(
                self.info_hashes,
                InfoHashSet::V2(_) | InfoHashSet::Hybrid { .. }
            )
        {
            rec.merkle_state = SparseMerkleState::VerifiedAll;
        }
        rec
    }

    /// Builds a sidecar [`TorrentExtrasRecord`] capturing metadata, quarantine, staging, and selection state.
    #[must_use]
    pub fn build_extras_record(&self) -> TorrentExtrasRecord {
        let file_priorities = self
            .built_layout
            .as_ref()
            .map(|b| b.storage.files.iter().map(|f| f.priority).collect())
            .unwrap_or_default();
        let tracker_tiers = if self.tracker_state.is_some() {
            self.raw_tracker_tiers()
        } else {
            self.metainfo
                .as_ref()
                .map(|m| m.tracker_tiers.clone())
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| {
                    if !self.persisted_tracker_tiers.is_empty() {
                        self.persisted_tracker_tiers.clone()
                    } else {
                        self.magnet_tracker_tiers.clone()
                    }
                })
        };
        let piece_layers = self
            .metainfo
            .as_ref()
            .map(|m| {
                m.piece_layers
                    .iter()
                    .map(|(root, layer)| (*root, layer.clone()))
                    .collect()
            })
            .unwrap_or_else(|| self.persisted_piece_layers.clone());
        TorrentExtrasRecord {
            raw_info_bytes: self.metainfo.as_ref().map(|m| m.raw_info_bytes.clone()),
            magnet_uri: self.magnet_raw_uri.clone(),
            final_save_path: self.final_save_path.clone(),
            quarantine_reason: self.quarantine_reason.clone(),
            awaiting_file_selection: self.awaiting_file_selection,
            pause_on_metadata: self.pause_on_metadata,
            file_priorities,
            tracker_tiers,
            piece_layers,
            web_seeds: self.web_seeds.clone(),
            web_seeds_from_magnet: Some(self.web_seeds_from_magnet),
            unverified_upload_bits: self.unverified_upload_bits.clone(),
        }
    }

    pub(crate) fn cached_v2_piece_roots(&self) -> Vec<(u32, [u8; 32])> {
        self.v2_piece_roots_cache
            .iter()
            .map(|(&piece, &root)| (piece, root))
            .collect()
    }

    pub(crate) fn apply_rebound_save_path(
        &mut self,
        sanitized: String,
    ) -> Option<bt_disk::TorrentStorageLayout> {
        let layout_for_disk = if self.disk_registered
            && let Some(ref built) = self.built_layout
        {
            let mut next = built.storage.clone();
            next.save_path = sanitized.clone();
            Some(next)
        } else {
            None
        };
        self.save_path = sanitized.clone();
        if let Some(ref mut built) = self.built_layout {
            built.storage.save_path = sanitized;
        }
        if self
            .final_save_path
            .as_deref()
            .is_some_and(|d| d == self.save_path)
        {
            self.final_save_path = None;
        }
        layout_for_disk
    }

    /// Returns the torrent's piece length in bytes (`0` when metadata has not arrived yet).
    #[must_use]
    pub fn piece_length_bytes(&self) -> u32 {
        self.metainfo
            .as_ref()
            .map_or(self.piece_length, |m| m.piece_length)
    }

    /// Returns the stored BEP 52 piece layer hashes for `pieces_root` if available.
    #[must_use]
    pub fn v2_piece_layer(&self, pieces_root: &[u8; 32]) -> Option<&[[u8; 32]]> {
        if let Some(ref meta) = self.metainfo {
            return meta.piece_layers.get(pieces_root).map(Vec::as_slice);
        }
        self.persisted_piece_layers
            .iter()
            .find(|(root, _)| root == pieces_root)
            .map(|(_, layer)| layer.as_slice())
    }

    /// Drops the heavy in-memory [`TorrentMetainfo`] (`raw_info_bytes`, `v1_piece_hashes`, `files`)
    /// after disk layout registration and SQLite `"torrent_info:{id}"` persistence to reduce RAM.
    pub fn shed_persisted_metadata(&mut self) {
        if let Some(meta) = self.metainfo.take() {
            self.raw_info_len = u32::try_from(meta.raw_info_bytes.len()).ok();
            self.piece_length = meta.piece_length;
            self.symlink_file_indices = meta
                .files
                .iter()
                .enumerate()
                .filter(|(_, f)| f.is_symlink())
                .map(|(i, _)| i)
                .collect();
            if self.persisted_tracker_tiers.is_empty() && !meta.tracker_tiers.is_empty() {
                self.persisted_tracker_tiers = meta.tracker_tiers;
            }
            if self.persisted_piece_layers.is_empty() && !meta.piece_layers.is_empty() {
                self.persisted_piece_layers = meta.piece_layers.into_iter().collect();
            }
        }
    }

    /// Returns a point-in-time [`TorrentStatusSnapshot`].
    #[must_use]
    pub fn status_snapshot(&self) -> TorrentStatusSnapshot {
        let (num_pieces, num_have, num_flushed, total_size, is_finished, is_seeding, shed) =
            if let Some(ref picker) = self.picker {
                (
                    picker.num_pieces(),
                    picker.num_have(),
                    picker.num_flushed(),
                    picker.total_size(),
                    picker.is_finished(),
                    picker.is_seeding(),
                    picker.is_seed_memory_shed(),
                )
            } else {
                (0, 0, 0, 0, false, false, false)
            };
        let (download_rate_bps, upload_rate_bps, eta_secs) = if self.paused || self.queue_paused {
            (0, 0, None)
        } else if let Some(ref rt) = self.rate_trackers {
            (
                if is_finished {
                    0
                } else {
                    rt.published_dl_bps()
                },
                rt.published_ul_bps(),
                if is_finished {
                    None
                } else {
                    rt.published_eta_secs()
                },
            )
        } else {
            (0, 0, None)
        };
        TorrentStatusSnapshot {
            id: self.id,
            generation: self.generation,
            info_hashes: self.info_hashes,
            local_peer_id: self.local_peer_id,
            name: self.name.clone(),
            save_path: self.save_path.clone(),
            is_private: self.is_private,
            paused: self.paused,
            metadata_known: self.metadata_known,
            is_finished,
            is_seeding,
            num_pieces,
            num_have,
            num_flushed,
            total_size,
            left_bytes: self.left_bytes,
            download_rate_bps,
            upload_rate_bps,
            eta_secs,
            uploaded_delta: self.uploaded_delta,
            downloaded_delta: self.downloaded_delta,
            connected_peers: self.active_peers.len(),
            known_peers: self.peer_table.len(),
            banned_peers: self.smart_ban.banned_peers().len(),
            encrypted_peers: self.active_peers.values().filter(|p| p.encrypted).count(),
            mse_fallback_peers: self
                .peer_table
                .iter()
                .filter(|e| {
                    e.mse_failed
                        && !e.is_mse_capable()
                        && e.mse_failed_at_ms.is_some_and(|t| {
                            self.last_clock_ms.saturating_sub(t) < MSE_FALLBACK_TTL_MS
                        })
                })
                .count(),
            blocked_internal_peers: self.peer_table.blocked_internal_peers(),
            awaiting_file_selection: self.awaiting_file_selection,
            quarantine_reason: self.quarantine_reason.clone(),
            paused_for_exit_change: self.paused_for_exit_change,
            warnings: self.warnings.clone(),
            seed_memory_shed: shed,
            has_unregistered_tracker: self
                .tracker_state
                .as_ref()
                .is_some_and(TrackerSwarmState::has_unregistered_tracker),
            primary_tracker_domain: self.primary_tracker_domain(),
        }
    }
}

/// Computes the inclusive `[first_piece..=last_piece]` range covered by a non-empty [`bt_disk::FileSpan`].
fn span_piece_range(span: &bt_disk::FileSpan, piece_len: u64, max_piece: u32) -> (u32, u32) {
    let first_p = span
        .start_offset
        .checked_div(piece_len)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(max_piece)
        .min(max_piece);
    let last_p = span
        .end_offset
        .saturating_sub(1)
        .max(span.start_offset)
        .checked_div(piece_len)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(max_piece)
        .min(max_piece)
        .max(first_p);
    (first_p, last_p)
}

trait PeerTableExt {
    fn collect_pex_diff_if_any(&mut self) -> Option<UtPexMsg>;
}

impl PeerTableExt for PeerTable {
    fn collect_pex_diff_if_any(&mut self) -> Option<UtPexMsg> {
        self.collect_pex_delta(false, 50)
    }
}

/// Placeholder helper used by queue manager conversion.
#[must_use]
pub fn swarm_to_queue_snapshot(
    swarm: &TorrentSwarm,
    now_ms: u64,
) -> crate::queue::QueuedTorrentSnapshot {
    let is_finished = swarm.picker.as_ref().is_some_and(PiecePicker::is_finished);
    let kind = if swarm.paused {
        crate::queue::TorrentQueueKind::Paused
    } else if swarm.rechecking {
        crate::queue::TorrentQueueKind::Checking
    } else if is_finished {
        crate::queue::TorrentQueueKind::Seeding
    } else {
        crate::queue::TorrentQueueKind::Downloading
    };
    let dl_bps: u64 = swarm.peer_table.iter().map(|e| e.download_rate_bps).sum();
    let ul_bps: u64 = swarm.peer_table.iter().map(|e| e.upload_rate_bps).sum();
    let seeds_count = u32::try_from(
        swarm
            .peer_table
            .iter()
            .filter(|e| e.state == PeerConnState::Connected && e.is_seed)
            .count(),
    )
    .unwrap_or(0);
    let total_sz = swarm.picker.as_ref().map_or(0, PiecePicker::total_size);
    let seed_ms = swarm
        .seeding_started_ms
        .map_or(0, |s| now_ms.saturating_sub(s));
    let inact_ms = swarm
        .inactive_seeding_started_ms
        .map_or(0, |s| now_ms.saturating_sub(s));

    crate::queue::QueuedTorrentSnapshot {
        id: swarm.id,
        kind,
        queue_position: swarm.queue_position,
        force_start: swarm.force_start,
        download_rate_bps: dl_bps,
        upload_rate_bps: ul_bps,
        swarm_seeds: seeds_count,
        uploaded_bytes: swarm.uploaded_delta,
        downloaded_bytes: swarm.downloaded_delta,
        total_size_bytes: total_sz,
        seeding_elapsed_ms: seed_ms,
        inactive_seeding_elapsed_ms: inact_ms,
        share_limit: swarm.share_limit,
    }
}

fn normalize_unverified_upload_bits(raw: Option<&[u8]>, have_bits: &[u8]) -> Option<Vec<u8>> {
    let raw_bytes = raw?;
    if raw_bytes.len() != have_bits.len() {
        return None;
    }
    let masked: Vec<u8> = raw_bytes
        .iter()
        .zip(have_bits.iter())
        .map(|(&a, &b)| a & b)
        .collect();
    masked.iter().any(|&b| b != 0).then_some(masked)
}

fn needs_lazy_upload_bit(bits: Option<&[u8]>, piece: u32) -> bool {
    let Some(buf) = bits else {
        return false;
    };
    let byte_idx = (piece / 8) as usize;
    let mask = 0x80_u8.checked_shr(piece % 8).unwrap_or(0);
    buf.get(byte_idx).is_some_and(|&b| (b & mask) != 0)
}

fn clear_lazy_upload_bit(bits: &mut Option<Vec<u8>>, piece: u32) {
    let Some(buf) = bits.as_mut() else {
        return;
    };
    let byte_idx = (piece / 8) as usize;
    let mask = 0x80_u8.checked_shr(piece % 8).unwrap_or(0);
    if let Some(slot) = buf.get_mut(byte_idx) {
        *slot &= !mask;
    }
    if buf.iter().all(|&b| b == 0) {
        *bits = None;
    }
}

fn apply_default_partial_headroom(picker_cfg: &mut PickerConfig, piece_length: u32) {
    if picker_cfg.max_partial_bytes == DEFAULT_MAX_PARTIAL_BYTES {
        let min_for_16_pieces = u64::from(piece_length)
            .saturating_mul(16)
            .min(128 * 1024 * 1024);
        picker_cfg.max_partial_bytes = picker_cfg.max_partial_bytes.max(min_for_16_pieces);
    }
}
