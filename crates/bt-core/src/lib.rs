//! Sharded swarm actors, 8-byte `PieceSlot` picker, Parole + Smart Ban,
//! choker, streaming deadline scheduler, BEP 9 magnets, BEP 19 Web Seeds,
//! BEP 55 holepunch, and Clearnet NAT/LSD (`bt-core`).
//!
//! Exports `CoreError`, `SessionConfig`, and swarm orchestration primitives
//! across bounded actor channels and compact per-piece storage.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

pub mod automation;
pub mod choker;
pub mod cluster;
pub mod exec_launcher;
pub mod holepunch;
pub mod index;
pub mod layout;
pub mod lifecycle;
pub mod migration;
pub mod nat_lsd;
pub mod parser_worker;
pub mod peer_conn;
pub mod peer_table;
pub mod picker;
pub mod queue;
pub mod rate_estimator;
pub mod rate_limit;
pub mod scanner;
pub mod shard;
pub mod smart_ban;
pub mod supervisor;
pub mod swarm;
pub mod tracker_ops;
pub mod webhook;
pub mod webseed;
pub mod worker_proto;

pub use bt_bencode::{BencodeError, DecodeLimits, DecodeMode};
pub use bt_dht::{DhtAction, DhtEngine, DhtError, DhtNodeId};
pub use bt_disk::{
    BLOCK_SIZE, BlockRef, DiskEngine, DiskError, DiskStats, FlushPriority, MAX_IOV, PooledBlock,
    VerifyResult,
};
pub use bt_metainfo::{InfoHashSet, InfoHashV1, InfoHashV2, MetainfoError, PeerId, TorrentId};
pub use bt_net::{
    AddressFamilyPolicy, CompartmentPolicy, DnsError, DnsPolicy, DnsResolver, NetError,
    NetTransport, ProxyAuth, ProxyKind, ProxyUdpMode, TargetEndpoint, TransportDatagram,
    TransportListener, TransportStream,
};
pub use bt_sim::{BoxFuture, Clock, DeterministicRng};
pub use bt_state::{SparseMerkleState, StateError, StateStore, TorrentResumeRecord};
pub use bt_tracker::{
    AnnounceRequest, AnnounceResponse, TrackerBackend, TrackerEndpointStatus, TrackerError,
    TrackerErrorClass, TrackerEvent, TrackerStatusSnapshot, classify_tracker_error_message,
    tracker_domain_from_url,
};
pub use bt_utp::{OutboundDatagram, UtpConnId, UtpError, UtpMetrics, UtpMux, UtpPollEvent};
pub use bt_wire::{MsePolicy, PeerHandshake, PeerMessage, PeerWireCodec, WireError};

pub use automation::{
    AltSpeedScheduler, AutomationError, AutomationManager, BandwidthLimits, CategoryConfig,
    DEFAULT_HOOK_TIMEOUT_MS, DEFAULT_MAX_MAGNET_FILE_BYTES, DEFAULT_MAX_REGEX_DFA_SIZE,
    DEFAULT_MAX_REGEX_SIZE, DEFAULT_MAX_RSS_FEED_BYTES, DEFAULT_MAX_RSS_FETCHES_PER_POLL,
    DEFAULT_MAX_RSS_ITEM_RETRIES, DEFAULT_MAX_RSS_TORRENT_ITEM_BYTES, DEFAULT_MAX_SEEN_RSS_GUIDS,
    DEFAULT_MAX_TORRENT_FILE_BYTES, DiskSpacePolicy, DiskSpaceProbe, EpisodeClause,
    ExternalHookConfig, ExternalHookRunner, HookEvent, HookExecutionResult, HookMetadata,
    MAX_CATEGORY_NAME_LEN, MAX_TAG_LEN, MAX_TAGS_PER_TORRENT, MINUTES_PER_WEEK,
    NetworkSettingsSnapshot, OsDiskSpaceProbe, RelocationRecord, RssAutoDownloader, RssConfig,
    RssEpisodeFilter, RssFeedConfig, RssFeedItem, RssPollReport, RssRule, SimDiskSpaceProbe,
    TorrentAutomationMeta, TorrentMetadataUpdate, WEEKLY_BITSET_WORDS, WatchFolderItemOutcome,
    WatchFolderOutcomeKind, WatchFolderRule, WatchFolderScanner, WatchScanReport,
    extract_season_episode, parse_rss_or_atom, sanitize_category_name, sanitize_tag, sanitize_tags,
    verify_pre_start_disk_space,
};
pub use bt_wire::mse_req2_hash;
pub use choker::{
    ChokeConfig, ChokeDecision, ChokeEngine, DownloadChokeAlgorithm, PeerChokeInput,
    SeedChokeAlgorithm, SuperSeedState,
};
pub use cluster::{
    ClusterDeleteMode, ClusterDeleteReport, ClusterError, ClusterMemberRecord,
    ClusterRelocateOutcome, ClusterSharedFileView, ClusterSiblingSummary, RelocatedMemberResult,
    SiblingSafeUnlinkPlan, TorrentClusterIndex, TorrentClusterView, delete_entire_cluster,
    relocate_torrent_cluster, unlink_torrent_only,
};
pub use exec_launcher::{
    DEFAULT_EXEC_TIMEOUT_MS, DirectExecRunner, ExecError, ExecRequest, ExecResult, ExecRunner,
    MAX_EXEC_CAPTURE_BYTES, OutOfProcessExecLauncher, run_exec_launcher_stdio,
};
pub use holepunch::{HolepunchAction, HolepunchManager};
pub use index::{TorrentIndex, TorrentIndexEntry, shard_for_torrent};
pub use layout::{
    Bep52HashQuery, BuiltTorrentLayout, DEFAULT_CONTAINER_HEADER_BYTES, V2FileMerkleInfo,
    build_bep52_hashes_proof, build_torrent_layout, build_torrent_layout_with_remaps,
    compute_container_header_pieces, hash_mode_for_version, piece_layer_level,
    verify_bep52_hashes_proof,
};
pub use lifecycle::*;
pub use migration::{
    DetectedSource, MAX_CATEGORIES_JSON_BYTES, MAX_FASTRESUME_BYTES, MAX_IMPORT_ENTRIES,
    MAX_TORRENT_FILE_BYTES, MigrationCategoryPreview, MigrationError, MigrationExecutionReport,
    MigrationItemAction, MigrationPlanSummary, MigrationPreviewItem, MigrationScanOptions,
    MigrationSourceKind, ParsedClientResume, PathRemapRule, PreparedMigrationEntry,
    PreparedMigrationPlan, apply_path_remaps, default_client_source_dirs, detect_migration_source,
    parse_qbittorrent_fastresume, parse_transmission_resume, scan_client_directory,
};
pub use nat_lsd::{
    LSD_MULTICAST_V4, LSD_MULTICAST_V6, LsdAnnounce, LsdService, MappedPort, NATPMP_PCP_PORT,
    NatBackendKind, NatMapper, NatProtocol, SSDP_MULTICAST_ADDR, decode_natpmp_map_response,
    decode_pcp_map_response, encode_natpmp_map_request, encode_natpmp_unmap_request,
    encode_pcp_map_request, encode_pcp_unmap_request, infer_vpn_natpmp_gateway,
    validate_upnp_gateway_url,
};
pub use parser_worker::{
    DEFAULT_PARSER_WORKER_TIMEOUT, InProcessParser, OutOfProcessParserWorker, ParserBackend,
    ParserRequest, ParserResponse, run_parser_worker_stdio,
};
pub use peer_conn::{
    BlockPayload, BoundPeerContext, ConnectionLimiter, ConnectionPermit, HalfOpenPermit,
    PeerDriverConfig, PeerInboundMsg, PeerStream, PeerTransportKind, PeerTxCmd, PeerWireDriver,
    ReceivedBlock, run_bound_peer_loop_with_services,
};
pub use peer_table::{
    DEFAULT_MAX_BANNED_IPS, DEFAULT_MAX_PEERS_ACTIVE, DEFAULT_MAX_PEERS_PAUSED, PeerConnState,
    PeerEntry, PeerKey, PeerSource, PeerTable, is_internal_or_bogon_peer_ip,
};
pub use picker::{
    BlockId, BlockState, DEFAULT_MAX_ACTIVE_EXTENTS, DEFAULT_MAX_BLOCKS_PER_PIECE,
    DEFAULT_MAX_PARTIAL_BYTES, EXTENT_SIZE_BYTES, PickPeerContext, PickedBlock, PickerConfig,
    PickerError, PickerMode, PiecePicker, PieceSlot,
};
pub use queue::{
    DEFAULT_SLOW_GRACE_MS, QueueConfig, QueueManager, QueueScheduleResult, QueuedTorrentSnapshot,
    ShareLimitAction, ShareLimitMode, ShareLimitPolicy, TorrentQueueKind,
};
pub use rate_estimator::{
    MAX_DISPLAY_ETA_SECS, PEER_RATE_WINDOW_SECS, SlidingRateWindow, TORRENT_ETA_WINDOW_SECS,
    TORRENT_RATE_WINDOW_SECS, TorrentRateTrackers,
};
pub use rate_limit::{
    AtomicTokenBucket, PeerRateBuckets, PeerRateLimiter, SessionRateLimiter, TorrentRateLimiters,
};
pub use scanner::{
    DANGEROUS_FILENAME_EXTS, FileInspectReport, FilenameRiskLevel, FilenameSafetyVerdict,
    LocalScanReport, LocalScannerInfo, MAX_SCAN_SNAPSHOT_BYTES, ScanVerdictBucket,
    TorrentSafetyProfile, apply_mark_of_the_web_confined, check_magic_extension_mismatch,
    classify_scanner_threat, classify_torrent_files, detect_local_scanner, detect_magic_kind,
    inspect_confined_file, inspect_confined_file_static_only, inspect_filename_safety,
    inspect_local_file, inspect_static_threats, is_motw_risky_extension,
    scan_confined_file_non_destructive, scan_confined_file_with_runner,
    scan_local_file_non_destructive, scan_local_file_with_runner,
};
pub use shard::{
    DhtCmd, LsdCmd, MetadataCompletedNotice, OutboundTransportPreference, RedactedTrackerUrl,
    ShardCmd, ShardEnv, SwarmDisk, SwarmShard, read_torrent_slice,
};
pub use smart_ban::{DEFAULT_MAX_SMART_BAN_BLOCKS, SmartBan, smart_ban_block_digest};
pub use supervisor::{
    DebugLogHook, MetadataCallback, SessionHandle, SessionOptions, SessionSocketState,
    SessionSocketStatus, SessionSupervisor,
};
pub use swarm::{
    ActivePeerHandle, MSE_FALLBACK_TTL_MS, StreamFileInfo, SwarmEffect, SwarmEvent, SwarmIdentity,
    SwarmInitConfig, TorrentExtrasRecord, TorrentStatusSnapshot, TorrentStreamInfo, TorrentSwarm,
};
pub use tracker_ops::{
    MAX_TRACKER_DOMAIN_POLICIES, TrackerBatchChangePreview, TrackerBatchEditReport,
    TrackerBatchEditRequest, TrackerBatchOperation, TrackerDomainPolicy, TrackerOpsError,
    apply_batch_op_to_tiers, domain_matches, normalize_domain_filter,
    normalize_tracker_domain_policy, redact_tracker_tiers, rewrite_tracker_url_host,
    rotate_tracker_url_passkey,
};
pub use webhook::{
    DEFAULT_WEBHOOK_TIMEOUT_MS, MAX_WEBHOOK_RESPONSE_BYTES, MAX_WEBHOOKS, WebhookConfig,
    WebhookDeliveryResult, WebhookDispatcher, WebhookRouteMode, WebhookTemplate,
    build_webhook_http_request,
};
pub use webseed::{WebSeedClient, WebSeedConfig};
pub use worker_proto::{
    ArchiveEntry, ArchiveFormat, ArchiveInspectError, ArchiveInspectLimits, ArchiveListing,
    DEFAULT_ARCHIVE_MAX_COMPRESSION_RATIO, DEFAULT_ARCHIVE_MAX_ELAPSED_MS,
    DEFAULT_ARCHIVE_MAX_ENTRIES, DEFAULT_ARCHIVE_MAX_INPUT_BYTES,
    DEFAULT_ARCHIVE_MAX_NESTING_DEPTH, DEFAULT_ARCHIVE_MAX_OUTPUT_BYTES,
    DEFAULT_ARCHIVE_MAX_UNCOMPRESSED_BYTES, MAX_WORKER_FRAME_BYTES, WireSandboxReport,
    inspect_archive_headers, read_envelope, read_frame, write_envelope, write_frame,
};

use thiserror::Error;

/// Top-level session supervisor and swarm orchestration errors.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum CoreError {
    #[error("network error: {0}")]
    Net(#[from] NetError),
    #[error("disk error: {0}")]
    Disk(#[from] DiskError),
    #[error("state error: {0}")]
    State(#[from] StateError),
    #[error("metainfo error: {0}")]
    Metainfo(#[from] MetainfoError),
    #[error("wire error: {0}")]
    Wire(#[from] WireError),
    #[error("tracker error: {0}")]
    Tracker(#[from] TrackerError),
    #[error("tracker operation error: {0}")]
    TrackerOps(#[from] tracker_ops::TrackerOpsError),
    #[error("DHT error: {0}")]
    Dht(#[from] DhtError),
    #[error("duplicate torrent {0:?}")]
    DuplicateTorrent(TorrentId),
    #[error("torrent not found {0:?}")]
    UnknownTorrent(TorrentId),
}

/// Returns the explicit default MSE/PE stream-obfuscation policy for a [`CompartmentPolicy`]:
/// - `Clearnet` / `VpnInterface` / `Proxy` => `MsePolicy::Preferred` (`MsePolicy::Required`
///   remains explicitly selectable for environments that require encrypted-only peers;
///   peers that already advertised MSE never downgrade to plaintext)
/// - `I2pSam` => `MsePolicy::Disabled` (I2P transport is already end-to-end encrypted)
#[must_use]
pub const fn default_mse_policy_for_compartment(policy: &CompartmentPolicy) -> MsePolicy {
    match policy {
        CompartmentPolicy::Clearnet { .. }
        | CompartmentPolicy::VpnInterface { .. }
        | CompartmentPolicy::Proxy { .. } => MsePolicy::Preferred,
        CompartmentPolicy::I2pSam { .. } => MsePolicy::Disabled,
        CompartmentPolicy::Unconfigured => MsePolicy::Required,
    }
}

/// Core session configuration invariants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionConfig {
    pub swarm_shards: usize,
    pub max_connections: usize,
    pub max_half_open: usize,
    pub mse_policy: MsePolicy,
    pub stealth_mode: bool,
}

impl SessionConfig {
    /// Builds a [`SessionConfig`] with the compartment-appropriate default [`MsePolicy`].
    #[must_use]
    pub fn for_compartment(policy: &CompartmentPolicy) -> Self {
        Self {
            mse_policy: default_mse_policy_for_compartment(policy),
            ..Self::default()
        }
    }
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            swarm_shards: 16,
            max_connections: 512,
            max_half_open: 64,
            mse_policy: MsePolicy::Preferred,
            stealth_mode: false,
        }
    }
}
