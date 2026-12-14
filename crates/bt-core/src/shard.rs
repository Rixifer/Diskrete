//! Deterministic `TorrentId`-sharded swarm actors (`SwarmShard`) with zero
//! per-torrent idle wakeups and strictly bounded backpressure channels.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use bt_disk::{
    BLOCK_SIZE, BlockRef, BtDiskEngine, DiskEngine, DiskError, PooledBlock, TorrentStorageLayout,
    VerifyResult,
};
use bt_metainfo::{InfoHashV1, MagnetUri, PeerId, TorrentId, TorrentMetainfo};
use bt_net::{NetError, NetTransport, TargetEndpoint, compartment_identity_tag};
use bt_sim::{BoxFuture, Clock};
use bt_state::{StateStore, TorrentResumeRecord};
use bt_tracker::{
    AnnounceRuntimeContext, CompartmentTrackerClient, ScheduledAnnounceJob, TrackerBackend,
    TrackerError, TrackerStatusSnapshot,
};
use bt_utp::UtpActorHandle;
use bt_wire::{IpBlocklist, PeerBitfield, PeerMessage, PeerWireEvent, UtMetadataMsg};
use parking_lot::RwLock;
use sha2::{Digest, Sha256};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast, mpsc, oneshot, watch};

use crate::CoreError;
use crate::layout::{
    Bep52HashQuery, bep52_query_covered_pieces, build_bep52_hashes_proof, piece_layer_level,
};
use crate::parser_worker::ParserBackend;
use crate::peer_conn::{
    BlockPayload, BoundPeerContext, ConnectionLimiter, ConnectionPermit, PEER_TX_CHANNEL_CAP,
    PeerInboundMsg, PeerStream, PeerTransportKind, PeerTxCmd, PeerWireDriver,
    run_bound_peer_loop_with_services,
};
use crate::peer_table::{PeerKey, PeerSource};
use crate::queue::{QueuedTorrentSnapshot, ShareLimitPolicy};
use crate::rate_limit::SessionRateLimiter;
use crate::supervisor::{DebugLogHook, emit_debug_gated};
use crate::swarm::{
    SwarmEffect, SwarmEvent, SwarmIdentity, SwarmInitConfig, TorrentExtrasRecord,
    TorrentStatusSnapshot, TorrentStreamInfo, TorrentSwarm, swarm_to_queue_snapshot,
};
use crate::tracker_ops::{
    TrackerBatchChangePreview, TrackerBatchOperation, apply_batch_op_to_tiers, redact_tracker_tiers,
};
use crate::webseed::WebSeedClient;

/// Bounded command channel capacity per swarm shard actor.
pub const SHARD_CMD_CHANNEL_CAP: usize = 1024;
/// Bounded inbound peer wire event channel capacity per swarm shard actor.
pub const SHARD_PEER_INBOUND_CAP: usize = 2048;
/// Maximum concurrent BEP 52 `HashRequest` tasks allowed per swarm shard.
pub const SHARD_MAX_INFLIGHT_HASH_REQUESTS: usize = 16;
/// Maximum concurrent BEP 52 `HashRequest` tasks allowed per connected peer.
pub const PEER_MAX_INFLIGHT_HASH_REQUESTS: usize = 2;
/// Maximum concurrent `ReadBlockForUpload` tasks allowed per swarm shard.
pub const SHARD_MAX_INFLIGHT_UPLOAD_READS: usize = 32;
/// Debounce window before flushing periodic piece-progress resume updates to SQLite.
const RESUME_DEBOUNCE_MS: u64 = 5_000;
const PEER_TCP_DIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(5_000);
const PEER_UTP_DIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(4_000);
const PEER_FALLBACK_DIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(3_000);

async fn load_raw_info_bytes(state: &dyn StateStore, id: TorrentId) -> Option<Vec<u8>> {
    if let Ok(Some(bytes)) = state.load_meta(&format!("torrent_info:{}", id.0)).await {
        return Some(bytes);
    }
    let extras_bytes = state
        .load_meta(&format!("torrent_extras:{}", id.0))
        .await
        .ok()
        .flatten()?;
    let extras: TorrentExtrasRecord = serde_json::from_slice(&extras_bytes).ok()?;
    extras.raw_info_bytes
}

/// Maximum concurrent in-flight `ut_metadata` SQLite reads per shard.
const SHARD_MAX_INFLIGHT_UT_METADATA: usize = 16;
/// Maximum concurrent in-flight `ut_metadata` SQLite reads per peer.
const PEER_MAX_INFLIGHT_UT_METADATA: usize = 4;
/// Maximum cached raw `info` blobs retained in memory per shard for `ut_metadata` serving.
const UT_METADATA_CACHE_CAP: usize = 16;

type UtMetadataCache =
    Arc<parking_lot::Mutex<std::collections::VecDeque<(TorrentId, Arc<Vec<u8>>)>>>;

/// RAII concurrency guard capping in-flight BEP 9 `ut_metadata` serving per-peer and per-shard.
struct UtMetadataRequestGuard {
    _shard_permit: OwnedSemaphorePermit,
    peer_inflight: Arc<AtomicUsize>,
}

impl UtMetadataRequestGuard {
    fn try_acquire(
        shard_semaphore: &Arc<Semaphore>,
        peer_inflight: &Arc<AtomicUsize>,
    ) -> Option<Self> {
        loop {
            let cur = peer_inflight.load(Ordering::Acquire);
            if cur >= PEER_MAX_INFLIGHT_UT_METADATA {
                return None;
            }
            if peer_inflight
                .compare_exchange_weak(
                    cur,
                    cur.saturating_add(1),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                break;
            }
        }
        match Arc::clone(shard_semaphore).try_acquire_owned() {
            Ok(permit) => Some(Self {
                _shard_permit: permit,
                peer_inflight: Arc::clone(peer_inflight),
            }),
            Err(_) => {
                peer_inflight.fetch_sub(1, Ordering::AcqRel);
                None
            }
        }
    }
}

impl Drop for UtMetadataRequestGuard {
    fn drop(&mut self) {
        self.peer_inflight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// RAII concurrency guard capping in-flight BEP 52 `HashRequest` serving per-peer and per-shard.
pub struct HashRequestGuard {
    _shard_permit: OwnedSemaphorePermit,
    peer_inflight: Arc<AtomicUsize>,
}

impl HashRequestGuard {
    /// Atomically reserves a per-peer and per-shard slot, returning `None` when either cap is full.
    pub fn try_acquire(
        shard_semaphore: &Arc<Semaphore>,
        peer_inflight: &Arc<AtomicUsize>,
    ) -> Option<Self> {
        loop {
            let cur = peer_inflight.load(Ordering::Acquire);
            if cur >= PEER_MAX_INFLIGHT_HASH_REQUESTS {
                return None;
            }
            if peer_inflight
                .compare_exchange_weak(
                    cur,
                    cur.saturating_add(1),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                break;
            }
        }
        match Arc::clone(shard_semaphore).try_acquire_owned() {
            Ok(permit) => Some(Self {
                _shard_permit: permit,
                peer_inflight: Arc::clone(peer_inflight),
            }),
            Err(_) => {
                peer_inflight.fetch_sub(1, Ordering::AcqRel);
                None
            }
        }
    }
}

impl Drop for HashRequestGuard {
    fn drop(&mut self) {
        self.peer_inflight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Trait abstracting `BtDiskEngine` layout registration, slab allocation, and `DiskEngine` ops.
pub trait SwarmDisk: DiskEngine {
    fn register_torrent_layout(&self, layout: TorrentStorageLayout) -> Result<(), DiskError>;
    fn update_v2_piece_roots(
        &self,
        torrent: TorrentId,
        roots: &[(u32, [u8; 32])],
    ) -> Result<(), DiskError>;
    fn unregister_torrent_layout(&self, torrent: TorrentId)
    -> BoxFuture<'_, Result<(), DiskError>>;
    fn allocate_write_slab(&self) -> BoxFuture<'_, Result<PooledBlock, DiskError>>;
    /// Non-blocking write-slab allocation hook. Returns `None` when the pool is exhausted
    /// (or not supported by a mock disk engine) so peer loops can backpressure without blocking.
    fn try_allocate_write_slab(&self) -> Option<PooledBlock> {
        None
    }
    fn flush_torrent_cache(&self, torrent: TorrentId) -> BoxFuture<'_, Result<(), DiskError>>;
    fn ensure_empty_torrent_files(
        &self,
        torrent: TorrentId,
    ) -> BoxFuture<'_, Result<(), DiskError>>;
    /// Replaces all per-file priorities so deselected files route to the `.parts` store.
    fn set_torrent_file_priorities(
        &self,
        torrent: TorrentId,
        priorities: Vec<u8>,
    ) -> BoxFuture<'_, Result<(), DiskError>>;
}

impl SwarmDisk for BtDiskEngine {
    fn register_torrent_layout(&self, layout: TorrentStorageLayout) -> Result<(), DiskError> {
        self.register_torrent(layout)
    }

    fn update_v2_piece_roots(
        &self,
        torrent: TorrentId,
        roots: &[(u32, [u8; 32])],
    ) -> Result<(), DiskError> {
        self.set_v2_piece_roots(torrent, roots)
    }

    fn unregister_torrent_layout(
        &self,
        torrent: TorrentId,
    ) -> BoxFuture<'_, Result<(), DiskError>> {
        Box::pin(async move { self.unregister_torrent(torrent).await })
    }

    fn allocate_write_slab(&self) -> BoxFuture<'_, Result<PooledBlock, DiskError>> {
        Box::pin(async move { self.allocate_mut_block().await })
    }

    fn try_allocate_write_slab(&self) -> Option<PooledBlock> {
        self.try_allocate_mut_block()
    }

    fn flush_torrent_cache(&self, torrent: TorrentId) -> BoxFuture<'_, Result<(), DiskError>> {
        Box::pin(async move { self.flush_torrent(torrent).await })
    }

    fn ensure_empty_torrent_files(
        &self,
        torrent: TorrentId,
    ) -> BoxFuture<'_, Result<(), DiskError>> {
        Box::pin(async move { self.ensure_empty_files(torrent).await })
    }

    fn set_torrent_file_priorities(
        &self,
        torrent: TorrentId,
        priorities: Vec<u8>,
    ) -> BoxFuture<'_, Result<(), DiskError>> {
        Box::pin(async move { self.set_file_priorities(torrent, &priorities).await })
    }
}

/// Outbound DHT command routed from shards to the session's compartment-isolated DHT task.
#[derive(Clone, Debug)]
pub enum DhtCmd {
    GetPeers {
        id: TorrentId,
        info_hash: InfoHashV1,
        is_private: bool,
        is_seed: bool,
    },
    CancelTorrent(TorrentId),
    ResetForExitChange,
}

/// Outbound LSD command routed from shards to the Clearnet-only LSD service.
#[derive(Clone, Debug)]
pub enum LsdCmd {
    Announce {
        id: TorrentId,
        info_hash: InfoHashV1,
        is_private: bool,
    },
}

/// Callback invocation dispatched by a shard when magnet metadata finishes verification.
#[derive(Clone, Debug)]
pub struct MetadataCompletedNotice {
    pub id: TorrentId,
    pub generation: u64,
    pub metainfo: Box<TorrentMetainfo>,
}

/// Preferred transport for outbound peer dialing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboundTransportPreference {
    Tcp,
    Utp,
    Mixed,
}

/// Non-leaking tracker URL wrapper whose `Debug` and `Display` implementations strip
/// paths, queries, and embedded passkeys (`[REDACTED]`).
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedTrackerUrl(String);

impl RedactedTrackerUrl {
    /// Wraps a raw tracker announce URL.
    #[must_use]
    pub fn new(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    /// Returns the underlying URL bytes strictly for authorized network announce formatting.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl core::fmt::Debug for RedactedTrackerUrl {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0.split_once("://") {
            Some((scheme, rest)) => {
                let host = rest.split(['/', '?', '#']).next().unwrap_or("");
                let host_no_auth = host.rsplit('@').next().unwrap_or(host);
                write!(
                    f,
                    "RedactedTrackerUrl({scheme}://{host_no_auth}/[REDACTED])"
                )
            }
            None => f.write_str("RedactedTrackerUrl([REDACTED])"),
        }
    }
}

impl core::fmt::Display for RedactedTrackerUrl {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}

/// Commands accepted by a [`SwarmShard`] actor over its bounded `mpsc` channel.
pub enum ShardCmd {
    AddMetainfo {
        id: TorrentId,
        generation: u64,
        save_path: String,
        metainfo: Box<TorrentMetainfo>,
        resume: Option<Box<TorrentResumeRecord>>,
        initial_peers: Vec<(SocketAddr, PeerSource)>,
        config_override: Option<Box<SwarmInitConfig>>,
        initial_paused: bool,
        reply: Option<oneshot::Sender<Result<(), CoreError>>>,
    },
    AddMagnet {
        id: TorrentId,
        generation: u64,
        save_path: String,
        magnet: Box<MagnetUri>,
        config_override: Option<Box<SwarmInitConfig>>,
        initial_paused: bool,
        reply: Option<oneshot::Sender<Result<(), CoreError>>>,
    },
    RemoveTorrent {
        id: TorrentId,
        expected_generation: Option<u64>,
        delete_files: bool,
        reply: Option<oneshot::Sender<Result<(), CoreError>>>,
    },
    PauseTorrent {
        id: TorrentId,
        reply: Option<oneshot::Sender<Result<(), CoreError>>>,
    },
    ResumeTorrent {
        id: TorrentId,
        reply: Option<oneshot::Sender<Result<(), CoreError>>>,
    },
    RecheckTorrent {
        id: TorrentId,
        reply: oneshot::Sender<Result<(), CoreError>>,
    },
    SetSequential {
        id: TorrentId,
        sequential: bool,
        reply: oneshot::Sender<Result<(), CoreError>>,
    },
    MoveStorage {
        id: TorrentId,
        new_save_path: String,
        reply: oneshot::Sender<Result<(), CoreError>>,
    },
    MoveStorageCompleted {
        id: TorrentId,
        generation: u64,
        new_save_path: String,
        result: Result<(), CoreError>,
        reply: Option<oneshot::Sender<Result<(), CoreError>>>,
    },
    RebindSavePath {
        id: TorrentId,
        new_save_path: String,
        reply: oneshot::Sender<Result<(), CoreError>>,
    },
    SetSelectedFiles {
        id: TorrentId,
        selected_indices: Vec<usize>,
        resume: bool,
        reply: oneshot::Sender<Result<(), CoreError>>,
    },
    SelectedFilesDiskSynced {
        id: TorrentId,
        generation: u64,
        selected_indices: Vec<usize>,
        resume: bool,
        result: Result<(), CoreError>,
        reply: oneshot::Sender<Result<(), CoreError>>,
    },
    PostCompletionVerifyFinished {
        id: TorrentId,
        generation: u64,
        verify_seq: u64,
        warnings: Vec<String>,
    },
    ReleaseQuarantine {
        id: TorrentId,
        reply: oneshot::Sender<Result<(), CoreError>>,
    },
    GetStreamInfo {
        id: TorrentId,
        reply: oneshot::Sender<Option<TorrentStreamInfo>>,
    },
    GetTrackers {
        id: TorrentId,
        reply: oneshot::Sender<Option<Vec<TrackerStatusSnapshot>>>,
    },
    CollectAllTrackers {
        reply: oneshot::Sender<Vec<(TorrentId, Vec<TrackerStatusSnapshot>)>>,
    },
    ApplyTrackerBatchOp {
        id: TorrentId,
        op: TrackerBatchOperation,
        dry_run: bool,
        reply: oneshot::Sender<Result<TrackerBatchChangePreview, CoreError>>,
    },
    SetShareLimit {
        id: TorrentId,
        policy: Option<ShareLimitPolicy>,
        reply: oneshot::Sender<Result<(), CoreError>>,
    },
    HasPiece {
        id: TorrentId,
        piece: u32,
        reply: oneshot::Sender<Result<bool, CoreError>>,
    },
    SetPieceDeadline {
        id: TorrentId,
        piece: u32,
        deadline_ms: u64,
        reply: oneshot::Sender<Result<(), CoreError>>,
    },
    SeekStreamWindow {
        id: TorrentId,
        keep_start: u32,
        keep_end_excl: u32,
        new_deadlines: Vec<(u32, u64)>,
        reply: oneshot::Sender<Result<(), CoreError>>,
    },
    AddDiscoveredPeers {
        id: TorrentId,
        expected_generation: Option<u64>,
        addrs: Vec<SocketAddr>,
        source: PeerSource,
    },
    AttachInboundPeer {
        id: TorrentId,
        generation: u64,
        inbound_public_epoch: u64,
        addr: SocketAddr,
        transport: PeerTransportKind,
        encrypted: bool,
        stream: PeerStream,
        driver: Box<PeerWireDriver>,
        trailing_events: Vec<PeerWireEvent>,
        initial_bitfield: Option<PeerBitfield>,
        permit: ConnectionPermit,
    },
    PeerDialConnected {
        id: TorrentId,
        generation: u64,
        public_epoch: u64,
        peer_key: PeerKey,
        addr: SocketAddr,
        transport: PeerTransportKind,
        encrypted: bool,
        mse_attempted: bool,
        tx: mpsc::Sender<PeerTxCmd>,
        approval: oneshot::Sender<bool>,
    },
    PeerDialFailed {
        id: TorrentId,
        generation: u64,
        peer_key: PeerKey,
    },
    BlockWriteFinished {
        id: TorrentId,
        generation: u64,
        piece: u32,
        block: u32,
        peer_key: PeerKey,
        ok: bool,
    },
    PieceVerified {
        id: TorrentId,
        generation: u64,
        piece: u32,
        result: Result<VerifyResult, DiskError>,
    },
    V2BlocksIsolated {
        id: TorrentId,
        generation: u64,
        piece: u32,
        bad_blocks: Vec<u32>,
    },
    Bep9MetadataParsed {
        id: TorrentId,
        generation: u64,
        peer_key: PeerKey,
        result: Result<TorrentMetainfo, bt_metainfo::MetainfoError>,
    },
    UploadCompleted {
        id: TorrentId,
        generation: u64,
        peer_key: PeerKey,
        bytes: u64,
        /// Block length the swarm reserved against the peer's upload watermark for this read.
        requested: u32,
    },
    /// An upload block read ended without a `Piece` reply being queued to the peer task (disk
    /// read failed, or the peer task is gone): its watermark reservation must be returned.
    UploadReadAborted {
        id: TorrentId,
        generation: u64,
        peer_key: PeerKey,
        length: u32,
    },
    TrackerAnnounceResult {
        id: TorrentId,
        generation: u64,
        public_epoch: u64,
        job: ScheduledAnnounceJob,
        result: Result<bt_tracker::AnnounceResponse, TrackerError>,
    },
    FetchWebSeedPiece {
        id: TorrentId,
        url: String,
        piece: u32,
        reply: oneshot::Sender<Result<(), CoreError>>,
    },
    GetSnapshot {
        id: TorrentId,
        reply: oneshot::Sender<Option<TorrentStatusSnapshot>>,
    },
    ListSnapshots {
        reply: oneshot::Sender<Vec<TorrentStatusSnapshot>>,
    },
    CollectQueueSnapshots {
        reply: oneshot::Sender<Vec<QueuedTorrentSnapshot>>,
    },
    ApplyQueueSchedule {
        active_downloads: Arc<HashSet<TorrentId>>,
        active_seeds: Arc<HashSet<TorrentId>>,
        active_checking: Arc<HashSet<TorrentId>>,
        slow_inactive: Arc<HashSet<TorrentId>>,
        reply: oneshot::Sender<()>,
    },
    CollectFileOwnership {
        reply: oneshot::Sender<Vec<crate::lifecycle::TorrentFileOwnershipRecord>>,
    },
    CheckPickerInvariant {
        id: TorrentId,
        reply: oneshot::Sender<Result<(), String>>,
    },
    FlushAndPauseAllForShutdown {
        reply: oneshot::Sender<Vec<ScheduledAnnounceJob>>,
    },
    /// Waits for all already-queued per-torrent state writes/deletes on this shard to complete.
    FlushPendingStateOps {
        reply: oneshot::Sender<()>,
    },
    /// Completion notice for a `"torrent_info:{id}"` write: the in-memory metainfo is shed only
    /// when `ok`, otherwise it is kept and the write is retried (`attempt` drives the backoff).
    RawInfoPersisted {
        id: TorrentId,
        generation: u64,
        ok: bool,
        attempt: u32,
    },
    UpdateExternalPort {
        port: u16,
    },
    RotatePublicIdentityForExitChange {
        public_epoch: u64,
        new_public_tracker_key_secret: [u8; 32],
        pause_partial_on_exit_change: bool,
        jitter_range_ms: (u64, u64),
        reply: oneshot::Sender<()>,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

/// Shared runtime environment injected into every [`SwarmShard`] actor.
#[derive(Clone)]
pub struct ShardEnv {
    pub shard_idx: usize,
    pub local_peer_id: PeerId,
    pub default_config: SwarmInitConfig,
    pub outbound_transport: OutboundTransportPreference,
    pub clock: Arc<dyn Clock>,
    pub transport: Arc<dyn NetTransport>,
    pub utp_handle: Option<UtpActorHandle>,
    pub disk: Arc<dyn SwarmDisk>,
    pub state: Arc<dyn StateStore>,
    pub tracker_client: Option<Arc<CompartmentTrackerClient>>,
    pub dht_cmd_tx: Option<mpsc::Sender<DhtCmd>>,
    pub dht_engine: Option<Arc<parking_lot::Mutex<bt_dht::StandardDhtEngine>>>,
    pub private_info_hashes: Arc<RwLock<HashSet<InfoHashV1>>>,
    pub lsd_cmd_tx: Option<mpsc::Sender<LsdCmd>>,
    pub webseed_client: WebSeedClient,
    pub event_tx: broadcast::Sender<SwarmEvent>,
    pub metadata_notice_tx: mpsc::Sender<MetadataCompletedNotice>,
    pub limiter: Arc<ConnectionLimiter>,
    pub rate_limiter: Arc<SessionRateLimiter>,
    pub blocklist: Arc<RwLock<IpBlocklist>>,
    pub debug_log: Option<DebugLogHook>,
    pub debug_log_enabled: Arc<AtomicBool>,
    pub change_seq: Arc<AtomicU64>,
    pub parser_backend: Arc<dyn ParserBackend>,
    pub index: Arc<RwLock<crate::TorrentIndex>>,
    pub active_public_epoch: Arc<AtomicU64>,
    pub active_public_epoch_rx: watch::Receiver<u64>,
    pub initial_public_tracker_key_secret: [u8; 32],
    pub passive_external_ip: Arc<parking_lot::Mutex<bt_net::PassiveExternalIpVoter>>,
}

const MAX_CRITICAL_PEER_SENDS_IN_FLIGHT: usize = 8;

struct CriticalSendInFlightGuard(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for CriticalSendInFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn send_peer_cmd_critical(tx: &mpsc::Sender<PeerTxCmd>, cmd: PeerTxCmd) {
    if let Err(tokio::sync::mpsc::error::TrySendError::Full(cmd)) = tx.try_send(cmd) {
        let tx_cl = tx.clone();
        tokio::spawn(async move {
            let _ = tx_cl.send(cmd).await;
        });
    }
}

/// Attempts non-blocking delivery of a state-critical peer command; on `Full`, spawns at most
/// `MAX_CRITICAL_PEER_SENDS_IN_FLIGHT` async senders per peer. Returns `false` if the in-flight
/// cap is exceeded (caller should disconnect the stalled peer to avoid silent state desync).
fn send_peer_cmd_bounded_critical(
    tx: &mpsc::Sender<PeerTxCmd>,
    in_flight: &Arc<std::sync::atomic::AtomicUsize>,
    cmd: PeerTxCmd,
) -> bool {
    match tx.try_send(cmd) {
        Ok(()) | Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => true,
        Err(tokio::sync::mpsc::error::TrySendError::Full(cmd)) => {
            let cur = in_flight.try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_CRITICAL_PEER_SENDS_IN_FLIGHT).then(|| n.saturating_add(1))
            });
            if cur.is_err() {
                return false;
            }
            let guard = CriticalSendInFlightGuard(Arc::clone(in_flight));
            let tx_cl = tx.clone();
            tokio::spawn(async move {
                let _guard = guard;
                let _ = tx_cl.send(cmd).await;
            });
            true
        }
    }
}

fn is_state_critical_peer_cmd(cmd: &PeerTxCmd) -> bool {
    matches!(
        cmd,
        PeerTxCmd::SetAmChoking(_)
            | PeerTxCmd::SetAmInterested(_)
            | PeerTxCmd::SendCancel { .. }
            | PeerTxCmd::ClearInboundRequest { .. }
            | PeerTxCmd::SendOurBitfield { .. }
            | PeerTxCmd::SendAllowedFast
            | PeerTxCmd::SendExtendedHandshake { .. }
            | PeerTxCmd::SendMessage(
                bt_wire::PeerMessage::RejectRequest { .. }
                    | bt_wire::PeerMessage::Hashes { .. }
                    | bt_wire::PeerMessage::Have { .. }
                    | bt_wire::PeerMessage::HaveAll
                    | bt_wire::PeerMessage::HaveNone
                    | bt_wire::PeerMessage::Bitfield(_)
            )
    )
}

/// Single deterministic swarm shard owning a disjoint subset of torrents.
pub struct SwarmShard {
    env: ShardEnv,
    torrents: HashMap<TorrentId, TorrentSwarm>,
    wake_heap: BTreeSet<(u64, TorrentId)>,
    wake_by_torrent: HashMap<TorrentId, u64>,
    dirty_resume: HashMap<TorrentId, TorrentResumeRecord>,
    next_resume_flush_ms: Option<u64>,
    in_flight_info_writes: HashMap<TorrentId, watch::Receiver<bool>>,
    pending_disk_teardowns: HashMap<TorrentId, tokio::task::JoinHandle<()>>,
    hash_request_semaphore: Arc<Semaphore>,
    ut_metadata_semaphore: Arc<Semaphore>,
    ut_metadata_cache: UtMetadataCache,
    upload_read_semaphore: Arc<Semaphore>,
    cmd_tx: mpsc::Sender<ShardCmd>,
    cmd_rx: mpsc::Receiver<ShardCmd>,
    inbound_tx: mpsc::Sender<PeerInboundMsg>,
    inbound_rx: mpsc::Receiver<PeerInboundMsg>,
    state_op_chain: parking_lot::Mutex<StateOpChain>,
    /// Tracks the last monotonic timestamp when periodic transfer telemetry was emitted per torrent.
    last_debug_telemetry_ms: HashMap<TorrentId, u64>,
    /// Torrents with upload block reads waiting for a free disk-read permit.
    upload_deferred_torrents: HashSet<TorrentId>,
    current_public_epoch: u64,
    public_tracker_key_secret: [u8; 32],
}

/// Vault operation planned for a torrent's `"torrent_trackers:{id}"` secret.
enum TorrentSecretOp {
    /// Ephemeral in-memory stores keep tiers / web seeds inside their in-memory extras record.
    Skip,
    /// Store the encoded info-hash-bound [`TorrentSecretsRecord`].
    Store(Vec<u8>),
    /// Nothing to store: delete the secret so it can never go stale. The payload is an empty
    /// bound record used to overwrite the secret on stores that cannot delete.
    Delete(Vec<u8>),
}

/// Sidecar state prepared on the shard thread and written by an ordered background task.
struct PreparedTorrentState {
    secret: TorrentSecretOp,
    extras: Option<Vec<u8>>,
}

/// Per-torrent FIFO of in-flight state-store operations (sidecar writes and deletes).
#[derive(Default)]
struct StateOpChain {
    tails: HashMap<TorrentId, watch::Receiver<bool>>,
    prune_at: usize,
}

/// Capped exponential backoff between `"torrent_info:{id}"` write retries.
fn raw_info_retry_backoff_ms(attempt: u32) -> u64 {
    const BACKOFF_MS: [u64; 7] = [1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 60_000];
    usize::try_from(attempt)
        .ok()
        .and_then(|idx| BACKOFF_MS.get(idx).copied())
        .unwrap_or(60_000)
}

impl SwarmShard {
    /// Spawns a new [`SwarmShard`] actor on the current Tokio runtime and returns its bounded command sender.
    #[must_use]
    pub fn spawn(env: ShardEnv) -> (mpsc::Sender<ShardCmd>, tokio::task::JoinHandle<()>) {
        let (cmd_tx, cmd_rx) = mpsc::channel(SHARD_CMD_CHANNEL_CAP);
        let (inbound_tx, inbound_rx) = mpsc::channel(SHARD_PEER_INBOUND_CAP);
        let current_public_epoch = env.active_public_epoch.load(Ordering::Acquire);
        let public_tracker_key_secret = env.initial_public_tracker_key_secret;
        let shard = Self {
            env,
            torrents: HashMap::new(),
            wake_heap: BTreeSet::new(),
            wake_by_torrent: HashMap::new(),
            dirty_resume: HashMap::new(),
            next_resume_flush_ms: None,
            in_flight_info_writes: HashMap::new(),
            pending_disk_teardowns: HashMap::new(),
            hash_request_semaphore: Arc::new(Semaphore::new(SHARD_MAX_INFLIGHT_HASH_REQUESTS)),
            ut_metadata_semaphore: Arc::new(Semaphore::new(SHARD_MAX_INFLIGHT_UT_METADATA)),
            ut_metadata_cache: Arc::new(parking_lot::Mutex::new(std::collections::VecDeque::new())),
            upload_read_semaphore: Arc::new(Semaphore::new(SHARD_MAX_INFLIGHT_UPLOAD_READS)),
            cmd_tx: cmd_tx.clone(),
            cmd_rx,
            inbound_tx,
            inbound_rx,
            state_op_chain: parking_lot::Mutex::new(StateOpChain::default()),
            last_debug_telemetry_ms: HashMap::new(),
            upload_deferred_torrents: HashSet::new(),
            current_public_epoch,
            public_tracker_key_secret,
        };
        let handle = tokio::spawn(shard.run());
        (cmd_tx, handle)
    }

    fn emit_debug(&self, f: impl FnOnce() -> String) {
        emit_debug_gated(self.env.debug_log.as_ref(), &self.env.debug_log_enabled, f);
    }

    async fn run(mut self) {
        const MAX_BATCH_CMDS: usize = 32;
        loop {
            let next_wake = self.earliest_wake_ms();
            let clock = Arc::clone(&self.env.clock);

            tokio::select! {
                biased;
                cmd_opt = self.cmd_rx.recv() => {
                    match cmd_opt {
                        None => break,
                        Some(ShardCmd::Shutdown { reply }) => {
                            self.shutdown_all(reply);
                            break;
                        }
                        Some(cmd) => {
                            self.handle_cmd(cmd).await;
                            // Drain already-queued commands in small batches so bulk adds/queries
                            // avoid O(N) `earliest_wake_ms` rescans on every individual command.
                            for _ in 0..MAX_BATCH_CMDS {
                                match self.cmd_rx.try_recv() {
                                    Ok(ShardCmd::Shutdown { reply }) => {
                                        self.shutdown_all(reply);
                                        return;
                                    }
                                    Ok(next_cmd) => self.handle_cmd(next_cmd).await,
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                }
                inbound_opt = self.inbound_rx.recv() => {
                    if let Some(msg) = inbound_opt {
                        self.handle_peer_inbound(msg);
                        for _ in 0..MAX_BATCH_CMDS {
                            match self.inbound_rx.try_recv() {
                                Ok(next_msg) => self.handle_peer_inbound(next_msg),
                                Err(_) => break,
                            }
                        }
                    }
                }
                () = wait_until_opt(&clock, next_wake) => {
                    let now_ms = self.env.clock.now_ms();
                    self.run_due_ticks(now_ms);
                }
            }
        }
    }

    fn shutdown_all(&mut self, reply: oneshot::Sender<()>) {
        self.flush_all_dirty_resume();
        let keys: Vec<TorrentId> = self.torrents.keys().copied().collect();
        for id in keys {
            self.teardown_torrent(id, false);
        }
        let _ = reply.send(());
    }

    fn debug_enabled(&self) -> bool {
        self.env.debug_log.is_some() && self.env.debug_log_enabled.load(Ordering::Relaxed)
    }

    #[inline]
    fn bump_change_seq(&self) {
        self.env.change_seq.fetch_add(1, Ordering::Release);
    }

    /// Splits a sidecar record into its plaintext `"torrent_extras:{id}"` JSON and the vault
    /// operation for `"torrent_trackers:{id}"`. On persistent stores tracker tiers **and** web
    /// seeds (either may embed passkeys / tokens) only ever leave the process inside the
    /// encrypted payload bound to `info_hashes`; an empty payload deletes the secret instead,
    /// so every persist either rewrites or removes it and it can never go stale.
    fn prepare_persisted_extras(
        state: &Arc<dyn StateStore>,
        info_hashes: &bt_metainfo::InfoHashSet,
        mut extras: crate::swarm::TorrentExtrasRecord,
    ) -> PreparedTorrentState {
        // Raw bencoded `info` bytes live under binary `"torrent_info:{id}"` (not JSON arrays).
        extras.raw_info_bytes = None;
        let secret = if state.is_ephemeral() {
            TorrentSecretOp::Skip
        } else {
            // The plaintext record keeps only the magnet's identity (`xt`, `dn`, `so`, ...): its
            // `tr=` / `ws=` parameters may embed passkeys / tokens and travel in the vault payload
            // below. A URI that cannot be re-rendered is dropped rather than written verbatim.
            if let Some(uri) = extras.magnet_uri.take() {
                extras.magnet_uri = bt_metainfo::parse_magnet_uri(&uri)
                    .ok()
                    .map(|magnet| bt_metainfo::make_persistable_magnet_uri(&magnet));
            }
            let rec = crate::swarm::TorrentSecretsRecord::bound_to(
                info_hashes,
                core::mem::take(&mut extras.tracker_tiers),
                core::mem::take(&mut extras.web_seeds),
            );
            let bytes = rec.encode().unwrap_or_default();
            if rec.is_empty() || bytes.is_empty() {
                TorrentSecretOp::Delete(bytes)
            } else {
                TorrentSecretOp::Store(bytes)
            }
        };
        PreparedTorrentState {
            secret,
            extras: serde_json::to_vec(&extras).ok(),
        }
    }

    /// Appends a link to the per-torrent state-operation chain. The returned receiver (if any)
    /// resolves once every earlier queued write/delete for `id` finished; the returned sender
    /// must be signalled (or dropped) when the new operation completes. This keeps a remove's
    /// deletes ahead of a same-id re-add's writes and stops older writes overtaking newer ones.
    fn chain_state_op(
        &self,
        id: TorrentId,
    ) -> (Option<watch::Receiver<bool>>, watch::Sender<bool>) {
        let (done_tx, done_rx) = watch::channel(false);
        let mut chain = self.state_op_chain.lock();
        if chain.tails.len() >= chain.prune_at.max(256) {
            chain
                .tails
                .retain(|_, rx| !*rx.borrow() && rx.has_changed().is_ok());
            chain.prune_at = chain.tails.len().saturating_mul(2);
        }
        let prev = chain.tails.insert(id, done_rx);
        (prev, done_tx)
    }

    async fn wait_state_op(prev: Option<watch::Receiver<bool>>) {
        if let Some(mut rx) = prev {
            let _ = rx.wait_for(|done| *done).await;
        }
    }

    async fn write_torrent_secret(st: &dyn StateStore, id: TorrentId, op: TorrentSecretOp) -> bool {
        let key = format!("torrent_trackers:{}", id.0);
        match op {
            TorrentSecretOp::Skip => true,
            TorrentSecretOp::Store(bytes) => st.store_secret(&key, &bytes).await.is_ok(),
            TorrentSecretOp::Delete(tombstone) => {
                st.delete_secret(&key).await.is_ok()
                    || st.store_secret(&key, &tombstone).await.is_ok()
            }
        }
    }

    async fn write_prepared_state(
        st: &dyn StateStore,
        id: TorrentId,
        prepared: PreparedTorrentState,
    ) {
        let _ = Self::write_torrent_secret(st, id, prepared.secret).await;
        if let Some(ex) = prepared.extras {
            let _ = st.save_meta(&format!("torrent_extras:{}", id.0), &ex).await;
        }
    }

    fn persist_extras_for(&self, id: TorrentId) {
        let Some(swarm) = self.torrents.get(&id) else {
            return;
        };
        let st = Arc::clone(&self.env.state);
        let prepared =
            Self::prepare_persisted_extras(&st, &swarm.info_hashes, swarm.build_extras_record());
        let (prev, done_tx) = self.chain_state_op(id);
        tokio::spawn(async move {
            Self::wait_state_op(prev).await;
            Self::write_prepared_state(&*st, id, prepared).await;
            let _ = done_tx.send(true);
        });
    }

    /// Deletes every per-torrent sidecar record (plaintext extras, raw info blob, SQLite resume
    /// row, and the vault secret) behind any write still in flight for `id` and ahead of anything
    /// a same-id re-add queues afterwards.
    fn delete_persisted_torrent_state(
        &self,
        id: TorrentId,
        info_hashes: &bt_metainfo::InfoHashSet,
    ) {
        let st = Arc::clone(&self.env.state);
        let secret = if st.is_ephemeral() {
            TorrentSecretOp::Skip
        } else {
            TorrentSecretOp::Delete(
                crate::swarm::TorrentSecretsRecord::bound_to(info_hashes, Vec::new(), Vec::new())
                    .encode()
                    .unwrap_or_default(),
            )
        };
        let (prev, done_tx) = self.chain_state_op(id);
        tokio::spawn(async move {
            Self::wait_state_op(prev).await;
            let _ = st.remove_torrent(id).await;
            let _ = st.delete_meta(&format!("torrent_extras:{}", id.0)).await;
            let _ = st.delete_meta(&format!("torrent_info:{}", id.0)).await;
            let _ = Self::write_torrent_secret(&*st, id, secret).await;
            let _ = done_tx.send(true);
        });
    }

    fn persist_raw_info_and_shed(&mut self, id: TorrentId) {
        self.persist_raw_info_then_shed(id, 0);
    }

    /// Persists the raw `info` dict (plus sidecar records) and sheds the in-memory metainfo only
    /// once the store confirmed the write (`ShardCmd::RawInfoPersisted { ok: true }`). A failed
    /// write keeps the only copy in memory, is never signalled as durable, and is retried with
    /// capped exponential backoff.
    fn persist_raw_info_then_shed(&mut self, id: TorrentId, attempt: u32) {
        let Some(swarm) = self.torrents.get(&id) else {
            return;
        };
        let generation = swarm.generation;
        let mut extras = swarm.build_extras_record();
        let raw_opt = extras.raw_info_bytes.take();
        let st = Arc::clone(&self.env.state);
        let prepared = Self::prepare_persisted_extras(&st, &swarm.info_hashes, extras);
        let (prev, done_tx) = self.chain_state_op(id);
        let Some(raw) = raw_opt else {
            // Already shed (or metadata not known yet): only the sidecar records need refreshing.
            tokio::spawn(async move {
                Self::wait_state_op(prev).await;
                Self::write_prepared_state(&*st, id, prepared).await;
                let _ = done_tx.send(true);
            });
            return;
        };
        if self.in_flight_info_writes.len() >= 128 {
            self.in_flight_info_writes.retain(|_, rx| !*rx.borrow());
        }
        let (tx, rx) = watch::channel(false);
        self.in_flight_info_writes.insert(id, rx);
        let cmd_tx = self.cmd_tx.clone();
        let clock = Arc::clone(&self.env.clock);
        tokio::spawn(async move {
            Self::wait_state_op(prev).await;
            let _ = Self::write_torrent_secret(&*st, id, prepared.secret).await;
            let ok = st
                .save_meta(&format!("torrent_info:{}", id.0), &raw)
                .await
                .is_ok();
            drop(raw);
            if let Some(ex) = prepared.extras {
                let _ = st.save_meta(&format!("torrent_extras:{}", id.0), &ex).await;
            }
            drop(st);
            let _ = done_tx.send(true);
            if ok {
                let _ = tx.send(true);
            } else {
                // Never report a failed write as durable: release waiters without `true`.
                drop(tx);
                clock.sleep_ms(raw_info_retry_backoff_ms(attempt)).await;
            }
            let _ = cmd_tx
                .send(ShardCmd::RawInfoPersisted {
                    id,
                    generation,
                    ok,
                    attempt,
                })
                .await;
        });
    }

    fn flush_dirty_resume_for(&mut self, id: TorrentId) {
        if let Some(rec) = self.dirty_resume.remove(&id) {
            if self.dirty_resume.is_empty() {
                self.next_resume_flush_ms = None;
            }
            let st = Arc::clone(&self.env.state);
            let (prev, done_tx) = self.chain_state_op(id);
            tokio::spawn(async move {
                Self::wait_state_op(prev).await;
                let _ = st.save_torrent(&rec).await;
                let _ = done_tx.send(true);
            });
        }
    }

    fn flush_all_dirty_resume(&mut self) {
        self.next_resume_flush_ms = None;
        if self.dirty_resume.is_empty() {
            return;
        }
        let batch: Vec<TorrentResumeRecord> = self.dirty_resume.drain().map(|(_, v)| v).collect();
        let st = Arc::clone(&self.env.state);
        let mut prevs = Vec::with_capacity(batch.len());
        let mut done_txs = Vec::with_capacity(batch.len());
        for rec in &batch {
            let (prev, done_tx) = self.chain_state_op(rec.id);
            prevs.push(prev);
            done_txs.push(done_tx);
        }
        tokio::spawn(async move {
            for prev in prevs {
                Self::wait_state_op(prev).await;
            }
            let _ = st.save_torrents_batch(&batch).await;
            for done_tx in done_txs {
                let _ = done_tx.send(true);
            }
        });
    }

    fn sync_inbound_accept(&self, id: TorrentId, paused: bool) {
        let enabled = !paused;
        let needs_update = self
            .env
            .index
            .read()
            .get_by_id(id)
            .is_some_and(|e| e.inbound_accept_enabled != enabled);
        if needs_update {
            self.env
                .index
                .write()
                .set_inbound_accept_enabled(id, enabled);
        }
    }

    fn refresh_torrent_wake(&mut self, id: TorrentId) {
        if let Some(old_ts) = self.wake_by_torrent.remove(&id) {
            self.wake_heap.remove(&(old_ts, id));
        }
        let Some(swarm) = self.torrents.get(&id) else {
            return;
        };
        let block_inbound = swarm.blocks_inbound();
        let policy = self.env.transport.policy();
        let backend: Option<&dyn TrackerBackend> = self
            .env
            .tracker_client
            .as_deref()
            .map(|c| c as &dyn TrackerBackend);
        let client_ref = self.env.tracker_client.as_deref();
        if let Some(new_ts) = swarm.next_wake_ms(policy, backend, client_ref) {
            self.wake_by_torrent.insert(id, new_ts);
            self.wake_heap.insert((new_ts, id));
        }
        self.sync_inbound_accept(id, block_inbound);
    }

    fn refresh_all_wakes(&mut self) {
        let ids: Vec<TorrentId> = self.torrents.keys().copied().collect();
        for id in ids {
            self.refresh_torrent_wake(id);
        }
    }

    /// Applies an already-validated file selection to the swarm (the disk engine's layout copy,
    /// when registered, has been updated first) and answers the caller.
    fn apply_selected_files(
        &mut self,
        id: TorrentId,
        generation: u64,
        selected_indices: &[usize],
        resume: bool,
        reply: oneshot::Sender<Result<(), CoreError>>,
    ) {
        let now_ms = self.env.clock.now_ms();
        let res = match self.torrents.get_mut(&id) {
            Some(swarm) if swarm.generation == generation => swarm.set_selected_files(
                selected_indices,
                resume,
                self.env.tracker_client.as_deref(),
                now_ms,
            ),
            _ => Err(CoreError::UnknownTorrent(id)),
        };
        match res {
            Ok(effects) => {
                self.execute_effects(id, effects);
                if let Some(block_inbound) =
                    self.torrents.get(&id).map(TorrentSwarm::blocks_inbound)
                {
                    self.sync_inbound_accept(id, block_inbound);
                }
                self.bump_change_seq();
                let _ = reply.send(Ok(()));
            }
            Err(err) => {
                let _ = reply.send(Err(err));
            }
        }
    }

    fn spawn_move_and_restamp_motw(
        &self,
        id: TorrentId,
        generation: u64,
        destination: String,
        rel_paths: Vec<String>,
        restamp_motw: bool,
        reply: Option<oneshot::Sender<Result<(), CoreError>>>,
    ) {
        let disk = Arc::clone(&self.env.disk);
        let shard_tx = self.cmd_tx.clone();
        let debug_log = self.env.debug_log.clone();
        let debug_log_enabled = Arc::clone(&self.env.debug_log_enabled);
        tokio::spawn(async move {
            let result = disk
                .move_storage(id, destination.clone())
                .await
                .map_err(CoreError::Disk);
            if result.is_ok() && restamp_motw && !rel_paths.is_empty() {
                let root = std::path::PathBuf::from(&destination);
                let outcome = tokio::task::spawn_blocking(move || {
                    crate::scanner::apply_mark_of_the_web_batch(&root, &rel_paths)
                })
                .await
                .unwrap_or_default();
                #[cfg(any(windows, target_os = "macos"))]
                if outcome.unsupported > 0 || outcome.failed > 0 {
                    emit_debug_gated(debug_log.as_ref(), &debug_log_enabled, || {
                        format!(
                            "motw move restamp incomplete id={} stamped={} unsupported={} failed={}",
                            id.0, outcome.stamped, outcome.unsupported, outcome.failed
                        )
                    });
                }
                #[cfg(not(any(windows, target_os = "macos")))]
                let _ = (&debug_log, &debug_log_enabled, outcome);
            }
            let _ = shard_tx
                .send(ShardCmd::MoveStorageCompleted {
                    id,
                    generation,
                    new_save_path: destination,
                    result,
                    reply,
                })
                .await;
        });
    }

    /// Starts the staging -> final-folder promotion for `id`, if one is pending.
    ///
    /// The pending destination is only *cleared* once the move has succeeded
    /// (`ShardCmd::MoveStorageCompleted`), so a failed move stays visible and retryable.
    fn start_pending_promotion(
        &mut self,
        id: TorrentId,
        reply: Option<oneshot::Sender<Result<(), CoreError>>>,
    ) {
        let answer = |reply: Option<oneshot::Sender<Result<(), CoreError>>>, res| {
            if let Some(tx) = reply {
                let _ = tx.send(res);
            }
        };
        let Some(swarm) = self.torrents.get_mut(&id) else {
            answer(reply, Err(CoreError::UnknownTorrent(id)));
            return;
        };
        if swarm.promotion_in_flight {
            answer(
                reply,
                Err(CoreError::Disk(DiskError::Io {
                    kind: std::io::ErrorKind::WouldBlock,
                    message: "storage promotion already in progress".to_owned(),
                })),
            );
            return;
        }
        let generation = swarm.generation;
        let Some(final_dest) = swarm.final_save_path.clone() else {
            self.bump_change_seq();
            answer(reply, Ok(()));
            return;
        };
        if final_dest == swarm.save_path || !swarm.disk_registered {
            swarm.final_save_path = None;
            if final_dest != swarm.save_path {
                swarm.save_path = final_dest.clone();
                if let Some(ref mut built) = swarm.built_layout {
                    built.storage.save_path = final_dest;
                }
            }
            self.bump_change_seq();
            answer(reply, Ok(()));
            return;
        }
        swarm.promotion_in_flight = true;
        let restamp_motw = swarm.status_snapshot().is_finished;
        let rel_paths = swarm.stream_info().map_or_else(Vec::new, |info| {
            info.files
                .into_iter()
                .filter(|f| !f.is_pad)
                .map(|f| f.rel_path)
                .collect()
        });
        self.bump_change_seq();
        self.spawn_move_and_restamp_motw(
            id,
            generation,
            final_dest,
            rel_paths,
            restamp_motw,
            reply,
        );
    }

    fn rebind_torrent_save_path_sync(
        &mut self,
        id: TorrentId,
        path: &str,
    ) -> Result<(), CoreError> {
        let sanitized = bt_state::sanitize_resume_save_path(path)?;
        let swarm = self
            .torrents
            .get_mut(&id)
            .ok_or(CoreError::UnknownTorrent(id))?;
        let roots = swarm.cached_v2_piece_roots();
        if let Some(next_layout) = swarm.apply_rebound_save_path(sanitized) {
            self.env.disk.register_torrent_layout(next_layout)?;
            if !roots.is_empty() {
                let _ = self.env.disk.update_v2_piece_roots(id, &roots);
            }
        }
        let rec = swarm.build_resume_record();
        self.execute_effects(id, vec![SwarmEffect::PersistResume(rec)]);
        self.flush_dirty_resume_for(id);
        self.persist_extras_for(id);
        self.bump_change_seq();
        Ok(())
    }

    fn earliest_wake_ms(&self) -> Option<u64> {
        let torrent_wake = self.wake_heap.first().map(|&(ts, _)| ts);
        match (torrent_wake, self.next_resume_flush_ms) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn run_due_ticks(&mut self, now_ms: u64) {
        if self.next_resume_flush_ms.is_some_and(|due| due <= now_ms) {
            self.flush_all_dirty_resume();
        }
        self.in_flight_info_writes.retain(|_, rx| !*rx.borrow());

        let mut due_ids = Vec::new();
        while self.wake_heap.first().is_some_and(|&(ts, _)| ts <= now_ms) {
            if let Some((ts, id)) = self.wake_heap.pop_first()
                && self.wake_by_torrent.get(&id).copied() == Some(ts)
            {
                self.wake_by_torrent.remove(&id);
                due_ids.push(id);
            }
        }
        if due_ids.is_empty() {
            return;
        }

        let policy = self.env.transport.policy().clone();
        let client_opt = self.env.tracker_client.clone();
        let backend: Option<&dyn TrackerBackend> =
            client_opt.as_deref().map(|c| c as &dyn TrackerBackend);

        let mut any_active_peers = false;
        let mut all_effects = Vec::with_capacity(due_ids.len());
        let debug_on = self.debug_enabled();
        for &id in &due_ids {
            if let Some(swarm) = self.torrents.get_mut(&id) {
                if !swarm.active_peers.is_empty() || swarm.has_active_rate_trackers() {
                    any_active_peers = true;
                }
                let eff = swarm.on_tick(now_ms, &policy, backend, client_opt.as_deref());
                if debug_on {
                    let timed_out = swarm.take_last_tick_timed_out_requests();
                    if timed_out > 0 {
                        emit_debug_gated(
                            self.env.debug_log.as_ref(),
                            &self.env.debug_log_enabled,
                            || {
                                format!(
                                    "peer requests timed_out id={} count={timed_out} (pipeline backed off)",
                                    id.0
                                )
                            },
                        );
                    }
                    if !swarm.paused
                        && !swarm.queue_paused
                        && (!swarm.active_peers.is_empty()
                            || swarm.left_bytes > 0
                            || !swarm.metadata_known)
                    {
                        let due = self
                            .last_debug_telemetry_ms
                            .get(&id)
                            .is_none_or(|&prev| now_ms.saturating_sub(prev) >= 5_000);
                        if due {
                            self.last_debug_telemetry_ms.insert(id, now_ms);
                            emit_debug_gated(
                                self.env.debug_log.as_ref(),
                                &self.env.debug_log_enabled,
                                || swarm.debug_transfer_summary(now_ms),
                            );
                        }
                    }
                }
                if !eff.is_empty() {
                    all_effects.push((id, eff));
                }
            }
        }
        if !all_effects.is_empty() || any_active_peers {
            self.bump_change_seq();
        }
        for (id, eff) in all_effects {
            self.execute_effects(id, eff);
        }
        for id in due_ids {
            self.refresh_torrent_wake(id);
        }
    }

    async fn handle_cmd(&mut self, cmd: ShardCmd) {
        let now_ms = self.env.clock.now_ms();
        let mutating = !matches!(
            cmd,
            ShardCmd::GetSnapshot { .. }
                | ShardCmd::ListSnapshots { .. }
                | ShardCmd::CollectQueueSnapshots { .. }
                | ShardCmd::CollectFileOwnership { .. }
                | ShardCmd::CheckPickerInvariant { .. }
                | ShardCmd::GetStreamInfo { .. }
                | ShardCmd::GetTrackers { .. }
                | ShardCmd::CollectAllTrackers { .. }
                | ShardCmd::ApplyTrackerBatchOp { dry_run: true, .. }
                | ShardCmd::HasPiece { .. }
                | ShardCmd::Shutdown { .. }
        );
        if mutating {
            self.bump_change_seq();
        }
        match cmd {
            ShardCmd::AddMetainfo {
                id,
                generation,
                save_path,
                metainfo,
                resume,
                initial_peers,
                config_override,
                initial_paused,
                reply,
            } => {
                let mut cfg = config_override
                    .map(|b| *b)
                    .unwrap_or_else(|| self.env.default_config.clone());
                if initial_paused {
                    cfg.initial_paused = true;
                }
                cfg.defer_bep9_parse = true;
                if !metainfo.is_private {
                    cfg.tracker_key_secret = Some(self.public_tracker_key_secret);
                }
                if let Some(prev) = self.pending_disk_teardowns.remove(&id) {
                    let _ = prev.await;
                }
                let tiers_count = metainfo.tracker_tiers.len();
                let tracker_url_count = metainfo.tracker_tiers.iter().map(Vec::len).sum::<usize>();
                let local_peer_id =
                    match bt_net::try_generate_peer_id_os(&cfg.privacy, metainfo.is_private) {
                        Ok(bytes) => PeerId(bytes),
                        Err(err) => {
                            self.emit_debug(|| {
                                format!("torrent add failed id={} kind=metainfo (csprng)", id.0)
                            });
                            if let Some(r) = reply {
                                let _ = r.send(Err(CoreError::Net(err)));
                            }
                            return;
                        }
                    };
                let res = {
                    let bl = self.env.blocklist.read();
                    TorrentSwarm::from_metainfo(
                        SwarmIdentity {
                            id,
                            generation,
                            local_peer_id,
                            save_path,
                        },
                        *metainfo,
                        resume.as_deref(),
                        initial_peers,
                        cfg,
                        &bl,
                        now_ms,
                    )
                };
                match res {
                    Ok((swarm, effects)) => {
                        if swarm.is_private {
                            self.register_private_lockdown(&swarm.info_hashes);
                        }
                        let is_private_torrent = swarm.is_private;
                        self.emit_debug(|| {
                            format!(
                                "torrent added id={} kind=metainfo private={is_private_torrent} tiers={tiers_count} tracker_urls={tracker_url_count}",
                                id.0,
                            )
                        });
                        self.torrents.insert(id, swarm);
                        self.execute_effects(id, effects);
                        self.persist_raw_info_and_shed(id);
                        self.refresh_torrent_wake(id);
                        if let Some(r) = reply {
                            let _ = r.send(Ok(()));
                        }
                    }
                    Err(e) => {
                        self.emit_debug(|| format!("torrent add failed id={} kind=metainfo", id.0));
                        if let Some(r) = reply {
                            let _ = r.send(Err(e));
                        }
                    }
                }
            }
            ShardCmd::AddMagnet {
                id,
                generation,
                save_path,
                magnet,
                config_override,
                initial_paused,
                reply,
            } => {
                let mut cfg = config_override
                    .map(|b| *b)
                    .unwrap_or_else(|| self.env.default_config.clone());
                if initial_paused {
                    cfg.initial_paused = true;
                }
                cfg.defer_bep9_parse = true;
                cfg.tracker_key_secret = Some(self.public_tracker_key_secret);
                if let Some(prev) = self.pending_disk_teardowns.remove(&id) {
                    let _ = prev.await;
                }
                let tracker_cnt = magnet.tracker_tiers.len();
                let local_peer_id = match bt_net::try_generate_peer_id_os(&cfg.privacy, false) {
                    Ok(bytes) => PeerId(bytes),
                    Err(err) => {
                        self.emit_debug(|| {
                            format!("torrent add failed id={} kind=magnet (csprng)", id.0)
                        });
                        if let Some(r) = reply {
                            let _ = r.send(Err(CoreError::Net(err)));
                        }
                        return;
                    }
                };
                let (swarm, effects) = {
                    let bl = self.env.blocklist.read();
                    TorrentSwarm::from_magnet(
                        SwarmIdentity {
                            id,
                            generation,
                            local_peer_id,
                            save_path,
                        },
                        *magnet,
                        cfg,
                        &bl,
                        now_ms,
                    )
                };
                self.emit_debug(|| {
                    format!(
                        "torrent added id={} kind=magnet trackers={tracker_cnt}",
                        id.0
                    )
                });
                self.torrents.insert(id, swarm);
                self.execute_effects(id, effects);
                self.persist_extras_for(id);
                self.refresh_torrent_wake(id);
                if let Some(r) = reply {
                    let _ = r.send(Ok(()));
                }
            }
            ShardCmd::RemoveTorrent {
                id,
                expected_generation,
                delete_files,
                reply,
            } => {
                let matches = self
                    .torrents
                    .get(&id)
                    .is_some_and(|s| expected_generation.is_none_or(|g| s.generation == g));
                let removed_hashes = self
                    .torrents
                    .get(&id)
                    .filter(|_| matches)
                    .map(|s| s.info_hashes);
                let res = if let Some(info_hashes) = removed_hashes {
                    self.teardown_torrent(id, delete_files);
                    self.delete_persisted_torrent_state(id, &info_hashes);
                    Ok(())
                } else {
                    Err(CoreError::UnknownTorrent(id))
                };
                if let Some(r) = reply {
                    let _ = r.send(res);
                }
            }
            ShardCmd::PauseTorrent { id, reply } => {
                let res = if let Some(swarm) = self.torrents.get_mut(&id) {
                    let (effects, stop_jobs) = swarm.pause(self.env.tracker_client.as_deref());
                    let generation = swarm.generation;
                    self.execute_effects(id, effects);
                    self.sync_inbound_accept(id, true);
                    self.flush_dirty_resume_for(id);
                    if !stop_jobs.is_empty() {
                        self.spawn_tracker_jobs(id, generation, stop_jobs);
                    }
                    self.refresh_torrent_wake(id);
                    Ok(())
                } else {
                    Err(CoreError::UnknownTorrent(id))
                };
                if let Some(r) = reply {
                    let _ = r.send(res);
                }
            }
            ShardCmd::ResumeTorrent { id, reply } => {
                let res = if let Some(swarm) = self.torrents.get_mut(&id) {
                    if swarm.awaiting_file_selection {
                        Err(CoreError::Metainfo(
                            bt_metainfo::MetainfoError::InvalidV2Layout(
                                "torrent is awaiting file selection; choose files first".to_owned(),
                            ),
                        ))
                    } else {
                        let effects = swarm.resume(self.env.tracker_client.as_deref(), now_ms);
                        self.execute_effects(id, effects);
                        self.sync_inbound_accept(id, false);
                        self.refresh_torrent_wake(id);
                        Ok(())
                    }
                } else {
                    Err(CoreError::UnknownTorrent(id))
                };
                if let Some(r) = reply {
                    let _ = r.send(res);
                }
            }
            ShardCmd::RecheckTorrent { id, reply } => {
                let res = if let Some(swarm) = self.torrents.get_mut(&id) {
                    let effects = swarm.recheck();
                    self.execute_effects(id, effects);
                    self.flush_dirty_resume_for(id);
                    self.refresh_torrent_wake(id);
                    Ok(())
                } else {
                    Err(CoreError::UnknownTorrent(id))
                };
                let _ = reply.send(res);
            }
            ShardCmd::SetSequential {
                id,
                sequential,
                reply,
            } => {
                let res = if let Some(swarm) = self.torrents.get_mut(&id) {
                    swarm.set_sequential(sequential);
                    Ok(())
                } else {
                    Err(CoreError::UnknownTorrent(id))
                };
                let _ = reply.send(res);
            }
            ShardCmd::MoveStorage {
                id,
                new_save_path,
                reply,
            } => {
                let sanitized = match bt_state::sanitize_resume_save_path(&new_save_path) {
                    Ok(s) => s,
                    Err(err) => {
                        let _ = reply.send(Err(CoreError::State(err)));
                        return;
                    }
                };
                let Some(swarm) = self.torrents.get_mut(&id) else {
                    let _ = reply.send(Err(CoreError::UnknownTorrent(id)));
                    return;
                };
                if swarm.save_path == sanitized {
                    let _ = reply.send(Ok(()));
                    return;
                }
                if !swarm.disk_registered {
                    swarm.save_path = sanitized;
                    let _ = reply.send(Ok(()));
                    return;
                }
                if swarm.promotion_in_flight {
                    let _ = reply.send(Err(CoreError::Disk(DiskError::Io {
                        kind: std::io::ErrorKind::WouldBlock,
                        message: "storage move already in progress".to_owned(),
                    })));
                    return;
                }
                swarm.promotion_in_flight = true;
                let restamp_motw = swarm.status_snapshot().is_finished;
                let rel_paths = swarm.stream_info().map_or_else(Vec::new, |info| {
                    info.files
                        .into_iter()
                        .filter(|f| !f.is_pad)
                        .map(|f| f.rel_path)
                        .collect()
                });
                let generation = swarm.generation;
                self.spawn_move_and_restamp_motw(
                    id,
                    generation,
                    sanitized,
                    rel_paths,
                    restamp_motw,
                    Some(reply),
                );
            }
            ShardCmd::MoveStorageCompleted {
                id,
                generation,
                new_save_path,
                result,
                reply,
            } => {
                if let Some(swarm) = self.torrents.get_mut(&id)
                    && swarm.generation == generation
                {
                    swarm.promotion_in_flight = false;
                    match &result {
                        Ok(()) => {
                            swarm.save_path = new_save_path.clone();
                            if let Some(ref mut built) = swarm.built_layout {
                                built.storage.save_path = new_save_path.clone();
                            }
                            if swarm
                                .final_save_path
                                .as_deref()
                                .is_some_and(|dest| dest == swarm.save_path)
                            {
                                swarm.final_save_path = None;
                            }
                            let rec = swarm.build_resume_record();
                            self.execute_effects(id, vec![SwarmEffect::PersistResume(rec)]);
                            self.flush_dirty_resume_for(id);
                        }
                        Err(err) => {
                            // A failed staging -> library promotion keeps the pending
                            // destination (retryable) and is surfaced instead of looking clean.
                            if swarm.final_save_path.as_deref() == Some(new_save_path.as_str()) {
                                swarm.quarantine_reason = Some(format!(
                                    "Staging promotion to the final folder failed ({err}); \
                                     files remain in staging. Release again to retry."
                                ));
                                self.emit_debug(|| {
                                    format!("event staging_promotion_failed id={}", id.0)
                                });
                            }
                            self.persist_extras_for(id);
                        }
                    }
                    self.bump_change_seq();
                }
                if let Some(tx) = reply {
                    let _ = tx.send(result);
                }
            }
            ShardCmd::RebindSavePath {
                id,
                new_save_path,
                reply,
            } => {
                let res = self.rebind_torrent_save_path_sync(id, &new_save_path);
                let _ = reply.send(res);
            }
            ShardCmd::SetSelectedFiles {
                id,
                selected_indices,
                resume,
                reply,
            } => {
                let Some(swarm) = self.torrents.get(&id) else {
                    let _ = reply.send(Err(CoreError::UnknownTorrent(id)));
                    return;
                };
                let priorities = match swarm.plan_selected_file_priorities(&selected_indices) {
                    Ok(p) => p,
                    Err(err) => {
                        let _ = reply.send(Err(err));
                        return;
                    }
                };
                let generation = swarm.generation;
                if !swarm.disk_registered {
                    self.apply_selected_files(id, generation, &selected_indices, resume, reply);
                    return;
                }
                // The disk engine holds its own copy of the layout. Push the new priorities to
                // it *before* the picker may request anything, so boundary-piece bytes of
                // deselected files land in the `.parts` store instead of real files.
                let disk = Arc::clone(&self.env.disk);
                let shard_tx = self.cmd_tx.clone();
                tokio::spawn(async move {
                    let result = disk
                        .set_torrent_file_priorities(id, priorities)
                        .await
                        .map_err(CoreError::Disk);
                    let _ = shard_tx
                        .send(ShardCmd::SelectedFilesDiskSynced {
                            id,
                            generation,
                            selected_indices,
                            resume,
                            result,
                            reply,
                        })
                        .await;
                });
            }
            ShardCmd::SelectedFilesDiskSynced {
                id,
                generation,
                selected_indices,
                resume,
                result,
                reply,
            } => match result {
                Ok(()) => {
                    self.apply_selected_files(id, generation, &selected_indices, resume, reply);
                    self.flush_dirty_resume_for(id);
                    self.persist_extras_for(id);
                    self.refresh_torrent_wake(id);
                    let disk = Arc::clone(&self.env.disk);
                    tokio::spawn(async move {
                        let _ = disk.ensure_empty_torrent_files(id).await;
                    });
                }
                Err(err) => {
                    let _ = reply.send(Err(err));
                }
            },
            ShardCmd::PostCompletionVerifyFinished {
                id,
                generation,
                verify_seq,
                warnings,
            } => {
                let Some(swarm) = self.torrents.get_mut(&id) else {
                    return;
                };
                if swarm.generation != generation || swarm.post_completion_verify_seq != verify_seq
                {
                    return;
                }
                if !warnings.is_empty() {
                    let warn_count = warnings.len();
                    swarm.quarantine_reason = Some(warnings.join("; "));
                    self.emit_debug(|| {
                        format!("event quarantine_flagged id={} warnings={warn_count}", id.0)
                    });
                    self.persist_extras_for(id);
                    self.bump_change_seq();
                    return;
                }
                swarm.quarantine_reason = None;
                let promo_in_flight = swarm.promotion_in_flight;
                self.persist_extras_for(id);
                if !promo_in_flight {
                    self.start_pending_promotion(id, None);
                }
            }
            ShardCmd::ReleaseQuarantine { id, reply } => {
                let Some(swarm) = self.torrents.get_mut(&id) else {
                    let _ = reply.send(Err(CoreError::UnknownTorrent(id)));
                    return;
                };
                if swarm.promotion_in_flight {
                    let _ = reply.send(Err(CoreError::Disk(DiskError::Io {
                        kind: std::io::ErrorKind::WouldBlock,
                        message: "storage promotion already in progress".to_owned(),
                    })));
                    return;
                }
                swarm.quarantine_reason = None;
                self.persist_extras_for(id);
                self.start_pending_promotion(id, Some(reply));
            }
            ShardCmd::GetStreamInfo { id, reply } => {
                let info = self.torrents.get(&id).and_then(TorrentSwarm::stream_info);
                let _ = reply.send(info);
            }
            ShardCmd::GetTrackers { id, reply } => {
                let trackers = self.torrents.get(&id).map(TorrentSwarm::tracker_snapshots);
                let _ = reply.send(trackers);
            }
            ShardCmd::CollectAllTrackers { reply } => {
                let trackers = self
                    .torrents
                    .iter()
                    .map(|(&id, swarm)| (id, swarm.tracker_snapshots()))
                    .collect();
                let _ = reply.send(trackers);
            }
            ShardCmd::ApplyTrackerBatchOp {
                id,
                op,
                dry_run,
                reply,
            } => {
                let Some(swarm) = self.torrents.get_mut(&id) else {
                    let _ = reply.send(Err(CoreError::UnknownTorrent(id)));
                    return;
                };
                let before = swarm.raw_tracker_tiers();
                let masked_before = redact_tracker_tiers(&before);
                let name = swarm.name.clone();
                match apply_batch_op_to_tiers(&before, &op) {
                    Ok(Some(after)) => {
                        let masked_after = redact_tracker_tiers(&after);
                        let preview = TrackerBatchChangePreview {
                            torrent_id: id.0,
                            name,
                            masked_before,
                            masked_after,
                            changed: true,
                        };
                        if !dry_run {
                            let effects = swarm.replace_tracker_tiers(after, now_ms);
                            self.execute_effects(id, effects);
                            self.persist_raw_info_and_shed(id);
                            self.refresh_torrent_wake(id);
                            let (prev, done_tx) = self.chain_state_op(id);
                            tokio::spawn(async move {
                                Self::wait_state_op(prev).await;
                                let _ = done_tx.send(true);
                                let _ = reply.send(Ok(preview));
                            });
                        } else {
                            let _ = reply.send(Ok(preview));
                        }
                    }
                    Ok(None) => {
                        let _ = reply.send(Ok(TrackerBatchChangePreview {
                            torrent_id: id.0,
                            name,
                            masked_after: masked_before.clone(),
                            masked_before,
                            changed: false,
                        }));
                    }
                    Err(err) => {
                        let _ = reply.send(Err(CoreError::TrackerOps(err)));
                    }
                }
            }
            ShardCmd::SetShareLimit { id, policy, reply } => {
                let res = if let Some(swarm) = self.torrents.get_mut(&id) {
                    swarm.share_limit = policy;
                    Ok(())
                } else {
                    Err(CoreError::UnknownTorrent(id))
                };
                let _ = reply.send(res);
            }
            ShardCmd::HasPiece { id, piece, reply } => {
                let res = self
                    .torrents
                    .get(&id)
                    .map(|s| s.has_piece(piece))
                    .ok_or(CoreError::UnknownTorrent(id));
                let _ = reply.send(res);
            }
            ShardCmd::SetPieceDeadline {
                id,
                piece,
                deadline_ms,
                reply,
            } => {
                let res = match self.torrents.get_mut(&id) {
                    Some(swarm) => swarm.set_piece_deadline(piece, deadline_ms),
                    None => Err(CoreError::UnknownTorrent(id)),
                };
                let _ = reply.send(res);
            }
            ShardCmd::SeekStreamWindow {
                id,
                keep_start,
                keep_end_excl,
                new_deadlines,
                reply,
            } => {
                let res = match self.torrents.get_mut(&id) {
                    Some(swarm) => {
                        let effects =
                            swarm.seek_stream_window(keep_start, keep_end_excl, &new_deadlines);
                        self.execute_effects(id, effects);
                        Ok(())
                    }
                    None => Err(CoreError::UnknownTorrent(id)),
                };
                let _ = reply.send(res);
            }
            ShardCmd::AddDiscoveredPeers {
                id,
                expected_generation,
                addrs,
                source,
            } => {
                if let Some(swarm) = self.torrents.get_mut(&id)
                    && expected_generation.is_none_or(|g| swarm.generation == g)
                {
                    let effects = {
                        let bl = self.env.blocklist.read();
                        swarm.add_discovered_peers(addrs, source, &bl, now_ms)
                    };
                    self.execute_effects(id, effects);
                    self.refresh_torrent_wake(id);
                }
            }
            ShardCmd::AttachInboundPeer {
                id,
                generation,
                inbound_public_epoch,
                addr,
                transport,
                encrypted,
                stream,
                mut driver,
                trailing_events,
                initial_bitfield,
                permit,
            } => {
                let Some(swarm) = self.torrents.get_mut(&id) else {
                    tokio::spawn(async move {
                        let mut stream = stream;
                        stream.abort_local().await;
                    });
                    return;
                };
                let stale_epoch =
                    !swarm.is_private && inbound_public_epoch != self.current_public_epoch;
                if swarm.generation != generation || swarm.blocks_inbound() || stale_epoch {
                    tokio::spawn(async move {
                        let mut stream = stream;
                        stream.abort_local().await;
                    });
                    return;
                }
                let norm_ip = bt_wire::normalize_ip(addr.ip());
                if self.env.blocklist.read().is_blocked(norm_ip)
                    || swarm.peer_table.is_ip_banned(norm_ip)
                {
                    tokio::spawn(async move {
                        let mut stream = stream;
                        stream.abort_local().await;
                    });
                    return;
                }
                let local_hs = swarm.local_handshake();
                let (num_pieces, piece_length, total_length) =
                    swarm.picker.as_ref().map_or((0, 16_384, 0), |pk| {
                        (pk.num_pieces(), pk.piece_length(), pk.total_size())
                    });
                if driver
                    .bind_inbound_torrent(
                        local_hs,
                        num_pieces,
                        piece_length,
                        total_length,
                        swarm.is_private,
                        swarm.metadata_known,
                    )
                    .is_err()
                {
                    return;
                }
                let Some(peer_key) = ({
                    let bl = self.env.blocklist.read();
                    swarm
                        .peer_table
                        .insert_or_get(addr, PeerSource::Incoming, &bl)
                }) else {
                    return;
                };
                let (tx, tx_rx) = mpsc::channel(PEER_TX_CHANNEL_CAP);
                let mut effects =
                    swarm.on_peer_connected(peer_key, addr, transport, encrypted, tx, now_ms);
                let remote_hs_opt = driver.remote_handshake().copied();
                if let Some(hs) = remote_hs_opt {
                    let policy = self.env.transport.policy().clone();
                    let bl = self.env.blocklist.read();
                    for ev in &trailing_events {
                        if let PeerWireEvent::ExtendedHandshake(ext) = ev
                            && let Some(yourip) = ext.yourip
                        {
                            self.env.passive_external_ip.lock().record_peer_vote(
                                addr.ip(),
                                yourip,
                                now_ms,
                            );
                        }
                    }
                    let mut all_ev = vec![PeerWireEvent::HandshakeCompleted(hs)];
                    all_ev.extend(trailing_events);
                    effects.extend(swarm.on_peer_events(peer_key, all_ev, &policy, &bl, now_ms));
                }
                if let Some(bf) = initial_bitfield {
                    effects.extend(swarm.sync_peer_bitfield(peer_key, bf, now_ms));
                } else if swarm.metadata_known && driver.peer_bitfield().have_count() > 0 {
                    effects.extend(swarm.sync_peer_bitfield(
                        peer_key,
                        driver.peer_bitfield().clone(),
                        now_ms,
                    ));
                }
                self.execute_effects(id, effects);

                let inbound_tx = self.inbound_tx.clone();
                let clock = Arc::clone(&self.env.clock);
                let disk = Arc::clone(&self.env.disk);
                let peer_limiter = self.env.rate_limiter.for_peer(id, peer_key);
                tokio::spawn(run_bound_peer_loop_with_services(
                    BoundPeerContext {
                        torrent: id,
                        generation,
                        peer_key,
                        addr,
                        transport_kind: transport,
                    },
                    stream,
                    *driver,
                    tx_rx,
                    inbound_tx,
                    clock,
                    permit,
                    Some(disk),
                    Some(peer_limiter),
                ));
            }
            ShardCmd::PeerDialConnected {
                id,
                generation,
                public_epoch,
                peer_key,
                addr,
                transport,
                encrypted,
                mse_attempted,
                tx,
                approval,
            } => {
                let Some(swarm) = self.torrents.get_mut(&id) else {
                    let _ = approval.send(false);
                    return;
                };
                let stale_epoch = !swarm.is_private && public_epoch != self.current_public_epoch;
                if swarm.generation != generation
                    || swarm.blocks_inbound()
                    || swarm.peer_table.get(peer_key).is_none()
                    || stale_epoch
                {
                    let _ = approval.send(false);
                    return;
                }
                let _ = approval.send(true);
                if swarm.metadata_known {
                    let (num_pieces, piece_length, total_length) =
                        swarm.picker.as_ref().map_or((0, 16_384, 0), |pk| {
                            (pk.num_pieces(), pk.piece_length(), pk.total_size())
                        });
                    send_peer_cmd_critical(
                        &tx,
                        PeerTxCmd::UpdateMetadata {
                            num_pieces,
                            piece_length,
                            total_length,
                            is_private: swarm.is_private,
                        },
                    );
                }
                emit_debug_gated(
                    self.env.debug_log.as_ref(),
                    &self.env.debug_log_enabled,
                    || {
                        format!(
                            "peer connected id={} peer_key={} addr={addr} transport={transport:?} encrypted={encrypted}",
                            id.0, peer_key.0
                        )
                    },
                );
                let effects =
                    swarm.on_peer_connected(peer_key, addr, transport, encrypted, tx, now_ms);
                swarm.mark_peer_mse_attempted(peer_key, mse_attempted);
                self.execute_effects(id, effects);
                self.refresh_torrent_wake(id);
            }
            ShardCmd::PeerDialFailed {
                id,
                generation,
                peer_key,
            } => {
                if let Some(swarm) = self.torrents.get_mut(&id)
                    && swarm.generation == generation
                {
                    swarm.on_peer_disconnected(peer_key, true);
                    let effects = swarm.service_hash_recovery(now_ms);
                    self.execute_effects(id, effects);
                    self.refresh_torrent_wake(id);
                }
            }
            ShardCmd::BlockWriteFinished {
                id,
                generation,
                piece,
                block,
                peer_key,
                ok,
            } => {
                if !ok {
                    self.emit_debug(|| {
                        format!("disk write failed id={} piece={piece} block={block}", id.0)
                    });
                }
                if let Some(swarm) = self.torrents.get_mut(&id)
                    && swarm.generation == generation
                {
                    let effects = swarm.on_block_write_finished(piece, block, peer_key, ok, now_ms);
                    self.execute_effects(id, effects);
                    self.refresh_torrent_wake(id);
                }
            }
            ShardCmd::PieceVerified {
                id,
                generation,
                piece,
                result,
            } => {
                match &result {
                    Ok(VerifyResult::V1Failed(_)) => {
                        self.emit_debug(|| {
                            format!("piece verify failed id={} piece={piece} kind=v1", id.0)
                        });
                    }
                    Ok(VerifyResult::V2BlockFailed { bad_blocks, .. }) => {
                        let bad_count = bad_blocks.len();
                        self.emit_debug(|| {
                            format!(
                                "piece verify failed id={} piece={piece} kind=v2 bad_blocks={bad_count}",
                                id.0,
                            )
                        });
                    }
                    Ok(VerifyResult::MissingExpectedHash(_)) => {
                        self.emit_debug(|| {
                            format!(
                                "piece verify deferred missing expected hash id={} piece={piece}",
                                id.0
                            )
                        });
                    }
                    Ok(VerifyResult::HybridHashConflict(_)) => {
                        self.emit_debug(|| {
                            format!(
                                "hybrid split-view hash conflict id={} piece={piece}; quarantining torrent",
                                id.0
                            )
                        });
                    }
                    Err(_) => {
                        self.emit_debug(|| format!("piece verify error id={} piece={piece}", id.0));
                    }
                    Ok(VerifyResult::V1Passed(_) | VerifyResult::V2Passed(_)) => {}
                }
                let is_conflict = matches!(result, Ok(VerifyResult::HybridHashConflict(_)));
                let is_passed = matches!(
                    result,
                    Ok(VerifyResult::V1Passed(_) | VerifyResult::V2Passed(_))
                );
                let debug_on = self.debug_enabled();
                if let Some(swarm) = self.torrents.get_mut(&id)
                    && swarm.generation == generation
                {
                    let effects = swarm.on_piece_verified(piece, result, now_ms);
                    if is_passed && debug_on {
                        let snap = swarm.status_snapshot();
                        emit_debug_gated(
                            self.env.debug_log.as_ref(),
                            &self.env.debug_log_enabled,
                            || {
                                format!(
                                    "piece verified id={} piece={piece} have={}/{} left={}B",
                                    id.0, snap.num_have, snap.num_pieces, snap.left_bytes
                                )
                            },
                        );
                    }
                    self.execute_effects(id, effects);
                    if is_conflict {
                        self.flush_dirty_resume_for(id);
                        self.persist_extras_for(id);
                    }
                    self.refresh_torrent_wake(id);
                }
            }
            ShardCmd::V2BlocksIsolated {
                id,
                generation,
                piece,
                bad_blocks,
            } => {
                if let Some(swarm) = self.torrents.get_mut(&id)
                    && swarm.generation == generation
                {
                    let effects = swarm.on_v2_blocks_isolated(piece, bad_blocks, now_ms);
                    self.execute_effects(id, effects);
                    self.refresh_torrent_wake(id);
                }
            }
            ShardCmd::Bep9MetadataParsed {
                id,
                generation,
                peer_key,
                result,
            } => {
                if let Some(swarm) = self.torrents.get_mut(&id)
                    && swarm.generation == generation
                {
                    let policy = self.env.transport.policy().clone();
                    let was_known = swarm.metadata_known;
                    let effects = swarm.on_bep9_metadata_parsed(peer_key, result, &policy, now_ms);
                    if !was_known && swarm.metadata_known {
                        self.persist_raw_info_and_shed(id);
                    }
                    self.execute_effects(id, effects);
                    self.refresh_torrent_wake(id);
                }
            }
            ShardCmd::UploadCompleted {
                id,
                generation,
                peer_key,
                bytes,
                requested,
            } => {
                if let Some(swarm) = self.torrents.get_mut(&id)
                    && swarm.generation == generation
                {
                    swarm.on_upload_completed(peer_key, bytes, now_ms);
                    // The peer task credits exactly the payload it writes; if the read came back
                    // shorter than the reservation, return the difference now.
                    let shortfall = u64::from(requested).saturating_sub(bytes);
                    if shortfall > 0 {
                        let effects = swarm.on_peer_upload_flushed(peer_key, shortfall);
                        self.execute_effects(id, effects);
                    }
                }
                self.retry_deferred_upload_reads();
            }
            ShardCmd::UploadReadAborted {
                id,
                generation,
                peer_key,
                length,
            } => {
                if let Some(swarm) = self.torrents.get_mut(&id)
                    && swarm.generation == generation
                {
                    let effects = swarm.on_upload_read_aborted(peer_key, length);
                    self.execute_effects(id, effects);
                }
                self.retry_deferred_upload_reads();
            }
            ShardCmd::TrackerAnnounceResult {
                id,
                generation,
                public_epoch,
                job,
                result,
            } => {
                if let Some(swarm) = self.torrents.get_mut(&id)
                    && swarm.generation == generation
                    && (swarm.is_private || public_epoch == self.current_public_epoch)
                {
                    match &result {
                        Ok(resp) => {
                            if let Some(ext_ip) = resp.external_ip {
                                self.env
                                    .passive_external_ip
                                    .lock()
                                    .record_tracker_vote(&job.url, ext_ip, now_ms);
                            }
                            let peer_count = resp.peers.len();
                            let interval = resp.interval_secs;
                            emit_debug_gated(
                                self.env.debug_log.as_ref(),
                                &self.env.debug_log_enabled,
                                || {
                                    let redacted_url =
                                        bt_metainfo::redact_tracker_url_passkey(&job.url);
                                    format!(
                                        "tracker announce ok id={} url={redacted_url} peers={peer_count} interval={interval}s",
                                        id.0,
                                    )
                                },
                            );
                        }
                        Err(err) => {
                            emit_debug_gated(
                                self.env.debug_log.as_ref(),
                                &self.env.debug_log_enabled,
                                || {
                                    let redacted_url =
                                        bt_metainfo::redact_tracker_url_passkey(&job.url);
                                    format!(
                                        "tracker announce err id={} url={redacted_url} err={err}",
                                        id.0,
                                    )
                                },
                            );
                        }
                    }
                    let effects = {
                        let bl = self.env.blocklist.read();
                        swarm.on_tracker_result(&job, result, &bl, now_ms)
                    };
                    self.execute_effects(id, effects);
                    self.refresh_torrent_wake(id);
                }
            }
            ShardCmd::FetchWebSeedPiece {
                id,
                url,
                piece,
                reply,
            } => {
                let meta_info = self.torrents.get(&id).and_then(|s| {
                    if s.metadata_known {
                        Some((
                            s.generation,
                            s.is_private,
                            s.metainfo.clone(),
                            s.web_seeds_from_magnet(),
                            s.is_listed_web_seed(&url),
                        ))
                    } else {
                        None
                    }
                });
                let Some((generation, is_private, cached_meta, from_magnet, url_listed)) =
                    meta_info
                else {
                    let _ = reply.send(Err(CoreError::UnknownTorrent(id)));
                    return;
                };
                // Web-seed bytes are download traffic: they draw from the same Global -> Torrent
                // buckets as peer payload.
                let dl_limiter = self.env.rate_limiter.for_torrent(id);
                let ws = self.env.webseed_client.clone();
                let disk = Arc::clone(&self.env.disk);
                let st = Arc::clone(&self.env.state);
                let pending_write = self.in_flight_info_writes.get(&id).cloned();
                let parser_backend = Arc::clone(&self.env.parser_backend);
                let shard_tx = self.cmd_tx.clone();
                let block_size = self.env.default_config.picker_config.block_size.max(1);
                let dispatch_epoch = self.current_public_epoch;
                let mut epoch_rx = self.env.active_public_epoch_rx.clone();
                tokio::spawn(async move {
                    let work = async {
                        let metainfo = match cached_meta {
                            Some(m) => m,
                            None => {
                                if let Some(mut rx) = pending_write
                                    && !*rx.borrow()
                                {
                                    let _ = rx.wait_for(|&done| done).await;
                                }
                                let raw = load_raw_info_bytes(&*st, id)
                                    .await
                                    .ok_or(CoreError::UnknownTorrent(id))?;
                                let expected_v1 = None;
                                let expected_v2 = None;
                                tokio::task::spawn_blocking(move || {
                                    parser_backend.parse_bep9_metadata(
                                        &raw,
                                        expected_v1,
                                        expected_v2,
                                    )
                                })
                                .await
                                .map_err(|_| CoreError::UnknownTorrent(id))??
                            }
                        };
                        // Only the torrent's own web seeds may be fetched on its behalf; an
                        // arbitrary caller-supplied URL would turn this into a generic fetcher.
                        if !url_listed {
                            return Err(CoreError::Net(bt_net::NetError::PolicyRejected(
                                "url is not one of this torrent's web seeds".to_owned(),
                            )));
                        }
                        let piece_bytes = ws
                            .fetch_piece_rate_limited(
                                &url,
                                &metainfo,
                                piece,
                                from_magnet,
                                &dl_limiter,
                            )
                            .await?;
                        let mut block_offset = 0_usize;
                        let mut b_idx = 0_u32;
                        while block_offset < piece_bytes.len() {
                            let end = block_offset
                                .saturating_add(usize::try_from(block_size).unwrap_or(BLOCK_SIZE))
                                .min(piece_bytes.len());
                            let slice = piece_bytes.get(block_offset..end).unwrap_or(&[]);
                            let mut blk = disk.allocate_write_slab().await?;
                            if let Some(dst) = blk.as_mut_slice().get_mut(..slice.len()) {
                                dst.copy_from_slice(slice);
                            }
                            disk.write_block(
                                bt_disk::BlockRef {
                                    torrent: id,
                                    piece,
                                    offset: u32::try_from(block_offset).unwrap_or(0),
                                    len: u32::try_from(slice.len()).unwrap_or(0),
                                },
                                Arc::new(blk),
                            )
                            .await?;
                            block_offset = end;
                            b_idx = b_idx.saturating_add(1);
                        }
                        let verify_res = disk.verify_piece(id, piece).await?;
                        let _ = b_idx;
                        let _ = shard_tx
                            .send(ShardCmd::PieceVerified {
                                id,
                                generation,
                                piece,
                                result: Ok(verify_res),
                            })
                            .await;
                        Ok(())
                    };
                    let res = if is_private {
                        work.await
                    } else if *epoch_rx.borrow_and_update() != dispatch_epoch {
                        Err(CoreError::Net(NetError::ConnectionReset))
                    } else {
                        tokio::select! {
                            biased;
                            _ = epoch_rx.wait_for(|&ep| ep != dispatch_epoch) => {
                                Err(CoreError::Net(NetError::ConnectionReset))
                            }
                            r = work => r,
                        }
                    };
                    let _ = reply.send(res);
                });
            }
            ShardCmd::GetSnapshot { id, reply } => {
                let snap = self.torrents.get(&id).map(TorrentSwarm::status_snapshot);
                let _ = reply.send(snap);
            }
            ShardCmd::ListSnapshots { reply } => {
                let snaps = self
                    .torrents
                    .values()
                    .map(TorrentSwarm::status_snapshot)
                    .collect();
                let _ = reply.send(snaps);
            }
            ShardCmd::CollectQueueSnapshots { reply } => {
                let snaps = self
                    .torrents
                    .values()
                    .map(|s| swarm_to_queue_snapshot(s, now_ms))
                    .collect();
                let _ = reply.send(snaps);
            }
            ShardCmd::ApplyQueueSchedule {
                active_downloads,
                active_seeds,
                active_checking,
                slow_inactive,
                reply,
            } => {
                let ids: Vec<TorrentId> = self.torrents.keys().copied().collect();
                for id in ids {
                    let (effects, changed) = if let Some(swarm) = self.torrents.get_mut(&id) {
                        if swarm.paused {
                            swarm.queue_paused = false;
                            (Vec::new(), false)
                        } else {
                            let snap = swarm_to_queue_snapshot(swarm, now_ms);
                            let should_be_active = match snap.kind {
                                crate::queue::TorrentQueueKind::Paused => false,
                                crate::queue::TorrentQueueKind::Checking => {
                                    active_checking.contains(&id)
                                }
                                crate::queue::TorrentQueueKind::Downloading => {
                                    active_downloads.contains(&id) || slow_inactive.contains(&id)
                                }
                                crate::queue::TorrentQueueKind::Seeding => {
                                    active_seeds.contains(&id) || slow_inactive.contains(&id)
                                }
                            };
                            let eff = swarm.set_queue_paused(
                                !should_be_active,
                                self.env.tracker_client.as_deref(),
                                now_ms,
                            );
                            let did_change = !eff.is_empty();
                            (eff, did_change)
                        }
                    } else {
                        (Vec::new(), false)
                    };
                    if changed {
                        self.execute_effects(id, effects);
                        self.refresh_torrent_wake(id);
                    }
                }
                let _ = reply.send(());
            }
            ShardCmd::CollectFileOwnership { reply } => {
                let records = self
                    .torrents
                    .values()
                    .map(crate::lifecycle::ownership_record_from_swarm)
                    .collect();
                let _ = reply.send(records);
            }
            ShardCmd::CheckPickerInvariant { id, reply } => {
                let res = match self.torrents.get(&id) {
                    Some(s) => match s.picker.as_ref() {
                        Some(p) => p.check_invariant(),
                        None => Ok(()),
                    },
                    None => Err(format!("unknown torrent {id:?}")),
                };
                let _ = reply.send(res);
            }
            ShardCmd::FlushAndPauseAllForShutdown { reply } => {
                self.dirty_resume.clear();
                self.next_resume_flush_ms = None;
                let mut all_stops = Vec::new();
                let ids: Vec<TorrentId> = self.torrents.keys().copied().collect();
                for id in ids {
                    let mut rec_opt = None;
                    let mut flush_disk = false;
                    if let Some(swarm) = self.torrents.get_mut(&id) {
                        let (effects, stop_jobs) = swarm.pause(self.env.tracker_client.as_deref());
                        all_stops.extend(stop_jobs);
                        flush_disk = swarm.disk_registered;
                        let mut extras = swarm.build_extras_record();
                        // Still unshed => the `torrent_info:{id}` write was never confirmed.
                        let unshed_raw = extras.raw_info_bytes.take();
                        let prepared = Self::prepare_persisted_extras(
                            &self.env.state,
                            &swarm.info_hashes,
                            extras,
                        );
                        rec_opt = Some((swarm.build_resume_record(), prepared, unshed_raw));
                        let remaining: Vec<SwarmEffect> = effects
                            .into_iter()
                            .filter(|e| !matches!(e, SwarmEffect::PersistResume(_)))
                            .collect();
                        self.execute_effects(id, remaining);
                        self.sync_inbound_accept(id, true);
                    }
                    if flush_disk {
                        let _ = self.env.disk.flush_torrent_cache(id).await;
                    }
                    if let Some((rec, prepared, unshed_raw)) = rec_opt {
                        // Let background writes already queued for this torrent land first so
                        // this final snapshot is the last writer.
                        let tail = self.state_op_chain.lock().tails.get(&id).cloned();
                        Self::wait_state_op(tail).await;
                        let _ = self.env.state.save_torrent(&rec).await;
                        if let Some(raw) = unshed_raw {
                            let _ = self
                                .env
                                .state
                                .save_meta(&format!("torrent_info:{}", id.0), &raw)
                                .await;
                        }
                        Self::write_prepared_state(&*self.env.state, id, prepared).await;
                    }
                }
                // Wait for any remaining per-torrent state ops (including recent deletes) so
                // `remove_torrent` finishes durably before shutdown completes.
                let pending_tails: Vec<_> = self
                    .state_op_chain
                    .lock()
                    .tails
                    .drain()
                    .map(|(_, rx)| rx)
                    .collect();
                for rx in pending_tails {
                    Self::wait_state_op(Some(rx)).await;
                }
                self.refresh_all_wakes();
                let _ = reply.send(all_stops);
            }
            ShardCmd::FlushPendingStateOps { reply } => {
                let pending_tails: Vec<_> =
                    self.state_op_chain.lock().tails.values().cloned().collect();
                tokio::spawn(async move {
                    for rx in pending_tails {
                        Self::wait_state_op(Some(rx)).await;
                    }
                    let _ = reply.send(());
                });
            }
            ShardCmd::RawInfoPersisted {
                id,
                generation,
                ok,
                attempt,
            } => {
                let unshed = self
                    .torrents
                    .get(&id)
                    .filter(|s| s.generation == generation)
                    .map(|s| s.metainfo.is_some());
                if ok {
                    // Durable in `torrent_info:{id}`: drop the in-memory copy to save RAM.
                    if let Some(swarm) = self.torrents.get_mut(&id).filter(|_| unshed == Some(true))
                    {
                        swarm.shed_persisted_metadata();
                    }
                } else if unshed == Some(true) {
                    self.in_flight_info_writes.remove(&id);
                    self.emit_debug(|| {
                        format!(
                            "torrent_info persist failed id={} attempt={attempt}; metadata kept in memory, retrying",
                            id.0
                        )
                    });
                    self.persist_raw_info_then_shed(id, attempt.saturating_add(1));
                }
            }
            ShardCmd::UpdateExternalPort { port } => {
                self.env.default_config.listen_port = port;
                for ep in &mut self.env.default_config.listen_endpoints {
                    if let Some(ref mut addr) = ep.addr {
                        addr.set_port(port);
                    }
                }
                for swarm in self.torrents.values_mut() {
                    swarm.update_external_port(port, now_ms);
                }
                self.refresh_all_wakes();
            }
            ShardCmd::RotatePublicIdentityForExitChange {
                public_epoch,
                new_public_tracker_key_secret,
                pause_partial_on_exit_change,
                jitter_range_ms,
                reply,
            } => {
                self.current_public_epoch = public_epoch;
                self.public_tracker_key_secret = new_public_tracker_key_secret;
                let new_compartment_tag = compartment_identity_tag(self.env.transport.policy());
                let ids: Vec<TorrentId> = self.torrents.keys().copied().collect();
                for id in ids {
                    let new_peer_id = {
                        let Some(swarm) = self.torrents.get(&id) else {
                            continue;
                        };
                        if swarm.is_private {
                            continue;
                        }
                        match bt_net::try_generate_peer_id_os(swarm.privacy_policy(), false) {
                            Ok(bytes) => PeerId(bytes),
                            Err(err) => {
                                self.emit_debug(|| {
                                    format!("exit rotation csprng failed id={} err={err}", id.0)
                                });
                                continue;
                            }
                        }
                    };
                    let jitter_delay_ms = draw_jitter_delay_ms(jitter_range_ms);
                    let effects = {
                        let Some(swarm) = self.torrents.get_mut(&id) else {
                            continue;
                        };
                        let active_pks: Vec<PeerKey> = swarm.active_peers.keys().copied().collect();
                        for pk in active_pks {
                            self.env.rate_limiter.remove_peer(id, pk);
                        }
                        swarm.rotate_public_on_exit_change(
                            new_peer_id,
                            new_public_tracker_key_secret,
                            &new_compartment_tag,
                            jitter_delay_ms,
                            pause_partial_on_exit_change,
                            self.env.tracker_client.as_deref(),
                            now_ms,
                        )
                    };
                    self.execute_effects(id, effects);
                    if self
                        .torrents
                        .get(&id)
                        .is_some_and(|s| s.paused_for_exit_change)
                    {
                        self.flush_dirty_resume_for(id);
                    }
                    self.refresh_torrent_wake(id);
                }
                let _ = reply.send(());
            }
            ShardCmd::Shutdown { .. } => {}
        }
    }

    fn handle_peer_inbound(&mut self, msg: PeerInboundMsg) {
        let now_ms = self.env.clock.now_ms();
        self.bump_change_seq();
        match msg {
            PeerInboundMsg::WireEvents {
                torrent,
                generation,
                peer_key,
                addr,
                encrypted,
                events,
                blocks,
                updated_bitfield,
                ..
            } => {
                let Some(swarm) = self.torrents.get_mut(&torrent) else {
                    return;
                };
                if swarm.generation != generation {
                    return;
                }
                for ev in &events {
                    match ev {
                        PeerWireEvent::HandshakeCompleted(_) => {
                            emit_debug_gated(
                                self.env.debug_log.as_ref(),
                                &self.env.debug_log_enabled,
                                || {
                                    format!(
                                        "peer handshake ok id={} peer_key={} addr={addr} encrypted={encrypted}",
                                        torrent.0, peer_key.0
                                    )
                                },
                            );
                        }
                        PeerWireEvent::Unchoke => {
                            emit_debug_gated(
                                self.env.debug_log.as_ref(),
                                &self.env.debug_log_enabled,
                                || {
                                    format!(
                                        "peer unchoked id={} peer_key={} addr={addr} encrypted={encrypted}",
                                        torrent.0, peer_key.0
                                    )
                                },
                            );
                        }
                        PeerWireEvent::Choke => {
                            emit_debug_gated(
                                self.env.debug_log.as_ref(),
                                &self.env.debug_log_enabled,
                                || {
                                    format!(
                                        "peer choked id={} peer_key={} addr={addr} encrypted={encrypted}",
                                        torrent.0, peer_key.0
                                    )
                                },
                            );
                        }
                        PeerWireEvent::BitfieldInitialized => {
                            let have = updated_bitfield
                                .as_ref()
                                .map_or(0, bt_wire::PeerBitfield::have_count);
                            emit_debug_gated(
                                self.env.debug_log.as_ref(),
                                &self.env.debug_log_enabled,
                                || {
                                    format!(
                                        "peer bitfield id={} peer_key={} addr={addr} have={have}",
                                        torrent.0, peer_key.0
                                    )
                                },
                            );
                        }
                        PeerWireEvent::ExtendedHandshake(ext) => {
                            if let Some(yourip) = ext.yourip {
                                self.env.passive_external_ip.lock().record_peer_vote(
                                    addr.ip(),
                                    yourip,
                                    now_ms,
                                );
                            }
                        }
                        _ => {}
                    }
                }
                swarm.record_peer_encryption_state(peer_key, encrypted);
                let policy = self.env.transport.policy().clone();
                let mut effects = {
                    let bl = self.env.blocklist.read();
                    swarm.on_peer_wire_batch(peer_key, events, blocks, &policy, &bl, now_ms)
                };
                if let Some(bf) = updated_bitfield {
                    effects.extend(swarm.sync_peer_bitfield(peer_key, bf, now_ms));
                }
                self.execute_effects(torrent, effects);
                self.refresh_torrent_wake(torrent);
            }
            PeerInboundMsg::Disconnected {
                torrent,
                generation,
                peer_key,
                reason,
            } => {
                self.env.rate_limiter.remove_peer(torrent, peer_key);
                if let Some(swarm) = self.torrents.get_mut(&torrent)
                    && swarm.generation == generation
                {
                    if let Some(ref r) = reason {
                        emit_debug_gated(
                            self.env.debug_log.as_ref(),
                            &self.env.debug_log_enabled,
                            || {
                                format!(
                                    "peer disconnected id={} peer_key={} reason={r}",
                                    torrent.0, peer_key.0
                                )
                            },
                        );
                    }
                    swarm.on_peer_disconnected(peer_key, reason.is_some());
                    // Pieces that were waiting on a BEP 52 hash request to this peer are
                    // re-requested from another eligible peer (or released) right away, and
                    // released blocks can immediately refill remaining fast peers' pipelines.
                    let mut effects = swarm.service_hash_recovery(now_ms);
                    effects.extend(swarm.refill_all_pipelines_effects(now_ms));
                    self.execute_effects(torrent, effects);
                    self.refresh_torrent_wake(torrent);
                }
            }
            PeerInboundMsg::UploadFlushed {
                torrent,
                generation,
                peer_key,
                payload_bytes,
                ..
            } => {
                if let Some(swarm) = self.torrents.get_mut(&torrent)
                    && swarm.generation == generation
                {
                    let effects = swarm.on_peer_upload_flushed(peer_key, payload_bytes);
                    self.execute_effects(torrent, effects);
                }
            }
        }
    }

    fn teardown_torrent(&mut self, id: TorrentId, delete_files: bool) {
        self.env.rate_limiter.remove_torrent(id);
        self.dirty_resume.remove(&id);
        if self.dirty_resume.is_empty() {
            self.next_resume_flush_ms = None;
        }
        self.in_flight_info_writes.remove(&id);
        self.last_debug_telemetry_ms.remove(&id);
        self.ut_metadata_cache
            .lock()
            .retain(|(cached_id, _)| *cached_id != id);
        if let Some(old_ts) = self.wake_by_torrent.remove(&id) {
            self.wake_heap.remove(&(old_ts, id));
        }
        if let Some(mut swarm) = self.torrents.remove(&id) {
            self.bump_change_seq();
            let active_txs: Vec<mpsc::Sender<PeerTxCmd>> =
                swarm.active_peers.values().map(|p| p.tx.clone()).collect();
            let (_effects, _stops) = swarm.pause(self.env.tracker_client.as_deref());
            for tx in active_txs {
                send_peer_cmd_critical(&tx, PeerTxCmd::Close);
            }
            let disk = Arc::clone(&self.env.disk);
            let was_registered = swarm.disk_registered;
            let prev = self.pending_disk_teardowns.remove(&id);
            if was_registered || prev.is_some() {
                let jh = tokio::spawn(async move {
                    if let Some(p) = prev {
                        let _ = p.await;
                    }
                    if was_registered {
                        if delete_files {
                            let _ = disk.delete_files(id).await;
                        }
                        let _ = disk.unregister_torrent_layout(id).await;
                    }
                });
                self.pending_disk_teardowns.insert(id, jh);
            }
            if let Some(ref dht_tx) = self.env.dht_cmd_tx {
                let _ = dht_tx.try_send(DhtCmd::CancelTorrent(id));
            }
            if swarm.is_private {
                let keys = info_hashes_v1_keys(&swarm.info_hashes);
                if let Some(ref dht) = self.env.dht_engine {
                    let mut guard = dht.lock();
                    for &ih in &keys {
                        bt_dht::DhtEngine::cancel_lookup(&mut *guard, ih);
                    }
                }
                let mut set = self.env.private_info_hashes.write();
                for &ih in &keys {
                    set.remove(&ih);
                }
            }
            let _ = self.env.event_tx.send(SwarmEvent::TorrentRemoved { id });
        }
    }

    fn register_private_lockdown(&self, info_hashes: &bt_metainfo::InfoHashSet) {
        let keys = info_hashes_v1_keys(info_hashes);
        {
            let mut set = self.env.private_info_hashes.write();
            for &ih in &keys {
                set.insert(ih);
            }
        }
        if let Some(ref dht) = self.env.dht_engine {
            let mut guard = dht.lock();
            for &ih in &keys {
                guard.mark_private(ih);
            }
        }
    }

    fn execute_effects(&mut self, id: TorrentId, effects: Vec<SwarmEffect>) {
        if !effects.is_empty() {
            self.bump_change_seq();
        }
        let mut flush_completed_now = false;
        let mut shed_metadata_id: Option<TorrentId> = None;
        let mut deferred_upload_reads: Vec<(TorrentId, PeerKey, u32, u32, u32, bool)> = Vec::new();
        for eff in effects {
            match eff {
                SwarmEffect::SendPeerCmd(pk, cmd) => {
                    if let Some(swarm) = self.torrents.get_mut(&id)
                        && let Some(peer) = swarm.active_peers.get(&pk)
                    {
                        if matches!(
                            cmd,
                            PeerTxCmd::Close
                                | PeerTxCmd::AbortLocal
                                | PeerTxCmd::UpdateMetadata { .. }
                        ) {
                            send_peer_cmd_critical(&peer.tx, cmd);
                        } else if is_state_critical_peer_cmd(&cmd) {
                            let peer_tx = peer.tx.clone();
                            let in_flight = Arc::clone(&peer.critical_sends_in_flight);
                            if !send_peer_cmd_bounded_critical(&peer_tx, &in_flight, cmd) {
                                self.emit_debug(|| {
                                    format!(
                                        "peer tx stalled id={} peer_key={} disconnecting on critical send saturation",
                                        id.0, pk.0
                                    )
                                });
                                self.env.rate_limiter.remove_peer(id, pk);
                                send_peer_cmd_critical(&peer_tx, PeerTxCmd::Close);
                            }
                        } else if let Err(tokio::sync::mpsc::error::TrySendError::Full(dropped)) =
                            peer.tx.try_send(cmd)
                            && let PeerTxCmd::QueueRequest { index, begin, .. } = dropped
                        {
                            swarm.rollback_queued_request(pk, index, begin);
                        }
                    }
                }
                SwarmEffect::ClosePeerChannel(tx) => {
                    send_peer_cmd_critical(&tx, PeerTxCmd::Close);
                }
                SwarmEffect::AbortPeerLocal(tx) => {
                    send_peer_cmd_critical(&tx, PeerTxCmd::AbortLocal);
                }
                SwarmEffect::SyncInboundAccept { id: tid, enabled } => {
                    self.sync_inbound_accept(tid, !enabled);
                }
                SwarmEffect::DisconnectPeer {
                    peer_key,
                    reason,
                    ban,
                } => {
                    self.emit_debug(|| {
                        format!(
                            "peer disconnect id={} peer_key={} ban={ban} reason={}",
                            id.0,
                            peer_key.0,
                            reason.as_deref().unwrap_or("none")
                        )
                    });
                    self.env.rate_limiter.remove_peer(id, peer_key);
                    if let Some(swarm) = self.torrents.get(&id)
                        && let Some(peer) = swarm.active_peers.get(&peer_key)
                    {
                        send_peer_cmd_critical(&peer.tx, PeerTxCmd::Close);
                    }
                }
                SwarmEffect::DialPeers(candidates) => {
                    self.spawn_outbound_dials(id, candidates);
                }
                SwarmEffect::DialHolepunchUtp(target) => {
                    let dial_pk = self.torrents.get_mut(&id).and_then(|swarm| {
                        let bl = self.env.blocklist.read();
                        swarm
                            .peer_table
                            .insert_or_get(target, PeerSource::Holepunch, &bl)
                    });
                    if let Some(pk) = dial_pk {
                        self.spawn_outbound_dial_single(
                            id,
                            pk,
                            target,
                            Some(PeerTransportKind::Utp),
                        );
                    }
                }
                SwarmEffect::RegisterDiskLayout {
                    id: tid, layout, ..
                } => {
                    let staging_path = self
                        .torrents
                        .get(&tid)
                        .filter(|s| s.final_save_path.is_some())
                        .map(|s| std::path::PathBuf::from(&s.save_path));
                    if let Err(err) = self.env.disk.register_torrent_layout(layout) {
                        self.emit_debug(|| {
                            format!("register_torrent_layout failed id={tid:?}: {err}")
                        });
                        if let Some(swarm) = self.torrents.get_mut(&tid) {
                            swarm.disk_registered = false;
                            swarm.paused = true;
                            swarm.quarantine_reason =
                                Some(format!("failed to register torrent disk layout: {err}"));
                        }
                        self.sync_inbound_accept(tid, true);
                        continue;
                    }
                    // A magnet parked for file selection must not touch the disk yet: empty
                    // files are created once the user's selection has been applied.
                    let awaiting_selection = self
                        .torrents
                        .get(&tid)
                        .is_some_and(|s| s.awaiting_file_selection);
                    if let Some(dir) = staging_path
                        && dir.is_dir()
                    {
                        let _ = bt_sys::fs::mark_incomplete_dir_noindex(&dir);
                    }
                    if !awaiting_selection {
                        let disk = Arc::clone(&self.env.disk);
                        tokio::spawn(async move {
                            let _ = disk.ensure_empty_torrent_files(tid).await;
                        });
                    }
                }
                SwarmEffect::WriteBlockToDisk {
                    id: tid,
                    generation,
                    piece,
                    block,
                    peer_key,
                    data,
                } => {
                    let disk = Arc::clone(&self.env.disk);
                    let shard_tx = self.cmd_tx.clone();
                    let blk_sz = self.env.default_config.picker_config.block_size.max(1);
                    let offset = block.saturating_mul(blk_sz);
                    let len = u32::try_from(data.len()).unwrap_or(0);
                    tokio::spawn(async move {
                        let ok = match data {
                            BlockPayload::Slab { block: slab, .. } => disk
                                .write_block(
                                    bt_disk::BlockRef {
                                        torrent: tid,
                                        piece,
                                        offset,
                                        len,
                                    },
                                    slab,
                                )
                                .await
                                .is_ok(),
                            BlockPayload::Owned(raw) => match disk.allocate_write_slab().await {
                                Ok(mut slab) => {
                                    let copy_len = raw.len().min(slab.as_slice().len());
                                    if let (Some(dst), Some(src)) = (
                                        slab.as_mut_slice().get_mut(..copy_len),
                                        raw.get(..copy_len),
                                    ) {
                                        dst.copy_from_slice(src);
                                    }
                                    disk.write_block(
                                        bt_disk::BlockRef {
                                            torrent: tid,
                                            piece,
                                            offset,
                                            len,
                                        },
                                        Arc::new(slab),
                                    )
                                    .await
                                    .is_ok()
                                }
                                Err(_) => false,
                            },
                        };
                        let _ = shard_tx
                            .send(ShardCmd::BlockWriteFinished {
                                id: tid,
                                generation,
                                piece,
                                block,
                                peer_key,
                                ok,
                            })
                            .await;
                    });
                }
                SwarmEffect::VerifyPieceOnDisk {
                    id: tid,
                    generation,
                    piece,
                } => {
                    let disk = Arc::clone(&self.env.disk);
                    let shard_tx = self.cmd_tx.clone();
                    tokio::spawn(async move {
                        let res = disk.verify_piece(tid, piece).await;
                        let _ = shard_tx
                            .send(ShardCmd::PieceVerified {
                                id: tid,
                                generation,
                                piece,
                                result: res,
                            })
                            .await;
                    });
                }
                SwarmEffect::UpdateDiskV2PieceRoots {
                    id: tid,
                    generation,
                    roots,
                    verify_pieces,
                } => {
                    let _ = self.env.disk.update_v2_piece_roots(tid, &roots);
                    for piece in verify_pieces {
                        let disk = Arc::clone(&self.env.disk);
                        let shard_tx = self.cmd_tx.clone();
                        tokio::spawn(async move {
                            let res = disk.verify_piece(tid, piece).await;
                            let _ = shard_tx
                                .send(ShardCmd::PieceVerified {
                                    id: tid,
                                    generation,
                                    piece,
                                    result: res,
                                })
                                .await;
                        });
                    }
                }
                SwarmEffect::ReadBlockForUpload {
                    id: tid,
                    generation,
                    peer_key,
                    piece,
                    begin,
                    length,
                    via_allowed_fast,
                } => {
                    let Some(swarm) = self.torrents.get(&tid) else {
                        continue;
                    };
                    let Some(peer) = swarm.active_peers.get(&peer_key) else {
                        continue;
                    };
                    let peer_tx = peer.tx.clone();
                    let supports_fast = peer
                        .remote_handshake
                        .as_ref()
                        .is_some_and(bt_wire::PeerHandshake::supports_fast);
                    let fallback_cmd = if supports_fast {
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
                    let Ok(permit) = Arc::clone(&self.upload_read_semaphore).try_acquire_owned()
                    else {
                        // Every disk-read permit of this shard is busy. The request stays queued
                        // in the swarm and is retried when a read finishes; it is never cleared
                        // or rejected for load (a non-fast peer would otherwise wait forever for
                        // a block we silently forgot).
                        deferred_upload_reads.push((
                            tid,
                            peer_key,
                            piece,
                            begin,
                            length,
                            via_allowed_fast,
                        ));
                        continue;
                    };
                    let disk = Arc::clone(&self.env.disk);
                    let shard_tx = self.cmd_tx.clone();
                    tokio::spawn(async move {
                        let read = read_torrent_slice(&*disk, tid, piece, begin, length).await;
                        // Return the permit before notifying the shard so its retry of deferred
                        // reads finds it free.
                        drop(permit);
                        let sent_bytes = match read {
                            Ok(data) => {
                                let bytes = u64::try_from(data.len()).unwrap_or(0);
                                peer_tx
                                    .send(PeerTxCmd::SendMessage(PeerMessage::Piece {
                                        index: piece,
                                        begin,
                                        data,
                                    }))
                                    .await
                                    .is_ok()
                                    .then_some(bytes)
                            }
                            Err(_) => {
                                let _ = peer_tx.send(fallback_cmd).await;
                                None
                            }
                        };
                        let done = match sent_bytes {
                            Some(bytes) => ShardCmd::UploadCompleted {
                                id: tid,
                                generation,
                                peer_key,
                                bytes,
                                requested: length,
                            },
                            None => ShardCmd::UploadReadAborted {
                                id: tid,
                                generation,
                                peer_key,
                                length,
                            },
                        };
                        let _ = shard_tx.send(done).await;
                    });
                }
                SwarmEffect::ReadBlocksForV2Isolation {
                    id: tid,
                    generation,
                    piece,
                    expected_hashes,
                } => {
                    let Some(swarm) = self.torrents.get(&tid) else {
                        continue;
                    };
                    let Some(ref picker) = swarm.picker else {
                        continue;
                    };
                    let mut geometries = Vec::with_capacity(expected_hashes.len());
                    for b in 0..expected_hashes.len() {
                        if let Ok(b_u32) = u32::try_from(b)
                            && let Some((off, len)) = picker.block_geometry(piece, b_u32)
                        {
                            geometries.push((b_u32, off, len));
                        }
                    }
                    let disk = Arc::clone(&self.env.disk);
                    let shard_tx = self.cmd_tx.clone();
                    tokio::spawn(async move {
                        let mut bad_blocks = Vec::new();
                        for ((b_u32, off, len), exp_hash) in
                            geometries.into_iter().zip(expected_hashes)
                        {
                            match read_torrent_slice(&*disk, tid, piece, off, len).await {
                                Ok(bytes) => {
                                    let actual: [u8; 32] = Sha256::digest(&bytes).into();
                                    if actual != exp_hash {
                                        bad_blocks.push(b_u32);
                                    }
                                }
                                Err(_) => bad_blocks.push(b_u32),
                            }
                        }
                        let _ = shard_tx
                            .send(ShardCmd::V2BlocksIsolated {
                                id: tid,
                                generation,
                                piece,
                                bad_blocks,
                            })
                            .await;
                    });
                }
                SwarmEffect::ServeHashRequest {
                    id: tid,
                    peer_key,
                    pieces_root,
                    base_layer,
                    index,
                    length,
                    proof_layers,
                    ..
                } => {
                    let Some(swarm) = self.torrents.get(&tid) else {
                        continue;
                    };
                    let Some(peer) = swarm.active_peers.get(&peer_key) else {
                        continue;
                    };
                    let peer_tx = peer.tx.clone();
                    let supports_v2 = peer
                        .remote_handshake
                        .as_ref()
                        .is_some_and(bt_wire::PeerHandshake::supports_v2);
                    let peer_inflight = Arc::clone(&peer.inflight_hash_requests);
                    let reject_msg = || {
                        PeerTxCmd::SendMessage(PeerMessage::HashReject {
                            pieces_root,
                            base_layer,
                            index,
                            length,
                            proof_layers,
                        })
                    };
                    let Some(built) = swarm.built_layout.as_ref() else {
                        let _ = peer_tx.try_send(reject_msg());
                        continue;
                    };
                    let piece_length = swarm.piece_length_bytes();
                    if piece_length == 0 {
                        let _ = peer_tx.try_send(reject_msg());
                        continue;
                    }
                    if !supports_v2 {
                        let _ = peer_tx.try_send(reject_msg());
                        continue;
                    }
                    let blk_sz = self.env.default_config.picker_config.block_size.max(1);
                    let query = Bep52HashQuery {
                        base_layer,
                        index,
                        length,
                        proof_layers,
                    };
                    let Some(file_info) = built
                        .v2_files_for_root(&pieces_root)
                        .iter()
                        .find(|fi| {
                            bep52_query_covered_pieces(fi, piece_length, blk_sz, query)
                                .is_some_and(|mut covered| covered.all(|gp| swarm.has_piece(gp)))
                        })
                        .cloned()
                    else {
                        let _ = peer_tx.try_send(reject_msg());
                        continue;
                    };
                    let Some(guard) =
                        HashRequestGuard::try_acquire(&self.hash_request_semaphore, &peer_inflight)
                    else {
                        let _ = peer_tx.try_send(reject_msg());
                        continue;
                    };
                    // Never answer from a piece layer we do not actually hold. A missing or short
                    // layer used to be padded with zero hashes, i.e. we served a fabricated
                    // `Hashes` message that fails the requester's proof check and gets us banned
                    // as a poisoner. A file that fits in one piece has no stored layer by
                    // design: its only piece-layer node is the file's `pieces root` itself.
                    let stored_layer = swarm.v2_piece_layer(&pieces_root);
                    let layer_hashes: Vec<[u8; 32]> = if file_info.num_file_pieces <= 1 {
                        vec![pieces_root]
                    } else {
                        match stored_layer {
                            Some(layer)
                                if u32::try_from(layer.len())
                                    .is_ok_and(|n| n >= file_info.num_file_pieces) =>
                            {
                                layer.to_owned()
                            }
                            _ => {
                                drop(guard);
                                let _ = peer_tx.try_send(reject_msg());
                                continue;
                            }
                        }
                    };
                    let blocks_per_piece = piece_length.checked_div(blk_sz).unwrap_or(1).max(1);

                    if base_layer == 0 && piece_layer_level(piece_length) > 0 {
                        let fp_idx = index.checked_div(blocks_per_piece).unwrap_or(0);
                        let global_piece = file_info.first_global_piece.saturating_add(fp_idx);
                        let piece_len_real = swarm.picker.as_ref().map_or(piece_length, |pk| {
                            u32::try_from(pk.piece_bytes(global_piece)).unwrap_or(piece_length)
                        });
                        let disk = Arc::clone(&self.env.disk);
                        tokio::spawn(async move {
                            let _guard = guard;
                            let mut leaf_hashes = Vec::new();
                            let ok = if let Ok(data) =
                                read_torrent_slice(&*disk, tid, global_piece, 0, piece_len_real)
                                    .await
                            {
                                for chunk in
                                    data.chunks(usize::try_from(blk_sz).unwrap_or(BLOCK_SIZE))
                                {
                                    leaf_hashes.push(Sha256::digest(chunk).into());
                                }
                                true
                            } else {
                                false
                            };
                            let reply_msg = if ok
                                && let Some(hashes) = build_bep52_hashes_proof(
                                    file_info.file_length,
                                    piece_length,
                                    &layer_hashes,
                                    Some((fp_idx, &leaf_hashes)),
                                    query,
                                ) {
                                PeerMessage::Hashes {
                                    pieces_root,
                                    base_layer,
                                    index,
                                    length,
                                    proof_layers,
                                    hashes,
                                }
                            } else {
                                PeerMessage::HashReject {
                                    pieces_root,
                                    base_layer,
                                    index,
                                    length,
                                    proof_layers,
                                }
                            };
                            let _ = peer_tx.send(PeerTxCmd::SendMessage(reply_msg)).await;
                        });
                    } else if let Some(hashes) = build_bep52_hashes_proof(
                        file_info.file_length,
                        piece_length,
                        &layer_hashes,
                        None,
                        query,
                    ) {
                        drop(guard);
                        let _ = peer_tx.try_send(PeerTxCmd::SendMessage(PeerMessage::Hashes {
                            pieces_root,
                            base_layer,
                            index,
                            length,
                            proof_layers,
                            hashes,
                        }));
                    } else {
                        drop(guard);
                        let _ = peer_tx.try_send(reject_msg());
                    }
                }
                SwarmEffect::ServeUtMetadata {
                    id: tid,
                    peer_key,
                    piece,
                    ..
                } => {
                    let Some(swarm) = self.torrents.get(&tid) else {
                        continue;
                    };
                    let Some(peer) = swarm.active_peers.get(&peer_key) else {
                        continue;
                    };
                    let peer_tx = peer.tx.clone();
                    let Some(guard) = UtMetadataRequestGuard::try_acquire(
                        &self.ut_metadata_semaphore,
                        &peer.inflight_ut_metadata_requests,
                    ) else {
                        let _ = peer_tx
                            .try_send(PeerTxCmd::SendUtMetadata(UtMetadataMsg::Reject { piece }));
                        continue;
                    };
                    let st = Arc::clone(&self.env.state);
                    let cache = Arc::clone(&self.ut_metadata_cache);
                    let pending_write = self.in_flight_info_writes.get(&tid).cloned();
                    tokio::spawn(async move {
                        let _guard = guard;
                        if let Some(mut rx) = pending_write
                            && !*rx.borrow()
                        {
                            let _ = rx.wait_for(|&done| done).await;
                        }
                        let cached = {
                            let guard = cache.lock();
                            guard
                                .iter()
                                .find(|(id, _)| *id == tid)
                                .map(|(_, bytes)| Arc::clone(bytes))
                        };
                        let raw_opt = match cached {
                            Some(raw) => Some(raw),
                            None => load_raw_info_bytes(&*st, tid).await.map(|bytes| {
                                let arc = Arc::new(bytes);
                                let mut guard = cache.lock();
                                guard.retain(|(id, _)| *id != tid);
                                if guard.len() >= UT_METADATA_CACHE_CAP {
                                    let _ = guard.pop_front();
                                }
                                guard.push_back((tid, Arc::clone(&arc)));
                                arc
                            }),
                        };
                        let msg = match raw_opt {
                            Some(raw) => {
                                let total_u32 = u32::try_from(raw.len()).unwrap_or(u32::MAX);
                                let chunk_sz =
                                    usize::try_from(bt_wire::METADATA_PIECE_SIZE).unwrap_or(16_384);
                                let start = usize::try_from(piece)
                                    .unwrap_or(usize::MAX)
                                    .saturating_mul(chunk_sz);
                                if start >= raw.len() {
                                    UtMetadataMsg::Reject { piece }
                                } else {
                                    let end = start.saturating_add(chunk_sz).min(raw.len());
                                    let slice = raw.get(start..end).unwrap_or(&[]).to_vec();
                                    UtMetadataMsg::Data {
                                        piece,
                                        total_size: total_u32,
                                        data: slice,
                                    }
                                }
                            }
                            None => UtMetadataMsg::Reject { piece },
                        };
                        let _ = peer_tx.try_send(PeerTxCmd::SendUtMetadata(msg));
                    });
                }
                SwarmEffect::SendDhtGetPeers {
                    id: tid,
                    info_hash,
                    is_private,
                } => {
                    if is_private || self.env.private_info_hashes.read().contains(&info_hash) {
                        if let Some(ref dht) = self.env.dht_engine {
                            dht.lock().mark_private(info_hash);
                        }
                        continue;
                    }
                    let is_seed = self
                        .torrents
                        .get(&tid)
                        .is_some_and(|s| s.status_snapshot().is_finished);
                    if let Some(ref dht_tx) = self.env.dht_cmd_tx {
                        let _ = dht_tx.try_send(DhtCmd::GetPeers {
                            id: tid,
                            info_hash,
                            is_private,
                            is_seed,
                        });
                    }
                }
                SwarmEffect::CancelDhtForTorrent(tid) => {
                    if let Some(swarm) = self.torrents.get(&tid)
                        && swarm.is_private
                    {
                        self.register_private_lockdown(&swarm.info_hashes);
                    }
                    if let Some(ref dht_tx) = self.env.dht_cmd_tx {
                        let _ = dht_tx.try_send(DhtCmd::CancelTorrent(tid));
                    }
                }
                SwarmEffect::RunTrackerJobs {
                    id: tid,
                    generation,
                    jobs,
                } => {
                    self.spawn_tracker_jobs(tid, generation, jobs);
                }
                SwarmEffect::BroadcastLsd {
                    id: tid,
                    info_hash,
                    is_private,
                } => {
                    if let Some(ref lsd_tx) = self.env.lsd_cmd_tx {
                        let _ = lsd_tx.try_send(LsdCmd::Announce {
                            id: tid,
                            info_hash,
                            is_private,
                        });
                    }
                }
                SwarmEffect::PersistResume(rec) => {
                    self.dirty_resume.insert(id, rec);
                    if self.next_resume_flush_ms.is_none() {
                        self.next_resume_flush_ms =
                            Some(self.env.clock.now_ms().saturating_add(RESUME_DEBOUNCE_MS));
                    }
                }
                SwarmEffect::PersistExtras(tid) => {
                    self.persist_extras_for(tid);
                }
                SwarmEffect::EmitEvent(ev) => {
                    match &ev {
                        SwarmEvent::MetadataReceived { id: tid, metainfo } => {
                            self.emit_debug(|| {
                                format!(
                                    "event metadata_received id={} private={} total_size={} piece_len={}",
                                    tid.0,
                                    metainfo.is_private,
                                    metainfo.total_size,
                                    metainfo.piece_length,
                                )
                            });
                            shed_metadata_id = Some(*tid);
                        }
                        SwarmEvent::PrivateLockdownActivated { id: tid } => {
                            self.emit_debug(|| format!("event private_lockdown id={}", tid.0));
                            if let Some(swarm) = self.torrents.get(tid) {
                                self.register_private_lockdown(&swarm.info_hashes);
                            }
                        }
                        SwarmEvent::PieceFailed { id: tid, piece } => {
                            self.emit_debug(|| {
                                format!("event piece_failed id={} piece={piece}", tid.0)
                            });
                        }
                        SwarmEvent::PeerBanned {
                            id: tid,
                            peer_key,
                            addr,
                        } => {
                            self.emit_debug(|| {
                                format!(
                                    "event peer_banned id={} peer_key={} addr={addr}",
                                    tid.0, peer_key.0
                                )
                            });
                        }
                        SwarmEvent::TorrentCompleted { id: tid } => {
                            self.emit_debug(|| format!("event torrent_completed id={}", tid.0));
                            flush_completed_now = true;
                            if let Some(swarm) = self.torrents.get_mut(tid) {
                                let now_ms = self.env.clock.now_ms();
                                emit_debug_gated(
                                    self.env.debug_log.as_ref(),
                                    &self.env.debug_log_enabled,
                                    || swarm.debug_transfer_summary(now_ms),
                                );
                                swarm.post_completion_verify_seq =
                                    swarm.post_completion_verify_seq.saturating_add(1);
                                let verify_seq = swarm.post_completion_verify_seq;
                                let save_root = std::path::PathBuf::from(swarm.save_path.clone());
                                let generation = swarm.generation;
                                let tid_copy = *tid;
                                let disk = Arc::clone(&self.env.disk);
                                let shard_tx = self.cmd_tx.clone();
                                let debug_log = self.env.debug_log.clone();
                                let debug_log_enabled = Arc::clone(&self.env.debug_log_enabled);
                                let rel_paths: Vec<String> =
                                    swarm.built_layout.as_ref().map_or_else(Vec::new, |built| {
                                        built
                                            .storage
                                            .files
                                            .iter()
                                            .filter(|f| !f.is_pad && f.priority > 0)
                                            .map(|f| f.rel_path.clone())
                                            .collect()
                                    });
                                tokio::spawn(async move {
                                    // SECURITY: flush all cached pieces to disk BEFORE running
                                    // static quarantine inspection or MOTW stamping.
                                    let warnings = match disk.flush_torrent_cache(tid_copy).await {
                                        Err(err) => vec![format!(
                                            "post-completion cache flush failed ({err}); \
                                             files quarantined pending retry"
                                        )],
                                        Ok(()) => match disk.check_missing_files(tid_copy).await {
                                            Ok(true) => vec![format!(
                                                "post-completion verification failed: missing \
                                                 save root or selected files under {}",
                                                save_root.display()
                                            )],
                                            Err(err) => vec![format!(
                                                "post-completion missing-files check failed ({err})"
                                            )],
                                            Ok(false) => {
                                                let debug_log_blocking = debug_log.clone();
                                                let debug_log_enabled_blocking =
                                                    Arc::clone(&debug_log_enabled);
                                                tokio::task::spawn_blocking(move || {
                                                if !save_root.is_dir() {
                                                    // Virtual SimDisk storage: existence already
                                                    // verified above by `disk.check_missing_files`.
                                                    return Vec::new();
                                                }
                                                let mut collected = Vec::new();
                                                for rel in rel_paths {
                                                    match crate::scanner::inspect_confined_file_static_only(
                                                        &save_root, &rel,
                                                    ) {
                                                        Ok(file_warnings) => {
                                                            for w in file_warnings {
                                                                collected
                                                                    .push(format!("{rel}: {w}"));
                                                            }
                                                        }
                                                        Err(err) => {
                                                            collected.push(format!("{rel}: {err}"));
                                                        }
                                                    }
                                                    if crate::scanner::is_motw_risky_extension(
                                                        &rel,
                                                    ) {
                                                        match crate::scanner::apply_mark_of_the_web_confined(
                                                            &save_root, &rel,
                                                        ) {
                                                            Ok(true) => {}
                                                            Ok(false) => {
                                                                #[cfg(any(
                                                                    windows,
                                                                    target_os = "macos"
                                                                ))]
                                                                emit_debug_gated(
                                                                    debug_log_blocking.as_ref(),
                                                                    &debug_log_enabled_blocking,
                                                                    || {
                                                                        format!(
                                                                            "motw skipped on unsupported volume id={} rel={rel}",
                                                                            tid_copy.0
                                                                        )
                                                                    },
                                                                );
                                                            }
                                                            Err(err) => {
                                                                #[cfg(any(
                                                                    windows,
                                                                    target_os = "macos"
                                                                ))]
                                                                collected.push(format!(
                                                                    "{rel}: OS download marker (Mark-of-the-Web) failed ({err})"
                                                                ));
                                                                #[cfg(not(any(
                                                                    windows,
                                                                    target_os = "macos"
                                                                )))]
                                                                let _ = err;
                                                            }
                                                        }
                                                    }
                                                }
                                                #[cfg(not(any(windows, target_os = "macos")))]
                                                let _ = (
                                                    &debug_log_blocking,
                                                    &debug_log_enabled_blocking,
                                                );
                                                collected
                                            })
                                            .await
                                            // Fail closed: a crashed verifier must quarantine, never
                                            // look like a clean result that auto-promotes the files.
                                            .unwrap_or_else(|err| {
                                                vec![format!(
                                                    "post-completion safety verification did not \
                                                     finish ({err}); files were not verified"
                                                )]
                                            })
                                            }
                                        },
                                    };
                                    let warn_count = warnings.len();
                                    let _ = shard_tx
                                        .send(ShardCmd::PostCompletionVerifyFinished {
                                            id: tid_copy,
                                            generation,
                                            verify_seq,
                                            warnings,
                                        })
                                        .await;
                                    emit_debug_gated(
                                        debug_log.as_ref(),
                                        &debug_log_enabled,
                                        || {
                                            format!(
                                                "post_completion_verify id={} warnings={warn_count}",
                                                tid_copy.0
                                            )
                                        },
                                    );
                                });
                            }
                        }
                        SwarmEvent::PiecePassed { id: tid, piece } => {
                            if let Some(swarm) = self.torrents.get_mut(tid) {
                                let files = swarm.completed_risky_files_for_piece(*piece);
                                if !files.is_empty()
                                    && std::path::Path::new(&swarm.save_path).is_dir()
                                {
                                    let root = std::path::PathBuf::from(swarm.save_path.clone());
                                    let tid_num = tid.0;
                                    let debug_log = self.env.debug_log.clone();
                                    let debug_log_enabled = Arc::clone(&self.env.debug_log_enabled);
                                    tokio::task::spawn_blocking(move || {
                                        let outcome = crate::scanner::apply_mark_of_the_web_batch(
                                            &root, &files,
                                        );
                                        #[cfg(any(windows, target_os = "macos"))]
                                        if outcome.unsupported > 0 || outcome.failed > 0 {
                                            emit_debug_gated(
                                                debug_log.as_ref(),
                                                &debug_log_enabled,
                                                || {
                                                    format!(
                                                        "motw piece stamp incomplete id={tid_num} stamped={} unsupported={} failed={}",
                                                        outcome.stamped,
                                                        outcome.unsupported,
                                                        outcome.failed
                                                    )
                                                },
                                            );
                                        }
                                        #[cfg(not(any(windows, target_os = "macos")))]
                                        let _ = (tid_num, &debug_log, &debug_log_enabled, outcome);
                                    });
                                }
                            }
                        }
                        SwarmEvent::TorrentAdded { .. }
                        | SwarmEvent::V2BlocksIsolated { .. }
                        | SwarmEvent::TrackerStatusChanged { .. }
                        | SwarmEvent::TorrentRemoved { .. } => {}
                    }
                    let _ = self.env.event_tx.send(ev);
                }
                SwarmEffect::ParseBep9Metadata {
                    id: tid,
                    generation,
                    peer_key,
                    raw_info,
                    expected_v1,
                    expected_v2,
                } => {
                    let parser = Arc::clone(&self.env.parser_backend);
                    let shard_tx = self.cmd_tx.clone();
                    tokio::spawn(async move {
                        let result = tokio::task::spawn_blocking(move || {
                            parser.parse_bep9_metadata(&raw_info, expected_v1, expected_v2)
                        })
                        .await
                        .unwrap_or(Err(bt_metainfo::MetainfoError::InvalidInfoDict));
                        let _ = shard_tx
                            .send(ShardCmd::Bep9MetadataParsed {
                                id: tid,
                                generation,
                                peer_key,
                                result,
                            })
                            .await;
                    });
                }
                SwarmEffect::TriggerMetadataCallback {
                    id: tid,
                    generation,
                    metainfo,
                } => {
                    let _ = self
                        .env
                        .metadata_notice_tx
                        .try_send(MetadataCompletedNotice {
                            id: tid,
                            generation,
                            metainfo,
                        });
                }
            }
        }
        // Upload reads that found no free disk-read permit go back to the front of their peer's
        // queue (reverse order restores the original order) and are retried when a permit frees.
        for (tid, peer_key, piece, begin, length, via_allowed_fast) in
            deferred_upload_reads.into_iter().rev()
        {
            if let Some(swarm) = self.torrents.get_mut(&tid) {
                swarm.on_upload_read_deferred(peer_key, piece, begin, length, via_allowed_fast);
                self.upload_deferred_torrents.insert(tid);
            }
        }
        if let Some(tid) = shed_metadata_id {
            self.persist_raw_info_and_shed(tid);
        }
        if flush_completed_now {
            self.flush_dirty_resume_for(id);
        }
    }

    /// Re-drives the upload queues of torrents whose block reads were deferred for lack of a
    /// disk-read permit. Called whenever an upload read task finishes (a permit was returned).
    fn retry_deferred_upload_reads(&mut self) {
        if self.upload_deferred_torrents.is_empty()
            || self.upload_read_semaphore.available_permits() == 0
        {
            return;
        }
        let mut ids: Vec<TorrentId> = self.upload_deferred_torrents.drain().collect();
        ids.sort_by_key(|tid| tid.0);
        for tid in ids {
            let Some(swarm) = self.torrents.get_mut(&tid) else {
                continue;
            };
            let effects = swarm.drive_pending_uploads();
            // May defer again (and re-register the torrent) if permits run out part-way.
            self.execute_effects(tid, effects);
        }
    }

    fn spawn_tracker_jobs(&self, id: TorrentId, generation: u64, jobs: Vec<ScheduledAnnounceJob>) {
        let Some(ref client) = self.env.tracker_client else {
            return;
        };
        let iface_has_v6 = self
            .torrents
            .get(&id)
            .and_then(|s| s.tracker_state.as_ref())
            .is_some_and(|_| {
                self.env
                    .default_config
                    .listen_endpoints
                    .iter()
                    .any(|e| e.is_v6)
            });
        let is_i2p_torrent = matches!(
            self.env.transport.policy(),
            bt_net::CompartmentPolicy::I2pSam { .. } | bt_net::CompartmentPolicy::Unconfigured
        );
        let is_private = self.torrents.get(&id).is_some_and(|s| s.is_private);
        let public_epoch = self.current_public_epoch;
        for job in jobs {
            self.emit_debug(|| {
                let redacted_url = bt_metainfo::redact_tracker_url_passkey(&job.url);
                format!("tracker announce start id={} url={redacted_url}", id.0)
            });
            let cli = Arc::clone(client);
            let shard_tx = self.cmd_tx.clone();
            let mut epoch_rx = self.env.active_public_epoch_rx.clone();
            tokio::spawn(async move {
                if !is_private && *epoch_rx.borrow_and_update() != public_epoch {
                    return;
                }
                let (ipv4_override, ipv6_override) = match job.endpoint.addr {
                    Some(SocketAddr::V4(v4)) => (Some(*v4.ip()), None),
                    Some(SocketAddr::V6(v6)) => (None, Some(*v6.ip())),
                    None => (None, None),
                };
                let ctx = AnnounceRuntimeContext {
                    real_listen_port: job.endpoint.addr.map_or(1, |a| a.port()),
                    iface_has_v6,
                    ipv4_override,
                    ipv6_override,
                    tracker_id: job.tracker_id.as_deref(),
                    key: Some(job.session_key),
                    is_i2p_torrent,
                    is_session_public_tracker: job.is_session_public_tracker,
                };
                let res = if is_private {
                    cli.announce_with_context(&job.url, job.req.clone(), ctx)
                        .await
                } else {
                    tokio::select! {
                        biased;
                        _ = epoch_rx.wait_for(|&ep| ep != public_epoch) => return,
                        r = cli.announce_with_context(&job.url, job.req.clone(), ctx) => r,
                    }
                };
                let _ = shard_tx
                    .send(ShardCmd::TrackerAnnounceResult {
                        id,
                        generation,
                        public_epoch,
                        job,
                        result: res,
                    })
                    .await;
            });
        }
    }

    fn spawn_outbound_dials(&mut self, id: TorrentId, candidates: Vec<(PeerKey, SocketAddr)>) {
        for (pk, addr) in candidates {
            self.spawn_outbound_dial_single(id, pk, addr, None);
        }
    }

    fn spawn_outbound_dial_single(
        &mut self,
        id: TorrentId,
        peer_key: PeerKey,
        addr: SocketAddr,
        forced_transport: Option<PeerTransportKind>,
    ) {
        let Some(_half_open) = self.env.limiter.try_acquire_half_open() else {
            if let Some(swarm) = self.torrents.get_mut(&id) {
                swarm.on_peer_dial_deferred(peer_key);
            }
            return;
        };
        let Some(conn_permit) = self.env.limiter.try_acquire_connection() else {
            drop(_half_open);
            if let Some(swarm) = self.torrents.get_mut(&id) {
                swarm.on_peer_dial_deferred(peer_key);
            }
            return;
        };
        let Some(swarm) = self.torrents.get(&id) else {
            return;
        };
        let generation = swarm.generation;
        let is_private = swarm.is_private;
        let dial_epoch = self.current_public_epoch;
        let mut epoch_rx = self.env.active_public_epoch_rx.clone();
        let local_hs = swarm.local_handshake();
        let driver_cfg = swarm.peer_driver_config_for_at(peer_key, self.env.clock.now_ms());
        let transport = Arc::clone(&self.env.transport);
        let utp_handle = self.env.utp_handle.clone();
        let shard_tx = self.cmd_tx.clone();
        let inbound_tx = self.inbound_tx.clone();
        let disk = Arc::clone(&self.env.disk);
        let rate_limiter = Arc::clone(&self.env.rate_limiter);
        let debug_log = self.env.debug_log.clone();
        let debug_log_enabled = Arc::clone(&self.env.debug_log_enabled);
        let clock = Arc::clone(&self.env.clock);
        let peer_supports_utp = swarm
            .peer_table
            .get(peer_key)
            .is_some_and(|e| e.supports_utp);
        let (primary_utp, allow_fallback) =
            match (forced_transport, self.env.outbound_transport, &utp_handle) {
                (Some(PeerTransportKind::Utp), _, Some(_)) => (true, false),
                (Some(PeerTransportKind::Utp), _, None) => {
                    self.emit_debug(|| {
                        format!(
                            "peer dial failed id={} addr={addr} transport=utp forced_unavailable",
                            id.0
                        )
                    });
                    let shard_tx = self.cmd_tx.clone();
                    tokio::spawn(async move {
                        let _ = shard_tx
                            .send(ShardCmd::PeerDialFailed {
                                id,
                                generation,
                                peer_key,
                            })
                            .await;
                    });
                    return;
                }
                (Some(PeerTransportKind::Tcp), _, _) => (false, false),
                (None, OutboundTransportPreference::Utp, Some(_)) => (true, false),
                (None, OutboundTransportPreference::Utp, None) => (false, false),
                (None, OutboundTransportPreference::Tcp, _) => (false, utp_handle.is_some()),
                (None, OutboundTransportPreference::Mixed, Some(_)) => (peer_supports_utp, true),
                (None, OutboundTransportPreference::Mixed, None) => (false, false),
            };

        tokio::spawn(async move {
            let (kind, stream) = if primary_utp && let Some(utp) = utp_handle {
                let Some(utp_res) = dial_with_epoch_guard(
                    is_private,
                    dial_epoch,
                    &mut epoch_rx,
                    PEER_UTP_DIAL_TIMEOUT,
                    utp.connect(addr),
                )
                .await
                else {
                    return;
                };
                match utp_res {
                    Ok(conn_id) => (PeerTransportKind::Utp, PeerStream::from_utp(utp, conn_id)),
                    Err(utp_err) => {
                        if allow_fallback {
                            emit_debug_gated(debug_log.as_ref(), &debug_log_enabled, || {
                                format!(
                                    "peer dial utp failed id={} addr={addr} err={utp_err}; trying tcp",
                                    id.0
                                )
                            });
                            let Some(tcp_res) = dial_with_epoch_guard(
                                is_private,
                                dial_epoch,
                                &mut epoch_rx,
                                PEER_FALLBACK_DIAL_TIMEOUT,
                                transport.connect_tcp(TargetEndpoint::SocketAddr(addr)),
                            )
                            .await
                            else {
                                return;
                            };
                            match tcp_res {
                                Ok(tcp) => (PeerTransportKind::Tcp, PeerStream::Tcp(tcp)),
                                Err(tcp_err) => {
                                    emit_debug_gated(
                                        debug_log.as_ref(),
                                        &debug_log_enabled,
                                        || {
                                            format!(
                                                "peer dial failed id={} addr={addr} utp_err={utp_err} tcp_err={tcp_err}",
                                                id.0
                                            )
                                        },
                                    );
                                    let _ = shard_tx
                                        .send(ShardCmd::PeerDialFailed {
                                            id,
                                            generation,
                                            peer_key,
                                        })
                                        .await;
                                    return;
                                }
                            }
                        } else {
                            emit_debug_gated(debug_log.as_ref(), &debug_log_enabled, || {
                                format!(
                                    "peer dial failed id={} addr={addr} transport=utp err={utp_err}",
                                    id.0
                                )
                            });
                            let _ = shard_tx
                                .send(ShardCmd::PeerDialFailed {
                                    id,
                                    generation,
                                    peer_key,
                                })
                                .await;
                            return;
                        }
                    }
                }
            } else {
                let Some(tcp_res) = dial_with_epoch_guard(
                    is_private,
                    dial_epoch,
                    &mut epoch_rx,
                    PEER_TCP_DIAL_TIMEOUT,
                    transport.connect_tcp(TargetEndpoint::SocketAddr(addr)),
                )
                .await
                else {
                    return;
                };
                match tcp_res {
                    Ok(tcp) => (PeerTransportKind::Tcp, PeerStream::Tcp(tcp)),
                    Err(tcp_err) => {
                        if allow_fallback && let Some(utp) = utp_handle {
                            emit_debug_gated(debug_log.as_ref(), &debug_log_enabled, || {
                                format!(
                                    "peer dial tcp failed id={} addr={addr} err={tcp_err}; trying utp",
                                    id.0
                                )
                            });
                            let Some(utp_res) = dial_with_epoch_guard(
                                is_private,
                                dial_epoch,
                                &mut epoch_rx,
                                PEER_FALLBACK_DIAL_TIMEOUT,
                                utp.connect(addr),
                            )
                            .await
                            else {
                                return;
                            };
                            match utp_res {
                                Ok(conn_id) => {
                                    (PeerTransportKind::Utp, PeerStream::from_utp(utp, conn_id))
                                }
                                Err(utp_err) => {
                                    emit_debug_gated(
                                        debug_log.as_ref(),
                                        &debug_log_enabled,
                                        || {
                                            format!(
                                                "peer dial failed id={} addr={addr} tcp_err={tcp_err} utp_err={utp_err}",
                                                id.0
                                            )
                                        },
                                    );
                                    let _ = shard_tx
                                        .send(ShardCmd::PeerDialFailed {
                                            id,
                                            generation,
                                            peer_key,
                                        })
                                        .await;
                                    return;
                                }
                            }
                        } else {
                            emit_debug_gated(debug_log.as_ref(), &debug_log_enabled, || {
                                format!(
                                    "peer dial failed id={} addr={addr} transport=tcp err={tcp_err}",
                                    id.0
                                )
                            });
                            let _ = shard_tx
                                .send(ShardCmd::PeerDialFailed {
                                    id,
                                    generation,
                                    peer_key,
                                })
                                .await;
                            return;
                        }
                    }
                }
            };

            drop(_half_open);
            if !is_private && *epoch_rx.borrow() != dial_epoch {
                let mut stream = stream;
                stream.abort_local().await;
                return;
            }
            let now_ms = clock.now_ms();
            let driver = match PeerWireDriver::new_outbound(addr.ip(), local_hs, driver_cfg, now_ms)
            {
                Ok(d) => d,
                Err(err) => {
                    emit_debug_gated(debug_log.as_ref(), &debug_log_enabled, || {
                        format!("peer driver init failed id={} addr={addr} err={err}", id.0)
                    });
                    let mut stream = stream;
                    stream.abort_local().await;
                    let _ = shard_tx
                        .send(ShardCmd::PeerDialFailed {
                            id,
                            generation,
                            peer_key,
                        })
                        .await;
                    return;
                }
            };
            let (tx, tx_rx) = mpsc::channel(PEER_TX_CHANNEL_CAP);
            let encrypted = driver.is_encrypted();
            let mse_attempted = driver.mse_attempted();
            let (approval_tx, approval_rx) = oneshot::channel();
            if shard_tx
                .send(ShardCmd::PeerDialConnected {
                    id,
                    generation,
                    public_epoch: dial_epoch,
                    peer_key,
                    addr,
                    transport: kind,
                    encrypted,
                    mse_attempted,
                    tx,
                    approval: approval_tx,
                })
                .await
                .is_err()
            {
                let mut stream = stream;
                stream.abort_local().await;
                return;
            }
            if !matches!(approval_rx.await, Ok(true)) {
                let mut stream = stream;
                stream.abort_local().await;
                return;
            }

            let peer_limiter = rate_limiter.for_peer(id, peer_key);
            run_bound_peer_loop_with_services(
                BoundPeerContext {
                    torrent: id,
                    generation,
                    peer_key,
                    addr,
                    transport_kind: kind,
                },
                stream,
                driver,
                tx_rx,
                inbound_tx,
                clock,
                conn_permit,
                Some(disk),
                Some(peer_limiter),
            )
            .await;
        });
    }
}

async fn dial_with_epoch_guard<F, T, E>(
    is_private: bool,
    dial_epoch: u64,
    epoch_rx: &mut watch::Receiver<u64>,
    dial_timeout: std::time::Duration,
    fut: F,
) -> Option<Result<T, String>>
where
    F: std::future::Future<Output = Result<T, E>>,
    E: std::fmt::Display,
{
    let timed = tokio::time::timeout(dial_timeout, fut);
    if is_private {
        return Some(match timed.await {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err(format!(
                "dial timed out after {} ms",
                dial_timeout.as_millis()
            )),
        });
    }
    if *epoch_rx.borrow_and_update() != dial_epoch {
        return None;
    }
    tokio::select! {
        biased;
        _ = epoch_rx.wait_for(|&ep| ep != dial_epoch) => None,
        res = timed => Some(match res {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err(format!("dial timed out after {} ms", dial_timeout.as_millis())),
        }),
    }
}

fn draw_jitter_delay_ms(range_ms: (u64, u64)) -> u64 {
    let min = range_ms.0.min(range_ms.1);
    let max = range_ms.0.max(range_ms.1);
    if min == max {
        return min;
    }
    let mut buf = [0_u8; 8];
    if getrandom::fill(&mut buf).is_err() {
        return min;
    }
    let val = u64::from_le_bytes(buf);
    let Some(diff) = max.checked_sub(min) else {
        return min;
    };
    let Some(span) = diff.checked_add(1) else {
        // Full `u64` span (`min == 0, max == u64::MAX`): any random `u64` is in-range.
        return val;
    };
    val.checked_rem(span)
        .and_then(|offset| min.checked_add(offset))
        .unwrap_or(min)
}

/// Reads an arbitrary byte slice within a piece directly from [`DiskEngine::read_block`]
/// without acquiring write permits or going through a shard actor.
pub async fn read_torrent_slice(
    disk: &dyn DiskEngine,
    torrent: TorrentId,
    piece: u32,
    begin: u32,
    length: u32,
) -> Result<Vec<u8>, DiskError> {
    if length == 0 {
        return Ok(Vec::new());
    }
    let len_usize = usize::try_from(length).map_err(|_| DiskError::InvalidOffset)?;
    let block_max = u32::try_from(BLOCK_SIZE).unwrap_or(16_384).max(1);
    let mut out = Vec::with_capacity(len_usize);
    let mut offset = begin;
    let mut remaining = length;
    while remaining > 0 {
        let chunk_len = remaining.min(block_max);
        let slab = disk
            .read_block(BlockRef {
                torrent,
                piece,
                offset,
                len: chunk_len,
            })
            .await?;
        let chunk_usize = usize::try_from(chunk_len).map_err(|_| DiskError::InvalidOffset)?;
        let slice = slab
            .as_slice()
            .get(..chunk_usize)
            .ok_or(DiskError::InvalidOffset)?;
        out.extend_from_slice(slice);
        offset = offset
            .checked_add(chunk_len)
            .ok_or(DiskError::InvalidOffset)?;
        remaining = remaining.saturating_sub(chunk_len);
    }
    Ok(out)
}

pub(crate) fn info_hashes_v1_keys(ih: &bt_metainfo::InfoHashSet) -> Vec<InfoHashV1> {
    let mut out = Vec::new();
    if let Some(v1) = ih.v1() {
        out.push(v1);
    }
    if let Some(v2) = ih.v2() {
        let trunc = v2.truncated_v1();
        if !out.contains(&trunc) {
            out.push(trunc);
        }
    }
    out
}

async fn wait_until_opt(clock: &Arc<dyn Clock>, deadline_ms: Option<u64>) {
    match deadline_ms {
        Some(ms) => clock.sleep_until_ms(ms).await,
        None => std::future::pending::<()>().await,
    }
}

#[cfg(test)]
mod h4_tests {
    use super::*;
    use crate::WebSeedConfig;
    use bt_bencode::BencodeValue;
    use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend, StorageBackend};
    use bt_metainfo::parse_torrent;
    use bt_net::{CompartmentPolicy, DnsPolicy, PrivacyPolicy, SimNetHarness, StrictTlsConfig};
    use bt_sim::{SimClock, SimDisk, SimDiskConfig};
    use bt_state::EphemeralStateStore;
    use bt_wire::PeerHandshake;
    use sha1::{Digest, Sha1};
    use std::collections::{BTreeMap, VecDeque};
    use std::net::{IpAddr, Ipv4Addr};

    fn test_metainfo() -> bt_metainfo::TorrentMetainfo {
        let piece_len = 16_384_usize;
        let payload = vec![0xAB_u8; piece_len];
        let digest = Sha1::digest(&payload);
        let mut info = BTreeMap::new();
        info.insert(b"length".to_vec(), BencodeValue::Int(piece_len as i64));
        info.insert(b"name".to_vec(), BencodeValue::Bytes(b"h4.bin".to_vec()));
        info.insert(
            b"piece length".to_vec(),
            BencodeValue::Int(piece_len as i64),
        );
        info.insert(b"pieces".to_vec(), BencodeValue::Bytes(digest.to_vec()));
        let mut root = BTreeMap::new();
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        let raw = bt_bencode::encode_value(&BencodeValue::Dict(root));
        parse_torrent(&raw).unwrap_or_else(|e| panic!("parse_torrent: {e}"))
    }

    #[tokio::test]
    async fn full_peer_tx_rolls_back_queued_request_and_delivers_critical_cmds() {
        let harness = SimNetHarness::new(0x4404);
        harness.add_interface("eth0", vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))]);
        let tls = StrictTlsConfig::with_custom_roots(std::iter::empty())
            .unwrap_or_else(|e| panic!("tls init: {e}"));
        let transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
            CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "eth0",
            tls.clone(),
        ));
        let clock: Arc<dyn Clock> = Arc::new(SimClock::new());
        let backend = Arc::new(SimStorageBackend::new(SimDisk::new(
            SimDiskConfig::default(),
            44,
        )));
        let disk: Arc<dyn SwarmDisk> = Arc::new(BtDiskEngine::with_backend(
            DiskConfig::default(),
            backend as Arc<dyn StorageBackend>,
            Arc::clone(&clock),
        ));
        let state: Arc<dyn StateStore> = Arc::new(EphemeralStateStore::new_locked());
        let (ev_tx, _) = broadcast::channel(16);
        let (meta_tx, _) = mpsc::channel(16);
        let (_epoch_tx, epoch_rx) = watch::channel(0_u64);
        let env = ShardEnv {
            shard_idx: 0,
            local_peer_id: PeerId([4_u8; 20]),
            default_config: SwarmInitConfig::default(),
            outbound_transport: OutboundTransportPreference::Tcp,
            clock: Arc::clone(&clock),
            transport: Arc::clone(&transport),
            utp_handle: None,
            disk,
            state,
            tracker_client: None,
            dht_cmd_tx: None,
            dht_engine: None,
            private_info_hashes: Arc::new(RwLock::new(HashSet::new())),
            lsd_cmd_tx: None,
            webseed_client: WebSeedClient::new(
                transport,
                tls,
                PrivacyPolicy::default(),
                WebSeedConfig::default(),
            ),
            event_tx: ev_tx,
            metadata_notice_tx: meta_tx,
            limiter: ConnectionLimiter::new(16, 8),
            rate_limiter: SessionRateLimiter::new(clock),
            blocklist: Arc::new(RwLock::new(IpBlocklist::new())),
            debug_log: None,
            debug_log_enabled: Arc::new(AtomicBool::new(false)),
            change_seq: Arc::new(AtomicU64::new(0)),
            parser_backend: Arc::new(crate::InProcessParser),
            index: Arc::new(RwLock::new(crate::TorrentIndex::new())),
            active_public_epoch: Arc::new(AtomicU64::new(0)),
            active_public_epoch_rx: epoch_rx,
            initial_public_tracker_key_secret: [0_u8; 32],
            passive_external_ip: Arc::new(parking_lot::Mutex::new(
                bt_net::PassiveExternalIpVoter::default(),
            )),
        };

        let (cmd_tx, cmd_rx) = mpsc::channel(SHARD_CMD_CHANNEL_CAP);
        let (inbound_tx, inbound_rx) = mpsc::channel(SHARD_PEER_INBOUND_CAP);
        let mut shard = SwarmShard {
            env,
            torrents: HashMap::new(),
            wake_heap: BTreeSet::new(),
            wake_by_torrent: HashMap::new(),
            dirty_resume: HashMap::new(),
            next_resume_flush_ms: None,
            in_flight_info_writes: HashMap::new(),
            pending_disk_teardowns: HashMap::new(),
            hash_request_semaphore: Arc::new(Semaphore::new(SHARD_MAX_INFLIGHT_HASH_REQUESTS)),
            ut_metadata_semaphore: Arc::new(Semaphore::new(SHARD_MAX_INFLIGHT_UT_METADATA)),
            ut_metadata_cache: Arc::new(parking_lot::Mutex::new(VecDeque::new())),
            upload_read_semaphore: Arc::new(Semaphore::new(SHARD_MAX_INFLIGHT_UPLOAD_READS)),
            cmd_tx,
            cmd_rx,
            inbound_tx,
            inbound_rx,
            state_op_chain: parking_lot::Mutex::new(StateOpChain::default()),
            last_debug_telemetry_ms: HashMap::new(),
            upload_deferred_torrents: HashSet::new(),
            current_public_epoch: 0,
            public_tracker_key_secret: [0_u8; 32],
        };

        let tid = TorrentId(440);
        let meta = test_metainfo();
        let ih = meta.info_hashes.primary_v1_or_truncated();
        let (mut swarm, _) = TorrentSwarm::from_metainfo(
            SwarmIdentity {
                id: tid,
                generation: 1,
                local_peer_id: PeerId([4_u8; 20]),
                save_path: "/sim/h4".to_owned(),
            },
            meta,
            None,
            Vec::new(),
            SwarmInitConfig::default(),
            &IpBlocklist::new(),
            1_000,
        )
        .unwrap_or_else(|e| panic!("swarm init: {e}"));

        let pk = PeerKey(1);
        let (tx, mut rx) = mpsc::channel(1);
        let _ = swarm.on_peer_connected(
            pk,
            SocketAddr::from(([198, 51, 100, 9], 51_413)),
            PeerTransportKind::Tcp,
            false,
            tx,
            1_010,
        );
        let effects = swarm.on_peer_events(
            pk,
            vec![
                PeerWireEvent::HandshakeCompleted(PeerHandshake::new(ih, PeerId([5_u8; 20]))),
                PeerWireEvent::Have(0),
                PeerWireEvent::Unchoke,
            ],
            &clearnet_policy_for_test(),
            &IpBlocklist::new(),
            1_020,
        );
        assert!(effects.iter().any(|e| matches!(
            e,
            SwarmEffect::SendPeerCmd(
                _,
                PeerTxCmd::QueueRequest {
                    index: 0,
                    begin: 0,
                    ..
                }
            )
        )));
        assert_eq!(
            swarm
                .active_peers
                .get(&pk)
                .map_or(0, |p| p.in_flight_requests),
            1
        );

        shard.torrents.insert(tid, swarm);

        // Fill `peer.tx` (capacity = 1) so every `try_send` returns `Full`.
        let peer_tx = shard
            .torrents
            .get(&tid)
            .and_then(|s| s.active_peers.get(&pk))
            .map(|p| p.tx.clone())
            .unwrap_or_else(|| panic!("peer missing"));
        peer_tx
            .try_send(PeerTxCmd::SendAllowedFast)
            .unwrap_or_else(|e| panic!("prefill failed: {e}"));

        // 1) `QueueRequest` on full channel rolls back reservation in swarm + picker.
        shard.execute_effects(
            tid,
            vec![SwarmEffect::SendPeerCmd(
                pk,
                PeerTxCmd::QueueRequest {
                    index: 0,
                    begin: 0,
                    length: 16_384,
                },
            )],
        );
        let swarm_ref = shard.torrents.get(&tid).unwrap_or_else(|| panic!("swarm"));
        assert_eq!(
            swarm_ref
                .active_peers
                .get(&pk)
                .map_or(99, |p| p.in_flight_requests),
            0,
            "dropped QueueRequest must roll back in_flight_requests"
        );
        assert_eq!(
            swarm_ref.picker.as_ref().map_or(99, |p| p.partial_bytes()),
            0,
            "dropped QueueRequest must abort picker reservation"
        );

        // 2) `SetAmChoking` on full channel uses bounded critical delivery and still arrives.
        shard.execute_effects(
            tid,
            vec![SwarmEffect::SendPeerCmd(pk, PeerTxCmd::SetAmChoking(false))],
        );
        assert!(matches!(rx.recv().await, Some(PeerTxCmd::SendAllowedFast)));
        assert!(matches!(
            rx.recv().await,
            Some(PeerTxCmd::SetAmChoking(false))
        ));

        // 3) Saturating > MAX_CRITICAL_PEER_SENDS_IN_FLIGHT triggers peer Close.
        peer_tx
            .try_send(PeerTxCmd::SendAllowedFast)
            .unwrap_or_else(|e| panic!("prefill2 failed: {e}"));
        let mut flood = Vec::new();
        for _ in 0..=MAX_CRITICAL_PEER_SENDS_IN_FLIGHT {
            flood.push(SwarmEffect::SendPeerCmd(
                pk,
                PeerTxCmd::SetAmInterested(true),
            ));
        }
        shard.execute_effects(tid, flood);
        let mut saw_close = false;
        while let Ok(Some(cmd)) =
            tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv()).await
        {
            if matches!(cmd, PeerTxCmd::Close) {
                saw_close = true;
                break;
            }
        }
        assert!(saw_close, "stalled critical peer channel must emit Close");
    }

    fn clearnet_policy_for_test() -> CompartmentPolicy {
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        }
    }
}
