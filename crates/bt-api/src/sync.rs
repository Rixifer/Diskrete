//! Shared-snapshot monotonic `rid` WebSocket delta-sync engine & 10k-torrent
//! server-side filtered/sorted/searched pagination (`bt-api`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::sync::Arc;

use bt_core::{SessionHandle, SwarmEvent, TorrentStatusSnapshot};
use bt_metainfo::TorrentId;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::ws::{WsOpcode, encode_ws_frame};
use crate::{DeltaSyncFrame, error::hex_encode};

/// Maximum retained revision diffs in the delta journal before falling back to `full_update`.
pub const DEFAULT_MAX_RETAINED_REVISIONS: usize = 512;
/// Hard cap on page size returned by `GET /api/v1/torrents`.
pub const MAX_PAGINATION_LIMIT: usize = 500;
/// Target chunk payload cap (`2 MiB`, strictly `< MAX_WS_FRAME_BYTES`) for chunked WS snapshots.
pub const MAX_WS_SYNC_CHUNK_BYTES: usize = 2 * 1024 * 1024;
/// Maximum dirty torrent IDs refreshed individually before coalescing into a shard-batch reconcile.
const MAX_DIRTY_INCREMENTAL_IDS: usize = 256;
/// Maximum `SwarmEvent`s drained per sync-loop wakeup so shutdown/timers remain responsive.
const MAX_EVENTS_PER_BATCH: usize = 4096;
/// Minimum interval (ms) between periodic full-reconcile safety sweeps.
const FULL_RECONCILE_MIN_INTERVAL_MS: u64 = 5_000;

/// Coarse UI-friendly lifecycle state derived from a [`TorrentStatusSnapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TorrentUiState {
    Paused,
    FetchingMetadata,
    Downloading,
    Seeding,
    Completed,
}

/// Complete serializable torrent view exposed in full snapshots and pagination responses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorrentView {
    pub id: u64,
    pub generation: u64,
    pub name: String,
    pub info_hash_v1: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub info_hash_v2: Option<String>,
    pub save_path: String,
    pub ui_state: TorrentUiState,
    pub is_private: bool,
    pub paused: bool,
    pub metadata_known: bool,
    pub is_finished: bool,
    pub is_seeding: bool,
    pub progress_ppm: u32,
    pub num_pieces: u32,
    pub num_have: u32,
    pub num_flushed: u32,
    pub total_size: u64,
    pub left_bytes: u64,
    #[serde(default)]
    pub download_rate_bps: u64,
    #[serde(default)]
    pub upload_rate_bps: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eta_secs: Option<u64>,
    pub uploaded_delta: u64,
    pub downloaded_delta: u64,
    pub connected_peers: usize,
    pub known_peers: usize,
    pub banned_peers: usize,
    #[serde(default)]
    pub encrypted_peers: usize,
    #[serde(default)]
    pub mse_fallback_peers: usize,
    #[serde(default)]
    pub blocked_internal_peers: u64,
    #[serde(default)]
    pub awaiting_file_selection: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_reason: Option<String>,
    #[serde(default)]
    pub paused_for_exit_change: bool,
    #[serde(default)]
    pub has_unregistered_tracker: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_tracker_domain: Option<String>,
}

impl TorrentView {
    /// Converts a [`TorrentStatusSnapshot`] into a [`TorrentView`].
    #[must_use]
    pub fn from_snapshot(snap: &TorrentStatusSnapshot) -> Self {
        let ui_state = if snap.paused {
            TorrentUiState::Paused
        } else if !snap.metadata_known {
            TorrentUiState::FetchingMetadata
        } else if snap.is_seeding {
            TorrentUiState::Seeding
        } else if snap.is_finished {
            TorrentUiState::Completed
        } else {
            TorrentUiState::Downloading
        };

        let progress_ppm = if snap.total_size == 0 {
            if snap.is_finished || snap.is_seeding {
                1_000_000
            } else {
                0
            }
        } else {
            let done = snap.total_size.saturating_sub(snap.left_bytes);
            let scaled = done
                .saturating_mul(1_000_000)
                .checked_div(snap.total_size)
                .unwrap_or(0);
            u32::try_from(scaled).unwrap_or(1_000_000).min(1_000_000)
        };

        Self {
            id: snap.id.0,
            generation: snap.generation,
            name: snap.name.clone(),
            info_hash_v1: hex_encode(&snap.info_hashes.primary_v1_or_truncated().0),
            info_hash_v2: snap.info_hashes.v2().map(|v2| hex_encode(&v2.0)),
            save_path: snap.save_path.clone(),
            ui_state,
            is_private: snap.is_private,
            paused: snap.paused,
            metadata_known: snap.metadata_known,
            is_finished: snap.is_finished,
            is_seeding: snap.is_seeding,
            progress_ppm,
            num_pieces: snap.num_pieces,
            num_have: snap.num_have,
            num_flushed: snap.num_flushed,
            total_size: snap.total_size,
            left_bytes: snap.left_bytes,
            download_rate_bps: snap.download_rate_bps,
            upload_rate_bps: snap.upload_rate_bps,
            eta_secs: snap.eta_secs,
            uploaded_delta: snap.uploaded_delta,
            downloaded_delta: snap.downloaded_delta,
            connected_peers: snap.connected_peers,
            known_peers: snap.known_peers,
            banned_peers: snap.banned_peers,
            encrypted_peers: snap.encrypted_peers,
            mse_fallback_peers: snap.mse_fallback_peers,
            blocked_internal_peers: snap.blocked_internal_peers,
            awaiting_file_selection: snap.awaiting_file_selection,
            quarantine_reason: snap.quarantine_reason.clone(),
            paused_for_exit_change: snap.paused_for_exit_change,
            has_unregistered_tracker: snap.has_unregistered_tracker,
            primary_tracker_domain: snap.primary_tracker_domain.clone(),
        }
    }
}

/// Minimal per-field diff emitted inside `DeltaSyncPacket::patches`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorrentPatch {
    pub id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub save_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ui_state: Option<TorrentUiState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paused: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata_known: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_finished: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_seeding: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress_ppm: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub num_pieces: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub num_have: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub num_flushed: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub left_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_rate_bps: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upload_rate_bps: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eta_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eta_cleared: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uploaded_delta: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub downloaded_delta: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connected_peers: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub known_peers: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub banned_peers: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_peers: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mse_fallback_peers: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked_internal_peers: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub awaiting_file_selection: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quarantine_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quarantine_cleared: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paused_for_exit_change: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_unregistered_tracker: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_tracker_domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_tracker_domain_cleared: Option<bool>,
}

impl TorrentPatch {
    fn from_diff(old: &TorrentView, new: &TorrentView) -> Option<Self> {
        if old == new {
            return None;
        }
        let eta_changed = old.eta_secs != new.eta_secs;
        let quarantine_changed = old.quarantine_reason != new.quarantine_reason;
        let tracker_domain_changed = old.primary_tracker_domain != new.primary_tracker_domain;
        Some(Self {
            id: new.id,
            name: (old.name != new.name).then(|| new.name.clone()),
            save_path: (old.save_path != new.save_path).then(|| new.save_path.clone()),
            ui_state: (old.ui_state != new.ui_state).then_some(new.ui_state),
            paused: (old.paused != new.paused).then_some(new.paused),
            metadata_known: (old.metadata_known != new.metadata_known)
                .then_some(new.metadata_known),
            is_finished: (old.is_finished != new.is_finished).then_some(new.is_finished),
            is_seeding: (old.is_seeding != new.is_seeding).then_some(new.is_seeding),
            progress_ppm: (old.progress_ppm != new.progress_ppm).then_some(new.progress_ppm),
            num_pieces: (old.num_pieces != new.num_pieces).then_some(new.num_pieces),
            num_have: (old.num_have != new.num_have).then_some(new.num_have),
            num_flushed: (old.num_flushed != new.num_flushed).then_some(new.num_flushed),
            total_size: (old.total_size != new.total_size).then_some(new.total_size),
            left_bytes: (old.left_bytes != new.left_bytes).then_some(new.left_bytes),
            download_rate_bps: (old.download_rate_bps != new.download_rate_bps)
                .then_some(new.download_rate_bps),
            upload_rate_bps: (old.upload_rate_bps != new.upload_rate_bps)
                .then_some(new.upload_rate_bps),
            eta_secs: if eta_changed { new.eta_secs } else { None },
            eta_cleared: (eta_changed && new.eta_secs.is_none()).then_some(true),
            uploaded_delta: (old.uploaded_delta != new.uploaded_delta)
                .then_some(new.uploaded_delta),
            downloaded_delta: (old.downloaded_delta != new.downloaded_delta)
                .then_some(new.downloaded_delta),
            connected_peers: (old.connected_peers != new.connected_peers)
                .then_some(new.connected_peers),
            known_peers: (old.known_peers != new.known_peers).then_some(new.known_peers),
            banned_peers: (old.banned_peers != new.banned_peers).then_some(new.banned_peers),
            encrypted_peers: (old.encrypted_peers != new.encrypted_peers)
                .then_some(new.encrypted_peers),
            mse_fallback_peers: (old.mse_fallback_peers != new.mse_fallback_peers)
                .then_some(new.mse_fallback_peers),
            blocked_internal_peers: (old.blocked_internal_peers != new.blocked_internal_peers)
                .then_some(new.blocked_internal_peers),
            awaiting_file_selection: (old.awaiting_file_selection != new.awaiting_file_selection)
                .then_some(new.awaiting_file_selection),
            quarantine_reason: if quarantine_changed {
                new.quarantine_reason.clone()
            } else {
                None
            },
            quarantine_cleared: (quarantine_changed && new.quarantine_reason.is_none())
                .then_some(true),
            paused_for_exit_change: (old.paused_for_exit_change != new.paused_for_exit_change)
                .then_some(new.paused_for_exit_change),
            has_unregistered_tracker: (old.has_unregistered_tracker
                != new.has_unregistered_tracker)
                .then_some(new.has_unregistered_tracker),
            primary_tracker_domain: if tracker_domain_changed {
                new.primary_tracker_domain.clone()
            } else {
                None
            },
            primary_tracker_domain_cleared: (tracker_domain_changed
                && new.primary_tracker_domain.is_none())
            .then_some(true),
        })
    }
}

/// Session-wide aggregate counters included in every status & WebSocket sync frame.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerStatsView {
    pub rid: u64,
    pub total_torrents: usize,
    pub active_torrents: usize,
    pub paused_torrents: usize,
    pub seeding_torrents: usize,
    pub connected_peers: usize,
    pub total_uploaded: u64,
    pub total_downloaded: u64,
    #[serde(default)]
    pub encrypted_peers: usize,
    #[serde(default)]
    pub mse_fallback_peers: usize,
    #[serde(default)]
    pub blocked_internal_peers: u64,
    #[serde(default)]
    pub total_download_rate_bps: u64,
    #[serde(default)]
    pub total_upload_rate_bps: u64,
}

impl ServerStatsView {
    fn from_torrents(rid: u64, items: &BTreeMap<u64, TorrentView>) -> Self {
        let mut stats = Self {
            rid,
            total_torrents: items.len(),
            ..Self::default()
        };
        for t in items.values() {
            add_view_counters(&mut stats, t);
        }
        stats
    }
}

#[inline]
fn add_view_counters(stats: &mut ServerStatsView, t: &TorrentView) {
    if t.paused {
        stats.paused_torrents = stats.paused_torrents.saturating_add(1);
    } else {
        stats.active_torrents = stats.active_torrents.saturating_add(1);
    }
    if t.is_seeding && !t.paused {
        stats.seeding_torrents = stats.seeding_torrents.saturating_add(1);
    }
    stats.connected_peers = stats.connected_peers.saturating_add(t.connected_peers);
    stats.total_uploaded = stats.total_uploaded.saturating_add(t.uploaded_delta);
    stats.total_downloaded = stats.total_downloaded.saturating_add(t.downloaded_delta);
    stats.encrypted_peers = stats.encrypted_peers.saturating_add(t.encrypted_peers);
    stats.mse_fallback_peers = stats
        .mse_fallback_peers
        .saturating_add(t.mse_fallback_peers);
    stats.blocked_internal_peers = stats
        .blocked_internal_peers
        .saturating_add(t.blocked_internal_peers);
    stats.total_download_rate_bps = stats
        .total_download_rate_bps
        .saturating_add(t.download_rate_bps);
    stats.total_upload_rate_bps = stats
        .total_upload_rate_bps
        .saturating_add(t.upload_rate_bps);
}

#[inline]
fn add_view_to_stats(stats: &mut ServerStatsView, t: &TorrentView) {
    stats.total_torrents = stats.total_torrents.saturating_add(1);
    add_view_counters(stats, t);
}

#[inline]
fn sub_view_from_stats(stats: &mut ServerStatsView, t: &TorrentView) {
    stats.total_torrents = stats.total_torrents.saturating_sub(1);
    if t.paused {
        stats.paused_torrents = stats.paused_torrents.saturating_sub(1);
    } else {
        stats.active_torrents = stats.active_torrents.saturating_sub(1);
    }
    if t.is_seeding && !t.paused {
        stats.seeding_torrents = stats.seeding_torrents.saturating_sub(1);
    }
    stats.connected_peers = stats.connected_peers.saturating_sub(t.connected_peers);
    stats.total_uploaded = stats.total_uploaded.saturating_sub(t.uploaded_delta);
    stats.total_downloaded = stats.total_downloaded.saturating_sub(t.downloaded_delta);
    stats.encrypted_peers = stats.encrypted_peers.saturating_sub(t.encrypted_peers);
    stats.mse_fallback_peers = stats
        .mse_fallback_peers
        .saturating_sub(t.mse_fallback_peers);
    stats.blocked_internal_peers = stats
        .blocked_internal_peers
        .saturating_sub(t.blocked_internal_peers);
    stats.total_download_rate_bps = stats
        .total_download_rate_bps
        .saturating_sub(t.download_rate_bps);
    stats.total_upload_rate_bps = stats
        .total_upload_rate_bps
        .saturating_sub(t.upload_rate_bps);
}

#[inline]
fn is_potentially_active(t: &TorrentView) -> bool {
    (!t.paused && !t.is_finished)
        || !t.metadata_known
        || t.connected_peers > 0
        || t.download_rate_bps > 0
        || t.upload_rate_bps > 0
        || t.num_flushed < t.num_have
}

/// Pre-serialized sync packet chunk keyed by revision `rid` for zero-re-serialization
/// WebSocket broadcasts across multiple connected clients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedSyncChunk {
    pub rid: u64,
    pub packet: Arc<DeltaSyncPacket>,
    pub json: Arc<str>,
    pub ws_frame: Arc<[u8]>,
}

impl CachedSyncChunk {
    /// Returns the pre-serialized UTF-8 JSON payload bytes.
    #[must_use]
    pub fn json_bytes(&self) -> &[u8] {
        self.json.as_bytes()
    }

    fn from_packet(pkt: DeltaSyncPacket) -> Self {
        let rid = pkt.frame.rid;
        let json_str = serde_json::to_string(&pkt).unwrap_or_else(|_| "{}".to_owned());
        let ws_frame =
            Arc::<[u8]>::from(encode_ws_frame(WsOpcode::Text, json_str.as_bytes(), None));
        Self {
            rid,
            packet: Arc::new(pkt),
            json: Arc::from(json_str),
            ws_frame,
        }
    }
}

#[derive(Clone, Debug)]
struct CachedFullSync {
    rid: u64,
    chunks: Vec<CachedSyncChunk>,
}

/// Wire JSON payload wrapping [`DeltaSyncFrame`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaSyncPacket {
    #[serde(flatten)]
    pub frame: DeltaSyncFrame,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub torrents: Vec<TorrentView>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub patches: Vec<TorrentPatch>,
    pub server_stats: ServerStatsView,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_total: Option<u32>,
}

#[derive(Clone, Debug)]
struct RevisionDelta {
    rid: u64,
    changed_ids: BTreeSet<u64>,
    removed_ids: BTreeSet<u64>,
    base_before_rev: BTreeMap<u64, TorrentView>,
}

#[derive(Debug)]
struct SnapshotInner {
    rid: u64,
    synced_session_seq: Option<u64>,
    torrents: BTreeMap<u64, TorrentView>,
    active_ids: BTreeSet<u64>,
    cached_stats: ServerStatsView,
    cached_full_chunks: Option<Arc<CachedFullSync>>,
    history: VecDeque<RevisionDelta>,
    max_history: usize,
}

/// Filter category for paginated torrent list queries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TorrentFilter {
    #[default]
    All,
    Active,
    Downloading,
    Seeding,
    Paused,
    Completed,
    Unregistered,
}

/// Sort key for paginated torrent list queries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TorrentSortField {
    #[default]
    Id,
    Name,
    Size,
    Progress,
    LeftBytes,
    Downloaded,
    Uploaded,
    Peers,
}

/// Server-side filtering, searching, sorting, and pagination query parameters.
#[derive(Clone, Debug, Default)]
pub struct TorrentListQuery {
    pub filter: TorrentFilter,
    pub search: Option<String>,
    pub tracker_domain: Option<String>,
    pub sort: TorrentSortField,
    pub descending: bool,
    pub offset: usize,
    pub limit: usize,
}

/// Paginated subset of torrents returned by `GET /api/v1/torrents`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaginatedTorrentsResponse {
    pub rid: u64,
    pub total_torrents: usize,
    pub total_matching: usize,
    pub offset: usize,
    pub limit: usize,
    pub items: Vec<TorrentView>,
}

/// Thread-safe shared snapshot + monotonic `rid` delta-sync engine shared across
/// HTTP REST endpoints and all WebSocket subscribers.
pub struct SharedSnapshotStore {
    inner: RwLock<SnapshotInner>,
    refresh_lock: tokio::sync::Mutex<()>,
    rid_tx: watch::Sender<u64>,
}

impl Default for SharedSnapshotStore {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_RETAINED_REVISIONS)
    }
}

impl SharedSnapshotStore {
    /// Creates an empty shared snapshot store starting at monotonic revision `rid = 1`.
    #[must_use]
    pub fn new(max_history: usize) -> Self {
        let (rid_tx, _) = watch::channel(1_u64);
        Self {
            inner: RwLock::new(SnapshotInner {
                rid: 1,
                synced_session_seq: None,
                torrents: BTreeMap::new(),
                active_ids: BTreeSet::new(),
                cached_stats: ServerStatsView {
                    rid: 1,
                    ..ServerStatsView::default()
                },
                cached_full_chunks: None,
                history: VecDeque::new(),
                max_history: max_history.max(16),
            }),
            refresh_lock: tokio::sync::Mutex::new(()),
            rid_tx,
        }
    }

    /// Returns the current monotonic revision ID.
    #[must_use]
    pub fn current_rid(&self) -> u64 {
        self.inner.read().rid
    }

    /// Subscribes to monotonic `rid` revision bumps for WebSocket push loops.
    #[must_use]
    pub fn subscribe_rid(&self) -> watch::Receiver<u64> {
        self.rid_tx.subscribe()
    }

    /// Queries the live [`SessionHandle`] across shards and commits an atomic revision
    /// bump only if one or more torrents were added, modified, or removed.
    pub async fn refresh_from_session(&self, session: &SessionHandle) -> u64 {
        let _refresh_guard = self.refresh_lock.lock().await;
        let seq = session.change_seq();
        {
            let guard = self.inner.read();
            if let Some(prev_seq) = guard.synced_session_seq
                && seq <= prev_seq
            {
                return guard.rid;
            }
        }
        let snapshots = session.list_torrents().await;
        let views: Vec<TorrentView> = snapshots.iter().map(TorrentView::from_snapshot).collect();
        self.apply_snapshot_internal(views, Some(seq))
    }

    /// Replaces the current materialized snapshot with `views`, bumping monotonic `rid`
    /// and recording minimal diff metadata if any item changed or disappeared.
    pub fn apply_snapshot(&self, views: impl IntoIterator<Item = TorrentView>) -> u64 {
        self.apply_snapshot_internal(views, None)
    }

    /// Incrementally applies dirty `upserts` and `removed_ids` to the materialized snapshot in
    /// `O(D log N)` time without scanning or cloning unchanged torrents.
    pub fn apply_dirty_views(
        &self,
        upserts: impl IntoIterator<Item = TorrentView>,
        removed_ids: impl IntoIterator<Item = TorrentId>,
    ) -> u64 {
        let upsert_map: BTreeMap<u64, TorrentView> =
            upserts.into_iter().map(|v| (v.id, v)).collect();
        let remove_candidates: BTreeSet<u64> = removed_ids.into_iter().map(|id| id.0).collect();
        if upsert_map.is_empty() && remove_candidates.is_empty() {
            return self.current_rid();
        }

        let new_rid = {
            let mut guard = self.inner.write();
            let inner = &mut *guard;
            let mut changed_ids = BTreeSet::new();
            let mut removed_set = BTreeSet::new();
            let mut base_before_rev = BTreeMap::new();
            let mut next_stats = inner.cached_stats.clone();

            for (id, new_view) in upsert_map {
                if remove_candidates.contains(&id) {
                    continue;
                }
                let active = is_potentially_active(&new_view);
                let mut changed = false;
                match inner.torrents.get_mut(&id) {
                    Some(old_view) if *old_view == new_view => {}
                    Some(old_view) => {
                        changed = true;
                        changed_ids.insert(id);
                        base_before_rev.insert(id, old_view.clone());
                        sub_view_from_stats(&mut next_stats, old_view);
                        add_view_to_stats(&mut next_stats, &new_view);
                        *old_view = new_view;
                    }
                    None => {
                        changed = true;
                        changed_ids.insert(id);
                        add_view_to_stats(&mut next_stats, &new_view);
                        inner.torrents.insert(id, new_view);
                    }
                }
                if changed {
                    if active {
                        inner.active_ids.insert(id);
                    } else {
                        inner.active_ids.remove(&id);
                    }
                }
            }

            for id in remove_candidates {
                if let Some(old_view) = inner.torrents.remove(&id) {
                    removed_set.insert(id);
                    inner.active_ids.remove(&id);
                    sub_view_from_stats(&mut next_stats, &old_view);
                }
            }

            if changed_ids.is_empty() && removed_set.is_empty() {
                return guard.rid;
            }

            guard.rid = guard.rid.saturating_add(1);
            let rev_rid = guard.rid;
            next_stats.rid = rev_rid;
            guard.cached_stats = next_stats;
            guard.cached_full_chunks = None;
            let rev = RevisionDelta {
                rid: rev_rid,
                changed_ids,
                removed_ids: removed_set,
                base_before_rev,
            };
            guard.history.push_back(rev);
            while guard.history.len() > guard.max_history {
                guard.history.pop_front();
            }
            rev_rid
        };
        let _ = self.rid_tx.send(new_rid);
        new_rid
    }

    /// Incrementally fetches status snapshots only for `dirty_ids` and applies `removed_ids`.
    /// Falls back to a full `refresh_from_session` when the dirty batch exceeds
    /// `MAX_DIRTY_INCREMENTAL_IDS`.
    pub async fn refresh_dirty_from_session(
        &self,
        session: &SessionHandle,
        dirty_ids: &BTreeSet<TorrentId>,
        removed_ids: &BTreeSet<TorrentId>,
    ) -> u64 {
        if dirty_ids.is_empty() && removed_ids.is_empty() {
            return self.current_rid();
        }
        if dirty_ids.len().saturating_add(removed_ids.len()) > MAX_DIRTY_INCREMENTAL_IDS {
            return self.refresh_from_session(session).await;
        }

        let _refresh_guard = self.refresh_lock.lock().await;
        let seq = session.change_seq();
        {
            let guard = self.inner.read();
            if let Some(prev_seq) = guard.synced_session_seq
                && seq <= prev_seq
            {
                return guard.rid;
            }
        }

        let mut upserts = Vec::with_capacity(dirty_ids.len());
        let mut final_removed = BTreeSet::new();
        for &id in dirty_ids {
            if let Some(snap) = session.torrent_status(id).await {
                upserts.push(TorrentView::from_snapshot(&snap));
            } else {
                final_removed.insert(id);
            }
        }
        for &id in removed_ids {
            if !dirty_ids.contains(&id) {
                final_removed.insert(id);
            }
        }

        self.apply_dirty_views(upserts, final_removed)
    }

    /// Returns up to `limit` torrent IDs that are currently active or transitioning and thus
    /// require rate/progress polling even without discrete `SwarmEvent` emissions.
    #[must_use]
    pub fn active_torrent_ids(&self, limit: usize) -> BTreeSet<TorrentId> {
        self.inner
            .read()
            .active_ids
            .iter()
            .take(limit)
            .copied()
            .map(TorrentId)
            .collect()
    }

    fn apply_snapshot_internal(
        &self,
        views: impl IntoIterator<Item = TorrentView>,
        session_seq: Option<u64>,
    ) -> u64 {
        let next_map: BTreeMap<u64, TorrentView> = views.into_iter().map(|v| (v.id, v)).collect();
        let new_rid = {
            let mut guard = self.inner.write();
            if let Some(new_seq) = session_seq {
                if let Some(prev_seq) = guard.synced_session_seq
                    && new_seq <= prev_seq
                {
                    return guard.rid;
                }
                guard.synced_session_seq = Some(new_seq);
            }
            let mut changed_ids = BTreeSet::new();
            let mut removed_ids = BTreeSet::new();
            let mut base_before_rev = BTreeMap::new();

            for (&id, old_view) in &guard.torrents {
                match next_map.get(&id) {
                    Some(new_view) if new_view != old_view => {
                        changed_ids.insert(id);
                        base_before_rev.insert(id, old_view.clone());
                    }
                    None => {
                        removed_ids.insert(id);
                    }
                    _ => {}
                }
            }
            for id in next_map.keys() {
                if !guard.torrents.contains_key(id) {
                    changed_ids.insert(*id);
                }
            }

            if changed_ids.is_empty() && removed_ids.is_empty() {
                return guard.rid;
            }

            guard.rid = guard.rid.saturating_add(1);
            let rev_rid = guard.rid;
            let rev = RevisionDelta {
                rid: rev_rid,
                changed_ids,
                removed_ids,
                base_before_rev,
            };
            guard.history.push_back(rev);
            while guard.history.len() > guard.max_history {
                guard.history.pop_front();
            }
            guard.active_ids = next_map
                .iter()
                .filter_map(|(&id, v)| is_potentially_active(v).then_some(id))
                .collect();
            guard.cached_stats = ServerStatsView::from_torrents(rev_rid, &next_map);
            guard.cached_full_chunks = None;
            guard.torrents = next_map;
            rev_rid
        };
        let _ = self.rid_tx.send(new_rid);
        new_rid
    }

    /// Spawns a background event-driven refresh loop that applies [`SwarmEvent`] dirty torrent
    /// IDs incrementally with a 250 ms coalesce debounce, polls only active torrents on `tick_ms`,
    /// and runs a bounded periodic full-reconcile fallback for safety.
    #[must_use]
    pub fn spawn_session_sync_loop(
        self: &Arc<Self>,
        session: SessionHandle,
        mut shutdown_rx: watch::Receiver<bool>,
        tick_ms: u64,
    ) -> tokio::task::JoinHandle<()> {
        let store = Arc::clone(self);
        tokio::spawn(async move {
            let _ = store.refresh_from_session(&session).await;
            let mut events = session.subscribe_events();
            let interval_dur = std::time::Duration::from_millis(tick_ms.max(50));
            let debounce_dur = std::time::Duration::from_millis(tick_ms.max(250));
            let reconcile_dur = std::time::Duration::from_millis(
                tick_ms
                    .saturating_mul(20)
                    .max(FULL_RECONCILE_MIN_INTERVAL_MS),
            );
            let mut debounce_deadline: Option<tokio::time::Instant> = None;
            let mut next_reconcile_at = tokio::time::Instant::now()
                .checked_add(reconcile_dur)
                .unwrap_or_else(tokio::time::Instant::now);
            let mut dirty_ids: BTreeSet<TorrentId> = BTreeSet::new();
            let mut removed_ids: BTreeSet<TorrentId> = BTreeSet::new();
            let mut needs_full_reconcile = false;
            let mut last_seen_seq = session.change_seq();

            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    () = async {
                        if let Some(deadline) = debounce_deadline {
                            tokio::time::sleep_until(deadline).await;
                        } else {
                            core::future::pending::<()>().await;
                        }
                    }, if debounce_deadline.is_some() => {
                        debounce_deadline = None;
                        if core::mem::take(&mut needs_full_reconcile) {
                            dirty_ids.clear();
                            removed_ids.clear();
                            let _ = store.refresh_from_session(&session).await;
                            next_reconcile_at = tokio::time::Instant::now()
                                .checked_add(reconcile_dur)
                                .unwrap_or_else(tokio::time::Instant::now);
                        } else {
                            let batch_dirty = core::mem::take(&mut dirty_ids);
                            let batch_removed = core::mem::take(&mut removed_ids);
                            let _ = store
                                .refresh_dirty_from_session(&session, &batch_dirty, &batch_removed)
                                .await;
                        }
                        last_seen_seq = session.change_seq();
                    }
                    ev = events.recv() => {
                        let mut channel_closed = false;
                        match ev {
                            Ok(ev) => {
                                record_swarm_event(ev, &mut dirty_ids, &mut removed_ids);
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                                needs_full_reconcile = true;
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                channel_closed = true;
                            }
                        }

                        // Coalesce burst notifications (e.g., batch torrent startup / 50 PiecePassed/s).
                        let mut drained = 0_usize;
                        while !channel_closed && drained < MAX_EVENTS_PER_BATCH {
                            match events.try_recv() {
                                Ok(ev) => {
                                    record_swarm_event(ev, &mut dirty_ids, &mut removed_ids);
                                    drained = drained.saturating_add(1);
                                }
                                Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => {
                                    needs_full_reconcile = true;
                                    break;
                                }
                                Err(tokio::sync::broadcast::error::TryRecvError::Empty) => break,
                                Err(tokio::sync::broadcast::error::TryRecvError::Closed) => {
                                    channel_closed = true;
                                }
                            }
                        }

                        if !needs_full_reconcile
                            && dirty_ids.len().saturating_add(removed_ids.len())
                                > MAX_DIRTY_INCREMENTAL_IDS
                        {
                            needs_full_reconcile = true;
                            dirty_ids.clear();
                            removed_ids.clear();
                        }

                        let has_pending =
                            needs_full_reconcile || !dirty_ids.is_empty() || !removed_ids.is_empty();
                        if has_pending && debounce_deadline.is_none() {
                            debounce_deadline =
                                tokio::time::Instant::now().checked_add(debounce_dur);
                        }
                        if channel_closed {
                            if debounce_deadline.take().is_some() {
                                if core::mem::take(&mut needs_full_reconcile) {
                                    let _ = store.refresh_from_session(&session).await;
                                } else {
                                    let batch_dirty = core::mem::take(&mut dirty_ids);
                                    let batch_removed = core::mem::take(&mut removed_ids);
                                    let _ = store
                                        .refresh_dirty_from_session(
                                            &session,
                                            &batch_dirty,
                                            &batch_removed,
                                        )
                                        .await;
                                }
                            }
                            break;
                        }
                    }
                    () = tokio::time::sleep_until(next_reconcile_at) => {
                        next_reconcile_at = tokio::time::Instant::now()
                            .checked_add(reconcile_dur)
                            .unwrap_or_else(tokio::time::Instant::now);
                        if debounce_deadline.is_some() {
                            needs_full_reconcile = true;
                        } else {
                            let _ = store.refresh_from_session(&session).await;
                            last_seen_seq = session.change_seq();
                        }
                    }
                    () = tokio::time::sleep(interval_dur), if debounce_deadline.is_none() => {
                        let seq = session.change_seq();
                        if seq != last_seen_seq {
                            last_seen_seq = seq;
                            let active = store.active_torrent_ids(
                                MAX_DIRTY_INCREMENTAL_IDS.saturating_add(1),
                            );
                            if !active.is_empty() {
                                if active.len() <= MAX_DIRTY_INCREMENTAL_IDS {
                                    let empty_removed = BTreeSet::new();
                                    let _ = store
                                        .refresh_dirty_from_session(
                                            &session,
                                            &active,
                                            &empty_removed,
                                        )
                                        .await;
                                } else {
                                    let _ = store.refresh_from_session(&session).await;
                                    next_reconcile_at = tokio::time::Instant::now()
                                        .checked_add(reconcile_dur)
                                        .unwrap_or_else(tokio::time::Instant::now);
                                }
                            }
                        }
                    }
                }
            }
        })
    }

    /// Returns aggregate server stats for `GET /api/v1/status`.
    #[must_use]
    pub fn server_stats(&self) -> ServerStatsView {
        self.inner.read().cached_stats.clone()
    }

    /// Looks up a single torrent snapshot by ID.
    #[must_use]
    pub fn get_torrent(&self, id: TorrentId) -> Option<TorrentView> {
        self.inner.read().torrents.get(&id.0).cloned()
    }

    /// Returns all currently tracked torrent views (unpaginated, sorted by ID).
    #[must_use]
    pub fn all_torrents(&self) -> Vec<TorrentView> {
        self.inner.read().torrents.values().cloned().collect()
    }

    /// Returns `true` if `since_rid` requires a `full_update` resync (0, future rid, or evicted from history).
    #[must_use]
    pub fn is_full_update_needed(&self, since_rid: u64) -> bool {
        let guard = self.inner.read();
        let cur_rid = guard.rid;
        if since_rid == cur_rid {
            return false;
        }
        let oldest_base_rid = guard
            .history
            .front()
            .map_or(cur_rid, |h| h.rid.saturating_sub(1));
        since_rid == 0 || since_rid > cur_rid || since_rid < oldest_base_rid
    }

    /// Computes either a `full_update` snapshot (when `since_rid == 0`, out of journal bounds,
    /// or `since_rid > current_rid`) or a minimal delta diff packet from `since_rid` to `current_rid`.
    #[must_use]
    pub fn build_sync_packet(&self, since_rid: u64) -> DeltaSyncPacket {
        let guard = self.inner.read();
        let cur_rid = guard.rid;
        let stats = guard.cached_stats.clone();

        if since_rid == cur_rid {
            return DeltaSyncPacket {
                frame: DeltaSyncFrame {
                    rid: cur_rid,
                    full_update: false,
                    removed: Vec::new(),
                },
                torrents: Vec::new(),
                patches: Vec::new(),
                server_stats: stats,
                chunk_index: None,
                chunk_total: None,
            };
        }

        let oldest_base_rid = guard
            .history
            .front()
            .map_or(cur_rid, |h| h.rid.saturating_sub(1));
        if since_rid == 0 || since_rid > cur_rid || since_rid < oldest_base_rid {
            return DeltaSyncPacket {
                frame: DeltaSyncFrame {
                    rid: cur_rid,
                    full_update: true,
                    removed: Vec::new(),
                },
                torrents: guard.torrents.values().cloned().collect(),
                patches: Vec::new(),
                server_stats: stats,
                chunk_index: None,
                chunk_total: None,
            };
        }

        // Coalesce minimal field diffs across revisions `(since_rid + 1)..=cur_rid`.
        let mut all_touched = BTreeSet::new();
        let mut removed_set = BTreeSet::new();
        let mut earliest_base: BTreeMap<u64, TorrentView> = BTreeMap::new();

        for rev in &guard.history {
            if rev.rid <= since_rid {
                continue;
            }
            for &id in &rev.changed_ids {
                all_touched.insert(id);
                removed_set.remove(&id);
                if !earliest_base.contains_key(&id)
                    && let Some(old_v) = rev.base_before_rev.get(&id)
                {
                    earliest_base.insert(id, old_v.clone());
                }
            }
            for &id in &rev.removed_ids {
                all_touched.remove(&id);
                removed_set.insert(id);
            }
        }

        let mut added_torrents = Vec::new();
        let mut patches = Vec::new();
        for id in all_touched {
            if let Some(cur_view) = guard.torrents.get(&id) {
                if let Some(base_view) = earliest_base.get(&id) {
                    if let Some(patch) = TorrentPatch::from_diff(base_view, cur_view) {
                        patches.push(patch);
                    }
                } else {
                    added_torrents.push(cur_view.clone());
                }
            }
        }
        let removed: Vec<TorrentId> = removed_set
            .into_iter()
            .filter(|id| !guard.torrents.contains_key(id))
            .map(TorrentId)
            .collect();

        DeltaSyncPacket {
            frame: DeltaSyncFrame {
                rid: cur_rid,
                full_update: false,
                removed,
            },
            torrents: added_torrents,
            patches,
            server_stats: stats,
            chunk_index: None,
            chunk_total: None,
        }
    }

    /// Splits a sync response across one or more bounded [`DeltaSyncPacket`] frames so every
    /// serialized JSON frame remains strictly under `MAX_WS_FRAME_BYTES` (even for 10k+ torrents).
    #[must_use]
    pub fn build_sync_packets(&self, since_rid: u64) -> Vec<DeltaSyncPacket> {
        if self.is_full_update_needed(since_rid) {
            let cached = self.get_or_build_full_chunks();
            return cached.chunks.iter().map(|c| (*c.packet).clone()).collect();
        }
        self.build_delta_sync_packets(since_rid)
    }

    /// Returns cached pre-serialized JSON chunk frames (`Arc<str>`, `Arc<[u8]>` WS frame, and
    /// `Arc<DeltaSyncPacket>`) keyed by revision `rid`. Multiple clients requesting `full_update`
    /// (`since_rid == 0` or out-of-history) at the same `rid` reuse the exact cached serialized
    /// frames without re-serializing or cloning the catalog.
    #[must_use]
    pub fn build_cached_sync_chunks(&self, since_rid: u64) -> Vec<CachedSyncChunk> {
        if self.is_full_update_needed(since_rid) {
            return self.get_or_build_full_chunks().chunks.clone();
        }
        self.build_delta_sync_packets(since_rid)
            .into_iter()
            .map(CachedSyncChunk::from_packet)
            .collect()
    }

    fn get_or_build_full_chunks(&self) -> Arc<CachedFullSync> {
        {
            let guard = self.inner.read();
            if let Some(ref cached) = guard.cached_full_chunks
                && cached.rid == guard.rid
            {
                return Arc::clone(cached);
            }
        }
        let mut guard = self.inner.write();
        if let Some(ref cached) = guard.cached_full_chunks
            && cached.rid == guard.rid
        {
            return Arc::clone(cached);
        }
        let built = build_full_sync_cache_locked(&guard);
        guard.cached_full_chunks = Some(Arc::clone(&built));
        built
    }

    fn build_delta_sync_packets(&self, since_rid: u64) -> Vec<DeltaSyncPacket> {
        let mut base = self.build_sync_packet(since_rid);
        base.chunk_index = None;
        base.chunk_total = None;
        if let Ok(encoded) = serde_json::to_vec(&base)
            && encoded.len() <= MAX_WS_SYNC_CHUNK_BYTES
        {
            return vec![base];
        }

        let rid = base.frame.rid;
        let full_update = base.frame.full_update;
        let removed = core::mem::take(&mut base.frame.removed);
        let all_torrents = core::mem::take(&mut base.torrents);
        let all_patches = core::mem::take(&mut base.patches);
        let stats = base.server_stats;

        let mut chunks: Vec<DeltaSyncPacket> = Vec::new();
        let make_shell = |is_first: bool| -> DeltaSyncPacket {
            DeltaSyncPacket {
                frame: DeltaSyncFrame {
                    rid,
                    full_update: if is_first { full_update } else { false },
                    removed: if is_first {
                        removed.clone()
                    } else {
                        Vec::new()
                    },
                },
                torrents: Vec::new(),
                patches: Vec::new(),
                server_stats: stats.clone(),
                chunk_index: Some(0),
                chunk_total: Some(1),
            }
        };

        let mut t_pos = 0_usize;
        while t_pos < all_torrents.len() {
            let remaining = all_torrents.len().saturating_sub(t_pos);
            let mut take_n = remaining.min(2_500);
            loop {
                let end = t_pos.saturating_add(take_n);
                let mut cand = make_shell(chunks.is_empty());
                cand.torrents = all_torrents.get(t_pos..end).unwrap_or(&[]).to_vec();
                let fits =
                    serde_json::to_vec(&cand).is_ok_and(|v| v.len() <= MAX_WS_SYNC_CHUNK_BYTES);
                if fits || take_n <= 1 {
                    chunks.push(cand);
                    t_pos = end;
                    break;
                }
                take_n = take_n.checked_div(2).unwrap_or(1).max(1);
            }
        }

        let mut p_pos = 0_usize;
        while p_pos < all_patches.len() {
            let remaining = all_patches.len().saturating_sub(p_pos);
            let mut take_n = remaining.min(5_000);
            loop {
                let end = p_pos.saturating_add(take_n);
                let mut cand = make_shell(chunks.is_empty());
                cand.patches = all_patches.get(p_pos..end).unwrap_or(&[]).to_vec();
                let fits =
                    serde_json::to_vec(&cand).is_ok_and(|v| v.len() <= MAX_WS_SYNC_CHUNK_BYTES);
                if fits || take_n <= 1 {
                    chunks.push(cand);
                    p_pos = end;
                    break;
                }
                take_n = take_n.checked_div(2).unwrap_or(1).max(1);
            }
        }

        if chunks.is_empty() {
            chunks.push(make_shell(true));
        }

        let total = u32::try_from(chunks.len()).unwrap_or(u32::MAX);
        for (idx, chunk) in chunks.iter_mut().enumerate() {
            if total > 1 {
                chunk.chunk_index = Some(u32::try_from(idx).unwrap_or(u32::MAX));
                chunk.chunk_total = Some(total);
            } else {
                chunk.chunk_index = None;
                chunk.chunk_total = None;
            }
        }
        chunks
    }

    /// Returns a cloned snapshot vector of all cached [`TorrentView`] entries.
    #[must_use]
    pub fn all_views(&self) -> Vec<TorrentView> {
        self.inner.read().torrents.values().cloned().collect()
    }

    /// Executes server-side filtered, searched, sorted, and paginated slice over up to 10k+ torrents.
    #[must_use]
    pub fn query_paginated(&self, query: &TorrentListQuery) -> PaginatedTorrentsResponse {
        let guard = self.inner.read();
        let total_torrents = guard.torrents.len();
        let limit = if query.limit == 0 {
            50
        } else {
            query.limit.min(MAX_PAGINATION_LIMIT)
        };
        let search_lower = query
            .search
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let domain_filter = query
            .tracker_domain
            .as_deref()
            .map(bt_core::normalize_domain_filter)
            .filter(|s| !s.is_empty());

        // O(offset + limit) zero-copy fast path when traversing native BTreeMap ID order.
        if query.filter == TorrentFilter::All
            && search_lower.is_none()
            && domain_filter.is_none()
            && query.sort == TorrentSortField::Id
        {
            let total_matching = total_torrents;
            let start = query.offset.min(total_matching);
            let items: Vec<TorrentView> = if query.descending {
                guard
                    .torrents
                    .values()
                    .rev()
                    .skip(start)
                    .take(limit)
                    .cloned()
                    .collect()
            } else {
                guard
                    .torrents
                    .values()
                    .skip(start)
                    .take(limit)
                    .cloned()
                    .collect()
            };
            return PaginatedTorrentsResponse {
                rid: guard.rid,
                total_torrents,
                total_matching,
                offset: start,
                limit,
                items,
            };
        }

        let mut filtered: Vec<&TorrentView> = guard
            .torrents
            .values()
            .filter(|t| {
                let state_ok = match query.filter {
                    TorrentFilter::All => true,
                    TorrentFilter::Active => !t.paused,
                    TorrentFilter::Downloading => !t.paused && !t.is_finished && !t.is_seeding,
                    TorrentFilter::Seeding => !t.paused && t.is_seeding,
                    TorrentFilter::Paused => t.paused,
                    TorrentFilter::Completed => t.is_finished || t.is_seeding,
                    TorrentFilter::Unregistered => t.has_unregistered_tracker,
                };
                if !state_ok {
                    return false;
                }
                if let Some(ref dom) = domain_filter
                    && !t
                        .primary_tracker_domain
                        .as_deref()
                        .is_some_and(|cand| bt_core::domain_matches(dom, cand))
                {
                    return false;
                }
                if let Some(ref needle) = search_lower {
                    let in_name = contains_ascii_ignore_case(&t.name, needle);
                    let in_v1 = contains_ascii_ignore_case(&t.info_hash_v1, needle);
                    let in_v2 = t
                        .info_hash_v2
                        .as_deref()
                        .is_some_and(|v| contains_ascii_ignore_case(v, needle));
                    return in_name || in_v1 || in_v2;
                }
                true
            })
            .collect();

        let total_matching = filtered.len();
        let start = query.offset.min(total_matching);
        let end = start.saturating_add(limit).min(total_matching);

        if end > start {
            let cmp_views = |a: &&TorrentView, b: &&TorrentView| -> core::cmp::Ordering {
                let ord = match query.sort {
                    TorrentSortField::Id => a.id.cmp(&b.id),
                    TorrentSortField::Name => {
                        cmp_ascii_ignore_case(&a.name, &b.name).then_with(|| a.id.cmp(&b.id))
                    }
                    TorrentSortField::Size => a
                        .total_size
                        .cmp(&b.total_size)
                        .then_with(|| a.id.cmp(&b.id)),
                    TorrentSortField::Progress => a
                        .progress_ppm
                        .cmp(&b.progress_ppm)
                        .then_with(|| a.id.cmp(&b.id)),
                    TorrentSortField::LeftBytes => a
                        .left_bytes
                        .cmp(&b.left_bytes)
                        .then_with(|| a.id.cmp(&b.id)),
                    TorrentSortField::Downloaded => a
                        .downloaded_delta
                        .cmp(&b.downloaded_delta)
                        .then_with(|| a.id.cmp(&b.id)),
                    TorrentSortField::Uploaded => a
                        .uploaded_delta
                        .cmp(&b.uploaded_delta)
                        .then_with(|| a.id.cmp(&b.id)),
                    TorrentSortField::Peers => a
                        .connected_peers
                        .cmp(&b.connected_peers)
                        .then_with(|| a.id.cmp(&b.id)),
                };
                if query.descending { ord.reverse() } else { ord }
            };

            if end < total_matching {
                let _ = filtered.select_nth_unstable_by(end, cmp_views);
                if let Some(prefix) = filtered.get_mut(..end) {
                    prefix.sort_by(cmp_views);
                }
            } else {
                filtered.sort_by(cmp_views);
            }
        }

        let items: Vec<TorrentView> = filtered
            .get(start..end)
            .unwrap_or(&[])
            .iter()
            .map(|&v| v.clone())
            .collect();

        PaginatedTorrentsResponse {
            rid: guard.rid,
            total_torrents,
            total_matching,
            offset: start,
            limit,
            items,
        }
    }
}

fn record_swarm_event(
    ev: SwarmEvent,
    dirty_ids: &mut BTreeSet<TorrentId>,
    removed_ids: &mut BTreeSet<TorrentId>,
) {
    match ev {
        SwarmEvent::TorrentAdded { id, .. }
        | SwarmEvent::MetadataReceived { id, .. }
        | SwarmEvent::PrivateLockdownActivated { id }
        | SwarmEvent::PiecePassed { id, .. }
        | SwarmEvent::PieceFailed { id, .. }
        | SwarmEvent::V2BlocksIsolated { id, .. }
        | SwarmEvent::PeerBanned { id, .. }
        | SwarmEvent::TorrentCompleted { id }
        | SwarmEvent::TrackerStatusChanged { id } => {
            dirty_ids.insert(id);
        }
        SwarmEvent::TorrentRemoved { id } => {
            removed_ids.insert(id);
        }
    }
}

/// Serializes each `TorrentView` exactly once, packs chunks up to `MAX_WS_SYNC_CHUNK_BYTES`,
/// and produces pre-serialized JSON + WS frame buffers cached per `rid`.
fn build_full_sync_cache_locked(guard: &SnapshotInner) -> Arc<CachedFullSync> {
    let cur_rid = guard.rid;
    let stats = &guard.cached_stats;

    if guard.torrents.is_empty() {
        let pkt = DeltaSyncPacket {
            frame: DeltaSyncFrame {
                rid: cur_rid,
                full_update: true,
                removed: Vec::new(),
            },
            torrents: Vec::new(),
            patches: Vec::new(),
            server_stats: stats.clone(),
            chunk_index: None,
            chunk_total: None,
        };
        return Arc::new(CachedFullSync {
            rid: cur_rid,
            chunks: vec![CachedSyncChunk::from_packet(pkt)],
        });
    }

    let frame_first_json = serde_json::to_string(&DeltaSyncFrame {
        rid: cur_rid,
        full_update: true,
        removed: Vec::new(),
    })
    .unwrap_or_else(|_| "{}".to_owned());
    let frame_next_json = serde_json::to_string(&DeltaSyncFrame {
        rid: cur_rid,
        full_update: false,
        removed: Vec::new(),
    })
    .unwrap_or_else(|_| "{}".to_owned());
    let stats_json = serde_json::to_string(stats).unwrap_or_else(|_| "{}".to_owned());

    let frame_first_inner = frame_first_json
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'));
    let frame_next_inner = frame_next_json
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'));

    let (Some(first_inner), Some(next_inner)) = (frame_first_inner, frame_next_inner) else {
        // Unreachable for valid DeltaSyncFrame serialization; safe fallback.
        let pkt = DeltaSyncPacket {
            frame: DeltaSyncFrame {
                rid: cur_rid,
                full_update: true,
                removed: Vec::new(),
            },
            torrents: guard.torrents.values().cloned().collect(),
            patches: Vec::new(),
            server_stats: stats.clone(),
            chunk_index: None,
            chunk_total: None,
        };
        return Arc::new(CachedFullSync {
            rid: cur_rid,
            chunks: vec![CachedSyncChunk::from_packet(pkt)],
        });
    };

    // Envelope overhead: `{` + frame_inner + `,"torrents":[` + `],"server_stats":` + stats_json + optional chunk fields + `}`
    const CHUNK_SUFFIX_RESERVE: usize = 64;
    let envelope_overhead = first_inner
        .len()
        .max(next_inner.len())
        .saturating_add(stats_json.len())
        .saturating_add(31)
        .saturating_add(CHUNK_SUFFIX_RESERVE);
    let max_items_bytes = MAX_WS_SYNC_CHUNK_BYTES.saturating_sub(envelope_overhead);

    let mut serialized_items: Vec<(&TorrentView, String)> =
        Vec::with_capacity(guard.torrents.len());
    for view in guard.torrents.values() {
        let item_json = serde_json::to_string(view).unwrap_or_else(|_| "{}".to_owned());
        serialized_items.push((view, item_json));
    }

    let mut ranges: Vec<(core::ops::Range<usize>, usize)> = Vec::new();
    let mut cur_start = 0_usize;
    let mut cur_bytes = 0_usize;
    for (idx, (_, item_json)) in serialized_items.iter().enumerate() {
        let added = if idx == cur_start {
            item_json.len()
        } else {
            item_json.len().saturating_add(1)
        };
        if idx > cur_start && cur_bytes.saturating_add(added) > max_items_bytes {
            ranges.push((cur_start..idx, cur_bytes));
            cur_start = idx;
            cur_bytes = item_json.len();
        } else {
            cur_bytes = cur_bytes.saturating_add(added);
        }
    }
    if cur_start < serialized_items.len() {
        ranges.push((cur_start..serialized_items.len(), cur_bytes));
    }

    let total = ranges.len();
    let mut chunks = Vec::with_capacity(total);
    for (chunk_idx, (range, items_bytes)) in ranges.into_iter().enumerate() {
        let is_first = chunk_idx == 0;
        let chunk_index_opt = (total > 1).then(|| u32::try_from(chunk_idx).unwrap_or(u32::MAX));
        let chunk_total_opt = (total > 1).then(|| u32::try_from(total).unwrap_or(u32::MAX));
        let slice = serialized_items.get(range).unwrap_or(&[]);

        let mut json_str = String::with_capacity(envelope_overhead.saturating_add(items_bytes));
        json_str.push('{');
        json_str.push_str(if is_first { first_inner } else { next_inner });
        json_str.push_str(",\"torrents\":[");
        for (i, (_, item_json)) in slice.iter().enumerate() {
            if i > 0 {
                json_str.push(',');
            }
            json_str.push_str(item_json);
        }
        json_str.push_str("],\"server_stats\":");
        json_str.push_str(&stats_json);
        if let (Some(ci), Some(ct)) = (chunk_index_opt, chunk_total_opt) {
            let _ = write!(json_str, ",\"chunk_index\":{ci},\"chunk_total\":{ct}");
        }
        json_str.push('}');

        let torrents: Vec<TorrentView> = slice.iter().map(|(v, _)| (*v).clone()).collect();
        let pkt = DeltaSyncPacket {
            frame: DeltaSyncFrame {
                rid: cur_rid,
                full_update: is_first,
                removed: Vec::new(),
            },
            torrents,
            patches: Vec::new(),
            server_stats: stats.clone(),
            chunk_index: chunk_index_opt,
            chunk_total: chunk_total_opt,
        };
        let ws_frame =
            Arc::<[u8]>::from(encode_ws_frame(WsOpcode::Text, json_str.as_bytes(), None));
        chunks.push(CachedSyncChunk {
            rid: cur_rid,
            packet: Arc::new(pkt),
            json: Arc::from(json_str),
            ws_frame,
        });
    }

    Arc::new(CachedFullSync {
        rid: cur_rid,
        chunks,
    })
}

#[inline]
fn cmp_ascii_ignore_case(a: &str, b: &str) -> core::cmp::Ordering {
    a.bytes()
        .map(|c| c.to_ascii_lowercase())
        .cmp(b.bytes().map(|c| c.to_ascii_lowercase()))
}

#[inline]
fn contains_ascii_ignore_case(haystack: &str, needle_lower: &str) -> bool {
    let n = needle_lower.as_bytes();
    if n.is_empty() {
        return true;
    }
    let h = haystack.as_bytes();
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| {
        w.iter()
            .zip(n.iter())
            .all(|(&hb, &nb)| hb.to_ascii_lowercase() == nb)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_view(id: u64, name: &str) -> TorrentView {
        TorrentView {
            id,
            generation: 1,
            name: name.to_owned(),
            info_hash_v1: format!("{id:040x}"),
            info_hash_v2: None,
            save_path: "/dl".to_owned(),
            ui_state: TorrentUiState::Seeding,
            is_private: false,
            paused: false,
            metadata_known: true,
            is_finished: true,
            is_seeding: true,
            progress_ppm: 1_000_000,
            num_pieces: 16,
            num_have: 16,
            num_flushed: 16,
            total_size: 262_144,
            left_bytes: 0,
            download_rate_bps: 0,
            upload_rate_bps: 0,
            eta_secs: None,
            uploaded_delta: 0,
            downloaded_delta: 0,
            connected_peers: 0,
            known_peers: 0,
            banned_peers: 0,
            encrypted_peers: 0,
            mse_fallback_peers: 0,
            blocked_internal_peers: 0,
            awaiting_file_selection: false,
            quarantine_reason: None,
            paused_for_exit_change: false,
            has_unregistered_tracker: false,
            primary_tracker_domain: None,
        }
    }

    #[test]
    fn monotonic_session_seq_rejects_stale_out_of_order_snapshots() {
        let store = SharedSnapshotStore::new(64);
        let rid1 = store.apply_snapshot_internal([sample_view(1, "newer")], Some(10));
        assert_eq!(rid1, 2);

        // Stale out-of-order refresh (`seq=9 < 10`) MUST be ignored without overwriting state!
        let rid2 = store.apply_snapshot_internal([sample_view(1, "stale")], Some(9));
        assert_eq!(rid2, 2);
        let cur = store
            .get_torrent(TorrentId(1))
            .unwrap_or_else(|| panic!("torrent 1 missing"));
        assert_eq!(cur.name, "newer");

        // Same seq (`seq=10`) is also a no-op; newer (`seq=11`) applies cleanly.
        let rid3 = store.apply_snapshot_internal([sample_view(1, "even_newer")], Some(11));
        assert_eq!(rid3, 3);
        let cur2 = store
            .get_torrent(TorrentId(1))
            .unwrap_or_else(|| panic!("torrent 1 missing"));
        assert_eq!(cur2.name, "even_newer");
    }

    #[test]
    fn build_sync_packets_chunks_10k_snapshot_under_max_ws_frame_bytes() {
        let store = SharedSnapshotStore::new(64);
        let views: Vec<TorrentView> = (1_u64..=10_000)
            .map(|id| sample_view(id, &format!("ubuntu-24.04-desktop-amd64-{id:05}.iso")))
            .collect();
        let rid = store.apply_snapshot(views);
        let chunks = store.build_sync_packets(0);
        assert!(
            chunks.len() > 1,
            "10k snapshot must split into multiple WS chunks"
        );
        let total = u32::try_from(chunks.len()).unwrap_or(0);
        let mut seen_ids = BTreeSet::new();
        for (idx, chunk) in chunks.iter().enumerate() {
            assert_eq!(chunk.frame.rid, rid);
            assert_eq!(chunk.frame.full_update, idx == 0);
            assert_eq!(chunk.chunk_index, Some(u32::try_from(idx).unwrap_or(0)));
            assert_eq!(chunk.chunk_total, Some(total));
            let encoded = serde_json::to_vec(chunk).unwrap_or_default();
            assert!(
                encoded.len() < crate::ws::MAX_WS_FRAME_BYTES,
                "chunk {idx} size {} exceeded MAX_WS_FRAME_BYTES",
                encoded.len()
            );
            for t in &chunk.torrents {
                seen_ids.insert(t.id);
            }
        }
        assert_eq!(seen_ids.len(), 10_000);
    }

    #[test]
    fn torrent_patch_tracks_paused_for_exit_change_transitions() {
        let base = sample_view(1, "iso");
        let mut paused_exit = base.clone();
        paused_exit.paused = true;
        paused_exit.paused_for_exit_change = true;

        assert!(TorrentPatch::from_diff(&base, &base).is_none());

        let enter_patch = TorrentPatch::from_diff(&base, &paused_exit)
            .unwrap_or_else(|| panic!("expected diff when entering exit pause"));
        assert_eq!(enter_patch.paused_for_exit_change, Some(true));

        let mut same_other = paused_exit.clone();
        same_other.uploaded_delta = 128;
        let unchanged_patch = TorrentPatch::from_diff(&paused_exit, &same_other)
            .unwrap_or_else(|| panic!("expected diff on uploaded_delta"));
        assert_eq!(unchanged_patch.paused_for_exit_change, None);

        let leave_patch = TorrentPatch::from_diff(&paused_exit, &base)
            .unwrap_or_else(|| panic!("expected diff when leaving exit pause"));
        assert_eq!(leave_patch.paused_for_exit_change, Some(false));
    }

    #[test]
    fn apply_dirty_views_matches_full_snapshot_state_and_stats() {
        let store_inc = SharedSnapshotStore::new(64);
        let store_full = SharedSnapshotStore::new(64);

        let initial: Vec<TorrentView> = (1_u64..=500)
            .map(|id| sample_view(id, &format!("torrent_{id:04}")))
            .collect();
        let rid_inc_1 = store_inc.apply_snapshot(initial.clone());
        let rid_full_1 = store_full.apply_snapshot(initial.clone());
        assert_eq!(rid_inc_1, rid_full_1);
        assert_eq!(store_inc.server_stats(), store_full.server_stats());

        // No-op dirty update must NOT bump rid.
        let unchanged = initial.first().cloned().into_iter();
        assert_eq!(store_inc.apply_dirty_views(unchanged, []), rid_inc_1);

        // Mutate 3 torrents, add 2 new torrents, remove 2 torrents.
        let mut next_full: BTreeMap<u64, TorrentView> =
            initial.into_iter().map(|v| (v.id, v)).collect();
        let mut dirty_upserts = Vec::new();

        if let Some(t10) = next_full.get_mut(&10) {
            t10.paused = true;
            t10.ui_state = TorrentUiState::Paused;
            t10.is_seeding = false;
            dirty_upserts.push(t10.clone());
        }
        if let Some(t20) = next_full.get_mut(&20) {
            t20.connected_peers = 12;
            t20.download_rate_bps = 1_500_000;
            t20.downloaded_delta = 50_000;
            t20.is_seeding = false;
            t20.is_finished = false;
            t20.ui_state = TorrentUiState::Downloading;
            dirty_upserts.push(t20.clone());
        }
        if let Some(t30) = next_full.get_mut(&30) {
            t30.uploaded_delta = 99_999;
            t30.upload_rate_bps = 400_000;
            dirty_upserts.push(t30.clone());
        }
        let added_a = sample_view(501, "added_501");
        let added_b = sample_view(502, "added_502");
        next_full.insert(501, added_a.clone());
        next_full.insert(502, added_b.clone());
        dirty_upserts.push(added_a);
        dirty_upserts.push(added_b);

        next_full.remove(&40);
        next_full.remove(&41);
        let removed = [TorrentId(40), TorrentId(41), TorrentId(99_999)];

        let rid_inc_2 = store_inc.apply_dirty_views(dirty_upserts, removed);
        let rid_full_2 = store_full.apply_snapshot(next_full.into_values());
        assert_eq!(rid_inc_2, rid_full_2);
        assert_eq!(store_inc.all_views(), store_full.all_views());
        assert_eq!(store_inc.server_stats(), store_full.server_stats());
        assert_eq!(
            store_inc.build_sync_packet(rid_inc_1),
            store_full.build_sync_packet(rid_full_1)
        );
    }

    #[test]
    fn cached_sync_chunks_reuse_arc_frames_and_round_trip_10k_json() {
        let store = SharedSnapshotStore::new(64);
        let views: Vec<TorrentView> = (1_u64..=10_000)
            .map(|id| sample_view(id, &format!("ubuntu-24.04-desktop-amd64-{id:05}.iso")))
            .collect();
        let rid1 = store.apply_snapshot(views);

        let chunks_client_a = store.build_cached_sync_chunks(0);
        let chunks_client_b = store.build_cached_sync_chunks(0);
        assert!(chunks_client_a.len() > 1);
        assert_eq!(chunks_client_a.len(), chunks_client_b.len());

        for (idx, (a, b)) in chunks_client_a
            .iter()
            .zip(chunks_client_b.iter())
            .enumerate()
        {
            assert_eq!(a.rid, rid1);
            assert!(
                Arc::ptr_eq(&a.json, &b.json),
                "chunk {idx} JSON Arc must be reused across clients at rid {rid1}"
            );
            assert!(
                Arc::ptr_eq(&a.ws_frame, &b.ws_frame),
                "chunk {idx} WS frame Arc must be reused across clients at rid {rid1}"
            );
            assert!(
                Arc::ptr_eq(&a.packet, &b.packet),
                "chunk {idx} packet Arc must be reused across clients at rid {rid1}"
            );
            assert!(a.json.len() <= MAX_WS_SYNC_CHUNK_BYTES);
            let decoded_pkt: DeltaSyncPacket = serde_json::from_str(&a.json)
                .unwrap_or_else(|e| panic!("chunk {idx} JSON decode failed: {e}"));
            assert_eq!(&decoded_pkt, a.packet.as_ref());
            let (ws_frame, consumed) = crate::ws::try_decode_ws_frame(&a.ws_frame, false)
                .unwrap_or_else(|e| panic!("ws frame decode failed: {e}"))
                .unwrap_or_else(|| panic!("incomplete ws frame"));
            assert_eq!(consumed, a.ws_frame.len());
            assert_eq!(ws_frame.payload.as_slice(), a.json_bytes());
        }

        // Incremental dirty update invalidates old cached chunks and produces fresh cached chunks at rid2.
        let mut updated_1 = store
            .get_torrent(TorrentId(1))
            .unwrap_or_else(|| panic!("torrent 1 missing"));
        updated_1.name = "updated_first_item.iso".to_owned();
        let rid2 = store.apply_dirty_views([updated_1], []);
        assert!(rid2 > rid1);

        let chunks_r2_a = store.build_cached_sync_chunks(0);
        let chunks_r2_b = store.build_cached_sync_chunks(0);
        assert_eq!(chunks_r2_a.len(), chunks_r2_b.len());
        let first_r1 = chunks_client_a
            .first()
            .unwrap_or_else(|| panic!("missing r1 chunk"));
        let first_r2_a = chunks_r2_a
            .first()
            .unwrap_or_else(|| panic!("missing r2 chunk a"));
        let first_r2_b = chunks_r2_b
            .first()
            .unwrap_or_else(|| panic!("missing r2 chunk b"));
        assert_eq!(first_r2_a.rid, rid2);
        assert!(!Arc::ptr_eq(&first_r1.json, &first_r2_a.json));
        assert!(Arc::ptr_eq(&first_r2_a.json, &first_r2_b.json));
        assert_eq!(
            first_r2_a.packet.torrents.first().map(|t| t.name.as_str()),
            Some("updated_first_item.iso")
        );
    }
}
