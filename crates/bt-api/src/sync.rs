//! Shared-snapshot monotonic `rid` WebSocket delta-sync engine & 10k-torrent
//! server-side filtered/sorted/searched pagination (`bt-api`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use bt_core::{SessionHandle, SwarmEvent, TorrentStatusSnapshot};
use bt_metainfo::TorrentId;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::{DeltaSyncFrame, error::hex_encode};

/// Maximum retained revision diffs in the delta journal before falling back to `full_update`.
pub const DEFAULT_MAX_RETAINED_REVISIONS: usize = 512;
/// Hard cap on page size returned by `GET /api/v1/torrents`.
pub const MAX_PAGINATION_LIMIT: usize = 500;
/// Target chunk payload cap (`2 MiB`, strictly `< MAX_WS_FRAME_BYTES`) for chunked WS snapshots.
pub const MAX_WS_SYNC_CHUNK_BYTES: usize = 2 * 1024 * 1024;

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
        stats
    }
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
    cached_stats: ServerStatsView,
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
                cached_stats: ServerStatsView {
                    rid: 1,
                    ..ServerStatsView::default()
                },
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
            guard.cached_stats = ServerStatsView::from_torrents(rev_rid, &next_map);
            guard.torrents = next_map;
            rev_rid
        };
        let _ = self.rid_tx.send(new_rid);
        new_rid
    }

    /// Spawns a background event-driven refresh loop that tracks [`SwarmEvent`] notifications
    /// with a 250 ms coalesce debounce (`tick_ms.max(250)` when `PiecePassed` storms occur,
    /// preserving faster ticks if explicitly requested >= 50 ms) and a monotonic sequence guard.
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
            let mut debounce_deadline: Option<tokio::time::Instant> = None;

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
                        let _ = store.refresh_from_session(&session).await;
                    }
                    ev = events.recv() => {
                        let mut needs_refresh = matches!(
                            ev,
                            Ok(
                                SwarmEvent::TorrentAdded { .. }
                                | SwarmEvent::MetadataReceived { .. }
                                | SwarmEvent::PiecePassed { .. }
                                | SwarmEvent::TorrentCompleted { .. }
                                | SwarmEvent::TrackerStatusChanged { .. }
                                | SwarmEvent::TorrentRemoved { .. }
                            ) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_))
                        );
                        let mut channel_closed =
                            matches!(ev, Err(tokio::sync::broadcast::error::RecvError::Closed));
                        // Coalesce burst notifications (e.g., batch torrent startup / 50 PiecePassed/s).
                        while !channel_closed {
                            match events.try_recv() {
                                Ok(
                                    SwarmEvent::TorrentAdded { .. }
                                    | SwarmEvent::MetadataReceived { .. }
                                    | SwarmEvent::PiecePassed { .. }
                                    | SwarmEvent::TorrentCompleted { .. }
                                    | SwarmEvent::TrackerStatusChanged { .. }
                                    | SwarmEvent::TorrentRemoved { .. }
                                ) => {
                                    needs_refresh = true;
                                }
                                Ok(_) => {}
                                Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => {
                                    needs_refresh = true;
                                }
                                Err(tokio::sync::broadcast::error::TryRecvError::Empty) => break,
                                Err(tokio::sync::broadcast::error::TryRecvError::Closed) => {
                                    channel_closed = true;
                                }
                            }
                        }
                        if needs_refresh && debounce_deadline.is_none() {
                            debounce_deadline = tokio::time::Instant::now().checked_add(debounce_dur);
                        }
                        if channel_closed {
                            if debounce_deadline.take().is_some() {
                                let _ = store.refresh_from_session(&session).await;
                            }
                            break;
                        }
                    }
                    () = tokio::time::sleep(interval_dur), if debounce_deadline.is_none() => {
                        let _ = store.refresh_from_session(&session).await;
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
                take_n = (take_n / 2).max(1);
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
                take_n = (take_n / 2).max(1);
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
}
