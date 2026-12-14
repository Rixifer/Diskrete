//! Active torrent queueing, asymmetric 60 s slow-torrent hysteresis,
//! low-seed scarcity boost, and `MatchAny` / `MatchAll` share-ratio & seed-time limits.

use std::collections::{HashMap, HashSet};

use bt_metainfo::TorrentId;
use serde::{Deserialize, Serialize};

/// Default slow-torrent grace period before yielding a queue slot (`60 seconds`).
pub const DEFAULT_SLOW_GRACE_MS: u64 = 60_000;

/// Logical combination rule when multiple share limits are configured.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareLimitMode {
    /// Trigger action when ANY configured limit is satisfied.
    #[default]
    MatchAny,
    /// Trigger action ONLY when ALL configured limits are satisfied simultaneously.
    MatchAll,
}

/// Action taken when a torrent reaches its share limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareLimitAction {
    #[default]
    Pause,
    Remove,
}

/// Per-torrent or session-wide seeding share limits.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct ShareLimitPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ratio: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_seeding_time_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_inactive_seeding_time_ms: Option<u64>,
    #[serde(default)]
    pub mode: ShareLimitMode,
    #[serde(default)]
    pub action: ShareLimitAction,
}

impl Default for ShareLimitPolicy {
    fn default() -> Self {
        Self {
            max_ratio: None,
            max_seeding_time_ms: None,
            max_inactive_seeding_time_ms: None,
            mode: ShareLimitMode::MatchAny,
            action: ShareLimitAction::Pause,
        }
    }
}

impl ShareLimitPolicy {
    /// Evaluates whether `snapshot` satisfies the configured share-limit condition.
    #[must_use]
    pub fn is_satisfied(
        &self,
        uploaded_bytes: u64,
        downloaded_bytes: u64,
        total_size_bytes: u64,
        seeding_elapsed_ms: u64,
        inactive_seeding_elapsed_ms: u64,
    ) -> bool {
        let mut checks = [None, None, None];
        if let Some(max_r) = self.max_ratio {
            let denom = if downloaded_bytes > 0 {
                downloaded_bytes
            } else {
                total_size_bytes.max(1)
            };
            let ratio = (uploaded_bytes as f64) / (denom as f64);
            checks[0] = Some(ratio >= max_r);
        }
        if let Some(max_seed_ms) = self.max_seeding_time_ms {
            checks[1] = Some(seeding_elapsed_ms >= max_seed_ms);
        }
        if let Some(max_inact_ms) = self.max_inactive_seeding_time_ms {
            checks[2] = Some(inactive_seeding_elapsed_ms >= max_inact_ms);
        }

        let active_checks: Vec<bool> = checks.into_iter().flatten().collect();
        if active_checks.is_empty() {
            return false;
        }
        match self.mode {
            ShareLimitMode::MatchAny => active_checks.into_iter().any(|v| v),
            ShareLimitMode::MatchAll => active_checks.into_iter().all(|v| v),
        }
    }
}

/// Queueing and slow-torrent hysteresis configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueueConfig {
    pub max_active_downloads: usize,
    pub max_active_seeds: usize,
    pub max_active_checking: usize,
    pub slow_download_threshold_bps: u64,
    pub slow_upload_threshold_bps: u64,
    pub slow_grace_ms: u64,
    pub low_seed_priority_boost: bool,
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            max_active_downloads: 8,
            max_active_seeds: 16,
            max_active_checking: 2,
            slow_download_threshold_bps: 2 * 1024,
            slow_upload_threshold_bps: 1024,
            slow_grace_ms: DEFAULT_SLOW_GRACE_MS,
            low_seed_priority_boost: true,
        }
    }
}

/// Queueing lifecycle classification of a torrent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TorrentQueueKind {
    Checking,
    Downloading,
    Seeding,
    Paused,
}

/// Input snapshot describing one torrent's queue & share-limit metrics.
#[derive(Clone, Debug)]
pub struct QueuedTorrentSnapshot {
    pub id: TorrentId,
    pub kind: TorrentQueueKind,
    pub queue_position: u32,
    pub force_start: bool,
    pub download_rate_bps: u64,
    pub upload_rate_bps: u64,
    pub swarm_seeds: u32,
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
    pub total_size_bytes: u64,
    pub seeding_elapsed_ms: u64,
    pub inactive_seeding_elapsed_ms: u64,
    pub share_limit: Option<ShareLimitPolicy>,
}

/// Recomputed queue scheduling outcome at `now_ms`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueueScheduleResult {
    pub active_downloads: HashSet<TorrentId>,
    pub active_seeds: HashSet<TorrentId>,
    pub active_checking: HashSet<TorrentId>,
    pub slow_inactive: HashSet<TorrentId>,
    pub share_limit_triggered: Vec<(TorrentId, ShareLimitAction)>,
}

#[derive(Clone, Copy, Debug, Default)]
struct HysteresisEntry {
    slow_since_ms: Option<u64>,
    is_slow_inactive: bool,
}

/// Deterministic queue scheduler with asymmetric slow-torrent hysteresis and low-seed boost.
#[derive(Clone, Debug)]
pub struct QueueManager {
    config: QueueConfig,
    default_share_limit: Option<ShareLimitPolicy>,
    hysteresis: HashMap<TorrentId, HysteresisEntry>,
    /// Torrents that were queue-paused by the previous evaluation cycle (so their 0 B/s
    /// throttled state does not advance slow-torrent hysteresis and falsely promote them).
    prev_queued_paused: HashSet<TorrentId>,
}

impl QueueManager {
    /// Creates a new `QueueManager`.
    #[must_use]
    pub fn new(config: QueueConfig, default_share_limit: Option<ShareLimitPolicy>) -> Self {
        Self {
            config,
            default_share_limit,
            hysteresis: HashMap::new(),
            prev_queued_paused: HashSet::new(),
        }
    }

    /// Returns a reference to active queueing configuration.
    #[must_use]
    pub const fn config(&self) -> &QueueConfig {
        &self.config
    }

    /// Removes hysteresis tracking for a deleted torrent.
    pub fn remove_torrent(&mut self, id: TorrentId) {
        self.hysteresis.remove(&id);
        self.prev_queued_paused.remove(&id);
    }

    /// Evaluates active queue slots, slow-torrent hysteresis, low-seed priority boost,
    /// and share-ratio/time triggers at `now_ms`.
    pub fn evaluate(
        &mut self,
        torrents: &[QueuedTorrentSnapshot],
        now_ms: u64,
    ) -> QueueScheduleResult {
        let mut result = QueueScheduleResult::default();
        let present_ids: HashSet<TorrentId> = torrents.iter().map(|t| t.id).collect();
        self.hysteresis.retain(|id, _| present_ids.contains(id));
        self.prev_queued_paused
            .retain(|id| present_ids.contains(id));

        let mut checking_list: Vec<&QueuedTorrentSnapshot> = Vec::new();
        let mut download_list: Vec<&QueuedTorrentSnapshot> = Vec::new();
        let mut seed_list: Vec<&QueuedTorrentSnapshot> = Vec::new();

        for t in torrents {
            match t.kind {
                TorrentQueueKind::Paused => {
                    self.hysteresis.remove(&t.id);
                    self.prev_queued_paused.remove(&t.id);
                }
                TorrentQueueKind::Checking => {
                    self.prev_queued_paused.remove(&t.id);
                    checking_list.push(t);
                }
                TorrentQueueKind::Downloading => {
                    if self.prev_queued_paused.contains(&t.id) && !t.force_start {
                        self.hysteresis.remove(&t.id);
                    } else {
                        let is_slow = self.update_hysteresis(
                            t.id,
                            t.download_rate_bps < self.config.slow_download_threshold_bps,
                            now_ms,
                        );
                        if is_slow && !t.force_start {
                            result.slow_inactive.insert(t.id);
                        }
                    }
                    download_list.push(t);
                }
                TorrentQueueKind::Seeding => {
                    let limit = t.share_limit.or(self.default_share_limit);
                    if let Some(policy) = limit
                        && policy.is_satisfied(
                            t.uploaded_bytes,
                            t.downloaded_bytes,
                            t.total_size_bytes,
                            t.seeding_elapsed_ms,
                            t.inactive_seeding_elapsed_ms,
                        )
                    {
                        result.share_limit_triggered.push((t.id, policy.action));
                        self.prev_queued_paused.remove(&t.id);
                        continue;
                    }
                    if self.prev_queued_paused.contains(&t.id) && !t.force_start {
                        self.hysteresis.remove(&t.id);
                    } else {
                        let is_slow = self.update_hysteresis(
                            t.id,
                            t.upload_rate_bps < self.config.slow_upload_threshold_bps,
                            now_ms,
                        );
                        if is_slow && !t.force_start {
                            result.slow_inactive.insert(t.id);
                        }
                    }
                    seed_list.push(t);
                }
            }
        }

        // Checking queue
        let mut next_queued_paused = HashSet::new();
        checking_list.sort_by_key(|t| (t.queue_position, t.id.0));
        let mut check_slots_used = 0_usize;
        for t in checking_list {
            if t.force_start || check_slots_used < self.config.max_active_checking {
                result.active_checking.insert(t.id);
                if !t.force_start {
                    check_slots_used = check_slots_used.saturating_add(1);
                }
            } else {
                next_queued_paused.insert(t.id);
            }
        }

        // Download queue (slow-inactive torrents do NOT consume queue slots, freeing them for queued peers!)
        download_list.sort_by_key(|t| (t.queue_position, t.id.0));
        let mut dl_slots_used = 0_usize;
        for t in download_list {
            if t.force_start {
                result.active_downloads.insert(t.id);
                continue;
            }
            if result.slow_inactive.contains(&t.id) {
                continue;
            }
            if dl_slots_used < self.config.max_active_downloads {
                result.active_downloads.insert(t.id);
                dl_slots_used = dl_slots_used.saturating_add(1);
            } else {
                next_queued_paused.insert(t.id);
            }
        }

        // Seed queue: low-seed scarcity priority boost (`qbittorrent#9063`) puts scarce swarms first.
        if self.config.low_seed_priority_boost {
            seed_list.sort_by_key(|t| (t.swarm_seeds, t.queue_position, t.id.0));
        } else {
            seed_list.sort_by_key(|t| (t.queue_position, t.id.0));
        }
        let mut seed_slots_used = 0_usize;
        for t in seed_list {
            if t.force_start {
                result.active_seeds.insert(t.id);
                continue;
            }
            if result.slow_inactive.contains(&t.id) {
                continue;
            }
            if seed_slots_used < self.config.max_active_seeds {
                result.active_seeds.insert(t.id);
                seed_slots_used = seed_slots_used.saturating_add(1);
            } else {
                next_queued_paused.insert(t.id);
            }
        }

        self.prev_queued_paused = next_queued_paused;
        result
    }

    /// Asymmetric hysteresis: enters `slow_inactive` ONLY after remaining continuously slow for
    /// `slow_grace_ms` (default 60s), and recovers IMMEDIATELY when rate exceeds threshold.
    fn update_hysteresis(&mut self, id: TorrentId, currently_slow: bool, now_ms: u64) -> bool {
        let entry = self.hysteresis.entry(id).or_default();
        if !currently_slow {
            entry.slow_since_ms = None;
            entry.is_slow_inactive = false;
            return false;
        }
        let since = *entry.slow_since_ms.get_or_insert(now_ms);
        if now_ms.saturating_sub(since) >= self.config.slow_grace_ms {
            entry.is_slow_inactive = true;
        }
        entry.is_slow_inactive
    }
}
