//! Lifecycle rules engine, confined file-ownership index, and dry-run orphan sweeper.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use bt_metainfo::TorrentId;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::SessionHandle;
use crate::automation::{AutomationManager, DiskSpaceProbe, TorrentMetadataUpdate, sanitize_tag};
use crate::swarm::TorrentStatusSnapshot;

mod orphans;
#[cfg(test)]
mod tests;

pub(crate) use orphans::ownership_record_from_swarm;
pub use orphans::*;

pub const DEFAULT_UNREGISTERED_GRACE_SECS: u64 = 300;

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum LifecycleError {
    #[error("invalid lifecycle configuration: {0}")]
    InvalidConfig(String),
    #[error("invalid unregistered tracker tag: {0}")]
    InvalidTag(String),
    #[error("orphan scan requires at least one approved save root or staging directory")]
    NoApprovedRoots,
    #[error("invalid scan root '{0}'")]
    InvalidRoot(String),
    #[error("refused symlink or reparse escape at '{path}'")]
    SymlinkEscape { path: String },
    #[error("orphan sweep requires a non-empty confirmation token from scan")]
    MissingConfirmationToken,
    #[error("orphan sweep confirmation token mismatch or stale scan")]
    ConfirmationTokenMismatch,
    #[error("lifecycle I/O error: {0}")]
    Io(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_free_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_free_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unregistered_tag: Option<String>,
    #[serde(default = "default_grace_secs")]
    pub unregistered_grace_secs: u64,
}

const fn default_grace_secs() -> u64 {
    DEFAULT_UNREGISTERED_GRACE_SECS
}

impl Default for LifecycleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min_free_bytes: None,
            resume_free_bytes: None,
            unregistered_tag: None,
            unregistered_grace_secs: DEFAULT_UNREGISTERED_GRACE_SECS,
        }
    }
}

impl LifecycleConfig {
    pub fn validate_and_normalize(mut self) -> Result<Self, LifecycleError> {
        if self.resume_free_bytes.is_some() && self.min_free_bytes.is_none() {
            return Err(LifecycleError::InvalidConfig(
                "resume_free_bytes requires min_free_bytes".to_owned(),
            ));
        }
        if let (Some(min_b), Some(res_b)) = (self.min_free_bytes, self.resume_free_bytes)
            && res_b < min_b
        {
            return Err(LifecycleError::InvalidConfig(format!(
                "resume_free_bytes ({res_b}) must be >= min_free_bytes ({min_b})"
            )));
        }
        self.unregistered_tag = match self.unregistered_tag {
            Some(raw) if !raw.trim().is_empty() => {
                Some(sanitize_tag(&raw).map_err(|e| LifecycleError::InvalidTag(e.to_string()))?)
            }
            _ => None,
        };
        Ok(self)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecyclePauseReason {
    LowDiskSpace,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LowSpacePauseRecord {
    pub torrent_id: u64,
    pub save_path: String,
    pub paused_at_ms: u64,
    pub observed_available_bytes: u64,
    pub min_free_bytes: u64,
    pub reason: LifecyclePauseReason,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleTickReport {
    pub paused_for_low_space: Vec<LowSpacePauseRecord>,
    pub resumed_from_low_space: Vec<u64>,
    pub tagged_unregistered: Vec<(u64, String)>,
    pub untagged_recovered: Vec<(u64, String)>,
    pub probe_errors: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleStatusSnapshot {
    pub config: LifecycleConfig,
    pub paused_for_low_space: Vec<LowSpacePauseRecord>,
    pub tagged_unregistered: BTreeMap<u64, String>,
}

/// Evaluates free-space hysteresis auto-pause/resume and unregistered-tracker auto-tagging.
#[derive(Clone, Debug)]
pub struct LifecycleEngine {
    config: LifecycleConfig,
    paused_for_low_space: BTreeMap<TorrentId, LowSpacePauseRecord>,
    unregistered_since_ms: BTreeMap<TorrentId, u64>,
    unregistered_tagged: BTreeMap<TorrentId, String>,
}

impl LifecycleEngine {
    pub fn new(config: LifecycleConfig) -> Result<Self, LifecycleError> {
        Ok(Self {
            config: config.validate_and_normalize()?,
            paused_for_low_space: BTreeMap::new(),
            unregistered_since_ms: BTreeMap::new(),
            unregistered_tagged: BTreeMap::new(),
        })
    }

    #[must_use]
    pub const fn config(&self) -> &LifecycleConfig {
        &self.config
    }

    pub fn set_config(&mut self, config: LifecycleConfig) -> Result<(), LifecycleError> {
        self.config = config.validate_and_normalize()?;
        Ok(())
    }

    #[must_use]
    pub const fn paused_for_low_space(&self) -> &BTreeMap<TorrentId, LowSpacePauseRecord> {
        &self.paused_for_low_space
    }

    #[must_use]
    pub const fn tagged_unregistered(&self) -> &BTreeMap<TorrentId, String> {
        &self.unregistered_tagged
    }

    #[must_use]
    pub fn status_snapshot(&self) -> LifecycleStatusSnapshot {
        LifecycleStatusSnapshot {
            config: self.config.clone(),
            paused_for_low_space: self.paused_for_low_space.values().cloned().collect(),
            tagged_unregistered: self
                .unregistered_tagged
                .iter()
                .map(|(k, v)| (k.0, v.clone()))
                .collect(),
        }
    }

    pub fn evaluate_snapshots(
        &mut self,
        snapshots: &[TorrentStatusSnapshot],
        automation: &AutomationManager,
        probe: &dyn DiskSpaceProbe,
        now_ms: u64,
    ) -> LifecycleTickReport {
        if !self.config.enabled {
            return LifecycleTickReport::default();
        }
        let mut report = LifecycleTickReport::default();
        let present: BTreeSet<TorrentId> = snapshots.iter().map(|s| s.id).collect();
        self.paused_for_low_space
            .retain(|id, _| present.contains(id));
        self.unregistered_since_ms
            .retain(|id, _| present.contains(id));
        self.unregistered_tagged
            .retain(|id, _| present.contains(id));

        if let Some(min_free) = self.config.min_free_bytes {
            self.eval_low_space(snapshots, probe, now_ms, min_free, &mut report);
        }
        if let Some(tag) = self.config.unregistered_tag.clone() {
            self.eval_unregistered(snapshots, automation, now_ms, &tag, &mut report);
        }
        report
    }

    fn eval_low_space(
        &mut self,
        snapshots: &[TorrentStatusSnapshot],
        probe: &dyn DiskSpaceProbe,
        now_ms: u64,
        min_free: u64,
        report: &mut LifecycleTickReport,
    ) {
        let mut cache: BTreeMap<&str, Result<u64, String>> = BTreeMap::new();
        let mut logged_errs: BTreeSet<String> = BTreeSet::new();
        for snap in snapshots {
            let active_dl = !snap.paused && !snap.is_finished && !snap.is_seeding;
            if active_dl {
                self.paused_for_low_space.remove(&snap.id);
                if let Ok(avail) = probe_cached(
                    &mut cache,
                    &mut logged_errs,
                    &mut report.probe_errors,
                    probe,
                    &snap.save_path,
                ) && avail < min_free
                {
                    let rec = LowSpacePauseRecord {
                        torrent_id: snap.id.0,
                        save_path: snap.save_path.clone(),
                        paused_at_ms: now_ms,
                        observed_available_bytes: avail,
                        min_free_bytes: min_free,
                        reason: LifecyclePauseReason::LowDiskSpace,
                    };
                    self.paused_for_low_space.insert(snap.id, rec.clone());
                    report.paused_for_low_space.push(rec);
                }
                continue;
            }
            if snap.paused
                && !snap.awaiting_file_selection
                && snap.quarantine_reason.is_none()
                && !snap.paused_for_exit_change
                && self.paused_for_low_space.contains_key(&snap.id)
                && let Some(resume_free) = self.config.resume_free_bytes
                && let Ok(avail) = probe_cached(
                    &mut cache,
                    &mut logged_errs,
                    &mut report.probe_errors,
                    probe,
                    &snap.save_path,
                )
                && avail >= resume_free
            {
                self.paused_for_low_space.remove(&snap.id);
                report.resumed_from_low_space.push(snap.id.0);
            }
        }
    }

    fn eval_unregistered(
        &mut self,
        snapshots: &[TorrentStatusSnapshot],
        automation: &AutomationManager,
        now_ms: u64,
        tag: &str,
        report: &mut LifecycleTickReport,
    ) {
        let grace_ms = self.config.unregistered_grace_secs.saturating_mul(1_000);
        for snap in snapshots {
            if snap.has_unregistered_tracker {
                let since = *self.unregistered_since_ms.entry(snap.id).or_insert(now_ms);
                if now_ms.saturating_sub(since) < grace_ms {
                    continue;
                }
                let has_tag = self
                    .unregistered_tagged
                    .get(&snap.id)
                    .is_some_and(|t| t == tag)
                    && automation
                        .torrent_metadata(snap.id)
                        .is_some_and(|m| m.tags.contains(tag));
                if has_tag {
                    continue;
                }
                let prev = self
                    .unregistered_tagged
                    .get(&snap.id)
                    .filter(|t| t.as_str() != tag)
                    .cloned();
                let upd = TorrentMetadataUpdate {
                    add_tags: vec![tag.to_owned()],
                    remove_tags: prev.into_iter().collect(),
                    ..Default::default()
                };
                match automation.update_torrent_metadata(snap.id, &snap.save_path, upd) {
                    Ok(_) => {
                        self.unregistered_tagged.insert(snap.id, tag.to_owned());
                        report.tagged_unregistered.push((snap.id.0, tag.to_owned()));
                    }
                    Err(e) => report
                        .warnings
                        .push(format!("tag {} failed: {e}", snap.id.0)),
                }
            } else {
                self.unregistered_since_ms.remove(&snap.id);
                let rem = self.unregistered_tagged.get(&snap.id).cloned().or_else(|| {
                    automation
                        .torrent_metadata(snap.id)
                        .filter(|m| m.tags.contains(tag))
                        .map(|_| tag.to_owned())
                });
                if let Some(rem_tag) = rem {
                    let upd = TorrentMetadataUpdate {
                        remove_tags: vec![rem_tag.clone()],
                        ..Default::default()
                    };
                    match automation.update_torrent_metadata(snap.id, &snap.save_path, upd) {
                        Ok(_) => {
                            self.unregistered_tagged.remove(&snap.id);
                            report.untagged_recovered.push((snap.id.0, rem_tag));
                        }
                        Err(e) => report
                            .warnings
                            .push(format!("untag {} failed: {e}", snap.id.0)),
                    }
                }
            }
        }
    }

    pub async fn evaluate_session(
        &mut self,
        session: &SessionHandle,
        automation: &AutomationManager,
        probe: &dyn DiskSpaceProbe,
        now_ms: u64,
    ) -> LifecycleTickReport {
        let prev_paused = self.paused_for_low_space.clone();
        let snapshots = session.list_torrents().await;
        let mut report = self.evaluate_snapshots(&snapshots, automation, probe, now_ms);

        for rec in std::mem::take(&mut report.paused_for_low_space) {
            let tid = TorrentId(rec.torrent_id);
            match session.pause_torrent(tid).await {
                Ok(()) => report.paused_for_low_space.push(rec),
                Err(err) => {
                    self.paused_for_low_space.remove(&tid);
                    report
                        .warnings
                        .push(format!("pause {} failed: {err}", rec.torrent_id));
                }
            }
        }
        for raw_id in std::mem::take(&mut report.resumed_from_low_space) {
            let tid = TorrentId(raw_id);
            match session.resume_torrent(tid).await {
                Ok(()) => report.resumed_from_low_space.push(raw_id),
                Err(err) => {
                    if let Some(old) = prev_paused.get(&tid) {
                        self.paused_for_low_space.insert(tid, old.clone());
                    }
                    report
                        .warnings
                        .push(format!("resume {raw_id} failed: {err}"));
                }
            }
        }
        report
    }
}

fn probe_cached<'a>(
    cache: &mut BTreeMap<&'a str, Result<u64, String>>,
    logged: &mut BTreeSet<String>,
    errors: &mut Vec<String>,
    probe: &dyn DiskSpaceProbe,
    save_path: &'a str,
) -> Result<u64, String> {
    if let Some(res) = cache.get(save_path) {
        return res.clone();
    }
    let res = probe
        .available_bytes(Path::new(save_path))
        .map_err(|e| format!("{save_path}: {e}"));
    if let Err(ref msg) = res
        && logged.insert(msg.clone())
    {
        errors.push(msg.clone());
    }
    cache.insert(save_path, res.clone());
    res
}

#[cfg(test)]
mod l17_tests {
    use std::sync::Arc;

    use bt_metainfo::{InfoHashSet, InfoHashV1, PeerId, TorrentId};

    use super::{LifecycleConfig, LifecycleEngine};
    use crate::automation::{AutomationManager, OsDiskSpaceProbe, SimDiskSpaceProbe};
    use crate::swarm::TorrentStatusSnapshot;

    fn test_snap(id: u64, save_path: &str, has_unregistered: bool) -> TorrentStatusSnapshot {
        TorrentStatusSnapshot {
            id: TorrentId(id),
            generation: 1,
            info_hashes: InfoHashSet::V1(InfoHashV1([u8::try_from(id).unwrap_or(1); 20])),
            local_peer_id: PeerId([1_u8; 20]),
            name: format!("t-{id}"),
            save_path: save_path.to_owned(),
            is_private: false,
            paused: false,
            metadata_known: true,
            is_finished: true,
            is_seeding: true,
            num_pieces: 1,
            num_have: 1,
            num_flushed: 1,
            total_size: 16_384,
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
            warnings: Vec::new(),
            seed_memory_shed: false,
            has_unregistered_tracker: has_unregistered,
            primary_tracker_domain: None,
        }
    }

    #[test]
    fn failed_untag_retains_unregistered_tagged_entry_until_update_succeeds() {
        let mgr = AutomationManager::new(Arc::new(OsDiskSpaceProbe));
        let mut engine = LifecycleEngine::new(LifecycleConfig {
            enabled: true,
            unregistered_tag: Some("unregistered".to_owned()),
            unregistered_grace_secs: 0,
            ..LifecycleConfig::default()
        })
        .unwrap_or_else(|e| panic!("lifecycle config: {e}"));
        let probe = SimDiskSpaceProbe::new(Some(10_000_000_000));

        let tid = TorrentId(77);
        let rep1 =
            engine.evaluate_snapshots(&[test_snap(77, "/downloads", true)], &mgr, &probe, 1_000);
        assert_eq!(rep1.tagged_unregistered.len(), 1);
        assert!(engine.unregistered_tagged.contains_key(&tid));

        // Force update_torrent_metadata to fail on recovery (auto_tmm=true with missing category).
        let mut failing_meta = mgr
            .torrent_metadata(tid)
            .unwrap_or_else(|| panic!("expected metadata for tid 77"));
        failing_meta.auto_tmm = true;
        failing_meta.category = Some("missing-category".to_owned());
        mgr.restore_torrent_metadata(tid, Some(failing_meta.clone()));

        let rep_fail =
            engine.evaluate_snapshots(&[test_snap(77, "/downloads", false)], &mgr, &probe, 2_000);
        assert!(rep_fail.untagged_recovered.is_empty());
        assert!(!rep_fail.warnings.is_empty());
        assert!(
            engine.unregistered_tagged.contains_key(&tid),
            "unregistered_tagged must stay set when untag metadata update fails"
        );

        // Once the category/auto_tmm issue clears, the retained entry allows recovery untagging.
        failing_meta.auto_tmm = false;
        failing_meta.category = None;
        mgr.restore_torrent_metadata(tid, Some(failing_meta));
        let rep_ok =
            engine.evaluate_snapshots(&[test_snap(77, "/downloads", false)], &mgr, &probe, 3_000);
        assert_eq!(rep_ok.untagged_recovered.len(), 1);
        assert!(!engine.unregistered_tagged.contains_key(&tid));
    }
}
