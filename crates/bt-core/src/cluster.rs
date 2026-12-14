//! Local hardlink/same-path torrent cluster discovery, link-preserving relocation,
//! and sibling-safe unlink orchestration (`bt-core`).
//!
//! Strictly local filesystem metadata only (never exposed over BitTorrent wire,
//! tracker, or DHT protocol messages).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use bt_disk::DiskError;
use bt_disk::cluster_io::{
    ClusterRelocateEntry, ClusterRelocateOptions, ClusterRelocateReport, FileIdentity,
    FileIdentityKey, query_file_identity_confined_roots, relocate_cluster_files,
};
use bt_disk::path::{
    canonicalize_save_root, is_symlink_or_reparse, remove_confined_file,
    remove_confined_internal_file, resolve_confined_path, validate_relative_path,
};
use bt_metainfo::TorrentId;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::automation::{AutomationManager, TorrentMetadataUpdate};
use crate::lifecycle::{FileOwnershipIndex, TorrentFileOwnershipRecord};
use crate::{CoreError, SessionHandle};

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ClusterError {
    #[error("torrent not found {0:?}")]
    UnknownTorrent(TorrentId),
    #[error("cluster operation requires at least one existing approved save root")]
    NoApprovedRoots,
    #[error("invalid cluster destination path: {0}")]
    InvalidDestination(String),
    #[error("cluster destination '{0}' is outside approved_save_roots")]
    DestinationOutsideApprovedRoots(String),
    #[error("path confinement or symlink escape rejected: {0}")]
    PathConfinement(String),
    #[error("cluster destination conflict: {0}")]
    DestinationConflict(String),
    #[error("disk error: {0}")]
    Disk(#[from] DiskError),
    #[error("core error: {0}")]
    Core(#[from] CoreError),
    #[error("cluster I/O error: {0}")]
    Io(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterMemberRecord {
    pub torrent_id: u64,
    pub name: String,
    pub save_path: String,
    pub rel_path: String,
    pub link_count: u64,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterSiblingSummary {
    pub torrent_id: u64,
    pub name: String,
    pub save_path: String,
    pub shared_file_count: usize,
    pub shared_bytes: u64,
    pub same_path_overlap: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterSharedFileView {
    pub rel_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_id_hex: Option<String>,
    pub link_count: u64,
    pub size_bytes: u64,
    pub same_path_overlap: bool,
    pub sibling_torrent_ids: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorrentClusterView {
    pub torrent_id: u64,
    pub linked_siblings: Vec<ClusterSiblingSummary>,
    pub shared_files: Vec<ClusterSharedFileView>,
    pub total_shared_bytes: u64,
    pub has_same_path_overlap: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterDeleteMode {
    UnlinkTorrentOnly,
    DeleteEntireCluster,
}

impl ClusterDeleteMode {
    #[must_use]
    pub const fn as_query_str(self) -> &'static str {
        match self {
            Self::UnlinkTorrentOnly => "unlink_torrent_only",
            Self::DeleteEntireCluster => "delete_entire_cluster",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiblingSafeUnlinkPlan {
    pub torrent_id: TorrentId,
    pub save_path: PathBuf,
    pub exclusive_rel_paths: Vec<String>,
    pub preserved_shared_rel_paths: Vec<String>,
    pub part_file_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterDeleteReport {
    pub delete_mode: ClusterDeleteMode,
    pub removed_ids: Vec<u64>,
    pub unlinked_files: usize,
    pub preserved_shared_paths: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelocatedMemberResult {
    pub torrent_id: u64,
    pub name: String,
    pub old_save_path: String,
    pub new_save_path: String,
    pub was_paused: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterRelocateOutcome {
    pub torrent_id: u64,
    pub destination: String,
    pub moved_members: Vec<RelocatedMemberResult>,
    pub unique_identities: usize,
    pub same_volume_linked: usize,
    pub same_volume_renamed: usize,
    pub cross_volume_copied: usize,
    pub cross_volume_linked: usize,
    pub unchanged: usize,
    pub bytes_copied: u64,
}

#[derive(Clone, Debug, Default)]
pub struct TorrentClusterIndex {
    ownership: FileOwnershipIndex,
    records: BTreeMap<TorrentId, TorrentFileOwnershipRecord>,
    by_identity: BTreeMap<FileIdentityKey, Vec<ClusterMemberRecord>>,
    member_files: BTreeMap<(TorrentId, String), (FileIdentity, u64)>,
}

impl TorrentClusterIndex {
    /// Builds a [`TorrentClusterIndex`] from ownership records and confined `approved_save_roots`.
    #[must_use]
    pub fn build(records: &[TorrentFileOwnershipRecord], approved_save_roots: &[PathBuf]) -> Self {
        let ownership = FileOwnershipIndex::from_records(records);
        let mut record_map = BTreeMap::new();
        let mut by_identity: BTreeMap<FileIdentityKey, Vec<ClusterMemberRecord>> = BTreeMap::new();
        let mut member_files: BTreeMap<(TorrentId, String), (FileIdentity, u64)> = BTreeMap::new();

        for rec in records {
            record_map.insert(rec.torrent_id, rec.clone());
            if approved_save_roots.is_empty() {
                continue;
            }
            let root = Path::new(&rec.save_path);
            for rel_path in &rec.rel_paths {
                let Ok(identity) =
                    query_file_identity_confined_roots(approved_save_roots, root, rel_path)
                else {
                    continue;
                };
                let size_bytes = confined_regular_file_size(root, rel_path).unwrap_or(0);
                member_files.insert((rec.torrent_id, rel_path.clone()), (identity, size_bytes));
                let list = by_identity.entry(identity.key()).or_default();
                if !list
                    .iter()
                    .any(|m| m.torrent_id == rec.torrent_id.0 && m.rel_path == *rel_path)
                {
                    list.push(ClusterMemberRecord {
                        torrent_id: rec.torrent_id.0,
                        name: rec.name.clone(),
                        save_path: rec.save_path.clone(),
                        rel_path: rel_path.clone(),
                        link_count: identity.link_count,
                        size_bytes,
                    });
                }
            }
        }

        for list in by_identity.values_mut() {
            list.sort_by(|a, b| (a.torrent_id, &a.rel_path).cmp(&(b.torrent_id, &b.rel_path)));
        }

        Self {
            ownership,
            records: record_map,
            by_identity,
            member_files,
        }
    }

    /// Collects live ownership records from `session` and indexes local file identities off-thread.
    pub async fn from_session(
        session: &SessionHandle,
        approved_save_roots: Vec<PathBuf>,
    ) -> Result<Self, ClusterError> {
        let records = session.collect_file_ownership().await;
        tokio::task::spawn_blocking(move || Self::build(&records, &approved_save_roots))
            .await
            .map_err(|e| ClusterError::Io(format!("cluster index task panicked: {e}")))
    }

    #[must_use]
    pub const fn ownership(&self) -> &FileOwnershipIndex {
        &self.ownership
    }

    #[must_use]
    pub const fn identity_map(&self) -> &BTreeMap<FileIdentityKey, Vec<ClusterMemberRecord>> {
        &self.by_identity
    }

    #[must_use]
    pub fn record(&self, id: TorrentId) -> Option<&TorrentFileOwnershipRecord> {
        self.records.get(&id)
    }

    /// Returns all connected cluster member IDs (including `id`) linked via shared `(device_id, file_id)`
    /// or exact canonical path overlap.
    pub fn cluster_member_ids(&self, id: TorrentId) -> Result<Vec<TorrentId>, ClusterError> {
        if !self.records.contains_key(&id) {
            return Err(ClusterError::UnknownTorrent(id));
        }
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        visited.insert(id);
        queue.push_back(id);

        while let Some(cur) = queue.pop_front() {
            let Some(rec) = self.records.get(&cur) else {
                continue;
            };
            for rel_path in &rec.rel_paths {
                for owner in self.owners_at_path(&rec.save_path, rel_path) {
                    if visited.insert(owner.torrent_id) {
                        queue.push_back(owner.torrent_id);
                    }
                }
                if let Some((identity, _)) = self.member_files.get(&(cur, rel_path.clone()))
                    && let Some(linked) = self.by_identity.get(&identity.key())
                {
                    for member in linked {
                        let sib = TorrentId(member.torrent_id);
                        if visited.insert(sib) {
                            queue.push_back(sib);
                        }
                    }
                }
            }
        }

        Ok(visited.into_iter().collect())
    }

    /// Inspects linked siblings and shared files for torrent `id`.
    pub fn inspect_torrent_cluster(
        &self,
        id: TorrentId,
    ) -> Result<TorrentClusterView, ClusterError> {
        let rec = self
            .records
            .get(&id)
            .ok_or(ClusterError::UnknownTorrent(id))?;
        let member_ids = self.cluster_member_ids(id)?;

        let mut shared_files = Vec::new();
        let mut seen_total_keys: BTreeSet<String> = BTreeSet::new();
        let mut total_shared_bytes = 0_u64;
        let mut has_same_path_overlap = false;
        let mut observed_device_id: Option<u64> = None;

        // Track per-sibling shared stats against `id`'s files.
        let mut sibling_stats: BTreeMap<TorrentId, (usize, u64, bool, BTreeSet<String>)> =
            BTreeMap::new();
        for &mid in &member_ids {
            if mid != id {
                sibling_stats.insert(mid, (0, 0, false, BTreeSet::new()));
            }
        }

        for rel_path in &rec.rel_paths {
            let mut same_path_siblings = BTreeSet::new();
            for owner in self.owners_at_path(&rec.save_path, rel_path) {
                if owner.torrent_id != id {
                    same_path_siblings.insert(owner.torrent_id);
                }
            }

            let file_info = self.member_files.get(&(id, rel_path.clone())).copied();
            let mut identity_siblings = BTreeSet::new();
            if let Some((identity, _)) = file_info {
                if observed_device_id.is_none() {
                    observed_device_id = Some(identity.device_id);
                }
                if let Some(linked) = self.by_identity.get(&identity.key()) {
                    for member in linked {
                        let sib = TorrentId(member.torrent_id);
                        if sib != id {
                            identity_siblings.insert(sib);
                        }
                    }
                }
            }

            let mut union_siblings = same_path_siblings.clone();
            union_siblings.extend(identity_siblings);
            if union_siblings.is_empty() {
                continue;
            }

            let is_same_path = !same_path_siblings.is_empty();
            if is_same_path {
                has_same_path_overlap = true;
            }

            let (device_id, file_id_hex, link_count, size_bytes, dedup_key) = match file_info {
                Some((identity, size)) => (
                    Some(identity.device_id),
                    Some(format!("{:032x}", identity.file_id)),
                    identity.link_count,
                    size,
                    format!("id:{:016x}:{:032x}", identity.device_id, identity.file_id),
                ),
                None => (
                    None,
                    None,
                    1,
                    0,
                    format!("path:{}", joined_display_key(&rec.save_path, rel_path)),
                ),
            };

            if seen_total_keys.insert(dedup_key.clone()) {
                total_shared_bytes = total_shared_bytes.saturating_add(size_bytes);
            }

            for &sib_id in &union_siblings {
                if let Some((count, bytes, overlap, seen_sib_keys)) = sibling_stats.get_mut(&sib_id)
                {
                    *count = count.saturating_add(1);
                    if seen_sib_keys.insert(dedup_key.clone()) {
                        *bytes = bytes.saturating_add(size_bytes);
                    }
                    if same_path_siblings.contains(&sib_id) {
                        *overlap = true;
                    }
                }
            }

            shared_files.push(ClusterSharedFileView {
                rel_path: rel_path.clone(),
                device_id,
                file_id_hex,
                link_count,
                size_bytes,
                same_path_overlap: is_same_path,
                sibling_torrent_ids: union_siblings.into_iter().map(|t| t.0).collect(),
            });
        }

        let mut linked_siblings = Vec::new();
        for (sib_id, (shared_file_count, shared_bytes, same_path_overlap, _)) in sibling_stats {
            if let Some(sib_rec) = self.records.get(&sib_id) {
                linked_siblings.push(ClusterSiblingSummary {
                    torrent_id: sib_id.0,
                    name: sib_rec.name.clone(),
                    save_path: sib_rec.save_path.clone(),
                    shared_file_count,
                    shared_bytes,
                    same_path_overlap,
                });
            }
        }

        Ok(TorrentClusterView {
            torrent_id: id.0,
            linked_siblings,
            shared_files,
            total_shared_bytes,
            has_same_path_overlap,
            device_id: observed_device_id,
        })
    }

    /// Computes which files belong exclusively to `id` vs canonical paths shared directly by siblings.
    pub fn plan_sibling_safe_unlink(
        &self,
        id: TorrentId,
    ) -> Result<SiblingSafeUnlinkPlan, ClusterError> {
        let rec = self
            .records
            .get(&id)
            .ok_or(ClusterError::UnknownTorrent(id))?;
        let mut exclusive_rel_paths = Vec::new();
        let mut preserved_shared_rel_paths = Vec::new();

        for rel_path in &rec.rel_paths {
            let shared_same_path = self
                .owners_at_path(&rec.save_path, rel_path)
                .iter()
                .any(|o| o.torrent_id != id);
            if shared_same_path {
                preserved_shared_rel_paths.push(rel_path.clone());
            } else {
                exclusive_rel_paths.push(rel_path.clone());
            }
        }

        Ok(SiblingSafeUnlinkPlan {
            torrent_id: id,
            save_path: PathBuf::from(&rec.save_path),
            exclusive_rel_paths,
            preserved_shared_rel_paths,
            part_file_name: format!(".bt_{:016x}.parts", id.0),
        })
    }

    fn owners_at_path(
        &self,
        save_path: &str,
        rel_path: &str,
    ) -> &[crate::lifecycle::OwnedFileOwner] {
        let Ok(segs) = validate_relative_path(rel_path) else {
            return &[];
        };
        let full = segs
            .into_iter()
            .fold(PathBuf::from(save_path), |p, s| p.join(s));
        self.ownership.owners_of(&full)
    }
}

/// Validates that `raw_dest` is non-traversal, free of symlink/reparse components, and strictly
/// confined within one of `approved_save_roots`.
pub fn validate_cluster_dest_root(
    approved_save_roots: &[PathBuf],
    raw_dest: &str,
) -> Result<String, ClusterError> {
    if approved_save_roots.is_empty() {
        return Err(ClusterError::NoApprovedRoots);
    }
    let sanitized = bt_state::sanitize_resume_save_path(raw_dest)
        .map_err(|e| ClusterError::InvalidDestination(e.to_string()))?;

    let mut canon_approved = Vec::new();
    for root in approved_save_roots {
        if root.as_os_str().is_empty()
            || root.components().any(|c| matches!(c, Component::ParentDir))
        {
            return Err(ClusterError::PathConfinement(format!(
                "invalid approved root: {}",
                root.display()
            )));
        }
        match std::fs::symlink_metadata(root) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta, root) || !meta.is_dir() {
                    return Err(ClusterError::PathConfinement(format!(
                        "approved root is symlink/reparse or non-directory: {}",
                        root.display()
                    )));
                }
                let canon = std::fs::canonicalize(root)
                    .map_err(|e| ClusterError::Io(format!("{}: {e}", root.display())))?;
                if !canon.is_dir() {
                    return Err(ClusterError::PathConfinement(format!(
                        "canonical approved root is not a directory: {}",
                        canon.display()
                    )));
                }
                canon_approved.push(canon);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(ClusterError::Io(format!("{}: {err}", root.display()))),
        }
    }
    if canon_approved.is_empty() {
        return Err(ClusterError::NoApprovedRoots);
    }

    let raw_path = Path::new(&sanitized);
    if raw_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(ClusterError::PathConfinement(sanitized));
    }

    let (existing_ancestor, suffix) = split_existing_ancestor(raw_path)?;
    let canon_ancestor = std::fs::canonicalize(&existing_ancestor)
        .map_err(|e| ClusterError::Io(format!("{}: {e}", existing_ancestor.display())))?;
    let Some(matched_approved) = canon_approved
        .iter()
        .find(|approved| is_dir_within_root(&canon_ancestor, approved))
    else {
        return Err(ClusterError::DestinationOutsideApprovedRoots(sanitized));
    };

    verify_ancestors_non_symlink(&existing_ancestor, matched_approved)?;
    for seg in &suffix {
        bt_sys::fs::validate_single_confined_segment(seg)
            .map_err(|e| ClusterError::PathConfinement(e.to_string()))?;
    }
    Ok(sanitized)
}

/// Relocates all torrents in `id`'s cluster to `dest` inside `approved_save_roots`, preserving
/// hardlinks, updating all member `save_path`s and resume records, and restoring pre-move pause state.
pub async fn relocate_torrent_cluster(
    session: &SessionHandle,
    automation: &AutomationManager,
    approved_save_roots: &[PathBuf],
    id: TorrentId,
    dest: &str,
    force_cross_volume_copy: bool,
) -> Result<ClusterRelocateOutcome, ClusterError> {
    let roots_owned = approved_save_roots.to_vec();
    let dest_owned = dest.to_owned();
    let dest_sanitized =
        tokio::task::spawn_blocking(move || validate_cluster_dest_root(&roots_owned, &dest_owned))
            .await
            .map_err(|e| ClusterError::Io(format!("destination validation panicked: {e}")))??;

    let index = TorrentClusterIndex::from_session(session, approved_save_roots.to_vec()).await?;
    let member_ids = index.cluster_member_ids(id)?;

    let mut member_records = Vec::with_capacity(member_ids.len());
    for &mid in &member_ids {
        let rec = index
            .record(mid)
            .ok_or(ClusterError::UnknownTorrent(mid))?
            .clone();
        member_records.push(rec);
    }

    // Fail closed if any cluster member's source root is outside approved_save_roots.
    let roots_check = approved_save_roots.to_vec();
    let src_paths_check: Vec<String> = member_records.iter().map(|r| r.save_path.clone()).collect();
    tokio::task::spawn_blocking(move || -> Result<(), ClusterError> {
        for raw_src in src_paths_check {
            let _ = validate_cluster_dest_root(&roots_check, &raw_src)?;
        }
        Ok(())
    })
    .await
    .map_err(|e| ClusterError::Io(format!("source validation panicked: {e}")))??;

    let mut snapshots = Vec::with_capacity(member_ids.len());
    for &mid in &member_ids {
        let snap = session
            .torrent_status(mid)
            .await
            .ok_or(ClusterError::UnknownTorrent(mid))?;
        snapshots.push((mid, snap.name, snap.save_path, snap.paused));
    }

    let member_refs: Vec<&TorrentFileOwnershipRecord> = member_records.iter().collect();
    let planned_dests = plan_member_destinations(&member_refs, &dest_sanitized)?;

    let records_for_entries = member_records.clone();
    let dests_for_entries = planned_dests.clone();
    let entries = tokio::task::spawn_blocking(move || {
        build_relocate_entries(&records_for_entries, &dests_for_entries)
    })
    .await
    .map_err(|e| ClusterError::Io(format!("relocate entry planning panicked: {e}")))??;

    // Pause active cluster members and flush dirty disk cache before closing FDs and moving files.
    let mut paused_ids = Vec::with_capacity(snapshots.len());
    for &(mid, _, _, was_paused) in &snapshots {
        if !was_paused {
            if let Err(err) = session.pause_torrent(mid).await {
                rollback_relocation_state(session, &snapshots, &[], &paused_ids).await;
                return Err(ClusterError::Core(err));
            }
            paused_ids.push(mid);
        }
    }
    for &mid in &member_ids {
        if let Err(err) = session.disk().flush_torrent_cache(mid).await {
            rollback_relocation_state(session, &snapshots, &[], &paused_ids).await;
            return Err(ClusterError::Disk(err));
        }
    }
    let mut unregistered_ids = Vec::with_capacity(member_ids.len());
    for &mid in &member_ids {
        if let Err(err) = session.disk().unregister_torrent_layout(mid).await {
            rollback_relocation_state(session, &snapshots, &unregistered_ids, &paused_ids).await;
            return Err(ClusterError::Disk(err));
        }
        unregistered_ids.push(mid);
    }

    let roots_move = approved_save_roots.to_vec();
    let unique_dests: BTreeSet<String> = planned_dests.values().cloned().collect();
    let move_res =
        tokio::task::spawn_blocking(move || -> Result<ClusterRelocateReport, DiskError> {
            if entries.is_empty() {
                for d in unique_dests {
                    let _ = canonicalize_save_root(Path::new(&d), true)?;
                }
                return Ok(ClusterRelocateReport::default());
            }
            relocate_cluster_files(
                &roots_move,
                &entries,
                ClusterRelocateOptions {
                    sparse: true,
                    force_cross_volume_copy,
                    prune_empty_src_dirs: true,
                },
            )
        })
        .await
        .map_err(|e| ClusterError::Io(format!("cluster relocate worker panicked: {e}")))?;

    let report = match move_res {
        Ok(rep) => rep,
        Err(disk_err) => {
            rollback_relocation_state(session, &snapshots, &unregistered_ids, &paused_ids).await;
            return Err(map_relocate_disk_err(disk_err));
        }
    };

    let mut moved_members = Vec::with_capacity(snapshots.len());
    for (mid, name, old_save_path, was_paused) in &snapshots {
        let new_save_path = planned_dests
            .get(mid)
            .cloned()
            .unwrap_or_else(|| dest_sanitized.clone());
        if let Err(err) = session
            .rebind_torrent_save_path(*mid, new_save_path.clone())
            .await
        {
            // Re-register any still-unregistered members at their old path and resume paused ones.
            rollback_relocation_state(session, &snapshots, &unregistered_ids, &paused_ids).await;
            return Err(ClusterError::Core(err));
        }
        unregistered_ids.retain(|id| id != mid);

        let is_auto_tmm = automation
            .torrent_metadata(*mid)
            .is_some_and(|m| m.auto_tmm);
        if !is_auto_tmm {
            let _ = automation.update_torrent_metadata(
                *mid,
                old_save_path,
                TorrentMetadataUpdate {
                    manual_save_path: Some(new_save_path.clone()),
                    ..Default::default()
                },
            );
        }
        automation.record_relocation_committed(
            *mid,
            Some(old_save_path.clone()),
            new_save_path.clone(),
        );
        moved_members.push(RelocatedMemberResult {
            torrent_id: mid.0,
            name: name.clone(),
            old_save_path: old_save_path.clone(),
            new_save_path,
            was_paused: *was_paused,
        });
    }

    session.flush_pending_state_ops().await;

    for &(mid, _, _, was_paused) in &snapshots {
        if !was_paused {
            session.resume_torrent(mid).await?;
        }
    }

    Ok(ClusterRelocateOutcome {
        torrent_id: id.0,
        destination: dest_sanitized,
        moved_members,
        unique_identities: report.unique_identities,
        same_volume_linked: report.same_volume_linked,
        same_volume_renamed: report.same_volume_renamed,
        cross_volume_copied: report.cross_volume_copied,
        cross_volume_linked: report.cross_volume_linked,
        unchanged: report.unchanged,
        bytes_copied: report.bytes_copied,
    })
}

async fn rollback_relocation_state(
    session: &SessionHandle,
    snapshots: &[(TorrentId, String, String, bool)],
    unregistered_ids: &[TorrentId],
    paused_ids: &[TorrentId],
) {
    for &mid in unregistered_ids {
        if let Some((_, _, old_save_path, _)) = snapshots.iter().find(|(id, _, _, _)| *id == mid) {
            let _ = session
                .rebind_torrent_save_path(mid, old_save_path.clone())
                .await;
        }
    }
    for &mid in paused_ids {
        let _ = session.resume_torrent(mid).await;
    }
}

/// Removes `id` from `session` and unlinks only canonical files not directly shared by a same-path sibling.
pub async fn unlink_torrent_only(
    session: &SessionHandle,
    automation: &AutomationManager,
    index: &TorrentClusterIndex,
    id: TorrentId,
) -> Result<ClusterDeleteReport, ClusterError> {
    let plan = index.plan_sibling_safe_unlink(id)?;
    let _ = session.pause_torrent(id).await;
    let _ = session.disk().unregister_torrent_layout(id).await;
    session.remove_torrent(id, false).await?;
    automation.remove_torrent_metadata(id);
    session.flush_pending_state_ops().await;

    let preserved_count = plan.preserved_shared_rel_paths.len();
    let unlinked_files = tokio::task::spawn_blocking(move || -> Result<usize, ClusterError> {
        let root = &plan.save_path;
        let canon_root = match canonicalize_non_symlink_existing_root(root)? {
            Some(c) => c,
            None => return Ok(0),
        };
        let mut unlinked = 0_usize;
        for rel in &plan.exclusive_rel_paths {
            if remove_confined_file(&canon_root, rel)? {
                unlinked = unlinked.saturating_add(1);
                prune_empty_parent_dirs(&canon_root, rel);
            }
        }
        let _ = remove_confined_internal_file(&canon_root, &plan.part_file_name)?;
        Ok(unlinked)
    })
    .await
    .map_err(|e| ClusterError::Io(format!("unlink worker panicked: {e}")))??;

    Ok(ClusterDeleteReport {
        delete_mode: ClusterDeleteMode::UnlinkTorrentOnly,
        removed_ids: vec![id.0],
        unlinked_files,
        preserved_shared_paths: preserved_count,
    })
}

/// Removes all torrents in `id`'s cluster from `session` and deletes all of their files cleanly.
pub async fn delete_entire_cluster(
    session: &SessionHandle,
    automation: &AutomationManager,
    index: &TorrentClusterIndex,
    id: TorrentId,
) -> Result<ClusterDeleteReport, ClusterError> {
    let member_ids = index.cluster_member_ids(id)?;
    let mut member_records = Vec::with_capacity(member_ids.len());
    for &mid in &member_ids {
        let rec = index
            .record(mid)
            .ok_or(ClusterError::UnknownTorrent(mid))?
            .clone();
        member_records.push(rec);
    }

    for &mid in &member_ids {
        let _ = session.pause_torrent(mid).await;
        let _ = session.disk().unregister_torrent_layout(mid).await;
    }
    let mut removed_ids = Vec::with_capacity(member_ids.len());
    for &mid in &member_ids {
        session.remove_torrent(mid, false).await?;
        automation.remove_torrent_metadata(mid);
        removed_ids.push(mid.0);
    }
    session.flush_pending_state_ops().await;

    let unlinked_files = tokio::task::spawn_blocking(move || -> Result<usize, ClusterError> {
        let mut seen_paths = BTreeSet::new();
        let mut unlinked = 0_usize;
        for rec in &member_records {
            let root = Path::new(&rec.save_path);
            let Some(canon_root) = canonicalize_non_symlink_existing_root(root)? else {
                continue;
            };
            for rel in &rec.rel_paths {
                let key = format!("{}\0{rel}", path_key(&canon_root));
                if !seen_paths.insert(key) {
                    continue;
                }
                if remove_confined_file(&canon_root, rel)? {
                    unlinked = unlinked.saturating_add(1);
                    prune_empty_parent_dirs(&canon_root, rel);
                }
            }
            let part_name = format!(".bt_{:016x}.parts", rec.torrent_id.0);
            let _ = remove_confined_internal_file(&canon_root, &part_name)?;
        }
        Ok(unlinked)
    })
    .await
    .map_err(|e| ClusterError::Io(format!("cluster delete worker panicked: {e}")))??;

    Ok(ClusterDeleteReport {
        delete_mode: ClusterDeleteMode::DeleteEntireCluster,
        removed_ids,
        unlinked_files,
        preserved_shared_paths: 0,
    })
}

fn plan_member_destinations(
    members: &[&TorrentFileOwnershipRecord],
    dest_sanitized: &str,
) -> Result<BTreeMap<TorrentId, String>, ClusterError> {
    let mut groups: BTreeMap<String, (PathBuf, Vec<&TorrentFileOwnershipRecord>)> = BTreeMap::new();
    for &rec in members {
        let canon_or_lex = resolve_canonical_or_lexical(Path::new(&rec.save_path));
        let key = path_key(&canon_or_lex);
        groups
            .entry(key)
            .or_insert_with(|| (canon_or_lex, Vec::new()))
            .1
            .push(rec);
    }

    let mut flat_targets: BTreeSet<String> = BTreeSet::new();
    let mut flat_collides = false;
    if groups.len() > 1 {
        'outer: for (src_key, (_, group_recs)) in &groups {
            let mut per_root_rels: BTreeSet<&str> = BTreeSet::new();
            for rec in group_recs {
                for rel in &rec.rel_paths {
                    per_root_rels.insert(rel.as_str());
                }
            }
            for rel in per_root_rels {
                if !flat_targets.insert(rel.to_owned()) {
                    flat_collides = true;
                    let _ = src_key;
                    break 'outer;
                }
            }
        }
    }

    let mut out = BTreeMap::new();
    if groups.len() <= 1 || !flat_collides {
        for &rec in members {
            out.insert(rec.torrent_id, dest_sanitized.to_owned());
        }
        return Ok(out);
    }

    // Distinct source roots collide on relative paths (e.g. `src_a/movie.bin` and `src_b/movie.bin`).
    // Preserve distinguishing subpaths underneath `dest_sanitized` while grouping same-path siblings.
    let group_paths: Vec<&PathBuf> = groups.values().map(|(p, _)| p).collect();
    let common_prefix = longest_common_dir_prefix(&group_paths);
    let mut suffix_assigned: BTreeMap<TorrentId, String> = BTreeMap::new();
    let mut used_suffix_dirs = BTreeSet::new();
    let mut suffix_ok = true;

    for (canon_src, group_recs) in groups.values() {
        let Ok(rel_sub) = canon_src.strip_prefix(&common_prefix) else {
            suffix_ok = false;
            break;
        };
        let segs: Vec<String> = rel_sub
            .components()
            .filter_map(|c| match c {
                Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect();
        if segs.is_empty()
            || segs.iter().any(|s| {
                bt_sys::fs::validate_single_confined_segment(std::ffi::OsStr::new(s)).is_err()
            })
        {
            suffix_ok = false;
            break;
        }
        let joined = join_display_subdir(dest_sanitized, &segs)?;
        let joined_key = path_key(Path::new(&joined));
        if !used_suffix_dirs.insert(joined_key) {
            suffix_ok = false;
            break;
        }
        for rec in group_recs {
            suffix_assigned.insert(rec.torrent_id, joined.clone());
        }
    }

    if suffix_ok {
        return Ok(suffix_assigned);
    }

    // Fallback: assign distinct leaf directory names under `dest_sanitized` per source group.
    let mut used_leaf_dirs = BTreeSet::new();
    for (canon_src, group_recs) in groups.values() {
        let lowest_tid = group_recs.iter().map(|r| r.torrent_id.0).min().unwrap_or(0);
        let raw_leaf = canon_src
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| {
                !s.is_empty()
                    && bt_sys::fs::validate_single_confined_segment(std::ffi::OsStr::new(s)).is_ok()
            })
            .unwrap_or("cluster");
        let mut candidate = raw_leaf.to_owned();
        if !used_leaf_dirs.insert(candidate.to_ascii_lowercase()) {
            candidate = format!("{raw_leaf}-{lowest_tid}");
            let mut n = 1_u64;
            while !used_leaf_dirs.insert(candidate.to_ascii_lowercase()) {
                candidate = format!("{raw_leaf}-{lowest_tid}-{n}");
                n = n.saturating_add(1);
            }
        }
        let joined = join_display_subdir(dest_sanitized, &[candidate])?;
        for rec in group_recs {
            out.insert(rec.torrent_id, joined.clone());
        }
    }

    Ok(out)
}

fn build_relocate_entries(
    records: &[TorrentFileOwnershipRecord],
    dests: &BTreeMap<TorrentId, String>,
) -> Result<Vec<ClusterRelocateEntry>, ClusterError> {
    let mut entries = Vec::new();
    for rec in records {
        let Some(dst_str) = dests.get(&rec.torrent_id) else {
            continue;
        };
        let src_root = PathBuf::from(&rec.save_path);
        let dst_root = PathBuf::from(dst_str);
        if !src_root.exists() {
            continue;
        }
        for rel_path in &rec.rel_paths {
            match resolve_confined_path(&src_root, rel_path, false) {
                Ok((_, full_path)) => match std::fs::symlink_metadata(&full_path) {
                    Ok(meta) => {
                        if is_symlink_or_reparse(&meta, &full_path) {
                            return Err(ClusterError::PathConfinement(format!(
                                "symlink/reparse blocked during relocate: {}",
                                full_path.display()
                            )));
                        }
                        if meta.is_file() {
                            entries.push(ClusterRelocateEntry {
                                src_root: src_root.clone(),
                                src_rel_path: rel_path.clone(),
                                dst_root: dst_root.clone(),
                                dst_rel_path: rel_path.clone(),
                            });
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(ClusterError::Io(format!("{}: {e}", full_path.display())));
                    }
                },
                Err(DiskError::MissingFiles(_)) => {}
                Err(err) => return Err(ClusterError::Disk(err)),
            }
        }
        let part_name = format!(".bt_{:016x}.parts", rec.torrent_id.0);
        if let Ok(part_path) =
            bt_disk::path::resolve_confined_internal_file(&src_root, &part_name, false)
            && let Ok(meta) = std::fs::symlink_metadata(&part_path)
            && !is_symlink_or_reparse(&meta, &part_path)
            && meta.is_file()
        {
            entries.push(ClusterRelocateEntry {
                src_root,
                src_rel_path: part_name.clone(),
                dst_root,
                dst_rel_path: part_name,
            });
        }
    }
    Ok(entries)
}

fn join_display_subdir(base_sanitized: &str, segs: &[String]) -> Result<String, ClusterError> {
    let mut joined = PathBuf::from(base_sanitized);
    for seg in segs {
        joined.push(seg);
    }
    bt_state::sanitize_resume_save_path(&joined.to_string_lossy())
        .map_err(|e| ClusterError::InvalidDestination(e.to_string()))
}

fn longest_common_dir_prefix(paths: &[&PathBuf]) -> PathBuf {
    let Some(first) = paths.first() else {
        return PathBuf::new();
    };
    let mut common: Vec<Component<'_>> = first.components().collect();
    for p in paths.iter().skip(1) {
        let comps: Vec<Component<'_>> = p.components().collect();
        let match_len = common
            .iter()
            .zip(comps.iter())
            .take_while(|(a, b)| a == b)
            .count();
        common.truncate(match_len);
    }
    let mut out = PathBuf::new();
    for comp in common {
        out.push(comp.as_os_str());
    }
    out
}

fn map_relocate_disk_err(err: DiskError) -> ClusterError {
    match err {
        DiskError::Io {
            kind: ErrorKind::AlreadyExists,
            message,
        } => ClusterError::DestinationConflict(message),
        DiskError::PathConfinementViolation(msg) => ClusterError::PathConfinement(msg),
        other => ClusterError::Disk(other),
    }
}

fn confined_regular_file_size(root: &Path, rel_path: &str) -> Option<u64> {
    let (_, full_path) = resolve_confined_path(root, rel_path, false).ok()?;
    let meta = std::fs::symlink_metadata(&full_path).ok()?;
    if is_symlink_or_reparse(&meta, &full_path) || !meta.is_file() {
        return None;
    }
    Some(meta.len())
}

fn canonicalize_non_symlink_existing_root(root: &Path) -> Result<Option<PathBuf>, ClusterError> {
    match std::fs::symlink_metadata(root) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta, root) || !meta.is_dir() {
                return Err(ClusterError::PathConfinement(format!(
                    "save root is symlink/reparse or non-directory: {}",
                    root.display()
                )));
            }
            let canon = std::fs::canonicalize(root)
                .map_err(|e| ClusterError::Io(format!("{}: {e}", root.display())))?;
            Ok(Some(canon))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(ClusterError::Io(format!("{}: {err}", root.display()))),
    }
}

fn prune_empty_parent_dirs(canon_root: &Path, rel_path: &str) {
    let Ok(segments) = validate_relative_path(rel_path) else {
        return;
    };
    let mut depth = segments.len().saturating_sub(1);
    while depth > 0 {
        let mut dir = canon_root.to_path_buf();
        for seg in segments.iter().take(depth) {
            dir.push(seg);
        }
        if dir == canon_root {
            break;
        }
        match std::fs::symlink_metadata(&dir) {
            Ok(meta) if !is_symlink_or_reparse(&meta, &dir) && meta.file_type().is_dir() => {
                if std::fs::remove_dir(&dir).is_err() {
                    break;
                }
            }
            _ => break,
        }
        depth = depth.saturating_sub(1);
    }
}

fn split_existing_ancestor(
    raw_root: &Path,
) -> Result<(PathBuf, Vec<std::ffi::OsString>), ClusterError> {
    let mut suffix_rev = Vec::new();
    let mut cur = raw_root.to_path_buf();
    loop {
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta, &cur) || !meta.is_dir() {
                    return Err(ClusterError::PathConfinement(format!(
                        "destination component is symlink/reparse or non-directory: {}",
                        cur.display()
                    )));
                }
                suffix_rev.reverse();
                return Ok((cur, suffix_rev));
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let Some(name) = cur.file_name().map(std::ffi::OsStr::to_os_string) else {
                    return Err(ClusterError::DestinationOutsideApprovedRoots(
                        raw_root.display().to_string(),
                    ));
                };
                suffix_rev.push(name);
                let Some(parent) = cur.parent() else {
                    return Err(ClusterError::DestinationOutsideApprovedRoots(
                        raw_root.display().to_string(),
                    ));
                };
                if parent.as_os_str().is_empty() {
                    cur = PathBuf::from(".");
                } else {
                    cur = parent.to_path_buf();
                }
            }
            Err(err) => return Err(ClusterError::Io(format!("{}: {err}", cur.display()))),
        }
    }
}

fn verify_ancestors_non_symlink(
    existing_ancestor: &Path,
    matched_approved: &Path,
) -> Result<(), ClusterError> {
    let mut cur = existing_ancestor;
    loop {
        let canon_cur = std::fs::canonicalize(cur)
            .map_err(|e| ClusterError::Io(format!("{}: {e}", cur.display())))?;
        if path_key(&canon_cur) == path_key(matched_approved) {
            return Ok(());
        }
        let meta = std::fs::symlink_metadata(cur)
            .map_err(|e| ClusterError::Io(format!("{}: {e}", cur.display())))?;
        if is_symlink_or_reparse(&meta, cur) || !meta.is_dir() {
            return Err(ClusterError::PathConfinement(format!(
                "intermediate directory component is symlink/reparse: {}",
                cur.display()
            )));
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent.as_os_str().is_empty() {
            break;
        }
        cur = parent;
    }
    Ok(())
}

fn is_dir_within_root(target_canon: &Path, approved_canon: &Path) -> bool {
    #[cfg(windows)]
    {
        let t = target_canon.to_string_lossy();
        let r = approved_canon.to_string_lossy();
        bt_sys::fs::normalize_win_dos_path(&t) == bt_sys::fs::normalize_win_dos_path(&r)
            || bt_sys::fs::is_win_final_path_within_root(&t, &r)
    }
    #[cfg(not(windows))]
    {
        target_canon == approved_canon || target_canon.starts_with(approved_canon)
    }
}

fn path_key(path: &Path) -> String {
    #[cfg(windows)]
    {
        bt_sys::fs::normalize_win_dos_path(&path.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        path.to_string_lossy().into_owned()
    }
}

fn resolve_canonical_or_lexical(path: &Path) -> PathBuf {
    let mut suffix = Vec::new();
    let mut cur = path;
    loop {
        if let Ok(canon) = std::fs::canonicalize(cur) {
            let out = suffix.into_iter().rev().fold(canon, |p, seg| p.join(seg));
            return normalize_lexical_path(&out);
        }
        let Some(name) = cur.file_name() else {
            break;
        };
        suffix.push(name.to_os_string());
        match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() => cur = p,
            _ => break,
        }
    }
    normalize_lexical_path(path)
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

fn joined_display_key(save_path: &str, rel_path: &str) -> String {
    let mut p = PathBuf::from(save_path);
    for seg in rel_path.split('/') {
        p.push(seg);
    }
    path_key(&resolve_canonical_or_lexical(&p))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shard::SwarmDisk;
    use crate::{SessionConfig, SessionOptions, SessionSupervisor};
    use bt_bencode::BencodeValue;
    use bt_disk::{
        BtDiskEngine, DiskConfig, OsCacheMode, OsStorageBackend, hardlink_confined_file,
        query_file_identity,
    };
    use bt_metainfo::{TorrentMetainfo, parse_torrent};
    use bt_net::{CompartmentPolicy, DnsPolicy, NetTransport, SimNetHarness, StrictTlsConfig};
    use bt_sim::{Clock, SimClock};
    use bt_state::{EphemeralStateStore, StateStore};
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    struct ScratchDir {
        path: PathBuf,
    }

    impl ScratchDir {
        fn new(label: &str) -> Self {
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "diskrete_cluster_{label}_{}_{n}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).unwrap_or_else(|e| panic!("mkdir scratch: {e}"));
            Self { path }
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn single_file_metainfo(file_name: &str, size: u64, source_tag: &str) -> TorrentMetainfo {
        let mut info = BTreeMap::new();
        info.insert(
            b"length".to_vec(),
            BencodeValue::Int(i64::try_from(size).unwrap_or(0)),
        );
        info.insert(
            b"name".to_vec(),
            BencodeValue::Bytes(file_name.as_bytes().to_vec()),
        );
        info.insert(b"piece length".to_vec(), BencodeValue::Int(16_384));
        info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0xAB_u8; 20]));
        info.insert(
            b"source".to_vec(),
            BencodeValue::Bytes(source_tag.as_bytes().to_vec()),
        );
        let mut root = BTreeMap::new();
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        parse_torrent(&bt_bencode::encode_value(&BencodeValue::Dict(root)))
            .unwrap_or_else(|e| panic!("parse_torrent: {e}"))
    }

    async fn start_test_session() -> (SessionHandle, Arc<EphemeralStateStore>) {
        let clock = Arc::new(SimClock::new());
        let harness = SimNetHarness::new(0x4F02_0001);
        harness.add_interface("wg0", vec![IpAddr::V4(Ipv4Addr::new(10, 77, 0, 2))]);
        let tls =
            StrictTlsConfig::with_custom_roots(Vec::new()).unwrap_or_else(|e| panic!("tls: {e}"));
        let transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
            CompartmentPolicy::VpnInterface {
                if_name: "wg0".to_owned(),
                address_family: bt_net::AddressFamilyPolicy::Ipv4Only,
                strict_kill_switch: true,
                suppress_v6_if_v4_only: true,
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "wg0",
            tls.clone(),
        ));
        let clock_dyn: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
        let disk: Arc<dyn SwarmDisk> = Arc::new(BtDiskEngine::with_backend(
            DiskConfig {
                probe_io_uring: false,
                io_threads: 1,
                hash_threads: 1,
                ..DiskConfig::default()
            },
            Arc::new(OsStorageBackend::new(32, OsCacheMode::Auto, false)),
            Arc::clone(&clock_dyn),
        ));
        let state = Arc::new(EphemeralStateStore::new().unwrap_or_else(|e| panic!("state: {e}")));
        let mut opts = SessionOptions::new(
            SessionConfig {
                swarm_shards: 2,
                ..SessionConfig::default()
            },
            tls,
        );
        opts.listen_port = 0;
        opts.enable_dht = false;
        opts.rng_seed = Some(0x4F02_0002);

        let session = SessionSupervisor::start(
            opts,
            clock_dyn,
            transport,
            disk,
            Arc::clone(&state) as Arc<dyn StateStore>,
        )
        .await
        .unwrap_or_else(|e| panic!("start session: {e}"));
        (session, state)
    }

    #[tokio::test]
    async fn cluster_discovery_detects_hardlinked_and_same_path_siblings() {
        let scratch = ScratchDir::new("discover");
        let approved = scratch.path.join("approved");
        let root_a = approved.join("tracker_a");
        let root_b = approved.join("tracker_b");
        let root_alone = approved.join("alone");
        std::fs::create_dir_all(&root_a).unwrap_or_else(|e| panic!("mkdir a: {e}"));
        std::fs::create_dir_all(&root_b).unwrap_or_else(|e| panic!("mkdir b: {e}"));
        std::fs::create_dir_all(&root_alone).unwrap_or_else(|e| panic!("mkdir alone: {e}"));

        let payload = vec![0x5A_u8; 4_096];
        std::fs::write(root_a.join("movie.mkv"), &payload)
            .unwrap_or_else(|e| panic!("write a: {e}"));
        hardlink_confined_file(&root_a, "movie.mkv", &root_b, "movie.mkv")
            .unwrap_or_else(|e| panic!("hardlink b: {e}"));
        std::fs::write(root_alone.join("solo.mkv"), b"solo-data")
            .unwrap_or_else(|e| panic!("write solo: {e}"));

        let (session, _) = start_test_session().await;
        session
            .add_torrent_with_resume_paused(
                TorrentId(1),
                root_a.to_string_lossy().into_owned(),
                single_file_metainfo("movie.mkv", 4_096, "A"),
                None,
                Vec::new(),
                None,
                true,
            )
            .await
            .unwrap_or_else(|e| panic!("add t1: {e}"));
        session
            .add_torrent_with_resume_paused(
                TorrentId(2),
                root_b.to_string_lossy().into_owned(),
                single_file_metainfo("movie.mkv", 4_096, "B"),
                None,
                Vec::new(),
                None,
                true,
            )
            .await
            .unwrap_or_else(|e| panic!("add t2: {e}"));
        session
            .add_torrent_with_resume_paused(
                TorrentId(3),
                root_b.to_string_lossy().into_owned(),
                single_file_metainfo("movie.mkv", 4_096, "B-SAME-PATH"),
                None,
                Vec::new(),
                None,
                true,
            )
            .await
            .unwrap_or_else(|e| panic!("add t3: {e}"));
        session
            .add_torrent_with_resume_paused(
                TorrentId(4),
                root_alone.to_string_lossy().into_owned(),
                single_file_metainfo("solo.mkv", 9, "SOLO"),
                None,
                Vec::new(),
                None,
                true,
            )
            .await
            .unwrap_or_else(|e| panic!("add t4: {e}"));

        let idx = TorrentClusterIndex::from_session(&session, vec![approved])
            .await
            .unwrap_or_else(|e| panic!("build index: {e}"));

        let view1 = idx
            .inspect_torrent_cluster(TorrentId(1))
            .unwrap_or_else(|e| panic!("inspect 1: {e}"));
        assert_eq!(view1.torrent_id, 1);
        assert_eq!(view1.linked_siblings.len(), 2);
        assert!(!view1.has_same_path_overlap);
        assert_eq!(view1.total_shared_bytes, 4_096);
        assert!(view1.device_id.is_some());
        assert_eq!(view1.shared_files.len(), 1);
        assert_eq!(
            view1
                .shared_files
                .first()
                .map(|f| f.sibling_torrent_ids.as_slice()),
            Some([2, 3].as_slice())
        );

        let view2 = idx
            .inspect_torrent_cluster(TorrentId(2))
            .unwrap_or_else(|e| panic!("inspect 2: {e}"));
        assert!(view2.has_same_path_overlap);
        assert_eq!(view2.total_shared_bytes, 4_096);
        let sib3 = view2
            .linked_siblings
            .iter()
            .find(|s| s.torrent_id == 3)
            .unwrap_or_else(|| panic!("missing sibling 3"));
        assert!(sib3.same_path_overlap);

        let view4 = idx
            .inspect_torrent_cluster(TorrentId(4))
            .unwrap_or_else(|e| panic!("inspect 4: {e}"));
        assert!(view4.linked_siblings.is_empty());
        assert!(view4.shared_files.is_empty());
        assert_eq!(view4.total_shared_bytes, 0);

        session.shutdown().await;
    }

    #[tokio::test]
    async fn relocate_cluster_preserves_hardlinks_updates_save_paths_and_restores_pause_state() {
        let scratch = ScratchDir::new("relocate");
        let approved = scratch.path.join("approved");
        let outside = scratch.path.join("outside");
        let src_a = approved.join("src_a");
        let src_b = approved.join("src_b");
        let dst_root = approved.join("relocated");
        std::fs::create_dir_all(&src_a).unwrap_or_else(|e| panic!("mkdir src_a: {e}"));
        std::fs::create_dir_all(&src_b).unwrap_or_else(|e| panic!("mkdir src_b: {e}"));
        std::fs::create_dir_all(&outside).unwrap_or_else(|e| panic!("mkdir outside: {e}"));

        let payload = vec![0x7C_u8; 8_192];
        std::fs::write(src_a.join("release.mkv"), &payload)
            .unwrap_or_else(|e| panic!("write src_a: {e}"));
        hardlink_confined_file(&src_a, "release.mkv", &src_b, "release.mkv")
            .unwrap_or_else(|e| panic!("hardlink src_b: {e}"));
        let orig_id = query_file_identity(&src_a, "release.mkv")
            .unwrap_or_else(|e| panic!("orig identity: {e}"));
        assert_eq!(orig_id.link_count, 2);

        let (session, state) = start_test_session().await;
        let automation = AutomationManager::default();
        session
            .add_torrent_with_resume_paused(
                TorrentId(10),
                src_a.to_string_lossy().into_owned(),
                single_file_metainfo("release.mkv", 8_192, "SRC-A"),
                None,
                Vec::new(),
                None,
                false,
            )
            .await
            .unwrap_or_else(|e| panic!("add t10: {e}"));
        session
            .add_torrent_with_resume_paused(
                TorrentId(11),
                src_b.to_string_lossy().into_owned(),
                single_file_metainfo("release.mkv", 8_192, "SRC-B"),
                None,
                Vec::new(),
                None,
                true,
            )
            .await
            .unwrap_or_else(|e| panic!("add t11: {e}"));

        let err = relocate_torrent_cluster(
            &session,
            &automation,
            std::slice::from_ref(&approved),
            TorrentId(10),
            &outside.to_string_lossy(),
            false,
        )
        .await
        .err()
        .unwrap_or_else(|| panic!("outside root must fail"));
        assert!(matches!(
            err,
            ClusterError::DestinationOutsideApprovedRoots(_)
        ));
        assert!(src_a.join("release.mkv").exists());
        assert!(src_b.join("release.mkv").exists());

        let outcome = relocate_torrent_cluster(
            &session,
            &automation,
            std::slice::from_ref(&approved),
            TorrentId(10),
            &dst_root.to_string_lossy(),
            false,
        )
        .await
        .unwrap_or_else(|e| panic!("relocate cluster: {e}"));
        assert_eq!(outcome.moved_members.len(), 2);
        assert_eq!(outcome.same_volume_linked, 2);
        assert!(!src_a.join("release.mkv").exists());
        assert!(!src_b.join("release.mkv").exists());

        let snap10 = session
            .torrent_status(TorrentId(10))
            .await
            .unwrap_or_else(|| panic!("status 10"));
        let snap11 = session
            .torrent_status(TorrentId(11))
            .await
            .unwrap_or_else(|| panic!("status 11"));
        assert!(
            !snap10.paused,
            "active torrent must be resumed after relocate"
        );
        assert!(
            snap11.paused,
            "paused torrent must remain paused after relocate"
        );
        assert_ne!(snap10.save_path, snap11.save_path);
        assert!(Path::new(&snap10.save_path).starts_with(&dst_root));
        assert!(Path::new(&snap11.save_path).starts_with(&dst_root));

        let moved_id_10 = query_file_identity(Path::new(&snap10.save_path), "release.mkv")
            .unwrap_or_else(|e| panic!("moved identity 10: {e}"));
        let moved_id_11 = query_file_identity(Path::new(&snap11.save_path), "release.mkv")
            .unwrap_or_else(|e| panic!("moved identity 11: {e}"));
        assert_eq!(moved_id_10.key(), orig_id.key());
        assert_eq!(moved_id_11.key(), orig_id.key());
        assert_eq!(moved_id_10.link_count, 2);

        let persisted = state
            .load_all_torrents()
            .await
            .unwrap_or_else(|e| panic!("load_all_torrents: {e}"));
        assert!(
            persisted
                .iter()
                .any(|r| r.id == TorrentId(10) && r.save_path == snap10.save_path)
        );
        assert!(
            persisted
                .iter()
                .any(|r| r.id == TorrentId(11) && r.save_path == snap11.save_path)
        );
        assert_eq!(
            automation
                .torrent_metadata(TorrentId(10))
                .and_then(|m| m.effective_save_path),
            Some(snap10.save_path)
        );

        session.shutdown().await;
    }

    #[tokio::test]
    async fn unlink_torrent_only_protects_hardlinked_and_same_path_siblings() {
        let scratch = ScratchDir::new("unlink");
        let approved = scratch.path.join("approved");
        let root_a = approved.join("a");
        let root_b = approved.join("b");
        let root_same = approved.join("same");
        std::fs::create_dir_all(&root_a).unwrap_or_else(|e| panic!("mkdir a: {e}"));
        std::fs::create_dir_all(&root_b).unwrap_or_else(|e| panic!("mkdir b: {e}"));
        std::fs::create_dir_all(&root_same).unwrap_or_else(|e| panic!("mkdir same: {e}"));

        std::fs::write(root_a.join("shared.bin"), b"hardlink-bytes")
            .unwrap_or_else(|e| panic!("write a: {e}"));
        hardlink_confined_file(&root_a, "shared.bin", &root_b, "shared.bin")
            .unwrap_or_else(|e| panic!("hardlink b: {e}"));
        std::fs::write(root_same.join("exact.bin"), b"same-path-bytes")
            .unwrap_or_else(|e| panic!("write exact: {e}"));

        let (session, _) = start_test_session().await;
        let automation = AutomationManager::default();
        for (tid, root, name, tag) in [
            (20, &root_a, "shared.bin", "HL-A"),
            (21, &root_b, "shared.bin", "HL-B"),
            (22, &root_same, "exact.bin", "SP-1"),
            (23, &root_same, "exact.bin", "SP-2"),
        ] {
            session
                .add_torrent_with_resume_paused(
                    TorrentId(tid),
                    root.to_string_lossy().into_owned(),
                    single_file_metainfo(name, 15, tag),
                    None,
                    Vec::new(),
                    None,
                    true,
                )
                .await
                .unwrap_or_else(|e| panic!("add {tid}: {e}"));
        }

        let idx = TorrentClusterIndex::from_session(&session, vec![approved.clone()])
            .await
            .unwrap_or_else(|e| panic!("index 1: {e}"));
        let hl_rep = unlink_torrent_only(&session, &automation, &idx, TorrentId(20))
            .await
            .unwrap_or_else(|e| panic!("unlink 20: {e}"));
        assert_eq!(hl_rep.unlinked_files, 1);
        assert_eq!(hl_rep.preserved_shared_paths, 0);
        assert!(!root_a.join("shared.bin").exists());
        assert!(root_b.join("shared.bin").exists());
        let id_b =
            query_file_identity(&root_b, "shared.bin").unwrap_or_else(|e| panic!("query b: {e}"));
        assert_eq!(id_b.link_count, 1);
        assert_eq!(
            std::fs::read(root_b.join("shared.bin")).ok().as_deref(),
            Some(b"hardlink-bytes".as_slice())
        );

        let idx2 = TorrentClusterIndex::from_session(&session, vec![approved])
            .await
            .unwrap_or_else(|e| panic!("index 2: {e}"));
        let sp_rep = unlink_torrent_only(&session, &automation, &idx2, TorrentId(22))
            .await
            .unwrap_or_else(|e| panic!("unlink 22: {e}"));
        assert_eq!(sp_rep.unlinked_files, 0);
        assert_eq!(sp_rep.preserved_shared_paths, 1);
        assert!(session.lookup_by_id(TorrentId(22)).is_none());
        assert!(session.lookup_by_id(TorrentId(23)).is_some());
        assert!(root_same.join("exact.bin").exists());
        assert_eq!(
            std::fs::read(root_same.join("exact.bin")).ok().as_deref(),
            Some(b"same-path-bytes".as_slice())
        );

        session.shutdown().await;
    }

    #[tokio::test]
    async fn m4_partial_failure_resumes_paused_and_reregisters_unregistered_members() {
        let scratch = ScratchDir::new("m4_rollback");
        let approved = scratch.path.join("approved");
        let src_a = approved.join("src_a");
        let src_b = approved.join("src_b");
        let dst_collision = approved.join("dst_file");
        std::fs::create_dir_all(&src_a).unwrap_or_else(|e| panic!("mkdir src_a: {e}"));
        std::fs::create_dir_all(&src_b).unwrap_or_else(|e| panic!("mkdir src_b: {e}"));
        std::fs::write(src_a.join("m4.mkv"), vec![0x7B_u8; 4_096])
            .unwrap_or_else(|e| panic!("write m4 a: {e}"));
        hardlink_confined_file(&src_a, "m4.mkv", &src_b, "m4.mkv")
            .unwrap_or_else(|e| panic!("hardlink m4 b: {e}"));
        // Existing regular file at destination path causes `relocate_cluster_files` to fail
        // AFTER both members were paused and unregistered from disk.
        std::fs::write(&dst_collision, b"not-a-dir").unwrap_or_else(|e| panic!("write dst: {e}"));

        let (session, _) = start_test_session().await;
        let automation = AutomationManager::default();
        for (tid, root, tag, paused) in [
            (30_u64, &src_a, "M4-A", false),
            (31_u64, &src_b, "M4-B", false),
        ] {
            session
                .add_torrent_with_resume_paused(
                    TorrentId(tid),
                    root.to_string_lossy().into_owned(),
                    single_file_metainfo("m4.mkv", 4_096, tag),
                    None,
                    Vec::new(),
                    None,
                    paused,
                )
                .await
                .unwrap_or_else(|e| panic!("add {tid}: {e}"));
        }

        let err = relocate_torrent_cluster(
            &session,
            &automation,
            std::slice::from_ref(&approved),
            TorrentId(30),
            &dst_collision.to_string_lossy(),
            false,
        )
        .await
        .err()
        .unwrap_or_else(|| panic!("expected relocate failure when destination is a regular file"));
        let _ = err;

        // Both active members must have been resumed AND re-registered on rollback.
        for tid in [TorrentId(30), TorrentId(31)] {
            let snap = session
                .torrent_status(tid)
                .await
                .unwrap_or_else(|| panic!("status {tid:?}"));
            assert!(!snap.paused, "{tid:?} must be resumed on rollback");
            session
                .disk()
                .flush_torrent_cache(tid)
                .await
                .unwrap_or_else(|e| panic!("{tid:?} disk layout must be re-registered: {e}"));
        }

        // Also verify `rollback_relocation_state` directly with partial unregistered/paused sets.
        session
            .pause_torrent(TorrentId(30))
            .await
            .unwrap_or_else(|e| panic!("pause 30: {e}"));
        session
            .disk()
            .unregister_torrent_layout(TorrentId(30))
            .await
            .unwrap_or_else(|e| panic!("unreg 30: {e}"));
        let snaps = vec![
            (
                TorrentId(30),
                "a".to_owned(),
                src_a.to_string_lossy().into_owned(),
                false,
            ),
            (
                TorrentId(31),
                "b".to_owned(),
                src_b.to_string_lossy().into_owned(),
                false,
            ),
        ];
        rollback_relocation_state(&session, &snaps, &[TorrentId(30)], &[TorrentId(30)]).await;
        assert!(
            !session
                .torrent_status(TorrentId(30))
                .await
                .unwrap_or_else(|| panic!("status 30"))
                .paused
        );
        session
            .disk()
            .flush_torrent_cache(TorrentId(30))
            .await
            .unwrap_or_else(|e| panic!("30 must be re-registered after partial rollback: {e}"));

        session.shutdown().await;
    }
}
