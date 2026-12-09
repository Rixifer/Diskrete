use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use bt_core::{
    ClusterDeleteMode, TorrentClusterIndex, delete_entire_cluster, relocate_torrent_cluster,
    unlink_torrent_only,
};
use bt_metainfo::TorrentId;
use serde::{Deserialize, Serialize};

use super::ApiRuntime;
use super::types::{ConnectionAction, ParsedHttpRequest};
use super::wire::{parse_json_body, write_json_response, write_text_response};
use crate::auth::{ApiAction, AuthContext, check_rbac_scope};
use crate::error::ControlError;
use crate::stream_io::StreamIo;
use crate::{ApiError, RbacScope};

/// Request payload for `POST /api/v1/torrents/{id}/cluster/relocate`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct ClusterRelocateRequest {
    pub dest: String,
    #[serde(default)]
    pub force_cross_volume_copy: bool,
}

/// Response payload for `POST /api/v1/torrents/{id}/cluster/relocate`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct ClusterRelocateResponse {
    #[serde(flatten)]
    pub outcome: bt_core::ClusterRelocateOutcome,
    pub rid: u64,
}

/// Conflict payload returned with `409 Conflict` when deleting files of a clustered torrent
/// without an explicit `delete_mode`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct LinkedClusterConflictResponse {
    pub error: String,
    pub code: String,
    pub message: String,
    pub torrent_id: u64,
    pub siblings: Vec<bt_core::ClusterSiblingSummary>,
}

/// Response payload for `DELETE /api/v1/torrents/{id}`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct RemoveTorrentResponse {
    pub id: u64,
    pub removed: bool,
    pub rid: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delete_mode: Option<bt_core::ClusterDeleteMode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_ids: Vec<u64>,
    #[serde(default)]
    pub unlinked_files: usize,
    #[serde(default)]
    pub preserved_shared_paths: usize,
}

fn cluster_inspection_roots(runtime: &ApiRuntime) -> Vec<PathBuf> {
    let mut roots = runtime.approved_save_roots();
    if let Some(ref raw_staging) = runtime.automation.network_settings().staging_dir {
        let trimmed = raw_staging.trim();
        if !trimmed.is_empty() {
            let staging = PathBuf::from(trimmed);
            if !roots.iter().any(|r| r == &staging) {
                roots.push(staging);
            }
        }
    }
    roots
}

pub(crate) fn parse_delete_mode_str(
    raw: Option<&str>,
) -> Result<Option<ClusterDeleteMode>, ControlError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    match trimmed {
        "unlink_torrent_only" => Ok(Some(ClusterDeleteMode::UnlinkTorrentOnly)),
        "delete_entire_cluster" => Ok(Some(ClusterDeleteMode::DeleteEntireCluster)),
        other => Err(ControlError::BadRequest(format!(
            "invalid delete_mode '{other}' (expected unlink_torrent_only or delete_entire_cluster)"
        ))),
    }
}

fn parse_delete_mode(
    query: &BTreeMap<String, String>,
) -> Result<Option<ClusterDeleteMode>, ControlError> {
    parse_delete_mode_str(query.get("delete_mode").map(String::as_str))
}

pub(super) async fn handle_get_torrent_cluster<S: StreamIo>(
    stream: &mut S,
    tid: TorrentId,
    auth: &AuthContext,
    runtime: &Arc<ApiRuntime>,
) -> Result<ConnectionAction, ControlError> {
    let del_files_allowed = runtime.security.allow_standard_remote_delete_files;
    check_rbac_scope(auth.scope, ApiAction::InspectCluster, del_files_allowed)?;
    let roots = cluster_inspection_roots(runtime);
    let index = TorrentClusterIndex::from_session(&runtime.session, roots).await?;
    let view = index.inspect_torrent_cluster(tid)?;
    write_json_response(stream, 200, &view, &[], false).await?;
    Ok(ConnectionAction::KeepAlive)
}

pub(super) async fn handle_relocate_torrent_cluster<S: StreamIo>(
    stream: &mut S,
    req: &ParsedHttpRequest,
    tid: TorrentId,
    auth: &AuthContext,
    runtime: &Arc<ApiRuntime>,
) -> Result<ConnectionAction, ControlError> {
    let del_files_allowed = runtime.security.allow_standard_remote_delete_files;
    check_rbac_scope(auth.scope, ApiAction::ManageAutomation, del_files_allowed)?;
    let body: ClusterRelocateRequest = parse_json_body(&req.body)?;

    let _permit = Arc::clone(&runtime.cluster_jobs)
        .acquire_owned()
        .await
        .map_err(|_| ControlError::Internal("cluster semaphore closed".to_owned()))?;

    let approved_roots = runtime.approved_save_roots();
    if let Ok(pre_index) =
        TorrentClusterIndex::from_session(&runtime.session, cluster_inspection_roots(runtime)).await
        && let Ok(member_ids) = pre_index.cluster_member_ids(tid)
    {
        for mid in member_ids {
            runtime.streams.cancel_all_for_torrent(mid);
        }
    } else {
        runtime.streams.cancel_all_for_torrent(tid);
    }

    let outcome = relocate_torrent_cluster(
        &runtime.session,
        &runtime.automation,
        &approved_roots,
        tid,
        &body.dest,
        body.force_cross_volume_copy,
    )
    .await?;

    let rid = runtime
        .snapshots
        .refresh_from_session(&runtime.session)
        .await;
    let resp = ClusterRelocateResponse { outcome, rid };
    write_json_response(stream, 200, &resp, &[], false).await?;
    Ok(ConnectionAction::KeepAlive)
}

pub(super) async fn handle_delete_torrent<S: StreamIo>(
    stream: &mut S,
    query: &BTreeMap<String, String>,
    tid: TorrentId,
    auth: &AuthContext,
    runtime: &Arc<ApiRuntime>,
) -> Result<ConnectionAction, ControlError> {
    let del_files_allowed = runtime.security.allow_standard_remote_delete_files;
    let delete_files = query
        .get("delete_files")
        .is_some_and(|v| v == "true" || v == "1");
    let delete_mode = parse_delete_mode(query)?;

    check_rbac_scope(
        auth.scope,
        ApiAction::RemoveTorrent { delete_files },
        del_files_allowed,
    )?;
    if delete_mode == Some(ClusterDeleteMode::DeleteEntireCluster) {
        check_rbac_scope(auth.scope, ApiAction::ManageAutomation, del_files_allowed)?;
    }
    if delete_mode.is_some() && !delete_files {
        return Err(ControlError::BadRequest(
            "delete_mode requires delete_files=true".to_owned(),
        ));
    }

    if !delete_files {
        runtime.streams.cancel_all_for_torrent(tid);
        runtime
            .session
            .remove_torrent(tid, false)
            .await
            .map_err(|e| ControlError::Api(ApiError::Core(e)))?;
        runtime.automation.remove_torrent_metadata(tid);
        let rid = runtime
            .snapshots
            .refresh_from_session(&runtime.session)
            .await;
        let resp = RemoveTorrentResponse {
            id: tid.0,
            removed: true,
            rid,
            delete_mode: None,
            removed_ids: Vec::new(),
            unlinked_files: 0,
            preserved_shared_paths: 0,
        };
        write_json_response(stream, 200, &resp, &[], false).await?;
        return Ok(ConnectionAction::KeepAlive);
    }

    let _permit = Arc::clone(&runtime.cluster_jobs)
        .acquire_owned()
        .await
        .map_err(|_| ControlError::Internal("cluster semaphore closed".to_owned()))?;

    let snap = runtime
        .session
        .torrent_status(tid)
        .await
        .ok_or(ControlError::Api(ApiError::Core(
            bt_core::CoreError::UnknownTorrent(tid),
        )))?;
    if auth.scope != RbacScope::Admin {
        let _ = runtime.validate_save_path(&snap.save_path, auth.scope)?;
    }

    let index =
        TorrentClusterIndex::from_session(&runtime.session, cluster_inspection_roots(runtime))
            .await?;
    let view = index.inspect_torrent_cluster(tid)?;

    match delete_mode {
        None if !view.linked_siblings.is_empty() => {
            let conflict = LinkedClusterConflictResponse {
                error: "linked_cluster_conflict".to_owned(),
                code: "linked_cluster_conflict".to_owned(),
                message: format!(
                    "torrent {} shares files with {} linked sibling torrent(s); specify delete_mode=unlink_torrent_only or delete_mode=delete_entire_cluster",
                    tid.0,
                    view.linked_siblings.len()
                ),
                torrent_id: tid.0,
                siblings: view.linked_siblings,
            };
            write_json_response(stream, 409, &conflict, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        None => {
            runtime.streams.cancel_all_for_torrent(tid);
            runtime
                .session
                .remove_torrent(tid, true)
                .await
                .map_err(|e| ControlError::Api(ApiError::Core(e)))?;
            runtime.automation.remove_torrent_metadata(tid);
            let rid = runtime
                .snapshots
                .refresh_from_session(&runtime.session)
                .await;
            let resp = RemoveTorrentResponse {
                id: tid.0,
                removed: true,
                rid,
                delete_mode: None,
                removed_ids: vec![tid.0],
                unlinked_files: 0,
                preserved_shared_paths: 0,
            };
            write_json_response(stream, 200, &resp, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        Some(ClusterDeleteMode::UnlinkTorrentOnly) => {
            runtime.streams.cancel_all_for_torrent(tid);
            let report =
                unlink_torrent_only(&runtime.session, &runtime.automation, &index, tid).await?;
            let rid = runtime
                .snapshots
                .refresh_from_session(&runtime.session)
                .await;
            let resp = RemoveTorrentResponse {
                id: tid.0,
                removed: true,
                rid,
                delete_mode: Some(report.delete_mode),
                removed_ids: report.removed_ids,
                unlinked_files: report.unlinked_files,
                preserved_shared_paths: report.preserved_shared_paths,
            };
            write_json_response(stream, 200, &resp, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        Some(ClusterDeleteMode::DeleteEntireCluster) => {
            let member_ids = index.cluster_member_ids(tid)?;
            if auth.scope != RbacScope::Admin {
                for &mid in &member_ids {
                    if let Some(rec) = index.record(mid) {
                        let _ = runtime.validate_save_path(&rec.save_path, auth.scope)?;
                    }
                }
            }
            for &mid in &member_ids {
                runtime.streams.cancel_all_for_torrent(mid);
            }
            let report =
                delete_entire_cluster(&runtime.session, &runtime.automation, &index, tid).await?;
            let rid = runtime
                .snapshots
                .refresh_from_session(&runtime.session)
                .await;
            let resp = RemoveTorrentResponse {
                id: tid.0,
                removed: true,
                rid,
                delete_mode: Some(report.delete_mode),
                removed_ids: report.removed_ids,
                unlinked_files: report.unlinked_files,
                preserved_shared_paths: report.preserved_shared_paths,
            };
            write_json_response(stream, 200, &resp, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
    }
}

/// Sibling-safe batch delete handler for `/api/v2/torrents/delete`.
pub(crate) async fn handle_qbt_delete_torrents<S: StreamIo>(
    stream: &mut S,
    targets: &[crate::sync::TorrentView],
    delete_files: bool,
    delete_mode: Option<ClusterDeleteMode>,
    auth: &AuthContext,
    runtime: &Arc<ApiRuntime>,
) -> Result<ConnectionAction, ControlError> {
    let del_files_allowed = runtime.security.allow_standard_remote_delete_files;
    check_rbac_scope(
        auth.scope,
        ApiAction::RemoveTorrent { delete_files },
        del_files_allowed,
    )?;
    if delete_mode == Some(ClusterDeleteMode::DeleteEntireCluster) {
        check_rbac_scope(auth.scope, ApiAction::ManageAutomation, del_files_allowed)?;
    }
    if delete_mode.is_some() && !delete_files {
        return Err(ControlError::BadRequest(
            "delete_mode requires deleteFiles=true".to_owned(),
        ));
    }

    if !delete_files {
        for t in targets {
            let tid = TorrentId(t.id);
            runtime.streams.cancel_all_for_torrent(tid);
            runtime
                .session
                .remove_torrent(tid, false)
                .await
                .map_err(|e| ControlError::Api(ApiError::Core(e)))?;
            runtime.automation.remove_torrent_metadata(tid);
        }
        let _ = runtime
            .snapshots
            .refresh_from_session(&runtime.session)
            .await;
        write_text_response(stream, 200, "", &[], false).await?;
        return Ok(ConnectionAction::KeepAlive);
    }

    if auth.scope != RbacScope::Admin {
        for t in targets {
            let _ = runtime.validate_save_path(&t.save_path, auth.scope)?;
        }
    }
    if targets.is_empty() {
        let _ = runtime
            .snapshots
            .refresh_from_session(&runtime.session)
            .await;
        write_text_response(stream, 200, "", &[], false).await?;
        return Ok(ConnectionAction::KeepAlive);
    }

    let _permit = Arc::clone(&runtime.cluster_jobs)
        .acquire_owned()
        .await
        .map_err(|_| ControlError::Internal("cluster semaphore closed".to_owned()))?;

    let initial_index =
        TorrentClusterIndex::from_session(&runtime.session, cluster_inspection_roots(runtime))
            .await?;

    // Pre-check every target before mutating any torrent or file so multi-hash deletes fail atomically.
    if delete_mode.is_none() {
        for t in targets {
            let tid = TorrentId(t.id);
            let view = initial_index.inspect_torrent_cluster(tid)?;
            if !view.linked_siblings.is_empty() {
                let conflict = LinkedClusterConflictResponse {
                    error: "linked_cluster_conflict".to_owned(),
                    code: "linked_cluster_conflict".to_owned(),
                    message: format!(
                        "torrent {} shares files with {} linked sibling torrent(s); specify deleteMode=unlink_torrent_only or deleteMode=delete_entire_cluster",
                        tid.0,
                        view.linked_siblings.len()
                    ),
                    torrent_id: tid.0,
                    siblings: view.linked_siblings,
                };
                write_json_response(stream, 409, &conflict, &[], false).await?;
                return Ok(ConnectionAction::KeepAlive);
            }
        }
    } else if delete_mode == Some(ClusterDeleteMode::DeleteEntireCluster)
        && auth.scope != RbacScope::Admin
    {
        for t in targets {
            for mid in initial_index.cluster_member_ids(TorrentId(t.id))? {
                if let Some(rec) = initial_index.record(mid) {
                    let _ = runtime.validate_save_path(&rec.save_path, auth.scope)?;
                }
            }
        }
    }

    match delete_mode {
        None => {
            for t in targets {
                let tid = TorrentId(t.id);
                runtime.streams.cancel_all_for_torrent(tid);
                runtime
                    .session
                    .remove_torrent(tid, true)
                    .await
                    .map_err(|e| ControlError::Api(ApiError::Core(e)))?;
                runtime.automation.remove_torrent_metadata(tid);
            }
        }
        Some(ClusterDeleteMode::UnlinkTorrentOnly) => {
            for (idx, t) in targets.iter().enumerate() {
                let tid = TorrentId(t.id);
                runtime.streams.cancel_all_for_torrent(tid);
                if idx == 0 {
                    let _ = unlink_torrent_only(
                        &runtime.session,
                        &runtime.automation,
                        &initial_index,
                        tid,
                    )
                    .await?;
                } else {
                    let fresh_index = TorrentClusterIndex::from_session(
                        &runtime.session,
                        cluster_inspection_roots(runtime),
                    )
                    .await?;
                    let _ = unlink_torrent_only(
                        &runtime.session,
                        &runtime.automation,
                        &fresh_index,
                        tid,
                    )
                    .await?;
                }
            }
        }
        Some(ClusterDeleteMode::DeleteEntireCluster) => {
            let mut removed_ids = std::collections::BTreeSet::new();
            for t in targets {
                if removed_ids.contains(&t.id) {
                    continue;
                }
                let tid = TorrentId(t.id);
                let fresh_index = TorrentClusterIndex::from_session(
                    &runtime.session,
                    cluster_inspection_roots(runtime),
                )
                .await?;
                for mid in fresh_index.cluster_member_ids(tid)? {
                    runtime.streams.cancel_all_for_torrent(mid);
                }
                let report =
                    delete_entire_cluster(&runtime.session, &runtime.automation, &fresh_index, tid)
                        .await?;
                removed_ids.extend(report.removed_ids);
            }
        }
    }

    let _ = runtime
        .snapshots
        .refresh_from_session(&runtime.session)
        .await;
    write_text_response(stream, 200, "", &[], false).await?;
    Ok(ConnectionAction::KeepAlive)
}
