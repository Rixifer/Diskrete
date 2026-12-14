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
        .try_acquire_owned()
        .map_err(|_| ControlError::Api(ApiError::RateLimited))?;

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
        .try_acquire_owned()
        .map_err(|_| ControlError::Api(ApiError::RateLimited))?;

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
        .try_acquire_owned()
        .map_err(|_| ControlError::Api(ApiError::RateLimited))?;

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

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    use bt_core::{SessionConfig, SessionOptions, SessionSupervisor, SwarmDisk};
    use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
    use bt_net::{CompartmentPolicy, DnsPolicy, SimNetHarness, StrictTlsConfig};
    use bt_sim::{Clock, SimClock, SimDisk, SimDiskConfig};
    use bt_state::{EphemeralStateStore, StateStore};
    use tokio::sync::watch;

    use super::*;
    use crate::auth::{AuthStore, RateLimitConfig};
    use crate::security::SecurityConfig;
    use crate::stream_io::StreamIo;
    use crate::sync::{SharedSnapshotStore, TorrentView};

    #[derive(Default)]
    struct DummyStream;

    impl StreamIo for DummyStream {
        fn read_bytes<'a>(
            &'a mut self,
            _buf: &'a mut [u8],
        ) -> crate::stream_io::BoxIoFuture<'a, usize> {
            Box::pin(async { Ok(0) })
        }

        fn write_all_bytes<'a>(
            &'a mut self,
            _buf: &'a [u8],
        ) -> crate::stream_io::BoxIoFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn flush_stream(&mut self) -> crate::stream_io::BoxIoFuture<'_, ()> {
            Box::pin(async { Ok(()) })
        }

        fn shutdown_stream(&mut self) -> crate::stream_io::BoxIoFuture<'_, ()> {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn cluster_jobs_busy_fails_fast_with_429_rate_limited() {
        let clock = Arc::new(SimClock::new());
        let harness = SimNetHarness::new(0x0024_0001);
        harness.add_interface("lan0", vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]);
        let tls = StrictTlsConfig::with_custom_roots(Vec::new())
            .unwrap_or_else(|e| panic!("tls init failed: {e}"));
        let transport = Arc::new(harness.transport(
            CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "lan0",
            tls.clone(),
        ));
        let backend = Arc::new(SimStorageBackend::new(SimDisk::new(
            SimDiskConfig::default(),
            0x0024_0002,
        )));
        let disk = Arc::new(BtDiskEngine::with_backend(
            DiskConfig {
                probe_io_uring: false,
                io_threads: 1,
                hash_threads: 1,
                ..DiskConfig::default()
            },
            backend,
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let state = Arc::new(EphemeralStateStore::new_locked());
        let mut opts = SessionOptions::new(SessionConfig::default(), tls);
        opts.enable_tcp_listener = false;
        opts.enable_utp = false;
        opts.enable_dht = false;
        let session = SessionSupervisor::start(
            opts,
            Arc::clone(&clock) as Arc<dyn Clock>,
            transport,
            disk as Arc<dyn SwarmDisk>,
            state as Arc<dyn StateStore>,
        )
        .await
        .unwrap_or_else(|e| panic!("session start failed: {e}"));

        let snapshots = Arc::new(SharedSnapshotStore::new(64));
        let auth = Arc::new(AuthStore::new(
            Arc::clone(&clock) as Arc<dyn Clock>,
            RateLimitConfig::default(),
        ));
        let (shutdown_tx, _) = watch::channel(false);
        let runtime = Arc::new(ApiRuntime::new(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            snapshots,
            auth,
            SecurityConfig::default(),
            shutdown_tx,
        ));

        let _held_permit = Arc::clone(&runtime.cluster_jobs)
            .try_acquire_owned()
            .unwrap_or_else(|e| panic!("acquire cluster_jobs permit: {e}"));

        let mut stream = DummyStream;
        let admin_auth = AuthContext {
            scope: RbacScope::Admin,
            via_cookie: false,
            is_local_ipc: true,
            token_id: None,
        };

        let reloc_req = ParsedHttpRequest {
            method: "POST".to_owned(),
            raw_target: "/api/v1/torrents/1/cluster/relocate".to_owned(),
            headers: BTreeMap::new(),
            body: br#"{"dest":"/approved/moved"}"#.to_vec(),
        };
        let reloc_res = handle_relocate_torrent_cluster(
            &mut stream,
            &reloc_req,
            TorrentId(1),
            &admin_auth,
            &runtime,
        )
        .await;
        assert!(matches!(
            reloc_res,
            Err(ControlError::Api(ApiError::RateLimited))
        ));

        let mut del_q = BTreeMap::new();
        del_q.insert("delete_files".to_owned(), "true".to_owned());
        let del_res =
            handle_delete_torrent(&mut stream, &del_q, TorrentId(1), &admin_auth, &runtime).await;
        assert!(matches!(
            del_res,
            Err(ControlError::Api(ApiError::RateLimited))
        ));

        let target = TorrentView {
            id: 1,
            generation: 1,
            name: "sample".to_owned(),
            info_hash_v1: "0000000000000000000000000000000000000000".to_owned(),
            info_hash_v2: None,
            save_path: "/approved".to_owned(),
            ui_state: crate::sync::TorrentUiState::Paused,
            is_private: false,
            paused: true,
            metadata_known: true,
            is_finished: false,
            is_seeding: false,
            progress_ppm: 0,
            num_pieces: 1,
            num_have: 0,
            num_flushed: 0,
            total_size: 16_384,
            left_bytes: 16_384,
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
        };
        let qbt_del_res =
            handle_qbt_delete_torrents(&mut stream, &[target], true, None, &admin_auth, &runtime)
                .await;
        assert!(matches!(
            qbt_del_res,
            Err(ControlError::Api(ApiError::RateLimited))
        ));

        session.shutdown().await;
    }
}
