use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_core::{PeerSource, StreamFileInfo};
use bt_metainfo::{TorrentId, parse_magnet_uri};

use super::ApiRuntime;
use super::routes_clusters::{
    handle_delete_torrent, handle_get_torrent_cluster, handle_relocate_torrent_cluster,
};
use super::routes_torrents_ingest::{handle_create_torrent, handle_import_torrent};
use super::routes_trackers::{apply_matching_tracker_policy, handle_get_torrent_trackers};
use super::types::{
    AddTorrentRequest, AddTorrentResponse, ConnectionAction, FileEntryView, OptionalAddAutomation,
    ParsedHttpRequest, SelectFilesRequest, TorrentFilesResponse, TorrentOptionsRequest,
};
use super::wire::{parse_json_body, write_json_response};
use super::ws_handler::handle_stream_range;
use crate::auth::{ApiAction, AuthContext, check_rbac_scope};
use crate::error::ControlError;
use crate::stream_io::StreamIo;
use crate::sync::{
    PaginatedTorrentsResponse, TorrentFilter, TorrentListQuery, TorrentSortField, TorrentView,
};
use crate::{ApiError, RbacScope};

const INSPECT_COOLDOWN_MS: u64 = 500;
const SCAN_COOLDOWN_MS: u64 = 2_000;
const MAX_COOLDOWN_ENTRIES: usize = 1024;

fn check_per_caller_cooldown(
    table: &parking_lot::Mutex<HashMap<String, u64>>,
    caller_key: &str,
    now_ms: u64,
    cooldown_ms: u64,
) -> Result<(), ControlError> {
    let mut guard = table.lock();
    if let Some(&prev_ms) = guard.get(caller_key)
        && now_ms >= prev_ms
        && now_ms.saturating_sub(prev_ms) < cooldown_ms
    {
        return Err(ControlError::Api(ApiError::RateLimited));
    }
    if !guard.contains_key(caller_key) && guard.len() >= MAX_COOLDOWN_ENTRIES {
        guard.retain(|_, ts| now_ms.saturating_sub(*ts) < cooldown_ms.saturating_mul(10));
        if guard.len() >= MAX_COOLDOWN_ENTRIES {
            guard.clear();
        }
    }
    guard.insert(caller_key.to_owned(), now_ms);
    Ok(())
}

pub(super) async fn dispatch_torrent_route<S: StreamIo>(
    stream: &mut S,
    req: &ParsedHttpRequest,
    path: &str,
    query: &BTreeMap<String, String>,
    conn_id: u64,
    auth: &AuthContext,
    runtime: &Arc<ApiRuntime>,
) -> Result<ConnectionAction, ControlError> {
    let del_files_allowed = runtime.security.allow_standard_remote_delete_files;

    match (req.method.as_str(), path) {
        ("GET", "/api/v1/torrents") => {
            check_rbac_scope(auth.scope, ApiAction::ReadStatus, del_files_allowed)?;
            let _ = runtime
                .snapshots
                .refresh_from_session(&runtime.session)
                .await;
            let list_q = build_torrent_list_query(query);
            let page: PaginatedTorrentsResponse = runtime.snapshots.query_paginated(&list_q);
            write_json_response(stream, 200, &page, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v1/torrents") => {
            check_rbac_scope(auth.scope, ApiAction::AddTorrent, del_files_allowed)?;
            let add_req: AddTorrentRequest = parse_json_body(&req.body)?;
            let opt_meta: OptionalAddAutomation = parse_json_body(&req.body)?;
            let clean_cat = opt_meta
                .category
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(bt_core::sanitize_category_name)
                .transpose()?;
            let clean_tags = opt_meta
                .tags
                .map(bt_core::sanitize_tags)
                .transpose()?
                .unwrap_or_default();
            let has_automation_meta = clean_cat.is_some() || !clean_tags.is_empty();
            let mut sanitized_save = runtime.validate_save_path(&add_req.save_path, auth.scope)?;
            let auto_tmm = opt_meta.auto_tmm.unwrap_or(false);
            if auto_tmm {
                let candidate = if let Some(ref cat_name) = clean_cat {
                    let found = runtime
                        .automation
                        .list_categories()
                        .into_iter()
                        .find(|c| &c.name == cat_name)
                        .ok_or_else(|| {
                            ControlError::Automation(bt_core::AutomationError::UnknownCategory(
                                cat_name.clone(),
                            ))
                        })?;
                    found.save_path
                } else {
                    runtime.automation.default_save_path()
                };
                sanitized_save = runtime.validate_save_path(&candidate, auth.scope)?;
            }
            let tid = runtime.allocate_torrent_id(add_req.id)?;
            let peers: Vec<(SocketAddr, PeerSource)> = add_req
                .initial_peers
                .into_iter()
                .map(|a| (a, PeerSource::MagnetHint))
                .collect();

            let final_save = sanitized_save.clone();
            let mut effective_save = sanitized_save.clone();
            let mut initial_final_save: Option<String> = None;
            if let Some(ref raw_staging) = runtime.automation.network_settings().staging_dir {
                let trimmed = raw_staging.trim();
                if !trimmed.is_empty() {
                    let staging_save = runtime.validate_save_path(trimmed, auth.scope)?;
                    if staging_save != final_save {
                        effective_save = staging_save;
                        initial_final_save = Some(final_save.clone());
                    }
                }
            }
            let initial_paused = add_req.paused == Some(true);
            let pause_on_meta =
                add_req.magnet.is_some() && add_req.pause_on_metadata.unwrap_or(false);
            let cfg_override = if pause_on_meta || initial_final_save.is_some() {
                let mut cfg = runtime.session.default_swarm_config();
                cfg.pause_on_metadata = pause_on_meta;
                cfg.initial_final_save_path = initial_final_save;
                Some(cfg)
            } else {
                None
            };

            if let Some(magnet_str) = add_req.magnet {
                let magnet = parse_magnet_uri(&magnet_str)
                    .map_err(|e| ControlError::Api(ApiError::Core(bt_core::CoreError::from(e))))?;
                if !initial_paused {
                    runtime
                        .automation
                        .check_pre_start_disk_space(Path::new(&effective_save), 0)?;
                }
                runtime
                    .session
                    .add_magnet_paused(
                        tid,
                        effective_save.clone(),
                        magnet,
                        cfg_override,
                        initial_paused,
                    )
                    .await
                    .map_err(|e| ControlError::Api(ApiError::Core(e)))?;
            } else if let Some(b64) = add_req.torrent_base64 {
                let raw = STANDARD.decode(b64.trim()).map_err(|e| {
                    ControlError::BadRequest(format!("invalid base64 torrent: {e}"))
                })?;
                let parser = runtime.session.parser_backend();
                let meta = tokio::task::spawn_blocking(move || parser.parse_torrent(&raw))
                    .await
                    .map_err(|e| ControlError::Internal(format!("torrent parse task failed: {e}")))?
                    .map_err(|e| ControlError::Api(ApiError::Core(bt_core::CoreError::from(e))))?;
                if !initial_paused {
                    runtime
                        .automation
                        .check_pre_start_disk_space(Path::new(&effective_save), meta.total_size)?;
                }
                runtime
                    .session
                    .add_torrent_with_resume_paused(
                        tid,
                        effective_save.clone(),
                        meta,
                        None,
                        peers,
                        cfg_override,
                        initial_paused,
                    )
                    .await
                    .map_err(|e| ControlError::Api(ApiError::Core(e)))?;
            } else {
                return Err(ControlError::BadRequest(
                    "must supply either 'magnet' or 'torrent_base64'".to_owned(),
                ));
            }

            let post_add: Result<(), ControlError> = async {
                if has_automation_meta || auto_tmm {
                    let _ = runtime.automation.record_added_metadata(
                        tid,
                        clean_cat,
                        clean_tags,
                        auto_tmm,
                        &sanitized_save,
                    )?;
                }
                if let Some(seq) = add_req.sequential {
                    runtime
                        .session
                        .set_sequential(tid, seq)
                        .await
                        .map_err(|e| ControlError::Api(ApiError::Core(e)))?;
                }
                Ok(())
            }
            .await;
            if let Err(err) = post_add {
                let _ = runtime.session.remove_torrent(tid, false).await;
                runtime.automation.remove_torrent_metadata(tid);
                return Err(err);
            }
            apply_matching_tracker_policy(runtime, tid).await;

            let rid = runtime
                .snapshots
                .refresh_from_session(&runtime.session)
                .await;
            let resp = AddTorrentResponse { id: tid.0, rid };
            write_json_response(stream, 201, &resp, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v1/torrents/create") => {
            handle_create_torrent(stream, req, auth, runtime).await
        }
        ("POST", "/api/v1/torrents/import") => {
            handle_import_torrent(stream, req, auth, runtime).await
        }
        _ => {
            let Some(rest) = path.strip_prefix("/api/v1/torrents/") else {
                return Err(ControlError::NotFound(path.to_owned()));
            };
            let mut segs = rest.split('/');
            let id_str = segs
                .next()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ControlError::NotFound(path.to_owned()))?;
            let id_u64: u64 = id_str
                .parse()
                .map_err(|_| ControlError::BadRequest(format!("invalid torrent id '{id_str}'")))?;
            let tid = TorrentId(id_u64);
            let sub = segs.next();
            let sub2 = segs.next();
            if segs.next().is_some() {
                return Err(ControlError::NotFound(path.to_owned()));
            }

            match (req.method.as_str(), sub, sub2) {
                ("GET", None, None) => {
                    check_rbac_scope(auth.scope, ApiAction::ReadStatus, del_files_allowed)?;
                    let snap =
                        runtime
                            .session
                            .torrent_status(tid)
                            .await
                            .ok_or(ControlError::Api(ApiError::Core(
                                bt_core::CoreError::UnknownTorrent(tid),
                            )))?;
                    let view = TorrentView::from_snapshot(&snap);
                    write_json_response(stream, 200, &view, &[], false).await?;
                    Ok(ConnectionAction::KeepAlive)
                }
                ("GET", Some("trackers"), None) => {
                    handle_get_torrent_trackers(stream, tid, auth, runtime).await
                }
                ("GET", Some("cluster"), None) => {
                    handle_get_torrent_cluster(stream, tid, auth, runtime).await
                }
                ("POST", Some("cluster"), Some("relocate")) => {
                    handle_relocate_torrent_cluster(stream, req, tid, auth, runtime).await
                }
                ("GET", Some("files"), None) => {
                    check_rbac_scope(
                        auth.scope,
                        ApiAction::ReadFilesOrStreamInfo,
                        del_files_allowed,
                    )?;
                    let info =
                        runtime
                            .session
                            .torrent_stream_info(tid)
                            .await
                            .ok_or(ControlError::Api(ApiError::Core(
                                bt_core::CoreError::UnknownTorrent(tid),
                            )))?;
                    let non_pad_inputs: Vec<(&str, u64)> = info
                        .files
                        .iter()
                        .filter(|f| !f.is_pad)
                        .map(|f| (f.rel_path.as_str(), f.length))
                        .collect();
                    let (safety_profile, mut verdicts) = if non_pad_inputs.is_empty() {
                        (None, std::collections::VecDeque::new())
                    } else {
                        let (profile, vec) = bt_core::classify_torrent_files(&non_pad_inputs);
                        (Some(profile), vec.into_iter().collect())
                    };
                    let files: Vec<FileEntryView> = info
                        .files
                        .iter()
                        .map(|f: &StreamFileInfo| {
                            let safety = if f.is_pad { None } else { verdicts.pop_front() };
                            FileEntryView {
                                file_index: f.file_index,
                                rel_path: f.rel_path.clone(),
                                start_offset: f.start_offset,
                                length: f.length,
                                is_pad: f.is_pad,
                                stream_url: format!(
                                    "/api/v1/torrents/{}/stream/{}",
                                    tid.0, f.file_index
                                ),
                                safety,
                            }
                        })
                        .collect();
                    let resp = TorrentFilesResponse {
                        id: info.id.0,
                        name: info.name,
                        total_size: info.total_size,
                        piece_length: info.piece_length,
                        num_pieces: info.num_pieces,
                        sequential: info.sequential,
                        metadata_known: info.metadata_known,
                        header_pieces: info.header_pieces,
                        safety_profile,
                        files,
                    };
                    write_json_response(stream, 200, &resp, &[], false).await?;
                    Ok(ConnectionAction::KeepAlive)
                }
                ("POST", Some("pause"), None) => {
                    check_rbac_scope(
                        auth.scope,
                        ApiAction::PauseOrResumeTorrent,
                        del_files_allowed,
                    )?;
                    runtime.streams.cancel_all_for_torrent(tid);
                    runtime
                        .session
                        .pause_torrent(tid)
                        .await
                        .map_err(|e| ControlError::Api(ApiError::Core(e)))?;
                    let rid = runtime
                        .snapshots
                        .refresh_from_session(&runtime.session)
                        .await;
                    let payload = serde_json::json!({ "id": tid.0, "paused": true, "rid": rid });
                    write_json_response(stream, 200, &payload, &[], false).await?;
                    Ok(ConnectionAction::KeepAlive)
                }
                ("POST", Some("resume"), None) => {
                    check_rbac_scope(
                        auth.scope,
                        ApiAction::PauseOrResumeTorrent,
                        del_files_allowed,
                    )?;
                    let snap =
                        runtime
                            .session
                            .torrent_status(tid)
                            .await
                            .ok_or(ControlError::Api(ApiError::Core(
                                bt_core::CoreError::UnknownTorrent(tid),
                            )))?;
                    runtime
                        .automation
                        .check_pre_start_disk_space(Path::new(&snap.save_path), snap.left_bytes)?;
                    runtime
                        .session
                        .resume_torrent(tid)
                        .await
                        .map_err(|e| ControlError::Api(ApiError::Core(e)))?;
                    let rid = runtime
                        .snapshots
                        .refresh_from_session(&runtime.session)
                        .await;
                    let payload = serde_json::json!({ "id": tid.0, "paused": false, "rid": rid });
                    write_json_response(stream, 200, &payload, &[], false).await?;
                    Ok(ConnectionAction::KeepAlive)
                }
                ("GET", Some("metadata"), None) => {
                    check_rbac_scope(auth.scope, ApiAction::ReadStatus, del_files_allowed)?;
                    let snap =
                        runtime
                            .session
                            .torrent_status(tid)
                            .await
                            .ok_or(ControlError::Api(ApiError::Core(
                                bt_core::CoreError::UnknownTorrent(tid),
                            )))?;
                    let mut meta = runtime.automation.torrent_metadata(tid).unwrap_or_default();
                    if meta.effective_save_path.is_none() {
                        meta.effective_save_path = Some(snap.save_path);
                    }
                    write_json_response(stream, 200, &meta, &[], false).await?;
                    Ok(ConnectionAction::KeepAlive)
                }
                ("POST", Some("metadata"), None) => {
                    check_rbac_scope(
                        auth.scope,
                        ApiAction::ModifyTorrentOptions,
                        del_files_allowed,
                    )?;
                    let snap =
                        runtime
                            .session
                            .torrent_status(tid)
                            .await
                            .ok_or(ControlError::Api(ApiError::Core(
                                bt_core::CoreError::UnknownTorrent(tid),
                            )))?;
                    let update: bt_core::TorrentMetadataUpdate = parse_json_body(&req.body)?;
                    let prev_meta = runtime.automation.torrent_metadata(tid);
                    let (mut updated_meta, relocate_to) = runtime
                        .automation
                        .update_torrent_metadata(tid, &snap.save_path, update)?;
                    let mut relocated_path: Option<String> = None;
                    if let Some(target_path) = relocate_to {
                        if auth.scope != RbacScope::Admin
                            && let Err(err) =
                                runtime.validate_save_path(&snap.save_path, auth.scope)
                        {
                            runtime.automation.restore_torrent_metadata(tid, prev_meta);
                            return Err(err);
                        }
                        let validated = match runtime.validate_save_path(&target_path, auth.scope) {
                            Ok(v) => v,
                            Err(err) => {
                                runtime.automation.restore_torrent_metadata(tid, prev_meta);
                                return Err(err);
                            }
                        };
                        if let Err(err) = runtime.session.move_storage(tid, validated.clone()).await
                        {
                            runtime.automation.restore_torrent_metadata(tid, prev_meta);
                            return Err(ControlError::Api(ApiError::Core(err)));
                        }
                        runtime.automation.record_relocation_committed(
                            tid,
                            Some(snap.save_path),
                            validated.clone(),
                        );
                        updated_meta.effective_save_path = Some(validated.clone());
                        relocated_path = Some(validated);
                    }
                    let rid = runtime
                        .snapshots
                        .refresh_from_session(&runtime.session)
                        .await;
                    let payload = serde_json::json!({
                        "id": tid.0,
                        "rid": rid,
                        "metadata": updated_meta,
                        "relocated_to": relocated_path,
                    });
                    write_json_response(stream, 200, &payload, &[], false).await?;
                    Ok(ConnectionAction::KeepAlive)
                }
                ("POST", Some("recheck"), None) => {
                    check_rbac_scope(auth.scope, ApiAction::RecheckTorrent, del_files_allowed)?;
                    runtime
                        .session
                        .recheck_torrent(tid)
                        .await
                        .map_err(|e| ControlError::Api(ApiError::Core(e)))?;
                    let rid = runtime
                        .snapshots
                        .refresh_from_session(&runtime.session)
                        .await;
                    let payload =
                        serde_json::json!({ "id": tid.0, "rechecking": true, "rid": rid });
                    write_json_response(stream, 200, &payload, &[], false).await?;
                    Ok(ConnectionAction::KeepAlive)
                }
                ("POST", Some("options"), None) => {
                    check_rbac_scope(
                        auth.scope,
                        ApiAction::ModifyTorrentOptions,
                        del_files_allowed,
                    )?;
                    let opts: TorrentOptionsRequest = parse_json_body(&req.body)?;
                    if let Some(seq) = opts.sequential {
                        runtime
                            .session
                            .set_sequential(tid, seq)
                            .await
                            .map_err(|e| ControlError::Api(ApiError::Core(e)))?;
                    }
                    let rid = runtime
                        .snapshots
                        .refresh_from_session(&runtime.session)
                        .await;
                    let payload = serde_json::json!({ "id": tid.0, "rid": rid });
                    write_json_response(stream, 200, &payload, &[], false).await?;
                    Ok(ConnectionAction::KeepAlive)
                }
                ("POST", Some("files"), Some("select")) => {
                    check_rbac_scope(
                        auth.scope,
                        ApiAction::ModifyTorrentOptions,
                        del_files_allowed,
                    )?;
                    let body: SelectFilesRequest = parse_json_body(&req.body)?;
                    if body.resume.unwrap_or(true) {
                        let info = runtime.session.torrent_stream_info(tid).await.ok_or(
                            ControlError::Api(ApiError::Core(bt_core::CoreError::UnknownTorrent(
                                tid,
                            ))),
                        )?;
                        let mut seen_idx = std::collections::BTreeSet::new();
                        let mut selected_bytes = 0_u64;
                        for &idx in &body.selected_indices {
                            if seen_idx.insert(idx)
                                && let Some(f) =
                                    info.files.iter().find(|f| !f.is_pad && f.file_index == idx)
                            {
                                selected_bytes = selected_bytes.saturating_add(f.length);
                            }
                        }
                        runtime.automation.check_pre_start_disk_space(
                            Path::new(&info.save_path),
                            selected_bytes,
                        )?;
                    }
                    runtime
                        .session
                        .set_selected_files(tid, body.selected_indices, body.resume.unwrap_or(true))
                        .await
                        .map_err(|e| ControlError::Api(ApiError::Core(e)))?;
                    let rid = runtime
                        .snapshots
                        .refresh_from_session(&runtime.session)
                        .await;
                    let payload = serde_json::json!({ "id": tid.0, "selected": true, "rid": rid });
                    write_json_response(stream, 200, &payload, &[], false).await?;
                    Ok(ConnectionAction::KeepAlive)
                }
                ("POST", Some("quarantine"), Some("release")) => {
                    if auth.scope != RbacScope::Admin {
                        return Err(ControlError::Api(ApiError::ForbiddenScope {
                            required: RbacScope::Admin,
                        }));
                    }
                    runtime
                        .session
                        .release_quarantine(tid)
                        .await
                        .map_err(|e| ControlError::Api(ApiError::Core(e)))?;
                    let rid = runtime
                        .snapshots
                        .refresh_from_session(&runtime.session)
                        .await;
                    let payload = serde_json::json!({ "id": tid.0, "released": true, "rid": rid });
                    write_json_response(stream, 200, &payload, &[], false).await?;
                    Ok(ConnectionAction::KeepAlive)
                }
                ("DELETE", None, None) => {
                    handle_delete_torrent(stream, query, tid, auth, runtime).await
                }
                ("GET", Some("stream"), file_idx_opt) => {
                    check_rbac_scope(auth.scope, ApiAction::StreamRange, del_files_allowed)?;
                    let file_idx = match file_idx_opt {
                        Some(s) => Some(s.parse::<usize>().map_err(|_| {
                            ControlError::BadRequest(format!("invalid stream file index '{s}'"))
                        })?),
                        None => query.get("file").and_then(|s| s.parse::<usize>().ok()),
                    };
                    handle_stream_range(
                        stream,
                        req,
                        tid,
                        file_idx,
                        conn_id,
                        auth.scope,
                        auth.token_id.as_deref(),
                        runtime,
                    )
                    .await
                }
                ("POST", Some("inspect"), Some(idx_str)) => {
                    check_rbac_scope(auth.scope, ApiAction::InspectFile, del_files_allowed)?;
                    let caller_key = auth.token_id.as_deref().unwrap_or("local-ipc");
                    check_per_caller_cooldown(
                        &runtime.inspect_cooldowns,
                        caller_key,
                        runtime.clock.now_ms(),
                        INSPECT_COOLDOWN_MS,
                    )?;
                    let permit = Arc::clone(&runtime.inspect_jobs)
                        .try_acquire_owned()
                        .map_err(|_| ControlError::Api(ApiError::RateLimited))?;
                    let file_idx: usize = idx_str.parse().map_err(|_| {
                        ControlError::BadRequest(format!("invalid inspect file index '{idx_str}'"))
                    })?;
                    let (save_root, _full_path, rel_path) =
                        resolve_torrent_file_target(runtime, tid, file_idx).await?;
                    let report = tokio::task::spawn_blocking(move || {
                        let _hold = permit;
                        bt_core::scanner::inspect_confined_file(&save_root, &rel_path)
                    })
                    .await
                    .map_err(|e| ControlError::Internal(format!("inspect task failed: {e}")))?
                    .map_err(ControlError::BadRequest)?;
                    write_json_response(stream, 200, &report, &[], false).await?;
                    Ok(ConnectionAction::KeepAlive)
                }
                ("POST", Some("scan"), Some(idx_str)) => {
                    if auth.scope != RbacScope::Admin {
                        return Err(ControlError::Api(ApiError::ForbiddenScope {
                            required: RbacScope::Admin,
                        }));
                    }
                    let caller_key = auth.token_id.as_deref().unwrap_or("local-ipc");
                    check_per_caller_cooldown(
                        &runtime.scan_cooldowns,
                        caller_key,
                        runtime.clock.now_ms(),
                        SCAN_COOLDOWN_MS,
                    )?;
                    let permit = Arc::clone(&runtime.scan_jobs)
                        .try_acquire_owned()
                        .map_err(|_| ControlError::Api(ApiError::RateLimited))?;
                    let file_idx: usize = idx_str.parse().map_err(|_| {
                        ControlError::BadRequest(format!("invalid scan file index '{idx_str}'"))
                    })?;
                    let (save_root, _full_path, rel_path) =
                        resolve_torrent_file_target(runtime, tid, file_idx).await?;
                    let exec_runner = runtime.automation.exec_runner();
                    let report = tokio::task::spawn_blocking(move || {
                        let _hold = permit;
                        bt_core::scanner::scan_confined_file_with_runner(
                            &save_root,
                            &rel_path,
                            &*exec_runner,
                        )
                    })
                    .await
                    .map_err(|e| ControlError::Internal(format!("scan task failed: {e}")))?;
                    write_json_response(stream, 200, &report, &[], false).await?;
                    Ok(ConnectionAction::KeepAlive)
                }
                _ => Err(ControlError::NotFound(path.to_owned())),
            }
        }
    }
}

async fn resolve_torrent_file_target(
    runtime: &Arc<ApiRuntime>,
    tid: TorrentId,
    file_idx: usize,
) -> Result<(PathBuf, PathBuf, String), ControlError> {
    let info = runtime
        .session
        .torrent_stream_info(tid)
        .await
        .ok_or(ControlError::Api(ApiError::Core(
            bt_core::CoreError::UnknownTorrent(tid),
        )))?;
    let file = info
        .files
        .iter()
        .find(|f| !f.is_pad && f.file_index == file_idx)
        .ok_or_else(|| ControlError::NotFound(format!("file index {file_idx} not found")))?;
    let full_path = resolve_confined_torrent_file(&info.save_path, &file.rel_path)?;
    Ok((
        PathBuf::from(&info.save_path),
        full_path,
        file.rel_path.clone(),
    ))
}

fn resolve_confined_torrent_file(save_path: &str, rel_path: &str) -> Result<PathBuf, ControlError> {
    let mut joined = PathBuf::from(save_path);
    let mut seg_count = 0_usize;
    for seg in rel_path.split(['/', '\\']) {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains(':') {
            return Err(ControlError::BadRequest(
                "unsafe torrent relative path rejected".to_owned(),
            ));
        }
        joined.push(seg);
        seg_count = seg_count.saturating_add(1);
    }
    if seg_count == 0 {
        return Err(ControlError::BadRequest(
            "empty torrent relative path rejected".to_owned(),
        ));
    }
    Ok(joined)
}

fn build_torrent_list_query(q: &BTreeMap<String, String>) -> TorrentListQuery {
    let filter = match q.get("filter").map(String::as_str) {
        Some("active") => TorrentFilter::Active,
        Some("downloading") => TorrentFilter::Downloading,
        Some("seeding") => TorrentFilter::Seeding,
        Some("paused") => TorrentFilter::Paused,
        Some("completed") => TorrentFilter::Completed,
        Some("unregistered") => TorrentFilter::Unregistered,
        _ => TorrentFilter::All,
    };
    let sort = match q.get("sort").map(String::as_str) {
        Some("name") => TorrentSortField::Name,
        Some("size") => TorrentSortField::Size,
        Some("progress") => TorrentSortField::Progress,
        Some("left_bytes") => TorrentSortField::LeftBytes,
        Some("downloaded") => TorrentSortField::Downloaded,
        Some("uploaded") => TorrentSortField::Uploaded,
        Some("peers") => TorrentSortField::Peers,
        _ => TorrentSortField::Id,
    };
    let descending = q.get("desc").is_some_and(|v| v == "true" || v == "1");
    let offset = q
        .get("offset")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(50);
    TorrentListQuery {
        filter,
        search: q.get("search").cloned(),
        tracker_domain: q.get("tracker_domain").cloned(),
        sort,
        descending,
        offset,
        limit,
    }
}
