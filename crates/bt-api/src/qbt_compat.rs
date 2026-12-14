//! Opt-in qBittorrent Web API v2 compatibility adapter (`/api/v2/*`).
//!
//! Disabled by default (`SecurityConfig::enable_qbt_compat == false`). Every route enforces
//! least-privilege [`RbacScope::ArrAutomation`] (or explicit Local IPC / `Admin`), origin/referer
//! CSRF checks, approved-save-root confinement, zero SSRF on URL additions, and passkey redaction
//! on tracker views.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bt_core::{
    CategoryConfig, ShareLimitAction, ShareLimitMode, ShareLimitPolicy, TorrentMetadataUpdate,
    TrackerEndpointStatus, sanitize_category_name, sanitize_tags,
};
use bt_metainfo::{TorrentId, parse_magnet_uri, redact_tracker_url_passkey};
use serde::Serialize;

use crate::auth::{ApiAction, AuthContext, check_rbac_scope};
use crate::error::ControlError;
use crate::http::{
    ConnectionAction, ParsedHttpRequest, PeerOrigin, percent_decode, write_json_response,
    write_text_response,
};
use crate::stream_io::StreamIo;
use crate::sync::TorrentView;
use crate::{ApiError, RbacScope};

const QBT_APP_VERSION: &str = "v4.6.5";
const QBT_WEBAPI_VERSION: &str = "2.9.3";
const MAX_FORM_PAIRS: usize = 128;
const MAX_MULTIPART_PARTS: usize = 64;
const MAX_MAGNET_URLS_PER_ADD: usize = 64;

#[derive(Default)]
struct MultipartForm {
    fields: BTreeMap<String, String>,
    torrent_files: Vec<Vec<u8>>,
}

/// Dispatches an authenticated (or login) `/api/v2/*` request.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_qbt_route<S: StreamIo>(
    stream: &mut S,
    req: &ParsedHttpRequest,
    path: &str,
    query: &BTreeMap<String, String>,
    effective_ip: IpAddr,
    origin: PeerOrigin,
    auth: Option<&AuthContext>,
    runtime: &Arc<crate::http::ApiRuntime>,
) -> Result<ConnectionAction, ControlError> {
    if req.method == "POST" && path == "/api/v2/auth/login" {
        return handle_qbt_login(stream, req, query, effective_ip, origin, runtime).await;
    }

    let Some(auth) = auth else {
        write_text_response(stream, 403, "Forbidden", &[], true).await?;
        return Ok(ConnectionAction::Close);
    };
    let del_files_allowed = runtime.security.allow_standard_remote_delete_files;

    match (req.method.as_str(), path) {
        ("POST", "/api/v2/auth/logout") => {
            check_rbac_scope(auth.scope, ApiAction::LogoutSelf, del_files_allowed)?;
            if let Some(tid) = auth.token_id.as_deref() {
                let _ = runtime.auth.revoke_token(tid);
            }
            let secure_attr = if origin.is_local_ipc() {
                ""
            } else {
                "Secure; "
            };
            let clear_cookie =
                format!("SID=; HttpOnly; SameSite=Strict; {secure_attr}Path=/; Max-Age=0");
            let hdr = ("Set-Cookie", clear_cookie.as_str());
            write_text_response(stream, 200, "", &[hdr], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("GET", "/api/v2/app/version") => {
            check_rbac_scope(auth.scope, ApiAction::ReadStatus, del_files_allowed)?;
            write_text_response(stream, 200, QBT_APP_VERSION, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("GET", "/api/v2/app/webapiVersion") => {
            check_rbac_scope(auth.scope, ApiAction::ReadStatus, del_files_allowed)?;
            write_text_response(stream, 200, QBT_WEBAPI_VERSION, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("GET", "/api/v2/app/preferences") => {
            check_rbac_scope(auth.scope, ApiAction::ReadStatus, del_files_allowed)?;
            let net = runtime.automation.network_settings();
            let payload = serde_json::json!({
                "save_path": runtime.automation.default_save_path(),
                "temp_path": net.staging_dir.clone().unwrap_or_default(),
                "temp_path_enabled": net.staging_dir.as_deref().is_some_and(|s| !s.trim().is_empty()),
                "max_ratio": -1,
                "max_seeding_time": -1,
                "max_ratio_enabled": false,
                "max_seeding_time_enabled": false,
                "max_ratio_act": 0,
                "queueing_enabled": false,
                "dht": net.enable_dht.unwrap_or(false),
                "auto_tmm_enabled": false,
            });
            write_json_response(stream, 200, &payload, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("GET", "/api/v2/torrents/info") => {
            check_rbac_scope(auth.scope, ApiAction::ReadStatus, del_files_allowed)?;
            let _ = runtime
                .snapshots
                .refresh_from_session(&runtime.session)
                .await;
            let items = build_qbt_info_list(runtime, query).await;
            write_json_response(stream, 200, &items, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("GET", "/api/v2/torrents/properties") => {
            check_rbac_scope(auth.scope, ApiAction::ReadStatus, del_files_allowed)?;
            let _ = runtime
                .snapshots
                .refresh_from_session(&runtime.session)
                .await;
            let hash = query_param_required(query, "hash")?;
            let Some(view) = resolve_torrent_by_hash(runtime, &hash) else {
                return Err(ControlError::NotFound(format!("unknown hash '{hash}'")));
            };
            let trackers = runtime
                .session
                .torrent_trackers(TorrentId(view.id))
                .await
                .unwrap_or_default();
            let current_tracker = trackers
                .first()
                .map(|t| redact_tracker_url_passkey(&t.url))
                .unwrap_or_default();
            let completed = view.total_size.saturating_sub(view.left_bytes);
            let share_ratio = compute_share_ratio(&view);
            let payload = serde_json::json!({
                "save_path": view.save_path,
                "creation_date": 0,
                "piece_size": 0,
                "comment": "",
                "total_wasted": 0,
                "total_uploaded": view.uploaded_delta,
                "total_uploaded_session": view.uploaded_delta,
                "total_downloaded": view.downloaded_delta.max(completed),
                "total_downloaded_session": view.downloaded_delta,
                "up_limit": -1,
                "dl_limit": -1,
                "time_elapsed": 0,
                "seeding_time": 0,
                "nb_connections": view.connected_peers,
                "nb_connections_limit": 512,
                "share_ratio": share_ratio,
                "addition_date": 0,
                "completion_date": if view.is_finished { 1 } else { -1 },
                "created_by": "",
                "dl_speed_avg": 0,
                "dl_speed": 0,
                "eta": 8_640_000,
                "last_seen": 0,
                "peers": view.connected_peers,
                "peers_total": view.known_peers,
                "pieces_have": view.num_have,
                "pieces_num": view.num_pieces,
                "reannounce": 0,
                "seeds": if view.is_seeding { 1 } else { 0 },
                "seeds_total": view.known_peers,
                "total_size": view.total_size,
                "up_speed_avg": 0,
                "up_speed": 0,
                "isPrivate": view.is_private,
                "current_tracker": current_tracker,
            });
            write_json_response(stream, 200, &payload, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("GET", "/api/v2/torrents/trackers") => {
            check_rbac_scope(
                auth.scope,
                ApiAction::ReadFilesOrStreamInfo,
                del_files_allowed,
            )?;
            let _ = runtime
                .snapshots
                .refresh_from_session(&runtime.session)
                .await;
            let hash = query_param_required(query, "hash")?;
            let Some(view) = resolve_torrent_by_hash(runtime, &hash) else {
                return Err(ControlError::NotFound(format!("unknown hash '{hash}'")));
            };
            let trackers = runtime
                .session
                .torrent_trackers(TorrentId(view.id))
                .await
                .unwrap_or_default();
            let list: Vec<serde_json::Value> = trackers
                .into_iter()
                .map(|t| {
                    let status_code = match t.status {
                        TrackerEndpointStatus::Disabled => 0_u8,
                        TrackerEndpointStatus::NotContacted => 1_u8,
                        TrackerEndpointStatus::Working => 2_u8,
                        TrackerEndpointStatus::Updating => 3_u8,
                        TrackerEndpointStatus::NotWorking => 4_u8,
                    };
                    serde_json::json!({
                        "url": redact_tracker_url_passkey(&t.url),
                        "status": status_code,
                        "tier": t.tier,
                        "num_peers": -1,
                        "num_seeds": -1,
                        "num_leeches": -1,
                        "num_downloaded": -1,
                        "msg": bt_state::redact_sensitive(&t.message).replace("[REDACTED]", "<redacted>"),
                    })
                })
                .collect();
            write_json_response(stream, 200, &list, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("GET", "/api/v2/torrents/files") => {
            check_rbac_scope(
                auth.scope,
                ApiAction::ReadFilesOrStreamInfo,
                del_files_allowed,
            )?;
            let _ = runtime
                .snapshots
                .refresh_from_session(&runtime.session)
                .await;
            let hash = query_param_required(query, "hash")?;
            let Some(view) = resolve_torrent_by_hash(runtime, &hash) else {
                return Err(ControlError::NotFound(format!("unknown hash '{hash}'")));
            };
            let info = runtime
                .session
                .torrent_stream_info(TorrentId(view.id))
                .await
                .ok_or_else(|| ControlError::NotFound(format!("metadata pending for '{hash}'")))?;
            let progress = (view.progress_ppm as f64) / 1_000_000.0;
            let entries: Vec<serde_json::Value> = info
                .files
                .into_iter()
                .filter(|f| !f.is_pad)
                .map(|f| {
                    serde_json::json!({
                        "index": f.file_index,
                        "name": f.rel_path,
                        "size": f.length,
                        "progress": if view.is_finished { 1.0 } else { progress },
                        "priority": 1,
                        "is_seed": view.is_seeding,
                        "piece_range": [0, info.num_pieces.saturating_sub(1)],
                        "availability": if view.is_finished { 1.0 } else { progress },
                    })
                })
                .collect();
            write_json_response(stream, 200, &entries, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("GET", "/api/v2/sync/maindata") => {
            check_rbac_scope(auth.scope, ApiAction::ReadStatus, del_files_allowed)?;
            let rid = runtime.snapshots.current_rid();
            let requested_rid = query
                .get("rid")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            let _ = runtime
                .snapshots
                .refresh_from_session(&runtime.session)
                .await;
            let current_rid = runtime.snapshots.current_rid();
            let stats = runtime.snapshots.server_stats();
            let full_update = requested_rid == 0 || requested_rid != current_rid;

            let mut torrents_map = serde_json::Map::new();
            for item in build_qbt_info_list(runtime, &BTreeMap::new()).await {
                if let Some(hash) = item.hash.clone()
                    && let Ok(val) = serde_json::to_value(item)
                {
                    torrents_map.insert(hash, val);
                }
            }

            let mut categories_map = serde_json::Map::new();
            for cat in runtime.automation.list_categories() {
                categories_map.insert(
                    cat.name.clone(),
                    serde_json::json!({
                        "name": cat.name,
                        "savePath": cat.save_path,
                    }),
                );
            }
            let tags = runtime.automation.list_tags();
            let payload = serde_json::json!({
                "rid": current_rid.max(rid),
                "full_update": full_update,
                "torrents": torrents_map,
                "categories": categories_map,
                "tags": tags,
                "server_state": {
                    "dl_info_speed": 0,
                    "up_info_speed": 0,
                    "dl_info_data": stats.total_downloaded,
                    "up_info_data": stats.total_uploaded,
                    "connection_status": if runtime.session.is_compartment_ready() { "connected" } else { "disconnected" },
                    "dht_nodes": 0,
                    "free_space_on_disk": 0,
                }
            });
            write_json_response(stream, 200, &payload, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v2/torrents/add") => {
            check_rbac_scope(auth.scope, ApiAction::AddTorrent, del_files_allowed)?;
            handle_qbt_add(stream, req, query, auth, runtime).await
        }
        ("POST", "/api/v2/torrents/delete") => {
            let form = parse_request_form(req)?;
            let delete_files = param_bool(query, &form, "deleteFiles").unwrap_or(false);
            let delete_mode = crate::http::parse_delete_mode_str(
                param_opt(query, &form, "deleteMode")
                    .or_else(|| param_opt(query, &form, "delete_mode"))
                    .as_deref(),
            )?;
            check_rbac_scope(
                auth.scope,
                ApiAction::RemoveTorrent { delete_files },
                del_files_allowed,
            )?;
            if delete_mode == Some(bt_core::ClusterDeleteMode::DeleteEntireCluster) {
                check_rbac_scope(auth.scope, ApiAction::ManageAutomation, del_files_allowed)?;
            }
            if delete_mode.is_some() && !delete_files {
                return Err(ControlError::BadRequest(
                    "delete_mode requires deleteFiles=true".to_owned(),
                ));
            }
            let hashes_raw = param_required(query, &form, "hashes")?;
            let targets = resolve_torrents_by_hashes(runtime, &hashes_raw).await;
            crate::http::handle_qbt_delete_torrents(
                stream,
                &targets,
                delete_files,
                delete_mode,
                auth,
                runtime,
            )
            .await
        }
        ("POST", "/api/v2/torrents/pause" | "/api/v2/torrents/stop") => {
            check_rbac_scope(
                auth.scope,
                ApiAction::PauseOrResumeTorrent,
                del_files_allowed,
            )?;
            let form = parse_request_form(req)?;
            let hashes_raw = param_required(query, &form, "hashes")?;
            for t in resolve_torrents_by_hashes(runtime, &hashes_raw).await {
                runtime
                    .session
                    .pause_torrent(TorrentId(t.id))
                    .await
                    .map_err(|e| ControlError::Api(ApiError::Core(e)))?;
            }
            let _ = runtime
                .snapshots
                .refresh_from_session(&runtime.session)
                .await;
            write_text_response(stream, 200, "", &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v2/torrents/resume" | "/api/v2/torrents/start") => {
            check_rbac_scope(
                auth.scope,
                ApiAction::PauseOrResumeTorrent,
                del_files_allowed,
            )?;
            let form = parse_request_form(req)?;
            let hashes_raw = param_required(query, &form, "hashes")?;
            for t in resolve_torrents_by_hashes(runtime, &hashes_raw).await {
                runtime
                    .automation
                    .check_pre_start_disk_space(Path::new(&t.save_path), t.left_bytes)?;
                runtime
                    .session
                    .resume_torrent(TorrentId(t.id))
                    .await
                    .map_err(|e| ControlError::Api(ApiError::Core(e)))?;
            }
            let _ = runtime
                .snapshots
                .refresh_from_session(&runtime.session)
                .await;
            write_text_response(stream, 200, "", &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v2/torrents/recheck") => {
            check_rbac_scope(auth.scope, ApiAction::RecheckTorrent, del_files_allowed)?;
            let form = parse_request_form(req)?;
            let hashes_raw = param_required(query, &form, "hashes")?;
            for t in resolve_torrents_by_hashes(runtime, &hashes_raw).await {
                runtime
                    .session
                    .recheck_torrent(TorrentId(t.id))
                    .await
                    .map_err(|e| ControlError::Api(ApiError::Core(e)))?;
            }
            let _ = runtime
                .snapshots
                .refresh_from_session(&runtime.session)
                .await;
            write_text_response(stream, 200, "", &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v2/torrents/setCategory") => {
            check_rbac_scope(
                auth.scope,
                ApiAction::ModifyTorrentOptions,
                del_files_allowed,
            )?;
            let form = parse_request_form(req)?;
            let hashes_raw = param_required(query, &form, "hashes")?;
            let raw_cat = param_opt(query, &form, "category").unwrap_or_default();
            let category_update = if raw_cat.trim().is_empty() {
                None
            } else {
                Some(sanitize_category_name(&raw_cat)?)
            };
            let targets = resolve_torrents_by_hashes(runtime, &hashes_raw).await;
            for t in targets {
                let tid = TorrentId(t.id);
                let prev = runtime.automation.torrent_metadata(tid);
                let (_, relocate) = runtime.automation.update_torrent_metadata(
                    tid,
                    &t.save_path,
                    TorrentMetadataUpdate {
                        category: Some(category_update.clone()),
                        ..TorrentMetadataUpdate::default()
                    },
                )?;
                if let Some(target_save) = relocate {
                    if auth.scope != RbacScope::Admin
                        && let Err(err) = runtime.validate_save_path(&t.save_path, auth.scope)
                    {
                        runtime.automation.restore_torrent_metadata(tid, prev);
                        return Err(err);
                    }
                    let confined = match runtime.validate_save_path(&target_save, auth.scope) {
                        Ok(v) => v,
                        Err(err) => {
                            runtime.automation.restore_torrent_metadata(tid, prev);
                            return Err(err);
                        }
                    };
                    if let Err(err) = runtime.session.move_storage(tid, confined.clone()).await {
                        runtime.automation.restore_torrent_metadata(tid, prev);
                        return Err(ControlError::Api(ApiError::Core(err)));
                    }
                    runtime.automation.record_relocation_committed(
                        tid,
                        Some(t.save_path),
                        confined,
                    );
                }
            }
            let _ = runtime
                .snapshots
                .refresh_from_session(&runtime.session)
                .await;
            write_text_response(stream, 200, "", &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("GET", "/api/v2/torrents/categories") => {
            check_rbac_scope(auth.scope, ApiAction::ManageCategories, del_files_allowed)?;
            let mut out = serde_json::Map::new();
            for cat in runtime.automation.list_categories() {
                out.insert(
                    cat.name.clone(),
                    serde_json::json!({
                        "name": cat.name,
                        "savePath": cat.save_path,
                    }),
                );
            }
            write_json_response(stream, 200, &out, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v2/torrents/createCategory") => {
            check_rbac_scope(auth.scope, ApiAction::ManageCategories, del_files_allowed)?;
            let form = parse_request_form(req)?;
            let name = sanitize_category_name(&param_required(query, &form, "category")?)?;
            let raw_save = param_opt(query, &form, "savePath").unwrap_or_default();
            let candidate_save = if raw_save.trim().is_empty() {
                PathBuf::from(runtime.automation.default_save_path())
                    .join(&name)
                    .to_string_lossy()
                    .into_owned()
            } else {
                raw_save
            };
            let clean_save = runtime.validate_save_path(&candidate_save, auth.scope)?;
            let prev_cats = runtime.automation.list_categories();
            let relocations = runtime.automation.upsert_category(CategoryConfig {
                name,
                save_path: clean_save,
                temp_path: None,
            })?;
            let verified = match verify_category_relocations(runtime, auth.scope, relocations).await
            {
                Ok(v) => v,
                Err(err) => {
                    let _ = runtime.automation.replace_categories(prev_cats);
                    return Err(err);
                }
            };
            if let Err(err) = crate::http::routes_automation::persist_categories(runtime).await {
                let _ = runtime.automation.replace_categories(prev_cats);
                return Err(err);
            }
            execute_category_relocations(runtime, verified).await?;
            write_text_response(stream, 200, "", &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v2/torrents/editCategory") => {
            check_rbac_scope(auth.scope, ApiAction::ManageCategories, del_files_allowed)?;
            let form = parse_request_form(req)?;
            let name = sanitize_category_name(&param_required(query, &form, "category")?)?;
            let prev_cats = runtime.automation.list_categories();
            if !prev_cats.iter().any(|c| c.name == name) {
                return Err(ControlError::NotFound(format!("unknown category '{name}'")));
            }
            let raw_save = param_required(query, &form, "savePath")?;
            let clean_save = runtime.validate_save_path(&raw_save, auth.scope)?;
            let relocations = runtime.automation.upsert_category(CategoryConfig {
                name,
                save_path: clean_save,
                temp_path: None,
            })?;
            let verified = match verify_category_relocations(runtime, auth.scope, relocations).await
            {
                Ok(v) => v,
                Err(err) => {
                    let _ = runtime.automation.replace_categories(prev_cats);
                    return Err(err);
                }
            };
            if let Err(err) = crate::http::routes_automation::persist_categories(runtime).await {
                let _ = runtime.automation.replace_categories(prev_cats);
                return Err(err);
            }
            execute_category_relocations(runtime, verified).await?;
            write_text_response(stream, 200, "", &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v2/torrents/removeCategories") => {
            check_rbac_scope(auth.scope, ApiAction::ManageCategories, del_files_allowed)?;
            let form = parse_request_form(req)?;
            let raw_cats = param_opt(query, &form, "categories").unwrap_or_default();
            let names: Vec<String> = raw_cats
                .split(['\n', '\r'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            let remove_set: HashSet<&str> = names.iter().map(String::as_str).collect();
            let next_cats: Vec<CategoryConfig> = runtime
                .automation
                .list_categories()
                .into_iter()
                .filter(|c| !remove_set.contains(c.name.as_str()))
                .collect();
            crate::http::routes_automation::persist_meta_json(
                runtime,
                "automation_categories",
                &next_cats,
            )
            .await?;
            runtime.automation.remove_categories(&names);
            write_text_response(stream, 200, "", &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("GET", "/api/v2/torrents/tags") => {
            check_rbac_scope(auth.scope, ApiAction::ReadStatus, del_files_allowed)?;
            let tags = runtime.automation.list_tags();
            write_json_response(stream, 200, &tags, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v2/torrents/addTags") => {
            check_rbac_scope(
                auth.scope,
                ApiAction::ModifyTorrentOptions,
                del_files_allowed,
            )?;
            let form = parse_request_form(req)?;
            let hashes_raw = param_required(query, &form, "hashes")?;
            let tags = split_comma_list(&param_opt(query, &form, "tags").unwrap_or_default());
            for t in resolve_torrents_by_hashes(runtime, &hashes_raw).await {
                let _ = runtime.automation.update_torrent_metadata(
                    TorrentId(t.id),
                    &t.save_path,
                    TorrentMetadataUpdate {
                        add_tags: tags.clone(),
                        ..TorrentMetadataUpdate::default()
                    },
                )?;
            }
            write_text_response(stream, 200, "", &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v2/torrents/removeTags") => {
            check_rbac_scope(
                auth.scope,
                ApiAction::ModifyTorrentOptions,
                del_files_allowed,
            )?;
            let form = parse_request_form(req)?;
            let hashes_raw = param_required(query, &form, "hashes")?;
            let tags = split_comma_list(&param_opt(query, &form, "tags").unwrap_or_default());
            for t in resolve_torrents_by_hashes(runtime, &hashes_raw).await {
                let _ = runtime.automation.update_torrent_metadata(
                    TorrentId(t.id),
                    &t.save_path,
                    TorrentMetadataUpdate {
                        remove_tags: tags.clone(),
                        ..TorrentMetadataUpdate::default()
                    },
                )?;
            }
            write_text_response(stream, 200, "", &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v2/torrents/createTags") => {
            check_rbac_scope(
                auth.scope,
                ApiAction::ModifyTorrentOptions,
                del_files_allowed,
            )?;
            let form = parse_request_form(req)?;
            let tags = split_comma_list(&param_opt(query, &form, "tags").unwrap_or_default());
            runtime.automation.create_tags(tags)?;
            write_text_response(stream, 200, "", &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v2/torrents/deleteTags") => {
            check_rbac_scope(
                auth.scope,
                ApiAction::ModifyTorrentOptions,
                del_files_allowed,
            )?;
            let form = parse_request_form(req)?;
            let tags = split_comma_list(&param_opt(query, &form, "tags").unwrap_or_default());
            runtime.automation.delete_tags(&tags);
            write_text_response(stream, 200, "", &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v2/torrents/setShareLimits") => {
            check_rbac_scope(
                auth.scope,
                ApiAction::ModifyTorrentOptions,
                del_files_allowed,
            )?;
            let form = parse_request_form(req)?;
            let hashes_raw = param_required(query, &form, "hashes")?;
            let ratio_f64 = param_opt(query, &form, "ratioLimit")
                .map(|s| parse_ratio_limit(&s))
                .transpose()?;
            let seed_mins = param_opt(query, &form, "seedingTimeLimit")
                .map(|s| parse_i64_limit(&s, "seedingTimeLimit"))
                .transpose()?;
            let inactive_mins = param_opt(query, &form, "inactiveSeedingTimeLimit")
                .map(|s| parse_i64_limit(&s, "inactiveSeedingTimeLimit"))
                .transpose()?;
            let ratio_milli = ratio_f64.map(ratio_to_milli);
            let policy = build_share_limit_policy(ratio_f64, seed_mins, inactive_mins);
            for t in resolve_torrents_by_hashes(runtime, &hashes_raw).await {
                let tid = TorrentId(t.id);
                runtime
                    .session
                    .set_share_limit(tid, policy)
                    .await
                    .map_err(|e| ControlError::Api(ApiError::Core(e)))?;
                runtime.automation.set_torrent_share_limits(
                    tid,
                    ratio_milli,
                    seed_mins,
                    inactive_mins,
                );
            }
            write_text_response(stream, 200, "", &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v2/torrents/setLocation") => {
            check_rbac_scope(
                auth.scope,
                ApiAction::ModifyTorrentOptions,
                del_files_allowed,
            )?;
            let form = parse_request_form(req)?;
            let hashes_raw = param_required(query, &form, "hashes")?;
            let raw_loc = param_required(query, &form, "location")?;
            let clean_loc = runtime.validate_save_path(&raw_loc, auth.scope)?;
            for t in resolve_torrents_by_hashes(runtime, &hashes_raw).await {
                let tid = TorrentId(t.id);
                let prev = runtime.automation.torrent_metadata(tid);
                let (_, relocate) = runtime.automation.update_torrent_metadata(
                    tid,
                    &t.save_path,
                    TorrentMetadataUpdate {
                        auto_tmm: Some(false),
                        manual_save_path: Some(clean_loc.clone()),
                        ..TorrentMetadataUpdate::default()
                    },
                )?;
                if let Some(target_save) = relocate {
                    if auth.scope != RbacScope::Admin
                        && let Err(err) = runtime.validate_save_path(&t.save_path, auth.scope)
                    {
                        runtime.automation.restore_torrent_metadata(tid, prev);
                        return Err(err);
                    }
                    let confined = match runtime.validate_save_path(&target_save, auth.scope) {
                        Ok(v) => v,
                        Err(err) => {
                            runtime.automation.restore_torrent_metadata(tid, prev);
                            return Err(err);
                        }
                    };
                    if let Err(err) = runtime.session.move_storage(tid, confined.clone()).await {
                        runtime.automation.restore_torrent_metadata(tid, prev);
                        return Err(ControlError::Api(ApiError::Core(err)));
                    }
                    runtime.automation.record_relocation_committed(
                        tid,
                        Some(t.save_path),
                        confined,
                    );
                }
            }
            let _ = runtime
                .snapshots
                .refresh_from_session(&runtime.session)
                .await;
            write_text_response(stream, 200, "", &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        _ => Err(ControlError::NotFound(req.raw_target.clone())),
    }
}

async fn handle_qbt_login<S: StreamIo>(
    stream: &mut S,
    req: &ParsedHttpRequest,
    query: &BTreeMap<String, String>,
    effective_ip: IpAddr,
    origin: PeerOrigin,
    runtime: &Arc<crate::http::ApiRuntime>,
) -> Result<ConnectionAction, ControlError> {
    if runtime.auth.enforce_auth_rate_limit(effective_ip).is_err() {
        write_text_response(stream, 403, "Fails.", &[], true).await?;
        return Ok(ConnectionAction::Close);
    }
    let form = parse_request_form(req)?;
    let username = param_opt(query, &form, "username").unwrap_or_default();
    let password = param_opt(query, &form, "password").unwrap_or_default();
    match runtime
        .auth
        .authenticate_qbt_login(username.trim(), password, None, !origin.is_local_ipc())
        .await
    {
        Ok(cred) => {
            let hdr = ("Set-Cookie", cred.cookie_value.as_str());
            write_text_response(stream, 200, "Ok.", &[hdr], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        Err(ControlError::Api(ApiError::RateLimited)) => {
            write_text_response(stream, 403, "Fails.", &[], true).await?;
            Ok(ConnectionAction::Close)
        }
        Err(_) => {
            write_text_response(stream, 200, "Fails.", &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
    }
}

async fn handle_qbt_add<S: StreamIo>(
    stream: &mut S,
    req: &ParsedHttpRequest,
    query: &BTreeMap<String, String>,
    auth: &AuthContext,
    runtime: &Arc<crate::http::ApiRuntime>,
) -> Result<ConnectionAction, ControlError> {
    let mp = parse_add_payload(req)?;
    let fields = &mp.fields;
    let category = param_opt(query, fields, "category")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(|s| sanitize_category_name(&s))
        .transpose()?;
    let auto_tmm = param_bool(query, fields, "autoTMM").unwrap_or(false);
    let raw_save = param_opt(query, fields, "savepath");
    let chosen_save = if auto_tmm {
        if let Some(ref cat) = category {
            runtime
                .automation
                .list_categories()
                .into_iter()
                .find(|c| &c.name == cat)
                .ok_or_else(|| {
                    ControlError::Automation(bt_core::AutomationError::UnknownCategory(cat.clone()))
                })?
                .save_path
        } else {
            runtime.automation.default_save_path()
        }
    } else if let Some(ref cat) = category
        && raw_save.as_deref().is_none_or(|s| s.trim().is_empty())
    {
        runtime
            .automation
            .list_categories()
            .into_iter()
            .find(|c| &c.name == cat)
            .map_or_else(|| runtime.automation.default_save_path(), |c| c.save_path)
    } else {
        raw_save
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| runtime.automation.default_save_path())
    };
    let sanitized_save = runtime.validate_save_path(&chosen_save, auth.scope)?;

    let mut effective_save = sanitized_save.clone();
    let mut initial_final_save: Option<String> = None;
    if let Some(ref raw_staging) = runtime.automation.network_settings().staging_dir {
        let trimmed = raw_staging.trim();
        if !trimmed.is_empty() {
            let staging_save = runtime.validate_save_path(trimmed, auth.scope)?;
            if staging_save != sanitized_save {
                effective_save = staging_save;
                initial_final_save = Some(sanitized_save.clone());
            }
        }
    }

    let initial_paused = param_bool(query, fields, "paused")
        .or_else(|| param_bool(query, fields, "stopped"))
        .unwrap_or(false);
    let sequential = param_bool(query, fields, "sequentialDownload").unwrap_or(false);
    let ratio_f64 = param_opt(query, fields, "ratioLimit")
        .map(|s| parse_ratio_limit(&s))
        .transpose()?;
    let seed_mins = param_opt(query, fields, "seedingTimeLimit")
        .map(|s| parse_i64_limit(&s, "seedingTimeLimit"))
        .transpose()?;
    let inactive_mins = param_opt(query, fields, "inactiveSeedingTimeLimit")
        .map(|s| parse_i64_limit(&s, "inactiveSeedingTimeLimit"))
        .transpose()?;
    let share_policy = build_share_limit_policy(ratio_f64, seed_mins, inactive_mins);
    let tags = param_opt(query, fields, "tags")
        .map(|s| sanitize_tags(split_comma_list(&s)))
        .transpose()?
        .unwrap_or_default();

    let urls_raw = param_opt(query, fields, "urls").unwrap_or_default();
    let urls: Vec<&str> = urls_raw
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if urls.len() > MAX_MAGNET_URLS_PER_ADD {
        return Err(ControlError::BadRequest(format!(
            "too many URLs ({} > {MAX_MAGNET_URLS_PER_ADD})",
            urls.len()
        )));
    }

    // Fail closed against SSRF: never fetch arbitrary http:// or https:// .torrent URLs server-side.
    for url in &urls {
        let is_magnet = url
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("magnet:"));
        if !is_magnet {
            return Err(ControlError::BadRequest(
                "only magnet: URIs or uploaded .torrent files are accepted (http/https URLs disabled)"
                    .to_owned(),
            ));
        }
    }

    if urls.is_empty() && mp.torrent_files.is_empty() {
        write_text_response(stream, 415, "Fails.", &[], false).await?;
        return Ok(ConnectionAction::KeepAlive);
    }

    let mut base_cfg = runtime.session.default_swarm_config();
    base_cfg.initial_final_save_path = initial_final_save;
    base_cfg.share_limit = share_policy;

    // Pre-parse and validate all uploaded .torrent files and magnet URIs before adding any
    // torrent to the live session so malformed entries cannot leave partial state behind.
    let mut parsed_torrents = Vec::with_capacity(mp.torrent_files.len());
    let mut total_bytes = 0_u64;
    for raw_bytes in mp.torrent_files {
        let parser = runtime.session.parser_backend();
        let meta = tokio::task::spawn_blocking(move || parser.parse_torrent(&raw_bytes))
            .await
            .map_err(|e| ControlError::Internal(format!("torrent parse task failed: {e}")))?
            .map_err(|e| ControlError::Api(ApiError::Core(bt_core::CoreError::from(e))))?;
        total_bytes = total_bytes.saturating_add(meta.total_size);
        parsed_torrents.push(meta);
    }

    let mut parsed_magnets = Vec::with_capacity(urls.len());
    for url in urls {
        let magnet = parse_magnet_uri(url)
            .map_err(|e| ControlError::Api(ApiError::Core(bt_core::CoreError::from(e))))?;
        parsed_magnets.push(magnet);
    }

    if !initial_paused && (!parsed_torrents.is_empty() || !parsed_magnets.is_empty()) {
        runtime
            .automation
            .check_pre_start_disk_space(Path::new(&effective_save), total_bytes)?;
    }

    let mut added_ids: Vec<TorrentId> =
        Vec::with_capacity(parsed_torrents.len().saturating_add(parsed_magnets.len()));
    let add_res: Result<(), ControlError> = async {
        for meta in parsed_torrents {
            let tid = runtime.allocate_torrent_id(None)?;
            runtime
                .session
                .add_torrent_with_resume_paused(
                    tid,
                    effective_save.clone(),
                    meta,
                    None,
                    Vec::new(),
                    Some(base_cfg.clone()),
                    initial_paused,
                )
                .await
                .map_err(|e| ControlError::Api(ApiError::Core(e)))?;
            added_ids.push(tid);
        }

        for magnet in parsed_magnets {
            let tid = runtime.allocate_torrent_id(None)?;
            runtime
                .session
                .add_magnet_paused(
                    tid,
                    effective_save.clone(),
                    magnet,
                    Some(base_cfg.clone()),
                    initial_paused,
                )
                .await
                .map_err(|e| ControlError::Api(ApiError::Core(e)))?;
            added_ids.push(tid);
        }

        for &tid in &added_ids {
            if category.is_some() || !tags.is_empty() || auto_tmm {
                let _ = runtime.automation.record_added_metadata(
                    tid,
                    category.clone(),
                    tags.clone(),
                    auto_tmm,
                    &sanitized_save,
                )?;
            }
            if ratio_f64.is_some() || seed_mins.is_some() || inactive_mins.is_some() {
                runtime.automation.set_torrent_share_limits(
                    tid,
                    ratio_f64.map(ratio_to_milli),
                    seed_mins,
                    inactive_mins,
                );
            }
            if sequential {
                runtime
                    .session
                    .set_sequential(tid, true)
                    .await
                    .map_err(|e| ControlError::Api(ApiError::Core(e)))?;
            }
            crate::http::apply_matching_tracker_policy(runtime, tid).await;
            if share_policy.is_some() {
                runtime
                    .session
                    .set_share_limit(tid, share_policy)
                    .await
                    .map_err(|e| ControlError::Api(ApiError::Core(e)))?;
            }
        }
        Ok(())
    }
    .await;

    if let Err(err) = add_res {
        for rollback_id in added_ids {
            let _ = runtime.session.remove_torrent(rollback_id, false).await;
            runtime.automation.remove_torrent_metadata(rollback_id);
        }
        return Err(err);
    }

    let _ = runtime
        .snapshots
        .refresh_from_session(&runtime.session)
        .await;
    write_text_response(stream, 200, "Ok.", &[], false).await?;
    Ok(ConnectionAction::KeepAlive)
}

#[derive(Serialize)]
struct QbtTorrentInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    hash: Option<String>,
    infohash_v1: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    infohash_v2: Option<String>,
    name: String,
    size: u64,
    total_size: u64,
    progress: f64,
    dlspeed: u64,
    upspeed: u64,
    num_seeds: usize,
    num_leechs: usize,
    num_complete: usize,
    num_incomplete: usize,
    ratio: f64,
    eta: i64,
    state: &'static str,
    seq_dl: bool,
    f_l_piece_prio: bool,
    category: String,
    tags: String,
    super_seeding: bool,
    force_start: bool,
    save_path: String,
    content_path: String,
    download_path: String,
    added_on: i64,
    completion_on: i64,
    amount_left: u64,
    completed: u64,
    downloaded: u64,
    uploaded: u64,
    downloaded_session: u64,
    uploaded_session: u64,
    auto_tmm: bool,
    time_active: u64,
    seeding_time: u64,
    seeding_time_limit: i64,
    inactive_seeding_time_limit: i64,
    ratio_limit: f64,
    max_ratio: f64,
    max_seeding_time: i64,
    max_inactive_seeding_time: i64,
    tracker: String,
    trackers_count: usize,
    dl_limit: i64,
    up_limit: i64,
    magnet_uri: String,
}

async fn build_qbt_info_list(
    runtime: &Arc<crate::http::ApiRuntime>,
    query: &BTreeMap<String, String>,
) -> Vec<QbtTorrentInfo> {
    let filter_hashes: Option<HashSet<String>> = query.get("hashes").map(|raw| {
        raw.split('|')
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect()
    });
    let filter_category = query.get("category").map(|s| s.trim());
    let filter_tag = query.get("tag").map(|s| s.trim());
    let filter_state = query
        .get("filter")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "all".to_owned());

    let all = runtime.snapshots.all_torrents();
    let mut matched = Vec::new();
    for view in all {
        if let Some(ref hashes) = filter_hashes
            && !torrent_matches_hash_set(&view, hashes)
        {
            continue;
        }
        let meta = runtime
            .automation
            .torrent_metadata(TorrentId(view.id))
            .unwrap_or_default();
        let cat_str = meta.category.as_deref().unwrap_or("");
        if let Some(wanted_cat) = filter_category
            && cat_str != wanted_cat
        {
            continue;
        }
        if let Some(wanted_tag) = filter_tag {
            if wanted_tag.is_empty() {
                if !meta.tags.is_empty() {
                    continue;
                }
            } else if !meta.tags.contains(wanted_tag) {
                continue;
            }
        }
        let state = map_qbt_state(&view);
        if !matches_qbt_filter(&view, state, &filter_state) {
            continue;
        }
        matched.push((view, meta, state));
    }

    let mut all_trackers = if matched.is_empty() {
        HashMap::new()
    } else {
        runtime.session.list_all_torrent_trackers().await
    };

    let mut out = Vec::with_capacity(matched.len());
    for (view, meta, state) in matched {
        let cat_str = meta.category.as_deref().unwrap_or("");
        let trackers = all_trackers.remove(&TorrentId(view.id)).unwrap_or_default();
        let trackers_count = trackers.len();
        let primary_tracker = trackers
            .first()
            .map(|t| redact_tracker_url_passkey(&t.url))
            .unwrap_or_default();
        let tags_joined = meta
            .tags
            .iter()
            .cloned()
            .collect::<Vec<String>>()
            .join(", ");
        let content_path = if view.name.is_empty() {
            view.save_path.clone()
        } else {
            PathBuf::from(&view.save_path)
                .join(&view.name)
                .to_string_lossy()
                .into_owned()
        };
        let completed = view.total_size.saturating_sub(view.left_bytes);
        let downloaded = view.downloaded_delta.max(completed);
        let ratio = compute_share_ratio(&view);
        let ratio_limit = meta
            .ratio_limit_milli
            .map_or(-2.0, |m| (m as f64) / 1_000.0);
        let seed_limit = meta.seeding_time_limit_mins.unwrap_or(-2);
        let inact_limit = meta.inactive_seeding_time_limit_mins.unwrap_or(-2);
        let magnet_uri = format_qbt_magnet_uri(&view.info_hash_v1, view.info_hash_v2.as_deref());

        out.push(QbtTorrentInfo {
            hash: Some(view.info_hash_v1.clone()),
            infohash_v1: view.info_hash_v1,
            infohash_v2: view.info_hash_v2,
            name: view.name,
            size: view.total_size,
            total_size: view.total_size,
            progress: if view.is_finished {
                1.0
            } else {
                (view.progress_ppm as f64) / 1_000_000.0
            },
            dlspeed: view.download_rate_bps,
            upspeed: view.upload_rate_bps,
            num_seeds: usize::from(view.is_seeding),
            num_leechs: view.connected_peers,
            num_complete: usize::from(view.is_seeding),
            num_incomplete: view.known_peers,
            ratio,
            eta: view.eta_secs.map_or(8_640_000, |e| {
                i64::try_from(e).unwrap_or(8_640_000).min(8_640_000)
            }),
            state,
            seq_dl: false,
            f_l_piece_prio: false,
            category: cat_str.to_owned(),
            tags: tags_joined,
            super_seeding: false,
            force_start: false,
            save_path: view.save_path,
            content_path,
            download_path: String::new(),
            added_on: 0,
            completion_on: if view.is_finished { 1 } else { -1 },
            amount_left: view.left_bytes,
            completed,
            downloaded,
            uploaded: view.uploaded_delta,
            downloaded_session: view.downloaded_delta,
            uploaded_session: view.uploaded_delta,
            auto_tmm: meta.auto_tmm,
            time_active: 0,
            seeding_time: 0,
            seeding_time_limit: seed_limit,
            inactive_seeding_time_limit: inact_limit,
            ratio_limit,
            max_ratio: ratio_limit,
            max_seeding_time: seed_limit,
            max_inactive_seeding_time: inact_limit,
            tracker: primary_tracker,
            trackers_count,
            dl_limit: -1,
            up_limit: -1,
            magnet_uri,
        });
    }

    if let Some(sort_key) = query.get("sort").map(String::as_str) {
        out.sort_by(|a, b| match sort_key {
            "name" => a.name.cmp(&b.name),
            "size" => a.size.cmp(&b.size),
            "progress" => a.progress.total_cmp(&b.progress),
            "ratio" => a.ratio.total_cmp(&b.ratio),
            "uploaded" => a.uploaded.cmp(&b.uploaded),
            "downloaded" => a.downloaded.cmp(&b.downloaded),
            _ => a.infohash_v1.cmp(&b.infohash_v1),
        });
    }
    if query
        .get("reverse")
        .is_some_and(|v| v == "true" || v == "1")
    {
        out.reverse();
    }
    let offset = query
        .get("offset")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if offset > 0 {
        if offset >= out.len() {
            out.clear();
        } else {
            out.drain(..offset);
        }
    }
    if let Some(limit) = query.get("limit").and_then(|v| v.parse::<usize>().ok()) {
        out.truncate(limit.min(10_000));
    }
    out
}

fn map_qbt_state(view: &TorrentView) -> &'static str {
    if let Some(ref reason) = view.quarantine_reason {
        if reason.to_ascii_lowercase().contains("missing") {
            return "missingFiles";
        }
        return "error";
    }
    if view.paused {
        return if view.is_finished {
            "pausedUP"
        } else {
            "pausedDL"
        };
    }
    if !view.metadata_known {
        return "metaDL";
    }
    if view.is_seeding || view.is_finished {
        if view.connected_peers > 0 && view.uploaded_delta > 0 {
            "uploading"
        } else {
            "stalledUP"
        }
    } else if view.connected_peers > 0 {
        "downloading"
    } else {
        "stalledDL"
    }
}

fn matches_qbt_filter(view: &TorrentView, state: &str, filter: &str) -> bool {
    match filter {
        "" | "all" => true,
        "downloading" => !view.paused && !view.is_finished,
        "seeding" => !view.paused && (view.is_seeding || view.is_finished),
        "completed" => view.is_finished,
        "paused" | "stopped" => view.paused,
        "active" => !view.paused && view.connected_peers > 0,
        "inactive" => view.paused || view.connected_peers == 0,
        "stalled" => state == "stalledUP" || state == "stalledDL",
        "stalled_uploading" => state == "stalledUP",
        "stalled_downloading" => state == "stalledDL",
        "errored" => state == "error" || state == "missingFiles",
        _ => true,
    }
}

fn format_qbt_magnet_uri(info_hash_v1: &str, info_hash_v2: Option<&str>) -> String {
    let v1 = info_hash_v1.trim();
    let v2 = info_hash_v2.map(str::trim).filter(|s| !s.is_empty());
    match (v1.is_empty(), v2) {
        // Pure-v2 torrents expose a 20-byte truncated v2 prefix in `info_hash_v1` (or empty),
        // which is NOT a valid BEP 3 v1 infohash (`urn:btih:`); emit canonical BEP 52 `urn:btmh:1220...`.
        (true, Some(v2_hex)) => format!("magnet:?xt=urn:btmh:1220{v2_hex}"),
        (false, Some(v2_hex)) if v2_hex.starts_with(v1) => {
            format!("magnet:?xt=urn:btmh:1220{v2_hex}")
        }
        (false, Some(v2_hex)) => {
            format!("magnet:?xt=urn:btih:{v1}&xt=urn:btmh:1220{v2_hex}")
        }
        (false, None) => format!("magnet:?xt=urn:btih:{v1}"),
        (true, None) => String::new(),
    }
}

fn compute_share_ratio(view: &TorrentView) -> f64 {
    if view.uploaded_delta == 0 {
        return 0.0;
    }
    let completed = view.total_size.saturating_sub(view.left_bytes);
    let denom = view.downloaded_delta.max(completed).max(1);
    (view.uploaded_delta as f64) / (denom as f64)
}

fn torrent_matches_hash_set(view: &TorrentView, hashes: &HashSet<String>) -> bool {
    hashes.contains(&view.info_hash_v1)
        || view.info_hash_v2.as_ref().is_some_and(|v2| {
            hashes.contains(v2) || v2.get(..40).is_some_and(|p| hashes.contains(p))
        })
}

fn resolve_torrent_by_hash(
    runtime: &Arc<crate::http::ApiRuntime>,
    raw_hash: &str,
) -> Option<TorrentView> {
    let needle = raw_hash.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return None;
    }
    let single = HashSet::from([needle]);
    runtime
        .snapshots
        .all_torrents()
        .into_iter()
        .find(|v| torrent_matches_hash_set(v, &single))
}

async fn resolve_torrents_by_hashes(
    runtime: &Arc<crate::http::ApiRuntime>,
    raw_hashes: &str,
) -> Vec<TorrentView> {
    let _ = runtime
        .snapshots
        .refresh_from_session(&runtime.session)
        .await;
    let trimmed = raw_hashes.trim();
    let all = runtime.snapshots.all_torrents();
    if trimmed.eq_ignore_ascii_case("all") {
        return all;
    }
    let set: HashSet<String> = trimmed
        .split('|')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    all.into_iter()
        .filter(|v| torrent_matches_hash_set(v, &set))
        .collect()
}

async fn verify_category_relocations(
    runtime: &Arc<crate::http::ApiRuntime>,
    scope: RbacScope,
    relocations: Vec<(TorrentId, String)>,
) -> Result<Vec<(TorrentId, String, String)>, ControlError> {
    let mut verified = Vec::with_capacity(relocations.len());
    for (tid, target_save) in relocations {
        if let Some(snap) = runtime.session.torrent_status(tid).await {
            if scope != RbacScope::Admin {
                runtime.validate_save_path(&snap.save_path, scope)?;
            }
            let confined = runtime.validate_save_path(&target_save, scope)?;
            verified.push((tid, snap.save_path, confined));
        }
    }
    Ok(verified)
}

async fn execute_category_relocations(
    runtime: &Arc<crate::http::ApiRuntime>,
    verified: Vec<(TorrentId, String, String)>,
) -> Result<(), ControlError> {
    for (tid, old_save_path, confined) in verified {
        runtime
            .session
            .move_storage(tid, confined.clone())
            .await
            .map_err(|e| ControlError::Api(ApiError::Core(e)))?;
        runtime
            .automation
            .record_relocation_committed(tid, Some(old_save_path), confined);
    }
    let _ = runtime
        .snapshots
        .refresh_from_session(&runtime.session)
        .await;
    Ok(())
}

fn parse_request_form(req: &ParsedHttpRequest) -> Result<BTreeMap<String, String>, ControlError> {
    if req.body.is_empty() {
        return Ok(BTreeMap::new());
    }
    let raw_ct = req
        .headers
        .get("content-type")
        .map(String::as_str)
        .unwrap_or("");
    if raw_ct
        .to_ascii_lowercase()
        .starts_with("multipart/form-data")
    {
        Ok(parse_multipart_form_data(raw_ct, &req.body)?.fields)
    } else {
        parse_form_urlencoded(&req.body)
    }
}

fn parse_add_payload(req: &ParsedHttpRequest) -> Result<MultipartForm, ControlError> {
    if req.body.is_empty() {
        return Ok(MultipartForm::default());
    }
    let raw_ct = req
        .headers
        .get("content-type")
        .map(String::as_str)
        .unwrap_or("");
    if raw_ct
        .to_ascii_lowercase()
        .starts_with("multipart/form-data")
    {
        parse_multipart_form_data(raw_ct, &req.body)
    } else {
        Ok(MultipartForm {
            fields: parse_form_urlencoded(&req.body)?,
            torrent_files: Vec::new(),
        })
    }
}

fn parse_form_urlencoded(body: &[u8]) -> Result<BTreeMap<String, String>, ControlError> {
    let text = core::str::from_utf8(body)
        .map_err(|_| ControlError::BadRequest("form body must be valid UTF-8".to_owned()))?;
    let mut out = BTreeMap::new();
    let mut pairs = 0_usize;
    for pair in text.split('&') {
        if pair.is_empty() {
            continue;
        }
        pairs = pairs.saturating_add(1);
        if pairs > MAX_FORM_PAIRS {
            return Err(ControlError::BadRequest(
                "form parameter count exceeds limit".to_owned(),
            ));
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        out.insert(percent_decode(k), percent_decode(v));
    }
    Ok(out)
}

fn parse_multipart_form_data(
    content_type: &str,
    body: &[u8],
) -> Result<MultipartForm, ControlError> {
    let boundary = extract_multipart_boundary(content_type).ok_or_else(|| {
        ControlError::BadRequest("multipart/form-data missing valid boundary".to_owned())
    })?;
    let mut delim = Vec::with_capacity(boundary.len().saturating_add(2));
    delim.extend_from_slice(b"--");
    delim.extend_from_slice(boundary.as_bytes());

    let mut form = MultipartForm::default();
    let mut parts_seen = 0_usize;
    let mut pos = find_subslice(body, &delim, 0).ok_or_else(|| {
        ControlError::BadRequest("multipart/form-data missing initial boundary".to_owned())
    })?;

    loop {
        let after_delim = pos.saturating_add(delim.len());
        let Some(rest) = body.get(after_delim..) else {
            break;
        };
        if rest.starts_with(b"--") {
            break;
        }
        let content_start = if rest.starts_with(b"\r\n") {
            after_delim.saturating_add(2)
        } else if rest.starts_with(b"\n") {
            after_delim.saturating_add(1)
        } else {
            return Err(ControlError::BadRequest(
                "malformed multipart boundary terminator".to_owned(),
            ));
        };

        let next_pos = find_subslice(body, &delim, content_start).ok_or_else(|| {
            ControlError::BadRequest("unterminated multipart/form-data section".to_owned())
        })?;
        parts_seen = parts_seen.saturating_add(1);
        if parts_seen > MAX_MULTIPART_PARTS {
            return Err(ControlError::BadRequest(
                "multipart part count exceeds limit".to_owned(),
            ));
        }

        let part_slice = body.get(content_start..next_pos).unwrap_or(&[]);
        let part_trimmed = strip_trailing_crlf(part_slice);
        if let Some((hdr_bytes, data)) = split_multipart_part(part_trimmed)
            && let Some(disp) = parse_content_disposition_name(hdr_bytes)
        {
            if disp.has_filename || disp.name == "torrents" || disp.name == "torrent" {
                if !data.is_empty() {
                    form.torrent_files.push(data.to_vec());
                }
            } else if let Ok(val) = core::str::from_utf8(data) {
                form.fields.insert(disp.name, val.to_owned());
            }
        }
        pos = next_pos;
    }

    Ok(form)
}

fn extract_multipart_boundary(content_type: &str) -> Option<String> {
    for param in content_type.split(';').skip(1) {
        if let Some((k, v)) = param.trim().split_once('=')
            && k.trim().eq_ignore_ascii_case("boundary")
        {
            let trimmed = v.trim();
            let unquoted = trimmed
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(trimmed);
            if !unquoted.is_empty() && unquoted.len() <= 128 {
                return Some(unquoted.to_owned());
            }
        }
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() || start > haystack.len() {
        return None;
    }
    let slice = haystack.get(start..)?;
    slice
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|rel| start.saturating_add(rel))
}

fn strip_trailing_crlf(s: &[u8]) -> &[u8] {
    if let Some(stripped) = s.strip_suffix(b"\r\n") {
        stripped
    } else if let Some(stripped) = s.strip_suffix(b"\n") {
        stripped
    } else {
        s
    }
}

fn split_multipart_part(part: &[u8]) -> Option<(&[u8], &[u8])> {
    if let Some(pos) = find_subslice(part, b"\r\n\r\n", 0) {
        let hdr = part.get(..pos)?;
        let data = part.get(pos.saturating_add(4)..)?;
        return Some((hdr, data));
    }
    if let Some(pos) = find_subslice(part, b"\n\n", 0) {
        let hdr = part.get(..pos)?;
        let data = part.get(pos.saturating_add(2)..)?;
        return Some((hdr, data));
    }
    None
}

struct PartDisposition {
    name: String,
    has_filename: bool,
}

fn parse_content_disposition_name(hdr_bytes: &[u8]) -> Option<PartDisposition> {
    let hdr_str = core::str::from_utf8(hdr_bytes).ok()?;
    for line in hdr_str.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-disposition")
        {
            let mut name: Option<String> = None;
            let mut has_filename = false;
            for seg in v.split(';') {
                if let Some((pk, pv)) = seg.trim().split_once('=') {
                    let key_l = pk.trim().to_ascii_lowercase();
                    let val_u = pv
                        .trim()
                        .strip_prefix('"')
                        .and_then(|s| s.strip_suffix('"'))
                        .unwrap_or_else(|| pv.trim());
                    if key_l == "name" && !val_u.is_empty() {
                        name = Some(val_u.to_owned());
                    } else if key_l == "filename" && !val_u.is_empty() {
                        has_filename = true;
                    }
                }
            }
            return name.map(|n| PartDisposition {
                name: n,
                has_filename,
            });
        }
    }
    None
}

fn param_opt(
    query: &BTreeMap<String, String>,
    form: &BTreeMap<String, String>,
    key: &str,
) -> Option<String> {
    form.get(key).or_else(|| query.get(key)).cloned()
}

fn param_required(
    query: &BTreeMap<String, String>,
    form: &BTreeMap<String, String>,
    key: &str,
) -> Result<String, ControlError> {
    param_opt(query, form, key)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| ControlError::BadRequest(format!("missing required parameter '{key}'")))
}

fn query_param_required(
    query: &BTreeMap<String, String>,
    key: &str,
) -> Result<String, ControlError> {
    query
        .get(key)
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .ok_or_else(|| ControlError::BadRequest(format!("missing required query '{key}'")))
}

fn param_bool(
    query: &BTreeMap<String, String>,
    form: &BTreeMap<String, String>,
    key: &str,
) -> Option<bool> {
    let raw = param_opt(query, form, key)?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

fn split_comma_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn parse_ratio_limit(raw: &str) -> Result<f64, ControlError> {
    let trimmed = raw.trim();
    let v: f64 = trimmed
        .parse()
        .map_err(|_| ControlError::BadRequest(format!("invalid ratioLimit '{trimmed}'")))?;
    if !v.is_finite() {
        return Err(ControlError::BadRequest(
            "ratioLimit must be finite".to_owned(),
        ));
    }
    Ok(v)
}

fn parse_i64_limit(raw: &str, field: &str) -> Result<i64, ControlError> {
    let trimmed = raw.trim();
    trimmed
        .parse::<i64>()
        .map_err(|_| ControlError::BadRequest(format!("invalid {field} '{trimmed}'")))
}

fn ratio_to_milli(ratio: f64) -> i64 {
    let scaled = (ratio * 1_000.0).round();
    if scaled >= (i64::MAX as f64) {
        i64::MAX
    } else if scaled <= (i64::MIN as f64) {
        i64::MIN
    } else {
        scaled as i64
    }
}

fn build_share_limit_policy(
    ratio_limit: Option<f64>,
    seeding_time_mins: Option<i64>,
    inactive_time_mins: Option<i64>,
) -> Option<ShareLimitPolicy> {
    let max_ratio = ratio_limit.filter(|&r| r >= 0.0);
    let max_seeding_time_ms = seeding_time_mins
        .filter(|&m| m >= 0)
        .and_then(|m| u64::try_from(m).ok())
        .map(|m| m.saturating_mul(60_000));
    let max_inactive_seeding_time_ms = inactive_time_mins
        .filter(|&m| m >= 0)
        .and_then(|m| u64::try_from(m).ok())
        .map(|m| m.saturating_mul(60_000));
    if max_ratio.is_none()
        && max_seeding_time_ms.is_none()
        && max_inactive_seeding_time_ms.is_none()
    {
        return None;
    }
    Some(ShareLimitPolicy {
        max_ratio,
        max_seeding_time_ms,
        max_inactive_seeding_time_ms,
        mode: ShareLimitMode::MatchAny,
        action: ShareLimitAction::Pause,
    })
}
