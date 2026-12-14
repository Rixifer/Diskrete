use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use bt_core::{
    AltSpeedScheduler, ExternalHookConfig, HookEvent, HookMetadata, WatchFolderRule,
    WatchFolderScanner,
};

use super::ApiRuntime;
use super::types::{
    AdminHooksUpdateRequest, CategoriesPutPayload, ConnectionAction, HooksPutPayload,
    ParsedHttpRequest, RssPutPayload, SchedulePutPayload, ScheduleResponse, WatchFoldersPutPayload,
    WebhookTestRequest, WebhooksPutPayload,
};
use super::wire::{current_unix_secs, parse_json_body, write_json_response};
use crate::auth::{ApiAction, AuthContext, check_rbac_scope};
use crate::error::ControlError;
use crate::stream_io::StreamIo;
use crate::{ApiError, RbacScope};

#[derive(serde::Serialize)]
struct PersistedRssConfig<'a> {
    feeds: &'a [bt_core::RssFeedConfig],
    rules: &'a [bt_core::RssRule],
}

pub(crate) async fn persist_meta_json<T: serde::Serialize + ?Sized>(
    runtime: &ApiRuntime,
    key: &str,
    value: &T,
) -> Result<(), ControlError> {
    let bytes = serde_json::to_vec(value)
        .map_err(|e| ControlError::Internal(format!("meta encode failed for '{key}': {e}")))?;
    runtime
        .session
        .state()
        .save_meta(key, &bytes)
        .await
        .map_err(ControlError::State)
}

pub(crate) async fn persist_categories(runtime: &ApiRuntime) -> Result<(), ControlError> {
    let cats = runtime.automation.list_categories();
    persist_meta_json(runtime, "automation_categories", &cats).await
}

async fn persist_watch_folders(runtime: &ApiRuntime) -> Result<(), ControlError> {
    let rules = runtime.automation.list_watch_rules();
    persist_meta_json(runtime, "automation_watch_folders", &rules).await
}

async fn persist_rss(runtime: &ApiRuntime) -> Result<(), ControlError> {
    let feeds = runtime.automation.list_rss_feeds();
    let rules = runtime.automation.list_rss_rules();
    persist_meta_json(
        runtime,
        "automation_rss",
        &PersistedRssConfig {
            feeds: &feeds,
            rules: &rules,
        },
    )
    .await
}

async fn persist_hooks(runtime: &ApiRuntime) -> Result<(), ControlError> {
    let hooks = runtime.automation.list_hooks();
    persist_meta_json(runtime, "automation_hooks", &hooks).await
}

async fn persist_webhooks(runtime: &ApiRuntime) -> Result<(), ControlError> {
    let webhooks = runtime.automation.list_webhooks();
    persist_meta_json(runtime, "automation_webhooks", &webhooks).await
}

pub(super) async fn dispatch_automation_route<S: StreamIo>(
    stream: &mut S,
    req: &ParsedHttpRequest,
    path: &str,
    auth: &AuthContext,
    runtime: &Arc<ApiRuntime>,
) -> Result<ConnectionAction, ControlError> {
    let del_files_allowed = runtime.security.allow_standard_remote_delete_files;

    match (req.method.as_str(), path) {
        ("GET", "/api/v1/automation/categories") => {
            check_rbac_scope(auth.scope, ApiAction::ManageAutomation, del_files_allowed)?;
            let categories = runtime.automation.list_categories();
            let payload = serde_json::json!({ "categories": categories });
            write_json_response(stream, 200, &payload, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("PUT", "/api/v1/automation/categories") => {
            check_rbac_scope(auth.scope, ApiAction::ManageAutomation, del_files_allowed)?;
            let mut parsed: CategoriesPutPayload = parse_json_body(&req.body)?;
            // SECURITY: Validate every category `save_path` against `approved_save_roots` before
            // mutating automation state so non-Admin callers cannot plant out-of-root paths.
            match &mut parsed {
                CategoriesPutPayload::List(cats) => {
                    for cat in cats {
                        validate_category_paths(runtime, cat, auth.scope)?;
                    }
                }
                CategoriesPutPayload::Wrapped { categories, upsert } => {
                    if let Some(cats) = categories {
                        for cat in cats {
                            validate_category_paths(runtime, cat, auth.scope)?;
                        }
                    }
                    if let Some(one) = upsert {
                        validate_category_paths(runtime, one, auth.scope)?;
                    }
                }
            }
            let prev_categories = runtime.automation.list_categories();
            let relocations = match parsed {
                CategoriesPutPayload::List(cats) => runtime.automation.replace_categories(cats)?,
                CategoriesPutPayload::Wrapped { categories, upsert } => {
                    let mut rels = Vec::new();
                    if let Some(cats) = categories {
                        rels.extend(runtime.automation.replace_categories(cats)?);
                    }
                    if let Some(one) = upsert {
                        match runtime.automation.upsert_category(one) {
                            Ok(up_rels) => rels.extend(up_rels),
                            Err(err) => {
                                let _ = runtime.automation.replace_categories(prev_categories);
                                return Err(err.into());
                            }
                        }
                    }
                    rels
                }
            };
            // SECURITY: Verify source save_path confinement for every affected torrent before
            // moving storage so confined scopes cannot move Admin-only out-of-root torrents.
            let mut verified_relocations = Vec::with_capacity(relocations.len());
            for (tid, target_save) in relocations {
                if let Some(snap) = runtime.session.torrent_status(tid).await {
                    if auth.scope != RbacScope::Admin
                        && let Err(err) = runtime.validate_save_path(&snap.save_path, auth.scope)
                    {
                        let _ = runtime.automation.replace_categories(prev_categories);
                        return Err(err);
                    }
                    let confined_target = match runtime.validate_save_path(&target_save, auth.scope)
                    {
                        Ok(v) => v,
                        Err(err) => {
                            let _ = runtime.automation.replace_categories(prev_categories);
                            return Err(err);
                        }
                    };
                    verified_relocations.push((tid, snap.save_path, confined_target));
                }
            }
            if let Err(err) = persist_categories(runtime).await {
                let _ = runtime.automation.replace_categories(prev_categories);
                return Err(err);
            }
            let mut relocated_ids = Vec::new();
            for (tid, old_save_path, target_save) in verified_relocations {
                runtime
                    .session
                    .move_storage(tid, target_save.clone())
                    .await
                    .map_err(|e| ControlError::Api(ApiError::Core(e)))?;
                runtime.automation.record_relocation_committed(
                    tid,
                    Some(old_save_path),
                    target_save,
                );
                relocated_ids.push(tid.0);
            }
            let rid = runtime
                .snapshots
                .refresh_from_session(&runtime.session)
                .await;
            let payload = serde_json::json!({
                "categories": runtime.automation.list_categories(),
                "relocated_torrent_ids": relocated_ids,
                "rid": rid,
            });
            write_json_response(stream, 200, &payload, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("GET", "/api/v1/automation/watch-folders") => {
            check_rbac_scope(auth.scope, ApiAction::ManageAutomation, del_files_allowed)?;
            let payload = serde_json::json!({
                "rules": runtime.automation.list_watch_rules(),
            });
            write_json_response(stream, 200, &payload, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("PUT", "/api/v1/automation/watch-folders") => {
            check_rbac_scope(auth.scope, ApiAction::ManageAutomation, del_files_allowed)?;
            let parsed: WatchFoldersPutPayload = parse_json_body(&req.body)?;
            let mut rules = match parsed {
                WatchFoldersPutPayload::List(r) => r,
                WatchFoldersPutPayload::Wrapped { rules } => rules,
            };
            for rule in &mut rules {
                let dir_raw = rule.dir.to_string_lossy();
                let validated_dir = runtime.validate_save_path(&dir_raw, auth.scope)?;
                rule.dir = PathBuf::from(validated_dir);
                if !rule.default_save_path.trim().is_empty() {
                    rule.default_save_path =
                        runtime.validate_save_path(&rule.default_save_path, auth.scope)?;
                }
            }
            let prev_rules = runtime.automation.list_watch_rules();
            runtime.automation.set_watch_rules(rules)?;
            if let Err(err) = persist_watch_folders(runtime).await {
                let _ = runtime.automation.set_watch_rules(prev_rules);
                return Err(err);
            }
            let payload = serde_json::json!({
                "rules": runtime.automation.list_watch_rules(),
            });
            write_json_response(stream, 200, &payload, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v1/automation/watch-folders/scan") => {
            check_rbac_scope(auth.scope, ApiAction::ManageAutomation, del_files_allowed)?;
            let report = WatchFolderScanner::scan_once(&runtime.session, &runtime.automation).await;
            let _ = runtime
                .snapshots
                .refresh_from_session(&runtime.session)
                .await;
            write_json_response(stream, 200, &report, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("GET", "/api/v1/automation/rss") => {
            check_rbac_scope(auth.scope, ApiAction::ManageAutomation, del_files_allowed)?;
            let payload = serde_json::json!({
                "feeds": runtime.automation.list_rss_feeds(),
                "rules": runtime.automation.list_rss_rules(),
            });
            write_json_response(stream, 200, &payload, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("PUT", "/api/v1/automation/rss") => {
            check_rbac_scope(auth.scope, ApiAction::ManageAutomation, del_files_allowed)?;
            let mut parsed: RssPutPayload = parse_json_body(&req.body)?;
            for rule in &mut parsed.rules {
                if let Some(ref raw_save) = rule.save_path {
                    let trimmed = raw_save.trim();
                    if !trimmed.is_empty() {
                        rule.save_path = Some(runtime.validate_save_path(trimmed, auth.scope)?);
                    }
                }
            }
            let prev_feeds = runtime.automation.list_rss_feeds();
            let prev_rules = runtime.automation.list_rss_rules();
            runtime
                .automation
                .set_rss_config(parsed.feeds, parsed.rules)?;
            if let Err(err) = persist_rss(runtime).await {
                let _ = runtime.automation.set_rss_config(prev_feeds, prev_rules);
                return Err(err);
            }
            let payload = serde_json::json!({
                "feeds": runtime.automation.list_rss_feeds(),
                "rules": runtime.automation.list_rss_rules(),
            });
            write_json_response(stream, 200, &payload, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("GET", "/api/v1/automation/schedule") => {
            check_rbac_scope(auth.scope, ApiAction::ManageAutomation, del_files_allowed)?;
            let sched = runtime.automation.scheduler();
            let resp = build_schedule_response(sched);
            write_json_response(stream, 200, &resp, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("PUT", "/api/v1/automation/schedule") => {
            check_rbac_scope(auth.scope, ApiAction::ManageAutomation, del_files_allowed)?;
            let parsed: SchedulePutPayload = parse_json_body(&req.body)?;
            let prev_sched = runtime.automation.scheduler();
            match parsed {
                SchedulePutPayload::Full(sched) => {
                    runtime.automation.set_scheduler(*sched);
                }
                SchedulePutPayload::Partial {
                    enabled,
                    manual_override,
                    clear_manual_override,
                    normal_limits,
                    alt_limits,
                    hour_grid_utc,
                    toggle_manual_override,
                    week_minute,
                } => {
                    let mut sched = runtime.automation.scheduler();
                    if let Some(en) = enabled {
                        sched.enabled = en;
                    }
                    if clear_manual_override == Some(true) {
                        sched.manual_override = None;
                    } else if let Some(ov) = manual_override {
                        sched.manual_override = ov;
                    }
                    if let Some(nl) = normal_limits {
                        sched.normal_limits = nl;
                    }
                    if let Some(al) = alt_limits {
                        sched.alt_limits = al;
                    }
                    if let Some(grid) = hour_grid_utc
                        && let Err(err) = sched.set_hour_grid_utc(&grid)
                    {
                        return Err(err.into());
                    }
                    if toggle_manual_override == Some(true) {
                        // Without an explicit minute the toggle is relative to "now" as the
                        // daemon's schedule clock sees it, not to Sunday 00:00.
                        let current_week_minute =
                            week_minute.unwrap_or_else(|| runtime.automation.last_week_minute());
                        sched.toggle_manual_override(current_week_minute);
                    }
                    runtime.automation.set_scheduler(sched);
                }
            }
            if let Err(err) = persist_scheduler(runtime).await {
                runtime.automation.set_scheduler(prev_sched);
                return Err(err);
            }
            let updated = build_schedule_response(runtime.automation.scheduler());
            write_json_response(stream, 200, &updated, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("GET", "/api/v1/automation/hooks") => {
            check_rbac_scope(auth.scope, ApiAction::ModifyHooks, del_files_allowed)?;
            let payload = serde_json::json!({
                "hooks": runtime.automation.list_hooks(),
            });
            write_json_response(stream, 200, &payload, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("PUT", "/api/v1/automation/hooks") => {
            check_rbac_scope(auth.scope, ApiAction::ModifyHooks, del_files_allowed)?;
            let parsed: HooksPutPayload = parse_json_body(&req.body)?;
            let hooks = match parsed {
                HooksPutPayload::List(h) => h,
                HooksPutPayload::Wrapped { hooks } => hooks,
            };
            let prev_hooks = runtime.automation.list_hooks();
            runtime.automation.set_hooks(hooks)?;
            if let Err(err) = persist_hooks(runtime).await {
                let _ = runtime.automation.set_hooks(prev_hooks);
                return Err(err);
            }
            let payload = serde_json::json!({
                "hooks": runtime.automation.list_hooks(),
            });
            write_json_response(stream, 200, &payload, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("GET", "/api/v1/automation/webhooks") => {
            check_rbac_scope(auth.scope, ApiAction::ModifyHooks, del_files_allowed)?;
            let payload = serde_json::json!({
                "webhooks": runtime.automation.list_webhooks(),
            });
            write_json_response(stream, 200, &payload, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("PUT", "/api/v1/automation/webhooks") => {
            check_rbac_scope(auth.scope, ApiAction::ModifyHooks, del_files_allowed)?;
            let parsed: WebhooksPutPayload = parse_json_body(&req.body)?;
            let webhooks = match parsed {
                WebhooksPutPayload::List(w) => w,
                WebhooksPutPayload::Wrapped { webhooks } => webhooks,
            };
            let prev_webhooks = runtime.automation.list_webhooks();
            runtime.automation.set_webhooks(webhooks)?;
            if let Err(err) = persist_webhooks(runtime).await {
                let _ = runtime.automation.set_webhooks(prev_webhooks);
                return Err(err);
            }
            let payload = serde_json::json!({
                "webhooks": runtime.automation.list_webhooks(),
            });
            write_json_response(stream, 200, &payload, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v1/automation/webhooks/test") => {
            check_rbac_scope(auth.scope, ApiAction::ModifyHooks, del_files_allowed)?;
            let body: WebhookTestRequest = parse_json_body(&req.body)?;
            let target_name = body.name.trim();
            let cfg = runtime
                .automation
                .list_webhooks()
                .into_iter()
                .find(|w| w.name == target_name)
                .ok_or_else(|| {
                    ControlError::NotFound(format!("unknown webhook '{target_name}'"))
                })?;
            let dispatcher = runtime.webhook_dispatcher.read().clone().ok_or_else(|| {
                ControlError::BadRequest("webhook dispatcher is not initialized".to_owned())
            })?;
            let test_meta = HookMetadata {
                name: "Diskrete.Webhook.Test".to_owned(),
                tracker: String::new(),
                save_path: runtime.automation.default_save_path(),
                info_hash_v1: "0000000000000000000000000000000000000000".to_owned(),
                info_hash_v2: String::new(),
                category: "test".to_owned(),
                tags: "test".to_owned(),
                total_size: 0,
            };
            let result = dispatcher
                .send_one(
                    &cfg,
                    HookEvent::TorrentCompleted,
                    &test_meta,
                    &*runtime.session.state(),
                )
                .await?;
            let payload = serde_json::json!({ "result": result });
            write_json_response(stream, 200, &payload, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        _ => Err(ControlError::NotFound(path.to_owned())),
    }
}

pub(super) async fn handle_put_admin_hooks<S: StreamIo>(
    stream: &mut S,
    req: &ParsedHttpRequest,
    auth: &AuthContext,
    runtime: &Arc<ApiRuntime>,
) -> Result<ConnectionAction, ControlError> {
    let del_files_allowed = runtime.security.allow_standard_remote_delete_files;
    check_rbac_scope(auth.scope, ApiAction::ModifyHooks, del_files_allowed)?;
    let patch: AdminHooksUpdateRequest = if req.body.is_empty() {
        AdminHooksUpdateRequest::default()
    } else {
        parse_json_body(&req.body)?
    };
    let patch_had_hooks = patch.hooks.is_some() || patch.external_hook_program.is_some();
    let patch_had_watches = patch.watch_folders.is_some();
    let patch_had_alt = patch.alt_speed_schedule_enabled.is_some();
    let prev_hooks = runtime.automation.list_hooks();
    let prev_rules = runtime.automation.list_watch_rules();
    let prev_sched = runtime.automation.scheduler();
    if let Err(err) = apply_admin_hooks_update(runtime, patch) {
        let _ = runtime.automation.set_hooks(prev_hooks);
        let _ = runtime.automation.set_watch_rules(prev_rules);
        runtime.automation.set_scheduler(prev_sched);
        return Err(err);
    }
    let persist_res: Result<(), ControlError> = async {
        if patch_had_hooks {
            persist_hooks(runtime).await?;
        }
        if patch_had_watches {
            persist_watch_folders(runtime).await?;
        }
        if patch_had_alt {
            persist_scheduler(runtime).await?;
        }
        Ok(())
    }
    .await;
    if let Err(err) = persist_res {
        let _ = runtime.automation.set_hooks(prev_hooks);
        let _ = runtime.automation.set_watch_rules(prev_rules);
        runtime.automation.set_scheduler(prev_sched);
        return Err(err);
    }
    let hook_count = runtime.automation.list_hooks().len();
    let payload = serde_json::json!({
        "updated": "hooks",
        "hook_count": hook_count,
    });
    write_json_response(stream, 200, &payload, &[], false).await?;
    Ok(ConnectionAction::KeepAlive)
}

fn apply_admin_hooks_update(
    runtime: &Arc<ApiRuntime>,
    patch: AdminHooksUpdateRequest,
) -> Result<(), ControlError> {
    if let Some(hooks) = patch.hooks {
        runtime.automation.set_hooks(hooks)?;
    } else if let Some(ref prog) = patch.external_hook_program {
        let trimmed = prog.trim();
        if trimmed.is_empty() {
            runtime.automation.set_hooks(Vec::new())?;
        } else {
            let cfg = ExternalHookConfig {
                event: patch.hook_event.unwrap_or(HookEvent::TorrentCompleted),
                program: PathBuf::from(trimmed),
                args: patch.external_hook_args.unwrap_or_default(),
                allow_script_wrappers: patch.allow_script_wrappers.unwrap_or(false),
                allow_leading_dash_args: false,
                timeout_ms: patch
                    .hook_timeout_ms
                    .unwrap_or(bt_core::DEFAULT_HOOK_TIMEOUT_MS),
                env: BTreeMap::new(),
            };
            runtime.automation.set_hooks(vec![cfg])?;
        }
    }

    if let Some(raw_watches) = patch.watch_folders {
        let default_save = runtime.automation.default_save_path();
        let mut rules = Vec::new();
        for seg in raw_watches.split(['\n', ';']) {
            let clean = seg.trim();
            if clean.is_empty() {
                continue;
            }
            rules.push(WatchFolderRule {
                dir: PathBuf::from(clean),
                default_save_path: default_save.clone(),
                category: None,
                tags: Default::default(),
                paused: false,
                delete_after_add: true,
                processed_suffix: ".added".to_owned(),
                sequential: false,
            });
        }
        runtime.automation.set_watch_rules(rules)?;
    }

    if let Some(alt_enabled) = patch.alt_speed_schedule_enabled {
        let mut sched = runtime.automation.scheduler();
        sched.enabled = alt_enabled;
        runtime.automation.set_scheduler(sched);
    }

    Ok(())
}

fn validate_category_paths(
    runtime: &ApiRuntime,
    cat: &mut bt_core::CategoryConfig,
    scope: crate::RbacScope,
) -> Result<(), ControlError> {
    cat.save_path = runtime.validate_save_path(&cat.save_path, scope)?;
    if let Some(ref raw_temp) = cat.temp_path {
        let trimmed = raw_temp.trim();
        if !trimmed.is_empty() {
            cat.temp_path = Some(runtime.validate_save_path(trimmed, scope)?);
        }
    }
    Ok(())
}

fn build_schedule_response(scheduler: AltSpeedScheduler) -> ScheduleResponse {
    let now_min = AltSpeedScheduler::week_minute_at_unix_secs(current_unix_secs());
    let alt_active_now = scheduler.is_alt_effective(now_min);
    let effective_limits = scheduler.effective_limits(now_min);
    let hour_grid_utc = scheduler.to_hour_grid_utc();
    ScheduleResponse {
        scheduler,
        hour_grid_utc,
        alt_active_now,
        effective_limits,
    }
}

pub(super) async fn persist_scheduler(runtime: &ApiRuntime) -> Result<(), ControlError> {
    let sched = runtime.automation.scheduler();
    persist_meta_json(runtime, "automation_schedule", &sched).await
}
