use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_api::{
    AddTorrentRequest, ControlClient, ControlError, ImportTorrentRequest, MAX_PAGINATION_LIMIT,
};

use super::{CliCommand, CliOutput, format_list_query_string, parse_id_arg, require_arg};
use crate::daemon::AppError;

/// Arguments for the `diskrete-ctl import` client-migration subcommand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportCliArgs {
    pub source_dir: PathBuf,
    pub dry_run: bool,
    pub options: bt_core::MigrationScanOptions,
}

pub(super) fn parse_list_subcmd(items: &[String], mut idx: usize) -> Result<CliCommand, AppError> {
    let mut filter = None;
    let mut search = None;
    let mut sort = None;
    let mut descending = false;
    let mut offset = None;
    let mut limit = None;

    while idx < items.len() {
        let Some(flag) = items.get(idx) else {
            break;
        };
        match flag.as_str() {
            "--filter" => {
                idx = idx.saturating_add(1);
                filter = Some(require_arg(items, idx, "--filter")?.to_owned());
                idx = idx.saturating_add(1);
            }
            "--search" => {
                idx = idx.saturating_add(1);
                search = Some(require_arg(items, idx, "--search")?.to_owned());
                idx = idx.saturating_add(1);
            }
            "--sort" => {
                idx = idx.saturating_add(1);
                sort = Some(require_arg(items, idx, "--sort")?.to_owned());
                idx = idx.saturating_add(1);
            }
            "--desc" => {
                descending = true;
                idx = idx.saturating_add(1);
            }
            "--offset" => {
                idx = idx.saturating_add(1);
                let v = require_arg(items, idx, "--offset")?
                    .parse::<usize>()
                    .map_err(|_| AppError::InvalidArgs("invalid --offset".to_owned()))?;
                offset = Some(v);
                idx = idx.saturating_add(1);
            }
            "--limit" => {
                idx = idx.saturating_add(1);
                let v = require_arg(items, idx, "--limit")?
                    .parse::<usize>()
                    .map_err(|_| AppError::InvalidArgs("invalid --limit".to_owned()))?;
                limit = Some(v);
                idx = idx.saturating_add(1);
            }
            other => {
                return Err(AppError::InvalidArgs(format!(
                    "{} for list",
                    crate::daemon::unknown_arg_error("unknown flag", other)
                )));
            }
        }
    }
    Ok(CliCommand::List {
        filter,
        search,
        sort,
        descending,
        offset,
        limit,
    })
}

pub(super) fn parse_add_subcmd(items: &[String], mut idx: usize) -> Result<CliCommand, AppError> {
    let mut source: Option<String> = None;
    let mut is_torrent_file = false;
    let mut save_path = ".".to_owned();
    let mut sequential = false;
    let mut paused = false;

    while idx < items.len() {
        let Some(cur) = items.get(idx) else {
            break;
        };
        match cur.as_str() {
            "--torrent" => {
                idx = idx.saturating_add(1);
                source = Some(require_arg(items, idx, "--torrent")?.to_owned());
                is_torrent_file = true;
                idx = idx.saturating_add(1);
            }
            "--save-path" => {
                idx = idx.saturating_add(1);
                save_path = require_arg(items, idx, "--save-path")?.to_owned();
                idx = idx.saturating_add(1);
            }
            "--sequential" => {
                sequential = true;
                idx = idx.saturating_add(1);
            }
            "--paused" => {
                paused = true;
                idx = idx.saturating_add(1);
            }
            pos if !pos.starts_with("--") && source.is_none() => {
                source = Some(pos.to_owned());
                is_torrent_file = !pos.starts_with("magnet:?");
                idx = idx.saturating_add(1);
            }
            other => {
                // A second positional may itself be a magnet / tracker URL carrying a passkey:
                // only flag names are ever echoed.
                return Err(AppError::InvalidArgs(if other.starts_with('-') {
                    format!(
                        "{} for add",
                        crate::daemon::unknown_arg_error("unexpected argument", other)
                    )
                } else {
                    "unexpected extra positional argument for add".to_owned()
                }));
            }
        }
    }
    let src = source.ok_or_else(|| {
        AppError::InvalidArgs("add requires a magnet URI or --torrent <file>".to_owned())
    })?;
    Ok(CliCommand::Add {
        source: src,
        is_torrent_file,
        save_path,
        sequential,
        paused,
    })
}

pub(super) fn parse_stream_url_subcmd(
    items: &[String],
    idx: usize,
) -> Result<CliCommand, AppError> {
    let id = parse_id_arg(items, idx, "stream-url")?;
    let mut file_index = None;
    let mut pos = idx.saturating_add(1);
    while pos < items.len() {
        let Some(cur) = items.get(pos) else {
            break;
        };
        if cur == "--file" {
            pos = pos.saturating_add(1);
            let f = require_arg(items, pos, "--file")?
                .parse::<usize>()
                .map_err(|_| AppError::InvalidArgs("invalid --file index".to_owned()))?;
            file_index = Some(f);
            pos = pos.saturating_add(1);
        } else {
            return Err(AppError::InvalidArgs(format!(
                "{} for stream-url",
                crate::daemon::unknown_arg_error("unknown flag", cur)
            )));
        }
    }
    Ok(CliCommand::StreamUrl { id, file_index })
}

pub(super) fn parse_import_subcmd(
    items: &[String],
    mut idx: usize,
) -> Result<CliCommand, AppError> {
    let mut source_dir: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut options = bt_core::MigrationScanOptions::default();

    while idx < items.len() {
        let Some(cur) = items.get(idx) else {
            break;
        };
        match cur.as_str() {
            "--from" => {
                idx = idx.saturating_add(1);
                let val = require_arg(items, idx, "--from")?;
                options.source_kind = match val.to_ascii_lowercase().as_str() {
                    "auto" => bt_core::MigrationSourceKind::Auto,
                    "qbt" | "qbittorrent" => bt_core::MigrationSourceKind::QBittorrent,
                    "tr" | "transmission" => bt_core::MigrationSourceKind::Transmission,
                    other => {
                        return Err(AppError::InvalidArgs(format!(
                            "invalid --from '{other}' (expected auto|qbittorrent|transmission)"
                        )));
                    }
                };
                idx = idx.saturating_add(1);
            }
            "--remap" => {
                idx = idx.saturating_add(1);
                let spec = require_arg(items, idx, "--remap")?;
                let (from_raw, to_raw) = spec.split_once('=').ok_or_else(|| {
                    AppError::InvalidArgs(
                        "--remap must have <old_prefix>=<new_prefix> format".to_owned(),
                    )
                })?;
                let from_prefix = from_raw.trim().to_owned();
                let to_prefix = to_raw.trim().to_owned();
                if from_prefix.is_empty() || to_prefix.is_empty() {
                    return Err(AppError::InvalidArgs(
                        "--remap requires non-empty old and new prefixes".to_owned(),
                    ));
                }
                options.path_remaps.push(bt_core::PathRemapRule {
                    from_prefix,
                    to_prefix,
                });
                idx = idx.saturating_add(1);
            }
            "--dry-run" => {
                dry_run = true;
                idx = idx.saturating_add(1);
            }
            "--no-trust-bitfields" => {
                options.trust_fastresume_bitfield = false;
                idx = idx.saturating_add(1);
            }
            "--no-lazy-verify" => {
                options.lazy_verify_before_upload = false;
                idx = idx.saturating_add(1);
            }
            "--paused" => {
                options.force_paused = true;
                idx = idx.saturating_add(1);
            }
            "--skip-missing-paths" => {
                options.skip_missing_paths = true;
                idx = idx.saturating_add(1);
            }
            pos if !pos.starts_with("--") && source_dir.is_none() => {
                source_dir = Some(PathBuf::from(pos));
                idx = idx.saturating_add(1);
            }
            other => {
                return Err(AppError::InvalidArgs(format!(
                    "{} for import",
                    crate::daemon::unknown_arg_error("unknown flag", other)
                )));
            }
        }
    }

    let dir = source_dir.ok_or_else(|| {
        AppError::InvalidArgs(
            "import requires <source-dir> (e.g. diskrete-ctl import <path> --dry-run)".to_owned(),
        )
    })?;
    Ok(CliCommand::Import(Box::new(ImportCliArgs {
        source_dir: dir,
        dry_run,
        options,
    })))
}

pub(crate) async fn collect_existing_info_hashes(
    client: &ControlClient,
) -> Result<HashSet<String>, AppError> {
    let mut existing = HashSet::new();
    let mut offset = 0_usize;
    loop {
        let qs = format_list_query_string(
            None,
            None,
            None,
            false,
            Some(offset),
            Some(MAX_PAGINATION_LIMIT),
        );
        let page = client.list_torrents(&qs).await?;
        let fetched = page.items.len();
        for t in page.items {
            if !t.info_hash_v1.is_empty() {
                existing.insert(t.info_hash_v1.to_ascii_lowercase());
            }
            if let Some(ref v2) = t.info_hash_v2
                && !v2.is_empty()
            {
                existing.insert(v2.to_ascii_lowercase());
            }
        }
        offset = offset.saturating_add(fetched);
        if fetched == 0 || offset >= page.total_matching {
            break;
        }
    }
    Ok(existing)
}

pub(crate) async fn apply_migration_plan(
    client: &ControlClient,
    plan: &bt_core::PreparedMigrationPlan,
    opts: &bt_core::MigrationScanOptions,
    approved_roots_added: usize,
) -> Result<bt_core::MigrationExecutionReport, AppError> {
    let mut report = bt_core::MigrationExecutionReport {
        detected_kind: Some(plan.summary.detected_kind),
        total_scanned: plan.summary.total_found,
        approved_roots_added,
        ..Default::default()
    };

    let mut existing_cat_names: HashSet<String> = HashSet::new();
    if let Ok(cat_resp) = client
        .raw_request("GET", "/api/v1/automation/categories", &[], None)
        .await
        && cat_resp.status == 200
        && let Ok(val) = cat_resp.json::<serde_json::Value>()
        && let Some(arr) = val.get("categories").and_then(|v| v.as_array())
    {
        for entry in arr {
            if let Some(name) = entry.get("name").and_then(|v| v.as_str()) {
                existing_cat_names.insert(name.to_owned());
            }
        }
    }

    for cat in &plan.summary.categories {
        if existing_cat_names.contains(&cat.name) {
            continue;
        }
        let body = serde_json::json!({
            "upsert": {
                "name": cat.name,
                "save_path": cat.remapped_save_path,
            }
        });
        match client
            .request_json("PUT", "/api/v1/automation/categories", &body)
            .await
        {
            Ok(_) => {
                existing_cat_names.insert(cat.name.clone());
                report.categories_merged = report.categories_merged.saturating_add(1);
            }
            Err(err) => {
                if report.warnings.len() < 32 {
                    report
                        .warnings
                        .push(format!("category '{}' not merged ({err})", cat.name));
                }
            }
        }
    }

    for entry in &plan.entries {
        match entry.preview.action {
            bt_core::MigrationItemAction::AlreadyExists => {
                report.skipped_duplicates = report.skipped_duplicates.saturating_add(1);
            }
            bt_core::MigrationItemAction::SkippedError => {
                report.skipped_errors = report.skipped_errors.saturating_add(1);
                if report.errors.len() < 50 {
                    let msg = entry
                        .preview
                        .error
                        .as_deref()
                        .unwrap_or("unrecognized resume error");
                    report.errors.push(format!("{}: {msg}", entry.preview.name));
                }
            }
            bt_core::MigrationItemAction::ImportMissingPath if opts.skip_missing_paths => {
                if report.warnings.len() < 32 {
                    report.warnings.push(format!(
                        "skipped '{}' because destination '{}' is missing",
                        entry.preview.name, entry.preview.remapped_save_path
                    ));
                }
            }
            bt_core::MigrationItemAction::ImportMissingPath
            | bt_core::MigrationItemAction::ImportReady => {
                let Some(ref raw_torrent) = entry.raw_torrent_bytes else {
                    report.skipped_errors = report.skipped_errors.saturating_add(1);
                    continue;
                };
                let is_missing_path =
                    entry.preview.action == bt_core::MigrationItemAction::ImportMissingPath;
                let req = ImportTorrentRequest {
                    torrent_base64: STANDARD.encode(raw_torrent),
                    save_path: entry.preview.remapped_save_path.clone(),
                    have_bitfield_base64: entry
                        .have_bitfield
                        .as_deref()
                        .map(|bits| STANDARD.encode(bits)),
                    file_priorities: entry.file_priorities.clone(),
                    file_remaps: entry.file_remaps.clone(),
                    tracker_tiers_override: entry.tracker_tiers_override.clone(),
                    paused: entry.preview.paused || is_missing_path,
                    sequential: entry.preview.sequential,
                    category: entry.preview.category.clone(),
                    tags: entry.preview.tags.clone(),
                    auto_tmm: None,
                    uploaded_bytes: entry.preview.uploaded_bytes,
                    downloaded_bytes: entry.preview.downloaded_bytes,
                    lazy_verify_before_upload: opts.lazy_verify_before_upload,
                };
                match client.import_torrent(&req).await {
                    Ok(resp) if resp.already_exists => {
                        report.skipped_duplicates = report.skipped_duplicates.saturating_add(1);
                    }
                    Ok(resp) => {
                        report.imported_count = report.imported_count.saturating_add(1);
                        if is_missing_path {
                            report.paused_missing_count =
                                report.paused_missing_count.saturating_add(1);
                        }
                        report.total_lazy_verify_pieces = report
                            .total_lazy_verify_pieces
                            .saturating_add(u64::from(resp.lazy_verify_pieces));
                    }
                    Err(err) => {
                        report.skipped_errors = report.skipped_errors.saturating_add(1);
                        if report.errors.len() < 50 {
                            report.errors.push(format!("{}: {err}", entry.preview.name));
                        }
                    }
                }
            }
        }
    }

    Ok(report)
}

pub(super) async fn execute_import_cli(
    client: &ControlClient,
    args: &ImportCliArgs,
) -> Result<CliOutput, AppError> {
    let existing = collect_existing_info_hashes(client).await?;
    let source_dir = args.source_dir.clone();
    let opts = args.options.clone();
    let plan = tokio::task::spawn_blocking(move || {
        bt_core::scan_client_directory(&source_dir, &existing, &opts)
    })
    .await
    .map_err(|e| AppError::InvalidArgs(format!("migration scan task failed: {e}")))?
    .map_err(|e| AppError::InvalidArgs(e.to_string()))?;

    if args.dry_run {
        let mut lines = vec![format!(
            "dry-run source={:?} total={} ready={} missing_path={} duplicates={} errors={} private={}",
            plan.summary.detected_kind,
            plan.summary.total_found,
            plan.summary.ready_count,
            plan.summary.missing_path_count,
            plan.summary.already_exists_count,
            plan.summary.error_count,
            plan.summary.private_count,
        )];
        for item in plan.summary.items.iter().take(25) {
            lines.push(format!(
                "  [{:?}] {} ({}/{}) -> {}",
                item.action, item.name, item.have_pieces, item.piece_count, item.remapped_save_path
            ));
        }
        if plan.summary.items.len() > 25 {
            lines.push(format!(
                "  ... and {} more items",
                plan.summary.items.len().saturating_sub(25)
            ));
        }
        return Ok(CliOutput {
            json: serde_json::to_value(&plan.summary).unwrap_or(serde_json::Value::Null),
            human_text: lines.join("\n"),
        });
    }

    let report = apply_migration_plan(client, &plan, &args.options, 0).await?;
    let human = format!(
        "imported={} paused_missing={} duplicates={} errors={} categories_merged={} lazy_verify_pieces={}",
        report.imported_count,
        report.paused_missing_count,
        report.skipped_duplicates,
        report.skipped_errors,
        report.categories_merged,
        report.total_lazy_verify_pieces,
    );
    Ok(CliOutput {
        json: serde_json::to_value(&report).unwrap_or(serde_json::Value::Null),
        human_text: human,
    })
}

pub(super) async fn execute_list(
    client: &ControlClient,
    filter: Option<&str>,
    search: Option<&str>,
    sort: Option<&str>,
    descending: bool,
    offset: Option<usize>,
    limit: Option<usize>,
) -> Result<CliOutput, AppError> {
    let qs = format_list_query_string(filter, search, sort, descending, offset, limit);
    let page = client.list_torrents(&qs).await?;
    let mut lines = vec![format!(
        "rid={} matching={}/{}",
        page.rid, page.total_matching, page.total_torrents
    )];
    for t in &page.items {
        lines.push(format!(
            "[{}] {} state={:?} have={}/{} left={}",
            t.id, t.name, t.ui_state, t.num_have, t.num_pieces, t.left_bytes
        ));
    }
    Ok(CliOutput {
        json: serde_json::to_value(page).unwrap_or(serde_json::Value::Null),
        human_text: lines.join("\n"),
    })
}

pub(super) async fn execute_add(
    client: &ControlClient,
    source: &str,
    is_torrent_file: bool,
    save_path: &str,
    sequential: bool,
    paused: bool,
) -> Result<CliOutput, AppError> {
    let (magnet, torrent_base64) = if is_torrent_file {
        let raw = std::fs::read(source)?;
        (None, Some(STANDARD.encode(raw)))
    } else {
        (Some(source.to_owned()), None)
    };
    let resp = client
        .add_torrent(&AddTorrentRequest {
            id: None,
            magnet,
            torrent_base64,
            save_path: save_path.to_owned(),
            sequential: Some(sequential),
            paused: Some(paused),
            pause_on_metadata: None,
            initial_peers: Vec::new(),
        })
        .await?;
    Ok(CliOutput {
        json: serde_json::to_value(&resp).unwrap_or(serde_json::Value::Null),
        human_text: format!("added torrent id={} rid={}", resp.id, resp.rid),
    })
}

pub(super) async fn execute_pause(client: &ControlClient, id: u64) -> Result<CliOutput, AppError> {
    client.pause_torrent(id).await?;
    Ok(CliOutput {
        json: serde_json::json!({ "id": id, "paused": true }),
        human_text: format!("paused torrent {id}"),
    })
}

pub(super) async fn execute_resume(client: &ControlClient, id: u64) -> Result<CliOutput, AppError> {
    client.resume_torrent(id).await?;
    Ok(CliOutput {
        json: serde_json::json!({ "id": id, "paused": false }),
        human_text: format!("resumed torrent {id}"),
    })
}

pub(super) async fn execute_recheck(
    client: &ControlClient,
    id: u64,
) -> Result<CliOutput, AppError> {
    client.recheck_torrent(id).await?;
    Ok(CliOutput {
        json: serde_json::json!({ "id": id, "rechecking": true }),
        human_text: format!("recheck started for torrent {id}"),
    })
}

pub(super) async fn execute_remove(
    client: &ControlClient,
    id: u64,
    delete_files: bool,
) -> Result<CliOutput, AppError> {
    client.remove_torrent(id, delete_files).await?;
    Ok(CliOutput {
        json: serde_json::json!({ "id": id, "removed": true, "delete_files": delete_files }),
        human_text: format!("removed torrent {id} (delete_files={delete_files})"),
    })
}

pub(super) async fn execute_stream_url(
    client: &ControlClient,
    id: u64,
    file_index: Option<usize>,
) -> Result<CliOutput, AppError> {
    let status = client.status().await?;
    let files = client.torrent_files(id).await?;
    let rel_path = match file_index {
        Some(idx) => files
            .files
            .iter()
            .find(|f| f.file_index == idx)
            .map(|f| f.stream_url.clone())
            .ok_or_else(|| {
                AppError::Control(ControlError::NotFound(format!("file index {idx} missing")))
            })?,
        None => files
            .files
            .first()
            .map(|f| f.stream_url.clone())
            .unwrap_or_else(|| format!("/api/v1/torrents/{id}/stream")),
    };
    let full_url = match status.lan_https_authority {
        Some(auth) => format!("https://{auth}{rel_path}"),
        None => {
            let _ = Ipv4Addr::LOCALHOST;
            rel_path.clone()
        }
    };
    Ok(CliOutput {
        json: serde_json::json!({
            "id": id,
            "stream_path": rel_path,
            "stream_url": full_url,
        }),
        human_text: full_url,
    })
}
