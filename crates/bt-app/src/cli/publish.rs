use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_api::{ControlClient, ImportTorrentRequest, hex_encode};
use serde::Serialize;

use super::{CliCommand, CliOutput, require_arg};
use crate::daemon::AppError;

/// Arguments for the `diskrete-ctl publish` torrent creation & optional seeding subcommand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishCliArgs {
    pub source_path: PathBuf,
    pub out_file: Option<PathBuf>,
    pub force: bool,
    pub version: bt_metainfo::TorrentVersion,
    pub piece_length: Option<u32>,
    pub is_private: bool,
    pub source: Option<String>,
    pub name_override: Option<String>,
    pub tracker_tiers: Vec<Vec<String>>,
    pub web_seeds: Vec<String>,
    pub comment: Option<String>,
    pub deterministic: bool,
    pub use_default_excludes: bool,
    pub exclude_globs: Vec<String>,
    pub hash_threads: Option<usize>,
    pub seed: bool,
    pub paused: bool,
    pub category: Option<String>,
    pub tags: Vec<String>,
}

/// Structured report emitted by `diskrete-ctl publish`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PublishCliReport {
    pub out_file: String,
    pub name: String,
    pub format: String,
    pub info_hash_v1: Option<String>,
    pub info_hash_v2: Option<String>,
    pub is_single_file: bool,
    pub is_private: bool,
    pub source: Option<String>,
    pub total_size: u64,
    pub piece_length: u32,
    pub piece_count: u64,
    pub file_count: usize,
    pub excluded_count: usize,
    pub skipped_symlinks: usize,
    pub trackers: Vec<String>,
    pub magnet_uri: Option<String>,
    pub warnings: Vec<String>,
    pub seeded_torrent_id: Option<u64>,
}

pub(super) fn parse_publish_subcmd(
    items: &[String],
    mut idx: usize,
) -> Result<CliCommand, AppError> {
    let mut source_path: Option<PathBuf> = None;
    let mut out_file: Option<PathBuf> = None;
    let mut force = false;
    let mut version = bt_metainfo::TorrentVersion::V1;
    let mut piece_length = None;
    let mut is_private = false;
    let mut source = None;
    let mut name_override = None;
    let mut tracker_tiers: Vec<Vec<String>> = Vec::new();
    let mut web_seeds: Vec<String> = Vec::new();
    let mut comment = None;
    let mut deterministic = false;
    let mut use_default_excludes = true;
    let mut exclude_globs: Vec<String> = Vec::new();
    let mut hash_threads = None;
    let mut seed = false;
    let mut paused = false;
    let mut category = None;
    let mut tags: Vec<String> = Vec::new();

    while idx < items.len() {
        let Some(cur) = items.get(idx) else {
            break;
        };
        match cur.as_str() {
            "-o" | "--out" => {
                idx = idx.saturating_add(1);
                out_file = Some(PathBuf::from(require_arg(items, idx, cur)?));
                idx = idx.saturating_add(1);
            }
            "--force" => {
                force = true;
                idx = idx.saturating_add(1);
            }
            "--format" => {
                idx = idx.saturating_add(1);
                let val = require_arg(items, idx, "--format")?;
                version = match val.trim().to_ascii_lowercase().as_str() {
                    "v1" => bt_metainfo::TorrentVersion::V1,
                    "v2" => bt_metainfo::TorrentVersion::V2,
                    "hybrid" => bt_metainfo::TorrentVersion::Hybrid,
                    _ => {
                        return Err(AppError::InvalidArgs(format!(
                            "invalid --format '{}': expected v1|v2|hybrid",
                            crate::daemon::argv_for_echo(val)
                        )));
                    }
                };
                idx = idx.saturating_add(1);
            }
            "--piece-size" => {
                idx = idx.saturating_add(1);
                let val = require_arg(items, idx, "--piece-size")?;
                let pl = bt_metainfo::parse_piece_size_str(val)
                    .map_err(|e| AppError::InvalidArgs(e.to_string()))?;
                piece_length = Some(pl);
                idx = idx.saturating_add(1);
            }
            "--private" => {
                is_private = true;
                idx = idx.saturating_add(1);
            }
            "--source" => {
                idx = idx.saturating_add(1);
                source = Some(require_arg(items, idx, "--source")?.to_owned());
                idx = idx.saturating_add(1);
            }
            "--name" => {
                idx = idx.saturating_add(1);
                name_override = Some(require_arg(items, idx, "--name")?.to_owned());
                idx = idx.saturating_add(1);
            }
            "-t" | "--tracker" => {
                idx = idx.saturating_add(1);
                let raw = require_arg(items, idx, cur)?;
                let urls: Vec<String> = raw
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
                if urls.is_empty() {
                    return Err(AppError::InvalidArgs(format!(
                        "{cur} requires a non-empty tracker URL"
                    )));
                }
                tracker_tiers.push(urls);
                idx = idx.saturating_add(1);
            }
            "--web-seed" => {
                idx = idx.saturating_add(1);
                web_seeds.push(require_arg(items, idx, "--web-seed")?.to_owned());
                idx = idx.saturating_add(1);
            }
            "--comment" => {
                idx = idx.saturating_add(1);
                comment = Some(require_arg(items, idx, "--comment")?.to_owned());
                idx = idx.saturating_add(1);
            }
            "--deterministic" => {
                deterministic = true;
                idx = idx.saturating_add(1);
            }
            "--exclude" => {
                idx = idx.saturating_add(1);
                exclude_globs.push(require_arg(items, idx, "--exclude")?.to_owned());
                idx = idx.saturating_add(1);
            }
            "--no-default-excludes" => {
                use_default_excludes = false;
                idx = idx.saturating_add(1);
            }
            "--threads" => {
                idx = idx.saturating_add(1);
                let val = require_arg(items, idx, "--threads")?;
                let parsed: usize = val.parse().map_err(|_| {
                    AppError::InvalidArgs(format!(
                        "invalid --threads value '{}'",
                        crate::daemon::argv_for_echo(val)
                    ))
                })?;
                if !(1..=16).contains(&parsed) {
                    return Err(AppError::InvalidArgs(
                        "--threads must be between 1 and 16".to_owned(),
                    ));
                }
                hash_threads = Some(parsed);
                idx = idx.saturating_add(1);
            }
            "--seed" => {
                seed = true;
                idx = idx.saturating_add(1);
            }
            "--paused" => {
                paused = true;
                idx = idx.saturating_add(1);
            }
            "--category" => {
                idx = idx.saturating_add(1);
                category = Some(require_arg(items, idx, "--category")?.to_owned());
                idx = idx.saturating_add(1);
            }
            "--tag" => {
                idx = idx.saturating_add(1);
                tags.push(require_arg(items, idx, "--tag")?.to_owned());
                idx = idx.saturating_add(1);
            }
            pos if !pos.starts_with('-') && source_path.is_none() => {
                source_path = Some(PathBuf::from(pos));
                idx = idx.saturating_add(1);
            }
            other => {
                return Err(AppError::InvalidArgs(format!(
                    "{} for publish",
                    crate::daemon::unknown_arg_error("unknown flag", other)
                )));
            }
        }
    }

    let source_path = source_path.ok_or_else(|| {
        AppError::InvalidArgs(
            "publish requires <source-path> (e.g. diskrete-ctl publish ./release -o out.torrent)"
                .to_owned(),
        )
    })?;
    Ok(CliCommand::Publish(Box::new(PublishCliArgs {
        source_path,
        out_file,
        force,
        version,
        piece_length,
        is_private,
        source,
        name_override,
        tracker_tiers,
        web_seeds,
        comment,
        deterministic,
        use_default_excludes,
        exclude_globs,
        hash_threads,
        seed,
        paused,
        category,
        tags,
    })))
}

/// Executes [`PublishCliArgs`] to create a deterministic `.torrent` file (offline unless `--seed`
/// is set, in which case it imports the torrent into the running daemon via `client`).
pub async fn execute_publish_cli(
    args: &PublishCliArgs,
    client: Option<&ControlClient>,
) -> Result<CliOutput, AppError> {
    if args.seed && client.is_none() {
        return Err(AppError::InvalidArgs(
            "publish --seed requires an active daemon ControlClient".to_owned(),
        ));
    }

    let opts = bt_metainfo::CreateTorrentOptions {
        version: args.version,
        piece_length: args.piece_length,
        is_private: args.is_private,
        source: args.source.clone(),
        name_override: args.name_override.clone(),
        tracker_tiers: args.tracker_tiers.clone(),
        web_seeds: args.web_seeds.clone(),
        comment: args.comment.clone(),
        created_by: if args.deterministic {
            None
        } else {
            Some(bt_metainfo::DEFAULT_CREATED_BY.to_owned())
        },
        creation_date: if args.deterministic {
            None
        } else {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .and_then(|d| i64::try_from(d.as_secs()).ok())
        },
        use_default_excludes: args.use_default_excludes,
        exclude_globs: args.exclude_globs.clone(),
        hash_threads: args.hash_threads,
        yield_between_pieces: true,
    };

    let src_path = args.source_path.clone();
    let created = tokio::task::spawn_blocking(move || {
        bt_metainfo::create_torrent_from_path(&src_path, &opts)
    })
    .await
    .map_err(|e| AppError::InvalidArgs(format!("publish worker task failed: {e}")))?
    .map_err(|e| AppError::InvalidArgs(format!("torrent creation failed: {e}")))?;

    let out_path = args
        .out_file
        .clone()
        .unwrap_or_else(|| PathBuf::from(format!("{}.torrent", created.metainfo.name)));
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| {
            AppError::InvalidArgs(format!(
                "failed creating output parent dir '{}': {e}",
                parent.display()
            ))
        })?;
    }

    if args.force {
        std::fs::write(&out_path, &created.torrent_bytes).map_err(|e| {
            AppError::InvalidArgs(format!("failed writing '{}': {e}", out_path.display()))
        })?;
    } else {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&out_path)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    AppError::InvalidArgs(format!(
                        "output file '{}' already exists (pass --force to overwrite)",
                        out_path.display()
                    ))
                } else {
                    AppError::InvalidArgs(format!("failed creating '{}': {e}", out_path.display()))
                }
            })?;
        file.write_all(&created.torrent_bytes).map_err(|e| {
            AppError::InvalidArgs(format!("failed writing '{}': {e}", out_path.display()))
        })?;
    }

    let mut seeded_torrent_id = None;
    if args.seed
        && let Some(ctl) = client
    {
        let abs_src = normalize_publish_seed_path(&args.source_path)?;
        let (seed_save_path, file_remaps) = if created.is_single_file {
            let parent = abs_src
                .parent()
                .and_then(|p| p.to_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AppError::InvalidArgs(
                        "single-file source has no valid parent directory for seeding".to_owned(),
                    )
                })?
                .to_owned();
            let mut remaps = std::collections::BTreeMap::new();
            if let Some(disk_name) = abs_src.file_name().and_then(|s| s.to_str())
                && let Some(first_meta_file) = created.metainfo.files.first()
                && disk_name != first_meta_file.rel_path()
            {
                remaps.insert(0, disk_name.to_owned());
            }
            (parent, remaps)
        } else {
            let dir_str = abs_src
                .to_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| AppError::InvalidArgs("non-UTF-8 source path".to_owned()))?
                .to_owned();
            (dir_str, std::collections::BTreeMap::new())
        };

        let num_pieces = u32::try_from(created.piece_count)
            .map_err(|_| AppError::InvalidArgs("torrent piece count exceeds u32".to_owned()))?;
        let byte_len = bt_state::CompactBitfield::expected_byte_len(num_pieces);
        let mut have_bytes = vec![0xFF_u8; byte_len];
        let rem = num_pieces % 8;
        if rem != 0
            && let Some(last) = have_bytes.last_mut()
        {
            *last = 0xFF_u8 << 8_u32.saturating_sub(rem);
        }
        let bf = bt_state::CompactBitfield::from_bytes(num_pieces, have_bytes)
            .map_err(|e| AppError::InvalidArgs(format!("invalid have_bitfield: {e}")))?;

        let import_req = ImportTorrentRequest {
            torrent_base64: STANDARD.encode(&created.torrent_bytes),
            save_path: seed_save_path,
            have_bitfield_base64: Some(STANDARD.encode(bf.into_bytes())),
            file_priorities: None,
            file_remaps,
            tracker_tiers_override: None,
            paused: args.paused,
            sequential: false,
            category: args.category.clone(),
            tags: args.tags.clone(),
            auto_tmm: None,
            uploaded_bytes: 0,
            downloaded_bytes: 0,
            lazy_verify_before_upload: true,
        };
        let import_resp = ctl.import_torrent(&import_req).await?;
        seeded_torrent_id = Some(import_resp.id);
    }

    let format_label = match created.metainfo.version {
        bt_metainfo::TorrentVersion::V1 => "v1",
        bt_metainfo::TorrentVersion::V2 => "v2",
        bt_metainfo::TorrentVersion::Hybrid => "hybrid",
    }
    .to_owned();
    let redacted_trackers: Vec<String> = created
        .metainfo
        .tracker_tiers
        .iter()
        .flatten()
        .map(|u| bt_metainfo::redact_tracker_url_passkey(u))
        .collect();
    let safe_magnet_uri = created
        .magnet_uri
        .as_deref()
        .map(strip_passkeyed_magnet_params);

    let report = PublishCliReport {
        out_file: out_path.display().to_string(),
        name: created.metainfo.name.clone(),
        format: format_label,
        info_hash_v1: created.metainfo.info_hashes.v1().map(|h| hex_encode(&h.0)),
        info_hash_v2: created.metainfo.info_hashes.v2().map(|h| hex_encode(&h.0)),
        is_single_file: created.is_single_file,
        is_private: created.metainfo.is_private,
        source: created.metainfo.source(),
        total_size: created.total_size,
        piece_length: created.piece_length,
        piece_count: created.piece_count,
        file_count: created.file_count,
        excluded_count: created.excluded_count,
        skipped_symlinks: created.skipped_symlinks,
        trackers: redacted_trackers,
        magnet_uri: safe_magnet_uri,
        warnings: created.warnings,
        seeded_torrent_id,
    };

    let mut lines = vec![format!(
        "out={} name={} format={} size={} piece_length={} pieces={} files={} excluded={} skipped_symlinks={}",
        report.out_file,
        report.name,
        report.format,
        report.total_size,
        report.piece_length,
        report.piece_count,
        report.file_count,
        report.excluded_count,
        report.skipped_symlinks
    )];
    if let Some(ref v1) = report.info_hash_v1 {
        lines.push(format!("info_hash_v1={v1}"));
    }
    if let Some(ref v2) = report.info_hash_v2 {
        lines.push(format!("info_hash_v2={v2}"));
    }
    if !report.trackers.is_empty() {
        lines.push(format!("trackers={}", report.trackers.join(",")));
    }
    if let Some(ref mag) = report.magnet_uri {
        lines.push(format!("magnet={mag}"));
    }
    if let Some(tid) = report.seeded_torrent_id {
        lines.push(format!("seeded_torrent_id={tid}"));
    }
    for warn in &report.warnings {
        lines.push(format!("warning={warn}"));
    }

    Ok(CliOutput {
        json: serde_json::to_value(&report).unwrap_or(serde_json::Value::Null),
        human_text: lines.join("\n"),
    })
}

fn strip_passkeyed_magnet_params(uri: &str) -> String {
    match bt_metainfo::parse_magnet_uri(uri) {
        Ok(parsed) => bt_metainfo::make_magnet_uri(&parsed),
        Err(_) => uri.to_owned(),
    }
}

#[cfg(any(windows, test))]
fn normalize_windows_verbatim_path_str(raw: &str) -> PathBuf {
    if let Some(prefix) = raw.get(..8)
        && prefix.eq_ignore_ascii_case(r"\\?\UNC\")
        && let Some(unc_tail) = raw.get(8..)
    {
        return PathBuf::from(format!(r"\\{unc_tail}"));
    }
    if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        return PathBuf::from(stripped);
    }
    PathBuf::from(raw)
}

fn normalize_publish_seed_path(raw: &std::path::Path) -> Result<PathBuf, AppError> {
    let canon = std::fs::canonicalize(raw).map_err(|e| {
        AppError::InvalidArgs(format!(
            "failed resolving source path '{}': {e}",
            raw.display()
        ))
    })?;
    #[cfg(windows)]
    {
        let s = canon.to_string_lossy();
        Ok(normalize_windows_verbatim_path_str(&s))
    }
    #[cfg(not(windows))]
    Ok(canon)
}

#[cfg(test)]
mod tests {
    use super::{normalize_windows_verbatim_path_str, strip_passkeyed_magnet_params};

    #[test]
    fn windows_verbatim_unc_prefix_normalizes_without_corruption() {
        assert_eq!(
            normalize_windows_verbatim_path_str(r"\\?\UNC\fileserver\share\dir\file.bin"),
            std::path::PathBuf::from(r"\\fileserver\share\dir\file.bin")
        );
        assert_eq!(
            normalize_windows_verbatim_path_str(r"\\?\unc\fileserver\share\dir"),
            std::path::PathBuf::from(r"\\fileserver\share\dir")
        );
        assert_eq!(
            normalize_windows_verbatim_path_str(r"\\?\C:\Users\demo\file.bin"),
            std::path::PathBuf::from(r"C:\Users\demo\file.bin")
        );
    }

    #[test]
    fn publish_magnet_helper_strips_passkeyed_tr_and_ws() {
        let dirty = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&tr=https%3A%2F%2Fpriv.example%2Fannounce%3Fpasskey%3Dsupersecret123&tr=https%3A%2F%2Fpub.example%2Fannounce&ws=https%3A%2F%2Fcdn.example%2Ffile.bin%3Ftoken%3Dleak999&ws=https%3A%2F%2Fmirror.example%2Ffile.bin";
        let cleaned = strip_passkeyed_magnet_params(dirty);
        assert!(!cleaned.contains("supersecret123"), "cleaned={cleaned}");
        assert!(!cleaned.contains("leak999"), "cleaned={cleaned}");
        assert!(cleaned.contains("pub.example"), "cleaned={cleaned}");
        assert!(cleaned.contains("mirror.example"), "cleaned={cleaned}");
    }
}
