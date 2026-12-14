//! Pure-Rust read-only importer and dry-run planner for qBittorrent and Transmission state.
//!
//! Parses `.torrent`, `.fastresume`, `.resume`, and `categories.json` exclusively in Rust without
//! shelling out or reading client secret/configuration databases (`qBittorrent.ini`,
//! `settings.json`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bt_bencode::{BencodeRef, DecodeLimits, DecodeMode, decode};
use bt_metainfo::TorrentMetainfo;
use bt_state::{CompactBitfield, sanitize_resume_remap_path, sanitize_resume_save_path};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::automation::{MAX_TAGS_PER_TORRENT, sanitize_category_name, sanitize_tag};
use crate::parser_worker::{InProcessParser, ParserBackend};

/// Maximum number of resume entries scanned per migration request.
pub const MAX_IMPORT_ENTRIES: usize = 25_000;
/// Maximum byte size accepted for a single client `.fastresume` / `.resume` file (`8 MiB`).
pub const MAX_FASTRESUME_BYTES: usize = 8 * 1024 * 1024;
/// Maximum byte size accepted for a single `.torrent` file during migration (`32 MiB`).
pub const MAX_TORRENT_FILE_BYTES: usize = 32 * 1024 * 1024;
/// Maximum byte size accepted for qBittorrent `categories.json` (`2 MiB`).
pub const MAX_CATEGORIES_JSON_BYTES: usize = 2 * 1024 * 1024;
/// Maximum number of preview items kept in a summary if capped (matches `MAX_IMPORT_ENTRIES`).
const MAX_WARNINGS_PER_ITEM: usize = 8;

/// Errors returned while validating or scanning a third-party client directory.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum MigrationError {
    #[error("invalid migration source directory: {0}")]
    InvalidSourceDir(String),
    #[error("unsupported or unrecognized client state layout: {0}")]
    UnsupportedSourceLayout(String),
    #[error("migration I/O error: {0}")]
    Io(String),
    #[error("invalid client resume payload: {0}")]
    InvalidResume(String),
}

/// Source BitTorrent client format to inspect during migration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationSourceKind {
    #[default]
    Auto,
    #[serde(rename = "qbittorrent")]
    QBittorrent,
    Transmission,
}

/// Deterministic path prefix rewrite rule for container/NAS/OS moves.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathRemapRule {
    pub from_prefix: String,
    pub to_prefix: String,
}

/// Options controlling read-only client scanning and import plan generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MigrationScanOptions {
    pub source_kind: MigrationSourceKind,
    pub path_remaps: Vec<PathRemapRule>,
    pub trust_fastresume_bitfield: bool,
    pub lazy_verify_before_upload: bool,
    pub force_paused: bool,
    pub skip_missing_paths: bool,
}

impl Default for MigrationScanOptions {
    fn default() -> Self {
        Self {
            source_kind: MigrationSourceKind::Auto,
            path_remaps: Vec::new(),
            trust_fastresume_bitfield: true,
            lazy_verify_before_upload: true,
            force_paused: false,
            skip_missing_paths: false,
        }
    }
}

/// Planned action classification for a single scanned torrent entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationItemAction {
    ImportReady,
    ImportMissingPath,
    AlreadyExists,
    SkippedError,
}

/// Redacted per-torrent preview item emitted by dry-run scanning.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationPreviewItem {
    pub index: usize,
    pub source_kind: MigrationSourceKind,
    pub info_hash_hex: String,
    pub name: String,
    pub is_private: bool,
    pub total_size: u64,
    pub piece_count: u32,
    pub have_pieces: u32,
    pub original_save_path: String,
    pub remapped_save_path: String,
    pub save_path_exists: bool,
    pub payload_present: bool,
    pub paused: bool,
    pub sequential: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
    pub file_remap_count: usize,
    pub action: MigrationItemAction,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Discovered client category mapped onto its remapped destination path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationCategoryPreview {
    pub name: String,
    pub original_save_path: String,
    pub remapped_save_path: String,
}

/// Complete dry-run summary safe to expose to the UI and CLI without credentials or passkeys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationPlanSummary {
    pub detected_kind: MigrationSourceKind,
    pub source_dir: String,
    pub total_found: usize,
    pub ready_count: usize,
    pub missing_path_count: usize,
    pub already_exists_count: usize,
    pub error_count: usize,
    pub private_count: usize,
    pub unique_save_roots: Vec<String>,
    pub categories: Vec<MigrationCategoryPreview>,
    pub items: Vec<MigrationPreviewItem>,
    pub truncated: bool,
}

/// Aggregate execution result returned after applying a migration plan via CLI or Desktop UI.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationExecutionReport {
    pub detected_kind: Option<MigrationSourceKind>,
    pub total_scanned: usize,
    pub imported_count: usize,
    pub paused_missing_count: usize,
    pub skipped_duplicates: usize,
    pub skipped_errors: usize,
    pub categories_merged: usize,
    pub approved_roots_added: usize,
    pub total_lazy_verify_pieces: u64,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub errors: Vec<String>,
}

/// Full prepared import entry holding payloads needed by `POST /api/v1/torrents/import`.
#[derive(Clone, Debug)]
pub struct PreparedMigrationEntry {
    pub preview: MigrationPreviewItem,
    pub raw_torrent_bytes: Option<Vec<u8>>,
    pub have_bitfield: Option<Vec<u8>>,
    pub file_priorities: Option<Vec<u8>>,
    pub file_remaps: BTreeMap<u32, String>,
    pub tracker_tiers_override: Option<Vec<Vec<String>>>,
}

/// Complete migration plan pairing redacted preview data with import payloads.
#[derive(Clone, Debug)]
pub struct PreparedMigrationPlan {
    pub summary: MigrationPlanSummary,
    pub entries: Vec<PreparedMigrationEntry>,
}

/// Parsed fields extracted from a single client fastresume/resume file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedClientResume {
    pub save_path: String,
    pub have_bitfield: Vec<u8>,
    pub have_pieces: u32,
    pub paused: bool,
    pub sequential: bool,
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
    pub category: Option<String>,
    pub tags: Vec<String>,
    pub file_priorities: Option<Vec<u8>>,
    pub file_remaps: BTreeMap<u32, String>,
    pub tracker_tiers_override: Option<Vec<Vec<String>>>,
    pub warnings: Vec<String>,
}

/// Resolved read-only source layout inside a selected client directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectedSource {
    pub kind: MigrationSourceKind,
    pub resume_dir: PathBuf,
    pub torrents_dir: PathBuf,
    pub categories_file: Option<PathBuf>,
}

/// Returns candidate OS-specific default data folders for pre-seeding a desktop folder picker.
#[must_use]
pub fn default_client_source_dirs(kind: MigrationSourceKind) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let want_qbt = matches!(
        kind,
        MigrationSourceKind::Auto | MigrationSourceKind::QBittorrent
    );
    let want_tr = matches!(
        kind,
        MigrationSourceKind::Auto | MigrationSourceKind::Transmission
    );

    #[cfg(windows)]
    {
        if want_qbt {
            if let Some(local) = std::env::var_os("LOCALAPPDATA")
                && !local.is_empty()
            {
                let base = PathBuf::from(local).join("qBittorrent");
                out.push(base.join("BT_backup"));
                out.push(base);
            }
            if let Some(roaming) = std::env::var_os("APPDATA")
                && !roaming.is_empty()
            {
                let base = PathBuf::from(roaming).join("qBittorrent");
                out.push(base.join("BT_backup"));
                out.push(base);
            }
        }
        if want_tr {
            if let Some(local) = std::env::var_os("LOCALAPPDATA")
                && !local.is_empty()
            {
                out.push(PathBuf::from(local).join("transmission"));
            }
            if let Some(roaming) = std::env::var_os("APPDATA")
                && !roaming.is_empty()
            {
                out.push(PathBuf::from(roaming).join("transmission"));
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            let app_sup = PathBuf::from(home)
                .join("Library")
                .join("Application Support");
            if want_qbt {
                let base = app_sup.join("qBittorrent");
                out.push(base.join("BT_backup"));
                out.push(base);
            }
            if want_tr {
                out.push(app_sup.join("Transmission"));
            }
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let data_home = std::env::var_os("XDG_DATA_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(|h| PathBuf::from(h).join(".local").join("share"))
            });
        let config_home = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(|h| PathBuf::from(h).join(".config"))
            });

        if want_qbt && let Some(ref data) = data_home {
            let base = data.join("qBittorrent");
            out.push(base.join("BT_backup"));
            out.push(base);
        }
        if want_tr {
            if let Some(ref cfg) = config_home {
                out.push(cfg.join("transmission"));
                out.push(cfg.join("transmission-daemon"));
            }
            if let Some(ref data) = data_home {
                out.push(data.join("transmission"));
            }
        }
    }

    out
}

/// Applies the longest matching path-prefix rewrite rule on segment boundaries.
///
/// Matches across `/` and `\` separators without partial segment matches (so `/data` remaps
/// `/data` and `/data/movies`, never `/data2/movies`). Preserves the destination rule's separator
/// style on the appended remainder.
#[must_use]
pub fn apply_path_remaps(raw_path: &str, rules: &[PathRemapRule]) -> String {
    let trimmed_raw = raw_path.trim();
    if trimmed_raw.is_empty() || rules.is_empty() {
        return trimmed_raw.to_owned();
    }

    let raw_norm = normalize_sep(trimmed_raw);
    let raw_trim = strip_trailing_nonroot_sep(&raw_norm);
    let mut best: Option<(usize, &PathRemapRule, &str)> = None;

    for rule in rules {
        let from_raw = rule.from_prefix.trim();
        let to_raw = rule.to_prefix.trim();
        if from_raw.is_empty() || to_raw.is_empty() {
            continue;
        }
        let from_norm = normalize_sep(from_raw);
        let from_clean = strip_trailing_nonroot_sep(&from_norm);
        if from_clean.is_empty() {
            continue;
        }
        let case_insensitive =
            looks_like_windows_path(&from_clean) || looks_like_windows_path(&raw_trim);
        if let Some(suffix) = match_prefix_boundary(&raw_trim, &from_clean, case_insensitive) {
            let score = from_clean.len();
            if best.is_none_or(|(best_score, _, _)| score > best_score) {
                best = Some((score, rule, suffix));
            }
        }
    }

    let Some((_, winner, suffix)) = best else {
        return trimmed_raw.to_owned();
    };

    let dest_sep = if winner.to_prefix.contains('\\') && !winner.to_prefix.contains('/') {
        '\\'
    } else {
        '/'
    };
    let mut base = winner.to_prefix.trim().to_owned();
    let trimmed_suffix = suffix.trim_start_matches('/');
    if trimmed_suffix.is_empty() {
        return base;
    }

    let converted_suffix = if dest_sep == '\\' {
        trimmed_suffix.replace('/', "\\")
    } else {
        trimmed_suffix.replace('\\', "/")
    };
    if !base.ends_with('/') && !base.ends_with('\\') {
        base.push(dest_sep);
    }
    base.push_str(&converted_suffix);
    base
}

fn normalize_sep(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_slash = false;
    let unc_prefix = s.starts_with("\\\\") || s.starts_with("//");
    for (idx, ch) in s.chars().enumerate() {
        let mapped = if ch == '\\' { '/' } else { ch };
        if mapped == '/' {
            if idx < 2 && unc_prefix {
                out.push('/');
                continue;
            }
            if !prev_slash {
                out.push('/');
                prev_slash = true;
            }
        } else {
            prev_slash = false;
            out.push(mapped);
        }
    }
    out
}

fn strip_trailing_nonroot_sep(s: &str) -> String {
    if s == "/" || s == "//" {
        return s.to_owned();
    }
    let bytes = s.as_bytes();
    if bytes.len() == 3 && bytes.get(1) == Some(&b':') && bytes.get(2) == Some(&b'/') {
        return s.to_owned();
    }
    s.trim_end_matches('/').to_owned()
}

fn looks_like_windows_path(s: &str) -> bool {
    let bytes = s.as_bytes();
    (bytes.len() >= 2
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':'))
        || s.starts_with("\\\\")
        || s.starts_with("//")
}

fn match_prefix_boundary<'a>(path: &'a str, prefix: &str, ci: bool) -> Option<&'a str> {
    if prefix == "/" {
        return path.strip_prefix('/');
    }
    if path.len() < prefix.len() || !path.is_char_boundary(prefix.len()) {
        return None;
    }
    let (head, tail) = path.split_at(prefix.len());
    let matched = if ci {
        head.eq_ignore_ascii_case(prefix)
    } else {
        head == prefix
    };
    if !matched {
        return None;
    }
    if tail.is_empty() || prefix.ends_with('/') {
        return Some(tail);
    }
    tail.strip_prefix('/')
}

/// Validates `source_dir` (rejecting symlinks) and detects qBittorrent or Transmission layout.
pub fn detect_migration_source(
    source_dir: &Path,
    requested: MigrationSourceKind,
) -> Result<DetectedSource, MigrationError> {
    let meta = std::fs::symlink_metadata(source_dir).map_err(|e| {
        MigrationError::InvalidSourceDir(format!(
            "cannot inspect source directory '{}': {e}",
            source_dir.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(MigrationError::InvalidSourceDir(format!(
            "source directory '{}' cannot be a symlink",
            source_dir.display()
        )));
    }
    if !meta.is_dir() {
        return Err(MigrationError::InvalidSourceDir(format!(
            "source path '{}' is not a directory",
            source_dir.display()
        )));
    }

    let check_qbt = || -> Result<Option<DetectedSource>, MigrationError> {
        let bt_backup = source_dir.join("BT_backup");
        let categories_parent = source_dir.join("categories.json");
        if is_real_dir(&bt_backup) {
            let categories_file =
                is_real_regular_file(&categories_parent).then_some(categories_parent);
            return Ok(Some(DetectedSource {
                kind: MigrationSourceKind::QBittorrent,
                resume_dir: bt_backup.clone(),
                torrents_dir: bt_backup,
                categories_file,
            }));
        }
        if dir_has_extension(source_dir, "fastresume")? {
            let categories_file =
                is_real_regular_file(&categories_parent).then_some(categories_parent);
            return Ok(Some(DetectedSource {
                kind: MigrationSourceKind::QBittorrent,
                resume_dir: source_dir.to_path_buf(),
                torrents_dir: source_dir.to_path_buf(),
                categories_file,
            }));
        }
        Ok(None)
    };

    let check_tr = || -> Option<DetectedSource> {
        let resume = source_dir.join("resume");
        let torrents = source_dir.join("torrents");
        if is_real_dir(&resume) && is_real_dir(&torrents) {
            Some(DetectedSource {
                kind: MigrationSourceKind::Transmission,
                resume_dir: resume,
                torrents_dir: torrents,
                categories_file: None,
            })
        } else {
            None
        }
    };

    match requested {
        MigrationSourceKind::QBittorrent => check_qbt()?.ok_or_else(|| {
            MigrationError::UnsupportedSourceLayout(format!(
                "no qBittorrent BT_backup directory or *.fastresume files found under '{}'",
                source_dir.display()
            ))
        }),
        MigrationSourceKind::Transmission => check_tr().ok_or_else(|| {
            MigrationError::UnsupportedSourceLayout(format!(
                "expected Transmission 'resume' and 'torrents' subdirectories under '{}'",
                source_dir.display()
            ))
        }),
        MigrationSourceKind::Auto => {
            if let Some(qbt) = check_qbt()? {
                return Ok(qbt);
            }
            if let Some(tr) = check_tr() {
                return Ok(tr);
            }
            Err(MigrationError::UnsupportedSourceLayout(format!(
                "could not detect qBittorrent (BT_backup/*.fastresume) or Transmission (resume/ + torrents/) under '{}'",
                source_dir.display()
            )))
        }
    }
}

fn is_real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_dir())
        .unwrap_or(false)
}

fn is_real_regular_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false)
}

fn dir_has_extension(dir: &Path, ext: &str) -> Result<bool, MigrationError> {
    let entries = std::fs::read_dir(dir).map_err(|e| {
        MigrationError::Io(format!("failed reading directory '{}': {e}", dir.display()))
    })?;
    for entry in entries.take(2_048) {
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        if is_real_regular_file(&path)
            && path
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case(ext))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn read_bounded_regular_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, MigrationError> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| MigrationError::Io(format!("cannot stat '{}': {e}", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(MigrationError::InvalidSourceDir(format!(
            "refusing symlinked file '{}'",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(MigrationError::Io(format!(
            "'{}' is not a regular file",
            path.display()
        )));
    }
    let len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
    if len > max_bytes {
        return Err(MigrationError::InvalidResume(format!(
            "file '{}' ({len} bytes) exceeds limit {max_bytes}",
            path.display()
        )));
    }
    let file = File::open(path)
        .map_err(|e| MigrationError::Io(format!("failed opening '{}': {e}", path.display())))?;
    let mut buf = Vec::with_capacity(len.min(64 * 1024));
    let mut limited = file.take(
        u64::try_from(max_bytes)
            .unwrap_or(u64::MAX)
            .saturating_add(1),
    );
    limited
        .read_to_end(&mut buf)
        .map_err(|e| MigrationError::Io(format!("failed reading '{}': {e}", path.display())))?;
    if buf.len() > max_bytes {
        return Err(MigrationError::InvalidResume(format!(
            "file '{}' exceeded byte cap {max_bytes}",
            path.display()
        )));
    }
    Ok(buf)
}

/// Parses a qBittorrent / libtorrent `.fastresume` bencode payload matched against `metainfo`.
pub fn parse_qbittorrent_fastresume(
    bytes: &[u8],
    metainfo: &TorrentMetainfo,
) -> Result<ParsedClientResume, MigrationError> {
    if bytes.len() > MAX_FASTRESUME_BYTES {
        return Err(MigrationError::InvalidResume(format!(
            "fastresume payload exceeds {MAX_FASTRESUME_BYTES} bytes"
        )));
    }
    let doc = decode(bytes, DecodeMode::LenientV1, DecodeLimits::default())
        .map_err(|e| MigrationError::InvalidResume(format!("bencode decode error: {e}")))?;
    let root = doc.root().as_dict().ok_or_else(|| {
        MigrationError::InvalidResume("fastresume root is not a dictionary".to_owned())
    })?;

    let mut warnings = Vec::new();

    if let Some(ih1) = root.get_bytes(b"info-hash") {
        let matches = ih1.len() == 20
            && (metainfo
                .info_hashes
                .v1()
                .is_some_and(|v| v.0.as_slice() == ih1)
                || metainfo
                    .info_hashes
                    .v2()
                    .is_some_and(|v2| v2.truncated_v1().0.as_slice() == ih1));
        if !matches {
            return Err(MigrationError::InvalidResume(
                "fastresume 'info-hash' does not match companion .torrent".to_owned(),
            ));
        }
    }
    if let Some(ih2) = root.get_bytes(b"info-hash2") {
        let matches = ih2.len() == 32
            && metainfo
                .info_hashes
                .v2()
                .is_some_and(|v2| v2.0.as_slice() == ih2);
        if !matches {
            return Err(MigrationError::InvalidResume(
                "fastresume 'info-hash2' does not match companion .torrent".to_owned(),
            ));
        }
    }

    let save_path = root
        .get_utf8(b"qBt-savePath")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            root.get_utf8(b"save_path")
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| {
            MigrationError::InvalidResume(
                "fastresume missing qBt-savePath and save_path".to_owned(),
            )
        })?
        .to_owned();

    let num_pieces_u32 = u32::try_from(metainfo.piece_count())
        .map_err(|_| MigrationError::InvalidResume("torrent piece count exceeds u32".to_owned()))?;
    let num_pieces_usize = usize::try_from(num_pieces_u32).unwrap_or(0);

    let mut bf = CompactBitfield::new(num_pieces_u32);
    if root.get_int(b"seed_mode") == Some(1) {
        for p in 0..num_pieces_u32 {
            let _ = bf.set(p, true);
        }
    } else if let Some(piece_bytes) = root.get_bytes(b"pieces") {
        if piece_bytes.len() != num_pieces_usize {
            push_warning(
                &mut warnings,
                format!(
                    "fastresume pieces length ({}) differed from torrent pieces ({num_pieces_usize})",
                    piece_bytes.len()
                ),
            );
        }
        for (idx, &flag) in piece_bytes.iter().take(num_pieces_usize).enumerate() {
            if flag != 0
                && let Ok(p) = u32::try_from(idx)
            {
                let _ = bf.set(p, true);
            }
        }
    }

    let paused = root.get_int(b"paused") == Some(1) || root.get_int(b"qBt-paused") == Some(1);
    let sequential = root.get_int(b"sequential_download") == Some(1);
    let uploaded_bytes = root
        .get_int(b"total_uploaded")
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0);
    let downloaded_bytes = root
        .get_int(b"total_downloaded")
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0);

    let category = match root.get_utf8(b"qBt-category").map(str::trim) {
        Some(raw) if !raw.is_empty() => match sanitize_category_name(raw) {
            Ok(clean) => Some(clean),
            Err(err) => {
                push_warning(&mut warnings, format!("skipped unsafe category: {err}"));
                None
            }
        },
        _ => None,
    };

    let mut tags = BTreeSet::new();
    if let Some(tag_ref) = root.get(b"qBt-tags") {
        collect_qbt_tags(tag_ref, &mut tags, &mut warnings);
    }

    let file_priorities = root.get_list(b"file_priority").map(|list| {
        list.iter()
            .take(metainfo.files.len())
            .map(|entry| {
                let raw = entry.as_int().unwrap_or(4);
                u8::try_from(raw.clamp(0, 7)).unwrap_or(4)
            })
            .collect::<Vec<u8>>()
    });

    let mut file_remaps = BTreeMap::new();
    if let Some(mapped) = root.get_list(b"mapped_files") {
        extract_file_remaps(
            mapped.iter().map(|r| r.as_str()),
            metainfo,
            &mut file_remaps,
            &mut warnings,
        );
    }

    let tracker_tiers_override = root
        .get_list(b"trackers")
        .map(extract_valid_tracker_tiers)
        .filter(|tiers| !tiers.is_empty() && *tiers != metainfo.tracker_tiers);

    let have_pieces = bf.count_ones();
    Ok(ParsedClientResume {
        save_path,
        have_bitfield: bf.into_bytes(),
        have_pieces,
        paused,
        sequential,
        uploaded_bytes,
        downloaded_bytes,
        category,
        tags: tags.into_iter().collect(),
        file_priorities,
        file_remaps,
        tracker_tiers_override,
        warnings,
    })
}

/// Parses a Transmission `.resume` bencode payload matched against `metainfo`.
pub fn parse_transmission_resume(
    bytes: &[u8],
    metainfo: &TorrentMetainfo,
) -> Result<ParsedClientResume, MigrationError> {
    if bytes.len() > MAX_FASTRESUME_BYTES {
        return Err(MigrationError::InvalidResume(format!(
            "transmission resume payload exceeds {MAX_FASTRESUME_BYTES} bytes"
        )));
    }
    let doc = decode(bytes, DecodeMode::LenientV1, DecodeLimits::default())
        .map_err(|e| MigrationError::InvalidResume(format!("bencode decode error: {e}")))?;
    let root = doc.root().as_dict().ok_or_else(|| {
        MigrationError::InvalidResume("transmission resume root is not a dictionary".to_owned())
    })?;

    let mut warnings = Vec::new();
    let save_path = root
        .get_utf8(b"destination")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            MigrationError::InvalidResume("transmission resume missing 'destination'".to_owned())
        })?
        .to_owned();

    let num_pieces_u32 = u32::try_from(metainfo.piece_count())
        .map_err(|_| MigrationError::InvalidResume("torrent piece count exceeds u32".to_owned()))?;
    let expected_bf_len = CompactBitfield::expected_byte_len(num_pieces_u32);

    let mut bf = CompactBitfield::new(num_pieces_u32);
    let have_ref = root
        .get_dict(b"progress")
        .and_then(|prog| prog.get(b"have").or_else(|| prog.get(b"blocks")));

    if let Some(have) = have_ref {
        if let Some(raw_bytes) = have.as_bytes() {
            if raw_bytes == b"all" {
                for p in 0..num_pieces_u32 {
                    let _ = bf.set(p, true);
                }
            } else if raw_bytes == b"none" {
                // Already empty.
            } else if raw_bytes.len() == expected_bf_len {
                let mut masked = raw_bytes.to_vec();
                mask_trailing_spare_bits(num_pieces_u32, &mut masked);
                if let Ok(parsed) = CompactBitfield::from_bytes(num_pieces_u32, masked) {
                    bf = parsed;
                }
            } else {
                push_warning(
                    &mut warnings,
                    format!(
                        "transmission progress.have byte length ({}) differed from expected ({expected_bf_len}); importing with 0 trusted pieces",
                        raw_bytes.len()
                    ),
                );
            }
        }
    } else {
        push_warning(
            &mut warnings,
            "transmission resume missing 'progress.have'; importing with 0 trusted pieces"
                .to_owned(),
        );
    }

    let paused = root.get_int(b"paused") == Some(1);
    let sequential = root.get_int(b"sequential_download") == Some(1)
        || root.get_int(b"sequentialDownload") == Some(1);
    let uploaded_bytes = root
        .get_int(b"uploaded")
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0);
    let downloaded_bytes = root
        .get_int(b"downloaded")
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0);

    let mut tags = BTreeSet::new();
    if let Some(labels) = root.get_list(b"labels") {
        for item in labels.iter() {
            if let Some(raw_tag) = item.as_str() {
                insert_clean_tag(raw_tag, &mut tags, &mut warnings);
            }
        }
    }

    let dnd_list: Vec<i64> = root
        .get_list(b"dnd")
        .map(|l| l.iter().map(|v| v.as_int().unwrap_or(0)).collect())
        .unwrap_or_default();
    let prio_list: Vec<i64> = root
        .get_list(b"priority")
        .map(|l| l.iter().map(|v| v.as_int().unwrap_or(0)).collect())
        .unwrap_or_default();

    let file_priorities = if !dnd_list.is_empty() || !prio_list.is_empty() {
        let mut out = Vec::with_capacity(metainfo.files.len());
        for idx in 0..metainfo.files.len() {
            let dnd = dnd_list.get(idx).copied().unwrap_or(0);
            let mapped = if dnd != 0 {
                0_u8
            } else {
                match prio_list.get(idx).copied().unwrap_or(0) {
                    v if v < 0 => 1_u8,
                    v if v > 0 => 7_u8,
                    _ => 4_u8,
                }
            };
            out.push(mapped);
        }
        Some(out)
    } else {
        None
    };

    let mut file_remaps = BTreeMap::new();
    if let Some(files_list) = root.get_list(b"files") {
        extract_file_remaps(
            files_list.iter().map(|r| r.as_str()),
            metainfo,
            &mut file_remaps,
            &mut warnings,
        );
    }

    let have_pieces = bf.count_ones();
    Ok(ParsedClientResume {
        save_path,
        have_bitfield: bf.into_bytes(),
        have_pieces,
        paused,
        sequential,
        uploaded_bytes,
        downloaded_bytes,
        category: None,
        tags: tags.into_iter().collect(),
        file_priorities,
        file_remaps,
        tracker_tiers_override: None,
        warnings,
    })
}

fn mask_trailing_spare_bits(piece_count: u32, bytes: &mut [u8]) {
    let rem = piece_count % 8;
    if rem != 0
        && let Some(last) = bytes.last_mut()
    {
        let shift = 8_u32.saturating_sub(rem);
        let spare_mask = (1_u8 << shift).saturating_sub(1);
        *last &= !spare_mask;
    }
}

fn collect_qbt_tags(
    tag_ref: BencodeRef<'_, '_>,
    tags: &mut BTreeSet<String>,
    warnings: &mut Vec<String>,
) {
    if let Some(list) = tag_ref.as_list() {
        for item in list.iter() {
            if let Some(raw) = item.as_str() {
                insert_clean_tag(raw, tags, warnings);
            }
        }
    } else if let Some(csv) = tag_ref.as_str() {
        for raw in csv.split(',') {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                insert_clean_tag(trimmed, tags, warnings);
            }
        }
    }
}

fn insert_clean_tag(raw: &str, tags: &mut BTreeSet<String>, warnings: &mut Vec<String>) {
    if tags.len() >= MAX_TAGS_PER_TORRENT {
        return;
    }
    match sanitize_tag(raw) {
        Ok(clean) => {
            tags.insert(clean);
        }
        Err(err) => push_warning(warnings, format!("skipped unsafe tag: {err}")),
    }
}

fn extract_file_remaps<'a, I>(
    iter: I,
    metainfo: &TorrentMetainfo,
    out: &mut BTreeMap<u32, String>,
    warnings: &mut Vec<String>,
) where
    I: Iterator<Item = Option<&'a str>>,
{
    for (idx, maybe_raw) in iter.take(metainfo.files.len()).enumerate() {
        let Some(raw) = maybe_raw else {
            continue;
        };
        let Some(file_entry) = metainfo.files.get(idx) else {
            continue;
        };
        if file_entry.is_pad || file_entry.is_symlink() {
            continue;
        }
        let normalized = raw.trim().replace('\\', "/");
        if normalized.is_empty() {
            continue;
        }
        match sanitize_resume_remap_path(&normalized) {
            Ok(clean) => {
                if clean != file_entry.rel_path()
                    && let Ok(idx_u32) = u32::try_from(idx)
                {
                    out.insert(idx_u32, clean);
                }
            }
            Err(err) => {
                push_warning(
                    warnings,
                    format!("dropped unsafe file remap at index {idx}: {err}"),
                );
            }
        }
    }
}

fn extract_valid_tracker_tiers(tiers: bt_bencode::BencodeList<'_, '_>) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    for tier_ref in tiers.iter().take(64) {
        let Some(tier_list) = tier_ref.as_list() else {
            continue;
        };
        let mut urls = Vec::new();
        for url_ref in tier_list.iter().take(64) {
            if let Some(url) = url_ref.as_str().map(str::trim)
                && (url.starts_with("http://")
                    || url.starts_with("https://")
                    || url.starts_with("udp://"))
            {
                urls.push(url.to_owned());
            }
        }
        if !urls.is_empty() {
            out.push(urls);
        }
    }
    out
}

fn push_warning(warnings: &mut Vec<String>, msg: String) {
    if warnings.len() < MAX_WARNINGS_PER_ITEM {
        warnings.push(msg);
    }
}

fn load_qbittorrent_categories(
    path: &Path,
    remaps: &[PathRemapRule],
) -> Vec<MigrationCategoryPreview> {
    let Ok(bytes) = read_bounded_regular_file(path, MAX_CATEGORIES_JSON_BYTES) else {
        return Vec::new();
    };
    let Ok(serde_json::Value::Object(map)) = serde_json::from_slice(&bytes) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (raw_name, val) in map {
        let Ok(clean_name) = sanitize_category_name(&raw_name) else {
            continue;
        };
        let raw_save = match val {
            serde_json::Value::Object(ref obj) => obj
                .get("save_path")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or(""),
            serde_json::Value::String(ref s) => s.trim(),
            _ => "",
        };
        if raw_save.is_empty() {
            continue;
        }
        let remapped = apply_path_remaps(raw_save, remaps);
        let Ok(clean_remapped) = sanitize_resume_save_path(&remapped) else {
            continue;
        };
        out.push(MigrationCategoryPreview {
            name: clean_name,
            original_save_path: raw_save.to_owned(),
            remapped_save_path: clean_remapped,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Scans `source_dir` in strict read-only mode and builds a dry-run + execution migration plan.
pub fn scan_client_directory(
    source_dir: &Path,
    existing_hashes: &HashSet<String>,
    opts: &MigrationScanOptions,
) -> Result<PreparedMigrationPlan, MigrationError> {
    scan_client_directory_with_parser(source_dir, existing_hashes, opts, &InProcessParser, false)
}

/// Async variant of [`scan_client_directory`] that offloads blocking directory enumeration,
/// `canonicalize()`, and file I/O onto `tokio::task::spawn_blocking`, parses `.torrent` metadata
/// through `parser`, and omits buffering raw `.torrent` payloads when `preview_only` is `true`.
pub async fn scan_client_directory_async(
    source_dir: PathBuf,
    existing_hashes: HashSet<String>,
    opts: MigrationScanOptions,
    parser: Arc<dyn ParserBackend>,
    preview_only: bool,
) -> Result<PreparedMigrationPlan, MigrationError> {
    tokio::task::spawn_blocking(move || {
        scan_client_directory_with_parser(
            &source_dir,
            &existing_hashes,
            &opts,
            parser.as_ref(),
            preview_only,
        )
    })
    .await
    .map_err(|e| MigrationError::Io(format!("migration scan task panicked: {e}")))?
}

/// Preview-only async scan returning only [`MigrationPlanSummary`] without buffering up to 25,000
/// `.torrent` byte buffers in RAM (`M2`).
pub async fn preview_client_directory(
    source_dir: PathBuf,
    existing_hashes: HashSet<String>,
    opts: MigrationScanOptions,
    parser: Arc<dyn ParserBackend>,
) -> Result<MigrationPlanSummary, MigrationError> {
    let plan = scan_client_directory_async(source_dir, existing_hashes, opts, parser, true).await?;
    Ok(plan.summary)
}

/// Scans `source_dir` in strict read-only mode using `parser`, optionally omitting
/// `raw_torrent_bytes` in preview-only mode (and always omitting them for skipped/duplicate items).
pub fn scan_client_directory_with_parser(
    source_dir: &Path,
    existing_hashes: &HashSet<String>,
    opts: &MigrationScanOptions,
    parser: &dyn ParserBackend,
    preview_only: bool,
) -> Result<PreparedMigrationPlan, MigrationError> {
    let detected = detect_migration_source(source_dir, opts.source_kind)?;
    let normalized_existing: HashSet<String> = existing_hashes
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();

    let mut categories = match detected.categories_file.as_ref() {
        Some(cat_path) if detected.kind == MigrationSourceKind::QBittorrent => {
            load_qbittorrent_categories(cat_path, &opts.path_remaps)
        }
        _ => Vec::new(),
    };
    let mut seen_cat_names: BTreeSet<String> = categories.iter().map(|c| c.name.clone()).collect();

    let resume_ext = match detected.kind {
        MigrationSourceKind::QBittorrent => "fastresume",
        MigrationSourceKind::Transmission => "resume",
        MigrationSourceKind::Auto => "fastresume",
    };

    let mut resume_paths = Vec::new();
    let mut seen_resume_stems: HashSet<String> = HashSet::new();
    let mut truncated = false;
    let dir_entries = std::fs::read_dir(&detected.resume_dir).map_err(|e| {
        MigrationError::Io(format!(
            "failed reading '{}': {e}",
            detected.resume_dir.display()
        ))
    })?;
    for entry in dir_entries {
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        if !is_real_regular_file(&path) {
            continue;
        }
        if path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case(resume_ext))
        {
            let stem_key = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !stem_key.is_empty() && !seen_resume_stems.insert(stem_key) {
                continue;
            }
            if resume_paths.len() >= MAX_IMPORT_ENTRIES {
                truncated = true;
                break;
            }
            resume_paths.push(path);
        }
    }
    resume_paths.sort();

    // Index Transmission companion torrents by hash lazily if stem pairing misses.
    let mut tr_hash_index: Option<HashMap<String, PathBuf>> = None;
    let mut save_dir_exists_cache: HashMap<String, bool> = HashMap::new();

    let mut items = Vec::with_capacity(resume_paths.len());
    let mut prepared_entries = Vec::with_capacity(resume_paths.len());
    let mut ready_count = 0_usize;
    let mut missing_path_count = 0_usize;
    let mut already_exists_count = 0_usize;
    let mut error_count = 0_usize;
    let mut private_count = 0_usize;
    let mut unique_roots = BTreeSet::new();

    for (index, resume_path) in resume_paths.into_iter().enumerate() {
        let stem = resume_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_owned();

        let direct_torrent = detected.torrents_dir.join(format!("{stem}.torrent"));
        let torrent_path_opt = if is_real_regular_file(&direct_torrent) {
            Some(direct_torrent)
        } else if detected.kind == MigrationSourceKind::Transmission {
            let map = tr_hash_index
                .get_or_insert_with(|| build_torrent_hash_index(&detected.torrents_dir, parser));
            stem.rsplit('.')
                .next()
                .map(str::to_ascii_lowercase)
                .and_then(|suffix| map.get(&suffix).cloned())
        } else {
            None
        };

        let Some(torrent_path) = torrent_path_opt else {
            error_count = error_count.saturating_add(1);
            let item = MigrationPreviewItem {
                index,
                source_kind: detected.kind,
                info_hash_hex: stem.clone(),
                name: stem,
                is_private: false,
                total_size: 0,
                piece_count: 0,
                have_pieces: 0,
                original_save_path: String::new(),
                remapped_save_path: String::new(),
                save_path_exists: false,
                payload_present: false,
                paused: true,
                sequential: false,
                category: None,
                tags: Vec::new(),
                uploaded_bytes: 0,
                downloaded_bytes: 0,
                file_remap_count: 0,
                action: MigrationItemAction::SkippedError,
                warnings: Vec::new(),
                error: Some("matching .torrent file was not found".to_owned()),
            };
            items.push(item.clone());
            prepared_entries.push(PreparedMigrationEntry {
                preview: item,
                raw_torrent_bytes: None,
                have_bitfield: None,
                file_priorities: None,
                file_remaps: BTreeMap::new(),
                tracker_tiers_override: None,
            });
            continue;
        };

        let (raw_torrent, metainfo) =
            match read_bounded_regular_file(&torrent_path, MAX_TORRENT_FILE_BYTES).and_then(|raw| {
                parser
                    .parse_torrent(&raw)
                    .map(|meta| (raw, meta))
                    .map_err(|e| MigrationError::InvalidResume(format!("invalid .torrent: {e}")))
            }) {
                Ok(pair) => pair,
                Err(err) => {
                    error_count = error_count.saturating_add(1);
                    let item = error_preview_item(index, detected.kind, &stem, err.to_string());
                    items.push(item.clone());
                    prepared_entries.push(empty_prepared_entry(item));
                    continue;
                }
            };

        let resume_bytes = match read_bounded_regular_file(&resume_path, MAX_FASTRESUME_BYTES) {
            Ok(b) => b,
            Err(err) => {
                error_count = error_count.saturating_add(1);
                let item =
                    error_preview_item(index, detected.kind, &metainfo.name, err.to_string());
                items.push(item.clone());
                prepared_entries.push(empty_prepared_entry(item));
                continue;
            }
        };

        let parsed_res = match detected.kind {
            MigrationSourceKind::QBittorrent => {
                parse_qbittorrent_fastresume(&resume_bytes, &metainfo)
            }
            MigrationSourceKind::Transmission => {
                parse_transmission_resume(&resume_bytes, &metainfo)
            }
            MigrationSourceKind::Auto => unreachable!("resolved above"),
        };

        let mut parsed = match parsed_res {
            Ok(p) => p,
            Err(err) => {
                error_count = error_count.saturating_add(1);
                let item =
                    error_preview_item(index, detected.kind, &metainfo.name, err.to_string());
                items.push(item.clone());
                prepared_entries.push(empty_prepared_entry(item));
                continue;
            }
        };

        let primary_hex = lower_hex(&metainfo.info_hashes.primary_v1_or_truncated().0);
        let v2_hex = metainfo.info_hashes.v2().map(|v2| lower_hex(&v2.0));
        let already_exists = normalized_existing.contains(&primary_hex)
            || v2_hex
                .as_ref()
                .is_some_and(|h| normalized_existing.contains(h));

        let remapped_raw = apply_path_remaps(&parsed.save_path, &opts.path_remaps);
        let clean_remapped = match sanitize_resume_save_path(&remapped_raw) {
            Ok(clean) => clean,
            Err(err) => {
                error_count = error_count.saturating_add(1);
                let item = error_preview_item(
                    index,
                    detected.kind,
                    &metainfo.name,
                    format!("unsafe remapped save path: {err}"),
                );
                items.push(item.clone());
                prepared_entries.push(empty_prepared_entry(item));
                continue;
            }
        };

        let save_dir = Path::new(&clean_remapped);
        let save_path_exists = *save_dir_exists_cache
            .entry(clean_remapped.clone())
            .or_insert_with(|| is_real_dir(save_dir));
        let payload_present = if save_path_exists {
            resolve_payload_and_subfolder_remaps(
                save_dir,
                &metainfo,
                parsed.file_priorities.as_deref(),
                &mut parsed.file_remaps,
            )
        } else {
            false
        };

        let piece_count = u32::try_from(metainfo.piece_count()).unwrap_or(0);
        let (effective_bitfield, effective_have_pieces) = if opts.trust_fastresume_bitfield {
            (Some(parsed.have_bitfield), parsed.have_pieces)
        } else {
            (None, 0)
        };

        let mut warnings = parsed.warnings;
        if metainfo.is_private {
            private_count = private_count.saturating_add(1);
        }
        if !save_path_exists {
            push_warning(
                &mut warnings,
                "destination folder does not exist yet; will import paused unless skipped"
                    .to_owned(),
            );
        } else if effective_have_pieces > 0 && !payload_present {
            push_warning(
                &mut warnings,
                "destination folder exists but payload files were not found on disk".to_owned(),
            );
        }

        let effective_paused = opts.force_paused || parsed.paused || !save_path_exists;
        let action = if already_exists {
            already_exists_count = already_exists_count.saturating_add(1);
            MigrationItemAction::AlreadyExists
        } else if !save_path_exists || (effective_have_pieces > 0 && !payload_present) {
            missing_path_count = missing_path_count.saturating_add(1);
            MigrationItemAction::ImportMissingPath
        } else {
            ready_count = ready_count.saturating_add(1);
            MigrationItemAction::ImportReady
        };

        if action != MigrationItemAction::AlreadyExists && save_path_exists {
            unique_roots.insert(clean_remapped.clone());
        }
        if let Some(ref cat_name) = parsed.category
            && !seen_cat_names.contains(cat_name)
        {
            seen_cat_names.insert(cat_name.clone());
            categories.push(MigrationCategoryPreview {
                name: cat_name.clone(),
                original_save_path: parsed.save_path.clone(),
                remapped_save_path: clean_remapped.clone(),
            });
        }

        let item = MigrationPreviewItem {
            index,
            source_kind: detected.kind,
            info_hash_hex: v2_hex.unwrap_or(primary_hex),
            name: metainfo.name.clone(),
            is_private: metainfo.is_private,
            total_size: metainfo.total_size,
            piece_count,
            have_pieces: effective_have_pieces,
            original_save_path: parsed.save_path,
            remapped_save_path: clean_remapped,
            save_path_exists,
            payload_present,
            paused: effective_paused,
            sequential: parsed.sequential,
            category: parsed.category,
            tags: parsed.tags,
            uploaded_bytes: parsed.uploaded_bytes,
            downloaded_bytes: parsed.downloaded_bytes,
            file_remap_count: parsed.file_remaps.len(),
            action,
            warnings,
            error: None,
        };
        items.push(item.clone());
        let retain_raw_bytes = !preview_only
            && !matches!(
                action,
                MigrationItemAction::AlreadyExists | MigrationItemAction::SkippedError
            );
        prepared_entries.push(PreparedMigrationEntry {
            preview: item,
            raw_torrent_bytes: retain_raw_bytes.then_some(raw_torrent),
            have_bitfield: effective_bitfield,
            file_priorities: parsed.file_priorities,
            file_remaps: parsed.file_remaps,
            tracker_tiers_override: parsed.tracker_tiers_override,
        });
    }

    categories.sort_by(|a, b| a.name.cmp(&b.name));
    let total_found = items.len();
    let summary = MigrationPlanSummary {
        detected_kind: detected.kind,
        source_dir: source_dir.to_string_lossy().into_owned(),
        total_found,
        ready_count,
        missing_path_count,
        already_exists_count,
        error_count,
        private_count,
        unique_save_roots: unique_roots.into_iter().collect(),
        categories,
        items,
        truncated,
    };

    Ok(PreparedMigrationPlan {
        summary,
        entries: prepared_entries,
    })
}

fn error_preview_item(
    index: usize,
    source_kind: MigrationSourceKind,
    name: &str,
    error: String,
) -> MigrationPreviewItem {
    MigrationPreviewItem {
        index,
        source_kind,
        info_hash_hex: String::new(),
        name: name.to_owned(),
        is_private: false,
        total_size: 0,
        piece_count: 0,
        have_pieces: 0,
        original_save_path: String::new(),
        remapped_save_path: String::new(),
        save_path_exists: false,
        payload_present: false,
        paused: true,
        sequential: false,
        category: None,
        tags: Vec::new(),
        uploaded_bytes: 0,
        downloaded_bytes: 0,
        file_remap_count: 0,
        action: MigrationItemAction::SkippedError,
        warnings: Vec::new(),
        error: Some(error),
    }
}

fn empty_prepared_entry(preview: MigrationPreviewItem) -> PreparedMigrationEntry {
    PreparedMigrationEntry {
        preview,
        raw_torrent_bytes: None,
        have_bitfield: None,
        file_priorities: None,
        file_remaps: BTreeMap::new(),
        tracker_tiers_override: None,
    }
}

fn build_torrent_hash_index(
    torrents_dir: &Path,
    parser: &dyn ParserBackend,
) -> HashMap<String, PathBuf> {
    let mut map = HashMap::new();
    let Ok(entries) = std::fs::read_dir(torrents_dir) else {
        return map;
    };
    for entry in entries.take(MAX_IMPORT_ENTRIES) {
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        if !is_real_regular_file(&path)
            || !path
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("torrent"))
        {
            continue;
        }
        let Ok(raw) = read_bounded_regular_file(&path, MAX_TORRENT_FILE_BYTES) else {
            continue;
        };
        let Ok(meta) = parser.parse_torrent(&raw) else {
            continue;
        };
        let v1_hex = lower_hex(&meta.info_hashes.primary_v1_or_truncated().0);
        if let Some(short16) = v1_hex.get(..16) {
            map.insert(short16.to_owned(), path.clone());
        }
        map.insert(v1_hex, path.clone());
        if let Some(v2) = meta.info_hashes.v2() {
            let v2_hex = lower_hex(&v2.0);
            if let Some(short16) = v2_hex.get(..16) {
                map.insert(short16.to_owned(), path.clone());
            }
            map.insert(v2_hex, path);
        }
    }
    map
}

fn resolve_payload_and_subfolder_remaps(
    save_dir: &Path,
    metainfo: &TorrentMetainfo,
    priorities: Option<&[u8]>,
    file_remaps: &mut BTreeMap<u32, String>,
) -> bool {
    if detect_payload_present(save_dir, metainfo, priorities, file_remaps) {
        return true;
    }
    if metainfo.is_single_file || !file_remaps.is_empty() || metainfo.name.trim().is_empty() {
        return false;
    }
    let Ok(subfolder) = sanitize_resume_remap_path(metainfo.name.trim()) else {
        return false;
    };
    let mut found_subfolder = false;
    let mut subfolder_remaps = BTreeMap::new();
    for (idx, file) in metainfo.files.iter().enumerate() {
        if file.is_pad || file.is_symlink() {
            continue;
        }
        let candidate_rel = format!("{subfolder}/{}", file.rel_path());
        let Ok(clean_rel) = sanitize_resume_remap_path(&candidate_rel) else {
            continue;
        };
        if let Ok(idx_u32) = u32::try_from(idx) {
            subfolder_remaps.insert(idx_u32, clean_rel.clone());
        }
        let wanted = !priorities
            .and_then(|p| p.get(idx).copied())
            .is_some_and(|prio| prio == 0);
        if wanted && file.length > 0 && is_real_regular_file(&join_rel_path(save_dir, &clean_rel)) {
            found_subfolder = true;
        }
    }
    if found_subfolder {
        *file_remaps = subfolder_remaps;
        return true;
    }
    false
}

fn detect_payload_present(
    save_dir: &Path,
    metainfo: &TorrentMetainfo,
    priorities: Option<&[u8]>,
    file_remaps: &BTreeMap<u32, String>,
) -> bool {
    let mut checked_any = false;
    for (idx, file) in metainfo.files.iter().enumerate() {
        if file.is_pad || file.is_symlink() || file.length == 0 {
            continue;
        }
        if priorities
            .and_then(|p| p.get(idx).copied())
            .is_some_and(|prio| prio == 0)
        {
            continue;
        }
        checked_any = true;
        let rel = u32::try_from(idx)
            .ok()
            .and_then(|i| file_remaps.get(&i))
            .cloned()
            .unwrap_or_else(|| file.rel_path());
        if is_real_regular_file(&join_rel_path(save_dir, &rel)) {
            return true;
        }
    }
    !checked_any
}

fn join_rel_path(base: &Path, rel: &str) -> PathBuf {
    let mut path = base.to_path_buf();
    for seg in rel.split('/') {
        if !seg.is_empty() && seg != "." && seg != ".." {
            path.push(seg);
        }
    }
    path
}

fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0F);
        if let (Some(&c1), Some(&c2)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(c1));
            out.push(char::from(c2));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_remap_enforces_segment_boundaries_and_longest_prefix() {
        let rules = vec![
            PathRemapRule {
                from_prefix: "/data".to_owned(),
                to_prefix: "/mnt/pool".to_owned(),
            },
            PathRemapRule {
                from_prefix: "/data/media".to_owned(),
                to_prefix: "D:\\Media".to_owned(),
            },
        ];

        assert_eq!(
            apply_path_remaps("/data/media/movies", &rules),
            "D:\\Media\\movies"
        );
        assert_eq!(
            apply_path_remaps("/data/iso/linux", &rules),
            "/mnt/pool/iso/linux"
        );
        assert_eq!(apply_path_remaps("/data2/other", &rules), "/data2/other");
    }

    #[test]
    fn windows_path_remap_matches_case_insensitively_across_separators() {
        let rules = vec![PathRemapRule {
            from_prefix: "C:\\Downloads\\Incoming".to_owned(),
            to_prefix: "/nas/incoming".to_owned(),
        }];

        assert_eq!(
            apply_path_remaps("c:/downloads/incoming/Ubuntu", &rules),
            "/nas/incoming/Ubuntu"
        );
        assert_eq!(
            apply_path_remaps("C:\\Downloads\\IncomingExtra\\x", &rules),
            "C:\\Downloads\\IncomingExtra\\x"
        );
    }

    #[test]
    fn unc_path_remap_matches_case_insensitively_across_slashes() {
        let rules = vec![PathRemapRule {
            from_prefix: "\\\\NasServer\\Media\\TV".to_owned(),
            to_prefix: "/mnt/tv".to_owned(),
        }];
        assert_eq!(
            apply_path_remaps("\\\\nasserver\\media\\tv\\Show.S01", &rules),
            "/mnt/tv/Show.S01"
        );
        assert_eq!(
            apply_path_remaps("//NASSERVER/MEDIA/TV/Show.S02", &rules),
            "/mnt/tv/Show.S02"
        );
    }
}
