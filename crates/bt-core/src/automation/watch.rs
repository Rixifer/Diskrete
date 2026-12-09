use std::collections::BTreeSet;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use bt_metainfo::parse_magnet_uri;
use bt_state::{TorrentResumeRecord, sanitize_resume_save_path};
use serde::{Deserialize, Serialize};

use super::{
    AutomationError, AutomationManager, DEFAULT_MAX_MAGNET_FILE_BYTES,
    DEFAULT_MAX_TORRENT_FILE_BYTES, default_true, sanitize_category_name, sanitize_tags,
};
use crate::{CoreError, SessionHandle};

fn default_processed_suffix() -> String {
    ".added".to_owned()
}

/// Declarative watch-folder rule scanning a directory for `.torrent` and `.magnet` files.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchFolderRule {
    pub dir: PathBuf,
    pub default_save_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default)]
    pub tags: BTreeSet<String>,
    #[serde(default)]
    pub paused: bool,
    #[serde(default = "default_true")]
    pub delete_after_add: bool,
    #[serde(default = "default_processed_suffix")]
    pub processed_suffix: String,
    #[serde(default)]
    pub sequential: bool,
}

impl WatchFolderRule {
    /// Validates rule paths, category/tags, and processed suffix safety.
    pub fn sanitize(mut self) -> Result<Self, AutomationError> {
        if self.dir.as_os_str().is_empty() {
            return Err(AutomationError::InvalidWatchRule(
                "watch folder dir cannot be empty".to_owned(),
            ));
        }
        let dir_str = self.dir.to_string_lossy();
        if dir_str.contains('\0') {
            return Err(AutomationError::InvalidWatchRule(
                "watch folder dir contains NUL".to_owned(),
            ));
        }
        self.default_save_path = sanitize_resume_save_path(&self.default_save_path)
            .map_err(|e| AutomationError::InvalidPath(e.to_string()))?;
        self.category = match self.category {
            Some(ref c) if !c.trim().is_empty() => Some(sanitize_category_name(c)?),
            _ => None,
        };
        self.tags = sanitize_tags(self.tags)?;
        if !self.delete_after_add {
            let suf = self.processed_suffix.trim();
            if suf.is_empty()
                || suf.contains(['/', '\\', '\0'])
                || suf.contains("..")
                || suf.eq_ignore_ascii_case(".torrent")
                || suf.eq_ignore_ascii_case(".magnet")
            {
                return Err(AutomationError::InvalidWatchRule(format!(
                    "invalid processed_suffix '{suf}'"
                )));
            }
            self.processed_suffix = suf.to_owned();
        }
        Ok(self)
    }
}

/// Per-file outcome emitted by [`WatchFolderScanner::scan_once`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchFolderOutcomeKind {
    Added,
    DuplicateSkipped,
    ParseFailed,
    DiskSpaceRejected,
    AddFailed,
}

/// Detailed outcome for one scanned `.torrent` or `.magnet` file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchFolderItemOutcome {
    pub file_path: PathBuf,
    pub kind: WatchFolderOutcomeKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub torrent_id: Option<u64>,
    pub detail: String,
}

/// Summary report returned by [`WatchFolderScanner::scan_once`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchScanReport {
    pub added: usize,
    pub duplicates: usize,
    pub failed: usize,
    pub outcomes: Vec<WatchFolderItemOutcome>,
}

/// Resolves `(initial_save_path, config_override)` for adding a torrent with `final_save`
/// while honoring any configured `staging_dir` in `automation.network_settings()`.
#[must_use]
pub fn resolve_staging_add_plan(
    session: &SessionHandle,
    automation: &AutomationManager,
    final_save: &str,
) -> (String, Option<crate::SwarmInitConfig>) {
    if let Some(raw_staging) = automation.network_settings().staging_dir
        && let Ok(staging) = sanitize_resume_save_path(&raw_staging)
        && staging != final_save
        && sanitize_resume_save_path(final_save).as_deref() != Ok(staging.as_str())
    {
        let cfg = crate::SwarmInitConfig {
            initial_final_save_path: Some(final_save.to_owned()),
            ..session.default_swarm_config()
        };
        return (staging, Some(cfg));
    }
    (final_save.to_owned(), None)
}

/// Atomic watch-folder scanner enforcing:
/// parse & commit `SessionHandle::add_*` FIRST; unlink/rename source file ONLY AFTER `Ok(_)`.
#[derive(Debug, Default)]
pub struct WatchFolderScanner;

impl WatchFolderScanner {
    /// Scans all configured [`WatchFolderRule`] entries on `automation`, atomically adding
    /// valid `.torrent` and `.magnet` files to `session`.
    pub async fn scan_once(
        session: &SessionHandle,
        automation: &AutomationManager,
    ) -> WatchScanReport {
        let rules = automation.list_watch_rules();
        let mut report = WatchScanReport::default();

        for rule in rules {
            let dir_for_scan = rule.dir.clone();
            let candidate_paths = tokio::task::spawn_blocking(move || {
                let Ok(entries) = std::fs::read_dir(&dir_for_scan) else {
                    return Vec::new();
                };
                let mut candidates = Vec::new();
                for item in entries.flatten() {
                    let p = item.path();
                    let Ok(meta) = std::fs::symlink_metadata(&p) else {
                        continue;
                    };
                    if meta.file_type().is_symlink() || !meta.is_file() {
                        continue;
                    }
                    let Some(ext) = p.extension().and_then(|e| e.to_str()) else {
                        continue;
                    };
                    let is_torrent = if ext.eq_ignore_ascii_case("torrent") {
                        true
                    } else if ext.eq_ignore_ascii_case("magnet") {
                        false
                    } else {
                        continue;
                    };
                    candidates.push((p, is_torrent));
                }
                candidates.sort_by(|a, b| a.0.cmp(&b.0));
                candidates
            })
            .await
            .unwrap_or_default();

            for (path, is_torrent) in candidate_paths {
                let outcome =
                    Self::process_single_file(session, automation, &rule, &path, is_torrent).await;
                match outcome.kind {
                    WatchFolderOutcomeKind::Added => {
                        report.added = report.added.saturating_add(1);
                    }
                    WatchFolderOutcomeKind::DuplicateSkipped => {
                        report.duplicates = report.duplicates.saturating_add(1);
                    }
                    WatchFolderOutcomeKind::ParseFailed
                    | WatchFolderOutcomeKind::DiskSpaceRejected
                    | WatchFolderOutcomeKind::AddFailed => {
                        report.failed = report.failed.saturating_add(1);
                    }
                }
                report.outcomes.push(outcome);
            }
        }
        report
    }

    async fn process_single_file(
        session: &SessionHandle,
        automation: &AutomationManager,
        rule: &WatchFolderRule,
        path: &Path,
        is_torrent: bool,
    ) -> WatchFolderItemOutcome {
        let max_bytes = if is_torrent {
            DEFAULT_MAX_TORRENT_FILE_BYTES
        } else {
            DEFAULT_MAX_MAGNET_FILE_BYTES
        };

        let dir_clone = rule.dir.clone();
        let path_clone = path.to_path_buf();
        let read_res = tokio::task::spawn_blocking(move || {
            read_watch_candidate_confined(&dir_clone, &path_clone, max_bytes)
        })
        .await;

        let (raw, identity) = match read_res {
            Ok(Ok(pair)) => pair,
            Ok(Err(detail)) => {
                return WatchFolderItemOutcome {
                    file_path: path.to_path_buf(),
                    kind: WatchFolderOutcomeKind::ParseFailed,
                    torrent_id: None,
                    detail,
                };
            }
            Err(join_err) => {
                return WatchFolderItemOutcome {
                    file_path: path.to_path_buf(),
                    kind: WatchFolderOutcomeKind::ParseFailed,
                    torrent_id: None,
                    detail: format!("watch read task failed: {join_err}"),
                };
            }
        };

        let target_save = automation
            .resolve_save_path_for_category(rule.category.as_deref(), &rule.default_save_path);

        if is_torrent {
            let parser = automation.parser_backend();
            let raw_for_parse = raw;
            let meta_res =
                tokio::task::spawn_blocking(move || parser.parse_torrent(&raw_for_parse))
                    .await
                    .map_err(|e| {
                        AutomationError::InvalidFeedXml(format!("parser task failed: {e}"))
                    });
            let meta = match meta_res {
                Ok(Ok(m)) => m,
                Ok(Err(err)) => {
                    return WatchFolderItemOutcome {
                        file_path: path.to_path_buf(),
                        kind: WatchFolderOutcomeKind::ParseFailed,
                        torrent_id: None,
                        detail: format!("invalid .torrent: {err}"),
                    };
                }
                Err(err) => {
                    return WatchFolderItemOutcome {
                        file_path: path.to_path_buf(),
                        kind: WatchFolderOutcomeKind::ParseFailed,
                        torrent_id: None,
                        detail: err.to_string(),
                    };
                }
            };

            if let Some(existing) = session.lookup_by_info_hashes(&meta.info_hashes) {
                return finalize_watch_source(
                    path,
                    &identity,
                    rule,
                    WatchFolderOutcomeKind::DuplicateSkipped,
                    Some(existing.id.0),
                    "already active in session (idempotent)".to_owned(),
                )
                .await;
            }

            if !rule.paused
                && let Err(err) =
                    automation.check_pre_start_disk_space(Path::new(&target_save), meta.total_size)
            {
                return WatchFolderItemOutcome {
                    file_path: path.to_path_buf(),
                    kind: WatchFolderOutcomeKind::DiskSpaceRejected,
                    torrent_id: None,
                    detail: err.to_string(),
                };
            }

            let tid = automation.allocate_torrent_id(session);
            let (add_save, cfg_override) =
                resolve_staging_add_plan(session, automation, &target_save);
            let resume = if rule.paused {
                let mut rec = TorrentResumeRecord::new(
                    tid,
                    meta.info_hashes,
                    &add_save,
                    u32::try_from(meta.piece_count()).unwrap_or(u32::MAX),
                );
                rec.paused = true;
                Some(rec)
            } else {
                None
            };

            match session
                .add_torrent_with_resume_paused(
                    tid,
                    add_save,
                    meta,
                    resume,
                    Vec::new(),
                    cfg_override,
                    rule.paused,
                )
                .await
            {
                Ok(()) => {
                    if rule.sequential {
                        let _ = session.set_sequential(tid, true).await;
                    }
                    let _ = automation.record_added_metadata(
                        tid,
                        rule.category.clone(),
                        rule.tags.clone(),
                        rule.category.is_some(),
                        &target_save,
                    );
                    finalize_watch_source(
                        path,
                        &identity,
                        rule,
                        WatchFolderOutcomeKind::Added,
                        Some(tid.0),
                        "added .torrent".to_owned(),
                    )
                    .await
                }
                Err(CoreError::DuplicateTorrent(existing_id)) => {
                    finalize_watch_source(
                        path,
                        &identity,
                        rule,
                        WatchFolderOutcomeKind::DuplicateSkipped,
                        Some(existing_id.0),
                        "already active in session (idempotent)".to_owned(),
                    )
                    .await
                }
                Err(err) => WatchFolderItemOutcome {
                    file_path: path.to_path_buf(),
                    kind: WatchFolderOutcomeKind::AddFailed,
                    torrent_id: None,
                    detail: format!("session add_torrent failed: {err}"),
                },
            }
        } else {
            let Ok(text) = core::str::from_utf8(&raw) else {
                return WatchFolderItemOutcome {
                    file_path: path.to_path_buf(),
                    kind: WatchFolderOutcomeKind::ParseFailed,
                    torrent_id: None,
                    detail: "magnet file is not valid UTF-8".to_owned(),
                };
            };
            let trimmed = text.trim();
            let magnet = match parse_magnet_uri(trimmed) {
                Ok(m) => m,
                Err(err) => {
                    return WatchFolderItemOutcome {
                        file_path: path.to_path_buf(),
                        kind: WatchFolderOutcomeKind::ParseFailed,
                        torrent_id: None,
                        detail: format!("invalid magnet URI: {err}"),
                    };
                }
            };

            if let Some(existing) = session.lookup_by_info_hashes(&magnet.info_hashes) {
                return finalize_watch_source(
                    path,
                    &identity,
                    rule,
                    WatchFolderOutcomeKind::DuplicateSkipped,
                    Some(existing.id.0),
                    "already active in session (idempotent)".to_owned(),
                )
                .await;
            }

            if !rule.paused
                && let Err(err) = automation.check_pre_start_disk_space(Path::new(&target_save), 0)
            {
                return WatchFolderItemOutcome {
                    file_path: path.to_path_buf(),
                    kind: WatchFolderOutcomeKind::DiskSpaceRejected,
                    torrent_id: None,
                    detail: err.to_string(),
                };
            }

            let tid = automation.allocate_torrent_id(session);
            let (add_save, cfg_override) =
                resolve_staging_add_plan(session, automation, &target_save);
            match session
                .add_magnet_paused(tid, add_save, magnet, cfg_override, rule.paused)
                .await
            {
                Ok(()) => {
                    if rule.sequential {
                        let _ = session.set_sequential(tid, true).await;
                    }
                    let _ = automation.record_added_metadata(
                        tid,
                        rule.category.clone(),
                        rule.tags.clone(),
                        rule.category.is_some(),
                        &target_save,
                    );
                    finalize_watch_source(
                        path,
                        &identity,
                        rule,
                        WatchFolderOutcomeKind::Added,
                        Some(tid.0),
                        "added .magnet".to_owned(),
                    )
                    .await
                }
                Err(CoreError::DuplicateTorrent(existing_id)) => {
                    finalize_watch_source(
                        path,
                        &identity,
                        rule,
                        WatchFolderOutcomeKind::DuplicateSkipped,
                        Some(existing_id.0),
                        "already active in session (idempotent)".to_owned(),
                    )
                    .await
                }
                Err(err) => WatchFolderItemOutcome {
                    file_path: path.to_path_buf(),
                    kind: WatchFolderOutcomeKind::AddFailed,
                    torrent_id: None,
                    detail: format!("session add_magnet failed: {err}"),
                },
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct WatchFileIdentity {
    len: u64,
    modified: Option<std::time::SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(windows)]
    attrs: u32,
    #[cfg(windows)]
    created: u64,
    #[cfg(windows)]
    written: u64,
}

impl WatchFileIdentity {
    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            Self {
                len: meta.len(),
                modified: meta.modified().ok(),
                dev: meta.dev(),
                ino: meta.ino(),
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt as _;
            Self {
                len: meta.len(),
                modified: meta.modified().ok(),
                attrs: meta.file_attributes(),
                created: meta.creation_time(),
                written: meta.last_write_time(),
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            Self {
                len: meta.len(),
                modified: meta.modified().ok(),
            }
        }
    }
}

fn read_watch_candidate_confined(
    dir: &Path,
    path: &Path,
    max_bytes: usize,
) -> Result<(Vec<u8>, WatchFileIdentity), String> {
    let canon_dir =
        std::fs::canonicalize(dir).map_err(|e| format!("watch root canonicalize failed: {e}"))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| "watch path has no filename".to_owned())?;

    let file = {
        #[cfg(unix)]
        {
            let (f, _) = bt_sys::fs::open_confined_file_unix(
                &canon_dir,
                &[],
                file_name,
                bt_sys::fs::ConfinedOpenOptions {
                    read: true,
                    write: false,
                    create: false,
                    create_new: false,
                    truncate: false,
                    append: false,
                },
                false,
            )
            .map_err(|e| format!("confined open error: {e}"))?;
            f
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            let full = canon_dir.join(file_name);
            let mut opts = std::fs::OpenOptions::new();
            opts.read(true)
                .custom_flags(bt_sys::fs::WIN_FLAG_OPEN_REPARSE_POINT);
            let f = opts
                .open(&full)
                .map_err(|e| format!("watch open error: {e}"))?;
            bt_sys::fs::verify_opened_handle_confined(&f, &canon_dir)
                .map_err(|e| format!("watch confinement verification failed: {e}"))?;
            f
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = &canon_dir;
            let _ = file_name;
            std::fs::File::open(path).map_err(|e| format!("watch open error: {e}"))?
        }
    };

    let meta = file
        .metadata()
        .map_err(|e| format!("watch metadata error: {e}"))?;
    if !meta.is_file() {
        return Err("watch candidate is not a regular file".to_owned());
    }
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.len() > max_u64 {
        return Err(format!(
            "watch file size {} exceeds limit {max_bytes}",
            meta.len()
        ));
    }
    let identity = WatchFileIdentity::from_metadata(&meta);

    let cap = usize::try_from(meta.len())
        .unwrap_or(0)
        .min(max_bytes)
        .saturating_add(1);
    let mut raw = Vec::with_capacity(cap);
    file.take(max_u64.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| format!("read error: {e}"))?;
    if raw.len() > max_bytes {
        return Err(format!(
            "watch file stream size {} exceeds limit {max_bytes}",
            raw.len()
        ));
    }
    Ok((raw, identity))
}

async fn finalize_watch_source(
    path: &Path,
    expected_identity: &WatchFileIdentity,
    rule: &WatchFolderRule,
    kind: WatchFolderOutcomeKind,
    torrent_id: Option<u64>,
    mut detail: String,
) -> WatchFolderItemOutcome {
    let dir_owned = rule.dir.clone();
    let path_owned = path.to_path_buf();
    let identity = expected_identity.clone();
    let delete_after_add = rule.delete_after_add;
    let processed_suffix = rule.processed_suffix.clone();

    let warning = tokio::task::spawn_blocking(move || {
        let meta = match std::fs::symlink_metadata(&path_owned) {
            Ok(m) => m,
            Err(err) => return Some(format!(" (warning: stat failed: {err})")),
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Some(" (warning: non-regular or symlink file; skipped cleanup)".to_owned());
        }
        if WatchFileIdentity::from_metadata(&meta) != identity {
            return Some(
                " (warning: watch file identity changed concurrently; skipped cleanup)".to_owned(),
            );
        }

        if delete_after_add {
            #[cfg(unix)]
            {
                let canon_dir = match std::fs::canonicalize(&dir_owned) {
                    Ok(d) => d,
                    Err(err) => return Some(format!(" (warning: canonicalize failed: {err})")),
                };
                let Some(fname) = path_owned.file_name() else {
                    return Some(" (warning: missing filename for unlink)".to_owned());
                };
                if let Err(err) = bt_sys::fs::remove_confined_file_unix(&canon_dir, &[], fname) {
                    return Some(format!(" (warning: unlink failed: {err})"));
                }
            }
            #[cfg(not(unix))]
            {
                let _ = &dir_owned;
                if let Err(err) = std::fs::remove_file(&path_owned) {
                    return Some(format!(" (warning: unlink failed: {err})"));
                }
            }
        } else if let Some(name) = path_owned.file_name().and_then(|n| n.to_str()) {
            let mut candidate = path_owned.with_file_name(format!("{name}{processed_suffix}"));
            if candidate.exists() {
                for idx in 1_u32..=999 {
                    let alt = path_owned.with_file_name(format!("{name}.{idx}{processed_suffix}"));
                    if !alt.exists() {
                        candidate = alt;
                        break;
                    }
                }
            }
            if let Err(err) = std::fs::rename(&path_owned, &candidate) {
                return Some(format!(" (warning: rename failed: {err})"));
            }
        }
        None
    })
    .await
    .unwrap_or_else(|e| Some(format!(" (warning: cleanup task failed: {e})")));

    if let Some(w) = warning {
        detail.push_str(&w);
    }
    WatchFolderItemOutcome {
        file_path: path.to_path_buf(),
        kind,
        torrent_id,
        detail,
    }
}
