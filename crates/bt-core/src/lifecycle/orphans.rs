//! Confined file-ownership index, dry-run orphan scanner, and token-bound sweeper.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};

use bt_disk::path::{is_symlink_or_reparse, validate_relative_path};
use bt_metainfo::TorrentId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::LifecycleError;
use crate::swarm::TorrentSwarm;

pub const DEFAULT_ORPHAN_MAX_DEPTH: usize = 16;
pub const DEFAULT_ORPHAN_MAX_ENTRIES: usize = 50_000;
pub const MAX_ORPHAN_DEPTH_CAP: usize = 64;
pub const MAX_ORPHAN_ENTRIES_CAP: usize = 250_000;
pub const DEFAULT_QUARANTINE_DIR_NAME: &str = ".diskrete-quarantine";
const MAX_REFUSED_SYMLINK_DIAGNOSTICS: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TorrentFileOwnershipRecord {
    pub torrent_id: TorrentId,
    pub name: String,
    pub save_path: String,
    pub final_save_path: Option<String>,
    pub rel_paths: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedFileOwner {
    pub torrent_id: TorrentId,
    pub name: String,
    pub save_path: String,
    pub rel_path: String,
    pub full_path: PathBuf,
}

pub(crate) fn ownership_record_from_swarm(swarm: &TorrentSwarm) -> TorrentFileOwnershipRecord {
    let mut rel_set = BTreeSet::new();
    if let Some(ref built) = swarm.built_layout {
        for span in built.storage.non_empty_spans() {
            if !span.is_pad {
                rel_set.insert(span.rel_path.clone());
            }
        }
        for file in &built.storage.files {
            if !file.is_pad && file.len == 0 {
                rel_set.insert(file.rel_path.clone());
            }
        }
    }
    TorrentFileOwnershipRecord {
        torrent_id: swarm.id,
        name: swarm.name.clone(),
        save_path: swarm.save_path.clone(),
        final_save_path: swarm.final_save_path.clone(),
        rel_paths: rel_set.into_iter().collect(),
    }
}

/// Canonical owned-file index built from active torrents' `save_path`, `final_save_path`, and layouts.
#[derive(Clone, Debug, Default)]
pub struct FileOwnershipIndex {
    entries: BTreeMap<String, Vec<OwnedFileOwner>>,
    internal_files: BTreeSet<String>,
    root_case_modes: Vec<(PathBuf, bool)>,
}

impl FileOwnershipIndex {
    #[must_use]
    pub fn from_records(records: &[TorrentFileOwnershipRecord]) -> Self {
        let mut idx = Self::default();
        for rec in records {
            let mut roots = vec![rec.save_path.as_str()];
            if let Some(ref fp) = rec.final_save_path
                && fp != &rec.save_path
            {
                roots.push(fp.as_str());
            }
            for base_raw in roots {
                let base = resolve_canonical_or_lexical(Path::new(base_raw));
                let case_insensitive = idx.cached_case_insensitive_for_root(&base);
                let part = base.join(format!(".bt_{:016x}.parts", rec.torrent_id.0));
                idx.internal_files
                    .insert(canonical_path_key_with_case(&part, case_insensitive));
                for rel in &rec.rel_paths {
                    let Ok(segs) = validate_relative_path(rel) else {
                        continue;
                    };
                    let full = segs.into_iter().fold(base.clone(), |p, s| p.join(s));
                    let owners = idx
                        .entries
                        .entry(canonical_path_key_with_case(&full, case_insensitive))
                        .or_default();
                    if !owners
                        .iter()
                        .any(|o| o.torrent_id == rec.torrent_id && o.rel_path == *rel)
                    {
                        owners.push(OwnedFileOwner {
                            torrent_id: rec.torrent_id,
                            name: rec.name.clone(),
                            save_path: base_raw.to_owned(),
                            rel_path: rel.clone(),
                            full_path: full,
                        });
                    }
                }
            }
        }
        idx
    }

    fn cached_case_insensitive_for_root(&mut self, base: &Path) -> bool {
        if let Some(&(_, ci)) = self.root_case_modes.iter().find(|(r, _)| r == base) {
            return ci;
        }
        let ci = is_root_case_insensitive(base);
        self.root_case_modes.push((base.to_path_buf(), ci));
        ci
    }

    fn case_insensitive_for_path(&self, canonical_or_lexical: &Path) -> bool {
        if cfg!(windows) {
            return true;
        }
        if let Some((_, ci)) = self
            .root_case_modes
            .iter()
            .filter(|(root, _)| is_path_within_root(canonical_or_lexical, root))
            .max_by_key(|(root, _)| root.components().count())
        {
            return *ci;
        }
        is_root_case_insensitive(canonical_or_lexical)
    }

    #[must_use]
    pub fn is_owned(&self, path: &Path) -> bool {
        self.is_owned_canonical(&resolve_canonical_or_lexical(path))
    }

    pub(crate) fn is_owned_canonical(&self, canonical_or_lexical: &Path) -> bool {
        let ci = self.case_insensitive_for_path(canonical_or_lexical);
        let key = canonical_path_key_with_case(canonical_or_lexical, ci);
        self.entries.contains_key(&key) || self.internal_files.contains(&key)
    }

    #[must_use]
    pub fn owners_of(&self, path: &Path) -> &[OwnedFileOwner] {
        let resolved = resolve_canonical_or_lexical(path);
        let ci = self.case_insensitive_for_path(&resolved);
        let key = canonical_path_key_with_case(&resolved, ci);
        self.entries.get(&key).map_or(&[], Vec::as_slice)
    }

    #[must_use]
    pub const fn entries(&self) -> &BTreeMap<String, Vec<OwnedFileOwner>> {
        &self.entries
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanScanLimits {
    pub max_depth: usize,
    pub max_entries: usize,
}

impl Default for OrphanScanLimits {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_ORPHAN_MAX_DEPTH,
            max_entries: DEFAULT_ORPHAN_MAX_ENTRIES,
        }
    }
}

impl OrphanScanLimits {
    #[must_use]
    pub fn clamped(self) -> Self {
        Self {
            max_depth: self.max_depth.clamp(1, MAX_ORPHAN_DEPTH_CAP),
            max_entries: self.max_entries.clamp(1, MAX_ORPHAN_ENTRIES_CAP),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanEntry {
    pub path: String,
    pub rel_path: String,
    pub root: String,
    pub size_bytes: u64,
    pub modified_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanScanReport {
    pub entries: Vec<OrphanEntry>,
    pub total_bytes: u64,
    pub scanned_entries: usize,
    pub skipped_symlinks: usize,
    pub refused_symlinks: Vec<String>,
    pub truncated: bool,
    pub confirmation_token: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrphanSweepMode {
    #[default]
    MoveToQuarantine,
    Delete,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanSweepFailure {
    pub path: String,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanSweepReport {
    pub mode: OrphanSweepMode,
    pub swept_count: usize,
    pub reclaimed_bytes: u64,
    pub quarantined_paths: Vec<String>,
    pub failed: Vec<OrphanSweepFailure>,
}

#[must_use]
pub fn compute_confirmation_token(entries: &[OrphanEntry], truncated: bool) -> String {
    let mut sorted: Vec<&OrphanEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| (&a.root, &a.rel_path).cmp(&(&b.root, &b.rel_path)));
    let mut hasher = Sha256::new();
    hasher.update(b"diskrete:orphan-sweep:v1\0");
    hasher.update([u8::from(truncated)]);
    hasher.update((sorted.len() as u64).to_be_bytes());
    for e in sorted {
        hasher.update((e.root.len() as u64).to_be_bytes());
        hasher.update(e.root.as_bytes());
        hasher.update((e.rel_path.len() as u64).to_be_bytes());
        hasher.update(e.rel_path.as_bytes());
        hasher.update(e.size_bytes.to_be_bytes());
        hasher.update(e.modified_secs.to_be_bytes());
    }
    hex_lower(&hasher.finalize())
}

pub fn scan_orphans(
    approved_save_roots: &[PathBuf],
    staging_dir: Option<&Path>,
    ownership: &FileOwnershipIndex,
    limits: OrphanScanLimits,
) -> Result<OrphanScanReport, LifecycleError> {
    scan_orphans_with_roots(approved_save_roots, staging_dir, ownership, limits).map(|(r, _)| r)
}

pub fn sweep_orphans(
    approved_save_roots: &[PathBuf],
    staging_dir: Option<&Path>,
    ownership: &FileOwnershipIndex,
    limits: OrphanScanLimits,
    mode: OrphanSweepMode,
    confirmation_token: &str,
) -> Result<OrphanSweepReport, LifecycleError> {
    let supplied = confirmation_token.trim();
    if supplied.is_empty() {
        return Err(LifecycleError::MissingConfirmationToken);
    }
    let (fresh, roots_by_display) =
        scan_orphans_with_roots(approved_save_roots, staging_dir, ownership, limits)?;
    if !constant_time_eq(supplied.as_bytes(), fresh.confirmation_token.as_bytes()) {
        return Err(LifecycleError::ConfirmationTokenMismatch);
    }
    if mode == OrphanSweepMode::MoveToQuarantine {
        for canon_root in roots_by_display.values() {
            let q_dir = canon_root.join(DEFAULT_QUARANTINE_DIR_NAME);
            if let Ok(meta) = std::fs::symlink_metadata(&q_dir)
                && (is_symlink_or_reparse(&meta, &q_dir) || !meta.is_dir())
            {
                return Err(LifecycleError::SymlinkEscape {
                    path: clean_display_path(&q_dir),
                });
            }
        }
    }

    let token_tag: String = fresh.confirmation_token.chars().take(12).collect();
    let mut out = OrphanSweepReport {
        mode,
        swept_count: 0,
        reclaimed_bytes: 0,
        quarantined_paths: Vec::new(),
        failed: Vec::new(),
    };
    for entry in fresh.entries {
        let Some(canon_root) = roots_by_display.get(&entry.root) else {
            out.failed.push(OrphanSweepFailure {
                path: entry.path,
                reason: "root no longer active".to_owned(),
            });
            continue;
        };
        let parts: Vec<OsString> = entry.rel_path.split('/').map(OsString::from).collect();
        if parts
            .iter()
            .any(|seg| bt_sys::fs::validate_single_confined_segment(seg).is_err())
        {
            out.failed.push(OrphanSweepFailure {
                path: entry.path,
                reason: "unsafe relative path segment".to_owned(),
            });
            continue;
        }
        let Some((file_name, dir_parts)) = parts.split_last() else {
            out.failed.push(OrphanSweepFailure {
                path: entry.path,
                reason: "empty relative path".to_owned(),
            });
            continue;
        };
        let dir_refs: Vec<&OsStr> = dir_parts.iter().map(OsString::as_os_str).collect();
        match mode {
            OrphanSweepMode::Delete => {
                match bt_sys::fs::unlink_confined(canon_root, &dir_refs, file_name) {
                    Ok(true) => {
                        out.swept_count = out.swept_count.saturating_add(1);
                        out.reclaimed_bytes = out.reclaimed_bytes.saturating_add(entry.size_bytes);
                    }
                    Ok(false) => out.failed.push(OrphanSweepFailure {
                        path: entry.path,
                        reason: "file disappeared".to_owned(),
                    }),
                    Err(e) => out.failed.push(OrphanSweepFailure {
                        path: entry.path,
                        reason: e.to_string(),
                    }),
                }
            }
            OrphanSweepMode::MoveToQuarantine => {
                let q_name = OsString::from(DEFAULT_QUARANTINE_DIR_NAME);
                let tag_os = OsString::from(&token_tag);
                let mut dst_refs: Vec<&OsStr> =
                    Vec::with_capacity(dir_refs.len().saturating_add(2));
                dst_refs.push(&q_name);
                dst_refs.push(&tag_os);
                dst_refs.extend_from_slice(&dir_refs);
                match bt_sys::fs::rename_confined_noreplace(
                    canon_root, &dir_refs, file_name, canon_root, &dst_refs, file_name,
                ) {
                    Ok(()) => {
                        let q_path = dst_refs
                            .iter()
                            .fold(PathBuf::from(&entry.root), |p, s| p.join(s))
                            .join(file_name);
                        out.swept_count = out.swept_count.saturating_add(1);
                        out.reclaimed_bytes = out.reclaimed_bytes.saturating_add(entry.size_bytes);
                        out.quarantined_paths.push(clean_display_path(&q_path));
                    }
                    Err(e) => out.failed.push(OrphanSweepFailure {
                        path: entry.path,
                        reason: e.to_string(),
                    }),
                }
            }
        }
    }
    Ok(out)
}

fn scan_orphans_with_roots(
    approved_save_roots: &[PathBuf],
    staging_dir: Option<&Path>,
    ownership: &FileOwnershipIndex,
    limits: OrphanScanLimits,
) -> Result<(OrphanScanReport, BTreeMap<String, PathBuf>), LifecycleError> {
    let limits = limits.clamped();
    let roots = resolve_scan_roots(approved_save_roots, staging_dir)?;
    let mut root_map = BTreeMap::new();
    let mut entries = Vec::new();
    let mut seen_keys = BTreeSet::new();
    let (mut scanned_entries, mut skipped_symlinks, mut truncated) = (0_usize, 0_usize, false);
    let mut refused_symlinks = Vec::new();

    for (canon_root, root_disp) in roots {
        let root_ci = is_root_case_insensitive(&canon_root);
        root_map.insert(root_disp.clone(), canon_root.clone());
        let mut stack: Vec<(PathBuf, Vec<String>, usize)> =
            vec![(canon_root.clone(), Vec::new(), 0)];
        'walk: while let Some((dir_path, rel_parts, depth)) = stack.pop() {
            let rd = std::fs::read_dir(&dir_path)
                .map_err(|e| LifecycleError::Io(format!("{}: {e}", dir_path.display())))?;
            let mut children: Vec<(OsString, PathBuf)> = Vec::new();
            for item in rd {
                let item =
                    item.map_err(|e| LifecycleError::Io(format!("{}: {e}", dir_path.display())))?;
                children.push((item.file_name(), item.path()));
            }
            children.sort_by(|a, b| a.0.cmp(&b.0));

            for (name_os, child_path) in children {
                if scanned_entries >= limits.max_entries {
                    truncated = true;
                    break 'walk;
                }
                scanned_entries = scanned_entries.saturating_add(1);
                if bt_sys::fs::validate_single_confined_segment(&name_os).is_err() {
                    continue;
                }
                let name = name_os.to_string_lossy().into_owned();
                if depth == 0 && name == DEFAULT_QUARANTINE_DIR_NAME {
                    continue;
                }
                let meta = match std::fs::symlink_metadata(&child_path) {
                    Ok(m) => m,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => {
                        return Err(LifecycleError::Io(format!("{}: {e}", child_path.display())));
                    }
                };
                if is_symlink_or_reparse(&meta, &child_path) {
                    skipped_symlinks = skipped_symlinks.saturating_add(1);
                    if refused_symlinks.len() < MAX_REFUSED_SYMLINK_DIAGNOSTICS {
                        refused_symlinks.push(clean_display_path(&child_path));
                    }
                    continue;
                }
                if meta.is_dir() {
                    let canon_child = std::fs::canonicalize(&child_path).map_err(|e| {
                        LifecycleError::Io(format!("{}: {e}", child_path.display()))
                    })?;
                    if !is_path_within_root(&canon_child, &canon_root) {
                        return Err(LifecycleError::SymlinkEscape {
                            path: clean_display_path(&child_path),
                        });
                    }
                    let next_depth = depth.saturating_add(1);
                    if next_depth >= limits.max_depth {
                        truncated = true;
                        continue;
                    }
                    let mut next_rel = rel_parts.clone();
                    next_rel.push(name);
                    stack.push((canon_child, next_rel, next_depth));
                } else if meta.is_file() {
                    if depth == 0
                        && meta.len() == 0
                        && matches!(name.as_str(), ".noindex" | ".trackerignore" | ".nomedia")
                    {
                        continue;
                    }
                    // `dir_path` is already canonical and `child_path` is verified non-symlink.
                    if ownership.is_owned_canonical(&child_path)
                        || !seen_keys.insert(canonical_path_key_with_case(&child_path, root_ci))
                    {
                        continue;
                    }
                    let mut rel_vec = rel_parts.clone();
                    rel_vec.push(name);
                    entries.push(OrphanEntry {
                        path: clean_display_path(&child_path),
                        rel_path: rel_vec.join("/"),
                        root: root_disp.clone(),
                        size_bytes: meta.len(),
                        modified_secs: modified_unix_secs(&meta),
                    });
                }
            }
        }
    }

    entries.sort_by(|a, b| (&a.root, &a.rel_path).cmp(&(&b.root, &b.rel_path)));
    let total_bytes = entries
        .iter()
        .fold(0_u64, |acc, e| acc.saturating_add(e.size_bytes));
    let confirmation_token = compute_confirmation_token(&entries, truncated);
    Ok((
        OrphanScanReport {
            entries,
            total_bytes,
            scanned_entries,
            skipped_symlinks,
            refused_symlinks,
            truncated,
            confirmation_token,
        },
        root_map,
    ))
}

fn resolve_scan_roots(
    approved_save_roots: &[PathBuf],
    staging_dir: Option<&Path>,
) -> Result<Vec<(PathBuf, String)>, LifecycleError> {
    if approved_save_roots.is_empty() && staging_dir.is_none() {
        return Err(LifecycleError::NoApprovedRoots);
    }
    let mut raw_roots = approved_save_roots.to_vec();
    if let Some(staging) = staging_dir {
        raw_roots.push(staging.to_path_buf());
    }
    let mut resolved = Vec::new();
    for raw in raw_roots {
        if raw.as_os_str().is_empty() {
            return Err(LifecycleError::InvalidRoot("empty root path".to_owned()));
        }
        let meta = match std::fs::symlink_metadata(&raw) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(LifecycleError::Io(format!("{}: {e}", raw.display()))),
        };
        if is_symlink_or_reparse(&meta, &raw) {
            return Err(LifecycleError::SymlinkEscape {
                path: clean_display_path(&raw),
            });
        }
        if !meta.is_dir() {
            return Err(LifecycleError::InvalidRoot(clean_display_path(&raw)));
        }
        resolved.push(
            std::fs::canonicalize(&raw)
                .map_err(|e| LifecycleError::Io(format!("{}: {e}", raw.display())))?,
        );
    }
    resolved.sort_by_key(|p| (p.components().count(), canonical_path_key(p)));
    let mut kept: Vec<(PathBuf, String)> = Vec::new();
    for cand in resolved {
        if !kept
            .iter()
            .any(|(parent, _)| is_path_within_root(&cand, parent))
        {
            let disp = clean_display_path(&cand);
            kept.push((cand, disp));
        }
    }
    Ok(kept)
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

fn is_root_case_insensitive(path: &Path) -> bool {
    #[cfg(windows)]
    {
        let _ = path;
        true
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;

        let mut cur_opt = Some(path);
        while let Some(cur) = cur_opt {
            if let (Some(parent), Some(name)) = (cur.parent(), cur.file_name())
                && let Some(name_str) = name.to_str()
                && let Some(flipped) = toggle_first_ascii_alpha(name_str)
                && let Ok(m1) = std::fs::symlink_metadata(cur)
            {
                let probe = parent.join(flipped);
                return match std::fs::symlink_metadata(&probe) {
                    Ok(m2) => m1.dev() == m2.dev() && m1.ino() == m2.ino(),
                    Err(_) => false,
                };
            }
            cur_opt = cur.parent().filter(|p| !p.as_os_str().is_empty());
        }
        false
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let _ = path;
        false
    }
}

#[cfg(target_os = "macos")]
fn toggle_first_ascii_alpha(name: &str) -> Option<String> {
    let idx = name.bytes().position(|b| b.is_ascii_alphabetic())?;
    let mut bytes = name.as_bytes().to_vec();
    let b = bytes.get_mut(idx)?;
    *b = if b.is_ascii_lowercase() {
        b.to_ascii_uppercase()
    } else {
        b.to_ascii_lowercase()
    };
    String::from_utf8(bytes).ok()
}

fn canonical_path_key(path: &Path) -> String {
    canonical_path_key_with_case(path, is_root_case_insensitive(path))
}

fn canonical_path_key_with_case(path: &Path, case_insensitive: bool) -> String {
    #[cfg(windows)]
    {
        let _ = case_insensitive;
        bt_sys::fs::normalize_win_dos_path(&path.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        let norm = normalize_lexical_path(path);
        if let Some(utf8) = norm.as_os_str().to_str() {
            if case_insensitive {
                format!("u:{}", utf8.to_lowercase())
            } else {
                format!("u:{utf8}")
            }
        } else {
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStrExt;
                let raw = norm.as_os_str().as_bytes();
                if case_insensitive {
                    let folded: Vec<u8> = raw.iter().map(u8::to_ascii_lowercase).collect();
                    format!("b:{}", hex_lower(&folded))
                } else {
                    format!("b:{}", hex_lower(raw))
                }
            }
            #[cfg(not(unix))]
            {
                let s = norm.to_string_lossy();
                if case_insensitive {
                    format!("u:{}", s.to_lowercase())
                } else {
                    format!("u:{s}")
                }
            }
        }
    }
}

fn is_path_within_root(target: &Path, canon_root: &Path) -> bool {
    #[cfg(windows)]
    {
        let (t, r) = (target.to_string_lossy(), canon_root.to_string_lossy());
        bt_sys::fs::normalize_win_dos_path(&t) == bt_sys::fs::normalize_win_dos_path(&r)
            || bt_sys::fs::is_win_final_path_within_root(&t, &r)
    }
    #[cfg(not(windows))]
    {
        normalize_lexical_path(target).starts_with(normalize_lexical_path(canon_root))
    }
}

fn clean_display_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    {
        if let Some(unc) = raw
            .strip_prefix(r"\\?\UNC\")
            .or_else(|| raw.strip_prefix(r"\\?\unc\"))
        {
            return format!(r"\\{unc}");
        }
        if let Some(rest) = raw.strip_prefix(r"\\?\") {
            return rest.to_owned();
        }
    }
    raw.into_owned()
}

fn modified_unix_secs(meta: &std::fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs())
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        if let (Some(&hi), Some(&lo)) =
            (HEX.get(usize::from(b >> 4)), HEX.get(usize::from(b & 0x0f)))
        {
            out.push(char::from(hi));
            out.push(char::from(lo));
        }
    }
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b.iter()).fold(0_u8, |d, (x, y)| d | (x ^ y)) == 0
}

#[cfg(test)]
mod m9_tests {
    use super::*;

    #[test]
    fn canonical_path_key_case_folds_when_case_insensitive() {
        let a = Path::new("/tmp/root/Movie.2026.MKV");
        let b = Path::new("/tmp/root/movie.2026.mkv");
        assert_eq!(
            canonical_path_key_with_case(a, true),
            canonical_path_key_with_case(b, true)
        );
        #[cfg(not(windows))]
        assert_ne!(
            canonical_path_key_with_case(a, false),
            canonical_path_key_with_case(b, false)
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_non_utf8_paths_have_lossless_distinct_keys() {
        use std::os::unix::ffi::OsStrExt;
        let base = Path::new("/tmp/non_utf8_root");
        let p1 = base.join(OsStr::from_bytes(b"file_\xff.bin"));
        let p2 = base.join(OsStr::from_bytes(b"file_\xfe.bin"));
        let k1 = canonical_path_key_with_case(&p1, false);
        let k2 = canonical_path_key_with_case(&p2, false);
        assert_ne!(
            k1, k2,
            "distinct non-UTF-8 bytes must not collide via U+FFFD"
        );
        assert_ne!(
            canonical_path_key_with_case(&p1, true),
            canonical_path_key_with_case(&p2, true)
        );
    }
}
