//! Link-preserving cluster file identity queries and cross-OS relocation.
//!
//! Strictly local filesystem metadata only (never exposed over BitTorrent wire,
//! tracker, or DHT protocol messages).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use sha2::{Digest as _, Sha256};

use crate::backend::{read_exact_positional, write_vectored_positional};
use crate::path::{
    canonicalize_save_root, create_new_confined_file, io_to_disk, is_symlink_or_reparse,
    map_open_err, open_confined_file, remove_confined_file,
    rename_confined_file_noreplace_or_exdev, resolve_confined_path, validate_relative_path,
};
use crate::{BLOCK_SIZE, DiskError, MAX_IOV};

/// Comparable local file identity key `(device_id, file_id)` without link count.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileIdentityKey {
    pub device_id: u64,
    pub file_id: u128,
}

/// Safe local OS file identity `(device_id, file_id, link_count)` for cluster safety checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileIdentity {
    pub device_id: u64,
    pub file_id: u128,
    pub link_count: u64,
}

impl FileIdentity {
    /// Constructs a [`FileIdentity`] from OS device/volume ID, file ID, and link count.
    #[must_use]
    pub const fn new(device_id: u64, file_id: u128, link_count: u64) -> Self {
        Self {
            device_id,
            file_id,
            link_count,
        }
    }

    /// Returns the comparable `(device_id, file_id)` key without `link_count`.
    #[must_use]
    pub const fn key(&self) -> FileIdentityKey {
        FileIdentityKey {
            device_id: self.device_id,
            file_id: self.file_id,
        }
    }

    /// Splits the 128-bit file identifier into `(low_u64, high_u64)` words.
    #[must_use]
    pub const fn file_id_parts(&self) -> (u64, u64) {
        let [
            b0,
            b1,
            b2,
            b3,
            b4,
            b5,
            b6,
            b7,
            b8,
            b9,
            b10,
            b11,
            b12,
            b13,
            b14,
            b15,
        ] = self.file_id.to_le_bytes();
        let low = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
        let high = u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]);
        (low, high)
    }

    /// Returns `true` when both identities refer to the same file on the same device/volume.
    #[must_use]
    pub const fn same_identity(&self, other: &Self) -> bool {
        self.device_id == other.device_id && self.file_id == other.file_id
    }

    /// Returns `true` when both identities reside on the same filesystem device or volume.
    #[must_use]
    pub const fn same_device(&self, other: &Self) -> bool {
        self.device_id == other.device_id
    }

    /// Returns `true` when `link_count > 1`.
    #[must_use]
    pub const fn is_hardlinked(&self) -> bool {
        self.link_count > 1
    }
}

impl From<bt_sys::fs_identity::OsFileIdentity> for FileIdentity {
    fn from(os_id: bt_sys::fs_identity::OsFileIdentity) -> Self {
        Self {
            device_id: os_id.device_id,
            file_id: os_id.file_id,
            link_count: os_id.link_count,
        }
    }
}

/// One source-to-destination file mapping in a link-preserving cluster relocation batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClusterRelocateEntry {
    pub src_root: PathBuf,
    pub src_rel_path: String,
    pub dst_root: PathBuf,
    pub dst_rel_path: String,
}

/// Behavior controls for [`relocate_cluster_files`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClusterRelocateOptions {
    pub sparse: bool,
    pub force_cross_volume_copy: bool,
    pub prune_empty_src_dirs: bool,
}

impl Default for ClusterRelocateOptions {
    fn default() -> Self {
        Self {
            sparse: true,
            force_cross_volume_copy: false,
            prune_empty_src_dirs: true,
        }
    }
}

/// Summary counters returned by [`relocate_cluster_files`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClusterRelocateReport {
    pub unique_identities: usize,
    pub same_volume_linked: usize,
    pub same_volume_renamed: usize,
    pub cross_volume_copied: usize,
    pub cross_volume_linked: usize,
    pub unchanged: usize,
    pub bytes_copied: u64,
}

/// Structured detail identifying committed destination files vs. source files whose post-commit
/// unlink failed during [`relocate_cluster_files`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartialUnlinkFailure {
    pub committed_destinations: Vec<String>,
    pub failed_source_unlinks: Vec<(String, String)>,
}

impl PartialUnlinkFailure {
    /// Formats a structured diagnostic message listing committed destinations and failed unlinks.
    #[must_use]
    pub fn format_message(&self) -> String {
        format!(
            "post-commit source unlink failed; committed_destinations={:?}; failed_source_unlinks={:?}",
            self.committed_destinations, self.failed_source_unlinks
        )
    }
}

/// Queries the local file identity of a regular file strictly confined inside `root`.
pub fn query_file_identity(root: &Path, rel_path: &str) -> Result<FileIdentity, DiskError> {
    let segments = validate_relative_path(rel_path)?;
    if let Ok(meta) = std::fs::symlink_metadata(root)
        && is_symlink_or_reparse(&meta, root)
    {
        return Err(DiskError::PathConfinementViolation(format!(
            "save root is a symlink/reparse point: {}",
            root.display()
        )));
    }
    let canon_root = canonicalize_save_root(root, false)?;
    let Some((file_name, dir_segments)) = segments.split_last() else {
        return Err(DiskError::PathConfinementViolation(rel_path.to_owned()));
    };
    let dir_os: Vec<&OsStr> = dir_segments
        .iter()
        .map(|s| OsStr::new(s.as_str()))
        .collect();
    bt_sys::fs_identity::query_file_identity_confined(
        &canon_root,
        &dir_os,
        OsStr::new(file_name.as_str()),
    )
    .map(FileIdentity::from)
    .map_err(map_open_err)
}

/// Queries the local file identity of `(root, rel_path)` after verifying `root` is strictly
/// confined within one of `approved_roots` with no symlink or reparse components.
pub fn query_file_identity_confined_roots(
    approved_roots: &[PathBuf],
    root: &Path,
    rel_path: &str,
) -> Result<FileIdentity, DiskError> {
    let canon_approved = resolve_approved_roots(approved_roots)?;
    let canon_root = resolve_confined_cluster_root(root, &canon_approved, false)?;
    query_file_identity(&canon_root, rel_path)
}

/// Returns `true` when `(root_a, rel_a)` and `(root_b, rel_b)` refer to the same underlying file.
pub fn same_file_identity(
    root_a: &Path,
    rel_a: &str,
    root_b: &Path,
    rel_b: &str,
) -> Result<bool, DiskError> {
    let id_a = query_file_identity(root_a, rel_a)?;
    let id_b = query_file_identity(root_b, rel_b)?;
    Ok(id_a.same_identity(&id_b))
}

/// Queries the OS device / volume identifier of directory `root` without following symlinks.
pub fn query_root_device_id(root: &Path, create_if_missing: bool) -> Result<u64, DiskError> {
    if let Ok(meta) = std::fs::symlink_metadata(root)
        && is_symlink_or_reparse(&meta, root)
    {
        return Err(DiskError::PathConfinementViolation(format!(
            "root directory is a symlink/reparse point: {}",
            root.display()
        )));
    }
    let canon = canonicalize_save_root(root, create_if_missing)?;
    bt_sys::fs_identity::query_dir_device_id(&canon).map_err(map_open_err)
}

/// Creates a confined hard link from `(src_root, src_rel)` to `(dst_root, dst_rel)` without
/// replacing an existing destination.
pub fn hardlink_confined_file(
    src_root: &Path,
    src_rel: &str,
    dst_root: &Path,
    dst_rel: &str,
) -> Result<(), DiskError> {
    let src_segments = validate_relative_path(src_rel)?;
    let dst_segments = validate_relative_path(dst_rel)?;
    let src_canon = canonicalize_non_symlink_root(src_root, false)?;
    let dst_canon = canonicalize_non_symlink_root(dst_root, true)?;
    hardlink_confined_io(&src_canon, &src_segments, &dst_canon, &dst_segments).map_err(map_open_err)
}

/// Relocates a cluster of files across confined sibling save roots inside `approved_roots`,
/// preserving hard links on same-volume moves and deduplicating sibling links on cross-volume copies.
///
/// Never clobbers existing destination files and rolls back staged destinations if any step fails.
pub fn relocate_cluster_files(
    approved_roots: &[PathBuf],
    entries: &[ClusterRelocateEntry],
    options: ClusterRelocateOptions,
) -> Result<ClusterRelocateReport, DiskError> {
    relocate_cluster_files_with_hook(approved_roots, entries, options, |_| Ok(()))
}

fn canonicalize_non_symlink_root(root: &Path, create: bool) -> Result<PathBuf, DiskError> {
    if let Ok(meta) = std::fs::symlink_metadata(root)
        && is_symlink_or_reparse(&meta, root)
    {
        return Err(DiskError::PathConfinementViolation(format!(
            "root directory is a symlink/reparse point: {}",
            root.display()
        )));
    }
    canonicalize_save_root(root, create)
}

fn hardlink_confined_io(
    src_canon: &Path,
    src_segments: &[String],
    dst_canon: &Path,
    dst_segments: &[String],
) -> std::io::Result<()> {
    let (Some((src_name, src_dirs)), Some((dst_name, dst_dirs))) =
        (src_segments.split_last(), dst_segments.split_last())
    else {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "empty relative path",
        ));
    };
    let src_os_dirs: Vec<&OsStr> = src_dirs.iter().map(|s| OsStr::new(s.as_str())).collect();
    let dst_os_dirs: Vec<&OsStr> = dst_dirs.iter().map(|s| OsStr::new(s.as_str())).collect();
    bt_sys::fs_identity::hardlink_confined_noreplace(
        src_canon,
        &src_os_dirs,
        OsStr::new(src_name.as_str()),
        dst_canon,
        &dst_os_dirs,
        OsStr::new(dst_name.as_str()),
    )
}

fn path_key(path: &Path) -> String {
    #[cfg(windows)]
    {
        bt_sys::fs::normalize_win_dos_path(&path.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        path.to_string_lossy().into_owned()
    }
}

fn is_dir_within_root(target_canon: &Path, approved_canon: &Path) -> bool {
    #[cfg(windows)]
    {
        let t = target_canon.to_string_lossy();
        let r = approved_canon.to_string_lossy();
        bt_sys::fs::normalize_win_dos_path(&t) == bt_sys::fs::normalize_win_dos_path(&r)
            || bt_sys::fs::is_win_final_path_within_root(&t, &r)
    }
    #[cfg(not(windows))]
    {
        target_canon == approved_canon || target_canon.starts_with(approved_canon)
    }
}

fn resolve_approved_roots(approved_roots: &[PathBuf]) -> Result<Vec<PathBuf>, DiskError> {
    if approved_roots.is_empty() {
        return Err(DiskError::PathConfinementViolation(
            "approved_roots cannot be empty".to_owned(),
        ));
    }
    let mut resolved = Vec::new();
    for raw in approved_roots {
        if raw.as_os_str().is_empty() || raw.components().any(|c| matches!(c, Component::ParentDir))
        {
            return Err(DiskError::PathConfinementViolation(format!(
                "invalid approved root: {}",
                raw.display()
            )));
        }
        match std::fs::symlink_metadata(raw) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta, raw) || !meta.is_dir() {
                    return Err(DiskError::PathConfinementViolation(format!(
                        "approved root is symlink/reparse or non-directory: {}",
                        raw.display()
                    )));
                }
                let canon = std::fs::canonicalize(raw).map_err(io_to_disk)?;
                if !canon.is_dir() {
                    return Err(DiskError::PathConfinementViolation(format!(
                        "canonical approved root is not a directory: {}",
                        canon.display()
                    )));
                }
                resolved.push(canon);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(io_to_disk(err)),
        }
    }
    if resolved.is_empty() {
        return Err(DiskError::MissingFiles(
            "no existing approved save roots".to_owned(),
        ));
    }
    Ok(resolved)
}

fn find_matching_approved_root(canon_dir: &Path, canon_approved: &[PathBuf]) -> Option<PathBuf> {
    canon_approved
        .iter()
        .find(|approved| is_dir_within_root(canon_dir, approved))
        .cloned()
}

fn verify_ancestors_below_approved_non_symlink(
    existing_ancestor: &Path,
    matched_approved: &Path,
) -> Result<(), DiskError> {
    let mut cur = existing_ancestor;
    loop {
        let canon_cur = std::fs::canonicalize(cur).map_err(io_to_disk)?;
        if path_key(&canon_cur) == path_key(matched_approved) {
            return Ok(());
        }
        let meta = std::fs::symlink_metadata(cur).map_err(io_to_disk)?;
        if is_symlink_or_reparse(&meta, cur) || !meta.is_dir() {
            return Err(DiskError::PathConfinementViolation(format!(
                "intermediate directory component is symlink/reparse: {}",
                cur.display()
            )));
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent.as_os_str().is_empty() {
            break;
        }
        cur = parent;
    }
    Ok(())
}

fn split_existing_ancestor_and_suffix(
    raw_root: &Path,
) -> Result<(PathBuf, Vec<OsString>), DiskError> {
    if raw_root.as_os_str().is_empty()
        || raw_root
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(DiskError::PathConfinementViolation(format!(
            "invalid cluster root path: {}",
            raw_root.display()
        )));
    }

    let mut suffix_rev: Vec<OsString> = Vec::new();
    let mut cur = raw_root.to_path_buf();
    loop {
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta, &cur) || !meta.is_dir() {
                    return Err(DiskError::PathConfinementViolation(format!(
                        "cluster root component is symlink/reparse or non-directory: {}",
                        cur.display()
                    )));
                }
                suffix_rev.reverse();
                return Ok((cur, suffix_rev));
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let Some(name) = cur.file_name().map(OsStr::to_os_string) else {
                    return Err(DiskError::PathConfinementViolation(format!(
                        "cluster root has no existing approved ancestor: {}",
                        raw_root.display()
                    )));
                };
                suffix_rev.push(name);
                let Some(parent) = cur.parent() else {
                    return Err(DiskError::PathConfinementViolation(format!(
                        "cluster root has no existing approved ancestor: {}",
                        raw_root.display()
                    )));
                };
                if parent.as_os_str().is_empty() {
                    cur = PathBuf::from(".");
                } else {
                    cur = parent.to_path_buf();
                }
            }
            Err(err) => return Err(io_to_disk(err)),
        }
    }
}

/// Verifies `raw_root` lies strictly inside `canon_approved` without creating directories yet.
fn verify_cluster_root_confined(
    raw_root: &Path,
    canon_approved: &[PathBuf],
    must_exist: bool,
) -> Result<(Option<PathBuf>, PathBuf, Vec<OsString>), DiskError> {
    let (existing_ancestor, suffix) = split_existing_ancestor_and_suffix(raw_root)?;
    if must_exist && !suffix.is_empty() {
        return Err(DiskError::MissingFiles(raw_root.display().to_string()));
    }
    let canon_ancestor = std::fs::canonicalize(&existing_ancestor).map_err(io_to_disk)?;
    let Some(matched_approved) = find_matching_approved_root(&canon_ancestor, canon_approved)
    else {
        return Err(DiskError::PathConfinementViolation(format!(
            "root '{}' is outside approved_save_roots",
            raw_root.display()
        )));
    };
    verify_ancestors_below_approved_non_symlink(&existing_ancestor, &matched_approved)?;
    for seg in &suffix {
        bt_sys::fs::validate_single_confined_segment(seg).map_err(map_open_err)?;
    }
    let existing_opt = if suffix.is_empty() {
        Some(canon_ancestor.clone())
    } else {
        None
    };
    Ok((existing_opt, canon_ancestor, suffix))
}

fn resolve_confined_cluster_root(
    raw_root: &Path,
    canon_approved: &[PathBuf],
    create_if_missing: bool,
) -> Result<PathBuf, DiskError> {
    let (existing_opt, mut cur, suffix) =
        verify_cluster_root_confined(raw_root, canon_approved, !create_if_missing)?;
    if let Some(canon) = existing_opt {
        return Ok(canon);
    }
    for seg in suffix {
        cur.push(&seg);
        match std::fs::create_dir(&cur) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
            Err(err) => return Err(io_to_disk(err)),
        }
        let meta = std::fs::symlink_metadata(&cur).map_err(io_to_disk)?;
        if is_symlink_or_reparse(&meta, &cur) || !meta.is_dir() {
            return Err(DiskError::PathConfinementViolation(format!(
                "created or raced directory is symlink/reparse: {}",
                cur.display()
            )));
        }
    }
    let canon_final = std::fs::canonicalize(&cur).map_err(io_to_disk)?;
    if find_matching_approved_root(&canon_final, canon_approved).is_none() {
        return Err(DiskError::PathConfinementViolation(format!(
            "resolved root '{}' escaped approved_save_roots",
            canon_final.display()
        )));
    }
    Ok(canon_final)
}

#[derive(Clone)]
struct PlannedRelocateItem {
    src_canon_root: PathBuf,
    src_rel: String,
    src_segments: Vec<String>,
    src_identity: FileIdentity,
    dst_raw_root: PathBuf,
    dst_canon_root: PathBuf,
    dst_rel: String,
    dst_segments: Vec<String>,
    dst_device_id: u64,
}

enum RollbackAction {
    RemoveCreated {
        root: PathBuf,
        rel: String,
    },
    RenameBack {
        src_root: PathBuf,
        src_rel: String,
        dst_root: PathBuf,
        dst_rel: String,
    },
}

fn rel_key(root: &Path, rel: &str) -> String {
    format!("{}\0{rel}", path_key(root))
}

fn prune_empty_parent_dirs(canon_root: &Path, rel_path: &str) {
    let Ok(segments) = validate_relative_path(rel_path) else {
        return;
    };
    let mut depth = segments.len().saturating_sub(1);
    while depth > 0 {
        let mut dir = canon_root.to_path_buf();
        for seg in segments.iter().take(depth) {
            dir.push(seg);
        }
        if dir == canon_root {
            break;
        }
        match std::fs::symlink_metadata(&dir) {
            Ok(meta) if !is_symlink_or_reparse(&meta, &dir) && meta.file_type().is_dir() => {
                if std::fs::remove_dir(&dir).is_err() {
                    break;
                }
            }
            _ => break,
        }
        depth = depth.saturating_sub(1);
    }
}

fn verified_copy_file(src_file: &File, dst_file: &File, sparse: bool) -> Result<u64, DiskError> {
    let total_len = src_file.metadata().map_err(io_to_disk)?.len();
    if sparse {
        let _ = bt_sys::fs::try_set_sparse(dst_file);
    }
    if total_len > 0 {
        dst_file.set_len(total_len).map_err(io_to_disk)?;
    }

    const CHUNK: usize = MAX_IOV * BLOCK_SIZE;
    let mut buf = vec![0_u8; CHUNK];
    let mut src_hasher = Sha256::new();
    let mut offset = 0_u64;

    while offset < total_len {
        let remain = total_len.saturating_sub(offset);
        let to_read = usize::try_from(remain).unwrap_or(CHUNK).min(CHUNK);
        let Some(slice) = buf.get_mut(..to_read) else {
            break;
        };
        read_exact_positional(src_file, offset, slice)?;
        src_hasher.update(&*slice);
        if !sparse || slice.iter().any(|&b| b != 0) {
            let _ = write_vectored_positional(dst_file, offset, &[slice])?;
        }
        offset = offset.saturating_add(u64::try_from(to_read).unwrap_or(0));
    }

    dst_file.sync_data().map_err(io_to_disk)?;

    let dst_len = dst_file.metadata().map_err(io_to_disk)?.len();
    if dst_len != total_len {
        return Err(DiskError::Io {
            kind: ErrorKind::InvalidData,
            message: format!(
                "cross-volume copy size mismatch: expected {total_len} bytes, got {dst_len}"
            ),
        });
    }

    let mut dst_hasher = Sha256::new();
    let mut verify_offset = 0_u64;
    while verify_offset < total_len {
        let remain = total_len.saturating_sub(verify_offset);
        let to_read = usize::try_from(remain).unwrap_or(CHUNK).min(CHUNK);
        let Some(slice) = buf.get_mut(..to_read) else {
            break;
        };
        read_exact_positional(dst_file, verify_offset, slice)?;
        dst_hasher.update(&*slice);
        verify_offset = verify_offset.saturating_add(u64::try_from(to_read).unwrap_or(0));
    }

    if src_hasher.finalize() != dst_hasher.finalize() {
        return Err(DiskError::Io {
            kind: ErrorKind::InvalidData,
            message: "cross-volume copy verification checksum mismatch".to_owned(),
        });
    }

    Ok(total_len)
}

fn best_effort_motw(dst_canon_root: &Path, dst_rel: &str) {
    if let Ok((_, dst_full)) = resolve_confined_path(dst_canon_root, dst_rel, false) {
        let _ = bt_sys::fs::apply_url_free_motw(&dst_full);
    }
}

pub(crate) fn relocate_cluster_files_with_hook(
    approved_roots: &[PathBuf],
    entries: &[ClusterRelocateEntry],
    options: ClusterRelocateOptions,
    mut on_after_stage: impl FnMut(usize) -> Result<(), DiskError>,
) -> Result<ClusterRelocateReport, DiskError> {
    let mut report = ClusterRelocateReport::default();
    let canon_approved = resolve_approved_roots(approved_roots)?;
    if entries.is_empty() {
        return Ok(report);
    }

    let mut seen_exact_pairs = BTreeSet::new();
    let mut dst_targets: BTreeMap<String, String> = BTreeMap::new();
    let mut planned: Vec<PlannedRelocateItem> = Vec::new();

    for entry in entries {
        let src_segments = validate_relative_path(&entry.src_rel_path)?;
        let dst_segments = validate_relative_path(&entry.dst_rel_path)?;
        let src_canon_root =
            resolve_confined_cluster_root(&entry.src_root, &canon_approved, false)?;
        let (existing_dst_opt, _, _) =
            verify_cluster_root_confined(&entry.dst_root, &canon_approved, false)?;

        let src_identity = query_file_identity(&src_canon_root, &entry.src_rel_path)?;

        let src_k = rel_key(&src_canon_root, &entry.src_rel_path);
        let projected_dst_key = if let Some(ref canon_dst) = existing_dst_opt {
            rel_key(canon_dst, &entry.dst_rel_path)
        } else {
            format!("{}\0{}", path_key(&entry.dst_root), entry.dst_rel_path)
        };

        if let Some(ref canon_dst) = existing_dst_opt
            && path_key(&src_canon_root) == path_key(canon_dst)
            && entry.src_rel_path == entry.dst_rel_path
        {
            if seen_exact_pairs.insert(format!("{src_k}\x01{projected_dst_key}")) {
                report.unchanged = report.unchanged.saturating_add(1);
            }
            continue;
        }

        if let Some(ref canon_dst) = existing_dst_opt {
            match resolve_confined_path(canon_dst, &entry.dst_rel_path, false) {
                Ok((_, dst_full)) => {
                    if std::fs::symlink_metadata(&dst_full).is_ok() {
                        return Err(DiskError::Io {
                            kind: ErrorKind::AlreadyExists,
                            message: format!("destination already exists: {}", dst_full.display()),
                        });
                    }
                }
                Err(DiskError::MissingFiles(_)) => {}
                Err(err) => return Err(err),
            }
        }

        let exact_pair = format!("{src_k}\x01{projected_dst_key}");
        if !seen_exact_pairs.insert(exact_pair) {
            continue;
        }

        if let Some(prev_src) = dst_targets.get(&projected_dst_key) {
            if prev_src != &src_k {
                return Err(DiskError::Io {
                    kind: ErrorKind::AlreadyExists,
                    message: format!(
                        "multiple distinct source files target destination {}",
                        entry.dst_rel_path
                    ),
                });
            }
        } else {
            dst_targets.insert(projected_dst_key, src_k);
        }

        planned.push(PlannedRelocateItem {
            src_canon_root,
            src_rel: entry.src_rel_path.clone(),
            src_segments,
            src_identity,
            dst_raw_root: entry.dst_root.clone(),
            dst_canon_root: existing_dst_opt.unwrap_or_default(),
            dst_rel: entry.dst_rel_path.clone(),
            dst_segments,
            dst_device_id: 0,
        });
    }

    if planned.is_empty() {
        return Ok(report);
    }

    let mut dst_root_cache: BTreeMap<String, (PathBuf, u64)> = BTreeMap::new();
    for item in &mut planned {
        let raw_k = path_key(&item.dst_raw_root);
        let (canon_dst, dev_id) = if let Some(cached) = dst_root_cache.get(&raw_k) {
            cached.clone()
        } else {
            let canon_dst =
                resolve_confined_cluster_root(&item.dst_raw_root, &canon_approved, true)?;
            let dev_id = query_root_device_id(&canon_dst, false)?;
            dst_root_cache.insert(raw_k, (canon_dst.clone(), dev_id));
            (canon_dst, dev_id)
        };
        item.dst_canon_root = canon_dst;
        item.dst_device_id = dev_id;
    }

    // Re-check canonical destination collisions now that all `dst_canon_root`s are canonicalized.
    let mut canon_dst_targets: BTreeMap<String, String> = BTreeMap::new();
    let mut deduped_planned: Vec<PlannedRelocateItem> = Vec::with_capacity(planned.len());
    let mut seen_canon_pairs = BTreeSet::new();
    for item in planned {
        let src_k = rel_key(&item.src_canon_root, &item.src_rel);
        let dst_k = rel_key(&item.dst_canon_root, &item.dst_rel);
        if path_key(&item.src_canon_root) == path_key(&item.dst_canon_root)
            && item.src_rel == item.dst_rel
        {
            if seen_canon_pairs.insert(format!("{src_k}\x01{dst_k}")) {
                report.unchanged = report.unchanged.saturating_add(1);
            }
            continue;
        }
        if !seen_canon_pairs.insert(format!("{src_k}\x01{dst_k}")) {
            continue;
        }
        if let Some(prev_src) = canon_dst_targets.get(&dst_k) {
            if prev_src != &src_k {
                return Err(DiskError::Io {
                    kind: ErrorKind::AlreadyExists,
                    message: format!("conflicting cluster destination: {}", item.dst_rel),
                });
            }
        } else {
            canon_dst_targets.insert(dst_k, src_k);
        }
        match resolve_confined_path(&item.dst_canon_root, &item.dst_rel, false) {
            Ok((_, dst_full)) => {
                if std::fs::symlink_metadata(&dst_full).is_ok() {
                    return Err(DiskError::Io {
                        kind: ErrorKind::AlreadyExists,
                        message: format!("destination already exists: {}", dst_full.display()),
                    });
                }
            }
            Err(DiskError::MissingFiles(_)) => {}
            Err(err) => return Err(err),
        }
        deduped_planned.push(item);
    }

    if deduped_planned.is_empty() {
        return Ok(report);
    }

    let mut groups: BTreeMap<FileIdentityKey, Vec<PlannedRelocateItem>> = BTreeMap::new();
    for item in deduped_planned {
        groups
            .entry(item.src_identity.key())
            .or_default()
            .push(item);
    }
    report.unique_identities = groups.len();

    let mut rollback_actions: Vec<RollbackAction> = Vec::new();
    let mut sources_to_unlink: Vec<(PathBuf, String)> = Vec::new();
    let mut stage_idx = 0_usize;

    let stage_result: Result<(), DiskError> = (|| {
        for (src_key, items) in groups {
            let mut same_vol = Vec::new();
            let mut cross_vol = Vec::new();
            for item in items {
                if !options.force_cross_volume_copy && item.dst_device_id == src_key.device_id {
                    same_vol.push(item);
                } else {
                    cross_vol.push(item);
                }
            }

            for item in same_vol {
                match hardlink_confined_io(
                    &item.src_canon_root,
                    &item.src_segments,
                    &item.dst_canon_root,
                    &item.dst_segments,
                ) {
                    Ok(()) => {
                        rollback_actions.push(RollbackAction::RemoveCreated {
                            root: item.dst_canon_root.clone(),
                            rel: item.dst_rel.clone(),
                        });
                        let dst_id = query_file_identity(&item.dst_canon_root, &item.dst_rel)?;
                        if dst_id.key() != src_key {
                            return Err(DiskError::PathConfinementViolation(format!(
                                "linked destination identity mismatch for {}",
                                item.dst_rel
                            )));
                        }
                        sources_to_unlink.push((item.src_canon_root, item.src_rel));
                        report.same_volume_linked = report.same_volume_linked.saturating_add(1);
                    }
                    Err(err) if bt_sys::fs::is_cross_device_error(&err) => {
                        cross_vol.push(item);
                    }
                    Err(err) if bt_sys::fs_identity::is_hardlink_unsupported_error(&err) => {
                        let renamed = rename_confined_file_noreplace_or_exdev(
                            &item.src_canon_root,
                            &item.src_rel,
                            &item.dst_canon_root,
                            &item.dst_rel,
                        )?;
                        if renamed {
                            rollback_actions.push(RollbackAction::RenameBack {
                                src_root: item.src_canon_root,
                                src_rel: item.src_rel,
                                dst_root: item.dst_canon_root,
                                dst_rel: item.dst_rel,
                            });
                            report.same_volume_renamed =
                                report.same_volume_renamed.saturating_add(1);
                        } else {
                            cross_vol.push(item);
                        }
                    }
                    Err(err) => return Err(map_open_err(err)),
                }
                on_after_stage(stage_idx)?;
                stage_idx = stage_idx.saturating_add(1);
            }

            let mut by_dst_dev: BTreeMap<u64, Vec<PlannedRelocateItem>> = BTreeMap::new();
            for item in cross_vol {
                by_dst_dev.entry(item.dst_device_id).or_default().push(item);
            }

            for (_dst_dev, vol_items) in by_dst_dev {
                let mut iter = vol_items.into_iter();
                let Some(primary) = iter.next() else {
                    continue;
                };

                let (src_file, _) =
                    open_confined_file(&primary.src_canon_root, &primary.src_rel, false, false)?;
                let dst_file = create_new_confined_file(&primary.dst_canon_root, &primary.dst_rel)?;
                rollback_actions.push(RollbackAction::RemoveCreated {
                    root: primary.dst_canon_root.clone(),
                    rel: primary.dst_rel.clone(),
                });
                let copied_bytes = verified_copy_file(&src_file, &dst_file, options.sparse)?;
                drop(dst_file);
                drop(src_file);
                best_effort_motw(&primary.dst_canon_root, &primary.dst_rel);

                let primary_dst_id =
                    query_file_identity(&primary.dst_canon_root, &primary.dst_rel)?;
                sources_to_unlink.push((primary.src_canon_root.clone(), primary.src_rel.clone()));
                report.cross_volume_copied = report.cross_volume_copied.saturating_add(1);
                report.bytes_copied = report.bytes_copied.saturating_add(copied_bytes);
                on_after_stage(stage_idx)?;
                stage_idx = stage_idx.saturating_add(1);

                for sibling in iter {
                    match hardlink_confined_io(
                        &primary.dst_canon_root,
                        &primary.dst_segments,
                        &sibling.dst_canon_root,
                        &sibling.dst_segments,
                    ) {
                        Ok(()) => {
                            rollback_actions.push(RollbackAction::RemoveCreated {
                                root: sibling.dst_canon_root.clone(),
                                rel: sibling.dst_rel.clone(),
                            });
                            let sib_id =
                                query_file_identity(&sibling.dst_canon_root, &sibling.dst_rel)?;
                            if !sib_id.same_identity(&primary_dst_id) {
                                return Err(DiskError::PathConfinementViolation(format!(
                                    "cross-volume sibling link mismatch for {}",
                                    sibling.dst_rel
                                )));
                            }
                            sources_to_unlink.push((sibling.src_canon_root, sibling.src_rel));
                            report.cross_volume_linked =
                                report.cross_volume_linked.saturating_add(1);
                        }
                        Err(err) if bt_sys::fs_identity::is_hardlink_unsupported_error(&err) => {
                            let (sib_src_file, _) = open_confined_file(
                                &sibling.src_canon_root,
                                &sibling.src_rel,
                                false,
                                false,
                            )?;
                            let sib_dst_file = create_new_confined_file(
                                &sibling.dst_canon_root,
                                &sibling.dst_rel,
                            )?;
                            rollback_actions.push(RollbackAction::RemoveCreated {
                                root: sibling.dst_canon_root.clone(),
                                rel: sibling.dst_rel.clone(),
                            });
                            let sib_copied =
                                verified_copy_file(&sib_src_file, &sib_dst_file, options.sparse)?;
                            drop(sib_dst_file);
                            drop(sib_src_file);
                            best_effort_motw(&sibling.dst_canon_root, &sibling.dst_rel);
                            sources_to_unlink.push((sibling.src_canon_root, sibling.src_rel));
                            report.cross_volume_copied =
                                report.cross_volume_copied.saturating_add(1);
                            report.bytes_copied = report.bytes_copied.saturating_add(sib_copied);
                        }
                        Err(err) => return Err(map_open_err(err)),
                    }
                    on_after_stage(stage_idx)?;
                    stage_idx = stage_idx.saturating_add(1);
                }
            }
        }
        Ok(())
    })();

    if let Err(err) = stage_result {
        for action in rollback_actions.into_iter().rev() {
            match action {
                RollbackAction::RemoveCreated { root, rel } => {
                    let _ = remove_confined_file(&root, &rel);
                    prune_empty_parent_dirs(&root, &rel);
                }
                RollbackAction::RenameBack {
                    src_root,
                    src_rel,
                    dst_root,
                    dst_rel,
                } => {
                    let _ = rename_confined_file_noreplace_or_exdev(
                        &dst_root, &dst_rel, &src_root, &src_rel,
                    );
                }
            }
        }
        return Err(err);
    }

    let mut seen_unlinks = BTreeSet::new();
    let mut failed_unlinks: Vec<(String, String)> = Vec::new();
    let mut first_unlink_kind: Option<ErrorKind> = None;
    for (src_root, src_rel) in sources_to_unlink {
        if !seen_unlinks.insert(rel_key(&src_root, &src_rel)) {
            continue;
        }
        if let Err(err) = remove_confined_file(&src_root, &src_rel) {
            if first_unlink_kind.is_none() {
                first_unlink_kind = Some(match &err {
                    DiskError::Io { kind, .. } if *kind != ErrorKind::AlreadyExists => *kind,
                    DiskError::PathConfinementViolation(_) => ErrorKind::PermissionDenied,
                    DiskError::MissingFiles(_) => ErrorKind::NotFound,
                    _ => ErrorKind::Other,
                });
            }
            let src_display = src_root.join(&src_rel).display().to_string();
            failed_unlinks.push((src_display, err.to_string()));
        }
        if options.prune_empty_src_dirs {
            prune_empty_parent_dirs(&src_root, &src_rel);
        }
    }
    if !failed_unlinks.is_empty() {
        let mut committed_destinations = Vec::with_capacity(rollback_actions.len());
        for action in &rollback_actions {
            match action {
                RollbackAction::RemoveCreated { root, rel } => {
                    committed_destinations.push(root.join(rel).display().to_string());
                }
                RollbackAction::RenameBack {
                    dst_root, dst_rel, ..
                } => {
                    committed_destinations.push(dst_root.join(dst_rel).display().to_string());
                }
            }
        }
        let detail = PartialUnlinkFailure {
            committed_destinations,
            failed_source_unlinks: failed_unlinks,
        };
        return Err(DiskError::Io {
            kind: first_unlink_kind.unwrap_or(ErrorKind::Other),
            message: detail.format_message(),
        });
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch_dir(tag: &str) -> PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "bt-disk-cluster-unit-{tag}-{}-{nonce}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        if let Err(e) = std::fs::create_dir_all(&dir) {
            panic!("mkdir scratch failed: {e}");
        }
        dir
    }

    #[test]
    fn file_identity_parts_and_predicates_work_without_overflow() {
        let high_u128 = (u128::from(0x0123_4567_89AB_CDEF_u64) << 64) | 0xFEDC_BA98_7654_3210;
        let id_a = FileIdentity::new(9, high_u128, 2);
        let id_b = FileIdentity::new(9, high_u128, 5);
        let id_c = FileIdentity::new(10, high_u128, 1);

        assert_eq!(
            id_a.file_id_parts(),
            (0xFEDC_BA98_7654_3210, 0x0123_4567_89AB_CDEF)
        );
        assert!(id_a.same_identity(&id_b));
        assert!(id_a.same_device(&id_b));
        assert_eq!(id_a.key(), id_b.key());
        assert!(id_a.is_hardlinked());

        assert!(!id_a.same_identity(&id_c));
        assert!(!id_a.same_device(&id_c));
        assert!(!id_c.is_hardlinked());
    }

    #[test]
    fn mid_batch_failure_rolls_back_staged_links_and_copies() {
        for force_copy in [false, true] {
            let base = scratch_dir(if force_copy {
                "rollback-copy"
            } else {
                "rollback-link"
            });
            let approved = base.join("approved");
            let src_a = approved.join("src_a");
            let src_b = approved.join("src_b");
            let dst_a = approved.join("dst_a");
            let dst_b = approved.join("dst_b");
            std::fs::create_dir_all(&src_a).unwrap_or_else(|e| panic!("mkdir src_a: {e}"));
            std::fs::create_dir_all(&src_b).unwrap_or_else(|e| panic!("mkdir src_b: {e}"));

            std::fs::write(src_a.join("shared.bin"), b"shared-payload-data")
                .unwrap_or_else(|e| panic!("write src_a: {e}"));
            hardlink_confined_file(&src_a, "shared.bin", &src_b, "shared.bin")
                .unwrap_or_else(|e| panic!("hardlink src_b: {e}"));
            let orig_id = query_file_identity(&src_a, "shared.bin")
                .unwrap_or_else(|e| panic!("query orig_id: {e}"));
            assert_eq!(orig_id.link_count, 2);

            let entries = vec![
                ClusterRelocateEntry {
                    src_root: src_a.clone(),
                    src_rel_path: "shared.bin".to_owned(),
                    dst_root: dst_a.clone(),
                    dst_rel_path: "shared.bin".to_owned(),
                },
                ClusterRelocateEntry {
                    src_root: src_b.clone(),
                    src_rel_path: "shared.bin".to_owned(),
                    dst_root: dst_b.clone(),
                    dst_rel_path: "shared.bin".to_owned(),
                },
            ];

            let err = relocate_cluster_files_with_hook(
                std::slice::from_ref(&approved),
                &entries,
                ClusterRelocateOptions {
                    sparse: true,
                    force_cross_volume_copy: force_copy,
                    prune_empty_src_dirs: true,
                },
                |idx| {
                    if idx == 1 {
                        Err(DiskError::OutOfSpace)
                    } else {
                        Ok(())
                    }
                },
            )
            .err()
            .unwrap_or_else(|| panic!("injected error must fail relocate"));
            assert_eq!(err, DiskError::OutOfSpace);

            assert!(!dst_a.join("shared.bin").exists());
            assert!(!dst_b.join("shared.bin").exists());
            let after_a = query_file_identity(&src_a, "shared.bin")
                .unwrap_or_else(|e| panic!("query after_a: {e}"));
            let after_b = query_file_identity(&src_b, "shared.bin")
                .unwrap_or_else(|e| panic!("query after_b: {e}"));
            assert_eq!(after_a.key(), orig_id.key());
            assert_eq!(after_b.key(), orig_id.key());
            assert_eq!(after_a.link_count, 2);
            assert_eq!(
                std::fs::read(src_a.join("shared.bin")).ok().as_deref(),
                Some(b"shared-payload-data".as_slice())
            );
            let _ = std::fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn cross_volume_unlink_failure_reports_committed_destinations_and_failed_unlinks() {
        let base = scratch_dir("partial-unlink");
        let approved = base.join("approved");
        let src_dir = approved.join("src");
        let dst_dir = approved.join("dst");
        std::fs::create_dir_all(&src_dir).unwrap_or_else(|e| panic!("mkdir src: {e}"));
        std::fs::write(src_dir.join("movie.bin"), b"committed-payload")
            .unwrap_or_else(|e| panic!("write src: {e}"));

        let entries = vec![ClusterRelocateEntry {
            src_root: src_dir.clone(),
            src_rel_path: "movie.bin".to_owned(),
            dst_root: dst_dir.clone(),
            dst_rel_path: "movie.bin".to_owned(),
        }];

        let err = relocate_cluster_files_with_hook(
            std::slice::from_ref(&approved),
            &entries,
            ClusterRelocateOptions {
                sparse: true,
                force_cross_volume_copy: true,
                prune_empty_src_dirs: true,
            },
            |_| {
                // Replace the source file with a directory after the destination copy is committed
                // so post-commit `remove_confined_file` fails deterministically on all OSes.
                let src_file = src_dir.join("movie.bin");
                std::fs::remove_file(&src_file)
                    .unwrap_or_else(|e| panic!("remove src for hook: {e}"));
                std::fs::create_dir(&src_file)
                    .unwrap_or_else(|e| panic!("mkdir blocking src: {e}"));
                Ok(())
            },
        )
        .err()
        .unwrap_or_else(|| panic!("post-commit unlink failure must return Err"));

        match err {
            DiskError::Io { kind, message } => {
                assert_ne!(kind, ErrorKind::AlreadyExists);
                assert!(
                    message.contains("committed_destinations="),
                    "missing committed_destinations in error: {message}"
                );
                assert!(
                    message.contains("failed_source_unlinks="),
                    "missing failed_source_unlinks in error: {message}"
                );
                assert!(
                    message.contains("dst") && message.contains("movie.bin"),
                    "committed destination path missing from error: {message}"
                );
                assert!(
                    message.contains("src"),
                    "failed source path missing from error: {message}"
                );
            }
            other => panic!("expected DiskError::Io with structured detail, got {other:?}"),
        }

        // Committed destination file must remain intact.
        assert_eq!(
            std::fs::read(dst_dir.join("movie.bin")).ok().as_deref(),
            Some(b"committed-payload".as_slice())
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
