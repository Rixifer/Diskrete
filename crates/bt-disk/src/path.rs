//! Cross-platform symlink, reparse-point, and path confinement guards.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::DiskError;

/// Maximum directory depth permitted for relative torrent paths.
pub const MAX_PATH_DEPTH: usize = 100;

fn has_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    matches!(
        (bytes.first(), bytes.get(1)),
        (Some(letter), Some(b':')) if letter.is_ascii_alphabetic()
    )
}

/// Validates and decomposes a relative torrent file path into safe path segments.
pub fn validate_relative_path(rel_path: &str) -> Result<Vec<String>, DiskError> {
    if rel_path.is_empty()
        || rel_path.contains('\0')
        || rel_path.starts_with('/')
        || rel_path.starts_with('\\')
        || rel_path.contains('\\')
        || rel_path.contains(':')
        || has_drive_prefix(rel_path)
    {
        return Err(DiskError::PathConfinementViolation(format!(
            "invalid relative path: {rel_path}"
        )));
    }

    let mut segments = Vec::new();
    for raw_seg in rel_path.split('/') {
        if raw_seg.is_empty() || raw_seg == "." || raw_seg == ".." {
            return Err(DiskError::PathConfinementViolation(format!(
                "unsafe path segment in: {rel_path}"
            )));
        }
        if raw_seg.len() > 255
            || raw_seg.chars().any(|c| {
                (c as u32) < 0x20
                    || (c as u32) == 0x7F
                    || bt_metainfo::path::is_forbidden_bidi_or_bom(c)
            })
            || raw_seg.ends_with('.')
            || raw_seg.ends_with(' ')
            || bt_metainfo::path::is_windows_reserved_name(raw_seg)
        {
            return Err(DiskError::PathConfinementViolation(format!(
                "disallowed filename component '{raw_seg}' in: {rel_path}"
            )));
        }
        segments.push(raw_seg.to_owned());
        if segments.len() > MAX_PATH_DEPTH {
            return Err(DiskError::PathConfinementViolation(format!(
                "path depth exceeds {MAX_PATH_DEPTH}: {rel_path}"
            )));
        }
    }

    if segments.is_empty() {
        return Err(DiskError::PathConfinementViolation(rel_path.to_owned()));
    }
    Ok(segments)
}

/// Returns `true` if `metadata` or `path` denotes a symlink or Windows reparse point.
#[must_use]
pub fn is_symlink_or_reparse(metadata: &std::fs::Metadata, path: &Path) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    if std::fs::read_link(path).is_ok() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Ensures `root` exists (creating if requested) and returns its canonicalized `PathBuf`.
pub fn canonicalize_save_root(root: &Path, create_if_missing: bool) -> Result<PathBuf, DiskError> {
    if root.as_os_str().is_empty() {
        return Err(DiskError::PathConfinementViolation(
            "empty save_path".to_owned(),
        ));
    }

    match std::fs::symlink_metadata(root) {
        Ok(meta) => {
            if !meta.is_dir() && !meta.file_type().is_symlink() {
                return Err(DiskError::PathConfinementViolation(format!(
                    "save_path is not a directory: {}",
                    root.display()
                )));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if create_if_missing {
                std::fs::create_dir_all(root).map_err(io_to_disk)?;
            } else {
                return Err(DiskError::MissingFiles(root.display().to_string()));
            }
        }
        Err(err) => return Err(io_to_disk(err)),
    }

    let canon = std::fs::canonicalize(root).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            DiskError::MissingFiles(root.display().to_string())
        } else {
            io_to_disk(err)
        }
    })?;

    if !canon.is_dir() {
        return Err(DiskError::PathConfinementViolation(format!(
            "canonical save_path is not a directory: {}",
            canon.display()
        )));
    }
    Ok(canon)
}

/// Component-by-component walk from `root`, rejecting any symlink, junction, or reparse point.
pub fn resolve_confined_path(
    root: &Path,
    rel_path: &str,
    create_parents: bool,
) -> Result<(PathBuf, PathBuf), DiskError> {
    let segments = validate_relative_path(rel_path)?;
    let canon_root = canonicalize_save_root(root, create_parents)?;
    let mut cur = canon_root.clone();

    let last_idx = segments.len().saturating_sub(1);
    for (idx, seg) in segments.iter().enumerate() {
        cur.push(seg);
        let is_last = idx == last_idx;
        if is_last {
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if is_symlink_or_reparse(&meta, &cur) {
                        return Err(DiskError::PathConfinementViolation(format!(
                            "symlink/reparse target blocked: {}",
                            cur.display()
                        )));
                    }
                    if meta.file_type().is_dir() {
                        return Err(DiskError::PathConfinementViolation(format!(
                            "expected file, found directory: {}",
                            cur.display()
                        )));
                    }
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return Err(io_to_disk(err)),
            }
            if let Some(parent) = cur.parent() {
                let canon_parent = std::fs::canonicalize(parent).map_err(io_to_disk)?;
                if !canon_parent.starts_with(&canon_root) {
                    return Err(DiskError::PathConfinementViolation(format!(
                        "parent escaped save_path: {}",
                        canon_parent.display()
                    )));
                }
            }
        } else {
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if is_symlink_or_reparse(&meta, &cur) {
                        return Err(DiskError::PathConfinementViolation(format!(
                            "directory symlink/reparse blocked: {}",
                            cur.display()
                        )));
                    }
                    if !meta.file_type().is_dir() {
                        return Err(DiskError::PathConfinementViolation(format!(
                            "expected directory component, found file: {}",
                            cur.display()
                        )));
                    }
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    if create_parents {
                        match std::fs::create_dir(&cur) {
                            Ok(()) => {}
                            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                                let meta = std::fs::symlink_metadata(&cur).map_err(io_to_disk)?;
                                if is_symlink_or_reparse(&meta, &cur) || !meta.file_type().is_dir()
                                {
                                    return Err(DiskError::PathConfinementViolation(format!(
                                        "raced directory symlink/reparse blocked: {}",
                                        cur.display()
                                    )));
                                }
                            }
                            Err(e) => return Err(io_to_disk(e)),
                        }
                    } else {
                        return Err(DiskError::MissingFiles(cur.display().to_string()));
                    }
                }
                Err(err) => return Err(io_to_disk(err)),
            }
        }
    }

    Ok((canon_root, cur))
}

/// Validates an internal single-file name at `root` (e.g., per-torrent `.parts` store).
pub fn validate_internal_filename(file_name: &str) -> Result<(), DiskError> {
    if file_name.is_empty()
        || file_name.len() > 255
        || file_name.contains('/')
        || file_name.contains('\\')
        || file_name.contains(':')
        || file_name.contains('\0')
        || file_name == "."
        || file_name == ".."
        || file_name.ends_with('.')
        || file_name.ends_with(' ')
        || file_name.chars().any(|c| {
            (c as u32) < 0x20
                || (c as u32) == 0x7F
                || bt_metainfo::path::is_forbidden_bidi_or_bom(c)
        })
        || bt_metainfo::path::is_windows_reserved_name(file_name)
    {
        return Err(DiskError::PathConfinementViolation(file_name.to_owned()));
    }
    Ok(())
}

/// Checks confinement for an internal single-file name at `root` (e.g., per-torrent `.parts` store).
pub fn resolve_confined_internal_file(
    root: &Path,
    file_name: &str,
    create_root: bool,
) -> Result<PathBuf, DiskError> {
    validate_internal_filename(file_name)?;
    let canon_root = canonicalize_save_root(root, create_root)?;
    let full = canon_root.join(file_name);
    match std::fs::symlink_metadata(&full) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta, &full) || meta.file_type().is_dir() {
                return Err(DiskError::PathConfinementViolation(format!(
                    "internal file is symlink/reparse/dir: {}",
                    full.display()
                )));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(io_to_disk(err)),
    }
    Ok(full)
}

/// Opens a file strictly confined inside `root` using handle-pinned `openat2`/`openat` (`Unix`) or
/// per-segment `FILE_FLAG_OPEN_REPARSE_POINT` + `GetFinalPathNameByHandleW` verification (`Windows`).
///
/// Hard-link policy (enforced by `bt_sys::fs::ConfinedOpenOptions`): a read-only open
/// (`write == false && create == false`) accepts files with `nlink > 1`, so payload files that a
/// media manager or cross-seed tool hardlinked elsewhere keep seeding. Any open that can write or
/// create refuses `nlink > 1` with [`DiskError::PathConfinementViolation`], so a file outside the
/// save root can never be modified through a link planted inside it.
pub fn open_confined_file(
    root: &Path,
    rel_path: &str,
    write: bool,
    create: bool,
) -> Result<(File, bool), DiskError> {
    let opts = bt_sys::fs::ConfinedOpenOptions {
        read: true,
        write,
        create,
        create_new: false,
        truncate: false,
        append: false,
    };
    open_confined_file_with(root, rel_path, opts)
}

/// Exclusively creates a brand-new read/write file strictly confined inside `root`.
///
/// Fails with `DiskError::Io { kind: AlreadyExists, .. }` when anything already exists at
/// `rel_path` (the same error the no-replace rename reports), so an existing file is never
/// opened, truncated or adopted.
pub(crate) fn create_new_confined_file(root: &Path, rel_path: &str) -> Result<File, DiskError> {
    open_confined_file_with(root, rel_path, CREATE_NEW_OPTS).map(|(file, _)| file)
}

/// Exclusively creates a brand-new internal single-file name (such as `.parts`) inside `root`.
///
/// Fails with `DiskError::Io { kind: AlreadyExists, .. }` when the name is already taken.
pub(crate) fn create_new_confined_internal_file(
    root: &Path,
    file_name: &str,
) -> Result<File, DiskError> {
    open_confined_internal_file_with(root, file_name, CREATE_NEW_OPTS).map(|(file, _)| file)
}

const CREATE_NEW_OPTS: bt_sys::fs::ConfinedOpenOptions = bt_sys::fs::ConfinedOpenOptions {
    read: true,
    write: true,
    create: false,
    create_new: true,
    truncate: false,
    append: false,
};

fn open_confined_file_with(
    root: &Path,
    rel_path: &str,
    opts: bt_sys::fs::ConfinedOpenOptions,
) -> Result<(File, bool), DiskError> {
    let create = opts.create || opts.create_new;
    let segments = validate_relative_path(rel_path)?;
    let canon_root = canonicalize_save_root(root, create)?;
    let Some((file_name, dir_segments)) = segments.split_last() else {
        return Err(DiskError::PathConfinementViolation(rel_path.to_owned()));
    };
    let dirs: Vec<&OsStr> = dir_segments
        .iter()
        .map(|s| OsStr::new(s.as_str()))
        .collect();
    #[cfg(unix)]
    {
        bt_sys::fs::open_confined_file_unix(
            &canon_root,
            &dirs,
            OsStr::new(file_name.as_str()),
            opts,
            create,
        )
        .map_err(map_open_err)
    }
    #[cfg(windows)]
    {
        bt_sys::fs::open_confined_file_windows(
            &canon_root,
            &dirs,
            OsStr::new(file_name.as_str()),
            opts,
            create,
        )
        .map_err(map_open_err)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (dirs, file_name);
        if opts.create_new {
            return Err(io_to_disk(std::io::Error::new(
                ErrorKind::Unsupported,
                "exclusive confined create unsupported on this target",
            )));
        }
        let (canon_root, target_path) = resolve_confined_path(root, rel_path, create)?;
        open_resolved_confined_file_with_root(Some(&canon_root), &target_path, opts.write, create)
    }
}

/// Opens an internal single-file name (such as per-torrent `.parts`) strictly confined inside `root`.
///
/// The hard-link policy of [`open_confined_file`] applies.
pub fn open_confined_internal_file(
    root: &Path,
    file_name: &str,
    write: bool,
    create: bool,
) -> Result<(File, bool), DiskError> {
    let opts = bt_sys::fs::ConfinedOpenOptions {
        read: true,
        write,
        create,
        create_new: false,
        truncate: false,
        append: false,
    };
    open_confined_internal_file_with(root, file_name, opts)
}

fn open_confined_internal_file_with(
    root: &Path,
    file_name: &str,
    opts: bt_sys::fs::ConfinedOpenOptions,
) -> Result<(File, bool), DiskError> {
    let create = opts.create || opts.create_new;
    validate_internal_filename(file_name)?;
    let canon_root = canonicalize_save_root(root, create)?;
    #[cfg(unix)]
    {
        bt_sys::fs::open_confined_file_unix(&canon_root, &[], OsStr::new(file_name), opts, create)
            .map_err(map_open_err)
    }
    #[cfg(windows)]
    {
        bt_sys::fs::open_confined_file_windows(
            &canon_root,
            &[],
            OsStr::new(file_name),
            opts,
            create,
        )
        .map_err(map_open_err)
    }
    #[cfg(not(any(unix, windows)))]
    {
        if opts.create_new {
            return Err(io_to_disk(std::io::Error::new(
                ErrorKind::Unsupported,
                "exclusive confined create unsupported on this target",
            )));
        }
        let full = canon_root.join(file_name);
        open_resolved_confined_file_with_root(Some(&canon_root), &full, opts.write, create)
    }
}
/// Opens a pre-resolved confined file path using `O_NOFOLLOW` (Unix) /
/// `FILE_FLAG_OPEN_REPARSE_POINT` (Windows) and post-open verification.
pub fn open_resolved_confined_file(
    target_path: &Path,
    write: bool,
    create: bool,
) -> Result<(File, bool), DiskError> {
    open_resolved_confined_file_with_root(None, target_path, write, create)
}

fn open_resolved_confined_file_with_root(
    canon_root: Option<&Path>,
    target_path: &Path,
    write: bool,
    create: bool,
) -> Result<(File, bool), DiskError> {
    if let Ok(meta) = std::fs::symlink_metadata(target_path)
        && (is_symlink_or_reparse(&meta, target_path) || meta.file_type().is_dir())
    {
        return Err(DiskError::PathConfinementViolation(format!(
            "refusing to open symlink/reparse/dir: {}",
            target_path.display()
        )));
    }

    let mut created = false;
    let file = if create {
        let mut create_opts = OpenOptions::new();
        create_opts.read(true).write(true).create_new(true);
        apply_nofollow_flag(&mut create_opts);
        match create_opts.open(target_path) {
            Ok(f) => {
                created = true;
                f
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                if let Ok(meta) = std::fs::symlink_metadata(target_path)
                    && (is_symlink_or_reparse(&meta, target_path) || meta.file_type().is_dir())
                {
                    return Err(DiskError::PathConfinementViolation(format!(
                        "refusing to open existing symlink/reparse/dir: {}",
                        target_path.display()
                    )));
                }
                let mut open_opts = OpenOptions::new();
                open_opts.read(true).write(write);
                apply_nofollow_flag(&mut open_opts);
                open_opts.open(target_path).map_err(map_open_err)?
            }
            Err(err) => return Err(map_open_err(err)),
        }
    } else {
        let mut open_opts = OpenOptions::new();
        open_opts.read(true).write(write);
        apply_nofollow_flag(&mut open_opts);
        open_opts.open(target_path).map_err(map_open_err)?
    };

    #[cfg(windows)]
    if let Some(root) = canon_root {
        bt_sys::fs::verify_opened_handle_confined(&file, root).map_err(map_open_err)?;
    }
    #[cfg(not(windows))]
    let _ = canon_root;

    let meta = file.metadata().map_err(io_to_disk)?;
    if is_symlink_or_reparse(&meta, target_path) || !meta.is_file() {
        return Err(DiskError::PathConfinementViolation(format!(
            "opened descriptor is not a confined regular file: {}",
            target_path.display()
        )));
    }
    if write || create {
        #[cfg(any(unix, windows))]
        {
            let id = bt_sys::query_file_identity_from_file(&file).map_err(map_open_err)?;
            if id.is_hardlinked() {
                return Err(DiskError::PathConfinementViolation(format!(
                    "refusing mutating open on hardlinked file (nlink={}): {}",
                    id.link_count,
                    target_path.display()
                )));
            }
        }
    }

    Ok((file, created))
}

#[cfg(any(windows, test))]
fn normalize_windows_symlink_target(target: &str) -> String {
    target.replace('/', "\\")
}

/// Validates and creates a confined relative symlink inside `root`, rejecting escapes or multi-hop chains.
pub fn create_confined_symlink(root: &Path, link_rel: &str, target: &str) -> Result<(), DiskError> {
    if target.is_empty()
        || target.contains('\0')
        || target.starts_with('/')
        || target.starts_with('\\')
        || target.contains('\\')
        || has_drive_prefix(target)
    {
        return Err(DiskError::PathConfinementViolation(format!(
            "unsafe symlink target: {target}"
        )));
    }

    let link_segments = validate_relative_path(link_rel)?;
    let (canon_root, link_full) = resolve_confined_path(root, link_rel, true)?;

    // Reject mid-path `..` (e.g., `p/../../x`), allow `..` ONLY as a strictly bounded leading run
    // within `link_rel`'s parent depth, and verify every prefix before following/resolving.
    let parent_depth = link_segments.len().saturating_sub(1);
    let mut resolved_segments: Vec<String> =
        link_segments.get(..parent_depth).unwrap_or(&[]).to_vec();
    let mut leading_dotdot = 0_usize;
    let mut seen_normal_segment = false;

    for seg in target.split('/') {
        match seg {
            "" | "." => {
                return Err(DiskError::PathConfinementViolation(format!(
                    "unsafe segment in symlink target: {target}"
                )));
            }
            ".." => {
                if seen_normal_segment {
                    return Err(DiskError::PathConfinementViolation(format!(
                        "mid-path '..' disallowed in symlink target: {target}"
                    )));
                }
                leading_dotdot = leading_dotdot.saturating_add(1);
                if leading_dotdot > parent_depth || resolved_segments.pop().is_none() {
                    return Err(DiskError::PathConfinementViolation(format!(
                        "symlink target escapes save_path: {target}"
                    )));
                }
            }
            normal => {
                seen_normal_segment = true;
                if normal.len() > 255
                    || normal.contains(':')
                    || normal.ends_with('.')
                    || normal.ends_with(' ')
                    || normal.chars().any(|c| {
                        (c as u32) < 0x20
                            || (c as u32) == 0x7F
                            || bt_metainfo::path::is_forbidden_bidi_or_bom(c)
                    })
                    || bt_metainfo::path::is_windows_reserved_name(normal)
                {
                    return Err(DiskError::PathConfinementViolation(format!(
                        "unsafe segment in symlink target: {target}"
                    )));
                }
                resolved_segments.push(normal.to_owned());
                if resolved_segments.len() > MAX_PATH_DEPTH {
                    return Err(DiskError::PathConfinementViolation(format!(
                        "symlink depth exceeds {MAX_PATH_DEPTH}: {target}"
                    )));
                }
            }
        }
    }
    if resolved_segments.is_empty() {
        return Err(DiskError::PathConfinementViolation(format!(
            "symlink target resolves to root itself: {target}"
        )));
    }

    // Disallow chaining through any existing symlink or reparse point (multi-hop guard).
    let mut walk = canon_root.clone();
    for seg in &resolved_segments {
        walk.push(seg);
        match std::fs::symlink_metadata(&walk) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta, &walk) {
                    return Err(DiskError::PathConfinementViolation(format!(
                        "multi-hop symlink target blocked: {}",
                        walk.display()
                    )));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(io_to_disk(err)),
        }
    }

    #[cfg(unix)]
    {
        let _ = link_full;
        let Some((link_name, dir_segments)) = link_segments.split_last() else {
            return Err(DiskError::PathConfinementViolation(link_rel.to_owned()));
        };
        let dirs: Vec<&OsStr> = dir_segments
            .iter()
            .map(|s| OsStr::new(s.as_str()))
            .collect();
        bt_sys::fs::create_confined_symlink_unix(
            &canon_root,
            &dirs,
            OsStr::new(link_name.as_str()),
            OsStr::new(target),
        )
        .map_err(map_open_err)?;
    }
    #[cfg(windows)]
    {
        // Re-verify parent confinement and target chain right before symlink creation to narrow
        // race windows against symlink/junction swaps.
        let link_parent = link_full.parent().ok_or_else(|| {
            DiskError::PathConfinementViolation(format!(
                "symlink has no parent: {}",
                link_full.display()
            ))
        })?;
        let parent_meta = std::fs::symlink_metadata(link_parent).map_err(io_to_disk)?;
        if is_symlink_or_reparse(&parent_meta, link_parent) || !parent_meta.is_dir() {
            return Err(DiskError::PathConfinementViolation(format!(
                "symlink parent is symlink/reparse or not a directory: {}",
                link_parent.display()
            )));
        }
        let canon_parent = std::fs::canonicalize(link_parent).map_err(io_to_disk)?;
        if !canon_parent.starts_with(&canon_root) {
            return Err(DiskError::PathConfinementViolation(format!(
                "symlink parent escaped canon_root: {}",
                canon_parent.display()
            )));
        }
        match std::fs::symlink_metadata(&link_full) {
            Ok(existing) => {
                if is_symlink_or_reparse(&existing, &link_full) {
                    return Err(DiskError::PathConfinementViolation(format!(
                        "symlink destination already exists as symlink/reparse: {}",
                        link_full.display()
                    )));
                }
                return Err(io_to_disk(std::io::Error::new(
                    ErrorKind::AlreadyExists,
                    format!(
                        "symlink destination already exists: {}",
                        link_full.display()
                    ),
                )));
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(io_to_disk(err)),
        }

        let win_target = normalize_windows_symlink_target(target);
        let target_path = Path::new(&win_target);
        let is_dir_target = std::fs::symlink_metadata(&walk).is_ok_and(|m| m.is_dir());
        if is_dir_target {
            std::os::windows::fs::symlink_dir(target_path, &link_full).map_err(io_to_disk)?;
        } else {
            std::os::windows::fs::symlink_file(target_path, &link_full).map_err(io_to_disk)?;
        }

        // Post-creation verification: ensure the link parent and resolved target (when present)
        // remain strictly inside `canon_root`, rolling back the symlink on any race escape.
        let remove_created_link = || {
            if is_dir_target {
                let _ = std::fs::remove_dir(&link_full);
            } else {
                let _ = std::fs::remove_file(&link_full);
            }
        };
        let post_parent = match std::fs::canonicalize(link_parent) {
            Ok(p) => p,
            Err(err) => {
                remove_created_link();
                return Err(io_to_disk(err));
            }
        };
        if !post_parent.starts_with(&canon_root) {
            remove_created_link();
            return Err(DiskError::PathConfinementViolation(format!(
                "symlink parent escaped canon_root after creation: {}",
                post_parent.display()
            )));
        }
        match std::fs::canonicalize(&link_full) {
            Ok(canon_target) => {
                if !canon_target.starts_with(&canon_root) {
                    remove_created_link();
                    return Err(DiskError::PathConfinementViolation(format!(
                        "symlink target escaped canon_root after creation: {}",
                        canon_target.display()
                    )));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                remove_created_link();
                return Err(io_to_disk(err));
            }
        }
    }
    Ok(())
}

/// Safely removes a file inside `root` using handle-relative OS unlink (`unlinkat` / `FileDispositionInfo`).
pub fn remove_confined_file(root: &Path, rel_path: &str) -> Result<bool, DiskError> {
    let segments = validate_relative_path(rel_path)?;
    let canon_root = match canonicalize_save_root(root, false) {
        Ok(r) => r,
        Err(DiskError::MissingFiles(_)) => return Ok(false),
        Err(err) => return Err(err),
    };

    let Some((file_name, dir_segments)) = segments.split_last() else {
        return Err(DiskError::PathConfinementViolation(rel_path.to_owned()));
    };
    let dirs: Vec<&OsStr> = dir_segments
        .iter()
        .map(|s| OsStr::new(s.as_str()))
        .collect();
    bt_sys::fs::unlink_confined(&canon_root, &dirs, OsStr::new(file_name.as_str()))
        .map_err(map_open_err)
}

/// Safely removes a confined internal filename (such as `.parts`) directly under `root`.
pub fn remove_confined_internal_file(root: &Path, file_name: &str) -> Result<bool, DiskError> {
    validate_internal_filename(file_name)?;
    let canon_root = match canonicalize_save_root(root, false) {
        Ok(r) => r,
        Err(DiskError::MissingFiles(_)) => return Ok(false),
        Err(err) => return Err(err),
    };
    bt_sys::fs::unlink_confined(&canon_root, &[], OsStr::new(file_name)).map_err(map_open_err)
}

/// Safely renames a confined relative file without overwriting an existing destination.
/// Returns `Ok(true)` if renamed in place, or `Ok(false)` if the caller must fall back to copying:
/// the roots are on different filesystems, or the filesystem can neither rename without replacing
/// nor create hard links (exFAT/FAT/SMB; see `bt_sys::fs::rename_requires_copy_fallback`).
pub(crate) fn rename_confined_file_noreplace_or_exdev(
    src_canon_root: &Path,
    src_rel: &str,
    dst_canon_root: &Path,
    dst_rel: &str,
) -> Result<bool, DiskError> {
    let src_segments = validate_relative_path(src_rel)?;
    let dst_segments = validate_relative_path(dst_rel)?;
    let (Some((src_name, src_dirs)), Some((dst_name, dst_dirs))) =
        (src_segments.split_last(), dst_segments.split_last())
    else {
        return Err(DiskError::PathConfinementViolation(src_rel.to_owned()));
    };
    let src_os_dirs: Vec<&OsStr> = src_dirs.iter().map(|s| OsStr::new(s.as_str())).collect();
    let dst_os_dirs: Vec<&OsStr> = dst_dirs.iter().map(|s| OsStr::new(s.as_str())).collect();
    match bt_sys::fs::rename_confined_noreplace(
        src_canon_root,
        &src_os_dirs,
        OsStr::new(src_name.as_str()),
        dst_canon_root,
        &dst_os_dirs,
        OsStr::new(dst_name.as_str()),
    ) {
        Ok(()) => Ok(true),
        Err(err) if bt_sys::fs::rename_requires_copy_fallback(&err) => Ok(false),
        Err(err) => Err(map_open_err(err)),
    }
}

/// Safely renames a confined internal filename without overwriting an existing destination.
/// Returns `Ok(true)` if renamed in place, or `Ok(false)` if the caller must fall back to copying:
/// the roots are on different filesystems, or the filesystem can neither rename without replacing
/// nor create hard links (exFAT/FAT/SMB; see `bt_sys::fs::rename_requires_copy_fallback`).
pub(crate) fn rename_confined_internal_noreplace_or_exdev(
    src_canon_root: &Path,
    src_file: &str,
    dst_canon_root: &Path,
    dst_file: &str,
) -> Result<bool, DiskError> {
    validate_internal_filename(src_file)?;
    validate_internal_filename(dst_file)?;
    match bt_sys::fs::rename_confined_noreplace(
        src_canon_root,
        &[],
        OsStr::new(src_file),
        dst_canon_root,
        &[],
        OsStr::new(dst_file),
    ) {
        Ok(()) => Ok(true),
        Err(err) if bt_sys::fs::rename_requires_copy_fallback(&err) => Ok(false),
        Err(err) => Err(map_open_err(err)),
    }
}

fn apply_nofollow_flag(opts: &mut OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(bt_sys::fs::unix_o_nofollow());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(bt_sys::fs::WIN_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = opts;
    }
}

pub(crate) fn map_open_err(err: std::io::Error) -> DiskError {
    #[cfg(unix)]
    if bt_sys::fs::is_eloop_error(&err) {
        return DiskError::PathConfinementViolation("O_NOFOLLOW rejected symlink".to_owned());
    }
    if err.kind() == ErrorKind::PermissionDenied {
        let msg = err.to_string();
        if msg.contains("reparse point")
            || msg.contains("reparse")
            || msg.contains("symlink")
            || msg.contains("escaped canon_root")
            || msg.contains("not a regular file")
            || msg.contains("not a confined regular file")
            || msg.contains("hardlink")
            || msg.contains("nlink")
            || msg.contains("nNumberOfLinks")
        {
            return DiskError::PathConfinementViolation(msg);
        }
    }
    if err.kind() == ErrorKind::NotFound {
        return DiskError::MissingFiles(err.to_string());
    }
    io_to_disk(err)
}

pub(crate) fn io_to_disk(err: std::io::Error) -> DiskError {
    if err.kind() == ErrorKind::StorageFull {
        return DiskError::OutOfSpace;
    }
    #[cfg(unix)]
    if err.raw_os_error() == Some(28) {
        // ENOSPC
        return DiskError::OutOfSpace;
    }
    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(39 | 112)) {
        // ERROR_HANDLE_DISK_FULL (39) | ERROR_DISK_FULL (112)
        return DiskError::OutOfSpace;
    }
    DiskError::Io {
        kind: err.kind(),
        message: err.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardlink_rejected_internal_names_hardened_and_noreplace_rename() {
        let dir = std::env::temp_dir().join(format!(
            "bt-disk-sec15-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let root_a = dir.join("root_a");
        let root_b = dir.join("root_b");
        let outside = dir.join("outside.txt");
        let _ = std::fs::create_dir_all(&root_a);
        let _ = std::fs::create_dir_all(&root_b);
        assert!(std::fs::write(&outside, b"outside-secret").is_ok());

        // 1. Validate internal filename hardening + reserved Windows names.
        for bad in [
            "",
            "CON",
            "con.parts",
            "LPT1 ",
            "bad:name",
            "trailing.",
            "trailing ",
            "bad\x01ctrl",
            "bad\u{202E}bidi",
            "sub/dir",
            "sub\\dir",
            "..",
        ] {
            assert!(
                matches!(
                    validate_internal_filename(bad),
                    Err(DiskError::PathConfinementViolation(_))
                ),
                "internal filename '{bad}' must be rejected"
            );
        }
        assert!(validate_internal_filename(".diskrete.parts").is_ok());

        // 2. SECURITY: Hard-link policy: a hardlinked file (`nlink > 1`) may be opened read-only
        //    (so hardlinked libraries keep seeding) but never for write/create, and a refused open
        //    leaves the external file untouched.
        let sub_a = root_a.join("sub");
        let _ = std::fs::create_dir_all(&sub_a);
        let hardlinked = sub_a.join("linked.bin");
        if std::fs::hard_link(&outside, &hardlinked).is_ok() {
            assert!(
                open_confined_file(&root_a, "sub/linked.bin", false, false).is_ok(),
                "read-only open of a hardlinked payload file must be allowed"
            );
            for (write, create) in [(true, false), (true, true), (false, true)] {
                assert!(
                    matches!(
                        open_confined_file(&root_a, "sub/linked.bin", write, create),
                        Err(DiskError::PathConfinementViolation(_))
                    ),
                    "write={write} create={create} open of a hardlinked file must be refused"
                );
            }
            assert!(matches!(
                create_new_confined_file(&root_a, "sub/linked.bin"),
                Err(DiskError::Io {
                    kind: ErrorKind::AlreadyExists,
                    ..
                })
            ));
            assert_eq!(
                std::fs::read(&outside).ok().as_deref(),
                Some(b"outside-secret".as_slice())
            );
            assert_eq!(remove_confined_file(&root_a, "sub/linked.bin"), Ok(true));
        }

        // 3. Confined noreplace rename refuses to clobber an existing file.
        let src_ok = open_confined_file(&root_a, "sub/moveme.bin", true, true);
        assert!(src_ok.is_ok());
        drop(src_ok);
        let existing_dst = open_confined_file(&root_b, "sub/moveme.bin", true, true);
        assert!(existing_dst.is_ok());
        drop(existing_dst);

        let canon_a =
            canonicalize_save_root(&root_a, false).unwrap_or_else(|e| panic!("canon_a: {e}"));
        let canon_b =
            canonicalize_save_root(&root_b, false).unwrap_or_else(|e| panic!("canon_b: {e}"));
        assert!(
            rename_confined_file_noreplace_or_exdev(
                &canon_a,
                "sub/moveme.bin",
                &canon_b,
                "sub/moveme.bin"
            )
            .is_err()
        );
        assert_eq!(remove_confined_file(&root_b, "sub/moveme.bin"), Ok(true));
        assert!(matches!(
            rename_confined_file_noreplace_or_exdev(
                &canon_a,
                "sub/moveme.bin",
                &canon_b,
                "sub/moveme.bin"
            ),
            Ok(true) | Ok(false)
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_resolved_confined_file_enforces_hardlink_write_guard_and_windows_symlink_target_normalizes()
     {
        assert_eq!(
            normalize_windows_symlink_target("../sub/file.bin"),
            r"..\sub\file.bin"
        );
        assert_eq!(normalize_windows_symlink_target("plain.bin"), "plain.bin");

        let dir = std::env::temp_dir().join(format!(
            "bt-disk-l19-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let root = dir.join("root");
        let outside = dir.join("outside.bin");
        std::fs::create_dir_all(&root).unwrap_or_else(|e| panic!("mkdir root: {e}"));
        std::fs::write(&outside, b"external-intact")
            .unwrap_or_else(|e| panic!("write outside: {e}"));

        let linked = root.join("linked.bin");
        if std::fs::hard_link(&outside, &linked).is_ok() {
            // Read-only open of hardlinked file remains allowed.
            assert!(
                open_resolved_confined_file(&linked, false, false).is_ok(),
                "read-only open_resolved_confined_file on hardlink must succeed"
            );
            // Any mutating open (`write=true` or `create=true`) must refuse `nlink > 1`.
            for (write, create) in [(true, false), (false, true), (true, true)] {
                assert!(
                    matches!(
                        open_resolved_confined_file(&linked, write, create),
                        Err(DiskError::PathConfinementViolation(_))
                    ),
                    "write={write} create={create} open_resolved_confined_file must reject hardlink"
                );
            }
            assert_eq!(
                std::fs::read(&outside).ok().as_deref(),
                Some(b"external-intact".as_slice())
            );
        }

        // Test confined relative symlink creation (including `/` -> `\` on Windows when privileged).
        let target_file = root.join("sub").join("data.bin");
        std::fs::create_dir_all(root.join("sub")).unwrap_or_else(|e| panic!("mkdir sub: {e}"));
        std::fs::write(&target_file, b"ok").unwrap_or_else(|e| panic!("write target: {e}"));
        match create_confined_symlink(&root, "alias/link.bin", "../sub/data.bin") {
            Ok(()) => {
                let raw_target = std::fs::read_link(root.join("alias").join("link.bin"))
                    .unwrap_or_else(|e| panic!("read_link: {e}"));
                #[cfg(windows)]
                assert_eq!(raw_target, Path::new(r"..\sub\data.bin"));
                #[cfg(unix)]
                assert_eq!(raw_target, Path::new("../sub/data.bin"));
            }
            #[cfg(windows)]
            Err(DiskError::Io { .. }) => {
                // Unprivileged Windows without Developer Mode returns ERROR_PRIVILEGE_NOT_HELD (1314).
            }
            Err(other) => panic!("unexpected create_confined_symlink failure: {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
