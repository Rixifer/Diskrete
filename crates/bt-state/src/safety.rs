//! Resume-path re-sanitization (`bt-metainfo` rules), missing-mount startup
//! guards, and owner-restricted (`0600` POSIX) file permission helpers.

use std::fs::File;
use std::io::ErrorKind;
use std::path::Path;

use bt_metainfo::{
    MAX_COMPONENT_BYTES, MAX_PATH_DEPTH, is_windows_reserved_name, sanitize_relative_path,
};

use crate::{StateError, TorrentResumeRecord};

/// Validates that a loaded or configured `save_path` is free of traversal (`..`),
/// NUL bytes, control characters, BiDi spoofs, Windows reserved device names,
/// and excessive component length/depth, returning a normalized path string.
pub fn sanitize_resume_save_path(raw: &str) -> Result<String, StateError> {
    if raw.is_empty() {
        return Err(StateError::CorruptResume(
            "resume save_path cannot be empty".to_owned(),
        ));
    }
    check_forbidden_chars("save_path", raw)?;

    // Reject Windows UNC/device namespace tricks (`\\?\`, `\\.\`) that could obscure traversal,
    // except allow normal UNC roots (`\\server\share\...`)? Better: check segments uniformly.
    let (prefix, rest, sep) = split_root_prefix(raw)?;
    let trimmed_rest = rest.trim_end_matches(['/', '\\']);
    if prefix.is_empty() && trimmed_rest.is_empty() {
        return Err(StateError::CorruptResume(
            "resume save_path cannot be empty".to_owned(),
        ));
    }

    let mut clean_segments = Vec::new();
    if !trimmed_rest.is_empty() {
        let raw_parts: Vec<&str> = trimmed_rest.split(['/', '\\']).collect();
        for part in raw_parts {
            if part.is_empty() || part == "." || part == ".." {
                return Err(StateError::CorruptResume(format!(
                    "unsafe segment '{part}' in resume save_path: {raw}"
                )));
            }
            validate_component("save_path", part, true)?;
            clean_segments.push(part);
        }

        if clean_segments.len() > MAX_PATH_DEPTH {
            return Err(StateError::CorruptResume(format!(
                "resume save_path depth exceeds {MAX_PATH_DEPTH}"
            )));
        }

        // Cross-check every component through `bt-metainfo` sanitization idempotency:
        // if `bt-metainfo` would alter/drop a segment, reject as corrupt/hostile.
        let byte_slices: Vec<&[u8]> = clean_segments.iter().map(|s| s.as_bytes()).collect();
        let sanitized = sanitize_relative_path(byte_slices).map_err(|err| {
            StateError::CorruptResume(format!("bt-metainfo rejected save_path component: {err}"))
        })?;
        if sanitized.len() != clean_segments.len()
            || sanitized
                .iter()
                .zip(clean_segments.iter())
                .any(|(a, b)| a != b)
        {
            return Err(StateError::CorruptResume(format!(
                "save_path failed bt-metainfo path safety equivalence: {raw}"
            )));
        }
    }

    if clean_segments.is_empty() {
        // Root path itself (e.g. `/` or `C:\`)
        return Ok(prefix);
    }

    let joined = clean_segments.join(sep);
    if prefix.is_empty() {
        Ok(joined)
    } else {
        let mut out = String::with_capacity(prefix.len().saturating_add(joined.len()));
        out.push_str(&prefix);
        out.push_str(&joined);
        Ok(out)
    }
}

/// Validates and enforces strict `bt-metainfo` safety on a relative remapped file path
/// loaded from fastresume (`..`, `.`, absolute roots, drive prefixes, NUL, controls,
/// BiDi spoofs, reserved device names, and `bt-metainfo` sanitizer idempotency).
pub fn sanitize_resume_remap_path(raw: &str) -> Result<String, StateError> {
    if raw.is_empty() {
        return Err(StateError::CorruptResume(
            "resume file remap path cannot be empty".to_owned(),
        ));
    }
    check_forbidden_chars("file_remap", raw)?;

    if raw.starts_with('/') || raw.starts_with('\\') || raw.contains('\\') || raw.contains(':') {
        return Err(StateError::CorruptResume(format!(
            "unsafe absolute/backslash/colon in resume file remap: {raw}"
        )));
    }
    if has_drive_prefix(raw) {
        return Err(StateError::CorruptResume(format!(
            "drive prefix forbidden in resume file remap: {raw}"
        )));
    }

    let mut segments = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(StateError::CorruptResume(format!(
                "unsafe segment '{seg}' in resume file remap: {raw}"
            )));
        }
        validate_component("file_remap", seg, false)?;
        segments.push(seg);
        if segments.len() > MAX_PATH_DEPTH {
            return Err(StateError::CorruptResume(format!(
                "resume file remap depth exceeds {MAX_PATH_DEPTH}: {raw}"
            )));
        }
    }

    let byte_slices: Vec<&[u8]> = segments.iter().map(|s| s.as_bytes()).collect();
    let sanitized = sanitize_relative_path(byte_slices).map_err(|err| {
        StateError::CorruptResume(format!("bt-metainfo rejected file remap: {err}"))
    })?;
    if sanitized.len() != segments.len()
        || sanitized.iter().zip(segments.iter()).any(|(a, b)| a != b)
    {
        return Err(StateError::CorruptResume(format!(
            "resume file remap failed bt-metainfo path safety equivalence: {raw}"
        )));
    }

    Ok(sanitized.join("/"))
}

/// Startup storage mount guard: ensures `save_path` is safe, exists, and is a readable
/// directory, returning `StateError::MissingMount` when absent or unmounted so the client
/// never re-downloads onto an empty mountpoint.
pub fn verify_storage_mount(save_path: &str) -> Result<(), StateError> {
    let clean = sanitize_resume_save_path(save_path)?;
    let path = Path::new(&clean);

    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::NotFound | ErrorKind::NotADirectory | ErrorKind::PermissionDenied
            ) =>
        {
            return Err(StateError::MissingMount(format!(
                "save_path unavailable ({}): {clean}",
                err.kind()
            )));
        }
        Err(err) => {
            return Err(StateError::MissingMount(format!(
                "save_path mount check failed ({err}): {clean}"
            )));
        }
    };

    if !meta.is_dir() {
        return Err(StateError::CorruptResume(format!(
            "save_path exists but is not a directory: {clean}"
        )));
    }

    // Verify directory is actually traversable (catches disconnected network mounts / FUSE).
    if let Err(err) = std::fs::read_dir(path) {
        return Err(StateError::MissingMount(format!(
            "save_path directory unreadable ({err}): {clean}"
        )));
    }

    Ok(())
}

/// Extended startup mount guard for a specific `TorrentResumeRecord`:
/// runs [`verify_storage_mount`] AND catches empty mountpoint directories when the
/// resume record already claims verified piece data.
pub fn verify_torrent_mount_guard(record: &TorrentResumeRecord) -> Result<(), StateError> {
    verify_storage_mount(&record.save_path)?;
    if record.has_verified_progress() {
        let mut entries = std::fs::read_dir(Path::new(&record.save_path)).map_err(|err| {
            StateError::MissingMount(format!(
                "save_path unreadable during resume check ({err}): {}",
                record.save_path
            ))
        })?;
        if entries.next().is_none() {
            return Err(StateError::MissingMount(format!(
                "save_path is empty while resume claims verified pieces (unmounted mountpoint?): {}",
                record.save_path
            )));
        }
    }
    Ok(())
}

/// Ensures `dir` exists (with `0700` permissions on Unix / protected owner-only DACL on Windows)
/// and rejects symlinks/reparse points on `dir`.
pub(crate) fn ensure_private_dir(dir: &Path) -> Result<(), StateError> {
    bt_sys::fs::ensure_owner_only_dir(dir).map_err(|err| {
        StateError::DbError(format!(
            "failed to secure state directory {}: {err}",
            dir.display()
        ))
    })
}

/// Rejects symlinks/hardlinks and tightens `path` permissions to `0600` on POSIX / protected
/// owner-only NTFS DACL on Windows.
pub(crate) fn restrict_existing_file_0600(path: &Path) -> Result<(), StateError> {
    bt_sys::fs::restrict_owner_only_file_0600(path).map_err(|err| {
        StateError::DbError(format!(
            "failed to restrict secret/state file {}: {err}",
            path.display()
        ))
    })
}

/// Atomically creates a brand-new regular file (`create_new`, `O_NOFOLLOW`) with `0600` mode /
/// owner-only NTFS DACL, rejecting existing files or symlinks.
pub(crate) fn create_private_file_0600(path: &Path) -> Result<File, std::io::Error> {
    bt_sys::fs::create_owner_only_file_0600(path)
}

/// Opens an existing non-symlink file for read/write or truncate-write, enforcing owner-only ACLs.
pub(crate) fn open_private_file_0600(
    path: &Path,
    write: bool,
    truncate: bool,
) -> Result<File, StateError> {
    bt_sys::fs::open_owner_only_file_0600(path, write, truncate)
        .map_err(|err| StateError::DbError(format!("failed to open {}: {err}", path.display())))
}

#[cfg(test)]
pub(crate) fn verify_private_path_permissions(path: &Path) -> Result<(), StateError> {
    bt_sys::fs::verify_owner_only_path_acl(path).map_err(|err| {
        StateError::DbError(format!(
            "insecure state/secret ACL on {}: {err}",
            path.display()
        ))
    })
}

fn check_forbidden_chars(field: &str, raw: &str) -> Result<(), StateError> {
    for ch in raw.chars() {
        let code = ch as u32;
        if ch == '\0' || code < 0x20 || code == 0x7F {
            return Err(StateError::CorruptResume(format!(
                "{field} contains NUL or control character (U+{code:04X})"
            )));
        }
        if bt_metainfo::path::is_forbidden_bidi_or_bom(ch) {
            return Err(StateError::CorruptResume(format!(
                "{field} contains forbidden BiDi/BOM character (U+{code:04X})"
            )));
        }
    }
    Ok(())
}

fn validate_component(
    field: &str,
    comp: &str,
    allow_windows_spaces: bool,
) -> Result<(), StateError> {
    if comp.len() > MAX_COMPONENT_BYTES {
        return Err(StateError::CorruptResume(format!(
            "{field} component exceeds {MAX_COMPONENT_BYTES} bytes: {comp}"
        )));
    }
    if comp.ends_with('.') || (!allow_windows_spaces && comp.ends_with(' ')) {
        return Err(StateError::CorruptResume(format!(
            "{field} component has trailing dot/space: {comp}"
        )));
    }
    if allow_windows_spaces && comp.ends_with(' ') {
        return Err(StateError::CorruptResume(format!(
            "{field} component has trailing space: {comp}"
        )));
    }
    if is_windows_reserved_name(comp) {
        return Err(StateError::CorruptResume(format!(
            "{field} component is a Windows reserved device name: {comp}"
        )));
    }
    if comp
        .chars()
        .any(|c| matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '/' | '\\'))
    {
        return Err(StateError::CorruptResume(format!(
            "{field} component contains illegal filesystem character: {comp}"
        )));
    }
    Ok(())
}

fn has_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    matches!(
        (bytes.first(), bytes.get(1)),
        (Some(letter), Some(b':')) if letter.is_ascii_alphabetic()
    )
}

fn split_root_prefix(raw: &str) -> Result<(String, &str, &str), StateError> {
    let bytes = raw.as_bytes();
    if let (Some(&b0), Some(&b1)) = (bytes.first(), bytes.get(1))
        && b0.is_ascii_alphabetic()
        && b1 == b':'
    {
        let sep_byte = bytes.get(2).copied();
        match sep_byte {
            Some(b'\\') => {
                let rest = raw.get(3..).unwrap_or("");
                return Ok((raw.get(..3).unwrap_or("").to_owned(), rest, "\\"));
            }
            Some(b'/') => {
                let rest = raw.get(3..).unwrap_or("");
                return Ok((raw.get(..3).unwrap_or("").to_owned(), rest, "/"));
            }
            _ => {
                return Err(StateError::CorruptResume(format!(
                    "drive-relative save_path without root slash is forbidden: {raw}"
                )));
            }
        }
    }

    if raw.starts_with("\\\\?\\") || raw.starts_with("\\\\.\\") {
        return Err(StateError::CorruptResume(format!(
            "Windows device/raw namespace save_path forbidden: {raw}"
        )));
    }
    if let Some(after_unc) = raw.strip_prefix("\\\\") {
        let Some((server, after_server)) = after_unc.split_once(['\\', '/']) else {
            return Err(StateError::CorruptResume(format!(
                "incomplete Windows UNC save_path (missing share): {raw}"
            )));
        };
        let (share, rest) = match after_server.split_once(['\\', '/']) {
            Some((s, r)) => (s, r),
            None => (after_server, ""),
        };
        for (label, comp) in [("UNC server", server), ("UNC share", share)] {
            if comp.is_empty() || comp == "." || comp == ".." || comp == "?" {
                return Err(StateError::CorruptResume(format!(
                    "unsafe {label} '{comp}' in resume save_path: {raw}"
                )));
            }
            validate_component("save_path", comp, true)?;
        }
        let unc_slices = [server.as_bytes(), share.as_bytes()];
        let sanitized = sanitize_relative_path(unc_slices.to_vec()).map_err(|err| {
            StateError::CorruptResume(format!("bt-metainfo rejected UNC save_path root: {err}"))
        })?;
        if sanitized.len() != 2
            || sanitized.first().map(String::as_str) != Some(server)
            || sanitized.get(1).map(String::as_str) != Some(share)
        {
            return Err(StateError::CorruptResume(format!(
                "UNC save_path failed bt-metainfo path safety equivalence: {raw}"
            )));
        }
        return Ok((format!("\\\\{server}\\{share}\\"), rest, "\\"));
    }
    if let Some(rest) = raw.strip_prefix('/') {
        return Ok(("/".to_owned(), rest, "/"));
    }
    if let Some(rest) = raw.strip_prefix('\\') {
        return Ok(("\\".to_owned(), rest, "\\"));
    }

    Ok((String::new(), raw, "/"))
}
