//! Cross-OS local file identity and confined hardlink primitives.
//!
//! Strictly local filesystem metadata only (never exposed over BitTorrent wire,
//! tracker, or DHT protocol messages).

use std::ffi::OsStr;
use std::fs::File;
use std::io::ErrorKind;
use std::path::Path;

use crate::fs::validate_single_confined_segment;
#[cfg(windows)]
use crate::fs::{
    check_win_final_path_within_root, encode_wide_nul, verify_opened_handle_confined_inner,
    win_mark_handle_delete_on_close, win_open_confined_dir, win_open_raw_handle,
};
#[cfg(unix)]
use crate::fs::{fstatat_is_symlink, fstatat_nofollow, open_confined_dir_unix, os_str_to_cstring};

/// Canonical local filesystem identity key `(device_id, file_id)` without link count.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OsFileKey {
    pub device_id: u64,
    pub file_id: u128,
}

/// Canonical local filesystem identity `(device_id, file_id, link_count)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OsFileIdentity {
    pub device_id: u64,
    pub file_id: u128,
    pub link_count: u64,
}

impl OsFileIdentity {
    /// Constructs a local file identity from OS volume/device, file identifier, and link count.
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
    pub const fn key(&self) -> OsFileKey {
        OsFileKey {
            device_id: self.device_id,
            file_id: self.file_id,
        }
    }

    /// Returns `true` when both identities refer to the same underlying file on the same device.
    #[must_use]
    pub const fn same_file(&self, other: &Self) -> bool {
        self.device_id == other.device_id && self.file_id == other.file_id
    }

    /// Returns `true` when both identities reside on the same filesystem device or volume.
    #[must_use]
    pub const fn same_device(&self, other: &Self) -> bool {
        self.device_id == other.device_id
    }

    /// Returns `true` when more than one directory entry links to this underlying file.
    #[must_use]
    pub const fn is_hardlinked(&self) -> bool {
        self.link_count > 1
    }
}

/// Returns `true` when an I/O error indicates the filesystem or policy does not support hard links.
#[must_use]
pub fn is_hardlink_unsupported_error(err: &std::io::Error) -> bool {
    if err.kind() == ErrorKind::Unsupported {
        return true;
    }
    #[cfg(unix)]
    {
        let Some(code) = err.raw_os_error() else {
            return false;
        };
        code == libc::EPERM
            || code == libc::ENOTSUP
            || code == libc::EOPNOTSUPP
            || code == libc::EMLINK
            || code == libc::ENOSYS
    }
    #[cfg(windows)]
    {
        // ERROR_INVALID_FUNCTION (1), ERROR_NOT_SUPPORTED (50), ERROR_TOO_MANY_LINKS (1142)
        matches!(err.raw_os_error(), Some(1 | 50 | 1142))
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

#[cfg(unix)]
fn stat_field_to_u64<T: TryInto<u64>>(val: T) -> u64 {
    val.try_into().unwrap_or(0)
}

/// Converts Darwin `libc::dev_t` (`i32`) to `u64` using the same sign-extension as
/// `std::os::unix::fs::MetadataExt::dev()` (`st.st_dev as u64`), keeping
/// `query_file_identity_confined` consistent with `meta.dev()` across all `fs_identity` helpers.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn macos_st_dev_to_u64(st_dev: i32) -> u64 {
    i64::from(st_dev).cast_unsigned()
}

#[cfg(windows)]
fn win_handle_volume_and_file_id(
    handle: windows_sys::Win32::Foundation::HANDLE,
    fallback_info: &windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION,
) -> (u64, u128) {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx,
    };

    let mut id_info = FILE_ID_INFO::default();
    let size_u32 = u32::try_from(core::mem::size_of::<FILE_ID_INFO>()).unwrap_or(24);
    // SAFETY: `handle` is a valid open file/directory handle and `id_info` is valid stack storage
    // of `size_u32` bytes for `FileIdInfo`.
    let ok = unsafe {
        GetFileInformationByHandleEx(handle, FileIdInfo, (&raw mut id_info).cast(), size_u32)
    };
    if ok != 0 && (id_info.VolumeSerialNumber != 0 || id_info.FileId.Identifier != [0_u8; 16]) {
        return (
            id_info.VolumeSerialNumber,
            u128::from_le_bytes(id_info.FileId.Identifier),
        );
    }

    let lo = fallback_info.nFileIndexLow.to_le_bytes();
    let hi = fallback_info.nFileIndexHigh.to_le_bytes();
    let packed = [
        lo[0], lo[1], lo[2], lo[3], hi[0], hi[1], hi[2], hi[3], 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    (
        u64::from(fallback_info.dwVolumeSerialNumber),
        u128::from_le_bytes(packed),
    )
}

/// Queries the local OS file identity of an already-opened regular `File` handle.
///
/// Rejects directories and Windows reparse points.
pub fn query_file_identity_from_file(file: &File) -> std::io::Result<OsFileIdentity> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "opened descriptor is not a regular file",
            ));
        }
        Ok(OsFileIdentity::new(
            meta.dev(),
            u128::from(meta.ino()),
            meta.nlink(),
        ))
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle as _;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
            GetFileInformationByHandle,
        };

        let handle = file.as_raw_handle();
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain C struct; zero-init is valid prior to call.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { core::mem::zeroed() };
        // SAFETY: `handle` is an owned open `File` handle and `info` is valid stack storage.
        let ok = unsafe { GetFileInformationByHandle(handle, &raw mut info) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "opened Windows handle is a reparse point",
            ));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "opened Windows handle is a directory",
            ));
        }
        let (volume_serial, file_id) = win_handle_volume_and_file_id(handle, &info);
        Ok(OsFileIdentity::new(
            volume_serial,
            file_id,
            u64::from(info.nNumberOfLinks),
        ))
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        Err(std::io::Error::new(
            ErrorKind::Unsupported,
            "query_file_identity_from_file unsupported on this target",
        ))
    }
}

/// Queries the local OS file identity at `path` without following symlinks or reparse points.
pub fn query_file_identity_path(path: &Path) -> std::io::Result<OsFileIdentity> {
    if path.as_os_str().is_empty() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "path cannot be empty",
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
        }
        if !meta.is_file() {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "target is not a regular file",
            ));
        }
        Ok(OsFileIdentity::new(
            meta.dev(),
            u128::from(meta.ino()),
            meta.nlink(),
        ))
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
            OPEN_EXISTING,
        };

        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "target is a symlink or reparse point",
            ));
        }
        if !meta.is_file() {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "target is not a regular file",
            ));
        }
        let file = win_open_raw_handle(
            path,
            FILE_READ_ATTRIBUTES,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            core::ptr::null(),
        )?;
        query_file_identity_from_file(&file)
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Err(std::io::Error::new(
            ErrorKind::Unsupported,
            "query_file_identity_path unsupported on this target",
        ))
    }
}

/// Queries the local OS file identity of a regular file strictly confined inside `canon_root`.
pub fn query_file_identity_confined(
    canon_root: &Path,
    dir_segments: &[&OsStr],
    file_name: &OsStr,
) -> std::io::Result<OsFileIdentity> {
    validate_single_confined_segment(file_name)?;
    for &seg in dir_segments {
        validate_single_confined_segment(seg)?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd as _;
        let dir_fd = open_confined_dir_unix(canon_root, dir_segments, false)?;
        let c_file = os_str_to_cstring(file_name)?;
        let st = fstatat_nofollow(dir_fd.as_raw_fd(), &c_file)?;
        let mode_fmt = st.st_mode & libc::S_IFMT;
        if mode_fmt == libc::S_IFLNK {
            return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
        }
        if mode_fmt != libc::S_IFREG {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "target is not a regular file",
            ));
        }
        #[cfg(target_os = "macos")]
        let dev = macos_st_dev_to_u64(st.st_dev);
        #[cfg(not(target_os = "macos"))]
        let dev = stat_field_to_u64(st.st_dev);
        let ino = u128::from(stat_field_to_u64(st.st_ino));
        let nlink = stat_field_to_u64(st.st_nlink);
        Ok(OsFileIdentity::new(dev, ino, nlink))
    }

    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, OPEN_EXISTING,
        };

        let (_dir_h, parent_dir) = win_open_confined_dir(canon_root, dir_segments, false)?;
        let target_path = parent_dir.join(file_name);
        let file = win_open_raw_handle(
            &target_path,
            FILE_READ_ATTRIBUTES,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            core::ptr::null(),
        )?;
        verify_opened_handle_confined_inner(&file, canon_root, false, false)?;
        query_file_identity_from_file(&file)
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = (canon_root, dir_segments, file_name);
        Err(std::io::Error::new(
            ErrorKind::Unsupported,
            "query_file_identity_confined unsupported on this target",
        ))
    }
}

/// Queries the filesystem device / volume serial identifier for an existing non-symlink directory.
pub fn query_dir_device_id(dir_path: &Path) -> std::io::Result<u64> {
    if dir_path.as_os_str().is_empty() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "directory path cannot be empty",
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let meta = std::fs::symlink_metadata(dir_path)?;
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
        }
        if !meta.is_dir() {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "target is not a directory",
            ));
        }
        Ok(meta.dev())
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle as _;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
            GetFileInformationByHandle, OPEN_EXISTING,
        };

        let file = win_open_raw_handle(
            dir_path,
            FILE_READ_ATTRIBUTES,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            core::ptr::null(),
        )?;
        let handle = file.as_raw_handle();
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain C struct; zero-init is valid prior to call.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { core::mem::zeroed() };
        // SAFETY: `handle` is an owned open directory handle and `info` is valid stack storage.
        let ok = unsafe { GetFileInformationByHandle(handle, &raw mut info) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "directory is a reparse point",
            ));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "target is not a directory",
            ));
        }
        Ok(win_handle_volume_and_file_id(handle, &info).0)
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = dir_path;
        Err(std::io::Error::new(
            ErrorKind::Unsupported,
            "query_dir_device_id unsupported on this target",
        ))
    }
}

/// Creates a hard link strictly inside confined roots without clobbering any existing destination.
///
/// Refuses symlinks, Windows reparse points, non-regular files, and path escapes on both source
/// and destination. Creates missing destination parent directories strictly inside `dst_canon_root`.
pub fn hardlink_confined_noreplace(
    src_canon_root: &Path,
    src_dir_segments: &[&OsStr],
    src_file_name: &OsStr,
    dst_canon_root: &Path,
    dst_dir_segments: &[&OsStr],
    dst_file_name: &OsStr,
) -> std::io::Result<()> {
    validate_single_confined_segment(src_file_name)?;
    validate_single_confined_segment(dst_file_name)?;
    for &seg in src_dir_segments {
        validate_single_confined_segment(seg)?;
    }
    for &seg in dst_dir_segments {
        validate_single_confined_segment(seg)?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd as _;
        let src_dir = open_confined_dir_unix(src_canon_root, src_dir_segments, false)?;
        let dst_dir = open_confined_dir_unix(dst_canon_root, dst_dir_segments, true)?;
        let c_src = os_str_to_cstring(src_file_name)?;
        let c_dst = os_str_to_cstring(dst_file_name)?;

        let src_st = fstatat_nofollow(src_dir.as_raw_fd(), &c_src)?;
        let src_fmt = src_st.st_mode & libc::S_IFMT;
        if src_fmt == libc::S_IFLNK {
            return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
        }
        if src_fmt != libc::S_IFREG {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "hardlink source is not a regular file",
            ));
        }
        if matches!(fstatat_is_symlink(dst_dir.as_raw_fd(), &c_dst)?, Some(true)) {
            return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
        }

        // SAFETY: `src_dir` and `dst_dir` are handle-pinned confined directory fds, and
        // `c_src` / `c_dst` are validated NUL-terminated filenames.
        let rc = unsafe {
            libc::linkat(
                src_dir.as_raw_fd(),
                c_src.as_ptr(),
                dst_dir.as_raw_fd(),
                c_dst.as_ptr(),
                0,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }

        let dst_st = match fstatat_nofollow(dst_dir.as_raw_fd(), &c_dst) {
            Ok(st) => st,
            Err(err) => {
                // SAFETY: Best-effort rollback of newly created destination link on stat failure.
                unsafe {
                    let _ = libc::unlinkat(dst_dir.as_raw_fd(), c_dst.as_ptr(), 0);
                }
                return Err(err);
            }
        };
        if (dst_st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || dst_st.st_dev != src_st.st_dev
            || dst_st.st_ino != src_st.st_ino
        {
            // SAFETY: Best-effort cleanup of mismatched destination link.
            unsafe {
                let _ = libc::unlinkat(dst_dir.as_raw_fd(), c_dst.as_ptr(), 0);
            }
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "hardlink destination identity mismatch after linkat",
            ));
        }
        Ok(())
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        use windows_sys::Win32::Storage::FileSystem::{
            CreateHardLinkW, DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_READ_ATTRIBUTES, OPEN_EXISTING,
        };

        let (_src_dir_h, src_parent) =
            win_open_confined_dir(src_canon_root, src_dir_segments, false)?;
        let (_dst_dir_h, dst_parent) =
            win_open_confined_dir(dst_canon_root, dst_dir_segments, true)?;

        let src_path = src_parent.join(src_file_name);
        let dst_path = dst_parent.join(dst_file_name);

        if let Ok(meta) = std::fs::symlink_metadata(&dst_path)
            && (meta.file_type().is_symlink()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        {
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "destination path is a symlink or reparse point",
            ));
        }
        check_win_final_path_within_root(&dst_path.to_string_lossy(), dst_canon_root)?;

        let src_file = win_open_raw_handle(
            &src_path,
            FILE_READ_ATTRIBUTES,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            core::ptr::null(),
        )?;
        verify_opened_handle_confined_inner(&src_file, src_canon_root, false, false)?;
        let src_id = query_file_identity_from_file(&src_file)?;

        let dst_wide = encode_wide_nul(&dst_path)?;
        let src_wide = encode_wide_nul(&src_path)?;
        // SAFETY: `dst_wide` and `src_wide` are valid NUL-terminated UTF-16 file paths and
        // `lpSecurityAttributes` is null per Win32 `CreateHardLinkW` contract.
        let ok =
            unsafe { CreateHardLinkW(dst_wide.as_ptr(), src_wide.as_ptr(), core::ptr::null()) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }

        let dst_file = match win_open_raw_handle(
            &dst_path,
            DELETE | FILE_READ_ATTRIBUTES,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            core::ptr::null(),
        ) {
            Ok(f) => f,
            Err(err) => {
                let _ = std::fs::remove_file(&dst_path);
                return Err(err);
            }
        };

        let post_check = (|| -> std::io::Result<()> {
            verify_opened_handle_confined_inner(&dst_file, dst_canon_root, false, false)?;
            let dst_id = query_file_identity_from_file(&dst_file)?;
            if !dst_id.same_file(&src_id) {
                return Err(std::io::Error::new(
                    ErrorKind::PermissionDenied,
                    "hardlink destination identity mismatch after CreateHardLinkW",
                ));
            }
            Ok(())
        })();

        if let Err(err) = post_check {
            let _ = win_mark_handle_delete_on_close(&dst_file);
            return Err(err);
        }
        Ok(())
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = (
            src_canon_root,
            src_dir_segments,
            dst_canon_root,
            dst_dir_segments,
        );
        Err(std::io::Error::new(
            ErrorKind::Unsupported,
            "hardlink_confined_noreplace unsupported on this target",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_file_identity_equality_device_key_and_hardlink_predicates() {
        let a = OsFileIdentity::new(7, 42, 1);
        let b = OsFileIdentity::new(7, 42, 3);
        let c = OsFileIdentity::new(8, 42, 2);

        assert!(a.same_file(&b));
        assert!(a.same_device(&b));
        assert_eq!(a.key(), b.key());
        assert!(!a.is_hardlinked());
        assert!(b.is_hardlinked());

        assert!(!a.same_file(&c));
        assert!(!a.same_device(&c));
        assert_ne!(a.key(), c.key());
    }

    #[test]
    fn hardlink_unsupported_error_classification() {
        let unsupported = std::io::Error::new(ErrorKind::Unsupported, "unsupported");
        assert!(is_hardlink_unsupported_error(&unsupported));

        let exists = std::io::Error::new(ErrorKind::AlreadyExists, "exists");
        assert!(!is_hardlink_unsupported_error(&exists));

        #[cfg(unix)]
        {
            for code in [
                libc::EPERM,
                libc::ENOTSUP,
                libc::EOPNOTSUPP,
                libc::EMLINK,
                libc::ENOSYS,
            ] {
                let err = std::io::Error::from_raw_os_error(code);
                assert!(is_hardlink_unsupported_error(&err));
            }
        }
        #[cfg(windows)]
        {
            for code in [1, 50, 1142] {
                let err = std::io::Error::from_raw_os_error(code);
                assert!(is_hardlink_unsupported_error(&err));
            }
        }
    }

    #[test]
    fn confined_segment_validation_rejects_traversal_and_separators() {
        for bad in ["", ".", "..", "a/b", "a\\b", "bad\0seg"] {
            let err = query_file_identity_confined(Path::new("/"), &[], OsStr::new(bad));
            assert!(err.is_err(), "must reject bad segment '{bad}'");
        }
    }

    #[cfg(not(miri))]
    fn scratch_dir(tag: &str) -> std::path::PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("bt-sys-id-{tag}-{}-{nonce}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        if let Err(e) = std::fs::create_dir_all(&dir) {
            panic!("create scratch dir failed: {e}");
        }
        dir
    }

    #[cfg(not(miri))]
    #[test]
    fn os_file_identity_matches_across_hardlinks_and_updates_link_count_on_unlink() {
        let base = scratch_dir("hardlink");
        let root_a = base.join("root_a");
        let root_b = base.join("root_b");
        if let Err(e) = std::fs::create_dir_all(&root_a) {
            panic!("mkdir root_a failed: {e}");
        }
        if let Err(e) = std::fs::create_dir_all(&root_b) {
            panic!("mkdir root_b failed: {e}");
        }
        let canon_a = std::fs::canonicalize(&root_a).unwrap_or_else(|e| panic!("canon_a: {e}"));
        let canon_b = std::fs::canonicalize(&root_b).unwrap_or_else(|e| panic!("canon_b: {e}"));

        let src_path = canon_a.join("movie.mkv");
        if let Err(e) = std::fs::write(&src_path, b"shared-cluster-payload") {
            panic!("write src failed: {e}");
        }

        let id_initial = query_file_identity_confined(&canon_a, &[], OsStr::new("movie.mkv"))
            .unwrap_or_else(|e| panic!("query initial identity failed: {e}"));
        assert_eq!(id_initial.link_count, 1);
        assert!(!id_initial.is_hardlinked());

        let dev_a = query_dir_device_id(&canon_a).unwrap_or_else(|e| panic!("dev_a: {e}"));
        assert_eq!(dev_a, id_initial.device_id);

        if let Err(e) = hardlink_confined_noreplace(
            &canon_a,
            &[],
            OsStr::new("movie.mkv"),
            &canon_b,
            &[OsStr::new("sub")],
            OsStr::new("linked.mkv"),
        ) {
            panic!("hardlink_confined_noreplace failed: {e}");
        }

        let id_a = query_file_identity_confined(&canon_a, &[], OsStr::new("movie.mkv"))
            .unwrap_or_else(|e| panic!("query id_a failed: {e}"));
        let id_b =
            query_file_identity_confined(&canon_b, &[OsStr::new("sub")], OsStr::new("linked.mkv"))
                .unwrap_or_else(|e| panic!("query id_b failed: {e}"));
        let id_b_path = query_file_identity_path(&canon_b.join("sub").join("linked.mkv"))
            .unwrap_or_else(|e| panic!("query id_b_path failed: {e}"));

        assert!(id_a.same_file(&id_b));
        assert!(id_a.same_device(&id_b));
        assert_eq!(id_a.key(), id_b.key());
        assert_eq!(id_b, id_b_path);
        assert_eq!(id_a.link_count, 2);
        assert_eq!(id_b.link_count, 2);
        assert!(id_a.is_hardlinked());

        let dup_err = hardlink_confined_noreplace(
            &canon_a,
            &[],
            OsStr::new("movie.mkv"),
            &canon_b,
            &[OsStr::new("sub")],
            OsStr::new("linked.mkv"),
        )
        .err()
        .unwrap_or_else(|| panic!("duplicate hardlink must fail without clobbering"));
        assert_eq!(dup_err.kind(), ErrorKind::AlreadyExists);

        let unlinked = crate::fs::unlink_confined(&canon_a, &[], OsStr::new("movie.mkv"))
            .unwrap_or_else(|e| panic!("unlink_confined failed: {e}"));
        assert!(unlinked);
        assert!(!src_path.exists());

        let id_b_after =
            query_file_identity_confined(&canon_b, &[OsStr::new("sub")], OsStr::new("linked.mkv"))
                .unwrap_or_else(|e| panic!("query id_b_after failed: {e}"));
        assert_eq!(id_b_after.key(), id_initial.key());
        assert_eq!(id_b_after.link_count, 1);
        assert_eq!(
            std::fs::read(canon_b.join("sub").join("linked.mkv"))
                .ok()
                .as_deref(),
            Some(b"shared-cluster-payload".as_slice())
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(not(miri))]
    #[test]
    fn os_file_identity_and_hardlink_refuse_symlinks_and_reparse_points() {
        let base = scratch_dir("reparse");
        let root = base.join("root");
        let outside = base.join("outside");
        if let Err(e) = std::fs::create_dir_all(&root) {
            panic!("mkdir root failed: {e}");
        }
        if let Err(e) = std::fs::create_dir_all(&outside) {
            panic!("mkdir outside failed: {e}");
        }
        let canon_root = std::fs::canonicalize(&root).unwrap_or_else(|e| panic!("canon_root: {e}"));
        let secret = outside.join("secret.bin");
        if let Err(e) = std::fs::write(&secret, b"secret") {
            panic!("write secret failed: {e}");
        }
        let local = canon_root.join("local.bin");
        if let Err(e) = std::fs::write(&local, b"local") {
            panic!("write local failed: {e}");
        }

        #[cfg(unix)]
        {
            let file_link = canon_root.join("sym.bin");
            if let Err(e) = std::os::unix::fs::symlink(&secret, &file_link) {
                panic!("create file symlink failed: {e}");
            }
            let dir_link = canon_root.join("symdir");
            if let Err(e) = std::os::unix::fs::symlink(&outside, &dir_link) {
                panic!("create dir symlink failed: {e}");
            }

            assert!(query_file_identity_path(&file_link).is_err());
            assert!(query_file_identity_confined(&canon_root, &[], OsStr::new("sym.bin")).is_err());
            assert!(
                query_file_identity_confined(
                    &canon_root,
                    &[OsStr::new("symdir")],
                    OsStr::new("secret.bin")
                )
                .is_err()
            );
            assert!(query_dir_device_id(&dir_link).is_err());
            assert!(
                hardlink_confined_noreplace(
                    &canon_root,
                    &[],
                    OsStr::new("sym.bin"),
                    &canon_root,
                    &[],
                    OsStr::new("out1.bin"),
                )
                .is_err()
            );
            assert!(
                hardlink_confined_noreplace(
                    &canon_root,
                    &[],
                    OsStr::new("local.bin"),
                    &canon_root,
                    &[OsStr::new("symdir")],
                    OsStr::new("escaped.bin"),
                )
                .is_err()
            );
            assert!(!outside.join("escaped.bin").exists());
        }

        #[cfg(windows)]
        {
            let junction = canon_root.join("junc");
            let status = std::process::Command::new("cmd.exe")
                .args(["/C", "mklink", "/J"])
                .arg(&junction)
                .arg(&outside)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap_or_else(|e| panic!("spawn mklink /J failed: {e}"));
            assert!(status.success(), "mklink /J failed: {status:?}");

            assert!(query_dir_device_id(&junction).is_err());
            assert!(
                query_file_identity_confined(
                    &canon_root,
                    &[OsStr::new("junc")],
                    OsStr::new("secret.bin"),
                )
                .is_err()
            );
            assert!(
                hardlink_confined_noreplace(
                    &canon_root,
                    &[],
                    OsStr::new("local.bin"),
                    &canon_root,
                    &[OsStr::new("junc")],
                    OsStr::new("escaped.bin"),
                )
                .is_err()
            );
            assert!(!outside.join("escaped.bin").exists());

            let file_link = canon_root.join("sym.bin");
            match std::os::windows::fs::symlink_file(&secret, &file_link) {
                Ok(()) => {
                    assert!(query_file_identity_path(&file_link).is_err());
                    assert!(
                        query_file_identity_confined(&canon_root, &[], OsStr::new("sym.bin"))
                            .is_err()
                    );
                }
                Err(err) if err.raw_os_error() == Some(1314) => {}
                Err(err) => panic!("unexpected symlink_file error: {err}"),
            }

            let _ = std::fs::remove_dir(&junction);
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn miri_macos_st_dev_conversion_matches_metadata_ext_sign_extension() {
        // Positive `dev_t` values match under both zero- and sign-extension.
        assert_eq!(macos_st_dev_to_u64(0x0100_0004), 0x0100_0004_u64);
        // High-bit `dev_t` (negative `i32` on Darwin) must sign-extend to match `MetadataExt::dev()`.
        let high_bit_dev: i32 = -2_147_483_647; // 0x8000_0001_u32 as i32
        assert_eq!(macos_st_dev_to_u64(high_bit_dev), 0xFFFF_FFFF_8000_0001_u64);
        assert_eq!(macos_st_dev_to_u64(-1), u64::MAX);
    }
}
