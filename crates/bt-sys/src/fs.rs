//! Minimal audited filesystem and positional I/O OS primitives.
//!
//! All `unsafe` OS FFI lives strictly inside this module, keeping `bt-disk`
//! 100% `#![forbid(unsafe_code)]`.

use std::ffi::OsStr;
use std::fs::File;
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

/// Maximum vectored I/O batch size matching `bt_disk::MAX_IOV`.
pub const MAX_IOV_BATCH: usize = 64;

/// C ABI layout matching Linux `struct io_uring_params` (120 bytes, 8-byte aligned).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IoUringProbeParams {
    pub sq_entries: u32,
    pub cq_entries: u32,
    pub flags: u32,
    pub sq_thread_cpu: u32,
    pub sq_thread_idle: u32,
    pub features: u32,
    pub wq_fd: u32,
    pub resv: [u32; 3],
    pub sq_off: [u64; 5],
    pub cq_off: [u64; 5],
}

/// Advances a `(slice_idx, intra_offset)` cursor across `lengths` by `bytes`.
///
/// Returns `None` once the cursor moves past the end of all slices.
#[must_use]
pub fn advance_iov_cursor(
    lengths: &[usize],
    mut slice_idx: usize,
    mut intra_offset: usize,
    mut bytes: usize,
) -> Option<(usize, usize)> {
    while let Some(&slice_len) = lengths.get(slice_idx) {
        let remaining_in_slice = slice_len.saturating_sub(intra_offset);
        if bytes < remaining_in_slice {
            return Some((slice_idx, intra_offset.saturating_add(bytes)));
        }
        bytes = bytes.saturating_sub(remaining_in_slice);
        slice_idx = slice_idx.saturating_add(1);
        intra_offset = 0;
    }
    None
}

/// Returns `true` if an `io::Error` indicates a cross-device rename (`EXDEV` / `ERROR_NOT_SAME_DEVICE`).
#[must_use]
pub fn is_cross_device_error(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::CrossesDevices {
        return true;
    }
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(libc::EXDEV)
    }
    #[cfg(windows)]
    {
        // ERROR_NOT_SAME_DEVICE = 17
        err.raw_os_error() == Some(17)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = err;
        false
    }
}

/// Stub returning `false`: `io_uring` syscall probing was removed per security policy.
#[must_use]
pub const fn probe_io_uring_support() -> bool {
    false
}

/// Attempts to mark a newly created file as sparse on Windows (`FSCTL_SET_SPARSE`).
///
/// Returns `true` if the filesystem accepted the ioctl, `false` otherwise.
#[cfg(windows)]
pub fn try_set_sparse(file: &File) -> bool {
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;

    let mut bytes_returned: u32 = 0;
    // SAFETY: `file.as_raw_handle()` is a valid open file handle for the duration of the call,
    // `FSCTL_SET_SPARSE` takes no input/output buffers, and `bytes_returned` is valid stack storage.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_SPARSE,
            core::ptr::null(),
            0,
            core::ptr::null_mut(),
            0,
            &raw mut bytes_returned,
            core::ptr::null_mut(),
        )
    };
    ok != 0
}

/// Stub on non-Windows targets (POSIX files are sparse by default via `truncate`/positional seek).
#[cfg(not(windows))]
pub fn try_set_sparse(_file: &File) -> bool {
    true
}

/// Returns `libc::O_NOFOLLOW` on Unix targets for safe `OpenOptionsExt::custom_flags`.
#[cfg(unix)]
#[must_use]
pub const fn unix_o_nofollow() -> i32 {
    libc::O_NOFOLLOW
}

/// `O_NOFOLLOW | O_NONBLOCK` for `OpenOptionsExt::custom_flags` on Unix.
///
/// Use this instead of hard-coded per-architecture constants when opening an untrusted path
/// that must not be followed through a final symlink (`O_NOFOLLOW`) and must not block on a
/// FIFO or device node (`O_NONBLOCK`) before the caller has `fstat`-verified it is a regular
/// file. The values come from `libc`, so they are correct for the compilation target.
#[cfg(unix)]
pub const OPEN_NOFOLLOW_NONBLOCK: i32 = libc::O_NOFOLLOW | libc::O_NONBLOCK;

/// Returns `true` if an `io::Error` indicates symlink loop / `O_NOFOLLOW` rejection (`ELOOP`).
#[cfg(unix)]
#[must_use]
pub fn is_eloop_error(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(libc::ELOOP)
}

/// Attempts to disable copy-on-write (`FS_NOCOW_FL`) on a newly created Linux file (e.g., Btrfs).
#[cfg(target_os = "linux")]
pub fn try_set_nocow(file: &File) -> bool {
    #[cfg(target_pointer_width = "64")]
    const FS_IOC_GETFLAGS: libc::c_ulong = 0x8008_6601;
    #[cfg(target_pointer_width = "64")]
    const FS_IOC_SETFLAGS: libc::c_ulong = 0x4008_6602;
    #[cfg(target_pointer_width = "32")]
    const FS_IOC_GETFLAGS: libc::c_ulong = 0x8004_6601;
    #[cfg(target_pointer_width = "32")]
    const FS_IOC_SETFLAGS: libc::c_ulong = 0x4004_6602;
    const FS_NOCOW_FL: libc::c_long = 0x0080_0000;

    let fd = file.as_raw_fd();
    // Kernel `FS_IOC_{GET,SET}FLAGS` expects a `c_long` (`_IOC_SIZE == sizeof(long)`).
    let mut flags: libc::c_long = 0;
    // SAFETY: `FS_IOC_GETFLAGS` reads a `c_long` into `flags` from valid `fd`.
    let get_rc = unsafe { libc::ioctl(fd, FS_IOC_GETFLAGS as _, &raw mut flags) };
    if get_rc != 0 {
        return false;
    }
    flags |= FS_NOCOW_FL;
    // SAFETY: `FS_IOC_SETFLAGS` writes a `c_long` from `flags` to valid `fd`.
    let set_rc = unsafe { libc::ioctl(fd, FS_IOC_SETFLAGS as _, &raw const flags) };
    set_rc == 0
}

/// Best-effort preallocation for `AllocationMode::Allocate` on Unix, falling back to `set_len`.
#[cfg(unix)]
pub fn try_preallocate(file: &File, len: u64) -> std::io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    {
        if len > 0
            && let Ok(off_len) = libc::off_t::try_from(len)
        {
            // SAFETY: `file.as_raw_fd()` is a valid open file descriptor.
            let rc = unsafe { libc::posix_fallocate(file.as_raw_fd(), 0, off_len) };
            if rc == 0 {
                return Ok(());
            }
            if rc != libc::EINVAL && rc != libc::EOPNOTSUPP && rc != libc::ENOSYS {
                return Err(std::io::Error::from_raw_os_error(rc));
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if len > 0
            && let Ok(off_len) = libc::off_t::try_from(len)
        {
            let mut store = libc::fstore_t {
                fst_flags: libc::F_ALLOCATECONTIG,
                fst_posmode: libc::F_PEOFPOSMODE,
                fst_offset: 0,
                fst_length: off_len,
                fst_bytesalloc: 0,
            };
            // SAFETY: `F_PREALLOCATE` takes a valid `*mut fstore_t` for `file.as_raw_fd()`.
            let mut rc =
                unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PREALLOCATE, &raw mut store) };
            if rc != 0 {
                store.fst_flags = libc::F_ALLOCATEALL;
                // SAFETY: Retry non-contiguous allocation with valid `store`.
                rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PREALLOCATE, &raw mut store) };
            }
            let _ = rc; // Ignore APFS EINVAL and enforce exact EOF via `set_len`.
        }
    }
    file.set_len(len)
}

/// Advises the OS kernel not to retain pages in page cache (`POSIX_FADV_DONTNEED`).
#[cfg(target_os = "linux")]
pub fn hint_dont_need(file: &File, offset: u64, len: u64) {
    if let (Ok(off), Ok(l)) = (libc::off_t::try_from(offset), libc::off_t::try_from(len)) {
        // SAFETY: `file.as_raw_fd()` is valid; `posix_fadvise` is advisory.
        unsafe {
            let _ = libc::posix_fadvise(file.as_raw_fd(), off, l, libc::POSIX_FADV_DONTNEED);
        }
    }
}

/// Vectored positional read looping over `EINTR`, short reads, and `MAX_IOV_BATCH = 64` chunks.
#[cfg(unix)]
pub fn preadv_all(file: &File, bufs: &mut [&mut [u8]], mut offset: u64) -> std::io::Result<usize> {
    let lengths: Vec<usize> = bufs.iter().map(|b| b.len()).collect();
    let total_expected: usize = lengths.iter().try_fold(0_usize, |acc, &l| {
        acc.checked_add(l).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "iovec length overflow")
        })
    })?;
    if total_expected == 0 {
        return Ok(0);
    }

    let fd = file.as_raw_fd();
    let mut cursor = Some((0_usize, 0_usize));
    let mut total_read = 0_usize;

    while let Some((start_idx, start_intra)) = cursor {
        let mut iovs = [libc::iovec {
            iov_base: core::ptr::null_mut(),
            iov_len: 0,
        }; MAX_IOV_BATCH];
        let mut count = 0_usize;
        let mut cur_idx = start_idx;
        let mut cur_intra = start_intra;

        while count < MAX_IOV_BATCH {
            let Some(buf) = bufs.get_mut(cur_idx) else {
                break;
            };
            if let Some(sub) = buf.get_mut(cur_intra..)
                && !sub.is_empty()
                && let Some(slot) = iovs.get_mut(count)
            {
                slot.iov_base = sub.as_mut_ptr().cast::<libc::c_void>();
                slot.iov_len = sub.len();
                count = count.saturating_add(1);
            }
            cur_idx = cur_idx.saturating_add(1);
            cur_intra = 0;
        }

        if count == 0 {
            break;
        }

        let iovcnt = libc::c_int::try_from(count).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "iovcnt overflow")
        })?;
        let off_t = libc::off_t::try_from(offset).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "offset overflow")
        })?;

        // SAFETY: Every populated `iovs[..count]` points into distinct disjoint mutable
        // sub-slices of `bufs`, valid for the duration of the synchronous `preadv` call.
        let n = unsafe { libc::preadv(fd, iovs.as_ptr(), iovcnt, off_t) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF during positional read",
            ));
        }

        let read_bytes = usize::try_from(n)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "negative preadv"))?;
        total_read = total_read.saturating_add(read_bytes);
        let read_u64 = u64::try_from(read_bytes).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "read size overflow")
        })?;
        offset = offset.checked_add(read_u64).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "offset overflow")
        })?;
        cursor = advance_iov_cursor(&lengths, start_idx, start_intra, read_bytes);
    }

    Ok(total_read)
}

/// Vectored positional write looping over `EINTR`, short writes, and `MAX_IOV_BATCH = 64` chunks.
#[cfg(unix)]
pub fn pwritev_all(file: &File, bufs: &[&[u8]], mut offset: u64) -> std::io::Result<usize> {
    let lengths: Vec<usize> = bufs.iter().map(|b| b.len()).collect();
    let total_expected: usize = lengths.iter().try_fold(0_usize, |acc, &l| {
        acc.checked_add(l).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "iovec length overflow")
        })
    })?;
    if total_expected == 0 {
        return Ok(0);
    }

    let fd = file.as_raw_fd();
    let mut cursor = Some((0_usize, 0_usize));
    let mut total_written = 0_usize;

    while let Some((start_idx, start_intra)) = cursor {
        let mut iovs = [libc::iovec {
            iov_base: core::ptr::null_mut(),
            iov_len: 0,
        }; MAX_IOV_BATCH];
        let mut count = 0_usize;
        let mut cur_idx = start_idx;
        let mut cur_intra = start_intra;

        while count < MAX_IOV_BATCH {
            let Some(buf) = bufs.get(cur_idx) else {
                break;
            };
            if let Some(sub) = buf.get(cur_intra..)
                && !sub.is_empty()
                && let Some(slot) = iovs.get_mut(count)
            {
                slot.iov_base = sub.as_ptr().cast_mut().cast::<libc::c_void>();
                slot.iov_len = sub.len();
                count = count.saturating_add(1);
            }
            cur_idx = cur_idx.saturating_add(1);
            cur_intra = 0;
        }

        if count == 0 {
            break;
        }

        let iovcnt = libc::c_int::try_from(count).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "iovcnt overflow")
        })?;
        let off_t = libc::off_t::try_from(offset).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "offset overflow")
        })?;

        // SAFETY: Every populated `iovs[..count]` points into valid immutable sub-slices of
        // `bufs` (`pwritev` only reads from `iov_base`).
        let n = unsafe { libc::pwritev(fd, iovs.as_ptr(), iovcnt, off_t) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "pwritev wrote 0 bytes",
            ));
        }

        let written_bytes = usize::try_from(n).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "negative pwritev")
        })?;
        total_written = total_written.saturating_add(written_bytes);
        let written_u64 = u64::try_from(written_bytes).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "write size overflow")
        })?;
        offset = offset.checked_add(written_u64).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "offset overflow")
        })?;
        cursor = advance_iov_cursor(&lengths, start_idx, start_intra, written_bytes);
    }

    Ok(total_written)
}

fn resolve_existing_dir(path: &Path) -> std::io::Result<PathBuf> {
    if path.as_os_str().is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path cannot be empty",
        ));
    }

    let mut cur = path.to_path_buf();
    loop {
        match std::fs::metadata(&cur) {
            Ok(meta) => {
                if meta.is_dir() {
                    return Ok(cur);
                }
                match cur.parent() {
                    Some(p) if !p.as_os_str().is_empty() => cur = p.to_path_buf(),
                    Some(_) if cur != Path::new(".") => cur = PathBuf::from("."),
                    _ => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::NotFound,
                            "no existing ancestor directory found",
                        ));
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => match cur.parent() {
                Some(p) if !p.as_os_str().is_empty() => cur = p.to_path_buf(),
                Some(_) if cur != Path::new(".") => cur = PathBuf::from("."),
                _ => return Err(err),
            },
            Err(err) => return Err(err),
        }
    }
}

/// Queries available filesystem space (bytes available to non-privileged caller) for `path`,
/// walking up to the nearest existing ancestor directory if `path` does not yet exist.
pub fn available_disk_space(path: &Path) -> std::io::Result<u64> {
    let existing_dir = resolve_existing_dir(path)?;

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let c_path = CString::new(existing_dir.as_os_str().as_bytes()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "path contains embedded NUL byte",
            )
        })?;
        // SAFETY: `libc::statvfs` is a plain C struct; zero-initialization is valid before the call.
        let mut st: libc::statvfs = unsafe { core::mem::zeroed() };
        loop {
            // SAFETY: `c_path.as_ptr()` is a valid NUL-terminated string and `&raw mut st` is
            // valid writable stack storage for `libc::statvfs`.
            let rc = unsafe { libc::statvfs(c_path.as_ptr(), &raw mut st) };
            if rc == 0 {
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        fn stat_field_to_u64<T: TryInto<u64>>(val: T) -> u64 {
            val.try_into().unwrap_or(0)
        }
        let bavail = stat_field_to_u64(st.f_bavail);
        let frsize = stat_field_to_u64(st.f_frsize);
        let bsize = stat_field_to_u64(st.f_bsize);
        let unit = if frsize > 0 { frsize } else { bsize };
        Ok(bavail.saturating_mul(unit))
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

        if existing_dir.as_os_str().encode_wide().any(|u| u == 0) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "path contains embedded NUL",
            ));
        }
        let wide: Vec<u16> = existing_dir
            .as_os_str()
            .encode_wide()
            .chain(core::iter::once(0))
            .collect();
        let mut free_bytes_available: u64 = 0;
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 directory path and `free_bytes_available`
        // is valid writable stack storage; optional total/free out-pointers are NULL per Win32 API.
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &raw mut free_bytes_available,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(free_bytes_available)
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = existing_dir;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "available_disk_space unsupported on this target",
        ))
    }
}

/// Cross-platform options for handle-pinned confined file opens in `bt-sys`.
///
/// The flags double as the open *intent* for the hard-link policy:
/// - a **read-only** open (only `read` set) accepts files with more than one hard link, so
///   payload files hardlinked by media managers / cross-seed tools keep seeding;
/// - any **mutating** open ([`mutates`](Self::mutates): `write`, `create`, `create_new`,
///   `truncate` or `append`) refuses a file with `nlink > 1`, so a file living outside the
///   save root can never be modified or clobbered through a link planted inside it.
///
/// `truncate` is applied with `set_len(0)` only after the opened handle passed every
/// confinement and hard-link check; a refused open never changes the file's content.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConfinedOpenOptions {
    pub read: bool,
    pub write: bool,
    pub create: bool,
    pub create_new: bool,
    pub truncate: bool,
    pub append: bool,
}

impl ConfinedOpenOptions {
    /// Returns `true` when the open may create the file or change its content, which is when
    /// hard-linked targets (`nlink > 1`) are refused.
    #[must_use]
    pub const fn mutates(&self) -> bool {
        self.write || self.create || self.create_new || self.truncate || self.append
    }

    /// Rejects flag combinations that cannot be honoured safely (`truncate` needs plain write
    /// access because it is applied via `set_len(0)` after validation).
    fn validate(&self) -> std::io::Result<()> {
        if self.truncate && (!self.write || self.append) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "confined truncate requires write access without append",
            ));
        }
        Ok(())
    }
}

/// Windows `FILE_FLAG_OPEN_REPARSE_POINT` (`0x0020_0000`) for `OpenOptionsExt::custom_flags`.
pub const WIN_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Validates a single relative path segment (no empty, `.`, `..`, NUL, `/`, or `\`).
pub fn validate_single_confined_segment(seg: &OsStr) -> std::io::Result<()> {
    if seg.is_empty() || seg == "." || seg == ".." {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "confined segment cannot be empty, '.', or '..'",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let bytes = seg.as_bytes();
        if bytes.contains(&0) || bytes.contains(&b'/') || bytes.contains(&b'\\') {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "confined segment contains NUL or path separator",
            ));
        }
    }
    #[cfg(not(unix))]
    {
        let s = seg.to_string_lossy();
        if s.contains('\0') || s.contains('/') || s.contains('\\') {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "confined segment contains NUL or path separator",
            ));
        }
    }
    Ok(())
}

/// Normalizes a Windows DOS/UNC final path or canonical root for case-insensitive
/// prefix-boundary comparisons (`\\?\C:\...`, `\\?\UNC\srv\share\...`).
#[must_use]
pub fn normalize_win_dos_path(path: &str) -> String {
    let stripped = if let Some(unc) = path
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| path.strip_prefix(r"\\?\unc\"))
    {
        format!(r"\\{unc}")
    } else if let Some(rest) = path.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        path.to_owned()
    };

    let mut norm = stripped.replace('/', r"\");
    // Trim trailing backslashes except for bare drive roots (`C:\`).
    while norm.len() > 3 && norm.ends_with('\\') {
        norm.pop();
    }
    norm.to_ascii_lowercase()
}

/// Returns `true` iff `final_path` is strictly nested inside `canon_root` on Windows.
#[must_use]
pub fn is_win_final_path_within_root(final_path: &str, canon_root: &str) -> bool {
    let root = normalize_win_dos_path(canon_root);
    if root.is_empty() {
        return false;
    }
    let target = normalize_win_dos_path(final_path);
    let Some(rest) = target.strip_prefix(&root) else {
        return false;
    };
    !rest.is_empty() && (root.ends_with('\\') || rest.starts_with('\\'))
}

/// Checks a kernel-resolved Windows final path (as returned by `GetFinalPathNameByHandleW`)
/// against `canon_root`, returning `PermissionDenied` when it is not strictly inside the root.
///
/// This is the decision applied to every opened handle and, after a rename, to the renamed
/// handle's *real* final path (a lexical pre-check alone can be bypassed by swapping a parent
/// directory for a junction). It is pure string logic and compiled on every platform so it can
/// be unit-tested anywhere.
pub fn check_win_final_path_within_root(
    final_path: &str,
    canon_root: &Path,
) -> std::io::Result<()> {
    let root_str = canon_root.to_string_lossy();
    if !is_win_final_path_within_root(final_path, &root_str) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "opened handle final path '{final_path}' escaped canon_root '{}'",
                canon_root.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn os_str_to_cstring(seg: &OsStr) -> std::io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(seg.as_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path component contains interior NUL byte",
        )
    })
}

#[cfg(unix)]
pub(crate) fn fstatat_is_symlink(
    dir_fd: RawFd,
    c_name: &std::ffi::CStr,
) -> std::io::Result<Option<bool>> {
    // SAFETY: `libc::stat` is a plain C struct; zero-initialization is valid prior to `fstatat`.
    let mut st: libc::stat = unsafe { core::mem::zeroed() };
    // SAFETY: `dir_fd` is an open directory fd, `c_name` is NUL-terminated, `st` is valid stack storage.
    let rc = unsafe {
        libc::fstatat(
            dir_fd,
            c_name.as_ptr(),
            &raw mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        return Err(err);
    }
    Ok(Some((st.st_mode & libc::S_IFMT) == libc::S_IFLNK))
}

#[cfg(unix)]
fn open_dir_segment(parent_fd: RawFd, seg: &OsStr, create_missing: bool) -> std::io::Result<File> {
    validate_single_confined_segment(seg)?;
    let c_seg = os_str_to_cstring(seg)?;
    let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `parent_fd` is a valid directory fd and `c_seg` is a NUL-terminated segment.
    let mut fd = unsafe { libc::openat(parent_fd, c_seg.as_ptr(), dir_flags) };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) && create_missing {
            // SAFETY: `parent_fd` is a valid directory fd and `c_seg` is NUL-terminated.
            let mk = unsafe { libc::mkdirat(parent_fd, c_seg.as_ptr(), 0o777) };
            if mk != 0 {
                let mk_err = std::io::Error::last_os_error();
                if mk_err.raw_os_error() != Some(libc::EEXIST) {
                    return Err(mk_err);
                }
            }
            // SAFETY: Retry `openat` with `O_NOFOLLOW | O_DIRECTORY` after creation/race.
            fd = unsafe { libc::openat(parent_fd, c_seg.as_ptr(), dir_flags) };
        } else if err.raw_os_error() == Some(libc::ENOTDIR) {
            if matches!(fstatat_is_symlink(parent_fd, &c_seg)?, Some(true)) {
                return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
            }
            return Err(err);
        } else {
            return Err(err);
        }
    }
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOTDIR)
            && matches!(fstatat_is_symlink(parent_fd, &c_seg)?, Some(true))
        {
            return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
        }
        return Err(err);
    }
    // SAFETY: `fd` was just returned by `openat` and is uniquely owned.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Walks `dir_segments` strictly inside `canon_root` using handle-pinned `openat` (`O_DIRECTORY | O_NOFOLLOW`).
#[cfg(unix)]
pub fn open_confined_dir_unix(
    canon_root: &Path,
    dir_segments: &[&OsStr],
    create_missing: bool,
) -> std::io::Result<File> {
    let c_root = os_str_to_cstring(canon_root.as_os_str())?;
    let root_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `c_root` is a valid NUL-terminated canonical root path.
    let root_fd = unsafe { libc::open(c_root.as_ptr(), root_flags) };
    if root_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `root_fd` was just returned by `open` and is uniquely owned.
    let mut cur_dir = unsafe { File::from_raw_fd(root_fd) };
    for &seg in dir_segments {
        cur_dir = open_dir_segment(cur_dir.as_raw_fd(), seg, create_missing)?;
    }
    Ok(cur_dir)
}

/// Opens or creates a regular file strictly inside `canon_root` via handle-pinned `openat(..., O_NOFOLLOW)`.
///
/// On Linux 5.6+, uses `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` as a fast path when opening
/// existing files and falls back transparently to per-segment `openat(O_NOFOLLOW)` on older kernels
/// or directory creation.
///
/// Hard links (`st_nlink > 1`) are refused for mutating opens and accepted for read-only opens
/// (see [`ConfinedOpenOptions`]). `O_TRUNC` is never passed to the kernel: truncation happens
/// via `ftruncate` only after the descriptor passed the regular-file and hard-link checks.
#[cfg(unix)]
pub fn open_confined_file_unix(
    canon_root: &Path,
    dir_segments: &[&OsStr],
    file_name: &OsStr,
    opts: ConfinedOpenOptions,
    create_dirs: bool,
) -> std::io::Result<(File, bool)> {
    use std::os::unix::fs::MetadataExt as _;

    opts.validate()?;
    validate_single_confined_segment(file_name)?;
    for &seg in dir_segments {
        validate_single_confined_segment(seg)?;
    }
    let access = match (opts.read, opts.write) {
        (true, true) => libc::O_RDWR,
        (false, true) => libc::O_WRONLY,
        (true, false) | (false, false) => libc::O_RDONLY,
    };
    // Deliberately no `O_TRUNC`: an existing file must be validated before it is truncated.
    let mut base_flags = access | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    if opts.append {
        base_flags |= libc::O_APPEND;
    }

    #[cfg(target_os = "linux")]
    let openat2_result: Option<(File, bool)> = if !opts.create && !opts.create_new {
        try_openat2_existing_linux(canon_root, dir_segments, file_name, base_flags)?
    } else {
        None
    };
    #[cfg(not(target_os = "linux"))]
    let openat2_result: Option<(File, bool)> = None;

    let (file, created) = if let Some(opened) = openat2_result {
        opened
    } else {
        let dir_fd = open_confined_dir_unix(
            canon_root,
            dir_segments,
            create_dirs || opts.create || opts.create_new,
        )?;
        let c_file = os_str_to_cstring(file_name)?;

        if opts.create_new {
            let create_flags = base_flags | libc::O_CREAT | libc::O_EXCL;
            // SAFETY: `dir_fd` is a valid directory fd and `c_file` is NUL-terminated.
            let fd =
                unsafe { libc::openat(dir_fd.as_raw_fd(), c_file.as_ptr(), create_flags, 0o666) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: `fd` was just returned by `openat`.
            (unsafe { File::from_raw_fd(fd) }, true)
        } else if opts.create {
            let create_access = if opts.read || opts.write {
                libc::O_RDWR
            } else {
                libc::O_RDONLY
            };
            let mut create_flags = create_access
                | libc::O_NOFOLLOW
                | libc::O_CLOEXEC
                | libc::O_NONBLOCK
                | libc::O_CREAT
                | libc::O_EXCL;
            if opts.append {
                create_flags |= libc::O_APPEND;
            }
            // SAFETY: `dir_fd` is a valid directory fd and `c_file` is NUL-terminated.
            let fd =
                unsafe { libc::openat(dir_fd.as_raw_fd(), c_file.as_ptr(), create_flags, 0o666) };
            if fd >= 0 {
                // SAFETY: `fd` was just returned by `openat`.
                (unsafe { File::from_raw_fd(fd) }, true)
            } else {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EEXIST) {
                    return Err(err);
                }
                // SAFETY: `dir_fd` is a valid directory fd and `c_file` is NUL-terminated.
                let open_fd =
                    unsafe { libc::openat(dir_fd.as_raw_fd(), c_file.as_ptr(), base_flags, 0) };
                if open_fd < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // SAFETY: `open_fd` was just returned by `openat`.
                (unsafe { File::from_raw_fd(open_fd) }, false)
            }
        } else {
            // SAFETY: `dir_fd` is a valid directory fd and `c_file` is NUL-terminated.
            let fd = unsafe { libc::openat(dir_fd.as_raw_fd(), c_file.as_ptr(), base_flags, 0) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: `fd` was just returned by `openat`.
            (unsafe { File::from_raw_fd(fd) }, false)
        }
    };

    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "opened descriptor is not a confined regular file",
        ));
    }
    if opts.mutates() && meta.nlink() > 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing hardlinked file (nlink > 1) for write/create/truncate open",
        ));
    }

    // Clear `O_NONBLOCK` once we know the fd refers to a regular file.
    // SAFETY: `file.as_raw_fd()` is a valid open regular file descriptor.
    let fl = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if fl >= 0 && (fl & libc::O_NONBLOCK) != 0 {
        // SAFETY: Clears `O_NONBLOCK` on valid regular file descriptor.
        let _ = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, fl & !libc::O_NONBLOCK) };
    }

    // Truncate only now that the descriptor is a confined, non-hardlinked regular file.
    if opts.truncate && !created {
        file.set_len(0)?;
    }

    Ok((file, created))
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct LinuxOpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

#[cfg(target_os = "linux")]
fn try_openat2_existing_linux(
    canon_root: &Path,
    dir_segments: &[&OsStr],
    file_name: &OsStr,
    open_flags: i32,
) -> std::io::Result<Option<(File, bool)>> {
    use std::os::unix::ffi::OsStrExt as _;

    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_BENEATH: u64 = 0x08;

    let c_root = os_str_to_cstring(canon_root.as_os_str())?;
    let root_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `c_root` is a valid NUL-terminated canonical root path.
    let root_fd = unsafe { libc::open(c_root.as_ptr(), root_flags) };
    if root_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `root_fd` is newly opened and owned locally.
    let root_file = unsafe { File::from_raw_fd(root_fd) };

    let mut rel_bytes = Vec::new();
    for &seg in dir_segments {
        if !rel_bytes.is_empty() {
            rel_bytes.push(b'/');
        }
        rel_bytes.extend_from_slice(seg.as_bytes());
    }
    if !rel_bytes.is_empty() {
        rel_bytes.push(b'/');
    }
    rel_bytes.extend_from_slice(file_name.as_bytes());
    let c_rel = std::ffi::CString::new(rel_bytes).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path component contains interior NUL byte",
        )
    })?;

    let flags_u64 = u64::try_from(open_flags).unwrap_or(0);
    let how = LinuxOpenHow {
        flags: flags_u64,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
    };
    // SAFETY: `root_file.as_raw_fd()` is a live directory fd, `c_rel` is NUL-terminated,
    // and `how` matches Linux `struct open_how` layout and size.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root_file.as_raw_fd(),
            c_rel.as_ptr(),
            &raw const how,
            core::mem::size_of::<LinuxOpenHow>(),
        )
    };
    if fd >= 0 {
        let raw_fd = i32::try_from(fd).map_err(|_| std::io::Error::other("openat2 fd overflow"))?;
        // SAFETY: `raw_fd` was returned by `openat2` and is uniquely owned.
        return Ok(Some((unsafe { File::from_raw_fd(raw_fd) }, false)));
    }

    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ENOSYS) | Some(libc::EPERM) | Some(libc::EINVAL) => Ok(None),
        Some(libc::EXDEV) => Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "openat2 RESOLVE_BENEATH rejected escape attempt",
        )),
        Some(libc::ELOOP) => Err(err),
        _ => Err(err),
    }
}

/// Removes a regular file strictly inside `canon_root` via handle-pinned `openat` + `unlinkat`.
#[cfg(unix)]
pub fn remove_confined_file_unix(
    canon_root: &Path,
    dir_segments: &[&OsStr],
    file_name: &OsStr,
) -> std::io::Result<bool> {
    validate_single_confined_segment(file_name)?;
    let dir_fd = match open_confined_dir_unix(canon_root, dir_segments, false) {
        Ok(fd) => fd,
        Err(err)
            if err.raw_os_error() == Some(libc::ENOENT)
                || err.raw_os_error() == Some(libc::ENOTDIR) =>
        {
            return Ok(false);
        }
        Err(err) => return Err(err),
    };

    let c_file = os_str_to_cstring(file_name)?;
    match fstatat_is_symlink(dir_fd.as_raw_fd(), &c_file)? {
        None => return Ok(false),
        Some(true) => return Err(std::io::Error::from_raw_os_error(libc::ELOOP)),
        Some(false) => {}
    }

    // SAFETY: `dir_fd` is a verified confined parent directory and `c_file` is NUL-terminated.
    let rc = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), c_file.as_ptr(), 0) };
    if rc == 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ENOENT) {
        return Ok(false);
    }
    Err(err)
}

/// Creates a symlink strictly inside a handle-pinned confined directory on Unix (`symlinkat`).
#[cfg(unix)]
pub fn create_confined_symlink_unix(
    canon_root: &Path,
    link_dir_segments: &[&OsStr],
    link_name: &OsStr,
    target: &OsStr,
) -> std::io::Result<()> {
    validate_single_confined_segment(link_name)?;
    let dir_fd = open_confined_dir_unix(canon_root, link_dir_segments, true)?;
    let c_link = os_str_to_cstring(link_name)?;
    let c_target = os_str_to_cstring(target)?;
    // SAFETY: `dir_fd` is a valid confined parent directory and both C strings are NUL-terminated.
    let rc = unsafe { libc::symlinkat(c_target.as_ptr(), dir_fd.as_raw_fd(), c_link.as_ptr()) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Verifies on Windows that an opened `File` handle is NOT a reparse point, NOT a directory,
/// NOT a hardlink (`nNumberOfLinks <= 1`), and that its kernel-resolved final path
/// (`GetFinalPathNameByHandleW`) lies strictly inside `canon_root`.
///
/// This standalone check is always strict about hard links because it cannot know the handle's
/// access intent; [`open_confined_file_windows`] applies the intent-aware policy described on
/// [`ConfinedOpenOptions`] (hard links accepted for read-only opens).
#[cfg(windows)]
pub fn verify_opened_handle_confined(file: &File, canon_root: &Path) -> std::io::Result<()> {
    verify_opened_handle_confined_inner(file, canon_root, true, false)
}

#[cfg(windows)]
pub(crate) fn verify_opened_handle_confined_inner(
    file: &File,
    canon_root: &Path,
    reject_hardlinks: bool,
    expect_dir: bool,
) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        GetFileInformationByHandle,
    };

    let handle = file.as_raw_handle();
    // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain C struct; zero-init is valid before win32 call.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { core::mem::zeroed() };
    // SAFETY: `handle` is an owned open `File` handle and `info` is valid stack storage.
    let info_ok = unsafe { GetFileInformationByHandle(handle, &raw mut info) };
    if info_ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "opened Windows handle is a reparse point",
        ));
    }
    let is_dir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if expect_dir && !is_dir {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "opened Windows handle is not a directory",
        ));
    }
    if !expect_dir && is_dir {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "opened Windows handle is a directory",
        ));
    }
    if reject_hardlinks && info.nNumberOfLinks > 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "opened Windows handle is a hardlink (nNumberOfLinks > 1)",
        ));
    }

    let final_path = query_final_path_by_handle(handle)?;
    check_win_final_path_within_root(&final_path, canon_root)
}

#[cfg(windows)]
fn query_final_path_by_handle(
    handle: windows_sys::Win32::Foundation::HANDLE,
) -> std::io::Result<String> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW, VOLUME_NAME_DOS,
    };

    let flags = FILE_NAME_NORMALIZED | VOLUME_NAME_DOS;
    // SAFETY: Querying required UTF-16 character count with null buffer and zero size.
    let needed = unsafe { GetFinalPathNameByHandleW(handle, core::ptr::null_mut(), 0, flags) };
    if needed == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let buf_len = usize::try_from(needed).unwrap_or(512).saturating_add(1);
    let mut buf = vec![0_u16; buf_len];
    let cap_u32 = u32::try_from(buf.len()).unwrap_or(u32::MAX);
    // SAFETY: `handle` is a valid file handle and `buf` has writable space for `cap_u32` UTF-16 units.
    let written = unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), cap_u32, flags) };
    if written == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let used = usize::try_from(written).unwrap_or(0).min(buf.len());
    let Some(wide_slice) = buf.get(..used) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid final path buffer length",
        ));
    };
    Ok(String::from_utf16_lossy(wide_slice))
}

#[cfg(windows)]
pub(crate) fn encode_wide_nul(path: &Path) -> std::io::Result<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt as _;
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Windows path contains embedded NUL",
        ));
    }
    wide.push(0);
    Ok(wide)
}

#[cfg(windows)]
pub(crate) fn win_open_raw_handle(
    path: &Path,
    desired_access: u32,
    creation_disposition: u32,
    flags_and_attrs: u32,
    security_attrs: *const windows_sys::Win32::Security::SECURITY_ATTRIBUTES,
) -> std::io::Result<File> {
    use std::os::windows::io::FromRawHandle as _;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    let wide = encode_wide_nul(path)?;
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    // SAFETY: `wide` is NUL-terminated UTF-16 and `security_attrs` is either null or valid for this call.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            desired_access,
            share,
            security_attrs,
            creation_disposition,
            flags_and_attrs,
            core::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `handle` is uniquely owned and valid from `CreateFileW`.
    Ok(unsafe { File::from_raw_handle(handle.cast()) })
}

#[cfg(windows)]
pub(crate) fn win_mark_handle_delete_on_close(file: &File) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
    };

    let disp = FILE_DISPOSITION_INFO { DeleteFile: true };
    let size_u32 = u32::try_from(core::mem::size_of::<FILE_DISPOSITION_INFO>()).unwrap_or(1);
    // SAFETY: `file.as_raw_handle()` is valid and `disp` is valid stack storage.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&raw const disp).cast(),
            size_u32,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn win_open_confined_dir(
    canon_root: &Path,
    dir_segments: &[&OsStr],
    create_missing: bool,
) -> std::io::Result<(File, PathBuf)> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        OPEN_EXISTING,
    };

    let root_dir = win_open_raw_handle(
        canon_root,
        FILE_READ_ATTRIBUTES,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        core::ptr::null(),
    )?;
    // Verify root itself is a real non-reparse directory.
    {
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
            GetFileInformationByHandle,
        };
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain Win32 C struct initialized by `GetFileInformationByHandle`.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { core::mem::zeroed() };
        // SAFETY: `root_dir.as_raw_handle()` is valid and `info` is stack storage.
        if unsafe { GetFileInformationByHandle(root_dir.as_raw_handle(), &raw mut info) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "save root is a reparse point or not a directory",
            ));
        }
    }

    let mut cur_path = canon_root.to_path_buf();
    let mut cur_handle = root_dir;
    for &seg in dir_segments {
        validate_single_confined_segment(seg)?;
        cur_path.push(seg);

        let dir_flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
        let dir_file = match win_open_raw_handle(
            &cur_path,
            FILE_READ_ATTRIBUTES,
            OPEN_EXISTING,
            dir_flags,
            core::ptr::null(),
        ) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound && create_missing => {
                match std::fs::create_dir(&cur_path) {
                    Ok(()) => {}
                    Err(mk_err) if mk_err.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(mk_err) => return Err(mk_err),
                }
                win_open_raw_handle(
                    &cur_path,
                    FILE_READ_ATTRIBUTES,
                    OPEN_EXISTING,
                    dir_flags,
                    core::ptr::null(),
                )?
            }
            Err(err) => return Err(err),
        };
        verify_opened_handle_confined_inner(&dir_file, canon_root, false, true)?;
        cur_handle = dir_file;
    }

    Ok((cur_handle, cur_path))
}

/// Opens or creates a regular file strictly inside `canon_root` on Windows using per-segment
/// handle-verified directory traversal, `FILE_FLAG_OPEN_REPARSE_POINT`, `GetFinalPathNameByHandleW`
/// confinement verification, and the intent-aware hard-link policy of [`ConfinedOpenOptions`]
/// (`nNumberOfLinks > 1` refused for mutating opens, accepted for read-only opens).
///
/// The file is never opened with a truncating disposition: `truncate` is applied with
/// `set_len(0)` only after the handle passed confinement and hard-link verification.
#[cfg(windows)]
pub fn open_confined_file_windows(
    canon_root: &Path,
    dir_segments: &[&OsStr],
    file_name: &OsStr,
    opts: ConfinedOpenOptions,
    create_dirs: bool,
) -> std::io::Result<(File, bool)> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt as _;

    opts.validate()?;
    validate_single_confined_segment(file_name)?;
    let (_dir_handle, parent_dir) = win_open_confined_dir(
        canon_root,
        dir_segments,
        create_dirs || opts.create || opts.create_new,
    )?;
    let target_path = parent_dir.join(file_name);

    if let Ok(meta) = std::fs::symlink_metadata(&target_path) {
        use std::os::windows::fs::MetadataExt as _;
        const REPARSE: u32 = 0x0400;
        if meta.file_type().is_symlink() || (meta.file_attributes() & REPARSE) != 0 || meta.is_dir()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "refusing symlink/reparse/dir target: {}",
                    target_path.display()
                ),
            ));
        }
    }

    let (file, created) = if opts.create_new {
        let mut create_opts = OpenOptions::new();
        create_opts
            .read(true)
            .write(true)
            .create_new(true)
            .custom_flags(WIN_FLAG_OPEN_REPARSE_POINT);
        (create_opts.open(&target_path)?, true)
    } else if opts.create {
        let mut create_opts = OpenOptions::new();
        create_opts
            .read(true)
            .write(true)
            .create_new(true)
            .custom_flags(WIN_FLAG_OPEN_REPARSE_POINT);
        match create_opts.open(&target_path) {
            Ok(f) => (f, true),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                // Deliberately no `.truncate(..)`: validate the existing file first.
                let mut open_opts = OpenOptions::new();
                open_opts
                    .read(opts.read || !opts.write)
                    .write(opts.write)
                    .append(opts.append)
                    .custom_flags(WIN_FLAG_OPEN_REPARSE_POINT);
                (open_opts.open(&target_path)?, false)
            }
            Err(err) => return Err(err),
        }
    } else {
        // Deliberately no `.truncate(..)`: validate the existing file first.
        let mut open_opts = OpenOptions::new();
        open_opts
            .read(opts.read || !opts.write)
            .write(opts.write)
            .append(opts.append)
            .custom_flags(WIN_FLAG_OPEN_REPARSE_POINT);
        (open_opts.open(&target_path)?, false)
    };

    if let Err(err) = verify_opened_handle_confined_inner(&file, canon_root, opts.mutates(), false)
    {
        // Never call path-based `remove_file(&target_path)` after a confinement failure: if a
        // symlink/junction race redirected the path, unlinking by path could delete an external target.
        let _ = created;
        return Err(err);
    }

    // Truncate only now that the handle is a confined, non-hardlinked regular file.
    if opts.truncate && !created {
        file.set_len(0)?;
    }

    Ok((file, created))
}

/// Safely unlinks a regular file strictly inside `canon_root` using handle-pinned OS primitives
/// (`openat` + `unlinkat` on Unix; `CreateFileW(OPEN_REPARSE_POINT)` + `SetFileInformationByHandle(FileDispositionInfo)` on Windows).
pub fn unlink_confined(
    canon_root: &Path,
    dir_segments: &[&OsStr],
    file_name: &OsStr,
) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        remove_confined_file_unix(canon_root, dir_segments, file_name)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::{
            DELETE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, OPEN_EXISTING,
        };

        validate_single_confined_segment(file_name)?;
        let (_dir_handle, parent_dir) = match win_open_confined_dir(canon_root, dir_segments, false)
        {
            Ok(res) => res,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err),
        };
        let target_path = parent_dir.join(file_name);
        let file = match win_open_raw_handle(
            &target_path,
            DELETE | FILE_READ_ATTRIBUTES,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            core::ptr::null(),
        ) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err),
        };
        verify_opened_handle_confined_inner(&file, canon_root, false, false)?;
        win_mark_handle_delete_on_close(&file)?;
        Ok(true)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (canon_root, dir_segments, file_name);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "unlink_confined unsupported on this target",
        ))
    }
}

/// Error payload marking "this filesystem cannot perform an atomic no-replace rename"
/// (`linkat` failed because hard links are unsupported or not permitted). Callers detect it
/// with [`rename_requires_copy_fallback`] and degrade to an exclusive-create copy.
#[cfg(unix)]
#[derive(Debug)]
struct NoReplaceRenameUnsupported {
    errno: i32,
}

#[cfg(unix)]
impl std::fmt::Display for NoReplaceRenameUnsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "filesystem cannot rename without replacing (hard links unsupported, os error {}); copy fallback required",
            self.errno
        )
    }
}

#[cfg(unix)]
impl std::error::Error for NoReplaceRenameUnsupported {}

/// `linkat` errnos meaning the filesystem (exFAT/FAT/SMB/FUSE without link support) or its
/// policy cannot create the hard link the no-replace fallback needs.
#[cfg(unix)]
fn is_hardlink_unsupported_errno(code: i32) -> bool {
    code == libc::EPERM
        || code == libc::ENOTSUP
        || code == libc::EOPNOTSUPP
        || code == libc::EMLINK
        || code == libc::ENOSYS
}

/// Maps a failed `linkat` from the no-replace rename fallback: "hard links unsupported" errnos
/// become the copy-fallback marker; everything else (`EEXIST`, `EXDEV`, ...) is preserved.
#[cfg(unix)]
fn map_link_fallback_error(err: std::io::Error) -> std::io::Error {
    match err.raw_os_error() {
        Some(code) if is_hardlink_unsupported_errno(code) => std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            NoReplaceRenameUnsupported { errno: code },
        ),
        _ => err,
    }
}

/// Returns `true` when [`rename_confined_noreplace`] failed in a way that means "an in-place
/// rename is impossible here; copy to an exclusively created destination instead":
/// - the source and destination are on different filesystems ([`is_cross_device_error`]), or
/// - the filesystem supports neither an atomic no-replace rename nor hard links (Unix
///   `linkat` fallback failing with `EPERM` / `ENOTSUP` / `EOPNOTSUPP` / `EMLINK` / `ENOSYS`).
///
/// It is `false` for every other failure, in particular an existing destination
/// (`AlreadyExists`), which must stay a hard error.
#[must_use]
pub fn rename_requires_copy_fallback(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    let link_unsupported = err
        .get_ref()
        .is_some_and(|inner| inner.is::<NoReplaceRenameUnsupported>());
    #[cfg(not(unix))]
    let link_unsupported = false;
    link_unsupported || is_cross_device_error(err)
}

/// Outcome of the kernel's native atomic no-replace rename.
#[cfg(unix)]
enum NativeNoReplaceRename {
    Done,
    /// Kernel or filesystem lacks the primitive: use the `linkat` + `unlinkat` fallback.
    Unavailable,
    Failed(std::io::Error),
}

/// Atomic no-replace rename: `renameat2(RENAME_NOREPLACE)` on Linux and
/// `renameatx_np(RENAME_EXCL)` on macOS. Neither needs hard-link support.
#[cfg(unix)]
fn try_native_rename_noreplace(
    src_dir: RawFd,
    c_src: &std::ffi::CStr,
    dst_dir: RawFd,
    c_dst: &std::ffi::CStr,
) -> NativeNoReplaceRename {
    #[cfg(target_os = "linux")]
    {
        const RENAME_NOREPLACE: libc::c_uint = 1;
        // SAFETY: `src_dir` and `dst_dir` are open directory fds, `c_src` and `c_dst`
        // are valid NUL-terminated C strings.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                src_dir,
                c_src.as_ptr(),
                dst_dir,
                c_dst.as_ptr(),
                RENAME_NOREPLACE,
            )
        };
        if rc == 0 {
            return NativeNoReplaceRename::Done;
        }
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(code) if code == libc::ENOSYS || code == libc::EINVAL => {
                NativeNoReplaceRename::Unavailable
            }
            _ => NativeNoReplaceRename::Failed(err),
        }
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `src_dir` and `dst_dir` are open directory fds, `c_src` and `c_dst`
        // are valid NUL-terminated C strings; `RENAME_EXCL` fails with `EEXIST` instead of
        // replacing an existing destination.
        let rc = unsafe {
            libc::renameatx_np(
                src_dir,
                c_src.as_ptr(),
                dst_dir,
                c_dst.as_ptr(),
                libc::RENAME_EXCL,
            )
        };
        if rc == 0 {
            return NativeNoReplaceRename::Done;
        }
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            // `ENOTSUP`: the volume (FAT/exFAT/SMB) does not implement `RENAME_EXCL`.
            Some(code) if code == libc::ENOTSUP || code == libc::EINVAL || code == libc::ENOSYS => {
                NativeNoReplaceRename::Unavailable
            }
            _ => NativeNoReplaceRename::Failed(err),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (src_dir, c_src, dst_dir, c_dst);
        NativeNoReplaceRename::Unavailable
    }
}

/// Non-atomic no-replace rename fallback: `linkat` (fails with `EEXIST` when the destination
/// exists) followed by `unlinkat` of the source.
///
/// A crash between the two steps leaves source and destination as two links to one inode;
/// [`complete_interrupted_link_rename`] finishes that state when the rename is retried.
#[cfg(unix)]
fn link_unlink_rename_noreplace(
    src_dir: RawFd,
    c_src: &std::ffi::CStr,
    dst_dir: RawFd,
    c_dst: &std::ffi::CStr,
) -> std::io::Result<()> {
    // SAFETY: `src_dir` and `dst_dir` are valid directory fds and C strings are NUL-terminated.
    let link_rc = unsafe { libc::linkat(src_dir, c_src.as_ptr(), dst_dir, c_dst.as_ptr(), 0) };
    if link_rc != 0 {
        return Err(map_link_fallback_error(std::io::Error::last_os_error()));
    }
    // SAFETY: `src_dir` is a valid directory fd and `c_src` is NUL-terminated.
    let unlink_rc = unsafe { libc::unlinkat(src_dir, c_src.as_ptr(), 0) };
    if unlink_rc != 0 {
        let unlink_err = std::io::Error::last_os_error();
        // SAFETY: Best-effort cleanup of newly created destination link on unlink failure.
        unsafe {
            let _ = libc::unlinkat(dst_dir, c_dst.as_ptr(), 0);
        }
        return Err(unlink_err);
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn fstatat_nofollow(
    dir_fd: RawFd,
    c_name: &std::ffi::CStr,
) -> std::io::Result<libc::stat> {
    // SAFETY: `libc::stat` is a plain C struct; zero-initialization is valid prior to `fstatat`.
    let mut st: libc::stat = unsafe { core::mem::zeroed() };
    // SAFETY: `dir_fd` is an open directory fd, `c_name` is NUL-terminated, `st` is valid stack storage.
    let rc = unsafe {
        libc::fstatat(
            dir_fd,
            c_name.as_ptr(),
            &raw mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(st)
}

/// Completes a `linkat` + `unlinkat` rename that was interrupted after the link step.
///
/// When the destination already exists *and is the same inode as the source* (two regular-file
/// links to one file), the earlier attempt already published the destination; removing the
/// stale source link finishes the rename without touching any data. Returns `Ok(true)` when
/// it did so, `Ok(false)` when source and destination are unrelated files.
///
/// Without this, the leftover `nlink == 2` pair would be refused by every mutating confined
/// open (hard-link policy) and by every retry of the rename (`EEXIST`) forever.
#[cfg(unix)]
fn complete_interrupted_link_rename(
    src_dir: RawFd,
    c_src: &std::ffi::CStr,
    dst_dir: RawFd,
    c_dst: &std::ffi::CStr,
) -> std::io::Result<bool> {
    let (Ok(src_st), Ok(dst_st)) = (
        fstatat_nofollow(src_dir, c_src),
        fstatat_nofollow(dst_dir, c_dst),
    ) else {
        return Ok(false);
    };
    let both_regular = (src_st.st_mode & libc::S_IFMT) == libc::S_IFREG
        && (dst_st.st_mode & libc::S_IFMT) == libc::S_IFREG;
    if !both_regular || src_st.st_dev != dst_st.st_dev || src_st.st_ino != dst_st.st_ino {
        return Ok(false);
    }
    // SAFETY: `src_dir` is a valid directory fd and `c_src` is NUL-terminated; the destination
    // is another link to the same inode, so no data is lost.
    let rc = unsafe { libc::unlinkat(src_dir, c_src.as_ptr(), 0) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(true)
}

/// Windows: renames the file behind `file` (opened with `DELETE` access) to `dst_path` via
/// `SetFileInformationByHandle(FileRenameInfo, ReplaceIfExists = FALSE)`.
#[cfg(windows)]
fn win_rename_by_handle_noreplace(file: &File, dst_path: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_RENAME_INFO, FileRenameInfo, SetFileInformationByHandle,
    };

    let dst_wide: Vec<u16> = dst_path.as_os_str().encode_wide().collect();
    if dst_wide.is_empty() || dst_wide.contains(&0) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid Windows rename destination path",
        ));
    }
    let name_bytes = dst_wide
        .len()
        .checked_mul(2)
        .and_then(|b| u32::try_from(b).ok())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "destination path too long",
            )
        })?;

    let header_prefix_bytes = core::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let total_bytes = header_prefix_bytes
        .checked_add(usize::try_from(name_bytes).unwrap_or(usize::MAX))
        .and_then(|b| b.checked_add(2))
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "rename info size overflow",
            )
        })?;

    let words_len = total_bytes.div_ceil(8);
    let mut buf = vec![0_u64; words_len];
    let info_ptr = buf.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // SAFETY: `buf` is 8-byte aligned and sized >= `offset_of!(FILE_RENAME_INFO, FileName) + name_bytes + 2`.
    unsafe {
        (*info_ptr).Anonymous.ReplaceIfExists = false;
        (*info_ptr).RootDirectory = core::ptr::null_mut();
        (*info_ptr).FileNameLength = name_bytes;
        let dst_u16_ptr = (&raw mut (*info_ptr).FileName).cast::<u16>();
        core::ptr::copy_nonoverlapping(dst_wide.as_ptr(), dst_u16_ptr, dst_wide.len());
        *dst_u16_ptr.add(dst_wide.len()) = 0;
    }
    let total_u32 = u32::try_from(total_bytes).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "rename info u32 overflow")
    })?;
    // SAFETY: `file.as_raw_handle()` is valid and `info_ptr` holds initialized `FILE_RENAME_INFO` of `total_u32` bytes.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileRenameInfo,
            info_ptr.cast(),
            total_u32,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Windows implementation of [`rename_confined_noreplace`].
///
/// `before_rename` runs after every pre-rename check and immediately before the rename
/// syscall; production passes a no-op and tests use it to swap a destination directory for a
/// junction, proving the post-rename verification and rollback.
#[cfg(windows)]
fn rename_confined_noreplace_windows(
    src_canon_root: &Path,
    src_dir_segments: &[&OsStr],
    src_file_name: &OsStr,
    dst_canon_root: &Path,
    dst_dir_segments: &[&OsStr],
    dst_file_name: &OsStr,
    before_rename: impl FnOnce(),
) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, OPEN_EXISTING,
    };

    let (_src_dir_h, src_parent) = win_open_confined_dir(src_canon_root, src_dir_segments, false)?;
    let (_dst_dir_h, dst_parent) = win_open_confined_dir(dst_canon_root, dst_dir_segments, true)?;

    let src_path = src_parent.join(src_file_name);
    let dst_path = dst_parent.join(dst_file_name);

    // Verify destination does not already exist as a reparse point/symlink.
    if let Ok(meta) = std::fs::symlink_metadata(&dst_path) {
        use std::os::windows::fs::MetadataExt as _;
        const REPARSE: u32 = 0x0400;
        if meta.file_type().is_symlink() || (meta.file_attributes() & REPARSE) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "destination path is a symlink or reparse point",
            ));
        }
    }

    let dst_str = dst_path.to_string_lossy();
    let dst_root_str = dst_canon_root.to_string_lossy();
    if !is_win_final_path_within_root(&dst_str, &dst_root_str) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "rename destination escaped canon_root",
        ));
    }

    let src_file = win_open_raw_handle(
        &src_path,
        DELETE | FILE_READ_ATTRIBUTES,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        core::ptr::null(),
    )?;
    verify_opened_handle_confined_inner(&src_file, src_canon_root, false, false)?;

    before_rename();
    win_rename_by_handle_noreplace(&src_file, &dst_path)?;

    // The checks above are lexical / point-in-time: a destination directory can be swapped for
    // a junction before the rename lands. Ask the kernel where the still-open handle really
    // ended up and undo the rename if that is outside the destination root.
    let verified = query_final_path_by_handle(src_file.as_raw_handle())
        .and_then(|final_path| check_win_final_path_within_root(&final_path, dst_canon_root));
    if let Err(verify_err) = verified {
        let rollback = match win_rename_by_handle_noreplace(&src_file, &src_path) {
            Ok(()) => "rename rolled back".to_owned(),
            Err(rollback_err) => format!("rollback to source path failed: {rollback_err}"),
        };
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("rename destination escaped canon_root after rename: {verify_err}; {rollback}"),
        ));
    }
    Ok(())
}

/// Safely renames a confined regular file without overwriting an existing destination.
///
/// - Linux: `renameat2(RENAME_NOREPLACE)`; macOS: `renameatx_np(RENAME_EXCL)`. Both are atomic
///   and need no hard-link support.
/// - Other Unix, or when the kernel/filesystem lacks the native primitive: `linkat` +
///   `unlinkat`. If hard links are unsupported too (exFAT/FAT/SMB), the error satisfies
///   [`rename_requires_copy_fallback`] so the caller can copy to an exclusively created
///   destination instead.
/// - Windows: `SetFileInformationByHandle(FileRenameInfo, ReplaceIfExists = FALSE)`, followed
///   by a `GetFinalPathNameByHandleW` check of where the file really landed; a rename that
///   escaped `dst_canon_root` is rolled back and reported as `PermissionDenied`.
///
/// An existing destination fails with `AlreadyExists`, except on Unix when it is already a hard
/// link to the source (an earlier `linkat` + `unlinkat` attempt interrupted after the link
/// step): then the stale source link is removed and the rename completes.
///
/// Cross-device renames fail with `EXDEV` / `ERROR_NOT_SAME_DEVICE` ([`is_cross_device_error`]).
pub fn rename_confined_noreplace(
    src_canon_root: &Path,
    src_dir_segments: &[&OsStr],
    src_file_name: &OsStr,
    dst_canon_root: &Path,
    dst_dir_segments: &[&OsStr],
    dst_file_name: &OsStr,
) -> std::io::Result<()> {
    validate_single_confined_segment(src_file_name)?;
    validate_single_confined_segment(dst_file_name)?;

    #[cfg(unix)]
    {
        let src_dir = open_confined_dir_unix(src_canon_root, src_dir_segments, false)?;
        let dst_dir = open_confined_dir_unix(dst_canon_root, dst_dir_segments, true)?;
        let c_src = os_str_to_cstring(src_file_name)?;
        let c_dst = os_str_to_cstring(dst_file_name)?;

        match fstatat_is_symlink(src_dir.as_raw_fd(), &c_src)? {
            None => {
                return Err(std::io::Error::from_raw_os_error(libc::ENOENT));
            }
            Some(true) => return Err(std::io::Error::from_raw_os_error(libc::ELOOP)),
            Some(false) => {}
        }
        if matches!(fstatat_is_symlink(dst_dir.as_raw_fd(), &c_dst)?, Some(true)) {
            return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
        }

        let src_fd = src_dir.as_raw_fd();
        let dst_fd = dst_dir.as_raw_fd();
        let renamed = match try_native_rename_noreplace(src_fd, &c_src, dst_fd, &c_dst) {
            NativeNoReplaceRename::Done => Ok(()),
            NativeNoReplaceRename::Failed(err) => Err(err),
            NativeNoReplaceRename::Unavailable => {
                link_unlink_rename_noreplace(src_fd, &c_src, dst_fd, &c_dst)
            }
        };
        match renamed {
            Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {
                if complete_interrupted_link_rename(src_fd, &c_src, dst_fd, &c_dst)? {
                    Ok(())
                } else {
                    Err(err)
                }
            }
            other => other,
        }
    }

    #[cfg(windows)]
    {
        rename_confined_noreplace_windows(
            src_canon_root,
            src_dir_segments,
            src_file_name,
            dst_canon_root,
            dst_dir_segments,
            dst_file_name,
            || {},
        )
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
            std::io::ErrorKind::Unsupported,
            "rename_confined_noreplace unsupported on this target",
        ))
    }
}

/// Ensures `dir` exists with strict owner-only permissions (`0700` on Unix even if `dir`
/// pre-existed; protected single-owner NTFS DACL on Windows), rejecting symlinks/reparse points.
pub fn ensure_owner_only_dir(dir: &Path) -> std::io::Result<()> {
    if dir.as_os_str().is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "owner-only dir path cannot be empty",
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        use std::os::unix::io::{AsRawFd as _, FromRawFd as _, OwnedFd};
        if let Err(err) = std::fs::symlink_metadata(dir) {
            if err.kind() == std::io::ErrorKind::NotFound {
                let mut builder = std::fs::DirBuilder::new();
                builder.recursive(true).mode(0o700);
                builder.create(dir)?;
            } else {
                return Err(err);
            }
        }
        let c_dir = os_str_to_cstring(dir.as_os_str())?;
        // SAFETY: `c_dir` is a valid NUL-terminated path; `O_DIRECTORY | O_NOFOLLOW` opens only a
        // real directory handle so `fstat`/`fchmod` below cannot be redirected by a symlink race.
        let raw_fd = unsafe {
            libc::open(
                c_dir.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `raw_fd` is a newly opened directory descriptor owned exclusively here.
        let dir_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        // SAFETY: `libc::stat` is a plain C struct zero-initialized before `fstat`.
        let mut st: libc::stat = unsafe { core::mem::zeroed() };
        // SAFETY: `dir_fd` is a live fd and `st` is writable stack storage.
        if unsafe { libc::fstat(dir_fd.as_raw_fd(), &raw mut st) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("state directory is not a directory: {}", dir.display()),
            ));
        }
        // SAFETY: `geteuid()` takes no pointers and returns the calling process's effective UID.
        let our_uid = unsafe { libc::geteuid() };
        if st.st_uid != our_uid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "state directory uid {} != current euid {our_uid}: {}",
                    st.st_uid,
                    dir.display()
                ),
            ));
        }
        // SAFETY: `dir_fd` is a verified owner-owned directory descriptor.
        if unsafe { libc::fchmod(dir_fd.as_raw_fd(), 0o700) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const REPARSE: u32 = 0x0400;

        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink()
                    || (meta.file_attributes() & REPARSE) != 0
                    || !meta.is_dir()
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "state directory is invalid or a reparse point: {}",
                            dir.display()
                        ),
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(dir)?;
            }
            Err(err) => return Err(err),
        }
        win_owner_acl::apply_owner_only_dacl_to_path(dir, true)
    }

    #[cfg(not(any(unix, windows)))]
    {
        std::fs::create_dir_all(dir)
    }
}

/// Rejects symlinks/reparse points and hardlinks, enforcing owner-only `0600` (Unix) /
/// protected owner-only NTFS DACL (Windows) on an existing regular file.
pub fn restrict_owner_only_file_0600(path: &Path) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("refusing symlink or non-regular file: {}", path.display()),
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
        if meta.nlink() > 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing hardlinked secret/state file (nlink > 1)",
            ));
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)?;
        let fmeta = file.metadata()?;
        // SAFETY: `geteuid()` takes no pointers and returns the calling process's effective UID.
        let our_uid = unsafe { libc::geteuid() };
        if !fmeta.is_file() || fmeta.nlink() > 1 || fmeta.uid() != our_uid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing non-regular, hardlinked, or foreign-owned secret/state file",
            ));
        }
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        Ok(())
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const REPARSE: u32 = 0x0400;
        if (meta.file_attributes() & REPARSE) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("refusing Windows reparse point: {}", path.display()),
            ));
        }
        win_owner_acl::apply_owner_only_dacl_to_path(path, false)
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(())
    }
}

/// Atomically creates a brand-new regular file (`create_new`, `O_NOFOLLOW`) with strict
/// owner-only permissions (`0600` Unix, protected single-owner NTFS DACL on Windows).
pub fn create_owner_only_file_0600(path: &Path) -> std::io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
    }

    #[cfg(windows)]
    {
        win_owner_acl::create_owner_only_file_win(path)
    }

    #[cfg(not(any(unix, windows)))]
    {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)
    }
}

/// Opens an existing (or creates when `write == true`) non-symlink regular file with `O_NOFOLLOW` /
/// `FILE_FLAG_OPEN_REPARSE_POINT`, enforcing strict owner-only permissions (`0600` / protected owner DACL).
///
/// `truncate` (which requires `write`) is applied with `set_len(0)` only after the opened handle
/// was validated, so a refused open never destroys content. Hard-linked files (`nlink > 1`) are
/// refused for every open on Unix and for write/truncate opens on Windows: a secret/state file
/// must not be modifiable (or clobbered) through a link to some other file.
pub fn open_owner_only_file_0600(
    path: &Path,
    write: bool,
    truncate: bool,
) -> std::io::Result<File> {
    if truncate && !write {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "owner-only truncate requires write access",
        ));
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("refusing symlink or non-regular file: {}", path.display()),
            ));
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt as _;
            const REPARSE: u32 = 0x0400;
            if (meta.file_attributes() & REPARSE) != 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("refusing Windows reparse point: {}", path.display()),
                ));
            }
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
        // Deliberately no `.truncate(..)`: `O_TRUNC` would destroy the content before the
        // regular-file / hard-link checks below can refuse the open.
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true)
            .write(write)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
        if write {
            opts.create(true);
        }
        let file = opts.open(path)?;
        let meta = file.metadata()?;
        // SAFETY: `geteuid()` takes no pointers and returns the calling process's effective UID.
        let our_uid = unsafe { libc::geteuid() };
        if !meta.is_file() || meta.nlink() > 1 || meta.uid() != our_uid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "opened file is non-regular, hardlinked, or not owned by current user",
            ));
        }
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        if truncate {
            file.set_len(0)?;
        }
        Ok(file)
    }

    #[cfg(windows)]
    {
        open_owner_only_file_0600_win(path, write, truncate, || {})
    }

    #[cfg(not(any(unix, windows)))]
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(write).truncate(truncate);
        if write {
            opts.create(true);
        }
        opts.open(path)
    }
}

#[cfg(windows)]
fn open_owner_only_file_0600_win(
    path: &Path,
    write: bool,
    truncate: bool,
    before_restrict: impl FnOnce(),
) -> std::io::Result<File> {
    if write {
        match create_owner_only_file_0600(path) {
            Ok(f) => return Ok(f),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }
    // Deliberately no `.truncate(..)`: open with `WRITE_DAC` (+ `WRITE_OWNER` when permitted)
    // and validate + restrict the already-open `HANDLE` before truncating so a racing rename or
    // symlink swap cannot redirect ACL enforcement or truncation.
    let (file, can_write_owner) = win_owner_acl::open_owner_only_existing_file_win(path, write)?;
    before_restrict();
    // SAFETY: `file.as_raw_handle()` is an owned open handle with `FILE_READ_ATTRIBUTES` and
    // `WRITE_DAC` (plus `WRITE_OWNER` when `can_write_owner` is `true`).
    unsafe {
        win_owner_acl::restrict_owner_only_handle_0600(file.as_raw_handle(), can_write_owner)?;
    }
    if truncate {
        file.set_len(0)?;
    }
    Ok(file)
}

/// Verifies that `path` is owned by the current user and grants zero group/other (Unix) or
/// non-owner (Windows protected DACL) access.
pub fn verify_owner_only_path_acl(path: &Path) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "path is a symlink",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        // SAFETY: `geteuid()` takes no pointers and returns the calling process's effective UID.
        let our_uid = unsafe { libc::geteuid() };
        if meta.uid() != our_uid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("path uid {} != current euid {our_uid}", meta.uid()),
            ));
        }
        let mode = meta.permissions().mode();
        if (mode & 0o077) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("path permissions {mode:o} expose group/other bits"),
            ));
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        win_owner_acl::verify_owner_only_dacl_on_path(path, meta.is_dir())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(())
    }
}

#[cfg(windows)]
mod win_owner_acl {
    use core::ffi::c_void;
    use std::fs::File;
    use std::io;
    use std::path::Path;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, HANDLE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        GetSecurityInfo, SE_FILE_OBJECT, SetSecurityInfo,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_REVISION, ACL_SIZE_INFORMATION,
        AclSizeInformation, AddAccessAllowedAceEx, CONTAINER_INHERIT_ACE,
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation, GetLengthSid,
        GetTokenInformation, InitializeAcl, InitializeSecurityDescriptor, IsValidSid,
        OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
        SetSecurityDescriptorDacl, SetSecurityDescriptorOwner, TOKEN_INFORMATION_CLASS,
        TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER, TokenOwner, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CREATE_NEW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, OPEN_EXISTING, READ_CONTROL,
        WRITE_DAC, WRITE_OWNER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use super::win_open_raw_handle;

    struct OwnedHandle(HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned Win32 handle.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalAllocGuard(PSECURITY_DESCRIPTOR);
    impl Drop for LocalAllocGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `GetSecurityInfo` and must be freed via `LocalFree`.
                unsafe {
                    let _ = LocalFree(self.0);
                }
            }
        }
    }

    fn current_token_info_buf(
        info_class: TOKEN_INFORMATION_CLASS,
        min_size: usize,
        label: &str,
    ) -> io::Result<Vec<u64>> {
        let mut token: HANDLE = core::ptr::null_mut();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `token` is stack storage.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _token_guard = OwnedHandle(token);

        let mut needed: u32 = 0;
        // SAFETY: Query required token info length with null buffer.
        let _ = unsafe {
            GetTokenInformation(token, info_class, core::ptr::null_mut(), 0, &raw mut needed)
        };
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(i32::try_from(ERROR_INSUFFICIENT_BUFFER).unwrap_or(122))
            && needed == 0
        {
            return Err(err);
        }
        let needed_usize = usize::try_from(needed)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SID length overflow"))?;
        if needed_usize < min_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{label} buffer smaller than struct"),
            ));
        }
        let mut buf = vec![0_u64; needed_usize.div_ceil(8).max(1)];
        let buf_bytes = u32::try_from(buf.len().saturating_mul(8))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SID buffer overflow"))?;
        // SAFETY: `buf` is 8-byte aligned writable storage of `buf_bytes` bytes.
        if unsafe {
            GetTokenInformation(
                token,
                info_class,
                buf.as_mut_ptr().cast::<c_void>(),
                buf_bytes,
                &raw mut needed,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let actual_usize = usize::try_from(needed)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SID length overflow"))?;
        if actual_usize < min_size || actual_usize > buf.len().saturating_mul(8) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("GetTokenInformation returned invalid {label} length"),
            ));
        }
        Ok(buf)
    }

    fn current_user_sid_buf() -> io::Result<Vec<u64>> {
        current_token_info_buf(TokenUser, core::mem::size_of::<TOKEN_USER>(), "TOKEN_USER")
    }

    fn current_token_owner_sid_buf() -> io::Result<Vec<u64>> {
        current_token_info_buf(
            TokenOwner,
            core::mem::size_of::<TOKEN_OWNER>(),
            "TOKEN_OWNER",
        )
    }

    fn build_owner_acl(user_sid: PSID, is_dir: bool) -> io::Result<Vec<u64>> {
        // SAFETY: `user_sid` points inside caller's initialized `TOKEN_USER` buffer.
        if unsafe { IsValidSid(user_sid) } == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "process token user SID invalid",
            ));
        }
        // SAFETY: `user_sid` passed `IsValidSid`.
        let sid_len = usize::try_from(unsafe { GetLengthSid(user_sid) })
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SID length overflow"))?;
        let raw_bytes = core::mem::size_of::<ACL>()
            .checked_add(core::mem::size_of::<ACCESS_ALLOWED_ACE>())
            .and_then(|b| b.checked_add(sid_len))
            .and_then(|b| b.checked_sub(core::mem::size_of::<u32>()))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ACL size overflow"))?;
        let aligned = raw_bytes
            .checked_add(3)
            .map(|b| (b / 4).saturating_mul(4))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ACL align overflow"))?;

        let mut acl_buf = vec![0_u64; aligned.div_ceil(8).max(1)];
        let acl_ptr = acl_buf.as_mut_ptr().cast::<ACL>();
        let acl_bytes_u32 = u32::try_from(acl_buf.len().saturating_mul(8))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ACL u32 overflow"))?;
        // SAFETY: `acl_ptr` points to 8-byte aligned writable buffer of `acl_bytes_u32` bytes.
        if unsafe { InitializeAcl(acl_ptr, acl_bytes_u32, ACL_REVISION) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let ace_flags = if is_dir {
            OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
        } else {
            0
        };
        // SAFETY: `acl_ptr` is initialized and `user_sid` is a valid SID.
        if unsafe {
            AddAccessAllowedAceEx(acl_ptr, ACL_REVISION, ace_flags, FILE_ALL_ACCESS, user_sid)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(acl_buf)
    }

    pub(super) fn create_owner_only_file_win(path: &Path) -> io::Result<File> {
        let user_buf = current_user_sid_buf()?;
        // SAFETY: `user_buf` holds an initialized `TOKEN_USER`.
        let user_sid: PSID = unsafe { (*user_buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        let mut acl_buf = build_owner_acl(user_sid, false)?;
        let acl_ptr = acl_buf.as_mut_ptr().cast::<ACL>();

        // SAFETY: `SECURITY_DESCRIPTOR` is initialized below via `InitializeSecurityDescriptor`.
        let mut sd: SECURITY_DESCRIPTOR = unsafe { core::mem::zeroed() };
        let sd_ptr: PSECURITY_DESCRIPTOR = (&raw mut sd).cast::<c_void>();
        // SAFETY: `sd_ptr` points to live stack `SECURITY_DESCRIPTOR`.
        if unsafe { InitializeSecurityDescriptor(sd_ptr, 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `sd_ptr` and `user_sid` remain live across `CreateFileW`.
        if unsafe { SetSecurityDescriptorOwner(sd_ptr, user_sid, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `sd_ptr` and `acl_ptr` remain live across `CreateFileW`.
        if unsafe { SetSecurityDescriptorDacl(sd_ptr, 1, acl_ptr, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(core::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(24),
            lpSecurityDescriptor: sd_ptr,
            bInheritHandle: 0,
        };

        let file = win_open_raw_handle(
            path,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | WRITE_DAC | READ_CONTROL,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            &raw const sa,
        )?;
        use std::os::windows::io::AsRawHandle as _;
        // Also mark DACL protected against parent inheritance.
        // SAFETY: `file.as_raw_handle()` is valid and `acl_ptr` is initialized.
        let rc = unsafe {
            SetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                acl_ptr,
                core::ptr::null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(i32::try_from(rc).unwrap_or(5)));
        }
        Ok(file)
    }

    pub(super) fn open_owner_only_existing_file_win(
        path: &Path,
        write: bool,
    ) -> io::Result<(File, bool)> {
        let base_access = if write {
            FILE_GENERIC_READ | FILE_GENERIC_WRITE
        } else {
            FILE_GENERIC_READ
        };
        match win_open_raw_handle(
            path,
            base_access | READ_CONTROL | WRITE_DAC | WRITE_OWNER | FILE_READ_ATTRIBUTES,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            core::ptr::null(),
        ) {
            Ok(f) => Ok((f, true)),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                let f = win_open_raw_handle(
                    path,
                    base_access | READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES,
                    OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT,
                    core::ptr::null(),
                )?;
                Ok((f, false))
            }
            Err(err) => Err(err),
        }
    }

    /// Validates an already-open Win32 file/directory `HANDLE` (rejecting reparse points,
    /// file/directory type mismatches, and hardlinked regular files with `nNumberOfLinks > 1`)
    /// and applies a protected owner-only NTFS DACL directly on `handle` via `SetSecurityInfo`.
    ///
    /// # Safety
    /// `handle` must be a valid open Win32 handle with `FILE_READ_ATTRIBUTES` and `WRITE_DAC`
    /// (plus `WRITE_OWNER` when `can_write_owner` is `true`).
    unsafe fn apply_owner_only_dacl_to_handle(
        handle: HANDLE,
        is_dir: bool,
        can_write_owner: bool,
    ) -> io::Result<()> {
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
        };

        let user_buf = current_user_sid_buf()?;
        // SAFETY: `user_buf` holds an initialized `TOKEN_USER`.
        let user_sid: PSID = unsafe { (*user_buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        let mut acl_buf = build_owner_acl(user_sid, is_dir)?;
        let acl_ptr = acl_buf.as_mut_ptr().cast::<ACL>();

        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain Win32 C struct initialized by `GetFileInformationByHandle`.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { core::mem::zeroed() };
        // SAFETY: `handle` is live and `info` is stack storage.
        if unsafe { GetFileInformationByHandle(handle, &raw mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to modify ACL on reparse point",
            ));
        }
        let handle_is_dir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if handle_is_dir != is_dir {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "path file/directory type mismatch",
            ));
        }
        if !is_dir && info.nNumberOfLinks > 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to modify ACL on hardlinked file (nNumberOfLinks > 1)",
            ));
        }

        // SAFETY: `handle` is valid and `acl_ptr` / `user_sid` are initialized.
        let rc = unsafe {
            if can_write_owner {
                SetSecurityInfo(
                    handle,
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION
                        | DACL_SECURITY_INFORMATION
                        | PROTECTED_DACL_SECURITY_INFORMATION,
                    user_sid,
                    core::ptr::null_mut(),
                    acl_ptr,
                    core::ptr::null_mut(),
                )
            } else {
                SetSecurityInfo(
                    handle,
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    acl_ptr,
                    core::ptr::null_mut(),
                )
            }
        };
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(i32::try_from(rc).unwrap_or(5)));
        }
        Ok(())
    }

    /// Handle-pinned equivalent of `restrict_owner_only_file_0600` for an already-open file `HANDLE`.
    ///
    /// # Safety
    /// `handle` must be a valid open Win32 file handle with `FILE_READ_ATTRIBUTES` and `WRITE_DAC`
    /// (plus `WRITE_OWNER` when `can_write_owner` is `true`).
    pub(super) unsafe fn restrict_owner_only_handle_0600(
        handle: HANDLE,
        can_write_owner: bool,
    ) -> io::Result<()> {
        // SAFETY: Caller upholds handle validity and required access rights.
        unsafe { apply_owner_only_dacl_to_handle(handle, false, can_write_owner) }
    }

    pub(super) fn apply_owner_only_dacl_to_path(path: &Path, is_dir: bool) -> io::Result<()> {
        let flags = if is_dir {
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
        } else {
            FILE_FLAG_OPEN_REPARSE_POINT
        };
        let (handle_file, can_write_owner) = match win_open_raw_handle(
            path,
            READ_CONTROL | WRITE_DAC | WRITE_OWNER | FILE_READ_ATTRIBUTES,
            OPEN_EXISTING,
            flags,
            core::ptr::null(),
        ) {
            Ok(f) => (f, true),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => (
                win_open_raw_handle(
                    path,
                    READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES,
                    OPEN_EXISTING,
                    flags,
                    core::ptr::null(),
                )?,
                false,
            ),
            Err(err) => return Err(err),
        };
        use std::os::windows::io::AsRawHandle as _;
        // SAFETY: `handle_file` was opened with `FILE_READ_ATTRIBUTES` and `WRITE_DAC`
        // (and `WRITE_OWNER` when `can_write_owner` is `true`).
        unsafe {
            apply_owner_only_dacl_to_handle(handle_file.as_raw_handle(), is_dir, can_write_owner)
        }
    }

    pub(super) fn verify_owner_only_dacl_on_path(path: &Path, is_dir: bool) -> io::Result<()> {
        let user_buf = current_user_sid_buf()?;
        // SAFETY: `user_buf` holds an initialized `TOKEN_USER`.
        let expected_sid: PSID = unsafe { (*user_buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        let flags = if is_dir {
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
        } else {
            FILE_FLAG_OPEN_REPARSE_POINT
        };
        let handle_file = win_open_raw_handle(
            path,
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            OPEN_EXISTING,
            flags,
            core::ptr::null(),
        )?;

        use std::os::windows::io::AsRawHandle as _;
        let mut owner_sid: PSID = core::ptr::null_mut();
        let mut dacl: *mut ACL = core::ptr::null_mut();
        let mut sd_out: PSECURITY_DESCRIPTOR = core::ptr::null_mut();
        // SAFETY: `handle_file.as_raw_handle()` is valid and out pointers are stack targets.
        let rc = unsafe {
            GetSecurityInfo(
                handle_file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &raw mut owner_sid,
                core::ptr::null_mut(),
                &raw mut dacl,
                core::ptr::null_mut(),
                &raw mut sd_out,
            )
        };
        let _sd_guard = LocalAllocGuard(sd_out);
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(i32::try_from(rc).unwrap_or(5)));
        }
        if owner_sid.is_null() || dacl.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "path missing owner SID or DACL",
            ));
        }
        let token_owner_buf = current_token_owner_sid_buf().ok();
        let expected_token_owner_sid: Option<PSID> = token_owner_buf.as_ref().map(|b| {
            // SAFETY: `b` holds an initialized `TOKEN_OWNER`.
            unsafe { (*b.as_ptr().cast::<TOKEN_OWNER>()).Owner }
        });
        // SAFETY: `owner_sid` and `expected_sid` are non-null SIDs returned by `GetSecurityInfo` / process lookup.
        let owner_valid = unsafe { IsValidSid(owner_sid) != 0 && IsValidSid(expected_sid) != 0 };
        // SAFETY: `owner_valid` confirms both `owner_sid` and `expected_sid` are valid SIDs.
        let matches_user = owner_valid && unsafe { EqualSid(owner_sid, expected_sid) } != 0;
        let matches_token_owner = owner_valid
            && expected_token_owner_sid.is_some_and(|tok_owner| {
                !tok_owner.is_null()
                    // SAFETY: `tok_owner` is a non-null `TOKEN_OWNER.Owner` SID backed by `token_owner_buf`,
                    // and `owner_valid` confirms `owner_sid` is a valid SID.
                    && unsafe {
                        IsValidSid(tok_owner) != 0 && EqualSid(owner_sid, tok_owner) != 0
                    }
            });
        if !owner_valid || (!matches_user && !matches_token_owner) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "path owner SID mismatch",
            ));
        }

        // SAFETY: `ACL_SIZE_INFORMATION` is populated by `GetAclInformation`.
        let mut acl_info: ACL_SIZE_INFORMATION = unsafe { core::mem::zeroed() };
        let info_len = u32::try_from(core::mem::size_of::<ACL_SIZE_INFORMATION>()).unwrap_or(12);
        // SAFETY: `dacl` points inside live `_sd_guard`.
        if unsafe {
            GetAclInformation(
                dacl,
                (&raw mut acl_info).cast::<c_void>(),
                info_len,
                AclSizeInformation,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if acl_info.AceCount != 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "owner-only DACL must have 1 ACE, found {}",
                    acl_info.AceCount
                ),
            ));
        }
        let mut ace_ptr: *mut c_void = core::ptr::null_mut();
        // SAFETY: `AceCount == 1`, index 0 is valid.
        if unsafe { GetAce(dacl, 0, &raw mut ace_ptr) } == 0 || ace_ptr.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `ace_ptr` points to live `ACE_HEADER` inside `dacl`.
        let ace_hdr = unsafe { *ace_ptr.cast::<ACE_HEADER>() };
        const WIN_ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
        if ace_hdr.AceType != WIN_ACCESS_ALLOWED_ACE_TYPE
            || usize::from(ace_hdr.AceSize) < core::mem::size_of::<ACCESS_ALLOWED_ACE>()
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unexpected ACE type or size in owner-only DACL",
            ));
        }
        // SAFETY: `AceType` and `AceSize` validated above.
        let ace: &ACCESS_ALLOWED_ACE = unsafe { &*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>()) };
        let ace_sid: PSID = (&raw const ace.SidStart).cast::<c_void>().cast_mut();
        // SAFETY: `ace_sid` is validated via `IsValidSid` prior to `EqualSid`.
        if unsafe { IsValidSid(ace_sid) == 0 || EqualSid(ace_sid, expected_sid) == 0 } {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "DACL ACE SID does not match current user",
            ));
        }
        Ok(())
    }
}

/// Applies URL-free OS Mark-of-the-Web metadata to a confined regular file:
/// - Windows: writes `[ZoneTransfer]\r\nZoneId=3\r\n` to `:Zone.Identifier` ADS (no `HostUrl`/`ReferrerUrl`).
/// - macOS: sets URL-free `com.apple.quarantine` extended attribute (`XATTR_NOFOLLOW`).
///
/// Refuses symlinks, non-regular files, and Windows reparse points. Gracefully returns `Ok(false)`
/// on unsupported filesystems/platforms.
pub fn apply_url_free_motw(target_path: &Path) -> std::io::Result<bool> {
    let meta = std::fs::symlink_metadata(target_path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing to write MOTW to symlink or non-regular file",
        ));
    }

    #[cfg(windows)]
    {
        use std::ffi::OsString;
        use std::fs::OpenOptions;
        use std::io::Write as _;
        use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};

        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing to write MOTW to Windows reparse point",
            ));
        }

        let mut ads_path = OsString::from(target_path.as_os_str());
        ads_path.push(":Zone.Identifier");
        match OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .custom_flags(WIN_FLAG_OPEN_REPARSE_POINT)
            .open(PathBuf::from(ads_path))
        {
            Ok(mut ads) => {
                ads.write_all(b"[ZoneTransfer]\r\nZoneId=3\r\n")?;
                Ok(true)
            }
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(1) | Some(50) | Some(87) | Some(123) | Some(161)
                ) =>
            {
                Ok(false)
            }
            Err(err) => Err(err),
        }
    }

    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let c_path = std::ffi::CString::new(target_path.as_os_str().as_bytes()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "MOTW path contains interior NUL",
            )
        })?;
        let c_attr =
            std::ffi::CString::new("com.apple.quarantine").unwrap_or_else(|_| unreachable!());
        const QUARANTINE_VAL: &[u8] = b"0081;00000000;Diskrete;";
        // SAFETY: `c_path` and `c_attr` are valid NUL-terminated C strings, and `QUARANTINE_VAL`
        // points to valid static bytes of `QUARANTINE_VAL.len()`. `XATTR_NOFOLLOW` avoids symlinks.
        let rc = unsafe {
            libc::setxattr(
                c_path.as_ptr(),
                c_attr.as_ptr(),
                QUARANTINE_VAL.as_ptr().cast::<core::ffi::c_void>(),
                QUARANTINE_VAL.len(),
                0,
                libc::XATTR_NOFOLLOW,
            )
        };
        if rc == 0 {
            return Ok(true);
        }
        let err = std::io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::ENOTSUP) | Some(libc::EOPNOTSUPP)
        ) {
            return Ok(false);
        }
        Err(err)
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = target_path;
        Ok(false)
    }
}

/// Hardens an incomplete/staging download directory against OS desktop/media indexers:
/// - Windows: sets `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED` on the directory.
/// - macOS: creates `.noindex` inside `dir`.
/// - Linux / other Unix: creates `.trackerignore` and `.nomedia` inside `dir`.
pub fn mark_incomplete_dir_noindex(dir: &Path) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing to mark symlink or non-directory as no-index",
        ));
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt as _;
        use std::os::windows::fs::MetadataExt as _;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, FILE_ATTRIBUTE_REPARSE_POINT, GetFileAttributesW,
            INVALID_FILE_ATTRIBUTES, SetFileAttributesW,
        };

        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing to mark Windows reparse directory as no-index",
            ));
        }

        let wide: Vec<u16> = dir
            .as_os_str()
            .encode_wide()
            .chain(core::iter::once(0))
            .collect();
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 path string.
        let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
        if attrs == INVALID_FILE_ATTRIBUTES {
            return Err(std::io::Error::last_os_error());
        }
        if (attrs & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED) == 0 {
            // SAFETY: `wide` is NUL-terminated and `attrs | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`
            // preserves existing directory attributes while disabling search indexing.
            let ok = unsafe {
                SetFileAttributesW(wide.as_ptr(), attrs | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED)
            };
            if ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    {
        let canon = std::fs::canonicalize(dir)?;
        let opts = ConfinedOpenOptions {
            read: true,
            write: true,
            create: true,
            create_new: false,
            truncate: false,
            append: false,
        };
        #[cfg(target_os = "macos")]
        let markers: &[&str] = &[".noindex"];
        #[cfg(not(target_os = "macos"))]
        let markers: &[&str] = &[".trackerignore", ".nomedia"];
        for marker in markers {
            let _ = open_confined_file_unix(&canon, &[], OsStr::new(marker), opts, false)?;
        }
        Ok(())
    }

    #[cfg(not(any(windows, unix)))]
    {
        let _ = dir;
        Ok(())
    }
}

/// Checks whether `available_bytes` satisfies `required_bytes + reserve_bytes` using
/// overflow-safe saturating arithmetic.
///
/// Returns `Ok(())` when sufficient, or `Err((available_bytes, total_needed_bytes))`.
pub const fn check_disk_space_sufficient(
    available_bytes: u64,
    required_bytes: u64,
    reserve_bytes: u64,
) -> Result<(), (u64, u64)> {
    let total_needed = required_bytes.saturating_add(reserve_bytes);
    if available_bytes >= total_needed {
        Ok(())
    } else {
        Err((available_bytes, total_needed))
    }
}

/// Parses an `XDG_<NAME>_DIR="..."` entry from a `user-dirs.dirs` file safely.
#[cfg_attr(not(all(unix, not(target_os = "macos"))), allow(dead_code))]
fn parse_xdg_user_dir(contents: &str, key: &str, home: Option<&Path>) -> Option<PathBuf> {
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((lhs, rhs)) = trimmed.split_once('=') else {
            continue;
        };
        if lhs.trim() != key {
            continue;
        }
        let val_raw = rhs.trim();
        let unquoted = val_raw
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(val_raw);
        if unquoted.is_empty() || unquoted.contains('\0') {
            return None;
        }
        let mut unescaped = String::with_capacity(unquoted.len());
        let mut chars = unquoted.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(next_ch) = chars.next() {
                    unescaped.push(next_ch);
                }
            } else {
                unescaped.push(ch);
            }
        }
        let resolved = if unescaped == "$HOME" {
            home?.to_path_buf()
        } else if let Some(rest) = unescaped.strip_prefix("$HOME/") {
            let h = home?;
            if rest.is_empty() {
                h.to_path_buf()
            } else {
                h.join(rest)
            }
        } else {
            PathBuf::from(unescaped)
        };
        return resolved.is_absolute().then_some(resolved);
    }
    None
}

/// Returns the user's OS-standard `Downloads` directory without requiring ambient shell helpers.
#[must_use]
pub fn default_downloads_dir() -> Option<PathBuf> {
    #[cfg(all(windows, not(miri)))]
    {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt as _;

        let mut pwstr: windows_sys::core::PWSTR = std::ptr::null_mut();
        // SAFETY: `FOLDERID_Downloads` is a static valid `KNOWNFOLDERID`, `pwstr` is a valid
        // output pointer, and on success `SHGetKnownFolderPath` allocates a NUL-terminated UTF-16
        // string released below via `CoTaskMemFree`.
        let hr = unsafe {
            windows_sys::Win32::UI::Shell::SHGetKnownFolderPath(
                &windows_sys::Win32::UI::Shell::FOLDERID_Downloads,
                0,
                std::ptr::null_mut(),
                &raw mut pwstr,
            )
        };
        if !pwstr.is_null() {
            let path = if hr >= 0 {
                let mut len = 0_usize;
                while len < 32_768 {
                    // SAFETY: `pwstr` is non-null and NUL-terminated per `SHGetKnownFolderPath`
                    // contract on `S_OK`, and we stop at the first NUL or `32_768` code units.
                    let ch = unsafe { *pwstr.add(len) };
                    if ch == 0 {
                        break;
                    }
                    len = len.saturating_add(1);
                }
                // SAFETY: `pwstr` points to `len` initialized `u16` code units prior to NUL.
                let slice = unsafe { std::slice::from_raw_parts(pwstr, len) };
                let candidate = PathBuf::from(OsString::from_wide(slice));
                (!candidate.as_os_str().is_empty()).then_some(candidate)
            } else {
                None
            };
            // SAFETY: `pwstr` was allocated by COM task allocator via `SHGetKnownFolderPath`.
            unsafe {
                windows_sys::Win32::System::Com::CoTaskMemFree(pwstr.cast());
            }
            if let Some(found) = path {
                return Some(found);
            }
        }
        if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(profile).join("Downloads"));
        }
        None
    }

    #[cfg(all(windows, miri))]
    {
        std::env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .map(|p| PathBuf::from(p).join("Downloads"))
    }

    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join("Downloads"))
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let config_dir = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| home.as_ref().map(|h| h.join(".config")));
        if let Some(cfg) = config_dir {
            let user_dirs = cfg.join("user-dirs.dirs");
            if let Ok(meta) = std::fs::metadata(&user_dirs)
                && meta.len() <= 64 * 1024
                && let Ok(raw) = std::fs::read_to_string(&user_dirs)
                && let Some(dir) = parse_xdg_user_dir(&raw, "XDG_DOWNLOAD_DIR", home.as_deref())
            {
                return Some(dir);
            }
        }
        home.map(|h| h.join("Downloads"))
    }

    #[cfg(not(any(windows, unix)))]
    {
        None
    }
}

#[cfg(windows)]
fn sanitize_windows_reveal_path(canonical_path: &Path, is_file: bool) -> std::io::Result<String> {
    let raw = canonical_path.to_str().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "reveal path must be valid UTF-8",
        )
    })?;
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b == 0 || b == b'\r' || b == b'\n' || b < 0x20 || b == 0x7f || b == b'"')
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "reveal path contains forbidden control or quote characters",
        ));
    }
    let clean = if let Some(after_verbatim) = raw.strip_prefix(r"\\?\") {
        let bytes = after_verbatim.as_bytes();
        if bytes.len() >= 3
            && bytes.first().is_some_and(u8::is_ascii_alphabetic)
            && bytes.get(1) == Some(&b':')
            && matches!(bytes.get(2), Some(b'\\' | b'/'))
        {
            after_verbatim
        } else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "UNC or non-disk verbatim paths cannot be opened in file manager",
            ));
        }
    } else if raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "network/UNC paths cannot be opened in file manager",
        ));
    } else {
        raw
    };
    let bytes = clean.as_bytes();
    if bytes.len() < 3
        || !bytes.first().is_some_and(u8::is_ascii_alphabetic)
        || bytes.get(1) != Some(&b':')
        || !matches!(bytes.get(2), Some(b'\\' | b'/'))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "reveal path must use an absolute local drive prefix",
        ));
    }
    if is_file && clean.ends_with(['\\', '/']) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "file path to select cannot end with a path separator",
        ));
    }
    Ok(clean.to_owned())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn resolve_unix_reveal_dir(canonical_path: &Path, is_file: bool) -> std::io::Result<PathBuf> {
    let raw = canonical_path.to_str().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "reveal path must be valid UTF-8",
        )
    })?;
    if !canonical_path.is_absolute()
        || raw
            .bytes()
            .any(|b| b == 0 || b == b'\r' || b == b'\n' || b < 0x20 || b == 0x7f)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "reveal path must be an absolute path without control characters",
        ));
    }
    let dir = if is_file {
        canonical_path.parent().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "cannot resolve parent directory for file",
            )
        })?
    } else {
        canonical_path
    };
    if !dir.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "reveal target directory does not exist",
        ));
    }
    Ok(dir.to_path_buf())
}

/// Reveals a canonicalized, caller-authorized directory or file in the OS file manager
/// without invoking a shell or executing files directly.
pub fn reveal_in_file_manager(canonical_path: &Path) -> std::io::Result<()> {
    let meta = std::fs::metadata(canonical_path)?;
    if !meta.is_dir() && !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "reveal path must be a regular file or directory",
        ));
    }
    let is_file = meta.is_file();

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt as _;
        use std::os::windows::process::CommandExt as _;
        use windows_sys::Win32::System::Com::CoTaskMemFree;
        use windows_sys::Win32::UI::Shell::{FOLDERID_Windows, SHGetKnownFolderPath};

        let clean = sanitize_windows_reveal_path(canonical_path, is_file)?;
        let mut pwstr: *mut u16 = core::ptr::null_mut();
        // SAFETY: `FOLDERID_Windows` is a static valid `KNOWNFOLDERID`; `pwstr` receives an
        // allocated NUL-terminated UTF-16 buffer freed unconditionally via `CoTaskMemFree`.
        let hr = unsafe {
            SHGetKnownFolderPath(&FOLDERID_Windows, 0, core::ptr::null_mut(), &raw mut pwstr)
        };
        if hr != 0 || pwstr.is_null() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "failed to resolve Windows system directory for explorer.exe",
            ));
        }
        let win_dir = {
            let mut len = 0_usize;
            // SAFETY: `pwstr` is a valid NUL-terminated UTF-16 string allocated by `SHGetKnownFolderPath`.
            unsafe {
                while *pwstr.add(len) != 0 {
                    len = len.saturating_add(1);
                }
                let slice = core::slice::from_raw_parts(pwstr, len);
                let out = PathBuf::from(std::ffi::OsString::from_wide(slice));
                CoTaskMemFree(pwstr.cast());
                out
            }
        };
        let explorer = win_dir.join("explorer.exe");
        if !explorer.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "resolved Windows explorer.exe does not exist",
            ));
        }
        if is_file {
            // `explorer.exe` expects `/select,"<path>"` as an intact argument without extra
            // C-runtime backslash escaping breaking the quoted path.
            let raw_arg = format!("/select,\"{clean}\"");
            let _child = std::process::Command::new(&explorer)
                .raw_arg(raw_arg)
                .spawn()?;
        } else {
            let _child = std::process::Command::new(&explorer).arg(&clean).spawn()?;
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    {
        let raw = canonical_path.to_str().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "reveal path must be valid UTF-8",
            )
        })?;
        if !canonical_path.is_absolute()
            || raw
                .bytes()
                .any(|b| b == 0 || b == b'\r' || b == b'\n' || b < 0x20 || b == 0x7f)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "reveal path must be an absolute path without control characters",
            ));
        }
        let mut cmd = std::process::Command::new("/usr/bin/open");
        if is_file {
            cmd.arg("-R");
        }
        let _child = cmd.arg(canonical_path).spawn()?;
        Ok(())
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        // Never pass a regular file directly to `xdg-open`, which could launch/execute it.
        let target_dir = resolve_unix_reveal_dir(canonical_path, is_file)?;
        let _child = std::process::Command::new("xdg-open")
            .arg(&target_dir)
            .spawn()?;
        Ok(())
    }

    #[cfg(not(any(windows, unix)))]
    {
        let _ = is_file;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "reveal in file manager is unsupported on this platform",
        ))
    }
}

/// Target location for applying a verified in-place desktop update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InPlaceUpdateTarget {
    #[cfg(windows)]
    WindowsInnoInstallDir(String),
    #[cfg(target_os = "linux")]
    LinuxAppImagePath(PathBuf),
    #[cfg(not(any(windows, target_os = "linux")))]
    Unsupported,
}

#[cfg(windows)]
fn sanitize_windows_inno_dir(dir: &Path) -> std::io::Result<String> {
    let clean = sanitize_windows_reveal_path(dir, false)?;
    if clean.bytes().any(|b| b == b'%') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "install directory contains '%' expansion characters",
        ));
    }
    let trimmed = clean.trim_end_matches(['\\', '/']);
    let bytes = trimmed.as_bytes();
    // Require a non-root local drive directory (at least `C:\x`, never bare `C:`).
    if bytes.len() <= 2
        || bytes.get(1) != Some(&b':')
        || !matches!(bytes.get(2), Some(b'\\' | b'/'))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "install directory cannot be a bare drive root",
        ));
    }
    let normalized = trimmed.replace('/', "\\").to_ascii_lowercase();
    if normalized.contains("\\windowsapps\\") || normalized.ends_with("\\windowsapps") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "store-managed WindowsApps installs cannot be updated in place",
        ));
    }
    Ok(trimmed.to_owned())
}

#[cfg(target_os = "linux")]
fn validate_linux_appimage_target(raw_path: &Path) -> std::io::Result<PathBuf> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let raw = raw_path.to_str().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "APPIMAGE path must be valid UTF-8",
        )
    })?;
    if raw.is_empty()
        || !raw_path.is_absolute()
        || raw_path
            .components()
            .any(|c| c == std::path::Component::ParentDir)
        || raw
            .bytes()
            .any(|b| b == 0 || b == b'\r' || b == b'\n' || b < 0x20 || b == 0x7f)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "APPIMAGE path must be an absolute path without traversal or control characters",
        ));
    }

    // Walk every ancestor component from `/` downward and reject any symlink in the path chain.
    let mut prefix = PathBuf::new();
    for comp in raw_path.components() {
        prefix.push(comp);
        if prefix == Path::new("/") {
            continue;
        }
        let anc_meta = std::fs::symlink_metadata(&prefix)?;
        if anc_meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "APPIMAGE path contains symlink component: {}",
                    prefix.display()
                ),
            ));
        }
    }

    // SAFETY: `geteuid()` takes no pointers and returns the calling process's effective UID.
    let our_uid = unsafe { libc::geteuid() };

    let meta = std::fs::symlink_metadata(raw_path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "APPIMAGE target must be a regular non-symlink file",
        ));
    }
    if meta.uid() != our_uid || (meta.permissions().mode() & 0o022) != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "APPIMAGE target must be owned by the current user and not group/world-writable",
        ));
    }
    let Some(parent) = raw_path.parent() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "APPIMAGE path missing parent directory",
        ));
    };
    let parent_meta = std::fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "APPIMAGE parent must be a real directory",
        ));
    }
    if parent_meta.uid() != our_uid || (parent_meta.permissions().mode() & 0o022) != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "APPIMAGE parent directory must be owned by the current user and not group/world-writable",
        ));
    }
    Ok(raw_path.to_path_buf())
}

/// Resolves the host's in-place update destination if the current installation channel supports it.
pub fn resolve_in_place_update_target() -> std::io::Result<InPlaceUpdateTarget> {
    #[cfg(windows)]
    {
        let exe = std::env::current_exe()?;
        let parent = exe.parent().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "current executable has no parent directory",
            )
        })?;
        let clean_dir = sanitize_windows_inno_dir(parent)?;
        if !Path::new(&clean_dir).is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "resolved install directory does not exist",
            ));
        }
        Ok(InPlaceUpdateTarget::WindowsInnoInstallDir(clean_dir))
    }

    #[cfg(target_os = "linux")]
    {
        let raw = std::env::var_os("APPIMAGE").ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "in-place Linux update requires running from an AppImage",
            )
        })?;
        if raw.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "APPIMAGE environment variable is empty",
            ));
        }
        let path = validate_linux_appimage_target(Path::new(&raw))?;
        Ok(InPlaceUpdateTarget::LinuxAppImagePath(path))
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "in-place update apply is unsupported on this platform",
        ))
    }
}

/// Returns `true` if the current host process supports one-click in-place update application.
#[must_use]
pub fn supports_in_place_update_apply() -> bool {
    resolve_in_place_update_target().is_ok()
}

#[cfg(target_os = "linux")]
struct TempFileCleanupGuard(Option<PathBuf>);

#[cfg(target_os = "linux")]
impl TempFileCleanupGuard {
    fn defuse(&mut self) {
        self.0 = None;
    }
}

#[cfg(target_os = "linux")]
impl Drop for TempFileCleanupGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Streaming cryptographic digest verifier supplied by callers to bind an in-place update's
/// exact file bytes to its signed manifest SHA-256 across the open OS handle.
pub trait UpdateDigestVerifier {
    /// Feeds the next verified byte chunk read from the pinned update file handle.
    fn update(&mut self, chunk: &[u8]);
    /// Finalizes the digest and returns `Ok(())` only if it matches the signed manifest digest.
    fn verify(self) -> std::io::Result<()>;
}

/// Pre-shutdown staged update handle created by [`stage_verified_in_place_update`].
///
/// On Linux, holds the verified CSPRNG `0700` temp file in the validated AppImage directory (with
/// automatic cleanup on drop unless committed). On Windows, holds the validated installer path so
/// [`commit_staged_in_place_update`] opens it with `FILE_SHARE_READ`-only sharing and verifies its
/// SHA-256 over the pinned handle across `CreateProcessW`.
pub struct StagedInPlaceUpdate {
    #[cfg(target_os = "linux")]
    temp_path: PathBuf,
    #[cfg(target_os = "linux")]
    target_path: PathBuf,
    #[cfg(target_os = "linux")]
    cleanup_guard: TempFileCleanupGuard,
    #[cfg(not(target_os = "linux"))]
    artifact_path: PathBuf,
}

#[cfg(windows)]
fn open_windows_pinned_readonly_installer(
    artifact: &Path,
    expected_size_bytes: u64,
    mut verifier: impl UpdateDigestVerifier,
) -> std::io::Result<(File, String)> {
    use std::io::Read as _;
    use std::os::windows::ffi::OsStrExt as _;
    use std::os::windows::fs::MetadataExt as _;
    use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
        FILE_SHARE_READ, GetFileInformationByHandle, OPEN_EXISTING,
    };

    let art_meta = std::fs::symlink_metadata(artifact)?;
    if art_meta.file_type().is_symlink()
        || !art_meta.is_file()
        || (art_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "verified update artifact must be a regular non-reparse file",
        ));
    }
    let clean_exe = sanitize_windows_reveal_path(artifact, true)?;
    if clean_exe.bytes().any(|b| b == b'%') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "installer path contains '%' expansion characters",
        ));
    }
    if !clean_exe.to_ascii_lowercase().ends_with(".exe") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Windows in-place update artifact must be an .exe installer",
        ));
    }

    let mut wide: Vec<u16> = OsStr::new(&clean_exe).encode_wide().collect();
    if wide.contains(&0) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "installer path contains interior NUL",
        ));
    }
    wide.push(0);

    // Open strictly with `FILE_SHARE_READ` (denying `FILE_SHARE_WRITE | FILE_SHARE_DELETE`) so no
    // other process can modify, replace, or unlink the installer between SHA-256 verification and
    // `Command::spawn()` mapping the executable image.
    // SAFETY: `wide` is NUL-terminated UTF-16 naming a validated regular file path.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_GENERIC_READ,
            FILE_SHARE_READ,
            core::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            core::ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly opened owned Win32 handle.
    let owned = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut file = File::from(owned);

    // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain Win32 struct zeroed before kernel fill.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { core::mem::zeroed() };
    // SAFETY: `file.as_raw_handle()` is live and `info` is writable stack storage.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    if (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "opened Windows installer handle is a reparse point or directory",
        ));
    }
    if info.nNumberOfLinks > 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing hardlinked Windows update installer (nNumberOfLinks > 1)",
        ));
    }

    let mut buf = [0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if let Some(slice) = buf.get(..n) {
            verifier.update(slice);
            total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        }
    }
    if total != expected_size_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "pinned update installer size mismatch: expected {expected_size_bytes}, got {total}"
            ),
        ));
    }
    verifier.verify()?;
    Ok((file, clean_exe))
}

/// Stages and stream-verifies an in-place update **before** daemon shutdown.
///
/// On Linux, copies `verified_artifact` into a CSPRNG `0700` temp file in the validated AppImage
/// parent directory while computing and checking the exact byte size and cryptographic digest, so
/// any verification or I/O failure aborts cleanly while the daemon and UI are still running.
pub fn stage_verified_in_place_update(
    verified_artifact: &Path,
    target: &InPlaceUpdateTarget,
    expected_size_bytes: u64,
    verifier: impl UpdateDigestVerifier,
) -> std::io::Result<StagedInPlaceUpdate> {
    let art_meta = std::fs::symlink_metadata(verified_artifact)?;
    if art_meta.file_type().is_symlink() || !art_meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "verified update artifact must be a regular non-symlink file",
        ));
    }

    #[cfg(target_os = "linux")]
    {
        use std::io::{Read as _, Write as _};
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
        let mut verifier = verifier;

        let InPlaceUpdateTarget::LinuxAppImagePath(appimage_path) = target;
        let valid_ext = verified_artifact
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.to_ascii_lowercase().ends_with(".appimage"));
        if !valid_ext {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Linux in-place update artifact must be an .AppImage",
            ));
        }
        let validated_target = validate_linux_appimage_target(appimage_path)?;
        let parent = validated_target.parent().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "AppImage target missing parent directory",
            )
        })?;
        let mut src = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(OPEN_NOFOLLOW_NONBLOCK)
            .open(verified_artifact)?;
        let opened_meta = src.metadata()?;
        // SAFETY: `geteuid()` takes no pointers and returns the calling process's effective UID.
        let our_uid = unsafe { libc::geteuid() };
        if !opened_meta.is_file() || opened_meta.nlink() > 1 || opened_meta.uid() != our_uid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "verified update artifact must be an owner-owned, non-hardlinked regular file",
            ));
        }

        let mut rand_bytes = [0_u8; 16];
        getrandom::fill(&mut rand_bytes).map_err(|e| {
            std::io::Error::other(format!(
                "CSPRNG failed generating update temp filename: {e}"
            ))
        })?;
        let mut hex = String::with_capacity(32);
        for b in rand_bytes {
            use core::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let tmp_name = format!(".diskrete-update-{hex}.tmp");
        let tmp_path = parent.join(tmp_name);
        let guard = TempFileCleanupGuard(Some(tmp_path.clone()));
        let mut dst = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp_path)?;

        let mut buf = [0_u8; 64 * 1024];
        let mut total = 0_u64;
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if let Some(slice) = buf.get(..n) {
                verifier.update(slice);
                dst.write_all(slice)?;
                total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            }
        }
        if total != expected_size_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "staged AppImage size mismatch: expected {expected_size_bytes}, got {total}"
                ),
            ));
        }
        verifier.verify()?;
        dst.flush()?;
        dst.sync_all()?;
        drop(dst);
        drop(src);

        Ok(StagedInPlaceUpdate {
            temp_path: tmp_path,
            target_path: validated_target,
            cleanup_guard: guard,
        })
    }

    #[cfg(windows)]
    {
        let InPlaceUpdateTarget::WindowsInnoInstallDir(_install_dir) = target;
        // Pre-verify size, hash, and reparse-point safety before daemon shutdown; commit will
        // re-open with `FILE_SHARE_READ`-only sharing and verify again pinned across spawn.
        let (_pinned_file, _clean_exe) = open_windows_pinned_readonly_installer(
            verified_artifact,
            expected_size_bytes,
            verifier,
        )?;
        Ok(StagedInPlaceUpdate {
            artifact_path: verified_artifact.to_path_buf(),
        })
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (target, expected_size_bytes, &mut verifier);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "in-place update apply is unsupported on this platform",
        ))
    }
}

/// Commits a pre-staged verified update after daemon shutdown and spawns the updated app without a shell.
///
/// On Windows, opens the installer strictly with `FILE_SHARE_READ` (blocking writes/deletes),
/// verifies `(expected_size_bytes, verifier)` over that handle, and holds the handle open across
/// `Command::spawn()` so no local writer can swap the executable between verify and execute.
pub fn commit_staged_in_place_update(
    mut staged: StagedInPlaceUpdate,
    target: &InPlaceUpdateTarget,
    expected_size_bytes: u64,
    verifier: impl UpdateDigestVerifier,
) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        use std::process::Stdio;

        let InPlaceUpdateTarget::WindowsInnoInstallDir(install_dir) = target;
        let (_pinned_handle, clean_exe) = open_windows_pinned_readonly_installer(
            &staged.artifact_path,
            expected_size_bytes,
            verifier,
        )?;
        let _ = &mut staged;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        let mut cmd = std::process::Command::new(&clean_exe);
        cmd.arg("/VERYSILENT")
            .arg("/SUPPRESSMSGBOXES")
            .arg("/NORESTART")
            .arg("/SP-")
            .arg("/CLOSEAPPLICATIONS")
            .raw_arg(format!("/DIR=\"{install_dir}\""))
            .arg("/LAUNCHAFTER=1")
            .creation_flags(CREATE_NEW_PROCESS_GROUP)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // `_pinned_handle` remains open with `FILE_SHARE_READ` only across `cmd.spawn()`,
        // preventing concurrent write/delete swaps before Windows maps the executable image.
        let _child = cmd.spawn()?;
        drop(_pinned_handle);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        use std::process::Stdio;

        let _ = (target, expected_size_bytes, verifier);
        let validated_target = validate_linux_appimage_target(&staged.target_path)?;
        std::fs::rename(&staged.temp_path, &validated_target)?;
        staged.cleanup_guard.defuse();

        let _child = std::process::Command::new(&validated_target)
            .env_remove("APPIMAGE")
            .env_remove("APPDIR")
            .env_remove("ARGV0")
            .env_remove("OWD")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(())
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (&mut staged, target, expected_size_bytes, verifier);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "in-place update apply is unsupported on this platform",
        ))
    }
}

/// Applies an already-verified update artifact in place with handle-pinned size and digest
/// verification, then spawns the updated app without a shell.
pub fn apply_verified_in_place_update(
    verified_artifact: &Path,
    target: &InPlaceUpdateTarget,
    expected_size_bytes: u64,
    verifier: impl UpdateDigestVerifier,
) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        struct AlreadyVerified;
        impl UpdateDigestVerifier for AlreadyVerified {
            fn update(&mut self, _chunk: &[u8]) {}
            fn verify(self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let staged = stage_verified_in_place_update(
            verified_artifact,
            target,
            expected_size_bytes,
            verifier,
        )?;
        commit_staged_in_place_update(staged, target, expected_size_bytes, AlreadyVerified)
    }
    #[cfg(windows)]
    {
        let staged = StagedInPlaceUpdate {
            artifact_path: verified_artifact.to_path_buf(),
        };
        commit_staged_in_place_update(staged, target, expected_size_bytes, verifier)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (verified_artifact, target, expected_size_bytes, verifier);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "in-place update apply is unsupported on this platform",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn miri_io_uring_params_layout_and_iov_cursor() {
        assert_eq!(core::mem::size_of::<IoUringProbeParams>(), 120);
        assert_eq!(core::mem::align_of::<IoUringProbeParams>(), 8);

        let lengths = [16_384_usize, 4_096, 8_192];
        assert_eq!(advance_iov_cursor(&lengths, 0, 0, 1_000), Some((0, 1_000)));
        assert_eq!(advance_iov_cursor(&lengths, 0, 1_000, 15_384), Some((1, 0)));
        assert_eq!(
            advance_iov_cursor(&lengths, 1, 0, 4_096 + 512),
            Some((2, 512))
        );
        assert_eq!(advance_iov_cursor(&lengths, 2, 512, 7_680), None);
    }

    #[test]
    fn miri_check_disk_space_sufficient_bounds_and_saturation() {
        assert_eq!(check_disk_space_sufficient(1_000, 600, 400), Ok(()));
        assert_eq!(check_disk_space_sufficient(2_000, 600, 400), Ok(()));
        assert_eq!(
            check_disk_space_sufficient(999, 600, 400),
            Err((999, 1_000))
        );
        assert_eq!(
            check_disk_space_sufficient(u64::MAX, u64::MAX, 1_024),
            Ok(())
        );
        assert_eq!(
            check_disk_space_sufficient(u64::MAX - 1, u64::MAX, 1_024),
            Err((u64::MAX - 1, u64::MAX))
        );
        assert_eq!(check_disk_space_sufficient(0, 0, 0), Ok(()));
        assert_eq!(check_disk_space_sufficient(0, 1, 0), Err((0, 1)));
    }

    #[cfg(not(miri))]
    #[test]
    fn probe_io_uring_is_disabled() {
        assert!(!probe_io_uring_support());
    }

    #[cfg(not(miri))]
    #[test]
    fn os_available_disk_space_existing_and_nonexistent_ancestor() {
        let tmp = std::env::temp_dir();
        let avail_existing = available_disk_space(&tmp)
            .unwrap_or_else(|e| panic!("available_disk_space({tmp:?}) failed: {e}"));
        assert!(
            avail_existing > 0,
            "expected positive free disk space on temp dir"
        );

        let nested = tmp
            .join("bt-sys-nonexistent-parent")
            .join("nested-child")
            .join("leaf.bin");
        let avail_nested = available_disk_space(&nested)
            .unwrap_or_else(|e| panic!("available_disk_space({nested:?}) failed: {e}"));
        assert!(
            avail_nested > 0,
            "expected ancestor walk to return positive free disk space"
        );

        assert!(available_disk_space(Path::new("")).is_err());
    }

    #[test]
    fn miri_win_final_path_confinement_and_segment_validation() {
        assert!(validate_single_confined_segment(OsStr::new("file.bin")).is_ok());
        assert!(validate_single_confined_segment(OsStr::new("")).is_err());
        assert!(validate_single_confined_segment(OsStr::new(".")).is_err());
        assert!(validate_single_confined_segment(OsStr::new("..")).is_err());
        assert!(validate_single_confined_segment(OsStr::new("a/b")).is_err());
        assert!(validate_single_confined_segment(OsStr::new("a\\b")).is_err());
        assert!(validate_single_confined_segment(OsStr::new("a\0b")).is_err());

        assert!(is_win_final_path_within_root(
            r"\\?\C:\Downloads\Save\sub\file.bin",
            r"\\?\C:\downloads\save"
        ));
        assert!(is_win_final_path_within_root(r"C:\file.bin", r"\\?\C:\"));
        assert!(is_win_final_path_within_root(
            r"\\?\UNC\fileserver\share\dir\f.bin",
            r"\\fileserver\share"
        ));
        assert!(!is_win_final_path_within_root(
            r"\\?\C:\Downloads\Save2\file.bin",
            r"\\?\C:\Downloads\Save"
        ));
        assert!(!is_win_final_path_within_root(
            r"\\?\C:\Downloads\Save",
            r"\\?\C:\Downloads\Save"
        ));
        assert!(!is_win_final_path_within_root(
            r"\\?\C:\Other\file.bin",
            r"\\?\C:\Downloads\Save"
        ));
    }

    #[cfg(not(miri))]
    #[test]
    fn os_confined_hardlink_unlink_rename_and_owner_only_acls() {
        use std::io::{Read as _, Write as _};

        let uniq = format!(
            "bt-sys-fs-p2-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let base = std::env::temp_dir().join(uniq);
        let root = base.join("save");
        let outside = base.join("outside.txt");
        ensure_owner_only_dir(&base).unwrap_or_else(|e| panic!("ensure base failed: {e}"));
        ensure_owner_only_dir(&root).unwrap_or_else(|e| panic!("ensure root failed: {e}"));
        verify_owner_only_path_acl(&root).unwrap_or_else(|e| panic!("root acl failed: {e}"));

        let canon_root = std::fs::canonicalize(&root)
            .unwrap_or_else(|e| panic!("canonicalize root failed: {e}"));

        // 1. Confined open + nlink > 1 hardlink rejection for mutating opens (read-only opens
        //    of hardlinked files are allowed; see `os_hardlink_policy_*` below).
        std::fs::write(&outside, b"secret-outside")
            .unwrap_or_else(|e| panic!("write outside: {e}"));
        let linked_in_root = canon_root.join("sub").join("linked.txt");
        std::fs::create_dir_all(canon_root.join("sub"))
            .unwrap_or_else(|e| panic!("mkdir sub: {e}"));
        if std::fs::hard_link(&outside, &linked_in_root).is_ok() {
            let open_opts = ConfinedOpenOptions {
                read: true,
                write: true,
                create: false,
                create_new: false,
                truncate: false,
                append: false,
            };
            let hl_res = open_confined_for_test(
                &canon_root,
                &[OsStr::new("sub")],
                OsStr::new("linked.txt"),
                open_opts,
            );
            assert!(
                hl_res.is_err(),
                "nlink > 1 hardlink must be rejected on write open"
            );
            assert!(
                unlink_confined(&canon_root, &[OsStr::new("sub")], OsStr::new("linked.txt"))
                    .unwrap_or(false)
            );
        }

        // 2. Confined create + handle-based rename_confined_noreplace (non-clobbering) + unlink_confined.
        let create_opts = ConfinedOpenOptions {
            read: true,
            write: true,
            create: true,
            create_new: false,
            truncate: false,
            append: false,
        };
        #[cfg(unix)]
        let (mut f1, created1) = open_confined_file_unix(
            &canon_root,
            &[OsStr::new("dir1")],
            OsStr::new("src.bin"),
            create_opts,
            true,
        )
        .unwrap_or_else(|e| panic!("create src.bin failed: {e}"));
        #[cfg(windows)]
        let (mut f1, created1) = open_confined_file_windows(
            &canon_root,
            &[OsStr::new("dir1")],
            OsStr::new("src.bin"),
            create_opts,
            true,
        )
        .unwrap_or_else(|e| panic!("create src.bin failed: {e}"));
        assert!(created1);
        f1.write_all(b"payload-1")
            .unwrap_or_else(|e| panic!("write src: {e}"));
        drop(f1);

        // Pre-create destination to verify non-clobbering rename fails without overwriting.
        #[cfg(unix)]
        let (mut f_exist, _) = open_confined_file_unix(
            &canon_root,
            &[OsStr::new("dir2")],
            OsStr::new("dst.bin"),
            create_opts,
            true,
        )
        .unwrap_or_else(|e| panic!("create dst.bin failed: {e}"));
        #[cfg(windows)]
        let (mut f_exist, _) = open_confined_file_windows(
            &canon_root,
            &[OsStr::new("dir2")],
            OsStr::new("dst.bin"),
            create_opts,
            true,
        )
        .unwrap_or_else(|e| panic!("create dst.bin failed: {e}"));
        f_exist
            .write_all(b"keep-existing")
            .unwrap_or_else(|e| panic!("write dst: {e}"));
        drop(f_exist);

        let clobber_res = rename_confined_noreplace(
            &canon_root,
            &[OsStr::new("dir1")],
            OsStr::new("src.bin"),
            &canon_root,
            &[OsStr::new("dir2")],
            OsStr::new("dst.bin"),
        );
        assert!(
            clobber_res.is_err(),
            "rename_confined_noreplace must not clobber existing dst"
        );
        assert_eq!(
            std::fs::read(canon_root.join("dir2").join("dst.bin"))
                .ok()
                .as_deref(),
            Some(b"keep-existing".as_slice())
        );

        // Rename to fresh target succeeds.
        rename_confined_noreplace(
            &canon_root,
            &[OsStr::new("dir1")],
            OsStr::new("src.bin"),
            &canon_root,
            &[OsStr::new("dir2")],
            OsStr::new("moved.bin"),
        )
        .unwrap_or_else(|e| panic!("rename to fresh target failed: {e}"));
        assert!(!canon_root.join("dir1").join("src.bin").exists());
        assert_eq!(
            std::fs::read(canon_root.join("dir2").join("moved.bin"))
                .ok()
                .as_deref(),
            Some(b"payload-1".as_slice())
        );

        assert!(
            unlink_confined(&canon_root, &[OsStr::new("dir2")], OsStr::new("moved.bin"))
                .unwrap_or(false)
        );
        assert!(
            !unlink_confined(&canon_root, &[OsStr::new("dir2")], OsStr::new("moved.bin"))
                .unwrap_or(true)
        );

        // 3. Owner-only 0600 file helpers.
        let secret_path = base.join("vault.key");
        let mut created_secret = create_owner_only_file_0600(&secret_path)
            .unwrap_or_else(|e| panic!("create_owner_only_file_0600 failed: {e}"));
        created_secret
            .write_all(b"top-secret-key")
            .unwrap_or_else(|e| panic!("write secret failed: {e}"));
        drop(created_secret);
        verify_owner_only_path_acl(&secret_path)
            .unwrap_or_else(|e| panic!("verify_owner_only_path_acl failed: {e}"));

        let mut reopened = open_owner_only_file_0600(&secret_path, false, false)
            .unwrap_or_else(|e| panic!("open_owner_only_file_0600 failed: {e}"));
        let mut buf = Vec::new();
        reopened
            .read_to_end(&mut buf)
            .unwrap_or_else(|e| panic!("read secret: {e}"));
        assert_eq!(buf, b"top-secret-key");
        drop(reopened);

        let _ = std::fs::remove_dir_all(&base);
    }

    // ---------------------------------------------------------------------------------------
    // Confinement ordering, hard-link policy, and no-replace rename fallback tests.
    // ---------------------------------------------------------------------------------------

    #[cfg(all(not(miri), any(unix, windows)))]
    fn open_confined_for_test(
        canon_root: &Path,
        dir_segments: &[&OsStr],
        file_name: &OsStr,
        opts: ConfinedOpenOptions,
    ) -> std::io::Result<(File, bool)> {
        #[cfg(unix)]
        {
            open_confined_file_unix(canon_root, dir_segments, file_name, opts, false)
        }
        #[cfg(windows)]
        {
            open_confined_file_windows(canon_root, dir_segments, file_name, opts, false)
        }
    }

    #[cfg(not(miri))]
    fn confined_scratch_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "bt-sys-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ))
    }

    const fn test_opts(
        write: bool,
        create: bool,
        create_new: bool,
        truncate: bool,
        append: bool,
    ) -> ConfinedOpenOptions {
        ConfinedOpenOptions {
            read: true,
            write,
            create,
            create_new,
            truncate,
            append,
        }
    }

    #[test]
    fn miri_confined_open_intent_and_option_validation() {
        let read_only = test_opts(false, false, false, false, false);
        assert!(!read_only.mutates());
        assert!(read_only.validate().is_ok());
        for mutating in [
            test_opts(true, false, false, false, false),
            test_opts(false, true, false, false, false),
            test_opts(false, false, true, false, false),
            test_opts(true, false, false, true, false),
            test_opts(true, false, false, false, true),
        ] {
            assert!(mutating.mutates(), "{mutating:?} must count as mutating");
            assert!(mutating.validate().is_ok(), "{mutating:?} must be valid");
        }
        // Truncation is applied via `set_len(0)` after validation, so it needs plain write access.
        for invalid in [
            test_opts(false, false, false, true, false),
            test_opts(true, false, false, true, true),
        ] {
            assert!(invalid.mutates());
            assert_eq!(
                invalid.validate().map_err(|e| e.kind()),
                Err(std::io::ErrorKind::InvalidInput)
            );
        }
    }

    /// The decision applied to a renamed handle's real final path on Windows.
    #[test]
    fn miri_post_rename_final_path_check_rejects_escapes() {
        let root = Path::new(r"\\?\C:\Downloads\Save");
        assert!(check_win_final_path_within_root(r"\\?\C:\Downloads\Save\sub\f.bin", root).is_ok());
        assert!(check_win_final_path_within_root(r"\\?\c:\downloads\SAVE\f.bin", root).is_ok());
        for escaped in [
            // Landed in a sibling directory through a swapped junction.
            r"\\?\C:\Downloads\Outside\f.bin",
            // Sibling sharing the root as a string prefix.
            r"\\?\C:\Downloads\Save2\f.bin",
            // Different volume.
            r"\\?\D:\Downloads\Save\f.bin",
            // The root itself is not "inside" the root.
            r"\\?\C:\Downloads\Save",
        ] {
            let err = check_win_final_path_within_root(escaped, root)
                .err()
                .unwrap_or_else(|| panic!("'{escaped}' must be rejected"));
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
            assert!(
                err.to_string().contains("escaped canon_root"),
                "message must stay recognisable to bt-disk: {err}"
            );
        }
    }

    #[test]
    fn miri_rename_copy_fallback_classification_for_plain_errors() {
        let cross = std::io::Error::from(std::io::ErrorKind::CrossesDevices);
        assert!(rename_requires_copy_fallback(&cross));
        for kind in [
            std::io::ErrorKind::AlreadyExists,
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::NotFound,
            std::io::ErrorKind::Unsupported,
        ] {
            assert!(
                !rename_requires_copy_fallback(&std::io::Error::from(kind)),
                "{kind:?} must not trigger the copy fallback"
            );
        }
    }

    /// Regression test: on filesystems without hard links the `linkat` fallback previously failed
    /// with `EPERM` / `ENOTSUP` / `EOPNOTSUPP`, which callers treated as a hard error instead of
    /// falling back to copy.
    #[cfg(unix)]
    #[test]
    fn miri_link_fallback_error_mapping_requests_copy_fallback() {
        for code in [
            libc::EPERM,
            libc::ENOTSUP,
            libc::EOPNOTSUPP,
            libc::EMLINK,
            libc::ENOSYS,
        ] {
            let raw = std::io::Error::from_raw_os_error(code);
            assert!(
                !rename_requires_copy_fallback(&raw),
                "a raw errno {code} from an arbitrary syscall is not a copy-fallback signal"
            );
            let mapped = map_link_fallback_error(raw);
            assert_eq!(mapped.kind(), std::io::ErrorKind::Unsupported);
            assert!(
                rename_requires_copy_fallback(&mapped),
                "linkat errno {code} must request the copy fallback"
            );
            assert!(!is_cross_device_error(&mapped));
            assert!(mapped.to_string().contains("copy fallback required"));
        }

        // An existing destination stays a hard `AlreadyExists` error.
        let exists = map_link_fallback_error(std::io::Error::from_raw_os_error(libc::EEXIST));
        assert_eq!(exists.raw_os_error(), Some(libc::EEXIST));
        assert_eq!(exists.kind(), std::io::ErrorKind::AlreadyExists);
        assert!(!rename_requires_copy_fallback(&exists));

        // Cross-device keeps its errno and is still a copy-fallback signal.
        let exdev = map_link_fallback_error(std::io::Error::from_raw_os_error(libc::EXDEV));
        assert_eq!(exdev.raw_os_error(), Some(libc::EXDEV));
        assert!(rename_requires_copy_fallback(&exdev));

        let missing = map_link_fallback_error(std::io::Error::from_raw_os_error(libc::ENOENT));
        assert_eq!(missing.raw_os_error(), Some(libc::ENOENT));
        assert!(!rename_requires_copy_fallback(&missing));
    }

    /// Regression test (policy + ordering): a read-only open of a hardlinked payload file must
    /// succeed (seeding hardlinked libraries), every mutating open must be refused, and a refused
    /// truncating open must leave the external file's content untouched.
    #[cfg(all(not(miri), any(unix, windows)))]
    #[test]
    fn os_hardlink_policy_read_only_allowed_mutating_refused_without_truncation() {
        use std::io::Read as _;

        const EXTERNAL: &[u8] = b"external-payload-must-survive";
        let base = confined_scratch_dir("hardlink-policy");
        let root = base.join("save");
        std::fs::create_dir_all(&root).unwrap_or_else(|e| panic!("mkdir root: {e}"));
        let canon_root =
            std::fs::canonicalize(&root).unwrap_or_else(|e| panic!("canonicalize root: {e}"));
        let outside = base.join("external.bin");
        std::fs::write(&outside, EXTERNAL).unwrap_or_else(|e| panic!("write external: {e}"));
        let linked = canon_root.join("linked.bin");
        if let Err(err) = std::fs::hard_link(&outside, &linked) {
            eprintln!("hard links unavailable on this filesystem ({err}); nothing to verify");
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
        let name = OsStr::new("linked.bin");

        // Read-only: allowed, and it reads the real content.
        let (mut ro, created) = open_confined_for_test(
            &canon_root,
            &[],
            name,
            test_opts(false, false, false, false, false),
        )
        .unwrap_or_else(|e| panic!("read-only open of hardlinked file must succeed: {e}"));
        assert!(!created);
        let mut seen = Vec::new();
        ro.read_to_end(&mut seen)
            .unwrap_or_else(|e| panic!("read hardlinked file: {e}"));
        assert_eq!(seen, EXTERNAL);
        drop(ro);

        // Every mutating intent: refused, with the external content left intact.
        for (label, opts) in [
            ("write", test_opts(true, false, false, false, false)),
            ("create", test_opts(true, true, false, false, false)),
            ("create-only", test_opts(false, true, false, false, false)),
            ("truncate", test_opts(true, false, false, true, false)),
            ("create+truncate", test_opts(true, true, false, true, false)),
            ("append", test_opts(true, false, false, false, true)),
        ] {
            let err = open_confined_for_test(&canon_root, &[], name, opts)
                .err()
                .unwrap_or_else(|| panic!("{label} open of hardlinked file must be refused"));
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::PermissionDenied,
                "{label}: {err}"
            );
            assert_eq!(
                std::fs::read(&outside).ok().as_deref(),
                Some(EXTERNAL),
                "{label} open modified the external file"
            );
        }

        // `create_new` never opens an existing file at all.
        let err = open_confined_for_test(
            &canon_root,
            &[],
            name,
            test_opts(true, false, true, false, false),
        )
        .err()
        .unwrap_or_else(|| panic!("create_new over an existing file must fail"));
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);

        // An invalid truncate request is rejected before the file is touched.
        let err = open_confined_for_test(
            &canon_root,
            &[],
            name,
            test_opts(false, false, false, true, false),
        )
        .err()
        .unwrap_or_else(|| panic!("truncate without write must be rejected"));
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(std::fs::read(&outside).ok().as_deref(), Some(EXTERNAL));

        // Positive control: once the file has a single link again, a truncating open is
        // accepted and really truncates (via `set_len(0)` after validation).
        std::fs::remove_file(&outside).unwrap_or_else(|e| panic!("remove external link: {e}"));
        let (truncated, created) = open_confined_for_test(
            &canon_root,
            &[],
            name,
            test_opts(true, false, false, true, false),
        )
        .unwrap_or_else(|e| panic!("truncating open of single-link file failed: {e}"));
        assert!(!created);
        assert_eq!(truncated.metadata().map(|m| m.len()).ok(), Some(0));
        drop(truncated);

        let _ = std::fs::remove_dir_all(&base);
    }

    /// Regression test: `open_owner_only_file_0600(.., write, truncate)` must check hard-link
    /// policy before truncating so an external hardlinked target is never clobbered.
    #[cfg(all(not(miri), any(unix, windows)))]
    #[test]
    fn os_owner_only_open_refuses_hardlinked_file_without_truncating_it() {
        const EXTERNAL: &[u8] = b"external-victim-must-survive";
        let base = confined_scratch_dir("owner-only");
        std::fs::create_dir_all(&base).unwrap_or_else(|e| panic!("mkdir base: {e}"));

        // Truncate without write is rejected up front on every platform.
        let plain = base.join("plain.json");
        std::fs::write(&plain, b"old-state").unwrap_or_else(|e| panic!("write plain: {e}"));
        assert_eq!(
            open_owner_only_file_0600(&plain, false, true)
                .map(|_| ())
                .map_err(|e| e.kind()),
            Err(std::io::ErrorKind::InvalidInput)
        );
        assert_eq!(
            std::fs::read(&plain).ok().as_deref(),
            Some(b"old-state".as_slice())
        );

        // Positive control: a plain single-link file is truncated after validation.
        let truncated = open_owner_only_file_0600(&plain, true, true)
            .unwrap_or_else(|e| panic!("truncating owner-only open failed: {e}"));
        assert_eq!(truncated.metadata().map(|m| m.len()).ok(), Some(0));
        drop(truncated);

        let victim = base.join("external-victim.txt");
        std::fs::write(&victim, EXTERNAL).unwrap_or_else(|e| panic!("write victim: {e}"));
        let state = base.join("state.json");
        if let Err(err) = std::fs::hard_link(&victim, &state) {
            eprintln!("hard links unavailable on this filesystem ({err}); nothing to verify");
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
        let err = open_owner_only_file_0600(&state, true, true)
            .err()
            .unwrap_or_else(|| panic!("hardlinked state file must be refused for write+truncate"));
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
        assert_eq!(
            std::fs::read(&victim).ok().as_deref(),
            Some(EXTERNAL),
            "refused truncating open destroyed the external file"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// Regression test (M14): Windows `open_owner_only_file_0600` must enforce the protected
    /// owner-only DACL directly on the validated open `HANDLE` via `SetSecurityInfo` rather than
    /// re-opening `path` after validation (eliminating the path-swap TOCTOU window).
    #[cfg(all(not(miri), windows))]
    #[test]
    fn os_windows_owner_only_open_applies_acl_on_pinned_handle_without_path_toctou() {
        let base = confined_scratch_dir("owner-only-pin");
        std::fs::create_dir_all(&base).unwrap_or_else(|e| panic!("mkdir base: {e}"));

        // 1. Existing file with permissive inherited ACL gets restricted and truncated via open_owner_only_file_0600.
        let state_path = base.join("state.bin");
        std::fs::write(&state_path, b"old-secret-payload")
            .unwrap_or_else(|e| panic!("write state: {e}"));
        let opened = open_owner_only_file_0600(&state_path, true, true)
            .unwrap_or_else(|e| panic!("open_owner_only_file_0600 failed: {e}"));
        assert_eq!(opened.metadata().map(|m| m.len()).ok(), Some(0));
        drop(opened);
        verify_owner_only_path_acl(&state_path)
            .unwrap_or_else(|e| panic!("state_path must have owner-only DACL: {e}"));

        // 2. Simulate a racing rename + decoy swap between open and ACL enforcement:
        //    restrict_owner_only_handle_0600 must restrict the original open handle (now at `moved_path`)
        //    and never touch the decoy file swapped into `race_path`.
        let race_path = base.join("race.bin");
        let moved_path = base.join("moved.bin");
        std::fs::write(&race_path, b"real-secret").unwrap_or_else(|e| panic!("write race: {e}"));

        let swap_after_open = || {
            std::fs::rename(&race_path, &moved_path)
                .unwrap_or_else(|e| panic!("rename race_path -> moved_path: {e}"));
            std::fs::write(&race_path, b"decoy-intact")
                .unwrap_or_else(|e| panic!("write decoy race_path: {e}"));
        };

        let pinned = open_owner_only_file_0600_win(&race_path, true, true, swap_after_open)
            .unwrap_or_else(|e| panic!("handle-pinned open failed after path swap: {e}"));
        assert_eq!(pinned.metadata().map(|m| m.len()).ok(), Some(0));
        drop(pinned);

        verify_owner_only_path_acl(&moved_path)
            .unwrap_or_else(|e| panic!("original moved handle must have owner-only DACL: {e}"));
        assert_eq!(
            std::fs::read(&race_path).ok().as_deref(),
            Some(b"decoy-intact".as_slice()),
            "decoy file placed at old path must never be truncated or modified"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// The `linkat` + `unlinkat` fallback (used on non-Linux/macOS Unix and on filesystems without
    /// `RENAME_NOREPLACE` / `RENAME_EXCL`) never clobbers, and an attempt interrupted between the
    /// two steps is completed by a retry instead of leaving a permanently refused `nlink == 2` pair.
    #[cfg(all(not(miri), unix))]
    #[test]
    fn os_unix_link_fallback_noreplace_and_interrupted_rename_recovery() {
        use std::os::unix::fs::MetadataExt as _;

        let base = confined_scratch_dir("link-fallback");
        let root = base.join("save");
        std::fs::create_dir_all(root.join("a")).unwrap_or_else(|e| panic!("mkdir a: {e}"));
        std::fs::create_dir_all(root.join("b")).unwrap_or_else(|e| panic!("mkdir b: {e}"));
        let canon_root =
            std::fs::canonicalize(&root).unwrap_or_else(|e| panic!("canonicalize root: {e}"));
        let src = canon_root.join("a").join("src.bin");
        let existing = canon_root.join("b").join("existing.bin");
        let moved = canon_root.join("b").join("moved.bin");
        std::fs::write(&src, b"payload").unwrap_or_else(|e| panic!("write src: {e}"));
        std::fs::write(&existing, b"keep").unwrap_or_else(|e| panic!("write existing: {e}"));

        let a_dir = open_confined_dir_unix(&canon_root, &[OsStr::new("a")], false)
            .unwrap_or_else(|e| panic!("open a: {e}"));
        let b_dir = open_confined_dir_unix(&canon_root, &[OsStr::new("b")], false)
            .unwrap_or_else(|e| panic!("open b: {e}"));

        // 1. The fallback refuses an existing destination without clobbering it...
        let err = link_unlink_rename_noreplace(
            a_dir.as_raw_fd(),
            c"src.bin",
            b_dir.as_raw_fd(),
            c"existing.bin",
        )
        .err()
        .unwrap_or_else(|| panic!("fallback must not replace an existing destination"));
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert!(!rename_requires_copy_fallback(&err));
        assert_eq!(
            std::fs::read(&existing).ok().as_deref(),
            Some(b"keep".as_slice())
        );
        assert!(src.exists());

        // ...and moves to a fresh destination, leaving a single link.
        link_unlink_rename_noreplace(
            a_dir.as_raw_fd(),
            c"src.bin",
            b_dir.as_raw_fd(),
            c"moved.bin",
        )
        .unwrap_or_else(|e| panic!("fallback rename failed: {e}"));
        assert!(!src.exists());
        assert_eq!(
            std::fs::read(&moved).ok().as_deref(),
            Some(b"payload".as_slice())
        );
        assert_eq!(std::fs::metadata(&moved).map(|m| m.nlink()).ok(), Some(1));

        // 2. Simulate a crash between `linkat` and `unlinkat`: source and destination are two
        //    links to one inode.
        std::fs::hard_link(&moved, &src).unwrap_or_else(|e| panic!("recreate stale link: {e}"));
        let rw = test_opts(true, false, false, false, false);
        let ro = test_opts(false, false, false, false, false);
        assert!(
            open_confined_file_unix(
                &canon_root,
                &[OsStr::new("b")],
                OsStr::new("moved.bin"),
                rw,
                false
            )
            .is_err(),
            "mutating open must be refused while the stale link exists"
        );
        assert!(
            open_confined_file_unix(
                &canon_root,
                &[OsStr::new("b")],
                OsStr::new("moved.bin"),
                ro,
                false
            )
            .is_ok(),
            "read-only open stays available in the interrupted state"
        );

        // Retrying the rename completes it instead of failing with `AlreadyExists` forever.
        rename_confined_noreplace(
            &canon_root,
            &[OsStr::new("a")],
            OsStr::new("src.bin"),
            &canon_root,
            &[OsStr::new("b")],
            OsStr::new("moved.bin"),
        )
        .unwrap_or_else(|e| panic!("retry must complete the interrupted rename: {e}"));
        assert!(!src.exists());
        assert_eq!(
            std::fs::read(&moved).ok().as_deref(),
            Some(b"payload".as_slice())
        );
        assert_eq!(std::fs::metadata(&moved).map(|m| m.nlink()).ok(), Some(1));
        assert!(
            open_confined_file_unix(
                &canon_root,
                &[OsStr::new("b")],
                OsStr::new("moved.bin"),
                rw,
                false
            )
            .is_ok(),
            "write path must work again after recovery"
        );

        // 3. An unrelated existing destination is still refused and left intact.
        let other = canon_root.join("a").join("other.bin");
        std::fs::write(&other, b"other").unwrap_or_else(|e| panic!("write other: {e}"));
        let err = rename_confined_noreplace(
            &canon_root,
            &[OsStr::new("a")],
            OsStr::new("other.bin"),
            &canon_root,
            &[OsStr::new("b")],
            OsStr::new("moved.bin"),
        )
        .err()
        .unwrap_or_else(|| panic!("unrelated existing destination must be refused"));
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(
            std::fs::read(&moved).ok().as_deref(),
            Some(b"payload".as_slice())
        );
        assert_eq!(
            std::fs::read(&other).ok().as_deref(),
            Some(b"other".as_slice())
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// Regression test: swapping the Windows rename destination directory for a junction right
    /// before rename must be detected on the renamed handle's real final path and rolled back.
    #[cfg(all(not(miri), windows))]
    #[test]
    fn os_windows_rename_escaping_through_swapped_junction_is_rolled_back() {
        let base = confined_scratch_dir("rename-junction");
        let root = base.join("save");
        let outside = base.join("outside");
        std::fs::create_dir_all(root.join("src")).unwrap_or_else(|e| panic!("mkdir src: {e}"));
        std::fs::create_dir_all(root.join("dst")).unwrap_or_else(|e| panic!("mkdir dst: {e}"));
        std::fs::create_dir_all(&outside).unwrap_or_else(|e| panic!("mkdir outside: {e}"));
        let src_file = root.join("src").join("a.bin");
        std::fs::write(&src_file, b"payload").unwrap_or_else(|e| panic!("write src: {e}"));
        let canon_root =
            std::fs::canonicalize(&root).unwrap_or_else(|e| panic!("canonicalize root: {e}"));

        let dst_dir = root.join("dst");
        let dst_parked = root.join("dst-real");
        let swap_dst_for_junction = || {
            std::fs::rename(&dst_dir, &dst_parked)
                .unwrap_or_else(|e| panic!("park real destination dir: {e}"));
            let status = std::process::Command::new("cmd.exe")
                .args(["/C", "mklink", "/J"])
                .arg(&dst_dir)
                .arg(&outside)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap_or_else(|e| panic!("spawn mklink: {e}"));
            assert!(status.success(), "mklink /J failed: {status:?}");
        };

        let err = rename_confined_noreplace_windows(
            &canon_root,
            &[OsStr::new("src")],
            OsStr::new("a.bin"),
            &canon_root,
            &[OsStr::new("dst")],
            OsStr::new("a.bin"),
            swap_dst_for_junction,
        )
        .err()
        .unwrap_or_else(|| panic!("rename through a swapped junction must be refused"));
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
        assert!(
            err.to_string().contains("escaped canon_root"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string().contains("rename rolled back"),
            "rollback must be reported: {err}"
        );
        assert!(
            !outside.join("a.bin").exists(),
            "file was left outside the destination root"
        );
        assert_eq!(
            std::fs::read(&src_file).ok().as_deref(),
            Some(b"payload".as_slice()),
            "source must be restored by the rollback"
        );

        // Remove the junction itself (not its target) before deleting the tree.
        let _ = std::fs::remove_dir(&dst_dir);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn xdg_user_dir_parser_handles_home_expansion_quotes_and_rejects_relative_paths() {
        let home = if cfg!(windows) {
            Path::new(r"C:\Users\alice")
        } else {
            Path::new("/home/alice")
        };
        let sample = "# comment line\nXDG_DESKTOP_DIR=\"$HOME/Desktop\"\nXDG_DOWNLOAD_DIR=\"$HOME/My Downloads\"\n";
        assert_eq!(
            parse_xdg_user_dir(sample, "XDG_DOWNLOAD_DIR", Some(home)),
            Some(home.join("My Downloads"))
        );

        let abs_dir = if cfg!(windows) {
            "D:\\Media\\Downloads"
        } else {
            "/mnt/media/Downloads"
        };
        let escaped = abs_dir.replace('\\', "\\\\");
        let explicit = format!("XDG_DOWNLOAD_DIR=\"{escaped}\"\n");
        assert_eq!(
            parse_xdg_user_dir(&explicit, "XDG_DOWNLOAD_DIR", Some(home)),
            Some(PathBuf::from(abs_dir))
        );

        assert_eq!(
            parse_xdg_user_dir(
                "XDG_DOWNLOAD_DIR=\"relative/downloads\"\n",
                "XDG_DOWNLOAD_DIR",
                Some(home)
            ),
            None
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_reveal_path_sanitizer_strips_verbatim_disk_prefix_and_blocks_unc_or_quotes() {
        assert_eq!(
            sanitize_windows_reveal_path(
                Path::new(r"\\?\C:\Users\Alice\Downloads\My Show\ep1.mkv"),
                true
            )
            .ok()
            .as_deref(),
            Some(r"C:\Users\Alice\Downloads\My Show\ep1.mkv")
        );
        assert_eq!(
            sanitize_windows_reveal_path(Path::new(r"\\?\D:\Media\Pack"), false)
                .ok()
                .as_deref(),
            Some(r"D:\Media\Pack")
        );
        for bad in [
            r"\\?\UNC\attacker\share\file.mkv",
            r"\\attacker\share\file.mkv",
            r#"C:\Downloads\bad"quote.mkv"#,
            "C:\\Downloads\\bad\ncmd.mkv",
            r"relative\file.mkv",
        ] {
            assert!(
                sanitize_windows_reveal_path(Path::new(bad), true).is_err(),
                "must reject unsafe windows reveal path '{bad}'"
            );
        }
        assert!(sanitize_windows_reveal_path(Path::new(r"C:\Downloads\dir\"), true).is_err());
    }

    #[cfg(all(not(miri), unix, not(target_os = "macos")))]
    #[test]
    fn unix_reveal_dir_resolves_parent_for_files_and_rejects_control_chars() {
        let base = confined_scratch_dir("reveal-unix");
        let sub = base.join("folder");
        std::fs::create_dir_all(&sub).unwrap_or_else(|e| panic!("mkdir sub: {e}"));
        let file = sub.join("script.sh");
        std::fs::write(&file, b"#!/bin/sh\n").unwrap_or_else(|e| panic!("write file: {e}"));

        assert_eq!(
            resolve_unix_reveal_dir(&file, true).ok().as_deref(),
            Some(sub.as_path())
        );
        assert_eq!(
            resolve_unix_reveal_dir(&sub, false).ok().as_deref(),
            Some(sub.as_path())
        );
        assert!(resolve_unix_reveal_dir(Path::new("relative/dir"), false).is_err());
        assert!(resolve_unix_reveal_dir(Path::new("/tmp/bad\npath"), false).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(windows)]
    #[test]
    fn windows_inno_dir_sanitizer_accepts_spaced_install_dir_and_rejects_unsafe_paths() {
        assert_eq!(
            sanitize_windows_inno_dir(Path::new(
                r"\\?\C:\Users\Josh\AppData\Local\Programs\Diskrete\"
            ))
            .ok()
            .as_deref(),
            Some(r"C:\Users\Josh\AppData\Local\Programs\Diskrete")
        );
        assert_eq!(
            sanitize_windows_inno_dir(Path::new(r"C:\Program Files\Diskrete App"))
                .ok()
                .as_deref(),
            Some(r"C:\Program Files\Diskrete App")
        );
        for bad in [
            r"C:\",
            r"\\?\C:\",
            r"\\?\UNC\attacker\share\Diskrete",
            r"\\attacker\share\Diskrete",
            r#"C:\Users\bad"dir\Diskrete"#,
            r"C:\Users\%APPDATA%\Diskrete",
            r"C:\Program Files\WindowsApps\org.diskrete.desktop_0.4.0.0_x64",
        ] {
            assert!(
                sanitize_windows_inno_dir(Path::new(bad)).is_err(),
                "must reject unsafe Inno install dir '{bad}'"
            );
        }
    }

    #[cfg(all(not(miri), target_os = "linux"))]
    #[test]
    fn linux_appimage_target_validation_accepts_regular_file_and_rejects_symlinks() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let base = confined_scratch_dir("appimage-target");
        std::fs::create_dir_all(&base).unwrap_or_else(|e| panic!("mkdir: {e}"));
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("chmod base: {e}"));
        let appimage = base.join("Diskrete_0.4.0_amd64.AppImage");
        std::fs::write(&appimage, b"appimage-bytes").unwrap_or_else(|e| panic!("write: {e}"));
        std::fs::set_permissions(&appimage, std::fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("chmod appimage: {e}"));
        assert_eq!(
            validate_linux_appimage_target(&appimage).ok().as_deref(),
            Some(appimage.as_path())
        );

        // Symlink ancestor directory must be rejected.
        let sym_dir = base.join("symdir");
        symlink(&base, &sym_dir).unwrap_or_else(|e| panic!("symlink dir: {e}"));
        assert!(
            validate_linux_appimage_target(&sym_dir.join("Diskrete_0.4.0_amd64.AppImage")).is_err()
        );

        // Group/world-writable target or parent must be rejected.
        std::fs::set_permissions(&appimage, std::fs::Permissions::from_mode(0o775))
            .unwrap_or_else(|e| panic!("chmod writable appimage: {e}"));
        assert!(validate_linux_appimage_target(&appimage).is_err());
        std::fs::set_permissions(&appimage, std::fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("restore appimage: {e}"));
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o775))
            .unwrap_or_else(|e| panic!("chmod writable base: {e}"));
        assert!(validate_linux_appimage_target(&appimage).is_err());
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("restore base: {e}"));

        // Stage + verify rejects mismatched digest/size and unlinks temp file cleanly.
        struct ExpectExactLen(usize);
        impl UpdateDigestVerifier for ExpectExactLen {
            fn update(&mut self, chunk: &[u8]) {
                self.0 = self.0.saturating_add(chunk.len());
            }
            fn verify(self) -> std::io::Result<()> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "simulated hash mismatch",
                ))
            }
        }
        let staged_art = base.join("Diskrete_0.5.0_amd64.AppImage");
        std::fs::write(&staged_art, b"new-appimage").unwrap_or_else(|e| panic!("write art: {e}"));
        assert!(
            stage_verified_in_place_update(
                &staged_art,
                &InPlaceUpdateTarget::LinuxAppImagePath(appimage.clone()),
                12,
                ExpectExactLen(0),
            )
            .is_err()
        );
        // Ensure no leaked `.diskrete-update-*.tmp` remains after failed verification.
        let leftover = std::fs::read_dir(&base)
            .unwrap_or_else(|e| panic!("read_dir: {e}"))
            .filter_map(Result::ok)
            .any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".diskrete-update-")
            });
        assert!(!leftover, "failed staging must unlink its temp file");

        let link = base.join("link.AppImage");
        symlink(&appimage, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
        assert!(validate_linux_appimage_target(&link).is_err());
        assert!(validate_linux_appimage_target(Path::new("relative.AppImage")).is_err());
        assert!(validate_linux_appimage_target(Path::new("/tmp/../etc/bad.AppImage")).is_err());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(all(not(miri), windows))]
    #[test]
    fn windows_pinned_update_handle_blocks_concurrent_writes_and_allows_spawn() {
        struct AcceptAll;
        impl UpdateDigestVerifier for AcceptAll {
            fn update(&mut self, _chunk: &[u8]) {}
            fn verify(self) -> std::io::Result<()> {
                Ok(())
            }
        }
        struct RejectDigest;
        impl UpdateDigestVerifier for RejectDigest {
            fn update(&mut self, _chunk: &[u8]) {}
            fn verify(self) -> std::io::Result<()> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "digest mismatch",
                ))
            }
        }

        let exe = std::env::current_exe().unwrap_or_else(|e| panic!("current_exe: {e}"));
        let exe_size = std::fs::metadata(&exe)
            .unwrap_or_else(|e| panic!("metadata: {e}"))
            .len();

        // Digest mismatch must fail closed.
        assert!(
            open_windows_pinned_readonly_installer(&exe, exe_size, RejectDigest).is_err(),
            "digest mismatch must fail"
        );
        // Size mismatch must fail closed.
        assert!(
            open_windows_pinned_readonly_installer(&exe, exe_size.saturating_add(1), AcceptAll)
                .is_err(),
            "size mismatch must fail"
        );

        // Copy current test exe to a temp `.exe` so we can verify concurrent write lock + spawn.
        let base = confined_scratch_dir("win-pin-upd");
        std::fs::create_dir_all(&base).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let copy_exe = base.join("probe-update.exe");
        std::fs::copy(&exe, &copy_exe).unwrap_or_else(|e| panic!("copy exe: {e}"));

        let (pinned, clean_path) =
            open_windows_pinned_readonly_installer(&copy_exe, exe_size, AcceptAll)
                .unwrap_or_else(|e| panic!("open pinned installer: {e}"));
        // Concurrent write open MUST fail while pinned handle holds `FILE_SHARE_READ` only.
        let write_attempt = std::fs::OpenOptions::new().write(true).open(&copy_exe);
        assert!(
            write_attempt.is_err(),
            "FILE_SHARE_READ-only handle must block concurrent writes to staged installer"
        );
        // Spawning the executable while the `FILE_SHARE_READ`-only handle is held MUST succeed.
        let status = std::process::Command::new(&clean_path)
            .arg("--list")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap_or_else(|e| panic!("spawn while pinned handle held failed: {e}"));
        assert!(status.success());
        drop(pinned);
        let _ = std::fs::remove_dir_all(&base);
    }
}
