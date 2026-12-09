//! Advisory single-instance file locking (`flock` on Unix, `LockFileEx` on Windows).

use std::fs::{File, OpenOptions};
use std::io;
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use crate::AdvisoryLockMode;

/// RAII advisory file lock guard that automatically releases the OS lock on drop.
#[derive(Debug)]
pub struct AdvisoryFileLock {
    file: Option<File>,
    mode: AdvisoryLockMode,
}

impl AdvisoryFileLock {
    /// Opens (creating if missing) `path` and acquires a non-blocking advisory lock.
    pub fn try_open_and_lock(path: impl AsRef<Path>, mode: AdvisoryLockMode) -> io::Result<Self> {
        let path_ref = path.as_ref();
        let file = match OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path_ref)
        {
            Ok(f) => f,
            Err(err)
                if mode == AdvisoryLockMode::Shared
                    && err.kind() == io::ErrorKind::PermissionDenied =>
            {
                OpenOptions::new().read(true).open(path_ref)?
            }
            Err(err) => return Err(err),
        };
        Self::try_lock_file(file, mode)
    }

    /// Acquires a non-blocking advisory lock on an already-open `File`.
    pub fn try_lock_file(file: File, mode: AdvisoryLockMode) -> io::Result<Self> {
        lock_file_nonblocking(&file, mode)?;
        Ok(Self {
            file: Some(file),
            mode,
        })
    }

    /// Returns the lock mode held by this guard.
    #[must_use]
    pub const fn mode(&self) -> AdvisoryLockMode {
        self.mode
    }

    /// Returns a shared reference to the locked `File`, if still held.
    #[must_use]
    pub fn file(&self) -> Option<&File> {
        self.file.as_ref()
    }

    /// Explicitly unlocks and returns the underlying `File`.
    pub fn unlock(mut self) -> io::Result<File> {
        let Some(file) = self.file.take() else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "advisory file lock already released",
            ));
        };
        unlock_file(&file)?;
        Ok(file)
    }
}

impl Drop for AdvisoryFileLock {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            let _ = unlock_file(&file);
        }
    }
}

/// Returns `true` if `err` represents non-blocking lock contention (`EWOULDBLOCK`/`ERROR_LOCK_VIOLATION`).
#[must_use]
pub fn is_lock_contention_error(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::WouldBlock {
        return true;
    }
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(libc::EWOULDBLOCK) || err.raw_os_error() == Some(libc::EAGAIN)
    }
    #[cfg(windows)]
    {
        // ERROR_LOCK_VIOLATION = 33
        err.raw_os_error() == Some(33)
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

#[cfg(unix)]
fn lock_file_nonblocking(file: &File, mode: AdvisoryLockMode) -> io::Result<()> {
    let op = match mode {
        AdvisoryLockMode::Shared => libc::LOCK_SH,
        AdvisoryLockMode::Exclusive => libc::LOCK_EX,
    } | libc::LOCK_NB;
    let fd = file.as_raw_fd();
    loop {
        // SAFETY: `fd` is a valid open file descriptor owned by `file` for the duration of `flock`.
        let rc = unsafe { libc::flock(fd, op) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

#[cfg(unix)]
fn unlock_file(file: &File) -> io::Result<()> {
    let fd = file.as_raw_fd();
    loop {
        // SAFETY: `fd` is a valid open file descriptor owned by `file` for the duration of `flock`.
        let rc = unsafe { libc::flock(fd, libc::LOCK_UN) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

#[cfg(windows)]
fn lock_file_nonblocking(file: &File, mode: AdvisoryLockMode) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{
        LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;

    let flags = match mode {
        AdvisoryLockMode::Shared => LOCKFILE_FAIL_IMMEDIATELY,
        AdvisoryLockMode::Exclusive => LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
    };
    // SAFETY: `OVERLAPPED` is a plain C struct where zero-initialization represents offset 0 and null event.
    let mut overlapped: OVERLAPPED = unsafe { core::mem::zeroed() };
    // SAFETY: `file.as_raw_handle()` is a valid open Win32 file handle and `overlapped` points to valid
    // mutable stack storage for the synchronous `LockFileEx` call.
    let ok = unsafe { LockFileEx(file.as_raw_handle(), flags, 0, 1, 0, &raw mut overlapped) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn unlock_file(file: &File) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::UnlockFileEx;
    use windows_sys::Win32::System::IO::OVERLAPPED;

    // SAFETY: `OVERLAPPED` is a plain C struct where zero-initialization represents offset 0 and null event.
    let mut overlapped: OVERLAPPED = unsafe { core::mem::zeroed() };
    // SAFETY: `file.as_raw_handle()` is a valid open Win32 file handle and `overlapped` points to valid
    // mutable stack storage for the synchronous `UnlockFileEx` call.
    let ok = unsafe { UnlockFileEx(file.as_raw_handle(), 0, 1, 0, &raw mut overlapped) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn lock_file_nonblocking(_file: &File, _mode: AdvisoryLockMode) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "advisory file locking unsupported on this platform",
    ))
}

#[cfg(not(any(unix, windows)))]
fn unlock_file(_file: &File) -> io::Result<()> {
    Ok(())
}
