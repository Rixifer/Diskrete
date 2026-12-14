//! Zero-TCP local IPC primitives (`0600` Unix domain sockets with peer-UID check
//! on POSIX, owner-only DACL + `PIPE_REJECT_REMOTE_CLIENTS` Named Pipes on Windows).

use std::fmt;
use std::io;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Platform-specific zero-TCP local IPC endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalIpcEndpoint {
    #[cfg(unix)]
    UnixSocket(PathBuf),
    #[cfg(windows)]
    NamedPipe(String),
}

impl LocalIpcEndpoint {
    /// Derives a deterministic local IPC endpoint inside `data_dir` without opening any TCP port.
    #[must_use]
    pub fn from_data_dir(data_dir: &Path) -> Self {
        #[cfg(unix)]
        {
            Self::UnixSocket(data_dir.join("diskreted.sock"))
        }
        #[cfg(windows)]
        {
            let norm = data_dir.to_string_lossy();
            let hash = fnv1a_64_bytes(norm.as_bytes());
            Self::NamedPipe(format!(r"\\.\pipe\bt-daemon-{hash:016x}"))
        }
    }

    /// Parses and validates an explicit raw IPC endpoint string.
    pub fn from_raw(raw: &str) -> io::Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.bytes().any(|b| b == 0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IPC endpoint cannot be empty or contain NUL",
            ));
        }
        #[cfg(unix)]
        {
            Ok(Self::UnixSocket(PathBuf::from(trimmed)))
        }
        #[cfg(windows)]
        {
            const PIPE_PREFIX: &str = r"\\.\pipe\";
            let Some(name) = trimmed.strip_prefix(PIPE_PREFIX) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    r"Windows Named Pipe endpoint must start with \\.\pipe\",
                ));
            };
            if name.is_empty() || name.contains(['\\', '/']) || name.contains("..") {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid Windows Named Pipe name",
                ));
            }
            Ok(Self::NamedPipe(trimmed.to_owned()))
        }
    }

    /// Returns a human-readable representation of this IPC endpoint.
    #[must_use]
    pub fn as_display_string(&self) -> String {
        match self {
            #[cfg(unix)]
            Self::UnixSocket(p) => p.display().to_string(),
            #[cfg(windows)]
            Self::NamedPipe(n) => n.clone(),
        }
    }
}

impl fmt::Display for LocalIpcEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_display_string())
    }
}

#[cfg(windows)]
fn fnv1a_64_bytes(data: &[u8]) -> u64 {
    let mut hash = 0xCBF2_9CE4_8422_2325_u64;
    for &b in data {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01B3);
    }
    hash
}

/// Computes the exact Win32 ACL allocation size in bytes for a single owner `ACCESS_ALLOWED_ACE`.
#[must_use]
pub fn compute_owner_acl_bytes(
    acl_hdr_size: usize,
    ace_size: usize,
    sid_start_size: usize,
    sid_len: usize,
) -> Option<usize> {
    let base = acl_hdr_size
        .checked_add(ace_size)?
        .checked_sub(sid_start_size)?
        .checked_add(sid_len)?;
    // Round up to 8-byte alignment plus 16 bytes of Win32 ACL headroom.
    let aligned = base.checked_add(7)? & !7_usize;
    aligned.checked_add(16)
}

const WIN_ACCESS_ALLOWED_ACE_TYPE: u8 = 0;

/// Validates Windows `ACE_HEADER` invariants (`AceType == ACCESS_ALLOWED_ACE_TYPE`,
/// `AceSize >= min_ace_size`, and embedded SID fits within `AceSize`).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn validate_access_allowed_ace_bounds(
    ace_type: u8,
    ace_size: u16,
    min_ace_size: usize,
    sid_offset: usize,
    sid_len: usize,
) -> io::Result<()> {
    if ace_type != WIN_ACCESS_ALLOWED_ACE_TYPE {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("unexpected Named Pipe ACE type {ace_type}"),
        ));
    }
    let ace_size_usize = usize::from(ace_size);
    if ace_size_usize < min_ace_size {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("truncated Named Pipe ACE size {ace_size_usize} < {min_ace_size}"),
        ));
    }
    let Some(sid_end) = sid_offset.checked_add(sid_len) else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Named Pipe ACE SID size overflow",
        ));
    };
    if sid_end > ace_size_usize {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("Named Pipe ACE SID overflows AceSize ({sid_end} > {ace_size_usize})"),
        ));
    }
    Ok(())
}

/// Async local IPC server listening exclusively on owner-only UDS (`0600`) or Named Pipe DACL.
pub struct LocalIpcListener {
    endpoint: LocalIpcEndpoint,
    #[cfg(unix)]
    inner: tokio::net::UnixListener,
    #[cfg(windows)]
    inner: platform_win::WinPipeListener,
}

impl LocalIpcListener {
    /// Binds a new owner-restricted local IPC listener at `endpoint`.
    pub fn bind(endpoint: LocalIpcEndpoint) -> io::Result<Self> {
        #[cfg(unix)]
        {
            let LocalIpcEndpoint::UnixSocket(ref path) = endpoint;
            let listener = platform_unix::bind_0600_unix_listener(path)?;
            Ok(Self {
                endpoint,
                inner: listener,
            })
        }
        #[cfg(windows)]
        {
            let LocalIpcEndpoint::NamedPipe(ref pipe_name) = endpoint;
            let listener = platform_win::WinPipeListener::bind(pipe_name)?;
            Ok(Self {
                endpoint,
                inner: listener,
            })
        }
    }

    /// Returns the bound local IPC endpoint.
    #[must_use]
    pub fn endpoint(&self) -> &LocalIpcEndpoint {
        &self.endpoint
    }

    /// Accepts the next owner-authenticated local IPC client connection.
    pub async fn accept(&mut self) -> io::Result<LocalIpcStream> {
        #[cfg(unix)]
        {
            let (stream, _addr) = self.inner.accept().await?;
            platform_unix::verify_unix_peer_same_uid(&stream)?;
            Ok(LocalIpcStream { inner: stream })
        }
        #[cfg(windows)]
        {
            let server = self.inner.accept().await?;
            Ok(LocalIpcStream {
                inner: platform_win::WinPipeStream::Server(server),
            })
        }
    }

    /// Verifies that the underlying OS IPC object still enforces owner-only permissions.
    pub fn verify_owner_only_permissions(&self) -> io::Result<()> {
        #[cfg(unix)]
        {
            let LocalIpcEndpoint::UnixSocket(ref path) = self.endpoint;
            platform_unix::verify_unix_socket_mode_0600(path)
        }
        #[cfg(windows)]
        {
            self.inner.verify_owner_dacl()
        }
    }
}

#[cfg(unix)]
impl Drop for LocalIpcListener {
    fn drop(&mut self) {
        let LocalIpcEndpoint::UnixSocket(ref path) = self.endpoint;
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            use std::os::unix::fs::FileTypeExt;
            if !meta.file_type().is_symlink() && meta.file_type().is_socket() {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

/// Async bidirectional local IPC stream (owner-only UDS or Windows Named Pipe).
pub struct LocalIpcStream {
    #[cfg(unix)]
    inner: tokio::net::UnixStream,
    #[cfg(windows)]
    inner: platform_win::WinPipeStream,
}

impl LocalIpcStream {
    /// Connects to a running local IPC daemon endpoint.
    pub async fn connect(endpoint: &LocalIpcEndpoint) -> io::Result<Self> {
        #[cfg(unix)]
        {
            let LocalIpcEndpoint::UnixSocket(path) = endpoint;
            let meta = std::fs::symlink_metadata(path)?;
            use std::os::unix::fs::FileTypeExt;
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing symlink or non-socket IPC path",
                ));
            }
            let stream = tokio::net::UnixStream::connect(path).await?;
            platform_unix::verify_unix_peer_same_uid(&stream)?;
            Ok(Self { inner: stream })
        }
        #[cfg(windows)]
        {
            let LocalIpcEndpoint::NamedPipe(pipe_name) = endpoint;
            let client = platform_win::connect_named_pipe_with_retry(pipe_name).await?;
            Ok(Self {
                inner: platform_win::WinPipeStream::Client(client),
            })
        }
    }
}

impl AsyncRead for LocalIpcStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for LocalIpcStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Default Windows Named Pipe endpoint exposed by `diskrete-wfp-helper`.
pub const DEFAULT_WFP_HELPER_PIPE: &str = r"\\.\pipe\diskrete-wfp-helper";

/// Queries an optional running `diskrete-wfp-helper` Named Pipe for a bounded JSON status reply.
///
/// Returns `Ok(None)` on non-Windows hosts or when the helper pipe is absent, busy, or
/// inaccessible to the current user.
pub fn probe_wfp_helper_status_json(pipe_name: &str) -> io::Result<Option<String>> {
    #[cfg(windows)]
    {
        let ep = LocalIpcEndpoint::from_raw(pipe_name)?;
        let LocalIpcEndpoint::NamedPipe(clean) = ep;
        platform_win::probe_wfp_helper_status_json_impl(&clean)
    }
    #[cfg(not(windows))]
    {
        let _ = pipe_name;
        Ok(None)
    }
}

#[cfg(unix)]
mod platform_unix {
    use std::io;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt as _, PermissionsExt};
    use std::os::unix::io::AsRawFd;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_STAGING_SEQ: AtomicU64 = AtomicU64::new(0);
    static UMASK_GUARD_LOCK: Mutex<()> = Mutex::new(());

    struct StagingDirGuard(PathBuf);

    impl Drop for StagingDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct UmaskRestoreGuard {
        prev: libc::mode_t,
    }

    impl Drop for UmaskRestoreGuard {
        fn drop(&mut self) {
            // SAFETY: Restoring the process umask saved by `libc::umask(0o177)`.
            unsafe {
                let _ = libc::umask(self.prev);
            }
        }
    }

    fn bind_in_private_staging_dir(
        parent: &Path,
        path: &Path,
    ) -> io::Result<Option<std::os::unix::net::UnixListener>> {
        for _ in 0..16_u32 {
            let seq = NEXT_STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
            let staging_dir = parent.join(format!(".i{seq:x}"));
            let staged_sock = staging_dir.join("s");
            if staged_sock.as_os_str().as_bytes().len() >= 103 {
                return Ok(None);
            }
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(&staging_dir) {
                Ok(()) => {
                    let _guard = StagingDirGuard(staging_dir.clone());
                    let dir_meta = std::fs::symlink_metadata(&staging_dir)?;
                    // SAFETY: `geteuid()` takes no pointers and returns the calling process's EUID.
                    let our_uid = unsafe { libc::geteuid() };
                    if dir_meta.file_type().is_symlink()
                        || !dir_meta.is_dir()
                        || dir_meta.uid() != our_uid
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "IPC staging directory failed ownership/type verification",
                        ));
                    }
                    std::fs::set_permissions(&staging_dir, std::fs::Permissions::from_mode(0o700))?;
                    let listener = std::os::unix::net::UnixListener::bind(&staged_sock)?;
                    std::fs::set_permissions(&staged_sock, std::fs::Permissions::from_mode(0o600))?;
                    verify_unix_socket_mode_0600(&staged_sock)?;
                    std::fs::rename(&staged_sock, path)?;
                    return Ok(Some(listener));
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "exhausted IPC private staging directory attempts",
        ))
    }

    fn bind_with_restrictive_umask(path: &Path) -> io::Result<std::os::unix::net::UnixListener> {
        let _lock = UMASK_GUARD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: Setting process umask to `0o177` ensures `bind()` creates the socket with `0o600`
        // permissions atomically; `UmaskRestoreGuard` restores `prev` even on early return/unwind.
        let prev = unsafe { libc::umask(0o177) };
        let _restore = UmaskRestoreGuard { prev };
        let listener = std::os::unix::net::UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        Ok(listener)
    }

    pub(super) fn bind_0600_unix_listener(path: &Path) -> io::Result<tokio::net::UnixListener> {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        match std::fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "IPC parent directory cannot be a symlink or non-directory",
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let mut builder = std::fs::DirBuilder::new();
                builder.recursive(true).mode(0o700);
                builder.create(parent)?;
            }
            Err(err) => return Err(err),
        }

        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "refusing to replace non-socket or symlink at IPC path",
                ));
            }
            std::fs::remove_file(path)?;
        }

        let std_listener = match bind_in_private_staging_dir(parent, path)? {
            Some(listener) => listener,
            None => bind_with_restrictive_umask(path)?,
        };
        verify_unix_socket_mode_0600(path)?;
        std_listener.set_nonblocking(true)?;
        tokio::net::UnixListener::from_std(std_listener)
    }

    pub(super) fn verify_unix_socket_mode_0600(path: &Path) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt as _;
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "IPC path is not a regular Unix domain socket",
            ));
        }
        // SAFETY: `geteuid()` takes no pointers and returns the effective UID of the calling process.
        let our_uid = unsafe { libc::geteuid() };
        if meta.uid() != our_uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("IPC socket uid {} != current euid {our_uid}", meta.uid()),
            ));
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("IPC socket permissions {mode:#o} != 0600"),
            ));
        }
        Ok(())
    }

    pub(super) fn verify_unix_peer_same_uid(stream: &tokio::net::UnixStream) -> io::Result<u32> {
        let peer_uid = query_peer_uid(stream.as_raw_fd())?;
        // SAFETY: `geteuid()` takes no pointers and returns the effective UID of the calling process.
        let our_uid = unsafe { libc::geteuid() };
        if peer_uid != our_uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("IPC peer uid {peer_uid} != local uid {our_uid}"),
            ));
        }
        Ok(peer_uid)
    }

    #[cfg(target_os = "linux")]
    fn query_peer_uid(fd: std::os::unix::io::RawFd) -> io::Result<u32> {
        // SAFETY: `libc::ucred` is a plain C struct where zero-init is valid before `getsockopt`.
        let mut cred: libc::ucred = unsafe { core::mem::zeroed() };
        let mut len = u32::try_from(core::mem::size_of::<libc::ucred>()).unwrap_or(12);
        // SAFETY: `fd` is a live connected Unix socket and `cred` provides `len` writable bytes.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut cred).cast::<libc::c_void>(),
                &raw mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(cred.uid)
    }

    #[cfg(not(target_os = "linux"))]
    fn query_peer_uid(fd: std::os::unix::io::RawFd) -> io::Result<u32> {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        // SAFETY: `fd` is a live Unix socket and `uid`/`gid` are valid stack targets.
        let rc = unsafe { libc::getpeereid(fd, &raw mut uid, &raw mut gid) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(uid)
    }
}

#[cfg(windows)]
mod platform_win {
    use core::ffi::c_void;
    use std::ffi::OsStr;
    use std::io;
    use std::os::windows::ffi::OsStrExt as _;
    use std::os::windows::io::AsRawHandle;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::{Duration, Instant};

    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, PipeMode, ServerOptions,
    };
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND,
        ERROR_INSUFFICIENT_BUFFER, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_SUCCESS,
        HANDLE, INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, ACL_SIZE_INFORMATION, AclSizeInformation,
        AddAccessAllowedAce, CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
        GetAclInformation, GetLengthSid, GetTokenInformation, InitializeAcl,
        InitializeSecurityDescriptor, IsValidSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        PSID, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SetSecurityDescriptorDacl,
        SetSecurityDescriptorOwner, TOKEN_QUERY, TOKEN_USER, TokenUser,
        WinBuiltinAdministratorsSid, WinLocalSystemSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OVERLAPPED,
        FILE_GENERIC_READ, OPEN_EXISTING, ReadFile, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
        WriteFile,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Threading::{
        CreateEventW, GetCurrentProcess, INFINITE, OpenProcessToken, ResetEvent,
        WaitForSingleObject,
    };

    use super::{compute_owner_acl_bytes, validate_access_allowed_ace_bounds};

    struct OwnedWinHandle(HANDLE);

    impl Drop for OwnedWinHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is an owned Win32 kernel handle.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
                self.0 = core::ptr::null_mut();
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

    fn current_user_sid_buf() -> io::Result<Vec<u64>> {
        let mut token: HANDLE = core::ptr::null_mut();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `token` is stack storage.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let _token_guard = OwnedWinHandle(token);

        let mut needed: u32 = 0;
        // SAFETY: Querying required buffer length with null buffer and zero size.
        let _ = unsafe {
            GetTokenInformation(token, TokenUser, core::ptr::null_mut(), 0, &raw mut needed)
        };
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(i32::try_from(ERROR_INSUFFICIENT_BUFFER).unwrap_or(122))
            && needed == 0
        {
            return Err(err);
        }

        let needed_usize = usize::try_from(needed)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SID length overflow"))?;
        if needed_usize < core::mem::size_of::<TOKEN_USER>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TOKEN_USER buffer smaller than struct",
            ));
        }
        let mut buf = vec![0_u64; needed_usize.div_ceil(8).max(1)];
        let buf_bytes = u32::try_from(buf.len().saturating_mul(8))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SID buffer overflow"))?;
        // SAFETY: `buf` is 8-byte aligned writable storage of `buf_bytes` bytes.
        let ok2 = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr().cast::<c_void>(),
                buf_bytes,
                &raw mut needed,
            )
        };
        if ok2 == 0 {
            return Err(io::Error::last_os_error());
        }
        let actual_usize = usize::try_from(needed)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SID length overflow"))?;
        if actual_usize < core::mem::size_of::<TOKEN_USER>()
            || actual_usize > buf.len().saturating_mul(8)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "GetTokenInformation returned invalid TOKEN_USER length",
            ));
        }
        Ok(buf)
    }

    fn create_owner_only_pipe_instance(
        pipe_name: &str,
        first_instance: bool,
    ) -> io::Result<NamedPipeServer> {
        let user_buf = current_user_sid_buf()?;
        // SAFETY: `user_buf` holds an initialized `TOKEN_USER` populated by `GetTokenInformation`.
        let user_sid: PSID = unsafe { (*user_buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        // SAFETY: `user_sid` points inside live `user_buf`.
        if unsafe { IsValidSid(user_sid) } == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "process token user SID invalid",
            ));
        }
        // SAFETY: `user_sid` was validated by `IsValidSid`.
        let sid_len = usize::try_from(unsafe { GetLengthSid(user_sid) })
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SID length invalid"))?;
        let acl_bytes = compute_owner_acl_bytes(
            core::mem::size_of::<ACL>(),
            core::mem::size_of::<ACCESS_ALLOWED_ACE>(),
            core::mem::size_of::<u32>(),
            sid_len,
        )
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ACL size overflow"))?;
        let mut acl_buf = vec![0_u64; acl_bytes.div_ceil(8).max(1)];
        let acl_ptr = acl_buf.as_mut_ptr().cast::<ACL>();
        let acl_bytes_u32 = u32::try_from(acl_buf.len().saturating_mul(8))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ACL u32 overflow"))?;

        // SAFETY: `acl_ptr` points to 8-byte aligned writable buffer of `acl_bytes_u32` bytes.
        if unsafe { InitializeAcl(acl_ptr, acl_bytes_u32, ACL_REVISION) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `acl_ptr` is initialized and `user_sid` is a valid SID in `user_buf`.
        if unsafe { AddAccessAllowedAce(acl_ptr, ACL_REVISION, FILE_ALL_ACCESS, user_sid) } == 0 {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: `SECURITY_DESCRIPTOR` is a C struct initialized via `InitializeSecurityDescriptor` below.
        let mut sd: SECURITY_DESCRIPTOR = unsafe { core::mem::zeroed() };
        let sd_ptr: PSECURITY_DESCRIPTOR = (&raw mut sd).cast::<c_void>();
        // SAFETY: `sd_ptr` points to live stack `SECURITY_DESCRIPTOR`. `1` = `SECURITY_DESCRIPTOR_REVISION`.
        if unsafe { InitializeSecurityDescriptor(sd_ptr, 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `sd_ptr` and `user_sid` remain live for the `CreateNamedPipeW` call below.
        if unsafe { SetSecurityDescriptorOwner(sd_ptr, user_sid, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `sd_ptr` and `acl_ptr` remain live for the `CreateNamedPipeW` call below.
        if unsafe { SetSecurityDescriptorDacl(sd_ptr, 1, acl_ptr, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }

        let mut sa = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(core::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(24),
            lpSecurityDescriptor: sd_ptr,
            bInheritHandle: 0,
        };

        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first_instance)
            .reject_remote_clients(true)
            .access_inbound(true)
            .access_outbound(true)
            .pipe_mode(PipeMode::Byte);

        // SAFETY: `sa` and its referenced `sd`, `acl_buf`, and `user_buf` are valid and live
        // across synchronous `CreateNamedPipeW` inside `create_with_security_attributes_raw`.
        unsafe { opts.create_with_security_attributes_raw(pipe_name, (&raw mut sa).cast()) }
    }

    fn verify_handle_owner_sid(
        handle: HANDLE,
        extra_info: u32,
        expected_sid: PSID,
    ) -> io::Result<Option<(*mut ACL, LocalAllocGuard)>> {
        let mut owner_sid: PSID = core::ptr::null_mut();
        let mut dacl: *mut ACL = core::ptr::null_mut();
        let mut sd_out: PSECURITY_DESCRIPTOR = core::ptr::null_mut();
        // SAFETY: `handle` is a live kernel pipe handle; out pointers are stack targets.
        let rc = unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION | extra_info,
                &raw mut owner_sid,
                core::ptr::null_mut(),
                if (extra_info & DACL_SECURITY_INFORMATION) != 0 {
                    &raw mut dacl
                } else {
                    core::ptr::null_mut()
                },
                core::ptr::null_mut(),
                &raw mut sd_out,
            )
        };
        let sd_guard = LocalAllocGuard(sd_out);
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(i32::try_from(rc).unwrap_or(5)));
        }
        if owner_sid.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Named Pipe missing owner SID",
            ));
        }
        // SAFETY: `owner_sid` was returned by `GetSecurityInfo` inside `sd_out`.
        if unsafe { IsValidSid(owner_sid) } == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Named Pipe owner SID invalid",
            ));
        }
        // SAFETY: `expected_sid` points inside caller's `user_buf`.
        if unsafe { IsValidSid(expected_sid) } == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "process token user SID invalid",
            ));
        }
        // SAFETY: Both `owner_sid` and `expected_sid` were validated via `IsValidSid`.
        if unsafe { EqualSid(owner_sid, expected_sid) } == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Named Pipe owner SID mismatch",
            ));
        }
        if (extra_info & DACL_SECURITY_INFORMATION) != 0 {
            if dacl.is_null() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Named Pipe missing DACL",
                ));
            }
            return Ok(Some((dacl, sd_guard)));
        }
        Ok(None)
    }

    pub(super) fn verify_pipe_owner_dacl(pipe: &NamedPipeServer) -> io::Result<()> {
        let user_buf = current_user_sid_buf()?;
        // SAFETY: `user_buf` holds a valid `TOKEN_USER`.
        let expected_sid: PSID = unsafe { (*user_buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };

        let Some((dacl, _sd_guard)) = verify_handle_owner_sid(
            pipe.as_raw_handle(),
            DACL_SECURITY_INFORMATION,
            expected_sid,
        )?
        else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Named Pipe missing DACL",
            ));
        };

        // SAFETY: `ACL_SIZE_INFORMATION` is a plain C struct populated by `GetAclInformation`.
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
                    "Named Pipe DACL must have exactly 1 owner ACE, found {}",
                    acl_info.AceCount
                ),
            ));
        }

        let mut ace_ptr: *mut c_void = core::ptr::null_mut();
        // SAFETY: `AceCount == 1`, index `0` is valid in `dacl`.
        if unsafe { GetAce(dacl, 0, &raw mut ace_ptr) } == 0 || ace_ptr.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `GetAce` succeeded, so `ace_ptr` points to a live `ACE_HEADER` inside `dacl`.
        let ace_header = unsafe { *ace_ptr.cast::<windows_sys::Win32::Security::ACE_HEADER>() };
        let min_ace_size = core::mem::size_of::<ACCESS_ALLOWED_ACE>();
        validate_access_allowed_ace_bounds(
            ace_header.AceType,
            ace_header.AceSize,
            min_ace_size,
            core::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart),
            0,
        )?;
        // SAFETY: `AceType == ACCESS_ALLOWED_ACE_TYPE` and `AceSize >= size_of::<ACCESS_ALLOWED_ACE>()`.
        let ace: &ACCESS_ALLOWED_ACE = unsafe { &*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>()) };
        let ace_sid_ptr: PSID = (&raw const ace.SidStart).cast::<c_void>().cast_mut();
        // SAFETY: `ace_sid_ptr` points to `SidStart` inside `ace` (backed by `_sd_guard`).
        if unsafe { IsValidSid(ace_sid_ptr) } == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Named Pipe ACE contains invalid SID",
            ));
        }
        // SAFETY: `ace_sid_ptr` passed `IsValidSid`.
        let sid_len = usize::try_from(unsafe { GetLengthSid(ace_sid_ptr) }).unwrap_or(usize::MAX);
        validate_access_allowed_ace_bounds(
            ace_header.AceType,
            ace_header.AceSize,
            min_ace_size,
            core::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart),
            sid_len,
        )?;
        // SAFETY: `ace_sid_ptr` and `expected_sid` both passed `IsValidSid` and fit inside `AceSize`.
        if unsafe { EqualSid(ace_sid_ptr, expected_sid) } == 0 {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(ERROR_ACCESS_DENIED).unwrap_or(5),
            ));
        }
        Ok(())
    }

    fn create_well_known_sid_buf(kind: i32) -> io::Result<Vec<u64>> {
        let mut size: u32 = 128;
        let mut buf = vec![0_u64; 16];
        // SAFETY: `buf` is 8-byte aligned storage of 128 bytes (`SECURITY_MAX_SID_SIZE` = 68).
        if unsafe {
            CreateWellKnownSid(
                kind,
                core::ptr::null_mut(),
                buf.as_mut_ptr().cast::<c_void>(),
                &raw mut size,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(buf)
    }

    fn verify_wfp_pipe_owner_sid(handle: HANDLE) -> io::Result<()> {
        let mut owner_sid: PSID = core::ptr::null_mut();
        let mut sd_out: PSECURITY_DESCRIPTOR = core::ptr::null_mut();
        // SAFETY: `handle` is an open pipe handle and output pointers are valid stack locals.
        let rc = unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &raw mut owner_sid,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &raw mut sd_out,
            )
        };
        let _sd_guard = LocalAllocGuard(sd_out);
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(i32::try_from(rc).unwrap_or(5)));
        }
        if owner_sid.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "WFP helper Named Pipe missing owner SID",
            ));
        }
        // SAFETY: `owner_sid` points inside `sd_out` allocated by `GetSecurityInfo`.
        if unsafe { IsValidSid(owner_sid) } == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "WFP helper Named Pipe owner SID invalid",
            ));
        }
        let system_buf = create_well_known_sid_buf(WinLocalSystemSid)?;
        let admins_buf = create_well_known_sid_buf(WinBuiltinAdministratorsSid)?;
        let system_sid: PSID = system_buf.as_ptr().cast_mut().cast::<c_void>();
        let admins_sid: PSID = admins_buf.as_ptr().cast_mut().cast::<c_void>();
        // SAFETY: `owner_sid`, `system_sid`, and `admins_sid` are valid SIDs for `EqualSid`.
        let privileged =
            unsafe { EqualSid(owner_sid, system_sid) != 0 || EqualSid(owner_sid, admins_sid) != 0 };
        if !privileged {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "WFP helper Named Pipe is not owned by LocalSystem or Administrators",
            ));
        }
        Ok(())
    }

    const WFP_PROBE_TIMEOUT_MS: u32 = 250;
    const WFP_PROBE_MAX_BYTES: usize = 16 * 1024;
    const WFP_PROBE_CHUNK_BYTES: usize = 4096;

    fn remaining_probe_timeout_ms(started: Instant, timeout_ms: u32) -> u32 {
        let budget = Duration::from_millis(u64::from(timeout_ms));
        let rem = budget.saturating_sub(started.elapsed());
        u32::try_from(rem.as_millis()).unwrap_or(u32::MAX)
    }

    fn wait_overlapped_timeout(
        pipe: HANDLE,
        ov: &mut OVERLAPPED,
        timeout_ms: u32,
    ) -> io::Result<u32> {
        let mut transferred: u32 = 0;
        // SAFETY: `ov.hEvent` is a valid manual-reset event created by `CreateEventW`.
        let wait_rc = unsafe { WaitForSingleObject(ov.hEvent, timeout_ms) };
        if wait_rc == WAIT_OBJECT_0 {
            // SAFETY: `pipe` and `ov` remain valid until `GetOverlappedResult` completes.
            if unsafe { GetOverlappedResult(pipe, ov, &raw mut transferred, 0) } == 0 {
                return Err(io::Error::last_os_error());
            }
            return Ok(transferred);
        }
        // SAFETY: Cancel pending overlapped I/O and await completion BEFORE returning so the
        // kernel never accesses stack buffers after this function returns or handle closes.
        unsafe {
            let _ = CancelIoEx(pipe, ov);
            let _ = WaitForSingleObject(ov.hEvent, INFINITE);
            let _ = GetOverlappedResult(pipe, ov, &raw mut transferred, 0);
        }
        if wait_rc == WAIT_TIMEOUT {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "WFP helper Named Pipe probe timed out",
            ));
        }
        Err(io::Error::last_os_error())
    }

    fn write_pipe_overlapped_timeout(
        pipe: HANDLE,
        event: HANDLE,
        data: &[u8],
        started: Instant,
        timeout_ms: u32,
    ) -> io::Result<()> {
        let mut offset = 0_usize;
        while offset < data.len() {
            let Some(chunk) = data.get(offset..) else {
                break;
            };
            let rem_ms = remaining_probe_timeout_ms(started, timeout_ms);
            if rem_ms == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "WFP helper Named Pipe probe write timed out",
                ));
            }
            // SAFETY: `event` is a valid manual-reset Win32 event.
            if unsafe { ResetEvent(event) } == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `OVERLAPPED` is a plain C struct zero-initialized before setting `hEvent`.
            let mut ov: OVERLAPPED = unsafe { core::mem::zeroed() };
            ov.hEvent = event;
            let mut written: u32 = 0;
            let len_u32 = u32::try_from(chunk.len()).unwrap_or(0);
            // SAFETY: `pipe` is overlapped and `chunk` / `ov` remain live across `wait_overlapped_timeout`.
            let ok =
                unsafe { WriteFile(pipe, chunk.as_ptr(), len_u32, &raw mut written, &raw mut ov) };
            let n = if ok != 0 {
                usize::try_from(written).unwrap_or(0)
            } else {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(i32::try_from(ERROR_IO_PENDING).unwrap_or(997)) {
                    usize::try_from(wait_overlapped_timeout(pipe, &mut ov, rem_ms)?).unwrap_or(0)
                } else {
                    return Err(err);
                }
            };
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "WFP helper Named Pipe wrote zero bytes",
                ));
            }
            offset = offset.saturating_add(n);
        }
        Ok(())
    }

    fn read_pipe_overlapped_line_timeout(
        pipe: HANDLE,
        event: HANDLE,
        started: Instant,
        timeout_ms: u32,
    ) -> io::Result<String> {
        let broken_pipe = i32::try_from(ERROR_BROKEN_PIPE).unwrap_or(109);
        let no_data = i32::try_from(ERROR_NO_DATA).unwrap_or(232);
        let mut line_buf = Vec::with_capacity(512);
        let mut chunk = [0_u8; WFP_PROBE_CHUNK_BYTES];
        loop {
            let rem_ms = remaining_probe_timeout_ms(started, timeout_ms);
            if rem_ms == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "WFP helper Named Pipe probe read timed out",
                ));
            }
            // SAFETY: `event` is a valid manual-reset Win32 event.
            if unsafe { ResetEvent(event) } == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `OVERLAPPED` is a plain C struct zero-initialized before setting `hEvent`.
            let mut ov: OVERLAPPED = unsafe { core::mem::zeroed() };
            ov.hEvent = event;
            let mut read_n: u32 = 0;
            let cap = u32::try_from(chunk.len()).unwrap_or(4096);
            // SAFETY: `pipe` is overlapped and `chunk` / `ov` remain live across `wait_overlapped_timeout`.
            let ok =
                unsafe { ReadFile(pipe, chunk.as_mut_ptr(), cap, &raw mut read_n, &raw mut ov) };
            let n = if ok != 0 {
                usize::try_from(read_n).unwrap_or(0)
            } else {
                let err = io::Error::last_os_error();
                let raw = err.raw_os_error();
                if raw == Some(i32::try_from(ERROR_IO_PENDING).unwrap_or(997)) {
                    match wait_overlapped_timeout(pipe, &mut ov, rem_ms) {
                        Ok(cnt) => usize::try_from(cnt).unwrap_or(0),
                        Err(e)
                            if e.raw_os_error() == Some(broken_pipe)
                                || e.raw_os_error() == Some(no_data) =>
                        {
                            break;
                        }
                        Err(e) => return Err(e),
                    }
                } else if raw == Some(broken_pipe) || raw == Some(no_data) {
                    break;
                } else {
                    return Err(err);
                }
            };
            if n == 0 {
                break;
            }
            let slice = chunk.get(..n).unwrap_or(&[]);
            if let Some(nl_pos) = slice.iter().position(|&b| b == b'\n') {
                let before_nl = slice.get(..nl_pos).unwrap_or(&[]);
                let take = WFP_PROBE_MAX_BYTES.saturating_sub(line_buf.len());
                line_buf
                    .extend_from_slice(before_nl.get(..take.min(before_nl.len())).unwrap_or(&[]));
                break;
            }
            let take = WFP_PROBE_MAX_BYTES.saturating_sub(line_buf.len());
            if take == 0 {
                break;
            }
            line_buf.extend_from_slice(slice.get(..take.min(slice.len())).unwrap_or(&[]));
            if line_buf.len() >= WFP_PROBE_MAX_BYTES {
                break;
            }
        }
        String::from_utf8(line_buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    pub(super) fn probe_wfp_helper_status_json_inner(
        pipe_name: &str,
        verify_privileged_owner: bool,
        timeout_ms: u32,
    ) -> io::Result<Option<String>> {
        let mut wide: Vec<u16> = OsStr::new(pipe_name).encode_wide().collect();
        if wide.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Named Pipe path contains interior NUL",
            ));
        }
        wide.push(0);

        const WIN_FILE_WRITE_DATA: u32 = 0x0000_0002;
        const WIN_SECURITY_ANONYMOUS: u32 = 0x0000_0000;
        const WIN_SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
        // SAFETY: `wide` is NUL-terminated UTF-16 naming a validated local Windows Named Pipe.
        // Request only `FILE_GENERIC_READ | FILE_WRITE_DATA` (omitting `FILE_CREATE_PIPE_INSTANCE`),
        // `FILE_FLAG_OVERLAPPED` for bounded timeout cancellation, and
        // `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS` to block server impersonation.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_GENERIC_READ | WIN_FILE_WRITE_DATA,
                0,
                core::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL
                    | FILE_FLAG_OVERLAPPED
                    | WIN_SECURITY_SQOS_PRESENT
                    | WIN_SECURITY_ANONYMOUS,
                core::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            let err = io::Error::last_os_error();
            let raw = err.raw_os_error();
            if raw == Some(i32::try_from(ERROR_FILE_NOT_FOUND).unwrap_or(2))
                || raw == Some(i32::try_from(ERROR_PIPE_BUSY).unwrap_or(231))
                || raw == Some(i32::try_from(ERROR_ACCESS_DENIED).unwrap_or(5))
            {
                return Ok(None);
            }
            return Err(err);
        }

        let owned = OwnedWinHandle(handle);
        if verify_privileged_owner {
            verify_wfp_pipe_owner_sid(owned.0)?;
        }

        // SAFETY: Creates a private manual-reset Win32 event closed by `OwnedWinHandle`.
        let ev_raw = unsafe { CreateEventW(core::ptr::null(), 1, 0, core::ptr::null()) };
        if ev_raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let event = OwnedWinHandle(ev_raw);
        let started = Instant::now();

        write_pipe_overlapped_timeout(
            owned.0,
            event.0,
            b"{\"cmd\":\"status\"}\n",
            started,
            timeout_ms,
        )?;
        let line = read_pipe_overlapped_line_timeout(owned.0, event.0, started, timeout_ms)?;
        let trimmed = line.trim_end_matches(['\r', '\n']).to_owned();
        if trimmed.is_empty() {
            Ok(None)
        } else {
            Ok(Some(trimmed))
        }
    }

    pub(super) fn probe_wfp_helper_status_json_impl(pipe_name: &str) -> io::Result<Option<String>> {
        probe_wfp_helper_status_json_inner(pipe_name, true, WFP_PROBE_TIMEOUT_MS)
    }

    pub(super) fn verify_pipe_client_owner(client: &NamedPipeClient) -> io::Result<()> {
        let user_buf = current_user_sid_buf()?;
        // SAFETY: `user_buf` holds a valid `TOKEN_USER`.
        let expected_sid: PSID = unsafe { (*user_buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        let _ = verify_handle_owner_sid(client.as_raw_handle(), 0, expected_sid)?;
        Ok(())
    }

    pub(super) struct WinPipeListener {
        pipe_name: String,
        next_server: Option<NamedPipeServer>,
    }

    impl WinPipeListener {
        pub(super) fn bind(pipe_name: &str) -> io::Result<Self> {
            let server = create_owner_only_pipe_instance(pipe_name, true)?;
            verify_pipe_owner_dacl(&server)?;
            Ok(Self {
                pipe_name: pipe_name.to_owned(),
                next_server: Some(server),
            })
        }

        pub(super) async fn accept(&mut self) -> io::Result<NamedPipeServer> {
            let server = match self.next_server.take() {
                Some(existing) => existing,
                None => create_owner_only_pipe_instance(&self.pipe_name, false)?,
            };
            server.connect().await?;
            if let Ok(replacement) = create_owner_only_pipe_instance(&self.pipe_name, false) {
                self.next_server = Some(replacement);
            }
            Ok(server)
        }

        pub(super) fn verify_owner_dacl(&self) -> io::Result<()> {
            if let Some(server) = &self.next_server {
                verify_pipe_owner_dacl(server)?;
            }
            Ok(())
        }
    }

    pub(super) async fn connect_named_pipe_with_retry(
        pipe_name: &str,
    ) -> io::Result<NamedPipeClient> {
        let mut attempts = 0_u32;
        let mut opts = ClientOptions::new();
        opts.security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION);
        loop {
            match opts.open(pipe_name) {
                Ok(client) => {
                    verify_pipe_client_owner(&client)?;
                    return Ok(client);
                }
                Err(err)
                    if err.raw_os_error()
                        == Some(i32::try_from(ERROR_PIPE_BUSY).unwrap_or(231))
                        && attempts < 200 =>
                {
                    attempts = attempts.saturating_add(1);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(err) => return Err(err),
            }
        }
    }

    pub(super) enum WinPipeStream {
        Server(NamedPipeServer),
        Client(NamedPipeClient),
    }

    impl AsyncRead for WinPipeStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match &mut *self {
                Self::Server(s) => Pin::new(s).poll_read(cx, buf),
                Self::Client(c) => Pin::new(c).poll_read(cx, buf),
            }
        }
    }

    impl AsyncWrite for WinPipeStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            match &mut *self {
                Self::Server(s) => Pin::new(s).poll_write(cx, buf),
                Self::Client(c) => Pin::new(c).poll_write(cx, buf),
            }
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match &mut *self {
                Self::Server(s) => Pin::new(s).poll_flush(cx),
                Self::Client(c) => Pin::new(c).poll_flush(cx),
            }
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match &mut *self {
                Self::Server(s) => Pin::new(s).poll_shutdown(cx),
                Self::Client(c) => Pin::new(c).poll_shutdown(cx),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn miri_ipc_endpoint_and_acl_layout() {
        let len = compute_owner_acl_bytes(8, 12, 4, 28);
        assert_eq!(len, Some(64));
        assert_eq!(compute_owner_acl_bytes(8, 12, 4, usize::MAX), None);

        // SECURITY: Validate ACE header type and size bounds before reading the trailing SID.
        assert!(validate_access_allowed_ace_bounds(0, 20, 12, 8, 12).is_ok());
        // Reject non-ACCESS_ALLOWED_ACE_TYPE (e.g. ACCESS_DENIED_ACE_TYPE = 1).
        assert!(validate_access_allowed_ace_bounds(1, 20, 12, 8, 12).is_err());
        // Reject truncated AceSize (< size_of::<ACCESS_ALLOWED_ACE>()).
        assert!(validate_access_allowed_ace_bounds(0, 8, 12, 8, 0).is_err());
        // Reject SID overflowing AceSize.
        assert!(validate_access_allowed_ace_bounds(0, 16, 12, 8, 12).is_err());

        let ep = LocalIpcEndpoint::from_data_dir(Path::new("/tmp/bt-test"));
        assert!(!ep.as_display_string().is_empty());

        #[cfg(windows)]
        {
            assert!(LocalIpcEndpoint::from_raw(r"\\.\pipe\ok-pipe").is_ok());
            assert!(LocalIpcEndpoint::from_raw(r"C:\bad\pipe").is_err());
            assert!(LocalIpcEndpoint::from_raw(r"\\.\pipe\bad/slash").is_err());
            assert!(LocalIpcEndpoint::from_raw("").is_err());
        }
        #[cfg(unix)]
        {
            assert!(LocalIpcEndpoint::from_raw("/tmp/bt-ok.sock").is_ok());
            assert!(LocalIpcEndpoint::from_raw("").is_err());
            assert!(LocalIpcEndpoint::from_raw("/tmp/bad\0sock").is_err());
        }
    }

    #[cfg(not(miri))]
    #[test]
    fn os_local_ipc_owner_only_roundtrip() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap_or_else(|e| panic!("tokio runtime build failed: {e}"));

        rt.block_on(async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let uniq = format!(
                "btipc-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            );
            let dir = std::env::temp_dir().join(&uniq);
            let ep = LocalIpcEndpoint::from_data_dir(&dir);

            let mut listener = LocalIpcListener::bind(ep.clone())
                .unwrap_or_else(|e| panic!("LocalIpcListener::bind failed for {ep}: {e}"));
            assert!(
                listener.verify_owner_only_permissions().is_ok(),
                "listener must enforce owner-only IPC permissions"
            );

            let ep_cl = ep.clone();
            let cli_fut = tokio::spawn(async move {
                let mut client = LocalIpcStream::connect(&ep_cl)
                    .await
                    .unwrap_or_else(|e| panic!("LocalIpcStream::connect failed: {e}"));
                let msg = b"ping-owner-ipc";
                assert!(client.write_all(msg).await.is_ok());
                assert!(client.flush().await.is_ok());
                let mut reply = [0_u8; 14];
                assert!(client.read_exact(&mut reply).await.is_ok());
                assert_eq!(&reply, b"pong-owner-ipc");
            });

            let mut server_stream = listener
                .accept()
                .await
                .unwrap_or_else(|e| panic!("LocalIpcListener::accept failed: {e}"));
            let mut buf = [0_u8; 14];
            assert!(server_stream.read_exact(&mut buf).await.is_ok());
            assert_eq!(&buf, b"ping-owner-ipc");
            assert!(server_stream.write_all(b"pong-owner-ipc").await.is_ok());
            assert!(server_stream.flush().await.is_ok());

            assert!(cli_fut.await.is_ok());

            // Verify second sequential accept works cleanly (including lazy recovery).
            let ep_cl2 = ep.clone();
            let cli_fut2 = tokio::spawn(async move {
                let mut client = LocalIpcStream::connect(&ep_cl2)
                    .await
                    .unwrap_or_else(|e| panic!("second LocalIpcStream::connect failed: {e}"));
                assert!(client.write_all(b"hi").await.is_ok());
                assert!(client.flush().await.is_ok());
            });
            let mut server_stream2 = listener
                .accept()
                .await
                .unwrap_or_else(|e| panic!("second LocalIpcListener::accept failed: {e}"));
            let mut buf2 = [0_u8; 2];
            assert!(server_stream2.read_exact(&mut buf2).await.is_ok());
            assert_eq!(&buf2, b"hi");
            assert!(cli_fut2.await.is_ok());

            drop(listener);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[cfg(all(not(miri), windows))]
    #[test]
    fn overlapped_wfp_probe_times_out_against_hung_pipe_without_blocking() {
        use std::time::{Duration, Instant};

        let missing = probe_wfp_helper_status_json(r"\\.\pipe\diskrete-nonexistent-wfp-probe-test")
            .unwrap_or_else(|e| panic!("nonexistent pipe probe failed: {e}"));
        assert_eq!(missing, None);

        let uniq = format!(
            r"\\.\pipe\diskrete-wfp-probe-hang-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let pipe_for_srv = uniq.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (stop_tx, stop_rx) = std::sync::mpsc::channel();

        let srv = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap_or_else(|e| panic!("tokio runtime build failed: {e}"));
            rt.block_on(async move {
                let server =
                    platform_win::WinPipeListener::bind(&pipe_for_srv).unwrap_or_else(|e| {
                        panic!("WinPipeListener::bind failed: {e}");
                    });
                let _ = ready_tx.send(());
                let mut listener = server;
                let _conn = listener.accept().await;
                // Keep `_conn` alive without writing any reply until test finishes.
                let _ = stop_rx.recv_timeout(Duration::from_secs(5));
            });
        });

        let _ = ready_rx.recv();
        let started = Instant::now();
        let res = platform_win::probe_wfp_helper_status_json_inner(&uniq, false, 100);
        let elapsed = started.elapsed();
        let _ = stop_tx.send(());
        let _ = srv.join();

        assert!(
            matches!(&res, Err(e) if e.kind() == io::ErrorKind::TimedOut),
            "expected TimedOut from hung WFP pipe server, got {res:?}"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "overlapped probe took too long to cancel and return: {elapsed:?}"
        );
    }

    #[cfg(all(not(miri), unix))]
    #[test]
    fn unix_ipc_bind_in_permissive_parent_publishes_0600_socket_without_leftover_staging_dir() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap_or_else(|e| panic!("tokio runtime build failed: {e}"));

        rt.block_on(async {
            let uniq = format!(
                "btipc-l22-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            );
            let parent = std::env::temp_dir().join(&uniq);
            std::fs::create_dir_all(&parent).unwrap_or_else(|e| panic!("mkdir parent: {e}"));
            // Simulate a pre-existing permissive parent (like `/tmp`) where a direct
            // `bind()` + `chmod(0600)` sequence would expose a world/group-accessible window.
            std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755))
                .unwrap_or_else(|e| panic!("chmod parent: {e}"));

            let sock_path = parent.join("daemon.sock");
            let ep = LocalIpcEndpoint::UnixSocket(sock_path.clone());
            let mut listener = LocalIpcListener::bind(ep.clone())
                .unwrap_or_else(|e| panic!("LocalIpcListener::bind failed: {e}"));
            listener
                .verify_owner_only_permissions()
                .unwrap_or_else(|e| panic!("verify_owner_only_permissions failed: {e}"));

            let meta = std::fs::symlink_metadata(&sock_path)
                .unwrap_or_else(|e| panic!("symlink_metadata sock: {e}"));
            assert_eq!(meta.mode() & 0o777, 0o600);

            // Staging directory must have been cleaned up immediately after rename.
            let extra_entries: Vec<_> = std::fs::read_dir(&parent)
                .unwrap_or_else(|e| panic!("read_dir parent: {e}"))
                .filter_map(Result::ok)
                .map(|e| e.file_name())
                .collect();
            assert_eq!(extra_entries, vec![std::ffi::OsString::from("daemon.sock")]);

            // Confirm the renamed bound socket accepts connections normally.
            let cli_ep = ep.clone();
            let cli = tokio::spawn(async move {
                let mut stream = LocalIpcStream::connect(&cli_ep)
                    .await
                    .unwrap_or_else(|e| panic!("connect failed: {e}"));
                stream
                    .write_all(b"l22")
                    .await
                    .unwrap_or_else(|e| panic!("write failed: {e}"));
                stream
                    .flush()
                    .await
                    .unwrap_or_else(|e| panic!("flush failed: {e}"));
            });
            let mut srv = listener
                .accept()
                .await
                .unwrap_or_else(|e| panic!("accept failed: {e}"));
            let mut buf = [0_u8; 3];
            srv.read_exact(&mut buf)
                .await
                .unwrap_or_else(|e| panic!("read_exact failed: {e}"));
            assert_eq!(&buf, b"l22");
            assert!(cli.await.is_ok());

            drop(listener);
            assert!(!sock_path.exists());

            // Non-socket at IPC path must be refused without overwriting.
            let regular = parent.join("not-a-sock");
            std::fs::write(&regular, b"keep").unwrap_or_else(|e| panic!("write regular: {e}"));
            let err = LocalIpcListener::bind(LocalIpcEndpoint::UnixSocket(regular.clone()))
                .err()
                .unwrap_or_else(|| panic!("must refuse replacing non-socket file"));
            assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
            assert_eq!(
                std::fs::read(&regular).ok().as_deref(),
                Some(b"keep".as_slice())
            );

            let _ = std::fs::remove_dir_all(&parent);
        });
    }
}
