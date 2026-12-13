//! Bounded JSON control IPC over owner/Administrators/LocalSystem DACL-protected
//! Windows Named Pipes (`diskrete-wfp-helper::ipc`).

use std::io;

use serde::{Deserialize, Serialize};

use crate::canary::CanaryResult;
use crate::wfp::WfpStatus;

/// Default local Named Pipe endpoint used by the elevated WFP helper.
pub const DEFAULT_WFP_PIPE_NAME: &str = r"\\.\pipe\diskrete-wfp-helper";

/// Hard upper bound on a single IPC JSON request/response frame (`16 KiB`).
pub const MAX_IPC_MESSAGE_BYTES: usize = 16 * 1024;

/// Bounded JSON command accepted by the elevated WFP helper IPC server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum HelperRequest {
    Status,
    SetVpnLuid { luid: u64 },
    ClearPermit,
    RunNegativeCanary,
    UninstallPersistentBlock,
}

impl HelperRequest {
    /// Parses and validates a single JSON IPC request line (`<= MAX_IPC_MESSAGE_BYTES`).
    pub fn parse_bounded_line(raw: &[u8]) -> io::Result<Self> {
        if raw.is_empty() || raw.len() > MAX_IPC_MESSAGE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IPC request size out of bounds",
            ));
        }
        let req: Self = serde_json::from_slice(raw).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("invalid JSON: {e}"))
        })?;
        if let Self::SetVpnLuid { luid } = req
            && luid == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SetVpnLuid luid must be non-zero",
            ));
        }
        Ok(req)
    }
}

/// Structured JSON IPC response returned by the helper.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<WfpStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canary: Option<CanaryResult>,
}

impl HelperResponse {
    #[must_use]
    pub fn ok_status(status: WfpStatus) -> Self {
        Self {
            ok: true,
            error: None,
            status: Some(status),
            canary: None,
        }
    }

    #[must_use]
    pub fn ok_canary(canary: CanaryResult) -> Self {
        Self {
            ok: true,
            error: None,
            status: None,
            canary: Some(canary),
        }
    }

    #[must_use]
    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(msg.into()),
            status: None,
            canary: None,
        }
    }
}

/// Validates a Windows Named Pipe path (`\\.\pipe\<single-segment>`).
pub fn validate_pipe_name(raw: &str) -> io::Result<&str> {
    let trimmed = raw.trim();
    const PREFIX: &str = r"\\.\pipe\";
    let Some(name) = trimmed.strip_prefix(PREFIX) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            r"Named Pipe path must start with \\.\pipe\",
        ));
    };
    if name.is_empty()
        || name.bytes().any(|b| b == 0)
        || name.contains(['\\', '/'])
        || name.contains("..")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Windows Named Pipe name",
        ));
    }
    Ok(trimmed)
}

#[cfg(windows)]
mod platform {
    use core::ffi::c_void;
    use std::ffi::OsStr;
    use std::io::{self, BufRead as _, BufReader, Read as _, Write as _};
    use std::os::windows::ffi::OsStrExt as _;
    use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_IO_PENDING, ERROR_PIPE_BUSY,
        ERROR_PIPE_CONNECTED, ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
        WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAce, CreateWellKnownSid, EqualSid,
        GetLengthSid, GetTokenInformation, InitializeAcl, InitializeSecurityDescriptor, IsValidSid,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
        SECURITY_DESCRIPTOR, SetSecurityDescriptorDacl, SetSecurityDescriptorOwner,
        TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
        WinAuthenticatedUserSid, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_FIRST_PIPE_INSTANCE,
        FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile,
        WriteFile,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, GetCurrentProcess, INFINITE, OpenProcess, OpenProcessToken,
        PROCESS_QUERY_LIMITED_INFORMATION, ResetEvent, WaitForSingleObject,
    };

    use super::{HelperRequest, HelperResponse, MAX_IPC_MESSAGE_BYTES, validate_pipe_name};

    /// Per-client wall-clock deadline (`2 s`) on Named Pipe I/O so stalled clients cannot
    /// starve `ClearPermit` or other control commands.
    const PIPE_IO_TIMEOUT_MS: u32 = 2_000;
    const WIN_FILE_WRITE_DATA: u32 = 0x0000_0002;
    const WIN_SECURITY_ANONYMOUS: u32 = 0x0000_0000;
    const WIN_SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum PipeSecurityPolicy {
        /// Production elevated helper mode: pipe owner MUST be `LocalSystem` or `Administrators`
        /// (never interactive `TokenUser`), unprivileged authenticated users get read/write access
        /// without `FILE_CREATE_PIPE_INSTANCE` for read-only `Status`, and every mutating command
        /// requires an elevated Administrator or `LocalSystem` client token.
        PrivilegedHelper,
        /// Test-only fallback for unelevated `cargo test` runs on developer machines.
        SameUserTestOnly,
    }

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
                // SAFETY: `self.0` was allocated by `GetSecurityInfo` and freed with `LocalFree`.
                unsafe {
                    let _ = LocalFree(self.0);
                }
                self.0 = core::ptr::null_mut();
            }
        }
    }

    fn to_wide_nul(s: &str) -> io::Result<Vec<u16>> {
        let mut w: Vec<u16> = OsStr::new(s).encode_wide().collect();
        if w.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pipe name contains NUL",
            ));
        }
        w.push(0);
        Ok(w)
    }

    fn token_user_sid_buf(token: HANDLE) -> io::Result<Vec<u64>> {
        let mut needed: u32 = 0;
        // SAFETY: Query buffer size with null output pointer.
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
        let mut buf = vec![0_u64; needed_usize.div_ceil(8).max(1)];
        let buf_bytes = u32::try_from(buf.len().saturating_mul(8))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SID buf overflow"))?;
        // SAFETY: `buf` is 8-byte aligned writable storage for `TOKEN_USER`.
        if unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr().cast::<c_void>(),
                buf_bytes,
                &raw mut needed,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(buf)
    }

    fn current_user_sid_buf() -> io::Result<Vec<u64>> {
        let mut token: HANDLE = core::ptr::null_mut();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `token` is stack storage.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _tok_guard = OwnedWinHandle(token);
        token_user_sid_buf(token)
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

    fn is_token_elevated_or_system(token: HANDLE) -> io::Result<bool> {
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let elev_size = u32::try_from(core::mem::size_of::<TOKEN_ELEVATION>()).unwrap_or(4);
        // SAFETY: `token` is a live `TOKEN_QUERY` handle and `elev` is writable stack storage.
        if unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                (&raw mut elev).cast::<c_void>(),
                elev_size,
                &raw mut ret_len,
            )
        } != 0
            && elev.TokenIsElevated != 0
        {
            return Ok(true);
        }
        let user_buf = token_user_sid_buf(token)?;
        // SAFETY: `user_buf` holds an initialized `TOKEN_USER`.
        let user_sid: PSID = unsafe { (*user_buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        let system_buf = create_well_known_sid_buf(WinLocalSystemSid)?;
        let system_sid: PSID = system_buf.as_ptr().cast_mut().cast::<c_void>();
        // SAFETY: Both SIDs are valid and point into live stack/heap buffers.
        Ok(unsafe { EqualSid(user_sid, system_sid) != 0 })
    }

    pub(super) fn is_current_process_elevated_impl() -> bool {
        let mut token: HANDLE = core::ptr::null_mut();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `token` is stack storage.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
            return false;
        }
        let _tok_guard = OwnedWinHandle(token);
        is_token_elevated_or_system(token).unwrap_or(false)
    }

    fn is_pipe_client_elevated_or_system(pipe: HANDLE) -> io::Result<bool> {
        let mut client_pid: u32 = 0;
        // SAFETY: `pipe` is a connected Named Pipe server handle and `client_pid` is stack storage.
        if unsafe { GetNamedPipeClientProcessId(pipe, &raw mut client_pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: Opens the client process strictly with `PROCESS_QUERY_LIMITED_INFORMATION`.
        let proc_h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, client_pid) };
        if proc_h.is_null() {
            return Err(io::Error::last_os_error());
        }
        let proc_guard = OwnedWinHandle(proc_h);
        let mut token: HANDLE = core::ptr::null_mut();
        // SAFETY: `proc_guard.0` is an owned process handle; opens token strictly for `TOKEN_QUERY`.
        if unsafe { OpenProcessToken(proc_guard.0, TOKEN_QUERY, &raw mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let tok_guard = OwnedWinHandle(token);
        is_token_elevated_or_system(tok_guard.0)
    }

    fn verify_pipe_owner_privileged(handle: HANDLE) -> io::Result<()> {
        let mut owner_sid: PSID = core::ptr::null_mut();
        let mut sd_out: PSECURITY_DESCRIPTOR = core::ptr::null_mut();
        // SAFETY: `handle` is an open Named Pipe handle; `sd_out` is freed by `LocalAllocGuard`.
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
        // SAFETY: `owner_sid` points inside `sd_out`.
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
        // SAFETY: All three SIDs are valid and live.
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

    fn create_restricted_pipe_instance(
        pipe_name: &str,
        policy: PipeSecurityPolicy,
    ) -> io::Result<OwnedWinHandle> {
        let user_buf = current_user_sid_buf()?;
        // SAFETY: `user_buf` holds an initialized `TOKEN_USER` populated by `GetTokenInformation`.
        let user_sid: PSID = unsafe { (*user_buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        let admins_buf = create_well_known_sid_buf(WinBuiltinAdministratorsSid)?;
        let admins_sid: PSID = admins_buf.as_ptr().cast_mut().cast::<c_void>();
        let system_buf = create_well_known_sid_buf(WinLocalSystemSid)?;
        let system_sid: PSID = system_buf.as_ptr().cast_mut().cast::<c_void>();
        let auth_buf = create_well_known_sid_buf(WinAuthenticatedUserSid)?;
        let auth_sid: PSID = auth_buf.as_ptr().cast_mut().cast::<c_void>();

        for sid in [user_sid, admins_sid, system_sid, auth_sid] {
            // SAFETY: Each `sid` points into its live buffer above.
            if unsafe { IsValidSid(sid) } == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "invalid SID while building Named Pipe DACL",
                ));
            }
        }

        // SAFETY: `user_sid` and `system_sid` passed `IsValidSid`.
        let running_as_system = unsafe { EqualSid(user_sid, system_sid) != 0 };
        let owner_sid = match policy {
            PipeSecurityPolicy::PrivilegedHelper => {
                if running_as_system {
                    system_sid
                } else {
                    admins_sid
                }
            }
            PipeSecurityPolicy::SameUserTestOnly => user_sid,
        };

        // Non-privileged authenticated users may only open for read-only Status polling (no
        // FILE_CREATE_PIPE_INSTANCE, no WRITE_DAC, no WRITE_OWNER); server enforces elevation on
        // every mutating command.
        let status_reader_mask: u32 = FILE_GENERIC_READ | WIN_FILE_WRITE_DATA;
        let aces: [(PSID, u32); 3] = match policy {
            PipeSecurityPolicy::PrivilegedHelper => [
                (system_sid, FILE_ALL_ACCESS),
                (admins_sid, FILE_ALL_ACCESS),
                (auth_sid, status_reader_mask),
            ],
            PipeSecurityPolicy::SameUserTestOnly => [
                (user_sid, FILE_ALL_ACCESS),
                (admins_sid, FILE_ALL_ACCESS),
                (system_sid, FILE_ALL_ACCESS),
            ],
        };

        let mut total_sid_len = 0_usize;
        for (sid, _) in aces {
            // SAFETY: Each `sid` passed `IsValidSid`.
            total_sid_len = total_sid_len
                .saturating_add(usize::try_from(unsafe { GetLengthSid(sid) }).unwrap_or(68));
        }
        let ace_overhead = core::mem::size_of::<ACCESS_ALLOWED_ACE>().saturating_mul(aces.len());
        let acl_bytes = core::mem::size_of::<ACL>()
            .saturating_add(ace_overhead)
            .saturating_add(total_sid_len)
            .saturating_add(32);
        let mut acl_buf = vec![0_u64; acl_bytes.div_ceil(8).max(1)];
        let acl_ptr = acl_buf.as_mut_ptr().cast::<ACL>();
        let acl_bytes_u32 = u32::try_from(acl_buf.len().saturating_mul(8))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ACL size overflow"))?;

        // SAFETY: `acl_ptr` points to 8-byte aligned writable buffer of `acl_bytes_u32` bytes.
        if unsafe { InitializeAcl(acl_ptr, acl_bytes_u32, ACL_REVISION) } == 0 {
            return Err(io::Error::last_os_error());
        }
        for (sid, mask) in aces {
            // SAFETY: `acl_ptr` is initialized and `sid` is a valid SID.
            if unsafe { AddAccessAllowedAce(acl_ptr, ACL_REVISION, mask, sid) } == 0 {
                return Err(io::Error::last_os_error());
            }
        }

        // SAFETY: `SECURITY_DESCRIPTOR` is a plain C struct initialized below.
        let mut sd: SECURITY_DESCRIPTOR = unsafe { core::mem::zeroed() };
        let sd_ptr: PSECURITY_DESCRIPTOR = (&raw mut sd).cast::<c_void>();
        // SAFETY: `sd_ptr` points to valid stack storage; `1` = `SECURITY_DESCRIPTOR_REVISION`.
        if unsafe { InitializeSecurityDescriptor(sd_ptr, 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `sd_ptr` and `owner_sid` remain live across `CreateNamedPipeW`.
        if unsafe { SetSecurityDescriptorOwner(sd_ptr, owner_sid, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `sd_ptr` and `acl_ptr` remain live across `CreateNamedPipeW`.
        if unsafe { SetSecurityDescriptorDacl(sd_ptr, 1, acl_ptr, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }

        let sa = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(core::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(24),
            lpSecurityDescriptor: sd_ptr,
            bInheritHandle: 0,
        };
        let pipe_w = to_wide_nul(pipe_name)?;
        // SAFETY: `pipe_w` and `sa` (with `sd`, `acl_buf`, and SIDs) are live for `CreateNamedPipeW`.
        let handle = unsafe {
            CreateNamedPipeW(
                pipe_w.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                u32::try_from(MAX_IPC_MESSAGE_BYTES).unwrap_or(16_384),
                u32::try_from(MAX_IPC_MESSAGE_BYTES).unwrap_or(16_384),
                PIPE_IO_TIMEOUT_MS,
                &raw const sa,
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedWinHandle(handle))
    }

    fn wait_overlapped(pipe: HANDLE, ov: &mut OVERLAPPED, timeout_ms: u32) -> io::Result<u32> {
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
        if wait_rc == WAIT_TIMEOUT {
            // SAFETY: Cancel the pending overlapped op and wait for completion BEFORE returning
            // so the kernel never writes to caller stack buffers after this function returns.
            unsafe {
                let _ = CancelIoEx(pipe, ov);
                let _ = WaitForSingleObject(ov.hEvent, INFINITE);
                let _ = GetOverlappedResult(pipe, ov, &raw mut transferred, 0);
            }
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "WFP helper Named Pipe I/O timed out",
            ));
        }
        // SAFETY: Unexpected wait failure; ensure pending I/O is cancelled before unwinding.
        unsafe {
            let _ = CancelIoEx(pipe, ov);
            let _ = WaitForSingleObject(ov.hEvent, INFINITE);
        }
        Err(io::Error::last_os_error())
    }

    fn connect_pipe_overlapped(pipe: HANDLE, event: HANDLE) -> io::Result<()> {
        // SAFETY: `event` is a valid manual-reset Win32 event.
        if unsafe { ResetEvent(event) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `OVERLAPPED` is a plain C struct zero-initialized before setting `hEvent`.
        let mut ov: OVERLAPPED = unsafe { core::mem::zeroed() };
        ov.hEvent = event;
        // SAFETY: `pipe` is an overlapped server Named Pipe and `ov` stays live until completion.
        let ok = unsafe { ConnectNamedPipe(pipe, &raw mut ov) };
        if ok != 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        let raw = err.raw_os_error();
        if raw == Some(i32::try_from(ERROR_PIPE_CONNECTED).unwrap_or(535)) {
            return Ok(());
        }
        if raw == Some(i32::try_from(ERROR_IO_PENDING).unwrap_or(997)) {
            let _ = wait_overlapped(pipe, &mut ov, INFINITE)?;
            return Ok(());
        }
        Err(err)
    }

    fn read_pipe_overlapped_timeout(
        pipe: HANDLE,
        event: HANDLE,
        buf: &mut [u8],
        timeout_ms: u32,
    ) -> io::Result<usize> {
        if timeout_ms == 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "WFP helper Named Pipe read deadline exceeded",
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
        let cap = u32::try_from(buf.len()).unwrap_or(1);
        // SAFETY: `pipe` is an overlapped handle and `buf` / `ov` stay live across `wait_overlapped`.
        let ok = unsafe { ReadFile(pipe, buf.as_mut_ptr(), cap, &raw mut read_n, &raw mut ov) };
        if ok != 0 {
            return Ok(usize::try_from(read_n).unwrap_or(0));
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(i32::try_from(ERROR_IO_PENDING).unwrap_or(997)) {
            let n = wait_overlapped(pipe, &mut ov, timeout_ms)?;
            return Ok(usize::try_from(n).unwrap_or(0));
        }
        Err(err)
    }

    fn write_pipe_overlapped_timeout(
        pipe: HANDLE,
        event: HANDLE,
        data: &[u8],
        timeout_ms: u32,
    ) -> io::Result<()> {
        let mut offset = 0_usize;
        while offset < data.len() {
            let Some(chunk) = data.get(offset..) else {
                break;
            };
            if timeout_ms == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "WFP helper Named Pipe write deadline exceeded",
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
            // SAFETY: `pipe` is overlapped and `chunk` / `ov` remain live across `wait_overlapped`.
            let ok =
                unsafe { WriteFile(pipe, chunk.as_ptr(), len_u32, &raw mut written, &raw mut ov) };
            let n = if ok != 0 {
                usize::try_from(written).unwrap_or(0)
            } else {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(i32::try_from(ERROR_IO_PENDING).unwrap_or(997)) {
                    usize::try_from(wait_overlapped(pipe, &mut ov, timeout_ms)?).unwrap_or(0)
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

    fn remaining_timeout_ms(started: Instant) -> u32 {
        let budget = Duration::from_millis(u64::from(PIPE_IO_TIMEOUT_MS));
        let rem = budget.saturating_sub(started.elapsed());
        u32::try_from(rem.as_millis()).unwrap_or(u32::MAX)
    }

    pub(super) fn serve_named_pipe_impl<F>(
        pipe_name: &str,
        policy: PipeSecurityPolicy,
        mut handler: F,
    ) -> io::Result<()>
    where
        F: FnMut(HelperRequest) -> (HelperResponse, bool),
    {
        let clean = validate_pipe_name(pipe_name)?;
        let pipe = create_restricted_pipe_instance(clean, policy)?;
        // SAFETY: Creates a private manual-reset Win32 event closed by `OwnedWinHandle`.
        let ev_raw = unsafe { CreateEventW(core::ptr::null(), 1, 0, core::ptr::null()) };
        if ev_raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let event = OwnedWinHandle(ev_raw);

        loop {
            connect_pipe_overlapped(pipe.0, event.0)?;

            let client_elevated = match policy {
                PipeSecurityPolicy::PrivilegedHelper => {
                    is_pipe_client_elevated_or_system(pipe.0).unwrap_or(false)
                }
                PipeSecurityPolicy::SameUserTestOnly => true,
            };

            let started = Instant::now();
            let mut should_exit = false;
            let mut wait_client_close = false;
            let mut line_buf = Vec::with_capacity(512);
            let mut byte = [0_u8; 1];

            loop {
                let rem_ms = remaining_timeout_ms(started);
                let read_n = match read_pipe_overlapped_timeout(pipe.0, event.0, &mut byte, rem_ms)
                {
                    Ok(n) if n > 0 => n,
                    _ => break,
                };
                let _ = read_n;
                if byte[0] == b'\n' {
                    let resp = match HelperRequest::parse_bounded_line(&line_buf) {
                        Ok(req) => {
                            if !client_elevated && !matches!(req, HelperRequest::Status) {
                                HelperResponse::err(
                                    "permission denied: elevated Administrator or LocalSystem client required",
                                )
                            } else {
                                let (r, exit_now) = handler(req);
                                should_exit = exit_now;
                                r
                            }
                        }
                        Err(e) => HelperResponse::err(e.to_string()),
                    };
                    line_buf.clear();
                    if let Ok(mut wire) = serde_json::to_vec(&resp) {
                        wire.push(b'\n');
                        let w_ms = remaining_timeout_ms(started);
                        if write_pipe_overlapped_timeout(pipe.0, event.0, &wire, w_ms).is_err() {
                            break;
                        }
                    }
                    if should_exit || !client_elevated {
                        wait_client_close = true;
                        break;
                    }
                } else if line_buf.len() < MAX_IPC_MESSAGE_BYTES {
                    line_buf.push(byte[0]);
                } else {
                    let resp = HelperResponse::err("IPC request exceeded 16 KiB frame cap");
                    line_buf.clear();
                    if let Ok(mut wire) = serde_json::to_vec(&resp) {
                        wire.push(b'\n');
                        let w_ms = remaining_timeout_ms(started);
                        let _ = write_pipe_overlapped_timeout(pipe.0, event.0, &wire, w_ms);
                    }
                    wait_client_close = true;
                    break;
                }
            }

            if wait_client_close {
                // Give a well-behaved client up to 500 ms (bounded by the 2 s client deadline) to
                // drain the reply and close its handle without calling blocking `FlushFileBuffers`.
                let mut drain = [0_u8; 64];
                let drain_ms = remaining_timeout_ms(started).min(500);
                let _ = read_pipe_overlapped_timeout(pipe.0, event.0, &mut drain, drain_ms);
            }

            // SAFETY: Disconnect client cleanly before awaiting the next connection or exiting.
            unsafe {
                let _ = DisconnectNamedPipe(pipe.0);
            }
            if should_exit {
                break;
            }
        }
        Ok(())
    }

    pub(super) fn send_pipe_request_impl(
        pipe_name: &str,
        policy: PipeSecurityPolicy,
        req: &HelperRequest,
    ) -> io::Result<HelperResponse> {
        let clean = validate_pipe_name(pipe_name)?;
        let pipe_w = to_wide_nul(clean)?;
        let mut handle = INVALID_HANDLE_VALUE;
        for attempt in 0..120_u32 {
            // SAFETY: `pipe_w` is NUL-terminated UTF-16; requests `FILE_GENERIC_READ | FILE_WRITE_DATA`
            // (omitting `FILE_CREATE_PIPE_INSTANCE`) and `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS`
            // to block named-pipe impersonation.
            handle = unsafe {
                CreateFileW(
                    pipe_w.as_ptr(),
                    FILE_GENERIC_READ | WIN_FILE_WRITE_DATA,
                    0,
                    core::ptr::null(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL | WIN_SECURITY_SQOS_PRESENT | WIN_SECURITY_ANONYMOUS,
                    core::ptr::null_mut(),
                )
            };
            if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
                break;
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(i32::try_from(ERROR_PIPE_BUSY).unwrap_or(231))
                && attempt < 119
            {
                std::thread::sleep(std::time::Duration::from_millis(25));
                continue;
            }
            return Err(err);
        }
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `handle` is an owned Win32 file/pipe handle returned by `CreateFileW`.
        let owned = unsafe { OwnedHandle::from_raw_handle(handle) };
        if matches!(policy, PipeSecurityPolicy::PrivilegedHelper) {
            verify_pipe_owner_privileged(owned.as_raw_handle())?;
        }
        let mut file = std::fs::File::from(owned);

        let mut payload = serde_json::to_vec(req)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        payload.push(b'\n');
        file.write_all(&payload)?;
        file.flush()?;

        let mut reader = BufReader::new(file);
        let mut line = String::new();
        let _ = reader
            .by_ref()
            .take(u64::try_from(MAX_IPC_MESSAGE_BYTES).unwrap_or(16_384))
            .read_line(&mut line)?;
        serde_json::from_str(&line).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid IPC reply: {e}"),
            )
        })
    }
}

/// Returns `true` when the calling process holds an elevated Administrator or `LocalSystem` token.
#[must_use]
pub fn is_current_process_elevated() -> bool {
    #[cfg(windows)]
    {
        platform::is_current_process_elevated_impl()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Runs the privileged, DACL-protected Windows Named Pipe IPC loop until `UninstallPersistentBlock` or error.
pub fn serve_named_pipe<F>(pipe_name: &str, handler: F) -> io::Result<()>
where
    F: FnMut(HelperRequest) -> (HelperResponse, bool),
{
    #[cfg(windows)]
    {
        platform::serve_named_pipe_impl(
            pipe_name,
            platform::PipeSecurityPolicy::PrivilegedHelper,
            handler,
        )
    }
    #[cfg(not(windows))]
    {
        let _ = (pipe_name, handler);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows Named Pipe IPC server is only available on Windows",
        ))
    }
}

/// Sends a single bounded JSON request to a privileged `diskrete-wfp-helper` Named Pipe server.
pub fn send_pipe_request(pipe_name: &str, req: &HelperRequest) -> io::Result<HelperResponse> {
    #[cfg(windows)]
    {
        platform::send_pipe_request_impl(
            pipe_name,
            platform::PipeSecurityPolicy::PrivilegedHelper,
            req,
        )
    }
    #[cfg(not(windows))]
    {
        let _ = (pipe_name, req);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows Named Pipe IPC client is only available on Windows",
        ))
    }
}

#[doc(hidden)]
pub fn serve_named_pipe_same_user_for_tests<F>(pipe_name: &str, handler: F) -> io::Result<()>
where
    F: FnMut(HelperRequest) -> (HelperResponse, bool),
{
    #[cfg(windows)]
    {
        platform::serve_named_pipe_impl(
            pipe_name,
            platform::PipeSecurityPolicy::SameUserTestOnly,
            handler,
        )
    }
    #[cfg(not(windows))]
    {
        let _ = (pipe_name, handler);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows Named Pipe IPC server is only available on Windows",
        ))
    }
}

#[doc(hidden)]
pub fn send_pipe_request_same_user_for_tests(
    pipe_name: &str,
    req: &HelperRequest,
) -> io::Result<HelperResponse> {
    #[cfg(windows)]
    {
        platform::send_pipe_request_impl(
            pipe_name,
            platform::PipeSecurityPolicy::SameUserTestOnly,
            req,
        )
    }
    #[cfg(not(windows))]
    {
        let _ = (pipe_name, req);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows Named Pipe IPC client is only available on Windows",
        ))
    }
}
