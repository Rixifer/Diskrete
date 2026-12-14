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
    use std::io;
    use std::os::windows::ffi::OsStrExt as _;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_BROKEN_PIPE, ERROR_INSUFFICIENT_BUFFER, ERROR_IO_INCOMPLETE,
        ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_SUCCESS,
        HANDLE, INVALID_HANDLE_VALUE, LocalFree, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAce, CheckTokenMembership,
        CreateWellKnownSid, DuplicateToken, EqualSid, GetLengthSid, GetTokenInformation,
        InitializeAcl, InitializeSecurityDescriptor, IsValidSid, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
        SecurityIdentification, SetSecurityDescriptorDacl, SetSecurityDescriptorOwner,
        TOKEN_DUPLICATE, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenPrimary,
        TokenType, TokenUser, WinAuthenticatedUserSid, WinBuiltinAdministratorsSid,
        WinLocalSystemSid,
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
        PROCESS_QUERY_LIMITED_INFORMATION, ResetEvent, WaitForMultipleObjects, WaitForSingleObject,
    };

    use super::{HelperRequest, HelperResponse, MAX_IPC_MESSAGE_BYTES, validate_pipe_name};

    /// Maximum concurrent Named Pipe server instances so unprivileged clients cannot squat and
    /// starve legitimate `Status` or elevated `SetVpnLuid`/`ClearPermit` requests.
    const MAX_PIPE_INSTANCES: usize = 8;
    /// Buffered read chunk size (`4 KiB`) for overlapped Named Pipe reads.
    const PIPE_READ_CHUNK_BYTES: usize = 4096;
    /// Per-client wall-clock deadline (`2 s`) on Named Pipe I/O so stalled clients cannot
    /// starve `ClearPermit` or other control commands.
    const PIPE_IO_TIMEOUT_MS: u32 = 2_000;
    /// Bounded drain window (`500 ms`) after writing a terminal reply before disconnecting.
    const PIPE_DRAIN_TIMEOUT_MS: u32 = 500;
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
        /// Test-only fallback for unelevated `cargo test` runs on developer machines (assumes
        /// elevated client for roundtrip tests).
        SameUserTestOnly,
        /// Test-only same-user DACL that still enforces the real `is_pipe_client_elevated_or_system`
        /// token check on connected clients.
        SameUserEnforceTokenForTests,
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

    pub(super) const fn evaluate_token_elevation_policy(
        is_local_system: bool,
        is_elevated: bool,
        is_admin_member: bool,
    ) -> bool {
        is_local_system || (is_elevated && is_admin_member)
    }

    fn is_token_builtin_admin_member(token: HANDLE) -> io::Result<bool> {
        let mut token_type: i32 = 0;
        let mut ret_len: u32 = 0;
        let type_size = u32::try_from(core::mem::size_of::<i32>()).unwrap_or(4);
        // SAFETY: `token` is a live `TOKEN_QUERY` handle and `token_type` is stack storage.
        if unsafe {
            GetTokenInformation(
                token,
                TokenType,
                (&raw mut token_type).cast::<c_void>(),
                type_size,
                &raw mut ret_len,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }

        let mut dup_guard: Option<OwnedWinHandle> = None;
        let check_token = if token_type == TokenPrimary {
            let mut imp_token: HANDLE = core::ptr::null_mut();
            // SAFETY: `token` is a primary token opened with `TOKEN_DUPLICATE`; duplicates to a
            // `SecurityIdentification` impersonation token before calling `CheckTokenMembership`.
            if unsafe { DuplicateToken(token, SecurityIdentification, &raw mut imp_token) } == 0 {
                return Err(io::Error::last_os_error());
            }
            dup_guard = Some(OwnedWinHandle(imp_token));
            imp_token
        } else {
            token
        };

        let admins_buf = create_well_known_sid_buf(WinBuiltinAdministratorsSid)?;
        let admins_sid: PSID = admins_buf.as_ptr().cast_mut().cast::<c_void>();
        let mut is_member: i32 = 0;
        // SAFETY: `check_token` is an impersonation token and `admins_sid` is a valid well-known SID.
        let ok = unsafe { CheckTokenMembership(check_token, admins_sid, &raw mut is_member) };
        drop(dup_guard);
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(is_member != 0)
    }

    pub(super) fn is_token_elevated_or_system(token: HANDLE) -> io::Result<bool> {
        let user_buf = token_user_sid_buf(token)?;
        // SAFETY: `user_buf` holds an initialized `TOKEN_USER`.
        let user_sid: PSID = unsafe { (*user_buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        let system_buf = create_well_known_sid_buf(WinLocalSystemSid)?;
        let system_sid: PSID = system_buf.as_ptr().cast_mut().cast::<c_void>();
        // SAFETY: Both SIDs are valid and point into live stack/heap buffers.
        let is_local_system = unsafe { EqualSid(user_sid, system_sid) != 0 };
        if is_local_system {
            return Ok(true);
        }

        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let elev_size = u32::try_from(core::mem::size_of::<TOKEN_ELEVATION>()).unwrap_or(4);
        // SAFETY: `token` is a live `TOKEN_QUERY` handle and `elev` is writable stack storage.
        let elev_ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                (&raw mut elev).cast::<c_void>(),
                elev_size,
                &raw mut ret_len,
            )
        };
        let is_elevated = elev_ok != 0 && elev.TokenIsElevated != 0;
        if !is_elevated {
            return Ok(false);
        }

        let is_admin_member = is_token_builtin_admin_member(token)?;
        Ok(evaluate_token_elevation_policy(
            is_local_system,
            is_elevated,
            is_admin_member,
        ))
    }

    pub(super) fn is_current_process_elevated_impl() -> bool {
        let mut token: HANDLE = core::ptr::null_mut();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `token` is stack storage.
        if unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_DUPLICATE,
                &raw mut token,
            )
        } == 0
        {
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
        // SAFETY: `proc_guard.0` is an owned process handle; opens token for `TOKEN_QUERY | TOKEN_DUPLICATE`.
        if unsafe { OpenProcessToken(proc_guard.0, TOKEN_QUERY | TOKEN_DUPLICATE, &raw mut token) }
            == 0
        {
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

    fn create_restricted_pipe_instance_slot(
        pipe_name: &str,
        policy: PipeSecurityPolicy,
        first_instance: bool,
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
            PipeSecurityPolicy::SameUserTestOnly
            | PipeSecurityPolicy::SameUserEnforceTokenForTests => user_sid,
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
            PipeSecurityPolicy::SameUserTestOnly
            | PipeSecurityPolicy::SameUserEnforceTokenForTests => [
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
        let open_mode = PIPE_ACCESS_DUPLEX
            | FILE_FLAG_OVERLAPPED
            | if first_instance {
                FILE_FLAG_FIRST_PIPE_INSTANCE
            } else {
                0
            };
        let max_instances = u32::try_from(MAX_PIPE_INSTANCES).unwrap_or(8);
        // SAFETY: `pipe_w` and `sa` (with `sd`, `acl_buf`, and SIDs) are live for `CreateNamedPipeW`.
        let handle = unsafe {
            CreateNamedPipeW(
                pipe_w.as_ptr(),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                max_instances,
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

    fn remaining_timeout_ms_with_budget(started: Instant, budget_ms: u32) -> u32 {
        let budget = Duration::from_millis(u64::from(budget_ms));
        let rem = budget.saturating_sub(started.elapsed());
        u32::try_from(rem.as_millis()).unwrap_or(u32::MAX)
    }

    fn remaining_timeout_ms(started: Instant) -> u32 {
        remaining_timeout_ms_with_budget(started, PIPE_IO_TIMEOUT_MS)
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum SlotState {
        Idle,
        Connecting,
        Reading,
        Writing,
        Draining,
    }

    struct PipeSlot {
        pipe: OwnedWinHandle,
        event: OwnedWinHandle,
        overlapped: Box<OVERLAPPED>,
        state: SlotState,
        io_pending: bool,
        client_started: Instant,
        drain_started: Instant,
        client_elevated: bool,
        read_buf: Box<[u8; PIPE_READ_CHUNK_BYTES]>,
        rx_tail: Vec<u8>,
        line_buf: Vec<u8>,
        write_buf: Vec<u8>,
        write_offset: usize,
        drain_buf: Box<[u8; 64]>,
        close_after_write: bool,
        should_exit_after_close: bool,
    }

    impl Drop for PipeSlot {
        fn drop(&mut self) {
            if self.io_pending {
                // SAFETY: `self.pipe.0` and `self.overlapped` remain valid until `WaitForSingleObject`
                // completes after `CancelIoEx`, preventing kernel writes to freed buffers on unwind.
                unsafe {
                    let _ = CancelIoEx(self.pipe.0, self.overlapped.as_mut());
                    let _ = WaitForSingleObject(self.event.0, INFINITE);
                    let mut transferred: u32 = 0;
                    let _ = GetOverlappedResult(
                        self.pipe.0,
                        self.overlapped.as_mut(),
                        &raw mut transferred,
                        0,
                    );
                }
                self.io_pending = false;
            }
        }
    }

    impl PipeSlot {
        fn new(pipe: OwnedWinHandle) -> io::Result<Self> {
            // SAFETY: Creates a private manual-reset Win32 event closed by `OwnedWinHandle`.
            let ev_raw = unsafe { CreateEventW(core::ptr::null(), 1, 0, core::ptr::null()) };
            if ev_raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `OVERLAPPED` is a plain C struct zero-initialized on the heap for pointer stability.
            let ov: OVERLAPPED = unsafe { core::mem::zeroed() };
            let now = Instant::now();
            Ok(Self {
                pipe,
                event: OwnedWinHandle(ev_raw),
                overlapped: Box::new(ov),
                state: SlotState::Idle,
                io_pending: false,
                client_started: now,
                drain_started: now,
                client_elevated: false,
                read_buf: Box::new([0_u8; PIPE_READ_CHUNK_BYTES]),
                rx_tail: Vec::new(),
                line_buf: Vec::with_capacity(512),
                write_buf: Vec::new(),
                write_offset: 0,
                drain_buf: Box::new([0_u8; 64]),
                close_after_write: false,
                should_exit_after_close: false,
            })
        }

        fn reset_overlapped(&mut self) -> io::Result<()> {
            // SAFETY: `self.event.0` is a valid manual-reset Win32 event.
            if unsafe { ResetEvent(self.event.0) } == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `OVERLAPPED` is a plain C struct zero-initialized before setting `hEvent`.
            *self.overlapped = unsafe { core::mem::zeroed() };
            self.overlapped.hEvent = self.event.0;
            Ok(())
        }

        fn cancel_and_disconnect(&mut self) {
            if self.io_pending {
                // SAFETY: Cancel pending overlapped I/O and wait for completion before reusing buffers.
                unsafe {
                    let _ = CancelIoEx(self.pipe.0, self.overlapped.as_mut());
                    let _ = WaitForSingleObject(self.event.0, INFINITE);
                    let mut transferred: u32 = 0;
                    let _ = GetOverlappedResult(
                        self.pipe.0,
                        self.overlapped.as_mut(),
                        &raw mut transferred,
                        0,
                    );
                }
                self.io_pending = false;
            }
            // SAFETY: `self.event.0` and `self.pipe.0` are valid owned Win32 handles.
            unsafe {
                let _ = ResetEvent(self.event.0);
                let _ = DisconnectNamedPipe(self.pipe.0);
            }
            self.rx_tail.clear();
            self.line_buf.clear();
            self.write_buf.clear();
            self.write_offset = 0;
            self.close_after_write = false;
            self.should_exit_after_close = false;
            self.state = SlotState::Idle;
        }

        fn on_connected(&mut self, policy: PipeSecurityPolicy) {
            self.client_elevated = match policy {
                PipeSecurityPolicy::PrivilegedHelper
                | PipeSecurityPolicy::SameUserEnforceTokenForTests => {
                    is_pipe_client_elevated_or_system(self.pipe.0).unwrap_or(false)
                }
                PipeSecurityPolicy::SameUserTestOnly => true,
            };
            let now = Instant::now();
            self.client_started = now;
            self.drain_started = now;
            self.state = SlotState::Reading;
        }

        fn remaining_state_ms(&self) -> u32 {
            let client_rem = remaining_timeout_ms(self.client_started);
            if matches!(self.state, SlotState::Draining) {
                client_rem.min(remaining_timeout_ms_with_budget(
                    self.drain_started,
                    PIPE_DRAIN_TIMEOUT_MS,
                ))
            } else {
                client_rem
            }
        }

        fn queue_response(&mut self, resp: &HelperResponse, close_after: bool, should_exit: bool) {
            self.write_buf = match serde_json::to_vec(resp) {
                Ok(mut wire) => {
                    wire.push(b'\n');
                    wire
                }
                Err(_) => Vec::new(),
            };
            self.write_offset = 0;
            self.close_after_write = close_after || self.write_buf.is_empty();
            self.should_exit_after_close = should_exit;
            self.state = SlotState::Writing;
        }

        fn process_rx_chunk<F>(&mut self, chunk: &[u8], handler: &mut F)
        where
            F: FnMut(HelperRequest) -> (HelperResponse, bool),
        {
            if let Some(nl_pos) = chunk.iter().position(|&b| b == b'\n') {
                let before_nl = chunk.get(..nl_pos).unwrap_or(&[]);
                let after_nl = chunk.get(nl_pos.saturating_add(1)..).unwrap_or(&[]);
                if self.line_buf.len().saturating_add(before_nl.len()) > MAX_IPC_MESSAGE_BYTES {
                    self.line_buf.clear();
                    self.rx_tail.clear();
                    let resp = HelperResponse::err("IPC request exceeded 16 KiB frame cap");
                    self.queue_response(&resp, true, false);
                    return;
                }
                self.line_buf.extend_from_slice(before_nl);
                let mut exit_now = false;
                let resp = match HelperRequest::parse_bounded_line(&self.line_buf) {
                    Ok(req) => {
                        if !self.client_elevated && !matches!(req, HelperRequest::Status) {
                            HelperResponse::err(
                                "permission denied: elevated Administrator or LocalSystem client required",
                            )
                        } else {
                            let (r, should_exit) = handler(req);
                            exit_now = should_exit;
                            r
                        }
                    }
                    Err(e) => HelperResponse::err(e.to_string()),
                };
                self.line_buf.clear();
                let close_after = exit_now || !self.client_elevated;
                if !close_after && !after_nl.is_empty() {
                    self.rx_tail.extend_from_slice(after_nl);
                }
                self.queue_response(&resp, close_after, exit_now);
            } else if self.line_buf.len().saturating_add(chunk.len()) > MAX_IPC_MESSAGE_BYTES {
                self.line_buf.clear();
                self.rx_tail.clear();
                let resp = HelperResponse::err("IPC request exceeded 16 KiB frame cap");
                self.queue_response(&resp, true, false);
            } else {
                self.line_buf.extend_from_slice(chunk);
            }
        }

        fn step_until_pending<F>(
            &mut self,
            policy: PipeSecurityPolicy,
            handler: &mut F,
            exit_requested: &mut bool,
        ) -> io::Result<()>
        where
            F: FnMut(HelperRequest) -> (HelperResponse, bool),
        {
            while !self.io_pending && !*exit_requested {
                match self.state {
                    SlotState::Idle => {
                        self.rx_tail.clear();
                        self.line_buf.clear();
                        self.write_buf.clear();
                        self.write_offset = 0;
                        self.close_after_write = false;
                        self.should_exit_after_close = false;
                        self.reset_overlapped()?;
                        // SAFETY: `self.pipe.0` is an overlapped Named Pipe server handle and
                        // `self.overlapped` is heap-pinned until cancelled or completed.
                        let ok = unsafe { ConnectNamedPipe(self.pipe.0, self.overlapped.as_mut()) };
                        if ok != 0 {
                            // SAFETY: Clear manual-reset event when operation completed synchronously.
                            unsafe {
                                let _ = ResetEvent(self.event.0);
                            }
                            self.on_connected(policy);
                            continue;
                        }
                        let err = io::Error::last_os_error();
                        let raw = err.raw_os_error();
                        if raw == Some(i32::try_from(ERROR_PIPE_CONNECTED).unwrap_or(535)) {
                            // SAFETY: Clear manual-reset event when client was already connected.
                            unsafe {
                                let _ = ResetEvent(self.event.0);
                            }
                            self.on_connected(policy);
                            continue;
                        }
                        if raw == Some(i32::try_from(ERROR_IO_PENDING).unwrap_or(997)) {
                            self.state = SlotState::Connecting;
                            self.io_pending = true;
                            break;
                        }
                        return Err(err);
                    }
                    SlotState::Connecting => {
                        self.on_connected(policy);
                    }
                    SlotState::Reading => {
                        if !self.rx_tail.is_empty() {
                            let tail = core::mem::take(&mut self.rx_tail);
                            self.process_rx_chunk(&tail, handler);
                            continue;
                        }
                        if self.remaining_state_ms() == 0 {
                            self.cancel_and_disconnect();
                            continue;
                        }
                        self.reset_overlapped()?;
                        let mut read_n: u32 = 0;
                        let cap = u32::try_from(PIPE_READ_CHUNK_BYTES).unwrap_or(4096);
                        // SAFETY: `self.pipe.0` is overlapped and `self.read_buf` / `self.overlapped`
                        // are heap-pinned for the entire async I/O lifetime.
                        let ok = unsafe {
                            ReadFile(
                                self.pipe.0,
                                self.read_buf.as_mut_ptr(),
                                cap,
                                &raw mut read_n,
                                self.overlapped.as_mut(),
                            )
                        };
                        if ok != 0 {
                            // SAFETY: Clear manual-reset event on synchronous completion.
                            unsafe {
                                let _ = ResetEvent(self.event.0);
                            }
                            let n_usize = usize::try_from(read_n)
                                .unwrap_or(0)
                                .min(PIPE_READ_CHUNK_BYTES);
                            if n_usize == 0 {
                                self.cancel_and_disconnect();
                                continue;
                            }
                            let mut chunk_copy = [0_u8; PIPE_READ_CHUNK_BYTES];
                            if let (Some(src), Some(dst)) =
                                (self.read_buf.get(..n_usize), chunk_copy.get_mut(..n_usize))
                            {
                                dst.copy_from_slice(src);
                                self.process_rx_chunk(dst, handler);
                            }
                            continue;
                        }
                        let err = io::Error::last_os_error();
                        if err.raw_os_error()
                            == Some(i32::try_from(ERROR_IO_PENDING).unwrap_or(997))
                        {
                            self.io_pending = true;
                            break;
                        }
                        self.cancel_and_disconnect();
                    }
                    SlotState::Writing => {
                        if self.write_offset >= self.write_buf.len() {
                            if self.should_exit_after_close || self.close_after_write {
                                self.state = SlotState::Draining;
                                self.drain_started = Instant::now();
                            } else {
                                self.write_buf.clear();
                                self.write_offset = 0;
                                self.state = SlotState::Reading;
                            }
                            continue;
                        }
                        if self.remaining_state_ms() == 0 {
                            let exit_now = self.should_exit_after_close;
                            self.cancel_and_disconnect();
                            if exit_now {
                                *exit_requested = true;
                            }
                            continue;
                        }
                        self.reset_overlapped()?;
                        let Some(remaining) = self.write_buf.get(self.write_offset..) else {
                            self.write_offset = self.write_buf.len();
                            continue;
                        };
                        let len_u32 = u32::try_from(remaining.len()).unwrap_or(u32::MAX);
                        let mut written: u32 = 0;
                        // SAFETY: `self.pipe.0` is overlapped and `self.write_buf` / `self.overlapped`
                        // remain heap-pinned and untouched until completion or cancellation.
                        let ok = unsafe {
                            WriteFile(
                                self.pipe.0,
                                remaining.as_ptr(),
                                len_u32,
                                &raw mut written,
                                self.overlapped.as_mut(),
                            )
                        };
                        if ok != 0 {
                            // SAFETY: Clear manual-reset event on synchronous completion.
                            unsafe {
                                let _ = ResetEvent(self.event.0);
                            }
                            let n_usize = usize::try_from(written).unwrap_or(0);
                            if n_usize == 0 {
                                let exit_now = self.should_exit_after_close;
                                self.cancel_and_disconnect();
                                if exit_now {
                                    *exit_requested = true;
                                }
                                continue;
                            }
                            self.write_offset = self.write_offset.saturating_add(n_usize);
                            continue;
                        }
                        let err = io::Error::last_os_error();
                        if err.raw_os_error()
                            == Some(i32::try_from(ERROR_IO_PENDING).unwrap_or(997))
                        {
                            self.io_pending = true;
                            break;
                        }
                        let exit_now = self.should_exit_after_close;
                        self.cancel_and_disconnect();
                        if exit_now {
                            *exit_requested = true;
                        }
                    }
                    SlotState::Draining => {
                        if self.remaining_state_ms() == 0 {
                            let exit_now = self.should_exit_after_close;
                            self.cancel_and_disconnect();
                            if exit_now {
                                *exit_requested = true;
                            }
                            continue;
                        }
                        self.reset_overlapped()?;
                        let mut read_n: u32 = 0;
                        let cap = u32::try_from(self.drain_buf.len()).unwrap_or(64);
                        // SAFETY: `self.pipe.0` is overlapped and `self.drain_buf` / `self.overlapped`
                        // remain heap-pinned until completion or cancellation.
                        let ok = unsafe {
                            ReadFile(
                                self.pipe.0,
                                self.drain_buf.as_mut_ptr(),
                                cap,
                                &raw mut read_n,
                                self.overlapped.as_mut(),
                            )
                        };
                        if ok != 0 {
                            let exit_now = self.should_exit_after_close;
                            self.cancel_and_disconnect();
                            if exit_now {
                                *exit_requested = true;
                            }
                            continue;
                        }
                        let err = io::Error::last_os_error();
                        if err.raw_os_error()
                            == Some(i32::try_from(ERROR_IO_PENDING).unwrap_or(997))
                        {
                            self.io_pending = true;
                            break;
                        }
                        let exit_now = self.should_exit_after_close;
                        self.cancel_and_disconnect();
                        if exit_now {
                            *exit_requested = true;
                        }
                    }
                }
            }
            Ok(())
        }

        fn handle_io_completion<F>(
            &mut self,
            res: io::Result<u32>,
            policy: PipeSecurityPolicy,
            handler: &mut F,
            exit_requested: &mut bool,
        ) -> io::Result<()>
        where
            F: FnMut(HelperRequest) -> (HelperResponse, bool),
        {
            match (self.state, res) {
                (SlotState::Connecting, Ok(_)) => {
                    self.on_connected(policy);
                }
                (SlotState::Connecting, Err(_)) => {
                    self.cancel_and_disconnect();
                }
                (SlotState::Reading, Ok(n)) if n > 0 => {
                    let n_usize = usize::try_from(n).unwrap_or(0).min(PIPE_READ_CHUNK_BYTES);
                    let mut chunk_copy = [0_u8; PIPE_READ_CHUNK_BYTES];
                    if let (Some(src), Some(dst)) =
                        (self.read_buf.get(..n_usize), chunk_copy.get_mut(..n_usize))
                    {
                        dst.copy_from_slice(src);
                        self.process_rx_chunk(dst, handler);
                    }
                }
                (SlotState::Reading, _) => {
                    self.cancel_and_disconnect();
                }
                (SlotState::Writing, Ok(n)) if n > 0 => {
                    self.write_offset = self
                        .write_offset
                        .saturating_add(usize::try_from(n).unwrap_or(0));
                }
                (SlotState::Writing, _) => {
                    let exit_now = self.should_exit_after_close;
                    self.cancel_and_disconnect();
                    if exit_now {
                        *exit_requested = true;
                    }
                }
                (SlotState::Draining, _) => {
                    let exit_now = self.should_exit_after_close;
                    self.cancel_and_disconnect();
                    if exit_now {
                        *exit_requested = true;
                    }
                }
                (SlotState::Idle, _) => {}
            }
            self.step_until_pending(policy, handler, exit_requested)
        }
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
        let mut slots = Vec::with_capacity(MAX_PIPE_INSTANCES);
        for idx in 0..MAX_PIPE_INSTANCES {
            let pipe = create_restricted_pipe_instance_slot(clean, policy, idx == 0)?;
            slots.push(PipeSlot::new(pipe)?);
        }

        let mut exit_requested = false;
        for slot in &mut slots {
            slot.step_until_pending(policy, &mut handler, &mut exit_requested)?;
            if exit_requested {
                return Ok(());
            }
        }

        let incomplete_raw = i32::try_from(ERROR_IO_INCOMPLETE).unwrap_or(996);
        let mut rr_offset = 0_usize;

        while !exit_requested {
            let mut min_wait_ms: Option<u32> = None;

            for slot in &mut slots {
                if !matches!(slot.state, SlotState::Idle | SlotState::Connecting) {
                    let rem_ms = slot.remaining_state_ms();
                    if rem_ms == 0 {
                        let exit_now = slot.should_exit_after_close;
                        slot.cancel_and_disconnect();
                        if exit_now {
                            exit_requested = true;
                            break;
                        }
                        slot.step_until_pending(policy, &mut handler, &mut exit_requested)?;
                        if exit_requested {
                            break;
                        }
                    } else {
                        min_wait_ms = Some(match min_wait_ms {
                            Some(cur) => cur.min(rem_ms),
                            None => rem_ms,
                        });
                    }
                }
            }
            if exit_requested {
                break;
            }

            let mut events = [core::ptr::null_mut(); MAX_PIPE_INSTANCES];
            for (slot, ev_out) in slots.iter().zip(events.iter_mut()) {
                *ev_out = slot.event.0;
            }
            let wait_ms = min_wait_ms.unwrap_or(INFINITE);
            let count = u32::try_from(events.len()).unwrap_or(8);
            // SAFETY: `events` holds `count` live manual-reset event handles owned by `slots`.
            let wait_rc = unsafe { WaitForMultipleObjects(count, events.as_ptr(), 0, wait_ms) };
            if wait_rc == WAIT_FAILED {
                return Err(io::Error::last_os_error());
            }
            let _ = WAIT_OBJECT_0;

            for step in 0..slots.len() {
                let idx = rr_offset
                    .saturating_add(step)
                    .checked_rem(slots.len())
                    .unwrap_or(0);
                let Some(slot) = slots.get_mut(idx) else {
                    continue;
                };
                if slot.io_pending {
                    let mut transferred: u32 = 0;
                    // SAFETY: `slot.pipe.0` and `slot.overlapped` remain live for non-blocking poll.
                    let ok = unsafe {
                        GetOverlappedResult(
                            slot.pipe.0,
                            slot.overlapped.as_mut(),
                            &raw mut transferred,
                            0,
                        )
                    };
                    if ok != 0 {
                        slot.io_pending = false;
                        // SAFETY: Reset manual-reset event after observing completion.
                        unsafe {
                            let _ = ResetEvent(slot.event.0);
                        }
                        slot.handle_io_completion(
                            Ok(transferred),
                            policy,
                            &mut handler,
                            &mut exit_requested,
                        )?;
                    } else {
                        let err = io::Error::last_os_error();
                        if err.raw_os_error() != Some(incomplete_raw) {
                            slot.io_pending = false;
                            // SAFETY: Reset manual-reset event after observing failed completion.
                            unsafe {
                                let _ = ResetEvent(slot.event.0);
                            }
                            slot.handle_io_completion(
                                Err(err),
                                policy,
                                &mut handler,
                                &mut exit_requested,
                            )?;
                        }
                    }
                } else {
                    slot.step_until_pending(policy, &mut handler, &mut exit_requested)?;
                }
                if exit_requested {
                    break;
                }
            }
            rr_offset = rr_offset
                .saturating_add(1)
                .checked_rem(slots.len())
                .unwrap_or(0);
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
            // (omitting `FILE_CREATE_PIPE_INSTANCE`), `FILE_FLAG_OVERLAPPED`, and
            // `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS` to block named-pipe impersonation.
            handle = unsafe {
                CreateFileW(
                    pipe_w.as_ptr(),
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
        let owned = OwnedWinHandle(handle);
        if matches!(policy, PipeSecurityPolicy::PrivilegedHelper) {
            verify_pipe_owner_privileged(owned.0)?;
        }

        // SAFETY: Creates a private manual-reset Win32 event closed by `OwnedWinHandle`.
        let ev_raw = unsafe { CreateEventW(core::ptr::null(), 1, 0, core::ptr::null()) };
        if ev_raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let event = OwnedWinHandle(ev_raw);
        let started = Instant::now();

        let mut payload = serde_json::to_vec(req)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        payload.push(b'\n');
        write_pipe_overlapped_timeout(owned.0, event.0, &payload, remaining_timeout_ms(started))?;

        let broken_pipe = i32::try_from(ERROR_BROKEN_PIPE).unwrap_or(109);
        let no_data = i32::try_from(ERROR_NO_DATA).unwrap_or(232);
        let mut line_buf = Vec::with_capacity(512);
        let mut chunk = [0_u8; PIPE_READ_CHUNK_BYTES];
        loop {
            let rem_ms = remaining_timeout_ms(started);
            let n = match read_pipe_overlapped_timeout(owned.0, event.0, &mut chunk, rem_ms) {
                Ok(n) => n,
                Err(err)
                    if err.raw_os_error() == Some(broken_pipe)
                        || err.raw_os_error() == Some(no_data) =>
                {
                    break;
                }
                Err(err) => return Err(err),
            };
            if n == 0 {
                break;
            }
            let slice = chunk.get(..n).unwrap_or(&[]);
            if let Some(nl_pos) = slice.iter().position(|&b| b == b'\n') {
                let before_nl = slice.get(..nl_pos).unwrap_or(&[]);
                if line_buf.len().saturating_add(before_nl.len()) > MAX_IPC_MESSAGE_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "IPC reply exceeded 16 KiB frame cap",
                    ));
                }
                line_buf.extend_from_slice(before_nl);
                break;
            }
            if line_buf.len().saturating_add(slice.len()) > MAX_IPC_MESSAGE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "IPC reply exceeded 16 KiB frame cap",
                ));
            }
            line_buf.extend_from_slice(slice);
        }

        serde_json::from_slice(&line_buf).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid IPC reply: {e}"),
            )
        })
    }

    pub(super) fn verify_restricted_non_admin_token_rejected_impl() -> io::Result<bool> {
        use windows_sys::Win32::Security::{
            CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, SID_AND_ATTRIBUTES,
        };

        let mut proc_token: HANDLE = core::ptr::null_mut();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `proc_token` is stack storage.
        if unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_DUPLICATE,
                &raw mut proc_token,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let proc_guard = OwnedWinHandle(proc_token);

        let admins_buf = create_well_known_sid_buf(WinBuiltinAdministratorsSid)?;
        let admins_sid: PSID = admins_buf.as_ptr().cast_mut().cast::<c_void>();
        let disable_sids = [SID_AND_ATTRIBUTES {
            Sid: admins_sid,
            Attributes: 0,
        }];
        let mut restricted: HANDLE = core::ptr::null_mut();
        // SAFETY: `proc_guard.0` is live and `disable_sids` holds one valid `WinBuiltinAdministratorsSid`.
        if unsafe {
            CreateRestrictedToken(
                proc_guard.0,
                DISABLE_MAX_PRIVILEGE,
                1,
                disable_sids.as_ptr(),
                0,
                core::ptr::null(),
                0,
                core::ptr::null(),
                &raw mut restricted,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let restricted_guard = OwnedWinHandle(restricted);
        is_token_elevated_or_system(restricted_guard.0)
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
pub fn serve_named_pipe_same_user_enforced_token_for_tests<F>(
    pipe_name: &str,
    handler: F,
) -> io::Result<()>
where
    F: FnMut(HelperRequest) -> (HelperResponse, bool),
{
    #[cfg(windows)]
    {
        platform::serve_named_pipe_impl(
            pipe_name,
            platform::PipeSecurityPolicy::SameUserEnforceTokenForTests,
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
#[must_use]
pub const fn evaluate_token_elevation_policy_for_tests(
    is_local_system: bool,
    is_elevated: bool,
    is_admin_member: bool,
) -> bool {
    #[cfg(windows)]
    {
        platform::evaluate_token_elevation_policy(is_local_system, is_elevated, is_admin_member)
    }
    #[cfg(not(windows))]
    {
        is_local_system || (is_elevated && is_admin_member)
    }
}

#[doc(hidden)]
pub fn verify_restricted_non_admin_token_rejected_for_tests() -> io::Result<bool> {
    #[cfg(windows)]
    {
        platform::verify_restricted_non_admin_token_rejected_impl()
    }
    #[cfg(not(windows))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows token check is only available on Windows",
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
