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
    use std::os::windows::io::{FromRawHandle as _, OwnedHandle};

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAce, CreateWellKnownSid,
        GetLengthSid, GetTokenInformation, InitializeAcl, InitializeSecurityDescriptor, IsValidSid,
        PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
        SetSecurityDescriptorDacl, SetSecurityDescriptorOwner, TOKEN_QUERY, TOKEN_USER, TokenUser,
        WinBuiltinAdministratorsSid, WinLocalSystemSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_FIRST_PIPE_INSTANCE,
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, FlushFileBuffers, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use super::{HelperRequest, HelperResponse, MAX_IPC_MESSAGE_BYTES, validate_pipe_name};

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

    fn current_user_sid_buf() -> io::Result<Vec<u64>> {
        let mut token: HANDLE = core::ptr::null_mut();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `token` is stack storage.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _tok_guard = OwnedWinHandle(token);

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

    fn create_restricted_pipe_instance(pipe_name: &str) -> io::Result<OwnedWinHandle> {
        let user_buf = current_user_sid_buf()?;
        // SAFETY: `user_buf` holds an initialized `TOKEN_USER` populated by `GetTokenInformation`.
        let owner_sid: PSID = unsafe { (*user_buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        let admins_buf = create_well_known_sid_buf(WinBuiltinAdministratorsSid)?;
        let admins_sid: PSID = admins_buf.as_ptr().cast_mut().cast::<c_void>();
        let system_buf = create_well_known_sid_buf(WinLocalSystemSid)?;
        let system_sid: PSID = system_buf.as_ptr().cast_mut().cast::<c_void>();

        for sid in [owner_sid, admins_sid, system_sid] {
            // SAFETY: Each `sid` points into its live buffer above.
            if unsafe { IsValidSid(sid) } == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "invalid SID while building Named Pipe DACL",
                ));
            }
        }

        // SAFETY: All three SIDs were validated by `IsValidSid`.
        let total_sid_len = unsafe {
            usize::try_from(GetLengthSid(owner_sid))
                .unwrap_or(68)
                .saturating_add(usize::try_from(GetLengthSid(admins_sid)).unwrap_or(68))
                .saturating_add(usize::try_from(GetLengthSid(system_sid)).unwrap_or(68))
        };
        let ace_overhead = core::mem::size_of::<ACCESS_ALLOWED_ACE>().saturating_mul(3);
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
        for sid in [owner_sid, admins_sid, system_sid] {
            // SAFETY: `acl_ptr` is initialized and `sid` is a valid SID.
            if unsafe { AddAccessAllowedAce(acl_ptr, ACL_REVISION, FILE_ALL_ACCESS, sid) } == 0 {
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
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                u32::try_from(MAX_IPC_MESSAGE_BYTES).unwrap_or(16_384),
                u32::try_from(MAX_IPC_MESSAGE_BYTES).unwrap_or(16_384),
                0,
                &raw const sa,
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedWinHandle(handle))
    }

    pub(super) fn serve_named_pipe_impl<F>(pipe_name: &str, mut handler: F) -> io::Result<()>
    where
        F: FnMut(HelperRequest) -> (HelperResponse, bool),
    {
        let clean = validate_pipe_name(pipe_name)?;
        let pipe = create_restricted_pipe_instance(clean)?;
        loop {
            // SAFETY: `pipe.0` is an owned server Named Pipe handle.
            let connected = unsafe { ConnectNamedPipe(pipe.0, core::ptr::null_mut()) };
            if connected == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(i32::try_from(ERROR_PIPE_CONNECTED).unwrap_or(535)) {
                    return Err(err);
                }
            }

            let mut should_exit = false;
            let mut flush_before_disconnect = false;
            let mut line_buf = Vec::with_capacity(512);
            let mut byte = [0_u8; 1];
            loop {
                let mut read_n: u32 = 0;
                // SAFETY: `pipe.0` is a connected pipe handle and `byte` is 1 writable stack byte.
                let ok = unsafe {
                    windows_sys::Win32::Storage::FileSystem::ReadFile(
                        pipe.0,
                        byte.as_mut_ptr(),
                        1,
                        &raw mut read_n,
                        core::ptr::null_mut(),
                    )
                };
                if ok == 0 || read_n == 0 {
                    break;
                }
                if byte[0] == b'\n' {
                    let resp = match HelperRequest::parse_bounded_line(&line_buf) {
                        Ok(req) => {
                            let (r, exit_now) = handler(req);
                            should_exit = exit_now;
                            r
                        }
                        Err(e) => HelperResponse::err(e.to_string()),
                    };
                    line_buf.clear();
                    if let Ok(mut wire) = serde_json::to_vec(&resp) {
                        wire.push(b'\n');
                        let mut written: u32 = 0;
                        let len_u32 = u32::try_from(wire.len()).unwrap_or(0);
                        // SAFETY: `wire` contains `len_u32` readable bytes and `pipe.0` is connected.
                        let _ = unsafe {
                            windows_sys::Win32::Storage::FileSystem::WriteFile(
                                pipe.0,
                                wire.as_ptr(),
                                len_u32,
                                &raw mut written,
                                core::ptr::null_mut(),
                            )
                        };
                    }
                    if should_exit {
                        flush_before_disconnect = true;
                        break;
                    }
                } else if line_buf.len() < MAX_IPC_MESSAGE_BYTES {
                    line_buf.push(byte[0]);
                } else {
                    let resp = HelperResponse::err("IPC request exceeded 16 KiB frame cap");
                    line_buf.clear();
                    if let Ok(mut wire) = serde_json::to_vec(&resp) {
                        wire.push(b'\n');
                        let mut written: u32 = 0;
                        let len_u32 = u32::try_from(wire.len()).unwrap_or(0);
                        // SAFETY: `wire` contains `len_u32` readable bytes and `pipe.0` is connected.
                        let _ = unsafe {
                            windows_sys::Win32::Storage::FileSystem::WriteFile(
                                pipe.0,
                                wire.as_ptr(),
                                len_u32,
                                &raw mut written,
                                core::ptr::null_mut(),
                            )
                        };
                    }
                    flush_before_disconnect = true;
                    break;
                }
            }

            if flush_before_disconnect {
                // SAFETY: `pipe.0` is an open server Named Pipe handle; drain unread reply bytes
                // before disconnecting so the client does not see ERROR_PIPE_NOT_CONNECTED (233).
                unsafe {
                    let _ = FlushFileBuffers(pipe.0);
                }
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
        req: &HelperRequest,
    ) -> io::Result<HelperResponse> {
        let clean = validate_pipe_name(pipe_name)?;
        let pipe_w = to_wide_nul(clean)?;
        let mut handle = INVALID_HANDLE_VALUE;
        for attempt in 0..40_u32 {
            // SAFETY: `pipe_w` is NUL-terminated UTF-16; opens client handle to existing Named Pipe.
            handle = unsafe {
                CreateFileW(
                    pipe_w.as_ptr(),
                    FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                    0,
                    core::ptr::null(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    core::ptr::null_mut(),
                )
            };
            if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
                break;
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(i32::try_from(ERROR_PIPE_BUSY).unwrap_or(231))
                && attempt < 39
            {
                std::thread::sleep(std::time::Duration::from_millis(5));
                continue;
            }
            return Err(err);
        }
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `handle` is an owned Win32 file/pipe handle returned by `CreateFileW`.
        let owned = unsafe { OwnedHandle::from_raw_handle(handle) };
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

/// Runs the DACL-protected Windows Named Pipe IPC loop until `UninstallPersistentBlock` or error.
pub fn serve_named_pipe<F>(pipe_name: &str, handler: F) -> io::Result<()>
where
    F: FnMut(HelperRequest) -> (HelperResponse, bool),
{
    #[cfg(windows)]
    {
        platform::serve_named_pipe_impl(pipe_name, handler)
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

/// Sends a single bounded JSON request to a running `diskrete-wfp-helper` Named Pipe server.
pub fn send_pipe_request(pipe_name: &str, req: &HelperRequest) -> io::Result<HelperResponse> {
    #[cfg(windows)]
    {
        platform::send_pipe_request_impl(pipe_name, req)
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
