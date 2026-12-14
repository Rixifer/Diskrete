//! Windows process mitigations (`SetProcessMitigationPolicy`), confined Job Objects,
//! and capability-less AppContainer (`SECURITY_CAPABILITIES`) / `CreateRestrictedToken`
//! child-spawn helpers (`bt-sys::sandbox_windows`).

use core::ffi::c_void;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::os::windows::process::{ChildExt as _, CommandExt as _};
use std::path::Path;
use std::process::{Child, Command, ExitStatus};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED, HANDLE,
    HANDLE_FLAG_INHERIT, STILL_ACTIVE, SetHandleInformation, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    CreateRestrictedToken, CreateWellKnownSid, DISABLE_MAX_PRIVILEGE, FreeSid, GetTokenInformation,
    IsTokenRestricted, PSID, SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES,
    SetTokenInformation, TOKEN_ALL_ACCESS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenIntegrityLevel,
    TokenIsAppContainer, WinLowLabelSid,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, SetInformationJobObject,
    TerminateJobObject,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::SystemServices::{
    PROCESS_MITIGATION_ASLR_POLICY, PROCESS_MITIGATION_CHILD_PROCESS_POLICY,
    PROCESS_MITIGATION_DEP_POLICY, PROCESS_MITIGATION_DYNAMIC_CODE_POLICY,
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW,
    CreateProcessW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
    GetExitCodeProcess, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    OpenProcessToken, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION, ProcessASLRPolicy,
    ProcessChildProcessPolicy, ProcessDEPPolicy, ProcessDynamicCodePolicy,
    ProcessExtensionPointDisablePolicy, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    SetProcessMitigationPolicy, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
};

use crate::sandbox::{SandboxPolicy, SandboxReport, SandboxRole, SandboxTier};

const APP_CONTAINER_NAME: &str = "org.diskrete.parser-worker";
const HRESULT_ERROR_ALREADY_EXISTS: i32 = (0x8007_0000_u32 | ERROR_ALREADY_EXISTS) as i32;

struct OwnedWinHandle(HANDLE);

// SAFETY: A Win32 kernel handle may be sent across threads and closed once on `Drop`.
unsafe impl Send for OwnedWinHandle {}

impl Drop for OwnedWinHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is a uniquely owned Win32 handle.
            unsafe {
                let _ = CloseHandle(self.0);
            }
            self.0 = core::ptr::null_mut();
        }
    }
}

struct OwnedSid(PSID);

impl Drop for OwnedSid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `CreateAppContainerProfile` or
            // `DeriveAppContainerSidFromAppContainerName` and is freed with `FreeSid`.
            unsafe {
                let _ = FreeSid(self.0);
            }
            self.0 = core::ptr::null_mut();
        }
    }
}

struct ProcThreadAttrList {
    buf: Vec<u64>,
    initialized: bool,
}

impl ProcThreadAttrList {
    fn new(attribute_count: u32) -> io::Result<Self> {
        let mut size: usize = 0;
        // SAFETY: Querying required byte size for `InitializeProcThreadAttributeList` with null buffer.
        let _ = unsafe {
            InitializeProcThreadAttributeList(
                core::ptr::null_mut(),
                attribute_count,
                0,
                &raw mut size,
            )
        };
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let words = size.div_ceil(core::mem::size_of::<u64>()).max(1);
        let mut buf = vec![0_u64; words];
        // SAFETY: `buf` is 8-byte aligned and provides at least `size` writable bytes.
        let ok = unsafe {
            InitializeProcThreadAttributeList(
                buf.as_mut_ptr().cast::<c_void>(),
                attribute_count,
                0,
                &raw mut size,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            buf,
            initialized: true,
        })
    }

    fn as_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buf.as_mut_ptr().cast::<c_void>()
    }

    fn update(&mut self, attribute: usize, value: *const c_void, cb_size: usize) -> io::Result<()> {
        // SAFETY: `self.buf` holds an initialized `PROC_THREAD_ATTRIBUTE_LIST` and `value` points
        // to valid attribute payload of `cb_size` bytes that outlives the `CreateProcess*` call.
        let ok = unsafe {
            UpdateProcThreadAttribute(
                self.as_ptr(),
                0,
                attribute,
                value,
                cb_size,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for ProcThreadAttrList {
    fn drop(&mut self) {
        if self.initialized {
            // SAFETY: `self.buf` was initialized via `InitializeProcThreadAttributeList`.
            unsafe { DeleteProcThreadAttributeList(self.as_ptr()) };
            self.initialized = false;
        }
    }
}

/// RAII Win32 Job Object enforcing `KILL_ON_JOB_CLOSE`, UI restrictions, and optional
/// single-process (`ActiveProcessLimit = 1`) containment.
pub struct ConfinedJobObject {
    handle: HANDLE,
}

// SAFETY: A Win32 Job Object `HANDLE` can be sent across threads and closed once on `Drop`.
unsafe impl Send for ConfinedJobObject {}
// SAFETY: `TerminateJobObject` / `AssignProcessToJobObject` operate safely on an immutable handle.
unsafe impl Sync for ConfinedJobObject {}

impl ConfinedJobObject {
    /// Creates a confined Job Object enforcing `KILL_ON_JOB_CLOSE`, basic UI isolation,
    /// and `ActiveProcessLimit = 1` when `!allow_child_exec`.
    pub fn new(allow_child_exec: bool) -> io::Result<Self> {
        // SAFETY: Null security attributes and unnamed job object are valid Win32 parameters.
        let job = unsafe { CreateJobObjectW(core::ptr::null(), core::ptr::null()) };
        if job.is_null() {
            return Err(io::Error::last_os_error());
        }
        let guard = OwnedWinHandle(job);

        // SAFETY: `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` is a plain C struct; zero-init is valid.
        let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { core::mem::zeroed() };
        ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if !allow_child_exec {
            ext.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            ext.BasicLimitInformation.ActiveProcessLimit = 1;
        }
        let ext_len = u32::try_from(core::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
            .unwrap_or(144);
        // SAFETY: `guard.0` is an owned Job Object handle and `ext` is valid stack storage.
        let ok_ext = unsafe {
            SetInformationJobObject(
                guard.0,
                JobObjectExtendedLimitInformation,
                (&raw const ext).cast(),
                ext_len,
            )
        };
        if ok_ext == 0 {
            return Err(io::Error::last_os_error());
        }

        let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: JOB_OBJECT_UILIMIT_DESKTOP
                | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                | JOB_OBJECT_UILIMIT_EXITWINDOWS
                | JOB_OBJECT_UILIMIT_GLOBALATOMS
                | JOB_OBJECT_UILIMIT_HANDLES
                | JOB_OBJECT_UILIMIT_READCLIPBOARD
                | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                | JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
        };
        let ui_len =
            u32::try_from(core::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>()).unwrap_or(4);
        // SAFETY: `guard.0` is an owned Job Object handle and `ui` is valid stack storage.
        let ok_ui = unsafe {
            SetInformationJobObject(
                guard.0,
                JobObjectBasicUIRestrictions,
                (&raw const ui).cast(),
                ui_len,
            )
        };
        if ok_ui == 0 {
            return Err(io::Error::last_os_error());
        }

        let handle = guard.0;
        core::mem::forget(guard);
        Ok(Self { handle })
    }

    /// Assigns a live Win32 process handle to this confined Job Object.
    ///
    /// # Safety
    /// `process_handle` must be a valid Win32 process `HANDLE` with `PROCESS_SET_QUOTA` and
    /// `PROCESS_TERMINATE` access rights.
    pub unsafe fn assign_process_handle(&self, process_handle: HANDLE) -> io::Result<()> {
        // SAFETY: `self.handle` is a live Job Object and caller guarantees `process_handle`
        // is a valid Win32 process handle.
        let ok = unsafe { AssignProcessToJobObject(self.handle, process_handle) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Assigns a spawned `std::process::Child` to this confined Job Object.
    pub fn assign_child(&self, child: &Child) -> io::Result<()> {
        // SAFETY: `child.as_raw_handle()` returns a live Win32 process handle owned by `child`.
        unsafe { self.assign_process_handle(child.as_raw_handle()) }
    }

    /// Terminates every process inside the Job Object with `exit_code`.
    pub fn terminate(&self, exit_code: u32) -> io::Result<()> {
        // SAFETY: `self.handle` is a valid owned Job Object handle.
        let ok = unsafe { TerminateJobObject(self.handle, exit_code) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for ConfinedJobObject {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle` is uniquely owned and `KILL_ON_JOB_CLOSE` kills any remaining
            // processes in the job when closed.
            unsafe {
                let _ = CloseHandle(self.handle);
            }
            self.handle = core::ptr::null_mut();
        }
    }
}

fn to_wide_nul(s: &OsStr) -> io::Result<Vec<u16>> {
    let mut wide: Vec<u16> = s.encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Win32 string contains interior NUL",
        ));
    }
    wide.push(0);
    Ok(wide)
}

fn is_already_enforced_or_unsupported(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error().and_then(|c| u32::try_from(c).ok()),
        Some(ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER)
    )
}

/// Applies Windows process mitigation policies (`DEP`, `ASLR`, `DynamicCode`/ACG,
/// `ExtensionPointDisable`, and `ChildProcessCreation` block for non-exec roles).
pub(crate) fn apply_windows_sandbox(policy: &SandboxPolicy) -> io::Result<SandboxReport> {
    let mut details: Vec<String> = Vec::new();
    let mut core_ok = true;
    let mut child_block_applied = false;

    // 1. DEP (64-bit Windows always enables permanent DEP and often returns ERROR_NOT_SUPPORTED).
    let mut dep = PROCESS_MITIGATION_DEP_POLICY::default();
    dep.Anonymous.Flags = 0x3; // Enable | DisableAtlThunkEmulation
    dep.Permanent = true;
    // SAFETY: `dep` is valid stack storage matching `PROCESS_MITIGATION_DEP_POLICY`.
    let dep_ok = unsafe {
        SetProcessMitigationPolicy(
            ProcessDEPPolicy,
            (&raw const dep).cast(),
            core::mem::size_of::<PROCESS_MITIGATION_DEP_POLICY>(),
        )
    };
    if dep_ok != 0 {
        details.push("dep=ok".to_owned());
    } else {
        let err = io::Error::last_os_error();
        if is_already_enforced_or_unsupported(&err) {
            details.push("dep=native64".to_owned());
        } else {
            core_ok = false;
            details.push(format!("dep_err={err}"));
        }
    }

    // 2. ASLR (bottom-up + high-entropy + disallow stripped images, falling back without stripped).
    let mut aslr = PROCESS_MITIGATION_ASLR_POLICY::default();
    aslr.Anonymous.Flags = 0xD; // EnableBottomUpRandomization | EnableHighEntropy | DisallowStrippedImages
    // SAFETY: `aslr` is valid stack storage matching `PROCESS_MITIGATION_ASLR_POLICY`.
    let aslr_strict_ok = unsafe {
        SetProcessMitigationPolicy(
            ProcessASLRPolicy,
            (&raw const aslr).cast(),
            core::mem::size_of::<PROCESS_MITIGATION_ASLR_POLICY>(),
        )
    };
    if aslr_strict_ok != 0 {
        details.push("aslr=strict".to_owned());
    } else {
        aslr.Anonymous.Flags = 0x5; // EnableBottomUpRandomization | EnableHighEntropy
        // SAFETY: `aslr` is valid stack storage matching `PROCESS_MITIGATION_ASLR_POLICY`.
        let aslr_ok = unsafe {
            SetProcessMitigationPolicy(
                ProcessASLRPolicy,
                (&raw const aslr).cast(),
                core::mem::size_of::<PROCESS_MITIGATION_ASLR_POLICY>(),
            )
        };
        if aslr_ok != 0 {
            details.push("aslr=high_entropy".to_owned());
        } else {
            let err = io::Error::last_os_error();
            if is_already_enforced_or_unsupported(&err) {
                details.push("aslr=default".to_owned());
            } else {
                core_ok = false;
                details.push(format!("aslr_err={err}"));
            }
        }
    }

    // 3. Dynamic code (ACG) where supported on the host process.
    let mut acg = PROCESS_MITIGATION_DYNAMIC_CODE_POLICY::default();
    acg.Anonymous.Flags = 0x1; // ProhibitDynamicCode
    // SAFETY: `acg` is valid stack storage matching `PROCESS_MITIGATION_DYNAMIC_CODE_POLICY`.
    let acg_ok = unsafe {
        SetProcessMitigationPolicy(
            ProcessDynamicCodePolicy,
            (&raw const acg).cast(),
            core::mem::size_of::<PROCESS_MITIGATION_DYNAMIC_CODE_POLICY>(),
        )
    };
    if acg_ok != 0 {
        details.push("acg=ok".to_owned());
    } else {
        let err = io::Error::last_os_error();
        details.push(format!("acg=skipped({err})"));
    }

    // 4. Disable legacy Win32 extension points.
    let mut ext = PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY::default();
    ext.Anonymous.Flags = 0x1; // DisableExtensionPoints
    // SAFETY: `ext` is valid stack storage matching `PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY`.
    let ext_ok = unsafe {
        SetProcessMitigationPolicy(
            ProcessExtensionPointDisablePolicy,
            (&raw const ext).cast(),
            core::mem::size_of::<PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY>(),
        )
    };
    if ext_ok != 0 {
        details.push("ext_disable=ok".to_owned());
    } else {
        let err = io::Error::last_os_error();
        if !is_already_enforced_or_unsupported(&err) {
            core_ok = false;
        }
        details.push(format!("ext_disable_err={err}"));
    }

    // 5. Block child process creation for `ParserWorker` and `Engine` (not `ExecLauncher`).
    let want_child_block = !policy.allow_child_exec
        && matches!(policy.role, SandboxRole::ParserWorker | SandboxRole::Engine);
    if want_child_block {
        let mut child_pol = PROCESS_MITIGATION_CHILD_PROCESS_POLICY::default();
        child_pol.Anonymous.Flags = 0x1; // NoChildProcessCreation
        // SAFETY: `child_pol` is valid stack storage matching `PROCESS_MITIGATION_CHILD_PROCESS_POLICY`.
        let cp_ok = unsafe {
            SetProcessMitigationPolicy(
                ProcessChildProcessPolicy,
                (&raw const child_pol).cast(),
                core::mem::size_of::<PROCESS_MITIGATION_CHILD_PROCESS_POLICY>(),
            )
        };
        if cp_ok != 0 {
            child_block_applied = true;
            details.push("no_child_proc=ok".to_owned());
        } else {
            let err = io::Error::last_os_error();
            core_ok = false;
            details.push(format!("no_child_proc_err={err}"));
        }
    } else {
        details.push("no_child_proc=disabled_for_role".to_owned());
    }

    let (is_app_container, is_restricted_token) = query_current_process_token_isolation();
    let restricted_token_or_lpac = is_app_container || is_restricted_token;
    if policy.role == SandboxRole::ParserWorker {
        if is_app_container {
            details.push("token=appcontainer".to_owned());
        } else if is_restricted_token {
            details.push("token=restricted".to_owned());
        } else {
            details.push("token=unrestricted".to_owned());
        }
    }

    let tier = if policy.role == SandboxRole::ParserWorker {
        // ParserWorker requires true OS token isolation (AppContainer) to claim `Enforced`;
        // process mitigations alone or a restricted-token fallback cap the tier at `BestEffort`.
        if core_ok && (!want_child_block || child_block_applied) && is_app_container {
            SandboxTier::Enforced
        } else if core_ok || child_block_applied || restricted_token_or_lpac {
            SandboxTier::BestEffort
        } else {
            SandboxTier::Degraded
        }
    } else if core_ok && (!want_child_block || child_block_applied) {
        SandboxTier::Enforced
    } else if core_ok || child_block_applied {
        SandboxTier::BestEffort
    } else {
        SandboxTier::Degraded
    };

    if policy.fail_closed && tier == SandboxTier::Degraded {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "fail-closed Windows mitigations degraded: {}",
                details.join("; ")
            ),
        ));
    }
    if policy.fail_closed && want_child_block && !child_block_applied {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "fail-closed ProcessChildProcessPolicy failed: {}",
                details.join("; ")
            ),
        ));
    }

    Ok(SandboxReport {
        role: policy.role,
        tier,
        landlock_abi: None,
        seccomp_mode: None,
        job_object_applied: false,
        mitigations_applied: core_ok,
        restricted_token_or_lpac,
        seatbelt_applied: false,
        detail: details.join("; "),
    })
}

fn query_current_process_token_isolation() -> (bool, bool) {
    let mut token: HANDLE = core::ptr::null_mut();
    // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `token` receives an owned token handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
        return (false, false);
    }
    let token_guard = OwnedWinHandle(token);

    let mut is_ac: u32 = 0;
    let mut ret_len: u32 = 0;
    // SAFETY: `token_guard.0` is a valid queried token handle and `is_ac` is 4-byte stack storage.
    let ac_ok = unsafe {
        GetTokenInformation(
            token_guard.0,
            TokenIsAppContainer,
            (&raw mut is_ac).cast::<c_void>(),
            u32::try_from(core::mem::size_of::<u32>()).unwrap_or(4),
            &raw mut ret_len,
        )
    };
    let is_app_container = ac_ok != 0 && is_ac != 0;

    // SAFETY: `token_guard.0` is a valid token handle.
    let is_restricted = unsafe { IsTokenRestricted(token_guard.0) } != 0;
    (is_app_container, is_restricted)
}

/// Spawns `cmd` suspended inside a [`ConfinedJobObject`] and resumes its main thread.
pub(crate) fn spawn_windows_confined_child(
    cmd: &mut Command,
    policy: &SandboxPolicy,
) -> io::Result<(Child, ConfinedJobObject, SandboxReport)> {
    let job = ConfinedJobObject::new(policy.allow_child_exec)?;
    cmd.creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED);
    let mut child = cmd.spawn()?;

    let setup = job.assign_child(&child).and_then(|()| {
        let thread = child.main_thread_handle();
        // SAFETY: `thread` is the live primary thread handle borrowed from `child`.
        let prev = unsafe { ResumeThread(thread.as_raw_handle()) };
        if prev == u32::MAX {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    });
    if let Err(err) = setup {
        let _ = job.terminate(1);
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }

    let tier = if policy.role == SandboxRole::ExecLauncher {
        SandboxTier::Enforced
    } else {
        SandboxTier::BestEffort
    };
    let report = SandboxReport {
        role: policy.role,
        tier,
        landlock_abi: None,
        seccomp_mode: None,
        job_object_applied: true,
        mitigations_applied: false,
        restricted_token_or_lpac: false,
        seatbelt_applied: false,
        detail: "job_object=applied".to_owned(),
    };
    Ok((child, job, report))
}

/// Handle to a Windows worker spawned with capability-less AppContainer (`SECURITY_CAPABILITIES`)
/// or `CreateRestrictedToken` inside a confined Job Object.
pub struct WindowsRestrictedChild {
    process: OwnedWinHandle,
    job: ConfinedJobObject,
    pub pid: u32,
    pub stdin: Option<File>,
    pub stdout: Option<File>,
    pub stderr: Option<File>,
    pub report: SandboxReport,
}

impl WindowsRestrictedChild {
    /// Non-blocking check for child exit status.
    pub fn try_wait(&self) -> io::Result<Option<ExitStatus>> {
        use std::os::windows::process::ExitStatusExt as _;
        // SAFETY: `self.process.0` is an owned live process handle.
        let wait_rc = unsafe { WaitForSingleObject(self.process.0, 0) };
        if wait_rc == WAIT_TIMEOUT {
            return Ok(None);
        }
        if wait_rc != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }
        let mut code: u32 = 0;
        // SAFETY: `self.process.0` is a signaled process handle and `code` is writable stack storage.
        if unsafe { GetExitCodeProcess(self.process.0, &raw mut code) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if code == STILL_ACTIVE as u32 {
            return Ok(None);
        }
        Ok(Some(ExitStatus::from_raw(code)))
    }

    /// Waits for the confined worker process to terminate and returns its [`ExitStatus`].
    pub fn wait(&self) -> io::Result<ExitStatus> {
        use std::os::windows::process::ExitStatusExt as _;
        // SAFETY: `self.process.0` is an owned live process handle; `u32::MAX` is `INFINITE`.
        let wait_rc = unsafe { WaitForSingleObject(self.process.0, u32::MAX) };
        if wait_rc != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }
        let mut code: u32 = 0;
        // SAFETY: `self.process.0` is signaled and `code` is writable stack storage.
        if unsafe { GetExitCodeProcess(self.process.0, &raw mut code) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _ = self.job.terminate(code);
        Ok(ExitStatus::from_raw(code))
    }

    /// Force-terminates the worker process and its Job Object.
    pub fn terminate(&self, exit_code: u32) -> io::Result<()> {
        self.job.terminate(exit_code)
    }
}

fn quote_win32_command_line(program: &Path, args: &[&OsStr]) -> io::Result<Vec<u16>> {
    let mut cmdline = OsString::new();
    append_win32_arg(&mut cmdline, program.as_os_str());
    for arg in args {
        cmdline.push(" ");
        append_win32_arg(&mut cmdline, arg);
    }
    to_wide_nul(&cmdline)
}

fn append_win32_arg(dst: &mut OsString, arg: &OsStr) {
    let s = arg.to_string_lossy();
    let needs_quotes = s.is_empty() || s.chars().any(|c| c == ' ' || c == '\t' || c == '"');
    if !needs_quotes {
        dst.push(arg);
        return;
    }
    dst.push("\"");
    let mut backslashes = 0_usize;
    for ch in s.chars() {
        if ch == '\\' {
            backslashes = backslashes.saturating_add(1);
        } else if ch == '"' {
            for _ in 0..backslashes.saturating_mul(2).saturating_add(1) {
                dst.push("\\");
            }
            dst.push("\"");
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                dst.push("\\");
            }
            backslashes = 0;
            let mut buf = [0_u8; 4];
            dst.push(ch.encode_utf8(&mut buf));
        }
    }
    for _ in 0..backslashes.saturating_mul(2) {
        dst.push("\\");
    }
    dst.push("\"");
}

fn derive_or_create_app_container_sid() -> io::Result<OwnedSid> {
    let name_w = to_wide_nul(OsStr::new(APP_CONTAINER_NAME))?;
    let disp_w = to_wide_nul(OsStr::new("Diskrete Parser Worker"))?;
    let mut sid: PSID = core::ptr::null_mut();

    // SAFETY: `name_w` and `disp_w` are NUL-terminated UTF-16 strings; `sid` receives an
    // AppContainer SID freed via `FreeSid` by `OwnedSid`.
    let hr = unsafe {
        CreateAppContainerProfile(
            name_w.as_ptr(),
            disp_w.as_ptr(),
            disp_w.as_ptr(),
            core::ptr::null(),
            0,
            &raw mut sid,
        )
    };
    if hr >= 0 && !sid.is_null() {
        return Ok(OwnedSid(sid));
    }
    if hr == HRESULT_ERROR_ALREADY_EXISTS {
        // SAFETY: `name_w` is NUL-terminated UTF-16; `sid` receives the derived SID freed via `FreeSid`.
        let hr2 =
            unsafe { DeriveAppContainerSidFromAppContainerName(name_w.as_ptr(), &raw mut sid) };
        if hr2 >= 0 && !sid.is_null() {
            return Ok(OwnedSid(sid));
        }
        return Err(io::Error::from_raw_os_error(hr2));
    }
    Err(io::Error::from_raw_os_error(hr))
}

fn create_inheritable_pipe() -> io::Result<(File, OwnedWinHandle)> {
    let mut read_h: HANDLE = core::ptr::null_mut();
    let mut write_h: HANDLE = core::ptr::null_mut();
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(core::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(24),
        lpSecurityDescriptor: core::ptr::null_mut(),
        bInheritHandle: 1,
    };
    // SAFETY: Stack pointers `read_h`, `write_h`, and `sa` are valid for `CreatePipe`.
    if unsafe { CreatePipe(&raw mut read_h, &raw mut write_h, &raw const sa, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let read_guard = OwnedWinHandle(read_h);
    let write_guard = OwnedWinHandle(write_h);
    // Keep the read end non-inheritable so only the write end enters the child handle list.
    // SAFETY: `read_guard.0` is a valid pipe handle.
    if unsafe { SetHandleInformation(read_guard.0, HANDLE_FLAG_INHERIT, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `read_guard.0` is an owned pipe read handle transferred to `OwnedHandle` -> `File`.
    let owned_read = unsafe { OwnedHandle::from_raw_handle(read_guard.0) };
    core::mem::forget(read_guard);
    Ok((File::from(owned_read), write_guard))
}

fn create_inheritable_stdin_pipe() -> io::Result<(OwnedWinHandle, File)> {
    let mut read_h: HANDLE = core::ptr::null_mut();
    let mut write_h: HANDLE = core::ptr::null_mut();
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(core::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(24),
        lpSecurityDescriptor: core::ptr::null_mut(),
        bInheritHandle: 1,
    };
    // SAFETY: Stack pointers `read_h`, `write_h`, and `sa` are valid for `CreatePipe`.
    if unsafe { CreatePipe(&raw mut read_h, &raw mut write_h, &raw const sa, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let read_guard = OwnedWinHandle(read_h);
    let write_guard = OwnedWinHandle(write_h);
    // Keep the parent's write end non-inheritable so only the child's read end is inherited.
    // SAFETY: `write_guard.0` is a valid pipe handle.
    if unsafe { SetHandleInformation(write_guard.0, HANDLE_FLAG_INHERIT, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `write_guard.0` is an owned pipe write handle transferred to `OwnedHandle` -> `File`.
    let owned_write = unsafe { OwnedHandle::from_raw_handle(write_guard.0) };
    core::mem::forget(write_guard);
    Ok((read_guard, File::from(owned_write)))
}

fn build_minimal_windows_env_block() -> Option<Vec<u16>> {
    let mut entries: Vec<(String, OsString)> = Vec::new();
    for key in ["SYSTEMROOT", "SystemRoot", "WINDIR", "windir", "PATH"] {
        if let Some(val) = std::env::var_os(key)
            && !entries
                .iter()
                .any(|(existing, _)| existing.eq_ignore_ascii_case(key))
        {
            entries.push((key.to_owned(), val));
        }
    }
    if entries.is_empty() {
        return None;
    }
    let mut block: Vec<u16> = Vec::new();
    for (k, v) in entries {
        let mut pair = OsString::from(k);
        pair.push("=");
        pair.push(v);
        let wide: Vec<u16> = pair.encode_wide().collect();
        if wide.contains(&0) {
            continue;
        }
        block.extend_from_slice(&wide);
        block.push(0);
    }
    if block.is_empty() {
        return None;
    }
    block.push(0);
    Some(block)
}

#[repr(C)]
struct MandatoryLabelBuf {
    label: TOKEN_MANDATORY_LABEL,
    sid: [u64; 16],
}

fn apply_low_integrity_label(token: HANDLE, fail_closed: bool) -> io::Result<bool> {
    const SE_GROUP_INTEGRITY_FLAG: u32 = 0x0000_0020;

    let mut buf = MandatoryLabelBuf {
        label: TOKEN_MANDATORY_LABEL {
            Label: SID_AND_ATTRIBUTES {
                Sid: core::ptr::null_mut(),
                Attributes: SE_GROUP_INTEGRITY_FLAG,
            },
        },
        sid: [0_u64; 16],
    };
    let mut sid_len: u32 = u32::try_from(core::mem::size_of_val(&buf.sid)).unwrap_or(128);
    let buf_ptr: *mut MandatoryLabelBuf = &raw mut buf;
    // SAFETY: `buf_ptr` points to live stack `MandatoryLabelBuf`; `buf.sid` provides 128 bytes
    // of 8-byte aligned storage for `WinLowLabelSid`.
    let sid_ptr = unsafe { (&raw mut (*buf_ptr).sid).cast::<c_void>() };
    // SAFETY: `sid_ptr` provides `sid_len` writable bytes for `CreateWellKnownSid`.
    if unsafe {
        CreateWellKnownSid(
            WinLowLabelSid,
            core::ptr::null_mut(),
            sid_ptr,
            &raw mut sid_len,
        )
    } == 0
    {
        let err = io::Error::last_os_error();
        if fail_closed {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("fail-closed CreateWellKnownSid(WinLowLabelSid) failed: {err}"),
            ));
        }
        return Ok(false);
    }

    // SAFETY: `buf_ptr` points to live stack `MandatoryLabelBuf` and `sid_ptr` points to
    // `buf.sid` inside that same contiguous `#[repr(C)]` allocation.
    unsafe {
        (*buf_ptr).label.Label.Sid = sid_ptr;
    }
    let header_len = u32::try_from(core::mem::offset_of!(MandatoryLabelBuf, sid)).unwrap_or(16);
    let tml_len = header_len.saturating_add(sid_len);
    let total_cap = u32::try_from(core::mem::size_of::<MandatoryLabelBuf>()).unwrap_or(144);
    if tml_len > total_cap {
        let err = io::Error::new(
            io::ErrorKind::InvalidData,
            "WinLowLabelSid exceeded MandatoryLabelBuf capacity",
        );
        if fail_closed {
            return Err(err);
        }
        return Ok(false);
    }

    // SAFETY: `token` is the target Win32 token handle and `buf_ptr` points to a single
    // contiguous `#[repr(C)]` `TOKEN_MANDATORY_LABEL` + SID buffer of `tml_len` bytes whose
    // `Label.Sid` points into `buf.sid`.
    if unsafe {
        SetTokenInformation(
            token,
            TokenIntegrityLevel,
            buf_ptr.cast_const().cast::<c_void>(),
            tml_len,
        )
    } == 0
    {
        let err = io::Error::last_os_error();
        if fail_closed {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("fail-closed SetTokenInformation(TokenIntegrityLevel) failed: {err}"),
            ));
        }
        return Ok(false);
    }

    Ok(true)
}

fn create_restricted_primary_token(fail_closed: bool) -> io::Result<(OwnedWinHandle, bool)> {
    let mut cur_token: HANDLE = core::ptr::null_mut();
    // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `cur_token` is stack storage.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &raw mut cur_token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let cur_guard = OwnedWinHandle(cur_token);
    let mut restricted: HANDLE = core::ptr::null_mut();
    // SAFETY: `cur_guard.0` is a live process token; `DISABLE_MAX_PRIVILEGE` strips privileges.
    if unsafe {
        CreateRestrictedToken(
            cur_guard.0,
            DISABLE_MAX_PRIVILEGE,
            0,
            core::ptr::null(),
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

    // Lower token mandatory integrity level to Low Integrity (`S-1-16-4096`) so the fallback
    // restricted worker cannot write to Medium-integrity user files, registry, or windows.
    let low_integrity = apply_low_integrity_label(restricted_guard.0, fail_closed)?;
    Ok((restricted_guard, low_integrity))
}

/// Spawns `program` as a Windows worker confined by a [`ConfinedJobObject`] plus either a
/// capability-less AppContainer (`SECURITY_CAPABILITIES` with zero network capability) or,
/// when unpackaged binary ACLs reject AppContainer launch, a Low-Integrity `CreateRestrictedToken`.
pub fn spawn_windows_restricted_worker(
    program: &Path,
    args: &[&OsStr],
    current_dir: Option<&Path>,
    policy: &SandboxPolicy,
) -> io::Result<WindowsRestrictedChild> {
    let job = ConfinedJobObject::new(policy.allow_child_exec)?;
    let app_w = to_wide_nul(program.as_os_str())?;
    let mut cmd_w = quote_win32_command_line(program, args)?;
    let dir_w = current_dir
        .map(|d| to_wide_nul(d.as_os_str()))
        .transpose()?;
    let dir_ptr = dir_w.as_ref().map_or(core::ptr::null(), |v| v.as_ptr());
    let mut env_block = build_minimal_windows_env_block();
    let (env_ptr, env_flag) = match env_block.as_mut() {
        Some(buf) => (
            buf.as_mut_ptr().cast::<c_void>(),
            CREATE_UNICODE_ENVIRONMENT,
        ),
        None => (core::ptr::null_mut(), 0),
    };

    let (stdin_read, stdin_write) = create_inheritable_stdin_pipe()?;
    let (stdout_read, stdout_write) = create_inheritable_pipe()?;
    let (stderr_read, stderr_write) = create_inheritable_pipe()?;
    let inherit_handles = [stdin_read.0, stdout_write.0, stderr_write.0];

    let mut pi = PROCESS_INFORMATION::default();
    let mut used_lpac = false;
    let mut low_integrity_fallback = false;
    let mut lpac_fallback_reason: Option<io::Error> = None;

    if !policy.allow_network
        && let Ok(app_sid) = derive_or_create_app_container_sid()
    {
        let sec_caps = SECURITY_CAPABILITIES {
            AppContainerSid: app_sid.0,
            Capabilities: core::ptr::null_mut(),
            CapabilityCount: 0,
            Reserved: 0,
        };
        let mut attr_list = ProcThreadAttrList::new(2)?;
        attr_list.update(
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            inherit_handles.as_ptr().cast(),
            core::mem::size_of_val(&inherit_handles),
        )?;
        attr_list.update(
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
            (&raw const sec_caps).cast(),
            core::mem::size_of::<SECURITY_CAPABILITIES>(),
        )?;

        let mut si = STARTUPINFOEXW::default();
        si.StartupInfo.cb = u32::try_from(core::mem::size_of::<STARTUPINFOEXW>()).unwrap_or(112);
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = stdin_read.0;
        si.StartupInfo.hStdOutput = stdout_write.0;
        si.StartupInfo.hStdError = stderr_write.0;
        si.lpAttributeList = attr_list.as_ptr();

        // SAFETY: `app_w`, `cmd_w`, `dir_ptr`, `env_ptr`, `si`, `attr_list`, and `pi` are all
        // valid and live across `CreateProcessW` with `CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT`.
        let ok = unsafe {
            CreateProcessW(
                app_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                1,
                CREATE_NO_WINDOW | CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | env_flag,
                env_ptr,
                dir_ptr,
                &raw const si.StartupInfo,
                &raw mut pi,
            )
        };
        if ok != 0 {
            used_lpac = true;
        } else {
            // Unpackaged executables in dev/CI often lack `ALL APPLICATION PACKAGES` RX ACLs;
            // fall back to Low-Integrity `CreateRestrictedToken` when AppContainer launch fails.
            lpac_fallback_reason = Some(io::Error::last_os_error());
        }
    }

    if !used_lpac {
        let (restricted_token, low_il) = create_restricted_primary_token(policy.fail_closed)?;
        low_integrity_fallback = low_il;
        let mut attr_list = ProcThreadAttrList::new(1)?;
        attr_list.update(
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            inherit_handles.as_ptr().cast(),
            core::mem::size_of_val(&inherit_handles),
        )?;
        let mut si = STARTUPINFOEXW::default();
        si.StartupInfo.cb = u32::try_from(core::mem::size_of::<STARTUPINFOEXW>()).unwrap_or(112);
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = stdin_read.0;
        si.StartupInfo.hStdOutput = stdout_write.0;
        si.StartupInfo.hStdError = stderr_write.0;
        si.lpAttributeList = attr_list.as_ptr();

        // SAFETY: `restricted_token.0` is a valid primary restricted token and `si` / `cmd_w` /
        // `env_ptr` / `pi` remain live across synchronous `CreateProcessAsUserW`.
        let ok = unsafe {
            CreateProcessAsUserW(
                restricted_token.0,
                app_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                1,
                CREATE_NO_WINDOW | CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | env_flag,
                env_ptr,
                dir_ptr,
                &raw const si.StartupInfo,
                &raw mut pi,
            )
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            return Err(err);
        }
    }

    // Close parent's copies of child pipe ends immediately so EOF is observed on exit.
    drop(stdin_read);
    drop(stdout_write);
    drop(stderr_write);

    let proc_handle = OwnedWinHandle(pi.hProcess);
    let thread_handle = OwnedWinHandle(pi.hThread);

    // SAFETY: `proc_handle.0` is the live Win32 process handle returned by `CreateProcess*`.
    if let Err(err) = unsafe { job.assign_process_handle(proc_handle.0) } {
        // Terminate the suspended child directly since it was never assigned to `job`.
        // SAFETY: `proc_handle.0` is an owned live process handle.
        unsafe {
            let _ = TerminateProcess(proc_handle.0, 1);
        }
        let _ = job.terminate(1);
        return Err(err);
    }
    // SAFETY: `thread_handle.0` is the live primary thread handle of the suspended child.
    let prev_suspend = unsafe { ResumeThread(thread_handle.0) };
    if prev_suspend == u32::MAX {
        let err = io::Error::last_os_error();
        // SAFETY: `proc_handle.0` is an owned live process handle.
        unsafe {
            let _ = TerminateProcess(proc_handle.0, 1);
        }
        let _ = job.terminate(1);
        return Err(err);
    }

    let il_tag = if low_integrity_fallback {
        "restricted_token_low_il"
    } else {
        "restricted_token"
    };
    let (tier, detail) = if used_lpac {
        (
            SandboxTier::Enforced,
            "job_object=applied; token=appcontainer_zero_caps".to_owned(),
        )
    } else if let Some(err) = lpac_fallback_reason {
        (
            SandboxTier::BestEffort,
            format!("job_object=applied; token={il_tag} (appcontainer_fallback={err})"),
        )
    } else {
        (
            SandboxTier::BestEffort,
            format!("job_object=applied; token={il_tag}"),
        )
    };

    Ok(WindowsRestrictedChild {
        process: proc_handle,
        job,
        pid: pi.dwProcessId,
        stdin: Some(stdin_write),
        stdout: Some(stdout_read),
        stderr: Some(stderr_read),
        report: SandboxReport {
            role: policy.role,
            tier,
            landlock_abi: None,
            seccomp_mode: None,
            job_object_applied: true,
            mitigations_applied: false,
            restricted_token_or_lpac: true,
            seatbelt_applied: false,
            detail,
        },
    })
}

#[cfg(all(test, not(miri)))]
mod tests {
    use windows_sys::Win32::Security::EqualSid;

    use super::*;

    #[test]
    fn mandatory_label_buf_is_contiguous_and_applies_low_integrity_or_fails_closed() {
        assert_eq!(core::mem::offset_of!(MandatoryLabelBuf, label), 0);
        assert_eq!(
            core::mem::offset_of!(MandatoryLabelBuf, sid),
            core::mem::size_of::<TOKEN_MANDATORY_LABEL>()
        );

        let (token_guard, low_il) = create_restricted_primary_token(true)
            .unwrap_or_else(|e| panic!("create_restricted_primary_token(true) failed: {e}"));
        assert!(low_il, "fail-closed restricted token must apply Low IL");

        // Verify via GetTokenInformation(TokenIntegrityLevel) that the token SID is WinLowLabelSid.
        let mut needed: u32 = 0;
        // SAFETY: Query required buffer size with null output pointer.
        let _ = unsafe {
            GetTokenInformation(
                token_guard.0,
                TokenIntegrityLevel,
                core::ptr::null_mut(),
                0,
                &raw mut needed,
            )
        };
        assert!(
            needed >= u32::try_from(core::mem::size_of::<TOKEN_MANDATORY_LABEL>()).unwrap_or(16)
        );
        let mut info_buf = vec![0_u64; usize::try_from(needed).unwrap_or(32).div_ceil(8).max(1)];
        let cap = u32::try_from(info_buf.len().saturating_mul(8)).unwrap_or(256);
        // SAFETY: `token_guard.0` is live and `info_buf` has `cap` writable bytes.
        let ok = unsafe {
            GetTokenInformation(
                token_guard.0,
                TokenIntegrityLevel,
                info_buf.as_mut_ptr().cast::<c_void>(),
                cap,
                &raw mut needed,
            )
        };
        assert_ne!(ok, 0, "GetTokenInformation(TokenIntegrityLevel) failed");
        // SAFETY: `info_buf` holds an initialized `TOKEN_MANDATORY_LABEL` from `GetTokenInformation`.
        let actual_sid = unsafe {
            (*info_buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>())
                .Label
                .Sid
        };

        let mut expected_sid = [0_u64; 16];
        let mut expected_len: u32 = 128;
        // SAFETY: `expected_sid` provides 128 writable bytes for `WinLowLabelSid`.
        let sid_ok = unsafe {
            CreateWellKnownSid(
                WinLowLabelSid,
                core::ptr::null_mut(),
                expected_sid.as_mut_ptr().cast::<c_void>(),
                &raw mut expected_len,
            )
        };
        assert_ne!(sid_ok, 0);
        // SAFETY: Both `actual_sid` and `expected_sid` are valid SIDs for the duration of the call.
        let sids_equal = unsafe {
            EqualSid(
                actual_sid,
                expected_sid.as_ptr().cast_mut().cast::<c_void>(),
            )
        };
        assert_ne!(
            sids_equal, 0,
            "restricted token integrity level must equal WinLowLabelSid"
        );

        // When applying the low integrity label fails with fail_closed enabled, return Err instead of degrading to Medium IL.
        let fail_closed_err = apply_low_integrity_label(core::ptr::null_mut(), true)
            .err()
            .unwrap_or_else(|| panic!("invalid token handle with fail_closed=true must fail"));
        assert_eq!(fail_closed_err.kind(), io::ErrorKind::PermissionDenied);

        let best_effort = apply_low_integrity_label(core::ptr::null_mut(), false)
            .unwrap_or_else(|e| panic!("fail_closed=false should degrade gracefully: {e}"));
        assert!(!best_effort);
    }
}
