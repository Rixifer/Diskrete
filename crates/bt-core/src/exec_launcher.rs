//! Dedicated isolated subprocess launcher for antivirus scanning and external
//! argv-only hooks (`bt-core::exec_launcher`).
//!
//! Confines execution inside an isolated `exec-launcher` helper process with
//! memory/dump hygiene, `cmd.env_clear()` secret isolation (never leaking
//! vault/token/session env vars), strict path/interpreter validation,
//! Win32 Job Object / Unix process-group containment, bounded stdout/stderr
//! capture, and deterministic wall-clock timeout termination.

use std::io::{self, Write as _};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use bt_sys::sandbox::{
    ConfinedChild, SandboxPolicy, SandboxReport, SandboxRole, SandboxTier,
    apply_current_process_sandbox, spawn_confined_child,
};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::automation::{is_dangerous_hook_env_key, is_shell_or_script_wrapper};
use crate::worker_proto::{WireSandboxReport, read_envelope, write_envelope};

/// Hard cap on stdout or stderr capture per invocation (`4 MiB`).
pub const MAX_EXEC_CAPTURE_BYTES: usize = 4 * 1024 * 1024;
/// Default wall-clock execution timeout (`15 s`) when `ExecRequest::timeout_ms == 0`.
pub const DEFAULT_EXEC_TIMEOUT_MS: u64 = 15_000;

#[cfg(windows)]
const SAFE_BASELINE_ENV_VARS: &[&str] = &[
    "PATH",
    "SYSTEMROOT",
    "SystemRoot",
    "WINDIR",
    "windir",
    "PATHEXT",
    "OS",
    "TEMP",
    "TMP",
];

#[cfg(not(windows))]
const SAFE_BASELINE_ENV_VARS: &[&str] = &["PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TMPDIR"];

/// Validated child-execution request sent to [`ExecRunner`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecRequest {
    pub program: PathBuf,
    #[serde(default)]
    pub argv: Vec<String>,
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    #[serde(default)]
    pub allow_script_wrappers: bool,
    #[serde(default)]
    pub env_allowlist: Vec<(String, String)>,
    pub timeout_ms: u64,
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
}

impl Default for ExecRequest {
    fn default() -> Self {
        Self {
            program: PathBuf::new(),
            argv: Vec::new(),
            cwd: None,
            allow_script_wrappers: false,
            env_allowlist: Vec::new(),
            timeout_ms: DEFAULT_EXEC_TIMEOUT_MS,
            max_stdout_bytes: 64 * 1024,
            max_stderr_bytes: 64 * 1024,
        }
    }
}

/// Captured bounded outcome from executing an [`ExecRequest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecResult {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Errors produced while validating, spawning, or communicating with an [`ExecRunner`].
#[derive(Clone, Debug, PartialEq, Eq, Error, Serialize, Deserialize)]
pub enum ExecError {
    #[error("invalid exec request: {0}")]
    InvalidRequest(String),
    #[error("exec launcher refuses shell or script wrapper '{program}' by default")]
    ScriptWrapperRefused { program: String },
    #[error("failed spawning executable '{program}': {message}")]
    SpawnFailed { program: String, message: String },
    #[error("exec launcher IPC error: {0}")]
    WorkerError(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum ExecBootstrapHeader {
    Hello { report: WireSandboxReport },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum ExecWireResponse {
    Ok(ExecResult),
    Err(ExecError),
}

/// Abstract child-process execution backend so unit tests default to [`DirectExecRunner`] while
/// confined engine processes delegate spawns to [`OutOfProcessExecLauncher`].
pub trait ExecRunner: Send + Sync {
    /// Validates and executes `req` synchronously with strict env/process confinement.
    fn run(&self, req: &ExecRequest) -> Result<ExecResult, ExecError>;

    /// Returns the last observed OS sandbox report for out-of-process launchers.
    fn last_sandbox_report(&self) -> Option<SandboxReport> {
        None
    }
}

/// Default in-process confined child runner used by isolated unit tests.
#[derive(Clone, Copy, Debug, Default)]
pub struct DirectExecRunner;

impl ExecRunner for DirectExecRunner {
    fn run(&self, req: &ExecRequest) -> Result<ExecResult, ExecError> {
        execute_exec_request(req)
    }
}

struct PersistentExecChild {
    confined: ConfinedChild,
    write_tx: Option<mpsc::SyncSender<ExecRequest>>,
    write_done_rx: mpsc::Receiver<io::Result<()>>,
    writer_join: Option<std::thread::JoinHandle<()>>,
    rx: mpsc::Receiver<io::Result<Option<ExecWireResponse>>>,
    reader_join: Option<std::thread::JoinHandle<()>>,
    report: SandboxReport,
    force_kill: bool,
}

impl Drop for PersistentExecChild {
    fn drop(&mut self) {
        // Dropping `write_tx` signals the dedicated writer thread to exit and close `stdin`.
        drop(self.write_tx.take());
        if self.force_kill {
            let _ = self.confined.terminate(1);
            let _ = self.confined.wait();
            let writer = self.writer_join.take();
            let reader = self.reader_join.take();
            if (writer.is_some() || reader.is_some())
                && let Err(err) = std::thread::Builder::new()
                    .name("diskrete-exec-reap".to_owned())
                    .spawn(move || {
                        if let Some(join) = writer {
                            let _ = join.join();
                        }
                        if let Some(join) = reader {
                            let _ = join.join();
                        }
                    })
            {
                let _ = err;
            }
            return;
        }
        if let Some(join) = self.writer_join.take() {
            let _ = join.join();
        }
        let started = Instant::now();
        let wait_limit = Duration::from_millis(150);
        loop {
            match self.confined.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if started.elapsed() < wait_limit => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => {
                    let _ = self.confined.terminate(1);
                    let _ = self.confined.wait();
                    break;
                }
            }
        }
        if let Some(join) = self.reader_join.take() {
            let _ = join.join();
        }
    }
}

/// Out-of-process `exec-launcher` controller spawning children strictly outside `Engine`.
pub struct OutOfProcessExecLauncher {
    launcher_exe: PathBuf,
    startup_timeout: Duration,
    last_report: RwLock<Option<SandboxReport>>,
    session: Mutex<Option<PersistentExecChild>>,
}

impl std::fmt::Debug for OutOfProcessExecLauncher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutOfProcessExecLauncher")
            .field("launcher_exe", &self.launcher_exe)
            .field("startup_timeout", &self.startup_timeout)
            .field("last_report", &self.last_report.read().clone())
            .finish_non_exhaustive()
    }
}

impl OutOfProcessExecLauncher {
    /// Creates an out-of-process exec launcher controller targeting `launcher_exe --role exec-launcher`.
    #[must_use]
    pub fn new(launcher_exe: PathBuf) -> Self {
        Self {
            launcher_exe,
            startup_timeout: Duration::from_secs(10),
            last_report: RwLock::new(None),
            session: Mutex::new(None),
        }
    }

    /// Pre-spawns the confined `exec-launcher` helper child BEFORE the parent engine self-sandboxes
    /// (`allow_child_exec = false`), caching its achieved [`SandboxReport`].
    pub fn warmup(&self) -> Result<SandboxReport, String> {
        let mut guard = self.session.lock();
        if let Some(ref existing) = *guard {
            return Ok(existing.report.clone());
        }
        let child = self.spawn_and_handshake()?;
        let report = child.report.clone();
        *self.last_report.write() = Some(report.clone());
        *guard = Some(child);
        Ok(report)
    }

    fn spawn_and_handshake(&self) -> Result<PersistentExecChild, String> {
        let policy = build_exec_launcher_policy();
        let mut cmd = Command::new(&self.launcher_exe);
        cmd.arg("--role")
            .arg("exec-launcher")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        for &key in SAFE_BASELINE_ENV_VARS {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }

        let mut confined = spawn_confined_child(&mut cmd, &policy).map_err(|e| {
            format!(
                "failed spawning exec launcher '{}': {e}",
                self.launcher_exe.display()
            )
        })?;
        let stdin = confined
            .child
            .stdin
            .take()
            .ok_or_else(|| "exec launcher stdin pipe unavailable".to_owned())?;
        let mut stdout = confined
            .child
            .stdout
            .take()
            .ok_or_else(|| "exec launcher stdout pipe unavailable".to_owned())?;

        let (hello_tx, hello_rx) = mpsc::sync_channel(1);
        let (resp_tx, resp_rx) = mpsc::sync_channel(1);

        let reader_join = std::thread::Builder::new()
            .name("diskrete-exec-rx".to_owned())
            .spawn(move || {
                let first = read_envelope::<_, ExecBootstrapHeader>(&mut stdout);
                if hello_tx.send(first).is_err() {
                    return;
                }
                loop {
                    match read_envelope::<_, ExecWireResponse>(&mut stdout) {
                        Ok(Some((resp, _))) => {
                            if resp_tx.send(Ok(Some(resp))).is_err() {
                                break;
                            }
                        }
                        Ok(None) => {
                            let _ = resp_tx.send(Ok(None));
                            break;
                        }
                        Err(err) => {
                            let _ = resp_tx.send(Err(err));
                            break;
                        }
                    }
                }
            })
            .map_err(|e| format!("failed starting exec launcher reader thread: {e}"))?;

        let hello_res = hello_rx.recv_timeout(self.startup_timeout);
        let wire_report = match hello_res {
            Ok(Ok(Some((ExecBootstrapHeader::Hello { report }, _)))) => report,
            Ok(Ok(None)) => {
                let _ = confined.terminate(1);
                let _ = confined.wait();
                let _ = reader_join.join();
                return Err("exec launcher exited before emitting WorkerHello".to_owned());
            }
            Ok(Err(err)) => {
                let _ = confined.terminate(1);
                let _ = confined.wait();
                let _ = reader_join.join();
                return Err(format!("malformed exec WorkerHello frame: {err}"));
            }
            Err(_) => {
                let _ = confined.terminate(1);
                let _ = confined.wait();
                let _ = reader_join.join();
                return Err("timed out waiting for exec WorkerHello".to_owned());
            }
        };

        let mut merged = wire_report.into_sandbox_report(SandboxRole::ExecLauncher);
        merged.job_object_applied |= confined.report.job_object_applied;
        if !confined.report.detail.is_empty() && !merged.detail.contains(&confined.report.detail) {
            if !merged.detail.is_empty() {
                merged.detail.push_str("; ");
            }
            merged.detail.push_str(&confined.report.detail);
        }

        let mut stdin = stdin;
        let (write_tx, write_rx) = mpsc::sync_channel::<ExecRequest>(1);
        let (write_done_tx, write_done_rx) = mpsc::sync_channel::<io::Result<()>>(1);
        let writer_join = match std::thread::Builder::new()
            .name("diskrete-exec-tx".to_owned())
            .spawn(move || {
                while let Ok(req) = write_rx.recv() {
                    let res = write_envelope(&mut stdin, &req, &[]);
                    let failed = res.is_err();
                    if write_done_tx.send(res).is_err() || failed {
                        break;
                    }
                }
                drop(stdin);
            }) {
            Ok(join) => join,
            Err(e) => {
                let _ = confined.terminate(1);
                let _ = confined.wait();
                let _ = reader_join.join();
                return Err(format!("failed starting exec launcher writer thread: {e}"));
            }
        };

        Ok(PersistentExecChild {
            confined,
            write_tx: Some(write_tx),
            write_done_rx,
            writer_join: Some(writer_join),
            rx: resp_rx,
            reader_join: Some(reader_join),
            report: merged,
            force_kill: false,
        })
    }
    fn mark_launcher_degraded(&self, reason: &str) {
        let mut w = self.last_report.write();
        if let Some(ref mut rep) = *w {
            rep.tier = SandboxTier::Degraded;
            rep.detail = reason.to_owned();
        } else {
            *w = Some(SandboxReport::empty(
                SandboxRole::ExecLauncher,
                SandboxTier::Degraded,
                reason,
            ));
        }
    }
}

impl ExecRunner for OutOfProcessExecLauncher {
    fn run(&self, req: &ExecRequest) -> Result<ExecResult, ExecError> {
        // Pre-validate in caller as well so invalid requests fail immediately over IPC too.
        let _ = validate_exec_request(req)?;

        let mut guard = self.session.lock();
        for attempt in 0_u8..2 {
            if guard.is_none() {
                match self.spawn_and_handshake() {
                    Ok(child) => {
                        *self.last_report.write() = Some(child.report.clone());
                        *guard = Some(child);
                    }
                    Err(err) => {
                        let msg = format!(
                            "exec launcher unavailable (respawn failed; restart daemon if engine no-child-exec sandbox is active): {err}"
                        );
                        self.mark_launcher_degraded(&msg);
                        return Err(ExecError::WorkerError(msg));
                    }
                }
            }
            let Some(ref mut child) = *guard else {
                return Err(ExecError::WorkerError(
                    "exec launcher session unavailable".to_owned(),
                ));
            };

            let effective_timeout_ms = if req.timeout_ms == 0 {
                DEFAULT_EXEC_TIMEOUT_MS
            } else {
                req.timeout_ms
            };
            let ipc_wait = Duration::from_millis(effective_timeout_ms.saturating_add(5_000));
            let deadline = Instant::now().checked_add(ipc_wait);
            let remaining = |dl: Option<Instant>, fallback: Duration| -> Duration {
                dl.map_or(fallback, |end| {
                    end.saturating_duration_since(Instant::now())
                })
            };

            let sent = match child.write_tx.as_ref() {
                Some(tx) => tx.send(req.clone()),
                None => {
                    let dead = guard.take();
                    drop(guard);
                    drop(dead);
                    if attempt == 0 {
                        guard = self.session.lock();
                        continue;
                    }
                    let msg = "failed writing exec request: stdin closed".to_owned();
                    self.mark_launcher_degraded(&msg);
                    return Err(ExecError::WorkerError(msg));
                }
            };
            if sent.is_err() {
                let dead = guard.take();
                drop(guard);
                drop(dead);
                if attempt == 0 {
                    guard = self.session.lock();
                    continue;
                }
                let msg = "failed writing exec request: writer thread exited".to_owned();
                self.mark_launcher_degraded(&msg);
                return Err(ExecError::WorkerError(msg));
            }

            let write_wait = remaining(deadline, ipc_wait);
            match child.write_done_rx.recv_timeout(write_wait) {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    let dead = guard.take();
                    drop(guard);
                    drop(dead);
                    if attempt == 0 {
                        guard = self.session.lock();
                        continue;
                    }
                    let msg = format!("failed writing exec request: {err}");
                    self.mark_launcher_degraded(&msg);
                    return Err(ExecError::WorkerError(msg));
                }
                Err(_) => {
                    child.force_kill = true;
                    let _ = child.confined.terminate(1);
                    let dead = guard.take();
                    drop(guard);
                    drop(dead);
                    let msg = "exec launcher stalled writing request past IPC timeout".to_owned();
                    self.mark_launcher_degraded(&msg);
                    return Err(ExecError::WorkerError(msg));
                }
            }

            let read_wait = remaining(deadline, ipc_wait);
            match child.rx.recv_timeout(read_wait) {
                Ok(Ok(Some(ExecWireResponse::Ok(res)))) => return Ok(res),
                Ok(Ok(Some(ExecWireResponse::Err(err)))) => return Err(err),
                Ok(Ok(None)) => {
                    let dead = guard.take();
                    drop(guard);
                    drop(dead);
                    if attempt == 0 {
                        guard = self.session.lock();
                        continue;
                    }
                    let msg = "exec launcher closed stdout unexpectedly".to_owned();
                    self.mark_launcher_degraded(&msg);
                    return Err(ExecError::WorkerError(msg));
                }
                Ok(Err(err)) => {
                    let dead = guard.take();
                    drop(guard);
                    drop(dead);
                    let msg = format!("malformed response frame from exec launcher: {err}");
                    self.mark_launcher_degraded(&msg);
                    return Err(ExecError::WorkerError(msg));
                }
                Err(_) => {
                    child.force_kill = true;
                    let _ = child.confined.terminate(1);
                    let dead = guard.take();
                    drop(guard);
                    drop(dead);
                    let msg = "exec launcher stalled past IPC timeout".to_owned();
                    self.mark_launcher_degraded(&msg);
                    return Err(ExecError::WorkerError(msg));
                }
            }
        }
        Err(ExecError::WorkerError(
            "exec launcher exhausted retries".to_owned(),
        ))
    }

    fn last_sandbox_report(&self) -> Option<SandboxReport> {
        self.last_report.read().clone()
    }
}

fn build_exec_launcher_policy() -> SandboxPolicy {
    #[cfg(target_os = "macos")]
    let ro_paths = {
        let mut paths = vec![
            PathBuf::from("/bin"),
            PathBuf::from("/usr"),
            PathBuf::from("/opt"),
            PathBuf::from("/Applications"),
            PathBuf::from("/private/tmp"),
            PathBuf::from("/private/var"),
        ];
        if let Ok(exe) = std::env::current_exe()
            && let Some(parent) = exe.parent()
        {
            paths.push(parent.to_path_buf());
        }
        paths
    };
    #[cfg(not(target_os = "macos"))]
    let ro_paths = Vec::new();

    SandboxPolicy::for_exec_launcher(ro_paths, Vec::new(), false)
}

/// Entrypoint executed inside `diskreted --role exec-launcher`.
///
/// Applies process hygiene and non-fail-closed `SandboxPolicy::for_exec_launcher`,
/// emits `Hello { report }`, and executes strictly validated [`ExecRequest`] frames.
pub fn run_exec_launcher_stdio() -> Result<(), String> {
    if let Err(err) = bt_sys::hygiene::harden_process_memory_and_dumps() {
        let _ = writeln!(
            io::stderr(),
            "exec launcher warning: process hygiene incomplete: {err}"
        );
    }

    let policy = build_exec_launcher_policy();
    let report = apply_current_process_sandbox(&policy).unwrap_or_else(|err| SandboxReport {
        role: SandboxRole::ExecLauncher,
        tier: SandboxTier::Degraded,
        landlock_abi: None,
        seccomp_mode: None,
        job_object_applied: false,
        mitigations_applied: false,
        restricted_token_or_lpac: false,
        seatbelt_applied: false,
        detail: format!("exec launcher sandbox fallback: {err}"),
    });

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    write_envelope(
        &mut writer,
        &ExecBootstrapHeader::Hello {
            report: WireSandboxReport::from(&report),
        },
        &[],
    )
    .map_err(|e| format!("failed emitting exec WorkerHello: {e}"))?;

    // Persistent engine-owned exec launcher: run until stdin EOF or framing error rather than
    // exiting voluntarily after an arbitrary request count (Engine sets allow_child_exec=false).
    loop {
        let frame = match read_envelope::<_, ExecRequest>(&mut reader) {
            Ok(Some((req, _))) => req,
            Ok(None) => return Ok(()),
            Err(err) => return Err(format!("invalid exec request frame: {err}")),
        };
        let resp = match execute_exec_request(&frame) {
            Ok(res) => ExecWireResponse::Ok(res),
            Err(err) => ExecWireResponse::Err(err),
        };
        write_envelope(&mut writer, &resp, &[])
            .map_err(|e| format!("failed writing exec response frame: {e}"))?;
    }
}

struct ValidatedExec {
    canonical_program: PathBuf,
    canonical_cwd: Option<PathBuf>,
}

fn validate_exec_request(req: &ExecRequest) -> Result<ValidatedExec, ExecError> {
    let prog_raw = req.program.to_string_lossy();
    if prog_raw.trim().is_empty() || prog_raw.contains('\0') {
        return Err(ExecError::InvalidRequest(
            "program path cannot be empty or contain NUL".to_owned(),
        ));
    }
    if !req.program.is_absolute() {
        return Err(ExecError::InvalidRequest(format!(
            "program path '{}' must be absolute",
            req.program.display()
        )));
    }
    for arg in &req.argv {
        if arg.contains('\0') {
            return Err(ExecError::InvalidRequest(
                "argv contains embedded NUL byte".to_owned(),
            ));
        }
    }
    for (k, v) in &req.env_allowlist {
        if k.trim().is_empty() || k.contains(['\0', '=']) || v.contains('\0') {
            return Err(ExecError::InvalidRequest(format!(
                "invalid allowlisted environment variable '{k}'"
            )));
        }
        if is_dangerous_hook_env_key(k) {
            return Err(ExecError::InvalidRequest(format!(
                "environment variable '{k}' is forbidden in exec allowlist"
            )));
        }
    }

    if !req.allow_script_wrappers && is_shell_or_script_wrapper(&req.program) {
        return Err(ExecError::ScriptWrapperRefused {
            program: prog_raw.into_owned(),
        });
    }

    let canonical_program =
        std::fs::canonicalize(&req.program).map_err(|e| ExecError::SpawnFailed {
            program: req.program.display().to_string(),
            message: format!("failed to canonicalize executable path: {e}"),
        })?;
    if !canonical_program.is_absolute() {
        return Err(ExecError::InvalidRequest(format!(
            "canonicalized program path '{}' must be absolute",
            canonical_program.display()
        )));
    }
    let meta = std::fs::metadata(&canonical_program).map_err(|e| ExecError::SpawnFailed {
        program: canonical_program.display().to_string(),
        message: format!("failed to inspect target executable: {e}"),
    })?;
    if !meta.is_file() {
        return Err(ExecError::InvalidRequest(format!(
            "target '{}' is not a regular file",
            canonical_program.display()
        )));
    }
    if !req.allow_script_wrappers && is_shell_or_script_wrapper(&canonical_program) {
        return Err(ExecError::ScriptWrapperRefused {
            program: canonical_program.display().to_string(),
        });
    }

    let canonical_cwd = if let Some(ref raw_cwd) = req.cwd {
        let cwd_str = raw_cwd.to_string_lossy();
        if cwd_str.contains('\0') || !raw_cwd.is_absolute() {
            return Err(ExecError::InvalidRequest(
                "cwd must be absolute and contain no NUL bytes".to_owned(),
            ));
        }
        let canon = std::fs::canonicalize(raw_cwd).map_err(|e| {
            ExecError::InvalidRequest(format!("invalid cwd '{}': {e}", raw_cwd.display()))
        })?;
        if !canon.is_dir() {
            return Err(ExecError::InvalidRequest(format!(
                "cwd '{}' is not a directory",
                canon.display()
            )));
        }
        Some(canon)
    } else {
        None
    };

    Ok(ValidatedExec {
        canonical_program,
        canonical_cwd,
    })
}

fn execute_exec_request(req: &ExecRequest) -> Result<ExecResult, ExecError> {
    let validated = validate_exec_request(req)?;
    let program_display = req.program.display().to_string();

    let mut cmd = Command::new(&validated.canonical_program);
    cmd.args(&req.argv)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(ref cwd) = validated.canonical_cwd {
        cmd.current_dir(cwd);
    }

    for &key in SAFE_BASELINE_ENV_VARS {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    for (k, v) in &req.env_allowlist {
        cmd.env(k, v);
    }

    let (mut child, group) =
        bt_sys::process::spawn_in_process_group(&mut cmd).map_err(|e| ExecError::SpawnFailed {
            program: program_display.clone(),
            message: e.to_string(),
        })?;

    let out_cap = req.max_stdout_bytes.min(MAX_EXEC_CAPTURE_BYTES);
    let err_cap = req.max_stderr_bytes.min(MAX_EXEC_CAPTURE_BYTES);
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (out_tx, out_rx) = mpsc::sync_channel(1);
    let (err_tx, err_rx) = mpsc::sync_channel(1);
    let out_thread = std::thread::spawn(move || {
        let _ = out_tx.send(read_bounded_bytes(stdout_pipe, out_cap));
    });
    let err_thread = std::thread::spawn(move || {
        let _ = err_tx.send(read_bounded_bytes(stderr_pipe, err_cap));
    });

    let timeout_ms = if req.timeout_ms == 0 {
        DEFAULT_EXEC_TIMEOUT_MS
    } else {
        req.timeout_ms
    };
    let timeout = Duration::from_millis(timeout_ms);
    let started = Instant::now();

    let mut timed_out = false;
    let status_res = loop {
        match group.try_wait(&mut child) {
            Ok(Some(st)) => break Ok(Some(st)),
            Ok(None) => {
                if started.elapsed() >= timeout {
                    let _ = group.terminate(1);
                    let _ = child.wait();
                    timed_out = true;
                    break Ok(None);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(err) => {
                let _ = group.terminate(1);
                let _ = child.wait();
                break Err(ExecError::SpawnFailed {
                    program: program_display,
                    message: err.to_string(),
                });
            }
        }
    };

    let pipe_wait = Duration::from_millis(250);
    let stdout = out_rx.recv_timeout(pipe_wait).unwrap_or_default();
    let stderr = err_rx.recv_timeout(pipe_wait).unwrap_or_default();
    let _ = out_thread.join();
    let _ = err_thread.join();

    let status = status_res?;
    Ok(ExecResult {
        exit_code: status.and_then(|s| s.code()),
        timed_out,
        stdout,
        stderr,
    })
}

fn read_bounded_bytes<R: io::Read>(pipe: Option<R>, limit: usize) -> Vec<u8> {
    let Some(mut reader) = pipe else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut chunk = [0_u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = limit.saturating_sub(out.len());
                let take = n.min(remaining);
                if take > 0
                    && let Some(slice) = chunk.get(..take)
                {
                    out.extend_from_slice(slice);
                }
                // Continue draining remaining bytes so noisy children never stall on a full pipe.
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const H6_EXEC_MARKER_PREFIX: &str = "diskrete-h6-stalled-exec-";

    #[test]
    #[ignore]
    fn h6_stalled_exec_child_helper() {
        let should_stall = std::env::current_dir()
            .ok()
            .and_then(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|s| s.starts_with(H6_EXEC_MARKER_PREFIX))
            })
            .unwrap_or(false);
        if !should_stall {
            return;
        }
        std::thread::sleep(Duration::from_secs(20));
    }

    #[test]
    fn h6_stalled_child_write_envelope_times_out_within_ipc_wait() {
        let exe = std::env::current_exe().unwrap_or_else(|e| panic!("current_exe failed: {e}"));
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let marker_dir = std::env::temp_dir().join(format!(
            "{H6_EXEC_MARKER_PREFIX}{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&marker_dir)
            .unwrap_or_else(|e| panic!("create_dir_all failed: {e}"));

        let policy = build_exec_launcher_policy();
        let mut cmd = Command::new(&exe);
        cmd.args([
            "--ignored",
            "--exact",
            "exec_launcher::tests::h6_stalled_exec_child_helper",
        ])
        .current_dir(&marker_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
        let mut confined = spawn_confined_child(&mut cmd, &policy)
            .unwrap_or_else(|e| panic!("spawn_confined_child failed: {e}"));
        let mut stdin = confined
            .child
            .stdin
            .take()
            .unwrap_or_else(|| panic!("missing stdin"));
        let mut stdout = confined
            .child
            .stdout
            .take()
            .unwrap_or_else(|| panic!("missing stdout"));

        let (resp_tx, resp_rx) = mpsc::sync_channel(1);
        let reader_join = std::thread::Builder::new()
            .name("test-h6-exec-rx".to_owned())
            .spawn(move || {
                let res = read_envelope::<_, ExecWireResponse>(&mut stdout);
                let _ = resp_tx.send(res.map(|opt| opt.map(|(r, _)| r)));
            })
            .unwrap_or_else(|e| panic!("spawn reader failed: {e}"));

        let (write_tx, write_rx) = mpsc::sync_channel::<ExecRequest>(1);
        let (write_done_tx, write_done_rx) = mpsc::sync_channel::<io::Result<()>>(1);
        let writer_join = std::thread::Builder::new()
            .name("test-h6-exec-tx".to_owned())
            .spawn(move || {
                while let Ok(req) = write_rx.recv() {
                    let res = write_envelope(&mut stdin, &req, &[]);
                    let failed = res.is_err();
                    if write_done_tx.send(res).is_err() || failed {
                        break;
                    }
                }
                drop(stdin);
            })
            .unwrap_or_else(|e| panic!("spawn writer failed: {e}"));

        let report = confined.report.clone();
        let child = PersistentExecChild {
            confined,
            write_tx: Some(write_tx),
            write_done_rx,
            writer_join: Some(writer_join),
            rx: resp_rx,
            reader_join: Some(reader_join),
            report,
            force_kill: false,
        };

        let launcher = OutOfProcessExecLauncher::new(exe.clone());
        *launcher.session.lock() = Some(child);

        // Exceed OS pipe buffer (4 KiB Windows / 64 KiB Unix) so `write_envelope` blocks.
        let req = ExecRequest {
            program: exe,
            argv: vec!["x".repeat(4096); 64],
            cwd: None,
            allow_script_wrappers: false,
            env_allowlist: Vec::new(),
            timeout_ms: 50,
            max_stdout_bytes: 1024,
            max_stderr_bytes: 1024,
        };
        let started = Instant::now();
        let res = launcher.run(&req);
        let elapsed = started.elapsed();

        let _ = std::fs::remove_dir_all(&marker_dir);
        assert!(
            matches!(res, Err(ExecError::WorkerError(_))),
            "stalled exec launcher must return WorkerError on write timeout, got {res:?}"
        );
        assert!(
            elapsed < Duration::from_secs(9),
            "stalled write_envelope must time out near ipc_wait (~5.05s), took {elapsed:?}"
        );
        assert!(launcher.session.lock().is_none());
        assert_eq!(
            launcher.last_sandbox_report().map(|r| r.tier),
            Some(SandboxTier::Degraded)
        );
    }
}
