//! Multi-process lifecycle supervisor and owner-only Desktop UI token bootstrap (`bt-app`).
//!
//! Keeps an in-memory `Admin` token exclusively inside the supervisor while provisioning a
//! separate least-privilege `DesktopUi` bearer token (`desktop-ui.token`) for the desktop
//! shell and local CLI tools, respawning confined `diskreted --role engine` processes cleanly
//! on `respawn_required` or unexpected crashes.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use bt_api::{ControlClient, StatusResponse, generate_random_token};
use bt_sys::AdvisoryLockMode;
use bt_sys::LocalIpcEndpoint;
use bt_sys::lock::{AdvisoryFileLock, is_lock_contention_error};
use bt_sys::process::{ChildProcessGroup, spawn_in_process_group};
#[cfg(not(target_os = "macos"))]
use bt_sys::sandbox::{SandboxPolicy, apply_current_process_sandbox};
use tokio::sync::watch;
use zeroize::{Zeroize as _, Zeroizing};

use crate::daemon::{
    ALREADY_RUNNING_EXIT_CODE, AppError, BootstrapTokens, DaemonConfig, MAX_GRACEFUL_SHUTDOWN_MS,
    ShutdownReport, engine_cli_args_from_config, write_owner_only_blob,
};

/// Filename inside `data_dir` storing the owner-only `DesktopUi` Local IPC bearer token.
pub const DESKTOP_UI_TOKEN_FILENAME: &str = "desktop-ui.token";

const STARTUP_WAIT_BUDGET: Duration = Duration::from_secs(15);
const STARTUP_READY_PROBE_TIMEOUT: Duration = Duration::from_millis(1_000);
const HEALTH_POLL_INTERVAL: Duration = Duration::from_millis(250);
const CHILD_SHUTDOWN_BUDGET: Duration = Duration::from_millis(2_500);
const MAX_SUPERVISOR_CMD_BYTES: usize = 16 * 1024;

pub(crate) fn same_save_root_path(a: &str, b: &str) -> bool {
    #[cfg(windows)]
    {
        a == b || Path::new(a) == Path::new(b) || a.eq_ignore_ascii_case(b)
    }
    #[cfg(not(windows))]
    {
        a == b || Path::new(a) == Path::new(b)
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum SupervisorControlCmd {
    ApproveSaveRoot { path: String },
    RemoveSaveRoot { path: String },
}

/// Returns `<data_dir>/desktop-ui.token`.
#[must_use]
pub fn desktop_ui_token_path(data_dir: &Path) -> PathBuf {
    data_dir.join(DESKTOP_UI_TOKEN_FILENAME)
}

/// Reads a `DesktopUi` bootstrap token from a specific file path, returning `Ok(None)` when absent.
pub fn read_desktop_ui_token_file(path: &Path) -> Result<Option<String>, AppError> {
    match std::fs::read_to_string(path) {
        Ok(raw_str) => {
            let raw = Zeroizing::new(raw_str);
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.len() > 256 {
                return Err(AppError::InvalidArgs(format!(
                    "invalid desktop UI token file '{}'",
                    path.display()
                )));
            }
            Ok(Some(trimmed.to_owned()))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(AppError::Lock(err)),
    }
}

/// Reads `<data_dir>/desktop-ui.token`, returning `Ok(None)` when absent.
pub fn read_desktop_ui_token(data_dir: &Path) -> Result<Option<String>, AppError> {
    read_desktop_ui_token_file(&desktop_ui_token_path(data_dir))
}

/// Configuration for running or launching the split-process lifecycle supervisor.
#[derive(Clone, Debug)]
pub struct SupervisorConfig {
    pub daemon_config: DaemonConfig,
    pub diskreted_exe: PathBuf,
    pub desktop_token_file: PathBuf,
    pub watch_stdin: bool,
}

impl SupervisorConfig {
    /// Builds a default [`SupervisorConfig`] storing `desktop-ui.token` inside `data_dir`.
    #[must_use]
    pub fn from_daemon_config(
        daemon_config: DaemonConfig,
        diskreted_exe: PathBuf,
        watch_stdin: bool,
    ) -> Self {
        let desktop_token_file = desktop_ui_token_path(&daemon_config.data_dir);
        Self {
            daemon_config,
            diskreted_exe,
            desktop_token_file,
            watch_stdin,
        }
    }
}

struct ManagedEngine {
    child: Child,
    group: ChildProcessGroup,
}

impl ManagedEngine {
    fn try_wait_exit_code(&mut self) -> Result<Option<Option<i32>>, std::io::Error> {
        self.group
            .try_wait(&mut self.child)
            .map(|opt| opt.map(|status| status.code()))
    }

    async fn shutdown_cleanly(mut self, admin_client: &ControlClient) {
        let _ = tokio::time::timeout(Duration::from_millis(1_000), admin_client.shutdown_daemon())
            .await;
        let deadline = Instant::now();
        loop {
            match self.group.try_wait(&mut self.child) {
                Ok(Some(_)) => return,
                Ok(None) if deadline.elapsed() < CHILD_SHUTDOWN_BUDGET => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                _ => {
                    let _ = self.group.terminate(1);
                    let _ = self.child.wait();
                    return;
                }
            }
        }
    }

    fn force_kill(mut self) {
        let _ = self.group.terminate(1);
        let _ = self.child.wait();
    }
}

fn apply_respawn_prefer_persisted(cfg: &mut SupervisorConfig, restart_required: bool) {
    if restart_required {
        cfg.daemon_config.prefer_persisted_network = true;
    }
}

struct ZeroizingBootstrapTokens(BootstrapTokens);

impl ZeroizingBootstrapTokens {
    fn wipe_secrets(&mut self) {
        if let Some(ref mut tok) = self.0.admin_token {
            tok.zeroize();
        }
        if let Some(ref mut tok) = self.0.desktop_token {
            tok.zeroize();
        }
    }
}

impl Drop for ZeroizingBootstrapTokens {
    fn drop(&mut self) {
        self.wipe_secrets();
    }
}

fn spawn_supervised_engine(
    cfg: &SupervisorConfig,
    ipc: &LocalIpcEndpoint,
    admin_token: &str,
    desktop_token: &str,
) -> Result<ManagedEngine, AppError> {
    let mut cmd = Command::new(&cfg.diskreted_exe);
    cmd.arg("--role")
        .arg("engine")
        .arg("--require-ipc-auth")
        .arg("--bootstrap-stdin")
        .args(engine_cli_args_from_config(&cfg.daemon_config, Some(ipc)))
        .stdin(Stdio::piped())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    let (mut child, group) = spawn_in_process_group(&mut cmd)?;
    let Some(mut stdin) = child.stdin.take() else {
        let _ = group.terminate(1);
        let _ = child.wait();
        return Err(AppError::InvalidArgs(
            "engine bootstrap stdin pipe unavailable".to_owned(),
        ));
    };

    let payload = ZeroizingBootstrapTokens(BootstrapTokens {
        admin_token: Some(admin_token.to_owned()),
        desktop_token: Some(desktop_token.to_owned()),
    });
    let encoded =
        Zeroizing::new(serde_json::to_vec(&payload.0).map_err(|e| {
            AppError::InvalidArgs(format!("failed serializing bootstrap tokens: {e}"))
        })?);
    drop(payload);
    let write_res = stdin
        .write_all(&encoded)
        .and_then(|()| stdin.write_all(b"\n"))
        .and_then(|()| stdin.flush());
    drop(encoded);
    drop(stdin);
    if let Err(err) = write_res {
        let _ = group.terminate(1);
        let _ = child.wait();
        return Err(AppError::Lock(err));
    }

    Ok(ManagedEngine { child, group })
}

enum EngineStartupState {
    Ready,
    AlreadyRunning,
    ExitedEarly(Option<i32>),
}

fn startup_poll_delay(attempt: u32) -> Duration {
    match attempt {
        0..=19 => Duration::from_millis(10),
        20..=39 => Duration::from_millis(25),
        _ => Duration::from_millis(50),
    }
}

async fn wait_for_engine_ready(
    engine: &mut ManagedEngine,
    admin_client: &ControlClient,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> EngineStartupState {
    let started = Instant::now();
    let mut attempt = 0_u32;
    loop {
        if *shutdown_rx.borrow() {
            return EngineStartupState::ExitedEarly(None);
        }
        match engine.try_wait_exit_code() {
            Ok(Some(Some(code))) if code == i32::from(ALREADY_RUNNING_EXIT_CODE) => {
                return EngineStartupState::AlreadyRunning;
            }
            Ok(Some(code)) => return EngineStartupState::ExitedEarly(code),
            Ok(None) => {}
            Err(_) => return EngineStartupState::ExitedEarly(None),
        }

        if matches!(
            tokio::time::timeout(STARTUP_READY_PROBE_TIMEOUT, admin_client.status()).await,
            Ok(Ok(_))
        ) {
            return EngineStartupState::Ready;
        }

        if started.elapsed() >= STARTUP_WAIT_BUDGET {
            return EngineStartupState::ExitedEarly(None);
        }

        let delay = startup_poll_delay(attempt);
        attempt = attempt.saturating_add(1);
        tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    return EngineStartupState::ExitedEarly(None);
                }
            }
            () = tokio::time::sleep(delay) => {}
        }
    }
}

fn spawn_shutdown_signal_watcher(
    watch_stdin: bool,
) -> (
    watch::Receiver<bool>,
    tokio::sync::mpsc::UnboundedReceiver<SupervisorControlCmd>,
) {
    let (tx, rx) = watch::channel(false);
    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();

    if watch_stdin {
        let tx_stdin = tx.clone();
        std::thread::Builder::new()
            .name("diskrete-sup-stdin".to_owned())
            .spawn(move || {
                use std::io::Read as _;
                let mut buf = [0_u8; 256];
                let mut line = Vec::new();
                let mut overflowed = false;
                let stdin = std::io::stdin();
                let mut lock = stdin.lock();
                loop {
                    match lock.read(&mut buf) {
                        Ok(0) | Err(_) => {
                            let _ = tx_stdin.send(true);
                            break;
                        }
                        Ok(n) => {
                            for &b in buf.get(..n).unwrap_or(&[]) {
                                if b == b'\n' {
                                    if !overflowed && let Ok(text) = std::str::from_utf8(&line) {
                                        let trimmed = text.trim();
                                        if !trimmed.is_empty()
                                            && let Ok(cmd) =
                                                serde_json::from_str::<SupervisorControlCmd>(
                                                    trimmed,
                                                )
                                        {
                                            let _ = cmd_tx.send(cmd);
                                        }
                                    }
                                    line.clear();
                                    overflowed = false;
                                } else if line.len() < MAX_SUPERVISOR_CMD_BYTES {
                                    line.push(b);
                                } else {
                                    overflowed = true;
                                }
                            }
                        }
                    }
                }
            })
            .ok();
    } else {
        drop(cmd_tx);
    }

    tokio::spawn(async move {
        #[cfg(unix)]
        {
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            tokio::select! {
                biased;
                _ = tokio::signal::ctrl_c() => {}
                _ = async {
                    match sigterm.as_mut() {
                        Some(s) => { let _ = s.recv().await; }
                        None => std::future::pending::<()>().await,
                    }
                } => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        let _ = tx.send(true);
    });

    (rx, cmd_rx)
}

async fn apply_supervisor_control_cmd(
    cmd: SupervisorControlCmd,
    cfg: &mut SupervisorConfig,
    admin_client: &ControlClient,
) {
    match cmd {
        SupervisorControlCmd::ApproveSaveRoot { path } => {
            let sanitized = match bt_state::sanitize_resume_save_path(&path) {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("diskreted supervisor: rejected invalid save root '{path}': {err}");
                    return;
                }
            };
            let path_buf = PathBuf::from(&sanitized);
            if !path_buf.is_absolute() {
                eprintln!(
                    "diskreted supervisor: rejected non-absolute save root '{}'",
                    path_buf.display()
                );
                return;
            }
            if let Err(err) = std::fs::create_dir_all(&path_buf) {
                eprintln!(
                    "diskreted supervisor: failed creating save root '{}': {err}",
                    path_buf.display()
                );
                return;
            }

            let mut roots: Vec<String> = match admin_client
                .raw_request("GET", "/api/v1/admin/network", &[], None)
                .await
            {
                Ok(resp) if resp.status == 200 => {
                    serde_json::from_slice::<serde_json::Value>(&resp.body)
                        .ok()
                        .and_then(|v| v.get("approved_save_roots").cloned())
                        .and_then(|v| serde_json::from_value::<Vec<String>>(v).ok())
                        .unwrap_or_else(|| {
                            cfg.daemon_config
                                .approved_save_roots
                                .iter()
                                .map(|p| p.display().to_string())
                                .collect()
                        })
                }
                _ => cfg
                    .daemon_config
                    .approved_save_roots
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect(),
            };

            if !roots
                .iter()
                .any(|existing| existing == &sanitized || Path::new(existing) == path_buf.as_path())
            {
                roots.push(sanitized.clone());
            }
            if !cfg
                .daemon_config
                .approved_save_roots
                .iter()
                .any(|existing| existing.as_path() == path_buf.as_path())
            {
                cfg.daemon_config.approved_save_roots.push(path_buf);
            }

            let body = serde_json::json!({ "approved_save_roots": roots });
            if let Err(err) = admin_client
                .request_json("PUT", "/api/v1/admin/network", &body)
                .await
            {
                eprintln!("diskreted supervisor: failed persisting approved_save_roots: {err}");
            }
        }
        SupervisorControlCmd::RemoveSaveRoot { path } => {
            let sanitized = match bt_state::sanitize_resume_save_path(&path) {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("diskreted supervisor: rejected invalid save root '{path}': {err}");
                    return;
                }
            };
            let path_buf = PathBuf::from(&sanitized);
            if !path_buf.is_absolute() {
                eprintln!(
                    "diskreted supervisor: rejected non-absolute save root '{}'",
                    path_buf.display()
                );
                return;
            }

            let (mut roots, default_save_path): (Vec<String>, Option<String>) = match admin_client
                .raw_request("GET", "/api/v1/admin/network", &[], None)
                .await
            {
                Ok(resp) if resp.status == 200 => {
                    let parsed = serde_json::from_slice::<serde_json::Value>(&resp.body).ok();
                    let loaded_roots = parsed
                        .as_ref()
                        .and_then(|v| v.get("approved_save_roots").cloned())
                        .and_then(|v| serde_json::from_value::<Vec<String>>(v).ok())
                        .unwrap_or_else(|| {
                            cfg.daemon_config
                                .approved_save_roots
                                .iter()
                                .map(|p| p.display().to_string())
                                .collect()
                        });
                    let loaded_default = parsed
                        .as_ref()
                        .and_then(|v| v.get("default_save_path"))
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned);
                    (loaded_roots, loaded_default)
                }
                _ => (
                    cfg.daemon_config
                        .approved_save_roots
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect(),
                    None,
                ),
            };

            roots.retain(|existing| !same_save_root_path(existing, &sanitized));
            if roots.is_empty() {
                eprintln!(
                    "diskreted supervisor: refused removing last approved save root '{sanitized}'"
                );
                return;
            }

            cfg.daemon_config.approved_save_roots = roots.iter().map(PathBuf::from).collect();
            let mut body = serde_json::json!({ "approved_save_roots": roots });
            if let Some(cur_default) = default_save_path
                && bt_api::validate_save_path_against(
                    &cur_default,
                    bt_api::RbacScope::DesktopUi,
                    &cfg.daemon_config.approved_save_roots,
                )
                .is_err()
                && let Some(first) = roots.first()
                && let Some(obj) = body.as_object_mut()
            {
                obj.insert(
                    "default_save_path".to_owned(),
                    serde_json::Value::String(first.clone()),
                );
            }

            if let Err(err) = admin_client
                .request_json("PUT", "/api/v1/admin/network", &body)
                .await
            {
                eprintln!("diskreted supervisor: failed persisting approved_save_roots: {err}");
            }
        }
    }
}

async fn poll_engine_health(admin_client: &ControlClient) -> Option<StatusResponse> {
    tokio::time::timeout(Duration::from_millis(1_000), admin_client.status())
        .await
        .ok()
        .and_then(Result::ok)
}

fn next_backoff(cur: Duration) -> Duration {
    match cur.as_millis() {
        0..=200 => Duration::from_millis(500),
        201..=500 => Duration::from_secs(1),
        501..=1_000 => Duration::from_secs(2),
        _ => Duration::from_secs(5),
    }
}

/// Runs the parent lifecycle supervisor (`diskreted --role supervisor`), keeping an in-memory
/// `Admin` token, publishing `DesktopUi` to `desktop-ui.token`, and respawning confined
/// `diskreted --role engine` instances across `respawn_required` or unexpected exits.
pub async fn run_supervisor(mut cfg: SupervisorConfig) -> Result<ExitCode, AppError> {
    if let Err(err) = bt_sys::hygiene::harden_process_memory_and_dumps() {
        eprintln!("diskreted supervisor warning: process hygiene incomplete: {err}");
    }
    bt_sys::fs::ensure_owner_only_dir(&cfg.daemon_config.data_dir)?;
    let lock_path = cfg.daemon_config.data_dir.join("diskreted.lock");
    match AdvisoryFileLock::try_open_and_lock(&lock_path, AdvisoryLockMode::Exclusive) {
        Ok(probe) => drop(probe),
        Err(err) if is_lock_contention_error(&err) => {
            return Ok(ExitCode::from(ALREADY_RUNNING_EXIT_CODE));
        }
        Err(err) => return Err(AppError::Lock(err)),
    }
    // NOTE: Linux Landlock and macOS Seatbelt restrictions are inherited irreversibly across
    // `fork`/`exec`, so narrowing the long-lived supervisor filesystem view before spawning
    // breaks `diskreted_exe` execution, dynamic `approved_save_roots` reloads, and hook runs.
    // On Linux we still apply `PR_SET_NO_NEW_PRIVS` via an empty-path `Supervisor` policy and
    // let each spawned Engine, ParserWorker, and ExecLauncher enforce its own confinement.
    #[cfg(not(target_os = "macos"))]
    {
        #[cfg(target_os = "linux")]
        let sup_rw_paths = Vec::new();
        #[cfg(not(target_os = "linux"))]
        let sup_rw_paths = vec![cfg.daemon_config.data_dir.clone()];
        if let Err(err) =
            apply_current_process_sandbox(&SandboxPolicy::for_supervisor(sup_rw_paths, false))
        {
            eprintln!("diskreted supervisor warning: self-sandbox incomplete: {err}");
        }
    }

    let admin_token = Zeroizing::new(generate_random_token()?);
    let desktop_token = Zeroizing::new(generate_random_token()?);
    let ipc = cfg
        .daemon_config
        .local_ipc
        .clone()
        .unwrap_or_else(|| LocalIpcEndpoint::from_data_dir(&cfg.daemon_config.data_dir));
    let admin_client =
        ControlClient::for_local_ipc(ipc.clone()).with_bearer_token(admin_token.as_str());
    let (mut shutdown_rx, mut ctrl_rx) = spawn_shutdown_signal_watcher(cfg.watch_stdin);

    let mut engine = Some(spawn_supervised_engine(
        &cfg,
        &ipc,
        &admin_token,
        &desktop_token,
    )?);

    let mut wrote_token_file = false;
    if let Some(ref mut eng) = engine {
        match wait_for_engine_ready(eng, &admin_client, &mut shutdown_rx).await {
            EngineStartupState::Ready => {
                write_owner_only_blob(&cfg.desktop_token_file, desktop_token.as_bytes())?;
                wrote_token_file = true;
            }
            EngineStartupState::AlreadyRunning => {
                eng.child.wait().ok();
                return Ok(ExitCode::from(ALREADY_RUNNING_EXIT_CODE));
            }
            EngineStartupState::ExitedEarly(code) => {
                if let Some(dead) = engine.take() {
                    dead.force_kill();
                }
                eprintln!(
                    "diskreted supervisor: initial engine boot failed (exit={code:?}); aborting"
                );
                return Ok(ExitCode::FAILURE);
            }
        }
    }

    println!(
        "diskreted supervisor running ipc={} token_file={}",
        ipc,
        cfg.desktop_token_file.display()
    );

    let mut last_ready = Instant::now();
    let mut crash_backoff = Duration::from_millis(200);

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        while let Ok(cmd) = ctrl_rx.try_recv() {
            apply_supervisor_control_cmd(cmd, &mut cfg, &admin_client).await;
        }

        let exited_status = if let Some(ref mut eng) = engine {
            match eng.try_wait_exit_code() {
                Ok(Some(code)) => Some(code),
                Ok(None) => None,
                Err(_) => Some(None),
            }
        } else {
            Some(None)
        };

        if let Some(exit_code) = exited_status {
            if let Some(dead) = engine.take() {
                let _ = dead;
            }
            if exit_code == Some(i32::from(ALREADY_RUNNING_EXIT_CODE)) {
                return Ok(ExitCode::from(ALREADY_RUNNING_EXIT_CODE));
            }
            if last_ready.elapsed() >= Duration::from_secs(30) {
                crash_backoff = Duration::from_millis(200);
            }
            eprintln!(
                "diskreted supervisor: engine exited (code={exit_code:?}); respawning in {} ms",
                crash_backoff.as_millis()
            );
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                () = tokio::time::sleep(crash_backoff) => {}
            }
            if *shutdown_rx.borrow() {
                break;
            }
            crash_backoff = next_backoff(crash_backoff);
            let mut next_eng = spawn_supervised_engine(&cfg, &ipc, &admin_token, &desktop_token)?;
            match wait_for_engine_ready(&mut next_eng, &admin_client, &mut shutdown_rx).await {
                EngineStartupState::Ready => {
                    last_ready = Instant::now();
                    engine = Some(next_eng);
                    continue;
                }
                EngineStartupState::AlreadyRunning => {
                    next_eng.force_kill();
                    if wrote_token_file {
                        let _ = std::fs::remove_file(&cfg.desktop_token_file);
                    }
                    return Ok(ExitCode::from(ALREADY_RUNNING_EXIT_CODE));
                }
                EngineStartupState::ExitedEarly(_) => {
                    next_eng.force_kill();
                    continue;
                }
            }
        }

        let health = tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            status = poll_engine_health(&admin_client) => status,
        };
        if let Some(status) = health
            && status.respawn_required
        {
            if let Some(old_eng) = engine.take() {
                old_eng.shutdown_cleanly(&admin_client).await;
            }
            if *shutdown_rx.borrow() {
                break;
            }
            crash_backoff = Duration::from_millis(200);
            apply_respawn_prefer_persisted(&mut cfg, status.restart_required);
            let mut next_eng = spawn_supervised_engine(&cfg, &ipc, &admin_token, &desktop_token)?;
            match wait_for_engine_ready(&mut next_eng, &admin_client, &mut shutdown_rx).await {
                EngineStartupState::Ready => {
                    last_ready = Instant::now();
                    engine = Some(next_eng);
                }
                EngineStartupState::AlreadyRunning => {
                    next_eng.force_kill();
                    if wrote_token_file {
                        let _ = std::fs::remove_file(&cfg.desktop_token_file);
                    }
                    return Ok(ExitCode::from(ALREADY_RUNNING_EXIT_CODE));
                }
                EngineStartupState::ExitedEarly(_) => {
                    next_eng.force_kill();
                }
            }
            continue;
        }

        tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            Some(cmd) = ctrl_rx.recv() => {
                apply_supervisor_control_cmd(cmd, &mut cfg, &admin_client).await;
                continue;
            }
            () = tokio::time::sleep(HEALTH_POLL_INTERVAL) => {}
        }
    }

    if let Some(eng) = engine.take() {
        eng.shutdown_cleanly(&admin_client).await;
    }
    if wrote_token_file {
        let _ = std::fs::remove_file(&cfg.desktop_token_file);
    }
    Ok(ExitCode::SUCCESS)
}

/// Parent-side handle to a running `diskreted --role supervisor` child process.
pub struct SupervisorHandle {
    child: Option<Child>,
    group: ChildProcessGroup,
    stdin: Option<ChildStdin>,
    local_ipc: LocalIpcEndpoint,
    desktop_token: String,
    desktop_token_path: PathBuf,
    approved_save_roots: Vec<PathBuf>,
    allow_standard_remote_delete_files: bool,
}

impl Drop for SupervisorHandle {
    fn drop(&mut self) {
        drop(self.stdin.take());
        let Some(ref mut child) = self.child else {
            return;
        };
        let started = Instant::now();
        let wait_limit = Duration::from_millis(250);
        loop {
            match self.group.try_wait(child) {
                Ok(Some(_)) => return,
                Ok(None) if started.elapsed() < wait_limit => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => {
                    let _ = self.group.terminate(1);
                    let _ = child.wait();
                    return;
                }
            }
        }
    }
}

impl SupervisorHandle {
    /// Spawns `cfg.diskreted_exe --role supervisor --watch-stdin` and waits until the
    /// engine passes authenticated Local IPC health checks and writes `desktop-ui.token`.
    pub async fn start(cfg: SupervisorConfig) -> Result<Self, AppError> {
        let ipc = cfg
            .daemon_config
            .local_ipc
            .clone()
            .unwrap_or_else(|| LocalIpcEndpoint::from_data_dir(&cfg.daemon_config.data_dir));
        let pre_existing_token = read_desktop_ui_token_file(&cfg.desktop_token_file)
            .ok()
            .flatten();
        let mut cmd = Command::new(&cfg.diskreted_exe);
        cmd.arg("--role")
            .arg("supervisor")
            .arg("--desktop-token-file")
            .arg(&cfg.desktop_token_file)
            .args(engine_cli_args_from_config(&cfg.daemon_config, Some(&ipc)));
        if cfg.watch_stdin {
            cmd.arg("--watch-stdin");
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());

        let (mut child, group) = spawn_in_process_group(&mut cmd)?;
        let stdin = child.stdin.take();

        let started = Instant::now();
        let mut attempt = 0_u32;
        let desktop_token = loop {
            match group.try_wait(&mut child) {
                Ok(Some(st)) if st.code() == Some(i32::from(ALREADY_RUNNING_EXIT_CODE)) => {
                    drop(stdin);
                    return Err(AppError::AlreadyRunning(
                        cfg.daemon_config.data_dir.join("diskreted.lock"),
                    ));
                }
                Ok(Some(st)) => {
                    drop(stdin);
                    return Err(AppError::InvalidArgs(format!(
                        "supervisor exited prematurely with status {st}"
                    )));
                }
                Ok(None) => {}
                Err(err) => {
                    drop(stdin);
                    let _ = group.terminate(1);
                    let _ = child.wait();
                    return Err(AppError::Lock(err));
                }
            }

            if let Ok(Some(tok)) = read_desktop_ui_token_file(&cfg.desktop_token_file)
                && Some(&tok) != pre_existing_token.as_ref()
            {
                let client = ControlClient::for_local_ipc(ipc.clone()).with_bearer_token(&tok);
                if matches!(
                    tokio::time::timeout(STARTUP_READY_PROBE_TIMEOUT, client.status()).await,
                    Ok(Ok(_))
                ) {
                    break tok;
                }
            }

            if started.elapsed() >= STARTUP_WAIT_BUDGET {
                drop(stdin);
                let _ = group.terminate(1);
                let _ = child.wait();
                return Err(AppError::InvalidArgs(
                    "timed out waiting for supervised diskreted engine readiness".to_owned(),
                ));
            }
            let delay = startup_poll_delay(attempt);
            attempt = attempt.saturating_add(1);
            tokio::time::sleep(delay).await;
        };

        Ok(Self {
            child: Some(child),
            group,
            stdin,
            local_ipc: ipc,
            desktop_token,
            desktop_token_path: cfg.desktop_token_file,
            approved_save_roots: cfg.daemon_config.approved_save_roots,
            allow_standard_remote_delete_files: cfg
                .daemon_config
                .allow_standard_remote_delete_files,
        })
    }

    /// Returns the active owner-only Local IPC endpoint served by the supervised engine.
    #[must_use]
    pub const fn local_ipc_endpoint(&self) -> &LocalIpcEndpoint {
        &self.local_ipc
    }

    /// Returns the least-privilege `DesktopUi` bearer token read from `desktop-ui.token`.
    #[must_use]
    pub fn desktop_token(&self) -> &str {
        &self.desktop_token
    }

    /// Returns the path of the owner-only `desktop-ui.token` file.
    #[must_use]
    pub fn desktop_token_path(&self) -> &Path {
        &self.desktop_token_path
    }

    /// Returns the initial approved save roots configured on launch.
    #[must_use]
    pub fn approved_save_roots(&self) -> &[PathBuf] {
        &self.approved_save_roots
    }

    /// Requests that the supervisor authorize `path` via its in-memory `Admin` token,
    /// persisting `approved_save_roots` and triggering an engine respawn cleanly.
    pub fn approve_save_root(&mut self, path: &Path) -> Result<String, AppError> {
        let sanitized = bt_state::sanitize_resume_save_path(&path.to_string_lossy())
            .map_err(|e| AppError::InvalidArgs(format!("invalid save root: {e}")))?;
        let path_buf = PathBuf::from(&sanitized);
        if !path_buf.is_absolute() {
            return Err(AppError::InvalidArgs(format!(
                "selected folder '{}' must be an absolute path",
                path_buf.display()
            )));
        }
        let Some(ref mut stdin) = self.stdin else {
            return Err(AppError::InvalidArgs(
                "supervisor stdin control pipe unavailable".to_owned(),
            ));
        };
        let cmd = SupervisorControlCmd::ApproveSaveRoot {
            path: sanitized.clone(),
        };
        let mut encoded = serde_json::to_vec(&cmd).map_err(|e| {
            AppError::InvalidArgs(format!("failed encoding supervisor control command: {e}"))
        })?;
        encoded.push(b'\n');
        stdin
            .write_all(&encoded)
            .and_then(|()| stdin.flush())
            .map_err(AppError::Lock)?;
        if !self
            .approved_save_roots
            .iter()
            .any(|existing| existing.as_path() == path_buf.as_path())
        {
            self.approved_save_roots.push(path_buf);
        }
        Ok(sanitized)
    }

    /// Requests that the supervisor remove `path` from `approved_save_roots` via its in-memory
    /// `Admin` token, persisting the updated list and triggering an engine respawn cleanly.
    pub fn remove_save_root(&mut self, path: &Path) -> Result<String, AppError> {
        let sanitized = bt_state::sanitize_resume_save_path(&path.to_string_lossy())
            .map_err(|e| AppError::InvalidArgs(format!("invalid save root: {e}")))?;
        let path_buf = PathBuf::from(&sanitized);
        if !path_buf.is_absolute() {
            return Err(AppError::InvalidArgs(format!(
                "selected folder '{}' must be an absolute path",
                path_buf.display()
            )));
        }
        let Some(ref mut stdin) = self.stdin else {
            return Err(AppError::InvalidArgs(
                "supervisor stdin control pipe unavailable".to_owned(),
            ));
        };
        let cmd = SupervisorControlCmd::RemoveSaveRoot {
            path: sanitized.clone(),
        };
        let mut encoded = serde_json::to_vec(&cmd).map_err(|e| {
            AppError::InvalidArgs(format!("failed encoding supervisor control command: {e}"))
        })?;
        encoded.push(b'\n');
        stdin
            .write_all(&encoded)
            .and_then(|()| stdin.flush())
            .map_err(AppError::Lock)?;
        let candidate_remaining: Vec<PathBuf> = self
            .approved_save_roots
            .iter()
            .filter(|existing| !same_save_root_path(&existing.display().to_string(), &sanitized))
            .cloned()
            .collect();
        if !candidate_remaining.is_empty() {
            self.approved_save_roots = candidate_remaining;
        }
        Ok(sanitized)
    }

    /// Returns whether `StandardRemote` file deletion was enabled on launch.
    #[must_use]
    pub const fn allow_standard_remote_delete_files(&self) -> bool {
        self.allow_standard_remote_delete_files
    }

    /// Stops the supervisor (closing its stdin pipe and enforcing `<= 3s` shutdown).
    pub async fn shutdown(mut self) -> ShutdownReport {
        let wall_start = Instant::now();
        drop(self.stdin.take());
        let budget = Duration::from_millis(MAX_GRACEFUL_SHUTDOWN_MS);
        if let Some(ref mut child) = self.child {
            loop {
                match self.group.try_wait(child) {
                    Ok(Some(_)) => break,
                    Ok(None) if wall_start.elapsed() < budget => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    _ => {
                        let _ = self.group.terminate(1);
                        let _ = child.wait();
                        break;
                    }
                }
            }
        }
        self.child = None;
        let elapsed_ms = u64::try_from(wall_start.elapsed().as_millis()).unwrap_or(u64::MAX);
        ShutdownReport {
            elapsed_ms,
            within_3s_budget: elapsed_ms <= MAX_GRACEFUL_SHUTDOWN_MS.saturating_add(50),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supervisor_respawn_enables_prefer_persisted_network_cli_flag() {
        let mut cfg = SupervisorConfig::from_daemon_config(
            DaemonConfig {
                data_dir: PathBuf::from("bt-sup-unit-test"),
                prefer_persisted_network: false,
                ..DaemonConfig::default()
            },
            PathBuf::from("diskreted"),
            false,
        );
        let initial_args = engine_cli_args_from_config(&cfg.daemon_config, None);
        assert!(
            !initial_args
                .iter()
                .any(|a| a == "--prefer-persisted-network"),
            "initial args should reflect prefer_persisted_network=false"
        );

        apply_respawn_prefer_persisted(&mut cfg, false);
        assert!(
            !cfg.daemon_config.prefer_persisted_network,
            "non-network respawns (save-root approval or crash) must keep prefer_persisted_network=false"
        );
        let non_net_respawn_args = engine_cli_args_from_config(&cfg.daemon_config, None);
        assert!(
            !non_net_respawn_args
                .iter()
                .any(|a| a == "--prefer-persisted-network"),
            "non-network respawn args must omit --prefer-persisted-network, got {non_net_respawn_args:?}"
        );

        apply_respawn_prefer_persisted(&mut cfg, true);
        assert!(cfg.daemon_config.prefer_persisted_network);
        let respawn_args = engine_cli_args_from_config(&cfg.daemon_config, None);
        assert!(
            respawn_args
                .iter()
                .any(|a| a == "--prefer-persisted-network"),
            "restart_required respawn args must pass --prefer-persisted-network, got {respawn_args:?}"
        );
    }

    #[test]
    fn bootstrap_tokens_and_encoded_payload_zeroize_secrets_on_wipe() {
        let mut payload = ZeroizingBootstrapTokens(BootstrapTokens {
            admin_token: Some("admin_secret_tok_987654".to_owned()),
            desktop_token: Some("desktop_secret_tok_123456".to_owned()),
        });
        let encoded = Zeroizing::new(
            serde_json::to_vec(&payload.0)
                .unwrap_or_else(|e| panic!("serialize bootstrap tokens: {e}")),
        );
        assert!(encoded.windows(16).any(|w| w == b"admin_secret_tok"));
        payload.wipe_secrets();
        assert!(payload.0.admin_token.as_deref().is_some_and(str::is_empty));
        assert!(
            payload
                .0
                .desktop_token
                .as_deref()
                .is_some_and(str::is_empty)
        );
        drop(encoded);
    }
}
