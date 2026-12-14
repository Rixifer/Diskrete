//! Redacted, size-capped, rotating live debug logger (`bt-app`).
//!
//! Every log line passes through [`bt_state::redact_sensitive`] before
//! hitting disk or stderr so tracker passkeys, URL userinfo credentials,
//! bearer tokens, cookies, and API secrets are never written.

use std::ffi::OsString;
use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use bt_api::{ControlError, DebugLogService, DebugLogStatusView};
use bt_core::{DebugLogHook, SessionHandle};
use bt_sim::BoxFuture;
use bt_state::{StateStore, redact_sensitive};

/// Default maximum size per debug log file before rotating to `<path>.prev` (`16 MiB`).
pub const DEFAULT_MAX_DEBUG_LOG_BYTES: u64 = 16 * 1024 * 1024;
/// Persistent `app_meta` key storing whether runtime Debug Mode is enabled (`b"1"` / `b"0"`).
pub const DEBUG_MODE_META_KEY: &str = "debug_mode_enabled";
/// User-facing privacy guarantee surfaced with debug log tails.
pub const DEBUG_LOG_REDACTION_NOTICE: &str = "Passkeys, tokens, URL credentials, cookies, and user home directories are redacted before writing.";

fn detect_home_dir() -> Option<String> {
    std::env::var("USERPROFILE")
        .ok()
        .or_else(|| std::env::var("HOME").ok())
        .map(|s| s.trim_end_matches(['/', '\\']).to_owned())
        .filter(|s| s.len() > 2)
}

struct DebugLogInner {
    file: Option<File>,
    current_bytes: u64,
    rotation_failed: bool,
}

/// Thread-safe redacted rotating debug logger writing single-line diagnostic events.
#[derive(Clone)]
pub struct DebugLogger {
    path: PathBuf,
    prev_path: PathBuf,
    home_dir: Option<String>,
    also_stderr: bool,
    max_bytes: u64,
    inner: Arc<Mutex<DebugLogInner>>,
}

impl std::fmt::Debug for DebugLogger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DebugLogger")
            .field("path", &self.path)
            .field("also_stderr", &self.also_stderr)
            .field("max_bytes", &self.max_bytes)
            .finish()
    }
}

impl DebugLogger {
    /// Opens (or creates) a redacted debug log at `path` with the default `16 MiB` rotation cap.
    pub fn open(path: PathBuf, also_stderr: bool) -> std::io::Result<Self> {
        Self::open_with_max_bytes(path, also_stderr, DEFAULT_MAX_DEBUG_LOG_BYTES)
    }

    /// Opens (or creates) a redacted debug log at `path` with a custom `max_bytes` rotation cap.
    pub fn open_with_max_bytes(
        path: PathBuf,
        also_stderr: bool,
        max_bytes: u64,
    ) -> std::io::Result<Self> {
        let file = open_debug_file(&path)?;
        let current_bytes = file.metadata().map(|m| m.len()).unwrap_or(0);
        let mut prev_os = OsString::from(path.as_os_str());
        prev_os.push(".prev");
        let home_dir = detect_home_dir();
        Ok(Self {
            path,
            prev_path: PathBuf::from(prev_os),
            home_dir,
            also_stderr,
            max_bytes: max_bytes.max(1024),
            inner: Arc::new(Mutex::new(DebugLogInner {
                file: Some(file),
                current_bytes,
                rotation_failed: false,
            })),
        })
    }

    /// Returns the active log file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Closes the open file handle (used prior to clearing the active log on Windows).
    fn close_handle(&self) {
        if let Ok(mut guard) = self.inner.lock()
            && let Some(mut open_file) = guard.file.take()
        {
            let _ = open_file.flush();
            drop(open_file);
            guard.current_bytes = 0;
        }
    }

    /// Writes a single redacted, newline-normalized diagnostic entry and flushes immediately.
    pub fn log(&self, component: &str, message: &str) {
        let mut sanitized = redact_sensitive(message);
        if let Some(ref home) = self.home_dir {
            sanitized = sanitize_home_prefix(&sanitized, home);
        }
        let single_line = sanitize_single_line(&sanitized);
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_u128, |d| d.as_millis());
        let line = format!("{now_ms} [{component}] {single_line}\n");
        let line_len = u64::try_from(line.len()).unwrap_or(u64::MAX);

        if let Ok(mut guard) = self.inner.lock() {
            if guard.current_bytes.saturating_add(line_len) > self.max_bytes
                || (guard.rotation_failed && guard.current_bytes > 0 && self.path.exists())
            {
                // Close the active file handle before removing `.prev` and renaming so Windows
                // never refuses rotation due to an open handle.
                if let Some(mut open_file) = guard.file.take() {
                    let _ = open_file.flush();
                    drop(open_file);
                }
                let _ = std::fs::remove_file(&self.prev_path);
                if std::fs::rename(&self.path, &self.prev_path).is_err() {
                    guard.rotation_failed = true;
                    // Reopen the active file if possible so subsequent writes recover and retry
                    // rotation once the transient lock clears instead of latching off forever.
                    if let Ok(reopened) = open_debug_file(&self.path) {
                        guard.file = Some(reopened);
                    }
                    return;
                }
                match open_debug_file(&self.path) {
                    Ok(fresh) => {
                        guard.file = Some(fresh);
                        guard.current_bytes = 0;
                        guard.rotation_failed = false;
                    }
                    Err(_) => {
                        guard.rotation_failed = true;
                        return;
                    }
                }
            }
            if guard.file.is_none()
                && let Ok(fresh) = open_debug_file(&self.path)
            {
                guard.file = Some(fresh);
                guard.rotation_failed = false;
            }
            if let Some(ref mut f) = guard.file
                && f.write_all(line.as_bytes()).is_ok()
            {
                let _ = f.flush();
                guard.current_bytes = guard.current_bytes.saturating_add(line_len);
            }
        }

        if self.also_stderr {
            eprintln!("{}", line.trim_end());
        }
    }

    /// Returns a [`DebugLogHook`] forwarding `bt-core` events into this logger.
    #[must_use]
    pub fn as_core_hook(&self) -> DebugLogHook {
        let logger = self.clone();
        Arc::new(move |msg: &str| logger.log("core", msg))
    }

    /// Reads up to the trailing `max_lines` entries within the final `max_bytes` of the active
    /// log file, re-applying passkey, credential, and home-directory redaction on every line.
    #[must_use]
    pub fn read_redacted_tail(&self, max_lines: usize, max_bytes: usize) -> Vec<String> {
        read_redacted_tail_from_path(&self.path, self.home_dir.as_deref(), max_lines, max_bytes)
    }
}

/// Thread-safe runtime toggle controller around [`DebugLogger`] with persisted state & engine
/// gating.
#[derive(Clone)]
pub struct DebugLogController {
    log_path: PathBuf,
    prev_path: PathBuf,
    home_dir: Option<String>,
    also_stderr: bool,
    max_bytes: u64,
    enabled: Arc<AtomicBool>,
    logger: Arc<Mutex<Option<DebugLogger>>>,
    state: Option<Arc<dyn StateStore>>,
    session: Arc<RwLock<Option<SessionHandle>>>,
}

impl std::fmt::Debug for DebugLogController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DebugLogController")
            .field("log_path", &self.log_path)
            .field("enabled", &self.enabled.load(Ordering::Relaxed))
            .field("also_stderr", &self.also_stderr)
            .field("max_bytes", &self.max_bytes)
            .finish()
    }
}

impl DebugLogController {
    /// Creates a runtime debug log controller. When `initial_enabled` is `false`, no log file or
    /// directory is created on disk until Debug Mode is toggled on.
    pub fn new(
        log_path: PathBuf,
        also_stderr: bool,
        initial_enabled: bool,
        state: Option<Arc<dyn StateStore>>,
    ) -> std::io::Result<Self> {
        Self::new_with_max_bytes(
            log_path,
            also_stderr,
            DEFAULT_MAX_DEBUG_LOG_BYTES,
            initial_enabled,
            state,
        )
    }

    /// Creates a runtime debug log controller with a custom rotation byte limit.
    pub fn new_with_max_bytes(
        log_path: PathBuf,
        also_stderr: bool,
        max_bytes: u64,
        initial_enabled: bool,
        state: Option<Arc<dyn StateStore>>,
    ) -> std::io::Result<Self> {
        let clamped_max = max_bytes.max(1024);
        let initial_logger = if initial_enabled {
            Some(DebugLogger::open_with_max_bytes(
                log_path.clone(),
                also_stderr,
                clamped_max,
            )?)
        } else {
            None
        };
        let mut prev_os = OsString::from(log_path.as_os_str());
        prev_os.push(".prev");
        Ok(Self {
            log_path,
            prev_path: PathBuf::from(prev_os),
            home_dir: detect_home_dir(),
            also_stderr,
            max_bytes: clamped_max,
            enabled: Arc::new(AtomicBool::new(initial_enabled)),
            logger: Arc::new(Mutex::new(initial_logger)),
            state,
            session: Arc::new(RwLock::new(None)),
        })
    }

    /// Attaches the live [`SessionHandle`] and synchronizes the shard debug gate with this
    /// controller's active state.
    pub fn attach_session(&self, session: SessionHandle) {
        let on = self.is_enabled();
        session.set_debug_log_enabled(on);
        if let Ok(mut guard) = self.session.write() {
            *guard = Some(session);
        }
    }

    /// Returns whether runtime Debug Mode is currently enabled.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    /// Writes a redacted entry only when runtime Debug Mode is enabled.
    pub fn log(&self, component: &str, message: &str) {
        if !self.enabled.load(Ordering::Relaxed) {
            return;
        }
        let cloned = self
            .logger
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().cloned());
        if let Some(logger) = cloned {
            logger.log(component, message);
        }
    }

    /// Returns a [`DebugLogHook`] forwarding `bt-core` events when Debug Mode is enabled.
    #[must_use]
    pub fn as_core_hook(&self) -> DebugLogHook {
        let ctrl = self.clone();
        Arc::new(move |msg: &str| ctrl.log("core", msg))
    }

    /// Reads up to the trailing `max_lines` redacted lines from the configured debug log path.
    #[must_use]
    pub fn read_redacted_tail(&self, max_lines: usize, max_bytes: usize) -> Vec<String> {
        read_redacted_tail_from_path(
            &self.log_path,
            self.home_dir.as_deref(),
            max_lines,
            max_bytes,
        )
    }

    fn current_file_size_bytes(&self) -> u64 {
        std::fs::symlink_metadata(&self.log_path)
            .ok()
            .filter(|m| !m.file_type().is_symlink() && m.is_file())
            .map_or(0, |m| m.len())
    }

    fn status_snapshot(&self, max_lines: usize) -> DebugLogStatusView {
        let lines = self.read_redacted_tail(max_lines, 64 * 1024);
        let log_dir = self
            .log_path
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        DebugLogStatusView {
            enabled: self.is_enabled(),
            log_path: self.log_path.to_string_lossy().into_owned(),
            log_dir,
            file_size_bytes: self.current_file_size_bytes(),
            max_bytes: self.max_bytes,
            lines,
            redaction_notice: DEBUG_LOG_REDACTION_NOTICE.to_owned(),
        }
    }

    fn sync_session_gate(&self, enabled: bool) {
        if let Ok(guard) = self.session.read()
            && let Some(ref session) = *guard
        {
            session.set_debug_log_enabled(enabled);
        }
    }
}

impl DebugLogService for DebugLogController {
    fn is_enabled(&self) -> bool {
        DebugLogController::is_enabled(self)
    }

    fn status_and_tail(
        &self,
        max_lines: usize,
    ) -> BoxFuture<'_, Result<DebugLogStatusView, ControlError>> {
        let clamped = max_lines.clamp(1, 500);
        let view = self.status_snapshot(clamped);
        Box::pin(async move { Ok(view) })
    }

    fn set_enabled(
        &self,
        enabled: bool,
    ) -> BoxFuture<'_, Result<DebugLogStatusView, ControlError>> {
        let ctrl = self.clone();
        Box::pin(async move {
            if enabled {
                {
                    let mut guard = ctrl.logger.lock().map_err(|_| {
                        ControlError::Internal("debug log mutex poisoned".to_owned())
                    })?;
                    if guard.is_none() {
                        let opened = DebugLogger::open_with_max_bytes(
                            ctrl.log_path.clone(),
                            ctrl.also_stderr,
                            ctrl.max_bytes,
                        )?;
                        *guard = Some(opened);
                    }
                }
                ctrl.enabled.store(true, Ordering::Release);
                ctrl.sync_session_gate(true);
                if let Some(ref st) = ctrl.state {
                    st.save_meta(DEBUG_MODE_META_KEY, b"1").await?;
                }
                ctrl.log("daemon", "debug mode enabled");
            } else {
                ctrl.log("daemon", "debug mode disabled");
                ctrl.enabled.store(false, Ordering::Release);
                ctrl.sync_session_gate(false);
                {
                    let mut guard = ctrl.logger.lock().map_err(|_| {
                        ControlError::Internal("debug log mutex poisoned".to_owned())
                    })?;
                    if let Some(prev_logger) = guard.take() {
                        prev_logger.close_handle();
                        drop(prev_logger);
                    }
                }
                if let Some(ref st) = ctrl.state {
                    st.save_meta(DEBUG_MODE_META_KEY, b"0").await?;
                }
            }
            Ok(ctrl.status_snapshot(200))
        })
    }

    fn clear(&self) -> BoxFuture<'_, Result<DebugLogStatusView, ControlError>> {
        let ctrl = self.clone();
        Box::pin(async move {
            {
                let mut guard = ctrl
                    .logger
                    .lock()
                    .map_err(|_| ControlError::Internal("debug log mutex poisoned".to_owned()))?;
                if let Some(prev_logger) = guard.take() {
                    prev_logger.close_handle();
                    drop(prev_logger);
                }
                for candidate in [&ctrl.log_path, &ctrl.prev_path] {
                    match std::fs::remove_file(candidate) {
                        Ok(()) => {}
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                        Err(err) => return Err(ControlError::Io(err)),
                    }
                }
                if ctrl.is_enabled() {
                    let fresh = DebugLogger::open_with_max_bytes(
                        ctrl.log_path.clone(),
                        ctrl.also_stderr,
                        ctrl.max_bytes,
                    )?;
                    *guard = Some(fresh);
                }
            }
            if ctrl.is_enabled() {
                ctrl.log("daemon", "debug log cleared");
            }
            Ok(ctrl.status_snapshot(200))
        })
    }
}

fn read_redacted_tail_from_path(
    path: &Path,
    home_dir: Option<&str>,
    max_lines: usize,
    max_bytes: usize,
) -> Vec<String> {
    if max_lines == 0 || max_bytes == 0 {
        return Vec::new();
    }
    let Ok(mut file) = bt_sys::fs::open_owner_only_file_0600(path, false, false) else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    let len = meta.len();
    if len == 0 {
        return Vec::new();
    }
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    let start = len.saturating_sub(max_u64);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    let take_limit = max_u64.saturating_add(1);
    if file.take(take_limit).read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let lossy = String::from_utf8_lossy(&buf);
    let mut iter = lossy.lines();
    if start > 0 {
        // Discard potentially mid-line fragment at the seek boundary.
        let _ = iter.next();
    }
    let all_lines: Vec<String> = iter
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let mut redacted = redact_sensitive(line);
            if let Some(home) = home_dir {
                redacted = sanitize_home_prefix(&redacted, home);
            }
            sanitize_single_line(&redacted)
        })
        .collect();
    let skip = all_lines.len().saturating_sub(max_lines);
    all_lines.into_iter().skip(skip).collect()
}

fn sanitize_home_prefix(raw: &str, home: &str) -> String {
    let redacted = raw.replace(home, "~");
    let swapped = if home.contains('\\') {
        home.replace('\\', "/")
    } else {
        home.replace('/', "\\")
    };
    if swapped != home {
        redacted.replace(&swapped, "~")
    } else {
        redacted
    }
}

fn sanitize_single_line(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\r' | '\n' | '\0' => out.push(' '),
            _ => out.push(ch),
        }
    }
    out
}

fn open_debug_file(path: &Path) -> std::io::Result<File> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        match std::fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "refusing symlink or non-directory debug log parent: {}",
                            parent.display()
                        ),
                    ));
                }
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt as _;
                    const REPARSE: u32 = 0x0400;
                    if (meta.file_attributes() & REPARSE) != 0 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            format!(
                                "refusing Windows reparse point debug log parent: {}",
                                parent.display()
                            ),
                        ));
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                bt_sys::fs::ensure_owner_only_dir(parent)?;
            }
            Err(err) => return Err(err),
        }
    }
    let mut file = bt_sys::fs::open_owner_only_file_0600(path, true, false)?;
    file.seek(SeekFrom::End(0))?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_test_log(tag: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_u128, |d| d.as_nanos());
        std::env::temp_dir().join(format!(
            "bt-app-debuglog-{tag}-{}-{nonce}.log",
            std::process::id()
        ))
    }

    #[test]
    fn debug_logger_redacts_passkeys_bearer_tokens_and_url_credentials() {
        let log_path = unique_test_log("redact");
        let logger = DebugLogger::open(log_path.clone(), false)
            .unwrap_or_else(|e| panic!("open debug log failed: {e}"));

        logger.log(
            "core",
            "tracker announce err url=https://tracker.priv/announce?passkey=supersecret123&info_hash=abcd",
        );
        logger.log("api", "Authorization: Bearer tok123 failed");
        logger.log("api", "Cookie: bt_session=cookie123");
        logger.log(
            "core",
            "magnet:?xt=urn:btih:ABCDEF1234567890&dn=private-title",
        );
        logger.log(
            "net",
            "proxy connect http://alice:hunter2@proxy.local:8080/api\nline2",
        );
        let hook = logger.as_core_hook();
        hook("peer connected token=xyz999");

        let contents = std::fs::read_to_string(&log_path)
            .unwrap_or_else(|e| panic!("read debug log failed: {e}"));
        assert!(contents.contains("[core]"));
        assert!(contents.contains("[api]"));
        assert!(contents.contains("[REDACTED]"));
        assert!(!contents.contains("supersecret123"));
        assert!(!contents.contains("tok123"));
        assert!(!contents.contains("hunter2"));
        assert!(!contents.contains("xyz999"));
        assert!(!contents.contains("cookie123"));
        assert!(!contents.contains("ABCDEF1234567890"));
        assert!(!contents.contains("info_hash=abcd"));
        assert!(contents.contains("http://alice:[REDACTED]@proxy.local:8080/api line2"));

        let _ = std::fs::remove_file(&log_path);
    }

    #[test]
    fn debug_logger_rotates_to_prev_when_max_bytes_exceeded() {
        let log_path = unique_test_log("rotate");
        let logger = DebugLogger::open_with_max_bytes(log_path.clone(), false, 1024)
            .unwrap_or_else(|e| panic!("open debug log failed: {e}"));
        let prev_path = logger.prev_path.clone();

        let payload = "x".repeat(300);
        for _ in 0..8_u8 {
            logger.log("heartbeat", &payload);
        }

        assert!(prev_path.exists(), "expected rotated .prev log file");
        let cur_len = std::fs::metadata(&log_path)
            .map(|m| m.len())
            .unwrap_or(u64::MAX);
        assert!(cur_len <= 1024);

        // Trigger a second rotation over existing `.prev` (specifically exercises Windows handle release).
        for _ in 0..8_u8 {
            logger.log("heartbeat", &payload);
        }
        assert!(prev_path.exists(), "expected second rotation over .prev");
        let rot_failed = logger
            .inner
            .lock()
            .map(|g| g.rotation_failed)
            .unwrap_or(true);
        assert!(!rot_failed, "Windows DebugLogger rotation must not fail");

        let _ = std::fs::remove_file(&log_path);
        let _ = std::fs::remove_file(&prev_path);
    }

    #[test]
    fn sanitize_home_prefix_masks_os_username_paths() {
        assert_eq!(
            sanitize_home_prefix(r"save=C:\Users\Alice\Downloads\file.mkv", r"C:\Users\Alice"),
            r"save=~\Downloads\file.mkv"
        );
        assert_eq!(
            sanitize_home_prefix("save=C:/Users/Alice/Downloads/file.mkv", r"C:\Users\Alice"),
            "save=~/Downloads/file.mkv"
        );
    }

    #[test]
    fn read_redacted_tail_bounds_lines_and_strips_sensitive_tokens() {
        let log_path = unique_test_log("tail");
        let logger = DebugLogger::open(log_path.clone(), false)
            .unwrap_or_else(|e| panic!("open debug log failed: {e}"));
        logger.log("core", "line one ok");
        logger.log(
            "api",
            "Authorization: Bearer tailtok_secret https://tracker.org/announce?passkey=tail_passkey_99",
        );
        logger.log("net", "line three ok");

        let tail = logger.read_redacted_tail(2, 4096);
        assert_eq!(tail.len(), 2);
        let joined = tail.join("\n");
        assert!(!joined.contains("tailtok_secret"));
        assert!(!joined.contains("tail_passkey_99"));
        assert!(joined.contains("line three ok"));

        let _ = std::fs::remove_file(&log_path);
    }

    #[tokio::test]
    async fn debug_log_controller_off_by_default_toggles_persists_clears_and_gates_core_hook() {
        let base_dir = std::env::temp_dir().join(format!(
            "bt-app-debugctrl-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0_u128, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&base_dir).unwrap_or_else(|e| panic!("mkdir base: {e}"));
        let db_path = base_dir.join("state.sqlite");
        let log_path = base_dir.join("logs").join("diskrete-debug.log");
        let store = Arc::new(
            bt_state::SqliteStateStore::open(bt_state::StateStoreConfig::new(&db_path))
                .unwrap_or_else(|e| panic!("open sqlite: {e}")),
        );

        let ctrl = DebugLogController::new(
            log_path.clone(),
            false,
            false,
            Some(Arc::clone(&store) as Arc<dyn StateStore>),
        )
        .unwrap_or_else(|e| panic!("controller init: {e}"));

        // Off by default: zero directories/files created on disk and core hook emits nothing.
        assert!(!ctrl.is_enabled());
        assert!(!log_path.exists());
        let hook = ctrl.as_core_hook();
        hook("suppressed message before enable");
        assert!(!log_path.exists());

        // Toggle ON at runtime: creates log file, persists state, and emits redacted entries.
        let on_view = ctrl
            .set_enabled(true)
            .await
            .unwrap_or_else(|e| panic!("enable debug mode: {e}"));
        assert!(on_view.enabled);
        assert!(log_path.exists());
        hook("tracker announce err url=https://priv.site/announce?passkey=ctrl_secret_999");

        let tail = ctrl.read_redacted_tail(50, 64 * 1024);
        let joined = tail.join("\n");
        assert!(joined.contains("debug mode enabled"));
        assert!(!joined.contains("ctrl_secret_999"));
        assert!(joined.contains("[REDACTED]"));

        // Verify persisted toggle across controller reload from SQLite.
        let persisted = store
            .load_meta(DEBUG_MODE_META_KEY)
            .await
            .unwrap_or_else(|e| panic!("load meta: {e}"));
        assert_eq!(persisted.as_deref(), Some(b"1".as_slice()));
        let reloaded = DebugLogController::new(
            log_path.clone(),
            false,
            persisted.as_deref() == Some(b"1".as_slice()),
            Some(Arc::clone(&store) as Arc<dyn StateStore>),
        )
        .unwrap_or_else(|e| panic!("reload controller: {e}"));
        assert!(reloaded.is_enabled());

        // Clear removes prior lines while keeping Debug Mode recording.
        let cleared = reloaded
            .clear()
            .await
            .unwrap_or_else(|e| panic!("clear logs: {e}"));
        assert!(cleared.enabled);
        let after_clear = cleared.lines.join("\n");
        assert!(!after_clear.contains("tracker announce err"));
        assert!(after_clear.contains("debug log cleared"));

        // Toggle OFF: stops writing and persists `b"0"`.
        let off_view = reloaded
            .set_enabled(false)
            .await
            .unwrap_or_else(|e| panic!("disable debug mode: {e}"));
        assert!(!off_view.enabled);
        let count_before_suppressed = off_view.lines.len();
        let reloaded_hook = reloaded.as_core_hook();
        reloaded_hook("suppressed after disable");
        let after_off = reloaded
            .status_and_tail(200)
            .await
            .unwrap_or_else(|e| panic!("tail after off: {e}"));
        assert_eq!(after_off.lines.len(), count_before_suppressed);
        assert_eq!(
            store
                .load_meta(DEBUG_MODE_META_KEY)
                .await
                .unwrap_or_else(|e| panic!("load meta off: {e}"))
                .as_deref(),
            Some(b"0".as_slice())
        );

        drop(store);
        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn debug_log_controller_disable_closes_handle_and_recovers_from_rotation_error() {
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0_u128, |d| d.as_nanos());
        let base_dir = std::env::temp_dir().join(format!(
            "diskrete-debug-m11-{}-{now_ns}",
            std::process::id(),
        ));
        let log_path = base_dir.join("debug.log");
        let prev_path = base_dir.join("debug.log.prev");

        // 1. Disabling the controller must immediately drop the open file handle so external
        //    deletion/removal succeeds even while the controller remains alive (Windows lock).
        let ctrl = DebugLogController::new(log_path.clone(), false, true, None)
            .unwrap_or_else(|e| panic!("init controller: {e}"));
        ctrl.log("test", "before-disable");
        assert!(log_path.exists());
        ctrl.set_enabled(false)
            .await
            .unwrap_or_else(|e| panic!("disable controller: {e}"));
        std::fs::remove_file(&log_path).unwrap_or_else(|e| {
            panic!("log file must be unlocked and removable after disable: {e}")
        });
        ctrl.set_enabled(true)
            .await
            .unwrap_or_else(|e| panic!("re-enable controller: {e}"));
        ctrl.log("test", "after-reenable");
        assert!(
            ctrl.read_redacted_tail(20, 4096)
                .join("\n")
                .contains("after-reenable")
        );
        drop(ctrl);

        // 2. A transient rotation failure (e.g. `.prev` is an existing non-empty directory) must
        //    set rotation_failed = true while obstructed and recover once the obstruction clears.
        let logger = DebugLogger::open_with_max_bytes(log_path.clone(), false, 1024)
            .unwrap_or_else(|e| panic!("open logger: {e}"));
        let seed = "s".repeat(700);
        logger.log("test", &seed);
        std::fs::create_dir_all(prev_path.join("obstruction"))
            .unwrap_or_else(|e| panic!("create prev_path obstruction dir: {e}"));
        // Trigger rotation past 1024 bytes while `debug.log.prev` is a non-empty directory.
        let overflow = "b".repeat(500);
        logger.log("test", &overflow);
        assert!(
            logger
                .inner
                .lock()
                .map(|g| g.rotation_failed)
                .unwrap_or(false),
            "rotation_failed must be true while debug.log.prev is obstructed"
        );
        // Clear the transient obstruction; subsequent writes must recover and rotate cleanly.
        std::fs::remove_dir_all(&prev_path)
            .unwrap_or_else(|e| panic!("remove obstruction dir: {e}"));
        logger.log("test", "recovered-after-transient-rotation-failure");
        assert!(
            !logger
                .inner
                .lock()
                .map(|g| g.rotation_failed)
                .unwrap_or(true),
            "rotation_failed must clear once transient obstruction is removed"
        );
        assert!(
            prev_path.exists(),
            "debug.log.prev must exist after rotation recovers"
        );
        let tail = logger.read_redacted_tail(20, 4096).join("\n");
        assert!(
            tail.contains("recovered-after-transient-rotation-failure"),
            "logger must recover after transient rotation failure; tail={tail}"
        );

        logger.close_handle();
        let _ = std::fs::remove_dir_all(&base_dir);
    }
}
