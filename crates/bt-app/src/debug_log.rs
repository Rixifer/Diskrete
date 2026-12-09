//! Redacted, size-capped, rotating live debug logger (`bt-app`).
//!
//! Every log line passes through [`bt_state::redact_sensitive`] before
//! hitting disk or stderr so tracker passkeys, URL userinfo credentials,
//! bearer tokens, cookies, and API secrets are never written.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use bt_core::DebugLogHook;
use bt_state::redact_sensitive;

/// Default maximum size per debug log file before rotating to `<path>.prev` (`16 MiB`).
pub const DEFAULT_MAX_DEBUG_LOG_BYTES: u64 = 16 * 1024 * 1024;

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
        let home_dir = std::env::var("USERPROFILE")
            .ok()
            .or_else(|| std::env::var("HOME").ok())
            .map(|s| s.trim_end_matches(['/', '\\']).to_owned())
            .filter(|s| s.len() > 2);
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

        if let Ok(mut guard) = self.inner.lock()
            && !guard.rotation_failed
        {
            if guard.current_bytes.saturating_add(line_len) > self.max_bytes {
                // Close the active file handle before removing `.prev` and renaming so Windows
                // never refuses rotation due to an open handle.
                if let Some(mut open_file) = guard.file.take() {
                    let _ = open_file.flush();
                    drop(open_file);
                }
                let _ = std::fs::remove_file(&self.prev_path);
                if std::fs::rename(&self.path, &self.prev_path).is_err() {
                    guard.rotation_failed = true;
                    return;
                }
                match open_debug_file(&self.path) {
                    Ok(fresh) => {
                        guard.file = Some(fresh);
                        guard.current_bytes = 0;
                    }
                    Err(_) => {
                        guard.rotation_failed = true;
                        return;
                    }
                }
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
        if max_lines == 0 || max_bytes == 0 {
            return Vec::new();
        }
        let Ok(mut file) = File::open(&self.path) else {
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
                if let Some(ref home) = self.home_dir {
                    redacted = sanitize_home_prefix(&redacted, home);
                }
                sanitize_single_line(&redacted)
            })
            .collect();
        let skip = all_lines.len().saturating_sub(max_lines);
        all_lines.into_iter().skip(skip).collect()
    }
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
        std::fs::create_dir_all(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    opts.open(path)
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
}
