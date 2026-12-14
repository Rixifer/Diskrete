//! Compartment-routed opt-in release check and streaming verified artifact downloader (`bt-app`).
//!
//! Security and privacy invariants:
//! - Background checks stay off (`auto_check_enabled = false`) unless explicitly enabled.
//! - All manifest, signature, and artifact transfers route through `bt_net::NetTransport`
//!   with `https:` enforcement, strict SSRF/IDNA/redirect checks, and zero telemetry headers.
//! - Artifacts stream directly into an owner-only `<state_dir>/updates/<version>/<filename>.part`
//!   file while computing SHA-256 incrementally, fail closed and unlink `.part` on any size or
//!   digest mismatch, and rename atomically only after verification passes.

use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bt_api::{
    ApiError, ControlError, RbacScope, UpdateArtifactView, UpdateCandidateView, UpdateConfig,
    UpdateConfigPatch, UpdateDownloadReport, UpdateDownloadRequest, UpdateService,
    UpdateStatusSnapshot, hex_encode,
};
use bt_net::http::MAX_HTTP_HEADER_BYTES;
use bt_net::{
    CompartmentPolicy, NetError, NetTransport, RustlsTransportStream, StrictTlsConfig,
    TransportStream,
};
use bt_sim::BoxFuture;
use bt_state::StateStore;
use bt_tracker::{
    ParsedTrackerUrl, SsrfPolicy, TrackerError, TrackerScheme, TrackerUrlPolicy,
    validate_redirect_url,
};
use sha2::{Digest as _, Sha256};

use crate::release_check::{
    DEFAULT_RELEASE_HTTP_TIMEOUT_MS, MAX_RELEASE_REDIRECTS, PINNED_RELEASE_ROOT_PUBKEY_HEX,
    ReleaseArtifact, ReleaseCheckError, ReleaseCheckOptions, ReleaseManifest, SemVer,
    check_compartment_allows_release_url, check_digest_and_size, decode_sha256_hex,
    parse_pinned_root_verifying_key, resolve_release_target, validate_release_url,
    verify_artifact_file, verify_release_from_urls, write_all_stream,
};

/// Maximum release artifact download size (`256 MiB`).
pub const MAX_RELEASE_ARTIFACT_BYTES: u64 = 256 * 1024 * 1024;
/// SQLite `app_meta` key storing serialized [`UpdateConfig`].
pub const UPDATES_CONFIG_META_KEY: &str = "updates_config";
/// SQLite `app_meta` key storing the monotonic anti-rollback `min_seq` floor (`u64` JSON).
pub const UPDATES_MIN_SEQ_META_KEY: &str = "updates_min_seq";

const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;
const MAX_CHUNK_TRAILER_BYTES: usize = 16 * 1024;
const DEFAULT_ARTIFACT_IO_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_ARTIFACT_TOTAL_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const BACKGROUND_INITIAL_DELAY: Duration = Duration::from_secs(30);

/// Detected host installation channel used to decide between standalone download and package hint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallEnvironment {
    pub install_method: &'static str,
    pub package_manager_hint: Option<String>,
}

/// Validates and normalizes an [`UpdateConfig`] (clamping interval to `6..=168` hours and
/// validating any custom `manifest_url` for HTTPS, SSRF, IDNA, and signature URL derivation).
pub fn validate_and_normalize_update_config(cfg: UpdateConfig) -> Result<UpdateConfig, String> {
    let normalized = cfg.normalized();
    if let Some(ref url) = normalized.manifest_url {
        let _ = validate_release_url(url, false).map_err(|e| e.to_string())?;
        let _ = derive_signature_url(url).map_err(|e| e.to_string())?;
    }
    Ok(normalized)
}

/// Maps `(std::env::consts::OS, std::env::consts::ARCH)` to the release target triple.
#[must_use]
pub fn target_triple_for(os: &str, arch: &str) -> String {
    match (os, arch) {
        ("windows", "x86_64") => "x86_64-pc-windows-msvc".to_owned(),
        ("windows", "aarch64") => "aarch64-pc-windows-msvc".to_owned(),
        ("macos", "aarch64") => "aarch64-apple-darwin".to_owned(),
        ("macos", "x86_64") => "x86_64-apple-darwin".to_owned(),
        ("linux", "x86_64") => "x86_64-unknown-linux-gnu".to_owned(),
        ("linux", "aarch64") => "aarch64-unknown-linux-gnu".to_owned(),
        _ => format!("{arch}-unknown-{os}"),
    }
}

/// Returns the target triple for the running host binary.
#[must_use]
pub fn detect_target_triple() -> String {
    target_triple_for(std::env::consts::OS, std::env::consts::ARCH)
}

/// Pure install-channel classifier used by [`detect_install_environment`] and unit tests.
#[must_use]
pub fn detect_install_environment_from(
    exe_path: Option<&Path>,
    flatpak_id: Option<&str>,
    appimage: Option<&str>,
    snap: Option<&str>,
) -> InstallEnvironment {
    if let Some(raw_id) = flatpak_id.map(str::trim).filter(|s| !s.is_empty()) {
        let clean_id = if raw_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            raw_id
        } else {
            "org.diskrete.Desktop"
        };
        return InstallEnvironment {
            install_method: "flatpak",
            package_manager_hint: Some(format!(
                "Installed via Flatpak ({clean_id}). Update with: flatpak update {clean_id}"
            )),
        };
    }

    if appimage.is_some_and(|s| !s.trim().is_empty()) {
        return InstallEnvironment {
            install_method: "standalone",
            package_manager_hint: None,
        };
    }

    if snap.is_some_and(|s| !s.trim().is_empty()) {
        return InstallEnvironment {
            install_method: "package_manager",
            package_manager_hint: Some(
                "Installed via Snap. Update with: snap refresh diskrete".to_owned(),
            ),
        };
    }

    if let Some(path) = exe_path {
        let normalized = path
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        if normalized.starts_with("/opt/homebrew/") || normalized.starts_with("/usr/local/cellar/")
        {
            return InstallEnvironment {
                install_method: "package_manager",
                package_manager_hint: Some(
                    "Installed via Homebrew. Update with: brew upgrade diskrete".to_owned(),
                ),
            };
        }
        if normalized.starts_with("/nix/store/") {
            return InstallEnvironment {
                install_method: "package_manager",
                package_manager_hint: Some(
                    "Installed via Nix. Update through your Nix profile or system configuration."
                        .to_owned(),
                ),
            };
        }
        if normalized.starts_with("/snap/") {
            return InstallEnvironment {
                install_method: "package_manager",
                package_manager_hint: Some(
                    "Installed via Snap. Update with: snap refresh diskrete".to_owned(),
                ),
            };
        }
        if normalized.contains("/windowsapps/") {
            return InstallEnvironment {
                install_method: "package_manager",
                package_manager_hint: Some(
                    "Installed via Windows package store. Update through Microsoft Store or winget."
                        .to_owned(),
                ),
            };
        }
        if normalized.starts_with("/usr/bin/")
            || normalized.starts_with("/usr/sbin/")
            || normalized.starts_with("/usr/lib/")
            || normalized.starts_with("/usr/libexec/")
            || normalized.starts_with("/bin/")
            || normalized.starts_with("/sbin/")
            || normalized.starts_with("/app/bin/")
        {
            return InstallEnvironment {
                install_method: "package_manager",
                package_manager_hint: Some(
                    "Installed via system package manager. Update using your OS package manager."
                        .to_owned(),
                ),
            };
        }
    }

    InstallEnvironment {
        install_method: "standalone",
        package_manager_hint: None,
    }
}

/// Detects whether the current process is running as Flatpak, package-managed, or standalone.
#[must_use]
pub fn detect_install_environment() -> InstallEnvironment {
    let exe_path = std::env::current_exe().ok();
    let flatpak_id = std::env::var("FLATPAK_ID").ok();
    let appimage = std::env::var("APPIMAGE").ok();
    let snap = std::env::var("SNAP").ok();
    detect_install_environment_from(
        exe_path.as_deref(),
        flatpak_id.as_deref(),
        appimage.as_deref(),
        snap.as_deref(),
    )
}

/// Derives the detached `.sig` URL alongside `manifest_url` (`<manifest_url>.sig` before `?query`).
pub fn derive_signature_url(manifest_url: &str) -> Result<String, ReleaseCheckError> {
    let parsed = validate_release_url(manifest_url, false)?;
    let canonical = parsed.canonical_url_no_userinfo();
    let (base, query_opt) = match canonical.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (canonical.as_str(), None),
    };
    if base.ends_with('/') {
        return Err(ReleaseCheckError::PolicyRejected(
            "manifest URL must point to a file rather than a directory".to_owned(),
        ));
    }
    let sig_url = match query_opt {
        Some(q) => format!("{base}.sig?{q}"),
        None => format!("{base}.sig"),
    };
    let _ = validate_release_url(&sig_url, false)?;
    Ok(sig_url)
}

/// Derives the sibling artifact download URL in the same directory as `manifest_url`.
pub fn derive_artifact_url(
    manifest_url: &str,
    filename: &str,
) -> Result<String, ReleaseCheckError> {
    validate_safe_artifact_filename(filename)?;
    let parsed = validate_release_url(manifest_url, false)?;
    let canonical = parsed.canonical_url_no_userinfo();
    let base = canonical
        .split_once('?')
        .map_or(canonical.as_str(), |(b, _)| b);
    if base.ends_with('/') {
        return Err(ReleaseCheckError::PolicyRejected(
            "manifest URL must point to a file rather than a directory".to_owned(),
        ));
    }
    let slash_idx = base.rfind('/').ok_or_else(|| {
        ReleaseCheckError::PolicyRejected("manifest URL missing path separator".to_owned())
    })?;
    let prefix = base.get(..=slash_idx).ok_or_else(|| {
        ReleaseCheckError::PolicyRejected("manifest URL directory prefix error".to_owned())
    })?;
    let artifact_url = format!("{prefix}{filename}");
    let _ = validate_release_url(&artifact_url, false)?;
    Ok(artifact_url)
}

fn validate_safe_artifact_filename(filename: &str) -> Result<(), ReleaseCheckError> {
    let valid = !filename.is_empty()
        && filename == filename.trim()
        && !filename.ends_with(".part")
        && !filename.contains("..")
        && !filename.bytes().any(|b| {
            b <= 0x20
                || b == 0x7f
                || matches!(
                    b,
                    b'/' | b'\\' | b':' | b'*' | b'?' | b'"' | b'<' | b'>' | b'|' | b'#' | b'&'
                )
        });
    if !valid {
        return Err(ReleaseCheckError::InvalidManifest(format!(
            "unsafe release artifact filename '{filename}'"
        )));
    }
    Ok(())
}

fn validate_safe_version_component(version: &str) -> Result<(), ReleaseCheckError> {
    let _ = SemVer::parse(version)?;
    let valid = !version.is_empty()
        && version == version.trim()
        && !version.starts_with('.')
        && !version.ends_with('.')
        && !version.contains("..")
        && !version.bytes().any(|b| {
            b <= 0x20
                || b == 0x7f
                || matches!(
                    b,
                    b'/' | b'\\' | b':' | b'*' | b'?' | b'"' | b'<' | b'>' | b'|'
                )
        });
    if !valid {
        return Err(ReleaseCheckError::InvalidSemver(version.to_owned()));
    }
    Ok(())
}

/// Selects the matching platform artifact from `manifest` (or `explicit_filename` if provided).
pub fn select_platform_artifact<'a>(
    manifest: &'a ReleaseManifest,
    target_triple: &str,
    explicit_filename: Option<&str>,
) -> Result<&'a ReleaseArtifact, ReleaseCheckError> {
    if let Some(name) = explicit_filename.map(str::trim).filter(|s| !s.is_empty()) {
        validate_safe_artifact_filename(name)?;
        return manifest
            .artifacts
            .iter()
            .find(|a| a.filename == name)
            .ok_or_else(|| ReleaseCheckError::ArtifactNotFound(name.to_owned()));
    }

    let is_macos = target_triple.ends_with("apple-darwin");
    let exact: Vec<&ReleaseArtifact> = manifest
        .artifacts
        .iter()
        .filter(|a| a.target == target_triple)
        .collect();
    let candidates: Vec<&ReleaseArtifact> = if !exact.is_empty() {
        exact
    } else if is_macos {
        manifest
            .artifacts
            .iter()
            .filter(|a| a.target == "universal-apple-darwin")
            .collect()
    } else {
        Vec::new()
    };

    candidates
        .into_iter()
        .min_by_key(|a| artifact_preference_rank(target_triple, &a.filename))
        .ok_or_else(|| ReleaseCheckError::ArtifactNotFound(target_triple.to_owned()))
}

fn artifact_preference_rank<'a>(target_triple: &str, filename: &'a str) -> (u8, usize, &'a str) {
    let lower = filename.to_ascii_lowercase();
    let tier = if lower.ends_with(".spdx.json") || lower.ends_with(".service") {
        90
    } else if target_triple.contains("windows") {
        if lower.ends_with(".exe") {
            0
        } else if lower.ends_with(".msi") {
            1
        } else if lower.ends_with(".msix") {
            2
        } else if lower.ends_with(".zip") {
            3
        } else {
            20
        }
    } else if target_triple.contains("apple-darwin") {
        if lower.ends_with(".dmg") {
            0
        } else if lower.ends_with(".tar.gz") {
            1
        } else if lower.ends_with(".zip") {
            2
        } else {
            20
        }
    } else if lower.ends_with(".appimage") {
        0
    } else if lower.ends_with(".tar.gz") {
        1
    } else if lower.ends_with(".deb") {
        2
    } else if lower.ends_with(".rpm") {
        3
    } else {
        20
    };
    (tier, filename.len(), filename)
}

struct PartFileGuard {
    path: Option<PathBuf>,
}

impl PartFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn defuse(&mut self) {
        self.path = None;
    }
}

impl Drop for PartFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamChunkState {
    ReadingSize,
    ReadingData { remaining: usize },
    ReadingDataCr,
    ReadingDataLf,
    ReadingTrailers,
    Done,
}

struct StreamingChunkedDecoder {
    max_bytes: u64,
    written: u64,
    state: StreamChunkState,
    line_buf: Vec<u8>,
    trailer_bytes: usize,
}

impl StreamingChunkedDecoder {
    fn new(max_bytes: u64) -> Self {
        Self {
            max_bytes,
            written: 0,
            state: StreamChunkState::ReadingSize,
            line_buf: Vec::new(),
            trailer_bytes: 0,
        }
    }

    const fn is_done(&self) -> bool {
        matches!(self.state, StreamChunkState::Done)
    }

    fn feed<F>(&mut self, input: &[u8], mut on_data: F) -> Result<bool, ReleaseCheckError>
    where
        F: FnMut(&[u8]) -> Result<(), ReleaseCheckError>,
    {
        let mut pos = 0_usize;
        while pos < input.len() {
            match self.state {
                StreamChunkState::Done => return Ok(true),
                StreamChunkState::ReadingSize => {
                    let Some(rest) = input.get(pos..) else {
                        break;
                    };
                    if let Some(lf_rel) = rest.iter().position(|&b| b == b'\n') {
                        let slice_end = pos.saturating_add(lf_rel).saturating_add(1);
                        let Some(part) = input.get(pos..slice_end) else {
                            return Err(ReleaseCheckError::HttpError(
                                "chunk header slice bounds error".to_owned(),
                            ));
                        };
                        if self.line_buf.len().saturating_add(part.len()) > MAX_CHUNK_LINE_BYTES {
                            return Err(ReleaseCheckError::HttpError(
                                "HTTP chunk size line exceeds limit".to_owned(),
                            ));
                        }
                        self.line_buf.extend_from_slice(part);
                        pos = slice_end;

                        if !self.line_buf.ends_with(b"\r\n") {
                            return Err(ReleaseCheckError::HttpError(
                                "HTTP chunk size line missing CRLF".to_owned(),
                            ));
                        }
                        let raw_len = self.line_buf.len().saturating_sub(2);
                        let line_bytes = self.line_buf.get(..raw_len).unwrap_or(&[]);
                        let line_str = core::str::from_utf8(line_bytes).map_err(|_| {
                            ReleaseCheckError::HttpError(
                                "HTTP chunk size line not UTF-8".to_owned(),
                            )
                        })?;
                        let hex_part = line_str.split(';').next().unwrap_or("").trim();
                        if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return Err(ReleaseCheckError::HttpError(format!(
                                "invalid HTTP chunk size '{hex_part}'"
                            )));
                        }
                        let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| {
                            ReleaseCheckError::HttpError(format!(
                                "overflowing HTTP chunk size '{hex_part}'"
                            ))
                        })?;
                        self.line_buf.clear();
                        if chunk_len == 0 {
                            self.state = StreamChunkState::ReadingTrailers;
                        } else {
                            let chunk_u64 = u64::try_from(chunk_len).map_err(|_| {
                                ReleaseCheckError::HttpError("chunk size exceeds u64".to_owned())
                            })?;
                            let next_total =
                                self.written.checked_add(chunk_u64).ok_or_else(|| {
                                    ReleaseCheckError::HttpError(
                                        "HTTP chunked body size overflow".to_owned(),
                                    )
                                })?;
                            if next_total > self.max_bytes {
                                return Err(ReleaseCheckError::HttpError(format!(
                                    "HTTP chunked body exceeds {} byte cap",
                                    self.max_bytes
                                )));
                            }
                            self.state = StreamChunkState::ReadingData {
                                remaining: chunk_len,
                            };
                        }
                    } else {
                        if self.line_buf.len().saturating_add(rest.len()) > MAX_CHUNK_LINE_BYTES {
                            return Err(ReleaseCheckError::HttpError(
                                "HTTP chunk size line exceeds limit".to_owned(),
                            ));
                        }
                        self.line_buf.extend_from_slice(rest);
                        pos = input.len();
                    }
                }
                StreamChunkState::ReadingData { remaining } => {
                    let avail = input.len().saturating_sub(pos);
                    let take = remaining.min(avail);
                    let end = pos.saturating_add(take);
                    let Some(slice) = input.get(pos..end) else {
                        return Err(ReleaseCheckError::HttpError(
                            "chunk payload slice bounds error".to_owned(),
                        ));
                    };
                    let slice_u64 = u64::try_from(slice.len()).unwrap_or(u64::MAX);
                    self.written = self.written.saturating_add(slice_u64);
                    on_data(slice)?;
                    pos = end;
                    let left = remaining.saturating_sub(take);
                    self.state = if left == 0 {
                        StreamChunkState::ReadingDataCr
                    } else {
                        StreamChunkState::ReadingData { remaining: left }
                    };
                }
                StreamChunkState::ReadingDataCr => {
                    let Some(&b) = input.get(pos) else {
                        break;
                    };
                    if b != b'\r' {
                        return Err(ReleaseCheckError::HttpError(
                            "missing CR after HTTP chunk payload".to_owned(),
                        ));
                    }
                    pos = pos.saturating_add(1);
                    self.state = StreamChunkState::ReadingDataLf;
                }
                StreamChunkState::ReadingDataLf => {
                    let Some(&b) = input.get(pos) else {
                        break;
                    };
                    if b != b'\n' {
                        return Err(ReleaseCheckError::HttpError(
                            "missing LF after HTTP chunk payload".to_owned(),
                        ));
                    }
                    pos = pos.saturating_add(1);
                    self.state = StreamChunkState::ReadingSize;
                }
                StreamChunkState::ReadingTrailers => {
                    let Some(rest) = input.get(pos..) else {
                        break;
                    };
                    if let Some(lf_rel) = rest.iter().position(|&b| b == b'\n') {
                        let slice_end = pos.saturating_add(lf_rel).saturating_add(1);
                        let Some(part) = input.get(pos..slice_end) else {
                            return Err(ReleaseCheckError::HttpError(
                                "chunk trailer slice bounds error".to_owned(),
                            ));
                        };
                        self.trailer_bytes = self.trailer_bytes.saturating_add(part.len());
                        if self.trailer_bytes > MAX_CHUNK_TRAILER_BYTES {
                            return Err(ReleaseCheckError::HttpError(
                                "HTTP chunked trailers exceed limit".to_owned(),
                            ));
                        }
                        if self.line_buf.len().saturating_add(part.len()) > MAX_CHUNK_LINE_BYTES {
                            return Err(ReleaseCheckError::HttpError(
                                "HTTP chunked trailer line exceeds limit".to_owned(),
                            ));
                        }
                        self.line_buf.extend_from_slice(part);
                        pos = slice_end;
                        if !self.line_buf.ends_with(b"\r\n") {
                            return Err(ReleaseCheckError::HttpError(
                                "HTTP chunked trailer missing CRLF".to_owned(),
                            ));
                        }
                        if self.line_buf.len() == 2 {
                            self.line_buf.clear();
                            self.state = StreamChunkState::Done;
                            return Ok(true);
                        }
                        self.line_buf.clear();
                    } else {
                        self.trailer_bytes = self.trailer_bytes.saturating_add(rest.len());
                        if self.trailer_bytes > MAX_CHUNK_TRAILER_BYTES {
                            return Err(ReleaseCheckError::HttpError(
                                "HTTP chunked trailers exceed limit".to_owned(),
                            ));
                        }
                        if self.line_buf.len().saturating_add(rest.len()) > MAX_CHUNK_LINE_BYTES {
                            return Err(ReleaseCheckError::HttpError(
                                "HTTP chunked trailer line exceeds limit".to_owned(),
                            ));
                        }
                        self.line_buf.extend_from_slice(rest);
                        pos = input.len();
                    }
                }
            }
        }
        Ok(self.is_done())
    }
}

struct ParsedResponseHead {
    status: u16,
    headers: Vec<(String, String)>,
    content_length: Option<u64>,
    is_chunked: bool,
    initial_body: Vec<u8>,
}

fn parse_http_status_line(status_line: &str) -> Result<u16, ReleaseCheckError> {
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    if !version.eq_ignore_ascii_case("HTTP/1.1") && !version.eq_ignore_ascii_case("HTTP/1.0") {
        return Err(ReleaseCheckError::HttpError(format!(
            "unsupported HTTP response version in '{status_line}'"
        )));
    }
    let code_str = parts.next().ok_or_else(|| {
        ReleaseCheckError::HttpError(format!("missing HTTP status code in '{status_line}'"))
    })?;
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ReleaseCheckError::HttpError(format!(
            "invalid HTTP status code '{code_str}'"
        )));
    }
    code_str
        .parse::<u16>()
        .map_err(|_| ReleaseCheckError::HttpError(format!("invalid HTTP status code '{code_str}'")))
}

async fn read_response_head_only(
    stream: &mut dyn TransportStream,
) -> Result<ParsedResponseHead, ReleaseCheckError> {
    let mut raw = Vec::new();
    let mut scan_from = 0_usize;
    let header_end = loop {
        if raw.len() > MAX_HTTP_HEADER_BYTES {
            return Err(ReleaseCheckError::HttpError(format!(
                "HTTP response header exceeds {MAX_HTTP_HEADER_BYTES} byte limit"
            )));
        }
        if let Some(tail) = raw.get(scan_from..)
            && let Some(rel) = tail.windows(4).position(|w| w == b"\r\n\r\n")
        {
            break scan_from.saturating_add(rel);
        }
        scan_from = raw.len().saturating_sub(3);

        let mut tmp = [0_u8; 4096];
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(ReleaseCheckError::Net(NetError::ConnectionReset));
        }
        if let Some(slice) = tmp.get(..n) {
            raw.extend_from_slice(slice);
        }
    };

    let head_bytes = raw
        .get(..header_end)
        .ok_or_else(|| ReleaseCheckError::HttpError("HTTP header bounds error".to_owned()))?;
    let head_str = core::str::from_utf8(head_bytes)
        .map_err(|_| ReleaseCheckError::HttpError("HTTP header not valid UTF-8".to_owned()))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| ReleaseCheckError::HttpError("missing HTTP status line".to_owned()))?;
    let status = parse_http_status_line(status_line)?;

    let mut headers = Vec::new();
    let mut content_length: Option<u64> = None;
    let mut is_chunked = false;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(ReleaseCheckError::HttpError(
                "malformed HTTP response header line".to_owned(),
            ));
        };
        let name = k.trim();
        let val = v.trim();
        if name.is_empty() || name.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(ReleaseCheckError::HttpError(
                "invalid HTTP response header name".to_owned(),
            ));
        }
        if name.eq_ignore_ascii_case("content-length") {
            let parsed_len = val.parse::<u64>().map_err(|_| {
                ReleaseCheckError::HttpError(format!("invalid Content-Length '{val}'"))
            })?;
            if let Some(prev) = content_length
                && prev != parsed_len
            {
                return Err(ReleaseCheckError::HttpError(
                    "conflicting duplicate Content-Length headers".to_owned(),
                ));
            }
            content_length = Some(parsed_len);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            let lower = val.to_ascii_lowercase();
            let tokens: Vec<&str> = lower
                .split(',')
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .collect();
            if tokens.last() == Some(&"chunked") {
                is_chunked = true;
            } else {
                return Err(ReleaseCheckError::HttpError(format!(
                    "unsupported Transfer-Encoding '{val}'"
                )));
            }
        } else if name.eq_ignore_ascii_case("content-encoding")
            && !val.eq_ignore_ascii_case("identity")
        {
            return Err(ReleaseCheckError::HttpError(format!(
                "unsupported Content-Encoding '{val}' (expected identity)"
            )));
        }
        headers.push((name.to_owned(), val.to_owned()));
    }

    if is_chunked && content_length.is_some() {
        return Err(ReleaseCheckError::HttpError(
            "ambiguous Content-Length and Transfer-Encoding headers".to_owned(),
        ));
    }

    let body_start = header_end.saturating_add(4);
    let initial_body = raw.get(body_start..).unwrap_or(&[]).to_vec();
    Ok(ParsedResponseHead {
        status,
        headers,
        content_length,
        is_chunked,
        initial_body,
    })
}

async fn open_zero_telemetry_https_head(
    transport: &dyn NetTransport,
    tls: &StrictTlsConfig,
    url: &ParsedTrackerUrl,
    is_redirect: bool,
) -> Result<(RustlsTransportStream, ParsedResponseHead), ReleaseCheckError> {
    check_compartment_allows_release_url(transport, url)?;
    let target = resolve_release_target(transport, url, is_redirect).await?;
    let tcp = transport.connect_tcp(target).await?;
    let mut stream = RustlsTransportStream::connect(tcp, tls, &url.host).await?;

    // Minimal headers only: zero User-Agent, Cookie, Referer, Authorization, or X-* headers.
    let wire = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n",
        url.path_and_query,
        url.host_header()
    );
    write_all_stream(&mut stream, wire.as_bytes()).await?;
    stream.flush().await?;
    let head = read_response_head_only(&mut stream).await?;
    Ok((stream, head))
}

async fn stream_body_to_part_file(
    stream: &mut RustlsTransportStream,
    head: &ParsedResponseHead,
    part_path: &Path,
    expected_filename: &str,
    expected_size: u64,
) -> Result<(u64, [u8; 32]), ReleaseCheckError> {
    let mut file = bt_sys::fs::create_owner_only_file_0600(part_path)?;
    let mut hasher = Sha256::new();
    let mut written = 0_u64;

    if head.is_chunked {
        let cap = expected_size.min(MAX_RELEASE_ARTIFACT_BYTES);
        let mut decoder = StreamingChunkedDecoder::new(cap);
        let mut write_chunk = |chunk: &[u8]| -> Result<(), ReleaseCheckError> {
            let chunk_u64 = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
            let next = written.saturating_add(chunk_u64);
            if next > expected_size || next > MAX_RELEASE_ARTIFACT_BYTES {
                return Err(ReleaseCheckError::ArtifactSizeMismatch {
                    filename: expected_filename.to_owned(),
                    expected: expected_size,
                    actual: next,
                });
            }
            file.write_all(chunk)?;
            hasher.update(chunk);
            written = next;
            Ok(())
        };

        let mut done = decoder.feed(&head.initial_body, &mut write_chunk)?;
        let mut tmp = [0_u8; 32 * 1024];
        while !done {
            let n = tokio::time::timeout(DEFAULT_ARTIFACT_IO_TIMEOUT, stream.read(&mut tmp))
                .await
                .map_err(|_| ReleaseCheckError::Net(NetError::TimedOut))??;
            if n == 0 {
                return Err(ReleaseCheckError::HttpError(
                    "unexpected EOF in chunked release artifact stream".to_owned(),
                ));
            }
            let Some(slice) = tmp.get(..n) else {
                continue;
            };
            done = decoder.feed(slice, &mut write_chunk)?;
        }
    } else if let Some(cl) = head.content_length {
        if cl > MAX_RELEASE_ARTIFACT_BYTES {
            return Err(ReleaseCheckError::HttpError(format!(
                "artifact Content-Length {cl} exceeds {MAX_RELEASE_ARTIFACT_BYTES} byte cap"
            )));
        }
        if cl != expected_size {
            return Err(ReleaseCheckError::ArtifactSizeMismatch {
                filename: expected_filename.to_owned(),
                expected: expected_size,
                actual: cl,
            });
        }
        let init_u64 = u64::try_from(head.initial_body.len()).unwrap_or(u64::MAX);
        let init_take = if init_u64 > cl {
            usize::try_from(cl).unwrap_or(head.initial_body.len())
        } else {
            head.initial_body.len()
        };
        if let Some(init_slice) = head.initial_body.get(..init_take)
            && !init_slice.is_empty()
        {
            file.write_all(init_slice)?;
            hasher.update(init_slice);
            written = written.saturating_add(u64::try_from(init_slice.len()).unwrap_or(u64::MAX));
        }

        let mut tmp = [0_u8; 32 * 1024];
        while written < cl {
            let remaining = cl.saturating_sub(written);
            let read_cap = usize::try_from(remaining)
                .unwrap_or(tmp.len())
                .min(tmp.len());
            let Some(dst) = tmp.get_mut(..read_cap) else {
                break;
            };
            let n = tokio::time::timeout(DEFAULT_ARTIFACT_IO_TIMEOUT, stream.read(dst))
                .await
                .map_err(|_| ReleaseCheckError::Net(NetError::TimedOut))??;
            if n == 0 {
                return Err(ReleaseCheckError::HttpError(
                    "unexpected EOF reading release artifact body".to_owned(),
                ));
            }
            if let Some(slice) = dst.get(..n) {
                file.write_all(slice)?;
                hasher.update(slice);
                written = written.saturating_add(u64::try_from(slice.len()).unwrap_or(u64::MAX));
            }
        }
    } else {
        let write_slice = |slice: &[u8],
                           f: &mut File,
                           h: &mut Sha256,
                           total: &mut u64|
         -> Result<(), ReleaseCheckError> {
            let add_u64 = u64::try_from(slice.len()).unwrap_or(u64::MAX);
            let next = total.saturating_add(add_u64);
            if next > expected_size || next > MAX_RELEASE_ARTIFACT_BYTES {
                return Err(ReleaseCheckError::ArtifactSizeMismatch {
                    filename: expected_filename.to_owned(),
                    expected: expected_size,
                    actual: next,
                });
            }
            f.write_all(slice)?;
            h.update(slice);
            *total = next;
            Ok(())
        };

        if !head.initial_body.is_empty() {
            write_slice(&head.initial_body, &mut file, &mut hasher, &mut written)?;
        }
        let mut tmp = [0_u8; 32 * 1024];
        loop {
            let n = tokio::time::timeout(DEFAULT_ARTIFACT_IO_TIMEOUT, stream.read(&mut tmp))
                .await
                .map_err(|_| ReleaseCheckError::Net(NetError::TimedOut))??;
            if n == 0 {
                break;
            }
            if let Some(slice) = tmp.get(..n) {
                write_slice(slice, &mut file, &mut hasher, &mut written)?;
            }
        }
    }

    file.flush()?;
    file.sync_all()?;
    drop(file);

    let digest: [u8; 32] = hasher.finalize().into();
    Ok((written, digest))
}

/// Streams a release artifact through `transport` into `<state_dir>/updates/<version>/<filename>.part`,
/// checks incremental SHA-256 + exact `size_bytes` against `artifact`, unlinks `.part` on any
/// error or tamper, and atomically renames to `<filename>` only after verification succeeds.
pub async fn download_verified_release_artifact(
    transport: &dyn NetTransport,
    tls: &StrictTlsConfig,
    manifest_url: &str,
    manifest: &ReleaseManifest,
    artifact: &ReleaseArtifact,
    state_dir: &Path,
) -> Result<UpdateDownloadReport, ReleaseCheckError> {
    if artifact.size_bytes > MAX_RELEASE_ARTIFACT_BYTES {
        return Err(ReleaseCheckError::HttpError(format!(
            "artifact '{}' size {} exceeds {MAX_RELEASE_ARTIFACT_BYTES} byte cap",
            artifact.filename, artifact.size_bytes
        )));
    }
    validate_safe_version_component(&manifest.version)?;
    validate_safe_artifact_filename(&artifact.filename)?;
    let _ = decode_sha256_hex(&artifact.sha256)?;

    let artifact_url = derive_artifact_url(manifest_url, &artifact.filename)?;
    let mut current = validate_release_url(&artifact_url, false)?;

    let updates_root = state_dir.join("updates");
    bt_sys::fs::ensure_owner_only_dir(&updates_root)?;
    let version_dir = updates_root.join(&manifest.version);
    bt_sys::fs::ensure_owner_only_dir(&version_dir)?;

    let final_path = version_dir.join(&artifact.filename);
    let part_path = version_dir.join(format!("{}.part", artifact.filename));

    let existing_report = {
        let final_path_chk = final_path.clone();
        let manifest_chk = manifest.clone();
        let artifact_chk = artifact.clone();
        tokio::task::spawn_blocking(
            move || -> Result<Option<UpdateDownloadReport>, ReleaseCheckError> {
                if let Ok(meta) = std::fs::symlink_metadata(&final_path_chk) {
                    if meta.file_type().is_symlink() || !meta.is_file() {
                        return Err(ReleaseCheckError::Io(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            format!(
                                "refusing symlink or non-regular update file '{}'",
                                final_path_chk.display()
                            ),
                        )));
                    }
                    if verify_artifact_file(
                        &manifest_chk,
                        &final_path_chk,
                        Some(&artifact_chk.filename),
                    )
                    .is_ok()
                    {
                        bt_sys::fs::restrict_owner_only_file_0600(&final_path_chk)?;
                        return Ok(Some(UpdateDownloadReport {
                            version: manifest_chk.version,
                            tag: manifest_chk.tag,
                            target: artifact_chk.target,
                            filename: artifact_chk.filename,
                            sha256: artifact_chk.sha256.to_ascii_lowercase(),
                            size_bytes: artifact_chk.size_bytes,
                            downloaded_path: final_path_chk.to_string_lossy().into_owned(),
                            verified: true,
                            already_downloaded: true,
                        }));
                    }
                    std::fs::remove_file(&final_path_chk)?;
                }
                Ok(None)
            },
        )
        .await
        .map_err(|e| {
            ReleaseCheckError::Io(std::io::Error::other(format!("verify task join: {e}")))
        })??
    };
    if let Some(report) = existing_report {
        return Ok(report);
    }

    let strict_policy = TrackerUrlPolicy {
        ssrf_policy: SsrfPolicy::Strict,
        allow_idna: false,
        allow_i2p_mixed: false,
    };

    tokio::time::timeout(DEFAULT_ARTIFACT_TOTAL_TIMEOUT, async {
        for hop in 0..=MAX_RELEASE_REDIRECTS {
            let head_timeout = Duration::from_millis(DEFAULT_RELEASE_HTTP_TIMEOUT_MS);
            let (mut stream, head) = tokio::time::timeout(
                head_timeout,
                open_zero_telemetry_https_head(transport, tls, &current, hop > 0),
            )
            .await
            .map_err(|_| ReleaseCheckError::Net(NetError::TimedOut))??;

            if matches!(head.status, 301 | 302 | 303 | 307 | 308) {
                let _ = stream.shutdown().await;
                if hop >= MAX_RELEASE_REDIRECTS {
                    return Err(ReleaseCheckError::HttpError(format!(
                        "exceeded max HTTP redirects ({MAX_RELEASE_REDIRECTS})"
                    )));
                }
                let Some(location) = head
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                    .map(|(_, v)| v.as_str())
                else {
                    return Err(ReleaseCheckError::HttpError(
                        "HTTP redirect missing Location header".to_owned(),
                    ));
                };
                let next = match validate_redirect_url(&current, location, &strict_policy) {
                    Ok(n) => n,
                    Err(TrackerError::SsrfBlocked(msg))
                        if msg.contains("HTTPS to HTTP redirect downgrade") =>
                    {
                        return Err(ReleaseCheckError::InsecureScheme(location.to_owned()));
                    }
                    Err(e) => return Err(e.into()),
                };
                if next.scheme != TrackerScheme::Https {
                    return Err(ReleaseCheckError::InsecureScheme(
                        next.canonical_url_no_userinfo(),
                    ));
                }
                if next.userinfo.is_some() {
                    return Err(ReleaseCheckError::PolicyRejected(
                        "redirect URL with embedded credentials rejected".to_owned(),
                    ));
                }
                current = next;
                continue;
            }

            if head.status != 200 {
                let _ = stream.shutdown().await;
                return Err(ReleaseCheckError::HttpError(format!(
                    "unexpected HTTP status {} for {}",
                    head.status,
                    current.canonical_url_no_userinfo()
                )));
            }

            if let Ok(meta) = std::fs::symlink_metadata(&part_path) {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    let _ = stream.shutdown().await;
                    return Err(ReleaseCheckError::Io(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "refusing symlink or non-regular partial update file '{}'",
                            part_path.display()
                        ),
                    )));
                }
                std::fs::remove_file(&part_path)?;
            }

            // Declare guard before opening the file so its Drop runs after the handle closes.
            let mut part_guard = PartFileGuard::new(part_path.clone());
            let (written, digest) = stream_body_to_part_file(
                &mut stream,
                &head,
                &part_path,
                &artifact.filename,
                artifact.size_bytes,
            )
            .await?;
            let _ = stream.shutdown().await;

            let _ = check_digest_and_size(artifact, written, &digest)?;
            bt_sys::fs::restrict_owner_only_file_0600(&part_path)?;
            std::fs::rename(&part_path, &final_path)?;
            part_guard.defuse();
            bt_sys::fs::restrict_owner_only_file_0600(&final_path)?;

            return Ok(UpdateDownloadReport {
                version: manifest.version.clone(),
                tag: manifest.tag.clone(),
                target: artifact.target.clone(),
                filename: artifact.filename.clone(),
                sha256: artifact.sha256.to_ascii_lowercase(),
                size_bytes: artifact.size_bytes,
                downloaded_path: final_path.to_string_lossy().into_owned(),
                verified: true,
                already_downloaded: false,
            });
        }

        Err(ReleaseCheckError::HttpError(
            "HTTP redirect loop exceeded".to_owned(),
        ))
    })
    .await
    .map_err(|_| ReleaseCheckError::Net(NetError::TimedOut))?
}

struct UpdaterMutableState {
    config: UpdateConfig,
    min_seq: Option<u64>,
    last_checked_unix_secs: Option<u64>,
    last_error: Option<String>,
    cached_manifest: Option<ReleaseManifest>,
    candidate: Option<UpdateCandidateView>,
    downloaded: Option<UpdateDownloadReport>,
}

/// Compartment-routed, Ed25519-verified opt-in release updater implementing [`UpdateService`].
pub struct ReleaseUpdater {
    transport: Arc<dyn NetTransport>,
    tls: RwLock<StrictTlsConfig>,
    state: Arc<dyn StateStore>,
    state_dir: PathBuf,
    pinned_pubkey_hex: RwLock<Option<String>>,
    current_version: RwLock<String>,
    target_triple: RwLock<String>,
    install_env: RwLock<InstallEnvironment>,
    now_unix_secs: RwLock<Arc<dyn Fn() -> u64 + Send + Sync>>,
    shutdown_rx: watch::Receiver<bool>,
    background_interval_override: RwLock<Option<Duration>>,
    mutable: RwLock<UpdaterMutableState>,
    op_lock: tokio::sync::Mutex<()>,
    bg_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    self_weak: Weak<Self>,
}

use tokio::sync::watch;

impl ReleaseUpdater {
    /// Creates a new [`ReleaseUpdater`]. Does NOT spawn background tasks on construction.
    #[must_use]
    pub fn new(
        transport: Arc<dyn NetTransport>,
        tls: StrictTlsConfig,
        state: Arc<dyn StateStore>,
        state_dir: PathBuf,
        initial_config: UpdateConfig,
        initial_min_seq: Option<u64>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Arc<Self> {
        let now_fn: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(system_unix_secs);
        Arc::new_cyclic(|weak| Self {
            transport,
            tls: RwLock::new(tls),
            state,
            state_dir,
            pinned_pubkey_hex: RwLock::new(
                PINNED_RELEASE_ROOT_PUBKEY_HEX
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
            ),
            current_version: RwLock::new(env!("CARGO_PKG_VERSION").to_owned()),
            target_triple: RwLock::new(detect_target_triple()),
            install_env: RwLock::new(detect_install_environment()),
            now_unix_secs: RwLock::new(now_fn),
            shutdown_rx,
            background_interval_override: RwLock::new(None),
            mutable: RwLock::new(UpdaterMutableState {
                config: initial_config.normalized(),
                min_seq: initial_min_seq.filter(|&s| s > 0),
                last_checked_unix_secs: None,
                last_error: None,
                cached_manifest: None,
                candidate: None,
                downloaded: None,
            }),
            op_lock: tokio::sync::Mutex::new(()),
            bg_task: Mutex::new(None),
            self_weak: weak.clone(),
        })
    }

    /// Overrides the Ed25519 verifying key hex slot (primarily for deterministic tests).
    pub fn set_pinned_pubkey_hex(&self, pubkey_hex: Option<String>) {
        if let Ok(mut guard) = self.pinned_pubkey_hex.write() {
            *guard = pubkey_hex
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }
    }

    /// Overrides the strict TLS configuration (for example, pinned test server certificates).
    pub fn set_tls_config(&self, tls: StrictTlsConfig) {
        if let Ok(mut guard) = self.tls.write() {
            *guard = tls;
        }
    }

    /// Overrides the installed SemVer reported to anti-downgrade checks (for tests).
    pub fn set_current_version(&self, version: impl Into<String>) {
        if let Ok(mut guard) = self.current_version.write() {
            *guard = version.into();
        }
    }

    /// Overrides the target triple used when selecting platform artifacts (for tests).
    pub fn set_target_triple(&self, target_triple: impl Into<String>) {
        if let Ok(mut guard) = self.target_triple.write() {
            *guard = target_triple.into();
        }
    }

    /// Overrides detected installation channel metadata (for tests).
    pub fn set_install_environment(&self, env: InstallEnvironment) {
        if let Ok(mut guard) = self.install_env.write() {
            *guard = env;
        }
    }

    /// Overrides the wall-clock Unix seconds callback (for deterministic manifest expiry tests).
    pub fn set_now_unix_secs_source(&self, source: Arc<dyn Fn() -> u64 + Send + Sync>) {
        if let Ok(mut guard) = self.now_unix_secs.write() {
            *guard = source;
        }
    }

    /// Overrides the background check interval (for fast deterministic schedule tests).
    pub fn set_background_interval_override(&self, interval: Option<Duration>) {
        if let Ok(mut guard) = self.background_interval_override.write() {
            *guard = interval;
        }
    }

    /// Returns `true` when an opt-in background check task is currently active.
    #[must_use]
    pub fn is_background_task_running(&self) -> bool {
        self.bg_task
            .lock()
            .map(|guard| guard.as_ref().is_some_and(|h| !h.is_finished()))
            .unwrap_or(false)
    }

    /// Stops any active background check task immediately.
    pub fn stop_background_task(&self) {
        if let Ok(mut guard) = self.bg_task.lock()
            && let Some(handle) = guard.take()
        {
            handle.abort();
        }
    }

    /// Starts or stops the opt-in background update schedule based on `auto_check_enabled`.
    /// When `auto_check_enabled == false`, spawns zero background tasks.
    pub fn sync_background_task(self: &Arc<Self>) {
        let (enabled, interval_hours) = self
            .mutable
            .read()
            .map(|m| (m.config.auto_check_enabled, m.config.check_interval_hours))
            .unwrap_or((false, bt_api::DEFAULT_UPDATE_CHECK_INTERVAL_HOURS));

        self.stop_background_task();
        if !enabled {
            return;
        }

        let interval = self
            .background_interval_override
            .read()
            .ok()
            .and_then(|g| *g)
            .unwrap_or_else(|| {
                Duration::from_secs(u64::from(interval_hours).saturating_mul(3_600))
            });
        let initial_delay = self
            .background_interval_override
            .read()
            .ok()
            .and_then(|g| *g)
            .unwrap_or(BACKGROUND_INITIAL_DELAY);

        let updater = Arc::clone(self);
        let mut shutdown_rx = self.shutdown_rx.clone();
        let handle = tokio::spawn(async move {
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        return;
                    }
                }
                () = tokio::time::sleep(initial_delay) => {}
            }

            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                let policy = updater.transport.policy();
                let ready = !matches!(policy, CompartmentPolicy::Unconfigured)
                    && updater.transport.is_compartment_ready();
                if ready
                    && let Ok(_guard) = updater.op_lock.try_lock()
                    && let Ok(snap) = updater.run_check_locked().await
                {
                    let should_stage = snap.install_method == "standalone"
                        && snap.downloaded.is_none()
                        && snap.candidate.as_ref().is_some_and(|c| {
                            c.is_newer_than_current
                                && c.signature_verified
                                && c.recommended_artifact.is_some()
                        });
                    if should_stage {
                        let _ = updater.download_update_locked(None).await;
                    }
                }

                tokio::select! {
                    biased;
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    () = tokio::time::sleep(interval) => {}
                }
            }
        });

        if let Ok(mut guard) = self.bg_task.lock() {
            *guard = Some(handle);
        }
    }

    /// Builds a point-in-time [`UpdateStatusSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> UpdateStatusSnapshot {
        let current_version = self
            .current_version
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| env!("CARGO_PKG_VERSION").to_owned());
        let target_triple = self
            .target_triple
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| detect_target_triple());
        let install_env = self
            .install_env
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| detect_install_environment());
        let pinned_key_configured = self
            .pinned_pubkey_hex
            .read()
            .ok()
            .and_then(|g| g.clone())
            .is_some_and(|hex| parse_pinned_root_verifying_key(Some(&hex)).is_ok());

        let (config, min_seq, last_checked_unix_secs, last_error, candidate, downloaded) =
            match self.mutable.read() {
                Ok(m) => (
                    m.config.clone(),
                    m.min_seq,
                    m.last_checked_unix_secs,
                    m.last_error.clone(),
                    m.candidate.clone(),
                    m.downloaded.clone(),
                ),
                Err(_) => (UpdateConfig::default(), None, None, None, None, None),
            };

        let effective_manifest_url = config.effective_manifest_url().to_owned();
        UpdateStatusSnapshot {
            current_version,
            target_triple,
            install_method: install_env.install_method.to_owned(),
            package_manager_hint: install_env.package_manager_hint,
            pinned_key_configured,
            config,
            effective_manifest_url,
            compartment_mode: compartment_mode_label(self.transport.policy()).to_owned(),
            compartment_ready: self.transport.is_compartment_ready(),
            min_seq,
            last_checked_unix_secs,
            last_error,
            candidate,
            downloaded,
        }
    }

    fn resolve_pubkey_hex(&self) -> Result<String, ReleaseCheckError> {
        let slot = self
            .pinned_pubkey_hex
            .read()
            .map(|g| g.clone())
            .unwrap_or(None);
        let _vk = parse_pinned_root_verifying_key(slot.as_deref())?;
        slot.ok_or(ReleaseCheckError::PinnedRootKeyUnconfigured)
    }

    fn current_unix_secs(&self) -> u64 {
        self.now_unix_secs
            .read()
            .map(|f| f())
            .unwrap_or_else(|_| system_unix_secs())
    }

    async fn run_check_locked(&self) -> Result<UpdateStatusSnapshot, ControlError> {
        let now = self.current_unix_secs();
        let pubkey_hex = match self.resolve_pubkey_hex() {
            Ok(hex) => hex,
            Err(err) => {
                self.record_check_error(now, &err);
                return Err(map_release_error(err));
            }
        };

        let (manifest_url, min_seq, current_version, target_triple, tls) =
            {
                let m = self.mutable.read().map_err(|_| {
                    ControlError::Internal("updater state lock poisoned".to_owned())
                })?;
                let url = m.config.effective_manifest_url().to_owned();
                let min_seq = m.min_seq;
                drop(m);
                let cur_ver = self
                    .current_version
                    .read()
                    .map(|g| g.clone())
                    .unwrap_or_else(|_| env!("CARGO_PKG_VERSION").to_owned());
                let triple = self
                    .target_triple
                    .read()
                    .map(|g| g.clone())
                    .unwrap_or_else(|_| detect_target_triple());
                let tls =
                    self.tls.read().map(|g| g.clone()).map_err(|_| {
                        ControlError::Internal("updater TLS lock poisoned".to_owned())
                    })?;
                (url, min_seq, cur_ver, triple, tls)
            };

        let sig_url = match derive_signature_url(&manifest_url) {
            Ok(s) => s,
            Err(err) => {
                self.record_check_error(now, &err);
                return Err(map_release_error(err));
            }
        };
        let parsed_manifest = match validate_release_url(&manifest_url, false) {
            Ok(p) => p,
            Err(err) => {
                self.record_check_error(now, &err);
                return Err(map_release_error(err));
            }
        };
        if let Err(err) = check_compartment_allows_release_url(&*self.transport, &parsed_manifest) {
            self.record_check_error(now, &err);
            return Err(map_release_error(err));
        }

        let opts = ReleaseCheckOptions {
            current_version,
            allow_downgrade: false,
            min_seq,
            now_unix_secs: Some(now),
        };
        let report = match verify_release_from_urls(
            &*self.transport,
            &tls,
            &manifest_url,
            Some(&sig_url),
            None,
            &pubkey_hex,
            None,
            None,
            &opts,
        )
        .await
        {
            Ok(rep) => rep,
            Err(err) => {
                self.record_check_error(now, &err);
                return Err(map_release_error(err));
            }
        };

        let next_min_seq = match (min_seq, report.manifest.seq) {
            (Some(prev), Some(cand)) => Some(prev.max(cand)),
            (Some(prev), None) => Some(prev),
            (None, Some(cand)) => Some(cand),
            (None, None) => None,
        };
        if next_min_seq != min_seq
            && let Some(seq_val) = next_min_seq
        {
            let seq_bytes = serde_json::to_vec(&seq_val)
                .map_err(|e| ControlError::Internal(format!("min_seq encode failed: {e}")))?;
            self.state
                .save_meta(UPDATES_MIN_SEQ_META_KEY, &seq_bytes)
                .await?;
        }

        let recommended_artifact = select_platform_artifact(&report.manifest, &target_triple, None)
            .ok()
            .map(artifact_to_view);
        let prestaged_download = if report.is_newer_than_current
            && let Some(ref rec) = recommended_artifact
            && validate_safe_version_component(&report.version).is_ok()
            && validate_safe_artifact_filename(&rec.filename).is_ok()
        {
            let candidate_path = self
                .state_dir
                .join("updates")
                .join(&report.version)
                .join(&rec.filename);
            let manifest_chk = report.manifest.clone();
            let filename_chk = rec.filename.clone();
            let path_chk = candidate_path.clone();
            let verified = tokio::task::spawn_blocking(move || {
                let is_regular = std::fs::symlink_metadata(&path_chk)
                    .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_file());
                is_regular
                    && verify_artifact_file(&manifest_chk, &path_chk, Some(&filename_chk)).is_ok()
            })
            .await
            .unwrap_or(false);
            if verified {
                Some(UpdateDownloadReport {
                    version: report.version.clone(),
                    tag: report.tag.clone(),
                    target: rec.target.clone(),
                    filename: rec.filename.clone(),
                    sha256: rec.sha256.clone(),
                    size_bytes: rec.size_bytes,
                    downloaded_path: candidate_path.to_string_lossy().into_owned(),
                    verified: true,
                    already_downloaded: true,
                })
            } else {
                None
            }
        } else {
            None
        };
        let candidate_view = UpdateCandidateView {
            version: report.version.clone(),
            tag: report.tag.clone(),
            published_at: report.published_at.clone(),
            seq: report.manifest.seq,
            expires_at: report.manifest.expires_at.clone(),
            is_newer_than_current: report.is_newer_than_current,
            signature_verified: report.signature_verified,
            manifest_sha256: report.manifest_sha256.clone(),
            recommended_artifact,
            artifacts: report
                .manifest
                .artifacts
                .iter()
                .map(artifact_to_view)
                .collect(),
        };

        let existing_downloaded = self
            .mutable
            .read()
            .ok()
            .and_then(|m| m.downloaded.clone())
            .filter(|d| d.version == report.version);
        let existing_downloaded_valid = if let Some(ref d) = existing_downloaded {
            let manifest_chk = report.manifest.clone();
            let path_chk = PathBuf::from(&d.downloaded_path);
            let filename_chk = d.filename.clone();
            tokio::task::spawn_blocking(move || {
                std::fs::symlink_metadata(&path_chk)
                    .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_file())
                    && verify_artifact_file(&manifest_chk, &path_chk, Some(&filename_chk)).is_ok()
            })
            .await
            .unwrap_or(false)
        } else {
            false
        };

        if let Ok(mut m) = self.mutable.write() {
            m.min_seq = next_min_seq;
            m.last_checked_unix_secs = Some(now);
            m.last_error = None;
            let keep_existing = existing_downloaded_valid
                && m.downloaded.as_ref().is_some_and(|cur| {
                    existing_downloaded.as_ref().is_some_and(|prev| {
                        cur.downloaded_path == prev.downloaded_path && cur.version == prev.version
                    })
                });
            if !keep_existing {
                m.downloaded = prestaged_download;
            }
            m.cached_manifest = Some(report.manifest);
            m.candidate = Some(candidate_view);
        }

        Ok(self.snapshot())
    }

    async fn download_update_locked(
        &self,
        explicit_filename: Option<&str>,
    ) -> Result<UpdateDownloadReport, ControlError> {
        let has_cached = self
            .mutable
            .read()
            .map(|m| m.cached_manifest.is_some())
            .unwrap_or(false);
        if !has_cached {
            let _ = self.run_check_locked().await?;
        }

        let (manifest, candidate, manifest_url, target_triple, tls) =
            {
                let m = self.mutable.read().map_err(|_| {
                    ControlError::Internal("updater state lock poisoned".to_owned())
                })?;
                let manifest = m.cached_manifest.clone().ok_or_else(|| {
                    ControlError::BadRequest("no verified release manifest available".to_owned())
                })?;
                let candidate = m.candidate.clone().ok_or_else(|| {
                    ControlError::BadRequest("no verified release candidate available".to_owned())
                })?;
                let manifest_url = m.config.effective_manifest_url().to_owned();
                drop(m);
                let target_triple = self
                    .target_triple
                    .read()
                    .map(|g| g.clone())
                    .unwrap_or_else(|_| detect_target_triple());
                let tls =
                    self.tls.read().map(|g| g.clone()).map_err(|_| {
                        ControlError::Internal("updater TLS lock poisoned".to_owned())
                    })?;
                (manifest, candidate, manifest_url, target_triple, tls)
            };

        if !candidate.is_newer_than_current {
            return Err(ControlError::BadRequest(
                "already running the latest verified release".to_owned(),
            ));
        }

        let artifact = select_platform_artifact(&manifest, &target_triple, explicit_filename)
            .map_err(map_release_error)?
            .clone();

        let report = download_verified_release_artifact(
            &*self.transport,
            &tls,
            &manifest_url,
            &manifest,
            &artifact,
            &self.state_dir,
        )
        .await
        .map_err(map_release_error)?;

        if let Ok(mut m) = self.mutable.write() {
            m.downloaded = Some(report.clone());
            m.last_error = None;
        }
        Ok(report)
    }

    fn record_check_error(&self, now_unix_secs: u64, err: &ReleaseCheckError) {
        if let Ok(mut m) = self.mutable.write() {
            m.last_checked_unix_secs = Some(now_unix_secs);
            m.last_error = Some(err.to_string());
        }
    }
}

impl UpdateService for ReleaseUpdater {
    fn status(&self) -> BoxFuture<'_, Result<UpdateStatusSnapshot, ControlError>> {
        Box::pin(async move { Ok(self.snapshot()) })
    }

    fn update_config(
        &self,
        patch: UpdateConfigPatch,
        caller_scope: RbacScope,
    ) -> BoxFuture<'_, Result<UpdateStatusSnapshot, ControlError>> {
        Box::pin(async move {
            if caller_scope != RbacScope::Admin
                && (patch.manifest_url.is_some() || patch.clear_manifest_url == Some(true))
            {
                return Err(ControlError::Api(ApiError::ForbiddenScope {
                    required: RbacScope::Admin,
                }));
            }

            let _op = self.op_lock.lock().await;
            let current_cfg =
                self.mutable.read().map(|m| m.config.clone()).map_err(|_| {
                    ControlError::Internal("updater state lock poisoned".to_owned())
                })?;

            let mut next_cfg = current_cfg;
            if let Some(enabled) = patch.auto_check_enabled {
                next_cfg.auto_check_enabled = enabled;
            }
            if let Some(hours) = patch.check_interval_hours {
                next_cfg.check_interval_hours = hours;
            }
            if patch.clear_manifest_url == Some(true) {
                next_cfg.manifest_url = None;
            } else if let Some(url) = patch.manifest_url {
                next_cfg.manifest_url = Some(url);
            }

            let validated =
                validate_and_normalize_update_config(next_cfg).map_err(ControlError::BadRequest)?;
            let cfg_bytes = serde_json::to_vec(&validated)
                .map_err(|e| ControlError::Internal(format!("update config encode failed: {e}")))?;
            self.state
                .save_meta(UPDATES_CONFIG_META_KEY, &cfg_bytes)
                .await?;

            if let Ok(mut m) = self.mutable.write() {
                if m.config.manifest_url != validated.manifest_url {
                    m.cached_manifest = None;
                    m.candidate = None;
                    m.downloaded = None;
                    m.last_error = None;
                }
                m.config = validated;
            }

            if let Some(arc_self) = self.self_weak.upgrade() {
                arc_self.sync_background_task();
            }

            Ok(self.snapshot())
        })
    }

    fn check_now(&self) -> BoxFuture<'_, Result<UpdateStatusSnapshot, ControlError>> {
        Box::pin(async move {
            let _op = self.op_lock.lock().await;
            self.run_check_locked().await
        })
    }

    fn download_update(
        &self,
        req: UpdateDownloadRequest,
    ) -> BoxFuture<'_, Result<UpdateDownloadReport, ControlError>> {
        Box::pin(async move {
            let _op = self.op_lock.lock().await;
            self.download_update_locked(req.artifact_filename.as_deref())
                .await
        })
    }
}

fn artifact_to_view(art: &ReleaseArtifact) -> UpdateArtifactView {
    UpdateArtifactView {
        target: art.target.clone(),
        filename: art.filename.clone(),
        sha256: art.sha256.to_ascii_lowercase(),
        size_bytes: art.size_bytes,
    }
}

const fn compartment_mode_label(policy: &CompartmentPolicy) -> &'static str {
    match policy {
        CompartmentPolicy::Clearnet { .. } => "clearnet",
        CompartmentPolicy::VpnInterface { .. } => "vpn_interface",
        CompartmentPolicy::Proxy { .. } => "socks5_proxy",
        CompartmentPolicy::I2pSam { .. } => "i2p_sam",
        CompartmentPolicy::Unconfigured => "unconfigured",
    }
}

fn system_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn map_release_error(err: ReleaseCheckError) -> ControlError {
    match err {
        ReleaseCheckError::Net(net) => ControlError::Net(net),
        ReleaseCheckError::Io(io) => ControlError::Io(io),
        other => ControlError::BadRequest(other.to_string()),
    }
}

/// Computes the lowercase hex SHA-256 of `bytes` (utility for tests and verification callers).
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    hex_encode(&digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_manifest() -> ReleaseManifest {
        ReleaseManifest {
            version: "0.5.0".to_owned(),
            tag: "v0.5.0".to_owned(),
            published_at: "2026-12-09T00:00:00Z".to_owned(),
            seq: Some(4),
            expires_at: None,
            artifacts: vec![
                ReleaseArtifact {
                    target: "x86_64-pc-windows-msvc".to_owned(),
                    filename: "diskrete-v0.5.0-x86_64-pc-windows-msvc.zip".to_owned(),
                    sha256: "a".repeat(64),
                    size_bytes: 100,
                },
                ReleaseArtifact {
                    target: "x86_64-pc-windows-msvc".to_owned(),
                    filename: "Diskrete_0.5.0_x64_en-US.msi".to_owned(),
                    sha256: "b".repeat(64),
                    size_bytes: 200,
                },
                ReleaseArtifact {
                    target: "universal-apple-darwin".to_owned(),
                    filename: "Diskrete_0.5.0_universal.dmg".to_owned(),
                    sha256: "c".repeat(64),
                    size_bytes: 300,
                },
                ReleaseArtifact {
                    target: "x86_64-unknown-linux-gnu".to_owned(),
                    filename: "diskreted.service".to_owned(),
                    sha256: "d".repeat(64),
                    size_bytes: 40,
                },
                ReleaseArtifact {
                    target: "x86_64-unknown-linux-gnu".to_owned(),
                    filename: "Diskrete_0.5.0_amd64.AppImage".to_owned(),
                    sha256: "e".repeat(64),
                    size_bytes: 400,
                },
                ReleaseArtifact {
                    target: "aarch64-unknown-linux-gnu".to_owned(),
                    filename: "diskrete-v0.5.0-aarch64-unknown-linux-gnu.tar.gz".to_owned(),
                    sha256: "f".repeat(64),
                    size_bytes: 500,
                },
            ],
        }
    }

    #[test]
    fn target_triple_and_install_environment_detection_cover_all_supported_channels() {
        assert_eq!(
            target_triple_for("windows", "x86_64"),
            "x86_64-pc-windows-msvc"
        );
        assert_eq!(
            target_triple_for("macos", "aarch64"),
            "aarch64-apple-darwin"
        );
        assert_eq!(target_triple_for("macos", "x86_64"), "x86_64-apple-darwin");
        assert_eq!(
            target_triple_for("linux", "x86_64"),
            "x86_64-unknown-linux-gnu"
        );
        assert_eq!(
            target_triple_for("linux", "aarch64"),
            "aarch64-unknown-linux-gnu"
        );

        let flatpak = detect_install_environment_from(
            Some(Path::new("/app/bin/diskrete-desktop")),
            Some("org.diskrete.Desktop"),
            None,
            None,
        );
        assert_eq!(flatpak.install_method, "flatpak");
        assert!(
            flatpak
                .package_manager_hint
                .as_deref()
                .is_some_and(|h| h.contains("flatpak update org.diskrete.Desktop"))
        );

        let usr_bin = detect_install_environment_from(
            Some(Path::new("/usr/bin/diskreted")),
            None,
            None,
            None,
        );
        assert_eq!(usr_bin.install_method, "package_manager");
        assert!(usr_bin.package_manager_hint.is_some());

        let app_bin = detect_install_environment_from(
            Some(Path::new("/app/bin/diskreted")),
            None,
            None,
            None,
        );
        assert_eq!(app_bin.install_method, "package_manager");

        let homebrew = detect_install_environment_from(
            Some(Path::new("/opt/homebrew/bin/diskreted")),
            None,
            None,
            None,
        );
        assert_eq!(homebrew.install_method, "package_manager");

        let appimage = detect_install_environment_from(
            Some(Path::new("/tmp/.mount_Diskrete/usr/bin/diskrete-desktop")),
            None,
            Some("/home/user/Diskrete.AppImage"),
            None,
        );
        assert_eq!(appimage.install_method, "standalone");
        assert!(appimage.package_manager_hint.is_none());

        let standalone = detect_install_environment_from(
            Some(Path::new(r"C:\Program Files\Diskrete\diskrete-desktop.exe")),
            None,
            None,
            None,
        );
        assert_eq!(standalone.install_method, "standalone");
        assert!(standalone.package_manager_hint.is_none());
    }

    #[test]
    fn manifest_url_derivation_and_platform_artifact_selection_work_cleanly() {
        assert_eq!(
            derive_signature_url(
                "https://github.com/Rixifer/Diskrete/releases/latest/download/release-manifest.json"
            )
            .ok()
            .as_deref(),
            Some(
                "https://github.com/Rixifer/Diskrete/releases/latest/download/release-manifest.json.sig"
            )
        );
        assert_eq!(
            derive_artifact_url(
                "https://github.com/Rixifer/Diskrete/releases/latest/download/release-manifest.json",
                "Diskrete_0.5.0_x64_en-US.msi"
            )
            .ok()
            .as_deref(),
            Some(
                "https://github.com/Rixifer/Diskrete/releases/latest/download/Diskrete_0.5.0_x64_en-US.msi"
            )
        );
        assert!(derive_artifact_url("https://203.0.113.42/manifest.json", "../evil").is_err());

        let manifest = test_manifest();
        assert_eq!(
            select_platform_artifact(&manifest, "x86_64-pc-windows-msvc", None)
                .ok()
                .map(|a| a.filename.as_str()),
            Some("Diskrete_0.5.0_x64_en-US.msi")
        );
        let mut win_exe_manifest = manifest.clone();
        win_exe_manifest.artifacts.push(ReleaseArtifact {
            target: "x86_64-pc-windows-msvc".to_owned(),
            filename: "Diskrete_0.5.0_x64-setup.exe".to_owned(),
            sha256: "1".repeat(64),
            size_bytes: 250,
        });
        assert_eq!(
            select_platform_artifact(&win_exe_manifest, "x86_64-pc-windows-msvc", None)
                .ok()
                .map(|a| a.filename.as_str()),
            Some("Diskrete_0.5.0_x64-setup.exe")
        );
        assert_eq!(
            select_platform_artifact(&manifest, "aarch64-apple-darwin", None)
                .ok()
                .map(|a| a.filename.as_str()),
            Some("Diskrete_0.5.0_universal.dmg")
        );
        assert_eq!(
            select_platform_artifact(&manifest, "x86_64-unknown-linux-gnu", None)
                .ok()
                .map(|a| a.filename.as_str()),
            Some("Diskrete_0.5.0_amd64.AppImage")
        );
        assert_eq!(
            select_platform_artifact(&manifest, "aarch64-unknown-linux-gnu", None)
                .ok()
                .map(|a| a.filename.as_str()),
            Some("diskrete-v0.5.0-aarch64-unknown-linux-gnu.tar.gz")
        );
    }

    #[test]
    fn streaming_chunked_decoder_reassembles_split_frames_and_rejects_oversize() {
        let mut decoder = StreamingChunkedDecoder::new(32);
        let mut out = Vec::new();
        let done1 = match decoder.feed(b"5\r\nhello", &mut |chunk: &[u8]| {
            out.extend_from_slice(chunk);
            Ok(())
        }) {
            Ok(d) => d,
            Err(e) => panic!("feed 1 failed: {e}"),
        };
        assert!(!done1);
        let done2 = match decoder.feed(b"\r\n6\r\n world\r\n0\r\n\r\n", &mut |chunk: &[u8]| {
            out.extend_from_slice(chunk);
            Ok(())
        }) {
            Ok(d) => d,
            Err(e) => panic!("feed 2 failed: {e}"),
        };
        assert!(done2);
        assert_eq!(out, b"hello world");

        let mut capped = StreamingChunkedDecoder::new(4);
        assert!(
            capped
                .feed(b"5\r\nhello\r\n", &mut |_: &[u8]| Ok(()))
                .is_err()
        );
    }
}
