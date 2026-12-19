//! Cross-platform Tauri v2 desktop shell runtime & `window.__BT_DESKTOP_BRIDGE__` adapter (`bt-app`).
//!
//! Runs with `#![forbid(unsafe_code)]` and zero ambient sockets outside `bt-net`.
//! Default embedded mode launches an isolated [`DaemonInstance`] listening exclusively over
//! OS-authenticated Local IPC (`0600` UDS / Owner-DACL Named Pipe) with zero TCP control ports.
//! Remote thin-client mode connects strictly over SPKI-pinned TLS inside `bt-net`.

use std::collections::{BTreeMap, HashSet};
use std::io::Read as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_api::{
    AddTorrentRequest, AddTorrentResponse, ControlClient, ControlError, DeltaSyncPacket,
    PaginatedTorrentsResponse, RbacScope, SandboxDiagnosticsView, UpdateStatusSnapshot,
    WsClientStream, hex_decode, hex_encode,
};
use bt_core::{AltSpeedScheduler, SwarmDisk};
use bt_metainfo::parse_torrent;
use bt_net::{
    CompartmentPolicy, DnsPolicy, InterfaceProvider as _, NetTransport, NetworkCompartment,
    NetworkCompartmentConfig, OsInterfaceProvider, StrictTlsConfig, TargetEndpoint,
    TransportListener,
};
use bt_sim::{Clock, SystemClock};
use bt_state::StateStore;
use bt_sys::ipc::LocalIpcEndpoint;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::sync::{Mutex as AsyncMutex, watch};

use crate::daemon::{AppError, DaemonConfig, DaemonInstance, ShutdownReport};
use crate::release_check::SemVer;
use crate::supervisor::{SupervisorConfig, SupervisorHandle};

/// Custom URI scheme registered by the Tauri desktop shell for verified-only media streaming.
pub const DESKTOP_STREAM_URI_SCHEME: &str = "diskrete-stream";

/// Maximum byte span served per desktop custom-protocol streaming request (`2 MiB`).
pub const DESKTOP_STREAM_MAX_CHUNK_BYTES: u64 = 2 * 1024 * 1024;

/// Origin prefix used by custom-protocol media URLs in the current platform WebView.
#[must_use]
pub const fn desktop_stream_origin() -> &'static str {
    if cfg!(windows) {
        "http://diskrete-stream.localhost"
    } else {
        "diskrete-stream://localhost"
    }
}

/// Decoded HTTP-style response emitted by [`DesktopBridgeHandler::serve_desktop_stream_request`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesktopStreamResponse {
    pub status: u16,
    pub content_type: String,
    pub content_range: Option<String>,
    pub accept_ranges: bool,
    pub body: Vec<u8>,
}

/// Default strict Content-Security-Policy enforced by the desktop shell and `tauri.conf.json`.
pub const DEFAULT_DESKTOP_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; media-src 'self' blob: diskrete-stream: http://diskrete-stream.localhost https://diskrete-stream.localhost; connect-src 'self' ipc: http://ipc.localhost https://ipc.localhost; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

/// Default upper bound (`32 MiB`) for reading a `.torrent` file during OS deep-link intake.
pub const MAX_DEEP_LINK_TORRENT_BYTES: usize = 32 * 1024 * 1024;
/// Upper bound (`64 KiB`) for `magnet:` deep-link URIs.
pub const MAX_DEEP_LINK_MAGNET_BYTES: usize = 64 * 1024;
/// Hard cap on JSON response body decoded by [`DesktopBridgeHandler::request`].
const MAX_BRIDGE_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Supported desktop UI theme preferences.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemePreference {
    #[default]
    System,
    Dark,
    Light,
}

/// System-tray menu actions exposed by the desktop shell.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrayMenuAction {
    ShowHide,
    PauseAll,
    ResumeAll,
    ToggleAltSpeed,
    SpeedUnlimited,
    SpeedBalanced,
    Quit,
}

/// Structured result emitted after executing a [`TrayMenuAction`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrayActionOutcome {
    pub action: TrayMenuAction,
    pub window_visible: bool,
    pub affected_torrents: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alt_speed_active: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shutdown_elapsed_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub within_3s_budget: Option<bool>,
    #[serde(skip)]
    pub shutdown_report: Option<ShutdownReport>,
}

/// Desktop shell transport topology: Embedded Local IPC daemon, Supervised external
/// engine over authenticated Local IPC, or SPKI-pinned Remote Thin Client.
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum DesktopShellMode {
    EmbeddedLocalIpc {
        daemon_config: DaemonConfig,
    },
    SupervisedLocalIpc {
        daemon_config: DaemonConfig,
        diskreted_exe: PathBuf,
    },
    RemoteThinClientTls {
        authority: String,
        expected_spki_sha256: String,
        bearer_token: Option<String>,
        base_url: Option<String>,
    },
}

/// Configuration for booting [`DesktopBridgeHandler`].
#[derive(Clone, Debug)]
pub struct DesktopShellConfig {
    pub mode: DesktopShellMode,
    pub csp: Option<String>,
    pub theme: ThemePreference,
    pub start_minimized_to_tray: bool,
    pub window_visible: bool,
    pub deep_link_max_torrent_bytes: usize,
}

impl DesktopShellConfig {
    /// Creates an embedded desktop configuration using Local IPC (`0600` UDS / Owner-DACL Named Pipe)
    /// and strict [`DEFAULT_DESKTOP_CSP`].
    #[must_use]
    pub fn embedded(daemon_config: DaemonConfig) -> Self {
        Self {
            mode: DesktopShellMode::EmbeddedLocalIpc { daemon_config },
            csp: Some(DEFAULT_DESKTOP_CSP.to_owned()),
            theme: ThemePreference::System,
            start_minimized_to_tray: false,
            window_visible: true,
            deep_link_max_torrent_bytes: MAX_DEEP_LINK_TORRENT_BYTES,
        }
    }

    /// Creates a supervised desktop configuration spawning `diskreted --role supervisor`
    /// over authenticated Local IPC with zero in-process engine state.
    #[must_use]
    pub fn supervised(daemon_config: DaemonConfig, diskreted_exe: PathBuf) -> Self {
        Self {
            mode: DesktopShellMode::SupervisedLocalIpc {
                daemon_config,
                diskreted_exe,
            },
            csp: Some(DEFAULT_DESKTOP_CSP.to_owned()),
            theme: ThemePreference::System,
            start_minimized_to_tray: false,
            window_visible: true,
            deep_link_max_torrent_bytes: MAX_DEEP_LINK_TORRENT_BYTES,
        }
    }

    /// Creates a remote thin-client configuration pinned to an expected SPKI SHA-256 hex digest.
    #[must_use]
    pub fn remote_thin_client(
        authority: impl Into<String>,
        expected_spki_sha256: impl Into<String>,
        bearer_token: Option<String>,
        base_url: Option<String>,
    ) -> Self {
        Self {
            mode: DesktopShellMode::RemoteThinClientTls {
                authority: authority.into(),
                expected_spki_sha256: expected_spki_sha256.into(),
                bearer_token,
                base_url,
            },
            csp: Some(DEFAULT_DESKTOP_CSP.to_owned()),
            theme: ThemePreference::System,
            start_minimized_to_tray: false,
            window_visible: true,
            deep_link_max_torrent_bytes: MAX_DEEP_LINK_TORRENT_BYTES,
        }
    }
}

/// Validates that a desktop webview Content-Security-Policy is present and fails closed against
/// wildcard sources, `unsafe-eval`, inline scripts, and plain `http:` script loading.
pub fn validate_strict_csp(csp: Option<&str>) -> Result<(), AppError> {
    let raw = csp
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::InvalidArgs("desktop CSP must be non-null and non-empty".to_owned())
        })?;

    let mut has_default_src = false;
    let mut has_script_src = false;
    let mut has_object_none = false;
    let mut has_frame_ancestors_none = false;

    for raw_dir in raw.split(';') {
        let dir = raw_dir.trim();
        if dir.is_empty() {
            continue;
        }
        let mut parts = dir.split_whitespace();
        let Some(name_raw) = parts.next() else {
            continue;
        };
        let name = name_raw.to_ascii_lowercase();
        let values: Vec<String> = parts.map(|v| v.to_ascii_lowercase()).collect();

        if values
            .iter()
            .any(|v| v == "'unsafe-eval'" || v == "unsafe-eval")
        {
            return Err(AppError::InvalidArgs(format!(
                "desktop CSP directive '{name}' forbids 'unsafe-eval'"
            )));
        }
        if values.iter().any(|v| v == "*") {
            return Err(AppError::InvalidArgs(format!(
                "desktop CSP directive '{name}' forbids wildcard '*'"
            )));
        }

        match name.as_str() {
            "default-src" => {
                has_default_src = !values.is_empty();
                validate_strict_script_or_default(&name, &values)?;
            }
            "script-src" | "script-src-elem" | "script-src-attr" => {
                if name == "script-src" {
                    has_script_src = values.iter().any(|v| v == "'self'");
                }
                validate_strict_script_or_default(&name, &values)?;
            }
            "connect-src" => {
                for val in &values {
                    let allowed_ipc = matches!(
                        val.as_str(),
                        "'self'"
                            | "'none'"
                            | "ipc:"
                            | "http://ipc.localhost"
                            | "https://ipc.localhost"
                    );
                    let explicit_tls_origin = val
                        .strip_prefix("https://")
                        .or_else(|| val.strip_prefix("wss://"))
                        .is_some_and(|rest| !rest.is_empty() && !rest.contains('*'));
                    if !allowed_ipc && !explicit_tls_origin {
                        return Err(AppError::InvalidArgs(format!(
                            "desktop CSP directive 'connect-src' forbids unsafe or schemeless source '{val}'"
                        )));
                    }
                }
            }
            "media-src" => {
                for val in &values {
                    let allowed_media = matches!(
                        val.as_str(),
                        "'self'"
                            | "'none'"
                            | "blob:"
                            | "diskrete-stream:"
                            | "http://diskrete-stream.localhost"
                            | "https://diskrete-stream.localhost"
                    );
                    let explicit_tls_origin = val
                        .strip_prefix("https://")
                        .is_some_and(|rest| !rest.is_empty() && !rest.contains('*'));
                    if !allowed_media && !explicit_tls_origin {
                        return Err(AppError::InvalidArgs(format!(
                            "desktop CSP directive 'media-src' forbids unsafe or schemeless source '{val}'"
                        )));
                    }
                }
            }
            "object-src"
                if values.len() == 1 && values.first().map(String::as_str) == Some("'none'") =>
            {
                has_object_none = true;
            }
            "frame-ancestors"
                if values.len() == 1 && values.first().map(String::as_str) == Some("'none'") =>
            {
                has_frame_ancestors_none = true;
            }
            _ => {}
        }
    }

    if !has_default_src {
        return Err(AppError::InvalidArgs(
            "desktop CSP missing required 'default-src' directive".to_owned(),
        ));
    }
    if !has_script_src {
        return Err(AppError::InvalidArgs(
            "desktop CSP missing required \"script-src 'self'\" directive".to_owned(),
        ));
    }
    if !has_object_none {
        return Err(AppError::InvalidArgs(
            "desktop CSP missing required \"object-src 'none'\" directive".to_owned(),
        ));
    }
    if !has_frame_ancestors_none {
        return Err(AppError::InvalidArgs(
            "desktop CSP missing required \"frame-ancestors 'none'\" directive".to_owned(),
        ));
    }
    Ok(())
}

fn validate_strict_script_or_default(directive: &str, values: &[String]) -> Result<(), AppError> {
    for val in values {
        if val != "'self'" && val != "'none'" {
            return Err(AppError::InvalidArgs(format!(
                "desktop CSP directive '{directive}' only permits 'self' or 'none', got '{val}'"
            )));
        }
    }
    Ok(())
}

/// Environment descriptor matching `ui/src/transport/ControlTransport.ts::DesktopBridgeEnvironment`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopBridgeEnvironment {
    pub is_local_ipc: bool,
    pub scope: RbacScope,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approved_save_roots: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_standard_remote_delete_files: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_apply_in_place_update: Option<bool>,
}

/// Verified, re-hashed local installer ready for in-place desktop update application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedInPlaceUpdate {
    pub version: String,
    pub tag: String,
    pub filename: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub artifact_path: PathBuf,
}

/// SHA-256 verifier binding [`bt_sys::fs`] handle-pinned update staging/execution to the signed
/// manifest digest without adding cryptographic dependencies to `bt-sys`.
struct Sha256UpdateVerifier {
    hasher: Sha256,
    expected_sha256_lower: String,
}

impl Sha256UpdateVerifier {
    fn new(expected_sha256: &str) -> Self {
        Self {
            hasher: Sha256::new(),
            expected_sha256_lower: expected_sha256.to_ascii_lowercase(),
        }
    }
}

impl bt_sys::fs::UpdateDigestVerifier for Sha256UpdateVerifier {
    fn update(&mut self, chunk: &[u8]) {
        self.hasher.update(chunk);
    }

    fn verify(self) -> std::io::Result<()> {
        let actual = hex_encode(&self.hasher.finalize());
        if actual != self.expected_sha256_lower {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "update artifact SHA-256 mismatch: expected {}, got {actual}",
                    self.expected_sha256_lower
                ),
            ));
        }
        Ok(())
    }
}

/// Stages and stream-verifies a prepared in-place update before daemon shutdown.
pub fn stage_verified_in_place_update(
    prepared: &PreparedInPlaceUpdate,
    target: &bt_sys::fs::InPlaceUpdateTarget,
) -> std::io::Result<bt_sys::fs::StagedInPlaceUpdate> {
    bt_sys::fs::stage_verified_in_place_update(
        &prepared.artifact_path,
        target,
        prepared.size_bytes,
        Sha256UpdateVerifier::new(&prepared.sha256),
    )
}

/// Commits a pre-staged in-place update after daemon shutdown with handle-pinned SHA-256
/// verification on Windows and atomic rename + spawn on Linux.
pub fn commit_staged_in_place_update(
    prepared: &PreparedInPlaceUpdate,
    staged: bt_sys::fs::StagedInPlaceUpdate,
    target: &bt_sys::fs::InPlaceUpdateTarget,
) -> std::io::Result<()> {
    bt_sys::fs::commit_staged_in_place_update(
        staged,
        target,
        prepared.size_bytes,
        Sha256UpdateVerifier::new(&prepared.sha256),
    )
}

/// Allowed HTTP verbs for [`DesktopBridgeRequest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum DesktopBridgeMethod {
    Get,
    Post,
    Put,
    Delete,
}

impl DesktopBridgeMethod {
    const fn as_http_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
        }
    }
}

/// Request envelope matching `ui/src/transport/ControlTransport.ts::DesktopBridgeRequest`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DesktopBridgeRequest {
    pub method: DesktopBridgeMethod,
    pub path: String,
    #[serde(default)]
    pub query: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub body: Option<serde_json::Value>,
}

/// Serializable mirror of `bt_api::ErrorEnvelope` matching frontend `ErrorEnvelope`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopBridgeError {
    pub code: String,
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required_scope: Option<RbacScope>,
}

/// Response envelope matching `ui/src/transport/ControlTransport.ts::DesktopBridgeResponse`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DesktopBridgeResponse {
    pub status: u16,
    pub data: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<DesktopBridgeError>,
}

/// WebSocket delta-sync connection state matching `ui/src/transport/ControlTransport.ts::WsConnectionState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeWsState {
    Connecting,
    Connected,
    Reconnecting,
    Disconnected,
}

/// Step status matching `ui/src/types/settings.ts::LeakCheckStep`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LeakCheckStatus {
    Pass,
    Fail,
    Warn,
}

/// Individual step result matching `ui/src/types/settings.ts::LeakCheckStep`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeakCheckStep {
    pub id: String,
    pub title: String,
    pub status: LeakCheckStatus,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Leak self-test summary matching `ui/src/types/settings.ts::LeakSelfTestReport`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeakSelfTestReport {
    pub timestamp_iso: String,
    pub overall: LeakCheckStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaked_clearnet_bytes: Option<u64>,
    pub egress_summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_tiers: Option<SandboxDiagnosticsView>,
    pub steps: Vec<LeakCheckStep>,
}

/// First delta-sync reconnect delay (`500 ms`).
pub const DELTA_SYNC_RECONNECT_BASE_MS: u64 = 500;
/// Upper bound on the delta-sync reconnect delay (`30 s`).
pub const DELTA_SYNC_RECONNECT_MAX_MS: u64 = 30_000;

/// Deterministic delta-sync reconnect backoff: `500 ms` doubling per consecutive failed
/// attempt (`500, 1000, 2000, 4000, 8000, 16000`) and capped at `30 s` from then on.
#[must_use]
pub const fn delta_sync_reconnect_delay_ms(attempt: u32) -> u64 {
    let exponent = if attempt > 16 { 16 } else { attempt };
    let delay = DELTA_SYNC_RECONNECT_BASE_MS.saturating_mul(2_u64.saturating_pow(exponent));
    if delay > DELTA_SYNC_RECONNECT_MAX_MS {
        DELTA_SYNC_RECONNECT_MAX_MS
    } else {
        delay
    }
}

/// Tracks the `rid` a delta-sync reconnect may resume from.
///
/// Every chunk of a chunked update carries the same `rid`, so "the last `rid` seen" is not
/// "the last `rid` fully applied": a stream cut after chunk 0 of 3 has delivered only part of
/// that revision. The resume `rid` therefore advances only on an unchunked packet or on the
/// final in-sequence chunk of a series, and while a series is incomplete (or was abandoned) the
/// only safe resume point is `0`, which makes the daemon send a complete `full_update`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeltaSyncResumeRid {
    committed_rid: u64,
    series: Option<ChunkSeriesProgress>,
    /// A chunk series was abandoned or arrived out of sequence: the receiver's list can only
    /// be trusted again after a complete `full_update`.
    needs_full_update: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ChunkSeriesProgress {
    rid: u64,
    next_index: u32,
    total: u32,
    is_full_update: bool,
}

impl DeltaSyncResumeRid {
    /// Starts from `since_rid`, the revision the subscriber says it has fully applied.
    #[must_use]
    pub const fn new(since_rid: u64) -> Self {
        Self {
            committed_rid: since_rid,
            series: None,
            needs_full_update: false,
        }
    }

    /// Records one packet in delivery order.
    pub fn observe(&mut self, packet: &DeltaSyncPacket) {
        let rid = packet.frame.rid;
        let total = packet.chunk_total.unwrap_or(1);
        let index = packet.chunk_index.unwrap_or(0);

        if total <= 1 {
            // Unchunked: complete on its own. It only repairs a previously broken list if it
            // replaces that list wholesale.
            if self.series.take().is_some() {
                self.needs_full_update = true;
            }
            if packet.frame.full_update {
                self.needs_full_update = false;
            }
            self.committed_rid = rid;
            return;
        }

        if index == 0 {
            if self.series.is_some() {
                self.needs_full_update = true;
            }
            self.series = Some(ChunkSeriesProgress {
                rid,
                next_index: 1,
                total,
                is_full_update: packet.frame.full_update,
            });
            return;
        }

        match self.series {
            Some(progress)
                if progress.rid == rid
                    && progress.total == total
                    && progress.next_index == index =>
            {
                let next_index = index.saturating_add(1);
                if next_index >= total {
                    self.series = None;
                    if progress.is_full_update {
                        self.needs_full_update = false;
                    }
                    self.committed_rid = rid;
                } else {
                    self.series = Some(ChunkSeriesProgress {
                        next_index,
                        ..progress
                    });
                }
            }
            _ => {
                // A continuation chunk without its predecessors.
                self.series = None;
                self.needs_full_update = true;
            }
        }
    }

    /// The `since_rid` a new connection must ask for.
    #[must_use]
    pub const fn resume_rid(&self) -> u64 {
        if self.series.is_some() || self.needs_full_update {
            0
        } else {
            self.committed_rid
        }
    }
}

/// Active delta-sync WebSocket subscription handle returned by [`DesktopBridgeHandler::subscribe_delta_sync`].
pub struct DeltaSyncSubscription {
    cancel_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl DeltaSyncSubscription {
    /// Requests background stream shutdown and waits briefly for cleanup.
    pub async fn unsubscribe(mut self) {
        let _ = self.cancel_tx.send(true);
        if let Some(handle) = self.task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for DeltaSyncSubscription {
    fn drop(&mut self) {
        let _ = self.cancel_tx.send(true);
    }
}

/// Validated OS intake payload for `.torrent` files and `magnet:` URIs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeepLinkPayload {
    MagnetUri(String),
    TorrentFile {
        path: PathBuf,
        torrent_base64: String,
    },
}

/// OS `.torrent` file-association and `magnet:` protocol handler with bounded reads and single-instance IPC dispatch.
#[derive(Debug, Clone, Copy)]
pub struct DeepLinkIntake;

impl DeepLinkIntake {
    /// Returns `true` when `arg` is a plausible, non-UNC/non-control deep-link candidate
    /// safe to accept from OS CLI argv before deeper `.torrent` parsing.
    #[must_use]
    pub fn is_safe_deep_link_arg(arg: &str) -> bool {
        if arg.chars().any(char::is_control) {
            return false;
        }
        let trimmed = arg.trim();
        if trimmed.is_empty() {
            return false;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("magnet:") {
            return lower.starts_with("magnet:?") && trimmed.len() <= MAX_DEEP_LINK_MAGNET_BYTES;
        }
        if lower.starts_with("file://") {
            return decode_file_uri(trimmed).is_ok();
        }
        if !lower.ends_with(".torrent") {
            return false;
        }
        validate_local_torrent_path_str(trimmed).is_ok()
    }

    /// Parses and strictly validates an OS command-line argument or deep-link URI, verifying
    /// `.torrent` bencode syntax synchronously (used in isolated/embedded validation).
    pub fn parse_arg(arg: &str, max_torrent_bytes: usize) -> Result<DeepLinkPayload, AppError> {
        Self::read_arg_inner(arg, max_torrent_bytes, true)
    }

    /// Strictly validates an OS deep-link argument or `.torrent` file path without parsing
    /// untrusted `.torrent` bencode inside the desktop shell process.
    pub fn read_raw_arg(arg: &str, max_torrent_bytes: usize) -> Result<DeepLinkPayload, AppError> {
        Self::read_arg_inner(arg, max_torrent_bytes, false)
    }

    fn read_arg_inner(
        arg: &str,
        max_torrent_bytes: usize,
        validate_bencode: bool,
    ) -> Result<DeepLinkPayload, AppError> {
        if arg.chars().any(char::is_control) {
            return Err(AppError::InvalidArgs(
                "deep-link argument contains forbidden control characters".to_owned(),
            ));
        }
        let trimmed = arg.trim();
        if trimmed.is_empty() {
            return Err(AppError::InvalidArgs("empty deep-link argument".to_owned()));
        }

        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("magnet:") {
            if trimmed.len() > MAX_DEEP_LINK_MAGNET_BYTES {
                return Err(AppError::InvalidArgs(format!(
                    "magnet URI exceeds {MAX_DEEP_LINK_MAGNET_BYTES} byte limit"
                )));
            }
            if !lower.starts_with("magnet:?xt=urn:") && !lower.starts_with("magnet:?") {
                return Err(AppError::InvalidArgs(
                    "malformed magnet URI missing query parameters".to_owned(),
                ));
            }
            return Ok(DeepLinkPayload::MagnetUri(trimmed.to_owned()));
        }

        let path = if lower.starts_with("file://") {
            decode_file_uri(trimmed)?
        } else {
            validate_local_torrent_path_str(trimmed)?;
            PathBuf::from(trimmed)
        };

        let is_torrent_ext = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("torrent"));
        if !is_torrent_ext {
            return Err(AppError::InvalidArgs(format!(
                "unsupported deep-link file type (expected .torrent or magnet:): '{}'",
                path.display()
            )));
        }

        let cap = max_torrent_bytes.max(1);
        let max_u64 = u64::try_from(cap).unwrap_or(u64::MAX);

        // SECURITY: Check `symlink_metadata` BEFORE opening so FIFOs, devices, dirs, symlinks, and
        // network paths never block or traverse outside a local regular file.
        let pre_meta = std::fs::symlink_metadata(&path)?;
        if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
            return Err(AppError::InvalidArgs(format!(
                "deep-link path '{}' is not a regular non-symlink file",
                path.display()
            )));
        }
        if pre_meta.len() > max_u64 {
            return Err(AppError::InvalidArgs(format!(
                ".torrent file '{}' exceeds {cap} byte limit",
                path.display()
            )));
        }

        let file = open_regular_torrent_readonly(&path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(AppError::InvalidArgs(format!(
                "deep-link path '{}' is not a regular file",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (pre_meta.dev(), pre_meta.ino()) != (meta.dev(), meta.ino()) {
                return Err(AppError::InvalidArgs(format!(
                    "deep-link file '{}' changed concurrently during open",
                    path.display()
                )));
            }
        }
        if meta.len() > max_u64 {
            return Err(AppError::InvalidArgs(format!(
                ".torrent file '{}' exceeds {cap} byte limit",
                path.display()
            )));
        }

        let take_limit = max_u64.saturating_add(1);
        let mut buf = Vec::new();
        file.take(take_limit).read_to_end(&mut buf)?;
        if buf.len() > cap {
            return Err(AppError::InvalidArgs(format!(
                ".torrent file '{}' exceeds {cap} byte limit",
                path.display()
            )));
        }

        if validate_bencode {
            parse_torrent(&buf).map_err(|e| AppError::Core(bt_core::CoreError::Metainfo(e)))?;
        }
        let torrent_base64 = STANDARD.encode(&buf);
        Ok(DeepLinkPayload::TorrentFile {
            path,
            torrent_base64,
        })
    }

    /// Forwards a validated [`DeepLinkPayload`] to a running daemon / primary desktop instance
    /// over owner-only Local IPC (`0600` UDS / Named Pipe), adding it to the session.
    pub async fn dispatch_to_ipc(
        endpoint: &LocalIpcEndpoint,
        payload: &DeepLinkPayload,
        save_path: Option<String>,
        paused: bool,
    ) -> Result<AddTorrentResponse, AppError> {
        Self::dispatch_to_ipc_authenticated(endpoint, None, payload, save_path, paused).await
    }

    /// Forwards a validated [`DeepLinkPayload`] over Local IPC with an optional bearer token.
    pub async fn dispatch_to_ipc_authenticated(
        endpoint: &LocalIpcEndpoint,
        bearer_token: Option<&str>,
        payload: &DeepLinkPayload,
        save_path: Option<String>,
        paused: bool,
    ) -> Result<AddTorrentResponse, AppError> {
        let mut client = ControlClient::for_local_ipc(endpoint.clone());
        if let Some(tok) = bearer_token {
            client = client.with_bearer_token(tok);
        }
        Self::dispatch_to_client(&client, payload, save_path, paused).await
    }

    /// Dispatches a validated [`DeepLinkPayload`] via an authenticated [`ControlClient`].
    pub async fn dispatch_to_client(
        client: &ControlClient,
        payload: &DeepLinkPayload,
        save_path: Option<String>,
        paused: bool,
    ) -> Result<AddTorrentResponse, AppError> {
        let resolved_save_path = match save_path.filter(|s| !s.trim().is_empty()) {
            Some(path) => path,
            None => {
                let net_resp = client
                    .raw_request("GET", "/api/v1/admin/network", &[], None)
                    .await?;
                let net_json: serde_json::Value = net_resp.json()?;
                net_json
                    .get("default_save_path")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        AppError::InvalidArgs(
                            "deep-link dispatch requires an explicit save_path or configured daemon default_save_path".to_owned(),
                        )
                    })?
            }
        };
        let req = match payload {
            DeepLinkPayload::MagnetUri(uri) => AddTorrentRequest {
                id: None,
                torrent_base64: None,
                magnet: Some(uri.clone()),
                save_path: resolved_save_path,
                paused: Some(paused),
                sequential: Some(false),
                ..AddTorrentRequest::default()
            },
            DeepLinkPayload::TorrentFile { torrent_base64, .. } => AddTorrentRequest {
                id: None,
                torrent_base64: Some(torrent_base64.clone()),
                magnet: None,
                save_path: resolved_save_path,
                paused: Some(paused),
                sequential: Some(false),
                ..AddTorrentRequest::default()
            },
        };
        Ok(client.add_torrent(&req).await?)
    }
}

/// Core desktop shell bridge serving `window.__BT_DESKTOP_BRIDGE__` over Local IPC or Pinned TLS.
#[derive(Clone)]
pub struct DesktopBridgeHandler {
    is_local_ipc: bool,
    scope: Arc<RwLock<RbacScope>>,
    base_path: Option<String>,
    remote_base_origin: Option<String>,
    approved_save_roots: Arc<RwLock<Vec<String>>>,
    updates_dir: Option<PathBuf>,
    logs_dir: Option<PathBuf>,
    approved_import_sources: Arc<RwLock<HashSet<String>>>,
    allow_standard_remote_delete_files: bool,
    theme: Arc<RwLock<ThemePreference>>,
    window_visible: Arc<AtomicBool>,
    close_to_tray: Arc<AtomicBool>,
    deep_link_max_torrent_bytes: usize,
    local_ipc_endpoint: Option<LocalIpcEndpoint>,
    client: Arc<RwLock<ControlClient>>,
    daemon: Arc<AsyncMutex<Option<DaemonInstance>>>,
    supervised: Arc<AsyncMutex<Option<SupervisorHandle>>>,
    /// Paces delta-sync reconnect backoff (the daemon's clock when embedded).
    clock: Arc<dyn Clock>,
}

impl DesktopBridgeHandler {
    /// Launches the desktop shell according to `config`, validating strict CSP fail-closed first.
    pub async fn start(config: DesktopShellConfig) -> Result<Self, AppError> {
        validate_strict_csp(config.csp.as_deref())?;
        let window_visible = !config.start_minimized_to_tray && config.window_visible;

        match config.mode {
            DesktopShellMode::EmbeddedLocalIpc { daemon_config } => {
                let daemon = DaemonInstance::start_live(daemon_config).await?;
                Ok(Self::from_embedded_daemon_inner(
                    daemon,
                    config.theme,
                    window_visible,
                    config.deep_link_max_torrent_bytes,
                ))
            }
            DesktopShellMode::SupervisedLocalIpc {
                daemon_config,
                diskreted_exe,
            } => {
                let updates_dir = Some(daemon_config.data_dir.join("updates"));
                let logs_dir = Some(daemon_config.data_dir.join("logs"));
                let sup_cfg =
                    SupervisorConfig::from_daemon_config(daemon_config, diskreted_exe, true);
                let handle = SupervisorHandle::start(sup_cfg).await?;
                let endpoint = handle.local_ipc_endpoint().clone();
                let approved_save_roots = handle
                    .approved_save_roots()
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect();
                let allow_delete = handle.allow_standard_remote_delete_files();
                let client = ControlClient::for_local_ipc(endpoint.clone())
                    .with_bearer_token(handle.desktop_token());
                Ok(Self {
                    is_local_ipc: true,
                    scope: Arc::new(RwLock::new(RbacScope::DesktopUi)),
                    base_path: None,
                    remote_base_origin: None,
                    approved_save_roots: Arc::new(RwLock::new(approved_save_roots)),
                    updates_dir,
                    logs_dir,
                    approved_import_sources: Arc::new(RwLock::new(HashSet::new())),
                    allow_standard_remote_delete_files: allow_delete,
                    theme: Arc::new(RwLock::new(config.theme)),
                    window_visible: Arc::new(AtomicBool::new(window_visible)),
                    close_to_tray: Arc::new(AtomicBool::new(false)),
                    deep_link_max_torrent_bytes: config.deep_link_max_torrent_bytes,
                    local_ipc_endpoint: Some(endpoint),
                    client: Arc::new(RwLock::new(client)),
                    daemon: Arc::new(AsyncMutex::new(None)),
                    supervised: Arc::new(AsyncMutex::new(Some(handle))),
                    clock: Arc::new(SystemClock::new()),
                })
            }
            DesktopShellMode::RemoteThinClientTls {
                authority,
                expected_spki_sha256,
                bearer_token,
                base_url,
            } => {
                let net_cfg = NetworkCompartmentConfig::live(CompartmentPolicy::Clearnet {
                    dns_policy: DnsPolicy::InterfaceDnsOnly,
                })?;
                let transport: Arc<dyn NetTransport> = Arc::new(NetworkCompartment::new(net_cfg));
                Self::connect_remote_with_transport_inner(
                    authority,
                    expected_spki_sha256,
                    bearer_token,
                    base_url,
                    config.theme,
                    window_visible,
                    config.deep_link_max_torrent_bytes,
                    transport,
                )
            }
        }
    }

    /// Launches an embedded desktop shell using injected simulation/in-memory backends.
    pub async fn start_embedded_with_backends(
        config: DesktopShellConfig,
        clock: Arc<dyn Clock>,
        transport: Arc<dyn NetTransport>,
        disk: Arc<dyn SwarmDisk>,
        state: Arc<dyn StateStore>,
        lan_listener_override: Option<Box<dyn TransportListener>>,
    ) -> Result<Self, AppError> {
        validate_strict_csp(config.csp.as_deref())?;
        let window_visible = !config.start_minimized_to_tray && config.window_visible;
        let DesktopShellMode::EmbeddedLocalIpc { daemon_config } = config.mode else {
            return Err(AppError::InvalidArgs(
                "start_embedded_with_backends requires EmbeddedLocalIpc mode".to_owned(),
            ));
        };
        let daemon = DaemonInstance::start_with_backends(
            daemon_config,
            clock,
            transport,
            disk,
            state,
            lan_listener_override,
        )
        .await?;
        Ok(Self::from_embedded_daemon_inner(
            daemon,
            config.theme,
            window_visible,
            config.deep_link_max_torrent_bytes,
        ))
    }

    /// Connects a Remote Thin-Client TLS shell over a caller-supplied [`NetTransport`]
    /// (enabling deterministic `SimNetHarness` testing alongside production `NetworkCompartment`).
    pub fn connect_remote_with_transport(
        config: DesktopShellConfig,
        transport: Arc<dyn NetTransport>,
    ) -> Result<Self, AppError> {
        validate_strict_csp(config.csp.as_deref())?;
        let window_visible = !config.start_minimized_to_tray && config.window_visible;
        let DesktopShellMode::RemoteThinClientTls {
            authority,
            expected_spki_sha256,
            bearer_token,
            base_url,
        } = config.mode
        else {
            return Err(AppError::InvalidArgs(
                "connect_remote_with_transport requires RemoteThinClientTls mode".to_owned(),
            ));
        };
        Self::connect_remote_with_transport_inner(
            authority,
            expected_spki_sha256,
            bearer_token,
            base_url,
            config.theme,
            window_visible,
            config.deep_link_max_torrent_bytes,
            transport,
        )
    }

    /// Wraps an already-running [`DaemonInstance`] for embedded Local IPC desktop bridging.
    #[must_use]
    pub fn from_embedded_daemon(daemon: DaemonInstance, theme: ThemePreference) -> Self {
        Self::from_embedded_daemon_inner(daemon, theme, true, MAX_DEEP_LINK_TORRENT_BYTES)
    }

    fn from_embedded_daemon_inner(
        daemon: DaemonInstance,
        theme: ThemePreference,
        window_visible: bool,
        deep_link_max_torrent_bytes: usize,
    ) -> Self {
        let endpoint = daemon.local_ipc_endpoint().clone();
        let runtime = Arc::clone(daemon.control().runtime());
        let approved_save_roots = runtime
            .security
            .approved_save_roots
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        let allow_delete = runtime.security.allow_standard_remote_delete_files;
        let client = ControlClient::for_local_ipc(endpoint.clone());

        Self {
            is_local_ipc: true,
            scope: Arc::new(RwLock::new(RbacScope::Admin)),
            base_path: None,
            remote_base_origin: None,
            approved_save_roots: Arc::new(RwLock::new(approved_save_roots)),
            updates_dir: daemon.lock_path().parent().map(|d| d.join("updates")),
            logs_dir: daemon.lock_path().parent().map(|d| d.join("logs")),
            approved_import_sources: Arc::new(RwLock::new(HashSet::new())),
            allow_standard_remote_delete_files: allow_delete,
            theme: Arc::new(RwLock::new(theme)),
            window_visible: Arc::new(AtomicBool::new(window_visible)),
            close_to_tray: Arc::new(AtomicBool::new(false)),
            deep_link_max_torrent_bytes,
            local_ipc_endpoint: Some(endpoint),
            client: Arc::new(RwLock::new(client)),
            daemon: Arc::new(AsyncMutex::new(Some(daemon))),
            supervised: Arc::new(AsyncMutex::new(None)),
            clock: Arc::clone(&runtime.clock),
        }
    }

    /// Replaces the clock that paces delta-sync reconnect backoff (deterministic simulation).
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    #[allow(clippy::too_many_arguments)]
    fn connect_remote_with_transport_inner(
        authority: String,
        expected_spki_sha256: String,
        bearer_token: Option<String>,
        base_url: Option<String>,
        theme: ThemePreference,
        window_visible: bool,
        deep_link_max_torrent_bytes: usize,
        transport: Arc<dyn NetTransport>,
    ) -> Result<Self, AppError> {
        let (endpoint, server_name) = parse_remote_authority(&authority)?;
        let pin = parse_spki_pin(&expected_spki_sha256)?;
        let tls = StrictTlsConfig::with_pinned_spki_sha256(pin)
            .map_err(|e| AppError::Control(ControlError::Net(e)))?;

        let (remote_origin, base_path) = parse_remote_base_url(base_url.as_deref(), &authority)?;

        let mut client =
            ControlClient::for_lan_https_target(transport, endpoint, authority, server_name, tls);
        let initial_scope = if let Some(tok) = bearer_token {
            client = client.with_bearer_token(tok);
            RbacScope::StandardRemote
        } else {
            RbacScope::ReadOnly
        };

        Ok(Self {
            is_local_ipc: false,
            scope: Arc::new(RwLock::new(initial_scope)),
            base_path,
            remote_base_origin: Some(remote_origin),
            approved_save_roots: Arc::new(RwLock::new(Vec::new())),
            updates_dir: None,
            logs_dir: None,
            approved_import_sources: Arc::new(RwLock::new(HashSet::new())),
            allow_standard_remote_delete_files: false,
            theme: Arc::new(RwLock::new(theme)),
            window_visible: Arc::new(AtomicBool::new(window_visible)),
            close_to_tray: Arc::new(AtomicBool::new(false)),
            deep_link_max_torrent_bytes,
            local_ipc_endpoint: None,
            client: Arc::new(RwLock::new(client)),
            daemon: Arc::new(AsyncMutex::new(None)),
            supervised: Arc::new(AsyncMutex::new(None)),
            clock: Arc::new(SystemClock::new()),
        })
    }

    /// Returns whether this handler is operating over Embedded Local IPC.
    #[must_use]
    pub const fn is_local_ipc(&self) -> bool {
        self.is_local_ipc
    }

    /// Returns the active Local IPC endpoint when running in embedded mode.
    #[must_use]
    pub const fn local_ipc_endpoint(&self) -> Option<&LocalIpcEndpoint> {
        self.local_ipc_endpoint.as_ref()
    }

    /// Returns the embedded daemon LAN listen address if any (expected `None` in default desktop mode).
    pub async fn lan_listen_addr(&self) -> Option<SocketAddr> {
        let guard = self.daemon.lock().await;
        guard.as_ref().and_then(DaemonInstance::lan_listen_addr)
    }

    /// Returns `true` if this desktop bridge owns an in-process [`DaemonInstance`].
    pub async fn has_in_process_engine(&self) -> bool {
        self.daemon.lock().await.is_some()
    }

    /// Returns `true` if this desktop bridge supervises an external `diskreted` process over Local IPC.
    pub async fn has_supervised_engine(&self) -> bool {
        self.supervised.lock().await.is_some()
    }

    /// Returns the current theme preference.
    #[must_use]
    pub fn theme(&self) -> ThemePreference {
        self.theme.read().map(|g| *g).unwrap_or_default()
    }

    /// Updates the active UI theme preference.
    pub fn set_theme(&self, theme: ThemePreference) {
        if let Ok(mut guard) = self.theme.write() {
            *guard = theme;
        }
    }

    /// Returns whether the main desktop window is currently visible.
    #[must_use]
    pub fn is_window_visible(&self) -> bool {
        self.window_visible.load(Ordering::Acquire)
    }

    /// Updates the tracked visibility state of the main desktop window.
    pub fn set_window_visible(&self, visible: bool) {
        self.window_visible.store(visible, Ordering::Release);
    }

    /// Returns whether window close requests should hide to the system tray instead of exiting.
    #[must_use]
    pub fn close_to_tray(&self) -> bool {
        self.close_to_tray.load(Ordering::Acquire)
    }

    /// Configures whether closing the main window hides to the system tray instead of exiting.
    pub fn set_close_to_tray(&self, enabled: bool) {
        self.close_to_tray.store(enabled, Ordering::Release);
    }

    /// Trusted-host authorization for a third-party client state folder picked by the native OS
    /// folder dialog for read-only migration scanning.
    pub fn authorize_import_source_dir(&self, path: &Path) -> Result<String, AppError> {
        if !self.is_local_ipc {
            return Err(AppError::InvalidArgs(
                "client migration is only supported on local desktop IPC sessions".to_owned(),
            ));
        }
        let sanitized = bt_state::sanitize_resume_save_path(&path.to_string_lossy())
            .map_err(|e| AppError::InvalidArgs(format!("invalid selected folder: {e}")))?;
        let candidate = Path::new(&sanitized);
        if !candidate.is_absolute() {
            return Err(AppError::InvalidArgs(format!(
                "selected import folder '{}' must be absolute",
                candidate.display()
            )));
        }
        let meta = std::fs::symlink_metadata(candidate).map_err(|e| {
            AppError::InvalidArgs(format!(
                "cannot inspect selected import folder '{}': {e}",
                candidate.display()
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(AppError::InvalidArgs(format!(
                "selected import folder '{}' must be an existing non-symlink directory",
                candidate.display()
            )));
        }
        if let Ok(mut guard) = self.approved_import_sources.write() {
            guard.insert(sanitized.clone());
        }
        Ok(sanitized)
    }

    fn require_authorized_import_source(&self, source_dir: &Path) -> Result<PathBuf, AppError> {
        if !self.is_local_ipc {
            return Err(AppError::InvalidArgs(
                "client migration is only supported on local desktop IPC sessions".to_owned(),
            ));
        }
        let sanitized = bt_state::sanitize_resume_save_path(&source_dir.to_string_lossy())
            .map_err(|e| AppError::InvalidArgs(format!("invalid source path: {e}")))?;
        let allowed = self
            .approved_import_sources
            .read()
            .map(|g| g.contains(&sanitized))
            .unwrap_or(false);
        if !allowed {
            return Err(AppError::InvalidArgs(
                "migration source folder must be authorized via the native OS folder picker"
                    .to_owned(),
            ));
        }
        Ok(PathBuf::from(sanitized))
    }

    /// Runs a strictly read-only dry-run migration scan on a previously authorized client folder.
    pub async fn preview_client_migration(
        &self,
        source_dir: &Path,
        opts: &bt_core::MigrationScanOptions,
    ) -> Result<bt_core::MigrationPlanSummary, AppError> {
        let verified_dir = self.require_authorized_import_source(source_dir)?;
        let client = self
            .client
            .read()
            .map_err(|_| AppError::InvalidArgs("bridge client lock poisoned".to_owned()))?
            .clone();
        let existing = crate::cli::collect_existing_info_hashes(&client).await?;
        let scan_opts = opts.clone();
        let plan = tokio::task::spawn_blocking(move || {
            bt_core::scan_client_directory(&verified_dir, &existing, &scan_opts)
        })
        .await
        .map_err(|e| AppError::InvalidArgs(format!("migration preview task failed: {e}")))?
        .map_err(|e| AppError::InvalidArgs(e.to_string()))?;
        Ok(plan.summary)
    }

    async fn scan_migration_plan_inner(
        &self,
        source_dir: &Path,
        opts: &bt_core::MigrationScanOptions,
    ) -> Result<
        (
            PathBuf,
            bt_api::ControlClient,
            bt_core::PreparedMigrationPlan,
        ),
        AppError,
    > {
        let verified_dir = self.require_authorized_import_source(source_dir)?;
        let client = self
            .client
            .read()
            .map_err(|_| AppError::InvalidArgs("bridge client lock poisoned".to_owned()))?
            .clone();
        let existing = crate::cli::collect_existing_info_hashes(&client).await?;
        let scan_opts = opts.clone();
        let verified_for_scan = verified_dir.clone();
        let plan = tokio::task::spawn_blocking(move || {
            bt_core::scan_client_directory(&verified_for_scan, &existing, &scan_opts)
        })
        .await
        .map_err(|e| AppError::InvalidArgs(format!("migration scan task failed: {e}")))?
        .map_err(|e| AppError::InvalidArgs(e.to_string()))?;
        Ok((verified_dir, client, plan))
    }

    async fn plan_roots_from_summary(
        &self,
        unique_save_roots: Vec<String>,
    ) -> Result<Vec<String>, AppError> {
        let current_roots = self
            .approved_save_roots
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let data_dir = self
            .updates_dir
            .as_ref()
            .and_then(|u| u.parent())
            .map(Path::to_path_buf);

        tokio::task::spawn_blocking(move || {
            let mut canonical_approved: std::collections::HashSet<PathBuf> =
                std::collections::HashSet::new();
            for r in &current_roots {
                let rp = Path::new(r);
                canonical_approved.insert(rp.to_path_buf());
                if let Ok(rc) = std::fs::canonicalize(rp) {
                    canonical_approved.insert(strip_windows_verbatim_prefix(&rc));
                    canonical_approved.insert(rc);
                }
            }

            let mut candidates = Vec::new();
            for root in &unique_save_roots {
                let root_path = Path::new(root);
                if !root_path.is_dir() {
                    continue;
                }
                if is_sensitive_migration_root(root_path, data_dir.as_deref()) {
                    return Err(AppError::InvalidArgs(format!(
                        "refusing to auto-authorize sensitive host directory '{}'",
                        root_path.display()
                    )));
                }
                let canon =
                    std::fs::canonicalize(root_path).unwrap_or_else(|_| root_path.to_path_buf());
                if is_sensitive_migration_root(&canon, data_dir.as_deref()) {
                    return Err(AppError::InvalidArgs(format!(
                        "refusing to auto-authorize sensitive host directory '{}'",
                        canon.display()
                    )));
                }
                let clean_canon = strip_windows_verbatim_prefix(&canon);
                let canon_str = clean_canon.display().to_string();
                let already_approved = canonical_approved.contains(root_path)
                    || canonical_approved.contains(clean_canon.as_path())
                    || canonical_approved.contains(canon.as_path());
                if !already_approved && !candidates.contains(&canon_str) {
                    candidates.push(canon_str);
                }
            }
            Ok(candidates)
        })
        .await
        .map_err(|e| AppError::InvalidArgs(format!("migration root check task failed: {e}")))?
    }

    async fn execute_migration_from_plan(
        &self,
        verified_dir: PathBuf,
        client: bt_api::ControlClient,
        plan: bt_core::PreparedMigrationPlan,
        opts: &bt_core::MigrationScanOptions,
        confirmed_roots: &[String],
    ) -> Result<bt_core::MigrationExecutionReport, AppError> {
        let verified_key = verified_dir.to_string_lossy().into_owned();
        let data_dir = self
            .updates_dir
            .as_ref()
            .and_then(|u| u.parent())
            .map(Path::to_path_buf);

        let mut approved_roots_added = 0_usize;
        if !confirmed_roots.is_empty() {
            let current_roots = self
                .approved_save_roots
                .read()
                .map(|g| g.clone())
                .unwrap_or_default();
            let unique_roots = plan.summary.unique_save_roots.clone();
            let confirmed_owned = confirmed_roots.to_vec();
            let roots_to_authorize = tokio::task::spawn_blocking(move || {
                let mut canonical_approved: std::collections::HashSet<PathBuf> =
                    std::collections::HashSet::new();
                for r in &current_roots {
                    let rp = Path::new(r);
                    canonical_approved.insert(rp.to_path_buf());
                    if let Ok(rc) = std::fs::canonicalize(rp) {
                        canonical_approved.insert(strip_windows_verbatim_prefix(&rc));
                        canonical_approved.insert(rc);
                    }
                }
                let mut to_add = Vec::new();
                for root in &unique_roots {
                    let root_path = Path::new(root);
                    if !root_path.is_dir() {
                        continue;
                    }
                    let canon = std::fs::canonicalize(root_path)
                        .unwrap_or_else(|_| root_path.to_path_buf());
                    if is_sensitive_migration_root(root_path, data_dir.as_deref())
                        || is_sensitive_migration_root(&canon, data_dir.as_deref())
                    {
                        return Err(AppError::InvalidArgs(format!(
                            "refusing to authorize sensitive host directory '{}'",
                            canon.display()
                        )));
                    }
                    let clean_canon = strip_windows_verbatim_prefix(&canon);
                    let canon_str = clean_canon.display().to_string();
                    let is_confirmed = confirmed_owned.iter().any(|c| {
                        c == &canon_str
                            || Path::new(c) == clean_canon.as_path()
                            || Path::new(c) == canon.as_path()
                    });
                    if !is_confirmed {
                        continue;
                    }
                    let already_approved = canonical_approved.contains(root_path)
                        || canonical_approved.contains(clean_canon.as_path())
                        || canonical_approved.contains(canon.as_path());
                    if !already_approved && !to_add.contains(&clean_canon) {
                        to_add.push(clean_canon);
                    }
                }
                Ok(to_add)
            })
            .await
            .map_err(|e| {
                AppError::InvalidArgs(format!("migration root check task failed: {e}"))
            })??;

            for clean_canon in roots_to_authorize {
                if self
                    .authorize_approved_save_root(&clean_canon)
                    .await
                    .is_ok()
                {
                    approved_roots_added = approved_roots_added.saturating_add(1);
                }
            }
        }

        let res =
            crate::cli::apply_migration_plan(&client, &plan, opts, approved_roots_added).await;
        if let Ok(mut guard) = self.approved_import_sources.write() {
            guard.remove(&verified_key);
        }
        res
    }

    /// Computes new, non-sensitive, existing destination directories referenced by an authorized
    /// migration source folder that are not already in `approved_save_roots`.
    ///
    /// Used by the native desktop shell to display a host-controlled OS confirmation dialog
    /// before forwarding any destination folder to the supervisor's `Admin` root-approval channel.
    pub async fn plan_migration_destination_roots(
        &self,
        source_dir: &Path,
        opts: &bt_core::MigrationScanOptions,
    ) -> Result<Vec<String>, AppError> {
        let (_verified_dir, _client, plan) =
            self.scan_migration_plan_inner(source_dir, opts).await?;
        self.plan_roots_from_summary(plan.summary.unique_save_roots)
            .await
    }

    /// Scans an authorized client folder, optionally approves non-sensitive existing destination
    /// folders, merges categories, and imports eligible torrents into the daemon without re-hashing.
    ///
    /// Consumes the one-shot authorization for `source_dir` once execution runs so a stale
    /// import-source grant cannot be replayed later with different remap options.
    pub async fn execute_client_migration(
        &self,
        source_dir: &Path,
        opts: &bt_core::MigrationScanOptions,
        authorize_destination_roots: bool,
    ) -> Result<bt_core::MigrationExecutionReport, AppError> {
        let (verified_dir, client, plan) = self.scan_migration_plan_inner(source_dir, opts).await?;
        let confirmed_roots = if authorize_destination_roots {
            self.plan_roots_from_summary(plan.summary.unique_save_roots.clone())
                .await?
        } else {
            Vec::new()
        };
        self.execute_migration_from_plan(verified_dir, client, plan, opts, &confirmed_roots)
            .await
    }

    /// Executes a migration while authorizing ONLY destination directories present in the
    /// host-confirmed `confirmed_roots` allowlist (rejecting sensitive directories and expiring
    /// the authorized import source on completion).
    pub async fn execute_client_migration_with_confirmed_roots(
        &self,
        source_dir: &Path,
        opts: &bt_core::MigrationScanOptions,
        confirmed_roots: &[String],
    ) -> Result<bt_core::MigrationExecutionReport, AppError> {
        let (verified_dir, client, plan) = self.scan_migration_plan_inner(source_dir, opts).await?;
        self.execute_migration_from_plan(verified_dir, client, plan, opts, confirmed_roots)
            .await
    }

    /// Returns environment capabilities matching `BtDesktopBridge.getEnvironment`.
    #[must_use]
    pub fn get_environment(&self) -> DesktopBridgeEnvironment {
        let scope = self.scope.read().map(|g| *g).unwrap_or(RbacScope::ReadOnly);
        let roots = self
            .approved_save_roots
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        DesktopBridgeEnvironment {
            is_local_ipc: self.is_local_ipc,
            scope,
            base_path: self.base_path.clone(),
            approved_save_roots: (!roots.is_empty()).then_some(roots),
            allow_standard_remote_delete_files: self
                .is_local_ipc
                .then_some(self.allow_standard_remote_delete_files),
            can_apply_in_place_update: Some(
                self.is_local_ipc && bt_sys::fs::supports_in_place_update_apply(),
            ),
        }
    }

    /// Trusted-host authorization for a folder picked by the native OS file dialog.
    ///
    /// Authorizes `path` through the Supervisor's in-memory `Admin` channel (or direct embedded
    /// runtime) while keeping the WebView's bearer token confined to `RbacScope::DesktopUi`.
    pub async fn authorize_approved_save_root(&self, path: &Path) -> Result<String, AppError> {
        let sanitized = bt_state::sanitize_resume_save_path(&path.to_string_lossy())
            .map_err(|e| AppError::InvalidArgs(format!("invalid selected folder: {e}")))?;
        let candidate = PathBuf::from(&sanitized);
        if !candidate.is_absolute() {
            return Err(AppError::InvalidArgs(format!(
                "selected folder '{}' must be an absolute path",
                candidate.display()
            )));
        }
        if !candidate.is_dir() {
            return Err(AppError::InvalidArgs(format!(
                "selected path '{}' is not an existing directory",
                candidate.display()
            )));
        }

        let client = self
            .client
            .read()
            .map_err(|_| AppError::InvalidArgs("bridge client lock poisoned".to_owned()))?
            .clone();

        let extract_roots = |resp: &bt_api::HttpResponse| -> Option<Vec<String>> {
            if resp.status != 200 {
                return None;
            }
            serde_json::from_slice::<serde_json::Value>(&resp.body)
                .ok()
                .and_then(|v| v.get("approved_save_roots").cloned())
                .and_then(|v| serde_json::from_value::<Vec<String>>(v).ok())
        };
        let extract_ready_roots = |resp: &bt_api::HttpResponse| -> Option<Vec<String>> {
            if resp.status != 200 {
                return None;
            }
            let payload = serde_json::from_slice::<serde_json::Value>(&resp.body).ok()?;
            if payload
                .get("respawn_required")
                .and_then(serde_json::Value::as_bool)
                != Some(false)
            {
                return None;
            }
            payload
                .get("approved_save_roots")
                .cloned()
                .and_then(|v| serde_json::from_value::<Vec<String>>(v).ok())
        };
        let contains_candidate = |roots: &[String]| -> bool {
            roots
                .iter()
                .any(|r| r == &sanitized || Path::new(r) == candidate.as_path())
        };

        if let Ok(net_resp) = client
            .raw_request("GET", "/api/v1/admin/network", &[], None)
            .await
            && let Some(existing) = extract_ready_roots(&net_resp)
            && contains_candidate(&existing)
        {
            if let Ok(mut guard) = self.approved_save_roots.write() {
                *guard = existing;
            }
            return Ok(sanitized);
        }

        let mut supervised_guard = self.supervised.lock().await;
        if let Some(ref mut sup) = *supervised_guard {
            let expected = sup.approve_save_root(&candidate)?;
            drop(supervised_guard);

            let wait_start = std::time::Instant::now();
            while wait_start.elapsed() < std::time::Duration::from_secs(12) {
                if let Ok(net_resp) = client
                    .raw_request("GET", "/api/v1/admin/network", &[], None)
                    .await
                    && let Some(roots) = extract_ready_roots(&net_resp)
                    && roots
                        .iter()
                        .any(|r| r == &expected || Path::new(r) == candidate.as_path())
                {
                    if let Ok(mut guard) = self.approved_save_roots.write() {
                        *guard = roots;
                    }
                    return Ok(expected);
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            return Err(AppError::InvalidArgs(
                "timed out waiting for supervised engine to reload approved folder".to_owned(),
            ));
        }
        drop(supervised_guard);

        let daemon_guard = self.daemon.lock().await;
        if daemon_guard.is_some() {
            drop(daemon_guard);
            let mut roots = match client
                .raw_request("GET", "/api/v1/admin/network", &[], None)
                .await
            {
                Ok(resp) => extract_roots(&resp).unwrap_or_default(),
                Err(_) => self
                    .approved_save_roots
                    .read()
                    .map(|g| g.clone())
                    .unwrap_or_default(),
            };
            if !contains_candidate(&roots) {
                roots.push(sanitized.clone());
            }
            let body = serde_json::json!({ "approved_save_roots": roots });
            client
                .request_json("PUT", "/api/v1/admin/network", &body)
                .await?;
            if let Ok(mut guard) = self.approved_save_roots.write() {
                *guard = roots;
            }
            return Ok(sanitized);
        }
        drop(daemon_guard);

        Err(AppError::InvalidArgs(
            "native folder authorization is unavailable in remote thin-client mode".to_owned(),
        ))
    }

    /// Trusted-host removal of an approved download folder confirmed via a native OS dialog.
    ///
    /// Routes the mutation through the Supervisor's in-memory `Admin` channel (or direct embedded
    /// runtime) while keeping the WebView's bearer token confined to `RbacScope::DesktopUi`.
    pub async fn remove_approved_save_root(&self, path: &Path) -> Result<Vec<String>, AppError> {
        if !self.is_local_ipc {
            return Err(AppError::InvalidArgs(
                "native folder removal is unavailable in remote thin-client mode".to_owned(),
            ));
        }
        let sanitized = bt_state::sanitize_resume_save_path(&path.to_string_lossy())
            .map_err(|e| AppError::InvalidArgs(format!("invalid selected folder: {e}")))?;
        let candidate = PathBuf::from(&sanitized);
        if !candidate.is_absolute() {
            return Err(AppError::InvalidArgs(format!(
                "selected folder '{}' must be an absolute path",
                candidate.display()
            )));
        }

        let same_root_path = |a: &str, b: &str| -> bool {
            if a == b || Path::new(a) == Path::new(b) {
                return true;
            }
            #[cfg(windows)]
            {
                a.eq_ignore_ascii_case(b)
            }
            #[cfg(not(windows))]
            {
                false
            }
        };

        let extract_roots_and_default =
            |resp: &bt_api::HttpResponse| -> Option<(Vec<String>, Option<String>)> {
                if resp.status != 200 {
                    return None;
                }
                let payload = serde_json::from_slice::<serde_json::Value>(&resp.body).ok()?;
                let roots = payload
                    .get("approved_save_roots")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<Vec<String>>(v).ok())?;
                let default_path = payload
                    .get("default_save_path")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned);
                Some((roots, default_path))
            };
        let extract_ready_roots = |resp: &bt_api::HttpResponse| -> Option<Vec<String>> {
            if resp.status != 200 {
                return None;
            }
            let payload = serde_json::from_slice::<serde_json::Value>(&resp.body).ok()?;
            if payload
                .get("respawn_required")
                .and_then(serde_json::Value::as_bool)
                != Some(false)
            {
                return None;
            }
            payload
                .get("approved_save_roots")
                .cloned()
                .and_then(|v| serde_json::from_value::<Vec<String>>(v).ok())
        };

        let client = self
            .client
            .read()
            .map_err(|_| AppError::InvalidArgs("bridge client lock poisoned".to_owned()))?
            .clone();

        let (current_roots, current_default) = match client
            .raw_request("GET", "/api/v1/admin/network", &[], None)
            .await
        {
            Ok(resp) => extract_roots_and_default(&resp).unwrap_or_else(|| {
                (
                    self.approved_save_roots
                        .read()
                        .map(|g| g.clone())
                        .unwrap_or_default(),
                    None,
                )
            }),
            Err(_) => (
                self.approved_save_roots
                    .read()
                    .map(|g| g.clone())
                    .unwrap_or_default(),
                None,
            ),
        };

        if !current_roots.iter().any(|r| same_root_path(r, &sanitized)) {
            return Err(AppError::InvalidArgs(
                "folder is not in approved download folders".to_owned(),
            ));
        }

        let remaining: Vec<String> = current_roots
            .into_iter()
            .filter(|r| !same_root_path(r, &sanitized))
            .collect();
        if remaining.is_empty() {
            return Err(AppError::InvalidArgs(
                "at least one approved download folder is required".to_owned(),
            ));
        }

        let mut supervised_guard = self.supervised.lock().await;
        if let Some(ref mut sup) = *supervised_guard {
            sup.remove_save_root(&candidate)?;
            drop(supervised_guard);

            let wait_start = std::time::Instant::now();
            while wait_start.elapsed() < std::time::Duration::from_secs(12) {
                if let Ok(net_resp) = client
                    .raw_request("GET", "/api/v1/admin/network", &[], None)
                    .await
                    && let Some(roots) = extract_ready_roots(&net_resp)
                    && !roots.iter().any(|r| same_root_path(r, &sanitized))
                {
                    if let Ok(mut guard) = self.approved_save_roots.write() {
                        *guard = roots.clone();
                    }
                    return Ok(roots);
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            return Err(AppError::InvalidArgs(
                "timed out waiting for supervised engine to remove approved folder".to_owned(),
            ));
        }
        drop(supervised_guard);

        let daemon_guard = self.daemon.lock().await;
        if daemon_guard.is_some() {
            drop(daemon_guard);
            let remaining_paths: Vec<PathBuf> = remaining.iter().map(PathBuf::from).collect();
            let mut body = serde_json::json!({ "approved_save_roots": remaining });
            if let Some(cur_default) = current_default
                && bt_api::validate_save_path_against(
                    &cur_default,
                    RbacScope::DesktopUi,
                    &remaining_paths,
                )
                .is_err()
                && let Some(first) = remaining.first()
                && let Some(obj) = body.as_object_mut()
            {
                obj.insert(
                    "default_save_path".to_owned(),
                    serde_json::Value::String(first.clone()),
                );
            }
            client
                .request_json("PUT", "/api/v1/admin/network", &body)
                .await?;
            if let Ok(mut guard) = self.approved_save_roots.write() {
                *guard = remaining.clone();
            }
            return Ok(remaining);
        }
        drop(daemon_guard);

        Err(AppError::InvalidArgs(
            "native folder removal is unavailable in remote thin-client mode".to_owned(),
        ))
    }

    /// Dispatches one HTTP-over-IPC or HTTP-over-Pinned-TLS bridge call matching `BtDesktopBridge.request`.
    pub async fn request(
        &self,
        req: &DesktopBridgeRequest,
    ) -> Result<DesktopBridgeResponse, AppError> {
        let target = build_bridge_target(&req.path, &req.query, self.base_path.as_deref())?;
        let body_bytes = match req.body {
            Some(ref val) => Some(serde_json::to_vec(val).map_err(|e| {
                AppError::InvalidArgs(format!("bridge request body encode error: {e}"))
            })?),
            None => None,
        };

        let client = self
            .client
            .read()
            .map_err(|_| AppError::InvalidArgs("bridge client lock poisoned".to_owned()))?
            .clone();

        let resp = client
            .raw_request(
                req.method.as_http_str(),
                &target,
                &[],
                body_bytes.as_deref(),
            )
            .await?;

        if resp.body.len() > MAX_BRIDGE_RESPONSE_BYTES {
            return Err(AppError::Control(ControlError::PayloadTooLarge));
        }

        if resp.status >= 400 {
            let err_env = parse_error_envelope(resp.status, &resp.body);
            return Ok(DesktopBridgeResponse {
                status: resp.status,
                data: serde_json::Value::Null,
                error: Some(err_env),
            });
        }

        let data = if resp.body.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null)
        };

        // Update thin-client bearer token + cached RBAC scope seamlessly after pairing/login.
        if !self.is_local_ipc && (req.path == "/pair" || req.path == "/api/v1/auth/login") {
            self.apply_credential_from_json(&data);
        }

        Ok(DesktopBridgeResponse {
            status: resp.status,
            data,
            error: None,
        })
    }

    fn apply_credential_from_json(&self, data: &serde_json::Value) {
        if let Some(tok) = data.get("raw_token").and_then(|v| v.as_str())
            && !tok.trim().is_empty()
            && let Ok(mut guard) = self.client.write()
        {
            *guard = guard.clone().with_bearer_token(tok);
        }
        if let Some(scope_val) = data.get("scope")
            && let Ok(parsed_scope) = serde_json::from_value::<RbacScope>(scope_val.clone())
            && let Ok(mut guard) = self.scope.write()
        {
            *guard = parsed_scope;
        }
    }

    /// Opens an authenticated WebSocket delta-sync stream directly (Local IPC or Pinned TLS).
    pub async fn connect_delta_sync(
        &self,
        since_rid: Option<u64>,
    ) -> Result<WsClientStream, AppError> {
        let client = self
            .client
            .read()
            .map_err(|_| AppError::InvalidArgs("bridge client lock poisoned".to_owned()))?
            .clone();
        Ok(client.connect_ws(since_rid).await?)
    }

    /// Starts a reactive WebSocket delta-sync listener forwarding [`DeltaSyncPacket`] updates
    /// and [`BridgeWsState`] transitions until unsubscribed or dropped.
    ///
    /// The stream is self-healing: when the connection fails or the daemon closes it, the
    /// subscription reports [`BridgeWsState::Reconnecting`] and redials with the bounded backoff
    /// of [`delta_sync_reconnect_delay_ms`], resuming from the last fully applied `rid`
    /// ([`DeltaSyncResumeRid`]). It holds at most one connection at a time and stops only when
    /// unsubscribed or dropped, reporting [`BridgeWsState::Disconnected`].
    pub fn subscribe_delta_sync<F, S>(
        &self,
        since_rid: u64,
        mut on_packet: F,
        mut on_state_change: S,
    ) -> Result<DeltaSyncSubscription, AppError>
    where
        F: FnMut(DeltaSyncPacket) + Send + 'static,
        S: FnMut(BridgeWsState) + Send + 'static,
    {
        // Fail fast on a poisoned lock; each (re)connect re-reads the client so it always uses
        // the current credentials (for example a token captured by a later login).
        drop(
            self.client
                .read()
                .map_err(|_| AppError::InvalidArgs("bridge client lock poisoned".to_owned()))?,
        );
        let client_slot = Arc::clone(&self.client);
        let clock = Arc::clone(&self.clock);
        let (cancel_tx, mut cancel_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
            let mut resume = DeltaSyncResumeRid::new(since_rid);
            // Consecutive attempts that ended without a single packet being delivered.
            let mut failed_attempts = 0_u32;
            on_state_change(BridgeWsState::Connecting);

            'reconnect: loop {
                if *cancel_rx.borrow() {
                    break;
                }
                let Ok(client) = client_slot.read().map(|guard| guard.clone()) else {
                    break;
                };
                let connected = tokio::select! {
                    biased;
                    _ = cancel_rx.changed() => break 'reconnect,
                    res = client.connect_ws(Some(resume.resume_rid())) => res,
                };

                if let Ok(mut ws) = connected {
                    on_state_change(BridgeWsState::Connected);
                    loop {
                        tokio::select! {
                            biased;
                            changed = cancel_rx.changed() => {
                                if changed.is_err() || *cancel_rx.borrow() {
                                    break 'reconnect;
                                }
                            }
                            pkt = ws.next_delta_packet() => {
                                match pkt {
                                    Ok(Some(packet)) => {
                                        resume.observe(&packet);
                                        failed_attempts = 0;
                                        on_packet(packet);
                                    }
                                    Ok(None) | Err(_) => break,
                                }
                            }
                        }
                    }
                }

                on_state_change(BridgeWsState::Reconnecting);
                let delay_ms = delta_sync_reconnect_delay_ms(failed_attempts);
                failed_attempts = failed_attempts.saturating_add(1);
                tokio::select! {
                    biased;
                    _ = cancel_rx.changed() => break 'reconnect,
                    () = clock.sleep_ms(delay_ms) => {}
                }
            }
            on_state_change(BridgeWsState::Disconnected);
        });

        Ok(DeltaSyncSubscription {
            cancel_tx,
            task: Some(task),
        })
    }

    /// Validates and resolves a media stream URL strictly matching `ui/src/security/urlSafety.ts`.
    pub fn resolve_stream_url(
        &self,
        torrent_id: u64,
        file_index: u32,
        raw_stream_url: &str,
    ) -> Result<String, AppError> {
        let trimmed = raw_stream_url.trim();
        if trimmed.is_empty()
            || trimmed.contains(['\0', '\r', '\n', '\\'])
            || trimmed.starts_with("//")
        {
            return Err(AppError::InvalidArgs(
                "unsafe or empty stream URL rejected".to_owned(),
            ));
        }

        let canonical_rel = format!("/api/v1/torrents/{torrent_id}/stream/{file_index}");
        if trimmed == canonical_rel {
            if self.is_local_ipc {
                return Ok(format!("{}{canonical_rel}", desktop_stream_origin()));
            }
            let with_base = if let Some(ref base) = self.base_path {
                format!("{base}{canonical_rel}")
            } else {
                canonical_rel
            };
            return Ok(match self.remote_base_origin {
                Some(ref origin) => format!("{origin}{with_base}"),
                None => with_base,
            });
        }

        Err(AppError::InvalidArgs(format!(
            "stream URL must match the torrent file API route: '{trimmed}'"
        )))
    }

    /// Serves a bounded RFC 9110 `Range` / `HEAD` media response for the desktop WebView's
    /// custom URI scheme (`diskrete-stream://`) over the authenticated bridge channel.
    pub async fn serve_desktop_stream_request(
        &self,
        method: &str,
        raw_path: &str,
        range_header: Option<&str>,
        stream_id: Option<&str>,
    ) -> DesktopStreamResponse {
        let plain_error = |status: u16| DesktopStreamResponse {
            status,
            content_type: "text/plain; charset=utf-8".to_owned(),
            content_range: None,
            accept_ranges: false,
            body: Vec::new(),
        };

        let upper_method = method.trim().to_ascii_uppercase();
        if upper_method != "GET" && upper_method != "HEAD" {
            return plain_error(405);
        }

        let Some((torrent_id, file_index)) = parse_canonical_stream_path(raw_path) else {
            return plain_error(404);
        };

        let Ok(client) = self.client.read().map(|g| g.clone()) else {
            return plain_error(500);
        };

        let Ok(files_target) = build_bridge_target(
            &format!("/api/v1/torrents/{torrent_id}/files"),
            &BTreeMap::new(),
            self.base_path.as_deref(),
        ) else {
            return plain_error(400);
        };
        let Ok(files_resp) = client.raw_request("GET", &files_target, &[], None).await else {
            return plain_error(502);
        };
        if files_resp.status != 200 {
            return plain_error(files_resp.status);
        }
        let Ok(files_meta) =
            serde_json::from_slice::<bt_api::TorrentFilesResponse>(&files_resp.body)
        else {
            return plain_error(502);
        };
        let Some(target_file) = files_meta
            .files
            .iter()
            .find(|f| !f.is_pad && f.file_index == file_index)
        else {
            return plain_error(404);
        };

        let content_type = bt_api::stream_content_type_for_path(&target_file.rel_path).to_owned();
        let spec = match bt_api::parse_http_range_header(range_header, target_file.length) {
            Ok(spec) => spec,
            Err(ControlError::Api(bt_api::ApiError::RangeNotSatisfiable)) => {
                return DesktopStreamResponse {
                    status: 416,
                    content_type: "application/json".to_owned(),
                    content_range: Some(format!("bytes */{}", target_file.length)),
                    accept_ranges: true,
                    body: Vec::new(),
                };
            }
            Err(_) => return plain_error(400),
        };

        if target_file.length == 0 {
            return DesktopStreamResponse {
                status: 200,
                content_type,
                content_range: None,
                accept_ranges: true,
                body: Vec::new(),
            };
        }

        let clamped_end = spec.end_incl.min(
            spec.start
                .saturating_add(DESKTOP_STREAM_MAX_CHUNK_BYTES.saturating_sub(1)),
        );
        let is_partial = spec.is_partial || clamped_end < target_file.length.saturating_sub(1);
        let content_range = is_partial
            .then(|| format!("bytes {}-{clamped_end}/{}", spec.start, target_file.length));

        if upper_method == "HEAD" {
            return DesktopStreamResponse {
                status: if is_partial { 206 } else { 200 },
                content_type,
                content_range,
                accept_ranges: true,
                body: Vec::new(),
            };
        }

        let Ok(stream_target) = build_bridge_target(
            &format!("/api/v1/torrents/{torrent_id}/stream/{file_index}"),
            &BTreeMap::new(),
            self.base_path.as_deref(),
        ) else {
            return plain_error(400);
        };
        let range_val = format!("bytes={}-{clamped_end}", spec.start);
        let clean_sid = stream_id.map(str::trim).filter(|s| {
            !s.is_empty() && s.len() <= 128 && !s.bytes().any(|b| b <= 0x20 || b == 0x7f)
        });
        let mut req_headers = vec![("Range", range_val.as_str())];
        if let Some(sid) = clean_sid {
            req_headers.push(("X-Stream-Id", sid));
        }

        let Ok(upstream) = client
            .raw_request("GET", &stream_target, &req_headers, None)
            .await
        else {
            return plain_error(502);
        };
        if upstream.status != 200 && upstream.status != 206 {
            return plain_error(upstream.status);
        }
        if u64::try_from(upstream.body.len()).unwrap_or(u64::MAX) > DESKTOP_STREAM_MAX_CHUNK_BYTES {
            return plain_error(502);
        }
        DesktopStreamResponse {
            status: if is_partial { 206 } else { 200 },
            content_type,
            content_range: if is_partial {
                upstream
                    .headers
                    .get("content-range")
                    .cloned()
                    .or(content_range)
            } else {
                None
            },
            accept_ranges: true,
            body: upstream.body,
        }
    }

    /// Validates that `raw_path` canonicalizes inside an approved save root for Local IPC mode.
    pub async fn resolve_approved_reveal_path(&self, raw_path: &str) -> Result<PathBuf, AppError> {
        if !self.is_local_ipc {
            return Err(AppError::InvalidArgs(
                "opening local folders is unavailable in remote thin-client mode".to_owned(),
            ));
        }
        let trimmed = raw_path.trim();
        if trimmed.is_empty() {
            return Err(AppError::InvalidArgs("empty reveal path".to_owned()));
        }
        validate_local_torrent_path_str(trimmed)?;
        let candidate = PathBuf::from(trimmed);
        if !candidate.is_absolute()
            || candidate
                .components()
                .any(|c| c == std::path::Component::ParentDir)
        {
            return Err(AppError::InvalidArgs(format!(
                "reveal path '{}' must be absolute without parent traversal",
                candidate.display()
            )));
        }

        let client = self
            .client
            .read()
            .map_err(|_| AppError::InvalidArgs("bridge client lock poisoned".to_owned()))?
            .clone();
        let mut roots = self
            .approved_save_roots
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        if let Ok(net_resp) = client
            .raw_request("GET", "/api/v1/admin/network", &[], None)
            .await
            && net_resp.status == 200
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&net_resp.body)
            && let Some(live_roots) = val
                .get("approved_save_roots")
                .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok())
        {
            if let Ok(mut guard) = self.approved_save_roots.write() {
                *guard = live_roots.clone();
            }
            roots = live_roots;
        }

        let canonical_target = std::fs::canonicalize(&candidate).map_err(|e| {
            AppError::InvalidArgs(format!(
                "failed to resolve reveal path '{}': {e}",
                candidate.display()
            ))
        })?;
        let meta = std::fs::metadata(&canonical_target)?;
        if !meta.is_dir() && !meta.is_file() {
            return Err(AppError::InvalidArgs(format!(
                "reveal target '{}' is not a regular file or directory",
                canonical_target.display()
            )));
        }

        let is_within_approved = roots.iter().any(|root_str| {
            std::fs::canonicalize(root_str)
                .map(|canon_root| canonical_target.starts_with(&canon_root))
                .unwrap_or(false)
        });
        let is_within_updates = self.updates_dir.as_deref().is_some_and(|dir| {
            std::fs::symlink_metadata(dir).is_ok_and(|m| is_real_dir(&m))
                && std::fs::canonicalize(dir)
                    .is_ok_and(|r| canonical_target != r && canonical_target.starts_with(&r))
        });
        let is_within_logs = self.logs_dir.as_deref().is_some_and(|dir| {
            std::fs::symlink_metadata(dir).is_ok_and(|m| is_real_dir(&m))
                && std::fs::canonicalize(dir)
                    .is_ok_and(|r| canonical_target == r || canonical_target.starts_with(&r))
        });
        if !is_within_approved && !is_within_updates && !is_within_logs {
            return Err(AppError::InvalidArgs(format!(
                "reveal path '{}' is outside approved save, updates, or logs folders",
                canonical_target.display()
            )));
        }
        Ok(canonical_target)
    }

    /// Reveals `raw_path` in the OS file manager strictly after confirming confinement inside an
    /// approved save root.
    pub async fn reveal_approved_path(&self, raw_path: &str) -> Result<PathBuf, AppError> {
        let canonical = self.resolve_approved_reveal_path(raw_path).await?;
        let canon_for_spawn = canonical.clone();
        tokio::task::spawn_blocking(move || bt_sys::fs::reveal_in_file_manager(&canon_for_spawn))
            .await
            .map_err(|e| AppError::InvalidArgs(format!("file manager task join error: {e}")))??;
        Ok(canonical)
    }

    /// Re-validates the daemon's staged update artifact inside `<data_dir>/updates/<version>/`
    /// and re-verifies its exact byte size and SHA-256 on disk before in-place installation.
    pub async fn prepare_verified_update_install(&self) -> Result<PreparedInPlaceUpdate, AppError> {
        if !self.is_local_ipc {
            return Err(AppError::InvalidArgs(
                "in-place update installation is unavailable in remote thin-client mode".to_owned(),
            ));
        }

        let client = self
            .client
            .read()
            .map_err(|_| AppError::InvalidArgs("bridge client lock poisoned".to_owned()))?
            .clone();
        let resp = client
            .raw_request("GET", "/api/v1/system/updates", &[], None)
            .await?;
        if resp.status != 200 {
            return Err(AppError::InvalidArgs(format!(
                "failed to query updater status (HTTP {})",
                resp.status
            )));
        }
        let snap: UpdateStatusSnapshot = serde_json::from_slice(&resp.body).map_err(|e| {
            AppError::InvalidArgs(format!("failed to decode updater status snapshot: {e}"))
        })?;

        if !snap.pinned_key_configured {
            return Err(AppError::InvalidArgs(
                "pinned release Ed25519 key is not configured".to_owned(),
            ));
        }
        if snap.install_method != "standalone" {
            return Err(AppError::InvalidArgs(
                "in-place updates are only supported for standalone installs".to_owned(),
            ));
        }
        let candidate = snap.candidate.as_ref().ok_or_else(|| {
            AppError::InvalidArgs("no verified update candidate is available".to_owned())
        })?;
        if !candidate.signature_verified || !candidate.is_newer_than_current {
            return Err(AppError::InvalidArgs(
                "no newer Ed25519-verified release is available to install".to_owned(),
            ));
        }
        let downloaded = snap.downloaded.as_ref().ok_or_else(|| {
            AppError::InvalidArgs("no verified update artifact has been downloaded yet".to_owned())
        })?;
        if !downloaded.verified
            || downloaded.version != candidate.version
            || downloaded.tag != candidate.tag
        {
            return Err(AppError::InvalidArgs(
                "downloaded update metadata does not match the verified candidate".to_owned(),
            ));
        }
        let current_ver = SemVer::parse(&snap.current_version)
            .map_err(|e| AppError::InvalidArgs(format!("invalid current version: {e}")))?;
        let target_ver = SemVer::parse(&downloaded.version)
            .map_err(|e| AppError::InvalidArgs(format!("invalid update version: {e}")))?;
        if target_ver <= current_ver {
            return Err(AppError::InvalidArgs(
                "downloaded update is not newer than the running version".to_owned(),
            ));
        }

        if downloaded.target != snap.target_triple {
            return Err(AppError::InvalidArgs(format!(
                "downloaded update target '{}' does not match host target '{}'",
                downloaded.target, snap.target_triple
            )));
        }
        if candidate.recommended_artifact.as_ref().is_none_or(|rec| {
            rec.filename != downloaded.filename
                || rec.target != snap.target_triple
                || rec.size_bytes != downloaded.size_bytes
                || !rec.sha256.eq_ignore_ascii_case(&downloaded.sha256)
        }) {
            return Err(AppError::InvalidArgs(
                "downloaded update artifact is not the manifest-recommended installer for this host"
                    .to_owned(),
            ));
        }

        let matches_manifest = candidate.artifacts.iter().any(|art| {
            art.filename == downloaded.filename
                && art.target == snap.target_triple
                && art.size_bytes == downloaded.size_bytes
                && art.sha256.eq_ignore_ascii_case(&downloaded.sha256)
        });
        if !matches_manifest {
            return Err(AppError::InvalidArgs(
                "downloaded update artifact does not match signed release manifest".to_owned(),
            ));
        }

        if !is_safe_single_segment(&downloaded.version)
            || !is_safe_single_segment(&downloaded.filename)
        {
            return Err(AppError::InvalidArgs(
                "unsafe update version or artifact filename".to_owned(),
            ));
        }

        let lower_name = downloaded.filename.to_ascii_lowercase();
        let supported_artifact = if cfg!(windows) {
            downloaded.target.contains("windows") && lower_name.ends_with(".exe")
        } else if cfg!(target_os = "linux") {
            downloaded.target.contains("linux") && lower_name.ends_with(".appimage")
        } else {
            false
        };
        if !supported_artifact {
            return Err(AppError::InvalidArgs(
                "in-place update installation is not supported for this package type; open the updates folder to install manually"
                    .to_owned(),
            ));
        }

        let updates_dir = self.updates_dir.clone().ok_or_else(|| {
            AppError::InvalidArgs("updates directory is unavailable in this mode".to_owned())
        })?;
        let version_dir = updates_dir.join(&downloaded.version);
        let expected_file = version_dir.join(&downloaded.filename);
        let reported_file = PathBuf::from(&downloaded.downloaded_path);
        let expected_size = downloaded.size_bytes;
        let expected_sha256 = downloaded.sha256.to_ascii_lowercase();

        let canon_artifact = tokio::task::spawn_blocking(move || -> Result<PathBuf, AppError> {
            let updates_meta = std::fs::symlink_metadata(&updates_dir)
                .map_err(|e| AppError::InvalidArgs(format!("updates folder unavailable: {e}")))?;
            if !is_real_dir(&updates_meta) {
                return Err(AppError::InvalidArgs(
                    "updates folder must be a real directory".to_owned(),
                ));
            }
            let version_meta = std::fs::symlink_metadata(&version_dir).map_err(|e| {
                AppError::InvalidArgs(format!("update version folder unavailable: {e}"))
            })?;
            if !is_real_dir(&version_meta) {
                return Err(AppError::InvalidArgs(
                    "update version folder must be a real directory".to_owned(),
                ));
            }
            let file_meta = std::fs::symlink_metadata(&expected_file).map_err(|e| {
                AppError::InvalidArgs(format!("staged update file unavailable: {e}"))
            })?;
            if !is_real_regular_file(&file_meta) {
                return Err(AppError::InvalidArgs(
                    "staged update file must be a regular non-symlink file".to_owned(),
                ));
            }
            let canon_updates = std::fs::canonicalize(&updates_dir)?;
            let canon_expected = std::fs::canonicalize(&expected_file)?;
            let canon_reported = std::fs::canonicalize(&reported_file)?;
            if canon_expected != canon_reported
                || canon_expected == canon_updates
                || !canon_expected.starts_with(&canon_updates)
            {
                return Err(AppError::InvalidArgs(
                    "staged update path escaped the confined updates directory".to_owned(),
                ));
            }

            let mut file = open_regular_torrent_readonly(&canon_expected)?;
            let opened_meta = file.metadata()?;
            if !is_real_regular_file(&opened_meta) {
                return Err(AppError::InvalidArgs(
                    "opened update target is not a regular file".to_owned(),
                ));
            }
            let mut hasher = Sha256::new();
            let mut buf = [0_u8; 64 * 1024];
            let mut total_size = 0_u64;
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                let Some(slice) = buf.get(..n) else {
                    break;
                };
                hasher.update(slice);
                total_size = total_size.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            }
            if total_size != expected_size {
                return Err(AppError::InvalidArgs(format!(
                    "staged update size mismatch: expected {expected_size} bytes, got {total_size}"
                )));
            }
            let actual_sha256 = hex_encode(&hasher.finalize());
            if actual_sha256 != expected_sha256 {
                return Err(AppError::InvalidArgs(
                    "staged update SHA-256 verification failed".to_owned(),
                ));
            }
            Ok(canon_expected)
        })
        .await
        .map_err(|e| {
            AppError::InvalidArgs(format!("update verification task join error: {e}"))
        })??;

        Ok(PreparedInPlaceUpdate {
            version: downloaded.version.clone(),
            tag: downloaded.tag.clone(),
            filename: downloaded.filename.clone(),
            sha256: downloaded.sha256.to_ascii_lowercase(),
            size_bytes: downloaded.size_bytes,
            artifact_path: canon_artifact,
        })
    }

    /// Parses and dispatches a `.torrent` file path or `magnet:` URI to the active bridge target.
    pub async fn intake_deep_link(
        &self,
        arg: &str,
        save_path: Option<String>,
        paused: bool,
    ) -> Result<AddTorrentResponse, AppError> {
        let payload = DeepLinkIntake::read_raw_arg(arg, self.deep_link_max_torrent_bytes)?;
        let client = self
            .client
            .read()
            .map_err(|_| AppError::InvalidArgs("bridge client lock poisoned".to_owned()))?
            .clone();
        let effective_save = save_path.or_else(|| {
            self.approved_save_roots
                .read()
                .ok()
                .and_then(|roots| roots.first().cloned())
        });
        DeepLinkIntake::dispatch_to_client(&client, &payload, effective_save, paused).await
    }

    /// Executes a [`TrayMenuAction`] (`ShowHide`, `PauseAll`, `ResumeAll`, `ToggleAltSpeed`, `Quit`).
    pub async fn handle_tray_action(
        &self,
        action: TrayMenuAction,
    ) -> Result<TrayActionOutcome, AppError> {
        match action {
            TrayMenuAction::ShowHide => {
                let mut current = self.window_visible.load(Ordering::Acquire);
                loop {
                    let next = !current;
                    match self.window_visible.compare_exchange(
                        current,
                        next,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => {
                            return Ok(TrayActionOutcome {
                                action,
                                window_visible: next,
                                affected_torrents: 0,
                                alt_speed_active: None,
                                shutdown_elapsed_ms: None,
                                within_3s_budget: None,
                                shutdown_report: None,
                            });
                        }
                        Err(actual) => current = actual,
                    }
                }
            }
            TrayMenuAction::PauseAll => {
                let count = self.bulk_pause_or_resume(true).await?;
                Ok(TrayActionOutcome {
                    action,
                    window_visible: self.is_window_visible(),
                    affected_torrents: count,
                    alt_speed_active: None,
                    shutdown_elapsed_ms: None,
                    within_3s_budget: None,
                    shutdown_report: None,
                })
            }
            TrayMenuAction::ResumeAll => {
                let count = self.bulk_pause_or_resume(false).await?;
                Ok(TrayActionOutcome {
                    action,
                    window_visible: self.is_window_visible(),
                    affected_torrents: count,
                    alt_speed_active: None,
                    shutdown_elapsed_ms: None,
                    within_3s_budget: None,
                    shutdown_report: None,
                })
            }
            TrayMenuAction::ToggleAltSpeed => {
                let resp = self
                    .request(&DesktopBridgeRequest {
                        method: DesktopBridgeMethod::Put,
                        path: "/api/v1/automation/schedule".to_owned(),
                        query: BTreeMap::new(),
                        // No `week_minute`: the daemon toggles relative to its own schedule
                        // clock instead of a hard-coded Sunday 00:00.
                        body: Some(serde_json::json!({
                            "toggle_manual_override": true
                        })),
                    })
                    .await?;
                if resp.status >= 400 || resp.error.is_some() {
                    let msg = resp
                        .error
                        .map(|e| e.error)
                        .unwrap_or_else(|| format!("HTTP {}", resp.status));
                    return Err(AppError::Control(ControlError::BadRequest(msg)));
                }
                let sched: AltSpeedScheduler = serde_json::from_value(resp.data).map_err(|e| {
                    AppError::Control(ControlError::Internal(format!(
                        "failed to decode schedule response: {e}"
                    )))
                })?;
                Ok(TrayActionOutcome {
                    action,
                    window_visible: self.is_window_visible(),
                    affected_torrents: 0,
                    // A toggle always leaves an explicit manual override, which decides the
                    // effective state whatever the week-minute argument is.
                    alt_speed_active: Some(sched.is_alt_effective(0)),
                    shutdown_elapsed_ms: None,
                    within_3s_budget: None,
                    shutdown_report: None,
                })
            }
            TrayMenuAction::SpeedUnlimited | TrayMenuAction::SpeedBalanced => {
                let (dl_kib, ul_kib) = if matches!(action, TrayMenuAction::SpeedUnlimited) {
                    (0_u64, 0_u64)
                } else {
                    (5120_u64, 1024_u64)
                };
                let resp = self
                    .request(&DesktopBridgeRequest {
                        method: DesktopBridgeMethod::Put,
                        path: "/api/v1/automation/schedule".to_owned(),
                        query: BTreeMap::new(),
                        body: Some(serde_json::json!({
                            "manual_override": false,
                            "normal_limits": {
                                "download_kib_s": dl_kib,
                                "upload_kib_s": ul_kib
                            }
                        })),
                    })
                    .await?;
                if resp.status >= 400 || resp.error.is_some() {
                    let msg = resp
                        .error
                        .map(|e| e.error)
                        .unwrap_or_else(|| format!("HTTP {}", resp.status));
                    return Err(AppError::Control(ControlError::BadRequest(msg)));
                }
                Ok(TrayActionOutcome {
                    action,
                    window_visible: self.is_window_visible(),
                    affected_torrents: 0,
                    alt_speed_active: Some(false),
                    shutdown_elapsed_ms: None,
                    within_3s_budget: None,
                    shutdown_report: None,
                })
            }
            TrayMenuAction::Quit => {
                let report = self.shutdown().await;
                let (elapsed_ms, within_3s) = match report {
                    Some(r) => (Some(r.elapsed_ms), Some(r.within_3s_budget)),
                    None => (Some(0), Some(true)),
                };
                Ok(TrayActionOutcome {
                    action,
                    window_visible: false,
                    affected_torrents: 0,
                    alt_speed_active: None,
                    shutdown_elapsed_ms: elapsed_ms,
                    within_3s_budget: within_3s,
                    shutdown_report: report,
                })
            }
        }
    }

    async fn bulk_pause_or_resume(&self, pause: bool) -> Result<usize, AppError> {
        let mut offset = 0usize;
        let mut target_ids = Vec::new();
        loop {
            let mut query = BTreeMap::new();
            query.insert("limit".to_owned(), serde_json::json!(500));
            query.insert("offset".to_owned(), serde_json::json!(offset));
            let resp = self
                .request(&DesktopBridgeRequest {
                    method: DesktopBridgeMethod::Get,
                    path: "/api/v1/torrents".to_owned(),
                    query,
                    body: None,
                })
                .await?;
            if resp.status >= 400 {
                let msg = resp
                    .error
                    .map(|e| e.error)
                    .unwrap_or_else(|| format!("HTTP {}", resp.status));
                return Err(AppError::Control(ControlError::BadRequest(msg)));
            }
            let page: PaginatedTorrentsResponse =
                serde_json::from_value(resp.data).map_err(|e| {
                    AppError::Control(ControlError::Internal(format!(
                        "failed to decode paginated torrent list: {e}"
                    )))
                })?;

            for item in &page.items {
                if (pause && !item.paused) || (!pause && item.paused) {
                    target_ids.push(item.id);
                }
            }
            offset = offset.saturating_add(page.items.len());
            if page.items.is_empty() || offset >= page.total_matching {
                break;
            }
        }

        let verb = if pause { "pause" } else { "resume" };
        let mut affected = 0usize;
        for id in target_ids {
            let resp = self
                .request(&DesktopBridgeRequest {
                    method: DesktopBridgeMethod::Post,
                    path: format!("/api/v1/torrents/{id}/{verb}"),
                    query: BTreeMap::new(),
                    body: Some(serde_json::json!({})),
                })
                .await?;
            if resp.status < 400 {
                affected = affected.saturating_add(1);
            }
        }
        Ok(affected)
    }

    /// Runs an honest live compartment & readiness audit returning a [`LeakSelfTestReport`]
    /// compatible with the frontend `BtDesktopBridge.runLeakSelfTest` contract.
    ///
    /// Strictly ignores any client-supplied posture JSON so compromised/stale UI state can never
    /// spoof a passing compartment verdict; reports `FAIL` if the daemon is running `Clearnet` or
    /// unready, and `WARN` for live drop / external DNS capture unless externally verified.
    pub async fn run_leak_self_test(
        &self,
        _client_supplied_settings: &serde_json::Value,
    ) -> Result<LeakSelfTestReport, AppError> {
        let status_resp = self
            .request(&DesktopBridgeRequest {
                method: DesktopBridgeMethod::Get,
                path: "/api/v1/status".to_owned(),
                query: BTreeMap::new(),
                body: None,
            })
            .await;

        let (
            status_ok,
            status_client_ip,
            live_detail,
            live_policy,
            live_ready,
            restart_required,
            sandbox_tiers,
            external_ip_warning,
            status_err,
        ) = match status_resp {
            Ok(resp) if resp.status < 400 => {
                let ip = resp
                    .data
                    .get("client_ip")
                    .and_then(|v| v.as_str())
                    .unwrap_or("ipc")
                    .to_owned();
                let lan_auth = resp
                    .data
                    .get("lan_https_authority")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned);
                let policy = resp
                    .data
                    .get("compartment_policy")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_owned();
                let ready = resp
                    .data
                    .get("compartment_ready")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let restart = resp
                    .data
                    .get("restart_required")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let tiers = resp
                    .data
                    .get("sandbox_tiers")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<SandboxDiagnosticsView>(v).ok());
                let ext_warn = resp
                    .data
                    .get("privacy_health")
                    .and_then(|h| h.get("external_ip_warning"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                (
                    true, ip, lan_auth, policy, ready, restart, tiers, ext_warn, None,
                )
            }
            Ok(resp) => (
                false,
                "unknown".to_owned(),
                None,
                "unknown".to_owned(),
                false,
                false,
                None,
                None,
                Some(format!("daemon status probe returned HTTP {}", resp.status)),
            ),
            Err(err) => (
                false,
                "unknown".to_owned(),
                None,
                "unknown".to_owned(),
                false,
                false,
                None,
                None,
                Some(err.to_string()),
            ),
        };

        // Best-effort query of OS interfaces + saved network settings (ignoring scope errors).
        let os_iface_count = OsInterfaceProvider::new().ok().map(|p| p.snapshot().len());
        let saved_net = self
            .request(&DesktopBridgeRequest {
                method: DesktopBridgeMethod::Get,
                path: "/api/v1/admin/network".to_owned(),
                query: BTreeMap::new(),
                body: None,
            })
            .await
            .ok()
            .filter(|r| r.status < 400)
            .map(|r| r.data);

        let mut steps = Vec::new();
        if !status_ok || live_policy == "unknown" {
            steps.push(LeakCheckStep {
                id: "egress-compartment".to_owned(),
                title: "Live Egress Compartment Binding".to_owned(),
                status: LeakCheckStatus::Fail,
                detail: status_err
                    .unwrap_or_else(|| "Unable to read live daemon compartment status.".to_owned()),
                remediation: Some(
                    "Verify the daemon is running and reachable over IPC/TLS.".to_owned(),
                ),
            });
        } else if live_policy == "unconfigured" {
            steps.push(LeakCheckStep {
                id: "egress-compartment".to_owned(),
                title: "Live Egress Compartment Binding".to_owned(),
                status: LeakCheckStatus::Fail,
                detail: "No network route is configured yet; Diskrete is in fail-closed standby with downloads blocked."
                    .to_owned(),
                remediation: Some(
                    "Finish Privacy & Network Setup to select a VPN adapter, SOCKS5 proxy, or Direct connection."
                        .to_owned(),
                ),
            });
        } else if live_policy == "clearnet" {
            steps.push(LeakCheckStep {
                id: "egress-compartment".to_owned(),
                title: "Live Egress Compartment Binding".to_owned(),
                status: LeakCheckStatus::Fail,
                detail: format!(
                    "Live daemon policy is Clearnet (client IP {status_client_ip}); traffic bypasses VPN/SOCKS5/I2P confinement."
                ),
                remediation: Some(
                    "Restart daemon/desktop configured with VpnInterface, SOCKS5 Proxy, or I2P SAM."
                        .to_owned(),
                ),
            });
        } else if !live_ready {
            steps.push(LeakCheckStep {
                id: "egress-compartment".to_owned(),
                title: "Live Egress Compartment Binding".to_owned(),
                status: LeakCheckStatus::Fail,
                detail: format!(
                    "Live compartment '{live_policy}' is NOT ready; fail-closed kill-switch is blocking traffic."
                ),
                remediation: Some(
                    "Bring up the bound VPN adapter or SOCKS5/I2P bridge and verify connectivity."
                        .to_owned(),
                ),
            });
        } else {
            let os_note = os_iface_count
                .map(|c| format!("; OS interfaces visible={c}"))
                .unwrap_or_default();
            steps.push(LeakCheckStep {
                id: "egress-compartment".to_owned(),
                title: "Live Egress Compartment Binding".to_owned(),
                status: LeakCheckStatus::Pass,
                detail: format!(
                    "Live daemon compartment '{live_policy}' is active and ready (client={status_client_ip}{os_note})."
                ),
                remediation: None,
            });
        }

        if !status_ok || live_policy == "clearnet" || live_policy == "unconfigured" || !live_ready {
            steps.push(LeakCheckStep {
                id: "dns-leak".to_owned(),
                title: "Compartment DNS Isolation".to_owned(),
                status: LeakCheckStatus::Fail,
                detail: if live_policy == "clearnet" {
                    "Clearnet policy uses direct interface/OS path without VPN/proxy tunnel."
                        .to_owned()
                } else if live_policy == "unconfigured" {
                    "No network route is configured yet; finish setup before downloading."
                        .to_owned()
                } else {
                    "DNS encapsulation cannot be confirmed while live compartment is down or unreachable."
                        .to_owned()
                },
                remediation: Some(
                    "Configure and start daemon in VpnInterface or SOCKS5 Proxy compartment."
                        .to_owned(),
                ),
            });
        } else {
            steps.push(LeakCheckStep {
                id: "dns-leak".to_owned(),
                title: "Compartment DNS Isolation".to_owned(),
                status: LeakCheckStatus::Warn,
                detail: format!(
                    "Live compartment '{live_policy}' enforces compartment-bound DNS (zero ambient OS getaddrinfo), but an external DNS capture was not run."
                ),
                remediation: Some(
                    "Review your DNS policy in Privacy & Network (Bound DoH/DoT or Proxy Remote DNS) and optionally run an external DNS leak test once downloading."
                        .to_owned(),
                ),
            });
        }

        if !status_ok || live_policy == "clearnet" || live_policy == "unconfigured" || !live_ready {
            steps.push(LeakCheckStep {
                id: "simulated-drop".to_owned(),
                title: "Live Tunnel-Drop Verification".to_owned(),
                status: LeakCheckStatus::Fail,
                detail: "Live compartment is Clearnet, unready, or unreachable; cannot confirm fail-closed drop behavior."
                    .to_owned(),
                remediation: Some(
                    "Configure and start Diskrete in a VPN Adapter or SOCKS5 Proxy compartment."
                        .to_owned(),
                ),
            });
        } else {
            let remediation = {
                #[cfg(target_os = "linux")]
                {
                    "Start a legal test download, briefly disconnect your VPN and confirm Diskrete pauses all traffic until it reconnects, or run `./tests/netns/run_netns_leak_test.sh` in an isolated `ip netns` namespace."
                        .to_owned()
                }
                #[cfg(windows)]
                {
                    "Start a legal test download, briefly disconnect your VPN and confirm Diskrete pauses all traffic until it reconnects, or run an elevated `tests/windows_live_drop/run_live_drop.ps1` check."
                        .to_owned()
                }
                #[cfg(not(any(target_os = "linux", windows)))]
                {
                    "Start a legal test download, briefly disconnect your VPN, and confirm Diskrete pauses all traffic until the VPN reconnects."
                        .to_owned()
                }
            };
            steps.push(LeakCheckStep {
                id: "simulated-drop".to_owned(),
                title: "Live Tunnel-Drop Verification".to_owned(),
                status: LeakCheckStatus::Warn,
                detail: "Kill-switch is armed, but a live VPN disconnect has not been tested automatically.".to_owned(),
                remediation: Some(remediation),
            });
        }

        let lan_detail = live_detail
            .as_deref()
            .map(|a| format!(" LAN={a}"))
            .unwrap_or_default();
        let saved_mode = saved_net
            .as_ref()
            .and_then(|d| d.get("network"))
            .and_then(|n| n.get("compartmentMode"))
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        if restart_required {
            steps.push(LeakCheckStep {
                id: "config-sync".to_owned(),
                title: "Saved vs. Live Compartment Sync".to_owned(),
                status: LeakCheckStatus::Warn,
                detail: format!(
                    "Saved compartment changes ({}) are NOT applied until daemon restart; live policy remains '{live_policy}'.{lan_detail}",
                    saved_mode.as_deref().unwrap_or("pending")
                ),
                remediation: Some(
                    "Restart daemon/desktop so saved network compartment changes become active."
                        .to_owned(),
                ),
            });
        } else {
            steps.push(LeakCheckStep {
                id: "config-sync".to_owned(),
                title: "Saved vs. Live Compartment Sync".to_owned(),
                status: LeakCheckStatus::Pass,
                detail: format!(
                    "Live daemon compartment matches active configuration (policy='{live_policy}'; ready={live_ready}).{lan_detail}"
                ),
                remediation: None,
            });
        }

        if let Some(warning) = external_ip_warning {
            steps.push(LeakCheckStep {
                id: "passive-exit-ip".to_owned(),
                title: "Passive Exit-IP Consistency".to_owned(),
                status: LeakCheckStatus::Warn,
                detail: warning,
                remediation: Some(
                    "Check your VPN connection and interface binding in Privacy & Network settings."
                        .to_owned(),
                ),
            });
        }

        if let Some(ref tiers) = sandbox_tiers {
            let engine_tier = tiers.engine.as_ref().map(|r| r.tier.as_str());
            let parser_tier = tiers.parser_worker.as_ref().map(|r| r.tier.as_str());
            let full_isolation = matches!(engine_tier, Some("enforced" | "full"))
                && matches!(parser_tier, Some("enforced" | "full"));
            let tier_label = |opt: Option<&bt_api::RoleSandboxStatus>| -> &'static str {
                match opt.map(|r| r.tier.as_str()) {
                    Some("enforced" | "full") => "enforced OS sandbox",
                    Some("best_effort" | "partial") => "best-effort OS sandbox",
                    Some("fallback") => "fallback restrictions only",
                    Some("degraded" | "none") => "degraded / unconfined",
                    _ => "not reported",
                }
            };
            let wfp_note = tiers
                .wfp_helper
                .as_ref()
                .map(|w| format!("; Windows WFP helper: {}", w.tier))
                .unwrap_or_default();
            steps.push(LeakCheckStep {
                id: "process-confinement".to_owned(),
                title: "Process & File Confinement".to_owned(),
                status: if full_isolation {
                    LeakCheckStatus::Pass
                } else {
                    LeakCheckStatus::Warn
                },
                detail: format!(
                    "Torrent engine: {}; metadata parser: {}; launcher: {}{wfp_note}.",
                    tier_label(tiers.engine.as_ref()),
                    tier_label(tiers.parser_worker.as_ref()),
                    tier_label(tiers.exec_launcher.as_ref()),
                ),
                remediation: if full_isolation {
                    None
                } else {
                    Some(
                        "Your OS environment limits one or more sandbox layers; Diskrete still runs the parser and external launcher in separate worker processes."
                            .to_owned(),
                    )
                },
            });
        }

        let overall = if steps.iter().any(|s| s.status == LeakCheckStatus::Fail) {
            LeakCheckStatus::Fail
        } else if steps.iter().any(|s| s.status == LeakCheckStatus::Warn) {
            LeakCheckStatus::Warn
        } else {
            LeakCheckStatus::Pass
        };
        let egress_summary = format!("Live:{live_policy}(ready={live_ready})");

        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        Ok(LeakSelfTestReport {
            timestamp_iso: format!("unix:{secs}"),
            overall,
            leaked_clearnet_bytes: None,
            egress_summary,
            sandbox_tiers,
            steps,
        })
    }

    /// Gracefully shuts down the embedded daemon or supervised child process (within the
    /// `<= 3s` budget) if running.
    pub async fn shutdown(&self) -> Option<ShutdownReport> {
        self.window_visible.store(false, Ordering::Release);
        let daemon = {
            let mut guard = self.daemon.lock().await;
            guard.take()
        };
        if let Some(d) = daemon {
            return Some(d.shutdown().await);
        }
        let supervised = {
            let mut guard = self.supervised.lock().await;
            guard.take()
        };
        if let Some(sup) = supervised {
            Some(sup.shutdown().await)
        } else {
            None
        }
    }
}

/// Returns the CSP-safe JavaScript preload shim connecting `window.__BT_DESKTOP_BRIDGE__` to Tauri v2
/// invoke & event channels without `eval`, `new Function`, inline handlers, or external origins.
#[must_use]
pub const fn preload_bridge_script() -> &'static str {
    #[cfg(windows)]
    const STREAM_SCRIPT: &str = r#"'use strict';
(function () {
  if (typeof window === 'undefined') return;
  if (window.__BT_DESKTOP_BRIDGE__) return;

  function invokeTauri(cmd, args) {
    var internals = window.__TAURI_INTERNALS__ && window.__TAURI_INTERNALS__.invoke;
    if (typeof internals === 'function') {
      return internals(cmd, args);
    }
    return Promise.reject(new Error('Tauri IPC runtime unavailable'));
  }

  var nextSubId = 1;
  var listeners = Object.create(null);
  var eventWiringPromise = null;

  function ensureEventWiring() {
    if (eventWiringPromise) return eventWiringPromise;
    var internals = window.__TAURI_INTERNALS__;
    if (
      !internals ||
      typeof internals.invoke !== 'function' ||
      typeof internals.transformCallback !== 'function'
    ) {
      return Promise.resolve();
    }
    var handlerId = internals.transformCallback(function (event) {
      var payload = event && event.payload;
      if (!payload || payload.subscriptionId === undefined || payload.subscriptionId === null) {
        return;
      }
      var entry = listeners[String(payload.subscriptionId)];
      if (!entry) return;
      if (payload.kind === 'packet' && entry.onPacket) {
        entry.onPacket(payload.packet);
      } else if (payload.kind === 'state' && entry.onStateChange) {
        entry.onStateChange(payload.state);
      }
    });
    eventWiringPromise = internals
      .invoke('plugin:event|listen', {
        event: 'bt://delta-sync',
        target: { kind: 'Any' },
        handler: handlerId,
      })
      .catch(function () {
        eventWiringPromise = null;
      });
    return eventWiringPromise;
  }

  window.__BT_DESKTOP_BRIDGE__ = {
    getEnvironment: function () {
      return invokeTauri('desktop_get_environment', {});
    },
    request: function (req) {
      return invokeTauri('desktop_bridge_request', { req: req });
    },
    subscribeDeltaSync: function (sinceRid, onPacket, onStateChange) {
      var id = String(nextSubId);
      nextSubId += 1;
      listeners[id] = { onPacket: onPacket, onStateChange: onStateChange };
      if (typeof onStateChange === 'function') {
        onStateChange('connecting');
      }
      ensureEventWiring()
        .then(function () {
          if (!listeners[id]) return;
          return invokeTauri('desktop_subscribe_delta_sync', {
            subscriptionId: id,
            sinceRid: sinceRid,
          });
        })
        .catch(function () {
          if (listeners[id] && typeof onStateChange === 'function') {
            onStateChange('disconnected');
          }
        });
      return function () {
        delete listeners[id];
        invokeTauri('desktop_unsubscribe_delta_sync', { subscriptionId: id }).catch(function () {});
      };
    },
    resolveStreamUrl: function (torrentId, fileIndex, _rawStreamUrl) {
      return 'http://diskrete-stream.localhost/api/v1/torrents/' + String(torrentId) + '/stream/' + String(fileIndex);
    },
    pickDirectory: function () {
      return invokeTauri('desktop_pick_directory', {});
    },
    removeApprovedSaveRoot: function (path) {
      return invokeTauri('desktop_remove_approved_save_root', { path: path });
    },
    revealPath: function (path) {
      return invokeTauri('desktop_reveal_path', { path: path });
    },
    runLeakSelfTest: function (settings) {
      return invokeTauri('desktop_run_leak_self_test', { settings: settings });
    },
    setCloseToTray: function (enabled) {
      return invokeTauri('desktop_set_close_to_tray', { enabled: Boolean(enabled) });
    },
    pickImportSource: function (sourceKind) {
      return invokeTauri('desktop_pick_import_source', { sourceKind: sourceKind || 'auto' });
    },
    previewMigration: function (sourceDir, options) {
      return invokeTauri('desktop_preview_migration', { sourceDir: sourceDir, options: options });
    },
    executeMigration: function (sourceDir, options, authorizeRoots) {
      return invokeTauri('desktop_execute_migration', {
        sourceDir: sourceDir,
        options: options,
        authorizeRoots: authorizeRoots !== false
      });
    },
    installVerifiedUpdate: function () {
      return invokeTauri('desktop_install_verified_update', {});
    }
  };
})();
"#;

    #[cfg(not(windows))]
    const STREAM_SCRIPT: &str = r#"'use strict';
(function () {
  if (typeof window === 'undefined') return;
  if (window.__BT_DESKTOP_BRIDGE__) return;

  function invokeTauri(cmd, args) {
    var internals = window.__TAURI_INTERNALS__ && window.__TAURI_INTERNALS__.invoke;
    if (typeof internals === 'function') {
      return internals(cmd, args);
    }
    return Promise.reject(new Error('Tauri IPC runtime unavailable'));
  }

  var nextSubId = 1;
  var listeners = Object.create(null);
  var eventWiringPromise = null;

  function ensureEventWiring() {
    if (eventWiringPromise) return eventWiringPromise;
    var internals = window.__TAURI_INTERNALS__;
    if (
      !internals ||
      typeof internals.invoke !== 'function' ||
      typeof internals.transformCallback !== 'function'
    ) {
      return Promise.resolve();
    }
    var handlerId = internals.transformCallback(function (event) {
      var payload = event && event.payload;
      if (!payload || payload.subscriptionId === undefined || payload.subscriptionId === null) {
        return;
      }
      var entry = listeners[String(payload.subscriptionId)];
      if (!entry) return;
      if (payload.kind === 'packet' && entry.onPacket) {
        entry.onPacket(payload.packet);
      } else if (payload.kind === 'state' && entry.onStateChange) {
        entry.onStateChange(payload.state);
      }
    });
    eventWiringPromise = internals
      .invoke('plugin:event|listen', {
        event: 'bt://delta-sync',
        target: { kind: 'Any' },
        handler: handlerId,
      })
      .catch(function () {
        eventWiringPromise = null;
      });
    return eventWiringPromise;
  }

  window.__BT_DESKTOP_BRIDGE__ = {
    getEnvironment: function () {
      return invokeTauri('desktop_get_environment', {});
    },
    request: function (req) {
      return invokeTauri('desktop_bridge_request', { req: req });
    },
    subscribeDeltaSync: function (sinceRid, onPacket, onStateChange) {
      var id = String(nextSubId);
      nextSubId += 1;
      listeners[id] = { onPacket: onPacket, onStateChange: onStateChange };
      if (typeof onStateChange === 'function') {
        onStateChange('connecting');
      }
      ensureEventWiring()
        .then(function () {
          if (!listeners[id]) return;
          return invokeTauri('desktop_subscribe_delta_sync', {
            subscriptionId: id,
            sinceRid: sinceRid,
          });
        })
        .catch(function () {
          if (listeners[id] && typeof onStateChange === 'function') {
            onStateChange('disconnected');
          }
        });
      return function () {
        delete listeners[id];
        invokeTauri('desktop_unsubscribe_delta_sync', { subscriptionId: id }).catch(function () {});
      };
    },
    resolveStreamUrl: function (torrentId, fileIndex, _rawStreamUrl) {
      return 'diskrete-stream://localhost/api/v1/torrents/' + String(torrentId) + '/stream/' + String(fileIndex);
    },
    pickDirectory: function () {
      return invokeTauri('desktop_pick_directory', {});
    },
    removeApprovedSaveRoot: function (path) {
      return invokeTauri('desktop_remove_approved_save_root', { path: path });
    },
    revealPath: function (path) {
      return invokeTauri('desktop_reveal_path', { path: path });
    },
    runLeakSelfTest: function (settings) {
      return invokeTauri('desktop_run_leak_self_test', { settings: settings });
    },
    setCloseToTray: function (enabled) {
      return invokeTauri('desktop_set_close_to_tray', { enabled: Boolean(enabled) });
    },
    pickImportSource: function (sourceKind) {
      return invokeTauri('desktop_pick_import_source', { sourceKind: sourceKind || 'auto' });
    },
    previewMigration: function (sourceDir, options) {
      return invokeTauri('desktop_preview_migration', { sourceDir: sourceDir, options: options });
    },
    executeMigration: function (sourceDir, options, authorizeRoots) {
      return invokeTauri('desktop_execute_migration', {
        sourceDir: sourceDir,
        options: options,
        authorizeRoots: authorizeRoots !== false
      });
    },
    installVerifiedUpdate: function () {
      return invokeTauri('desktop_install_verified_update', {});
    }
  };
})();
"#;

    STREAM_SCRIPT
}

fn parse_canonical_stream_path(raw_path: &str) -> Option<(u64, usize)> {
    if raw_path.is_empty()
        || raw_path.contains(['?', '#', '\0', '\r', '\n', '\\'])
        || !raw_path.starts_with("/api/v1/torrents/")
    {
        return None;
    }
    let rest = raw_path.strip_prefix("/api/v1/torrents/")?;
    let (tid_str, tail) = rest.split_once("/stream/")?;
    if tid_str.is_empty()
        || tail.is_empty()
        || !tid_str.bytes().all(|b| b.is_ascii_digit())
        || !tail.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let tid: u64 = tid_str.parse().ok()?;
    let file_u32: u32 = tail.parse().ok()?;
    let file_idx = usize::try_from(file_u32).ok()?;
    Some((tid, file_idx))
}

fn parse_error_envelope(status: u16, body: &[u8]) -> DesktopBridgeError {
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(body)
        && let (Some(code), Some(error)) = (
            val.get("code").and_then(|v| v.as_str()),
            val.get("error").and_then(|v| v.as_str()),
        )
    {
        let required_scope = val
            .get("required_scope")
            .and_then(|v| serde_json::from_value::<RbacScope>(v.clone()).ok());
        return DesktopBridgeError {
            code: code.to_owned(),
            error: error.to_owned(),
            required_scope,
        };
    }

    DesktopBridgeError {
        code: format!("http_{status}"),
        error: String::from_utf8_lossy(body).trim().to_owned(),
        required_scope: None,
    }
}

fn build_bridge_target(
    path: &str,
    query: &BTreeMap<String, serde_json::Value>,
    base_path: Option<&str>,
) -> Result<String, AppError> {
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.contains("://")
        || path.contains(['\0', '\r', '\n', '\\'])
    {
        return Err(AppError::InvalidArgs(format!(
            "invalid desktop bridge request path '{path}'"
        )));
    }
    let path_only = path.split('?').next().unwrap_or(path);
    if path_only.split('/').any(|seg| seg == "..") {
        return Err(AppError::InvalidArgs(format!(
            "path traversal '..' rejected in bridge request path '{path}'"
        )));
    }

    let prefixed = match base_path {
        Some(base) if !base.is_empty() => {
            if path == base || path.starts_with(&format!("{base}/")) {
                path.to_owned()
            } else {
                format!("{base}{path}")
            }
        }
        _ => path.to_owned(),
    };

    if query.is_empty() {
        return Ok(prefixed);
    }

    let mut pairs = Vec::new();
    for (k, v) in query {
        let encoded_val = match v {
            serde_json::Value::Null => continue,
            serde_json::Value::String(s) => percent_encode(s),
            serde_json::Value::Bool(b) => percent_encode(if *b { "true" } else { "false" }),
            serde_json::Value::Number(n) => percent_encode(&n.to_string()),
            other => percent_encode(&other.to_string()),
        };
        pairs.push(format!("{}={encoded_val}", percent_encode(k)));
    }

    if pairs.is_empty() {
        return Ok(prefixed);
    }

    let sep = if prefixed.contains('?') { '&' } else { '?' };
    Ok(format!("{prefixed}{sep}{}", pairs.join("&")))
}

fn percent_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(char::from(b));
        } else {
            out.push('%');
            let hi = usize::from(b >> 4);
            let lo = usize::from(b & 0x0f);
            if let (Some(&c1), Some(&c2)) = (HEX.get(hi), HEX.get(lo)) {
                out.push(char::from(c1));
                out.push(char::from(c2));
            }
        }
    }
    out
}

fn parse_remote_authority(authority: &str) -> Result<(TargetEndpoint, String), AppError> {
    let trimmed = authority.trim();
    if trimmed.is_empty()
        || trimmed.contains(['/', '?', '#', '@', '\\', '\0', '\r', '\n'])
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(AppError::InvalidArgs(format!(
            "invalid remote TLS authority '{authority}'"
        )));
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        if sock.port() == 0 {
            return Err(AppError::InvalidArgs(
                "remote TLS authority port must be non-zero".to_owned(),
            ));
        }
        return Ok((TargetEndpoint::SocketAddr(sock), sock.ip().to_string()));
    }

    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let (inner_host, after) = rest.split_once(']').ok_or_else(|| {
            AppError::InvalidArgs(format!("unclosed bracket in authority '{authority}'"))
        })?;
        let port_str = after.strip_prefix(':').ok_or_else(|| {
            AppError::InvalidArgs(format!("authority '{authority}' missing :port"))
        })?;
        (inner_host, port_str)
    } else {
        trimmed.rsplit_once(':').ok_or_else(|| {
            AppError::InvalidArgs(format!("authority '{authority}' missing :port"))
        })?
    };

    if host.is_empty() {
        return Err(AppError::InvalidArgs(format!(
            "empty host in authority '{authority}'"
        )));
    }
    let port: u16 =
        port_str.parse().ok().filter(|&p| p > 0).ok_or_else(|| {
            AppError::InvalidArgs(format!("invalid port in authority '{authority}'"))
        })?;

    Ok((
        TargetEndpoint::HostPort {
            host: host.to_owned(),
            port,
        },
        host.to_owned(),
    ))
}

fn parse_spki_pin(hex_pin: &str) -> Result<[u8; 32], AppError> {
    let cleaned = hex_pin.trim();
    let decoded = hex_decode(cleaned)
        .filter(|b| b.len() == 32)
        .ok_or_else(|| {
            AppError::InvalidArgs("expected 64-character hex SPKI SHA-256 fingerprint".to_owned())
        })?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

fn parse_remote_base_url(
    base_url: Option<&str>,
    authority: &str,
) -> Result<(String, Option<String>), AppError> {
    let default_origin = format!("https://{authority}");
    let Some(raw) = base_url.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((default_origin, None));
    };
    let rest = raw.strip_prefix("https://").ok_or_else(|| {
        AppError::InvalidArgs(format!(
            "remote thin-client base_url must use https:// (got '{raw}')"
        ))
    })?;
    if rest.contains(['?', '#', '\0', '\r', '\n']) {
        return Err(AppError::InvalidArgs(format!(
            "remote base_url '{raw}' cannot contain query/fragment"
        )));
    }
    let (url_auth, path_raw) = match rest.find('/') {
        Some(idx) => {
            let auth = rest.get(..idx).unwrap_or("");
            let p = rest.get(idx..).unwrap_or("");
            (auth, p)
        }
        None => (rest, ""),
    };
    if url_auth.is_empty() {
        return Err(AppError::InvalidArgs(format!(
            "remote base_url '{raw}' missing host authority"
        )));
    }
    let trimmed_path = path_raw.trim_end_matches('/');
    let base_path = (!trimmed_path.is_empty()).then(|| trimmed_path.to_owned());
    Ok((format!("https://{url_auth}"), base_path))
}

fn is_real_dir(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    let not_reparse = (std::os::windows::fs::MetadataExt::file_attributes(meta) & 0x0400) == 0;
    #[cfg(not(windows))]
    let not_reparse = true;
    meta.is_dir() && !meta.file_type().is_symlink() && not_reparse
}

fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = path.to_str() {
            if let Some(prefix) = s.get(..8)
                && prefix.eq_ignore_ascii_case(r"\\?\UNC\")
                && let Some(unc_tail) = s.get(8..)
            {
                return PathBuf::from(format!(r"\\{unc_tail}"));
            }
            if let Some(stripped) = s.strip_prefix(r"\\?\") {
                return PathBuf::from(stripped);
            }
        }
    }
    path.to_path_buf()
}

/// Returns `true` when `candidate` is a filesystem root, user home directory, Diskrete's own
/// `<data_dir>` (or an ancestor/descendant of it), or a core OS system directory that must
/// never be auto-authorized as a migration `approved_save_root`.
fn is_sensitive_migration_root(candidate: &Path, data_dir: Option<&Path>) -> bool {
    if candidate.parent().is_none() {
        return true;
    }
    let norm = std::fs::canonicalize(candidate).unwrap_or_else(|_| candidate.to_path_buf());
    if norm.parent().is_none() {
        return true;
    }
    if let Some(dd) = data_dir {
        let dd_norm = std::fs::canonicalize(dd).unwrap_or_else(|_| dd.to_path_buf());
        if norm == dd_norm || norm.starts_with(&dd_norm) || dd_norm.starts_with(&norm) {
            return true;
        }
    }
    for env_key in ["HOME", "USERPROFILE"] {
        if let Some(home) = std::env::var_os(env_key).filter(|v| !v.is_empty()) {
            let home_norm =
                std::fs::canonicalize(Path::new(&home)).unwrap_or_else(|_| PathBuf::from(&home));
            if norm == home_norm {
                return true;
            }
        }
    }
    #[cfg(windows)]
    {
        let stripped_norm = strip_windows_verbatim_prefix(&norm);
        let raw = stripped_norm
            .to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_ascii_lowercase();
        if raw.len() <= 3 && raw.ends_with(':') {
            return true;
        }
        for env_key in [
            "SystemRoot",
            "WINDIR",
            "ProgramFiles",
            "ProgramFiles(x86)",
            "ProgramData",
        ] {
            if let Some(val) = std::env::var_os(env_key).filter(|v| !v.is_empty()) {
                let sys_norm =
                    std::fs::canonicalize(Path::new(&val)).unwrap_or_else(|_| PathBuf::from(&val));
                if norm == sys_norm || norm.starts_with(&sys_norm) {
                    return true;
                }
            }
        }
        if raw == r"c:\users" {
            return true;
        }
    }
    #[cfg(unix)]
    {
        const UNIX_FORBIDDEN: &[&str] = &[
            "/", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/var", "/proc", "/sys",
            "/dev", "/boot", "/root", "/System", "/Library",
        ];
        let s = norm.to_string_lossy();
        let trimmed = s.trim_end_matches('/');
        let check = if trimmed.is_empty() { "/" } else { trimmed };
        if UNIX_FORBIDDEN
            .iter()
            .any(|&f| check == f || (f != "/" && check.starts_with(&format!("{f}/"))))
        {
            return true;
        }
    }
    false
}

fn is_real_regular_file(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    let not_reparse = (std::os::windows::fs::MetadataExt::file_attributes(meta) & 0x0400) == 0;
    #[cfg(not(windows))]
    let not_reparse = true;
    meta.is_file() && !meta.file_type().is_symlink() && not_reparse
}

fn is_safe_single_segment(raw: &str) -> bool {
    !raw.is_empty()
        && raw == raw.trim()
        && raw != "."
        && raw != ".."
        && !raw.contains("..")
        && !raw.bytes().any(|b| {
            b <= 0x1f
                || b == 0x7f
                || matches!(
                    b,
                    b'/' | b'\\' | b':' | b'*' | b'?' | b'"' | b'<' | b'>' | b'|'
                )
        })
}

fn validate_local_torrent_path_str(raw: &str) -> Result<(), AppError> {
    if raw.chars().any(char::is_control) {
        return Err(AppError::InvalidArgs(
            "deep-link path contains forbidden control characters".to_owned(),
        ));
    }
    if raw.starts_with("\\\\")
        || raw.starts_with("//")
        || raw.starts_with("/\\")
        || raw.starts_with("\\/")
        || raw.starts_with('\\')
    {
        return Err(AppError::InvalidArgs(format!(
            "UNC/network/device deep-link path rejected: '{raw}'"
        )));
    }
    for component in Path::new(raw).components() {
        if let std::path::Component::Prefix(prefix) = component
            && !matches!(prefix.kind(), std::path::Prefix::Disk(_))
        {
            return Err(AppError::InvalidArgs(format!(
                "non-local path prefix rejected in deep link: '{raw}'"
            )));
        }
    }
    Ok(())
}

fn open_regular_torrent_readonly(path: &Path) -> Result<std::fs::File, AppError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // `O_NOFOLLOW | O_NONBLOCK` from `libc` for the compilation target (never hard-coded
        // per-architecture values, which silently degrade to "no flags" on unlisted targets).
        opts.custom_flags(bt_sys::fs::OPEN_NOFOLLOW_NONBLOCK);
    }
    Ok(opts.open(path)?)
}

fn decode_file_uri(uri: &str) -> Result<PathBuf, AppError> {
    let rest = uri
        .get(7..)
        .ok_or_else(|| AppError::InvalidArgs("malformed file:// URI".to_owned()))?;
    let raw_after_auth = if rest.len() >= 10
        && rest
            .get(..10)
            .is_some_and(|p| p.eq_ignore_ascii_case("localhost/"))
    {
        let after_local = rest.get(10..).unwrap_or("");
        format!("/{after_local}")
    } else if let Some(stripped) = rest.strip_prefix('/') {
        format!("/{stripped}")
    } else {
        return Err(AppError::InvalidArgs(format!(
            "non-local file:// host rejected in '{uri}'"
        )));
    };

    // SECURITY: Decode BEFORE checking control/NUL bytes and UNC/network path prefixes.
    let decoded = percent_decode_utf8(&raw_after_auth)?;
    validate_local_torrent_path_str(&decoded)?;

    #[cfg(windows)]
    let final_path = {
        if let Some(after_slash) = decoded.strip_prefix('/') {
            let bytes = after_slash.as_bytes();
            if bytes.len() >= 3
                && bytes.first().is_some_and(u8::is_ascii_alphabetic)
                && bytes.get(1) == Some(&b':')
                && matches!(bytes.get(2), Some(b'/' | b'\\'))
            {
                after_slash.to_owned()
            } else {
                decoded
            }
        } else {
            decoded
        }
    };
    #[cfg(not(windows))]
    let final_path = decoded;

    validate_local_torrent_path_str(&final_path)?;
    Ok(PathBuf::from(final_path))
}

fn percent_decode_utf8(input: &str) -> Result<String, AppError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0usize;
    while let Some(&b) = bytes.get(idx) {
        if b == b'%' {
            let hi = bytes.get(idx.saturating_add(1)).and_then(|&c| hex_val(c));
            let lo = bytes.get(idx.saturating_add(2)).and_then(|&c| hex_val(c));
            let (Some(h), Some(l)) = (hi, lo) else {
                return Err(AppError::InvalidArgs(format!(
                    "invalid percent-encoding in URI '{input}'"
                )));
            };
            out.push((h << 4) | l);
            idx = idx.saturating_add(3);
        } else {
            out.push(b);
            idx = idx.saturating_add(1);
        }
    }
    String::from_utf8(out)
        .map_err(|_| AppError::InvalidArgs("invalid UTF-8 in file URI".to_owned()))
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

/// Inspects a `tauri.conf.json` document to enforce strict CSP & frontend bundle constraints.
pub fn audit_tauri_config_json(raw_json: &str) -> Result<(), AppError> {
    let doc: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| AppError::InvalidArgs(format!("invalid tauri.conf.json: {e}")))?;

    let csp = doc
        .get("app")
        .and_then(|a| a.get("security"))
        .and_then(|s| s.get("csp"))
        .and_then(|c| c.as_str());
    validate_strict_csp(csp)?;
    if csp != Some(DEFAULT_DESKTOP_CSP) {
        return Err(AppError::InvalidArgs(
            "tauri.conf.json app.security.csp must match DEFAULT_DESKTOP_CSP".to_owned(),
        ));
    }

    let frontend_dist = doc
        .get("build")
        .and_then(|b| b.get("frontendDist"))
        .and_then(|f| f.as_str())
        .ok_or_else(|| {
            AppError::InvalidArgs("tauri.conf.json build.frontendDist must be set".to_owned())
        })?;
    if !frontend_dist.contains("ui/dist") {
        return Err(AppError::InvalidArgs(format!(
            "unexpected frontendDist '{frontend_dist}'"
        )));
    }

    let with_global_tauri = doc
        .get("app")
        .and_then(|a| a.get("withGlobalTauri"))
        .and_then(serde_json::Value::as_bool);
    if with_global_tauri != Some(false) {
        return Err(AppError::InvalidArgs(
            "tauri.conf.json app.withGlobalTauri must be explicitly false".to_owned(),
        ));
    }
    if doc
        .get("plugins")
        .and_then(|p| p.get("deep-link"))
        .is_some()
    {
        return Err(AppError::InvalidArgs(
            "tauri.conf.json must not declare dead plugins.deep-link entry".to_owned(),
        ));
    }

    Ok(())
}

/// Helper verifying that `capabilities` JSON grants zero ambient `shell` or `fs` wildcards.
pub fn audit_tauri_capabilities_json(raw_json: &str) -> Result<(), AppError> {
    let doc: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| AppError::InvalidArgs(format!("invalid capability json: {e}")))?;
    let perms = doc
        .get("permissions")
        .and_then(|p| p.as_array())
        .ok_or_else(|| {
            AppError::InvalidArgs("capability JSON missing permissions array".to_owned())
        })?;

    for perm in perms {
        let s = perm.to_string().to_ascii_lowercase();
        if s.contains("shell:allow-execute")
            || s.contains("shell:allow-open")
            || s.contains("fs:allow-read-dir")
            || s.contains("fs:scope-home")
            || s.contains("\"*\"")
        {
            return Err(AppError::InvalidArgs(format!(
                "forbidden ambient permission in Tauri capability: {s}"
            )));
        }
    }
    Ok(())
}

/// Sanitizes a candidate approved download folder path for trusted-host dialogs.
pub fn sanitize_approved_save_root(raw: &str) -> Result<String, AppError> {
    bt_state::sanitize_resume_save_path(raw)
        .map_err(|e| AppError::InvalidArgs(format!("invalid folder path: {e}")))
}

/// Checks whether a local filesystem path exists without leaking external directory capabilities.
#[must_use]
pub fn normalize_existing_directory(path: &Path) -> Option<String> {
    path.is_dir().then(|| path.display().to_string())
}

#[cfg(test)]
mod sec_tests {
    use super::*;

    #[test]
    fn deep_link_rejects_raw_and_encoded_unc_nul_and_non_regular_files() {
        for bad_unc in [
            r"\\attacker\share\x.torrent",
            "//attacker/share/x.torrent",
            r"/\attacker\share\x.torrent",
            r"\/attacker/share/x.torrent",
            r"\\?\UNC\attacker\share\x.torrent",
            r"\\.\pipe\x.torrent",
            "file://attacker.example/share/x.torrent",
            "file://localhost/%5cattacker%5cshare%5cx.torrent",
            "file://localhost/%5c%5cattacker%5cshare%5cx.torrent",
            "file:///tmp/bad%00.torrent",
            "file:///tmp/bad%0a.torrent",
        ] {
            assert!(
                !DeepLinkIntake::is_safe_deep_link_arg(bad_unc),
                "candidate filter should reject '{bad_unc}'"
            );
            let Err(err) = DeepLinkIntake::parse_arg(bad_unc, 1024 * 1024) else {
                panic!("deep-link intake must reject '{bad_unc}'");
            };
            assert!(
                matches!(err, AppError::InvalidArgs(_)),
                "must fail before I/O with InvalidArgs for '{bad_unc}', got {err:?}"
            );
        }

        // A directory ending in `.torrent` is non-regular and must be rejected via symlink_metadata before open.
        let mut dir = std::env::temp_dir();
        let pid = std::process::id();
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        dir.push(format!("diskrete_deeplink_dir_{pid}_{nonce}.torrent"));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let dir_str = dir.to_string_lossy().into_owned();
        let Err(dir_err) = DeepLinkIntake::parse_arg(&dir_str, 1024 * 1024) else {
            panic!("directory named *.torrent must be rejected");
        };
        assert!(matches!(dir_err, AppError::InvalidArgs(_)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The final-component `O_NOFOLLOW` must come from `libc` for the build target so no
    /// unlisted architecture silently falls back to opening without symlink protection.
    /// The previous hard-coded per-architecture table fell back to "no flags" on unlisted
    /// targets, which let the open follow a symlink swapped in after the metadata check.
    #[cfg(unix)]
    #[test]
    fn torrent_open_never_follows_a_final_symlink() {
        let mut dir = std::env::temp_dir();
        let pid = std::process::id();
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        dir.push(format!("diskrete_nofollow_{pid}_{nonce}"));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let real = dir.join("real.torrent");
        let link = dir.join("link.torrent");
        std::fs::write(&real, b"d4:infod4:name1:xee").unwrap_or_else(|e| panic!("write real: {e}"));
        std::os::unix::fs::symlink(&real, &link).unwrap_or_else(|e| panic!("symlink: {e}"));

        assert!(
            open_regular_torrent_readonly(&real).is_ok(),
            "a regular torrent file must open"
        );
        let Err(AppError::Lock(err)) = open_regular_torrent_readonly(&link) else {
            panic!("opening a symlinked torrent path must fail with an I/O error");
        };
        assert!(
            bt_sys::fs::is_eloop_error(&err),
            "expected ELOOP from O_NOFOLLOW, got {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod delta_sync_resume_tests {
    use super::*;

    fn packet(rid: u64, full_update: bool, chunk: Option<(u32, u32)>) -> DeltaSyncPacket {
        DeltaSyncPacket {
            frame: bt_api::DeltaSyncFrame {
                rid,
                full_update,
                removed: Vec::new(),
            },
            torrents: Vec::new(),
            patches: Vec::new(),
            server_stats: bt_api::ServerStatsView::default(),
            chunk_index: chunk.map(|(index, _)| index),
            chunk_total: chunk.map(|(_, total)| total),
        }
    }

    #[test]
    fn reconnect_backoff_is_deterministic_from_half_a_second_to_thirty_seconds() {
        let schedule: Vec<u64> = (0..9).map(delta_sync_reconnect_delay_ms).collect();
        assert_eq!(
            schedule,
            vec![
                500, 1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 30_000, 30_000
            ]
        );
        assert_eq!(delta_sync_reconnect_delay_ms(u32::MAX), 30_000);
        assert_eq!(
            delta_sync_reconnect_delay_ms(0),
            DELTA_SYNC_RECONNECT_BASE_MS
        );
    }

    #[test]
    fn unchunked_packets_advance_the_resume_rid_immediately() {
        let mut resume = DeltaSyncResumeRid::new(4);
        assert_eq!(resume.resume_rid(), 4);
        resume.observe(&packet(5, false, None));
        assert_eq!(resume.resume_rid(), 5);
        resume.observe(&packet(6, true, Some((0, 1))));
        assert_eq!(resume.resume_rid(), 6);
    }

    #[test]
    fn chunked_full_update_advances_the_resume_rid_only_on_its_final_chunk() {
        let mut resume = DeltaSyncResumeRid::new(0);
        resume.observe(&packet(7, true, Some((0, 3))));
        assert_eq!(
            resume.resume_rid(),
            0,
            "a stream cut after chunk 0 must resync from scratch, not from rid 7"
        );
        resume.observe(&packet(7, false, Some((1, 3))));
        assert_eq!(resume.resume_rid(), 0);
        resume.observe(&packet(7, false, Some((2, 3))));
        assert_eq!(
            resume.resume_rid(),
            7,
            "the complete series is fully applied"
        );
    }

    #[test]
    fn interrupted_chunked_delta_never_resumes_from_its_own_or_the_previous_rid() {
        let mut resume = DeltaSyncResumeRid::new(0);
        resume.observe(&packet(3, true, None));
        assert_eq!(resume.resume_rid(), 3);

        // A large chunked delta starts and the stream dies after its first chunk.
        resume.observe(&packet(9, false, Some((0, 2))));
        assert_eq!(resume.resume_rid(), 0);

        // After reconnecting with since_rid=0 the daemon sends a complete full update.
        resume.observe(&packet(9, true, Some((0, 2))));
        assert_eq!(resume.resume_rid(), 0);
        resume.observe(&packet(9, false, Some((1, 2))));
        assert_eq!(resume.resume_rid(), 9);
    }

    #[test]
    fn abandoned_or_out_of_sequence_series_needs_a_complete_full_update() {
        // Series abandoned in favour of a plain delta: the list is no longer trustworthy.
        let mut resume = DeltaSyncResumeRid::new(2);
        resume.observe(&packet(5, true, Some((0, 3))));
        resume.observe(&packet(6, false, None));
        assert_eq!(resume.resume_rid(), 0);
        resume.observe(&packet(7, false, None));
        assert_eq!(
            resume.resume_rid(),
            0,
            "deltas cannot repair a partial list"
        );
        resume.observe(&packet(8, true, None));
        assert_eq!(resume.resume_rid(), 8, "a complete full update repairs it");

        // A continuation chunk without its predecessors, or one that skips an index.
        let mut resume = DeltaSyncResumeRid::new(2);
        resume.observe(&packet(5, false, Some((1, 3))));
        assert_eq!(resume.resume_rid(), 0);
        let mut resume = DeltaSyncResumeRid::new(2);
        resume.observe(&packet(5, true, Some((0, 3))));
        resume.observe(&packet(5, false, Some((2, 3))));
        assert_eq!(resume.resume_rid(), 0);
        // A non-full chunked delta completing afterwards still does not repair the list.
        resume.observe(&packet(6, false, Some((0, 2))));
        resume.observe(&packet(6, false, Some((1, 2))));
        assert_eq!(resume.resume_rid(), 0);
        resume.observe(&packet(7, true, Some((0, 2))));
        resume.observe(&packet(7, false, Some((1, 2))));
        assert_eq!(resume.resume_rid(), 7);
    }

    #[cfg(windows)]
    #[test]
    fn strip_windows_verbatim_prefix_handles_unc_and_drive_paths() {
        use std::path::{Path, PathBuf};
        assert_eq!(
            super::strip_windows_verbatim_prefix(Path::new(r"\\?\UNC\nas01\media\downloads")),
            PathBuf::from(r"\\nas01\media\downloads")
        );
        assert_eq!(
            super::strip_windows_verbatim_prefix(Path::new(r"\\?\unc\nas01\media")),
            PathBuf::from(r"\\nas01\media")
        );
        assert_eq!(
            super::strip_windows_verbatim_prefix(Path::new(r"\\?\C:\Downloads")),
            PathBuf::from(r"C:\Downloads")
        );
    }
}
