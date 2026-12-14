use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use bt_core::{
    AltSpeedScheduler, BandwidthLimits, CategoryConfig, DiskSpacePolicy, ExternalHookConfig,
    HookEvent, NetworkSettingsSnapshot, RssFeedConfig, RssRule, TrackerDomainPolicy,
    WatchFolderRule, WebhookConfig,
};
use serde::{Deserialize, Serialize};

use crate::RbacScope;
use crate::sync::ServerStatsView;

/// Maximum HTTP request header section (`16 KiB`).
pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
/// Maximum HTTP request payload for authenticated callers (`16 MiB`, sufficient for `.torrent` files).
pub const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Maximum HTTP request payload permitted for unauthenticated or public bootstrap requests (`16 KiB`).
pub const MAX_UNAUTH_BODY_BYTES: usize = 16 * 1024;
/// Idle wait budget between requests on a keep-alive connection (`30 s`).
pub const HTTP_KEEPALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum wall-clock time permitted to receive a complete HTTP request header block (`5 s`).
pub const HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum wall-clock time permitted to receive an HTTP request body after headers (`15 s`).
pub const HTTP_BODY_READ_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum wall-clock time permitted for a single WebSocket or Range stream write/flush (`10 s`).
pub const STREAM_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum time a WebSocket client may stay silent (`60 s`): the server sends a keepalive Ping
/// after half of it and closes only if no Pong or other client frame arrives within the full
/// duration.
pub const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Minimum interval between client-initiated `full_update` WebSocket resync requests (`2 s`).
pub const WS_RESYNC_COOLDOWN_MS: u64 = 2_000;

/// Request payload for `POST /pair`.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PairExchangeRequest {
    pub code: String,
    #[serde(default)]
    pub ttl_ms: Option<u64>,
}

/// Request payload for `POST /api/v1/auth/login`.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct LoginRequest {
    pub password: String,
    #[serde(default)]
    pub ttl_ms: Option<u64>,
}

/// Request payload for `POST /api/v1/auth/pair-qr`.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct CreatePairQrRequest {
    #[serde(default)]
    pub scope: Option<RbacScope>,
}

/// Request payload for `POST /api/v1/auth/tokens`.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MintTokenRequest {
    pub scope: RbacScope,
    #[serde(default)]
    pub ttl_ms: Option<u64>,
    #[serde(default)]
    pub is_cookie_session: bool,
}

/// Request payload for `POST /api/v1/torrents`.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct AddTorrentRequest {
    #[serde(default)]
    pub id: Option<u64>,
    #[serde(default)]
    pub magnet: Option<String>,
    #[serde(default)]
    pub torrent_base64: Option<String>,
    pub save_path: String,
    #[serde(default)]
    pub sequential: Option<bool>,
    #[serde(default)]
    pub paused: Option<bool>,
    #[serde(default, alias = "pauseOnMetadata")]
    pub pause_on_metadata: Option<bool>,
    #[serde(default)]
    pub initial_peers: Vec<SocketAddr>,
}

/// Request payload for `POST /api/v1/torrents/{id}/files/select`.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct SelectFilesRequest {
    #[serde(default, alias = "selectedIndices")]
    pub selected_indices: Vec<usize>,
    #[serde(default)]
    pub resume: Option<bool>,
}

/// Response payload for `POST /api/v1/torrents`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct AddTorrentResponse {
    pub id: u64,
    pub rid: u64,
}

const fn default_true() -> bool {
    true
}

/// Request payload for `POST /api/v1/torrents/import` (fastresume migration).
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct ImportTorrentRequest {
    pub torrent_base64: String,
    pub save_path: String,
    #[serde(default)]
    pub have_bitfield_base64: Option<String>,
    #[serde(default)]
    pub file_priorities: Option<Vec<u8>>,
    #[serde(default)]
    pub file_remaps: BTreeMap<u32, String>,
    #[serde(default)]
    pub tracker_tiers_override: Option<Vec<Vec<String>>>,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub sequential: bool,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub auto_tmm: Option<bool>,
    #[serde(default)]
    pub uploaded_bytes: u64,
    #[serde(default)]
    pub downloaded_bytes: u64,
    #[serde(default = "default_true")]
    pub lazy_verify_before_upload: bool,
}

/// Response payload for `POST /api/v1/torrents/import`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct ImportTorrentResponse {
    pub id: u64,
    pub rid: u64,
    pub already_exists: bool,
    pub lazy_verify_pieces: u32,
}

/// Request payload for `POST /api/v1/torrents/create`.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct CreateTorrentRequest {
    pub source_path: String,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub piece_length: Option<u32>,
    #[serde(default)]
    pub is_private: bool,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub tracker_tiers: Vec<Vec<String>>,
    #[serde(default)]
    pub web_seeds: Vec<String>,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub deterministic: bool,
    #[serde(default = "default_true")]
    pub use_default_excludes: bool,
    #[serde(default)]
    pub exclude_globs: Vec<String>,
    #[serde(default)]
    pub start_seeding: bool,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Response payload for `POST /api/v1/torrents/create`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct CreateTorrentResponse {
    pub torrent_base64: String,
    pub name: String,
    pub format: String,
    pub info_hash_v1: Option<String>,
    pub info_hash_v2: Option<String>,
    pub is_single_file: bool,
    pub is_private: bool,
    pub source: Option<String>,
    pub total_size: u64,
    pub piece_length: u32,
    pub piece_count: u64,
    pub file_count: usize,
    pub excluded_count: usize,
    pub excluded_sample: Vec<String>,
    pub skipped_symlinks: usize,
    pub magnet_uri: Option<String>,
    pub warnings: Vec<String>,
    pub seeded_torrent_id: Option<u64>,
    pub rid: u64,
}

/// Request payload for `POST /api/v1/torrents/{id}/options`.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct TorrentOptionsRequest {
    #[serde(default)]
    pub sequential: Option<bool>,
}

/// Redacted per-tracker status entry returned by `GET /api/v1/torrents/{id}/trackers`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct TrackerEntryView {
    pub url: String,
    pub domain: String,
    pub tier: usize,
    pub status: String,
    pub error_class: String,
    pub fails: u32,
    pub message: String,
    pub is_session_public_tracker: bool,
}

/// Response payload for `GET /api/v1/torrents/{id}/trackers`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct TorrentTrackersResponse {
    pub torrent_id: u64,
    pub primary_domain: Option<String>,
    pub has_unregistered_tracker: bool,
    pub trackers: Vec<TrackerEntryView>,
}

/// Per-tracker-domain rollup returned by `GET /api/v1/trackers/summary`.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
pub struct TrackerDomainSummaryEntry {
    pub domain: String,
    pub torrent_count: usize,
    pub working_count: usize,
    pub unregistered_count: usize,
    pub error_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<TrackerDomainPolicy>,
}

/// Response payload for `GET /api/v1/trackers/summary`.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
pub struct TrackerSummaryResponse {
    pub domains: Vec<TrackerDomainSummaryEntry>,
}

/// Request payload for `PUT /api/v1/trackers/policies`.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
pub struct TrackerPoliciesPutRequest {
    #[serde(default)]
    pub policies: Vec<TrackerDomainPolicy>,
    #[serde(default)]
    pub apply_existing: bool,
}

/// Response payload for `GET` / `PUT /api/v1/trackers/policies`.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
pub struct TrackerPoliciesResponse {
    pub policies: Vec<TrackerDomainPolicy>,
    #[serde(default)]
    pub applied_torrents: usize,
}

/// Request payload for `POST /api/v1/automation/orphans/scan`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct OrphanScanRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_entries: Option<usize>,
}

/// Request payload for `POST /api/v1/automation/orphans/sweep`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct OrphanSweepRequest {
    #[serde(default)]
    pub mode: bt_core::OrphanSweepMode,
    #[serde(default)]
    pub confirmation_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_entries: Option<usize>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub(super) struct OptionalAddAutomation {
    #[serde(default)]
    pub(super) category: Option<String>,
    #[serde(default)]
    pub(super) tags: Option<Vec<String>>,
    #[serde(default)]
    pub(super) auto_tmm: Option<bool>,
}

/// Request payload for `PUT /api/v1/admin/network` (supports snake_case and UI camelCase fields).
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct AdminNetworkUpdateRequest {
    #[serde(default, alias = "compartmentMode")]
    pub compartment_mode: Option<String>,
    #[serde(default, alias = "vpnInterfaceName")]
    pub vpn_interface_name: Option<String>,
    #[serde(default, alias = "strictKillSwitch")]
    pub strict_kill_switch: Option<bool>,
    #[serde(default, alias = "suppressV6IfV4Only")]
    pub suppress_v6_if_v4_only: Option<bool>,
    #[serde(default, alias = "addressFamily")]
    pub address_family: Option<String>,
    #[serde(default, alias = "dnsPolicy")]
    pub dns_policy: Option<String>,
    #[serde(default, alias = "stealthMode")]
    pub stealth_mode: Option<bool>,
    #[serde(default, alias = "encryptionPolicy")]
    pub encryption_policy: Option<String>,
    #[serde(default, alias = "bep27PrivateLockdown")]
    pub bep27_private_lockdown: Option<bool>,
    #[serde(default, alias = "lanHttpsEnabled")]
    pub lan_https_enabled: Option<bool>,
    #[serde(default, alias = "lanBindIp")]
    pub lan_bind_ip: Option<String>,
    #[serde(default, alias = "lanBindPort")]
    pub lan_bind_port: Option<u16>,
    #[serde(default, alias = "defaultSavePath")]
    pub default_save_path: Option<String>,
    #[serde(default, alias = "preStartSpaceCheck")]
    pub pre_start_space_check: Option<bool>,
    #[serde(default)]
    pub min_free_space_reserve_bytes: Option<u64>,
    #[serde(
        default,
        rename = "minFreeSpaceReserveMiB",
        alias = "min_free_space_reserve_mib"
    )]
    pub min_free_space_reserve_mib: Option<u64>,
    #[serde(default, alias = "autoTmmEnabled")]
    pub auto_tmm_enabled: Option<bool>,
    #[serde(default, alias = "maxDownloadKiBps")]
    pub max_download_kib_s: Option<u64>,
    #[serde(default, alias = "maxUploadKiBps")]
    pub max_upload_kib_s: Option<u64>,
    #[serde(default, alias = "stagingDir")]
    pub staging_dir: Option<String>,
    #[serde(default, alias = "vpnNatPmpEnabled")]
    pub vpn_nat_pmp_enabled: Option<bool>,
    #[serde(default, alias = "vpnNatPmpGateway")]
    pub vpn_nat_pmp_gateway: Option<String>,
    #[serde(default, alias = "dohOrDotEndpoints")]
    pub doh_or_dot_endpoints: Option<String>,
    #[serde(default, alias = "socks5Host")]
    pub socks5_host: Option<String>,
    #[serde(default, alias = "socks5Port")]
    pub socks5_port: Option<u16>,
    #[serde(default, alias = "socks5ProxyHostnames")]
    pub socks5_proxy_hostnames: Option<bool>,
    #[serde(default, alias = "socks5UdpAssociate")]
    pub socks5_udp_associate: Option<bool>,
    #[serde(default, alias = "socks5BindInterface")]
    pub socks5_bind_interface: Option<String>,
    #[serde(default, alias = "i2pSamEndpoint")]
    pub i2p_sam_endpoint: Option<String>,
    #[serde(default, alias = "listenPort")]
    pub listen_port: Option<u16>,
    #[serde(default, alias = "enableTcpListener")]
    pub enable_tcp_listener: Option<bool>,
    #[serde(default, alias = "enableUtp")]
    pub enable_utp: Option<bool>,
    #[serde(default, alias = "enableDht")]
    pub enable_dht: Option<bool>,
    #[serde(default, alias = "approvedSaveRoots")]
    pub approved_save_roots: Option<Vec<String>>,
}

/// Request payload for `PUT /api/v1/admin/hooks` (supports explicit hooks list and UI fields).
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct AdminHooksUpdateRequest {
    #[serde(default)]
    pub hooks: Option<Vec<ExternalHookConfig>>,
    #[serde(default, alias = "externalHookProgram")]
    pub external_hook_program: Option<String>,
    #[serde(default, alias = "externalHookArgs")]
    pub external_hook_args: Option<Vec<String>>,
    #[serde(default, alias = "allowScriptWrappers")]
    pub allow_script_wrappers: Option<bool>,
    #[serde(default, alias = "hookEvent")]
    pub hook_event: Option<HookEvent>,
    #[serde(default, alias = "hookTimeoutMs")]
    pub hook_timeout_ms: Option<u64>,
    #[serde(default, alias = "watchFolders")]
    pub watch_folders: Option<String>,
    #[serde(default, alias = "altSpeedScheduleEnabled")]
    pub alt_speed_schedule_enabled: Option<bool>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub(super) enum CategoriesPutPayload {
    List(Vec<CategoryConfig>),
    Wrapped {
        #[serde(default)]
        categories: Option<Vec<CategoryConfig>>,
        #[serde(default)]
        upsert: Option<CategoryConfig>,
    },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub(super) enum WatchFoldersPutPayload {
    List(Vec<WatchFolderRule>),
    Wrapped { rules: Vec<WatchFolderRule> },
}

#[derive(Clone, Debug, Default, Deserialize)]
pub(super) struct RssPutPayload {
    #[serde(default)]
    pub(super) feeds: Vec<RssFeedConfig>,
    #[serde(default)]
    pub(super) rules: Vec<RssRule>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub(super) enum HooksPutPayload {
    List(Vec<ExternalHookConfig>),
    Wrapped { hooks: Vec<ExternalHookConfig> },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub(super) enum WebhooksPutPayload {
    List(Vec<WebhookConfig>),
    Wrapped { webhooks: Vec<WebhookConfig> },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WebhookTestRequest {
    pub(super) name: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub(super) enum SchedulePutPayload {
    Full(Box<AltSpeedScheduler>),
    Partial {
        #[serde(default)]
        enabled: Option<bool>,
        #[serde(default)]
        manual_override: Option<Option<bool>>,
        #[serde(default)]
        clear_manual_override: Option<bool>,
        #[serde(default)]
        normal_limits: Option<BandwidthLimits>,
        #[serde(default)]
        alt_limits: Option<BandwidthLimits>,
        #[serde(default)]
        hour_grid_utc: Option<Vec<bool>>,
        #[serde(default)]
        toggle_manual_override: Option<bool>,
        #[serde(default)]
        week_minute: Option<u16>,
    },
}

/// Response payload for `GET /api/v1/automation/schedule` and `PUT /api/v1/automation/schedule`.
///
/// Flattens [`AltSpeedScheduler`] fields at top level while adding a JS-safe 168-entry UTC hour
/// grid and live effective limits.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct ScheduleResponse {
    #[serde(flatten)]
    pub scheduler: AltSpeedScheduler,
    pub hour_grid_utc: Vec<bool>,
    pub alt_active_now: bool,
    pub effective_limits: BandwidthLimits,
}

/// Bandwidth scheduler summary included in [`DiagnosticsBundle`].
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct DiagnosticsScheduleSummary {
    pub enabled: bool,
    pub alt_active_now: bool,
    pub manual_override: Option<bool>,
    pub normal_limits: BandwidthLimits,
    pub alt_limits: BandwidthLimits,
    pub active_minute_count: usize,
}

/// Strictly redacted support/troubleshooting diagnostics bundle returned by `GET /api/v1/diagnostics`.
///
/// Omits torrent titles, info-hashes, tracker URLs/passkeys, peer IPs, save paths, and secrets.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct DiagnosticsBundle {
    pub schema_version: u32,
    pub client_version: String,
    pub target_os: String,
    pub target_arch: String,
    pub generated_unix_secs: u64,
    pub compartment_policy: String,
    pub compartment_ready: bool,
    pub restart_required: bool,
    pub respawn_required: bool,
    pub privacy_health: PrivacyHealthView,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_tiers: Option<SandboxDiagnosticsView>,
    pub stats: ServerStatsView,
    pub bandwidth_schedule: DiagnosticsScheduleSummary,
    #[serde(default)]
    pub debug_mode_enabled: bool,
    #[serde(default)]
    pub recent_log_lines: Vec<String>,
    pub redaction_notice: String,
}

/// Live redacted debug logging status and bounded tail returned by `/api/v1/diagnostics/*`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct DebugLogStatusView {
    pub enabled: bool,
    pub log_path: String,
    pub log_dir: String,
    pub file_size_bytes: u64,
    pub max_bytes: u64,
    #[serde(default)]
    pub lines: Vec<String>,
    pub redaction_notice: String,
}

/// Request body for `PUT /api/v1/diagnostics/debug-mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct DebugLogConfigPatch {
    pub enabled: bool,
}

/// Live tunnel, DNS, IPv6 leak-risk, encryption & tunnel port-map health returned by `/api/v1/status`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct PrivacyHealthView {
    pub compartment_mode: String,
    pub compartment_ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_interface: Option<String>,
    pub dns_policy: String,
    pub ipv6_leak_risk: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_leak_risk_unknown: Option<bool>,
    pub encrypted_peers: usize,
    pub total_peers: usize,
    pub mse_fallback_peers: usize,
    pub blocked_internal_peers: u64,
    pub vpn_nat_pmp_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapped_external_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compartment_assurance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compartment_assurance_detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ip_warning: Option<String>,
}

/// Per-role OS sandbox status telemetry surfaced inside [`SandboxDiagnosticsView`].
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct RoleSandboxStatus {
    pub tier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landlock_abi: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seccomp_mode: Option<String>,
    #[serde(default)]
    pub job_object_applied: bool,
    #[serde(default)]
    pub mitigations_applied: bool,
    #[serde(default)]
    pub restricted_token_or_lpac: bool,
    #[serde(default)]
    pub seatbelt_applied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wfp_active_vpn_luid: Option<u64>,
    #[serde(default)]
    pub detail: String,
}

/// Aggregated sandbox tier diagnostics across Diskrete's confined process roles.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct SandboxDiagnosticsView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<RoleSandboxStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parser_worker: Option<RoleSandboxStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_launcher: Option<RoleSandboxStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wfp_helper: Option<RoleSandboxStatus>,
}

/// Response payload returned by `PUT /api/v1/admin/network`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct AdminNetworkUpdateResponse {
    pub updated: String,
    pub applied: bool,
    pub restart_required: bool,
    #[serde(default)]
    pub respawn_required: bool,
    pub live_compartment: String,
    pub live_compartment_ready: bool,
    pub disk_space_policy: DiskSpacePolicy,
    pub network: NetworkSettingsSnapshot,
}

/// Status overview returned by `GET /api/v1/status`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct StatusResponse {
    pub stats: ServerStatsView,
    pub client_ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lan_https_authority: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_spki_sha256: Option<String>,
    #[serde(default)]
    pub compartment_policy: String,
    #[serde(default)]
    pub compartment_ready: bool,
    #[serde(default)]
    pub restart_required: bool,
    #[serde(default)]
    pub respawn_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy_health: Option<PrivacyHealthView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_tiers: Option<SandboxDiagnosticsView>,
}

/// Single file entry returned by `GET /api/v1/torrents/{id}/files`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct FileEntryView {
    pub file_index: usize,
    pub rel_path: String,
    pub start_offset: u64,
    pub length: u64,
    pub is_pad: bool,
    pub stream_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safety: Option<bt_core::FilenameSafetyVerdict>,
}

/// Torrent file/streaming geometry returned by `GET /api/v1/torrents/{id}/files`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct TorrentFilesResponse {
    pub id: u64,
    pub name: String,
    pub total_size: u64,
    pub piece_length: u32,
    pub num_pieces: u32,
    pub sequential: bool,
    pub metadata_known: bool,
    pub header_pieces: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safety_profile: Option<bt_core::TorrentSafetyProfile>,
    pub files: Vec<FileEntryView>,
}

/// Maximum `diskrete.toml` or manifest URL check interval (`168` hours / 7 days).
pub const MAX_UPDATE_CHECK_INTERVAL_HOURS: u32 = 168;
/// Minimum interval between scheduled release checks (`6` hours).
pub const MIN_UPDATE_CHECK_INTERVAL_HOURS: u32 = 6;
/// Default interval between scheduled release checks (`24` hours).
pub const DEFAULT_UPDATE_CHECK_INTERVAL_HOURS: u32 = 24;
/// Official signed release manifest endpoint.
pub const DEFAULT_RELEASE_MANIFEST_URL: &str =
    "https://github.com/Rixifer/Diskrete/releases/latest/download/release-manifest.json";

const fn default_update_check_interval_hours() -> u32 {
    DEFAULT_UPDATE_CHECK_INTERVAL_HOURS
}

/// Opt-in release update check configuration (`[updates]` in `diskrete.toml`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct UpdateConfig {
    #[serde(default)]
    pub auto_check_enabled: bool,
    #[serde(default = "default_update_check_interval_hours")]
    pub check_interval_hours: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_url: Option<String>,
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            auto_check_enabled: false,
            check_interval_hours: DEFAULT_UPDATE_CHECK_INTERVAL_HOURS,
            manifest_url: None,
        }
    }
}

impl UpdateConfig {
    /// Clamps `check_interval_hours` to `6..=168` and drops empty `manifest_url` strings.
    #[must_use]
    pub fn normalized(&self) -> Self {
        let manifest_url = self
            .manifest_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        Self {
            auto_check_enabled: self.auto_check_enabled,
            check_interval_hours: self.check_interval_hours.clamp(
                MIN_UPDATE_CHECK_INTERVAL_HOURS,
                MAX_UPDATE_CHECK_INTERVAL_HOURS,
            ),
            manifest_url,
        }
    }

    /// Returns the configured custom manifest URL or the default official release manifest URL.
    #[must_use]
    pub fn effective_manifest_url(&self) -> &str {
        self.manifest_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_RELEASE_MANIFEST_URL)
    }
}

/// Request payload for `PUT /api/v1/system/updates/config`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateConfigPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_check_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_interval_hours: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clear_manifest_url: Option<bool>,
}

/// Request payload for `POST /api/v1/system/updates/download`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateDownloadRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_filename: Option<String>,
}

/// Artifact entry listed inside [`UpdateCandidateView`].
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct UpdateArtifactView {
    pub target: String,
    pub filename: String,
    pub sha256: String,
    pub size_bytes: u64,
}

/// Verified release manifest summary returned after an update check.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct UpdateCandidateView {
    pub version: String,
    pub tag: String,
    pub published_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub is_newer_than_current: bool,
    pub signature_verified: bool,
    pub manifest_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_artifact: Option<UpdateArtifactView>,
    #[serde(default)]
    pub artifacts: Vec<UpdateArtifactView>,
}

/// Summary returned after streaming and verifying a release artifact to disk.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct UpdateDownloadReport {
    pub version: String,
    pub tag: String,
    pub target: String,
    pub filename: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub downloaded_path: String,
    pub verified: bool,
    pub already_downloaded: bool,
}

/// Full updater status snapshot returned by `GET` / `PUT` / `POST` update endpoints.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct UpdateStatusSnapshot {
    pub current_version: String,
    pub target_triple: String,
    pub install_method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_manager_hint: Option<String>,
    pub pinned_key_configured: bool,
    pub config: UpdateConfig,
    pub effective_manifest_url: String,
    pub compartment_mode: String,
    pub compartment_ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checked_unix_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<UpdateCandidateView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downloaded: Option<UpdateDownloadReport>,
}

#[derive(Debug)]
pub(crate) struct ParsedHttpRequest {
    pub(crate) method: String,
    pub(crate) raw_target: String,
    pub(crate) headers: BTreeMap<String, String>,
    pub(crate) body: Vec<u8>,
}

/// Parsed HTTP/1.x request head (method, raw target, lowercase headers, Content-Length).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedHttpRequestHead {
    pub method: String,
    pub raw_target: String,
    pub headers: BTreeMap<String, String>,
    pub content_length: Option<usize>,
}

pub(crate) enum ConnectionAction {
    KeepAlive,
    Close,
}
