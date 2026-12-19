//! Application binaries (`diskreted` headless daemon & `diskrete-ctl` CLI host) (`bt-app`).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

pub mod cli;
pub mod config;
pub mod daemon;
pub mod debug_log;
pub mod desktop;
pub mod release_check;
pub mod supervisor;
pub mod updater;

use bt_api::RbacScope;
use bt_core::SessionConfig;

pub use cli::{
    CheckReleaseArgs, CliCommand, CliOutput, CliTargetOpts, ClusterCliArgs, ClusterCliSubcmd,
    ImportCliArgs, InitCliArgs, LifecycleCliArgs, LifecycleCliSubcmd, ParsedCliArgs,
    PublishCliArgs, PublishCliReport, TrackersCliArgs, TrackersCliSubcmd, build_client,
    execute_check_release_cli, execute_cli, execute_init_cli, execute_publish_cli,
    format_list_query_string, parse_cli_args, parse_cli_args_with_stdin_reader,
    percent_encode_query_component,
};
pub use config::{
    DaemonSection, DeclarativeConfig, LanHttpsSection, MAX_CONFIG_BYTES, MAX_CONFIG_LINES,
    NetworkSection, QbtCompatSection,
};
pub use daemon::{
    ALREADY_RUNNING_EXIT_CODE, AppError, BootstrapTokens, DaemonConfig, DaemonInstance,
    DiskretedRole, MAX_GRACEFUL_SHUTDOWN_MS, ShutdownReport, compartment_policy_from_env,
    parse_daemon_args_from, resolve_debug_log_from_env, resolve_or_init_vault_key,
    role_from_raw_args, role_sandbox_status_from_report, role_sandbox_status_from_wfp_json,
    role_sandbox_status_from_wfp_json_for_exe,
};
pub use debug_log::{
    DEBUG_LOG_REDACTION_NOTICE, DEBUG_MODE_META_KEY, DEFAULT_MAX_DEBUG_LOG_BYTES,
    DebugLogController, DebugLogger,
};
pub use desktop::{
    BridgeWsState, DEFAULT_DESKTOP_CSP, DESKTOP_STREAM_MAX_CHUNK_BYTES, DESKTOP_STREAM_URI_SCHEME,
    DeepLinkIntake, DeepLinkPayload, DeltaSyncSubscription, DesktopBridgeEnvironment,
    DesktopBridgeError, DesktopBridgeHandler, DesktopBridgeMethod, DesktopBridgeRequest,
    DesktopBridgeResponse, DesktopShellConfig, DesktopShellMode, DesktopStreamResponse,
    LeakCheckStatus, LeakCheckStep, LeakSelfTestReport, MAX_DEEP_LINK_MAGNET_BYTES,
    MAX_DEEP_LINK_TORRENT_BYTES, PreparedInPlaceUpdate, ThemePreference, TrayActionOutcome,
    TrayMenuAction, audit_tauri_capabilities_json, audit_tauri_config_json,
    commit_staged_in_place_update, desktop_stream_origin, preload_bridge_script,
    sanitize_approved_save_root, stage_verified_in_place_update, validate_strict_csp,
};
pub use release_check::{
    DEFAULT_RELEASE_HTTP_TIMEOUT_MS, MAX_RELEASE_HEADER_BYTES, MAX_RELEASE_MANIFEST_BYTES,
    MAX_RELEASE_REDIRECTS, MAX_RELEASE_SIGNATURE_BYTES, ReleaseArtifact, ReleaseCheckError,
    ReleaseCheckOptions, ReleaseManifest, ReleaseVerificationReport, SemVer, VerifiedArtifact,
    fetch_https_release_bytes, parse_ed25519_signature, parse_verifying_key_hex,
    validate_release_url, verify_artifact_bytes, verify_artifact_file, verify_release_bytes,
    verify_release_from_urls, verify_release_offline, verify_signed_manifest_bytes,
};
pub use supervisor::{
    DESKTOP_UI_TOKEN_FILENAME, SupervisorConfig, SupervisorHandle, desktop_ui_token_path,
    read_desktop_ui_token, read_desktop_ui_token_file, run_supervisor,
};
pub use updater::{
    InstallEnvironment, MAX_RELEASE_ARTIFACT_BYTES, ReleaseUpdater, UPDATES_CONFIG_META_KEY,
    UPDATES_MIN_SEQ_META_KEY, derive_artifact_url, derive_signature_url,
    detect_install_environment, detect_install_environment_from, detect_target_triple,
    download_verified_release_artifact, select_platform_artifact, target_triple_for,
    validate_and_normalize_update_config,
};

/// Returns default application session configuration scaffold.
#[must_use]
pub fn default_session_config() -> SessionConfig {
    SessionConfig::default()
}

/// Returns the default least-privilege scope issued to paired phone remotes.
#[must_use]
pub const fn default_remote_scope() -> RbacScope {
    RbacScope::StandardRemote
}
