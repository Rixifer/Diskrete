//! Zero-TCP local IPC + opt-in Clearnet LAN HTTPS control plane, QR pairing,
//! Argon2id + RBAC authorization, RFC 6455 monotonic `rid` WebSocket delta sync,
//! and permit-free RFC 9110 HTTP `Range` streaming (`bt-api`).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

pub mod auth;
pub mod client;
pub mod error;
pub mod http;
pub mod qbt_compat;
pub mod range;
pub mod security;
pub mod server;
pub mod stream_io;
pub mod sync;
pub mod tls;
pub mod ws;

use bt_metainfo::TorrentId;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

/// Least-privilege access scopes enforced by local/remote API listeners.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RbacScope {
    ReadOnly,
    StandardRemote,
    StreamOnly,
    DesktopUi,
    ArrAutomation,
    Admin,
}

mod serde_torrent_ids {
    use super::*;

    pub fn serialize<S: Serializer>(ids: &[TorrentId], ser: S) -> Result<S::Ok, S::Error> {
        let raw: Vec<u64> = ids.iter().map(|id| id.0).collect();
        raw.serialize(ser)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Vec<TorrentId>, D::Error> {
        let raw = Vec::<u64>::deserialize(de)?;
        Ok(raw.into_iter().map(TorrentId).collect())
    }
}

/// Monotonic revision delta frame delivered to reactive UI WebSockets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaSyncFrame {
    pub rid: u64,
    pub full_update: bool,
    #[serde(with = "serde_torrent_ids")]
    pub removed: Vec<TorrentId>,
}

/// Top-level control-plane API errors.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ApiError {
    #[error("unauthorized request")]
    Unauthorized,
    #[error("insufficient RBAC scope (required {required:?})")]
    ForbiddenScope { required: RbacScope },
    #[error("rate limit exceeded")]
    RateLimited,
    #[error("Host or Origin header rejected")]
    HostOrOriginRejected,
    #[error("range not satisfiable")]
    RangeNotSatisfiable,
    #[error("core engine error: {0}")]
    Core(#[from] bt_core::CoreError),
}

pub use auth::{
    AlternatePairingEndpoint, ApiAction, AuthContext, AuthStore, DEFAULT_GLOBAL_FAILED_AUTH_BURST,
    DEFAULT_GLOBAL_FAILED_AUTH_REFILL_MS, DEFAULT_QR_PAIR_TTL_MS, DEFAULT_RATE_LIMIT_BURST,
    DEFAULT_RATE_LIMIT_REFILL_MS, DEFAULT_RATE_LIMITER_MAX_IPS, DEFAULT_SESSION_TTL_MS,
    IpRateLimiter, IssuedCredential, MAX_CONCURRENT_ARGON2_VERIFICATIONS,
    MAX_INTERACTIVE_SESSION_TTL_MS, PasswordRecord, QrPairingTicket, RateLimitConfig,
    TokenMetadata, check_rbac_scope, generate_random_token,
};
pub use bt_core::{
    ClusterDeleteMode, ClusterDeleteReport, ClusterError, ClusterMemberRecord,
    ClusterRelocateOutcome, ClusterSharedFileView, ClusterSiblingSummary, LifecycleConfig,
    LifecycleStatusSnapshot, OrphanScanLimits, OrphanScanReport, OrphanSweepMode,
    OrphanSweepReport, RelocatedMemberResult, TorrentClusterView,
};
pub use client::{ControlClient, HttpResponse, WsClientStream};
pub use error::{ControlError, ErrorEnvelope, hex_decode, hex_encode};
pub use http::{
    AddTorrentRequest, AddTorrentResponse, AdminHooksUpdateRequest, AdminNetworkUpdateRequest,
    AdminNetworkUpdateResponse, ApiRuntime, ClusterRelocateRequest, ClusterRelocateResponse,
    CreatePairQrRequest, CreateTorrentRequest, CreateTorrentResponse, DEFAULT_RELEASE_MANIFEST_URL,
    DEFAULT_UPDATE_CHECK_INTERVAL_HOURS, DebugLogConfigPatch, DebugLogService, DebugLogStatusView,
    DiagnosticsBundle, DiagnosticsScheduleSummary, FileEntryView, HTTP_BODY_READ_TIMEOUT,
    HTTP_HEADER_READ_TIMEOUT, HTTP_KEEPALIVE_IDLE_TIMEOUT, HttpTimeouts, ImportTorrentRequest,
    ImportTorrentResponse, LinkedClusterConflictResponse, LoginRequest, MAX_HTTP_BODY_BYTES,
    MAX_HTTP_HEADER_BYTES, MAX_UNAUTH_BODY_BYTES, MAX_UPDATE_CHECK_INTERVAL_HOURS,
    MIN_UPDATE_CHECK_INTERVAL_HOURS, MintTokenRequest, OrphanScanRequest, OrphanSweepRequest,
    PairExchangeRequest, ParsedHttpRequestHead, PeerOrigin, PrivacyHealthView,
    RemoveTorrentResponse, RoleSandboxStatus, STREAM_WRITE_TIMEOUT, SandboxDiagnosticsView,
    ScheduleResponse, SelectFilesRequest, StatusResponse, TorrentFilesResponse,
    TorrentOptionsRequest, TorrentTrackersResponse, TrackerDomainSummaryEntry, TrackerEntryView,
    TrackerPoliciesPutRequest, TrackerPoliciesResponse, TrackerSummaryResponse, UpdateArtifactView,
    UpdateCandidateView, UpdateConfig, UpdateConfigPatch, UpdateDownloadReport,
    UpdateDownloadRequest, UpdateService, UpdateStatusSnapshot, WS_IDLE_TIMEOUT,
    WS_RESYNC_COOLDOWN_MS, parse_http_request_head, stream_content_type_for_path,
};
pub use range::{
    ActiveStreamHandle, ByteRangeSpec, DEFAULT_STREAM_LOOKAHEAD_PIECES, ResolvedStreamTarget,
    StreamCoordinator, parse_http_range_header, resolve_stream_target, stream_next_range_chunk,
};
pub use security::{
    CidrPrefix, OverlayAuthority, OverlayTransportKind, SecurityConfig, TrustedProxyHeader,
    validate_save_path_against,
};
pub use server::{
    ControlPlaneServer, ControlServerConfig, DEFAULT_MAX_LAN_CONNECTIONS,
    DEFAULT_MAX_LAN_PER_IP_CONNECTIONS, LAN_TLS_HANDSHAKE_TIMEOUT, LanHttpsConfig,
    conn_tracker_bucket,
};
pub use sync::{
    DEFAULT_MAX_RETAINED_REVISIONS, DeltaSyncPacket, MAX_PAGINATION_LIMIT, MAX_WS_SYNC_CHUNK_BYTES,
    PaginatedTorrentsResponse, ServerStatsView, SharedSnapshotStore, TorrentFilter,
    TorrentListQuery, TorrentPatch, TorrentSortField, TorrentUiState, TorrentView,
};
pub use tls::{
    DEFAULT_TLS_RELOAD_POLL_MS, LanTlsIdentity, MAX_CERT_CHAIN_LEN, MAX_PEM_FILE_BYTES,
    ReloadableLanTlsCert, parse_pem_certs, parse_pem_private_key,
};
pub use ws::{
    MAX_WS_CONTROL_PAYLOAD_BYTES, MAX_WS_FRAME_BYTES, WsFrame, WsOpcode, compute_websocket_accept,
    encode_ws_frame, try_decode_ws_frame,
};
