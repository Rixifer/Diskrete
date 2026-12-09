//! Private-tracker-compliant HTTP(S) and UDP (BEP 12/15/23/27/41) tracker
//! announce state machine (`bt-tracker`).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

pub mod bencode_wire;
pub mod client;
pub mod manager;
pub mod udp;
pub mod url;

#[cfg(test)]
mod tests;

use std::net::{IpAddr, SocketAddr};

use bt_metainfo::{InfoHashV1, PeerId};
use bt_net::{CompartmentPolicy, NetError};
use bt_sim::BoxFuture;
use thiserror::Error;

pub use bencode_wire::{
    DEFAULT_TRACKER_INTERVAL_SECS, MAX_TRACKER_BODY_BYTES, MAX_TRACKER_INTERVAL_SECS,
    MIN_TRACKER_INTERVAL_SECS, ParsedTrackerReply, ScrapeFileStats, ScrapeResponse,
    clamp_tracker_intervals, decode_compact_v4_peers, decode_compact_v6_peers,
    decode_http_announce_payload, decode_http_scrape_body, parse_http_tracker_response,
    resolve_reply_non_compact_peers,
};
pub use client::{
    AnnounceRuntimeContext, CompartmentTrackerClient, DEFAULT_TRACKER_HTTP_TIMEOUT_MS,
    DEFAULT_TRACKER_MAX_REDIRECTS, DEFAULT_UDP_MAX_RETRANSMITS, TrackerClientConfig,
    format_canonical_tracker_http_get, should_skip_tracker_url,
};
pub use manager::{
    HashSlot, ListenEndpoint, ScheduledAnnounceJob, TrackerEndpointStatus, TrackerEntry,
    TrackerErrorClass, TrackerSlotKey, TrackerSlotState, TrackerStatusSnapshot, TrackerSwarmConfig,
    TrackerSwarmState, canonical_tracker_origin, classify_tracker_error_message,
    derive_tracker_key, hmac_sha256, tracker_domain_from_url,
};
pub use udp::{
    BEP15_ACTION_ANNOUNCE, BEP15_ACTION_CONNECT, BEP15_ACTION_ERROR, BEP15_ACTION_SCRAPE,
    BEP15_ANNOUNCE_REQ_MIN_LEN, BEP15_ANNOUNCE_RESP_MIN_LEN, BEP15_BASE_RETRY_SECS,
    BEP15_CONN_ID_TTL_MS, BEP15_CONNECT_LEN, BEP15_ERROR_HEADER_LEN, BEP15_PROTOCOL_ID,
    BEP41_OPT_END, BEP41_OPT_NOP, BEP41_OPT_URL_DATA, UdpAnnouncePacket, UdpScrapeEntry,
    decode_udp_announce_request, decode_udp_announce_response, decode_udp_connect_request,
    decode_udp_connect_response, decode_udp_scrape_response, encode_udp_announce_request,
    encode_udp_announce_response, encode_udp_connect_request, encode_udp_connect_response,
    encode_udp_error_response, encode_udp_scrape_request,
};
pub use url::{
    HttpAnnounceExtras, ParsedTrackerUrl, SsrfPolicy, TrackerScheme, TrackerUrlPolicy,
    build_http_announce_path_and_query, build_http_scrape_path_and_query, check_no_idna_punycode,
    check_no_prebaked_query_params, derive_scrape_url, extract_raw_20byte_param,
    parse_tracker_url_basic, percent_encode_bytes, percent_encode_str,
    validate_proxy_remote_dns_host, validate_redirect_url, validate_ssrf_host_and_path,
    validate_ssrf_ip, validate_tracker_url,
};

/// BEP 3 tracker announce lifecycle event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrackerEvent {
    None,
    Started,
    Completed,
    Stopped,
}

/// Tracker announce request parameters (session-delta counters, BEP 27 compliant).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnounceRequest {
    pub info_hash: InfoHashV1,
    pub peer_id: PeerId,
    pub port: u16,
    pub uploaded: u64,
    pub downloaded: u64,
    pub left: u64,
    pub event: TrackerEvent,
    pub compact: bool,
    pub numwant: u16,
    pub is_private: bool,
}

/// Parsed tracker announce reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnounceResponse {
    pub interval_secs: u32,
    pub min_interval_secs: Option<u32>,
    pub warning_message: Option<String>,
    pub tracker_id: Option<String>,
    pub complete: Option<u32>,
    pub incomplete: Option<u32>,
    pub peers: Vec<SocketAddr>,
    pub external_ip: Option<IpAddr>,
}

/// Tracker announce, SSRF, and policy errors.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum TrackerError {
    #[error("unsupported tracker URL scheme: {0}")]
    UnsupportedScheme(String),
    #[error("tracker request blocked by SSRF policy: {0}")]
    SsrfBlocked(String),
    #[error("punycode/IDNA tracker hostname blocked: {0}")]
    IdnaBlocked(String),
    #[error("tracker request rejected by BEP 27 private policy")]
    PrivatePolicyViolation,
    #[error("invalid tracker response: {0}")]
    InvalidResponse(String),
    #[error("tracker returned failure reason: {0}")]
    TrackerFailureReason(String),
    #[error("transport error: {0}")]
    Transport(#[from] NetError),
    #[error("tracker request timed out")]
    TimedOut,
}

/// Tracker announce backend contract sharing skip-predicate parity across
/// dispatcher and timer wheel.
pub trait TrackerBackend: Send + Sync {
    fn should_skip(&self, url: &str, is_private: bool, policy: &CompartmentPolicy) -> bool;

    fn announce<'a>(
        &'a self,
        url: &'a str,
        req: AnnounceRequest,
    ) -> BoxFuture<'a, Result<AnnounceResponse, TrackerError>>;
}
