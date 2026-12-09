//! Error types and HTTP status mapping for `bt-api`.

use bt_core::{AutomationError, ClusterError, LifecycleError};
use bt_net::NetError;
use bt_state::StateError;
use serde::Serialize;
use thiserror::Error;

use crate::{ApiError, RbacScope};

/// Full control-plane error wrapping all [`ApiError`] cases plus
/// HTTP/IPC transport, authentication, validation, and streaming errors.
#[derive(Debug, Error)]
pub enum ControlError {
    #[error(transparent)]
    Api(#[from] ApiError),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("pairing code expired or already consumed")]
    PairingInvalidOrExpired,
    #[error("payload too large")]
    PayloadTooLarge,
    #[error("invalid save path: {0}")]
    InvalidSavePath(String),
    #[error("network/TLS error: {0}")]
    Net(#[from] NetError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("state error: {0}")]
    State(#[from] StateError),
    #[error(transparent)]
    Automation(#[from] AutomationError),
    #[error(transparent)]
    Lifecycle(#[from] LifecycleError),
    #[error(transparent)]
    Cluster(#[from] ClusterError),
    #[error("internal server error: {0}")]
    Internal(String),
}

impl ControlError {
    /// Maps this error to the corresponding HTTP status code and machine-readable reason tag.
    #[must_use]
    pub fn http_status_and_code(&self) -> (u16, &'static str) {
        match self {
            Self::Api(ApiError::Unauthorized) => (401, "unauthorized"),
            Self::Api(ApiError::ForbiddenScope { .. }) => (403, "forbidden_scope"),
            Self::Api(ApiError::RateLimited) => (429, "rate_limited"),
            Self::Api(ApiError::HostOrOriginRejected) => (403, "host_or_origin_rejected"),
            Self::Api(ApiError::RangeNotSatisfiable) => (416, "range_not_satisfiable"),
            Self::Api(ApiError::Core(bt_core::CoreError::UnknownTorrent(_))) => {
                (404, "unknown_torrent")
            }
            Self::Api(ApiError::Core(_)) => (400, "core_error"),
            Self::NotFound(_) => (404, "not_found"),
            Self::BadRequest(_) | Self::InvalidSavePath(_) => (400, "bad_request"),
            Self::PairingInvalidOrExpired => (401, "pairing_invalid_or_expired"),
            Self::PayloadTooLarge => (413, "payload_too_large"),
            Self::Automation(err) => match err {
                AutomationError::InsufficientDiskSpace { .. } => (507, "insufficient_disk_space"),
                AutomationError::DiskProbeFailed { .. } => (500, "disk_probe_failed"),
                AutomationError::UnknownCategory(_) => (404, "unknown_category"),
                AutomationError::Core(bt_core::CoreError::UnknownTorrent(_)) => {
                    (404, "unknown_torrent")
                }
                AutomationError::Core(_) => (400, "core_error"),
                AutomationError::HookSpawnFailed { .. }
                | AutomationError::HookTimedOut { .. }
                | AutomationError::HookFailed { .. } => (500, "hook_execution_failed"),
                _ => (400, "invalid_automation_config"),
            },
            Self::Lifecycle(err) => match err {
                LifecycleError::InvalidConfig(_) => (400, "invalid_lifecycle_config"),
                LifecycleError::InvalidTag(_) => (400, "invalid_lifecycle_tag"),
                LifecycleError::NoApprovedRoots => (400, "no_approved_roots"),
                LifecycleError::InvalidRoot(_) => (400, "invalid_scan_root"),
                LifecycleError::SymlinkEscape { .. } => (400, "symlink_escape"),
                LifecycleError::MissingConfirmationToken => (400, "missing_confirmation_token"),
                LifecycleError::ConfirmationTokenMismatch => (409, "confirmation_token_mismatch"),
                LifecycleError::Io(_) => (500, "lifecycle_io_error"),
            },
            Self::Cluster(err) => match err {
                ClusterError::UnknownTorrent(_)
                | ClusterError::Core(bt_core::CoreError::UnknownTorrent(_)) => {
                    (404, "unknown_torrent")
                }
                ClusterError::NoApprovedRoots => (400, "no_approved_roots"),
                ClusterError::InvalidDestination(_) => (400, "invalid_destination"),
                ClusterError::DestinationOutsideApprovedRoots(_) => {
                    (400, "destination_outside_approved_roots")
                }
                ClusterError::PathConfinement(_)
                | ClusterError::Disk(bt_disk::DiskError::PathConfinementViolation(_)) => {
                    (400, "path_confinement_violation")
                }
                ClusterError::DestinationConflict(_)
                | ClusterError::Disk(bt_disk::DiskError::Io {
                    kind: std::io::ErrorKind::AlreadyExists,
                    ..
                }) => (409, "destination_conflict"),
                ClusterError::Disk(bt_disk::DiskError::OutOfSpace) => {
                    (507, "insufficient_disk_space")
                }
                ClusterError::Core(_) => (400, "core_error"),
                ClusterError::Disk(_) | ClusterError::Io(_) => (500, "cluster_io_error"),
            },
            Self::Net(_) | Self::Io(_) | Self::State(_) | Self::Internal(_) => {
                (500, "internal_error")
            }
        }
    }

    /// Converts into [`ApiError`] if representable, falling back cleanly for transport errors.
    #[must_use]
    pub fn into_api_error(self) -> ApiError {
        match self {
            Self::Api(api) => api,
            Self::PairingInvalidOrExpired => ApiError::Unauthorized,
            Self::NotFound(_)
            | Self::BadRequest(_)
            | Self::PayloadTooLarge
            | Self::InvalidSavePath(_) => ApiError::Core(bt_core::CoreError::Metainfo(
                bt_metainfo::MetainfoError::InvalidV2Layout(self.to_string()),
            )),
            Self::Automation(AutomationError::Core(core)) => ApiError::Core(core),
            Self::Automation(other) => ApiError::Core(bt_core::CoreError::Metainfo(
                bt_metainfo::MetainfoError::InvalidV2Layout(other.to_string()),
            )),
            Self::Lifecycle(other) => ApiError::Core(bt_core::CoreError::Metainfo(
                bt_metainfo::MetainfoError::InvalidV2Layout(other.to_string()),
            )),
            Self::Cluster(ClusterError::Core(core)) => ApiError::Core(core),
            Self::Cluster(ClusterError::Disk(disk)) => {
                ApiError::Core(bt_core::CoreError::Disk(disk))
            }
            Self::Cluster(other) => ApiError::Core(bt_core::CoreError::Metainfo(
                bt_metainfo::MetainfoError::InvalidV2Layout(other.to_string()),
            )),
            Self::Net(e) => ApiError::Core(bt_core::CoreError::Net(e)),
            Self::State(e) => ApiError::Core(bt_core::CoreError::State(e)),
            Self::Io(_) | Self::Internal(_) => ApiError::Core(bt_core::CoreError::Metainfo(
                bt_metainfo::MetainfoError::InvalidV2Layout(self.to_string()),
            )),
        }
    }
}

/// JSON error envelope returned across HTTP control endpoints.
#[derive(Clone, Debug, Serialize)]
pub struct ErrorEnvelope {
    pub code: &'static str,
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required_scope: Option<RbacScope>,
}

impl From<&ControlError> for ErrorEnvelope {
    fn from(err: &ControlError) -> Self {
        let (_, code) = err.http_status_and_code();
        let required_scope = match err {
            ControlError::Api(ApiError::ForbiddenScope { required }) => Some(*required),
            _ => None,
        };
        Self {
            code,
            error: err.to_string(),
            required_scope,
        }
    }
}

/// Generates `N` cryptographically random bytes via `getrandom`.
pub fn fill_random_bytes(out: &mut [u8]) -> Result<(), ControlError> {
    getrandom::fill(out)
        .map_err(|e| ControlError::Internal(format!("CSPRNG entropy generation failed: {e}")))
}

/// Encodes `bytes` as lowercase hex.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0f);
        if let (Some(&c1), Some(&c2)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(c1));
            out.push(char::from(c2));
        }
    }
    out
}

/// Decodes a lowercase/uppercase hex string into exact byte count.
#[must_use]
pub fn hex_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() >> 1);
    for &[b0, b1] in bytes.as_chunks::<2>().0 {
        let hi = from_hex_nibble(b0)?;
        let lo = from_hex_nibble(b1)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const fn from_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}
