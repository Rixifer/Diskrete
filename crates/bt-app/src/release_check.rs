//! Strictly opt-in, manual Ed25519-signed release manifest and artifact verifier (`bt-app`).
//!
//! Security & privacy invariants:
//! - **Zero background/startup phone-home**: this module is never spawned, scheduled, or invoked
//!   automatically by `DaemonInstance` or `DesktopBridgeHandler`.
//! - **Strict Ed25519 verification**: verifies exact raw manifest JSON bytes with
//!   `ed25519_dalek::VerifyingKey::verify_strict` against an explicit Ed25519 public key.
//! - **Anti-downgrade**: compares candidate SemVer 2.0.0 against the installed version and rejects
//!   downgrades unless `allow_downgrade` is explicitly enabled.
//! - **Artifact integrity**: checks both exact `size_bytes` and SHA-256 digest before reporting pass.
//! - **Zero-leak opt-in URL fetch**: when an explicit HTTPS URL is fetched, all TCP/DNS/TLS traffic
//!   routes through `bt_net::NetTransport` compartments with `https:`-only enforcement, strict
//!   SSRF/IDNA/redirect checks, bounded sizes (`256 KiB`), and zero telemetry headers.

use std::cmp::Ordering;
use std::collections::HashSet;
use std::fmt;
use std::fs::File;
use std::io::Read as _;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_api::{hex_decode, hex_encode};
use bt_net::http::{MAX_HTTP_HEADER_BYTES, read_http_response_incremental};
use bt_net::{
    AddressFamilyPolicy, CompartmentPolicy, NetError, NetTransport, RustlsTransportStream,
    StrictTlsConfig, TargetEndpoint, TransportStream,
};
use bt_tracker::{
    ParsedTrackerUrl, SsrfPolicy, TrackerError, TrackerScheme, TrackerUrlPolicy,
    check_no_idna_punycode, parse_tracker_url_basic, validate_proxy_remote_dns_host,
    validate_redirect_url, validate_ssrf_host_and_path, validate_ssrf_ip,
};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

/// Maximum release manifest JSON payload accepted (`256 KiB`).
pub const MAX_RELEASE_MANIFEST_BYTES: usize = 256 * 1024;
/// Maximum Ed25519 detached signature payload accepted (`4 KiB`).
pub const MAX_RELEASE_SIGNATURE_BYTES: usize = 4 * 1024;
/// Maximum HTTP response header bytes when fetching a manifest or signature (`16 KiB`).
pub const MAX_RELEASE_HEADER_BYTES: usize = 16 * 1024;
/// Maximum HTTP 30x redirect hops permitted during explicit URL fetch (`5`).
pub const MAX_RELEASE_REDIRECTS: usize = 5;
/// Default timeout for explicit user-requested HTTPS release fetch (`15s`).
pub const DEFAULT_RELEASE_HTTP_TIMEOUT_MS: u64 = 15_000;
/// Compile-time pinned root Ed25519 verifying key slot (64-char hex via
/// `DISKRETE_PINNED_RELEASE_PUBKEY_HEX` at build time). Unconfigured builds fail closed.
pub const PINNED_RELEASE_ROOT_PUBKEY_HEX: Option<&str> =
    option_env!("DISKRETE_PINNED_RELEASE_PUBKEY_HEX");

/// Single release artifact entry recorded in [`ReleaseManifest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseArtifact {
    pub target: String,
    pub filename: String,
    pub sha256: String,
    pub size_bytes: u64,
}

/// Signed release manifest describing one published Diskrete release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub version: String,
    pub tag: String,
    pub published_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub artifacts: Vec<ReleaseArtifact>,
}

/// Policy options governing manual release verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseCheckOptions {
    pub current_version: String,
    pub allow_downgrade: bool,
    pub min_seq: Option<u64>,
    pub now_unix_secs: Option<u64>,
}

impl Default for ReleaseCheckOptions {
    fn default() -> Self {
        Self {
            current_version: env!("CARGO_PKG_VERSION").to_owned(),
            allow_downgrade: false,
            min_seq: None,
            now_unix_secs: None,
        }
    }
}

/// Verified artifact metadata returned inside [`ReleaseVerificationReport`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VerifiedArtifact {
    pub target: String,
    pub filename: String,
    pub sha256: String,
    pub size_bytes: u64,
}

/// Structured summary returned after verifying a signed release manifest (and optional artifact).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReleaseVerificationReport {
    pub version: String,
    pub tag: String,
    pub published_at: String,
    pub current_version: String,
    pub is_newer_than_current: bool,
    pub allow_downgrade: bool,
    pub signature_verified: bool,
    pub manifest_sha256: String,
    pub verified_artifact: Option<VerifiedArtifact>,
    pub manifest: ReleaseManifest,
}

/// Errors returned during release manifest signature, semver, artifact, or HTTPS fetch checks.
#[derive(Debug, Error)]
pub enum ReleaseCheckError {
    #[error("pinned release root Ed25519 public key is not configured (fail-closed)")]
    PinnedRootKeyUnconfigured,
    #[error("invalid Ed25519 public key: {0}")]
    InvalidPublicKey(String),
    #[error("invalid Ed25519 signature: {0}")]
    InvalidSignature(String),
    #[error("manifest Ed25519 signature verification failed")]
    SignatureVerificationFailed,
    #[error("invalid release manifest: {0}")]
    InvalidManifest(String),
    #[error("invalid semantic version '{0}'")]
    InvalidSemver(String),
    #[error("release downgrade rejected: candidate {candidate} < current {current}")]
    DowngradeRejected { current: String, candidate: String },
    #[error("release manifest rollback rejected: expected seq >= {min_seq}, got {candidate_seq:?}")]
    RollbackRejected {
        min_seq: u64,
        candidate_seq: Option<u64>,
    },
    #[error("release manifest expired at '{expires_at}'")]
    ManifestExpired { expires_at: String },
    #[error("release artifact '{0}' not found in manifest")]
    ArtifactNotFound(String),
    #[error(
        "artifact size mismatch for '{filename}': expected {expected} bytes, got {actual} bytes"
    )]
    ArtifactSizeMismatch {
        filename: String,
        expected: u64,
        actual: u64,
    },
    #[error("artifact SHA-256 mismatch for '{filename}': expected {expected}, got {actual}")]
    ArtifactHashMismatch {
        filename: String,
        expected: String,
        actual: String,
    },
    #[error("insecure release URL rejected (https: required): {0}")]
    InsecureScheme(String),
    #[error("release URL blocked by policy: {0}")]
    PolicyRejected(String),
    #[error("release HTTPS response error: {0}")]
    HttpError(String),
    #[error("network transport error: {0}")]
    Net(#[from] NetError),
    #[error("URL/SSRF guard rejected target: {0}")]
    UrlGuard(#[from] TrackerError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Parsed SemVer 2.0.0 identifier for pre-release comparison.
#[derive(Clone, Debug, PartialEq, Eq)]
enum PreIdentifier {
    Numeric(u64),
    AlphaNumeric(String),
}

impl Ord for PreIdentifier {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::AlphaNumeric(_)) => Ordering::Less,
            (Self::AlphaNumeric(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNumeric(a), Self::AlphaNumeric(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreIdentifier {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Strict SemVer 2.0.0 version comparator (`major.minor.patch[-prerelease][+build]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    prerelease: Vec<PreIdentifier>,
    raw: String,
}

impl SemVer {
    /// Parses a strict SemVer 2.0.0 version string.
    pub fn parse(raw: &str) -> Result<Self, ReleaseCheckError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ReleaseCheckError::InvalidSemver(raw.to_owned()));
        }

        let (version_and_pre, build_opt) = match trimmed.split_once('+') {
            Some((left, build)) => {
                if build.is_empty()
                    || !build.split('.').all(|part| {
                        !part.is_empty()
                            && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
                {
                    return Err(ReleaseCheckError::InvalidSemver(raw.to_owned()));
                }
                (left, Some(build))
            }
            None => (trimmed, None),
        };
        let _ = build_opt;

        let (core, pre_opt) = match version_and_pre.split_once('-') {
            Some((c, p)) => {
                if p.is_empty() {
                    return Err(ReleaseCheckError::InvalidSemver(raw.to_owned()));
                }
                (c, Some(p))
            }
            None => (version_and_pre, None),
        };

        let mut core_parts = core.split('.');
        let major = parse_semver_num(core_parts.next(), raw)?;
        let minor = parse_semver_num(core_parts.next(), raw)?;
        let patch = parse_semver_num(core_parts.next(), raw)?;
        if core_parts.next().is_some() {
            return Err(ReleaseCheckError::InvalidSemver(raw.to_owned()));
        }

        let mut prerelease = Vec::new();
        if let Some(pre) = pre_opt {
            for part in pre.split('.') {
                if part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    return Err(ReleaseCheckError::InvalidSemver(raw.to_owned()));
                }
                if part.bytes().all(|b| b.is_ascii_digit()) {
                    let num = parse_semver_num(Some(part), raw)?;
                    prerelease.push(PreIdentifier::Numeric(num));
                } else {
                    prerelease.push(PreIdentifier::AlphaNumeric(part.to_owned()));
                }
            }
        }

        Ok(Self {
            major,
            minor,
            patch,
            prerelease,
            raw: trimmed.to_owned(),
        })
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(
                || match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                    (true, true) => Ordering::Equal,
                    (true, false) => Ordering::Greater,
                    (false, true) => Ordering::Less,
                    (false, false) => self.prerelease.cmp(&other.prerelease),
                },
            )
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_semver_num(part: Option<&str>, raw: &str) -> Result<u64, ReleaseCheckError> {
    let s = part.ok_or_else(|| ReleaseCheckError::InvalidSemver(raw.to_owned()))?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ReleaseCheckError::InvalidSemver(raw.to_owned()));
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err(ReleaseCheckError::InvalidSemver(raw.to_owned()));
    }
    s.parse::<u64>()
        .map_err(|_| ReleaseCheckError::InvalidSemver(raw.to_owned()))
}

/// Parses a 64-character hex Ed25519 public key into a [`VerifyingKey`].
pub fn parse_verifying_key_hex(pubkey_hex: &str) -> Result<VerifyingKey, ReleaseCheckError> {
    let decoded = hex_decode(pubkey_hex.trim()).ok_or_else(|| {
        ReleaseCheckError::InvalidPublicKey("expected 64-character hex public key".to_owned())
    })?;
    let key_bytes: [u8; 32] = decoded.try_into().map_err(|_| {
        ReleaseCheckError::InvalidPublicKey("Ed25519 public key must be 32 bytes".to_owned())
    })?;
    if key_bytes == [0_u8; 32] {
        return Err(ReleaseCheckError::InvalidPublicKey(
            "Ed25519 public key cannot be all-zero".to_owned(),
        ));
    }
    VerifyingKey::from_bytes(&key_bytes)
        .map_err(|e| ReleaseCheckError::InvalidPublicKey(format!("invalid Ed25519 key point: {e}")))
}

/// Parses a compile-time pinned Ed25519 root key slot, failing closed when unset or empty.
pub fn parse_pinned_root_verifying_key(
    pinned_hex: Option<&str>,
) -> Result<VerifyingKey, ReleaseCheckError> {
    let raw = pinned_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(ReleaseCheckError::PinnedRootKeyUnconfigured)?;
    parse_verifying_key_hex(raw)
}

/// Returns the compile-time pinned root Ed25519 verifying key, or fails closed if unconfigured.
pub fn pinned_release_root_verifying_key() -> Result<VerifyingKey, ReleaseCheckError> {
    parse_pinned_root_verifying_key(PINNED_RELEASE_ROOT_PUBKEY_HEX)
}

/// Verifies a signed manifest against an explicit compile-time pinned root key slot (failing closed
/// when the key slot is `None`/empty, malformed, or when the signature is missing/invalid).
pub fn verify_signed_manifest_with_pinned_key(
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
    pinned_pubkey_hex: Option<&str>,
    opts: &ReleaseCheckOptions,
) -> Result<ReleaseManifest, ReleaseCheckError> {
    let _vk = parse_pinned_root_verifying_key(pinned_pubkey_hex)?;
    let key_hex = pinned_pubkey_hex
        .map(str::trim)
        .ok_or(ReleaseCheckError::PinnedRootKeyUnconfigured)?;
    verify_signed_manifest_bytes(manifest_bytes, sig_bytes, key_hex, opts)
}

/// Verifies a signed release manifest + signature against [`PINNED_RELEASE_ROOT_PUBKEY_HEX`],
/// failing closed if no root key was pinned at build time.
pub fn verify_release_bytes_with_pinned_root(
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
    artifact_file: Option<&Path>,
    artifact_selector: Option<&str>,
    opts: &ReleaseCheckOptions,
) -> Result<ReleaseVerificationReport, ReleaseCheckError> {
    let _vk = pinned_release_root_verifying_key()?;
    let key_hex = PINNED_RELEASE_ROOT_PUBKEY_HEX
        .map(str::trim)
        .ok_or(ReleaseCheckError::PinnedRootKeyUnconfigured)?;
    verify_release_bytes(
        manifest_bytes,
        sig_bytes,
        key_hex,
        artifact_file,
        artifact_selector,
        opts,
    )
}

/// Parses a detached Ed25519 signature (raw 64 bytes, 128-char hex, or standard base64).
pub fn parse_ed25519_signature(raw: &[u8]) -> Result<Signature, ReleaseCheckError> {
    if raw.is_empty() || raw.len() > MAX_RELEASE_SIGNATURE_BYTES {
        return Err(ReleaseCheckError::InvalidSignature(format!(
            "signature length {} outside 1..={MAX_RELEASE_SIGNATURE_BYTES} bytes",
            raw.len()
        )));
    }
    if raw.len() == 64 {
        return Signature::from_slice(raw)
            .map_err(|e| ReleaseCheckError::InvalidSignature(e.to_string()));
    }
    let text = core::str::from_utf8(raw).map_err(|_| {
        ReleaseCheckError::InvalidSignature(
            "expected raw 64-byte binary, 128-char hex, or base64 signature".to_owned(),
        )
    })?;
    let trimmed = text.trim();
    if trimmed.len() == 128 {
        let bytes = hex_decode(trimmed).ok_or_else(|| {
            ReleaseCheckError::InvalidSignature("malformed 128-char hex signature".to_owned())
        })?;
        return Signature::from_slice(&bytes)
            .map_err(|e| ReleaseCheckError::InvalidSignature(e.to_string()));
    }
    let decoded = STANDARD.decode(trimmed).map_err(|e| {
        ReleaseCheckError::InvalidSignature(format!("invalid base64 signature encoding: {e}"))
    })?;
    if decoded.len() != 64 {
        return Err(ReleaseCheckError::InvalidSignature(format!(
            "decoded signature must be 64 bytes, got {}",
            decoded.len()
        )));
    }
    Signature::from_slice(&decoded).map_err(|e| ReleaseCheckError::InvalidSignature(e.to_string()))
}

pub(crate) fn decode_sha256_hex(raw: &str) -> Result<[u8; 32], ReleaseCheckError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(ReleaseCheckError::InvalidManifest(format!(
            "SHA-256 digest '{raw}' must be 64 hex characters"
        )));
    }
    let bytes = hex_decode(trimmed).ok_or_else(|| {
        ReleaseCheckError::InvalidManifest(format!("SHA-256 digest '{raw}' contains non-hex chars"))
    })?;
    bytes
        .try_into()
        .map_err(|_| ReleaseCheckError::InvalidManifest("SHA-256 length mismatch".to_owned()))
}

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7F)
}

fn current_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

const fn is_leap_year(year: u64) -> bool {
    let div4 = matches!(year.checked_rem(4), Some(0));
    let div100 = matches!(year.checked_rem(100), Some(0));
    let div400 = matches!(year.checked_rem(400), Some(0));
    (div4 && !div100) || div400
}

fn parse_ascii_digits(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

/// Parses a strict UTC RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SSZ` or with fractional `.NNNNZ`)
/// into Unix epoch seconds.
fn parse_utc_rfc3339_secs(raw: &str) -> Result<u64, ReleaseCheckError> {
    let err = || {
        ReleaseCheckError::InvalidManifest(format!(
            "manifest expires_at '{raw}' must be UTC RFC 3339 (YYYY-MM-DDTHH:MM:SSZ)"
        ))
    };
    let s = raw.trim();
    if s.len() < 20 || !s.is_ascii() || has_control_chars(s) {
        return Err(err());
    }
    let bytes = s.as_bytes();
    if bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || !matches!(bytes.get(10), Some(&b'T' | &b't'))
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
        || !matches!(bytes.last(), Some(&b'Z' | &b'z'))
    {
        return Err(err());
    }
    let tail = s.get(19..s.len().saturating_sub(1)).ok_or_else(err)?;
    if !tail.is_empty() {
        let Some(frac) = tail.strip_prefix('.') else {
            return Err(err());
        };
        if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return Err(err());
        }
    }

    let year = parse_ascii_digits(s.get(0..4).ok_or_else(err)?).ok_or_else(err)?;
    let month = parse_ascii_digits(s.get(5..7).ok_or_else(err)?).ok_or_else(err)?;
    let day = parse_ascii_digits(s.get(8..10).ok_or_else(err)?).ok_or_else(err)?;
    let hour = parse_ascii_digits(s.get(11..13).ok_or_else(err)?).ok_or_else(err)?;
    let minute = parse_ascii_digits(s.get(14..16).ok_or_else(err)?).ok_or_else(err)?;
    let second = parse_ascii_digits(s.get(17..19).ok_or_else(err)?).ok_or_else(err)?;

    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(err());
    }
    let month_days = [
        31_u64,
        if is_leap_year(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let month_idx = usize::try_from(month.saturating_sub(1)).map_err(|_| err())?;
    let max_day = month_days.get(month_idx).copied().ok_or_else(err)?;
    if day < 1 || day > max_day {
        return Err(err());
    }

    let mut total_days = 0_u64;
    for y in 1970..year {
        total_days = total_days.saturating_add(if is_leap_year(y) { 366 } else { 365 });
    }
    for &md in month_days.get(..month_idx).unwrap_or(&[]) {
        total_days = total_days.saturating_add(md);
    }
    total_days = total_days.saturating_add(day.saturating_sub(1));

    Ok(total_days
        .saturating_mul(86_400)
        .saturating_add(hour.saturating_mul(3_600))
        .saturating_add(minute.saturating_mul(60))
        .saturating_add(second))
}

fn validate_manifest_contents(
    manifest: &ReleaseManifest,
    opts: &ReleaseCheckOptions,
) -> Result<(SemVer, SemVer), ReleaseCheckError> {
    let candidate = SemVer::parse(&manifest.version)?;
    let current = SemVer::parse(&opts.current_version)?;

    if !opts.allow_downgrade && candidate < current {
        return Err(ReleaseCheckError::DowngradeRejected {
            current: current.to_string(),
            candidate: candidate.to_string(),
        });
    }

    if manifest.seq == Some(0) {
        return Err(ReleaseCheckError::InvalidManifest(
            "manifest seq must be >= 1".to_owned(),
        ));
    }
    if let Some(min_seq) = opts.min_seq
        && !opts.allow_downgrade
        && manifest.seq.is_none_or(|seq| seq < min_seq)
    {
        return Err(ReleaseCheckError::RollbackRejected {
            min_seq,
            candidate_seq: manifest.seq,
        });
    }
    if let Some(ref expires_at) = manifest.expires_at {
        let exp_secs = parse_utc_rfc3339_secs(expires_at)?;
        let now_secs = opts.now_unix_secs.unwrap_or_else(current_unix_secs);
        if now_secs > exp_secs {
            return Err(ReleaseCheckError::ManifestExpired {
                expires_at: expires_at.clone(),
            });
        }
    }

    if manifest.tag.trim().is_empty() || has_control_chars(&manifest.tag) {
        return Err(ReleaseCheckError::InvalidManifest(
            "manifest tag must be non-empty without control characters".to_owned(),
        ));
    }
    if manifest.published_at.trim().is_empty() || has_control_chars(&manifest.published_at) {
        return Err(ReleaseCheckError::InvalidManifest(
            "manifest published_at must be non-empty without control characters".to_owned(),
        ));
    }
    if manifest.artifacts.is_empty() {
        return Err(ReleaseCheckError::InvalidManifest(
            "manifest must list at least one artifact".to_owned(),
        ));
    }

    let mut seen_filenames = HashSet::new();
    for art in &manifest.artifacts {
        if art.target.trim().is_empty() || has_control_chars(&art.target) {
            return Err(ReleaseCheckError::InvalidManifest(
                "artifact target must be non-empty without control characters".to_owned(),
            ));
        }
        if art.filename.trim().is_empty()
            || art.filename != art.filename.trim()
            || has_control_chars(&art.filename)
            || art.filename.contains('/')
            || art.filename.contains('\\')
            || art.filename.contains("..")
        {
            return Err(ReleaseCheckError::InvalidManifest(format!(
                "unsafe artifact filename '{}'",
                art.filename
            )));
        }
        let _ = decode_sha256_hex(&art.sha256)?;
        if !seen_filenames.insert(art.filename.as_str()) {
            return Err(ReleaseCheckError::InvalidManifest(format!(
                "duplicate artifact filename '{}'",
                art.filename
            )));
        }
    }

    Ok((candidate, current))
}

/// Strictly verifies a signed `ReleaseManifest` JSON payload using an explicit Ed25519
/// public key (`verify_strict`), validates SHA-256 digests and artifact metadata, and
/// enforces anti-downgrade SemVer checks (`allow_downgrade = false` by default).
pub fn verify_signed_manifest_bytes(
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
    pubkey_hex: &str,
    opts: &ReleaseCheckOptions,
) -> Result<ReleaseManifest, ReleaseCheckError> {
    if manifest_bytes.is_empty() || manifest_bytes.len() > MAX_RELEASE_MANIFEST_BYTES {
        return Err(ReleaseCheckError::InvalidManifest(format!(
            "manifest size {} outside 1..={MAX_RELEASE_MANIFEST_BYTES} bytes",
            manifest_bytes.len()
        )));
    }
    let vk = parse_verifying_key_hex(pubkey_hex)?;
    let sig = parse_ed25519_signature(sig_bytes)?;

    vk.verify_strict(manifest_bytes, &sig)
        .map_err(|_| ReleaseCheckError::SignatureVerificationFailed)?;

    let manifest: ReleaseManifest = serde_json::from_slice(manifest_bytes).map_err(|e| {
        ReleaseCheckError::InvalidManifest(format!("manifest JSON parse error: {e}"))
    })?;
    let _ = validate_manifest_contents(&manifest, opts)?;
    Ok(manifest)
}

fn select_artifact<'a>(
    manifest: &'a ReleaseManifest,
    selector: Option<&str>,
) -> Result<&'a ReleaseArtifact, ReleaseCheckError> {
    match selector {
        Some(sel) => manifest
            .artifacts
            .iter()
            .find(|a| a.filename == sel || a.target == sel)
            .ok_or_else(|| ReleaseCheckError::ArtifactNotFound(sel.to_owned())),
        None if manifest.artifacts.len() == 1 => manifest
            .artifacts
            .first()
            .ok_or_else(|| ReleaseCheckError::ArtifactNotFound("default".to_owned())),
        None => Err(ReleaseCheckError::ArtifactNotFound(
            "multiple artifacts present; specify filename or target".to_owned(),
        )),
    }
}

pub(crate) fn check_digest_and_size<'a>(
    artifact: &'a ReleaseArtifact,
    actual_size: u64,
    actual_digest: &[u8; 32],
) -> Result<&'a ReleaseArtifact, ReleaseCheckError> {
    if actual_size != artifact.size_bytes {
        return Err(ReleaseCheckError::ArtifactSizeMismatch {
            filename: artifact.filename.clone(),
            expected: artifact.size_bytes,
            actual: actual_size,
        });
    }
    let expected_digest = decode_sha256_hex(&artifact.sha256)?;
    if actual_digest != &expected_digest {
        return Err(ReleaseCheckError::ArtifactHashMismatch {
            filename: artifact.filename.clone(),
            expected: artifact.sha256.to_ascii_lowercase(),
            actual: hex_encode(actual_digest),
        });
    }
    Ok(artifact)
}

/// Verifies an in-memory artifact payload against `manifest` (`size_bytes` and `sha256`).
pub fn verify_artifact_bytes<'a>(
    manifest: &'a ReleaseManifest,
    selector: Option<&str>,
    bytes: &[u8],
) -> Result<&'a ReleaseArtifact, ReleaseCheckError> {
    let artifact = select_artifact(manifest, selector)?;
    let actual_size = u64::try_from(bytes.len()).map_err(|_| {
        ReleaseCheckError::InvalidManifest("artifact size exceeds u64 range".to_owned())
    })?;
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    check_digest_and_size(artifact, actual_size, &digest)
}

/// Streams and verifies an artifact file on disk against `manifest` (`size_bytes` and `sha256`).
pub fn verify_artifact_file<'a>(
    manifest: &'a ReleaseManifest,
    artifact_path: &Path,
    selector: Option<&str>,
) -> Result<&'a ReleaseArtifact, ReleaseCheckError> {
    let inferred = selector.or_else(|| artifact_path.file_name().and_then(|n| n.to_str()));
    let artifact = select_artifact(manifest, inferred)?;

    let mut file = File::open(artifact_path)?;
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
    let digest: [u8; 32] = hasher.finalize().into();
    check_digest_and_size(artifact, total_size, &digest)
}

fn read_bounded_file(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, ReleaseCheckError> {
    let mut file = File::open(path)?;
    let meta = file.metadata()?;
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.len() > max_u64 {
        return Err(ReleaseCheckError::InvalidManifest(format!(
            "{label} file '{}' ({} bytes) exceeds {max_bytes} byte cap",
            path.display(),
            meta.len()
        )));
    }
    let mut out = Vec::new();
    let mut chunk = [0_u8; 8192];
    loop {
        let n = file.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        let Some(slice) = chunk.get(..n) else {
            break;
        };
        if out.len().saturating_add(slice.len()) > max_bytes {
            return Err(ReleaseCheckError::InvalidManifest(format!(
                "{label} file '{}' exceeded {max_bytes} byte cap",
                path.display()
            )));
        }
        out.extend_from_slice(slice);
    }
    Ok(out)
}

fn build_verification_report(
    manifest_bytes: &[u8],
    manifest: ReleaseManifest,
    verified_art: Option<&ReleaseArtifact>,
    opts: &ReleaseCheckOptions,
) -> Result<ReleaseVerificationReport, ReleaseCheckError> {
    let candidate = SemVer::parse(&manifest.version)?;
    let current = SemVer::parse(&opts.current_version)?;
    let manifest_digest: [u8; 32] = Sha256::digest(manifest_bytes).into();

    Ok(ReleaseVerificationReport {
        version: manifest.version.clone(),
        tag: manifest.tag.clone(),
        published_at: manifest.published_at.clone(),
        current_version: current.to_string(),
        is_newer_than_current: candidate > current,
        allow_downgrade: opts.allow_downgrade,
        signature_verified: true,
        manifest_sha256: hex_encode(&manifest_digest),
        verified_artifact: verified_art.map(|a| VerifiedArtifact {
            target: a.target.clone(),
            filename: a.filename.clone(),
            sha256: a.sha256.to_ascii_lowercase(),
            size_bytes: a.size_bytes,
        }),
        manifest,
    })
}

/// Verifies a signed manifest + signature from raw bytes and optionally checks an artifact file.
pub fn verify_release_bytes(
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
    pubkey_hex: &str,
    artifact_file: Option<&Path>,
    artifact_selector: Option<&str>,
    opts: &ReleaseCheckOptions,
) -> Result<ReleaseVerificationReport, ReleaseCheckError> {
    let manifest = verify_signed_manifest_bytes(manifest_bytes, sig_bytes, pubkey_hex, opts)?;
    let verified_art = match artifact_file {
        Some(path) => Some(verify_artifact_file(&manifest, path, artifact_selector)?.clone()),
        None => None,
    };
    build_verification_report(manifest_bytes, manifest, verified_art.as_ref(), opts)
}

/// Manually verifies a signed release manifest + detached signature from local files (offline).
pub fn verify_release_offline(
    manifest_file: &Path,
    sig_file: &Path,
    pubkey_hex: &str,
    artifact_file: Option<&Path>,
    artifact_selector: Option<&str>,
    opts: &ReleaseCheckOptions,
) -> Result<ReleaseVerificationReport, ReleaseCheckError> {
    let manifest_bytes = read_bounded_file(manifest_file, MAX_RELEASE_MANIFEST_BYTES, "manifest")?;
    let sig_bytes = read_bounded_file(sig_file, MAX_RELEASE_SIGNATURE_BYTES, "signature")?;
    verify_release_bytes(
        &manifest_bytes,
        &sig_bytes,
        pubkey_hex,
        artifact_file,
        artifact_selector,
        opts,
    )
}

/// Validates a user-supplied release URL: enforces `https:` only, rejects IDNA/punycode,
/// rejects embedded userinfo credentials, and enforces strict SSRF protection.
pub fn validate_release_url(
    raw: &str,
    is_redirect: bool,
) -> Result<ParsedTrackerUrl, ReleaseCheckError> {
    let parsed = match parse_tracker_url_basic(raw) {
        Ok(p) => p,
        Err(TrackerError::UnsupportedScheme(_)) => {
            return Err(ReleaseCheckError::InsecureScheme(raw.to_owned()));
        }
        Err(other) => return Err(ReleaseCheckError::UrlGuard(other)),
    };

    if parsed.scheme != TrackerScheme::Https {
        return Err(ReleaseCheckError::InsecureScheme(raw.to_owned()));
    }
    if parsed.userinfo.is_some() {
        return Err(ReleaseCheckError::PolicyRejected(
            "embedded URL userinfo credentials forbidden in release URLs".to_owned(),
        ));
    }
    check_no_idna_punycode(&parsed.host)?;
    validate_ssrf_host_and_path(&parsed.host, &parsed.path, SsrfPolicy::Strict, is_redirect)?;
    Ok(parsed)
}

pub(crate) fn check_compartment_allows_release_url(
    transport: &dyn NetTransport,
    parsed: &ParsedTrackerUrl,
) -> Result<(), ReleaseCheckError> {
    let policy = transport.policy();
    if matches!(policy, CompartmentPolicy::Unconfigured) {
        return Err(ReleaseCheckError::PolicyRejected(
            "network compartment is not configured; complete initial setup".to_owned(),
        ));
    }
    if parsed.is_i2p && !matches!(policy, CompartmentPolicy::I2pSam { .. }) {
        return Err(ReleaseCheckError::PolicyRejected(
            ".i2p release URL blocked outside I2P compartment".to_owned(),
        ));
    }
    if matches!(policy, CompartmentPolicy::I2pSam { .. }) && !parsed.is_i2p {
        return Err(ReleaseCheckError::PolicyRejected(
            "non-.i2p release URL blocked inside I2P compartment".to_owned(),
        ));
    }
    if let Ok(ip) = parsed.host.parse::<IpAddr>() {
        match (policy, ip) {
            (
                CompartmentPolicy::VpnInterface {
                    address_family: AddressFamilyPolicy::Ipv4Only,
                    ..
                },
                IpAddr::V6(_),
            ) => {
                return Err(ReleaseCheckError::Net(NetError::AddressFamilySuppressed {
                    family: "ipv6",
                }));
            }
            (
                CompartmentPolicy::VpnInterface {
                    address_family: AddressFamilyPolicy::Ipv6Only,
                    ..
                },
                IpAddr::V4(_),
            ) => {
                return Err(ReleaseCheckError::Net(NetError::AddressFamilySuppressed {
                    family: "ipv4",
                }));
            }
            _ => {}
        }
    }
    Ok(())
}

pub(crate) async fn resolve_release_target(
    transport: &dyn NetTransport,
    parsed: &ParsedTrackerUrl,
    is_redirect: bool,
) -> Result<TargetEndpoint, ReleaseCheckError> {
    let policy = transport.policy();
    if matches!(
        policy,
        CompartmentPolicy::Proxy {
            proxy_hostnames: true,
            ..
        }
    ) {
        validate_proxy_remote_dns_host(&parsed.host, SsrfPolicy::Strict)?;
        return Ok(parsed.target_endpoint());
    }
    if matches!(policy, CompartmentPolicy::I2pSam { .. }) {
        return Ok(parsed.target_endpoint());
    }

    let clean_host = parsed
        .host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        validate_ssrf_ip(ip, &parsed.path, SsrfPolicy::Strict, is_redirect)?;
        return Ok(TargetEndpoint::SocketAddr(SocketAddr::new(ip, parsed.port)));
    }

    let family = match policy {
        CompartmentPolicy::VpnInterface { address_family, .. } => *address_family,
        _ => AddressFamilyPolicy::AutoFromInterface,
    };
    let ips = transport
        .dns()
        .resolve(clean_host, family)
        .await
        .map_err(NetError::Dns)?;
    for &ip in &ips {
        validate_ssrf_ip(ip, &parsed.path, SsrfPolicy::Strict, is_redirect)?;
    }
    let chosen = ips
        .into_iter()
        .next()
        .ok_or(ReleaseCheckError::Net(NetError::Dns(
            bt_net::DnsError::NoRecords,
        )))?;
    Ok(TargetEndpoint::SocketAddr(SocketAddr::new(
        chosen,
        parsed.port,
    )))
}

struct RawHttpResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// Fetches bytes from an explicit user-supplied `https:` URL strictly through `transport`
/// with SSRF/IDNA guards, zero telemetry headers, redirect checks, and a strict byte limit.
pub async fn fetch_https_release_bytes(
    transport: &dyn NetTransport,
    tls: &StrictTlsConfig,
    url: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, ReleaseCheckError> {
    let mut current = validate_release_url(url, false)?;
    let strict_policy = TrackerUrlPolicy {
        ssrf_policy: SsrfPolicy::Strict,
        allow_idna: false,
        allow_i2p_mixed: false,
    };

    for hop in 0..=MAX_RELEASE_REDIRECTS {
        check_compartment_allows_release_url(transport, &current)?;
        let is_redirect = hop > 0;
        let target = resolve_release_target(transport, &current, is_redirect).await?;

        let timeout = Duration::from_millis(DEFAULT_RELEASE_HTTP_TIMEOUT_MS);
        let resp = tokio::time::timeout(
            timeout,
            send_zero_telemetry_https_get(transport, tls, target, &current, max_bytes),
        )
        .await
        .map_err(|_| ReleaseCheckError::Net(NetError::TimedOut))??;

        if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
            if hop >= MAX_RELEASE_REDIRECTS {
                return Err(ReleaseCheckError::HttpError(format!(
                    "exceeded max HTTP redirects ({MAX_RELEASE_REDIRECTS})"
                )));
            }
            let Some(location) = resp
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

        if resp.status != 200 {
            return Err(ReleaseCheckError::HttpError(format!(
                "unexpected HTTP status {} for {}",
                resp.status,
                current.canonical_url_no_userinfo()
            )));
        }
        return Ok(resp.body);
    }

    Err(ReleaseCheckError::HttpError(
        "HTTP redirect loop exceeded".to_owned(),
    ))
}

/// Fetches a release manifest (and optional detached signature URL) through `transport` and
/// verifies signature, semver anti-downgrade, and optional local artifact file.
#[allow(clippy::too_many_arguments)]
pub async fn verify_release_from_urls(
    transport: &dyn NetTransport,
    tls: &StrictTlsConfig,
    manifest_url: &str,
    sig_url: Option<&str>,
    sig_file: Option<&Path>,
    pubkey_hex: &str,
    artifact_file: Option<&Path>,
    artifact_selector: Option<&str>,
    opts: &ReleaseCheckOptions,
) -> Result<ReleaseVerificationReport, ReleaseCheckError> {
    let manifest_bytes =
        fetch_https_release_bytes(transport, tls, manifest_url, MAX_RELEASE_MANIFEST_BYTES).await?;
    let sig_bytes = match (sig_url, sig_file) {
        (Some(su), None) => {
            fetch_https_release_bytes(transport, tls, su, MAX_RELEASE_SIGNATURE_BYTES).await?
        }
        (None, Some(sf)) => read_bounded_file(sf, MAX_RELEASE_SIGNATURE_BYTES, "signature")?,
        _ => {
            return Err(ReleaseCheckError::InvalidSignature(
                "specify exactly one of --sig-url or --sig-file".to_owned(),
            ));
        }
    };
    verify_release_bytes(
        &manifest_bytes,
        &sig_bytes,
        pubkey_hex,
        artifact_file,
        artifact_selector,
        opts,
    )
}

async fn send_zero_telemetry_https_get(
    transport: &dyn NetTransport,
    tls: &StrictTlsConfig,
    target: TargetEndpoint,
    url: &ParsedTrackerUrl,
    max_body: usize,
) -> Result<RawHttpResp, ReleaseCheckError> {
    let tcp = transport.connect_tcp(target).await?;
    let mut stream = RustlsTransportStream::connect(tcp, tls, &url.host).await?;

    // Strictly minimal headers: ZERO User-Agent, Cookie, Referer, Authorization, or X-* telemetry.
    let wire = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n",
        url.path_and_query,
        url.host_header()
    );
    write_all_stream(&mut stream, wire.as_bytes()).await?;
    stream.flush().await?;

    let resp = read_http_response_incremental(&mut stream, MAX_HTTP_HEADER_BYTES, max_body, false)
        .await
        .map_err(|e| match e {
            NetError::PolicyRejected(msg) | NetError::InvalidEndpoint(msg) => {
                ReleaseCheckError::HttpError(msg)
            }
            other => ReleaseCheckError::Net(other),
        })?;
    let _ = stream.shutdown().await;
    Ok(RawHttpResp {
        status: resp.status,
        headers: resp.headers,
        body: resp.body,
    })
}

pub(crate) async fn write_all_stream(
    stream: &mut dyn TransportStream,
    mut data: &[u8],
) -> Result<(), NetError> {
    while !data.is_empty() {
        let n = stream.write(data).await?;
        if n == 0 {
            return Err(NetError::BrokenPipe);
        }
        let (_, rest) = data.split_at(n);
        data = rest;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer as _, SigningKey};

    use super::*;

    fn sample_manifest_bytes() -> Vec<u8> {
        let manifest = ReleaseManifest {
            version: "0.2.0".to_owned(),
            tag: "v0.2.0".to_owned(),
            published_at: "2026-12-05T00:00:00Z".to_owned(),
            seq: None,
            expires_at: None,
            artifacts: vec![ReleaseArtifact {
                target: "x86_64-unknown-linux-gnu".to_owned(),
                filename: "diskrete-v0.2.0-x86_64-unknown-linux-gnu.tar.gz".to_owned(),
                sha256: "a".repeat(64),
                size_bytes: 1234,
            }],
        };
        match serde_json::to_vec_pretty(&manifest) {
            Ok(bytes) => bytes,
            Err(e) => panic!("serialize test manifest: {e}"),
        }
    }

    #[test]
    fn pinned_root_key_fails_closed_when_missing_empty_or_zero() {
        assert!(matches!(
            parse_pinned_root_verifying_key(None),
            Err(ReleaseCheckError::PinnedRootKeyUnconfigured)
        ));
        assert!(matches!(
            parse_pinned_root_verifying_key(Some("")),
            Err(ReleaseCheckError::PinnedRootKeyUnconfigured)
        ));
        assert!(matches!(
            parse_pinned_root_verifying_key(Some("   \t")),
            Err(ReleaseCheckError::PinnedRootKeyUnconfigured)
        ));
        let zero_hex = "00".repeat(32);
        assert!(matches!(
            parse_pinned_root_verifying_key(Some(&zero_hex)),
            Err(ReleaseCheckError::InvalidPublicKey(_))
        ));

        let manifest_bytes = sample_manifest_bytes();
        let opts = ReleaseCheckOptions {
            current_version: "0.1.0".to_owned(),
            allow_downgrade: false,
            ..ReleaseCheckOptions::default()
        };
        if PINNED_RELEASE_ROOT_PUBKEY_HEX.is_none() {
            assert!(matches!(
                verify_release_bytes_with_pinned_root(&manifest_bytes, &[], None, None, &opts),
                Err(ReleaseCheckError::PinnedRootKeyUnconfigured)
            ));
        }
    }

    #[test]
    fn pinned_root_verifier_rejects_missing_or_invalid_signatures_and_accepts_valid() {
        let signing_key = SigningKey::from_bytes(&[0x42_u8; 32]);
        let pub_hex = hex_encode(signing_key.verifying_key().as_bytes());
        let wrong_signing_key = SigningKey::from_bytes(&[0x99_u8; 32]);
        let manifest_bytes = sample_manifest_bytes();
        let opts = ReleaseCheckOptions {
            current_version: "0.1.0".to_owned(),
            allow_downgrade: false,
            ..ReleaseCheckOptions::default()
        };

        // Empty / missing signature fails closed.
        assert!(matches!(
            verify_signed_manifest_with_pinned_key(&manifest_bytes, b"", Some(&pub_hex), &opts),
            Err(ReleaseCheckError::InvalidSignature(_))
        ));

        // Corrupt signature fails closed.
        assert!(matches!(
            verify_signed_manifest_with_pinned_key(
                &manifest_bytes,
                &[0_u8; 64],
                Some(&pub_hex),
                &opts
            ),
            Err(ReleaseCheckError::SignatureVerificationFailed)
        ));

        // Signature from a different key fails closed.
        let wrong_sig = wrong_signing_key.sign(&manifest_bytes);
        assert!(matches!(
            verify_signed_manifest_with_pinned_key(
                &manifest_bytes,
                &wrong_sig.to_bytes(),
                Some(&pub_hex),
                &opts,
            ),
            Err(ReleaseCheckError::SignatureVerificationFailed)
        ));

        // Valid signature from pinned key succeeds.
        let valid_sig = signing_key.sign(&manifest_bytes);
        let parsed = match verify_signed_manifest_with_pinned_key(
            &manifest_bytes,
            hex_encode(&valid_sig.to_bytes()).as_bytes(),
            Some(&pub_hex),
            &opts,
        ) {
            Ok(m) => m,
            Err(e) => panic!("valid pinned signature must succeed: {e}"),
        };
        assert_eq!(parsed.version, "0.2.0");
    }
}
