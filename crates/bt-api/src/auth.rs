//! Authentication, off-thread Argon2id verification, single-use 120s QR pairing,
//! capped per-IP decaying LRU rate limiting, and fail-closed RBAC policy (`bt-api`).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;

use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bt_sim::Clock;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::{Semaphore, watch};
use zeroize::{Zeroize as _, Zeroizing};

use crate::error::{ControlError, fill_random_bytes, hex_encode};
use crate::security::{OverlayAuthority, OverlayTransportKind, normalize_ip};
use crate::{ApiError, RbacScope};

/// Default single-use QR pairing ticket TTL (`120 s`).
pub const DEFAULT_QR_PAIR_TTL_MS: u64 = 120_000;
/// Default issued session/token TTL (`24 h`) when caller omits `ttl_ms`.
pub const DEFAULT_SESSION_TTL_MS: u64 = 24 * 60 * 60 * 1_000;
/// Maximum allowed interactive session cookie TTL (`7 d`).
pub const MAX_INTERACTIVE_SESSION_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1_000;
/// Default max tracked IPs in the capped rate-limiter LRU cache.
pub const DEFAULT_RATE_LIMITER_MAX_IPS: usize = 4_096;
/// Default burst token capacity per IP before `429 RateLimited`.
pub const DEFAULT_RATE_LIMIT_BURST: u64 = 8;
/// Default token refill interval (`10_000 ms` per recovered auth attempt).
pub const DEFAULT_RATE_LIMIT_REFILL_MS: u64 = 10_000;
/// Global failed-auth burst capacity across all source IPs.
pub const DEFAULT_GLOBAL_FAILED_AUTH_BURST: u64 = 64;
/// Global failed-auth refill interval (`2_000 ms` per recovered token).
pub const DEFAULT_GLOBAL_FAILED_AUTH_REFILL_MS: u64 = 2_000;
/// Maximum concurrent `spawn_blocking` Argon2id password verifications before returning `429`.
pub const MAX_CONCURRENT_ARGON2_VERIFICATIONS: usize = 4;
/// Hard ceiling on active non-expired tokens stored in [`AuthStore`] to bound memory usage.
pub const MAX_ACTIVE_TOKENS: usize = 2_048;
/// Burst capacity for invalid bearer/cookie probing attempts per IP before returning `429`.
const FAILED_SECRET_RATE_LIMIT_BURST: u64 = 32;
/// Refill interval for failed bearer/cookie probing tokens per IP.
const FAILED_SECRET_RATE_LIMIT_REFILL_MS: u64 = 5_000;

/// Concrete action gated by the RBAC matrix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApiAction {
    ReadStatus,
    ReadFilesOrStreamInfo,
    StreamRange,
    InspectFile,
    InspectCluster,
    AddTorrent,
    CreateTorrent,
    PauseOrResumeTorrent,
    RecheckTorrent,
    ModifyTorrentOptions,
    RemoveTorrent {
        delete_files: bool,
    },
    ManageTokens,
    CreateQrPairing,
    ModifyNetworkCompartment,
    ModifyHooks,
    ManageAutomation,
    ManageCategories,
    ManageTrackers,
    ManageUpdates,
    /// List the (write-only) secrets vault metadata. `Admin` only.
    ReadSecrets,
    /// Store a secret in the API-managed vault namespace. `Admin` only, and deliberately a
    /// separate action from [`ApiAction::ReadSecrets`] so a scope that is later granted
    /// read access to vault metadata never gains the ability to write secrets with it.
    WriteSecrets,
    ShutdownDaemon,
    LogoutSelf,
}

/// Evaluates whether `scope` is authorized to execute `action`, failing closed
/// with `ApiError::ForbiddenScope` on any privilege escalation attempt.
pub fn check_rbac_scope(
    scope: RbacScope,
    action: ApiAction,
    allow_standard_remote_delete_files: bool,
) -> Result<(), ControlError> {
    let allowed = match (scope, action) {
        (_, ApiAction::LogoutSelf) | (RbacScope::Admin, _) => true,
        (RbacScope::ReadOnly, ApiAction::ReadStatus) => true,
        (RbacScope::StreamOnly, ApiAction::ReadFilesOrStreamInfo | ApiAction::StreamRange) => true,
        (
            RbacScope::StandardRemote,
            ApiAction::ReadStatus
            | ApiAction::ReadFilesOrStreamInfo
            | ApiAction::StreamRange
            | ApiAction::InspectFile
            | ApiAction::InspectCluster
            | ApiAction::AddTorrent
            | ApiAction::CreateTorrent
            | ApiAction::PauseOrResumeTorrent
            | ApiAction::RecheckTorrent
            | ApiAction::ModifyTorrentOptions,
        ) => true,
        (RbacScope::StandardRemote, ApiAction::RemoveTorrent { delete_files }) => {
            !delete_files || allow_standard_remote_delete_files
        }
        (
            RbacScope::DesktopUi,
            ApiAction::ReadStatus
            | ApiAction::ReadFilesOrStreamInfo
            | ApiAction::StreamRange
            | ApiAction::InspectFile
            | ApiAction::InspectCluster
            | ApiAction::AddTorrent
            | ApiAction::CreateTorrent
            | ApiAction::PauseOrResumeTorrent
            | ApiAction::RecheckTorrent
            | ApiAction::ModifyTorrentOptions
            | ApiAction::RemoveTorrent { .. }
            | ApiAction::ModifyNetworkCompartment
            | ApiAction::ManageAutomation
            | ApiAction::ManageCategories
            | ApiAction::ManageTrackers
            | ApiAction::ManageUpdates
            | ApiAction::CreateQrPairing,
        ) => true,
        (
            RbacScope::ArrAutomation,
            ApiAction::ReadStatus
            | ApiAction::ReadFilesOrStreamInfo
            | ApiAction::InspectCluster
            | ApiAction::AddTorrent
            | ApiAction::PauseOrResumeTorrent
            | ApiAction::RecheckTorrent
            | ApiAction::ModifyTorrentOptions
            | ApiAction::ManageCategories
            | ApiAction::RemoveTorrent { .. },
        ) => true,
        _ => false,
    };

    if allowed {
        Ok(())
    } else {
        let required = match action {
            ApiAction::ReadFilesOrStreamInfo | ApiAction::StreamRange
                if scope == RbacScope::ReadOnly =>
            {
                RbacScope::StandardRemote
            }
            ApiAction::InspectFile
            | ApiAction::InspectCluster
            | ApiAction::AddTorrent
            | ApiAction::CreateTorrent
            | ApiAction::PauseOrResumeTorrent
            | ApiAction::RecheckTorrent
            | ApiAction::ModifyTorrentOptions
                if matches!(scope, RbacScope::ReadOnly | RbacScope::StreamOnly) =>
            {
                RbacScope::StandardRemote
            }
            _ => RbacScope::Admin,
        };
        Err(ControlError::Api(ApiError::ForbiddenScope { required }))
    }
}

/// Configuration for the capped LRU per-IP decaying token-bucket rate limiter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateLimitConfig {
    pub max_tracked_ips: usize,
    pub max_tokens: u64,
    pub refill_ms_per_token: u64,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_tracked_ips: DEFAULT_RATE_LIMITER_MAX_IPS,
            max_tokens: DEFAULT_RATE_LIMIT_BURST,
            refill_ms_per_token: DEFAULT_RATE_LIMIT_REFILL_MS,
        }
    }
}

#[derive(Clone, Debug)]
struct IpBucket {
    tokens: u64,
    last_refill_ms: u64,
    seq: u64,
}

impl IpBucket {
    fn refill(&mut self, now_ms: u64, max_tokens: u64, refill_ms_per_token: u64) {
        let elapsed = now_ms.saturating_sub(self.last_refill_ms);
        let recovered = elapsed.checked_div(refill_ms_per_token).unwrap_or(0);
        if recovered > 0 {
            self.tokens = self.tokens.saturating_add(recovered).min(max_tokens);
            let consumed_ms = recovered.saturating_mul(refill_ms_per_token);
            self.last_refill_ms = self.last_refill_ms.saturating_add(consumed_ms);
        }
    }

    fn effective_tokens(&self, now_ms: u64, max_tokens: u64, refill_ms_per_token: u64) -> u64 {
        let elapsed = now_ms.saturating_sub(self.last_refill_ms);
        let recovered = elapsed.checked_div(refill_ms_per_token).unwrap_or(0);
        self.tokens.saturating_add(recovered).min(max_tokens)
    }
}

/// Normalizes rate-limiter keys, collapsing IPv6 hosts onto their `/64` prefix so
/// single-link SLAAC address rotation cannot evade per-client limits.
const fn rate_limit_bucket_ip(ip: IpAddr) -> IpAddr {
    match normalize_ip(ip) {
        IpAddr::V6(v6) => {
            let [s0, s1, s2, s3, ..] = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s0, s1, s2, s3, 0, 0, 0, 0))
        }
        v4 @ IpAddr::V4(_) => v4,
    }
}

#[derive(Debug)]
struct RateLimiterInner {
    buckets: HashMap<IpAddr, IpBucket>,
    lru: VecDeque<(IpAddr, u64)>,
    next_seq: u64,
    global_failed: IpBucket,
}

/// Capped-memory LRU per-IP (`/64` for IPv6) decaying token bucket + global failed-auth bucket.
pub struct IpRateLimiter {
    cfg: RateLimitConfig,
    clock: Arc<dyn Clock>,
    inner: Mutex<RateLimiterInner>,
}

impl IpRateLimiter {
    /// Creates a new capped per-IP rate limiter using `clock`.
    #[must_use]
    pub fn new(cfg: RateLimitConfig, clock: Arc<dyn Clock>) -> Self {
        let initial_ms = clock.now_ms();
        Self {
            cfg: RateLimitConfig {
                max_tracked_ips: cfg.max_tracked_ips.max(1),
                max_tokens: cfg.max_tokens.max(1),
                refill_ms_per_token: cfg.refill_ms_per_token.max(1),
            },
            clock,
            inner: Mutex::new(RateLimiterInner {
                buckets: HashMap::new(),
                lru: VecDeque::new(),
                next_seq: 1,
                global_failed: IpBucket {
                    tokens: DEFAULT_GLOBAL_FAILED_AUTH_BURST,
                    last_refill_ms: initial_ms,
                    seq: 0,
                },
            }),
        }
    }

    /// Consumes 1 token for `ip` (bucketed on `/64` for IPv6) and enforces the global
    /// failed-auth cap, or returns `ApiError::RateLimited` (`429`).
    pub fn check_and_consume(&self, ip: IpAddr) -> Result<(), ControlError> {
        let bucket_ip = rate_limit_bucket_ip(ip);
        let now_ms = self.clock.now_ms();
        let mut guard = self.inner.lock();

        guard.global_failed.refill(
            now_ms,
            DEFAULT_GLOBAL_FAILED_AUTH_BURST,
            DEFAULT_GLOBAL_FAILED_AUTH_REFILL_MS,
        );
        if guard.global_failed.tokens == 0 {
            return Err(ControlError::Api(ApiError::RateLimited));
        }

        let seq = guard.next_seq;
        guard.next_seq = guard.next_seq.saturating_add(1);

        if guard.buckets.contains_key(&bucket_ip) {
            let exhausted = if let Some(bucket) = guard.buckets.get_mut(&bucket_ip) {
                bucket.refill(now_ms, self.cfg.max_tokens, self.cfg.refill_ms_per_token);
                bucket.seq = seq;
                if bucket.tokens == 0 {
                    true
                } else {
                    bucket.tokens = bucket.tokens.saturating_sub(1);
                    false
                }
            } else {
                false
            };
            guard.lru.push_back((bucket_ip, seq));
            compact_lru_if_needed(&mut guard, self.cfg.max_tracked_ips);
            if exhausted {
                return Err(ControlError::Api(ApiError::RateLimited));
            }
            return Ok(());
        }

        if guard.buckets.len() >= self.cfg.max_tracked_ips {
            let mut preserved_exhausted = Vec::new();
            while let Some((old_ip, old_seq)) = guard.lru.pop_front() {
                let is_current = guard.buckets.get(&old_ip).is_some_and(|b| b.seq == old_seq);
                if !is_current {
                    continue;
                }
                let is_exhausted = guard.buckets.get(&old_ip).is_some_and(|b| {
                    b.effective_tokens(now_ms, self.cfg.max_tokens, self.cfg.refill_ms_per_token)
                        == 0
                });
                if is_exhausted {
                    preserved_exhausted.push((old_ip, old_seq));
                    continue;
                }
                guard.buckets.remove(&old_ip);
                break;
            }
            for item in preserved_exhausted.into_iter().rev() {
                guard.lru.push_front(item);
            }
            if guard.buckets.len() >= self.cfg.max_tracked_ips {
                return Err(ControlError::Api(ApiError::RateLimited));
            }
        }

        let initial_after_consume = self.cfg.max_tokens.saturating_sub(1);
        guard.buckets.insert(
            bucket_ip,
            IpBucket {
                tokens: initial_after_consume,
                last_refill_ms: now_ms,
                seq,
            },
        );
        guard.lru.push_back((bucket_ip, seq));
        compact_lru_if_needed(&mut guard, self.cfg.max_tracked_ips);
        Ok(())
    }

    /// Returns `true` if `client_ip` is currently exhausted without consuming a token.
    #[must_use]
    pub fn is_ip_exhausted(&self, client_ip: IpAddr) -> bool {
        let bucket_ip = rate_limit_bucket_ip(client_ip);
        let now_ms = self.clock.now_ms();
        let guard = self.inner.lock();
        if guard.global_failed.effective_tokens(
            now_ms,
            DEFAULT_GLOBAL_FAILED_AUTH_BURST,
            DEFAULT_GLOBAL_FAILED_AUTH_REFILL_MS,
        ) == 0
        {
            return true;
        }
        guard.buckets.get(&bucket_ip).is_some_and(|b| {
            b.effective_tokens(now_ms, self.cfg.max_tokens, self.cfg.refill_ms_per_token) == 0
        })
    }

    /// Consumes 1 token from the global failed-auth bucket.
    pub fn record_failed_auth(&self) {
        let now_ms = self.clock.now_ms();
        let mut guard = self.inner.lock();
        guard.global_failed.refill(
            now_ms,
            DEFAULT_GLOBAL_FAILED_AUTH_BURST,
            DEFAULT_GLOBAL_FAILED_AUTH_REFILL_MS,
        );
        guard.global_failed.tokens = guard.global_failed.tokens.saturating_sub(1);
    }

    /// Returns the remaining global failed-auth tokens before global `429` kicks in.
    #[must_use]
    pub fn remaining_global_failed_tokens(&self) -> u64 {
        let now_ms = self.clock.now_ms();
        let mut guard = self.inner.lock();
        guard.global_failed.refill(
            now_ms,
            DEFAULT_GLOBAL_FAILED_AUTH_BURST,
            DEFAULT_GLOBAL_FAILED_AUTH_REFILL_MS,
        );
        guard.global_failed.tokens
    }

    /// Number of IP buckets currently retained (bounded by `max_tracked_ips`).
    #[must_use]
    pub fn tracked_ip_count(&self) -> usize {
        self.inner.lock().buckets.len()
    }
}

fn compact_lru_if_needed(inner: &mut RateLimiterInner, max_ips: usize) {
    if inner.lru.len() <= max_ips.saturating_mul(4) {
        return;
    }
    let mut active: Vec<(IpAddr, u64)> = inner.buckets.iter().map(|(&ip, b)| (ip, b.seq)).collect();
    active.sort_unstable_by_key(|&(_, seq)| seq);
    inner.lru.clear();
    inner.lru.extend(active);
}

/// Zeroizing PHC Argon2id password hash wrapper.
#[derive(Clone)]
pub struct PasswordRecord {
    phc: Zeroizing<String>,
    pub scope: RbacScope,
}

impl std::fmt::Debug for PasswordRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordRecord")
            .field("scope", &self.scope)
            .field("phc", &"<redacted-argon2id>")
            .finish()
    }
}

impl PasswordRecord {
    /// Parses a precomputed Argon2id PHC string (`$argon2id$...`).
    pub fn from_phc(phc: impl Into<String>, scope: RbacScope) -> Result<Self, ControlError> {
        let s: String = phc.into();
        let parsed = PasswordHash::new(&s)
            .map_err(|e| ControlError::BadRequest(format!("invalid Argon2id PHC string: {e}")))?;
        if parsed.algorithm.as_str() != "argon2id" {
            return Err(ControlError::BadRequest(format!(
                "unsupported password algorithm '{}': strictly require argon2id",
                parsed.algorithm
            )));
        }
        Ok(Self {
            phc: Zeroizing::new(s),
            scope,
        })
    }

    /// Hashes `secret` with Argon2id on a blocking worker thread (`tokio::task::spawn_blocking`).
    pub async fn hash_off_thread(secret: String, scope: RbacScope) -> Result<Self, ControlError> {
        let secret_z = Zeroizing::new(secret);
        let phc = tokio::task::spawn_blocking(move || -> Result<Zeroizing<String>, String> {
            let hasher = Argon2::default();
            let hash = hasher
                .hash_password(secret_z.as_bytes())
                .map_err(|e| format!("Argon2id hash failed: {e}"))?;
            Ok(Zeroizing::new(hash.to_string()))
        })
        .await
        .map_err(|e| ControlError::Internal(format!("Argon2id worker panicked: {e}")))?
        .map_err(ControlError::Internal)?;

        Ok(Self { phc, scope })
    }

    /// Verifies `candidate` against stored Argon2id PHC hash off the async executor
    /// via `tokio::task::spawn_blocking`.
    pub async fn verify_off_thread(&self, candidate: String) -> Result<bool, ControlError> {
        let candidate_z = Zeroizing::new(candidate);
        let stored = Zeroizing::new(self.phc.as_str().to_owned());
        tokio::task::spawn_blocking(move || -> Result<bool, String> {
            let parsed = PasswordHash::new(stored.as_str())
                .map_err(|e| format!("stored hash parse error: {e}"))?;
            Ok(Argon2::default()
                .verify_password(candidate_z.as_bytes(), &parsed)
                .is_ok())
        })
        .await
        .map_err(|e| ControlError::Internal(format!("Argon2id verify worker panicked: {e}")))?
        .map_err(ControlError::Internal)
    }
}

/// Secondary pairing endpoint URL embedded alongside the primary LAN QR link.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlternatePairingEndpoint {
    pub label: String,
    pub kind: OverlayTransportKind,
    pub authority: String,
    pub pairing_url: String,
}

/// Issued QR pairing challenge + full URL (`https://<lan-ip>:<port>/pair?fp=<cert-sha256>#<code>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QrPairingTicket {
    pub ticket_id: String,
    pub code: String,
    pub scope: RbacScope,
    pub expires_at_ms: u64,
    pub pairing_url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternate_endpoints: Vec<AlternatePairingEndpoint>,
}

#[derive(Clone)]
struct PendingPair {
    ticket_id: String,
    code_sha256: Zeroizing<[u8; 32]>,
    scope: RbacScope,
    expires_at_ms: u64,
}

/// Credential minted after successful login, QR pairing, or admin token creation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IssuedCredential {
    pub token_id: String,
    pub raw_token: String,
    pub cookie_value: String,
    pub scope: RbacScope,
    pub expires_at_ms: Option<u64>,
}

/// Public token metadata (zero raw secrets returned on list/inspect).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenMetadata {
    pub token_id: String,
    pub scope: RbacScope,
    pub expires_at_ms: Option<u64>,
    pub is_cookie_session: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokenChannel {
    /// Non-cookie API bearer token (valid as `Authorization: Bearer`, never as a session cookie).
    BearerOnly,
    /// Interactive `/api/v1` session credential (valid as `Cookie: bt_session=` or `/api/v1` Bearer, never as `/api/v2` `SID=`).
    V1Session,
    /// Dedicated `/api/v2` qBittorrent compatibility cookie (valid ONLY as `Cookie: SID=` on `/api/v2/*`).
    QbtSidCookie,
}

#[derive(Clone)]
struct StoredToken {
    token_id: String,
    secret_sha256: Zeroizing<[u8; 32]>,
    scope: RbacScope,
    created_at_ms: u64,
    expires_at_ms: Option<u64>,
    channel: TokenChannel,
}

#[derive(Clone)]
struct QbtLoginCredential {
    username: String,
    password: PasswordRecord,
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Authenticated caller context resolved per request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthContext {
    pub scope: RbacScope,
    pub via_cookie: bool,
    pub is_local_ipc: bool,
    pub token_id: Option<String>,
}

#[derive(Default)]
struct TokenMaps {
    by_id: HashMap<String, StoredToken>,
    by_hash: HashMap<[u8; 32], String>,
}

/// Thread-safe authentication, QR pairing, and token store.
pub struct AuthStore {
    clock: Arc<dyn Clock>,
    qr_ttl_ms: u64,
    password_record: Mutex<Option<PasswordRecord>>,
    qbt_credential: Mutex<Option<QbtLoginCredential>>,
    pending_pairs: Mutex<Vec<PendingPair>>,
    tokens: Mutex<TokenMaps>,
    rate_limiter: IpRateLimiter,
    failed_secret_limiter: IpRateLimiter,
    argon2_semaphore: Arc<Semaphore>,
    revocation_tx: watch::Sender<u64>,
}

fn hash_secret_sha256(bytes: &[u8]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(Sha256::digest(bytes).into())
}

/// Generates a cryptographically random URL-safe bearer token (256 bits of entropy).
pub fn generate_random_token() -> Result<String, ControlError> {
    let mut raw_secret = Zeroizing::new([0_u8; 32]);
    fill_random_bytes(raw_secret.as_mut())?;
    Ok(URL_SAFE_NO_PAD.encode(*raw_secret))
}

impl AuthStore {
    /// Creates an empty `AuthStore` using `clock` and `rate_limit_cfg`.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, rate_limit_cfg: RateLimitConfig) -> Self {
        let (revocation_tx, _) = watch::channel(0_u64);
        let failed_secret_cfg = RateLimitConfig {
            max_tracked_ips: rate_limit_cfg.max_tracked_ips,
            max_tokens: FAILED_SECRET_RATE_LIMIT_BURST,
            refill_ms_per_token: FAILED_SECRET_RATE_LIMIT_REFILL_MS,
        };
        Self {
            rate_limiter: IpRateLimiter::new(rate_limit_cfg, Arc::clone(&clock)),
            failed_secret_limiter: IpRateLimiter::new(failed_secret_cfg, Arc::clone(&clock)),
            clock,
            qr_ttl_ms: DEFAULT_QR_PAIR_TTL_MS,
            password_record: Mutex::new(None),
            qbt_credential: Mutex::new(None),
            pending_pairs: Mutex::new(Vec::new()),
            tokens: Mutex::new(TokenMaps::default()),
            argon2_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_ARGON2_VERIFICATIONS)),
            revocation_tx,
        }
    }

    /// Overrides the single-use QR ticket TTL (default `120_000 ms`).
    pub fn set_qr_ttl_ms(&mut self, ttl_ms: u64) {
        self.qr_ttl_ms = ttl_ms.max(1);
    }

    /// Configures or updates the Argon2id remote login password record.
    pub fn set_password_record(&self, rec: PasswordRecord) {
        *self.password_record.lock() = Some(rec);
    }

    /// Configures dedicated credentials for the opt-in qBittorrent Web API v2 adapter.
    ///
    /// Rejects empty or oversized usernames and non-[`RbacScope::ArrAutomation`] records so
    /// `/api/v2/auth/login` can never mint an `Admin` or `DesktopUi` session.
    pub fn set_qbt_password_record(
        &self,
        username: impl Into<String>,
        rec: PasswordRecord,
    ) -> Result<(), ControlError> {
        let username = username.into();
        let trimmed = username.trim();
        if trimmed.is_empty() || trimmed.len() > 128 {
            return Err(ControlError::BadRequest(
                "qBittorrent compatibility username must be 1..=128 bytes".to_owned(),
            ));
        }
        if rec.scope != RbacScope::ArrAutomation {
            return Err(ControlError::Api(ApiError::ForbiddenScope {
                required: RbacScope::ArrAutomation,
            }));
        }
        *self.qbt_credential.lock() = Some(QbtLoginCredential {
            username: trimmed.to_owned(),
            password: rec,
        });
        Ok(())
    }

    /// Authenticates `/api/v2/auth/login` and mints an [`RbacScope::ArrAutomation`] `SID` cookie.
    pub async fn authenticate_qbt_login(
        &self,
        username: &str,
        password: String,
        ttl_ms: Option<u64>,
        secure_cookie: bool,
    ) -> Result<IssuedCredential, ControlError> {
        let mut password_z = Zeroizing::new(password);
        if username.is_empty()
            || username.len() > 128
            || password_z.is_empty()
            || password_z.len() > 256
        {
            self.rate_limiter.record_failed_auth();
            return Err(ControlError::Api(ApiError::Unauthorized));
        }

        let cred_opt = self.qbt_credential.lock().clone();
        if let Some(ref cred) = cred_opt {
            let _permit = self
                .argon2_semaphore
                .try_acquire()
                .map_err(|_| ControlError::Api(ApiError::RateLimited))?;
            let ok_user = ct_eq_str(username, &cred.username);
            let fallback_auth = if ok_user {
                self.authenticate_secret(Some(password_z.as_str()), None)
            } else {
                Err(ControlError::Api(ApiError::Unauthorized))
            };
            let ok_pw = cred
                .password
                .verify_off_thread(core::mem::take(&mut *password_z))
                .await?;
            if ok_user && ok_pw {
                return self.mint_qbt_sid_credential(ttl_ms, secure_cookie);
            }
            if ok_user
                && let Ok(ctx) = fallback_auth
                && ctx.scope == RbacScope::ArrAutomation
            {
                return self.mint_qbt_sid_credential(ttl_ms, secure_cookie);
            }
            self.rate_limiter.record_failed_auth();
            return Err(ControlError::Api(ApiError::Unauthorized));
        }

        if ct_eq_str(username, "diskrete")
            && let Ok(ctx) = self.authenticate_secret(Some(password_z.as_str()), None)
            && ctx.scope == RbacScope::ArrAutomation
        {
            return self.mint_qbt_sid_credential(ttl_ms, secure_cookie);
        }

        self.rate_limiter.record_failed_auth();
        Err(ControlError::Api(ApiError::Unauthorized))
    }

    fn mint_qbt_sid_credential(
        &self,
        ttl_ms: Option<u64>,
        secure_cookie: bool,
    ) -> Result<IssuedCredential, ControlError> {
        let raw_token = generate_random_token()?;
        let now_ms = self.clock.now_ms();
        let effective_ttl_ms = ttl_ms
            .unwrap_or(DEFAULT_SESSION_TTL_MS)
            .clamp(1, MAX_INTERACTIVE_SESSION_TTL_MS);
        let expires_at_ms = Some(now_ms.saturating_add(effective_ttl_ms));
        let token_id = self.insert_stored_token(
            RbacScope::ArrAutomation,
            &raw_token,
            expires_at_ms,
            TokenChannel::QbtSidCookie,
        )?;
        let max_age_secs = effective_ttl_ms.checked_div(1_000).unwrap_or(0).max(1);
        let secure_attr = if secure_cookie { "Secure; " } else { "" };
        let cookie_value = format!(
            "SID={raw_token}; HttpOnly; SameSite=Strict; {secure_attr}Path=/; Max-Age={max_age_secs}"
        );
        Ok(IssuedCredential {
            token_id,
            raw_token,
            cookie_value,
            scope: RbacScope::ArrAutomation,
            expires_at_ms,
        })
    }

    /// Checks & consumes 1 auth attempt from the per-IP LRU rate limiter (`429 RateLimited`).
    pub fn enforce_auth_rate_limit(&self, client_ip: IpAddr) -> Result<(), ControlError> {
        self.rate_limiter.check_and_consume(client_ip)
    }

    /// Rejects requests from an IP currently throttled for repeated invalid bearer/cookie probing.
    pub fn check_failed_secret_rate_limit(&self, client_ip: IpAddr) -> Result<(), ControlError> {
        if self.failed_secret_limiter.is_ip_exhausted(client_ip) {
            return Err(ControlError::Api(ApiError::RateLimited));
        }
        Ok(())
    }

    /// Records a failed bearer/cookie authentication attempt for `client_ip`, returning
    /// `429 RateLimited` once the per-IP probing burst is exhausted.
    pub fn record_failed_secret_auth(&self, client_ip: IpAddr) -> Result<(), ControlError> {
        self.failed_secret_limiter.record_failed_auth();
        self.failed_secret_limiter.check_and_consume(client_ip)
    }

    /// Accesses the internal rate limiter telemetry.
    #[must_use]
    pub const fn rate_limiter(&self) -> &IpRateLimiter {
        &self.rate_limiter
    }

    /// Verifies `password` off-thread using Argon2id (bounded to `4` concurrent verifications)
    /// and mints a scoped session credential on match.
    pub async fn authenticate_password(
        &self,
        password: String,
        ttl_ms: Option<u64>,
    ) -> Result<IssuedCredential, ControlError> {
        let mut password_z = Zeroizing::new(password);
        let _permit = self
            .argon2_semaphore
            .try_acquire()
            .map_err(|_| ControlError::Api(ApiError::RateLimited))?;
        let Some(rec) = self.password_record.lock().clone() else {
            self.rate_limiter.record_failed_auth();
            return Err(ControlError::Api(ApiError::Unauthorized));
        };
        if !rec
            .verify_off_thread(core::mem::take(&mut *password_z))
            .await?
        {
            self.rate_limiter.record_failed_auth();
            return Err(ControlError::Api(ApiError::Unauthorized));
        }
        self.mint_credential(rec.scope, true, ttl_ms)
    }

    /// Generates a fresh 120s single-use QR pairing challenge URL:
    /// `https://<lan-ip>:<port>/pair?fp=<cert-sha256>#<code>`.
    pub fn create_qr_pairing(
        &self,
        lan_authority: &str,
        cert_spki_sha256_hex: &str,
        scope: RbacScope,
    ) -> Result<QrPairingTicket, ControlError> {
        self.create_qr_pairing_with_overlays(lan_authority, &[], cert_spki_sha256_hex, scope)
    }

    /// Generates a fresh 120s single-use QR pairing challenge URL plus alternate overlay
    /// endpoints (Tailscale / WireGuard) bound to the same one-time code and TLS SPKI pin.
    pub fn create_qr_pairing_with_overlays(
        &self,
        lan_authority: &str,
        overlays: &[OverlayAuthority],
        cert_spki_sha256_hex: &str,
        scope: RbacScope,
    ) -> Result<QrPairingTicket, ControlError> {
        let mut raw_code = Zeroizing::new([0_u8; 32]);
        let mut raw_id = [0_u8; 12];
        fill_random_bytes(raw_code.as_mut())?;
        fill_random_bytes(&mut raw_id)?;

        let code = URL_SAFE_NO_PAD.encode(*raw_code);
        let ticket_id = hex_encode(&raw_id);
        let code_sha256 = hash_secret_sha256(code.as_bytes());
        let now_ms = self.clock.now_ms();
        let expires_at_ms = now_ms.saturating_add(self.qr_ttl_ms);

        let pairing_url = format!("https://{lan_authority}/pair?fp={cert_spki_sha256_hex}#{code}");
        let alternate_endpoints = overlays
            .iter()
            .map(|ov| AlternatePairingEndpoint {
                label: ov.label.clone(),
                kind: ov.kind,
                authority: ov.authority.clone(),
                pairing_url: format!(
                    "https://{}/pair?fp={cert_spki_sha256_hex}#{code}",
                    ov.authority
                ),
            })
            .collect();

        let mut pairs = self.pending_pairs.lock();
        pairs.retain(|p| p.expires_at_ms > now_ms);
        if pairs.len() >= 64 {
            pairs.remove(0);
        }
        pairs.push(PendingPair {
            ticket_id: ticket_id.clone(),
            code_sha256,
            scope,
            expires_at_ms,
        });

        Ok(QrPairingTicket {
            ticket_id,
            code,
            scope,
            expires_at_ms,
            pairing_url,
            alternate_endpoints,
        })
    }

    /// Atomically redeems a single-use QR pairing `code` within its 120s validity window.
    ///
    /// Both expired tickets and replay attempts strictly fail closed.
    pub fn redeem_qr_pairing(
        &self,
        code: &str,
        ttl_ms: Option<u64>,
    ) -> Result<IssuedCredential, ControlError> {
        if code.is_empty() || code.len() > 256 {
            self.rate_limiter.record_failed_auth();
            return Err(ControlError::PairingInvalidOrExpired);
        }
        let now_ms = self.clock.now_ms();
        let candidate_hash = hash_secret_sha256(code.as_bytes());

        let matched = {
            let mut pairs = self.pending_pairs.lock();
            let mut found_idx: Option<usize> = None;
            for (idx, p) in pairs.iter().enumerate() {
                if bool::from(p.code_sha256.ct_eq(&*candidate_hash)) {
                    found_idx = Some(idx);
                    break;
                }
            }
            let matched = found_idx.map(|idx| pairs.swap_remove(idx));
            pairs.retain(|p| p.expires_at_ms > now_ms);
            matched
        };

        let Some(ticket) = matched else {
            self.rate_limiter.record_failed_auth();
            return Err(ControlError::PairingInvalidOrExpired);
        };
        if now_ms >= ticket.expires_at_ms {
            self.rate_limiter.record_failed_auth();
            return Err(ControlError::PairingInvalidOrExpired);
        }

        let _ = ticket.ticket_id;
        self.mint_credential(ticket.scope, true, ttl_ms)
    }

    /// Mints a new Bearer token / HttpOnly cookie credential whose raw secret is returned once.
    ///
    /// Enforces a finite server-side TTL (default `24 h`; interactive cookie sessions capped at `7 d`)
    /// and includes `Max-Age` on `bt_session` cookies.
    pub fn mint_credential(
        &self,
        scope: RbacScope,
        is_cookie_session: bool,
        ttl_ms: Option<u64>,
    ) -> Result<IssuedCredential, ControlError> {
        let raw_token = generate_random_token()?;
        let now_ms = self.clock.now_ms();
        let base_ttl = ttl_ms.unwrap_or(DEFAULT_SESSION_TTL_MS).max(1);
        let effective_ttl_ms = if is_cookie_session {
            base_ttl.min(MAX_INTERACTIVE_SESSION_TTL_MS)
        } else {
            base_ttl
        };
        let expires_at_ms = Some(now_ms.saturating_add(effective_ttl_ms));
        let channel = if is_cookie_session {
            TokenChannel::V1Session
        } else {
            TokenChannel::BearerOnly
        };
        let token_id = self.insert_stored_token(scope, &raw_token, expires_at_ms, channel)?;

        let max_age_secs = effective_ttl_ms.checked_div(1_000).unwrap_or(0).max(1);
        let cookie_value = if is_cookie_session {
            format!(
                "bt_session={raw_token}; HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age={max_age_secs}"
            )
        } else {
            String::new()
        };

        Ok(IssuedCredential {
            token_id,
            raw_token,
            cookie_value,
            scope,
            expires_at_ms,
        })
    }

    /// Registers an externally supplied bootstrap bearer token with no fixed expiry, returning
    /// its assigned `token_id`.
    ///
    /// Used by the multi-process supervisor and daemon bootstrap path so each role holds only the
    /// least-privilege credential it needs. Rejects empty or oversized secrets.
    pub fn register_bootstrap_token(
        &self,
        scope: RbacScope,
        raw_token: &str,
    ) -> Result<String, ControlError> {
        if raw_token.is_empty() || raw_token.len() > 256 {
            return Err(ControlError::BadRequest(
                "bootstrap token length must be between 1 and 256 bytes".to_owned(),
            ));
        }
        self.insert_stored_token(scope, raw_token, None, TokenChannel::BearerOnly)
    }

    fn insert_stored_token(
        &self,
        scope: RbacScope,
        raw_token: &str,
        expires_at_ms: Option<u64>,
        channel: TokenChannel,
    ) -> Result<String, ControlError> {
        let mut raw_id = [0_u8; 12];
        fill_random_bytes(&mut raw_id)?;
        let token_id = hex_encode(&raw_id);
        let secret_sha256 = hash_secret_sha256(raw_token.as_bytes());
        let now = self.clock.now_ms();

        let mut guard = self.tokens.lock();
        if let Some(prev_tid) = guard.by_hash.remove(&*secret_sha256) {
            guard.by_id.remove(&prev_tid);
        }
        if guard.by_id.len() >= 1024 {
            guard
                .by_id
                .retain(|_, t| t.expires_at_ms.is_none_or(|exp| exp > now));
            let active_ids = &guard.by_id;
            let mut stale_hashes = Vec::new();
            for (&h, tid) in &guard.by_hash {
                if !active_ids.contains_key(tid) {
                    stale_hashes.push(h);
                }
            }
            for mut h in stale_hashes {
                guard.by_hash.remove(&h);
                h.zeroize();
            }
        }
        if guard.by_id.len() >= MAX_ACTIVE_TOKENS {
            // Evict the oldest finite-TTL cookie session first to bound memory without dropping
            // long-lived bootstrap tokens; fail closed with 429 if no cookie sessions remain.
            let oldest_cookie_id = guard
                .by_id
                .values()
                .filter(|t| {
                    t.expires_at_ms.is_some()
                        && matches!(
                            t.channel,
                            TokenChannel::V1Session | TokenChannel::QbtSidCookie
                        )
                })
                .min_by_key(|t| (t.created_at_ms, t.token_id.as_str()))
                .map(|t| t.token_id.clone());
            if let Some(evict_id) = oldest_cookie_id {
                if let Some(removed) = guard.by_id.remove(&evict_id) {
                    guard.by_hash.remove(&*removed.secret_sha256);
                }
            } else {
                return Err(ControlError::Api(ApiError::RateLimited));
            }
        }
        guard.by_hash.insert(*secret_sha256, token_id.clone());
        guard.by_id.insert(
            token_id.clone(),
            StoredToken {
                token_id: token_id.clone(),
                secret_sha256,
                scope,
                created_at_ms: now,
                expires_at_ms,
                channel,
            },
        );
        Ok(token_id)
    }

    /// Lists active token metadata without exposing secrets.
    #[must_use]
    pub fn list_tokens(&self) -> Vec<TokenMetadata> {
        let now_ms = self.clock.now_ms();
        self.tokens
            .lock()
            .by_id
            .values()
            .filter(|t| t.expires_at_ms.is_none_or(|exp| exp > now_ms))
            .map(|t| TokenMetadata {
                token_id: t.token_id.clone(),
                scope: t.scope,
                expires_at_ms: t.expires_at_ms,
                is_cookie_session: matches!(
                    t.channel,
                    TokenChannel::V1Session | TokenChannel::QbtSidCookie
                ),
            })
            .collect()
    }

    /// Revokes a token by `token_id`, returning `true` if found and notifying active streams.
    pub fn revoke_token(&self, token_id: &str) -> bool {
        let removed = {
            let mut guard = self.tokens.lock();
            if let Some(entry) = guard.by_id.remove(token_id) {
                guard.by_hash.remove(&*entry.secret_sha256);
                true
            } else {
                false
            }
        };
        if removed {
            self.revocation_tx
                .send_modify(|gen_num| *gen_num = gen_num.saturating_add(1));
        }
        removed
    }

    /// Subscribes to token revocation notifications so long-lived streams terminate promptly.
    #[must_use]
    pub fn subscribe_revocations(&self) -> watch::Receiver<u64> {
        self.revocation_tx.subscribe()
    }

    /// Returns the expiration timestamp (ms) for `token_id`, if present and bounded.
    #[must_use]
    pub fn token_expires_at_ms(&self, token_id: Option<&str>) -> Option<u64> {
        let tid = token_id?;
        self.tokens
            .lock()
            .by_id
            .get(tid)
            .and_then(|e| e.expires_at_ms)
    }

    /// Verifies that an already-authenticated `token_id` has not been revoked or expired.
    #[must_use]
    pub fn is_token_active(&self, token_id: Option<&str>) -> bool {
        let Some(tid) = token_id else {
            return true;
        };
        let now_ms = self.clock.now_ms();
        let mut guard = self.tokens.lock();
        let Some(entry) = guard.by_id.get(tid) else {
            return false;
        };
        if entry.expires_at_ms.is_some_and(|exp| now_ms >= exp) {
            if let Some(removed) = guard.by_id.remove(tid) {
                guard.by_hash.remove(&*removed.secret_sha256);
            }
            return false;
        }
        true
    }

    /// $O(1)$ SHA-256 indexed + constant-time verified credential lookup for
    /// `Authorization: Bearer ...` and/or `Cookie: bt_session=...` on `/api/v1/*`.
    ///
    /// Strictly rejects `/api/v2` `SID=` cookies and rejects non-cookie bearer tokens presented
    /// inside `Cookie: bt_session=`.
    pub fn authenticate_secret(
        &self,
        bearer: Option<&str>,
        session_cookie: Option<&str>,
    ) -> Result<AuthContext, ControlError> {
        self.authenticate_secret_inner(bearer, session_cookie, false)
    }

    /// $O(1)$ SHA-256 indexed + constant-time verified credential lookup for `/api/v2/*`
    /// (`Authorization: Bearer ...` and/or `Cookie: SID=...`).
    ///
    /// Strictly isolates `SID=` cookies from `/api/v1` `bt_session=` cookies and bearer tokens.
    pub fn authenticate_qbt_secret(
        &self,
        bearer: Option<&str>,
        qbt_sid: Option<&str>,
    ) -> Result<AuthContext, ControlError> {
        self.authenticate_secret_inner(bearer, qbt_sid, true)
    }

    fn authenticate_secret_inner(
        &self,
        bearer: Option<&str>,
        cookie: Option<&str>,
        is_qbt_endpoint: bool,
    ) -> Result<AuthContext, ControlError> {
        let (candidate, via_cookie) = match (bearer, cookie) {
            (Some(b), _) => (b, false),
            (None, Some(c)) => (c, true),
            (None, None) => return Err(ControlError::Api(ApiError::Unauthorized)),
        };
        if candidate.is_empty() || candidate.len() > 256 {
            return Err(ControlError::Api(ApiError::Unauthorized));
        }
        let cand_sha = hash_secret_sha256(candidate.as_bytes());
        let now_ms = self.clock.now_ms();
        let mut guard = self.tokens.lock();
        let Some(tid) = guard.by_hash.get(&*cand_sha).cloned() else {
            return Err(ControlError::Api(ApiError::Unauthorized));
        };
        let Some((token_id, scope, expired, matches_ct, channel)) =
            guard.by_id.get(&tid).map(|entry| {
                let matches_ct = bool::from(entry.secret_sha256.ct_eq(&*cand_sha));
                let expired = entry.expires_at_ms.is_some_and(|exp| now_ms >= exp);
                (
                    entry.token_id.clone(),
                    entry.scope,
                    expired,
                    matches_ct,
                    entry.channel,
                )
            })
        else {
            guard.by_hash.remove(&*cand_sha);
            return Err(ControlError::Api(ApiError::Unauthorized));
        };
        if !matches_ct {
            return Err(ControlError::Api(ApiError::Unauthorized));
        }
        if expired {
            if let Some(removed) = guard.by_id.remove(&token_id) {
                guard.by_hash.remove(&*removed.secret_sha256);
            }
            return Err(ControlError::Api(ApiError::Unauthorized));
        }
        let channel_ok = match (is_qbt_endpoint, via_cookie, channel) {
            // /api/v1 Bearer: accepts BearerOnly and V1Session, never QbtSidCookie.
            (false, false, TokenChannel::BearerOnly | TokenChannel::V1Session) => true,
            // /api/v1 Cookie (`bt_session=`): accepts ONLY V1Session.
            (false, true, TokenChannel::V1Session) => true,
            // /api/v2 Bearer: accepts BearerOnly and V1Session, never QbtSidCookie.
            (true, false, TokenChannel::BearerOnly | TokenChannel::V1Session) => true,
            // /api/v2 Cookie (`SID=`): accepts ONLY QbtSidCookie.
            (true, true, TokenChannel::QbtSidCookie) => true,
            _ => false,
        };
        if !channel_ok {
            return Err(ControlError::Api(ApiError::Unauthorized));
        }
        Ok(AuthContext {
            scope,
            via_cookie,
            is_local_ipc: false,
            token_id: Some(token_id),
        })
    }
}

#[cfg(test)]
mod tests {
    use bt_sim::SimClock;

    use super::*;

    #[test]
    fn token_hash_and_secret_scratch_buffers_zeroize_cleanly() {
        let mut digest_buf = hash_secret_sha256(b"super-secret-bearer-token");
        assert!(digest_buf.iter().any(|&b| b != 0));
        digest_buf.zeroize();
        assert_eq!(*digest_buf, [0_u8; 32]);

        let mut phc_scratch = Zeroizing::new("$argon2id$v=19$m=19456,t=2,p=1$salt$hash".to_owned());
        assert!(!phc_scratch.is_empty());
        phc_scratch.zeroize();
        assert!(phc_scratch.is_empty());
    }

    #[tokio::test]
    async fn password_verify_and_token_secret_lifecycle_succeed_and_fail_cleanly() {
        let clock = Arc::new(SimClock::new());
        let auth = AuthStore::new(clock.clone(), RateLimitConfig::default());

        let rec = PasswordRecord::hash_off_thread(
            "Correct-Horse-Battery-99".to_owned(),
            RbacScope::Admin,
        )
        .await
        .unwrap_or_else(|e| panic!("hash failed: {e}"));
        auth.set_password_record(rec);

        let issued = auth
            .authenticate_password("Correct-Horse-Battery-99".to_owned(), Some(5_000))
            .await
            .unwrap_or_else(|e| panic!("login failed: {e}"));
        assert!(
            auth.authenticate_secret(Some(&issued.raw_token), None)
                .is_ok()
        );
        assert!(
            auth.authenticate_password("wrong-password".to_owned(), None)
                .await
                .is_err()
        );
        assert!(auth.revoke_token(&issued.token_id));
        assert!(!auth.is_token_active(Some(&issued.token_id)));
    }
}
