//! Crash-safe SQLite WAL persistence, compact 1-bit piece bitfields,
//! sparse BEP 52 Merkle state, `0600` encrypted secret vault, log redactor,
//! and ephemeral session mode (`bt-state`).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;

use bt_metainfo::{InfoHashSet, TorrentId};
use bt_sim::BoxFuture;
use thiserror::Error;

pub mod codec;
pub mod ephemeral;
pub mod redact;
pub mod safety;
pub mod schema;
pub mod sqlite;
pub mod vault;

pub use codec::{CompactBitfield, SparseMerkleBlob};
pub use ephemeral::EphemeralStateStore;
pub use redact::{RedactedSecret, redact_sensitive, redact_url};
pub use safety::{
    sanitize_resume_remap_path, sanitize_resume_save_path, verify_storage_mount,
    verify_torrent_mount_guard,
};
pub use schema::CURRENT_SCHEMA_VERSION;
pub use sqlite::{
    CommitStats, DEFAULT_BATCH_INTERVAL_MS, DEFAULT_BATCH_THRESHOLD, DEFAULT_MAX_COMMIT_RETRIES,
    FlushLoopHandle, QuarantinedRecord, SqliteStateStore, StateStoreConfig, VaultMode,
};
pub use vault::{SecretVault, VaultKey};

/// Adaptive 5-state BEP 52 sparse Merkle persistence layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SparseMerkleState {
    Empty,
    PieceLayer,
    FullTree,
    CompactBlockLayer,
    VerifiedAll,
}

impl SparseMerkleState {
    /// Encodes the state discriminant for compact SQLite storage.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Empty => 0,
            Self::PieceLayer => 1,
            Self::FullTree => 2,
            Self::CompactBlockLayer => 3,
            Self::VerifiedAll => 4,
        }
    }

    /// Decodes a persisted state discriminant, rejecting invalid values.
    pub fn from_u8(value: u8) -> Result<Self, StateError> {
        match value {
            0 => Ok(Self::Empty),
            1 => Ok(Self::PieceLayer),
            2 => Ok(Self::FullTree),
            3 => Ok(Self::CompactBlockLayer),
            4 => Ok(Self::VerifiedAll),
            other => Err(StateError::CorruptResume(format!(
                "invalid SparseMerkleState discriminant: {other}"
            ))),
        }
    }
}

/// Fastresume state persisted per torrent in SQLite WAL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TorrentResumeRecord {
    pub id: TorrentId,
    pub info_hashes: InfoHashSet,
    pub save_path: String,
    pub piece_count: u32,
    pub have_bitfield: Vec<u8>,
    pub merkle_state: SparseMerkleState,
    pub merkle_blob: Vec<u8>,
    pub verified_checkpoint_piece: Option<u32>,
    pub paused: bool,
    pub is_private: bool,
    pub category: Option<String>,
    pub tags: Vec<String>,
    pub uploaded_delta: u64,
    pub downloaded_delta: u64,
    pub left: u64,
    pub file_remaps: BTreeMap<u32, String>,
}

impl TorrentResumeRecord {
    /// Constructs a resume record with a packed zeroed bitfield for `piece_count` pieces.
    #[must_use]
    pub fn new(
        id: TorrentId,
        info_hashes: InfoHashSet,
        save_path: impl Into<String>,
        piece_count: u32,
    ) -> Self {
        let bitfield = CompactBitfield::new(piece_count);
        Self {
            id,
            info_hashes,
            save_path: save_path.into(),
            piece_count,
            have_bitfield: bitfield.into_bytes(),
            merkle_state: SparseMerkleState::Empty,
            merkle_blob: Vec::new(),
            verified_checkpoint_piece: None,
            paused: false,
            is_private: false,
            category: None,
            tags: Vec::new(),
            uploaded_delta: 0,
            downloaded_delta: 0,
            left: 0,
            file_remaps: BTreeMap::new(),
        }
    }

    /// Returns `true` if fastresume claims any verified pieces, checkpoint, or full Merkle verification.
    #[must_use]
    pub fn has_verified_progress(&self) -> bool {
        self.have_bitfield.iter().any(|&byte| byte != 0)
            || self.verified_checkpoint_piece.is_some()
            || self.merkle_state == SparseMerkleState::VerifiedAll
    }
}

/// Persistence, vault encryption, and resume validation errors.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum StateError {
    #[error("state database error: {0}")]
    DbError(String),
    #[error("transaction commit failed after retry: {0}")]
    CommitFailed(String),
    #[error("corrupt or unsafe resume record: {0}")]
    CorruptResume(String),
    #[error("secret vault is locked")]
    VaultLocked,
    #[error("secret vault cryptographic verification failed")]
    VaultCryptoError,
    #[error("storage mount missing at startup: {0}")]
    MissingMount(String),
}

/// Result payload returned by [`StateStore::load_healthy_torrents`]: `(healthy_records, quarantined_records)`.
pub type HealthyTorrentsLoad = (Vec<TorrentResumeRecord>, Vec<QuarantinedRecord>);

/// Crash-safe torrent fastresume and encrypted secret vault contract.
pub trait StateStore: Send + Sync {
    fn is_ephemeral(&self) -> bool;

    fn save_torrent(&self, record: &TorrentResumeRecord) -> BoxFuture<'_, Result<(), StateError>>;

    /// Persists a batch of torrent resume records; overriding stores should commit
    /// atomically in a single transaction where supported.
    fn save_torrents_batch(
        &self,
        records: &[TorrentResumeRecord],
    ) -> BoxFuture<'_, Result<(), StateError>> {
        let records = records.to_vec();
        Box::pin(async move {
            for record in &records {
                self.save_torrent(record).await?;
            }
            Ok(())
        })
    }

    fn load_all_torrents(&self) -> BoxFuture<'_, Result<Vec<TorrentResumeRecord>, StateError>>;

    /// Loads all valid torrent resume records, quarantining any corrupt or unsafe rows first
    /// when backed by persistent storage (used on daemon startup).
    fn load_healthy_torrents(&self) -> BoxFuture<'_, Result<HealthyTorrentsLoad, StateError>> {
        Box::pin(async move {
            let recs = self.load_all_torrents().await?;
            Ok((recs, Vec::new()))
        })
    }

    fn remove_torrent(&self, id: TorrentId) -> BoxFuture<'_, Result<(), StateError>>;

    fn checkpoint_flush(&self) -> BoxFuture<'_, Result<(), StateError>>;

    fn store_secret<'a>(
        &'a self,
        key: &'a str,
        secret: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StateError>>;

    fn load_secret<'a>(
        &'a self,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, StateError>>;

    /// Deletes the encrypted secret stored under `key` (idempotent: `Ok(())` when absent).
    ///
    /// The default implementation reports the operation as unsupported so callers can fall
    /// back to overwriting the secret instead of silently leaving a stale value behind.
    fn delete_secret<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<(), StateError>> {
        Box::pin(async {
            Err(StateError::DbError(
                "secret deletion is not supported by this state store".to_owned(),
            ))
        })
    }

    /// Lists the names (never the values) of all secrets currently stored in the vault.
    fn list_secret_keys(&self) -> BoxFuture<'_, Result<Vec<String>, StateError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn save_meta<'a>(
        &'a self,
        _key: &'a str,
        _value: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StateError>> {
        Box::pin(async { Ok(()) })
    }

    fn load_meta<'a>(
        &'a self,
        _key: &'a str,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, StateError>> {
        Box::pin(async { Ok(None) })
    }

    fn delete_meta<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<(), StateError>> {
        Box::pin(async { Ok(()) })
    }
}
