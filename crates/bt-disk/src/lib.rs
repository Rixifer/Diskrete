//! `Arc<PooledBlock>` 64-shard write/hash cache, bounded LRU FD pool, async
//! positional I/O, handle-pinned path confinement, and virtual `.parts` engine
//! (`bt-disk`).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

pub mod backend;
pub mod cache;
pub mod cluster_io;
pub mod engine;
pub mod fd_pool;
pub mod layout;
pub mod parts;
pub mod path;
pub mod slab;

use std::sync::Arc;

use bt_metainfo::TorrentId;
use bt_sim::BoxFuture;
use thiserror::Error;

pub use backend::{
    IoBackendKind, MotwStats, OsStorageBackend, SimStorageBackend, SlowDiskGate, StorageBackend,
};
pub use cluster_io::{
    ClusterRelocateEntry, ClusterRelocateOptions, ClusterRelocateReport, FileIdentity,
    FileIdentityKey, hardlink_confined_file, query_file_identity,
    query_file_identity_confined_roots, query_root_device_id, relocate_cluster_files,
    same_file_identity,
};
pub use engine::{
    BtDiskEngine, DEFAULT_CACHE_SIZE_BYTES, DEFAULT_MAX_FREELIST_BYTES, DEFAULT_MAX_OPEN_FDS,
    DEFAULT_MOVE_CONCURRENCY, DEFAULT_VERIFY_CHECKPOINT_BYTES,
    DEFAULT_VERIFY_CHECKPOINT_INTERVAL_MS, DiskConfig, DiskDetailedStats, VerifyCheckpoint,
};
pub use fd_pool::FdPoolStats;
pub use layout::{
    AllocationMode, FileLayoutEntry, FileSpan, MappedFileSlice, OsCacheMode, PieceGeometry,
    PieceHashExpectation, TorrentHashMode, TorrentStorageLayout, compute_v2_piece_merkle_root,
};
pub use slab::{PooledBlock, SlabPool, SlabStats};

/// Standard BitTorrent 16 KiB block slab size.
pub const BLOCK_SIZE: usize = 16 * 1024;

/// Maximum vectored I/O iovec batch count (`64 * 16 KiB = 1 MiB`).
pub const MAX_IOV: usize = 64;

/// Identifies a block offset within a torrent piece.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BlockRef {
    pub torrent: TorrentId,
    pub piece: u32,
    pub offset: u32,
    pub len: u32,
}

/// Flush priority tiers matching `bt-disk` 4-tier hysteresis policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FlushPriority {
    Cheap,
    Normal,
    High,
    Critical,
}

/// Outcome of verifying a v1 SHA-1 or BEP 52 v2 SHA-256 piece.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyResult {
    V1Passed(u32),
    V1Failed(u32),
    V2Passed(u32),
    V2BlockFailed {
        piece: u32,
        bad_blocks: Vec<u32>,
    },
    /// Required expected hash (`v1_sha1` or `v2_piece_root`) is absent; fail closed until populated.
    MissingExpectedHash(u32),
    /// Hybrid torrent split-view conflict: v1 and v2 verification disagreed.
    HybridHashConflict(u32),
}

/// Snapshot of disk cache and I/O pool counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiskStats {
    pub cache_bytes_used: u64,
    pub cache_bytes_limit: u64,
    pub dirty_blocks: usize,
    pub open_fds: usize,
    pub reads_completed: u64,
    pub writes_completed: u64,
}

/// Errors emitted by `DiskEngine`.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum DiskError {
    #[error("disk out of space (ENOSPC)")]
    OutOfSpace,
    #[error("disk I/O error ({kind:?}): {message}")]
    Io {
        kind: std::io::ErrorKind,
        message: String,
    },
    #[error("path confinement or symlink escape rejected: {0}")]
    PathConfinementViolation(String),
    #[error("missing storage mount or files: {0}")]
    MissingFiles(String),
    #[error("piece {piece} failed hash verification")]
    HashMismatch { piece: u32 },
    #[error("block {block} in piece {piece} failed Merkle verification")]
    CorruptBlock { piece: u32, block: u32 },
    #[error("write cache budget exhausted")]
    CacheFull,
    #[error("torrent {0:?} is not registered with DiskEngine")]
    TorrentNotRegistered(TorrentId),
    #[error("invalid block offset or length")]
    InvalidOffset,
}

/// Async positional block storage, verification, and relocation contract.
pub trait DiskEngine: Send + Sync {
    fn read_block(&self, block: BlockRef) -> BoxFuture<'_, Result<Arc<PooledBlock>, DiskError>>;

    fn write_block(
        &self,
        block: BlockRef,
        data: Arc<PooledBlock>,
    ) -> BoxFuture<'_, Result<(), DiskError>>;

    fn verify_piece(
        &self,
        torrent: TorrentId,
        piece: u32,
    ) -> BoxFuture<'_, Result<VerifyResult, DiskError>>;

    fn flush_piece(&self, torrent: TorrentId, piece: u32) -> BoxFuture<'_, Result<(), DiskError>>;

    fn check_missing_files(&self, torrent: TorrentId) -> BoxFuture<'_, Result<bool, DiskError>>;

    fn move_storage(
        &self,
        torrent: TorrentId,
        new_root: String,
    ) -> BoxFuture<'_, Result<(), DiskError>>;

    fn delete_files(&self, torrent: TorrentId) -> BoxFuture<'_, Result<(), DiskError>>;

    fn read_part(
        &self,
        torrent: TorrentId,
        piece: u32,
        offset: u32,
        len: u32,
    ) -> BoxFuture<'_, Result<Vec<u8>, DiskError>>;

    fn write_part<'a>(
        &'a self,
        torrent: TorrentId,
        piece: u32,
        offset: u32,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<(), DiskError>>;

    fn stats(&self) -> DiskStats;
}
