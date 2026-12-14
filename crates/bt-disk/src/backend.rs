//! Storage backends: OS positional/vectored I/O backend (`OsStorageBackend`)
//! and `bt-sim::SimDisk` adapter (`SimStorageBackend`) for deterministic tests.

use std::fs::File;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use parking_lot::{Condvar, Mutex};

use bt_metainfo::TorrentId;
use bt_sim::{SimDisk, SimDiskError, VirtualStorage};

use crate::fd_pool::{FdKey, FdPool, OpenMode};
use crate::layout::{AllocationMode, OsCacheMode, TorrentStorageLayout};
use crate::path::{
    canonicalize_save_root, create_confined_symlink, create_new_confined_file,
    create_new_confined_internal_file, io_to_disk, is_symlink_or_reparse, open_confined_file,
    open_confined_internal_file, remove_confined_file, remove_confined_internal_file,
    rename_confined_file_noreplace_or_exdev, rename_confined_internal_noreplace_or_exdev,
    resolve_confined_internal_file, resolve_confined_path, validate_relative_path,
};
use crate::{BLOCK_SIZE, DiskError, MAX_IOV};

/// Counters describing URL-free Mark-of-the-Web (MOTW) stamping of newly created payload files.
///
/// MOTW stamping (`Zone.Identifier` on Windows, `com.apple.quarantine` on macOS) is deliberately
/// non-fatal: a file that cannot be stamped is still created, written and moved normally. This
/// snapshot is how those non-fatal failures are reported instead of being dropped silently. Read
/// it through [`StorageBackend::motw_stats`], [`OsStorageBackend::motw_stats`] or
/// `BtDiskEngine::motw_stats`; a growing `failed` count means downloaded files are landing
/// without their MOTW marker.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MotwStats {
    /// Files that were stamped successfully.
    pub applied: u64,
    /// Files on a platform or filesystem without MOTW support (expected on Linux, FAT, ...).
    pub unsupported: u64,
    /// Stamping attempts that failed although the file operation itself succeeded.
    pub failed: u64,
    /// The most recent failure, formatted as `"<local path>: <error>"` (local diagnostics only).
    pub last_failure: Option<String>,
}

/// Thread-safe accumulator behind [`MotwStats`].
#[derive(Debug, Default)]
struct MotwRecorder {
    applied: AtomicU64,
    unsupported: AtomicU64,
    failed: AtomicU64,
    last_failure: Mutex<Option<String>>,
}

impl MotwRecorder {
    /// Records the outcome of `bt_sys::fs::apply_url_free_motw` for `target`.
    fn record(&self, target: &str, outcome: std::io::Result<bool>) {
        match outcome {
            Ok(true) => {
                self.applied.fetch_add(1, Ordering::Relaxed);
            }
            Ok(false) => {
                self.unsupported.fetch_add(1, Ordering::Relaxed);
            }
            Err(err) => self.record_failure(format!("{target}: {err}")),
        }
    }

    fn record_failure(&self, message: String) {
        self.failed.fetch_add(1, Ordering::Relaxed);
        *self.last_failure.lock() = Some(message);
    }

    fn snapshot(&self) -> MotwStats {
        MotwStats {
            applied: self.applied.load(Ordering::Relaxed),
            unsupported: self.unsupported.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            last_failure: self.last_failure.lock().clone(),
        }
    }
}

/// Detected/active OS I/O backend capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoBackendKind {
    /// Linux kernel permits `io_uring_setup`; using `preadv`/`pwritev` worker pool.
    LinuxIoUringProbedPreadv,
    /// POSIX `preadv`/`pwritev` worker pool (`io_uring` unavailable or non-Linux Unix).
    PosixPreadv,
    /// Windows positional `seek_read`/`seek_write` (`OVERLAPPED`) worker pool without per-write `FlushFileBuffers`.
    WindowsPositional,
    /// Deterministic `bt_sim::SimDisk` backend.
    Simulated,
}

/// Low-level positional file I/O abstraction implemented by OS and `SimDisk` backends.
pub trait StorageBackend: Send + Sync {
    fn io_backend_kind(&self) -> IoBackendKind;

    fn open_fds(&self) -> usize;

    fn ensure_save_root(&self, save_path: &str, create: bool) -> Result<(), DiskError>;

    fn check_missing_files(&self, layout: &TorrentStorageLayout) -> Result<bool, DiskError>;

    fn file_exists_confined(
        &self,
        layout: &TorrentStorageLayout,
        file_idx: usize,
    ) -> Result<bool, DiskError>;

    fn write_slices(
        &self,
        layout: &TorrentStorageLayout,
        file_idx: usize,
        file_offset: u64,
        slices: &[&[u8]],
    ) -> Result<(), DiskError>;

    fn read_exact(
        &self,
        layout: &TorrentStorageLayout,
        file_idx: usize,
        file_offset: u64,
        dst: &mut [u8],
    ) -> Result<(), DiskError>;

    fn read_internal(
        &self,
        torrent: TorrentId,
        save_path: &str,
        file_name: &str,
        offset: u64,
        dst: &mut [u8],
    ) -> Result<usize, DiskError>;

    fn write_internal(
        &self,
        torrent: TorrentId,
        save_path: &str,
        file_name: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<(), DiskError>;

    fn internal_len(
        &self,
        torrent: TorrentId,
        save_path: &str,
        file_name: &str,
    ) -> Result<Option<u64>, DiskError>;

    fn close_torrent_fds(&self, torrent: TorrentId);

    fn delete_torrent_files(
        &self,
        layout: &TorrentStorageLayout,
        part_file_name: &str,
    ) -> Result<(), DiskError>;

    fn move_torrent_files(
        &self,
        layout: &TorrentStorageLayout,
        new_root: &str,
        part_file_name: &str,
    ) -> Result<(), DiskError>;

    fn create_symlink(
        &self,
        layout: &TorrentStorageLayout,
        link_rel: &str,
        target: &str,
    ) -> Result<(), DiskError>;

    fn ensure_empty_files(&self, layout: &TorrentStorageLayout) -> Result<(), DiskError>;

    /// Reports non-fatal Mark-of-the-Web stamping outcomes (see [`MotwStats`]).
    ///
    /// Backends that never stamp files (simulated or test backends) keep the all-zero default.
    fn motw_stats(&self) -> MotwStats {
        MotwStats::default()
    }

    fn shutdown(&self) {}
}

/// Real filesystem backend backed by `FdPool`, `O_NOFOLLOW`/reparse confinement,
/// Linux `io_uring` capability probing, `preadv`/`pwritev`, and Windows positional I/O.
#[derive(Debug)]
pub struct OsStorageBackend {
    fd_pool: FdPool,
    os_cache_mode: OsCacheMode,
    io_backend: IoBackendKind,
    motw: MotwRecorder,
}

impl OsStorageBackend {
    /// Creates a new `OsStorageBackend`, optionally probing Linux `io_uring_setup` once at startup.
    #[must_use]
    pub fn new(max_open_fds: usize, os_cache_mode: OsCacheMode, probe_io_uring: bool) -> Self {
        let io_backend = detect_os_backend(probe_io_uring);
        Self {
            fd_pool: FdPool::new(max_open_fds),
            os_cache_mode,
            io_backend,
            motw: MotwRecorder::default(),
        }
    }

    /// Returns `FdPool` metrics for inspection and diagnostics.
    #[must_use]
    pub fn fd_pool_stats(&self) -> crate::fd_pool::FdPoolStats {
        self.fd_pool.stats()
    }

    /// Returns the non-fatal Mark-of-the-Web stamping outcomes recorded so far (see [`MotwStats`]).
    #[must_use]
    pub fn motw_stats(&self) -> MotwStats {
        self.motw.snapshot()
    }

    /// Stamps a payload file this backend just created with URL-free MOTW.
    ///
    /// Never fails the surrounding file operation; the outcome (including a failure to resolve
    /// the confined path) is recorded in [`MotwStats`] instead of being discarded.
    fn stamp_new_file_motw(&self, root: &Path, rel_path: &str) {
        match resolve_confined_path(root, rel_path, false) {
            Ok((_, target_path)) => self.motw.record(
                &target_path.display().to_string(),
                bt_sys::fs::apply_url_free_motw(&target_path),
            ),
            Err(err) => self.motw.record_failure(format!("{rel_path}: {err}")),
        }
    }

    /// Queries the canonical local file identity for a confined relative file path.
    pub fn query_file_identity(
        &self,
        root: &Path,
        rel_path: &str,
    ) -> Result<crate::cluster_io::FileIdentity, DiskError> {
        crate::cluster_io::query_file_identity(root, rel_path)
    }

    /// Closes open file descriptors for `torrent_ids` and relocates cluster files preserving hardlinks.
    pub fn relocate_cluster_files(
        &self,
        torrent_ids: &[TorrentId],
        approved_roots: &[std::path::PathBuf],
        entries: &[crate::cluster_io::ClusterRelocateEntry],
        options: crate::cluster_io::ClusterRelocateOptions,
    ) -> Result<crate::cluster_io::ClusterRelocateReport, DiskError> {
        for &torrent_id in torrent_ids {
            self.fd_pool.close_torrent_fds_sync(torrent_id);
        }
        crate::cluster_io::relocate_cluster_files(approved_roots, entries, options)
    }

    /// Moves a torrent's payload files and `.parts` store from `layout.save_path` to `new_root`.
    ///
    /// Each file is renamed in place without replacing an existing destination. When that is
    /// impossible (different volumes, or a filesystem with neither a no-replace rename nor hard
    /// links) it is copied into an **exclusively created** destination instead, so the copy path
    /// refuses an existing destination with the same `AlreadyExists` error as the rename path and
    /// never opens, truncates or adopts a file it did not create.
    ///
    /// On failure the move is rolled back: files renamed by this call are renamed back and files
    /// created by this call are removed. Files that already existed at the destination are never
    /// touched, and sources are only removed after every file was moved successfully.
    ///
    /// `force_copy` skips the rename attempt so tests can exercise the copy fallback on a single
    /// volume; production callers pass `false`.
    fn move_torrent_files_with(
        &self,
        layout: &TorrentStorageLayout,
        new_root: &str,
        part_file_name: &str,
        force_copy: bool,
    ) -> Result<(), DiskError> {
        self.fd_pool.close_torrent_fds_sync(layout.id);

        let old_root_path = Path::new(&layout.save_path);
        let new_root_path = Path::new(new_root);

        let old_canon = match canonicalize_save_root(old_root_path, false) {
            Ok(c) => c,
            Err(DiskError::MissingFiles(_)) => {
                // Old root doesn't exist yet -> just ensure `new_root` is valid.
                let _ = canonicalize_save_root(new_root_path, true)?;
                return Ok(());
            }
            Err(err) => return Err(err),
        };
        let new_canon = canonicalize_save_root(new_root_path, true)?;
        if old_canon == new_canon {
            return Ok(());
        }

        #[derive(Clone)]
        enum MoveItemKind {
            RelPath(String),
            Internal(String),
        }

        struct CandidateMove {
            kind: MoveItemKind,
        }

        /// One file this call has relocated (or started relocating) so far.
        struct MovedRecord {
            kind: MoveItemKind,
            /// `true`: the destination was exclusively created by this call's copy fallback, so
            /// rollback removes it. `false`: the file was renamed in place, so rollback renames it
            /// back. A pre-existing destination never gets a record.
            copied_only: bool,
        }

        let mut candidates: Vec<CandidateMove> = Vec::new();
        for entry in &layout.files {
            if entry.is_pad {
                continue;
            }
            match resolve_confined_path(&old_canon, &entry.rel_path, false) {
                Ok((_, src)) => {
                    if let Ok(meta) = std::fs::symlink_metadata(&src) {
                        if is_symlink_or_reparse(&meta, &src) {
                            return Err(DiskError::PathConfinementViolation(
                                src.display().to_string(),
                            ));
                        }
                        if meta.file_type().is_file() {
                            let _ = resolve_confined_path(&new_canon, &entry.rel_path, true)?;
                            candidates.push(CandidateMove {
                                kind: MoveItemKind::RelPath(entry.rel_path.clone()),
                            });
                        }
                    }
                }
                Err(DiskError::MissingFiles(_)) => {}
                Err(err) => return Err(err),
            }
        }

        if let Ok(part_src) = resolve_confined_internal_file(&old_canon, part_file_name, false)
            && std::fs::symlink_metadata(&part_src).is_ok()
        {
            let _ = resolve_confined_internal_file(&new_canon, part_file_name, true)?;
            candidates.push(CandidateMove {
                kind: MoveItemKind::Internal(part_file_name.to_owned()),
            });
        }

        let mut moved: Vec<MovedRecord> = Vec::with_capacity(candidates.len());
        let sparse = layout.allocation_mode == AllocationMode::Sparse;

        let move_result: Result<(), DiskError> = (|| {
            for cand in candidates {
                let renamed_in_place = if force_copy {
                    false
                } else {
                    match &cand.kind {
                        MoveItemKind::RelPath(rel) => rename_confined_file_noreplace_or_exdev(
                            &old_canon, rel, &new_canon, rel,
                        )?,
                        MoveItemKind::Internal(name) => {
                            rename_confined_internal_noreplace_or_exdev(
                                &old_canon, name, &new_canon, name,
                            )?
                        }
                    }
                };
                if renamed_in_place {
                    moved.push(MovedRecord {
                        kind: cand.kind,
                        copied_only: false,
                    });
                    continue;
                }

                let (src_file, _) = match &cand.kind {
                    MoveItemKind::RelPath(rel) => {
                        open_confined_file(&old_canon, rel, false, false)?
                    }
                    MoveItemKind::Internal(name) => {
                        open_confined_internal_file(&old_canon, name, false, false)?
                    }
                };
                // Exclusive create (`create_new`): an existing destination fails with
                // `AlreadyExists`, exactly like the no-replace rename, instead of being opened
                // and truncated.
                let dst_file = match &cand.kind {
                    MoveItemKind::RelPath(rel) => create_new_confined_file(&new_canon, rel)?,
                    MoveItemKind::Internal(name) => {
                        create_new_confined_internal_file(&new_canon, name)?
                    }
                };
                // Record before copying: the destination now exists only because this call
                // created it, so rollback must remove it even if the copy fails half-way.
                moved.push(MovedRecord {
                    kind: cand.kind.clone(),
                    copied_only: true,
                });
                copy_sparse_preserving_files(&src_file, &dst_file, sparse)?;
                if let MoveItemKind::RelPath(rel) = &cand.kind {
                    self.stamp_new_file_motw(&new_canon, rel);
                }
            }
            Ok(())
        })();

        if let Err(err) = move_result {
            // Roll back so old storage stays intact. Only records of this call are undone:
            // destinations it created are removed and files it renamed are renamed back.
            for rec in moved.into_iter().rev() {
                if rec.copied_only {
                    match &rec.kind {
                        MoveItemKind::RelPath(rel) => {
                            let _ = remove_confined_file(&new_canon, rel);
                        }
                        MoveItemKind::Internal(name) => {
                            let _ = remove_confined_internal_file(&new_canon, name);
                        }
                    }
                } else {
                    match &rec.kind {
                        MoveItemKind::RelPath(rel) => {
                            let _ = rename_confined_file_noreplace_or_exdev(
                                &new_canon, rel, &old_canon, rel,
                            );
                        }
                        MoveItemKind::Internal(name) => {
                            let _ = rename_confined_internal_noreplace_or_exdev(
                                &new_canon, name, &old_canon, name,
                            );
                        }
                    }
                }
            }
            return Err(err);
        }
        // Remove source files after all cross-device copies succeeded.
        for rec in moved {
            if rec.copied_only {
                match &rec.kind {
                    MoveItemKind::RelPath(rel) => {
                        let _ = remove_confined_file(&old_canon, rel);
                    }
                    MoveItemKind::Internal(name) => {
                        let _ = remove_confined_internal_file(&old_canon, name);
                    }
                }
            }
        }

        Ok(())
    }

    fn open_torrent_file(
        &self,
        layout: &TorrentStorageLayout,
        file_idx: usize,
        mode: OpenMode,
        create: bool,
    ) -> Result<Arc<File>, DiskError> {
        let entry = layout.files.get(file_idx).ok_or(DiskError::InvalidOffset)?;
        if entry.is_pad {
            return Err(DiskError::InvalidOffset);
        }
        let key_idx = u32::try_from(file_idx).map_err(|_| DiskError::InvalidOffset)?;
        if key_idx == FdKey::PART_FILE_IDX {
            return Err(DiskError::InvalidOffset);
        }

        let root = Path::new(&layout.save_path);
        let rel_path = entry.rel_path.clone();
        let file_len = entry.len;
        let alloc_mode = layout.allocation_mode;
        let disable_cow = layout.disable_cow;

        self.fd_pool.get_or_open(
            FdKey {
                torrent: layout.id,
                file_idx: key_idx,
            },
            mode,
            move |open_mode| {
                let write = open_mode == OpenMode::ReadWrite;
                let (file, created) = open_confined_file(root, &rel_path, write, create)?;
                if created && write {
                    configure_new_file(&file, file_len, alloc_mode, disable_cow)?;
                    self.stamp_new_file_motw(root, &rel_path);
                }
                Ok(file)
            },
        )
    }

    fn open_internal_file(
        &self,
        torrent: TorrentId,
        save_path: &str,
        file_name: &str,
        mode: OpenMode,
        create: bool,
    ) -> Result<Arc<File>, DiskError> {
        let root = Path::new(save_path);
        let name = file_name.to_owned();
        self.fd_pool.get_or_open(
            FdKey {
                torrent,
                file_idx: FdKey::PART_FILE_IDX,
            },
            mode,
            move |open_mode| {
                let write = open_mode == OpenMode::ReadWrite;
                let (file, created) = open_confined_internal_file(root, &name, write, create)?;
                if created && write {
                    let _ = bt_sys::fs::try_set_sparse(&file);
                }
                Ok(file)
            },
        )
    }
}

impl StorageBackend for OsStorageBackend {
    fn io_backend_kind(&self) -> IoBackendKind {
        self.io_backend
    }

    fn open_fds(&self) -> usize {
        self.fd_pool.open_count()
    }

    fn ensure_save_root(&self, save_path: &str, create: bool) -> Result<(), DiskError> {
        let root = Path::new(save_path);
        let _canon = canonicalize_save_root(root, create)?;
        Ok(())
    }

    fn check_missing_files(&self, layout: &TorrentStorageLayout) -> Result<bool, DiskError> {
        let root = Path::new(&layout.save_path);
        let canon_root = match canonicalize_save_root(root, false) {
            Ok(r) => r,
            Err(DiskError::MissingFiles(_)) => return Ok(true),
            Err(err) => return Err(err),
        };

        for entry in &layout.files {
            if entry.is_pad || entry.priority == 0 || entry.len == 0 {
                continue;
            }
            match resolve_confined_path(&canon_root, &entry.rel_path, false) {
                Ok((_, full_path)) => match std::fs::symlink_metadata(&full_path) {
                    Ok(meta) => {
                        if is_symlink_or_reparse(&meta, &full_path) {
                            return Err(DiskError::PathConfinementViolation(format!(
                                "symlink/reparse blocked during check: {}",
                                full_path.display()
                            )));
                        }
                        if !meta.file_type().is_file() {
                            return Ok(true);
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::NotFound => return Ok(true),
                    Err(err) => return Err(io_to_disk(err)),
                },
                Err(DiskError::MissingFiles(_)) => return Ok(true),
                Err(err) => return Err(err),
            }
        }
        Ok(false)
    }

    fn file_exists_confined(
        &self,
        layout: &TorrentStorageLayout,
        file_idx: usize,
    ) -> Result<bool, DiskError> {
        let entry = layout.files.get(file_idx).ok_or(DiskError::InvalidOffset)?;
        if entry.is_pad {
            return Ok(false);
        }
        let root = Path::new(&layout.save_path);
        match resolve_confined_path(root, &entry.rel_path, false) {
            Ok((_, full_path)) => match std::fs::symlink_metadata(&full_path) {
                Ok(meta) => {
                    if is_symlink_or_reparse(&meta, &full_path) {
                        return Err(DiskError::PathConfinementViolation(format!(
                            "symlink/reparse blocked: {}",
                            full_path.display()
                        )));
                    }
                    Ok(meta.file_type().is_file())
                }
                Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
                Err(err) => Err(io_to_disk(err)),
            },
            Err(DiskError::MissingFiles(_)) => Ok(false),
            Err(err) => Err(err),
        }
    }

    fn write_slices(
        &self,
        layout: &TorrentStorageLayout,
        file_idx: usize,
        file_offset: u64,
        slices: &[&[u8]],
    ) -> Result<(), DiskError> {
        if slices.is_empty() {
            return Ok(());
        }
        let file = self.open_torrent_file(layout, file_idx, OpenMode::ReadWrite, true)?;
        let written = write_vectored_positional(&file, file_offset, slices)?;
        if self.os_cache_mode == OsCacheMode::HintDontNeed {
            hint_dont_need_file(&file, file_offset, u64::try_from(written).unwrap_or(0));
        }
        Ok(())
    }

    fn read_exact(
        &self,
        layout: &TorrentStorageLayout,
        file_idx: usize,
        file_offset: u64,
        dst: &mut [u8],
    ) -> Result<(), DiskError> {
        if dst.is_empty() {
            return Ok(());
        }
        let file = self.open_torrent_file(layout, file_idx, OpenMode::ReadOnly, false)?;
        read_exact_positional(&file, file_offset, dst)?;
        if self.os_cache_mode == OsCacheMode::HintDontNeed {
            hint_dont_need_file(&file, file_offset, u64::try_from(dst.len()).unwrap_or(0));
        }
        Ok(())
    }

    fn read_internal(
        &self,
        torrent: TorrentId,
        save_path: &str,
        file_name: &str,
        offset: u64,
        dst: &mut [u8],
    ) -> Result<usize, DiskError> {
        if dst.is_empty() {
            return Ok(0);
        }
        let file =
            self.open_internal_file(torrent, save_path, file_name, OpenMode::ReadOnly, false)?;
        read_up_to_positional(&file, offset, dst)
    }

    fn write_internal(
        &self,
        torrent: TorrentId,
        save_path: &str,
        file_name: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<(), DiskError> {
        if data.is_empty() {
            return Ok(());
        }
        let file =
            self.open_internal_file(torrent, save_path, file_name, OpenMode::ReadWrite, true)?;
        let _ = write_vectored_positional(&file, offset, &[data])?;
        Ok(())
    }

    fn internal_len(
        &self,
        torrent: TorrentId,
        save_path: &str,
        file_name: &str,
    ) -> Result<Option<u64>, DiskError> {
        let root = Path::new(save_path);
        let path = match resolve_confined_internal_file(root, file_name, false) {
            Ok(p) => p,
            Err(DiskError::MissingFiles(_)) => return Ok(None),
            Err(err) => return Err(err),
        };
        let _ = torrent;
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta, &path) {
                    return Err(DiskError::PathConfinementViolation(
                        path.display().to_string(),
                    ));
                }
                Ok(Some(meta.len()))
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(io_to_disk(err)),
        }
    }

    fn close_torrent_fds(&self, torrent: TorrentId) {
        self.fd_pool.close_torrent_fds_sync(torrent);
    }

    fn delete_torrent_files(
        &self,
        layout: &TorrentStorageLayout,
        part_file_name: &str,
    ) -> Result<(), DiskError> {
        self.fd_pool.close_torrent_fds_sync(layout.id);
        let root = Path::new(&layout.save_path);

        for entry in &layout.files {
            if entry.is_pad {
                continue;
            }
            let _ = remove_confined_file(root, &entry.rel_path)?;
        }

        let _ = remove_confined_internal_file(root, part_file_name)?;

        // Prune empty parent directories strictly underneath `save_path`.
        if let Ok(canon_root) = canonicalize_save_root(root, false) {
            for entry in &layout.files {
                if entry.is_pad {
                    continue;
                }
                if let Ok(segments) = validate_relative_path(&entry.rel_path) {
                    let mut depth = segments.len().saturating_sub(1);
                    while depth > 0 {
                        let mut dir = canon_root.clone();
                        for seg in segments.iter().take(depth) {
                            dir.push(seg);
                        }
                        if dir == canon_root {
                            break;
                        }
                        match std::fs::symlink_metadata(&dir) {
                            Ok(meta)
                                if !is_symlink_or_reparse(&meta, &dir)
                                    && meta.file_type().is_dir() =>
                            {
                                if std::fs::remove_dir(&dir).is_err() {
                                    break;
                                }
                            }
                            _ => break,
                        }
                        depth = depth.saturating_sub(1);
                    }
                }
            }
        }

        Ok(())
    }

    fn move_torrent_files(
        &self,
        layout: &TorrentStorageLayout,
        new_root: &str,
        part_file_name: &str,
    ) -> Result<(), DiskError> {
        self.move_torrent_files_with(layout, new_root, part_file_name, false)
    }

    fn create_symlink(
        &self,
        layout: &TorrentStorageLayout,
        link_rel: &str,
        target: &str,
    ) -> Result<(), DiskError> {
        create_confined_symlink(Path::new(&layout.save_path), link_rel, target)
    }

    fn ensure_empty_files(&self, layout: &TorrentStorageLayout) -> Result<(), DiskError> {
        let root = Path::new(&layout.save_path);
        for entry in &layout.files {
            if !entry.is_pad && entry.priority > 0 && entry.len == 0 {
                let (file, created) = open_confined_file(root, &entry.rel_path, true, true)?;
                drop(file);
                if created {
                    self.stamp_new_file_motw(root, &entry.rel_path);
                }
            }
        }
        Ok(())
    }

    fn motw_stats(&self) -> MotwStats {
        self.motw.snapshot()
    }

    fn shutdown(&self) {
        self.fd_pool.shutdown();
    }
}

fn detect_os_backend(probe_io_uring: bool) -> IoBackendKind {
    #[cfg(target_os = "linux")]
    {
        if probe_io_uring && bt_sys::fs::probe_io_uring_support() {
            IoBackendKind::LinuxIoUringProbedPreadv
        } else {
            IoBackendKind::PosixPreadv
        }
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let _ = probe_io_uring;
        IoBackendKind::PosixPreadv
    }
    #[cfg(windows)]
    {
        let _ = probe_io_uring;
        IoBackendKind::WindowsPositional
    }
}

fn configure_new_file(
    file: &File,
    len: u64,
    allocation_mode: AllocationMode,
    disable_cow: bool,
) -> Result<(), DiskError> {
    #[cfg(target_os = "linux")]
    if disable_cow {
        let _ = bt_sys::fs::try_set_nocow(file);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = disable_cow;

    match allocation_mode {
        AllocationMode::Sparse => {
            let _ = bt_sys::fs::try_set_sparse(file);
            if len > 0 {
                file.set_len(len).map_err(io_to_disk)?;
            }
        }
        AllocationMode::Allocate => {
            #[cfg(unix)]
            {
                bt_sys::fs::try_preallocate(file, len).map_err(io_to_disk)?;
            }
            #[cfg(windows)]
            {
                // Mark sparse before `set_len(len)` so NTFS does not synchronously zero-fill up to
                // out-of-order write offsets.
                let _ = bt_sys::fs::try_set_sparse(file);
                if len > 0 {
                    file.set_len(len).map_err(io_to_disk)?;
                }
            }
        }
    }
    Ok(())
}

fn hint_dont_need_file(file: &File, offset: u64, len: u64) {
    #[cfg(target_os = "linux")]
    {
        bt_sys::fs::hint_dont_need(file, offset, len);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (file, offset, len);
    }
}

pub(crate) fn write_vectored_positional(
    file: &File,
    offset: u64,
    slices: &[&[u8]],
) -> Result<usize, DiskError> {
    #[cfg(unix)]
    {
        bt_sys::fs::pwritev_all(file, slices, offset).map_err(io_to_disk)
    }
    #[cfg(windows)]
    {
        let mut offset = offset;
        let mut total_written = 0_usize;
        for chunk in slices.chunks(MAX_IOV) {
            if chunk.len() == 1 {
                if let Some(&single) = chunk.first() {
                    write_all_windows(file, offset, single)?;
                    let len_u64 =
                        u64::try_from(single.len()).map_err(|_| DiskError::InvalidOffset)?;
                    offset = offset
                        .checked_add(len_u64)
                        .ok_or(DiskError::InvalidOffset)?;
                    total_written = total_written.saturating_add(single.len());
                }
                continue;
            }
            let total_chunk: usize = chunk
                .iter()
                .try_fold(0_usize, |acc, s| acc.checked_add(s.len()))
                .ok_or(DiskError::InvalidOffset)?;
            if total_chunk == 0 {
                continue;
            }
            // Coalesce up to MAX_IOV (1 MiB) into one contiguous positional WriteFile without FlushFileBuffers.
            let mut scratch = Vec::with_capacity(total_chunk);
            for &s in chunk {
                scratch.extend_from_slice(s);
            }
            write_all_windows(file, offset, &scratch)?;
            let len_u64 = u64::try_from(scratch.len()).map_err(|_| DiskError::InvalidOffset)?;
            offset = offset
                .checked_add(len_u64)
                .ok_or(DiskError::InvalidOffset)?;
            total_written = total_written.saturating_add(scratch.len());
        }
        Ok(total_written)
    }
}

#[cfg(windows)]
fn write_all_windows(file: &File, mut offset: u64, mut data: &[u8]) -> Result<(), DiskError> {
    use std::os::windows::fs::FileExt;
    while !data.is_empty() {
        let written = match file.seek_write(data, offset) {
            Ok(0) => {
                return Err(DiskError::Io {
                    kind: ErrorKind::WriteZero,
                    message: "seek_write wrote 0 bytes".to_owned(),
                });
            }
            Ok(n) => n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(io_to_disk(err)),
        };
        let (_, rest) = data.split_at(written);
        data = rest;
        let written_u64 = u64::try_from(written).map_err(|_| DiskError::InvalidOffset)?;
        offset = offset
            .checked_add(written_u64)
            .ok_or(DiskError::InvalidOffset)?;
    }
    Ok(())
}

pub(crate) fn read_exact_positional(
    file: &File,
    mut offset: u64,
    mut dst: &mut [u8],
) -> Result<(), DiskError> {
    while !dst.is_empty() {
        let n = read_once_positional(file, offset, dst)?;
        if n == 0 {
            return Err(DiskError::Io {
                kind: ErrorKind::UnexpectedEof,
                message: "unexpected EOF during positional read".to_owned(),
            });
        }
        let (_, rest) = dst.split_at_mut(n);
        dst = rest;
        let n_u64 = u64::try_from(n).map_err(|_| DiskError::InvalidOffset)?;
        offset = offset.checked_add(n_u64).ok_or(DiskError::InvalidOffset)?;
    }
    Ok(())
}

fn read_up_to_positional(
    file: &File,
    mut offset: u64,
    mut dst: &mut [u8],
) -> Result<usize, DiskError> {
    let mut total = 0_usize;
    while !dst.is_empty() {
        let n = read_once_positional(file, offset, dst)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n);
        let (_, rest) = dst.split_at_mut(n);
        dst = rest;
        let n_u64 = u64::try_from(n).map_err(|_| DiskError::InvalidOffset)?;
        offset = offset.checked_add(n_u64).ok_or(DiskError::InvalidOffset)?;
    }
    Ok(total)
}

fn read_once_positional(file: &File, offset: u64, dst: &mut [u8]) -> Result<usize, DiskError> {
    loop {
        #[cfg(unix)]
        let res = {
            use std::os::unix::fs::FileExt;
            file.read_at(dst, offset)
        };
        #[cfg(windows)]
        let res = {
            use std::os::windows::fs::FileExt;
            file.seek_read(dst, offset)
        };
        match res {
            Ok(n) => return Ok(n),
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(io_to_disk(err)),
        }
    }
}

/// Copies `src_file` into `dst_file`, skipping all-zero chunks when `sparse`.
///
/// `dst_file` must be an empty file the caller just created exclusively: this function never
/// truncates, so it cannot destroy the content of a pre-existing destination.
fn copy_sparse_preserving_files(
    src_file: &File,
    dst_file: &File,
    sparse: bool,
) -> Result<(), DiskError> {
    let total_len = src_file.metadata().map_err(io_to_disk)?.len();
    if sparse {
        let _ = bt_sys::fs::try_set_sparse(dst_file);
    }
    if total_len > 0 {
        dst_file.set_len(total_len).map_err(io_to_disk)?;
    }

    const CHUNK: usize = MAX_IOV * BLOCK_SIZE; // 1 MiB
    let mut buf = vec![0_u8; CHUNK];
    let mut offset = 0_u64;
    while offset < total_len {
        let remain = total_len.saturating_sub(offset);
        let to_read = usize::try_from(remain).unwrap_or(CHUNK).min(CHUNK);
        let Some(slice) = buf.get_mut(..to_read) else {
            break;
        };
        read_exact_positional(src_file, offset, slice)?;
        if !sparse || slice.iter().any(|&b| b != 0) {
            write_vectored_positional(dst_file, offset, &[slice])?;
        }
        offset = offset.saturating_add(u64::try_from(to_read).unwrap_or(0));
    }
    dst_file.sync_data().map_err(io_to_disk)?;
    Ok(())
}

/// Deterministic slow-disk write gate used in simulation tests without `thread::sleep`.
#[derive(Debug, Default)]
pub struct SlowDiskGate {
    paused: Mutex<bool>,
    permits: Mutex<Option<usize>>,
    cv: Condvar,
    blocked_workers: AtomicU64,
}

impl SlowDiskGate {
    /// Creates a new open gate (or paused gate if `start_paused`).
    #[must_use]
    pub fn new(start_paused: bool) -> Self {
        Self {
            paused: Mutex::new(start_paused),
            permits: Mutex::new(None),
            cv: Condvar::new(),
            blocked_workers: AtomicU64::new(0),
        }
    }

    /// Pauses or unpauses disk write execution on the simulated backend.
    pub fn set_paused(&self, paused: bool) {
        *self.paused.lock() = paused;
        if !paused {
            *self.permits.lock() = None;
            self.cv.notify_all();
        }
    }

    /// Releases `n` write operations while paused.
    pub fn release_permits(&self, n: usize) {
        let mut p = self.permits.lock();
        *p = Some(p.unwrap_or(0).saturating_add(n));
        self.cv.notify_all();
    }

    /// Returns number of worker calls currently waiting on this gate.
    #[must_use]
    pub fn blocked_count(&self) -> u64 {
        self.blocked_workers.load(Ordering::Acquire)
    }

    fn wait_before_write(&self, shutdown: &AtomicBool) {
        let mut paused_guard = self.paused.lock();
        while *paused_guard && !shutdown.load(Ordering::Acquire) {
            {
                let mut permits_guard = self.permits.lock();
                if let Some(rem) = *permits_guard
                    && rem > 0
                {
                    *permits_guard = Some(rem.saturating_sub(1));
                    return;
                }
            }
            self.blocked_workers.fetch_add(1, Ordering::AcqRel);
            self.cv.wait(&mut paused_guard);
            self.blocked_workers.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// `StorageBackend` adapter over `bt_sim::SimDisk` for deterministic fault and slow-disk tests.
#[derive(Debug)]
pub struct SimStorageBackend {
    disk: Mutex<SimDisk>,
    gate: Option<Arc<SlowDiskGate>>,
    shutdown: AtomicBool,
}

impl SimStorageBackend {
    /// Creates a new `SimStorageBackend` wrapping `disk`.
    #[must_use]
    pub fn new(disk: SimDisk) -> Self {
        Self {
            disk: Mutex::new(disk),
            gate: None,
            shutdown: AtomicBool::new(false),
        }
    }

    /// Creates a new `SimStorageBackend` with an explicit deterministic `SlowDiskGate`.
    #[must_use]
    pub fn with_slow_gate(disk: SimDisk, gate: Arc<SlowDiskGate>) -> Self {
        Self {
            disk: Mutex::new(disk),
            gate: Some(gate),
            shutdown: AtomicBool::new(false),
        }
    }

    /// Accesses the underlying `SimDisk` synchronously for fault injection or inspection.
    pub fn with_disk<R>(&self, f: impl FnOnce(&mut SimDisk) -> R) -> R {
        let mut guard = self.disk.lock();
        f(&mut guard)
    }
}

impl StorageBackend for SimStorageBackend {
    fn io_backend_kind(&self) -> IoBackendKind {
        IoBackendKind::Simulated
    }

    fn open_fds(&self) -> usize {
        self.disk.lock().open_file_count()
    }

    fn ensure_save_root(&self, save_path: &str, create: bool) -> Result<(), DiskError> {
        let mut disk = self.disk.lock();
        if create {
            disk.set_mounted(save_path, true);
        }
        Ok(())
    }

    fn check_missing_files(&self, layout: &TorrentStorageLayout) -> Result<bool, DiskError> {
        let disk = self.disk.lock();
        for entry in &layout.files {
            if entry.is_pad || entry.priority == 0 || entry.len == 0 {
                continue;
            }
            match disk.file_len(&layout.save_path, &entry.rel_path) {
                Ok(_) => {}
                Err(SimDiskError::NotMounted(_) | SimDiskError::FileNotFound(_)) => {
                    return Ok(true);
                }
                Err(err) => return Err(sim_to_disk(err)),
            }
        }
        Ok(false)
    }

    fn file_exists_confined(
        &self,
        layout: &TorrentStorageLayout,
        file_idx: usize,
    ) -> Result<bool, DiskError> {
        let entry = layout.files.get(file_idx).ok_or(DiskError::InvalidOffset)?;
        if entry.is_pad {
            return Ok(false);
        }
        let disk = self.disk.lock();
        match disk.file_len(&layout.save_path, &entry.rel_path) {
            Ok(_) => Ok(true),
            Err(SimDiskError::FileNotFound(_) | SimDiskError::NotMounted(_)) => Ok(false),
            Err(err) => Err(sim_to_disk(err)),
        }
    }

    fn write_slices(
        &self,
        layout: &TorrentStorageLayout,
        file_idx: usize,
        mut file_offset: u64,
        slices: &[&[u8]],
    ) -> Result<(), DiskError> {
        if let Some(gate) = &self.gate {
            gate.wait_before_write(&self.shutdown);
        }
        let entry = layout.files.get(file_idx).ok_or(DiskError::InvalidOffset)?;
        let mut disk = self.disk.lock();
        for &slice in slices {
            disk.write_at(&layout.save_path, &entry.rel_path, file_offset, slice)
                .map_err(sim_to_disk)?;
            let len_u64 = u64::try_from(slice.len()).map_err(|_| DiskError::InvalidOffset)?;
            file_offset = file_offset
                .checked_add(len_u64)
                .ok_or(DiskError::InvalidOffset)?;
        }
        Ok(())
    }

    fn read_exact(
        &self,
        layout: &TorrentStorageLayout,
        file_idx: usize,
        file_offset: u64,
        dst: &mut [u8],
    ) -> Result<(), DiskError> {
        let entry = layout.files.get(file_idx).ok_or(DiskError::InvalidOffset)?;
        let mut disk = self.disk.lock();
        let n = disk
            .read_at(&layout.save_path, &entry.rel_path, file_offset, dst)
            .map_err(sim_to_disk)?;
        if n < dst.len() {
            return Err(DiskError::Io {
                kind: ErrorKind::UnexpectedEof,
                message: "SimDisk short read at EOF".to_owned(),
            });
        }
        Ok(())
    }

    fn read_internal(
        &self,
        _torrent: TorrentId,
        save_path: &str,
        file_name: &str,
        offset: u64,
        dst: &mut [u8],
    ) -> Result<usize, DiskError> {
        let mut disk = self.disk.lock();
        disk.read_at(save_path, file_name, offset, dst)
            .map_err(sim_to_disk)
    }

    fn write_internal(
        &self,
        _torrent: TorrentId,
        save_path: &str,
        file_name: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<(), DiskError> {
        if let Some(gate) = &self.gate {
            gate.wait_before_write(&self.shutdown);
        }
        let mut disk = self.disk.lock();
        disk.write_at(save_path, file_name, offset, data)
            .map(|_| ())
            .map_err(sim_to_disk)
    }

    fn internal_len(
        &self,
        _torrent: TorrentId,
        save_path: &str,
        file_name: &str,
    ) -> Result<Option<u64>, DiskError> {
        let disk = self.disk.lock();
        match disk.file_len(save_path, file_name) {
            Ok(len) => Ok(Some(len)),
            Err(SimDiskError::FileNotFound(_) | SimDiskError::NotMounted(_)) => Ok(None),
            Err(err) => Err(sim_to_disk(err)),
        }
    }

    fn close_torrent_fds(&self, _torrent: TorrentId) {}

    fn delete_torrent_files(
        &self,
        layout: &TorrentStorageLayout,
        part_file_name: &str,
    ) -> Result<(), DiskError> {
        let mut disk = self.disk.lock();
        for entry in &layout.files {
            if entry.is_pad {
                continue;
            }
            match disk.delete_file(&layout.save_path, &entry.rel_path) {
                Ok(()) | Err(SimDiskError::FileNotFound(_)) => {}
                Err(err) => return Err(sim_to_disk(err)),
            }
        }
        match disk.delete_file(&layout.save_path, part_file_name) {
            Ok(()) | Err(SimDiskError::FileNotFound(_)) => {}
            Err(err) => return Err(sim_to_disk(err)),
        }
        Ok(())
    }

    fn move_torrent_files(
        &self,
        layout: &TorrentStorageLayout,
        new_root: &str,
        part_file_name: &str,
    ) -> Result<(), DiskError> {
        let mut disk = self.disk.lock();
        disk.set_mounted(new_root, true);

        let mut moved_paths: Vec<String> = Vec::new();
        for entry in &layout.files {
            if entry.is_pad {
                continue;
            }
            if let Ok(len) = disk.file_len(&layout.save_path, &entry.rel_path) {
                let len_usize = usize::try_from(len).map_err(|_| DiskError::InvalidOffset)?;
                let mut buf = vec![0_u8; len_usize];
                let _ = disk
                    .read_at(&layout.save_path, &entry.rel_path, 0, &mut buf)
                    .map_err(sim_to_disk)?;
                disk.write_at(new_root, &entry.rel_path, 0, &buf)
                    .map_err(sim_to_disk)?;
                moved_paths.push(entry.rel_path.clone());
            }
        }
        if let Ok(len) = disk.file_len(&layout.save_path, part_file_name) {
            let len_usize = usize::try_from(len).map_err(|_| DiskError::InvalidOffset)?;
            let mut buf = vec![0_u8; len_usize];
            let _ = disk
                .read_at(&layout.save_path, part_file_name, 0, &mut buf)
                .map_err(sim_to_disk)?;
            disk.write_at(new_root, part_file_name, 0, &buf)
                .map_err(sim_to_disk)?;
            moved_paths.push(part_file_name.to_owned());
        }

        for rel in moved_paths {
            let _ = disk.delete_file(&layout.save_path, &rel);
        }
        Ok(())
    }

    fn create_symlink(
        &self,
        layout: &TorrentStorageLayout,
        link_rel: &str,
        target: &str,
    ) -> Result<(), DiskError> {
        let mut disk = self.disk.lock();
        disk.create_symlink(&layout.save_path, link_rel, target)
            .map_err(sim_to_disk)
    }

    fn ensure_empty_files(&self, layout: &TorrentStorageLayout) -> Result<(), DiskError> {
        let mut disk = self.disk.lock();
        disk.set_mounted(&layout.save_path, true);
        for entry in &layout.files {
            if !entry.is_pad && entry.priority > 0 && entry.len == 0 {
                let _ = disk
                    .write_at(&layout.save_path, &entry.rel_path, 0, &[])
                    .map_err(sim_to_disk)?;
            }
        }
        Ok(())
    }

    fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(gate) = &self.gate {
            gate.set_paused(false);
        }
    }
}

fn sim_to_disk(err: SimDiskError) -> DiskError {
    match err {
        SimDiskError::NoSpace => DiskError::OutOfSpace,
        SimDiskError::PathConfinementViolation(msg) => DiskError::PathConfinementViolation(msg),
        SimDiskError::NotMounted(msg) | SimDiskError::FileNotFound(msg) => {
            DiskError::MissingFiles(msg)
        }
        SimDiskError::InvalidRange => DiskError::InvalidOffset,
        SimDiskError::TooManyOpenFiles { limit } => DiskError::Io {
            kind: ErrorKind::Other,
            message: format!("too many open files (limit {limit})"),
        },
        SimDiskError::IoError(msg) => DiskError::Io {
            kind: ErrorKind::Other,
            message: msg,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::FileLayoutEntry;
    use std::path::PathBuf;

    const PART_FILE: &str = ".move-test.parts";
    const BLOCK_U64: u64 = BLOCK_SIZE as u64;

    struct MoveFixture {
        base: PathBuf,
        old_root: PathBuf,
        new_root: PathBuf,
        layout: TorrentStorageLayout,
    }

    impl Drop for MoveFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    fn payload(fill: u8) -> Vec<u8> {
        vec![fill; BLOCK_SIZE]
    }

    /// Two payload files (`a.bin`, `sub/b.bin`) plus a `.parts` store under `old/`.
    fn move_fixture(tag: &str) -> MoveFixture {
        let base = std::env::temp_dir().join(format!(
            "bt-disk-move-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let old_root = base.join("old");
        let new_root = base.join("new");
        std::fs::create_dir_all(old_root.join("sub")).unwrap_or_else(|e| panic!("mkdir old: {e}"));
        std::fs::create_dir_all(&new_root).unwrap_or_else(|e| panic!("mkdir new: {e}"));
        std::fs::write(old_root.join("a.bin"), payload(0xA1))
            .unwrap_or_else(|e| panic!("write a.bin: {e}"));
        std::fs::write(old_root.join("sub").join("b.bin"), payload(0xB2))
            .unwrap_or_else(|e| panic!("write b.bin: {e}"));
        std::fs::write(old_root.join(PART_FILE), b"parts-store")
            .unwrap_or_else(|e| panic!("write parts: {e}"));

        let layout = TorrentStorageLayout::new_v1(
            TorrentId(219),
            old_root.display().to_string(),
            u32::try_from(BLOCK_SIZE).unwrap_or(16_384),
            vec![
                FileLayoutEntry {
                    rel_path: "a.bin".to_owned(),
                    len: BLOCK_U64,
                    is_pad: false,
                    priority: 1,
                },
                FileLayoutEntry {
                    rel_path: "sub/b.bin".to_owned(),
                    len: BLOCK_U64,
                    is_pad: false,
                    priority: 1,
                },
            ],
            vec![[0_u8; 20], [0_u8; 20]],
        )
        .unwrap_or_else(|e| panic!("layout: {e}"));

        MoveFixture {
            base,
            old_root,
            new_root,
            layout,
        }
    }

    fn read(path: &Path) -> Option<Vec<u8>> {
        std::fs::read(path).ok()
    }

    /// Regression test: the cross-volume copy fallback must refuse an existing destination with
    /// `AlreadyExists` (matching the rename path), leave pre-existing files and sources intact,
    /// and roll back only what this move created.
    #[test]
    fn move_refuses_existing_destination_and_rolls_back_only_its_own_files() {
        for force_copy in [true, false] {
            let fx = move_fixture(if force_copy {
                "clobber-copy"
            } else {
                "clobber-rename"
            });
            // `a.bin` (first in the batch) is free; `sub/b.bin` (second) already belongs to the user.
            std::fs::create_dir_all(fx.new_root.join("sub"))
                .unwrap_or_else(|e| panic!("mkdir new/sub: {e}"));
            let user_file = fx.new_root.join("sub").join("b.bin");
            std::fs::write(&user_file, b"pre-existing user data")
                .unwrap_or_else(|e| panic!("write user file: {e}"));

            let backend = OsStorageBackend::new(8, OsCacheMode::Auto, false);
            let res = backend.move_torrent_files_with(
                &fx.layout,
                &fx.new_root.display().to_string(),
                PART_FILE,
                force_copy,
            );
            assert!(
                matches!(
                    res,
                    Err(DiskError::Io {
                        kind: ErrorKind::AlreadyExists,
                        ..
                    })
                ),
                "force_copy={force_copy}: expected AlreadyExists, got {res:?}"
            );

            // The user's pre-existing destination file is untouched (not truncated, not deleted).
            assert_eq!(
                read(&user_file).as_deref(),
                Some(b"pre-existing user data".as_slice()),
                "force_copy={force_copy}: pre-existing destination was clobbered"
            );
            // The file this move had already placed at the destination was rolled back...
            assert!(
                !fx.new_root.join("a.bin").exists(),
                "force_copy={force_copy}: partial move was not rolled back"
            );
            assert!(!fx.new_root.join(PART_FILE).exists());
            // ...and every source is intact.
            assert_eq!(read(&fx.old_root.join("a.bin")), Some(payload(0xA1)));
            assert_eq!(
                read(&fx.old_root.join("sub").join("b.bin")),
                Some(payload(0xB2))
            );
            assert_eq!(
                read(&fx.old_root.join(PART_FILE)).as_deref(),
                Some(b"parts-store".as_slice())
            );
            backend.shutdown();
        }
    }

    /// The first file of the batch already exists at the destination: nothing may be created,
    /// removed or modified on either side.
    #[test]
    fn copy_fallback_with_first_destination_taken_changes_nothing() {
        let fx = move_fixture("first-taken");
        let user_file = fx.new_root.join("a.bin");
        std::fs::write(&user_file, b"mine").unwrap_or_else(|e| panic!("write user file: {e}"));

        let backend = OsStorageBackend::new(8, OsCacheMode::Auto, false);
        let res = backend.move_torrent_files_with(
            &fx.layout,
            &fx.new_root.display().to_string(),
            PART_FILE,
            true,
        );
        assert!(matches!(
            res,
            Err(DiskError::Io {
                kind: ErrorKind::AlreadyExists,
                ..
            })
        ));
        assert_eq!(read(&user_file).as_deref(), Some(b"mine".as_slice()));
        assert!(!fx.new_root.join("sub").join("b.bin").exists());
        assert_eq!(read(&fx.old_root.join("a.bin")), Some(payload(0xA1)));
        assert_eq!(
            read(&fx.old_root.join("sub").join("b.bin")),
            Some(payload(0xB2))
        );
        backend.shutdown();
    }

    /// Positive control for the copy fallback: with a free destination everything (payload and
    /// `.parts`) is copied, and the sources are removed only afterwards.
    #[test]
    fn copy_fallback_moves_everything_when_destination_is_free() {
        let fx = move_fixture("copy-ok");
        let backend = OsStorageBackend::new(8, OsCacheMode::Auto, false);
        backend
            .move_torrent_files_with(
                &fx.layout,
                &fx.new_root.display().to_string(),
                PART_FILE,
                true,
            )
            .unwrap_or_else(|e| panic!("copy-fallback move failed: {e}"));

        assert_eq!(read(&fx.new_root.join("a.bin")), Some(payload(0xA1)));
        assert_eq!(
            read(&fx.new_root.join("sub").join("b.bin")),
            Some(payload(0xB2))
        );
        assert_eq!(
            read(&fx.new_root.join(PART_FILE)).as_deref(),
            Some(b"parts-store".as_slice())
        );
        assert!(!fx.old_root.join("a.bin").exists());
        assert!(!fx.old_root.join("sub").join("b.bin").exists());
        assert!(!fx.old_root.join(PART_FILE).exists());

        // Both copied payload files went through MOTW stamping, and none failed.
        let motw = backend.motw_stats();
        assert_eq!(motw.failed, 0, "unexpected MOTW failure: {motw:?}");
        assert_eq!(motw.applied.saturating_add(motw.unsupported), 2);
        backend.shutdown();
    }

    #[test]
    fn motw_recorder_counts_every_outcome_and_keeps_last_failure() {
        let recorder = MotwRecorder::default();
        assert_eq!(recorder.snapshot(), MotwStats::default());

        recorder.record("C:/dl/ok.exe", Ok(true));
        recorder.record("/mnt/fat/skip.exe", Ok(false));
        recorder.record(
            "/dl/first.exe",
            Err(std::io::Error::new(ErrorKind::PermissionDenied, "denied")),
        );
        recorder.record(
            "/dl/second.exe",
            Err(std::io::Error::other("ads write failed")),
        );

        let stats = recorder.snapshot();
        assert_eq!(stats.applied, 1);
        assert_eq!(stats.unsupported, 1);
        assert_eq!(stats.failed, 2);
        assert_eq!(
            stats.last_failure.as_deref(),
            Some("/dl/second.exe: ads write failed")
        );
    }

    /// Regression test: MOTW failures must surface through `motw_stats()` while remaining
    /// non-fatal to the surrounding file operation.
    #[test]
    fn motw_failure_is_reported_and_stays_non_fatal() {
        let fx = move_fixture("motw");
        let backend = OsStorageBackend::new(8, OsCacheMode::Auto, false);
        assert_eq!(backend.motw_stats(), MotwStats::default());

        // Stamping a file that is not there fails inside `apply_url_free_motw` on every platform.
        backend.stamp_new_file_motw(&fx.old_root, "vanished.exe");
        let stats = backend.motw_stats();
        assert_eq!(stats.failed, 1);
        assert_eq!(stats.applied, 0);
        let last = stats
            .last_failure
            .clone()
            .unwrap_or_else(|| panic!("failure message missing"));
        assert!(last.contains("vanished.exe"), "unhelpful message: {last}");

        // The same numbers are visible through the object-safe trait used by the engine.
        let as_trait: &dyn StorageBackend = &backend;
        assert_eq!(as_trait.motw_stats(), stats);

        // A real creation path still succeeds and is counted (stamped, or unsupported here).
        let empty_layout = TorrentStorageLayout::new_v1(
            TorrentId(220),
            fx.old_root.display().to_string(),
            u32::try_from(BLOCK_SIZE).unwrap_or(16_384),
            vec![
                FileLayoutEntry {
                    rel_path: "empty.txt".to_owned(),
                    len: 0,
                    is_pad: false,
                    priority: 1,
                },
                FileLayoutEntry {
                    rel_path: "a.bin".to_owned(),
                    len: BLOCK_U64,
                    is_pad: false,
                    priority: 1,
                },
            ],
            vec![[0_u8; 20]],
        )
        .unwrap_or_else(|e| panic!("layout: {e}"));
        backend
            .ensure_empty_files(&empty_layout)
            .unwrap_or_else(|e| panic!("ensure_empty_files failed: {e}"));
        assert!(fx.old_root.join("empty.txt").is_file());
        let after = backend.motw_stats();
        assert_eq!(after.failed, 1, "creating a file must not add a failure");
        assert_eq!(after.applied.saturating_add(after.unsupported), 1);
        backend.shutdown();
    }
}
