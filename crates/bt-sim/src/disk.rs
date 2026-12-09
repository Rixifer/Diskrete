//! Fault-injecting virtual storage harness (`VirtualStorage`, `SimDisk`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use thiserror::Error;

use crate::rng::{DeterministicRng, SimRng};

const PAGE_SIZE: usize = 4096;
const PAGE_SHIFT: u32 = 12;
const PAGE_MASK_U64: u64 = (PAGE_SIZE as u64) - 1;
const MAX_SYMLINK_HOPS: usize = 16;

/// Errors emitted by `VirtualStorage` / `SimDisk`.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum SimDiskError {
    #[error("simulated out-of-space (ENOSPC)")]
    NoSpace,
    #[error("simulated disk I/O error: {0}")]
    IoError(String),
    #[error("storage root is unmounted: {0}")]
    NotMounted(String),
    #[error("path confinement violation: {0}")]
    PathConfinementViolation(String),
    #[error("too many open files (limit {limit})")]
    TooManyOpenFiles { limit: usize },
    #[error("virtual file not found: {0}")]
    FileNotFound(String),
    #[error("invalid byte offset or overflow")]
    InvalidRange,
}

/// Deterministic fault injection rule queued onto `SimDisk`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SimDiskFault {
    NoSpace,
    IoError(String),
    CorruptRead { xor_mask: u8 },
}

/// Configuration for `SimDisk` capacity, latency, and probabilistic error rates.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SimDiskConfig {
    /// Optional total capacity across all stored blocks in bytes (`None` = unlimited).
    pub capacity_bytes: Option<u64>,
    /// Simulated read operation latency in microseconds.
    pub read_latency_us: u64,
    /// Simulated write operation latency in microseconds.
    pub write_latency_us: u64,
    /// Simulated `fsync` operation latency in microseconds.
    pub fsync_latency_us: u64,
    /// Optional simulated open-FD ceiling (`EMFILE`).
    pub max_open_files: Option<usize>,
    /// Random write `EIO` probability in `[0.0, 1.0]`.
    pub write_io_error_prob: f64,
    /// Random read `EIO` probability in `[0.0, 1.0]`.
    pub read_io_error_prob: f64,
}

impl Default for SimDiskConfig {
    fn default() -> Self {
        Self {
            capacity_bytes: None,
            read_latency_us: 0,
            write_latency_us: 0,
            fsync_latency_us: 0,
            max_open_files: None,
            write_io_error_prob: 0.0,
            read_io_error_prob: 0.0,
        }
    }
}

/// Telemetry counters collected by `SimDisk`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SimDiskStats {
    pub reads: u64,
    pub writes: u64,
    pub fsyncs: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub injected_enospc: u64,
    pub injected_eio: u64,
    pub injected_corruptions: u64,
    pub power_loss_discards: u64,
}

/// Fault-injecting virtual storage contract for deterministic disk tests.
pub trait VirtualStorage: Send {
    fn write_at(
        &mut self,
        root: &str,
        rel_path: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<usize, SimDiskError>;

    fn read_at(
        &mut self,
        root: &str,
        rel_path: &str,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, SimDiskError>;

    fn fsync_all(&mut self, root: &str) -> Result<(), SimDiskError>;

    fn delete_file(&mut self, root: &str, rel_path: &str) -> Result<(), SimDiskError>;

    fn file_len(&self, root: &str, rel_path: &str) -> Result<u64, SimDiskError>;

    fn set_mounted(&mut self, root: &str, mounted: bool);

    fn create_symlink(
        &mut self,
        root: &str,
        link_rel: &str,
        target: &str,
    ) -> Result<(), SimDiskError>;

    fn simulate_power_loss(&mut self);

    fn stats(&self) -> &SimDiskStats;
}

#[derive(Clone, Debug, Default)]
struct FileBacking {
    len: u64,
    pages: BTreeMap<u64, [u8; PAGE_SIZE]>,
}

#[derive(Clone, Debug, Default)]
struct UnflushedChanges {
    len: Option<u64>,
    pages: BTreeMap<u64, [u8; PAGE_SIZE]>,
    deleted: bool,
}

/// Sparse, deterministic, zero-OS-I/O virtual disk supporting fault injection,
/// mount disconnection (`MissingFiles`), symlink confinement,
/// `ENOSPC` capacity ceilings, and power-loss rollback of unflushed writes.
#[derive(Debug)]
pub struct SimDisk {
    config: SimDiskConfig,
    rng: SimRng,
    mounted_roots: BTreeSet<String>,
    durable: BTreeMap<(String, String), FileBacking>,
    unflushed: BTreeMap<(String, String), UnflushedChanges>,
    symlinks: BTreeMap<(String, String), String>,
    open_files: BTreeSet<(String, String)>,
    last_op_latency_us: u64,
    queued_write_faults: VecDeque<SimDiskFault>,
    queued_read_faults: VecDeque<SimDiskFault>,
    stats: SimDiskStats,
}

impl SimDisk {
    /// Creates a new `SimDisk` with the given configuration and PRNG seed.
    #[must_use]
    pub fn new(config: SimDiskConfig, seed: u64) -> Self {
        Self {
            config,
            rng: SimRng::from_seed(seed),
            mounted_roots: BTreeSet::new(),
            durable: BTreeMap::new(),
            unflushed: BTreeMap::new(),
            symlinks: BTreeMap::new(),
            open_files: BTreeSet::new(),
            last_op_latency_us: 0,
            queued_write_faults: VecDeque::new(),
            queued_read_faults: VecDeque::new(),
            stats: SimDiskStats::default(),
        }
    }

    /// Returns the simulated latency (in microseconds) of the most recent disk operation.
    #[must_use]
    pub const fn last_op_latency_us(&self) -> u64 {
        self.last_op_latency_us
    }

    /// Returns the number of currently tracked open virtual files.
    #[must_use]
    pub fn open_file_count(&self) -> usize {
        self.open_files.len()
    }

    /// Explicitly opens a virtual file under `root`, enforcing `max_open_files`.
    pub fn open_file(&mut self, root: &str, rel_path: &str) -> Result<(), SimDiskError> {
        self.ensure_mounted(root)?;
        let confined = self.resolve_confined(root, rel_path)?;
        self.ensure_open_confined(root, &confined)
    }

    /// Closes an open virtual file handle if tracked.
    pub fn close_file(&mut self, root: &str, rel_path: &str) -> Result<bool, SimDiskError> {
        let confined = self.resolve_confined(root, rel_path)?;
        Ok(self.open_files.remove(&(root.to_owned(), confined)))
    }

    fn ensure_open_confined(&mut self, root: &str, confined: &str) -> Result<(), SimDiskError> {
        let key = (root.to_owned(), confined.to_owned());
        if self.open_files.contains(&key) {
            return Ok(());
        }
        if let Some(limit) = self.config.max_open_files
            && self.open_files.len() >= limit
        {
            return Err(SimDiskError::TooManyOpenFiles { limit });
        }
        self.open_files.insert(key);
        Ok(())
    }

    /// Returns the configured simulated latencies and limits.
    #[must_use]
    pub const fn config(&self) -> &SimDiskConfig {
        &self.config
    }

    /// Queues a deterministic fault for the next write operation.
    pub fn queue_write_fault(&mut self, fault: SimDiskFault) {
        self.queued_write_faults.push_back(fault);
    }

    /// Queues a deterministic fault for the next read operation.
    pub fn queue_read_fault(&mut self, fault: SimDiskFault) {
        self.queued_read_faults.push_back(fault);
    }

    /// Returns current total used page-bytes across durable + unflushed storage.
    #[must_use]
    pub fn used_bytes(&self) -> u64 {
        let mut all_keys: BTreeSet<(&str, &str)> = BTreeSet::new();
        for (root, path) in self.durable.keys() {
            all_keys.insert((root.as_str(), path.as_str()));
        }
        for (root, path) in self.unflushed.keys() {
            all_keys.insert((root.as_str(), path.as_str()));
        }

        let mut total = 0_u64;
        for (root, path) in all_keys {
            let key = (root.to_owned(), path.to_owned());
            let unflushed = self.unflushed.get(&key);
            if unflushed.is_some_and(|u| u.deleted) {
                continue;
            }
            let mut page_indices: BTreeSet<u64> = BTreeSet::new();
            if let Some(d) = self.durable.get(&key) {
                for &idx in d.pages.keys() {
                    page_indices.insert(idx);
                }
            }
            if let Some(u) = unflushed {
                for &idx in u.pages.keys() {
                    page_indices.insert(idx);
                }
            }
            let page_count = u64::try_from(page_indices.len()).unwrap_or(u64::MAX);
            total = total.saturating_add(page_count.saturating_mul(PAGE_SIZE as u64));
        }
        total
    }

    fn ensure_mounted(&self, root: &str) -> Result<(), SimDiskError> {
        if root.is_empty() {
            return Err(SimDiskError::PathConfinementViolation(
                "empty root".to_owned(),
            ));
        }
        if !self.mounted_roots.contains(root) {
            return Err(SimDiskError::NotMounted(root.to_owned()));
        }
        Ok(())
    }

    /// Normalizes a relative path and resolves symlinks strictly inside `root`.
    pub fn resolve_confined(&self, root: &str, rel_path: &str) -> Result<String, SimDiskError> {
        let mut current = normalize_relative(rel_path)?;
        for _ in 0..MAX_SYMLINK_HOPS {
            if let Some(target) = self.symlinks.get(&(root.to_owned(), current.clone())) {
                if target.starts_with('/') || target.starts_with('\\') || has_drive_prefix(target) {
                    return Err(SimDiskError::PathConfinementViolation(format!(
                        "absolute symlink escape: {target}"
                    )));
                }
                let parent = match current.rsplit_once('/') {
                    Some((dir, _)) => dir.to_owned(),
                    None => String::new(),
                };
                let joined = if parent.is_empty() {
                    target.clone()
                } else {
                    format!("{parent}/{target}")
                };
                current = normalize_relative(&joined)?;
                continue;
            }
            // Also check whether any directory prefix is a symlink.
            if let Some(redirected) = self.check_dir_prefix_symlink(root, &current)? {
                current = redirected;
                continue;
            }
            return Ok(current);
        }
        Err(SimDiskError::PathConfinementViolation(
            "symlink loop exceeded hop cap".to_owned(),
        ))
    }

    fn check_dir_prefix_symlink(
        &self,
        root: &str,
        norm_path: &str,
    ) -> Result<Option<String>, SimDiskError> {
        let parts: Vec<&str> = norm_path.split('/').collect();
        if parts.len() <= 1 {
            return Ok(None);
        }
        let mut prefix = String::new();
        for (idx, part) in parts.iter().enumerate() {
            if idx == parts.len().saturating_sub(1) {
                break;
            }
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            if let Some(target) = self.symlinks.get(&(root.to_owned(), prefix.clone())) {
                if target.starts_with('/') || target.starts_with('\\') || has_drive_prefix(target) {
                    return Err(SimDiskError::PathConfinementViolation(format!(
                        "directory symlink escape: {target}"
                    )));
                }
                let parent = match prefix.rsplit_once('/') {
                    Some((p, _)) => p,
                    None => "",
                };
                let remainder = parts
                    .get(idx.saturating_add(1)..)
                    .map(|slice| slice.join("/"))
                    .unwrap_or_default();
                let combined = if parent.is_empty() {
                    format!("{target}/{remainder}")
                } else {
                    format!("{parent}/{target}/{remainder}")
                };
                return Ok(Some(normalize_relative(&combined)?));
            }
        }
        Ok(None)
    }

    fn effective_page(&self, key: &(String, String), page_idx: u64) -> [u8; PAGE_SIZE] {
        if let Some(u) = self.unflushed.get(key) {
            if u.deleted {
                return [0_u8; PAGE_SIZE];
            }
            if let Some(page) = u.pages.get(&page_idx) {
                return *page;
            }
        }
        if let Some(d) = self.durable.get(key)
            && let Some(page) = d.pages.get(&page_idx)
        {
            return *page;
        }
        [0_u8; PAGE_SIZE]
    }

    fn effective_len(&self, key: &(String, String)) -> Option<u64> {
        if let Some(u) = self.unflushed.get(key) {
            if u.deleted {
                return None;
            }
            if let Some(len) = u.len {
                return Some(len);
            }
        }
        self.durable.get(key).map(|d| d.len)
    }
}

impl VirtualStorage for SimDisk {
    fn write_at(
        &mut self,
        root: &str,
        rel_path: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<usize, SimDiskError> {
        self.ensure_mounted(root)?;
        let confined = self.resolve_confined(root, rel_path)?;
        self.ensure_open_confined(root, &confined)?;
        self.last_op_latency_us = self.config.write_latency_us;

        if let Some(fault) = self.queued_write_faults.pop_front() {
            match fault {
                SimDiskFault::NoSpace => {
                    self.stats.injected_enospc = self.stats.injected_enospc.saturating_add(1);
                    return Err(SimDiskError::NoSpace);
                }
                SimDiskFault::IoError(msg) => {
                    self.stats.injected_eio = self.stats.injected_eio.saturating_add(1);
                    return Err(SimDiskError::IoError(msg));
                }
                SimDiskFault::CorruptRead { .. } => {}
            }
        }

        if self.rng.gen_bool(self.config.write_io_error_prob) {
            self.stats.injected_eio = self.stats.injected_eio.saturating_add(1);
            return Err(SimDiskError::IoError("probabilistic write EIO".to_owned()));
        }

        let data_len_u64 = u64::try_from(data.len()).map_err(|_| SimDiskError::InvalidRange)?;
        let end_offset = offset
            .checked_add(data_len_u64)
            .ok_or(SimDiskError::InvalidRange)?;

        let key = (root.to_owned(), confined);

        if let Some(cap) = self.config.capacity_bytes {
            let mut new_pages = 0_u64;
            if !data.is_empty() {
                let first_page = offset >> PAGE_SHIFT;
                let last_page = end_offset.saturating_sub(1) >> PAGE_SHIFT;
                let mut page_idx = first_page;
                while page_idx <= last_page {
                    let already_exists = self
                        .unflushed
                        .get(&key)
                        .is_some_and(|u| !u.deleted && u.pages.contains_key(&page_idx))
                        || (self.durable.get(&key).is_some_and(|d| {
                            d.pages.contains_key(&page_idx)
                                && !self.unflushed.get(&key).is_some_and(|u| u.deleted)
                        }));
                    if !already_exists {
                        new_pages = new_pages.saturating_add(1);
                    }
                    page_idx = page_idx.saturating_add(1);
                }
            }
            let projected = self
                .used_bytes()
                .saturating_add(new_pages.saturating_mul(PAGE_SIZE as u64));
            if projected > cap {
                self.stats.injected_enospc = self.stats.injected_enospc.saturating_add(1);
                return Err(SimDiskError::NoSpace);
            }
        }

        let cur_len = self.effective_len(&key).unwrap_or(0);
        let new_len = cur_len.max(end_offset);

        let mut cursor = 0_usize;
        while cursor < data.len() {
            let abs_off = offset.saturating_add(u64::try_from(cursor).unwrap_or(u64::MAX));
            let page_idx = abs_off >> PAGE_SHIFT;
            let intra = (abs_off & PAGE_MASK_U64) as usize;
            let copy_len = (PAGE_SIZE.saturating_sub(intra)).min(data.len().saturating_sub(cursor));

            let mut page = self.effective_page(&key, page_idx);
            if let (Some(dst_slice), Some(src_slice)) = (
                page.get_mut(intra..intra.saturating_add(copy_len)),
                data.get(cursor..cursor.saturating_add(copy_len)),
            ) {
                dst_slice.copy_from_slice(src_slice);
            }

            let entry = self.unflushed.entry(key.clone()).or_default();
            entry.deleted = false;
            entry.pages.insert(page_idx, page);
            cursor = cursor.saturating_add(copy_len);
        }

        let entry = self.unflushed.entry(key).or_default();
        entry.deleted = false;
        entry.len = Some(new_len);

        self.stats.writes = self.stats.writes.saturating_add(1);
        self.stats.bytes_written = self.stats.bytes_written.saturating_add(data_len_u64);
        Ok(data.len())
    }

    fn read_at(
        &mut self,
        root: &str,
        rel_path: &str,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, SimDiskError> {
        self.ensure_mounted(root)?;
        let confined = self.resolve_confined(root, rel_path)?;
        let key = (root.to_owned(), confined.clone());

        let file_len = self
            .effective_len(&key)
            .ok_or_else(|| SimDiskError::FileNotFound(confined.clone()))?;
        self.ensure_open_confined(root, &confined)?;
        self.last_op_latency_us = self.config.read_latency_us;

        let read_fault = self.queued_read_faults.pop_front();
        if let Some(SimDiskFault::IoError(msg)) = &read_fault {
            self.stats.injected_eio = self.stats.injected_eio.saturating_add(1);
            return Err(SimDiskError::IoError(msg.clone()));
        }
        if let Some(SimDiskFault::NoSpace) = &read_fault {
            self.stats.injected_enospc = self.stats.injected_enospc.saturating_add(1);
            return Err(SimDiskError::NoSpace);
        }

        if self.rng.gen_bool(self.config.read_io_error_prob) {
            self.stats.injected_eio = self.stats.injected_eio.saturating_add(1);
            return Err(SimDiskError::IoError("probabilistic read EIO".to_owned()));
        }

        if offset >= file_len || buf.is_empty() {
            self.stats.reads = self.stats.reads.saturating_add(1);
            return Ok(0);
        }

        let avail = file_len.saturating_sub(offset);
        let to_read = usize::try_from(avail).unwrap_or(usize::MAX).min(buf.len());

        let mut cursor = 0_usize;
        while cursor < to_read {
            let abs_off = offset.saturating_add(u64::try_from(cursor).unwrap_or(u64::MAX));
            let page_idx = abs_off >> PAGE_SHIFT;
            let intra = (abs_off & PAGE_MASK_U64) as usize;
            let copy_len = (PAGE_SIZE.saturating_sub(intra)).min(to_read.saturating_sub(cursor));

            let page = self.effective_page(&key, page_idx);
            if let (Some(dst_slice), Some(src_slice)) = (
                buf.get_mut(cursor..cursor.saturating_add(copy_len)),
                page.get(intra..intra.saturating_add(copy_len)),
            ) {
                dst_slice.copy_from_slice(src_slice);
            }
            cursor = cursor.saturating_add(copy_len);
        }

        if let Some(SimDiskFault::CorruptRead { xor_mask }) = read_fault {
            if let Some(first) = buf.get_mut(0) {
                *first ^= xor_mask;
            }
            self.stats.injected_corruptions = self.stats.injected_corruptions.saturating_add(1);
        }

        self.stats.reads = self.stats.reads.saturating_add(1);
        self.stats.bytes_read = self
            .stats
            .bytes_read
            .saturating_add(u64::try_from(to_read).unwrap_or(u64::MAX));
        Ok(to_read)
    }

    fn fsync_all(&mut self, root: &str) -> Result<(), SimDiskError> {
        self.ensure_mounted(root)?;
        let keys: Vec<(String, String)> = self
            .unflushed
            .keys()
            .filter(|(r, _)| r == root)
            .cloned()
            .collect();

        for key in keys {
            if let Some(changes) = self.unflushed.remove(&key) {
                if changes.deleted {
                    self.durable.remove(&key);
                    continue;
                }
                let durable_entry = self.durable.entry(key).or_default();
                if let Some(len) = changes.len {
                    durable_entry.len = len;
                }
                for (page_idx, page) in changes.pages {
                    durable_entry.pages.insert(page_idx, page);
                }
            }
        }
        self.last_op_latency_us = self.config.fsync_latency_us;
        self.stats.fsyncs = self.stats.fsyncs.saturating_add(1);
        Ok(())
    }

    fn delete_file(&mut self, root: &str, rel_path: &str) -> Result<(), SimDiskError> {
        self.ensure_mounted(root)?;
        let norm = normalize_relative(rel_path)?;
        if self.check_dir_prefix_symlink(root, &norm)?.is_some() {
            return Err(SimDiskError::PathConfinementViolation(format!(
                "symlink ancestor component during delete_file: {norm}"
            )));
        }
        let key = (root.to_owned(), norm.clone());
        if self.symlinks.remove(&key).is_some() {
            // Unlink the symlink entry itself without deleting its target file.
            return Ok(());
        }
        let exists = self.effective_len(&key).is_some();
        if !exists {
            return Err(SimDiskError::FileNotFound(norm));
        }
        self.open_files.remove(&key);
        let entry = self.unflushed.entry(key).or_default();
        entry.deleted = true;
        entry.len = None;
        entry.pages.clear();
        Ok(())
    }

    fn file_len(&self, root: &str, rel_path: &str) -> Result<u64, SimDiskError> {
        self.ensure_mounted(root)?;
        let confined = self.resolve_confined(root, rel_path)?;
        let key = (root.to_owned(), confined.clone());
        self.effective_len(&key)
            .ok_or(SimDiskError::FileNotFound(confined))
    }

    fn set_mounted(&mut self, root: &str, mounted: bool) {
        if mounted {
            self.mounted_roots.insert(root.to_owned());
        } else {
            self.mounted_roots.remove(root);
        }
    }

    fn create_symlink(
        &mut self,
        root: &str,
        link_rel: &str,
        target: &str,
    ) -> Result<(), SimDiskError> {
        self.ensure_mounted(root)?;
        let link_norm = normalize_relative(link_rel)?;
        self.symlinks
            .insert((root.to_owned(), link_norm), target.to_owned());
        Ok(())
    }

    fn simulate_power_loss(&mut self) {
        let count = u64::try_from(self.unflushed.len()).unwrap_or(u64::MAX);
        self.unflushed.clear();
        self.open_files.clear();
        self.stats.power_loss_discards = self.stats.power_loss_discards.saturating_add(count);
    }

    fn stats(&self) -> &SimDiskStats {
        &self.stats
    }
}

fn has_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    matches!(
        (bytes.first(), bytes.get(1)),
        (Some(letter), Some(b':')) if letter.is_ascii_alphabetic()
    )
}

fn normalize_relative(raw: &str) -> Result<String, SimDiskError> {
    if raw.is_empty()
        || raw.contains('\0')
        || raw.starts_with('/')
        || raw.starts_with('\\')
        || raw.contains('\\')
        || has_drive_prefix(raw)
    {
        return Err(SimDiskError::PathConfinementViolation(raw.to_owned()));
    }

    let mut stack: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {
                return Err(SimDiskError::PathConfinementViolation(raw.to_owned()));
            }
            ".." => {
                if stack.pop().is_none() {
                    return Err(SimDiskError::PathConfinementViolation(raw.to_owned()));
                }
            }
            normal => stack.push(normal),
        }
    }
    if stack.is_empty() {
        return Err(SimDiskError::PathConfinementViolation(raw.to_owned()));
    }
    Ok(stack.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delete_file_unlinks_symlink_without_deleting_target_and_blocks_symlink_ancestors() {
        let mut disk = SimDisk::new(SimDiskConfig::default(), 11);
        disk.set_mounted("root", true);
        assert!(
            disk.write_at("root", "real/data.bin", 0, b"keep-me")
                .is_ok()
        );
        assert!(disk.fsync_all("root").is_ok());
        assert!(
            disk.create_symlink("root", "alias.bin", "real/data.bin")
                .is_ok()
        );

        // Deleting the symlink removes only the symlink entry and preserves `real/data.bin`.
        assert!(disk.delete_file("root", "alias.bin").is_ok());
        let mut buf = vec![0_u8; 7];
        assert_eq!(disk.read_at("root", "real/data.bin", 0, &mut buf), Ok(7));
        assert_eq!(&buf, b"keep-me");
        assert!(matches!(
            disk.file_len("root", "alias.bin"),
            Err(SimDiskError::FileNotFound(_))
        ));

        // Deleting through a symlinked ancestor directory must fail confinement.
        assert!(disk.create_symlink("root", "dir_link", "real").is_ok());
        assert!(matches!(
            disk.delete_file("root", "dir_link/data.bin"),
            Err(SimDiskError::PathConfinementViolation(_))
        ));
    }
}
