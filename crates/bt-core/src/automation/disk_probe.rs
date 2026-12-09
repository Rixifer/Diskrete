use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

use super::AutomationError;

// ============================================================================
// 2. Pre-Start Disk-Space Verification
// ============================================================================

/// Abstraction probing free filesystem space for pre-start verification.
pub trait DiskSpaceProbe: Send + Sync {
    fn available_bytes(&self, path: &Path) -> std::io::Result<u64>;
}

/// OS-backed disk-space probe delegating directly to `bt_sys::fs::available_disk_space`.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsDiskSpaceProbe;

impl DiskSpaceProbe for OsDiskSpaceProbe {
    fn available_bytes(&self, path: &Path) -> std::io::Result<u64> {
        bt_sys::fs::available_disk_space(path)
    }
}

/// Deterministic in-memory [`DiskSpaceProbe`] for unit and E2E simulation tests.
#[derive(Debug, Default)]
pub struct SimDiskSpaceProbe {
    inner: RwLock<SimDiskSpaceState>,
}

#[derive(Debug, Default)]
struct SimDiskSpaceState {
    default_bytes: Option<u64>,
    overrides: BTreeMap<PathBuf, u64>,
}

impl SimDiskSpaceProbe {
    /// Creates a simulated disk-space probe with optional fallback `default_bytes`.
    #[must_use]
    pub fn new(default_bytes: Option<u64>) -> Self {
        Self {
            inner: RwLock::new(SimDiskSpaceState {
                default_bytes,
                overrides: BTreeMap::new(),
            }),
        }
    }

    /// Configures available bytes reported for `path` and its nested descendants.
    pub fn set_available_bytes(&self, path: impl AsRef<Path>, available_bytes: u64) {
        self.inner
            .write()
            .overrides
            .insert(path.as_ref().to_path_buf(), available_bytes);
    }

    /// Removes an override for `path`.
    pub fn clear_path(&self, path: impl AsRef<Path>) {
        self.inner.write().overrides.remove(path.as_ref());
    }
}

impl DiskSpaceProbe for SimDiskSpaceProbe {
    fn available_bytes(&self, path: &Path) -> std::io::Result<u64> {
        let guard = self.inner.read();
        let mut best_len = 0_usize;
        let mut matched: Option<u64> = None;
        for (prefix, &bytes) in &guard.overrides {
            if path == prefix.as_path() || path.starts_with(prefix) {
                let comp_count = prefix.components().count();
                if matched.is_none() || comp_count >= best_len {
                    best_len = comp_count;
                    matched = Some(bytes);
                }
            }
        }
        if let Some(bytes) = matched.or(guard.default_bytes) {
            Ok(bytes)
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("simulated mount unavailable for {}", path.display()),
            ))
        }
    }
}

/// Policy controlling pre-start disk-space verification before starting/resuming torrents.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskSpacePolicy {
    pub pre_start_space_check: bool,
    pub min_free_space_reserve_bytes: u64,
}

/// Verifies `available_bytes >= remaining_bytes + policy.min_free_space_reserve_bytes`
/// when `policy.pre_start_space_check` is enabled, failing closed on `InsufficientDiskSpace`
/// or probe errors.
pub fn verify_pre_start_disk_space(
    probe: &dyn DiskSpaceProbe,
    save_path: &Path,
    remaining_bytes: u64,
    policy: &DiskSpacePolicy,
) -> Result<(), AutomationError> {
    if !policy.pre_start_space_check {
        return Ok(());
    }
    let avail =
        probe
            .available_bytes(save_path)
            .map_err(|err| AutomationError::DiskProbeFailed {
                path: save_path.display().to_string(),
                message: err.to_string(),
            })?;
    if let Err((available_bytes, required_bytes)) = bt_sys::fs::check_disk_space_sufficient(
        avail,
        remaining_bytes,
        policy.min_free_space_reserve_bytes,
    ) {
        return Err(AutomationError::InsufficientDiskSpace {
            path: save_path.display().to_string(),
            available_bytes,
            required_bytes,
        });
    }
    Ok(())
}
