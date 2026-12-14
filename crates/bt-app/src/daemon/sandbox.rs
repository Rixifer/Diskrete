use std::path::{Path, PathBuf};

use bt_api::RoleSandboxStatus;
use bt_sys::LocalIpcEndpoint;
use bt_sys::sandbox::{SandboxPolicy, SandboxReport};

/// Converts a [`SandboxReport`] into the control-plane [`RoleSandboxStatus`] representation.
#[must_use]
pub fn role_sandbox_status_from_report(report: &SandboxReport) -> RoleSandboxStatus {
    RoleSandboxStatus {
        tier: report.tier.as_str().to_owned(),
        landlock_abi: report.landlock_abi,
        seccomp_mode: report.seccomp_mode.map(str::to_owned),
        job_object_applied: report.job_object_applied,
        mitigations_applied: report.mitigations_applied,
        restricted_token_or_lpac: report.restricted_token_or_lpac,
        seatbelt_applied: report.seatbelt_applied,
        wfp_active_vpn_luid: None,
        detail: report.detail.clone(),
    }
}

pub(super) fn degraded_role_sandbox_status(detail: String) -> RoleSandboxStatus {
    RoleSandboxStatus {
        tier: bt_sys::sandbox::SandboxTier::Degraded.as_str().to_owned(),
        landlock_abi: None,
        seccomp_mode: None,
        job_object_applied: false,
        mitigations_applied: false,
        restricted_token_or_lpac: false,
        seatbelt_applied: false,
        wfp_active_vpn_luid: None,
        detail,
    }
}

fn normalize_wfp_exe_path_str(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b == 0) {
        return None;
    }
    let unc_prefix: String = trimmed
        .chars()
        .take(8)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if unc_prefix == r"\\?\unc\" {
        return None;
    }
    let stripped = if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        if rest.is_empty() {
            return None;
        }
        rest
    } else if trimmed.starts_with(r"\\") {
        return None;
    } else {
        trimmed
    };
    let mut out = String::with_capacity(stripped.len());
    let mut prev_sep = false;
    for ch in stripped.chars() {
        let mapped = if ch == '/' { '\\' } else { ch };
        if mapped == '\\' {
            if !prev_sep {
                out.push('\\');
            }
            prev_sep = true;
        } else {
            prev_sep = false;
            out.push(mapped.to_ascii_lowercase());
        }
    }
    while out.len() > 1 && out.ends_with('\\') {
        if out.len() == 3 && out.as_bytes().get(1) == Some(&b':') {
            break;
        }
        out.pop();
    }
    if out.is_empty() { None } else { Some(out) }
}

fn wfp_exe_paths_match(reported: &str, expected: &std::path::Path) -> bool {
    let resolve_str = |p: &std::path::Path| -> Option<String> {
        let resolved = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        resolved.to_str().map(str::to_owned)
    };
    let rep_trimmed = reported.trim();
    if rep_trimmed.is_empty() {
        return false;
    }
    let Some(rep_raw) = resolve_str(std::path::Path::new(rep_trimmed)) else {
        return false;
    };
    let Some(exp_raw) = resolve_str(expected) else {
        return false;
    };
    match (
        normalize_wfp_exe_path_str(&rep_raw),
        normalize_wfp_exe_path_str(&exp_raw),
    ) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Converts a bounded JSON status reply from `diskrete-wfp-helper` into a [`RoleSandboxStatus`].
#[must_use]
pub fn role_sandbox_status_from_wfp_json(raw_json: &str) -> Option<RoleSandboxStatus> {
    role_sandbox_status_from_wfp_json_for_exe(raw_json, None)
}

/// Converts a bounded JSON status reply from `diskrete-wfp-helper` into a [`RoleSandboxStatus`],
/// optionally requiring `status.target_exe_path` to match `expected_exe`.
#[must_use]
pub fn role_sandbox_status_from_wfp_json_for_exe(
    raw_json: &str,
    expected_exe: Option<&std::path::Path>,
) -> Option<RoleSandboxStatus> {
    let val: serde_json::Value = match serde_json::from_str(raw_json) {
        Ok(v) => v,
        Err(_) => {
            return Some(degraded_role_sandbox_status(
                "WFP helper returned malformed JSON status".to_owned(),
            ));
        }
    };
    if val.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
        let err_msg = val
            .get("error")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown WFP helper error");
        return Some(degraded_role_sandbox_status(format!(
            "WFP helper error: {err_msg}"
        )));
    }
    let Some(st) = val.get("status").and_then(serde_json::Value::as_object) else {
        return Some(degraded_role_sandbox_status(
            "WFP helper reply missing status object".to_owned(),
        ));
    };
    if let Some(expected) = expected_exe {
        let Some(reported) = st
            .get("target_exe_path")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
        else {
            return Some(degraded_role_sandbox_status(
                "WFP helper status missing target_exe_path".to_owned(),
            ));
        };
        if !wfp_exe_paths_match(reported, expected) {
            return Some(degraded_role_sandbox_status(format!(
                "WFP helper targets '{reported}', which does not match current executable"
            )));
        }
    }
    let persistent = st
        .get("persistent_block_installed")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let dynamic = st
        .get("dynamic_session_active")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let loopback = st
        .get("loopback_permit_active")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let verified = st
        .get("persistent_filters_verified")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let wfp_active_vpn_luid = st
        .get("active_vpn_luid")
        .and_then(serde_json::Value::as_u64);
    let detail = st
        .get("detail")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("WFP helper status received")
        .to_owned();

    let tier = if persistent && dynamic && loopback && verified == 4 {
        bt_sys::sandbox::SandboxTier::Enforced
    } else if dynamic && loopback && verified > 0 {
        bt_sys::sandbox::SandboxTier::BestEffort
    } else {
        bt_sys::sandbox::SandboxTier::Degraded
    };

    Some(RoleSandboxStatus {
        tier: tier.as_str().to_owned(),
        landlock_abi: None,
        seccomp_mode: None,
        job_object_applied: false,
        mitigations_applied: false,
        restricted_token_or_lpac: false,
        seatbelt_applied: false,
        wfp_active_vpn_luid,
        detail,
    })
}

#[cfg(windows)]
pub(super) fn configured_wfp_helper_pipe_name() -> Option<String> {
    match std::env::var("BT_WFP_HELPER_PIPE") {
        Ok(val) => {
            let trimmed = val.trim();
            if trimmed.eq_ignore_ascii_case("none") || trimmed.eq_ignore_ascii_case("off") {
                None
            } else if trimmed.is_empty() {
                Some(bt_sys::DEFAULT_WFP_HELPER_PIPE.to_owned())
            } else {
                Some(trimmed.to_owned())
            }
        }
        Err(_) => Some(bt_sys::DEFAULT_WFP_HELPER_PIPE.to_owned()),
    }
}

#[cfg(windows)]
struct ProbeInFlightGuard(std::sync::Arc<std::sync::atomic::AtomicBool>);

#[cfg(windows)]
impl Drop for ProbeInFlightGuard {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::Release);
    }
}

pub(super) async fn probe_optional_wfp_helper_status_guarded(
    in_flight: Option<&std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> Option<Option<RoleSandboxStatus>> {
    #[cfg(windows)]
    {
        let guard = if let Some(flag) = in_flight {
            if flag
                .compare_exchange(
                    false,
                    true,
                    std::sync::atomic::Ordering::AcqRel,
                    std::sync::atomic::Ordering::Acquire,
                )
                .is_err()
            {
                return None;
            }
            Some(ProbeInFlightGuard(std::sync::Arc::clone(flag)))
        } else {
            None
        };

        let Some(pipe_name) = configured_wfp_helper_pipe_name() else {
            drop(guard);
            return Some(None);
        };
        match tokio::time::timeout(
            std::time::Duration::from_millis(350),
            tokio::task::spawn_blocking(move || {
                let _guard = guard;
                bt_sys::probe_wfp_helper_status_json(&pipe_name)
            }),
        )
        .await
        {
            Ok(Ok(Ok(Some(raw)))) => match std::env::current_exe() {
                Ok(current_exe) => Some(role_sandbox_status_from_wfp_json_for_exe(
                    &raw,
                    Some(current_exe.as_path()),
                )),
                Err(err) => Some(Some(degraded_role_sandbox_status(format!(
                    "Unable to resolve current executable path to verify WFP App ID: {err}"
                )))),
            },
            Ok(Ok(Ok(None))) => Some(None),
            Ok(Ok(Err(err))) => Some(Some(degraded_role_sandbox_status(format!(
                "WFP helper probe failed: {err}"
            )))),
            Ok(Err(err)) => Some(Some(degraded_role_sandbox_status(format!(
                "WFP helper probe task error: {err}"
            )))),
            Err(_) => Some(Some(degraded_role_sandbox_status(
                "WFP helper status probe timed out".to_owned(),
            ))),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = in_flight;
        Some(None)
    }
}

pub(super) async fn probe_optional_wfp_helper_status() -> Option<RoleSandboxStatus> {
    probe_optional_wfp_helper_status_guarded(None)
        .await
        .flatten()
}

pub(super) fn build_engine_sandbox_policy(
    data_dir: &Path,
    local_ipc: &LocalIpcEndpoint,
    debug_log_path: Option<&Path>,
    approved_roots: &[PathBuf],
    persisted_net: Option<&bt_core::NetworkSettingsSnapshot>,
) -> SandboxPolicy {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let ro_paths = {
        let mut paths = Vec::new();
        #[cfg(target_os = "linux")]
        for p in [
            "/etc/resolv.conf",
            "/etc/hosts",
            "/etc/nsswitch.conf",
            "/etc/ssl",
            "/etc/ca-certificates",
            "/usr/share/ca-certificates",
            "/etc/localtime",
            "/proc/net",
            "/proc/self",
            "/sys/class/net",
            "/dev/null",
            "/dev/urandom",
            "/dev/random",
        ] {
            paths.push(PathBuf::from(p));
        }
        #[cfg(target_os = "macos")]
        for p in ["/etc", "/private/etc", "/var/run", "/private/var/run"] {
            paths.push(PathBuf::from(p));
        }
        paths
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let ro_paths: Vec<PathBuf> = Vec::new();

    // Include both logical and canonicalized paths so Seatbelt rules match resolved kernel
    // paths (such as `/private/var/...` on macOS) as well as symlinked locations.
    fn push_unique_rw_path(rw_paths: &mut Vec<PathBuf>, path: PathBuf) {
        if path.as_os_str().is_empty() {
            return;
        }
        if !rw_paths.contains(&path) {
            rw_paths.push(path.clone());
        }
        if let Some(canon) = canonicalize_or_longest_existing_ancestor(&path)
            && !rw_paths.contains(&canon)
        {
            rw_paths.push(canon);
        }
    }

    let mut rw_paths = Vec::new();
    push_unique_rw_path(&mut rw_paths, data_dir.to_path_buf());
    #[cfg(unix)]
    if let LocalIpcEndpoint::UnixSocket(ref sock_path) = *local_ipc
        && let Some(parent) = sock_path.parent().filter(|p| !p.as_os_str().is_empty())
    {
        push_unique_rw_path(&mut rw_paths, parent.to_path_buf());
    }
    #[cfg(not(unix))]
    let _ = local_ipc;
    if let Some(log_path) = debug_log_path
        && let Some(parent) = log_path.parent().filter(|p| !p.as_os_str().is_empty())
    {
        push_unique_rw_path(&mut rw_paths, parent.to_path_buf());
    }
    for root in approved_roots {
        push_unique_rw_path(&mut rw_paths, root.clone());
    }
    if let Some(net) = persisted_net
        && let Some(raw) = net.staging_dir.as_deref()
    {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            push_unique_rw_path(&mut rw_paths, PathBuf::from(trimmed));
        }
    }

    SandboxPolicy::for_engine(ro_paths, rw_paths, false)
}

fn canonicalize_or_longest_existing_ancestor(path: &Path) -> Option<PathBuf> {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return Some(canon);
    }
    let mut missing_tail = Vec::new();
    let mut cursor = Some(path);
    while let Some(cur) = cursor {
        if let Ok(canon) = std::fs::canonicalize(cur) {
            let mut resolved = canon;
            for comp in missing_tail.iter().rev() {
                resolved.push(comp);
            }
            return Some(resolved);
        }
        let file_name = cur.file_name()?;
        missing_tail.push(file_name.to_os_string());
        cursor = cur.parent().filter(|p| !p.as_os_str().is_empty());
    }
    None
}

#[cfg(test)]
mod sandbox_policy_tests {
    use super::canonicalize_or_longest_existing_ancestor;

    #[test]
    fn canonicalize_nonexistent_child_uses_longest_existing_ancestor() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0_u128, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "diskrete-sandbox-m12-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir tempdir: {e}"));
        let existing_canon =
            std::fs::canonicalize(&dir).unwrap_or_else(|e| panic!("canonicalize tempdir: {e}"));
        let nonexistent = dir.join("nested").join("newdir");
        let resolved = canonicalize_or_longest_existing_ancestor(&nonexistent)
            .unwrap_or_else(|| panic!("should resolve via existing ancestor"));
        assert_eq!(resolved, existing_canon.join("nested").join("newdir"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, windows))]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::probe_optional_wfp_helper_status_guarded;

    #[tokio::test]
    async fn wfp_probe_in_flight_guard_skips_overlapping_probes_and_resets_after_completion() {
        let in_flight = Arc::new(AtomicBool::new(true));
        let skipped = probe_optional_wfp_helper_status_guarded(Some(&in_flight)).await;
        assert!(
            skipped.is_none(),
            "probe must skip immediately when an earlier probe is still in flight"
        );
        assert!(in_flight.load(Ordering::Acquire));

        in_flight.store(false, Ordering::Release);
        let ran = probe_optional_wfp_helper_status_guarded(Some(&in_flight)).await;
        assert!(ran.is_some(), "probe should execute when idle");
        assert!(
            !in_flight.load(Ordering::Acquire),
            "in_flight flag must be cleared after probe finishes"
        );
    }
}
