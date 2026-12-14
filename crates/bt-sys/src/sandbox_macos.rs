//! macOS Seatbelt (`sandbox_init_with_parameters`) SBPL profile generator,
//! safe parameter escaper, and process confinement wrapper.

use std::io;
use std::path::{Path, PathBuf};

#[cfg(all(target_os = "macos", not(miri)))]
use crate::sandbox::SandboxReport;
use crate::sandbox::{SandboxPolicy, SandboxRole};

/// Validates and escapes a string literal for SBPL profile inclusion.
///
/// Rejects embedded NUL bytes and control newlines (`\r`, `\n`) so untrusted path
/// characters cannot inject extra SBPL forms.
pub fn escape_sbpl_string(raw: &str) -> io::Result<String> {
    if raw.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SBPL string contains NUL or newline control character",
        ));
    }
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    Ok(out)
}

/// Resolves `path` through its longest existing ancestor so non-existent paths under
/// symlinked directories (such as `/tmp/newdir` -> `/private/tmp/newdir` on macOS) also
/// yield their canonicalized kernel path for Seatbelt `(subpath ...)` rules.
#[cfg_attr(not(all(unix, not(miri))), allow(dead_code))]
fn canonicalize_longest_existing_ancestor(path: &Path) -> Option<PathBuf> {
    if path.as_os_str().is_empty() {
        return None;
    }
    let mut suffix = Vec::new();
    let mut cur = path;
    loop {
        if let Ok(canon) = std::fs::canonicalize(cur) {
            let resolved = suffix
                .into_iter()
                .rev()
                .fold(canon, |acc, seg| acc.join(seg));
            return Some(resolved);
        }
        let name = cur.file_name()?;
        suffix.push(name.to_os_string());
        match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() => cur = p,
            Some(_) if cur != Path::new(".") => cur = Path::new("."),
            _ => return None,
        }
    }
}

fn push_unique_seatbelt_path(out: &mut Vec<PathBuf>, path: &Path) {
    if path.as_os_str().is_empty() {
        return;
    }
    if !out.iter().any(|p| p == path) {
        out.push(path.to_path_buf());
    }
    #[cfg(all(unix, not(miri)))]
    if let Some(canon) = canonicalize_longest_existing_ancestor(path)
        && !out.iter().any(|p| p == &canon)
    {
        out.push(canon);
    }
}

/// Builds a deterministic macOS Seatbelt SBPL profile and validated key/value
/// parameter pairs for `sandbox_init_with_parameters`.
pub fn build_seatbelt_profile(
    policy: &SandboxPolicy,
) -> io::Result<(String, Vec<(String, String)>)> {
    let mut expanded_ro: Vec<PathBuf> = Vec::with_capacity(policy.read_only_paths.len());
    for path in &policy.read_only_paths {
        push_unique_seatbelt_path(&mut expanded_ro, path);
    }
    let mut expanded_rw: Vec<PathBuf> = Vec::with_capacity(policy.read_write_paths.len());
    for path in &policy.read_write_paths {
        push_unique_seatbelt_path(&mut expanded_rw, path);
    }

    let mut params: Vec<(String, String)> = Vec::new();
    let mut ro_rules = String::new();
    for (idx, path) in expanded_ro.iter().enumerate() {
        let key = format!("RO_{idx}");
        let raw = path.to_str().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "macOS sandbox path is not valid UTF-8",
            )
        })?;
        if raw.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "macOS sandbox path contains NUL or newline control character",
            ));
        }
        params.push((key.clone(), raw.to_owned()));
        ro_rules.push_str(&format!("(allow file-read* (subpath (param \"{key}\")))\n"));
    }

    let mut rw_rules = String::new();
    for (idx, path) in expanded_rw.iter().enumerate() {
        let key = format!("RW_{idx}");
        let raw = path.to_str().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "macOS sandbox path is not valid UTF-8",
            )
        })?;
        if raw.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "macOS sandbox path contains NUL or newline control character",
            ));
        }
        params.push((key.clone(), raw.to_owned()));
        rw_rules.push_str(&format!(
            "(allow file-read* file-write* (subpath (param \"{key}\")))\n"
        ));
    }

    let mut sbpl = String::from("(version 1)\n");
    match policy.role {
        SandboxRole::ParserWorker => {
            sbpl.push_str("(deny default)\n");
            sbpl.push_str("(deny process-exec)\n(deny process-fork)\n(deny network*)\n");
            sbpl.push_str("(allow sysctl-read)\n");
            sbpl.push_str(
                "(allow file-read* (literal \"/dev/null\") (literal \"/dev/urandom\") (literal \"/dev/random\"))\n",
            );
        }
        SandboxRole::Engine => {
            sbpl.push_str("(deny default)\n");
            if !policy.allow_child_exec {
                sbpl.push_str("(deny process-exec)\n(deny process-fork)\n");
            } else {
                sbpl.push_str("(allow process-exec)\n(allow process-fork)\n");
            }
            sbpl.push_str(
                "(allow sysctl-read)\n(allow process-info-pidinfo (target self))\n(allow file-read-metadata)\n",
            );
            sbpl.push_str(
                "(allow file-read* \
                 (literal \"/dev/null\") \
                 (literal \"/dev/urandom\") \
                 (literal \"/dev/random\") \
                 (literal \"/var\") \
                 (literal \"/tmp\") \
                 (literal \"/etc/resolv.conf\") \
                 (literal \"/private/etc/resolv.conf\") \
                 (literal \"/private/var/run/resolv.conf\") \
                 (subpath \"/usr/lib\") \
                 (subpath \"/System/Library\") \
                 (subpath \"/Library/Preferences\"))\n",
            );
            if policy.allow_network {
                sbpl.push_str("(allow network*)\n(allow mach-lookup)\n");
            } else {
                sbpl.push_str("(deny network*)\n");
            }
        }
        SandboxRole::ExecLauncher | SandboxRole::Supervisor => {
            // Use `(allow default)` with explicit denies so external scanner and hook binaries
            // spawned by ExecLauncher can complete macOS dyld/libSystem startup while still
            // blocking all network access at the kernel boundary.
            sbpl.push_str("(allow default)\n");
            if !policy.allow_child_exec {
                sbpl.push_str("(deny process-exec)\n(deny process-fork)\n");
            }
            if !policy.allow_network {
                sbpl.push_str("(deny network*)\n");
            }
            if matches!(policy.role, SandboxRole::ExecLauncher)
                || !policy.read_write_paths.is_empty()
            {
                sbpl.push_str("(deny file-write*)\n");
            }
        }
    }

    sbpl.push_str(&ro_rules);
    sbpl.push_str(&rw_rules);
    Ok((sbpl, params))
}

/// Applies a macOS Seatbelt SBPL sandbox to the calling process via `sandbox_init_with_parameters`.
#[cfg(all(target_os = "macos", not(miri)))]
pub(crate) fn apply_macos_sandbox(policy: &SandboxPolicy) -> io::Result<SandboxReport> {
    platform::apply_macos_sandbox_impl(policy)
}

#[cfg(all(target_os = "macos", not(miri)))]
mod platform {
    use core::ffi::CStr;
    use std::ffi::CString;
    use std::io;

    use super::build_seatbelt_profile;
    use crate::sandbox::{SandboxPolicy, SandboxReport, SandboxTier};

    // Seatbelt API symbols exported by `libSystem.dylib` on macOS.
    // SAFETY: External declarations only; all FFI calls below uphold valid NUL-terminated
    // pointers and release `errorbuf` via `sandbox_free_error`.
    unsafe extern "C" {
        fn sandbox_init_with_parameters(
            profile: *const libc::c_char,
            flags: u64,
            parameters: *const *const libc::c_char,
            errorbuf: *mut *mut libc::c_char,
        ) -> libc::c_int;
        fn sandbox_free_error(errorbuf: *mut libc::c_char);
    }

    pub(super) fn apply_macos_sandbox_impl(policy: &SandboxPolicy) -> io::Result<SandboxReport> {
        let (profile, params) = build_seatbelt_profile(policy)?;
        let c_profile = CString::new(profile).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "SBPL profile contains interior NUL",
            )
        })?;

        let mut owned_cstrs: Vec<CString> = Vec::with_capacity(params.len().saturating_mul(2));
        for (k, v) in params {
            let ck = CString::new(k).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "SBPL key contains NUL")
            })?;
            let cv = CString::new(v).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "SBPL value contains NUL")
            })?;
            owned_cstrs.push(ck);
            owned_cstrs.push(cv);
        }

        let mut ptrs: Vec<*const libc::c_char> =
            Vec::with_capacity(owned_cstrs.len().saturating_add(1));
        for item in &owned_cstrs {
            ptrs.push(item.as_ptr());
        }
        ptrs.push(core::ptr::null());

        let mut error_buf: *mut libc::c_char = core::ptr::null_mut();
        // SAFETY: `c_profile` and every non-null entry in `ptrs` remain valid, NUL-terminated
        // C strings for the entire `sandbox_init_with_parameters` call, terminated by `NULL`.
        let rc = unsafe {
            sandbox_init_with_parameters(c_profile.as_ptr(), 0, ptrs.as_ptr(), &raw mut error_buf)
        };
        if rc != 0 {
            let err_msg = if error_buf.is_null() {
                "sandbox_init_with_parameters failed".to_owned()
            } else {
                // SAFETY: `error_buf` is a NUL-terminated C string allocated by Seatbelt until
                // freed via `sandbox_free_error`.
                let msg = unsafe { CStr::from_ptr(error_buf) }
                    .to_string_lossy()
                    .into_owned();
                // SAFETY: Free Seatbelt-allocated error string exactly once.
                unsafe { sandbox_free_error(error_buf) };
                msg
            };
            if policy.fail_closed {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, err_msg));
            }
            return Ok(SandboxReport {
                role: policy.role,
                tier: SandboxTier::Degraded,
                landlock_abi: None,
                seccomp_mode: None,
                job_object_applied: false,
                mitigations_applied: false,
                restricted_token_or_lpac: false,
                seatbelt_applied: false,
                detail: err_msg,
            });
        }

        Ok(SandboxReport {
            role: policy.role,
            tier: SandboxTier::Enforced,
            landlock_abi: None,
            seccomp_mode: None,
            job_object_applied: false,
            mitigations_applied: false,
            restricted_token_or_lpac: false,
            seatbelt_applied: true,
            detail: "seatbelt=applied".to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn miri_seatbelt_profiles_and_escaping() {
        let Ok(escaped) = escape_sbpl_string(r#"C:\Users\"test"\dir"#) else {
            panic!("valid path must escape cleanly");
        };
        assert_eq!(escaped, r#"C:\\Users\\\"test\"\\dir"#);
        assert!(escape_sbpl_string("bad\npath").is_err());
        assert!(escape_sbpl_string("bad\0path").is_err());

        let pw = SandboxPolicy::for_parser_worker(true);
        let Ok((pw_sbpl, pw_params)) = build_seatbelt_profile(&pw) else {
            panic!("parser worker SBPL must build");
        };
        assert!(pw_sbpl.starts_with("(version 1)\n(deny default)\n"));
        assert!(pw_sbpl.contains("(deny process-exec)"));
        assert!(pw_sbpl.contains("(deny network*)"));
        assert!(pw_params.is_empty());

        let eng = SandboxPolicy::for_engine(
            vec![PathBuf::from("/tmp/ro")],
            vec![PathBuf::from("/tmp/rw\"quoted")],
            true,
        );
        let Ok((eng_sbpl, eng_params)) = build_seatbelt_profile(&eng) else {
            panic!("engine SBPL must build");
        };
        assert!(eng_sbpl.contains("(deny default)"));
        assert!(eng_sbpl.contains("(deny process-exec)"));
        assert!(eng_sbpl.contains("(allow file-read-metadata)"));
        assert!(eng_sbpl.contains("(allow network*)"));
        assert!(eng_sbpl.contains("(allow file-read* (subpath (param \"RO_0\")))"));
        assert!(eng_sbpl.contains("(allow file-read* file-write* (subpath (param \"RW_0\")))"));
        assert!(eng_params.contains(&("RO_0".to_owned(), "/tmp/ro".to_owned())));
        assert!(eng_params.iter().any(|(_, v)| v == "/tmp/rw\"quoted"));
        #[cfg(target_os = "macos")]
        {
            assert!(eng_params.iter().any(|(_, v)| v == "/private/tmp/ro"));
            assert!(
                eng_params
                    .iter()
                    .any(|(_, v)| v == "/private/tmp/rw\"quoted")
            );
        }

        let ex = SandboxPolicy::for_exec_launcher(Vec::new(), Vec::new(), false);
        let Ok((ex_sbpl, ex_params)) = build_seatbelt_profile(&ex) else {
            panic!("exec launcher SBPL must build");
        };
        assert!(ex_sbpl.starts_with("(version 1)\n(allow default)\n"));
        assert!(ex_sbpl.contains("(deny network*)"));
        assert!(!ex_sbpl.contains("(deny process-exec)"));
        assert!(ex_params.is_empty());
    }

    #[cfg(all(unix, not(miri)))]
    #[test]
    fn seatbelt_profile_canonicalizes_longest_existing_ancestor_for_nonexistent_paths() {
        let uniq = format!("bt-sys-sb-m12-{}", std::process::id());
        let base = std::env::temp_dir().join(uniq);
        let real_dir = base.join("real_target");
        let sym_dir = base.join("sym_link");
        std::fs::create_dir_all(&real_dir).unwrap_or_else(|e| panic!("mkdir real_dir: {e}"));
        std::os::unix::fs::symlink(&real_dir, &sym_dir)
            .unwrap_or_else(|e| panic!("symlink sym_dir: {e}"));

        let canon_real =
            std::fs::canonicalize(&real_dir).unwrap_or_else(|e| panic!("canonicalize: {e}"));
        let logical_ro = sym_dir.join("ro_missing").join("leaf");
        let expected_canon_ro = canon_real.join("ro_missing").join("leaf");
        let logical_rw = sym_dir.join("rw_missing").join("nested").join("dir");
        let expected_canon_rw = canon_real.join("rw_missing").join("nested").join("dir");

        // Passing the logical path alone must emit both logical and canonicalized-ancestor paths.
        let policy =
            SandboxPolicy::for_engine(vec![logical_ro.clone()], vec![logical_rw.clone()], true);
        let (sbpl, params) = build_seatbelt_profile(&policy)
            .unwrap_or_else(|e| panic!("build_seatbelt_profile failed: {e}"));

        assert_eq!(
            params,
            vec![
                ("RO_0".to_owned(), logical_ro.to_string_lossy().into_owned()),
                (
                    "RO_1".to_owned(),
                    expected_canon_ro.to_string_lossy().into_owned()
                ),
                ("RW_0".to_owned(), logical_rw.to_string_lossy().into_owned()),
                (
                    "RW_1".to_owned(),
                    expected_canon_rw.to_string_lossy().into_owned()
                ),
            ]
        );
        assert!(sbpl.contains("(allow file-read* (subpath (param \"RO_0\")))"));
        assert!(sbpl.contains("(allow file-read* (subpath (param \"RO_1\")))"));
        assert!(sbpl.contains("(allow file-read* file-write* (subpath (param \"RW_0\")))"));
        assert!(sbpl.contains("(allow file-read* file-write* (subpath (param \"RW_1\")))"));

        // Passing both explicitly must deduplicate cleanly without duplicate params.
        let dedup_policy =
            SandboxPolicy::for_engine(vec![], vec![logical_rw.clone(), expected_canon_rw], true);
        let (_, dedup_params) = build_seatbelt_profile(&dedup_policy)
            .unwrap_or_else(|e| panic!("dedup build_seatbelt_profile failed: {e}"));
        assert_eq!(dedup_params.len(), 2);

        let _ = std::fs::remove_dir_all(&base);
    }
}
