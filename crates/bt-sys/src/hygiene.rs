//! Process memory/core-dump hygiene helpers isolated in `bt-sys`.

use std::io;

/// Summary of OS-level memory/dump protections applied to the current process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcessHygieneReport {
    pub no_new_privs_applied: bool,
    pub non_dumpable_applied: bool,
    pub core_dump_disabled: bool,
    pub wer_excluded: bool,
}

/// Hardens the current process against memory inspection, core dumps, and
/// crash-dump uploads (`no_new_privs` + `PR_SET_DUMPABLE=0` + `RLIMIT_CORE=0` on
/// Unix, `WerAddExcludedApplication` on Windows).
pub fn harden_process_memory_and_dumps() -> io::Result<ProcessHygieneReport> {
    let mut report = ProcessHygieneReport::default();

    #[cfg(target_os = "linux")]
    {
        // SAFETY: `PR_SET_NO_NEW_PRIVS` takes scalar integer args only (`1, 0, 0, 0`).
        let nnp_rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if nnp_rc != 0 {
            return Err(io::Error::last_os_error());
        }
        report.no_new_privs_applied = true;

        // SAFETY: `PR_SET_DUMPABLE` takes scalar integer args only (`0, 0, 0, 0`).
        let dump_rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if dump_rc != 0 {
            return Err(io::Error::last_os_error());
        }
        report.non_dumpable_applied = true;
    }

    #[cfg(unix)]
    {
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `RLIMIT_CORE` reads `zero` from valid stack storage.
        let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const zero) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            // If hard limit is already 0, setting rlim_cur = 0 succeeds or is already 0.
            let mut cur = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: `cur` is valid stack storage for `getrlimit`.
            let get_rc = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &raw mut cur) };
            if get_rc == 0 && cur.rlim_cur == 0 && cur.rlim_max == 0 {
                report.core_dump_disabled = true;
            } else {
                return Err(err);
            }
        } else {
            report.core_dump_disabled = true;
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt as _;
        use windows_sys::Win32::System::ErrorReporting::WerAddExcludedApplication;

        let exe_path = std::env::current_exe()?;
        let wide: Vec<u16> = exe_path
            .as_os_str()
            .encode_wide()
            .chain(core::iter::once(0))
            .collect();
        if wide
            .iter()
            .take(wide.len().saturating_sub(1))
            .any(|&u| u == 0)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "executable path contains embedded NUL",
            ));
        }
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 string and `bAllUsers = 0`
        // registers the exclusion in HKCU for the current user without elevation.
        let hr = unsafe { WerAddExcludedApplication(wide.as_ptr(), 0) };
        if hr < 0 {
            return Err(io::Error::from_raw_os_error(hr));
        }
        report.wer_excluded = true;
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn miri_hygiene_report_default_is_zeroed() {
        let rep = ProcessHygieneReport::default();
        assert!(!rep.no_new_privs_applied);
        assert!(!rep.non_dumpable_applied);
        assert!(!rep.core_dump_disabled);
        assert!(!rep.wer_excluded);
    }

    #[cfg(not(miri))]
    #[test]
    fn os_harden_process_memory_and_dumps_succeeds() {
        let rep = harden_process_memory_and_dumps()
            .unwrap_or_else(|e| panic!("harden_process_memory_and_dumps failed: {e}"));
        #[cfg(target_os = "linux")]
        {
            assert!(rep.no_new_privs_applied);
            assert!(rep.non_dumpable_applied);
            assert!(rep.core_dump_disabled);
        }
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            assert!(rep.core_dump_disabled);
        }
        #[cfg(windows)]
        {
            assert!(rep.wer_excluded);
        }
    }
}
