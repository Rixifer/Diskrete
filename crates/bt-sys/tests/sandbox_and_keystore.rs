//! OS-level sandbox child-process verification tests for `bt-sys`.
//!
//! All tests that apply process-wide confinement (`apply_current_process_sandbox`) run inside
//! dedicated spawned child processes so the `cargo test` harness itself is never sandboxed.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[cfg(all(not(miri), windows))]
mod windows_tests {
    use std::ffi::OsStr;
    use std::io::Read as _;
    use std::path::Path;
    use std::process::{Command, Stdio};

    use bt_sys::sandbox::{
        SandboxPolicy, SandboxRole, SandboxTier, apply_current_process_sandbox,
        spawn_confined_child,
    };
    use bt_sys::sandbox_windows::{ConfinedJobObject, spawn_windows_restricted_worker};

    const CHILD_ENV: &str = "DISKRETE_WIN_SANDBOX_CHILD";

    fn spawn_self_ignored(test_name: &str) -> std::process::Output {
        let exe = std::env::current_exe().unwrap_or_else(|e| panic!("current_exe failed: {e}"));
        let mut cmd = Command::new(&exe);
        cmd.args(["--ignored", "--exact", test_name, "--nocapture"])
            .env(CHILD_ENV, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let policy = SandboxPolicy::for_exec_launcher(vec![], vec![], false);
        let confined = spawn_confined_child(&mut cmd, &policy)
            .unwrap_or_else(|e| panic!("spawn_confined_child failed: {e}"));
        confined
            .child
            .wait_with_output()
            .unwrap_or_else(|e| panic!("wait_with_output failed: {e}"))
    }

    #[test]
    #[ignore]
    fn win_child_parser_worker_mitigations_block_child_exec() {
        if std::env::var_os(CHILD_ENV).is_none() {
            return;
        }
        let policy = SandboxPolicy::for_parser_worker(true);
        let report = apply_current_process_sandbox(&policy)
            .unwrap_or_else(|e| panic!("apply_current_process_sandbox failed: {e}"));
        assert_eq!(report.role, SandboxRole::ParserWorker);
        assert!(report.mitigations_applied);
        assert!(!report.restricted_token_or_lpac);
        assert_eq!(
            report.tier,
            SandboxTier::BestEffort,
            "unrestricted token ParserWorker must cap tier at BestEffort"
        );

        // `ProcessChildProcessPolicy` must block creating any child process.
        let spawn_res = Command::new("cmd.exe").args(["/C", "exit 0"]).spawn();
        assert!(
            spawn_res.is_err(),
            "ProcessChildProcessPolicy must block child process spawn inside ParserWorker"
        );
    }

    #[test]
    fn windows_parser_worker_mitigations_and_child_block_in_subprocess() {
        let output = spawn_self_ignored(
            "windows_tests::win_child_parser_worker_mitigations_block_child_exec",
        );
        assert!(
            output.status.success(),
            "confined Windows child failed: status={:?} stdout={} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn windows_restricted_worker_and_confined_job_object_lifecycle() {
        let job = ConfinedJobObject::new(false)
            .unwrap_or_else(|e| panic!("ConfinedJobObject::new failed: {e}"));
        drop(job);

        let exe = std::env::current_exe().unwrap_or_else(|e| panic!("current_exe failed: {e}"));
        let policy = SandboxPolicy::for_parser_worker(false);
        let mut child =
            spawn_windows_restricted_worker(&exe, &[OsStr::new("--list")], None::<&Path>, &policy)
                .unwrap_or_else(|e| panic!("spawn_windows_restricted_worker failed: {e}"));
        assert!(child.report.job_object_applied);
        assert!(child.report.restricted_token_or_lpac);
        assert!(
            child.stdin.is_some(),
            "restricted worker must expose stdin pipe"
        );
        drop(child.stdin.take());
        assert!(matches!(
            child.report.tier,
            SandboxTier::Enforced | SandboxTier::BestEffort
        ));

        let status = child
            .wait()
            .unwrap_or_else(|e| panic!("restricted worker wait failed: {e}"));
        assert!(status.success(), "restricted worker exited with {status:?}");
        if let Some(mut stdout) = child.stdout.take() {
            let mut out = String::new();
            let _ = stdout.read_to_string(&mut out);
            assert!(out.contains("windows_tests::"), "expected test list output");
        }
    }

    #[test]
    fn windows_fail_closed_restricted_worker_enforces_low_integrity_token() {
        let exe = std::env::current_exe().unwrap_or_else(|e| panic!("current_exe failed: {e}"));
        // `allow_network: true` bypasses AppContainer and exercises the `CreateRestrictedToken`
        // fallback directly; `fail_closed: true` must apply Low Integrity (`S-1-16-4096`).
        let policy = SandboxPolicy {
            role: SandboxRole::Engine,
            read_only_paths: Vec::new(),
            read_write_paths: Vec::new(),
            allow_network: true,
            allow_child_exec: false,
            fail_closed: true,
        };
        let mut child =
            spawn_windows_restricted_worker(&exe, &[OsStr::new("--list")], None::<&Path>, &policy)
                .unwrap_or_else(|e| panic!("spawn_windows_restricted_worker failed: {e}"));
        assert!(child.report.restricted_token_or_lpac);
        assert!(
            child.report.detail.contains("restricted_token_low_il"),
            "fail-closed restricted token worker must apply Low Integrity, got: {}",
            child.report.detail
        );
        drop(child.stdin.take());
        let status = child
            .wait()
            .unwrap_or_else(|e| panic!("restricted worker wait failed: {e}"));
        assert!(status.success(), "restricted worker exited with {status:?}");
    }
}

#[cfg(all(not(miri), target_os = "linux"))]
mod linux_tests {
    use std::os::unix::process::ExitStatusExt as _;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    use bt_sys::sandbox::{
        SandboxPolicy, SandboxRole, SandboxTier, apply_current_process_sandbox,
        spawn_confined_child,
    };

    const CHILD_ENV: &str = "DISKRETE_LINUX_SANDBOX_CHILD";
    const CHILD_ALLOWED_DIR_ENV: &str = "DISKRETE_LINUX_SANDBOX_RW_DIR";
    const CHILD_DENIED_FILE_ENV: &str = "DISKRETE_LINUX_SANDBOX_DENIED_FILE";

    fn spawn_self_ignored(test_name: &str, envs: &[(&str, &str)]) -> std::process::Output {
        let exe = std::env::current_exe().unwrap_or_else(|e| panic!("current_exe failed: {e}"));
        let mut cmd = Command::new(&exe);
        cmd.args(["--ignored", "--exact", test_name, "--nocapture"])
            .env(CHILD_ENV, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let policy = SandboxPolicy::for_exec_launcher(vec![], vec![], false);
        let mut confined = spawn_confined_child(&mut cmd, &policy)
            .unwrap_or_else(|e| panic!("spawn_confined_child failed: {e}"));
        let _ = confined.try_wait();
        confined
            .child
            .wait_with_output()
            .unwrap_or_else(|e| panic!("wait_with_output failed: {e}"))
    }

    #[test]
    #[ignore]
    fn linux_child_parser_worker_allowed_ops() {
        if std::env::var_os(CHILD_ENV).is_none() {
            return;
        }
        let policy = SandboxPolicy::for_parser_worker(true);
        let report = apply_current_process_sandbox(&policy)
            .unwrap_or_else(|e| panic!("ParserWorker sandbox failed: {e}"));
        assert_eq!(report.role, SandboxRole::ParserWorker);
        assert_eq!(report.seccomp_mode, Some("allowlist"));
        assert!(matches!(
            report.tier,
            SandboxTier::Enforced | SandboxTier::BestEffort
        ));

        // Allowed operations: heap allocation, getrandom, stdout write.
        let mut buf = vec![0_u8; 64];
        getrandom::fill(&mut buf).unwrap_or_else(|e| panic!("getrandom failed: {e}"));
        println!("parser_worker_ok:{}", buf.len());
    }

    #[test]
    #[ignore]
    fn linux_child_parser_worker_kills_socket_syscall() {
        if std::env::var_os(CHILD_ENV).is_none() {
            return;
        }
        let policy = SandboxPolicy::for_parser_worker(true);
        let _report = apply_current_process_sandbox(&policy)
            .unwrap_or_else(|e| panic!("ParserWorker sandbox failed: {e}"));
        // SAFETY: Intentionally invokes `socket` under Seccomp allowlist to prove kernel termination.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
        if fd >= 0 {
            // SAFETY: Close descriptor if kernel unexpectedly permitted `socket`.
            unsafe {
                let _ = libc::close(fd);
            }
        }
        std::process::exit(99);
    }

    #[test]
    #[ignore]
    fn linux_child_engine_landlock_and_denylist() {
        if std::env::var_os(CHILD_ENV).is_none() {
            return;
        }
        let rw_dir = PathBuf::from(
            std::env::var_os(CHILD_ALLOWED_DIR_ENV).unwrap_or_else(|| panic!("missing rw dir env")),
        );
        let denied_file = PathBuf::from(
            std::env::var_os(CHILD_DENIED_FILE_ENV)
                .unwrap_or_else(|| panic!("missing denied file env")),
        );
        let policy = SandboxPolicy::for_engine(
            vec![PathBuf::from("/lib"), PathBuf::from("/usr/lib")],
            vec![rw_dir.clone()],
            true,
        );
        let report = apply_current_process_sandbox(&policy)
            .unwrap_or_else(|e| panic!("Engine sandbox failed: {e}"));
        assert_eq!(report.seccomp_mode, Some("denylist"));

        // `io_uring_setup` (425 on both x86_64 and aarch64) must fail with `EPERM`.
        let mut params = [0_u8; 120];
        // SAFETY: `params` is zero-initialized writable buffer for `io_uring_setup` syscall check.
        let uring_rc = unsafe { libc::syscall(425, 4_u32, params.as_mut_ptr()) };
        assert_eq!(uring_rc, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );

        // `execve` must also fail with `EPERM`.
        let exec_err = Command::new("/bin/true").spawn().err();
        assert_eq!(exec_err.and_then(|e| e.raw_os_error()), Some(libc::EPERM));

        // Inside `rw_dir` succeeds; outside `rw_dir` fails with EACCES when Landlock is active.
        std::fs::write(rw_dir.join("ok.txt"), b"ok")
            .unwrap_or_else(|e| panic!("writing inside allowed rw_dir failed: {e}"));
        if report.landlock_abi.is_some() {
            let outside_res = std::fs::read(&denied_file);
            assert!(
                outside_res.is_err(),
                "Landlock must block reading files outside policy paths"
            );
        }
    }

    #[test]
    fn linux_parser_worker_and_engine_sandboxes_in_subprocesses() {
        let ok_out = spawn_self_ignored("linux_tests::linux_child_parser_worker_allowed_ops", &[]);
        assert!(
            ok_out.status.success(),
            "ParserWorker child failed: status={:?} stderr={}",
            ok_out.status,
            String::from_utf8_lossy(&ok_out.stderr)
        );
        assert!(String::from_utf8_lossy(&ok_out.stdout).contains("parser_worker_ok:64"));

        let killed_out = spawn_self_ignored(
            "linux_tests::linux_child_parser_worker_kills_socket_syscall",
            &[],
        );
        assert_eq!(
            killed_out.status.signal(),
            Some(libc::SIGSYS),
            "ParserWorker attempting socket() must be killed by SIGSYS, got {:?}",
            killed_out.status
        );

        let uniq = format!("bt_sys_ll_{}", std::process::id());
        let base = std::env::temp_dir().join(uniq);
        let rw_dir = base.join("allowed_rw");
        let denied_file = base.join("secret_outside.txt");
        std::fs::create_dir_all(&rw_dir).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(&denied_file, b"top-secret").unwrap_or_else(|e| panic!("{e}"));

        let rw_str = rw_dir.to_string_lossy().into_owned();
        let denied_str = denied_file.to_string_lossy().into_owned();
        let eng_out = spawn_self_ignored(
            "linux_tests::linux_child_engine_landlock_and_denylist",
            &[
                (CHILD_ALLOWED_DIR_ENV, &rw_str),
                (CHILD_DENIED_FILE_ENV, &denied_str),
            ],
        );
        let _ = std::fs::remove_dir_all(&base);
        assert!(
            eng_out.status.success(),
            "Engine child failed: status={:?} stderr={}",
            eng_out.status,
            String::from_utf8_lossy(&eng_out.stderr)
        );
    }
}

#[cfg(all(not(miri), target_os = "macos"))]
mod macos_tests {
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    use bt_sys::sandbox::{
        SandboxPolicy, SandboxRole, SandboxTier, apply_current_process_sandbox,
        spawn_confined_child,
    };

    const CHILD_ENV: &str = "DISKRETE_MACOS_SANDBOX_CHILD";
    const CHILD_ALLOWED_DIR_ENV: &str = "DISKRETE_MACOS_SANDBOX_RW_DIR";
    const CHILD_DENIED_FILE_ENV: &str = "DISKRETE_MACOS_SANDBOX_DENIED_FILE";

    fn spawn_self_ignored(test_name: &str, envs: &[(&str, &str)]) -> std::process::Output {
        let exe = std::env::current_exe().unwrap_or_else(|e| panic!("current_exe failed: {e}"));
        let mut cmd = Command::new(&exe);
        cmd.args(["--ignored", "--exact", test_name, "--nocapture"])
            .env(CHILD_ENV, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let policy = SandboxPolicy::for_exec_launcher(vec![], vec![], false);
        let confined = spawn_confined_child(&mut cmd, &policy)
            .unwrap_or_else(|e| panic!("spawn_confined_child failed: {e}"));
        confined
            .child
            .wait_with_output()
            .unwrap_or_else(|e| panic!("wait_with_output failed: {e}"))
    }

    #[test]
    #[ignore]
    fn macos_child_parser_worker_blocks_socket_fs_and_exec() {
        if std::env::var_os(CHILD_ENV).is_none() {
            return;
        }
        let policy = SandboxPolicy::for_parser_worker(true);
        let report = apply_current_process_sandbox(&policy)
            .unwrap_or_else(|e| panic!("ParserWorker Seatbelt sandbox failed: {e}"));
        assert_eq!(report.role, SandboxRole::ParserWorker);
        assert!(report.seatbelt_applied);
        assert_eq!(report.tier, SandboxTier::Enforced);

        let mut buf = vec![0_u8; 64];
        getrandom::fill(&mut buf).unwrap_or_else(|e| panic!("getrandom failed: {e}"));
        println!("parser_worker_ok:{}", buf.len());

        // SAFETY: Intentionally invokes `socket` under Seatbelt `(deny network*)` to verify failure.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
        if fd >= 0 {
            // SAFETY: Close unexpected socket before failing test.
            unsafe {
                let _ = libc::close(fd);
            }
            panic!("Seatbelt ParserWorker must block socket()");
        }
        let sock_err = std::io::Error::last_os_error();
        assert!(
            matches!(sock_err.raw_os_error(), Some(libc::EPERM | libc::EACCES)),
            "expected EPERM/EACCES from blocked socket(), got {sock_err}"
        );

        let passwd_err = std::fs::read("/etc/passwd")
            .err()
            .unwrap_or_else(|| panic!("Seatbelt ParserWorker must block /etc/passwd read"));
        assert_eq!(passwd_err.kind(), std::io::ErrorKind::PermissionDenied);

        let exec_err = Command::new("/usr/bin/true")
            .spawn()
            .err()
            .unwrap_or_else(|| panic!("Seatbelt ParserWorker must block process-exec"));
        assert_eq!(exec_err.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[test]
    #[ignore]
    fn macos_child_engine_seatbelt_confines_fs_and_blocks_exec() {
        if std::env::var_os(CHILD_ENV).is_none() {
            return;
        }
        let rw_dir = PathBuf::from(
            std::env::var_os(CHILD_ALLOWED_DIR_ENV).unwrap_or_else(|| panic!("missing rw dir env")),
        );
        let denied_file = PathBuf::from(
            std::env::var_os(CHILD_DENIED_FILE_ENV)
                .unwrap_or_else(|| panic!("missing denied file env")),
        );
        let policy = SandboxPolicy::for_engine(Vec::new(), vec![rw_dir.clone()], true);
        let report = apply_current_process_sandbox(&policy)
            .unwrap_or_else(|e| panic!("Engine Seatbelt sandbox failed: {e}"));
        assert_eq!(report.role, SandboxRole::Engine);
        assert!(report.seatbelt_applied);
        assert_eq!(report.tier, SandboxTier::Enforced);

        let ok_path = rw_dir.join("ok.txt");
        std::fs::write(&ok_path, b"ok")
            .unwrap_or_else(|e| panic!("writing inside allowed rw_dir failed: {e}"));
        let read_back = std::fs::read_to_string(&ok_path)
            .unwrap_or_else(|e| panic!("reading inside allowed rw_dir failed: {e}"));
        assert_eq!(read_back, "ok");

        let denied_err = std::fs::read(&denied_file)
            .err()
            .unwrap_or_else(|| panic!("Seatbelt Engine must block read outside rw_dir"));
        assert_eq!(denied_err.kind(), std::io::ErrorKind::PermissionDenied);

        let exec_err = Command::new("/usr/bin/true")
            .spawn()
            .err()
            .unwrap_or_else(|| panic!("Seatbelt Engine must block process-exec"));
        assert_eq!(exec_err.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn macos_parser_worker_and_engine_sandboxes_in_subprocesses() {
        let ok_out = spawn_self_ignored(
            "macos_tests::macos_child_parser_worker_blocks_socket_fs_and_exec",
            &[],
        );
        assert!(
            ok_out.status.success(),
            "ParserWorker Seatbelt child failed: status={:?} stdout={} stderr={}",
            ok_out.status,
            String::from_utf8_lossy(&ok_out.stdout),
            String::from_utf8_lossy(&ok_out.stderr)
        );
        assert!(String::from_utf8_lossy(&ok_out.stdout).contains("parser_worker_ok:64"));

        let uniq = format!("bt_sys_sb_{}", std::process::id());
        let base = std::env::temp_dir().join(uniq);
        let rw_dir = base.join("allowed_rw");
        let denied_file = base.join("secret_outside.txt");
        std::fs::create_dir_all(&rw_dir).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(&denied_file, b"top-secret").unwrap_or_else(|e| panic!("{e}"));

        // Canonicalize paths so `/var/...` resolves to `/private/var/...` for Seatbelt `(subpath ...)`.
        let rw_canon = std::fs::canonicalize(&rw_dir).unwrap_or_else(|e| panic!("{e}"));
        let denied_canon = std::fs::canonicalize(&denied_file).unwrap_or_else(|e| panic!("{e}"));
        let rw_str = rw_canon.to_string_lossy().into_owned();
        let denied_str = denied_canon.to_string_lossy().into_owned();
        let eng_out = spawn_self_ignored(
            "macos_tests::macos_child_engine_seatbelt_confines_fs_and_blocks_exec",
            &[
                (CHILD_ALLOWED_DIR_ENV, &rw_str),
                (CHILD_DENIED_FILE_ENV, &denied_str),
            ],
        );
        let _ = std::fs::remove_dir_all(&base);
        assert!(
            eng_out.status.success(),
            "Engine Seatbelt child failed: status={:?} stdout={} stderr={}",
            eng_out.status,
            String::from_utf8_lossy(&eng_out.stdout),
            String::from_utf8_lossy(&eng_out.stderr)
        );
    }
}

#[cfg(not(miri))]
#[test]
fn macos_exec_launcher_seatbelt_always_denies_file_write() {
    use std::path::PathBuf;

    use bt_sys::sandbox::SandboxPolicy;
    use bt_sys::sandbox_macos::build_seatbelt_profile;

    let empty_rw = SandboxPolicy::for_exec_launcher(Vec::new(), Vec::new(), false);
    let (sbpl_empty, params_empty) = build_seatbelt_profile(&empty_rw)
        .unwrap_or_else(|e| panic!("build_seatbelt_profile failed: {e}"));
    assert!(params_empty.is_empty());
    assert!(
        sbpl_empty.contains("(deny file-write*)"),
        "ExecLauncher Seatbelt profile must unconditionally deny file-write*, got:\n{sbpl_empty}"
    );
    assert!(
        sbpl_empty.contains("(deny network*)"),
        "ExecLauncher Seatbelt profile must deny network*, got:\n{sbpl_empty}"
    );

    let with_rw =
        SandboxPolicy::for_exec_launcher(Vec::new(), vec![PathBuf::from("/tmp/out")], false);
    let (sbpl_rw, params_rw) = build_seatbelt_profile(&with_rw)
        .unwrap_or_else(|e| panic!("build_seatbelt_profile with rw path failed: {e}"));
    assert!(sbpl_rw.contains("(deny file-write*)"));
    assert!(sbpl_rw.contains("(allow file-read* file-write* (subpath (param \"RW_0\")))"));
    assert!(params_rw.contains(&("RW_0".to_owned(), "/tmp/out".to_owned())));
    #[cfg(target_os = "macos")]
    assert!(params_rw.contains(&("RW_1".to_owned(), "/private/tmp/out".to_owned())));

    // Supervisor with empty read_write_paths does not emit `(deny file-write*)`.
    let sup_empty = SandboxPolicy::for_supervisor(Vec::new(), false);
    let (sbpl_sup, _) = build_seatbelt_profile(&sup_empty)
        .unwrap_or_else(|e| panic!("build_seatbelt_profile for supervisor failed: {e}"));
    assert!(!sbpl_sup.contains("(deny file-write*)"));
}
