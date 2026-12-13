#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

//! Real-process harness and integration suite for out-of-process `parser-worker`,
//! `exec-launcher`, and OS confinement checks (`bt-core`).

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bt_bencode::{BencodeError, BencodeValue};
use bt_core::exec_launcher::{ExecError, ExecRequest, ExecResult, ExecRunner};
use bt_core::worker_proto::{ArchiveInspectError, ArchiveInspectLimits, MAX_WORKER_FRAME_BYTES};
use bt_core::{
    AutomationError, ExternalHookConfig, ExternalHookRunner, HookEvent, HookMetadata,
    OutOfProcessExecLauncher, OutOfProcessParserWorker, ParserBackend, scan_local_file_with_runner,
};
use bt_metainfo::MetainfoError;
use bt_sys::sandbox::SandboxTier;
use sha1::{Digest as _, Sha1};

fn run_role_dispatch() -> Option<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0_usize;
    while i < args.len() {
        let cur = args.get(i).map(String::as_str).unwrap_or("");
        match cur {
            "--role" => {
                let role = args
                    .get(i.saturating_add(1))
                    .map(String::as_str)
                    .unwrap_or("");
                match role {
                    "parser-worker" => {
                        return Some(match bt_core::run_parser_worker_stdio() {
                            Ok(()) => ExitCode::SUCCESS,
                            Err(err) => {
                                let _ = writeln!(std::io::stderr(), "parser-worker failed: {err}");
                                ExitCode::FAILURE
                            }
                        });
                    }
                    "exec-launcher" => {
                        return Some(match bt_core::run_exec_launcher_stdio() {
                            Ok(()) => ExitCode::SUCCESS,
                            Err(err) => {
                                let _ = writeln!(std::io::stderr(), "exec-launcher failed: {err}");
                                ExitCode::FAILURE
                            }
                        });
                    }
                    other => {
                        let _ = writeln!(std::io::stderr(), "unknown harness role '{other}'");
                        return Some(ExitCode::FAILURE);
                    }
                }
            }
            "--helper-echo" => {
                let msg = args
                    .get(i.saturating_add(1))
                    .map(String::as_str)
                    .unwrap_or("");
                let _ = write!(std::io::stdout(), "{msg}");
                let _ = std::io::stdout().flush();
                return Some(ExitCode::SUCCESS);
            }
            "--helper-env" => {
                let key = args
                    .get(i.saturating_add(1))
                    .map(String::as_str)
                    .unwrap_or("");
                let val = std::env::var(key).unwrap_or_else(|_| "<UNSET>".to_owned());
                let _ = write!(std::io::stdout(), "{val}");
                let _ = std::io::stdout().flush();
                return Some(ExitCode::SUCCESS);
            }
            "--helper-sleep-ms" => {
                let ms = args
                    .get(i.saturating_add(1))
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(5_000);
                std::thread::sleep(Duration::from_millis(ms));
                return Some(ExitCode::SUCCESS);
            }
            "--helper-flood" => {
                let total = args
                    .get(i.saturating_add(1))
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(256 * 1024);
                let out_chunk = vec![b'A'; 4096];
                let err_chunk = vec![b'B'; 4096];
                let mut sent = 0_usize;
                while sent < total {
                    let n = total.saturating_sub(sent).min(out_chunk.len());
                    if let (Some(o), Some(e)) = (out_chunk.get(..n), err_chunk.get(..n)) {
                        let _ = std::io::stdout().write_all(o);
                        let _ = std::io::stderr().write_all(e);
                    }
                    sent = sent.saturating_add(n);
                }
                let _ = std::io::stdout().flush();
                let _ = std::io::stderr().flush();
                return Some(ExitCode::SUCCESS);
            }
            "--probe-parser-fs" => {
                if std::fs::File::open("/etc/passwd").is_err() {
                    return Some(ExitCode::from(10));
                }
                let policy = bt_sys::sandbox::SandboxPolicy::for_parser_worker(true);
                if bt_sys::sandbox::apply_current_process_sandbox(&policy).is_err() {
                    return Some(ExitCode::from(2));
                }
                return Some(match std::fs::File::open("/etc/passwd") {
                    Ok(_) => ExitCode::SUCCESS,
                    Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                        ExitCode::from(3)
                    }
                    Err(_) => ExitCode::from(11),
                });
            }
            "--probe-parser-net" => {
                if bt_net::probe_os_loopback_udp_bind().is_err() {
                    return Some(ExitCode::from(10));
                }
                let policy = bt_sys::sandbox::SandboxPolicy::for_parser_worker(true);
                if bt_sys::sandbox::apply_current_process_sandbox(&policy).is_err() {
                    return Some(ExitCode::from(2));
                }
                return Some(match bt_net::probe_os_loopback_udp_bind() {
                    Ok(_) => ExitCode::SUCCESS,
                    Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                        ExitCode::from(4)
                    }
                    Err(_) => ExitCode::from(11),
                });
            }
            "--probe-engine-exec" => {
                let exe = current_harness_exe();
                let tmp = std::env::temp_dir();
                let tmp = std::fs::canonicalize(&tmp).unwrap_or(tmp);
                let policy =
                    bt_sys::sandbox::SandboxPolicy::for_engine(Vec::new(), vec![tmp], false);
                if bt_sys::sandbox::apply_current_process_sandbox(&policy).is_err() {
                    return Some(ExitCode::from(2));
                }
                let child_res = Command::new(&exe)
                    .arg("--helper-echo")
                    .arg("escaped")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                return Some(match child_res {
                    Ok(st) if st.success() => ExitCode::SUCCESS,
                    Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                        ExitCode::from(5)
                    }
                    _ => ExitCode::from(11),
                });
            }
            _ => i = i.saturating_add(1),
        }
    }
    None
}

fn current_harness_exe() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|e| panic!("current_exe failed: {e}"))
}

fn build_v1_torrent(name: &str, size: usize) -> (Vec<u8>, Vec<u8>, [u8; 20]) {
    let payload = vec![0x5A_u8; size];
    let piece_len = 16_384_usize;
    let mut pieces = Vec::new();
    for ch in payload.chunks(piece_len) {
        let digest: [u8; 20] = Sha1::digest(ch).into();
        pieces.extend_from_slice(&digest);
    }

    let mut info = BTreeMap::new();
    info.insert(
        b"length".to_vec(),
        BencodeValue::Int(i64::try_from(size).unwrap_or(0)),
    );
    info.insert(
        b"name".to_vec(),
        BencodeValue::Bytes(name.as_bytes().to_vec()),
    );
    info.insert(
        b"piece length".to_vec(),
        BencodeValue::Int(i64::try_from(piece_len).unwrap_or(16_384)),
    );
    info.insert(b"pieces".to_vec(), BencodeValue::Bytes(pieces));
    let info_bytes = bt_bencode::encode_value(&BencodeValue::Dict(info.clone()));
    let info_hash: [u8; 20] = Sha1::digest(&info_bytes).into();

    let mut root = BTreeMap::new();
    root.insert(
        b"announce".to_vec(),
        BencodeValue::Bytes(b"https://tracker.invalid/announce".to_vec()),
    );
    root.insert(b"info".to_vec(), BencodeValue::Dict(info));
    (
        bt_bencode::encode_value(&BencodeValue::Dict(root)),
        info_bytes,
        info_hash,
    )
}

fn build_zip_with_entries(entries: &[(&str, u32, u32)]) -> Vec<u8> {
    let mut cd = Vec::new();
    for &(name, comp, uncomp) in entries {
        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&0x031E_u16.to_le_bytes());
        cd.extend_from_slice(&20_u16.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&8_u16.to_le_bytes());
        cd.extend_from_slice(&0_u32.to_le_bytes());
        cd.extend_from_slice(&0_u32.to_le_bytes());
        cd.extend_from_slice(&comp.to_le_bytes());
        cd.extend_from_slice(&uncomp.to_le_bytes());
        cd.extend_from_slice(&u16::try_from(name.len()).unwrap_or(0).to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&0_u16.to_le_bytes());
        cd.extend_from_slice(&0_u32.to_le_bytes());
        cd.extend_from_slice(&0_u32.to_le_bytes());
        cd.extend_from_slice(name.as_bytes());
    }
    let mut out = vec![0_u8; 30];
    if let Some(p) = out.get_mut(..4) {
        p.copy_from_slice(b"PK\x03\x04");
    }
    let cd_off = u32::try_from(out.len()).unwrap_or(0);
    let cd_sz = u32::try_from(cd.len()).unwrap_or(0);
    let count = u16::try_from(entries.len()).unwrap_or(0);
    out.extend_from_slice(&cd);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_sz.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out
}

fn out_of_process_parser_worker_parses_valid_inputs_and_reports_sandbox_tier() {
    let exe = current_harness_exe();
    let worker = OutOfProcessParserWorker::new(exe);
    let report = worker
        .warmup()
        .unwrap_or_else(|e| panic!("parser worker warmup failed: {e}"));
    assert!(
        matches!(report.tier, SandboxTier::Enforced | SandboxTier::BestEffort),
        "expected Enforced or BestEffort parser worker sandbox tier, got {report:?}"
    );
    #[cfg(windows)]
    {
        assert!(
            report.job_object_applied,
            "Windows parser worker must run in a confined Job Object: {report:?}"
        );
        assert!(
            report.restricted_token_or_lpac,
            "Windows parser worker must run under AppContainer or Low-Integrity restricted token: {report:?}"
        );
    }
    assert!(worker.last_sandbox_report().is_some());

    // 1. Valid .torrent
    let (raw_torrent, info_bytes, info_hash) = build_v1_torrent("ubuntu-iso.bin", 32_768);
    let meta = worker
        .parse_torrent(&raw_torrent)
        .unwrap_or_else(|e| panic!("out-of-process parse_torrent failed: {e}"));
    assert_eq!(meta.name, "ubuntu-iso.bin");
    assert_eq!(meta.total_size, 32_768);
    assert_eq!(meta.info_hashes.v1().map(|h| h.0), Some(info_hash));

    // 2. Valid BEP 9 metadata + mismatch check
    let bep9 = worker
        .parse_bep9_metadata(&info_bytes, Some(info_hash), None)
        .unwrap_or_else(|e| panic!("out-of-process parse_bep9_metadata failed: {e}"));
    assert_eq!(bep9.name, "ubuntu-iso.bin");

    let mut bad_hash = info_hash;
    bad_hash[0] ^= 0xFF;
    assert!(
        worker
            .parse_bep9_metadata(&info_bytes, Some(bad_hash), None)
            .is_err()
    );

    // 3. Valid RSS XML
    let rss = br#"<?xml version="1.0"?><rss version="2.0"><channel><item><title>Linux.ISO</title><guid>1</guid><enclosure url="magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567" type="application/x-bittorrent"/></item></channel></rss>"#;
    let items = worker
        .parse_rss_or_atom(rss, 1024 * 1024)
        .unwrap_or_else(|e| panic!("out-of-process parse_rss_or_atom failed: {e}"));
    assert_eq!(items.len(), 1);
    assert_eq!(items.first().map(|i| i.title.as_str()), Some("Linux.ISO"));

    // 4. Valid ZIP archive headers
    let zip = build_zip_with_entries(&[("docs/readme.txt", 120, 240)]);
    let listing = worker
        .inspect_archive_headers(&zip, "docs.zip", &ArchiveInspectLimits::default())
        .unwrap_or_else(|e| panic!("out-of-process inspect_archive_headers failed: {e}"));
    assert_eq!(listing.entries.len(), 1);
}

fn out_of_process_parser_worker_rejects_hostile_inputs_without_crashing_parent() {
    let exe = current_harness_exe();
    let worker = OutOfProcessParserWorker::new(exe.clone());
    worker
        .warmup()
        .unwrap_or_else(|e| panic!("warmup failed: {e}"));

    // 1. Malformed bencode cleanly returns MetainfoError::Bencode.
    let bad_bencode = worker.parse_torrent(b"d4:infoi-not-intee");
    assert!(matches!(bad_bencode, Err(MetainfoError::Bencode(_))));

    // 2. 1000:1 ZIP bomb header rejected cleanly.
    let bomb = build_zip_with_entries(&[("bomb.bin", 1_024, 1_024 * 1_000)]);
    let bomb_res =
        worker.inspect_archive_headers(&bomb, "bomb.zip", &ArchiveInspectLimits::default());
    assert_eq!(bomb_res, Err(ArchiveInspectError::CompressionBomb));

    // 3. Deep nested archive rejected cleanly.
    let deep = build_zip_with_entries(&[("a.zip/b.zip/c.zip/d.zip/e.zip", 10, 10)]);
    let deep_res =
        worker.inspect_archive_headers(&deep, "deep.zip", &ArchiveInspectLimits::default());
    assert_eq!(deep_res, Err(ArchiveInspectError::NestingLimitExceeded));

    // 4. XXE & entity-flood RSS rejected cleanly.
    let xxe = br#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY x "lol">]><rss><channel/></rss>"#;
    let xxe_res = worker.parse_rss_or_atom(xxe, 1024 * 1024);
    assert!(matches!(
        xxe_res,
        Err(AutomationError::UnsafeXmlRejected(_))
    ));

    let flood = vec![b'&'; 512 * 1024];
    let flood_items = worker
        .parse_rss_or_atom(&flood, 1024 * 1024)
        .unwrap_or_else(|e| panic!("entity flood handling failed: {e}"));
    assert!(flood_items.is_empty());

    // 5. Path traversal and executable entries inside archives are explicitly flagged.
    let trav_zip = build_zip_with_entries(&[
        ("../evil.exe", 64, 128),
        ("/etc/shadow", 64, 128),
        ("sub\\..\\..\\win.bat", 64, 128),
    ]);
    let trav_listing = worker
        .inspect_archive_headers(&trav_zip, "trav.zip", &ArchiveInspectLimits::default())
        .unwrap_or_else(|e| panic!("traversal archive inspect failed: {e}"));
    assert_eq!(trav_listing.entries.len(), 3);
    assert!(
        trav_listing.entries.iter().all(|e| e.has_path_traversal),
        "expected every traversal entry flagged: {:?}",
        trav_listing.entries
    );
    assert!(
        trav_listing
            .entries
            .iter()
            .filter(|e| e.path.ends_with(".exe") || e.path.ends_with(".bat"))
            .all(|e| e.is_executable_or_script),
        "expected executable/script flag on risky traversal entries: {:?}",
        trav_listing.entries
    );
    assert!(
        !trav_listing.warnings.is_empty(),
        "expected traversal warning on trav.zip"
    );

    // 6. Raw oversized frame (> MAX_WORKER_FRAME_BYTES) sent over pipe forces clean worker exit
    // without allocating unbounded memory or hanging.
    let mut child = Command::new(&exe)
        .arg("--role")
        .arg("parser-worker")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn direct worker failed: {e}"));
    let mut stdin = child
        .stdin
        .take()
        .unwrap_or_else(|| panic!("missing stdin"));
    let bad_len = u32::try_from(MAX_WORKER_FRAME_BYTES.saturating_add(1024)).unwrap_or(u32::MAX);
    let _ = stdin.write_all(&bad_len.to_be_bytes());
    let _ = stdin.flush();
    drop(stdin);
    let st = child
        .wait()
        .unwrap_or_else(|e| panic!("wait direct worker failed: {e}"));
    assert!(
        !st.success(),
        "oversized frame must force parser worker non-zero exit"
    );

    // Worker still healthy for malformed-bencode error variant too.
    let empty_err = worker.parse_bep9_metadata(b"", None, None);
    assert!(matches!(
        empty_err,
        Err(MetainfoError::Bencode(BencodeError::UnexpectedEof))
    ));
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn is_denied_by_parser_sandbox(status: std::process::ExitStatus, expected_eperm_code: i32) -> bool {
    if status.code() == Some(expected_eperm_code) {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::ExitStatusExt as _;
        // `SECCOMP_RET_KILL_PROCESS` terminates the parser worker immediately with `SIGSYS` (31).
        const LINUX_SIGSYS: i32 = 31;
        if status.signal() == Some(LINUX_SIGSYS) {
            return true;
        }
    }
    false
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn sandboxed_parser_worker_blocks_host_file_and_socket_syscalls() {
    let exe = current_harness_exe();

    let fs_status = Command::new(&exe)
        .arg("--probe-parser-fs")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap_or_else(|e| panic!("spawn fs probe failed: {e}"));
    assert!(
        is_denied_by_parser_sandbox(fs_status, 3),
        "sandboxed parser worker must be denied /etc/passwd via EPERM (code 3) or SIGSYS (status={fs_status:?})"
    );

    let net_status = Command::new(&exe)
        .arg("--probe-parser-net")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap_or_else(|e| panic!("spawn net probe failed: {e}"));
    assert!(
        is_denied_by_parser_sandbox(net_status, 4),
        "sandboxed parser worker must be denied raw socket bind via EPERM (code 4) or SIGSYS (status={net_status:?})"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn confined_engine_blocks_direct_child_exec() {
    let exe = current_harness_exe();
    let status = Command::new(&exe)
        .arg("--probe-engine-exec")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap_or_else(|e| panic!("spawn engine exec probe failed: {e}"));
    assert_eq!(
        status.code(),
        Some(5),
        "confined engine must return PermissionDenied (code 5) on direct child exec (status={status:?})"
    );
}

fn out_of_process_exec_launcher_enforces_env_bounds_timeouts_and_denylist() {
    let exe = current_harness_exe();
    let launcher = OutOfProcessExecLauncher::new(exe.clone());
    let report = launcher
        .warmup()
        .unwrap_or_else(|e| panic!("exec launcher warmup failed: {e}"));
    assert_eq!(report.role, bt_sys::sandbox::SandboxRole::ExecLauncher);
    assert!(launcher.last_sandbox_report().is_some());

    // 1. Clean allowlisted execution + stdout capture.
    let echo_res = launcher
        .run(&ExecRequest {
            program: exe.clone(),
            argv: vec!["--helper-echo".to_owned(), "hello-isolated".to_owned()],
            cwd: None,
            allow_script_wrappers: false,
            env_allowlist: Vec::new(),
            timeout_ms: 5_000,
            max_stdout_bytes: 1024,
            max_stderr_bytes: 1024,
        })
        .unwrap_or_else(|e| panic!("echo run failed: {e}"));
    assert!(!echo_res.timed_out);
    assert_eq!(echo_res.exit_code, Some(0));
    assert_eq!(echo_res.stdout, b"hello-isolated");

    // 2. Clean env isolation: host Cargo/home vars not leaked; allowlist delivered.
    let env_unset = launcher
        .run(&ExecRequest {
            program: exe.clone(),
            argv: vec!["--helper-env".to_owned(), "CARGO_MANIFEST_DIR".to_owned()],
            cwd: None,
            allow_script_wrappers: false,
            env_allowlist: Vec::new(),
            timeout_ms: 5_000,
            max_stdout_bytes: 1024,
            max_stderr_bytes: 1024,
        })
        .unwrap_or_else(|e| panic!("env unset check failed: {e}"));
    assert_eq!(env_unset.stdout, b"<UNSET>");

    let env_allow = launcher
        .run(&ExecRequest {
            program: exe.clone(),
            argv: vec![
                "--helper-env".to_owned(),
                "DISKRETE_HOOK_TOKEN_OK".to_owned(),
            ],
            cwd: None,
            allow_script_wrappers: false,
            env_allowlist: vec![(
                "DISKRETE_HOOK_TOKEN_OK".to_owned(),
                "expected-value".to_owned(),
            )],
            timeout_ms: 5_000,
            max_stdout_bytes: 1024,
            max_stderr_bytes: 1024,
        })
        .unwrap_or_else(|e| panic!("env allowlist check failed: {e}"));
    assert_eq!(env_allow.stdout, b"expected-value");

    // 3. Bounded stdout/stderr capture when child floods beyond cap.
    let flood_res = launcher
        .run(&ExecRequest {
            program: exe.clone(),
            argv: vec!["--helper-flood".to_owned(), "65536".to_owned()],
            cwd: None,
            allow_script_wrappers: false,
            env_allowlist: Vec::new(),
            timeout_ms: 5_000,
            max_stdout_bytes: 512,
            max_stderr_bytes: 256,
        })
        .unwrap_or_else(|e| panic!("flood check failed: {e}"));
    assert_eq!(flood_res.exit_code, Some(0));
    assert_eq!(flood_res.stdout.len(), 512);
    assert_eq!(flood_res.stderr.len(), 256);

    // 4. Hung child terminated cleanly on timeout.
    let t0 = Instant::now();
    let timeout_res = launcher
        .run(&ExecRequest {
            program: exe,
            argv: vec!["--helper-sleep-ms".to_owned(), "10000".to_owned()],
            cwd: None,
            allow_script_wrappers: false,
            env_allowlist: Vec::new(),
            timeout_ms: 200,
            max_stdout_bytes: 1024,
            max_stderr_bytes: 1024,
        })
        .unwrap_or_else(|e| panic!("timeout check failed: {e}"));
    assert!(timeout_res.timed_out);
    assert!(
        t0.elapsed() < Duration::from_secs(4),
        "timed-out child must terminate promptly, took {:?}",
        t0.elapsed()
    );

    // 5. Rejects relative path and shell/script interpreters.
    let rel_err = launcher.run(&ExecRequest {
        program: PathBuf::from("relative/bin"),
        ..ExecRequest::default()
    });
    assert!(matches!(rel_err, Err(ExecError::InvalidRequest(_))));

    #[cfg(windows)]
    let bad_interp = PathBuf::from(r"C:\Windows\System32\cmd.exe");
    #[cfg(not(windows))]
    let bad_interp = PathBuf::from("/bin/sh");

    let interp_err = launcher.run(&ExecRequest {
        program: bad_interp,
        allow_script_wrappers: false,
        ..ExecRequest::default()
    });
    assert!(matches!(
        interp_err,
        Err(ExecError::ScriptWrapperRefused { .. })
    ));
}

struct RecordingMockRunner {
    seen: Mutex<Vec<ExecRequest>>,
}

impl ExecRunner for RecordingMockRunner {
    fn run(&self, req: &ExecRequest) -> Result<ExecResult, ExecError> {
        if let Ok(mut g) = self.seen.lock() {
            g.push(req.clone());
        }
        Ok(ExecResult {
            exit_code: Some(0),
            timed_out: false,
            stdout: Vec::new(),
            stderr: Vec::new(),
        })
    }
}

fn scanner_and_external_hook_runner_route_through_injected_exec_runner() {
    let exe = current_harness_exe();
    let mock = RecordingMockRunner {
        seen: Mutex::new(Vec::new()),
    };

    let cfg = ExternalHookConfig {
        event: HookEvent::TorrentAdded,
        program: exe,
        args: vec!["%N".to_owned()],
        allow_script_wrappers: false,
        allow_leading_dash_args: false,
        timeout_ms: 1_000,
        env: BTreeMap::new(),
    };
    let meta = HookMetadata {
        name: "MockedTorrent".to_owned(),
        ..HookMetadata::default()
    };
    let hook_res = ExternalHookRunner::run_sync_with_runner(&cfg, &meta, &mock)
        .unwrap_or_else(|e| panic!("hook mock run failed: {e}"));
    assert_eq!(hook_res.exit_code, Some(0));
    let recorded_len = mock.seen.lock().map(|g| g.len()).unwrap_or(0);
    assert_eq!(recorded_len, 1);

    // Exercise scanner_with_runner safely against an empty temp file (will return Unavailable
    // or execute mock depending on whether Defender/ClamAV exists on host).
    let tmp = std::env::temp_dir().join(format!("bt-scan-runner-{}", std::process::id()));
    let _ = std::fs::write(&tmp, b"clean-bytes");
    let _scan_rep = scan_local_file_with_runner(Path::new(&tmp), "sample.txt", &mock);
    let _ = std::fs::remove_file(&tmp);
}

fn main() -> ExitCode {
    if let Some(code) = run_role_dispatch() {
        return code;
    }

    let cases: Vec<(&str, fn())> = vec![
        (
            "out_of_process_parser_worker_parses_valid_inputs_and_reports_sandbox_tier",
            out_of_process_parser_worker_parses_valid_inputs_and_reports_sandbox_tier,
        ),
        (
            "out_of_process_parser_worker_rejects_hostile_inputs_without_crashing_parent",
            out_of_process_parser_worker_rejects_hostile_inputs_without_crashing_parent,
        ),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        (
            "sandboxed_parser_worker_blocks_host_file_and_socket_syscalls",
            sandboxed_parser_worker_blocks_host_file_and_socket_syscalls,
        ),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        (
            "confined_engine_blocks_direct_child_exec",
            confined_engine_blocks_direct_child_exec,
        ),
        (
            "out_of_process_exec_launcher_enforces_env_bounds_timeouts_and_denylist",
            out_of_process_exec_launcher_enforces_env_bounds_timeouts_and_denylist,
        ),
        (
            "scanner_and_external_hook_runner_route_through_injected_exec_runner",
            scanner_and_external_hook_runner_route_through_injected_exec_runner,
        ),
    ];

    if std::env::args().any(|a| a == "--list") {
        for &(name, _) in &cases {
            println!("{name}: test");
        }
        return ExitCode::SUCCESS;
    }

    println!("\nrunning {} tests", cases.len());
    for &(name, func) in &cases {
        func();
        println!("test {name} ... ok");
    }
    println!(
        "\ntest result: ok. {} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out",
        cases.len()
    );
    ExitCode::SUCCESS
}
