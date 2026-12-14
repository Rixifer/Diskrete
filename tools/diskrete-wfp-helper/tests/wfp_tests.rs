#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeSet;
use std::path::Path;

use diskrete_wfp_helper::filter_spec::{
    ALL_PERSISTENT_FILTER_GUIDS, AleLayer, DISKRETE_WFP_PROVIDER_GUID, DISKRETE_WFP_SUBLAYER_GUID,
    DISKRETE_WFP_SUBLAYER_WEIGHT, FilterAction, FilterLifetime, RuleScope,
    WEIGHT_DYNAMIC_LOOPBACK_PERMIT, WEIGHT_DYNAMIC_VPN_PERMIT, WEIGHT_PERSISTENT_BLOCK,
    canonicalize_app_exe_path, dynamic_loopback_permit_rules, dynamic_vpn_permit_rules,
    persistent_block_rules, strip_windows_verbatim_prefix,
};
use diskrete_wfp_helper::ipc::{HelperRequest, MAX_IPC_MESSAGE_BYTES, validate_pipe_name};

#[test]
fn filter_spec_weights_guids_and_layers_are_ordered_and_unique() {
    const {
        assert!(WEIGHT_PERSISTENT_BLOCK < WEIGHT_DYNAMIC_LOOPBACK_PERMIT);
        assert!(WEIGHT_DYNAMIC_LOOPBACK_PERMIT < WEIGHT_DYNAMIC_VPN_PERMIT);
        assert!(DISKRETE_WFP_SUBLAYER_WEIGHT >= 0xFF00);
    }

    let mut seen_guids = BTreeSet::new();
    assert!(seen_guids.insert(DISKRETE_WFP_PROVIDER_GUID.0));
    assert!(seen_guids.insert(DISKRETE_WFP_SUBLAYER_GUID.0));
    for g in ALL_PERSISTENT_FILTER_GUIDS {
        assert!(seen_guids.insert(g.0), "duplicate persistent WFP GUID");
    }

    let blocks = persistent_block_rules();
    assert_eq!(blocks.len(), 4);
    let block_layers: BTreeSet<AleLayer> = blocks.iter().map(|r| r.layer).collect();
    assert_eq!(block_layers.len(), 4);
    for rule in &blocks {
        assert_eq!(rule.lifetime, FilterLifetime::Persistent);
        assert_eq!(rule.action, FilterAction::Block);
        assert_eq!(rule.weight, WEIGHT_PERSISTENT_BLOCK);
        assert_eq!(rule.scope, RuleScope::AllAppTraffic);
        assert!(rule.guid.is_some());
    }

    let loop_rules = dynamic_loopback_permit_rules();
    assert_eq!(loop_rules.len(), 4);
    for rule in &loop_rules {
        assert_eq!(rule.lifetime, FilterLifetime::DynamicSession);
        assert_eq!(rule.action, FilterAction::Permit);
        assert_eq!(rule.weight, WEIGHT_DYNAMIC_LOOPBACK_PERMIT);
        assert_eq!(rule.scope, RuleScope::Loopback);
    }

    assert!(dynamic_vpn_permit_rules(0).is_err());
    let Ok(vpn_rules) = dynamic_vpn_permit_rules(42) else {
        panic!("non-zero LUID must produce 4 dynamic VPN permit rules");
    };
    assert_eq!(vpn_rules.len(), 4);
    for rule in &vpn_rules {
        assert_eq!(rule.lifetime, FilterLifetime::DynamicSession);
        assert_eq!(rule.action, FilterAction::Permit);
        assert_eq!(rule.weight, WEIGHT_DYNAMIC_VPN_PERMIT);
        assert_eq!(rule.scope, RuleScope::InterfaceLuid(42));
    }
}

#[test]
fn path_canonicalization_and_verbatim_prefix_stripping() {
    let Ok(stripped) =
        strip_windows_verbatim_prefix(r"\\?\C:\Program Files\Diskrete\diskreted.exe")
    else {
        panic!("verbatim drive path must strip cleanly");
    };
    assert_eq!(stripped, r"C:\Program Files\Diskrete\diskreted.exe");
    assert!(strip_windows_verbatim_prefix("").is_err());
    assert!(strip_windows_verbatim_prefix(r"\\server\share\diskreted.exe").is_err());
    assert!(strip_windows_verbatim_prefix(r"\\?\UNC\server\share\diskreted.exe").is_err());
    assert!(strip_windows_verbatim_prefix("C:\\bad\0path.exe").is_err());

    let exe = std::env::current_exe().unwrap_or_else(|e| panic!("current_exe failed: {e}"));
    let canon = canonicalize_app_exe_path(&exe)
        .unwrap_or_else(|e| panic!("canonicalize_app_exe_path failed: {e}"));
    assert!(!canon.to_string_lossy().starts_with(r"\\?\"));
    assert!(canonicalize_app_exe_path(Path::new("/nonexistent_diskrete_wfp_bin")).is_err());
}

#[test]
fn ipc_framing_validation_and_pipe_names() {
    assert!(validate_pipe_name(r"\\.\pipe\diskrete-wfp-helper").is_ok());
    assert!(validate_pipe_name(r"\\.\pipe\sub\bad").is_err());
    assert!(validate_pipe_name(r"\\.\pipe\..").is_err());
    assert!(validate_pipe_name("C:\\temp\\not_a_pipe").is_err());

    let ok_req = HelperRequest::parse_bounded_line(br#"{"cmd":"set_vpn_luid","luid":99}"#)
        .unwrap_or_else(|e| panic!("valid IPC command must parse: {e}"));
    assert_eq!(ok_req, HelperRequest::SetVpnLuid { luid: 99 });

    assert!(HelperRequest::parse_bounded_line(b"").is_err());
    assert!(HelperRequest::parse_bounded_line(br#"{"cmd":"set_vpn_luid","luid":0}"#).is_err());
    let oversized = vec![b' '; MAX_IPC_MESSAGE_BYTES.saturating_add(1)];
    assert!(HelperRequest::parse_bounded_line(&oversized).is_err());
}

#[cfg(windows)]
#[test]
fn named_pipe_ipc_roundtrip_and_frame_limits_without_elevation() {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use diskrete_wfp_helper::canary::CanaryResult;
    use diskrete_wfp_helper::ipc::{
        HelperResponse, is_current_process_elevated, send_pipe_request,
        send_pipe_request_same_user_for_tests, serve_named_pipe,
        serve_named_pipe_same_user_for_tests,
    };
    use diskrete_wfp_helper::wfp::WfpStatus;

    let elevated = is_current_process_elevated();
    let send_req = |pipe_name: &str, req: &HelperRequest| {
        if elevated {
            send_pipe_request(pipe_name, req)
        } else {
            send_pipe_request_same_user_for_tests(pipe_name, req)
        }
    };

    static PIPE_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let pipe = format!(
        r"\\.\pipe\diskrete-wfp-test-{}-{seq}-{:x}",
        std::process::id(),
        nanos & 0xFFFF_FFFF
    );
    let pipe_for_srv = pipe.clone();

    let srv_handle = std::thread::spawn(move || {
        let mut state = WfpStatus {
            persistent_block_installed: true,
            persistent_filters_verified: 4,
            dynamic_session_active: true,
            loopback_permit_active: true,
            active_vpn_luid: None,
            target_exe_path: Some(r"C:\Diskrete\diskreted.exe".to_owned()),
            detail: "mock active".to_owned(),
        };
        let handler = move |req| match req {
            HelperRequest::Status => (HelperResponse::ok_status(state.clone()), false),
            HelperRequest::SetVpnLuid { luid } => {
                state.active_vpn_luid = Some(luid);
                (HelperResponse::ok_status(state.clone()), false)
            }
            HelperRequest::ClearPermit => {
                state.active_vpn_luid = None;
                (HelperResponse::ok_status(state.clone()), false)
            }
            HelperRequest::RunNegativeCanary => (
                HelperResponse::ok_canary(CanaryResult {
                    blocked: true,
                    os_error: Some(10013),
                    detail: "mock canary blocked".to_owned(),
                }),
                false,
            ),
            HelperRequest::UninstallPersistentBlock => {
                state.persistent_block_installed = false;
                state.persistent_filters_verified = 0;
                (HelperResponse::ok_status(state.clone()), true)
            }
        };
        if elevated {
            serve_named_pipe(&pipe_for_srv, handler)
        } else {
            serve_named_pipe_same_user_for_tests(&pipe_for_srv, handler)
        }
    });

    let mut status_resp = None;
    for _ in 0..40 {
        match send_req(&pipe, &HelperRequest::Status) {
            Ok(resp) => {
                status_resp = Some(resp);
                break;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(25)),
        }
    }
    let st = status_resp.unwrap_or_else(|| panic!("timed out connecting to test Named Pipe"));
    assert!(st.ok);
    let st_val = st
        .status
        .unwrap_or_else(|| panic!("expected status payload"));
    assert_eq!(st_val.persistent_filters_verified, 4);
    assert_eq!(st_val.active_vpn_luid, None);

    let set_resp = send_req(&pipe, &HelperRequest::SetVpnLuid { luid: 77 })
        .unwrap_or_else(|e| panic!("SetVpnLuid failed: {e}"));
    assert!(set_resp.ok);
    assert_eq!(set_resp.status.and_then(|s| s.active_vpn_luid), Some(77));

    let clear_resp = send_req(&pipe, &HelperRequest::ClearPermit)
        .unwrap_or_else(|e| panic!("ClearPermit failed: {e}"));
    assert!(clear_resp.ok);
    assert_eq!(clear_resp.status.and_then(|s| s.active_vpn_luid), None);

    let canary_resp = send_req(&pipe, &HelperRequest::RunNegativeCanary)
        .unwrap_or_else(|e| panic!("RunNegativeCanary failed: {e}"));
    assert!(canary_resp.ok);
    assert!(canary_resp.canary.is_some());

    let open_raw_pipe = || -> std::fs::File {
        for _ in 0..40_u32 {
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&pipe)
            {
                Ok(f) => return f,
                Err(err) if err.raw_os_error() == Some(231) => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(err) => panic!("open raw pipe failed: {err}"),
            }
        }
        panic!("timed out opening raw pipe");
    };

    // Malformed JSON and oversized frame (> MAX_IPC_MESSAGE_BYTES) must return structured errors
    // without crashing the pipe server loop.
    {
        let mut raw_client = open_raw_pipe();
        raw_client
            .write_all(b"{bad-json}\n")
            .unwrap_or_else(|e| panic!("write malformed JSON: {e}"));
        raw_client
            .flush()
            .unwrap_or_else(|e| panic!("flush malformed JSON: {e}"));
        let mut reader = BufReader::new(raw_client);
        let mut line = String::new();
        let _ = reader
            .read_line(&mut line)
            .unwrap_or_else(|e| panic!("read malformed JSON reply: {e}"));
        let bad_reply: HelperResponse = serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("decode malformed JSON reply: {e}"));
        assert!(!bad_reply.ok);
    }

    {
        let mut raw_client = open_raw_pipe();
        let mut big = vec![b' '; MAX_IPC_MESSAGE_BYTES.saturating_add(32)];
        big.push(b'\n');
        raw_client
            .write_all(&big)
            .unwrap_or_else(|e| panic!("write oversized frame: {e}"));
        raw_client
            .flush()
            .unwrap_or_else(|e| panic!("flush oversized frame: {e}"));
        let mut reader = BufReader::new(raw_client);
        let mut line = String::new();
        let _ = reader
            .read_line(&mut line)
            .unwrap_or_else(|e| panic!("read oversized reply: {e}"));
        let big_reply: HelperResponse =
            serde_json::from_str(&line).unwrap_or_else(|e| panic!("decode oversized reply: {e}"));
        assert!(!big_reply.ok);
    }

    // Stalled silent client must be disconnected by the server's 2 s overlapped I/O timeout so
    // subsequent legitimate requests never deadlock.
    {
        let _stalled_client = open_raw_pipe();
        let after_stall = send_req(&pipe, &HelperRequest::Status)
            .unwrap_or_else(|e| panic!("Status after stalled client failed: {e}"));
        assert!(after_stall.ok);
    }

    let after_err = send_req(&pipe, &HelperRequest::Status)
        .unwrap_or_else(|e| panic!("Status after bad frames failed: {e}"));
    assert!(after_err.ok);

    let uninst = send_req(&pipe, &HelperRequest::UninstallPersistentBlock)
        .unwrap_or_else(|e| panic!("UninstallPersistentBlock failed: {e}"));
    assert!(uninst.ok);

    let srv_res = srv_handle
        .join()
        .unwrap_or_else(|_| panic!("IPC server thread panicked"));
    assert!(srv_res.is_ok(), "IPC server exited with error: {srv_res:?}");
}

#[test]
fn wfp_uninstall_persistent_clears_both_vpn_and_loopback_ids_before_sublayer_delete() {
    use std::cell::RefCell;
    use std::collections::BTreeSet;
    use std::io;

    use diskrete_wfp_helper::wfp::uninstall_persistent_with_for_tests;

    let active_dynamic: RefCell<BTreeSet<u64>> =
        RefCell::new([101, 102, 201, 202, 203, 204].into_iter().collect());
    let mut vpn_ids = vec![101_u64, 102];
    let mut loopback_ids = vec![201_u64, 202, 203, 204];
    let mut active_vpn_luid = Some(77_u64);
    let mut persistent_installed = true;
    let mut uninstalled_persistent = false;

    let res = uninstall_persistent_with_for_tests(
        &mut vpn_ids,
        &mut loopback_ids,
        &mut active_vpn_luid,
        &mut persistent_installed,
        |ids| {
            let mut set = active_dynamic.borrow_mut();
            for id in ids {
                let _ = set.remove(id);
            }
            Ok(())
        },
        || {
            let set = active_dynamic.borrow();
            if !set.is_empty() {
                return Err(io::Error::other(format!(
                    "FWP_E_IN_USE (0x8032000a): dynamic filters still active: {:?}",
                    *set
                )));
            }
            uninstalled_persistent = true;
            Ok(())
        },
    );

    assert!(res.is_ok(), "uninstall_persistent failed: {res:?}");
    assert!(uninstalled_persistent);
    assert!(vpn_ids.is_empty());
    assert!(loopback_ids.is_empty());
    assert!(active_dynamic.borrow().is_empty());
    assert_eq!(active_vpn_luid, None);
    assert!(!persistent_installed);
}

#[cfg(windows)]
#[test]
fn token_elevation_requires_admin_sid_or_local_system_and_pipe_pool_resists_squatting() {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use diskrete_wfp_helper::ipc::{
        HelperResponse, evaluate_token_elevation_policy_for_tests, is_current_process_elevated,
        send_pipe_request_same_user_for_tests, serve_named_pipe_same_user_enforced_token_for_tests,
        serve_named_pipe_same_user_for_tests, verify_restricted_non_admin_token_rejected_for_tests,
    };
    use diskrete_wfp_helper::wfp::WfpStatus;

    // 1. Policy matrix: TokenIsElevated without Administrators SID must be rejected.
    assert!(evaluate_token_elevation_policy_for_tests(
        true, false, false
    ));
    assert!(!evaluate_token_elevation_policy_for_tests(
        false, true, false
    ));
    assert!(evaluate_token_elevation_policy_for_tests(false, true, true));
    assert!(!evaluate_token_elevation_policy_for_tests(
        false, false, true
    ));

    // Real Win32 restricted token with Administrators SID disabled must return false.
    let restricted_allowed = verify_restricted_non_admin_token_rejected_for_tests()
        .unwrap_or_else(|e| panic!("restricted token check failed: {e}"));
    assert!(
        !restricted_allowed,
        "token lacking enabled Administrators SID must not pass elevation check"
    );

    static PIPE_SEQ2: AtomicU64 = AtomicU64::new(100);
    let make_pipe = |tag: &str| -> String {
        let seq = PIPE_SEQ2.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        format!(
            r"\\.\pipe\diskrete-wfp-c3-{tag}-{}-{seq}-{:x}",
            std::process::id(),
            nanos & 0xFFFF_FFFF
        )
    };

    // 2. Concurrent client holding slot 0 open must NOT block subsequent clients on slots 1..7,
    // and chunked (> 4 KiB) request framing must work cleanly.
    let pipe = make_pipe("pool");
    let pipe_srv = pipe.clone();
    let srv_handle = std::thread::spawn(move || {
        let mut state = WfpStatus {
            persistent_block_installed: true,
            persistent_filters_verified: 4,
            dynamic_session_active: true,
            loopback_permit_active: true,
            active_vpn_luid: None,
            target_exe_path: Some(r"C:\Diskrete\diskreted.exe".to_owned()),
            detail: "mock active".to_owned(),
        };
        serve_named_pipe_same_user_for_tests(&pipe_srv, move |req| match req {
            HelperRequest::Status => (HelperResponse::ok_status(state.clone()), false),
            HelperRequest::SetVpnLuid { luid } => {
                state.active_vpn_luid = Some(luid);
                (HelperResponse::ok_status(state.clone()), false)
            }
            HelperRequest::ClearPermit => {
                state.active_vpn_luid = None;
                (HelperResponse::ok_status(state.clone()), false)
            }
            HelperRequest::RunNegativeCanary => (HelperResponse::err("unused"), false),
            HelperRequest::UninstallPersistentBlock => {
                (HelperResponse::ok_status(state.clone()), true)
            }
        })
    });

    let open_raw_pipe = |target: &str| -> std::fs::File {
        for _ in 0..80_u32 {
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(target)
            {
                Ok(f) => return f,
                Err(err) if matches!(err.raw_os_error(), Some(2 | 231)) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => panic!("open raw pipe failed: {err}"),
            }
        }
        panic!("timed out opening raw pipe");
    };

    // Hold 3 slots open simultaneously without sending '\n'.
    let mut squatters = Vec::new();
    for _ in 0..3 {
        let mut f = open_raw_pipe(&pipe);
        f.write_all(b"{\"cmd\":")
            .unwrap_or_else(|e| panic!("partial write failed: {e}"));
        f.flush()
            .unwrap_or_else(|e| panic!("partial flush failed: {e}"));
        squatters.push(f);
    }

    // Legitimate request MUST complete quickly (< 1 s, well before the 2 s squatter timeout!).
    let t0 = Instant::now();
    let st = send_pipe_request_same_user_for_tests(&pipe, &HelperRequest::Status)
        .unwrap_or_else(|e| panic!("Status while slots 0..2 squatted failed: {e}"));
    assert!(st.ok);
    assert!(
        t0.elapsed() < Duration::from_millis(1200),
        "Status was delayed by squatting clients: {:?}",
        t0.elapsed()
    );

    // Chunked > 4 KiB JSON request line (padded with leading whitespace, <= 16 KiB).
    {
        use std::io::{BufRead as _, BufReader};
        let mut raw_client = open_raw_pipe(&pipe);
        let mut chunked = vec![b' '; 6000];
        chunked.extend_from_slice(br#"{"cmd":"set_vpn_luid","luid":123}"#);
        chunked.push(b'\n');
        let mid = 3500_usize;
        let first = chunked.get(..mid).unwrap_or(&[]);
        let second = chunked.get(mid..).unwrap_or(&[]);
        raw_client
            .write_all(first)
            .unwrap_or_else(|e| panic!("chunk 1 write: {e}"));
        raw_client
            .flush()
            .unwrap_or_else(|e| panic!("chunk 1 flush: {e}"));
        std::thread::sleep(Duration::from_millis(15));
        raw_client
            .write_all(second)
            .unwrap_or_else(|e| panic!("chunk 2 write: {e}"));
        raw_client
            .flush()
            .unwrap_or_else(|e| panic!("chunk 2 flush: {e}"));

        let mut reader = BufReader::new(raw_client);
        let mut line = String::new();
        let _ = reader
            .read_line(&mut line)
            .unwrap_or_else(|e| panic!("read chunked reply: {e}"));
        let reply: HelperResponse =
            serde_json::from_str(&line).unwrap_or_else(|e| panic!("decode chunked reply: {e}"));
        assert!(reply.ok, "chunked >4 KiB valid JSON failed: {reply:?}");
        assert_eq!(reply.status.and_then(|s| s.active_vpn_luid), Some(123));
    }

    drop(squatters);
    let uninst =
        send_pipe_request_same_user_for_tests(&pipe, &HelperRequest::UninstallPersistentBlock)
            .unwrap_or_else(|e| panic!("UninstallPersistentBlock failed: {e}"));
    assert!(uninst.ok);
    let srv_res = srv_handle
        .join()
        .unwrap_or_else(|_| panic!("IPC server thread panicked"));
    assert!(srv_res.is_ok(), "IPC server exited with error: {srv_res:?}");

    // 3. When running unelevated, real client token enforcement allows Status and rejects SetVpnLuid.
    if !is_current_process_elevated() {
        let pipe_enf = make_pipe("enforce");
        let pipe_enf_srv = pipe_enf.clone();
        let srv_enf = std::thread::spawn(move || {
            let state = WfpStatus {
                persistent_block_installed: true,
                persistent_filters_verified: 4,
                dynamic_session_active: true,
                loopback_permit_active: true,
                active_vpn_luid: None,
                target_exe_path: None,
                detail: "enforced".to_owned(),
            };
            serve_named_pipe_same_user_enforced_token_for_tests(&pipe_enf_srv, move |req| match req
            {
                HelperRequest::Status => (HelperResponse::ok_status(state.clone()), true),
                _ => (HelperResponse::ok_status(state.clone()), true),
            })
        });

        let mut denied_resp = None;
        for _ in 0..40_u32 {
            match send_pipe_request_same_user_for_tests(
                &pipe_enf,
                &HelperRequest::SetVpnLuid { luid: 55 },
            ) {
                Ok(r) => {
                    denied_resp = Some(r);
                    break;
                }
                Err(_) => std::thread::sleep(Duration::from_millis(25)),
            }
        }
        let denied = denied_resp.unwrap_or_else(|| panic!("expected permission denied response"));
        assert!(!denied.ok);
        assert!(
            denied
                .error
                .as_deref()
                .is_some_and(|e| e.contains("permission denied")),
            "expected permission denied error, got {denied:?}"
        );

        let st = send_pipe_request_same_user_for_tests(&pipe_enf, &HelperRequest::Status)
            .unwrap_or_else(|e| panic!("Status must still succeed for non-admin client: {e}"));
        assert!(st.ok);
        let srv_enf_res = srv_enf
            .join()
            .unwrap_or_else(|_| panic!("enforced server thread panicked"));
        assert!(srv_enf_res.is_ok());
    }
}

#[cfg(windows)]
#[test]
fn overlapped_pipe_client_times_out_against_unresponsive_server() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use diskrete_wfp_helper::ipc::send_pipe_request_same_user_for_tests;

    static HANG_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = HANG_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let pipe = format!(
        r"\\.\pipe\diskrete-wfp-hang-{}-{seq}-{:x}",
        std::process::id(),
        nanos & 0xFFFF_FFFF
    );
    let pipe_srv = pipe.clone();

    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let srv = std::thread::spawn(move || {
        // Hold a raw server pipe open in byte mode using std/win32? Even simpler: use a raw
        // Named Pipe server via `serve_named_pipe_same_user_for_tests` with a handler that sleeps
        // longer than `PIPE_IO_TIMEOUT_MS` (2 s).
        let _ = ready_tx.send(());
        let _ = diskrete_wfp_helper::ipc::serve_named_pipe_same_user_for_tests(&pipe_srv, |req| {
            if matches!(req, HelperRequest::Status) {
                let _ = done_rx.recv_timeout(Duration::from_secs(5));
            }
            (diskrete_wfp_helper::ipc::HelperResponse::err("late"), true)
        });
    });

    let _ = ready_rx.recv();
    let mut err_res = None;
    let started = Instant::now();
    for _ in 0..40_u32 {
        match send_pipe_request_same_user_for_tests(&pipe, &HelperRequest::Status) {
            Err(e) if e.raw_os_error() == Some(2) => {
                std::thread::sleep(Duration::from_millis(20));
            }
            other => {
                err_res = Some(other);
                break;
            }
        }
    }
    let elapsed = started.elapsed();
    let _ = done_tx.send(());
    let res = err_res.unwrap_or_else(|| panic!("expected client attempt result"));
    assert!(
        matches!(&res, Err(e) if e.kind() == std::io::ErrorKind::TimedOut),
        "expected TimedOut from unresponsive server, got {res:?}"
    );
    assert!(
        elapsed < Duration::from_secs(4),
        "client timeout took too long: {elapsed:?}"
    );
    let _ = srv.join();
}

#[cfg(windows)]
#[ignore]
#[test]
fn wfp_live_persistent_block_and_dynamic_permit() {
    use diskrete_wfp_helper::canary::run_negative_canary;
    use diskrete_wfp_helper::wfp::WfpController;

    let exe = std::env::current_exe().unwrap_or_else(|e| panic!("current_exe failed: {e}"));
    let mut ctrl = WfpController::start(&exe, true)
        .unwrap_or_else(|e| panic!("WfpController::start requires Administrator privileges: {e}"));
    let canary =
        run_negative_canary().unwrap_or_else(|e| panic!("run_negative_canary failed: {e}"));
    assert!(
        canary.blocked,
        "expected persistent WFP block to deny 192.0.2.1:9: {canary:?}"
    );
    ctrl.set_vpn_luid(1)
        .unwrap_or_else(|e| panic!("set_vpn_luid failed: {e}"));
    ctrl.clear_permit()
        .unwrap_or_else(|e| panic!("clear_permit failed: {e}"));
    ctrl.uninstall_persistent_block()
        .unwrap_or_else(|e| panic!("uninstall_persistent_block failed: {e}"));
}
