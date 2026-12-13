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
