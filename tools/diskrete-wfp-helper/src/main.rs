//! CLI entrypoint for the optional elevated Windows WFP kill-switch helper (`diskrete-wfp-helper`).

#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::PathBuf;
use std::process::ExitCode;

use diskrete_wfp_helper::canary::run_negative_canary;
use diskrete_wfp_helper::filter_spec::canonicalize_app_exe_path;
use diskrete_wfp_helper::ipc::{
    DEFAULT_WFP_PIPE_NAME, HelperRequest, HelperResponse, send_pipe_request, serve_named_pipe,
};
use diskrete_wfp_helper::wfp::{
    WfpController, install_persistent_block, uninstall_persistent_block,
};

fn usage() -> &'static str {
    "Usage:
  diskrete-wfp-helper install --exe <path-to-diskreted.exe>
  diskrete-wfp-helper serve --exe <path-to-diskreted.exe> [--pipe <\\\\.\\pipe\\...>] [--no-install]
  diskrete-wfp-helper status [--pipe <\\\\.\\pipe\\...>]
  diskrete-wfp-helper uninstall
  diskrete-wfp-helper canary [--expect-exe <path>]"
}

fn current_exe_matches_target(target_exe_path: Option<&str>) -> bool {
    let Some(target) = target_exe_path else {
        return false;
    };
    let Ok(cur) = std::env::current_exe().and_then(|p| canonicalize_app_exe_path(&p)) else {
        return false;
    };
    let Ok(canon_target) = canonicalize_app_exe_path(&PathBuf::from(target)) else {
        return false;
    };
    cur.to_string_lossy()
        .eq_ignore_ascii_case(&canon_target.to_string_lossy())
}

fn parse_flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let mut i = 0_usize;
    while i < args.len() {
        if args.get(i).is_some_and(|a| a == flag) {
            return args.get(i.saturating_add(1)).map(String::as_str);
        }
        i = i.saturating_add(1);
    }
    None
}

fn run(args: &[String]) -> Result<(), String> {
    let Some(sub) = args.get(1).map(String::as_str) else {
        return Err(usage().to_owned());
    };
    let rest = args.get(2..).unwrap_or(&[]);
    match sub {
        "install" => {
            let exe = parse_flag_value(rest, "--exe")
                .ok_or_else(|| "install requires --exe <path-to-diskreted.exe>".to_owned())?;
            let path = install_persistent_block(&PathBuf::from(exe))
                .map_err(|e| format!("install failed: {e}"))?;
            println!("Installed persistent WFP block filters for {path}");
            Ok(())
        }
        "serve" => {
            let exe = parse_flag_value(rest, "--exe")
                .ok_or_else(|| "serve requires --exe <path-to-diskreted.exe>".to_owned())?;
            let pipe = parse_flag_value(rest, "--pipe").unwrap_or(DEFAULT_WFP_PIPE_NAME);
            let install = !rest.iter().any(|a| a == "--no-install");
            let mut ctrl = WfpController::start(&PathBuf::from(exe), install)
                .map_err(|e| format!("WFP controller start failed: {e}"))?;
            serve_named_pipe(pipe, |req| match req {
                HelperRequest::Status => (HelperResponse::ok_status(ctrl.status()), false),
                HelperRequest::SetVpnLuid { luid } => match ctrl.set_vpn_luid(luid) {
                    Ok(()) => (HelperResponse::ok_status(ctrl.status()), false),
                    Err(e) => (HelperResponse::err(e.to_string()), false),
                },
                HelperRequest::ClearPermit => match ctrl.clear_permit() {
                    Ok(()) => (HelperResponse::ok_status(ctrl.status()), false),
                    Err(e) => (HelperResponse::err(e.to_string()), false),
                },
                HelperRequest::RunNegativeCanary => {
                    let status = ctrl.status();
                    if !current_exe_matches_target(status.target_exe_path.as_deref()) {
                        (
                            HelperResponse::err(
                                "RunNegativeCanary refused: helper executable differs from WFP target_exe_path; run the negative canary inside diskreted.exe to verify its App ID filters",
                            ),
                            false,
                        )
                    } else {
                        match run_negative_canary() {
                            Ok(c) => (HelperResponse::ok_canary(c), false),
                            Err(e) => (HelperResponse::err(e.to_string()), false),
                        }
                    }
                }
                HelperRequest::UninstallPersistentBlock => {
                    match ctrl.uninstall_persistent_block() {
                        Ok(()) => (HelperResponse::ok_status(ctrl.status()), true),
                        Err(e) => (HelperResponse::err(e.to_string()), false),
                    }
                }
            })
            .map_err(|e| format!("IPC serve failed: {e}"))
        }
        "status" => {
            let pipe = parse_flag_value(rest, "--pipe").unwrap_or(DEFAULT_WFP_PIPE_NAME);
            let resp = send_pipe_request(pipe, &HelperRequest::Status)
                .map_err(|e| format!("status query failed: {e}"))?;
            let json = serde_json::to_string_pretty(&resp)
                .map_err(|e| format!("JSON format error: {e}"))?;
            println!("{json}");
            Ok(())
        }
        "uninstall" => {
            uninstall_persistent_block().map_err(|e| format!("uninstall failed: {e}"))?;
            println!("Uninstalled Diskrete persistent WFP provider, sublayer, and filters");
            Ok(())
        }
        "canary" => {
            if let Some(expected) = parse_flag_value(rest, "--expect-exe")
                && !current_exe_matches_target(Some(expected))
            {
                return Err(format!(
                    "canary refused: current executable does not match --expect-exe '{expected}'"
                ));
            }
            let res = run_negative_canary().map_err(|e| format!("canary failed: {e}"))?;
            let json = serde_json::to_string_pretty(&res)
                .map_err(|e| format!("JSON format error: {e}"))?;
            println!("{json}");
            if res.blocked {
                Ok(())
            } else {
                Err("negative canary was NOT blocked by WFP".to_owned())
            }
        }
        _ => Err(usage().to_owned()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if let Err(msg) = run(&args) {
        eprintln!("{msg}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
