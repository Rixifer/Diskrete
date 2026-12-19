//! Headless Diskrete BitTorrent daemon entrypoint (`diskreted`).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::process::ExitCode;

use bt_app::{
    ALREADY_RUNNING_EXIT_CODE, AppError, DaemonInstance, DiskretedRole, SupervisorConfig,
    parse_daemon_args_from, resolve_debug_log_from_env, role_from_raw_args, run_supervisor,
};

fn print_usage() {
    println!(
        "\
Usage: diskreted [OPTIONS]

Options:
  --data-dir <PATH>          Daemon data directory
  --save-root <PATH>         Approved download save root (repeatable)
  --compartment-mode <MODE>  Network compartment policy (vpn, socks5, i2p, clearnet)
  --lan-ip <IP>              Optional LAN HTTPS bind IP
  --lan-port <PORT>          Optional LAN HTTPS bind port
  --listen-port <PORT>       BitTorrent peer listener port
  --password-file <PATH>     Read remote access password from file
  --role <ROLE>              Process role (standalone, supervisor, engine, parser-worker, exec-launcher)
  --debug-log <PATH>         Optional redacted debug log file path
  --debug-stderr             Also emit redacted debug logs to stderr
  --no-dht                   Disable DHT
  --no-utp                   Disable uTP
  --no-tcp-listener          Disable TCP peer listener
  -h, --help                 Print this help message"
    );
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.iter().any(|a| a == "--help" || a == "-h") {
        print_usage();
        return ExitCode::SUCCESS;
    }
    let role = match role_from_raw_args(&raw_args) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("diskreted error: {err}");
            return ExitCode::FAILURE;
        }
    };

    match role {
        DiskretedRole::ParserWorker => {
            if let Err(err) = bt_sys::hygiene::harden_process_memory_and_dumps() {
                eprintln!("diskreted parser-worker warning: hygiene incomplete: {err}");
            }
            return match bt_core::run_parser_worker_stdio() {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("diskreted parser-worker error: {err}");
                    ExitCode::FAILURE
                }
            };
        }
        DiskretedRole::ExecLauncher => {
            if let Err(err) = bt_sys::hygiene::harden_process_memory_and_dumps() {
                eprintln!("diskreted exec-launcher warning: hygiene incomplete: {err}");
            }
            return match bt_core::run_exec_launcher_stdio() {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("diskreted exec-launcher error: {err}");
                    ExitCode::FAILURE
                }
            };
        }
        DiskretedRole::Standalone | DiskretedRole::Engine | DiskretedRole::Supervisor => {}
    }

    if let Err(err) = bt_sys::hygiene::harden_process_memory_and_dumps() {
        eprintln!("diskreted warning: process memory/dump hardening incomplete: {err}");
    }
    let mut cfg = match parse_daemon_args_from(&raw_args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("diskreted error: {e}");
            return ExitCode::FAILURE;
        }
    };
    if cfg.debug_log_path.is_none() {
        let (env_path, env_stderr) = resolve_debug_log_from_env(&cfg.data_dir, false);
        cfg.debug_log_path = env_path;
        cfg.debug_log_stderr = cfg.debug_log_stderr || env_stderr;
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("diskreted runtime failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    if cfg.role == DiskretedRole::Supervisor {
        let exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("diskreted supervisor error resolving executable path: {e}");
                return ExitCode::FAILURE;
            }
        };
        let desktop_token_file = cfg
            .desktop_token_file
            .clone()
            .unwrap_or_else(|| bt_app::desktop_ui_token_path(&cfg.data_dir));
        let watch_stdin = cfg.watch_stdin;
        let sup_cfg = SupervisorConfig {
            daemon_config: cfg,
            diskreted_exe: exe,
            desktop_token_file,
            watch_stdin,
        };
        return rt.block_on(async move {
            match run_supervisor(sup_cfg).await {
                Ok(code) => code,
                Err(AppError::AlreadyRunning(_)) => ExitCode::from(ALREADY_RUNNING_EXIT_CODE),
                Err(e) => {
                    eprintln!("diskreted supervisor error: {e}");
                    ExitCode::FAILURE
                }
            }
        });
    }

    rt.block_on(async move {
        let daemon = match DaemonInstance::start_live(cfg).await {
            Ok(d) => d,
            Err(AppError::AlreadyRunning(_)) => return ExitCode::from(ALREADY_RUNNING_EXIT_CODE),
            Err(e) => {
                eprintln!("diskreted startup error: {e}");
                return ExitCode::FAILURE;
            }
        };
        println!(
            "diskreted running ipc={} lan={}",
            daemon.local_ipc_endpoint(),
            daemon
                .lan_listen_addr()
                .map_or_else(|| "disabled".to_owned(), |a| a.to_string())
        );
        let report = daemon.run_until_shutdown().await;
        println!(
            "diskreted stopped in {} ms (within_3s_budget={})",
            report.elapsed_ms, report.within_3s_budget
        );
        ExitCode::SUCCESS
    })
}
