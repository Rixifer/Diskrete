//! Diskrete CLI entrypoint (`diskrete-ctl`) operating over zero-TCP local IPC
//! (`0600` UDS / Owner-only DACL Named Pipe) or opt-in SPKI-pinned LAN HTTPS.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::process::ExitCode;

use bt_app::{
    CliCommand, build_client, execute_check_release_cli, execute_cli, execute_init_cli,
    execute_publish_cli, parse_cli_args,
};

fn print_usage() {
    println!(
        "\
Usage: diskrete-ctl [OPTIONS] <SUBCOMMAND>

Options:
  --data-dir <PATH>      Daemon data directory for local IPC socket / Named Pipe
  --ipc <ENDPOINT>       Explicit local IPC socket or Named Pipe path
  --lan <URL>            Opt-in LAN HTTPS endpoint URL
  --pin <HEX>            Expected SHA-256 SPKI fingerprint for --lan
  --token-file <PATH>    Read bearer token from file
  --token-stdin          Read bearer token from stdin
  --json                 Print machine-readable JSON output
  -h, --help             Print this help message

Subcommands:
  status, list, add, pause, resume, recheck, remove, pair-qr, stream-url,
  diagnostics, import, check-release, init, publish, trackers, lifecycle,
  cluster, shutdown"
    );
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args
        .first()
        .is_some_and(|a| a == "--help" || a == "-h" || a == "help")
    {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let parsed = match parse_cli_args(raw_args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("diskrete-ctl error: {e}");
            return ExitCode::FAILURE;
        }
    };

    // Run the async CLI future on a dedicated 8 MiB thread so unoptimized
    // Windows debug builds never overflow the fixed 1 MiB main thread stack.
    let worker = std::thread::Builder::new()
        .name("diskrete-ctl-main".to_owned())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("diskrete-ctl runtime failed: {e}");
                    return ExitCode::FAILURE;
                }
            };

            rt.block_on(async move {
                let outcome = if matches!(parsed.command, CliCommand::CheckRelease { .. }) {
                    Box::pin(execute_check_release_cli(&parsed.command)).await
                } else if let CliCommand::Init(ref args) = parsed.command {
                    Box::pin(execute_init_cli(args)).await
                } else if let CliCommand::Publish(ref args) = parsed.command {
                    if !args.seed {
                        Box::pin(execute_publish_cli(args, None)).await
                    } else {
                        let client = match build_client(&parsed.target) {
                            Ok(c) => c,
                            Err(e) => {
                                eprintln!("diskrete-ctl connection setup error: {e}");
                                return ExitCode::FAILURE;
                            }
                        };
                        Box::pin(execute_publish_cli(args, Some(&client))).await
                    }
                } else {
                    let client = match build_client(&parsed.target) {
                        Ok(c) => c,
                        Err(e) => {
                            eprintln!("diskrete-ctl connection setup error: {e}");
                            return ExitCode::FAILURE;
                        }
                    };
                    Box::pin(execute_cli(&client, &parsed.command)).await
                };

                match outcome {
                    Ok(out) => {
                        if parsed.target.json_output {
                            println!("{}", out.json);
                        } else {
                            println!("{}", out.human_text);
                        }
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("diskrete-ctl command error: {e}");
                        ExitCode::FAILURE
                    }
                }
            })
        });

    match worker {
        Ok(handle) => match handle.join() {
            Ok(code) => code,
            Err(_) => {
                eprintln!("diskrete-ctl worker thread panicked");
                ExitCode::FAILURE
            }
        },
        Err(e) => {
            eprintln!("diskrete-ctl failed to spawn worker thread: {e}");
            ExitCode::FAILURE
        }
    }
}
