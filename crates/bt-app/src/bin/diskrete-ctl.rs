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

fn main() -> ExitCode {
    let parsed = match parse_cli_args(std::env::args().skip(1)) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("diskrete-ctl error: {e}");
            return ExitCode::FAILURE;
        }
    };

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
            execute_check_release_cli(&parsed.command).await
        } else if let CliCommand::Init(ref args) = parsed.command {
            execute_init_cli(args).await
        } else if let CliCommand::Publish(ref args) = parsed.command {
            if !args.seed {
                execute_publish_cli(args, None).await
            } else {
                let client = match build_client(&parsed.target) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("diskrete-ctl connection setup error: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                execute_publish_cli(args, Some(&client)).await
            }
        } else {
            let client = match build_client(&parsed.target) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("diskrete-ctl connection setup error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            execute_cli(&client, &parsed.command).await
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
}
