use bt_api::{
    ControlClient, LifecycleConfig, OrphanScanRequest, OrphanSweepMode, OrphanSweepRequest,
};

use super::{CliCommand, CliOutput, require_arg};
use crate::daemon::AppError;

/// Supported sub-actions for `diskrete-ctl lifecycle`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LifecycleCliSubcmd {
    Status,
    Set {
        enabled: Option<bool>,
        min_free_bytes: Option<Option<u64>>,
        resume_free_bytes: Option<Option<u64>>,
        unregistered_tag: Option<Option<String>>,
        unregistered_grace_secs: Option<u64>,
    },
    OrphansScan {
        max_depth: Option<usize>,
        max_entries: Option<usize>,
    },
    OrphansSweep {
        confirmation_token: String,
        mode: OrphanSweepMode,
        max_depth: Option<usize>,
        max_entries: Option<usize>,
    },
}

/// Arguments for the `diskrete-ctl lifecycle` subcommand family.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleCliArgs {
    pub action: LifecycleCliSubcmd,
}

pub(super) fn parse_lifecycle_subcmd(
    items: &[String],
    mut idx: usize,
) -> Result<CliCommand, AppError> {
    let sub = items.get(idx).map(String::as_str).ok_or_else(|| {
        AppError::InvalidArgs("lifecycle requires a subcommand (status, set, orphans)".to_owned())
    })?;
    idx = idx.saturating_add(1);

    let action = match sub {
        "status" => {
            if let Some(extra) = items.get(idx) {
                return Err(AppError::InvalidArgs(format!(
                    "{} for lifecycle status",
                    crate::daemon::unknown_arg_error("unknown flag", extra)
                )));
            }
            LifecycleCliSubcmd::Status
        }
        "set" => parse_lifecycle_set(items, idx)?,
        "orphans" => parse_lifecycle_orphans(items, idx)?,
        other => {
            return Err(AppError::InvalidArgs(format!(
                "unknown lifecycle subcommand '{other}' (expected status, set, or orphans)"
            )));
        }
    };

    Ok(CliCommand::Lifecycle(Box::new(LifecycleCliArgs { action })))
}

fn parse_lifecycle_set(items: &[String], mut idx: usize) -> Result<LifecycleCliSubcmd, AppError> {
    let mut enabled: Option<bool> = None;
    let mut min_free_bytes: Option<Option<u64>> = None;
    let mut resume_free_bytes: Option<Option<u64>> = None;
    let mut unregistered_tag: Option<Option<String>> = None;
    let mut unregistered_grace_secs: Option<u64> = None;

    while let Some(flag) = items.get(idx) {
        match flag.as_str() {
            "--enabled" => {
                idx = idx.saturating_add(1);
                let raw = require_arg(items, idx, "--enabled")?;
                enabled = Some(parse_bool_arg(raw, "--enabled")?);
                idx = idx.saturating_add(1);
            }
            "--min-free-bytes" => {
                idx = idx.saturating_add(1);
                let raw = require_arg(items, idx, "--min-free-bytes")?;
                min_free_bytes = Some(parse_optional_u64_arg(raw, "--min-free-bytes")?);
                idx = idx.saturating_add(1);
            }
            "--resume-free-bytes" => {
                idx = idx.saturating_add(1);
                let raw = require_arg(items, idx, "--resume-free-bytes")?;
                resume_free_bytes = Some(parse_optional_u64_arg(raw, "--resume-free-bytes")?);
                idx = idx.saturating_add(1);
            }
            "--unregistered-tag" => {
                idx = idx.saturating_add(1);
                let raw = require_arg(items, idx, "--unregistered-tag")?;
                let trimmed = raw.trim();
                unregistered_tag = Some((!trimmed.is_empty()).then(|| trimmed.to_owned()));
                idx = idx.saturating_add(1);
            }
            "--unregistered-grace-secs" => {
                idx = idx.saturating_add(1);
                let raw = require_arg(items, idx, "--unregistered-grace-secs")?;
                let secs = raw.parse::<u64>().map_err(|_| {
                    AppError::InvalidArgs(format!(
                        "invalid seconds '{raw}' for --unregistered-grace-secs"
                    ))
                })?;
                unregistered_grace_secs = Some(secs);
                idx = idx.saturating_add(1);
            }
            other => {
                return Err(AppError::InvalidArgs(format!(
                    "{} for lifecycle set",
                    crate::daemon::unknown_arg_error("unknown flag", other)
                )));
            }
        }
    }

    if enabled.is_none()
        && min_free_bytes.is_none()
        && resume_free_bytes.is_none()
        && unregistered_tag.is_none()
        && unregistered_grace_secs.is_none()
    {
        return Err(AppError::InvalidArgs(
            "lifecycle set requires at least one option (--enabled, --min-free-bytes, --resume-free-bytes, --unregistered-tag, --unregistered-grace-secs)".to_owned(),
        ));
    }

    Ok(LifecycleCliSubcmd::Set {
        enabled,
        min_free_bytes,
        resume_free_bytes,
        unregistered_tag,
        unregistered_grace_secs,
    })
}

fn parse_lifecycle_orphans(
    items: &[String],
    mut idx: usize,
) -> Result<LifecycleCliSubcmd, AppError> {
    let sub = items.get(idx).map(String::as_str).ok_or_else(|| {
        AppError::InvalidArgs("lifecycle orphans requires a subcommand (scan, sweep)".to_owned())
    })?;
    idx = idx.saturating_add(1);

    match sub {
        "scan" => {
            let mut max_depth: Option<usize> = None;
            let mut max_entries: Option<usize> = None;
            while let Some(flag) = items.get(idx) {
                match flag.as_str() {
                    "--max-depth" => {
                        idx = idx.saturating_add(1);
                        max_depth = Some(parse_positive_usize_arg(
                            require_arg(items, idx, "--max-depth")?,
                            "--max-depth",
                        )?);
                        idx = idx.saturating_add(1);
                    }
                    "--max-entries" => {
                        idx = idx.saturating_add(1);
                        max_entries = Some(parse_positive_usize_arg(
                            require_arg(items, idx, "--max-entries")?,
                            "--max-entries",
                        )?);
                        idx = idx.saturating_add(1);
                    }
                    other => {
                        return Err(AppError::InvalidArgs(format!(
                            "{} for lifecycle orphans scan",
                            crate::daemon::unknown_arg_error("unknown flag", other)
                        )));
                    }
                }
            }
            Ok(LifecycleCliSubcmd::OrphansScan {
                max_depth,
                max_entries,
            })
        }
        "sweep" => {
            let mut confirmation_token: Option<String> = None;
            let mut mode = OrphanSweepMode::MoveToQuarantine;
            let mut max_depth: Option<usize> = None;
            let mut max_entries: Option<usize> = None;
            while let Some(flag) = items.get(idx) {
                match flag.as_str() {
                    "--confirm" => {
                        idx = idx.saturating_add(1);
                        let tok = require_arg(items, idx, "--confirm")?.trim();
                        if tok.is_empty() {
                            return Err(AppError::InvalidArgs(
                                "--confirm requires a non-empty confirmation token".to_owned(),
                            ));
                        }
                        confirmation_token = Some(tok.to_owned());
                        idx = idx.saturating_add(1);
                    }
                    "--mode" => {
                        idx = idx.saturating_add(1);
                        let raw = require_arg(items, idx, "--mode")?;
                        mode = match raw.trim().to_ascii_lowercase().as_str() {
                            "quarantine" | "move_to_quarantine" => {
                                OrphanSweepMode::MoveToQuarantine
                            }
                            "delete" => OrphanSweepMode::Delete,
                            other => {
                                return Err(AppError::InvalidArgs(format!(
                                    "unknown --mode '{other}' (expected quarantine or delete)"
                                )));
                            }
                        };
                        idx = idx.saturating_add(1);
                    }
                    "--max-depth" => {
                        idx = idx.saturating_add(1);
                        max_depth = Some(parse_positive_usize_arg(
                            require_arg(items, idx, "--max-depth")?,
                            "--max-depth",
                        )?);
                        idx = idx.saturating_add(1);
                    }
                    "--max-entries" => {
                        idx = idx.saturating_add(1);
                        max_entries = Some(parse_positive_usize_arg(
                            require_arg(items, idx, "--max-entries")?,
                            "--max-entries",
                        )?);
                        idx = idx.saturating_add(1);
                    }
                    other => {
                        return Err(AppError::InvalidArgs(format!(
                            "{} for lifecycle orphans sweep",
                            crate::daemon::unknown_arg_error("unknown flag", other)
                        )));
                    }
                }
            }
            let confirmation_token = confirmation_token.ok_or_else(|| {
                AppError::InvalidArgs(
                    "lifecycle orphans sweep requires --confirm <token>".to_owned(),
                )
            })?;
            Ok(LifecycleCliSubcmd::OrphansSweep {
                confirmation_token,
                mode,
                max_depth,
                max_entries,
            })
        }
        other => Err(AppError::InvalidArgs(format!(
            "unknown lifecycle orphans subcommand '{other}' (expected scan or sweep)"
        ))),
    }
}

fn parse_bool_arg(raw: &str, flag: &str) -> Result<bool, AppError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(AppError::InvalidArgs(format!(
            "invalid boolean '{raw}' for {flag} (expected true or false)"
        ))),
    }
}

fn parse_optional_u64_arg(raw: &str, flag: &str) -> Result<Option<u64>, AppError> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("none") || trimmed.eq_ignore_ascii_case("null") {
        return Ok(None);
    }
    trimmed.parse::<u64>().map(Some).map_err(|_| {
        AppError::InvalidArgs(format!(
            "invalid integer '{raw}' for {flag} (expected u64 or 'none')"
        ))
    })
}

fn parse_positive_usize_arg(raw: &str, flag: &str) -> Result<usize, AppError> {
    let val = raw.trim().parse::<usize>().map_err(|_| {
        AppError::InvalidArgs(format!("invalid positive integer '{raw}' for {flag}"))
    })?;
    if val == 0 {
        return Err(AppError::InvalidArgs(format!("{flag} must be >= 1")));
    }
    Ok(val)
}

pub(super) async fn execute_lifecycle_cli(
    client: &ControlClient,
    args: &LifecycleCliArgs,
) -> Result<CliOutput, AppError> {
    match &args.action {
        LifecycleCliSubcmd::Status => {
            let status = client.get_lifecycle_status().await?;
            let human = format_status_text(&status);
            Ok(CliOutput {
                json: serde_json::to_value(&status).unwrap_or(serde_json::Value::Null),
                human_text: human,
            })
        }
        LifecycleCliSubcmd::Set {
            enabled,
            min_free_bytes,
            resume_free_bytes,
            unregistered_tag,
            unregistered_grace_secs,
        } => {
            let mut cfg: LifecycleConfig = client.get_lifecycle_status().await?.config;
            if let Some(en) = enabled {
                cfg.enabled = *en;
            }
            if let Some(min_b) = min_free_bytes {
                cfg.min_free_bytes = *min_b;
            }
            if let Some(res_b) = resume_free_bytes {
                cfg.resume_free_bytes = *res_b;
            }
            if let Some(tag) = unregistered_tag {
                cfg.unregistered_tag.clone_from(tag);
            }
            if let Some(grace) = unregistered_grace_secs {
                cfg.unregistered_grace_secs = *grace;
            }
            let normalized = cfg
                .validate_and_normalize()
                .map_err(|e| AppError::InvalidArgs(e.to_string()))?;
            let updated = client.set_lifecycle_config(&normalized).await?;
            let human = format_status_text(&updated);
            Ok(CliOutput {
                json: serde_json::to_value(&updated).unwrap_or(serde_json::Value::Null),
                human_text: human,
            })
        }
        LifecycleCliSubcmd::OrphansScan {
            max_depth,
            max_entries,
        } => {
            let report = client
                .scan_orphans(&OrphanScanRequest {
                    max_depth: *max_depth,
                    max_entries: *max_entries,
                })
                .await?;
            let mut lines = vec![format!(
                "orphans={} total_bytes={} scanned_entries={} skipped_symlinks={} truncated={} confirmation_token={}",
                report.entries.len(),
                report.total_bytes,
                report.scanned_entries,
                report.skipped_symlinks,
                report.truncated,
                report.confirmation_token
            )];
            for entry in &report.entries {
                lines.push(format!("{}\t{}", entry.size_bytes, entry.path));
            }
            Ok(CliOutput {
                json: serde_json::to_value(&report).unwrap_or(serde_json::Value::Null),
                human_text: lines.join("\n"),
            })
        }
        LifecycleCliSubcmd::OrphansSweep {
            confirmation_token,
            mode,
            max_depth,
            max_entries,
        } => {
            let report = client
                .sweep_orphans(&OrphanSweepRequest {
                    mode: *mode,
                    confirmation_token: confirmation_token.clone(),
                    max_depth: *max_depth,
                    max_entries: *max_entries,
                })
                .await?;
            let mode_str = match report.mode {
                OrphanSweepMode::MoveToQuarantine => "move_to_quarantine",
                OrphanSweepMode::Delete => "delete",
            };
            let mut lines = vec![format!(
                "mode={mode_str} swept_count={} reclaimed_bytes={} failed={}",
                report.swept_count,
                report.reclaimed_bytes,
                report.failed.len()
            )];
            for q in &report.quarantined_paths {
                lines.push(format!("quarantined\t{q}"));
            }
            for fail in &report.failed {
                lines.push(format!("failed\t{}\t{}", fail.path, fail.reason));
            }
            Ok(CliOutput {
                json: serde_json::to_value(&report).unwrap_or(serde_json::Value::Null),
                human_text: lines.join("\n"),
            })
        }
    }
}

fn format_status_text(status: &bt_api::LifecycleStatusSnapshot) -> String {
    format!(
        "enabled={} min_free_bytes={:?} resume_free_bytes={:?} unregistered_tag={:?} unregistered_grace_secs={} paused_low_space={} tagged_unregistered={}",
        status.config.enabled,
        status.config.min_free_bytes,
        status.config.resume_free_bytes,
        status.config.unregistered_tag,
        status.config.unregistered_grace_secs,
        status.paused_for_low_space.len(),
        status.tagged_unregistered.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::parse_cli_args;

    #[test]
    fn parses_lifecycle_status_and_set_flags() {
        let st = parse_cli_args(["lifecycle", "status"])
            .unwrap_or_else(|e| panic!("status parse failed: {e}"));
        assert_eq!(
            st.command,
            CliCommand::Lifecycle(Box::new(LifecycleCliArgs {
                action: LifecycleCliSubcmd::Status,
            }))
        );

        let set = parse_cli_args([
            "lifecycle",
            "set",
            "--enabled",
            "true",
            "--min-free-bytes",
            "1024",
            "--resume-free-bytes",
            "4096",
            "--unregistered-tag",
            "unreg",
            "--unregistered-grace-secs",
            "120",
        ])
        .unwrap_or_else(|e| panic!("set parse failed: {e}"));
        assert_eq!(
            set.command,
            CliCommand::Lifecycle(Box::new(LifecycleCliArgs {
                action: LifecycleCliSubcmd::Set {
                    enabled: Some(true),
                    min_free_bytes: Some(Some(1024)),
                    resume_free_bytes: Some(Some(4096)),
                    unregistered_tag: Some(Some("unreg".to_owned())),
                    unregistered_grace_secs: Some(120),
                },
            }))
        );

        let clear = parse_cli_args([
            "lifecycle",
            "set",
            "--min-free-bytes",
            "none",
            "--unregistered-tag",
            "",
        ])
        .unwrap_or_else(|e| panic!("clear parse failed: {e}"));
        assert_eq!(
            clear.command,
            CliCommand::Lifecycle(Box::new(LifecycleCliArgs {
                action: LifecycleCliSubcmd::Set {
                    enabled: None,
                    min_free_bytes: Some(None),
                    resume_free_bytes: None,
                    unregistered_tag: Some(None),
                    unregistered_grace_secs: None,
                },
            }))
        );
    }

    #[test]
    fn parses_lifecycle_orphan_scan_and_sweep_flags() {
        let scan = parse_cli_args([
            "lifecycle",
            "orphans",
            "scan",
            "--max-depth",
            "8",
            "--max-entries",
            "500",
        ])
        .unwrap_or_else(|e| panic!("scan parse failed: {e}"));
        assert_eq!(
            scan.command,
            CliCommand::Lifecycle(Box::new(LifecycleCliArgs {
                action: LifecycleCliSubcmd::OrphansScan {
                    max_depth: Some(8),
                    max_entries: Some(500),
                },
            }))
        );

        let sweep_default =
            parse_cli_args(["lifecycle", "orphans", "sweep", "--confirm", "abc123"])
                .unwrap_or_else(|e| panic!("sweep default parse failed: {e}"));
        assert_eq!(
            sweep_default.command,
            CliCommand::Lifecycle(Box::new(LifecycleCliArgs {
                action: LifecycleCliSubcmd::OrphansSweep {
                    confirmation_token: "abc123".to_owned(),
                    mode: OrphanSweepMode::MoveToQuarantine,
                    max_depth: None,
                    max_entries: None,
                },
            }))
        );

        let sweep_del = parse_cli_args([
            "lifecycle",
            "orphans",
            "sweep",
            "--confirm",
            "tok99",
            "--mode",
            "delete",
        ])
        .unwrap_or_else(|e| panic!("sweep delete parse failed: {e}"));
        assert_eq!(
            sweep_del.command,
            CliCommand::Lifecycle(Box::new(LifecycleCliArgs {
                action: LifecycleCliSubcmd::OrphansSweep {
                    confirmation_token: "tok99".to_owned(),
                    mode: OrphanSweepMode::Delete,
                    max_depth: None,
                    max_entries: None,
                },
            }))
        );
    }

    #[test]
    fn rejects_invalid_lifecycle_cli_invocations() {
        for bad in [
            vec!["lifecycle"],
            vec!["lifecycle", "unknown"],
            vec!["lifecycle", "status", "--extra"],
            vec!["lifecycle", "set"],
            vec!["lifecycle", "set", "--enabled", "maybe"],
            vec!["lifecycle", "set", "--min-free-bytes", "abc"],
            vec!["lifecycle", "orphans"],
            vec!["lifecycle", "orphans", "scan", "--max-depth", "0"],
            vec!["lifecycle", "orphans", "sweep"],
            vec!["lifecycle", "orphans", "sweep", "--confirm", "   "],
            vec![
                "lifecycle",
                "orphans",
                "sweep",
                "--confirm",
                "tok",
                "--mode",
                "shred",
            ],
        ] {
            assert!(
                parse_cli_args(bad.clone()).is_err(),
                "expected CLI parse failure for {bad:?}"
            );
        }
    }
}
