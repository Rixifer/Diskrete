use std::path::PathBuf;

use bt_api::{ControlClient, ControlError};
use bt_net::{CompartmentPolicy, NetworkCompartment, NetworkCompartmentConfig, StrictTlsConfig};

use super::{CliCommand, CliOutput, require_arg};
use crate::daemon::{AppError, CompartmentArgAcc};
use crate::release_check::{
    PINNED_RELEASE_ROOT_PUBKEY_HEX, ReleaseCheckError, ReleaseCheckOptions,
    ReleaseVerificationReport, validate_release_url, verify_release_from_urls,
    verify_release_offline,
};

/// Arguments for the opt-in manual `diskrete-ctl check-release` subcommand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckReleaseArgs {
    pub manifest_file: Option<PathBuf>,
    pub manifest_url: Option<String>,
    pub sig_file: Option<PathBuf>,
    pub sig_url: Option<String>,
    pub pubkey_hex: Option<String>,
    pub artifact_file: Option<PathBuf>,
    pub target: Option<String>,
    pub current_version: Option<String>,
    pub min_seq: Option<u64>,
    pub allow_downgrade: bool,
    pub compartment_policy: CompartmentPolicy,
}

pub(super) fn parse_check_release_subcmd(
    items: &[String],
    mut idx: usize,
) -> Result<CliCommand, AppError> {
    let mut manifest_file: Option<PathBuf> = None;
    let mut manifest_url: Option<String> = None;
    let mut sig_file: Option<PathBuf> = None;
    let mut sig_url: Option<String> = None;
    let mut pubkey_hex: Option<String> = None;
    let mut artifact_file: Option<PathBuf> = None;
    let mut target: Option<String> = None;
    let mut current_version: Option<String> = None;
    let mut min_seq: Option<u64> = None;
    let mut allow_downgrade = false;
    let mut comp_acc = CompartmentArgAcc::default();

    while idx < items.len() {
        let Some(cur) = items.get(idx).cloned() else {
            break;
        };
        if comp_acc
            .try_consume_flag(&cur, items, &mut idx)
            .map_err(AppError::InvalidArgs)?
        {
            continue;
        }
        match cur.as_str() {
            "--manifest-file" => {
                idx = idx.saturating_add(1);
                manifest_file = Some(PathBuf::from(require_arg(items, idx, "--manifest-file")?));
                idx = idx.saturating_add(1);
            }
            "--manifest-url" => {
                idx = idx.saturating_add(1);
                manifest_url = Some(require_arg(items, idx, "--manifest-url")?.to_owned());
                idx = idx.saturating_add(1);
            }
            "--sig-file" => {
                idx = idx.saturating_add(1);
                sig_file = Some(PathBuf::from(require_arg(items, idx, "--sig-file")?));
                idx = idx.saturating_add(1);
            }
            "--sig-url" => {
                idx = idx.saturating_add(1);
                sig_url = Some(require_arg(items, idx, "--sig-url")?.to_owned());
                idx = idx.saturating_add(1);
            }
            "--pubkey-hex" => {
                idx = idx.saturating_add(1);
                pubkey_hex = Some(require_arg(items, idx, "--pubkey-hex")?.to_owned());
                idx = idx.saturating_add(1);
            }
            "--artifact-file" => {
                idx = idx.saturating_add(1);
                artifact_file = Some(PathBuf::from(require_arg(items, idx, "--artifact-file")?));
                idx = idx.saturating_add(1);
            }
            "--target" => {
                idx = idx.saturating_add(1);
                target = Some(require_arg(items, idx, "--target")?.to_owned());
                idx = idx.saturating_add(1);
            }
            "--current-version" => {
                idx = idx.saturating_add(1);
                current_version = Some(require_arg(items, idx, "--current-version")?.to_owned());
                idx = idx.saturating_add(1);
            }
            "--min-seq" => {
                idx = idx.saturating_add(1);
                let raw = require_arg(items, idx, "--min-seq")?;
                let parsed = raw
                    .parse::<u64>()
                    .map_err(|_| AppError::InvalidArgs("--min-seq must be >= 1".to_owned()))?;
                if parsed == 0 {
                    return Err(AppError::InvalidArgs("--min-seq must be >= 1".to_owned()));
                }
                min_seq = Some(parsed);
                idx = idx.saturating_add(1);
            }
            "--allow-downgrade" => {
                allow_downgrade = true;
                idx = idx.saturating_add(1);
            }
            other => {
                return Err(AppError::InvalidArgs(format!(
                    "{} for check-release",
                    crate::daemon::unknown_arg_error("unknown flag", other)
                )));
            }
        }
    }

    if manifest_file.is_some() == manifest_url.is_some() {
        return Err(AppError::InvalidArgs(
            "check-release requires exactly one of --manifest-file or --manifest-url".to_owned(),
        ));
    }
    if sig_file.is_some() == sig_url.is_some() {
        return Err(AppError::InvalidArgs(
            "check-release requires exactly one of --sig-file or --sig-url".to_owned(),
        ));
    }
    if sig_url.is_some() && manifest_url.is_none() {
        return Err(AppError::InvalidArgs(
            "--sig-url requires --manifest-url".to_owned(),
        ));
    }
    if manifest_url.is_some() && !comp_acc.has_explicit_compartment() {
        return Err(AppError::InvalidArgs(
            "check-release with --manifest-url requires an explicit network compartment (--compartment-mode, --vpn-interface, or --socks5-endpoint)".to_owned(),
        ));
    }
    let compartment_policy = comp_acc.into_policy().map_err(AppError::InvalidArgs)?;

    Ok(CliCommand::CheckRelease(Box::new(CheckReleaseArgs {
        manifest_file,
        manifest_url,
        sig_file,
        sig_url,
        pubkey_hex,
        artifact_file,
        target,
        current_version,
        min_seq,
        allow_downgrade,
        compartment_policy,
    })))
}

/// Executes [`CliCommand::CheckRelease`] without connecting to a running `diskreted` daemon.
pub async fn execute_check_release_cli(cmd: &CliCommand) -> Result<CliOutput, AppError> {
    let CliCommand::CheckRelease(boxed) = cmd else {
        return Err(AppError::InvalidArgs(
            "execute_check_release_cli requires CheckRelease command".to_owned(),
        ));
    };
    let CheckReleaseArgs {
        manifest_file,
        manifest_url,
        sig_file,
        sig_url,
        pubkey_hex,
        artifact_file,
        target,
        current_version,
        min_seq,
        allow_downgrade,
        compartment_policy,
    } = boxed.as_ref();

    let effective_pubkey = match pubkey_hex.as_deref() {
        Some(pk) => pk,
        None => PINNED_RELEASE_ROOT_PUBKEY_HEX
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(AppError::ReleaseCheck(
                ReleaseCheckError::PinnedRootKeyUnconfigured,
            ))?,
    };

    let mut opts = ReleaseCheckOptions::default();
    if let Some(cv) = current_version {
        opts.current_version = cv.clone();
    }
    opts.min_seq = *min_seq;
    opts.allow_downgrade = *allow_downgrade;

    let report = match (
        manifest_file.as_deref(),
        manifest_url.as_deref(),
        sig_file.as_deref(),
        sig_url.as_deref(),
    ) {
        (Some(mf), None, Some(sf), None) => verify_release_offline(
            mf,
            sf,
            effective_pubkey,
            artifact_file.as_deref(),
            target.as_deref(),
            &opts,
        )?,
        (None, Some(mu), sf_opt, su_opt) => {
            let _ = validate_release_url(mu, false)?;
            if let Some(su) = su_opt {
                let _ = validate_release_url(su, false)?;
            }
            let tls = StrictTlsConfig::system_roots()
                .map_err(|e| AppError::Control(ControlError::Net(e)))?;
            let net_cfg = NetworkCompartmentConfig::live(compartment_policy.clone())?;
            let transport = NetworkCompartment::new(net_cfg);
            verify_release_from_urls(
                &transport,
                &tls,
                mu,
                su_opt,
                sf_opt,
                effective_pubkey,
                artifact_file.as_deref(),
                target.as_deref(),
                &opts,
            )
            .await?
        }
        _ => {
            return Err(AppError::InvalidArgs(
                "invalid check-release manifest/signature combination".to_owned(),
            ));
        }
    };

    Ok(format_release_report_output(&report))
}

fn format_release_report_output(report: &ReleaseVerificationReport) -> CliOutput {
    let artifact_note = match report.verified_artifact {
        Some(ref art) => format!(
            " artifact={} ({} bytes, sha256={})",
            art.filename, art.size_bytes, art.sha256
        ),
        None => String::new(),
    };
    let human = format!(
        "verified=true version={} tag={} current={} newer={}{}",
        report.version,
        report.tag,
        report.current_version,
        report.is_newer_than_current,
        artifact_note
    );
    CliOutput {
        json: serde_json::to_value(report).unwrap_or(serde_json::Value::Null),
        human_text: human,
    }
}

pub(super) async fn execute_status(client: &ControlClient) -> Result<CliOutput, AppError> {
    let st = client.status().await?;
    let human = format!(
        "rid={} torrents={} active={} paused={} seeding={} peers={}",
        st.stats.rid,
        st.stats.total_torrents,
        st.stats.active_torrents,
        st.stats.paused_torrents,
        st.stats.seeding_torrents,
        st.stats.connected_peers
    );
    Ok(CliOutput {
        json: serde_json::to_value(st).unwrap_or(serde_json::Value::Null),
        human_text: human,
    })
}

pub(super) async fn execute_diagnostics(client: &ControlClient) -> Result<CliOutput, AppError> {
    let resp = client
        .raw_request("GET", "/api/v1/diagnostics", &[], None)
        .await?;
    let bundle: bt_api::DiagnosticsBundle = resp.json()?;
    let human = format!(
        "version={} os={}/{} policy={} ready={} torrents={} peers={} log_lines={}",
        bundle.client_version,
        bundle.target_os,
        bundle.target_arch,
        bundle.compartment_policy,
        bundle.compartment_ready,
        bundle.stats.total_torrents,
        bundle.stats.connected_peers,
        bundle.recent_log_lines.len()
    );
    Ok(CliOutput {
        json: serde_json::to_value(bundle).unwrap_or(serde_json::Value::Null),
        human_text: human,
    })
}

pub(super) async fn execute_shutdown(client: &ControlClient) -> Result<CliOutput, AppError> {
    client.shutdown_daemon().await?;
    Ok(CliOutput {
        json: serde_json::json!({ "shutting_down": true }),
        human_text: "shutdown initiated".to_owned(),
    })
}
