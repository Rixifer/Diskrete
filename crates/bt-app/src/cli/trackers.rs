use std::path::PathBuf;

use bt_api::{ControlClient, TrackerPoliciesPutRequest};

use super::auth::read_secret_file;
use super::{
    CliCommand, CliOutput, format_list_query_string, percent_encode_query_component, require_arg,
};
use crate::daemon::AppError;

/// Supported sub-actions for `diskrete-ctl trackers`.
#[derive(Clone, Debug, PartialEq)]
pub enum TrackersCliSubcmd {
    List {
        domain: Option<String>,
        unregistered: bool,
    },
    SwapDomain {
        from_domain: String,
        to_domain: String,
        torrent_ids: Vec<u64>,
        unregistered_only: bool,
        dry_run: bool,
    },
    RotatePasskey {
        passkey_file: PathBuf,
        domain: Option<String>,
        torrent_ids: Vec<u64>,
        unregistered_only: bool,
        dry_run: bool,
    },
    PoliciesList,
    PoliciesSet {
        domain: String,
        max_ratio: Option<f64>,
        max_seeding_secs: Option<u64>,
        max_inactive_secs: Option<u64>,
        mode: Option<bt_core::ShareLimitMode>,
        action: Option<bt_core::ShareLimitAction>,
        download_limit_kib: Option<u64>,
        upload_limit_kib: Option<u64>,
        apply_existing: bool,
    },
    PoliciesRemove {
        domain: String,
    },
}

/// Arguments for the `diskrete-ctl trackers` subcommand family.
#[derive(Clone, Debug, PartialEq)]
pub struct TrackersCliArgs {
    pub action: TrackersCliSubcmd,
}

pub(super) fn parse_trackers_subcmd(
    items: &[String],
    mut idx: usize,
) -> Result<CliCommand, AppError> {
    let sub = items.get(idx).map(String::as_str).ok_or_else(|| {
        AppError::InvalidArgs(
            "trackers requires a subcommand (list, swap-domain, rotate-passkey, policies)"
                .to_owned(),
        )
    })?;
    idx = idx.saturating_add(1);

    let action = match sub {
        "list" => {
            let mut domain: Option<String> = None;
            let mut unregistered = false;
            while let Some(flag) = items.get(idx) {
                match flag.as_str() {
                    "--domain" => {
                        idx = idx.saturating_add(1);
                        domain = Some(require_arg(items, idx, "--domain")?.to_owned());
                        idx = idx.saturating_add(1);
                    }
                    "--unregistered" => {
                        unregistered = true;
                        idx = idx.saturating_add(1);
                    }
                    other => {
                        return Err(AppError::InvalidArgs(format!(
                            "{} for trackers list",
                            crate::daemon::unknown_arg_error("unknown flag", other)
                        )));
                    }
                }
            }
            TrackersCliSubcmd::List {
                domain,
                unregistered,
            }
        }
        "swap-domain" => {
            let mut from_domain: Option<String> = None;
            let mut to_domain: Option<String> = None;
            let mut torrent_ids = Vec::new();
            let mut unregistered_only = false;
            let mut dry_run = false;
            while let Some(flag) = items.get(idx) {
                match flag.as_str() {
                    "--from" => {
                        idx = idx.saturating_add(1);
                        from_domain = Some(require_arg(items, idx, "--from")?.to_owned());
                        idx = idx.saturating_add(1);
                    }
                    "--to" => {
                        idx = idx.saturating_add(1);
                        to_domain = Some(require_arg(items, idx, "--to")?.to_owned());
                        idx = idx.saturating_add(1);
                    }
                    "--id" => {
                        idx = idx.saturating_add(1);
                        let raw = require_arg(items, idx, "--id")?;
                        let id = raw.parse::<u64>().map_err(|_| {
                            AppError::InvalidArgs(format!("invalid torrent id '{raw}' for --id"))
                        })?;
                        torrent_ids.push(id);
                        idx = idx.saturating_add(1);
                    }
                    "--unregistered" => {
                        unregistered_only = true;
                        idx = idx.saturating_add(1);
                    }
                    "--dry-run" => {
                        dry_run = true;
                        idx = idx.saturating_add(1);
                    }
                    other => {
                        return Err(AppError::InvalidArgs(format!(
                            "{} for trackers swap-domain",
                            crate::daemon::unknown_arg_error("unknown flag", other)
                        )));
                    }
                }
            }
            let from_domain = from_domain.ok_or_else(|| {
                AppError::InvalidArgs("trackers swap-domain requires --from <domain>".to_owned())
            })?;
            let to_domain = to_domain.ok_or_else(|| {
                AppError::InvalidArgs("trackers swap-domain requires --to <domain>".to_owned())
            })?;
            TrackersCliSubcmd::SwapDomain {
                from_domain,
                to_domain,
                torrent_ids,
                unregistered_only,
                dry_run,
            }
        }
        "rotate-passkey" => {
            let mut passkey_file: Option<PathBuf> = None;
            let mut domain: Option<String> = None;
            let mut torrent_ids = Vec::new();
            let mut unregistered_only = false;
            let mut dry_run = false;
            while let Some(flag) = items.get(idx) {
                match flag.as_str() {
                    "--passkey-file" => {
                        idx = idx.saturating_add(1);
                        passkey_file =
                            Some(PathBuf::from(require_arg(items, idx, "--passkey-file")?));
                        idx = idx.saturating_add(1);
                    }
                    "--domain" => {
                        idx = idx.saturating_add(1);
                        domain = Some(require_arg(items, idx, "--domain")?.to_owned());
                        idx = idx.saturating_add(1);
                    }
                    "--id" => {
                        idx = idx.saturating_add(1);
                        let raw = require_arg(items, idx, "--id")?;
                        let id = raw.parse::<u64>().map_err(|_| {
                            AppError::InvalidArgs(format!("invalid torrent id '{raw}' for --id"))
                        })?;
                        torrent_ids.push(id);
                        idx = idx.saturating_add(1);
                    }
                    "--unregistered" => {
                        unregistered_only = true;
                        idx = idx.saturating_add(1);
                    }
                    "--dry-run" => {
                        dry_run = true;
                        idx = idx.saturating_add(1);
                    }
                    other => {
                        return Err(AppError::InvalidArgs(format!(
                            "{} for trackers rotate-passkey",
                            crate::daemon::unknown_arg_error("unknown flag", other)
                        )));
                    }
                }
            }
            let passkey_file = passkey_file.ok_or_else(|| {
                AppError::InvalidArgs(
                    "trackers rotate-passkey requires --passkey-file <path>".to_owned(),
                )
            })?;
            TrackersCliSubcmd::RotatePasskey {
                passkey_file,
                domain,
                torrent_ids,
                unregistered_only,
                dry_run,
            }
        }
        "policies" => parse_trackers_policies_subcmd(items, idx)?,
        other => {
            return Err(AppError::InvalidArgs(format!(
                "unknown trackers subcommand '{other}'"
            )));
        }
    };

    Ok(CliCommand::Trackers(Box::new(TrackersCliArgs { action })))
}

fn parse_trackers_policies_subcmd(
    items: &[String],
    mut idx: usize,
) -> Result<TrackersCliSubcmd, AppError> {
    let sub = items.get(idx).map(String::as_str).ok_or_else(|| {
        AppError::InvalidArgs(
            "trackers policies requires a subcommand (list, set, remove)".to_owned(),
        )
    })?;
    idx = idx.saturating_add(1);
    match sub {
        "list" => {
            if let Some(extra) = items.get(idx) {
                return Err(AppError::InvalidArgs(format!(
                    "{} for trackers policies list",
                    crate::daemon::unknown_arg_error("unknown flag", extra)
                )));
            }
            Ok(TrackersCliSubcmd::PoliciesList)
        }
        "set" => {
            let mut domain: Option<String> = None;
            let mut max_ratio: Option<f64> = None;
            let mut max_seeding_secs: Option<u64> = None;
            let mut max_inactive_secs: Option<u64> = None;
            let mut mode: Option<bt_core::ShareLimitMode> = None;
            let mut action: Option<bt_core::ShareLimitAction> = None;
            let mut download_limit_kib: Option<u64> = None;
            let mut upload_limit_kib: Option<u64> = None;
            let mut apply_existing = false;

            while let Some(flag) = items.get(idx) {
                match flag.as_str() {
                    "--domain" => {
                        idx = idx.saturating_add(1);
                        domain = Some(require_arg(items, idx, "--domain")?.to_owned());
                        idx = idx.saturating_add(1);
                    }
                    "--max-ratio" => {
                        idx = idx.saturating_add(1);
                        let raw = require_arg(items, idx, "--max-ratio")?;
                        let r = raw.parse::<f64>().map_err(|_| {
                            AppError::InvalidArgs(format!("invalid ratio '{raw}' for --max-ratio"))
                        })?;
                        if !r.is_finite() || r < 0.0 {
                            return Err(AppError::InvalidArgs(
                                "--max-ratio must be finite and non-negative".to_owned(),
                            ));
                        }
                        max_ratio = Some(r);
                        idx = idx.saturating_add(1);
                    }
                    "--max-seeding-secs" => {
                        idx = idx.saturating_add(1);
                        let raw = require_arg(items, idx, "--max-seeding-secs")?;
                        max_seeding_secs = Some(raw.parse::<u64>().map_err(|_| {
                            AppError::InvalidArgs(format!(
                                "invalid seconds '{raw}' for --max-seeding-secs"
                            ))
                        })?);
                        idx = idx.saturating_add(1);
                    }
                    "--max-inactive-secs" => {
                        idx = idx.saturating_add(1);
                        let raw = require_arg(items, idx, "--max-inactive-secs")?;
                        max_inactive_secs = Some(raw.parse::<u64>().map_err(|_| {
                            AppError::InvalidArgs(format!(
                                "invalid seconds '{raw}' for --max-inactive-secs"
                            ))
                        })?);
                        idx = idx.saturating_add(1);
                    }
                    "--mode" => {
                        idx = idx.saturating_add(1);
                        let raw = require_arg(items, idx, "--mode")?;
                        mode = Some(match raw.trim().to_ascii_lowercase().as_str() {
                            "match_any" | "any" => bt_core::ShareLimitMode::MatchAny,
                            "match_all" | "all" => bt_core::ShareLimitMode::MatchAll,
                            other => {
                                return Err(AppError::InvalidArgs(format!(
                                    "invalid --mode '{other}': expected match_any or match_all"
                                )));
                            }
                        });
                        idx = idx.saturating_add(1);
                    }
                    "--action" => {
                        idx = idx.saturating_add(1);
                        let raw = require_arg(items, idx, "--action")?;
                        action = Some(match raw.trim().to_ascii_lowercase().as_str() {
                            "pause" => bt_core::ShareLimitAction::Pause,
                            "remove" => bt_core::ShareLimitAction::Remove,
                            other => {
                                return Err(AppError::InvalidArgs(format!(
                                    "invalid --action '{other}': expected pause or remove"
                                )));
                            }
                        });
                        idx = idx.saturating_add(1);
                    }
                    "--dl-limit-kib" => {
                        idx = idx.saturating_add(1);
                        let raw = require_arg(items, idx, "--dl-limit-kib")?;
                        download_limit_kib = Some(raw.parse::<u64>().map_err(|_| {
                            AppError::InvalidArgs(format!(
                                "invalid KiB/s '{raw}' for --dl-limit-kib"
                            ))
                        })?);
                        idx = idx.saturating_add(1);
                    }
                    "--ul-limit-kib" => {
                        idx = idx.saturating_add(1);
                        let raw = require_arg(items, idx, "--ul-limit-kib")?;
                        upload_limit_kib = Some(raw.parse::<u64>().map_err(|_| {
                            AppError::InvalidArgs(format!(
                                "invalid KiB/s '{raw}' for --ul-limit-kib"
                            ))
                        })?);
                        idx = idx.saturating_add(1);
                    }
                    "--apply-existing" => {
                        apply_existing = true;
                        idx = idx.saturating_add(1);
                    }
                    other => {
                        return Err(AppError::InvalidArgs(format!(
                            "{} for trackers policies set",
                            crate::daemon::unknown_arg_error("unknown flag", other)
                        )));
                    }
                }
            }
            let domain = domain.ok_or_else(|| {
                AppError::InvalidArgs("trackers policies set requires --domain <domain>".to_owned())
            })?;
            Ok(TrackersCliSubcmd::PoliciesSet {
                domain,
                max_ratio,
                max_seeding_secs,
                max_inactive_secs,
                mode,
                action,
                download_limit_kib,
                upload_limit_kib,
                apply_existing,
            })
        }
        "remove" => {
            let mut domain: Option<String> = None;
            while let Some(flag) = items.get(idx) {
                match flag.as_str() {
                    "--domain" => {
                        idx = idx.saturating_add(1);
                        domain = Some(require_arg(items, idx, "--domain")?.to_owned());
                        idx = idx.saturating_add(1);
                    }
                    other => {
                        return Err(AppError::InvalidArgs(format!(
                            "{} for trackers policies remove",
                            crate::daemon::unknown_arg_error("unknown flag", other)
                        )));
                    }
                }
            }
            let domain = domain.ok_or_else(|| {
                AppError::InvalidArgs(
                    "trackers policies remove requires --domain <domain>".to_owned(),
                )
            })?;
            Ok(TrackersCliSubcmd::PoliciesRemove { domain })
        }
        other => Err(AppError::InvalidArgs(format!(
            "unknown trackers policies subcommand '{other}'"
        ))),
    }
}

pub(super) async fn execute_trackers_cli(
    client: &ControlClient,
    args: &TrackersCliArgs,
) -> Result<CliOutput, AppError> {
    match &args.action {
        TrackersCliSubcmd::List {
            domain,
            unregistered,
        } => {
            if domain.is_none() && !*unregistered {
                let summary = client.tracker_summary().await?;
                let mut lines = Vec::new();
                for d in &summary.domains {
                    lines.push(format!(
                        "{}\ttorrents={}\tworking={}\tunregistered={}\terrors={}",
                        d.domain,
                        d.torrent_count,
                        d.working_count,
                        d.unregistered_count,
                        d.error_count
                    ));
                }
                let human_text = if lines.is_empty() {
                    "no trackers configured".to_owned()
                } else {
                    lines.join("\n")
                };
                return Ok(CliOutput {
                    json: serde_json::to_value(&summary).unwrap_or(serde_json::Value::Null),
                    human_text,
                });
            }

            let filter = if *unregistered {
                Some("unregistered")
            } else {
                None
            };
            const PAGE_SIZE: usize = 500;
            let mut offset = 0_usize;
            let mut all_items = Vec::new();
            loop {
                let mut params = format_list_query_string(
                    filter,
                    None,
                    None,
                    false,
                    Some(offset),
                    Some(PAGE_SIZE),
                );
                if let Some(dom) = domain {
                    if !params.is_empty() {
                        params.push('&');
                    }
                    params.push_str("tracker_domain=");
                    params.push_str(&percent_encode_query_component(dom));
                }
                let page = client.list_torrents(&params).await?;
                let fetched = page.items.len();
                all_items.extend(page.items);
                offset = offset.saturating_add(fetched);
                if fetched < PAGE_SIZE || offset >= page.total_matching {
                    break;
                }
            }
            let mut entries = Vec::with_capacity(all_items.len());
            let mut lines = Vec::new();
            for item in &all_items {
                let trackers = client.torrent_trackers(item.id).await?;
                for t in &trackers.trackers {
                    if let Some(dom) = domain
                        && !bt_core::domain_matches(dom, &t.domain)
                    {
                        continue;
                    }
                    lines.push(format!(
                        "#{} {}\t{}\t{}\t{}\t{}",
                        item.id, item.name, t.domain, t.status, t.error_class, t.url
                    ));
                }
                entries.push(trackers);
            }
            let human_text = if lines.is_empty() {
                "no matching trackers".to_owned()
            } else {
                lines.join("\n")
            };
            Ok(CliOutput {
                json: serde_json::json!({ "torrents": entries }),
                human_text,
            })
        }
        TrackersCliSubcmd::SwapDomain {
            from_domain,
            to_domain,
            torrent_ids,
            unregistered_only,
            dry_run,
        } => {
            let req = bt_core::TrackerBatchEditRequest {
                torrent_ids: torrent_ids.clone(),
                domain_filter: Some(from_domain.clone()),
                unregistered_only: *unregistered_only,
                dry_run: *dry_run,
                operation: bt_core::TrackerBatchOperation::SwapDomain {
                    from_domain: from_domain.clone(),
                    to_domain: to_domain.clone(),
                },
            };
            let report = client.batch_edit_trackers(&req).await?;
            let human = format!(
                "dry_run={} matched={} updated={} unchanged={} skipped={}",
                report.dry_run,
                report.matched_torrents,
                report.updated_torrents,
                report.unchanged_torrents,
                report.skipped_errors
            );
            Ok(CliOutput {
                json: serde_json::to_value(&report).unwrap_or(serde_json::Value::Null),
                human_text: human,
            })
        }
        TrackersCliSubcmd::RotatePasskey {
            passkey_file,
            domain,
            torrent_ids,
            unregistered_only,
            dry_run,
        } => {
            let mut passkey = read_secret_file(passkey_file, "--passkey-file")?;
            let req = ZeroizingBatchEditRequest(bt_core::TrackerBatchEditRequest {
                torrent_ids: torrent_ids.clone(),
                domain_filter: domain.clone(),
                unregistered_only: *unregistered_only,
                dry_run: *dry_run,
                operation: bt_core::TrackerBatchOperation::RotatePasskey {
                    domain: domain.clone(),
                    new_passkey: std::mem::take(&mut *passkey),
                },
            });
            let report = client.batch_edit_trackers(&req.0).await?;
            drop(req);
            let human = format!(
                "dry_run={} matched={} updated={} unchanged={} skipped={}",
                report.dry_run,
                report.matched_torrents,
                report.updated_torrents,
                report.unchanged_torrents,
                report.skipped_errors
            );
            Ok(CliOutput {
                json: serde_json::to_value(&report).unwrap_or(serde_json::Value::Null),
                human_text: human,
            })
        }
        TrackersCliSubcmd::PoliciesList => {
            let resp = client.list_tracker_policies().await?;
            let lines: Vec<String> = resp
                .policies
                .iter()
                .map(|p| {
                    format!(
                        "{}\tratio={:?}\tdl_bps={:?}\tul_bps={:?}",
                        p.domain,
                        p.share_limit.and_then(|s| s.max_ratio),
                        p.download_limit_bps,
                        p.upload_limit_bps
                    )
                })
                .collect();
            let human = if lines.is_empty() {
                "no tracker domain policies configured".to_owned()
            } else {
                lines.join("\n")
            };
            Ok(CliOutput {
                json: serde_json::to_value(&resp).unwrap_or(serde_json::Value::Null),
                human_text: human,
            })
        }
        TrackersCliSubcmd::PoliciesSet {
            domain,
            max_ratio,
            max_seeding_secs,
            max_inactive_secs,
            mode,
            action,
            download_limit_kib,
            upload_limit_kib,
            apply_existing,
        } => {
            let norm_domain = bt_core::normalize_domain_filter(domain);
            let share_limit = if max_ratio.is_some()
                || max_seeding_secs.is_some()
                || max_inactive_secs.is_some()
                || mode.is_some()
                || action.is_some()
            {
                Some(bt_core::ShareLimitPolicy {
                    max_ratio: *max_ratio,
                    max_seeding_time_ms: max_seeding_secs.map(|s| s.saturating_mul(1_000)),
                    max_inactive_seeding_time_ms: max_inactive_secs
                        .map(|s| s.saturating_mul(1_000)),
                    mode: mode.unwrap_or_default(),
                    action: action.unwrap_or_default(),
                })
            } else {
                None
            };
            let new_pol = bt_core::normalize_tracker_domain_policy(bt_core::TrackerDomainPolicy {
                domain: norm_domain,
                share_limit,
                download_limit_bps: download_limit_kib.map(|k| k.saturating_mul(1024)),
                upload_limit_bps: upload_limit_kib.map(|k| k.saturating_mul(1024)),
            })
            .map_err(|e| AppError::InvalidArgs(e.to_string()))?;

            let mut policies = client.list_tracker_policies().await?.policies;
            policies.retain(|p| p.domain != new_pol.domain);
            policies.push(new_pol);
            let resp = client
                .set_tracker_policies(&TrackerPoliciesPutRequest {
                    policies,
                    apply_existing: *apply_existing,
                })
                .await?;
            let human = format!(
                "policies={} applied_torrents={}",
                resp.policies.len(),
                resp.applied_torrents
            );
            Ok(CliOutput {
                json: serde_json::to_value(&resp).unwrap_or(serde_json::Value::Null),
                human_text: human,
            })
        }
        TrackersCliSubcmd::PoliciesRemove { domain } => {
            let norm = bt_core::normalize_domain_filter(domain);
            let mut policies = client.list_tracker_policies().await?.policies;
            policies.retain(|p| p.domain != norm);
            let resp = client
                .set_tracker_policies(&TrackerPoliciesPutRequest {
                    policies,
                    apply_existing: false,
                })
                .await?;
            Ok(CliOutput {
                json: serde_json::to_value(&resp).unwrap_or(serde_json::Value::Null),
                human_text: format!("policies={}", resp.policies.len()),
            })
        }
    }
}

struct ZeroizingBatchEditRequest(bt_core::TrackerBatchEditRequest);

impl ZeroizingBatchEditRequest {
    fn wipe_in_place(&mut self) {
        if let bt_core::TrackerBatchOperation::RotatePasskey {
            ref mut new_passkey,
            ..
        } = self.0.operation
        {
            use zeroize::Zeroize as _;
            new_passkey.zeroize();
        }
    }
}

impl Drop for ZeroizingBatchEditRequest {
    fn drop(&mut self) {
        self.wipe_in_place();
    }
}

#[cfg(test)]
mod tests {
    use super::ZeroizingBatchEditRequest;

    #[test]
    fn rotate_passkey_request_zeroizes_new_passkey_when_wiped_before_early_return() {
        let mut req = ZeroizingBatchEditRequest(bt_core::TrackerBatchEditRequest {
            torrent_ids: Vec::new(),
            domain_filter: None,
            unregistered_only: false,
            dry_run: true,
            operation: bt_core::TrackerBatchOperation::RotatePasskey {
                domain: Some("priv.example".to_owned()),
                new_passkey: "super_secret_passkey_value_123456".to_owned(),
            },
        });
        req.wipe_in_place();
        let bt_core::TrackerBatchOperation::RotatePasskey { new_passkey, .. } = &req.0.operation
        else {
            panic!("expected RotatePasskey");
        };
        assert!(new_passkey.is_empty());
    }
}
