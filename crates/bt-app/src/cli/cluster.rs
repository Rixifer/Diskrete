use bt_api::{ClusterRelocateRequest, ControlClient};

use super::{CliCommand, CliOutput, parse_id_arg, require_arg};
use crate::daemon::AppError;

/// Supported sub-actions for `diskrete-ctl cluster`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClusterCliSubcmd {
    Inspect {
        id: u64,
    },
    Relocate {
        id: u64,
        dest: String,
        force_cross_volume_copy: bool,
    },
}

/// Arguments for the `diskrete-ctl cluster` subcommand family.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClusterCliArgs {
    pub action: ClusterCliSubcmd,
}

pub(super) fn parse_cluster_subcmd(
    items: &[String],
    mut idx: usize,
) -> Result<CliCommand, AppError> {
    let sub = items.get(idx).map(String::as_str).ok_or_else(|| {
        AppError::InvalidArgs("cluster requires a subcommand (inspect, relocate)".to_owned())
    })?;
    idx = idx.saturating_add(1);

    let action = match sub {
        "inspect" => {
            let id = parse_id_arg(items, idx, "cluster inspect")?;
            idx = idx.saturating_add(1);
            if let Some(extra) = items.get(idx) {
                return Err(AppError::InvalidArgs(format!(
                    "{} for cluster inspect",
                    crate::daemon::unknown_arg_error("unknown flag", extra)
                )));
            }
            ClusterCliSubcmd::Inspect { id }
        }
        "relocate" => parse_cluster_relocate(items, idx)?,
        other => {
            return Err(AppError::InvalidArgs(format!(
                "unknown cluster subcommand '{other}' (expected inspect or relocate)"
            )));
        }
    };

    Ok(CliCommand::Cluster(Box::new(ClusterCliArgs { action })))
}

fn parse_cluster_relocate(items: &[String], mut idx: usize) -> Result<ClusterCliSubcmd, AppError> {
    let id = parse_id_arg(items, idx, "cluster relocate")?;
    idx = idx.saturating_add(1);

    let mut dest: Option<String> = None;
    let mut force_cross_volume_copy = false;

    while let Some(flag) = items.get(idx) {
        match flag.as_str() {
            "--dest" => {
                idx = idx.saturating_add(1);
                let raw = require_arg(items, idx, "--dest")?.trim();
                if raw.is_empty() {
                    return Err(AppError::InvalidArgs(
                        "--dest requires a non-empty destination directory".to_owned(),
                    ));
                }
                dest = Some(raw.to_owned());
                idx = idx.saturating_add(1);
            }
            "--force-cross-volume-copy" => {
                force_cross_volume_copy = true;
                idx = idx.saturating_add(1);
            }
            other => {
                return Err(AppError::InvalidArgs(format!(
                    "{} for cluster relocate",
                    crate::daemon::unknown_arg_error("unknown flag", other)
                )));
            }
        }
    }

    let dest = dest.ok_or_else(|| {
        AppError::InvalidArgs("cluster relocate requires --dest <dir>".to_owned())
    })?;

    Ok(ClusterCliSubcmd::Relocate {
        id,
        dest,
        force_cross_volume_copy,
    })
}

pub(super) async fn execute_cluster_cli(
    client: &ControlClient,
    args: &ClusterCliArgs,
) -> Result<CliOutput, AppError> {
    match &args.action {
        ClusterCliSubcmd::Inspect { id } => {
            let view = client.torrent_cluster(*id).await?;
            let mut lines = vec![format!(
                "torrent_id={} siblings={} shared_files={} total_shared_bytes={} same_path_overlap={} device_id={:?}",
                view.torrent_id,
                view.linked_siblings.len(),
                view.shared_files.len(),
                view.total_shared_bytes,
                view.has_same_path_overlap,
                view.device_id
            )];
            for sib in &view.linked_siblings {
                lines.push(format!(
                    "sibling\t{}\t{}\t{}\tshared_files={}\tshared_bytes={}\tsame_path={}",
                    sib.torrent_id,
                    sib.name,
                    sib.save_path,
                    sib.shared_file_count,
                    sib.shared_bytes,
                    sib.same_path_overlap
                ));
            }
            Ok(CliOutput {
                json: serde_json::to_value(&view).unwrap_or(serde_json::Value::Null),
                human_text: lines.join("\n"),
            })
        }
        ClusterCliSubcmd::Relocate {
            id,
            dest,
            force_cross_volume_copy,
        } => {
            let resp = client
                .relocate_torrent_cluster(
                    *id,
                    &ClusterRelocateRequest {
                        dest: dest.clone(),
                        force_cross_volume_copy: *force_cross_volume_copy,
                    },
                )
                .await?;
            let mut lines = vec![format!(
                "torrent_id={} destination={} moved_members={} same_volume_linked={} same_volume_renamed={} cross_volume_copied={} cross_volume_linked={} unchanged={} bytes_copied={} rid={}",
                resp.outcome.torrent_id,
                resp.outcome.destination,
                resp.outcome.moved_members.len(),
                resp.outcome.same_volume_linked,
                resp.outcome.same_volume_renamed,
                resp.outcome.cross_volume_copied,
                resp.outcome.cross_volume_linked,
                resp.outcome.unchanged,
                resp.outcome.bytes_copied,
                resp.rid
            )];
            for member in &resp.outcome.moved_members {
                lines.push(format!(
                    "member\t{}\t{}\t{}\t->\t{}\twas_paused={}",
                    member.torrent_id,
                    member.name,
                    member.old_save_path,
                    member.new_save_path,
                    member.was_paused
                ));
            }
            Ok(CliOutput {
                json: serde_json::to_value(&resp).unwrap_or(serde_json::Value::Null),
                human_text: lines.join("\n"),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::parse_cli_args;

    #[test]
    fn parses_cluster_inspect_and_relocate_flags() {
        let insp = parse_cli_args(["cluster", "inspect", "42"])
            .unwrap_or_else(|e| panic!("inspect parse failed: {e}"));
        assert_eq!(
            insp.command,
            CliCommand::Cluster(Box::new(ClusterCliArgs {
                action: ClusterCliSubcmd::Inspect { id: 42 },
            }))
        );

        let rel = parse_cli_args(["cluster", "relocate", "7", "--dest", "/srv/media/movies"])
            .unwrap_or_else(|e| panic!("relocate parse failed: {e}"));
        assert_eq!(
            rel.command,
            CliCommand::Cluster(Box::new(ClusterCliArgs {
                action: ClusterCliSubcmd::Relocate {
                    id: 7,
                    dest: "/srv/media/movies".to_owned(),
                    force_cross_volume_copy: false,
                },
            }))
        );

        let rel_force = parse_cli_args([
            "cluster",
            "relocate",
            "9",
            "--force-cross-volume-copy",
            "--dest",
            "/srv/other",
        ])
        .unwrap_or_else(|e| panic!("relocate force parse failed: {e}"));
        assert_eq!(
            rel_force.command,
            CliCommand::Cluster(Box::new(ClusterCliArgs {
                action: ClusterCliSubcmd::Relocate {
                    id: 9,
                    dest: "/srv/other".to_owned(),
                    force_cross_volume_copy: true,
                },
            }))
        );
    }

    #[test]
    fn rejects_invalid_cluster_cli_invocations() {
        for bad in [
            vec!["cluster"],
            vec!["cluster", "unknown"],
            vec!["cluster", "inspect"],
            vec!["cluster", "inspect", "abc"],
            vec!["cluster", "inspect", "1", "--extra"],
            vec!["cluster", "relocate"],
            vec!["cluster", "relocate", "1"],
            vec!["cluster", "relocate", "1", "--dest"],
            vec!["cluster", "relocate", "1", "--dest", "   "],
            vec!["cluster", "relocate", "1", "--dest", "/tmp", "--bogus"],
        ] {
            assert!(
                parse_cli_args(bad.clone()).is_err(),
                "expected CLI parse failure for {bad:?}"
            );
        }
    }
}
