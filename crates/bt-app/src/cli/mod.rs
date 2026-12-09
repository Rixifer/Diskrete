//! `diskrete-ctl` command parser and control-plane dispatcher (`bt-app`).

use std::path::PathBuf;

use bt_api::{ControlClient, RbacScope};
use serde::Serialize;

use crate::daemon::AppError;

mod auth;
mod cluster;
mod config_init;
mod daemon_cmd;
mod lifecycle;
mod publish;
mod torrents;
mod trackers;

pub use auth::build_client;
pub use cluster::{ClusterCliArgs, ClusterCliSubcmd};
pub use config_init::{InitCliArgs, execute_init_cli};
pub use daemon_cmd::{CheckReleaseArgs, execute_check_release_cli};
pub use lifecycle::{LifecycleCliArgs, LifecycleCliSubcmd};
pub use publish::{PublishCliArgs, PublishCliReport, execute_publish_cli};
pub use torrents::ImportCliArgs;
pub(crate) use torrents::{apply_migration_plan, collect_existing_info_hashes};
pub use trackers::{TrackersCliArgs, TrackersCliSubcmd};

/// Global CLI target options selecting zero-TCP Local IPC (default) or SPKI-pinned LAN HTTPS.
#[derive(Clone, Default)]
pub struct CliTargetOpts {
    pub data_dir: Option<PathBuf>,
    pub ipc_endpoint: Option<String>,
    pub lan_url: Option<String>,
    pub spki_pin_hex: Option<String>,
    pub bearer_token: Option<String>,
    pub json_output: bool,
}

impl core::fmt::Debug for CliTargetOpts {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CliTargetOpts")
            .field("data_dir", &self.data_dir)
            .field("ipc_endpoint", &self.ipc_endpoint)
            .field("lan_url", &self.lan_url)
            .field("spki_pin_hex", &self.spki_pin_hex)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("json_output", &self.json_output)
            .finish()
    }
}

/// Supported `diskrete-ctl` subcommands.
#[derive(Clone, Debug, PartialEq)]
pub enum CliCommand {
    Status,
    List {
        filter: Option<String>,
        search: Option<String>,
        sort: Option<String>,
        descending: bool,
        offset: Option<usize>,
        limit: Option<usize>,
    },
    Add {
        source: String,
        is_torrent_file: bool,
        save_path: String,
        sequential: bool,
        paused: bool,
    },
    Pause {
        id: u64,
    },
    Resume {
        id: u64,
    },
    Recheck {
        id: u64,
    },
    Remove {
        id: u64,
        delete_files: bool,
    },
    PairQr {
        scope: RbacScope,
    },
    StreamUrl {
        id: u64,
        file_index: Option<usize>,
    },
    Diagnostics,
    Import(Box<ImportCliArgs>),
    CheckRelease(Box<CheckReleaseArgs>),
    Init(Box<InitCliArgs>),
    Publish(Box<PublishCliArgs>),
    Trackers(Box<TrackersCliArgs>),
    Lifecycle(Box<LifecycleCliArgs>),
    Cluster(Box<ClusterCliArgs>),
    Shutdown,
}

/// Parsed command-line invocation produced by [`parse_cli_args`].
#[derive(Clone, Debug)]
pub struct ParsedCliArgs {
    pub target: CliTargetOpts,
    pub command: CliCommand,
}

/// Formatted CLI output returned from [`execute_cli`].
#[derive(Clone, Debug, Serialize)]
pub struct CliOutput {
    pub json: serde_json::Value,
    pub human_text: String,
}

/// Parses raw CLI arguments (excluding `argv[0]`) into [`ParsedCliArgs`], reading `--token-stdin`
/// via OS standard input only when explicitly requested on CLI invocation.
pub fn parse_cli_args<I, S>(args: I) -> Result<ParsedCliArgs, AppError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    parse_cli_args_with_stdin_reader(args, || {
        use std::io::Read as _;
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| AppError::InvalidArgs(format!("failed reading token from stdin: {e}")))?;
        Ok(buf)
    })
}

/// Testable helper for [`parse_cli_args`] with injectable stdin secret reader.
pub fn parse_cli_args_with_stdin_reader<I, S, F>(
    args: I,
    read_stdin: F,
) -> Result<ParsedCliArgs, AppError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
    F: FnOnce() -> Result<String, AppError>,
{
    let items: Vec<String> = args.into_iter().map(Into::into).collect();
    let mut target = CliTargetOpts::default();
    let mut idx = 0_usize;
    let mut read_stdin_opt = Some(read_stdin);

    // Secrets must never be passed on argv, in either `--flag value` or `--flag=value` form and
    // wherever they appear; the rejection never repeats the offending value.
    if let Some(msg) = items
        .iter()
        .find_map(|arg| crate::daemon::argv_secret_flag_rejection(arg))
    {
        return Err(AppError::InvalidArgs(msg.to_owned()));
    }

    while idx < items.len() {
        let Some(cur) = items.get(idx) else {
            break;
        };
        match cur.as_str() {
            "--data-dir" => {
                idx = idx.saturating_add(1);
                target.data_dir = Some(PathBuf::from(require_arg(&items, idx, "--data-dir")?));
                idx = idx.saturating_add(1);
            }
            "--ipc" => {
                idx = idx.saturating_add(1);
                target.ipc_endpoint = Some(require_arg(&items, idx, "--ipc")?.to_owned());
                idx = idx.saturating_add(1);
            }
            "--lan" => {
                idx = idx.saturating_add(1);
                target.lan_url = Some(require_arg(&items, idx, "--lan")?.to_owned());
                idx = idx.saturating_add(1);
            }
            "--pin" => {
                idx = idx.saturating_add(1);
                target.spki_pin_hex = Some(require_arg(&items, idx, "--pin")?.to_owned());
                idx = idx.saturating_add(1);
            }
            "--token-file" => {
                idx = idx.saturating_add(1);
                let path = PathBuf::from(require_arg(&items, idx, "--token-file")?);
                target.bearer_token = Some(auth::read_secret_file(&path, "--token-file")?);
                idx = idx.saturating_add(1);
            }
            "--token-stdin" => {
                let reader = read_stdin_opt.take().ok_or_else(|| {
                    AppError::InvalidArgs("--token-stdin may only be passed once".to_owned())
                })?;
                let raw = reader()?;
                let trimmed = raw.trim_end_matches(['\r', '\n']).to_owned();
                if trimmed.is_empty() {
                    return Err(AppError::InvalidArgs(
                        "token read from stdin was empty".to_owned(),
                    ));
                }
                target.bearer_token = Some(trimmed);
                idx = idx.saturating_add(1);
            }
            "--json" => {
                target.json_output = true;
                idx = idx.saturating_add(1);
            }
            _ => break,
        }
    }

    if target.bearer_token.is_none()
        && let Some(cred_dir) = std::env::var_os("CREDENTIALS_DIRECTORY")
    {
        let cred_path = PathBuf::from(cred_dir).join("diskrete_bearer_token");
        if cred_path.exists() {
            target.bearer_token = Some(auth::read_secret_file(
                &cred_path,
                "CREDENTIALS_DIRECTORY/diskrete_bearer_token",
            )?);
        }
    }

    let sub = items
        .get(idx)
        .ok_or_else(|| AppError::InvalidArgs("missing diskrete-ctl subcommand".to_owned()))?;
    idx = idx.saturating_add(1);

    let command = match sub.as_str() {
        "status" => CliCommand::Status,
        "list" => torrents::parse_list_subcmd(&items, idx)?,
        "add" => torrents::parse_add_subcmd(&items, idx)?,
        "pause" => CliCommand::Pause {
            id: parse_id_arg(&items, idx, "pause")?,
        },
        "resume" => CliCommand::Resume {
            id: parse_id_arg(&items, idx, "resume")?,
        },
        "recheck" => CliCommand::Recheck {
            id: parse_id_arg(&items, idx, "recheck")?,
        },
        "remove" => {
            let id = parse_id_arg(&items, idx, "remove")?;
            let delete_files = items
                .get(idx.saturating_add(1)..)
                .unwrap_or(&[])
                .iter()
                .any(|f| f == "--delete-files");
            CliCommand::Remove { id, delete_files }
        }
        "pair-qr" => auth::parse_pair_qr_subcmd(&items, idx)?,
        "stream-url" => torrents::parse_stream_url_subcmd(&items, idx)?,
        "diagnostics" => CliCommand::Diagnostics,
        "import" => torrents::parse_import_subcmd(&items, idx)?,
        "check-release" => daemon_cmd::parse_check_release_subcmd(&items, idx)?,
        "init" => config_init::parse_init_subcmd(&items, idx, &target)?,
        "publish" => publish::parse_publish_subcmd(&items, idx)?,
        "trackers" => trackers::parse_trackers_subcmd(&items, idx)?,
        "lifecycle" => lifecycle::parse_lifecycle_subcmd(&items, idx)?,
        "cluster" => cluster::parse_cluster_subcmd(&items, idx)?,
        "shutdown" => CliCommand::Shutdown,
        other => {
            return Err(AppError::InvalidArgs(crate::daemon::unknown_arg_error(
                "unknown diskrete-ctl subcommand",
                other,
            )));
        }
    };

    Ok(ParsedCliArgs { target, command })
}

pub(super) fn require_arg<'a>(
    items: &'a [String],
    idx: usize,
    flag: &str,
) -> Result<&'a str, AppError> {
    items
        .get(idx)
        .map(String::as_str)
        .ok_or_else(|| AppError::InvalidArgs(format!("missing value for {flag}")))
}

pub(super) fn parse_id_arg(items: &[String], idx: usize, cmd: &str) -> Result<u64, AppError> {
    let raw = require_arg(items, idx, cmd)?;
    raw.parse::<u64>().map_err(|_| {
        AppError::InvalidArgs(format!(
            "invalid torrent id '{}' for {cmd}",
            crate::daemon::argv_for_echo(raw)
        ))
    })
}

/// Executes [`ParsedCliArgs`] against `client`, returning both structured JSON and human text.
pub async fn execute_cli(client: &ControlClient, cmd: &CliCommand) -> Result<CliOutput, AppError> {
    match cmd {
        CliCommand::Status => daemon_cmd::execute_status(client).await,
        CliCommand::List {
            filter,
            search,
            sort,
            descending,
            offset,
            limit,
        } => {
            torrents::execute_list(
                client,
                filter.as_deref(),
                search.as_deref(),
                sort.as_deref(),
                *descending,
                *offset,
                *limit,
            )
            .await
        }
        CliCommand::Add {
            source,
            is_torrent_file,
            save_path,
            sequential,
            paused,
        } => {
            torrents::execute_add(
                client,
                source,
                *is_torrent_file,
                save_path,
                *sequential,
                *paused,
            )
            .await
        }
        CliCommand::Pause { id } => torrents::execute_pause(client, *id).await,
        CliCommand::Resume { id } => torrents::execute_resume(client, *id).await,
        CliCommand::Recheck { id } => torrents::execute_recheck(client, *id).await,
        CliCommand::Remove { id, delete_files } => {
            torrents::execute_remove(client, *id, *delete_files).await
        }
        CliCommand::PairQr { scope } => auth::execute_pair_qr(client, *scope).await,
        CliCommand::StreamUrl { id, file_index } => {
            torrents::execute_stream_url(client, *id, *file_index).await
        }
        CliCommand::Diagnostics => daemon_cmd::execute_diagnostics(client).await,
        CliCommand::Import(args) => torrents::execute_import_cli(client, args).await,
        CliCommand::CheckRelease(_) => execute_check_release_cli(cmd).await,
        CliCommand::Init(args) => execute_init_cli(args).await,
        CliCommand::Publish(args) => execute_publish_cli(args, Some(client)).await,
        CliCommand::Trackers(args) => trackers::execute_trackers_cli(client, args).await,
        CliCommand::Lifecycle(args) => lifecycle::execute_lifecycle_cli(client, args).await,
        CliCommand::Cluster(args) => cluster::execute_cluster_cli(client, args).await,
        CliCommand::Shutdown => daemon_cmd::execute_shutdown(client).await,
    }
}

/// Percent-encodes an HTTP query component per RFC 3986 (`A-Za-z0-9-._~` unreserved).
#[must_use]
pub fn percent_encode_query_component(raw: &str) -> String {
    use core::fmt::Write as _;
    let mut out = String::with_capacity(raw.len());
    for byte in raw.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(*byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Formats and percent-encodes `GET /api/v1/torrents` query parameters safely against injection.
#[must_use]
pub fn format_list_query_string(
    filter: Option<&str>,
    search: Option<&str>,
    sort: Option<&str>,
    descending: bool,
    offset: Option<usize>,
    limit: Option<usize>,
) -> String {
    let mut params = Vec::new();
    if let Some(f) = filter {
        params.push(format!("filter={}", percent_encode_query_component(f)));
    }
    if let Some(s) = search {
        params.push(format!("search={}", percent_encode_query_component(s)));
    }
    if let Some(so) = sort {
        params.push(format!("sort={}", percent_encode_query_component(so)));
    }
    if descending {
        params.push("desc=1".to_owned());
    }
    if let Some(o) = offset {
        params.push(format!("offset={o}"));
    }
    if let Some(l) = limit {
        params.push(format!("limit={l}"));
    }
    params.join("&")
}
