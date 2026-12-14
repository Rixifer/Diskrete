use std::net::IpAddr;
use std::path::PathBuf;

use bt_api::OverlayAuthority;
use bt_state::{SqliteStateStore, StateStore as _, StateStoreConfig};
use zeroize::Zeroizing;

use super::auth::read_secret_file;
use super::{CliCommand, CliOutput, CliTargetOpts, require_arg};
use crate::config::{
    DaemonSection, DeclarativeConfig, LanHttpsSection, NetworkSection, QbtCompatSection,
};
use crate::daemon::{
    AppError, VaultKeySources, resolve_or_init_vault_key_with, verify_or_init_vault_canary,
};

/// Arguments for guided headless `diskrete-ctl init` (encrypted vault setup + secret-free `diskrete.toml`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitCliArgs {
    pub data_dir: PathBuf,
    pub config_out: PathBuf,
    pub save_roots: Vec<PathBuf>,
    pub compartment: Option<String>,
    pub vpn_interface: Option<String>,
    pub socks5_endpoint: Option<String>,
    pub i2p_sam_endpoint: Option<String>,
    pub dns_policy: Option<String>,
    pub dns_endpoints: Vec<String>,
    pub lan_bind_ip: Option<IpAddr>,
    pub lan_port: Option<u16>,
    pub mdns_hostname: Option<String>,
    pub tls_cert_file: Option<PathBuf>,
    pub tls_key_file: Option<PathBuf>,
    pub remote_authorities: Vec<String>,
    pub enable_qbt_compat: bool,
    pub qbt_username: Option<String>,
    pub remote_password_file: Option<PathBuf>,
    pub qbt_password_file: Option<PathBuf>,
    pub vault_passphrase_file: Option<PathBuf>,
    pub webhook_secrets: Vec<(String, PathBuf)>,
    pub force: bool,
}

pub(super) fn parse_init_subcmd(
    items: &[String],
    mut idx: usize,
    target: &CliTargetOpts,
) -> Result<CliCommand, AppError> {
    let mut data_dir = target
        .data_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from(".diskrete"));
    let mut config_out: Option<PathBuf> = None;
    let mut save_roots = Vec::new();
    let mut compartment = None;
    let mut vpn_interface = None;
    let mut socks5_endpoint = None;
    let mut i2p_sam_endpoint = None;
    let mut dns_policy = None;
    let mut dns_endpoints = Vec::new();
    let mut lan_bind_ip = None;
    let mut lan_port = None;
    let mut mdns_hostname = None;
    let mut tls_cert_file = None;
    let mut tls_key_file = None;
    let mut remote_authorities = Vec::new();
    let mut enable_qbt_compat = false;
    let mut qbt_username = None;
    let mut remote_password_file = None;
    let mut qbt_password_file = None;
    let mut vault_passphrase_file = None;
    let mut webhook_secrets = Vec::new();
    let mut force = false;

    while idx < items.len() {
        let Some(cur) = items.get(idx) else {
            break;
        };
        match cur.as_str() {
            "--data-dir" => {
                idx = idx.saturating_add(1);
                data_dir = PathBuf::from(require_arg(items, idx, "--data-dir")?);
                idx = idx.saturating_add(1);
            }
            "--config-out" => {
                idx = idx.saturating_add(1);
                config_out = Some(PathBuf::from(require_arg(items, idx, "--config-out")?));
                idx = idx.saturating_add(1);
            }
            "--save-root" | "--approved-save-root" => {
                idx = idx.saturating_add(1);
                save_roots.push(PathBuf::from(require_arg(items, idx, cur)?));
                idx = idx.saturating_add(1);
            }
            "--compartment" | "--compartment-mode" => {
                idx = idx.saturating_add(1);
                compartment = Some(require_arg(items, idx, cur)?.to_owned());
                idx = idx.saturating_add(1);
            }
            "--vpn-interface" | "--vpn-if" => {
                idx = idx.saturating_add(1);
                vpn_interface = Some(require_arg(items, idx, cur)?.to_owned());
                idx = idx.saturating_add(1);
            }
            "--socks5-endpoint" | "--proxy" => {
                idx = idx.saturating_add(1);
                socks5_endpoint = Some(require_arg(items, idx, cur)?.to_owned());
                idx = idx.saturating_add(1);
            }
            "--i2p-sam" => {
                idx = idx.saturating_add(1);
                i2p_sam_endpoint = Some(require_arg(items, idx, "--i2p-sam")?.to_owned());
                idx = idx.saturating_add(1);
            }
            "--dns-policy" => {
                idx = idx.saturating_add(1);
                dns_policy = Some(require_arg(items, idx, "--dns-policy")?.to_owned());
                idx = idx.saturating_add(1);
            }
            "--dns-endpoint" => {
                idx = idx.saturating_add(1);
                dns_endpoints.push(require_arg(items, idx, "--dns-endpoint")?.to_owned());
                idx = idx.saturating_add(1);
            }
            "--lan-bind" | "--lan-ip" => {
                idx = idx.saturating_add(1);
                let raw = require_arg(items, idx, cur)?;
                let ip: IpAddr = raw
                    .trim()
                    .parse()
                    .map_err(|e| AppError::InvalidArgs(format!("invalid {cur} IP '{raw}': {e}")))?;
                lan_bind_ip = Some(ip);
                idx = idx.saturating_add(1);
            }
            "--lan-port" => {
                idx = idx.saturating_add(1);
                let raw = require_arg(items, idx, "--lan-port")?;
                let port: u16 = raw
                    .trim()
                    .parse()
                    .map_err(|_| AppError::InvalidArgs("invalid --lan-port".to_owned()))?;
                lan_port = Some(port);
                idx = idx.saturating_add(1);
            }
            "--mdns" => {
                idx = idx.saturating_add(1);
                mdns_hostname = Some(require_arg(items, idx, "--mdns")?.to_owned());
                idx = idx.saturating_add(1);
            }
            "--tls-cert" => {
                idx = idx.saturating_add(1);
                tls_cert_file = Some(PathBuf::from(require_arg(items, idx, "--tls-cert")?));
                idx = idx.saturating_add(1);
            }
            "--tls-key" => {
                idx = idx.saturating_add(1);
                tls_key_file = Some(PathBuf::from(require_arg(items, idx, "--tls-key")?));
                idx = idx.saturating_add(1);
            }
            "--remote-authority" => {
                idx = idx.saturating_add(1);
                let spec = require_arg(items, idx, "--remote-authority")?.to_owned();
                let _ = OverlayAuthority::parse(&spec).map_err(AppError::Control)?;
                remote_authorities.push(spec);
                idx = idx.saturating_add(1);
            }
            "--enable-qbt-compat" => {
                enable_qbt_compat = true;
                idx = idx.saturating_add(1);
            }
            "--qbt-username" => {
                idx = idx.saturating_add(1);
                qbt_username = Some(require_arg(items, idx, "--qbt-username")?.to_owned());
                idx = idx.saturating_add(1);
            }
            "--remote-password-file" | "--password-file" => {
                idx = idx.saturating_add(1);
                remote_password_file = Some(PathBuf::from(require_arg(items, idx, cur)?));
                idx = idx.saturating_add(1);
            }
            "--qbt-password-file" => {
                idx = idx.saturating_add(1);
                qbt_password_file = Some(PathBuf::from(require_arg(
                    items,
                    idx,
                    "--qbt-password-file",
                )?));
                idx = idx.saturating_add(1);
            }
            "--vault-passphrase-file" => {
                idx = idx.saturating_add(1);
                vault_passphrase_file = Some(PathBuf::from(require_arg(
                    items,
                    idx,
                    "--vault-passphrase-file",
                )?));
                idx = idx.saturating_add(1);
            }
            "--webhook-secret" => {
                idx = idx.saturating_add(1);
                let spec = require_arg(items, idx, "--webhook-secret")?;
                let Some((raw_k, raw_p)) = spec.split_once('=') else {
                    return Err(AppError::InvalidArgs(
                        "--webhook-secret expects <vault_key>=<secret_file_path>".to_owned(),
                    ));
                };
                let key = validate_init_secret_key(raw_k)?;
                let path = PathBuf::from(raw_p.trim());
                if path.as_os_str().is_empty() {
                    return Err(AppError::InvalidArgs(
                        "--webhook-secret file path cannot be empty".to_owned(),
                    ));
                }
                webhook_secrets.push((key, path));
                idx = idx.saturating_add(1);
            }
            "--force" => {
                force = true;
                idx = idx.saturating_add(1);
            }
            other => {
                return Err(AppError::InvalidArgs(format!(
                    "{} for init",
                    crate::daemon::unknown_arg_error("unknown flag", other)
                )));
            }
        }
    }

    let config_out = config_out.unwrap_or_else(|| data_dir.join("diskrete.toml"));
    Ok(CliCommand::Init(Box::new(InitCliArgs {
        data_dir,
        config_out,
        save_roots,
        compartment,
        vpn_interface,
        socks5_endpoint,
        i2p_sam_endpoint,
        dns_policy,
        dns_endpoints,
        lan_bind_ip,
        lan_port,
        mdns_hostname,
        tls_cert_file,
        tls_key_file,
        remote_authorities,
        enable_qbt_compat,
        qbt_username,
        remote_password_file,
        qbt_password_file,
        vault_passphrase_file,
        webhook_secrets,
        force,
    })))
}

fn validate_init_secret_key(raw: &str) -> Result<String, AppError> {
    let key = raw.trim();
    let reserved_exact = ["remote_password", "qbt_password"]
        .iter()
        .any(|r| key.eq_ignore_ascii_case(r));
    let reserved_prefix = [
        "torrent_trackers:",
        "lan_tls_identity:",
        "vault_canary:",
        "user:",
    ]
    .iter()
    .any(|p| {
        key.get(..p.len())
            .is_some_and(|h| h.eq_ignore_ascii_case(p))
    });
    if reserved_exact || reserved_prefix {
        return Err(AppError::InvalidArgs(format!(
            "secret key '{key}' uses a reserved vault namespace or credential key"
        )));
    }
    let valid = !key.is_empty()
        && key.len() <= 128
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    if !valid {
        return Err(AppError::InvalidArgs(format!(
            "invalid secret key '{raw}': expected 1..=128 ASCII [A-Za-z0-9._-]"
        )));
    }
    Ok(key.to_owned())
}

/// Initializes the encrypted `0600` vault in `args.data_dir`, stores provided secrets under
/// `user:*`, and writes a validated secret-free `diskrete.toml` without requiring a running daemon.
pub async fn execute_init_cli(args: &InitCliArgs) -> Result<CliOutput, AppError> {
    if args.config_out.exists() && !args.force {
        return Err(AppError::InvalidArgs(format!(
            "config '{}' already exists (pass --force to overwrite)",
            args.config_out.display()
        )));
    }

    let decl = DeclarativeConfig {
        daemon: DaemonSection {
            data_dir: Some(args.data_dir.clone()),
            approved_save_roots: args.save_roots.clone(),
            require_local_ipc_auth: Some(true),
            ..DaemonSection::default()
        },
        network: NetworkSection {
            compartment: args.compartment.clone(),
            vpn_interface: args.vpn_interface.clone(),
            socks5_endpoint: args.socks5_endpoint.clone(),
            i2p_sam_endpoint: args.i2p_sam_endpoint.clone(),
            dns_policy: args.dns_policy.clone(),
            dns_endpoints: args.dns_endpoints.clone(),
            ..NetworkSection::default()
        },
        lan_https: LanHttpsSection {
            bind_ip: args.lan_bind_ip,
            port: args.lan_port,
            mdns_hostname: args.mdns_hostname.clone(),
            tls_cert_file: args.tls_cert_file.clone(),
            tls_key_file: args.tls_key_file.clone(),
            remote_authorities: args.remote_authorities.clone(),
            ..LanHttpsSection::default()
        },
        qbt_compat: QbtCompatSection {
            enable: args.enable_qbt_compat.then_some(true),
            username: args.qbt_username.clone(),
        },
        webhooks: Vec::new(),
        tracker_policies: Vec::new(),
        lifecycle: bt_core::LifecycleConfig::default(),
        updates: bt_api::UpdateConfig::default(),
    };
    decl.validate().map_err(AppError::InvalidArgs)?;

    // Read all secret files before opening/mutating vault or config.
    let mut staged_secrets: Vec<(String, Zeroizing<String>)> = Vec::new();
    if let Some(ref p) = args.remote_password_file {
        let s = read_secret_file(p, "--remote-password-file")?;
        staged_secrets.push(("user:remote_password".to_owned(), s));
    }
    if let Some(ref p) = args.qbt_password_file {
        let s = read_secret_file(p, "--qbt-password-file")?;
        staged_secrets.push(("user:qbt_password".to_owned(), s));
    }
    for (key, p) in &args.webhook_secrets {
        let clean_key = validate_init_secret_key(key)?;
        let s = read_secret_file(p, "--webhook-secret")?;
        staged_secrets.push((format!("user:{clean_key}"), s));
    }

    let mut vault_sources = VaultKeySources::from_env();
    if let Some(ref pass_file) = args.vault_passphrase_file {
        vault_sources.passphrase_file = Some(pass_file.clone());
    }
    let vault_key = resolve_or_init_vault_key_with(&args.data_dir, &vault_sources)?;
    let state = SqliteStateStore::open(StateStoreConfig::with_key(
        args.data_dir.join("state.db"),
        vault_key,
    ))?;
    verify_or_init_vault_canary(&state).await?;

    let mut stored_keys = Vec::with_capacity(staged_secrets.len());
    for (vault_key_name, secret_val) in staged_secrets {
        state
            .store_secret(&vault_key_name, secret_val.as_bytes())
            .await?;
        stored_keys.push(vault_key_name);
    }
    state.checkpoint_flush().await?;
    drop(state);

    decl.write_to_file(&args.config_out)
        .map_err(AppError::InvalidArgs)?;

    let launch_cmd = format!("diskreted --config {}", args.config_out.display());
    let payload = serde_json::json!({
        "config_path": args.config_out.display().to_string(),
        "data_dir": args.data_dir.display().to_string(),
        "vault_keys_stored": stored_keys,
        "launch_cmd": launch_cmd,
    });
    let human = format!(
        "config={}\ndata_dir={}\nvault_keys_stored={}\nlaunch={}",
        args.config_out.display(),
        args.data_dir.display(),
        if stored_keys.is_empty() {
            "none".to_owned()
        } else {
            stored_keys.join(",")
        },
        launch_cmd
    );
    Ok(CliOutput {
        json: payload,
        human_text: human,
    })
}

#[cfg(test)]
mod tests {
    use super::validate_init_secret_key;

    #[test]
    fn webhook_secret_key_rejects_reserved_prefixes_and_credential_keys() {
        assert_eq!(
            validate_init_secret_key("ntfy_token")
                .unwrap_or_else(|e| panic!("valid webhook key rejected: {e}")),
            "ntfy_token"
        );
        for bad in [
            "remote_password",
            "REMOTE_PASSWORD",
            "qbt_password",
            "Qbt_Password",
            "user:remote_password",
            "vault_canary:v1",
            "torrent_trackers:1",
            "lan_tls_identity:v1",
        ] {
            let Err(err) = validate_init_secret_key(bad) else {
                panic!("reserved webhook secret key '{bad}' must be rejected");
            };
            assert!(
                err.to_string().contains("reserved"),
                "expected reserved-namespace message for '{bad}', got: {err}"
            );
        }
    }
}
