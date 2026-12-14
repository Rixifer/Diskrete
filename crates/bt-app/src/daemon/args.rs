use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use bt_api::{OverlayAuthority, TrustedProxyHeader};
use bt_net::{AddressFamilyPolicy, CompartmentPolicy, DnsPolicy, ProxyKind, ProxyUdpMode};
use bt_sys::LocalIpcEndpoint;
use zeroize::Zeroizing;

use super::vault::read_nonempty_secret_file;
use super::{BootstrapTokens, DaemonConfig, DiskretedRole};

/// Returns only the flag name of a `--flag=value` argument (never the value).
fn argv_flag_name(arg: &str) -> &str {
    arg.split_once('=').map_or(arg, |(name, _)| name)
}

/// Returns the rejection message when `arg` is a secret-bearing flag in either `--flag` or
/// `--flag=value` form: secrets must never be passed on argv (they leak via the process list,
/// shell history, and crash reports). The value is never included in the message.
pub(crate) fn argv_secret_flag_rejection(arg: &str) -> Option<&'static str> {
    match argv_flag_name(arg) {
        "--password" | "--remote-password" => Some(
            "--password on command line is rejected for security (argv leaks via process list); use --password-file <path>, --password-stdin, or CREDENTIALS_DIRECTORY/diskrete_remote_password",
        ),
        "--qbt-password" => Some(
            "--qbt-password on command line is rejected for security (argv leaks via process list); use --qbt-password-file <path> or CREDENTIALS_DIRECTORY/diskrete_qbt_password",
        ),
        "--token" | "--bearer-token" => Some(
            "--token on command line is rejected (argv leaks via process list); use --token-file <path>, --token-stdin, or CREDENTIALS_DIRECTORY/diskrete_bearer_token",
        ),
        "--vault-passphrase" | "--passphrase" => Some(
            "--vault-passphrase on command line is rejected for security (argv leaks via process list); use --vault-passphrase-file <path>, DISKRETE_VAULT_PASSPHRASE_FILE, or CREDENTIALS_DIRECTORY/diskrete_vault_passphrase",
        ),
        "--passkey" | "--new-passkey" => Some(
            "--passkey / --new-passkey on command line is rejected for security (argv leaks via process list); use --passkey-file <path>",
        ),
        _ => None,
    }
}

/// Renders an unrecognised argument for an error message without ever echoing the value of a
/// `--flag=value` argument (only the flag name is shown) and without control characters.
pub(crate) fn argv_for_echo(arg: &str) -> String {
    let shown = if arg.starts_with('-') {
        argv_flag_name(arg)
    } else {
        arg
    };
    let clean: String = shown.chars().filter(|c| !c.is_control()).take(64).collect();
    if shown.len() == arg.len() {
        clean
    } else {
        format!("{clean}=<value omitted>")
    }
}

/// Builds the error for an unrecognised argument: secret-bearing flags get the dedicated
/// "secrets must not be passed on argv" rejection, anything else is echoed by flag name only.
pub(crate) fn unknown_arg_error(what: &str, arg: &str) -> String {
    match argv_secret_flag_rejection(arg) {
        Some(msg) => msg.to_owned(),
        None => format!("{what} '{}'", argv_for_echo(arg)),
    }
}

pub(crate) fn parse_host_port_endpoint(raw: &str) -> Result<(String, u16), String> {
    let trimmed = raw.trim();
    // Never echo raw endpoint values in parse errors so mistyped credentials (`user:pass@host`)
    // or sensitive proxy strings cannot leak into stderr or logs.
    let (host_part, port_str) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| "invalid endpoint: expected <host>:<port>".to_owned())?;
    let host = if let Some(inner) = host_part
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
    {
        inner.trim()
    } else {
        host_part.trim()
    };
    if host.is_empty() {
        return Err("invalid endpoint: empty host".to_owned());
    }
    if host.contains('@') || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("invalid endpoint: host must not contain userinfo or whitespace".to_owned());
    }
    let port: u16 = port_str
        .trim()
        .parse()
        .map_err(|_| "invalid endpoint: port must be a valid 1..=65535 integer".to_owned())?;
    if port == 0 {
        return Err("invalid endpoint: port cannot be 0".to_owned());
    }
    Ok((host.to_owned(), port))
}

pub(crate) fn parse_dns_policy_arg(
    raw: &str,
    extra_endpoints: &[String],
) -> Result<DnsPolicy, String> {
    let trimmed = raw.trim();
    let (kind, inline_eps) = match trimmed.split_once(':') {
        Some((k, rest)) if !k.eq_ignore_ascii_case("https") && !k.eq_ignore_ascii_case("http") => {
            (k.trim(), Some(rest))
        }
        _ => (trimmed, None),
    };
    let collect_eps = || -> Vec<String> {
        let mut out: Vec<String> = inline_eps
            .into_iter()
            .flat_map(|r| r.split(','))
            .chain(extra_endpoints.iter().map(String::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        out.dedup();
        out
    };
    match kind.to_ascii_lowercase().as_str() {
        "interface_dns_only" | "interface" => Ok(DnsPolicy::InterfaceDnsOnly),
        "proxy_remote_only" | "proxy_remote" => Ok(DnsPolicy::ProxyRemoteOnly),
        "bound_doh" | "doh" => {
            let eps = collect_eps();
            if eps.is_empty() {
                return Err(
                    "--dns-policy bound_doh requires endpoint(s) via bound_doh:<url> or --dns-endpoint"
                        .to_owned(),
                );
            }
            Ok(DnsPolicy::BoundDoH { endpoints: eps })
        }
        "bound_dot" | "dot" => {
            let eps = collect_eps();
            if eps.is_empty() {
                return Err(
                    "--dns-policy bound_dot requires endpoint(s) via bound_dot:<host:port> or --dns-endpoint"
                        .to_owned(),
                );
            }
            Ok(DnsPolicy::BoundDoT { endpoints: eps })
        }
        _ => Err(
            "invalid --dns-policy (expected interface_dns_only, proxy_remote_only, bound_doh:<url>, or bound_dot:<host:port>)"
                .to_owned(),
        ),
    }
}

#[derive(Default)]
pub(crate) struct CompartmentArgAcc {
    compartment_mode: Option<String>,
    vpn_interface: Option<String>,
    socks5_endpoint: Option<String>,
    i2p_sam_endpoint: Option<String>,
    dns_policy_raw: Option<String>,
    dns_endpoints: Vec<String>,
}

impl CompartmentArgAcc {
    pub(crate) fn has_explicit_compartment(&self) -> bool {
        self.compartment_mode.is_some()
            || self.vpn_interface.is_some()
            || self.socks5_endpoint.is_some()
            || self.i2p_sam_endpoint.is_some()
    }

    pub(crate) fn try_consume_flag(
        &mut self,
        flag: &str,
        args: &[String],
        idx: &mut usize,
    ) -> Result<bool, String> {
        match flag {
            "--compartment-mode" => {
                *idx = idx.saturating_add(1);
                let v = args.get(*idx).ok_or("--compartment-mode missing value")?;
                self.compartment_mode = Some(v.clone());
                *idx = idx.saturating_add(1);
                Ok(true)
            }
            "--vpn-interface" => {
                *idx = idx.saturating_add(1);
                let v = args.get(*idx).ok_or("--vpn-interface missing value")?;
                self.vpn_interface = Some(v.clone());
                *idx = idx.saturating_add(1);
                Ok(true)
            }
            "--socks5-endpoint" => {
                *idx = idx.saturating_add(1);
                let v = args.get(*idx).ok_or("--socks5-endpoint missing value")?;
                self.socks5_endpoint = Some(v.clone());
                *idx = idx.saturating_add(1);
                Ok(true)
            }
            "--i2p-sam" => {
                *idx = idx.saturating_add(1);
                let v = args.get(*idx).ok_or("--i2p-sam missing value")?;
                self.i2p_sam_endpoint = Some(v.clone());
                *idx = idx.saturating_add(1);
                Ok(true)
            }
            "--dns-policy" => {
                *idx = idx.saturating_add(1);
                let v = args.get(*idx).ok_or("--dns-policy missing value")?;
                self.dns_policy_raw = Some(v.clone());
                *idx = idx.saturating_add(1);
                Ok(true)
            }
            "--dns-endpoint" => {
                *idx = idx.saturating_add(1);
                let v = args.get(*idx).ok_or("--dns-endpoint missing value")?;
                self.dns_endpoints.push(v.clone());
                *idx = idx.saturating_add(1);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    pub(crate) fn into_policy(self) -> Result<CompartmentPolicy, String> {
        let dns_policy = match self.dns_policy_raw {
            Some(ref raw) => parse_dns_policy_arg(raw, &self.dns_endpoints)?,
            None => DnsPolicy::InterfaceDnsOnly,
        };

        let inferred_mode = match self.compartment_mode.as_deref() {
            Some(m) => m.trim().to_ascii_lowercase(),
            None if self.vpn_interface.is_some() => "vpn_interface".to_owned(),
            None if self.socks5_endpoint.is_some() => "socks5_proxy".to_owned(),
            None if self.i2p_sam_endpoint.is_some() => "i2p_sam".to_owned(),
            None => "clearnet".to_owned(),
        };

        match inferred_mode.as_str() {
            "clearnet" => Ok(CompartmentPolicy::Clearnet { dns_policy }),
            "vpn_interface" | "vpn" => {
                let if_name = self
                    .vpn_interface
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("--vpn-interface is required when --compartment-mode is vpn_interface")?
                    .to_owned();
                Ok(CompartmentPolicy::VpnInterface {
                    if_name,
                    address_family: AddressFamilyPolicy::AutoFromInterface,
                    strict_kill_switch: true,
                    suppress_v6_if_v4_only: true,
                    dns_policy,
                })
            }
            "socks5_proxy" | "socks5" => {
                let ep = self.socks5_endpoint.as_deref().ok_or(
                    "--socks5-endpoint is required when --compartment-mode is socks5_proxy",
                )?;
                let (host, port) = parse_host_port_endpoint(ep)?;
                Ok(CompartmentPolicy::Proxy {
                    kind: ProxyKind::Socks5,
                    host,
                    port,
                    auth: None,
                    proxy_hostnames: true,
                    udp_mode: ProxyUdpMode::Socks5UdpAssociate,
                    bind_interface: self
                        .vpn_interface
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty()),
                })
            }
            "i2p_sam" | "i2p" => {
                let raw = self.i2p_sam_endpoint.as_deref().unwrap_or("127.0.0.1:7656");
                let sam_endpoint: SocketAddr = raw
                    .trim()
                    .parse()
                    .map_err(|_| "invalid --i2p-sam socket address (expected <ip>:<port>)".to_owned())?;
                Ok(CompartmentPolicy::I2pSam { sam_endpoint })
            }
            "unconfigured" => Ok(CompartmentPolicy::Unconfigured),
            _ => Err(
                "unknown --compartment-mode (expected clearnet, vpn_interface, socks5_proxy, i2p_sam, or unconfigured)"
                    .to_owned(),
            ),
        }
    }
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

/// Parses optional compartment overrides from `BT_COMPARTMENT_MODE`, `BT_VPN_INTERFACE`,
/// `BT_SOCKS5_ENDPOINT`, `BT_I2P_SAM`, `BT_DNS_POLICY`, and `BT_DNS_ENDPOINT`.
/// Returns `Ok(None)` when none of those environment variables are set.
pub fn compartment_policy_from_env() -> Result<Option<CompartmentPolicy>, String> {
    let mut acc = CompartmentArgAcc {
        compartment_mode: non_empty_env("BT_COMPARTMENT_MODE"),
        vpn_interface: non_empty_env("BT_VPN_INTERFACE"),
        socks5_endpoint: non_empty_env("BT_SOCKS5_ENDPOINT"),
        i2p_sam_endpoint: non_empty_env("BT_I2P_SAM"),
        dns_policy_raw: non_empty_env("BT_DNS_POLICY"),
        dns_endpoints: Vec::new(),
    };
    if let Some(raw_eps) = non_empty_env("BT_DNS_ENDPOINT") {
        for ep in raw_eps.split(',') {
            let trimmed = ep.trim();
            if !trimmed.is_empty() {
                acc.dns_endpoints.push(trimmed.to_owned());
            }
        }
    }

    let any_set = acc.compartment_mode.is_some()
        || acc.vpn_interface.is_some()
        || acc.socks5_endpoint.is_some()
        || acc.i2p_sam_endpoint.is_some()
        || acc.dns_policy_raw.is_some()
        || !acc.dns_endpoints.is_empty();
    if !any_set {
        return Ok(None);
    }

    acc.into_policy().map(Some)
}

/// Resolves redacted debug logging settings from `BT_DEBUG_LOG` and `BT_DEBUG_STDERR`.
#[must_use]
pub fn resolve_debug_log_from_env(
    data_dir: &Path,
    default_when_unset: bool,
) -> (Option<PathBuf>, bool) {
    let default_path = || data_dir.join("logs").join("diskrete-debug.log");
    let path = match non_empty_env("BT_DEBUG_LOG") {
        Some(val) => match val.to_ascii_lowercase().as_str() {
            "0" | "false" | "off" => None,
            "1" | "true" | "on" => Some(default_path()),
            _ => Some(PathBuf::from(val)),
        },
        None if default_when_unset => Some(default_path()),
        None => None,
    };
    let also_stderr = non_empty_env("BT_DEBUG_STDERR")
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "on"));
    (path, also_stderr)
}

fn parse_diskreted_role(raw: &str) -> Result<DiskretedRole, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "standalone" => Ok(DiskretedRole::Standalone),
        "engine" => Ok(DiskretedRole::Engine),
        "supervisor" => Ok(DiskretedRole::Supervisor),
        "parser-worker" | "parser_worker" => Ok(DiskretedRole::ParserWorker),
        "exec-launcher" | "exec_launcher" => Ok(DiskretedRole::ExecLauncher),
        _ => Err(
            "unknown --role (expected standalone, engine, supervisor, parser-worker, or exec-launcher)"
                .to_owned(),
        ),
    }
}

/// Inspects `--role` from raw CLI arguments without reading stdin, so dedicated worker roles can
/// take ownership of stdio immediately before runtime initialization.
pub fn role_from_raw_args<I, S>(args: I) -> Result<DiskretedRole, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let args: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
    let mut idx = 0_usize;
    if args.first().is_some_and(|s| s == "start") {
        idx = 1;
    }
    let mut role = DiskretedRole::Standalone;
    while idx < args.len() {
        let Some(arg) = args.get(idx) else {
            break;
        };
        if let Some(val) = arg.strip_prefix("--role=") {
            role = parse_diskreted_role(val)?;
            idx = idx.saturating_add(1);
            continue;
        }
        if arg == "--role" {
            idx = idx.saturating_add(1);
            let val = args.get(idx).ok_or("--role missing value")?;
            role = parse_diskreted_role(val)?;
            idx = idx.saturating_add(1);
            continue;
        }
        idx = idx.saturating_add(1);
    }
    Ok(role)
}

fn validate_bootstrap_token(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(format!(
            "--bootstrap-stdin {label} must be between 1 and 256 bytes"
        ));
    }
    Ok(trimmed.to_owned())
}

/// Converts [`DaemonConfig`] flags into CLI arguments suitable for spawning `diskreted --role engine`
/// from the supervisor (secrets are never placed on argv).
#[must_use]
pub(crate) fn engine_cli_args_from_config(
    cfg: &DaemonConfig,
    ipc_override: Option<&LocalIpcEndpoint>,
) -> Vec<String> {
    let mut args = vec!["--data-dir".to_owned(), cfg.data_dir.display().to_string()];
    if let Some(ep) = ipc_override.or(cfg.local_ipc.as_ref()) {
        args.push("--ipc".to_owned());
        args.push(ep.as_display_string());
    }
    for root in &cfg.approved_save_roots {
        if !root.as_os_str().is_empty() {
            args.push("--save-root".to_owned());
            args.push(root.display().to_string());
        }
    }
    if let Some(ip) = cfg.lan_https_bind_ip {
        args.push("--lan-ip".to_owned());
        args.push(ip.to_string());
        args.push("--lan-port".to_owned());
        args.push(cfg.lan_https_port.to_string());
    }
    if let Some(ref mdns) = cfg.lan_mdns_hostname {
        args.push("--mdns".to_owned());
        args.push(mdns.clone());
    }
    if let Some(ref p) = cfg.vault_passphrase_file {
        args.push("--vault-passphrase-file".to_owned());
        args.push(p.display().to_string());
    }
    if let Some(ref p) = cfg.remote_password_file {
        args.push("--password-file".to_owned());
        args.push(p.display().to_string());
    }
    for cidr in &cfg.trusted_proxy_cidrs {
        args.push("--trusted-proxy".to_owned());
        args.push(cidr.clone());
    }
    let header_str = match cfg.trusted_proxy_header {
        TrustedProxyHeader::None => "none",
        TrustedProxyHeader::XForwardedFor => "x_forwarded_for",
        TrustedProxyHeader::XRealIp => "x_real_ip",
        TrustedProxyHeader::Forwarded => "forwarded",
    };
    if cfg.trusted_proxy_header != TrustedProxyHeader::None {
        args.push("--trusted-proxy-header".to_owned());
        args.push(header_str.to_owned());
    }
    if let Some(ref base) = cfg.base_url {
        args.push("--base-url".to_owned());
        args.push(base.clone());
    }
    if cfg.allow_standard_remote_delete_files {
        args.push("--allow-remote-delete-files".to_owned());
    }
    if cfg.listen_port != 0 {
        args.push("--listen-port".to_owned());
        args.push(cfg.listen_port.to_string());
    }
    if !cfg.enable_dht {
        args.push("--no-dht".to_owned());
    }
    if !cfg.enable_utp {
        args.push("--no-utp".to_owned());
    }
    if !cfg.enable_tcp_listener {
        args.push("--no-tcp-listener".to_owned());
    }
    if let Some(ref path) = cfg.debug_log_path {
        args.push("--debug-log".to_owned());
        args.push(path.display().to_string());
    }
    if cfg.debug_log_stderr {
        args.push("--debug-stderr".to_owned());
    }
    if cfg.no_engine_sandbox {
        args.push("--no-engine-sandbox".to_owned());
    }
    if cfg.prefer_persisted_network {
        args.push("--prefer-persisted-network".to_owned());
    }
    if cfg.vpn_nat_pmp_enabled {
        args.push("--vpn-nat-pmp".to_owned());
    }
    if let Some(gw) = cfg.vpn_nat_pmp_gateway {
        args.push("--vpn-nat-pmp-gateway".to_owned());
        args.push(gw.to_string());
    }
    if cfg.enable_qbt_compat {
        args.push("--enable-qbt-compat".to_owned());
    }
    if let Some(ref user) = cfg.qbt_username {
        args.push("--qbt-username".to_owned());
        args.push(user.clone());
    }
    if let Some(ref p) = cfg.qbt_password_file {
        args.push("--qbt-password-file".to_owned());
        args.push(p.display().to_string());
    }
    if let Some(ref p) = cfg.config_file {
        args.push("--config".to_owned());
        args.push(p.display().to_string());
    }
    if let Some(ref p) = cfg.tls_cert_file {
        args.push("--tls-cert".to_owned());
        args.push(p.display().to_string());
    }
    if let Some(ref p) = cfg.tls_key_file {
        args.push("--tls-key".to_owned());
        args.push(p.display().to_string());
    }
    for auth in &cfg.remote_authorities {
        args.push("--remote-authority".to_owned());
        args.push(format!("{}={}", auth.label, auth.authority));
    }

    let push_dns = |out: &mut Vec<String>, dns: &DnsPolicy| match dns {
        DnsPolicy::InterfaceDnsOnly => {}
        DnsPolicy::ProxyRemoteOnly => {
            out.push("--dns-policy".to_owned());
            out.push("proxy_remote_only".to_owned());
        }
        DnsPolicy::BoundDoH { endpoints } => {
            out.push("--dns-policy".to_owned());
            out.push("bound_doh".to_owned());
            for ep in endpoints {
                out.push("--dns-endpoint".to_owned());
                out.push(ep.clone());
            }
        }
        DnsPolicy::BoundDoT { endpoints } => {
            out.push("--dns-policy".to_owned());
            out.push("bound_dot".to_owned());
            for ep in endpoints {
                out.push("--dns-endpoint".to_owned());
                out.push(ep.clone());
            }
        }
    };

    match &cfg.compartment_policy {
        CompartmentPolicy::Clearnet { dns_policy } => {
            args.push("--compartment-mode".to_owned());
            args.push("clearnet".to_owned());
            push_dns(&mut args, dns_policy);
        }
        CompartmentPolicy::VpnInterface {
            if_name,
            dns_policy,
            ..
        } => {
            args.push("--compartment-mode".to_owned());
            args.push("vpn_interface".to_owned());
            args.push("--vpn-interface".to_owned());
            args.push(if_name.clone());
            push_dns(&mut args, dns_policy);
        }
        CompartmentPolicy::Proxy {
            host,
            port,
            bind_interface,
            ..
        } => {
            args.push("--compartment-mode".to_owned());
            args.push("socks5_proxy".to_owned());
            args.push("--socks5-endpoint".to_owned());
            args.push(format!("{host}:{port}"));
            if let Some(if_name) = bind_interface {
                args.push("--vpn-interface".to_owned());
                args.push(if_name.clone());
            }
        }
        CompartmentPolicy::I2pSam { sam_endpoint } => {
            args.push("--compartment-mode".to_owned());
            args.push("i2p_sam".to_owned());
            args.push("--i2p-sam".to_owned());
            args.push(sam_endpoint.to_string());
        }
        CompartmentPolicy::Unconfigured => {
            args.push("--compartment-mode".to_owned());
            args.push("unconfigured".to_owned());
        }
    }

    args
}

/// Parses `diskreted` CLI arguments into a fail-closed [`DaemonConfig`].
pub fn parse_daemon_args_from<I, S>(args: I) -> Result<DaemonConfig, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let args: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
    for arg in &args {
        if let Some(rejection) = argv_secret_flag_rejection(arg) {
            return Err(rejection.to_owned());
        }
    }

    let mut cfg = DaemonConfig::default();
    let mut start_idx = 0_usize;
    if args.first().is_some_and(|s| s == "start") {
        start_idx = 1;
    }

    // Pre-scan for `--config <path>` so CLI flags override `diskrete.toml` in any order.
    let mut pre_idx = start_idx;
    let mut config_path: Option<PathBuf> = None;
    while pre_idx < args.len() {
        let Some(flag) = args.get(pre_idx) else {
            break;
        };
        if flag == "--config" {
            if config_path.is_some() {
                return Err("--config may only be passed once".to_owned());
            }
            pre_idx = pre_idx.saturating_add(1);
            let v = args.get(pre_idx).ok_or("--config missing value")?;
            config_path = Some(PathBuf::from(v));
        } else if let Some(val) = flag.strip_prefix("--config=") {
            if config_path.is_some() {
                return Err("--config may only be passed once".to_owned());
            }
            if val.is_empty() {
                return Err("--config missing value".to_owned());
            }
            config_path = Some(PathBuf::from(val));
        }
        pre_idx = pre_idx.saturating_add(1);
    }
    if let Some(ref path) = config_path {
        let decl = crate::config::DeclarativeConfig::from_file(path)?;
        decl.apply_to_daemon_config(&mut cfg)?;
        cfg.config_file = Some(path.clone());
    }

    let mut idx = start_idx;
    let mut comp_acc = CompartmentArgAcc::default();
    let mut saw_password_stdin = false;
    let mut saw_bootstrap_stdin = false;

    while idx < args.len() {
        let Some(flag) = args.get(idx).cloned() else {
            break;
        };
        if flag == "--config" {
            idx = idx.saturating_add(2);
            continue;
        }
        if flag.starts_with("--config=") {
            idx = idx.saturating_add(1);
            continue;
        }
        if comp_acc.try_consume_flag(&flag, &args, &mut idx)? {
            continue;
        }
        if let Some(role_val) = flag.strip_prefix("--role=") {
            cfg.role = parse_diskreted_role(role_val)?;
            idx = idx.saturating_add(1);
            continue;
        }
        if let Some(gw_val) = flag.strip_prefix("--vpn-nat-pmp-gateway=") {
            let ip: IpAddr = gw_val
                .trim()
                .parse()
                .map_err(|e| format!("invalid --vpn-nat-pmp-gateway: {e}"))?;
            if ip.is_unspecified() {
                return Err(
                    "invalid --vpn-nat-pmp-gateway: cannot be unspecified address".to_owned(),
                );
            }
            cfg.vpn_nat_pmp_gateway = Some(ip);
            idx = idx.saturating_add(1);
            continue;
        }
        match flag.as_str() {
            "--role" => {
                idx = idx.saturating_add(1);
                let v = args.get(idx).ok_or("--role missing value")?;
                cfg.role = parse_diskreted_role(v)?;
                idx = idx.saturating_add(1);
            }
            "--require-ipc-auth" => {
                cfg.require_local_ipc_auth = true;
                idx = idx.saturating_add(1);
            }
            "--bootstrap-stdin" => {
                if saw_password_stdin {
                    return Err("cannot combine --password-stdin and --bootstrap-stdin".to_owned());
                }
                saw_bootstrap_stdin = true;
                use std::io::Read as _;
                let mut raw = Zeroizing::new(String::new());
                std::io::stdin()
                    .read_to_string(&mut raw)
                    .map_err(|e| format!("failed reading --bootstrap-stdin: {e}"))?;
                let parsed: BootstrapTokens = serde_json::from_str(raw.trim())
                    .map_err(|e| format!("invalid --bootstrap-stdin JSON payload: {e}"))?;
                if let Some(tok) = parsed.admin_token {
                    cfg.bootstrap_admin_token =
                        Some(validate_bootstrap_token(&tok, "admin_token")?);
                }
                if let Some(tok) = parsed.desktop_token {
                    cfg.bootstrap_desktop_token =
                        Some(validate_bootstrap_token(&tok, "desktop_token")?);
                }
                idx = idx.saturating_add(1);
            }
            "--desktop-token-file" => {
                idx = idx.saturating_add(1);
                let v = args.get(idx).ok_or("--desktop-token-file missing value")?;
                cfg.desktop_token_file = Some(PathBuf::from(v));
                idx = idx.saturating_add(1);
            }
            "--no-engine-sandbox" => {
                cfg.no_engine_sandbox = true;
                idx = idx.saturating_add(1);
            }
            "--watch-stdin" => {
                cfg.watch_stdin = true;
                idx = idx.saturating_add(1);
            }
            "--prefer-persisted-network" => {
                cfg.prefer_persisted_network = true;
                idx = idx.saturating_add(1);
            }
            "--vpn-nat-pmp" => {
                cfg.vpn_nat_pmp_enabled = true;
                idx = idx.saturating_add(1);
            }
            "--vpn-nat-pmp-gateway" => {
                idx = idx.saturating_add(1);
                let v = args.get(idx).ok_or("--vpn-nat-pmp-gateway missing value")?;
                let ip: IpAddr = v
                    .trim()
                    .parse()
                    .map_err(|e| format!("invalid --vpn-nat-pmp-gateway: {e}"))?;
                if ip.is_unspecified() {
                    return Err(
                        "invalid --vpn-nat-pmp-gateway: cannot be unspecified address".to_owned(),
                    );
                }
                cfg.vpn_nat_pmp_gateway = Some(ip);
                idx = idx.saturating_add(1);
            }
            "--enable-qbt-compat" => {
                cfg.enable_qbt_compat = true;
                idx = idx.saturating_add(1);
            }
            "--qbt-username" => {
                idx = idx.saturating_add(1);
                let v = args.get(idx).ok_or("--qbt-username missing value")?;
                cfg.qbt_username = Some(v.clone());
                idx = idx.saturating_add(1);
            }
            "--qbt-password-file" => {
                idx = idx.saturating_add(1);
                let v = args.get(idx).ok_or("--qbt-password-file missing value")?;
                let path = PathBuf::from(v);
                cfg.qbt_password = Some(read_nonempty_secret_file(&path, "--qbt-password-file")?);
                cfg.qbt_password_file = Some(path);
                idx = idx.saturating_add(1);
            }
            "--tls-cert" => {
                idx = idx.saturating_add(1);
                let v = args.get(idx).ok_or("--tls-cert missing value")?;
                cfg.tls_cert_file = Some(PathBuf::from(v));
                idx = idx.saturating_add(1);
            }
            "--tls-key" => {
                idx = idx.saturating_add(1);
                let v = args.get(idx).ok_or("--tls-key missing value")?;
                cfg.tls_key_file = Some(PathBuf::from(v));
                idx = idx.saturating_add(1);
            }
            "--remote-authority" => {
                idx = idx.saturating_add(1);
                let v = args.get(idx).ok_or("--remote-authority missing value")?;
                let ov = OverlayAuthority::parse(v).map_err(|e| e.to_string())?;
                cfg.remote_authorities.push(ov);
                idx = idx.saturating_add(1);
            }
            "--data-dir" => {
                idx = idx.saturating_add(1);
                let v = args.get(idx).ok_or("--data-dir missing value")?;
                cfg.data_dir = PathBuf::from(v);
                idx = idx.saturating_add(1);
            }
            "--ipc" => {
                idx = idx.saturating_add(1);
                let v = args.get(idx).ok_or("--ipc missing value")?;
                cfg.local_ipc = Some(LocalIpcEndpoint::from_raw(v).map_err(|e| e.to_string())?);
                idx = idx.saturating_add(1);
            }
            "--save-root" | "--approved-save-root" => {
                idx = idx.saturating_add(1);
                let v = args.get(idx).ok_or("--save-root missing value")?;
                cfg.approved_save_roots.push(PathBuf::from(v));
                idx = idx.saturating_add(1);
            }
            "--lan-ip" => {
                idx = idx.saturating_add(1);
                let v = args.get(idx).ok_or("--lan-ip missing value")?;
                let ip: IpAddr = v.parse().map_err(|e| format!("invalid --lan-ip: {e}"))?;
                cfg.lan_https_bind_ip = Some(ip);
                idx = idx.saturating_add(1);
            }
            "--lan-port" => {
                idx = idx.saturating_add(1);
                let v = args.get(idx).ok_or("--lan-port missing value")?;
                cfg.lan_https_port = v.parse().map_err(|e| format!("invalid --lan-port: {e}"))?;
                idx = idx.saturating_add(1);
            }
            "--mdns" => {
                idx = idx.saturating_add(1);
                let v = args.get(idx).ok_or("--mdns missing value")?;
                cfg.lan_mdns_hostname = Some(v.clone());
                idx = idx.saturating_add(1);
            }
            "--vault-passphrase-file" => {
                idx = idx.saturating_add(1);
                let v = args
                    .get(idx)
                    .ok_or("--vault-passphrase-file missing value")?;
                cfg.vault_passphrase_file = Some(PathBuf::from(v));
                idx = idx.saturating_add(1);
            }
            "--password-file" => {
                idx = idx.saturating_add(1);
                let v = args.get(idx).ok_or("--password-file missing value")?;
                let path = PathBuf::from(v);
                cfg.remote_password = Some(read_nonempty_secret_file(&path, "--password-file")?);
                cfg.remote_password_file = Some(path);
                idx = idx.saturating_add(1);
            }
            "--password-stdin" => {
                if saw_bootstrap_stdin {
                    return Err("cannot combine --password-stdin and --bootstrap-stdin".to_owned());
                }
                saw_password_stdin = true;
                use std::io::Read as _;
                let mut raw = Zeroizing::new(String::new());
                std::io::stdin()
                    .read_to_string(&mut raw)
                    .map_err(|e| format!("failed reading --password-stdin: {e}"))?;
                let trimmed = raw.trim_end_matches(['\r', '\n']).to_owned();
                if trimmed.is_empty() {
                    return Err("--password-stdin received an empty secret".to_owned());
                }
                cfg.remote_password = Some(trimmed);
                idx = idx.saturating_add(1);
            }
            "--trusted-proxy" => {
                idx = idx.saturating_add(1);
                let v = args.get(idx).ok_or("--trusted-proxy missing value")?;
                cfg.trusted_proxy_cidrs.push(v.clone());
                idx = idx.saturating_add(1);
            }
            "--trusted-proxy-header" => {
                idx = idx.saturating_add(1);
                let v = args
                    .get(idx)
                    .ok_or("--trusted-proxy-header missing value")?;
                cfg.trusted_proxy_header = match v.trim().to_ascii_lowercase().as_str() {
                    "none" => TrustedProxyHeader::None,
                    "x_forwarded_for" | "x-forwarded-for" => TrustedProxyHeader::XForwardedFor,
                    "x_real_ip" | "x-real-ip" => TrustedProxyHeader::XRealIp,
                    "forwarded" => TrustedProxyHeader::Forwarded,
                    _ => {
                        return Err(
                            "unknown --trusted-proxy-header (expected none, x_forwarded_for, x_real_ip, or forwarded)"
                                .to_owned(),
                        );
                    }
                };
                idx = idx.saturating_add(1);
            }
            "--base-url" => {
                idx = idx.saturating_add(1);
                let v = args.get(idx).ok_or("--base-url missing value")?;
                cfg.base_url = Some(v.clone());
                idx = idx.saturating_add(1);
            }
            "--allow-remote-delete-files" => {
                cfg.allow_standard_remote_delete_files = true;
                idx = idx.saturating_add(1);
            }
            "--listen-port" => {
                idx = idx.saturating_add(1);
                let v = args.get(idx).ok_or("--listen-port missing value")?;
                cfg.listen_port = v
                    .parse()
                    .map_err(|e| format!("invalid --listen-port: {e}"))?;
                idx = idx.saturating_add(1);
            }
            "--no-dht" => {
                cfg.enable_dht = false;
                idx = idx.saturating_add(1);
            }
            "--no-utp" => {
                cfg.enable_utp = false;
                idx = idx.saturating_add(1);
            }
            "--no-tcp-listener" => {
                cfg.enable_tcp_listener = false;
                idx = idx.saturating_add(1);
            }
            "--debug-log" => {
                idx = idx.saturating_add(1);
                let v = args.get(idx).ok_or("--debug-log missing value")?;
                cfg.debug_log_path = Some(PathBuf::from(v));
                idx = idx.saturating_add(1);
            }
            "--debug-stderr" => {
                cfg.debug_log_stderr = true;
                idx = idx.saturating_add(1);
            }
            other => return Err(unknown_arg_error("unknown diskreted argument", other)),
        }
    }

    if cfg.remote_password.is_none()
        && let Some(cred_dir) = std::env::var_os("CREDENTIALS_DIRECTORY")
    {
        let cred_path = PathBuf::from(cred_dir).join("diskrete_remote_password");
        if cred_path.exists() {
            cfg.remote_password = Some(read_nonempty_secret_file(
                &cred_path,
                "CREDENTIALS_DIRECTORY/diskrete_remote_password",
            )?);
        }
    }
    if cfg.qbt_password.is_none()
        && let Some(cred_dir) = std::env::var_os("CREDENTIALS_DIRECTORY")
    {
        let cred_path = PathBuf::from(cred_dir).join("diskrete_qbt_password");
        if cred_path.exists() {
            cfg.qbt_password = Some(read_nonempty_secret_file(
                &cred_path,
                "CREDENTIALS_DIRECTORY/diskrete_qbt_password",
            )?);
        }
    }
    if cfg.tls_cert_file.is_some() ^ cfg.tls_key_file.is_some() {
        return Err("--tls-cert and --tls-key must both be provided together".to_owned());
    }
    if comp_acc.has_explicit_compartment()
        || comp_acc.dns_policy_raw.is_some()
        || !comp_acc.dns_endpoints.is_empty()
    {
        cfg.compartment_policy = comp_acc.into_policy()?;
    }
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;

    #[test]
    fn vpn_nat_pmp_cli_flags_round_trip_and_reject_invalid_gateway() {
        let cfg = DaemonConfig {
            vpn_nat_pmp_enabled: true,
            vpn_nat_pmp_gateway: Some(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1))),
            compartment_policy: CompartmentPolicy::VpnInterface {
                if_name: "wg0".to_owned(),
                address_family: AddressFamilyPolicy::AutoFromInterface,
                strict_kill_switch: true,
                suppress_v6_if_v4_only: true,
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            ..DaemonConfig::default()
        };

        let argv = engine_cli_args_from_config(&cfg, None);
        assert!(argv.iter().any(|a| a == "--vpn-nat-pmp"));
        assert!(argv.windows(2).any(|w| {
            w.first().map(String::as_str) == Some("--vpn-nat-pmp-gateway")
                && w.get(1).map(String::as_str) == Some("10.2.0.1")
        }));

        let parsed = parse_daemon_args_from(argv)
            .unwrap_or_else(|e| panic!("round-trip parse_daemon_args_from failed: {e}"));
        assert!(parsed.vpn_nat_pmp_enabled);
        assert_eq!(
            parsed.vpn_nat_pmp_gateway,
            Some(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)))
        );

        let eq_parsed =
            parse_daemon_args_from(["--vpn-nat-pmp", "--vpn-nat-pmp-gateway=10.64.0.1"])
                .unwrap_or_else(|e| panic!("--vpn-nat-pmp-gateway= parse failed: {e}"));
        assert!(eq_parsed.vpn_nat_pmp_enabled);
        assert_eq!(
            eq_parsed.vpn_nat_pmp_gateway,
            Some(IpAddr::V4(Ipv4Addr::new(10, 64, 0, 1)))
        );

        assert!(parse_daemon_args_from(["--vpn-nat-pmp-gateway"]).is_err());
        assert!(parse_daemon_args_from(["--vpn-nat-pmp-gateway", "not-an-ip"]).is_err());
        assert!(parse_daemon_args_from(["--vpn-nat-pmp-gateway", "0.0.0.0"]).is_err());
        assert!(parse_daemon_args_from(["--vpn-nat-pmp-gateway=::"]).is_err());
    }
}
