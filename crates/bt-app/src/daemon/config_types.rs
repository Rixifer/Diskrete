use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use bt_api::{ControlError, OverlayAuthority, TrustedProxyHeader};
use bt_core::{SessionConfig, WebhookConfig};
use bt_net::{AddressFamilyPolicy, CompartmentPolicy, DnsPolicy, ProxyKind, ProxyUdpMode};
use bt_sys::LocalIpcEndpoint;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Process role selected via `--role` for the multi-call `diskreted` binary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DiskretedRole {
    /// Legacy single-process daemon mode (default when `--role` is omitted).
    #[default]
    Standalone,
    /// Confined session, network, disk, and control-plane engine process.
    Engine,
    /// Parent lifecycle supervisor spawning the confined engine and managing restarts.
    Supervisor,
    /// Capability-less out-of-process parser worker over stdio.
    ParserWorker,
    /// Dedicated child-execution launcher for AV scans and external hooks over stdio.
    ExecLauncher,
}

/// Out-of-band bootstrap credentials passed over child stdin when `--bootstrap-stdin` is used.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct BootstrapTokens {
    #[serde(default)]
    pub admin_token: Option<String>,
    #[serde(default)]
    pub desktop_token: Option<String>,
}

/// Application daemon & CLI errors.
#[derive(Debug, Error)]
pub enum AppError {
    #[error("daemon lock already held at '{0}' (another diskreted instance is active)")]
    AlreadyRunning(PathBuf),
    #[error("lock error: {0}")]
    Lock(#[from] std::io::Error),
    #[error("state error: {0}")]
    State(#[from] bt_state::StateError),
    #[error("network error: {0}")]
    Net(#[from] bt_net::NetError),
    #[error("core error: {0}")]
    Core(#[from] bt_core::CoreError),
    #[error("control API error: {0}")]
    Control(#[from] ControlError),
    #[error("invalid CLI arguments: {0}")]
    InvalidArgs(String),
    #[error("release check error: {0}")]
    ReleaseCheck(#[from] crate::release_check::ReleaseCheckError),
    #[error("vault error: {0}")]
    Vault(String),
}

/// Configuration for booting a single-instance [`DaemonInstance`].
#[derive(Clone)]
pub struct DaemonConfig {
    pub data_dir: PathBuf,
    pub approved_save_roots: Vec<PathBuf>,
    pub session_config: SessionConfig,
    pub local_ipc: Option<LocalIpcEndpoint>,
    pub lan_https_bind_ip: Option<IpAddr>,
    pub lan_https_port: u16,
    pub lan_mdns_hostname: Option<String>,
    pub compartment_policy: CompartmentPolicy,
    pub remote_password: Option<String>,
    pub allow_standard_remote_delete_files: bool,
    pub trusted_proxy_cidrs: Vec<String>,
    pub trusted_proxy_header: TrustedProxyHeader,
    pub base_url: Option<String>,
    pub snapshot_tick_ms: u64,
    pub listen_port: u16,
    pub enable_tcp_listener: bool,
    pub enable_utp: bool,
    pub enable_dht: bool,
    pub vpn_nat_pmp_enabled: bool,
    pub vpn_nat_pmp_gateway: Option<IpAddr>,
    pub debug_log_path: Option<PathBuf>,
    pub debug_log_stderr: bool,
    /// File holding the vault passphrase (`--vault-passphrase-file`); takes precedence over
    /// `DISKRETE_VAULT_PASSPHRASE_FILE` when [`DaemonInstance::start_live`] resolves the vault key.
    pub vault_passphrase_file: Option<PathBuf>,
    /// Execution role in the multi-call split-process architecture.
    pub role: DiskretedRole,
    /// When `true`, owner-only Local IPC requests without an `Authorization` / cookie credential
    /// fail closed with `401 Unauthorized` instead of receiving `RbacScope::Admin`.
    pub require_local_ipc_auth: bool,
    /// Pre-registered `Admin` bearer token supplied via `--bootstrap-stdin` or caller config.
    pub bootstrap_admin_token: Option<String>,
    /// Pre-registered `DesktopUi` bearer token supplied via `--bootstrap-stdin` or caller config.
    pub bootstrap_desktop_token: Option<String>,
    /// Target token file path (`--desktop-token-file`) written by `diskreted --role supervisor`.
    pub desktop_token_file: Option<PathBuf>,
    /// Recorded `--password-file` path so `Supervisor` can forward it to spawned `Engine` processes.
    pub remote_password_file: Option<PathBuf>,
    /// Disables self-sandboxing in `--role engine` (used only for diagnostics or unsupported hosts).
    pub no_engine_sandbox: bool,
    /// Exits supervisor cleanly on stdin EOF when launched under a desktop shell parent.
    pub watch_stdin: bool,
    /// When `true`, `start_live` loads persisted `network_settings` from `state.db` before
    /// constructing the live [`NetworkCompartment`] and listeners (default `false` for CLI).
    pub prefer_persisted_network: bool,
    /// When `true`, exposes the opt-in qBittorrent Web API v2 compatibility endpoints (`/api/v2/*`).
    pub enable_qbt_compat: bool,
    /// Username accepted by `/api/v2/auth/login` when qBittorrent compatibility is enabled.
    pub qbt_username: Option<String>,
    /// Dedicated password hashed as [`RbacScope::ArrAutomation`] for `/api/v2/auth/login`.
    pub qbt_password: Option<String>,
    /// Recorded `--qbt-password-file` path so `Supervisor` can forward it to spawned `Engine`s.
    pub qbt_password_file: Option<PathBuf>,
    /// Secret-free declarative `diskrete.toml` config file path (`--config`).
    pub config_file: Option<PathBuf>,
    /// Custom TLS certificate chain PEM path (`--tls-cert`), paired with `tls_key_file`.
    pub tls_cert_file: Option<PathBuf>,
    /// Custom TLS private key PEM path (`--tls-key`), paired with `tls_cert_file`.
    pub tls_key_file: Option<PathBuf>,
    /// Overlay control-plane endpoints (Tailscale / WireGuard) advertised in Dual-QR pairing.
    pub remote_authorities: Vec<OverlayAuthority>,
    /// Preloaded compartment-routed webhooks (loaded from `diskrete.toml`).
    pub webhooks: Vec<WebhookConfig>,
    /// Per-tracker-domain share-limit and bandwidth cap policies (loaded from `diskrete.toml`).
    pub tracker_policies: Vec<bt_core::TrackerDomainPolicy>,
    /// Lifecycle rules configuration (loaded from `[lifecycle]` in `diskrete.toml`).
    pub lifecycle: bt_core::LifecycleConfig,
    /// Opt-in release updater configuration (loaded from `[updates]` in `diskrete.toml`).
    pub updates: bt_api::UpdateConfig,
}

pub(crate) fn format_lifecycle_toml_section(lc: &bt_core::LifecycleConfig) -> String {
    use std::fmt::Write as _;
    let mut out = format!("\n[lifecycle]\nenabled = {}\n", lc.enabled);
    if let Some(v) = lc.min_free_bytes {
        let _ = writeln!(out, "min_free_bytes = {v}");
    } else {
        out.push_str("# min_free_bytes = 10737418240\n");
    }
    if let Some(v) = lc.resume_free_bytes {
        let _ = writeln!(out, "resume_free_bytes = {v}");
    } else {
        out.push_str("# resume_free_bytes = 21474836480\n");
    }
    if let Some(ref t) = lc.unregistered_tag {
        let escaped = t.replace('\\', "\\\\").replace('"', "\\\"");
        let _ = writeln!(out, "unregistered_tag = \"{escaped}\"");
    } else {
        out.push_str("# unregistered_tag = \"unregistered\"\n");
    }
    let _ = writeln!(
        out,
        "unregistered_grace_secs = {}",
        lc.unregistered_grace_secs
    );
    out
}

pub(crate) fn format_updates_toml_section(u: &bt_api::UpdateConfig) -> String {
    use std::fmt::Write as _;
    let normalized = u.normalized();
    let mut out = format!(
        "\n[updates]\nauto_check_enabled = {}\ncheck_interval_hours = {}\n",
        normalized.auto_check_enabled, normalized.check_interval_hours
    );
    if let Some(ref url) = normalized.manifest_url {
        let escaped = url.replace('\\', "\\\\").replace('"', "\\\"");
        let _ = writeln!(out, "manifest_url = \"{escaped}\"");
    } else {
        out.push_str("# manifest_url = \"https://github.com/Rixifer/Diskrete/releases/latest/download/release-manifest.json\"\n");
    }
    out
}

impl core::fmt::Debug for DaemonConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DaemonConfig")
            .field("data_dir", &self.data_dir)
            .field("approved_save_roots", &self.approved_save_roots)
            .field("local_ipc", &self.local_ipc)
            .field("lan_https_bind_ip", &self.lan_https_bind_ip)
            .field("lan_https_port", &self.lan_https_port)
            .field("lan_mdns_hostname", &self.lan_mdns_hostname)
            .field("compartment_policy", &self.compartment_policy)
            .field(
                "remote_password",
                &self.remote_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "allow_standard_remote_delete_files",
                &self.allow_standard_remote_delete_files,
            )
            .field("trusted_proxy_cidrs", &self.trusted_proxy_cidrs)
            .field("trusted_proxy_header", &self.trusted_proxy_header)
            .field("base_url", &self.base_url)
            .field("snapshot_tick_ms", &self.snapshot_tick_ms)
            .field("listen_port", &self.listen_port)
            .field("enable_tcp_listener", &self.enable_tcp_listener)
            .field("enable_utp", &self.enable_utp)
            .field("enable_dht", &self.enable_dht)
            .field("vpn_nat_pmp_enabled", &self.vpn_nat_pmp_enabled)
            .field("vpn_nat_pmp_gateway", &self.vpn_nat_pmp_gateway)
            .field("debug_log_path", &self.debug_log_path)
            .field("debug_log_stderr", &self.debug_log_stderr)
            .field("vault_passphrase_file", &self.vault_passphrase_file)
            .field("role", &self.role)
            .field("require_local_ipc_auth", &self.require_local_ipc_auth)
            .field(
                "bootstrap_admin_token",
                &self.bootstrap_admin_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "bootstrap_desktop_token",
                &self.bootstrap_desktop_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("desktop_token_file", &self.desktop_token_file)
            .field("remote_password_file", &self.remote_password_file)
            .field("no_engine_sandbox", &self.no_engine_sandbox)
            .field("watch_stdin", &self.watch_stdin)
            .field("prefer_persisted_network", &self.prefer_persisted_network)
            .field("enable_qbt_compat", &self.enable_qbt_compat)
            .field("qbt_username", &self.qbt_username)
            .field(
                "qbt_password",
                &self.qbt_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("qbt_password_file", &self.qbt_password_file)
            .field("config_file", &self.config_file)
            .field("tls_cert_file", &self.tls_cert_file)
            .field("tls_key_file", &self.tls_key_file)
            .field("remote_authorities", &self.remote_authorities)
            .field("webhooks_count", &self.webhooks.len())
            .field("tracker_policies_count", &self.tracker_policies.len())
            .field("lifecycle", &self.lifecycle)
            .field("updates", &self.updates)
            .finish_non_exhaustive()
    }
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from(".diskrete"),
            approved_save_roots: Vec::new(),
            session_config: SessionConfig::default(),
            local_ipc: None,
            lan_https_bind_ip: None,
            lan_https_port: 8443,
            lan_mdns_hostname: None,
            compartment_policy: CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            remote_password: None,
            allow_standard_remote_delete_files: false,
            trusted_proxy_cidrs: Vec::new(),
            trusted_proxy_header: TrustedProxyHeader::None,
            base_url: None,
            snapshot_tick_ms: 250,
            listen_port: 0,
            enable_tcp_listener: true,
            enable_utp: true,
            enable_dht: true,
            vpn_nat_pmp_enabled: false,
            vpn_nat_pmp_gateway: None,
            debug_log_path: None,
            debug_log_stderr: false,
            vault_passphrase_file: None,
            role: DiskretedRole::Standalone,
            require_local_ipc_auth: false,
            bootstrap_admin_token: None,
            bootstrap_desktop_token: None,
            desktop_token_file: None,
            remote_password_file: None,
            no_engine_sandbox: false,
            watch_stdin: false,
            prefer_persisted_network: false,
            enable_qbt_compat: false,
            qbt_username: None,
            qbt_password: None,
            qbt_password_file: None,
            config_file: None,
            tls_cert_file: None,
            tls_key_file: None,
            remote_authorities: Vec::new(),
            webhooks: Vec::new(),
            tracker_policies: Vec::new(),
            lifecycle: bt_core::LifecycleConfig::default(),
            updates: bt_api::UpdateConfig::default(),
        }
    }
}

fn parse_persisted_dns_policy(net: &bt_core::NetworkSettingsSnapshot) -> DnsPolicy {
    let endpoints: Vec<String> = net
        .doh_or_dot_endpoints
        .as_deref()
        .unwrap_or("")
        .split([',', '\n', ' '])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    match net
        .dns_policy
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("bound_doh") if !endpoints.is_empty() => DnsPolicy::BoundDoH { endpoints },
        Some("bound_dot") if !endpoints.is_empty() => DnsPolicy::BoundDoT { endpoints },
        Some("proxy_remote_only") => DnsPolicy::ProxyRemoteOnly,
        _ => DnsPolicy::InterfaceDnsOnly,
    }
}

/// Reconstructs a [`CompartmentPolicy`] from persisted `network_settings` in `state.db`.
#[must_use]
pub fn compartment_policy_from_persisted(
    net: &bt_core::NetworkSettingsSnapshot,
) -> Option<CompartmentPolicy> {
    let mode = net.compartment_mode.as_deref()?.trim().to_ascii_lowercase();
    let address_family = match net
        .address_family
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("ipv4_only" | "ipv4") => AddressFamilyPolicy::Ipv4Only,
        Some("ipv6_only" | "ipv6") => AddressFamilyPolicy::Ipv6Only,
        _ => AddressFamilyPolicy::AutoFromInterface,
    };
    let dns_policy = parse_persisted_dns_policy(net);

    match mode.as_str() {
        "unconfigured" => Some(CompartmentPolicy::Unconfigured),
        "clearnet" => Some(CompartmentPolicy::Clearnet { dns_policy }),
        "vpn_interface" | "vpn" => {
            let if_name = net
                .vpn_interface_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())?
                .to_owned();
            Some(CompartmentPolicy::VpnInterface {
                if_name,
                address_family,
                strict_kill_switch: true,
                suppress_v6_if_v4_only: net.suppress_v6_if_v4_only.unwrap_or(true),
                dns_policy,
            })
        }
        "socks5_proxy" | "socks5" => {
            let host = net
                .socks5_host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())?
                .to_owned();
            let port = net.socks5_port.filter(|&p| p > 0)?;
            let udp_mode = if net.socks5_udp_associate.unwrap_or(true) {
                ProxyUdpMode::Socks5UdpAssociate
            } else {
                ProxyUdpMode::Disabled
            };
            let bind_interface = net
                .socks5_bind_interface
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            Some(CompartmentPolicy::Proxy {
                kind: ProxyKind::Socks5,
                host,
                port,
                auth: None,
                proxy_hostnames: net.socks5_proxy_hostnames.unwrap_or(true),
                udp_mode,
                bind_interface,
            })
        }
        "i2p_sam" | "i2p" => {
            let sam_endpoint = net
                .i2p_sam_endpoint
                .as_deref()
                .unwrap_or("127.0.0.1:7656")
                .trim()
                .parse::<SocketAddr>()
                .ok()?;
            Some(CompartmentPolicy::I2pSam { sam_endpoint })
        }
        _ => None,
    }
}

fn dns_policy_snapshot_fields(dns: &DnsPolicy) -> (String, Option<String>) {
    match dns {
        DnsPolicy::BoundDoH { endpoints } => ("bound_doh".to_owned(), Some(endpoints.join(","))),
        DnsPolicy::BoundDoT { endpoints } => ("bound_dot".to_owned(), Some(endpoints.join(","))),
        DnsPolicy::InterfaceDnsOnly => ("interface_dns_only".to_owned(), None),
        DnsPolicy::ProxyRemoteOnly => ("proxy_remote_only".to_owned(), None),
    }
}

const fn address_family_snapshot_str(af: AddressFamilyPolicy) -> &'static str {
    match af {
        AddressFamilyPolicy::AutoFromInterface => "auto",
        AddressFamilyPolicy::Ipv4Only => "ipv4_only",
        AddressFamilyPolicy::Ipv6Only => "ipv6_only",
    }
}

/// Builds a [`bt_core::NetworkSettingsSnapshot`] patch representing the active
/// launch `DaemonConfig` compartment policy and listener/NAT-PMP overrides.
#[must_use]
pub fn network_settings_snapshot_from_daemon_config(
    cfg: &DaemonConfig,
) -> bt_core::NetworkSettingsSnapshot {
    let mut snap = bt_core::NetworkSettingsSnapshot {
        listen_port: Some(cfg.listen_port),
        enable_tcp_listener: Some(cfg.enable_tcp_listener),
        enable_utp: Some(cfg.enable_utp),
        enable_dht: Some(cfg.enable_dht),
        vpn_nat_pmp_enabled: Some(cfg.vpn_nat_pmp_enabled),
        vpn_nat_pmp_gateway: Some(
            cfg.vpn_nat_pmp_gateway
                .map_or_else(String::new, |ip| ip.to_string()),
        ),
        ..bt_core::NetworkSettingsSnapshot::default()
    };

    match &cfg.compartment_policy {
        CompartmentPolicy::Unconfigured => {
            snap.compartment_mode = Some("unconfigured".to_owned());
        }
        CompartmentPolicy::Clearnet { dns_policy } => {
            snap.compartment_mode = Some("clearnet".to_owned());
            let (dns_mode, endpoints) = dns_policy_snapshot_fields(dns_policy);
            snap.dns_policy = Some(dns_mode);
            snap.doh_or_dot_endpoints = endpoints;
        }
        CompartmentPolicy::VpnInterface {
            if_name,
            address_family,
            strict_kill_switch,
            suppress_v6_if_v4_only,
            dns_policy,
        } => {
            snap.compartment_mode = Some("vpn_interface".to_owned());
            snap.vpn_interface_name = Some(if_name.clone());
            snap.address_family = Some(address_family_snapshot_str(*address_family).to_owned());
            snap.strict_kill_switch = Some(*strict_kill_switch);
            snap.suppress_v6_if_v4_only = Some(*suppress_v6_if_v4_only);
            let (dns_mode, endpoints) = dns_policy_snapshot_fields(dns_policy);
            snap.dns_policy = Some(dns_mode);
            snap.doh_or_dot_endpoints = endpoints;
        }
        CompartmentPolicy::Proxy {
            kind,
            host,
            port,
            proxy_hostnames,
            udp_mode,
            bind_interface,
            ..
        } => {
            snap.compartment_mode = Some(match kind {
                ProxyKind::Socks5 => "socks5_proxy".to_owned(),
                ProxyKind::HttpConnect => "http_connect".to_owned(),
            });
            snap.socks5_host = Some(host.clone());
            snap.socks5_port = Some(*port);
            snap.socks5_proxy_hostnames = Some(*proxy_hostnames);
            snap.socks5_udp_associate = Some(matches!(udp_mode, ProxyUdpMode::Socks5UdpAssociate));
            snap.socks5_bind_interface = bind_interface.clone();
        }
        CompartmentPolicy::I2pSam { sam_endpoint } => {
            snap.compartment_mode = Some("i2p_sam".to_owned());
            snap.i2p_sam_endpoint = Some(sam_endpoint.to_string());
        }
    }

    snap
}
