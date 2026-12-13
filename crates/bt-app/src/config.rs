//! Secret-free declarative `diskrete.toml` parser, serializer, and GitOps validator (`bt-app`).
//!
//! Refuses any inline secrets (passwords, bearer tokens, API keys, passkeys, private keys, or URL
//! userinfo/query secrets) and refuses unknown keys/sections so configuration drifts fail closed.

use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use bt_api::{OverlayAuthority, TrustedProxyHeader};
use bt_core::{HookEvent, WebhookConfig, WebhookRouteMode, WebhookTemplate};
use bt_net::{AddressFamilyPolicy, CompartmentPolicy, DnsPolicy, ProxyKind, ProxyUdpMode};
use serde::{Deserialize, Serialize};

use crate::daemon::{
    DaemonConfig, format_lifecycle_toml_section, format_updates_toml_section, parse_dns_policy_arg,
    parse_host_port_endpoint, write_owner_only_blob,
};

/// Maximum `diskrete.toml` byte length accepted (`256 KiB`).
pub const MAX_CONFIG_BYTES: usize = 256 * 1024;
/// Maximum `diskrete.toml` logical line count (`4096`).
pub const MAX_CONFIG_LINES: usize = 4096;

const FORBIDDEN_SECRET_KEYS: &[&str] = &[
    "password",
    "remote_password",
    "qbt_password",
    "token",
    "bearer_token",
    "auth_token",
    "api_key",
    "apikey",
    "secret",
    "passkey",
    "private_key",
    "signing_key",
    "webhook_token",
    "cookie",
    "passphrase",
];

#[derive(Clone, Debug, PartialEq)]
enum TomlVal {
    Str(String),
    Bool(bool),
    Int(i64),
    Float(f64),
    StrArray(Vec<String>),
}

/// `[daemon]` section of `diskrete.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonSection {
    pub data_dir: Option<PathBuf>,
    pub approved_save_roots: Vec<PathBuf>,
    pub allow_standard_remote_delete_files: Option<bool>,
    pub require_local_ipc_auth: Option<bool>,
    pub prefer_persisted_network: Option<bool>,
    pub listen_port: Option<u16>,
    pub enable_tcp_listener: Option<bool>,
    pub enable_utp: Option<bool>,
    pub enable_dht: Option<bool>,
    pub debug_log_path: Option<PathBuf>,
    pub debug_log_stderr: Option<bool>,
}

/// `[network]` section of `diskrete.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkSection {
    pub compartment: Option<String>,
    pub vpn_interface: Option<String>,
    pub socks5_endpoint: Option<String>,
    pub i2p_sam_endpoint: Option<String>,
    pub dns_policy: Option<String>,
    pub dns_endpoints: Vec<String>,
    pub vpn_nat_pmp_enabled: Option<bool>,
    pub vpn_nat_pmp_gateway: Option<IpAddr>,
}

/// `[lan_https]` section of `diskrete.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanHttpsSection {
    pub bind_ip: Option<IpAddr>,
    pub port: Option<u16>,
    pub mdns_hostname: Option<String>,
    pub tls_cert_file: Option<PathBuf>,
    pub tls_key_file: Option<PathBuf>,
    pub base_url: Option<String>,
    pub trusted_proxy_cidrs: Vec<String>,
    pub trusted_proxy_header: Option<TrustedProxyHeader>,
    pub remote_authorities: Vec<String>,
}

/// `[qbt_compat]` section of `diskrete.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QbtCompatSection {
    pub enable: Option<bool>,
    pub username: Option<String>,
}

/// Validated secret-free declarative Diskrete configuration (`diskrete.toml`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DeclarativeConfig {
    pub daemon: DaemonSection,
    pub network: NetworkSection,
    pub lan_https: LanHttpsSection,
    pub qbt_compat: QbtCompatSection,
    pub webhooks: Vec<WebhookConfig>,
    pub tracker_policies: Vec<bt_core::TrackerDomainPolicy>,
    #[serde(default)]
    pub lifecycle: bt_core::LifecycleConfig,
    #[serde(default)]
    pub updates: bt_api::UpdateConfig,
}

impl DeclarativeConfig {
    /// Parses and validates a strict secret-free `diskrete.toml` string.
    pub fn from_toml_str(input: &str) -> Result<Self, String> {
        if input.len() > MAX_CONFIG_BYTES {
            return Err(format!(
                "config exceeds maximum size of {MAX_CONFIG_BYTES} bytes"
            ));
        }

        let statements = parse_toml_statements(input)?;
        let mut out = Self::default();
        let mut section = String::new();
        let mut active_webhook: Option<WebhookDraft> = None;
        let mut active_tracker_policy: Option<TrackerPolicyDraft> = None;

        for stmt in statements {
            match stmt {
                TomlStmt::Table(name) => {
                    flush_webhook(&mut active_webhook, &mut out.webhooks)?;
                    flush_tracker_policy(&mut active_tracker_policy, &mut out.tracker_policies)?;
                    if !matches!(
                        name.as_str(),
                        "daemon" | "network" | "lan_https" | "qbt_compat" | "lifecycle" | "updates"
                    ) {
                        return Err(format!("unknown diskrete.toml section '[{name}]'"));
                    }
                    section = name;
                }
                TomlStmt::ArrayTable(name) => {
                    flush_webhook(&mut active_webhook, &mut out.webhooks)?;
                    flush_tracker_policy(&mut active_tracker_policy, &mut out.tracker_policies)?;
                    match name.as_str() {
                        "webhooks" => {
                            section = "webhooks".to_owned();
                            active_webhook = Some(WebhookDraft::default());
                        }
                        "tracker_policies" => {
                            section = "tracker_policies".to_owned();
                            active_tracker_policy = Some(TrackerPolicyDraft::default());
                        }
                        _ => {
                            return Err(format!("unknown diskrete.toml array table '[[{name}]]'"));
                        }
                    }
                }
                TomlStmt::Assign { line_no, key, val } => {
                    reject_secret_key(&key, line_no)?;
                    match section.as_str() {
                        "" => {
                            return Err(format!(
                                "line {line_no}: top-level key '{key}' must appear inside a [section]"
                            ));
                        }
                        "daemon" => apply_daemon_key(&mut out.daemon, &key, val, line_no)?,
                        "network" => apply_network_key(&mut out.network, &key, val, line_no)?,
                        "lan_https" => {
                            apply_lan_https_key(&mut out.lan_https, &key, val, line_no)?;
                        }
                        "qbt_compat" => apply_qbt_key(&mut out.qbt_compat, &key, val, line_no)?,
                        "lifecycle" => apply_lifecycle_key(&mut out.lifecycle, &key, val, line_no)?,
                        "updates" => apply_updates_key(&mut out.updates, &key, val, line_no)?,
                        "webhooks" => {
                            let Some(ref mut draft) = active_webhook else {
                                return Err(format!("line {line_no}: missing [[webhooks]] header"));
                            };
                            apply_webhook_key(draft, &key, val, line_no)?;
                        }
                        "tracker_policies" => {
                            let Some(ref mut draft) = active_tracker_policy else {
                                return Err(format!(
                                    "line {line_no}: missing [[tracker_policies]] header"
                                ));
                            };
                            apply_tracker_policy_key(draft, &key, val, line_no)?;
                        }
                        other => {
                            return Err(format!("unknown section '{other}'"));
                        }
                    }
                }
            }
        }
        flush_webhook(&mut active_webhook, &mut out.webhooks)?;
        flush_tracker_policy(&mut active_tracker_policy, &mut out.tracker_policies)?;
        out.lifecycle = out
            .lifecycle
            .validate_and_normalize()
            .map_err(|e| e.to_string())?;
        out.updates = crate::updater::validate_and_normalize_update_config(out.updates)?;
        out.validate()?;
        Ok(out)
    }

    /// Reads and validates a bounded `diskrete.toml` file from disk.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("failed reading config '{}': {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!("config path '{}' is not a file", path.display()));
        }
        if meta.len() > u64::try_from(MAX_CONFIG_BYTES).unwrap_or(u64::MAX) {
            return Err(format!(
                "config file '{}' exceeds {MAX_CONFIG_BYTES} bytes",
                path.display()
            ));
        }
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("failed reading config '{}': {e}", path.display()))?;
        Self::from_toml_str(&text)
    }

    /// Validates cross-field invariants (paired TLS paths, URL hygiene, overlay authorities, webhooks).
    pub fn validate(&self) -> Result<(), String> {
        if self.lan_https.tls_cert_file.is_some() ^ self.lan_https.tls_key_file.is_some() {
            return Err(
                "[lan_https] requires BOTH tls_cert_file and tls_key_file when using custom TLS"
                    .to_owned(),
            );
        }
        if let Some(ref base) = self.lan_https.base_url {
            reject_url_userinfo(base, "lan_https.base_url")?;
            if base.contains(['?', '#']) {
                return Err(
                    "lan_https.base_url must not contain query parameters or fragments".to_owned(),
                );
            }
        }
        for spec in &self.lan_https.remote_authorities {
            OverlayAuthority::parse(spec).map_err(|e| format!("remote_authorities: {e}"))?;
        }
        for ep in &self.network.dns_endpoints {
            reject_url_userinfo(ep, "network.dns_endpoints")?;
            reject_url_query_secrets(ep, "network.dns_endpoints")?;
        }
        if let Some(ref raw_policy) = self.network.dns_policy {
            let parsed_dns = parse_dns_policy_arg(raw_policy, &self.network.dns_endpoints)?;
            if let DnsPolicy::BoundDoH { ref endpoints } | DnsPolicy::BoundDoT { ref endpoints } =
                parsed_dns
            {
                for ep in endpoints {
                    reject_url_userinfo(ep, "network.dns_policy")?;
                    reject_url_query_secrets(ep, "network.dns_policy")?;
                }
            }
        }
        if let Some(ref manifest_url) = self.updates.manifest_url {
            reject_url_userinfo(manifest_url, "updates.manifest_url")?;
            reject_url_query_secrets(manifest_url, "updates.manifest_url")?;
        }
        let _ = self.resolve_compartment_policy()?;
        if self.webhooks.len() > bt_core::MAX_WEBHOOKS {
            return Err(format!(
                "too many [[webhooks]] entries ({} > {})",
                self.webhooks.len(),
                bt_core::MAX_WEBHOOKS
            ));
        }
        for wh in &self.webhooks {
            wh.validate().map_err(|e| e.to_string())?;
        }
        if self.tracker_policies.len() > bt_core::MAX_TRACKER_DOMAIN_POLICIES {
            return Err(format!(
                "too many [[tracker_policies]] entries ({} > {})",
                self.tracker_policies.len(),
                bt_core::MAX_TRACKER_DOMAIN_POLICIES
            ));
        }
        for pol in &self.tracker_policies {
            let _ =
                bt_core::normalize_tracker_domain_policy(pol.clone()).map_err(|e| e.to_string())?;
        }
        let _ = self
            .lifecycle
            .clone()
            .validate_and_normalize()
            .map_err(|e| e.to_string())?;
        let _ = crate::updater::validate_and_normalize_update_config(self.updates.clone())?;
        Ok(())
    }

    /// Resolves the `[network]` section into a validated [`CompartmentPolicy`] (if set).
    pub fn resolve_compartment_policy(&self) -> Result<Option<CompartmentPolicy>, String> {
        let has_net = self.network.compartment.is_some()
            || self.network.vpn_interface.is_some()
            || self.network.socks5_endpoint.is_some()
            || self.network.i2p_sam_endpoint.is_some()
            || self.network.dns_policy.is_some()
            || !self.network.dns_endpoints.is_empty();
        if !has_net {
            return Ok(None);
        }

        let dns_policy = match self.network.dns_policy.as_deref() {
            Some(raw) => parse_dns_policy_arg(raw, &self.network.dns_endpoints)?,
            None => DnsPolicy::InterfaceDnsOnly,
        };
        let mode = match self.network.compartment.as_deref() {
            Some(m) => m.trim().to_ascii_lowercase(),
            None if self.network.vpn_interface.is_some() => "vpn_interface".to_owned(),
            None if self.network.socks5_endpoint.is_some() => "socks5_proxy".to_owned(),
            None if self.network.i2p_sam_endpoint.is_some() => "i2p_sam".to_owned(),
            None => "clearnet".to_owned(),
        };
        match mode.as_str() {
            "clearnet" => Ok(Some(CompartmentPolicy::Clearnet { dns_policy })),
            "vpn_interface" | "vpn" => {
                let if_name = self
                    .network
                    .vpn_interface
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or(
                        "[network] vpn_interface is required when compartment = \"vpn_interface\"",
                    )?
                    .to_owned();
                Ok(Some(CompartmentPolicy::VpnInterface {
                    if_name,
                    address_family: AddressFamilyPolicy::AutoFromInterface,
                    strict_kill_switch: true,
                    suppress_v6_if_v4_only: true,
                    dns_policy,
                }))
            }
            "socks5_proxy" | "socks5" => {
                let ep = self.network.socks5_endpoint.as_deref().ok_or(
                    "[network] socks5_endpoint is required when compartment = \"socks5_proxy\"",
                )?;
                let (host, port) = parse_host_port_endpoint(ep)?;
                Ok(Some(CompartmentPolicy::Proxy {
                    kind: ProxyKind::Socks5,
                    host,
                    port,
                    auth: None,
                    proxy_hostnames: true,
                    udp_mode: ProxyUdpMode::Socks5UdpAssociate,
                    bind_interface: self
                        .network
                        .vpn_interface
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                }))
            }
            "i2p_sam" | "i2p" => {
                let raw = self
                    .network
                    .i2p_sam_endpoint
                    .as_deref()
                    .unwrap_or("127.0.0.1:7656");
                let sam_endpoint: SocketAddr = raw
                    .trim()
                    .parse()
                    .map_err(|_| "[network] invalid i2p_sam_endpoint (expected ip:port)")?;
                Ok(Some(CompartmentPolicy::I2pSam { sam_endpoint }))
            }
            "unconfigured" => Ok(Some(CompartmentPolicy::Unconfigured)),
            other => Err(format!(
                "unknown [network] compartment '{other}' (expected clearnet, vpn_interface, socks5_proxy, i2p_sam, or unconfigured)"
            )),
        }
    }

    /// Applies this validated declarative config onto `cfg` (CLI flags applied afterwards override it).
    pub fn apply_to_daemon_config(&self, cfg: &mut DaemonConfig) -> Result<(), String> {
        self.validate()?;
        if let Some(ref data_dir) = self.daemon.data_dir {
            cfg.data_dir = data_dir.clone();
        }
        if !self.daemon.approved_save_roots.is_empty() {
            cfg.approved_save_roots = self.daemon.approved_save_roots.clone();
        }
        if let Some(v) = self.daemon.allow_standard_remote_delete_files {
            cfg.allow_standard_remote_delete_files = v;
        }
        if let Some(v) = self.daemon.require_local_ipc_auth {
            cfg.require_local_ipc_auth = v;
        }
        if let Some(v) = self.daemon.prefer_persisted_network {
            cfg.prefer_persisted_network = v;
        }
        if let Some(p) = self.daemon.listen_port {
            cfg.listen_port = p;
        }
        if let Some(v) = self.daemon.enable_tcp_listener {
            cfg.enable_tcp_listener = v;
        }
        if let Some(v) = self.daemon.enable_utp {
            cfg.enable_utp = v;
        }
        if let Some(v) = self.daemon.enable_dht {
            cfg.enable_dht = v;
        }
        if let Some(ref path) = self.daemon.debug_log_path {
            cfg.debug_log_path = Some(path.clone());
        }
        if let Some(v) = self.daemon.debug_log_stderr {
            cfg.debug_log_stderr = v;
        }

        if let Some(policy) = self.resolve_compartment_policy()? {
            cfg.compartment_policy = policy;
        }
        if let Some(v) = self.network.vpn_nat_pmp_enabled {
            cfg.vpn_nat_pmp_enabled = v;
        }
        if let Some(gw) = self.network.vpn_nat_pmp_gateway {
            cfg.vpn_nat_pmp_gateway = Some(gw);
        }

        if let Some(ip) = self.lan_https.bind_ip {
            cfg.lan_https_bind_ip = Some(ip);
        }
        if let Some(port) = self.lan_https.port {
            cfg.lan_https_port = port;
        }
        if let Some(ref mdns) = self.lan_https.mdns_hostname {
            cfg.lan_mdns_hostname = Some(mdns.clone());
        }
        if let Some(ref cert) = self.lan_https.tls_cert_file {
            cfg.tls_cert_file = Some(cert.clone());
        }
        if let Some(ref key) = self.lan_https.tls_key_file {
            cfg.tls_key_file = Some(key.clone());
        }
        if let Some(ref base) = self.lan_https.base_url {
            cfg.base_url = Some(base.clone());
        }
        if !self.lan_https.trusted_proxy_cidrs.is_empty() {
            cfg.trusted_proxy_cidrs = self.lan_https.trusted_proxy_cidrs.clone();
        }
        if let Some(hdr) = self.lan_https.trusted_proxy_header {
            cfg.trusted_proxy_header = hdr;
        }
        if !self.lan_https.remote_authorities.is_empty() {
            let mut overlays = Vec::with_capacity(self.lan_https.remote_authorities.len());
            for spec in &self.lan_https.remote_authorities {
                overlays.push(OverlayAuthority::parse(spec).map_err(|e| e.to_string())?);
            }
            cfg.remote_authorities = overlays;
        }

        if let Some(v) = self.qbt_compat.enable {
            cfg.enable_qbt_compat = v;
        }
        if let Some(ref u) = self.qbt_compat.username {
            cfg.qbt_username = Some(u.clone());
        }
        if !self.webhooks.is_empty() {
            cfg.webhooks = self.webhooks.clone();
        }
        if !self.tracker_policies.is_empty() {
            cfg.tracker_policies = self.tracker_policies.clone();
        }
        cfg.lifecycle = self
            .lifecycle
            .clone()
            .validate_and_normalize()
            .map_err(|e| e.to_string())?;
        cfg.updates = crate::updater::validate_and_normalize_update_config(self.updates.clone())?;
        Ok(())
    }

    /// Renders a clean, secret-free `diskrete.toml` representation safe for GitOps.
    #[must_use]
    pub fn to_toml_string(&self) -> String {
        let mut out = String::from(
            "# Diskrete declarative configuration (secret-free — passwords and webhook tokens live in the 0600 SecretVault)\n\n",
        );

        out.push_str("[daemon]\n");
        if let Some(ref data_dir) = self.daemon.data_dir {
            let _ = writeln!(out, "data_dir = {}", quote_toml_path(data_dir));
        }
        if !self.daemon.approved_save_roots.is_empty() {
            let items: Vec<String> = self
                .daemon
                .approved_save_roots
                .iter()
                .map(|p| quote_toml_str(&p.to_string_lossy()))
                .collect();
            let _ = writeln!(out, "approved_save_roots = [{}]", items.join(", "));
        }
        if let Some(v) = self.daemon.allow_standard_remote_delete_files {
            let _ = writeln!(out, "allow_standard_remote_delete_files = {v}");
        }
        if let Some(v) = self.daemon.require_local_ipc_auth {
            let _ = writeln!(out, "require_local_ipc_auth = {v}");
        }
        if let Some(v) = self.daemon.prefer_persisted_network {
            let _ = writeln!(out, "prefer_persisted_network = {v}");
        }
        if let Some(p) = self.daemon.listen_port {
            let _ = writeln!(out, "listen_port = {p}");
        }
        if let Some(v) = self.daemon.enable_tcp_listener {
            let _ = writeln!(out, "enable_tcp_listener = {v}");
        }
        if let Some(v) = self.daemon.enable_utp {
            let _ = writeln!(out, "enable_utp = {v}");
        }
        if let Some(v) = self.daemon.enable_dht {
            let _ = writeln!(out, "enable_dht = {v}");
        }
        if let Some(ref p) = self.daemon.debug_log_path {
            let _ = writeln!(out, "debug_log_path = {}", quote_toml_path(p));
        }
        if let Some(v) = self.daemon.debug_log_stderr {
            let _ = writeln!(out, "debug_log_stderr = {v}");
        }

        out.push_str("\n[network]\n");
        if let Some(ref comp) = self.network.compartment {
            let _ = writeln!(out, "compartment = {}", quote_toml_str(comp));
        }
        if let Some(ref iface) = self.network.vpn_interface {
            let _ = writeln!(out, "vpn_interface = {}", quote_toml_str(iface));
        }
        if let Some(ref ep) = self.network.socks5_endpoint {
            let _ = writeln!(out, "socks5_endpoint = {}", quote_toml_str(ep));
        }
        if let Some(ref ep) = self.network.i2p_sam_endpoint {
            let _ = writeln!(out, "i2p_sam_endpoint = {}", quote_toml_str(ep));
        }
        if let Some(ref dns) = self.network.dns_policy {
            let _ = writeln!(out, "dns_policy = {}", quote_toml_str(dns));
        }
        if !self.network.dns_endpoints.is_empty() {
            let items: Vec<String> = self
                .network
                .dns_endpoints
                .iter()
                .map(|s| quote_toml_str(s))
                .collect();
            let _ = writeln!(out, "dns_endpoints = [{}]", items.join(", "));
        }
        if let Some(v) = self.network.vpn_nat_pmp_enabled {
            let _ = writeln!(out, "vpn_nat_pmp_enabled = {v}");
        }
        if let Some(gw) = self.network.vpn_nat_pmp_gateway {
            let _ = writeln!(
                out,
                "vpn_nat_pmp_gateway = {}",
                quote_toml_str(&gw.to_string())
            );
        }

        out.push_str("\n[lan_https]\n");
        if let Some(ip) = self.lan_https.bind_ip {
            let _ = writeln!(out, "bind_ip = {}", quote_toml_str(&ip.to_string()));
        }
        if let Some(port) = self.lan_https.port {
            let _ = writeln!(out, "port = {port}");
        }
        if let Some(ref mdns) = self.lan_https.mdns_hostname {
            let _ = writeln!(out, "mdns_hostname = {}", quote_toml_str(mdns));
        }
        if let Some(ref cert) = self.lan_https.tls_cert_file {
            let _ = writeln!(out, "tls_cert_file = {}", quote_toml_path(cert));
        }
        if let Some(ref key) = self.lan_https.tls_key_file {
            let _ = writeln!(out, "tls_key_file = {}", quote_toml_path(key));
        }
        if let Some(ref base) = self.lan_https.base_url {
            let _ = writeln!(out, "base_url = {}", quote_toml_str(base));
        }
        if !self.lan_https.trusted_proxy_cidrs.is_empty() {
            let items: Vec<String> = self
                .lan_https
                .trusted_proxy_cidrs
                .iter()
                .map(|s| quote_toml_str(s))
                .collect();
            let _ = writeln!(out, "trusted_proxy_cidrs = [{}]", items.join(", "));
        }
        if let Some(hdr) = self.lan_https.trusted_proxy_header {
            let hdr_str = match hdr {
                TrustedProxyHeader::None => "none",
                TrustedProxyHeader::XForwardedFor => "x_forwarded_for",
                TrustedProxyHeader::XRealIp => "x_real_ip",
                TrustedProxyHeader::Forwarded => "forwarded",
            };
            let _ = writeln!(out, "trusted_proxy_header = {}", quote_toml_str(hdr_str));
        }
        if !self.lan_https.remote_authorities.is_empty() {
            let items: Vec<String> = self
                .lan_https
                .remote_authorities
                .iter()
                .map(|s| quote_toml_str(s))
                .collect();
            let _ = writeln!(out, "remote_authorities = [{}]", items.join(", "));
        }

        out.push_str("\n[qbt_compat]\n");
        if let Some(enable) = self.qbt_compat.enable {
            let _ = writeln!(out, "enable = {enable}");
        }
        if let Some(ref user) = self.qbt_compat.username {
            let _ = writeln!(out, "username = {}", quote_toml_str(user));
        }

        out.push_str(&format_lifecycle_toml_section(&self.lifecycle));
        out.push_str(&format_updates_toml_section(&self.updates));

        for wh in &self.webhooks {
            out.push_str("\n[[webhooks]]\n");
            let _ = writeln!(out, "name = {}", quote_toml_str(&wh.name));
            let tpl = match wh.template {
                WebhookTemplate::Jellyfin => "jellyfin",
                WebhookTemplate::Emby => "emby",
                WebhookTemplate::Plex => "plex",
                WebhookTemplate::Ntfy => "ntfy",
                WebhookTemplate::Gotify => "gotify",
                WebhookTemplate::Apprise => "apprise",
                WebhookTemplate::GenericJson => "generic_json",
            };
            let _ = writeln!(out, "template = {}", quote_toml_str(tpl));
            let _ = writeln!(out, "url = {}", quote_toml_str(&wh.url));
            let route = match wh.route {
                WebhookRouteMode::LanDirect => "lan_direct",
                WebhookRouteMode::Compartment => "compartment",
            };
            let _ = writeln!(out, "route = {}", quote_toml_str(route));
            let evs: Vec<String> = wh
                .events
                .iter()
                .map(|ev| {
                    let s = match ev {
                        HookEvent::TorrentAdded => "torrent_added",
                        HookEvent::TorrentCompleted => "torrent_completed",
                        HookEvent::TorrentRemoved => "torrent_removed",
                        HookEvent::MetadataReceived => "metadata_received",
                    };
                    quote_toml_str(s)
                })
                .collect();
            let _ = writeln!(out, "events = [{}]", evs.join(", "));
            if let Some(ref key) = wh.secret_vault_key {
                let _ = writeln!(out, "secret_vault_key = {}", quote_toml_str(key));
            }
            if let Some(ref sec) = wh.plex_section_id {
                let _ = writeln!(out, "plex_section_id = {}", quote_toml_str(sec));
            }
            let _ = writeln!(out, "enabled = {}", wh.enabled);
            let _ = writeln!(out, "timeout_ms = {}", wh.timeout_ms);
        }

        for pol in &self.tracker_policies {
            out.push_str("\n[[tracker_policies]]\n");
            let _ = writeln!(out, "domain = {}", quote_toml_str(&pol.domain));
            if let Some(ref sl) = pol.share_limit {
                if let Some(r) = sl.max_ratio {
                    let _ = writeln!(out, "max_ratio = {r}");
                }
                if let Some(ms) = sl.max_seeding_time_ms {
                    let _ = writeln!(out, "max_seeding_time_ms = {ms}");
                }
                if let Some(ms) = sl.max_inactive_seeding_time_ms {
                    let _ = writeln!(out, "max_inactive_seeding_time_ms = {ms}");
                }
                let mode = match sl.mode {
                    bt_core::ShareLimitMode::MatchAny => "match_any",
                    bt_core::ShareLimitMode::MatchAll => "match_all",
                };
                let action = match sl.action {
                    bt_core::ShareLimitAction::Pause => "pause",
                    bt_core::ShareLimitAction::Remove => "remove",
                };
                let _ = writeln!(out, "mode = {}", quote_toml_str(mode));
                let _ = writeln!(out, "action = {}", quote_toml_str(action));
            }
            if let Some(dl) = pol.download_limit_bps {
                let _ = writeln!(out, "download_limit_bps = {dl}");
            }
            if let Some(ul) = pol.upload_limit_bps {
                let _ = writeln!(out, "upload_limit_bps = {ul}");
            }
        }

        out
    }

    /// Crash-safely writes this secret-free config atomically with owner-only `0600` permissions.
    pub fn write_to_file(&self, path: &Path) -> Result<(), String> {
        self.validate()?;
        let body = self.to_toml_string();
        write_owner_only_blob(path, body.as_bytes()).map_err(|e| e.to_string())
    }
}

fn quote_toml_path(path: &Path) -> String {
    quote_toml_str(&path.to_string_lossy())
}

fn quote_toml_str(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().saturating_add(4));
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn reject_secret_key(key: &str, line_no: usize) -> Result<(), String> {
    let lower = key.trim().to_ascii_lowercase();
    if FORBIDDEN_SECRET_KEYS.iter().any(|k| *k == lower) {
        return Err(format!(
            "line {line_no}: inline secret key '{key}' is forbidden in diskrete.toml; store secrets via `diskrete-ctl init`, SecretVault, `--*-file`, or CREDENTIALS_DIRECTORY"
        ));
    }
    Ok(())
}

fn reject_url_userinfo(url: &str, field: &str) -> Result<(), String> {
    if let Some((_, rest)) = url.split_once("://") {
        let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        if rest.get(..auth_end).unwrap_or("").contains('@') {
            return Err(format!(
                "{field} URL must not contain embedded userinfo credentials ('@')"
            ));
        }
    }
    Ok(())
}

fn reject_url_query_secrets(url: &str, field: &str) -> Result<(), String> {
    const FORBIDDEN_QUERY_SECRETS: &[&str] = &[
        "token",
        "api_key",
        "apikey",
        "key",
        "secret",
        "passkey",
        "password",
        "passwd",
        "auth",
        "access_token",
        "auth_token",
        "client_secret",
        "webhook_secret",
        "session",
        "sid",
    ];
    let without_frag = url.split('#').next().unwrap_or(url);
    let Some((_, query)) = without_frag.split_once('?') else {
        return Ok(());
    };
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let raw_key = pair.split_once('=').map_or(pair, |(k, _)| k).trim();
        let lower = raw_key.to_ascii_lowercase();
        let normalized = lower.replace('-', "_");
        if FORBIDDEN_QUERY_SECRETS
            .iter()
            .any(|&f| normalized == f || normalized.ends_with(&format!("_{f}")))
        {
            return Err(format!(
                "{field} URL must not contain inline secret query parameter '{raw_key}'"
            ));
        }
    }
    Ok(())
}

enum TomlStmt {
    Table(String),
    ArrayTable(String),
    Assign {
        line_no: usize,
        key: String,
        val: TomlVal,
    },
}

fn parse_toml_statements(input: &str) -> Result<Vec<TomlStmt>, String> {
    let mut stmts = Vec::new();
    let lines: Vec<&str> = input.lines().collect();
    if lines.len() > MAX_CONFIG_LINES {
        return Err(format!(
            "config exceeds maximum line count ({MAX_CONFIG_LINES})"
        ));
    }

    let mut idx = 0_usize;
    while idx < lines.len() {
        let raw_line = lines.get(idx).copied().unwrap_or("");
        let line_no = idx.saturating_add(1);
        let cleaned = strip_toml_comment(raw_line)?.trim().to_owned();
        if cleaned.is_empty() {
            idx = idx.saturating_add(1);
            continue;
        }
        if let Some(inner) = cleaned
            .strip_prefix("[[")
            .and_then(|s| s.strip_suffix("]]"))
        {
            let name = inner.trim();
            if name.is_empty() {
                return Err(format!("line {line_no}: empty array table header"));
            }
            stmts.push(TomlStmt::ArrayTable(name.to_owned()));
            idx = idx.saturating_add(1);
            continue;
        }
        if let Some(inner) = cleaned.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let name = inner.trim();
            if name.is_empty() {
                return Err(format!("line {line_no}: empty section header"));
            }
            stmts.push(TomlStmt::Table(name.to_owned()));
            idx = idx.saturating_add(1);
            continue;
        }

        let Some((raw_key, raw_rhs)) = cleaned.split_once('=') else {
            return Err(format!(
                "line {line_no}: expected key = value or [section] header"
            ));
        };
        let key = raw_key.trim().to_owned();
        if key.is_empty() {
            return Err(format!("line {line_no}: empty key name"));
        }
        let mut rhs = raw_rhs.trim().to_owned();
        if rhs.starts_with('[') && !array_has_closing_bracket(&rhs)? {
            loop {
                idx = idx.saturating_add(1);
                let Some(next_raw) = lines.get(idx).copied() else {
                    return Err(format!("line {line_no}: unterminated array literal"));
                };
                let next_stripped = strip_toml_comment(next_raw)?;
                let next_clean = next_stripped.trim();
                if next_clean.is_empty() {
                    continue;
                }
                rhs.push(' ');
                rhs.push_str(next_clean);
                if array_has_closing_bracket(&rhs)? {
                    break;
                }
            }
        }
        let val = parse_toml_value(&rhs, line_no)?;
        stmts.push(TomlStmt::Assign { line_no, key, val });
        idx = idx.saturating_add(1);
    }

    Ok(stmts)
}

fn strip_toml_comment(line: &str) -> Result<String, String> {
    let mut out = String::with_capacity(line.len());
    let mut in_dq = false;
    let mut in_sq = false;
    let mut escaped = false;
    for ch in line.chars() {
        if in_dq {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_dq = false;
            }
            continue;
        }
        if in_sq {
            out.push(ch);
            if ch == '\'' {
                in_sq = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_dq = true;
                out.push(ch);
            }
            '\'' => {
                in_sq = true;
                out.push(ch);
            }
            '#' => break,
            c => out.push(c),
        }
    }
    if in_dq || in_sq {
        return Err("unterminated string literal on config line".to_owned());
    }
    Ok(out)
}

fn array_has_closing_bracket(s: &str) -> Result<bool, String> {
    let mut in_dq = false;
    let mut in_sq = false;
    let mut escaped = false;
    let mut depth = 0_usize;
    for ch in s.chars() {
        if in_dq {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_dq = false;
            }
            continue;
        }
        if in_sq {
            if ch == '\'' {
                in_sq = false;
            }
            continue;
        }
        match ch {
            '"' => in_dq = true,
            '\'' => in_sq = true,
            '[' => depth = depth.saturating_add(1),
            ']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Ok(true);
                }
            }
            _ => {}
        }
    }
    Ok(false)
}

fn parse_toml_value(raw: &str, line_no: usize) -> Result<TomlVal, String> {
    let s = raw.trim();
    if s == "true" {
        return Ok(TomlVal::Bool(true));
    }
    if s == "false" {
        return Ok(TomlVal::Bool(false));
    }
    if s.starts_with('"') {
        return Ok(TomlVal::Str(parse_double_quoted_str(s, line_no)?));
    }
    if s.starts_with('\'') {
        let inner = s
            .strip_prefix('\'')
            .and_then(|v| v.strip_suffix('\''))
            .ok_or_else(|| format!("line {line_no}: unterminated literal string"))?;
        return Ok(TomlVal::Str(inner.to_owned()));
    }
    if s.starts_with('[') {
        let inner = s
            .strip_prefix('[')
            .and_then(|v| v.strip_suffix(']'))
            .ok_or_else(|| format!("line {line_no}: invalid array syntax"))?;
        let items = split_toml_array_elements(inner, line_no)?;
        let mut parsed = Vec::with_capacity(items.len());
        for item in items {
            match parse_toml_value(&item, line_no)? {
                TomlVal::Str(v) => parsed.push(v),
                _ => {
                    return Err(format!(
                        "line {line_no}: array elements must all be strings"
                    ));
                }
            }
        }
        return Ok(TomlVal::StrArray(parsed));
    }
    if let Ok(n) = s.replace('_', "").parse::<i64>() {
        return Ok(TomlVal::Int(n));
    }
    let compact = s.replace('_', "");
    if compact.contains('.')
        && let Ok(f) = compact.parse::<f64>()
        && f.is_finite()
    {
        return Ok(TomlVal::Float(f));
    }
    Err(format!(
        "line {line_no}: invalid TOML value (quote strings with \"...\")"
    ))
}

fn parse_double_quoted_str(s: &str, line_no: usize) -> Result<String, String> {
    let inner = s
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .ok_or_else(|| format!("line {line_no}: invalid quoted string"))?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let esc = chars
            .next()
            .ok_or_else(|| format!("line {line_no}: trailing backslash in string"))?;
        match esc {
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            other => {
                return Err(format!(
                    "line {line_no}: unsupported escape '\\{other}' in TOML string"
                ));
            }
        }
    }
    Ok(out)
}

fn split_toml_array_elements(inner: &str, line_no: usize) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_dq = false;
    let mut in_sq = false;
    let mut escaped = false;
    for ch in inner.chars() {
        if in_dq {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_dq = false;
            }
            continue;
        }
        if in_sq {
            cur.push(ch);
            if ch == '\'' {
                in_sq = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_dq = true;
                cur.push(ch);
            }
            '\'' => {
                in_sq = true;
                cur.push(ch);
            }
            ',' => {
                let item = cur.trim();
                if !item.is_empty() {
                    out.push(item.to_owned());
                }
                cur.clear();
            }
            c => cur.push(c),
        }
    }
    if in_dq || in_sq {
        return Err(format!("line {line_no}: unterminated string in array"));
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        out.push(tail.to_owned());
    }
    Ok(out)
}

fn expect_str(val: TomlVal, key: &str, line_no: usize) -> Result<String, String> {
    match val {
        TomlVal::Str(s) => Ok(s),
        _ => Err(format!("line {line_no}: '{key}' must be a string")),
    }
}

fn expect_bool(val: TomlVal, key: &str, line_no: usize) -> Result<bool, String> {
    match val {
        TomlVal::Bool(b) => Ok(b),
        _ => Err(format!("line {line_no}: '{key}' must be a boolean")),
    }
}

fn expect_u16(val: TomlVal, key: &str, line_no: usize) -> Result<u16, String> {
    match val {
        TomlVal::Int(n) => {
            u16::try_from(n).map_err(|_| format!("line {line_no}: '{key}' out of u16 range"))
        }
        _ => Err(format!("line {line_no}: '{key}' must be an integer")),
    }
}

fn expect_u32(val: TomlVal, key: &str, line_no: usize) -> Result<u32, String> {
    match val {
        TomlVal::Int(n) => {
            u32::try_from(n).map_err(|_| format!("line {line_no}: '{key}' out of u32 range"))
        }
        _ => Err(format!("line {line_no}: '{key}' must be an integer")),
    }
}

fn expect_u64(val: TomlVal, key: &str, line_no: usize) -> Result<u64, String> {
    match val {
        TomlVal::Int(n) => {
            u64::try_from(n).map_err(|_| format!("line {line_no}: '{key}' out of u64 range"))
        }
        _ => Err(format!("line {line_no}: '{key}' must be an integer")),
    }
}

fn expect_f64(val: TomlVal, key: &str, line_no: usize) -> Result<f64, String> {
    match val {
        TomlVal::Float(f) if f.is_finite() && f >= 0.0 => Ok(f),
        TomlVal::Int(n) if n >= 0 => u32::try_from(n)
            .map(f64::from)
            .map_err(|_| format!("line {line_no}: '{key}' out of numeric range")),
        _ => Err(format!(
            "line {line_no}: '{key}' must be a non-negative number"
        )),
    }
}

fn expect_str_array(val: TomlVal, key: &str, line_no: usize) -> Result<Vec<String>, String> {
    match val {
        TomlVal::StrArray(arr) => Ok(arr),
        _ => Err(format!(
            "line {line_no}: '{key}' must be an array of strings"
        )),
    }
}

fn apply_daemon_key(
    sec: &mut DaemonSection,
    key: &str,
    val: TomlVal,
    line_no: usize,
) -> Result<(), String> {
    match key {
        "data_dir" => sec.data_dir = Some(PathBuf::from(expect_str(val, key, line_no)?)),
        "approved_save_roots" => {
            sec.approved_save_roots = expect_str_array(val, key, line_no)?
                .into_iter()
                .map(PathBuf::from)
                .collect();
        }
        "allow_standard_remote_delete_files" => {
            sec.allow_standard_remote_delete_files = Some(expect_bool(val, key, line_no)?);
        }
        "require_local_ipc_auth" => {
            sec.require_local_ipc_auth = Some(expect_bool(val, key, line_no)?);
        }
        "prefer_persisted_network" => {
            sec.prefer_persisted_network = Some(expect_bool(val, key, line_no)?);
        }
        "listen_port" => sec.listen_port = Some(expect_u16(val, key, line_no)?),
        "enable_tcp_listener" => sec.enable_tcp_listener = Some(expect_bool(val, key, line_no)?),
        "enable_utp" => sec.enable_utp = Some(expect_bool(val, key, line_no)?),
        "enable_dht" => sec.enable_dht = Some(expect_bool(val, key, line_no)?),
        "debug_log_path" => {
            sec.debug_log_path = Some(PathBuf::from(expect_str(val, key, line_no)?));
        }
        "debug_log_stderr" => sec.debug_log_stderr = Some(expect_bool(val, key, line_no)?),
        _ => {
            return Err(format!(
                "line {line_no}: unknown key '{key}' in [daemon] section"
            ));
        }
    }
    Ok(())
}

fn apply_network_key(
    sec: &mut NetworkSection,
    key: &str,
    val: TomlVal,
    line_no: usize,
) -> Result<(), String> {
    match key {
        "compartment" | "compartment_mode" => {
            sec.compartment = Some(expect_str(val, key, line_no)?);
        }
        "vpn_interface" => sec.vpn_interface = Some(expect_str(val, key, line_no)?),
        "socks5_endpoint" => sec.socks5_endpoint = Some(expect_str(val, key, line_no)?),
        "i2p_sam_endpoint" => sec.i2p_sam_endpoint = Some(expect_str(val, key, line_no)?),
        "dns_policy" => sec.dns_policy = Some(expect_str(val, key, line_no)?),
        "dns_endpoints" => sec.dns_endpoints = expect_str_array(val, key, line_no)?,
        "vpn_nat_pmp_enabled" => sec.vpn_nat_pmp_enabled = Some(expect_bool(val, key, line_no)?),
        "vpn_nat_pmp_gateway" => {
            let s = expect_str(val, key, line_no)?;
            let ip: IpAddr = s
                .trim()
                .parse()
                .map_err(|e| format!("line {line_no}: invalid vpn_nat_pmp_gateway: {e}"))?;
            sec.vpn_nat_pmp_gateway = Some(ip);
        }
        _ => {
            return Err(format!(
                "line {line_no}: unknown key '{key}' in [network] section"
            ));
        }
    }
    Ok(())
}

fn apply_lan_https_key(
    sec: &mut LanHttpsSection,
    key: &str,
    val: TomlVal,
    line_no: usize,
) -> Result<(), String> {
    match key {
        "bind_ip" => {
            let s = expect_str(val, key, line_no)?;
            let ip: IpAddr = s
                .trim()
                .parse()
                .map_err(|e| format!("line {line_no}: invalid lan_https.bind_ip: {e}"))?;
            sec.bind_ip = Some(ip);
        }
        "port" => sec.port = Some(expect_u16(val, key, line_no)?),
        "mdns_hostname" => sec.mdns_hostname = Some(expect_str(val, key, line_no)?),
        "tls_cert_file" => sec.tls_cert_file = Some(PathBuf::from(expect_str(val, key, line_no)?)),
        "tls_key_file" => sec.tls_key_file = Some(PathBuf::from(expect_str(val, key, line_no)?)),
        "base_url" => sec.base_url = Some(expect_str(val, key, line_no)?),
        "trusted_proxy_cidrs" => sec.trusted_proxy_cidrs = expect_str_array(val, key, line_no)?,
        "trusted_proxy_header" => {
            let s = expect_str(val, key, line_no)?;
            sec.trusted_proxy_header = Some(match s.trim().to_ascii_lowercase().as_str() {
                "none" => TrustedProxyHeader::None,
                "x_forwarded_for" | "x-forwarded-for" => TrustedProxyHeader::XForwardedFor,
                "x_real_ip" | "x-real-ip" => TrustedProxyHeader::XRealIp,
                "forwarded" => TrustedProxyHeader::Forwarded,
                other => {
                    return Err(format!(
                        "line {line_no}: invalid trusted_proxy_header '{other}'"
                    ));
                }
            });
        }
        "remote_authorities" => sec.remote_authorities = expect_str_array(val, key, line_no)?,
        _ => {
            return Err(format!(
                "line {line_no}: unknown key '{key}' in [lan_https] section"
            ));
        }
    }
    Ok(())
}

fn apply_qbt_key(
    sec: &mut QbtCompatSection,
    key: &str,
    val: TomlVal,
    line_no: usize,
) -> Result<(), String> {
    match key {
        "enable" | "enabled" => sec.enable = Some(expect_bool(val, key, line_no)?),
        "username" => sec.username = Some(expect_str(val, key, line_no)?),
        _ => {
            return Err(format!(
                "line {line_no}: unknown key '{key}' in [qbt_compat] section"
            ));
        }
    }
    Ok(())
}

fn apply_lifecycle_key(
    sec: &mut bt_core::LifecycleConfig,
    key: &str,
    val: TomlVal,
    line_no: usize,
) -> Result<(), String> {
    match key {
        "enabled" => sec.enabled = expect_bool(val, key, line_no)?,
        "min_free_bytes" => sec.min_free_bytes = Some(expect_u64(val, key, line_no)?),
        "resume_free_bytes" => sec.resume_free_bytes = Some(expect_u64(val, key, line_no)?),
        "unregistered_tag" => sec.unregistered_tag = Some(expect_str(val, key, line_no)?),
        "unregistered_grace_secs" => sec.unregistered_grace_secs = expect_u64(val, key, line_no)?,
        _ => {
            return Err(format!(
                "line {line_no}: unknown key '{key}' in [lifecycle] section"
            ));
        }
    }
    Ok(())
}

fn apply_updates_key(
    sec: &mut bt_api::UpdateConfig,
    key: &str,
    val: TomlVal,
    line_no: usize,
) -> Result<(), String> {
    match key {
        "auto_check_enabled" => sec.auto_check_enabled = expect_bool(val, key, line_no)?,
        "check_interval_hours" => sec.check_interval_hours = expect_u32(val, key, line_no)?,
        "manifest_url" => sec.manifest_url = Some(expect_str(val, key, line_no)?),
        _ => {
            return Err(format!(
                "line {line_no}: unknown key '{key}' in [updates] section"
            ));
        }
    }
    Ok(())
}

#[derive(Default)]
struct WebhookDraft {
    name: Option<String>,
    template: Option<WebhookTemplate>,
    url: Option<String>,
    route: Option<WebhookRouteMode>,
    events: Vec<HookEvent>,
    secret_vault_key: Option<String>,
    plex_section_id: Option<String>,
    enabled: Option<bool>,
    timeout_ms: Option<u64>,
}

fn apply_webhook_key(
    draft: &mut WebhookDraft,
    key: &str,
    val: TomlVal,
    line_no: usize,
) -> Result<(), String> {
    match key {
        "name" => draft.name = Some(expect_str(val, key, line_no)?),
        "template" => {
            let s = expect_str(val, key, line_no)?;
            draft.template = Some(match s.trim().to_ascii_lowercase().as_str() {
                "jellyfin" => WebhookTemplate::Jellyfin,
                "emby" => WebhookTemplate::Emby,
                "plex" => WebhookTemplate::Plex,
                "ntfy" => WebhookTemplate::Ntfy,
                "gotify" => WebhookTemplate::Gotify,
                "apprise" => WebhookTemplate::Apprise,
                "generic_json" => WebhookTemplate::GenericJson,
                other => {
                    return Err(format!(
                        "line {line_no}: unknown webhook template '{other}'"
                    ));
                }
            });
        }
        "url" => draft.url = Some(expect_str(val, key, line_no)?),
        "route" => {
            let s = expect_str(val, key, line_no)?;
            draft.route = Some(match s.trim().to_ascii_lowercase().as_str() {
                "lan_direct" => WebhookRouteMode::LanDirect,
                "compartment" => WebhookRouteMode::Compartment,
                other => {
                    return Err(format!(
                        "line {line_no}: unknown webhook route '{other}' (expected lan_direct or compartment)"
                    ));
                }
            });
        }
        "events" => {
            let arr = expect_str_array(val, key, line_no)?;
            draft.events.clear();
            for item in arr {
                let ev = match item.trim().to_ascii_lowercase().as_str() {
                    "torrent_added" => HookEvent::TorrentAdded,
                    "torrent_completed" => HookEvent::TorrentCompleted,
                    "torrent_removed" => HookEvent::TorrentRemoved,
                    "metadata_received" => HookEvent::MetadataReceived,
                    other => {
                        return Err(format!("line {line_no}: unknown webhook event '{other}'"));
                    }
                };
                draft.events.push(ev);
            }
        }
        "secret_vault_key" => draft.secret_vault_key = Some(expect_str(val, key, line_no)?),
        "plex_section_id" => draft.plex_section_id = Some(expect_str(val, key, line_no)?),
        "enabled" => draft.enabled = Some(expect_bool(val, key, line_no)?),
        "timeout_ms" => draft.timeout_ms = Some(expect_u64(val, key, line_no)?),
        _ => {
            return Err(format!(
                "line {line_no}: unknown key '{key}' in [[webhooks]] section"
            ));
        }
    }
    Ok(())
}

fn flush_webhook(
    slot: &mut Option<WebhookDraft>,
    out: &mut Vec<WebhookConfig>,
) -> Result<(), String> {
    let Some(d) = slot.take() else {
        return Ok(());
    };
    let cfg = WebhookConfig {
        name: d.name.ok_or("[[webhooks]] missing required field 'name'")?,
        template: d
            .template
            .ok_or("[[webhooks]] missing required field 'template'")?,
        url: d.url.ok_or("[[webhooks]] missing required field 'url'")?,
        route: d
            .route
            .ok_or("[[webhooks]] missing required field 'route'")?,
        events: d.events,
        secret_vault_key: d.secret_vault_key,
        plex_section_id: d.plex_section_id,
        enabled: d.enabled.unwrap_or(true),
        timeout_ms: d.timeout_ms.unwrap_or(bt_core::DEFAULT_WEBHOOK_TIMEOUT_MS),
    };
    cfg.validate().map_err(|e| e.to_string())?;
    out.push(cfg);
    Ok(())
}

#[derive(Default)]
struct TrackerPolicyDraft {
    domain: Option<String>,
    max_ratio: Option<f64>,
    max_seeding_time_ms: Option<u64>,
    max_inactive_seeding_time_ms: Option<u64>,
    mode: Option<bt_core::ShareLimitMode>,
    action: Option<bt_core::ShareLimitAction>,
    download_limit_bps: Option<u64>,
    upload_limit_bps: Option<u64>,
}

fn apply_tracker_policy_key(
    draft: &mut TrackerPolicyDraft,
    key: &str,
    val: TomlVal,
    line_no: usize,
) -> Result<(), String> {
    match key {
        "domain" => draft.domain = Some(expect_str(val, key, line_no)?),
        "max_ratio" => draft.max_ratio = Some(expect_f64(val, key, line_no)?),
        "max_seeding_time_ms" => draft.max_seeding_time_ms = Some(expect_u64(val, key, line_no)?),
        "max_inactive_seeding_time_ms" => {
            draft.max_inactive_seeding_time_ms = Some(expect_u64(val, key, line_no)?);
        }
        "mode" => {
            let s = expect_str(val, key, line_no)?;
            draft.mode = Some(match s.trim().to_ascii_lowercase().as_str() {
                "match_any" => bt_core::ShareLimitMode::MatchAny,
                "match_all" => bt_core::ShareLimitMode::MatchAll,
                other => {
                    return Err(format!(
                        "line {line_no}: unknown tracker policy share-limit mode '{other}'"
                    ));
                }
            });
        }
        "action" => {
            let s = expect_str(val, key, line_no)?;
            draft.action = Some(match s.trim().to_ascii_lowercase().as_str() {
                "pause" => bt_core::ShareLimitAction::Pause,
                "remove" => bt_core::ShareLimitAction::Remove,
                other => {
                    return Err(format!(
                        "line {line_no}: unknown tracker policy share-limit action '{other}'"
                    ));
                }
            });
        }
        "download_limit_bps" => draft.download_limit_bps = Some(expect_u64(val, key, line_no)?),
        "upload_limit_bps" => draft.upload_limit_bps = Some(expect_u64(val, key, line_no)?),
        _ => {
            return Err(format!(
                "line {line_no}: unknown key '{key}' in [[tracker_policies]] section"
            ));
        }
    }
    Ok(())
}

fn flush_tracker_policy(
    slot: &mut Option<TrackerPolicyDraft>,
    out: &mut Vec<bt_core::TrackerDomainPolicy>,
) -> Result<(), String> {
    let Some(d) = slot.take() else {
        return Ok(());
    };
    let domain = d
        .domain
        .ok_or("[[tracker_policies]] missing required field 'domain'")?;
    let share_limit = if d.max_ratio.is_some()
        || d.max_seeding_time_ms.is_some()
        || d.max_inactive_seeding_time_ms.is_some()
        || d.mode.is_some()
        || d.action.is_some()
    {
        Some(bt_core::ShareLimitPolicy {
            max_ratio: d.max_ratio,
            max_seeding_time_ms: d.max_seeding_time_ms,
            max_inactive_seeding_time_ms: d.max_inactive_seeding_time_ms,
            mode: d.mode.unwrap_or_default(),
            action: d.action.unwrap_or_default(),
        })
    } else {
        None
    };
    let pol = bt_core::normalize_tracker_domain_policy(bt_core::TrackerDomainPolicy {
        domain,
        share_limit,
        download_limit_bps: d.download_limit_bps,
        upload_limit_bps: d.upload_limit_bps,
    })
    .map_err(|e| e.to_string())?;
    out.push(pol);
    Ok(())
}
