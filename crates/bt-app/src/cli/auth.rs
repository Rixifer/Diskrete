use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use bt_api::{ControlClient, ControlError, RbacScope, hex_decode};
use bt_net::{
    CompartmentPolicy, DnsPolicy, NetTransport, NetworkCompartment, NetworkCompartmentConfig,
    StrictTlsConfig,
};
use bt_sys::LocalIpcEndpoint;

use super::{CliCommand, CliOutput, CliTargetOpts, require_arg};
use crate::daemon::AppError;

pub(super) fn parse_pair_qr_subcmd(
    items: &[String],
    mut idx: usize,
) -> Result<CliCommand, AppError> {
    let mut scope = RbacScope::StandardRemote;
    while idx < items.len() {
        let Some(cur) = items.get(idx) else {
            break;
        };
        if cur == "--scope" {
            idx = idx.saturating_add(1);
            let s = require_arg(items, idx, "--scope")?;
            scope = match s.to_ascii_lowercase().as_str() {
                "readonly" | "read_only" => RbacScope::ReadOnly,
                "standard" | "standard_remote" => RbacScope::StandardRemote,
                "stream" | "stream_only" => RbacScope::StreamOnly,
                "arr" | "arr_automation" => RbacScope::ArrAutomation,
                "admin" => RbacScope::Admin,
                _ => {
                    return Err(AppError::InvalidArgs(format!(
                        "invalid --scope '{s}' (expected readonly|standard|stream|arr|admin)"
                    )));
                }
            };
            idx = idx.saturating_add(1);
        } else {
            return Err(AppError::InvalidArgs(format!(
                "{} for pair-qr",
                crate::daemon::unknown_arg_error("unknown flag", cur)
            )));
        }
    }
    Ok(CliCommand::PairQr { scope })
}

/// Builds a [`ControlClient`] targeting default zero-TCP Local IPC or SPKI-pinned LAN HTTPS.
pub fn build_client(opts: &CliTargetOpts) -> Result<ControlClient, AppError> {
    let client = if let Some(ref lan_url) = opts.lan_url {
        let trimmed = lan_url.trim().trim_end_matches('/');
        let authority = trimmed.strip_prefix("https://").ok_or_else(|| {
            AppError::InvalidArgs("--lan URL must begin with https://".to_owned())
        })?;
        let sock_addr: SocketAddr = authority.parse().map_err(|_| {
            AppError::InvalidArgs(format!("--lan must use ip:port literal, got '{authority}'"))
        })?;
        let pin_hex = opts.spki_pin_hex.as_deref().ok_or_else(|| {
            AppError::InvalidArgs("--lan requires --pin <64-char spki sha256 hex>".to_owned())
        })?;
        let raw_pin = hex_decode(pin_hex)
            .filter(|b| b.len() == 32)
            .ok_or_else(|| {
                AppError::InvalidArgs("invalid 32-byte SPKI SHA-256 hex pin".to_owned())
            })?;
        let mut pin = [0_u8; 32];
        pin.copy_from_slice(&raw_pin);
        let tls = StrictTlsConfig::with_pinned_spki_sha256(pin)
            .map_err(|e| AppError::Control(ControlError::Net(e)))?;
        let net_cfg = NetworkCompartmentConfig::live(CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        })?;
        let transport: Arc<dyn NetTransport> = Arc::new(NetworkCompartment::new(net_cfg));
        let server_name = match sock_addr.ip() {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => v6.to_string(),
        };
        ControlClient::for_lan_https(transport, sock_addr, server_name, tls)
    } else {
        let endpoint = if let Some(ref raw) = opts.ipc_endpoint {
            LocalIpcEndpoint::from_raw(raw)?
        } else {
            let dir = opts
                .data_dir
                .clone()
                .unwrap_or_else(|| PathBuf::from(".diskrete"));
            LocalIpcEndpoint::from_data_dir(&dir)
        };
        ControlClient::for_local_ipc(endpoint)
    };

    let auto_token = if opts.lan_url.is_none() && opts.bearer_token.is_none() {
        let token_dir = opts
            .data_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from(".diskrete"));
        crate::supervisor::read_desktop_ui_token(&token_dir)
            .ok()
            .flatten()
            .map(zeroize::Zeroizing::new)
    } else {
        None
    };

    Ok(
        match opts
            .bearer_token
            .as_deref()
            .or(auto_token.as_deref().map(String::as_str))
        {
            Some(tok) => client.with_bearer_token(tok),
            None => client,
        },
    )
}

pub(super) fn read_secret_file(
    path: &std::path::Path,
    flag: &str,
) -> Result<zeroize::Zeroizing<String>, AppError> {
    let mut raw = zeroize::Zeroizing::new(std::fs::read_to_string(path).map_err(|e| {
        AppError::InvalidArgs(format!("failed reading {flag} '{}': {e}", path.display()))
    })?);
    while raw.ends_with(['\r', '\n']) {
        raw.pop();
    }
    if raw.is_empty() {
        return Err(AppError::InvalidArgs(format!(
            "secret file for {flag} '{}' was empty",
            path.display()
        )));
    }
    Ok(raw)
}

pub(super) async fn execute_pair_qr(
    client: &ControlClient,
    scope: RbacScope,
) -> Result<CliOutput, AppError> {
    let ticket = client.create_pair_qr(Some(scope)).await?;
    let mut lines = vec![format!("pairing_url={}", ticket.pairing_url)];
    for ep in &ticket.alternate_endpoints {
        lines.push(format!("alt[{}]={}", ep.label, ep.pairing_url));
    }
    lines.push(format!("expires_at_ms={}", ticket.expires_at_ms));
    Ok(CliOutput {
        json: serde_json::to_value(ticket).unwrap_or(serde_json::Value::Null),
        human_text: lines.join("\n"),
    })
}

#[cfg(test)]
mod tests {
    use super::read_secret_file;

    #[test]
    fn read_secret_file_returns_zeroizing_trimmed_value_and_rejects_empty() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0_u128, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("diskrete-auth-l27-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

        let p = dir.join("tok.txt");
        std::fs::write(&p, b"secret-token-value\r\n").unwrap_or_else(|e| panic!("write: {e}"));
        let z = read_secret_file(&p, "--token-file")
            .unwrap_or_else(|e| panic!("read_secret_file: {e}"));
        assert_eq!(z.as_str(), "secret-token-value");

        let empty = dir.join("empty.txt");
        std::fs::write(&empty, b"\r\n").unwrap_or_else(|e| panic!("write empty: {e}"));
        assert!(read_secret_file(&empty, "--token-file").is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
