//! Compartment-routed HTTP(S) webhook delivery for homelab media servers and
//! notification services (`Jellyfin`, `Emby`, `Plex`, `Ntfy`, `Gotify`, `Apprise`).
//!
//! All outbound requests route exclusively through [`bt_net::NetTransport`] via
//! [`bt_net::http::CompartmentHttpClient`] (zero ambient sockets, zero redirects,
//! explicit vault secret lookup, and fail-closed SSRF confinement per route mode).

use std::sync::Arc;

use bt_metainfo::redact_tracker_url_passkey;
use bt_net::http::{CompartmentHttpClient, HttpMethod, HttpRequest};
use bt_net::{HttpSsrfPolicy, NetTransport, PrivacyPolicy, StrictTlsConfig};
use bt_state::StateStore;
use serde::{Deserialize, Serialize};

use crate::automation::{AutomationError, HookEvent, HookMetadata};

/// Maximum number of configured webhooks retained by [`crate::AutomationManager`].
pub const MAX_WEBHOOKS: usize = 64;
/// Default per-webhook HTTP request timeout (`5 s`).
pub const DEFAULT_WEBHOOK_TIMEOUT_MS: u64 = 5_000;
/// Maximum HTTP response payload accepted from a webhook target (`64 KiB`).
pub const MAX_WEBHOOK_RESPONSE_BYTES: usize = 64 * 1024;
const API_SECRET_NAMESPACE: &str = "user:";
const FORBIDDEN_QUERY_SECRETS: &[&str] = &[
    "token",
    "api_key",
    "apikey",
    "passkey",
    "x-plex-token",
    "x-emby-token",
    "x-gotify-key",
    "secret",
    "password",
];

const fn default_webhook_enabled() -> bool {
    true
}

const fn default_webhook_timeout_ms() -> u64 {
    DEFAULT_WEBHOOK_TIMEOUT_MS
}

struct EphemeralSecret(
    Vec<u8>,
    #[cfg(test)] Option<std::sync::Arc<parking_lot::Mutex<Vec<u8>>>>,
);

impl EphemeralSecret {
    fn from_utf8_bytes(mut bytes: Vec<u8>) -> Result<Self, core::str::Utf8Error> {
        let _ = core::str::from_utf8(&bytes)?;
        while bytes.last().is_some_and(|&b| b == b'\r' || b == b'\n') {
            bytes.pop();
        }
        Ok(Self(
            bytes,
            #[cfg(test)]
            None,
        ))
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0).unwrap_or("")
    }
}

impl Drop for EphemeralSecret {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
        #[cfg(test)]
        if let Some(ref spy) = self.1 {
            *spy.lock() = self.0.clone();
        }
    }
}

/// Built-in webhook payload / authentication template.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookTemplate {
    Jellyfin,
    Emby,
    Plex,
    Ntfy,
    Gotify,
    Apprise,
    GenericJson,
}

/// Explicit network compartment routing mode for a webhook target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookRouteMode {
    /// Route over clearnet LAN/overlay direct transport, failing closed on public internet IPs
    /// and metadata ranges (`HttpSsrfPolicy::PrivateNetworksOnly`).
    LanDirect,
    /// Route strictly inside the daemon's active torrent compartment (`VPN`/`Proxy`/`Clearnet`),
    /// failing closed on RFC 1918 / loopback / metadata targets (`HttpSsrfPolicy::PublicOnly`).
    Compartment,
}

/// Declarative webhook subscription configuration (secret-free: references `SecretVault` by key).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookConfig {
    pub name: String,
    pub template: WebhookTemplate,
    pub url: String,
    pub route: WebhookRouteMode,
    #[serde(default)]
    pub events: Vec<HookEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_vault_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plex_section_id: Option<String>,
    #[serde(default = "default_webhook_enabled")]
    pub enabled: bool,
    #[serde(default = "default_webhook_timeout_ms")]
    pub timeout_ms: u64,
}

impl WebhookConfig {
    /// Validates syntax, secret-free URL hygiene, vault key naming, and event subscriptions.
    pub fn validate(&self) -> Result<(), AutomationError> {
        let name = self.name.trim();
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(AutomationError::WebhookFailed(format!(
                "invalid webhook name '{}': expected 1..=64 ASCII [A-Za-z0-9._-]",
                self.name
            )));
        }
        if self.events.is_empty() {
            return Err(AutomationError::WebhookFailed(format!(
                "webhook '{name}' must subscribe to at least one event"
            )));
        }

        let url = self.url.trim();
        if url.is_empty() || url.len() > 1024 || url.bytes().any(|b| b <= 0x20 || b == 0x7F) {
            return Err(AutomationError::WebhookFailed(format!(
                "webhook '{name}' has invalid or oversized URL"
            )));
        }
        let scheme_len = if url
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        {
            8
        } else if url
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        {
            7
        } else {
            return Err(AutomationError::WebhookFailed(format!(
                "webhook '{name}' URL must use http:// or https://"
            )));
        };
        let rest = url.get(scheme_len..).unwrap_or("");
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = rest.get(..authority_end).unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return Err(AutomationError::WebhookFailed(format!(
                "webhook '{name}' URL must not include embedded credentials or empty host"
            )));
        }
        if let Some((_, query_plus)) = rest.split_once('?') {
            let query = query_plus.split('#').next().unwrap_or("");
            for pair in query.split('&') {
                if let Some((k, v)) = pair.split_once('=')
                    && !v.is_empty()
                    && FORBIDDEN_QUERY_SECRETS
                        .iter()
                        .any(|banned| k.trim().eq_ignore_ascii_case(banned))
                {
                    return Err(AutomationError::WebhookFailed(format!(
                        "webhook '{name}' URL must not embed query secret '{k}'; use secret_vault_key instead"
                    )));
                }
            }
        }

        if let Some(ref key) = self.secret_vault_key {
            let trimmed = key.trim();
            if trimmed.is_empty()
                || trimmed.len() > 128
                || !trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                || trimmed.starts_with("torrent_trackers:")
                || trimmed.starts_with("lan_tls_identity:")
                || trimmed.starts_with("vault_canary:")
                || trimmed.starts_with(API_SECRET_NAMESPACE)
            {
                return Err(AutomationError::WebhookFailed(format!(
                    "webhook '{name}' has invalid secret_vault_key '{key}'"
                )));
            }
        }

        if let Some(ref sec) = self.plex_section_id {
            let trimmed = sec.trim();
            let valid = !trimmed.is_empty()
                && (trimmed.eq_ignore_ascii_case("all")
                    || (trimmed.len() <= 16 && trimmed.bytes().all(|b| b.is_ascii_digit())));
            if !valid {
                return Err(AutomationError::WebhookFailed(format!(
                    "webhook '{name}' has invalid plex_section_id '{sec}'"
                )));
            }
        }

        Ok(())
    }
}

/// Outcome recorded for one webhook delivery attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookDeliveryResult {
    pub webhook_name: String,
    pub status: u16,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

const fn hook_event_label(event: HookEvent) -> &'static str {
    match event {
        HookEvent::TorrentAdded => "torrent_added",
        HookEvent::TorrentCompleted => "torrent_completed",
        HookEvent::TorrentRemoved => "torrent_removed",
        HookEvent::MetadataReceived => "metadata_received",
    }
}

fn validate_secret_header_value(secret: &str) -> Result<(), AutomationError> {
    if secret.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(AutomationError::WebhookFailed(
            "webhook secret contains invalid CRLF or NUL characters".to_owned(),
        ));
    }
    Ok(())
}

fn join_base_url(base_url: &str, suffix_path: &str) -> String {
    let without_frag = base_url.trim().split('#').next().unwrap_or("");
    let (base, query) = match without_frag.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (without_frag, None),
    };
    let clean_base = base.trim_end_matches('/');
    let clean_suffix = suffix_path.trim_start_matches('/');
    match query {
        Some(q) if !q.is_empty() => format!("{clean_base}/{clean_suffix}?{q}"),
        _ => format!("{clean_base}/{clean_suffix}"),
    }
}

/// Builds an HTTP request for `cfg` using optional vault secret without embedding
/// secrets in URLs or leaking raw tracker passkeys.
pub fn build_webhook_http_request(
    cfg: &WebhookConfig,
    event: HookEvent,
    meta: &HookMetadata,
    secret: Option<&str>,
) -> Result<HttpRequest, AutomationError> {
    cfg.validate()?;
    if let Some(sec) = secret {
        validate_secret_header_value(sec)?;
    }

    let event_str = hook_event_label(event);
    let safe_tracker = redact_tracker_url_passkey(&meta.tracker);
    let summary = if meta.category.trim().is_empty() {
        format!("[{event_str}] {}", meta.name)
    } else {
        format!("[{event_str}] {} ({})", meta.name, meta.category)
    };

    let mut req = match cfg.template {
        WebhookTemplate::Jellyfin | WebhookTemplate::Emby => {
            let mut r = HttpRequest::post(join_base_url(&cfg.url, "Library/Refresh"), Vec::new());
            if let Some(sec) = secret {
                r.headers.push(("X-Emby-Token".to_owned(), sec.to_owned()));
            }
            r
        }
        WebhookTemplate::Plex => {
            let section = cfg
                .plex_section_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("all");
            let mut r = HttpRequest::get(join_base_url(
                &cfg.url,
                &format!("library/sections/{section}/refresh"),
            ));
            if let Some(sec) = secret {
                r.headers.push(("X-Plex-Token".to_owned(), sec.to_owned()));
            }
            r
        }
        WebhookTemplate::Ntfy => {
            let mut r = HttpRequest::post(cfg.url.trim(), summary.into_bytes());
            r.headers.push((
                "Content-Type".to_owned(),
                "text/plain; charset=utf-8".to_owned(),
            ));
            r.headers
                .push(("Title".to_owned(), format!("Diskrete ({event_str})")));
            if let Some(sec) = secret {
                r.headers
                    .push(("Authorization".to_owned(), format!("Bearer {sec}")));
            }
            r
        }
        WebhookTemplate::Gotify => {
            let payload = serde_json::json!({
                "title": format!("Diskrete ({event_str})"),
                "message": summary,
                "priority": 5,
            });
            let body = serde_json::to_vec(&payload)
                .map_err(|e| AutomationError::WebhookFailed(format!("JSON encode failed: {e}")))?;
            let mut r = HttpRequest::post(join_base_url(&cfg.url, "message"), body);
            r.headers
                .push(("Content-Type".to_owned(), "application/json".to_owned()));
            if let Some(sec) = secret {
                r.headers.push(("X-Gotify-Key".to_owned(), sec.to_owned()));
            }
            r
        }
        WebhookTemplate::Apprise => {
            let payload = serde_json::json!({
                "title": format!("Diskrete ({event_str})"),
                "body": summary,
                "type": "info",
            });
            let body = serde_json::to_vec(&payload)
                .map_err(|e| AutomationError::WebhookFailed(format!("JSON encode failed: {e}")))?;
            let mut r = HttpRequest::post(cfg.url.trim(), body);
            r.headers
                .push(("Content-Type".to_owned(), "application/json".to_owned()));
            if let Some(sec) = secret {
                r.headers
                    .push(("Authorization".to_owned(), format!("Bearer {sec}")));
            }
            r
        }
        WebhookTemplate::GenericJson => {
            let payload = serde_json::json!({
                "event": event_str,
                "name": meta.name,
                "tracker": safe_tracker,
                "save_path": meta.save_path,
                "info_hash_v1": meta.info_hash_v1,
                "info_hash_v2": meta.info_hash_v2,
                "category": meta.category,
                "tags": meta.tags,
                "total_size": meta.total_size,
            });
            let body = serde_json::to_vec(&payload)
                .map_err(|e| AutomationError::WebhookFailed(format!("JSON encode failed: {e}")))?;
            let mut r = HttpRequest::post(cfg.url.trim(), body);
            r.headers
                .push(("Content-Type".to_owned(), "application/json".to_owned()));
            if let Some(sec) = secret {
                r.headers
                    .push(("Authorization".to_owned(), format!("Bearer {sec}")));
            }
            r
        }
    };
    if matches!(req.method, HttpMethod::Get | HttpMethod::Head) {
        req.body.clear();
    }
    Ok(req)
}

/// Compartment-aware webhook dispatcher routing every request strictly via [`NetTransport`].
#[derive(Clone)]
pub struct WebhookDispatcher {
    compartment_transport: Arc<dyn NetTransport>,
    lan_transport: Option<Arc<dyn NetTransport>>,
    tls: StrictTlsConfig,
    privacy: PrivacyPolicy,
}

impl WebhookDispatcher {
    /// Creates a dispatcher with the active torrent compartment and optional `LanDirect` transport.
    #[must_use]
    pub fn new(
        compartment_transport: Arc<dyn NetTransport>,
        lan_transport: Option<Arc<dyn NetTransport>>,
        tls: StrictTlsConfig,
        privacy: PrivacyPolicy,
    ) -> Self {
        Self {
            compartment_transport,
            lan_transport,
            tls,
            privacy,
        }
    }

    /// Dispatches `event` to every enabled webhook subscribed to `event`.
    pub async fn dispatch_event(
        &self,
        configs: &[WebhookConfig],
        event: HookEvent,
        meta: &HookMetadata,
        state: &dyn StateStore,
    ) -> Vec<WebhookDeliveryResult> {
        let mut results = Vec::new();
        for cfg in configs {
            if !cfg.enabled || !cfg.events.contains(&event) {
                continue;
            }
            match self.send_one(cfg, event, meta, state).await {
                Ok(res) => results.push(res),
                Err(err) => results.push(WebhookDeliveryResult {
                    webhook_name: cfg.name.clone(),
                    status: 0,
                    ok: false,
                    error: Some(err.to_string()),
                }),
            }
        }
        results
    }

    /// Resolves any vault secret and sends a single webhook notification over its declared route.
    pub async fn send_one(
        &self,
        cfg: &WebhookConfig,
        event: HookEvent,
        meta: &HookMetadata,
        state: &dyn StateStore,
    ) -> Result<WebhookDeliveryResult, AutomationError> {
        cfg.validate()?;
        let secret = match cfg.secret_vault_key.as_deref().map(str::trim) {
            Some(key) if !key.is_empty() => {
                let vault_key = format!("{API_SECRET_NAMESPACE}{key}");
                let bytes = state
                    .load_secret(&vault_key)
                    .await
                    .map_err(|e| AutomationError::WebhookFailed(format!("vault read failed: {e}")))?
                    .ok_or_else(|| {
                        AutomationError::WebhookFailed(format!(
                            "missing vault secret '{key}' for webhook '{}'",
                            cfg.name
                        ))
                    })?;
                let secret = EphemeralSecret::from_utf8_bytes(bytes).map_err(|_| {
                    AutomationError::WebhookFailed(format!(
                        "vault secret '{key}' is not valid UTF-8"
                    ))
                })?;
                Some(secret)
            }
            _ => None,
        };

        let req = build_webhook_http_request(
            cfg,
            event,
            meta,
            secret.as_ref().map(EphemeralSecret::as_str),
        )?;
        drop(secret);

        let (transport, ssrf_policy) = match cfg.route {
            WebhookRouteMode::Compartment => (
                Arc::clone(&self.compartment_transport),
                HttpSsrfPolicy::PublicOnly,
            ),
            WebhookRouteMode::LanDirect => {
                let lan = self.lan_transport.as_ref().ok_or_else(|| {
                    AutomationError::WebhookFailed(format!(
                        "webhook '{}' requested lan_direct route, but LAN transport is disabled",
                        cfg.name
                    ))
                })?;
                (Arc::clone(lan), HttpSsrfPolicy::PrivateNetworksOnly)
            }
        };

        let timeout_ms = cfg.timeout_ms.clamp(500, 15_000);
        let client = CompartmentHttpClient::new(
            transport,
            self.tls.clone(),
            self.privacy.clone(),
            format!("webhook:{}", cfg.name.trim()),
        )
        .with_ssrf_policy(ssrf_policy)
        .with_max_redirects(0)
        .with_max_body_bytes(MAX_WEBHOOK_RESPONSE_BYTES)
        .with_timeout_ms(timeout_ms);

        match client.execute(req).await {
            Ok(resp) => {
                let ok = (200..300).contains(&resp.status);
                Ok(WebhookDeliveryResult {
                    webhook_name: cfg.name.clone(),
                    status: resp.status,
                    ok,
                    error: if ok {
                        None
                    } else {
                        Some(format!("HTTP {}", resp.status))
                    },
                })
            }
            Err(err) => Err(AutomationError::WebhookFailed(format!(
                "webhook '{}' delivery failed: {err}",
                cfg.name
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use parking_lot::Mutex;

    use super::EphemeralSecret;

    #[test]
    fn ephemeral_secret_trims_validates_and_zeroes_bytes_on_drop() {
        assert!(EphemeralSecret::from_utf8_bytes(vec![0xFF, 0xFE]).is_err());

        let observed = Arc::new(Mutex::new(Vec::new()));
        {
            let mut secret = EphemeralSecret::from_utf8_bytes(b"super-secret-token\r\n".to_vec())
                .unwrap_or_else(|e| panic!("utf8: {e}"));
            assert_eq!(secret.as_str(), "super-secret-token");
            secret.1 = Some(Arc::clone(&observed));
        }

        let wiped = observed.lock();
        assert_eq!(wiped.len(), b"super-secret-token".len());
        assert!(
            wiped.iter().all(|&b| b == 0),
            "EphemeralSecret::drop must overwrite every byte with zero"
        );
    }
}
