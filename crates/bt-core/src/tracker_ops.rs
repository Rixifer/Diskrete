//! Tracker domain policies, passkey rotation helpers, and batch tracker operations.
//!
//! All debug representations and batch edit reports redact tracker passkeys so raw credentials
//! never leak into logs, previews, or API read responses.

use std::collections::HashSet;
use std::fmt;

use bt_metainfo::{
    is_passkey_path_segment, is_passkey_query_param, redact_tracker_url_passkey,
    sanitize_tracker_url,
};
use bt_tracker::{TrackerScheme, parse_tracker_url_basic, tracker_domain_from_url};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::queue::ShareLimitPolicy;

/// Maximum configured per-tracker-domain policy rules.
pub const MAX_TRACKER_DOMAIN_POLICIES: usize = 512;

/// Validation/execution errors for tracker batch operations and domain policies.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum TrackerOpsError {
    #[error("invalid tracker domain pattern: {0}")]
    InvalidDomain(String),
    #[error("invalid replacement tracker URL: {0}")]
    InvalidReplacementUrl(String),
    #[error("invalid tracker passkey: {0}")]
    InvalidPasskey(String),
    #[error("tracker domain policy limit exceeded (max {max})")]
    PolicyLimitExceeded { max: usize },
    #[error(
        "batch edit requires explicit torrent_ids or at least one filter (domain_filter or unregistered_only)"
    )]
    MissingTargetFilter,
}

/// Automatic share-limit and rate-cap policy applied to torrents matching a tracker domain.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TrackerDomainPolicy {
    pub domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_limit: Option<ShareLimitPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_limit_bps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_limit_bps: Option<u64>,
}

/// Normalizes a tracker domain pattern (`https://Tracker.Example:443/announce` -> `tracker.example`).
#[must_use]
pub fn normalize_domain_filter(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.contains("://") {
        return tracker_domain_from_url(&trimmed).unwrap_or_default();
    }
    let wildcard = trimmed.strip_prefix("*.");
    let body = wildcard.unwrap_or(&trimmed);
    let without_path = body.split('/').next().unwrap_or(body);
    let without_port = if without_path.starts_with('[') {
        without_path
            .strip_prefix('[')
            .and_then(|s| s.split(']').next())
            .unwrap_or(without_path)
    } else {
        match without_path.split_once(':') {
            Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
                host
            }
            _ => without_path,
        }
    };
    let clean = without_port.trim_matches('.');
    if clean.is_empty() {
        return String::new();
    }
    if wildcard.is_some() {
        format!("*.{clean}")
    } else {
        clean.to_owned()
    }
}

/// Validates and normalizes a [`TrackerDomainPolicy`].
pub fn normalize_tracker_domain_policy(
    mut policy: TrackerDomainPolicy,
) -> Result<TrackerDomainPolicy, TrackerOpsError> {
    let normalized = normalize_domain_filter(&policy.domain);
    validate_domain_pattern(&normalized)?;
    policy.domain = normalized;
    Ok(policy)
}

fn validate_domain_pattern(pattern: &str) -> Result<(), TrackerOpsError> {
    if pattern.is_empty() {
        return Err(TrackerOpsError::InvalidDomain(
            "domain cannot be empty".to_owned(),
        ));
    }
    let body = pattern.strip_prefix("*.").unwrap_or(pattern);
    if body.is_empty()
        || body.contains('*')
        || !body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    {
        return Err(TrackerOpsError::InvalidDomain(pattern.to_owned()));
    }
    Ok(())
}

/// Returns `true` when `candidate` host matches `filter` (supports exact host and `*.suffix`).
#[must_use]
pub fn domain_matches(filter: &str, candidate: &str) -> bool {
    let pat = normalize_domain_filter(filter);
    let cand = normalize_domain_filter(candidate);
    if pat.is_empty() || cand.is_empty() {
        return false;
    }
    if let Some(base) = pat.strip_prefix("*.") {
        cand == base
            || cand
                .strip_suffix(base)
                .is_some_and(|prefix| prefix.ends_with('.'))
    } else {
        cand == pat
    }
}

fn scheme_str(scheme: TrackerScheme) -> &'static str {
    match scheme {
        TrackerScheme::Http => "http",
        TrackerScheme::Https => "https",
        TrackerScheme::Udp => "udp",
    }
}

fn split_optional_host_port(raw: &str) -> Result<(&str, Option<u16>), TrackerOpsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('@')
        || trimmed.contains('*')
        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(TrackerOpsError::InvalidReplacementUrl(
            "replacement host must be host or host:port".to_owned(),
        ));
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(TrackerOpsError::InvalidReplacementUrl(
                "unterminated IPv6 host bracket".to_owned(),
            ));
        };
        if after.is_empty() {
            return Ok((host, None));
        }
        let Some(port_str) = after.strip_prefix(':') else {
            return Err(TrackerOpsError::InvalidReplacementUrl(
                "invalid host:port syntax".to_owned(),
            ));
        };
        let port = port_str
            .parse::<u16>()
            .map_err(|_| TrackerOpsError::InvalidReplacementUrl("invalid port".to_owned()))?;
        return Ok((host, Some(port)));
    }
    match trimmed.split_once(':') {
        Some((host, port_str)) if !host.is_empty() => {
            let port = port_str
                .parse::<u16>()
                .map_err(|_| TrackerOpsError::InvalidReplacementUrl("invalid port".to_owned()))?;
            Ok((host, Some(port)))
        }
        _ => Ok((trimmed, None)),
    }
}

/// Rewrites `url`'s host (and optionally port) when its host matches `from_domain`.
/// Returns `Ok(None)` if unchanged or unmatched.
pub fn rewrite_tracker_url_host(
    url: &str,
    from_domain: &str,
    to_host: &str,
) -> Result<Option<String>, TrackerOpsError> {
    let norm_from = normalize_domain_filter(from_domain);
    validate_domain_pattern(&norm_from)?;
    let (new_host, explicit_port) = split_optional_host_port(to_host)?;

    let Ok(parsed) = parse_tracker_url_basic(url) else {
        return Ok(None);
    };
    if !domain_matches(&norm_from, &parsed.host) {
        return Ok(None);
    }

    let scheme = scheme_str(parsed.scheme);
    let port = explicit_port.unwrap_or(parsed.port);
    let host_part = if new_host.contains(':') {
        format!("[{new_host}]")
    } else {
        new_host.to_ascii_lowercase()
    };
    let omit_port = matches!(
        (parsed.scheme, port),
        (TrackerScheme::Http, 80) | (TrackerScheme::Https, 443)
    );
    let rebuilt = if omit_port {
        format!("{scheme}://{host_part}{}", parsed.path_and_query)
    } else {
        format!("{scheme}://{host_part}:{port}{}", parsed.path_and_query)
    };
    if sanitize_tracker_url(rebuilt.as_bytes()).is_none()
        || parse_tracker_url_basic(&rebuilt).is_err()
    {
        return Err(TrackerOpsError::InvalidReplacementUrl(
            redact_tracker_url_passkey(&rebuilt),
        ));
    }
    if rebuilt == url.trim() {
        Ok(None)
    } else {
        Ok(Some(rebuilt))
    }
}

fn validate_passkey_value(raw: &str) -> Result<&str, TrackerOpsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(TrackerOpsError::InvalidPasskey(
            "passkey must be 1..=256 characters".to_owned(),
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_graphic() && !matches!(b, b'?' | b'&' | b'#' | b'/' | b'\\' | b'@'))
    {
        return Err(TrackerOpsError::InvalidPasskey(
            "passkey contains unsupported control, whitespace, or URL delimiter characters"
                .to_owned(),
        ));
    }
    Ok(trimmed)
}

/// Rotates a tracker URL's embedded passkey (query parameter or path segment).
/// Returns `Ok(None)` when the URL does not match `domain_filter` or carries no passkey slot.
pub fn rotate_tracker_url_passkey(
    url: &str,
    new_passkey: &str,
    domain_filter: Option<&str>,
) -> Result<Option<String>, TrackerOpsError> {
    let passkey = validate_passkey_value(new_passkey)?;
    if let Some(filter) = domain_filter {
        let norm = normalize_domain_filter(filter);
        validate_domain_pattern(&norm)?;
    }

    let trimmed = url.trim();
    let Ok(parsed) = parse_tracker_url_basic(trimmed) else {
        return Ok(None);
    };
    if let Some(filter) = domain_filter
        && !domain_matches(filter, &parsed.host)
    {
        return Ok(None);
    }

    let Some(scheme_pos) = trimmed.find("://") else {
        return Ok(None);
    };
    let after_scheme = scheme_pos.saturating_add(3);
    let rest = trimmed.get(after_scheme..).unwrap_or("");
    let (without_fragment, fragment) = match rest.split_once('#') {
        Some((head, frag)) => (head, Some(frag)),
        None => (rest, None),
    };
    let auth_end = without_fragment
        .find(['/', '?'])
        .unwrap_or(without_fragment.len());
    let scheme_and_auth_end = after_scheme.saturating_add(auth_end);
    let scheme_and_auth = trimmed.get(..scheme_and_auth_end).unwrap_or("");
    let tail = without_fragment.get(auth_end..).unwrap_or("");
    let (path_part, query_part) = match tail.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (tail, None),
    };

    let mut replaced = false;

    let segs: Vec<&str> = path_part.split('/').collect();
    let mut new_segs: Vec<&str> = Vec::with_capacity(segs.len());
    for idx in 0..segs.len() {
        let seg = segs.get(idx).copied().unwrap_or("");
        let prev = idx.checked_sub(1).and_then(|p| segs.get(p).copied());
        let next = segs.get(idx.saturating_add(1)).copied();
        if is_passkey_path_segment(seg, prev, next) {
            new_segs.push(passkey);
            replaced = true;
        } else {
            new_segs.push(seg);
        }
    }
    let rebuilt_path = new_segs.join("/");

    let mut rebuilt = format!("{scheme_and_auth}{rebuilt_path}");
    if let Some(q) = query_part {
        rebuilt.push('?');
        let mut first = true;
        for kv in q.split('&') {
            if !first {
                rebuilt.push('&');
            }
            first = false;
            match kv.split_once('=') {
                Some((k, v)) if !v.is_empty() && is_passkey_query_param(k) => {
                    rebuilt.push_str(k);
                    rebuilt.push('=');
                    rebuilt.push_str(passkey);
                    replaced = true;
                }
                _ => rebuilt.push_str(kv),
            }
        }
    }
    if let Some(frag) = fragment {
        rebuilt.push('#');
        rebuilt.push_str(frag);
    }

    if !replaced {
        return Ok(None);
    }
    if sanitize_tracker_url(rebuilt.as_bytes()).is_none()
        || parse_tracker_url_basic(&rebuilt).is_err()
    {
        return Err(TrackerOpsError::InvalidReplacementUrl(
            redact_tracker_url_passkey(&rebuilt),
        ));
    }
    if rebuilt == trimmed {
        Ok(None)
    } else {
        Ok(Some(rebuilt))
    }
}

/// Supported batch operations applied to matching torrents' tracker lists.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum TrackerBatchOperation {
    SwapDomain {
        from_domain: String,
        to_domain: String,
    },
    RotatePasskey {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        domain: Option<String>,
        new_passkey: String,
    },
    ReplaceUrl {
        from_url: String,
        to_url: String,
    },
    AddTracker {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tier: Option<usize>,
    },
    RemoveDomain {
        domain: String,
    },
}

impl fmt::Debug for TrackerBatchOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SwapDomain {
                from_domain,
                to_domain,
            } => f
                .debug_struct("SwapDomain")
                .field("from_domain", from_domain)
                .field("to_domain", to_domain)
                .finish(),
            Self::RotatePasskey { domain, .. } => f
                .debug_struct("RotatePasskey")
                .field("domain", domain)
                .field("new_passkey", &"<redacted>")
                .finish(),
            Self::ReplaceUrl { from_url, to_url } => f
                .debug_struct("ReplaceUrl")
                .field("from_url", &redact_tracker_url_passkey(from_url))
                .field("to_url", &redact_tracker_url_passkey(to_url))
                .finish(),
            Self::AddTracker { url, tier } => f
                .debug_struct("AddTracker")
                .field("url", &redact_tracker_url_passkey(url))
                .field("tier", tier)
                .finish(),
            Self::RemoveDomain { domain } => f
                .debug_struct("RemoveDomain")
                .field("domain", domain)
                .finish(),
        }
    }
}

/// Request payload for `POST /api/v1/trackers/batch-edit`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackerBatchEditRequest {
    #[serde(default)]
    pub torrent_ids: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_filter: Option<String>,
    #[serde(default)]
    pub unregistered_only: bool,
    #[serde(default)]
    pub dry_run: bool,
    pub operation: TrackerBatchOperation,
}

/// Passkey-masked before/after tracker preview for a single torrent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackerBatchChangePreview {
    pub torrent_id: u64,
    pub name: String,
    pub masked_before: Vec<Vec<String>>,
    pub masked_after: Vec<Vec<String>>,
    pub changed: bool,
}

/// Summary report returned by `POST /api/v1/trackers/batch-edit`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackerBatchEditReport {
    pub dry_run: bool,
    pub matched_torrents: usize,
    pub updated_torrents: usize,
    pub unchanged_torrents: usize,
    pub skipped_errors: usize,
    pub changes: Vec<TrackerBatchChangePreview>,
}

/// Redacts passkeys across every URL in a tracker tier matrix.
#[must_use]
pub fn redact_tracker_tiers(tiers: &[Vec<String>]) -> Vec<Vec<String>> {
    tiers
        .iter()
        .map(|tier| {
            tier.iter()
                .map(|url| redact_tracker_url_passkey(url))
                .collect()
        })
        .collect()
}

fn validate_full_tracker_url(raw: &str) -> Result<String, TrackerOpsError> {
    let trimmed = raw.trim();
    let Some(clean) = sanitize_tracker_url(trimmed.as_bytes()) else {
        return Err(TrackerOpsError::InvalidReplacementUrl(
            redact_tracker_url_passkey(trimmed),
        ));
    };
    if parse_tracker_url_basic(&clean).is_err() {
        return Err(TrackerOpsError::InvalidReplacementUrl(
            redact_tracker_url_passkey(&clean),
        ));
    }
    Ok(clean)
}

/// Applies `op` to a torrent's non-public `tiers`, returning `Ok(None)` when nothing changed.
pub fn apply_batch_op_to_tiers(
    tiers: &[Vec<String>],
    op: &TrackerBatchOperation,
) -> Result<Option<Vec<Vec<String>>>, TrackerOpsError> {
    let mut out: Vec<Vec<String>> = match op {
        TrackerBatchOperation::SwapDomain {
            from_domain,
            to_domain,
        } => {
            let norm_from = normalize_domain_filter(from_domain);
            validate_domain_pattern(&norm_from)?;
            let _ = split_optional_host_port(to_domain)?;
            let mut next = Vec::with_capacity(tiers.len());
            for tier in tiers {
                let mut urls = Vec::with_capacity(tier.len());
                for url in tier {
                    if let Some(updated) = rewrite_tracker_url_host(url, from_domain, to_domain)? {
                        urls.push(updated);
                    } else {
                        urls.push(url.trim().to_owned());
                    }
                }
                next.push(urls);
            }
            next
        }
        TrackerBatchOperation::RotatePasskey {
            domain,
            new_passkey,
        } => {
            let _ = validate_passkey_value(new_passkey)?;
            if let Some(filter) = domain.as_deref() {
                let norm = normalize_domain_filter(filter);
                validate_domain_pattern(&norm)?;
            }
            let mut next = Vec::with_capacity(tiers.len());
            for tier in tiers {
                let mut urls = Vec::with_capacity(tier.len());
                for url in tier {
                    if let Some(updated) =
                        rotate_tracker_url_passkey(url, new_passkey, domain.as_deref())?
                    {
                        urls.push(updated);
                    } else {
                        urls.push(url.trim().to_owned());
                    }
                }
                next.push(urls);
            }
            next
        }
        TrackerBatchOperation::ReplaceUrl { from_url, to_url } => {
            let target = from_url.trim();
            if target.is_empty() {
                return Err(TrackerOpsError::InvalidReplacementUrl(
                    "source URL cannot be empty".to_owned(),
                ));
            }
            let replacement = validate_full_tracker_url(to_url)?;
            let mut next = Vec::with_capacity(tiers.len());
            for tier in tiers {
                let mut urls = Vec::with_capacity(tier.len());
                for url in tier {
                    let trimmed = url.trim();
                    if trimmed == target || redact_tracker_url_passkey(trimmed) == target {
                        urls.push(replacement.clone());
                    } else {
                        urls.push(trimmed.to_owned());
                    }
                }
                next.push(urls);
            }
            next
        }
        TrackerBatchOperation::AddTracker { url, tier } => {
            let clean = validate_full_tracker_url(url)?;
            let mut next: Vec<Vec<String>> = tiers
                .iter()
                .map(|t| t.iter().map(|u| u.trim().to_owned()).collect())
                .collect();
            match tier {
                Some(idx) if *idx < next.len() => {
                    if let Some(slot) = next.get_mut(*idx) {
                        slot.push(clean);
                    }
                }
                _ => {
                    next.push(vec![clean]);
                }
            }
            next
        }
        TrackerBatchOperation::RemoveDomain { domain } => {
            let norm = normalize_domain_filter(domain);
            validate_domain_pattern(&norm)?;
            let mut next = Vec::with_capacity(tiers.len());
            for tier in tiers {
                let mut urls = Vec::new();
                for url in tier {
                    let trimmed = url.trim();
                    let matches = tracker_domain_from_url(trimmed)
                        .is_some_and(|host| domain_matches(&norm, &host));
                    if !matches {
                        urls.push(trimmed.to_owned());
                    }
                }
                next.push(urls);
            }
            next
        }
    };

    // Deduplicate across tiers while stripping empty entries.
    let mut seen = HashSet::new();
    let mut normalized = Vec::new();
    for tier in out.drain(..) {
        let mut clean_tier = Vec::new();
        for url in tier {
            let trimmed = url.trim();
            if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
                clean_tier.push(trimmed.to_owned());
            }
        }
        if !clean_tier.is_empty() {
            normalized.push(clean_tier);
        }
    }

    if normalized == tiers {
        Ok(None)
    } else {
        Ok(Some(normalized))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_filter_and_wildcard_matching() {
        assert_eq!(
            normalize_domain_filter("https://Tracker.Example.org:8443/announce?passkey=abc"),
            "tracker.example.org"
        );
        assert_eq!(normalize_domain_filter("*.Example.ORG"), "*.example.org");
        assert!(domain_matches("*.example.org", "tracker.example.org"));
        assert!(domain_matches("*.example.org", "a.b.example.org"));
        assert!(domain_matches("*.example.org", "example.org"));
        assert!(!domain_matches("*.example.org", "badexample.org"));
        assert!(!domain_matches("tracker.example.org", "other.example.org"));
    }

    #[test]
    fn swap_domain_preserves_port_path_and_passkey() {
        let out = rewrite_tracker_url_host(
            "https://old.example:8443/announce?passkey=0123456789abcdef0123456789abcdef",
            "old.example",
            "new.example",
        )
        .unwrap_or_else(|e| panic!("unexpected error: {e}"));
        assert_eq!(
            out.as_deref(),
            Some("https://new.example:8443/announce?passkey=0123456789abcdef0123456789abcdef")
        );

        let udp = rewrite_tracker_url_host(
            "udp://old.example:6969/announce",
            "old.example",
            "new.example:1337",
        )
        .unwrap_or_else(|e| panic!("unexpected error: {e}"));
        assert_eq!(udp.as_deref(), Some("udp://new.example:1337/announce"));
    }

    #[test]
    fn rotate_passkey_supports_query_and_path_segments_and_redacts_debug() {
        let query_rotated = rotate_tracker_url_passkey(
            "https://priv.example/announce?passkey=oldsecret000011112222333344445555&foo=bar",
            "newsecret999988887777666655554444",
            Some("priv.example"),
        )
        .unwrap_or_else(|e| panic!("query rotate: {e}"));
        assert_eq!(
            query_rotated.as_deref(),
            Some("https://priv.example/announce?passkey=newsecret999988887777666655554444&foo=bar")
        );

        let path_rotated = rotate_tracker_url_passkey(
            "https://gazelle.example/0123456789abcdef0123456789abcdef/announce",
            "fedcba9876543210fedcba9876543210",
            None,
        )
        .unwrap_or_else(|e| panic!("path rotate: {e}"));
        assert_eq!(
            path_rotated.as_deref(),
            Some("https://gazelle.example/fedcba9876543210fedcba9876543210/announce")
        );

        // Domain mismatch leaves URL untouched.
        let skipped = rotate_tracker_url_passkey(
            "https://other.example/announce?passkey=keep",
            "newsecret999988887777666655554444",
            Some("priv.example"),
        )
        .unwrap_or_else(|e| panic!("skip: {e}"));
        assert_eq!(skipped, None);

        // Debug representation never reveals raw passkeys.
        let op = TrackerBatchOperation::RotatePasskey {
            domain: Some("priv.example".to_owned()),
            new_passkey: "SUPER_SECRET_PASSKEY_999".to_owned(),
        };
        let dbg = format!("{op:?}");
        assert!(!dbg.contains("SUPER_SECRET_PASSKEY_999"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn batch_ops_handle_add_remove_and_redacted_replace() {
        let initial = vec![vec![
            "https://priv.example/announce?passkey=old1111222233334444555566667777".to_owned(),
        ]];
        let swapped = apply_batch_op_to_tiers(
            &initial,
            &TrackerBatchOperation::ReplaceUrl {
                from_url: "https://priv.example/announce?passkey=<redacted>".to_owned(),
                to_url: "https://priv2.example/announce?passkey=new1111222233334444555566667777"
                    .to_owned(),
            },
        )
        .unwrap_or_else(|e| panic!("replace: {e}"));
        assert_eq!(
            swapped,
            Some(vec![vec![
                "https://priv2.example/announce?passkey=new1111222233334444555566667777".to_owned()
            ]])
        );

        let added = apply_batch_op_to_tiers(
            &initial,
            &TrackerBatchOperation::AddTracker {
                url: "udp://backup.example:6969/announce".to_owned(),
                tier: None,
            },
        )
        .unwrap_or_else(|e| panic!("add: {e}"));
        assert_eq!(added.as_ref().map(Vec::len), Some(2));

        let removed = apply_batch_op_to_tiers(
            added.as_deref().unwrap_or(&[]),
            &TrackerBatchOperation::RemoveDomain {
                domain: "priv.example".to_owned(),
            },
        )
        .unwrap_or_else(|e| panic!("remove: {e}"));
        assert_eq!(
            removed,
            Some(vec![vec!["udp://backup.example:6969/announce".to_owned()]])
        );
    }

    #[test]
    fn batch_ops_validate_swap_domain_and_rotate_passkey_even_on_empty_tiers() {
        let swap_err = apply_batch_op_to_tiers(
            &[],
            &TrackerBatchOperation::SwapDomain {
                from_domain: String::new(),
                to_domain: "new.example".to_owned(),
            },
        );
        assert!(swap_err.is_err());

        let to_err = apply_batch_op_to_tiers(
            &[],
            &TrackerBatchOperation::SwapDomain {
                from_domain: "old.example".to_owned(),
                to_domain: String::new(),
            },
        );
        assert!(to_err.is_err());

        let passkey_err = apply_batch_op_to_tiers(
            &[],
            &TrackerBatchOperation::RotatePasskey {
                domain: None,
                new_passkey: "bad/passkey?".to_owned(),
            },
        );
        assert!(passkey_err.is_err());

        let domain_err = apply_batch_op_to_tiers(
            &[],
            &TrackerBatchOperation::RotatePasskey {
                domain: Some("   ".to_owned()),
                new_passkey: "testkey".to_owned(),
            },
        );
        assert!(domain_err.is_err());
    }
}
