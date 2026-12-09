//! Built-in declarative automation for `bt-core`:
//! - Categories, bounded sanitized multi-tags, and Auto-TMM relocation
//! - Pre-start OS/simulated disk-space verification (`DiskSpaceProbe`)
//! - Atomic watch folders (`WatchFolderScanner`: parse & commit add BEFORE unlink/rename)
//! - Clean-room `#![forbid(unsafe_code)]` XXE-safe RSS 2.0 / Atom auto-downloader
//!   (`RssAutoDownloader`) routed strictly through `bt_net::NetTransport` with linear-time `regex`
//! - Zero-heap `bitset<10080>` weekly alt-speed scheduler (`AltSpeedScheduler`)
//! - Argv-only no-shell external hooks (`ExternalHookRunner`)

use std::collections::BTreeSet;

use bt_state::sanitize_resume_save_path;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::CoreError;

/// Total minutes in one week (`7 * 24 * 60`).
pub const MINUTES_PER_WEEK: usize = 7 * 24 * 60;
/// Fixed number of 64-bit words required for `bitset<10080>` (`10080 / 64 = 158`, zero heap allocs).
pub const WEEKLY_BITSET_WORDS: usize = MINUTES_PER_WEEK.div_ceil(64);
/// Default maximum RSS/Atom feed payload (`2 MiB`).
pub const DEFAULT_MAX_RSS_FEED_BYTES: usize = 2 * 1024 * 1024;
/// Default maximum `.torrent` file fetched from an RSS feed (`4 MiB` per `[L3]`).
pub const DEFAULT_MAX_RSS_TORRENT_ITEM_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum RSS item torrent fetches per `poll_once` invocation (`16` per `[L3]`).
pub const DEFAULT_MAX_RSS_FETCHES_PER_POLL: usize = 16;
/// Default maximum consecutive failed attempts per RSS item GUID before suppressing (`3` per `[L3]`).
pub const DEFAULT_MAX_RSS_ITEM_RETRIES: u32 = 3;
/// Default maximum `.torrent` file fetched from an RSS feed or watch folder (`32 MiB`).
pub const DEFAULT_MAX_TORRENT_FILE_BYTES: usize = 32 * 1024 * 1024;
/// Default maximum `.magnet` watch-folder file (`64 KiB`).
pub const DEFAULT_MAX_MAGNET_FILE_BYTES: usize = 64 * 1024;
/// Default bounded `seen_guids` history retained by [`RssAutoDownloader`].
pub const DEFAULT_MAX_SEEN_RSS_GUIDS: usize = 10_000;
/// Default linear-time compiled regex NFA/program size ceiling (`1 MiB`).
pub const DEFAULT_MAX_REGEX_SIZE: usize = 1024 * 1024;
/// Default linear-time compiled regex DFA cache ceiling (`2 MiB`).
pub const DEFAULT_MAX_REGEX_DFA_SIZE: usize = 2 * 1024 * 1024;
/// Default external hook timeout (`15 s`).
pub const DEFAULT_HOOK_TIMEOUT_MS: u64 = 15_000;
/// Maximum UTF-8 byte length of a single sanitized tag.
pub const MAX_TAG_LEN: usize = 64;
/// Maximum number of tags attached to a single torrent.
pub const MAX_TAGS_PER_TORRENT: usize = 64;
/// Maximum UTF-8 byte length of a category name.
pub const MAX_CATEGORY_NAME_LEN: usize = 128;

/// Errors produced by built-in automation primitives.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum AutomationError {
    #[error(
        "insufficient disk space at '{path}': available {available_bytes} B < required {required_bytes} B"
    )]
    InsufficientDiskSpace {
        path: String,
        available_bytes: u64,
        required_bytes: u64,
    },
    #[error("disk space probe failed for '{path}': {message}")]
    DiskProbeFailed { path: String, message: String },
    #[error("invalid category: {0}")]
    InvalidCategory(String),
    #[error("unknown category '{0}'")]
    UnknownCategory(String),
    #[error("invalid tag: {0}")]
    InvalidTag(String),
    #[error("invalid automation path: {0}")]
    InvalidPath(String),
    #[error("invalid watch folder rule: {0}")]
    InvalidWatchRule(String),
    #[error("invalid schedule parameters: {0}")]
    InvalidSchedule(String),
    #[error("invalid RSS regex pattern: {0}")]
    InvalidRegex(String),
    #[error("invalid RSS episode filter: {0}")]
    InvalidEpisodeFilter(String),
    #[error("RSS/Atom feed size {size} exceeds limit {limit}")]
    FeedTooLarge { size: usize, limit: usize },
    #[error("unsafe XML construct rejected: {0}")]
    UnsafeXmlRejected(String),
    #[error("malformed RSS/Atom XML: {0}")]
    InvalidFeedXml(String),
    #[error("external hook refuses shell/script wrapper '{program}' by default")]
    ScriptWrapperRefused { program: String },
    #[error("invalid external hook argument or environment entry: {0}")]
    InvalidHookArgument(String),
    #[error("failed to spawn external hook '{program}': {message}")]
    HookSpawnFailed { program: String, message: String },
    #[error("external hook '{program}' timed out after {timeout_ms} ms")]
    HookTimedOut { program: String, timeout_ms: u64 },
    #[error("external hook '{program}' failed with status {exit_code:?}: {stderr}")]
    HookFailed {
        program: String,
        exit_code: Option<i32>,
        stderr: String,
    },
    #[error("webhook error: {0}")]
    WebhookFailed(String),
    #[error("tracker policy error: {0}")]
    TrackerPolicy(#[from] crate::tracker_ops::TrackerOpsError),
    #[error("core error: {0}")]
    Core(#[from] CoreError),
}

// ============================================================================
// 1. Categories, Multi-Tags & Auto-TMM
// ============================================================================

/// Declarative category configuration mapping a category name to save/temp directories.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryConfig {
    pub name: String,
    pub save_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temp_path: Option<String>,
}

impl CategoryConfig {
    /// Validates and normalizes category name, `save_path`, and optional `temp_path`.
    pub fn sanitize(mut self) -> Result<Self, AutomationError> {
        self.name = sanitize_category_name(&self.name)?;
        self.save_path = sanitize_resume_save_path(&self.save_path)
            .map_err(|e| AutomationError::InvalidPath(e.to_string()))?;
        self.temp_path = match self.temp_path {
            Some(ref raw) if !raw.trim().is_empty() => Some(
                sanitize_resume_save_path(raw)
                    .map_err(|e| AutomationError::InvalidPath(e.to_string()))?,
            ),
            _ => None,
        };
        Ok(self)
    }
}

/// Validates and trims a category name.
pub fn sanitize_category_name(raw: &str) -> Result<String, AutomationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_CATEGORY_NAME_LEN {
        return Err(AutomationError::InvalidCategory(
            "category name must be 1..=128 bytes".to_owned(),
        ));
    }
    if trimmed.contains(['/', '\\', '\0'])
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
    {
        return Err(AutomationError::InvalidCategory(format!(
            "category name contains unsafe path characters: '{trimmed}'"
        )));
    }
    if trimmed.chars().any(|c| {
        let u = c as u32;
        c.is_control() || u == 0x7F || bt_metainfo::path::is_forbidden_bidi_or_bom(c)
    }) {
        return Err(AutomationError::InvalidCategory(
            "category name contains control or BiDi characters".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validates and trims a single torrent tag.
pub fn sanitize_tag(raw: &str) -> Result<String, AutomationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_TAG_LEN {
        return Err(AutomationError::InvalidTag(
            "tag must be 1..=64 bytes".to_owned(),
        ));
    }
    if trimmed.contains([',', '\0']) {
        return Err(AutomationError::InvalidTag(format!(
            "tag cannot contain ',' or NUL: '{trimmed}'"
        )));
    }
    if trimmed.chars().any(|c| {
        let u = c as u32;
        c.is_control() || u == 0x7F || bt_metainfo::path::is_forbidden_bidi_or_bom(c)
    }) {
        return Err(AutomationError::InvalidTag(
            "tag contains control or BiDi characters".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validates and collects an arbitrary sequence of tags into a bounded sorted [`BTreeSet`].
pub fn sanitize_tags<I, S>(iter: I) -> Result<BTreeSet<String>, AutomationError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut set = BTreeSet::new();
    for raw in iter {
        let clean = sanitize_tag(raw.as_ref())?;
        set.insert(clean);
        if set.len() > MAX_TAGS_PER_TORRENT {
            return Err(AutomationError::InvalidTag(format!(
                "torrent tag count exceeds cap {MAX_TAGS_PER_TORRENT}"
            )));
        }
    }
    Ok(set)
}

/// Per-torrent category, multi-tags, and Auto-TMM state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorrentAutomationMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default)]
    pub tags: BTreeSet<String>,
    #[serde(default)]
    pub auto_tmm: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manual_save_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_save_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ratio_limit_milli: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seeding_time_limit_mins: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inactive_seeding_time_limit_mins: Option<i64>,
}

/// Request payload updating a torrent's category, tags, and/or Auto-TMM mode.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorrentMetadataUpdate {
    /// Outer `Some(None)` clears category; `Some(Some(name))` sets category; `None` leaves unchanged.
    #[serde(default)]
    pub category: Option<Option<String>>,
    /// Replaces full tag set when `Some`.
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    /// Adds tags incrementally when non-empty.
    #[serde(default)]
    pub add_tags: Vec<String>,
    /// Removes tags incrementally when non-empty.
    #[serde(default)]
    pub remove_tags: Vec<String>,
    /// Toggles Automatic Torrent Management (`auto_tmm`) when `Some`.
    #[serde(default)]
    pub auto_tmm: Option<bool>,
    /// Optional explicit manual save path recorded when `auto_tmm == false`.
    #[serde(default)]
    pub manual_save_path: Option<String>,
}

/// Recorded atomic storage relocation event produced by Auto-TMM.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelocationRecord {
    pub torrent_id: u64,
    pub from_path: Option<String>,
    pub to_path: String,
    pub committed: bool,
}

mod disk_probe;
mod hooks;
mod manager;
mod rss_xml;
mod rules;
mod scheduler;
mod watch;

pub use disk_probe::{
    DiskSpacePolicy, DiskSpaceProbe, OsDiskSpaceProbe, SimDiskSpaceProbe,
    verify_pre_start_disk_space,
};
pub use hooks::{
    ExternalHookConfig, ExternalHookRunner, HookEvent, HookExecutionResult, HookMetadata,
};
pub(crate) use hooks::{is_dangerous_hook_env_key, is_shell_or_script_wrapper};
pub use manager::AutomationManager;
pub use rss_xml::{RssFeedItem, parse_rss_or_atom};
pub use rules::{
    EpisodeClause, RssAutoDownloader, RssConfig, RssEpisodeFilter, RssFeedConfig, RssPollReport,
    RssRule, extract_season_episode,
};
pub use scheduler::{
    AltSpeedScheduler, BandwidthLimits, UnixSecondsSource, system_unix_seconds_source,
};
pub use watch::{
    WatchFolderItemOutcome, WatchFolderOutcomeKind, WatchFolderRule, WatchFolderScanner,
    WatchScanReport, resolve_staging_add_plan,
};

pub(super) const fn default_true() -> bool {
    true
}

/// Runtime network/privacy settings updated via `PUT /api/v1/admin/network`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkSettingsSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compartment_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_interface_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strict_kill_switch: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppress_v6_if_v4_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_family: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stealth_mode: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bep27_private_lockdown: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_https_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_bind_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_bind_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_nat_pmp_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_nat_pmp_gateway: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doh_or_dot_endpoints: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks5_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks5_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks5_proxy_hostnames: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks5_udp_associate: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks5_bind_interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i2p_sam_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_tcp_listener: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_utp: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_dht: Option<bool>,
}

#[cfg(test)]
mod sec_tests {
    use super::rss_xml::MAX_XML_DEPTH;
    use super::*;

    #[test]
    fn rss_2mib_amp_flood_and_deep_nesting_finish_linearly_in_milliseconds() {
        let t0 = std::time::Instant::now();
        let flood = vec![b'&'; DEFAULT_MAX_RSS_FEED_BYTES];
        let items = parse_rss_or_atom(&flood, DEFAULT_MAX_RSS_FEED_BYTES)
            .unwrap_or_else(|e| panic!("amp: {e}"));
        assert!(items.is_empty());
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(3_000),
            "2 MiB ampersand flood must run in O(n) ms, took {:?}",
            t0.elapsed()
        );

        let mut deep_xml = String::from("<rss>");
        for _ in 0..(MAX_XML_DEPTH + 10) {
            deep_xml.push_str("<a>");
        }
        deep_xml.push_str(&"x".repeat(512 * 1024));
        let t1 = std::time::Instant::now();
        let Err(err) = parse_rss_or_atom(deep_xml.as_bytes(), DEFAULT_MAX_RSS_FEED_BYTES) else {
            panic!("deep nesting past MAX_XML_DEPTH must fail");
        };
        assert!(matches!(err, AutomationError::InvalidFeedXml(_)));
        assert!(
            t1.elapsed() < std::time::Duration::from_millis(3_000),
            "deep XML nesting check must abort immediately while streaming, took {:?}",
            t1.elapsed()
        );
    }

    #[test]
    fn alt_speed_hour_grid_round_trips_week_boundaries() {
        let mut sched = AltSpeedScheduler::new(
            true,
            BandwidthLimits::default(),
            BandwidthLimits {
                download_kib_s: 400,
                upload_kib_s: 100,
            },
        );
        let mut grid = vec![false; 168];
        // Sunday 00:00 UTC and Saturday 23:00 UTC
        if let Some(slot) = grid.first_mut() {
            *slot = true;
        }
        if let Some(slot) = grid.get_mut(167) {
            *slot = true;
        }
        sched
            .set_hour_grid_utc(&grid)
            .unwrap_or_else(|e| panic!("set_hour_grid_utc failed: {e}"));
        assert_eq!(sched.to_hour_grid_utc(), grid);
        assert_eq!(sched.active_minute_count(), 120);
        assert!(sched.is_alt_effective(0));
        assert!(sched.is_alt_effective(10_079));
        assert!(!sched.is_alt_effective(60));
        assert!(sched.set_hour_grid_utc(&[false; 10]).is_err());
    }
}
