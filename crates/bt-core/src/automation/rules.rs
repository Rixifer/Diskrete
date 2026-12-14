use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::{Arc, LazyLock};

use bt_metainfo::{TorrentId, parse_magnet_uri};
use bt_net::{NetTransport, PrivacyPolicy, StrictTlsConfig};
use bt_state::{TorrentResumeRecord, sanitize_resume_save_path};
use bt_tracker::SsrfPolicy;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::{
    AutomationError, AutomationManager, DEFAULT_MAX_REGEX_DFA_SIZE, DEFAULT_MAX_REGEX_SIZE,
    DEFAULT_MAX_RSS_FEED_BYTES, DEFAULT_MAX_RSS_FETCHES_PER_POLL, DEFAULT_MAX_RSS_ITEM_RETRIES,
    DEFAULT_MAX_RSS_TORRENT_ITEM_BYTES, DEFAULT_MAX_SEEN_RSS_GUIDS, RssFeedItem, default_true,
    resolve_staging_add_plan, sanitize_category_name, sanitize_tags,
};
use crate::parser_worker::{InProcessParser, ParserBackend};
use crate::webseed::{WebSeedClient, WebSeedConfig};
use crate::{CoreError, SessionHandle};

/// Configured RSS/Atom feed subscription.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RssFeedConfig {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_rss_refresh_secs")]
    pub refresh_interval_secs: u64,
}

const fn default_rss_refresh_secs() -> u64 {
    900
}

/// Parsed episode filter supporting `SxxEyy`, `SxxEyy-Ezz`, `SxxEyy-SwwEzz`, `SxE`, and numeric ranges.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RssEpisodeFilter {
    pub raw: String,
    pub clauses: Vec<EpisodeClause>,
}

/// Single inclusive episode range clause.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpisodeClause {
    pub start_season: Option<u32>,
    pub start_episode: u32,
    pub end_season: Option<u32>,
    pub end_episode: Option<u32>,
}

impl RssEpisodeFilter {
    /// Parses an episode filter expression such as `"S01E01-E12"`, `"S02E05"`, `"1x03-08"`, or `"5-10"`.
    pub fn parse(raw: &str) -> Result<Self, AutomationError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(AutomationError::InvalidEpisodeFilter(
                "episode filter cannot be empty".to_owned(),
            ));
        }
        let mut clauses = Vec::new();
        for part in trimmed.split([',', ';']) {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            clauses.push(parse_episode_clause(p)?);
        }
        if clauses.is_empty() {
            return Err(AutomationError::InvalidEpisodeFilter(
                "episode filter contains no valid clauses".to_owned(),
            ));
        }
        Ok(Self {
            raw: trimmed.to_owned(),
            clauses,
        })
    }

    /// Returns `true` if `title` contains a season/episode matching any clause.
    #[must_use]
    pub fn matches_title(&self, title: &str) -> bool {
        let Some((season_opt, ep)) = extract_season_episode(title) else {
            return false;
        };
        self.clauses.iter().any(|c| c.matches(season_opt, ep))
    }
}

impl EpisodeClause {
    fn matches(self, season_opt: Option<u32>, ep: u32) -> bool {
        match (self.start_season, self.end_season) {
            (Some(ss), Some(es)) => {
                let Some(s) = season_opt else {
                    return false;
                };
                if ss == es {
                    if s != ss {
                        return false;
                    }
                    ep >= self.start_episode && self.end_episode.is_none_or(|ee| ep <= ee)
                } else {
                    let cur_key = (s, ep);
                    let start_key = (ss, self.start_episode);
                    let end_key = (es, self.end_episode.unwrap_or(u32::MAX));
                    cur_key >= start_key && cur_key <= end_key
                }
            }
            (Some(ss), None) => {
                let Some(s) = season_opt else {
                    return false;
                };
                if s < ss {
                    false
                } else if s == ss {
                    ep >= self.start_episode && self.end_episode.is_none_or(|ee| ep <= ee)
                } else {
                    self.end_episode.is_none()
                }
            }
            (None, _) => ep >= self.start_episode && self.end_episode.is_none_or(|ee| ep <= ee),
        }
    }
}

fn parse_episode_clause(clause: &str) -> Result<EpisodeClause, AutomationError> {
    if let Some((lhs, rhs)) = clause.split_once('-') {
        let l = lhs.trim();
        let r = rhs.trim();
        let (ls, le) = parse_episode_token(l)?;
        if r.is_empty() {
            return Ok(EpisodeClause {
                start_season: ls,
                start_episode: le,
                end_season: ls,
                end_episode: None,
            });
        }
        let (rs, re) = parse_episode_token(r)?;
        let end_season = rs.or(ls);
        if let (Some(s1), Some(s2)) = (ls, end_season)
            && (s2, re) < (s1, le)
        {
            return Err(AutomationError::InvalidEpisodeFilter(format!(
                "descending season/episode range '{clause}'"
            )));
        }
        if ls.is_none() && re < le {
            return Err(AutomationError::InvalidEpisodeFilter(format!(
                "descending episode range '{clause}'"
            )));
        }
        return Ok(EpisodeClause {
            start_season: ls,
            start_episode: le,
            end_season,
            end_episode: Some(re),
        });
    }

    let (s, e) = parse_episode_token(clause)?;
    Ok(EpisodeClause {
        start_season: s,
        start_episode: e,
        end_season: s,
        end_episode: Some(e),
    })
}

fn parse_episode_token(tok: &str) -> Result<(Option<u32>, u32), AutomationError> {
    let up = tok.trim().to_ascii_uppercase();
    if let Some(after_s) = up.strip_prefix('S')
        && let Some((s_str, e_str)) = after_s.split_once('E')
    {
        let s = s_str.parse::<u32>().map_err(|_| {
            AutomationError::InvalidEpisodeFilter(format!("invalid season in '{tok}'"))
        })?;
        let e = e_str.parse::<u32>().map_err(|_| {
            AutomationError::InvalidEpisodeFilter(format!("invalid episode in '{tok}'"))
        })?;
        return Ok((Some(s), e));
    }
    if let Some((s_str, e_str)) = up.split_once('X') {
        let s = s_str.parse::<u32>().map_err(|_| {
            AutomationError::InvalidEpisodeFilter(format!("invalid season in '{tok}'"))
        })?;
        let e = e_str.parse::<u32>().map_err(|_| {
            AutomationError::InvalidEpisodeFilter(format!("invalid episode in '{tok}'"))
        })?;
        return Ok((Some(s), e));
    }
    let clean_e = up.strip_prefix('E').unwrap_or(&up);
    let e = clean_e.parse::<u32>().map_err(|_| {
        AutomationError::InvalidEpisodeFilter(format!("invalid episode token '{tok}'"))
    })?;
    Ok((None, e))
}

static RE_SXE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    RegexBuilder::new(r"(?i)\bS(\d{1,4})E(\d{1,4})\b")
        .size_limit(65_536)
        .build()
        .ok()
});
static RE_NUM_X: LazyLock<Option<Regex>> = LazyLock::new(|| {
    RegexBuilder::new(r"(?i)\b(\d{1,4})x(\d{1,4})\b")
        .size_limit(65_536)
        .build()
        .ok()
});
static RE_EP_WORD: LazyLock<Option<Regex>> = LazyLock::new(|| {
    RegexBuilder::new(r"(?i)\b(?:ep|episode)\.?\s*#?(\d{1,4})\b")
        .size_limit(65_536)
        .build()
        .ok()
});
static RE_DASH_EP: LazyLock<Option<Regex>> = LazyLock::new(|| {
    RegexBuilder::new(r"\s-\s(\d{1,4})(?:\s|$|\[|\()")
        .size_limit(65_536)
        .build()
        .ok()
});

/// Extracts `(Option<season>, episode)` from a release title (`S01E05`, `1x05`, `Ep 05`, etc.).
#[must_use]
pub fn extract_season_episode(title: &str) -> Option<(Option<u32>, u32)> {
    if let Some(sxe) = RE_SXE.as_ref()
        && let Some(cap) = sxe.captures(title)
        && let (Some(sm), Some(em)) = (cap.get(1), cap.get(2))
        && let (Ok(s), Ok(e)) = (sm.as_str().parse::<u32>(), em.as_str().parse::<u32>())
    {
        return Some((Some(s), e));
    }

    if let Some(num_x) = RE_NUM_X.as_ref()
        && let Some(cap) = num_x.captures(title)
        && let (Some(sm), Some(em)) = (cap.get(1), cap.get(2))
        && let (Ok(s), Ok(e)) = (sm.as_str().parse::<u32>(), em.as_str().parse::<u32>())
    {
        return Some((Some(s), e));
    }

    if let Some(ep_word) = RE_EP_WORD.as_ref()
        && let Some(cap) = ep_word.captures(title)
        && let Some(em) = cap.get(1)
        && let Ok(e) = em.as_str().parse::<u32>()
    {
        return Some((None, e));
    }

    if let Some(dash_ep) = RE_DASH_EP.as_ref()
        && let Some(cap) = dash_ep.captures(title)
        && let Some(em) = cap.get(1)
        && let Ok(e) = em.as_str().parse::<u32>()
    {
        return Some((None, e));
    }

    None
}

/// Declarative RSS matching rule using linear-time `regex` matching.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RssRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub feed_urls: Vec<String>,
    #[serde(default)]
    pub must_contain: String,
    #[serde(default)]
    pub must_not_contain: String,
    #[serde(default = "default_true")]
    pub use_regex: bool,
    #[serde(default = "default_true")]
    pub ignore_case: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub episode_filter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub save_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default)]
    pub tags: BTreeSet<String>,
    #[serde(default)]
    pub add_paused: bool,
    #[serde(default)]
    pub auto_tmm: bool,
}

impl RssRule {
    /// Validates regex patterns, episode filter syntax, save path, category, and tags.
    pub fn validate(&self, limits: &RssConfig) -> Result<(), AutomationError> {
        if self.id.trim().is_empty() {
            return Err(AutomationError::InvalidRegex(
                "RSS rule id cannot be empty".to_owned(),
            ));
        }
        let _ = compile_rss_regex(
            &self.must_contain,
            self.use_regex,
            self.ignore_case,
            limits.regex_size_limit,
            limits.regex_dfa_size_limit,
        )?;
        let _ = compile_rss_regex(
            &self.must_not_contain,
            self.use_regex,
            self.ignore_case,
            limits.regex_size_limit,
            limits.regex_dfa_size_limit,
        )?;
        if let Some(ref ep) = self.episode_filter
            && !ep.trim().is_empty()
        {
            let _ = RssEpisodeFilter::parse(ep)?;
        }
        if let Some(ref sp) = self.save_path
            && !sp.trim().is_empty()
        {
            let _ = sanitize_resume_save_path(sp)
                .map_err(|e| AutomationError::InvalidPath(e.to_string()))?;
        }
        if let Some(ref cat) = self.category
            && !cat.trim().is_empty()
        {
            let _ = sanitize_category_name(cat)?;
        }
        let _ = sanitize_tags(&self.tags)?;
        Ok(())
    }
}

fn compile_rss_regex(
    raw: &str,
    use_regex: bool,
    ignore_case: bool,
    size_limit: usize,
    dfa_size_limit: usize,
) -> Result<Option<regex::Regex>, AutomationError> {
    if raw.is_empty() {
        return Ok(None);
    }
    let pattern = if use_regex {
        raw.to_owned()
    } else {
        regex::escape(raw)
    };
    RegexBuilder::new(&pattern)
        .case_insensitive(ignore_case)
        .size_limit(size_limit)
        .dfa_size_limit(dfa_size_limit)
        .build()
        .map(Some)
        .map_err(|e| AutomationError::InvalidRegex(e.to_string()))
}

/// Configuration limits for [`RssAutoDownloader`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RssConfig {
    pub max_feed_bytes: usize,
    pub max_torrent_bytes: usize,
    pub max_seen_guids: usize,
    pub max_fetches_per_poll: usize,
    pub max_item_retries: u32,
    pub regex_size_limit: usize,
    pub regex_dfa_size_limit: usize,
    pub ssrf_policy: SsrfPolicy,
    pub allow_idna: bool,
    pub allow_i2p_mixed: bool,
}

impl Default for RssConfig {
    fn default() -> Self {
        Self {
            max_feed_bytes: DEFAULT_MAX_RSS_FEED_BYTES,
            max_torrent_bytes: DEFAULT_MAX_RSS_TORRENT_ITEM_BYTES,
            max_seen_guids: DEFAULT_MAX_SEEN_RSS_GUIDS,
            max_fetches_per_poll: DEFAULT_MAX_RSS_FETCHES_PER_POLL,
            max_item_retries: DEFAULT_MAX_RSS_ITEM_RETRIES,
            regex_size_limit: DEFAULT_MAX_REGEX_SIZE,
            regex_dfa_size_limit: DEFAULT_MAX_REGEX_DFA_SIZE,
            ssrf_policy: SsrfPolicy::Strict,
            allow_idna: false,
            allow_i2p_mixed: false,
        }
    }
}

/// Summary of one [`RssAutoDownloader::poll_once`] execution.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RssPollReport {
    pub feeds_polled: usize,
    pub items_seen: usize,
    pub matched: usize,
    pub added_torrents: Vec<u64>,
    pub skipped_seen: usize,
    pub skipped_duplicates: usize,
    pub errors: Vec<String>,
}

/// Compartment-isolated RSS/Atom auto-downloader using linear-time `regex` matching and
/// bounded single-fire deduplication (`seen_guids`).
pub struct RssAutoDownloader {
    config: RssConfig,
    http: WebSeedClient,
    parser_backend: Arc<dyn ParserBackend>,
    has_custom_parser: bool,
    seen_order: VecDeque<String>,
    seen_set: BTreeSet<String>,
    failed_guid_counts: BTreeMap<String, u32>,
    failed_guid_order: VecDeque<String>,
    compartment_epoch_rx: parking_lot::Mutex<Option<tokio::sync::watch::Receiver<u64>>>,
}

struct CompiledRssRule<'a> {
    rule: &'a RssRule,
    must_contain: Option<regex::Regex>,
    must_not_contain: Option<regex::Regex>,
    episode_filter: Option<RssEpisodeFilter>,
}

impl<'a> CompiledRssRule<'a> {
    fn compile(
        rule: &'a RssRule,
        regex_size_limit: usize,
        regex_dfa_size_limit: usize,
    ) -> Result<Self, AutomationError> {
        let must_contain = compile_rss_regex(
            &rule.must_contain,
            rule.use_regex,
            rule.ignore_case,
            regex_size_limit,
            regex_dfa_size_limit,
        )?;
        let must_not_contain = compile_rss_regex(
            &rule.must_not_contain,
            rule.use_regex,
            rule.ignore_case,
            regex_size_limit,
            regex_dfa_size_limit,
        )?;
        let episode_filter = match rule.episode_filter {
            Some(ref ep_spec) if !ep_spec.trim().is_empty() => {
                Some(RssEpisodeFilter::parse(ep_spec)?)
            }
            _ => None,
        };
        Ok(Self {
            rule,
            must_contain,
            must_not_contain,
            episode_filter,
        })
    }

    fn matches(&self, feed_url: &str, item: &RssFeedItem) -> bool {
        if !self.rule.feed_urls.is_empty() && !self.rule.feed_urls.iter().any(|u| u == feed_url) {
            return false;
        }
        if let Some(ref pos_re) = self.must_contain
            && !pos_re.is_match(&item.title)
        {
            return false;
        }
        if let Some(ref neg_re) = self.must_not_contain
            && neg_re.is_match(&item.title)
        {
            return false;
        }
        if let Some(ref filter) = self.episode_filter
            && !filter.matches_title(&item.title)
        {
            return false;
        }
        true
    }
}

impl RssAutoDownloader {
    /// Creates an [`RssAutoDownloader`] bound strictly to `transport` (zero ambient sockets/DNS).
    #[must_use]
    pub fn new(transport: Arc<dyn NetTransport>, config: RssConfig) -> Self {
        let tls = StrictTlsConfig::system_roots()
            .or_else(|_| StrictTlsConfig::with_custom_roots(std::iter::empty()))
            .unwrap_or_else(|_| {
                // Unreachable unless empty root store construction fails; safe fallback.
                StrictTlsConfig::with_custom_roots(std::iter::empty())
                    .unwrap_or_else(|e| panic!("TLS init failed: {e}"))
            });
        Self::with_tls(transport, tls, PrivacyPolicy::default(), config)
    }

    /// Creates an [`RssAutoDownloader`] with explicit TLS root/pin configuration and privacy policy.
    #[must_use]
    pub fn with_tls(
        transport: Arc<dyn NetTransport>,
        tls: StrictTlsConfig,
        privacy: PrivacyPolicy,
        config: RssConfig,
    ) -> Self {
        let max_item_bytes = config
            .max_torrent_bytes
            .min(DEFAULT_MAX_RSS_TORRENT_ITEM_BYTES);
        let ws_cfg = WebSeedConfig {
            ssrf_policy: config.ssrf_policy,
            allow_idna: config.allow_idna,
            allow_i2p_mixed: config.allow_i2p_mixed,
            allow_remote_proxy_dns_webseeds: false,
            max_redirects: 5,
            max_body_bytes: max_item_bytes.max(config.max_feed_bytes),
        };
        let compartment_epoch_rx = transport.subscribe_compartment_epoch();
        let http = WebSeedClient::new(transport, tls, privacy, ws_cfg);
        Self {
            config,
            http,
            parser_backend: Arc::new(InProcessParser),
            has_custom_parser: false,
            seen_order: VecDeque::new(),
            seen_set: BTreeSet::new(),
            failed_guid_counts: BTreeMap::new(),
            failed_guid_order: VecDeque::new(),
            compartment_epoch_rx: parking_lot::Mutex::new(compartment_epoch_rx),
        }
    }

    /// Overrides the [`ParserBackend`] used by this poller for RSS XML and fetched `.torrent` payloads.
    #[must_use]
    pub fn with_parser_backend(mut self, backend: Arc<dyn ParserBackend>) -> Self {
        self.parser_backend = backend;
        self.has_custom_parser = true;
        self
    }

    /// Drops all idle keep-alive HTTP/TLS connections cached by this RSS downloader.
    pub fn clear_pool(&self) {
        self.http.clear_pool();
    }

    /// Returns the number of idle keep-alive connections currently cached by this RSS downloader.
    #[must_use]
    pub fn pool_idle_count(&self) -> usize {
        self.http.pool_idle_count()
    }

    /// Evaluates whether `item` matches `rule` (`must_contain`, `must_not_contain`, `episode_filter`).
    pub fn item_matches_rule(
        &self,
        item: &RssFeedItem,
        rule: &RssRule,
    ) -> Result<bool, AutomationError> {
        if !rule.enabled {
            return Ok(false);
        }
        if let Some(pos_re) = compile_rss_regex(
            &rule.must_contain,
            rule.use_regex,
            rule.ignore_case,
            self.config.regex_size_limit,
            self.config.regex_dfa_size_limit,
        )? && !pos_re.is_match(&item.title)
        {
            return Ok(false);
        }
        if let Some(neg_re) = compile_rss_regex(
            &rule.must_not_contain,
            rule.use_regex,
            rule.ignore_case,
            self.config.regex_size_limit,
            self.config.regex_dfa_size_limit,
        )? && neg_re.is_match(&item.title)
        {
            return Ok(false);
        }
        if let Some(ref ep_spec) = rule.episode_filter
            && !ep_spec.trim().is_empty()
        {
            let filter = RssEpisodeFilter::parse(ep_spec)?;
            if !filter.matches_title(&item.title) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Returns `true` if `guid` is already recorded in the bounded single-fire history.
    #[must_use]
    pub fn has_seen_guid(&self, guid: &str) -> bool {
        self.seen_set.contains(guid)
    }

    /// Returns consecutive failed attempt count recorded for `guid`.
    #[must_use]
    pub fn failure_count_for_guid(&self, guid: &str) -> u32 {
        self.failed_guid_counts.get(guid).copied().unwrap_or(0)
    }

    /// Records `guid` in the bounded single-fire deduplication ring buffer.
    pub fn mark_seen_guid(&mut self, guid: String) {
        if self.seen_set.contains(&guid) {
            return;
        }
        let cap = self.config.max_seen_guids.max(1);
        while self.seen_order.len() >= cap {
            if let Some(oldest) = self.seen_order.pop_front() {
                self.seen_set.remove(&oldest);
            }
        }
        self.seen_set.insert(guid.clone());
        self.seen_order.push_back(guid);
    }

    /// Records one failed attempt for `guid` within the bounded failure map (`max_seen_guids`),
    /// evicting oldest entries FIFO if saturated, and returns the updated failure count.
    pub fn record_failed_guid(&mut self, guid: String) -> u32 {
        let cap = self.config.max_seen_guids.max(1);
        if !self.failed_guid_counts.contains_key(&guid) {
            while self.failed_guid_counts.len() >= cap {
                let Some(oldest) = self.failed_guid_order.pop_front() else {
                    break;
                };
                self.failed_guid_counts.remove(&oldest);
            }
            self.failed_guid_order.push_back(guid.clone());
            if self.failed_guid_order.len() > cap.saturating_mul(2) {
                let counts = &self.failed_guid_counts;
                self.failed_guid_order.retain(|k| counts.contains_key(k));
            }
        }
        let count = self.failed_guid_counts.entry(guid).or_insert(0);
        *count = count.saturating_add(1);
        *count
    }

    /// Returns the number of distinct GUIDs currently tracked in `failed_guid_counts`.
    #[must_use]
    pub fn failed_guid_len(&self) -> usize {
        self.failed_guid_counts.len()
    }

    fn sync_compartment_epoch(&self) {
        let mut guard = self.compartment_epoch_rx.lock();
        if let Some(ref mut rx) = *guard
            && rx.has_changed().unwrap_or(true)
        {
            let _ = rx.borrow_and_update();
            self.http.clear_pool();
        }
    }

    /// Fetches and parses one RSS 2.0 / Atom feed strictly inside `bt_net::NetTransport`.
    pub async fn fetch_feed(&self, url: &str) -> Result<Vec<RssFeedItem>, AutomationError> {
        self.sync_compartment_epoch();
        let parser = Arc::clone(&self.parser_backend);
        self.fetch_feed_with_backend(url, parser).await
    }

    /// Fetches one RSS 2.0 / Atom feed inside `bt_net::NetTransport` and parses XML via `parser`.
    pub async fn fetch_feed_with_backend(
        &self,
        url: &str,
        parser: Arc<dyn ParserBackend>,
    ) -> Result<Vec<RssFeedItem>, AutomationError> {
        self.sync_compartment_epoch();
        let max_feed_bytes = self.config.max_feed_bytes;
        let feed_scope = rss_feed_isolation_scope(url);
        let body = self
            .http
            .fetch_url_bytes_scoped(url, max_feed_bytes, false, Some(&feed_scope))
            .await?;
        tokio::task::spawn_blocking(move || parser.parse_rss_or_atom(&body, max_feed_bytes))
            .await
            .map_err(|e| AutomationError::InvalidFeedXml(format!("RSS parser task failed: {e}")))?
    }

    /// Polls all enabled RSS feeds configured in `automation`, matches enabled rules,
    /// downloads matching `.torrent` / `magnet:` targets through `NetTransport`, checks
    /// pre-start disk space, adds to `session`, and records seen GUIDs on success.
    pub async fn poll_once(
        &mut self,
        session: &SessionHandle,
        automation: &AutomationManager,
    ) -> RssPollReport {
        self.sync_compartment_epoch();
        let feeds = automation.list_rss_feeds();
        let rules = automation.list_rss_rules();
        let default_save = automation.default_save_path();

        let mut report = RssPollReport::default();
        let max_fetches = self.config.max_fetches_per_poll.max(1);
        let max_retries = self.config.max_item_retries.max(1);
        let mut fetches_this_poll = 0_usize;

        // Precompile every enabled rule once per poll instead of O(items * rules) compilations (`M27`).
        let mut compiled_rules: Vec<CompiledRssRule<'_>> = Vec::with_capacity(rules.len());
        for rule in &rules {
            if !rule.enabled {
                continue;
            }
            if let Ok(compiled) = CompiledRssRule::compile(
                rule,
                self.config.regex_size_limit,
                self.config.regex_dfa_size_limit,
            ) {
                compiled_rules.push(compiled);
            }
        }

        for feed in feeds {
            if !feed.enabled {
                continue;
            }
            self.sync_compartment_epoch();
            report.feeds_polled = report.feeds_polled.saturating_add(1);
            let parser = if self.has_custom_parser {
                Arc::clone(&self.parser_backend)
            } else {
                automation.parser_backend()
            };
            let items = match self.fetch_feed_with_backend(&feed.url, parser).await {
                Ok(it) => it,
                Err(err) => {
                    let safe_feed = bt_state::redact_sensitive(&feed.url);
                    let safe_err = bt_state::redact_sensitive(&err.to_string());
                    report
                        .errors
                        .push(format!("feed '{safe_feed}': {safe_err}"));
                    continue;
                }
            };

            for item in items {
                report.items_seen = report.items_seen.saturating_add(1);
                let dedup_key = item.dedup_key();
                if self.has_seen_guid(&dedup_key) {
                    report.skipped_seen = report.skipped_seen.saturating_add(1);
                    continue;
                }

                let matched_rule = compiled_rules
                    .iter()
                    .find(|compiled| compiled.matches(&feed.url, &item))
                    .map(|compiled| compiled.rule);

                let Some(rule) = matched_rule else {
                    continue;
                };
                report.matched = report.matched.saturating_add(1);

                let Some(dl_url) = item.download_url() else {
                    report.errors.push(format!(
                        "matched item '{}' has no link/enclosure",
                        item.title
                    ));
                    continue;
                };

                let is_magnet = dl_url
                    .get(..7)
                    .is_some_and(|p| p.eq_ignore_ascii_case("magnet:"));
                if !is_magnet {
                    if fetches_this_poll >= max_fetches {
                        report.errors.push(format!(
                            "per-poll RSS fetch cap ({max_fetches}) reached; deferring '{}'",
                            item.title
                        ));
                        continue;
                    }
                    fetches_this_poll = fetches_this_poll.saturating_add(1);
                }

                let base_save = rule.save_path.as_deref().unwrap_or(&default_save);
                let target_save =
                    automation.resolve_save_path_for_category(rule.category.as_deref(), base_save);

                match self
                    .dispatch_matched_item(session, automation, rule, dl_url, &target_save)
                    .await
                {
                    Ok(Some(tid)) => {
                        self.failed_guid_counts.remove(&dedup_key);
                        self.mark_seen_guid(dedup_key);
                        report.added_torrents.push(tid.0);
                    }
                    Ok(None) => {
                        self.failed_guid_counts.remove(&dedup_key);
                        self.mark_seen_guid(dedup_key);
                        report.skipped_duplicates = report.skipped_duplicates.saturating_add(1);
                    }
                    Err(err) => {
                        let count = self.record_failed_guid(dedup_key.clone());
                        let reached_limit = count >= max_retries;
                        report
                            .errors
                            .push(format!("item '{}' add error: {err}", item.title));
                        if reached_limit {
                            self.failed_guid_counts.remove(&dedup_key);
                            self.mark_seen_guid(dedup_key);
                            report.errors.push(format!(
                                "item '{}' suppressed after {max_retries} failed attempts",
                                item.title
                            ));
                        }
                    }
                }
            }
        }

        report
    }

    async fn dispatch_matched_item(
        &self,
        session: &SessionHandle,
        automation: &AutomationManager,
        rule: &RssRule,
        dl_url: &str,
        target_save: &str,
    ) -> Result<Option<TorrentId>, AutomationError> {
        if dl_url
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("magnet:"))
        {
            let magnet =
                parse_magnet_uri(dl_url).map_err(|e| AutomationError::Core(CoreError::from(e)))?;
            if session.lookup_by_info_hashes(&magnet.info_hashes).is_some() {
                return Ok(None);
            }
            if !rule.add_paused {
                automation.check_pre_start_disk_space(Path::new(target_save), 0)?;
            }
            let tid = automation.allocate_torrent_id(session);
            let (add_save, cfg_override) =
                resolve_staging_add_plan(session, automation, target_save);
            match session
                .add_magnet_paused(tid, add_save, magnet, cfg_override, rule.add_paused)
                .await
            {
                Ok(()) => {
                    automation.record_added_metadata(
                        tid,
                        rule.category.clone(),
                        rule.tags.clone(),
                        rule.auto_tmm,
                        target_save,
                    )?;
                    Ok(Some(tid))
                }
                Err(CoreError::DuplicateTorrent(_)) => Ok(None),
                Err(e) => Err(AutomationError::Core(e)),
            }
        } else {
            let max_item_bytes = self
                .config
                .max_torrent_bytes
                .min(DEFAULT_MAX_RSS_TORRENT_ITEM_BYTES);
            let torrent_bytes = self
                .http
                .fetch_url_bytes_scoped(dl_url, max_item_bytes, false, None)
                .await?;
            let parser = if self.has_custom_parser {
                Arc::clone(&self.parser_backend)
            } else {
                automation.parser_backend()
            };
            let meta = tokio::task::spawn_blocking(move || parser.parse_torrent(&torrent_bytes))
                .await
                .map_err(|e| {
                    AutomationError::InvalidFeedXml(format!("RSS torrent parser failed: {e}"))
                })?
                .map_err(|e| AutomationError::Core(CoreError::from(e)))?;
            if session.lookup_by_info_hashes(&meta.info_hashes).is_some() {
                return Ok(None);
            }
            if !rule.add_paused {
                automation.check_pre_start_disk_space(Path::new(target_save), meta.total_size)?;
            }
            let tid = automation.allocate_torrent_id(session);
            let (add_save, cfg_override) =
                resolve_staging_add_plan(session, automation, target_save);
            let resume = if rule.add_paused {
                let mut rec = TorrentResumeRecord::new(
                    tid,
                    meta.info_hashes,
                    &add_save,
                    u32::try_from(meta.piece_count()).unwrap_or(u32::MAX),
                );
                rec.paused = true;
                Some(rec)
            } else {
                None
            };
            match session
                .add_torrent_with_resume_paused(
                    tid,
                    add_save,
                    meta,
                    resume,
                    Vec::new(),
                    cfg_override,
                    rule.add_paused,
                )
                .await
            {
                Ok(()) => {
                    automation.record_added_metadata(
                        tid,
                        rule.category.clone(),
                        rule.tags.clone(),
                        rule.auto_tmm,
                        target_save,
                    )?;
                    Ok(Some(tid))
                }
                Err(CoreError::DuplicateTorrent(_)) => Ok(None),
                Err(e) => Err(AutomationError::Core(e)),
            }
        }
    }
}

fn rss_feed_isolation_scope(url: &str) -> String {
    use core::fmt::Write as _;

    let digest = Sha256::digest(url.as_bytes());
    let mut out = String::with_capacity(9_usize.saturating_add(64));
    out.push_str("rss-feed:");
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}
