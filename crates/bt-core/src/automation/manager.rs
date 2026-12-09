use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};

use bt_metainfo::TorrentId;
use bt_state::sanitize_resume_save_path;
use parking_lot::RwLock;

use super::{
    AltSpeedScheduler, AutomationError, BandwidthLimits, CategoryConfig, DiskSpacePolicy,
    DiskSpaceProbe, ExternalHookConfig, ExternalHookRunner, MAX_TAGS_PER_TORRENT,
    NetworkSettingsSnapshot, OsDiskSpaceProbe, RelocationRecord, RssConfig, RssFeedConfig, RssRule,
    TorrentAutomationMeta, TorrentMetadataUpdate, WatchFolderRule, sanitize_category_name,
    sanitize_tag, sanitize_tags, verify_pre_start_disk_space,
};
use crate::SessionHandle;
use crate::exec_launcher::{DirectExecRunner, ExecRunner};
use crate::parser_worker::{InProcessParser, ParserBackend};
use crate::rate_limit::SessionRateLimiter;

#[derive(Debug)]
struct AutomationState {
    default_save_path: String,
    auto_tmm_default: bool,
    disk_policy: DiskSpacePolicy,
    categories: BTreeMap<String, CategoryConfig>,
    torrents: BTreeMap<u64, TorrentAutomationMeta>,
    known_tags: BTreeSet<String>,
    watch_rules: Vec<WatchFolderRule>,
    rss_feeds: Vec<RssFeedConfig>,
    rss_rules: Vec<RssRule>,
    scheduler: AltSpeedScheduler,
    hooks: Vec<ExternalHookConfig>,
    webhooks: Vec<crate::webhook::WebhookConfig>,
    tracker_domain_policies: Vec<crate::tracker_ops::TrackerDomainPolicy>,
    network_settings: NetworkSettingsSnapshot,
    relocations: Vec<RelocationRecord>,
}

impl Default for AutomationState {
    fn default() -> Self {
        Self {
            default_save_path: "/downloads".to_owned(),
            auto_tmm_default: false,
            disk_policy: DiskSpacePolicy::default(),
            categories: BTreeMap::new(),
            torrents: BTreeMap::new(),
            known_tags: BTreeSet::new(),
            watch_rules: Vec::new(),
            rss_feeds: Vec::new(),
            rss_rules: Vec::new(),
            scheduler: AltSpeedScheduler::default(),
            hooks: Vec::new(),
            webhooks: Vec::new(),
            tracker_domain_policies: Vec::new(),
            network_settings: NetworkSettingsSnapshot::default(),
            relocations: Vec::new(),
        }
    }
}

/// Thread-safe automation coordinator owned by `ApiRuntime` / `bt-core` hosts.
pub struct AutomationManager {
    state: RwLock<AutomationState>,
    disk_probe: RwLock<Arc<dyn DiskSpaceProbe>>,
    parser_backend: RwLock<Arc<dyn ParserBackend>>,
    exec_runner: RwLock<Arc<dyn ExecRunner>>,
    rate_limiter: RwLock<Option<Arc<SessionRateLimiter>>>,
    last_week_minute: AtomicU16,
    next_id: AtomicU64,
}

impl Default for AutomationManager {
    fn default() -> Self {
        Self::new(Arc::new(OsDiskSpaceProbe))
    }
}

impl AutomationManager {
    /// Creates an [`AutomationManager`] backed by `disk_probe`.
    #[must_use]
    pub fn new(disk_probe: Arc<dyn DiskSpaceProbe>) -> Self {
        Self {
            state: RwLock::new(AutomationState::default()),
            disk_probe: RwLock::new(disk_probe),
            parser_backend: RwLock::new(Arc::new(InProcessParser)),
            exec_runner: RwLock::new(Arc::new(DirectExecRunner)),
            rate_limiter: RwLock::new(None),
            last_week_minute: AtomicU16::new(0),
            next_id: AtomicU64::new(10_000),
        }
    }

    /// Replaces the [`ParserBackend`] used by watch folders and RSS polling.
    pub fn set_parser_backend(&self, backend: Arc<dyn ParserBackend>) {
        *self.parser_backend.write() = backend;
    }

    /// Returns the configured [`ParserBackend`] (defaults to [`InProcessParser`]).
    #[must_use]
    pub fn parser_backend(&self) -> Arc<dyn ParserBackend> {
        Arc::clone(&self.parser_backend.read())
    }

    /// Replaces the [`ExecRunner`] used for external hooks and AV scanning.
    pub fn set_exec_runner(&self, runner: Arc<dyn ExecRunner>) {
        *self.exec_runner.write() = runner;
    }

    /// Returns the configured [`ExecRunner`] (defaults to [`DirectExecRunner`]).
    #[must_use]
    pub fn exec_runner(&self) -> Arc<dyn ExecRunner> {
        Arc::clone(&self.exec_runner.read())
    }

    /// Attaches a [`SessionRateLimiter`] so `set_scheduler`, `toggle_alt_speed`, and explicit
    /// scheduler ticks immediately enforce global download/upload limits on the peer data plane.
    pub fn attach_rate_limiter(&self, limiter: Arc<SessionRateLimiter>, current_week_minute: u16) {
        self.last_week_minute
            .store(current_week_minute, Ordering::Release);
        *self.rate_limiter.write() = Some(Arc::clone(&limiter));
        let limits = self
            .state
            .read()
            .scheduler
            .effective_limits(current_week_minute);
        limiter.apply_bandwidth_limits(limits);
    }

    /// Pushes effective bandwidth limits for `current_week_minute` to the attached [`SessionRateLimiter`].
    pub fn sync_rate_limiter(&self, current_week_minute: u16) {
        self.last_week_minute
            .store(current_week_minute, Ordering::Release);
        if let Some(limiter) = self.rate_limiter.read().as_ref() {
            let limits = self
                .state
                .read()
                .scheduler
                .effective_limits(current_week_minute);
            limiter.apply_bandwidth_limits(limits);
        }
    }

    /// Returns the week-minute the bandwidth schedule was last evaluated at (kept current by the
    /// session's once-a-minute schedule task once a limiter is attached).
    #[must_use]
    pub fn last_week_minute(&self) -> u16 {
        self.last_week_minute.load(Ordering::Acquire)
    }

    /// Returns `true` once a [`SessionRateLimiter`] is attached, i.e. schedule and limit changes
    /// reach the data plane.
    #[must_use]
    pub fn has_rate_limiter(&self) -> bool {
        self.rate_limiter.read().is_some()
    }

    /// Replaces the active [`DiskSpaceProbe`] (e.g. injecting [`SimDiskSpaceProbe`] in tests).
    pub fn set_disk_probe(&self, probe: Arc<dyn DiskSpaceProbe>) {
        *self.disk_probe.write() = probe;
    }

    /// Configures pre-start disk-space verification policy.
    pub fn set_disk_space_policy(&self, policy: DiskSpacePolicy) {
        self.state.write().disk_policy = policy;
    }

    /// Returns the active [`DiskSpacePolicy`].
    #[must_use]
    pub fn disk_space_policy(&self) -> DiskSpacePolicy {
        self.state.read().disk_policy
    }

    /// Checks whether `save_path` has sufficient disk space for `remaining_bytes + reserve`.
    pub fn check_pre_start_disk_space(
        &self,
        save_path: &Path,
        remaining_bytes: u64,
    ) -> Result<(), AutomationError> {
        let policy = self.state.read().disk_policy;
        let probe = Arc::clone(&self.disk_probe.read());
        verify_pre_start_disk_space(&*probe, save_path, remaining_bytes, &policy)
    }

    /// Sets the default Auto-TMM save path and default Auto-TMM flag.
    pub fn set_default_save_path(
        &self,
        save_path: &str,
        auto_tmm_default: Option<bool>,
    ) -> Result<String, AutomationError> {
        let clean = sanitize_resume_save_path(save_path)
            .map_err(|e| AutomationError::InvalidPath(e.to_string()))?;
        let mut st = self.state.write();
        st.default_save_path = clean.clone();
        if let Some(flag) = auto_tmm_default {
            st.auto_tmm_default = flag;
        }
        Ok(clean)
    }

    /// Returns the configured default save path.
    #[must_use]
    pub fn default_save_path(&self) -> String {
        self.state.read().default_save_path.clone()
    }

    /// Resolves effective save path for `category` falling back to `fallback`.
    #[must_use]
    pub fn resolve_save_path_for_category(&self, category: Option<&str>, fallback: &str) -> String {
        let st = self.state.read();
        if let Some(cat_name) = category
            && let Some(cat) = st.categories.get(cat_name)
        {
            return cat.save_path.clone();
        }
        fallback.to_owned()
    }

    /// Replaces or inserts categories and returns any `(TorrentId, new_save_path)` relocations
    /// required for existing torrents with `auto_tmm == true`.
    pub fn replace_categories(
        &self,
        categories: Vec<CategoryConfig>,
    ) -> Result<Vec<(TorrentId, String)>, AutomationError> {
        let mut next_map = BTreeMap::new();
        for raw in categories {
            let clean = raw.sanitize()?;
            next_map.insert(clean.name.clone(), clean);
        }

        let mut st = self.state.write();
        st.categories = next_map;
        let mut relocations = Vec::new();
        let default_path = st.default_save_path.clone();
        for (&tid_u64, meta) in &st.torrents {
            if !meta.auto_tmm {
                continue;
            }
            let target = match meta.category.as_deref() {
                Some(cat_name) => st
                    .categories
                    .get(cat_name)
                    .map_or_else(|| default_path.clone(), |c| c.save_path.clone()),
                None => default_path.clone(),
            };
            if meta.effective_save_path.as_deref() != Some(target.as_str()) {
                relocations.push((TorrentId(tid_u64), target));
            }
        }
        Ok(relocations)
    }

    /// Upserts a single category and returns Auto-TMM relocations for affected torrents.
    pub fn upsert_category(
        &self,
        category: CategoryConfig,
    ) -> Result<Vec<(TorrentId, String)>, AutomationError> {
        let clean = category.sanitize()?;
        let mut st = self.state.write();
        let cat_name = clean.name.clone();
        let new_path = clean.save_path.clone();
        st.categories.insert(cat_name.clone(), clean);

        let mut relocations = Vec::new();
        for (&tid_u64, meta) in &st.torrents {
            if meta.auto_tmm
                && meta.category.as_deref() == Some(cat_name.as_str())
                && meta.effective_save_path.as_deref() != Some(new_path.as_str())
            {
                relocations.push((TorrentId(tid_u64), new_path.clone()));
            }
        }
        Ok(relocations)
    }

    /// Lists all configured categories.
    #[must_use]
    pub fn list_categories(&self) -> Vec<CategoryConfig> {
        self.state.read().categories.values().cloned().collect()
    }

    /// Removes named categories and clears `category` on torrents referencing them.
    pub fn remove_categories(&self, names: &[String]) {
        if names.is_empty() {
            return;
        }
        let remove_set: BTreeSet<&str> = names.iter().map(String::as_str).collect();
        let mut st = self.state.write();
        st.categories
            .retain(|name, _| !remove_set.contains(name.as_str()));
        for meta in st.torrents.values_mut() {
            if meta
                .category
                .as_deref()
                .is_some_and(|cat| remove_set.contains(cat))
            {
                meta.category = None;
            }
        }
    }

    /// Lists all known tags (standalone + attached to active torrents).
    #[must_use]
    pub fn list_tags(&self) -> Vec<String> {
        let st = self.state.read();
        let mut merged = st.known_tags.clone();
        for meta in st.torrents.values() {
            merged.extend(meta.tags.iter().cloned());
        }
        merged.into_iter().collect()
    }

    /// Validates and registers standalone tags so automation integrations can pre-create them.
    pub fn create_tags(&self, tags: Vec<String>) -> Result<(), AutomationError> {
        let clean = sanitize_tags(tags)?;
        self.state.write().known_tags.extend(clean);
        Ok(())
    }

    /// Deletes tags from both standalone registration and every torrent's metadata.
    pub fn delete_tags(&self, tags: &[String]) {
        if tags.is_empty() {
            return;
        }
        let remove_set: BTreeSet<String> = tags
            .iter()
            .filter_map(|raw| sanitize_tag(raw).ok())
            .collect();
        if remove_set.is_empty() {
            return;
        }
        let mut st = self.state.write();
        st.known_tags.retain(|t| !remove_set.contains(t));
        for meta in st.torrents.values_mut() {
            meta.tags.retain(|t| !remove_set.contains(t));
        }
    }

    /// Records explicit per-torrent share-limit settings (`-2` global, `-1` unlimited, `>= 0`).
    pub fn set_torrent_share_limits(
        &self,
        id: TorrentId,
        ratio_limit_milli: Option<i64>,
        seeding_time_limit_mins: Option<i64>,
        inactive_seeding_time_limit_mins: Option<i64>,
    ) {
        let mut st = self.state.write();
        let entry = st.torrents.entry(id.0).or_default();
        if let Some(r) = ratio_limit_milli {
            entry.ratio_limit_milli = Some(r);
        }
        if let Some(s) = seeding_time_limit_mins {
            entry.seeding_time_limit_mins = Some(s);
        }
        if let Some(i) = inactive_seeding_time_limit_mins {
            entry.inactive_seeding_time_limit_mins = Some(i);
        }
    }

    /// Records initial metadata for a newly added torrent.
    pub fn record_added_metadata(
        &self,
        id: TorrentId,
        category: Option<String>,
        tags: BTreeSet<String>,
        auto_tmm: bool,
        effective_save_path: &str,
    ) -> Result<TorrentAutomationMeta, AutomationError> {
        let clean_cat = match category {
            Some(ref raw) if !raw.trim().is_empty() => Some(sanitize_category_name(raw)?),
            _ => None,
        };
        let clean_tags = sanitize_tags(tags)?;
        let clean_save = sanitize_resume_save_path(effective_save_path)
            .map_err(|e| AutomationError::InvalidPath(e.to_string()))?;

        let meta = TorrentAutomationMeta {
            category: clean_cat,
            tags: clean_tags,
            auto_tmm,
            manual_save_path: (!auto_tmm).then(|| clean_save.clone()),
            effective_save_path: Some(clean_save),
            ratio_limit_milli: None,
            seeding_time_limit_mins: None,
            inactive_seeding_time_limit_mins: None,
        };
        self.state.write().torrents.insert(id.0, meta.clone());
        Ok(meta)
    }

    /// Updates a torrent's category/tags/auto_tmm and returns `(updated_meta, Option<relocate_to>)`.
    pub fn update_torrent_metadata(
        &self,
        id: TorrentId,
        current_save_path: &str,
        update: TorrentMetadataUpdate,
    ) -> Result<(TorrentAutomationMeta, Option<String>), AutomationError> {
        let mut st = self.state.write();
        let mut meta = st
            .torrents
            .get(&id.0)
            .cloned()
            .unwrap_or_else(|| TorrentAutomationMeta {
                effective_save_path: Some(current_save_path.to_owned()),
                manual_save_path: Some(current_save_path.to_owned()),
                ..TorrentAutomationMeta::default()
            });

        if let Some(cat_opt) = update.category {
            meta.category = match cat_opt {
                Some(raw) if !raw.trim().is_empty() => {
                    let clean = sanitize_category_name(&raw)?;
                    if !st.categories.contains_key(&clean) {
                        return Err(AutomationError::UnknownCategory(clean));
                    }
                    Some(clean)
                }
                _ => None,
            };
        }

        if let Some(full_tags) = update.tags {
            meta.tags = sanitize_tags(full_tags)?;
        }
        for add in update.add_tags {
            let clean = sanitize_tag(&add)?;
            meta.tags.insert(clean);
            if meta.tags.len() > MAX_TAGS_PER_TORRENT {
                return Err(AutomationError::InvalidTag(format!(
                    "torrent tag count exceeds cap {MAX_TAGS_PER_TORRENT}"
                )));
            }
        }
        for rem in update.remove_tags {
            if let Ok(clean) = sanitize_tag(&rem) {
                meta.tags.remove(&clean);
            }
        }
        if let Some(manual) = update.manual_save_path {
            let clean = sanitize_resume_save_path(&manual)
                .map_err(|e| AutomationError::InvalidPath(e.to_string()))?;
            meta.manual_save_path = Some(clean);
        }
        if let Some(auto_tmm) = update.auto_tmm {
            meta.auto_tmm = auto_tmm;
        }

        let target_save = if meta.auto_tmm {
            match meta.category.as_deref() {
                Some(cat_name) => st
                    .categories
                    .get(cat_name)
                    .map(|c| c.save_path.clone())
                    .ok_or_else(|| AutomationError::UnknownCategory(cat_name.to_owned()))?,
                None => st.default_save_path.clone(),
            }
        } else {
            meta.manual_save_path
                .clone()
                .unwrap_or_else(|| current_save_path.to_owned())
        };

        let relocate_to = if target_save != current_save_path {
            Some(target_save)
        } else {
            None
        };

        st.torrents.insert(id.0, meta.clone());
        Ok((meta, relocate_to))
    }

    /// Marks an Auto-TMM relocation committed after `SessionHandle::move_storage` succeeds.
    pub fn record_relocation_committed(
        &self,
        id: TorrentId,
        from_path: Option<String>,
        to_path: String,
    ) {
        let mut st = self.state.write();
        if let Some(meta) = st.torrents.get_mut(&id.0) {
            meta.effective_save_path = Some(to_path.clone());
        }
        st.relocations.push(RelocationRecord {
            torrent_id: id.0,
            from_path,
            to_path,
            committed: true,
        });
    }

    /// Returns automation metadata for `id`, if tracked.
    #[must_use]
    pub fn torrent_metadata(&self, id: TorrentId) -> Option<TorrentAutomationMeta> {
        self.state.read().torrents.get(&id.0).cloned()
    }

    /// Restores or removes torrent metadata (used for transactional rollback on move failure).
    pub fn restore_torrent_metadata(&self, id: TorrentId, prev: Option<TorrentAutomationMeta>) {
        let mut st = self.state.write();
        match prev {
            Some(m) => {
                st.torrents.insert(id.0, m);
            }
            None => {
                st.torrents.remove(&id.0);
            }
        }
    }

    /// Returns recorded relocations (bounded snapshot for diagnostics/tests).
    #[must_use]
    pub fn relocations(&self) -> Vec<RelocationRecord> {
        self.state.read().relocations.clone()
    }

    /// Removes metadata when a torrent is deleted.
    pub fn remove_torrent_metadata(&self, id: TorrentId) {
        self.state.write().torrents.remove(&id.0);
    }

    /// Replaces watch-folder rules after strict validation.
    pub fn set_watch_rules(&self, rules: Vec<WatchFolderRule>) -> Result<(), AutomationError> {
        let mut clean = Vec::with_capacity(rules.len());
        for rule in rules {
            clean.push(rule.sanitize()?);
        }
        self.state.write().watch_rules = clean;
        Ok(())
    }

    /// Lists configured watch-folder rules.
    #[must_use]
    pub fn list_watch_rules(&self) -> Vec<WatchFolderRule> {
        self.state.read().watch_rules.clone()
    }

    /// Replaces configured RSS feeds and matching rules after validation.
    pub fn set_rss_config(
        &self,
        feeds: Vec<RssFeedConfig>,
        rules: Vec<RssRule>,
    ) -> Result<(), AutomationError> {
        let limits = RssConfig::default();
        for rule in &rules {
            rule.validate(&limits)?;
        }
        let mut st = self.state.write();
        st.rss_feeds = feeds;
        st.rss_rules = rules;
        Ok(())
    }

    /// Lists configured RSS feeds.
    #[must_use]
    pub fn list_rss_feeds(&self) -> Vec<RssFeedConfig> {
        self.state.read().rss_feeds.clone()
    }

    /// Lists configured RSS rules.
    #[must_use]
    pub fn list_rss_rules(&self) -> Vec<RssRule> {
        self.state.read().rss_rules.clone()
    }

    /// Replaces the weekly `bitset<10080>` scheduler and applies effective limits if attached.
    pub fn set_scheduler(&self, scheduler: AltSpeedScheduler) {
        self.state.write().scheduler = scheduler;
        let week_min = self.last_week_minute.load(Ordering::Acquire);
        self.sync_rate_limiter(week_min);
    }

    /// Returns a snapshot of the weekly alt-speed scheduler.
    #[must_use]
    pub fn scheduler(&self) -> AltSpeedScheduler {
        self.state.read().scheduler.clone()
    }

    /// Toggles manual alt-speed override (called by tray `ToggleAltSpeed`), pushes updated limits
    /// to any attached [`SessionRateLimiter`], and returns active state.
    pub fn toggle_alt_speed(&self, current_week_minute: u16) -> (bool, BandwidthLimits) {
        self.last_week_minute
            .store(current_week_minute, Ordering::Release);
        let (active, limits) = {
            let mut st = self.state.write();
            let active = st.scheduler.toggle_manual_override(current_week_minute);
            let limits = st.scheduler.effective_limits(current_week_minute);
            (active, limits)
        };
        if let Some(limiter) = self.rate_limiter.read().as_ref() {
            limiter.apply_bandwidth_limits(limits);
        }
        (active, limits)
    }

    /// Replaces external hook configurations after enforcing shell/script wrapper validation.
    pub fn set_hooks(&self, hooks: Vec<ExternalHookConfig>) -> Result<(), AutomationError> {
        for h in &hooks {
            ExternalHookRunner::validate_config(h)?;
        }
        self.state.write().hooks = hooks;
        Ok(())
    }

    /// Lists configured external hooks.
    #[must_use]
    pub fn list_hooks(&self) -> Vec<ExternalHookConfig> {
        self.state.read().hooks.clone()
    }

    /// Replaces compartment-routed webhook configurations after validation (`<= MAX_WEBHOOKS`).
    pub fn set_webhooks(
        &self,
        webhooks: Vec<crate::webhook::WebhookConfig>,
    ) -> Result<(), AutomationError> {
        if webhooks.len() > crate::webhook::MAX_WEBHOOKS {
            return Err(AutomationError::WebhookFailed(format!(
                "too many webhooks ({} > {})",
                webhooks.len(),
                crate::webhook::MAX_WEBHOOKS
            )));
        }
        for w in &webhooks {
            w.validate()?;
        }
        self.state.write().webhooks = webhooks;
        Ok(())
    }

    /// Lists configured compartment-routed webhooks.
    #[must_use]
    pub fn list_webhooks(&self) -> Vec<crate::webhook::WebhookConfig> {
        self.state.read().webhooks.clone()
    }

    /// Replaces per-tracker-domain share-limit and rate-cap policies after validation and
    /// domain deduplication, returning the normalized active list.
    pub fn set_tracker_domain_policies(
        &self,
        policies: Vec<crate::tracker_ops::TrackerDomainPolicy>,
    ) -> Result<Vec<crate::tracker_ops::TrackerDomainPolicy>, AutomationError> {
        if policies.len() > crate::tracker_ops::MAX_TRACKER_DOMAIN_POLICIES {
            return Err(crate::tracker_ops::TrackerOpsError::PolicyLimitExceeded {
                max: crate::tracker_ops::MAX_TRACKER_DOMAIN_POLICIES,
            }
            .into());
        }
        let mut deduped: BTreeMap<String, crate::tracker_ops::TrackerDomainPolicy> =
            BTreeMap::new();
        for raw in policies {
            let clean = crate::tracker_ops::normalize_tracker_domain_policy(raw)?;
            deduped.insert(clean.domain.clone(), clean);
        }
        let normalized: Vec<crate::tracker_ops::TrackerDomainPolicy> =
            deduped.into_values().collect();
        self.state.write().tracker_domain_policies = normalized.clone();
        Ok(normalized)
    }

    /// Lists configured per-tracker-domain policies.
    #[must_use]
    pub fn list_tracker_domain_policies(&self) -> Vec<crate::tracker_ops::TrackerDomainPolicy> {
        self.state.read().tracker_domain_policies.clone()
    }

    /// Finds the highest-specificity [`crate::tracker_ops::TrackerDomainPolicy`] matching
    /// `domain` (exact match beats wildcard `*.suffix`, longest wildcard suffix beats shorter).
    #[must_use]
    pub fn matching_tracker_domain_policy(
        &self,
        domain: &str,
    ) -> Option<crate::tracker_ops::TrackerDomainPolicy> {
        let cand = crate::tracker_ops::normalize_domain_filter(domain);
        if cand.is_empty() {
            return None;
        }
        let guard = self.state.read();
        let mut best_wildcard: Option<&crate::tracker_ops::TrackerDomainPolicy> = None;
        for pol in &guard.tracker_domain_policies {
            if !crate::tracker_ops::domain_matches(&pol.domain, &cand) {
                continue;
            }
            if !pol.domain.starts_with("*.") {
                return Some(pol.clone());
            }
            let replace = match best_wildcard {
                None => true,
                Some(prev) => pol.domain.len() > prev.domain.len(),
            };
            if replace {
                best_wildcard = Some(pol);
            }
        }
        best_wildcard.cloned()
    }

    /// Updates stored network compartment settings snapshot.
    pub fn update_network_settings(&self, patch: NetworkSettingsSnapshot) {
        let mut st = self.state.write();
        let cur = &mut st.network_settings;
        if patch.compartment_mode.is_some() {
            cur.compartment_mode = patch.compartment_mode;
        }
        if patch.vpn_interface_name.is_some() {
            cur.vpn_interface_name = patch.vpn_interface_name;
        }
        if patch.strict_kill_switch.is_some() {
            cur.strict_kill_switch = patch.strict_kill_switch;
        }
        if patch.suppress_v6_if_v4_only.is_some() {
            cur.suppress_v6_if_v4_only = patch.suppress_v6_if_v4_only;
        }
        if patch.address_family.is_some() {
            cur.address_family = patch.address_family;
        }
        if patch.dns_policy.is_some() {
            cur.dns_policy = patch.dns_policy;
        }
        if patch.stealth_mode.is_some() {
            cur.stealth_mode = patch.stealth_mode;
        }
        if patch.encryption_policy.is_some() {
            cur.encryption_policy = patch.encryption_policy;
        }
        if patch.bep27_private_lockdown.is_some() {
            cur.bep27_private_lockdown = patch.bep27_private_lockdown;
        }
        if patch.lan_https_enabled.is_some() {
            cur.lan_https_enabled = patch.lan_https_enabled;
        }
        if patch.lan_bind_ip.is_some() {
            cur.lan_bind_ip = patch.lan_bind_ip;
        }
        if patch.lan_bind_port.is_some() {
            cur.lan_bind_port = patch.lan_bind_port;
        }
        if let Some(staging) = patch.staging_dir {
            let trimmed = staging.trim().to_owned();
            cur.staging_dir = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            };
        }
        if patch.vpn_nat_pmp_enabled.is_some() {
            cur.vpn_nat_pmp_enabled = patch.vpn_nat_pmp_enabled;
        }
        if let Some(gw) = patch.vpn_nat_pmp_gateway {
            let trimmed = gw.trim().to_owned();
            cur.vpn_nat_pmp_gateway = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            };
        }
        if let Some(eps) = patch.doh_or_dot_endpoints {
            let trimmed = eps.trim().to_owned();
            cur.doh_or_dot_endpoints = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            };
        }
        if let Some(host) = patch.socks5_host {
            let trimmed = host.trim().to_owned();
            cur.socks5_host = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            };
        }
        if patch.socks5_port.is_some() {
            cur.socks5_port = patch.socks5_port;
        }
        if patch.socks5_proxy_hostnames.is_some() {
            cur.socks5_proxy_hostnames = patch.socks5_proxy_hostnames;
        }
        if patch.socks5_udp_associate.is_some() {
            cur.socks5_udp_associate = patch.socks5_udp_associate;
        }
        if let Some(bind_if) = patch.socks5_bind_interface {
            let trimmed = bind_if.trim().to_owned();
            cur.socks5_bind_interface = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            };
        }
        if let Some(ep) = patch.i2p_sam_endpoint {
            let trimmed = ep.trim().to_owned();
            cur.i2p_sam_endpoint = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            };
        }
        if patch.listen_port.is_some() {
            cur.listen_port = patch.listen_port;
        }
        if patch.enable_tcp_listener.is_some() {
            cur.enable_tcp_listener = patch.enable_tcp_listener;
        }
        if patch.enable_utp.is_some() {
            cur.enable_utp = patch.enable_utp;
        }
        if patch.enable_dht.is_some() {
            cur.enable_dht = patch.enable_dht;
        }
    }

    /// Returns the stored network compartment settings snapshot.
    #[must_use]
    pub fn network_settings(&self) -> NetworkSettingsSnapshot {
        self.state.read().network_settings.clone()
    }

    /// Allocates a collision-free [`TorrentId`] not currently registered in `session`.
    #[must_use]
    pub fn allocate_torrent_id(&self, session: &SessionHandle) -> TorrentId {
        loop {
            let cand = TorrentId(self.next_id.fetch_add(1, Ordering::AcqRel));
            if session.lookup_by_id(cand).is_none() {
                return cand;
            }
        }
    }
}
