use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use bt_core::{
    TrackerBatchEditReport, TrackerBatchEditRequest, TrackerEndpointStatus, TrackerErrorClass,
    TrackerOpsError, domain_matches, normalize_domain_filter,
};
use bt_metainfo::{TorrentId, redact_tracker_url_passkey};

use super::ApiRuntime;
use super::routes_automation::persist_meta_json;
use super::types::{
    ConnectionAction, ParsedHttpRequest, TorrentTrackersResponse, TrackerDomainSummaryEntry,
    TrackerEntryView, TrackerPoliciesPutRequest, TrackerPoliciesResponse, TrackerSummaryResponse,
};
use super::wire::{parse_json_body, write_json_response};
use crate::ApiError;
use crate::auth::{ApiAction, AuthContext, check_rbac_scope};
use crate::error::ControlError;
use crate::stream_io::StreamIo;
use crate::sync::TorrentView;

pub(super) async fn dispatch_tracker_route<S: StreamIo>(
    stream: &mut S,
    req: &ParsedHttpRequest,
    path: &str,
    auth: &AuthContext,
    runtime: &Arc<ApiRuntime>,
) -> Result<ConnectionAction, ControlError> {
    let del_files_allowed = runtime.security.allow_standard_remote_delete_files;

    match (req.method.as_str(), path) {
        ("GET", "/api/v1/trackers/summary") => {
            check_rbac_scope(auth.scope, ApiAction::ReadStatus, del_files_allowed)?;
            let _ = runtime
                .snapshots
                .refresh_from_session(&runtime.session)
                .await;
            let views = runtime.snapshots.all_views();
            #[derive(Default)]
            struct Accum {
                torrents: usize,
                working: usize,
                unregistered: usize,
                errors: usize,
            }
            let mut by_domain: BTreeMap<String, Accum> = BTreeMap::new();
            if views.len() <= 2_000 {
                let mut all_trackers = runtime.session.list_all_torrent_trackers().await;
                for v in &views {
                    let Some(snaps) = all_trackers.remove(&TorrentId(v.id)) else {
                        continue;
                    };
                    let mut dom_working: BTreeSet<String> = BTreeSet::new();
                    let mut dom_unreg: BTreeSet<String> = BTreeSet::new();
                    let mut dom_err: BTreeSet<String> = BTreeSet::new();
                    let mut dom_seen: BTreeSet<String> = BTreeSet::new();
                    for s in &snaps {
                        if s.is_session_public_tracker || s.domain.is_empty() {
                            continue;
                        }
                        dom_seen.insert(s.domain.clone());
                        if s.status == TrackerEndpointStatus::Working {
                            dom_working.insert(s.domain.clone());
                        } else if s.error_class == TrackerErrorClass::Unregistered {
                            dom_unreg.insert(s.domain.clone());
                            dom_err.insert(s.domain.clone());
                        } else if matches!(
                            s.status,
                            TrackerEndpointStatus::NotWorking | TrackerEndpointStatus::Disabled
                        ) || s.fails > 0
                        {
                            dom_err.insert(s.domain.clone());
                        }
                    }
                    for dom in dom_seen {
                        let entry = by_domain.entry(dom.clone()).or_default();
                        entry.torrents = entry.torrents.saturating_add(1);
                        if dom_working.contains(&dom) {
                            entry.working = entry.working.saturating_add(1);
                        } else {
                            if dom_unreg.contains(&dom) {
                                entry.unregistered = entry.unregistered.saturating_add(1);
                            }
                            if dom_err.contains(&dom) {
                                entry.errors = entry.errors.saturating_add(1);
                            }
                        }
                    }
                }
            } else {
                for v in &views {
                    let Some(ref dom) = v.primary_tracker_domain else {
                        continue;
                    };
                    let entry = by_domain.entry(dom.clone()).or_default();
                    entry.torrents = entry.torrents.saturating_add(1);
                    if v.has_unregistered_tracker {
                        entry.unregistered = entry.unregistered.saturating_add(1);
                        entry.errors = entry.errors.saturating_add(1);
                    }
                }
            }
            let domains = by_domain
                .into_iter()
                .map(|(domain, acc)| TrackerDomainSummaryEntry {
                    policy: runtime.automation.matching_tracker_domain_policy(&domain),
                    domain,
                    torrent_count: acc.torrents,
                    working_count: acc.working,
                    unregistered_count: acc.unregistered,
                    error_count: acc.errors,
                })
                .collect();
            let resp = TrackerSummaryResponse { domains };
            write_json_response(stream, 200, &resp, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v1/trackers/batch-edit") => {
            check_rbac_scope(auth.scope, ApiAction::ManageTrackers, del_files_allowed)?;
            let batch_req: TrackerBatchEditRequest = parse_json_body(&req.body)?;
            let domain_filter_norm = batch_req
                .domain_filter
                .as_deref()
                .map(normalize_domain_filter)
                .filter(|s| !s.is_empty());
            if batch_req.torrent_ids.is_empty()
                && domain_filter_norm.is_none()
                && !batch_req.unregistered_only
            {
                return Err(ControlError::Api(ApiError::Core(
                    bt_core::CoreError::TrackerOps(TrackerOpsError::MissingTargetFilter),
                )));
            }
            let _ = runtime
                .snapshots
                .refresh_from_session(&runtime.session)
                .await;
            let views = runtime.snapshots.all_views();
            let view_by_id: HashMap<u64, &TorrentView> = views.iter().map(|v| (v.id, v)).collect();

            let all_trackers = if domain_filter_norm.is_some() {
                Some(runtime.session.list_all_torrent_trackers().await)
            } else {
                None
            };

            let mut target_ids: Vec<u64> = Vec::new();
            let mut seen_ids: BTreeSet<u64> = BTreeSet::new();
            if !batch_req.torrent_ids.is_empty() {
                for id in batch_req.torrent_ids {
                    if !seen_ids.insert(id) {
                        continue;
                    }
                    if let Some(v) = view_by_id.get(&id) {
                        if batch_req.unregistered_only && !v.has_unregistered_tracker {
                            continue;
                        }
                        if let Some(ref dom) = domain_filter_norm
                            && !torrent_matches_domain(v, dom, all_trackers.as_ref())
                        {
                            continue;
                        }
                    }
                    target_ids.push(id);
                }
            } else {
                for v in &views {
                    if batch_req.unregistered_only && !v.has_unregistered_tracker {
                        continue;
                    }
                    if let Some(ref dom) = domain_filter_norm
                        && !torrent_matches_domain(v, dom, all_trackers.as_ref())
                    {
                        continue;
                    }
                    if seen_ids.insert(v.id) {
                        target_ids.push(v.id);
                    }
                }
            }

            let matched_torrents = target_ids.len();
            let mut updated_torrents = 0_usize;
            let mut unchanged_torrents = 0_usize;
            let mut skipped_errors = 0_usize;
            let mut changes = Vec::with_capacity(matched_torrents);
            for raw_id in target_ids {
                let tid = TorrentId(raw_id);
                match runtime
                    .session
                    .apply_tracker_batch_op(tid, batch_req.operation.clone(), batch_req.dry_run)
                    .await
                {
                    Ok(preview) => {
                        if preview.changed {
                            updated_torrents = updated_torrents.saturating_add(1);
                            if !batch_req.dry_run {
                                apply_matching_tracker_policy(runtime, tid).await;
                            }
                        } else {
                            unchanged_torrents = unchanged_torrents.saturating_add(1);
                        }
                        changes.push(preview);
                    }
                    Err(bt_core::CoreError::UnknownTorrent(_)) => {
                        skipped_errors = skipped_errors.saturating_add(1);
                    }
                    Err(err) => {
                        return Err(ControlError::Api(ApiError::Core(err)));
                    }
                }
            }
            if !batch_req.dry_run && updated_torrents > 0 {
                let _ = runtime
                    .snapshots
                    .refresh_from_session(&runtime.session)
                    .await;
            }
            let report = TrackerBatchEditReport {
                dry_run: batch_req.dry_run,
                matched_torrents,
                updated_torrents,
                unchanged_torrents,
                skipped_errors,
                changes,
            };
            write_json_response(stream, 200, &report, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("GET", "/api/v1/trackers/policies") => {
            check_rbac_scope(auth.scope, ApiAction::ReadStatus, del_files_allowed)?;
            let resp = TrackerPoliciesResponse {
                policies: runtime.automation.list_tracker_domain_policies(),
                applied_torrents: 0,
            };
            write_json_response(stream, 200, &resp, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("PUT", "/api/v1/trackers/policies") => {
            check_rbac_scope(auth.scope, ApiAction::ManageTrackers, del_files_allowed)?;
            let put_req: TrackerPoliciesPutRequest = parse_json_body(&req.body)?;
            let prev_policies = runtime.automation.list_tracker_domain_policies();
            let policies = runtime
                .automation
                .set_tracker_domain_policies(put_req.policies)?;
            if let Err(err) = persist_tracker_policies(runtime).await {
                let _ = runtime
                    .automation
                    .set_tracker_domain_policies(prev_policies);
                return Err(err);
            }
            let mut applied_torrents = 0_usize;
            if put_req.apply_existing {
                let all_trackers = runtime.session.list_all_torrent_trackers().await;
                let snaps = runtime.session.list_torrents().await;
                for snap in snaps {
                    let mut candidate_domains: Vec<&str> = Vec::new();
                    if let Some(ref dom) = snap.primary_tracker_domain
                        && !dom.is_empty()
                    {
                        candidate_domains.push(dom.as_str());
                    }
                    if let Some(trk_snaps) = all_trackers.get(&snap.id) {
                        for ts in trk_snaps {
                            if !ts.is_session_public_tracker
                                && !ts.domain.is_empty()
                                && !candidate_domains.contains(&ts.domain.as_str())
                            {
                                candidate_domains.push(ts.domain.as_str());
                            }
                        }
                    }
                    let matched_policy = candidate_domains
                        .into_iter()
                        .find_map(|dom| runtime.automation.matching_tracker_domain_policy(dom));
                    if let Some(policy) = matched_policy
                        && runtime
                            .session
                            .apply_tracker_domain_policy(snap.id, &policy)
                            .await
                            .is_ok()
                    {
                        applied_torrents = applied_torrents.saturating_add(1);
                    }
                }
            }
            let resp = TrackerPoliciesResponse {
                policies,
                applied_torrents,
            };
            write_json_response(stream, 200, &resp, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        _ => Err(ControlError::NotFound(path.to_owned())),
    }
}

pub(super) async fn handle_get_torrent_trackers<S: StreamIo>(
    stream: &mut S,
    tid: TorrentId,
    auth: &AuthContext,
    runtime: &Arc<ApiRuntime>,
) -> Result<ConnectionAction, ControlError> {
    let del_files_allowed = runtime.security.allow_standard_remote_delete_files;
    check_rbac_scope(auth.scope, ApiAction::ReadStatus, del_files_allowed)?;
    let status = runtime
        .session
        .torrent_status(tid)
        .await
        .ok_or(ControlError::Api(ApiError::Core(
            bt_core::CoreError::UnknownTorrent(tid),
        )))?;
    let snaps = runtime
        .session
        .torrent_trackers(tid)
        .await
        .ok_or(ControlError::Api(ApiError::Core(
            bt_core::CoreError::UnknownTorrent(tid),
        )))?;
    let trackers = snaps
        .into_iter()
        .map(|s| TrackerEntryView {
            url: redact_tracker_url_passkey(&s.url),
            domain: s.domain,
            tier: s.tier,
            status: tracker_status_label(s.status).to_owned(),
            error_class: s.error_class.as_str().to_owned(),
            fails: s.fails,
            message: bt_state::redact_sensitive(&s.message).replace("[REDACTED]", "<redacted>"),
            is_session_public_tracker: s.is_session_public_tracker,
        })
        .collect();
    let resp = TorrentTrackersResponse {
        torrent_id: tid.0,
        primary_domain: status.primary_tracker_domain,
        has_unregistered_tracker: status.has_unregistered_tracker,
        trackers,
    };
    write_json_response(stream, 200, &resp, &[], false).await?;
    Ok(ConnectionAction::KeepAlive)
}

async fn persist_tracker_policies(runtime: &ApiRuntime) -> Result<(), ControlError> {
    let policies = runtime.automation.list_tracker_domain_policies();
    persist_meta_json(runtime, "automation_tracker_policies", &policies).await
}

pub(crate) async fn apply_matching_tracker_policy(runtime: &ApiRuntime, tid: TorrentId) {
    if let Some(snap) = runtime.session.torrent_status(tid).await
        && let Some(ref dom) = snap.primary_tracker_domain
        && !dom.is_empty()
        && let Some(policy) = runtime.automation.matching_tracker_domain_policy(dom)
    {
        let _ = runtime
            .session
            .apply_tracker_domain_policy(tid, &policy)
            .await;
        return;
    }
    if let Some(trk_snaps) = runtime.session.torrent_trackers(tid).await {
        for ts in trk_snaps {
            if !ts.is_session_public_tracker
                && !ts.domain.is_empty()
                && let Some(policy) = runtime
                    .automation
                    .matching_tracker_domain_policy(&ts.domain)
            {
                let _ = runtime
                    .session
                    .apply_tracker_domain_policy(tid, &policy)
                    .await;
                return;
            }
        }
    }
}

fn torrent_matches_domain(
    view: &TorrentView,
    filter: &str,
    all_trackers: Option<&HashMap<TorrentId, Vec<bt_core::TrackerStatusSnapshot>>>,
) -> bool {
    if view
        .primary_tracker_domain
        .as_deref()
        .is_some_and(|dom| domain_matches(filter, dom))
    {
        return true;
    }
    let Some(snaps) = all_trackers.and_then(|map| map.get(&TorrentId(view.id))) else {
        return false;
    };
    snaps
        .iter()
        .filter(|s| !s.is_session_public_tracker && !s.domain.is_empty())
        .any(|s| domain_matches(filter, &s.domain))
}

const fn tracker_status_label(status: TrackerEndpointStatus) -> &'static str {
    match status {
        TrackerEndpointStatus::Disabled => "disabled",
        TrackerEndpointStatus::NotContacted => "not_contacted",
        TrackerEndpointStatus::Working => "working",
        TrackerEndpointStatus::Updating => "updating",
        TrackerEndpointStatus::NotWorking => "not_working",
    }
}
