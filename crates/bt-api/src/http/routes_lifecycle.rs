use std::path::PathBuf;
use std::sync::Arc;

use bt_core::{LifecycleConfig, LifecycleError, OrphanScanLimits, scan_orphans, sweep_orphans};

use super::ApiRuntime;
use super::types::{ConnectionAction, OrphanScanRequest, OrphanSweepRequest, ParsedHttpRequest};
use super::wire::{parse_json_body, write_json_response};
use crate::ApiError;
use crate::auth::{ApiAction, AuthContext, check_rbac_scope};
use crate::error::ControlError;
use crate::stream_io::StreamIo;

pub(crate) const LIFECYCLE_META_KEY: &str = "automation_lifecycle";

pub(super) async fn dispatch_lifecycle_route<S: StreamIo>(
    stream: &mut S,
    req: &ParsedHttpRequest,
    path: &str,
    auth: &AuthContext,
    runtime: &Arc<ApiRuntime>,
) -> Result<ConnectionAction, ControlError> {
    let del_files_allowed = runtime.security.allow_standard_remote_delete_files;
    check_rbac_scope(auth.scope, ApiAction::ManageAutomation, del_files_allowed)?;

    match (req.method.as_str(), path) {
        ("GET", "/api/v1/automation/lifecycle") => {
            let snapshot = {
                let engine = runtime.lifecycle.lock().await;
                engine.status_snapshot()
            };
            write_json_response(stream, 200, &snapshot, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("PUT", "/api/v1/automation/lifecycle") => {
            let parsed: LifecycleConfig = parse_json_body(&req.body)?;
            let normalized = parsed.validate_and_normalize()?;
            let bytes = serde_json::to_vec(&normalized)
                .map_err(|e| ControlError::Internal(format!("lifecycle encode failed: {e}")))?;

            let mut engine = runtime.lifecycle.lock().await;
            runtime
                .session
                .state()
                .save_meta(LIFECYCLE_META_KEY, &bytes)
                .await?;
            engine.set_config(normalized)?;
            let snapshot = engine.status_snapshot();
            drop(engine);

            write_json_response(stream, 200, &snapshot, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v1/automation/orphans/scan") => {
            let _permit = Arc::clone(&runtime.orphan_jobs)
                .try_acquire_owned()
                .map_err(|_| ControlError::Api(ApiError::RateLimited))?;
            let scan_req: OrphanScanRequest = if req.body.is_empty() {
                OrphanScanRequest::default()
            } else {
                parse_json_body(&req.body)?
            };
            let limits = resolve_limits(scan_req.max_depth, scan_req.max_entries);
            let roots = runtime.approved_save_roots();
            let staging = configured_staging_dir(runtime);
            let ownership = runtime.session.build_file_ownership_index().await;

            let report = tokio::task::spawn_blocking(move || {
                scan_orphans(&roots, staging.as_deref(), &ownership, limits)
            })
            .await
            .map_err(|e| ControlError::Internal(format!("orphan scan worker panicked: {e}")))??;

            write_json_response(stream, 200, &report, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v1/automation/orphans/sweep") => {
            let _permit = Arc::clone(&runtime.orphan_jobs)
                .try_acquire_owned()
                .map_err(|_| ControlError::Api(ApiError::RateLimited))?;
            if req.body.is_empty() {
                return Err(ControlError::Lifecycle(
                    LifecycleError::MissingConfirmationToken,
                ));
            }
            let sweep_req: OrphanSweepRequest = parse_json_body(&req.body)?;
            if sweep_req.confirmation_token.trim().is_empty() {
                return Err(ControlError::Lifecycle(
                    LifecycleError::MissingConfirmationToken,
                ));
            }
            let limits = resolve_limits(sweep_req.max_depth, sweep_req.max_entries);
            let roots = runtime.approved_save_roots();
            let staging = configured_staging_dir(runtime);
            let ownership = runtime.session.build_file_ownership_index().await;
            let mode = sweep_req.mode;
            let token = sweep_req.confirmation_token;

            let report = tokio::task::spawn_blocking(move || {
                sweep_orphans(&roots, staging.as_deref(), &ownership, limits, mode, &token)
            })
            .await
            .map_err(|e| ControlError::Internal(format!("orphan sweep worker panicked: {e}")))??;

            write_json_response(stream, 200, &report, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        _ => Err(ControlError::NotFound(path.to_owned())),
    }
}

fn resolve_limits(max_depth: Option<usize>, max_entries: Option<usize>) -> OrphanScanLimits {
    let defaults = OrphanScanLimits::default();
    OrphanScanLimits {
        max_depth: max_depth.unwrap_or(defaults.max_depth),
        max_entries: max_entries.unwrap_or(defaults.max_entries),
    }
    .clamped()
}

fn configured_staging_dir(runtime: &ApiRuntime) -> Option<PathBuf> {
    runtime
        .automation
        .network_settings()
        .staging_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}
