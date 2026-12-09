use std::sync::Arc;

use bt_sim::BoxFuture;

use super::ApiRuntime;
use super::types::{
    ConnectionAction, ParsedHttpRequest, UpdateConfigPatch, UpdateDownloadReport,
    UpdateDownloadRequest, UpdateStatusSnapshot,
};
use super::wire::{parse_json_body, write_json_response};
use crate::auth::{ApiAction, AuthContext, check_rbac_scope};
use crate::error::ControlError;
use crate::stream_io::StreamIo;
use crate::{ApiError, RbacScope};

/// Application-supplied release updater backend registered on [`ApiRuntime`].
pub trait UpdateService: Send + Sync {
    /// Returns the current updater configuration, install environment, and cached check state.
    fn status(&self) -> BoxFuture<'_, Result<UpdateStatusSnapshot, ControlError>>;

    /// Validates, persists, and applies an update configuration patch.
    fn update_config(
        &self,
        patch: UpdateConfigPatch,
        caller_scope: RbacScope,
    ) -> BoxFuture<'_, Result<UpdateStatusSnapshot, ControlError>>;

    /// Fetches and verifies the release manifest and detached Ed25519 signature through the
    /// active network compartment.
    fn check_now(&self) -> BoxFuture<'_, Result<UpdateStatusSnapshot, ControlError>>;

    /// Streams and verifies the matching release artifact into `<state_dir>/updates/<version>/`.
    fn download_update(
        &self,
        req: UpdateDownloadRequest,
    ) -> BoxFuture<'_, Result<UpdateDownloadReport, ControlError>>;
}

pub(super) async fn dispatch_updates_route<S: StreamIo>(
    stream: &mut S,
    req: &ParsedHttpRequest,
    path: &str,
    auth: &AuthContext,
    runtime: &Arc<ApiRuntime>,
) -> Result<ConnectionAction, ControlError> {
    let del_files_allowed = runtime.security.allow_standard_remote_delete_files;
    check_rbac_scope(auth.scope, ApiAction::ManageUpdates, del_files_allowed)?;

    match (req.method.as_str(), path) {
        ("GET", "/api/v1/system/updates") => {
            let service = require_update_service(runtime)?;
            let snapshot = service.status().await?;
            write_json_response(stream, 200, &snapshot, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("PUT", "/api/v1/system/updates/config") => {
            let patch: UpdateConfigPatch = if req.body.is_empty() {
                UpdateConfigPatch::default()
            } else {
                parse_json_body(&req.body)?
            };
            if auth.scope != RbacScope::Admin
                && (patch.manifest_url.is_some() || patch.clear_manifest_url == Some(true))
            {
                return Err(ControlError::Api(ApiError::ForbiddenScope {
                    required: RbacScope::Admin,
                }));
            }
            let permit = Arc::clone(&runtime.update_jobs)
                .try_acquire_owned()
                .map_err(|_| ControlError::Api(ApiError::RateLimited))?;
            let service = require_update_service(runtime)?;
            let snapshot = service.update_config(patch, auth.scope).await?;
            drop(permit);
            write_json_response(stream, 200, &snapshot, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v1/system/updates/check") => {
            let permit = Arc::clone(&runtime.update_jobs)
                .try_acquire_owned()
                .map_err(|_| ControlError::Api(ApiError::RateLimited))?;
            let service = require_update_service(runtime)?;
            let snapshot = service.check_now().await?;
            drop(permit);
            write_json_response(stream, 200, &snapshot, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v1/system/updates/download") => {
            let dl_req: UpdateDownloadRequest = if req.body.is_empty() {
                UpdateDownloadRequest::default()
            } else {
                parse_json_body(&req.body)?
            };
            let permit = Arc::clone(&runtime.update_jobs)
                .try_acquire_owned()
                .map_err(|_| ControlError::Api(ApiError::RateLimited))?;
            let service = require_update_service(runtime)?;
            let report = service.download_update(dl_req).await?;
            drop(permit);
            write_json_response(stream, 200, &report, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        _ => Err(ControlError::NotFound(path.to_owned())),
    }
}

fn require_update_service(runtime: &ApiRuntime) -> Result<Arc<dyn UpdateService>, ControlError> {
    runtime.update_service().ok_or_else(|| {
        ControlError::BadRequest("release updater service is not initialized".to_owned())
    })
}
