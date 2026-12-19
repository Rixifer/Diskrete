use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use bt_core::{AltSpeedScheduler, DiskSpacePolicy, NetworkSettingsSnapshot};
use bt_net::CompartmentPolicy;
use serde::Deserialize;
use zeroize::Zeroize as _;

use super::routes_automation::{handle_put_admin_hooks, persist_meta_json};
use super::types::{
    AdminNetworkUpdateRequest, AdminNetworkUpdateResponse, ConnectionAction, CreatePairQrRequest,
    DebugLogConfigPatch, DebugLogStatusView, DiagnosticsBundle, DiagnosticsScheduleSummary,
    LoginRequest, MintTokenRequest, PairExchangeRequest, ParsedHttpRequest, PrivacyHealthView,
    StatusResponse,
};
use super::wire::{
    current_unix_secs, parse_json_body, parse_query_params, split_target, write_json_response,
};
use super::{ApiRuntime, evaluate_compartment_assurance};
use crate::auth::{
    ApiAction, AuthContext, IssuedCredential, QrPairingTicket, TokenMetadata, check_rbac_scope,
};
use crate::error::ControlError;
use crate::security::validate_save_path_against;
use crate::stream_io::StreamIo;
use crate::sync::ServerStatsView;
use crate::{ApiError, RbacScope};

pub(super) async fn handle_pair_route<S: StreamIo>(
    stream: &mut S,
    req: &ParsedHttpRequest,
    effective_ip: IpAddr,
    runtime: &Arc<ApiRuntime>,
) -> Result<ConnectionAction, ControlError> {
    if req.method == "GET" {
        let fp = runtime.cert_spki_sha256_hex.read().clone();
        let payload = serde_json::json!({
            "endpoint": "/pair",
            "method": "POST",
            "cert_spki_sha256": fp,
        });
        write_json_response(stream, 200, &payload, &[], false).await?;
        return Ok(ConnectionAction::KeepAlive);
    }
    if req.method != "POST" {
        return Err(ControlError::NotFound(req.raw_target.clone()));
    }
    runtime.auth.enforce_auth_rate_limit(effective_ip)?;
    let parsed: PairExchangeRequest = parse_json_body(&req.body)?;
    let cred = runtime
        .auth
        .redeem_qr_pairing(&parsed.code, parsed.ttl_ms)?;
    let cookie_hdr = ("Set-Cookie", cred.cookie_value.as_str());
    write_json_response(stream, 200, &cred, &[cookie_hdr], false).await?;
    Ok(ConnectionAction::KeepAlive)
}

pub(super) async fn handle_login_route<S: StreamIo>(
    stream: &mut S,
    req: &ParsedHttpRequest,
    effective_ip: IpAddr,
    runtime: &Arc<ApiRuntime>,
) -> Result<ConnectionAction, ControlError> {
    runtime.auth.enforce_auth_rate_limit(effective_ip)?;
    let parsed: LoginRequest = parse_json_body(&req.body)?;
    let cred = runtime
        .auth
        .authenticate_password(parsed.password, parsed.ttl_ms)
        .await?;
    let cookie_hdr = ("Set-Cookie", cred.cookie_value.as_str());
    write_json_response(stream, 200, &cred, &[cookie_hdr], false).await?;
    Ok(ConnectionAction::KeepAlive)
}

pub(super) async fn dispatch_system_route<S: StreamIo>(
    stream: &mut S,
    req: &ParsedHttpRequest,
    path: &str,
    effective_ip: IpAddr,
    auth: &AuthContext,
    runtime: &Arc<ApiRuntime>,
) -> Result<ConnectionAction, ControlError> {
    let del_files_allowed = runtime.security.allow_standard_remote_delete_files;

    match (req.method.as_str(), path) {
        ("GET", "/api/v1/status") => {
            check_rbac_scope(auth.scope, ApiAction::ReadStatus, del_files_allowed)?;
            let _ = runtime
                .snapshots
                .refresh_from_session(&runtime.session)
                .await;
            let stats = runtime.snapshots.server_stats();
            let os_ifaces = runtime.cached_os_interfaces().await;
            let privacy_health = Some(build_privacy_health(
                runtime,
                &stats,
                auth.scope,
                os_ifaces.as_deref(),
            ));
            let resp = StatusResponse {
                stats,
                client_ip: effective_ip.to_string(),
                lan_https_authority: runtime.lan_authority.read().clone(),
                cert_spki_sha256: runtime.cert_spki_sha256_hex.read().clone(),
                compartment_policy: compartment_policy_label(runtime.session.compartment_policy())
                    .to_owned(),
                compartment_ready: runtime.session.is_compartment_ready(),
                restart_required: runtime.restart_required.load(Ordering::Acquire),
                respawn_required: runtime.respawn_required.load(Ordering::Acquire),
                privacy_health,
                sandbox_tiers: if matches!(
                    auth.scope,
                    RbacScope::Admin | RbacScope::DesktopUi | RbacScope::StandardRemote
                ) {
                    runtime.sandbox_diagnostics()
                } else {
                    None
                },
            };
            write_json_response(stream, 200, &resp, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("GET", "/api/v1/diagnostics") => {
            check_rbac_scope(auth.scope, ApiAction::ManageAutomation, del_files_allowed)?;
            let _ = runtime
                .snapshots
                .refresh_from_session(&runtime.session)
                .await;
            let stats = runtime.snapshots.server_stats();
            let os_ifaces = runtime.cached_os_interfaces().await;
            let privacy_health =
                build_privacy_health(runtime, &stats, auth.scope, os_ifaces.as_deref());
            let sched = runtime.automation.scheduler();
            let now_secs = current_unix_secs();
            let now_min = AltSpeedScheduler::week_minute_at_unix_secs(now_secs);
            let bundle = DiagnosticsBundle {
                schema_version: 1,
                client_version: env!("CARGO_PKG_VERSION").to_owned(),
                target_os: std::env::consts::OS.to_owned(),
                target_arch: std::env::consts::ARCH.to_owned(),
                generated_unix_secs: now_secs,
                compartment_policy: compartment_policy_label(runtime.session.compartment_policy())
                    .to_owned(),
                compartment_ready: runtime.session.is_compartment_ready(),
                restart_required: runtime.restart_required.load(Ordering::Acquire),
                respawn_required: runtime.respawn_required.load(Ordering::Acquire),
                privacy_health,
                sandbox_tiers: if matches!(
                    auth.scope,
                    RbacScope::Admin | RbacScope::DesktopUi | RbacScope::StandardRemote
                ) {
                    runtime.sandbox_diagnostics()
                } else {
                    None
                },
                stats,
                bandwidth_schedule: DiagnosticsScheduleSummary {
                    enabled: sched.enabled,
                    alt_active_now: sched.is_alt_effective(now_min),
                    manual_override: sched.manual_override,
                    normal_limits: sched.normal_limits,
                    alt_limits: sched.alt_limits,
                    active_minute_count: sched.active_minute_count(),
                },
                debug_mode_enabled: runtime
                    .debug_log_service()
                    .is_some_and(|svc| svc.is_enabled()),
                recent_log_lines: runtime.recent_diagnostics_log_lines(),
                redaction_notice: "Passkeys, tokens, tracker URLs, peer IPs, torrent names, and user home directories are omitted or redacted.".to_owned(),
            };
            write_json_response(stream, 200, &bundle, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("GET", "/api/v1/diagnostics/logs") => {
            check_rbac_scope(auth.scope, ApiAction::ManageAutomation, del_files_allowed)?;
            let (_, raw_query) = split_target(&req.raw_target);
            let query = parse_query_params(raw_query);
            let limit = query
                .get("limit")
                .and_then(|v| v.parse::<usize>().ok())
                .map_or(200, |n| n.clamp(1, 500));
            let status = if let Some(svc) = runtime.debug_log_service() {
                svc.status_and_tail(limit).await?
            } else {
                let lines: Vec<String> = runtime
                    .recent_diagnostics_log_lines()
                    .into_iter()
                    .take(limit)
                    .collect();
                DebugLogStatusView {
                    enabled: false,
                    log_path: String::new(),
                    log_dir: String::new(),
                    file_size_bytes: 0,
                    max_bytes: 0,
                    lines,
                    redaction_notice: "Passkeys, tokens, tracker URLs, peer IPs, torrent names, and user home directories are omitted or redacted.".to_owned(),
                }
            };
            write_json_response(stream, 200, &status, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("PUT", "/api/v1/diagnostics/debug-mode") => {
            check_rbac_scope(auth.scope, ApiAction::ManageAutomation, del_files_allowed)?;
            let patch: DebugLogConfigPatch = parse_json_body(&req.body)?;
            let svc = runtime.debug_log_service().ok_or_else(|| {
                ControlError::BadRequest("debug logging service is not initialized".to_owned())
            })?;
            let status = svc.set_enabled(patch.enabled).await?;
            write_json_response(stream, 200, &status, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v1/diagnostics/logs/clear") => {
            check_rbac_scope(auth.scope, ApiAction::ManageAutomation, del_files_allowed)?;
            let svc = runtime.debug_log_service().ok_or_else(|| {
                ControlError::BadRequest("debug logging service is not initialized".to_owned())
            })?;
            let status = svc.clear().await?;
            write_json_response(stream, 200, &status, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v1/auth/pair-qr") => {
            check_rbac_scope(auth.scope, ApiAction::CreateQrPairing, del_files_allowed)?;
            let body: CreatePairQrRequest = if req.body.is_empty() {
                CreatePairQrRequest::default()
            } else {
                parse_json_body(&req.body)?
            };
            let lan_auth = runtime.lan_authority.read().clone().ok_or_else(|| {
                ControlError::BadRequest(
                    "LAN HTTPS listener is disabled; cannot mint LAN QR pairing URL".to_owned(),
                )
            })?;
            let fp_hex = runtime
                .cert_spki_sha256_hex
                .read()
                .clone()
                .unwrap_or_default();
            let scope = body.scope.unwrap_or(RbacScope::StandardRemote);
            if auth.scope != RbacScope::Admin
                && !matches!(
                    scope,
                    RbacScope::ReadOnly | RbacScope::StandardRemote | RbacScope::StreamOnly
                )
            {
                return Err(ControlError::Api(ApiError::ForbiddenScope {
                    required: RbacScope::Admin,
                }));
            }
            let ticket: QrPairingTicket = runtime.auth.create_qr_pairing_with_overlays(
                &lan_auth,
                &runtime.security.overlay_authorities,
                &fp_hex,
                scope,
            )?;
            write_json_response(stream, 200, &ticket, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v1/auth/logout") => {
            check_rbac_scope(auth.scope, ApiAction::LogoutSelf, del_files_allowed)?;
            let revoked = auth
                .token_id
                .as_deref()
                .is_some_and(|tid| runtime.auth.revoke_token(tid));
            let payload = serde_json::json!({
                "logged_out": true,
                "revoked": revoked,
            });
            let clear_cookie = (
                "Set-Cookie",
                "bt_session=; HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age=0",
            );
            write_json_response(stream, 200, &payload, &[clear_cookie], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("GET", "/api/v1/auth/tokens") => {
            check_rbac_scope(auth.scope, ApiAction::ManageTokens, del_files_allowed)?;
            let tokens: Vec<TokenMetadata> = runtime.auth.list_tokens();
            write_json_response(stream, 200, &tokens, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v1/auth/tokens") => {
            check_rbac_scope(auth.scope, ApiAction::ManageTokens, del_files_allowed)?;
            let body: MintTokenRequest = parse_json_body(&req.body)?;
            let cred: IssuedCredential =
                runtime
                    .auth
                    .mint_credential(body.scope, body.is_cookie_session, body.ttl_ms)?;
            write_json_response(stream, 201, &cred, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("GET", "/api/v1/admin/network") => {
            check_rbac_scope(
                auth.scope,
                ApiAction::ModifyNetworkCompartment,
                del_files_allowed,
            )?;
            let live_policy = runtime.session.compartment_policy();
            let approved_roots: Vec<String> = runtime
                .approved_save_roots()
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            let os_ifaces = runtime.cached_os_interfaces().await;
            let payload = serde_json::json!({
                "network": runtime.automation.network_settings(),
                "disk_space_policy": runtime.automation.disk_space_policy(),
                "default_save_path": runtime.automation.default_save_path(),
                "approved_save_roots": approved_roots,
                "live_compartment": compartment_policy_label(live_policy),
                "live_compartment_ready": runtime.session.is_compartment_ready(),
                "live_policy_details": live_policy_details_json(live_policy),
                "detected_interfaces": detect_os_interfaces_json(os_ifaces),
                "local_scanner": bt_core::scanner::detect_local_scanner(),
                "restart_required": runtime.restart_required.load(Ordering::Acquire),
                "respawn_required": runtime.respawn_required.load(Ordering::Acquire),
            });
            write_json_response(stream, 200, &payload, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("PUT", "/api/v1/admin/network") => {
            check_rbac_scope(
                auth.scope,
                ApiAction::ModifyNetworkCompartment,
                del_files_allowed,
            )?;
            let patch: AdminNetworkUpdateRequest = if req.body.is_empty() {
                AdminNetworkUpdateRequest::default()
            } else {
                parse_json_body(&req.body)?
            };
            let prepared = prepare_admin_network_update(runtime, &patch, auth.scope)?;
            // Persist network settings, approved_save_roots, and scheduler BEFORE mutating
            // in-memory state or exposing updated roots / `respawn_required`, so neither the
            // supervisor nor polling callers can observe unpersisted mutations or partial state
            // if `StateStore::save_meta` fails.
            if let Some(ref updated_roots) = prepared.pending_approved_roots {
                let root_strings: Vec<String> = updated_roots
                    .iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect();
                persist_meta_json(runtime, "approved_save_roots", &root_strings).await?;
            }
            if let Some(ref sp) = prepared.validated_default_save {
                persist_meta_json(runtime, "default_save_path", sp).await?;
            }
            let preview_net = merge_network_settings_snapshot(
                runtime.automation.network_settings(),
                &prepared.net_patch,
            );
            persist_meta_json(runtime, "network_settings", &preview_net).await?;
            if let Some(ref next_sched) = prepared.next_scheduler {
                persist_meta_json(runtime, "automation_schedule", next_sched).await?;
            }
            apply_prepared_admin_network_update(runtime, &prepared)?;
            let restart_required = runtime.restart_required.load(Ordering::Acquire);
            let respawn_required = runtime.respawn_required.load(Ordering::Acquire);
            let live_compartment = compartment_policy_label(runtime.session.compartment_policy());
            let live_compartment_ready = runtime.session.is_compartment_ready();
            let payload = AdminNetworkUpdateResponse {
                updated: "network".to_owned(),
                applied: !prepared.compartment_changed && !prepared.roots_changed,
                restart_required: if prepared.compartment_changed {
                    true
                } else {
                    restart_required
                },
                respawn_required: if prepared.compartment_changed || prepared.roots_changed {
                    true
                } else {
                    respawn_required
                },
                live_compartment: live_compartment.to_owned(),
                live_compartment_ready,
                disk_space_policy: runtime.automation.disk_space_policy(),
                network: runtime.automation.network_settings(),
            };
            write_json_response(stream, 200, &payload, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("PUT", "/api/v1/admin/hooks") => handle_put_admin_hooks(stream, req, auth, runtime).await,
        ("GET", "/api/v1/admin/secrets") => {
            check_rbac_scope(auth.scope, ApiAction::ReadSecrets, del_files_allowed)?;
            let vault_mode = if runtime.session.state().is_ephemeral() {
                "ephemeral"
            } else {
                "write_only_vault"
            };
            let payload = serde_json::json!({
                "write_only": true,
                "vault": vault_mode,
                "entries": []
            });
            write_json_response(stream, 200, &payload, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("PUT" | "POST", "/api/v1/admin/secrets") => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct PutSecretRequest {
                key: String,
                value: String,
            }
            check_rbac_scope(auth.scope, ApiAction::WriteSecrets, del_files_allowed)?;
            let mut body: PutSecretRequest = parse_json_body(&req.body)?;
            let key = body.key.trim().to_owned();
            let vault_key = match api_secret_vault_key(&key) {
                Ok(vault_key) => vault_key,
                Err(err) => {
                    body.value.zeroize();
                    return Err(err);
                }
            };
            if body.value.is_empty() || body.value.len() > 64 * 1024 {
                body.value.zeroize();
                return Err(ControlError::BadRequest(
                    "secret value must be 1..=65536 bytes".to_owned(),
                ));
            }
            let store_res = runtime
                .session
                .state()
                .store_secret(&vault_key, body.value.as_bytes())
                .await;
            body.value.zeroize();
            store_res.map_err(|e| ControlError::BadRequest(format!("vault store failed: {e}")))?;
            let payload = serde_json::json!({
                "stored": true,
                "write_only": true,
                "key": key
            });
            write_json_response(stream, 200, &payload, &[], false).await?;
            Ok(ConnectionAction::KeepAlive)
        }
        ("POST", "/api/v1/admin/shutdown") => {
            check_rbac_scope(auth.scope, ApiAction::ShutdownDaemon, del_files_allowed)?;
            let _ = runtime.shutdown_tx.send(true);
            let payload = serde_json::json!({ "shutting_down": true });
            write_json_response(stream, 202, &payload, &[], true).await?;
            Ok(ConnectionAction::Close)
        }
        _ => {
            if req.method == "DELETE"
                && let Some(token_id) = path.strip_prefix("/api/v1/auth/tokens/")
            {
                check_rbac_scope(auth.scope, ApiAction::ManageTokens, del_files_allowed)?;
                if runtime.auth.revoke_token(token_id) {
                    let payload = serde_json::json!({ "revoked": token_id });
                    write_json_response(stream, 200, &payload, &[], false).await?;
                    return Ok(ConnectionAction::KeepAlive);
                }
                return Err(ControlError::NotFound(format!(
                    "unknown token '{token_id}'"
                )));
            }
            Err(ControlError::NotFound(path.to_owned()))
        }
    }
}

fn build_privacy_health(
    runtime: &ApiRuntime,
    stats: &ServerStatsView,
    scope: RbacScope,
    os_ifaces: Option<&[bt_sys::OsInterfaceInfo]>,
) -> PrivacyHealthView {
    let policy = runtime.session.compartment_policy();
    let privileged = matches!(
        scope,
        RbacScope::Admin | RbacScope::DesktopUi | RbacScope::StandardRemote
    );
    let bound_interface = if privileged {
        match policy {
            CompartmentPolicy::VpnInterface { if_name, .. } => Some(if_name.clone()),
            CompartmentPolicy::Proxy { bind_interface, .. } => bind_interface.clone(),
            CompartmentPolicy::Clearnet { .. }
            | CompartmentPolicy::I2pSam { .. }
            | CompartmentPolicy::Unconfigured => None,
        }
    } else {
        None
    };
    let dns_policy = match policy {
        CompartmentPolicy::Clearnet { dns_policy }
        | CompartmentPolicy::VpnInterface { dns_policy, .. } => {
            dns_policy_json_fields(dns_policy).0.to_owned()
        }
        CompartmentPolicy::Proxy { .. } => "proxy_remote_only".to_owned(),
        CompartmentPolicy::I2pSam { .. } => "i2p_sam_only".to_owned(),
        CompartmentPolicy::Unconfigured => "unconfigured".to_owned(),
    };
    let (ipv6_leak_risk, ipv6_leak_risk_unknown) = match os_ifaces {
        Some(snapshot) => (bt_net::detect_ipv6_leak_risk(policy, snapshot), None),
        None => (false, Some(true)),
    };
    let compartment_ready = runtime.session.is_compartment_ready();
    let passive = runtime
        .session
        .evaluate_passive_external_ip(os_ifaces.unwrap_or(&[]));
    let sandbox_tiers = runtime.sandbox_diagnostics();
    let (assurance_tier, assurance_detail) = evaluate_compartment_assurance(
        policy,
        compartment_ready,
        ipv6_leak_risk,
        &passive,
        os_ifaces,
        sandbox_tiers.as_ref(),
        std::env::consts::OS,
    );
    let redacted_detail = if !privileged && passive.leak_suspected {
        "Passive exit-IP check detected a potential leak.".to_owned()
    } else {
        assurance_detail
    };
    let external_ip_warning = if passive.leak_suspected {
        Some(if privileged {
            passive
                .warning_detail
                .unwrap_or_else(|| "Passive exit-IP check detected a potential leak.".to_owned())
        } else {
            "Passive exit-IP check detected a potential leak.".to_owned()
        })
    } else {
        None
    };
    PrivacyHealthView {
        compartment_mode: compartment_policy_label(policy).to_owned(),
        compartment_ready,
        bound_interface,
        dns_policy,
        ipv6_leak_risk,
        ipv6_leak_risk_unknown,
        encrypted_peers: stats.encrypted_peers,
        total_peers: stats.connected_peers,
        mse_fallback_peers: stats.mse_fallback_peers,
        blocked_internal_peers: stats.blocked_internal_peers,
        vpn_nat_pmp_enabled: runtime.session.is_vpn_nat_pmp_enabled(),
        mapped_external_port: if privileged {
            runtime.session.mapped_external_port()
        } else {
            None
        },
        compartment_assurance: Some(assurance_tier.to_owned()),
        compartment_assurance_detail: Some(redacted_detail),
        external_ip_warning,
    }
}

const fn compartment_policy_label(policy: &CompartmentPolicy) -> &'static str {
    match policy {
        CompartmentPolicy::Clearnet { .. } => "clearnet",
        CompartmentPolicy::VpnInterface { .. } => "vpn_interface",
        CompartmentPolicy::Proxy { .. } => "socks5_proxy",
        CompartmentPolicy::I2pSam { .. } => "i2p_sam",
        CompartmentPolicy::Unconfigured => "unconfigured",
    }
}

fn dns_policy_json_fields(dns: &bt_net::DnsPolicy) -> (&'static str, String) {
    match dns {
        bt_net::DnsPolicy::InterfaceDnsOnly => ("interface_dns_only", String::new()),
        bt_net::DnsPolicy::BoundDoH { endpoints } => ("bound_doh", endpoints.join(",")),
        bt_net::DnsPolicy::BoundDoT { endpoints } => ("bound_dot", endpoints.join(",")),
        bt_net::DnsPolicy::ProxyRemoteOnly => ("proxy_remote_only", String::new()),
    }
}

const fn address_family_label(family: bt_net::AddressFamilyPolicy) -> &'static str {
    match family {
        bt_net::AddressFamilyPolicy::AutoFromInterface => "auto",
        bt_net::AddressFamilyPolicy::Ipv4Only => "ipv4_only",
        bt_net::AddressFamilyPolicy::Ipv6Only => "ipv6_only",
    }
}

fn live_policy_details_json(policy: &CompartmentPolicy) -> serde_json::Value {
    match policy {
        CompartmentPolicy::VpnInterface {
            if_name,
            address_family,
            strict_kill_switch,
            suppress_v6_if_v4_only,
            dns_policy,
        } => {
            let (dns_label, dns_eps) = dns_policy_json_fields(dns_policy);
            serde_json::json!({
                "mode": "vpn_interface",
                "vpn_interface_name": if_name,
                "strict_kill_switch": strict_kill_switch,
                "suppress_v6_if_v4_only": suppress_v6_if_v4_only,
                "address_family": address_family_label(*address_family),
                "dns_policy": dns_label,
                "doh_or_dot_endpoints": dns_eps,
                "socks5_host": serde_json::Value::Null,
                "socks5_port": serde_json::Value::Null,
                "socks5_proxy_hostnames": true,
                "socks5_udp_associate": true,
                "socks5_bind_interface": serde_json::Value::Null,
                "i2p_sam_endpoint": serde_json::Value::Null,
            })
        }
        CompartmentPolicy::Proxy {
            host,
            port,
            proxy_hostnames,
            udp_mode,
            bind_interface,
            ..
        } => {
            let dns_label = if *proxy_hostnames {
                "proxy_remote_only"
            } else {
                "interface_dns_only"
            };
            serde_json::json!({
                "mode": "socks5_proxy",
                "vpn_interface_name": serde_json::Value::Null,
                "strict_kill_switch": true,
                "suppress_v6_if_v4_only": true,
                "address_family": "auto",
                "dns_policy": dns_label,
                "doh_or_dot_endpoints": "",
                "socks5_host": host,
                "socks5_port": port,
                "socks5_proxy_hostnames": proxy_hostnames,
                "socks5_udp_associate": matches!(udp_mode, bt_net::ProxyUdpMode::Socks5UdpAssociate),
                "socks5_bind_interface": bind_interface,
                "i2p_sam_endpoint": serde_json::Value::Null,
            })
        }
        CompartmentPolicy::I2pSam { sam_endpoint } => {
            serde_json::json!({
                "mode": "i2p_sam",
                "vpn_interface_name": serde_json::Value::Null,
                "strict_kill_switch": true,
                "suppress_v6_if_v4_only": true,
                "address_family": "auto",
                "dns_policy": "proxy_remote_only",
                "doh_or_dot_endpoints": "",
                "socks5_host": serde_json::Value::Null,
                "socks5_port": serde_json::Value::Null,
                "socks5_proxy_hostnames": true,
                "socks5_udp_associate": false,
                "socks5_bind_interface": serde_json::Value::Null,
                "i2p_sam_endpoint": sam_endpoint.to_string(),
            })
        }
        CompartmentPolicy::Clearnet { dns_policy } => {
            let (dns_label, dns_eps) = dns_policy_json_fields(dns_policy);
            serde_json::json!({
                "mode": "clearnet",
                "vpn_interface_name": serde_json::Value::Null,
                "strict_kill_switch": false,
                "suppress_v6_if_v4_only": false,
                "address_family": "auto",
                "dns_policy": dns_label,
                "doh_or_dot_endpoints": dns_eps,
                "socks5_host": serde_json::Value::Null,
                "socks5_port": serde_json::Value::Null,
                "socks5_proxy_hostnames": true,
                "socks5_udp_associate": true,
                "socks5_bind_interface": serde_json::Value::Null,
                "i2p_sam_endpoint": serde_json::Value::Null,
            })
        }
        CompartmentPolicy::Unconfigured => {
            serde_json::json!({
                "mode": "unconfigured",
                "vpn_interface_name": serde_json::Value::Null,
                "strict_kill_switch": true,
                "suppress_v6_if_v4_only": true,
                "address_family": "auto",
                "dns_policy": "unconfigured",
                "doh_or_dot_endpoints": "",
                "socks5_host": serde_json::Value::Null,
                "socks5_port": serde_json::Value::Null,
                "socks5_proxy_hostnames": true,
                "socks5_udp_associate": true,
                "socks5_bind_interface": serde_json::Value::Null,
                "i2p_sam_endpoint": serde_json::Value::Null,
            })
        }
    }
}

fn is_likely_vpn_name(name: &str) -> bool {
    const VPN_HINTS: [&str; 15] = [
        "wg",
        "wireguard",
        "tun",
        "tap",
        "utun",
        "tailscale",
        "mullvad",
        "proton",
        "nord",
        "openvpn",
        "wintun",
        "surfshark",
        "windscribe",
        "pia",
        "vpn",
    ];
    let lower = name.trim().to_ascii_lowercase();
    VPN_HINTS.iter().any(|hint| lower.contains(hint))
}

fn detect_os_interfaces_json(
    ifaces_opt: Option<Vec<bt_sys::OsInterfaceInfo>>,
) -> Vec<serde_json::Value> {
    let Some(ifaces) = ifaces_opt else {
        return Vec::new();
    };
    let mut active: Vec<(bool, bool, bt_sys::OsInterfaceInfo)> = Vec::new();
    for iface in ifaces {
        if !iface.is_up {
            continue;
        }
        if iface.ipv4_addrs.is_empty() && iface.ipv6_addrs.is_empty() {
            continue;
        }
        let lower_name = iface.name.trim().to_ascii_lowercase();
        let only_loopback = iface.ipv4_addrs.iter().all(|ip| ip.is_loopback())
            && iface.ipv6_addrs.iter().all(|ip| ip.is_loopback());
        if lower_name == "lo"
            || lower_name == "lo0"
            || lower_name.starts_with("loopback")
            || only_loopback
        {
            continue;
        }
        let likely_vpn = is_likely_vpn_name(&iface.name);
        let has_dns = !iface.dns_servers.is_empty();
        active.push((!likely_vpn, !has_dns, iface));
    }
    active.sort_by(|a, b| {
        a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)).then_with(|| {
            a.2.name
                .to_ascii_lowercase()
                .cmp(&b.2.name.to_ascii_lowercase())
        })
    });
    active
        .into_iter()
        .map(|(not_vpn, no_dns, iface)| {
            let v4: Vec<String> = iface.ipv4_addrs.iter().map(ToString::to_string).collect();
            let v6: Vec<String> = iface.ipv6_addrs.iter().map(ToString::to_string).collect();
            serde_json::json!({
                "name": iface.name,
                "ipv4_addrs": v4,
                "ipv6_addrs": v6,
                "has_dns": !no_dns,
                "likely_vpn": !not_vpn,
            })
        })
        .collect()
}

/// Vault namespace that every secret written through `/api/v1/admin/secrets` lives under.
const API_SECRET_NAMESPACE: &str = "user:";

/// Vault key prefixes an API caller may never name: the namespaces owned by daemon subsystems
/// (per-torrent tracker passkeys, the LAN TLS identity, the vault canary) and the API's own
/// namespace prefix (so `user:x` cannot be used to build confusing `user:user:x` keys).
const RESERVED_SECRET_KEY_PREFIXES: [&str; 4] = [
    "torrent_trackers:",
    "lan_tls_identity:",
    "vault_canary:",
    API_SECRET_NAMESPACE,
];

/// Validates a caller-supplied secret key and maps it into the API-managed vault namespace.
///
/// The returned vault key always starts with [`API_SECRET_NAMESPACE`], so no API request can
/// overwrite a secret owned by a daemon subsystem whatever key it names.
fn api_secret_vault_key(key: &str) -> Result<String, ControlError> {
    let valid_key = !key.is_empty()
        && key.len() <= 128
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'));
    if !valid_key {
        return Err(ControlError::BadRequest("invalid secret key".to_owned()));
    }
    let reserved = RESERVED_SECRET_KEY_PREFIXES.iter().any(|prefix| {
        key.get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    });
    if reserved {
        return Err(ControlError::BadRequest(
            "secret key uses a reserved namespace prefix".to_owned(),
        ));
    }
    Ok(format!("{API_SECRET_NAMESPACE}{key}"))
}

struct PreparedAdminNetworkUpdate {
    compartment_changed: bool,
    roots_changed: bool,
    pending_approved_roots: Option<Vec<PathBuf>>,
    validated_default_save: Option<String>,
    auto_tmm_enabled: Option<bool>,
    next_disk_policy: Option<DiskSpacePolicy>,
    next_scheduler: Option<AltSpeedScheduler>,
    net_patch: NetworkSettingsSnapshot,
}

fn prepare_admin_network_update(
    runtime: &Arc<ApiRuntime>,
    patch: &AdminNetworkUpdateRequest,
    scope: RbacScope,
) -> Result<PreparedAdminNetworkUpdate, ControlError> {
    if patch.strict_kill_switch == Some(false) {
        return Err(ControlError::BadRequest(
            "strict_kill_switch cannot be disabled; compartments always fail closed".to_owned(),
        ));
    }

    if patch.approved_save_roots.is_some() && scope != RbacScope::Admin {
        return Err(ControlError::Api(ApiError::ForbiddenScope {
            required: RbacScope::Admin,
        }));
    }

    if let Some(ref ip_str) = patch.lan_bind_ip {
        let trimmed = ip_str.trim();
        if trimmed.is_empty() {
            if patch.lan_https_enabled == Some(true) {
                return Err(ControlError::BadRequest(
                    "LAN bind IP cannot be empty when LAN HTTPS is enabled".to_owned(),
                ));
            }
        } else {
            let ip: IpAddr = trimmed.parse().map_err(|_| {
                ControlError::BadRequest(format!("invalid LAN bind IP '{trimmed}'"))
            })?;
            if ip.is_unspecified() || ip.is_multicast() {
                return Err(ControlError::BadRequest(format!(
                    "LAN bind IP '{trimmed}' cannot be wildcard or multicast"
                )));
            }
        }
    }

    if let Some(ref raw_gw) = patch.vpn_nat_pmp_gateway {
        let trimmed = raw_gw.trim();
        if !trimmed.is_empty() {
            let _parsed: IpAddr = trimmed.parse().map_err(|_| {
                ControlError::BadRequest(format!("invalid VPN NAT-PMP gateway IP '{trimmed}'"))
            })?;
        }
    }

    let has_ctrl = |s: &str| s.bytes().any(|b| b < 0x20 || b == 0x7f);
    for (field, val) in [
        ("vpn_interface_name", patch.vpn_interface_name.as_deref()),
        (
            "doh_or_dot_endpoints",
            patch.doh_or_dot_endpoints.as_deref(),
        ),
        ("socks5_host", patch.socks5_host.as_deref()),
        (
            "socks5_bind_interface",
            patch.socks5_bind_interface.as_deref(),
        ),
        ("i2p_sam_endpoint", patch.i2p_sam_endpoint.as_deref()),
    ] {
        if let Some(v) = val
            && has_ctrl(v)
        {
            return Err(ControlError::BadRequest(format!(
                "{field} contains invalid control characters"
            )));
        }
    }
    if patch.socks5_port == Some(0) {
        return Err(ControlError::BadRequest(
            "socks5_port must be >= 1".to_owned(),
        ));
    }
    if let Some(ref mode) = patch.compartment_mode {
        let cur_net = runtime.automation.network_settings();
        match mode.trim().to_ascii_lowercase().as_str() {
            "vpn_interface" => {
                let effective_if = patch
                    .vpn_interface_name
                    .as_deref()
                    .or(cur_net.vpn_interface_name.as_deref())
                    .map(str::trim)
                    .unwrap_or("");
                if effective_if.is_empty() {
                    return Err(ControlError::BadRequest(
                        "vpn_interface_name is required for vpn_interface mode".to_owned(),
                    ));
                }
            }
            "socks5_proxy" => {
                let effective_host = patch
                    .socks5_host
                    .as_deref()
                    .or(cur_net.socks5_host.as_deref())
                    .map(str::trim)
                    .unwrap_or("");
                if effective_host.is_empty() {
                    return Err(ControlError::BadRequest(
                        "socks5_host is required for socks5_proxy mode".to_owned(),
                    ));
                }
            }
            "clearnet" | "i2p_sam" | "unconfigured" => {}
            other => {
                return Err(ControlError::BadRequest(format!(
                    "unsupported compartment_mode '{other}'"
                )));
            }
        }
    }

    // Validate path fields BEFORE mutating automation/security state so rejected requests
    // leave runtime configuration completely unchanged.
    let validated_default_save = if let Some(ref sp) = patch.default_save_path {
        Some(runtime.validate_save_path(sp, scope)?)
    } else {
        None
    };

    let validated_staging = if let Some(ref raw_staging) = patch.staging_dir {
        let trimmed = raw_staging.trim();
        if trimmed.is_empty() {
            Some(String::new())
        } else {
            Some(runtime.validate_save_path(trimmed, scope)?)
        }
    } else {
        None
    };

    let next_approved_roots: Option<Vec<PathBuf>> =
        if let Some(ref raw_roots) = patch.approved_save_roots {
            let mut parsed = Vec::with_capacity(raw_roots.len());
            for raw in raw_roots {
                let sanitized = bt_state::sanitize_resume_save_path(raw)
                    .map_err(|e| ControlError::InvalidSavePath(e.to_string()))?;
                parsed.push(PathBuf::from(sanitized));
            }
            Some(parsed)
        } else {
            None
        };

    let mut roots_changed = false;
    let mut pending_approved_roots: Option<Vec<PathBuf>> = None;
    let current_roots = runtime.approved_save_roots();
    if let Some(updated_roots) = next_approved_roots
        && current_roots != updated_roots
    {
        roots_changed = true;
        pending_approved_roots = Some(updated_roots);
    }

    if scope == RbacScope::Admin {
        let active_roots = pending_approved_roots.as_deref().unwrap_or(&current_roots);
        if !active_roots.is_empty() {
            if let Some(ref sp) = validated_default_save
                && validate_save_path_against(sp, RbacScope::DesktopUi, active_roots).is_err()
            {
                roots_changed = true;
            }
            if let Some(ref st) = validated_staging
                && !st.is_empty()
                && validate_save_path_against(st, RbacScope::DesktopUi, active_roots).is_err()
            {
                roots_changed = true;
            }
        }
    }

    if validated_default_save.is_none() && patch.auto_tmm_enabled.is_some() {
        let cur = runtime.automation.default_save_path();
        let _ = bt_state::sanitize_resume_save_path(&cur)
            .map_err(|e| ControlError::InvalidSavePath(e.to_string()))?;
    }

    let next_disk_policy = if patch.pre_start_space_check.is_some()
        || patch.min_free_space_reserve_bytes.is_some()
        || patch.min_free_space_reserve_mib.is_some()
    {
        let mut dp: DiskSpacePolicy = runtime.automation.disk_space_policy();
        if let Some(enabled) = patch.pre_start_space_check {
            dp.pre_start_space_check = enabled;
        }
        if let Some(bytes) = patch.min_free_space_reserve_bytes {
            dp.min_free_space_reserve_bytes = bytes;
        } else if let Some(mib) = patch.min_free_space_reserve_mib {
            dp.min_free_space_reserve_bytes = mib.saturating_mul(1024 * 1024);
        }
        Some(dp)
    } else {
        None
    };

    let next_scheduler = if patch.max_download_kib_s.is_some() || patch.max_upload_kib_s.is_some() {
        let mut sched = runtime.automation.scheduler();
        if let Some(dl) = patch.max_download_kib_s {
            sched.normal_limits.download_kib_s = dl;
        }
        if let Some(ul) = patch.max_upload_kib_s {
            sched.normal_limits.upload_kib_s = ul;
        }
        Some(sched)
    } else {
        None
    };

    let compartment_changed = patch.compartment_mode.is_some()
        || patch.vpn_interface_name.is_some()
        || patch.suppress_v6_if_v4_only.is_some()
        || patch.address_family.is_some()
        || patch.dns_policy.is_some()
        || patch.doh_or_dot_endpoints.is_some()
        || patch.socks5_host.is_some()
        || patch.socks5_port.is_some()
        || patch.socks5_proxy_hostnames.is_some()
        || patch.socks5_udp_associate.is_some()
        || patch.socks5_bind_interface.is_some()
        || patch.i2p_sam_endpoint.is_some()
        || patch.listen_port.is_some()
        || patch.enable_tcp_listener.is_some()
        || patch.enable_utp.is_some()
        || patch.enable_dht.is_some()
        || patch.bep27_private_lockdown.is_some()
        || patch.lan_https_enabled.is_some()
        || patch.lan_bind_ip.is_some()
        || patch.lan_bind_port.is_some()
        || patch.vpn_nat_pmp_enabled.is_some()
        || patch.vpn_nat_pmp_gateway.is_some();

    let net_patch = NetworkSettingsSnapshot {
        compartment_mode: patch.compartment_mode.clone(),
        vpn_interface_name: patch.vpn_interface_name.clone(),
        strict_kill_switch: Some(true),
        suppress_v6_if_v4_only: patch.suppress_v6_if_v4_only,
        address_family: patch.address_family.clone(),
        dns_policy: patch.dns_policy.clone(),
        stealth_mode: patch.stealth_mode,
        encryption_policy: patch.encryption_policy.clone(),
        bep27_private_lockdown: patch.bep27_private_lockdown,
        lan_https_enabled: patch.lan_https_enabled,
        lan_bind_ip: patch.lan_bind_ip.clone(),
        lan_bind_port: patch.lan_bind_port,
        staging_dir: validated_staging,
        vpn_nat_pmp_enabled: patch.vpn_nat_pmp_enabled,
        vpn_nat_pmp_gateway: patch.vpn_nat_pmp_gateway.clone(),
        doh_or_dot_endpoints: patch.doh_or_dot_endpoints.clone(),
        socks5_host: patch.socks5_host.clone(),
        socks5_port: patch.socks5_port,
        socks5_proxy_hostnames: patch.socks5_proxy_hostnames,
        socks5_udp_associate: patch.socks5_udp_associate,
        socks5_bind_interface: patch.socks5_bind_interface.clone(),
        i2p_sam_endpoint: patch.i2p_sam_endpoint.clone(),
        listen_port: patch.listen_port,
        enable_tcp_listener: patch.enable_tcp_listener,
        enable_utp: patch.enable_utp,
        enable_dht: patch.enable_dht,
    };

    Ok(PreparedAdminNetworkUpdate {
        compartment_changed,
        roots_changed,
        pending_approved_roots,
        validated_default_save,
        auto_tmm_enabled: patch.auto_tmm_enabled,
        next_disk_policy,
        next_scheduler,
        net_patch,
    })
}

fn normalize_optional_trimmed(dst: &mut Option<String>, src: Option<&String>) {
    if let Some(raw) = src {
        let trimmed = raw.trim().to_owned();
        *dst = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
    }
}

fn merge_network_settings_snapshot(
    mut cur: NetworkSettingsSnapshot,
    patch: &NetworkSettingsSnapshot,
) -> NetworkSettingsSnapshot {
    if patch.compartment_mode.is_some() {
        cur.compartment_mode.clone_from(&patch.compartment_mode);
    }
    if patch.vpn_interface_name.is_some() {
        cur.vpn_interface_name.clone_from(&patch.vpn_interface_name);
    }
    if patch.strict_kill_switch.is_some() {
        cur.strict_kill_switch = patch.strict_kill_switch;
    }
    if patch.suppress_v6_if_v4_only.is_some() {
        cur.suppress_v6_if_v4_only = patch.suppress_v6_if_v4_only;
    }
    if patch.address_family.is_some() {
        cur.address_family.clone_from(&patch.address_family);
    }
    if patch.dns_policy.is_some() {
        cur.dns_policy.clone_from(&patch.dns_policy);
    }
    if patch.stealth_mode.is_some() {
        cur.stealth_mode = patch.stealth_mode;
    }
    if patch.encryption_policy.is_some() {
        cur.encryption_policy.clone_from(&patch.encryption_policy);
    }
    if patch.bep27_private_lockdown.is_some() {
        cur.bep27_private_lockdown = patch.bep27_private_lockdown;
    }
    if patch.lan_https_enabled.is_some() {
        cur.lan_https_enabled = patch.lan_https_enabled;
    }
    if patch.lan_bind_ip.is_some() {
        cur.lan_bind_ip.clone_from(&patch.lan_bind_ip);
    }
    if patch.lan_bind_port.is_some() {
        cur.lan_bind_port = patch.lan_bind_port;
    }
    normalize_optional_trimmed(&mut cur.staging_dir, patch.staging_dir.as_ref());
    if patch.vpn_nat_pmp_enabled.is_some() {
        cur.vpn_nat_pmp_enabled = patch.vpn_nat_pmp_enabled;
    }
    normalize_optional_trimmed(
        &mut cur.vpn_nat_pmp_gateway,
        patch.vpn_nat_pmp_gateway.as_ref(),
    );
    normalize_optional_trimmed(
        &mut cur.doh_or_dot_endpoints,
        patch.doh_or_dot_endpoints.as_ref(),
    );
    normalize_optional_trimmed(&mut cur.socks5_host, patch.socks5_host.as_ref());
    if patch.socks5_port.is_some() {
        cur.socks5_port = patch.socks5_port;
    }
    if patch.socks5_proxy_hostnames.is_some() {
        cur.socks5_proxy_hostnames = patch.socks5_proxy_hostnames;
    }
    if patch.socks5_udp_associate.is_some() {
        cur.socks5_udp_associate = patch.socks5_udp_associate;
    }
    normalize_optional_trimmed(
        &mut cur.socks5_bind_interface,
        patch.socks5_bind_interface.as_ref(),
    );
    normalize_optional_trimmed(&mut cur.i2p_sam_endpoint, patch.i2p_sam_endpoint.as_ref());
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
    cur
}

fn apply_prepared_admin_network_update(
    runtime: &Arc<ApiRuntime>,
    prepared: &PreparedAdminNetworkUpdate,
) -> Result<(), ControlError> {
    if let Some(ref sp) = prepared.validated_default_save {
        let _ = runtime
            .automation
            .set_default_save_path(sp, prepared.auto_tmm_enabled)?;
    } else if let Some(auto_tmm) = prepared.auto_tmm_enabled {
        let cur = runtime.automation.default_save_path();
        let _ = runtime
            .automation
            .set_default_save_path(&cur, Some(auto_tmm))?;
    }
    if let Some(dp) = prepared.next_disk_policy {
        runtime.automation.set_disk_space_policy(dp);
    }
    if let Some(ref sched) = prepared.next_scheduler {
        runtime.automation.set_scheduler(sched.clone());
    }
    runtime
        .automation
        .update_network_settings(prepared.net_patch.clone());
    if prepared.compartment_changed {
        runtime.restart_required.store(true, Ordering::Release);
        runtime.respawn_required.store(true, Ordering::Release);
    }
    if let Some(ref updated_roots) = prepared.pending_approved_roots {
        let mut guard = runtime.approved_save_roots.write();
        runtime.respawn_required.store(true, Ordering::Release);
        guard.clone_from(updated_roots);
    } else if prepared.roots_changed {
        runtime.respawn_required.store(true, Ordering::Release);
    }
    Ok(())
}
