//! Control-plane REST and `ControlClient` tests for `/api/v1/system/updates*` (`bt-api`).

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use bt_api::{
    ApiError, AuthStore, ControlClient, ControlError, ControlPlaneServer, ControlServerConfig,
    DEFAULT_RELEASE_MANIFEST_URL, RateLimitConfig, RbacScope, SecurityConfig, UpdateArtifactView,
    UpdateCandidateView, UpdateConfig, UpdateConfigPatch, UpdateDownloadReport,
    UpdateDownloadRequest, UpdateService, UpdateStatusSnapshot,
};
use bt_core::{SessionConfig, SessionHandle, SessionOptions, SessionSupervisor};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_net::{CompartmentPolicy, DnsPolicy, SimNetHarness, StrictTlsConfig};
use bt_sim::{BoxFuture, Clock, SimClock, SimDisk, SimDiskConfig, VirtualStorage as _};
use bt_state::EphemeralStateStore;
use bt_sys::ipc::LocalIpcEndpoint;
use tokio::sync::Notify;

fn must<T, E: std::fmt::Display>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{ctx}: {e}"),
    }
}

struct TempApiDir(PathBuf);

impl TempApiDir {
    fn new() -> Self {
        let mut raw = [0_u8; 4];
        let _ = getrandom::fill(&mut raw);
        let dir = std::env::temp_dir().join(format!("bt_uapi_{:08x}", u32::from_le_bytes(raw)));
        must(std::fs::create_dir_all(&dir), "mkdir temp api dir");
        Self(dir)
    }

    fn ipc_endpoint(&self) -> LocalIpcEndpoint {
        #[cfg(unix)]
        {
            LocalIpcEndpoint::from_data_dir(&self.0)
        }
        #[cfg(windows)]
        {
            use std::time::{SystemTime, UNIX_EPOCH};

            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let name = format!(r"\\.\pipe\bt-uapi-{}-{nonce}", std::process::id());
            must(LocalIpcEndpoint::from_raw(&name), "pipe endpoint")
        }
    }
}

impl Drop for TempApiDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct StubUpdateService {
    cfg: Mutex<UpdateConfig>,
    gate: Option<Arc<Notify>>,
    entered: Option<Arc<Notify>>,
}

impl StubUpdateService {
    fn new(gate: Option<Arc<Notify>>, entered: Option<Arc<Notify>>) -> Self {
        Self {
            cfg: Mutex::new(UpdateConfig::default()),
            gate,
            entered,
        }
    }

    fn snapshot_with(&self, candidate: Option<UpdateCandidateView>) -> UpdateStatusSnapshot {
        let cfg = self
            .cfg
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let effective = cfg.effective_manifest_url().to_owned();
        UpdateStatusSnapshot {
            current_version: "0.3.2".to_owned(),
            target_triple: "x86_64-unknown-linux-gnu".to_owned(),
            install_method: "standalone".to_owned(),
            package_manager_hint: None,
            pinned_key_configured: true,
            config: cfg,
            effective_manifest_url: effective,
            compartment_mode: "clearnet".to_owned(),
            compartment_ready: true,
            min_seq: Some(1),
            last_checked_unix_secs: Some(1_800_000_000),
            last_error: None,
            candidate,
            downloaded: None,
        }
    }
}

impl UpdateService for StubUpdateService {
    fn status(&self) -> BoxFuture<'_, Result<UpdateStatusSnapshot, ControlError>> {
        Box::pin(async move { Ok(self.snapshot_with(None)) })
    }

    fn update_config(
        &self,
        patch: UpdateConfigPatch,
        caller_scope: RbacScope,
    ) -> BoxFuture<'_, Result<UpdateStatusSnapshot, ControlError>> {
        Box::pin(async move {
            if caller_scope != RbacScope::Admin
                && (patch.manifest_url.is_some() || patch.clear_manifest_url == Some(true))
            {
                return Err(ControlError::Api(ApiError::ForbiddenScope {
                    required: RbacScope::Admin,
                }));
            }
            {
                let mut g = self
                    .cfg
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(enabled) = patch.auto_check_enabled {
                    g.auto_check_enabled = enabled;
                }
                if let Some(hours) = patch.check_interval_hours {
                    g.check_interval_hours = hours.clamp(6, 168);
                }
                if patch.clear_manifest_url == Some(true) {
                    g.manifest_url = None;
                } else if let Some(url) = patch.manifest_url {
                    g.manifest_url = Some(url);
                }
            }
            Ok(self.snapshot_with(None))
        })
    }

    fn check_now(&self) -> BoxFuture<'_, Result<UpdateStatusSnapshot, ControlError>> {
        Box::pin(async move {
            if let Some(ref ent) = self.entered {
                ent.notify_one();
            }
            if let Some(ref gate) = self.gate {
                gate.notified().await;
            }
            let art = UpdateArtifactView {
                target: "x86_64-unknown-linux-gnu".to_owned(),
                filename: "diskrete-v0.4.0-x86_64-unknown-linux-gnu.tar.gz".to_owned(),
                sha256: "a".repeat(64),
                size_bytes: 1024,
            };
            Ok(self.snapshot_with(Some(UpdateCandidateView {
                version: "0.4.0".to_owned(),
                tag: "v0.4.0".to_owned(),
                published_at: "2026-12-09T00:00:00Z".to_owned(),
                seq: Some(2),
                expires_at: None,
                is_newer_than_current: true,
                signature_verified: true,
                manifest_sha256: "b".repeat(64),
                recommended_artifact: Some(art.clone()),
                artifacts: vec![art],
            })))
        })
    }

    fn download_update(
        &self,
        _req: UpdateDownloadRequest,
    ) -> BoxFuture<'_, Result<UpdateDownloadReport, ControlError>> {
        Box::pin(async move {
            Ok(UpdateDownloadReport {
                version: "0.4.0".to_owned(),
                tag: "v0.4.0".to_owned(),
                target: "x86_64-unknown-linux-gnu".to_owned(),
                filename: "diskrete-v0.4.0-x86_64-unknown-linux-gnu.tar.gz".to_owned(),
                sha256: "a".repeat(64),
                size_bytes: 1024,
                downloaded_path:
                    "/tmp/updates/0.4.0/diskrete-v0.4.0-x86_64-unknown-linux-gnu.tar.gz".to_owned(),
                verified: true,
                already_downloaded: false,
            })
        })
    }
}

async fn start_test_session(save_root: &std::path::Path) -> SessionHandle {
    let clock: Arc<dyn Clock> = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x000A_9101);
    harness.add_interface("eth0", vec![IpAddr::V4(Ipv4Addr::new(10, 44, 0, 2))]);
    let tls = must(
        StrictTlsConfig::with_custom_roots(std::iter::empty()),
        "empty tls",
    );
    let tr = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "eth0",
        tls,
    ));
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0x000A_9102);
    sim_disk.set_mounted(&save_root.to_string_lossy(), true);
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        Arc::new(SimStorageBackend::new(sim_disk)),
        Arc::clone(&clock),
    ));
    must(
        SessionSupervisor::start(
            SessionOptions::try_from_session_config(SessionConfig::default())
                .unwrap_or_else(|e| panic!("session opts: {e}")),
            clock,
            tr,
            disk,
            Arc::new(EphemeralStateStore::new_locked()),
        )
        .await,
        "start session",
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn updates_routes_enforce_rbac_desktop_lockout_and_semaphore_serialization() {
    let tmp = TempApiDir::new();
    let save_root = tmp.0.join("downloads");
    must(std::fs::create_dir_all(&save_root), "mkdir save_root");
    let session = start_test_session(&save_root).await;
    let clock: Arc<dyn Clock> = Arc::new(SimClock::new());
    let auth = Arc::new(AuthStore::new(clock, RateLimitConfig::default()));

    let entered = Arc::new(Notify::new());
    let gate = Arc::new(Notify::new());
    let svc = Arc::new(StubUpdateService::new(
        Some(Arc::clone(&gate)),
        Some(Arc::clone(&entered)),
    ));

    let server = must(
        ControlPlaneServer::start_with_setup(
            session.clone(),
            Arc::new(SimClock::new()),
            Arc::clone(&auth),
            ControlServerConfig {
                local_ipc: tmp.ipc_endpoint(),
                security: SecurityConfig {
                    approved_save_roots: vec![save_root],
                    require_local_ipc_auth: true,
                    ..SecurityConfig::default()
                },
                lan_https: None,
                lan_listener_override: None,
                snapshot_tick_ms: 50,
            },
            |rt| {
                rt.set_update_service(svc);
                Ok(())
            },
        )
        .await,
        "start control plane",
    );

    let ep = server.local_ipc_endpoint().clone();
    let mk = |scope: RbacScope| {
        let cred = must(auth.mint_credential(scope, false, None), "mint token");
        ControlClient::for_local_ipc(ep.clone()).with_bearer_token(cred.raw_token)
    };
    let admin = mk(RbacScope::Admin);
    let desktop = mk(RbacScope::DesktopUi);
    let remote = mk(RbacScope::StandardRemote);
    let arr = mk(RbacScope::ArrAutomation);
    let ro = mk(RbacScope::ReadOnly);
    let stream = mk(RbacScope::StreamOnly);

    for (scope, cli) in [
        (RbacScope::ReadOnly, &ro),
        (RbacScope::StreamOnly, &stream),
        (RbacScope::StandardRemote, &remote),
        (RbacScope::ArrAutomation, &arr),
    ] {
        for (method, path, body) in [
            ("GET", "/api/v1/system/updates", None),
            (
                "PUT",
                "/api/v1/system/updates/config",
                Some(br#"{"auto_check_enabled":true}"#.as_slice()),
            ),
            (
                "POST",
                "/api/v1/system/updates/check",
                Some(b"{}".as_slice()),
            ),
            (
                "POST",
                "/api/v1/system/updates/download",
                Some(b"{}".as_slice()),
            ),
        ] {
            let r = must(cli.raw_request(method, path, &[], body).await, path);
            assert_eq!(r.status, 403, "{scope:?} on {method} {path}");
        }
    }

    let st = must(desktop.get_update_status().await, "desktop status");
    assert_eq!(st.effective_manifest_url, DEFAULT_RELEASE_MANIFEST_URL);

    let desktop_url_err = must(
        desktop
            .request_json(
                "PUT",
                "/api/v1/system/updates/config",
                &UpdateConfigPatch {
                    manifest_url: Some("https://example.invalid/m.json".to_owned()),
                    ..UpdateConfigPatch::default()
                },
            )
            .await,
        "desktop manifest_url",
    );
    assert_eq!(desktop_url_err.status, 403);

    let admin_cfg = must(
        admin
            .set_update_config(&UpdateConfigPatch {
                manifest_url: Some("https://example.invalid/m.json".to_owned()),
                auto_check_enabled: Some(true),
                check_interval_hours: Some(12),
                clear_manifest_url: None,
            })
            .await,
        "admin set config",
    );
    assert_eq!(
        admin_cfg.effective_manifest_url,
        "https://example.invalid/m.json"
    );
    assert!(admin_cfg.config.auto_check_enabled);
    assert_eq!(admin_cfg.config.check_interval_hours, 12);

    // Semaphore(1) rejects overlapping update jobs with 429 Too Many Requests.
    let admin_bg = admin.clone();
    let check_task = tokio::spawn(async move { admin_bg.check_for_updates().await });
    entered.notified().await;
    let concurrent = must(
        desktop
            .raw_request("POST", "/api/v1/system/updates/check", &[], Some(b"{}"))
            .await,
        "concurrent check",
    );
    assert_eq!(concurrent.status, 429);
    gate.notify_one();

    let checked = must(
        must(check_task.await, "join check task"),
        "check_for_updates result",
    );
    assert_eq!(
        checked.candidate.as_ref().map(|c| c.version.as_str()),
        Some("0.4.0")
    );

    let dl = must(
        desktop
            .download_update(&UpdateDownloadRequest::default())
            .await,
        "download_update",
    );
    assert!(dl.verified);

    server.shutdown().await;
    session.shutdown().await;
}
