//! End-to-end integration tests for lifecycle rules, strict RBAC gating,
//! confined orphan scanning/sweeping, symlink/junction escape refusal, and
//! watermark hysteresis (`bt-api`).

use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_api::{
    AddTorrentRequest, AdminNetworkUpdateRequest, AuthStore, ControlClient, ControlPlaneServer,
    ControlServerConfig, LifecycleConfig, OrphanScanRequest, OrphanSweepMode, OrphanSweepRequest,
    RateLimitConfig, RbacScope, SecurityConfig,
};
use bt_core::{
    DEFAULT_QUARANTINE_DIR_NAME, SessionConfig, SessionOptions, SessionSupervisor,
    SimDiskSpaceProbe, SwarmDisk,
};
use bt_disk::{BtDiskEngine, DiskConfig, OsCacheMode, OsStorageBackend};
use bt_metainfo::{CreateTorrentOptions, TorrentVersion, create_torrent_from_path};
use bt_net::{CompartmentPolicy, DnsPolicy, NetTransport, SimNetHarness, StrictTlsConfig};
use bt_sim::{Clock, SimClock};
use bt_state::{EphemeralStateStore, StateStore};
use bt_sys::ipc::LocalIpcEndpoint;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
    links: Vec<PathBuf>,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("bt-lc-api-{tag}-{}-{seq}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir tmp: {e}"));
        Self {
            path: dir,
            links: Vec::new(),
        }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        for link in self.links.iter().rev() {
            #[cfg(windows)]
            let _ = std::fs::remove_dir(link);
            #[cfg(not(windows))]
            let _ = std::fs::remove_file(link);
        }
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn create_dir_link(link: &Path, target: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap_or_else(|e| panic!("symlink: {e}"));
    #[cfg(windows)]
    {
        let st = std::process::Command::new("cmd.exe")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap_or_else(|e| panic!("spawn mklink: {e}"));
        assert!(st.success(), "mklink /J failed: {st:?}");
    }
}

fn must<T, E: std::fmt::Display>(res: Result<T, E>, msg: &str) -> T {
    match res {
        Ok(v) => v,
        Err(err) => panic!("{msg}: {err}"),
    }
}

fn empty_tls() -> StrictTlsConfig {
    must(StrictTlsConfig::with_custom_roots(Vec::new()), "empty tls")
}

fn build_single_file_torrent(root: &Path, name: &str, file_name: &str, bytes: &[u8]) -> Vec<u8> {
    let src_dir = root.join(format!("src-{name}"));
    must(std::fs::create_dir_all(&src_dir), "mkdir src");
    let file_path = src_dir.join(file_name);
    must(std::fs::write(&file_path, bytes), "write payload");

    let opts = CreateTorrentOptions {
        version: TorrentVersion::V1,
        piece_length: Some(16_384),
        is_private: true,
        source: Some("PRIV".to_owned()),
        name_override: Some(name.to_owned()),
        tracker_tiers: vec![vec!["https://priv.example/announce".to_owned()]],
        use_default_excludes: false,
        hash_threads: Some(1),
        ..CreateTorrentOptions::default()
    };
    must(
        create_torrent_from_path(&file_path, &opts),
        "create test torrent",
    )
    .torrent_bytes
}

struct TestHarness {
    server: ControlPlaneServer,
    session: bt_core::SessionHandle,
    state: Arc<EphemeralStateStore>,
    auth: Arc<AuthStore>,
    ipc: LocalIpcEndpoint,
}

async fn start_test_server(ipc_dir: &Path, approved_roots: Vec<PathBuf>) -> TestHarness {
    let ipc = LocalIpcEndpoint::from_data_dir(ipc_dir);
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x4E02_0001);
    let ip = IpAddr::V4(Ipv4Addr::new(10, 66, 0, 2));
    harness.add_interface("wg0", vec![ip]);
    let transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::VpnInterface {
            if_name: "wg0".to_owned(),
            address_family: bt_net::AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "wg0",
        empty_tls(),
    ));
    let clock_dyn: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
    let disk: Arc<dyn SwarmDisk> = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        Arc::new(OsStorageBackend::new(32, OsCacheMode::Auto, false)),
        Arc::clone(&clock_dyn),
    ));
    let state = Arc::new(must(EphemeralStateStore::new(), "ephemeral state"));

    let mut opts = SessionOptions::new(
        SessionConfig {
            swarm_shards: 2,
            ..SessionConfig::default()
        },
        empty_tls(),
    );
    opts.listen_port = 0;
    opts.enable_dht = false;
    opts.rng_seed = Some(0x4E02_0002);

    let session = must(
        SessionSupervisor::start(
            opts,
            clock_dyn,
            transport,
            disk,
            Arc::clone(&state) as Arc<dyn StateStore>,
        )
        .await,
        "start session",
    );

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let mut security = SecurityConfig {
        approved_save_roots: approved_roots,
        require_local_ipc_auth: true,
        ..SecurityConfig::default()
    };
    security.allowed_hosts.push("localhost".to_owned());

    let cfg = ControlServerConfig {
        local_ipc: ipc.clone(),
        security,
        lan_https: None,
        lan_listener_override: None,
        snapshot_tick_ms: 40,
    };

    let server = must(
        ControlPlaneServer::start(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            Arc::clone(&auth),
            cfg,
        )
        .await,
        "start control server",
    );

    TestHarness {
        server,
        session,
        state,
        auth,
        ipc,
    }
}

fn client_for_scope(h: &TestHarness, scope: RbacScope) -> ControlClient {
    let cred = must(h.auth.mint_credential(scope, false, None), "mint token");
    ControlClient::for_local_ipc(h.ipc.clone()).with_bearer_token(&cred.raw_token)
}

#[tokio::test]
async fn lifecycle_and_orphan_endpoints_enforce_strict_rbac_matrix() {
    let tmp = TempDirGuard::new("rbac");
    let ipc_dir = tmp.path.join("ipc");
    let save_root = tmp.path.join("downloads");
    must(std::fs::create_dir_all(&ipc_dir), "mkdir ipc");
    must(std::fs::create_dir_all(&save_root), "mkdir save");

    let h = start_test_server(&ipc_dir, vec![save_root]).await;
    let anon = ControlClient::for_local_ipc(h.ipc.clone());

    for (method, path, body) in [
        ("GET", "/api/v1/automation/lifecycle", None),
        (
            "PUT",
            "/api/v1/automation/lifecycle",
            Some(b"{}".as_slice()),
        ),
        (
            "POST",
            "/api/v1/automation/orphans/scan",
            Some(b"{}".as_slice()),
        ),
        (
            "POST",
            "/api/v1/automation/orphans/sweep",
            Some(br#"{"confirmation_token":"tok"}"#.as_slice()),
        ),
    ] {
        let resp = must(anon.raw_request(method, path, &[], body).await, "anon req");
        assert_eq!(resp.status, 401, "expected 401 for {method} {path}");
    }

    for scope in [
        RbacScope::ArrAutomation,
        RbacScope::ReadOnly,
        RbacScope::StreamOnly,
        RbacScope::StandardRemote,
    ] {
        let ctl = client_for_scope(&h, scope);
        let r_get = must(
            ctl.raw_request("GET", "/api/v1/automation/lifecycle", &[], None)
                .await,
            "get",
        );
        assert_eq!(r_get.status, 403, "{scope:?} GET lifecycle must be 403");

        let r_put = must(
            ctl.request_json(
                "PUT",
                "/api/v1/automation/lifecycle",
                &LifecycleConfig::default(),
            )
            .await,
            "put",
        );
        assert_eq!(r_put.status, 403, "{scope:?} PUT lifecycle must be 403");

        let r_scan = must(
            ctl.request_json(
                "POST",
                "/api/v1/automation/orphans/scan",
                &OrphanScanRequest::default(),
            )
            .await,
            "scan",
        );
        assert_eq!(
            r_scan.status, 403,
            "{scope:?} POST orphans/scan must be 403"
        );

        let r_sweep = must(
            ctl.request_json(
                "POST",
                "/api/v1/automation/orphans/sweep",
                &OrphanSweepRequest {
                    mode: OrphanSweepMode::MoveToQuarantine,
                    confirmation_token: "abc".to_owned(),
                    max_depth: None,
                    max_entries: None,
                },
            )
            .await,
            "sweep",
        );
        assert_eq!(
            r_sweep.status, 403,
            "{scope:?} POST orphans/sweep must be 403"
        );
    }

    for scope in [RbacScope::DesktopUi, RbacScope::Admin] {
        let ctl = client_for_scope(&h, scope);
        let status = must(ctl.get_lifecycle_status().await, "get status");
        assert_eq!(status.config.enabled, scope == RbacScope::Admin);

        let updated = must(
            ctl.set_lifecycle_config(&LifecycleConfig {
                enabled: true,
                min_free_bytes: Some(1_000),
                resume_free_bytes: Some(2_000),
                unregistered_tag: Some("unreg".to_owned()),
                unregistered_grace_secs: 60,
            })
            .await,
            "put lifecycle",
        );
        assert!(updated.config.enabled);

        let scan = must(
            ctl.scan_orphans(&OrphanScanRequest::default()).await,
            "scan",
        );
        assert!(scan.entries.is_empty());

        let sweep = must(
            ctl.sweep_orphans(&OrphanSweepRequest {
                mode: OrphanSweepMode::MoveToQuarantine,
                confirmation_token: scan.confirmation_token,
                max_depth: None,
                max_entries: None,
            })
            .await,
            "sweep empty",
        );
        assert_eq!(sweep.swept_count, 0);
    }

    h.server.shutdown().await;
    h.session.shutdown().await;
}

#[tokio::test]
async fn confined_orphan_scan_and_sweep_exclude_owned_refuse_escapes_and_enforce_tokens() {
    let mut tmp = TempDirGuard::new("orphans");
    let ipc_dir = tmp.path.join("ipc");
    let save_root = tmp.path.join("downloads");
    let staging_dir = tmp.path.join("staging");
    let outside_dir = tmp.path.join("outside");
    must(std::fs::create_dir_all(&ipc_dir), "mkdir ipc");
    must(std::fs::create_dir_all(&save_root), "mkdir save");
    must(std::fs::create_dir_all(&staging_dir), "mkdir staging");
    must(std::fs::create_dir_all(&outside_dir), "mkdir outside");

    let h = start_test_server(&ipc_dir, vec![save_root.clone(), staging_dir.clone()]).await;
    let admin = client_for_scope(&h, RbacScope::Admin);

    // Configure staging_dir on automation so orphan scan covers both save_root and staging_dir.
    let net_resp = must(
        admin
            .request_json(
                "PUT",
                "/api/v1/admin/network",
                &AdminNetworkUpdateRequest {
                    staging_dir: Some(staging_dir.to_string_lossy().into_owned()),
                    ..AdminNetworkUpdateRequest::default()
                },
            )
            .await,
        "set staging dir",
    );
    assert_eq!(net_resp.status, 200);

    let t_bytes = build_single_file_torrent(
        &tmp.path,
        "ActiveRelease.bin",
        "ActiveRelease.bin",
        &vec![0x11_u8; 32_768],
    );
    let add = must(
        admin
            .add_torrent(&AddTorrentRequest {
                id: None,
                magnet: None,
                torrent_base64: Some(STANDARD.encode(&t_bytes)),
                save_path: save_root.to_string_lossy().into_owned(),
                sequential: None,
                paused: Some(true),
                pause_on_metadata: None,
                initial_peers: Vec::new(),
            })
            .await,
        "add active torrent",
    );

    let active_file = save_root.join("ActiveRelease.bin");
    let parts_file = save_root.join(format!(".bt_{:016x}.parts", add.id));
    let orphan_a = save_root.join("orphan_a.tmp");
    let orphan_b = save_root.join("sub").join("orphan_b.bin");
    let orphan_stage = staging_dir.join("stale_stage.tmp");
    let outside_secret = outside_dir.join("secret_outside.txt");
    let escape_link = save_root.join("escape_dir");

    must(std::fs::create_dir_all(save_root.join("sub")), "mkdir sub");
    must(std::fs::write(&active_file, b"owned-data"), "write active");
    must(std::fs::write(&parts_file, b"parts-data"), "write parts");
    must(std::fs::write(&orphan_a, b"12345"), "write orphan a");
    must(std::fs::write(&orphan_b, b"678901"), "write orphan b");
    must(std::fs::write(&orphan_stage, b"abcd"), "write orphan stage");
    must(
        std::fs::write(&outside_secret, b"do-not-touch"),
        "write outside",
    );
    create_dir_link(&escape_link, &outside_dir);
    tmp.links.push(escape_link.clone());

    let scan = must(
        admin.scan_orphans(&OrphanScanRequest::default()).await,
        "orphan scan",
    );
    assert!(!scan.confirmation_token.is_empty());
    assert!(scan.skipped_symlinks >= 1);
    assert!(!scan.refused_symlinks.is_empty());
    assert_eq!(scan.entries.len(), 3);
    assert_eq!(scan.total_bytes, 15);
    assert!(scan.entries.iter().any(|e| e.rel_path == "orphan_a.tmp"));
    assert!(
        scan.entries
            .iter()
            .any(|e| e.rel_path == "sub/orphan_b.bin")
    );
    assert!(scan.entries.iter().any(|e| e.rel_path == "stale_stage.tmp"));
    assert!(
        !scan
            .entries
            .iter()
            .any(|e| e.path.contains("ActiveRelease.bin"))
    );
    assert!(!scan.entries.iter().any(|e| e.path.contains(".parts")));
    assert!(
        !scan
            .entries
            .iter()
            .any(|e| e.path.contains("secret_outside.txt"))
    );

    // Missing or empty confirmation token must return 400 and touch nothing.
    for body in [
        b"{}".as_slice(),
        br#"{"mode":"move_to_quarantine","confirmation_token":"   "}"#.as_slice(),
    ] {
        let resp = must(
            admin
                .raw_request(
                    "POST",
                    "/api/v1/automation/orphans/sweep",
                    &[("Content-Type", "application/json")],
                    Some(body),
                )
                .await,
            "missing token sweep",
        );
        assert_eq!(resp.status, 400);
        assert!(orphan_a.exists() && orphan_b.exists() && orphan_stage.exists());
    }

    // Mismatched confirmation token must return 409 Conflict and touch nothing.
    let bad_tok_resp = must(
        admin
            .request_json(
                "POST",
                "/api/v1/automation/orphans/sweep",
                &OrphanSweepRequest {
                    mode: OrphanSweepMode::Delete,
                    confirmation_token: "0000deadbeef".to_owned(),
                    max_depth: None,
                    max_entries: None,
                },
            )
            .await,
        "mismatch sweep",
    );
    assert_eq!(bad_tok_resp.status, 409);
    assert!(orphan_a.exists() && orphan_b.exists() && orphan_stage.exists());

    // Stale token after disk state changes must be rejected with 409 Conflict.
    let extra_orphan = save_root.join("late_arrival.bin");
    must(std::fs::write(&extra_orphan, b"xy"), "write late orphan");
    let stale_resp = must(
        admin
            .request_json(
                "POST",
                "/api/v1/automation/orphans/sweep",
                &OrphanSweepRequest {
                    mode: OrphanSweepMode::MoveToQuarantine,
                    confirmation_token: scan.confirmation_token.clone(),
                    max_depth: None,
                    max_entries: None,
                },
            )
            .await,
        "stale token sweep",
    );
    assert_eq!(stale_resp.status, 409);
    assert!(orphan_a.exists() && extra_orphan.exists());

    // Plant symlink/junction at `.diskrete-quarantine` and verify 400 SymlinkEscape before moving anything.
    let fresh_scan = must(
        admin.scan_orphans(&OrphanScanRequest::default()).await,
        "fresh scan",
    );
    assert_eq!(fresh_scan.entries.len(), 4);
    let q_link = save_root.join(DEFAULT_QUARANTINE_DIR_NAME);
    create_dir_link(&q_link, &outside_dir);
    tmp.links.push(q_link.clone());
    let q_escape_resp = must(
        admin
            .request_json(
                "POST",
                "/api/v1/automation/orphans/sweep",
                &OrphanSweepRequest {
                    mode: OrphanSweepMode::MoveToQuarantine,
                    confirmation_token: fresh_scan.confirmation_token.clone(),
                    max_depth: None,
                    max_entries: None,
                },
            )
            .await,
        "quarantine symlink escape",
    );
    assert_eq!(q_escape_resp.status, 400);
    #[cfg(windows)]
    let _ = std::fs::remove_dir(&q_link);
    #[cfg(not(windows))]
    let _ = std::fs::remove_file(&q_link);
    tmp.links.pop();

    // Default mode (omitted `mode` in JSON) must default to `move_to_quarantine`.
    let q_raw_resp = must(
        admin
            .raw_request(
                "POST",
                "/api/v1/automation/orphans/sweep",
                &[("Content-Type", "application/json")],
                Some(
                    format!(
                        r#"{{"confirmation_token":"{}"}}"#,
                        fresh_scan.confirmation_token
                    )
                    .as_bytes(),
                ),
            )
            .await,
        "default quarantine sweep",
    );
    assert_eq!(q_raw_resp.status, 200);
    let q_report: bt_api::OrphanSweepReport = must(q_raw_resp.json(), "decode sweep report");
    assert_eq!(q_report.mode, OrphanSweepMode::MoveToQuarantine);
    assert_eq!(q_report.swept_count, 4);
    assert_eq!(q_report.reclaimed_bytes, 17);
    assert!(q_report.failed.is_empty());
    assert!(
        q_report
            .quarantined_paths
            .iter()
            .all(|p| Path::new(p).exists())
    );
    assert!(
        !orphan_a.exists()
            && !orphan_b.exists()
            && !orphan_stage.exists()
            && !extra_orphan.exists()
    );
    assert!(active_file.exists() && parts_file.exists() && outside_secret.exists());

    let after_q = must(
        admin.scan_orphans(&OrphanScanRequest::default()).await,
        "post-quarantine scan",
    );
    assert!(after_q.entries.is_empty());

    // Verify `delete` mode removes orphan cleanly without touching active files.
    let del_target = save_root.join("delete_me.bin");
    must(std::fs::write(&del_target, b"bye"), "write delete target");
    let del_scan = must(
        admin.scan_orphans(&OrphanScanRequest::default()).await,
        "delete scan",
    );
    assert_eq!(del_scan.entries.len(), 1);
    let del_report = must(
        admin
            .sweep_orphans(&OrphanSweepRequest {
                mode: OrphanSweepMode::Delete,
                confirmation_token: del_scan.confirmation_token,
                max_depth: None,
                max_entries: None,
            })
            .await,
        "delete sweep",
    );
    assert_eq!(del_report.mode, OrphanSweepMode::Delete);
    assert_eq!(del_report.swept_count, 1);
    assert_eq!(del_report.reclaimed_bytes, 3);
    assert!(!del_target.exists());
    assert!(active_file.exists() && parts_file.exists() && outside_secret.exists());

    h.server.shutdown().await;
    h.session.shutdown().await;

    // Empty approved_save_roots -> 400 NoApprovedRoots.
    let ipc_empty = tmp.path.join("ipc-empty");
    must(std::fs::create_dir_all(&ipc_empty), "mkdir ipc-empty");
    let h_empty = start_test_server(&ipc_empty, Vec::new()).await;
    let empty_admin = client_for_scope(&h_empty, RbacScope::Admin);
    let no_roots_resp = must(
        empty_admin
            .request_json(
                "POST",
                "/api/v1/automation/orphans/scan",
                &OrphanScanRequest::default(),
            )
            .await,
        "no roots scan",
    );
    assert_eq!(no_roots_resp.status, 400);
    h_empty.server.shutdown().await;
    h_empty.session.shutdown().await;

    // Symlink/junction approved root -> 400 SymlinkEscape.
    let ipc_link = tmp.path.join("ipc-link");
    must(std::fs::create_dir_all(&ipc_link), "mkdir ipc-link");
    let link_root = tmp.path.join("root-link");
    create_dir_link(&link_root, &outside_dir);
    tmp.links.push(link_root.clone());
    let h_link = start_test_server(&ipc_link, vec![link_root]).await;
    let link_admin = client_for_scope(&h_link, RbacScope::Admin);
    let link_resp = must(
        link_admin
            .request_json(
                "POST",
                "/api/v1/automation/orphans/scan",
                &OrphanScanRequest::default(),
            )
            .await,
        "symlink root scan",
    );
    assert_eq!(link_resp.status, 400);
    h_link.server.shutdown().await;
    h_link.session.shutdown().await;
}

#[tokio::test]
async fn lifecycle_config_validation_persistence_and_low_space_hysteresis_roundtrip() {
    let tmp = TempDirGuard::new("hysteresis");
    let ipc_dir = tmp.path.join("ipc");
    let save_root = tmp.path.join("downloads");
    must(std::fs::create_dir_all(&ipc_dir), "mkdir ipc");
    must(std::fs::create_dir_all(&save_root), "mkdir save");

    let h = start_test_server(&ipc_dir, vec![save_root.clone()]).await;
    let admin = client_for_scope(&h, RbacScope::Admin);

    // Invalid hysteresis and invalid tag must return 400.
    for bad_cfg in [
        LifecycleConfig {
            enabled: true,
            min_free_bytes: Some(2_000),
            resume_free_bytes: Some(1_000),
            unregistered_tag: None,
            unregistered_grace_secs: 300,
        },
        LifecycleConfig {
            enabled: true,
            min_free_bytes: None,
            resume_free_bytes: Some(1_000),
            unregistered_tag: None,
            unregistered_grace_secs: 300,
        },
        LifecycleConfig {
            enabled: true,
            min_free_bytes: Some(1_000),
            resume_free_bytes: Some(2_000),
            unregistered_tag: Some("bad,tag".to_owned()),
            unregistered_grace_secs: 300,
        },
    ] {
        let resp = must(
            admin
                .request_json("PUT", "/api/v1/automation/lifecycle", &bad_cfg)
                .await,
            "invalid put",
        );
        assert_eq!(resp.status, 400, "expected 400 for {bad_cfg:?}");
    }

    // Valid PUT normalizes tag, persists under "automation_lifecycle", and round-trips via GET.
    let valid_cfg = LifecycleConfig {
        enabled: true,
        min_free_bytes: Some(1_000),
        resume_free_bytes: Some(2_000),
        unregistered_tag: Some("  unreg-quarantine  ".to_owned()),
        unregistered_grace_secs: 120,
    };
    let saved = must(admin.set_lifecycle_config(&valid_cfg).await, "valid put");
    assert!(saved.config.enabled);
    assert_eq!(saved.config.min_free_bytes, Some(1_000));
    assert_eq!(saved.config.resume_free_bytes, Some(2_000));
    assert_eq!(
        saved.config.unregistered_tag.as_deref(),
        Some("unreg-quarantine")
    );
    assert_eq!(saved.config.unregistered_grace_secs, 120);

    let meta_bytes = must(h.state.load_meta("automation_lifecycle").await, "load meta");
    let persisted: LifecycleConfig = must(
        serde_json::from_slice(&meta_bytes.unwrap_or_default()),
        "decode persisted lifecycle",
    );
    assert_eq!(persisted, saved.config);

    let fetched = must(admin.get_lifecycle_status().await, "get lifecycle");
    assert_eq!(fetched.config, saved.config);

    // Add an active downloading torrent and verify watermark hysteresis end-to-end.
    let t_bytes =
        build_single_file_torrent(&tmp.path, "Movie.mkv", "Movie.mkv", &vec![0x33_u8; 32_768]);
    let add = must(
        admin
            .add_torrent(&AddTorrentRequest {
                id: None,
                magnet: None,
                torrent_base64: Some(STANDARD.encode(&t_bytes)),
                save_path: save_root.to_string_lossy().into_owned(),
                sequential: None,
                paused: Some(false),
                pause_on_metadata: None,
                initial_peers: Vec::new(),
            })
            .await,
        "add torrent",
    );

    let probe = SimDiskSpaceProbe::new(Some(500));
    let r_pause = h.server.runtime().evaluate_lifecycle_once(&probe).await;
    assert_eq!(r_pause.paused_for_low_space.len(), 1);
    let st_paused = must(admin.get_lifecycle_status().await, "status after pause");
    assert_eq!(st_paused.paused_for_low_space.len(), 1);
    assert_eq!(
        st_paused.paused_for_low_space.first().map(|r| r.torrent_id),
        Some(add.id)
    );

    // Inside hysteresis band (min <= avail < resume): must remain paused.
    probe.set_available_bytes(&save_root, 1_500);
    let r_mid = h.server.runtime().evaluate_lifecycle_once(&probe).await;
    assert!(r_mid.resumed_from_low_space.is_empty());
    let st_mid = must(admin.get_lifecycle_status().await, "status mid band");
    assert_eq!(st_mid.paused_for_low_space.len(), 1);

    // Above resume threshold: must resume and clear pause record.
    probe.set_available_bytes(&save_root, 2_500);
    let r_res = h.server.runtime().evaluate_lifecycle_once(&probe).await;
    assert_eq!(r_res.resumed_from_low_space, vec![add.id]);
    let st_res = must(admin.get_lifecycle_status().await, "status after resume");
    assert!(st_res.paused_for_low_space.is_empty());

    h.server.shutdown().await;
    h.session.shutdown().await;
}
