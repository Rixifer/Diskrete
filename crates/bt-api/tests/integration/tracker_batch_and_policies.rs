//! End-to-end integration tests for masked tracker reads, RBAC gating, dry-run & live batch
//! domain/passkey edits, unregistered classification/filtering, and per-tracker-domain policy
//! share/bandwidth caps (`bt-api`).

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_api::{
    AddTorrentRequest, AuthStore, ControlClient, ControlError, ControlPlaneServer,
    ControlServerConfig, RateLimitConfig, RbacScope, SecurityConfig, TrackerPoliciesPutRequest,
};
use bt_core::{
    SessionConfig, SessionOptions, SessionSupervisor, ShareLimitAction, ShareLimitMode,
    ShareLimitPolicy, SwarmDisk, TrackerBatchEditRequest, TrackerBatchOperation,
    TrackerDomainPolicy,
};
use bt_disk::{BtDiskEngine, DiskConfig, OsCacheMode, OsStorageBackend};
use bt_metainfo::{CreateTorrentOptions, TorrentVersion, create_torrent_from_path};
use bt_net::{CompartmentPolicy, DnsPolicy, NetTransport, SimNetHarness, StrictTlsConfig};
use bt_sim::{Clock, SimClock};
use bt_state::EphemeralStateStore;
use bt_sys::ipc::LocalIpcEndpoint;

fn must<T, E: std::fmt::Display>(res: Result<T, E>, msg: &str) -> T {
    match res {
        Ok(v) => v,
        Err(err) => panic!("{msg}: {err}"),
    }
}

fn must_err<T, E>(res: Result<T, E>, msg: &str) -> E {
    match res {
        Ok(_) => panic!("expected error: {msg}"),
        Err(err) => err,
    }
}

fn empty_tls() -> StrictTlsConfig {
    must(StrictTlsConfig::with_custom_roots(Vec::new()), "empty tls")
}

fn make_temp_dir(tag: &str) -> PathBuf {
    let mut raw = [0_u8; 4];
    must(getrandom::fill(&mut raw), "temp dir nonce");
    let id = u32::from_le_bytes(raw);
    let dir = std::env::temp_dir().join(format!("bt-trk-api-{tag}-{id:08x}"));
    must(std::fs::create_dir_all(&dir), "mkdir tmp");
    dir
}

fn build_test_torrent(
    root: &std::path::Path,
    name: &str,
    trackers: Vec<Vec<String>>,
    is_private: bool,
) -> Vec<u8> {
    let src_dir = root.join(format!("src-{name}"));
    must(std::fs::create_dir_all(&src_dir), "mkdir src");
    let file_path = src_dir.join("payload.bin");
    must(
        std::fs::write(&file_path, vec![0x42_u8; 32_768]),
        "write bin",
    );

    let opts = CreateTorrentOptions {
        version: TorrentVersion::V1,
        piece_length: Some(16_384),
        is_private,
        source: is_private.then(|| "PRIV".to_owned()),
        name_override: Some(name.to_owned()),
        tracker_tiers: trackers,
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

#[tokio::test]
async fn tracker_masked_reads_dry_run_batch_edit_rbac_and_domain_policies() {
    let root = make_temp_dir("batch");
    let ipc_dir = root.join("ipc");
    let save_root = root.join("downloads");
    must(std::fs::create_dir_all(&ipc_dir), "mkdir ipc");
    must(std::fs::create_dir_all(&save_root), "mkdir save");

    let old_secret = "SECRET_PASSKEY_OLD_1234567890abcd";
    let new_secret = "SECRET_PASSKEY_NEW_fedcba9876543210";
    let t1_bytes = build_test_torrent(
        &root,
        "PrivateRelease1",
        vec![vec![format!(
            "https://old.priv.example/announce?passkey={old_secret}"
        )]],
        true,
    );
    let t2_bytes = build_test_torrent(
        &root,
        "PublicBackupRelease",
        vec![vec!["udp://public.example:6969/announce".to_owned()]],
        false,
    );

    let ipc = LocalIpcEndpoint::from_data_dir(&ipc_dir);
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x4D01_0001);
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

    let debug_logs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let logs_ref = Arc::clone(&debug_logs);
    let mut opts = SessionOptions::new(
        SessionConfig {
            swarm_shards: 2,
            ..SessionConfig::default()
        },
        empty_tls(),
    );
    opts.listen_port = 0;
    opts.enable_dht = false;
    opts.rng_seed = Some(0x4D01_0002);
    opts.debug_log = Some(Arc::new(move |msg: &str| {
        if let Ok(mut guard) = logs_ref.lock() {
            guard.push(msg.to_owned());
        }
    }));

    let session = must(
        SessionSupervisor::start(
            opts,
            clock_dyn,
            transport,
            disk,
            Arc::clone(&state) as Arc<dyn bt_core::StateStore>,
        )
        .await,
        "start session",
    );

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let mut security = SecurityConfig {
        approved_save_roots: vec![save_root.clone()],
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

    let admin_cred = must(auth.mint_credential(RbacScope::Admin, false, None), "admin");
    let desktop_cred = must(
        auth.mint_credential(RbacScope::DesktopUi, false, None),
        "desktop",
    );
    let remote_cred = must(
        auth.mint_credential(RbacScope::StandardRemote, false, None),
        "remote",
    );
    let ro_cred = must(auth.mint_credential(RbacScope::ReadOnly, false, None), "ro");

    let admin_ctl =
        ControlClient::for_local_ipc(ipc.clone()).with_bearer_token(&admin_cred.raw_token);
    let desktop_ctl =
        ControlClient::for_local_ipc(ipc.clone()).with_bearer_token(&desktop_cred.raw_token);
    let remote_ctl =
        ControlClient::for_local_ipc(ipc.clone()).with_bearer_token(&remote_cred.raw_token);
    let ro_ctl = ControlClient::for_local_ipc(ipc).with_bearer_token(&ro_cred.raw_token);

    let add1 = must(
        admin_ctl
            .add_torrent(&AddTorrentRequest {
                id: None,
                magnet: None,
                torrent_base64: Some(STANDARD.encode(&t1_bytes)),
                save_path: save_root.to_string_lossy().into_owned(),
                initial_peers: Vec::new(),
                sequential: None,
                paused: Some(true),
                pause_on_metadata: None,
            })
            .await,
        "add t1",
    );
    let _add2 = must(
        admin_ctl
            .add_torrent(&AddTorrentRequest {
                id: None,
                magnet: None,
                torrent_base64: Some(STANDARD.encode(&t2_bytes)),
                save_path: save_root.to_string_lossy().into_owned(),
                initial_peers: Vec::new(),
                sequential: None,
                paused: Some(true),
                pause_on_metadata: None,
            })
            .await,
        "add t2",
    );

    // 1. Read response always masks passkey.
    let trk_view = must(admin_ctl.torrent_trackers(add1.id).await, "get trackers");
    assert_eq!(trk_view.primary_domain.as_deref(), Some("old.priv.example"));
    assert_eq!(trk_view.trackers.len(), 1);
    let masked_json = must(serde_json::to_string(&trk_view), "json");
    assert!(!masked_json.contains(old_secret));
    assert!(masked_json.contains("<redacted>"));

    // 2. RBAC: ReadOnly and StandardRemote are forbidden from batch-edit & PUT policies.
    let swap_dry_req = TrackerBatchEditRequest {
        torrent_ids: Vec::new(),
        domain_filter: Some("old.priv.example".to_owned()),
        unregistered_only: false,
        dry_run: true,
        operation: TrackerBatchOperation::SwapDomain {
            from_domain: "old.priv.example".to_owned(),
            to_domain: "new.priv.example".to_owned(),
        },
    };
    let ro_err = must_err(
        ro_ctl.batch_edit_trackers(&swap_dry_req).await,
        "ReadOnly must fail",
    );
    assert!(matches!(ro_err, ControlError::BadRequest(ref s) if s.contains("HTTP 403")));
    let rem_err = must_err(
        remote_ctl.batch_edit_trackers(&swap_dry_req).await,
        "StandardRemote must fail",
    );
    assert!(matches!(rem_err, ControlError::BadRequest(ref s) if s.contains("HTTP 403")));
    let ro_pol_err = must_err(
        ro_ctl
            .set_tracker_policies(&TrackerPoliciesPutRequest::default())
            .await,
        "ReadOnly policy write must fail",
    );
    assert!(matches!(ro_pol_err, ControlError::BadRequest(ref s) if s.contains("HTTP 403")));

    // Unscoped empty batch target is rejected with 400.
    let unscoped_err = must_err(
        desktop_ctl
            .batch_edit_trackers(&TrackerBatchEditRequest {
                torrent_ids: Vec::new(),
                domain_filter: None,
                unregistered_only: false,
                dry_run: true,
                operation: TrackerBatchOperation::SwapDomain {
                    from_domain: "old.priv.example".to_owned(),
                    to_domain: "new.priv.example".to_owned(),
                },
            })
            .await,
        "empty scope must fail",
    );
    assert!(matches!(unscoped_err, ControlError::BadRequest(ref s) if s.contains("HTTP 400")));

    // 3. Dry-run preview returns masked diffs and does NOT mutate stored URLs.
    let dry_rep = must(
        desktop_ctl.batch_edit_trackers(&swap_dry_req).await,
        "desktop dry run",
    );
    assert!(dry_rep.dry_run);
    assert_eq!(dry_rep.matched_torrents, 1);
    assert_eq!(dry_rep.updated_torrents, 1);
    let dry_json = must(serde_json::to_string(&dry_rep), "dry json");
    assert!(!dry_json.contains(old_secret));
    assert_eq!(
        must(admin_ctl.torrent_trackers(add1.id).await, "still old")
            .primary_domain
            .as_deref(),
        Some("old.priv.example")
    );

    // 4. Apply domain swap live, then rotate passkey; neither raw passkey appears in responses/logs.
    let mut swap_live_req = swap_dry_req.clone();
    swap_live_req.dry_run = false;
    let live_rep = must(
        admin_ctl.batch_edit_trackers(&swap_live_req).await,
        "swap live",
    );
    assert!(!live_rep.dry_run);
    assert_eq!(live_rep.updated_torrents, 1);

    let after_swap = must(admin_ctl.torrent_trackers(add1.id).await, "after swap");
    assert_eq!(
        after_swap.primary_domain.as_deref(),
        Some("new.priv.example")
    );

    let rotate_rep = must(
        admin_ctl
            .batch_edit_trackers(&TrackerBatchEditRequest {
                torrent_ids: Vec::new(),
                domain_filter: Some("new.priv.example".to_owned()),
                unregistered_only: false,
                dry_run: false,
                operation: TrackerBatchOperation::RotatePasskey {
                    domain: Some("new.priv.example".to_owned()),
                    new_passkey: new_secret.to_owned(),
                },
            })
            .await,
        "rotate passkey",
    );
    assert_eq!(rotate_rep.updated_torrents, 1);
    let rot_json = must(serde_json::to_string(&rotate_rep), "rot json");
    assert!(!rot_json.contains(old_secret));
    assert!(!rot_json.contains(new_secret));
    assert!(rot_json.contains("https://new.priv.example/announce?passkey=<redacted>"));

    // Domain summary & tracker_domain pagination query.
    let summary = must(admin_ctl.tracker_summary().await, "summary");
    assert!(
        summary
            .domains
            .iter()
            .any(|d| d.domain == "new.priv.example" && d.torrent_count == 1)
    );
    assert!(
        summary
            .domains
            .iter()
            .any(|d| d.domain == "public.example" && d.torrent_count == 1)
    );
    let page = must(
        admin_ctl
            .list_torrents("tracker_domain=new.priv.example")
            .await,
        "filter by tracker_domain",
    );
    assert_eq!(page.total_matching, 1);
    assert_eq!(page.items.first().map(|t| t.id), Some(add1.id));

    // 5. Per-domain policies apply to existing torrents when requested and auto-apply on add.
    let pol_resp = must(
        desktop_ctl
            .set_tracker_policies(&TrackerPoliciesPutRequest {
                policies: vec![TrackerDomainPolicy {
                    domain: "*.priv.example".to_owned(),
                    share_limit: Some(ShareLimitPolicy {
                        max_ratio: Some(2.5),
                        max_seeding_time_ms: None,
                        max_inactive_seeding_time_ms: None,
                        mode: ShareLimitMode::MatchAny,
                        action: ShareLimitAction::Pause,
                    }),
                    download_limit_bps: Some(524_288),
                    upload_limit_bps: Some(262_144),
                }],
                apply_existing: true,
            })
            .await,
        "set domain policy",
    );
    assert_eq!(pol_resp.policies.len(), 1);
    assert_eq!(pol_resp.applied_torrents, 1);
    let limits_1 = session
        .rate_limiter()
        .torrent_limits(bt_metainfo::TorrentId(add1.id));
    assert_eq!(limits_1.dl.rate_bps(), 524_288);
    assert_eq!(limits_1.ul.rate_bps(), 262_144);

    let t3_bytes = build_test_torrent(
        &root,
        "PrivateSubAuto",
        vec![vec![format!(
            "https://sub.priv.example/announce?passkey={new_secret}"
        )]],
        true,
    );
    let add3 = must(
        admin_ctl
            .add_torrent(&AddTorrentRequest {
                id: None,
                magnet: None,
                torrent_base64: Some(STANDARD.encode(&t3_bytes)),
                save_path: save_root.to_string_lossy().into_owned(),
                initial_peers: Vec::new(),
                sequential: None,
                paused: Some(true),
                pause_on_metadata: None,
            })
            .await,
        "add t3",
    );
    let limits_3 = session
        .rate_limiter()
        .torrent_limits(bt_metainfo::TorrentId(add3.id));
    assert_eq!(limits_3.dl.rate_bps(), 524_288);
    assert_eq!(limits_3.ul.rate_bps(), 262_144);

    // Zero raw passkey leaked to debug logs.
    if let Ok(logs) = debug_logs.lock() {
        for line in logs.iter() {
            assert!(
                !line.contains(old_secret),
                "old secret leaked in debug log: {line}"
            );
            assert!(
                !line.contains(new_secret),
                "new secret leaked in debug log: {line}"
            );
        }
    }

    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn live_mock_tracker_unregistered_flags_torrent_and_clears_on_domain_swap() {
    let root = make_temp_dir("unreg");
    let ipc_dir = root.join("ipc");
    let save_root = root.join("downloads");
    must(std::fs::create_dir_all(&ipc_dir), "mkdir ipc");
    must(std::fs::create_dir_all(&save_root), "mkdir save");

    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::with_clock(clock.as_ref().clone(), 0x4D02_0001);
    let cli_ip = IpAddr::V4(Ipv4Addr::new(10, 68, 0, 2));
    let dead_trk_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 40));
    let good_trk_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 41));
    harness.add_interface("wg0", vec![cli_ip]);
    harness.add_interface("trk_dead", vec![dead_trk_ip]);
    harness.add_interface("trk_good", vec![good_trk_ip]);
    harness.add_dns_record("dead.trk.example", vec![dead_trk_ip]);
    harness.add_dns_record("good.trk.example", vec![good_trk_ip]);

    let transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "wg0",
        empty_tls(),
    ));
    let dead_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "trk_dead",
        empty_tls(),
    );
    let good_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "trk_good",
        empty_tls(),
    );

    let mut dead_listener = must(dead_tr.listen_tcp(80).await, "dead tracker listen");
    let mut good_listener = must(good_tr.listen_tcp(80).await, "good tracker listen");

    let dead_task = tokio::spawn(async move {
        let bencode = b"d14:failure reason20:Unregistered torrente";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            bencode.len()
        );
        loop {
            let Ok((mut s, _)) = dead_listener.accept().await else {
                break;
            };
            let mut buf = [0_u8; 1024];
            let _ = s.read(&mut buf).await;
            let _ = s.write(resp.as_bytes()).await;
            let _ = s.write(bencode).await;
            let _ = s.flush().await;
            let _ = s.shutdown().await;
        }
    });

    let good_task = tokio::spawn(async move {
        let bencode = b"d8:intervali1800e5:peers0:e";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            bencode.len()
        );
        loop {
            let Ok((mut s, _)) = good_listener.accept().await else {
                break;
            };
            let mut buf = [0_u8; 1024];
            let _ = s.read(&mut buf).await;
            let _ = s.write(resp.as_bytes()).await;
            let _ = s.write(bencode).await;
            let _ = s.flush().await;
            let _ = s.shutdown().await;
        }
    });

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
            swarm_shards: 1,
            ..SessionConfig::default()
        },
        empty_tls(),
    );
    opts.listen_port = 51413;
    opts.enable_dht = false;
    opts.rng_seed = Some(0x4D02_0002);

    let session = must(
        SessionSupervisor::start(
            opts,
            clock_dyn,
            transport,
            disk,
            Arc::clone(&state) as Arc<dyn bt_core::StateStore>,
        )
        .await,
        "start session",
    );

    let ipc = LocalIpcEndpoint::from_data_dir(&ipc_dir);
    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let mut security = SecurityConfig {
        approved_save_roots: vec![save_root.clone()],
        require_local_ipc_auth: true,
        ..SecurityConfig::default()
    };
    security.allowed_hosts.push("localhost".to_owned());

    let server = must(
        ControlPlaneServer::start(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            Arc::clone(&auth),
            ControlServerConfig {
                local_ipc: ipc.clone(),
                security,
                lan_https: None,
                lan_listener_override: None,
                snapshot_tick_ms: 25,
            },
        )
        .await,
        "start server",
    );

    let admin_cred = must(auth.mint_credential(RbacScope::Admin, false, None), "admin");
    let ctl = ControlClient::for_local_ipc(ipc).with_bearer_token(&admin_cred.raw_token);

    let t_bytes = build_test_torrent(
        &root,
        "DeadTrackerTorrent",
        vec![vec!["http://dead.trk.example/announce".to_owned()]],
        true,
    );
    let added = must(
        ctl.add_torrent(&AddTorrentRequest {
            id: None,
            magnet: None,
            torrent_base64: Some(STANDARD.encode(&t_bytes)),
            save_path: save_root.to_string_lossy().into_owned(),
            initial_peers: Vec::new(),
            sequential: None,
            paused: Some(false),
            pause_on_metadata: None,
        })
        .await,
        "add torrent",
    );

    // Wait for initial announce failure to register as `unregistered`.
    let mut flagged = false;
    for _ in 0..80 {
        clock.advance_ms(250);
        tokio::time::sleep(Duration::from_millis(25)).await;
        if let Ok(page) = ctl.list_torrents("filter=unregistered").await
            && page.items.iter().any(|v| v.id == added.id)
        {
            flagged = true;
            break;
        }
    }
    assert!(flagged, "torrent was never flagged unregistered");

    let trk = must(ctl.torrent_trackers(added.id).await, "get trackers");
    assert!(trk.has_unregistered_tracker);
    assert_eq!(
        trk.trackers.first().map(|t| t.error_class.as_str()),
        Some("unregistered")
    );

    // Batch-swap unregistered torrent to healthy tracker -> unregistered badge clears.
    let rep = must(
        ctl.batch_edit_trackers(&TrackerBatchEditRequest {
            torrent_ids: Vec::new(),
            domain_filter: None,
            unregistered_only: true,
            dry_run: false,
            operation: TrackerBatchOperation::SwapDomain {
                from_domain: "dead.trk.example".to_owned(),
                to_domain: "good.trk.example".to_owned(),
            },
        })
        .await,
        "swap unregistered",
    );
    assert_eq!(rep.updated_torrents, 1);

    let mut cleared = false;
    for _ in 0..80 {
        clock.advance_ms(250);
        tokio::time::sleep(Duration::from_millis(25)).await;
        if let Ok(page) = ctl.list_torrents("filter=unregistered").await
            && !page.items.iter().any(|v| v.id == added.id)
        {
            cleared = true;
            break;
        }
    }
    assert!(
        cleared,
        "unregistered flag did not clear after healthy announce"
    );

    dead_task.abort();
    good_task.abort();
    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn m6_tracker_policies_save_meta_failure_rolls_back_in_memory_state() {
    struct FailPoliciesMetaStore(EphemeralStateStore);

    impl bt_state::StateStore for FailPoliciesMetaStore {
        fn is_ephemeral(&self) -> bool {
            self.0.is_ephemeral()
        }
        fn save_torrent(
            &self,
            record: &bt_state::TorrentResumeRecord,
        ) -> bt_sim::BoxFuture<'_, Result<(), bt_state::StateError>> {
            self.0.save_torrent(record)
        }
        fn load_all_torrents(
            &self,
        ) -> bt_sim::BoxFuture<'_, Result<Vec<bt_state::TorrentResumeRecord>, bt_state::StateError>>
        {
            self.0.load_all_torrents()
        }
        fn remove_torrent(
            &self,
            id: bt_metainfo::TorrentId,
        ) -> bt_sim::BoxFuture<'_, Result<(), bt_state::StateError>> {
            self.0.remove_torrent(id)
        }
        fn checkpoint_flush(&self) -> bt_sim::BoxFuture<'_, Result<(), bt_state::StateError>> {
            self.0.checkpoint_flush()
        }
        fn store_secret<'a>(
            &'a self,
            key: &'a str,
            secret: &'a [u8],
        ) -> bt_sim::BoxFuture<'a, Result<(), bt_state::StateError>> {
            self.0.store_secret(key, secret)
        }
        fn load_secret<'a>(
            &'a self,
            key: &'a str,
        ) -> bt_sim::BoxFuture<'a, Result<Option<Vec<u8>>, bt_state::StateError>> {
            self.0.load_secret(key)
        }
        fn save_meta<'a>(
            &'a self,
            _key: &'a str,
            _value: &'a [u8],
        ) -> bt_sim::BoxFuture<'a, Result<(), bt_state::StateError>> {
            Box::pin(async {
                Err(bt_state::StateError::DbError(
                    "injected tracker policy save_meta failure".to_owned(),
                ))
            })
        }
    }

    let root = make_temp_dir("m6pol");
    let ipc_dir = root.join("ipc");
    must(std::fs::create_dir_all(&ipc_dir), "mkdir ipc");
    let ipc = LocalIpcEndpoint::from_data_dir(&ipc_dir);
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x0606_0001);
    harness.add_interface("lan0", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 73))]);
    let transport = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    ));
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        Arc::new(OsStorageBackend::new(64, OsCacheMode::Auto, false)),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let state = Arc::new(FailPoliciesMetaStore(must(
        EphemeralStateStore::new(),
        "ephemeral state",
    )));
    let mut opts = SessionOptions::new(SessionConfig::default(), empty_tls());
    opts.enable_tcp_listener = false;
    opts.enable_utp = false;
    opts.enable_dht = false;
    let session = must(
        SessionSupervisor::start(
            opts,
            Arc::clone(&clock) as Arc<dyn Clock>,
            transport,
            Arc::clone(&disk) as Arc<dyn SwarmDisk>,
            state,
        )
        .await,
        "session start",
    );
    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let server = must(
        ControlPlaneServer::start(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            auth.clone(),
            ControlServerConfig {
                local_ipc: ipc.clone(),
                security: SecurityConfig::default(),
                lan_https: None,
                lan_listener_override: None,
                snapshot_tick_ms: 50,
            },
        )
        .await,
        "server start",
    );

    let admin_cred = must(auth.mint_credential(RbacScope::Admin, false, None), "admin");
    let ctl = ControlClient::for_local_ipc(ipc).with_bearer_token(&admin_cred.raw_token);
    let req = TrackerPoliciesPutRequest {
        policies: vec![TrackerDomainPolicy {
            domain: "tracker.example".to_owned(),
            share_limit: Some(ShareLimitPolicy {
                max_ratio: Some(2.0),
                max_seeding_time_ms: None,
                max_inactive_seeding_time_ms: None,
                mode: ShareLimitMode::MatchAny,
                action: ShareLimitAction::Pause,
            }),
            download_limit_bps: None,
            upload_limit_bps: None,
        }],
        apply_existing: false,
    };
    let put_resp = must(
        ctl.raw_request(
            "PUT",
            "/api/v1/trackers/policies",
            &[],
            Some(&must(serde_json::to_vec(&req), "json")),
        )
        .await,
        "put policies",
    );
    assert_eq!(put_resp.status, 500);
    assert!(
        server
            .runtime()
            .automation()
            .list_tracker_domain_policies()
            .is_empty(),
        "in-memory tracker policies must roll back when save_meta fails"
    );

    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn l8_tracker_policies_apply_existing_matches_secondary_non_public_domain() {
    let root = make_temp_dir("l8-multi-domain");
    let dl_root = root.join("downloads");
    let ipc_dir = root.join("ipc");
    must(std::fs::create_dir_all(&dl_root), "mkdir downloads");
    must(std::fs::create_dir_all(&ipc_dir), "mkdir ipc");
    let ipc = LocalIpcEndpoint::from_data_dir(&ipc_dir);

    let t_bytes = build_test_torrent(
        &root,
        "multi-trk.bin",
        vec![
            vec!["https://primary-a.example/announce".to_owned()],
            vec!["https://secondary-b.example/announce".to_owned()],
        ],
        false,
    );

    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x0008_1001);
    let ip = IpAddr::V4(Ipv4Addr::new(10, 44, 0, 88));
    harness.add_interface("wg0", vec![ip]);
    let transport = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "wg0",
        empty_tls(),
    ));
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        Arc::new(OsStorageBackend::new(64, OsCacheMode::Auto, false)),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let state = Arc::new(must(EphemeralStateStore::new(), "ephemeral state"));
    let mut opts = SessionOptions::new(SessionConfig::default(), empty_tls());
    opts.enable_tcp_listener = false;
    opts.enable_utp = false;
    opts.enable_dht = false;
    let session = must(
        SessionSupervisor::start(
            opts,
            Arc::clone(&clock) as Arc<dyn Clock>,
            transport,
            Arc::clone(&disk) as Arc<dyn SwarmDisk>,
            state,
        )
        .await,
        "session start",
    );

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let server = must(
        ControlPlaneServer::start(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            auth.clone(),
            ControlServerConfig {
                local_ipc: ipc.clone(),
                security: SecurityConfig {
                    approved_save_roots: vec![dl_root.clone()],
                    ..SecurityConfig::default()
                },
                lan_https: None,
                lan_listener_override: None,
                snapshot_tick_ms: 50,
            },
        )
        .await,
        "server start",
    );
    let admin_cred = must(auth.mint_credential(RbacScope::Admin, false, None), "admin");
    let ctl = ControlClient::for_local_ipc(ipc).with_bearer_token(&admin_cred.raw_token);

    let added = must(
        ctl.add_torrent(&AddTorrentRequest {
            id: Some(77),
            torrent_base64: Some(STANDARD.encode(&t_bytes)),
            save_path: dl_root.to_string_lossy().into_owned(),
            paused: Some(true),
            ..AddTorrentRequest::default()
        })
        .await,
        "add multi-tracker torrent",
    );

    let put_req = TrackerPoliciesPutRequest {
        policies: vec![TrackerDomainPolicy {
            domain: "secondary-b.example".to_owned(),
            share_limit: None,
            download_limit_bps: Some(123_456),
            upload_limit_bps: Some(65_432),
        }],
        apply_existing: true,
    };
    let put_resp = must(
        ctl.raw_request(
            "PUT",
            "/api/v1/trackers/policies",
            &[],
            Some(&must(serde_json::to_vec(&put_req), "json")),
        )
        .await,
        "put policies",
    );
    assert_eq!(put_resp.status, 200);
    let put_json: serde_json::Value = must(put_resp.json(), "parse put policies");
    assert_eq!(
        put_json
            .get("applied_torrents")
            .and_then(serde_json::Value::as_u64),
        Some(1),
        "apply_existing must match non-primary non-public tracker domains: {put_json}"
    );
    let lim = session
        .rate_limiter()
        .torrent_limits(bt_metainfo::TorrentId(added.id));
    assert_eq!(lim.dl.rate_bps(), 123_456);
    assert_eq!(lim.ul.rate_bps(), 65_432);

    // Summary & batch-edit domain_filter also operate via bulk list_all_torrent_trackers().
    let sum_resp = must(
        ctl.raw_request("GET", "/api/v1/trackers/summary", &[], None)
            .await,
        "get summary",
    );
    assert_eq!(sum_resp.status, 200);
    let sum_json: serde_json::Value = must(sum_resp.json(), "parse summary");
    let domains = sum_json
        .get("domains")
        .and_then(serde_json::Value::as_array)
        .unwrap_or_else(|| panic!("missing domains: {sum_json}"));
    assert!(domains.iter().any(
        |d| d.get("domain").and_then(serde_json::Value::as_str) == Some("secondary-b.example")
    ));

    let batch_req = TrackerBatchEditRequest {
        torrent_ids: Vec::new(),
        domain_filter: Some("secondary-b.example".to_owned()),
        unregistered_only: false,
        dry_run: true,
        operation: TrackerBatchOperation::SwapDomain {
            from_domain: "secondary-b.example".to_owned(),
            to_domain: "new-b.example".to_owned(),
        },
    };
    let batch_resp = must(
        ctl.raw_request(
            "POST",
            "/api/v1/trackers/batch-edit",
            &[],
            Some(&must(serde_json::to_vec(&batch_req), "batch json")),
        )
        .await,
        "batch edit",
    );
    assert_eq!(batch_resp.status, 200);
    let batch_json: serde_json::Value = must(batch_resp.json(), "parse batch");
    assert_eq!(
        batch_json
            .get("matched_torrents")
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );

    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}
