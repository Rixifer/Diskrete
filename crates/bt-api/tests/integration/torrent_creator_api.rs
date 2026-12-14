//! End-to-end integration tests for `POST /api/v1/torrents/create` covering V1/V2/Hybrid
//! creation, `private=1` + `source`, exclusion globs, symlink refusal, `start_seeding` +
//! `recheck_torrent` verification against `OsStorageBackend`, RBAC enforcement, and save-root
//! confinement.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_api::{
    AuthStore, ControlClient, ControlError, ControlPlaneServer, ControlServerConfig,
    CreateTorrentRequest, RateLimitConfig, RbacScope, SecurityConfig,
};
use bt_core::{SessionConfig, SessionOptions, SessionSupervisor, SwarmDisk};
use bt_disk::{BtDiskEngine, DiskConfig, OsCacheMode, OsStorageBackend, StorageBackend};
use bt_metainfo::{TorrentId, TorrentVersion, parse_torrent};
use bt_net::{CompartmentPolicy, DnsPolicy, SimNetHarness, StrictTlsConfig};
use bt_sim::{Clock, SimClock};
use bt_state::EphemeralStateStore;
use bt_sys::ipc::LocalIpcEndpoint;

fn must<T, E: std::fmt::Display>(res: Result<T, E>, msg: &str) -> T {
    match res {
        Ok(v) => v,
        Err(err) => panic!("{msg}: {err}"),
    }
}

fn empty_tls() -> StrictTlsConfig {
    must(StrictTlsConfig::with_custom_roots(Vec::new()), "empty tls")
}

fn make_temp_dir(tag: &str) -> PathBuf {
    let mut raw = [0_u8; 4];
    must(getrandom::fill(&mut raw), "temp dir nonce");
    let id = u32::from_le_bytes(raw);
    let dir = std::env::temp_dir().join(format!("bt-tc-{tag}-{id:08x}"));
    must(std::fs::create_dir_all(&dir), "mkdir tmp");
    dir
}

fn pattern_bytes(len: usize, seed: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut cur = seed;
    for idx in 0..len {
        cur = cur
            .wrapping_mul(29)
            .wrapping_add(u8::try_from(idx % 251).unwrap_or(1));
        out.push(cur);
    }
    out
}

#[tokio::test]
async fn create_endpoint_v1_v2_hybrid_seeding_recheck_and_confinement() {
    let root = make_temp_dir("api");
    let ipc_dir = root.join("ipc");
    let approved_root = root.join("approved");
    let release_dir = approved_root.join("release-pack");
    let sub_dir = release_dir.join("docs");
    let outside_dir = root.join("outside");
    must(std::fs::create_dir_all(&ipc_dir), "mkdir ipc");
    must(std::fs::create_dir_all(&sub_dir), "mkdir docs");
    must(std::fs::create_dir_all(&outside_dir), "mkdir outside");

    must(
        std::fs::write(release_dir.join("disc1.bin"), pattern_bytes(42_000, 11)),
        "write disc1",
    );
    must(
        std::fs::write(sub_dir.join("notes.txt"), pattern_bytes(19_000, 23)),
        "write notes",
    );
    must(
        std::fs::write(sub_dir.join("empty.nfo"), b""),
        "write empty",
    );
    must(
        std::fs::write(release_dir.join(".DS_Store"), b"mac-junk"),
        "write .DS_Store",
    );
    must(
        std::fs::write(sub_dir.join("scratch.tmp"), b"temp-junk"),
        "write scratch.tmp",
    );

    let outside_file = outside_dir.join("secret.bin");
    must(
        std::fs::write(&outside_file, pattern_bytes(20_000, 77)),
        "write outside",
    );

    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink(&outside_file, release_dir.join("leak-link.bin"));
    }

    let ipc = LocalIpcEndpoint::from_data_dir(&ipc_dir);
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x4C01_0001);
    let ip = IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2));
    harness.add_interface("wg0", vec![ip]);
    let transport = Arc::new(harness.transport(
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
    let os_backend: Arc<dyn StorageBackend> =
        Arc::new(OsStorageBackend::new(64, OsCacheMode::Auto, false));
    let disk: Arc<dyn SwarmDisk> = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        os_backend,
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
    opts.rng_seed = Some(0x4C01_0002);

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
        approved_save_roots: vec![approved_root.clone()],
        require_local_ipc_auth: true,
        ..SecurityConfig::default()
    };
    security.allowed_hosts.push("localhost".to_owned());

    let cfg = ControlServerConfig {
        local_ipc: ipc.clone(),
        security,
        lan_https: None,
        lan_listener_override: None,
        snapshot_tick_ms: 50,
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
    let arr_cred = must(
        auth.mint_credential(RbacScope::ArrAutomation, false, None),
        "arr",
    );

    let admin_client =
        ControlClient::for_local_ipc(ipc.clone()).with_bearer_token(&admin_cred.raw_token);
    let desktop_client =
        ControlClient::for_local_ipc(ipc.clone()).with_bearer_token(&desktop_cred.raw_token);
    let remote_client =
        ControlClient::for_local_ipc(ipc.clone()).with_bearer_token(&remote_cred.raw_token);
    let ro_client = ControlClient::for_local_ipc(ipc.clone()).with_bearer_token(&ro_cred.raw_token);
    let arr_client =
        ControlClient::for_local_ipc(ipc.clone()).with_bearer_token(&arr_cred.raw_token);

    // 1. RBAC rejections: ReadOnly & ArrAutomation must fail closed with 403.
    let release_dir_s = release_dir.to_string_lossy().into_owned();
    for denied in [&ro_client, &arr_client] {
        let err = must(
            denied
                .create_torrent(&CreateTorrentRequest {
                    source_path: release_dir_s.clone(),
                    ..CreateTorrentRequest::default()
                })
                .await
                .err()
                .ok_or("expected 403 error"),
            "check denied scope",
        );
        assert!(
            matches!(err, ControlError::BadRequest(ref msg) if msg.contains("HTTP 403")),
            "unexpected error for denied scope: {err}"
        );
    }

    // 2. Save-root confinement: DesktopUi & StandardRemote blocked outside approved_root.
    let outside_file_s = outside_file.to_string_lossy().into_owned();
    let traversal_s = approved_root
        .join("..")
        .join("outside")
        .join("secret.bin")
        .to_string_lossy()
        .into_owned();
    for (bad_path, expected_status) in [(outside_file_s, "HTTP 403"), (traversal_s, "HTTP 400")] {
        let err_desk = must(
            desktop_client
                .create_torrent(&CreateTorrentRequest {
                    source_path: bad_path.clone(),
                    ..CreateTorrentRequest::default()
                })
                .await
                .err()
                .ok_or("expected desktop rejection"),
            "desktop outside path",
        );
        assert!(
            matches!(err_desk, ControlError::BadRequest(ref m) if m.contains(expected_status)),
            "unexpected desktop error for {bad_path}: {err_desk}"
        );

        let err_rem = must(
            remote_client
                .create_torrent(&CreateTorrentRequest {
                    source_path: bad_path.clone(),
                    ..CreateTorrentRequest::default()
                })
                .await
                .err()
                .ok_or("expected remote rejection"),
            "remote outside path",
        );
        assert!(
            matches!(err_rem, ControlError::BadRequest(ref m) if m.contains(expected_status)),
            "unexpected remote error for {bad_path}: {err_rem}"
        );
    }

    // 3. Create V1, V2, and Hybrid torrents via API with start_seeding=true, then verify
    //    `recheck_torrent` passes 100% against real `OsStorageBackend` on disk!
    for (fmt, expected_ver, seed_with_client) in [
        ("v1", TorrentVersion::V1, &desktop_client),
        ("v2", TorrentVersion::V2, &remote_client),
        ("hybrid", TorrentVersion::Hybrid, &admin_client),
    ] {
        let resp = must(
            seed_with_client
                .create_torrent(&CreateTorrentRequest {
                    source_path: release_dir_s.clone(),
                    format: Some(fmt.to_owned()),
                    piece_length: Some(16_384),
                    is_private: true,
                    source: Some("OPS".to_owned()),
                    name: Some(format!("pack-{fmt}")),
                    tracker_tiers: vec![vec![
                        "https://tracker.example/secretpasskey1234567890abcd/announce".to_owned(),
                    ]],
                    use_default_excludes: true,
                    exclude_globs: vec!["*.log".to_owned()],
                    start_seeding: true,
                    paused: false,
                    deterministic: true,
                    ..CreateTorrentRequest::default()
                })
                .await,
            "create_torrent API",
        );

        assert_eq!(resp.format, fmt);
        assert!(resp.is_private);
        assert_eq!(resp.source.as_deref(), Some("OPS"));
        assert!(resp.magnet_uri.is_none(), "private=1 must omit magnet URI");
        assert_eq!(resp.excluded_count, 2);
        #[cfg(unix)]
        assert_eq!(resp.skipped_symlinks, 1);

        let raw_bytes = must(
            STANDARD.decode(&resp.torrent_base64),
            "decode torrent_base64",
        );
        let parsed = must(parse_torrent(&raw_bytes), "parse created torrent");
        assert_eq!(parsed.version, expected_ver);
        assert_eq!(parsed.source().as_deref(), Some("OPS"));
        assert!(
            parsed.creation_date.is_none(),
            "deterministic omits creation_date"
        );
        assert!(
            parsed
                .real_files()
                .all(|f| !f.rel_path().contains("leak-link") && f.rel_path() != ".DS_Store")
        );

        let tid_u64 = must(
            resp.seeded_torrent_id.ok_or("missing seeded id"),
            "seeded id",
        );
        let tid = TorrentId(tid_u64);
        must(session.recheck_torrent(tid).await, "recheck seeded torrent");
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut verified = false;
        for _ in 0..80 {
            if let Some(snap) = session.torrent_status(tid).await
                && snap.is_finished
                && snap.num_have == snap.num_pieces
                && snap.left_bytes == 0
            {
                verified = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            verified,
            "format {fmt} seeded torrent failed 100% recheck: {:?}",
            session.torrent_status(tid).await
        );
    }

    // 4. Non-deterministic request sets `creation date` and single-file name-override seeding works.
    let single_file = release_dir.join("disc1.bin");
    let single_resp = must(
        desktop_client
            .create_torrent(&CreateTorrentRequest {
                source_path: single_file.to_string_lossy().into_owned(),
                format: Some("hybrid".to_owned()),
                piece_length: Some(16_384),
                name: Some("renamed-single.bin".to_owned()),
                deterministic: false,
                start_seeding: true,
                ..CreateTorrentRequest::default()
            })
            .await,
        "create single-file with name override",
    );
    let single_bytes = must(
        STANDARD.decode(&single_resp.torrent_base64),
        "decode single",
    );
    let single_meta = must(parse_torrent(&single_bytes), "parse single");
    assert!(single_meta.creation_date.is_some());
    assert!(single_resp.magnet_uri.is_some());
    let single_tid = TorrentId(must(
        single_resp.seeded_torrent_id.ok_or("single seeded id"),
        "single seeded id",
    ));
    must(session.recheck_torrent(single_tid).await, "recheck single");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut single_ok = false;
    for _ in 0..80 {
        if let Some(snap) = session.torrent_status(single_tid).await
            && snap.is_finished
            && snap.num_have == snap.num_pieces
            && snap.left_bytes == 0
        {
            single_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(single_ok, "single-file renamed hybrid recheck failed");

    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn m17_create_torrent_magnet_strips_passkeys_from_trackers_and_web_seeds() {
    let root = make_temp_dir("m17");
    let ipc_dir = root.join("ipc");
    let approved_root = root.join("approved");
    let release_dir = approved_root.join("public-pack");
    must(std::fs::create_dir_all(&ipc_dir), "mkdir ipc");
    must(std::fs::create_dir_all(&release_dir), "mkdir release");
    let src_file = release_dir.join("archive.bin");
    must(std::fs::write(&src_file, pattern_bytes(32_768, 7)), "write");

    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x0017_0001);
    harness.add_interface("lan0", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 76))]);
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
    let ipc = LocalIpcEndpoint::from_data_dir(&ipc_dir);
    let server = must(
        ControlPlaneServer::start(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            auth,
            ControlServerConfig {
                local_ipc: ipc.clone(),
                security: SecurityConfig {
                    approved_save_roots: vec![approved_root.clone()],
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

    let client = ControlClient::for_local_ipc(ipc);
    let resp = must(
        client
            .create_torrent(&CreateTorrentRequest {
                source_path: src_file.to_string_lossy().into_owned(),
                format: Some("v1".to_owned()),
                piece_length: Some(16_384),
                is_private: false,
                tracker_tiers: vec![vec![
                    "https://priv.example/announce?passkey=SECRET_TRK_PASSKEY".to_owned(),
                    "https://priv2.example/0123456789abcdef0123456789abcdef/announce".to_owned(),
                    "udp://open.tracker.example:6969/announce".to_owned(),
                ]],
                web_seeds: vec![
                    "https://cdn.example/file.bin?token=SECRET_WS_TOKEN".to_owned(),
                    "https://cdn.example/file.bin?sig=SECRET_WS_SIG".to_owned(),
                    "https://public.cdn.example/file.bin".to_owned(),
                ],
                deterministic: true,
                start_seeding: false,
                ..CreateTorrentRequest::default()
            })
            .await,
        "create_torrent public",
    );

    let magnet_uri = must(resp.magnet_uri.ok_or("missing magnet_uri"), "magnet_uri");
    assert!(
        !magnet_uri.contains("SECRET_TRK_PASSKEY"),
        "magnet leaked tr passkey: {magnet_uri}"
    );
    assert!(
        !magnet_uri.contains("0123456789abcdef0123456789abcdef"),
        "magnet leaked tr path passkey: {magnet_uri}"
    );
    assert!(
        !magnet_uri.contains("SECRET_WS_TOKEN"),
        "magnet leaked ws token: {magnet_uri}"
    );
    assert!(
        !magnet_uri.contains("SECRET_WS_SIG"),
        "magnet leaked ws sig: {magnet_uri}"
    );
    assert!(
        magnet_uri.contains("open.tracker.example"),
        "public tracker should remain in magnet: {magnet_uri}"
    );
    assert!(
        magnet_uri.contains("public.cdn.example"),
        "public web seed should remain in magnet: {magnet_uri}"
    );

    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(root);
}
