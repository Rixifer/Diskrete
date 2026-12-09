//! End-to-end integration tests for torrent cluster discovery, link-preserving
//! relocation, sibling-safe delete guard, and strict RBAC enforcement (`bt-api`).

use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_api::{
    AddTorrentRequest, AuthStore, ClusterDeleteMode, ClusterRelocateRequest, ControlClient,
    ControlPlaneServer, ControlServerConfig, LinkedClusterConflictResponse, RateLimitConfig,
    RbacScope, SecurityConfig,
};
use bt_core::{SessionConfig, SessionOptions, SessionSupervisor, SwarmDisk};
use bt_disk::{
    BtDiskEngine, DiskConfig, OsCacheMode, OsStorageBackend, hardlink_confined_file,
    query_file_identity,
};
use bt_metainfo::{CreateTorrentOptions, TorrentVersion, create_torrent_from_path};
use bt_net::{CompartmentPolicy, DnsPolicy, NetTransport, SimNetHarness, StrictTlsConfig};
use bt_sim::{Clock, SimClock};
use bt_state::{EphemeralStateStore, StateStore};
use bt_sys::ipc::LocalIpcEndpoint;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("bt-cluster-api-{tag}-{}-{seq}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir tmp: {e}"));
        Self { path: dir }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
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

fn build_single_file_torrent(
    root: &Path,
    tag: &str,
    file_name: &str,
    bytes: &[u8],
    source_tag: &str,
) -> Vec<u8> {
    let src_dir = root.join(format!("src-{tag}"));
    must(std::fs::create_dir_all(&src_dir), "mkdir src");
    let file_path = src_dir.join(file_name);
    must(std::fs::write(&file_path, bytes), "write payload");

    let opts = CreateTorrentOptions {
        version: TorrentVersion::V1,
        piece_length: Some(16_384),
        is_private: true,
        source: Some(source_tag.to_owned()),
        name_override: Some(file_name.to_owned()),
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

async fn start_test_server(
    ipc_dir: &Path,
    approved_roots: Vec<PathBuf>,
    allow_standard_remote_delete_files: bool,
) -> TestHarness {
    let ipc = LocalIpcEndpoint::from_data_dir(ipc_dir);
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x4F02_1001);
    let ip = IpAddr::V4(Ipv4Addr::new(10, 68, 0, 2));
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
    opts.rng_seed = Some(0x4F02_1002);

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
        allow_standard_remote_delete_files,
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

async fn add_torrent_bytes(
    ctl: &ControlClient,
    torrent_bytes: &[u8],
    save_path: &Path,
    paused: bool,
) -> u64 {
    must(
        ctl.add_torrent(&AddTorrentRequest {
            id: None,
            magnet: None,
            torrent_base64: Some(STANDARD.encode(torrent_bytes)),
            save_path: save_path.to_string_lossy().into_owned(),
            sequential: None,
            paused: Some(paused),
            pause_on_metadata: None,
            initial_peers: Vec::new(),
        })
        .await,
        "add torrent",
    )
    .id
}

#[tokio::test]
async fn cluster_inspect_returns_linked_siblings_and_enforces_rbac() {
    let tmp = TempDirGuard::new("inspect");
    let ipc_dir = tmp.path.join("ipc");
    let approved = tmp.path.join("approved");
    let root_a = approved.join("tracker_a");
    let root_b = approved.join("tracker_b");
    let root_solo = approved.join("solo");
    must(std::fs::create_dir_all(&ipc_dir), "mkdir ipc");
    must(std::fs::create_dir_all(&root_a), "mkdir a");
    must(std::fs::create_dir_all(&root_b), "mkdir b");
    must(std::fs::create_dir_all(&root_solo), "mkdir solo");

    let payload = vec![0x42_u8; 8_192];
    must(
        std::fs::write(root_a.join("Movie.mkv"), &payload),
        "write a",
    );
    must(
        hardlink_confined_file(&root_a, "Movie.mkv", &root_b, "Movie.mkv"),
        "hardlink b",
    );
    must(
        std::fs::write(root_solo.join("Solo.mkv"), b"solo-content"),
        "write solo",
    );

    let h = start_test_server(&ipc_dir, vec![approved], false).await;
    let admin = client_for_scope(&h, RbacScope::Admin);

    let t1_bytes = build_single_file_torrent(&tmp.path, "t1", "Movie.mkv", &payload, "SRC-A");
    let t2_bytes = build_single_file_torrent(&tmp.path, "t2", "Movie.mkv", &payload, "SRC-B");
    let t3_bytes = build_single_file_torrent(&tmp.path, "t3", "Solo.mkv", b"solo-content", "SOLO");
    let id1 = add_torrent_bytes(&admin, &t1_bytes, &root_a, true).await;
    let id2 = add_torrent_bytes(&admin, &t2_bytes, &root_b, true).await;
    let id3 = add_torrent_bytes(&admin, &t3_bytes, &root_solo, true).await;

    let anon = ControlClient::for_local_ipc(h.ipc.clone());
    let anon_resp = must(
        anon.raw_request("GET", &format!("/api/v1/torrents/{id1}/cluster"), &[], None)
            .await,
        "anon cluster",
    );
    assert_eq!(anon_resp.status, 401);

    for denied in [RbacScope::ReadOnly, RbacScope::StreamOnly] {
        let ctl = client_for_scope(&h, denied);
        let resp = must(
            ctl.raw_request("GET", &format!("/api/v1/torrents/{id1}/cluster"), &[], None)
                .await,
            "denied cluster",
        );
        assert_eq!(
            resp.status, 403,
            "{denied:?} must get 403 on cluster inspect"
        );
    }

    for allowed in [
        RbacScope::Admin,
        RbacScope::DesktopUi,
        RbacScope::StandardRemote,
        RbacScope::ArrAutomation,
    ] {
        let ctl = client_for_scope(&h, allowed);
        let view = must(ctl.torrent_cluster(id1).await, "allowed cluster inspect");
        assert_eq!(view.torrent_id, id1);
        assert_eq!(view.linked_siblings.len(), 1);
        assert_eq!(
            view.linked_siblings.first().map(|s| s.torrent_id),
            Some(id2)
        );
        assert_eq!(view.shared_files.len(), 1);
        assert_eq!(view.total_shared_bytes, 8_192);
        assert!(!view.has_same_path_overlap);
        assert!(view.device_id.is_some());
    }

    let solo_view = must(admin.torrent_cluster(id3).await, "solo inspect");
    assert!(solo_view.linked_siblings.is_empty());
    assert!(solo_view.shared_files.is_empty());

    h.server.shutdown().await;
    h.session.shutdown().await;
}

#[tokio::test]
async fn delete_with_files_without_mode_returns_409_conflict_and_preserves_siblings() {
    let tmp = TempDirGuard::new("conflict");
    let ipc_dir = tmp.path.join("ipc");
    let approved = tmp.path.join("approved");
    let root_a = approved.join("a");
    let root_b = approved.join("b");
    let root_solo = approved.join("solo");
    must(std::fs::create_dir_all(&ipc_dir), "mkdir ipc");
    must(std::fs::create_dir_all(&root_a), "mkdir a");
    must(std::fs::create_dir_all(&root_b), "mkdir b");
    must(std::fs::create_dir_all(&root_solo), "mkdir solo");

    let payload = vec![0x31_u8; 4_096];
    must(std::fs::write(root_a.join("Show.mkv"), &payload), "write a");
    must(
        hardlink_confined_file(&root_a, "Show.mkv", &root_b, "Show.mkv"),
        "hardlink b",
    );
    must(
        std::fs::write(root_solo.join("Single.mkv"), b"single"),
        "write solo",
    );

    let h = start_test_server(&ipc_dir, vec![approved], false).await;
    let admin = client_for_scope(&h, RbacScope::Admin);

    let t1_bytes = build_single_file_torrent(&tmp.path, "c1", "Show.mkv", &payload, "C1");
    let t2_bytes = build_single_file_torrent(&tmp.path, "c2", "Show.mkv", &payload, "C2");
    let t3_bytes = build_single_file_torrent(&tmp.path, "c3", "Single.mkv", b"single", "C3");
    let id1 = add_torrent_bytes(&admin, &t1_bytes, &root_a, true).await;
    let id2 = add_torrent_bytes(&admin, &t2_bytes, &root_b, true).await;
    let id3 = add_torrent_bytes(&admin, &t3_bytes, &root_solo, true).await;

    let resp = must(
        admin
            .raw_request(
                "DELETE",
                &format!("/api/v1/torrents/{id1}?delete_files=true"),
                &[],
                None,
            )
            .await,
        "delete clustered without mode",
    );
    assert_eq!(resp.status, 409);
    let conflict: LinkedClusterConflictResponse = must(
        serde_json::from_slice(&resp.body),
        "decode conflict response",
    );
    assert_eq!(conflict.error, "linked_cluster_conflict");
    assert_eq!(conflict.torrent_id, id1);
    assert_eq!(conflict.siblings.len(), 1);
    assert_eq!(conflict.siblings.first().map(|s| s.torrent_id), Some(id2));

    assert!(root_a.join("Show.mkv").exists());
    assert!(root_b.join("Show.mkv").exists());
    let id_a = must(query_file_identity(&root_a, "Show.mkv"), "identity a");
    assert_eq!(id_a.link_count, 2);
    assert!(admin.get_torrent(id1).await.is_ok());
    assert!(admin.get_torrent(id2).await.is_ok());

    // Non-clustered torrent keeps existing DELETE ?delete_files=true behavior without delete_mode.
    must(admin.remove_torrent(id3, true).await, "delete solo");
    assert!(admin.get_torrent(id3).await.is_err());

    h.server.shutdown().await;
    h.session.shutdown().await;
}

#[tokio::test]
async fn delete_unlink_torrent_only_preserves_hardlinked_and_same_path_siblings() {
    let tmp = TempDirGuard::new("unlink-only");
    let ipc_dir = tmp.path.join("ipc");
    let approved = tmp.path.join("approved");
    let root_a = approved.join("a");
    let root_b = approved.join("b");
    let root_same = approved.join("same");
    must(std::fs::create_dir_all(&ipc_dir), "mkdir ipc");
    must(std::fs::create_dir_all(&root_a), "mkdir a");
    must(std::fs::create_dir_all(&root_b), "mkdir b");
    must(std::fs::create_dir_all(&root_same), "mkdir same");

    let payload = vec![0x66_u8; 4_096];
    must(std::fs::write(root_a.join("Pack.bin"), &payload), "write a");
    must(
        hardlink_confined_file(&root_a, "Pack.bin", &root_b, "Pack.bin"),
        "hardlink b",
    );
    must(
        std::fs::write(root_same.join("SamePath.bin"), b"shared-path-payload"),
        "write same",
    );

    let h = start_test_server(&ipc_dir, vec![approved], false).await;
    let desktop = client_for_scope(&h, RbacScope::DesktopUi);

    let id1 = add_torrent_bytes(
        &desktop,
        &build_single_file_torrent(&tmp.path, "u1", "Pack.bin", &payload, "U1"),
        &root_a,
        true,
    )
    .await;
    let id2 = add_torrent_bytes(
        &desktop,
        &build_single_file_torrent(&tmp.path, "u2", "Pack.bin", &payload, "U2"),
        &root_b,
        true,
    )
    .await;
    let id3 = add_torrent_bytes(
        &desktop,
        &build_single_file_torrent(
            &tmp.path,
            "u3",
            "SamePath.bin",
            b"shared-path-payload",
            "U3",
        ),
        &root_same,
        true,
    )
    .await;
    let id4 = add_torrent_bytes(
        &desktop,
        &build_single_file_torrent(
            &tmp.path,
            "u4",
            "SamePath.bin",
            b"shared-path-payload",
            "U4",
        ),
        &root_same,
        true,
    )
    .await;

    let hl_del = must(
        desktop
            .remove_torrent_with_mode(id1, true, Some(ClusterDeleteMode::UnlinkTorrentOnly))
            .await,
        "unlink hardlink torrent",
    );
    assert_eq!(
        hl_del.delete_mode,
        Some(ClusterDeleteMode::UnlinkTorrentOnly)
    );
    assert_eq!(hl_del.unlinked_files, 1);
    assert_eq!(hl_del.preserved_shared_paths, 0);
    assert!(!root_a.join("Pack.bin").exists());
    assert!(root_b.join("Pack.bin").exists());
    let after_b = must(query_file_identity(&root_b, "Pack.bin"), "id b");
    assert_eq!(after_b.link_count, 1);
    assert_eq!(
        std::fs::read(root_b.join("Pack.bin")).ok().as_deref(),
        Some(payload.as_slice())
    );
    assert!(desktop.get_torrent(id1).await.is_err());
    assert!(desktop.get_torrent(id2).await.is_ok());

    let same_view = must(desktop.torrent_cluster(id3).await, "inspect same-path");
    assert!(same_view.has_same_path_overlap);
    let sp_del = must(
        desktop
            .remove_torrent_with_mode(id3, true, Some(ClusterDeleteMode::UnlinkTorrentOnly))
            .await,
        "unlink same-path torrent",
    );
    assert_eq!(sp_del.unlinked_files, 0);
    assert_eq!(sp_del.preserved_shared_paths, 1);
    assert!(desktop.get_torrent(id3).await.is_err());
    assert!(desktop.get_torrent(id4).await.is_ok());
    assert!(root_same.join("SamePath.bin").exists());
    assert_eq!(
        std::fs::read(root_same.join("SamePath.bin"))
            .ok()
            .as_deref(),
        Some(b"shared-path-payload".as_slice())
    );

    h.server.shutdown().await;
    h.session.shutdown().await;
}

#[tokio::test]
async fn delete_entire_cluster_enforces_rbac_and_wipes_all_members_and_files() {
    let tmp = TempDirGuard::new("del-cluster");
    let ipc_dir = tmp.path.join("ipc");
    let approved = tmp.path.join("approved");
    let root_a = approved.join("ca");
    let root_b = approved.join("cb");
    let root_c = approved.join("cc");
    let root_d = approved.join("cd");
    must(std::fs::create_dir_all(&ipc_dir), "mkdir ipc");
    must(std::fs::create_dir_all(&root_a), "mkdir a");
    must(std::fs::create_dir_all(&root_b), "mkdir b");
    must(std::fs::create_dir_all(&root_c), "mkdir c");
    must(std::fs::create_dir_all(&root_d), "mkdir d");

    let payload = vec![0x88_u8; 4_096];
    must(
        std::fs::write(root_a.join("Cluster1.mkv"), &payload),
        "write a",
    );
    must(
        hardlink_confined_file(&root_a, "Cluster1.mkv", &root_b, "Cluster1.mkv"),
        "hardlink b",
    );
    must(
        std::fs::write(root_c.join("Cluster2.mkv"), &payload),
        "write c",
    );
    must(
        hardlink_confined_file(&root_c, "Cluster2.mkv", &root_d, "Cluster2.mkv"),
        "hardlink d",
    );

    // Enable allow_standard_remote_delete_files to prove delete_entire_cluster STILL forbids StandardRemote.
    let h = start_test_server(&ipc_dir, vec![approved], true).await;
    let admin = client_for_scope(&h, RbacScope::Admin);
    let desktop = client_for_scope(&h, RbacScope::DesktopUi);

    let id1 = add_torrent_bytes(
        &admin,
        &build_single_file_torrent(&tmp.path, "dc1", "Cluster1.mkv", &payload, "DC1"),
        &root_a,
        true,
    )
    .await;
    let id2 = add_torrent_bytes(
        &admin,
        &build_single_file_torrent(&tmp.path, "dc2", "Cluster1.mkv", &payload, "DC2"),
        &root_b,
        true,
    )
    .await;
    let id3 = add_torrent_bytes(
        &admin,
        &build_single_file_torrent(&tmp.path, "dc3", "Cluster2.mkv", &payload, "DC3"),
        &root_c,
        true,
    )
    .await;
    let id4 = add_torrent_bytes(
        &admin,
        &build_single_file_torrent(&tmp.path, "dc4", "Cluster2.mkv", &payload, "DC4"),
        &root_d,
        true,
    )
    .await;

    for denied in [
        RbacScope::StandardRemote,
        RbacScope::ArrAutomation,
        RbacScope::ReadOnly,
        RbacScope::StreamOnly,
    ] {
        let ctl = client_for_scope(&h, denied);
        let resp = must(
            ctl.raw_request(
                "DELETE",
                &format!(
                    "/api/v1/torrents/{id1}?delete_files=true&delete_mode=delete_entire_cluster"
                ),
                &[],
                None,
            )
            .await,
            "denied cluster delete",
        );
        assert_eq!(
            resp.status, 403,
            "{denied:?} must receive 403 for delete_entire_cluster"
        );
        assert!(root_a.join("Cluster1.mkv").exists());
        assert!(root_b.join("Cluster1.mkv").exists());
    }

    let rep_desktop = must(
        desktop
            .remove_torrent_with_mode(id1, true, Some(ClusterDeleteMode::DeleteEntireCluster))
            .await,
        "desktop delete cluster",
    );
    assert_eq!(
        rep_desktop.delete_mode,
        Some(ClusterDeleteMode::DeleteEntireCluster)
    );
    assert_eq!(rep_desktop.removed_ids.len(), 2);
    assert_eq!(rep_desktop.unlinked_files, 2);
    assert!(!root_a.join("Cluster1.mkv").exists());
    assert!(!root_b.join("Cluster1.mkv").exists());
    assert!(admin.get_torrent(id1).await.is_err());
    assert!(admin.get_torrent(id2).await.is_err());

    let rep_admin = must(
        admin
            .remove_torrent_with_mode(id3, true, Some(ClusterDeleteMode::DeleteEntireCluster))
            .await,
        "admin delete cluster",
    );
    assert_eq!(rep_admin.removed_ids.len(), 2);
    assert!(!root_c.join("Cluster2.mkv").exists());
    assert!(!root_d.join("Cluster2.mkv").exists());
    assert!(admin.get_torrent(id3).await.is_err());
    assert!(admin.get_torrent(id4).await.is_err());

    h.server.shutdown().await;
    h.session.shutdown().await;
}

#[tokio::test]
async fn relocate_cluster_rejects_unapproved_roots_and_preserves_hardlinks_and_pause_state() {
    let tmp = TempDirGuard::new("relocate-api");
    let ipc_dir = tmp.path.join("ipc");
    let approved = tmp.path.join("approved");
    let outside = tmp.path.join("outside");
    let src_a = approved.join("alpha");
    let src_b = approved.join("beta");
    let dst = approved.join("moved");
    must(std::fs::create_dir_all(&ipc_dir), "mkdir ipc");
    must(std::fs::create_dir_all(&src_a), "mkdir alpha");
    must(std::fs::create_dir_all(&src_b), "mkdir beta");
    must(std::fs::create_dir_all(&outside), "mkdir outside");

    let payload = vec![0x9A_u8; 8_192];
    must(
        std::fs::write(src_a.join("Film.mkv"), &payload),
        "write alpha",
    );
    must(
        hardlink_confined_file(&src_a, "Film.mkv", &src_b, "Film.mkv"),
        "hardlink beta",
    );
    let orig_id = must(query_file_identity(&src_a, "Film.mkv"), "orig identity");
    assert_eq!(orig_id.link_count, 2);

    let h = start_test_server(&ipc_dir, vec![approved], false).await;
    let admin = client_for_scope(&h, RbacScope::Admin);
    let desktop = client_for_scope(&h, RbacScope::DesktopUi);

    let id_active = add_torrent_bytes(
        &admin,
        &build_single_file_torrent(&tmp.path, "r1", "Film.mkv", &payload, "R1"),
        &src_a,
        false,
    )
    .await;
    let id_paused = add_torrent_bytes(
        &admin,
        &build_single_file_torrent(&tmp.path, "r2", "Film.mkv", &payload, "R2"),
        &src_b,
        true,
    )
    .await;

    for denied in [
        RbacScope::StandardRemote,
        RbacScope::ArrAutomation,
        RbacScope::ReadOnly,
        RbacScope::StreamOnly,
    ] {
        let ctl = client_for_scope(&h, denied);
        let resp = must(
            ctl.request_json(
                "POST",
                &format!("/api/v1/torrents/{id_active}/cluster/relocate"),
                &ClusterRelocateRequest {
                    dest: dst.to_string_lossy().into_owned(),
                    force_cross_volume_copy: false,
                },
            )
            .await,
            "denied relocate",
        );
        assert_eq!(
            resp.status, 403,
            "{denied:?} must get 403 on cluster relocate"
        );
    }

    for ctl in [&admin, &desktop] {
        let bad_resp = must(
            ctl.request_json(
                "POST",
                &format!("/api/v1/torrents/{id_active}/cluster/relocate"),
                &ClusterRelocateRequest {
                    dest: outside.to_string_lossy().into_owned(),
                    force_cross_volume_copy: false,
                },
            )
            .await,
            "unapproved root relocate",
        );
        assert_eq!(bad_resp.status, 400);
    }
    assert!(src_a.join("Film.mkv").exists());
    assert!(src_b.join("Film.mkv").exists());

    let reloc = must(
        desktop
            .relocate_torrent_cluster(
                id_active,
                &ClusterRelocateRequest {
                    dest: dst.to_string_lossy().into_owned(),
                    force_cross_volume_copy: false,
                },
            )
            .await,
        "relocate cluster",
    );
    assert_eq!(reloc.outcome.moved_members.len(), 2);
    assert_eq!(reloc.outcome.same_volume_linked, 2);
    assert_eq!(reloc.outcome.unchanged, 0);
    assert!(!src_a.join("Film.mkv").exists());
    assert!(!src_b.join("Film.mkv").exists());

    let v_active = must(admin.get_torrent(id_active).await, "get active");
    let v_paused = must(admin.get_torrent(id_paused).await, "get paused");
    assert!(!v_active.paused, "active torrent must stay active");
    assert!(v_paused.paused, "paused torrent must stay paused");
    assert_ne!(v_active.save_path, v_paused.save_path);
    assert!(Path::new(&v_active.save_path).starts_with(&dst));
    assert!(Path::new(&v_paused.save_path).starts_with(&dst));

    let moved_id_a = must(
        query_file_identity(Path::new(&v_active.save_path), "Film.mkv"),
        "moved id a",
    );
    let moved_id_b = must(
        query_file_identity(Path::new(&v_paused.save_path), "Film.mkv"),
        "moved id b",
    );
    assert_eq!(moved_id_a.key(), orig_id.key());
    assert_eq!(moved_id_b.key(), orig_id.key());
    assert_eq!(moved_id_a.link_count, 2);
    assert_eq!(
        std::fs::read(Path::new(&v_active.save_path).join("Film.mkv"))
            .ok()
            .as_deref(),
        Some(payload.as_slice())
    );

    let post_cluster = must(
        admin.torrent_cluster(id_active).await,
        "post-relocate inspect",
    );
    assert_eq!(post_cluster.linked_siblings.len(), 1);
    assert_eq!(
        post_cluster.linked_siblings.first().map(|s| s.torrent_id),
        Some(id_paused)
    );

    let persisted = must(h.state.load_all_torrents().await, "load persisted resume");
    assert!(
        persisted
            .iter()
            .any(|r| r.id.0 == id_active && r.save_path == v_active.save_path)
    );
    assert!(
        persisted
            .iter()
            .any(|r| r.id.0 == id_paused && r.save_path == v_paused.save_path)
    );

    h.server.shutdown().await;
    h.session.shutdown().await;
}
