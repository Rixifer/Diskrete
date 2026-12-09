//! End-to-end exit-gate integration tests for `*arr` (`qbt_compat`) interactions
//! with tracker domain policies, lifecycle/orphan scanning, and cluster sibling-safe
//! delete guards, plus a unified 6-scope RBAC matrix across all `v0.3` control-plane routes.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_api::{
    AddTorrentRequest, AuthStore, ClusterDeleteMode, ClusterRelocateRequest, ControlClient,
    ControlPlaneServer, ControlServerConfig, CreateTorrentRequest, ImportTorrentRequest,
    LanHttpsConfig, LifecycleConfig, LinkedClusterConflictResponse, OrphanScanRequest,
    OrphanSweepMode, OrphanSweepRequest, RateLimitConfig, RbacScope, SecurityConfig,
    TrackerPoliciesPutRequest, TrustedProxyHeader,
};
use bt_bencode::BencodeValue;
use bt_core::{
    CategoryConfig, HookEvent, RssFeedConfig, RssRule, SessionConfig, SessionHandle,
    SessionOptions, SessionSupervisor, ShareLimitAction, ShareLimitMode, ShareLimitPolicy,
    SimDiskSpaceProbe, SwarmDisk, TrackerBatchEditRequest, TrackerBatchOperation,
    TrackerDomainPolicy, WatchFolderRule, WebhookConfig, WebhookDispatcher, WebhookRouteMode,
    WebhookTemplate,
};
use bt_disk::{
    BtDiskEngine, DiskConfig, OsCacheMode, OsStorageBackend, hardlink_confined_file,
    query_file_identity,
};
use bt_metainfo::{
    CreateTorrentOptions, InfoHashSet, TorrentId, TorrentVersion, create_torrent_from_path,
    parse_torrent,
};
use bt_net::{
    CompartmentPolicy, DnsPolicy, NetTransport, PrivacyPolicy, SimNetHarness, StrictTlsConfig,
};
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
        let dir = std::env::temp_dir().join(format!("bt-eg-{tag}-{}-{seq}", std::process::id()));
        if let Err(e) = std::fs::create_dir_all(&dir) {
            panic!("mkdir tmp failed: {e}");
        }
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

fn build_torrent_with_trackers(
    root: &Path,
    tag: &str,
    file_name: &str,
    bytes: &[u8],
    source_tag: &str,
    trackers: Vec<Vec<String>>,
) -> (Vec<u8>, String) {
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
        tracker_tiers: trackers,
        use_default_excludes: false,
        hash_threads: Some(1),
        ..CreateTorrentOptions::default()
    };
    let created = must(
        create_torrent_from_path(&file_path, &opts),
        "create test torrent",
    );
    let parsed = must(parse_torrent(&created.torrent_bytes), "parse created");
    let hash_hex = match parsed.info_hashes {
        InfoHashSet::V1(v1) | InfoHashSet::Hybrid { v1, .. } => {
            v1.0.iter().map(|b| format!("{b:02x}")).collect()
        }
        InfoHashSet::V2(v2) => v2
            .truncated_v1()
            .0
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    };
    (created.torrent_bytes, hash_hex)
}

fn build_multipart_add(
    boundary: &str,
    fields: &[(&str, &str)],
    filename: &str,
    torrent_bytes: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    for (k, v) in fields {
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            format!("Content-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n").as_bytes(),
        );
    }
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(
        format!(
            "Content-Disposition: form-data; name=\"torrents\"; filename=\"{filename}\"\r\n\
             Content-Type: application/x-bittorrent\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(torrent_bytes);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    body
}

fn extract_sid_cookie(set_cookies: &[String]) -> Option<String> {
    for raw in set_cookies {
        if let Some(kv) = raw.split(';').next()
            && let Some((k, v)) = kv.trim().split_once('=')
            && k.trim() == "SID"
            && !v.trim().is_empty()
        {
            return Some(v.trim().to_owned());
        }
    }
    None
}

async fn start_exit_gate_server(
    ipc_dir: &Path,
    approved_roots: Vec<PathBuf>,
    with_lan_https: bool,
    seed: u64,
    with_tracker_echo: Option<(&str, &str)>,
) -> (
    ControlPlaneServer,
    SessionHandle,
    Arc<AuthStore>,
    Arc<SimClock>,
    LocalIpcEndpoint,
    Option<SocketAddr>,
    Option<StrictTlsConfig>,
    Arc<dyn NetTransport>,
    Option<tokio::task::JoinHandle<()>>,
) {
    let ipc = LocalIpcEndpoint::from_data_dir(ipc_dir);
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::with_clock(clock.as_ref().clone(), seed);
    let lan_ip = IpAddr::V4(Ipv4Addr::new(10, 72, 0, 2));
    harness.add_interface("wg0", vec![lan_ip]);

    let mut tracker_task = None;
    if let Some((trk_host, secret_echo)) = with_tracker_echo {
        let trk_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 55));
        harness.add_interface("trk0", vec![trk_ip]);
        harness.add_dns_record(trk_host, vec![trk_ip]);
        let trk_tr = harness.transport(
            CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "trk0",
            empty_tls(),
        );
        let mut listener = must(trk_tr.listen_tcp(80).await, "listen mock tracker");
        let reason =
            format!("Unregistered torrent: https://{trk_host}/announce?passkey={secret_echo}");
        let bencode = bt_bencode::encode_value(&BencodeValue::Dict(BTreeMap::from([(
            b"failure reason".to_vec(),
            BencodeValue::Bytes(reason.into_bytes()),
        )])));
        tracker_task = Some(tokio::spawn(async move {
            let resp_head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bencode.len()
            );
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0_u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s.write(resp_head.as_bytes()).await;
                let _ = s.write(&bencode).await;
                let _ = s.flush().await;
                let _ = s.shutdown().await;
            }
        }));
    }

    let session_transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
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
    opts.rng_seed = Some(seed.saturating_add(1));

    let session = must(
        SessionSupervisor::start(
            opts,
            clock_dyn,
            Arc::clone(&session_transport),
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

    let lan_port = 8477_u16;
    let lan_authority = format!("{lan_ip}:{lan_port}");
    let (lan_https, lan_listener_override) = if with_lan_https {
        let lt = harness.transport(
            CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "wg0",
            empty_tls(),
        );
        let listener = must(lt.listen_tcp(lan_port).await, "listen lan");
        (
            Some(LanHttpsConfig {
                bind_ip: lan_ip,
                bind_port: lan_port,
                mdns_hostname: None,
                compartment_policy: CompartmentPolicy::Clearnet {
                    dns_policy: DnsPolicy::InterfaceDnsOnly,
                },
                os_interfaces: None,
                tls_identity: None,
            }),
            Some(listener),
        )
    } else {
        (None, None)
    };

    let mut security = SecurityConfig {
        approved_save_roots: approved_roots.clone(),
        allow_standard_remote_delete_files: false,
        require_local_ipc_auth: true,
        enable_qbt_compat: true,
        trusted_proxy_cidrs: Vec::new(),
        trusted_proxy_header: TrustedProxyHeader::None,
        ..SecurityConfig::default()
    };
    security.allowed_hosts.push("localhost".to_owned());
    if with_lan_https {
        security.allowed_hosts.push(lan_authority.clone());
        security
            .allowed_origins
            .push(format!("https://{lan_authority}"));
    }

    let server = must(
        ControlPlaneServer::start(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            Arc::clone(&auth),
            ControlServerConfig {
                local_ipc: ipc.clone(),
                security,
                lan_https,
                lan_listener_override,
                snapshot_tick_ms: 40,
            },
        )
        .await,
        "start server",
    );
    if let Some(first_root) = approved_roots.first() {
        must(
            server
                .runtime()
                .automation
                .set_default_save_path(&first_root.join("default").to_string_lossy(), None),
            "set default save path",
        );
    }

    let webhook_dispatcher = Arc::new(WebhookDispatcher::new(
        Arc::clone(&session_transport),
        Some(Arc::clone(&session_transport)),
        empty_tls(),
        PrivacyPolicy::default(),
    ));
    server.runtime().set_webhook_dispatcher(webhook_dispatcher);

    let client_transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "wg0",
        empty_tls(),
    ));
    let pinned = server
        .tls_identity()
        .map(|id| must(id.client_pinned_tls(), "pinned tls"));
    let lan_addr = with_lan_https.then_some(SocketAddr::new(lan_ip, lan_port));

    (
        server,
        session,
        auth,
        clock,
        ipc,
        lan_addr,
        pinned,
        client_transport,
        tracker_task,
    )
}

#[tokio::test]
async fn arr_v2_interactions_with_tracker_policies_lifecycle_and_cluster_delete_guard() {
    let tmp = TempDirGuard::new("arr");
    let ipc_dir = tmp.path.join("ipc");
    let approved = tmp.path.join("approved");
    let arr_save = approved.join("tv");
    let sonarr_dir = approved.join("sonarr");
    let cross_dir = approved.join("cross");
    let shared_dir = approved.join("shared");
    let solo_dir = approved.join("solo");
    for d in [
        &ipc_dir,
        &arr_save,
        &sonarr_dir,
        &cross_dir,
        &shared_dir,
        &solo_dir,
    ] {
        must(std::fs::create_dir_all(d), "mkdir");
    }

    let arr_secret = "SECRET_ARR_KEY_999";
    let msg_secret = "MSG_PASSKEY_ECHO_777";
    let msg_echo_secret = "MSG_ONLY_ECHO_SECRET_888";
    let (server, session, auth, clock, ipc, lan_addr_opt, pinned_opt, client_tr, trk_task) =
        start_exit_gate_server(
            &ipc_dir,
            vec![approved.clone()],
            true,
            0x4602_0001,
            Some(("echo.priv.example", msg_echo_secret)),
        )
        .await;

    let qbt_pw = must(
        bt_api::PasswordRecord::hash_off_thread(
            "arr-pw-secret".to_owned(),
            RbacScope::ArrAutomation,
        )
        .await,
        "hash qbt pw",
    );
    must(auth.set_qbt_password_record("arrbot", qbt_pw), "set qbt pw");
    let admin_cred = must(auth.mint_credential(RbacScope::Admin, false, None), "admin");
    let admin = ControlClient::for_local_ipc(ipc).with_bearer_token(&admin_cred.raw_token);

    let lan_addr = match lan_addr_opt {
        Some(a) => a,
        None => panic!("expected LAN addr"),
    };
    let pinned = match pinned_opt {
        Some(p) => p,
        None => panic!("expected pinned TLS"),
    };
    let lan_anon =
        ControlClient::for_lan_https(client_tr, lan_addr, lan_addr.ip().to_string(), pinned)
            .with_host_header(format!("{lan_addr}"));

    // 1. Admin configures per-tracker-domain policy for `*.priv.example`.
    let pol_resp = must(
        admin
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
                apply_existing: false,
            })
            .await,
        "set tracker policy",
    );
    assert_eq!(pol_resp.policies.len(), 1);

    // 2. *arr logs in via `/api/v2/auth/login` -> SID cookie.
    let login = must(
        lan_anon
            .raw_request(
                "POST",
                "/api/v2/auth/login",
                &[("Content-Type", "application/x-www-form-urlencoded")],
                Some(b"username=arrbot&password=arr-pw-secret"),
            )
            .await,
        "qbt login",
    );
    assert_eq!(login.status, 200);
    let sid = match extract_sid_cookie(&login.set_cookies) {
        Some(s) => s,
        None => panic!("expected SID cookie"),
    };
    let sid_cookie = format!("SID={sid}");

    // 3. *arr adds Torrent A (matching policy) and Torrent B (explicit ratioLimit=4.0 + echo tracker).
    let (t_a_bytes, hash_a) = build_torrent_with_trackers(
        &tmp.path,
        "arr_a",
        "ActiveArr.mkv",
        &vec![0x11_u8; 32_768],
        "ARR-A",
        vec![vec![format!(
            "https://sub.priv.example/announce?passkey={arr_secret}"
        )]],
    );
    let boundary_a = "----ArrGateBoundaryA";
    let save_s = arr_save.to_string_lossy().into_owned();
    let mp_a = build_multipart_add(
        boundary_a,
        &[("savepath", save_s.as_str()), ("paused", "false")],
        "arr_a.torrent",
        &t_a_bytes,
    );
    let add_a = must(
        lan_anon
            .raw_request(
                "POST",
                "/api/v2/torrents/add",
                &[
                    ("Cookie", sid_cookie.as_str()),
                    (
                        "Content-Type",
                        &format!("multipart/form-data; boundary={boundary_a}"),
                    ),
                ],
                Some(&mp_a),
            )
            .await,
        "qbt add A",
    );
    assert_eq!(add_a.status, 200);

    let (t_b_bytes, hash_b) = build_torrent_with_trackers(
        &tmp.path,
        "arr_b",
        "ArrExplicitLimit.mkv",
        &vec![0x22_u8; 32_768],
        "ARR-B",
        vec![vec![format!(
            "http://echo.priv.example/announce?passkey={msg_secret}"
        )]],
    );
    let boundary_b = "----ArrGateBoundaryB";
    let mp_b = build_multipart_add(
        boundary_b,
        &[
            ("savepath", save_s.as_str()),
            ("paused", "false"),
            ("ratioLimit", "4.0"),
        ],
        "arr_b.torrent",
        &t_b_bytes,
    );
    let add_b = must(
        lan_anon
            .raw_request(
                "POST",
                "/api/v2/torrents/add",
                &[
                    ("Cookie", sid_cookie.as_str()),
                    (
                        "Content-Type",
                        &format!("multipart/form-data; boundary={boundary_b}"),
                    ),
                ],
                Some(&mp_b),
            )
            .await,
        "qbt add B",
    );
    assert_eq!(add_b.status, 200);

    // Wait briefly for echo.priv.example tracker announce to record failure message.
    let mut unreg_seen = false;
    for _ in 0..40 {
        clock.advance_ms(250);
        tokio::time::sleep(Duration::from_millis(20)).await;
        if let Ok(page) = admin.list_torrents("filter=unregistered").await
            && !page.items.is_empty()
        {
            unreg_seen = true;
            break;
        }
    }
    assert!(
        unreg_seen,
        "mock tracker unregistered failure must be recorded"
    );

    // Verify per-tracker policy auto-applied to Torrent A and Torrent B, while Torrent B kept ratio_limit=4.0.
    let list = must(admin.list_torrents("").await, "list torrents");
    let view_a = list
        .items
        .iter()
        .find(|v| v.info_hash_v1 == hash_a)
        .unwrap_or_else(|| panic!("missing Torrent A"));
    let lim_a = session.rate_limiter().torrent_limits(TorrentId(view_a.id));
    assert_eq!(lim_a.dl.rate_bps(), 524_288);
    assert_eq!(lim_a.ul.rate_bps(), 262_144);

    let view_b = list
        .items
        .iter()
        .find(|v| v.info_hash_v1 == hash_b)
        .unwrap_or_else(|| panic!("missing Torrent B"));
    let lim_b = session.rate_limiter().torrent_limits(TorrentId(view_b.id));
    assert_eq!(lim_b.dl.rate_bps(), 524_288);
    assert_eq!(lim_b.ul.rate_bps(), 262_144);

    let info_b: Vec<serde_json::Value> = must(
        must(
            lan_anon
                .raw_request(
                    "GET",
                    &format!("/api/v2/torrents/info?hashes={hash_b}"),
                    &[("Cookie", sid_cookie.as_str())],
                    None,
                )
                .await,
            "qbt info B",
        )
        .json(),
        "json B",
    );
    assert_eq!(
        info_b
            .first()
            .and_then(|v| v.get("ratio_limit"))
            .and_then(|v| v.as_f64()),
        Some(4.0)
    );

    // Verify `GET /api/v2/torrents/trackers` redacts passkeys in BOTH `url` and `msg`!
    let trk_b_resp = must(
        lan_anon
            .raw_request(
                "GET",
                &format!("/api/v2/torrents/trackers?hash={hash_b}"),
                &[("Cookie", sid_cookie.as_str())],
                None,
            )
            .await,
        "qbt trackers B",
    );
    assert_eq!(trk_b_resp.status, 200);
    let trk_b_text = String::from_utf8_lossy(&trk_b_resp.body);
    assert!(
        !trk_b_text.contains(msg_secret),
        "raw passkey leaked in /api/v2/torrents/trackers: {trk_b_text}"
    );
    assert!(
        !trk_b_text.contains(msg_echo_secret),
        "raw passkey echoed in msg leaked in /api/v2/torrents/trackers: {trk_b_text}"
    );
    let trk_b_rows: Vec<serde_json::Value> = must(trk_b_resp.json(), "decode qbt trackers B json");
    assert!(
        trk_b_rows.iter().any(|row| {
            row.get("msg")
                .and_then(|v| v.as_str())
                .is_some_and(|m| m.contains("Unregistered torrent") && m.contains("<redacted>"))
        }),
        "expected redacted Unregistered torrent msg in /api/v2/torrents/trackers: {trk_b_text}"
    );

    // Batch-edit Torrent A's domain via v1 and verify v2 reflects swapped redacted tracker.
    let swap_rep = must(
        admin
            .batch_edit_trackers(&TrackerBatchEditRequest {
                torrent_ids: vec![view_a.id],
                domain_filter: None,
                unregistered_only: false,
                dry_run: false,
                operation: TrackerBatchOperation::SwapDomain {
                    from_domain: "sub.priv.example".to_owned(),
                    to_domain: "moved.priv.example".to_owned(),
                },
            })
            .await,
        "batch swap domain",
    );
    assert_eq!(swap_rep.updated_torrents, 1);

    let trk_a_resp = must(
        lan_anon
            .raw_request(
                "GET",
                &format!("/api/v2/torrents/trackers?hash={hash_a}"),
                &[("Cookie", sid_cookie.as_str())],
                None,
            )
            .await,
        "qbt trackers A",
    );
    let trk_a_text = String::from_utf8_lossy(&trk_a_resp.body);
    assert!(trk_a_text.contains("moved.priv.example"));
    assert!(trk_a_text.contains("<redacted>"));
    assert!(!trk_a_text.contains(arr_secret));

    // 4. Lifecycle & orphans <-> qbt_compat interaction.
    must(
        std::fs::write(arr_save.join("ActiveArr.mkv"), b"active-arr-bytes"),
        "write ActiveArr.mkv",
    );
    must(
        std::fs::write(arr_save.join("stray.tmp"), b"orphan-bytes"),
        "write stray.tmp",
    );
    must(
        admin
            .set_lifecycle_config(&LifecycleConfig {
                enabled: true,
                min_free_bytes: Some(1_000),
                resume_free_bytes: Some(2_000),
                unregistered_tag: Some("unreg-auto".to_owned()),
                unregistered_grace_secs: 0,
            })
            .await,
        "set lifecycle",
    );
    let scan = must(
        admin.scan_orphans(&OrphanScanRequest::default()).await,
        "orphan scan",
    );
    assert!(
        scan.entries
            .iter()
            .any(|e| e.rel_path.ends_with("stray.tmp"))
    );
    assert!(
        !scan
            .entries
            .iter()
            .any(|e| e.path.contains("ActiveArr.mkv"))
    );

    let probe = SimDiskSpaceProbe::new(Some(500));
    let _ = server.runtime().evaluate_lifecycle_once(&probe).await;
    let paused_arr: Vec<serde_json::Value> = must(
        must(
            lan_anon
                .raw_request(
                    "GET",
                    &format!("/api/v2/torrents/info?hashes={hash_a}&filter=paused"),
                    &[("Cookie", sid_cookie.as_str())],
                    None,
                )
                .await,
            "qbt paused check",
        )
        .json(),
        "paused json",
    );
    assert_eq!(paused_arr.len(), 1);
    assert_eq!(
        paused_arr
            .first()
            .and_then(|v| v.get("state"))
            .and_then(|v| v.as_str()),
        Some("pausedDL")
    );

    probe.set_available_bytes(&arr_save, 2_500);
    let _ = server.runtime().evaluate_lifecycle_once(&probe).await;
    let resumed_arr: Vec<serde_json::Value> = must(
        must(
            lan_anon
                .raw_request(
                    "GET",
                    &format!("/api/v2/torrents/info?hashes={hash_a}"),
                    &[("Cookie", sid_cookie.as_str())],
                    None,
                )
                .await,
            "qbt resumed check",
        )
        .json(),
        "resumed json",
    );
    assert_eq!(
        resumed_arr
            .first()
            .and_then(|v| v.get("state"))
            .and_then(|v| v.as_str()),
        Some("stalledDL")
    );

    // Clean up Torrent A and B so cluster delete tests start cleanly.
    must(admin.remove_torrent(view_a.id, false).await, "rm A");
    must(admin.remove_torrent(view_b.id, false).await, "rm B");

    // 5. Hardlink & same-path cluster delete guard on `/api/v2/torrents/delete`.
    let cross_payload = vec![0x5A_u8; 8_192];
    must(
        std::fs::write(sonarr_dir.join("Cross.mkv"), &cross_payload),
        "write sonarr Cross.mkv",
    );
    must(
        hardlink_confined_file(&sonarr_dir, "Cross.mkv", &cross_dir, "Cross.mkv"),
        "hardlink Cross.mkv",
    );
    must(
        std::fs::write(shared_dir.join("InPlace.mkv"), b"inplace-shared"),
        "write InPlace.mkv",
    );
    must(
        std::fs::write(solo_dir.join("Solo.mkv"), b"solo-file"),
        "write Solo.mkv",
    );

    let (c1_bytes, hash_c1) = build_torrent_with_trackers(
        &tmp.path,
        "c1",
        "Cross.mkv",
        &cross_payload,
        "SRC1",
        vec![vec!["https://c1.example/announce".to_owned()]],
    );
    let (c2_bytes, hash_c2) = build_torrent_with_trackers(
        &tmp.path,
        "c2",
        "Cross.mkv",
        &cross_payload,
        "SRC2",
        vec![vec!["https://c2.example/announce".to_owned()]],
    );
    let (s1_bytes, hash_s1) = build_torrent_with_trackers(
        &tmp.path,
        "s1",
        "InPlace.mkv",
        b"inplace-shared",
        "SAME1",
        vec![vec!["https://s1.example/announce".to_owned()]],
    );
    let (s2_bytes, hash_s2) = build_torrent_with_trackers(
        &tmp.path,
        "s2",
        "InPlace.mkv",
        b"inplace-shared",
        "SAME2",
        vec![vec!["https://s2.example/announce".to_owned()]],
    );
    let (solo_bytes, hash_solo) = build_torrent_with_trackers(
        &tmp.path,
        "solo",
        "Solo.mkv",
        b"solo-file",
        "SOLO",
        vec![vec!["https://solo.example/announce".to_owned()]],
    );

    for (bytes, dir) in [
        (&c1_bytes, &sonarr_dir),
        (&c2_bytes, &cross_dir),
        (&s1_bytes, &shared_dir),
        (&s2_bytes, &shared_dir),
        (&solo_bytes, &solo_dir),
    ] {
        let _ = must(
            admin
                .add_torrent(&AddTorrentRequest {
                    id: None,
                    magnet: None,
                    torrent_base64: Some(STANDARD.encode(bytes)),
                    save_path: dir.to_string_lossy().into_owned(),
                    sequential: None,
                    paused: Some(true),
                    pause_on_metadata: None,
                    initial_peers: Vec::new(),
                })
                .await,
            "add cluster torrent",
        );
    }

    // A) deleteFiles=true without deleteMode on hardlink cluster -> 409 Conflict!
    let c1_conflict = must(
        lan_anon
            .raw_request(
                "POST",
                "/api/v2/torrents/delete",
                &[
                    ("Cookie", sid_cookie.as_str()),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                Some(format!("hashes={hash_c1}&deleteFiles=true").as_bytes()),
            )
            .await,
        "qbt delete c1 conflict",
    );
    assert_eq!(c1_conflict.status, 409);
    let conflict_body: LinkedClusterConflictResponse =
        must(serde_json::from_slice(&c1_conflict.body), "decode 409");
    assert_eq!(conflict_body.code, "linked_cluster_conflict");
    assert_eq!(conflict_body.siblings.len(), 1);
    assert_eq!(
        must(query_file_identity(&sonarr_dir, "Cross.mkv"), "id c1").link_count,
        2
    );

    // B) deleteFiles=true without deleteMode on same-path cluster -> 409 Conflict!
    let s1_conflict = must(
        lan_anon
            .raw_request(
                "POST",
                "/api/v2/torrents/delete",
                &[
                    ("Cookie", sid_cookie.as_str()),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                Some(format!("hashes={hash_s1}&deleteFiles=true").as_bytes()),
            )
            .await,
        "qbt delete s1 conflict",
    );
    assert_eq!(s1_conflict.status, 409);
    assert!(shared_dir.join("InPlace.mkv").exists());

    // C) Multi-hash atomic pre-check: Solo|ClusterA must return 409 AND leave Solo intact!
    let multi_conflict = must(
        lan_anon
            .raw_request(
                "POST",
                "/api/v2/torrents/delete",
                &[
                    ("Cookie", sid_cookie.as_str()),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                Some(format!("hashes={hash_solo}|{hash_c1}&deleteFiles=true").as_bytes()),
            )
            .await,
        "qbt multi-hash conflict",
    );
    assert_eq!(multi_conflict.status, 409);
    assert!(solo_dir.join("Solo.mkv").exists());

    // D) ArrAutomation cannot pass deleteMode=delete_entire_cluster (403) or deleteMode with deleteFiles=false (400).
    let entire_denied = must(
        lan_anon
            .raw_request(
                "POST",
                "/api/v2/torrents/delete",
                &[
                    ("Cookie", sid_cookie.as_str()),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                Some(
                    format!("hashes={hash_c1}&deleteFiles=true&deleteMode=delete_entire_cluster")
                        .as_bytes(),
                ),
            )
            .await,
        "qbt delete_entire_cluster denied",
    );
    assert_eq!(entire_denied.status, 403);

    let mode_without_files = must(
        lan_anon
            .raw_request(
                "POST",
                "/api/v2/torrents/delete",
                &[
                    ("Cookie", sid_cookie.as_str()),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                Some(
                    format!("hashes={hash_c1}&deleteFiles=false&deleteMode=unlink_torrent_only")
                        .as_bytes(),
                ),
            )
            .await,
        "qbt deleteMode without deleteFiles",
    );
    assert_eq!(mode_without_files.status, 400);

    // E) Explicit deleteMode=unlink_torrent_only unlinks C1 only, preserving C2's hardlink!
    let c1_unlink = must(
        lan_anon
            .raw_request(
                "POST",
                "/api/v2/torrents/delete",
                &[
                    ("Cookie", sid_cookie.as_str()),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                Some(
                    format!("hashes={hash_c1}&deleteFiles=true&deleteMode=unlink_torrent_only")
                        .as_bytes(),
                ),
            )
            .await,
        "qbt unlink c1",
    );
    assert_eq!(c1_unlink.status, 200);
    assert!(!sonarr_dir.join("Cross.mkv").exists());
    assert!(cross_dir.join("Cross.mkv").exists());
    assert_eq!(
        must(query_file_identity(&cross_dir, "Cross.mkv"), "id c2 after").link_count,
        1
    );

    // F) Explicit deleteMode=unlink_torrent_only on same-path S1 preserves InPlace.mkv for S2!
    let s1_unlink = must(
        lan_anon
            .raw_request(
                "POST",
                "/api/v2/torrents/delete",
                &[
                    ("Cookie", sid_cookie.as_str()),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                Some(
                    format!("hashes={hash_s1}&deleteFiles=true&deleteMode=unlink_torrent_only")
                        .as_bytes(),
                ),
            )
            .await,
        "qbt unlink s1",
    );
    assert_eq!(s1_unlink.status, 200);
    assert!(shared_dir.join("InPlace.mkv").exists());

    // G) Metadata-only delete (deleteFiles=false) on C2 preserves disk file; Solo deleteFiles=true removes Solo.mkv.
    let c2_meta_del = must(
        lan_anon
            .raw_request(
                "POST",
                "/api/v2/torrents/delete",
                &[
                    ("Cookie", sid_cookie.as_str()),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                Some(format!("hashes={hash_c2}&deleteFiles=false").as_bytes()),
            )
            .await,
        "qbt meta delete c2",
    );
    assert_eq!(c2_meta_del.status, 200);
    assert!(cross_dir.join("Cross.mkv").exists());

    let solo_del = must(
        lan_anon
            .raw_request(
                "POST",
                "/api/v2/torrents/delete",
                &[
                    ("Cookie", sid_cookie.as_str()),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                Some(format!("hashes={hash_solo}&deleteFiles=true").as_bytes()),
            )
            .await,
        "qbt delete solo",
    );
    assert_eq!(solo_del.status, 200);
    let mut solo_gone = false;
    for _ in 0..50 {
        if !solo_dir.join("Solo.mkv").exists() {
            solo_gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(solo_gone, "Solo.mkv must be deleted after solo remove");

    let remain = must(admin.list_torrents("").await, "list remaining");
    assert_eq!(remain.items.len(), 1);
    assert_eq!(
        remain.items.first().map(|v| v.info_hash_v1.as_str()),
        Some(hash_s2.as_str())
    );

    if let Some(task) = trk_task {
        task.abort();
    }
    server.shutdown().await;
    session.shutdown().await;
}

#[tokio::test]
async fn unified_six_scope_rbac_matrix_proves_zero_privilege_escapes() {
    let tmp = TempDirGuard::new("rbac");
    let ipc_dir = tmp.path.join("ipc");
    let approved = tmp.path.join("approved");
    let outside = tmp.path.join("outside");
    let root_a = approved.join("a");
    let root_b = approved.join("b");
    let reloc_dst = approved.join("relocated");
    let watch_in = approved.join("watch_in");
    let watch_out = outside.join("watch_out");
    for d in [
        &ipc_dir, &approved, &outside, &root_a, &root_b, &watch_in, &watch_out,
    ] {
        must(std::fs::create_dir_all(d), "mkdir");
    }

    let (server, session, auth, _clock, ipc, lan_addr_opt, pinned_opt, client_tr, _) =
        start_exit_gate_server(&ipc_dir, vec![approved.clone()], true, 0x4602_1001, None).await;
    let lan_addr = match lan_addr_opt {
        Some(a) => a,
        None => panic!("expected LAN addr"),
    };
    let pinned = match pinned_opt {
        Some(p) => p,
        None => panic!("expected pinned TLS"),
    };

    let admin_cred = must(auth.mint_credential(RbacScope::Admin, false, None), "admin");
    let admin_cookie = must(
        auth.mint_credential(RbacScope::Admin, true, None),
        "admin cookie",
    );
    let desktop_cred = must(
        auth.mint_credential(RbacScope::DesktopUi, false, None),
        "desktop",
    );
    let remote_cred = must(
        auth.mint_credential(RbacScope::StandardRemote, false, None),
        "remote",
    );
    let arr_cred = must(
        auth.mint_credential(RbacScope::ArrAutomation, false, None),
        "arr",
    );
    let ro_cred = must(auth.mint_credential(RbacScope::ReadOnly, false, None), "ro");
    let stream_cred = must(
        auth.mint_credential(RbacScope::StreamOnly, false, None),
        "stream",
    );

    let mk = |tok: &str| ControlClient::for_local_ipc(ipc.clone()).with_bearer_token(tok);
    let admin = mk(&admin_cred.raw_token);
    let desktop = mk(&desktop_cred.raw_token);
    let remote = mk(&remote_cred.raw_token);
    let arr = mk(&arr_cred.raw_token);
    let ro = mk(&ro_cred.raw_token);
    let stream = mk(&stream_cred.raw_token);

    let all_scopes: Vec<(RbacScope, &ControlClient)> = vec![
        (RbacScope::ReadOnly, &ro),
        (RbacScope::StreamOnly, &stream),
        (RbacScope::StandardRemote, &remote),
        (RbacScope::ArrAutomation, &arr),
        (RbacScope::DesktopUi, &desktop),
        (RbacScope::Admin, &admin),
    ];
    let non_admin_scopes: Vec<(RbacScope, &ControlClient)> = vec![
        (RbacScope::ReadOnly, &ro),
        (RbacScope::StreamOnly, &stream),
        (RbacScope::StandardRemote, &remote),
        (RbacScope::ArrAutomation, &arr),
        (RbacScope::DesktopUi, &desktop),
    ];

    let (t_ok, t_c1, t_out, approved_src, outside_src, imp_desktop_bytes, imp_admin_bytes) =
        Box::pin(seed_rbac_fixtures(
            &tmp.path, &approved, &outside, &root_a, &root_b, &admin,
        ))
        .await;

    Box::pin(assert_rbac_v2_and_admin_only(
        &all_scopes,
        &non_admin_scopes,
        &admin,
        &admin_cred.raw_token,
        &admin_cookie.raw_token,
        lan_addr,
        pinned,
        client_tr,
        t_ok,
    ))
    .await;

    Box::pin(assert_rbac_creator_importer_trackers_lifecycle(
        &all_scopes,
        &approved_src,
        &outside_src,
        &approved,
        &outside,
        &imp_desktop_bytes,
        &imp_admin_bytes,
        t_ok,
    ))
    .await;

    Box::pin(assert_rbac_clusters_system_and_automation(
        &all_scopes,
        &non_admin_scopes,
        &admin,
        &desktop,
        &remote,
        &arr,
        &ro,
        &stream,
        &approved,
        &outside,
        &reloc_dst,
        &watch_in,
        &watch_out,
        t_c1,
        t_out,
    ))
    .await;

    server.shutdown().await;
    session.shutdown().await;
}

async fn seed_rbac_fixtures(
    tmp_root: &Path,
    approved: &Path,
    outside: &Path,
    root_a: &Path,
    root_b: &Path,
    admin: &ControlClient,
) -> (u64, u64, u64, PathBuf, PathBuf, Vec<u8>, Vec<u8>) {
    let ok_secret = "RBAC_PASSKEY_SECRET_111";
    let (t_ok_bytes, _) = build_torrent_with_trackers(
        tmp_root,
        "tok",
        "Movie.mkv",
        &vec![0x31_u8; 32_768],
        "TOK",
        vec![vec![format!(
            "https://trk.example/announce?passkey={ok_secret}"
        )]],
    );
    must(
        std::fs::write(approved.join("Movie.mkv"), vec![0x31_u8; 32_768]),
        "write Movie.mkv",
    );
    let t_ok = must(
        admin
            .add_torrent(&AddTorrentRequest {
                id: None,
                magnet: None,
                torrent_base64: Some(STANDARD.encode(&t_ok_bytes)),
                save_path: approved.to_string_lossy().into_owned(),
                sequential: None,
                paused: Some(true),
                pause_on_metadata: None,
                initial_peers: Vec::new(),
            })
            .await,
        "add t_ok",
    )
    .id;

    let cl_payload = vec![0x44_u8; 8_192];
    must(
        std::fs::write(root_a.join("Cluster.mkv"), &cl_payload),
        "write cluster a",
    );
    must(
        hardlink_confined_file(root_a, "Cluster.mkv", root_b, "Cluster.mkv"),
        "hardlink cluster b",
    );
    let (c1_bytes, _) = build_torrent_with_trackers(
        tmp_root,
        "rc1",
        "Cluster.mkv",
        &cl_payload,
        "RC1",
        vec![vec!["https://c1.example/announce".to_owned()]],
    );
    let (c2_bytes, _) = build_torrent_with_trackers(
        tmp_root,
        "rc2",
        "Cluster.mkv",
        &cl_payload,
        "RC2",
        vec![vec!["https://c2.example/announce".to_owned()]],
    );
    let t_c1 = must(
        admin
            .add_torrent(&AddTorrentRequest {
                id: None,
                magnet: None,
                torrent_base64: Some(STANDARD.encode(&c1_bytes)),
                save_path: root_a.to_string_lossy().into_owned(),
                sequential: None,
                paused: Some(true),
                pause_on_metadata: None,
                initial_peers: Vec::new(),
            })
            .await,
        "add t_c1",
    )
    .id;
    let _t_c2 = must(
        admin
            .add_torrent(&AddTorrentRequest {
                id: None,
                magnet: None,
                torrent_base64: Some(STANDARD.encode(&c2_bytes)),
                save_path: root_b.to_string_lossy().into_owned(),
                sequential: None,
                paused: Some(true),
                pause_on_metadata: None,
                initial_peers: Vec::new(),
            })
            .await,
        "add t_c2",
    )
    .id;

    let (t_out_bytes, _) = build_torrent_with_trackers(
        tmp_root,
        "tout",
        "PrivateAdmin.mkv",
        b"admin-only",
        "OUT",
        vec![vec!["https://out.example/announce".to_owned()]],
    );
    let t_out = must(
        admin
            .add_torrent(&AddTorrentRequest {
                id: None,
                magnet: None,
                torrent_base64: Some(STANDARD.encode(&t_out_bytes)),
                save_path: outside.to_string_lossy().into_owned(),
                sequential: None,
                paused: Some(true),
                pause_on_metadata: None,
                initial_peers: Vec::new(),
            })
            .await,
        "add t_out",
    )
    .id;

    let approved_src = approved.join("seed_src.bin");
    let outside_src = outside.join("outside_src.bin");
    must(
        std::fs::write(&approved_src, vec![0x71_u8; 20_000]),
        "src in",
    );
    must(
        std::fs::write(&outside_src, vec![0x72_u8; 20_000]),
        "src out",
    );
    let (imp_desktop_bytes, _) = build_torrent_with_trackers(
        tmp_root,
        "impd",
        "ImpDesktop.bin",
        b"imp-desktop",
        "IMPD",
        vec![vec!["https://impd.example/announce".to_owned()]],
    );
    let (imp_admin_bytes, _) = build_torrent_with_trackers(
        tmp_root,
        "impa",
        "ImpAdmin.bin",
        b"imp-admin",
        "IMPA",
        vec![vec!["https://impa.example/announce".to_owned()]],
    );
    (
        t_ok,
        t_c1,
        t_out,
        approved_src,
        outside_src,
        imp_desktop_bytes,
        imp_admin_bytes,
    )
}

#[allow(clippy::too_many_arguments)]
async fn assert_rbac_v2_and_admin_only(
    all_scopes: &[(RbacScope, &ControlClient)],
    non_admin_scopes: &[(RbacScope, &ControlClient)],
    admin: &ControlClient,
    admin_raw_token: &str,
    admin_cookie_token: &str,
    lan_addr: SocketAddr,
    pinned: StrictTlsConfig,
    client_tr: Arc<dyn NetTransport>,
    t_ok: u64,
) {
    for &(scope, cli) in all_scopes {
        let info = must(
            cli.raw_request("GET", "/api/v2/torrents/info", &[], None)
                .await,
            "v2 info",
        );
        let cat = must(
            cli.raw_request(
                "POST",
                "/api/v2/torrents/createCategory",
                &[("Content-Type", "application/x-www-form-urlencoded")],
                Some(b"category=rbac-cat&savePath="),
            )
            .await,
            "v2 createCategory",
        );
        if matches!(scope, RbacScope::ArrAutomation | RbacScope::Admin) {
            assert_eq!(
                info.status, 200,
                "{scope:?} should access /api/v2/torrents/info"
            );
            assert_eq!(
                cat.status, 200,
                "{scope:?} should access /api/v2/torrents/createCategory"
            );
        } else {
            assert_eq!(
                info.status, 403,
                "{scope:?} must get 403 on /api/v2/torrents/info"
            );
            assert_eq!(
                cat.status, 403,
                "{scope:?} must get 403 on /api/v2/torrents/createCategory"
            );
        }
    }

    let lan_anon =
        ControlClient::for_lan_https(client_tr, lan_addr, lan_addr.ip().to_string(), pinned)
            .with_host_header(format!("{lan_addr}"));
    let admin_bt_on_v2 = must(
        lan_anon
            .raw_request(
                "GET",
                "/api/v2/torrents/info",
                &[("Cookie", &format!("bt_session={admin_cookie_token}"))],
                None,
            )
            .await,
        "bt_session on v2",
    );
    assert_eq!(admin_bt_on_v2.status, 403);
    let admin_sid_on_v2 = must(
        lan_anon
            .raw_request(
                "GET",
                "/api/v2/torrents/info",
                &[("Cookie", &format!("SID={admin_raw_token}"))],
                None,
            )
            .await,
        "admin SID on v2",
    );
    assert_eq!(admin_sid_on_v2.status, 403);

    let wh_body = must(
        serde_json::to_vec(&vec![WebhookConfig {
            name: "wh-rbac".to_owned(),
            template: WebhookTemplate::GenericJson,
            url: "https://hook.example/notify".to_owned(),
            route: WebhookRouteMode::Compartment,
            events: vec![HookEvent::TorrentCompleted],
            secret_vault_key: None,
            plex_section_id: None,
            enabled: true,
            timeout_ms: 2_000,
        }]),
        "encode webhook",
    );
    let admin_only_routes: Vec<(&str, String, Option<Vec<u8>>)> = vec![
        ("GET", "/api/v1/automation/webhooks".to_owned(), None),
        (
            "PUT",
            "/api/v1/automation/webhooks".to_owned(),
            Some(wh_body),
        ),
        (
            "POST",
            "/api/v1/automation/webhooks/test".to_owned(),
            Some(br#"{"name":"missing"}"#.to_vec()),
        ),
        ("GET", "/api/v1/automation/hooks".to_owned(), None),
        (
            "PUT",
            "/api/v1/automation/hooks".to_owned(),
            Some(b"[]".to_vec()),
        ),
        (
            "PUT",
            "/api/v1/admin/hooks".to_owned(),
            Some(b"{}".to_vec()),
        ),
        ("GET", "/api/v1/admin/secrets".to_owned(), None),
        (
            "PUT",
            "/api/v1/admin/secrets".to_owned(),
            Some(br#"{"key":"rbac_k","value":"rbac_v"}"#.to_vec()),
        ),
        (
            "POST",
            "/api/v1/admin/secrets".to_owned(),
            Some(br#"{"key":"rbac_k2","value":"rbac_v2"}"#.to_vec()),
        ),
        ("GET", "/api/v1/auth/tokens".to_owned(), None),
        (
            "POST",
            "/api/v1/auth/tokens".to_owned(),
            Some(br#"{"scope":"ReadOnly"}"#.to_vec()),
        ),
        ("DELETE", "/api/v1/auth/tokens/nonexistent".to_owned(), None),
        (
            "POST",
            format!("/api/v1/torrents/{t_ok}/quarantine/release"),
            Some(b"{}".to_vec()),
        ),
        (
            "POST",
            format!("/api/v1/torrents/{t_ok}/scan/0"),
            Some(b"{}".to_vec()),
        ),
    ];
    for &(scope, cli) in non_admin_scopes {
        for (method, path, body) in &admin_only_routes {
            let resp = must(
                cli.raw_request(method, path, &[], body.as_deref()).await,
                path,
            );
            assert_eq!(
                resp.status, 403,
                "{scope:?} must get 403 on {method} {path}, got {}",
                resp.status
            );
        }
    }

    assert_eq!(
        must(
            admin
                .raw_request("GET", "/api/v1/automation/webhooks", &[], None)
                .await,
            "admin get webhooks"
        )
        .status,
        200
    );
    let sec_get = must(
        admin
            .raw_request("GET", "/api/v1/admin/secrets", &[], None)
            .await,
        "admin get secrets",
    );
    assert_eq!(sec_get.status, 200);
    assert!(String::from_utf8_lossy(&sec_get.body).contains(r#""write_only":true"#));
    let sec_put = must(
        admin
            .raw_request(
                "PUT",
                "/api/v1/admin/secrets",
                &[],
                Some(br#"{"key":"rbac_k","value":"rbac_v"}"#),
            )
            .await,
        "admin put secrets",
    );
    assert_eq!(sec_put.status, 200);
    let sec_reserved = must(
        admin
            .raw_request(
                "POST",
                "/api/v1/admin/secrets",
                &[],
                Some(br#"{"key":"torrent_trackers:1","value":"x"}"#),
            )
            .await,
        "admin reserved secret prefix",
    );
    assert_eq!(sec_reserved.status, 400);
    let minted = must(
        admin.mint_token(RbacScope::ReadOnly, None, false).await,
        "mint",
    );
    assert_eq!(
        must(
            admin
                .raw_request(
                    "DELETE",
                    &format!("/api/v1/auth/tokens/{}", minted.token_id),
                    &[],
                    None
                )
                .await,
            "delete token"
        )
        .status,
        200
    );
}

#[allow(clippy::too_many_arguments)]
async fn assert_rbac_creator_importer_trackers_lifecycle(
    all_scopes: &[(RbacScope, &ControlClient)],
    approved_src: &Path,
    outside_src: &Path,
    approved: &Path,
    outside: &Path,
    imp_desktop_bytes: &[u8],
    imp_admin_bytes: &[u8],
    t_ok: u64,
) {
    let ok_secret = "RBAC_PASSKEY_SECRET_111";
    let create_in = CreateTorrentRequest {
        source_path: approved_src.to_string_lossy().into_owned(),
        piece_length: Some(16_384),
        deterministic: true,
        ..CreateTorrentRequest::default()
    };
    let create_out = CreateTorrentRequest {
        source_path: outside_src.to_string_lossy().into_owned(),
        piece_length: Some(16_384),
        deterministic: true,
        ..CreateTorrentRequest::default()
    };
    for &(scope, cli) in all_scopes {
        let r_in = must(
            cli.request_json("POST", "/api/v1/torrents/create", &create_in)
                .await,
            "create in",
        );
        if matches!(
            scope,
            RbacScope::StandardRemote | RbacScope::DesktopUi | RbacScope::Admin
        ) {
            assert_eq!(r_in.status, 200, "{scope:?} create in approved");
        } else {
            assert_eq!(r_in.status, 403, "{scope:?} denied create");
        }
        let r_out = must(
            cli.request_json("POST", "/api/v1/torrents/create", &create_out)
                .await,
            "create out",
        );
        let expected_out = if scope == RbacScope::Admin { 200 } else { 403 };
        assert_eq!(r_out.status, expected_out, "{scope:?} create outside");
    }

    let imp_in_req = ImportTorrentRequest {
        torrent_base64: STANDARD.encode(imp_desktop_bytes),
        save_path: approved.to_string_lossy().into_owned(),
        paused: true,
        ..ImportTorrentRequest::default()
    };
    let imp_out_req = ImportTorrentRequest {
        torrent_base64: STANDARD.encode(imp_admin_bytes),
        save_path: outside.to_string_lossy().into_owned(),
        paused: true,
        ..ImportTorrentRequest::default()
    };
    for &(scope, cli) in all_scopes {
        let r_in = must(
            cli.request_json("POST", "/api/v1/torrents/import", &imp_in_req)
                .await,
            "import in",
        );
        if matches!(scope, RbacScope::DesktopUi | RbacScope::Admin) {
            assert!(
                matches!(r_in.status, 200 | 201),
                "{scope:?} import in approved"
            );
        } else {
            assert_eq!(r_in.status, 403, "{scope:?} import denied");
        }
        let r_out = must(
            cli.request_json("POST", "/api/v1/torrents/import", &imp_out_req)
                .await,
            "import out",
        );
        let expected_out = if scope == RbacScope::Admin { 201 } else { 403 };
        assert_eq!(r_out.status, expected_out, "{scope:?} import outside");
    }

    let batch_req = TrackerBatchEditRequest {
        torrent_ids: vec![t_ok],
        domain_filter: None,
        unregistered_only: false,
        dry_run: true,
        operation: TrackerBatchOperation::SwapDomain {
            from_domain: "trk.example".to_owned(),
            to_domain: "trk2.example".to_owned(),
        },
    };
    for &(scope, cli) in all_scopes {
        let sum = must(
            cli.raw_request("GET", "/api/v1/trackers/summary", &[], None)
                .await,
            "summary",
        );
        let pols = must(
            cli.raw_request("GET", "/api/v1/trackers/policies", &[], None)
                .await,
            "policies",
        );
        let trk = must(
            cli.raw_request(
                "GET",
                &format!("/api/v1/torrents/{t_ok}/trackers"),
                &[],
                None,
            )
            .await,
            "torrent trackers",
        );
        if scope == RbacScope::StreamOnly {
            assert_eq!(sum.status, 403);
            assert_eq!(pols.status, 403);
            assert_eq!(
                trk.status, 403,
                "StreamOnly must get 403 on /torrents/id/trackers"
            );
        } else {
            assert_eq!(sum.status, 200, "{scope:?} tracker summary");
            assert_eq!(pols.status, 200, "{scope:?} tracker policies");
            assert_eq!(trk.status, 200, "{scope:?} torrent trackers");
            let txt = String::from_utf8_lossy(&trk.body);
            assert!(!txt.contains(ok_secret));
            assert!(txt.contains("<redacted>"));
        }

        let batch = must(
            cli.request_json("POST", "/api/v1/trackers/batch-edit", &batch_req)
                .await,
            "batch-edit",
        );
        let put_pol = must(
            cli.request_json(
                "PUT",
                "/api/v1/trackers/policies",
                &TrackerPoliciesPutRequest::default(),
            )
            .await,
            "put policies",
        );
        if matches!(scope, RbacScope::DesktopUi | RbacScope::Admin) {
            assert_eq!(batch.status, 200, "{scope:?} batch-edit");
            assert_eq!(put_pol.status, 200, "{scope:?} put policies");
        } else {
            assert_eq!(batch.status, 403, "{scope:?} denied batch-edit");
            assert_eq!(put_pol.status, 403, "{scope:?} denied put policies");
        }
    }

    for &(scope, cli) in all_scopes {
        let lc_get = must(
            cli.raw_request("GET", "/api/v1/automation/lifecycle", &[], None)
                .await,
            "lc get",
        );
        let lc_put = must(
            cli.request_json(
                "PUT",
                "/api/v1/automation/lifecycle",
                &LifecycleConfig::default(),
            )
            .await,
            "lc put",
        );
        let orp_scan = must(
            cli.request_json(
                "POST",
                "/api/v1/automation/orphans/scan",
                &OrphanScanRequest::default(),
            )
            .await,
            "orphan scan",
        );
        let orp_sweep = must(
            cli.request_json(
                "POST",
                "/api/v1/automation/orphans/sweep",
                &OrphanSweepRequest {
                    mode: OrphanSweepMode::MoveToQuarantine,
                    confirmation_token: "bad".to_owned(),
                    max_depth: None,
                    max_entries: None,
                },
            )
            .await,
            "orphan sweep",
        );
        if matches!(scope, RbacScope::DesktopUi | RbacScope::Admin) {
            assert_eq!(lc_get.status, 200);
            assert_eq!(lc_put.status, 200);
            assert_eq!(orp_scan.status, 200);
            assert_eq!(orp_sweep.status, 409);
        } else {
            assert_eq!(lc_get.status, 403);
            assert_eq!(lc_put.status, 403);
            assert_eq!(orp_scan.status, 403);
            assert_eq!(orp_sweep.status, 403);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn assert_rbac_clusters_system_and_automation(
    all_scopes: &[(RbacScope, &ControlClient)],
    non_admin_scopes: &[(RbacScope, &ControlClient)],
    admin: &ControlClient,
    desktop: &ControlClient,
    remote: &ControlClient,
    arr: &ControlClient,
    ro: &ControlClient,
    stream: &ControlClient,
    approved: &Path,
    outside: &Path,
    reloc_dst: &Path,
    watch_in: &Path,
    watch_out: &Path,
    t_c1: u64,
    t_out: u64,
) {
    for &(scope, cli) in all_scopes {
        let insp = must(
            cli.raw_request(
                "GET",
                &format!("/api/v1/torrents/{t_c1}/cluster"),
                &[],
                None,
            )
            .await,
            "cluster inspect",
        );
        if matches!(scope, RbacScope::ReadOnly | RbacScope::StreamOnly) {
            assert_eq!(insp.status, 403, "{scope:?} cluster inspect");
        } else {
            assert_eq!(insp.status, 200, "{scope:?} cluster inspect");
        }
    }
    for (scope, cli) in [
        (RbacScope::ReadOnly, ro),
        (RbacScope::StreamOnly, stream),
        (RbacScope::StandardRemote, remote),
        (RbacScope::ArrAutomation, arr),
    ] {
        let rel = must(
            cli.request_json(
                "POST",
                &format!("/api/v1/torrents/{t_c1}/cluster/relocate"),
                &ClusterRelocateRequest {
                    dest: reloc_dst.to_string_lossy().into_owned(),
                    force_cross_volume_copy: false,
                },
            )
            .await,
            "denied relocate",
        );
        assert_eq!(rel.status, 403, "{scope:?} cluster relocate");

        let del_cl = must(
            cli.raw_request(
                "DELETE",
                &format!(
                    "/api/v1/torrents/{t_c1}?delete_files=true&delete_mode=delete_entire_cluster"
                ),
                &[],
                None,
            )
            .await,
            "denied delete cluster",
        );
        assert_eq!(del_cl.status, 403, "{scope:?} delete_entire_cluster");
    }
    for &(scope, cli) in non_admin_scopes {
        let del_out = must(
            cli.raw_request(
                "DELETE",
                &format!("/api/v1/torrents/{t_out}?delete_files=true"),
                &[],
                None,
            )
            .await,
            "delete outside torrent",
        );
        assert_eq!(del_out.status, 403, "{scope:?} delete out-of-root torrent");
    }
    let reloc_out_desktop = must(
        desktop
            .request_json(
                "POST",
                &format!("/api/v1/torrents/{t_c1}/cluster/relocate"),
                &ClusterRelocateRequest {
                    dest: outside.to_string_lossy().into_owned(),
                    force_cross_volume_copy: false,
                },
            )
            .await,
        "desktop relocate outside",
    );
    assert_eq!(reloc_out_desktop.status, 400);
    let reloc_ok_desktop = must(
        desktop
            .relocate_torrent_cluster(
                t_c1,
                &ClusterRelocateRequest {
                    dest: reloc_dst.to_string_lossy().into_owned(),
                    force_cross_volume_copy: false,
                },
            )
            .await,
        "desktop relocate approved",
    );
    assert_eq!(reloc_ok_desktop.outcome.moved_members.len(), 2);
    let del_cl_admin = must(
        admin
            .remove_torrent_with_mode(t_c1, true, Some(ClusterDeleteMode::DeleteEntireCluster))
            .await,
        "admin delete_entire_cluster",
    );
    assert_eq!(del_cl_admin.removed_ids.len(), 2);

    for &(scope, cli) in all_scopes {
        let st = must(
            cli.raw_request("GET", "/api/v1/status", &[], None).await,
            "status",
        );
        let diag = must(
            cli.raw_request("GET", "/api/v1/diagnostics", &[], None)
                .await,
            "diagnostics",
        );
        if scope == RbacScope::StreamOnly {
            assert_eq!(st.status, 403);
        } else {
            assert_eq!(st.status, 200);
            let parsed: bt_api::StatusResponse = must(st.json(), "decode status");
            if matches!(scope, RbacScope::ReadOnly | RbacScope::ArrAutomation) {
                assert!(parsed.sandbox_tiers.is_none());
                assert!(
                    parsed
                        .privacy_health
                        .as_ref()
                        .and_then(|p| p.bound_interface.as_ref())
                        .is_none()
                );
            }
        }
        if matches!(scope, RbacScope::DesktopUi | RbacScope::Admin) {
            assert_eq!(diag.status, 200);
        } else {
            assert_eq!(diag.status, 403);
        }
    }

    for &(scope, cli) in all_scopes {
        for (method, path, body) in [
            ("GET", "/api/v1/system/updates", None),
            (
                "PUT",
                "/api/v1/system/updates/config",
                Some(br#"{"auto_check_enabled":false}"#.as_slice()),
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
            if matches!(scope, RbacScope::DesktopUi | RbacScope::Admin) {
                assert_ne!(r.status, 403, "{scope:?} authorized on {method} {path}");
            } else {
                assert_eq!(r.status, 403, "{scope:?} denied on {method} {path}");
            }
        }
    }
    let dsk_url = must(
        desktop
            .raw_request(
                "PUT",
                "/api/v1/system/updates/config",
                &[],
                Some(br#"{"manifest_url":"https://203.0.113.1/release-manifest.json"}"#),
            )
            .await,
        "desktop manifest_url",
    );
    assert_eq!(dsk_url.status, 403);

    for (scope, cli) in [
        (RbacScope::ReadOnly, ro),
        (RbacScope::StreamOnly, stream),
        (RbacScope::StandardRemote, remote),
        (RbacScope::ArrAutomation, arr),
    ] {
        let qr = must(
            cli.raw_request("POST", "/api/v1/auth/pair-qr", &[], Some(b"{}"))
                .await,
            "pair-qr denied",
        );
        assert_eq!(qr.status, 403, "{scope:?} pair-qr");
    }
    for denied_qr in [
        RbacScope::Admin,
        RbacScope::DesktopUi,
        RbacScope::ArrAutomation,
    ] {
        let resp = must(
            desktop
                .request_json(
                    "POST",
                    "/api/v1/auth/pair-qr",
                    &bt_api::CreatePairQrRequest {
                        scope: Some(denied_qr),
                    },
                )
                .await,
            "desktop pair-qr escalated",
        );
        assert_eq!(resp.status, 403, "DesktopUi must not mint {denied_qr:?} QR");
    }
    for allowed_qr in [
        RbacScope::ReadOnly,
        RbacScope::StreamOnly,
        RbacScope::StandardRemote,
    ] {
        let ticket = must(desktop.create_pair_qr(Some(allowed_qr)).await, "desktop qr");
        assert_eq!(ticket.scope, allowed_qr);
    }
    let admin_qr = must(
        admin.create_pair_qr(Some(RbacScope::ArrAutomation)).await,
        "admin qr",
    );
    assert_eq!(admin_qr.scope, RbacScope::ArrAutomation);

    let bad_cat_temp = must(
        desktop
            .request_json(
                "PUT",
                "/api/v1/automation/categories",
                &vec![CategoryConfig {
                    name: "badtemp".to_owned(),
                    save_path: approved.join("cat_ok").to_string_lossy().into_owned(),
                    temp_path: Some(outside.join("cat_temp_esc").to_string_lossy().into_owned()),
                }],
            )
            .await,
        "desktop bad category temp_path",
    );
    assert_eq!(bad_cat_temp.status, 403);

    let bad_watch_dir = must(
        desktop
            .request_json(
                "PUT",
                "/api/v1/automation/watch-folders",
                &vec![WatchFolderRule {
                    dir: watch_out.to_path_buf(),
                    default_save_path: approved.join("watch_dl").to_string_lossy().into_owned(),
                    category: None,
                    tags: Default::default(),
                    paused: false,
                    delete_after_add: false,
                    processed_suffix: ".added".to_owned(),
                    sequential: false,
                }],
            )
            .await,
        "desktop bad watch dir",
    );
    assert_eq!(bad_watch_dir.status, 403);

    let bad_rss_save = must(
        desktop
            .raw_request(
                "PUT",
                "/api/v1/automation/rss",
                &[],
                Some(&must(
                    serde_json::to_vec(&serde_json::json!({
                        "feeds": Vec::<RssFeedConfig>::new(),
                        "rules": vec![RssRule {
                            id: "r1".to_owned(),
                            name: "escape".to_owned(),
                            enabled: true,
                            feed_urls: Vec::new(),
                            must_contain: "1080p".to_owned(),
                            must_not_contain: String::new(),
                            use_regex: true,
                            ignore_case: true,
                            episode_filter: None,
                            save_path: Some(outside.join("rss_esc").to_string_lossy().into_owned()),
                            category: None,
                            tags: Default::default(),
                            add_paused: true,
                            auto_tmm: false,
                        }],
                    })),
                    "encode rss",
                )),
            )
            .await,
        "desktop bad rss save_path",
    );
    assert_eq!(bad_rss_save.status, 403);

    let ok_watch_dir = must(
        desktop
            .request_json(
                "PUT",
                "/api/v1/automation/watch-folders",
                &vec![WatchFolderRule {
                    dir: watch_in.to_path_buf(),
                    default_save_path: approved.join("watch_dl").to_string_lossy().into_owned(),
                    category: None,
                    tags: Default::default(),
                    paused: false,
                    delete_after_add: false,
                    processed_suffix: ".added".to_owned(),
                    sequential: false,
                }],
            )
            .await,
        "desktop approved watch dir",
    );
    assert_eq!(ok_watch_dir.status, 200);

    for &(scope, cli) in non_admin_scopes {
        let sd = must(
            cli.raw_request("POST", "/api/v1/admin/shutdown", &[], Some(b"{}"))
                .await,
            "denied shutdown",
        );
        assert_eq!(sd.status, 403, "{scope:?} shutdown");
    }
    let admin_sd = must(
        admin
            .raw_request("POST", "/api/v1/admin/shutdown", &[], Some(b"{}"))
            .await,
        "admin shutdown",
    );
    assert_eq!(admin_sd.status, 202);
}
