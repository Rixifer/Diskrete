//! End-to-end integration tests for `bt-app` (`diskreted` daemon + `diskrete-ctl` CLI):
//! - Single-instance `AdvisoryFileLock` contention enforcement
//! - End-to-end `diskreted` <-> `diskrete-ctl` commands (`status`, `add`, `list`, `pause`, `resume`, `recheck`,
//!   `stream-url`, `pair-qr`, `remove`, `shutdown`) over zero-TCP Local IPC (`0600` UDS / Pipe)
//! - Staged `<= 3s` graceful shutdown coordinator (`ShutdownReport::within_3s_budget`)

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_api::ControlClient;
use bt_app::{
    AppError, CliTargetOpts, DaemonConfig, DaemonInstance, build_client, execute_cli,
    parse_cli_args,
};
use bt_bencode::BencodeValue;
use bt_core::SwarmDisk;
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_net::{CompartmentPolicy, DnsPolicy, NetTransport, SimNetHarness, StrictTlsConfig};
use bt_sim::{Clock, SimClock, SimDisk, SimDiskConfig, SimRng, VirtualStorage};
use bt_state::{SqliteStateStore, StateStore, StateStoreConfig};
use bt_sys::{AdvisoryLockMode, LocalIpcEndpoint};
use sha1::{Digest as _, Sha1};

struct TempAppDir(PathBuf);

impl TempAppDir {
    fn new(tag: &str) -> Self {
        let mut raw = [0_u8; 4];
        let _ = getrandom::fill(&mut raw);
        let id = u32::from_le_bytes(raw);
        let dir = std::env::temp_dir().join(format!("bt_app_e2e_{tag}_{id:08x}"));
        let _ = std::fs::create_dir_all(&dir);
        Self(dir)
    }

    fn ipc_endpoint(&self, tag: &str) -> LocalIpcEndpoint {
        #[cfg(unix)]
        {
            let _ = tag;
            LocalIpcEndpoint::from_data_dir(&self.0)
        }
        #[cfg(windows)]
        {
            let mut raw = [0_u8; 4];
            let _ = getrandom::fill(&mut raw);
            let id = u32::from_le_bytes(raw);
            let name = format!(r"\\.\pipe\bt-app-{tag}-{id:08x}");
            LocalIpcEndpoint::from_raw(&name)
                .unwrap_or_else(|e| panic!("pipe endpoint failed: {e}"))
        }
    }
}

impl Drop for TempAppDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn empty_tls() -> StrictTlsConfig {
    StrictTlsConfig::with_custom_roots(std::iter::empty())
        .unwrap_or_else(|e| panic!("empty TLS init failed: {e}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn advisory_file_lock_single_instance_and_btctl_ipc_lifecycle() {
    let tmp = TempAppDir::new("e2e");
    let data_dir = tmp.0.join("daemon_data");
    let save_root = tmp.0.join("downloads");
    let _ = std::fs::create_dir_all(&save_root);
    let ipc_ep = tmp.ipc_endpoint("e2e");

    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0xB7A9_0001);
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 75));
    harness.add_interface("lan0", vec![lan_ip]);
    let transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    ));

    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0xB7A9_D15C);
    sim_disk.set_mounted(&save_root.to_string_lossy(), true);
    let disk_be = Arc::new(SimStorageBackend::new(sim_disk));
    let disk_engine = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        disk_be,
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let state: Arc<dyn StateStore> = Arc::new(
        SqliteStateStore::open(StateStoreConfig::new(data_dir.join("state.db")))
            .unwrap_or_else(|e| panic!("sqlite state open failed: {e}")),
    );

    let cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        approved_save_roots: vec![save_root.clone()],
        local_ipc: Some(ipc_ep.clone()),
        enable_tcp_listener: false,
        enable_utp: false,
        enable_dht: false,
        snapshot_tick_ms: 50,
        ..DaemonConfig::default()
    };

    let daemon1 = DaemonInstance::start_with_backends(
        cfg.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
        Arc::clone(&transport),
        Arc::clone(&disk_engine) as Arc<dyn SwarmDisk>,
        Arc::clone(&state),
        None,
    )
    .await
    .unwrap_or_else(|e| panic!("first daemon start failed: {e}"));

    // Zero localhost/LAN TCP ports in default local IPC mode!
    assert!(daemon1.lan_listen_addr().is_none());

    // Second instance pointing at the same `data_dir` MUST fail immediately on AdvisoryFileLock!
    let cfg_dup = DaemonConfig {
        local_ipc: Some(tmp.ipc_endpoint("dup")),
        ..cfg
    };
    let dup_res = DaemonInstance::start_with_backends(
        cfg_dup,
        Arc::clone(&clock) as Arc<dyn Clock>,
        transport,
        disk_engine as Arc<dyn SwarmDisk>,
        state,
        None,
    )
    .await;
    assert!(matches!(dup_res, Err(AppError::AlreadyRunning(_))));

    // Build a deterministic `.torrent` file on disk for `diskrete-ctl add --torrent`
    let mut payload = vec![0_u8; 32 * 1024];
    SimRng::fill_pattern_at(0xB7C7_0001, 0, &mut payload);
    let mut pieces = Vec::new();
    for ch in payload.chunks(16 * 1024) {
        pieces.extend_from_slice(&Sha1::digest(ch));
    }
    let info = BencodeValue::Dict(BTreeMap::from([
        (b"length".to_vec(), BencodeValue::Int(32_768)),
        (
            b"name".to_vec(),
            BencodeValue::Bytes(b"cli_movie.mkv".to_vec()),
        ),
        (b"piece length".to_vec(), BencodeValue::Int(16_384)),
        (b"pieces".to_vec(), BencodeValue::Bytes(pieces)),
    ]));
    let root = BencodeValue::Dict(BTreeMap::from([(b"info".to_vec(), info)]));
    let torrent_file = tmp.0.join("sample.torrent");
    std::fs::write(&torrent_file, bt_bencode::encode_value(&root))
        .unwrap_or_else(|e| panic!("write .torrent failed: {e}"));

    let client = build_client(&CliTargetOpts {
        ipc_endpoint: Some(ipc_ep.as_display_string()),
        ..CliTargetOpts::default()
    })
    .unwrap_or_else(|e| panic!("build_client failed: {e}"));

    // Exercise diskrete-ctl CLI parser + executor across full lifecycle!
    let run = |args: Vec<String>| async {
        let parsed = parse_cli_args(args).unwrap_or_else(|e| panic!("parse failed: {e}"));
        execute_cli(&client, &parsed.command)
            .await
            .unwrap_or_else(|e| panic!("exec failed: {e}"))
    };

    let status_out = run(vec!["status".to_owned()]).await;
    assert_eq!(
        status_out
            .json
            .get("stats")
            .and_then(|s| s.get("total_torrents"))
            .and_then(serde_json::Value::as_u64),
        Some(0)
    );

    let add_out = run(vec![
        "add".to_owned(),
        "--torrent".to_owned(),
        torrent_file.to_string_lossy().into_owned(),
        "--save-path".to_owned(),
        save_root.join("movie").to_string_lossy().into_owned(),
        "--sequential".to_owned(),
    ])
    .await;
    let tid = add_out
        .json
        .get("id")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(|| panic!("expected torrent id in add output"));

    let list_out = run(vec![
        "list".to_owned(),
        "--search".to_owned(),
        "cli_movie".to_owned(),
    ])
    .await;
    assert_eq!(
        list_out
            .json
            .get("total_matching")
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );

    let stream_out = run(vec!["stream-url".to_owned(), tid.to_string()]).await;
    assert_eq!(
        stream_out
            .json
            .get("stream_path")
            .and_then(serde_json::Value::as_str),
        Some(format!("/api/v1/torrents/{tid}/stream/0").as_str())
    );

    let _ = run(vec!["pause".to_owned(), tid.to_string()]).await;
    let _ = run(vec!["resume".to_owned(), tid.to_string()]).await;
    let _ = run(vec!["recheck".to_owned(), tid.to_string()]).await;
    let _ = run(vec!["remove".to_owned(), tid.to_string()]).await;

    // Trigger remote shutdown over Local IPC (`POST /api/v1/admin/shutdown`) and wait on
    // `run_until_shutdown`, asserting `<= 3s` shutdown budget + lock release!
    let shutdown_task = tokio::spawn(daemon1.run_until_shutdown());
    let _ = run(vec!["shutdown".to_owned()]).await;
    let report = shutdown_task
        .await
        .unwrap_or_else(|e| panic!("daemon shutdown panicked: {e}"));
    assert!(
        report.within_3s_budget,
        "daemon shutdown exceeded 3s: {} ms",
        report.elapsed_ms
    );

    // Ensure advisory lock was released and data_dir lock file can be acquired again!
    assert!(
        bt_sys::lock::AdvisoryFileLock::try_open_and_lock(
            data_dir.join("diskreted.lock"),
            AdvisoryLockMode::Exclusive,
        )
        .is_ok()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn btctl_pair_qr_and_btd_lan_https_end_to_end() {
    let tmp = TempAppDir::new("pair_qr");
    let data_dir = tmp.0.join("daemon_data");
    let save_root = tmp.0.join("downloads");
    let _ = std::fs::create_dir_all(&save_root);
    let ipc_ep = tmp.ipc_endpoint("pair_qr");

    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0xFA12_0002);
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 78));
    harness.add_interface("lan0", vec![lan_ip]);
    let transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    ));
    let sim_listener = harness
        .transport(
            CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "lan0",
            empty_tls(),
        )
        .listen_tcp_explicit(std::net::SocketAddr::new(lan_ip, 8449))
        .unwrap_or_else(|e| panic!("lan listen failed: {e}"));

    let disk_be = Arc::new(SimStorageBackend::new(SimDisk::new(
        SimDiskConfig::default(),
        0xFA12_D15C,
    )));
    let disk_engine = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        disk_be,
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let state: Arc<dyn StateStore> = Arc::new(
        SqliteStateStore::open(StateStoreConfig::new(data_dir.join("state.db")))
            .unwrap_or_else(|e| panic!("sqlite state open failed: {e}")),
    );

    let cfg = DaemonConfig {
        data_dir,
        approved_save_roots: vec![save_root],
        local_ipc: Some(ipc_ep.clone()),
        lan_https_bind_ip: Some(lan_ip),
        lan_https_port: 8449,
        lan_mdns_hostname: Some("seedbox.local".to_owned()),
        remote_password: Some("cli-test-secret".to_owned()),
        enable_tcp_listener: false,
        enable_utp: false,
        enable_dht: false,
        ..DaemonConfig::default()
    };

    let daemon = DaemonInstance::start_with_backends(
        cfg,
        Arc::clone(&clock) as Arc<dyn Clock>,
        transport,
        disk_engine as Arc<dyn SwarmDisk>,
        state,
        Some(sim_listener),
    )
    .await
    .unwrap_or_else(|e| panic!("daemon start failed: {e}"));

    let client = build_client(&CliTargetOpts {
        ipc_endpoint: Some(ipc_ep.as_display_string()),
        ..CliTargetOpts::default()
    })
    .unwrap_or_else(|e| panic!("build_client failed: {e}"));

    let parsed = parse_cli_args(["pair-qr", "--scope", "standard"])
        .unwrap_or_else(|e| panic!("parse pair-qr failed: {e}"));
    let qr_out = execute_cli(&client, &parsed.command)
        .await
        .unwrap_or_else(|e| panic!("pair-qr exec failed: {e}"));
    let qr_url = qr_out
        .json
        .get("pairing_url")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_else(|| panic!("missing pairing_url"));
    assert!(qr_url.starts_with("https://192.168.1.78:8449/pair?fp="));

    let report = daemon.shutdown().await;
    assert!(report.within_3s_budget);
}

#[test]
fn h1_btd_cli_parses_compartment_and_dns_flags() {
    let vpn_cfg = bt_app::parse_daemon_args_from([
        "--compartment-mode",
        "vpn_interface",
        "--vpn-interface",
        "wg0",
        "--dns-policy",
        "bound_doh:https://1.1.1.1/dns-query",
        "--trusted-proxy-header",
        "x_real_ip",
    ])
    .unwrap_or_else(|e| panic!("vpn diskreted parse failed: {e}"));
    assert_eq!(
        vpn_cfg.compartment_policy,
        CompartmentPolicy::VpnInterface {
            if_name: "wg0".to_owned(),
            address_family: bt_net::AddressFamilyPolicy::AutoFromInterface,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::BoundDoH {
                endpoints: vec!["https://1.1.1.1/dns-query".to_owned()],
            },
        }
    );
    assert_eq!(
        vpn_cfg.trusted_proxy_header,
        bt_api::TrustedProxyHeader::XRealIp
    );

    let socks_cfg = bt_app::parse_daemon_args_from([
        "--compartment-mode",
        "socks5",
        "--socks5-endpoint",
        "127.0.0.1:9050",
    ])
    .unwrap_or_else(|e| panic!("socks5 diskreted parse failed: {e}"));
    assert_eq!(
        socks_cfg.compartment_policy,
        CompartmentPolicy::Proxy {
            kind: bt_net::ProxyKind::Socks5,
            host: "127.0.0.1".to_owned(),
            port: 9050,
            auth: None,
            proxy_hostnames: true,
            udp_mode: bt_net::ProxyUdpMode::Socks5UdpAssociate,
            bind_interface: None,
        }
    );

    assert!(bt_app::parse_daemon_args_from(["--compartment-mode", "vpn_interface"]).is_err());
    assert!(bt_app::parse_daemon_args_from(["--compartment-mode", "socks5"]).is_err());
}

#[tokio::test]
async fn daemon_restart_restores_persisted_network_settings_and_torrent_extras() {
    let tmp = TempAppDir::new("restart_restore");
    let data_dir = tmp.0.join("data");
    let save_root = tmp.0.join("downloads");
    let stage_root = tmp.0.join("staging");
    let _ = std::fs::create_dir_all(&data_dir);
    let _ = std::fs::create_dir_all(&save_root);
    let _ = std::fs::create_dir_all(&stage_root);
    let db_path = data_dir.join("state.sqlite");
    let ipc_ep = tmp.ipc_endpoint("restart");

    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0xB7C7_0099);
    harness.add_interface("lan0", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 79))]);
    let transport = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    ));

    // 1. Start Daemon #1 with SqliteStateStore, configure staging + VPN NAT-PMP, add torrent with extras.
    {
        let disk_engine = Arc::new(BtDiskEngine::with_backend(
            DiskConfig {
                probe_io_uring: false,
                io_threads: 1,
                hash_threads: 1,
                ..DiskConfig::default()
            },
            Arc::new(SimStorageBackend::new(SimDisk::new(
                SimDiskConfig::default(),
                404,
            ))),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let state: Arc<dyn StateStore> = Arc::new(
            SqliteStateStore::open(StateStoreConfig::new(db_path.clone()))
                .unwrap_or_else(|e| panic!("sqlite state open failed: {e}")),
        );
        let cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            approved_save_roots: vec![save_root.clone(), stage_root.clone()],
            local_ipc: Some(ipc_ep.clone()),
            enable_tcp_listener: false,
            enable_utp: false,
            enable_dht: false,
            snapshot_tick_ms: 50,
            ..DaemonConfig::default()
        };
        let daemon = DaemonInstance::start_with_backends(
            cfg,
            Arc::clone(&clock) as Arc<dyn Clock>,
            Arc::clone(&transport) as Arc<dyn NetTransport>,
            disk_engine as Arc<dyn SwarmDisk>,
            Arc::clone(&state),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("daemon1 start failed: {e}"));

        let client = ControlClient::for_local_ipc(ipc_ep.clone());
        let net_body = serde_json::json!({
            "stagingDir": stage_root.to_string_lossy().into_owned(),
            "vpnNatPmpEnabled": true,
            "vpnNatPmpGateway": "10.2.0.1"
        });
        let net_bytes = serde_json::to_vec(&net_body).unwrap_or_default();
        let net_resp = client
            .raw_request("PUT", "/api/v1/admin/network", &[], Some(&net_bytes))
            .await
            .unwrap_or_else(|e| panic!("PUT admin/network failed: {e}"));
        assert_eq!(net_resp.status, 200);

        let mut payload = vec![0_u8; 32_768];
        SimRng::fill_pattern_at(0xB7C7_0002, 0, &mut payload);
        let mut pieces = Vec::new();
        for ch in payload.chunks(16_384) {
            pieces.extend_from_slice(&Sha1::digest(ch));
        }
        let info = BencodeValue::Dict(BTreeMap::from([
            (b"length".to_vec(), BencodeValue::Int(32_768)),
            (
                b"name".to_vec(),
                BencodeValue::Bytes(b"staged.mkv".to_vec()),
            ),
            (b"piece length".to_vec(), BencodeValue::Int(16_384)),
            (b"pieces".to_vec(), BencodeValue::Bytes(pieces)),
        ]));
        let root = BencodeValue::Dict(BTreeMap::from([(b"info".to_vec(), info)]));
        let raw_t = bt_bencode::encode_value(&root);
        let add_body = serde_json::json!({
            "id": 77,
            "torrent_base64": STANDARD.encode(&raw_t),
            "save_path": save_root.to_string_lossy().into_owned(),
            "paused": true
        });
        let add_bytes = serde_json::to_vec(&add_body).unwrap_or_default();
        let add_resp = client
            .raw_request("POST", "/api/v1/torrents", &[], Some(&add_bytes))
            .await
            .unwrap_or_else(|e| panic!("POST /torrents failed: {e}"));
        assert_eq!(add_resp.status, 201);

        let report = daemon.shutdown().await;
        assert!(report.within_3s_budget);
    }

    // 2. Boot Daemon #2 against the same SQLite DB and verify settings + torrent extras survived.
    {
        let disk_engine = Arc::new(BtDiskEngine::with_backend(
            DiskConfig {
                probe_io_uring: false,
                io_threads: 1,
                hash_threads: 1,
                ..DiskConfig::default()
            },
            Arc::new(SimStorageBackend::new(SimDisk::new(
                SimDiskConfig::default(),
                405,
            ))),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let state: Arc<dyn StateStore> = Arc::new(
            SqliteStateStore::open(StateStoreConfig::new(db_path))
                .unwrap_or_else(|e| panic!("sqlite state reopen failed: {e}")),
        );
        let cfg = DaemonConfig {
            data_dir,
            approved_save_roots: vec![save_root, stage_root.clone()],
            local_ipc: Some(ipc_ep.clone()),
            enable_tcp_listener: false,
            enable_utp: false,
            enable_dht: false,
            snapshot_tick_ms: 50,
            ..DaemonConfig::default()
        };
        let daemon2 = DaemonInstance::start_with_backends(
            cfg,
            Arc::clone(&clock) as Arc<dyn Clock>,
            transport as Arc<dyn NetTransport>,
            disk_engine as Arc<dyn SwarmDisk>,
            state,
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("daemon2 restart failed: {e}"));

        let client = ControlClient::for_local_ipc(ipc_ep);
        let net_get = client
            .raw_request("GET", "/api/v1/admin/network", &[], None)
            .await
            .unwrap_or_else(|e| panic!("GET admin/network failed: {e}"));
        assert_eq!(net_get.status, 200);
        let net_json: serde_json::Value = serde_json::from_slice(&net_get.body).unwrap_or_default();
        assert_eq!(
            net_json
                .pointer("/network/staging_dir")
                .and_then(|v| v.as_str()),
            Some(stage_root.to_string_lossy().as_ref())
        );
        assert_eq!(
            net_json
                .pointer("/network/vpn_nat_pmp_enabled")
                .and_then(|v| v.as_bool()),
            Some(true)
        );
        assert_eq!(
            net_json
                .pointer("/network/vpn_nat_pmp_gateway")
                .and_then(|v| v.as_str()),
            Some("10.2.0.1")
        );

        let list = client
            .list_torrents("")
            .await
            .unwrap_or_else(|e| panic!("list_torrents after restart failed: {e}"));
        let t = list
            .items
            .iter()
            .find(|item| item.id == 77)
            .unwrap_or_else(|| panic!("torrent 77 must be restored across daemon restart"));
        assert_eq!(t.save_path, stage_root.to_string_lossy());

        let report = daemon2.shutdown().await;
        assert!(report.within_3s_budget);
    }
}

#[tokio::test]
async fn daemon_boot_restores_extras_categories_tags_and_guards_mounts() {
    use sha2::Sha256;

    struct QuarantineReportingState {
        inner: Arc<SqliteStateStore>,
    }

    impl StateStore for QuarantineReportingState {
        fn is_ephemeral(&self) -> bool {
            self.inner.is_ephemeral()
        }

        fn save_torrent(
            &self,
            record: &bt_state::TorrentResumeRecord,
        ) -> bt_sim::BoxFuture<'_, Result<(), bt_state::StateError>> {
            self.inner.save_torrent(record)
        }

        fn load_all_torrents(
            &self,
        ) -> bt_sim::BoxFuture<'_, Result<Vec<bt_state::TorrentResumeRecord>, bt_state::StateError>>
        {
            self.inner.load_all_torrents()
        }

        fn load_healthy_torrents(
            &self,
        ) -> bt_sim::BoxFuture<'_, Result<bt_state::HealthyTorrentsLoad, bt_state::StateError>>
        {
            Box::pin(async move {
                let (healthy, mut quarantined) = self.inner.quarantine_corrupt_records().await?;
                quarantined.push(bt_state::QuarantinedRecord {
                    id: bt_metainfo::TorrentId(999),
                    reason: "corrupt resume row quarantined".to_owned(),
                    raw_save_path: "/bad/../escape".to_owned(),
                });
                Ok((healthy, quarantined))
            })
        }

        fn remove_torrent(
            &self,
            id: bt_metainfo::TorrentId,
        ) -> bt_sim::BoxFuture<'_, Result<(), bt_state::StateError>> {
            self.inner.remove_torrent(id)
        }

        fn checkpoint_flush(&self) -> bt_sim::BoxFuture<'_, Result<(), bt_state::StateError>> {
            self.inner.checkpoint_flush()
        }

        fn store_secret<'a>(
            &'a self,
            key: &'a str,
            secret: &'a [u8],
        ) -> bt_sim::BoxFuture<'a, Result<(), bt_state::StateError>> {
            self.inner.store_secret(key, secret)
        }

        fn load_secret<'a>(
            &'a self,
            key: &'a str,
        ) -> bt_sim::BoxFuture<'a, Result<Option<Vec<u8>>, bt_state::StateError>> {
            self.inner.load_secret(key)
        }

        fn save_meta<'a>(
            &'a self,
            key: &'a str,
            value: &'a [u8],
        ) -> bt_sim::BoxFuture<'a, Result<(), bt_state::StateError>> {
            self.inner.save_meta(key, value)
        }

        fn load_meta<'a>(
            &'a self,
            key: &'a str,
        ) -> bt_sim::BoxFuture<'a, Result<Option<Vec<u8>>, bt_state::StateError>> {
            self.inner.load_meta(key)
        }

        fn delete_meta<'a>(
            &'a self,
            key: &'a str,
        ) -> bt_sim::BoxFuture<'a, Result<(), bt_state::StateError>> {
            self.inner.delete_meta(key)
        }
    }

    let tmp = TempAppDir::new("restore_boot");
    let data_dir = tmp.0.join("data");
    let mounted_root = tmp.0.join("mounted");
    let missing_root = tmp.0.join("unmounted_drive").join("torrents");
    let empty_verified_root = tmp.0.join("empty_mountpoint");
    let log_path = tmp.0.join("boot.log");
    let _ = std::fs::create_dir_all(&data_dir);
    let _ = std::fs::create_dir_all(&mounted_root);
    let _ = std::fs::create_dir_all(&empty_verified_root);
    let db_path = data_dir.join("state.sqlite");
    let ipc_ep = tmp.ipc_endpoint("restore");

    // Build a valid 2-piece BEP 52 v2 `.torrent` with tracker tiers, web seeds, and piece layers.
    let piece0 = vec![0x5A_u8; 32_768];
    let piece1 = vec![0xA5_u8; 32_768];
    let b0: [u8; 32] = Sha256::digest(piece0.get(..16_384).unwrap_or(&[])).into();
    let b1: [u8; 32] = Sha256::digest(piece0.get(16_384..).unwrap_or(&[])).into();
    let b2: [u8; 32] = Sha256::digest(piece1.get(..16_384).unwrap_or(&[])).into();
    let b3: [u8; 32] = Sha256::digest(piece1.get(16_384..).unwrap_or(&[])).into();
    let hash_pair = |l: [u8; 32], r: [u8; 32]| -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(l);
        h.update(r);
        h.finalize().into()
    };
    let p0_root = hash_pair(b0, b1);
    let p1_root = hash_pair(b2, b3);
    let pieces_root = hash_pair(p0_root, p1_root);

    let build_v2_metainfo = |file_name: &str| {
        let mut leaf_d = BTreeMap::new();
        leaf_d.insert(b"length".to_vec(), BencodeValue::Int(65_536));
        leaf_d.insert(
            b"pieces root".to_vec(),
            BencodeValue::Bytes(pieces_root.to_vec()),
        );
        let mut node_d = BTreeMap::new();
        node_d.insert(Vec::new(), BencodeValue::Dict(leaf_d));
        let mut tree_d = BTreeMap::new();
        tree_d.insert(file_name.as_bytes().to_vec(), BencodeValue::Dict(node_d));
        let mut info_d = BTreeMap::new();
        info_d.insert(b"file tree".to_vec(), BencodeValue::Dict(tree_d));
        info_d.insert(b"meta version".to_vec(), BencodeValue::Int(2));
        info_d.insert(
            b"name".to_vec(),
            BencodeValue::Bytes(file_name.as_bytes().to_vec()),
        );
        info_d.insert(b"piece length".to_vec(), BencodeValue::Int(32_768));
        let mut layer_bytes = Vec::with_capacity(64);
        layer_bytes.extend_from_slice(&p0_root);
        layer_bytes.extend_from_slice(&p1_root);
        let mut outer_d = BTreeMap::new();
        outer_d.insert(b"info".to_vec(), BencodeValue::Dict(info_d));
        outer_d.insert(
            b"announce-list".to_vec(),
            BencodeValue::List(vec![BencodeValue::List(vec![BencodeValue::Bytes(
                b"https://tracker.example.org/announce".to_vec(),
            )])]),
        );
        outer_d.insert(
            b"url-list".to_vec(),
            BencodeValue::List(vec![BencodeValue::Bytes(
                b"https://cdn.example.org/iso/".to_vec(),
            )]),
        );
        outer_d.insert(
            b"piece layers".to_vec(),
            BencodeValue::Dict(BTreeMap::from([(
                pieces_root.to_vec(),
                BencodeValue::Bytes(layer_bytes),
            )])),
        );
        bt_metainfo::parse_torrent(&bt_bencode::encode_value(&BencodeValue::Dict(outer_d)))
            .unwrap_or_else(|e| panic!("v2 parse failed: {e}"))
    };
    let metainfo = build_v2_metainfo("distro88.iso");
    let meta89 = build_v2_metainfo("distro89.iso");
    let meta90 = build_v2_metainfo("distro90.iso");

    // Pre-populate SQLite DB as would exist after a previous session.
    let sqlite = Arc::new(
        SqliteStateStore::open(StateStoreConfig::new(db_path.clone()))
            .unwrap_or_else(|e| panic!("sqlite open failed: {e}")),
    );
    let make_extras = |meta: &bt_metainfo::TorrentMetainfo| {
        serde_json::to_vec(&bt_core::TorrentExtrasRecord {
            raw_info_bytes: Some(meta.raw_info_bytes.clone()),
            magnet_uri: None,
            final_save_path: None,
            quarantine_reason: None,
            awaiting_file_selection: false,
            pause_on_metadata: false,
            file_priorities: Vec::new(),
            tracker_tiers: meta.tracker_tiers.clone(),
            piece_layers: vec![(pieces_root, vec![p0_root, p1_root])],
            web_seeds: meta.web_seeds.clone(),
            web_seeds_from_magnet: None,
            unverified_upload_bits: None,
        })
        .unwrap_or_default()
    };

    let mut rec_healthy = bt_state::TorrentResumeRecord::new(
        bt_metainfo::TorrentId(88),
        metainfo.info_hashes,
        mounted_root.to_string_lossy().into_owned(),
        2,
    );
    rec_healthy.category = Some("linux-isos".to_owned());
    rec_healthy.tags = vec!["v2".to_owned(), "seed".to_owned()];

    let rec_missing_dir = bt_state::TorrentResumeRecord::new(
        bt_metainfo::TorrentId(89),
        meta89.info_hashes,
        missing_root.to_string_lossy().into_owned(),
        2,
    );

    let mut rec_empty_verified = bt_state::TorrentResumeRecord::new(
        bt_metainfo::TorrentId(90),
        meta90.info_hashes,
        empty_verified_root.to_string_lossy().into_owned(),
        2,
    );
    rec_empty_verified.have_bitfield = vec![0x80];

    for (tid, rec, ex_bytes) in [
        (88, rec_healthy, make_extras(&metainfo)),
        (89, rec_missing_dir, make_extras(&meta89)),
        (90, rec_empty_verified, make_extras(&meta90)),
    ] {
        sqlite
            .save_torrent(&rec)
            .await
            .unwrap_or_else(|e| panic!("save_torrent {tid} failed: {e}"));
        sqlite
            .save_meta(&format!("torrent_extras:{tid}"), &ex_bytes)
            .await
            .unwrap_or_else(|e| panic!("save_meta {tid} failed: {e}"));
    }
    sqlite
        .checkpoint_flush()
        .await
        .unwrap_or_else(|e| panic!("checkpoint_flush failed: {e}"));

    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0xB101_0088);
    harness.add_interface("lan0", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 88))]);
    let transport = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    ));
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 880);
    let mounted_root_str = bt_state::sanitize_resume_save_path(&mounted_root.to_string_lossy())
        .unwrap_or_else(|_| mounted_root.to_string_lossy().into_owned());
    sim_disk.set_mounted(&mounted_root_str, true);
    // Write pieces for torrent 88 into SimDisk so recheck_torrent validates restored `piece_layers`!
    let mut full_payload = Vec::with_capacity(65_536);
    full_payload.extend_from_slice(&piece0);
    full_payload.extend_from_slice(&piece1);
    sim_disk
        .write_at(&mounted_root_str, "distro88.iso", 0, &full_payload)
        .unwrap_or_else(|e| panic!("sim_disk write failed: {e}"));
    let disk_engine = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        Arc::new(SimStorageBackend::new(sim_disk)),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));

    let state_proxy: Arc<dyn StateStore> = Arc::new(QuarantineReportingState {
        inner: Arc::clone(&sqlite),
    });
    let daemon = DaemonInstance::start_with_backends(
        DaemonConfig {
            data_dir,
            approved_save_roots: vec![mounted_root.clone(), empty_verified_root],
            local_ipc: Some(ipc_ep),
            enable_tcp_listener: false,
            enable_utp: false,
            enable_dht: false,
            snapshot_tick_ms: 50,
            debug_log_path: Some(log_path.clone()),
            ..DaemonConfig::default()
        },
        clock,
        transport,
        disk_engine,
        state_proxy,
        None,
    )
    .await
    .unwrap_or_else(|e| panic!("daemon boot failed: {e}"));

    // 1. Healthy torrent 88 restored unpaused with category & tags preserved in automation & DB.
    let snap88 = daemon
        .session()
        .torrent_status(bt_metainfo::TorrentId(88))
        .await
        .unwrap_or_else(|| panic!("torrent 88 missing"));
    assert!(!snap88.paused);
    assert_eq!(snap88.quarantine_reason, None);
    let meta88 = daemon
        .control()
        .runtime()
        .automation()
        .torrent_metadata(bt_metainfo::TorrentId(88))
        .unwrap_or_else(|| panic!("automation metadata missing for torrent 88"));
    assert_eq!(meta88.category.as_deref(), Some("linux-isos"));
    assert!(meta88.tags.contains("v2"));
    assert!(meta88.tags.contains("seed"));

    // 2. Restored v2 `piece_layers` actually verify piece data on `recheck_torrent`!
    daemon
        .session()
        .recheck_torrent(bt_metainfo::TorrentId(88))
        .await
        .unwrap_or_else(|e| panic!("recheck 88 failed: {e}"));
    for _ in 0..40 {
        if let Some(s) = daemon
            .session()
            .torrent_status(bt_metainfo::TorrentId(88))
            .await
            && s.num_have == 2
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let snap88_rechecked = daemon
        .session()
        .torrent_status(bt_metainfo::TorrentId(88))
        .await
        .unwrap_or_else(|| panic!("torrent 88 missing after recheck"));
    assert_eq!(snap88_rechecked.num_have, 2);

    // 3. Tracker tiers survived restart (logged by shard AddMetainfo).
    let log_text = std::fs::read_to_string(&log_path).unwrap_or_default();
    assert!(
        log_text.contains("id=88 kind=metainfo private=false tiers=1 tracker_urls=1"),
        "expected restored tracker_tiers in boot log, got:\n{log_text}"
    );
    let saved_extras_bytes = sqlite
        .load_meta("torrent_extras:88")
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    let saved_extras: bt_core::TorrentExtrasRecord =
        serde_json::from_slice(&saved_extras_bytes).unwrap_or_default();
    assert!(
        saved_extras.tracker_tiers.is_empty(),
        "SEC-21: tracker tiers/passkeys must not live plaintext inside torrent_extras"
    );
    let restored_secret = sqlite
        .load_secret("torrent_trackers:88")
        .await
        .ok()
        .flatten()
        .and_then(|b| bt_core::swarm::TorrentSecretsRecord::decode(&b))
        .unwrap_or_default();
    assert_eq!(restored_secret.tracker_tiers, metainfo.tracker_tiers);
    assert!(restored_secret.is_bound_to(&metainfo.info_hashes));
    assert_eq!(
        saved_extras.piece_layers,
        vec![(pieces_root, vec![p0_root, p1_root])]
    );
    assert!(
        saved_extras.web_seeds.is_empty(),
        "SEC-21: web seeds (may embed tokens) must not live plaintext inside torrent_extras"
    );
    assert_eq!(restored_secret.web_seeds, metainfo.web_seeds);

    // 4. Unmounted & empty verified mount roots paused as `MissingFiles` without creating missing dirs.
    let snap89 = daemon
        .session()
        .torrent_status(bt_metainfo::TorrentId(89))
        .await
        .unwrap_or_else(|| panic!("torrent 89 missing"));
    assert!(snap89.paused);
    assert!(
        snap89
            .quarantine_reason
            .as_deref()
            .is_some_and(|r| r.starts_with("MissingFiles:"))
    );
    assert!(!missing_root.exists());

    let snap90 = daemon
        .session()
        .torrent_status(bt_metainfo::TorrentId(90))
        .await
        .unwrap_or_else(|| panic!("torrent 90 missing"));
    assert!(snap90.paused);
    assert!(
        snap90
            .quarantine_reason
            .as_deref()
            .is_some_and(|r| r.starts_with("MissingFiles:"))
    );

    let report = daemon.shutdown().await;
    assert!(report.within_3s_budget);

    // 5. Category & tags remained intact in SQLite after graceful daemon shutdown.
    let reopened = SqliteStateStore::open(StateStoreConfig::new(db_path))
        .unwrap_or_else(|e| panic!("sqlite reopen failed: {e}"));
    let post_recs = reopened
        .load_all_torrents()
        .await
        .unwrap_or_else(|e| panic!("post load_all_torrents failed: {e}"));
    let post88 = post_recs
        .iter()
        .find(|r| r.id == bt_metainfo::TorrentId(88))
        .unwrap_or_else(|| panic!("torrent 88 missing in SQLite after shutdown"));
    assert_eq!(post88.category.as_deref(), Some("linux-isos"));
    assert_eq!(post88.tags, vec!["v2".to_owned(), "seed".to_owned()]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persisted_bandwidth_schedule_and_cli_diagnostics_survive_daemon_restart() {
    let tmp = TempAppDir::new("sched");
    let data_dir = tmp.0.join("data");
    let save_root = tmp.0.join("dl");
    let _ = std::fs::create_dir_all(&data_dir);
    let _ = std::fs::create_dir_all(&save_root);
    let db_path = data_dir.join("state.sqlite");
    let log_path = data_dir.join("debug.log");
    let ipc_ep = tmp.ipc_endpoint("sched");

    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x5C4E_0001);
    harness.add_interface("lan0", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 80))]);
    let transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    ));

    let mut expected_grid = vec![false; 168];
    if let Some(slot) = expected_grid.get_mut(2) {
        *slot = true;
    }
    if let Some(slot) = expected_grid.get_mut(165) {
        *slot = true;
    }

    // 1. Daemon #1: update schedule + hour_grid_utc, verify CLI `diagnostics`, then shut down.
    {
        let disk_engine = Arc::new(BtDiskEngine::with_backend(
            DiskConfig {
                probe_io_uring: false,
                io_threads: 1,
                hash_threads: 1,
                ..DiskConfig::default()
            },
            Arc::new(SimStorageBackend::new(SimDisk::new(
                SimDiskConfig::default(),
                601,
            ))),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let state: Arc<dyn StateStore> = Arc::new(
            SqliteStateStore::open(StateStoreConfig::new(db_path.clone()))
                .unwrap_or_else(|e| panic!("sqlite state open failed: {e}")),
        );
        let cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            approved_save_roots: vec![save_root.clone()],
            local_ipc: Some(ipc_ep.clone()),
            enable_tcp_listener: false,
            enable_utp: false,
            enable_dht: false,
            snapshot_tick_ms: 50,
            debug_log_path: Some(log_path.clone()),
            ..DaemonConfig::default()
        };
        let daemon = DaemonInstance::start_with_backends(
            cfg,
            Arc::clone(&clock) as Arc<dyn Clock>,
            Arc::clone(&transport),
            disk_engine as Arc<dyn SwarmDisk>,
            state,
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("daemon1 start failed: {e}"));

        let client = ControlClient::for_local_ipc(ipc_ep.clone());
        let sched_body = serde_json::json!({
            "enabled": true,
            "normal_limits": { "download_kib_s": 4096, "upload_kib_s": 1024 },
            "alt_limits": { "download_kib_s": 512, "upload_kib_s": 128 },
            "hour_grid_utc": expected_grid,
        });
        let sched_bytes = serde_json::to_vec(&sched_body).unwrap_or_default();
        let sched_resp = client
            .raw_request(
                "PUT",
                "/api/v1/automation/schedule",
                &[],
                Some(&sched_bytes),
            )
            .await
            .unwrap_or_else(|e| panic!("PUT schedule failed: {e}"));
        assert_eq!(sched_resp.status, 200);

        let parsed = parse_cli_args(["--json", "diagnostics"])
            .unwrap_or_else(|e| panic!("parse diagnostics CLI failed: {e}"));
        let diag_out = execute_cli(&client, &parsed.command)
            .await
            .unwrap_or_else(|e| panic!("execute diagnostics CLI failed: {e}"));
        assert!(diag_out.human_text.contains("policy=clearnet"));
        assert_eq!(
            diag_out
                .json
                .pointer("/bandwidth_schedule/enabled")
                .and_then(|v| v.as_bool()),
            Some(true)
        );
        assert_eq!(
            diag_out
                .json
                .pointer("/bandwidth_schedule/active_minute_count")
                .and_then(|v| v.as_u64()),
            Some(120)
        );

        let report = daemon.shutdown().await;
        assert!(report.within_3s_budget);
    }

    // 2. Daemon #2: cold-reload from SQLite and verify persisted schedule + hour grid.
    {
        let disk_engine = Arc::new(BtDiskEngine::with_backend(
            DiskConfig {
                probe_io_uring: false,
                io_threads: 1,
                hash_threads: 1,
                ..DiskConfig::default()
            },
            Arc::new(SimStorageBackend::new(SimDisk::new(
                SimDiskConfig::default(),
                602,
            ))),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let state: Arc<dyn StateStore> = Arc::new(
            SqliteStateStore::open(StateStoreConfig::new(db_path))
                .unwrap_or_else(|e| panic!("sqlite reopen failed: {e}")),
        );
        let cfg = DaemonConfig {
            data_dir,
            approved_save_roots: vec![save_root],
            local_ipc: Some(ipc_ep.clone()),
            enable_tcp_listener: false,
            enable_utp: false,
            enable_dht: false,
            snapshot_tick_ms: 50,
            ..DaemonConfig::default()
        };
        let daemon2 = DaemonInstance::start_with_backends(
            cfg,
            Arc::clone(&clock) as Arc<dyn Clock>,
            transport,
            disk_engine as Arc<dyn SwarmDisk>,
            state,
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("daemon2 start failed: {e}"));

        let client = ControlClient::for_local_ipc(ipc_ep);
        let sched_get = client
            .raw_request("GET", "/api/v1/automation/schedule", &[], None)
            .await
            .unwrap_or_else(|e| panic!("GET schedule failed: {e}"));
        assert_eq!(sched_get.status, 200);
        let decoded: bt_api::ScheduleResponse = sched_get
            .json()
            .unwrap_or_else(|e| panic!("decode ScheduleResponse failed: {e}"));
        assert!(decoded.scheduler.enabled);
        assert_eq!(decoded.scheduler.normal_limits.download_kib_s, 4096);
        assert_eq!(decoded.scheduler.normal_limits.upload_kib_s, 1024);
        assert_eq!(decoded.scheduler.alt_limits.download_kib_s, 512);
        assert_eq!(decoded.scheduler.alt_limits.upload_kib_s, 128);
        assert_eq!(decoded.hour_grid_utc, expected_grid);

        let report = daemon2.shutdown().await;
        assert!(report.within_3s_budget);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_import_dry_run_and_live_migration_survive_daemon_restart() {
    let tmp = TempAppDir::new("mig");
    let data_dir = tmp.0.join("data");
    let save_root = tmp.0.join("dl");
    let qbt_dir = tmp.0.join("qbt");
    let bt_backup = qbt_dir.join("BT_backup");
    let _ = std::fs::create_dir_all(&data_dir);
    let _ = std::fs::create_dir_all(&save_root);
    let _ = std::fs::create_dir_all(&bt_backup);

    let data = vec![0x42_u8; 32_768];
    let mut pieces = Vec::new();
    for ch in data.chunks(16_384) {
        let d: [u8; 20] = Sha1::digest(ch).into();
        pieces.extend_from_slice(&d);
    }
    let info = BTreeMap::from([
        (b"length".to_vec(), BencodeValue::Int(32_768)),
        (
            b"name".to_vec(),
            BencodeValue::Bytes(b"distro.iso".to_vec()),
        ),
        (b"piece length".to_vec(), BencodeValue::Int(16_384)),
        (b"pieces".to_vec(), BencodeValue::Bytes(pieces)),
    ]);
    let info_bytes = bt_bencode::encode_value(&BencodeValue::Dict(info.clone()));
    let ih_v1: [u8; 20] = Sha1::digest(&info_bytes).into();
    let ih_hex: String = ih_v1.iter().map(|b| format!("{b:02x}")).collect();
    let root_t = BencodeValue::Dict(BTreeMap::from([(
        b"info".to_vec(),
        BencodeValue::Dict(info),
    )]));
    let raw_t = bt_bencode::encode_value(&root_t);
    std::fs::write(bt_backup.join(format!("{ih_hex}.torrent")), &raw_t)
        .unwrap_or_else(|e| panic!("write torrent: {e}"));
    std::fs::write(save_root.join("distro.iso"), &data)
        .unwrap_or_else(|e| panic!("write payload: {e}"));

    let fr = BencodeValue::Dict(BTreeMap::from([
        (b"info-hash".to_vec(), BencodeValue::Bytes(ih_v1.to_vec())),
        (
            b"qBt-savePath".to_vec(),
            BencodeValue::Bytes(b"/legacy/dl".to_vec()),
        ),
        (b"pieces".to_vec(), BencodeValue::Bytes(vec![1_u8, 1_u8])),
        (
            b"qBt-category".to_vec(),
            BencodeValue::Bytes(b"isos".to_vec()),
        ),
        (
            b"qBt-tags".to_vec(),
            BencodeValue::List(vec![BencodeValue::Bytes(b"imported".to_vec())]),
        ),
        (b"total_uploaded".to_vec(), BencodeValue::Int(12_345)),
        (b"total_downloaded".to_vec(), BencodeValue::Int(32_768)),
    ]));
    std::fs::write(
        bt_backup.join(format!("{ih_hex}.fastresume")),
        bt_bencode::encode_value(&fr),
    )
    .unwrap_or_else(|e| panic!("write fastresume: {e}"));
    std::fs::write(
        qbt_dir.join("categories.json"),
        serde_json::to_vec(&serde_json::json!({ "isos": { "save_path": "/legacy/dl" } }))
            .unwrap_or_default(),
    )
    .unwrap_or_else(|e| panic!("write categories.json: {e}"));

    let db_path = data_dir.join("state.sqlite");
    let ipc_ep = tmp.ipc_endpoint("mig");
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x1149_AA01);
    harness.add_interface("lan0", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 88))]);
    let transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    ));
    let remap_arg = format!("/legacy/dl={}", save_root.to_string_lossy());
    let qbt_arg = qbt_dir.to_string_lossy().into_owned();

    let imported_id: u64;
    {
        let disk_engine = Arc::new(BtDiskEngine::with_backend(
            DiskConfig {
                probe_io_uring: false,
                io_threads: 1,
                hash_threads: 1,
                ..DiskConfig::default()
            },
            Arc::new(SimStorageBackend::new(SimDisk::new(
                SimDiskConfig::default(),
                701,
            ))),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let state: Arc<dyn StateStore> = Arc::new(
            SqliteStateStore::open(StateStoreConfig::new(db_path.clone()))
                .unwrap_or_else(|e| panic!("sqlite open failed: {e}")),
        );
        let cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            approved_save_roots: vec![save_root.clone()],
            local_ipc: Some(ipc_ep.clone()),
            enable_tcp_listener: false,
            enable_utp: false,
            enable_dht: false,
            snapshot_tick_ms: 50,
            ..DaemonConfig::default()
        };
        let daemon1 = DaemonInstance::start_with_backends(
            cfg,
            Arc::clone(&clock) as Arc<dyn Clock>,
            Arc::clone(&transport),
            disk_engine as Arc<dyn SwarmDisk>,
            state,
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("daemon1 start failed: {e}"));

        let client = ControlClient::for_local_ipc(ipc_ep.clone());

        let dry_parsed = parse_cli_args([
            "--json",
            "import",
            &qbt_arg,
            "--remap",
            &remap_arg,
            "--dry-run",
        ])
        .unwrap_or_else(|e| panic!("parse dry-run import failed: {e}"));
        let dry_out = execute_cli(&client, &dry_parsed.command)
            .await
            .unwrap_or_else(|e| panic!("execute dry-run import failed: {e}"));
        assert_eq!(
            dry_out.json.get("ready_count").and_then(|v| v.as_u64()),
            Some(1)
        );
        let list_before = client
            .list_torrents("")
            .await
            .unwrap_or_else(|e| panic!("list before failed: {e}"));
        assert_eq!(list_before.total_torrents, 0);

        let live_parsed = parse_cli_args([
            "--json", "import", &qbt_arg, "--remap", &remap_arg, "--paused",
        ])
        .unwrap_or_else(|e| panic!("parse live import failed: {e}"));
        let live_out = execute_cli(&client, &live_parsed.command)
            .await
            .unwrap_or_else(|e| panic!("execute live import failed: {e}"));
        assert_eq!(
            live_out.json.get("imported_count").and_then(|v| v.as_u64()),
            Some(1)
        );
        assert_eq!(
            live_out
                .json
                .get("categories_merged")
                .and_then(|v| v.as_u64()),
            Some(1)
        );
        assert_eq!(
            live_out
                .json
                .get("total_lazy_verify_pieces")
                .and_then(|v| v.as_u64()),
            Some(2)
        );

        let list_after = client
            .list_torrents("")
            .await
            .unwrap_or_else(|e| panic!("list after failed: {e}"));
        assert_eq!(list_after.total_torrents, 1);
        let tv = list_after
            .items
            .first()
            .unwrap_or_else(|| panic!("expected imported torrent"));
        imported_id = tv.id;
        assert_eq!(tv.num_have, 2);
        assert_eq!(tv.uploaded_delta, 12_345);

        let report = daemon1.shutdown().await;
        assert!(report.within_3s_budget);
    }

    {
        let disk_engine = Arc::new(BtDiskEngine::with_backend(
            DiskConfig {
                probe_io_uring: false,
                io_threads: 1,
                hash_threads: 1,
                ..DiskConfig::default()
            },
            Arc::new(SimStorageBackend::new(SimDisk::new(
                SimDiskConfig::default(),
                702,
            ))),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let state_arc = Arc::new(
            SqliteStateStore::open(StateStoreConfig::new(db_path))
                .unwrap_or_else(|e| panic!("sqlite reopen failed: {e}")),
        );
        let state: Arc<dyn StateStore> = Arc::clone(&state_arc) as Arc<dyn StateStore>;
        let extras_raw = state
            .load_meta(&format!("torrent_extras:{imported_id}"))
            .await
            .unwrap_or_else(|e| panic!("load_meta extras failed: {e}"))
            .unwrap_or_else(|| panic!("missing persisted torrent_extras"));
        let extras: bt_core::TorrentExtrasRecord = serde_json::from_slice(&extras_raw)
            .unwrap_or_else(|e| panic!("decode extras failed: {e}"));
        assert_eq!(
            extras.unverified_upload_bits.as_deref(),
            Some([0xC0_u8].as_slice())
        );

        let cfg = DaemonConfig {
            data_dir,
            approved_save_roots: vec![save_root],
            local_ipc: Some(ipc_ep.clone()),
            enable_tcp_listener: false,
            enable_utp: false,
            enable_dht: false,
            snapshot_tick_ms: 50,
            ..DaemonConfig::default()
        };
        let daemon2 = DaemonInstance::start_with_backends(
            cfg,
            Arc::clone(&clock) as Arc<dyn Clock>,
            transport,
            disk_engine as Arc<dyn SwarmDisk>,
            state,
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("daemon2 start failed: {e}"));

        let client = ControlClient::for_local_ipc(ipc_ep);
        let tv = client
            .get_torrent(imported_id)
            .await
            .unwrap_or_else(|e| panic!("get_torrent after restart failed: {e}"));
        assert_eq!(tv.num_have, 2);
        assert_eq!(tv.uploaded_delta, 12_345);

        let report = daemon2.shutdown().await;
        assert!(report.within_3s_budget);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vpn_nat_pmp_cli_flags_and_initial_local_client_ip_wiring() {
    let parsed = bt_app::parse_daemon_args_from([
        "--compartment-mode",
        "vpn_interface",
        "--vpn-interface",
        "wg0",
        "--vpn-nat-pmp",
        "--vpn-nat-pmp-gateway",
        "10.64.0.1",
    ])
    .unwrap_or_else(|e| panic!("parse_daemon_args_from with vpn-nat-pmp failed: {e}"));
    assert!(parsed.vpn_nat_pmp_enabled);
    assert_eq!(
        parsed.vpn_nat_pmp_gateway,
        Some(IpAddr::V4(Ipv4Addr::new(10, 64, 0, 1)))
    );
    assert!(bt_app::parse_daemon_args_from(["--vpn-nat-pmp-gateway", "invalid-ip"]).is_err());

    let tmp = TempAppDir::new("vpn_nat_pmp_init");
    let data_dir = tmp.0.join("data");
    let save_root = tmp.0.join("downloads");
    let _ = std::fs::create_dir_all(&data_dir);
    let _ = std::fs::create_dir_all(&save_root);
    let ipc_ep = tmp.ipc_endpoint("vpn_nat_pmp_init");

    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0xB7C7_0123);
    let vpn_ip = IpAddr::V4(Ipv4Addr::new(10, 2, 0, 17));
    harness.add_interface("wg0", vec![vpn_ip]);
    let policy = CompartmentPolicy::VpnInterface {
        if_name: "wg0".to_owned(),
        address_family: bt_net::AddressFamilyPolicy::Ipv4Only,
        strict_kill_switch: true,
        suppress_v6_if_v4_only: true,
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let transport: Arc<dyn NetTransport> =
        Arc::new(harness.transport(policy.clone(), "wg0", empty_tls()));

    let disk_engine = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        Arc::new(SimStorageBackend::new(SimDisk::new(
            SimDiskConfig::default(),
            406,
        ))),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let state: Arc<dyn StateStore> = Arc::new(
        SqliteStateStore::open(StateStoreConfig::new(data_dir.join("state.db")))
            .unwrap_or_else(|e| panic!("sqlite state open failed: {e}")),
    );

    let cfg = DaemonConfig {
        data_dir,
        approved_save_roots: vec![save_root],
        local_ipc: Some(ipc_ep.clone()),
        compartment_policy: policy,
        vpn_nat_pmp_enabled: true,
        vpn_nat_pmp_gateway: None,
        enable_tcp_listener: false,
        enable_utp: false,
        enable_dht: false,
        snapshot_tick_ms: 50,
        ..DaemonConfig::default()
    };

    let daemon = DaemonInstance::start_with_backends(
        cfg,
        Arc::clone(&clock) as Arc<dyn Clock>,
        transport,
        disk_engine as Arc<dyn SwarmDisk>,
        state,
        None,
    )
    .await
    .unwrap_or_else(|e| panic!("vpn daemon start failed: {e}"));

    let client = ControlClient::for_local_ipc(ipc_ep);
    let status = client
        .status()
        .await
        .unwrap_or_else(|e| panic!("status failed: {e}"));
    assert_eq!(status.compartment_policy, "vpn_interface");
    assert!(status.compartment_ready);

    let report = daemon.shutdown().await;
    assert!(report.within_3s_budget);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_startup_restores_persisted_automation_configs() {
    let tmp = TempAppDir::new("m5_restore");
    let data_dir = tmp.0.join("data");
    let save_root = tmp.0.join("downloads");
    let cat_dir = save_root.join("linux-isos");
    let watch_dir = tmp.0.join("watch");
    let _ = std::fs::create_dir_all(&data_dir);
    let _ = std::fs::create_dir_all(&cat_dir);
    let _ = std::fs::create_dir_all(&watch_dir);
    let ipc_ep = tmp.ipc_endpoint("m5_restore");

    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0xB7C7_5501);
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 55, 10));
    harness.add_interface("lan0", vec![lan_ip]);
    let transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    ));

    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 5502);
    sim_disk.set_mounted(&save_root.to_string_lossy(), true);
    let disk_engine = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        Arc::new(SimStorageBackend::new(sim_disk)),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let state = Arc::new(
        SqliteStateStore::open(StateStoreConfig::new(data_dir.join("state.db")))
            .unwrap_or_else(|e| panic!("sqlite open: {e}")),
    );

    let cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        approved_save_roots: vec![save_root.clone()],
        local_ipc: Some(ipc_ep.clone()),
        enable_tcp_listener: false,
        enable_utp: false,
        enable_dht: false,
        snapshot_tick_ms: 50,
        ..DaemonConfig::default()
    };

    // Start daemon1, persist all 5 automation configs via HTTP API, then shut down.
    let daemon1 = DaemonInstance::start_with_backends(
        cfg.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
        Arc::clone(&transport),
        Arc::clone(&disk_engine) as Arc<dyn SwarmDisk>,
        Arc::clone(&state) as Arc<dyn StateStore>,
        None,
    )
    .await
    .unwrap_or_else(|e| panic!("daemon1 start: {e}"));

    let client = ControlClient::for_local_ipc(ipc_ep.clone());
    let cat_body = serde_json::json!({
        "categories": [{
            "name": "linux-isos",
            "save_path": cat_dir.to_string_lossy().into_owned(),
        }]
    });
    let r = client
        .request_json("PUT", "/api/v1/automation/categories", &cat_body)
        .await
        .unwrap_or_else(|e| panic!("put categories: {e}"));
    assert_eq!(r.status, 200);

    let watch_body = serde_json::json!({
        "rules": [{
            "dir": watch_dir,
            "default_save_path": save_root.to_string_lossy().into_owned(),
            "category": "linux-isos",
        }]
    });
    let r = client
        .request_json("PUT", "/api/v1/automation/watch-folders", &watch_body)
        .await
        .unwrap_or_else(|e| panic!("put watch-folders: {e}"));
    assert_eq!(r.status, 200);

    let rss_body = serde_json::json!({
        "feeds": [{
            "url": "https://feeds.example.org/isos.xml",
            "name": "iso-feed",
        }],
        "rules": [{
            "id": "rule-ubuntu",
            "name": "ubuntu-rule",
            "must_contain": "ubuntu",
            "save_path": save_root.to_string_lossy().into_owned(),
        }]
    });
    let r = client
        .request_json("PUT", "/api/v1/automation/rss", &rss_body)
        .await
        .unwrap_or_else(|e| panic!("put rss: {e}"));
    assert_eq!(r.status, 200);

    let hooks_body = serde_json::json!({
        "hooks": [{
            "event": "torrent_completed",
            "program": "/usr/bin/true",
            "args": ["{name}"],
        }]
    });
    let r = client
        .request_json("PUT", "/api/v1/automation/hooks", &hooks_body)
        .await
        .unwrap_or_else(|e| panic!("put hooks: {e}"));
    assert_eq!(r.status, 200);

    let webhooks_body = serde_json::json!({
        "webhooks": [{
            "name": "homelab-notify",
            "template": "generic_json",
            "url": "https://notify.example.org/hook",
            "route": "compartment",
            "events": ["torrent_completed"],
        }]
    });
    let r = client
        .request_json("PUT", "/api/v1/automation/webhooks", &webhooks_body)
        .await
        .unwrap_or_else(|e| panic!("put webhooks: {e}"));
    assert_eq!(r.status, 200);

    let _ = daemon1.shutdown().await;

    // Restart daemon2 on the same SQLite store and verify all 5 configs restored.
    let daemon2 = DaemonInstance::start_with_backends(
        cfg,
        Arc::clone(&clock) as Arc<dyn Clock>,
        transport,
        disk_engine as Arc<dyn SwarmDisk>,
        state as Arc<dyn StateStore>,
        None,
    )
    .await
    .unwrap_or_else(|e| panic!("daemon2 start: {e}"));

    let client2 = ControlClient::for_local_ipc(ipc_ep);
    let got_cats: serde_json::Value = client2
        .raw_request("GET", "/api/v1/automation/categories", &[], None)
        .await
        .unwrap_or_else(|e| panic!("get categories: {e}"))
        .json()
        .unwrap_or_else(|e| panic!("json categories: {e}"));
    assert_eq!(
        got_cats
            .get("categories")
            .and_then(serde_json::Value::as_array)
            .and_then(|a| a.first())
            .and_then(|c| c.get("name"))
            .and_then(serde_json::Value::as_str),
        Some("linux-isos"),
        "categories not restored: {got_cats}"
    );

    let got_watch: serde_json::Value = client2
        .raw_request("GET", "/api/v1/automation/watch-folders", &[], None)
        .await
        .unwrap_or_else(|e| panic!("get watch: {e}"))
        .json()
        .unwrap_or_else(|e| panic!("json watch: {e}"));
    assert_eq!(
        got_watch
            .get("rules")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(1),
        "watch rules not restored: {got_watch}"
    );

    let got_rss: serde_json::Value = client2
        .raw_request("GET", "/api/v1/automation/rss", &[], None)
        .await
        .unwrap_or_else(|e| panic!("get rss: {e}"))
        .json()
        .unwrap_or_else(|e| panic!("json rss: {e}"));
    assert_eq!(
        got_rss
            .get("feeds")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(1),
        "rss feeds not restored: {got_rss}"
    );
    assert_eq!(
        got_rss
            .get("rules")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(1),
        "rss rules not restored: {got_rss}"
    );

    let got_hooks: serde_json::Value = client2
        .raw_request("GET", "/api/v1/automation/hooks", &[], None)
        .await
        .unwrap_or_else(|e| panic!("get hooks: {e}"))
        .json()
        .unwrap_or_else(|e| panic!("json hooks: {e}"));
    assert_eq!(
        got_hooks
            .get("hooks")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(1),
        "hooks not restored: {got_hooks}"
    );

    let got_webhooks: serde_json::Value = client2
        .raw_request("GET", "/api/v1/automation/webhooks", &[], None)
        .await
        .unwrap_or_else(|e| panic!("get webhooks: {e}"))
        .json()
        .unwrap_or_else(|e| panic!("json webhooks: {e}"));
    assert_eq!(
        got_webhooks
            .get("webhooks")
            .and_then(serde_json::Value::as_array)
            .and_then(|a| a.first())
            .and_then(|w| w.get("name"))
            .and_then(serde_json::Value::as_str),
        Some("homelab-notify"),
        "webhooks not restored: {got_webhooks}"
    );

    let _ = daemon2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_lifecycle_loop_enforces_share_limits_when_lifecycle_disabled() {
    let tmp = TempAppDir::new("m26_queue");
    let data_dir = tmp.0.join("data");
    let save_root = tmp.0.join("downloads");
    let _ = std::fs::create_dir_all(&data_dir);
    let _ = std::fs::create_dir_all(&save_root);
    let ipc_ep = tmp.ipc_endpoint("m26_queue");

    let payload = vec![0x5A_u8; 32 * 1024];
    std::fs::write(save_root.join("seed_m26.bin"), &payload)
        .unwrap_or_else(|e| panic!("write seed_m26.bin: {e}"));
    let mut pieces = Vec::new();
    for ch in payload.chunks(16 * 1024) {
        pieces.extend_from_slice(&Sha1::digest(ch));
    }
    let info = BencodeValue::Dict(BTreeMap::from([
        (b"length".to_vec(), BencodeValue::Int(32_768)),
        (
            b"name".to_vec(),
            BencodeValue::Bytes(b"seed_m26.bin".to_vec()),
        ),
        (b"piece length".to_vec(), BencodeValue::Int(16_384)),
        (b"pieces".to_vec(), BencodeValue::Bytes(pieces)),
    ]));
    let raw_torrent = bt_bencode::encode_value(&BencodeValue::Dict(BTreeMap::from([(
        b"info".to_vec(),
        info,
    )])));
    let meta =
        bt_metainfo::parse_torrent(&raw_torrent).unwrap_or_else(|e| panic!("parse_torrent: {e}"));

    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0xB7C7_2601);
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 26, 10));
    harness.add_interface("lan0", vec![lan_ip]);
    let transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "lan0",
        empty_tls(),
    ));

    let os_backend: Arc<dyn bt_disk::StorageBackend> = Arc::new(bt_disk::OsStorageBackend::new(
        64,
        bt_disk::OsCacheMode::Auto,
        false,
    ));
    let disk_engine = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        os_backend,
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let state: Arc<dyn StateStore> = Arc::new(
        SqliteStateStore::open(StateStoreConfig::new(data_dir.join("state.db")))
            .unwrap_or_else(|e| panic!("sqlite open: {e}")),
    );

    let mut cfg = DaemonConfig {
        data_dir,
        approved_save_roots: vec![save_root.clone()],
        local_ipc: Some(ipc_ep),
        enable_tcp_listener: false,
        enable_utp: false,
        enable_dht: false,
        snapshot_tick_ms: 50,
        ..DaemonConfig::default()
    };
    cfg.lifecycle.enabled = false;

    let daemon = DaemonInstance::start_with_backends(
        cfg,
        Arc::clone(&clock) as Arc<dyn Clock>,
        transport,
        disk_engine as Arc<dyn SwarmDisk>,
        state,
        None,
    )
    .await
    .unwrap_or_else(|e| panic!("daemon start: {e}"));

    let mut swarm_cfg = daemon.session().default_swarm_config();
    swarm_cfg.initial_paused = false;
    let tid = bt_metainfo::TorrentId(26001);
    daemon
        .session()
        .add_torrent(
            tid,
            save_root.to_string_lossy().into_owned(),
            meta,
            Vec::new(),
            Some(swarm_cfg),
        )
        .await
        .unwrap_or_else(|e| panic!("add_torrent: {e}"));
    daemon
        .session()
        .recheck_torrent(tid)
        .await
        .unwrap_or_else(|e| panic!("recheck: {e}"));

    let mut finished = false;
    for _ in 0..80 {
        if let Some(snap) = daemon.session().torrent_status(tid).await
            && snap.is_finished
            && !snap.paused
        {
            finished = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        finished,
        "seed torrent did not reach finished seeding state"
    );

    daemon
        .session()
        .set_share_limit(
            tid,
            Some(bt_core::ShareLimitPolicy {
                max_seeding_time_ms: Some(0),
                action: bt_core::ShareLimitAction::Pause,
                ..bt_core::ShareLimitPolicy::default()
            }),
        )
        .await
        .unwrap_or_else(|e| panic!("set_share_limit: {e}"));

    // Wait up to 7s for the live 5s `lifecycle_join` ticker to fire and pause the torrent even
    // though `lifecycle.enabled == false`.
    let mut paused_by_queue = false;
    for _ in 0..70 {
        if let Some(snap) = daemon.session().torrent_status(tid).await
            && snap.paused
        {
            paused_by_queue = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(
        paused_by_queue,
        "live lifecycle_join loop must enforce queue & share limits even when lifecycle.enabled == false"
    );

    let _ = daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h11_h19_respawn_with_prefer_persisted_network_respects_persisted_nat_pmp_override() {
    let tmp = TempAppDir::new("h11_h19_nat_pmp_respawn");
    let data_dir = tmp.0.join("data");
    let save_root = tmp.0.join("downloads");
    let _ = std::fs::create_dir_all(&data_dir);
    let _ = std::fs::create_dir_all(&save_root);
    let pass_file = tmp.0.join("vault.pass");
    std::fs::write(&pass_file, b"gate2-h11-h19-passphrase\n")
        .unwrap_or_else(|e| panic!("write passphrase: {e}"));
    let ipc_ep = tmp.ipc_endpoint("h11_h19_nat_pmp_respawn");

    let initial_cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        approved_save_roots: vec![save_root.clone()],
        local_ipc: Some(ipc_ep.clone()),
        compartment_policy: CompartmentPolicy::VpnInterface {
            if_name: "wg0".to_owned(),
            address_family: bt_net::AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        vpn_nat_pmp_enabled: true,
        vpn_nat_pmp_gateway: Some(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1))),
        enable_tcp_listener: false,
        enable_utp: false,
        enable_dht: false,
        no_engine_sandbox: true,
        snapshot_tick_ms: 50,
        vault_passphrase_file: Some(pass_file.clone()),
        ..DaemonConfig::default()
    };

    let daemon = DaemonInstance::start_live(initial_cfg.clone())
        .await
        .unwrap_or_else(|e| panic!("initial start_live failed: {e}"));
    assert!(
        daemon.session().is_vpn_nat_pmp_enabled(),
        "initial start_live with --vpn-nat-pmp must enable vpn_nat_pmp on session"
    );

    let client = ControlClient::for_local_ipc(ipc_ep.clone());
    let put_resp = client
        .raw_request(
            "PUT",
            "/api/v1/admin/network",
            &[],
            Some(br#"{"vpn_nat_pmp_enabled":false,"vpn_nat_pmp_gateway":""}"#),
        )
        .await
        .unwrap_or_else(|e| panic!("PUT /api/v1/admin/network failed: {e}"));
    assert_eq!(
        put_resp.status,
        200,
        "body: {:?}",
        String::from_utf8_lossy(&put_resp.body)
    );
    let put_json: serde_json::Value =
        serde_json::from_slice(&put_resp.body).unwrap_or_else(|e| panic!("decode put_resp: {e}"));
    assert_eq!(
        put_json.get("respawn_required").and_then(|v| v.as_bool()),
        Some(true),
        "disabling vpn_nat_pmp must request respawn: {put_json}"
    );

    let report = daemon.shutdown().await;
    assert!(report.within_3s_budget);

    // Simulate supervisor respawn: `mark_respawn_prefer_persisted` sets
    // `prefer_persisted_network = true` while retaining base CLI flags (`--vpn-nat-pmp`,
    // `--vpn-nat-pmp-gateway 10.2.0.1`).
    let mut respawn_cfg = initial_cfg;
    respawn_cfg.prefer_persisted_network = true;
    respawn_cfg.local_ipc = Some(tmp.ipc_endpoint("h11_h19_nat_pmp_respawn2"));

    let daemon2 = DaemonInstance::start_live(respawn_cfg)
        .await
        .unwrap_or_else(|e| panic!("respawn start_live failed: {e}"));
    assert!(
        !daemon2.session().is_vpn_nat_pmp_enabled(),
        "respawn with --prefer-persisted-network must honor persisted vpn_nat_pmp_enabled=false instead of stale CLI --vpn-nat-pmp"
    );

    let report2 = daemon2.shutdown().await;
    assert!(report2.within_3s_budget);
}
