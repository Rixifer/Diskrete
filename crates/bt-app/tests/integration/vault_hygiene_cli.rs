//! Vault and CLI hygiene regressions:
//! - OS-keystore-wrapped vault bootstrap + zero plaintext secrets in `state.db`
//! - Persisted LAN TLS identity (identical SPKI pin across restarts)
//! - Write-only `/api/v1/admin/secrets` endpoint & RBAC enforcement
//! - Argv `--password`/`--token` rejection, file/stdin secret load, & redacted `Debug`
//! - Atomic `initial_paused` zero tracker/peer packet guarantee
//! - CLI `list --search` percent-encoding of spaces/ampersands/CRLF/fragments

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_api::{AddTorrentRequest, ControlClient, RbacScope};
use bt_app::daemon::{VaultKeySources, resolve_or_init_vault_key_with};
use bt_app::{
    CliTargetOpts, DaemonConfig, DaemonInstance, build_client, execute_cli,
    format_list_query_string, parse_cli_args, parse_cli_args_with_stdin_reader,
    parse_daemon_args_from,
};
use bt_bencode::BencodeValue;
use bt_core::{RedactedTrackerUrl, SwarmDisk};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_net::{
    AddressFamilyPolicy, CompartmentPolicy, DnsError, DnsPolicy, DnsResolver, NetError,
    NetTransport, SimNetHarness, SimNetTransport, StrictTlsConfig, TargetEndpoint,
    TransportDatagram, TransportListener, TransportStream,
};
use bt_sim::{BoxFuture, Clock, SimClock, SimDisk, SimDiskConfig, VirtualStorage};
use bt_state::{SqliteStateStore, StateStore, StateStoreConfig};
use bt_sys::LocalIpcEndpoint;
use sha1::{Digest as _, Sha1};

struct TempVaultDir(PathBuf);

/// Short unique temp-dir name: the Unix-domain socket created under it must fit macOS's
/// 104-byte `sun_path` even below a 49-byte `$TMPDIR` (see `unix_socket_paths_fit_macos_sun_path`).
fn vault_temp_dir_name() -> String {
    let mut raw = [0_u8; 4];
    let _ = getrandom::fill(&mut raw);
    format!("bt_vh_{:08x}", u32::from_le_bytes(raw))
}

/// Name of the passphrase-wrapped vault key file written when a passphrase source is used.
#[cfg(not(windows))]
const VAULT_PASSPHRASE_WRAPPED_FILENAME: &str = "vault.key.argon2";

/// Vault passphrase file for platforms without a usable OS keystore in CI (Linux / macOS):
/// `None` on Windows, where DPAPI wraps the vault key.
fn test_vault_passphrase_file(root: &Path) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let _ = root;
        None
    }
    #[cfg(not(windows))]
    {
        let path = root.join("vault.pass");
        if !path.exists() {
            std::fs::write(&path, "test vault passphrase\n")
                .unwrap_or_else(|e| panic!("write vault passphrase file failed: {e}"));
        }
        Some(path)
    }
}

/// Asserts the vault key file expected for this platform's key source exists in `data_dir`.
fn assert_platform_vault_key_file(data_dir: &Path) {
    #[cfg(windows)]
    assert!(
        data_dir.join("vault.key.wrapped").exists(),
        "expected OS-keystore-wrapped vault key file"
    );
    #[cfg(not(windows))]
    {
        assert!(
            data_dir.join(VAULT_PASSPHRASE_WRAPPED_FILENAME).exists(),
            "expected passphrase-wrapped vault key file"
        );
        assert!(
            !data_dir.join("vault.key.wrapped").exists(),
            "no OS-keystore-wrapped key may appear when a passphrase file is the key source"
        );
    }
    assert!(
        !data_dir.join("state.vault.unprotected.key").exists(),
        "an unprotected keyfile must never be created without the explicit opt-in"
    );
}

impl TempVaultDir {
    fn new(tag: &str) -> Self {
        let _ = tag;
        let dir = std::env::temp_dir().join(vault_temp_dir_name());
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
            let name = format!(r"\\.\pipe\bt-app-vh-{tag}-{id:08x}");
            LocalIpcEndpoint::from_raw(&name)
                .unwrap_or_else(|e| panic!("pipe endpoint failed: {e}"))
        }
    }
}

impl Drop for TempVaultDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn empty_tls() -> StrictTlsConfig {
    StrictTlsConfig::with_custom_roots(std::iter::empty())
        .unwrap_or_else(|e| panic!("empty TLS init failed: {e}"))
}

fn build_torrent_with_tracker(name: &str, tracker_url: &str) -> Vec<u8> {
    let payload = vec![0x4B_u8; 16 * 1024];
    let pieces = Sha1::digest(&payload).to_vec();
    let info = BencodeValue::Dict(BTreeMap::from([
        (
            b"length".to_vec(),
            BencodeValue::Int(i64::try_from(payload.len()).unwrap_or(0)),
        ),
        (
            b"name".to_vec(),
            BencodeValue::Bytes(name.as_bytes().to_vec()),
        ),
        (b"piece length".to_vec(), BencodeValue::Int(16_384)),
        (b"pieces".to_vec(), BencodeValue::Bytes(pieces)),
    ]));
    let root = BencodeValue::Dict(BTreeMap::from([
        (
            b"announce".to_vec(),
            BencodeValue::Bytes(tracker_url.as_bytes().to_vec()),
        ),
        (b"info".to_vec(), info),
    ]));
    bt_bencode::encode_value(&root)
}

#[derive(Default)]
struct SpyCounters {
    tcp_connects: AtomicUsize,
    udp_sends: AtomicUsize,
    dns_resolves: AtomicUsize,
}

struct SpyDns {
    inner: Arc<SimNetTransport>,
    counters: Arc<SpyCounters>,
}

impl DnsResolver for SpyDns {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        family: AddressFamilyPolicy,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, DnsError>> {
        self.counters.dns_resolves.fetch_add(1, Ordering::AcqRel);
        self.inner.dns().resolve(host, family)
    }
}

struct SpyDgram {
    inner: Box<dyn TransportDatagram>,
    counters: Arc<SpyCounters>,
}

impl TransportDatagram for SpyDgram {
    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        target: &'a TargetEndpoint,
    ) -> BoxFuture<'a, Result<usize, NetError>> {
        self.counters.udp_sends.fetch_add(1, Ordering::AcqRel);
        self.inner.send_to(buf, target)
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, Result<(usize, SocketAddr), NetError>> {
        self.inner.recv_from(buf)
    }

    fn local_addr(&self) -> Result<SocketAddr, NetError> {
        self.inner.local_addr()
    }
}

struct SpyNet {
    inner: Arc<SimNetTransport>,
    counters: Arc<SpyCounters>,
    dns: SpyDns,
}

impl SpyNet {
    fn new(inner: SimNetTransport) -> (Arc<Self>, Arc<SpyCounters>) {
        let inner = Arc::new(inner);
        let counters = Arc::new(SpyCounters::default());
        let spy = Arc::new(Self {
            dns: SpyDns {
                inner: Arc::clone(&inner),
                counters: Arc::clone(&counters),
            },
            inner,
            counters: Arc::clone(&counters),
        });
        (spy, counters)
    }
}

impl NetTransport for SpyNet {
    fn policy(&self) -> &CompartmentPolicy {
        self.inner.policy()
    }

    fn is_compartment_ready(&self) -> bool {
        self.inner.is_compartment_ready()
    }

    fn connect_tcp(
        &self,
        target: TargetEndpoint,
    ) -> BoxFuture<'_, Result<Box<dyn TransportStream>, NetError>> {
        self.counters.tcp_connects.fetch_add(1, Ordering::AcqRel);
        self.inner.connect_tcp(target)
    }

    fn listen_tcp(
        &self,
        bind_port: u16,
    ) -> BoxFuture<'_, Result<Box<dyn TransportListener>, NetError>> {
        self.inner.listen_tcp(bind_port)
    }

    fn bind_udp(
        &self,
        bind_port: u16,
    ) -> BoxFuture<'_, Result<Box<dyn TransportDatagram>, NetError>> {
        Box::pin(async move {
            let inner = self.inner.bind_udp(bind_port).await?;
            Ok(Box::new(SpyDgram {
                inner,
                counters: Arc::clone(&self.counters),
            }) as Box<dyn TransportDatagram>)
        })
    }

    fn dns(&self) -> &dyn DnsResolver {
        &self.dns
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vault_lan_tls_spki_pin_and_tracker_passkey_persist_encrypted_across_restart() {
    let tmp = TempVaultDir::new("restart_vault");
    let data_dir = tmp.0.join("data");
    let save_root = tmp.0.join("downloads");
    let _ = std::fs::create_dir_all(&data_dir);
    let _ = std::fs::create_dir_all(&save_root);
    let save_str = save_root.to_string_lossy().to_string();

    let secret_passkey = "SUPER_SECRET_PASSKEY_XYZ_987";
    let secret_admin_val = "rss-secret-cookie-value-42";
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 91));
    let ipc_ep = tmp.ipc_endpoint("vault");

    // Helper to boot an isolated daemon on `data_dir` using `resolve_or_init_vault_key_with`
    // (DPAPI on Windows, an injected passphrase file elsewhere; never the process environment).
    async fn boot_sim_daemon(
        data_dir: &Path,
        save_root: &Path,
        ipc_ep: &LocalIpcEndpoint,
        lan_ip: IpAddr,
        seed: u64,
    ) -> DaemonInstance {
        let harness = SimNetHarness::new(seed);
        harness.add_interface("lan0", vec![lan_ip]);
        let transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
            CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "lan0",
            empty_tls(),
        ));
        let sim_listener = transport
            .listen_tcp(8449)
            .await
            .unwrap_or_else(|e| panic!("lan listen failed: {e}"));

        let clock = Arc::new(SimClock::new());
        let mut sim_disk = SimDisk::new(SimDiskConfig::default(), seed.wrapping_add(1));
        sim_disk.set_mounted(&save_root.to_string_lossy(), true);
        let disk = Arc::new(BtDiskEngine::with_backend(
            DiskConfig {
                probe_io_uring: false,
                io_threads: 1,
                hash_threads: 1,
                ..DiskConfig::default()
            },
            Arc::new(SimStorageBackend::new(sim_disk)),
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));

        let vault_sources = VaultKeySources {
            passphrase_file: test_vault_passphrase_file(data_dir.parent().unwrap_or(data_dir)),
            ..VaultKeySources::default()
        };
        let vault_key = resolve_or_init_vault_key_with(data_dir, &vault_sources)
            .unwrap_or_else(|e| panic!("vault key failed: {e}"));
        let state: Arc<dyn StateStore> = Arc::new(
            SqliteStateStore::open(StateStoreConfig::with_key(
                data_dir.join("state.db"),
                vault_key,
            ))
            .unwrap_or_else(|e| panic!("sqlite open failed: {e}")),
        );

        let cfg = DaemonConfig {
            data_dir: data_dir.to_path_buf(),
            approved_save_roots: vec![save_root.to_path_buf()],
            local_ipc: Some(ipc_ep.clone()),
            lan_https_bind_ip: Some(lan_ip),
            lan_https_port: 8449,
            lan_mdns_hostname: Some("diskrete-vault.local".to_owned()),
            enable_tcp_listener: false,
            enable_utp: false,
            enable_dht: false,
            snapshot_tick_ms: 50,
            ..DaemonConfig::default()
        };
        DaemonInstance::start_with_backends(
            cfg,
            clock,
            transport,
            disk as Arc<dyn SwarmDisk>,
            state,
            Some(sim_listener),
        )
        .await
        .unwrap_or_else(|e| panic!("daemon start failed: {e}"))
    }

    // Boot #1: add torrent with passkey tracker, write admin secret, capture LAN SPKI pin.
    let spki_pin_1 = {
        let daemon = boot_sim_daemon(&data_dir, &save_root, &ipc_ep, lan_ip, 0x2140_0001).await;
        let client = build_client(&CliTargetOpts {
            ipc_endpoint: Some(ipc_ep.as_display_string()),
            ..CliTargetOpts::default()
        })
        .unwrap_or_else(|e| panic!("client build failed: {e}"));

        let qr1 = client
            .create_pair_qr(Some(RbacScope::StandardRemote))
            .await
            .unwrap_or_else(|e| panic!("pair-qr 1 failed: {e}"));
        let fp1 = qr1
            .pairing_url
            .split("fp=")
            .nth(1)
            .and_then(|rest| rest.split(['#', '&']).next())
            .unwrap_or("")
            .to_owned();
        assert_eq!(fp1.len(), 64);

        let torrent_bytes = build_torrent_with_tracker(
            "vault_secret_passkey.bin",
            &format!("https://tracker.private.test/announce?passkey={secret_passkey}"),
        );
        let add_resp = client
            .add_torrent(&AddTorrentRequest {
                id: None,
                magnet: None,
                torrent_base64: Some(STANDARD.encode(torrent_bytes)),
                save_path: save_str.clone(),
                sequential: Some(false),
                paused: Some(true),
                pause_on_metadata: None,
                initial_peers: Vec::new(),
            })
            .await
            .unwrap_or_else(|e| panic!("add torrent failed: {e}"));
        assert!(add_resp.id > 0);

        // Write-only `/api/v1/admin/secrets` PUT & GET verification + StandardRemote 403 check.
        let put_body = serde_json::json!({
            "key": "rss.cookie",
            "value": secret_admin_val,
        })
        .to_string();
        let put_resp = client
            .raw_request(
                "PUT",
                "/api/v1/admin/secrets",
                &[("Content-Type", "application/json")],
                Some(put_body.as_bytes()),
            )
            .await
            .unwrap_or_else(|e| panic!("PUT admin/secrets failed: {e}"));
        assert_eq!(put_resp.status, 200);
        let put_text = String::from_utf8_lossy(&put_resp.body);
        assert!(put_text.contains("\"stored\":true"));
        assert!(!put_text.contains(secret_admin_val));

        let get_resp = client
            .raw_request("GET", "/api/v1/admin/secrets", &[], None)
            .await
            .unwrap_or_else(|e| panic!("GET admin/secrets failed: {e}"));
        assert_eq!(get_resp.status, 200);
        let get_text = String::from_utf8_lossy(&get_resp.body);
        assert!(get_text.contains("\"write_only\":true"));
        assert!(!get_text.contains(secret_admin_val));

        let std_tok = client
            .mint_token(RbacScope::StandardRemote, None, false)
            .await
            .unwrap_or_else(|e| panic!("create token failed: {e}"));
        let std_client =
            ControlClient::for_local_ipc(ipc_ep.clone()).with_bearer_token(&std_tok.raw_token);
        let std_put = std_client
            .raw_request(
                "PUT",
                "/api/v1/admin/secrets",
                &[("Content-Type", "application/json")],
                Some(put_body.as_bytes()),
            )
            .await
            .unwrap_or_else(|e| panic!("std PUT failed: {e}"));
        assert_eq!(std_put.status, 403);

        // Allow async shard tracker/info spawn write to flush before clean shutdown.
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        let report = daemon.shutdown().await;
        assert!(report.within_3s_budget);
        fp1
    };

    // Inspect raw on-disk state.db and wrapped vault key: zero plaintext passkeys/cookies!
    let db_bytes = std::fs::read(data_dir.join("state.db"))
        .unwrap_or_else(|e| panic!("read state.db failed: {e}"));
    assert!(
        !db_bytes
            .windows(secret_passkey.len())
            .any(|w| w == secret_passkey.as_bytes()),
        "tracker passkey MUST NOT appear in plaintext inside state.db"
    );
    assert!(
        !db_bytes
            .windows(secret_admin_val.len())
            .any(|w| w == secret_admin_val.as_bytes()),
        "admin vault secret MUST NOT appear in plaintext inside state.db"
    );
    assert_platform_vault_key_file(&data_dir);
    assert!(
        !data_dir.join("state.vault.key").exists(),
        "plaintext companion .vault.key must not be created when OS keystore wraps key"
    );

    // Boot #2: verify SPKI pin stays identical and torrent restored cleanly.
    {
        let daemon2 = boot_sim_daemon(&data_dir, &save_root, &ipc_ep, lan_ip, 0x2140_0099).await;
        let client2 = build_client(&CliTargetOpts {
            ipc_endpoint: Some(ipc_ep.as_display_string()),
            ..CliTargetOpts::default()
        })
        .unwrap_or_else(|e| panic!("client2 build failed: {e}"));

        let qr2 = client2
            .create_pair_qr(Some(RbacScope::StandardRemote))
            .await
            .unwrap_or_else(|e| panic!("pair-qr 2 failed: {e}"));
        let fp2 = qr2
            .pairing_url
            .split("fp=")
            .nth(1)
            .and_then(|rest| rest.split(['#', '&']).next())
            .unwrap_or("")
            .to_owned();
        assert_eq!(
            fp2, spki_pin_1,
            "persisted LAN TLS SPKI pin must survive daemon restart"
        );

        let list = client2
            .list_torrents("")
            .await
            .unwrap_or_else(|e| panic!("list after restart failed: {e}"));
        assert_eq!(list.total_torrents, 1);

        let report2 = daemon2.shutdown().await;
        assert!(report2.within_3s_budget);
    }
}

#[tokio::test]
async fn daemon_start_live_wires_dpapi_vault_and_process_hygiene() {
    let tmp = TempVaultDir::new("live_boot");
    let data_dir = tmp.0.join("live_data");
    let cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        approved_save_roots: vec![tmp.0.clone()],
        local_ipc: Some(tmp.ipc_endpoint("live")),
        enable_tcp_listener: false,
        enable_utp: false,
        enable_dht: false,
        vault_passphrase_file: test_vault_passphrase_file(&tmp.0),
        ..DaemonConfig::default()
    };
    let daemon = DaemonInstance::start_live(cfg)
        .await
        .unwrap_or_else(|e| panic!("start_live failed: {e}"));
    assert_platform_vault_key_file(&data_dir);
    let report = daemon.shutdown().await;
    assert!(report.within_3s_budget);
}

#[test]
fn argv_secret_rejection_file_stdin_and_redacted_debug() {
    let pw_secret = "SuperSecretDaemonPassword123!";
    let tok_secret = "SecretBearerTokenXYZ987";

    // 1. `--password` on daemon argv and `--token` on CLI argv MUST be rejected.
    let Err(err_pw) = parse_daemon_args_from(["--password", pw_secret]) else {
        panic!("--password argv flag must be rejected");
    };
    assert!(err_pw.contains("rejected"));

    let Err(err_tok) = parse_cli_args(["--token", tok_secret, "status"]) else {
        panic!("--token argv flag must be rejected");
    };
    assert!(err_tok.to_string().contains("rejected"));

    // 2. `--password-file`, `--token-file`, and `--token-stdin` load cleanly and redact Debug.
    let tmp = TempVaultDir::new("secrets");
    let pw_file = tmp.0.join("pw.txt");
    let tok_file = tmp.0.join("tok.txt");
    std::fs::write(&pw_file, format!("{pw_secret}\r\n"))
        .unwrap_or_else(|e| panic!("write pw_file failed: {e}"));
    std::fs::write(&tok_file, format!("{tok_secret}\n"))
        .unwrap_or_else(|e| panic!("write tok_file failed: {e}"));

    let daemon_cfg = parse_daemon_args_from(["--password-file", &pw_file.to_string_lossy()])
        .unwrap_or_else(|e| panic!("--password-file parse failed: {e}"));
    assert_eq!(daemon_cfg.remote_password.as_deref(), Some(pw_secret));
    let daemon_dbg = format!("{daemon_cfg:?}");
    assert!(daemon_dbg.contains("[REDACTED]"));
    assert!(!daemon_dbg.contains(pw_secret));

    let cli_file = parse_cli_args(["--token-file", &tok_file.to_string_lossy(), "status"])
        .unwrap_or_else(|e| panic!("--token-file parse failed: {e}"));
    assert_eq!(cli_file.target.bearer_token.as_deref(), Some(tok_secret));
    let cli_dbg = format!("{:?}", cli_file.target);
    assert!(cli_dbg.contains("[REDACTED]"));
    assert!(!cli_dbg.contains(tok_secret));

    let cli_stdin = parse_cli_args_with_stdin_reader(["--token-stdin", "status"], || {
        Ok(format!("{tok_secret}\r\n"))
    })
    .unwrap_or_else(|e| panic!("--token-stdin parse failed: {e}"));
    assert_eq!(cli_stdin.target.bearer_token.as_deref(), Some(tok_secret));

    // 3. RedactedTrackerUrl hides passkey query/path components.
    let url = RedactedTrackerUrl::new(
        "https://alice:hunter2@tracker.example.com:8443/announce?passkey=secret99",
    );
    let url_dbg = format!("{url:?} {url}");
    assert!(!url_dbg.contains("hunter2"));
    assert!(!url_dbg.contains("secret99"));
    assert!(url_dbg.contains("[REDACTED]"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn atomic_initial_paused_sends_zero_tracker_or_peer_packets() {
    let tmp = TempVaultDir::new("paused_zero_pkt");
    let data_dir = tmp.0.join("data");
    let save_root = tmp.0.join("downloads");
    let _ = std::fs::create_dir_all(&data_dir);
    let _ = std::fs::create_dir_all(&save_root);
    let save_str = save_root.to_string_lossy().to_string();

    let harness = SimNetHarness::new(0x2140_9991);
    harness.add_interface("wan0", vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44))]);
    let (spy_net, counters) = SpyNet::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "wan0",
        empty_tls(),
    ));

    let clock = Arc::new(SimClock::new());
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0x2140_9992);
    sim_disk.set_mounted(&save_str, true);
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        Arc::new(SimStorageBackend::new(sim_disk)),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let state: Arc<dyn StateStore> = Arc::new(bt_state::EphemeralStateStore::new_locked());
    let ipc_ep = tmp.ipc_endpoint("paused");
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
    let daemon = DaemonInstance::start_with_backends(
        cfg,
        Arc::clone(&clock) as Arc<dyn Clock>,
        spy_net,
        disk as Arc<dyn SwarmDisk>,
        state,
        None,
    )
    .await
    .unwrap_or_else(|e| panic!("daemon start failed: {e}"));

    let client = build_client(&CliTargetOpts {
        ipc_endpoint: Some(ipc_ep.as_display_string()),
        ..CliTargetOpts::default()
    })
    .unwrap_or_else(|e| panic!("client failed: {e}"));

    // Add both a .torrent (with peer hint & tracker) and a magnet (with peer hint & tracker) paused=true.
    let t_bytes = build_torrent_with_tracker(
        "paused_item.bin",
        "https://tracker.paused.test/announce?passkey=never_send",
    );
    client
        .add_torrent(&AddTorrentRequest {
            id: None,
            magnet: None,
            torrent_base64: Some(STANDARD.encode(t_bytes)),
            save_path: save_str.clone(),
            sequential: Some(false),
            paused: Some(true),
            pause_on_metadata: None,
            initial_peers: vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
                6881,
            )],
        })
        .await
        .unwrap_or_else(|e| panic!("paused torrent add failed: {e}"));

    client
        .add_torrent(&AddTorrentRequest {
            id: None,
            magnet: Some(
                "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=paused_mag&tr=https://tracker.paused.test/announce"
                    .to_owned(),
            ),
            torrent_base64: None,
            save_path: save_str,
            sequential: Some(false),
            paused: Some(true),
            pause_on_metadata: None,
            initial_peers: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 6)), 6882)],
        })
        .await
        .unwrap_or_else(|e| panic!("paused magnet add failed: {e}"));

    for _ in 0..5_u8 {
        clock.advance_ms(500);
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    assert_eq!(counters.tcp_connects.load(Ordering::Acquire), 0);
    assert_eq!(counters.udp_sends.load(Ordering::Acquire), 0);
    assert_eq!(counters.dns_resolves.load(Ordering::Acquire), 0);

    let list = client
        .list_torrents("")
        .await
        .unwrap_or_else(|e| panic!("list failed: {e}"));
    assert_eq!(list.total_torrents, 2);
    assert!(list.items.iter().all(|t| t.paused));

    let report = daemon.shutdown().await;
    assert!(report.within_3s_budget);
}

#[tokio::test]
async fn cli_list_search_percent_encodes_spaces_crlf_ampersands_and_fragments() {
    let qs = format_list_query_string(
        Some("seeding&extra"),
        Some("foo bar&x=1\r\nHost: evil#frag"),
        Some("name desc"),
        true,
        Some(10),
        Some(25),
    );
    assert!(!qs.contains(' '));
    assert!(!qs.contains('\r'));
    assert!(!qs.contains('\n'));
    assert!(!qs.contains('#'));
    assert!(qs.contains("filter=seeding%26extra"));
    assert!(qs.contains("search=foo%20bar%26x%3D1%0D%0AHost%3A%20evil%23frag"));
    assert!(qs.contains("sort=name%20desc"));
    assert!(qs.contains("desc=1&offset=10&limit=25"));

    // End-to-end CLI parse + execute against live daemon must succeed with injected CRLF/#/& in search.
    let tmp = TempVaultDir::new("cli_qs");
    let data_dir = tmp.0.join("data");
    let _ = std::fs::create_dir_all(&data_dir);
    let ipc_ep = tmp.ipc_endpoint("cliqs");
    let cfg = DaemonConfig {
        data_dir,
        approved_save_roots: vec![tmp.0.clone()],
        local_ipc: Some(ipc_ep.clone()),
        enable_tcp_listener: false,
        enable_utp: false,
        enable_dht: false,
        vault_passphrase_file: test_vault_passphrase_file(&tmp.0),
        ..DaemonConfig::default()
    };
    let daemon = DaemonInstance::start_live(cfg)
        .await
        .unwrap_or_else(|e| panic!("daemon live start failed: {e}"));

    let parsed = parse_cli_args([
        "--ipc",
        &ipc_ep.as_display_string(),
        "list",
        "--search",
        "foo bar&x=1\r\nHost: evil#frag",
    ])
    .unwrap_or_else(|e| panic!("parse_cli_args failed: {e}"));
    let client = build_client(&parsed.target).unwrap_or_else(|e| panic!("client failed: {e}"));
    let out = execute_cli(&client, &parsed.command)
        .await
        .unwrap_or_else(|e| panic!("execute_cli list with hostile search failed: {e}"));
    assert!(out.human_text.contains("matching=0/0"));

    let _ = daemon.shutdown().await;
}

/// macOS limits `sockaddr_un.sun_path` to 104 bytes and its per-user `$TMPDIR` is typically 49
/// bytes long, so every Unix-socket path these tests create must stay below 100 bytes there.
#[cfg(unix)]
#[test]
fn unix_socket_paths_fit_macos_sun_path() {
    // Shape of a real macOS `$TMPDIR`: 49 bytes including the trailing slash.
    let tmp_root = format!("/var/folders/zz/{}/T/", "z".repeat(30));
    assert_eq!(tmp_root.len(), 49);
    let dir = PathBuf::from(tmp_root).join(vault_temp_dir_name());
    for ipc_dir in [dir.clone(), dir.join("data"), dir.join("live_data")] {
        let sock = LocalIpcEndpoint::from_data_dir(&ipc_dir).as_display_string();
        assert!(
            sock.len() < 100,
            "socket path '{sock}' is {} bytes; must stay below 100 for macOS sun_path",
            sock.len()
        );
    }
}
