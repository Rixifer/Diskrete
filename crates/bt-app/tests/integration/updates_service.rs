//! Integration tests for opt-in compartment-routed release updates, verified streaming
//! `.part` downloads, anti-rollback `seq` persistence, and 6-scope RBAC enforcement (`bt-app`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bt_api::{
    ControlClient, LanTlsIdentity, RbacScope, UpdateConfig, UpdateConfigPatch,
    UpdateDownloadRequest, hex_encode,
};
use bt_app::{
    DaemonConfig, DaemonInstance, ReleaseArtifact, ReleaseManifest, UPDATES_CONFIG_META_KEY,
    UPDATES_MIN_SEQ_META_KEY, default_session_config,
};
use bt_core::SwarmDisk;
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_net::{
    AddressFamilyPolicy, CompartmentPolicy, DnsError, DnsPolicy, DnsResolver, NetError,
    NetTransport, RustlsServerStream, SimNetHarness, SimNetTransport, StrictTlsConfig,
    TargetEndpoint, TransportDatagram, TransportListener, TransportStream,
};
use bt_sim::{BoxFuture, Clock, SimClock, SimDisk, SimDiskConfig, VirtualStorage as _};
use bt_state::{EphemeralStateStore, SqliteStateStore, StateStore, StateStoreConfig, VaultKey};
use bt_sys::ipc::LocalIpcEndpoint;
use ed25519_dalek::{Signer as _, SigningKey};
use sha2::{Digest as _, Sha256};

fn must<T, E: std::fmt::Display>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{ctx}: {e}"),
    }
}

struct TempUpdateDir(PathBuf);

impl TempUpdateDir {
    fn new() -> Self {
        let mut raw = [0_u8; 4];
        let _ = getrandom::fill(&mut raw);
        let dir = std::env::temp_dir().join(format!("bt_up_{:08x}", u32::from_le_bytes(raw)));
        must(std::fs::create_dir_all(&dir), "mkdir temp update dir");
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
            use std::time::{SystemTime, UNIX_EPOCH};

            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let name = format!(r"\\.\pipe\bt-up-{tag}-{}-{nonce}", std::process::id());
            must(LocalIpcEndpoint::from_raw(&name), "pipe endpoint")
        }
    }
}

impl Drop for TempUpdateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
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

struct SpyDatagram {
    inner: Box<dyn TransportDatagram>,
    counters: Arc<SpyCounters>,
}

impl TransportDatagram for SpyDatagram {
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
    ) -> BoxFuture<'a, Result<(usize, std::net::SocketAddr), NetError>> {
        self.inner.recv_from(buf)
    }

    fn local_addr(&self) -> Result<std::net::SocketAddr, NetError> {
        self.inner.local_addr()
    }
}

struct SpyTransport {
    inner: Arc<SimNetTransport>,
    counters: Arc<SpyCounters>,
    dns: SpyDns,
}

impl SpyTransport {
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

impl NetTransport for SpyTransport {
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
            Ok(Box::new(SpyDatagram {
                inner,
                counters: Arc::clone(&self.counters),
            }) as Box<dyn TransportDatagram>)
        })
    }

    fn dns(&self) -> &dyn DnsResolver {
        &self.dns
    }
}

#[derive(Clone)]
enum MockRouteReply {
    Bytes(Vec<u8>),
    Chunked(Vec<u8>),
    Redirect(String),
}

fn spawn_https_release_server(
    mut listener: Box<dyn TransportListener>,
    identity: LanTlsIdentity,
    routes: Arc<Mutex<BTreeMap<String, MockRouteReply>>>,
    captured_headers: Arc<Mutex<Vec<String>>>,
) -> tokio::task::JoinHandle<()> {
    let server_cfg = identity.server_config;
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let cfg = Arc::clone(&server_cfg);
            let routes = Arc::clone(&routes);
            let captured = Arc::clone(&captured_headers);
            tokio::spawn(async move {
                let Ok(mut tls) = RustlsServerStream::accept(tcp, cfg).await else {
                    return;
                };
                let mut buf = Vec::new();
                let mut tmp = [0_u8; 2048];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let Ok(n) = tls.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    if let Some(s) = tmp.get(..n) {
                        buf.extend_from_slice(s);
                    }
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                captured
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(head.clone());

                let path = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_owned();

                let reply = routes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&path)
                    .cloned();

                let wire: Vec<u8> = match reply {
                    Some(MockRouteReply::Bytes(body)) => {
                        let mut out = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .into_bytes();
                        out.extend_from_slice(&body);
                        out
                    }
                    Some(MockRouteReply::Chunked(body)) => {
                        let mid = body.len() / 2;
                        let part_a = body.get(..mid).unwrap_or(&[]);
                        let part_b = body.get(mid..).unwrap_or(&[]);
                        let mut out =
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                                .to_vec();
                        if !part_a.is_empty() {
                            out.extend_from_slice(format!("{:x}\r\n", part_a.len()).as_bytes());
                            out.extend_from_slice(part_a);
                            out.extend_from_slice(b"\r\n");
                        }
                        if !part_b.is_empty() {
                            out.extend_from_slice(format!("{:x}\r\n", part_b.len()).as_bytes());
                            out.extend_from_slice(part_b);
                            out.extend_from_slice(b"\r\n");
                        }
                        out.extend_from_slice(b"0\r\n\r\n");
                        out
                    }
                    Some(MockRouteReply::Redirect(location)) => format!(
                        "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    .into_bytes(),
                    None => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                };

                let _ = tls.write(&wire).await;
                let _ = tls.flush().await;
                let _ = tls.shutdown().await;
            });
        }
    })
}

fn signed_manifest_and_sig(
    signing_key: &SigningKey,
    version: &str,
    seq: Option<u64>,
    target: &str,
    filename: &str,
    payload: &[u8],
) -> (ReleaseManifest, Vec<u8>, Vec<u8>) {
    let digest: [u8; 32] = Sha256::digest(payload).into();
    let manifest = ReleaseManifest {
        version: version.to_owned(),
        tag: format!("v{version}"),
        published_at: "2026-12-09T00:00:00Z".to_owned(),
        seq,
        expires_at: None,
        artifacts: vec![ReleaseArtifact {
            target: target.to_owned(),
            filename: filename.to_owned(),
            sha256: hex_encode(&digest),
            size_bytes: u64::try_from(payload.len()).unwrap_or(0),
        }],
    };
    let manifest_bytes = must(serde_json::to_vec_pretty(&manifest), "serialize manifest");
    let sig_bytes = signing_key.sign(&manifest_bytes).to_bytes().to_vec();
    (manifest, manifest_bytes, sig_bytes)
}

fn make_sim_disk(save_root: &Path, seed: u64, clock: Arc<dyn Clock>) -> Arc<dyn SwarmDisk> {
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), seed);
    sim_disk.set_mounted(&save_root.to_string_lossy(), true);
    Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        Arc::new(SimStorageBackend::new(sim_disk)),
        clock,
    ))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn updates_service_compartment_check_verified_download_and_sqlite_persistence() {
    let tmp = TempUpdateDir::new();
    let save_root = tmp.0.join("downloads");
    let data_dir = tmp.0.join("data");
    must(std::fs::create_dir_all(&save_root), "mkdir save_root");
    must(std::fs::create_dir_all(&data_dir), "mkdir data_dir");

    let harness = SimNetHarness::new(0x0050_DA7A);
    let cli_ip = IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2));
    let srv_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77));
    harness.add_interface("cli", vec![cli_ip]);
    harness.add_interface("srv", vec![srv_ip]);

    let identity = must(LanTlsIdentity::generate(srv_ip, None), "LanTlsIdentity");
    let client_tls = must(
        StrictTlsConfig::with_pinned_spki_sha256(identity.spki_sha256),
        "pinned TLS",
    );
    let srv_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "srv",
        client_tls.clone(),
    );
    let listener = must(srv_tr.listen_tcp(443).await, "listen 443");

    let signing_key = SigningKey::from_bytes(&[0x44_u8; 32]);
    let pubkey_hex = hex_encode(signing_key.verifying_key().as_bytes());
    let msi_payload = b"verified-windows-msi-installer-bytes-0.4.0".to_vec();
    let (_, m04_bytes, m04_sig) = signed_manifest_and_sig(
        &signing_key,
        "0.4.0",
        Some(10),
        "x86_64-pc-windows-msvc",
        "Diskrete_0.4.0_x64_en-US.msi",
        &msi_payload,
    );
    let chunked_payload = vec![0x5A_u8; 9_123];
    let (_, m05_bytes, m05_sig) = signed_manifest_and_sig(
        &signing_key,
        "0.5.0",
        Some(12),
        "x86_64-pc-windows-msvc",
        "Diskrete_0.5.0_x64_en-US.msi",
        &chunked_payload,
    );

    let routes = Arc::new(Mutex::new(BTreeMap::from([
        (
            "/release-manifest.json".to_owned(),
            MockRouteReply::Bytes(m04_bytes),
        ),
        (
            "/release-manifest.json.sig".to_owned(),
            MockRouteReply::Bytes(m04_sig),
        ),
        (
            "/Diskrete_0.4.0_x64_en-US.msi".to_owned(),
            MockRouteReply::Bytes(msi_payload.clone()),
        ),
        (
            "/chunked/release-manifest.json".to_owned(),
            MockRouteReply::Bytes(m05_bytes),
        ),
        (
            "/chunked/release-manifest.json.sig".to_owned(),
            MockRouteReply::Bytes(m05_sig),
        ),
        (
            "/chunked/Diskrete_0.5.0_x64_en-US.msi".to_owned(),
            MockRouteReply::Chunked(chunked_payload.clone()),
        ),
    ])));
    let captured_headers: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let srv_task = spawn_https_release_server(
        listener,
        identity,
        Arc::clone(&routes),
        Arc::clone(&captured_headers),
    );

    let cli_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli",
        client_tls.clone(),
    );
    let (spy_tr, counters) = SpyTransport::new(cli_tr);
    let clock: Arc<dyn Clock> = Arc::new(SimClock::new());
    let disk = make_sim_disk(&save_root, 0x0050_DA7B, Arc::clone(&clock));
    let vault_key = must(VaultKey::generate(), "vault key");
    let state = Arc::new(must(
        SqliteStateStore::open(StateStoreConfig::with_key(
            data_dir.join("state.db"),
            vault_key,
        )),
        "open sqlite",
    ));

    let admin_tok = "adm_tok_updates_1".to_owned();
    let desktop_tok = "dsk_tok_updates_1".to_owned();
    let cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        approved_save_roots: vec![save_root],
        session_config: default_session_config(),
        local_ipc: Some(tmp.ipc_endpoint("svc")),
        compartment_policy: CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        require_local_ipc_auth: true,
        bootstrap_admin_token: Some(admin_tok.clone()),
        bootstrap_desktop_token: Some(desktop_tok.clone()),
        enable_tcp_listener: false,
        enable_utp: false,
        enable_dht: false,
        updates: UpdateConfig::default(),
        ..DaemonConfig::default()
    };

    let daemon = must(
        DaemonInstance::start_with_backends(
            cfg,
            clock,
            spy_tr,
            disk,
            Arc::clone(&state) as Arc<dyn StateStore>,
            None,
        )
        .await,
        "start daemon",
    );
    assert!(!daemon.updater().is_background_task_running());
    assert_eq!(counters.tcp_connects.load(Ordering::Acquire), 0);
    assert_eq!(counters.dns_resolves.load(Ordering::Acquire), 0);

    daemon.updater().set_pinned_pubkey_hex(Some(pubkey_hex));
    daemon.updater().set_tls_config(client_tls);
    daemon.updater().set_current_version("0.3.3");
    daemon.updater().set_target_triple("x86_64-pc-windows-msvc");

    let admin_cli = ControlClient::for_local_ipc(daemon.local_ipc_endpoint().clone())
        .with_bearer_token(admin_tok);
    let desktop_cli = ControlClient::for_local_ipc(daemon.local_ipc_endpoint().clone())
        .with_bearer_token(desktop_tok);

    let initial = must(desktop_cli.get_update_status().await, "get initial status");
    assert!(!initial.config.auto_check_enabled);
    assert_eq!(initial.config.check_interval_hours, 24);
    assert!(initial.pinned_key_configured);
    assert_eq!(initial.target_triple, "x86_64-pc-windows-msvc");
    assert_eq!(initial.min_seq, None);

    // DesktopUi cannot override or clear manifest_url (403 Forbidden).
    let desktop_url_override = must(
        desktop_cli
            .request_json(
                "PUT",
                "/api/v1/system/updates/config",
                &UpdateConfigPatch {
                    manifest_url: Some("https://203.0.113.77/release-manifest.json".to_owned()),
                    ..UpdateConfigPatch::default()
                },
            )
            .await,
        "desktop manifest_url attempt",
    );
    assert_eq!(desktop_url_override.status, 403);
    let desktop_url_clear = must(
        desktop_cli
            .request_json(
                "PUT",
                "/api/v1/system/updates/config",
                &UpdateConfigPatch {
                    clear_manifest_url: Some(true),
                    ..UpdateConfigPatch::default()
                },
            )
            .await,
        "desktop clear_manifest_url attempt",
    );
    assert_eq!(desktop_url_clear.status, 403);

    // DesktopUi can toggle auto_check_enabled and check_interval_hours (clamped 6..=168).
    let desktop_cfg = must(
        desktop_cli
            .set_update_config(&UpdateConfigPatch {
                auto_check_enabled: Some(true),
                check_interval_hours: Some(2),
                ..UpdateConfigPatch::default()
            })
            .await,
        "desktop toggle auto_check",
    );
    assert!(desktop_cfg.config.auto_check_enabled);
    assert_eq!(desktop_cfg.config.check_interval_hours, 6);
    assert!(daemon.updater().is_background_task_running());

    let desktop_off = must(
        desktop_cli
            .set_update_config(&UpdateConfigPatch {
                auto_check_enabled: Some(false),
                check_interval_hours: Some(300),
                ..UpdateConfigPatch::default()
            })
            .await,
        "desktop disable auto_check",
    );
    assert!(!desktop_off.config.auto_check_enabled);
    assert_eq!(desktop_off.config.check_interval_hours, 168);
    assert!(!daemon.updater().is_background_task_running());

    // Admin configures custom manifest_url and verifies SQLite persistence.
    let admin_cfg = must(
        admin_cli
            .set_update_config(&UpdateConfigPatch {
                manifest_url: Some("https://203.0.113.77/release-manifest.json".to_owned()),
                check_interval_hours: Some(24),
                ..UpdateConfigPatch::default()
            })
            .await,
        "admin set manifest_url",
    );
    assert_eq!(
        admin_cfg.effective_manifest_url,
        "https://203.0.113.77/release-manifest.json"
    );
    let persisted_cfg_bytes = must(
        state.load_meta(UPDATES_CONFIG_META_KEY).await,
        "load updates_config",
    )
    .unwrap_or_else(|| panic!("updates_config missing from SQLite"));
    let persisted_cfg: UpdateConfig = must(
        serde_json::from_slice(&persisted_cfg_bytes),
        "decode updates_config",
    );
    assert_eq!(
        persisted_cfg.manifest_url.as_deref(),
        Some("https://203.0.113.77/release-manifest.json")
    );

    // Verified check over compartment + SQLite min_seq persistence.
    let checked = must(desktop_cli.check_for_updates().await, "check_for_updates");
    assert_eq!(checked.min_seq, Some(10));
    let cand = checked
        .candidate
        .unwrap_or_else(|| panic!("expected candidate view"));
    assert_eq!(cand.version, "0.4.0");
    assert!(cand.signature_verified);
    assert!(cand.is_newer_than_current);
    assert_eq!(
        cand.recommended_artifact
            .as_ref()
            .map(|a| a.filename.as_str()),
        Some("Diskrete_0.4.0_x64_en-US.msi")
    );
    let persisted_seq_bytes = must(
        state.load_meta(UPDATES_MIN_SEQ_META_KEY).await,
        "load updates_min_seq",
    )
    .unwrap_or_else(|| panic!("updates_min_seq missing from SQLite"));
    let persisted_seq: u64 = must(
        serde_json::from_slice(&persisted_seq_bytes),
        "decode updates_min_seq",
    );
    assert_eq!(persisted_seq, 10);

    // Streaming verified artifact download + atomic rename + already_downloaded idempotency.
    let dl = must(
        desktop_cli
            .download_update(&UpdateDownloadRequest::default())
            .await,
        "download_update",
    );
    assert!(dl.verified);
    assert!(!dl.already_downloaded);
    assert_eq!(dl.filename, "Diskrete_0.4.0_x64_en-US.msi");
    let final_path = data_dir
        .join("updates")
        .join("0.4.0")
        .join("Diskrete_0.4.0_x64_en-US.msi");
    assert_eq!(PathBuf::from(&dl.downloaded_path), final_path);
    assert_eq!(
        must(std::fs::read(&final_path), "read downloaded msi"),
        msi_payload
    );
    assert!(
        !data_dir
            .join("updates")
            .join("0.4.0")
            .join("Diskrete_0.4.0_x64_en-US.msi.part")
            .exists()
    );

    let dl_again = must(
        desktop_cli
            .download_update(&UpdateDownloadRequest::default())
            .await,
        "second download_update",
    );
    assert!(dl_again.already_downloaded);
    assert!(dl_again.verified);

    // Chunked transfer encoding download also streams, verifies, and cleans `.part`.
    let _ = must(
        admin_cli
            .set_update_config(&UpdateConfigPatch {
                manifest_url: Some("https://203.0.113.77/chunked/release-manifest.json".to_owned()),
                ..UpdateConfigPatch::default()
            })
            .await,
        "admin switch to chunked manifest",
    );
    let checked_chunked = must(desktop_cli.check_for_updates().await, "check chunked");
    assert_eq!(checked_chunked.min_seq, Some(12));
    let dl_chunked = must(
        desktop_cli
            .download_update(&UpdateDownloadRequest::default())
            .await,
        "download chunked",
    );
    assert!(dl_chunked.verified);
    assert!(!dl_chunked.already_downloaded);
    let chunked_path = data_dir
        .join("updates")
        .join("0.5.0")
        .join("Diskrete_0.5.0_x64_en-US.msi");
    assert_eq!(
        must(std::fs::read(&chunked_path), "read chunked msi"),
        chunked_payload
    );

    // Zero telemetry headers sent across all HTTPS release requests.
    {
        let heads = captured_headers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(heads.len() >= 6);
        for head in heads.iter() {
            let lower = head.to_ascii_lowercase();
            assert!(!lower.contains("user-agent:"), "leaked User-Agent: {head}");
            assert!(!lower.contains("cookie:"), "leaked Cookie: {head}");
            assert!(
                !lower.contains("authorization:"),
                "leaked Authorization: {head}"
            );
            assert!(!lower.contains("referer:"), "leaked Referer: {head}");
            assert!(!lower.contains("x-"), "leaked X-* header: {head}");
        }
    }

    let report = daemon.shutdown().await;
    assert!(report.within_3s_budget);
    srv_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn updates_service_rejects_tampered_hash_size_rollback_and_cleans_part_files() {
    let tmp = TempUpdateDir::new();
    let data_dir = tmp.0.join("data");
    must(std::fs::create_dir_all(&data_dir), "mkdir data_dir");

    let harness = SimNetHarness::new(0x0050_BAD1);
    let cli_ip = IpAddr::V4(Ipv4Addr::new(10, 89, 0, 2));
    let srv_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88));
    harness.add_interface("cli", vec![cli_ip]);
    harness.add_interface("srv", vec![srv_ip]);

    let identity = must(LanTlsIdentity::generate(srv_ip, None), "LanTlsIdentity");
    let client_tls = must(
        StrictTlsConfig::with_pinned_spki_sha256(identity.spki_sha256),
        "pinned TLS",
    );
    let srv_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "srv",
        client_tls.clone(),
    );
    let listener = must(srv_tr.listen_tcp(443).await, "listen 443");

    let signing_key = SigningKey::from_bytes(&[0x61_u8; 32]);
    let pubkey_hex = hex_encode(signing_key.verifying_key().as_bytes());

    let real_payload = b"expected-release-binary-payload-v0.6.0".to_vec();
    let mut bad_hash_payload = real_payload.clone();
    if let Some(first) = bad_hash_payload.first_mut() {
        *first ^= 0xFF;
    }
    let truncated_payload = b"too-short".to_vec();

    let (_, m06_bytes, m06_sig) = signed_manifest_and_sig(
        &signing_key,
        "0.6.0",
        Some(10),
        "x86_64-unknown-linux-gnu",
        "diskrete-v0.6.0-x86_64-unknown-linux-gnu.tar.gz",
        &real_payload,
    );
    let (_, m_rollback_bytes, m_rollback_sig) = signed_manifest_and_sig(
        &signing_key,
        "0.7.0",
        Some(9),
        "x86_64-unknown-linux-gnu",
        "diskrete-v0.7.0-x86_64-unknown-linux-gnu.tar.gz",
        &real_payload,
    );
    let (_, m_noseq_bytes, m_noseq_sig) = signed_manifest_and_sig(
        &signing_key,
        "0.7.0",
        None,
        "x86_64-unknown-linux-gnu",
        "diskrete-v0.7.0-x86_64-unknown-linux-gnu.tar.gz",
        &real_payload,
    );

    let routes = Arc::new(Mutex::new(BTreeMap::from([
        (
            "/release-manifest.json".to_owned(),
            MockRouteReply::Bytes(m06_bytes),
        ),
        (
            "/release-manifest.json.sig".to_owned(),
            MockRouteReply::Bytes(m06_sig),
        ),
        (
            "/diskrete-v0.6.0-x86_64-unknown-linux-gnu.tar.gz".to_owned(),
            MockRouteReply::Bytes(bad_hash_payload),
        ),
        (
            "/rollback/release-manifest.json".to_owned(),
            MockRouteReply::Bytes(m_rollback_bytes),
        ),
        (
            "/rollback/release-manifest.json.sig".to_owned(),
            MockRouteReply::Bytes(m_rollback_sig),
        ),
        (
            "/noseq/release-manifest.json".to_owned(),
            MockRouteReply::Bytes(m_noseq_bytes),
        ),
        (
            "/noseq/release-manifest.json.sig".to_owned(),
            MockRouteReply::Bytes(m_noseq_sig),
        ),
    ])));
    let captured_headers: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let srv_task =
        spawn_https_release_server(listener, identity, Arc::clone(&routes), captured_headers);

    let cli_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli",
        client_tls.clone(),
    );
    let (spy_tr, counters) = SpyTransport::new(cli_tr);
    let vault_key = must(VaultKey::generate(), "vault key");
    let state = Arc::new(must(
        SqliteStateStore::open(StateStoreConfig::with_key(
            data_dir.join("state.db"),
            vault_key,
        )),
        "open sqlite",
    ));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let updater = bt_app::ReleaseUpdater::new(
        Arc::clone(&spy_tr) as Arc<dyn NetTransport>,
        client_tls.clone(),
        Arc::clone(&state) as Arc<dyn StateStore>,
        data_dir.clone(),
        UpdateConfig {
            auto_check_enabled: false,
            check_interval_hours: 24,
            manifest_url: Some("https://203.0.113.88/release-manifest.json".to_owned()),
        },
        None,
        shutdown_rx.clone(),
    );
    updater.set_current_version("0.3.3");
    updater.set_target_triple("x86_64-unknown-linux-gnu");

    // Unconfigured pinned key fails closed before making any network request.
    updater.set_pinned_pubkey_hex(None);
    let no_key_err = bt_api::UpdateService::check_now(&*updater).await;
    assert!(no_key_err.is_err());
    assert_eq!(counters.tcp_connects.load(Ordering::Acquire), 0);

    updater.set_pinned_pubkey_hex(Some(pubkey_hex.clone()));
    let checked = must(
        bt_api::UpdateService::check_now(&*updater).await,
        "valid check seq=10",
    );
    assert_eq!(checked.min_seq, Some(10));

    // 1. Tampered SHA-256 fails closed and unlinks `.part`.
    let bad_hash_err =
        bt_api::UpdateService::download_update(&*updater, UpdateDownloadRequest::default()).await;
    assert!(bad_hash_err.is_err());
    let ver_dir = data_dir.join("updates").join("0.6.0");
    assert!(
        !ver_dir
            .join("diskrete-v0.6.0-x86_64-unknown-linux-gnu.tar.gz.part")
            .exists()
    );
    assert!(
        !ver_dir
            .join("diskrete-v0.6.0-x86_64-unknown-linux-gnu.tar.gz")
            .exists()
    );

    // 2. Size mismatch (truncated) fails closed and unlinks `.part`.
    routes
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(
            "/diskrete-v0.6.0-x86_64-unknown-linux-gnu.tar.gz".to_owned(),
            MockRouteReply::Bytes(truncated_payload),
        );
    assert!(
        bt_api::UpdateService::download_update(&*updater, UpdateDownloadRequest::default())
            .await
            .is_err()
    );
    assert!(
        !ver_dir
            .join("diskrete-v0.6.0-x86_64-unknown-linux-gnu.tar.gz.part")
            .exists()
    );

    // 3. HTTPS -> HTTP redirect downgrade on artifact URL fails closed and leaves no `.part`.
    routes
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(
            "/diskrete-v0.6.0-x86_64-unknown-linux-gnu.tar.gz".to_owned(),
            MockRouteReply::Redirect(
                "http://203.0.113.88/diskrete-v0.6.0-x86_64-unknown-linux-gnu.tar.gz".to_owned(),
            ),
        );
    assert!(
        bt_api::UpdateService::download_update(&*updater, UpdateDownloadRequest::default())
            .await
            .is_err()
    );
    assert!(
        !ver_dir
            .join("diskrete-v0.6.0-x86_64-unknown-linux-gnu.tar.gz.part")
            .exists()
    );

    // 4. Persisted SQLite `min_seq` rejects seq=9 and seq=None rollbacks across reload.
    let loaded_min_seq_bytes = must(
        state.load_meta(UPDATES_MIN_SEQ_META_KEY).await,
        "load min_seq",
    )
    .unwrap_or_else(|| panic!("expected persisted min_seq"));
    let loaded_min_seq: u64 = must(
        serde_json::from_slice(&loaded_min_seq_bytes),
        "decode min_seq",
    );
    assert_eq!(loaded_min_seq, 10);

    let reloaded = bt_app::ReleaseUpdater::new(
        Arc::clone(&spy_tr) as Arc<dyn NetTransport>,
        client_tls,
        state as Arc<dyn StateStore>,
        data_dir,
        UpdateConfig {
            auto_check_enabled: false,
            check_interval_hours: 24,
            manifest_url: Some("https://203.0.113.88/rollback/release-manifest.json".to_owned()),
        },
        Some(loaded_min_seq),
        shutdown_rx,
    );
    reloaded.set_pinned_pubkey_hex(Some(pubkey_hex));
    reloaded.set_current_version("0.3.3");
    assert!(bt_api::UpdateService::check_now(&*reloaded).await.is_err());

    let _ = must(
        bt_api::UpdateService::update_config(
            &*reloaded,
            UpdateConfigPatch {
                manifest_url: Some("https://203.0.113.88/noseq/release-manifest.json".to_owned()),
                ..UpdateConfigPatch::default()
            },
            RbacScope::Admin,
        )
        .await,
        "switch to noseq manifest",
    );
    assert!(bt_api::UpdateService::check_now(&*reloaded).await.is_err());
    assert_eq!(reloaded.snapshot().min_seq, Some(10));

    // 5. Opt-in background schedule runs when enabled and stops cleanly.
    reloaded.set_background_interval_override(Some(Duration::from_millis(25)));
    let _ = must(
        bt_api::UpdateService::update_config(
            &*reloaded,
            UpdateConfigPatch {
                auto_check_enabled: Some(true),
                manifest_url: Some("https://203.0.113.88/release-manifest.json".to_owned()),
                ..UpdateConfigPatch::default()
            },
            RbacScope::Admin,
        )
        .await,
        "enable background schedule",
    );
    assert!(reloaded.is_background_task_running());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(reloaded.snapshot().candidate.is_some());
    reloaded.stop_background_task();
    assert!(!reloaded.is_background_task_running());
    let _ = shutdown_tx.send(true);
    srv_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn updates_service_enforces_six_scope_rbac_matrix_and_zero_background_tasks_by_default() {
    let tmp = TempUpdateDir::new();
    let save_root = tmp.0.join("downloads");
    let data_dir = tmp.0.join("data");
    must(std::fs::create_dir_all(&save_root), "mkdir save_root");
    must(std::fs::create_dir_all(&data_dir), "mkdir data_dir");

    let harness = SimNetHarness::new(0x0050_EBAC);
    harness.add_interface("wan0", vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 30))]);
    let empty_tls = must(
        StrictTlsConfig::with_custom_roots(std::iter::empty()),
        "empty tls",
    );
    let raw_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "wan0",
        empty_tls,
    );
    let (spy_tr, counters) = SpyTransport::new(raw_tr);
    let clock: Arc<dyn Clock> = Arc::new(SimClock::new());
    let disk = make_sim_disk(&save_root, 0x0050_EBAD, Arc::clone(&clock));

    let admin_tok = "rbac_admin_upd".to_owned();
    let desktop_tok = "rbac_desktop_upd".to_owned();
    let cfg = DaemonConfig {
        data_dir,
        approved_save_roots: vec![save_root],
        session_config: default_session_config(),
        local_ipc: Some(tmp.ipc_endpoint("rbac")),
        compartment_policy: CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        require_local_ipc_auth: true,
        bootstrap_admin_token: Some(admin_tok.clone()),
        bootstrap_desktop_token: Some(desktop_tok.clone()),
        enable_tcp_listener: false,
        enable_utp: false,
        enable_dht: false,
        ..DaemonConfig::default()
    };

    let daemon = must(
        DaemonInstance::start_with_backends(
            cfg,
            clock,
            spy_tr,
            disk,
            Arc::new(EphemeralStateStore::new_locked()),
            None,
        )
        .await,
        "start daemon",
    );
    assert!(!daemon.updater().is_background_task_running());

    let admin_cli = ControlClient::for_local_ipc(daemon.local_ipc_endpoint().clone())
        .with_bearer_token(admin_tok);
    let desktop_cli = ControlClient::for_local_ipc(daemon.local_ipc_endpoint().clone())
        .with_bearer_token(desktop_tok);

    for scope in [
        RbacScope::ReadOnly,
        RbacScope::StreamOnly,
        RbacScope::StandardRemote,
        RbacScope::ArrAutomation,
    ] {
        let cred = must(admin_cli.mint_token(scope, None, false).await, "mint scope");
        let cli = ControlClient::for_local_ipc(daemon.local_ipc_endpoint().clone())
            .with_bearer_token(cred.raw_token);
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
            let resp = must(cli.raw_request(method, path, &[], body).await, path);
            assert_eq!(
                resp.status, 403,
                "{scope:?} must get 403 on {method} {path}"
            );
        }
    }

    let desktop_get = must(
        desktop_cli
            .raw_request("GET", "/api/v1/system/updates", &[], None)
            .await,
        "desktop get updates",
    );
    assert_eq!(desktop_get.status, 200);

    let desktop_manifest_put = must(
        desktop_cli
            .request_json(
                "PUT",
                "/api/v1/system/updates/config",
                &UpdateConfigPatch {
                    manifest_url: Some("https://203.0.113.1/release-manifest.json".to_owned()),
                    ..UpdateConfigPatch::default()
                },
            )
            .await,
        "desktop manifest_url put",
    );
    assert_eq!(desktop_manifest_put.status, 403);

    let admin_manifest_put = must(
        admin_cli
            .set_update_config(&UpdateConfigPatch {
                manifest_url: Some("https://203.0.113.1/release-manifest.json".to_owned()),
                ..UpdateConfigPatch::default()
            })
            .await,
        "admin manifest_url put",
    );
    assert_eq!(
        admin_manifest_put.effective_manifest_url,
        "https://203.0.113.1/release-manifest.json"
    );

    assert_eq!(counters.tcp_connects.load(Ordering::Acquire), 0);
    assert_eq!(counters.udp_sends.load(Ordering::Acquire), 0);
    assert_eq!(counters.dns_resolves.load(Ordering::Acquire), 0);

    let report = daemon.shutdown().await;
    assert!(report.within_3s_budget);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn updates_service_background_stages_standalone_and_detects_prestaged_artifacts() {
    let tmp = TempUpdateDir::new();
    let data_dir = tmp.0.join("data");
    must(std::fs::create_dir_all(&data_dir), "mkdir data_dir");

    let harness = SimNetHarness::new(0x0050_57A6);
    let cli_ip = IpAddr::V4(Ipv4Addr::new(10, 91, 0, 2));
    let srv_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 91));
    harness.add_interface("cli", vec![cli_ip]);
    harness.add_interface("srv", vec![srv_ip]);

    let identity = must(LanTlsIdentity::generate(srv_ip, None), "LanTlsIdentity");
    let client_tls = must(
        StrictTlsConfig::with_pinned_spki_sha256(identity.spki_sha256),
        "pinned TLS",
    );
    let srv_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "srv",
        client_tls.clone(),
    );
    let listener = must(srv_tr.listen_tcp(443).await, "listen 443");

    let signing_key = SigningKey::from_bytes(&[0x73_u8; 32]);
    let pubkey_hex = hex_encode(signing_key.verifying_key().as_bytes());
    let exe_payload = b"verified-inno-setup-exe-payload-0.9.0".to_vec();
    let (_, m09_bytes, m09_sig) = signed_manifest_and_sig(
        &signing_key,
        "0.9.0",
        Some(20),
        "x86_64-pc-windows-msvc",
        "Diskrete_0.9.0_x64-setup.exe",
        &exe_payload,
    );

    let routes = Arc::new(Mutex::new(BTreeMap::from([
        (
            "/release-manifest.json".to_owned(),
            MockRouteReply::Bytes(m09_bytes),
        ),
        (
            "/release-manifest.json.sig".to_owned(),
            MockRouteReply::Bytes(m09_sig),
        ),
        (
            "/Diskrete_0.9.0_x64-setup.exe".to_owned(),
            MockRouteReply::Bytes(exe_payload.clone()),
        ),
    ])));
    let captured_headers: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let srv_task =
        spawn_https_release_server(listener, identity, Arc::clone(&routes), captured_headers);

    let cli_tr = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli",
        client_tls.clone(),
    ));
    let vault_key = must(VaultKey::generate(), "vault key");
    let state = Arc::new(must(
        SqliteStateStore::open(StateStoreConfig::with_key(
            data_dir.join("state.db"),
            vault_key,
        )),
        "open sqlite",
    ));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    // 1. Package-manager installs discover updates in background without downloading artifacts.
    let pkg_updater = bt_app::ReleaseUpdater::new(
        Arc::clone(&cli_tr) as Arc<dyn NetTransport>,
        client_tls.clone(),
        Arc::clone(&state) as Arc<dyn StateStore>,
        data_dir.clone(),
        UpdateConfig::default(),
        None,
        shutdown_rx.clone(),
    );
    pkg_updater.set_pinned_pubkey_hex(Some(pubkey_hex.clone()));
    pkg_updater.set_current_version("0.3.3");
    pkg_updater.set_target_triple("x86_64-pc-windows-msvc");
    pkg_updater.set_install_environment(bt_app::InstallEnvironment {
        install_method: "package_manager",
        package_manager_hint: Some("Update via OS package manager".to_owned()),
    });
    pkg_updater.set_background_interval_override(Some(Duration::from_millis(20)));
    let _ = must(
        bt_api::UpdateService::update_config(
            &*pkg_updater,
            UpdateConfigPatch {
                auto_check_enabled: Some(true),
                manifest_url: Some("https://203.0.113.91/release-manifest.json".to_owned()),
                ..UpdateConfigPatch::default()
            },
            RbacScope::Admin,
        )
        .await,
        "enable package_manager background check",
    );
    for _ in 0..40 {
        if pkg_updater.snapshot().candidate.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(pkg_updater.snapshot().candidate.is_some());
    assert!(
        pkg_updater.snapshot().downloaded.is_none(),
        "package_manager channel must not stage standalone artifacts"
    );
    pkg_updater.stop_background_task();

    // 2. Standalone installs automatically download and verify the artifact in the background.
    let standalone_updater = bt_app::ReleaseUpdater::new(
        Arc::clone(&cli_tr) as Arc<dyn NetTransport>,
        client_tls.clone(),
        Arc::clone(&state) as Arc<dyn StateStore>,
        data_dir.clone(),
        UpdateConfig::default(),
        None,
        shutdown_rx.clone(),
    );
    standalone_updater.set_pinned_pubkey_hex(Some(pubkey_hex.clone()));
    standalone_updater.set_current_version("0.3.3");
    standalone_updater.set_target_triple("x86_64-pc-windows-msvc");
    standalone_updater.set_install_environment(bt_app::InstallEnvironment {
        install_method: "standalone",
        package_manager_hint: None,
    });
    standalone_updater.set_background_interval_override(Some(Duration::from_millis(20)));
    let _ = must(
        bt_api::UpdateService::update_config(
            &*standalone_updater,
            UpdateConfigPatch {
                auto_check_enabled: Some(true),
                manifest_url: Some("https://203.0.113.91/release-manifest.json".to_owned()),
                ..UpdateConfigPatch::default()
            },
            RbacScope::Admin,
        )
        .await,
        "enable standalone background staging",
    );
    for _ in 0..50 {
        if standalone_updater.snapshot().downloaded.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let staged_snap = standalone_updater.snapshot();
    let dl = staged_snap
        .downloaded
        .unwrap_or_else(|| panic!("expected background-staged verified artifact"));
    assert!(dl.verified);
    assert_eq!(dl.version, "0.9.0");
    assert_eq!(dl.filename, "Diskrete_0.9.0_x64-setup.exe");
    assert_eq!(
        must(std::fs::read(&dl.downloaded_path), "read staged exe"),
        exe_payload
    );
    standalone_updater.stop_background_task();

    // 3. A fresh updater instance checking against the same data_dir detects the pre-staged artifact.
    let fresh_updater = bt_app::ReleaseUpdater::new(
        Arc::new(harness.transport(
            CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "cli",
            client_tls.clone(),
        )) as Arc<dyn NetTransport>,
        client_tls,
        state as Arc<dyn StateStore>,
        data_dir,
        UpdateConfig {
            auto_check_enabled: false,
            check_interval_hours: 24,
            manifest_url: Some("https://203.0.113.91/release-manifest.json".to_owned()),
        },
        None,
        shutdown_rx,
    );
    fresh_updater.set_pinned_pubkey_hex(Some(pubkey_hex));
    fresh_updater.set_current_version("0.3.3");
    fresh_updater.set_target_triple("x86_64-pc-windows-msvc");
    fresh_updater.set_install_environment(bt_app::InstallEnvironment {
        install_method: "standalone",
        package_manager_hint: None,
    });
    let checked = must(
        bt_api::UpdateService::check_now(&*fresh_updater).await,
        "check_now with pre-staged artifact",
    );
    let prestaged = checked
        .downloaded
        .unwrap_or_else(|| panic!("expected check_now to detect already-verified artifact"));
    assert!(prestaged.verified);
    assert!(prestaged.already_downloaded);
    assert_eq!(prestaged.filename, "Diskrete_0.9.0_x64-setup.exe");

    let _ = shutdown_tx.send(true);
    srv_task.abort();
}
