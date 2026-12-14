//! Security and liveness regression tests for `bt-api`:
//! - `/api/v1/admin/secrets` writes are confined to the `user:` vault namespace, reserved
//!   subsystem prefixes are rejected, and writing needs the dedicated `WriteSecrets` action.
//! - WebSocket liveness: the server pings a quiet client and only closes one that stays silent.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bt_api::stream_io::StreamIo as _;
use bt_api::{
    ApiAction, AuthStore, ControlClient, ControlPlaneServer, ControlServerConfig, HttpTimeouts,
    RateLimitConfig, RbacScope, SecurityConfig, WsOpcode, check_rbac_scope, try_decode_ws_frame,
};
use bt_core::{SessionConfig, SessionHandle, SessionOptions, SessionSupervisor};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_net::{CompartmentPolicy, DnsPolicy, PrivacyPolicy, SimNetHarness, StrictTlsConfig};
use bt_sim::{Clock, SimClock, SimDisk, SimDiskConfig};
use bt_state::{EphemeralStateStore, StateStore};
use bt_sys::LocalIpcEndpoint;

struct TempIpcDir(PathBuf);

/// macOS caps `sockaddr_un.sun_path` at 104 bytes and its CI runner `$TMPDIR` is ~49 bytes long,
/// so `<TMPDIR>/<dir_name>/diskreted.sock` must stay under 100 bytes.
#[cfg(unix)]
fn assert_ipc_socket_path_fits(dir_name: &str) {
    const MACOS_CI_TMPDIR_LEN: usize = 49;
    let projected = MACOS_CI_TMPDIR_LEN
        .saturating_add("/".len())
        .saturating_add(dir_name.len())
        .saturating_add("/diskreted.sock".len());
    assert!(
        projected < 100,
        "IPC socket path under a {MACOS_CI_TMPDIR_LEN}-byte temp root would be {projected} bytes \
         (>= 100) for temp dir '{dir_name}'"
    );
}

impl TempIpcDir {
    fn new(tag: &str) -> Self {
        let mut raw = [0_u8; 4];
        if let Err(e) = getrandom::fill(&mut raw) {
            panic!("temp dir nonce: {e}");
        }
        let id = u32::from_le_bytes(raw);
        let dir_name = format!("bt-p219-{tag}-{id:08x}");
        #[cfg(unix)]
        assert_ipc_socket_path_fits(&dir_name);
        let dir = std::env::temp_dir().join(dir_name);
        if let Err(e) = std::fs::create_dir_all(&dir) {
            panic!("mkdir tmp: {e}");
        }
        Self(dir)
    }

    fn ipc_endpoint(&self) -> LocalIpcEndpoint {
        LocalIpcEndpoint::from_data_dir(&self.0)
    }
}

impl Drop for TempIpcDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn empty_tls() -> StrictTlsConfig {
    StrictTlsConfig::with_custom_roots(std::iter::empty())
        .unwrap_or_else(|e| panic!("empty TLS init failed: {e}"))
}

struct Rig {
    _tmp: TempIpcDir,
    state: Arc<EphemeralStateStore>,
    auth: Arc<AuthStore>,
    session: SessionHandle,
    server: ControlPlaneServer,
}

impl Rig {
    async fn start(tag: &str, seed: u64) -> Self {
        let tmp = TempIpcDir::new(tag);
        let clock = Arc::new(SimClock::new());
        let harness = SimNetHarness::new(seed);
        harness.add_interface("lan0", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))]);
        let transport = Arc::new(harness.transport(
            CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "lan0",
            empty_tls(),
        ));
        let backend = Arc::new(SimStorageBackend::new(SimDisk::new(
            SimDiskConfig::default(),
            seed,
        )));
        let disk = Arc::new(BtDiskEngine::with_backend(
            DiskConfig {
                probe_io_uring: false,
                io_threads: 1,
                hash_threads: 1,
                ..DiskConfig::default()
            },
            backend,
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        // Unlocked in-memory vault so API writes actually land and can be read back.
        let state = Arc::new(
            EphemeralStateStore::new().unwrap_or_else(|e| panic!("state store init failed: {e}")),
        );
        let mut opts = SessionOptions::new(SessionConfig::default(), empty_tls());
        opts.enable_tcp_listener = false;
        opts.enable_utp = false;
        opts.enable_dht = false;
        opts.privacy = PrivacyPolicy::default();
        let session = SessionSupervisor::start(
            opts,
            Arc::clone(&clock) as Arc<dyn Clock>,
            transport,
            disk,
            Arc::clone(&state) as Arc<dyn StateStore>,
        )
        .await
        .unwrap_or_else(|e| panic!("session start failed: {e}"));

        let auth = Arc::new(AuthStore::new(
            Arc::clone(&clock) as Arc<dyn Clock>,
            RateLimitConfig::default(),
        ));
        let server = ControlPlaneServer::start(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            Arc::clone(&auth),
            ControlServerConfig {
                local_ipc: tmp.ipc_endpoint(),
                security: SecurityConfig::default(),
                lan_https: None,
                lan_listener_override: None,
                snapshot_tick_ms: 100,
            },
        )
        .await
        .unwrap_or_else(|e| panic!("IPC server start failed: {e}"));

        Self {
            _tmp: tmp,
            state,
            auth,
            session,
            server,
        }
    }

    /// Local IPC owner client (implicit `Admin`).
    fn admin(&self) -> ControlClient {
        ControlClient::for_local_ipc(self.server.local_ipc_endpoint().clone())
    }

    fn scoped(&self, scope: RbacScope) -> ControlClient {
        let tok = self
            .auth
            .mint_credential(scope, false, None)
            .unwrap_or_else(|e| panic!("mint {scope:?} token failed: {e}"));
        self.admin().with_bearer_token(&tok.raw_token)
    }

    async fn vault(&self, key: &str) -> Option<Vec<u8>> {
        self.state
            .load_secret(key)
            .await
            .unwrap_or_else(|e| panic!("vault read of '{key}' failed: {e}"))
    }

    async fn stop(self) {
        self.server.shutdown().await;
        self.session.shutdown().await;
    }
}

async fn put_secret(client: &ControlClient, key: &str, value: &str) -> (u16, String) {
    let body = serde_json::json!({ "key": key, "value": value }).to_string();
    let resp = client
        .raw_request(
            "PUT",
            "/api/v1/admin/secrets",
            &[("Content-Type", "application/json")],
            Some(body.as_bytes()),
        )
        .await
        .unwrap_or_else(|e| panic!("PUT admin/secrets ({key}) failed: {e}"));
    (
        resp.status,
        String::from_utf8_lossy(&resp.body).into_owned(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_secrets_live_under_user_namespace_and_reserved_prefixes_are_rejected() {
    let rig = Rig::start("ns", 0x0219_0601).await;
    let admin = rig.admin();

    // Secrets owned by daemon subsystems that an API caller must never be able to touch.
    let subsystem_secrets: [(&str, &[u8]); 3] = [
        ("torrent_trackers:1", b"real-tracker-passkey"),
        ("lan_tls_identity:v1", b"real-tls-identity"),
        ("vault_canary:v1", b"real-canary"),
    ];
    for (key, value) in subsystem_secrets {
        rig.state
            .store_secret(key, value)
            .await
            .unwrap_or_else(|e| panic!("seed {key} failed: {e}"));
    }

    for key in [
        "torrent_trackers:1",
        "lan_tls_identity:v1",
        "vault_canary:v1",
        "USER:x",
        "user:x",
        "Torrent_Trackers:1",
        "LAN_TLS_IDENTITY:v1",
        "Vault_Canary:v1",
    ] {
        let (status, body) = put_secret(&admin, key, "attacker-controlled").await;
        assert_eq!(status, 400, "reserved key '{key}' must be rejected: {body}");
        assert!(!body.contains("attacker-controlled"), "{body}");
        assert_eq!(
            rig.vault(&format!("user:{key}")).await,
            None,
            "rejected key '{key}' must not be stored under the API namespace"
        );
    }
    for key in ["USER:x", "user:x", "Torrent_Trackers:1"] {
        assert_eq!(rig.vault(key).await, None, "'{key}' must not be stored");
    }
    for (key, value) in subsystem_secrets {
        assert_eq!(
            rig.vault(key).await.as_deref(),
            Some(value),
            "subsystem secret '{key}' must be untouched"
        );
    }

    // A normal key round-trips, stored under `user:` and reported without the prefix.
    let (status, body) = put_secret(&admin, "rss.cookie", "s3cr3t-cookie").await;
    assert_eq!(status, 200, "{body}");
    let json: serde_json::Value =
        serde_json::from_str(&body).unwrap_or_else(|e| panic!("bad JSON '{body}': {e}"));
    assert_eq!(json.get("stored"), Some(&serde_json::Value::Bool(true)));
    assert_eq!(
        json.get("key").and_then(serde_json::Value::as_str),
        Some("rss.cookie"),
        "the response must show the caller's un-prefixed key"
    );
    assert!(!body.contains("user:") && !body.contains("s3cr3t-cookie"));
    assert_eq!(
        rig.vault("user:rss.cookie").await.as_deref(),
        Some(b"s3cr3t-cookie".as_slice())
    );
    assert_eq!(
        rig.vault("rss.cookie").await,
        None,
        "nothing may be written outside the `user:` namespace"
    );

    // A caller-chosen sub-namespace is fine: it still lands inside `user:`.
    let (status, body) = put_secret(&admin, "feeds:alpha", "feed-token").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        rig.vault("user:feeds:alpha").await.as_deref(),
        Some(b"feed-token".as_slice())
    );
    assert_eq!(rig.vault("feeds:alpha").await, None);

    // The listing stays write-only.
    let listing = admin
        .raw_request("GET", "/api/v1/admin/secrets", &[], None)
        .await
        .unwrap_or_else(|e| panic!("GET admin/secrets failed: {e}"));
    assert_eq!(listing.status, 200);
    let listing_text = String::from_utf8_lossy(&listing.body);
    assert!(listing_text.contains("\"write_only\":true"));
    assert!(!listing_text.contains("s3cr3t-cookie") && !listing_text.contains("feed-token"));

    rig.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn writing_secrets_requires_the_admin_only_write_action() {
    // RBAC table: `WriteSecrets` is its own action, granted to `Admin` alone.
    for delete_files_allowed in [false, true] {
        assert!(
            check_rbac_scope(
                RbacScope::Admin,
                ApiAction::WriteSecrets,
                delete_files_allowed
            )
            .is_ok()
        );
        assert!(
            check_rbac_scope(
                RbacScope::Admin,
                ApiAction::ReadSecrets,
                delete_files_allowed
            )
            .is_ok()
        );
        for scope in [
            RbacScope::ReadOnly,
            RbacScope::StreamOnly,
            RbacScope::StandardRemote,
        ] {
            assert!(
                check_rbac_scope(scope, ApiAction::WriteSecrets, delete_files_allowed).is_err(),
                "{scope:?} must not hold WriteSecrets"
            );
            assert!(
                check_rbac_scope(scope, ApiAction::ReadSecrets, delete_files_allowed).is_err(),
                "{scope:?} must not hold ReadSecrets"
            );
        }
    }
    assert_ne!(ApiAction::WriteSecrets, ApiAction::ReadSecrets);

    let rig = Rig::start("rbac", 0x0219_0602).await;
    for scope in [
        RbacScope::ReadOnly,
        RbacScope::StreamOnly,
        RbacScope::StandardRemote,
    ] {
        let client = rig.scoped(scope);
        let (status, body) = put_secret(&client, "rss.cookie", "should-not-land").await;
        assert_eq!(status, 403, "{scope:?} must not write secrets: {body}");
        // POST is the same route.
        let post = client
            .request_json(
                "POST",
                "/api/v1/admin/secrets",
                &serde_json::json!({ "key": "rss.cookie", "value": "should-not-land" }),
            )
            .await
            .unwrap_or_else(|e| panic!("POST admin/secrets failed: {e}"));
        assert_eq!(
            post.status, 403,
            "{scope:?} must not write secrets via POST"
        );
        assert_eq!(rig.vault("user:rss.cookie").await, None);
        assert_eq!(rig.vault("rss.cookie").await, None);
    }

    // An `Admin` bearer token (not just the IPC owner) can write.
    let admin_token_client = rig.scoped(RbacScope::Admin);
    let (status, body) = put_secret(&admin_token_client, "rss.cookie", "admin-value").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        rig.vault("user:rss.cookie").await.as_deref(),
        Some(b"admin-value".as_slice())
    );

    rig.stop().await;
}

fn short_ws_idle(idle: Duration) -> HttpTimeouts {
    HttpTimeouts {
        ws_idle: idle,
        ..HttpTimeouts::default()
    }
}

/// A healthy but quiet client (it only answers the server's Pings) must stay connected well
/// past the idle timeout. Without proactive server Pings, such a client would be closed
/// after `ws_idle` even though the socket is healthy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_websocket_stays_open_while_the_client_answers_pings() {
    const IDLE: Duration = Duration::from_millis(600);
    let rig = Rig::start("wsok", 0x0219_0701).await;
    rig.server.runtime().set_http_timeouts(short_ws_idle(IDLE));

    let mut ws = rig
        .admin()
        .connect_ws(None)
        .await
        .unwrap_or_else(|e| panic!("WS connect failed: {e}"));
    let first = ws
        .next_delta_packet()
        .await
        .unwrap_or_else(|e| panic!("initial packet failed: {e}"));
    let Some(first) = first else {
        panic!("the initial sync packet must arrive");
    };
    let current_rid = first.frame.rid;

    // Nothing changes in the store, so the only traffic is the server's keepalive Pings, which
    // `WsClientStream::next_frame` answers with Pongs. Wait for more than three idle timeouts.
    let waited = tokio::time::timeout(IDLE.saturating_mul(4), ws.next_delta_packet()).await;
    assert!(
        waited.is_err(),
        "the server must keep an idle-but-responsive WebSocket open, got {waited:?}"
    );

    // The connection is still fully usable afterwards (a catch-up from the current `rid`, so
    // the full-resync cooldown on the frozen test clock does not apply).
    ws.request_since_rid(current_rid)
        .await
        .unwrap_or_else(|e| panic!("resync request on the kept-alive socket failed: {e}"));
    let resync = tokio::time::timeout(Duration::from_secs(5), ws.next_delta_packet())
        .await
        .unwrap_or_else(|_| panic!("no reply on the kept-alive socket"))
        .unwrap_or_else(|e| panic!("resync read failed: {e}"));
    assert!(
        resync.is_some(),
        "the kept-alive socket must still serve sync packets"
    );

    drop(ws);
    rig.stop().await;
}

/// A client that never answers is pinged once at about half the idle timeout and closed
/// (Close 1000, then EOF) once the full timeout has passed without any client frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_websocket_is_pinged_then_closed_after_the_idle_timeout() {
    const IDLE: Duration = Duration::from_millis(800);
    let rig = Rig::start("wsdead", 0x0219_0702).await;
    rig.server.runtime().set_http_timeouts(short_ws_idle(IDLE));

    let mut raw = bt_sys::ipc::LocalIpcStream::connect(rig.server.local_ipc_endpoint())
        .await
        .unwrap_or_else(|e| panic!("raw ipc connect failed: {e}"));
    let started = Instant::now();
    raw.write_all_bytes(
        b"GET /api/v1/ws HTTP/1.1\r\n\
          Host: localhost\r\n\
          Upgrade: websocket\r\n\
          Connection: Upgrade\r\n\
          Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
          Sec-WebSocket-Version: 13\r\n\r\n",
    )
    .await
    .unwrap_or_else(|e| panic!("ws upgrade write failed: {e}"));
    let _ = raw.flush_stream().await;

    // Read (and never write) until the server closes the socket.
    let mut bytes = Vec::new();
    let mut tmp = [0_u8; 4096];
    let mut closed_at = None;
    while started.elapsed() < IDLE.saturating_mul(6) {
        match tokio::time::timeout(IDLE.saturating_mul(6), raw.read_bytes(&mut tmp)).await {
            Ok(Ok(n)) if n > 0 => bytes.extend_from_slice(tmp.get(..n).unwrap_or(&[])),
            Ok(_) => {
                closed_at = Some(started.elapsed());
                break;
            }
            Err(_) => break,
        }
    }
    let closed_after =
        closed_at.unwrap_or_else(|| panic!("server never closed the silent WebSocket"));
    assert!(
        closed_after >= IDLE,
        "closed after {closed_after:?}, before the {IDLE:?} idle timeout"
    );

    let head_end = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no HTTP upgrade response"));
    let mut frames = bytes
        .get(head_end.saturating_add(4)..)
        .unwrap_or(&[])
        .to_vec();
    let mut opcodes = Vec::new();
    let mut ping_payload_lens = Vec::new();
    let mut close_code = None;
    while let Some((frame, consumed)) =
        try_decode_ws_frame(&frames, false).unwrap_or_else(|e| panic!("bad server frame: {e}"))
    {
        frames.drain(..consumed);
        match frame.opcode {
            WsOpcode::Ping => ping_payload_lens.push(frame.payload.len()),
            WsOpcode::Close => {
                close_code = frame
                    .payload
                    .first_chunk::<2>()
                    .map(|code| u16::from_be_bytes(*code));
            }
            _ => {}
        }
        opcodes.push(frame.opcode);
    }
    assert_eq!(
        ping_payload_lens.len(),
        1,
        "exactly one keepalive Ping per silent period, saw frames {opcodes:?}"
    );
    assert!(
        ping_payload_lens.iter().all(|len| *len <= 125),
        "control frames carry at most 125 bytes (RFC 6455 section 5.5)"
    );
    assert_eq!(
        opcodes.last(),
        Some(&WsOpcode::Close),
        "the server must send Close before dropping the socket: {opcodes:?}"
    );
    assert_eq!(close_code, Some(1000));
    let ping_pos = opcodes.iter().position(|op| *op == WsOpcode::Ping);
    let close_pos = opcodes.iter().position(|op| *op == WsOpcode::Close);
    assert!(ping_pos < close_pos, "Ping must precede Close: {opcodes:?}");

    rig.stop().await;
}

/// A schedule toggle that names no `week_minute` (the tray's request) must be relative
/// to the daemon's current schedule minute rather than assuming week-minute 0 (Sunday 00:00),
/// so toggling during an active alt-speed window toggles the current override state cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn schedule_toggle_without_week_minute_uses_the_daemons_current_minute() {
    const NOW_WEEK_MINUTE: u16 = 4_321;
    let rig = Rig::start("sched", 0x0219_0607).await;
    let admin = rig.admin();
    let automation = Arc::clone(rig.server.runtime().automation());

    // Alt speed is scheduled for the current minute only (not for week-minute 0).
    let mut sched = automation.scheduler();
    sched.enabled = true;
    sched.manual_override = None;
    sched
        .set_minute_index(NOW_WEEK_MINUTE, true)
        .unwrap_or_else(|e| panic!("set_minute_index failed: {e}"));
    assert!(sched.is_alt_effective(NOW_WEEK_MINUTE));
    assert!(!sched.is_alt_effective(0));
    automation.set_scheduler(sched);
    // What the session's minute tick does in production.
    automation.sync_rate_limiter(NOW_WEEK_MINUTE);

    let body = serde_json::json!({ "toggle_manual_override": true }).to_string();
    let resp = admin
        .raw_request(
            "PUT",
            "/api/v1/automation/schedule",
            &[("Content-Type", "application/json")],
            Some(body.as_bytes()),
        )
        .await
        .unwrap_or_else(|e| panic!("PUT automation/schedule failed: {e}"));
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    assert_eq!(
        automation.scheduler().manual_override,
        Some(false),
        "alt speed is active now, so the toggle must force normal limits"
    );

    // An explicit `week_minute` is still honoured. Clear the override left by the first toggle;
    // at minute 0 the schedule is inactive, so toggling relative to it forces alt limits on.
    let mut cleared = automation.scheduler();
    cleared.manual_override = None;
    automation.set_scheduler(cleared);
    let body = serde_json::json!({
        "toggle_manual_override": true,
        "week_minute": 0
    })
    .to_string();
    let resp = admin
        .raw_request(
            "PUT",
            "/api/v1/automation/schedule",
            &[("Content-Type", "application/json")],
            Some(body.as_bytes()),
        )
        .await
        .unwrap_or_else(|e| panic!("PUT automation/schedule failed: {e}"));
    assert_eq!(resp.status, 200);
    assert_eq!(automation.scheduler().manual_override, Some(true));

    rig.stop().await;
}

/// M16: An expired/stale `HttpOnly` cookie on `/api/v1/auth/login`, `/pair`, or
/// `/api/v2/auth/login` must never burn `failed_secret_limiter` or trigger `429`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m16_stale_cookie_on_login_and_pair_never_burns_failed_secret_limiter() {
    use bt_api::{LanHttpsConfig, PasswordRecord};

    let tmp = TempIpcDir::new("m16");
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x0016_0001);
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 74));
    harness.add_interface("lan0", vec![lan_ip]);
    harness.add_interface("cli0", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 75))]);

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
        Arc::new(SimStorageBackend::new(SimDisk::new(
            SimDiskConfig::default(),
            0x0016_0002,
        ))),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let state = Arc::new(
        EphemeralStateStore::new().unwrap_or_else(|e| panic!("state store init failed: {e}")),
    );
    let mut opts = SessionOptions::new(SessionConfig::default(), empty_tls());
    opts.enable_tcp_listener = false;
    opts.enable_utp = false;
    opts.enable_dht = false;
    let session = SessionSupervisor::start(
        opts,
        Arc::clone(&clock) as Arc<dyn Clock>,
        transport,
        disk,
        Arc::clone(&state) as Arc<dyn StateStore>,
    )
    .await
    .unwrap_or_else(|e| panic!("session start failed: {e}"));

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let pw =
        PasswordRecord::hash_off_thread("CorrectHorseBatteryStaple!9".to_owned(), RbacScope::Admin)
            .await
            .unwrap_or_else(|e| panic!("hash password failed: {e}"));
    auth.set_password_record(pw);
    let qbt_pw =
        PasswordRecord::hash_off_thread("QbtArrPass!9".to_owned(), RbacScope::ArrAutomation)
            .await
            .unwrap_or_else(|e| panic!("hash qbt password failed: {e}"));
    auth.set_qbt_password_record("arrbot", qbt_pw)
        .unwrap_or_else(|e| panic!("set qbt password failed: {e}"));

    let lan_addr = std::net::SocketAddr::new(lan_ip, 8474);
    let listener = harness
        .transport(
            CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "lan0",
            empty_tls(),
        )
        .listen_tcp_explicit(lan_addr)
        .unwrap_or_else(|e| panic!("listen failed: {e}"));

    let server = ControlPlaneServer::start(
        session.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
        Arc::clone(&auth),
        ControlServerConfig {
            local_ipc: tmp.ipc_endpoint(),
            security: SecurityConfig {
                enable_qbt_compat: true,
                ..SecurityConfig::default()
            },
            lan_https: Some(LanHttpsConfig {
                bind_ip: lan_ip,
                bind_port: 8474,
                mdns_hostname: None,
                compartment_policy: CompartmentPolicy::Clearnet {
                    dns_policy: DnsPolicy::InterfaceDnsOnly,
                },
                os_interfaces: Some(Vec::new()),
                tls_identity: None,
            }),
            lan_listener_override: Some(listener),
            snapshot_tick_ms: 100,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("server start failed: {e}"));

    let tls_cfg = server
        .tls_identity()
        .unwrap_or_else(|| panic!("missing tls identity"))
        .client_pinned_tls()
        .unwrap_or_else(|e| panic!("pinned tls failed: {e}"));
    let cli_t = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli0",
        empty_tls(),
    ));
    let remote = ControlClient::for_lan_https(cli_t, lan_addr, "192.168.1.74", tls_cfg);

    // Send >32 (FAILED_SECRET_RATE_LIMIT_BURST) requests with stale/expired HttpOnly cookies
    // to /pair, /api/v1/health, /api/v1/auth/login, and /api/v2/auth/login.
    // If stale cookies burned `failed_secret_limiter`, later requests would fail with 429.
    for i in 0..36 {
        let pair_get = remote
            .raw_request(
                "GET",
                "/pair",
                &[("Cookie", "bt_session=expired_stale_cookie_value")],
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("GET /pair iter {i} failed: {e}"));
        assert_eq!(pair_get.status, 200);

        let health_get = remote
            .raw_request(
                "GET",
                "/api/v1/health",
                &[("Cookie", "bt_session=expired_stale_cookie_value")],
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("GET /api/v1/health iter {i} failed: {e}"));
        assert_eq!(health_get.status, 200);
    }

    for i in 0..4 {
        let login_ok = remote
            .raw_request(
                "POST",
                "/api/v1/auth/login",
                &[("Cookie", "bt_session=expired_stale_cookie_value")],
                Some(br#"{"password":"CorrectHorseBatteryStaple!9"}"#),
            )
            .await
            .unwrap_or_else(|e| panic!("POST /login iter {i} failed: {e}"));
        assert_eq!(
            login_ok.status, 200,
            "stale cookie on /api/v1/auth/login must not trigger 429 (iter {i})"
        );

        let qbt_login_ok = remote
            .raw_request(
                "POST",
                "/api/v2/auth/login",
                &[
                    ("Cookie", "SID=expired_stale_qbt_sid"),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                Some(b"username=arrbot&password=QbtArrPass!9"),
            )
            .await
            .unwrap_or_else(|e| panic!("POST /api/v2/auth/login iter {i} failed: {e}"));
        assert_eq!(
            qbt_login_ok.status, 200,
            "stale SID cookie on /api/v2/auth/login must not trigger 429 (iter {i})"
        );
    }

    server.shutdown().await;
    session.shutdown().await;
}
