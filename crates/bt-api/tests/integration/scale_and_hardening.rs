//! Integration & scale hardening regression tests for `bt-api`:
//! - 10k-torrent chunked WS `full_update` under `MAX_WS_FRAME_BYTES`
//! - RFC 6455 §5.5 control-frame bounds (4 MiB / fragmented `Ping` rejection)
//! - `since_rid: 0` resync rate limiting
//! - IPv6 `/64` `PerIpConnTracker` bucketing
//! - Quarantined torrent Range streaming 403 for non-`Admin`
//! - Cross-user `X-Stream-Id` isolation & Range-before-seek validation
//! - Reflected `?fp=` regression on `GET /pair`
//! - Unconditional `lan_bind_ip` validation on `PUT /admin/network`
//! - `POST /torrents` `id == u64::MAX` rejection & `/files/select` space check
//! - `ControlClient::raw_request` CRLF/space rejection & `#fragment` stripping
//! - O(1) hashed token lookup in `AuthStore`

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_api::stream_io::StreamIo as _;
use bt_api::{
    AuthStore, ControlClient, ControlPlaneServer, ControlServerConfig,
    DEFAULT_MAX_LAN_PER_IP_CONNECTIONS, LanHttpsConfig, MAX_WS_FRAME_BYTES, RateLimitConfig,
    RbacScope, SecurityConfig, TorrentUiState, TorrentView, WsOpcode, conn_tracker_bucket,
    encode_ws_frame,
};
use bt_bencode::BencodeValue;
use bt_core::{
    DiskSpacePolicy, SessionConfig, SessionHandle, SessionOptions, SessionSupervisor,
    SimDiskSpaceProbe, SwarmDisk,
};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_metainfo::{TorrentId, parse_torrent};
use bt_net::{CompartmentPolicy, DnsPolicy, NetTransport, SimNetHarness, StrictTlsConfig};
use bt_sim::{Clock, SimClock, SimDisk, SimDiskConfig, SimRng, VirtualStorage};
use bt_state::{CompactBitfield, EphemeralStateStore, TorrentResumeRecord};
use bt_sys::LocalIpcEndpoint;
use sha1::{Digest as _, Sha1};

struct TempDirGuard(PathBuf);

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

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let mut raw = [0_u8; 4];
        let _ = getrandom::fill(&mut raw);
        let id = u32::from_le_bytes(raw);
        let dir_name = format!("bt_w3_{tag}_{id:08x}");
        #[cfg(unix)]
        assert_ipc_socket_path_fits(&dir_name);
        let dir = std::env::temp_dir().join(dir_name);
        let _ = std::fs::create_dir_all(&dir);
        Self(dir)
    }

    fn ipc(&self, tag: &str) -> LocalIpcEndpoint {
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
            let name = format!(r"\\.\pipe\bt-w3-{tag}-{id:08x}");
            LocalIpcEndpoint::from_raw(&name)
                .unwrap_or_else(|e| panic!("pipe endpoint failed: {e}"))
        }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `true` for the I/O errors a client legitimately sees once the peer has closed the stream.
fn is_peer_closed_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::UnexpectedEof
    )
}

fn empty_tls() -> StrictTlsConfig {
    StrictTlsConfig::with_custom_roots(std::iter::empty())
        .unwrap_or_else(|e| panic!("empty TLS failed: {e}"))
}

fn build_v1_single_file_bytes(name: &str, piece_len: u32, payload: &[u8]) -> Vec<u8> {
    let mut pieces = Vec::new();
    let pl_usize = usize::try_from(piece_len).unwrap_or(16_384);
    for chunk in payload.chunks(pl_usize) {
        pieces.extend_from_slice(&Sha1::digest(chunk));
    }
    let info = BencodeValue::Dict(BTreeMap::from([
        (
            b"length".to_vec(),
            BencodeValue::Int(i64::try_from(payload.len()).unwrap_or(0)),
        ),
        (
            b"name".to_vec(),
            BencodeValue::Bytes(name.as_bytes().to_vec()),
        ),
        (
            b"piece length".to_vec(),
            BencodeValue::Int(i64::from(piece_len)),
        ),
        (b"pieces".to_vec(), BencodeValue::Bytes(pieces)),
    ]));
    let root = BencodeValue::Dict(BTreeMap::from([(b"info".to_vec(), info)]));
    bt_bencode::encode_value(&root)
}

fn build_v1_multi_file_bytes(root_name: &str, files: &[(&str, usize)], piece_len: u32) -> Vec<u8> {
    let total: usize = files.iter().map(|(_, len)| *len).sum();
    let payload = vec![0x5A_u8; total];
    let mut pieces = Vec::new();
    let pl_usize = usize::try_from(piece_len).unwrap_or(16_384);
    for chunk in payload.chunks(pl_usize) {
        pieces.extend_from_slice(&Sha1::digest(chunk));
    }
    let file_dicts: Vec<BencodeValue> = files
        .iter()
        .map(|(path, len)| {
            BencodeValue::Dict(BTreeMap::from([
                (
                    b"length".to_vec(),
                    BencodeValue::Int(i64::try_from(*len).unwrap_or(0)),
                ),
                (
                    b"path".to_vec(),
                    BencodeValue::List(vec![BencodeValue::Bytes(path.as_bytes().to_vec())]),
                ),
            ]))
        })
        .collect();
    let info = BencodeValue::Dict(BTreeMap::from([
        (b"files".to_vec(), BencodeValue::List(file_dicts)),
        (
            b"name".to_vec(),
            BencodeValue::Bytes(root_name.as_bytes().to_vec()),
        ),
        (
            b"piece length".to_vec(),
            BencodeValue::Int(i64::from(piece_len)),
        ),
        (b"pieces".to_vec(), BencodeValue::Bytes(pieces)),
    ]));
    let root = BencodeValue::Dict(BTreeMap::from([(b"info".to_vec(), info)]));
    bt_bencode::encode_value(&root)
}

async fn boot_sim_session_with_file(
    harness: &SimNetHarness,
    clock: &Arc<SimClock>,
    iface: &str,
    ips: Vec<IpAddr>,
    seed: u64,
    prepopulate: Option<(&str, &str, &[u8])>,
) -> SessionHandle {
    harness.add_interface(iface, ips);
    let transport = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        iface,
        empty_tls(),
    ));
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), seed);
    sim_disk.set_mounted("/dl", true);
    sim_disk.set_mounted("/approved", true);
    if let Some((dir, name, data)) = prepopulate {
        assert!(sim_disk.write_at(dir, name, 0, data).is_ok());
        assert!(sim_disk.fsync_all(dir).is_ok());
    }
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        Arc::new(SimStorageBackend::new(sim_disk)),
        Arc::clone(clock) as Arc<dyn Clock>,
    ));
    let state = Arc::new(EphemeralStateStore::new_locked());
    let mut opts = SessionOptions::new(SessionConfig::default(), empty_tls());
    opts.enable_tcp_listener = false;
    opts.enable_utp = false;
    opts.enable_dht = false;
    SessionSupervisor::start(
        opts,
        Arc::clone(clock) as Arc<dyn Clock>,
        transport,
        Arc::clone(&disk) as Arc<dyn SwarmDisk>,
        state,
    )
    .await
    .unwrap_or_else(|e| panic!("session start failed: {e}"))
}

async fn boot_sim_session(
    harness: &SimNetHarness,
    clock: &Arc<SimClock>,
    iface: &str,
    ips: Vec<IpAddr>,
    seed: u64,
) -> (SessionHandle, ()) {
    let s = boot_sim_session_with_file(harness, clock, iface, ips, seed, None).await;
    (s, ())
}

fn sample_view(id: u64) -> TorrentView {
    TorrentView {
        id,
        generation: 1,
        name: format!("debian-live-12.9.0-amd64-xfce-torrent-{id:05}.iso"),
        info_hash_v1: format!("{id:040x}"),
        info_hash_v2: None,
        save_path: "/dl".to_owned(),
        ui_state: TorrentUiState::Seeding,
        is_private: false,
        paused: false,
        metadata_known: true,
        is_finished: true,
        is_seeding: true,
        progress_ppm: 1_000_000,
        num_pieces: 64,
        num_have: 64,
        num_flushed: 64,
        total_size: 16 * 1024 * 1024,
        left_bytes: 0,
        download_rate_bps: 0,
        upload_rate_bps: 0,
        eta_secs: None,
        uploaded_delta: id,
        downloaded_delta: 0,
        connected_peers: 1,
        known_peers: 4,
        banned_peers: 0,
        encrypted_peers: 0,
        mse_fallback_peers: 0,
        blocked_internal_peers: 0,
        awaiting_file_selection: false,
        quarantine_reason: None,
        paused_for_exit_change: false,
        has_unregistered_tracker: false,
        primary_tracker_domain: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_10k_chunked_full_update_round_trip_and_ping_bounds_and_resync_ratelimit() {
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x2130_0001);
    let (session, _disk) = boot_sim_session(
        &harness,
        &clock,
        "lan0",
        vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 90))],
        0x2130_0002,
    )
    .await;

    let tmp = TempDirGuard::new("ws10k");
    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let server = ControlPlaneServer::start(
        session.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
        auth,
        ControlServerConfig {
            local_ipc: tmp.ipc("ws10k"),
            security: SecurityConfig::default(),
            lan_https: None,
            lan_listener_override: None,
            snapshot_tick_ms: 500,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("server start failed: {e}"));

    // Sync initial empty session sequence once so `apply_snapshot` below is not later
    // overwritten by a same-seq `refresh_from_session` call on WS connect.
    let _ = server
        .runtime()
        .snapshots
        .refresh_from_session(&session)
        .await;

    // Populate 10,000 torrents in SharedSnapshotStore (>5.5 MiB single JSON frame!).
    let views: Vec<TorrentView> = (1_u64..=10_000).map(sample_view).collect();
    let expected_rid = server.runtime().snapshots.apply_snapshot(views);

    let client = ControlClient::for_local_ipc(server.local_ipc_endpoint().clone());

    // 1. Verify raw WS frames are individually < MAX_WS_FRAME_BYTES and multi-chunk reassembly succeeds.
    let mut ws = client
        .connect_ws(Some(0))
        .await
        .unwrap_or_else(|e| panic!("connect_ws failed: {e}"));
    let first = ws
        .next_delta_packet()
        .await
        .unwrap_or_else(|e| panic!("first chunk failed: {e}"))
        .unwrap_or_else(|| panic!("missing first chunk"));
    let chunk_total = first.chunk_total.unwrap_or(1);
    assert!(
        chunk_total > 1,
        "10k snapshot must arrive across >1 WS chunk, got {chunk_total}"
    );
    assert_eq!(first.chunk_index, Some(0));
    assert!(first.frame.full_update);
    assert_eq!(first.frame.rid, expected_rid);

    let mut seen_ids = BTreeSet::new();
    for t in &first.torrents {
        seen_ids.insert(t.id);
    }
    for idx in 1..chunk_total {
        let chunk = ws
            .next_delta_packet()
            .await
            .unwrap_or_else(|e| panic!("chunk {idx} failed: {e}"))
            .unwrap_or_else(|| panic!("missing chunk {idx}"));
        assert_eq!(chunk.chunk_index, Some(idx));
        assert_eq!(chunk.chunk_total, Some(chunk_total));
        assert_eq!(chunk.frame.rid, expected_rid);
        assert!(!chunk.frame.full_update);
        for t in &chunk.torrents {
            seen_ids.insert(t.id);
        }
    }
    assert_eq!(seen_ids.len(), 10_000);

    // Also test `next_reassembled_delta_packet` after waiting past resync cooldown.
    clock.advance_ms(2_500);
    ws.request_since_rid(0)
        .await
        .unwrap_or_else(|e| panic!("request_since_rid failed: {e}"));
    let reassembled = ws
        .next_reassembled_delta_packet()
        .await
        .unwrap_or_else(|e| panic!("reassembled failed: {e}"))
        .unwrap_or_else(|| panic!("missing reassembled packet"));
    assert!(reassembled.frame.full_update);
    assert_eq!(reassembled.torrents.len(), 10_000);

    // 2. Spam `{"since_rid": 0}` within cooldown: server throttles and disconnects after 3 violations.
    clock.advance_ms(100);
    for _ in 0..3 {
        let _ = ws.request_since_rid(0).await;
    }
    let spam_res = tokio::time::timeout(Duration::from_secs(2), ws.next_frame())
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for resync spam close"));
    assert!(
        matches!(spam_res, Ok(None)),
        "resync spammer must be disconnected, got {spam_res:?}"
    );

    // 3. RFC 6455 §5.5: 4 MiB Ping MUST be rejected with Close 1002 and never reflect 4 MiB Pong!
    let mut raw_ws_stream = bt_sys::ipc::LocalIpcStream::connect(server.local_ipc_endpoint())
        .await
        .unwrap_or_else(|e| panic!("raw ipc connect failed: {e}"));
    // Resume from the current `rid` so the server has nothing but one empty sync packet to send
    // and every other byte it writes back can be accounted for below.
    let ws_req = format!(
        "GET /api/v1/ws?since_rid={expected_rid} HTTP/1.1\r\n\
         Host: localhost\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    raw_ws_stream
        .write_all_bytes(ws_req.as_bytes())
        .await
        .unwrap_or_else(|e| panic!("ws req write failed: {e}"));
    let _ = raw_ws_stream.flush_stream().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let giant_ping_payload = vec![0xAA_u8; MAX_WS_FRAME_BYTES];
    let giant_ping = encode_ws_frame(WsOpcode::Ping, &giant_ping_payload, Some([1, 2, 3, 4]));
    // The server closes as soon as it decodes the oversized control-frame header, so the rest of
    // this 4 MiB write may legitimately fail with EPIPE / ECONNRESET (Unix sockets) or a broken
    // pipe (Windows named pipes). Only a hang or an unrelated error is a test failure.
    let ping_write = tokio::time::timeout(
        Duration::from_secs(20),
        raw_ws_stream.write_all_bytes(&giant_ping),
    )
    .await
    .unwrap_or_else(|_| panic!("giant ping write hung: server neither read nor closed"));
    if let Err(e) = ping_write {
        assert!(is_peer_closed_error(&e), "giant ping write failed: {e}");
    }
    if let Ok(Err(e)) =
        tokio::time::timeout(Duration::from_secs(5), raw_ws_stream.flush_stream()).await
    {
        assert!(is_peer_closed_error(&e), "giant ping flush failed: {e}");
    }

    // Positively assert the server hung up (Close frame, EOF, or reset) and that it reflected
    // nothing remotely like a 4 MiB Pong: everything it wrote must fit in a few KiB.
    const MAX_SERVER_REPLY_BYTES: usize = 64 * 1024;
    let mut server_bytes = Vec::new();
    let mut peer_closed = false;
    let mut tmp = [0_u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), raw_ws_stream.read_bytes(&mut tmp)).await
        {
            Err(_) => break,
            Ok(Ok(0)) => {
                peer_closed = true;
                break;
            }
            Ok(Ok(n)) => {
                server_bytes.extend_from_slice(tmp.get(..n).unwrap_or(&[]));
                assert!(
                    server_bytes.len() <= MAX_SERVER_REPLY_BYTES,
                    "server wrote more than {MAX_SERVER_REPLY_BYTES} bytes after an oversized Ping"
                );
            }
            Ok(Err(e)) => {
                assert!(is_peer_closed_error(&e), "unexpected WS read error: {e}");
                peer_closed = true;
                break;
            }
        }
    }
    let head_end = server_bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(server_bytes.len(), |pos| pos.saturating_add(4));
    let mut frames = server_bytes.get(head_end..).unwrap_or(&[]);
    let mut close_code = None;
    while let Ok(Some((frame, consumed))) = bt_api::try_decode_ws_frame(frames, false) {
        assert_ne!(
            frame.opcode,
            WsOpcode::Pong,
            "oversized Ping must never be answered with a Pong"
        );
        if frame.opcode == WsOpcode::Close {
            close_code = frame
                .payload
                .get(..2)
                .and_then(|b| <[u8; 2]>::try_from(b).ok())
                .map(u16::from_be_bytes);
            peer_closed = true;
        }
        frames = frames.get(consumed..).unwrap_or(&[]);
    }
    assert!(
        peer_closed,
        "server must close the connection after a 4 MiB Ping"
    );
    if let Some(code) = close_code {
        assert_eq!(code, 1002, "oversized control frame is a protocol error");
    }

    // Also verify fragmented control frame (`FIN=0`) is rejected directly by `try_decode_ws_frame`.
    let mut frag_ping = encode_ws_frame(WsOpcode::Ping, b"hi", Some([5, 6, 7, 8]));
    if let Some(first_byte) = frag_ping.first_mut() {
        *first_byte &= 0x7F; // clear FIN bit
    }
    assert!(
        bt_api::try_decode_ws_frame(&frag_ping, true).is_err(),
        "fragmented Ping must be rejected per RFC 6455 §5.5"
    );
    assert!(
        bt_api::try_decode_ws_frame(&giant_ping, true).is_err(),
        "4 MiB Ping must be rejected per RFC 6455 §5.5"
    );

    drop(raw_ws_stream);
    server.shutdown().await;
    session.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_slash64_conn_limit_and_tls_accept_bucketing() {
    let v6_a = IpAddr::V6("2001:db8:abcd:1::1".parse().unwrap_or(Ipv6Addr::LOCALHOST));
    let v6_b = IpAddr::V6(
        "2001:db8:abcd:1::beef"
            .parse()
            .unwrap_or(Ipv6Addr::LOCALHOST),
    );
    let v6_other_net = IpAddr::V6("2001:db8:abcd:2::1".parse().unwrap_or(Ipv6Addr::LOCALHOST));
    assert_eq!(conn_tracker_bucket(v6_a), conn_tracker_bucket(v6_b));
    assert_ne!(conn_tracker_bucket(v6_a), conn_tracker_bucket(v6_other_net));

    let mapped_v4 = IpAddr::V6("::ffff:192.168.1.42".parse().unwrap_or(Ipv6Addr::LOCALHOST));
    assert_eq!(
        conn_tracker_bucket(mapped_v4),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42))
    );

    // Live LAN accept loop test using SimNetHarness with distinct IPv6 /128s in the same /64.
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x2130_6464);
    let lan_v6 = IpAddr::V6(
        "fd00:1234:5678:1::10"
            .parse()
            .unwrap_or(Ipv6Addr::LOCALHOST),
    );
    let (session, _disk) =
        boot_sim_session(&harness, &clock, "lan0", vec![lan_v6], 0x2130_6465).await;

    let lan_addr = SocketAddr::new(lan_v6, 8459);
    let listener = harness
        .transport(
            CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "lan0",
            empty_tls(),
        )
        .listen_tcp_explicit(lan_addr)
        .unwrap_or_else(|e| panic!("listen_tcp_explicit failed: {e}"));

    let tmp = TempDirGuard::new("v6_64");
    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let server = ControlPlaneServer::start(
        session.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
        auth,
        ControlServerConfig {
            local_ipc: tmp.ipc("v6_64"),
            security: SecurityConfig::default(),
            lan_https: Some(LanHttpsConfig {
                bind_ip: lan_v6,
                bind_port: 8459,
                mdns_hostname: None,
                compartment_policy: CompartmentPolicy::Clearnet {
                    dns_policy: DnsPolicy::InterfaceDnsOnly,
                },
                os_interfaces: None,
                tls_identity: None,
            }),
            lan_listener_override: Some(listener),
            snapshot_tick_ms: 500,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("server start failed: {e}"));

    // Hold DEFAULT_MAX_LAN_PER_IP_CONNECTIONS (16) raw TCP connections from different /128s in the same /64.
    let mut held_streams = Vec::new();
    for idx in 1..=DEFAULT_MAX_LAN_PER_IP_CONNECTIONS {
        let iface_name = format!("cli{idx}");
        let peer_v6 = IpAddr::V6(
            format!("fd00:1234:5678:99::{idx:x}")
                .parse()
                .unwrap_or(Ipv6Addr::LOCALHOST),
        );
        harness.add_interface(&iface_name, vec![peer_v6]);
        let t = harness.transport(
            CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            &iface_name,
            empty_tls(),
        );
        let s = t
            .connect_tcp(bt_net::TargetEndpoint::SocketAddr(lan_addr))
            .await
            .unwrap_or_else(|e| panic!("connect {idx} failed: {e}"));
        held_streams.push(s);
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 17th /128 in the SAME /64 must be dropped immediately before TLS handshake.
    harness.add_interface(
        "cli_overflow",
        vec![IpAddr::V6(
            "fd00:1234:5678:99::cafe"
                .parse()
                .unwrap_or(Ipv6Addr::LOCALHOST),
        )],
    );
    let overflow_t = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli_overflow",
        empty_tls(),
    ));
    let tls_cfg = server
        .tls_identity()
        .unwrap_or_else(|| panic!("missing tls identity"))
        .client_pinned_tls()
        .unwrap_or_else(|e| panic!("pinned tls failed: {e}"));
    let overflow_client = ControlClient::for_lan_https(
        overflow_t,
        lan_addr,
        "fd00:1234:5678:1::10",
        tls_cfg.clone(),
    );
    assert!(
        overflow_client
            .raw_request("GET", "/api/v1/health", &[], None)
            .await
            .is_err(),
        "17th connection in same IPv6 /64 must be rejected by PerIpConnTracker"
    );

    // Different IPv6 /64 MUST still succeed!
    harness.add_interface(
        "cli_other64",
        vec![IpAddr::V6(
            "fd00:1234:5678:2::1".parse().unwrap_or(Ipv6Addr::LOCALHOST),
        )],
    );
    let other_t = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli_other64",
        empty_tls(),
    ));
    let other_client =
        ControlClient::for_lan_https(other_t, lan_addr, "fd00:1234:5678:1::10", tls_cfg);
    let ok_resp = other_client
        .raw_request("GET", "/api/v1/health", &[], None)
        .await
        .unwrap_or_else(|e| panic!("different /64 health request failed: {e}"));
    assert_eq!(ok_resp.status, 200);

    drop(held_streams);
    server.shutdown().await;
    session.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quarantine_range_403_stream_id_isolation_pair_fp_network_validation_and_limits() {
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x2130_9999);
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 91));
    let piece_len = 16_384_u32;
    let mut payload = vec![0_u8; 32_768];
    SimRng::fill_pattern_at(0xCAFE_1234, 0, &mut payload);
    let torrent_bytes = build_v1_single_file_bytes("quarantined_clip.mkv", piece_len, &payload);
    let meta = parse_torrent(&torrent_bytes).unwrap_or_else(|e| panic!("parse failed: {e}"));
    let session = boot_sim_session_with_file(
        &harness,
        &clock,
        "lan0",
        vec![lan_ip],
        0x2130_9998,
        Some(("/dl", "quarantined_clip.mkv", &payload)),
    )
    .await;
    let mut resume = TorrentResumeRecord::new(TorrentId(1), meta.info_hashes, "/dl", 2);
    let mut bf = CompactBitfield::new(2);
    bf.set(0, true);
    bf.set(1, true);
    resume.have_bitfield = bf.into_bytes();
    resume.left = 0;

    let mut q_cfg = session.default_swarm_config();
    q_cfg.initial_quarantine_reason = Some("StaticThreat: disguised executable".to_owned());
    session
        .add_torrent_with_resume(
            TorrentId(1),
            "/dl",
            meta.clone(),
            Some(resume),
            Vec::new(),
            Some(q_cfg),
        )
        .await
        .unwrap_or_else(|e| panic!("add quarantined torrent failed: {e}"));

    let tmp = TempDirGuard::new("sec22_api");
    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let stream_tok_a = auth
        .mint_credential(RbacScope::StreamOnly, false, Some(600_000))
        .unwrap_or_else(|e| panic!("mint a failed: {e}"));
    let stream_tok_b = auth
        .mint_credential(RbacScope::StreamOnly, false, Some(600_000))
        .unwrap_or_else(|e| panic!("mint b failed: {e}"));
    let std_tok = auth
        .mint_credential(RbacScope::StandardRemote, false, Some(600_000))
        .unwrap_or_else(|e| panic!("mint std failed: {e}"));
    let admin_tok = auth
        .mint_credential(RbacScope::Admin, false, Some(600_000))
        .unwrap_or_else(|e| panic!("mint admin failed: {e}"));

    let lan_addr = SocketAddr::new(lan_ip, 8461);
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

    let mut sec = SecurityConfig::default();
    sec.approved_save_roots.push(PathBuf::from("/approved"));
    let server = ControlPlaneServer::start(
        session.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
        auth,
        ControlServerConfig {
            local_ipc: tmp.ipc("sec22_api"),
            security: sec,
            lan_https: Some(LanHttpsConfig {
                bind_ip: lan_ip,
                bind_port: 8461,
                mdns_hostname: None,
                compartment_policy: CompartmentPolicy::Clearnet {
                    dns_policy: DnsPolicy::InterfaceDnsOnly,
                },
                os_interfaces: None,
                tls_identity: None,
            }),
            lan_listener_override: Some(listener),
            snapshot_tick_ms: 250,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("server failed: {e}"));

    let real_fp = server
        .tls_identity()
        .unwrap_or_else(|| panic!("missing tls identity"))
        .spki_sha256_hex
        .clone();
    let tls_cfg = server
        .tls_identity()
        .unwrap_or_else(|| panic!("missing tls identity"))
        .client_pinned_tls()
        .unwrap_or_else(|e| panic!("pinned tls failed: {e}"));

    harness.add_interface("cli0", vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 92))]);
    let cli_t = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli0",
        empty_tls(),
    ));
    let base_remote = ControlClient::for_lan_https(cli_t, lan_addr, "192.168.1.91", tls_cfg);

    // 1. Quarantined torrent Range streaming: StreamOnly & StandardRemote MUST get 403; Admin gets 206!
    for tok in [&stream_tok_a.raw_token, &std_tok.raw_token] {
        let resp = base_remote
            .clone()
            .with_bearer_token(tok)
            .raw_request(
                "GET",
                "/api/v1/torrents/1/stream/0",
                &[("Range", "bytes=0-1023")],
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("quarantined stream request failed: {e}"));
        assert_eq!(
            resp.status, 403,
            "non-Admin must be forbidden from streaming quarantined torrent"
        );
    }
    let admin_stream = base_remote
        .clone()
        .with_bearer_token(&admin_tok.raw_token)
        .raw_request(
            "GET",
            "/api/v1/torrents/1/stream/0",
            &[("Range", "bytes=0-1023")],
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("admin stream failed: {e}"));
    assert_eq!(admin_stream.status, 206);
    assert_eq!(
        admin_stream.body.as_slice(),
        payload.get(..1024).unwrap_or(&[])
    );

    // 2. Cross-user `X-Stream-Id` isolation & Range validation before `register_seek`.
    // Release quarantine on torrent 1 so StreamOnly users A & B can both test X-Stream-Id isolation.
    let rel_resp = base_remote
        .clone()
        .with_bearer_token(&admin_tok.raw_token)
        .raw_request(
            "POST",
            "/api/v1/torrents/1/quarantine/release",
            &[],
            Some(b"{}"),
        )
        .await
        .unwrap_or_else(|e| panic!("quarantine release failed: {e}"));
    assert_eq!(rel_resp.status, 200);

    let handle_a = server.runtime().streams.register_seek(
        TorrentId(1),
        format!("owner:{}:sid:shared", stream_tok_a.token_id),
    );
    assert!(!handle_a.is_cancelled());

    // User B sends the SAME `X-Stream-Id: shared` -> MUST NOT cancel User A's handle!
    let b_resp = base_remote
        .clone()
        .with_bearer_token(&stream_tok_b.raw_token)
        .raw_request(
            "GET",
            "/api/v1/torrents/1/stream/0",
            &[("Range", "bytes=0-63"), ("X-Stream-Id", "shared")],
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("user B stream failed: {e}"));
    assert_eq!(b_resp.status, 206);
    assert!(
        !handle_a.is_cancelled(),
        "User B using the same X-Stream-Id must NOT cancel User A's stream"
    );

    // User A sends an invalid Range (`416`) with `X-Stream-Id: shared` -> MUST NOT cancel User A's own active handle!
    let bad_range_resp = base_remote
        .clone()
        .with_bearer_token(&stream_tok_a.raw_token)
        .raw_request(
            "GET",
            "/api/v1/torrents/1/stream/0",
            &[("Range", "bytes=999999999-"), ("X-Stream-Id", "shared")],
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("bad range request failed: {e}"));
    assert_eq!(bad_range_resp.status, 416);
    assert!(
        !handle_a.is_cancelled(),
        "invalid Range must fail BEFORE register_seek cancels an active stream"
    );
    drop(handle_a);

    // 3. Reflected `?fp=` regression: `GET /pair?fp=attacker` must return ONLY server's real `fp`.
    let pair_resp = base_remote
        .raw_request("GET", "/pair?fp=deadbeefdeadbeef", &[], None)
        .await
        .unwrap_or_else(|e| panic!("GET /pair failed: {e}"));
    assert_eq!(pair_resp.status, 200);
    let pair_json: serde_json::Value = pair_resp.json().unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        pair_json
            .get("cert_spki_sha256")
            .and_then(serde_json::Value::as_str),
        Some(real_fp.as_str())
    );

    // 4. Unconditional `lan_bind_ip` validation on `PUT /api/v1/admin/network` (even without `lan_https_enabled`).
    let ipc_admin = ControlClient::for_local_ipc(server.local_ipc_endpoint().clone());
    for bad_ip in ["0.0.0.0", "224.0.0.1", "not-an-ip"] {
        let body = serde_json::json!({ "lan_bind_ip": bad_ip }).to_string();
        let r = ipc_admin
            .raw_request("PUT", "/api/v1/admin/network", &[], Some(body.as_bytes()))
            .await
            .unwrap_or_else(|e| panic!("PUT admin/network failed: {e}"));
        assert_eq!(
            r.status, 400,
            "invalid lan_bind_ip '{bad_ip}' must be rejected unconditionally"
        );
    }

    // 5. `POST /api/v1/torrents` `id == u64::MAX` must be rejected with 400.
    let b64_torrent = STANDARD.encode(&torrent_bytes);
    let max_id_body = serde_json::json!({
        "id": u64::MAX,
        "torrent_base64": b64_torrent,
        "save_path": "/approved",
        "paused": true
    })
    .to_string();
    let max_id_resp = ipc_admin
        .raw_request(
            "POST",
            "/api/v1/torrents",
            &[],
            Some(max_id_body.as_bytes()),
        )
        .await
        .unwrap_or_else(|e| panic!("POST /torrents u64::MAX failed: {e}"));
    assert_eq!(max_id_resp.status, 400);

    // 6. `/files/select` disk-space check returns 507 when selected bytes exceed available disk space.
    let probe = Arc::new(SimDiskSpaceProbe::new(Some(50_000_000)));
    probe.set_available_bytes("/approved", 4_096);
    server.runtime().automation.set_disk_probe(probe);
    server
        .runtime()
        .automation
        .set_disk_space_policy(DiskSpacePolicy {
            pre_start_space_check: true,
            min_free_space_reserve_bytes: 0,
        });
    let multi_bytes = build_v1_multi_file_bytes(
        "multi_pack",
        &[("a.bin", 32_768), ("b.bin", 32_768)],
        16_384,
    );
    let add_multi = serde_json::json!({
        "id": 42,
        "torrent_base64": STANDARD.encode(&multi_bytes),
        "save_path": "/approved",
        "paused": true
    })
    .to_string();
    let added = ipc_admin
        .raw_request("POST", "/api/v1/torrents", &[], Some(add_multi.as_bytes()))
        .await
        .unwrap_or_else(|e| panic!("add multi failed: {e}"));
    assert_eq!(added.status, 201);
    let select_resp = ipc_admin
        .raw_request(
            "POST",
            "/api/v1/torrents/42/files/select",
            &[],
            Some(br#"{"selected_indices":[0],"resume":true}"#),
        )
        .await
        .unwrap_or_else(|e| panic!("select files failed: {e}"));
    assert_eq!(
        select_resp.status, 507,
        "insufficient disk space on /files/select must return HTTP 507"
    );

    // 7. `ControlClient::raw_request` CRLF/space rejection & `#fragment` stripping.
    assert!(
        ipc_admin
            .raw_request("GET", "/api/v1/status HTTP/1.1\r\nEvil: 1", &[], None)
            .await
            .is_err()
    );
    assert!(
        ipc_admin
            .raw_request("GET", "/api/v1/status\x7f", &[], None)
            .await
            .is_err()
    );
    let frag_ok = ipc_admin
        .raw_request("GET", "/api/v1/health#ignored-fragment", &[], None)
        .await
        .unwrap_or_else(|e| panic!("fragment-stripped request failed: {e}"));
    assert_eq!(frag_ok.status, 200);

    server.shutdown().await;
    session.shutdown().await;
}

#[test]
fn auth_store_o1_hashed_lookup_revocation_and_expiry() {
    let clock = Arc::new(SimClock::new());
    let store = AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    );
    let mut issued = Vec::new();
    for i in 0..1_000_usize {
        let cred = store
            .mint_credential(RbacScope::ReadOnly, false, Some(10_000))
            .unwrap_or_else(|e| panic!("mint {i} failed: {e}"));
        issued.push(cred);
    }
    let last = issued.last().unwrap_or_else(|| panic!("empty issued"));
    let ctx = store
        .authenticate_secret(Some(&last.raw_token), None)
        .unwrap_or_else(|e| panic!("O(1) lookup failed: {e}"));
    assert_eq!(ctx.token_id.as_deref(), Some(last.token_id.as_str()));
    assert!(store.token_expires_at_ms(Some(&last.token_id)).is_some());

    assert!(store.revoke_token(&last.token_id));
    assert!(
        store
            .authenticate_secret(Some(&last.raw_token), None)
            .is_err()
    );

    clock.advance_ms(10_001);
    let first = issued.first().unwrap_or_else(|| panic!("empty issued"));
    assert!(
        store
            .authenticate_secret(Some(&first.raw_token), None)
            .is_err()
    );
    assert!(!store.is_token_active(Some(&first.token_id)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_10k_cached_chunk_serialization_reused_across_clients_and_revisions() {
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x2130_CACA);
    let (session, _disk) = boot_sim_session(
        &harness,
        &clock,
        "lan0",
        vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 93))],
        0x2130_CACB,
    )
    .await;

    let tmp = TempDirGuard::new("ws10kcache");
    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let server = ControlPlaneServer::start(
        session.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
        auth,
        ControlServerConfig {
            local_ipc: tmp.ipc("ws10kcache"),
            security: SecurityConfig::default(),
            lan_https: None,
            lan_listener_override: None,
            snapshot_tick_ms: 500,
        },
    )
    .await
    .unwrap_or_else(|e| panic!("server start failed: {e}"));

    let snapshots = &server.runtime().snapshots;
    let _ = snapshots.refresh_from_session(&session).await;

    let views: Vec<TorrentView> = (1_u64..=10_000).map(sample_view).collect();
    let rid1 = snapshots.apply_snapshot(views);

    // 1. Pre-serialized cached chunk frames share identical Arc allocations across callers at rid1.
    let cached_a = snapshots.build_cached_sync_chunks(0);
    let cached_b = snapshots.build_cached_sync_chunks(0);
    assert!(cached_a.len() > 1);
    assert_eq!(cached_a.len(), cached_b.len());
    for (a, b) in cached_a.iter().zip(cached_b.iter()) {
        assert_eq!(a.rid, rid1);
        assert!(Arc::ptr_eq(&a.json, &b.json));
        assert!(Arc::ptr_eq(&a.ws_frame, &b.ws_frame));
    }

    // 2. Two WebSocket clients both receive the 10k full_update cleanly.
    let client = ControlClient::for_local_ipc(server.local_ipc_endpoint().clone());
    let mut ws1 = client
        .connect_ws(Some(0))
        .await
        .unwrap_or_else(|e| panic!("ws1 connect failed: {e}"));
    let mut ws2 = client
        .connect_ws(Some(0))
        .await
        .unwrap_or_else(|e| panic!("ws2 connect failed: {e}"));

    let pkt1 = ws1
        .next_reassembled_delta_packet()
        .await
        .unwrap_or_else(|e| panic!("ws1 read failed: {e}"))
        .unwrap_or_else(|| panic!("ws1 closed early"));
    let pkt2 = ws2
        .next_reassembled_delta_packet()
        .await
        .unwrap_or_else(|e| panic!("ws2 read failed: {e}"))
        .unwrap_or_else(|| panic!("ws2 closed early"));
    assert!(pkt1.frame.full_update);
    assert!(pkt2.frame.full_update);
    assert_eq!(pkt1.frame.rid, rid1);
    assert_eq!(pkt2.frame.rid, rid1);
    assert_eq!(pkt1.torrents.len(), 10_000);
    assert_eq!(pkt2.torrents.len(), 10_000);

    // 3. Apply incremental dirty update (modify #500, add #10001, remove #9999).
    let mut mod_500 = snapshots
        .get_torrent(TorrentId(500))
        .unwrap_or_else(|| panic!("torrent 500 missing"));
    mod_500.paused = true;
    mod_500.ui_state = TorrentUiState::Paused;
    mod_500.is_seeding = false;
    let add_10001 = sample_view(10_001);
    let rid2 = snapshots.apply_dirty_views([mod_500, add_10001], [TorrentId(9_999)]);
    assert!(rid2 > rid1);

    // Cached chunks for rid2 rebuild once and are reused thereafter.
    let cached_r2_a = snapshots.build_cached_sync_chunks(0);
    let cached_r2_b = snapshots.build_cached_sync_chunks(0);
    assert_eq!(cached_r2_a.len(), cached_r2_b.len());
    let r1_first = cached_a.first().unwrap_or_else(|| panic!("missing r1"));
    let r2_first_a = cached_r2_a.first().unwrap_or_else(|| panic!("missing r2a"));
    let r2_first_b = cached_r2_b.first().unwrap_or_else(|| panic!("missing r2b"));
    assert_eq!(r2_first_a.rid, rid2);
    assert!(!Arc::ptr_eq(&r1_first.json, &r2_first_a.json));
    assert!(Arc::ptr_eq(&r2_first_a.json, &r2_first_b.json));

    // Existing WS clients receive minimal delta patch (not full 10k rebuild), while a 3rd client
    // connecting with since_rid=0 receives the updated 10,000-entry snapshot from the new cache!
    let delta1 = tokio::time::timeout(Duration::from_secs(2), ws1.next_reassembled_delta_packet())
        .await
        .unwrap_or_else(|_| panic!("ws1 delta timeout"))
        .unwrap_or_else(|e| panic!("ws1 delta err: {e}"))
        .unwrap_or_else(|| panic!("ws1 closed"));
    assert!(!delta1.frame.full_update);
    assert_eq!(delta1.frame.rid, rid2);
    assert_eq!(delta1.patches.len(), 1);
    assert_eq!(delta1.torrents.len(), 1);
    assert_eq!(delta1.frame.removed, vec![TorrentId(9_999)]);

    let mut ws3 = client
        .connect_ws(Some(0))
        .await
        .unwrap_or_else(|e| panic!("ws3 connect failed: {e}"));
    let pkt3 = ws3
        .next_reassembled_delta_packet()
        .await
        .unwrap_or_else(|e| panic!("ws3 read failed: {e}"))
        .unwrap_or_else(|| panic!("ws3 closed early"));
    assert!(pkt3.frame.full_update);
    assert_eq!(pkt3.frame.rid, rid2);
    assert_eq!(pkt3.torrents.len(), 10_000);
    assert!(pkt3.torrents.iter().any(|t| t.id == 10_001));
    assert!(!pkt3.torrents.iter().any(|t| t.id == 9_999));

    drop(ws1);
    drop(ws2);
    drop(ws3);
    server.shutdown().await;
    session.shutdown().await;
}
