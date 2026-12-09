//! End-to-end tests for clean public torrent, DHT, uTP, and HTTP-pool rotation on exit changes.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use bt_bencode::BencodeValue;
use bt_core::automation::{
    AutomationManager, RssAutoDownloader, RssConfig, RssFeedConfig, SimDiskSpaceProbe,
};
use bt_core::{OutboundTransportPreference, SessionConfig, SessionOptions, SessionSupervisor};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_metainfo::{TorrentId, TorrentMetainfo, parse_torrent};
use bt_net::{
    CompartmentPolicy, DnsPolicy, DnsResolver, NetError, NetTransport, SimNetHarness,
    SimNetTransport, StrictTlsConfig, TargetEndpoint, TransportDatagram, TransportListener,
    TransportStream,
};
use bt_sim::{BoxFuture, Clock, SimClock, SimDisk, SimDiskConfig, SimRng, VirtualStorage};
use bt_state::{CompactBitfield, EphemeralStateStore, TorrentResumeRecord};
use bt_utp::{PacketType, UtpConfig, UtpPacket, UtpSocketActor};
use bt_wire::{MsePolicy, PeerHandshake};
use parking_lot::Mutex;
use sha1::{Digest as _, Sha1};
use tokio::sync::watch;

fn must<T, E: std::fmt::Display>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(err) => panic!("{ctx}: {err}"),
    }
}

fn empty_tls() -> StrictTlsConfig {
    must(
        StrictTlsConfig::with_custom_roots(std::iter::empty()),
        "empty RootCertStore must initialize",
    )
}

fn clearnet_policy() -> CompartmentPolicy {
    CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    }
}

fn build_v1_single_file_torrent(
    name: &str,
    piece_length: u32,
    num_pieces: u32,
    is_private: bool,
    tracker_url: &str,
    seed: u64,
) -> TorrentMetainfo {
    let pl_usize = usize::try_from(piece_length).unwrap_or(16_384);
    let np_usize = usize::try_from(num_pieces).unwrap_or(1);
    let total_len = pl_usize.saturating_mul(np_usize);
    let mut data = vec![0_u8; total_len];
    SimRng::fill_pattern_at(seed, 0, &mut data);

    let mut pieces = Vec::new();
    for chunk in data.chunks(pl_usize) {
        let h: [u8; 20] = Sha1::digest(chunk).into();
        pieces.extend_from_slice(&h);
    }

    let mut info_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    info_map.insert(
        b"length".to_vec(),
        BencodeValue::Int(i64::try_from(total_len).unwrap_or(0)),
    );
    info_map.insert(
        b"name".to_vec(),
        BencodeValue::Bytes(name.as_bytes().to_vec()),
    );
    info_map.insert(
        b"piece length".to_vec(),
        BencodeValue::Int(i64::from(piece_length)),
    );
    info_map.insert(b"pieces".to_vec(), BencodeValue::Bytes(pieces));
    if is_private {
        info_map.insert(b"private".to_vec(), BencodeValue::Int(1));
    }

    let mut root_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    root_map.insert(
        b"announce".to_vec(),
        BencodeValue::Bytes(tracker_url.as_bytes().to_vec()),
    );
    root_map.insert(b"info".to_vec(), BencodeValue::Dict(info_map));

    let raw = bt_bencode::encode_value(&BencodeValue::Dict(root_map));
    must(parse_torrent(&raw), "parse test torrent")
}

fn build_resume(
    id: TorrentId,
    meta: &TorrentMetainfo,
    save_path: &str,
    have_pieces: u32,
    uploaded_delta: u64,
    downloaded_delta: u64,
) -> TorrentResumeRecord {
    let num_pieces = u32::try_from(meta.piece_count()).unwrap_or(0);
    let mut bf = CompactBitfield::new(num_pieces);
    let bounded = have_pieces.min(num_pieces);
    for p in 0..bounded {
        bf.set(p, true);
    }
    let missing_pieces = u64::from(num_pieces.saturating_sub(bounded));
    let left = missing_pieces.saturating_mul(u64::from(meta.piece_length));
    TorrentResumeRecord {
        have_bitfield: bf.into_bytes(),
        is_private: meta.is_private,
        uploaded_delta,
        downloaded_delta,
        left,
        ..TorrentResumeRecord::new(id, meta.info_hashes, save_path, num_pieces)
    }
}

fn create_sim_disk(clock: Arc<dyn Clock>, root: &str, seed: u64) -> Arc<BtDiskEngine> {
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), seed);
    sim_disk.set_mounted(root, true);
    let backend = Arc::new(SimStorageBackend::new(sim_disk));
    Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        backend as Arc<dyn bt_disk::StorageBackend>,
        clock,
    ))
}

async fn write_all_stream(stream: &mut dyn TransportStream, mut data: &[u8]) {
    while !data.is_empty() {
        let Ok(n) = stream.write(data).await else {
            break;
        };
        if n == 0 {
            break;
        }
        data = data.get(n..).unwrap_or(&[]);
    }
}

#[derive(Clone, Debug)]
struct TrackerHit {
    path: String,
    peer_id: Option<String>,
    key: Option<String>,
    event: Option<String>,
}

fn parse_tracker_query(req_text: &str) -> Option<TrackerHit> {
    let first_line = req_text.lines().next()?;
    let target = first_line.split_whitespace().nth(1)?;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut peer_id = None;
    let mut key = None;
    let mut event = None;
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        match k {
            "peer_id" => peer_id = Some(v.to_owned()),
            "key" => key = Some(v.to_owned()),
            "event" => event = Some(v.to_owned()),
            _ => {}
        }
    }
    Some(TrackerHit {
        path: path.to_owned(),
        peer_id,
        key,
        event,
    })
}

async fn spawn_mock_tracker(
    harness: &SimNetHarness,
    ip: IpAddr,
    port: u16,
    hits: Arc<Mutex<Vec<TrackerHit>>>,
) -> tokio::task::JoinHandle<()> {
    harness.add_interface("trk0", vec![ip]);
    harness.add_dns_record("tracker.example.org", vec![ip]);
    let tr = harness.transport(clearnet_policy(), "trk0", empty_tls());
    let mut listener = must(tr.listen_tcp(port).await, "tracker listen");
    tokio::spawn(async move {
        let body = b"d8:intervali1800e5:peers0:e";
        while let Ok((mut stream, _)) = listener.accept().await {
            let hits_cl = Arc::clone(&hits);
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                if let Ok(n) = stream.read(&mut buf).await
                    && n > 0
                {
                    let req_text = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                    if let Some(hit) = parse_tracker_query(&req_text) {
                        hits_cl.lock().push(hit);
                    }
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    write_all_stream(&mut *stream, hdr.as_bytes()).await;
                    write_all_stream(&mut *stream, body).await;
                }
                let _ = stream.shutdown().await;
            });
        }
    })
}

struct SpyDatagram {
    inner: Box<dyn TransportDatagram>,
    sent_utp_types: Arc<Mutex<Vec<PacketType>>>,
}

impl TransportDatagram for SpyDatagram {
    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        target: &'a TargetEndpoint,
    ) -> BoxFuture<'a, Result<usize, NetError>> {
        if let Ok(pkt) = UtpPacket::decode(buf) {
            self.sent_utp_types.lock().push(pkt.header.packet_type);
        }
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

struct SpyNetTransport {
    inner: Arc<SimNetTransport>,
    utp_port: u16,
    sent_utp_types: Arc<Mutex<Vec<PacketType>>>,
    clear_dns_calls: AtomicUsize,
}

impl SpyNetTransport {
    fn new(inner: Arc<SimNetTransport>, utp_port: u16) -> Self {
        Self {
            inner,
            utp_port,
            sent_utp_types: Arc::new(Mutex::new(Vec::new())),
            clear_dns_calls: AtomicUsize::new(0),
        }
    }
}

impl NetTransport for SpyNetTransport {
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
            let sock = self.inner.bind_udp(bind_port).await?;
            if bind_port == self.utp_port && self.utp_port != 0 {
                Ok(Box::new(SpyDatagram {
                    inner: sock,
                    sent_utp_types: Arc::clone(&self.sent_utp_types),
                }) as Box<dyn TransportDatagram>)
            } else {
                Ok(sock)
            }
        })
    }

    fn dns(&self) -> &dyn DnsResolver {
        self.inner.dns()
    }

    fn clear_dns_pool(&self) {
        self.clear_dns_calls.fetch_add(1, Ordering::AcqRel);
        self.inner.clear_dns_pool();
    }

    fn subscribe_compartment_epoch(&self) -> Option<watch::Receiver<u64>> {
        self.inner.subscribe_compartment_epoch()
    }
}

async fn pump_until<F>(harness: &SimNetHarness, clock: &SimClock, max_iters: usize, cond: F) -> bool
where
    F: FnMut() -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>>,
{
    let mut cond = cond;
    for _ in 0..max_iters {
        clock.advance_ms(10);
        harness.deliver_due_now();
        if cond().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn public_exit_change_rotates_identities_flushes_caches_aborts_utp_silently_and_preserves_private()
 {
    let harness = SimNetHarness::new(0x3C01);
    let clock = harness.clock();
    let clock_dyn: Arc<dyn Clock> = Arc::new(clock.clone());

    let session_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 10));
    let tracker_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 50));
    let peer_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 60));

    harness.add_interface("vpn0", vec![session_ip]);
    harness.add_interface("peer0", vec![peer_ip]);

    let tracker_hits = Arc::new(Mutex::new(Vec::new()));
    let tracker_srv =
        spawn_mock_tracker(&harness, tracker_ip, 8080, Arc::clone(&tracker_hits)).await;

    let sim_tr = Arc::new(harness.transport(clearnet_policy(), "vpn0", empty_tls()));
    let spy_tr = Arc::new(SpyNetTransport::new(Arc::clone(&sim_tr), 51413));
    let transport: Arc<dyn NetTransport> = spy_tr.clone();

    let disk = create_sim_disk(Arc::clone(&clock_dyn), "/downloads", 0x3C02);
    let state = Arc::new(EphemeralStateStore::new_locked());

    let mut opts = SessionOptions::new(
        SessionConfig {
            swarm_shards: 4,
            max_connections: 64,
            max_half_open: 16,
            mse_policy: MsePolicy::Disabled,
            stealth_mode: false,
        },
        empty_tls(),
    );
    opts.listen_port = 51413;
    opts.enable_tcp_listener = true;
    opts.enable_utp = true;
    opts.enable_dht = true;
    opts.enable_dht_socket = true;
    opts.outbound_transport = OutboundTransportPreference::Utp;
    opts.rng_seed = Some(0x3C03);
    opts.pause_public_partial_on_exit_change = false;
    opts.exit_rotation_jitter_range_ms = (0, 0);

    let session = must(
        SessionSupervisor::start(opts, clock_dyn, transport, disk, state).await,
        "session start",
    );

    let pub_meta = build_v1_single_file_torrent(
        "pub.bin",
        16_384,
        4,
        false,
        "http://tracker.example.org:8080/announce/pub",
        101,
    );
    let priv_meta = build_v1_single_file_torrent(
        "priv.bin",
        16_384,
        4,
        true,
        "http://tracker.example.org:8080/announce/priv",
        202,
    );
    let pub_v1 = pub_meta.info_hashes.primary_v1_or_truncated();
    let priv_v1 = priv_meta.info_hashes.primary_v1_or_truncated();

    let pub_id = TorrentId(101);
    let priv_id = TorrentId(202);
    let pub_resume = build_resume(pub_id, &pub_meta, "/downloads", 1, 42_000, 84_000);
    let priv_resume = build_resume(priv_id, &priv_meta, "/downloads", 1, 77_000, 99_000);

    must(
        session
            .add_torrent_with_resume(
                pub_id,
                "/downloads",
                pub_meta,
                Some(pub_resume),
                vec![],
                None,
            )
            .await,
        "add public torrent",
    );
    must(
        session
            .add_torrent_with_resume(
                priv_id,
                "/downloads",
                priv_meta,
                Some(priv_resume),
                vec![],
                None,
            )
            .await,
        "add private torrent",
    );

    // Wait for both initial tracker announces (`pub` and `priv`).
    let announced = pump_until(&harness, &clock, 600, || {
        let hits = Arc::clone(&tracker_hits);
        Box::pin(async move {
            let guard = hits.lock();
            let has_pub = guard.iter().any(|h| h.path == "/announce/pub");
            let has_priv = guard.iter().any(|h| h.path == "/announce/priv");
            has_pub && has_priv
        })
    })
    .await;
    assert!(
        announced,
        "initial public and private announces must complete"
    );

    // Connect a real inbound uTP peer to the public torrent so rotation aborts a live uTP conn.
    let session_utp_addr = session
        .utp_listen_addr()
        .unwrap_or_else(|| panic!("session must bind uTP listener"));
    let peer_tr = harness.transport(clearnet_policy(), "peer0", empty_tls());
    let peer_sock = must(peer_tr.bind_udp(52_100).await, "bind peer udp");
    let (peer_utp, peer_utp_join) = must(
        UtpSocketActor::spawn(
            peer_sock,
            Arc::new(clock.clone()) as Arc<dyn Clock>,
            UtpConfig {
                enforce_per_ip_syn_ratelimit: false,
                ..UtpConfig::default()
            },
        ),
        "spawn peer utp actor",
    );
    let peer_conn = must(peer_utp.connect(session_utp_addr).await, "utp connect");
    let remote_hs = PeerHandshake::new(pub_v1, bt_metainfo::PeerId([0x77; 20]))
        .with_extended(true)
        .with_fast(true);
    let mut hs_wire = Vec::new();
    remote_hs.encode(&mut hs_wire);
    let _ = must(peer_utp.send(peer_conn, &hs_wire).await, "send hs");

    let peer_attached = pump_until(&harness, &clock, 600, || {
        let s = session.clone();
        Box::pin(async move {
            s.torrent_status(pub_id)
                .await
                .is_some_and(|snap| snap.connected_peers == 1)
        })
    })
    .await;
    assert!(
        peer_attached,
        "inbound uTP peer must attach to public swarm"
    );

    let old_pub_snap = session
        .torrent_status(pub_id)
        .await
        .unwrap_or_else(|| panic!("missing public snap"));
    let old_priv_snap = session
        .torrent_status(priv_id)
        .await
        .unwrap_or_else(|| panic!("missing private snap"));
    let old_dht_id = session
        .dht_node_id()
        .unwrap_or_else(|| panic!("missing dht node id"));
    let (old_pub_pid, old_pub_key, old_priv_pid, old_priv_key) = {
        let hits = tracker_hits.lock();
        let pub_h = hits
            .iter()
            .find(|h| h.path == "/announce/pub")
            .cloned()
            .unwrap_or_else(|| panic!("missing pub hit"));
        let priv_h = hits
            .iter()
            .find(|h| h.path == "/announce/priv")
            .cloned()
            .unwrap_or_else(|| panic!("missing priv hit"));
        (pub_h.peer_id, pub_h.key, priv_h.peer_id, priv_h.key)
    };
    assert_eq!(old_pub_snap.uploaded_delta, 42_000);
    assert_eq!(old_pub_snap.downloaded_delta, 84_000);
    assert_eq!(old_priv_snap.uploaded_delta, 77_000);
    assert_eq!(old_priv_snap.downloaded_delta, 99_000);

    // Reset recording buffers cleanly right before triggering exit rotation.
    tracker_hits.lock().clear();
    spy_tr.sent_utp_types.lock().clear();
    let clear_calls_before = spy_tr.clear_dns_calls.load(Ordering::Acquire);
    let mut epoch_rx = session.subscribe_public_epoch();

    sim_tr.bump_compartment_epoch();

    let rotated = pump_until(&harness, &clock, 600, || {
        let ep = session.public_epoch();
        Box::pin(async move { ep >= 1 })
    })
    .await;
    assert!(rotated, "public_epoch must advance after exit change");
    let _ = epoch_rx.borrow_and_update();

    // Pump until the public torrent re-announces with rotated identity & key.
    let reannounced = pump_until(&harness, &clock, 600, || {
        let hits = Arc::clone(&tracker_hits);
        Box::pin(async move { hits.lock().iter().any(|h| h.path == "/announce/pub") })
    })
    .await;
    assert!(
        reannounced,
        "public torrent must re-announce after exit change rotation"
    );

    let new_pub_snap = session
        .torrent_status(pub_id)
        .await
        .unwrap_or_else(|| panic!("missing public snap post-rotation"));
    let new_priv_snap = session
        .torrent_status(priv_id)
        .await
        .unwrap_or_else(|| panic!("missing private snap post-rotation"));
    let new_dht_id = session
        .dht_node_id()
        .unwrap_or_else(|| panic!("missing dht node id post-rotation"));

    // 1. Caches & DHT identity rotated.
    assert!(
        spy_tr.clear_dns_calls.load(Ordering::Acquire) > clear_calls_before,
        "DNS connection pool must be cleared on exit change"
    );
    assert_eq!(sim_tr.dns_pool_idle_count(), 0);
    assert_ne!(new_dht_id, old_dht_id, "DHT node_id must rotate");

    // 2. Public swarm silently aborted uTP without ST_FIN / ST_RESET, rotated peer_id + tracker key, reset deltas.
    assert_ne!(new_pub_snap.local_peer_id, old_pub_snap.local_peer_id);
    assert_eq!(new_pub_snap.connected_peers, 0);
    assert_eq!(new_pub_snap.uploaded_delta, 0);
    assert_eq!(new_pub_snap.downloaded_delta, 0);
    assert!(!new_pub_snap.paused);
    assert!(!new_pub_snap.paused_for_exit_change);

    let utp_packets = spy_tr.sent_utp_types.lock().clone();
    assert!(
        !utp_packets
            .iter()
            .any(|t| matches!(t, PacketType::Fin | PacketType::Reset)),
        "exit rotation must abort uTP connections silently without ST_FIN or ST_RESET, saw {utp_packets:?}"
    );

    let post_hits = tracker_hits.lock().clone();
    assert!(
        !post_hits
            .iter()
            .any(|h| h.event.as_deref() == Some("stopped")),
        "exit rotation must send zero event=stopped announcements: {post_hits:?}"
    );
    let new_pub_hit = post_hits
        .iter()
        .find(|h| h.path == "/announce/pub")
        .unwrap_or_else(|| panic!("missing post-rotation pub announce"));
    assert_ne!(new_pub_hit.peer_id, old_pub_pid);
    assert_ne!(new_pub_hit.key, old_pub_key);
    assert_eq!(new_pub_hit.event.as_deref(), Some("started"));

    // 3. Private (BEP 27) torrent remained completely untouched.
    assert_eq!(new_priv_snap.local_peer_id, old_priv_snap.local_peer_id);
    assert_eq!(new_priv_snap.uploaded_delta, 77_000);
    assert_eq!(new_priv_snap.downloaded_delta, 99_000);
    assert!(!new_priv_snap.paused);
    assert!(!new_priv_snap.paused_for_exit_change);
    assert!(
        !session
            .recorded_dht_queries()
            .iter()
            .any(|&(_, ih)| ih == priv_v1),
        "private info_hash must never be queried on DHT"
    );
    // If a private announce fired after rotation, its peer_id and key must remain identical.
    for h in post_hits.iter().filter(|h| h.path == "/announce/priv") {
        assert_eq!(h.peer_id, old_priv_pid);
        assert_eq!(h.key, old_priv_key);
    }

    peer_utp.shutdown().await;
    let _ = peer_utp_join.await;
    session.shutdown().await;
    tracker_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn opt_in_pause_public_partial_on_exit_change_pauses_only_partial_public_torrents() {
    let harness = SimNetHarness::new(0x3C11);
    let clock = harness.clock();
    let clock_dyn: Arc<dyn Clock> = Arc::new(clock.clone());

    let session_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 11));
    let tracker_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 51));
    harness.add_interface("vpn0", vec![session_ip]);

    let tracker_hits = Arc::new(Mutex::new(Vec::new()));
    let tracker_srv =
        spawn_mock_tracker(&harness, tracker_ip, 8081, Arc::clone(&tracker_hits)).await;

    let sim_tr = Arc::new(harness.transport(clearnet_policy(), "vpn0", empty_tls()));
    let transport: Arc<dyn NetTransport> = Arc::clone(&sim_tr) as Arc<dyn NetTransport>;
    let disk = create_sim_disk(Arc::clone(&clock_dyn), "/downloads", 0x3C12);
    let state = Arc::new(EphemeralStateStore::new_locked());

    let mut opts = SessionOptions::new(
        SessionConfig {
            swarm_shards: 4,
            max_connections: 32,
            max_half_open: 8,
            mse_policy: MsePolicy::Disabled,
            stealth_mode: false,
        },
        empty_tls(),
    );
    opts.listen_port = 0;
    opts.enable_tcp_listener = true;
    opts.enable_utp = false;
    opts.enable_dht = false;
    opts.pause_public_partial_on_exit_change = true;
    opts.exit_rotation_jitter_range_ms = (0, 0);

    let session = must(
        SessionSupervisor::start(opts, clock_dyn, transport, disk, state).await,
        "session start",
    );

    let m_partial_pub = build_v1_single_file_torrent(
        "partial_pub",
        16_384,
        4,
        false,
        "http://tracker.example.org:8081/announce/partial_pub",
        1,
    );
    let m_zero_pub = build_v1_single_file_torrent(
        "zero_pub",
        16_384,
        4,
        false,
        "http://tracker.example.org:8081/announce/zero_pub",
        2,
    );
    let m_seed_pub = build_v1_single_file_torrent(
        "seed_pub",
        16_384,
        4,
        false,
        "http://tracker.example.org:8081/announce/seed_pub",
        3,
    );
    let m_partial_priv = build_v1_single_file_torrent(
        "partial_priv",
        16_384,
        4,
        true,
        "http://tracker.example.org:8081/announce/partial_priv",
        4,
    );

    let id_partial_pub = TorrentId(1);
    let id_zero_pub = TorrentId(2);
    let id_seed_pub = TorrentId(3);
    let id_partial_priv = TorrentId(4);

    let r_partial_pub = build_resume(id_partial_pub, &m_partial_pub, "/downloads", 2, 0, 0);
    let r_zero_pub = build_resume(id_zero_pub, &m_zero_pub, "/downloads", 0, 0, 0);
    let r_seed_pub = build_resume(id_seed_pub, &m_seed_pub, "/downloads", 4, 0, 0);
    let r_partial_priv = build_resume(id_partial_priv, &m_partial_priv, "/downloads", 2, 0, 0);

    must(
        session
            .add_torrent_with_resume(
                id_partial_pub,
                "/downloads",
                m_partial_pub,
                Some(r_partial_pub),
                vec![],
                None,
            )
            .await,
        "add partial_pub",
    );
    must(
        session
            .add_torrent_with_resume(
                id_zero_pub,
                "/downloads",
                m_zero_pub,
                Some(r_zero_pub),
                vec![],
                None,
            )
            .await,
        "add zero_pub",
    );
    must(
        session
            .add_torrent_with_resume(
                id_seed_pub,
                "/downloads",
                m_seed_pub,
                Some(r_seed_pub),
                vec![],
                None,
            )
            .await,
        "add seed_pub",
    );
    must(
        session
            .add_torrent_with_resume(
                id_partial_priv,
                "/downloads",
                m_partial_priv,
                Some(r_partial_priv),
                vec![],
                None,
            )
            .await,
        "add partial_priv",
    );

    let all_announced = pump_until(&harness, &clock, 600, || {
        let hits = Arc::clone(&tracker_hits);
        Box::pin(async move {
            let g = hits.lock();
            g.iter().any(|h| h.path == "/announce/partial_pub")
                && g.iter().any(|h| h.path == "/announce/zero_pub")
                && g.iter().any(|h| h.path == "/announce/seed_pub")
                && g.iter().any(|h| h.path == "/announce/partial_priv")
        })
    })
    .await;
    assert!(
        all_announced,
        "all 4 initial tracker announces must complete"
    );
    let old_priv_peer_id = session
        .torrent_status(id_partial_priv)
        .await
        .unwrap_or_else(|| panic!("missing partial_priv"))
        .local_peer_id;
    tracker_hits.lock().clear();

    sim_tr.bump_compartment_epoch();
    let rotated = pump_until(&harness, &clock, 600, || {
        let ep = session.public_epoch();
        Box::pin(async move { ep >= 1 })
    })
    .await;
    assert!(rotated, "public_epoch must increment");

    let snap_partial_pub = session
        .torrent_status(id_partial_pub)
        .await
        .unwrap_or_else(|| panic!("missing partial_pub snap"));
    let snap_zero_pub = session
        .torrent_status(id_zero_pub)
        .await
        .unwrap_or_else(|| panic!("missing zero_pub snap"));
    let snap_seed_pub = session
        .torrent_status(id_seed_pub)
        .await
        .unwrap_or_else(|| panic!("missing seed_pub snap"));
    let snap_partial_priv = session
        .torrent_status(id_partial_priv)
        .await
        .unwrap_or_else(|| panic!("missing partial_priv snap"));

    assert!(snap_partial_pub.paused);
    assert!(snap_partial_pub.paused_for_exit_change);

    assert!(!snap_zero_pub.paused);
    assert!(!snap_zero_pub.paused_for_exit_change);

    assert!(!snap_seed_pub.paused);
    assert!(!snap_seed_pub.paused_for_exit_change);

    assert!(!snap_partial_priv.paused);
    assert!(!snap_partial_priv.paused_for_exit_change);
    assert_eq!(snap_partial_priv.local_peer_id, old_priv_peer_id);

    // Pump briefly to make sure no `event=stopped` was enqueued by `PausedForExitChange`.
    clock.advance_ms(50);
    harness.deliver_due_now();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let post_hits = tracker_hits.lock().clone();
    assert!(
        !post_hits
            .iter()
            .any(|h| h.event.as_deref() == Some("stopped")),
        "PausedForExitChange must never emit event=stopped on old or new exit: {post_hits:?}"
    );

    // User resume must clear `paused_for_exit_change` cleanly.
    must(
        session.resume_torrent(id_partial_pub).await,
        "resume partial_pub",
    );
    let resumed_snap = session
        .torrent_status(id_partial_pub)
        .await
        .unwrap_or_else(|| panic!("missing resumed partial_pub snap"));
    assert!(!resumed_snap.paused);
    assert!(!resumed_snap.paused_for_exit_change);

    session.shutdown().await;
    tracker_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rss_auto_downloader_flushes_pool_on_compartment_epoch_change() {
    let harness = SimNetHarness::new(0x3C21);
    let clock = harness.clock();
    let clock_dyn: Arc<dyn Clock> = Arc::new(clock.clone());

    let client_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 12));
    let feed_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 52));
    harness.add_interface("vpn0", vec![client_ip]);
    harness.add_interface("feed0", vec![feed_ip]);
    harness.add_dns_record("feed.example.org", vec![feed_ip]);

    let accept_count = Arc::new(AtomicU64::new(0));
    let feed_tr = harness.transport(clearnet_policy(), "feed0", empty_tls());
    let mut feed_listener = must(feed_tr.listen_tcp(8082).await, "feed listen");
    let accept_cl = Arc::clone(&accept_count);
    let feed_srv = tokio::spawn(async move {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel><title>Test</title></channel></rss>"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/rss+xml\r\nContent-Length: {}\r\n\r\n{xml}",
            xml.len()
        );
        while let Ok((mut stream, _)) = feed_listener.accept().await {
            accept_cl.fetch_add(1, Ordering::AcqRel);
            let resp_bytes = resp.clone().into_bytes();
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            write_all_stream(&mut *stream, &resp_bytes).await;
                        }
                    }
                }
            });
        }
    });

    let rss_transport = Arc::new(harness.transport(clearnet_policy(), "vpn0", empty_tls()));
    let disk = create_sim_disk(Arc::clone(&clock_dyn), "/downloads", 0x3C22);
    let state = Arc::new(EphemeralStateStore::new_locked());
    let mut opts = SessionOptions::new(SessionConfig::default(), empty_tls());
    opts.enable_tcp_listener = false;
    opts.enable_utp = false;
    opts.enable_dht = false;
    let session = must(
        SessionSupervisor::start(
            opts,
            clock_dyn,
            Arc::clone(&rss_transport) as Arc<dyn NetTransport>,
            disk,
            state,
        )
        .await,
        "session start",
    );

    let mgr = AutomationManager::new(Arc::new(SimDiskSpaceProbe::new(Some(100_000_000))));
    must(
        mgr.set_rss_config(
            vec![RssFeedConfig {
                url: "http://feed.example.org:8082/feed.xml".to_owned(),
                name: Some("KeepAlive".to_owned()),
                enabled: true,
                refresh_interval_secs: 60,
            }],
            Vec::new(),
        ),
        "set rss config",
    );

    let mut rss = RssAutoDownloader::new(
        Arc::clone(&rss_transport) as Arc<dyn NetTransport>,
        RssConfig::default(),
    );

    let report1 = rss.poll_once(&session, &mgr).await;
    assert_eq!(report1.feeds_polled, 1);
    assert!(report1.errors.is_empty(), "errors: {:?}", report1.errors);
    assert_eq!(accept_count.load(Ordering::Acquire), 1);
    assert!(
        rss.pool_idle_count() >= 1,
        "keep-alive connection must remain pooled before epoch change"
    );

    // Without an exit change, polling reuses the pooled connection.
    let report_reuse = rss.poll_once(&session, &mgr).await;
    assert_eq!(report_reuse.feeds_polled, 1);
    assert_eq!(accept_count.load(Ordering::Acquire), 1);

    // Bumping the compartment epoch must flush the idle HTTP pool on next poll and open a fresh TCP connection.
    rss_transport.bump_compartment_epoch();
    let report2 = rss.poll_once(&session, &mgr).await;
    assert_eq!(report2.feeds_polled, 1);
    assert!(report2.errors.is_empty(), "errors: {:?}", report2.errors);
    assert_eq!(accept_count.load(Ordering::Acquire), 2);

    session.shutdown().await;
    feed_srv.abort();
}
