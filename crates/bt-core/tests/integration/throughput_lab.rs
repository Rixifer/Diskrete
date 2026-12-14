//! Real-protocol TCP throughput, adaptive pipelining, stall recovery, and rate-smoothing lab (`bt-core`).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bt_bencode::BencodeValue;
use bt_core::peer_conn::{ConnectionLimiter, PeerTransportKind, PeerTxCmd};
use bt_core::peer_table::{PeerConnState, PeerKey, PeerTable};
use bt_core::swarm::{DEFAULT_PEER_PIPELINE_DEPTH, MIN_BLOCK_REQUEST_TIMEOUT_MS, TorrentSwarm};
use bt_core::{
    BLOCK_SIZE, OutboundTransportPreference, PeerId, PeerSource, PickerConfig, SessionConfig,
    SessionOptions, SessionSupervisor, SwarmEffect, SwarmIdentity, SwarmInitConfig, TorrentId,
};
use bt_disk::{BtDiskEngine, DiskConfig, OsCacheMode, OsStorageBackend, VerifyResult};
use bt_metainfo::{PeerId as MetaPeerId, TorrentMetainfo, parse_torrent};
use bt_net::{
    CompartmentPolicy, DnsPolicy, MockInterfaceProvider, NetworkCompartment,
    NetworkCompartmentConfig, StrictTlsConfig, TransportListener, listen_explicit_lan_tcp,
};
use bt_sim::{Clock, SimRng, SystemClock};
use bt_state::EphemeralStateStore;
use bt_wire::{
    ExtendedHandshake, HANDSHAKE_LEN, IpBlocklist, MsePolicy, PeerHandshake, PeerMessage,
    PeerWireCodec, PeerWireEvent, PexFlags, PexPeer, StandardWireCodec, UtPexMsg, WireConfig,
    WireRingBuffer,
};
use sha1::{Digest as _, Sha1};

struct TempLabDir(PathBuf);

impl TempLabDir {
    fn new(tag: &str) -> Self {
        let mut raw = [0_u8; 4];
        let _ = getrandom::fill(&mut raw);
        let id = u32::from_le_bytes(raw);
        let dir = std::env::temp_dir().join(format!("bt_core_lab_{tag}_{id:08x}"));
        let _ = std::fs::create_dir_all(&dir);
        Self(dir)
    }
}

impl Drop for TempLabDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn empty_tls() -> StrictTlsConfig {
    let Ok(tls) = StrictTlsConfig::with_custom_roots(std::iter::empty()) else {
        panic!("empty RootCertStore must initialize");
    };
    tls
}

fn loopback_clearnet_provider() -> Arc<MockInterfaceProvider> {
    Arc::new(MockInterfaceProvider::new(vec![bt_sys::OsInterfaceInfo {
        index: bt_net::InterfaceIndex(1),
        name: "lo0".to_owned(),
        is_up: true,
        ipv4_addrs: vec![Ipv4Addr::LOCALHOST],
        ipv6_addrs: Vec::new(),
        dns_servers: Vec::new(),
        os_luid: None,
        os_guid: None,
    }]))
}

fn build_real_v1_torrent(
    name: &str,
    piece_len: u32,
    num_pieces: u32,
) -> (TorrentMetainfo, Vec<u8>) {
    let total_len = usize::try_from(piece_len)
        .unwrap_or(0)
        .saturating_mul(usize::try_from(num_pieces).unwrap_or(0));
    let mut payload = vec![0_u8; total_len];
    for (idx, chunk) in payload.chunks_mut(64).enumerate() {
        let tag = u64::try_from(idx)
            .unwrap_or(0)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .to_le_bytes();
        for (off, byte) in chunk.iter_mut().enumerate() {
            let lane = off.checked_rem(8).unwrap_or(0);
            *byte = tag.get(lane).copied().unwrap_or(0);
        }
    }

    let piece_usize = usize::try_from(piece_len).unwrap_or(1).max(1);
    let mut pieces_cat =
        Vec::with_capacity(usize::try_from(num_pieces).unwrap_or(0).saturating_mul(20));
    for chunk in payload.chunks(piece_usize) {
        let digest = Sha1::digest(chunk);
        pieces_cat.extend_from_slice(digest.as_slice());
    }

    let mut info: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    info.insert(
        b"length".to_vec(),
        BencodeValue::Int(i64::try_from(total_len).unwrap_or(0)),
    );
    info.insert(
        b"name".to_vec(),
        BencodeValue::Bytes(name.as_bytes().to_vec()),
    );
    info.insert(
        b"piece length".to_vec(),
        BencodeValue::Int(i64::from(piece_len)),
    );
    info.insert(b"pieces".to_vec(), BencodeValue::Bytes(pieces_cat));

    let mut root: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    root.insert(b"info".to_vec(), BencodeValue::Dict(info));
    let raw = bt_bencode::encode_value(&BencodeValue::Dict(root));
    let meta = parse_torrent(&raw).unwrap_or_else(|e| panic!("parse_torrent failed: {e}"));
    (meta, payload)
}

#[derive(Clone)]
struct PeerLabStats {
    peak_in_flight: Arc<AtomicUsize>,
    blocks_served: Arc<AtomicUsize>,
    cancels_received: Arc<AtomicUsize>,
}

impl PeerLabStats {
    fn new() -> Self {
        Self {
            peak_in_flight: Arc::new(AtomicUsize::new(0)),
            blocks_served: Arc::new(AtomicUsize::new(0)),
            cancels_received: Arc::new(AtomicUsize::new(0)),
        }
    }
}

async fn write_all_stream(
    stream: &mut dyn bt_net::TransportStream,
    buf: &[u8],
) -> Result<(), bt_net::NetError> {
    let mut pos = 0_usize;
    while pos < buf.len() {
        let slice = buf.get(pos..).unwrap_or(&[]);
        let n = stream.write(slice).await?;
        if n == 0 {
            return Err(bt_net::NetError::Io {
                kind: std::io::ErrorKind::WriteZero,
                message: "unexpected eof on write".to_owned(),
            });
        }
        pos = pos.saturating_add(n);
    }
    stream.flush().await
}

fn encode_frame(codec: &mut StandardWireCodec, msg: &PeerMessage) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = codec.encode(msg, &mut out);
    out
}

async fn spawn_tcp_lab_peer(
    mut listener: Box<dyn TransportListener>,
    meta: TorrentMetainfo,
    payload: Arc<Vec<u8>>,
    peer_id_byte: u8,
    stalled_blackhole: bool,
    blocks_per_tick: usize,
    tick_ms: u64,
) -> (PeerLabStats, tokio::task::JoinHandle<()>) {
    let stats = PeerLabStats::new();
    let stats_ret = stats.clone();
    let jh = tokio::spawn(async move {
        let Ok((mut stream, _peer_addr)) = listener.accept().await else {
            return;
        };

        let mut hs_buf = [0_u8; HANDSHAKE_LEN];
        let mut hs_read = 0_usize;
        while hs_read < HANDSHAKE_LEN {
            let Some(dst) = hs_buf.get_mut(hs_read..) else {
                return;
            };
            match stream.read(dst).await {
                Ok(0) | Err(_) => return,
                Ok(n) => hs_read = hs_read.saturating_add(n),
            }
        }
        let Some((remote_hs, _)) = PeerHandshake::decode(&hs_buf).ok().flatten() else {
            return;
        };

        let local_hs = PeerHandshake::new(
            meta.info_hashes.primary_v1_or_truncated(),
            MetaPeerId([peer_id_byte; 20]),
        )
        .with_extended(true)
        .with_fast(true);
        if write_all_stream(&mut *stream, &local_hs.to_bytes())
            .await
            .is_err()
        {
            return;
        }

        let num_pieces = u32::try_from(meta.piece_count()).unwrap_or(1);
        let piece_len = meta.piece_length;
        let blk_u32 = u32::try_from(BLOCK_SIZE).unwrap_or(16_384);
        let mut codec = StandardWireCodec::with_config(WireConfig::for_torrent_geometry(
            num_pieces,
            blk_u32,
            64 * 1024,
        ));

        let mut init_bytes = Vec::new();
        if remote_hs.supports_extended() {
            let ext_hs = ExtendedHandshake {
                v: Some("DiskreteLab/1.0".to_owned()),
                reqq: Some(250),
                ..Default::default()
            };
            let _ = codec.encode(
                &PeerMessage::Extended {
                    id: 0,
                    payload: ext_hs.encode(),
                },
                &mut init_bytes,
            );
        }
        let mut bf_bytes = vec![0xFF_u8; usize::try_from(num_pieces.div_ceil(8)).unwrap_or(1)];
        let rem = num_pieces.checked_rem(8).unwrap_or(0);
        if rem != 0
            && let Some(last) = bf_bytes.last_mut()
        {
            let shift = 8_u32.saturating_sub(rem);
            *last = (!0_u8).checked_shl(shift).unwrap_or(0);
        }
        let _ = codec.encode(&PeerMessage::Bitfield(bf_bytes), &mut init_bytes);
        let _ = codec.encode(&PeerMessage::Unchoke, &mut init_bytes);
        if write_all_stream(&mut *stream, &init_bytes).await.is_err() {
            return;
        }

        let mut ring = WireRingBuffer::with_max_frame_size(codec.config().max_frame_size);
        let mut read_buf = [0_u8; 32 * 1024];
        let mut queue: VecDeque<(u32, u32, u32)> = VecDeque::new();
        let mut send_interval = tokio::time::interval(Duration::from_millis(tick_ms.max(1)));
        send_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                biased;
                res = stream.read(&mut read_buf) => {
                    match res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if let Some(chunk) = read_buf.get(..n) {
                                let mut decoded = Vec::new();
                                if ring.feed_and_decode(chunk, &mut codec, &mut decoded).is_err() {
                                    return;
                                }
                                for msg in decoded {
                                    match msg {
                                        PeerMessage::Request { index, begin, length } => {
                                            queue.push_back((index, begin, length));
                                            let len_now = queue.len();
                                            let mut cur_peak = stats.peak_in_flight.load(Ordering::Relaxed);
                                            while len_now > cur_peak {
                                                match stats.peak_in_flight.compare_exchange_weak(
                                                    cur_peak,
                                                    len_now,
                                                    Ordering::Relaxed,
                                                    Ordering::Relaxed,
                                                ) {
                                                    Ok(_) => break,
                                                    Err(observed) => cur_peak = observed,
                                                }
                                            }
                                        }
                                        PeerMessage::Cancel { index, begin, length } => {
                                            stats.cancels_received.fetch_add(1, Ordering::Relaxed);
                                            if let Some(pos) = queue.iter().position(|&x| x == (index, begin, length)) {
                                                let _ = queue.remove(pos);
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                }
                _ = send_interval.tick(), if !stalled_blackhole && !queue.is_empty() => {
                    let mut batch = Vec::new();
                    for _ in 0..blocks_per_tick {
                        let Some((index, begin, length)) = queue.pop_front() else {
                            break;
                        };
                        let abs_start = usize::try_from(
                            u64::from(index)
                                .saturating_mul(u64::from(piece_len))
                                .saturating_add(u64::from(begin)),
                        )
                        .unwrap_or(0);
                        let req_len = usize::try_from(length).unwrap_or(0);
                        let abs_end = abs_start.saturating_add(req_len);
                        if let Some(slice) = payload.get(abs_start..abs_end) {
                            let encoded = encode_frame(
                                &mut codec,
                                &PeerMessage::Piece {
                                    index,
                                    begin,
                                    data: slice.to_vec(),
                                },
                            );
                            batch.extend_from_slice(&encoded);
                            stats.blocks_served.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    if !batch.is_empty() && write_all_stream(&mut *stream, &batch).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    (stats_ret, jh)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_tcp_4mib_piece_stall_resilience_and_smooth_rates() {
    let piece_len = 4 * 1024 * 1024;
    let num_pieces = 4;
    let (meta, payload_vec) = build_real_v1_torrent("lab_4mib.bin", piece_len, num_pieces);
    let expected_hash = SimRng::fnv1a_64(&payload_vec);
    let payload = Arc::new(payload_vec);

    let provider = loopback_clearnet_provider();
    let policy = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };

    let seed1_listener = listen_explicit_lan_tcp(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &policy,
        provider.as_ref(),
    )
    .unwrap_or_else(|e| panic!("seed1 listen failed: {e}"));
    let seed1_addr = seed1_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("seed1 local_addr: {e}"));

    let seed2_listener = listen_explicit_lan_tcp(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &policy,
        provider.as_ref(),
    )
    .unwrap_or_else(|e| panic!("seed2 listen failed: {e}"));
    let seed2_addr = seed2_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("seed2 local_addr: {e}"));

    let stalled_listener = listen_explicit_lan_tcp(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &policy,
        provider.as_ref(),
    )
    .unwrap_or_else(|e| panic!("stalled listen failed: {e}"));
    let stalled_addr = stalled_listener
        .local_addr()
        .unwrap_or_else(|e| panic!("stalled local_addr: {e}"));

    // 4 blocks every 20ms (~200 blocks/s = 3.2 MiB/s per peer) builds >32 pipeline across ticks.
    let (s1_stats, s1_jh) = spawn_tcp_lab_peer(
        seed1_listener,
        meta.clone(),
        Arc::clone(&payload),
        0x11,
        false,
        4,
        20,
    )
    .await;
    let (s2_stats, s2_jh) = spawn_tcp_lab_peer(
        seed2_listener,
        meta.clone(),
        Arc::clone(&payload),
        0x22,
        false,
        4,
        20,
    )
    .await;
    let (stalled_stats, stalled_jh) = spawn_tcp_lab_peer(
        stalled_listener,
        meta.clone(),
        Arc::clone(&payload),
        0x33,
        true,
        0,
        50,
    )
    .await;

    let temp_dir = TempLabDir::new("real_tcp");
    let clock_impl = Arc::new(SystemClock::new());
    let clock_dyn: Arc<dyn Clock> = clock_impl.clone();
    let transport = Arc::new(NetworkCompartment::new(NetworkCompartmentConfig {
        policy,
        tls: empty_tls(),
        interface_provider: provider,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::clone(&clock_dyn),
        connect_timeout_ms: 3_000,
        dns_timeout_ms: 1_000,
    }));
    let os_backend = Arc::new(OsStorageBackend::new(64, OsCacheMode::Auto, false));
    let disk_cfg = DiskConfig {
        probe_io_uring: false,
        io_threads: 2,
        hash_threads: 2,
        ..DiskConfig::default()
    };
    let disk = Arc::new(BtDiskEngine::with_backend(
        disk_cfg,
        os_backend,
        Arc::clone(&clock_dyn),
    ));
    let state = Arc::new(
        EphemeralStateStore::new().unwrap_or_else(|e| panic!("EphemeralStateStore failed: {e}")),
    );

    let mut opts = SessionOptions::new(
        SessionConfig {
            swarm_shards: 2,
            max_connections: 64,
            max_half_open: 16,
            mse_policy: MsePolicy::Disabled,
            stealth_mode: false,
        },
        empty_tls(),
    );
    opts.outbound_transport = OutboundTransportPreference::Tcp;
    opts.enable_dht = false;
    opts.lsd_enabled = false;
    opts.nat_enabled = false;
    opts.listen_port = 0;

    let session = SessionSupervisor::start(opts, clock_dyn, transport, disk.clone(), state)
        .await
        .unwrap_or_else(|e| panic!("SessionSupervisor::start failed: {e}"));

    let tid = TorrentId(401);
    let save_root = temp_dir.0.to_string_lossy().into_owned();
    let t_start = std::time::Instant::now();
    session
        .add_torrent(
            tid,
            &save_root,
            meta,
            vec![
                (seed1_addr, PeerSource::Tracker),
                (seed2_addr, PeerSource::Tracker),
                (stalled_addr, PeerSource::Tracker),
            ],
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("add_torrent failed: {e}"));

    let mut dl_rate_samples: Vec<u64> = Vec::new();
    let mut eta_seen = false;
    let mut finished_snap = None;
    for _ in 0..180 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        if let Some(snap) = session
            .list_torrents()
            .await
            .into_iter()
            .find(|s| s.id == tid)
        {
            if snap.is_finished {
                finished_snap = Some(snap);
                break;
            }
            if snap.download_rate_bps > 0 {
                dl_rate_samples.push(snap.download_rate_bps);
                if snap.eta_secs.is_some() {
                    eta_seen = true;
                }
            }
        }
    }
    let elapsed_ms = u64::try_from(t_start.elapsed().as_millis()).unwrap_or(u64::MAX);

    let snap = finished_snap.unwrap_or_else(|| panic!("torrent failed to finish within timeout"));
    assert!(snap.is_finished);
    assert_eq!(snap.left_bytes, 0);
    assert_eq!(
        snap.download_rate_bps, 0,
        "finished torrent must report 0 B/s"
    );
    assert_eq!(
        snap.eta_secs, None,
        "finished torrent must report eta_secs=None"
    );

    let _ = disk.flush_torrent(tid).await;
    let downloaded_path = temp_dir.0.join("lab_4mib.bin");
    let got_bytes =
        std::fs::read(&downloaded_path).unwrap_or_else(|e| panic!("read output file failed: {e}"));
    assert_eq!(got_bytes.len(), payload.len());
    assert_eq!(SimRng::fnv1a_64(&got_bytes), expected_hash);

    let peak1 = s1_stats.peak_in_flight.load(Ordering::Relaxed);
    let peak2 = s2_stats.peak_in_flight.load(Ordering::Relaxed);
    let max_peak = peak1.max(peak2);
    let stalled_cancels = stalled_stats.cancels_received.load(Ordering::Relaxed);

    assert!(
        max_peak > 32,
        "expected adaptive pipeline to scale above 32 blocks (peak1={peak1}, peak2={peak2})"
    );
    assert!(
        stalled_cancels > 0,
        "expected stalled blackhole peer to receive Cancel notifications (got {stalled_cancels})"
    );
    assert!(
        dl_rate_samples.len() >= 2,
        "expected >= 2 non-zero 1 Hz rate samples during download, got {dl_rate_samples:?}"
    );
    assert!(eta_seen, "expected positive eta_secs during download");
    let steady_samples: Vec<u64> = dl_rate_samples
        .iter()
        .copied()
        .skip_while(|&r| r < 200_000)
        .collect();
    assert!(
        steady_samples.len() >= 2,
        "expected >= 2 steady 1 Hz rate samples after warm-up, got {dl_rate_samples:?}"
    );
    let max_sample = steady_samples.iter().copied().max().unwrap_or(0);
    let min_sample = steady_samples.iter().copied().min().unwrap_or(0);
    assert!(
        min_sample.saturating_mul(2) >= max_sample,
        "expected smooth non-sawtooth steady rate samples (min={min_sample}, max={max_sample}, samples={dl_rate_samples:?})"
    );

    println!(
        "[THROUGHPUT-LAB] 16MiB/4MiB-pieces elapsed_ms={elapsed_ms} peak_in_flight=({peak1},{peak2}) stalled_cancels={stalled_cancels} samples={dl_rate_samples:?}"
    );

    s1_jh.abort();
    s2_jh.abort();
    stalled_jh.abort();
    let _ = session.shutdown().await;
}

#[test]
fn swarm_unit_pipeline_reqq_stall_timeout_pex_and_idle_seed_invariant() {
    let piece_len = 4 * 1024 * 1024;
    let num_pieces = 4;
    let (meta, _payload) = build_real_v1_torrent("unit_lab.bin", piece_len, num_pieces);
    let policy = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let cfg = SwarmInitConfig {
        picker_config: PickerConfig::default(),
        ..Default::default()
    };
    let (mut swarm, _) = TorrentSwarm::from_metainfo(
        SwarmIdentity {
            id: TorrentId(402),
            generation: 1,
            local_peer_id: PeerId([0x44_u8; 20]),
            save_path: "/sim/lab".to_owned(),
        },
        meta.clone(),
        None,
        Vec::new(),
        cfg,
        &IpBlocklist::new(),
        1_000,
    )
    .unwrap_or_else(|e| panic!("swarm init: {e}"));

    assert!(swarm.picker.is_some());

    let (tx1, _rx1) = tokio::sync::mpsc::channel(512);
    let (tx2, _rx2) = tokio::sync::mpsc::channel(512);
    let pk1 = PeerKey(1);
    let pk2 = PeerKey(2);

    let _ = swarm.on_peer_connected(
        pk1,
        SocketAddr::from(([198, 51, 100, 10], 51_413)),
        PeerTransportKind::Tcp,
        false,
        tx1,
        1_000,
    );
    let _ = swarm.on_peer_connected(
        pk2,
        SocketAddr::from(([198, 51, 100, 11], 51_414)),
        PeerTransportKind::Tcp,
        false,
        tx2,
        1_000,
    );

    let ext_small = ExtendedHandshake {
        reqq: Some(12),
        ..Default::default()
    };
    let mut pk1_events = vec![
        PeerWireEvent::HandshakeCompleted(
            PeerHandshake::new(
                meta.info_hashes.primary_v1_or_truncated(),
                PeerId([0x51; 20]),
            )
            .with_extended(true),
        ),
        PeerWireEvent::ExtendedHandshake(ext_small),
    ];
    pk1_events.extend((0..num_pieces).map(PeerWireEvent::Have));
    pk1_events.push(PeerWireEvent::Unchoke);
    let _ = swarm.on_peer_wire_batch(
        pk1,
        pk1_events,
        Vec::new(),
        &policy,
        &IpBlocklist::new(),
        1_000,
    );
    let p1 = swarm
        .active_peers
        .get(&pk1)
        .unwrap_or_else(|| panic!("pk1 active"));
    assert!(
        p1.max_pipeline <= 12,
        "remote reqq=12 must cap max_pipeline ({})",
        p1.max_pipeline
    );
    assert!(p1.in_flight_requests <= 12);

    let ext_large = ExtendedHandshake {
        reqq: Some(250),
        ..Default::default()
    };
    let mut pk2_events = vec![
        PeerWireEvent::HandshakeCompleted(
            PeerHandshake::new(
                meta.info_hashes.primary_v1_or_truncated(),
                PeerId([0x52; 20]),
            )
            .with_extended(true),
        ),
        PeerWireEvent::ExtendedHandshake(ext_large),
    ];
    pk2_events.extend((0..num_pieces).map(PeerWireEvent::Have));
    pk2_events.push(PeerWireEvent::Unchoke);
    let _ = swarm.on_peer_wire_batch(
        pk2,
        pk2_events,
        Vec::new(),
        &policy,
        &IpBlocklist::new(),
        1_000,
    );
    let p2_init_pipeline = swarm
        .active_peers
        .get(&pk2)
        .unwrap_or_else(|| panic!("pk2 active"))
        .max_pipeline;
    assert_eq!(p2_init_pipeline, DEFAULT_PEER_PIPELINE_DEPTH);

    // Feed 64 high-speed blocks into pk2 over 1 second -> dl_bps = 1 MiB/s -> pipeline > 32.
    let blk_u32 = u32::try_from(BLOCK_SIZE).unwrap_or(16_384);
    let fake_block = vec![0xAB_u8; BLOCK_SIZE];
    for step in 0..64_u32 {
        let piece = 1_u32;
        let begin = step.saturating_mul(blk_u32);
        let _ = swarm.on_peer_wire_batch(
            pk2,
            vec![PeerWireEvent::Piece {
                index: piece,
                begin,
                data: fake_block.clone(),
            }],
            Vec::new(),
            &policy,
            &IpBlocklist::new(),
            1_000_u64.saturating_add(u64::from(step).saturating_mul(15)),
        );
    }
    let _ = swarm.on_tick(2_000, &policy, None, None);
    let p2_scaled = swarm
        .active_peers
        .get(&pk2)
        .unwrap_or_else(|| panic!("pk2 active"))
        .max_pipeline;
    assert!(
        p2_scaled > DEFAULT_PEER_PIPELINE_DEPTH,
        "expected adaptive pipeline > {DEFAULT_PEER_PIPELINE_DEPTH}, got {p2_scaled}"
    );

    // UtPex with public peer must immediately emit DialPeers.
    let mut pex_msg = UtPexMsg::default();
    pex_msg.added.push(PexPeer {
        addr: SocketAddr::from(([93, 184, 216, 34], 51_413)),
        flags: PexFlags(0),
    });
    let pex_effects = swarm.on_peer_wire_batch(
        pk2,
        vec![PeerWireEvent::UtPex(pex_msg)],
        Vec::new(),
        &policy,
        &IpBlocklist::new(),
        2_000,
    );
    assert!(
        pex_effects.iter().any(|eff| {
            matches!(
                eff,
                SwarmEffect::DialPeers(v) if v.iter().any(|(_, a)| a.ip() == IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
            )
        }),
        "UtPex must immediately schedule DialPeers when under target"
    );

    // Choking pk1 clears pending_request_times and unchoking later reassigns cleanly;
    // keep pk1 stalled on a specific pending request and advance by MIN_BLOCK_REQUEST_TIMEOUT_MS.
    let _ = swarm.on_peer_wire_batch(
        pk1,
        vec![PeerWireEvent::Choke],
        Vec::new(),
        &policy,
        &IpBlocklist::new(),
        2_050,
    );
    assert!(
        swarm
            .active_peers
            .get(&pk1)
            .is_some_and(|p| p.pending_request_times.is_empty()),
        "Choke must clear pending_request_times"
    );

    let _ = swarm.on_peer_wire_batch(
        pk1,
        vec![PeerWireEvent::Unchoke],
        Vec::new(),
        &policy,
        &IpBlocklist::new(),
        2_100,
    );
    let pk1_pending_before = swarm
        .active_peers
        .get(&pk1)
        .map_or(0, |p| p.pending_request_times.len());
    assert!(pk1_pending_before > 0);

    let timeout_effects = swarm.on_tick(
        2_100_u64.saturating_add(MIN_BLOCK_REQUEST_TIMEOUT_MS),
        &policy,
        None,
        None,
    );
    let cancel_count = timeout_effects
        .iter()
        .filter(|eff| {
            matches!(
                eff,
                SwarmEffect::SendPeerCmd(pk, PeerTxCmd::SendCancel { .. }) if *pk == pk1
            )
        })
        .count();
    assert!(
        cancel_count > 0,
        "stalled pk1 must trigger SendCancel on timeout"
    );
    let pk1_shrunk = swarm.active_peers.get(&pk1).map_or(999, |p| p.max_pipeline);
    assert!(
        pk1_shrunk <= 6,
        "stalled pk1 pipeline should shrink ({pk1_shrunk})"
    );

    // Completed seeding torrent with 0 active peers returns next_wake_ms == None once rates decay.
    let (mut seed_swarm, _) = TorrentSwarm::from_metainfo(
        SwarmIdentity {
            id: TorrentId(403),
            generation: 1,
            local_peer_id: PeerId([0x45_u8; 20]),
            save_path: "/sim/seed".to_owned(),
        },
        meta.clone(),
        Some(&bt_core::TorrentResumeRecord {
            have_bitfield: vec![0xF0],
            is_private: meta.is_private,
            left: 0,
            ..bt_core::TorrentResumeRecord::new(TorrentId(403), meta.info_hashes, "/sim/seed", 4)
        }),
        Vec::new(),
        SwarmInitConfig::default(),
        &IpBlocklist::new(),
        1_000,
    )
    .unwrap_or_else(|e| panic!("seed swarm init: {e}"));
    seed_swarm.on_upload_completed(PeerKey(99), 16_384, 1_000);
    assert!(seed_swarm.status_snapshot().upload_rate_bps > 0);
    assert!(seed_swarm.next_wake_ms(&policy, None, None).is_some());
    let _ = seed_swarm.on_tick(8_000, &policy, None, None);
    assert_eq!(seed_swarm.status_snapshot().upload_rate_bps, 0);
    assert_eq!(seed_swarm.next_wake_ms(&policy, None, None), None);
}

#[test]
fn idle_fast_peer_recovers_after_partial_cap_saturation_and_piece_completion() {
    let policy = CompartmentPolicy::Clearnet {
        dns_policy: bt_net::DnsPolicy::InterfaceDnsOnly,
    };
    let blk_u32 = u32::try_from(BLOCK_SIZE).unwrap_or(16_384);
    let piece_len = blk_u32.saturating_mul(4);
    let num_pieces = 4_u32;
    let (meta, _) = build_real_v1_torrent("partial_cap_recovery", piece_len, num_pieces);

    let init_cfg = || SwarmInitConfig {
        picker_config: PickerConfig {
            max_partial_bytes: u64::from(piece_len),
            ..PickerConfig::default()
        },
        container_header_bytes: 0,
        ..SwarmInitConfig::default()
    };

    // Part A: slow peer saturates the 1-piece partial budget; an idle fast peer stuck at 0
    // in-flight blocks recovers via multi-block stalled rescue on `on_tick` even while its
    // own `dl_bps == 0` (`max_pipeline` does not grow).
    let (mut swarm, _) = TorrentSwarm::from_metainfo(
        SwarmIdentity {
            id: TorrentId(404),
            generation: 1,
            local_peer_id: PeerId([0x61_u8; 20]),
            save_path: "/sim/recovery_a".to_owned(),
        },
        meta.clone(),
        None,
        Vec::new(),
        init_cfg(),
        &IpBlocklist::new(),
        1_000,
    )
    .unwrap_or_else(|e| panic!("swarm init: {e}"));

    let pk_slow = swarm
        .peer_table
        .insert_or_get(
            SocketAddr::from(([198, 51, 100, 10], 51_413)),
            PeerSource::Tracker,
            &IpBlocklist::new(),
        )
        .unwrap_or_else(|| panic!("slow peer key"));
    let (tx_slow, _rx_slow) = tokio::sync::mpsc::channel(256);
    let _ = swarm.on_peer_connected(
        pk_slow,
        SocketAddr::from(([198, 51, 100, 10], 51_413)),
        PeerTransportKind::Tcp,
        false,
        tx_slow,
        1_000,
    );
    let _ = swarm.on_peer_wire_batch(
        pk_slow,
        vec![
            PeerWireEvent::HandshakeCompleted(PeerHandshake::new(
                meta.info_hashes.primary_v1_or_truncated(),
                PeerId([0x71_u8; 20]),
            )),
            PeerWireEvent::Have(0),
            PeerWireEvent::Unchoke,
        ],
        Vec::new(),
        &policy,
        &IpBlocklist::new(),
        1_000,
    );
    assert_eq!(
        swarm
            .active_peers
            .get(&pk_slow)
            .map_or(0, |p| p.in_flight_requests),
        4
    );

    let pk_fast = swarm
        .peer_table
        .insert_or_get(
            SocketAddr::from(([198, 51, 100, 11], 51_413)),
            PeerSource::Tracker,
            &IpBlocklist::new(),
        )
        .unwrap_or_else(|| panic!("fast peer key"));
    let (tx_fast, _rx_fast) = tokio::sync::mpsc::channel(256);
    let _ = swarm.on_peer_connected(
        pk_fast,
        SocketAddr::from(([198, 51, 100, 11], 51_413)),
        PeerTransportKind::Tcp,
        false,
        tx_fast,
        1_100,
    );
    let mut fast_events = vec![PeerWireEvent::HandshakeCompleted(PeerHandshake::new(
        meta.info_hashes.primary_v1_or_truncated(),
        PeerId([0x72_u8; 20]),
    ))];
    fast_events.extend((0..num_pieces).map(PeerWireEvent::Have));
    fast_events.push(PeerWireEvent::Unchoke);
    let _ = swarm.on_peer_wire_batch(
        pk_fast,
        fast_events,
        Vec::new(),
        &policy,
        &IpBlocklist::new(),
        1_100,
    );
    assert_eq!(
        swarm
            .active_peers
            .get(&pk_fast)
            .map_or(99, |p| p.in_flight_requests),
        0,
        "before stall threshold expires, saturated partial budget leaves pk_fast idle"
    );

    // Give a second slow peer high block-time EWMA so we verify slow peers do NOT pile on.
    let pk_sluggish = swarm
        .peer_table
        .insert_or_get(
            SocketAddr::from(([198, 51, 100, 12], 51_413)),
            PeerSource::Tracker,
            &IpBlocklist::new(),
        )
        .unwrap_or_else(|| panic!("sluggish peer key"));
    let (tx_sluggish, _rx_sluggish) = tokio::sync::mpsc::channel(256);
    let _ = swarm.on_peer_connected(
        pk_sluggish,
        SocketAddr::from(([198, 51, 100, 12], 51_413)),
        PeerTransportKind::Tcp,
        false,
        tx_sluggish,
        1_100,
    );
    let _ = swarm.on_peer_wire_batch(
        pk_sluggish,
        vec![
            PeerWireEvent::HandshakeCompleted(PeerHandshake::new(
                meta.info_hashes.primary_v1_or_truncated(),
                PeerId([0x73_u8; 20]),
            )),
            PeerWireEvent::Have(0),
            PeerWireEvent::Unchoke,
        ],
        Vec::new(),
        &policy,
        &IpBlocklist::new(),
        1_100,
    );
    if let Some(p_sluggish) = swarm.active_peers.get_mut(&pk_sluggish) {
        p_sluggish.ewma_block_ms = Some(5_000);
    }

    // Advance past partial-saturation stall threshold (3_000 ms - 1_000 ms = 2_000 ms >= 1_500 ms)
    // while `pk_fast` still has `dl_bps == 0` and unchanged `max_pipeline`.
    let tick_effects = swarm.on_tick(3_000, &policy, None, None);
    let fast_reqs = tick_effects
        .iter()
        .filter(|eff| {
            matches!(
                eff,
                SwarmEffect::SendPeerCmd(pk, PeerTxCmd::QueueRequest { index: 0, .. }) if *pk == pk_fast
            )
        })
        .count();
    let sluggish_reqs = tick_effects
        .iter()
        .filter(|eff| {
            matches!(
                eff,
                SwarmEffect::SendPeerCmd(pk, PeerTxCmd::QueueRequest { .. }) if *pk == pk_sluggish
            )
        })
        .count();
    assert_eq!(
        fast_reqs, 4,
        "idle fast peer must recover all 4 stalled blocks in one batch even at dl_bps=0"
    );
    assert_eq!(
        sluggish_reqs, 0,
        "slow peer with high EWMA must not duplicate stalled blocks under partial saturation"
    );

    // Part B: completing a verified piece immediately refills idle peers without waiting for a tick.
    let (mut swarm2, _) = TorrentSwarm::from_metainfo(
        SwarmIdentity {
            id: TorrentId(405),
            generation: 1,
            local_peer_id: PeerId([0x62_u8; 20]),
            save_path: "/sim/recovery_b".to_owned(),
        },
        meta.clone(),
        None,
        Vec::new(),
        init_cfg(),
        &IpBlocklist::new(),
        1_000,
    )
    .unwrap_or_else(|e| panic!("swarm2 init: {e}"));

    let p2_slow = swarm2
        .peer_table
        .insert_or_get(
            SocketAddr::from(([198, 51, 100, 20], 51_413)),
            PeerSource::Tracker,
            &IpBlocklist::new(),
        )
        .unwrap_or_else(|| panic!("p2_slow key"));
    let (tx2_slow, _rx2_slow) = tokio::sync::mpsc::channel(256);
    let _ = swarm2.on_peer_connected(
        p2_slow,
        SocketAddr::from(([198, 51, 100, 20], 51_413)),
        PeerTransportKind::Tcp,
        false,
        tx2_slow,
        1_000,
    );
    let _ = swarm2.on_peer_wire_batch(
        p2_slow,
        vec![
            PeerWireEvent::HandshakeCompleted(PeerHandshake::new(
                meta.info_hashes.primary_v1_or_truncated(),
                PeerId([0x81_u8; 20]),
            )),
            PeerWireEvent::Have(0),
            PeerWireEvent::Unchoke,
        ],
        Vec::new(),
        &policy,
        &IpBlocklist::new(),
        1_000,
    );

    let p2_fast = swarm2
        .peer_table
        .insert_or_get(
            SocketAddr::from(([198, 51, 100, 21], 51_413)),
            PeerSource::Tracker,
            &IpBlocklist::new(),
        )
        .unwrap_or_else(|| panic!("p2_fast key"));
    let (tx2_fast, _rx2_fast) = tokio::sync::mpsc::channel(256);
    let _ = swarm2.on_peer_connected(
        p2_fast,
        SocketAddr::from(([198, 51, 100, 21], 51_413)),
        PeerTransportKind::Tcp,
        false,
        tx2_fast,
        1_100,
    );
    let mut p2_fast_events = vec![PeerWireEvent::HandshakeCompleted(PeerHandshake::new(
        meta.info_hashes.primary_v1_or_truncated(),
        PeerId([0x82_u8; 20]),
    ))];
    p2_fast_events.extend((0..num_pieces).map(PeerWireEvent::Have));
    p2_fast_events.push(PeerWireEvent::Unchoke);
    let _ = swarm2.on_peer_wire_batch(
        p2_fast,
        p2_fast_events,
        Vec::new(),
        &policy,
        &IpBlocklist::new(),
        1_100,
    );
    assert_eq!(
        swarm2
            .active_peers
            .get(&p2_fast)
            .map_or(99, |p| p.in_flight_requests),
        0
    );

    let fake_block = vec![0xCD_u8; BLOCK_SIZE];
    for blk_idx in 0..4_u32 {
        let _ = swarm2.on_peer_wire_batch(
            p2_slow,
            vec![PeerWireEvent::Piece {
                index: 0,
                begin: blk_idx.saturating_mul(blk_u32),
                data: fake_block.clone(),
            }],
            Vec::new(),
            &policy,
            &IpBlocklist::new(),
            1_120,
        );
        let _ = swarm2.on_block_write_finished(0, blk_idx, p2_slow, true, 1_125);
    }

    let verified_effects = swarm2.on_piece_verified(0, Ok(VerifyResult::V1Passed(0)), 1_150);
    let immediate_fast_reqs = verified_effects
        .iter()
        .filter(|eff| {
            matches!(
                eff,
                SwarmEffect::SendPeerCmd(pk, PeerTxCmd::QueueRequest { index, .. })
                    if *pk == p2_fast && *index > 0
            )
        })
        .count();
    assert!(
        immediate_fast_reqs >= 4,
        "complete_verified_piece must immediately refill idle fast peer pipelines ({immediate_fast_reqs})"
    );
}

#[test]
fn saturated_half_open_defers_candidates_without_fail_count_penalty() {
    let limiter = ConnectionLimiter::new(4, 2);
    assert_eq!(limiter.available_half_open(), 2);
    assert_eq!(limiter.available_connections(), 4);

    let ho1 = limiter.try_acquire_half_open();
    let ho2 = limiter.try_acquire_half_open();
    assert!(ho1.is_some());
    assert!(ho2.is_some());
    assert_eq!(limiter.available_half_open(), 0);
    assert!(limiter.try_acquire_half_open().is_none());

    let mut table = PeerTable::new(64);
    let bl = IpBlocklist::new();
    let pk1 = table
        .insert_or_get(
            SocketAddr::from(([198, 51, 100, 30], 51_413)),
            PeerSource::Tracker,
            &bl,
        )
        .unwrap_or_else(|| panic!("pk1 insert"));
    let pk2 = table
        .insert_or_get(
            SocketAddr::from(([198, 51, 100, 31], 51_413)),
            PeerSource::Tracker,
            &bl,
        )
        .unwrap_or_else(|| panic!("pk2 insert"));

    let candidates = table.select_connect_candidates(1_000, 5_000, 10);
    assert_eq!(candidates.len(), 2);
    for &(pk, _) in &candidates {
        if let Some(entry) = table.get_mut(pk) {
            entry.state = PeerConnState::Connecting;
            entry.last_attempt_ms = Some(1_000);
        }
    }

    // Deferring pk2 due to saturated dial slots must clear backoff and keep fail_count == 0.
    table.on_dial_deferred(pk2);
    let pk2_entry = table.get(pk2).unwrap_or_else(|| panic!("pk2 missing"));
    assert_eq!(pk2_entry.state, PeerConnState::Candidate);
    assert_eq!(pk2_entry.fail_count, 0);
    assert_eq!(pk2_entry.last_attempt_ms, None);

    let next_round = table.select_connect_candidates(1_001, 5_000, 10);
    assert_eq!(
        next_round.iter().map(|&(k, _)| k).collect::<Vec<PeerKey>>(),
        vec![pk2],
        "deferred candidate must be immediately eligible without backoff penalty"
    );

    // Compare against a genuine failure on pk1.
    table.on_disconnected(pk1, true);
    let pk1_entry = table.get(pk1).unwrap_or_else(|| panic!("pk1 missing"));
    assert_eq!(pk1_entry.fail_count, 1);
    assert_eq!(pk1_entry.last_attempt_ms, Some(1_000));

    drop((ho1, ho2));
    assert_eq!(limiter.available_half_open(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn split_tcp_concurrent_duplex_and_multi_block_slab_read() {
    use bt_core::peer_conn::{
        BlockPayload, PeerInboundMsg, PeerStream, run_bound_peer_loop_with_services,
    };
    use bt_core::shard::SwarmDisk;
    use bt_core::{BoundPeerContext, PeerWireDriver};
    use bt_disk::{SimStorageBackend, StorageBackend};
    use bt_net::{NetTransport, TargetEndpoint};
    use bt_sim::{SimDisk, SimDiskConfig, VirtualStorage};

    let provider = loopback_clearnet_provider();
    let policy = CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    };
    let listener = listen_explicit_lan_tcp(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &policy,
        provider.as_ref(),
    )
    .unwrap_or_else(|e| panic!("listen failed: {e}"));
    let addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("local_addr failed: {e}"));

    let clock_dyn: Arc<dyn Clock> = Arc::new(SystemClock::new());
    let transport = Arc::new(NetworkCompartment::new(NetworkCompartmentConfig {
        policy,
        tls: empty_tls(),
        interface_provider: provider,
        bootstrap_hosts: BTreeMap::new(),
        clock: Arc::clone(&clock_dyn),
        connect_timeout_ms: 3_000,
        dns_timeout_ms: 1_000,
    }));

    let (accepted_res, remote_res) = tokio::join!(
        async {
            let mut l = listener;
            l.accept().await
        },
        transport.connect_tcp(TargetEndpoint::SocketAddr(addr))
    );
    let accepted = accepted_res.unwrap_or_else(|e| panic!("accept failed: {e}"));
    let mut remote = remote_res.unwrap_or_else(|e| panic!("connect failed: {e}"));

    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0x4832);
    sim_disk.set_mounted("/sim/h2", true);
    let disk: Arc<dyn SwarmDisk> = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        Arc::new(SimStorageBackend::new(sim_disk)) as Arc<dyn StorageBackend>,
        Arc::clone(&clock_dyn),
    ));

    let block_sz = 16_384_u32;
    let piece_sz = 65_536_u32;
    let num_pieces = 64_u32;
    let total_len = u64::from(piece_sz).saturating_mul(u64::from(num_pieces));
    let (meta, _) = build_real_v1_torrent("h2.bin", piece_sz, num_pieces);
    let ih = meta.info_hashes.primary_v1_or_truncated();

    let mut driver = PeerWireDriver::new_inbound(
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        PeerHandshake::new(ih, MetaPeerId([0x42_u8; 20])).with_fast(true),
        &[ih],
        None,
        bt_core::PeerDriverConfig {
            mse_policy: MsePolicy::Disabled,
            metadata_known: true,
            num_pieces,
            piece_length: piece_sz,
            total_length: total_len,
            ..bt_core::PeerDriverConfig::default()
        },
        0,
    )
    .unwrap_or_else(|e| panic!("driver init: {e}"));
    let mut codec = StandardWireCodec::new(bt_wire::DEFAULT_MAX_FRAME_SIZE);
    let remote_hs = PeerHandshake::new(ih, MetaPeerId([0x43_u8; 20])).with_fast(true);
    let _ = driver
        .on_bytes(&remote_hs.to_bytes(), 1)
        .unwrap_or_else(|e| panic!("driver hs: {e}"));
    let unchoke_bytes = encode_frame(&mut codec, &PeerMessage::Unchoke);
    let _ = driver
        .on_bytes(&unchoke_bytes, 2)
        .unwrap_or_else(|e| panic!("driver unchoke: {e}"));
    let _ = driver.take_outbound();

    let (tx, tx_rx) = tokio::sync::mpsc::channel::<PeerTxCmd>(512);
    let (inbound_tx, mut inbound_rx) = tokio::sync::mpsc::channel::<PeerInboundMsg>(512);
    let permit = ConnectionLimiter::new(8, 8)
        .try_acquire_connection()
        .unwrap_or_else(|| panic!("permit"));
    let peer_task = tokio::spawn(run_bound_peer_loop_with_services(
        BoundPeerContext {
            torrent: TorrentId(409),
            generation: 1,
            peer_key: PeerKey(1),
            addr,
            transport_kind: PeerTransportKind::Tcp,
        },
        PeerStream::Tcp(accepted.0),
        driver,
        tx_rx,
        inbound_tx,
        clock_dyn,
        permit,
        Some(disk),
        None,
    ));

    // Queue 4 outbound requests (`0..64 KiB`) so the loop preallocates 4 slabs (`H2`).
    for block_idx in 0..4_u32 {
        tx.send(PeerTxCmd::QueueRequest {
            index: 0,
            begin: block_idx.saturating_mul(block_sz),
            length: block_sz,
        })
        .await
        .unwrap_or_else(|e| panic!("queue req failed: {e}"));
    }

    // Wait briefly so the loop drains the 4 QueueRequests and writes them before we send Piece replies.
    let mut req_drain = vec![0_u8; 4096];
    let mut reqs_seen = 0_usize;
    let mut req_ring = WireRingBuffer::with_max_frame_size(bt_wire::DEFAULT_MAX_FRAME_SIZE);
    while reqs_seen < 4 {
        let n = tokio::time::timeout(Duration::from_secs(5), remote.read(&mut req_drain))
            .await
            .unwrap_or_else(|_| panic!("timeout waiting for outbound requests"))
            .unwrap_or_else(|e| panic!("remote req read failed: {e}"));
        assert!(n > 0, "unexpected EOF waiting for outbound requests");
        let mut decoded = Vec::new();
        req_ring
            .feed_and_decode(req_drain.get(..n).unwrap_or(&[]), &mut codec, &mut decoded)
            .unwrap_or_else(|e| panic!("decode req failed: {e}"));
        for f in decoded {
            if matches!(f, PeerMessage::Request { .. }) {
                reqs_seen = reqs_seen.saturating_add(1);
            }
        }
    }

    // Build a single >64 KiB burst containing all 4 Piece blocks and write them alongside
    // 128 outbound Piece replies (2 MiB) to exercise concurrent split-TCP full duplex.
    let mut inbound_burst = Vec::new();
    for block_idx in 0..4_u32 {
        let frame = encode_frame(
            &mut codec,
            &PeerMessage::Piece {
                index: 0,
                begin: block_idx.saturating_mul(block_sz),
                data: vec![0x7E_u8; usize::try_from(block_sz).unwrap_or(16_384)],
            },
        );
        inbound_burst.extend_from_slice(&frame);
    }
    write_all_stream(&mut *remote, &inbound_burst)
        .await
        .unwrap_or_else(|e| panic!("inbound burst write failed: {e}"));

    let outbound_count = 128_u32;
    let started = std::time::Instant::now();
    let tx_cl = tx.clone();
    let sender_jh = tokio::spawn(async move {
        for idx in 1..=outbound_count {
            tx_cl
                .send(PeerTxCmd::SendMessage(PeerMessage::Piece {
                    index: idx.checked_rem(num_pieces).unwrap_or(1),
                    begin: 0,
                    data: vec![0x55_u8; usize::try_from(block_sz).unwrap_or(16_384)],
                }))
                .await
                .unwrap_or_else(|e| panic!("outbound send failed: {e}"));
        }
    });

    let mut remote_pieces = 0_u32;
    let mut remote_buf = vec![0_u8; 64 * 1024];
    while remote_pieces < outbound_count {
        let n = tokio::time::timeout(Duration::from_secs(5), remote.read(&mut remote_buf))
            .await
            .unwrap_or_else(|_| panic!("timeout waiting for outbound pieces"))
            .unwrap_or_else(|e| panic!("remote read failed: {e}"));
        assert!(n > 0, "unexpected EOF while draining outbound pieces");
        let mut decoded = Vec::new();
        req_ring
            .feed_and_decode(remote_buf.get(..n).unwrap_or(&[]), &mut codec, &mut decoded)
            .unwrap_or_else(|e| panic!("decode outbound piece failed: {e}"));
        for f in decoded {
            if matches!(f, PeerMessage::Piece { .. }) {
                remote_pieces = remote_pieces.saturating_add(1);
            }
        }
    }
    let elapsed = started.elapsed();
    let _ = sender_jh.await;

    let mut slab_blocks = 0_usize;
    let mut owned_blocks = 0_usize;
    for _ in 0..20 {
        if slab_blocks.saturating_add(owned_blocks) >= 4 {
            break;
        }
        if let Ok(Some(msg)) =
            tokio::time::timeout(Duration::from_millis(100), inbound_rx.recv()).await
            && let PeerInboundMsg::WireEvents { blocks, .. } = msg
        {
            for b in blocks {
                match b.payload {
                    BlockPayload::Slab { .. } => slab_blocks = slab_blocks.saturating_add(1),
                    BlockPayload::Owned(_) => owned_blocks = owned_blocks.saturating_add(1),
                }
            }
        }
    }

    assert_eq!(
        slab_blocks, 4,
        "all 4 blocks in multi-block TCP read must use preallocated slabs (owned={owned_blocks})"
    );
    assert!(
        elapsed < Duration::from_millis(1_500),
        "2 MiB split-TCP drain took {:?} (expected well above 1.28 MiB/s with zero 25 ms stalls)",
        elapsed
    );

    let _ = tx.send(PeerTxCmd::Close).await;
    let _ = peer_task.await;
}
