//! End-to-End Swarm & Supervisor Conformance Suite (`bt-core`):
//! - Live multi-peer loopback transfers of v1, v2, and hybrid torrents over BOTH TCP+MSE
//!   (`MsePolicy::Required`) and uTP (`OutboundTransportPreference::Utp`) wired to real
//!   `bt-disk::BtDiskEngine` (`SimStorageBackend`) & `bt-net::SimNetHarness`
//! - BEP 52 Merkle block-level corruption isolation & 1-strike ban without
//!   re-downloading innocent sibling blocks across a 1 MiB (64 x 16 KiB) piece
//! - Hostile BEP 9 peers (`metadata_size = 500 MiB`, corrupt metadata + honest fallback,
//!   `msg_type=2` reject retry, truncated/oversized payload & out-of-range piece index)
//! - Hybrid `v1`+`v2` dual-hash mismatch rejection & `btmh` v2-only magnet completion
//! - Immediate `private=1` (BEP 27) transition lockdown (purges non-tracker peers, sets
//!   `ut_pex=0`, stops all DHT/PEX/LSD broadcasts)
//! - Synchronous re-entrant `remove_torrent_now` + `add_magnet_now` inside
//!   `MetadataCallback` under BOTH TCP+MSE and uTP

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;

use bt_bencode::BencodeValue;
use bt_core::{
    MappedPort, NATPMP_PCP_PORT, NatBackendKind, NatProtocol, OutboundTransportPreference,
    PeerSource, SessionConfig, SessionHandle, SessionOptions, SessionSupervisor, SwarmEvent,
    SwarmInitConfig,
};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_metainfo::{
    InfoHashSet, InfoHashV1, MagnetUri, PeerId, TorrentId, TorrentMetainfo, compute_piece_layer,
    make_magnet_from_metainfo, merkle_root_from_file_bytes, parse_magnet_uri, parse_torrent,
};
use bt_net::{
    CompartmentPolicy, DnsPolicy, NetError, NetTransport, SimNetHarness, StrictTlsConfig,
    TransportListener, TransportStream,
};
use bt_sim::{Clock, SimClock, SimDisk, SimDiskConfig, SimRng, VirtualStorage};
use bt_state::{CompactBitfield, EphemeralStateStore, TorrentResumeRecord};
use bt_wire::{
    ExtendedHandshake, MsePolicy, PeerHandshake, PeerMessage, PeerWireCodec, StandardWireCodec,
    UtMetadataMsg, WireConfig, WireRingBuffer,
};
use sha1::{Digest as _, Sha1};

fn empty_tls() -> StrictTlsConfig {
    let Ok(tls) = StrictTlsConfig::with_custom_roots(std::iter::empty()) else {
        panic!("empty RootCertStore must initialize");
    };
    tls
}

fn clearnet_policy() -> CompartmentPolicy {
    CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    }
}

fn prng_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut buf = vec![0_u8; len];
    SimRng::fill_pattern_at(seed, 0, &mut buf);
    buf
}

async fn write_exact(s: &mut dyn TransportStream, mut data: &[u8]) -> Result<(), NetError> {
    while !data.is_empty() {
        let n = s.write(data).await?;
        if n == 0 {
            return Err(NetError::InvalidEndpoint("EOF during write".to_owned()));
        }
        data = data.get(n..).unwrap_or(&[]);
    }
    Ok(())
}

fn build_v1_torrent(
    name: &str,
    piece_length: u32,
    files: &[(&str, u64, usize)],
    is_private: bool,
    trackers: &[&str],
) -> (TorrentMetainfo, Vec<(String, Vec<u8>)>) {
    let mut stream = Vec::new();
    let mut out_files = Vec::new();
    let mut file_dicts = Vec::new();

    for &(rel, seed, len) in files {
        let data = prng_bytes(seed, len);
        stream.extend_from_slice(&data);
        out_files.push((rel.to_owned(), data));

        let mut f_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
        f_map.insert(
            b"length".to_vec(),
            BencodeValue::Int(i64::try_from(len).unwrap_or(0)),
        );
        let path_list: Vec<BencodeValue> = rel
            .split('/')
            .map(|s| BencodeValue::Bytes(s.as_bytes().to_vec()))
            .collect();
        f_map.insert(b"path".to_vec(), BencodeValue::List(path_list));
        file_dicts.push(BencodeValue::Dict(f_map));
    }

    let pl_usize = usize::try_from(piece_length).unwrap_or(16_384);
    let mut pieces = Vec::new();
    for ch in stream.chunks(pl_usize) {
        let h: [u8; 20] = Sha1::digest(ch).into();
        pieces.extend_from_slice(&h);
    }

    let mut info_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    info_map.insert(b"files".to_vec(), BencodeValue::List(file_dicts));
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
    if let Some(first_tr) = trackers.first() {
        root_map.insert(
            b"announce".to_vec(),
            BencodeValue::Bytes(first_tr.as_bytes().to_vec()),
        );
    }
    if trackers.len() > 1 {
        let tiers: Vec<BencodeValue> = trackers
            .iter()
            .map(|u| BencodeValue::List(vec![BencodeValue::Bytes(u.as_bytes().to_vec())]))
            .collect();
        root_map.insert(b"announce-list".to_vec(), BencodeValue::List(tiers));
    }
    root_map.insert(b"info".to_vec(), BencodeValue::Dict(info_map));

    let raw = bt_bencode::encode_value(&BencodeValue::Dict(root_map));
    let meta = parse_torrent(&raw).unwrap_or_else(|e| panic!("parse v1 failed: {e}"));
    (meta, out_files)
}

fn build_v2_single_file_torrent(
    name: &str,
    piece_length: u32,
    seed: u64,
    len: usize,
) -> (TorrentMetainfo, Vec<u8>) {
    let data = prng_bytes(seed, len);
    let pieces_root = merkle_root_from_file_bytes(&data).unwrap_or([0_u8; 32]);
    let layer_opt = compute_piece_layer(&data, piece_length);

    let mut leaf_meta: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    leaf_meta.insert(
        b"length".to_vec(),
        BencodeValue::Int(i64::try_from(len).unwrap_or(0)),
    );
    leaf_meta.insert(
        b"pieces root".to_vec(),
        BencodeValue::Bytes(pieces_root.to_vec()),
    );

    let mut leaf_wrap: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    leaf_wrap.insert(Vec::new(), BencodeValue::Dict(leaf_meta));

    let mut file_tree: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    file_tree.insert(name.as_bytes().to_vec(), BencodeValue::Dict(leaf_wrap));

    let mut info_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    info_map.insert(b"file tree".to_vec(), BencodeValue::Dict(file_tree));
    info_map.insert(b"meta version".to_vec(), BencodeValue::Int(2));
    info_map.insert(
        b"name".to_vec(),
        BencodeValue::Bytes(name.as_bytes().to_vec()),
    );
    info_map.insert(
        b"piece length".to_vec(),
        BencodeValue::Int(i64::from(piece_length)),
    );

    let mut root_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    root_map.insert(b"info".to_vec(), BencodeValue::Dict(info_map));

    let mut layers_cat = Vec::new();
    if let Some(hashes) = layer_opt {
        for h in hashes {
            layers_cat.extend_from_slice(&h);
        }
        let mut layers_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
        layers_map.insert(pieces_root.to_vec(), BencodeValue::Bytes(layers_cat));
        root_map.insert(b"piece layers".to_vec(), BencodeValue::Dict(layers_map));
    }

    let raw = bt_bencode::encode_value(&BencodeValue::Dict(root_map));
    let meta = parse_torrent(&raw).unwrap_or_else(|e| panic!("parse v2 failed: {e}"));
    (meta, data)
}

fn build_hybrid_single_file_torrent(
    name: &str,
    piece_length: u32,
    seed: u64,
    len: usize,
) -> (TorrentMetainfo, Vec<u8>) {
    let data = prng_bytes(seed, len);
    let pieces_root = merkle_root_from_file_bytes(&data).unwrap_or([0_u8; 32]);
    let layer_opt = compute_piece_layer(&data, piece_length);

    let pl_usize = usize::try_from(piece_length).unwrap_or(16_384);
    let mut v1_pieces = Vec::new();
    for ch in data.chunks(pl_usize) {
        let h: [u8; 20] = Sha1::digest(ch).into();
        v1_pieces.extend_from_slice(&h);
    }

    let mut leaf_meta: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    leaf_meta.insert(
        b"length".to_vec(),
        BencodeValue::Int(i64::try_from(len).unwrap_or(0)),
    );
    leaf_meta.insert(
        b"pieces root".to_vec(),
        BencodeValue::Bytes(pieces_root.to_vec()),
    );

    let mut leaf_wrap: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    leaf_wrap.insert(Vec::new(), BencodeValue::Dict(leaf_meta));

    let mut file_tree: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    file_tree.insert(name.as_bytes().to_vec(), BencodeValue::Dict(leaf_wrap));

    let mut info_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    info_map.insert(b"file tree".to_vec(), BencodeValue::Dict(file_tree));
    info_map.insert(
        b"length".to_vec(),
        BencodeValue::Int(i64::try_from(len).unwrap_or(0)),
    );
    info_map.insert(b"meta version".to_vec(), BencodeValue::Int(2));
    info_map.insert(
        b"name".to_vec(),
        BencodeValue::Bytes(name.as_bytes().to_vec()),
    );
    info_map.insert(
        b"piece length".to_vec(),
        BencodeValue::Int(i64::from(piece_length)),
    );
    info_map.insert(b"pieces".to_vec(), BencodeValue::Bytes(v1_pieces));

    let mut root_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    root_map.insert(b"info".to_vec(), BencodeValue::Dict(info_map));

    let mut layers_cat = Vec::new();
    if let Some(hashes) = layer_opt {
        for h in hashes {
            layers_cat.extend_from_slice(&h);
        }
        let mut layers_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
        layers_map.insert(pieces_root.to_vec(), BencodeValue::Bytes(layers_cat));
        root_map.insert(b"piece layers".to_vec(), BencodeValue::Dict(layers_map));
    }

    let raw = bt_bencode::encode_value(&BencodeValue::Dict(root_map));
    let meta = parse_torrent(&raw).unwrap_or_else(|e| panic!("parse hybrid failed: {e}"));
    (meta, data)
}

fn create_sim_disk_engine(
    clock: Arc<dyn Clock>,
    mounted_root: &str,
    initial_files: &[(&str, &[u8])],
    seed: u64,
) -> (Arc<BtDiskEngine>, Arc<SimStorageBackend>) {
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), seed);
    sim_disk.set_mounted(mounted_root, true);
    for &(rel_path, content) in initial_files {
        let _ = sim_disk.write_at(mounted_root, rel_path, 0, content);
    }
    let _ = sim_disk.fsync_all(mounted_root);
    let backend = Arc::new(SimStorageBackend::new(sim_disk));
    let disk_cfg = DiskConfig {
        probe_io_uring: false,
        io_threads: 2,
        hash_threads: 2,
        ..DiskConfig::default()
    };
    let engine = Arc::new(BtDiskEngine::with_backend(
        disk_cfg,
        Arc::clone(&backend) as Arc<dyn bt_disk::StorageBackend>,
        clock,
    ));
    (engine, backend)
}

fn all_have_resume(id: TorrentId, meta: &TorrentMetainfo, save_path: &str) -> TorrentResumeRecord {
    let num_pieces = u32::try_from(meta.piece_count()).unwrap_or(0);
    let mut bf = CompactBitfield::new(num_pieces);
    for p in 0..num_pieces {
        bf.set(p, true);
    }
    TorrentResumeRecord {
        have_bitfield: bf.into_bytes(),
        is_private: meta.is_private,
        left: 0,
        ..TorrentResumeRecord::new(id, meta.info_hashes, save_path, num_pieces)
    }
}

async fn spawn_node_supervisor(
    harness: &SimNetHarness,
    clock: &SimClock,
    endpoint: (&str, IpAddr, &str),
    initial_files: &[(&str, &[u8])],
    mse_policy: MsePolicy,
    outbound: OutboundTransportPreference,
    seed: u64,
) -> (SessionHandle, Arc<BtDiskEngine>, Arc<SimStorageBackend>) {
    let (if_name, bind_ip, save_root) = endpoint;
    harness.add_interface(if_name, vec![bind_ip]);
    let transport = Arc::new(harness.transport(clearnet_policy(), if_name, empty_tls()));
    let clock_dyn: Arc<dyn Clock> = Arc::new(clock.clone());
    let (disk, backend) =
        create_sim_disk_engine(Arc::clone(&clock_dyn), save_root, initial_files, seed);
    let state = Arc::new(EphemeralStateStore::new_locked());

    let mut opts = SessionOptions::new(
        SessionConfig {
            swarm_shards: 16,
            max_connections: 128,
            max_half_open: 32,
            mse_policy,
            stealth_mode: false,
        },
        empty_tls(),
    );
    opts.listen_port = 51413;
    opts.outbound_transport = outbound;
    opts.enable_dht = false;
    opts.rng_seed = Some(seed ^ 0xA5A5);

    let handle = SessionSupervisor::start(opts, clock_dyn, transport, disk.clone(), state)
        .await
        .unwrap_or_else(|e| panic!("supervisor start failed: {e}"));
    (handle, disk, backend)
}

async fn wait_for_torrent_complete(
    harness: &SimNetHarness,
    clock: &SimClock,
    handle: &SessionHandle,
    id: TorrentId,
) {
    for _ in 0..1500 {
        clock.advance_ms(10);
        harness.deliver_due_now();
        if let Some(snap) = handle.torrent_status(id).await
            && snap.metadata_known
            && snap.left_bytes == 0
            && snap.num_pieces > 0
            && snap.num_have == snap.num_pieces
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let final_snap = handle.torrent_status(id).await;
    panic!("torrent {id:?} did not finish cleanly: {final_snap:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_v1_v2_and_hybrid_loopback_tcp_mse_and_utp() {
    for (mse_policy, outbound, seed_base) in [
        (
            MsePolicy::Required,
            OutboundTransportPreference::Tcp,
            10_000_u64,
        ),
        (
            MsePolicy::Disabled,
            OutboundTransportPreference::Utp,
            20_000_u64,
        ),
    ] {
        let harness = SimNetHarness::new(seed_base);
        let clock = harness.clock();

        let (v1_meta, v1_files) = build_v1_torrent(
            "bundle_v1",
            32 * 1024,
            &[("sub/one.bin", 11, 40_000), ("two.bin", 12, 32_000)],
            false,
            &[],
        );
        let (v2_meta, v2_data) =
            build_v2_single_file_torrent("v2_file.bin", 32 * 1024, 21, 80 * 1024);
        let (hyb_meta, hyb_data) =
            build_hybrid_single_file_torrent("hybrid_file.bin", 32 * 1024, 31, 96 * 1024);

        let v1_f0 = v1_files.first().cloned().unwrap_or_default();
        let v1_f1 = v1_files.get(1).cloned().unwrap_or_default();
        let seed_files: Vec<(&str, &[u8])> = vec![
            (v1_f0.0.as_str(), v1_f0.1.as_slice()),
            (v1_f1.0.as_str(), v1_f1.1.as_slice()),
            ("v2_file.bin", v2_data.as_slice()),
            ("hybrid_file.bin", hyb_data.as_slice()),
        ];

        let seed_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 1));
        let leech_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 2));

        let (seeder, _seed_disk, _seed_be) = spawn_node_supervisor(
            &harness,
            &clock,
            ("seed0", seed_ip, "/seed"),
            &seed_files,
            mse_policy,
            outbound,
            seed_base + 1,
        )
        .await;
        let (leecher, leech_disk, leech_be) = spawn_node_supervisor(
            &harness,
            &clock,
            ("leech0", leech_ip, "/leech"),
            &[],
            mse_policy,
            outbound,
            seed_base + 2,
        )
        .await;

        let seed_addr = match outbound {
            OutboundTransportPreference::Tcp => seeder.tcp_listen_addr(),
            OutboundTransportPreference::Utp => seeder.utp_listen_addr(),
            OutboundTransportPreference::Mixed => seeder
                .tcp_listen_addr()
                .or_else(|| seeder.utp_listen_addr()),
        }
        .unwrap_or_else(|| panic!("missing seeder listener"));

        for (idx, meta) in [
            (1_u64, v1_meta.clone()),
            (2_u64, v2_meta.clone()),
            (3_u64, hyb_meta.clone()),
        ] {
            let tid = TorrentId(idx);
            let res = all_have_resume(tid, &meta, "/seed");
            seeder
                .add_torrent_with_resume(tid, "/seed", meta.clone(), Some(res), Vec::new(), None)
                .await
                .unwrap_or_else(|e| panic!("seeder add failed: {e}"));
            leecher
                .add_torrent(
                    tid,
                    "/leech",
                    meta,
                    vec![(seed_addr, PeerSource::MagnetHint)],
                    None,
                )
                .await
                .unwrap_or_else(|e| panic!("leecher add failed: {e}"));
        }

        for idx in 1..=3_u64 {
            let tid = TorrentId(idx);
            wait_for_torrent_complete(&harness, &clock, &leecher, tid).await;
            assert!(leecher.check_picker_invariant(tid).await.is_ok());
            assert!(leech_disk.flush_torrent(tid).await.is_ok());
        }

        leech_be.with_disk(|d| {
            let mut got_f0 = vec![0_u8; v1_f0.1.len()];
            assert!(d.read_at("/leech", &v1_f0.0, 0, &mut got_f0).is_ok());
            assert_eq!(SimRng::fnv1a_64(&got_f0), SimRng::fnv1a_64(&v1_f0.1));

            let mut got_f1 = vec![0_u8; v1_f1.1.len()];
            assert!(d.read_at("/leech", &v1_f1.0, 0, &mut got_f1).is_ok());
            assert_eq!(SimRng::fnv1a_64(&got_f1), SimRng::fnv1a_64(&v1_f1.1));

            let mut got_v2 = vec![0_u8; v2_data.len()];
            assert!(d.read_at("/leech", "v2_file.bin", 0, &mut got_v2).is_ok());
            assert_eq!(
                merkle_root_from_file_bytes(&got_v2),
                merkle_root_from_file_bytes(&v2_data)
            );
            assert_eq!(SimRng::fnv1a_64(&got_v2), SimRng::fnv1a_64(&v2_data));

            let mut got_hyb = vec![0_u8; hyb_data.len()];
            assert!(
                d.read_at("/leech", "hybrid_file.bin", 0, &mut got_hyb)
                    .is_ok()
            );
            assert_eq!(SimRng::fnv1a_64(&got_hyb), SimRng::fnv1a_64(&hyb_data));
        });

        leecher.shutdown().await;
        seeder.shutdown().await;
    }
}

async fn accept_and_handshake(
    listener: &mut dyn TransportListener,
    peer_id: PeerId,
    expected_ih: InfoHashV1,
    support_v2: bool,
) -> (Box<dyn TransportStream>, SocketAddr) {
    let (mut stream, remote) = listener
        .accept()
        .await
        .unwrap_or_else(|e| panic!("accept failed: {e}"));
    let mut in_buf = Vec::new();
    let mut tmp = [0_u8; 256];
    while in_buf.len() < bt_wire::HANDSHAKE_LEN {
        let n = stream
            .read(&mut tmp)
            .await
            .unwrap_or_else(|e| panic!("hs read failed: {e}"));
        assert!(n > 0);
        if let Some(s) = tmp.get(..n) {
            in_buf.extend_from_slice(s);
        }
    }
    let hs = PeerHandshake::new(expected_ih, peer_id)
        .with_fast(true)
        .with_extended(true)
        .with_v2(support_v2);
    let mut out = Vec::with_capacity(bt_wire::HANDSHAKE_LEN);
    hs.encode(&mut out);
    let _ = write_exact(&mut *stream, &out).await;
    (stream, remote)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pick_05_bep52_merkle_block_isolation_and_single_strike_ban() {
    let harness = SimNetHarness::new(0xB52B_5205);
    let clock = harness.clock();

    let piece_len: u32 = 1024 * 1024;
    let total_len: usize = 4 * 1024 * 1024;
    let (meta, true_data) =
        build_v2_single_file_torrent("merkle_4m.bin", piece_len, 0x52_52, total_len);
    let true_data = Arc::new(true_data);
    let piece_layer =
        Arc::new(bt_metainfo::compute_piece_layer(&true_data, piece_len).unwrap_or_default());
    let pieces_root = meta
        .files
        .first()
        .and_then(|f| f.pieces_root)
        .unwrap_or([0_u8; 32]);
    let expected_ih = meta.info_hashes.primary_v1_or_truncated();

    let req_counts: Arc<Vec<AtomicUsize>> =
        Arc::new((0..64).map(|_| AtomicUsize::new(0)).collect());
    let corrupted_blk = Arc::new(AtomicU32::new(u32::MAX));
    let unchoke_barrier = Arc::new(tokio::sync::Barrier::new(4));
    let (bad_served_tx, bad_served_rx) = tokio::sync::watch::channel(false);

    let mut peer_addrs = Vec::new();
    let mut peer_tasks = Vec::new();
    for p_idx in 0..4_u8 {
        let ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 20_u8.saturating_add(p_idx)));
        let if_n = format!("p{p_idx}");
        harness.add_interface(&if_n, vec![ip]);
        let t = harness.transport(clearnet_policy(), &if_n, empty_tls());
        let mut l = t
            .listen_tcp(6881)
            .await
            .unwrap_or_else(|e| panic!("peer listen failed: {e}"));
        let addr = l.local_addr().unwrap_or_else(|e| panic!("local_addr: {e}"));
        peer_addrs.push(addr);

        let data_c = Arc::clone(&true_data);
        let layer_c = Arc::clone(&piece_layer);
        let rc_c = Arc::clone(&req_counts);
        let cb_c = Arc::clone(&corrupted_blk);
        let barrier_c = Arc::clone(&unchoke_barrier);
        let bad_tx = bad_served_tx.clone();
        let mut bad_rx = bad_served_rx.clone();
        let is_bad = p_idx == 1;
        let leaf_hashes: Vec<[u8; 32]> = data_c
            .chunks(16 * 1024)
            .map(|c| sha2::Sha256::digest(c).into())
            .collect();

        let task = tokio::spawn(async move {
            let pid = PeerId([0xB0_u8.saturating_add(p_idx); 20]);
            let (mut stream, _) = accept_and_handshake(&mut *l, pid, expected_ih, true).await;
            let mut codec = StandardWireCodec::with_config(WireConfig::default());
            let mut ring = WireRingBuffer::with_max_frame_size(256 * 1024);

            barrier_c.wait().await;
            let mut init_out = Vec::new();
            let _ = codec.encode(&PeerMessage::HaveAll, &mut init_out);
            if is_bad {
                let _ = codec.encode(&PeerMessage::Unchoke, &mut init_out);
                let _ = write_exact(&mut *stream, &init_out).await;
            } else {
                // Announce HaveAll immediately so BEP 52 HashRequests can still target honest seeders,
                // then unchoke once the malicious peer has served its first corrupted block.
                let _ = write_exact(&mut *stream, &init_out).await;
                let _ = bad_rx.wait_for(|&served| served).await;
                let mut unchoke_out = Vec::new();
                let _ = codec.encode(&PeerMessage::Unchoke, &mut unchoke_out);
                let _ = write_exact(&mut *stream, &unchoke_out).await;
            }

            let mut buf = vec![0_u8; 32 * 1024];
            let mut decoded = Vec::new();
            while let Ok(n) = stream.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                decoded.clear();
                if ring
                    .feed_and_decode(buf.get(..n).unwrap_or(&[]), &mut codec, &mut decoded)
                    .is_err()
                {
                    break;
                }
                let mut reply = Vec::new();
                for msg in decoded.drain(..) {
                    match msg {
                        PeerMessage::Request {
                            index,
                            begin,
                            length,
                        } => {
                            let blk_idx = begin.checked_div(16 * 1024).unwrap_or(0);
                            if index == 0
                                && let Some(cnt) = rc_c.get(blk_idx as usize)
                            {
                                cnt.fetch_add(1, Ordering::Relaxed);
                            }
                            let piece_off = usize::try_from(index)
                                .unwrap_or(0)
                                .saturating_mul(usize::try_from(piece_len).unwrap_or(0));
                            let start =
                                piece_off.saturating_add(usize::try_from(begin).unwrap_or(0));
                            let end = start.saturating_add(usize::try_from(length).unwrap_or(0));
                            let mut payload = data_c.get(start..end).unwrap_or(&[]).to_vec();
                            if is_bad
                                && index == 0
                                && blk_idx < 64
                                && cb_c
                                    .compare_exchange(
                                        u32::MAX,
                                        blk_idx,
                                        Ordering::AcqRel,
                                        Ordering::Acquire,
                                    )
                                    .is_ok()
                                && let Some(first) = payload.first_mut()
                            {
                                *first ^= 0xFF;
                                let _ = bad_tx.send(true);
                            }
                            let _ = codec.encode(
                                &PeerMessage::Piece {
                                    index,
                                    begin,
                                    data: payload,
                                },
                                &mut reply,
                            );
                        }
                        PeerMessage::HashRequest {
                            pieces_root: pr,
                            base_layer: 0,
                            index,
                            length,
                            proof_layers,
                        } if pr == pieces_root => {
                            if is_bad {
                                let _ = codec.encode(
                                    &PeerMessage::HashReject {
                                        pieces_root: pr,
                                        base_layer: 0,
                                        index,
                                        length,
                                        proof_layers,
                                    },
                                    &mut reply,
                                );
                            } else {
                                let fp_idx = index.checked_div(64).unwrap_or(0);
                                let leaf_start =
                                    usize::try_from(fp_idx).unwrap_or(0).saturating_mul(64);
                                let leaf_end = leaf_start.saturating_add(64);
                                let piece_leaves =
                                    leaf_hashes.get(leaf_start..leaf_end).unwrap_or(&[]);
                                if let Some(hashes) = bt_core::build_bep52_hashes_proof(
                                    total_len as u64,
                                    piece_len,
                                    &layer_c,
                                    Some((fp_idx, piece_leaves)),
                                    bt_core::Bep52HashQuery {
                                        base_layer: 0,
                                        index,
                                        length,
                                        proof_layers,
                                    },
                                ) {
                                    let _ = codec.encode(
                                        &PeerMessage::Hashes {
                                            pieces_root: pr,
                                            base_layer: 0,
                                            index,
                                            length,
                                            proof_layers,
                                            hashes,
                                        },
                                        &mut reply,
                                    );
                                }
                            }
                        }
                        _ => {}
                    }
                }
                if !reply.is_empty() && write_exact(&mut *stream, &reply).await.is_err() {
                    break;
                }
            }
        });
        peer_tasks.push(task);
    }
    drop(bad_served_tx);

    let leech_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 10));
    let (leecher, leech_disk, leech_be) = spawn_node_supervisor(
        &harness,
        &clock,
        ("leech_v2", leech_ip, "/leech"),
        &[],
        MsePolicy::Disabled,
        OutboundTransportPreference::Tcp,
        9901,
    )
    .await;

    let mut ev_rx = leecher.subscribe_events();
    let tid = TorrentId(1);
    let mut swarm_cfg = SwarmInitConfig::default();
    swarm_cfg.session.mse_policy = MsePolicy::Disabled;
    swarm_cfg.sequential = true;
    let peers: Vec<(SocketAddr, PeerSource)> = peer_addrs
        .into_iter()
        .map(|a| (a, PeerSource::MagnetHint))
        .collect();

    leecher
        .add_torrent(tid, "/leech", meta, peers, Some(swarm_cfg))
        .await
        .unwrap_or_else(|e| panic!("add v2 torrent failed: {e}"));

    wait_for_torrent_complete(&harness, &clock, &leecher, tid).await;
    assert!(leech_disk.flush_torrent(tid).await.is_ok());

    let cblk = corrupted_blk.load(Ordering::Acquire);
    assert!(cblk < 64, "malicious peer never served a block");

    let mut saw_isolation = false;
    while let Ok(ev) = ev_rx.try_recv() {
        if let SwarmEvent::V2BlocksIsolated {
            bad_blocks,
            banned_peers,
            ..
        } = ev
        {
            assert_eq!(bad_blocks, vec![cblk]);
            assert_eq!(banned_peers.len(), 1);
            saw_isolation = true;
        }
    }
    assert!(saw_isolation, "expected V2BlocksIsolated event");
    let mut innocent_once = 0usize;
    for (b, cnt) in req_counts.iter().enumerate() {
        let count = cnt.load(Ordering::Relaxed);
        if b == cblk as usize {
            assert!(
                (2..=4).contains(&count),
                "corrupted block {b} should be re-downloaded cleanly (got {count} requests)"
            );
        } else {
            assert!(
                (1..=2).contains(&count),
                "innocent sibling block {b} should not be reset repeatedly (got {count} requests)"
            );
            if count == 1 {
                innocent_once = innocent_once.saturating_add(1);
            }
        }
    }
    assert!(
        innocent_once >= 60,
        "expected >= 60 innocent sibling blocks downloaded once (BEP 52 isolation), got {innocent_once}/63"
    );

    leech_be.with_disk(|d| {
        let mut got = vec![0_u8; total_len];
        assert!(d.read_at("/leech", "merkle_4m.bin", 0, &mut got).is_ok());
        assert_eq!(SimRng::fnv1a_64(&got), SimRng::fnv1a_64(&true_data));
    });

    for t in peer_tasks {
        t.abort();
    }
    leecher.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mag_02_hostile_bep9_peers_and_reject_retry() {
    let harness = SimNetHarness::new(0x0A90_0202);
    let clock = harness.clock();

    let (meta, _files) = build_v1_torrent(
        "mag02_test",
        16 * 1024,
        &[("file.bin", 77, 16 * 1024)],
        false,
        &[],
    );
    let raw_info = Arc::new(meta.raw_info_bytes.clone());
    let expected_ih = meta.info_hashes.primary_v1_or_truncated();
    let total_sz = u32::try_from(raw_info.len()).unwrap_or(0);
    let magnet = parse_magnet_uri(&make_magnet_from_metainfo(&meta))
        .unwrap_or_else(|e| panic!("magnet parse failed: {e}"));

    let p_honest_reqs = Arc::new(AtomicUsize::new(0));
    let mut addrs = Vec::new();
    let mut tasks = Vec::new();

    for mode in 0..5_u8 {
        let ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 50_u8.saturating_add(mode)));
        let if_n = format!("m2p{mode}");
        harness.add_interface(&if_n, vec![ip]);
        let t = harness.transport(clearnet_policy(), &if_n, empty_tls());
        let mut l = t
            .listen_tcp(6881)
            .await
            .unwrap_or_else(|e| panic!("listen: {e}"));
        addrs.push(l.local_addr().unwrap_or_else(|e| panic!("addr: {e}")));

        let info_c = Arc::clone(&raw_info);
        let honest_c = Arc::clone(&p_honest_reqs);
        let t_handle = tokio::spawn(async move {
            let (mut s, _) = accept_and_handshake(
                &mut *l,
                PeerId([0x92_u8.saturating_add(mode); 20]),
                expected_ih,
                false,
            )
            .await;
            let mut codec = StandardWireCodec::with_config(WireConfig::default());
            let mut ring = WireRingBuffer::with_max_frame_size(64 * 1024);

            let mut m = BTreeMap::new();
            m.insert("ut_metadata".to_owned(), 1_u8);
            let adv_size = match mode {
                0 => 500 * 1024 * 1024,
                _ => total_sz,
            };
            let ext_hs = ExtendedHandshake {
                m,
                metadata_size: Some(adv_size),
                ..ExtendedHandshake::default()
            };
            let mut out = Vec::new();
            let _ = codec.encode(
                &PeerMessage::Extended {
                    id: 0,
                    payload: ext_hs.encode(),
                },
                &mut out,
            );
            let _ = write_exact(&mut *s, &out).await;

            let mut buf = vec![0_u8; 4096];
            let mut decoded = Vec::new();
            while let Ok(n) = s.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                decoded.clear();
                if ring
                    .feed_and_decode(buf.get(..n).unwrap_or(&[]), &mut codec, &mut decoded)
                    .is_err()
                {
                    break;
                }
                for msg in decoded.drain(..) {
                    if let PeerMessage::Extended { id: 1, payload } = msg
                        && let Ok(UtMetadataMsg::Request { piece }) =
                            UtMetadataMsg::decode(&payload, 4 * 1024 * 1024)
                    {
                        let mut reply_pl = Vec::new();
                        let reply_msg = match mode {
                            1 => {
                                let mut bad = (*info_c).clone();
                                if let Some(last) = bad.last_mut() {
                                    *last ^= 0xFF;
                                }
                                UtMetadataMsg::Data {
                                    piece,
                                    total_size: total_sz,
                                    data: bad,
                                }
                            }
                            2 => UtMetadataMsg::Reject { piece },
                            3 => UtMetadataMsg::Data {
                                piece: 99,
                                total_size: total_sz,
                                data: vec![1_u8; 4],
                            },
                            4 => {
                                honest_c.fetch_add(1, Ordering::Relaxed);
                                UtMetadataMsg::Data {
                                    piece,
                                    total_size: total_sz,
                                    data: (*info_c).clone(),
                                }
                            }
                            _ => continue,
                        };
                        let encoded_ut = reply_msg.encode();
                        let _ = codec.encode(
                            &PeerMessage::Extended {
                                id: 1,
                                payload: encoded_ut,
                            },
                            &mut reply_pl,
                        );
                        let _ = write_exact(&mut *s, &reply_pl).await;
                    }
                }
            }
        });
        tasks.push(t_handle);
    }

    let leech_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 12));
    let (leecher, _, _) = spawn_node_supervisor(
        &harness,
        &clock,
        ("mag2_l", leech_ip, "/mag2"),
        &[],
        MsePolicy::Disabled,
        OutboundTransportPreference::Tcp,
        8802,
    )
    .await;

    let tid = TorrentId(102);
    let mut cfg = SwarmInitConfig::default();
    cfg.session.mse_policy = MsePolicy::Disabled;
    cfg.max_metadata_size = 4 * 1024 * 1024;
    leecher
        .add_magnet(tid, "/mag2", magnet, Some(cfg))
        .await
        .unwrap_or_else(|e| panic!("add_magnet: {e}"));
    leecher
        .add_peers(tid, addrs, PeerSource::MagnetHint)
        .await
        .unwrap_or_else(|e| panic!("add_peers: {e}"));

    for _ in 0..1000 {
        clock.advance_ms(10);
        harness.deliver_due_now();
        if let Some(snap) = leecher.torrent_status(tid).await
            && snap.metadata_known
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    let snap = leecher
        .torrent_status(tid)
        .await
        .unwrap_or_else(|| panic!("missing snap"));
    assert!(snap.metadata_known);
    assert!(p_honest_reqs.load(Ordering::Relaxed) >= 1);

    for t in tasks {
        t.abort();
    }
    leecher.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mag_03_hybrid_v1_v2_mismatch_rejected_and_v2_only_completion() {
    let harness = SimNetHarness::new(0x0A90_0303);
    let clock = harness.clock();

    let (hyb_meta, _) = build_hybrid_single_file_torrent("hyb_m3.bin", 16 * 1024, 303, 16 * 1024);
    let v1_real = hyb_meta
        .info_hashes
        .v1()
        .unwrap_or_else(|| panic!("hybrid must have v1"));
    let v2_tampered = bt_metainfo::InfoHashV2([0xEE_u8; 32]);
    let mismatch_magnet = MagnetUri {
        info_hashes: InfoHashSet::Hybrid {
            v1: v1_real,
            v2: v2_tampered,
        },
        display_name: Some("bad_hyb".to_owned()),
        tracker_tiers: Vec::new(),
        peers: Vec::new(),
        web_seeds: Vec::new(),
        select_only: Vec::new(),
        dht_nodes: Vec::new(),
    };

    let raw_hyb_info = Arc::new(hyb_meta.raw_info_bytes.clone());
    let p_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 60));
    harness.add_interface("m3p", vec![p_ip]);
    let p_t = harness.transport(clearnet_policy(), "m3p", empty_tls());
    let mut p_l = p_t
        .listen_tcp(6881)
        .await
        .unwrap_or_else(|e| panic!("listen: {e}"));
    let p_addr = p_l.local_addr().unwrap_or_else(|e| panic!("addr: {e}"));

    let srv_task = tokio::spawn(async move {
        let (mut s, _) =
            accept_and_handshake(&mut *p_l, PeerId([0x73_u8; 20]), v1_real, true).await;
        let mut codec = StandardWireCodec::with_config(WireConfig::default());
        let mut ring = WireRingBuffer::with_max_frame_size(64 * 1024);
        let mut m = BTreeMap::new();
        m.insert("ut_metadata".to_owned(), 1_u8);
        let ext_hs = ExtendedHandshake {
            m,
            metadata_size: Some(u32::try_from(raw_hyb_info.len()).unwrap_or(0)),
            ..ExtendedHandshake::default()
        };
        let mut out = Vec::new();
        let _ = codec.encode(
            &PeerMessage::Extended {
                id: 0,
                payload: ext_hs.encode(),
            },
            &mut out,
        );
        let _ = write_exact(&mut *s, &out).await;
        let mut buf = vec![0_u8; 4096];
        let mut dec = Vec::new();
        while let Ok(n) = s.read(&mut buf).await {
            if n == 0 {
                break;
            }
            dec.clear();
            if ring
                .feed_and_decode(buf.get(..n).unwrap_or(&[]), &mut codec, &mut dec)
                .is_err()
            {
                break;
            }
            for msg in dec.drain(..) {
                if let PeerMessage::Extended { id: 1, payload } = msg
                    && let Ok(UtMetadataMsg::Request { piece }) =
                        UtMetadataMsg::decode(&payload, 4 * 1024 * 1024)
                {
                    let mut out2 = Vec::new();
                    let dm = UtMetadataMsg::Data {
                        piece,
                        total_size: u32::try_from(raw_hyb_info.len()).unwrap_or(0),
                        data: (*raw_hyb_info).clone(),
                    };
                    let _ = codec.encode(
                        &PeerMessage::Extended {
                            id: 1,
                            payload: dm.encode(),
                        },
                        &mut out2,
                    );
                    let _ = write_exact(&mut *s, &out2).await;
                }
            }
        }
    });

    let leech_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 61));
    let (leecher, _, leech_be) = spawn_node_supervisor(
        &harness,
        &clock,
        ("m3l", leech_ip, "/m3l"),
        &[],
        MsePolicy::Disabled,
        OutboundTransportPreference::Tcp,
        8803,
    )
    .await;
    let tid_bad = TorrentId(103);
    leecher
        .add_magnet(tid_bad, "/m3l", mismatch_magnet, None)
        .await
        .unwrap_or_else(|e| panic!("add mismatch magnet: {e}"));
    leecher
        .add_peers(tid_bad, vec![p_addr], PeerSource::MagnetHint)
        .await
        .unwrap_or_else(|e| panic!("add peer: {e}"));

    for _ in 0..100 {
        clock.advance_ms(10);
        harness.deliver_due_now();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let bad_snap = leecher
        .torrent_status(tid_bad)
        .await
        .unwrap_or_else(|| panic!("missing mismatch snap"));
    assert!(
        !bad_snap.metadata_known,
        "v1 match with v2 mismatch MUST NOT accept metadata"
    );
    srv_task.abort();

    let (v2_meta, v2_data) =
        build_v2_single_file_torrent("v2_only_mag.bin", 16 * 1024, 304, 16 * 1024);
    let seed_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 62));
    let (seeder, _, _) = spawn_node_supervisor(
        &harness,
        &clock,
        ("m3seed", seed_ip, "/m3seed"),
        &[("v2_only_mag.bin", &v2_data)],
        MsePolicy::Disabled,
        OutboundTransportPreference::Tcp,
        8804,
    )
    .await;
    let seed_addr = seeder
        .tcp_listen_addr()
        .unwrap_or_else(|| panic!("seed addr"));
    let tid_seed = TorrentId(203);
    let res = all_have_resume(tid_seed, &v2_meta, "/m3seed");
    seeder
        .add_torrent_with_resume(
            tid_seed,
            "/m3seed",
            v2_meta.clone(),
            Some(res),
            Vec::new(),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("seeder add: {e}"));

    let v2_mag = parse_magnet_uri(&make_magnet_from_metainfo(&v2_meta))
        .unwrap_or_else(|e| panic!("v2 magnet parse failed: {e}"));
    let tid_v2 = TorrentId(204);
    leecher
        .add_magnet(tid_v2, "/m3l", v2_mag, None)
        .await
        .unwrap_or_else(|e| panic!("add v2 mag: {e}"));
    leecher
        .add_peers(tid_v2, vec![seed_addr], PeerSource::MagnetHint)
        .await
        .unwrap_or_else(|e| panic!("add peer: {e}"));

    wait_for_torrent_complete(&harness, &clock, &leecher, tid_v2).await;
    leech_be.with_disk(|d| {
        let mut got = vec![0_u8; v2_data.len()];
        assert!(d.read_at("/m3l", "v2_only_mag.bin", 0, &mut got).is_ok());
        assert_eq!(SimRng::fnv1a_64(&got), SimRng::fnv1a_64(&v2_data));
    });

    seeder.shutdown().await;
    leecher.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mag_04_private_1_lockdown_stops_dht_pex_and_lsd() {
    let harness = SimNetHarness::new(0x0A90_0404);
    let clock = harness.clock();

    let (priv_meta, _priv_files) = build_v1_torrent(
        "priv_bundle",
        16 * 1024,
        &[("secret.bin", 404, 16 * 1024)],
        true,
        &["http://93.184.216.34:6969/announce"],
    );
    let raw_priv_info = Arc::new(priv_meta.raw_info_bytes.clone());
    let priv_ih = priv_meta.info_hashes.primary_v1_or_truncated();

    let p_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 70));
    harness.add_interface("m4p", vec![p_ip]);
    let p_t = harness.transport(clearnet_policy(), "m4p", empty_tls());
    let mut p_l = p_t
        .listen_tcp(6881)
        .await
        .unwrap_or_else(|e| panic!("listen: {e}"));
    let p_addr = p_l.local_addr().unwrap_or_else(|e| panic!("addr: {e}"));
    let saw_pex_disabled = Arc::new(AtomicBool::new(false));
    let saw_pex_c = Arc::clone(&saw_pex_disabled);

    let peer_srv = tokio::spawn(async move {
        let (mut s, _) =
            accept_and_handshake(&mut *p_l, PeerId([0x44_u8; 20]), priv_ih, false).await;
        let mut codec = StandardWireCodec::with_config(WireConfig::default());
        let mut ring = WireRingBuffer::with_max_frame_size(64 * 1024);
        let mut m = BTreeMap::new();
        m.insert("ut_metadata".to_owned(), 1_u8);
        m.insert("ut_pex".to_owned(), 2_u8);
        let ext_hs = ExtendedHandshake {
            m,
            metadata_size: Some(u32::try_from(raw_priv_info.len()).unwrap_or(0)),
            ..ExtendedHandshake::default()
        };
        let mut out = Vec::new();
        let _ = codec.encode(
            &PeerMessage::Extended {
                id: 0,
                payload: ext_hs.encode(),
            },
            &mut out,
        );
        let _ = write_exact(&mut *s, &out).await;

        let mut buf = vec![0_u8; 4096];
        let mut dec = Vec::new();
        while let Ok(n) = s.read(&mut buf).await {
            if n == 0 {
                break;
            }
            dec.clear();
            if ring
                .feed_and_decode(buf.get(..n).unwrap_or(&[]), &mut codec, &mut dec)
                .is_err()
            {
                break;
            }
            for msg in dec.drain(..) {
                match msg {
                    PeerMessage::Extended { id: 0, payload } => {
                        if let Ok(ehs) = ExtendedHandshake::decode(&payload)
                            && ehs.m.get("ut_pex") == Some(&0)
                        {
                            saw_pex_c.store(true, Ordering::Release);
                        }
                    }
                    PeerMessage::Extended { id: 1, payload } => {
                        if let Ok(UtMetadataMsg::Request { piece }) =
                            UtMetadataMsg::decode(&payload, 4 * 1024 * 1024)
                        {
                            let dm = UtMetadataMsg::Data {
                                piece,
                                total_size: u32::try_from(raw_priv_info.len()).unwrap_or(0),
                                data: (*raw_priv_info).clone(),
                            };
                            let mut out2 = Vec::new();
                            let _ = codec.encode(
                                &PeerMessage::Extended {
                                    id: 1,
                                    payload: dm.encode(),
                                },
                                &mut out2,
                            );
                            let _ = write_exact(&mut *s, &out2).await;
                        }
                    }
                    _ => {}
                }
            }
        }
    });

    let l_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 71));
    harness.add_interface("m4l", vec![l_ip]);
    let l_t = Arc::new(harness.transport(clearnet_policy(), "m4l", empty_tls()));
    let clock_dyn: Arc<dyn Clock> = Arc::new(clock.clone());
    let (disk, _) = create_sim_disk_engine(Arc::clone(&clock_dyn), "/m4", &[], 4401);
    let state = Arc::new(EphemeralStateStore::new_locked());

    let mut opts = SessionOptions::new(
        SessionConfig {
            swarm_shards: 16,
            max_connections: 64,
            max_half_open: 16,
            mse_policy: MsePolicy::Disabled,
            stealth_mode: false,
        },
        empty_tls(),
    );
    opts.listen_port = 51413;
    opts.enable_dht = true;
    opts.enable_dht_socket = false;
    opts.lsd_enabled = true;
    opts.rng_seed = Some(4404);

    let leecher = SessionSupervisor::start(opts, clock_dyn, l_t, disk, state)
        .await
        .unwrap_or_else(|e| panic!("start failed: {e}"));
    let mut ev_rx = leecher.subscribe_events();

    let magnet = parse_magnet_uri(&make_magnet_from_metainfo(&priv_meta))
        .unwrap_or_else(|e| panic!("priv magnet parse failed: {e}"));
    let pex_ghost = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 199)), 6881);

    let tid = TorrentId(104);
    leecher
        .add_magnet(tid, "/m4", magnet, None)
        .await
        .unwrap_or_else(|e| panic!("add magnet: {e}"));
    leecher
        .add_peers(tid, vec![p_addr], PeerSource::Tracker)
        .await
        .unwrap_or_else(|e| panic!("add tracker peer: {e}"));
    leecher
        .add_peers(tid, vec![pex_ghost], PeerSource::Pex)
        .await
        .unwrap_or_else(|e| panic!("add pex peer: {e}"));

    for _ in 0..800 {
        clock.advance_ms(10);
        harness.deliver_due_now();
        if let Some(snap) = leecher.torrent_status(tid).await
            && snap.metadata_known
            && snap.is_private
            && saw_pex_disabled.load(Ordering::Acquire)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    let dht_count_at_lockdown = leecher.recorded_dht_queries().len();
    let lsd_count_at_lockdown = leecher.recorded_lsd_packets().len();

    let lsd_sent = leecher
        .announce_lsd(tid)
        .await
        .unwrap_or_else(|e| panic!("announce_lsd: {e}"));
    assert!(!lsd_sent);

    for _ in 0..100 {
        clock.advance_ms(7_000);
        harness.deliver_due_now();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    let final_snap = leecher
        .torrent_status(tid)
        .await
        .unwrap_or_else(|| panic!("missing final snap"));
    assert!(final_snap.metadata_known);
    assert!(final_snap.is_private);
    assert_eq!(leecher.recorded_dht_queries().len(), dht_count_at_lockdown);
    assert_eq!(leecher.recorded_lsd_packets().len(), lsd_count_at_lockdown);
    assert!(saw_pex_disabled.load(Ordering::Acquire));

    let mut saw_lockdown_event = false;
    while let Ok(ev) = ev_rx.try_recv() {
        if matches!(ev, SwarmEvent::PrivateLockdownActivated { id } if id == tid) {
            saw_lockdown_event = true;
        }
    }
    assert!(saw_lockdown_event);

    peer_srv.abort();
    leecher.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mag_05_reentrant_remove_and_add_under_tcp_mse_and_utp() {
    for (mse_policy, outbound, seed_base) in [
        (
            MsePolicy::Required,
            OutboundTransportPreference::Tcp,
            51_000_u64,
        ),
        (
            MsePolicy::Disabled,
            OutboundTransportPreference::Utp,
            52_000_u64,
        ),
    ] {
        let harness = SimNetHarness::new(seed_base);
        let clock = harness.clock();

        let (m1_meta, m1_data) =
            build_hybrid_single_file_torrent("m5_first.bin", 16 * 1024, 501, 16 * 1024);
        let (m2_meta, m2_data) =
            build_hybrid_single_file_torrent("m5_second.bin", 16 * 1024, 502, 16 * 1024);
        let m1_mag = parse_magnet_uri(&make_magnet_from_metainfo(&m1_meta))
            .unwrap_or_else(|e| panic!("m1 parse failed: {e}"));
        let m2_mag = parse_magnet_uri(&make_magnet_from_metainfo(&m2_meta))
            .unwrap_or_else(|e| panic!("m2 parse failed: {e}"));

        let seed_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 80));
        let leech_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 81));

        let (seeder, _, _) = spawn_node_supervisor(
            &harness,
            &clock,
            ("m5seed", seed_ip, "/m5seed"),
            &[("m5_first.bin", &m1_data), ("m5_second.bin", &m2_data)],
            mse_policy,
            outbound,
            seed_base + 1,
        )
        .await;
        let seed_addr = match outbound {
            OutboundTransportPreference::Tcp => seeder.tcp_listen_addr(),
            OutboundTransportPreference::Utp => seeder.utp_listen_addr(),
            OutboundTransportPreference::Mixed => seeder
                .tcp_listen_addr()
                .or_else(|| seeder.utp_listen_addr()),
        }
        .unwrap_or_else(|| panic!("seed listener missing"));

        let s_r1 = all_have_resume(TorrentId(1), &m1_meta, "/m5seed");
        let s_r2 = all_have_resume(TorrentId(2), &m2_meta, "/m5seed");
        seeder
            .add_torrent_with_resume(
                TorrentId(1),
                "/m5seed",
                m1_meta.clone(),
                Some(s_r1),
                Vec::new(),
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("seed add 1: {e}"));
        seeder
            .add_torrent_with_resume(
                TorrentId(2),
                "/m5seed",
                m2_meta.clone(),
                Some(s_r2),
                Vec::new(),
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("seed add 2: {e}"));

        let (leecher, leech_disk, leech_be) = spawn_node_supervisor(
            &harness,
            &clock,
            ("m5leech", leech_ip, "/m5leech"),
            &[],
            mse_policy,
            outbound,
            seed_base + 2,
        )
        .await;

        let shared_tid = TorrentId(900);
        let m2_expected_v1 = m2_meta.info_hashes.v1();
        let sw_done = Arc::new(AtomicBool::new(false));
        let sw_done_c = Arc::clone(&sw_done);
        let m2_mag_c = m2_mag.clone();
        let target_seed = seed_addr;

        leecher.set_metadata_callback(Arc::new(move |handle, id, meta| {
            if id == shared_tid && meta.info_hashes.v1() != m2_expected_v1 {
                assert!(handle.remove_torrent_now(id, false).is_ok());
                let mut m2_with_peer = m2_mag_c.clone();
                m2_with_peer.peers.push(target_seed);
                assert!(
                    handle
                        .add_magnet_now(id, "/m5leech", m2_with_peer, None)
                        .is_ok()
                );
            } else if id == shared_tid && meta.info_hashes.v1() == m2_expected_v1 {
                sw_done_c.store(true, Ordering::Release);
            }
        }));

        let mut m1_with_peer = m1_mag;
        m1_with_peer.peers.push(seed_addr);
        leecher
            .add_magnet(shared_tid, "/m5leech", m1_with_peer, None)
            .await
            .unwrap_or_else(|e| panic!("add magnet 1: {e}"));

        for _ in 0..1500 {
            clock.advance_ms(10);
            harness.deliver_due_now();
            if sw_done.load(Ordering::Acquire)
                && let Some(snap) = leecher.torrent_status(shared_tid).await
                && snap.metadata_known
                && snap.info_hashes == m2_meta.info_hashes
                && snap.left_bytes == 0
                && snap.num_have == snap.num_pieces
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(
            sw_done.load(Ordering::Acquire),
            "re-entrant magnet swap did not complete"
        );
        let snap = leecher
            .torrent_status(shared_tid)
            .await
            .unwrap_or_else(|| panic!("missing post-swap snap"));
        assert!(snap.metadata_known);
        assert_eq!(snap.info_hashes, m2_meta.info_hashes);
        assert_eq!(snap.left_bytes, 0);
        assert_eq!(snap.num_have, snap.num_pieces);

        assert!(leech_disk.flush_torrent(shared_tid).await.is_ok());

        leech_be.with_disk(|d| {
            let mut got2 = vec![0_u8; m2_data.len()];
            assert!(d.read_at("/m5leech", "m5_second.bin", 0, &mut got2).is_ok());
            assert_eq!(SimRng::fnv1a_64(&got2), SimRng::fnv1a_64(&m2_data));
        });

        leecher.shutdown().await;
        seeder.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_bounded_under_3s_with_stalled_tracker_and_nat() {
    let clock = Arc::new(SimClock::new());
    clock.advance_ms(10_000);
    let harness = SimNetHarness::new(0x57A1_1ED1);
    let tracker_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    let gw_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
    let client_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));

    harness.add_interface("lan0", vec![client_ip]);
    harness.add_interface("trk0", vec![tracker_ip]);
    harness.add_interface("gw0", vec![gw_ip]);

    let transport = Arc::new(harness.transport(clearnet_policy(), "lan0", empty_tls()));
    let tracker_t = harness.transport(clearnet_policy(), "trk0", empty_tls());
    let mut tracker_listener = tracker_t
        .listen_tcp(6969)
        .await
        .unwrap_or_else(|e| panic!("tracker listen failed: {e}"));
    let gw_t = harness.transport(clearnet_policy(), "gw0", empty_tls());
    let gw_udp = gw_t
        .bind_udp(NATPMP_PCP_PORT)
        .await
        .unwrap_or_else(|e| panic!("gw udp failed: {e}"));

    let stalled_tracker = tokio::spawn(async move {
        let mut conns = Vec::new();
        while let Ok((stream, _)) = tracker_listener.accept().await {
            conns.push(stream);
        }
    });
    let gw_packets = Arc::new(AtomicUsize::new(0));
    let gw_packets_c = Arc::clone(&gw_packets);
    let stalled_gw = tokio::spawn(async move {
        let mut buf = [0_u8; 256];
        loop {
            if let Ok((_n, _from)) = gw_udp.recv_from(&mut buf).await {
                gw_packets_c.fetch_add(1, Ordering::AcqRel);
            }
        }
    });

    let (disk, _disk_be) =
        create_sim_disk_engine(Arc::clone(&clock) as Arc<dyn Clock>, "/stalled", &[], 11);
    let state = Arc::new(EphemeralStateStore::new_locked());

    let mut opts = SessionOptions::new(SessionConfig::default(), empty_tls());
    opts.enable_tcp_listener = false;
    opts.enable_utp = false;
    opts.enable_dht = false;
    opts.nat_enabled = true;
    opts.gateway_ip = Some(gw_ip);
    opts.local_client_ip = client_ip;

    let session = SessionSupervisor::start(
        opts,
        Arc::clone(&clock) as Arc<dyn Clock>,
        transport,
        disk,
        state,
    )
    .await
    .unwrap_or_else(|e| panic!("start session failed: {e}"));

    let tracker_url = format!("http://{tracker_ip}:6969/announce");
    let (meta, _) = build_v1_torrent(
        "stalled_shutdown",
        16 * 1024,
        &[("stalled.bin", 0x57A1_1ED0, 32 * 1024)],
        false,
        &[&tracker_url],
    );

    session
        .add_torrent(TorrentId(1), "/stalled", meta, Vec::new(), None)
        .await
        .unwrap_or_else(|e| panic!("add torrent failed: {e}"));
    session.track_nat_mappings(vec![MappedPort {
        backend: NatBackendKind::Pcp,
        protocol: NatProtocol::Tcp,
        internal_port: 51413,
        external_port: 51413,
        external_ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))),
        lifetime_secs: 3600,
    }]);

    // Advance virtual clock while shutdown runs so stalled tracker (2s cap) & NAT unmap (remaining
    // <= 1s cap) both fire within total <= 3_000 ms budget.
    let started_ms = clock.now_ms();
    let clock_driver = {
        let clock_c = Arc::clone(&clock);
        let harness_c = harness.clone();
        tokio::spawn(async move {
            for _ in 0..200 {
                clock_c.advance_ms(50);
                harness_c.deliver_due_now();
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
    };

    session.shutdown().await;
    let elapsed_ms = clock.now_ms().saturating_sub(started_ms);
    clock_driver.abort();
    stalled_tracker.abort();
    stalled_gw.abort();

    assert!(
        elapsed_ms <= 3_000,
        "shutdown exceeded 3000 ms budget: {elapsed_ms} ms"
    );
    assert!(
        gw_packets.load(Ordering::Acquire) >= 1,
        "expected NAT unmap packet to be sent within 3s budget"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dht_announce_peer_publishes_real_port_for_public_and_emits_zero_for_private() {
    let harness = SimNetHarness::new(0xD47A_0001);
    let clock = harness.clock();
    let dht_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 200));
    let client_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 201));
    harness.add_interface("dht0", vec![dht_ip]);
    harness.add_interface("cli0", vec![client_ip]);
    harness.add_dns_record("router.bittorrent.com", vec![dht_ip]);

    let dht_t = harness.transport(clearnet_policy(), "dht0", empty_tls());
    let dht_sock = dht_t
        .bind_udp(6881)
        .await
        .unwrap_or_else(|e| panic!("bind mock dht udp: {e}"));
    let responder_id = bt_dht::DhtNodeId([0x7A_u8; 20]);
    let announced_port = Arc::new(AtomicU32::new(0));
    let announced_seed = Arc::new(AtomicBool::new(false));
    let saw_private_query = Arc::new(AtomicBool::new(false));

    let (pub_meta, pub_files) = build_v1_torrent(
        "dht_pub.bin",
        16 * 1024,
        &[("dht_pub.bin", 91, 32 * 1024)],
        false,
        &[],
    );
    let (priv_meta, priv_files) = build_v1_torrent(
        "dht_priv.bin",
        16 * 1024,
        &[("dht_priv.bin", 92, 32 * 1024)],
        true,
        &["https://tracker.invalid/announce"],
    );
    let pub_ih = pub_meta.info_hashes.primary_v1_or_truncated();
    let priv_ih = priv_meta.info_hashes.primary_v1_or_truncated();

    let announced_port_c = Arc::clone(&announced_port);
    let announced_seed_c = Arc::clone(&announced_seed);
    let saw_private_c = Arc::clone(&saw_private_query);
    let dht_task = tokio::spawn(async move {
        let mut buf = [0_u8; 4096];
        let token_eng = bt_dht::StandardDhtEngine::with_seed(
            bt_dht::DhtConfig {
                enforce_bep42: false,
                strict_bep42_responses: false,
                ..bt_dht::DhtConfig::default()
            },
            777,
            None,
            0,
        );
        loop {
            let Ok((n, from)) = dht_sock.recv_from(&mut buf).await else {
                break;
            };
            let Some(pkt) = buf.get(..n) else {
                continue;
            };
            let Ok(msg) = bt_dht::decode_krpc_packet(pkt) else {
                continue;
            };
            let bt_dht::KrpcBody::Query(q) = msg.body else {
                continue;
            };
            match q {
                bt_dht::KrpcQuery::FindNode { .. } => {
                    let resp = bt_dht::KrpcResponse::with_sender(responder_id);
                    let wire = bt_dht::encode_krpc_response(&msg.tid, &resp, None, false, None);
                    let _ = dht_sock
                        .send_to(&wire, &bt_net::TargetEndpoint::SocketAddr(from))
                        .await;
                }
                bt_dht::KrpcQuery::GetPeers { info_hash, .. } => {
                    if info_hash == priv_ih {
                        saw_private_c.store(true, Ordering::Release);
                        continue;
                    }
                    let tok = token_eng.issue_token_for_ip(from.ip());
                    let resp = bt_dht::KrpcResponse {
                        sender_id: responder_id,
                        token: Some(tok),
                        nodes: Vec::new(),
                        nodes6: Vec::new(),
                        values: Vec::new(),
                        raw_v: None,
                        public_key: None,
                        seq: None,
                        signature: None,
                        samples: Vec::new(),
                        sample_interval: None,
                        sample_num: None,
                    };
                    let wire = bt_dht::encode_krpc_response(&msg.tid, &resp, None, false, None);
                    let _ = dht_sock
                        .send_to(&wire, &bt_net::TargetEndpoint::SocketAddr(from))
                        .await;
                }
                bt_dht::KrpcQuery::AnnouncePeer {
                    info_hash,
                    port,
                    is_seed,
                    ..
                } => {
                    if info_hash == priv_ih {
                        saw_private_c.store(true, Ordering::Release);
                        continue;
                    }
                    if info_hash == pub_ih {
                        announced_port_c.store(u32::from(port), Ordering::Release);
                        announced_seed_c.store(is_seed, Ordering::Release);
                    }
                }
                _ => {}
            }
        }
    });

    let pub_data = pub_files.first().map(|f| f.1.as_slice()).unwrap_or(&[]);
    let priv_data = priv_files.first().map(|f| f.1.as_slice()).unwrap_or(&[]);
    let clock_dyn: Arc<dyn Clock> = Arc::new(clock.clone());
    let (disk, _) = create_sim_disk_engine(
        Arc::clone(&clock_dyn),
        "/dhtseed",
        &[("dht_pub.bin", pub_data), ("dht_priv.bin", priv_data)],
        701,
    );
    let state = Arc::new(EphemeralStateStore::new_locked());
    let cli_t = Arc::new(harness.transport(clearnet_policy(), "cli0", empty_tls()));

    let mut opts = SessionOptions::new(
        SessionConfig {
            swarm_shards: 4,
            mse_policy: MsePolicy::Disabled,
            ..SessionConfig::default()
        },
        empty_tls(),
    );
    opts.listen_port = 51_420;
    opts.enable_dht = true;
    opts.enable_dht_socket = true;
    opts.dht_config = Some(bt_dht::DhtConfig {
        enforce_bep42: false,
        strict_bep42_responses: false,
        ..bt_dht::DhtConfig::default()
    });

    let session = SessionSupervisor::start(opts, clock_dyn, cli_t, disk, state)
        .await
        .unwrap_or_else(|e| panic!("start dht session: {e}"));
    let expected_port = session
        .tcp_listen_addr()
        .map_or(51_420_u32, |a| u32::from(a.port()));

    let pub_resume = all_have_resume(TorrentId(1), &pub_meta, "/dhtseed");
    let priv_resume = all_have_resume(TorrentId(2), &priv_meta, "/dhtseed");
    session
        .add_torrent_with_resume(
            TorrentId(1),
            "/dhtseed",
            pub_meta,
            Some(pub_resume),
            Vec::new(),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("add public seed: {e}"));
    session
        .add_torrent_with_resume(
            TorrentId(2),
            "/dhtseed",
            priv_meta,
            Some(priv_resume),
            Vec::new(),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("add private seed: {e}"));

    for _ in 0..800 {
        clock.advance_ms(20);
        harness.deliver_due_now();
        if announced_port.load(Ordering::Acquire) == expected_port
            && announced_seed.load(Ordering::Acquire)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    assert_eq!(announced_port.load(Ordering::Acquire), expected_port);
    assert!(announced_seed.load(Ordering::Acquire));
    assert!(!saw_private_query.load(Ordering::Acquire));
    assert!(
        session
            .dht_stats()
            .is_some_and(|st| st.announce_peer_out >= 1),
        "expected dht_stats().announce_peer_out >= 1"
    );

    dht_task.abort();
    session.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mixed_outbound_transport_falls_back_both_ways_and_honors_pex_utp() {
    // 1. Default OutboundTransportPreference::Mixed falls back TCP -> uTP for a uTP-only seeder.
    {
        let harness = SimNetHarness::new(0xA1B2_C3D4);
        let clock = harness.clock();
        let (meta, files) = build_v1_torrent(
            "mixed_tcp_to_utp",
            16 * 1024,
            &[("mixed1.bin", 301, 48 * 1024)],
            false,
            &[],
        );
        let data = files.first().map(|f| f.1.clone()).unwrap_or_default();

        let seed_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 11));
        let leech_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 12));
        harness.add_interface("ms1", vec![seed_ip]);
        harness.add_interface("ml1", vec![leech_ip]);

        let clock_dyn: Arc<dyn Clock> = Arc::new(clock.clone());
        let (s_disk, _) =
            create_sim_disk_engine(Arc::clone(&clock_dyn), "/ms1", &[("mixed1.bin", &data)], 1);
        let (l_disk, l_be) = create_sim_disk_engine(Arc::clone(&clock_dyn), "/ml1", &[], 2);

        let mut s_opts = SessionOptions::new(
            SessionConfig {
                swarm_shards: 4,
                mse_policy: MsePolicy::Disabled,
                ..SessionConfig::default()
            },
            empty_tls(),
        );
        s_opts.listen_port = 51414;
        s_opts.enable_tcp_listener = false;
        s_opts.enable_utp = true;
        s_opts.enable_dht = false;

        let l_opts = SessionOptions::new(
            SessionConfig {
                swarm_shards: 4,
                mse_policy: MsePolicy::Disabled,
                ..SessionConfig::default()
            },
            empty_tls(),
        );
        assert_eq!(
            l_opts.outbound_transport,
            OutboundTransportPreference::Mixed
        );

        let seeder = SessionSupervisor::start(
            s_opts,
            Arc::clone(&clock_dyn),
            Arc::new(harness.transport(clearnet_policy(), "ms1", empty_tls())),
            s_disk,
            Arc::new(EphemeralStateStore::new_locked()),
        )
        .await
        .unwrap_or_else(|e| panic!("seeder start: {e}"));
        let leecher = SessionSupervisor::start(
            l_opts,
            clock_dyn,
            Arc::new(harness.transport(clearnet_policy(), "ml1", empty_tls())),
            l_disk.clone(),
            Arc::new(EphemeralStateStore::new_locked()),
        )
        .await
        .unwrap_or_else(|e| panic!("leecher start: {e}"));

        let tid = TorrentId(11);
        let resume = all_have_resume(tid, &meta, "/ms1");
        seeder
            .add_torrent_with_resume(tid, "/ms1", meta.clone(), Some(resume), Vec::new(), None)
            .await
            .unwrap_or_else(|e| panic!("seeder add: {e}"));
        let seed_addr = seeder
            .utp_listen_addr()
            .unwrap_or_else(|| panic!("expected seeder uTP addr"));

        leecher
            .add_torrent(
                tid,
                "/ml1",
                meta,
                vec![(seed_addr, PeerSource::MagnetHint)],
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("leecher add: {e}"));
        wait_for_torrent_complete(&harness, &clock, &leecher, tid).await;
        assert!(l_disk.flush_torrent(tid).await.is_ok());
        l_be.with_disk(|d| {
            let mut got = vec![0_u8; data.len()];
            assert!(d.read_at("/ml1", "mixed1.bin", 0, &mut got).is_ok());
            assert_eq!(SimRng::fnv1a_64(&got), SimRng::fnv1a_64(&data));
        });

        leecher.shutdown().await;
        seeder.shutdown().await;
    }

    // 2. PEX PexFlags::UTP marks supports_utp = true, so Mixed dials uTP first (falling back once
    //    to TCP when the target only accepts TCP).
    {
        let harness = SimNetHarness::new(0xA1B2_C3D5);
        let clock = harness.clock();
        let (meta, files) = build_v1_torrent(
            "mixed_pex_utp_to_tcp",
            16 * 1024,
            &[("mixed2.bin", 302, 32 * 1024)],
            false,
            &[],
        );
        let data = files.first().map(|f| f.1.clone()).unwrap_or_default();

        let pex_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 21));
        let seed_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 22));
        let leech_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 23));
        harness.add_interface("px0", vec![pex_ip]);
        harness.add_interface("ms2", vec![seed_ip]);
        harness.add_interface("ml2", vec![leech_ip]);

        let clock_dyn: Arc<dyn Clock> = Arc::new(clock.clone());
        let (s_disk, _) =
            create_sim_disk_engine(Arc::clone(&clock_dyn), "/ms2", &[("mixed2.bin", &data)], 3);
        let (l_disk, l_be) = create_sim_disk_engine(Arc::clone(&clock_dyn), "/ml2", &[], 4);

        let mut s_opts = SessionOptions::new(
            SessionConfig {
                swarm_shards: 4,
                mse_policy: MsePolicy::Disabled,
                ..SessionConfig::default()
            },
            empty_tls(),
        );
        s_opts.listen_port = 51415;
        s_opts.enable_tcp_listener = true;
        s_opts.enable_utp = false;
        s_opts.enable_dht = false;
        let seeder = SessionSupervisor::start(
            s_opts,
            Arc::clone(&clock_dyn),
            Arc::new(harness.transport(clearnet_policy(), "ms2", empty_tls())),
            s_disk,
            Arc::new(EphemeralStateStore::new_locked()),
        )
        .await
        .unwrap_or_else(|e| panic!("tcp seeder start: {e}"));
        let tcp_seed_addr = seeder
            .tcp_listen_addr()
            .unwrap_or_else(|| panic!("expected TCP seeder addr"));

        let tid = TorrentId(12);
        let resume = all_have_resume(tid, &meta, "/ms2");
        seeder
            .add_torrent_with_resume(tid, "/ms2", meta.clone(), Some(resume), Vec::new(), None)
            .await
            .unwrap_or_else(|e| panic!("seeder add: {e}"));

        // Mock peer that introduces `tcp_seed_addr` over BEP 11 ut_pex with `PexFlags::UTP` set.
        let px_t = harness.transport(clearnet_policy(), "px0", empty_tls());
        let mut px_listener = px_t
            .listen_tcp(6885)
            .await
            .unwrap_or_else(|e| panic!("pex helper listen: {e}"));
        let px_addr = px_listener
            .local_addr()
            .unwrap_or_else(|e| panic!("pex helper addr: {e}"));
        let ih_v1 = meta.info_hashes.primary_v1_or_truncated();
        let pex_task = tokio::spawn(async move {
            let (mut stream, _) =
                accept_and_handshake(&mut *px_listener, PeerId([0x45_u8; 20]), ih_v1, false).await;
            let mut codec = StandardWireCodec::with_config(WireConfig::default());
            let mut ext = ExtendedHandshake::default();
            ext.m.insert("ut_pex".to_owned(), 2);
            let mut out = Vec::new();
            let _ = codec.encode(
                &PeerMessage::Extended {
                    id: 0,
                    payload: ext.encode(),
                },
                &mut out,
            );
            let pex = bt_wire::UtPexMsg {
                added: vec![bt_wire::PexPeer {
                    addr: tcp_seed_addr,
                    flags: bt_wire::PexFlags(bt_wire::PexFlags::UTP),
                }],
                ..bt_wire::UtPexMsg::default()
            };
            let _ = codec.encode(
                &PeerMessage::Extended {
                    id: 2,
                    payload: pex.encode_filtered(),
                },
                &mut out,
            );
            let _ = write_exact(&mut *stream, &out).await;
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let mut l_opts = SessionOptions::new(
            SessionConfig {
                swarm_shards: 4,
                mse_policy: MsePolicy::Disabled,
                ..SessionConfig::default()
            },
            empty_tls(),
        );
        l_opts.enable_dht = false;
        l_opts.utp_config.connect_timeout_us = 1_500_000;
        let leecher = SessionSupervisor::start(
            l_opts,
            clock_dyn,
            Arc::new(harness.transport(clearnet_policy(), "ml2", empty_tls())),
            l_disk.clone(),
            Arc::new(EphemeralStateStore::new_locked()),
        )
        .await
        .unwrap_or_else(|e| panic!("leecher start: {e}"));

        let started_ms = clock.now_ms();
        leecher
            .add_torrent(
                tid,
                "/ml2",
                meta,
                vec![(px_addr, PeerSource::MagnetHint)],
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("leecher add: {e}"));

        wait_for_torrent_complete(&harness, &clock, &leecher, tid).await;
        let elapsed_ms = clock.now_ms().saturating_sub(started_ms);
        assert!(
            elapsed_ms >= 1_500,
            "expected Mixed mode to spend uTP timeout (1500ms) trying uTP first after PexFlags::UTP before TCP fallback (elapsed={elapsed_ms}ms)"
        );
        assert!(l_disk.flush_torrent(tid).await.is_ok());
        l_be.with_disk(|d| {
            let mut got = vec![0_u8; data.len()];
            assert!(d.read_at("/ml2", "mixed2.bin", 0, &mut got).is_ok());
            assert_eq!(SimRng::fnv1a_64(&got), SimRng::fnv1a_64(&data));
        });

        pex_task.abort();
        leecher.shutdown().await;
        seeder.shutdown().await;
    }
}
