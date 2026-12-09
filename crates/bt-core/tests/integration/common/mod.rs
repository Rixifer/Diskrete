//! Shared fixtures for the `bt-core` integration test suites.
//!
//! Each suite compiles this module on its own and uses a different subset of it.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bt_bencode::BencodeValue;
use bt_core::{
    OutboundTransportPreference, SessionConfig, SessionHandle, SessionOptions, SessionSupervisor,
};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_metainfo::{TorrentId, TorrentMetainfo, merkle_root_from_file_bytes, parse_torrent};
use bt_net::{
    CompartmentPolicy, DnsPolicy, NetError, SimNetHarness, StrictTlsConfig, TransportStream,
};
use bt_sim::{Clock, SimClock, SimDisk, SimDiskConfig, SimRng, VirtualStorage};
use bt_state::{CompactBitfield, EphemeralStateStore, TorrentResumeRecord};
use bt_wire::MsePolicy;
use sha1::{Digest as _, Sha1};

pub fn empty_tls() -> StrictTlsConfig {
    let Ok(tls) = StrictTlsConfig::with_custom_roots(std::iter::empty()) else {
        panic!("empty RootCertStore must initialize");
    };
    tls
}

pub fn clearnet_policy() -> CompartmentPolicy {
    CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    }
}

pub fn prng_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut buf = vec![0_u8; len];
    SimRng::fill_pattern_at(seed, 0, &mut buf);
    buf
}

pub async fn write_exact(s: &mut dyn TransportStream, mut data: &[u8]) -> Result<(), NetError> {
    while !data.is_empty() {
        let n = s.write(data).await?;
        if n == 0 {
            return Err(NetError::InvalidEndpoint("EOF during write".to_owned()));
        }
        data = data.get(n..).unwrap_or(&[]);
    }
    Ok(())
}

/// Builds a v1 torrent (`files`: `(relative path, prng seed, length)`); a single entry whose path
/// equals `name` produces a single-file torrent. `web_seeds` become the BEP 19 `url-list`.
pub fn build_v1_torrent(
    name: &str,
    piece_length: u32,
    files: &[(&str, u64, usize)],
    web_seeds: &[&str],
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

    let single_file = files.len() == 1 && files.first().is_some_and(|f| f.0 == name);
    let mut info_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    if single_file {
        info_map.insert(
            b"length".to_vec(),
            BencodeValue::Int(i64::try_from(stream.len()).unwrap_or(0)),
        );
    } else {
        info_map.insert(b"files".to_vec(), BencodeValue::List(file_dicts));
    }
    info_map.insert(
        b"name".to_vec(),
        BencodeValue::Bytes(name.as_bytes().to_vec()),
    );
    info_map.insert(
        b"piece length".to_vec(),
        BencodeValue::Int(i64::from(piece_length)),
    );
    info_map.insert(b"pieces".to_vec(), BencodeValue::Bytes(pieces));

    let mut root_map: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    root_map.insert(b"info".to_vec(), BencodeValue::Dict(info_map));
    if !web_seeds.is_empty() {
        let urls: Vec<BencodeValue> = web_seeds
            .iter()
            .map(|u| BencodeValue::Bytes(u.as_bytes().to_vec()))
            .collect();
        root_map.insert(b"url-list".to_vec(), BencodeValue::List(urls));
    }

    let raw = bt_bencode::encode_value(&BencodeValue::Dict(root_map));
    let meta = parse_torrent(&raw).unwrap_or_else(|e| panic!("parse v1 failed: {e}"));
    (meta, out_files)
}

/// Builds a v2 single-file torrent from its bare `info` dictionary, i.e. **without** the
/// `piece layers` a `.torrent` file would carry (the shape a magnet link produces).
pub fn build_v2_info_without_layers(
    name: &str,
    piece_length: u32,
    seed: u64,
    len: usize,
) -> (TorrentMetainfo, Vec<u8>, [u8; 32]) {
    let data = prng_bytes(seed, len);
    let pieces_root = merkle_root_from_file_bytes(&data).unwrap_or([0_u8; 32]);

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
    let raw_info = bt_bencode::encode_value(&BencodeValue::Dict(info_map));
    let meta = bt_metainfo::parse_info_bytes(&raw_info)
        .unwrap_or_else(|e| panic!("parse v2 info failed: {e}"));
    (meta, data, pieces_root)
}

pub fn create_sim_disk_engine(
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

pub fn all_have_resume(
    id: TorrentId,
    meta: &TorrentMetainfo,
    save_path: &str,
) -> TorrentResumeRecord {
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

/// Starts a session on its own simulated interface. `tune` may adjust the options first.
pub async fn spawn_node(
    harness: &SimNetHarness,
    clock: &SimClock,
    endpoint: (&str, IpAddr, &str),
    initial_files: &[(&str, &[u8])],
    outbound: OutboundTransportPreference,
    seed: u64,
    tune: impl FnOnce(&mut SessionOptions),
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
            swarm_shards: 4,
            max_connections: 128,
            max_half_open: 32,
            mse_policy: MsePolicy::Disabled,
            stealth_mode: false,
        },
        empty_tls(),
    );
    opts.listen_port = 51413;
    opts.outbound_transport = outbound;
    opts.enable_dht = false;
    opts.rng_seed = Some(seed ^ 0xA5A5);
    tune(&mut opts);

    let handle = SessionSupervisor::start(opts, clock_dyn, transport, disk.clone(), state)
        .await
        .unwrap_or_else(|e| panic!("supervisor start failed: {e}"));
    (handle, disk, backend)
}

/// Advances simulated time by `step_ms` and delivers due packets until `done` reports `true` or
/// `max_steps` elapse. Returns whether `done` was reached.
pub async fn pump_until<F, Fut>(
    harness: &SimNetHarness,
    clock: &SimClock,
    step_ms: u64,
    max_steps: usize,
    mut done: F,
) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..max_steps {
        clock.advance_ms(step_ms);
        harness.deliver_due_now();
        if done().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    false
}

/// Shared half of an in-memory, flow-controlled byte pipe standing in for a TCP connection.
pub struct PipeShared {
    state: parking_lot::Mutex<PipeState>,
    space: tokio::sync::Notify,
}

struct PipeState {
    to_remote: std::collections::VecDeque<u8>,
    capacity: usize,
    max_write: usize,
    total_written: u64,
    dropped: bool,
}

/// The local end handed to the peer I/O task. Writes block while the pipe is full (the remote is
/// not reading); reads never produce data (the remote sends nothing).
pub struct PipeStream {
    shared: Arc<PipeShared>,
}

/// The remote end driven by the test.
#[derive(Clone)]
pub struct PipeRemote {
    shared: Arc<PipeShared>,
}

/// Creates a pipe that buffers at most `capacity` unread bytes and accepts at most `max_write`
/// bytes per `write` call.
pub fn pipe(capacity: usize, max_write: usize) -> (PipeStream, PipeRemote) {
    let shared = Arc::new(PipeShared {
        state: parking_lot::Mutex::new(PipeState {
            to_remote: std::collections::VecDeque::new(),
            capacity,
            max_write: max_write.max(1),
            total_written: 0,
            dropped: false,
        }),
        space: tokio::sync::Notify::new(),
    });
    (
        PipeStream {
            shared: Arc::clone(&shared),
        },
        PipeRemote { shared },
    )
}

impl PipeRemote {
    /// Consumes up to `max` bytes the local end has written.
    pub fn take(&self, max: usize) -> Vec<u8> {
        let out: Vec<u8> = {
            let mut st = self.shared.state.lock();
            let n = max.min(st.to_remote.len());
            st.to_remote.drain(..n).collect()
        };
        if !out.is_empty() {
            self.shared.space.notify_one();
        }
        out
    }

    /// Total bytes the local end has written into the pipe so far.
    pub fn total_written(&self) -> u64 {
        self.shared.state.lock().total_written
    }

    /// `true` once the peer I/O task has dropped its end (the connection is gone).
    pub fn is_closed(&self) -> bool {
        self.shared.state.lock().dropped
    }
}

impl Drop for PipeStream {
    fn drop(&mut self) {
        self.shared.state.lock().dropped = true;
    }
}

impl TransportStream for PipeStream {
    fn read<'a>(
        &'a mut self,
        _buf: &'a mut [u8],
    ) -> bt_sim::BoxFuture<'a, Result<usize, NetError>> {
        Box::pin(std::future::pending())
    }

    fn write<'a>(&'a mut self, buf: &'a [u8]) -> bt_sim::BoxFuture<'a, Result<usize, NetError>> {
        Box::pin(async move {
            loop {
                {
                    let mut st = self.shared.state.lock();
                    let room = st.capacity.saturating_sub(st.to_remote.len());
                    let n = room.min(buf.len()).min(st.max_write);
                    if n > 0 {
                        st.to_remote.extend(buf.get(..n).unwrap_or(&[]));
                        st.total_written = st
                            .total_written
                            .saturating_add(u64::try_from(n).unwrap_or(0));
                        return Ok(n);
                    }
                }
                self.shared.space.notified().await;
            }
        })
    }

    fn flush(&mut self) -> bt_sim::BoxFuture<'_, Result<(), NetError>> {
        Box::pin(async { Ok(()) })
    }

    fn shutdown(&mut self) -> bt_sim::BoxFuture<'_, Result<(), NetError>> {
        Box::pin(async { Ok(()) })
    }

    fn local_addr(&self) -> Result<std::net::SocketAddr, NetError> {
        Ok(std::net::SocketAddr::from(([93, 184, 216, 10], 51_413)))
    }

    fn peer_addr(&self) -> Result<std::net::SocketAddr, NetError> {
        Ok(std::net::SocketAddr::from(([198, 51, 100, 77], 51_413)))
    }
}

/// An inbound peer wire driver that has already completed the BitTorrent handshake with a
/// Fast-Extension peer.
pub fn handshaken_inbound_driver(
    info_hash: bt_metainfo::InfoHashV1,
    num_pieces: u32,
    piece_length: u32,
    total_length: u64,
) -> bt_core::PeerWireDriver {
    use bt_metainfo::PeerId;
    use bt_wire::PeerHandshake;
    let mut driver = bt_core::PeerWireDriver::new_inbound(
        IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 77)),
        PeerHandshake::new(info_hash, PeerId([5_u8; 20])).with_fast(true),
        &[info_hash],
        None,
        bt_core::PeerDriverConfig {
            mse_policy: MsePolicy::Disabled,
            metadata_known: true,
            num_pieces,
            piece_length,
            total_length,
            ..bt_core::PeerDriverConfig::default()
        },
        1_000,
    )
    .unwrap_or_else(|e| panic!("driver init failed: {e}"));
    let remote_hs = PeerHandshake::new(info_hash, PeerId([6_u8; 20])).with_fast(true);
    let _ = driver
        .on_bytes(&remote_hs.to_bytes(), 1_001)
        .unwrap_or_else(|e| panic!("driver handshake failed: {e}"));
    driver
}
