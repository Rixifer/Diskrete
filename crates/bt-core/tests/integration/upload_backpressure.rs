//! Regression suite: upload backpressure.
//!
//! - block requests are served pull-based: disk reads are released only while a peer's in-flight
//!   reply bytes stay under the pipeline watermark, credited as replies reach the transport
//! - a peer that pipelines 250 requests (`reqq = 250`) receives all 250 blocks without being
//!   disconnected, and the bytes queued towards it stay under a watermark-derived bound
//! - the hard outbound cap leaves room for a full `reqq = 250` pipeline of replies
//! - a peer that never reads is still disconnected by the write-stall timeout
//! - a read that could not start (no disk-read permit) goes back to the front of the queue

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use super::common::{
    PipeRemote, all_have_resume, build_v1_torrent, clearnet_policy, create_sim_disk_engine,
    empty_tls, handshaken_inbound_driver, pipe,
};
use bt_core::peer_conn::{
    MAX_PEER_OUTBOUND_BUFFER_BYTES, PEER_UPLOAD_PIPELINE_WATERMARK_BYTES,
    PEER_WRITE_STALL_TIMEOUT_MS, PeerInboundMsg, PeerStream, PeerTransportKind, PeerTxCmd,
};
use bt_core::peer_table::PeerKey;
use bt_core::shard::{OutboundTransportPreference, ShardCmd, ShardEnv, SwarmShard};
use bt_core::{
    BoundPeerContext, ConnectionLimiter, DiskEngine, PeerId, SessionRateLimiter, SwarmEffect,
    SwarmIdentity, SwarmInitConfig, TorrentId, TorrentSwarm, WebSeedClient, WebSeedConfig,
    run_bound_peer_loop_with_services,
};
use bt_net::{NetTransport, PrivacyPolicy, SimNetHarness};
use bt_sim::{Clock, SimClock};
use bt_wire::{
    IpBlocklist, PeerHandshake, PeerMessage, PeerWireEvent, StandardWireCodec, WireConfig,
    WireRingBuffer,
};

const BLOCK: u32 = 16_384;
/// Requests a peer may pipeline (`reqq`).
const PIPELINE: u32 = 250;

fn read_effects(effects: &[SwarmEffect]) -> Vec<u32> {
    effects
        .iter()
        .filter_map(|e| match e {
            SwarmEffect::ReadBlockForUpload { piece, .. } => Some(*piece),
            _ => None,
        })
        .collect()
}

fn rejects(effects: &[SwarmEffect]) -> usize {
    effects
        .iter()
        .filter(|e| {
            matches!(
                e,
                SwarmEffect::SendPeerCmd(
                    _,
                    PeerTxCmd::SendMessage(PeerMessage::RejectRequest { .. })
                        | PeerTxCmd::ClearInboundRequest { .. }
                )
            )
        })
        .count()
}

#[test]
fn swarm_releases_upload_reads_only_under_the_watermark() {
    let total = usize::try_from(PIPELINE)
        .unwrap_or(0)
        .saturating_mul(16_384);
    let (meta, _) = build_v1_torrent("pull.bin", BLOCK, &[("pull.bin", 5, total)], &[]);
    let tid = TorrentId(61);
    let resume = all_have_resume(tid, &meta, "/sim/pull");
    let (mut swarm, _) = TorrentSwarm::from_metainfo(
        SwarmIdentity {
            id: tid,
            generation: 1,
            local_peer_id: PeerId([1_u8; 20]),
            save_path: "/sim/pull".to_owned(),
        },
        meta,
        Some(&resume),
        Vec::new(),
        SwarmInitConfig::default(),
        &IpBlocklist::new(),
        1_000,
    )
    .unwrap_or_else(|e| panic!("swarm init failed: {e}"));
    let policy = clearnet_policy();
    let pk = PeerKey(1);
    let (tx, _rx) = tokio::sync::mpsc::channel(8);
    let _ = swarm.on_peer_connected(
        pk,
        SocketAddr::from(([198, 51, 100, 9], 51_413)),
        PeerTransportKind::Tcp,
        false,
        tx,
        1_010,
    );
    let hs = PeerHandshake::new(
        swarm.info_hashes.primary_v1_or_truncated(),
        PeerId([2_u8; 20]),
    )
    .with_fast(true);
    let mut events = vec![PeerWireEvent::HandshakeCompleted(hs)];
    events.extend((0..PIPELINE).map(|index| PeerWireEvent::Request {
        index,
        begin: 0,
        length: BLOCK,
        via_allowed_fast: true,
    }));
    let first = swarm.on_peer_events(pk, events, &policy, &IpBlocklist::new(), 1_020);

    // Only a watermark's worth of reads is released up front; nothing is rejected or dropped.
    let window = usize::try_from(
        PEER_UPLOAD_PIPELINE_WATERMARK_BYTES
            .checked_div(u64::from(BLOCK))
            .unwrap_or(0),
    )
    .unwrap_or(usize::MAX);
    let mut issued = read_effects(&first);
    assert_eq!(issued.len(), window);
    assert_eq!(rejects(&first), 0);
    let queued = usize::try_from(PIPELINE)
        .unwrap_or(0)
        .saturating_sub(window);
    assert_eq!(
        swarm.peer_upload_backlog(pk),
        Some((queued, PEER_UPLOAD_PIPELINE_WATERMARK_BYTES))
    );

    // A cancelled request that is still queued is forgotten and never read.
    let _ = swarm.on_peer_events(
        pk,
        vec![PeerWireEvent::Cancel {
            index: PIPELINE.saturating_sub(1),
            begin: 0,
            length: BLOCK,
        }],
        &policy,
        &IpBlocklist::new(),
        1_030,
    );
    assert_eq!(
        swarm.peer_upload_backlog(pk).map(|b| b.0),
        Some(queued.saturating_sub(1))
    );

    // A read that found no disk-read permit returns to the *front* of the queue and is the next
    // one retried; it is not rejected.
    let deferred = issued.pop().unwrap_or(u32::MAX);
    swarm.on_upload_read_deferred(pk, deferred, 0, BLOCK, true);
    let retried = swarm.drive_pending_uploads();
    assert_eq!(read_effects(&retried), vec![deferred]);
    assert_eq!(rejects(&retried), 0);
    issued.push(deferred);

    // Each flushed reply releases exactly one more read, in request order, until all are served.
    let mut rounds = 0_u32;
    while swarm.peer_upload_backlog(pk).is_some_and(|b| b.0 > 0) {
        let more = swarm.on_peer_upload_flushed(pk, u64::from(BLOCK));
        let reads = read_effects(&more);
        assert_eq!(reads.len(), 1, "one credit releases one read");
        assert_eq!(rejects(&more), 0);
        issued.extend(reads);
        let inflight = swarm.peer_upload_backlog(pk).map_or(0, |b| b.1);
        assert!(inflight <= PEER_UPLOAD_PIPELINE_WATERMARK_BYTES);
        rounds = rounds.saturating_add(1);
        assert!(rounds <= PIPELINE, "upload queue never drained");
    }
    let expected: Vec<u32> = (0..PIPELINE.saturating_sub(1)).collect();
    assert_eq!(
        issued, expected,
        "every surviving request is read exactly once, in order"
    );
}

/// Decodes peer-wire frames arriving on the remote end of a pipe.
struct WireReader {
    codec: StandardWireCodec,
    ring: WireRingBuffer,
    skipped_hs: usize,
    consumed: u64,
}

impl WireReader {
    /// `expect_handshake`: the stream starts with the 68-byte BitTorrent handshake (the shard
    /// sends it when it attaches a peer; a bare peer I/O task does not).
    fn new(expect_handshake: bool) -> Self {
        Self {
            codec: StandardWireCodec::with_config(WireConfig::default()),
            ring: WireRingBuffer::with_max_frame_size(256 * 1024),
            skipped_hs: if expect_handshake {
                0
            } else {
                bt_wire::HANDSHAKE_LEN
            },
            consumed: 0,
        }
    }

    /// Takes up to `max` bytes off the pipe and returns the messages completed by them.
    fn pull(&mut self, remote: &PipeRemote, max: usize) -> Vec<PeerMessage> {
        let bytes = remote.take(max);
        self.consumed = self
            .consumed
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(0));
        let mut slice = bytes.as_slice();
        if self.skipped_hs < bt_wire::HANDSHAKE_LEN {
            let need = bt_wire::HANDSHAKE_LEN
                .saturating_sub(self.skipped_hs)
                .min(slice.len());
            self.skipped_hs = self.skipped_hs.saturating_add(need);
            slice = slice.get(need..).unwrap_or(&[]);
        }
        let mut out = Vec::new();
        if !slice.is_empty()
            && let Err(err) = self.ring.feed_and_decode(slice, &mut self.codec, &mut out)
        {
            panic!("peer sent an undecodable frame: {err}");
        }
        out
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_pipelining_250_requests_gets_every_block_within_the_watermark_bound() {
    let clock = Arc::new(SimClock::new());
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let total = usize::try_from(PIPELINE)
        .unwrap_or(0)
        .saturating_mul(16_384);
    let (meta, files) = build_v1_torrent("pipeline.bin", BLOCK, &[("pipeline.bin", 9, total)], &[]);
    let data = files.first().map(|f| f.1.clone()).unwrap_or_default();
    let (disk, _backend) = create_sim_disk_engine(
        Arc::clone(&clock_dyn),
        "/sim/pipeline",
        &[("pipeline.bin", data.as_slice())],
        0x919,
    );

    let harness = SimNetHarness::new(0x5219_0250);
    harness.add_interface("eth0", vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 10))]);
    let transport: Arc<dyn NetTransport> =
        Arc::new(harness.transport(clearnet_policy(), "eth0", empty_tls()));
    let (ev_tx, _ev_rx) = tokio::sync::broadcast::channel(64);
    let (meta_tx, _meta_rx) = tokio::sync::mpsc::channel(16);
    let limiter = ConnectionLimiter::new(100, 100);
    let (_epoch_tx, epoch_rx) = tokio::sync::watch::channel(0_u64);
    let env = ShardEnv {
        shard_idx: 0,
        local_peer_id: PeerId([5_u8; 20]),
        default_config: SwarmInitConfig::default(),
        outbound_transport: OutboundTransportPreference::Tcp,
        clock: Arc::clone(&clock_dyn),
        transport: Arc::clone(&transport),
        utp_handle: None,
        disk: disk.clone(),
        state: Arc::new(
            bt_state::EphemeralStateStore::new()
                .unwrap_or_else(|e| panic!("state init failed: {e}")),
        ),
        tracker_client: None,
        dht_cmd_tx: None,
        dht_engine: None,
        private_info_hashes: Arc::new(parking_lot::RwLock::new(std::collections::HashSet::new())),
        lsd_cmd_tx: None,
        webseed_client: WebSeedClient::new(
            Arc::clone(&transport),
            empty_tls(),
            PrivacyPolicy::default(),
            WebSeedConfig::default(),
        ),
        event_tx: ev_tx,
        metadata_notice_tx: meta_tx,
        limiter: Arc::clone(&limiter),
        rate_limiter: SessionRateLimiter::new(Arc::clone(&clock_dyn)),
        blocklist: Arc::new(parking_lot::RwLock::new(IpBlocklist::new())),
        debug_log: None,
        debug_log_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        change_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        parser_backend: Arc::new(bt_core::InProcessParser),
        index: Arc::new(parking_lot::RwLock::new(bt_core::TorrentIndex::new())),
        active_public_epoch: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        active_public_epoch_rx: epoch_rx,
        initial_public_tracker_key_secret: [0_u8; 32],
        passive_external_ip: Arc::new(parking_lot::Mutex::new(
            bt_net::PassiveExternalIpVoter::default(),
        )),
    };
    let (shard_tx, shard_handle) = SwarmShard::spawn(env);

    let tid = TorrentId(250);
    let info_hash = meta.info_hashes.primary_v1_or_truncated();
    let resume = all_have_resume(tid, &meta, "/sim/pipeline");
    let (add_tx, add_rx) = tokio::sync::oneshot::channel();
    let _ = shard_tx
        .send(ShardCmd::AddMetainfo {
            id: tid,
            generation: 1,
            save_path: "/sim/pipeline".to_owned(),
            metainfo: Box::new(meta),
            resume: Some(Box::new(resume)),
            initial_peers: Vec::new(),
            config_override: None,
            initial_paused: false,
            reply: Some(add_tx),
        })
        .await;
    add_rx
        .await
        .unwrap_or_else(|e| panic!("add rx failed: {e}"))
        .unwrap_or_else(|e| panic!("add metainfo failed: {e}"));

    // A slow reader behind a small socket buffer pipelines `reqq = 250` requests at once.
    let pipe_capacity = 64 * 1024_usize;
    let (stream, remote) = pipe(pipe_capacity, 32 * 1024);
    let driver = handshaken_inbound_driver(
        info_hash,
        PIPELINE,
        BLOCK,
        u64::try_from(total).unwrap_or(0),
    );
    let trailing_events: Vec<PeerWireEvent> = (0..PIPELINE)
        .map(|index| PeerWireEvent::Request {
            index,
            begin: 0,
            length: BLOCK,
            via_allowed_fast: true,
        })
        .collect();
    let permit = limiter
        .try_acquire_connection()
        .unwrap_or_else(|| panic!("permit failed"));
    let _ = shard_tx
        .send(ShardCmd::AttachInboundPeer {
            id: tid,
            generation: 1,
            inbound_public_epoch: 0,
            addr: SocketAddr::from(([198, 51, 100, 77], 51_413)),
            transport: PeerTransportKind::Tcp,
            encrypted: false,
            stream: PeerStream::Tcp(Box::new(stream)),
            driver: Box::new(driver),
            trailing_events,
            initial_bitfield: None,
            permit,
        })
        .await;

    let mut reader = WireReader::new(true);
    let mut pieces: Vec<u32> = Vec::new();
    let mut rejected = 0_usize;
    let mut peak_queued = 0_u64;
    let deadline = tokio::time::Instant::now()
        .checked_add(Duration::from_secs(60))
        .unwrap_or_else(tokio::time::Instant::now);
    while pieces.len() < usize::try_from(PIPELINE).unwrap_or(0)
        && tokio::time::Instant::now() < deadline
        && !remote.is_closed()
    {
        // Bytes read from disk for this peer that the peer has not consumed yet: everything
        // queued towards it (reads in flight, command channel, outbound buffer, socket buffer).
        let read_bytes = disk
            .stats()
            .reads_completed
            .saturating_mul(u64::from(BLOCK));
        peak_queued = peak_queued.max(read_bytes.saturating_sub(reader.consumed));
        for msg in reader.pull(&remote, 8 * 1024) {
            match msg {
                PeerMessage::Piece { index, begin, data } => {
                    assert_eq!(begin, 0);
                    let start = usize::try_from(index).unwrap_or(0).saturating_mul(16_384);
                    assert_eq!(
                        Some(data.as_slice()),
                        files
                            .first()
                            .and_then(|f| f.1.get(start..start.saturating_add(16_384))),
                        "block {index} carries the wrong bytes"
                    );
                    pieces.push(index);
                }
                PeerMessage::RejectRequest { .. } => rejected = rejected.saturating_add(1),
                _ => {}
            }
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    assert!(!remote.is_closed(), "the pipelining peer was disconnected");
    assert_eq!(rejected, 0, "no request may be rejected for load");
    // Disk reads run concurrently, so replies may be reordered; each block arrives exactly once.
    pieces.sort_unstable();
    let expected: Vec<u32> = (0..PIPELINE).collect();
    assert_eq!(pieces, expected, "all 250 blocks must arrive exactly once");
    assert!(
        disk.stats().reads_completed >= u64::from(PIPELINE),
        "queue-depth metric needs one disk read per block"
    );
    // In-flight replies are capped by the watermark (plus the block that crosses it); the rest
    // of the bound is the socket buffer of this test's pipe and a little framing slack.
    let bound = PEER_UPLOAD_PIPELINE_WATERMARK_BYTES
        .saturating_add(u64::from(BLOCK))
        .saturating_add(u64::try_from(pipe_capacity).unwrap_or(0))
        .saturating_add(16 * 1024);
    assert!(
        peak_queued <= bound,
        "peak queued outbound bytes {peak_queued} exceeds the watermark-derived bound {bound}"
    );
    assert!(
        bound < u64::try_from(MAX_PEER_OUTBOUND_BUFFER_BYTES).unwrap_or(0),
        "the pull-based bound must sit well under the hard outbound cap"
    );

    let (sd_tx, sd_rx) = tokio::sync::oneshot::channel();
    let _ = shard_tx.send(ShardCmd::Shutdown { reply: sd_tx }).await;
    let _ = sd_rx.await;
    let _ = shard_handle.await;
}

struct PeerLoop {
    tx: tokio::sync::mpsc::Sender<PeerTxCmd>,
    inbound_rx: tokio::sync::mpsc::Receiver<PeerInboundMsg>,
    remote: PipeRemote,
    clock: SimClock,
    task: tokio::task::JoinHandle<()>,
}

/// Runs a real peer I/O task over an in-memory pipe whose remote end the test controls.
fn spawn_peer_loop(pipe_capacity: usize, max_write: usize) -> PeerLoop {
    let clock = SimClock::new();
    let clock_dyn: Arc<dyn Clock> = Arc::new(clock.clone());
    let total = usize::try_from(PIPELINE)
        .unwrap_or(0)
        .saturating_mul(16_384);
    let (meta, _) = build_v1_torrent("loop.bin", BLOCK, &[("loop.bin", 13, total)], &[]);
    let driver = handshaken_inbound_driver(
        meta.info_hashes.primary_v1_or_truncated(),
        PIPELINE,
        BLOCK,
        u64::try_from(total).unwrap_or(0),
    );
    let (stream, remote) = pipe(pipe_capacity, max_write);
    let (tx, tx_rx) = tokio::sync::mpsc::channel::<PeerTxCmd>(256);
    let (inbound_tx, inbound_rx) = tokio::sync::mpsc::channel::<PeerInboundMsg>(1_024);
    let permit = ConnectionLimiter::new(8, 8)
        .try_acquire_connection()
        .unwrap_or_else(|| panic!("permit"));
    let task = tokio::spawn(run_bound_peer_loop_with_services(
        BoundPeerContext {
            torrent: TorrentId(62),
            generation: 1,
            peer_key: PeerKey(1),
            addr: SocketAddr::from(([198, 51, 100, 77], 51_413)),
            transport_kind: PeerTransportKind::Tcp,
        },
        PeerStream::Tcp(Box::new(stream)),
        driver,
        tx_rx,
        inbound_tx,
        clock_dyn,
        permit,
        None,
        None,
    ));
    PeerLoop {
        tx,
        inbound_rx,
        remote,
        clock,
        task,
    }
}

impl PeerLoop {
    async fn queue_blocks(&self, count: u32) {
        for index in 0..count {
            self.tx
                .send(PeerTxCmd::SendMessage(PeerMessage::Piece {
                    index,
                    begin: 0,
                    data: vec![0x5A; 16_384],
                }))
                .await
                .unwrap_or_else(|e| panic!("peer task went away: {e}"));
        }
    }

    /// Drains pending shard-bound messages; returns the disconnect reason if one arrived and the
    /// flushed payload bytes reported so far.
    fn drain(&mut self) -> (Option<Option<String>>, u64) {
        let mut disconnect = None;
        let mut flushed = 0_u64;
        while let Ok(msg) = self.inbound_rx.try_recv() {
            match msg {
                PeerInboundMsg::Disconnected { reason, .. } => disconnect = Some(reason),
                PeerInboundMsg::UploadFlushed { payload_bytes, .. } => {
                    flushed = flushed.saturating_add(payload_bytes);
                }
                PeerInboundMsg::WireEvents { .. } => {}
            }
        }
        (disconnect, flushed)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hard_outbound_cap_holds_a_full_reqq_250_pipeline_of_replies() {
    // The peer reads nothing while all 250 replies are queued: the whole pipeline has to fit
    // under the hard cap (it used to be 1 MiB, which disconnected exactly this peer).
    let mut peer = spawn_peer_loop(64 * 1024, 32 * 1024);
    peer.queue_blocks(PIPELINE).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let (disconnect, mut flushed) = peer.drain();
    assert_eq!(
        disconnect, None,
        "queueing 250 replies disconnected the peer"
    );
    assert!(!peer.remote.is_closed());

    // Once the peer reads, every reply is delivered and each one is credited back exactly once.
    let payload = u64::from(PIPELINE).saturating_mul(u64::from(BLOCK));
    let mut reader = WireReader::new(false);
    let mut got = 0_u32;
    for _ in 0..4_000 {
        for msg in reader.pull(&peer.remote, 64 * 1024) {
            if matches!(msg, PeerMessage::Piece { .. }) {
                got = got.saturating_add(1);
            }
        }
        let (disconnect, more) = peer.drain();
        assert_eq!(disconnect, None);
        flushed = flushed.saturating_add(more);
        if got == PIPELINE && flushed == payload {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(got, PIPELINE, "all queued replies must be written");
    assert_eq!(
        flushed, payload,
        "flushed payload credit must match what was written"
    );

    let _ = peer.tx.send(PeerTxCmd::Close).await;
    let _ = peer.task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn never_reading_peer_is_disconnected_by_the_write_stall_timeout() {
    let mut peer = spawn_peer_loop(32 * 1024, 16 * 1024);
    peer.queue_blocks(8).await;
    // Let the loop fill the peer's socket buffer; after that no write can make progress.
    let mut stalled_at = 0_u64;
    for _ in 0..200 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        let written = peer.remote.total_written();
        if written >= 32 * 1024 && written == stalled_at {
            break;
        }
        stalled_at = written;
    }
    assert_eq!(peer.remote.total_written(), 32 * 1024);

    // Just short of the timeout the connection is still up...
    peer.clock
        .advance_ms(PEER_WRITE_STALL_TIMEOUT_MS.saturating_sub(1_000));
    tokio::time::sleep(Duration::from_millis(150)).await;
    let (disconnect, _) = peer.drain();
    assert_eq!(
        disconnect, None,
        "disconnected before the write-stall timeout"
    );
    assert!(!peer.remote.is_closed());

    // ...and once it expires the stalled peer is dropped.
    peer.clock.advance_ms(2_000);
    let mut reason = None;
    for _ in 0..400 {
        if let (Some(r), _) = peer.drain() {
            reason = Some(r);
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let reason = reason
        .unwrap_or_else(|| panic!("a peer that never reads must be disconnected"))
        .unwrap_or_default();
    assert!(
        reason.contains("write stall"),
        "unexpected disconnect reason: {reason}"
    );
    let _ = peer.task.await;
    assert!(peer.remote.is_closed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exhausted_write_slabs_never_stalls_outbound_writes_or_control_reads() {
    use bt_core::shard::SwarmDisk;
    use bt_wire::PeerWireCodec;

    let harness = SimNetHarness::new(0x5219_0001);
    let clock = harness.clock();
    let clock_dyn: Arc<dyn Clock> = Arc::new(clock.clone());
    harness.add_interface("a", vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))]);
    harness.add_interface("b", vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11))]);

    let ta = harness.transport(clearnet_policy(), "a", empty_tls());
    let tb = harness.transport(clearnet_policy(), "b", empty_tls());
    let mut listener = ta
        .listen_tcp(0)
        .await
        .unwrap_or_else(|e| panic!("listen failed: {e}"));
    let listen_addr = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("local_addr failed: {e}"));

    let accept_fut = listener.accept();
    let connect_fut = tb.connect_tcp(bt_net::TargetEndpoint::SocketAddr(listen_addr));
    tokio::pin!(accept_fut);
    tokio::pin!(connect_fut);
    let mut accepted_opt = None;
    let mut remote_opt = None;
    for _ in 0..100 {
        tokio::select! {
            biased;
            res = &mut accept_fut, if accepted_opt.is_none() => {
                accepted_opt = Some(res.unwrap_or_else(|e| panic!("accept failed: {e}")));
            }
            res = &mut connect_fut, if remote_opt.is_none() => {
                remote_opt = Some(res.unwrap_or_else(|e| panic!("connect failed: {e}")));
            }
            () = tokio::time::sleep(Duration::from_millis(1)) => {}
        }
        harness.deliver_due_now();
        if accepted_opt.is_some() && remote_opt.is_some() {
            break;
        }
    }
    let accepted = accepted_opt.unwrap_or_else(|| panic!("accept did not complete"));
    let mut remote = remote_opt.unwrap_or_else(|| panic!("connect did not complete"));

    let total = usize::try_from(PIPELINE)
        .unwrap_or(0)
        .saturating_mul(16_384);
    let (meta, _) = build_v1_torrent("h1.bin", BLOCK, &[("h1.bin", 19, total)], &[]);
    let (disk, _backend) = create_sim_disk_engine(Arc::clone(&clock_dyn), "/sim/h1", &[], 0x4831);
    let disk_trait: Arc<dyn SwarmDisk> = disk;

    // Exhaust the entire write-slab pool while holding every allocated block.
    let mut held_slabs = Vec::new();
    while let Some(slab) = disk_trait.try_allocate_write_slab() {
        held_slabs.push(slab);
    }
    assert!(
        !held_slabs.is_empty(),
        "BtDiskEngine must expose non-empty slab pool"
    );
    assert!(disk_trait.try_allocate_write_slab().is_none());

    let mut codec = StandardWireCodec::new(bt_wire::DEFAULT_MAX_FRAME_SIZE);
    let mut unchoke_bytes = Vec::new();
    codec
        .encode(&PeerMessage::Unchoke, &mut unchoke_bytes)
        .unwrap_or_else(|e| panic!("encode unchoke: {e}"));

    let mut driver = handshaken_inbound_driver(
        meta.info_hashes.primary_v1_or_truncated(),
        PIPELINE,
        BLOCK,
        u64::try_from(total).unwrap_or(0),
    );
    let _ = driver
        .on_bytes(&unchoke_bytes, 1_002)
        .unwrap_or_else(|e| panic!("unchoke failed: {e}"));
    let _ = driver.take_outbound();

    let (tx, tx_rx) = tokio::sync::mpsc::channel::<PeerTxCmd>(64);
    let (inbound_tx, mut inbound_rx) = tokio::sync::mpsc::channel::<PeerInboundMsg>(256);
    let permit = ConnectionLimiter::new(8, 8)
        .try_acquire_connection()
        .unwrap_or_else(|| panic!("permit"));
    let peer_task = tokio::spawn(run_bound_peer_loop_with_services(
        BoundPeerContext {
            torrent: TorrentId(63),
            generation: 1,
            peer_key: PeerKey(1),
            addr: SocketAddr::from(([198, 51, 100, 11], 51_413)),
            transport_kind: PeerTransportKind::Tcp,
        },
        PeerStream::Tcp(accepted.0),
        driver,
        tx_rx,
        inbound_tx,
        clock_dyn,
        permit,
        Some(disk_trait),
        None,
    ));

    // Queue 1 outbound request (so `has_outbound_requests() == true`) AND 4 outbound Piece replies.
    tx.send(PeerTxCmd::QueueRequest {
        index: 0,
        begin: 0,
        length: BLOCK,
    })
    .await
    .unwrap_or_else(|e| panic!("QueueRequest send failed: {e}"));
    for idx in 0..4_u32 {
        tx.send(PeerTxCmd::SendMessage(PeerMessage::Piece {
            index: idx,
            begin: 0,
            data: vec![0x3C_u8; usize::try_from(BLOCK).unwrap_or(16_384)],
        }))
        .await
        .unwrap_or_else(|e| panic!("Piece send failed: {e}"));
    }

    let mut remote_ring = WireRingBuffer::with_max_frame_size(bt_wire::DEFAULT_MAX_FRAME_SIZE);
    let mut remote_buf = vec![0_u8; 64 * 1024];
    let mut received_pieces = 0_usize;
    let mut received_requests = 0_usize;
    let mut ctrl_sent = false;
    let mut saw_choke = false;
    let mut saw_disconnect = false;

    for _ in 0..300 {
        if received_requests >= 1 && !ctrl_sent {
            let mut ctrl_bytes = Vec::new();
            codec
                .encode(&PeerMessage::Choke, &mut ctrl_bytes)
                .unwrap_or_else(|e| panic!("encode choke: {e}"));
            codec
                .encode(&PeerMessage::KeepAlive, &mut ctrl_bytes)
                .unwrap_or_else(|e| panic!("encode keepalive: {e}"));
            let mut ctrl_pos = 0_usize;
            while ctrl_pos < ctrl_bytes.len() {
                let n = remote
                    .write(ctrl_bytes.get(ctrl_pos..).unwrap_or(&[]))
                    .await
                    .unwrap_or_else(|e| panic!("remote write failed: {e}"));
                ctrl_pos = ctrl_pos.saturating_add(n);
                harness.deliver_due_now();
            }
            ctrl_sent = true;
        }
        while let Ok(msg) = inbound_rx.try_recv() {
            match msg {
                PeerInboundMsg::WireEvents { events, .. } => {
                    if events.iter().any(|e| matches!(e, PeerWireEvent::Choke)) {
                        saw_choke = true;
                    }
                }
                PeerInboundMsg::Disconnected { .. } => {
                    saw_disconnect = true;
                }
                PeerInboundMsg::UploadFlushed { .. } => {}
            }
        }
        tokio::select! {
            biased;
            res = remote.read(&mut remote_buf) => {
                if let Ok(n) = res && n > 0 {
                    let mut frames = Vec::new();
                    remote_ring
                        .feed_and_decode(remote_buf.get(..n).unwrap_or(&[]), &mut codec, &mut frames)
                        .unwrap_or_else(|e| panic!("decode failed: {e}"));
                    for f in frames {
                        match f {
                            PeerMessage::Request { .. } => {
                                received_requests = received_requests.saturating_add(1);
                            }
                            PeerMessage::Piece { .. } => {
                                received_pieces = received_pieces.saturating_add(1);
                            }
                            _ => {}
                        }
                    }
                }
            }
            () = tokio::time::sleep(Duration::from_millis(2)) => {}
        }
        harness.deliver_due_now();
        if received_pieces >= 4 && saw_choke {
            break;
        }
    }
    assert_eq!(
        received_pieces, 4,
        "outbound Piece replies must flush even when write slabs are exhausted"
    );
    assert!(
        saw_choke,
        "inbound Choke/KeepAlive must still be read while write slabs are exhausted"
    );

    // Advance virtual clock past PEER_WRITE_STALL_TIMEOUT_MS; peer must stay connected.
    for _ in 0..8 {
        clock.advance_ms(5_000);
        harness.deliver_due_now();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    while let Ok(msg) = inbound_rx.try_recv() {
        if matches!(msg, PeerInboundMsg::Disconnected { .. }) {
            saw_disconnect = true;
        }
    }
    assert!(
        !saw_disconnect,
        "exhausted write slabs must not trigger 30s write-stall disconnect"
    );

    drop(held_slabs);
    let _ = tx.send(PeerTxCmd::Close).await;
    let _ = peer_task.await;
}
