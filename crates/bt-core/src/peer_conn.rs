//! Symmetric connection/half-open limiters, pre/post-metadata `PeerWireDriver`,
//! and unified bounded TCP+MSE / uTP peer I/O tasks (`bt-core`).

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bt_disk::PooledBlock;
use bt_metainfo::{InfoHashV1, PeerId, TorrentId};
use bt_net::{NetError, TransportReadHalf, TransportStream, TransportWriteHalf};
use bt_sim::Clock;
use bt_utp::{UtpActorHandle, UtpConnId, UtpError};
use bt_wire::codec::{DEFAULT_MAX_EXTENDED_SIZE, DecodedWireFrame};
use bt_wire::mse::MseReq2Resolver;
use bt_wire::{
    Bep10Registry, DEFAULT_ALLOWED_FAST_SET_SIZE, DEFAULT_HANDSHAKE_TIMEOUT_MS,
    DEFAULT_MAX_BLOCK_SIZE, DEFAULT_MAX_FRAME_SIZE, DEFAULT_MAX_METADATA_SIZE,
    DEFAULT_PEER_TIMEOUT_MS, DontHaveMsg, EXT_LT_DONTHAVE, EXT_UPLOAD_ONLY, EXT_UT_HOLEPUNCH,
    EXT_UT_METADATA, EXT_UT_PEX, ExtendedHandshake, HolepunchMsg, MseInitiator, MsePolicy,
    MseResponder, MseSessionMode, MseStepOutcome, PeerBitfield, PeerHandshake, PeerMessage,
    PeerWireCodec, PeerWireEvent, PexConfig, PexRateLimiter, StandardWireCodec, UploadOnlyMsg,
    UtMetadataMsg, UtPexMsg, WireConfig, WireError, WireRingBuffer, allowed_fast_for_peer,
};
use tokio::sync::mpsc;

use crate::peer_table::PeerKey;
use crate::rate_limit::PeerRateLimiter;
use crate::shard::SwarmDisk;

/// Bounded per-peer outbound command channel capacity.
pub const PEER_TX_CHANNEL_CAP: usize = 512;
/// Bounded uTP receive forwarding queue capacity.
pub const UTP_RX_FORWARD_CAP: usize = 64;
/// Default maximum allowed choked non-allowed-fast requests before disconnect.
pub const MAX_CHOKED_VIOLATIONS: u32 = 16;
/// Maximum recently cancelled `(piece, begin, length)` entries tolerated as late in-flight blocks.
pub const MAX_RECENTLY_CANCELLED: usize = 256;
/// Last-resort bound on buffered outbound wire bytes per peer (`8 MiB`).
///
/// Upload flow control is pull-based (see [`PEER_UPLOAD_PIPELINE_WATERMARK_BYTES`]), so this cap is
/// not what keeps a slow reader in check any more: it only bounds memory if that accounting were
/// ever wrong. It must stay above a full advertised request queue (`reqq = 250` blocks of 16 KiB
/// plus framing is about 4.1 MiB) so a peer that pipelines everything we allow is never
/// disconnected for it. A peer that does not read at all is removed by
/// [`PEER_WRITE_STALL_TIMEOUT_MS`], not by this limit.
pub const MAX_PEER_OUTBOUND_BUFFER_BYTES: usize = 8 * 1024 * 1024;
/// Per-peer upload pipeline watermark (`512 KiB` of `Piece` payload).
///
/// The swarm stops issuing disk reads for a peer once this many payload bytes are in flight for it
/// (being read, queued to the peer task, or sitting in its outbound buffer) and resumes as the
/// peer task reports them written to the transport ([`PeerInboundMsg::UploadFlushed`]). Requests
/// received meanwhile stay pending in the swarm; nothing is dropped or rejected for being early.
pub const PEER_UPLOAD_PIPELINE_WATERMARK_BYTES: u64 = 512 * 1024;
/// Write-stall disconnect timeout when queued outbound bytes fail to advance (`30 s`).
pub const PEER_WRITE_STALL_TIMEOUT_MS: u64 = 30_000;
/// Maximum number of write slabs preallocated per peer loop iteration (`4 * 16 KiB = 64 KiB`).
const MAX_PREALLOCATED_SLABS: usize = 4;
/// Interval between non-blocking write-slab retries while download reads are backpressured (`25 ms`).
const SLAB_RETRY_INTERVAL_MS: u64 = 25;
/// Maximum number of `tx_rx` control/upload commands drained per wakeup.
const MAX_TX_CMD_BATCH: usize = 64;

/// Decoded block payload backed directly by a disk [`PooledBlock`] slab when available.
#[derive(Clone, Debug)]
pub enum BlockPayload {
    Slab { block: Arc<PooledBlock>, len: u32 },
    Owned(Vec<u8>),
}

impl BlockPayload {
    /// Returns the valid byte length of this block payload.
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::Slab { len, .. } => usize::try_from(*len).unwrap_or(0),
            Self::Owned(v) => v.len(),
        }
    }

    /// Returns `true` if this block payload has length zero.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Borrows the valid payload bytes as a slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Slab { block, len } => {
                let n = usize::try_from(*len).unwrap_or(0);
                block.as_slice().get(..n).unwrap_or(&[])
            }
            Self::Owned(v) => v.as_slice(),
        }
    }
}

/// Validated `Piece` block decoded directly from the peer wire loop.
#[derive(Clone, Debug)]
pub struct ReceivedBlock {
    pub index: u32,
    pub begin: u32,
    pub payload: BlockPayload,
}

/// Peer transport protocol kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerTransportKind {
    Tcp,
    Utp,
}

/// Symmetric global connection and half-open handshake limiter (enforced on both
/// inbound accepts and outbound dials across TCP and uTP).
#[derive(Debug)]
pub struct ConnectionLimiter {
    max_connections: usize,
    max_half_open: usize,
    active_connections: AtomicUsize,
    half_open: AtomicUsize,
}

impl ConnectionLimiter {
    /// Creates a new global connection & half-open limiter.
    #[must_use]
    pub fn new(max_connections: usize, max_half_open: usize) -> Arc<Self> {
        Arc::new(Self {
            max_connections: max_connections.max(1),
            max_half_open: max_half_open.max(1),
            active_connections: AtomicUsize::new(0),
            half_open: AtomicUsize::new(0),
        })
    }

    /// Current active connections across all torrents and transports.
    #[must_use]
    pub fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::Acquire)
    }

    /// Current in-flight half-open dials/handshakes.
    #[must_use]
    pub fn half_open(&self) -> usize {
        self.half_open.load(Ordering::Acquire)
    }

    /// Remaining global half-open dial slots currently available.
    #[must_use]
    pub fn available_half_open(&self) -> usize {
        self.max_half_open.saturating_sub(self.half_open())
    }

    /// Remaining global active connection slots currently available.
    #[must_use]
    pub fn available_connections(&self) -> usize {
        self.max_connections
            .saturating_sub(self.active_connections())
    }

    /// Atomically reserves a global active connection slot.
    pub fn try_acquire_connection(self: &Arc<Self>) -> Option<ConnectionPermit> {
        let mut cur = self.active_connections.load(Ordering::Acquire);
        loop {
            if cur >= self.max_connections {
                return None;
            }
            match self.active_connections.compare_exchange_weak(
                cur,
                cur.saturating_add(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(ConnectionPermit {
                        limiter: Arc::clone(self),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Atomically reserves a global half-open handshake/connect slot.
    pub fn try_acquire_half_open(self: &Arc<Self>) -> Option<HalfOpenPermit> {
        let mut cur = self.half_open.load(Ordering::Acquire);
        loop {
            if cur >= self.max_half_open {
                return None;
            }
            match self.half_open.compare_exchange_weak(
                cur,
                cur.saturating_add(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(HalfOpenPermit {
                        limiter: Arc::clone(self),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

/// RAII active-connection permit releasing the global slot on drop.
#[derive(Debug)]
pub struct ConnectionPermit {
    limiter: Arc<ConnectionLimiter>,
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.limiter
            .active_connections
            .fetch_sub(1, Ordering::AcqRel);
    }
}

/// RAII half-open permit releasing the global slot on drop.
#[derive(Debug)]
pub struct HalfOpenPermit {
    limiter: Arc<ConnectionLimiter>,
}

impl Drop for HalfOpenPermit {
    fn drop(&mut self) {
        self.limiter.half_open.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Configuration for [`PeerWireDriver`].
#[derive(Clone, Debug)]
pub struct PeerDriverConfig {
    pub mse_policy: MsePolicy,
    pub metadata_known: bool,
    pub num_pieces: u32,
    pub piece_length: u32,
    pub total_length: u64,
    pub is_private: bool,
    pub max_frame_size: u32,
    pub max_block_size: u32,
    pub max_metadata_size: u32,
    pub max_inbound_requests: usize,
    pub allowed_fast_set_size: usize,
    pub handshake_timeout_ms: u64,
    pub peer_timeout_ms: u64,
    pub pex_config: PexConfig,
    pub allow_local_holepunch: bool,
}

impl Default for PeerDriverConfig {
    fn default() -> Self {
        Self {
            mse_policy: MsePolicy::Preferred,
            metadata_known: false,
            num_pieces: 0,
            piece_length: DEFAULT_MAX_BLOCK_SIZE,
            total_length: 0,
            is_private: false,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            max_block_size: DEFAULT_MAX_BLOCK_SIZE,
            max_metadata_size: DEFAULT_MAX_METADATA_SIZE,
            max_inbound_requests: 250,
            allowed_fast_set_size: DEFAULT_ALLOWED_FAST_SET_SIZE,
            handshake_timeout_ms: DEFAULT_HANDSHAKE_TIMEOUT_MS,
            peer_timeout_ms: DEFAULT_PEER_TIMEOUT_MS,
            pex_config: PexConfig::default(),
            allow_local_holepunch: false,
        }
    }
}

#[derive(Clone, Debug)]
enum TransportHandshake {
    Initiator(MseInitiator),
    Responder(MseResponder),
    Ready(MseSessionMode),
}

#[derive(Clone, Debug)]
enum DeferredBitfield {
    Raw(Vec<u8>),
    HaveAll,
    HaveNone,
}

/// Pre-metadata and post-metadata sans-I/O peer wire protocol driver.
///
/// Handles MSE/PE (`Initiator` / `Responder`), BEP 3/6/9/10/11/21/52/54/55,
/// pre-metadata `Bitfield` buffering (so magnets never reject valid bitfields before
/// metadata arrives), and immediate runtime transition to `private=1` (BEP 27).
#[derive(Clone, Debug)]
pub struct PeerWireDriver {
    config: PeerDriverConfig,
    peer_ip: IpAddr,
    local_handshake: PeerHandshake,
    expected_info_hash: Option<InfoHashV1>,
    local_handshake_sent: bool,
    transport: TransportHandshake,
    remote_handshake: Option<PeerHandshake>,
    codec: StandardWireCodec,
    rx_ring: WireRingBuffer,
    tx_queue: Vec<u8>,
    peer_bitfield: PeerBitfield,
    deferred_bitfield: Option<DeferredBitfield>,
    deferred_haves: Vec<u32>,
    saw_initial_bitfield: bool,
    saw_any_have: bool,
    am_choking: bool,
    am_interested: bool,
    peer_choking: bool,
    peer_interested: bool,
    local_allowed_fast: HashSet<u32>,
    remote_allowed_fast: HashSet<u32>,
    outbound_requests: BTreeSet<(u32, u32, u32)>,
    recently_cancelled: VecDeque<(u32, u32, u32)>,
    inbound_requests: BTreeSet<(u32, u32, u32)>,
    choked_violations: u32,
    bep10: Bep10Registry,
    pex_limiter: PexRateLimiter,
    connected_at_ms: u64,
    last_message_at_ms: u64,
}

impl PeerWireDriver {
    /// Creates an outbound peer driver (immediately queuing MSE or plaintext handshake).
    pub fn new_outbound(
        peer_ip: IpAddr,
        local_handshake: PeerHandshake,
        config: PeerDriverConfig,
        now_ms: u64,
    ) -> Result<Self, WireError> {
        let mut hs_bytes = Vec::with_capacity(bt_wire::HANDSHAKE_LEN);
        local_handshake.encode(&mut hs_bytes);
        let init = MseInitiator::new(config.mse_policy, local_handshake.info_hash, hs_bytes)?;
        let expected = Some(local_handshake.info_hash);
        Ok(Self::build(
            peer_ip,
            local_handshake,
            expected,
            true,
            config,
            TransportHandshake::Initiator(init),
            now_ms,
        ))
    }

    /// Creates an inbound peer driver supporting multi-torrent MSE `SKEY` demux and plaintext fallback.
    pub fn new_inbound(
        peer_ip: IpAddr,
        local_handshake: PeerHandshake,
        allowed_hashes: &[InfoHashV1],
        expected_info_hash: Option<InfoHashV1>,
        config: PeerDriverConfig,
        now_ms: u64,
    ) -> Result<Self, WireError> {
        let resp = MseResponder::new(config.mse_policy, allowed_hashes)?;
        Ok(Self::build(
            peer_ip,
            local_handshake,
            expected_info_hash,
            false,
            config,
            TransportHandshake::Responder(resp),
            now_ms,
        ))
    }

    /// Creates an inbound peer driver using an $O(1)$ [`MseReq2Resolver`] callback instead of
    /// copying and hashing every info-hash in the session (for 10,000-torrent scale).
    pub fn new_inbound_with_resolver(
        peer_ip: IpAddr,
        local_handshake: PeerHandshake,
        resolver: MseReq2Resolver,
        expected_info_hash: Option<InfoHashV1>,
        config: PeerDriverConfig,
        now_ms: u64,
    ) -> Result<Self, WireError> {
        let resp = MseResponder::new_with_resolver(config.mse_policy, resolver)?;
        Ok(Self::build(
            peer_ip,
            local_handshake,
            expected_info_hash,
            false,
            config,
            TransportHandshake::Responder(resp),
            now_ms,
        ))
    }

    fn build(
        peer_ip: IpAddr,
        local_handshake: PeerHandshake,
        expected_info_hash: Option<InfoHashV1>,
        local_handshake_sent: bool,
        config: PeerDriverConfig,
        mut transport: TransportHandshake,
        now_ms: u64,
    ) -> Self {
        let mut tx_queue = Vec::new();
        if let TransportHandshake::Initiator(ref mut init) = transport {
            tx_queue.extend_from_slice(&init.take_outbound());
        }
        let codec = if config.metadata_known {
            StandardWireCodec::for_torrent_geometry(
                config.num_pieces,
                config.max_block_size,
                DEFAULT_MAX_EXTENDED_SIZE,
            )
        } else {
            StandardWireCodec::with_config(WireConfig {
                max_frame_size: config.max_frame_size,
                expected_bitfield_len: None,
                max_piece_data_size: Some(config.max_block_size),
            })
        };
        let rx_ring = WireRingBuffer::with_max_frame_size(codec.config().max_frame_size);
        let bep10 = Bep10Registry::with_standard_defaults(config.is_private);
        let pex_limiter = PexRateLimiter::new(config.pex_config);
        let peer_bitfield = PeerBitfield::empty(if config.metadata_known {
            config.num_pieces
        } else {
            0
        });

        Self {
            config,
            peer_ip,
            local_handshake,
            expected_info_hash,
            local_handshake_sent,
            transport,
            remote_handshake: None,
            codec,
            rx_ring,
            tx_queue,
            peer_bitfield,
            deferred_bitfield: None,
            deferred_haves: Vec::new(),
            saw_initial_bitfield: false,
            saw_any_have: false,
            am_choking: true,
            am_interested: false,
            peer_choking: true,
            peer_interested: false,
            local_allowed_fast: HashSet::new(),
            remote_allowed_fast: HashSet::new(),
            outbound_requests: BTreeSet::new(),
            recently_cancelled: VecDeque::new(),
            inbound_requests: BTreeSet::new(),
            choked_violations: 0,
            bep10,
            pex_limiter,
            connected_at_ms: now_ms,
            last_message_at_ms: now_ms,
        }
    }

    /// Sets the resolved torrent handshake for an inbound plaintext peer once `HandshakeCompleted`
    /// identifies the target torrent, sending our `local_handshake` if not yet sent.
    pub fn bind_inbound_torrent(
        &mut self,
        local_handshake: PeerHandshake,
        num_pieces: u32,
        piece_length: u32,
        total_length: u64,
        is_private: bool,
        metadata_known: bool,
    ) -> Result<(), WireError> {
        if self
            .remote_handshake
            .is_some_and(|r| r.peer_id == local_handshake.peer_id)
        {
            return Err(WireError::ProtocolViolation(
                "self-connection rejected".to_owned(),
            ));
        }
        self.local_handshake = local_handshake;
        self.expected_info_hash = Some(local_handshake.info_hash);
        if !self.local_handshake_sent
            && let TransportHandshake::Ready(ref mut mode) = self.transport
        {
            let mut hs_bytes = Vec::with_capacity(bt_wire::HANDSHAKE_LEN);
            self.local_handshake.encode(&mut hs_bytes);
            mode.encrypt(&mut hs_bytes);
            self.tx_queue.extend_from_slice(&hs_bytes);
            self.local_handshake_sent = true;
        }
        if metadata_known {
            self.on_metadata_known(num_pieces, piece_length, total_length, is_private)?;
        } else if is_private && !self.config.is_private {
            self.config.is_private = true;
            let _ = self.bep10.set_local(EXT_UT_PEX, 0);
            let _ = self.bep10.set_local(EXT_UT_HOLEPUNCH, 0);
        }
        Ok(())
    }

    /// Transitions a pre-metadata magnet peer into full metadata mode, validating any buffered
    /// `Bitfield` / `Have` state and enforcing immediate `private=1` PEX teardown (BEP 27).
    pub fn on_metadata_known(
        &mut self,
        num_pieces: u32,
        piece_length: u32,
        total_length: u64,
        is_private: bool,
    ) -> Result<(), WireError> {
        let was_private = self.config.is_private;
        self.config.metadata_known = true;
        self.config.num_pieces = num_pieces;
        self.config.piece_length = piece_length;
        self.config.total_length = total_length;
        self.config.is_private = is_private;

        self.codec = StandardWireCodec::for_torrent_geometry(
            num_pieces,
            self.config.max_block_size,
            DEFAULT_MAX_EXTENDED_SIZE,
        );
        let new_max_cap = usize::try_from(self.codec.config().max_frame_size)
            .unwrap_or(usize::MAX.saturating_sub(4))
            .saturating_add(4);
        if new_max_cap < self.rx_ring.max_capacity() {
            let mut tightened =
                WireRingBuffer::with_max_frame_size(self.codec.config().max_frame_size);
            if !self.rx_ring.is_empty() {
                let rem = self.rx_ring.make_contiguous();
                tightened.push_slice(rem)?;
            }
            self.rx_ring = tightened;
        }

        if is_private && !was_private {
            let _ = self.bep10.set_local(EXT_UT_PEX, 0);
            let _ = self.bep10.set_local(EXT_UT_HOLEPUNCH, 0);
        }

        if let Some(def) = self.deferred_bitfield.take() {
            self.peer_bitfield = match def {
                DeferredBitfield::Raw(bytes) => PeerBitfield::from_wire(num_pieces, &bytes)?,
                DeferredBitfield::HaveAll => PeerBitfield::full(num_pieces),
                DeferredBitfield::HaveNone => PeerBitfield::empty(num_pieces),
            };
        } else {
            self.peer_bitfield = PeerBitfield::empty(num_pieces);
        }

        for piece in std::mem::take(&mut self.deferred_haves) {
            let _ = self.peer_bitfield.set_have(piece)?;
        }

        Ok(())
    }

    /// Drains all outbound encrypted/plaintext bytes ready for transport transmission.
    pub fn take_outbound(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.tx_queue)
    }

    /// Returns `true` if MSE stream obfuscation is active.
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        matches!(
            self.transport,
            TransportHandshake::Ready(MseSessionMode::Encrypted(_))
        )
    }

    /// Returns `true` if this connection initiated or negotiated MSE encryption.
    #[must_use]
    pub const fn mse_attempted(&self) -> bool {
        matches!(
            self.transport,
            TransportHandshake::Initiator(_)
                | TransportHandshake::Ready(MseSessionMode::Encrypted(_))
        )
    }

    /// Returns `true` if the BitTorrent handshake has completed.
    #[must_use]
    pub const fn is_handshake_complete(&self) -> bool {
        self.remote_handshake.is_some()
    }

    /// Returns `true` if peer is currently choking us.
    #[must_use]
    pub const fn peer_choking(&self) -> bool {
        self.peer_choking
    }

    /// Returns `true` if we are choking the peer.
    #[must_use]
    pub const fn am_choking(&self) -> bool {
        self.am_choking
    }

    /// Returns `true` if the peer is interested in us.
    #[must_use]
    pub const fn peer_interested(&self) -> bool {
        self.peer_interested
    }

    /// Returns `true` if we are interested in the peer.
    #[must_use]
    pub const fn am_interested(&self) -> bool {
        self.am_interested
    }

    /// Returns peer's negotiated bitfield.
    #[must_use]
    pub const fn peer_bitfield(&self) -> &PeerBitfield {
        &self.peer_bitfield
    }

    /// Returns active BEP 10 extension registry.
    #[must_use]
    pub const fn bep10(&self) -> &Bep10Registry {
        &self.bep10
    }

    /// Returns remote allowed-fast piece set.
    #[must_use]
    pub const fn remote_allowed_fast(&self) -> &HashSet<u32> {
        &self.remote_allowed_fast
    }

    /// Returns `true` if at least one outbound block request is currently awaiting a `Piece`.
    #[must_use]
    pub fn has_outbound_requests(&self) -> bool {
        !self.outbound_requests.is_empty()
    }

    /// Returns remote peer handshake if received.
    #[must_use]
    pub const fn remote_handshake(&self) -> Option<&PeerHandshake> {
        self.remote_handshake.as_ref()
    }

    /// Encodes and encrypts an outbound [`PeerMessage`].
    pub fn send_message(&mut self, msg: &PeerMessage) -> Result<(), WireError> {
        match msg {
            PeerMessage::Piece { index, begin, data } => {
                if let Ok(len) = u32::try_from(data.len()) {
                    self.inbound_requests.remove(&(*index, *begin, len));
                }
            }
            PeerMessage::RejectRequest {
                index,
                begin,
                length,
            } => {
                self.inbound_requests.remove(&(*index, *begin, *length));
            }
            _ => {}
        }
        let TransportHandshake::Ready(ref mut mode) = self.transport else {
            return Err(WireError::MalformedHandshake);
        };
        let mut encoded = Vec::new();
        self.codec.encode(msg, &mut encoded)?;
        mode.encrypt(&mut encoded);
        self.tx_queue.extend_from_slice(&encoded);
        Ok(())
    }

    /// Sends our BEP 10 extended handshake (including `metadata_size` if seeding metadata).
    pub fn send_extended_handshake(
        &mut self,
        metadata_size: Option<u32>,
        listen_port: Option<u16>,
        client_version: Option<String>,
        upload_only: Option<bool>,
    ) -> Result<(), WireError> {
        if !self
            .remote_handshake
            .as_ref()
            .is_some_and(|hs| self.local_handshake.supports_extended() && hs.supports_extended())
        {
            return Ok(());
        }
        let mut m = self.bep10.local_m_map();
        if self.config.is_private {
            m.insert(EXT_UT_PEX.to_owned(), 0);
        }
        let hs = ExtendedHandshake {
            m,
            v: client_version,
            p: listen_port,
            yourip: None,
            ipv4: None,
            ipv6: None,
            reqq: Some(250),
            metadata_size,
            upload_only,
            prefers_encryption: None,
        };
        self.send_message(&PeerMessage::Extended {
            id: 0,
            payload: hs.encode(),
        })
    }

    /// Sends a BEP 9 `ut_metadata` message if negotiated with the remote peer.
    pub fn send_ut_metadata(&mut self, msg: &UtMetadataMsg) -> Result<(), WireError> {
        let Some(remote_id) = self.bep10.remote_id(EXT_UT_METADATA) else {
            return Err(WireError::ProtocolViolation(
                "remote peer does not support ut_metadata".to_owned(),
            ));
        };
        self.send_message(&PeerMessage::Extended {
            id: remote_id,
            payload: msg.encode(),
        })
    }

    /// Sends a BEP 11 `ut_pex` message if public and negotiated.
    pub fn send_ut_pex(&mut self, msg: &UtPexMsg) -> Result<(), WireError> {
        if self.config.is_private {
            return Err(WireError::ProtocolViolation(
                "ut_pex forbidden on private=1 torrent".to_owned(),
            ));
        }
        let Some(remote_id) = self.bep10.remote_id(EXT_UT_PEX) else {
            return Ok(());
        };
        self.send_message(&PeerMessage::Extended {
            id: remote_id,
            payload: msg.encode_filtered(),
        })
    }

    /// Sends a BEP 55 `ut_holepunch` message if negotiated.
    pub fn send_ut_holepunch(&mut self, msg: &HolepunchMsg) -> Result<(), WireError> {
        let Some(remote_id) = self.bep10.remote_id(EXT_UT_HOLEPUNCH) else {
            return Ok(());
        };
        self.send_message(&PeerMessage::Extended {
            id: remote_id,
            payload: msg.encode(),
        })
    }

    /// Sends our bitfield (`HaveAll`, `HaveNone`, or `Bitfield`).
    pub fn send_our_bitfield(
        &mut self,
        have_bits: &[u8],
        have_count: u32,
        super_seeding: bool,
    ) -> Result<(), WireError> {
        if !self.config.metadata_known {
            return Ok(());
        }
        let fast = self
            .remote_handshake
            .as_ref()
            .is_some_and(|hs| self.local_handshake.supports_fast() && hs.supports_fast());
        if super_seeding || (have_count == 0 && fast) {
            if fast {
                return self.send_message(&PeerMessage::HaveNone);
            }
            let empty = vec![0_u8; PeerBitfield::expected_byte_len(self.config.num_pieces)];
            return self.send_message(&PeerMessage::Bitfield(empty));
        }
        if have_count == self.config.num_pieces && self.config.num_pieces > 0 && fast {
            return self.send_message(&PeerMessage::HaveAll);
        }
        self.send_message(&PeerMessage::Bitfield(have_bits.to_vec()))
    }

    /// Sends canonical BEP 6 `ALLOWED_FAST` set if Fast extension negotiated.
    pub fn send_allowed_fast_set(&mut self) -> Result<Vec<u32>, WireError> {
        let Some(ref remote_hs) = self.remote_handshake else {
            return Err(WireError::MalformedHandshake);
        };
        if !self.config.metadata_known
            || !self.local_handshake.supports_fast()
            || !remote_hs.supports_fast()
        {
            return Ok(Vec::new());
        }
        let pieces = allowed_fast_for_peer(
            self.peer_ip,
            &self.local_handshake.info_hash,
            self.config.num_pieces,
            self.config.allowed_fast_set_size,
            |idx| self.peer_bitfield.has(idx),
        );
        for &piece in &pieces {
            self.local_allowed_fast.insert(piece);
            self.send_message(&PeerMessage::AllowedFast(piece))?;
        }
        Ok(pieces)
    }

    /// Sets `am_choking` and queues `Choke` / `Unchoke`.
    pub fn set_am_choking(&mut self, choking: bool) -> Result<(), WireError> {
        if self.am_choking == choking {
            return Ok(());
        }
        self.am_choking = choking;
        if choking {
            self.inbound_requests
                .retain(|(piece, _, _)| self.local_allowed_fast.contains(piece));
            self.send_message(&PeerMessage::Choke)
        } else {
            self.send_message(&PeerMessage::Unchoke)
        }
    }

    /// Removes an entry from `inbound_requests` when an upload read is shed or aborted
    /// without sending a BEP 6 `RejectRequest` frame.
    pub fn clear_inbound_request(&mut self, index: u32, begin: u32, length: u32) {
        self.inbound_requests.remove(&(index, begin, length));
    }

    /// Returns the number of currently tracked unfulfilled inbound block requests.
    #[must_use]
    pub fn inbound_request_count(&self) -> usize {
        self.inbound_requests.len()
    }

    /// Sets `am_interested` and queues `Interested` / `NotInterested`.
    pub fn set_am_interested(&mut self, interested: bool) -> Result<(), WireError> {
        if self.am_interested == interested {
            return Ok(());
        }
        self.am_interested = interested;
        if interested {
            self.send_message(&PeerMessage::Interested)
        } else {
            self.send_message(&PeerMessage::NotInterested)
        }
    }

    /// Queues an outbound `Request` (respecting choking & `ALLOWED_FAST`).
    pub fn queue_request(&mut self, index: u32, begin: u32, length: u32) -> Result<(), WireError> {
        self.validate_request_bounds(index, begin, length)?;
        if self.peer_choking && !self.remote_allowed_fast.contains(&index) {
            return Err(WireError::ProtocolViolation(
                "cannot request non-allowed-fast piece while choked".to_owned(),
            ));
        }
        self.outbound_requests.insert((index, begin, length));
        self.send_message(&PeerMessage::Request {
            index,
            begin,
            length,
        })
    }

    /// Queues an outbound `Cancel` frame, keeping a bounded grace entry so in-flight
    /// blocks crossing `Cancel` on the wire are ignored instead of treated as unsolicited.
    pub fn send_cancel(&mut self, index: u32, begin: u32, length: u32) -> Result<(), WireError> {
        if self.outbound_requests.remove(&(index, begin, length)) {
            if self.recently_cancelled.len() >= MAX_RECENTLY_CANCELLED {
                let _ = self.recently_cancelled.pop_front();
            }
            self.recently_cancelled.push_back((index, begin, length));
        }
        self.send_message(&PeerMessage::Cancel {
            index,
            begin,
            length,
        })
    }

    fn accept_piece_block(
        &mut self,
        index: u32,
        begin: u32,
        len_u32: u32,
    ) -> Result<bool, WireError> {
        if !self.config.metadata_known {
            return Err(WireError::ProtocolViolation(
                "peer sent Piece before metadata known".to_owned(),
            ));
        }
        self.validate_request_bounds(index, begin, len_u32)?;
        if self.outbound_requests.remove(&(index, begin, len_u32)) {
            return Ok(true);
        }
        if let Some(pos) = self
            .recently_cancelled
            .iter()
            .position(|&item| item == (index, begin, len_u32))
        {
            self.recently_cancelled.remove(pos);
            return Ok(false);
        }
        Err(WireError::ProtocolViolation(format!(
            "unsolicited Piece block ({index}, {begin}, {len_u32})"
        )))
    }

    /// Checks handshake and idle timeouts at `now_ms`.
    pub fn on_tick(&self, now_ms: u64) -> Result<(), WireError> {
        if self.remote_handshake.is_none() {
            if now_ms.saturating_sub(self.connected_at_ms) >= self.config.handshake_timeout_ms {
                return Err(WireError::ProtocolViolation(
                    "peer handshake timeout expired".to_owned(),
                ));
            }
            return Ok(());
        }
        if now_ms.saturating_sub(self.last_message_at_ms) >= self.config.peer_timeout_ms {
            return Err(WireError::ProtocolViolation(
                "peer idle timeout expired".to_owned(),
            ));
        }
        Ok(())
    }

    /// Feeds incoming bytes at `now_ms`, returning decoded wire events.
    pub fn on_bytes(&mut self, bytes: &[u8], now_ms: u64) -> Result<Vec<PeerWireEvent>, WireError> {
        let mut copy = bytes.to_vec();
        self.on_bytes_in_place(&mut copy, now_ms)
    }

    /// Feeds incoming bytes IN PLACE at `now_ms`, eliminating plaintext/MSE decrypt `to_vec()` copies.
    pub fn on_bytes_in_place(
        &mut self,
        bytes: &mut [u8],
        now_ms: u64,
    ) -> Result<Vec<PeerWireEvent>, WireError> {
        let mut slabs = SlabSource::None;
        let (events, _blocks) =
            self.on_bytes_in_place_internal(bytes, now_ms, false, &mut slabs)?;
        Ok(events)
    }

    /// Feeds incoming bytes IN PLACE and decodes `Piece` frames directly into `slab` (`PooledBlock`)
    /// when provided, avoiding intermediate `Vec<u8>` allocations on hot data-plane reads.
    pub fn on_bytes_in_place_with_slab(
        &mut self,
        bytes: &mut [u8],
        now_ms: u64,
        slab: &mut Option<PooledBlock>,
    ) -> Result<(Vec<PeerWireEvent>, Vec<ReceivedBlock>), WireError> {
        let mut slabs = SlabSource::Single(slab);
        self.on_bytes_in_place_internal(bytes, now_ms, true, &mut slabs)
    }

    /// Feeds incoming bytes IN PLACE and decodes `Piece` frames directly from a queue of
    /// preallocated write slabs (`VecDeque<PooledBlock>`), avoiding heap fallback across multi-block
    /// TCP reads.
    pub fn on_bytes_in_place_with_slabs(
        &mut self,
        bytes: &mut [u8],
        now_ms: u64,
        slabs: &mut VecDeque<PooledBlock>,
    ) -> Result<(Vec<PeerWireEvent>, Vec<ReceivedBlock>), WireError> {
        let mut src = SlabSource::Queue(slabs);
        self.on_bytes_in_place_internal(bytes, now_ms, true, &mut src)
    }

    fn on_bytes_in_place_internal(
        &mut self,
        bytes: &mut [u8],
        now_ms: u64,
        direct_slab_mode: bool,
        slab: &mut SlabSource<'_>,
    ) -> Result<(Vec<PeerWireEvent>, Vec<ReceivedBlock>), WireError> {
        self.on_tick(now_ms)?;

        let events = Vec::new();
        let blocks = Vec::new();
        let app_bytes: Vec<u8>;

        let prev_transport = std::mem::replace(
            &mut self.transport,
            TransportHandshake::Ready(MseSessionMode::Plaintext),
        );
        match prev_transport {
            TransportHandshake::Initiator(mut init) => match init.feed_input(bytes) {
                Ok(outcome) => {
                    self.tx_queue.extend_from_slice(&init.take_outbound());
                    match outcome {
                        MseStepOutcome::Pending => {
                            self.transport = TransportHandshake::Initiator(init);
                            return Ok((events, blocks));
                        }
                        MseStepOutcome::Completed {
                            mode,
                            trailing_data,
                            ..
                        } => {
                            self.transport = TransportHandshake::Ready(mode);
                            app_bytes = trailing_data;
                        }
                    }
                }
                Err(e) => {
                    self.transport = TransportHandshake::Initiator(init);
                    return Err(e);
                }
            },
            TransportHandshake::Responder(mut resp) => match resp.feed_input(bytes) {
                Ok(outcome) => {
                    self.tx_queue.extend_from_slice(&resp.take_outbound());
                    match outcome {
                        MseStepOutcome::Pending => {
                            self.transport = TransportHandshake::Responder(resp);
                            return Ok((events, blocks));
                        }
                        MseStepOutcome::Completed {
                            matched_skey,
                            mode,
                            trailing_data,
                        } => {
                            if let Some(skey) = matched_skey {
                                self.expected_info_hash = Some(skey);
                                self.local_handshake.info_hash = skey;
                            }
                            self.transport = TransportHandshake::Ready(mode);
                            app_bytes = trailing_data;
                        }
                    }
                }
                Err(e) => {
                    self.transport = TransportHandshake::Responder(resp);
                    return Err(e);
                }
            },
            TransportHandshake::Ready(mut mode) => {
                self.transport = TransportHandshake::Ready(MseSessionMode::Plaintext);
                mode.decrypt_in_place(bytes);
                self.transport = TransportHandshake::Ready(mode);
                return self.process_app_bytes(bytes, now_ms, direct_slab_mode, slab);
            }
        }

        self.process_app_bytes(&app_bytes, now_ms, direct_slab_mode, slab)
    }

    fn process_app_bytes(
        &mut self,
        app_bytes: &[u8],
        now_ms: u64,
        direct_slab_mode: bool,
        slab: &mut SlabSource<'_>,
    ) -> Result<(Vec<PeerWireEvent>, Vec<ReceivedBlock>), WireError> {
        let mut events = Vec::new();
        let mut blocks = Vec::new();
        if app_bytes.is_empty() {
            return Ok((events, blocks));
        }

        let mut slice = app_bytes;
        if self.remote_handshake.is_none() {
            let needed = bt_wire::HANDSHAKE_LEN.saturating_sub(self.rx_ring.len());
            let take = slice.len().min(needed);
            if let Some((hs_part, rest)) = slice.split_at_checked(take) {
                self.rx_ring.push_slice(hs_part)?;
                slice = rest;
            }
            let contig = self.rx_ring.make_contiguous();
            match PeerHandshake::decode(contig)? {
                None => return Ok((events, blocks)),
                Some((remote_hs, consumed)) => {
                    remote_hs.validate(
                        self.expected_info_hash.as_ref(),
                        &self.local_handshake.peer_id,
                    )?;
                    self.rx_ring.consume(consumed);
                    self.remote_handshake = Some(remote_hs);
                    self.last_message_at_ms = now_ms;
                    events.push(PeerWireEvent::HandshakeCompleted(remote_hs));
                }
            }
        }

        if direct_slab_mode {
            let mut decoded: Vec<DecodedWireFrame> = Vec::new();
            let mut decoded_blocks: Vec<Option<(u32, u32, BlockPayload)>> = Vec::new();
            let mut piece_err: Option<WireError> = None;
            {
                let metadata_known = self.config.metadata_known;
                let max_block_size = self.config.max_block_size;
                let num_pieces = self.config.num_pieces;
                let piece_length = self.config.piece_length;
                let total_length = self.config.total_length;
                let outbound_requests = &mut self.outbound_requests;
                let recently_cancelled = &mut self.recently_cancelled;
                self.rx_ring.feed_and_decode_with_piece_handler(
                    slice,
                    &mut self.codec,
                    &mut decoded,
                    &mut |index, begin, data| {
                        let len_u32 = u32::try_from(data.len())
                            .map_err(|_| WireError::InvalidMessageLength)?;
                        if !metadata_known {
                            return Err(WireError::ProtocolViolation(
                                "peer sent Piece before metadata known".to_owned(),
                            ));
                        }
                        validate_request_bounds_fields(
                            num_pieces,
                            piece_length,
                            total_length,
                            max_block_size,
                            index,
                            begin,
                            len_u32,
                        )?;
                        let accepted = if outbound_requests.remove(&(index, begin, len_u32)) {
                            true
                        } else if let Some(pos) = recently_cancelled
                            .iter()
                            .position(|&item| item == (index, begin, len_u32))
                        {
                            recently_cancelled.remove(pos);
                            false
                        } else {
                            let err = WireError::ProtocolViolation(format!(
                                "unsolicited Piece block ({index}, {begin}, {len_u32})"
                            ));
                            piece_err = Some(err.clone());
                            return Err(err);
                        };
                        if !accepted {
                            // Keep `decoded_blocks` 1:1 with `DecodedWireFrame::PieceHandled`
                            // so subsequent valid blocks in the same TCP read batch stay aligned.
                            decoded_blocks.push(None);
                            return Ok(());
                        }
                        let payload = if let Some(mut s) = slab.take_fitting(data.len()) {
                            if let Some(dst) = s.as_mut_slice().get_mut(..data.len()) {
                                dst.copy_from_slice(data);
                            }
                            BlockPayload::Slab {
                                block: Arc::new(s),
                                len: len_u32,
                            }
                        } else {
                            BlockPayload::Owned(data.to_vec())
                        };
                        decoded_blocks.push(Some((index, begin, payload)));
                        Ok(())
                    },
                )?;
            }
            if let Some(err) = piece_err {
                return Err(err);
            }
            let mut blk_iter = decoded_blocks.into_iter();
            for frame in decoded {
                self.last_message_at_ms = now_ms;
                match frame {
                    DecodedWireFrame::Message(msg) => {
                        if let Some(ev) = self.apply_message(msg, now_ms)? {
                            events.push(ev);
                        }
                    }
                    DecodedWireFrame::PieceHandled { index, begin, .. } => {
                        if let Some(Some((b_idx, b_begin, payload))) = blk_iter.next()
                            && b_idx == index
                            && b_begin == begin
                        {
                            blocks.push(ReceivedBlock {
                                index,
                                begin,
                                payload,
                            });
                        }
                    }
                }
            }
            return Ok((events, blocks));
        }

        let mut decoded = Vec::new();
        self.rx_ring
            .feed_and_decode(slice, &mut self.codec, &mut decoded)?;
        for msg in decoded {
            self.last_message_at_ms = now_ms;
            if let Some(ev) = self.apply_message(msg, now_ms)? {
                events.push(ev);
            }
        }
        Ok((events, blocks))
    }

    fn apply_message(
        &mut self,
        msg: PeerMessage,
        now_ms: u64,
    ) -> Result<Option<PeerWireEvent>, WireError> {
        let fast_negotiated = self
            .remote_handshake
            .as_ref()
            .is_some_and(|hs| self.local_handshake.supports_fast() && hs.supports_fast());
        let ext_negotiated = self
            .remote_handshake
            .as_ref()
            .is_some_and(|hs| self.local_handshake.supports_extended() && hs.supports_extended());

        match msg {
            PeerMessage::KeepAlive => Ok(Some(PeerWireEvent::KeepAlive)),
            PeerMessage::Choke => {
                self.peer_choking = true;
                if !fast_negotiated {
                    self.outbound_requests.clear();
                }
                Ok(Some(PeerWireEvent::Choke))
            }
            PeerMessage::Unchoke => {
                self.peer_choking = false;
                Ok(Some(PeerWireEvent::Unchoke))
            }
            PeerMessage::Interested => {
                self.peer_interested = true;
                Ok(Some(PeerWireEvent::Interested))
            }
            PeerMessage::NotInterested => {
                self.peer_interested = false;
                Ok(Some(PeerWireEvent::NotInterested))
            }
            PeerMessage::Have(idx) => {
                if self.config.metadata_known {
                    let _ = self.peer_bitfield.set_have(idx)?;
                } else if self.deferred_haves.len() < 131_072 {
                    self.deferred_haves.push(idx);
                }
                self.saw_any_have = true;
                Ok(Some(PeerWireEvent::Have(idx)))
            }
            PeerMessage::Bitfield(bytes) => {
                if self.saw_initial_bitfield || self.saw_any_have {
                    return Err(WireError::ProtocolViolation(
                        "unexpected Bitfield after initial piece state".to_owned(),
                    ));
                }
                if self.config.metadata_known {
                    self.peer_bitfield = PeerBitfield::from_wire(self.config.num_pieces, &bytes)?;
                } else {
                    self.deferred_bitfield = Some(DeferredBitfield::Raw(bytes));
                }
                self.saw_initial_bitfield = true;
                Ok(Some(PeerWireEvent::BitfieldInitialized))
            }
            PeerMessage::HaveAll => {
                if !fast_negotiated {
                    return Err(WireError::ProtocolViolation(
                        "received HaveAll without BEP 6 reserved bit".to_owned(),
                    ));
                }
                if self.saw_initial_bitfield || self.saw_any_have {
                    return Err(WireError::ProtocolViolation(
                        "unexpected HaveAll after Bitfield or Have".to_owned(),
                    ));
                }
                if self.config.metadata_known {
                    self.peer_bitfield = PeerBitfield::full(self.config.num_pieces);
                } else {
                    self.deferred_bitfield = Some(DeferredBitfield::HaveAll);
                }
                self.saw_initial_bitfield = true;
                Ok(Some(PeerWireEvent::BitfieldInitialized))
            }
            PeerMessage::HaveNone => {
                if !fast_negotiated {
                    return Err(WireError::ProtocolViolation(
                        "received HaveNone without BEP 6 reserved bit".to_owned(),
                    ));
                }
                if self.saw_initial_bitfield || self.saw_any_have {
                    return Err(WireError::ProtocolViolation(
                        "unexpected HaveNone after Bitfield or Have".to_owned(),
                    ));
                }
                if self.config.metadata_known {
                    self.peer_bitfield = PeerBitfield::empty(self.config.num_pieces);
                } else {
                    self.deferred_bitfield = Some(DeferredBitfield::HaveNone);
                }
                self.saw_initial_bitfield = true;
                Ok(Some(PeerWireEvent::BitfieldInitialized))
            }
            PeerMessage::SuggestPiece(idx) => {
                if !fast_negotiated {
                    return Err(WireError::ProtocolViolation(
                        "received SuggestPiece without BEP 6 reserved bit".to_owned(),
                    ));
                }
                if self.config.metadata_known && idx >= self.config.num_pieces {
                    return Err(WireError::ProtocolViolation(format!(
                        "SuggestPiece index {idx} out of bounds"
                    )));
                }
                Ok(Some(PeerWireEvent::SuggestPiece(idx)))
            }
            PeerMessage::AllowedFast(idx) => {
                if !fast_negotiated {
                    return Err(WireError::ProtocolViolation(
                        "received AllowedFast without BEP 6 reserved bit".to_owned(),
                    ));
                }
                if self.config.metadata_known && idx >= self.config.num_pieces {
                    return Err(WireError::ProtocolViolation(format!(
                        "AllowedFast index {idx} out of bounds"
                    )));
                }
                if self.remote_allowed_fast.len() >= 1024 || !self.remote_allowed_fast.insert(idx) {
                    return Ok(None);
                }
                Ok(Some(PeerWireEvent::AllowedFast(idx)))
            }
            PeerMessage::RejectRequest {
                index,
                begin,
                length,
            } => {
                if !fast_negotiated {
                    return Err(WireError::ProtocolViolation(
                        "received RejectRequest without BEP 6 reserved bit".to_owned(),
                    ));
                }
                self.outbound_requests.remove(&(index, begin, length));
                Ok(Some(PeerWireEvent::RejectRequest {
                    index,
                    begin,
                    length,
                }))
            }
            PeerMessage::Request {
                index,
                begin,
                length,
            } => {
                if !self.config.metadata_known {
                    return Err(WireError::ProtocolViolation(
                        "peer requested block before metadata known".to_owned(),
                    ));
                }
                self.validate_request_bounds(index, begin, length)?;
                let via_allowed_fast = self.local_allowed_fast.contains(&index);
                if self.am_choking && !via_allowed_fast {
                    self.choked_violations = self.choked_violations.saturating_add(1);
                    if self.choked_violations >= MAX_CHOKED_VIOLATIONS {
                        return Err(WireError::ProtocolViolation(
                            "peer repeatedly requested pieces while choked".to_owned(),
                        ));
                    }
                    return Ok(None);
                }
                if !self.inbound_requests.insert((index, begin, length)) {
                    return Ok(None);
                }
                if self.inbound_requests.len() > self.config.max_inbound_requests {
                    self.inbound_requests.remove(&(index, begin, length));
                    return Err(WireError::ProtocolViolation(
                        "inbound peer request queue flood".to_owned(),
                    ));
                }
                Ok(Some(PeerWireEvent::Request {
                    index,
                    begin,
                    length,
                    via_allowed_fast,
                }))
            }
            PeerMessage::Piece { index, begin, data } => {
                let len_u32 =
                    u32::try_from(data.len()).map_err(|_| WireError::InvalidMessageLength)?;
                if !self.accept_piece_block(index, begin, len_u32)? {
                    return Ok(None);
                }
                Ok(Some(PeerWireEvent::Piece { index, begin, data }))
            }
            PeerMessage::Cancel {
                index,
                begin,
                length,
            } => {
                self.inbound_requests.remove(&(index, begin, length));
                Ok(Some(PeerWireEvent::Cancel {
                    index,
                    begin,
                    length,
                }))
            }
            PeerMessage::Port(port) => Ok(Some(PeerWireEvent::Port(port))),
            PeerMessage::Extended { id, payload } => {
                if !ext_negotiated {
                    return Err(WireError::ProtocolViolation(
                        "received Extended without BEP 10 reserved bit".to_owned(),
                    ));
                }
                if id == 0 {
                    let hs = ExtendedHandshake::decode(&payload)?;
                    self.bep10.apply_remote_handshake(&hs);
                    return Ok(Some(PeerWireEvent::ExtendedHandshake(hs)));
                }
                let Some(ext_name) = self.bep10.lookup_local(id).map(str::to_owned) else {
                    return Err(WireError::ProtocolViolation(format!(
                        "received disabled or unregistered BEP 10 id {id}"
                    )));
                };
                match ext_name.as_str() {
                    EXT_UT_METADATA => {
                        let msg = UtMetadataMsg::decode(&payload, self.config.max_metadata_size)?;
                        Ok(Some(PeerWireEvent::UtMetadata(msg)))
                    }
                    EXT_UT_PEX => {
                        if self.config.is_private {
                            return Err(WireError::ProtocolViolation(
                                "ut_pex forbidden on private torrent".to_owned(),
                            ));
                        }
                        self.pex_limiter.check_and_record(now_ms)?;
                        let pex =
                            UtPexMsg::decode(&payload, self.pex_limiter.max_peers_per_category())?;
                        Ok(Some(PeerWireEvent::UtPex(pex)))
                    }
                    EXT_UPLOAD_ONLY => {
                        let uo = UploadOnlyMsg::decode(&payload)?;
                        Ok(Some(PeerWireEvent::UploadOnly(uo)))
                    }
                    EXT_LT_DONTHAVE => {
                        let piece = DontHaveMsg::decode(&payload)?;
                        if self.config.metadata_known {
                            let _ = self.peer_bitfield.clear_have(piece)?;
                        }
                        Ok(Some(PeerWireEvent::LtDontHave(piece)))
                    }
                    EXT_UT_HOLEPUNCH => {
                        let hp = HolepunchMsg::decode(&payload)?;
                        hp.validate_target(self.config.allow_local_holepunch)?;
                        Ok(Some(PeerWireEvent::UtHolepunch(hp)))
                    }
                    _ => Ok(Some(PeerWireEvent::UnknownExtended { id, payload })),
                }
            }
            PeerMessage::HashRequest {
                pieces_root,
                base_layer,
                index,
                length,
                proof_layers,
            } => {
                if !length.is_power_of_two() || length > 512 || !index.is_multiple_of(length) {
                    return Err(WireError::ProtocolViolation(format!(
                        "invalid BEP 52 HashRequest bounds: index={index}, length={length}"
                    )));
                }
                Ok(Some(PeerWireEvent::HashRequest {
                    pieces_root,
                    base_layer,
                    index,
                    length,
                    proof_layers,
                }))
            }
            PeerMessage::Hashes {
                pieces_root,
                base_layer,
                index,
                length,
                proof_layers,
                hashes,
            } => Ok(Some(PeerWireEvent::Hashes {
                pieces_root,
                base_layer,
                index,
                length,
                proof_layers,
                hashes,
            })),
            PeerMessage::HashReject {
                pieces_root,
                base_layer,
                index,
                length,
                proof_layers,
            } => Ok(Some(PeerWireEvent::HashReject {
                pieces_root,
                base_layer,
                index,
                length,
                proof_layers,
            })),
        }
    }

    fn validate_request_bounds(
        &self,
        index: u32,
        begin: u32,
        length: u32,
    ) -> Result<(), WireError> {
        validate_request_bounds_fields(
            self.config.num_pieces,
            self.config.piece_length,
            self.config.total_length,
            self.config.max_block_size,
            index,
            begin,
            length,
        )
    }
}

fn validate_request_bounds_fields(
    num_pieces: u32,
    piece_length: u32,
    total_length: u64,
    max_block_size: u32,
    index: u32,
    begin: u32,
    length: u32,
) -> Result<(), WireError> {
    if length == 0 || length > max_block_size {
        return Err(WireError::ProtocolViolation(format!(
            "invalid block length {length}"
        )));
    }
    if index >= num_pieces {
        return Err(WireError::ProtocolViolation(format!(
            "piece index {index} out of bounds"
        )));
    }
    let pl = u64::from(piece_length);
    let offset = u64::from(index).saturating_mul(pl);
    let piece_len = if offset >= total_length {
        0
    } else {
        total_length.saturating_sub(offset).min(pl)
    };
    let end = u64::from(begin).saturating_add(u64::from(length));
    if end > piece_len {
        return Err(WireError::ProtocolViolation(format!(
            "block range {begin}..{end} exceeds piece {index} length {piece_len}"
        )));
    }
    Ok(())
}

/// Outbound command queued from a shard actor to an active peer connection task.
#[derive(Clone, Debug)]
pub enum PeerTxCmd {
    SendMessage(PeerMessage),
    SendExtendedHandshake {
        metadata_size: Option<u32>,
        listen_port: Option<u16>,
        client_version: Option<String>,
        upload_only: Option<bool>,
    },
    SendUtMetadata(UtMetadataMsg),
    SendUtPex(UtPexMsg),
    SendUtHolepunch(HolepunchMsg),
    SendOurBitfield {
        have_bits: Vec<u8>,
        have_count: u32,
        super_seeding: bool,
    },
    SendAllowedFast,
    SetAmChoking(bool),
    SetAmInterested(bool),
    QueueRequest {
        index: u32,
        begin: u32,
        length: u32,
    },
    SendCancel {
        index: u32,
        begin: u32,
        length: u32,
    },
    ClearInboundRequest {
        index: u32,
        begin: u32,
        length: u32,
    },
    UpdateMetadata {
        num_pieces: u32,
        piece_length: u32,
        total_length: u64,
        is_private: bool,
    },
    Close,
    AbortLocal,
}

/// Event pushed from a peer I/O task back to its owning swarm shard.
#[derive(Debug)]
pub enum PeerInboundMsg {
    WireEvents {
        torrent: TorrentId,
        generation: u64,
        peer_key: PeerKey,
        addr: SocketAddr,
        transport: PeerTransportKind,
        encrypted: bool,
        events: Vec<PeerWireEvent>,
        blocks: Vec<ReceivedBlock>,
        updated_bitfield: Option<PeerBitfield>,
    },
    Disconnected {
        torrent: TorrentId,
        generation: u64,
        peer_key: PeerKey,
        reason: Option<String>,
    },
    /// `Piece` replies whose bytes have completely left this peer's outbound buffer for the
    /// transport since the previous report (upload backpressure credit).
    UploadFlushed {
        torrent: TorrentId,
        generation: u64,
        peer_key: PeerKey,
        /// Sum of the block payload lengths of the flushed `Piece` replies.
        payload_bytes: u64,
        /// Wire bytes still buffered for this peer when the report was produced.
        queued_outbound_bytes: usize,
    },
}

pub struct AbortOnDropHandle(Option<tokio::task::JoinHandle<()>>);

impl AbortOnDropHandle {
    fn abort_now(&mut self) {
        if let Some(jh) = self.0.take() {
            jh.abort();
        }
    }
}

impl Drop for AbortOnDropHandle {
    fn drop(&mut self) {
        self.abort_now();
    }
}

/// Unified stream wrapper abstracting TCP (`TransportStream`) and uTP (`UtpActorHandle`).
pub enum PeerStream {
    Tcp(Box<dyn TransportStream>),
    Utp {
        handle: UtpActorHandle,
        conn: UtpConnId,
        rx_channel: mpsc::Receiver<Result<Vec<u8>, UtpError>>,
        reader_task: AbortOnDropHandle,
    },
}

impl PeerStream {
    /// Wraps an accepted or connected uTP stream with a dedicated cancellation-safe reader task
    /// (preventing dropped `oneshot` receivers inside `tokio::select!`).
    #[must_use]
    pub fn from_utp(handle: UtpActorHandle, conn: UtpConnId) -> Self {
        let (tx, rx_channel) = mpsc::channel(UTP_RX_FORWARD_CAP);
        let h_read = handle.clone();
        let jh = tokio::spawn(async move {
            let mut buf = vec![0_u8; 32 * 1024];
            loop {
                match h_read.recv(conn, &mut buf).await {
                    Ok(0) => {
                        let _ = tx.send(Ok(Vec::new())).await;
                        break;
                    }
                    Ok(n) => {
                        let chunk = buf.get(..n).unwrap_or(&[]).to_vec();
                        if tx.send(Ok(chunk)).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e)).await;
                        break;
                    }
                }
            }
        });
        Self::Utp {
            handle,
            conn,
            rx_channel,
            reader_task: AbortOnDropHandle(Some(jh)),
        }
    }

    async fn write_all(&mut self, mut data: &[u8]) -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        match self {
            Self::Tcp(stream) => {
                while !data.is_empty() {
                    let n = stream.write(data).await.map_err(|e| e.to_string())?;
                    if n == 0 {
                        return Err(NetError::BrokenPipe.to_string());
                    }
                    let (_, rest) = data.split_at(n);
                    data = rest;
                }
                stream.flush().await.map_err(|e| e.to_string())
            }
            Self::Utp { handle, conn, .. } => handle
                .send_all(*conn, data)
                .await
                .map_err(|e| e.to_string()),
        }
    }

    /// Drops the stream locally without emitting TCP FIN (`shutdown`) or uTP `ST_FIN`/`ST_RESET`.
    pub async fn abort_local(&mut self) {
        match self {
            Self::Tcp(_) => {}
            Self::Utp {
                handle,
                conn,
                reader_task,
                ..
            } => {
                reader_task.abort_now();
                let _ = handle.forget(*conn).await;
            }
        }
    }
}

/// Identifying endpoint and ownership metadata for [`run_bound_peer_loop`].
#[derive(Clone, Copy, Debug)]
pub struct BoundPeerContext {
    pub torrent: TorrentId,
    pub generation: u64,
    pub peer_key: PeerKey,
    pub addr: SocketAddr,
    pub transport_kind: PeerTransportKind,
}

enum SlabSource<'a> {
    None,
    Single(&'a mut Option<PooledBlock>),
    Queue(&'a mut VecDeque<PooledBlock>),
}

impl SlabSource<'_> {
    fn take_fitting(&mut self, len: usize) -> Option<PooledBlock> {
        match self {
            Self::None => None,
            Self::Single(opt) => {
                if opt.as_ref().is_some_and(|s| len <= s.as_slice().len()) {
                    opt.take()
                } else {
                    None
                }
            }
            Self::Queue(q) => {
                if q.front().is_some_and(|s| len <= s.as_slice().len()) {
                    q.pop_front()
                } else {
                    None
                }
            }
        }
    }
}

type UtpSendFuture = Pin<Box<dyn Future<Output = (usize, Result<(), String>)> + Send>>;

enum ActivePeerStream {
    TcpSplit {
        rd: Box<dyn TransportReadHalf>,
        wr: Box<dyn TransportWriteHalf>,
    },
    TcpUnsplit(Box<dyn TransportStream>),
    Utp {
        handle: UtpActorHandle,
        conn: UtpConnId,
        rx_channel: mpsc::Receiver<Result<Vec<u8>, UtpError>>,
        reader_task: AbortOnDropHandle,
    },
}

impl ActivePeerStream {
    fn from_peer_stream(stream: PeerStream) -> Self {
        match stream {
            PeerStream::Tcp(boxed) => match boxed.into_split() {
                Ok((rd, wr)) => Self::TcpSplit { rd, wr },
                Err(orig) => Self::TcpUnsplit(orig),
            },
            PeerStream::Utp {
                handle,
                conn,
                rx_channel,
                reader_task,
            } => Self::Utp {
                handle,
                conn,
                rx_channel,
                reader_task,
            },
        }
    }

    async fn shutdown(&mut self) {
        match self {
            Self::TcpSplit { wr, .. } => {
                let _ = wr.shutdown().await;
            }
            Self::TcpUnsplit(stream) => {
                let _ = stream.shutdown().await;
            }
            Self::Utp {
                handle,
                conn,
                reader_task,
                ..
            } => {
                reader_task.abort_now();
                let _ = handle.close(*conn).await;
            }
        }
    }

    async fn abort_local(&mut self) {
        match self {
            Self::TcpSplit { .. } | Self::TcpUnsplit(_) => {}
            Self::Utp {
                handle,
                conn,
                reader_task,
                ..
            } => {
                reader_task.abort_now();
                let _ = handle.forget(*conn).await;
            }
        }
    }
}

enum TcpSplitAction {
    Cmd(Option<PeerTxCmd>),
    Write(Result<usize, NetError>),
    Read(Result<usize, NetError>),
    Wake,
}

enum TcpUnsplitAction {
    Cmd(Option<PeerTxCmd>),
    Write(Result<usize, NetError>),
    Read(Result<usize, NetError>),
    Wake,
}

enum TxBatchOutcome {
    Continue,
    Close,
    AbortLocal,
    Disconnect,
}

enum InboundOutcome {
    KeepGoing { used_owned_piece: bool },
    Disconnect,
}

fn queue_outbound_bytes(
    outbound_buf: &mut VecDeque<u8>,
    bytes: &[u8],
    now_ms: u64,
    last_write_progress_ms: &mut u64,
) -> Result<(), String> {
    if bytes.is_empty() {
        return Ok(());
    }
    let next_len = outbound_buf
        .len()
        .checked_add(bytes.len())
        .ok_or_else(|| "peer outbound buffer overflow".to_owned())?;
    if next_len > MAX_PEER_OUTBOUND_BUFFER_BYTES {
        return Err("peer outbound buffer exceeded 8 MiB limit".to_owned());
    }
    if outbound_buf.is_empty() {
        *last_write_progress_ms = now_ms;
    }
    outbound_buf.extend(bytes);
    Ok(())
}

/// Tracks which queued `Piece` replies have fully left the outbound buffer, so the swarm can be
/// credited for them ([`PeerInboundMsg::UploadFlushed`]) and release the next disk reads.
#[derive(Debug, Default)]
struct UploadFlushTracker {
    /// Cumulative wire bytes accepted by the transport.
    written_total: u64,
    /// Bytes moved out of the outbound buffer into an in-progress uTP send, not yet written.
    in_transit: usize,
    /// `(end_offset, payload_len)` of every queued `Piece` reply, in queue order. `end_offset` is
    /// the value `written_total` reaches once the last byte of that reply has been written.
    marks: VecDeque<(u64, u32)>,
    /// Flushed payload bytes not yet reported to the shard.
    unreported_payload: u64,
}

impl UploadFlushTracker {
    /// Records a `Piece` reply whose last byte sits at the current tail of the outbound buffer.
    fn on_piece_queued(&mut self, buffered_after: usize, payload_len: u32) {
        let pending = buffered_after.saturating_add(self.in_transit);
        let end = self
            .written_total
            .saturating_add(u64::try_from(pending).unwrap_or(u64::MAX));
        self.marks.push_back((end, payload_len));
        // A reply that added no bytes behind an empty buffer is already "written".
        self.collect_flushed();
    }

    /// Records `n` wire bytes accepted by the transport and collects completed `Piece` replies.
    fn on_written(&mut self, n: usize) {
        self.written_total = self
            .written_total
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        self.collect_flushed();
    }

    fn collect_flushed(&mut self) {
        while let Some(&(end, payload_len)) = self.marks.front() {
            if end > self.written_total {
                break;
            }
            self.marks.pop_front();
            self.unreported_payload = self
                .unreported_payload
                .saturating_add(u64::from(payload_len));
        }
    }
}

/// Reserves up to `want` download bytes, or grants everything when no limiter is attached.
fn acquire_dl_budget(rate_limiter: Option<&PeerRateLimiter>, want: usize) -> Result<usize, u64> {
    match rate_limiter {
        Some(rl) => rl.try_acquire_dl(want),
        None => Ok(want),
    }
}

/// Runs the async I/O loop for a connected/bound peer task without optional disk/rate services.
pub async fn run_bound_peer_loop(
    ctx: BoundPeerContext,
    stream: PeerStream,
    driver: PeerWireDriver,
    tx_rx: mpsc::Receiver<PeerTxCmd>,
    inbound_tx: mpsc::Sender<PeerInboundMsg>,
    clock: Arc<dyn Clock>,
    permit: ConnectionPermit,
) {
    run_bound_peer_loop_with_services(
        ctx, stream, driver, tx_rx, inbound_tx, clock, permit, None, None,
    )
    .await;
}

/// Runs the async I/O loop for a connected/bound peer task with optional direct-to-slab disk
/// allocation and 3-tier token-bucket rate limiting.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub async fn run_bound_peer_loop_with_services(
    ctx: BoundPeerContext,
    stream: PeerStream,
    mut driver: PeerWireDriver,
    mut tx_rx: mpsc::Receiver<PeerTxCmd>,
    inbound_tx: mpsc::Sender<PeerInboundMsg>,
    clock: Arc<dyn Clock>,
    _permit: ConnectionPermit,
    disk: Option<Arc<dyn SwarmDisk>>,
    rate_limiter: Option<PeerRateLimiter>,
) {
    let BoundPeerContext {
        torrent,
        generation,
        peer_key,
        addr,
        transport_kind,
    } = ctx;

    let mut stream = ActivePeerStream::from_peer_stream(stream);
    let mut outbound_buf: VecDeque<u8> = VecDeque::new();
    let mut last_write_progress_ms = clock.now_ms();
    let initial = driver.take_outbound();
    if let Err(err) = queue_outbound_bytes(
        &mut outbound_buf,
        &initial,
        last_write_progress_ms,
        &mut last_write_progress_ms,
    ) {
        let _ = inbound_tx
            .send(PeerInboundMsg::Disconnected {
                torrent,
                generation,
                peer_key,
                reason: Some(err),
            })
            .await;
        return;
    }

    let mut tcp_buf = vec![0_u8; 64 * 1024];
    let mut disconnect_reason: Option<String> = None;
    let mut abort_local = false;
    let mut pending_slabs: VecDeque<PooledBlock> = VecDeque::with_capacity(MAX_PREALLOCATED_SLABS);
    let mut slab_backpressure = false;
    let mut utp_tx_fut: Option<UtpSendFuture> = None;
    let mut upload_flush = UploadFlushTracker::default();
    // uTP chunk received from the reader task but not yet (fully) admitted by the download
    // limiter: `(bytes, offset of the first undelivered byte)`.
    let mut utp_rx_pending: Option<(Vec<u8>, usize)> = None;

    loop {
        let now_ms = clock.now_ms();
        if let Err(err) = driver.on_tick(now_ms) {
            disconnect_reason = Some(err.to_string());
            break;
        }
        if (!outbound_buf.is_empty() || utp_tx_fut.is_some())
            && now_ms.saturating_sub(last_write_progress_ms) >= PEER_WRITE_STALL_TIMEOUT_MS
        {
            disconnect_reason = Some("peer outbound write stall timeout expired".to_owned());
            break;
        }
        match drain_pending_tx_cmds(
            torrent,
            generation,
            peer_key,
            addr,
            transport_kind,
            &mut tx_rx,
            &mut driver,
            &mut outbound_buf,
            &mut upload_flush,
            &inbound_tx,
            &clock,
            &mut last_write_progress_ms,
            &mut disconnect_reason,
        )
        .await
        {
            TxBatchOutcome::Continue => {}
            TxBatchOutcome::Close | TxBatchOutcome::Disconnect => break,
            TxBatchOutcome::AbortLocal => {
                abort_local = true;
                break;
            }
        }
        if upload_flush.unreported_payload > 0 {
            // Credit the swarm for `Piece` replies that reached the transport so it can release
            // the next disk reads for this peer (pull-based upload backpressure).
            let payload_bytes = std::mem::take(&mut upload_flush.unreported_payload);
            if inbound_tx
                .send(PeerInboundMsg::UploadFlushed {
                    torrent,
                    generation,
                    peer_key,
                    payload_bytes,
                    queued_outbound_bytes: outbound_buf
                        .len()
                        .saturating_add(upload_flush.in_transit),
                })
                .await
                .is_err()
            {
                break;
            }
        }

        // H1/H2: Refill up to 4 preallocated slabs non-blockingly via `try_allocate_write_slab()`.
        // Never block the I/O loop awaiting `allocate_write_slab()`, so outbound writes and `tx_rx`
        // control commands continue unimpeded even when disk write slabs are exhausted.
        if !driver.has_outbound_requests() {
            pending_slabs.clear();
            slab_backpressure = false;
        } else if let Some(ref disk_eng) = disk {
            while pending_slabs.len() < MAX_PREALLOCATED_SLABS {
                match disk_eng.try_allocate_write_slab() {
                    Some(blk) => pending_slabs.push_back(blk),
                    None => break,
                }
            }
            if !pending_slabs.is_empty() {
                slab_backpressure = false;
            }
        } else {
            slab_backpressure = false;
        }

        let wake_at_ms = if slab_backpressure {
            now_ms.saturating_add(SLAB_RETRY_INTERVAL_MS)
        } else {
            now_ms.saturating_add(2_000)
        };
        match &mut stream {
            ActivePeerStream::TcpSplit { rd, wr } => {
                if outbound_buf.as_slices().0.is_empty() && !outbound_buf.is_empty() {
                    outbound_buf.make_contiguous();
                }
                let front_len = outbound_buf.as_slices().0.len();
                let want_ul = front_len.min(32 * 1024);
                let (ul_cap, ul_wait_ms) = if want_ul > 0 {
                    match rate_limiter.as_ref() {
                        Some(rl) => match rl.try_acquire_ul(want_ul) {
                            Ok(grant) => (grant.min(want_ul).max(1), None),
                            Err(wait) => (0, Some(wait.max(1))),
                        },
                        None => (want_ul, None),
                    }
                } else {
                    (0, None)
                };

                let want_dl = if slab_backpressure { 0 } else { tcp_buf.len() };
                let (dl_cap, dl_wait_ms) = if want_dl > 0 {
                    match acquire_dl_budget(rate_limiter.as_ref(), want_dl) {
                        Ok(grant) => (grant.min(want_dl).max(1), None),
                        Err(wait) => (0, Some(wait.max(1))),
                    }
                } else {
                    (0, None)
                };

                let rate_wait_ms = match (dl_wait_ms, ul_wait_ms) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                };

                let ul_slice = outbound_buf.as_slices().0.get(..ul_cap).unwrap_or(&[]);
                let dl_slice = tcp_buf.get_mut(..dl_cap).unwrap_or(&mut []);

                let action = tokio::select! {
                    cmd_opt = tx_rx.recv() => TcpSplitAction::Cmd(cmd_opt),
                    write_res = wr.write(ul_slice), if ul_cap > 0 => TcpSplitAction::Write(write_res),
                    read_res = rd.read(dl_slice), if dl_cap > 0 => TcpSplitAction::Read(read_res),
                    () = async {
                        if let Some(w) = rate_wait_ms {
                            clock.sleep_ms(w).await;
                        } else {
                            clock.sleep_until_ms(wake_at_ms).await;
                        }
                    } => TcpSplitAction::Wake,
                };

                match action {
                    TcpSplitAction::Cmd(cmd_opt) => {
                        if let Some(rl) = rate_limiter.as_ref() {
                            if ul_cap > 0 {
                                rl.refund_ul(ul_cap);
                            }
                            if dl_cap > 0 {
                                rl.refund_dl(dl_cap);
                            }
                        }
                        match handle_tx_cmd_batch(
                            torrent,
                            generation,
                            peer_key,
                            addr,
                            transport_kind,
                            cmd_opt,
                            &mut tx_rx,
                            &mut driver,
                            &mut outbound_buf,
                            &mut upload_flush,
                            &inbound_tx,
                            &clock,
                            &mut last_write_progress_ms,
                            &mut disconnect_reason,
                        )
                        .await
                        {
                            TxBatchOutcome::Continue => {}
                            TxBatchOutcome::Close | TxBatchOutcome::Disconnect => break,
                            TxBatchOutcome::AbortLocal => {
                                abort_local = true;
                                break;
                            }
                        }
                    }
                    TcpSplitAction::Write(write_res) => {
                        if let Some(rl) = rate_limiter.as_ref()
                            && dl_cap > 0
                        {
                            rl.refund_dl(dl_cap);
                        }
                        match write_res {
                            Ok(0) => {
                                if let Some(rl) = rate_limiter.as_ref() {
                                    rl.refund_ul(ul_cap);
                                }
                                disconnect_reason = Some(NetError::BrokenPipe.to_string());
                                break;
                            }
                            Ok(n) => {
                                if let Some(rl) = rate_limiter.as_ref() {
                                    rl.refund_ul(ul_cap.saturating_sub(n));
                                }
                                let take = n.min(outbound_buf.len());
                                outbound_buf.drain(..take);
                                upload_flush.on_written(take);
                                last_write_progress_ms = clock.now_ms();
                                if outbound_buf.is_empty() {
                                    let _ = wr.flush().await;
                                }
                            }
                            Err(e) => {
                                if let Some(rl) = rate_limiter.as_ref() {
                                    rl.refund_ul(ul_cap);
                                }
                                disconnect_reason = Some(e.to_string());
                                break;
                            }
                        }
                    }
                    TcpSplitAction::Read(read_res) => {
                        if let Some(rl) = rate_limiter.as_ref()
                            && ul_cap > 0
                        {
                            rl.refund_ul(ul_cap);
                        }
                        match read_res {
                            Ok(0) => {
                                if let Some(rl) = rate_limiter.as_ref() {
                                    rl.refund_dl(dl_cap);
                                }
                                break;
                            }
                            Ok(n) => {
                                if let Some(rl) = rate_limiter.as_ref() {
                                    rl.refund_dl(dl_cap.saturating_sub(n));
                                }
                                let slice = tcp_buf.get_mut(..n).unwrap_or(&mut []);
                                match handle_inbound_bytes(
                                    torrent,
                                    generation,
                                    peer_key,
                                    addr,
                                    transport_kind,
                                    slice,
                                    &mut driver,
                                    &mut pending_slabs,
                                    &mut outbound_buf,
                                    &inbound_tx,
                                    &clock,
                                    &mut last_write_progress_ms,
                                    &mut disconnect_reason,
                                )
                                .await
                                {
                                    InboundOutcome::KeepGoing { used_owned_piece } => {
                                        if used_owned_piece
                                            && disk.is_some()
                                            && driver.has_outbound_requests()
                                            && pending_slabs.is_empty()
                                        {
                                            slab_backpressure = true;
                                        }
                                    }
                                    InboundOutcome::Disconnect => break,
                                }
                            }
                            Err(e) => {
                                if let Some(rl) = rate_limiter.as_ref() {
                                    rl.refund_dl(dl_cap);
                                }
                                disconnect_reason = Some(e.to_string());
                                break;
                            }
                        }
                    }
                    TcpSplitAction::Wake => {
                        if let Some(rl) = rate_limiter.as_ref() {
                            if ul_cap > 0 {
                                rl.refund_ul(ul_cap);
                            }
                            if dl_cap > 0 {
                                rl.refund_dl(dl_cap);
                            }
                        }
                    }
                }
            }
            ActivePeerStream::TcpUnsplit(tcp) => {
                if outbound_buf.as_slices().0.is_empty() && !outbound_buf.is_empty() {
                    outbound_buf.make_contiguous();
                }
                let front_len = outbound_buf.as_slices().0.len();
                let want_ul = front_len.min(32 * 1024);
                let (ul_cap, ul_wait_ms) = if want_ul > 0 {
                    match rate_limiter.as_ref() {
                        Some(rl) => match rl.try_acquire_ul(want_ul) {
                            Ok(grant) => (grant.min(want_ul).max(1), None),
                            Err(wait) => (0, Some(wait.max(1))),
                        },
                        None => (want_ul, None),
                    }
                } else {
                    (0, None)
                };

                if ul_cap > 0 {
                    let ul_slice = outbound_buf.as_slices().0.get(..ul_cap).unwrap_or(&[]);
                    let action = tokio::select! {
                        biased;
                        cmd_opt = tx_rx.recv() => TcpUnsplitAction::Cmd(cmd_opt),
                        write_res = tcp.write(ul_slice) => TcpUnsplitAction::Write(write_res),
                        () = clock.sleep_until_ms(wake_at_ms) => TcpUnsplitAction::Wake,
                    };
                    match action {
                        TcpUnsplitAction::Cmd(cmd_opt) => {
                            if let Some(rl) = rate_limiter.as_ref() {
                                rl.refund_ul(ul_cap);
                            }
                            match handle_tx_cmd_batch(
                                torrent,
                                generation,
                                peer_key,
                                addr,
                                transport_kind,
                                cmd_opt,
                                &mut tx_rx,
                                &mut driver,
                                &mut outbound_buf,
                                &mut upload_flush,
                                &inbound_tx,
                                &clock,
                                &mut last_write_progress_ms,
                                &mut disconnect_reason,
                            )
                            .await
                            {
                                TxBatchOutcome::Continue => {}
                                TxBatchOutcome::Close | TxBatchOutcome::Disconnect => break,
                                TxBatchOutcome::AbortLocal => {
                                    abort_local = true;
                                    break;
                                }
                            }
                        }
                        TcpUnsplitAction::Write(Ok(0)) => {
                            if let Some(rl) = rate_limiter.as_ref() {
                                rl.refund_ul(ul_cap);
                            }
                            disconnect_reason = Some(NetError::BrokenPipe.to_string());
                            break;
                        }
                        TcpUnsplitAction::Write(Ok(n)) => {
                            if let Some(rl) = rate_limiter.as_ref() {
                                rl.refund_ul(ul_cap.saturating_sub(n));
                            }
                            let take = n.min(outbound_buf.len());
                            outbound_buf.drain(..take);
                            upload_flush.on_written(take);
                            last_write_progress_ms = clock.now_ms();
                            if outbound_buf.is_empty() {
                                let _ = tcp.flush().await;
                            }
                        }
                        TcpUnsplitAction::Write(Err(e)) => {
                            if let Some(rl) = rate_limiter.as_ref() {
                                rl.refund_ul(ul_cap);
                            }
                            disconnect_reason = Some(e.to_string());
                            break;
                        }
                        TcpUnsplitAction::Wake | TcpUnsplitAction::Read(_) => {
                            if let Some(rl) = rate_limiter.as_ref() {
                                rl.refund_ul(ul_cap);
                            }
                        }
                    }
                    continue;
                }

                let want_dl = if slab_backpressure { 0 } else { tcp_buf.len() };
                let (dl_cap, dl_wait_ms) = if want_dl > 0 {
                    match acquire_dl_budget(rate_limiter.as_ref(), want_dl) {
                        Ok(grant) => (grant.min(want_dl).max(1), None),
                        Err(wait) => (0, Some(wait.max(1))),
                    }
                } else {
                    (0, None)
                };
                let rate_wait_ms = match (dl_wait_ms, ul_wait_ms) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                };
                let dl_slice = tcp_buf.get_mut(..dl_cap).unwrap_or(&mut []);
                let action = tokio::select! {
                    biased;
                    cmd_opt = tx_rx.recv() => TcpUnsplitAction::Cmd(cmd_opt),
                    read_res = tcp.read(dl_slice), if dl_cap > 0 => TcpUnsplitAction::Read(read_res),
                    () = async {
                        if let Some(w) = rate_wait_ms {
                            clock.sleep_ms(w).await;
                        } else {
                            clock.sleep_until_ms(wake_at_ms).await;
                        }
                    } => TcpUnsplitAction::Wake,
                };
                match action {
                    TcpUnsplitAction::Cmd(cmd_opt) => {
                        if let Some(rl) = rate_limiter.as_ref()
                            && dl_cap > 0
                        {
                            rl.refund_dl(dl_cap);
                        }
                        match handle_tx_cmd_batch(
                            torrent,
                            generation,
                            peer_key,
                            addr,
                            transport_kind,
                            cmd_opt,
                            &mut tx_rx,
                            &mut driver,
                            &mut outbound_buf,
                            &mut upload_flush,
                            &inbound_tx,
                            &clock,
                            &mut last_write_progress_ms,
                            &mut disconnect_reason,
                        )
                        .await
                        {
                            TxBatchOutcome::Continue => {}
                            TxBatchOutcome::Close | TxBatchOutcome::Disconnect => break,
                            TxBatchOutcome::AbortLocal => {
                                abort_local = true;
                                break;
                            }
                        }
                    }
                    TcpUnsplitAction::Read(Ok(0)) => {
                        if let Some(rl) = rate_limiter.as_ref() {
                            rl.refund_dl(dl_cap);
                        }
                        break;
                    }
                    TcpUnsplitAction::Read(Ok(n)) => {
                        if let Some(rl) = rate_limiter.as_ref() {
                            rl.refund_dl(dl_cap.saturating_sub(n));
                        }
                        let slice = tcp_buf.get_mut(..n).unwrap_or(&mut []);
                        match handle_inbound_bytes(
                            torrent,
                            generation,
                            peer_key,
                            addr,
                            transport_kind,
                            slice,
                            &mut driver,
                            &mut pending_slabs,
                            &mut outbound_buf,
                            &inbound_tx,
                            &clock,
                            &mut last_write_progress_ms,
                            &mut disconnect_reason,
                        )
                        .await
                        {
                            InboundOutcome::KeepGoing { used_owned_piece } => {
                                if used_owned_piece
                                    && disk.is_some()
                                    && driver.has_outbound_requests()
                                    && pending_slabs.is_empty()
                                {
                                    slab_backpressure = true;
                                }
                            }
                            InboundOutcome::Disconnect => break,
                        }
                    }
                    TcpUnsplitAction::Read(Err(e)) => {
                        if let Some(rl) = rate_limiter.as_ref() {
                            rl.refund_dl(dl_cap);
                        }
                        disconnect_reason = Some(e.to_string());
                        break;
                    }
                    TcpUnsplitAction::Wake | TcpUnsplitAction::Write(_) => {
                        if let Some(rl) = rate_limiter.as_ref()
                            && dl_cap > 0
                        {
                            rl.refund_dl(dl_cap);
                        }
                    }
                }
            }
            ActivePeerStream::Utp {
                handle,
                conn,
                rx_channel,
                ..
            } => {
                // Admit a received uTP chunk only as far as the download limiter grants it. The
                // remainder stays in `utp_rx_pending` and no further chunk is pulled from the
                // reader task until it is delivered, so the bounded forward queue and the uTP
                // receive window push the limit back to the sender.
                let mut dl_wait_ms: Option<u64> = None;
                let mut inbound_ok = true;
                while !slab_backpressure && let Some((chunk, offset)) = utp_rx_pending.as_mut() {
                    let remaining = chunk.len().saturating_sub(*offset);
                    if remaining == 0 {
                        utp_rx_pending = None;
                        break;
                    }
                    match acquire_dl_budget(rate_limiter.as_ref(), remaining) {
                        Ok(grant) => {
                            let end = offset.saturating_add(grant.min(remaining));
                            let slice = chunk.get_mut(*offset..end).unwrap_or(&mut []);
                            *offset = end;
                            match handle_inbound_bytes(
                                torrent,
                                generation,
                                peer_key,
                                addr,
                                transport_kind,
                                slice,
                                &mut driver,
                                &mut pending_slabs,
                                &mut outbound_buf,
                                &inbound_tx,
                                &clock,
                                &mut last_write_progress_ms,
                                &mut disconnect_reason,
                            )
                            .await
                            {
                                InboundOutcome::KeepGoing { used_owned_piece } => {
                                    if used_owned_piece
                                        && disk.is_some()
                                        && driver.has_outbound_requests()
                                        && pending_slabs.is_empty()
                                    {
                                        slab_backpressure = true;
                                        break;
                                    }
                                }
                                InboundOutcome::Disconnect => {
                                    inbound_ok = false;
                                    break;
                                }
                            }
                        }
                        Err(wait) => {
                            dl_wait_ms = Some(wait.max(1));
                            break;
                        }
                    }
                }
                if !inbound_ok {
                    break;
                }
                let mut ul_wait_ms: Option<u64> = None;
                if utp_tx_fut.is_none() && !outbound_buf.is_empty() {
                    if outbound_buf.as_slices().0.is_empty() {
                        outbound_buf.make_contiguous();
                    }
                    let front_len = outbound_buf.as_slices().0.len();
                    let want = front_len.min(16 * 1024);
                    let ul_grant = match rate_limiter.as_ref() {
                        Some(rl) => rl.try_acquire_ul(want),
                        None => Ok(want),
                    };
                    match ul_grant {
                        Ok(grant) => {
                            let chunk_len = grant.min(front_len).max(1);
                            let owned = outbound_buf
                                .as_slices()
                                .0
                                .get(..chunk_len)
                                .unwrap_or(&[])
                                .to_vec();
                            outbound_buf.drain(..chunk_len);
                            upload_flush.in_transit = chunk_len;
                            let h_w = handle.clone();
                            let cid = *conn;
                            utp_tx_fut = Some(Box::pin(async move {
                                let res =
                                    h_w.send_all(cid, &owned).await.map_err(|e| e.to_string());
                                (chunk_len, res)
                            }));
                        }
                        Err(w) => {
                            ul_wait_ms = Some(w);
                        }
                    }
                }

                let dl_blocked = utp_rx_pending.is_some() || slab_backpressure;
                let rate_wait_ms = match (dl_wait_ms, ul_wait_ms) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                };

                tokio::select! {
                    biased;
                    cmd_opt = tx_rx.recv() => {
                        match handle_tx_cmd_batch(
                            torrent,
                            generation,
                            peer_key,
                            addr,
                            transport_kind,
                            cmd_opt,
                            &mut tx_rx,
                            &mut driver,
                            &mut outbound_buf,
                            &mut upload_flush,
                            &inbound_tx,
                            &clock,
                            &mut last_write_progress_ms,
                            &mut disconnect_reason,
                        )
                        .await
                        {
                            TxBatchOutcome::Continue => {}
                            TxBatchOutcome::Close | TxBatchOutcome::Disconnect => break,
                            TxBatchOutcome::AbortLocal => {
                                abort_local = true;
                                break;
                            }
                        }
                    }
                    send_res = async {
                        match utp_tx_fut.as_mut() {
                            Some(fut) => fut.await,
                            None => std::future::pending().await,
                        }
                    }, if utp_tx_fut.is_some() => {
                        utp_tx_fut = None;
                        upload_flush.in_transit = 0;
                        let (sent_len, res) = send_res;
                        if let Err(e) = res {
                            disconnect_reason = Some(e);
                            break;
                        }
                        upload_flush.on_written(sent_len);
                        last_write_progress_ms = clock.now_ms();
                    }
                    chunk_opt = rx_channel.recv(), if !dl_blocked => {
                        match chunk_opt {
                            None => break,
                            Some(Ok(ref v)) if v.is_empty() => break,
                            Some(Ok(chunk)) => {
                                // Delivered (and charged) at the top of the next iteration.
                                utp_rx_pending = Some((chunk, 0));
                            }
                            Some(Err(e)) => {
                                disconnect_reason = Some(e.to_string());
                                break;
                            }
                        }
                    }
                    () = async {
                        if let Some(w) = rate_wait_ms {
                            clock.sleep_ms(w).await;
                        } else {
                            clock.sleep_until_ms(wake_at_ms).await;
                        }
                    } => {}
                }
            }
        }
    }

    drop(utp_tx_fut);
    if abort_local {
        stream.abort_local().await;
    } else {
        stream.shutdown().await;
    }
    let _ = inbound_tx
        .send(PeerInboundMsg::Disconnected {
            torrent,
            generation,
            peer_key,
            reason: disconnect_reason,
        })
        .await;
}

#[allow(clippy::too_many_arguments)]
async fn drain_pending_tx_cmds(
    torrent: TorrentId,
    generation: u64,
    peer_key: PeerKey,
    addr: SocketAddr,
    transport_kind: PeerTransportKind,
    tx_rx: &mut mpsc::Receiver<PeerTxCmd>,
    driver: &mut PeerWireDriver,
    outbound_buf: &mut VecDeque<u8>,
    upload_flush: &mut UploadFlushTracker,
    inbound_tx: &mpsc::Sender<PeerInboundMsg>,
    clock: &Arc<dyn Clock>,
    last_write_progress_ms: &mut u64,
    disconnect_reason: &mut Option<String>,
) -> TxBatchOutcome {
    for _ in 0..MAX_TX_CMD_BATCH {
        match tx_rx.try_recv() {
            Ok(PeerTxCmd::Close) | Err(mpsc::error::TryRecvError::Disconnected) => {
                return TxBatchOutcome::Close;
            }
            Ok(PeerTxCmd::AbortLocal) => return TxBatchOutcome::AbortLocal,
            Ok(cmd) => {
                if !handle_peer_tx_cmd(
                    torrent,
                    generation,
                    peer_key,
                    addr,
                    transport_kind,
                    cmd,
                    driver,
                    outbound_buf,
                    upload_flush,
                    inbound_tx,
                    clock,
                    last_write_progress_ms,
                    disconnect_reason,
                )
                .await
                {
                    return TxBatchOutcome::Disconnect;
                }
            }
            Err(mpsc::error::TryRecvError::Empty) => break,
        }
    }
    TxBatchOutcome::Continue
}

#[allow(clippy::too_many_arguments)]
async fn handle_tx_cmd_batch(
    torrent: TorrentId,
    generation: u64,
    peer_key: PeerKey,
    addr: SocketAddr,
    transport_kind: PeerTransportKind,
    first: Option<PeerTxCmd>,
    tx_rx: &mut mpsc::Receiver<PeerTxCmd>,
    driver: &mut PeerWireDriver,
    outbound_buf: &mut VecDeque<u8>,
    upload_flush: &mut UploadFlushTracker,
    inbound_tx: &mpsc::Sender<PeerInboundMsg>,
    clock: &Arc<dyn Clock>,
    last_write_progress_ms: &mut u64,
    disconnect_reason: &mut Option<String>,
) -> TxBatchOutcome {
    match first {
        None | Some(PeerTxCmd::Close) => return TxBatchOutcome::Close,
        Some(PeerTxCmd::AbortLocal) => return TxBatchOutcome::AbortLocal,
        Some(cmd) => {
            if !handle_peer_tx_cmd(
                torrent,
                generation,
                peer_key,
                addr,
                transport_kind,
                cmd,
                driver,
                outbound_buf,
                upload_flush,
                inbound_tx,
                clock,
                last_write_progress_ms,
                disconnect_reason,
            )
            .await
            {
                return TxBatchOutcome::Disconnect;
            }
        }
    }
    drain_pending_tx_cmds(
        torrent,
        generation,
        peer_key,
        addr,
        transport_kind,
        tx_rx,
        driver,
        outbound_buf,
        upload_flush,
        inbound_tx,
        clock,
        last_write_progress_ms,
        disconnect_reason,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_peer_tx_cmd(
    torrent: TorrentId,
    generation: u64,
    peer_key: PeerKey,
    addr: SocketAddr,
    transport_kind: PeerTransportKind,
    cmd: PeerTxCmd,
    driver: &mut PeerWireDriver,
    outbound_buf: &mut VecDeque<u8>,
    upload_flush: &mut UploadFlushTracker,
    inbound_tx: &mpsc::Sender<PeerInboundMsg>,
    clock: &Arc<dyn Clock>,
    last_write_progress_ms: &mut u64,
    disconnect_reason: &mut Option<String>,
) -> bool {
    let is_meta_update = matches!(cmd, PeerTxCmd::UpdateMetadata { .. });
    let piece_payload_len = match &cmd {
        PeerTxCmd::SendMessage(PeerMessage::Piece { data, .. }) => {
            Some(u32::try_from(data.len()).unwrap_or(u32::MAX))
        }
        _ => None,
    };
    if let Err(e) = apply_tx_cmd(driver, cmd) {
        *disconnect_reason = Some(e.to_string());
        return false;
    }
    let out = driver.take_outbound();
    if let Err(e) = queue_outbound_bytes(outbound_buf, &out, clock.now_ms(), last_write_progress_ms)
    {
        *disconnect_reason = Some(e);
        return false;
    }
    if let Some(payload_len) = piece_payload_len {
        // Marked even if the driver queued nothing for it, so the swarm's in-flight accounting
        // is always credited back once everything ahead of it has been written.
        upload_flush.on_piece_queued(outbound_buf.len(), payload_len);
    }
    if is_meta_update && driver.peer_bitfield().have_count() > 0 {
        let _ = inbound_tx
            .send(PeerInboundMsg::WireEvents {
                torrent,
                generation,
                peer_key,
                addr,
                transport: transport_kind,
                encrypted: driver.is_encrypted(),
                events: vec![PeerWireEvent::BitfieldInitialized],
                blocks: Vec::new(),
                updated_bitfield: Some(driver.peer_bitfield().clone()),
            })
            .await;
    }
    true
}

#[allow(clippy::too_many_arguments)]
async fn handle_inbound_bytes(
    torrent: TorrentId,
    generation: u64,
    peer_key: PeerKey,
    addr: SocketAddr,
    transport_kind: PeerTransportKind,
    slice: &mut [u8],
    driver: &mut PeerWireDriver,
    pending_slabs: &mut VecDeque<PooledBlock>,
    outbound_buf: &mut VecDeque<u8>,
    inbound_tx: &mpsc::Sender<PeerInboundMsg>,
    clock: &Arc<dyn Clock>,
    last_write_progress_ms: &mut u64,
    disconnect_reason: &mut Option<String>,
) -> InboundOutcome {
    let now_ms = clock.now_ms();
    match driver.on_bytes_in_place_with_slabs(slice, now_ms, pending_slabs) {
        Ok((events, blocks)) => {
            let used_owned_piece = blocks
                .iter()
                .any(|b| matches!(b.payload, BlockPayload::Owned(_)));
            let out = driver.take_outbound();
            if let Err(e) = queue_outbound_bytes(outbound_buf, &out, now_ms, last_write_progress_ms)
            {
                *disconnect_reason = Some(e);
                return InboundOutcome::Disconnect;
            }
            if !events.is_empty() || !blocks.is_empty() {
                let bf = if events
                    .iter()
                    .any(|e| matches!(e, PeerWireEvent::BitfieldInitialized))
                {
                    Some(driver.peer_bitfield().clone())
                } else {
                    None
                };
                if inbound_tx
                    .send(PeerInboundMsg::WireEvents {
                        torrent,
                        generation,
                        peer_key,
                        addr,
                        transport: transport_kind,
                        encrypted: driver.is_encrypted(),
                        events,
                        blocks,
                        updated_bitfield: bf,
                    })
                    .await
                    .is_err()
                {
                    return InboundOutcome::Disconnect;
                }
            }
            InboundOutcome::KeepGoing { used_owned_piece }
        }
        Err(e) => {
            *disconnect_reason = Some(e.to_string());
            InboundOutcome::Disconnect
        }
    }
}

fn apply_tx_cmd(driver: &mut PeerWireDriver, cmd: PeerTxCmd) -> Result<(), WireError> {
    match cmd {
        PeerTxCmd::SendMessage(msg) => driver.send_message(&msg),
        PeerTxCmd::SendExtendedHandshake {
            metadata_size,
            listen_port,
            client_version,
            upload_only,
        } => {
            driver.send_extended_handshake(metadata_size, listen_port, client_version, upload_only)
        }
        PeerTxCmd::SendUtMetadata(msg) => driver.send_ut_metadata(&msg),
        PeerTxCmd::SendUtPex(msg) => driver.send_ut_pex(&msg),
        PeerTxCmd::SendUtHolepunch(msg) => driver.send_ut_holepunch(&msg),
        PeerTxCmd::SendOurBitfield {
            have_bits,
            have_count,
            super_seeding,
        } => driver.send_our_bitfield(&have_bits, have_count, super_seeding),
        PeerTxCmd::SendAllowedFast => {
            let _ = driver.send_allowed_fast_set()?;
            Ok(())
        }
        PeerTxCmd::SetAmChoking(choke) => driver.set_am_choking(choke),
        PeerTxCmd::SetAmInterested(int) => driver.set_am_interested(int),
        PeerTxCmd::QueueRequest {
            index,
            begin,
            length,
        } => driver.queue_request(index, begin, length),
        PeerTxCmd::SendCancel {
            index,
            begin,
            length,
        } => driver.send_cancel(index, begin, length),
        PeerTxCmd::ClearInboundRequest {
            index,
            begin,
            length,
        } => {
            driver.clear_inbound_request(index, begin, length);
            Ok(())
        }
        PeerTxCmd::UpdateMetadata {
            num_pieces,
            piece_length,
            total_length,
            is_private,
        } => driver.on_metadata_known(num_pieces, piece_length, total_length, is_private),
        PeerTxCmd::Close | PeerTxCmd::AbortLocal => Ok(()),
    }
}

/// Reads initial bytes on an accepted inbound stream using an explicit slice of info-hashes.
pub async fn handshake_inbound_stream(
    stream: PeerStream,
    peer_ip: IpAddr,
    local_peer_id: PeerId,
    allowed_hashes: &[InfoHashV1],
    mse_policy: MsePolicy,
    handshake_timeout_ms: u64,
    clock: &Arc<dyn Clock>,
) -> Result<
    (
        PeerHandshake,
        Vec<PeerWireEvent>,
        PeerWireDriver,
        PeerStream,
    ),
    String,
> {
    let dummy_ih = allowed_hashes
        .first()
        .copied()
        .unwrap_or(InfoHashV1([0_u8; 20]));
    let local_hs = PeerHandshake::new(dummy_ih, local_peer_id)
        .with_dht(false)
        .with_fast(true)
        .with_extended(true)
        .with_v2(true);
    let cfg = PeerDriverConfig {
        mse_policy,
        metadata_known: false,
        handshake_timeout_ms,
        ..PeerDriverConfig::default()
    };
    let start_ms = clock.now_ms();
    let driver =
        PeerWireDriver::new_inbound(peer_ip, local_hs, allowed_hashes, None, cfg, start_ms)
            .map_err(|e| e.to_string())?;
    drive_inbound_handshake(stream, driver, handshake_timeout_ms, start_ms, clock).await
}

/// Reads initial bytes on an accepted inbound stream using an $O(1)$ [`MseReq2Resolver`].
pub async fn handshake_inbound_stream_with_resolver(
    stream: PeerStream,
    peer_ip: IpAddr,
    local_peer_id: PeerId,
    resolver: MseReq2Resolver,
    mse_policy: MsePolicy,
    handshake_timeout_ms: u64,
    clock: &Arc<dyn Clock>,
) -> Result<
    (
        PeerHandshake,
        Vec<PeerWireEvent>,
        PeerWireDriver,
        PeerStream,
    ),
    String,
> {
    let local_hs = PeerHandshake::new(InfoHashV1([0_u8; 20]), local_peer_id)
        .with_dht(false)
        .with_fast(true)
        .with_extended(true)
        .with_v2(true);
    let cfg = PeerDriverConfig {
        mse_policy,
        metadata_known: false,
        handshake_timeout_ms,
        ..PeerDriverConfig::default()
    };
    let start_ms = clock.now_ms();
    let driver =
        PeerWireDriver::new_inbound_with_resolver(peer_ip, local_hs, resolver, None, cfg, start_ms)
            .map_err(|e| e.to_string())?;
    drive_inbound_handshake(stream, driver, handshake_timeout_ms, start_ms, clock).await
}

async fn drive_inbound_handshake(
    mut stream: PeerStream,
    mut driver: PeerWireDriver,
    handshake_timeout_ms: u64,
    start_ms: u64,
    clock: &Arc<dyn Clock>,
) -> Result<
    (
        PeerHandshake,
        Vec<PeerWireEvent>,
        PeerWireDriver,
        PeerStream,
    ),
    String,
> {
    let mut buf = vec![0_u8; 4096];
    let deadline_ms = start_ms.saturating_add(handshake_timeout_ms);

    loop {
        let now_ms = clock.now_ms();
        if now_ms >= deadline_ms {
            return Err("inbound handshake timeout".to_owned());
        }
        let events = match &mut stream {
            PeerStream::Tcp(tcp) => {
                let n = tokio::select! {
                    biased;
                    res = tcp.read(&mut buf) => {
                        let n = res.map_err(|e| e.to_string())?;
                        if n == 0 {
                            return Err("inbound EOF during handshake".to_owned());
                        }
                        n
                    }
                    _ = clock.sleep_until_ms(deadline_ms) => {
                        return Err("inbound handshake timeout".to_owned());
                    }
                };
                let slice = buf.get_mut(..n).unwrap_or(&mut []);
                driver
                    .on_bytes_in_place(slice, clock.now_ms())
                    .map_err(|e| e.to_string())?
            }
            PeerStream::Utp { rx_channel, .. } => {
                let mut chunk = tokio::select! {
                    biased;
                    opt = rx_channel.recv() => {
                        match opt {
                            None => return Err("inbound uTP EOF during handshake".to_owned()),
                            Some(Ok(v)) if v.is_empty() => return Err("inbound uTP EOF during handshake".to_owned()),
                            Some(Ok(v)) => v,
                            Some(Err(e)) => return Err(e.to_string()),
                        }
                    }
                    _ = clock.sleep_until_ms(deadline_ms) => {
                        return Err("inbound uTP handshake timeout".to_owned());
                    }
                };
                driver
                    .on_bytes_in_place(&mut chunk, clock.now_ms())
                    .map_err(|e| e.to_string())?
            }
        };

        let out = driver.take_outbound();
        if !out.is_empty() {
            tokio::select! {
                biased;
                res = stream.write_all(&out) => {
                    res?;
                }
                _ = clock.sleep_until_ms(deadline_ms) => {
                    return Err("inbound handshake write timeout".to_owned());
                }
            }
        }
        let mut completed_hs = None;
        let mut trailing = Vec::new();
        for ev in events {
            if let PeerWireEvent::HandshakeCompleted(hs) = ev
                && completed_hs.is_none()
            {
                completed_hs = Some(hs);
            } else {
                trailing.push(ev);
            }
        }
        if let Some(hs) = completed_hs {
            return Ok((hs, trailing, driver, stream));
        }
    }
}
