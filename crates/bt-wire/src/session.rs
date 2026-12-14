//! Sans-I/O peer wire protocol session state machine (BEP 3/6/9/10/11/21/52/54/55 + timeouts).

use std::collections::{BTreeSet, HashSet};

use crate::codec::{DEFAULT_MAX_EXTENDED_SIZE, MAX_BEP52_HASHES_FRAME_SIZE};
use std::net::IpAddr;

use bt_metainfo::InfoHashV1;

use crate::codec::{
    DEFAULT_MAX_BLOCK_SIZE, DEFAULT_MAX_FRAME_SIZE, StandardWireCodec, WireConfig, WireRingBuffer,
};
use crate::extended::{
    Bep10Registry, DontHaveMsg, EXT_LT_DONTHAVE, EXT_UPLOAD_ONLY, EXT_UT_HOLEPUNCH,
    EXT_UT_METADATA, EXT_UT_PEX, ExtendedHandshake, HolepunchMsg, PexConfig, PexRateLimiter,
    UploadOnlyMsg, UtMetadataMsg, UtPexMsg,
};
use crate::fast::{DEFAULT_ALLOWED_FAST_SET_SIZE, allowed_fast_for_peer};
use crate::mse::{MseInitiator, MseResponder, MseSessionMode, MseStepOutcome};
use crate::{MsePolicy, PeerHandshake, PeerMessage, PeerWireCodec, WireError};

/// Default handshake timeout (10 seconds).
pub const DEFAULT_HANDSHAKE_TIMEOUT_MS: u64 = 10_000;
/// Default idle peer timeout after handshake completes (120 seconds).
pub const DEFAULT_PEER_TIMEOUT_MS: u64 = 120_000;
/// Default maximum allowed choked non-allowed-fast requests before disconnect.
pub const DEFAULT_MAX_CHOKED_VIOLATIONS: u32 = 16;

/// Configuration for a [`PeerWireSession`].
#[derive(Clone, Debug)]
pub struct PeerWireSessionConfig {
    pub mse_policy: MsePolicy,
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

impl Default for PeerWireSessionConfig {
    fn default() -> Self {
        Self {
            mse_policy: MsePolicy::Preferred,
            num_pieces: 1,
            piece_length: DEFAULT_MAX_BLOCK_SIZE,
            total_length: u64::from(DEFAULT_MAX_BLOCK_SIZE),
            is_private: false,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            max_block_size: DEFAULT_MAX_BLOCK_SIZE,
            max_metadata_size: crate::extended::DEFAULT_MAX_METADATA_SIZE,
            max_inbound_requests: 250,
            allowed_fast_set_size: DEFAULT_ALLOWED_FAST_SET_SIZE,
            handshake_timeout_ms: DEFAULT_HANDSHAKE_TIMEOUT_MS,
            peer_timeout_ms: DEFAULT_PEER_TIMEOUT_MS,
            pex_config: PexConfig::default(),
            allow_local_holepunch: false,
        }
    }
}

/// Safe bit-packed representation of a peer's piece availability (`BEP 3/6/54`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerBitfield {
    num_pieces: u32,
    bytes: Vec<u8>,
    have_count: u32,
}

impl PeerBitfield {
    /// Creates an empty bitfield (`HaveNone`) for `num_pieces`.
    #[must_use]
    pub fn empty(num_pieces: u32) -> Self {
        let len = Self::expected_byte_len(num_pieces);
        Self {
            num_pieces,
            bytes: vec![0_u8; len],
            have_count: 0,
        }
    }

    /// Creates a full bitfield (`HaveAll`) with canonical zeroed trailing spare bits.
    #[must_use]
    pub fn full(num_pieces: u32) -> Self {
        let len = Self::expected_byte_len(num_pieces);
        let mut bytes = vec![0xFF_u8; len];
        let rem = num_pieces.checked_rem(8).unwrap_or(0);
        if rem != 0
            && let Some(last) = bytes.last_mut()
        {
            let shift = 8_u32.saturating_sub(rem);
            let mask = (!0_u8).checked_shl(shift).unwrap_or(0);
            *last = mask;
        }
        Self {
            num_pieces,
            bytes,
            have_count: num_pieces,
        }
    }

    /// Parses a wire `BITFIELD` payload, strictly rejecting wrong byte lengths and
    /// any non-zero trailing spare bits.
    pub fn from_wire(num_pieces: u32, payload: &[u8]) -> Result<Self, WireError> {
        let expected_len = Self::expected_byte_len(num_pieces);
        if payload.len() != expected_len {
            return Err(WireError::InvalidBitfield);
        }
        let rem = num_pieces.checked_rem(8).unwrap_or(0);
        if rem != 0
            && let Some(&last) = payload.last()
        {
            let spare_bits = 8_u32.saturating_sub(rem);
            let valid_mask = (!0_u8).checked_shl(spare_bits).unwrap_or(0);
            if (last & !valid_mask) != 0 {
                return Err(WireError::InvalidBitfield);
            }
        }
        let ones: u32 = payload.iter().map(|b| b.count_ones()).sum();
        Ok(Self {
            num_pieces,
            bytes: payload.to_vec(),
            have_count: ones.min(num_pieces),
        })
    }

    /// Expected `BITFIELD` byte length for `num_pieces`.
    #[must_use]
    pub fn expected_byte_len(num_pieces: u32) -> usize {
        usize::try_from(num_pieces.div_ceil(8)).unwrap_or(usize::MAX)
    }

    /// Returns `true` if the peer has piece `index`.
    #[must_use]
    pub fn has(&self, index: u32) -> bool {
        if index >= self.num_pieces {
            return false;
        }
        let byte_idx = usize::try_from(index / 8).unwrap_or(usize::MAX);
        let bit_pos = 7_u32.saturating_sub(index.checked_rem(8).unwrap_or(0));
        let mask = 1_u8.checked_shl(bit_pos).unwrap_or(0);
        self.bytes.get(byte_idx).is_some_and(|&b| (b & mask) != 0)
    }

    /// Marks `index` as possessed (`HAVE`), returning `Err` if `index >= num_pieces`.
    pub fn set_have(&mut self, index: u32) -> Result<bool, WireError> {
        if index >= self.num_pieces {
            return Err(WireError::ProtocolViolation(format!(
                "piece index {index} out of bounds ({})",
                self.num_pieces
            )));
        }
        let byte_idx = usize::try_from(index / 8).unwrap_or(usize::MAX);
        let bit_pos = 7_u32.saturating_sub(index.checked_rem(8).unwrap_or(0));
        let mask = 1_u8.checked_shl(bit_pos).unwrap_or(0);
        let Some(slot) = self.bytes.get_mut(byte_idx) else {
            return Err(WireError::InvalidBitfield);
        };
        let was_set = (*slot & mask) != 0;
        if !was_set {
            *slot |= mask;
            self.have_count = self.have_count.saturating_add(1);
        }
        Ok(!was_set)
    }

    /// Safely clears `index` (`lt_donthave`), rejecting invalid indices without underflow or panic.
    pub fn clear_have(&mut self, index: u32) -> Result<bool, WireError> {
        if index >= self.num_pieces {
            return Err(WireError::ProtocolViolation(format!(
                "lt_donthave index {index} out of bounds ({})",
                self.num_pieces
            )));
        }
        let byte_idx = usize::try_from(index / 8).unwrap_or(usize::MAX);
        let bit_pos = 7_u32.saturating_sub(index.checked_rem(8).unwrap_or(0));
        let mask = 1_u8.checked_shl(bit_pos).unwrap_or(0);
        let Some(slot) = self.bytes.get_mut(byte_idx) else {
            return Err(WireError::InvalidBitfield);
        };
        let was_set = (*slot & mask) != 0;
        if was_set {
            *slot &= !mask;
            self.have_count = self.have_count.saturating_sub(1);
        }
        Ok(was_set)
    }

    /// Returns the count of pieces the peer currently possesses.
    #[must_use]
    pub const fn have_count(&self) -> u32 {
        self.have_count
    }

    /// Returns `true` if the peer possesses every piece in the torrent.
    #[must_use]
    pub const fn is_seed(&self) -> bool {
        self.num_pieces > 0 && self.have_count == self.num_pieces
    }
}

/// High-level decoded events surfaced by [`PeerWireSession`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerWireEvent {
    HandshakeCompleted(PeerHandshake),
    KeepAlive,
    Choke,
    Unchoke,
    Interested,
    NotInterested,
    Have(u32),
    BitfieldInitialized,
    Request {
        index: u32,
        begin: u32,
        length: u32,
        via_allowed_fast: bool,
    },
    Piece {
        index: u32,
        begin: u32,
        data: Vec<u8>,
    },
    Cancel {
        index: u32,
        begin: u32,
        length: u32,
    },
    Port(u16),
    SuggestPiece(u32),
    RejectRequest {
        index: u32,
        begin: u32,
        length: u32,
    },
    AllowedFast(u32),
    ExtendedHandshake(ExtendedHandshake),
    UtMetadata(UtMetadataMsg),
    UtPex(UtPexMsg),
    UploadOnly(bool),
    LtDontHave(u32),
    UtHolepunch(HolepunchMsg),
    UnknownExtended {
        id: u8,
        payload: Vec<u8>,
    },
    HashRequest {
        pieces_root: [u8; 32],
        base_layer: u8,
        index: u32,
        length: u32,
        proof_layers: u8,
    },
    Hashes {
        pieces_root: [u8; 32],
        base_layer: u8,
        index: u32,
        length: u32,
        proof_layers: u8,
        hashes: Vec<[u8; 32]>,
    },
    HashReject {
        pieces_root: [u8; 32],
        base_layer: u8,
        index: u32,
        length: u32,
        proof_layers: u8,
    },
}

#[derive(Clone, Debug)]
enum TransportHandshake {
    Initiator(MseInitiator),
    Responder(MseResponder),
    Ready(MseSessionMode),
}

/// Complete sans-I/O per-peer wire session managing MSE/PE, BEP 3/6/9/10/11/21/52/54/55,
/// bitfield state, request tracking, and Slowloris/idle timeouts.
#[derive(Clone, Debug)]
pub struct PeerWireSession {
    config: PeerWireSessionConfig,
    peer_ip: IpAddr,
    local_handshake: PeerHandshake,
    expected_info_hash: Option<InfoHashV1>,
    transport: TransportHandshake,
    remote_handshake: Option<PeerHandshake>,
    codec: StandardWireCodec,
    rx_ring: WireRingBuffer,
    tx_queue: Vec<u8>,
    peer_bitfield: PeerBitfield,
    saw_initial_bitfield: bool,
    saw_any_have: bool,
    am_choking: bool,
    am_interested: bool,
    peer_choking: bool,
    peer_interested: bool,
    local_allowed_fast: HashSet<u32>,
    remote_allowed_fast: HashSet<u32>,
    outbound_requests: BTreeSet<(u32, u32, u32)>,
    inbound_requests: BTreeSet<(u32, u32, u32)>,
    choked_violations: u32,
    bep10: Bep10Registry,
    pex_limiter: PexRateLimiter,
    connected_at_ms: u64,
    last_message_at_ms: u64,
}

impl PeerWireSession {
    /// Creates an outbound peer session (sending MSE or plaintext BT handshake immediately).
    pub fn new_outbound(
        peer_ip: IpAddr,
        local_handshake: PeerHandshake,
        config: PeerWireSessionConfig,
        now_ms: u64,
    ) -> Result<Self, WireError> {
        let mut hs_bytes = Vec::with_capacity(crate::handshake::HANDSHAKE_LEN);
        local_handshake.encode(&mut hs_bytes);
        let init = MseInitiator::new(config.mse_policy, local_handshake.info_hash, hs_bytes)?;
        let expected = Some(local_handshake.info_hash);
        Ok(Self::build(
            peer_ip,
            local_handshake,
            expected,
            config,
            TransportHandshake::Initiator(init),
            now_ms,
        ))
    }

    /// Creates an inbound peer session supporting multi-torrent MSE `SKEY` demux.
    pub fn new_inbound(
        peer_ip: IpAddr,
        local_handshake: PeerHandshake,
        allowed_hashes: &[InfoHashV1],
        expected_info_hash: Option<InfoHashV1>,
        config: PeerWireSessionConfig,
        now_ms: u64,
    ) -> Result<Self, WireError> {
        let resp = MseResponder::new(config.mse_policy, allowed_hashes)?;
        Ok(Self::build(
            peer_ip,
            local_handshake,
            expected_info_hash,
            config,
            TransportHandshake::Responder(resp),
            now_ms,
        ))
    }

    fn build(
        peer_ip: IpAddr,
        local_handshake: PeerHandshake,
        expected_info_hash: Option<InfoHashV1>,
        config: PeerWireSessionConfig,
        mut transport: TransportHandshake,
        now_ms: u64,
    ) -> Self {
        let mut tx_queue = Vec::new();
        if let TransportHandshake::Initiator(ref mut init) = transport {
            tx_queue.extend_from_slice(&init.take_outbound());
        }
        let expected_bf_len =
            u32::try_from(PeerBitfield::expected_byte_len(config.num_pieces)).ok();
        let geometry_max = expected_bf_len
            .unwrap_or(0)
            .saturating_add(1)
            .max(config.max_block_size.saturating_add(9))
            .max(DEFAULT_MAX_EXTENDED_SIZE.saturating_add(2))
            .max(MAX_BEP52_HASHES_FRAME_SIZE)
            .min(config.max_frame_size);
        let codec = StandardWireCodec::with_config(WireConfig {
            max_frame_size: config.max_frame_size,
            expected_bitfield_len: expected_bf_len,
            max_piece_data_size: Some(config.max_block_size),
        })
        .with_max_extended_size(DEFAULT_MAX_EXTENDED_SIZE);
        let rx_ring = WireRingBuffer::with_max_frame_size(geometry_max);
        let bep10 = Bep10Registry::with_standard_defaults(config.is_private);
        let pex_limiter = PexRateLimiter::new(config.pex_config);
        let peer_bitfield = PeerBitfield::empty(config.num_pieces);

        Self {
            config,
            peer_ip,
            local_handshake,
            expected_info_hash,
            transport,
            remote_handshake: None,
            codec,
            rx_ring,
            tx_queue,
            peer_bitfield,
            saw_initial_bitfield: false,
            saw_any_have: false,
            am_choking: true,
            am_interested: false,
            peer_choking: true,
            peer_interested: false,
            local_allowed_fast: HashSet::new(),
            remote_allowed_fast: HashSet::new(),
            outbound_requests: BTreeSet::new(),
            inbound_requests: BTreeSet::new(),
            choked_violations: 0,
            bep10,
            pex_limiter,
            connected_at_ms: now_ms,
            last_message_at_ms: now_ms,
        }
    }

    /// Drains all encrypted/plaintext outbound bytes ready for socket transmission.
    pub fn take_outbound(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.tx_queue)
    }

    /// Returns `true` if the peer BitTorrent handshake has been received and validated.
    #[must_use]
    pub const fn is_handshake_complete(&self) -> bool {
        self.remote_handshake.is_some()
    }

    /// Returns `true` if `am_choking == false` or the peer is choking us.
    #[must_use]
    pub const fn peer_choking(&self) -> bool {
        self.peer_choking
    }

    /// Returns the peer's tracked bitfield state.
    #[must_use]
    pub const fn peer_bitfield(&self) -> &PeerBitfield {
        &self.peer_bitfield
    }

    /// Returns the set of `ALLOWED_FAST` pieces we granted the remote peer.
    #[must_use]
    pub const fn local_allowed_fast(&self) -> &HashSet<u32> {
        &self.local_allowed_fast
    }

    /// Returns the set of `ALLOWED_FAST` pieces the remote peer granted us.
    #[must_use]
    pub const fn remote_allowed_fast(&self) -> &HashSet<u32> {
        &self.remote_allowed_fast
    }

    /// Returns our currently tracked pending outbound requests `(index, begin, length)`.
    #[must_use]
    pub const fn pending_outbound_requests(&self) -> &BTreeSet<(u32, u32, u32)> {
        &self.outbound_requests
    }

    /// Returns the active BEP 10 extension registry.
    #[must_use]
    pub const fn bep10(&self) -> &Bep10Registry {
        &self.bep10
    }

    /// Returns `true` if MSE stream encryption is active.
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        matches!(
            self.transport,
            TransportHandshake::Ready(MseSessionMode::Encrypted(_))
        )
    }

    /// Generates and sends our canonical BEP 6 `ALLOWED_FAST` set to the peer (excluding pieces
    /// the peer already advertised), returning the sent piece indices.
    pub fn send_allowed_fast_set(&mut self) -> Result<Vec<u32>, WireError> {
        let Some(ref remote_hs) = self.remote_handshake else {
            return Err(WireError::MalformedHandshake);
        };
        if !self.local_handshake.supports_fast() || !remote_hs.supports_fast() {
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

    /// Sets `am_choking` and queues a `Choke` or `Unchoke` frame.
    pub fn set_am_choking(&mut self, choking: bool) -> Result<(), WireError> {
        self.am_choking = choking;
        if choking {
            self.inbound_requests
                .retain(|(piece, _, _)| self.local_allowed_fast.contains(piece));
            self.send_message(&PeerMessage::Choke)
        } else {
            self.send_message(&PeerMessage::Unchoke)
        }
    }

    /// Sets `am_interested` and queues an `Interested` or `NotInterested` frame.
    pub fn set_am_interested(&mut self, interested: bool) -> Result<(), WireError> {
        self.am_interested = interested;
        if interested {
            self.send_message(&PeerMessage::Interested)
        } else {
            self.send_message(&PeerMessage::NotInterested)
        }
    }

    /// Returns whether we are currently interested in the peer.
    #[must_use]
    pub const fn am_interested(&self) -> bool {
        self.am_interested
    }

    /// Returns the number of currently tracked unfulfilled inbound block requests.
    #[must_use]
    pub fn inbound_request_count(&self) -> usize {
        self.inbound_requests.len()
    }

    /// Queues an outbound `Request` (permitting `remote_allowed_fast` pieces even while choked).
    pub fn queue_request(&mut self, index: u32, begin: u32, length: u32) -> Result<(), WireError> {
        self.validate_request_bounds(index, begin, length)?;
        if self.peer_choking && !self.remote_allowed_fast.contains(&index) {
            return Err(WireError::ProtocolViolation(
                "cannot request non-allowed-fast piece while choked by peer".to_owned(),
            ));
        }
        self.outbound_requests.insert((index, begin, length));
        self.send_message(&PeerMessage::Request {
            index,
            begin,
            length,
        })
    }

    /// Encodes and encrypts (if MSE RC4 active) an outbound [`PeerMessage`].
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
        let start = self.tx_queue.len();
        if let Err(err) = self.codec.encode(msg, &mut self.tx_queue) {
            self.tx_queue.truncate(start);
            return Err(err);
        }
        if let Some(tail) = self.tx_queue.get_mut(start..) {
            mode.encrypt_in_place(tail);
        }
        Ok(())
    }

    /// Checks handshake (absolute from `connected_at_ms`) and post-handshake idle timeouts.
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

    /// Feeds raw inbound transport bytes in place at virtual timestamp `now_ms`,
    /// decrypting `Ready(Encrypted(_))` traffic directly inside `bytes` without copying.
    pub fn on_bytes_in_place(
        &mut self,
        bytes: &mut [u8],
        now_ms: u64,
    ) -> Result<Vec<PeerWireEvent>, WireError> {
        if matches!(self.transport, TransportHandshake::Ready(_)) {
            self.on_tick(now_ms)?;
            if let TransportHandshake::Ready(ref mut mode) = self.transport {
                mode.decrypt_in_place(bytes);
            }
            return self.process_app_bytes(bytes, now_ms, Vec::new());
        }
        self.on_bytes(bytes, now_ms)
    }

    /// Feeds raw inbound transport bytes at virtual timestamp `now_ms`.
    ///
    /// Note: partial handshake bytes do NOT reset `handshake_timeout_ms`.
    pub fn on_bytes(&mut self, bytes: &[u8], now_ms: u64) -> Result<Vec<PeerWireEvent>, WireError> {
        self.on_tick(now_ms)?;

        let events = Vec::new();
        let mut app_bytes: Vec<u8>;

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
                            return Ok(events);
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
                            return Ok(events);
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
                            let mut hs_bytes = Vec::with_capacity(crate::handshake::HANDSHAKE_LEN);
                            self.local_handshake.encode(&mut hs_bytes);
                            let mut mode = mode;
                            mode.encrypt(&mut hs_bytes);
                            self.tx_queue.extend_from_slice(&hs_bytes);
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
                if !mode.is_encrypted() {
                    self.transport = TransportHandshake::Ready(mode);
                    return self.process_app_bytes(bytes, now_ms, events);
                }
                self.transport = TransportHandshake::Ready(MseSessionMode::Plaintext);
                app_bytes = bytes.to_vec();
                mode.decrypt_in_place(&mut app_bytes);
                self.transport = TransportHandshake::Ready(mode);
            }
        }

        self.process_app_bytes(&app_bytes, now_ms, events)
    }

    fn process_app_bytes(
        &mut self,
        mut slice: &[u8],
        now_ms: u64,
        mut events: Vec<PeerWireEvent>,
    ) -> Result<Vec<PeerWireEvent>, WireError> {
        if slice.is_empty() {
            return Ok(events);
        }

        if self.remote_handshake.is_none() {
            // Buffer up to HANDSHAKE_LEN for BT handshake.
            let needed = crate::handshake::HANDSHAKE_LEN.saturating_sub(self.rx_ring.len());
            let take = slice.len().min(needed);
            if let Some((hs_part, rest)) = slice.split_at_checked(take) {
                self.rx_ring.push_slice(hs_part)?;
                slice = rest;
            }
            let contig = self.rx_ring.make_contiguous();
            match PeerHandshake::decode(contig)? {
                None => return Ok(events),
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

        // Feed remaining bytes incrementally through ring buffer + codec so oversized frames fail
        // immediately before large allocations.
        let mut decoded = Vec::new();
        self.rx_ring
            .feed_and_decode(slice, &mut self.codec, &mut decoded)?;
        for msg in decoded {
            self.last_message_at_ms = now_ms;
            if let Some(ev) = self.apply_message(msg, now_ms)? {
                events.push(ev);
            }
        }

        Ok(events)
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
                // Unless BEP 6 fast is negotiated, choking implicitly cancels pending requests;
                // under BEP 6, the peer sends explicit RejectRequest messages.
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
                let _ = self.peer_bitfield.set_have(idx)?;
                self.saw_any_have = true;
                Ok(Some(PeerWireEvent::Have(idx)))
            }
            PeerMessage::Bitfield(bytes) => {
                if self.saw_initial_bitfield || self.saw_any_have {
                    return Err(WireError::ProtocolViolation(
                        "unexpected Bitfield after initial piece state".to_owned(),
                    ));
                }
                self.peer_bitfield = PeerBitfield::from_wire(self.config.num_pieces, &bytes)?;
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
                self.peer_bitfield = PeerBitfield::full(self.config.num_pieces);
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
                self.peer_bitfield = PeerBitfield::empty(self.config.num_pieces);
                self.saw_initial_bitfield = true;
                Ok(Some(PeerWireEvent::BitfieldInitialized))
            }
            PeerMessage::SuggestPiece(idx) => {
                if !fast_negotiated {
                    return Err(WireError::ProtocolViolation(
                        "received SuggestPiece without BEP 6 reserved bit".to_owned(),
                    ));
                }
                if idx >= self.config.num_pieces {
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
                if idx >= self.config.num_pieces {
                    return Err(WireError::ProtocolViolation(format!(
                        "AllowedFast index {idx} out of bounds"
                    )));
                }
                if self.remote_allowed_fast.len() < 1024 {
                    self.remote_allowed_fast.insert(idx);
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
                self.validate_request_bounds(index, begin, length)?;
                let via_allowed_fast = self.local_allowed_fast.contains(&index);
                if self.am_choking && !via_allowed_fast {
                    self.choked_violations = self.choked_violations.saturating_add(1);
                    if self.choked_violations >= DEFAULT_MAX_CHOKED_VIOLATIONS {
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
                self.validate_request_bounds(index, begin, len_u32)?;
                self.outbound_requests.remove(&(index, begin, len_u32));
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
                        "received Extended message without BEP 10 reserved bit".to_owned(),
                    ));
                }
                if id == 0 {
                    let hs = ExtendedHandshake::decode(&payload)?;
                    self.bep10.apply_remote_handshake(&hs);
                    return Ok(Some(PeerWireEvent::ExtendedHandshake(hs)));
                }
                let Some(ext_name) = self.bep10.lookup_local(id).map(str::to_owned) else {
                    return Err(WireError::ProtocolViolation(format!(
                        "received disabled or unregistered BEP 10 extension id {id}"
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
                                "ut_pex forbidden on private torrent (BEP 27)".to_owned(),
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
                        let _ = self.peer_bitfield.clear_have(piece)?;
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
            } => Ok(Some(PeerWireEvent::HashRequest {
                pieces_root,
                base_layer,
                index,
                length,
                proof_layers,
            })),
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
        if length == 0 || length > self.config.max_block_size {
            return Err(WireError::ProtocolViolation(format!(
                "invalid block length {length} (max {})",
                self.config.max_block_size
            )));
        }
        if index >= self.config.num_pieces {
            return Err(WireError::ProtocolViolation(format!(
                "piece index {index} out of bounds ({})",
                self.config.num_pieces
            )));
        }
        let piece_len = self.piece_size_for(index);
        let end = u64::from(begin).saturating_add(u64::from(length));
        if end > piece_len {
            return Err(WireError::ProtocolViolation(format!(
                "block range {begin}..{end} exceeds piece {index} length {piece_len}"
            )));
        }
        Ok(())
    }

    fn piece_size_for(&self, index: u32) -> u64 {
        let pl = u64::from(self.config.piece_length);
        let offset = u64::from(index).saturating_mul(pl);
        if offset >= self.config.total_length {
            return 0;
        }
        self.config.total_length.saturating_sub(offset).min(pl)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_metainfo::PeerId;
    use std::net::Ipv4Addr;

    #[test]
    fn send_message_encodes_in_place_into_tx_queue_and_rolls_back_on_error() {
        let ih = InfoHashV1([0x24_u8; 20]);
        let hs_a = PeerHandshake::new(ih, PeerId([0x11_u8; 20]));
        let hs_b = PeerHandshake::new(ih, PeerId([0x22_u8; 20]));
        let cfg = PeerWireSessionConfig {
            mse_policy: MsePolicy::Required,
            num_pieces: 4,
            piece_length: 16_384,
            total_length: 65_536,
            ..PeerWireSessionConfig::default()
        };
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let mut init = match PeerWireSession::new_outbound(ip, hs_a, cfg.clone(), 0) {
            Ok(s) => s,
            Err(e) => panic!("new_outbound failed: {e}"),
        };
        let mut resp = match PeerWireSession::new_inbound(ip, hs_b, &[ih], Some(ih), cfg, 0) {
            Ok(s) => s,
            Err(e) => panic!("new_inbound failed: {e}"),
        };

        // Drive MSE + BT handshake to Ready(Encrypted).
        for step in 0..8_usize {
            let out_i = init.take_outbound();
            if !out_i.is_empty() {
                let _ = match resp.on_bytes(&out_i, u64::try_from(step).unwrap_or(0)) {
                    Ok(ev) => ev,
                    Err(e) => panic!("resp.on_bytes failed: {e}"),
                };
            }
            let out_r = resp.take_outbound();
            if !out_r.is_empty() {
                let _ = match init.on_bytes(&out_r, u64::try_from(step).unwrap_or(0)) {
                    Ok(ev) => ev,
                    Err(e) => panic!("init.on_bytes failed: {e}"),
                };
            }
            if init.is_handshake_complete() && resp.is_handshake_complete() {
                break;
            }
        }
        assert!(init.is_encrypted());
        assert!(init.is_handshake_complete());
        assert!(resp.is_handshake_complete());

        // Send two consecutive messages without clearing tx_queue in between.
        assert!(init.send_message(&PeerMessage::Interested).is_ok());
        let len_after_first = init.tx_queue.len();
        assert!(init.send_message(&PeerMessage::Have(2)).is_ok());
        assert!(init.tx_queue.len() > len_after_first);

        // Oversized message failing codec.encode must leave tx_queue untouched.
        let prev_len = init.tx_queue.len();
        let huge = vec![0_u8; DEFAULT_MAX_FRAME_SIZE as usize];
        assert!(matches!(
            init.send_message(&PeerMessage::Bitfield(huge)),
            Err(WireError::FrameTooLarge(_))
        ));
        assert_eq!(init.tx_queue.len(), prev_len);

        // Responder decrypts and decodes both messages cleanly in order.
        let wire_bytes = init.take_outbound();
        let events = match resp.on_bytes(&wire_bytes, 10) {
            Ok(ev) => ev,
            Err(e) => panic!("resp decode failed: {e}"),
        };
        assert_eq!(
            events,
            vec![PeerWireEvent::Interested, PeerWireEvent::Have(2)]
        );
    }
}
