//! Compact 8-byte [`PieceSlot`] rarest-first piece picker, BEP 47 virtual padding,
//! Parole isolation, Endgame cancellation, seed memory shedding, and streaming
//! deadline scheduling.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use bt_disk::BLOCK_SIZE;
use bt_sim::DeterministicRng;
use smallvec::SmallVec;

/// Default maximum total bytes allowed across simultaneous partial pieces (`64 MiB`).
pub const DEFAULT_MAX_PARTIAL_BYTES: u64 = 64 * 1024 * 1024;
/// Default maximum active 4 MiB HDD extents tracked for locality affinity.
pub const DEFAULT_MAX_ACTIVE_EXTENTS: usize = 5;
/// Extent size for HDD locality affinity (`4 MiB`).
pub const EXTENT_SIZE_BYTES: u64 = 4 * 1024 * 1024;
/// Default maximum blocks permitted in a single piece (`4 MiB * 4 = 65536` blocks -> 1 GiB @ 16 KiB).
pub const DEFAULT_MAX_BLOCKS_PER_PIECE: u32 = 65_536;
/// Maximum duplicate endgame blocks returned per peer pick call.
const MAX_ENDGAME_PICK_BATCH: usize = 32;
/// Minimum stall age before duplicating a requested block when `max_partial_bytes` is saturated (`500 ms`).
const PARTIAL_SATURATION_MIN_STALL_MS: u64 = 500;
/// Maximum stall age before duplicating a requested block when `max_partial_bytes` is saturated (`3 s`).
const PARTIAL_SATURATION_MAX_STALL_MS: u64 = 3_000;
/// Default stall age before duplicating a requested block when no block timing samples exist yet (`1.5 s`).
const PARTIAL_SATURATION_DEFAULT_STALL_MS: u64 = 1_500;

const PEER_COUNT_MASK: u64 = 0x000F_FFFF;
const PRIORITY_SHIFT: u32 = 20;
const PRIORITY_MASK: u64 = 0x7 << PRIORITY_SHIFT;
const STATE_SHIFT: u32 = 23;
const STATE_MASK: u64 = 0x3 << STATE_SHIFT;
const LOCKED_BIT: u64 = 1_u64 << 25;
const REVERSED_BIT: u64 = 1_u64 << 26;
const FULL_PAD_BIT: u64 = 1_u64 << 27;
const DEADLINE_BIT: u64 = 1_u64 << 28;
const PARTIAL_SHIFT: u32 = 32;
const PARTIAL_NONE: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum SlotState {
    Empty = 0,
    Partial = 1,
    PassedHashNotFlushed = 2,
    Flushed = 3,
}

impl SlotState {
    const fn from_bits(bits: u64) -> Self {
        match bits & 0x3 {
            0 => Self::Empty,
            1 => Self::Partial,
            2 => Self::PassedHashNotFlushed,
            _ => Self::Flushed,
        }
    }
}

/// Bit-packed 8-byte per-piece state slot (`size_of::<PieceSlot>() <= 8`).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PieceSlot(u64);

const _: () = assert!(std::mem::size_of::<PieceSlot>() <= 8);

impl PieceSlot {
    #[must_use]
    const fn new(priority: u8) -> Self {
        let clamped_prio = (priority & 0x7) as u64;
        let raw = (clamped_prio << PRIORITY_SHIFT) | ((PARTIAL_NONE as u64) << PARTIAL_SHIFT);
        Self(raw)
    }

    #[must_use]
    const fn peer_count(self) -> u32 {
        (self.0 & PEER_COUNT_MASK) as u32
    }

    fn set_peer_count(&mut self, count: u32) {
        let clamped = u64::from(count).min(PEER_COUNT_MASK);
        self.0 = (self.0 & !PEER_COUNT_MASK) | clamped;
    }

    #[must_use]
    const fn priority(self) -> u8 {
        ((self.0 & PRIORITY_MASK) >> PRIORITY_SHIFT) as u8
    }

    fn set_priority(&mut self, prio: u8) {
        let p = u64::from(prio & 0x7);
        self.0 = (self.0 & !PRIORITY_MASK) | (p << PRIORITY_SHIFT);
    }

    #[must_use]
    const fn state(self) -> SlotState {
        SlotState::from_bits(self.0 >> STATE_SHIFT)
    }

    fn set_state(&mut self, st: SlotState) {
        self.0 = (self.0 & !STATE_MASK) | ((st as u64) << STATE_SHIFT);
    }

    #[must_use]
    const fn is_locked(self) -> bool {
        (self.0 & LOCKED_BIT) != 0
    }

    fn set_locked(&mut self, locked: bool) {
        if locked {
            self.0 |= LOCKED_BIT;
        } else {
            self.0 &= !LOCKED_BIT;
        }
    }

    #[must_use]
    pub const fn is_reversed(self) -> bool {
        (self.0 & REVERSED_BIT) != 0
    }

    fn set_reversed(&mut self, rev: bool) {
        if rev {
            self.0 |= REVERSED_BIT;
        } else {
            self.0 &= !REVERSED_BIT;
        }
    }

    #[must_use]
    const fn is_full_pad(self) -> bool {
        (self.0 & FULL_PAD_BIT) != 0
    }

    fn set_full_pad(&mut self, full_pad: bool) {
        if full_pad {
            self.0 |= FULL_PAD_BIT;
        } else {
            self.0 &= !FULL_PAD_BIT;
        }
    }

    #[must_use]
    const fn has_deadline(self) -> bool {
        (self.0 & DEADLINE_BIT) != 0
    }

    fn set_has_deadline(&mut self, deadline: bool) {
        if deadline {
            self.0 |= DEADLINE_BIT;
        } else {
            self.0 &= !DEADLINE_BIT;
        }
    }

    #[must_use]
    const fn partial_idx(self) -> Option<usize> {
        let raw = (self.0 >> PARTIAL_SHIFT) as u32;
        if raw == PARTIAL_NONE {
            None
        } else {
            Some(raw as usize)
        }
    }

    fn set_partial_idx(&mut self, idx: Option<usize>) {
        let raw = idx
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(PARTIAL_NONE);
        self.0 = (self.0 & 0x0000_0000_FFFF_FFFF) | (u64::from(raw) << PARTIAL_SHIFT);
    }

    #[must_use]
    const fn have_piece(self) -> bool {
        matches!(
            self.state(),
            SlotState::PassedHashNotFlushed | SlotState::Flushed
        )
    }

    #[must_use]
    const fn is_flushed(self) -> bool {
        matches!(self.state(), SlotState::Flushed)
    }
}

/// Identifies an individual block within a torrent piece.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlockId {
    pub piece: u32,
    pub block: u32,
}

/// Lifecycle state of an individual block inside a `PartialPiece`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockState {
    None,
    Requested,
    Writing,
    Finished,
}

/// Active block-level tracking for an incomplete (or flushing) piece.
#[derive(Clone, Debug)]
struct PartialBlock {
    state: BlockState,
    requesters: SmallVec<[u64; 2]>,
    contributor: Option<u64>,
    requested_at_ms: u64,
    is_pad: bool,
}

impl PartialBlock {
    fn new(is_pad: bool) -> Self {
        Self {
            state: if is_pad {
                BlockState::Finished
            } else {
                BlockState::None
            },
            requesters: SmallVec::new(),
            contributor: None,
            requested_at_ms: 0,
            is_pad,
        }
    }
}

/// Partial piece entry referenced by index from [`PieceSlot`].
#[derive(Clone, Debug)]
struct PartialPiece {
    piece: u32,
    blocks: Vec<PartialBlock>,
    none_count: u32,
    requested_count: u32,
    writing_count: u32,
    finished_count: u32,
    parole_peer: Option<u64>,
    reversed: bool,
}

impl PartialPiece {
    fn new(
        piece: u32,
        num_blocks: u32,
        real_blocks: u32,
        parole_peer: Option<u64>,
        reversed: bool,
    ) -> Self {
        let total = usize::try_from(num_blocks).unwrap_or(0);
        let mut blocks = Vec::with_capacity(total);
        let mut none_count = 0_u32;
        let mut finished_count = 0_u32;
        for b in 0..num_blocks {
            let is_pad = b >= real_blocks;
            if is_pad {
                finished_count = finished_count.saturating_add(1);
            } else {
                none_count = none_count.saturating_add(1);
            }
            blocks.push(PartialBlock::new(is_pad));
        }
        Self {
            piece,
            blocks,
            none_count,
            requested_count: 0,
            writing_count: 0,
            finished_count,
            parole_peer,
            reversed,
        }
    }

    fn apply_pad_blocks(&mut self, real_blocks: u32) {
        let mut none = 0_u32;
        let mut req = 0_u32;
        let mut wrt = 0_u32;
        let mut fin = 0_u32;
        for (idx, blk) in self.blocks.iter_mut().enumerate() {
            let idx_u32 = u32::try_from(idx).unwrap_or(u32::MAX);
            if idx_u32 >= real_blocks {
                blk.is_pad = true;
                blk.state = BlockState::Finished;
                blk.requesters.clear();
            }
            match blk.state {
                BlockState::None => none = none.saturating_add(1),
                BlockState::Requested => req = req.saturating_add(1),
                BlockState::Writing => wrt = wrt.saturating_add(1),
                BlockState::Finished => fin = fin.saturating_add(1),
            }
        }
        self.none_count = none;
        self.requested_count = req;
        self.writing_count = wrt;
        self.finished_count = fin;
    }

    fn set_block_state(&mut self, block_idx: usize, new_state: BlockState) {
        let Some(blk) = self.blocks.get_mut(block_idx) else {
            return;
        };
        let old_state = blk.state;
        if old_state == new_state {
            return;
        }
        match old_state {
            BlockState::None => self.none_count = self.none_count.saturating_sub(1),
            BlockState::Requested => self.requested_count = self.requested_count.saturating_sub(1),
            BlockState::Writing => self.writing_count = self.writing_count.saturating_sub(1),
            BlockState::Finished => self.finished_count = self.finished_count.saturating_sub(1),
        }
        match new_state {
            BlockState::None => self.none_count = self.none_count.saturating_add(1),
            BlockState::Requested => self.requested_count = self.requested_count.saturating_add(1),
            BlockState::Writing => self.writing_count = self.writing_count.saturating_add(1),
            BlockState::Finished => self.finished_count = self.finished_count.saturating_add(1),
        }
        blk.state = new_state;
    }

    fn recompute_counts(&mut self) {
        let mut none = 0_u32;
        let mut req = 0_u32;
        let mut wrt = 0_u32;
        let mut fin = 0_u32;
        for blk in &self.blocks {
            match blk.state {
                BlockState::None => none = none.saturating_add(1),
                BlockState::Requested => req = req.saturating_add(1),
                BlockState::Writing => wrt = wrt.saturating_add(1),
                BlockState::Finished => fin = fin.saturating_add(1),
            }
        }
        self.none_count = none;
        self.requested_count = req;
        self.writing_count = wrt;
        self.finished_count = fin;
    }
}

/// Piece selection strategy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PickerMode {
    RarestFirst,
    Sequential,
    Reverse,
}

/// Configuration knobs for [`PiecePicker`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PickerConfig {
    pub block_size: u32,
    pub max_blocks_per_piece: u32,
    pub max_partial_bytes: u64,
    pub extent_affinity: bool,
    pub max_active_extents: usize,
    pub auto_sequential_threshold: Option<u32>,
    pub default_priority: u8,
}

impl Default for PickerConfig {
    fn default() -> Self {
        Self {
            block_size: u32::try_from(BLOCK_SIZE).unwrap_or(16_384),
            max_blocks_per_piece: DEFAULT_MAX_BLOCKS_PER_PIECE,
            max_partial_bytes: DEFAULT_MAX_PARTIAL_BYTES,
            extent_affinity: false,
            max_active_extents: DEFAULT_MAX_ACTIVE_EXTENTS,
            auto_sequential_threshold: Some(10),
            default_priority: 4,
        }
    }
}

/// Peer parameters supplied to [`PiecePicker::pick_pieces`].
pub struct PickPeerContext<'a> {
    pub peer_id: u64,
    pub has_piece: &'a dyn Fn(u32) -> bool,
    pub on_parole: bool,
    pub prefer_contiguous_blocks: usize,
    pub align_expanded_pieces: bool,
    pub is_reverse: bool,
    pub allow_endgame: bool,
    pub now_ms: u64,
    pub preempt_window_ms: u64,
    pub peer_ewma_block_ms: Option<u64>,
    pub suggested_pieces: &'a [u32],
}

/// Selected block assignment produced by [`PiecePicker::pick_pieces`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PickedBlock {
    pub piece: u32,
    pub block: u32,
    pub offset: u32,
    pub length: u32,
    pub is_endgame: bool,
}

/// Errors emitted when constructing or mutating [`PiecePicker`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PickerError {
    #[error(
        "piece size {piece_length} exceeds block_size * max_blocks_per_piece ({max_piece_bytes})"
    )]
    PieceSizeExceedsLimit {
        piece_length: u32,
        max_piece_bytes: u64,
    },
    #[error("invalid piece or block geometry")]
    InvalidGeometry,
    #[error("piece index {0} out of bounds")]
    PieceOutOfBounds(u32),
}

/// Compact rarest-first + deadline + endgame + parole piece picker.
pub struct PiecePicker {
    num_pieces: u32,
    piece_length: u32,
    total_size: u64,
    config: PickerConfig,
    seed_mode: bool,
    seed_count: u32,
    leecher_count: u32,
    slots: Vec<PieceSlot>,
    partials: Vec<PartialPiece>,
    pad_bytes: HashMap<u32, u32>,
    deadlines: BTreeMap<u32, u64>,
    header_pieces: HashSet<u32>,
    active_extents: VecDeque<u64>,
    /// Availability-sorted priority buckets `[prio 1..=7]`, lazily rebuilt when `buckets_dirty`.
    buckets: [Vec<u32>; 8],
    /// Count of stale (non-`Empty`, locked, or priority-changed) entries per bucket for geometric compaction.
    bucket_stale: [usize; 8],
    /// Reverse index mapping `piece -> index inside buckets[prio]` (`u32::MAX` when absent).
    piece_bucket_pos: Vec<u32>,
    buckets_dirty: bool,
    // Maintained O(1) counters verified in `check_invariant()`.
    num_have: u32,
    num_flushed: u32,
    num_have_wanted: u32,
    num_want_remaining: u32,
    num_filtered: u32,
    total_pad_bytes: u64,
    cursor: u32,
    reverse_cursor: u32,
    sequential_mode: bool,
    ewma_block_ms: Option<u64>,
    ewma_dev_ms: Option<u64>,
}

impl PiecePicker {
    /// Constructs a new `PiecePicker`, validating `piece_length <= block_size * max_blocks_per_piece`.
    pub fn new(
        total_size: u64,
        piece_length: u32,
        config: PickerConfig,
    ) -> Result<Self, PickerError> {
        if config.block_size == 0 || piece_length == 0 {
            return Err(PickerError::InvalidGeometry);
        }
        let max_piece_bytes =
            u64::from(config.block_size).saturating_mul(u64::from(config.max_blocks_per_piece));
        if u64::from(piece_length) > max_piece_bytes {
            return Err(PickerError::PieceSizeExceedsLimit {
                piece_length,
                max_piece_bytes,
            });
        }
        let num_pieces_u64 = if total_size == 0 {
            0
        } else {
            total_size.div_ceil(u64::from(piece_length))
        };
        let num_pieces = u32::try_from(num_pieces_u64).map_err(|_| PickerError::InvalidGeometry)?;
        let default_prio = config.default_priority.clamp(1, 7);
        let slots = vec![PieceSlot::new(default_prio); num_pieces as usize];

        let mut picker = Self {
            num_pieces,
            piece_length,
            total_size,
            config,
            seed_mode: num_pieces == 0,
            seed_count: 0,
            leecher_count: 0,
            slots,
            partials: Vec::new(),
            pad_bytes: HashMap::new(),
            deadlines: BTreeMap::new(),
            header_pieces: HashSet::new(),
            active_extents: VecDeque::new(),
            buckets: Default::default(),
            bucket_stale: [0; 8],
            piece_bucket_pos: Vec::new(),
            buckets_dirty: true,
            num_have: 0,
            num_flushed: 0,
            num_have_wanted: 0,
            num_want_remaining: num_pieces,
            num_filtered: 0,
            total_pad_bytes: 0,
            cursor: 0,
            reverse_cursor: num_pieces,
            sequential_mode: false,
            ewma_block_ms: None,
            ewma_dev_ms: None,
        };
        picker.recompute_cursors();
        Ok(picker)
    }

    /// Returns the configured automatic sequential-mode seed threshold, if enabled.
    #[must_use]
    pub const fn auto_sequential_threshold(&self) -> Option<u32> {
        self.config.auto_sequential_threshold
    }

    /// Constructs a [`PiecePicker`] directly in zero-allocation `seed_mode` (`slots.capacity() == 0`).
    ///
    /// Used when fast-resuming already-complete seeding torrents without transient `O(P)`/`O(P^2)`
    /// slot initialization overhead.
    pub fn new_seed(
        total_size: u64,
        piece_length: u32,
        config: PickerConfig,
    ) -> Result<Self, PickerError> {
        if config.block_size == 0 || piece_length == 0 {
            return Err(PickerError::InvalidGeometry);
        }
        let max_piece_bytes =
            u64::from(config.block_size).saturating_mul(u64::from(config.max_blocks_per_piece));
        if u64::from(piece_length) > max_piece_bytes {
            return Err(PickerError::PieceSizeExceedsLimit {
                piece_length,
                max_piece_bytes,
            });
        }
        let num_pieces_u64 = if total_size == 0 {
            0
        } else {
            total_size.div_ceil(u64::from(piece_length))
        };
        let num_pieces = u32::try_from(num_pieces_u64).map_err(|_| PickerError::InvalidGeometry)?;
        Ok(Self {
            num_pieces,
            piece_length,
            total_size,
            config,
            seed_mode: true,
            seed_count: 0,
            leecher_count: 0,
            slots: Vec::new(),
            partials: Vec::new(),
            pad_bytes: HashMap::new(),
            deadlines: BTreeMap::new(),
            header_pieces: HashSet::new(),
            active_extents: VecDeque::new(),
            buckets: Default::default(),
            bucket_stale: [0; 8],
            piece_bucket_pos: Vec::new(),
            buckets_dirty: false,
            num_have: num_pieces,
            num_flushed: num_pieces,
            num_have_wanted: num_pieces,
            num_want_remaining: 0,
            num_filtered: 0,
            total_pad_bytes: 0,
            cursor: num_pieces,
            reverse_cursor: 0,
            sequential_mode: false,
            ewma_block_ms: None,
            ewma_dev_ms: None,
        })
    }

    /// Returns `true` when `have_bits` (`msb-first` BEP 3 bitfield) marks all `num_pieces` present.
    #[must_use]
    pub fn all_have_bitfield(num_pieces: u32, have_bits: &[u8]) -> bool {
        if num_pieces == 0 {
            return true;
        }
        let n = num_pieces as usize;
        let full_bytes = n.checked_div(8).unwrap_or(0);
        let rem_bits = n.checked_rem(8).unwrap_or(0);
        if rem_bits == 0 {
            return have_bits.len() >= full_bytes
                && have_bits
                    .get(..full_bytes)
                    .is_some_and(|slice| slice.iter().all(|&b| b == 0xFF));
        }
        let tail_shift = 8_u32.saturating_sub(u32::try_from(rem_bits).unwrap_or(0));
        let tail_mask = 0xFF_u8.checked_shl(tail_shift).unwrap_or(0);
        have_bits.len() > full_bytes
            && have_bits
                .get(..full_bytes)
                .is_some_and(|slice| slice.iter().all(|&b| b == 0xFF))
            && have_bits
                .get(full_bytes)
                .is_some_and(|&b| (b & tail_mask) == tail_mask)
    }

    /// Applies an initial bitfield (`msb-first`, BitTorrent wire bit order) in `O(num_pieces)`
    /// with a single cursor update and direct transition to `seed_mode` when all pieces are present.
    pub fn apply_have_bitfield(&mut self, have_bits: &[u8]) {
        if self.num_pieces == 0 || self.seed_mode {
            return;
        }
        if self.partials.is_empty() && Self::all_have_bitfield(self.num_pieces, have_bits) {
            self.enter_seed_mode_direct();
            return;
        }

        let n = self.num_pieces as usize;
        for p_idx in 0..n {
            let byte_idx = p_idx.checked_div(8).unwrap_or(usize::MAX);
            let bit_offset = u32::try_from(p_idx.checked_rem(8).unwrap_or(0)).unwrap_or(0);
            let bit_mask = 0x80_u8.checked_shr(bit_offset).unwrap_or(0);
            let has_piece = have_bits
                .get(byte_idx)
                .is_some_and(|&b| (b & bit_mask) != 0);
            if !has_piece {
                continue;
            }
            if let Ok(p_u32) = u32::try_from(p_idx) {
                self.retire_partial_for_piece(p_u32);
            }
            if let Some(slot) = self.slots.get_mut(p_idx) {
                slot.set_state(SlotState::Flushed);
                slot.set_has_deadline(false);
                slot.set_locked(false);
            }
        }
        self.buckets_dirty = true;
        self.recompute_counters_from_slots();
        self.recompute_cursors();
        self.maybe_shed_seed_memory();
    }

    /// Returns total piece count.
    #[must_use]
    pub const fn num_pieces(&self) -> u32 {
        self.num_pieces
    }

    /// Returns torrent total size in bytes.
    #[must_use]
    pub const fn total_size(&self) -> u64 {
        self.total_size
    }

    /// Returns configured piece length in bytes.
    #[must_use]
    pub const fn piece_length(&self) -> u32 {
        self.piece_length
    }

    /// Returns configured block size in bytes.
    #[must_use]
    pub const fn block_size(&self) -> u32 {
        self.config.block_size
    }

    /// Returns `true` if seed memory shedding is currently active.
    #[must_use]
    pub const fn is_seed_memory_shed(&self) -> bool {
        self.seed_mode
    }

    /// Returns bytes currently allocated for `PieceSlot` and `PartialPiece` storage.
    #[must_use]
    pub fn allocated_piece_bytes(&self) -> usize {
        let slot_bytes = self
            .slots
            .capacity()
            .saturating_mul(std::mem::size_of::<PieceSlot>());
        let partial_bytes = self
            .partials
            .capacity()
            .saturating_mul(std::mem::size_of::<PartialPiece>());
        let block_bytes: usize = self
            .partials
            .iter()
            .map(|p| {
                p.blocks
                    .capacity()
                    .saturating_mul(std::mem::size_of::<PartialBlock>())
            })
            .sum();
        let bucket_bytes: usize = self
            .buckets
            .iter()
            .map(|b| b.capacity().saturating_mul(std::mem::size_of::<u32>()))
            .sum();
        slot_bytes
            .saturating_add(partial_bytes)
            .saturating_add(block_bytes)
            .saturating_add(bucket_bytes)
    }

    /// Returns total pieces with `have_piece == true` (including `PassedHashNotFlushed`).
    #[must_use]
    pub const fn num_have(&self) -> u32 {
        self.num_have
    }

    /// Returns total pieces flushed cleanly to disk (`Flushed`).
    #[must_use]
    pub const fn num_flushed(&self) -> u32 {
        self.num_flushed
    }

    /// Returns count of acquired pieces whose priority > 0.
    #[must_use]
    pub const fn num_have_wanted(&self) -> u32 {
        self.num_have_wanted
    }

    /// Returns count of remaining unacquired wanted pieces (`!have && priority > 0`).
    #[must_use]
    pub const fn num_want_remaining(&self) -> u32 {
        self.num_want_remaining
    }

    /// Returns total wanted pieces (`num_have_wanted + num_want_remaining`).
    #[must_use]
    pub const fn num_wanted(&self) -> u32 {
        self.num_have_wanted.saturating_add(self.num_want_remaining)
    }

    /// Returns count of unacquired filtered pieces (`!have && priority == 0`).
    #[must_use]
    pub const fn num_filtered(&self) -> u32 {
        self.num_filtered
    }

    /// Returns total virtual pad bytes registered across all pieces.
    #[must_use]
    pub const fn total_pad_bytes(&self) -> u64 {
        self.total_pad_bytes
    }

    /// Returns overflow-safe `u64` wanted byte count (excluding pad bytes).
    #[must_use]
    pub fn want_bytes(&self) -> u64 {
        if self.seed_mode {
            return self.total_size.saturating_sub(self.total_pad_bytes);
        }
        let mut total = 0_u64;
        for (idx, slot) in self.slots.iter().enumerate() {
            if slot.priority() > 0 {
                let p = u32::try_from(idx).unwrap_or(0);
                total = total.saturating_add(self.real_piece_bytes(p));
            }
        }
        total
    }

    /// Returns overflow-safe `u64` acquired bytes (`have_piece == true`).
    #[must_use]
    pub fn have_bytes(&self) -> u64 {
        if self.seed_mode {
            return self.total_size.saturating_sub(self.total_pad_bytes);
        }
        let mut total = 0_u64;
        for (idx, slot) in self.slots.iter().enumerate() {
            if slot.have_piece() {
                let p = u32::try_from(idx).unwrap_or(0);
                total = total.saturating_add(self.real_piece_bytes(p));
            }
        }
        total
    }

    /// Returns overflow-safe `u64` remaining wanted bytes (`!have_piece && priority > 0`).
    #[must_use]
    pub fn remaining_want_bytes(&self) -> u64 {
        if self.seed_mode {
            return 0;
        }
        let mut total = 0_u64;
        for (idx, slot) in self.slots.iter().enumerate() {
            if !slot.have_piece() && slot.priority() > 0 {
                let p = u32::try_from(idx).unwrap_or(0);
                total = total.saturating_add(self.real_piece_bytes(p));
            }
        }
        total
    }

    /// Returns `true` if all wanted pieces (`priority > 0`) are acquired (`have_piece`).
    #[must_use]
    pub const fn is_finished(&self) -> bool {
        self.num_want_remaining == 0
    }

    /// Returns `true` if every piece is verified AND flushed to disk (`seed_mode` eligible).
    #[must_use]
    pub const fn is_seeding(&self) -> bool {
        self.num_flushed == self.num_pieces && self.partials.is_empty()
    }

    /// Returns the number of active partial pieces currently allocated in memory.
    #[must_use]
    pub const fn num_partials(&self) -> usize {
        self.partials.len()
    }

    /// Returns the configured partial-piece buffer ceiling in bytes.
    #[must_use]
    pub const fn max_partial_bytes(&self) -> u64 {
        self.config.max_partial_bytes
    }

    /// Returns the estimated total byte footprint of active partial pieces.
    #[must_use]
    pub fn partial_bytes(&self) -> u64 {
        u64::try_from(self.partials.len())
            .unwrap_or(0)
            .saturating_mul(u64::from(self.piece_length))
    }

    /// Returns the sequential sweep-up cursor (lowest unacquired wanted piece, or `num_pieces`).
    #[must_use]
    pub const fn cursor(&self) -> u32 {
        self.cursor
    }

    /// Returns the reverse sweep-down cursor (one-past-highest unacquired wanted piece, or `0`).
    #[must_use]
    pub const fn reverse_cursor(&self) -> u32 {
        self.reverse_cursor
    }

    /// Enables or disables explicit sequential mode.
    pub fn set_sequential_mode(&mut self, sequential: bool) {
        self.sequential_mode = sequential;
    }

    /// Returns whether explicit sequential mode is enabled.
    #[must_use]
    pub const fn is_sequential_mode(&self) -> bool {
        self.sequential_mode
    }

    /// Marks header/footer container pieces for boosted priority over rarest-first.
    pub fn set_header_pieces(&mut self, pieces: impl IntoIterator<Item = u32>) {
        self.header_pieces.clear();
        for p in pieces {
            if p < self.num_pieces {
                self.header_pieces.insert(p);
            }
        }
    }

    /// Returns sorted list of registered header/footer container pieces.
    #[must_use]
    pub fn header_pieces(&self) -> Vec<u32> {
        let mut out: Vec<u32> = self.header_pieces.iter().copied().collect();
        out.sort_unstable();
        out
    }

    /// Updates torrent-wide EWMA block completion latency (`avg`, `dev` in ms) used
    /// for speculative block takeover on streaming deadlines (`avg + 0.5 * dev`).
    pub fn record_block_completion_ms(&mut self, sample_ms: u64) {
        let clamped = sample_ms.max(1);
        match (self.ewma_block_ms, self.ewma_dev_ms) {
            (Some(avg), Some(dev)) => {
                let err = clamped.abs_diff(avg);
                let next_avg = (avg.saturating_mul(7).saturating_add(clamped) >> 3).max(1);
                let next_dev = dev.saturating_mul(3).saturating_add(err) >> 2;
                self.ewma_block_ms = Some(next_avg);
                self.ewma_dev_ms = Some(next_dev);
            }
            _ => {
                self.ewma_block_ms = Some(clamped);
                self.ewma_dev_ms = Some((clamped >> 1).max(1));
            }
        }
    }

    /// Returns current torrent-wide EWMA block latency in milliseconds, if initialized.
    #[must_use]
    pub const fn ewma_block_ms(&self) -> Option<u64> {
        self.ewma_block_ms
    }

    /// Returns current torrent-wide EWMA mean deviation in milliseconds, if initialized.
    #[must_use]
    pub const fn ewma_dev_ms(&self) -> Option<u64> {
        self.ewma_dev_ms
    }

    /// Returns the EWMA speculative takeover threshold (`avg + 0.5 * dev`), if initialized.
    #[must_use]
    pub fn stall_threshold_ms(&self) -> Option<u64> {
        match (self.ewma_block_ms, self.ewma_dev_ms) {
            (Some(avg), Some(dev)) => Some(avg.saturating_add(dev >> 1).max(1)),
            (Some(avg), None) => Some(avg.max(1)),
            _ => None,
        }
    }

    /// Returns the total byte length of piece `piece` (short on the last piece).
    #[must_use]
    pub fn piece_bytes(&self, piece: u32) -> u64 {
        if piece >= self.num_pieces {
            return 0;
        }
        let start = u64::from(piece).saturating_mul(u64::from(self.piece_length));
        if start >= self.total_size {
            return 0;
        }
        self.total_size
            .saturating_sub(start)
            .min(u64::from(self.piece_length))
    }

    /// Returns non-pad real payload byte length of piece `piece`.
    #[must_use]
    pub fn real_piece_bytes(&self, piece: u32) -> u64 {
        let total = self.piece_bytes(piece);
        let pad = u64::from(self.pad_bytes.get(&piece).copied().unwrap_or(0));
        total.saturating_sub(pad)
    }

    /// Returns total blocks in `piece` (always `>= 1` for non-empty pieces).
    #[must_use]
    pub fn blocks_in_piece(&self, piece: u32) -> u32 {
        let len = self.piece_bytes(piece);
        if len == 0 {
            return 0;
        }
        let bs = u64::from(self.config.block_size);
        u32::try_from(len.div_ceil(bs)).unwrap_or(u32::MAX)
    }

    /// Returns real (non-pure-pad) block count in `piece`.
    #[must_use]
    pub fn real_blocks_in_piece(&self, piece: u32) -> u32 {
        let real = self.real_piece_bytes(piece);
        if real == 0 {
            return 0;
        }
        let bs = u64::from(self.config.block_size);
        u32::try_from(real.div_ceil(bs)).unwrap_or(u32::MAX)
    }

    /// Returns exact byte offset and length of `block` within `piece`.
    #[must_use]
    pub fn block_geometry(&self, piece: u32, block: u32) -> Option<(u32, u32)> {
        let total = self.piece_bytes(piece);
        let bs = u64::from(self.config.block_size);
        let off = u64::from(block).checked_mul(bs)?;
        if off >= total {
            return None;
        }
        let len = total.saturating_sub(off).min(bs);
        Some((u32::try_from(off).ok()?, u32::try_from(len).ok()?))
    }

    /// Returns whether `piece` has passed verification (either `PassedHashNotFlushed` or `Flushed`).
    #[must_use]
    pub fn have_piece(&self, piece: u32) -> bool {
        if piece >= self.num_pieces {
            return false;
        }
        if self.seed_mode {
            return true;
        }
        self.slots
            .get(piece as usize)
            .is_some_and(|s| s.have_piece())
    }

    /// Returns whether `piece` is both verified and flushed to disk.
    #[must_use]
    pub fn is_piece_flushed(&self, piece: u32) -> bool {
        if piece >= self.num_pieces {
            return false;
        }
        if self.seed_mode {
            return true;
        }
        self.slots
            .get(piece as usize)
            .is_some_and(|s| s.is_flushed())
    }

    /// Returns `true` if `piece` is locked due to a disk write failure.
    #[must_use]
    pub fn is_piece_locked(&self, piece: u32) -> bool {
        if self.seed_mode || piece >= self.num_pieces {
            return false;
        }
        self.slots
            .get(piece as usize)
            .is_some_and(|s| s.is_locked())
    }

    /// Returns `true` when all blocks in `piece` have finished writing to disk (`Partial` with
    /// zero `None`, `Requested`, or `Writing` blocks remaining) and it is ready to be verified.
    #[must_use]
    pub fn is_piece_ready_to_verify(&self, piece: u32) -> bool {
        if self.seed_mode || piece >= self.num_pieces {
            return false;
        }
        let Some(slot) = self.slots.get(piece as usize).copied() else {
            return false;
        };
        if slot.state() != SlotState::Partial {
            return false;
        }
        slot.partial_idx().is_some_and(|idx| {
            self.partials.get(idx).is_some_and(|pt| {
                pt.none_count == 0 && pt.requested_count == 0 && pt.writing_count == 0
            })
        })
    }

    /// Returns `true` if `(piece, block)` is already `Writing` or `Finished` (or piece is owned).
    #[must_use]
    pub fn is_block_received_or_writing(&self, piece: u32, block: u32) -> bool {
        if piece >= self.num_pieces {
            return false;
        }
        if self.seed_mode {
            return true;
        }
        let Some(slot) = self.slots.get(piece as usize).copied() else {
            return false;
        };
        if slot.have_piece() {
            return true;
        }
        slot.partial_idx()
            .and_then(|idx| self.partials.get(idx))
            .and_then(|pt| pt.blocks.get(block as usize))
            .is_some_and(|blk| matches!(blk.state, BlockState::Writing | BlockState::Finished))
    }

    /// Returns current piece priority (`0..=7`).
    #[must_use]
    pub fn piece_priority(&self, piece: u32) -> u8 {
        if piece >= self.num_pieces {
            return 0;
        }
        if self.seed_mode {
            return self.config.default_priority.clamp(1, 7);
        }
        self.slots.get(piece as usize).map_or(0, |s| s.priority())
    }

    /// Returns total peer availability (`seed_count + piece_peer_count`) for `piece`.
    #[must_use]
    pub fn piece_availability(&self, piece: u32) -> u32 {
        if piece >= self.num_pieces {
            return 0;
        }
        let per_piece = if self.seed_mode {
            0
        } else {
            self.slots.get(piece as usize).map_or(0, |s| s.peer_count())
        };
        self.seed_count.saturating_add(per_piece)
    }

    /// Returns the contributor `peer_id` recorded for `(piece, block)` if still tracked in a partial.
    #[must_use]
    pub fn block_contributor(&self, piece: u32, block: u32) -> Option<u64> {
        let p_idx = self.slots.get(piece as usize)?.partial_idx()?;
        let partial = self.partials.get(p_idx)?;
        partial.blocks.get(block as usize)?.contributor
    }

    /// Records a seed peer joining (`O(1)` refcount increment).
    pub fn inc_refcount_all(&mut self) {
        self.seed_count = self.seed_count.saturating_add(1);
    }

    /// Records a seed peer leaving (`O(1)` refcount decrement).
    pub fn dec_refcount_all(&mut self) {
        self.seed_count = self.seed_count.saturating_sub(1);
    }

    /// Splits a seed into individual per-piece refcounts when one piece (`missing_piece`) is lost
    /// (e.g. `lt_donthave` from a seed).
    pub fn dec_refcount_split_seed(&mut self, missing_piece: u32) {
        if self.seed_count == 0 {
            return;
        }
        self.seed_count = self.seed_count.saturating_sub(1);
        self.leecher_count = self.leecher_count.saturating_add(1);
        if self.seed_mode {
            return;
        }
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if u32::try_from(idx).ok() != Some(missing_piece) {
                slot.set_peer_count(slot.peer_count().saturating_add(1));
            }
        }
        self.buckets_dirty = true;
    }

    /// Increments refcounts for a leecher peer bitfield (`O(N)` without touching seeds).
    pub fn inc_refcount_bitfield(&mut self, has_piece: impl Fn(u32) -> bool) {
        self.leecher_count = self.leecher_count.saturating_add(1);
        if self.seed_mode {
            return;
        }
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if let Ok(p) = u32::try_from(idx)
                && has_piece(p)
            {
                slot.set_peer_count(slot.peer_count().saturating_add(1));
            }
        }
        self.buckets_dirty = true;
    }

    /// Decrements refcounts for a leecher peer bitfield.
    pub fn dec_refcount_bitfield(&mut self, has_piece: impl Fn(u32) -> bool) {
        self.leecher_count = self.leecher_count.saturating_sub(1);
        if self.seed_mode {
            return;
        }
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if let Ok(p) = u32::try_from(idx)
                && has_piece(p)
            {
                slot.set_peer_count(slot.peer_count().saturating_sub(1));
            }
        }
        self.buckets_dirty = true;
    }

    /// Increments refcount for a single piece (`HAVE`), maintaining bucket rarity order in O(log B).
    pub fn inc_refcount(&mut self, piece: u32) {
        if self.seed_mode || piece >= self.num_pieces {
            return;
        }
        let Some(slot) = self.slots.get_mut(piece as usize) else {
            return;
        };
        let old_cnt = slot.peer_count();
        let new_cnt = old_cnt.saturating_add(1);
        if new_cnt == old_cnt {
            return;
        }
        let prio = slot.priority() as usize;
        slot.set_peer_count(new_cnt);
        if self.buckets_dirty || prio == 0 {
            return;
        }
        self.reposition_bucket_piece_after_inc(piece, prio, new_cnt);
    }

    /// Decrements refcount for a single piece (`lt_donthave`), maintaining bucket rarity order in O(log B).
    pub fn dec_refcount(&mut self, piece: u32) {
        if self.seed_mode || piece >= self.num_pieces {
            return;
        }
        let Some(slot) = self.slots.get_mut(piece as usize) else {
            return;
        };
        let old_cnt = slot.peer_count();
        let new_cnt = old_cnt.saturating_sub(1);
        if new_cnt == old_cnt {
            return;
        }
        let prio = slot.priority() as usize;
        slot.set_peer_count(new_cnt);
        if self.buckets_dirty || prio == 0 {
            return;
        }
        self.reposition_bucket_piece_after_dec(piece, prio, new_cnt);
    }

    fn reposition_bucket_piece_after_inc(&mut self, piece: u32, prio: usize, new_cnt: u32) {
        let Some(&pos_u32) = self.piece_bucket_pos.get(piece as usize) else {
            self.buckets_dirty = true;
            return;
        };
        if pos_u32 == u32::MAX {
            return;
        }
        let pos = pos_u32 as usize;
        let Some(bucket) = self.buckets.get_mut(prio) else {
            self.buckets_dirty = true;
            return;
        };
        if bucket.get(pos).copied() != Some(piece) {
            self.buckets_dirty = true;
            return;
        }
        let suffix_start = pos.saturating_add(1);
        let Some(suffix) = bucket.get(suffix_start..) else {
            return;
        };
        let slots = &self.slots;
        let offset = suffix
            .partition_point(|&q| slots.get(q as usize).map_or(0, |s| s.peer_count()) < new_cnt);
        if offset == 0 {
            return;
        }
        let target = pos.saturating_add(offset);
        let Some(&swapped_piece) = bucket.get(target) else {
            self.buckets_dirty = true;
            return;
        };
        bucket.swap(pos, target);
        if let (Some(slot_a), Ok(target_u32)) = (
            self.piece_bucket_pos.get_mut(piece as usize),
            u32::try_from(target),
        ) {
            *slot_a = target_u32;
        }
        if let Some(slot_b) = self.piece_bucket_pos.get_mut(swapped_piece as usize) {
            *slot_b = pos_u32;
        }
    }

    fn reposition_bucket_piece_after_dec(&mut self, piece: u32, prio: usize, new_cnt: u32) {
        let Some(&pos_u32) = self.piece_bucket_pos.get(piece as usize) else {
            self.buckets_dirty = true;
            return;
        };
        if pos_u32 == u32::MAX {
            return;
        }
        let pos = pos_u32 as usize;
        let Some(bucket) = self.buckets.get_mut(prio) else {
            self.buckets_dirty = true;
            return;
        };
        if bucket.get(pos).copied() != Some(piece) {
            self.buckets_dirty = true;
            return;
        }
        let Some(prefix) = bucket.get(..pos) else {
            return;
        };
        let slots = &self.slots;
        let target = prefix
            .partition_point(|&q| slots.get(q as usize).map_or(0, |s| s.peer_count()) <= new_cnt);
        if target >= pos {
            return;
        }
        let Some(&swapped_piece) = bucket.get(target) else {
            self.buckets_dirty = true;
            return;
        };
        bucket.swap(pos, target);
        if let (Some(slot_a), Ok(target_u32)) = (
            self.piece_bucket_pos.get_mut(piece as usize),
            u32::try_from(target),
        ) {
            *slot_a = target_u32;
        }
        if let Some(slot_b) = self.piece_bucket_pos.get_mut(swapped_piece as usize) {
            *slot_b = pos_u32;
        }
    }

    /// Registers BEP 47 / BEP 52 trailing virtual pad byte count for `piece`.
    ///
    /// Trailing pad blocks (`>= 16 KiB`) are marked `Finished` and never picked;
    /// full-pad pieces are immediately transitioned to `Flushed`.
    pub fn set_pad_bytes(&mut self, piece: u32, pad_bytes: u32) -> Result<(), PickerError> {
        if piece >= self.num_pieces {
            return Err(PickerError::PieceOutOfBounds(piece));
        }
        self.wake_from_seed_mode();
        let max_len = u32::try_from(self.piece_bytes(piece)).unwrap_or(u32::MAX);
        let clamped_pad = pad_bytes.min(max_len);

        let prev_pad = self.pad_bytes.get(&piece).copied().unwrap_or(0);
        self.total_pad_bytes = self
            .total_pad_bytes
            .saturating_sub(u64::from(prev_pad))
            .saturating_add(u64::from(clamped_pad));

        if clamped_pad == 0 {
            self.pad_bytes.remove(&piece);
        } else {
            self.pad_bytes.insert(piece, clamped_pad);
        }

        let real_blocks = self.real_blocks_in_piece(piece);
        let is_full_pad = real_blocks == 0;
        if let Some(slot) = self.slots.get_mut(piece as usize) {
            slot.set_full_pad(is_full_pad);
        }

        if is_full_pad {
            self.retire_partial_for_piece(piece);
            let mut retired_prio = 0_usize;
            if let Some(slot) = self.slots.get_mut(piece as usize) {
                let was_have = slot.have_piece();
                let was_flushed = slot.is_flushed();
                let prio = slot.priority();
                retired_prio = prio as usize;
                slot.set_state(SlotState::Flushed);
                if !was_have {
                    self.num_have = self.num_have.saturating_add(1);
                    if prio > 0 {
                        self.num_have_wanted = self.num_have_wanted.saturating_add(1);
                        self.num_want_remaining = self.num_want_remaining.saturating_sub(1);
                    } else {
                        self.num_filtered = self.num_filtered.saturating_sub(1);
                    }
                }
                if !was_flushed {
                    self.num_flushed = self.num_flushed.saturating_add(1);
                }
            }
            self.retire_from_bucket_lazy(piece, retired_prio);
            self.update_cursors_after_not_needed(piece);
            self.maybe_shed_seed_memory();
            return Ok(());
        }

        if let Some(p_idx) = self.slots.get(piece as usize).and_then(|s| s.partial_idx())
            && let Some(partial) = self.partials.get_mut(p_idx)
        {
            partial.apply_pad_blocks(real_blocks);
            if partial.writing_count == 0
                && partial.none_count == 0
                && partial.requested_count == 0
                && self
                    .slots
                    .get(piece as usize)
                    .is_some_and(|s| s.state() == SlotState::PassedHashNotFlushed)
            {
                self.retire_partial_for_piece(piece);
                if let Some(slot) = self.slots.get_mut(piece as usize) {
                    slot.set_state(SlotState::Flushed);
                    self.num_flushed = self.num_flushed.saturating_add(1);
                }
                self.maybe_shed_seed_memory();
            }
        }
        Ok(())
    }

    /// Sets piece priority (`0` = `dont_download`, `1..=7` = wanted tier).
    pub fn set_piece_priority(&mut self, piece: u32, priority: u8) -> Result<(), PickerError> {
        if piece >= self.num_pieces {
            return Err(PickerError::PieceOutOfBounds(piece));
        }
        let clamped = priority.min(7);
        self.wake_from_seed_mode();

        let Some(slot) = self.slots.get_mut(piece as usize) else {
            return Ok(());
        };
        let old_prio = slot.priority();
        if old_prio == clamped {
            return Ok(());
        }
        let have = slot.have_piece();
        slot.set_priority(clamped);

        match (old_prio > 0, clamped > 0, have) {
            (true, false, true) => {
                self.num_have_wanted = self.num_have_wanted.saturating_sub(1);
            }
            (true, false, false) => {
                self.num_want_remaining = self.num_want_remaining.saturating_sub(1);
                self.num_filtered = self.num_filtered.saturating_add(1);
            }
            (false, true, true) => {
                self.num_have_wanted = self.num_have_wanted.saturating_add(1);
            }
            (false, true, false) => {
                self.num_filtered = self.num_filtered.saturating_sub(1);
                self.num_want_remaining = self.num_want_remaining.saturating_add(1);
            }
            _ => {}
        }

        if old_prio > 0 {
            self.retire_from_bucket_lazy(piece, old_prio as usize);
        }
        if clamped > 0 {
            self.ensure_piece_in_bucket(piece);
        }
        if !have {
            if old_prio > 0 && clamped == 0 {
                self.update_cursors_after_not_needed(piece);
            } else if old_prio == 0 && clamped > 0 {
                self.update_cursors_after_needed(piece);
            }
        }
        Ok(())
    }

    /// Bulk-sets priorities from a slice (`priorities[piece]`, clamped to `0..=7`), updating
    /// all counters, buckets, and cursors in a single pass instead of per-piece rebuilds.
    pub fn set_piece_priorities_bulk(&mut self, priorities: &[u8]) {
        if self.num_pieces == 0 {
            return;
        }
        self.wake_from_seed_mode();
        let mut any_changed = false;
        for (slot, &raw_prio) in self.slots.iter_mut().zip(priorities.iter()) {
            let clamped = raw_prio.min(7);
            if slot.priority() != clamped {
                slot.set_priority(clamped);
                any_changed = true;
            }
        }
        if any_changed {
            self.recompute_counters_from_slots();
            self.buckets_dirty = true;
            self.recompute_cursors();
        }
    }

    /// Bulk-sets every piece's priority (`0..=7`), keeping all counters consistent across
    /// `Empty`, `Partial`, `PassedHashNotFlushed`, and `Flushed` states.
    pub fn set_all_piece_priorities(&mut self, priority: u8) {
        let clamped = priority.min(7);
        self.wake_from_seed_mode();
        for slot in &mut self.slots {
            slot.set_priority(clamped);
        }
        self.recompute_counters_from_slots();
        self.buckets_dirty = true;
        self.recompute_cursors();
    }

    /// Sets or updates a streaming deadline (virtual ms timestamp) on `piece`.
    pub fn set_piece_deadline(&mut self, piece: u32, deadline_ms: u64) -> Result<(), PickerError> {
        if piece >= self.num_pieces {
            return Err(PickerError::PieceOutOfBounds(piece));
        }
        if self.have_piece(piece) {
            return Ok(());
        }
        self.wake_from_seed_mode();
        self.deadlines.insert(piece, deadline_ms);
        if let Some(slot) = self.slots.get_mut(piece as usize) {
            slot.set_has_deadline(true);
            if slot.priority() == 0 {
                let _ = self.set_piece_priority(piece, 7);
            }
        }
        Ok(())
    }

    /// Clears a streaming deadline on `piece`.
    pub fn clear_piece_deadline(&mut self, piece: u32) {
        self.deadlines.remove(&piece);
        if !self.seed_mode
            && let Some(slot) = self.slots.get_mut(piece as usize)
        {
            slot.set_has_deadline(false);
        }
    }

    /// Cancels all deadlines outside `[keep_start, keep_end_excl)`, returning `(peer_id, BlockId)`
    /// pending requests to `CANCEL` during a streaming seek storm.
    pub fn cancel_deadlines_outside(
        &mut self,
        keep_start: u32,
        keep_end_excl: u32,
    ) -> Vec<(u64, BlockId)> {
        let to_remove: Vec<u32> = self
            .deadlines
            .keys()
            .copied()
            .filter(|&p| p < keep_start || p >= keep_end_excl)
            .collect();
        let mut cancels = Vec::new();
        for p in to_remove {
            self.deadlines.remove(&p);
            if !self.seed_mode
                && let Some(slot) = self.slots.get_mut(p as usize)
            {
                slot.set_has_deadline(false);
                if let Some(p_idx) = slot.partial_idx()
                    && let Some(partial) = self.partials.get_mut(p_idx)
                {
                    for b_idx in 0..partial.blocks.len() {
                        let was_requested = if let Some(blk) = partial.blocks.get_mut(b_idx)
                            && blk.state == BlockState::Requested
                        {
                            let block_u32 = u32::try_from(b_idx).unwrap_or(0);
                            for &peer_id in &blk.requesters {
                                cancels.push((
                                    peer_id,
                                    BlockId {
                                        piece: p,
                                        block: block_u32,
                                    },
                                ));
                            }
                            blk.requesters.clear();
                            blk.requested_at_ms = 0;
                            true
                        } else {
                            false
                        };
                        if was_requested {
                            partial.set_block_state(b_idx, BlockState::None);
                        }
                    }
                    if partial.writing_count == 0
                        && partial.finished_count == 0
                        && partial.requested_count == 0
                        && !slot.have_piece()
                    {
                        self.retire_partial_for_piece(p);
                        if let Some(s) = self.slots.get_mut(p as usize) {
                            s.set_state(SlotState::Empty);
                        }
                        self.ensure_piece_in_bucket(p);
                    }
                }
            }
        }
        cancels
    }

    /// Marks `piece` as having passed hash verification (`piece_passed`), transitioning
    /// directly to `Flushed` if no blocks are still writing, or to transient `PassedHashNotFlushed`
    /// while disk writes drain.
    pub fn piece_passed(&mut self, piece: u32) -> Result<(), PickerError> {
        if piece >= self.num_pieces {
            return Err(PickerError::PieceOutOfBounds(piece));
        }
        self.deadlines.remove(&piece);
        if self.seed_mode {
            return Ok(());
        }
        let Some(slot) = self.slots.get(piece as usize).copied() else {
            return Ok(());
        };
        if slot.is_flushed() {
            return Ok(());
        }

        let still_writing = slot
            .partial_idx()
            .and_then(|idx| self.partials.get(idx))
            .is_some_and(|p| p.writing_count > 0);

        let was_have = slot.have_piece();
        let prio = slot.priority();
        if !was_have {
            self.num_have = self.num_have.saturating_add(1);
            if prio > 0 {
                self.num_have_wanted = self.num_have_wanted.saturating_add(1);
                self.num_want_remaining = self.num_want_remaining.saturating_sub(1);
            } else {
                self.num_filtered = self.num_filtered.saturating_sub(1);
            }
        }

        if still_writing {
            if let Some(s) = self.slots.get_mut(piece as usize) {
                s.set_state(SlotState::PassedHashNotFlushed);
                s.set_has_deadline(false);
                s.set_locked(false);
            }
        } else {
            self.retire_partial_for_piece(piece);
            if let Some(s) = self.slots.get_mut(piece as usize) {
                s.set_state(SlotState::Flushed);
                s.set_has_deadline(false);
                s.set_locked(false);
            }
            self.num_flushed = self.num_flushed.saturating_add(1);
        }

        self.retire_from_bucket_lazy(piece, prio as usize);
        self.update_cursors_after_not_needed(piece);
        self.maybe_shed_seed_memory();
        Ok(())
    }

    /// Marks `(piece, block)` as `Writing` (called when a block payload arrives over the wire),
    /// returning all *other* `peer_id`s that had pending endgame requests for this block so
    /// `CANCEL` frames can be sent immediately.
    pub fn mark_as_writing(
        &mut self,
        piece: u32,
        block: u32,
        contributor_peer_id: u64,
    ) -> Result<Vec<u64>, PickerError> {
        if piece >= self.num_pieces {
            return Err(PickerError::PieceOutOfBounds(piece));
        }
        if self.seed_mode {
            return Ok(Vec::new());
        }
        let Some(slot) = self.slots.get(piece as usize).copied() else {
            return Ok(Vec::new());
        };
        if slot.have_piece() {
            return Ok(Vec::new());
        }
        let total_blocks = self.blocks_in_piece(piece);
        if block >= total_blocks {
            return Err(PickerError::InvalidGeometry);
        }

        let p_idx = self.ensure_partial(piece, None, false);
        let Some(partial) = self.partials.get_mut(p_idx) else {
            return Ok(Vec::new());
        };
        let Some(blk) = partial.blocks.get_mut(block as usize) else {
            return Err(PickerError::InvalidGeometry);
        };

        let mut cancels = Vec::new();
        for &req_peer in &blk.requesters {
            if req_peer != contributor_peer_id {
                cancels.push(req_peer);
            }
        }
        blk.requesters.clear();
        blk.contributor = Some(contributor_peer_id);
        if !matches!(blk.state, BlockState::Finished | BlockState::Writing) {
            partial.set_block_state(block as usize, BlockState::Writing);
        }
        Ok(cancels)
    }

    /// Marks `(piece, block)` as `Finished` (flushed/committed to disk).
    ///
    /// If `piece` is in transient `PassedHashNotFlushed` and this was the last `Writing` block,
    /// cleanly transitions the piece to `Flushed` and retires its `PartialPiece`.
    /// Also returns any other endgame requesters if this block was still `Requested`.
    pub fn mark_as_finished(
        &mut self,
        piece: u32,
        block: u32,
        contributor_peer_id: Option<u64>,
    ) -> Result<Vec<u64>, PickerError> {
        if piece >= self.num_pieces {
            return Err(PickerError::PieceOutOfBounds(piece));
        }
        if self.seed_mode {
            return Ok(Vec::new());
        }
        let Some(slot) = self.slots.get(piece as usize).copied() else {
            return Ok(Vec::new());
        };
        if slot.is_flushed() {
            return Ok(Vec::new());
        }
        let total_blocks = self.blocks_in_piece(piece);
        if block >= total_blocks {
            return Err(PickerError::InvalidGeometry);
        }

        let p_idx = match slot.partial_idx() {
            Some(idx) => idx,
            None => {
                // If already PassedHashNotFlushed without a partial, finalize cleanly.
                if slot.state() == SlotState::PassedHashNotFlushed {
                    if let Some(s) = self.slots.get_mut(piece as usize) {
                        s.set_state(SlotState::Flushed);
                    }
                    self.num_flushed = self.num_flushed.saturating_add(1);
                    self.maybe_shed_seed_memory();
                    return Ok(Vec::new());
                }
                self.ensure_partial(piece, None, false)
            }
        };

        let mut cancels = Vec::new();
        let should_flush_now;
        {
            let Some(partial) = self.partials.get_mut(p_idx) else {
                return Ok(Vec::new());
            };
            let Some(blk) = partial.blocks.get_mut(block as usize) else {
                return Err(PickerError::InvalidGeometry);
            };
            for &req_peer in &blk.requesters {
                if Some(req_peer) != contributor_peer_id {
                    cancels.push(req_peer);
                }
            }
            blk.requesters.clear();
            if contributor_peer_id.is_some() {
                blk.contributor = contributor_peer_id;
            }
            partial.set_block_state(block as usize, BlockState::Finished);
            should_flush_now = slot.state() == SlotState::PassedHashNotFlushed
                && partial.writing_count == 0
                && partial.none_count == 0
                && partial.requested_count == 0;
        }

        if should_flush_now {
            self.retire_partial_for_piece(piece);
            if let Some(s) = self.slots.get_mut(piece as usize) {
                s.set_state(SlotState::Flushed);
            }
            self.num_flushed = self.num_flushed.saturating_add(1);
            self.maybe_shed_seed_memory();
        }
        Ok(cancels)
    }

    /// Marks `piece` as unacquired (`we_dont_have`), clearing flushed/passed/partial state.
    pub fn we_dont_have(&mut self, piece: u32) -> Result<(), PickerError> {
        if piece >= self.num_pieces {
            return Err(PickerError::PieceOutOfBounds(piece));
        }
        self.wake_from_seed_mode();
        self.retire_partial_for_piece(piece);
        let mut became_needed = false;
        if let Some(slot) = self.slots.get_mut(piece as usize) {
            let was_have = slot.have_piece();
            let was_flushed = slot.is_flushed();
            let prio = slot.priority();
            let full_pad = slot.is_full_pad();
            if full_pad {
                // Full-pad pieces have 0 real bytes and remain satisfied.
                return Ok(());
            }
            slot.set_state(SlotState::Empty);
            slot.set_locked(false);
            slot.set_reversed(false);
            if was_have {
                self.num_have = self.num_have.saturating_sub(1);
                if prio > 0 {
                    self.num_have_wanted = self.num_have_wanted.saturating_sub(1);
                    self.num_want_remaining = self.num_want_remaining.saturating_add(1);
                    became_needed = true;
                } else {
                    self.num_filtered = self.num_filtered.saturating_add(1);
                }
            }
            if was_flushed {
                self.num_flushed = self.num_flushed.saturating_sub(1);
            }
        }
        self.ensure_piece_in_bucket(piece);
        if became_needed {
            self.update_cursors_after_needed(piece);
        }
        Ok(())
    }

    /// Marks a disk write failure on `(piece, block)`, locking `piece` against re-picking
    /// until `restore_piece` or `restore_piece_blocks` is called.
    pub fn write_failed(&mut self, piece: u32, block: u32) -> Result<(), PickerError> {
        if piece >= self.num_pieces {
            return Err(PickerError::PieceOutOfBounds(piece));
        }
        self.wake_from_seed_mode();
        let Some(slot) = self.slots.get(piece as usize).copied() else {
            return Ok(());
        };
        let was_have = slot.have_piece();
        let was_flushed = slot.is_flushed();
        let prio = slot.priority();

        if slot.partial_idx().is_none() {
            let p_idx = self.ensure_partial(piece, None, false);
            if was_flushed && let Some(partial) = self.partials.get_mut(p_idx) {
                for blk in &mut partial.blocks {
                    blk.state = BlockState::Finished;
                }
                partial.recompute_counts();
            }
        }

        if let Some(p_idx) = self.slots.get(piece as usize).and_then(|s| s.partial_idx())
            && let Some(partial) = self.partials.get_mut(p_idx)
        {
            if let Some(blk) = partial.blocks.get_mut(block as usize) {
                blk.requesters.clear();
            }
            partial.set_block_state(block as usize, BlockState::None);
        }

        if let Some(s) = self.slots.get_mut(piece as usize) {
            s.set_locked(true);
            s.set_state(SlotState::Partial);
        }
        if was_have {
            self.num_have = self.num_have.saturating_sub(1);
            if prio > 0 {
                self.num_have_wanted = self.num_have_wanted.saturating_sub(1);
                self.num_want_remaining = self.num_want_remaining.saturating_add(1);
                self.update_cursors_after_needed(piece);
            } else {
                self.num_filtered = self.num_filtered.saturating_add(1);
            }
        }
        if was_flushed {
            self.num_flushed = self.num_flushed.saturating_sub(1);
        }
        self.retire_from_bucket_lazy(piece, prio as usize);
        Ok(())
    }

    /// Unlocks a locked piece (`write_failed` / failed v1 hash), resetting all non-pad blocks
    /// to `None` if `reset_all_blocks == true`, or leaving intact blocks when unlocking.
    pub fn restore_piece(&mut self, piece: u32, reset_all_blocks: bool) -> Result<(), PickerError> {
        if piece >= self.num_pieces {
            return Err(PickerError::PieceOutOfBounds(piece));
        }
        if self.seed_mode {
            return Ok(());
        }
        if reset_all_blocks {
            self.we_dont_have(piece)?;
        } else {
            if let Some(s) = self.slots.get_mut(piece as usize) {
                s.set_locked(false);
            }
            self.ensure_piece_in_bucket(piece);
        }
        Ok(())
    }

    /// Resets ONLY `bad_blocks` in `piece` back to `BlockState::None` while preserving all
    /// innocent `Finished` / `Writing` sibling blocks (required for BEP 52 Merkle failure
    /// isolation).
    pub fn restore_piece_blocks(
        &mut self,
        piece: u32,
        bad_blocks: &[u32],
    ) -> Result<(), PickerError> {
        if piece >= self.num_pieces {
            return Err(PickerError::PieceOutOfBounds(piece));
        }
        self.wake_from_seed_mode();
        let Some(slot) = self.slots.get(piece as usize).copied() else {
            return Ok(());
        };
        if bad_blocks.is_empty() {
            return self.restore_piece(piece, true);
        }

        let was_have = slot.have_piece();
        let was_flushed = slot.is_flushed();
        let prio = slot.priority();

        let p_idx = match slot.partial_idx() {
            Some(idx) => idx,
            None => {
                let idx = self.ensure_partial(piece, None, false);
                if let Some(partial) = self.partials.get_mut(idx) {
                    for blk in &mut partial.blocks {
                        blk.state = BlockState::Finished;
                    }
                    partial.recompute_counts();
                }
                idx
            }
        };

        if let Some(partial) = self.partials.get_mut(p_idx) {
            partial.parole_peer = None;
            for &b in bad_blocks {
                if let Some(blk) = partial.blocks.get_mut(b as usize)
                    && !blk.is_pad
                {
                    blk.requesters.clear();
                    blk.contributor = None;
                    blk.requested_at_ms = 0;
                    partial.set_block_state(b as usize, BlockState::None);
                }
            }
        }

        if let Some(s) = self.slots.get_mut(piece as usize) {
            s.set_locked(false);
            s.set_state(SlotState::Partial);
        }
        if was_have {
            self.num_have = self.num_have.saturating_sub(1);
            if prio > 0 {
                self.num_have_wanted = self.num_have_wanted.saturating_sub(1);
                self.num_want_remaining = self.num_want_remaining.saturating_add(1);
                self.update_cursors_after_needed(piece);
            } else {
                self.num_filtered = self.num_filtered.saturating_add(1);
            }
        }
        if was_flushed {
            self.num_flushed = self.num_flushed.saturating_sub(1);
        }
        self.retire_from_bucket_lazy(piece, prio as usize);
        Ok(())
    }

    /// Aborts a single requested block for `peer_id`. No-op on `None`, `Writing`, or `Finished`.
    pub fn abort_download(&mut self, piece: u32, block: u32, peer_id: u64) {
        if self.seed_mode || piece >= self.num_pieces {
            return;
        }
        let Some(slot) = self.slots.get(piece as usize).copied() else {
            return;
        };
        let Some(p_idx) = slot.partial_idx() else {
            return;
        };
        let mut retire = false;
        if let Some(partial) = self.partials.get_mut(p_idx)
            && let Some(blk) = partial.blocks.get_mut(block as usize)
            && blk.state == BlockState::Requested
        {
            blk.requesters.retain(|p| *p != peer_id);
            if blk.requesters.is_empty() {
                blk.requested_at_ms = 0;
                partial.set_block_state(block as usize, BlockState::None);
            }
            if partial.writing_count == 0
                && partial.finished_count == 0
                && partial.requested_count == 0
                && !slot.have_piece()
            {
                retire = true;
            }
        }
        if retire {
            self.retire_partial_for_piece(piece);
            if let Some(s) = self.slots.get_mut(piece as usize) {
                s.set_state(SlotState::Empty);
            }
            self.ensure_piece_in_bucket(piece);
        }
    }

    /// Aborts all pending `Requested` blocks attributed to `peer_id` (e.g. on peer choke/disconnect).
    pub fn abort_peer_requests(&mut self, peer_id: u64) {
        if self.seed_mode {
            return;
        }
        let mut to_retire = Vec::new();
        for partial in &mut self.partials {
            let mut freed = 0_u32;
            for blk in &mut partial.blocks {
                if blk.state == BlockState::Requested && blk.requesters.contains(&peer_id) {
                    blk.requesters.retain(|p| *p != peer_id);
                    if blk.requesters.is_empty() {
                        blk.state = BlockState::None;
                        blk.requested_at_ms = 0;
                        freed = freed.saturating_add(1);
                    }
                }
            }
            if partial.parole_peer == Some(peer_id)
                && partial.writing_count == 0
                && partial.finished_count == 0
            {
                partial.parole_peer = None;
            }
            if freed > 0 {
                partial.requested_count = partial.requested_count.saturating_sub(freed);
                partial.none_count = partial.none_count.saturating_add(freed);
                if partial.writing_count == 0
                    && partial.finished_count == 0
                    && partial.requested_count == 0
                    && !self
                        .slots
                        .get(partial.piece as usize)
                        .is_some_and(|s| s.have_piece())
                {
                    to_retire.push(partial.piece);
                }
            }
        }
        for piece in to_retire {
            self.retire_partial_for_piece(piece);
            if let Some(s) = self.slots.get_mut(piece as usize) {
                s.set_state(SlotState::Empty);
            }
            self.ensure_piece_in_bucket(piece);
        }
    }

    /// Selects up to `max_blocks` blocks for `ctx`, respecting strict streaming deadlines,
    /// header pieces, parole isolation, partial-piece affinity, rarest-first / sequential /
    /// auto-sequential ordering, and endgame busy-block rules.
    pub fn pick_pieces(
        &mut self,
        ctx: &PickPeerContext<'_>,
        max_blocks: usize,
        rng: &mut dyn DeterministicRng,
    ) -> Vec<PickedBlock> {
        let mut picked = Vec::new();
        if max_blocks == 0 || self.seed_mode || self.num_want_remaining == 0 {
            return picked;
        }

        // 1. Streaming deadlines (strict earliest-deadline priority over everything else).
        let mut deadline_list: Vec<(u64, u32)> =
            self.deadlines.iter().map(|(&p, &d)| (d, p)).collect();
        deadline_list.sort_unstable();
        for (deadline_ms, piece) in deadline_list {
            if picked.len() >= max_blocks {
                return picked;
            }
            if !self.is_piece_pickable(piece, ctx) {
                continue;
            }
            let prev_len = picked.len();
            self.pick_blocks_from_piece(piece, ctx, max_blocks, &mut picked, false);
            // Preemptive speculative duplicate near deadline OR when a pending block exceeds
            // the torrent EWMA takeover threshold (`avg + 0.5 * dev`) and this peer is not slower.
            if picked.len() == prev_len && picked.len() < max_blocks {
                let near_deadline = deadline_ms.saturating_sub(ctx.now_ms) <= ctx.preempt_window_ms;
                let peer_fast_enough = match (self.stall_threshold_ms(), ctx.peer_ewma_block_ms) {
                    (Some(th), Some(peer_ms)) => peer_ms <= th,
                    _ => true,
                };
                if near_deadline || peer_fast_enough {
                    self.pick_urgent_deadline_duplicate(piece, near_deadline, ctx, &mut picked);
                }
            }
        }
        if picked.len() >= max_blocks {
            return picked;
        }

        // 2. Suggested pieces (BEP 6) and Header/Footer container boundary pieces.
        for &piece in ctx.suggested_pieces {
            if picked.len() >= max_blocks {
                return picked;
            }
            if self.is_piece_pickable(piece, ctx) {
                self.pick_blocks_from_piece(piece, ctx, max_blocks, &mut picked, true);
            }
        }
        let mut headers: Vec<u32> = self.header_pieces.iter().copied().collect();
        headers.sort_unstable();
        for piece in headers {
            if picked.len() >= max_blocks {
                return picked;
            }
            if self.is_piece_pickable(piece, ctx) {
                self.pick_blocks_from_piece(piece, ctx, max_blocks, &mut picked, true);
            }
        }

        // 3. Partial-piece affinity (rarest partial first, tie-broken by most-complete / fewest none blocks).
        // Parole peers only pick their own parole partial; normal peers skip parole partials.
        let mut partial_candidates: Vec<(u8, u32, u32, u32)> = Vec::new();
        for partial in &self.partials {
            if partial.none_count == 0 {
                continue;
            }
            let p = partial.piece;
            let Some(slot) = self.slots.get(p as usize).copied() else {
                continue;
            };
            if slot.have_piece() || slot.is_locked() || slot.priority() == 0 {
                continue;
            }
            if !(ctx.has_piece)(p) {
                continue;
            }
            if ctx.on_parole {
                if partial.parole_peer != Some(ctx.peer_id) {
                    continue;
                }
            } else if partial.parole_peer.is_some() {
                continue;
            }
            // Normal peers avoid reversed partials unless forced; reversed peers prefer them.
            if !ctx.is_reverse && partial.reversed {
                continue;
            }
            let avail = self.piece_availability(p);
            partial_candidates.push((slot.priority(), avail, partial.none_count, p));
        }

        if self.effective_sequential() {
            partial_candidates.sort_by_key(|&(prio, _, _, p)| (std::cmp::Reverse(prio), p));
        } else if ctx.is_reverse {
            partial_candidates.sort_by_key(|&(prio, avail, none, p)| {
                (std::cmp::Reverse(prio), std::cmp::Reverse(avail), none, p)
            });
        } else {
            partial_candidates
                .sort_by_key(|&(prio, avail, none, p)| (std::cmp::Reverse(prio), avail, none, p));
        }

        for (_, _, _, piece) in partial_candidates {
            if picked.len() >= max_blocks {
                return picked;
            }
            self.pick_blocks_from_piece(piece, ctx, max_blocks, &mut picked, false);
        }

        // If peer is normal and skipped reversed partials, allow picking reversed partials now before starting new pieces.
        if !ctx.is_reverse && !ctx.on_parole && picked.len() < max_blocks {
            let mut rev_partials: Vec<(u8, u32, u32, u32)> = Vec::new();
            for partial in &self.partials {
                if partial.none_count == 0 || !partial.reversed || partial.parole_peer.is_some() {
                    continue;
                }
                let p = partial.piece;
                if let Some(slot) = self.slots.get(p as usize).copied()
                    && !slot.have_piece()
                    && !slot.is_locked()
                    && slot.priority() > 0
                    && (ctx.has_piece)(p)
                {
                    rev_partials.push((
                        slot.priority(),
                        self.piece_availability(p),
                        partial.none_count,
                        p,
                    ));
                }
            }
            rev_partials
                .sort_by_key(|&(prio, avail, none, p)| (std::cmp::Reverse(prio), avail, none, p));
            for (_, _, _, piece) in rev_partials {
                if picked.len() >= max_blocks {
                    return picked;
                }
                // Normal peer upgrades reversed partial to normal.
                if let Some(p_idx) = self.slots.get(piece as usize).and_then(|s| s.partial_idx())
                    && let Some(partial) = self.partials.get_mut(p_idx)
                {
                    partial.reversed = false;
                }
                if let Some(s) = self.slots.get_mut(piece as usize) {
                    s.set_reversed(false);
                }
                self.pick_blocks_from_piece(piece, ctx, max_blocks, &mut picked, false);
            }
        }

        if picked.len() >= max_blocks {
            return picked;
        }

        // 4. Pick from unstarted (`Empty`) pieces respecting `max_partial_bytes`.
        let partial_bytes_now = u64::try_from(self.partials.len())
            .unwrap_or(0)
            .saturating_mul(u64::from(self.piece_length));
        let can_start_new_partial =
            partial_bytes_now < self.config.max_partial_bytes || self.partials.is_empty();

        if can_start_new_partial {
            self.pick_from_empty_pieces(ctx, max_blocks, rng, &mut picked);
        }

        // 5. Endgame / partial-cap saturation rescue: when zero unrequested blocks are available
        // from this peer, either duplicate stalled requested blocks (when partials are saturated)
        // or pick busy blocks in true endgame (when unstarted pieces are exhausted).
        if picked.is_empty() && ctx.allow_endgame {
            self.pick_endgame_busy_blocks(ctx, max_blocks, !can_start_new_partial, &mut picked);
        }

        picked
    }

    fn effective_sequential(&self) -> bool {
        if self.sequential_mode {
            return true;
        }
        if let Some(thresh) = self.config.auto_sequential_threshold {
            return self.seed_count >= thresh
                && self.seed_count >= self.leecher_count.saturating_mul(10);
        }
        false
    }

    fn is_piece_pickable(&self, piece: u32, ctx: &PickPeerContext<'_>) -> bool {
        let Some(slot) = self.slots.get(piece as usize).copied() else {
            return false;
        };
        if slot.have_piece() || slot.is_locked() || slot.priority() == 0 || !(ctx.has_piece)(piece)
        {
            return false;
        }
        if let Some(p_idx) = slot.partial_idx()
            && let Some(partial) = self.partials.get(p_idx)
        {
            if ctx.on_parole {
                return partial.parole_peer == Some(ctx.peer_id);
            }
            if partial.parole_peer.is_some() {
                return false;
            }
        }
        true
    }

    fn pick_blocks_from_piece(
        &mut self,
        piece: u32,
        ctx: &PickPeerContext<'_>,
        max_blocks: usize,
        out: &mut Vec<PickedBlock>,
        allow_create_partial: bool,
    ) {
        let Some(slot) = self.slots.get(piece as usize).copied() else {
            return;
        };
        if slot.have_piece() || slot.is_locked() || slot.priority() == 0 || !(ctx.has_piece)(piece)
        {
            return;
        }

        let p_idx = match slot.partial_idx() {
            Some(idx) => idx,
            None => {
                if !allow_create_partial && slot.state() == SlotState::Empty && !slot.has_deadline()
                {
                    return;
                }
                let parole = if ctx.on_parole {
                    Some(ctx.peer_id)
                } else {
                    None
                };
                self.ensure_partial(piece, parole, ctx.is_reverse)
            }
        };

        let mut picked_indices = Vec::new();
        if let Some(partial) = self.partials.get_mut(p_idx) {
            if ctx.on_parole && partial.parole_peer != Some(ctx.peer_id) {
                return;
            }
            if !ctx.on_parole && partial.parole_peer.is_some() {
                return;
            }
            for (b_idx, blk) in partial.blocks.iter_mut().enumerate() {
                if out.len().saturating_add(picked_indices.len()) >= max_blocks {
                    break;
                }
                if blk.state == BlockState::None {
                    blk.state = BlockState::Requested;
                    blk.requesters.push(ctx.peer_id);
                    blk.requested_at_ms = ctx.now_ms;
                    partial.none_count = partial.none_count.saturating_sub(1);
                    partial.requested_count = partial.requested_count.saturating_add(1);
                    if let Ok(b_u32) = u32::try_from(b_idx) {
                        picked_indices.push(b_u32);
                    }
                }
            }
        }

        for b in picked_indices {
            if let Some((offset, length)) = self.block_geometry(piece, b) {
                out.push(PickedBlock {
                    piece,
                    block: b,
                    offset,
                    length,
                    is_endgame: false,
                });
            }
        }

        if self.config.extent_affinity {
            self.record_extent_for_piece(piece);
        }
    }

    fn pick_urgent_deadline_duplicate(
        &mut self,
        piece: u32,
        near_deadline: bool,
        ctx: &PickPeerContext<'_>,
        out: &mut Vec<PickedBlock>,
    ) {
        let Some(slot) = self.slots.get(piece as usize).copied() else {
            return;
        };
        let Some(p_idx) = slot.partial_idx() else {
            return;
        };
        let stall_threshold = self.stall_threshold_ms();
        let mut chosen: Option<u32> = None;
        if let Some(partial) = self.partials.get_mut(p_idx) {
            let mut best: Option<(usize, u64, u32)> = None;
            for (b_idx, blk) in partial.blocks.iter().enumerate() {
                if blk.state == BlockState::Requested && !blk.requesters.contains(&ctx.peer_id) {
                    let elapsed = ctx.now_ms.saturating_sub(blk.requested_at_ms);
                    let ewma_stalled = stall_threshold.is_some_and(|th| elapsed >= th);
                    if !near_deadline && !ewma_stalled {
                        continue;
                    }
                    let count = blk.requesters.len();
                    let b_u32 = u32::try_from(b_idx).unwrap_or(0);
                    if best.is_none_or(|(bc, be, _)| count < bc || (count == bc && elapsed > be)) {
                        best = Some((count, elapsed, b_u32));
                    }
                }
            }
            if let Some((_, _, b_u32)) = best
                && let Some(blk) = partial.blocks.get_mut(b_u32 as usize)
            {
                blk.requesters.push(ctx.peer_id);
                blk.requested_at_ms = ctx.now_ms;
                chosen = Some(b_u32);
            }
        }
        if let Some(b) = chosen
            && let Some((offset, length)) = self.block_geometry(piece, b)
        {
            out.push(PickedBlock {
                piece,
                block: b,
                offset,
                length,
                is_endgame: true,
            });
        }
    }

    fn pick_from_empty_pieces(
        &mut self,
        ctx: &PickPeerContext<'_>,
        max_blocks: usize,
        rng: &mut dyn DeterministicRng,
        out: &mut Vec<PickedBlock>,
    ) {
        if self.effective_sequential() {
            for p in self.cursor..self.num_pieces {
                if out.len() >= max_blocks {
                    break;
                }
                if let Some(slot) = self.slots.get(p as usize).copied()
                    && slot.state() == SlotState::Empty
                    && !slot.is_locked()
                    && slot.priority() > 0
                    && (ctx.has_piece)(p)
                {
                    self.pick_blocks_from_piece(p, ctx, max_blocks, out, true);
                }
            }
            return;
        }

        self.ensure_buckets_fresh(rng);

        // Optional 4 MiB extent locality affinity before general rarest-first.
        if self.config.extent_affinity && !self.active_extents.is_empty() && !ctx.is_reverse {
            let extents: Vec<u64> = self.active_extents.iter().copied().collect();
            for ext in extents {
                if out.len() >= max_blocks {
                    return;
                }
                let start_off = ext.saturating_mul(EXTENT_SIZE_BYTES);
                let end_off = start_off.saturating_add(EXTENT_SIZE_BYTES);
                let pl = u64::from(self.piece_length);
                let first_p = u32::try_from(start_off.checked_div(pl).unwrap_or(0)).unwrap_or(0);
                let last_p = u32::try_from(end_off.div_ceil(pl))
                    .unwrap_or(self.num_pieces)
                    .min(self.num_pieces);
                for p in first_p..last_p {
                    if out.len() >= max_blocks {
                        return;
                    }
                    if let Some(slot) = self.slots.get(p as usize).copied()
                        && slot.state() == SlotState::Empty
                        && !slot.is_locked()
                        && slot.priority() > 0
                        && (ctx.has_piece)(p)
                    {
                        self.pick_blocks_from_piece(p, ctx, max_blocks, out, true);
                    }
                }
            }
        }

        for prio in (1_usize..=7).rev() {
            let Some(bucket_ref) = self.buckets.get_mut(prio) else {
                continue;
            };
            if bucket_ref.is_empty() {
                continue;
            }
            // Move the bucket Vec out in O(1) to iterate zero-alloc without borrow conflicts.
            let bucket = std::mem::take(bucket_ref);
            let len = bucket.len();
            let mut hit_max = false;
            for step in 0..len {
                if out.len() >= max_blocks {
                    hit_max = true;
                    break;
                }
                let idx = if ctx.is_reverse {
                    len.saturating_sub(1).saturating_sub(step)
                } else {
                    step
                };
                let Some(&p) = bucket.get(idx) else {
                    continue;
                };
                let Some(slot) = self.slots.get(p as usize).copied() else {
                    continue;
                };
                if slot.state() != SlotState::Empty
                    || slot.is_locked()
                    || slot.priority() != prio as u8
                    || !(ctx.has_piece)(p)
                {
                    continue;
                }
                self.pick_blocks_from_piece(p, ctx, max_blocks, out, true);

                // Contiguous block expansion across adjacent pieces when requested.
                if ctx.prefer_contiguous_blocks > 0 && out.len() < max_blocks {
                    let expand_end = if ctx.align_expanded_pieces {
                        let span = u32::try_from(ctx.prefer_contiguous_blocks)
                            .unwrap_or(1)
                            .max(1);
                        let aligned_base = p.checked_div(span).unwrap_or(0).saturating_mul(span);
                        aligned_base.saturating_add(span).min(self.num_pieces)
                    } else {
                        p.saturating_add(u32::try_from(ctx.prefer_contiguous_blocks).unwrap_or(0))
                            .saturating_add(1)
                            .min(self.num_pieces)
                    };
                    for next_p in p.saturating_add(1)..expand_end {
                        if out.len() >= max_blocks {
                            break;
                        }
                        if let Some(ns) = self.slots.get(next_p as usize).copied()
                            && ns.state() == SlotState::Empty
                            && !ns.is_locked()
                            && ns.priority() > 0
                            && (ctx.has_piece)(next_p)
                        {
                            self.pick_blocks_from_piece(next_p, ctx, max_blocks, out, true);
                        }
                    }
                }
            }
            if let Some(bucket_ref) = self.buckets.get_mut(prio) {
                *bucket_ref = bucket;
            }
            if hit_max || out.len() >= max_blocks {
                return;
            }
        }
    }

    fn pick_endgame_busy_blocks(
        &mut self,
        ctx: &PickPeerContext<'_>,
        max_blocks: usize,
        partial_cap_saturated: bool,
        out: &mut Vec<PickedBlock>,
    ) {
        let limit = max_blocks.min(MAX_ENDGAME_PICK_BATCH);
        if limit == 0 {
            return;
        }
        let stall_ms = self
            .stall_threshold_ms()
            .map_or(PARTIAL_SATURATION_DEFAULT_STALL_MS, |t| {
                t.clamp(
                    PARTIAL_SATURATION_MIN_STALL_MS,
                    PARTIAL_SATURATION_MAX_STALL_MS,
                )
            });
        if partial_cap_saturated
            && ctx
                .peer_ewma_block_ms
                .is_some_and(|ms| ms > stall_ms.saturating_mul(2))
        {
            return;
        }

        // Partition busy (`Requested`) candidates into stalled blocks (eligible for multi-block
        // batch rescue) and a single fallback least-requested non-stalled probe for true endgame.
        let mut stalled_candidates: Vec<(usize, u32, u64, u32, u32)> = Vec::new();
        let mut best_non_stalled: Option<(usize, u32, u64, u32, u32)> = None;
        for partial in &self.partials {
            let p = partial.piece;
            let Some(slot) = self.slots.get(p as usize).copied() else {
                continue;
            };
            if slot.have_piece() || slot.is_locked() || slot.priority() == 0 || !(ctx.has_piece)(p)
            {
                continue;
            }
            if ctx.on_parole {
                if partial.parole_peer != Some(ctx.peer_id) {
                    continue;
                }
            } else if partial.parole_peer.is_some() {
                continue;
            }

            for (b_idx, blk) in partial.blocks.iter().enumerate() {
                if blk.state == BlockState::Requested && !blk.requesters.contains(&ctx.peer_id) {
                    let count = blk.requesters.len();
                    let b_u32 = u32::try_from(b_idx).unwrap_or(0);
                    let tuple = (
                        count,
                        partial.requested_count,
                        blk.requested_at_ms,
                        p,
                        b_u32,
                    );
                    if ctx.now_ms.saturating_sub(blk.requested_at_ms) >= stall_ms {
                        if !partial_cap_saturated || count == 1 {
                            stalled_candidates.push(tuple);
                        }
                    } else if !partial_cap_saturated
                        && best_non_stalled.is_none_or(|best| tuple < best)
                    {
                        best_non_stalled = Some(tuple);
                    }
                }
            }
        }

        let chosen: Vec<(u32, u32)> = if !stalled_candidates.is_empty() {
            stalled_candidates.sort_unstable();
            stalled_candidates
                .into_iter()
                .take(limit)
                .map(|(_, _, _, piece, block)| (piece, block))
                .collect()
        } else if !partial_cap_saturated && let Some((_, _, _, piece, block)) = best_non_stalled {
            vec![(piece, block)]
        } else {
            return;
        };

        for (piece, block) in chosen {
            let Some((offset, length)) = self.block_geometry(piece, block) else {
                continue;
            };
            if let Some(p_idx) = self.slots.get(piece as usize).and_then(|s| s.partial_idx())
                && let Some(partial) = self.partials.get_mut(p_idx)
                && let Some(blk) = partial.blocks.get_mut(block as usize)
            {
                blk.requesters.push(ctx.peer_id);
                out.push(PickedBlock {
                    piece,
                    block,
                    offset,
                    length,
                    is_endgame: true,
                });
            }
        }
    }

    fn ensure_buckets_fresh(&mut self, rng: &mut dyn DeterministicRng) {
        if !self.buckets_dirty {
            return;
        }
        for b in &mut self.buckets {
            b.clear();
        }
        for (idx, slot) in self.slots.iter().enumerate() {
            if slot.state() != SlotState::Empty || slot.is_locked() {
                continue;
            }
            let prio = slot.priority() as usize;
            if prio == 0 {
                continue;
            }
            if let (Some(bucket), Ok(p_u32)) = (self.buckets.get_mut(prio), u32::try_from(idx)) {
                bucket.push(p_u32);
            }
        }
        // Shuffle first for deterministic tie-breaking, then sort stably by availability!
        for bucket in &mut self.buckets {
            let len = bucket.len();
            if len > 1 {
                for i in (1..len).rev() {
                    let j = usize::try_from(rng.gen_range_u64((i as u64).saturating_add(1)))
                        .unwrap_or(0);
                    bucket.swap(i, j);
                }
                let seed_count = self.seed_count;
                let slots = &self.slots;
                bucket.sort_by_key(|&p| {
                    slots
                        .get(p as usize)
                        .map_or(0, |s| seed_count.saturating_add(s.peer_count()))
                });
            }
        }
        if self.piece_bucket_pos.len() != self.slots.len() {
            self.piece_bucket_pos.resize(self.slots.len(), u32::MAX);
        } else {
            self.piece_bucket_pos.fill(u32::MAX);
        }
        for bucket in self.buckets.iter().skip(1) {
            for (pos, &piece) in bucket.iter().enumerate() {
                if let (Some(dst), Ok(pos_u32)) = (
                    self.piece_bucket_pos.get_mut(piece as usize),
                    u32::try_from(pos),
                ) {
                    *dst = pos_u32;
                }
            }
        }
        self.bucket_stale = [0; 8];
        self.buckets_dirty = false;
    }

    fn retire_from_bucket_lazy(&mut self, piece: u32, prio: usize) {
        if self.buckets_dirty || prio == 0 {
            return;
        }
        let Some(pos_slot) = self.piece_bucket_pos.get_mut(piece as usize) else {
            return;
        };
        if *pos_slot == u32::MAX {
            return;
        }
        *pos_slot = u32::MAX;
        if let Some(stale) = self.bucket_stale.get_mut(prio) {
            *stale = stale.saturating_add(1);
            let bucket_len = self.buckets.get(prio).map_or(0, Vec::len);
            if bucket_len >= 64 && stale.saturating_mul(2) >= bucket_len {
                self.compact_bucket(prio);
            }
        }
    }

    fn compact_bucket(&mut self, prio: usize) {
        let Some(bucket_ref) = self.buckets.get_mut(prio) else {
            return;
        };
        let mut bucket = std::mem::take(bucket_ref);
        let slots = &self.slots;
        let piece_bucket_pos = &mut self.piece_bucket_pos;
        bucket.retain(|&p| {
            let keep = slots.get(p as usize).is_some_and(|s| {
                s.state() == SlotState::Empty && !s.is_locked() && usize::from(s.priority()) == prio
            });
            if !keep && let Some(pos_slot) = piece_bucket_pos.get_mut(p as usize) {
                *pos_slot = u32::MAX;
            }
            keep
        });
        for (pos, &p) in bucket.iter().enumerate() {
            if let (Some(pos_slot), Ok(pos_u32)) =
                (piece_bucket_pos.get_mut(p as usize), u32::try_from(pos))
            {
                *pos_slot = pos_u32;
            }
        }
        if let Some(dst) = self.buckets.get_mut(prio) {
            *dst = bucket;
        }
        if let Some(stale) = self.bucket_stale.get_mut(prio) {
            *stale = 0;
        }
    }

    fn ensure_piece_in_bucket(&mut self, piece: u32) {
        if self.buckets_dirty || self.seed_mode {
            return;
        }
        let Some(slot) = self.slots.get(piece as usize).copied() else {
            return;
        };
        let prio = slot.priority() as usize;
        if prio == 0 || slot.state() != SlotState::Empty || slot.is_locked() {
            return;
        }
        if self.piece_bucket_pos.get(piece as usize).copied() != Some(u32::MAX) {
            return;
        }
        let cnt = slot.peer_count();
        let slots = &self.slots;
        let Some(bucket) = self.buckets.get_mut(prio) else {
            return;
        };
        let insert_pos =
            bucket.partition_point(|&q| slots.get(q as usize).map_or(0, |s| s.peer_count()) <= cnt);
        bucket.insert(insert_pos, piece);
        for pos in insert_pos..bucket.len() {
            if let (Some(&p), Ok(pos_u32)) = (bucket.get(pos), u32::try_from(pos))
                && let Some(dst) = self.piece_bucket_pos.get_mut(p as usize)
            {
                *dst = pos_u32;
            }
        }
    }

    fn update_cursors_after_not_needed(&mut self, piece: u32) {
        if self.seed_mode {
            return;
        }
        if piece == self.cursor {
            let mut next = piece.saturating_add(1);
            while let Some(slot) = self.slots.get(next as usize) {
                if !slot.have_piece() && slot.priority() > 0 {
                    break;
                }
                next = next.saturating_add(1);
            }
            self.cursor = next.min(self.num_pieces);
        }
        if piece.saturating_add(1) == self.reverse_cursor {
            let mut rev = piece;
            while rev > 0 {
                let idx = rev.saturating_sub(1);
                if self
                    .slots
                    .get(idx as usize)
                    .is_some_and(|s| !s.have_piece() && s.priority() > 0)
                {
                    break;
                }
                rev = idx;
            }
            self.reverse_cursor = rev;
        }
    }

    fn update_cursors_after_needed(&mut self, piece: u32) {
        if self.seed_mode {
            return;
        }
        if piece < self.cursor {
            self.cursor = piece;
        }
        let next = piece.saturating_add(1);
        if next > self.reverse_cursor {
            self.reverse_cursor = next;
        }
    }

    fn record_extent_for_piece(&mut self, piece: u32) {
        if u64::from(self.piece_length) >= EXTENT_SIZE_BYTES {
            return;
        }
        let off = u64::from(piece).saturating_mul(u64::from(self.piece_length));
        let extent = off.checked_div(EXTENT_SIZE_BYTES).unwrap_or(0);
        if self.active_extents.contains(&extent) {
            return;
        }
        if self.active_extents.len() >= self.config.max_active_extents {
            self.active_extents.pop_front();
        }
        self.active_extents.push_back(extent);
    }

    fn ensure_partial(&mut self, piece: u32, parole_peer: Option<u64>, reversed: bool) -> usize {
        if let Some(idx) = self.slots.get(piece as usize).and_then(|s| s.partial_idx()) {
            return idx;
        }
        let num_blocks = self.blocks_in_piece(piece);
        let real_blocks = self.real_blocks_in_piece(piece);
        let idx = self.partials.len();
        self.partials.push(PartialPiece::new(
            piece,
            num_blocks,
            real_blocks,
            parole_peer,
            reversed,
        ));
        if let Some(s) = self.slots.get_mut(piece as usize) {
            if s.state() == SlotState::Empty {
                s.set_state(SlotState::Partial);
            }
            s.set_reversed(reversed);
            s.set_partial_idx(Some(idx));
        }
        idx
    }

    fn retire_partial_for_piece(&mut self, piece: u32) {
        let Some(p_idx) = self.slots.get(piece as usize).and_then(|s| s.partial_idx()) else {
            return;
        };
        if let Some(s) = self.slots.get_mut(piece as usize) {
            s.set_partial_idx(None);
        }
        if p_idx >= self.partials.len() {
            return;
        }
        self.partials.swap_remove(p_idx);
        if let Some(moved) = self.partials.get(p_idx)
            && let Some(ms) = self.slots.get_mut(moved.piece as usize)
        {
            ms.set_partial_idx(Some(p_idx));
        }
    }

    fn wake_from_seed_mode(&mut self) {
        if !self.seed_mode || self.num_pieces == 0 {
            self.seed_mode = false;
            return;
        }
        let default_prio = self.config.default_priority.clamp(1, 7);
        self.slots = (0..self.num_pieces)
            .map(|p| {
                let mut s = PieceSlot::new(default_prio);
                s.set_state(SlotState::Flushed);
                if self.real_blocks_in_piece(p) == 0 {
                    s.set_full_pad(true);
                }
                s
            })
            .collect();
        self.seed_mode = false;
        self.buckets_dirty = true;
        self.recompute_counters_from_slots();
        self.recompute_cursors();
    }

    fn enter_seed_mode_direct(&mut self) {
        self.slots = Vec::new();
        self.partials = Vec::new();
        for b in &mut self.buckets {
            *b = Vec::new();
        }
        self.piece_bucket_pos = Vec::new();
        self.deadlines.clear();
        self.active_extents.clear();
        self.header_pieces = HashSet::new();
        if self.piece_bucket_pos.len() != self.slots.len() {
            self.piece_bucket_pos.resize(self.slots.len(), u32::MAX);
        } else {
            self.piece_bucket_pos.fill(u32::MAX);
        }
        for bucket in self.buckets.iter().skip(1) {
            for (pos, &piece) in bucket.iter().enumerate() {
                if let (Some(dst), Ok(pos_u32)) = (
                    self.piece_bucket_pos.get_mut(piece as usize),
                    u32::try_from(pos),
                ) {
                    *dst = pos_u32;
                }
            }
        }
        self.bucket_stale = [0; 8];
        self.buckets_dirty = false;
        self.num_have = self.num_pieces;
        self.num_flushed = self.num_pieces;
        self.num_have_wanted = self.num_pieces;
        self.num_want_remaining = 0;
        self.num_filtered = 0;
        self.cursor = self.num_pieces;
        self.reverse_cursor = 0;
        self.seed_mode = true;
    }

    fn maybe_shed_seed_memory(&mut self) {
        if self.seed_mode || self.num_pieces == 0 {
            return;
        }
        if self.num_flushed == self.num_pieces && self.partials.is_empty() {
            self.enter_seed_mode_direct();
        }
    }

    fn recompute_counters_from_slots(&mut self) {
        if self.seed_mode {
            self.num_have = self.num_pieces;
            self.num_flushed = self.num_pieces;
            self.num_have_wanted = self.num_pieces;
            self.num_want_remaining = 0;
            self.num_filtered = 0;
            return;
        }
        let mut have = 0_u32;
        let mut flushed = 0_u32;
        let mut have_wanted = 0_u32;
        let mut want_rem = 0_u32;
        let mut filtered = 0_u32;
        for &slot in &self.slots {
            let prio = slot.priority();
            let is_have = slot.have_piece();
            let is_flushed = slot.is_flushed();
            if is_have {
                have = have.saturating_add(1);
                if prio > 0 {
                    have_wanted = have_wanted.saturating_add(1);
                }
            } else if prio > 0 {
                want_rem = want_rem.saturating_add(1);
            } else {
                filtered = filtered.saturating_add(1);
            }
            if is_flushed {
                flushed = flushed.saturating_add(1);
            }
        }
        self.num_have = have;
        self.num_flushed = flushed;
        self.num_have_wanted = have_wanted;
        self.num_want_remaining = want_rem;
        self.num_filtered = filtered;
    }

    fn recompute_cursors(&mut self) {
        if self.seed_mode {
            self.cursor = self.num_pieces;
            self.reverse_cursor = 0;
            return;
        }
        let mut first_need = self.num_pieces;
        let mut last_need_plus_one = 0_u32;
        for (idx, slot) in self.slots.iter().enumerate() {
            if !slot.have_piece() && slot.priority() > 0 {
                let p = u32::try_from(idx).unwrap_or(0);
                if p < first_need {
                    first_need = p;
                }
                last_need_plus_one = p.saturating_add(1);
            }
        }
        self.cursor = first_need;
        self.reverse_cursor = last_need_plus_one;
    }

    /// Scans every slot and partial entry to prove internal counter, state-machine,
    /// and index bijection invariants.
    pub fn check_invariant(&self) -> Result<(), String> {
        if self.seed_mode {
            if !self.slots.is_empty() || !self.partials.is_empty() {
                return Err("seed_mode must have zero allocated slots and partials".to_owned());
            }
            if self.num_have != self.num_pieces
                || self.num_flushed != self.num_pieces
                || self.num_want_remaining != 0
                || self.num_filtered != 0
            {
                return Err(format!(
                    "seed_mode counter mismatch: have={} flushed={} want_rem={} filtered={} total={}",
                    self.num_have,
                    self.num_flushed,
                    self.num_want_remaining,
                    self.num_filtered,
                    self.num_pieces
                ));
            }
            return Ok(());
        }

        if self.slots.len() != self.num_pieces as usize {
            return Err(format!(
                "slots.len() {} != num_pieces {}",
                self.slots.len(),
                self.num_pieces
            ));
        }

        let mut have = 0_u32;
        let mut flushed = 0_u32;
        let mut have_wanted = 0_u32;
        let mut want_rem = 0_u32;
        let mut filtered = 0_u32;
        let mut expected_cursor = self.num_pieces;
        let mut expected_rev_cursor = 0_u32;
        let mut partial_refs = 0_usize;

        for (idx, &slot) in self.slots.iter().enumerate() {
            let p = u32::try_from(idx).unwrap_or(0);
            let st = slot.state();
            let prio = slot.priority();
            match st {
                SlotState::Empty => {
                    if slot.partial_idx().is_some() {
                        return Err(format!("Empty slot {p} has partial_idx"));
                    }
                    if prio > 0 {
                        want_rem = want_rem.saturating_add(1);
                        if p < expected_cursor {
                            expected_cursor = p;
                        }
                        expected_rev_cursor = p.saturating_add(1);
                    } else {
                        filtered = filtered.saturating_add(1);
                    }
                }
                SlotState::Partial => {
                    let Some(p_idx) = slot.partial_idx() else {
                        return Err(format!("Partial slot {p} missing partial_idx"));
                    };
                    let Some(partial) = self.partials.get(p_idx) else {
                        return Err(format!("Partial slot {p} points to invalid idx {p_idx}"));
                    };
                    if partial.piece != p {
                        return Err(format!(
                            "Partial {p_idx} piece {} != slot {p}",
                            partial.piece
                        ));
                    }
                    partial_refs = partial_refs.saturating_add(1);
                    if prio > 0 {
                        want_rem = want_rem.saturating_add(1);
                        if p < expected_cursor {
                            expected_cursor = p;
                        }
                        expected_rev_cursor = p.saturating_add(1);
                    } else {
                        filtered = filtered.saturating_add(1);
                    }
                }
                SlotState::PassedHashNotFlushed => {
                    have = have.saturating_add(1);
                    if prio > 0 {
                        have_wanted = have_wanted.saturating_add(1);
                    }
                    if let Some(p_idx) = slot.partial_idx() {
                        let Some(partial) = self.partials.get(p_idx) else {
                            return Err(format!(
                                "PassedHashNotFlushed {p} invalid partial {p_idx}"
                            ));
                        };
                        if partial.piece != p {
                            return Err(format!("PassedHashNotFlushed {p} partial mismatch"));
                        }
                        partial_refs = partial_refs.saturating_add(1);
                    }
                }
                SlotState::Flushed => {
                    if slot.partial_idx().is_some() {
                        return Err(format!("Flushed slot {p} still holds partial_idx"));
                    }
                    have = have.saturating_add(1);
                    flushed = flushed.saturating_add(1);
                    if prio > 0 {
                        have_wanted = have_wanted.saturating_add(1);
                    }
                }
            }
        }

        if partial_refs != self.partials.len() {
            return Err(format!(
                "partial bijection broken: refs={partial_refs} len={}",
                self.partials.len()
            ));
        }

        for partial in &self.partials {
            let mut n = 0_u32;
            let mut r = 0_u32;
            let mut w = 0_u32;
            let mut f = 0_u32;
            for blk in &partial.blocks {
                match blk.state {
                    BlockState::None => n = n.saturating_add(1),
                    BlockState::Requested => r = r.saturating_add(1),
                    BlockState::Writing => w = w.saturating_add(1),
                    BlockState::Finished => f = f.saturating_add(1),
                }
            }
            if n != partial.none_count
                || r != partial.requested_count
                || w != partial.writing_count
                || f != partial.finished_count
            {
                return Err(format!(
                    "partial block counts mismatch for piece {}",
                    partial.piece
                ));
            }
        }

        if have != self.num_have
            || flushed != self.num_flushed
            || have_wanted != self.num_have_wanted
            || want_rem != self.num_want_remaining
            || filtered != self.num_filtered
            || have.saturating_add(want_rem).saturating_add(filtered) != self.num_pieces
            || expected_cursor != self.cursor
            || expected_rev_cursor != self.reverse_cursor
        {
            return Err(format!(
                "picker invariant mismatch: computed(have={have}, flushed={flushed}, hw={have_wanted}, wr={want_rem}, filt={filtered}, c={expected_cursor}, rc={expected_rev_cursor}) vs stored(have={}, flushed={}, hw={}, wr={}, filt={}, c={}, rc={})",
                self.num_have,
                self.num_flushed,
                self.num_have_wanted,
                self.num_want_remaining,
                self.num_filtered,
                self.cursor,
                self.reverse_cursor
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod h3_tests {
    use super::*;
    use bt_sim::SimRng;

    #[test]
    fn incremental_buckets_and_cursors_stay_clean_across_completions_and_priority_edits() {
        let piece_len = 64 * 1024;
        let num_pieces = 128_u32;
        let total = u64::from(piece_len).saturating_mul(u64::from(num_pieces));
        let mut picker = PiecePicker::new(total, piece_len, PickerConfig::default())
            .unwrap_or_else(|e| panic!("picker init failed: {e}"));
        let mut rng = SimRng::from_seed(0x4833);
        picker.inc_refcount_all();

        let has_all = |_: u32| true;
        let ctx = PickPeerContext {
            peer_id: 1,
            has_piece: &has_all,
            on_parole: false,
            prefer_contiguous_blocks: 0,
            align_expanded_pieces: false,
            is_reverse: false,
            allow_endgame: false,
            now_ms: 1_000,
            preempt_window_ms: 0,
            peer_ewma_block_ms: None,
            suggested_pieces: &[],
        };
        let first_pick = picker.pick_pieces(&ctx, 4, &mut rng);
        assert_eq!(first_pick.len(), 4);
        assert!(!picker.buckets_dirty);

        // Complete 80 pieces in sequence; buckets must stay clean (compacted lazily, never dirty).
        for p in 0_u32..80 {
            picker
                .piece_passed(p)
                .unwrap_or_else(|e| panic!("piece_passed({p}): {e}"));
            assert!(
                !picker.buckets_dirty,
                "piece_passed({p}) must not force buckets_dirty full rebuild"
            );
        }
        picker
            .check_invariant()
            .unwrap_or_else(|e| panic!("invariant failed after piece_passed: {e}"));
        assert_eq!(picker.cursor(), 80);

        // Single priority edits preserve incremental buckets and cursors.
        picker
            .set_piece_priority(80, 0)
            .unwrap_or_else(|e| panic!("set_piece_priority(80, 0): {e}"));
        assert!(!picker.buckets_dirty);
        assert_eq!(picker.cursor(), 81);
        picker
            .set_piece_priority(80, 6)
            .unwrap_or_else(|e| panic!("set_piece_priority(80, 6): {e}"));
        assert!(!picker.buckets_dirty);
        assert_eq!(picker.cursor(), 80);
        picker
            .check_invariant()
            .unwrap_or_else(|e| panic!("invariant failed after priority toggle: {e}"));

        // O(1) PartialPiece counts across write/finish/abort transitions.
        let p2 = picker.pick_pieces(&ctx, 4, &mut rng);
        assert_eq!(p2.len(), 4);
        let blk = p2.first().copied().unwrap_or_else(|| panic!("no block"));
        let _ = picker.mark_as_writing(blk.piece, blk.block, 1);
        let _ = picker.mark_as_finished(blk.piece, blk.block, Some(1));
        picker
            .check_invariant()
            .unwrap_or_else(|e| panic!("invariant failed after mark_as_writing/finished: {e}"));

        // Bulk priority setter updates all pieces cleanly in one pass.
        let mut bulk = vec![4_u8; num_pieces as usize];
        if let Some(slot) = bulk.get_mut(80) {
            *slot = 0;
        }
        picker.set_piece_priorities_bulk(&bulk);
        assert_eq!(picker.cursor(), 81);
        picker
            .check_invariant()
            .unwrap_or_else(|e| panic!("invariant failed after bulk priority update: {e}"));
    }
}
