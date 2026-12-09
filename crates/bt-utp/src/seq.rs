//! RFC 1982 16-bit sequence number wraparound arithmetic and 32-bit microsecond
//! timestamp wraparound arithmetic.

/// Half-space threshold for 16-bit RFC 1982 serial number comparison (`2^15`).
const SEQ_HALF_SPACE: u16 = 0x8000;
/// Half-space threshold for 32-bit modular timestamp comparison (`2^31`).
const TS_HALF_SPACE: u32 = 0x8000_0000;

/// Returns `true` iff `a` strictly precedes `b` in 16-bit RFC 1982 circular space.
///
/// Specifically, `a < b` when `0 < (b - a) mod 2^16 < 2^15`.
#[must_use]
pub const fn seq_less(a: u16, b: u16) -> bool {
    let diff = b.wrapping_sub(a);
    diff != 0 && diff < SEQ_HALF_SPACE
}

/// Returns `true` iff `a == b` or `seq_less(a, b)`.
#[must_use]
pub const fn seq_less_eq(a: u16, b: u16) -> bool {
    a == b || seq_less(a, b)
}

/// Signed distance `a - b` in 16-bit RFC 1982 circular space (`[-32768, 32767]`).
#[must_use]
pub const fn seq_diff(a: u16, b: u16) -> i32 {
    a.wrapping_sub(b) as i16 as i32
}

/// 16-bit uTP packet sequence number using RFC 1982 wraparound arithmetic.
///
/// Deliberately does NOT implement `Ord` or `PartialOrd`, because circular
/// sequence numbers do not form a transitive total order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeqNr(pub u16);

impl SeqNr {
    /// Returns the raw `u16` value.
    #[must_use]
    pub const fn raw(self) -> u16 {
        self.0
    }

    /// Returns `self + 1` wrapping modulo `2^16`.
    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0.wrapping_add(1))
    }

    /// Returns `self - 1` wrapping modulo `2^16`.
    #[must_use]
    pub const fn prev(self) -> Self {
        Self(self.0.wrapping_sub(1))
    }

    /// Adds an unsigned offset wrapping modulo `2^16`.
    #[must_use]
    pub const fn wrapping_add(self, offset: u16) -> Self {
        Self(self.0.wrapping_add(offset))
    }

    /// Subtracts an unsigned offset wrapping modulo `2^16`.
    #[must_use]
    pub const fn wrapping_sub(self, offset: u16) -> Self {
        Self(self.0.wrapping_sub(offset))
    }

    /// Returns `true` iff `self` precedes `other` under RFC 1982 comparison.
    #[must_use]
    pub const fn is_before(self, other: Self) -> bool {
        seq_less(self.0, other.0)
    }

    /// Returns `true` iff `self == other` or `self` precedes `other`.
    #[must_use]
    pub const fn is_before_or_eq(self, other: Self) -> bool {
        seq_less_eq(self.0, other.0)
    }

    /// Signed distance `self - other` in `[-32768, 32767]`.
    #[must_use]
    pub const fn diff(self, other: Self) -> i32 {
        seq_diff(self.0, other.0)
    }
}

/// Converts a 64-bit monotonic microsecond timestamp into a 32-bit wire timestamp.
#[must_use]
pub const fn ts_from_u64(now_us: u64) -> u32 {
    (now_us & 0xFFFF_FFFF) as u32
}

/// Computes unsigned elapsed microseconds `later - earlier` modulo `2^32`.
#[must_use]
pub const fn ts_diff_us(later: u32, earlier: u32) -> u32 {
    later.wrapping_sub(earlier)
}

/// Computes signed modular difference `a - b` in 32-bit microsecond space.
#[must_use]
pub const fn ts_diff_signed(a: u32, b: u32) -> i32 {
    a.wrapping_sub(b) as i32
}

/// Returns `true` iff `a` strictly precedes `b` in 32-bit modular space.
#[must_use]
pub const fn ts_less(a: u32, b: u32) -> bool {
    let diff = b.wrapping_sub(a);
    diff != 0 && diff < TS_HALF_SPACE
}

/// Returns the earlier of two 32-bit timestamps under modular half-space comparison.
#[must_use]
pub const fn ts_min(a: u32, b: u32) -> u32 {
    if ts_less(a, b) { a } else { b }
}
