//! Zero-copy iterative bencode parser and canonical encoder (`bt-bencode`).
//!
//! Provides an iterative flat-token decoder immune to stack overflow,
//! exact raw byte-span lookup (`data_section()`), strict canonical vs. lenient v1
//! validation modes, and a canonical iterative encoder.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod decode;
mod encode;

#[cfg(test)]
mod tests;

pub use decode::{
    BencodeDict, BencodeDictIter, BencodeDoc, BencodeKind, BencodeList, BencodeListIter,
    BencodeRef, decode, decode_prefix,
};
pub use encode::{BencodeValue, encode_bytes, encode_dict, encode_int, encode_value};

use thiserror::Error;

/// Decoder strictness policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeMode {
    /// Legacy BitTorrent v1 compatibility (tolerates unsorted/duplicate keys).
    LenientV1,
    /// Strict canonical bencode required for BEP 52 v2 `info` dicts and BEP 44 DHT payloads.
    StrictCanonical,
}

/// Hard resource caps protecting parser boundaries from DoS inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeLimits {
    pub max_depth: usize,
    pub max_tokens: usize,
    pub max_bytes: usize,
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_depth: 64,
            max_tokens: 2_500_000,
            max_bytes: 32 * 1024 * 1024,
        }
    }
}

impl DecodeLimits {
    /// Constructs custom parser resource limits.
    #[must_use]
    pub const fn new(max_depth: usize, max_tokens: usize, max_bytes: usize) -> Self {
        Self {
            max_depth,
            max_tokens,
            max_bytes,
        }
    }

    /// Tighter parser limits recommended for DHT and tracker payloads (`max_depth = 16`).
    #[must_use]
    pub const fn dht() -> Self {
        Self {
            max_depth: 16,
            max_tokens: 65_536,
            max_bytes: 1024 * 1024,
        }
    }

    /// Returns a copy with `max_depth` overridden.
    #[must_use]
    pub const fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = max_depth;
        self
    }

    /// Returns a copy with `max_tokens` overridden.
    #[must_use]
    pub const fn with_max_tokens(mut self, max_tokens: usize) -> Self {
        self.max_tokens = max_tokens;
        self
    }

    /// Returns a copy with `max_bytes` overridden.
    #[must_use]
    pub const fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }
}

/// Bencode parsing and canonical validation errors.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum BencodeError {
    #[error("unexpected end of bencode input")]
    UnexpectedEof,
    #[error("invalid bencode syntax at byte offset {offset}")]
    InvalidSyntax { offset: usize },
    #[error("bencode nesting depth exceeded limit ({limit})")]
    DepthLimitExceeded { limit: usize },
    #[error("bencode token count exceeded limit ({limit})")]
    TokenLimitExceeded { limit: usize },
    #[error("bencode input exceeded byte limit ({limit})")]
    InputTooLarge { limit: usize },
    #[error("bencode integer out of i64 range")]
    IntegerOverflow,
    #[error("non-canonical bencode integer encoding")]
    NonCanonicalInteger,
    #[error("non-canonical bencode byte-string length")]
    NonCanonicalStringLength,
    #[error("unsorted dictionary keys in strict mode")]
    UnsortedDictKeys,
    #[error("duplicate dictionary key")]
    DuplicateDictKey,
    #[error("trailing bytes after root bencode value")]
    TrailingBytes,
}
