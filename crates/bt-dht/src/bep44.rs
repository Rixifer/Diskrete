//! BEP 44 Storing Arbitrary Data in the DHT: immutable SHA-1 items and
//! mutable Ed25519 signed items.

use std::collections::{BTreeMap, VecDeque};

use bt_bencode::{DecodeLimits, DecodeMode, decode, encode_bytes, encode_int};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha1::{Digest as _, Sha1};

use crate::DhtError;

/// Maximum bencoded BEP 44 `"v"` payload size in bytes (`1000` bytes).
pub const MAX_BEP44_VALUE_BYTES: usize = 1000;
/// Maximum BEP 44 `"salt"` length in bytes (`64` bytes).
pub const MAX_BEP44_SALT_BYTES: usize = 64;
/// Default BEP 44 item expiry window (`2` hours in milliseconds).
pub const DEFAULT_BEP44_TTL_MS: u64 = 7_200_000;

/// Stored immutable or mutable BEP 44 item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoredBep44Item {
    Immutable {
        raw_v: Vec<u8>,
    },
    Mutable {
        public_key: [u8; 32],
        salt: Vec<u8>,
        seq: i64,
        signature: [u8; 64],
        raw_v: Vec<u8>,
    },
}

impl StoredBep44Item {
    /// Returns raw bencoded `"v"` bytes.
    #[must_use]
    pub fn raw_v(&self) -> &[u8] {
        match self {
            Self::Immutable { raw_v } | Self::Mutable { raw_v, .. } => raw_v,
        }
    }
}

/// Computes the 20-byte BEP 44 immutable target ID (`SHA1(raw_bencoded_v)`).
#[must_use]
pub fn bep44_immutable_target(raw_bencoded_v: &[u8]) -> [u8; 20] {
    Sha1::digest(raw_bencoded_v).into()
}

/// Computes the 20-byte BEP 44 mutable target ID (`SHA1(public_key || salt)`).
#[must_use]
pub fn bep44_mutable_target(public_key: &[u8; 32], salt: &[u8]) -> [u8; 20] {
    let mut hasher = Sha1::new();
    hasher.update(public_key);
    hasher.update(salt);
    hasher.finalize().into()
}

/// Validates raw bencoded `"v"` bytes (`<= 1000` bytes, valid bencode).
pub fn validate_bep44_value(raw_bencoded_v: &[u8]) -> Result<(), DhtError> {
    if raw_bencoded_v.is_empty() || raw_bencoded_v.len() > MAX_BEP44_VALUE_BYTES {
        return Err(DhtError::InvalidPacket);
    }
    let limits = DecodeLimits::dht().with_max_bytes(MAX_BEP44_VALUE_BYTES);
    let _ = decode(raw_bencoded_v, DecodeMode::LenientV1, limits)
        .map_err(|_| DhtError::InvalidPacket)?;
    Ok(())
}

/// Encodes the exact BEP 44 canonical signable buffer:
/// `[4:salt<len>:<salt>]3:seqi<seq>e1:v<raw_bencoded_v>` (omitting `salt` if empty).
pub fn encode_bep44_signable(
    salt: &[u8],
    seq: i64,
    raw_bencoded_v: &[u8],
) -> Result<Vec<u8>, DhtError> {
    if salt.len() > MAX_BEP44_SALT_BYTES || seq < 0 {
        return Err(DhtError::InvalidPacket);
    }
    validate_bep44_value(raw_bencoded_v)?;
    let mut out = Vec::with_capacity(
        salt.len()
            .saturating_add(raw_bencoded_v.len())
            .saturating_add(48),
    );
    if !salt.is_empty() {
        encode_bytes(b"salt", &mut out);
        encode_bytes(salt, &mut out);
    }
    encode_bytes(b"seq", &mut out);
    encode_int(seq, &mut out);
    encode_bytes(b"v", &mut out);
    out.extend_from_slice(raw_bencoded_v);
    Ok(out)
}

/// Signs a mutable BEP 44 item with an Ed25519 [`SigningKey`].
pub fn sign_bep44_mutable(
    signing_key: &SigningKey,
    salt: &[u8],
    seq: i64,
    raw_bencoded_v: &[u8],
) -> Result<[u8; 64], DhtError> {
    let payload = encode_bep44_signable(salt, seq, raw_bencoded_v)?;
    Ok(signing_key.sign(&payload).to_bytes())
}

/// Strictly verifies a mutable BEP 44 Ed25519 signature (`ed25519_dalek::VerifyingKey::verify_strict`).
pub fn verify_bep44_mutable(
    public_key: &[u8; 32],
    salt: &[u8],
    seq: i64,
    raw_bencoded_v: &[u8],
    signature: &[u8; 64],
) -> Result<(), DhtError> {
    let payload = encode_bep44_signable(salt, seq, raw_bencoded_v)?;
    let vk = VerifyingKey::from_bytes(public_key).map_err(|_| DhtError::SignatureInvalid)?;
    let sig = Signature::from_bytes(signature);
    vk.verify_strict(&payload, &sig)
        .map_err(|_| DhtError::SignatureInvalid)
}

#[derive(Clone, Debug)]
struct StoredBep44Entry {
    item: StoredBep44Item,
    updated_ms: u64,
    order_gen: u64,
}

/// Bounded in-memory BEP 44 item store enforcing SHA-1 integrity, Ed25519 signatures,
/// monotonic sequence numbers, CAS compare-and-swap, TTL expiry, and LRU/FIFO capacity eviction.
#[derive(Clone, Debug)]
pub struct Bep44Store {
    max_items: usize,
    ttl_ms: u64,
    last_now_ms: u64,
    next_gen: u64,
    order: VecDeque<(u64, [u8; 20])>,
    items: BTreeMap<[u8; 20], StoredBep44Entry>,
}

impl Default for Bep44Store {
    fn default() -> Self {
        Self::new(1024)
    }
}

impl Bep44Store {
    /// Creates a BEP 44 store holding at most `max_items` items with the default 2-hour TTL.
    #[must_use]
    pub fn new(max_items: usize) -> Self {
        Self::with_ttl_ms(max_items, DEFAULT_BEP44_TTL_MS)
    }

    /// Creates a BEP 44 store holding at most `max_items` items with an explicit `ttl_ms`.
    #[must_use]
    pub fn with_ttl_ms(max_items: usize, ttl_ms: u64) -> Self {
        Self {
            max_items: max_items.max(1),
            ttl_ms,
            last_now_ms: 0,
            next_gen: 0,
            order: VecDeque::new(),
            items: BTreeMap::new(),
        }
    }

    /// Returns the number of stored BEP 44 items.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Returns `true` if the store holds zero items.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    fn alloc_gen(&mut self, target: [u8; 20]) -> u64 {
        self.next_gen = self.next_gen.wrapping_add(1);
        let order_gen = self.next_gen;
        self.order.push_back((order_gen, target));
        if self.order.len() > self.max_items.saturating_mul(2) {
            let items = &self.items;
            self.order
                .retain(|(entry_gen, k)| items.get(k).is_some_and(|e| e.order_gen == *entry_gen));
        }
        order_gen
    }

    fn is_expired_at(&self, entry: &StoredBep44Entry, now_ms: u64) -> bool {
        self.ttl_ms > 0 && now_ms.saturating_sub(entry.updated_ms) >= self.ttl_ms
    }

    fn evict_target_if_expired(&mut self, target: &[u8; 20], now_ms: u64) {
        if self
            .items
            .get(target)
            .is_some_and(|entry| self.is_expired_at(entry, now_ms))
        {
            self.items.remove(target);
        }
    }

    /// Evicts all items whose age at `now_ms` meets or exceeds `ttl_ms`.
    pub fn evict_expired(&mut self, now_ms: u64) -> usize {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        if self.ttl_ms == 0 {
            return 0;
        }
        let before = self.items.len();
        let ttl_ms = self.ttl_ms;
        self.items
            .retain(|_, entry| now_ms.saturating_sub(entry.updated_ms) < ttl_ms);
        let removed = before.saturating_sub(self.items.len());
        if removed > 0 {
            let items = &self.items;
            self.order
                .retain(|(entry_gen, k)| items.get(k).is_some_and(|e| e.order_gen == *entry_gen));
        }
        removed
    }

    fn make_room(&mut self, now_ms: u64) {
        self.evict_expired(now_ms);
        while self.items.len() >= self.max_items {
            if let Some((entry_gen, oldest_key)) = self.order.pop_front() {
                if self
                    .items
                    .get(&oldest_key)
                    .is_some_and(|e| e.order_gen == entry_gen)
                {
                    self.items.remove(&oldest_key);
                }
            } else if let Some(first_key) = self.items.keys().next().copied() {
                self.items.remove(&first_key);
            } else {
                break;
            }
        }
    }

    /// Stores a BEP 44 immutable item (`raw_bencoded_v`), returning its 20-byte target key.
    pub fn put_immutable(&mut self, raw_bencoded_v: Vec<u8>) -> Result<[u8; 20], DhtError> {
        let now_ms = self.last_now_ms;
        self.put_immutable_at(raw_bencoded_v, now_ms)
    }

    /// Stores a BEP 44 immutable item at `now_ms`, evicting expired or oldest items on capacity.
    pub fn put_immutable_at(
        &mut self,
        raw_bencoded_v: Vec<u8>,
        now_ms: u64,
    ) -> Result<[u8; 20], DhtError> {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        validate_bep44_value(&raw_bencoded_v)?;
        let target = bep44_immutable_target(&raw_bencoded_v);
        self.evict_target_if_expired(&target, now_ms);
        if self.items.contains_key(&target) {
            let order_gen = self.alloc_gen(target);
            if let Some(entry) = self.items.get_mut(&target) {
                entry.updated_ms = now_ms;
                entry.order_gen = order_gen;
            }
            return Ok(target);
        }
        self.make_room(now_ms);
        let order_gen = self.alloc_gen(target);
        self.items.insert(
            target,
            StoredBep44Entry {
                item: StoredBep44Item::Immutable {
                    raw_v: raw_bencoded_v,
                },
                updated_ms: now_ms,
                order_gen,
            },
        );
        Ok(target)
    }

    /// Stores a BEP 44 mutable item after verifying Ed25519 signature, monotonic `seq`, and optional `cas`.
    pub fn put_mutable(
        &mut self,
        public_key: [u8; 32],
        salt: Vec<u8>,
        seq: i64,
        cas: Option<i64>,
        signature: [u8; 64],
        raw_bencoded_v: Vec<u8>,
    ) -> Result<[u8; 20], DhtError> {
        let now_ms = self.last_now_ms;
        self.put_mutable_at(
            public_key,
            salt,
            seq,
            cas,
            signature,
            raw_bencoded_v,
            now_ms,
        )
    }

    /// Stores a BEP 44 mutable item at `now_ms`, evicting expired or oldest items on capacity.
    #[allow(clippy::too_many_arguments)]
    pub fn put_mutable_at(
        &mut self,
        public_key: [u8; 32],
        salt: Vec<u8>,
        seq: i64,
        cas: Option<i64>,
        signature: [u8; 64],
        raw_bencoded_v: Vec<u8>,
        now_ms: u64,
    ) -> Result<[u8; 20], DhtError> {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        verify_bep44_mutable(&public_key, &salt, seq, &raw_bencoded_v, &signature)?;
        let target = bep44_mutable_target(&public_key, &salt);
        self.evict_target_if_expired(&target, now_ms);

        if let Some(existing) = self.items.get(&target) {
            let StoredBep44Item::Mutable {
                public_key: prev_pk,
                salt: prev_salt,
                seq: prev_seq,
                signature: prev_sig,
                raw_v: prev_raw_v,
            } = &existing.item
            else {
                return Err(DhtError::InvalidPacket);
            };
            if let Some(expected_cas) = cas
                && *prev_seq != expected_cas
            {
                return Err(DhtError::InvalidPacket);
            }
            if seq < *prev_seq {
                return Err(DhtError::InvalidPacket);
            }
            if seq == *prev_seq {
                if *prev_pk == public_key
                    && *prev_salt == salt
                    && *prev_raw_v == raw_bencoded_v
                    && *prev_sig == signature
                {
                    let order_gen = self.alloc_gen(target);
                    if let Some(entry) = self.items.get_mut(&target) {
                        entry.updated_ms = now_ms;
                        entry.order_gen = order_gen;
                    }
                    return Ok(target);
                }
                return Err(DhtError::InvalidPacket);
            }
            let order_gen = self.alloc_gen(target);
            self.items.insert(
                target,
                StoredBep44Entry {
                    item: StoredBep44Item::Mutable {
                        public_key,
                        salt,
                        seq,
                        signature,
                        raw_v: raw_bencoded_v,
                    },
                    updated_ms: now_ms,
                    order_gen,
                },
            );
            return Ok(target);
        }

        if let Some(expected_cas) = cas
            && expected_cas != 0
        {
            return Err(DhtError::InvalidPacket);
        }
        self.make_room(now_ms);
        let order_gen = self.alloc_gen(target);
        self.items.insert(
            target,
            StoredBep44Entry {
                item: StoredBep44Item::Mutable {
                    public_key,
                    salt,
                    seq,
                    signature,
                    raw_v: raw_bencoded_v,
                },
                updated_ms: now_ms,
                order_gen,
            },
        );
        Ok(target)
    }

    /// Retrieves a stored item by 20-byte target ID.
    #[must_use]
    pub fn get(&self, target: &[u8; 20]) -> Option<&StoredBep44Item> {
        self.items.get(target).map(|entry| &entry.item)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bep44_store_evicts_oldest_and_expired_without_getting_permanently_full() {
        let bencode_bytes = |s: &[u8]| {
            let mut out = Vec::new();
            bt_bencode::encode_bytes(s, &mut out);
            out
        };
        let mut store = Bep44Store::with_ttl_ms(2, 1_000);
        let v1 = bencode_bytes(b"first");
        let v2 = bencode_bytes(b"second");
        let v3 = bencode_bytes(b"third");
        let v4 = bencode_bytes(b"fourth");

        let k1 = store
            .put_immutable_at(v1.clone(), 100)
            .unwrap_or_else(|e| panic!("k1: {e}"));
        let k2 = store
            .put_immutable_at(v2, 200)
            .unwrap_or_else(|e| panic!("k2: {e}"));
        assert_eq!(store.len(), 2);

        // Refreshing k1 updates its recency so v2 becomes the oldest.
        assert_eq!(store.put_immutable_at(v1, 300), Ok(k1));
        let k3 = store
            .put_immutable_at(v3, 400)
            .unwrap_or_else(|e| panic!("k3: {e}"));
        assert_eq!(store.len(), 2);
        assert!(store.get(&k1).is_some());
        assert!(store.get(&k2).is_none());
        assert!(store.get(&k3).is_some());

        // Advance past k1 expiry (300 + 1000 = 1300) and k3 expiry (400 + 1000 = 1400).
        let removed = store.evict_expired(1_350);
        assert_eq!(removed, 1);
        assert!(store.get(&k1).is_none());
        assert!(store.get(&k3).is_some());

        let k4 = store
            .put_immutable_at(v4, 1_500)
            .unwrap_or_else(|e| panic!("k4: {e}"));
        assert_eq!(store.len(), 1);
        assert!(store.get(&k4).is_some());
        assert!(store.get(&k3).is_none());
    }
}
